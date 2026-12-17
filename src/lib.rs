// SPDX-License-Identifier: MIT OR Apache-2.0
//! mikrotik-gate — reads configuration and state from MikroTik RouterOS v6 and v7 over
//! SSH, through a policy the consuming program cannot get around.
//!
//! Its choices follow one thought: safe defaults the consumer can override. Where the crate
//! chooses, it chooses the safe value — a filter rather than the open policy, secrets
//! redacted, small counts and short durations, a time limit on every request and on the
//! session. Every value has an upper bound the crate keeps: a value outside it is refused,
//! never clamped. The consumer overrides a default on purpose, in its own code: another value
//! within the bounds, or, beyond the filters, the open policy, [`Policy::all_free`].
//!
//! **0.3.0-rc1 is a release candidate, and it is not ready for production.**
//!
//! This page is the integration guide: everything an application needs to read a device.
//! The full contract — every type, every error, every guarantee — is [`docs/API.md`][api];
//! the longer guide is [`docs/Usage.md`][usage], and [`examples/embed.rs`][embed] is a
//! service-style program built the way this page describes. The links point to this
//! release's tag in the repository.
//!
//! # What it guarantees
//!
//! - **Default-deny.** Under a filter, a menu is read only if the [`Policy`] names it, or a
//!   [`Branch`] it lies in. [`Policy::deny_all`] reads nothing.
//! - **An absolute floor for every filter.** The device's accounts, files and backups,
//!   scripts and the scheduler, the live IPsec keys and the ZeroTier identity are refused
//!   under every filter, and so are shutting down, resetting the configuration, releasing a
//!   DHCP lease, installing updates and upgrading the RouterBOARD firmware; a filter that names
//!   one fails to build. The one way out is the
//!   open policy, [`Policy::all_free`], chosen by name: it reads every catalogued menu that
//!   has a read and redacts no field.
//! - **Nothing is sent before the policy has said yes**, and no free text reaches the
//!   device: a request is a [`Menu`], an [`Operation`] and, for a monitor, a checked
//!   [`Target`], for `ping` and `traceroute` a checked [`Address`] and [`Count`], for `torch`
//!   and `mac-scan` a checked [`Target`] and [`DiagnosticDuration`], for `ip-scan` those and a
//!   checked [`AddressRange`], for `bandwidth-test` a checked [`Address`],
//!   [`BandwidthDuration`], [`BandwidthProtocol`] and [`BandwidthDirection`], for `fetch` a
//!   checked [`Url`] and [`DiagnosticDuration`], for `wol` a checked [`MacAddress`] and
//!   [`Target`], for `reset-counters`, `cable-test`, `disconnect`, `renew` and `release` a checked
//!   [`Target`], and the crate builds the command.
//! - **Fail-closed.** Output the strict parser cannot read is an error, never a partial or
//!   guessed reply, within the limits of the output forms ([`docs/API.md`][api], "What the
//!   parser reads"). No error carries device text the parser did not accept; a protocol error
//!   carries only the masked shape of what it could not read, which holds no values.
//! - **Secrets redacted** by the crate's own list, [`SENSITIVE_FIELDS`], unless a filter
//!   shows them for that one menu, or the policy is the open policy.
//! - **No model layer.** A [`Reply`] holds the menu's records as the device gave them.
//! - **The password is only a [`SecretString`]**, wiped after the login. russh holds its
//!   own copy while it logs in, outside the crate's reach.
//!
//! # 1. Dependency
//!
//! ```toml
//! [dependencies]
//! mikrotik-gate = { version = "0.3.0-rc1", features = ["russh-transport"] }
//! tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
//! ```
//!
//! The feature `russh-transport` is the SSH transport; without it the crate builds the
//! catalogue, the policy, the parser and redaction, and the session over a transport of the
//! consumer's. Any tokio runtime works: `rt-multi-thread` for
//! `#[tokio::main]`'s default multi-thread runtime, or `rt` alone for
//! `#[tokio::main(flavor = "current_thread")]`. [`SecretString`] and its error,
//! [`SecretError`], are re-exported: no `krypto` line is needed. The connect and read
//! futures are `Send`, so a session can live in a spawned task.
//!
//! # 2. The steps
//!
//! 1. Give the application a RouterOS account whose group has the `ssh` and `read`
//!    policies — the crate assumes they suffice to read every catalogued menu —, `test` as
//!    well to run `ping` and `traceroute`, `sniff` to run `torch`, `reboot` for rebooting, and
//!    `write` for the other actions, such as `reset-counters` (COMMANDS §2), and no SSH key assigned to
//!    the account (RouterOS then refuses its password). The user name may not hold `+`.
//! 2. Enroll each device once: read its host key with no credential, have an operator
//!    confirm it, store it with the device (section 3).
//! 3. Store per device: host, user, the pin (`HostKey` as text), the SSH policy
//!    (`modern` or `legacy`, section 4). The password stays in the application's secret store.
//! 4. Build the policy once, in code (section 5).
//! 5. Per task: fetch the password, connect, read the menus, close (sections 6–8).
//! 6. On an error, act on [`GateError::recovery`] and log `error.to_string()`, which ends with
//!    what to do (section 9).
//!
//! # 3. Enrollment and the pin
//!
//! ```no_run
//! # #[cfg(feature = "russh-transport")]
//! # async fn enroll() -> Result<(), mikrotik_gate::GateError> {
//! use mikrotik_gate::russh_transport::observe_host_key;
//! use mikrotik_gate::{SshPolicy, Timeouts};
//!
//! // No user, no password, no read policy: the key exchange only.
//! let key = observe_host_key("192.0.2.1", 22, None, &SshPolicy::Modern, &Timeouts::default())
//!     .await?;
//! // Show this to an operator, who compares it with the device's own; store it as text.
//! let stored: String = key.to_string(); // "ssh-ed25519 SHA256:…"
//! # let _ = stored;
//! # Ok(())
//! # }
//! ```
//!
//! Store the typed form, `key.to_string()`; it also restricts the negotiation to that key
//! type. A bare `SHA256:…` fingerprint is accepted for stores that hold only that. A
//! RouterOS device presents one host key, of its configured type: Ed25519 on new
//! installations, RSA kept on upgraded ones. At each session, parse the stored text with
//! `stored.parse::<HostKey>()?`. A changed key, or a device that no longer offers the pinned
//! key type, fails with [`Recovery::ReEnroll`] before the password is sent (unless
//! `suggests_legacy()`: an RSA pin on a device offering only `ssh-rsa`, `UseLegacy`): pin the
//! new key only after an operator has confirmed it.
//!
//! Where the device shows its own fingerprint: MikroTik's manual documents a read-only
//! `host-key-fingerprint` in `/ip/ssh/print` from RouterOS 7.25 on
//! ([`/ip ssh`](https://manual.mikrotik.com/docs/cli-reference/ip/ssh/)); the operator
//! reads it over a path already trusted, not over the connection being enrolled. The
//! manual does not state the value's form: the operator compares it with the `SHA256:…`
//! the crate reports, and what it means when the two forms differ is not documented. For
//! versions before 7.25 the manual documents no place that shows the fingerprint.
//!
//! # 4. The SSH policy: modern for v7, commonly legacy for v6
//!
//! The crate assumes RouterOS v7 devices negotiate with [`SshPolicy::Modern`], the default. **RouterOS v6
//! devices commonly offer only older key exchanges, MACs and RSA signatures** (SHA-1, CBC,
//! `ssh-rsa`); connect to them with [`SshPolicy::Legacy`], which adds
//! [`ExtraAlgorithm::LEGACY`] after the modern algorithms, once the operator accepts older
//! algorithms for that device. Store the choice per device as text (`"modern"`,
//! `"legacy"`; [`SshPolicy`] parses and writes it). Start with `modern`: when a device needs
//! more, the connection fails with [`TransportError::Negotiation`], whose
//! [`suggests_legacy`](TransportError::suggests_legacy) is `true` and whose recovery is
//! [`Recovery::UseLegacy`]; its text ends "connect with SshPolicy::Legacy", after "the
//! device offers only older algorithms (…)", or, when the device offers other algorithms
//! too, "SshPolicy::Legacy meets the device's offer (older algorithms: …)". A legacy
//! connection is logged at `warn`.
//!
//! # 5. The policy
//!
//! The policy names exactly the menus the application reads. The data menus
//! are [`Menu::INVENTORY`], a fixed list that no later release changes; name it, or the
//! exact menus, never [`Menu::ALL`], which holds the floor menus and grows with the
//! catalogue. Spelled out:
//!
//! ```
//! use mikrotik_gate::{Access, Menu, Policy};
//!
//! let policy = Policy::builder(Access::ReadOnly)
//!     .allow(Menu::SystemIdentity)
//!     .allow(Menu::SystemResource)
//!     .allow(Menu::SystemRouterboard)
//!     .allow(Menu::SystemLicense)
//!     .allow(Menu::Interface)
//!     .allow(Menu::InterfaceEthernet)
//!     .allow(Menu::InterfaceVlan)
//!     .allow(Menu::InterfaceBridge)
//!     .allow(Menu::InterfaceBridgePort)
//!     .allow(Menu::InterfaceBonding)
//!     .allow(Menu::IpAddress)
//!     .allow(Menu::Ipv6Address)
//!     .build()
//!     .expect("read-only, allowable menus");
//! assert!(policy.allows(Menu::Interface));
//! ```
//!
//! A floor menu (`Menu::User`, `Menu::File`, …) fails at `build()`. `Access::ReadWrite`
//! builds, and leads to [`Session::write`], which answers that writing is not implemented
//! yet. The inventory is not free of secrets: `/system/license` holds the licence's
//! `password`, a secret field. More menus are in the catalogue and outside the inventory, for
//! an application that needs them, among them `/radius` and `/snmp/community`, which hold
//! secrets (the RADIUS shared secrets, the SNMP v3 passwords), `/system/ntp/key`, whose keys
//! are shown as configuration, and status menus such as `/log`, `/ip/route` and `/ip/arp`. Secret fields come back as [`Value::Redacted`] unless the
//! policy shows secrets for that menu ([`PolicyBuilder::show_secrets`]).
//!
//! # 6. The password, and connecting
//!
//! The password is taken only as a [`SecretString`], krypto's type, built with
//! `pub fn from_string(s: String) -> Result<SecretString, SecretError>`. It moves the
//! `String` into memory of its own, locked in RAM and kept out of core dumps, and wipes the
//! `String` it took — on every path, the error path included. It fails with a
//! [`SecretError`] (krypto's [`Error`](krypto::Error)) when that memory cannot be had or
//! locked (`LockedMemory`, usually the locked-memory limit `RLIMIT_MEMLOCK`: the secret is
//! then not made, and never placed in ordinary memory instead) or the text is longer than
//! krypto's limit (`Format`). Either is [`Recovery::FixConfig`]: raise the process's
//! locked-memory limit, or store a shorter password. `Display` and `Debug` of a
//! `SecretString` never print the secret: they print `SecretString([REDACTED], len=N)`.
//!
//! Take the password from the application's secret store, or from the environment — read
//! it once into the `String` that `from_string` takes and wipes, and remove the variable —
//! never from the command line, where the process list shows it.
//!
//! ```no_run
//! # #[cfg(feature = "russh-transport")]
//! # async fn connect(policy: mikrotik_gate::Policy, from_store: String)
//! #     -> Result<(), Box<dyn std::error::Error>> {
//! use mikrotik_gate::{ConnectOptions, HostKey, SecretError, SecretString, Session, SshPolicy};
//!
//! let password: SecretString = SecretString::from_string(from_store)?; // Err: SecretError
//! let pin: HostKey = "ssh-ed25519 SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s".parse()?;
//! let options = ConnectOptions::new("192.0.2.1", "reader", password, pin)
//!     .with_ssh_policy("legacy".parse::<SshPolicy>()?); // as stored for this device
//! options.validate()?; // the same checks connect makes, without connecting
//! let mut session = Session::connect(options, policy).await?;
//! println!("RouterOS {}", session.facts().version()); // "7.16.2 (stable)"
//! // … the reads of section 7 …
//! session.close().await?;
//! # let _: Option<SecretError> = None;
//! # Ok(())
//! # }
//! ```
//!
//! `Timeouts` bounds connecting (`connect`, 30 s), each request (`per_request`, 60 s) and
//! the session's life (`total`, 5 minutes). `total` may not exceed `max_total`, the
//! ceiling: 5 minutes by default, settable from 1 to 10 minutes, so a `total` above 5
//! minutes needs `max_total` raised with it. [`ConnectOptions::with_timeouts`] sets them;
//! [`ConnectOptions::with_port`] and [`with_ssh_policy`](ConnectOptions::with_ssh_policy)
//! set the rest. The password is taken by value and wiped after the login; fetch it again
//! for every session.
//!
//! # 7. Reading the data points
//!
//! A read returns [`Reply::Records`] — the menu's records, each an ordered set of fields
//! with the values as the device wrote them (`"1500"` stays a string) and its state as
//! flag letters — or [`Reply::Absent`] when the menu does not exist on the device.
//! [`Reply::rows`] gives the records (none when absent), [`Reply::single`] the one record of
//! a single-record menu. Each block is a function over any session, `Session<T>` with
//! `T: Transport`.
//!
//! **Identity**
//!
//! ```no_run
//! use mikrotik_gate::{GateError, Menu, Session, Transport};
//!
//! async fn hostname<T: Transport>(session: &mut Session<T>) -> Result<Option<String>, GateError> {
//!     let reply = session.read(Menu::SystemIdentity).await?;
//!     Ok(reply.single().and_then(|r| r.text("name")).map(str::to_string))
//! }
//! ```
//!
//! **Model**: the routerboard's, unless the menu is absent (v7 CHR, x86) or says
//! `routerboard: no` (v6 CHR); then the resource's `board-name`.
//!
//! ```no_run
//! use mikrotik_gate::{GateError, Menu, Session, Transport};
//!
//! async fn model<T: Transport>(session: &mut Session<T>) -> Result<Option<String>, GateError> {
//!     let board = session.read(Menu::SystemRouterboard).await?;
//!     if let Some(b) = board.single().filter(|b| b.text("routerboard") != Some("no")) {
//!         return Ok(b.text("model").map(str::to_string));
//!     }
//!     let resource = session.read(Menu::SystemResource).await?;
//!     Ok(resource.single().and_then(|r| r.text("board-name")).map(str::to_string))
//! }
//! ```
//!
//! **Interfaces, with type and state**: `R` running, `X` disabled, `D` dynamic, `S`
//! slave (a bond or bridge member); the device's own legend is in
//! [`Records::flag_legend`]. The crate assumes v6 gives `type` as v7 does.
//!
//! ```no_run
//! use mikrotik_gate::{GateError, Menu, Session, Transport};
//!
//! async fn interfaces<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//!     let reply = session.read(Menu::Interface).await?;
//!     for iface in reply.rows() {
//!         let name = iface.text("name").unwrap_or("");
//!         let kind = iface.text("type").unwrap_or(""); // "ether", "vlan", "bridge", …
//!         let (running, disabled) = (iface.has_flag('R'), iface.has_flag('X'));
//!         println!("{name} {kind} running={running} disabled={disabled}");
//!     }
//!     Ok(())
//! }
//! ```
//!
//! **Ethernet ports**: the names in `/interface/ethernet`; `default-name` keeps the
//! factory name when a port is renamed.
//!
//! ```no_run
//! use mikrotik_gate::{GateError, Menu, Session, Transport};
//!
//! async fn ports<T: Transport>(session: &mut Session<T>) -> Result<Vec<(String, String)>, GateError> {
//!     let reply = session.read(Menu::InterfaceEthernet).await?;
//!     Ok(reply
//!         .rows()
//!         .iter()
//!         .map(|p| (p.text("name").unwrap_or("").into(), p.text("default-name").unwrap_or("").into()))
//!         .collect())
//! }
//! ```
//!
//! **VLANs**: the id and the parent interface.
//!
//! ```no_run
//! use mikrotik_gate::{GateError, Menu, Session, Transport};
//!
//! async fn vlans<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//!     let reply = session.read(Menu::InterfaceVlan).await?;
//!     for vlan in reply.rows() {
//!         let (name, id, parent) = (vlan.text("name"), vlan.text("vlan-id"), vlan.text("interface"));
//!         println!("{name:?} {id:?} on {parent:?}");
//!     }
//!     Ok(())
//! }
//! ```
//!
//! **Bridges and bridge ports**: each port's `bridge`, `interface`, `pvid` and `hw`; flag
//! `I` inactive, `H` hardware-offloaded.
//!
//! ```no_run
//! use mikrotik_gate::{GateError, Menu, Session, Transport};
//!
//! async fn bridges<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//!     let bridges = session.read(Menu::InterfaceBridge).await?;
//!     let ports = session.read(Menu::InterfaceBridgePort).await?;
//!     for bridge in bridges.rows() {
//!         println!("bridge {:?}", bridge.text("name"));
//!     }
//!     for port in ports.rows() {
//!         let (bridge, member) = (port.text("bridge"), port.text("interface"));
//!         let (pvid, offloaded) = (port.text("pvid"), port.text("hw") == Some("yes"));
//!         println!("{member:?} in {bridge:?} pvid {pvid:?} hw {offloaded}");
//!     }
//!     Ok(())
//! }
//! ```
//!
//! **Bonding**: the members are in `slaves`, as the device prints them — the crate assumes
//! names separated by commas, `ether2,ether3`, empty for a bond without members — and the
//! mode in `mode` (`802.3ad`, `active-backup`, …).
//!
//! ```no_run
//! use mikrotik_gate::{GateError, Menu, Session, Transport};
//!
//! async fn bonds<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//!     let reply = session.read(Menu::InterfaceBonding).await?;
//!     for bond in reply.rows() {
//!         let members: Vec<&str> =
//!             bond.text("slaves").unwrap_or("").split(',').filter(|m| !m.is_empty()).collect();
//!         println!("{:?} mode {:?} members {members:?}", bond.text("name"), bond.text("mode"));
//!     }
//!     Ok(())
//! }
//! ```
//!
//! **IPv4 and IPv6 addresses**: `interface` is where the address is configured;
//! `actual-interface` is the bridge when that interface is a bridge port. `/ipv6/address`
//! is [`Reply::Absent`] on a v6 device without the IPv6 package; `rows()` is then empty.
//!
//! ```no_run
//! use mikrotik_gate::{GateError, Menu, Session, Transport};
//!
//! async fn addresses<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//!     for menu in [Menu::IpAddress, Menu::Ipv6Address] {
//!         let reply = session.read(menu).await?;
//!         if reply.is_absent() {
//!             continue; // no IPv6 on this device
//!         }
//!         for a in reply.rows() {
//!             let (address, on) = (a.text("address"), a.text("interface"));
//!             println!("{address:?} on {on:?} (actual {:?})", a.text("actual-interface"));
//!         }
//!     }
//!     Ok(())
//! }
//! ```
//!
//! **Licence**: `software-id` and `nlevel` on hardware and x86, `system-id` and `level`
//! on CHR. Its `password` is redacted.
//!
//! ```no_run
//! use mikrotik_gate::{GateError, Menu, Session, Transport};
//!
//! async fn licence<T: Transport>(session: &mut Session<T>) -> Result<Option<String>, GateError> {
//!     let reply = session.read(Menu::SystemLicense).await?;
//!     let licence = reply.single();
//!     Ok(licence.and_then(|l| l.text("nlevel").or(l.text("level"))).map(str::to_string))
//! }
//! ```
//!
//! # 8. Lifecycle
//!
//! A session lives for one task: no keepalive, no retry, no reconnect. It is `Send` (run
//! it in a task of its own) and used through `&mut self`, one request at a time. Close it
//! with [`Session::close`] — also after an error: it is safe on a session whose connection
//! has ended, sends a disconnect if the connection is still there, and returns `Ok(())`. A
//! dropped session ends its connection too. A reconnect needs the password again.
//! [`GateError::recovery`] says from the error alone whether the session is still usable
//! ([`Recovery::Retry`]) or a new one is needed ([`Recovery::Reconnect`], or
//! [`Recovery::ReconnectLater`] when the device was not reached or is short of resources). [`Session::is_closed`]
//! says only whether the connection has ended or the lifetime passed: after
//! `Transport(Io)` on a live connection, or `Transport(Closed)` without `session_ended`, it
//! may still be `false` while `recovery()` says `Reconnect`. Follow `recovery()`.
//!
//! # 9. Errors and what to do
//!
//! Every error's `Display` ends with what to do, after its last ` — `: log
//! `error.to_string()`. [`GateError::recovery`] gives the same answer as a value, and
//! [`Recovery`]'s own `Display` a short text for an operator; [`ConfigError::recovery`] is
//! always `FixConfig`. [`Recovery`], like the other error enums, is `#[non_exhaustive]`:
//! treat a wildcard arm as [`Recovery::Report`].
//!
//! | Error | `recovery()` | What to do |
//! |---|---|---|
//! | `Transport(HostKey)` without `certificate`; `Transport(Negotiation)` of kind `HostKey` under a typed pin, unless `suggests_legacy()` | `ReEnroll` | not the pinned key: re-enroll only after an operator has confirmed it on the device |
//! | `Transport(Negotiation)` with `suggests_legacy()` | `UseLegacy` | store `SshPolicy::Legacy` for the device, if the operator accepts older algorithms |
//! | `Transport(AuthRejected)`; `Device` of kind `NotEnoughPermissions` | `FixAccount` | fix the account: user, password, no SSH key, a group with the `ssh` and `read` policies, `test` for ping, `reboot` for rebooting, and `write` for the other actions |
//! | `Transport(InvalidOptions)`; `Transport(Refused)` without `resource_shortage`; `Transport(HostKey)` or `Transport(UnusableHostKey)` with `certificate`; `Transport(Negotiation)` of kind `HostKey` from the enrollment probe under a key type, unless `suggests_legacy()`; `Policy(_)`; `WriteNotImplemented`; `ConfigError`; `SecretError` | `FixConfig` | fix the stored settings, the device's SSH service or host-key setting, the policy in code, or the process's locked-memory limit |
//! | `Transport(Io)` with `connecting`; `Timeout` of `ssh-connect`; `Transport(Refused)` with `resource_shortage` | `ReconnectLater` | the device was not reached, or is short of resources: try again later, backing off — seconds at first, longer each time up to a cap, never a tight loop |
//! | `Transport(Io)` without `connecting`; `Transport(Closed)`; `Timeout` of `session-ttl`; `Timeout` of `request` with no menu (the version read at open); `Timeout` of `action` (the action may or may not have been done: find out on the new session); `Timeout` of any other tag, from a consumer's transport | `Reconnect` | open a new session, with a fresh password |
//! | `Timeout` of `request` with a menu | `Retry` | the session is usable: retry the read, while `is_closed()` is `false` |
//! | `Protocol(_)`; `Device` of kind `BadCommand`, `SyntaxError`, `ExpectedEnd` or `Prompted`; `Transport(UnusableHostKey)` without `certificate`; any other `Negotiation`; a variant a later release adds | `Report` | report the error text — it holds no values — with the device's version |
//!
//! `Retry` holds only while the session is open; once [`Session::is_closed`] is `true`,
//! open a new one. `Reconnect` may follow at once. `ReconnectLater` waits: a first wait
//! of seconds, longer each time up to a cap of minutes, never a tight loop.
//!
//! ```
//! use mikrotik_gate::{GateError, Recovery};
//!
//! fn act(error: &GateError) {
//!     match error.recovery() {
//!         Recovery::Retry => { /* the session is usable: retry the read */ }
//!         Recovery::Reconnect => { /* a new session, with a fresh password */ }
//!         Recovery::ReconnectLater => { /* the same, after a wait that grows to a cap */ }
//!         Recovery::UseLegacy => { /* store "legacy" for the device, if the operator agrees */ }
//!         Recovery::ReEnroll => { /* stop; an operator confirms the new key first */ }
//!         Recovery::FixConfig | Recovery::FixAccount => { /* tell the operator */ }
//!         _ => { /* Recovery::Report, and any case a later release adds */ }
//!     }
//!     eprintln!("{error}"); // ends with what to do
//!     eprintln!("{}", error.recovery()); // the short text
//! }
//! # let _ = act;
//! ```
//!
//! # Features
//!
//! - `russh-transport` (off by default): the `russh_transport` module, the real SSH
//!   transport, over russh and tokio, and `Session::connect`. Without it the crate
//!   builds without either: the catalogue, the policy, the parser and redaction, and the
//!   session over a transport of the consumer's.

// The links of the crate documentation, to this release's tag in the repository.
#![doc = concat!(
    "\n\n[api]: ", env!("CARGO_PKG_REPOSITORY"), "/blob/", env!("CARGO_PKG_VERSION"), "/docs/API.md",
    "\n[usage]: ", env!("CARGO_PKG_REPOSITORY"), "/blob/", env!("CARGO_PKG_VERSION"), "/docs/Usage.md",
    "\n[embed]: ", env!("CARGO_PKG_REPOSITORY"), "/blob/", env!("CARGO_PKG_VERSION"), "/examples/embed.rs",
)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
// On docs.rs (`--cfg docsrs`), each feature-gated item shows the feature it needs.
#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod catalogue;
pub mod error;
mod parse;
pub mod policy;
pub mod redact;
pub mod reply;
#[cfg(feature = "russh-transport")]
pub mod russh_transport;
pub mod session;
pub mod transport;
mod wire;

// The code blocks of the README and the guide are doctests, so a block that no longer
// compiles fails `cargo test --doc`. The guide's blocks connect, so they need the transport.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

#[cfg(all(doctest, feature = "russh-transport"))]
#[doc = include_str!("../docs/Usage.md")]
struct UsageDoctests;

/// The crate version, for consumers that surface component versions. Which floor,
/// catalogue and sensitive-field list it carries is in `CHANGELOG.md`; the policy in
/// force can be read back through [`Policy::describe`]. Mirrors `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub use catalogue::{Branch, Menu, MenuClass, Shape};
pub use error::{
    ConfigError, DeviceError, DeviceErrorKind, Dropped, GateError, NegotiationKind, PolicyError,
    ProtocolError, Recovery, TimeoutError, TransportError,
};
/// The error of [`SecretString::from_string`], re-exported from `krypto`:
/// `mikrotik_gate::SecretError`.
#[doc(no_inline)]
pub use krypto::Error as SecretError;
/// The password's type, re-exported from `krypto` so an application uses the same type
/// without naming `krypto` as a dependency of its own: `mikrotik_gate::SecretString`.
#[doc(no_inline)]
pub use krypto::SecretString;
pub use policy::{Access, Decision, Named, Policy, PolicyBuilder};
pub use redact::{
    REDACTED, SECRET_HINTS, SENSITIVE_FIELDS, SensitiveField, is_sensitive, suggests_secret,
};
pub use reply::{Absence, Field, Flag, Record, Records, Reply, Value};
pub use session::{
    Address, AddressRange, Authorized, BandwidthDirection, BandwidthDuration, BandwidthProtocol,
    Class, Count, DiagnosticDuration, Facts, MacAddress, Operation, Request, Session, Stream,
    StreamDuration, StreamEnd, StreamLimits, StreamRecords, Target, Url, VERSION_COMMAND,
};
pub use transport::{
    Command, ConnectOptions, ExtraAlgorithm, HostKey, HostKeyType, MAX_OUTPUT_BYTES, Output,
    OutputEnd, SshPolicy, StreamOutput, StreamOutputEnd, TERMINAL_SUFFIX, Timeouts, Transport,
};

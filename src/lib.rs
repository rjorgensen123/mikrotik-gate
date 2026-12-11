// SPDX-License-Identifier: MIT OR Apache-2.0
//! mikrotik-gate — reads configuration and state from MikroTik RouterOS v6 and v7 over
//! SSH, through a policy the consuming program cannot get around.
//!
//! **0.1.0-rc1 is the first release candidate, and it is not ready for production.**
//!
//! This page is the integration guide: everything an application needs to read a device.
//! The full contract — every type, every error, every guarantee — is
//! [`docs/API.md`](https://github.com/rjorgensen123/mikrotik-gate/blob/main/docs/API.md);
//! the longer guide is
//! [`docs/Usage.md`](https://github.com/rjorgensen123/mikrotik-gate/blob/main/docs/Usage.md),
//! and [`examples/embed.rs`](https://github.com/rjorgensen123/mikrotik-gate/blob/main/examples/embed.rs)
//! is a service-style program built the way this page describes.
//!
//! # What it guarantees
//!
//! - **Default-deny.** A menu is read only if the [`Policy`] names it, or a [`Branch`] it
//!   lies in. [`Policy::deny_all`] reads nothing.
//! - **An absolute floor.** The device's accounts, files and backups, scripts and the
//!   scheduler are refused under every policy; a policy that names one fails to build.
//! - **Nothing is sent before the policy has said yes**, and no free text reaches the
//!   device: a request is a [`Menu`] and an [`Operation`], and the crate builds the command.
//! - **Fail-closed.** Output the strict parser cannot read is an error, never a partial or
//!   guessed reply. No error carries device text the parser did not accept; a protocol error
//!   carries only the masked shape of what it could not read, which holds no values.
//! - **Secrets redacted** by the crate's own list, [`SENSITIVE_FIELDS`], unless the policy
//!   shows them for that one menu.
//! - **No model layer.** A [`Reply`] holds the menu's records as the device gave them.
//! - **The password is only a [`SecretString`]**, wiped after the login. russh holds its
//!   own copy while it logs in, outside the crate's reach.
//!
//! # 1. Dependency
//!
//! ```toml
//! [dependencies]
//! mikrotik-gate = { version = "0.1.0-rc1", features = ["russh-transport"] }
//! tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
//! ```
//!
//! The feature `russh-transport` is the SSH transport; without it the crate builds the
//! policy, the parser and redaction alone. Any tokio runtime works: `rt-multi-thread` for
//! `#[tokio::main]`'s default multi-thread runtime, or `rt` alone for
//! `#[tokio::main(flavor = "current_thread")]`. [`SecretString`] and its error,
//! [`SecretError`], are re-exported: no `krypto` line is needed.
//!
//! # 2. The steps
//!
//! 1. Give the application a RouterOS account whose group has the `ssh` and `read`
//!    policies, and no SSH key assigned to the account (RouterOS then refuses its
//!    password). The user name may not hold `+`.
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
//! key type, fails with [`Recovery::ReEnroll`] before the password is sent: pin the new key
//! only after an operator has confirmed it.
//!
//! # 4. The SSH policy: modern for v7, commonly legacy for v6
//!
//! RouterOS v7 devices negotiate with [`SshPolicy::Modern`], the default. **RouterOS v6
//! devices commonly offer only older key exchanges, MACs and RSA signatures** (SHA-1, CBC,
//! `ssh-rsa`); connect to them with [`SshPolicy::Legacy`], which adds
//! [`ExtraAlgorithm::LEGACY`] after the modern algorithms, once the operator accepts older
//! algorithms for that device. Store the choice per device as text (`"modern"`,
//! `"legacy"`; [`SshPolicy`] parses and writes it). Start with `modern`: when a device needs
//! more, the connection fails with [`TransportError::Negotiation`], whose
//! [`suggests_legacy`](TransportError::suggests_legacy) is `true` and whose recovery is
//! [`Recovery::UseLegacy`]; its text says "the device offers only older algorithms (…);
//! connect with SshPolicy::Legacy". A legacy connection is logged at `warn`.
//!
//! # 5. The policy
//!
//! The policy names exactly the menus the application reads. The menus of 0.1.0:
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
//! `Access::ReadWrite`, or a floor menu (`Menu::User`, `Menu::File`, …), fails at
//! `build()`. `/radius`, `/snmp/community` and `/system/ntp/key` are in the catalogue as
//! well. Secret fields come back as [`Value::Redacted`] unless the policy shows secrets
//! for that menu ([`PolicyBuilder::show_secrets`]).
//!
//! # 6. The password, and connecting
//!
//! The password is taken only as a [`SecretString`]. [`SecretString::from_string`] moves the
//! `String` into memory of its own, locked in RAM and kept out of core dumps, and wipes the
//! `String` it took — on every path, the error path included. It fails with a
//! [`SecretError`] when that memory cannot be had or locked (`LockedMemory`, usually the
//! locked-memory limit `RLIMIT_MEMLOCK`: the secret is then not made, and never placed in
//! ordinary memory instead, so raise the process's limit) or the text is longer than
//! krypto's limit (`Format`). `Display` and `Debug` of a `SecretString` never print the
//! secret: they print `SecretString([REDACTED], len=N)`.
//!
//! ```no_run
//! # #[cfg(feature = "russh-transport")]
//! # async fn connect(policy: mikrotik_gate::Policy, from_store: String)
//! #     -> Result<(), Box<dyn std::error::Error>> {
//! use mikrotik_gate::{ConnectOptions, HostKey, SecretError, SecretString, Session, SshPolicy};
//!
//! let password: SecretString = SecretString::from_string(from_store)?; // Err: SecretError
//! let pin: HostKey = "ssh-ed25519 SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s".parse()?;
//! let mut options = ConnectOptions::new("192.0.2.1", "reader", password, pin);
//! options.ssh_policy = "legacy".parse::<SshPolicy>()?; // as stored for this device
//! let mut session = Session::connect(options, policy).await?;
//! println!("RouterOS {}", session.facts().version()); // "7.16.2 (stable)"
//! // … the reads of section 7 …
//! session.close().await?;
//! # let _: Option<SecretError> = None;
//! # Ok(())
//! # }
//! ```
//!
//! [`ConnectOptions::timeouts`] bounds connecting (30 s), each request (60 s) and the
//! session's life (5 minutes, at most 10). The password is taken by value and wiped after
//! the login; fetch it again for every session.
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
//! [`Records::flag_legend`].
//!
//! ```no_run
//! use mikrotik_gate::{GateError, Menu, Session, Transport};
//!
//! async fn interfaces<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//!     let reply = session.read(Menu::Interface).await?;
//!     for iface in reply.rows() {
//!         let name = iface.text("name").unwrap_or("");
//!         let kind = iface.text("type").unwrap_or(""); // "ether", "bond", "vlan", "bridge", …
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
//! **Bonding**: the members are in `slaves`, as the device prints them — names separated
//! by commas, `ether2,ether3`, empty for a bond without members — and the mode in `mode`
//! (`802.3ad`, `active-backup`, …).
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
//! with [`Session::close`]; a dropped session ends its connection too. A reconnect needs the
//! password again. [`GateError::recovery`] says from the error alone whether the session is
//! still usable ([`Recovery::Retry`]) or a new one is needed ([`Recovery::Reconnect`]);
//! [`Session::is_closed`] says the same of the session.
//!
//! # 9. Errors and what to do
//!
//! Every error's `Display` ends with what to do, after ` — `: log `error.to_string()`.
//! [`GateError::recovery`] gives the same answer as a value; [`ConfigError::recovery`] is
//! always `FixConfig`. [`Recovery`], like the other error enums, is `#[non_exhaustive]`:
//! treat a wildcard arm as [`Recovery::Report`].
//!
//! | Error | `recovery()` | What to do |
//! |---|---|---|
//! | `Transport(HostKey)`; `Transport(Negotiation)` of kind `HostKey` under a typed pin, unless `suggests_legacy()` | `ReEnroll` | not the pinned key: re-enroll only after an operator has confirmed it on the device |
//! | `Transport(Negotiation)` with `suggests_legacy()` | `UseLegacy` | store `SshPolicy::Legacy` for the device, if the operator accepts older algorithms |
//! | `Transport(AuthRejected)`; `Device` of kind `NotEnoughPermissions` | `FixAccount` | fix the account: user, password, no SSH key, a group with the `ssh` and `read` policies |
//! | `Transport(InvalidOptions)`; `Transport(Refused)`; `Policy(_)`; `ConfigError` | `FixConfig` | fix the stored settings, the device's SSH service, or the policy in code |
//! | `Transport(Io)`; `Transport(Closed)` with `session_ended`; `Timeout` of `ssh-connect` or `session-ttl`; `Timeout` of `request` with no menu (the version read at open) | `Reconnect` | open a new session, with a fresh password; later if the device was unreachable |
//! | `Timeout` of `request` with a menu; `Transport(Closed)` without `session_ended` | `Retry` | the session is usable: retry the read |
//! | `Protocol(_)`; `Device` of kind `BadCommand`, `SyntaxError` or `ExpectedEnd`; any other `Negotiation`; a variant a later release adds | `Report` | report the error text — it holds no values — with the device's version |
//!
//! ```
//! use mikrotik_gate::{GateError, Recovery};
//!
//! fn act(error: &GateError) {
//!     match error.recovery() {
//!         Recovery::Retry => { /* the session is usable: retry the read */ }
//!         Recovery::Reconnect => { /* a new session, with a fresh password */ }
//!         Recovery::UseLegacy => { /* store "legacy" for the device, if the operator agrees */ }
//!         Recovery::ReEnroll => { /* stop; an operator confirms the new key first */ }
//!         Recovery::FixConfig | Recovery::FixAccount => { /* tell the operator */ }
//!         _ => { /* Recovery::Report, and any case a later release adds */ }
//!     }
//!     eprintln!("{error}"); // ends with what to do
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

#![forbid(unsafe_code)]
#![deny(missing_docs)]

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
pub use policy::{Access, Decision, Policy, PolicyBuilder};
pub use redact::{
    REDACTED, SECRET_HINTS, SENSITIVE_FIELDS, SensitiveField, is_sensitive, suggests_secret,
};
pub use reply::{Field, Flag, Record, Records, Reply, Value};
pub use session::{Authorized, Facts, Operation, Request, Session, VERSION_COMMAND};
pub use transport::{
    Command, ConnectOptions, ExtraAlgorithm, HostKey, HostKeyType, MAX_OUTPUT_BYTES, Output,
    OutputEnd, SshPolicy, TERMINAL_SUFFIX, Timeouts, Transport,
};

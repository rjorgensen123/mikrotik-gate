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
//! [`docs/Usage.md`](https://github.com/rjorgensen123/mikrotik-gate/blob/main/docs/Usage.md).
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
//!   guessed reply, and no error carries device text the parser did not accept.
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
//! policy, the parser and redaction alone. [`SecretString`] is re-exported: no `krypto`
//! line is needed.
//!
//! # 2. The steps
//!
//! 1. Give the application a RouterOS account whose group has the `ssh` and `read`
//!    policies, and no SSH key on the account (RouterOS then refuses its password).
//!    The user name may not hold `+`.
//! 2. Enroll each device once: read its host key with no credential, have an operator
//!    confirm it, store it with the device (step 3).
//! 3. Store per device: host, user, the pin (`HostKey` as text), the SSH policy
//!    (`modern` or `legacy`, step 4). The password stays in the application's secret store.
//! 4. Build the policy once, in code (step 5).
//! 5. Per task: fetch the password, connect, read the menus, close (steps 6–8).
//! 6. Log every error with `to_string()`: each one ends with what to do (step 9).
//!
//! # 3. Enrollment and the pin
//!
//! ```no_run
//! # #[cfg(feature = "russh-transport")]
//! # async fn enroll() -> Result<(), mikrotik_gate::GateError> {
//! use mikrotik_gate::russh_transport::observe_host_key;
//! use mikrotik_gate::{SshPolicy, Timeouts};
//!
//! // No user, no password, no policy: the key exchange only.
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
//! `stored.parse::<HostKey>()?`. A changed key fails as
//! [`TransportError::HostKey`] before the password is sent; pin the new key only after an
//! operator has confirmed it.
//!
//! # 4. The SSH policy: modern for v7, commonly legacy for v6
//!
//! RouterOS v7 devices negotiate with [`SshPolicy::Modern`], the default. **RouterOS v6
//! devices commonly offer only older key exchanges and MACs** (SHA-1, CBC); connect to
//! them with [`SshPolicy::Legacy`], which adds [`ExtraAlgorithm::LEGACY`] after the modern
//! algorithms, once the operator accepts older algorithms for that device. Store the
//! choice per device as text (`"modern"`, `"legacy"`; [`SshPolicy`] parses and writes
//! it). Start with `modern`: when a device needs more, the connection fails with
//! [`TransportError::Negotiation`], whose text says "the device offers only older
//! algorithms (…); connect with SshPolicy::Legacy". A legacy connection is logged at
//! `warn`.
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
//! # 6. Connect
//!
//! ```no_run
//! # #[cfg(feature = "russh-transport")]
//! # async fn connect(policy: mikrotik_gate::Policy, password: mikrotik_gate::SecretString)
//! #     -> Result<(), Box<dyn std::error::Error>> {
//! use mikrotik_gate::{ConnectOptions, HostKey, Session, SshPolicy};
//!
//! let pin: HostKey = "ssh-ed25519 SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s".parse()?;
//! let mut options = ConnectOptions::new("192.0.2.1", "reader", password, pin);
//! options.ssh_policy = "legacy".parse::<SshPolicy>()?; // as stored for this device
//! let mut session = Session::connect(options, policy).await?;
//! println!("RouterOS {}", session.facts().version()); // "7.16.2 (stable)"
//! // … the reads of step 7 …
//! session.close().await?;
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
//! flag letters — or [`Reply::Absent`] when the menu does not exist on the device. The
//! blocks below run inside a function holding `session: &mut Session<T>`.
//!
//! **Identity**
//!
//! ```no_run
//! # use mikrotik_gate::{GateError, Menu, Session, Transport};
//! # async fn f<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//! let reply = session.read(Menu::SystemIdentity).await?;
//! let hostname = reply.records().and_then(|r| r.records().first()).and_then(|r| r.text("name"));
//! # let _ = hostname; Ok(()) }
//! ```
//!
//! **Model**: the routerboard's, unless the menu is absent (v7 CHR, x86) or says
//! `routerboard: no` (v6 CHR); then the resource's `board-name`.
//!
//! ```no_run
//! # use mikrotik_gate::{GateError, Menu, Session, Transport};
//! # async fn f<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//! let board = session.read(Menu::SystemRouterboard).await?;
//! let model = match board.records().and_then(|r| r.records().first()) {
//!     Some(b) if b.text("routerboard") != Some("no") => b.text("model").map(str::to_string),
//!     _ => {
//!         let resource = session.read(Menu::SystemResource).await?;
//!         let first = resource.records().and_then(|r| r.records().first());
//!         first.and_then(|r| r.text("board-name")).map(str::to_string)
//!     }
//! };
//! # let _ = model; Ok(()) }
//! ```
//!
//! **Interfaces, with type and state**: `R` running, `X` disabled, `D` dynamic, `S`
//! slave (a bond or bridge member); the device's own legend is in
//! [`Records::flag_legend`].
//!
//! ```no_run
//! # use mikrotik_gate::{GateError, Menu, Session, Transport};
//! # async fn f<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//! let reply = session.read(Menu::Interface).await?;
//! for iface in reply.records().map(|r| r.records()).unwrap_or_default() {
//!     let name = iface.text("name").unwrap_or("");
//!     let kind = iface.text("type").unwrap_or(""); // "ether", "bond", "vlan", "bridge", …
//!     let running = iface.has_flag('R');
//!     let disabled = iface.has_flag('X');
//! #   let _ = (name, kind, running, disabled);
//! }
//! # Ok(()) }
//! ```
//!
//! **Ethernet ports**: the names in `/interface/ethernet`; `default-name` keeps the
//! factory name when a port is renamed.
//!
//! ```no_run
//! # use mikrotik_gate::{GateError, Menu, Session, Transport};
//! # async fn f<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//! let reply = session.read(Menu::InterfaceEthernet).await?;
//! let ports: Vec<(String, String)> = reply.records().map(|r| r.records()).unwrap_or_default()
//!     .iter()
//!     .map(|p| (p.text("name").unwrap_or("").into(), p.text("default-name").unwrap_or("").into()))
//!     .collect();
//! # let _ = ports; Ok(()) }
//! ```
//!
//! **VLANs**: the id and the parent interface.
//!
//! ```no_run
//! # use mikrotik_gate::{GateError, Menu, Session, Transport};
//! # async fn f<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//! let reply = session.read(Menu::InterfaceVlan).await?;
//! for vlan in reply.records().map(|r| r.records()).unwrap_or_default() {
//!     let (name, id, parent) = (vlan.text("name"), vlan.text("vlan-id"), vlan.text("interface"));
//! #   let _ = (name, id, parent);
//! }
//! # Ok(()) }
//! ```
//!
//! **Bridges and bridge ports**: each port's `bridge`, `interface`, `pvid` and `hw`; flag
//! `I` inactive, `H` hardware-offloaded.
//!
//! ```no_run
//! # use mikrotik_gate::{GateError, Menu, Session, Transport};
//! # async fn f<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//! let bridges = session.read(Menu::InterfaceBridge).await?;
//! let ports = session.read(Menu::InterfaceBridgePort).await?;
//! for port in ports.records().map(|r| r.records()).unwrap_or_default() {
//!     let (bridge, member) = (port.text("bridge"), port.text("interface"));
//!     let (pvid, offloaded) = (port.text("pvid"), port.text("hw") == Some("yes"));
//! #   let _ = (bridge, member, pvid, offloaded);
//! }
//! # let _ = bridges; Ok(()) }
//! ```
//!
//! **Bonding**: the members are in `slaves`, as the device prints them — names separated
//! by commas, `ether2,ether3` — and the mode in `mode` (`802.3ad`, `active-backup`, …).
//!
//! ```no_run
//! # use mikrotik_gate::{GateError, Menu, Session, Transport};
//! # async fn f<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//! let reply = session.read(Menu::InterfaceBonding).await?;
//! for bond in reply.records().map(|r| r.records()).unwrap_or_default() {
//!     let members: Vec<&str> = bond.text("slaves").unwrap_or("").split(',').collect();
//!     let mode = bond.text("mode");
//! #   let _ = (members, mode);
//! }
//! # Ok(()) }
//! ```
//!
//! **IPv4 and IPv6 addresses**: `interface` is where the address is configured;
//! `actual-interface` is the bridge when that interface is a bridge port. `/ipv6/address`
//! is [`Reply::Absent`] on a v6 device without the IPv6 package.
//!
//! ```no_run
//! # use mikrotik_gate::{GateError, Menu, Reply, Session, Transport};
//! # async fn f<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//! for menu in [Menu::IpAddress, Menu::Ipv6Address] {
//!     match session.read(menu).await? {
//!         Reply::Records(records) => {
//!             for a in records.records() {
//!                 let (address, on) = (a.text("address"), a.text("interface"));
//!                 let actual = a.text("actual-interface");
//! #               let _ = (address, on, actual);
//!             }
//!         }
//!         Reply::Absent(_) => {} // no IPv6 on this device
//!         _ => {}
//!     }
//! }
//! # Ok(()) }
//! ```
//!
//! **Licence**: `software-id` and `nlevel` on hardware and x86, `system-id` and `level`
//! on CHR. Its `password` is redacted.
//!
//! ```no_run
//! # use mikrotik_gate::{GateError, Menu, Session, Transport};
//! # async fn f<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
//! let reply = session.read(Menu::SystemLicense).await?;
//! let licence = reply.records().and_then(|r| r.records().first());
//! let level = licence.and_then(|l| l.text("nlevel").or(l.text("level")));
//! # let _ = level; Ok(()) }
//! ```
//!
//! # 8. Lifecycle
//!
//! A session lives for one task: no keepalive, no retry, no reconnect. It is `Send` (run
//! it in a task of its own) and used through `&mut self`, one request at a time. After an
//! error, [`Session::is_closed`] says whether it can still be used. Close it with
//! [`Session::close`]; a dropped session ends its connection too. A reconnect needs the
//! password again.
//!
//! # 9. Errors and what to do
//!
//! Every error's `Display` ends with what to do, after ` — `; log `error.to_string()`.
//!
//! | Error | Session | Action |
//! |---|---|---|
//! | `Transport(HostKey)` | not opened | not the pinned device, or someone in between: pin the new key only after an operator confirms it |
//! | `Transport(AuthRejected)` | not opened | check user and password; no `+` in the user name; no SSH key on the account |
//! | `Transport(Negotiation)` | not opened | "offers only older algorithms": store `legacy` for the device if the operator accepts it |
//! | `Transport(InvalidOptions)`, [`ConfigError`] | not opened | fix the stored settings |
//! | `Transport(Io)`, `Timeout("ssh-connect")` | not opened | unreachable: retry later |
//! | `Policy(_)` | usable | a programming error: the policy does not allow the read |
//! | `Device(_)` | usable | `NotEnoughPermissions`: the group needs `ssh` and `read`; `BadCommand`: the RouterOS version lacks the menu |
//! | `Protocol(_)` | usable | the output form was not understood: report the error text, which holds a masked shape and no values |
//! | `Timeout("request")` | usable | retry, or raise `per_request` |
//! | `Timeout("session-ttl")`, `Transport(Closed)` with `is_closed()` | ended | open a new session |
//! | `Transport(Closed)` without `is_closed()`, `Transport(Refused)` | usable | retry the read; check the device's SSH settings |
//!
//! The same errors can come from `connect`, whose version read can fail like a read; then
//! no session was opened.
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
    ConfigError, DeviceError, DeviceErrorKind, Dropped, GateError, PolicyError, ProtocolError,
    TimeoutError, TransportError,
};
/// The password's type, re-exported from `krypto` so an application uses the same type
/// without naming `krypto` as a dependency of its own: `mikrotik_gate::SecretString`.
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

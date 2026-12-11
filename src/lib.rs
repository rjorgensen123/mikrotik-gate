// SPDX-License-Identifier: MIT OR Apache-2.0
//! mikrotik-gate — reads configuration and state from MikroTik RouterOS v6 and v7
//! through a policy the consuming program cannot get around.
//!
//! The consumer builds a [`Policy`] in its own source, from typed catalogue values, and
//! hands it to the [`Session`] when it opens it. From then on, no request the consumer's
//! code can construct reaches the device unless the policy already allowed it:
//!
//! - **Default-deny.** A menu is read only if the policy names it, or a branch it lies
//!   in. [`Policy::deny_all`] reads nothing.
//! - **An absolute floor.** The device's accounts, files and backups, scripts and the
//!   scheduler are refused under every policy; a policy that names one fails to build.
//! - **No free text to the device.** A request is a [`Menu`] and an [`Operation`], both
//!   typed; the crate builds the one command it sends.
//! - **Fail-closed.** Output the strict parser cannot read is an error, never a partial
//!   or guessed reply, and no error carries device text the parser did not accept.
//! - **Secrets redacted.** The crate's own list, [`SENSITIVE_FIELDS`], is applied to
//!   every reply, unless the policy shows secrets for that menu.
//! - **No model layer.** A [`Reply`] holds the menu's records as the device gave them.
//!
//! The device password is taken only as a [`krypto::SecretString`]. The SSH layer needs
//! it as text for the login: with the `russh-transport` feature one transient copy is
//! made there and wiped after use, and russh holds its own while it logs in — a copy
//! outside the crate's reach.
//!
//! The guide is `docs/Usage.md` in the repository; the contract is `docs/API.md`.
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
/// The `krypto` crate the password type comes from, re-exported so an application uses the
/// same `SecretString` without naming `krypto` as a dependency of its own:
/// `mikrotik_gate::krypto::SecretString`.
pub use krypto;
pub use policy::{Access, Decision, Policy, PolicyBuilder};
pub use redact::{
    REDACTED, SECRET_HINTS, SENSITIVE_FIELDS, SensitiveField, is_sensitive, suggests_secret,
};
pub use reply::{Field, Flag, Record, Records, Reply, Value};
pub use session::{Authorized, Facts, Operation, Request, Session, VERSION_COMMAND};
pub use transport::{
    Command, ConnectOptions, ExtraAlgorithm, HostKey, HostKeyType, MAX_OUTPUT_BYTES, Output,
    OutputEnd, TERMINAL_SUFFIX, Timeouts, Transport,
};

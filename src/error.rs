// SPDX-License-Identifier: MIT OR Apache-2.0
//! The error model: five cases a consumer can tell apart without parsing text.
//!
//! | Case | Meaning | What the device saw |
//! |---|---|---|
//! | [`GateError::Policy`] | The policy refused the request, or a policy could not be built | Nothing |
//! | [`GateError::Transport`] | The network, SSH, negotiation, the login or the host key failed, or the options were refused | Possibly a connection, never a command |
//! | [`GateError::Device`] | The device refused or failed the command, in an error form the crate recognises | The command |
//! | [`GateError::Protocol`] | The device's output could not be read with certainty | The command |
//! | [`GateError::Timeout`] | A time limit ran out | Possibly the command |
//!
//! An absent menu is not an error: it is a [`Reply`](crate::Reply).
//!
//! **No error carries device text the strict parser has not accepted.** A device or
//! protocol error, and a timeout, may carry complete records the parser accepted,
//! redacted under the session's policy as a reply is; a device error carries the
//! device's message only where the crate recognised its form, made printable. Anything
//! else is dropped, and the error says only how much and where ([`Dropped`]).

use std::fmt;
use std::time::Duration;

use crate::catalogue::Menu;
use crate::policy::Access;
use crate::reply::Record;
use crate::transport::{ExtraAlgorithm, HostKey};
use crate::wire::printable;

/// An error from the crate. `#[non_exhaustive]`: cases can arrive.
#[derive(Debug)]
#[non_exhaustive]
pub enum GateError {
    /// The policy refused the request, or a policy could not be built. The device saw
    /// nothing.
    Policy(PolicyError),
    /// The connection: the options were refused before anything was sent, or the
    /// network, SSH, the negotiation, the host key or the login failed.
    Transport(TransportError),
    /// The device refused or failed the command, in an error form the crate recognises.
    Device(DeviceError),
    /// The device's output could not be read with certainty.
    Protocol(ProtocolError),
    /// A time limit ran out.
    Timeout(TimeoutError),
}

/// A policy refused, or a policy that could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyError {
    /// The policy names an access level the crate does not implement. Only
    /// [`Access::ReadOnly`] is.
    AccessNotImplemented(Access),
    /// The policy names a floor menu, to allow it or to show its secrets. No policy can.
    FloorMenuNamed(Menu),
    /// The policy shows secrets for a menu it does not allow.
    SecretsForMenuNotAllowed(Menu),
    /// A request for a floor menu: refused under every policy.
    RefusedByFloor(Menu),
    /// A request for a menu the policy does not allow.
    NotAllowed(Menu),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::AccessNotImplemented(access) => write!(
                f,
                "the access level {access} is not implemented — only read-only is; the \
                 policy was not built, and nothing was sent"
            ),
            PolicyError::FloorMenuNamed(menu) => write!(
                f,
                "{menu} is under the floor and no policy can name it ({}); the policy was \
                 not built",
                menu.floor_reason().unwrap_or_default()
            ),
            PolicyError::SecretsForMenuNotAllowed(menu) => write!(
                f,
                "the policy shows secrets for {menu}, which it does not allow; secrets are \
                 shown only for a menu the policy also allows"
            ),
            PolicyError::RefusedByFloor(menu) => write!(
                f,
                "{menu} is under the floor and refused under every policy ({}); nothing was \
                 sent",
                menu.floor_reason().unwrap_or_default()
            ),
            PolicyError::NotAllowed(menu) => {
                write!(f, "the policy does not allow {menu}; nothing was sent")
            }
        }
    }
}

/// What failed in the connection. The texts in it are the crate's own, or the SSH
/// library's made printable; none is the device's command output.
#[derive(Debug)]
#[non_exhaustive]
pub enum TransportError {
    /// The options were refused before anything was sent: a host, port, user name or
    /// time limit that cannot be right.
    InvalidOptions(String),
    /// The device's host key is not the pinned one, or it could not prove it holds it.
    /// The password was not sent.
    HostKey {
        /// The key that was pinned.
        pinned: HostKey,
        /// The key the device presented, when the handshake got as far as seeing it.
        observed: Option<HostKey>,
        /// Whether the device presented the key as a host certificate. A certificate is
        /// never accepted, pinned or not: it proves nothing the pin can check.
        certificate: bool,
        /// What happened, in words.
        detail: String,
    },
    /// The algorithm negotiation failed.
    Negotiation {
        /// The algorithms the device offered, as it named them, made printable; empty
        /// when the SSH library did not say.
        offered: Vec<String>,
        /// What happened, in words.
        detail: String,
    },
    /// The device turned the login down.
    AuthRejected {
        /// The user name as the consumer gave it, without the crate's suffix.
        username: String,
        /// The methods the device said it would accept instead.
        remaining_methods: Vec<String>,
        /// The device ACCEPTED the password and requires further authentication. The
        /// text then says so: «rejected» would be wrong.
        partial_success: bool,
    },
    /// The device refused to run the command over SSH, or to open a channel for it.
    Refused(String),
    /// The connection ended under an established session: the device or the network
    /// closed it. The session is over; a new one needs a new connection.
    Closed {
        /// What ended, in words.
        detail: String,
    },
    /// The network or SSH failed.
    Io(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::InvalidOptions(why) => write!(f, "invalid options: {why}"),
            TransportError::HostKey {
                pinned,
                observed,
                certificate,
                detail,
            } => {
                write!(f, "host key not accepted: pinned {pinned}, ")?;
                match (observed, certificate) {
                    (Some(key), true) => write!(
                        f,
                        "the device presented a host certificate for {key}, and certificates \
                         are not accepted"
                    )?,
                    (None, true) => f.write_str(
                        "the device presented a host certificate, and certificates are not \
                         accepted",
                    )?,
                    (Some(key), false) => write!(f, "the device presented {key}")?,
                    (None, false) => {
                        f.write_str("the device presented no key that could be checked")?
                    }
                }
                write!(f, " ({detail}); the password was not sent")?;
                if *certificate {
                    f.write_str(" — the device must present its host key, not a certificate")
                } else {
                    f.write_str(
                        " — pin the presented key only after an operator has confirmed it on \
                         the device",
                    )
                }
            }
            TransportError::Negotiation { offered, detail } => {
                write!(f, "SSH negotiation failed: {detail}")?;
                if !offered.is_empty() {
                    write!(f, "; the device offered: {}", offered.join(", "))?;
                }
                let older: Vec<&str> = offered
                    .iter()
                    .map(String::as_str)
                    .filter(|name| ExtraAlgorithm::LEGACY.iter().any(|a| a.name() == *name))
                    .collect();
                if older.is_empty() {
                    f.write_str(" — the device and this client share no algorithm of that kind")
                } else {
                    write!(
                        f,
                        " — the device offers only older algorithms ({}); connect with \
                         SshPolicy::Legacy",
                        older.join(", ")
                    )
                }
            }
            TransportError::AuthRejected {
                username,
                remaining_methods,
                partial_success,
            } => {
                if *partial_success {
                    write!(
                        f,
                        "the device accepted the password of {} and requires further \
                         authentication",
                        printable(username)
                    )?;
                } else {
                    write!(
                        f,
                        "the device rejected the login of {}",
                        printable(username)
                    )?;
                }
                if remaining_methods.is_empty() {
                    f.write_str(" and named no other method")?;
                } else {
                    write!(f, "; it would accept: {}", remaining_methods.join(", "))?;
                }
                if *partial_success {
                    f.write_str(" — the account must log in with a password alone")
                } else {
                    f.write_str(
                        " — check the user name and the password; the user name may not hold \
                         '+', and the account may have no SSH key on the device",
                    )
                }
            }
            TransportError::Refused(why) => write!(
                f,
                "the device refused the command: {why} — check the device's SSH service and \
                 that the account's group has the ssh policy"
            ),
            TransportError::Closed { detail } => {
                write!(f, "closed: {detail} — open a new session")
            }
            TransportError::Io(why) => write!(
                f,
                "connection failed: {why} — check the network path to the device, then open a \
                 new session"
            ),
        }
    }
}

/// Which of the console's error lines the device wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceErrorKind {
    /// `bad command name <word>`: a path word the device does not know, for a menu that
    /// may not be absent, or another word than the one that may be missing.
    BadCommand,
    /// `syntax error`.
    SyntaxError,
    /// `expected end of command`.
    ExpectedEnd,
    /// `not enough permissions`: the device account lacks a policy the read needs.
    NotEnoughPermissions,
}

/// The device refused or failed the command, in an error form the crate recognises.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceError {
    /// The menu requested; `None` for the version read at open.
    pub menu: Option<Menu>,
    /// Which error line it was.
    pub kind: DeviceErrorKind,
    /// The device's error message, as the crate recognised it, made printable:
    /// `bad command name routerboard (line 1 column 9)`.
    pub message: String,
}

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.menu {
            Some(menu) => write!(f, "the device refused the read of {menu}: {}", self.message)?,
            None => write!(f, "the device refused the version read: {}", self.message)?,
        }
        f.write_str(match self.kind {
            DeviceErrorKind::NotEnoughPermissions => {
                " — the account's group needs at least the ssh and read policies"
            }
            DeviceErrorKind::BadCommand => {
                " — this device's RouterOS version does not have this menu"
            }
            DeviceErrorKind::SyntaxError | DeviceErrorKind::ExpectedEnd => {
                " — the device did not accept the command: report it with the device's version"
            }
        })
    }
}

/// Device output that was dropped: its length, and where in the output it began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dropped {
    /// The offset in the output, in bytes, where the dropped part begins.
    pub at: usize,
    /// How many bytes were dropped.
    pub len: usize,
}

impl fmt::Display for Dropped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} bytes dropped from offset {}", self.len, self.at)
    }
}

/// The device's output could not be read with certainty.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProtocolError {
    /// The menu requested; `None` for the version read at open.
    pub menu: Option<Menu>,
    /// What is wrong, in the crate's own words; never the device's text.
    pub detail: String,
    /// The complete records the parser accepted before the failure, redacted under the
    /// session's policy; empty for the version read.
    pub records: Vec<Record>,
    /// The output the parser did not accept, by length and offset.
    pub dropped: Option<Dropped>,
    /// The shape of what could not be read, without its data: the offending line and the
    /// line before it, each at most 200 bytes, with every byte of a value or a comment
    /// replaced by `*` and every control byte by `^`, lengths kept. Field names, `=`, `:`,
    /// quotes, backslashes, spaces, record numbers, flag letters and the `;;;` marker
    /// stay. Enough to fix a format mismatch from an application's log; never a value.
    /// `None` when there is no line to show.
    pub shape: Option<String>,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.menu {
            Some(menu) => write!(
                f,
                "the output for {menu} could not be read: {}",
                self.detail
            )?,
            None => write!(f, "the version read could not be read: {}", self.detail)?,
        }
        if let Some(dropped) = self.dropped {
            write!(f, " ({dropped})")?;
        }
        if !self.records.is_empty() {
            write!(f, "; {} complete records accepted", self.records.len())?;
        }
        f.write_str(
            " — the device's output form was not understood: report it with the device's \
             version",
        )?;
        if let Some(shape) = &self.shape {
            write!(f, " and this shape, which holds no values: {shape}")?;
        }
        Ok(())
    }
}

/// A time limit ran out.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TimeoutError {
    /// What ran out: [`TimeoutError::CONNECT`] (`"ssh-connect"`, connecting and the
    /// enrollment probe), [`TimeoutError::REQUEST`] (`"request"`, one command and its
    /// output) or [`TimeoutError::SESSION_TTL`] (`"session-ttl"`, the session's lifetime).
    pub op: &'static str,
    /// The limit that ran out.
    pub limit: Duration,
    /// The menu requested, when it ran out during a request; `None` otherwise.
    pub menu: Option<Menu>,
    /// The complete records the parser accepted from what had arrived, redacted under
    /// the session's policy.
    pub records: Vec<Record>,
    /// What had arrived and the parser did not accept, by length and offset.
    pub dropped: Option<Dropped>,
}

impl TimeoutError {
    /// The tag of a timeout while connecting — TCP, the handshake, the host-key check,
    /// the login — and of the enrollment probe.
    pub const CONNECT: &'static str = "ssh-connect";
    /// The tag of a timeout of one command and its output.
    pub const REQUEST: &'static str = "request";
    /// The tag of a session whose lifetime, `Timeouts::total`, has passed.
    pub const SESSION_TTL: &'static str = "session-ttl";
}

impl fmt::Display for TimeoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "time ran out: {} after {:?}", self.op, self.limit)?;
        if let Some(menu) = self.menu {
            write!(f, " while reading {menu}")?;
        }
        if let Some(dropped) = self.dropped {
            write!(f, " ({dropped})")?;
        }
        if !self.records.is_empty() {
            write!(f, "; {} complete records accepted", self.records.len())?;
        }
        f.write_str(match self.op {
            TimeoutError::CONNECT => {
                " — check that the device is reachable, or raise Timeouts::connect"
            }
            TimeoutError::REQUEST => {
                " — the session is still usable: retry, or raise Timeouts::per_request"
            }
            TimeoutError::SESSION_TTL => {
                " — open a new session, or raise Timeouts::total (at most max_total)"
            }
            _ => "",
        })
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GateError::Policy(e) => write!(f, "policy: {e}"),
            GateError::Transport(e) => write!(f, "transport: {e}"),
            GateError::Device(e) => write!(f, "device: {e}"),
            GateError::Protocol(e) => write!(f, "protocol: {e}"),
            GateError::Timeout(e) => write!(f, "timeout: {e}"),
        }
    }
}

impl std::error::Error for GateError {}

/// A configuration value that cannot be right: a host key, a key type or an algorithm
/// name that does not parse, or time limits out of range. Its message never echoes a
/// fingerprint, a pin or a password; it may name a key type, an algorithm name or a
/// duration that was given. It implements
/// [`std::error::Error`], so `?` carries it into an application's own error type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    message: String,
}

impl ConfigError {
    pub(crate) fn new(message: impl Into<String>) -> ConfigError {
        ConfigError {
            message: message.into(),
        }
    }

    /// What is wrong, in words. It never echoes a fingerprint, a pin or a password; it may
    /// name a key type, an algorithm name or a duration that was given.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConfigError {}

impl From<PolicyError> for GateError {
    fn from(e: PolicyError) -> Self {
        GateError::Policy(e)
    }
}

impl From<TransportError> for GateError {
    fn from(e: TransportError) -> Self {
        GateError::Transport(e)
    }
}

impl GateError {
    /// A timeout outside a request, with nothing from the device.
    #[cfg_attr(not(feature = "russh-transport"), allow(dead_code))]
    pub(crate) fn timeout(op: &'static str, limit: Duration) -> GateError {
        GateError::Timeout(TimeoutError {
            op,
            limit,
            menu: None,
            records: Vec::new(),
            dropped: None,
        })
    }
}

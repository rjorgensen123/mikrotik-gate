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
//! else is dropped, and the error says only how much and where ([`Dropped`]); a protocol
//! error adds the masked shape of what could not be read ([`ProtocolError::shape`]),
//! which holds no values.

use std::fmt;
use std::time::Duration;

use crate::catalogue::Menu;
use crate::policy::Access;
use crate::reply::Record;
use crate::transport::{ExtraAlgorithm, HostKey, HostKeyType};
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

/// Which kind of SSH algorithm the device and this client had none of in common.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NegotiationKind {
    /// The key exchange.
    KeyExchange,
    /// The host-key signature algorithm: with a typed pin, only that type is offered.
    HostKey,
    /// The cipher.
    Cipher,
    /// The MAC.
    Mac,
    /// The SSH library did not say, or another kind.
    Unknown,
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
    /// The algorithm negotiation failed: the device and this client had no algorithm of
    /// one kind in common.
    Negotiation {
        /// The kind of algorithm that had none in common.
        kind: NegotiationKind,
        /// Every name the device's key-exchange offer listed for that kind, in the
        /// device's order and as it named them, made printable. Empty when the device
        /// listed none, or when the SSH library did not say what it offered — then `kind`
        /// is [`NegotiationKind::Unknown`].
        offered: Vec<String>,
        /// The pin's key type, when the pin had one: the host-key algorithms offered were
        /// that type's alone.
        pinned_type: Option<HostKeyType>,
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
    /// A command ended before it should have: its connection ended, or the device closed
    /// its channel before the command ended.
    Closed {
        /// What ended, in words.
        detail: String,
        /// Whether the connection, and so the session, has ended. `false` when only the
        /// command's channel closed: the session is usable.
        session_ended: bool,
    },
    /// The network or SSH failed, on a connection that may still be open; its state is
    /// not known.
    Io(String),
}

impl TransportError {
    /// Whether [`SshPolicy::Legacy`](crate::SshPolicy::Legacy) would offer an algorithm
    /// the device offered for the kind that had none in common: a key exchange, cipher or
    /// MAC of [`ExtraAlgorithm::LEGACY`], or `ssh-rsa` when the pin is an RSA key or has
    /// no type. `false` for every other error.
    pub fn suggests_legacy(&self) -> bool {
        let TransportError::Negotiation {
            kind,
            offered,
            pinned_type,
            ..
        } = self
        else {
            return false;
        };
        let legacy = |name: &str| ExtraAlgorithm::LEGACY.iter().any(|a| a.name() == name);
        match kind {
            NegotiationKind::KeyExchange | NegotiationKind::Cipher | NegotiationKind::Mac => {
                offered.iter().any(|n| legacy(n))
            }
            NegotiationKind::HostKey => {
                matches!(pinned_type, None | Some(HostKeyType::Rsa))
                    && offered.iter().any(|n| n == "ssh-rsa")
            }
            NegotiationKind::Unknown => false,
        }
    }

    /// Whether the device offers no host key of the pinned type: under a typed pin, a
    /// host-key negotiation that Legacy cannot mend. Treated as a host-key change.
    fn is_host_key_type_change(&self) -> bool {
        matches!(
            self,
            TransportError::Negotiation {
                kind: NegotiationKind::HostKey,
                pinned_type: Some(_),
                ..
            }
        ) && !self.suggests_legacy()
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::InvalidOptions(why) => {
                write!(f, "invalid options: {why} — fix the connection options")
            }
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
                        " — treat it as a host-key change: re-enroll only after an operator \
                         has confirmed the key on the device",
                    )
                }
            }
            TransportError::Negotiation {
                kind,
                offered,
                pinned_type,
                detail,
            } => {
                let names = offered.join(", ");
                if let (true, Some(pinned)) = (self.is_host_key_type_change(), pinned_type) {
                    write!(
                        f,
                        "the device offers no host key of the pinned type {pinned} "
                    )?;
                    if offered.is_empty() {
                        f.write_str("(the SSH library did not say what it offered)")?;
                    } else {
                        write!(f, "(it offered {names})")?;
                    }
                    return f.write_str(
                        "; the password was not sent — treat it as a host-key change: \
                         re-enroll only after an operator has confirmed the key on the device",
                    );
                }
                write!(f, "SSH negotiation failed: {detail}")?;
                if !offered.is_empty() {
                    write!(f, "; the device offered: {names}")?;
                }
                if self.suggests_legacy() {
                    write!(
                        f,
                        " — the device offers only older algorithms ({names}); connect with \
                         SshPolicy::Legacy"
                    )
                } else if offered.is_empty() || *kind == NegotiationKind::Unknown {
                    f.write_str(" — report it with the device's version")
                } else {
                    f.write_str(
                        " — the device and this client share no algorithm of that kind: \
                         report it with the device's version",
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
                         '+', and the account must have no SSH key assigned on the device",
                    )
                }
            }
            TransportError::Refused(why) => write!(
                f,
                "the device refused the command: {why} — check the device's SSH service and \
                 that the account's group has the ssh policy"
            ),
            TransportError::Closed {
                detail,
                session_ended: true,
            } => write!(
                f,
                "closed: {detail} — the session has ended: open a new session"
            ),
            TransportError::Closed { detail, .. } => write!(
                f,
                "closed: {detail} — the session is usable: retry the read"
            ),
            TransportError::Io(why) => write!(
                f,
                "connection failed: {why} — the connection's state is not known: close the \
                 session and open a new one"
            ),
        }
    }
}

impl std::error::Error for TransportError {}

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
    /// line before it, each cut at 200 bytes. Every byte becomes its class — a letter `a`,
    /// a digit `9`, a control byte `^`, anything else `*` — lengths kept, except `=`, `:`,
    /// `"`, `\`, spaces, and what an allow-list keeps: the record number that is due as a
    /// line's first word in the list form, the flag letters of the reply's own legend
    /// right after it (a word of at most four), the `;;;` marker, and a field name the
    /// catalogue lists for this menu directly before `=` on a record's first line (list
    /// form) or before `:` as a line's first word (properties form). Standard error,
    /// comment text and continuation lines are masked whole. Enough to fix a format
    /// mismatch from an application's log; never a value. `None` when there is no line to
    /// show.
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
        match &self.shape {
            Some(shape) => write!(
                f,
                " — the device's output form was not understood: report it with the \
                 device's version and this shape, which holds no values: {shape}"
            ),
            None => f.write_str(" — report it with the device's version"),
        }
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
            TimeoutError::REQUEST if self.menu.is_some() => {
                " — the session is still usable: retry, or raise Timeouts::per_request"
            }
            TimeoutError::REQUEST => {
                " — the version read at open ran out, and no session was opened: connect \
                 again, or raise Timeouts::per_request"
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
impl std::error::Error for PolicyError {}
impl std::error::Error for DeviceError {}
impl std::error::Error for ProtocolError {}
impl std::error::Error for TimeoutError {}

/// What to do about an error: one answer, from the error alone. `#[non_exhaustive]`: a
/// `match` has a wildcard arm, which should be treated as [`Recovery::Report`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Recovery {
    /// The session is usable: retry the read.
    Retry,
    /// Open a new session, with a fresh password; later, if the device was unreachable.
    Reconnect,
    /// Fix the stored settings, the device's SSH service, or the policy in code.
    FixConfig,
    /// Fix the device account: user, password, no SSH key, a group with `ssh` and `read`.
    FixAccount,
    /// Not the pinned key: re-enroll only after an operator has confirmed the key.
    ReEnroll,
    /// Store [`SshPolicy::Legacy`](crate::SshPolicy::Legacy) for the device, if the
    /// operator accepts older algorithms.
    UseLegacy,
    /// Report the error text with the device's version.
    Report,
}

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

    /// What to do: always [`Recovery::FixConfig`], fix the stored settings.
    pub fn recovery(&self) -> Recovery {
        Recovery::FixConfig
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
    /// What to do about this error, decided from the error alone — no phase or
    /// [`Session::is_closed`](crate::Session::is_closed) to track. The table in
    /// `docs/API.md` §7 lists every case.
    pub fn recovery(&self) -> Recovery {
        match self {
            GateError::Policy(_) => Recovery::FixConfig,
            GateError::Transport(t) => match t {
                TransportError::InvalidOptions(_) | TransportError::Refused(_) => {
                    Recovery::FixConfig
                }
                TransportError::HostKey { .. } => Recovery::ReEnroll,
                TransportError::Negotiation { .. } if t.suggests_legacy() => Recovery::UseLegacy,
                TransportError::Negotiation { .. } if t.is_host_key_type_change() => {
                    Recovery::ReEnroll
                }
                TransportError::AuthRejected { .. } => Recovery::FixAccount,
                TransportError::Closed {
                    session_ended: false,
                    ..
                } => Recovery::Retry,
                TransportError::Closed { .. } | TransportError::Io(_) => Recovery::Reconnect,
                _ => Recovery::Report,
            },
            GateError::Device(d) => match d.kind {
                DeviceErrorKind::NotEnoughPermissions => Recovery::FixAccount,
                _ => Recovery::Report,
            },
            GateError::Protocol(_) => Recovery::Report,
            GateError::Timeout(t) => match t.op {
                TimeoutError::REQUEST if t.menu.is_some() => Recovery::Retry,
                _ => Recovery::Reconnect,
            },
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::Menu;
    use crate::transport::{HostKey, HostKeyType};
    use std::time::Duration;

    /// The recovery table, as `src/lib.rs`, `docs/Usage.md` and `docs/API.md` all hold it.
    const TABLE: &str = "| Error | `recovery()` | What to do |\n|---|---|---|\n| `Transport(HostKey)`; `Transport(Negotiation)` of kind `HostKey` under a typed pin, unless `suggests_legacy()` | `ReEnroll` | not the pinned key: re-enroll only after an operator has confirmed it on the device |\n| `Transport(Negotiation)` with `suggests_legacy()` | `UseLegacy` | store `SshPolicy::Legacy` for the device, if the operator accepts older algorithms |\n| `Transport(AuthRejected)`; `Device` of kind `NotEnoughPermissions` | `FixAccount` | fix the account: user, password, no SSH key, a group with the `ssh` and `read` policies |\n| `Transport(InvalidOptions)`; `Transport(Refused)`; `Policy(_)`; `ConfigError` | `FixConfig` | fix the stored settings, the device's SSH service, or the policy in code |\n| `Transport(Io)`; `Transport(Closed)` with `session_ended`; `Timeout` of `ssh-connect` or `session-ttl`; `Timeout` of `request` with no menu (the version read at open) | `Reconnect` | open a new session, with a fresh password; later if the device was unreachable |\n| `Timeout` of `request` with a menu; `Transport(Closed)` without `session_ended` | `Retry` | the session is usable: retry the read |\n| `Protocol(_)`; `Device` of kind `BadCommand`, `SyntaxError` or `ExpectedEnd`; any other `Negotiation`; a variant a later release adds | `Report` | report the error text — it holds no values — with the device's version |";

    fn pin() -> HostKey {
        HostKey::new(
            HostKeyType::Ed25519,
            "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
        )
        .unwrap()
    }

    fn negotiation(
        kind: NegotiationKind,
        offered: &[&str],
        pinned: Option<HostKeyType>,
    ) -> GateError {
        GateError::Transport(TransportError::Negotiation {
            kind,
            offered: offered.iter().map(|s| s.to_string()).collect(),
            pinned_type: pinned,
            detail: String::new(),
        })
    }

    fn timeout(op: &'static str, menu: Option<Menu>) -> GateError {
        GateError::Timeout(TimeoutError {
            op,
            limit: Duration::from_secs(1),
            menu,
            records: Vec::new(),
            dropped: None,
        })
    }

    fn device(kind: DeviceErrorKind) -> GateError {
        GateError::Device(DeviceError {
            menu: Some(Menu::Interface),
            kind,
            message: String::new(),
        })
    }

    /// A device without a host key of the pinned type is a host-key change, whatever it
    /// offered; an empty offer never claims a missing algorithm or points to Legacy.
    #[test]
    fn a_host_key_type_mismatch_reads_as_a_key_change() {
        for offered in [&["ssh-rsa"][..], &[]] {
            let e = negotiation(
                NegotiationKind::HostKey,
                offered,
                Some(HostKeyType::Ed25519),
            );
            let text = e.to_string();
            assert!(
                text.contains("no host key of the pinned type ssh-ed25519"),
                "{text}"
            );
            assert!(text.contains("re-enroll only after an operator"), "{text}");
            assert!(
                !text.contains("in common") && !text.contains("Legacy"),
                "{text}"
            );
            assert_eq!(e.recovery(), Recovery::ReEnroll);
        }
        let untyped = negotiation(NegotiationKind::HostKey, &[], None).to_string();
        assert!(
            !untyped.contains("share no algorithm") && !untyped.contains("Legacy"),
            "{untyped}"
        );
    }

    /// Every row of the table, walked with a representative error of each case, and the
    /// table itself, character for character, in the three documents that show it.
    #[test]
    fn the_recovery_table_holds_for_every_case_and_in_every_document() {
        use Recovery::*;
        let closed = |ended| {
            GateError::Transport(TransportError::Closed {
                detail: String::new(),
                session_ended: ended,
            })
        };
        let cases: Vec<(GateError, Recovery)> = vec![
            (
                GateError::Transport(TransportError::HostKey {
                    pinned: pin(),
                    observed: None,
                    certificate: false,
                    detail: String::new(),
                }),
                ReEnroll,
            ),
            (
                negotiation(
                    NegotiationKind::HostKey,
                    &["ssh-rsa"],
                    Some(HostKeyType::Ed25519),
                ),
                ReEnroll,
            ),
            (
                negotiation(
                    NegotiationKind::KeyExchange,
                    &["diffie-hellman-group1-sha1"],
                    None,
                ),
                UseLegacy,
            ),
            (
                negotiation(
                    NegotiationKind::HostKey,
                    &["ssh-rsa"],
                    Some(HostKeyType::Rsa),
                ),
                UseLegacy,
            ),
            (
                GateError::Transport(TransportError::AuthRejected {
                    username: String::new(),
                    remaining_methods: Vec::new(),
                    partial_success: false,
                }),
                FixAccount,
            ),
            (device(DeviceErrorKind::NotEnoughPermissions), FixAccount),
            (
                GateError::Transport(TransportError::InvalidOptions(String::new())),
                FixConfig,
            ),
            (
                GateError::Transport(TransportError::Refused(String::new())),
                FixConfig,
            ),
            (
                GateError::Policy(PolicyError::NotAllowed(Menu::User)),
                FixConfig,
            ),
            (
                GateError::Transport(TransportError::Io(String::new())),
                Reconnect,
            ),
            (closed(true), Reconnect),
            (timeout(TimeoutError::CONNECT, None), Reconnect),
            (
                timeout(TimeoutError::SESSION_TTL, Some(Menu::Interface)),
                Reconnect,
            ),
            (timeout(TimeoutError::REQUEST, None), Reconnect),
            (timeout(TimeoutError::REQUEST, Some(Menu::Interface)), Retry),
            (closed(false), Retry),
            (device(DeviceErrorKind::BadCommand), Report),
            (device(DeviceErrorKind::SyntaxError), Report),
            (
                negotiation(NegotiationKind::Cipher, &["aes128-ctr"], None),
                Report,
            ),
            (
                GateError::Protocol(ProtocolError {
                    menu: None,
                    detail: String::new(),
                    records: Vec::new(),
                    dropped: None,
                    shape: None,
                }),
                Report,
            ),
        ];
        for (error, expected) in &cases {
            assert_eq!(error.recovery(), *expected, "{error:?}");
            // Every answer has its row.
            assert!(
                TABLE.contains(&format!("| `{expected:?}` |")),
                "{expected:?}"
            );
        }
        assert_eq!(ConfigError::new("x").recovery(), FixConfig);

        let root = env!("CARGO_MANIFEST_DIR");
        let read = |rel: &str| std::fs::read_to_string(format!("{root}/{rel}")).unwrap();
        let crate_docs: String = read("src/lib.rs")
            .lines()
            .filter_map(|l| l.strip_prefix("//! ").or_else(|| l.strip_prefix("//!")))
            .collect::<Vec<_>>()
            .join("\n");
        for (name, text) in [
            ("src/lib.rs", crate_docs),
            ("docs/Usage.md", read("docs/Usage.md")),
            ("docs/API.md", read("docs/API.md")),
        ] {
            assert!(
                text.contains(TABLE),
                "{name} does not hold the recovery table as it is"
            );
        }
    }
}

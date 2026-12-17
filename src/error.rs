// SPDX-License-Identifier: MIT OR Apache-2.0
//! The error model: six cases a consumer can tell apart without parsing text.
//!
//! | Case | Meaning | What the device saw |
//! |---|---|---|
//! | [`GateError::Policy`] | The policy refused the request, a policy could not be built, or a read was handed the output of another command | Nothing; for the output of another command, that command |
//! | [`GateError::Transport`] | The network, SSH, negotiation, the login or the host key failed, or the options were refused | A connection, and the command only when the failure came while it ran (`Refused`, `Closed`, or `Io` on an established connection) |
//! | [`GateError::Device`] | The device refused or failed the command, in an error form the crate recognises | The command |
//! | [`GateError::Protocol`] | The device's output could not be read with certainty | The command |
//! | [`GateError::Timeout`] | A time limit ran out | Possibly the command |
//! | [`GateError::WriteNotImplemented`] | A write through the write call under a policy at the writing level: writing is not implemented yet | Nothing |
//!
//! An absent menu is not an error: it is a [`Reply`](crate::Reply).
//!
//! **No error carries device text the strict parser has not accepted.** A protocol error
//! and a timeout may carry the complete records the parser accepted, redacted under the
//! session's policy as a reply is; a device error carries only the console's message, in a
//! form the crate recognises, made printable. Anything
//! else is dropped, and the error says only how much and where ([`Dropped`]); a protocol
//! error adds the masked shape of what could not be read ([`ProtocolError::shape`]),
//! which holds no values.

use std::fmt;
use std::time::Duration;

use crate::catalogue::Menu;
use crate::reply::Record;
use crate::session::Operation;
use crate::transport::{ExtraAlgorithm, HostKey, HostKeyType};
use crate::wire::printable;

/// An error from the crate. `#[non_exhaustive]`: cases can arrive.
#[derive(Debug)]
#[non_exhaustive]
pub enum GateError {
    /// The policy refused the request, or a policy could not be built: the device saw
    /// nothing. Or a read was handed the output of another command, which it refuses.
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
    /// A write to the menu, through [`Session::write`](crate::Session::write), under a
    /// policy at the writing level: writing is not implemented yet. Nothing was sent.
    WriteNotImplemented(Menu),
}

/// A policy refused, a policy that could not be built, or the output of another command
/// refused by a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyError {
    /// The policy names a floor menu, to allow it, to show its secrets or to select in it.
    /// No filter can.
    FloorMenuNamed(Menu),
    /// The policy allows an operation under the floor ([`Operation::is_floor`]) on the menu.
    /// No filter can.
    FloorOperationNamed(Menu, Operation),
    /// The policy shows secrets for a menu it does not allow.
    SecretsForMenuNotAllowed(Menu),
    /// The policy selects fields or records in a menu it does not allow.
    SelectionForMenuNotAllowed(Menu),
    /// A selection names a field the catalogue does not know for the menu: a field
    /// selection one that is none of the menu's ordinary or secret fields, nor `comment`; a
    /// record selection one that is not among its ordinary fields.
    UnknownField(Menu, &'static str),
    /// The policy selects records by a secret field: which records are kept would tell what
    /// the secret is.
    RecordSelectionOnSecretField(Menu, &'static str),
    /// The policy allows an operation for a menu it does not allow, or for a menu the
    /// catalogue does not give that operation.
    OperationNotAllowed(Menu, Operation),
    /// The policy selects records in a menu and allows counting it ([`Operation::Count`]): a
    /// count is of every record the device holds, so it would tell how many records the
    /// selection leaves out.
    CountUnderRecordSelection(Menu),
    /// A filter at read-only allows an action on the menu ([`Operation::class`] is
    /// [`Class::ChangesState`](crate::Class::ChangesState) or
    /// [`Class::TakesDeviceAway`](crate::Class::TakesDeviceAway)), and an action needs the
    /// writing level, [`Access::ReadWrite`](crate::Access::ReadWrite).
    NeedsWritingLevel(Menu, Operation),
    /// A request for a floor menu under a filter: refused under every filter.
    RefusedByFloor(Menu),
    /// A request for an operation under the floor ([`Operation::is_floor`]) on the menu,
    /// under a filter: refused under every filter. Only the open policy, at the writing
    /// level, runs it.
    OperationRefusedByFloor(Menu, Operation),
    /// A request for a menu the policy does not allow, or for an operation it does not allow
    /// on the menu.
    NotAllowed(Menu),
    /// A request that needs the writing level,
    /// [`Access::ReadWrite`](crate::Access::ReadWrite), under a read-only policy: with
    /// `None`, a write to the menu, through [`Session::write`](crate::Session::write); with
    /// the operation, an action on the menu under the open policy. Nothing was sent.
    RefusedForLevel(Menu, Option<Operation>),
    /// A request for an operation that names a target — an interface, a bond, an address, an
    /// address range, a URL —, made without one ([`Request::new`](crate::Request::new)): the
    /// command cannot be built. Nothing was sent.
    TargetMissing(Menu, Operation),
    /// The read of a menu was handed the output of another command: it reads only the
    /// output of its own command, so one menu's output is never read, nor its secrets
    /// shown, under another menu's policy. Nothing of the output was read.
    OutputOfAnotherCommand(Menu),
    /// A request for a menu whose entry differs by major version, when the major version is
    /// not known: the version the session read at open does not begin with it
    /// ([`Facts::major`](crate::Facts::major) is `None`), or the request was authorized
    /// outside a session, by [`Policy::authorize`](crate::Policy::authorize). Nothing was
    /// sent: one version's command is never sent to a device of the other.
    MajorVersionUnknown(Menu),
    /// A request on a v7 device for a menu whose entry differs by platform on v7, when the
    /// platform is not known: the read at open gave no `architecture-name` the crate could
    /// read ([`Facts::architecture`](crate::Facts::architecture) is `None`). Nothing was
    /// sent: one platform's command is never sent to a device of another.
    PlatformUnknown(Menu),
    /// A request made through the call that does not read its operation: a stream
    /// ([`Operation::Follow`], [`Operation::MonitorFollow`],
    /// [`Operation::MonitorTrafficFollow`]) through [`Session::request`](crate::Session::request), or an
    /// operation that is not a stream through [`Session::stream`](crate::Session::stream).
    /// Nothing was sent.
    WrongCall(Menu, Operation),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::FloorMenuNamed(menu) => write!(
                f,
                "{menu} is under the floor and no filter can name it ({}); the policy was \
                 not built — remove the menu from the policy",
                menu.floor_reason().unwrap_or_default()
            ),
            PolicyError::FloorOperationNamed(menu, operation) => write!(
                f,
                "{} on {menu} is under the floor and no filter can name it ({}); the policy \
                 was not built — remove the operation from the policy",
                operation.name(),
                operation.floor_reason().unwrap_or_default()
            ),
            PolicyError::SecretsForMenuNotAllowed(menu) => write!(
                f,
                "the policy shows secrets for {menu}, which it does not allow; secrets are \
                 shown only for a menu the policy also allows — allow the menu, or do not \
                 show its secrets"
            ),
            PolicyError::SelectionForMenuNotAllowed(menu) => write!(
                f,
                "the policy selects fields or records in {menu}, which it does not allow; a \
                 selection is made only in a menu the policy also allows, and the policy was \
                 not built — allow the menu, or remove the selection"
            ),
            PolicyError::UnknownField(menu, field) => write!(
                f,
                "a selection in {menu} names the field {}, which the catalogue does not know \
                 for the menu; the policy was not built — name a field of \
                 Menu::ordinary_fields, or for a field selection also of \
                 Menu::secret_fields or comment",
                crate::wire::printable(field)
            ),
            PolicyError::RecordSelectionOnSecretField(menu, field) => write!(
                f,
                "the policy selects records of {menu} by {field}, a secret field: which \
                 records are kept would tell what the secret is, and the policy was not \
                 built — select records by an ordinary field"
            ),
            PolicyError::OperationNotAllowed(menu, operation) => {
                if menu.gives(*operation) {
                    write!(
                        f,
                        "the policy allows {} in {menu}, which it does not allow; an operation \
                         is allowed only for a menu the policy also allows, and the policy was \
                         not built — allow the menu, or remove the operation",
                        operation.name()
                    )
                } else {
                    write!(
                        f,
                        "the policy allows {} in {menu}, which the catalogue does not give the \
                         menu; the policy was not built — remove the operation",
                        operation.name()
                    )
                }
            }
            PolicyError::CountUnderRecordSelection(menu) => write!(
                f,
                "the policy selects records in {menu} and allows counting it, and a count is \
                 of every record the device holds, so it would tell how many records the \
                 selection leaves out; the policy was not built — remove the record \
                 selection, or do not allow counting the menu"
            ),
            PolicyError::NeedsWritingLevel(menu, operation) => write!(
                f,
                "the policy allows {} on {menu}, an action, at read-only, and an action needs \
                 the writing level; the policy was not built — build the policy with \
                 Access::ReadWrite, or do not allow the action",
                operation.name()
            ),
            PolicyError::RefusedByFloor(menu) => write!(
                f,
                "{menu} is under the floor and refused under every filter ({}); nothing was \
                 sent — do not request it: no filter can allow it",
                menu.floor_reason().unwrap_or_default()
            ),
            PolicyError::OperationRefusedByFloor(menu, operation) => write!(
                f,
                "{} on {menu} is under the floor and refused under every filter ({}); nothing \
                 was sent — do not request it under a filter: only the open policy, at the \
                 writing level, runs it",
                operation.name(),
                operation.floor_reason().unwrap_or_default()
            ),
            PolicyError::NotAllowed(menu) => {
                write!(
                    f,
                    "the policy does not allow this request on {menu}; nothing was sent — add \
                     the menu to the policy, or the operation with `allow_operation` where the \
                     catalogue gives the menu that operation, if the application should read it"
                )
            }
            PolicyError::RefusedForLevel(menu, None) => write!(
                f,
                "a write to {menu} needs the writing level, and the policy is read-only; \
                 nothing was sent — build the policy with Access::ReadWrite"
            ),
            PolicyError::RefusedForLevel(menu, Some(operation)) => write!(
                f,
                "{} on {menu} is an action and needs the writing level, and the policy is \
                 read-only; nothing was sent — build the policy with Access::ReadWrite",
                operation.name()
            ),
            PolicyError::TargetMissing(menu, operation) => write!(
                f,
                "the request for {} in {menu} holds no target, and the operation names one; \
                 nothing was sent — make the request with its target: `Request::monitor`, \
                 `monitor_traffic`, `monitor_slaves`, `ping`, `traceroute`, `torch`, `ip_scan`, \
                 `mac_scan`, `bandwidth_test`, `fetch`, `wol`, `reset_counters`, `cable_test`, \
                 `disconnect`, `renew` or `release`",
                operation.name()
            ),
            PolicyError::OutputOfAnotherCommand(menu) => write!(
                f,
                "the read of {menu} was handed the output of another command, and refused \
                 it; nothing of the output was read — hand each authorization the output of \
                 its own command"
            ),
            PolicyError::MajorVersionUnknown(menu) => write!(
                f,
                "the entry of {menu} differs between v6 and v7, and the device's major version \
                 is not known: the version the session read at open does not begin with it, or \
                 the request was authorized outside a session; nothing was sent — read the menu \
                 through a session, and report the device's version if the session gave this"
            ),
            PolicyError::PlatformUnknown(menu) => write!(
                f,
                "the v7 entry of {menu} differs between x86 and other platforms, and the \
                 device's platform is not known: the read at open gave no architecture-name the \
                 crate could read; nothing was sent — report the device's version and \
                 architecture-name"
            ),
            PolicyError::WrongCall(menu, operation) if operation.is_stream() => write!(
                f,
                "{} on {menu} is a stream, read with Session::stream; nothing was sent — call \
                 Session::stream",
                operation.name()
            ),
            PolicyError::WrongCall(menu, operation) => write!(
                f,
                "{} on {menu} is not a stream, read with Session::request; nothing was sent — \
                 call Session::request",
                operation.name()
            ),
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
    /// The device's host key is not the pinned one, or it could not prove it holds it,
    /// or it presented a host certificate. The password was not sent.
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
        /// The pin's key type, when the pin had one, or the key type the enrollment
        /// probe asked for: the host-key algorithms offered were that type's alone.
        pinned_type: Option<HostKeyType>,
        /// Whether it came from the enrollment probe,
        /// [`observe_host_key`](crate::russh_transport::observe_host_key): nothing was
        /// pinned, and `pinned_type` is the type it asked for.
        probe: bool,
        /// What happened, in words.
        detail: String,
    },
    /// The device presented a host key the crate cannot use: to the enrollment probe, a
    /// host certificate, which is never accepted, or a key of a type the crate does not
    /// know; to the probe or a connection, a key the device did not prove it holds (a bad
    /// signature in the key exchange). Nothing was pinned, and no password was sent.
    UnusableHostKey {
        /// Whether the device presented a host certificate.
        certificate: bool,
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
    Refused {
        /// What was refused, in words.
        detail: String,
        /// Whether the device gave a resource shortage as the reason it opened no channel:
        /// a transient refusal. `false` for every other refusal.
        resource_shortage: bool,
    },
    /// A command did not complete: its connection ended, the device closed its channel
    /// with neither end-of-file nor an exit status before it, or the command ended on a signal.
    Closed {
        /// What ended, in words.
        detail: String,
        /// Whether the connection, and so the session, has ended. `false` when only the
        /// command's channel closed.
        session_ended: bool,
    },
    /// The network or SSH failed.
    Io {
        /// What failed, in words.
        detail: String,
        /// Whether it failed while connecting — TCP, the handshake, the login, the
        /// enrollment probe — so no session existed and the device may not be reachable.
        /// `false` on an established connection, whose state is then not known.
        connecting: bool,
    },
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

    /// A host-key negotiation under a key type that Legacy cannot mend: the device offers
    /// no host key of that type. `Some(true)` from the enrollment probe, `Some(false)`
    /// under a typed pin, where it is a host-key change.
    fn missing_key_type(&self) -> Option<bool> {
        match self {
            TransportError::Negotiation {
                kind: NegotiationKind::HostKey,
                pinned_type: Some(_),
                probe,
                ..
            } if !self.suggests_legacy() => Some(*probe),
            _ => None,
        }
    }

    /// The names of `offered` that Legacy adds, and whether the offer holds other
    /// algorithms too (the key exchange's extension markers aside).
    fn older_offered(&self) -> (Vec<&str>, bool) {
        let TransportError::Negotiation { kind, offered, .. } = self else {
            return (Vec::new(), false);
        };
        let older = |name: &str| match kind {
            NegotiationKind::HostKey => name == "ssh-rsa",
            _ => ExtraAlgorithm::LEGACY.iter().any(|a| a.name() == name),
        };
        let marker = |name: &str| name.starts_with("ext-info-") || name.starts_with("kex-strict-");
        let names: Vec<&str> = offered.iter().map(String::as_str).collect();
        let others = names.iter().any(|n| !older(n) && !marker(n));
        (names.into_iter().filter(|n| older(n)).collect(), others)
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::InvalidOptions(why) => {
                write!(
                    f,
                    "invalid options: {why}; nothing was sent — fix the connection options"
                )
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
                    f.write_str(
                        " — the device must present its plain host key, not a certificate: fix \
                         its SSH host-key setting",
                    )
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
                ..
            } => {
                let names = offered.join(", ");
                let offer = if offered.is_empty() {
                    "the SSH library did not say what it offered".to_string()
                } else {
                    format!("it offered {names}")
                };
                if let (Some(probe), Some(pinned)) = (self.missing_key_type(), pinned_type) {
                    return if probe {
                        write!(
                            f,
                            "the device has no host key of type {pinned} ({offer}); nothing was \
                             pinned — enroll without a key type, or with the type it offers"
                        )
                    } else {
                        write!(
                            f,
                            "the device offers no host key of the pinned type {pinned} \
                             ({offer}); the password was not sent — treat it as a host-key \
                             change: re-enroll only after an operator has confirmed the key on \
                             the device"
                        )
                    };
                }
                write!(f, "SSH negotiation failed: {detail}")?;
                if !offered.is_empty() {
                    write!(f, "; the device offered: {names}")?;
                }
                if self.suggests_legacy() {
                    let (older, others) = self.older_offered();
                    let older = older.join(", ");
                    if others {
                        write!(
                            f,
                            " — SshPolicy::Legacy meets the device's offer (older algorithms: \
                             {older}): connect with SshPolicy::Legacy"
                        )
                    } else {
                        write!(
                            f,
                            " — the device offers only older algorithms ({older}); connect with \
                             SshPolicy::Legacy"
                        )
                    }
                } else if offered.is_empty() || *kind == NegotiationKind::Unknown {
                    f.write_str(" — report it with the device's version")
                } else {
                    f.write_str(
                        " — the device and this client share no algorithm of that kind: \
                         report it with the device's version",
                    )
                }
            }
            TransportError::UnusableHostKey {
                certificate: true,
                detail,
            } => write!(
                f,
                "the enrollment probe cannot use the device's host key: {detail}, and \
                 certificates are never accepted; nothing was pinned — the device must present \
                 its plain host key: fix its SSH host-key setting"
            ),
            TransportError::UnusableHostKey { detail, .. } => write!(
                f,
                "the device's host key cannot be used: {detail}; no key was accepted and no \
                 password was sent — report it with the device's version"
            ),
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
            TransportError::Refused {
                detail,
                resource_shortage: true,
            } => write!(
                f,
                "the device refused the command: {detail} — the device is short of resources: \
                 try again later, backing off"
            ),
            TransportError::Refused { detail, .. } => write!(
                f,
                "the device refused the command: {detail} — check the device's SSH service and \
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
                "closed: {detail}; the command did not complete — open a new session"
            ),
            TransportError::Io {
                detail,
                connecting: true,
            } => write!(
                f,
                "could not connect: {detail}; no session was opened — the device was not \
                 reached: try again later"
            ),
            TransportError::Io { detail, .. } => write!(
                f,
                "connection failed: {detail} — the connection's state is not known: close the \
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
    /// A confirmation prompt, a last line that ends with `[y/N]:`, in answer to an action:
    /// the device asked for confirmation, the crate answers none, and nothing was done.
    Prompted,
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
            Some(menu) => write!(
                f,
                "the device refused the request for {menu}: {}",
                self.message
            )?,
            None => write!(f, "the device refused the version read: {}", self.message)?,
        }
        f.write_str(match self.kind {
            DeviceErrorKind::NotEnoughPermissions => {
                " — the account's group needs at least the ssh and read policies, test for ping, \
                 reboot for rebooting, and write for the other actions"
            }
            DeviceErrorKind::BadCommand => {
                " — the device does not know the command's path: report it with the device's version"
            }
            DeviceErrorKind::SyntaxError | DeviceErrorKind::ExpectedEnd => {
                " — the device did not accept the command: report it with the device's version"
            }
            DeviceErrorKind::Prompted => {
                " — the device asked for a confirmation, which the crate never gives, so nothing \
                 was done: report it with the device's version"
            }
        })
    }
}

/// Device output that was dropped: its length, and where in the output it began.
/// `#[non_exhaustive]`: fields can arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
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
    /// line before it, as `line <n>: «…»; line <n>: «…»`, each cut at 200 characters of
    /// the masked text and then marked ` [cut]`. Every byte becomes its class — a letter
    /// `a`, a digit `9`, a control byte `^`, anything else `*` — lengths kept, except `=`,
    /// `:`, `"`, `\`, spaces, and what an allow-list keeps on a line the parser accepted
    /// as a record's start or a property, up to where it stopped: the record number, the
    /// flag letters of the reply's own legend right after it (a word of at most four), the
    /// `;;;` marker, and a field name the catalogue lists for this menu directly before
    /// `=` (list form) or as the line's first word before `:` (properties form). Standard
    /// error, comment text and continuation lines are masked whole. A secret's value —
    /// and the words that continue it — is `[redacted]`, without its length; in a
    /// secret-bearing menu so is every value, every comment and every line without
    /// structure. Enough to fix a format mismatch from an application's log; never a
    /// value. `None` when there is no line to show.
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
    /// output), [`TimeoutError::ACTION`] (`"action"`, a request for an action, whose
    /// outcome is unknown) or [`TimeoutError::SESSION_TTL`] (`"session-ttl"`, the session's
    /// lifetime).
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
    /// For `ssh-connect`: whether the device was reached — the TCP connection was made —
    /// and then did not answer the handshake or the login in time. `false` otherwise.
    pub reached: bool,
}

impl TimeoutError {
    /// The tag of a timeout while connecting — TCP, the handshake, the host-key check,
    /// the login — and of the enrollment probe.
    pub const CONNECT: &'static str = "ssh-connect";
    /// The tag of a timeout of one command and its output.
    pub const REQUEST: &'static str = "request";
    /// The tag of a timeout of a request for an action — an operation of
    /// [`Class::ChangesState`](crate::Class::ChangesState) or
    /// [`Class::TakesDeviceAway`](crate::Class::TakesDeviceAway): the action may or may not
    /// have been done, and a new session finds out.
    pub const ACTION: &'static str = "action";
    /// The tag of a session whose lifetime, `Timeouts::total`, has passed.
    pub const SESSION_TTL: &'static str = "session-ttl";
}

impl fmt::Display for TimeoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "time ran out: {} after {:?}", self.op, self.limit)?;
        match self.menu {
            Some(menu) if self.op == TimeoutError::ACTION => write!(f, " on {menu}")?,
            Some(menu) => write!(f, " while reading {menu}")?,
            None => {}
        }
        if let Some(dropped) = self.dropped {
            write!(f, " ({dropped})")?;
        }
        if !self.records.is_empty() {
            write!(f, "; {} complete records accepted", self.records.len())?;
        }
        f.write_str(match self.op {
            TimeoutError::CONNECT if self.reached => {
                " — the device was reached but did not answer in time: try again later, or \
                 raise Timeouts::connect"
            }
            TimeoutError::CONNECT => {
                " — the device was not reached in time: try again later, or raise \
                 Timeouts::connect"
            }
            TimeoutError::REQUEST if self.menu.is_some() => {
                " — the session is still usable: retry, or raise Timeouts::per_request"
            }
            TimeoutError::REQUEST => {
                " — the version read at open ran out, and no session was opened: connect \
                 again, or raise Timeouts::per_request"
            }
            TimeoutError::ACTION => {
                "; the action may or may not have been done — open a new session and find out \
                 whether it was done"
            }
            TimeoutError::SESSION_TTL => {
                " — open a new session, or raise Timeouts::total (at most max_total)"
            }
            _ => " — open a new session",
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
            GateError::WriteNotImplemented(menu) => write!(
                f,
                "writing is not implemented yet, and nothing was sent for {menu} — leave the \
                 write out until the crate writes"
            ),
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
    /// The session is usable: retry the read. Only while the session is open: once
    /// [`Session::is_closed`](crate::Session::is_closed) is `true`, open a new one.
    Retry,
    /// Open a new session, with a fresh password: the device was reached, and the
    /// session ended or its state is not known.
    Reconnect,
    /// The device was not reached, or was short of resources: try again later, with a fresh
    /// password, backing off —
    /// a first wait of seconds, longer each time up to a cap, never a tight loop.
    ReconnectLater,
    /// Fix the stored settings, the device's SSH service or host-key setting, the policy
    /// in code, or the process's locked-memory limit.
    FixConfig,
    /// Fix the device account: user, password, no SSH key, a group with `ssh` and `read`,
    /// `test` for ping, `reboot` for rebooting, and `write` for the other actions.
    FixAccount,
    /// Not the pinned key: re-enroll only after an operator has confirmed the key.
    ReEnroll,
    /// Store [`SshPolicy::Legacy`](crate::SshPolicy::Legacy) for the device, if the
    /// operator accepts older algorithms.
    UseLegacy,
    /// Report the error text with the device's version.
    Report,
}

/// A short text for an operator: what to do.
impl fmt::Display for Recovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Recovery::Retry => "retry the read: the session is usable",
            Recovery::Reconnect => "open a new session, with a fresh password",
            Recovery::ReconnectLater => {
                "the device was not reached or is short of resources: try again later, backing off"
            }
            Recovery::FixConfig => {
                "fix the stored settings, the device's SSH service or host key, the policy, or \
                 the locked-memory limit"
            }
            Recovery::FixAccount => {
                "fix the device account: user, password, no SSH key, a group with ssh and read, \
                 test for ping, reboot for rebooting, and write for the other actions"
            }
            Recovery::ReEnroll => {
                "re-enroll the host key only after an operator has confirmed it on the device"
            }
            Recovery::UseLegacy => {
                "store SshPolicy::Legacy for the device, if the operator accepts older \
                 algorithms"
            }
            Recovery::Report => "report the error text with the device's version",
        })
    }
}

/// A configuration value that cannot be right: a host key, a key type or an algorithm
/// name that does not parse, time limits out of range, a target value outside its set, an
/// address, an address range, a URL or a MAC address outside its forms, or a count or a
/// duration outside its range. Its message never echoes a fingerprint, a pin, a password, a
/// target value, an address, an address range, a URL or a MAC address; it may name a key
/// type, an algorithm name or a duration that was given. It implements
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

    /// What is wrong, in words. It never echoes a fingerprint, a pin, a password, a target
    /// value, an address, an address range, a URL or a MAC address; it may name a key type, an
    /// algorithm name or a duration that was given.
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
    /// [`Session::is_closed`](crate::Session::is_closed) to track. [The table on the
    /// crate page](crate#9-errors-and-what-to-do) lists every case.
    pub fn recovery(&self) -> Recovery {
        match self {
            GateError::Policy(_) => Recovery::FixConfig,
            GateError::Transport(t) => match t {
                TransportError::InvalidOptions(_)
                | TransportError::Refused {
                    resource_shortage: false,
                    ..
                }
                | TransportError::HostKey {
                    certificate: true, ..
                }
                | TransportError::UnusableHostKey {
                    certificate: true, ..
                } => Recovery::FixConfig,
                TransportError::HostKey { .. } => Recovery::ReEnroll,
                TransportError::Negotiation { .. } if t.suggests_legacy() => Recovery::UseLegacy,
                TransportError::Negotiation { .. } => match t.missing_key_type() {
                    Some(true) => Recovery::FixConfig,
                    Some(false) => Recovery::ReEnroll,
                    None => Recovery::Report,
                },
                TransportError::Refused { .. } => Recovery::ReconnectLater,
                TransportError::AuthRejected { .. } => Recovery::FixAccount,
                // A channel the device closes early may close the same way at every
                // attempt: a retry is never the answer.
                TransportError::Closed { .. } => Recovery::Reconnect,
                TransportError::Io {
                    connecting: true, ..
                } => Recovery::ReconnectLater,
                TransportError::Io { .. } => Recovery::Reconnect,
                _ => Recovery::Report,
            },
            GateError::Device(d) => match d.kind {
                DeviceErrorKind::NotEnoughPermissions => Recovery::FixAccount,
                _ => Recovery::Report,
            },
            GateError::Protocol(_) => Recovery::Report,
            GateError::Timeout(t) => match t.op {
                TimeoutError::REQUEST if t.menu.is_some() => Recovery::Retry,
                TimeoutError::CONNECT => Recovery::ReconnectLater,
                TimeoutError::ACTION => Recovery::Reconnect,
                _ => Recovery::Reconnect,
            },
            GateError::WriteNotImplemented(_) => Recovery::FixConfig,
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
            reached: false,
        })
    }

    /// A connect timeout after the device was reached; any other error as it is.
    #[cfg_attr(not(feature = "russh-transport"), allow(dead_code))]
    pub(crate) fn after_reaching(self) -> GateError {
        match self {
            GateError::Timeout(mut t) if t.op == TimeoutError::CONNECT => {
                t.reached = true;
                GateError::Timeout(t)
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::Menu;
    use crate::transport::{HostKey, HostKeyType};
    use std::time::Duration;

    /// The recovery table, as `src/lib.rs` and `docs/API.md` both hold it.
    const TABLE: &str = "| Error | `recovery()` | What to do |\n|---|---|---|\n| `Transport(HostKey)` without `certificate`; `Transport(Negotiation)` of kind `HostKey` under a typed pin, unless `suggests_legacy()` | `ReEnroll` | not the pinned key: re-enroll only after an operator has confirmed it on the device |\n| `Transport(Negotiation)` with `suggests_legacy()` | `UseLegacy` | store `SshPolicy::Legacy` for the device, if the operator accepts older algorithms |\n| `Transport(AuthRejected)`; `Device` of kind `NotEnoughPermissions` | `FixAccount` | fix the account: user, password, no SSH key, a group with the `ssh` and `read` policies, `test` for ping, `reboot` for rebooting, and `write` for the other actions |\n| `Transport(InvalidOptions)`; `Transport(Refused)` without `resource_shortage`; `Transport(HostKey)` or `Transport(UnusableHostKey)` with `certificate`; `Transport(Negotiation)` of kind `HostKey` from the enrollment probe under a key type, unless `suggests_legacy()`; `Policy(_)`; `WriteNotImplemented`; `ConfigError`; `SecretError` | `FixConfig` | fix the stored settings, the device's SSH service or host-key setting, the policy in code, or the process's locked-memory limit |\n| `Transport(Io)` with `connecting`; `Timeout` of `ssh-connect`; `Transport(Refused)` with `resource_shortage` | `ReconnectLater` | the device was not reached, or is short of resources: try again later, backing off — seconds at first, longer each time up to a cap, never a tight loop |\n| `Transport(Io)` without `connecting`; `Transport(Closed)`; `Timeout` of `session-ttl`; `Timeout` of `request` with no menu (the version read at open); `Timeout` of `action` (the action may or may not have been done: find out on the new session); `Timeout` of any other tag, from a consumer's transport | `Reconnect` | open a new session, with a fresh password |\n| `Timeout` of `request` with a menu | `Retry` | the session is usable: retry the read, while `is_closed()` is `false` |\n| `Protocol(_)`; `Device` of kind `BadCommand`, `SyntaxError`, `ExpectedEnd` or `Prompted`; `Transport(UnusableHostKey)` without `certificate`; any other `Negotiation`; a variant a later release adds | `Report` | report the error text — it holds no values — with the device's version |";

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
        probe: bool,
    ) -> GateError {
        GateError::Transport(TransportError::Negotiation {
            kind,
            offered: offered.iter().map(|s| s.to_string()).collect(),
            pinned_type: pinned,
            probe,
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
            reached: false,
        })
    }

    fn device(kind: DeviceErrorKind) -> GateError {
        GateError::Device(DeviceError {
            menu: Some(Menu::Interface),
            kind,
            message: String::new(),
        })
    }

    fn host_key(certificate: bool) -> GateError {
        GateError::Transport(TransportError::HostKey {
            pinned: pin(),
            observed: None,
            certificate,
            detail: String::new(),
        })
    }

    fn io(connecting: bool) -> GateError {
        GateError::Transport(TransportError::Io {
            detail: String::new(),
            connecting,
        })
    }

    /// A device without a host key of the pinned type is a host-key change, whatever it
    /// offered; an empty offer never claims a missing algorithm or points to Legacy. From
    /// the enrollment probe, it is the probe's key type to fix.
    #[test]
    fn a_host_key_type_mismatch_reads_as_a_key_change() {
        for offered in [&["ssh-rsa"][..], &[]] {
            let e = negotiation(
                NegotiationKind::HostKey,
                offered,
                Some(HostKeyType::Ed25519),
                false,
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
            let probe = negotiation(
                NegotiationKind::HostKey,
                offered,
                Some(HostKeyType::Ed25519),
                true,
            );
            let text = probe.to_string();
            assert!(
                text.contains("has no host key of type ssh-ed25519"),
                "{text}"
            );
            assert!(text.contains("enroll without a key type"), "{text}");
            assert_eq!(probe.recovery(), Recovery::FixConfig);
        }
        let untyped = negotiation(NegotiationKind::HostKey, &[], None, false).to_string();
        assert!(
            !untyped.contains("share no algorithm") && !untyped.contains("Legacy"),
            "{untyped}"
        );
    }

    /// "Only older algorithms" only when the offer holds nothing else.
    #[test]
    fn the_legacy_text_says_only_what_the_offer_holds() {
        let only = negotiation(
            NegotiationKind::KeyExchange,
            &["diffie-hellman-group1-sha1", "ext-info-s"],
            None,
            false,
        )
        .to_string();
        assert!(
            only.contains("the device offers only older algorithms (diffie-hellman-group1-sha1)"),
            "{only}"
        );
        let mixed = negotiation(
            NegotiationKind::KeyExchange,
            &["diffie-hellman-group1-sha1", "sntrup761x25519-sha512"],
            None,
            false,
        )
        .to_string();
        assert!(
            mixed.contains(
                "SshPolicy::Legacy meets the device's offer (older algorithms: \
                 diffie-hellman-group1-sha1)"
            ) && !mixed.contains("only older"),
            "{mixed}"
        );
    }

    /// Every row of the table, walked with a representative error of each case; every
    /// error's text holds one ` — `, with the action after it; and the table itself,
    /// character for character, in the two documents that show it.
    #[test]
    fn the_recovery_table_holds_for_every_case_and_in_every_document() {
        use Recovery::*;
        let closed = |ended| {
            GateError::Transport(TransportError::Closed {
                detail: String::new(),
                session_ended: ended,
            })
        };
        let refused = |resource_shortage| {
            GateError::Transport(TransportError::Refused {
                detail: String::new(),
                resource_shortage,
            })
        };
        let unusable = |certificate| {
            GateError::Transport(TransportError::UnusableHostKey {
                certificate,
                detail: String::new(),
            })
        };
        let cases: Vec<(GateError, Recovery)> = vec![
            (host_key(false), ReEnroll),
            (
                negotiation(
                    NegotiationKind::HostKey,
                    &["ssh-rsa"],
                    Some(HostKeyType::Ed25519),
                    false,
                ),
                ReEnroll,
            ),
            (
                negotiation(
                    NegotiationKind::KeyExchange,
                    &["diffie-hellman-group1-sha1"],
                    None,
                    false,
                ),
                UseLegacy,
            ),
            (
                negotiation(
                    NegotiationKind::HostKey,
                    &["ssh-rsa"],
                    Some(HostKeyType::Rsa),
                    true,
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
            (refused(false), FixConfig),
            (GateError::WriteNotImplemented(Menu::IpAddress), FixConfig),
            (refused(true), ReconnectLater),
            (host_key(true), FixConfig),
            (unusable(true), FixConfig),
            (
                negotiation(
                    NegotiationKind::HostKey,
                    &["ssh-ed25519"],
                    Some(HostKeyType::EcdsaP256),
                    true,
                ),
                FixConfig,
            ),
            (
                GateError::Policy(PolicyError::NotAllowed(Menu::User)),
                FixConfig,
            ),
            (
                GateError::Policy(PolicyError::FloorMenuNamed(Menu::User)),
                FixConfig,
            ),
            (
                GateError::Policy(PolicyError::OutputOfAnotherCommand(Menu::Radius)),
                FixConfig,
            ),
            (io(true), ReconnectLater),
            (timeout(TimeoutError::CONNECT, None), ReconnectLater),
            (
                timeout(TimeoutError::CONNECT, None).after_reaching(),
                ReconnectLater,
            ),
            (io(false), Reconnect),
            (closed(true), Reconnect),
            (
                timeout(TimeoutError::SESSION_TTL, Some(Menu::Interface)),
                Reconnect,
            ),
            (timeout(TimeoutError::REQUEST, None), Reconnect),
            (
                timeout(TimeoutError::ACTION, Some(Menu::Interface)),
                Reconnect,
            ),
            (timeout("consumer-op", Some(Menu::Interface)), Reconnect),
            (timeout(TimeoutError::REQUEST, Some(Menu::Interface)), Retry),
            (closed(false), Reconnect),
            (device(DeviceErrorKind::BadCommand), Report),
            (device(DeviceErrorKind::SyntaxError), Report),
            (device(DeviceErrorKind::Prompted), Report),
            (unusable(false), Report),
            (
                negotiation(NegotiationKind::Cipher, &["aes128-ctr"], None, false),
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
            let text = error.to_string();
            assert_eq!(text.matches(" — ").count(), 1, "{text}");
            assert!(!text.ends_with(" — "), "{text}");
        }
        assert_eq!(
            timeout(TimeoutError::ACTION, Some(Menu::Interface)).to_string(),
            "timeout: time ran out: action after 1s on /interface; the action may or may not \
             have been done — open a new session and find out whether it was done"
        );
        assert_eq!(ConfigError::new("x").recovery(), FixConfig);
        for recovery in [
            Retry,
            Reconnect,
            ReconnectLater,
            FixConfig,
            FixAccount,
            ReEnroll,
            UseLegacy,
            Report,
        ] {
            assert!(!recovery.to_string().is_empty());
            assert!(
                TABLE.contains(&format!("| `{recovery:?}` |")),
                "{recovery:?}"
            );
        }

        let root = env!("CARGO_MANIFEST_DIR");
        let read = |rel: &str| std::fs::read_to_string(format!("{root}/{rel}")).unwrap();
        let crate_docs: String = read("src/lib.rs")
            .lines()
            .filter_map(|l| l.strip_prefix("//! ").or_else(|| l.strip_prefix("//!")))
            .collect::<Vec<_>>()
            .join("\n");
        for (name, text) in [
            ("src/lib.rs", crate_docs),
            ("docs/API.md", read("docs/API.md")),
        ] {
            assert!(
                text.contains(TABLE),
                "{name} does not hold the recovery table as it is"
            );
        }
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0
//! The transport abstraction, and what a transport needs to connect to one device.
//!
//! Everything above the wire — the policy, building the command, parsing and redaction —
//! is written against [`Transport`], never against an SSH library. A transport carries a
//! [`Command`] the crate built and returns what the device wrote, as an [`Output`]. It
//! never sees the consumer's request, and it cannot widen what the policy allowed: the
//! session judges the request before the transport is called, and parses and redacts
//! what comes back after.
//!
//! The implementation is `russh_transport::RusshTransport`, real SSH, behind the
//! `russh-transport` feature. The abstraction is where a later transport — the binary
//! API over TLS — fits, with the policy, the parser and redaction unchanged above it.

use std::fmt;
use std::str::FromStr;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use krypto::SecretString;

use crate::error::{ConfigError, GateError, TransportError};
use crate::wire::printable;

/// The most output the crate holds for one command: 8 MiB, standard output and standard
/// error together. Output past it is refused, not truncated, and dropped.
pub const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

/// The terminal controls the crate appends to the user name, after `+`: `c` turns
/// console colours off and `t` turns terminal auto-detection off, as MikroTik's manual
/// gives them. The consumer's user name may not carry `+` itself.
pub const TERMINAL_SUFFIX: &str = "ct";

/// A command the crate built: one line, from the crate's own text and, for a monitor, a
/// checked [`Target`](crate::Target) in double quotes. It cannot be made outside the crate,
/// so a transport can only ever carry what the session built:
///
/// ```compile_fail,E0451
/// let command = mikrotik_gate::Command { text: String::from("/user print") };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    text: String,
}

impl Command {
    /// A command from the crate's own text, and at most one checked target value. Never from
    /// any other text the consumer supplied.
    pub(crate) fn new(text: String) -> Command {
        debug_assert!(!text.contains(['\n', '\r']));
        Command { text }
    }

    /// The command line, exactly as it is sent.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// How a command's output ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutputEnd {
    /// The device ended the command: the output is all it wrote.
    Complete,
    /// A time limit ran out while the device was still writing. `op` and `limit` are
    /// those of [`TimeoutError`](crate::TimeoutError).
    TimedOut {
        /// The operation that ran out: [`TimeoutError::REQUEST`](crate::TimeoutError::REQUEST)
        /// or [`TimeoutError::SESSION_TTL`](crate::TimeoutError::SESSION_TTL).
        op: &'static str,
        /// The limit that ran out.
        limit: Duration,
    },
    /// The output passed [`MAX_OUTPUT_BYTES`]; the transport stopped reading.
    /// `dropped` is how many bytes it read past the bound and dropped.
    Overflow {
        /// Bytes read past the bound and dropped.
        dropped: usize,
    },
}

/// What the device wrote in answer to one command. A transport builds it with
/// [`Output::new`], bound to the command it was given; only the crate can read it, through
/// the strict parser and redaction ([`Authorized::read`](crate::Authorized::read)), and
/// only as the answer to that command: an authorization refuses the output of another
/// command, so one menu's output is never read, nor its secrets shown, under another
/// menu's policy. Nothing of it reaches the consumer any other way — a consumer that runs
/// a transport itself cannot read the device's raw text:
///
/// ```compile_fail,E0616
/// use mikrotik_gate::{Access, Menu, Output, OutputEnd, Policy, Request};
/// let policy = Policy::builder(Access::ReadOnly).allow(Menu::SystemIdentity).build().unwrap();
/// let authorized = policy.authorize(Request::list(Menu::SystemIdentity)).unwrap();
/// let output = Output::new(
///     authorized.command(),
///     b"secret".to_vec(),
///     Vec::new(),
///     Some(0),
///     OutputEnd::Complete,
/// );
/// let raw = output.stdout;
/// ```
///
/// It has no `Clone`, `PartialEq` or `Eq`, so the raw text cannot be probed by comparison
/// either.
pub struct Output {
    /// The command the output answers: the one the transport was given.
    pub(crate) command: Command,
    /// What the device wrote on standard output.
    pub(crate) stdout: Vec<u8>,
    /// What the device wrote on standard error.
    pub(crate) stderr: Vec<u8>,
    /// The command's exit status, if the device sent one. A status other than 0 with
    /// output that is not a console error the crate recognises is a protocol error.
    pub(crate) exit_status: Option<u32>,
    /// How the output ended.
    pub(crate) end: OutputEnd,
}

impl Output {
    /// An output, for a transport to return: what the device wrote in answer to
    /// `command`, the command the transport was given. It is read only as the answer to
    /// that command.
    pub fn new(
        command: &Command,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        exit_status: Option<u32>,
        end: OutputEnd,
    ) -> Output {
        Output {
            command: command.clone(),
            stdout,
            stderr,
            exit_status,
            end,
        }
    }
}

/// The device's text is not printed: it has not been through the parser.
impl fmt::Debug for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Output")
            .field("command", &self.command.as_str())
            .field("stdout_len", &self.stdout.len())
            .field("stderr_len", &self.stderr.len())
            .field("exit_status", &self.exit_status)
            .field("end", &self.end)
            .finish()
    }
}

/// What a stream's command wrote since the last read, and whether it goes on, for a
/// transport to return from [`Transport::read_stream`]. A transport builds it with
/// [`StreamOutput::new`], bound to the stream's command; only the crate reads it, through
/// the strict parser and redaction, and only as the output of that command. As with
/// [`Output`], nothing of it reaches the consumer any other way:
///
/// ```compile_fail,E0616
/// use mikrotik_gate::{Access, Menu, Operation, Policy, Request, StreamOutput, StreamOutputEnd};
/// let policy = Policy::builder(Access::ReadOnly)
///     .allow(Menu::Log)
///     .allow_operation(Menu::Log, Operation::Follow)
///     .build()
///     .unwrap();
/// let authorized = policy.authorize(Request::new(Menu::Log, Operation::Follow)).unwrap();
/// let output = StreamOutput::new(
///     authorized.command(),
///     b"secret".to_vec(),
///     Vec::new(),
///     StreamOutputEnd::Running,
/// );
/// let raw = output.stdout;
/// ```
pub struct StreamOutput {
    /// The command the output answers: the stream's.
    pub(crate) command: Command,
    /// What the device wrote on standard output since the last read.
    pub(crate) stdout: Vec<u8>,
    /// What the device wrote on standard error since the last read.
    pub(crate) stderr: Vec<u8>,
    /// Whether the stream goes on, and if not, what ended it.
    pub(crate) end: StreamOutputEnd,
}

impl StreamOutput {
    /// A stream's output, for a transport to return: what the device wrote since the last
    /// read in answer to `command`, the stream's command, and how the read ended.
    pub fn new(
        command: &Command,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        end: StreamOutputEnd,
    ) -> StreamOutput {
        StreamOutput {
            command: command.clone(),
            stdout,
            stderr,
            end,
        }
    }
}

/// The device's text is not printed: it has not been through the parser.
impl fmt::Debug for StreamOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamOutput")
            .field("command", &self.command.as_str())
            .field("stdout_len", &self.stdout.len())
            .field("stderr_len", &self.stderr.len())
            .field("end", &self.end)
            .finish()
    }
}

/// How a read of a stream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamOutputEnd {
    /// Output arrived, and the command still runs: more may come.
    Running,
    /// The deadline the session gave passed.
    Deadline,
    /// The session's lifetime, [`Timeouts::total`], passed.
    SessionLifetime,
    /// The device ended the command. `exit_status` is the command's exit status, if the
    /// device sent one.
    DeviceEnded {
        /// The exit status, if the device sent one.
        exit_status: Option<u32>,
    },
}

/// The error of a stream method a transport does not implement: it cannot run a stream,
/// and nothing was sent.
fn cannot_stream() -> GateError {
    GateError::Transport(TransportError::InvalidOptions(
        "this transport cannot run a stream: it does not implement the stream methods of \
         Transport"
            .to_string(),
    ))
}

/// A byte transport beneath the session: it runs one command the crate built and
/// returns what the device wrote.
///
/// The time limits in [`Timeouts`] are the transport's to keep; a stream's duration is the
/// session's, given to [`read_stream`](Self::read_stream) as a deadline.
#[async_trait]
pub trait Transport: Send + Sized {
    /// Run `command` and return what the device wrote, built with `Output::new(command, …)`:
    /// the session refuses an output bound to another command. Commands are run one at a
    /// time, in order, and an output never holds what belongs to another command.
    async fn run(&mut self, command: &Command) -> Result<Output, GateError>;

    /// Open a stream: start `command`, an operation that does not end on its own, and
    /// return once it runs. While it is open the transport runs nothing else; a stream left
    /// open is closed before the next command starts, and at [`close`](Self::close). By
    /// default it fails, as `Transport(InvalidOptions)`, for a transport that cannot run a
    /// stream; nothing is sent.
    async fn open_stream(&mut self, command: &Command) -> Result<(), GateError> {
        let _ = command;
        Err(cannot_stream())
    }

    /// Read what the open stream's command wrote next, built with
    /// `StreamOutput::new(command, …)` for the stream's command: wait until output arrives,
    /// the device ends the command, `deadline` passes or the session's lifetime does, and
    /// say which ([`StreamOutputEnd`]). By default it fails, as `Transport(InvalidOptions)`.
    async fn read_stream(&mut self, deadline: Instant) -> Result<StreamOutput, GateError> {
        let _ = deadline;
        Err(cannot_stream())
    }

    /// Close the open stream, which stops its command on the device. It returns no device
    /// text. By default it does nothing: a transport that cannot run a stream has none open.
    async fn close_stream(&mut self) {}

    /// End the connection. It returns no device text.
    async fn close(self) -> Result<(), GateError>;

    /// The host key the device presented, with its type, for the session's facts; `None` for a
    /// transport without one, which is the default.
    fn host_key(&self) -> Option<HostKey> {
        None
    }

    /// The algorithms outside the SSH library's default set this connection was allowed
    /// to use, for the session's facts; empty by default.
    fn extra_algorithms(&self) -> Vec<ExtraAlgorithm> {
        Vec::new()
    }

    /// Whether the transport can no longer run a command: its connection has ended or its
    /// lifetime has passed. `false` by default, for a transport that cannot tell.
    fn is_closed(&self) -> bool {
        false
    }

    /// Whether the device accepted the command of the last [`run`](Self::run) before the run
    /// ended — for SSH, the device's success reply to the exec request arrived. The session
    /// asks it when a run fails, and only
    /// then reads a connection that ended as the outcome of an action that takes the device
    /// away. `false` by default, for a transport that cannot tell: its failures stay errors.
    fn command_sent(&self) -> bool {
        false
    }
}

/// The type of an SSH host key, by the name OpenSSH gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostKeyType {
    /// `ssh-ed25519`: what new RouterOS installations get.
    Ed25519,
    /// `ecdsa-sha2-nistp256`.
    EcdsaP256,
    /// `ecdsa-sha2-nistp384`.
    EcdsaP384,
    /// `ecdsa-sha2-nistp521`.
    EcdsaP521,
    /// `ssh-rsa`: what upgraded RouterOS installations keep. Verified with `rsa-sha2-512`
    /// or `rsa-sha2-256`; SHA-1 `ssh-rsa` signatures only under [`SshPolicy::Legacy`] or
    /// with [`ExtraAlgorithm::HostKeySshRsa`].
    Rsa,
}

impl HostKeyType {
    /// Every host-key type.
    pub const ALL: &'static [HostKeyType] = &[
        HostKeyType::Ed25519,
        HostKeyType::EcdsaP256,
        HostKeyType::EcdsaP384,
        HostKeyType::EcdsaP521,
        HostKeyType::Rsa,
    ];

    /// The name OpenSSH gives the key type: `ssh-ed25519`.
    pub fn name(self) -> &'static str {
        match self {
            HostKeyType::Ed25519 => "ssh-ed25519",
            HostKeyType::EcdsaP256 => "ecdsa-sha2-nistp256",
            HostKeyType::EcdsaP384 => "ecdsa-sha2-nistp384",
            HostKeyType::EcdsaP521 => "ecdsa-sha2-nistp521",
            HostKeyType::Rsa => "ssh-rsa",
        }
    }
}

impl fmt::Display for HostKeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for HostKeyType {
    type Err = ConfigError;

    fn from_str(name: &str) -> Result<Self, ConfigError> {
        HostKeyType::ALL
            .iter()
            .copied()
            .find(|t| t.name() == name)
            .ok_or_else(|| {
                ConfigError::new(format!(
                    "«{}» is not a host-key type: use one of ssh-ed25519, ecdsa-sha2-nistp256, \
                     ecdsa-sha2-nistp384, ecdsa-sha2-nistp521, ssh-rsa",
                    printable(name)
                ))
            })
    }
}

/// A host key: its SHA-256 fingerprint, in the form OpenSSH shows it — `SHA256:`
/// followed by 43 base64 characters — and, when known, its type. As a pin it is what the
/// device must present; observed, it is what the device did present, always with its
/// type.
///
/// It reads and writes as `<type> <fingerprint>`, or as the bare fingerprint:
/// `ssh-ed25519 SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s`, or
/// `SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s`. Store the typed form; a bare
/// fingerprint is accepted for stores that hold only that. Pinned with a type, the
/// negotiation offers only that type's host-key algorithms. Pinned without, every type is
/// offered and the fingerprint alone is compared: a RouterOS device presents one host key,
/// of the type it is configured with.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostKey {
    key_type: Option<HostKeyType>,
    fingerprint: String,
}

fn checked_fingerprint(fingerprint: &str) -> Result<String, ConfigError> {
    if is_fingerprint(fingerprint) {
        Ok(fingerprint.to_string())
    } else {
        Err(ConfigError::new(
            "the host-key fingerprint is not of the form SHA256: followed by 43 base64 \
             characters, as OpenSSH and observe_host_key give it",
        ))
    }
}

impl HostKey {
    /// A host key from its type and fingerprint. A fingerprint not of the form
    /// `SHA256:` and 43 base64 characters is refused, without echoing it.
    pub fn new(key_type: HostKeyType, fingerprint: &str) -> Result<HostKey, ConfigError> {
        Ok(HostKey {
            key_type: Some(key_type),
            fingerprint: checked_fingerprint(fingerprint)?,
        })
    }

    /// A host key from its fingerprint alone, as an application may have stored it. A
    /// fingerprint not of the form `SHA256:` and 43 base64 characters is refused.
    pub fn fingerprint_only(fingerprint: &str) -> Result<HostKey, ConfigError> {
        Ok(HostKey {
            key_type: None,
            fingerprint: checked_fingerprint(fingerprint)?,
        })
    }

    /// The key's type, when known. An observed key always has one.
    pub fn key_type(&self) -> Option<HostKeyType> {
        self.key_type
    }

    /// The fingerprint: `SHA256:` and 43 base64 characters.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

/// `<type> <fingerprint>`, or the bare fingerprint when the type is not known.
impl fmt::Display for HostKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.key_type {
            Some(key_type) => write!(f, "{key_type} {}", self.fingerprint),
            None => f.write_str(&self.fingerprint),
        }
    }
}

impl FromStr for HostKey {
    type Err = ConfigError;

    /// `<type> <fingerprint>`, separated by one space, or the bare fingerprint.
    fn from_str(text: &str) -> Result<Self, ConfigError> {
        match text.split_once(' ') {
            Some((key_type, fingerprint)) => {
                // The text may be a stored pin: an error names no part of it.
                let key_type = key_type.parse().map_err(|_| {
                    ConfigError::new(
                        "the host key's type is not one of ssh-ed25519, ecdsa-sha2-nistp256, \
                         ecdsa-sha2-nistp384, ecdsa-sha2-nistp521, ssh-rsa",
                    )
                })?;
                HostKey::new(key_type, fingerprint)
            }
            None => HostKey::fingerprint_only(text),
        }
    }
}

/// Whether `pin` has the form of a SHA-256 fingerprint: `SHA256:` followed by exactly 43
/// characters from `A–Z a–z 0–9 + /`, the base64 of 32 bytes without padding. The last
/// character carries only four bits, so it is one of `A E I M Q U Y c g k o s w 0 4 8`.
fn is_fingerprint(pin: &str) -> bool {
    pin.strip_prefix("SHA256:").is_some_and(|b64| {
        b64.len() == 43
            && b64
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
            && b64.ends_with(|c: char| "AEIMQUYcgkosw048".contains(c))
    })
}

/// An SSH algorithm outside the default set of the SSH library the crate uses, which the
/// consumer allows for one device. It is offered after every default of its kind, so a
/// device that has a default uses that. What the policy allows is visible in the
/// session's facts and in the log; which algorithm the connection negotiated is not
/// reported. There is no null cipher, no 3DES and no `hmac-md5` among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExtraAlgorithm {
    /// Key exchange `ecdh-sha2-nistp256`.
    KexEcdhNistp256,
    /// Key exchange `ecdh-sha2-nistp384`.
    KexEcdhNistp384,
    /// Key exchange `ecdh-sha2-nistp521`.
    KexEcdhNistp521,
    /// Key exchange `diffie-hellman-group14-sha1` (SHA-1).
    KexDhGroup14Sha1,
    /// Key exchange `diffie-hellman-group-exchange-sha1` (SHA-1).
    KexDhGroupExchangeSha1,
    /// Key exchange `diffie-hellman-group1-sha1` (SHA-1, 1024-bit).
    KexDhGroup1Sha1,
    /// Cipher `aes128-gcm@openssh.com`.
    CipherAes128Gcm,
    /// Cipher `aes128-cbc`.
    CipherAes128Cbc,
    /// Cipher `aes192-cbc`.
    CipherAes192Cbc,
    /// Cipher `aes256-cbc`.
    CipherAes256Cbc,
    /// MAC `hmac-sha1`.
    MacHmacSha1,
    /// MAC `hmac-sha1-etm@openssh.com`.
    MacHmacSha1Etm,
    /// Host-key signature `ssh-rsa`: RSA with SHA-1, for an RSA host key that cannot sign
    /// with `rsa-sha2-512` or `rsa-sha2-256`.
    HostKeySshRsa,
}

impl ExtraAlgorithm {
    /// The SHA-1 and CBC algorithms an older device may need: the SHA-1 key exchanges,
    /// the AES-CBC ciphers, the SHA-1 MACs and `ssh-rsa` host-key signatures. An application that stores a per-device
    /// «legacy» flag maps it with [`SshPolicy::Legacy`], which offers exactly these.
    /// Stronger first within each kind, as SSH takes the first name both sides have.
    pub const LEGACY: &'static [ExtraAlgorithm] = &[
        ExtraAlgorithm::KexDhGroupExchangeSha1,
        ExtraAlgorithm::KexDhGroup14Sha1,
        ExtraAlgorithm::KexDhGroup1Sha1,
        ExtraAlgorithm::CipherAes256Cbc,
        ExtraAlgorithm::CipherAes192Cbc,
        ExtraAlgorithm::CipherAes128Cbc,
        ExtraAlgorithm::MacHmacSha1Etm,
        ExtraAlgorithm::MacHmacSha1,
        ExtraAlgorithm::HostKeySshRsa,
    ];

    /// Every algorithm a consumer can allow outside the default set.
    pub const ALL: &'static [ExtraAlgorithm] = &[
        ExtraAlgorithm::KexEcdhNistp256,
        ExtraAlgorithm::KexEcdhNistp384,
        ExtraAlgorithm::KexEcdhNistp521,
        ExtraAlgorithm::KexDhGroup14Sha1,
        ExtraAlgorithm::KexDhGroupExchangeSha1,
        ExtraAlgorithm::KexDhGroup1Sha1,
        ExtraAlgorithm::CipherAes128Gcm,
        ExtraAlgorithm::CipherAes128Cbc,
        ExtraAlgorithm::CipherAes192Cbc,
        ExtraAlgorithm::CipherAes256Cbc,
        ExtraAlgorithm::MacHmacSha1,
        ExtraAlgorithm::MacHmacSha1Etm,
        ExtraAlgorithm::HostKeySshRsa,
    ];

    /// The algorithm's SSH name.
    pub fn name(self) -> &'static str {
        match self {
            ExtraAlgorithm::KexEcdhNistp256 => "ecdh-sha2-nistp256",
            ExtraAlgorithm::KexEcdhNistp384 => "ecdh-sha2-nistp384",
            ExtraAlgorithm::KexEcdhNistp521 => "ecdh-sha2-nistp521",
            ExtraAlgorithm::KexDhGroup14Sha1 => "diffie-hellman-group14-sha1",
            ExtraAlgorithm::KexDhGroupExchangeSha1 => "diffie-hellman-group-exchange-sha1",
            ExtraAlgorithm::KexDhGroup1Sha1 => "diffie-hellman-group1-sha1",
            ExtraAlgorithm::CipherAes128Gcm => "aes128-gcm@openssh.com",
            ExtraAlgorithm::CipherAes128Cbc => "aes128-cbc",
            ExtraAlgorithm::CipherAes192Cbc => "aes192-cbc",
            ExtraAlgorithm::CipherAes256Cbc => "aes256-cbc",
            ExtraAlgorithm::MacHmacSha1 => "hmac-sha1",
            ExtraAlgorithm::MacHmacSha1Etm => "hmac-sha1-etm@openssh.com",
            ExtraAlgorithm::HostKeySshRsa => "ssh-rsa",
        }
    }
}

impl fmt::Display for ExtraAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for ExtraAlgorithm {
    type Err = ConfigError;

    fn from_str(name: &str) -> Result<Self, ConfigError> {
        ExtraAlgorithm::ALL
            .iter()
            .copied()
            .find(|a| a.name() == name)
            .ok_or_else(|| {
                ConfigError::new(format!(
                    "«{}» is not an algorithm a consumer can allow outside the default set: use \
                     one of {}",
                    printable(name),
                    extra_names()
                ))
            })
    }
}

/// The SSH algorithm policy for one device — always per device, never global.
///
/// - [`SshPolicy::Modern`], the default: the SSH library's default set without `ssh-rsa`
///   (SHA-1) host-key signatures, which the crate assumes RouterOS v7 meets; an RSA host
///   key is verified with `rsa-sha2-512` or `rsa-sha2-256`.
/// - [`SshPolicy::Legacy`]: `Modern` plus every algorithm of [`ExtraAlgorithm::LEGACY`] —
///   the SHA-1 key exchanges, AES-CBC, the SHA-1 MACs and `ssh-rsa` host-key signatures —
///   which RouterOS v6 devices commonly need. The older algorithms are offered after the
///   modern ones, so a device that has a modern one uses it.
/// - [`SshPolicy::Custom`]: `Modern` plus exactly the listed algorithms.
///
/// It reads and writes as `modern`, `legacy` or `custom:<name>,<name>…`, so an application
/// can store it beside the device:
///
/// ```
/// use mikrotik_gate::SshPolicy;
/// let policy: SshPolicy = "legacy".parse().unwrap();
/// assert!(policy.is_legacy());
/// assert_eq!(policy.to_string(), "legacy");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum SshPolicy {
    /// The SSH library's default set.
    #[default]
    Modern,
    /// `Modern` and [`ExtraAlgorithm::LEGACY`].
    Legacy,
    /// `Modern` and exactly these algorithms.
    Custom(Vec<ExtraAlgorithm>),
}

impl SshPolicy {
    /// The algorithms this policy offers beyond the default set, in the order offered.
    pub fn extra_algorithms(&self) -> Vec<ExtraAlgorithm> {
        match self {
            SshPolicy::Modern => Vec::new(),
            SshPolicy::Legacy => ExtraAlgorithm::LEGACY.to_vec(),
            SshPolicy::Custom(extra) => extra.clone(),
        }
    }

    /// Whether the policy allows any algorithm of [`ExtraAlgorithm::LEGACY`]: a SHA-1 key
    /// exchange, CBC, a SHA-1 MAC or `ssh-rsa` (SHA-1) host-key signatures. Such a
    /// connection is logged at `warn`.
    pub fn is_legacy(&self) -> bool {
        self.extra_algorithms()
            .iter()
            .any(|a| ExtraAlgorithm::LEGACY.contains(a))
    }
}

/// `modern`, `legacy`, or `custom:` and the SSH names, comma-separated.
impl fmt::Display for SshPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SshPolicy::Modern => f.write_str("modern"),
            SshPolicy::Legacy => f.write_str("legacy"),
            SshPolicy::Custom(extra) => {
                let names: Vec<&str> = extra.iter().map(|a| a.name()).collect();
                write!(f, "custom:{}", names.join(","))
            }
        }
    }
}

/// Every name of [`ExtraAlgorithm::ALL`], comma-separated.
fn extra_names() -> String {
    ExtraAlgorithm::ALL
        .iter()
        .map(|a| a.name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `modern`, `legacy`, or `custom:` and at least one SSH name, comma-separated, each
/// once. An error names no part of the text but an algorithm it names twice.
impl FromStr for SshPolicy {
    type Err = ConfigError;

    fn from_str(text: &str) -> Result<Self, ConfigError> {
        match text {
            "modern" => Ok(SshPolicy::Modern),
            "legacy" => Ok(SshPolicy::Legacy),
            _ => {
                let names = text.strip_prefix("custom:").ok_or_else(|| {
                    ConfigError::new(
                        "the text is not an SSH policy: use modern, legacy, or \
                         custom:<name>,<name>…",
                    )
                })?;
                let extra = names
                    .split(',')
                    .filter(|n| !n.is_empty())
                    .map(|n| {
                        n.parse::<ExtraAlgorithm>().map_err(|_| {
                            ConfigError::new(format!(
                                "the custom SSH policy names an algorithm a consumer cannot \
                                 allow: use only {}",
                                extra_names()
                            ))
                        })
                    })
                    .collect::<Result<Vec<ExtraAlgorithm>, ConfigError>>()?;
                if extra.is_empty() {
                    return Err(ConfigError::new(
                        "the custom SSH policy names no algorithm: use modern for the default set",
                    ));
                }
                if let Some(twice) = extra
                    .iter()
                    .enumerate()
                    .find(|(at, a)| extra[..*at].contains(a))
                    .map(|(_, a)| a)
                {
                    return Err(ConfigError::new(format!(
                        "the custom SSH policy names {twice} twice: name each algorithm once"
                    )));
                }
                Ok(SshPolicy::Custom(extra))
            }
        }
    }
}

/// Time limits, kept by the transport. All of them are validated before anything
/// connects; a value outside its range is refused, never clamped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// The time to connect: the TCP connection, the SSH handshake, the host-key check
    /// and the login, counted from the start, never past `total`. The enrollment probe
    /// runs under it too. At least one second, and at most `total`.
    pub connect: Duration,
    /// The time for each request: the command and all of its output, never past
    /// `total`. At least one second.
    pub per_request: Duration,
    /// This session's lifetime, counted from the start of the connection. Once it has
    /// passed, every request is refused as `session-ttl`, whatever the activity. At
    /// least one second, and at most `max_total`.
    pub total: Duration,
    /// The absolute ceiling on any session's lifetime: the consumer's choice, made once,
    /// between [`MIN_CEILING`](Self::MIN_CEILING) and [`MAX_CEILING`](Self::MAX_CEILING).
    pub max_total: Duration,
}

impl Timeouts {
    /// The lower bound on [`max_total`](Self::max_total): one minute.
    pub const MIN_CEILING: Duration = Duration::from_secs(60);
    /// The upper bound on [`max_total`](Self::max_total): ten minutes.
    pub const MAX_CEILING: Duration = Duration::from_secs(600);

    /// Check every limit, fail-closed. The message names the limit, the value given and
    /// the range.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_total < Self::MIN_CEILING || self.max_total > Self::MAX_CEILING {
            return Err(ConfigError::new(format!(
                "Timeouts::max_total is {:?}: the ceiling must be between {:?} and {:?}; \
                 nothing is clamped",
                self.max_total,
                Self::MIN_CEILING,
                Self::MAX_CEILING
            )));
        }
        if self.total < Duration::from_secs(1) || self.total > self.max_total {
            return Err(ConfigError::new(format!(
                "Timeouts::total is {:?}: a session's lifetime must be at least 1s and at \
                 most max_total ({:?}); nothing is clamped",
                self.total, self.max_total
            )));
        }
        for (name, value) in [("connect", self.connect), ("per_request", self.per_request)] {
            if value < Duration::from_secs(1) || value > Self::MAX_CEILING {
                return Err(ConfigError::new(format!(
                    "Timeouts::{name} is {value:?}: it must be at least 1s and at most {:?}; \
                     nothing is clamped",
                    Self::MAX_CEILING
                )));
            }
        }
        if self.connect > self.total {
            return Err(ConfigError::new(format!(
                "Timeouts::connect is {:?}: connecting is part of the session and must be at \
                 most total ({:?}); nothing is clamped",
                self.connect, self.total
            )));
        }
        Ok(())
    }
}

impl Default for Timeouts {
    /// 30 seconds to connect, 60 per request, five minutes for the session and as the
    /// ceiling.
    fn default() -> Self {
        Timeouts {
            connect: Duration::from_secs(30),
            per_request: Duration::from_secs(60),
            total: Duration::from_secs(300),
            max_total: Duration::from_secs(300),
        }
    }
}

/// Everything a transport needs to connect to one device and log in.
///
/// The password is a [`SecretString`] and nothing else; a plain string does not fit:
///
/// ```compile_fail,E0308
/// let options = mikrotik_gate::ConnectOptions::new(
///     "192.0.2.1",
///     "reader",
///     String::from("plain text"),
///     "ssh-ed25519 SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s".parse().unwrap(),
/// );
/// ```
pub struct ConnectOptions {
    /// Host name or address. Refused if empty or holding whitespace or a control
    /// character.
    pub host: String,
    /// Port: 22 by default. Port 0 is refused.
    pub port: u16,
    /// The RouterOS user. Refused if empty, or holding `+` or a control character: the
    /// crate appends its own terminal controls ([`TERMINAL_SUFFIX`]). The account must
    /// have no SSH key on the device: under the default setting RouterOS refuses
    /// password login for a user with a key.
    pub username: String,
    /// The password: held until the login, and wiped with every copy the crate makes.
    pub password: SecretString,
    /// The pinned host key, required: its type restricts the negotiation, and a
    /// different key is refused before the password is sent.
    pub host_key: HostKey,
    /// The SSH algorithm policy for this device: `Modern` (the default) for RouterOS v7,
    /// commonly `Legacy` for RouterOS v6.
    pub ssh_policy: SshPolicy,
    /// Time limits.
    pub timeouts: Timeouts,
}

impl ConnectOptions {
    /// Options for `host` on port 22, with [`SshPolicy::Modern`] and the default time
    /// limits.
    pub fn new(
        host: impl Into<String>,
        username: impl Into<String>,
        password: SecretString,
        host_key: HostKey,
    ) -> ConnectOptions {
        ConnectOptions {
            host: host.into(),
            port: 22,
            username: username.into(),
            password,
            host_key,
            ssh_policy: SshPolicy::Modern,
            timeouts: Timeouts::default(),
        }
    }

    /// The same options on `port`.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> ConnectOptions {
        self.port = port;
        self
    }

    /// The same options under `ssh_policy`.
    #[must_use]
    pub fn with_ssh_policy(mut self, ssh_policy: SshPolicy) -> ConnectOptions {
        self.ssh_policy = ssh_policy;
        self
    }

    /// The same options with `timeouts`.
    #[must_use]
    pub fn with_timeouts(mut self, timeouts: Timeouts) -> ConnectOptions {
        self.timeouts = timeouts;
        self
    }

    /// Check the options without connecting: the host (not empty, no whitespace or
    /// control character), the port (not 0), the user name (not empty, no `+` or control
    /// character) and the time limits ([`Timeouts::validate`]). The first problem is the
    /// error; its message echoes neither the host nor the user name. Connecting runs this
    /// check, and refuses with [`TransportError::InvalidOptions`](crate::TransportError)
    /// holding exactly its message, before anything is sent.
    pub fn validate(&self) -> Result<(), ConfigError> {
        check_host(&self.host, self.port)
            .and_then(|()| check_username(&self.username))
            .map_err(ConfigError::new)?;
        self.timeouts.validate()
    }
}

impl fmt::Debug for ConnectOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectOptions")
            .field("host", &printable(&self.host))
            .field("port", &self.port)
            .field("username", &printable(&self.username))
            .field("password", &"[secret]")
            .field("host_key", &self.host_key)
            .field("ssh_policy", &self.ssh_policy)
            .field("timeouts", &self.timeouts)
            .finish()
    }
}

/// Refuse a host that cannot be right, before it is logged or used: empty, or holding
/// whitespace or a control character. The value is not echoed.
pub(crate) fn check_host(host: &str, port: u16) -> Result<(), String> {
    let problem = if host.is_empty() {
        Some("the host is empty")
    } else if host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        Some("the host holds whitespace or a control character")
    } else if port == 0 {
        Some("the port is 0")
    } else {
        None
    };
    problem.map_or(Ok(()), |p| Err(p.to_string()))
}

/// Refuse a user name that cannot be right: empty, or holding the suffix separator `+`
/// or a control character. The value is not echoed.
fn check_username(username: &str) -> Result<(), String> {
    let problem = if username.is_empty() {
        Some("the user name is empty")
    } else if username.contains('+') {
        Some(
            "the user name holds '+', which RouterOS reads as the start of terminal controls \
             (the crate adds its own)",
        )
    } else if username.chars().any(char::is_control) {
        Some("the user name holds a control character")
    } else {
        None
    };
    problem.map_or(Ok(()), |p| Err(p.to_string()))
}

#[cfg(test)]
mod tests {
    use super::{HostKey, HostKeyType, Timeouts};
    use std::time::Duration;

    const FP: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";

    #[test]
    fn a_host_key_reads_and_writes_typed_or_bare() {
        let key: HostKey = format!("ssh-ed25519 {FP}").parse().unwrap();
        assert_eq!(key.key_type(), Some(HostKeyType::Ed25519));
        assert_eq!(key.to_string(), format!("ssh-ed25519 {FP}"));
        // The bare fingerprint, as an application may have stored it.
        let bare: HostKey = FP.parse().unwrap();
        assert_eq!(bare.key_type(), None);
        assert_eq!(bare.to_string(), FP);
        assert_eq!(bare.fingerprint(), key.fingerprint());
        // Every refusal is a ConfigError, an std::error::Error that names no value.
        for text in [
            "ssh-ed25519 SHA256:short",
            "ssh-dss SHA256:x",
            "SHA256:short",
        ] {
            let e: Box<dyn std::error::Error> = Box::new(text.parse::<HostKey>().unwrap_err());
            assert!(!e.to_string().contains("short"), "{e}");
        }
    }

    #[test]
    fn time_limits_out_of_range_are_refused() {
        assert!(Timeouts::default().validate().is_ok());
        let zero = Timeouts {
            per_request: Duration::ZERO,
            ..Timeouts::default()
        };
        assert!(zero.validate().is_err());
        let over = Timeouts {
            total: Duration::from_secs(301),
            ..Timeouts::default()
        };
        assert!(over.validate().is_err());
        // The ceiling itself lies between one and ten minutes; a `total` above the default
        // needs it raised.
        for (seconds, valid) in [(59, false), (60, true), (600, true), (601, false)] {
            let ceiling = Timeouts {
                total: Duration::from_secs(60),
                max_total: Duration::from_secs(seconds),
                ..Timeouts::default()
            };
            assert_eq!(ceiling.validate().is_ok(), valid, "max_total {seconds}s");
        }
        let longer = Timeouts {
            total: Duration::from_secs(600),
            max_total: Duration::from_secs(600),
            ..Timeouts::default()
        };
        assert!(longer.validate().is_ok());
        // Connecting is part of the session's lifetime.
        let connect = Timeouts {
            connect: Duration::from_secs(90),
            total: Duration::from_secs(60),
            ..Timeouts::default()
        };
        assert!(
            connect
                .validate()
                .unwrap_err()
                .message()
                .contains("connect")
        );
    }
}

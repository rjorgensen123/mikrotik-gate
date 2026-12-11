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
use std::time::Duration;

use async_trait::async_trait;
use krypto::SecretString;

use crate::error::GateError;
use crate::wire::printable;

/// The most output the crate holds for one command: 8 MiB, standard output and standard
/// error together. Output past it is refused, not truncated, and dropped.
pub const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

/// The terminal controls the crate appends to the user name, after `+`: `c` turns
/// console colours off and `t` turns terminal auto-detection off, as MikroTik's manual
/// gives them. The consumer's user name may not carry `+` itself.
pub const TERMINAL_SUFFIX: &str = "ct";

/// A command the crate built: one line, from the crate's own text. It cannot be made
/// outside the crate, so a transport can only ever carry what the session built:
///
/// ```compile_fail
/// let command = mikrotik_gate::Command { text: String::from("/user print") };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    text: String,
}

impl Command {
    /// A command from the crate's own text. Never from anything the consumer supplied.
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
        /// The operation that ran out: `"request"` or `"session-ttl"`.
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
/// [`Output::new`]; only the crate can read it, through the strict parser and
/// redaction ([`Authorized::read`](crate::Authorized::read)). Nothing of it reaches the
/// consumer any other way — a consumer that runs a transport itself cannot read the
/// device's raw text:
///
/// ```compile_fail
/// use mikrotik_gate::{Output, OutputEnd};
/// let output = Output::new(b"secret".to_vec(), Vec::new(), Some(0), OutputEnd::Complete);
/// let raw = output.stdout;
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Output {
    /// What the device wrote on standard output.
    pub(crate) stdout: Vec<u8>,
    /// What the device wrote on standard error.
    pub(crate) stderr: Vec<u8>,
    /// The command's exit status, if the device sent one. The session does not read
    /// meaning into it.
    pub(crate) exit_status: Option<u32>,
    /// How the output ended.
    pub(crate) end: OutputEnd,
}

impl Output {
    /// An output, for a transport to return.
    pub fn new(
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        exit_status: Option<u32>,
        end: OutputEnd,
    ) -> Output {
        Output {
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
            .field("stdout_len", &self.stdout.len())
            .field("stderr_len", &self.stderr.len())
            .field("exit_status", &self.exit_status)
            .field("end", &self.end)
            .finish()
    }
}

/// A byte transport beneath the session: it runs one command the crate built and
/// returns what the device wrote.
///
/// The time limits in [`Timeouts`] are the transport's to keep; the session has no clock.
#[async_trait]
pub trait Transport: Send + Sized {
    /// Run `command` and return what the device wrote. Commands are run one at a time,
    /// in order, and an output never holds what belongs to another command.
    async fn run(&mut self, command: &Command) -> Result<Output, GateError>;

    /// End the connection. It returns no device text.
    async fn close(self) -> Result<(), GateError>;

    /// The host key the transport verified, for the session's facts; `None` for a
    /// transport without one, which is the default.
    fn host_key(&self) -> Option<HostKey> {
        None
    }

    /// The algorithms outside the SSH library's default set this connection was allowed
    /// to use, for the session's facts; empty by default.
    fn extra_algorithms(&self) -> Vec<ExtraAlgorithm> {
        Vec::new()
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
    /// `ssh-rsa`: what upgraded RouterOS installations keep. Signatures with SHA-2
    /// (`rsa-sha2-512`, `rsa-sha2-256`) are preferred, `ssh-rsa` with SHA-1 accepted.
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
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        HostKeyType::ALL
            .iter()
            .copied()
            .find(|t| t.name() == name)
            .ok_or_else(|| {
                format!(
                    "«{}» is not a host-key type — one of ssh-ed25519, ecdsa-sha2-nistp256, \
                     ecdsa-sha2-nistp384, ecdsa-sha2-nistp521, ssh-rsa",
                    printable(name)
                )
            })
    }
}

/// A host key: its type and its SHA-256 fingerprint, in the form OpenSSH shows it —
/// `SHA256:` followed by 43 base64 characters. As a pin it is what the device must
/// present; observed, it is what the device did present.
///
/// It reads and writes as `<type> <fingerprint>`:
/// `ssh-ed25519 SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostKey {
    key_type: HostKeyType,
    fingerprint: String,
}

impl HostKey {
    /// A host key from its type and fingerprint. A fingerprint not of the form
    /// `SHA256:` and 43 base64 characters is refused, without echoing it.
    pub fn new(key_type: HostKeyType, fingerprint: &str) -> Result<HostKey, String> {
        if !is_fingerprint(fingerprint) {
            return Err(
                "the host-key fingerprint is not of the form SHA256: followed by 43 \
                 base64 characters, as OpenSSH and observe_host_key give it"
                    .to_string(),
            );
        }
        Ok(HostKey {
            key_type,
            fingerprint: fingerprint.to_string(),
        })
    }

    /// The key's type.
    pub fn key_type(&self) -> HostKeyType {
        self.key_type
    }

    /// The fingerprint: `SHA256:` and 43 base64 characters.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

impl fmt::Display for HostKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.key_type, self.fingerprint)
    }
}

impl FromStr for HostKey {
    type Err = String;

    /// `<type> <fingerprint>`, separated by one space.
    fn from_str(text: &str) -> Result<Self, String> {
        let (key_type, fingerprint) = text.split_once(' ').ok_or_else(|| {
            "a host key is written as its type, a space and its fingerprint: \
             ssh-ed25519 SHA256:…"
                .to_string()
        })?;
        HostKey::new(key_type.parse()?, fingerprint)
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
/// device that has a default uses that. Each use is visible in the session's facts and
/// in the log. There is no null cipher, no 3DES and no `hmac-md5` among them.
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
}

impl ExtraAlgorithm {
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
        }
    }
}

impl fmt::Display for ExtraAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for ExtraAlgorithm {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        ExtraAlgorithm::ALL
            .iter()
            .copied()
            .find(|a| a.name() == name)
            .ok_or_else(|| {
                format!(
                    "«{}» is not an algorithm a consumer can allow outside the default set",
                    printable(name)
                )
            })
    }
}

/// Time limits, kept by the transport. All of them are validated before anything
/// connects; a value outside its range is refused, never clamped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// The time to connect: the TCP connection, the SSH handshake, the host-key check
    /// and the login, counted from the start, never past `total`. The enrollment probe
    /// runs under it too. At least one second.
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
    pub fn validate(&self) -> Result<(), String> {
        if self.max_total < Self::MIN_CEILING || self.max_total > Self::MAX_CEILING {
            return Err(format!(
                "Timeouts::max_total is {:?} — the ceiling must be between {:?} and {:?}; \
                 nothing is clamped",
                self.max_total,
                Self::MIN_CEILING,
                Self::MAX_CEILING
            ));
        }
        if self.total < Duration::from_secs(1) || self.total > self.max_total {
            return Err(format!(
                "Timeouts::total is {:?} — a session's lifetime must be at least 1s and at \
                 most max_total ({:?}); nothing is clamped",
                self.total, self.max_total
            ));
        }
        for (name, value) in [("connect", self.connect), ("per_request", self.per_request)] {
            if value < Duration::from_secs(1) || value > Self::MAX_CEILING {
                return Err(format!(
                    "Timeouts::{name} is {value:?} — it must be at least 1s and at most {:?}; \
                     nothing is clamped",
                    Self::MAX_CEILING
                ));
            }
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
/// ```compile_fail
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
    /// Algorithms outside the SSH library's default set, allowed for this device only.
    pub extra_algorithms: Vec<ExtraAlgorithm>,
    /// Time limits.
    pub timeouts: Timeouts,
}

impl ConnectOptions {
    /// Options for `host` on port 22, with no extra algorithms and the default time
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
            extra_algorithms: Vec::new(),
            timeouts: Timeouts::default(),
        }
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
            .field("extra_algorithms", &self.extra_algorithms)
            .field("timeouts", &self.timeouts)
            .finish()
    }
}

/// Refuse a host that cannot be right, before it is logged or used: empty, or holding
/// whitespace or a control character. The value is not echoed.
// Used by the SSH transport, and by the tests without it.
#[cfg_attr(not(feature = "russh-transport"), allow(dead_code))]
pub(crate) fn check_host(host: &str, port: u16) -> Result<(), String> {
    let problem = if host.is_empty() {
        Some("host is empty")
    } else if host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        Some("host contains whitespace or a control character")
    } else if port == 0 {
        Some("port is 0")
    } else {
        None
    };
    match problem {
        Some(p) => Err(format!("{p} — refused before anything is sent")),
        None => Ok(()),
    }
}

/// Refuse a user name that cannot be right: empty, or holding the suffix separator `+`
/// or a control character. The value is not echoed.
// Used by the SSH transport, and by the tests without it.
#[cfg_attr(not(feature = "russh-transport"), allow(dead_code))]
pub(crate) fn check_username(username: &str) -> Result<(), String> {
    let problem = if username.is_empty() {
        Some("username is empty")
    } else if username.contains('+') {
        Some(
            "username contains '+', which RouterOS reads as the start of terminal controls; \
             the crate adds its own",
        )
    } else if username.chars().any(char::is_control) {
        Some("username contains a control character")
    } else {
        None
    };
    match problem {
        Some(p) => Err(format!("{p} — refused before anything is sent")),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::{HostKey, HostKeyType, Timeouts, check_host, check_username};
    use std::time::Duration;

    const FP: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";

    #[test]
    fn a_host_key_reads_and_writes_as_type_and_fingerprint() {
        let key: HostKey = format!("ssh-ed25519 {FP}").parse().unwrap();
        assert_eq!(key.key_type(), HostKeyType::Ed25519);
        assert_eq!(key.to_string(), format!("ssh-ed25519 {FP}"));
        assert!("ssh-ed25519 SHA256:short".parse::<HostKey>().is_err());
        assert!(format!("ssh-dss {FP}").parse::<HostKey>().is_err());
        assert!(FP.parse::<HostKey>().is_err());
    }

    #[test]
    fn user_names_with_a_suffix_or_a_control_character_are_refused() {
        assert!(check_username("reader").is_ok());
        assert!(check_username("reader+ct").is_err());
        assert!(check_username("read\ner").is_err());
        assert!(check_username("").is_err());
        assert!(check_host("192.0.2.1", 22).is_ok());
        assert!(check_host("192.0.2.1\n", 22).is_err());
        assert!(check_host("192.0.2.1", 0).is_err());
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
    }
}

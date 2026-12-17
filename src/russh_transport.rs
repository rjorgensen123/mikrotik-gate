// SPDX-License-Identifier: MIT OR Apache-2.0
//! The real SSH transport, over russh (feature `russh-transport`).
//!
//! It opens one SSH connection to the device, checks the device's host key against the
//! pinned one before anything else, and logs in with the password — never a key. Each
//! command then runs on a channel of its own, opened for it and closed after it — the
//! channel of a cancelled `run`, or of a stream left open, before the next command's is
//! opened: the output of one command can never run into the next one's. A stream runs on
//! one channel too, the channel in progress while it is open.
//!
//! **The pin is a fingerprint, with or without its key type.** When the pin has a type,
//! negotiation offers only that type's host-key algorithms; without one, every type is
//! offered and the fingerprint alone is compared. A different key is refused, and the
//! error carries the key the device presented; the password is not sent.
//!
//! **The algorithms are russh's defaults**, restricted to the pinned host-key type when
//! the pin has a type. An
//! algorithm outside them is offered only when the consumer allows it for this device
//! ([`ExtraAlgorithm`]), after every default of its kind; the use is logged at `warn`
//! and is in the session's facts. [`algorithms`] gives the lists.
//!
//! **Enrollment takes no credential.** [`observe_host_key`] runs the key exchange,
//! reads the device's host key and disconnects, without authenticating. It pins
//! nothing: the step from observed to approved is the consumer's, and should involve a
//! person.
//!
//! **The fingerprint format is `ssh-key`'s**: `SHA256:` and the base64 of the digest
//! without padding, as the OpenSSH client shows it.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PublicKeyOrCertificate};
use tokio::time::timeout;

use crate::error::{GateError, NegotiationKind, TimeoutError, TransportError};
use crate::transport::{
    Command, ConnectOptions, ExtraAlgorithm, HostKey, HostKeyType, MAX_OUTPUT_BYTES, Output,
    OutputEnd, SshPolicy, StreamOutput, StreamOutputEnd, TERMINAL_SUFFIX, Timeouts, Transport,
    check_host,
};
use crate::wire::printable;

/// The SSH library's text for an error, made printable.
fn russh_text(e: impl std::fmt::Display) -> String {
    printable(&e.to_string())
}

/// `TransportError::Io` from a failure on an established connection.
fn io_err(e: impl std::fmt::Display) -> GateError {
    GateError::Transport(TransportError::Io {
        detail: russh_text(e),
        connecting: false,
    })
}

/// `TransportError::Io` from a failure while connecting: no session existed.
fn connect_io_err(e: impl std::fmt::Display) -> GateError {
    GateError::Transport(TransportError::Io {
        detail: russh_text(e),
        connecting: true,
    })
}

/// The algorithm lists a connection offers, each in order of preference, by SSH name, as
/// [`algorithms`] reports them: so an application can show an operator exactly what an
/// [`SshPolicy`] offers before `Legacy` is chosen for a device.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Algorithms {
    /// Key exchanges, without the extension markers.
    pub kex: Vec<String>,
    /// Host-key signature algorithms.
    pub host_key: Vec<String>,
    /// Ciphers.
    pub cipher: Vec<String>,
    /// MACs.
    pub mac: Vec<String>,
}

/// The lists a connection offers: russh's defaults with the host-key algorithms
/// restricted to `key_type` — all of them for `None`, as the enrollment probe offers —
/// and the algorithms `ssh_policy` adds after the defaults of their kind.
///
/// It sends nothing: it lets an application show an operator exactly what an
/// [`SshPolicy`] offers — what `Legacy` adds to `Modern`, say — before `Legacy` is chosen
/// for a device.
pub fn algorithms(key_type: Option<HostKeyType>, ssh_policy: &SshPolicy) -> Algorithms {
    let preferred = preferred(key_type, &ssh_policy.extra_algorithms());
    let names = |list: &[russh::kex::Name]| {
        list.iter()
            .map(|n| n.as_ref().to_string())
            .filter(|n| !is_kex_marker(n))
            .collect()
    };
    Algorithms {
        kex: names(&preferred.kex),
        host_key: preferred.key.iter().map(|a| a.to_string()).collect(),
        cipher: preferred
            .cipher
            .iter()
            .map(|n| n.as_ref().to_string())
            .collect(),
        mac: preferred
            .mac
            .iter()
            .map(|n| n.as_ref().to_string())
            .collect(),
    }
}

/// Whether a key-exchange name is an extension marker rather than an algorithm.
fn is_kex_marker(name: &str) -> bool {
    name.starts_with("ext-info-") || name.starts_with("kex-strict-")
}

/// Whether the host-key algorithm `algorithm` signs with a key of type `key_type`.
fn algorithm_fits(algorithm: &Algorithm, key_type: HostKeyType) -> bool {
    matches!(
        (algorithm, key_type),
        (Algorithm::Ed25519, HostKeyType::Ed25519)
            | (
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP256
                },
                HostKeyType::EcdsaP256
            )
            | (
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP384
                },
                HostKeyType::EcdsaP384
            )
            | (
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP521
                },
                HostKeyType::EcdsaP521
            )
            | (Algorithm::Rsa { .. }, HostKeyType::Rsa)
    )
}

/// The type of a host key, if it is one the crate knows.
fn key_type_of(key: &KeyData) -> Option<HostKeyType> {
    match key {
        KeyData::Ed25519(_) => Some(HostKeyType::Ed25519),
        KeyData::Rsa(_) => Some(HostKeyType::Rsa),
        KeyData::Ecdsa(ecdsa) => match ecdsa.curve() {
            EcdsaCurve::NistP256 => Some(HostKeyType::EcdsaP256),
            EcdsaCurve::NistP384 => Some(HostKeyType::EcdsaP384),
            EcdsaCurve::NistP521 => Some(HostKeyType::EcdsaP521),
        },
        _ => None,
    }
}

/// russh's preferred lists for a connection: see [`algorithms`].
fn preferred(key_type: Option<HostKeyType>, extra: &[ExtraAlgorithm]) -> russh::Preferred {
    use russh::{cipher, kex, mac};

    let default = russh::Preferred::DEFAULT;
    let mut kex: Vec<kex::Name> = default
        .kex
        .iter()
        .copied()
        .filter(|n| !is_kex_marker(n.as_ref()))
        .collect();
    let markers = default
        .kex
        .iter()
        .copied()
        .filter(|n| is_kex_marker(n.as_ref()));
    let mut cipher: Vec<cipher::Name> = default.cipher.to_vec();
    let mut mac: Vec<mac::Name> = default.mac.to_vec();
    // `ssh-rsa` (RSA with SHA-1 signatures) is not in the modern set, whatever the
    // library's default: an RSA key is verified with rsa-sha2-512 or rsa-sha2-256, and
    // `ssh-rsa` only when the policy adds it.
    let mut key: Vec<Algorithm> = default
        .key
        .iter()
        .filter(|a| !matches!(a, Algorithm::Rsa { hash: None }))
        .cloned()
        .collect();
    for algorithm in extra {
        match algorithm {
            ExtraAlgorithm::KexEcdhNistp256 => kex.push(kex::ECDH_SHA2_NISTP256),
            ExtraAlgorithm::KexEcdhNistp384 => kex.push(kex::ECDH_SHA2_NISTP384),
            ExtraAlgorithm::KexEcdhNistp521 => kex.push(kex::ECDH_SHA2_NISTP521),
            ExtraAlgorithm::KexDhGroup14Sha1 => kex.push(kex::DH_G14_SHA1),
            ExtraAlgorithm::KexDhGroupExchangeSha1 => kex.push(kex::DH_GEX_SHA1),
            ExtraAlgorithm::KexDhGroup1Sha1 => kex.push(kex::DH_G1_SHA1),
            ExtraAlgorithm::CipherAes128Gcm => cipher.push(cipher::AES_128_GCM),
            ExtraAlgorithm::CipherAes128Cbc => cipher.push(cipher::AES_128_CBC),
            ExtraAlgorithm::CipherAes192Cbc => cipher.push(cipher::AES_192_CBC),
            ExtraAlgorithm::CipherAes256Cbc => cipher.push(cipher::AES_256_CBC),
            ExtraAlgorithm::MacHmacSha1 => mac.push(mac::HMAC_SHA1),
            ExtraAlgorithm::MacHmacSha1Etm => mac.push(mac::HMAC_SHA1_ETM),
            ExtraAlgorithm::HostKeySshRsa => key.push(Algorithm::Rsa { hash: None }),
        }
    }
    // Each name once, at its first place.
    fn dedup<T: PartialEq + Clone>(list: &mut Vec<T>) {
        let mut seen: Vec<T> = Vec::with_capacity(list.len());
        list.retain(|item| {
            let new = !seen.contains(item);
            if new {
                seen.push(item.clone());
            }
            new
        });
    }
    dedup(&mut kex);
    dedup(&mut cipher);
    dedup(&mut mac);
    dedup(&mut key);
    // The markers go last: they ask for the extension negotiation and strict key
    // exchange — the countermeasure to the Terrapin attack — and are not algorithms.
    kex.extend(markers);
    key.retain(|a| key_type.is_none_or(|t| algorithm_fits(a, t)));
    russh::Preferred {
        kex: kex.into(),
        key: key.into(),
        // No host certificate is advertised: the pin is a key, and a certificate proves
        // nothing the pin can check.
        host_key_certificates: std::borrow::Cow::Borrowed(&[]),
        cipher: cipher.into(),
        mac: mac.into(),
        // No compression, set explicitly rather than taken from the library's default.
        compression: std::borrow::Cow::Borrowed(&[russh::compression::NONE]),
    }
}

/// What the device presented in the handshake.
#[derive(Clone, Default)]
struct Seen {
    /// The key, when its type is one the crate knows.
    key: Option<HostKey>,
    /// Whether it came as a host certificate, which is never accepted.
    certificate: bool,
}

/// The russh client handler: it checks the host key against the pin, and keeps what the
/// device presented.
struct ClientHandler {
    /// The pinned key; `None` only for the enrollment probe, which never logs in.
    pinned: Option<HostKey>,
    /// What the device presented, once seen.
    observed: Arc<Mutex<Seen>>,
}

impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = match server_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key,
            PublicKeyOrCertificate::Certificate(certificate) => {
                // A certificate proves nothing the pin can check, pinned or not.
                let key = certificate.public_key();
                let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
                let observed = key_type_of(key).and_then(|t| HostKey::new(t, &fingerprint).ok());
                *self.observed.lock().unwrap_or_else(|p| p.into_inner()) = Seen {
                    key: observed.clone(),
                    certificate: true,
                };
                tracing::warn!(
                    event = "ssh_host_key_mismatch",
                    pinned = %self.pinned.as_ref().map_or_else(|| "none (enrollment)".to_string(), ToString::to_string),
                    observed = %observed.map_or_else(|| "a key of an unknown type".to_string(), |k| format!("a certificate for {k}")),
                    "the device presented a host certificate, which is not accepted"
                );
                return Ok(false);
            }
        };
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let observed = key_type_of(key.key_data()).and_then(|t| HostKey::new(t, &fingerprint).ok());
        *self.observed.lock().unwrap_or_else(|p| p.into_inner()) = Seen {
            key: observed.clone(),
            certificate: false,
        };
        let Some(pinned) = &self.pinned else {
            // The enrollment probe: it accepts the key to read it, and never logs in.
            return Ok(observed.is_some());
        };
        let matches = observed.as_ref().is_some_and(|seen| {
            pinned.key_type().is_none_or(|t| seen.key_type() == Some(t))
                && krypto::ct_eq(
                    seen.fingerprint().as_bytes(),
                    pinned.fingerprint().as_bytes(),
                )
        });
        if matches {
            tracing::debug!(
                event = "ssh_host_key_verified",
                host_key = %pinned,
                "host key matches the pin"
            );
        } else {
            // A security event: the wrong device, or a machine in the middle.
            tracing::warn!(
                event = "ssh_host_key_mismatch",
                pinned = %pinned,
                observed = %observed.as_ref().map_or_else(|| "a key of an unknown type".to_string(), ToString::to_string),
                "host key does NOT match the pin — connection refused before the login"
            );
        }
        Ok(matches)
    }
}

/// Classify a russh error from the handshake: a key that was refused becomes
/// `HostKey`, a failed negotiation `Negotiation`, anything else `Io`. By russh's types,
/// not by the text of its messages.
/// `restricted` is the host-key type the negotiation offered alone, when it did; without
/// a pin, the error is the enrollment probe's.
fn classify_connect_err(
    e: russh::Error,
    pinned: Option<&HostKey>,
    restricted: Option<HostKeyType>,
    seen: Seen,
) -> GateError {
    let probe = pinned.is_none();
    let detail = russh_text(&e);
    match (e, pinned) {
        // A bad signature in the key exchange: the device did not prove it holds the key it
        // presented. russh checks it before the key is compared with the pin, so it says
        // nothing about which key the device has.
        (russh::Error::WrongServerSig, _) => {
            GateError::Transport(TransportError::UnusableHostKey {
                certificate: false,
                detail: format!(
                    "the device did not prove it holds the key it presented ({detail})"
                ),
            })
        }
        (russh::Error::UnknownKey | russh::Error::KeyChanged { .. }, Some(pinned)) => {
            GateError::Transport(TransportError::HostKey {
                pinned: pinned.clone(),
                observed: seen.key,
                certificate: seen.certificate,
                detail,
            })
        }
        (russh::Error::NoCommonAlgo { kind, theirs, .. }, _) => {
            GateError::Transport(TransportError::Negotiation {
                kind: match kind {
                    russh::AlgorithmKind::Kex => NegotiationKind::KeyExchange,
                    russh::AlgorithmKind::Key => NegotiationKind::HostKey,
                    russh::AlgorithmKind::Cipher => NegotiationKind::Cipher,
                    russh::AlgorithmKind::Mac => NegotiationKind::Mac,
                    _ => NegotiationKind::Unknown,
                },
                offered: theirs.iter().map(|a| printable(a)).collect(),
                pinned_type: restricted,
                probe,
                detail,
            })
        }
        (russh::Error::Kex | russh::Error::KexInit | russh::Error::UnknownAlgo, _) => {
            GateError::Transport(TransportError::Negotiation {
                kind: NegotiationKind::Unknown,
                offered: Vec::new(),
                pinned_type: restricted,
                probe,
                detail,
            })
        }
        // The probe refuses only a key it cannot use: a certificate, or a key of an
        // unknown type.
        (russh::Error::UnknownKey | russh::Error::KeyChanged { .. }, None) => {
            GateError::Transport(TransportError::UnusableHostKey {
                certificate: seen.certificate,
                detail: if seen.certificate {
                    format!("a host certificate ({detail})")
                } else {
                    format!("a key of a type this crate does not know ({detail})")
                },
            })
        }
        (other, _) => connect_io_err(other),
    }
}

/// The clock of the connection phase: when it must be done, when the session ends, and
/// the limits they were counted from.
#[derive(Clone, Copy)]
struct Clock {
    phase_by: Instant,
    deadline: Instant,
    phase: Duration,
    total: Duration,
    op: &'static str,
}

impl Clock {
    fn start(timeouts: &Timeouts, op: &'static str) -> (Clock, Instant) {
        let started = Instant::now();
        let deadline = started + timeouts.total;
        let phase_by = started.checked_add(timeouts.connect).unwrap_or(deadline);
        (
            Clock {
                phase_by,
                deadline,
                phase: timeouts.connect,
                total: timeouts.total,
                op,
            },
            deadline,
        )
    }

    /// Run `step` under what is left of the phase, never past the deadline.
    async fn run<T>(&self, step: impl Future<Output = T>) -> Result<T, GateError> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(GateError::timeout(TimeoutError::SESSION_TTL, self.total));
        }
        let left = self.phase_by.saturating_duration_since(now);
        if left.is_zero() {
            return Err(GateError::timeout(self.op, self.phase));
        }
        timeout(left.min(self.deadline - now), step)
            .await
            .map_err(|_| {
                if Instant::now() >= self.deadline {
                    GateError::timeout(TimeoutError::SESSION_TTL, self.total)
                } else {
                    GateError::timeout(self.op, self.phase)
                }
            })
    }
}

/// A second handle on the TCP connection beneath an SSH session that is being set up,
/// which ends the connection when dropped. russh runs the session in a task of its own
/// that owns the socket, and giving up on a wait does not end that task; this does.
/// [`keep`](Self::keep) hands the connection over to an established session.
struct Tether(Option<std::net::TcpStream>);

impl Tether {
    fn hold(tcp: tokio::net::TcpStream) -> std::io::Result<(tokio::net::TcpStream, Tether)> {
        let tcp = tcp.into_std()?;
        let clone = tcp.try_clone()?;
        Ok((tokio::net::TcpStream::from_std(tcp)?, Tether(Some(clone))))
    }

    fn keep(mut self) {
        self.0.take();
    }
}

impl Drop for Tether {
    fn drop(&mut self) {
        if let Some(tcp) = self.0.take() {
            let _ = tcp.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// The TCP connection and the SSH handshake, with the host-key check, under the phase.
async fn open(
    host: &str,
    port: u16,
    config: Arc<russh::client::Config>,
    handler: ClientHandler,
    clock: &Clock,
) -> Result<Result<(russh::client::Handle<ClientHandler>, Tether), russh::Error>, GateError> {
    let tcp = clock
        .run(tokio::net::TcpStream::connect((host, port)))
        .await?;
    let (tcp, tether) = match tcp.and_then(Tether::hold) {
        Ok(held) => held,
        Err(e) => return Ok(Err(e.into())),
    };
    let handle = clock
        .run(russh::client::connect_stream(config, tcp, handler))
        .await
        .map_err(GateError::after_reaching)?;
    Ok(handle.map(|handle| (handle, tether)))
}

fn refuse(event: &'static str, reason: String) -> GateError {
    tracing::warn!(event, reason = %reason, "refused before anything was sent");
    GateError::Transport(TransportError::InvalidOptions(reason))
}

/// Log the algorithms the policy adds to the default set, at `warn`.
fn log_extra(host: &str, ssh_policy: &SshPolicy) {
    let extra = ssh_policy.extra_algorithms();
    if !extra.is_empty() {
        let names: Vec<&str> = extra.iter().map(|a| a.name()).collect();
        tracing::warn!(
            event = "ssh_extra_algorithms",
            host = %host,
            ssh_policy = %ssh_policy,
            legacy = ssh_policy.is_legacy(),
            algorithms = %names.join(","),
            "LEGACY or extra: algorithms outside the SSH library's default set are allowed \
             for this device"
        );
    }
}

/// The SSH transport: one device, one connection, one channel per command.
pub struct RusshTransport {
    handle: russh::client::Handle<ClientHandler>,
    /// The channel of the command in progress, or of the open stream. russh's channel does
    /// not close when it is dropped, so a `run` that is cancelled, or a stream left open,
    /// leaves it here, to be closed before the next command's channel is opened, or at
    /// `close`. A channel whose opening was cancelled before the device confirmed it never
    /// comes here: the crate cannot close it, and it stays until the connection ends.
    channel: Option<russh::Channel<russh::client::Msg>>,
    /// The open stream, whose channel is `channel`.
    stream: Option<Streaming>,
    /// The key the device presented, with its type.
    host_key: HostKey,
    extra: Vec<ExtraAlgorithm>,
    timeouts: Timeouts,
    deadline: Instant,
    /// Whether the device accepted the last `run`'s exec request, for
    /// [`Transport::command_sent`].
    sent: bool,
}

impl RusshTransport {
    /// Connect to the device and log in. In order, before anything is sent: the host,
    /// port, user name and time limits are checked. Then the TCP connection, the key
    /// exchange — offering only host-key algorithms of the pinned type, when the pin has
    /// a type — and the
    /// host-key check: a key that is not the pinned one ends the connection before the
    /// login, and the password is never sent. Then the login, as the user with the
    /// crate's [`TERMINAL_SUFFIX`].
    ///
    /// The password is taken out of its secret type at the login, into a copy that is
    /// wiped after it; the secret type itself is dropped, and wiped, once the login is
    /// over. russh makes its own copy while it logs in, which is outside the crate's
    /// reach.
    pub async fn connect(options: ConnectOptions) -> Result<RusshTransport, GateError> {
        options
            .validate()
            .map_err(|reason| refuse("ssh_connect_refused", reason.to_string()))?;
        let ConnectOptions {
            host,
            port,
            username,
            password,
            host_key,
            ssh_policy,
            timeouts,
        } = options;
        if ssh_policy.is_legacy() {
            tracing::warn!(
                event = "ssh_connect",
                host = %host,
                port,
                username = %username,
                host_key = %host_key,
                ssh_policy = %ssh_policy,
                legacy = true,
                "LEGACY: connecting with older SSH algorithms allowed for this device"
            );
        } else {
            tracing::info!(
                event = "ssh_connect",
                host = %host,
                port,
                username = %username,
                host_key = %host_key,
                ssh_policy = %ssh_policy,
                legacy = false,
                "connecting to a device over SSH"
            );
        }
        log_extra(&host, &ssh_policy);
        let extra_algorithms = ssh_policy.extra_algorithms();

        let (clock, deadline) = Clock::start(&timeouts, TimeoutError::CONNECT);
        let config = Arc::new(russh::client::Config {
            // Not what bounds a wait: `Clock` does while connecting, and `run` after.
            inactivity_timeout: Some(timeouts.total),
            preferred: preferred(host_key.key_type(), &extra_algorithms),
            ..Default::default()
        });
        let observed = Arc::new(Mutex::new(Seen::default()));
        let handler = ClientHandler {
            pinned: Some(host_key.clone()),
            observed: Arc::clone(&observed),
        };
        let (mut handle, tether) = open(&host, port, config, handler, &clock)
            .await?
            .map_err(|e| {
                let seen = observed.lock().unwrap_or_else(|p| p.into_inner()).clone();
                let err = classify_connect_err(e, Some(&host_key), host_key.key_type(), seen);
                tracing::warn!(event = "ssh_connect_failed", host = %host, error = %err, "SSH connection failed");
                err
            })?;

        // The login. The cleartext leaves the secret type here, into a copy that is
        // wiped when it is dropped.
        let login = format!("{username}+{TERMINAL_SUFFIX}");
        let result = {
            let cleartext = zeroize::Zeroizing::new(password.expose_str(str::to_string));
            clock
                .run(handle.authenticate_password(login, cleartext.as_str()))
                .await
        };
        drop(password);
        let result = result
            .map_err(GateError::after_reaching)?
            .map_err(connect_io_err)?;
        if let russh::client::AuthResult::Failure {
            remaining_methods,
            partial_success,
        } = result
        {
            // A failure that names no method, from a connection that has ended, judged no
            // password: the connection ended during the login.
            if remaining_methods.iter().next().is_none() && !partial_success && handle.is_closed() {
                return Err(GateError::Transport(TransportError::Io {
                    detail: "the connection ended during the login".to_string(),
                    connecting: true,
                }));
            }
            let methods: Vec<String> = remaining_methods
                .iter()
                .map(|m| printable(&String::from(m)))
                .collect();
            tracing::warn!(
                event = "ssh_auth_failed",
                host = %host,
                username = %username,
                partial_success,
                remaining_methods = %methods.join(","),
                "the device did not let the login through"
            );
            return Err(GateError::Transport(TransportError::AuthRejected {
                username,
                remaining_methods: methods,
                partial_success,
            }));
        }
        tracing::info!(
            event = "ssh_session_established",
            host = %host,
            username = %username,
            "SSH session up"
        );
        tether.keep();
        // The key the device presented, with its type: what the session's facts report,
        // so an application holding a bare fingerprint can learn the type.
        let presented = observed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .key
            .clone()
            .unwrap_or(host_key);
        Ok(RusshTransport {
            handle,
            channel: None,
            stream: None,
            host_key: presented,
            extra: extra_algorithms,
            timeouts,
            deadline,
            sent: false,
        })
    }
}

/// What a command has written so far.
#[derive(Default)]
struct Collected {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_status: Option<u32>,
    dropped: usize,
}

impl Collected {
    /// Keep `data`, up to the bound on output; count the rest as dropped.
    fn take(&mut self, data: &[u8], stderr: bool) {
        let room = MAX_OUTPUT_BYTES.saturating_sub(self.stdout.len() + self.stderr.len());
        let kept = data.len().min(room);
        let target = if stderr {
            &mut self.stderr
        } else {
            &mut self.stdout
        };
        target.extend_from_slice(&data[..kept]);
        self.dropped += data.len() - kept;
    }
}

/// Open a channel for `command`, put it in `slot` as soon as it is open, and run the command
/// on it. The caller closes the channel, also when the start fails or is cancelled.
async fn start<'s>(
    handle: &russh::client::Handle<ClientHandler>,
    command: &Command,
    slot: &'s mut Option<russh::Channel<russh::client::Msg>>,
) -> Result<&'s mut russh::Channel<russh::client::Msg>, GateError> {
    let opened = handle.channel_open_session().await.map_err(|e| match e {
        russh::Error::ChannelOpenFailure(ref reason) => {
            GateError::Transport(TransportError::Refused {
                resource_shortage: *reason == russh::ChannelOpenFailure::ResourceShortage,
                detail: format!(
                    "the device opened no channel for the command: {}",
                    russh_text(&e)
                ),
            })
        }
        other => io_err(other),
    })?;
    let channel = slot.insert(opened);
    channel.exec(true, command.as_str()).await.map_err(io_err)?;
    Ok(channel)
}

/// The open stream: its command, and what of the command's end has arrived.
struct Streaming {
    command: Command,
    eof: bool,
    exit_status: Option<u32>,
    /// Whether the device closed the channel after end-of-file or an exit status.
    closed: bool,
}

/// Run `command` on a channel of its own, and collect what it writes until the command
/// has completed — or the output passes the bound. The channel is put in `slot` as soon
/// as it is open, and left there: the caller closes it, also when time runs out or the
/// run is cancelled.
///
/// The command has completed at the first of: end-of-file and an exit status have both
/// arrived; or the channel has closed after end-of-file or an exit status. The exit status
/// is kept when it came, and is `None` otherwise: the transport does not depend on the
/// device sending one. A channel the device closes with neither end-of-file nor an exit
/// status before it, an exit signal, and a connection that ends are `TransportError::Closed`,
/// never a complete output. `sent` is set once the device has accepted the exec request: its
/// success reply has arrived.
async fn exchange(
    handle: &russh::client::Handle<ClientHandler>,
    command: &Command,
    out: &mut Collected,
    slot: &mut Option<russh::Channel<russh::client::Msg>>,
    sent: &mut bool,
) -> Result<(), GateError> {
    let channel = start(handle, command, slot).await?;
    let mut eof = false;
    loop {
        let Some(message) = channel.wait().await else {
            return Err(GateError::Transport(TransportError::Closed {
                detail: "the connection ended before the command did".to_string(),
                session_ended: true,
            }));
        };
        match message {
            russh::ChannelMsg::Data { data } => out.take(&data, false),
            russh::ChannelMsg::ExtendedData { data, .. } => out.take(&data, true),
            russh::ChannelMsg::ExitStatus { exit_status } => out.exit_status = Some(exit_status),
            russh::ChannelMsg::Eof => eof = true,
            // The device's reply to the exec request: it accepted the command.
            russh::ChannelMsg::Success => *sent = true,
            russh::ChannelMsg::Failure => {
                return Err(GateError::Transport(TransportError::Refused {
                    detail: "the device refused to run a command over SSH".to_string(),
                    resource_shortage: false,
                }));
            }
            // After end-of-file the device sends no more data, and an exit status says the
            // command has ended: a close after either ends the command.
            russh::ChannelMsg::Close if eof || out.exit_status.is_some() => return Ok(()),
            russh::ChannelMsg::Close => {
                // A close with neither end-of-file nor an exit status before it: the command
                // did not complete, and what came may be cut short.
                return Err(GateError::Transport(TransportError::Closed {
                    detail: "the device closed the command's channel before its end-of-file \
                             or exit status"
                        .to_string(),
                    session_ended: false,
                }));
            }
            russh::ChannelMsg::ExitSignal { .. } => {
                // The signal's name and message are the device's text, and are not kept.
                return Err(GateError::Transport(TransportError::Closed {
                    detail: "the command ended on a signal".to_string(),
                    session_ended: false,
                }));
            }
            _ => {}
        }
        // With end-of-file and the exit status, the command has completed, without
        // waiting for the channel to close; past the bound, nothing more is read.
        if (eof && out.exit_status.is_some()) || out.dropped > 0 {
            return Ok(());
        }
    }
}

impl RusshTransport {
    /// Close the channel a command left: its own once it has ended, or one a cancelled
    /// `run` left open. It is taken only once the close has been sent, so a close that is
    /// itself cancelled is sent again by the next call.
    async fn close_channel(&mut self) {
        if let Some(channel) = &self.channel {
            let _ = timeout(Duration::from_secs(1), channel.close()).await;
        }
        self.channel = None;
        self.stream = None;
    }

    /// The time a command may take from now to start, the operation that names it and the
    /// limit: the time for a request, or what is left of the session's lifetime when that is
    /// shorter. `None` when the lifetime has passed.
    fn budget(&self) -> Option<(Duration, &'static str, Duration)> {
        let now = Instant::now();
        if now >= self.deadline {
            return None;
        }
        let left = self.deadline - now;
        Some(if self.timeouts.per_request <= left {
            (
                self.timeouts.per_request,
                TimeoutError::REQUEST,
                self.timeouts.per_request,
            )
        } else {
            (left, TimeoutError::SESSION_TTL, self.timeouts.total)
        })
    }

    /// A failure on the connection: on a connection that has ended, the end of the session.
    fn ended(&self, e: GateError) -> GateError {
        let e = match e {
            GateError::Transport(TransportError::Io { detail, .. }) if self.handle.is_closed() => {
                GateError::Transport(TransportError::Closed {
                    detail,
                    session_ended: true,
                })
            }
            other => other,
        };
        if matches!(
            e,
            GateError::Transport(TransportError::Closed {
                session_ended: true,
                ..
            })
        ) {
            tracing::warn!(event = "ssh_session_failed", error = %e, "the SSH connection failed");
        }
        e
    }
}

#[async_trait]
impl Transport for RusshTransport {
    async fn run(&mut self, command: &Command) -> Result<Output, GateError> {
        // A channel a cancelled run left open is closed before the next one is opened.
        self.close_channel().await;
        self.sent = false;
        let now = Instant::now();
        if now >= self.deadline {
            return Err(GateError::timeout(
                TimeoutError::SESSION_TTL,
                self.timeouts.total,
            ));
        }
        let left = self.deadline - now;
        let (budget, op, limit) = if self.timeouts.per_request <= left {
            (
                self.timeouts.per_request,
                TimeoutError::REQUEST,
                self.timeouts.per_request,
            )
        } else {
            (left, TimeoutError::SESSION_TTL, self.timeouts.total)
        };
        let mut out = Collected::default();
        let result = timeout(
            budget,
            exchange(
                &self.handle,
                command,
                &mut out,
                &mut self.channel,
                &mut self.sent,
            ),
        )
        .await;
        // The command's channel is closed however it ended; when time ran out, that stops
        // the command on the device.
        self.close_channel().await;
        let end = match result {
            Err(_) => OutputEnd::TimedOut { op, limit },
            Ok(Err(e)) => {
                // A failure on a connection that has ended is the end of the session.
                let e = match e {
                    GateError::Transport(TransportError::Io { detail, .. })
                        if self.handle.is_closed() =>
                    {
                        GateError::Transport(TransportError::Closed {
                            detail,
                            session_ended: true,
                        })
                    }
                    other => other,
                };
                if matches!(
                    e,
                    GateError::Transport(TransportError::Closed {
                        session_ended: true,
                        ..
                    })
                ) {
                    tracing::warn!(event = "ssh_session_failed", error = %e, "the SSH connection failed");
                }
                return Err(e);
            }
            Ok(Ok(())) if out.dropped > 0 => OutputEnd::Overflow {
                dropped: out.dropped,
            },
            Ok(Ok(())) => OutputEnd::Complete,
        };
        Ok(Output::new(
            command,
            out.stdout,
            out.stderr,
            out.exit_status,
            end,
        ))
    }

    /// Open a stream on a channel of its own, which stays the channel in progress until the
    /// stream is closed. Opening it — the channel and the exec — runs under the time for a
    /// request, never past the session's lifetime; running out is a `Timeout`, and the
    /// channel is closed.
    async fn open_stream(&mut self, command: &Command) -> Result<(), GateError> {
        // A channel a cancelled run or an earlier stream left open is closed first.
        self.close_channel().await;
        let Some((budget, op, limit)) = self.budget() else {
            return Err(GateError::timeout(
                TimeoutError::SESSION_TTL,
                self.timeouts.total,
            ));
        };
        let result = timeout(budget, start(&self.handle, command, &mut self.channel)).await;
        match result {
            Ok(Ok(_)) => {
                self.stream = Some(Streaming {
                    command: command.clone(),
                    eof: false,
                    exit_status: None,
                    closed: false,
                });
                Ok(())
            }
            Ok(Err(e)) => {
                self.close_channel().await;
                Err(self.ended(e))
            }
            Err(_) => {
                self.close_channel().await;
                Err(GateError::timeout(op, limit))
            }
        }
    }

    /// Read the open stream's channel until output arrives, the device ends the command,
    /// `deadline` passes or the session's lifetime does. The command has ended as for
    /// `run`: at end-of-file and an exit status, or a close after either. A close with
    /// neither, an exit signal and a connection that ends are `TransportError::Closed`.
    async fn read_stream(&mut self, deadline: Instant) -> Result<StreamOutput, GateError> {
        let (Some(stream), Some(channel)) = (self.stream.as_mut(), self.channel.as_mut()) else {
            return Err(GateError::Transport(TransportError::Closed {
                detail: "no stream is open".to_string(),
                session_ended: false,
            }));
        };
        let empty = |stream: &Streaming, end| {
            StreamOutput::new(&stream.command, Vec::new(), Vec::new(), end)
        };
        loop {
            if stream.closed || (stream.eof && stream.exit_status.is_some()) {
                let exit_status = stream.exit_status;
                return Ok(empty(stream, StreamOutputEnd::DeviceEnded { exit_status }));
            }
            let now = Instant::now();
            if now >= self.deadline {
                return Ok(empty(stream, StreamOutputEnd::SessionLifetime));
            }
            if now >= deadline {
                return Ok(empty(stream, StreamOutputEnd::Deadline));
            }
            let wait = deadline.min(self.deadline) - now;
            // Running out is seen at the top of the loop.
            let Ok(message) = timeout(wait, channel.wait()).await else {
                continue;
            };
            let Some(message) = message else {
                let e = GateError::Transport(TransportError::Closed {
                    detail: "the connection ended while the stream was open".to_string(),
                    session_ended: true,
                });
                tracing::warn!(event = "ssh_session_failed", error = %e, "the SSH connection failed");
                return Err(e);
            };
            match message {
                russh::ChannelMsg::Data { data } => {
                    return Ok(StreamOutput::new(
                        &stream.command,
                        data.to_vec(),
                        Vec::new(),
                        StreamOutputEnd::Running,
                    ));
                }
                russh::ChannelMsg::ExtendedData { data, .. } => {
                    return Ok(StreamOutput::new(
                        &stream.command,
                        Vec::new(),
                        data.to_vec(),
                        StreamOutputEnd::Running,
                    ));
                }
                russh::ChannelMsg::ExitStatus { exit_status } => {
                    stream.exit_status = Some(exit_status);
                }
                russh::ChannelMsg::Eof => stream.eof = true,
                russh::ChannelMsg::Failure => {
                    return Err(GateError::Transport(TransportError::Refused {
                        detail: "the device refused to run a command over SSH".to_string(),
                        resource_shortage: false,
                    }));
                }
                russh::ChannelMsg::Close if stream.eof || stream.exit_status.is_some() => {
                    stream.closed = true;
                }
                russh::ChannelMsg::Close => {
                    return Err(GateError::Transport(TransportError::Closed {
                        detail: "the device closed the stream's channel before its end-of-file \
                                 or exit status"
                            .to_string(),
                        session_ended: false,
                    }));
                }
                russh::ChannelMsg::ExitSignal { .. } => {
                    // The signal's name and message are the device's text, and are not kept.
                    return Err(GateError::Transport(TransportError::Closed {
                        detail: "the stream's command ended on a signal".to_string(),
                        session_ended: false,
                    }));
                }
                _ => {}
            }
        }
    }

    /// Close the open stream's channel, which stops its command on the device, waiting at
    /// most one second for the close to be sent.
    async fn close_stream(&mut self) {
        self.close_channel().await;
    }

    async fn close(mut self) -> Result<(), GateError> {
        self.close_channel().await;
        // The device may have gone already; the connection ends either way when the
        // handle is dropped.
        let _ = timeout(
            Duration::from_secs(5),
            self.handle
                .disconnect(russh::Disconnect::ByApplication, "", "en"),
        )
        .await;
        tracing::info!(event = "ssh_session_closed", "SSH session closed");
        Ok(())
    }

    fn is_closed(&self) -> bool {
        self.handle.is_closed() || Instant::now() >= self.deadline
    }

    fn command_sent(&self) -> bool {
        self.sent
    }

    fn host_key(&self) -> Option<HostKey> {
        Some(self.host_key.clone())
    }

    fn extra_algorithms(&self) -> Vec<ExtraAlgorithm> {
        self.extra.clone()
    }
}

/// Connect to a device, read its host key, and disconnect — without authenticating.
/// It takes no credential and no read policy, so no password can leak from it and
/// nothing is read. It pins nothing: it returns the key the device presented, and the step from
/// observed to approved is the consumer's.
///
/// `key_type` restricts the negotiation to one host-key type; `None`
/// offers every type, and the device picks — Ed25519 first, as russh prefers it.
/// `ssh_policy` is the device's SSH algorithm policy, as for a connection. The
/// probe runs under `timeouts.connect`, never past `timeouts.total`; running out is a
/// `ssh-connect` timeout ([`TimeoutError::CONNECT`]).
pub async fn observe_host_key(
    host: &str,
    port: u16,
    key_type: Option<HostKeyType>,
    ssh_policy: &SshPolicy,
    timeouts: &Timeouts,
) -> Result<HostKey, GateError> {
    check_host(host, port)
        .map_err(|reason| refuse("ssh_host_key_probe_refused", reason.to_string()))?;
    timeouts
        .validate()
        .map_err(|reason| refuse("ssh_host_key_probe_refused", reason.to_string()))?;
    tracing::info!(
        event = "ssh_host_key_probe",
        host = %host,
        port,
        ssh_policy = %ssh_policy,
        legacy = ssh_policy.is_legacy(),
        "observing the host key without authenticating (enrollment)"
    );
    log_extra(host, ssh_policy);
    let (clock, _) = Clock::start(timeouts, TimeoutError::CONNECT);
    let config = Arc::new(russh::client::Config {
        inactivity_timeout: Some(timeouts.connect.min(timeouts.total)),
        preferred: preferred(key_type, &ssh_policy.extra_algorithms()),
        ..Default::default()
    });
    let observed = Arc::new(Mutex::new(Seen::default()));
    let handler = ClientHandler {
        pinned: None,
        observed: Arc::clone(&observed),
    };
    let (handle, tether) = open(host, port, config, handler, &clock)
        .await?
        .map_err(|e| {
            let seen = observed.lock().unwrap_or_else(|p| p.into_inner()).clone();
            let err = classify_connect_err(e, None, key_type, seen);
            tracing::warn!(event = "ssh_host_key_probe_failed", host = %host, error = %err, "could not observe the host key");
            err
        })?;
    let key = observed
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .key
        .clone();
    // Disconnect at once: an unauthenticated connection has no reason to stay up.
    drop(handle);
    drop(tether);
    let key = key.ok_or_else(|| {
        GateError::Transport(TransportError::Io {
            detail: "the SSH connection yielded no host key to observe".to_string(),
            connecting: true,
        })
    })?;
    tracing::info!(
        event = "ssh_host_key_observed",
        host = %host,
        port,
        host_key = %key,
        "host key observed — a person must approve it before it is pinned"
    );
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::Collected;
    use crate::transport::MAX_OUTPUT_BYTES;

    #[test]
    fn output_past_the_bound_is_counted_and_dropped() {
        let mut out = Collected::default();
        out.take(&vec![b'a'; MAX_OUTPUT_BYTES - 1], false);
        out.take(b"bcd", true);
        assert_eq!(out.stdout.len() + out.stderr.len(), MAX_OUTPUT_BYTES);
        assert_eq!(out.dropped, 2);
    }
}

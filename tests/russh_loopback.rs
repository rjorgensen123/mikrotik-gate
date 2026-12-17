// SPDX-License-Identifier: MIT OR Apache-2.0
//! The real SSH transport against russh's own SSH server on the loopback interface.
//!
//! The server does SSH only — the key exchange, the password login and exec channels it
//! ends in the ways the tests name — and writes no RouterOS output but two CONSTRUCTED
//! lines, a `name:` and a `version:` line: what a RouterOS device answers needs a real device; the automated suite
//! does not cover it. Its host key is made in memory from a fixed seed. These tests show what only a connection can: that
//! the host key is checked, by type and fingerprint, before the password is sent; that
//! enrollment reads the key with no credential; that the crate logs in with its own
//! terminal suffix; and that a stream ends at its bounds and closes its channel. For the
//! stream, the server writes CONSTRUCTED `/log` records in the list form.

#![cfg(feature = "russh-transport")]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mikrotik_gate::russh_transport::{RusshTransport, observe_host_key};
use mikrotik_gate::{
    Absence, Access, ConnectOptions, GateError, HostKey, HostKeyType, MAX_OUTPUT_BYTES, Menu,
    NegotiationKind, Operation, Policy, PolicyError, Recovery, Reply, Request, Session, SshPolicy,
    StreamDuration, StreamEnd, StreamLimits, StreamRecords, Target, TimeoutError, Timeouts,
    Transport, TransportError,
};
use russh::server::{Auth as ServerAuth, ChannelOpenHandle, Msg, Session as ServerSession};
use russh::{Channel, ChannelId, ChannelOpenFailure, MethodKind, MethodSet};

/// The password the server accepts.
const PASSWORD: &str = "test-password";

/// An SSH server that records every login attempt, and accepts only `PASSWORD`. It
/// opens a session channel when asked, and ends the connection at an exec request.
struct Server {
    /// Every login attempt, by user name, and `exec` for every exec request.
    seen: Arc<Mutex<Vec<String>>>,
    channels: Vec<Channel<Msg>>,
    /// The user logged in, which decides how an exec request ends.
    user: String,
    /// The channel held open for `ONE_CHANNEL_AT_A_TIME`, until the client closes it.
    held: Option<ChannelId>,
    /// Whether a channel has been held for `ONE_CHANNEL_AT_A_TIME`.
    has_held: bool,
    /// The channel `WRITES_THE_LOG` writes the log on, and whether it has been closed.
    streaming: Option<ChannelId>,
    stopped: Arc<AtomicBool>,
}

/// The user for whom the server closes an exec channel without an exit status, rather
/// than ending the connection.
const CLOSES_THE_CHANNEL: &str = "closes-the-channel";

/// The user for whom the server answers an exec with `ANSWER`, end-of-file and the
/// channel's close, and no exit status.
const ENDS_WITHOUT_STATUS: &str = "ends-without-status";

/// The user for whom the server holds the first exec channel open without an answer,
/// refuses to open another channel while that one is open — for want of resources — and
/// answers every later exec as for `ENDS_WITHOUT_STATUS`.
const ONE_CHANNEL_AT_A_TIME: &str = "one-channel-at-a-time";

/// The user for whom the server refuses every channel, for want of resources.
const NO_RESOURCES: &str = "no-resources";

/// The user for whom the server answers an exec with `ANSWER` and end-of-file, and holds
/// the channel open with neither an exit status nor a close.
const SENDS_ONLY_EOF: &str = "sends-only-eof";

/// The user for whom the server answers an exec with `ANSWER` and the exit status 0, and
/// holds the channel open with no end-of-file.
const SENDS_ONLY_STATUS: &str = "sends-only-status";

/// The user for whom the server answers an exec with `ANSWER`, the exit status 0 and the
/// channel's close, and no end-of-file.
const ENDS_WITHOUT_EOF: &str = "ends-without-eof";

/// The user for whom the server answers the first exec — the version read at open — with
/// `VERSION`, and holds every later exec open without an answer.
const NEVER_ANSWERS: &str = "never-answers";

/// The user for whom the server answers the first exec — the version read at open — with
/// `VERSION`, and ends the connection at every later exec, after accepting it.
const ENDS_AFTER_THE_VERSION: &str = "ends-after-the-version";

/// The user for whom the server answers the first exec — the version read at open — with
/// `VERSION`, and ends the connection when the next channel is asked for, before its exec.
const ENDS_AT_THE_NEXT_CHANNEL: &str = "ends-at-the-next-channel";

/// The user for whom the server answers the first exec — the version read at open — with
/// `VERSION`, an exec of `follow` with a `/log` record every 50 ms that never ends, an exec of
/// `/interface/lte`'s `monitor` without `once` with a frame every 50 ms that never ends, and
/// every other exec with `ANSWER` and the exit status 0. An exec of the same monitor on `lte2`
/// is answered with `ABSENT_LTE` alone, and the channel left open. It records `stream closed`
/// when the client closes the stream's channel.
const WRITES_THE_LOG: &str = "writes-the-log";

/// The user for whom the server answers as for `WRITES_THE_LOG`, but reads the version as
/// `VERSION_6`.
const WRITES_THE_LOG_ON_V6: &str = "writes-the-log-on-v6";

/// The user for whom the server answers as for `WRITES_THE_LOG`, but answers a `follow` with
/// `ON_STDERR` on standard error alone, writes nothing on standard output, and leaves the
/// channel open.
const WRITES_ONLY_AN_ERROR: &str = "writes-the-log-error-only";

/// CONSTRUCTED: a line on standard error that is not one of the console's error lines.
const ON_STDERR: &str = "example text on standard error\r\n";

/// CONSTRUCTED: the console's answer on a device without the LTE package.
const ABSENT_LTE: &str = "bad command name lte (line 1 column 12)\r\n";

/// CONSTRUCTED: `/system resource print` of a v6 device, the version line alone.
const VERSION_6: &str = "  version: 6.49.10 (long-term)\r\n";

/// The user for whom the server answers as for `WRITES_THE_LOG`, but writes the `/log`
/// records of `long_log_record` with no pause, until the client closes the stream's
/// channel: more than `MAX_OUTPUT_BYTES` within fewer records than a stream may hand over.
const WRITES_PAST_THE_BOUND: &str = "writes-past-the-bound";

/// CONSTRUCTED: `/system identity print`.
const ANSWER: &str = "  name: router-1\r\n";

/// CONSTRUCTED: record `n` of `/log print detail follow without-paging`, in the list form,
/// and a blank line after it.
fn log_record(n: u32) -> String {
    format!(
        "{n:>2} time=10:00:{n:02} topics=system,info message=\"user example logged in\"\r\n\r\n"
    )
}

/// CONSTRUCTED: record `n` of `/log print detail follow without-paging`, in the list form,
/// with a message of 1000 bytes, and a blank line after it.
fn long_log_record(n: u32) -> String {
    format!(
        "{n:>5} time=10:00:00 topics=system,info message=\"{}\"\r\n\r\n",
        "x".repeat(1000)
    )
}

/// CONSTRUCTED: frame `n` of `/interface lte monitor "lte1"`, in the properties form; each
/// frame begins with `status`.
fn monitor_frame(n: u32) -> String {
    format!(
        "    status: connected\r\npin-status: ok\r\n      rssi: -{}dBm\r\n",
        70 + n % 20
    )
}

/// CONSTRUCTED: `/system resource print`, the version line alone.
const VERSION: &str = "  version: 7.16.2 (stable)\r\n";

impl russh::server::Handler for Server {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<ServerAuth, Self::Error> {
        self.seen.lock().unwrap().push(user.to_string());
        self.user = user.to_string();
        Ok(if password == PASSWORD {
            ServerAuth::Accept
        } else {
            ServerAuth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::PublicKey][..])),
                partial_success: false,
            }
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        if self.user.starts_with(ENDS_AT_THE_NEXT_CHANNEL) && !self.channels.is_empty() {
            // An error from the handler ends the session, and the connection with it.
            return Err(russh::Error::Disconnect);
        }
        if self.held.is_some() || self.user.starts_with(NO_RESOURCES) {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        self.channels.push(channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        if self.held == Some(channel) {
            self.held = None;
        }
        if self.streaming == Some(channel) {
            self.stopped.store(true, Ordering::SeqCst);
            self.seen.lock().unwrap().push("stream closed".to_string());
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        command: &[u8],
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let first = !self.seen.lock().unwrap().iter().any(|e| e == "exec");
        self.seen.lock().unwrap().push("exec".to_string());
        let past_the_bound = self.user.starts_with(WRITES_PAST_THE_BOUND);
        if self.user.starts_with(WRITES_THE_LOG) || past_the_bound {
            if first {
                let version = if self.user.starts_with(WRITES_THE_LOG_ON_V6) {
                    VERSION_6
                } else {
                    VERSION
                };
                session.data(channel, version.as_bytes().to_vec())?;
                session.eof(channel)?;
                return session.close(channel);
            }
            if command.ends_with(b"monitor \"lte2\"") {
                self.streaming = Some(channel);
                return session.data(channel, ABSENT_LTE.as_bytes().to_vec());
            }
            let monitor = command.ends_with(b"monitor \"lte1\"");
            if command.ends_with(b"follow without-paging") || monitor {
                self.streaming = Some(channel);
                if self.user.starts_with(WRITES_ONLY_AN_ERROR) && !monitor {
                    return session.extended_data(channel, 1, ON_STDERR.as_bytes().to_vec());
                }
                let handle = session.handle();
                let stopped = Arc::clone(&self.stopped);
                tokio::spawn(async move {
                    for n in 0.. {
                        let record = if past_the_bound {
                            long_log_record(n)
                        } else if monitor {
                            monitor_frame(n)
                        } else {
                            log_record(n)
                        };
                        if stopped.load(Ordering::SeqCst)
                            || handle.data(channel, record).await.is_err()
                        {
                            break;
                        }
                        if !past_the_bound {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                });
                return Ok(());
            }
            session.data(channel, ANSWER.as_bytes().to_vec())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            return session.close(channel);
        }
        if (self.user.starts_with(ENDS_AFTER_THE_VERSION)
            || self.user.starts_with(ENDS_AT_THE_NEXT_CHANNEL))
            && first
        {
            session.data(channel, VERSION.as_bytes().to_vec())?;
            session.eof(channel)?;
            return session.close(channel);
        }
        if self.user.starts_with(ENDS_AFTER_THE_VERSION) {
            // The exec's success goes out with this handler's return; the disconnect, sent
            // through the handle, follows it.
            let handle = session.handle();
            tokio::spawn(async move {
                let _ = handle
                    .disconnect(
                        russh::Disconnect::ByApplication,
                        String::new(),
                        String::new(),
                    )
                    .await;
            });
            return Ok(());
        }
        if self.user.starts_with(NEVER_ANSWERS) {
            if first {
                session.data(channel, VERSION.as_bytes().to_vec())?;
                session.eof(channel)?;
                return session.close(channel);
            }
            return Ok(());
        }
        if self.user.starts_with(ONE_CHANNEL_AT_A_TIME) && !self.has_held {
            self.held = Some(channel);
            self.has_held = true;
            return Ok(());
        }
        if self.user.starts_with(SENDS_ONLY_EOF) {
            session.data(channel, ANSWER.as_bytes().to_vec())?;
            return session.eof(channel);
        }
        if self.user.starts_with(SENDS_ONLY_STATUS) {
            session.data(channel, ANSWER.as_bytes().to_vec())?;
            return session.exit_status_request(channel, 0);
        }
        if self.user.starts_with(ENDS_WITHOUT_EOF) {
            session.data(channel, ANSWER.as_bytes().to_vec())?;
            session.exit_status_request(channel, 0)?;
            return session.close(channel);
        }
        if self.user.starts_with(CLOSES_THE_CHANNEL) {
            // A close with neither an exit status nor end-of-file.
            return session.close(channel);
        }
        if self.user.starts_with(ENDS_WITHOUT_STATUS)
            || self.user.starts_with(ONE_CHANNEL_AT_A_TIME)
        {
            session.data(channel, ANSWER.as_bytes().to_vec())?;
            session.eof(channel)?;
            return session.close(channel);
        }
        // An error from the handler ends the session, and the connection with it.
        Err(russh::Error::Disconnect)
    }
}

fn server_key() -> russh::keys::PrivateKey {
    russh::keys::PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
        &[7; 32],
    ))
}

fn server_pin() -> HostKey {
    let fingerprint = server_key()
        .public_key()
        .fingerprint(russh::keys::HashAlg::Sha256)
        .to_string();
    HostKey::new(HostKeyType::Ed25519, &fingerprint).unwrap()
}

/// Start a server for one connection on a free loopback port.
async fn start() -> (u16, Arc<Mutex<Vec<String>>>) {
    start_offering(russh::Preferred::default()).await
}

/// Start a server for one connection that offers only the algorithms in `preferred`.
async fn start_offering(preferred: russh::Preferred) -> (u16, Arc<Mutex<Vec<String>>>) {
    start_with_key(server_key(), preferred).await
}

/// Start a server for one connection with the host key `key`, that offers only the
/// algorithms in `preferred`.
async fn start_with_key(
    key: russh::keys::PrivateKey,
    preferred: russh::Preferred,
) -> (u16, Arc<Mutex<Vec<String>>>) {
    let config = Arc::new(russh::server::Config {
        keys: vec![key],
        auth_rejection_time: Duration::ZERO,
        preferred,
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let server = Server {
        seen: Arc::clone(&seen),
        channels: Vec::new(),
        user: String::new(),
        held: None,
        has_held: false,
        streaming: None,
        stopped: Arc::new(AtomicBool::new(false)),
    };
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        if let Ok(session) = russh::server::run_stream(config, socket, server).await {
            let _ = session.await;
        }
    });
    (port, seen)
}

fn options(port: u16, host_key: HostKey, password: &str) -> ConnectOptions {
    let mut options = ConnectOptions::new(
        "127.0.0.1",
        "reader",
        mikrotik_gate::SecretString::from_string(password.into()).unwrap(),
        host_key,
    );
    options.port = port;
    options
}

#[tokio::test]
async fn a_key_that_is_not_the_pin_is_refused_before_the_password_is_sent() {
    let (port, logins) = start().await;
    let other = HostKey::new(HostKeyType::Ed25519, &format!("SHA256:{}", "A".repeat(43))).unwrap();
    match RusshTransport::connect(options(port, other.clone(), PASSWORD)).await {
        Err(e) => {
            assert_eq!(e.recovery(), Recovery::ReEnroll);
            match e {
                GateError::Transport(TransportError::HostKey {
                    pinned, observed, ..
                }) => {
                    assert_eq!(pinned, other);
                    assert_eq!(observed, Some(server_pin()));
                }
                e => panic!("expected a host-key error, got {e}"),
            }
        }
        Ok(_) => panic!("a key that is not the pin was accepted"),
    }
    assert!(logins.lock().unwrap().is_empty(), "the password was sent");
}

#[tokio::test]
async fn a_pin_of_another_type_restricts_the_negotiation_to_that_type() {
    let (port, logins) = start().await;
    let rsa = HostKey::new(HostKeyType::Rsa, server_pin().fingerprint()).unwrap();
    match RusshTransport::connect(options(port, rsa, PASSWORD)).await {
        Err(
            ref e @ GateError::Transport(TransportError::Negotiation {
                kind: NegotiationKind::HostKey,
                ref offered,
                pinned_type: Some(HostKeyType::Rsa),
                probe: false,
                ..
            }),
        ) => {
            // A host-key type change, not a missing algorithm: re-enroll, not Legacy.
            assert!(offered.iter().any(|a| a == "ssh-ed25519"), "{offered:?}");
            assert_eq!(e.recovery(), Recovery::ReEnroll);
        }
        Err(e) => panic!("expected a negotiation error, got {e}"),
        Ok(_) => panic!("connected under a pin of another type"),
    }
    assert!(logins.lock().unwrap().is_empty());
}

#[tokio::test]
async fn enrollment_reads_the_key_without_a_credential() {
    let (port, logins) = start().await;
    let key = observe_host_key(
        "127.0.0.1",
        port,
        None,
        &SshPolicy::Modern,
        &Timeouts::default(),
    )
    .await
    .unwrap();
    assert_eq!(key, server_pin());
    assert!(logins.lock().unwrap().is_empty());

    // A key type the device does not have is the probe's to fix, not a host-key change.
    let (port, _) = start().await;
    let rsa = Some(HostKeyType::Rsa);
    match observe_host_key(
        "127.0.0.1",
        port,
        rsa,
        &SshPolicy::Modern,
        &Timeouts::default(),
    )
    .await
    {
        Err(
            e @ GateError::Transport(TransportError::Negotiation {
                kind: NegotiationKind::HostKey,
                probe: true,
                pinned_type: Some(HostKeyType::Rsa),
                ..
            }),
        ) => assert_eq!(e.recovery(), Recovery::FixConfig),
        other => panic!("expected a negotiation error, got {other:?}"),
    }
}

#[tokio::test]
async fn the_login_carries_the_crates_suffix_and_a_rejection_names_the_methods() {
    let (port, logins) = start().await;
    RusshTransport::connect(options(port, server_pin(), PASSWORD))
        .await
        .map_err(|e| e.to_string())
        .expect("the pinned key and the right password log in");
    assert_eq!(*logins.lock().unwrap(), ["reader+ct"]);

    // A bare fingerprint, as an application may store it, pins the same key.
    let (port, logins) = start().await;
    let bare = HostKey::fingerprint_only(server_pin().fingerprint()).unwrap();
    let transport = RusshTransport::connect(options(port, bare, PASSWORD))
        .await
        .map_err(|e| e.to_string())
        .expect("the bare fingerprint matches");
    assert_eq!(logins.lock().unwrap().len(), 1);
    // The facts report the key the device presented, with its type.
    assert_eq!(transport.host_key(), Some(server_pin()));

    let (port, _) = start().await;
    match RusshTransport::connect(options(port, server_pin(), "wrong")).await {
        Err(GateError::Transport(TransportError::AuthRejected {
            username,
            remaining_methods,
            partial_success,
        })) => {
            assert_eq!(username, "reader");
            assert!(!partial_success);
            assert!(remaining_methods.iter().any(|m| m == "publickey"));
        }
        Err(e) => panic!("expected a rejected login, got {e}"),
        Ok(_) => panic!("logged in with the wrong password"),
    }
}

#[tokio::test]
async fn a_connection_that_ends_before_the_command_does_is_an_error() {
    let (port, _) = start().await;
    let mut transport = RusshTransport::connect(options(port, server_pin(), PASSWORD))
        .await
        .map_err(|e| e.to_string())
        .expect("logs in");
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::SystemIdentity)
        .build()
        .unwrap();
    let authorized = policy
        .authorize(Request::list(Menu::SystemIdentity))
        .unwrap();
    match transport.run(authorized.command()).await {
        Err(
            e @ GateError::Transport(TransportError::Closed {
                session_ended: true,
                ..
            }),
        ) => assert_eq!(e.recovery(), Recovery::Reconnect),
        other => panic!("expected the connection to be closed, got {other:?}"),
    }

    // A channel closed before the command ended is no complete reply either.
    let (port, _) = start().await;
    let mut options = options(port, server_pin(), PASSWORD);
    options.username = CLOSES_THE_CHANNEL.into();
    let mut transport = RusshTransport::connect(options)
        .await
        .map_err(|e| e.to_string())
        .expect("logs in");
    match transport.run(authorized.command()).await {
        Err(
            e @ GateError::Transport(TransportError::Closed {
                session_ended: false,
                ..
            }),
        ) => {
            // It may close the same way at every attempt: no retry.
            assert_eq!(e.recovery(), Recovery::Reconnect);
        }
        other => panic!("expected a closed channel, got {other:?}"),
    }

    // End-of-file and the channel's close, with no exit status, complete the command.
    let (port, _) = start().await;
    let ends = ConnectOptions {
        username: ENDS_WITHOUT_STATUS.into(),
        ..self::options(port, server_pin(), PASSWORD)
    };
    let mut transport = RusshTransport::connect(ends)
        .await
        .map_err(|e| e.to_string())
        .expect("logs in");
    let output = transport
        .run(authorized.command())
        .await
        .expect("a command that ends without an exit status completes");
    assert!(format!("{output:?}").contains("exit_status: None"));
    let reply = authorized.clone().read(output).unwrap();
    assert_eq!(
        reply.single().and_then(|r| r.text("name")),
        Some("router-1")
    );

    // End-of-file with neither an exit status nor a close, and an exit status with no
    // end-of-file, do not complete it: the read runs into its limit.
    for user in [SENDS_ONLY_EOF, SENDS_ONLY_STATUS] {
        let (port, _) = start().await;
        let held = ConnectOptions {
            username: user.into(),
            ..self::options(port, server_pin(), PASSWORD)
        }
        .with_timeouts(Timeouts {
            per_request: Duration::from_secs(1),
            ..Timeouts::default()
        });
        let mut transport = RusshTransport::connect(held)
            .await
            .map_err(|e| e.to_string())
            .expect("logs in");
        let output = transport
            .run(authorized.command())
            .await
            .expect("an output");
        assert!(
            matches!(authorized.clone().read(output), Err(GateError::Timeout(_))),
            "{user}"
        );
    }

    // At open no session exists yet: a channel closed during the version read ends it.
    let (port, _) = start().await;
    let opening = ConnectOptions {
        username: CLOSES_THE_CHANNEL.into(),
        ..self::options(port, server_pin(), PASSWORD)
    };
    match Session::connect(opening, policy).await {
        Err(
            e @ GateError::Transport(TransportError::Closed {
                session_ended: true,
                ..
            }),
        ) => assert_eq!(e.recovery(), Recovery::Reconnect),
        Err(e) => panic!("expected the open to end, got {e}"),
        Ok(_) => panic!("a session opened without the version"),
    }
}

/// An exit status and the channel's close, with no end-of-file, complete the command: the
/// output is what the device wrote before them.
#[tokio::test]
async fn a_close_after_the_exit_status_completes_the_command() {
    let (port, _) = start().await;
    let ends = ConnectOptions {
        username: ENDS_WITHOUT_EOF.into(),
        ..options(port, server_pin(), PASSWORD)
    };
    let mut transport = RusshTransport::connect(ends)
        .await
        .map_err(|e| e.to_string())
        .expect("logs in");
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::SystemIdentity)
        .build()
        .unwrap();
    let authorized = policy
        .authorize(Request::list(Menu::SystemIdentity))
        .unwrap();
    let output = transport
        .run(authorized.command())
        .await
        .expect("a command that ends without end-of-file completes");
    let shown = format!("{output:?}");
    assert!(shown.contains("exit_status: Some(0)"), "{shown}");
    assert!(shown.contains("end: Complete"), "{shown}");
    let reply = authorized.read(output).unwrap();
    assert_eq!(
        reply.single().and_then(|r| r.text("name")),
        Some("router-1")
    );
}

/// A read that is cancelled leaves no channel open: its channel is closed before the next
/// command's is opened. The server opens one channel at a time, and would refuse the next
/// read's channel while the cancelled one stayed open — for want of resources, which is
/// transient.
#[tokio::test]
async fn a_cancelled_read_leaves_no_channel_open() {
    let (port, seen) = start().await;
    let one_at_a_time = ConnectOptions {
        username: ONE_CHANNEL_AT_A_TIME.into(),
        ..options(port, server_pin(), PASSWORD)
    };
    let mut transport = RusshTransport::connect(one_at_a_time)
        .await
        .map_err(|e| e.to_string())
        .expect("logs in");
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::SystemIdentity)
        .build()
        .unwrap();
    let authorized = policy
        .authorize(Request::list(Menu::SystemIdentity))
        .unwrap();
    // The read is cancelled once the server holds its channel.
    let held = async {
        while !seen.lock().unwrap().iter().any(|e| e == "exec") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        result = transport.run(authorized.command()) => {
            panic!("the held read ended: {result:?}")
        }
        () = held => {}
    }
    let output = transport
        .run(authorized.command())
        .await
        .map_err(|e| e.to_string())
        .expect("the next read gets a channel");
    let reply = authorized.clone().read(output).unwrap();
    assert_eq!(
        reply.single().and_then(|r| r.text("name")),
        Some("router-1")
    );

    // A channel the device refuses for want of resources is transient.
    let (port, _) = start().await;
    let short = ConnectOptions {
        username: NO_RESOURCES.into(),
        ..options(port, server_pin(), PASSWORD)
    };
    let mut transport = RusshTransport::connect(short)
        .await
        .map_err(|e| e.to_string())
        .expect("logs in");
    match transport.run(authorized.command()).await {
        Err(
            e @ GateError::Transport(TransportError::Refused {
                resource_shortage: true,
                ..
            }),
        ) => assert_eq!(e.recovery(), Recovery::ReconnectLater),
        other => panic!("expected a refused channel, got {other:?}"),
    }
}

/// A read the device never answers ends at the per-request limit: a `Timeout` of `request`
/// that names the menu, after which the session is still usable.
#[tokio::test]
async fn a_read_the_device_never_answers_times_out_and_may_be_retried() {
    let (port, _) = start().await;
    let timeouts = Timeouts {
        per_request: Duration::from_secs(1),
        ..Timeouts::default()
    };
    let silent = ConnectOptions {
        username: NEVER_ANSWERS.into(),
        ..options(port, server_pin(), PASSWORD)
    }
    .with_timeouts(timeouts);
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::SystemIdentity)
        .build()
        .unwrap();
    let mut session = Session::connect(silent, policy)
        .await
        .map_err(|e| e.to_string())
        .expect("the version read is answered");
    match session.read(Menu::SystemIdentity).await {
        Err(
            ref e @ GateError::Timeout(TimeoutError {
                op: TimeoutError::REQUEST,
                menu: Some(Menu::SystemIdentity),
                limit,
                ref records,
                ..
            }),
        ) => {
            assert_eq!(limit, Duration::from_secs(1));
            assert!(records.is_empty());
            assert_eq!(e.recovery(), Recovery::Retry);
        }
        other => panic!("expected a request timeout, got {other:?}"),
    }
    assert!(!session.is_closed());
    session.close().await.unwrap();
}

/// An action the device never answers ends at the per-request limit: a `Timeout` of
/// `action`, whose outcome is unknown, after which a new session finds out whether it was
/// done.
#[tokio::test]
async fn an_action_the_device_never_answers_times_out_with_an_unknown_outcome() {
    let (port, _) = start().await;
    let timeouts = Timeouts {
        per_request: Duration::from_secs(1),
        ..Timeouts::default()
    };
    let silent = ConnectOptions {
        username: NEVER_ANSWERS.into(),
        ..options(port, server_pin(), PASSWORD)
    }
    .with_timeouts(timeouts);
    let policy = Policy::builder(Access::ReadWrite)
        .allow(Menu::Interface)
        .allow_operation(Menu::Interface, Operation::ResetCounters)
        .build()
        .unwrap();
    let mut session = Session::connect(silent, policy)
        .await
        .map_err(|e| e.to_string())
        .expect("the version read is answered");
    let request = Request::reset_counters(Menu::Interface, Target::new("ether1").unwrap());
    match session.request(request).await {
        Err(
            ref e @ GateError::Timeout(TimeoutError {
                op: TimeoutError::ACTION,
                menu: Some(Menu::Interface),
                limit,
                ..
            }),
        ) => {
            assert_eq!(limit, Duration::from_secs(1));
            assert_eq!(e.recovery(), Recovery::Reconnect);
            assert!(
                e.to_string()
                    .ends_with("— open a new session and find out whether it was done"),
                "{e}"
            );
        }
        other => panic!("expected an action timeout, got {other:?}"),
    }
    session.close().await.unwrap();
}

/// A session as `user`, under a filter at the writing level that allows rebooting; and what
/// the server has seen.
async fn reboot_session(user: &str) -> (Session<RusshTransport>, Arc<Mutex<Vec<String>>>) {
    let (port, seen) = start().await;
    let options = ConnectOptions {
        username: user.into(),
        ..options(port, server_pin(), PASSWORD)
    };
    let policy = Policy::builder(Access::ReadWrite)
        .allow(Menu::SystemReboot)
        .allow_operation(Menu::SystemReboot, Operation::Reboot)
        .build()
        .unwrap();
    let session = Session::connect(options, policy)
        .await
        .map_err(|e| e.to_string())
        .expect("the version read is answered");
    (session, seen)
}

/// A reboot whose connection ends after the device accepted its exec request and before an
/// answer is `Reply::Disconnected`: the device accepted the command, and the connection ended.
/// A connection that ends while the reboot's channel is opened, before the exec request, stays
/// an error.
#[tokio::test]
async fn a_reboot_whose_connection_ends_is_disconnected() {
    let (mut session, seen) = reboot_session(ENDS_AFTER_THE_VERSION).await;
    match session.request(Request::reboot()).await {
        Ok(Reply::Disconnected(Menu::SystemReboot)) => {}
        other => panic!("expected the reboot to be disconnected, got {other:?}"),
    }
    let execs = seen.lock().unwrap().iter().filter(|e| *e == "exec").count();
    assert_eq!(execs, 2, "the reboot reached the server");
    session.close().await.unwrap();

    let (mut session, seen) = reboot_session(ENDS_AT_THE_NEXT_CHANNEL).await;
    match session.request(Request::reboot()).await {
        Err(GateError::Transport(_)) => {}
        other => panic!("expected a transport error, got {other:?}"),
    }
    let execs = seen.lock().unwrap().iter().filter(|e| *e == "exec").count();
    assert_eq!(execs, 1, "the reboot did not reach the server");
    session.close().await.unwrap();
}

/// The write call sends nothing: under the writing level, a filter or the open policy, it
/// answers that writing is not implemented yet; under a read-only policy it is refused for
/// its level. The server records only the version read at open.
#[tokio::test]
async fn the_write_call_sends_nothing() {
    let filter = |access| {
        Policy::builder(access)
            .allow(Menu::SystemIdentity)
            .build()
            .unwrap()
    };
    let cases = [
        (filter(Access::ReadWrite), true),
        (Policy::all_free(Access::ReadWrite).unwrap(), true),
        (filter(Access::ReadOnly), false),
        (Policy::all_free(Access::ReadOnly).unwrap(), false),
    ];
    for (policy, writing) in cases {
        let (port, seen) = start().await;
        let answers_the_version = ConnectOptions {
            username: NEVER_ANSWERS.into(),
            ..options(port, server_pin(), PASSWORD)
        };
        let session = Session::connect(answers_the_version, policy)
            .await
            .map_err(|e| e.to_string())
            .expect("the version read is answered");
        let error = session.write(Menu::SystemIdentity).unwrap_err();
        if writing {
            assert!(
                matches!(error, GateError::WriteNotImplemented(Menu::SystemIdentity)),
                "{error:?}"
            );
            assert_eq!(
                error.to_string(),
                "writing is not implemented yet, and nothing was sent for /system/identity — leave the \
                 write out until the crate writes"
            );
        } else {
            assert!(
                matches!(
                    error,
                    GateError::Policy(PolicyError::RefusedForLevel(Menu::SystemIdentity, None))
                ),
                "{error:?}"
            );
            assert_eq!(
                error.to_string(),
                "policy: a write to /system/identity needs the writing level, and the policy \
                 is read-only; nothing was sent — build the policy with Access::ReadWrite"
            );
        }
        assert_eq!(error.recovery(), Recovery::FixConfig);
        let execs = seen.lock().unwrap().iter().filter(|e| *e == "exec").count();
        assert_eq!(execs, 1, "only the version read reached the server");
        session.close().await.unwrap();
    }
}

/// A session as `WRITES_THE_LOG`, under a filter that allows `/system/identity`, `follow`
/// on `/log` and the monitor without `once` on `/interface/lte` and `/interface/wifi`, without
/// their secrets; and what the server has seen.
async fn log_session() -> (Session<RusshTransport>, Arc<Mutex<Vec<String>>>) {
    session_as(WRITES_THE_LOG).await
}

/// A session as `user`, under the filter of `log_session`; and what the server has seen.
async fn session_as(user: &str) -> (Session<RusshTransport>, Arc<Mutex<Vec<String>>>) {
    let (port, seen) = start().await;
    let writes = ConnectOptions {
        username: user.into(),
        ..options(port, server_pin(), PASSWORD)
    };
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::SystemIdentity)
        .allow(Menu::Log)
        .allow_operation(Menu::Log, Operation::Follow)
        .allow(Menu::InterfaceLte)
        .allow_operation(Menu::InterfaceLte, Operation::MonitorFollow)
        .allow(Menu::InterfaceWifi)
        .allow_operation(Menu::InterfaceWifi, Operation::MonitorFollow)
        .build()
        .unwrap();
    let session = Session::connect(writes, policy)
        .await
        .map_err(|e| e.to_string())
        .expect("the version read is answered");
    (session, seen)
}

/// Wait, at most one second, until the server has seen `event`.
async fn until_seen(seen: &Arc<Mutex<Vec<String>>>, event: &str) {
    for _ in 0..100 {
        if seen.lock().unwrap().iter().any(|e| e == event) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the server did not see {event}: {:?}", seen.lock().unwrap());
}

/// A stream that never ends hands over its records, each whole and with `message` redacted
/// under a filter, and ends at its number of records; with no more records than it can
/// write in its duration, it ends at its duration.
#[tokio::test]
async fn a_stream_ends_at_its_bounds() {
    let (mut session, _) = log_session().await;
    let limits = StreamLimits {
        records: StreamRecords::new(3).unwrap(),
        ..StreamLimits::default()
    };
    let mut stream = session
        .stream(Request::new(Menu::Log, Operation::Follow), limits)
        .await
        .map_err(|e| e.to_string())
        .expect("the stream opens");
    for n in 0..3 {
        let record = stream
            .next()
            .await
            .map_err(|e| e.to_string())
            .expect("a record")
            .expect("the stream goes on");
        assert_eq!(record.text("time"), Some(format!("10:00:{n:02}").as_str()));
        let message = record.field("message").expect("a message field");
        assert!(message.value().is_redacted(), "{record:?}");
    }
    assert!(stream.next().await.unwrap().is_none());
    assert_eq!(stream.end(), Some(StreamEnd::Records));

    let (mut session, _) = log_session().await;
    let limits = StreamLimits {
        duration: StreamDuration::new(Duration::from_secs(1)).unwrap(),
        ..StreamLimits::default()
    };
    let mut stream = session
        .stream(Request::new(Menu::Log, Operation::Follow), limits)
        .await
        .map_err(|e| e.to_string())
        .expect("the stream opens");
    let mut handed = 0;
    while stream
        .next()
        .await
        .map_err(|e| e.to_string())
        .expect("a record or the end")
        .is_some()
    {
        handed += 1;
    }
    assert!(handed > 0);
    assert_eq!(stream.end(), Some(StreamEnd::Duration));
}

/// A monitor without `once` hands over each frame as one record as the frames come, and ends
/// at its number of records. `/interface/lte` is secret-bearing: a field the catalogue does
/// not know is redacted in each frame, and `pin-status`, ordinary, is shown.
#[tokio::test]
async fn a_monitor_stream_hands_over_each_frame_redacted() {
    let (mut session, _) = log_session().await;
    let limits = StreamLimits {
        records: StreamRecords::new(3).unwrap(),
        ..StreamLimits::default()
    };
    let lte1 = Target::new("lte1").unwrap();
    let mut stream = session
        .stream(Request::monitor_follow(Menu::InterfaceLte, lte1), limits)
        .await
        .map_err(|e| e.to_string())
        .expect("the stream opens");
    for _ in 0..3 {
        let record = stream
            .next()
            .await
            .map_err(|e| e.to_string())
            .expect("a frame")
            .expect("the stream goes on");
        assert_eq!(record.text("pin-status"), Some("ok"));
        let rssi = record.field("rssi").expect("an rssi field");
        assert!(!rssi.is_known() && rssi.value().is_redacted(), "{record:?}");
        assert!(!format!("{record:?}").contains("dBm"));
    }
    assert!(stream.next().await.unwrap().is_none());
    assert_eq!(stream.end(), Some(StreamEnd::Records));
}

/// A monitor without `once` on `/interface/wifi`, which the catalogue does not hold on v6, is
/// a stream that has already ended as absent for the version; nothing is sent.
#[tokio::test]
async fn a_stream_on_a_menu_absent_on_the_version_has_ended() {
    let (mut session, seen) = session_as(WRITES_THE_LOG_ON_V6).await;
    let wifi1 = Target::new("wifi1").unwrap();
    let mut stream = session
        .stream(
            Request::monitor_follow(Menu::InterfaceWifi, wifi1),
            StreamLimits::default(),
        )
        .await
        .map_err(|e| e.to_string())
        .expect("the stream is returned");
    assert_eq!(stream.end(), Some(StreamEnd::Absent(Absence::Version(6))));
    assert!(stream.next().await.unwrap().is_none());
    let execs = seen.lock().unwrap().iter().filter(|e| *e == "exec").count();
    assert_eq!(execs, 1, "only the version read reached the server");
}

/// A stream the device answers with `bad command name lte`, before any record, ends as absent
/// by the device's word, not as a device error, and its channel is closed.
#[tokio::test]
async fn a_stream_the_device_answers_absent_ends_absent() {
    let (mut session, seen) = log_session().await;
    let lte2 = Target::new("lte2").unwrap();
    let mut stream = session
        .stream(
            Request::monitor_follow(Menu::InterfaceLte, lte2),
            StreamLimits::default(),
        )
        .await
        .map_err(|e| e.to_string())
        .expect("the stream opens");
    assert!(
        stream
            .next()
            .await
            .map_err(|e| e.to_string())
            .expect("the end, not an error")
            .is_none()
    );
    assert_eq!(stream.end(), Some(StreamEnd::Absent(Absence::Device)));
    until_seen(&seen, "stream closed").await;
}

/// A stream whose device writes a line on standard error and nothing on standard output ends
/// at its duration with a `Protocol` error that carries no device text, not with
/// `StreamEnd::Duration`, and its channel is closed.
#[tokio::test]
async fn a_stream_with_standard_error_ends_with_an_error_at_its_duration() {
    let (mut session, seen) = session_as(WRITES_ONLY_AN_ERROR).await;
    let limits = StreamLimits {
        duration: StreamDuration::new(Duration::from_secs(1)).unwrap(),
        ..StreamLimits::default()
    };
    let mut stream = session
        .stream(Request::new(Menu::Log, Operation::Follow), limits)
        .await
        .map_err(|e| e.to_string())
        .expect("the stream opens");
    let error = match stream.next().await {
        Ok(Some(record)) => panic!("a record was handed over: {record:?}"),
        Ok(None) => panic!("the stream ended as {:?}", stream.end()),
        Err(e) => e,
    };
    assert!(matches!(error, GateError::Protocol(_)), "{error}");
    assert!(!error.to_string().contains("example text"), "{error}");
    assert_eq!(stream.end(), None);
    assert!(stream.next().await.unwrap().is_none());
    until_seen(&seen, "stream closed").await;
}

/// A stream whose output passes `MAX_OUTPUT_BYTES` before any other bound ends with
/// `StreamEnd::Output`, and its channel is closed.
#[tokio::test]
async fn a_stream_past_the_output_bound_ends_at_it() {
    let (mut session, seen) = session_as(WRITES_PAST_THE_BOUND).await;
    let limits = StreamLimits {
        records: StreamRecords::new(10_000).unwrap(),
        ..StreamLimits::default()
    };
    let mut stream = session
        .stream(Request::new(Menu::Log, Operation::Follow), limits)
        .await
        .map_err(|e| e.to_string())
        .expect("the stream opens");
    let mut handed: usize = 0;
    while stream
        .next()
        .await
        .map_err(|e| e.to_string())
        .expect("a record or the end")
        .is_some()
    {
        handed += 1;
    }
    assert_eq!(stream.end(), Some(StreamEnd::Output));
    assert!(
        handed * long_log_record(0).len() <= MAX_OUTPUT_BYTES,
        "{handed}"
    );
    until_seen(&seen, "stream closed").await;
}

/// Closing a stream closes its channel; a stream dropped open leaves its channel to the
/// transport, which closes it before the next request's channel is opened.
#[tokio::test]
async fn a_closed_or_dropped_stream_closes_its_channel() {
    let follow = || Request::new(Menu::Log, Operation::Follow);
    let (mut session, seen) = log_session().await;
    let mut stream = session
        .stream(follow(), StreamLimits::default())
        .await
        .map_err(|e| e.to_string())
        .expect("the stream opens");
    assert!(stream.next().await.unwrap().is_some());
    stream.close().await;
    until_seen(&seen, "stream closed").await;

    let (mut session, seen) = log_session().await;
    let mut stream = session
        .stream(follow(), StreamLimits::default())
        .await
        .map_err(|e| e.to_string())
        .expect("the stream opens");
    assert!(stream.next().await.unwrap().is_some());
    drop(stream);
    let reply = session
        .read(Menu::SystemIdentity)
        .await
        .map_err(|e| e.to_string())
        .expect("the next request runs");
    assert_eq!(
        reply.single().and_then(|r| r.text("name")),
        Some("router-1")
    );
    let events = seen.lock().unwrap().clone();
    let closed = events.iter().position(|e| e == "stream closed");
    let last_exec = events.iter().rposition(|e| e == "exec");
    assert!(
        closed.is_some() && closed < last_exec,
        "the stream's channel was not closed before the next exec: {events:?}"
    );
}

/// A stream through `request` — `follow`, and a monitor without `once` —, and a request
/// through `stream`, are refused before anything is sent: the server sees only the version
/// read at open.
#[tokio::test]
async fn the_wrong_call_sends_nothing() {
    let (mut session, seen) = log_session().await;
    let error = session
        .request(Request::new(Menu::Log, Operation::Follow))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            GateError::Policy(PolicyError::WrongCall(Menu::Log, Operation::Follow))
        ),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "policy: follow on /log is a stream, read with Session::stream; nothing was sent — \
         call Session::stream"
    );
    let error = session
        .request(Request::monitor_follow(
            Menu::InterfaceLte,
            Target::new("lte1").unwrap(),
        ))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            GateError::Policy(PolicyError::WrongCall(
                Menu::InterfaceLte,
                Operation::MonitorFollow
            ))
        ),
        "{error:?}"
    );
    let error = match session
        .stream(Request::list(Menu::Log), StreamLimits::default())
        .await
    {
        Err(error) => error,
        Ok(_) => panic!("a stream of a listing opened"),
    };
    assert!(
        matches!(
            error,
            GateError::Policy(PolicyError::WrongCall(Menu::Log, Operation::List))
        ),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "policy: listing on /log is not a stream, read with Session::request; nothing was \
         sent — call Session::request"
    );
    let execs = seen.lock().unwrap().iter().filter(|e| *e == "exec").count();
    assert_eq!(execs, 1, "only the version read reached the server");
}

/// The futures of connecting and reading are `Send`: a session can live in a spawned
/// task. This compiles, or the test does not build.
#[allow(dead_code)]
fn the_futures_are_send(
    options: ConnectOptions,
    policy: Policy,
    transport: RusshTransport,
    mut session: Session<RusshTransport>,
) {
    fn send<F: Send>(_: F) {}
    send(Session::connect(options, policy.clone()));
    send(Session::establish(transport, policy));
    send(session.read(Menu::Interface));
    send(session.request(Request::list(Menu::Interface)));
    send(session.stream(
        Request::new(Menu::Log, Operation::Follow),
        StreamLimits::default(),
    ));
    send(session.close());
}

/// A device that offers only a SHA-1 key exchange and a SHA-1 MAC, as an older RouterOS
/// v6 may: refused under the modern policy, with an error that suggests the legacy policy,
/// and reached under it.
#[tokio::test]
async fn an_older_device_is_reached_with_the_legacy_policy() {
    let only_older = || russh::Preferred {
        kex: std::borrow::Cow::Owned(vec![russh::kex::DH_G14_SHA1]),
        mac: std::borrow::Cow::Owned(vec![russh::mac::HMAC_SHA1]),
        ..russh::Preferred::default()
    };
    let (port, logins) = start_offering(only_older()).await;
    match RusshTransport::connect(options(port, server_pin(), PASSWORD)).await {
        Err(ref e @ GateError::Transport(ref t @ TransportError::Negotiation { .. })) => {
            assert!(t.suggests_legacy());
            assert_eq!(e.recovery(), Recovery::UseLegacy);
        }
        Err(e) => panic!("expected a negotiation error, got {e}"),
        Ok(_) => panic!("connected with only older algorithms under the modern policy"),
    }
    assert!(logins.lock().unwrap().is_empty());

    let (port, logins) = start_offering(only_older()).await;
    let mut options = options(port, server_pin(), PASSWORD);
    options.ssh_policy = SshPolicy::Legacy;
    RusshTransport::connect(options)
        .await
        .map_err(|e| e.to_string())
        .expect("the legacy policy reaches it");
    assert_eq!(logins.lock().unwrap().len(), 1);
}

/// A deterministic generator (SplitMix64) from a fixed seed. It makes the RSA host key in
/// memory, the same at every run, as the Ed25519 key is made from a fixed seed; it is no
/// source of randomness, and makes nothing but the test's key.
struct FixedSeed(u64);

impl russh::keys::ssh_key::rand_core::TryRng for FixedSeed {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok((self.try_next_u64()? >> 32) as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Ok(z ^ (z >> 31))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let word = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

impl russh::keys::ssh_key::rand_core::TryCryptoRng for FixedSeed {}

/// A device whose RSA host key signs only with `ssh-rsa` (RSA with SHA-1), as an older
/// RouterOS installation may: the legacy policy logs in to it, and the facts report the
/// RSA key.
#[tokio::test]
async fn an_rsa_host_key_signing_with_ssh_rsa_is_reached_with_the_legacy_policy() {
    let keypair =
        russh::keys::ssh_key::private::RsaKeypair::random(&mut FixedSeed(7), 2048).unwrap();
    let key = russh::keys::PrivateKey::from(keypair);
    let fingerprint = key
        .public_key()
        .fingerprint(russh::keys::HashAlg::Sha256)
        .to_string();
    let pin = HostKey::new(HostKeyType::Rsa, &fingerprint).unwrap();
    let only_ssh_rsa = russh::Preferred {
        key: std::borrow::Cow::Owned(vec![russh::keys::Algorithm::Rsa { hash: None }]),
        ..russh::Preferred::default()
    };
    let (port, logins) = start_with_key(key, only_ssh_rsa).await;
    let mut options = options(port, pin.clone(), PASSWORD);
    options.ssh_policy = SshPolicy::Legacy;
    let transport = RusshTransport::connect(options)
        .await
        .map_err(|e| e.to_string())
        .expect("the legacy policy logs in with ssh-rsa");
    assert_eq!(*logins.lock().unwrap(), ["reader+ct"]);
    assert_eq!(transport.host_key(), Some(pin));
}

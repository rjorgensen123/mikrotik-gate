// SPDX-License-Identifier: MIT OR Apache-2.0
//! `RusshTransport` against an SSH server on the loopback interface.
//!
//! The device here is russh's own server, started by each test on a free port, with a
//! host key made in memory for the test, answering commands with CONSTRUCTED RouterOS
//! output (see `tests/common/mod.rs`). It shows what only a connection can: that the
//! host key is checked before the password moves, that the crate adds its terminal
//! controls to the user name, that each command runs on a channel of its own, and how
//! the transport ends a command that does not end.

#![cfg(feature = "russh-transport")]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{IDENTITY, V7_HAP_RESOURCE};
use mikrotik_gate::russh_transport::{RusshTransport, observe_host_key};
use mikrotik_gate::{
    Access, ConnectOptions, GateError, HostKey, HostKeyType, Menu, Policy, Session, Timeouts,
    TransportError,
};
use russh::server::{Auth as ServerAuth, ChannelOpenHandle, Msg, Session as ServerSession};
use russh::{Channel, ChannelId, MethodKind, MethodSet};

/// How the device behaves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Device {
    /// Accepts the password and answers the commands it knows.
    Router,
    /// Rejects the password, and names the methods it would accept instead.
    RejectsPassword,
    /// Refuses to run commands.
    RefusesExec,
    /// Answers the version read, and for any other command writes one complete record
    /// and the start of the next, and never ends.
    Stalls,
}

/// What the device saw.
#[derive(Default)]
struct Seen {
    /// Every user name a login was attempted with.
    logins: Vec<String>,
    /// Every command it was asked to run.
    commands: Vec<String>,
    /// How many channels were opened.
    channels: usize,
}

struct Handler {
    device: Device,
    seen: Arc<Mutex<Seen>>,
    open: Vec<Channel<Msg>>,
}

/// The device's CONSTRUCTED answer to a command.
fn answer(command: &str) -> String {
    match command {
        "/system resource print" => V7_HAP_RESOURCE.to_string(),
        "/system identity print" => IDENTITY.to_string(),
        other => {
            let word = other
                .trim_start_matches('/')
                .split(' ')
                .next()
                .unwrap_or("");
            format!("bad command name {word} (line 1 column 2)\r\n")
        }
    }
}

impl russh::server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, _: &str) -> Result<ServerAuth, Self::Error> {
        self.seen.lock().unwrap().logins.push(user.to_string());
        Ok(match self.device {
            Device::RejectsPassword => ServerAuth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::PublicKey][..])),
                partial_success: false,
            },
            _ => ServerAuth::Accept,
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        self.seen.lock().unwrap().channels += 1;
        self.open.push(channel);
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        self.seen.lock().unwrap().commands.push(command.clone());
        if self.device == Device::RefusesExec {
            return session.channel_failure(channel);
        }
        session.channel_success(channel)?;
        if self.device == Device::Stalls && command != "/system resource print" {
            return session.data(
                channel,
                " 0  R name=\"ether1\"\r\n 1  R name=\"ether2\"\r\n 2  R name=\"eth".to_string(),
            );
        }
        session.data(channel, answer(&command))?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)
    }
}

/// The device's host key: made in memory for these tests, used nowhere else.
fn device_key() -> russh::keys::PrivateKey {
    russh::keys::PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
        &[7; 32],
    ))
}

/// The pin for `device_key`.
fn device_pin() -> HostKey {
    let fingerprint = device_key()
        .public_key()
        .fingerprint(russh::keys::HashAlg::Sha256)
        .to_string();
    HostKey::new(HostKeyType::Ed25519, &fingerprint).unwrap()
}

/// Start a device on a free loopback port; return its port and what it saw.
async fn start(device: Device) -> (u16, Arc<Mutex<Seen>>) {
    let config = Arc::new(russh::server::Config {
        keys: vec![device_key()],
        auth_rejection_time: Duration::ZERO,
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let handler = Handler {
        device,
        seen: Arc::clone(&seen),
        open: Vec::new(),
    };
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        if let Ok(session) = russh::server::run_stream(config, socket, handler).await {
            let _ = session.await;
        }
    });
    (port, seen)
}

fn options(port: u16, host_key: HostKey) -> ConnectOptions {
    let mut options = ConnectOptions::new(
        "127.0.0.1",
        "reader",
        krypto::SecretString::from_string("test-password".into()).unwrap(),
        host_key,
    );
    options.port = port;
    options
}

fn identity_policy() -> Policy {
    Policy::builder(Access::ReadOnly)
        .allow(Menu::SystemIdentity)
        .build()
        .unwrap()
}

#[tokio::test]
async fn a_session_over_ssh_reads_with_the_crates_user_name_suffix() {
    let (port, seen) = start(Device::Router).await;
    let mut session = Session::connect(options(port, device_pin()), identity_policy())
        .await
        .unwrap();
    assert_eq!(session.facts().version(), "7.25.3 (stable)");
    assert_eq!(session.facts().host_key(), Some(&device_pin()));
    assert!(session.facts().extra_algorithms().is_empty());
    let reply = session.read(Menu::SystemIdentity).await.unwrap();
    assert_eq!(
        reply.records().unwrap().records()[0].text("name"),
        Some("core switch 1")
    );
    session.close().await.unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.logins, ["reader+ct"]);
    assert_eq!(
        seen.commands,
        ["/system resource print", "/system identity print"]
    );
    // One channel per command.
    assert_eq!(seen.channels, 2);
}

#[tokio::test]
async fn a_host_key_that_is_not_the_pinned_one_is_refused_before_the_login() {
    let (port, seen) = start(Device::Router).await;
    let other = HostKey::new(HostKeyType::Ed25519, &format!("SHA256:{}", "A".repeat(43))).unwrap();
    match RusshTransport::connect(options(port, other.clone())).await {
        Err(GateError::Transport(TransportError::HostKey {
            pinned, observed, ..
        })) => {
            assert_eq!(pinned, other);
            assert_eq!(observed, Some(device_pin()));
        }
        Err(e) => panic!("expected a host-key error, got {e}"),
        Ok(_) => panic!("a key that is not the pinned one was accepted"),
    }
    assert!(
        seen.lock().unwrap().logins.is_empty(),
        "the password was sent"
    );
}

#[tokio::test]
async fn a_pin_of_another_type_restricts_the_negotiation_to_that_type() {
    let (port, seen) = start(Device::Router).await;
    let rsa = HostKey::new(HostKeyType::Rsa, device_pin().fingerprint()).unwrap();
    match RusshTransport::connect(options(port, rsa)).await {
        Err(GateError::Transport(TransportError::Negotiation { offered, .. })) => {
            assert!(offered.iter().any(|a| a == "ssh-ed25519"), "{offered:?}");
        }
        Err(e) => panic!("expected a negotiation error, got {e}"),
        Ok(_) => panic!("connected under a pin of another type"),
    }
    assert!(seen.lock().unwrap().logins.is_empty());
}

#[tokio::test]
async fn enrollment_observes_the_key_without_a_credential() {
    let (port, seen) = start(Device::Router).await;
    let key = observe_host_key("127.0.0.1", port, None, &[], &Timeouts::default())
        .await
        .unwrap();
    assert_eq!(key, device_pin());
    assert!(seen.lock().unwrap().logins.is_empty());
}

#[tokio::test]
async fn a_user_name_with_a_suffix_is_refused_before_anything_is_sent() {
    let (port, seen) = start(Device::Router).await;
    let mut options = options(port, device_pin());
    options.username = "reader+ct80w".into();
    match RusshTransport::connect(options).await {
        Err(GateError::Transport(TransportError::InvalidOptions(why))) => {
            assert!(why.contains('+'), "{why}");
        }
        Err(e) => panic!("expected invalid options, got {e}"),
        Ok(_) => panic!("a user name with '+' was accepted"),
    }
    assert!(seen.lock().unwrap().logins.is_empty());
}

#[tokio::test]
async fn a_rejected_password_names_what_the_device_accepts() {
    let (port, _) = start(Device::RejectsPassword).await;
    match RusshTransport::connect(options(port, device_pin())).await {
        Err(GateError::Transport(TransportError::AuthRejected {
            username,
            remaining_methods,
        })) => {
            assert_eq!(username, "reader");
            assert_eq!(remaining_methods, ["publickey"]);
        }
        Err(e) => panic!("expected a rejected login, got {e}"),
        Ok(_) => panic!("logged in"),
    }
}

#[tokio::test]
async fn a_refused_command_is_a_transport_refusal() {
    let (port, _) = start(Device::RefusesExec).await;
    match Session::connect(options(port, device_pin()), identity_policy()).await {
        Err(GateError::Transport(TransportError::Refused(_))) => {}
        Err(e) => panic!("expected a refusal, got {e}"),
        Ok(_) => panic!("the session opened"),
    }
}

#[tokio::test]
async fn a_command_that_does_not_end_times_out_with_its_complete_records() {
    let (port, _) = start(Device::Stalls).await;
    let mut options = options(port, device_pin());
    options.timeouts.per_request = Duration::from_secs(1);
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::Interface)
        .build()
        .unwrap();
    let mut session = Session::connect(options, policy).await.unwrap();
    match session.read(Menu::Interface).await {
        Err(GateError::Timeout(e)) => {
            assert_eq!(e.op, "request");
            assert_eq!(e.limit, Duration::from_secs(1));
            assert_eq!(e.records.len(), 2);
            assert!(e.dropped.is_some());
        }
        other => panic!("expected a timeout, got {other:?}"),
    }
}

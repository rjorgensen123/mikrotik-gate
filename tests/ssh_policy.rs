// SPDX-License-Identifier: MIT OR Apache-2.0
//! The SSH algorithm policy and the checks made before anything is sent: the default
//! set is russh's, restricted to the pinned host-key type; algorithms outside it come
//! only as the consumer's choice for one device, after the defaults; the null cipher is
//! never offered; and options that cannot be right are refused before a connection.

#![cfg(feature = "russh-transport")]

use std::time::Duration;

use mikrotik_gate::russh_transport::{algorithms, observe_host_key};
use mikrotik_gate::{
    ConnectOptions, ExtraAlgorithm, GateError, HostKey, HostKeyType, Timeouts, TransportError,
};

const FINGERPRINT: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";

#[test]
fn each_pinned_type_offers_only_its_own_host_key_algorithms() {
    for key_type in HostKeyType::ALL {
        let offered = algorithms(Some(*key_type), &[]).host_key;
        assert!(!offered.is_empty(), "{key_type}");
        for name in &offered {
            match key_type {
                HostKeyType::Rsa => assert!(name.starts_with("rsa-sha2-") || name == "ssh-rsa"),
                other => assert_eq!(name, other.name()),
            }
        }
    }
}

#[test]
fn the_default_set_is_the_ssh_librarys() {
    let lists = algorithms(None, &[]);
    assert_eq!(
        lists.kex.first().map(String::as_str),
        Some("curve25519-sha256")
    );
    // With `strong-crypto` on, RouterOS offers group exchange with SHA-256: it is a
    // default.
    assert!(
        lists
            .kex
            .iter()
            .any(|k| k == "diffie-hellman-group-exchange-sha256")
    );
    for extra in ExtraAlgorithm::ALL {
        let name = extra.name().to_string();
        assert!(
            !lists.kex.contains(&name)
                && !lists.cipher.contains(&name)
                && !lists.mac.contains(&name),
            "{name} is in the default set"
        );
    }
}

#[test]
fn every_extra_algorithm_is_offered_when_chosen_and_none_is_the_null_cipher() {
    let lists = algorithms(Some(HostKeyType::Rsa), ExtraAlgorithm::ALL);
    for extra in ExtraAlgorithm::ALL {
        let name = extra.name().to_string();
        assert!(
            lists.kex.contains(&name) || lists.cipher.contains(&name) || lists.mac.contains(&name),
            "{name} is not offered"
        );
        assert_eq!(name.parse::<ExtraAlgorithm>(), Ok(*extra));
    }
    assert!(
        !lists
            .cipher
            .iter()
            .any(|c| c == "none" || c == "clear" || c == "3des-cbc")
    );
    assert!(!lists.mac.iter().any(|m| m == "none" || m == "hmac-md5"));
    assert!("none".parse::<ExtraAlgorithm>().is_err());
}

fn options() -> ConnectOptions {
    let mut options = ConnectOptions::new(
        "192.0.2.1",
        "reader",
        krypto::SecretString::from_string("never-sent".into()).unwrap(),
        HostKey::new(HostKeyType::Ed25519, FINGERPRINT).unwrap(),
    );
    // Nothing listens there; a refusal before connecting comes at once.
    options.port = 9;
    options
}

#[tokio::test]
async fn options_that_cannot_be_right_are_refused_before_connecting() {
    let mut cases = Vec::new();
    for username in ["", "reader+ct", "read\ner"] {
        let mut o = options();
        o.username = username.into();
        cases.push(o);
    }
    for host in ["", "192.0.2.1 ", "192.0.2.1\n"] {
        let mut o = options();
        o.host = host.into();
        cases.push(o);
    }
    let mut o = options();
    o.port = 0;
    cases.push(o);
    let mut o = options();
    o.timeouts.total = Duration::from_secs(3600);
    cases.push(o);
    for options in cases {
        match mikrotik_gate::russh_transport::RusshTransport::connect(options).await {
            Err(GateError::Transport(TransportError::InvalidOptions(_))) => {}
            Err(e) => panic!("expected invalid options, got {e}"),
            Ok(_) => panic!("connected"),
        }
    }
}

#[tokio::test]
async fn the_enrollment_path_takes_no_credential_and_checks_its_options() {
    // The call is the point: a host, a port, a key type, algorithms and time limits —
    // no user name, no password, no policy.
    match observe_host_key("", 22, None, &[], &Timeouts::default()).await {
        Err(GateError::Transport(TransportError::InvalidOptions(_))) => {}
        other => panic!("expected invalid options, got {other:?}"),
    }
}

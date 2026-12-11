// SPDX-License-Identifier: MIT OR Apache-2.0
//! The SSH algorithm policy and the checks made before anything is sent: the default
//! set is russh's, restricted to the pinned host-key type; algorithms outside it come
//! only as the consumer's choice for one device, after the defaults; the null cipher is
//! never offered; and options that cannot be right are refused before a connection.

#![cfg(feature = "russh-transport")]

use std::time::Duration;

use mikrotik_gate::russh_transport::{algorithms, observe_host_key};
use mikrotik_gate::{
    ConnectOptions, ExtraAlgorithm, GateError, HostKey, HostKeyType, SshPolicy, Timeouts,
    TransportError,
};

const FINGERPRINT: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";

#[test]
fn the_default_set_is_the_ssh_librarys_restricted_to_the_pinned_type() {
    for key_type in HostKeyType::ALL {
        let offered = algorithms(Some(*key_type), &SshPolicy::Modern).host_key;
        assert!(!offered.is_empty(), "{key_type}");
        for name in &offered {
            match key_type {
                // Modern verifies an RSA key with SHA-2 only; ssh-rsa comes with Legacy.
                HostKeyType::Rsa => assert!(name.starts_with("rsa-sha2-"), "{name}"),
                other => assert_eq!(name, other.name()),
            }
        }
    }
    let defaults = algorithms(None, &SshPolicy::Modern);
    assert_eq!(
        defaults.kex.first().map(String::as_str),
        Some("curve25519-sha256")
    );
    // With `strong-crypto` on, RouterOS offers group exchange with SHA-256: a default.
    assert!(
        defaults
            .kex
            .iter()
            .any(|k| k == "diffie-hellman-group-exchange-sha256")
    );
    // Every extra algorithm is outside the defaults, and offered after them when chosen.
    let extended = algorithms(None, &SshPolicy::Custom(ExtraAlgorithm::ALL.to_vec()));
    for extra in ExtraAlgorithm::ALL {
        let name = extra.name().to_string();
        let in_defaults = [
            &defaults.kex,
            &defaults.cipher,
            &defaults.mac,
            &defaults.host_key,
        ]
        .iter()
        .any(|list| list.contains(&name));
        let offered = [
            &extended.kex,
            &extended.cipher,
            &extended.mac,
            &extended.host_key,
        ]
        .iter()
        .any(|list| list.contains(&name));
        assert!(!in_defaults && offered, "{name}");
    }
    assert_eq!(extended.kex[..defaults.kex.len()], defaults.kex[..]);
    // The legacy set is the SHA-1 and CBC algorithms, ssh-rsa (RSA with SHA-1) among
    // them, all of them extras.
    for legacy in ExtraAlgorithm::LEGACY {
        assert!(ExtraAlgorithm::ALL.contains(legacy));
        let name = legacy.name();
        assert!(
            name.contains("sha1") || name.contains("cbc") || name == "ssh-rsa",
            "{legacy}"
        );
    }
    for list in [&extended.cipher, &extended.mac] {
        assert!(
            !list
                .iter()
                .any(|n| matches!(n.as_str(), "none" | "clear" | "3des-cbc"))
        );
    }
}

/// The two modes: Modern offers no SHA-1 key exchange, CBC cipher or SHA-1 MAC; Legacy
/// adds exactly `ExtraAlgorithm::LEGACY`, after the modern ones; both read and write as
/// text.
#[test]
fn modern_and_legacy_offer_what_they_say() {
    let modern = algorithms(None, &SshPolicy::Modern);
    let legacy = algorithms(None, &SshPolicy::Legacy);
    for list in [&modern.kex, &modern.cipher, &modern.mac, &modern.host_key] {
        assert!(
            !list.iter().any(|n| n.contains("sha1") || n.contains("cbc")),
            "{list:?}"
        );
    }
    // Nor ssh-rsa (RSA with SHA-1): Legacy adds it.
    assert!(!modern.host_key.iter().any(|n| n == "ssh-rsa"));
    assert!(legacy.host_key.iter().any(|n| n == "ssh-rsa"));
    let mut added: Vec<String> = [&legacy.kex, &legacy.cipher, &legacy.mac, &legacy.host_key]
        .into_iter()
        .flatten()
        .filter(|n| {
            ![&modern.kex, &modern.cipher, &modern.mac, &modern.host_key]
                .iter()
                .any(|l| l.contains(n))
        })
        .cloned()
        .collect();
    let mut expected: Vec<String> = ExtraAlgorithm::LEGACY
        .iter()
        .map(|a| a.name().to_string())
        .collect();
    added.sort();
    expected.sort();
    assert_eq!(added, expected);
    assert_eq!(legacy.kex[..modern.kex.len()], modern.kex[..]);
    // The legacy set by name: what a RouterOS v6 device is taken to need.
    let names: Vec<&str> = ExtraAlgorithm::LEGACY.iter().map(|a| a.name()).collect();
    assert_eq!(
        names,
        [
            "diffie-hellman-group-exchange-sha1",
            "diffie-hellman-group14-sha1",
            "diffie-hellman-group1-sha1",
            "aes256-cbc",
            "aes192-cbc",
            "aes128-cbc",
            "hmac-sha1-etm@openssh.com",
            "hmac-sha1",
            "ssh-rsa",
        ]
    );
    assert!(SshPolicy::Legacy.is_legacy() && !SshPolicy::Modern.is_legacy());
    assert_eq!(SshPolicy::default(), SshPolicy::Modern);
    for text in ["modern", "legacy", "custom:ecdh-sha2-nistp256,hmac-sha1"] {
        let policy: SshPolicy = text.parse().unwrap();
        assert_eq!(policy.to_string(), text);
    }
    assert!("custom:hmac-md5".parse::<SshPolicy>().is_err());
    // A name given twice is refused, not silently merged.
    assert!("custom:hmac-sha1,hmac-sha1".parse::<SshPolicy>().is_err());
    assert!("strict".parse::<SshPolicy>().is_err());
    // An empty custom list is modern under another name: refused.
    assert!("custom:".parse::<SshPolicy>().is_err());
    // An error names no part of the text but algorithm names.
    for text in ["hunter2", "custom:hunter2", "custom:hmac-sha1,hunter2"] {
        let message = text.parse::<SshPolicy>().unwrap_err().to_string();
        assert!(!message.contains("hunter2"), "{message}");
    }
}

fn options() -> ConnectOptions {
    // Nothing listens on port 9; a refusal before connecting comes at once.
    ConnectOptions::new(
        "192.0.2.1",
        "reader",
        mikrotik_gate::SecretString::from_string("never-sent".into()).unwrap(),
        HostKey::new(HostKeyType::Ed25519, FINGERPRINT).unwrap(),
    )
    .with_port(9)
    .with_ssh_policy(SshPolicy::Modern)
    .with_timeouts(Timeouts::default())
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
    assert!(options().validate().is_ok());
    // The options print without the password.
    assert!(!format!("{:?}", options()).contains("never-sent"));
    for options in cases {
        // The same check is there before connecting, without a connection, and connecting
        // refuses with exactly its text.
        let expected = options
            .validate()
            .expect_err("refused")
            .message()
            .to_string();
        match mikrotik_gate::russh_transport::RusshTransport::connect(options).await {
            Err(e) => {
                let GateError::Transport(TransportError::InvalidOptions(text)) = &e else {
                    panic!("expected invalid options, got {e}");
                };
                assert_eq!(*text, expected);
                assert_eq!(e.to_string().matches(" — ").count(), 1, "{e}");
            }
            Ok(_) => panic!("connected"),
        }
    }
}

#[tokio::test]
async fn the_enrollment_path_takes_no_credential_and_checks_its_options() {
    // The call is the point: a host, a port, a key type, algorithms and time limits —
    // no user name, no password, no policy.
    match observe_host_key("", 22, None, &SshPolicy::Modern, &Timeouts::default()).await {
        Err(GateError::Transport(TransportError::InvalidOptions(_))) => {}
        other => panic!("expected invalid options, got {other:?}"),
    }
}

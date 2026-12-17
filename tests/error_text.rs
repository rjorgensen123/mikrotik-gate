// SPDX-License-Identifier: MIT OR Apache-2.0
//! What the errors SAY: every refusal of the policy and every case of `GateError` the crate
//! builds ends with what to do, after exactly one ` — `; a refused value is not quoted back;
//! and an error from hostile output holds none of the output's words. The output is
//! CONSTRUCTED (see `tests/common/mod.rs`).

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::*;
use mikrotik_gate::{
    Access, Address, AddressRange, BandwidthDuration, Count, DeviceErrorKind, DiagnosticDuration,
    GateError, HostKey, HostKeyType, MacAddress, Menu, NegotiationKind, Operation, Output,
    OutputEnd, Policy, PolicyError, Reply, Request, StreamDuration, StreamRecords, Target,
    TimeoutError, TransportError, Url,
};

/// `text` ends with what to do, after exactly one ` — `.
fn ends_with_what_to_do(text: &str) {
    assert_eq!(text.matches(" — ").count(), 1, "{text}");
    let (_, what_to_do) = text.split_once(" — ").unwrap();
    assert!(!what_to_do.trim().is_empty(), "{text}");
}

/// The name of the variant `debug` is the `Debug` text of.
fn variant(debug: &str) -> String {
    debug
        .split(|c: char| !c.is_ascii_alphanumeric())
        .next()
        .unwrap()
        .to_string()
}

/// The variants `src/error.rs` declares for `enum name`.
fn declared(name: &str) -> BTreeSet<String> {
    let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/error.rs"))
        .expect("src/error.rs reads");
    let start = source
        .find(&format!("pub enum {name} {{"))
        .unwrap_or_else(|| panic!("no enum {name} in src/error.rs"));
    let body = &source[start..];
    let body = &body[..body.find("\n}").unwrap()];
    body.lines()
        .filter_map(|line| line.strip_prefix("    "))
        .filter(|line| line.starts_with(|c: char| c.is_ascii_uppercase()))
        .map(variant)
        .collect()
}

/// Every refusal of the policy, each branch of its text once; the test fails when
/// `src/error.rs` declares a variant this list lacks.
#[test]
fn every_policy_error_ends_with_what_to_do() {
    let errors = [
        PolicyError::FloorMenuNamed(Menu::User),
        PolicyError::FloorOperationNamed(Menu::IpDhcpClient, Operation::Release),
        PolicyError::SecretsForMenuNotAllowed(Menu::Radius),
        PolicyError::SelectionForMenuNotAllowed(Menu::Interface),
        PolicyError::UnknownField(Menu::Interface, "not-a-field"),
        PolicyError::RecordSelectionOnSecretField(Menu::Radius, "secret"),
        PolicyError::OperationNotAllowed(Menu::Interface, Operation::ResetCounters),
        PolicyError::OperationNotAllowed(Menu::User, Operation::Ping),
        PolicyError::CountUnderRecordSelection(Menu::IpRoute),
        PolicyError::NeedsWritingLevel(Menu::Interface, Operation::ResetCounters),
        PolicyError::RefusedByFloor(Menu::User),
        PolicyError::OperationRefusedByFloor(Menu::IpDhcpClient, Operation::Release),
        PolicyError::NotAllowed(Menu::Interface),
        PolicyError::RefusedForLevel(Menu::Interface, None),
        PolicyError::RefusedForLevel(Menu::Interface, Some(Operation::ResetCounters)),
        PolicyError::TargetMissing(Menu::Interface, Operation::Monitor),
        PolicyError::OutputOfAnotherCommand(Menu::Radius),
        PolicyError::MajorVersionUnknown(Menu::Ping),
        PolicyError::PlatformUnknown(Menu::Interface),
        PolicyError::WrongCall(Menu::Log, Operation::Follow),
        PolicyError::WrongCall(Menu::Log, Operation::List),
    ];
    for e in errors {
        ends_with_what_to_do(&e.to_string());
        ends_with_what_to_do(&GateError::Policy(e).to_string());
    }
    // Both branches of `OperationNotAllowed` are among them.
    assert!(!errors[6].to_string().contains("does not give"));
    assert!(errors[7].to_string().contains("does not give"));
    let covered: BTreeSet<String> = errors.iter().map(|e| variant(&format!("{e:?}"))).collect();
    assert_eq!(covered, declared("PolicyError"));
}

/// A pin for the host-key errors.
fn pin() -> HostKey {
    HostKey::new(HostKeyType::Ed25519, &format!("SHA256:{}", "A".repeat(43))).unwrap()
}

/// A negotiation failure of `kind`, the device offering `offered`.
fn negotiation(
    kind: NegotiationKind,
    offered: &[&str],
    pinned_type: Option<HostKeyType>,
    probe: bool,
) -> TransportError {
    TransportError::Negotiation {
        kind,
        offered: offered.iter().map(|s| s.to_string()).collect(),
        pinned_type,
        probe,
        detail: "no algorithm in common".to_string(),
    }
}

/// Every failure of the connection, each branch of its text once; the test fails when
/// `src/error.rs` declares a variant this list lacks.
#[test]
fn every_transport_error_ends_with_what_to_do() {
    let host_key = |observed: Option<HostKey>, certificate| TransportError::HostKey {
        pinned: pin(),
        observed,
        certificate,
        detail: "the key is not the pinned one".to_string(),
    };
    let rejected = |remaining: &[&str], partial_success| TransportError::AuthRejected {
        username: "reader".to_string(),
        remaining_methods: remaining.iter().map(|s| s.to_string()).collect(),
        partial_success,
    };
    let errors = vec![
        TransportError::InvalidOptions("the port is 0".to_string()),
        host_key(Some(pin()), false),
        host_key(None, false),
        host_key(Some(pin()), true),
        host_key(None, true),
        negotiation(
            NegotiationKind::HostKey,
            &["ssh-ed25519"],
            Some(HostKeyType::EcdsaP256),
            true,
        ),
        negotiation(
            NegotiationKind::HostKey,
            &["ssh-ed25519"],
            Some(HostKeyType::EcdsaP256),
            false,
        ),
        negotiation(
            NegotiationKind::KeyExchange,
            &["diffie-hellman-group1-sha1"],
            None,
            false,
        ),
        negotiation(
            NegotiationKind::KeyExchange,
            &["diffie-hellman-group1-sha1", "curve25519-sha256"],
            None,
            false,
        ),
        negotiation(NegotiationKind::Cipher, &["aes128-ctr"], None, false),
        negotiation(NegotiationKind::Unknown, &[], None, false),
        TransportError::UnusableHostKey {
            certificate: true,
            detail: "a host certificate".to_string(),
        },
        TransportError::UnusableHostKey {
            certificate: false,
            detail: "a bad signature".to_string(),
        },
        rejected(&[], false),
        rejected(&["publickey"], false),
        rejected(&["keyboard-interactive"], true),
        TransportError::Refused {
            detail: "no channel".to_string(),
            resource_shortage: true,
        },
        TransportError::Refused {
            detail: "no exec".to_string(),
            resource_shortage: false,
        },
        TransportError::Closed {
            detail: "the connection ended".to_string(),
            session_ended: true,
        },
        TransportError::Closed {
            detail: "the channel closed".to_string(),
            session_ended: false,
        },
        TransportError::Io {
            detail: "connection refused".to_string(),
            connecting: true,
        },
        TransportError::Io {
            detail: "broken pipe".to_string(),
            connecting: false,
        },
    ];
    let covered: BTreeSet<String> = errors.iter().map(|e| variant(&format!("{e:?}"))).collect();
    assert_eq!(covered, declared("TransportError"));
    for e in errors {
        ends_with_what_to_do(&e.to_string());
        ends_with_what_to_do(&GateError::Transport(e).to_string());
    }
}

/// `stdout`, ended by `end` with `exit_status`, read as the answer to `request`, under the
/// open policy at the writing level.
fn read_request(
    request: Request,
    stdout: &str,
    exit_status: Option<u32>,
    end: OutputEnd,
) -> Result<Reply, GateError> {
    let policy = Policy::all_free(Access::ReadWrite).unwrap();
    let authorized = policy.authorize(request).unwrap();
    let output = Output::new(
        authorized.command(),
        stdout.as_bytes().to_vec(),
        Vec::new(),
        exit_status,
        end,
    );
    authorized.read(output)
}

/// Every case of `GateError` a read builds, each branch of its text once — a device error
/// of each kind, a protocol error with a shape and without one, a timeout of a request, of
/// an action and of the session's lifetime — and a write the crate does not make; the test
/// fails when `src/error.rs` declares a case this list lacks. A refusal of the policy and a
/// failure of the connection are each held above.
#[test]
fn every_gate_error_ends_with_what_to_do() {
    let interface = || Request::list(Menu::Interface);
    let reset = || Request::reset_counters(Menu::Interface, Target::new("ether1").unwrap());
    let mut errors: Vec<GateError> = Vec::new();
    for (line, kind) in [
        ("bad command name nothing\r\n", DeviceErrorKind::BadCommand),
        (
            "syntax error (line 1 column 7)\r\n",
            DeviceErrorKind::SyntaxError,
        ),
        ("expected end of command\r\n", DeviceErrorKind::ExpectedEnd),
        (
            "not enough permissions (9)\r\n",
            DeviceErrorKind::NotEnoughPermissions,
        ),
    ] {
        match read_request(interface(), line, Some(0), OutputEnd::Complete) {
            Err(GateError::Device(e)) => {
                assert_eq!(e.kind, kind);
                errors.push(GateError::Device(e));
            }
            other => panic!("{line:?}: expected a device error, got {other:?}"),
        }
    }
    // A confirmation prompt is a device error of an action.
    match read_request(reset(), "Reset? [y/N]:", Some(0), OutputEnd::Complete) {
        Err(GateError::Device(e)) => {
            assert_eq!(e.kind, DeviceErrorKind::Prompted);
            errors.push(GateError::Device(e));
        }
        other => panic!("expected a prompt, got {other:?}"),
    }
    for (text, shaped) in [(" 0  R name=\"a\r\n", true), ("", false)] {
        let status = if shaped { 0 } else { 1 };
        match read_request(interface(), text, Some(status), OutputEnd::Complete) {
            Err(GateError::Protocol(e)) => {
                assert_eq!(e.shape.is_some(), shaped, "{e}");
                errors.push(GateError::Protocol(e));
            }
            other => panic!("{text:?}: expected a protocol error, got {other:?}"),
        }
    }
    for (request, op, expected) in [
        (interface(), TimeoutError::REQUEST, TimeoutError::REQUEST),
        (reset(), TimeoutError::REQUEST, TimeoutError::ACTION),
        (
            interface(),
            TimeoutError::SESSION_TTL,
            TimeoutError::SESSION_TTL,
        ),
    ] {
        let end = OutputEnd::TimedOut {
            op,
            limit: Duration::from_secs(60),
        };
        match read_request(request, "", None, end) {
            Err(GateError::Timeout(e)) => {
                assert_eq!(e.op, expected);
                errors.push(GateError::Timeout(e));
            }
            other => panic!("{op}: expected a timeout, got {other:?}"),
        }
    }
    errors.push(GateError::WriteNotImplemented(Menu::Interface));
    errors.push(GateError::Policy(PolicyError::NotAllowed(Menu::Interface)));
    errors.push(GateError::Transport(TransportError::InvalidOptions(
        "the port is 0".to_string(),
    )));
    let covered: BTreeSet<String> = errors.iter().map(|e| variant(&format!("{e:?}"))).collect();
    assert_eq!(covered, declared("GateError"));
    for e in errors {
        ends_with_what_to_do(&e.to_string());
    }
}

/// A value a constructor refuses is not quoted back in its error.
#[test]
fn a_refused_value_is_not_quoted() {
    let refused = |message: &str, value: &str| {
        assert!(!message.contains(value), "{value} in {message}");
    };
    for value in [
        "Kestrel\"",
        "Kestrel$x",
        "Kestrel\\",
        "Kestrel;x",
        "Kestrel\n",
    ] {
        refused(Target::new(value).unwrap_err().message(), "Kestrel");
    }
    for value in [
        "Kestrel..example",
        "Kestrel example",
        "999.1.1.1",
        "Kestrel-",
    ] {
        let message = Address::new(value).unwrap_err().to_string();
        refused(&message, "Kestrel");
        refused(&message, "999");
    }
    for value in [101, 777] {
        refused(Count::new(value).unwrap_err().message(), &value.to_string());
    }
    for value in ["00:00:5E:00:53:0G", "00:00:5E:00:53"] {
        refused(MacAddress::new(value).unwrap_err().message(), "5E:00:53");
    }
    for (value, shown) in [
        (Duration::from_secs(3601), "3601"),
        (Duration::from_millis(250), "250"),
    ] {
        refused(StreamDuration::new(value).unwrap_err().message(), shown);
    }
    for value in [10_001, 54_321] {
        refused(
            StreamRecords::new(value).unwrap_err().message(),
            &value.to_string(),
        );
    }
    for value in ["192.0.2.777-192.0.2.9", "192.0.2.0/777"] {
        refused(AddressRange::new(value).unwrap_err().message(), "777");
    }
    for value in [
        "https://Kestrel.example/a?b",
        "https://Kestrel:pw@example.com/",
        "https://example.com/Kestrel%20",
        "ftp://Kestrel.example/",
        "https://Kestrel.example:0/",
        "https://[Kestrel]/",
    ] {
        refused(Url::new(value).unwrap_err().message(), "Kestrel");
    }
    for (value, shown) in [
        (Duration::from_secs(61), "61"),
        (Duration::from_millis(1250), "1250"),
    ] {
        refused(DiagnosticDuration::new(value).unwrap_err().message(), shown);
    }
    for (value, shown) in [
        (Duration::from_secs(31), "31"),
        (Duration::from_millis(2500), "2500"),
    ] {
        refused(BandwidthDuration::new(value).unwrap_err().message(), shown);
    }
}

/// Hostile output around one of the console's error lines: each gives a device error or a
/// protocol error, and neither its text nor its `Debug` holds a word of the output that is
/// not the recognised line.
#[test]
fn an_error_from_hostile_output_holds_none_of_its_words() {
    let policy = allowing(&[Menu::Interface, Menu::SystemIdentity]);
    for (menu, output) in [
        (
            Menu::Interface,
            out("not enough permissions\r\nKestrel\r\n"),
        ),
        (Menu::Interface, out("Kestrel\r\nsyntax error\r\n")),
        (Menu::Interface, out("syntax error Kestrel\r\n")),
        (Menu::Interface, out("not enough permissions (Kestrel)\r\n")),
        (Menu::Interface, out("\x1b[31mexpected end of command\r\n")),
        (
            Menu::Interface,
            written(
                b"Kestrel\r\n".to_vec(),
                b"not enough permissions\r\n".to_vec(),
                Some(1),
                OutputEnd::Complete,
            ),
        ),
        (
            Menu::SystemIdentity,
            out("  name: router\r\n  Kestrel wrote this\r\n"),
        ),
    ] {
        match read(&policy, menu, output) {
            Err(e @ (GateError::Device(_) | GateError::Protocol(_))) => {
                let shown = format!("{e} {e:?}");
                assert!(!shown.contains("Kestrel"), "{shown}");
            }
            other => panic!("{menu}: expected a device or protocol error, got {other:?}"),
        }
    }
}

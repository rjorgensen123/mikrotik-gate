// SPDX-License-Identifier: MIT OR Apache-2.0
//! Redaction by the crate's own list: a listed field, the name rule, unknown fields in a
//! secret-bearing menu, the two exceptions by design, and the records an error carries.
//! The output is CONSTRUCTED (see `tests/common/mod.rs`).

mod common;

use common::*;
use std::time::Duration;

use mikrotik_gate::{
    Access, GateError, Menu, Operation, Output, OutputEnd, Policy, PolicyError, REDACTED, Request,
    SECRET_HINTS, Target, Value, is_sensitive,
};

fn radius(show: bool) -> Policy {
    let builder = Policy::builder(Access::ReadOnly).allow(Menu::Radius);
    let builder = if show {
        builder.show_secrets(Menu::Radius)
    } else {
        builder
    };
    builder.build().unwrap()
}

#[test]
fn a_listed_field_is_redacted_in_place_unless_shown() {
    let reply = read(&radius(false), Menu::Radius, out(RADIUS)).unwrap();
    let record = &reply.records().unwrap().records()[0];
    let names: Vec<&str> = record.fields().iter().map(|f| f.name()).collect();
    assert_eq!(names[2], "secret");
    assert_eq!(record.get("secret"), Some(&Value::Redacted));
    assert_eq!(record.get("secret").unwrap().to_string(), REDACTED);
    assert_eq!(record.text("address"), Some("192.0.2.10"));
    assert!(!format!("{reply:?}").contains("s3cr3t"));

    // The licence is secret-bearing by its `password`, in the single-record form too.
    let license = read(
        &allowing(&[Menu::SystemLicense]),
        Menu::SystemLicense,
        out(CHR_LICENSE),
    );
    let license = license.unwrap();
    let record = &license.records().unwrap().records()[0];
    assert_eq!(record.text("level"), Some("free"));
    assert!(record.get("password").unwrap().is_redacted());
    assert!(Menu::SystemLicense.is_secret_bearing());

    let shown = read(&radius(true), Menu::Radius, out(RADIUS)).unwrap();
    let record = &shown.records().unwrap().records()[0];
    assert_eq!(record.text("secret"), Some("s3cr3t-radius"));
    assert_eq!(record.text("new-auth-token"), Some("tok-123"));
}

/// Secrets shown for one menu never show another's: the output of the `/radius` command,
/// handed to the read of `/snmp/community`, whose secrets the policy shows, is refused
/// before anything of it is read.
#[test]
fn a_read_refuses_the_output_of_another_command() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::Radius)
        .allow(Menu::SnmpCommunity)
        .show_secrets(Menu::SnmpCommunity)
        .build()
        .unwrap();
    let radius = policy.authorize(Request::list(Menu::Radius)).unwrap();
    let snmp = policy
        .authorize(Request::list(Menu::SnmpCommunity))
        .unwrap();
    let output = Output::new(
        radius.command(),
        RADIUS.as_bytes().to_vec(),
        Vec::new(),
        Some(0),
        OutputEnd::Complete,
    );
    match snmp.read(output) {
        Err(e @ GateError::Policy(PolicyError::OutputOfAnotherCommand(Menu::SnmpCommunity))) => {
            let shown = format!("{e} {e:?}");
            for word in ["s3cr3t", "tok-123", "192.0.2.10", "/radius"] {
                assert!(!shown.contains(word), "{word} in {shown}");
            }
        }
        other => panic!("expected the output to be refused, got {other:?}"),
    }
}

/// A read under a filter at the writing level redacts as under read-only.
#[test]
fn a_read_at_the_writing_level_redacts_a_secret() {
    let policy = Policy::builder(Access::ReadWrite)
        .allow(Menu::Radius)
        .build()
        .unwrap();
    let reply = read(&policy, Menu::Radius, out(RADIUS)).unwrap();
    let record = &reply.records().unwrap().records()[0];
    assert_eq!(record.get("secret"), Some(&Value::Redacted));
    assert_eq!(record.text("address"), Some("192.0.2.10"));
    assert!(!format!("{reply:?}").contains("s3cr3t"));
}

#[test]
fn unknown_fields_are_redacted_by_menu_or_by_name() {
    // `/radius` is secret-bearing: any unknown field in it is redacted, whatever its name.
    let with_colour = format!("{RADIUS}     colour=\"blue\" \r\n");
    let reply = read(&radius(false), Menu::Radius, out(&with_colour)).unwrap();
    let records = reply.records().unwrap();
    let token = records.records()[0].field("new-auth-token").unwrap();
    assert!(!token.is_known() && token.value().is_redacted());
    let colour = records.records()[0].field("colour").unwrap();
    assert!(!colour.is_known() && colour.value().is_redacted());
    assert_eq!(records.unknown_fields(), ["new-auth-token", "colour"]);

    // `/ip/address` is not: a name that suggests a secret is redacted, any other passed.
    let line = " 0   address=192.0.2.1/24 interface=ether1 vpn-psk=hunter2 colour=blue \r\n";
    let reply = read(&allowing(&[Menu::IpAddress]), Menu::IpAddress, out(line)).unwrap();
    let records = reply.records().unwrap();
    assert!(records.records()[0].get("vpn-psk").unwrap().is_redacted());
    assert_eq!(records.records()[0].text("colour"), Some("blue"));
    assert_eq!(records.unknown_fields(), ["vpn-psk", "colour"]);
    // Every hint word marks an unknown field as a secret.
    for hint in SECRET_HINTS {
        let name = format!("vpn-{hint}");
        let line = format!(" 0   address=192.0.2.1/24 {name}=x \r\n");
        let reply = read(&allowing(&[Menu::IpAddress]), Menu::IpAddress, out(&line)).unwrap();
        let field = reply.records().unwrap().records()[0].field(&name).unwrap();
        assert!(!field.is_known() && field.value().is_redacted(), "{name}");
    }

    // `secret` is listed for `/radius`, not for `/ip/address`: there it is an unknown field
    // whose name suggests a secret. `lacp-user-key` is an LACP key, known and ordinary.
    let line = " 0   address=192.0.2.1/24 secret=x \r\n";
    let reply = read(&allowing(&[Menu::IpAddress]), Menu::IpAddress, out(line)).unwrap();
    let secret = reply.records().unwrap().records()[0]
        .field("secret")
        .unwrap();
    assert!(!secret.is_known() && secret.value().is_redacted());
    let bonding = allowing(&[Menu::InterfaceBonding]);
    let reply = read(&bonding, Menu::InterfaceBonding, out(V7_BONDING)).unwrap();
    let key = reply.records().unwrap().records()[0]
        .field("lacp-user-key")
        .unwrap();
    assert!(key.is_known());
    assert_eq!(key.value().as_str(), Some("0"));
}

/// By design (FILTER §5): the SNMP community name and the NTP key are shown;
/// the SNMP v3 passwords stay redacted.
#[test]
fn the_snmp_community_name_and_the_ntp_key_are_shown() {
    let policy = allowing(&[Menu::SnmpCommunity, Menu::SystemNtpKey]);
    let snmp = read(&policy, Menu::SnmpCommunity, out(SNMP_COMMUNITY)).unwrap();
    let record = &snmp.records().unwrap().records()[0];
    assert_eq!(record.text("name"), Some("public-ro"));
    assert_eq!(record.flags(), "*");
    assert!(record.get("authentication-password").unwrap().is_redacted());
    assert!(record.get("encryption-password").unwrap().is_redacted());
    assert!(!format!("{snmp:?}").contains("v3-"));

    let ntp = read(&policy, Menu::SystemNtpKey, out(NTP_KEYS)).unwrap();
    let record = &ntp.records().unwrap().records()[0];
    // `key-val` holds `key`, which the name rule would catch in an unknown field.
    assert_eq!(record.text("key-val"), Some("ntp-shared-value"));
    assert!(record.field("key-val").unwrap().is_known());
}

#[test]
fn redaction_reaches_the_records_an_error_carries() {
    let broken = format!("{RADIUS} 1   secret=\"unclosed\r\n");
    match read(&radius(false), Menu::Radius, out(&broken)) {
        Err(GateError::Protocol(e)) => {
            assert_eq!(e.records.len(), 1);
            assert!(e.records[0].get("secret").unwrap().is_redacted());
            assert!(!format!("{e:?}").contains("s3cr3t") && !format!("{e:?}").contains("unclosed"));
        }
        other => panic!("expected a protocol error, got {other:?}"),
    }
    // The records a timeout carries are redacted the same way.
    let partial = format!("{RADIUS} 1   service=login secret=\"s3cr3t-two");
    let timed_out = written(
        partial.into_bytes(),
        Vec::new(),
        None,
        OutputEnd::TimedOut {
            op: "request",
            limit: Duration::from_secs(60),
        },
    );
    match read(&radius(false), Menu::Radius, timed_out) {
        Err(GateError::Timeout(e)) => {
            assert_eq!(e.records.len(), 1);
            assert!(e.records[0].get("secret").unwrap().is_redacted());
            assert!(!format!("{e:?}").contains("s3cr3t"));
        }
        other => panic!("expected a timeout, got {other:?}"),
    }
}

/// CONSTRUCTED `/log print detail without-paging`: `message` is free text, on the sensitive
/// list, and redacted unless the policy shows secrets for `/log`.
#[test]
fn the_log_message_is_redacted_unless_shown() {
    let log =
        " 0   time=2026-12-01 10:00:00 topics=system,info message=\"user admin logged in\" \r\n";
    let reply = read(&allowing(&[Menu::Log]), Menu::Log, out(log)).unwrap();
    let record = &reply.rows()[0];
    assert!(record.get("message").unwrap().is_redacted());
    assert_eq!(record.text("topics"), Some("system,info"));
    assert!(!format!("{reply:?}").contains("logged in"));

    let shown = Policy::builder(Access::ReadOnly)
        .allow(Menu::Log)
        .show_secrets(Menu::Log)
        .build()
        .unwrap();
    let reply = read(&shown, Menu::Log, out(log)).unwrap();
    assert_eq!(
        reply.rows()[0].text("message"),
        Some("user admin logged in")
    );
}

/// The LDP `tcp-md5-key` is on the sensitive list in `/mpls/ldp` and in
/// `/mpls/ldp/neighbor`.
#[test]
fn the_ldp_tcp_md5_key_is_sensitive() {
    assert!(is_sensitive("/mpls/ldp", "tcp-md5-key"));
    assert!(is_sensitive("/mpls/ldp/neighbor", "tcp-md5-key"));
}

/// CONSTRUCTED `/interface lte monitor "lte1" once`: `/interface/lte` is secret-bearing, so a
/// field the catalogue does not know is redacted; `pin-status` and `imei` are ordinary
/// (FILTER §5), and shown.
#[test]
fn an_lte_monitor_reply_redacts_unknown_fields_and_keeps_pin_status() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::InterfaceLte)
        .allow_operation(Menu::InterfaceLte, Operation::Monitor)
        .build()
        .unwrap();
    let authorized = policy
        .authorize(Request::monitor(
            Menu::InterfaceLte,
            Target::new("lte1").unwrap(),
        ))
        .unwrap();
    let text = "    status: connected\r\npin-status: ok\r\n      imei: 000000000000000\r\n      \
                rssi: -70dBm\r\n";
    let output = Output::new(
        authorized.command(),
        text.as_bytes().to_vec(),
        Vec::new(),
        Some(0),
        OutputEnd::Complete,
    );
    let reply = authorized.read(output).unwrap();
    let record = &reply.rows()[0];
    assert_eq!(record.text("pin-status"), Some("ok"));
    assert_eq!(record.text("imei"), Some("000000000000000"));
    let rssi = record.field("rssi").unwrap();
    assert!(!rssi.is_known() && rssi.value().is_redacted());
    assert!(!format!("{reply:?}").contains("-70dBm"));
}

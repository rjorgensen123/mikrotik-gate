// SPDX-License-Identifier: MIT OR Apache-2.0
//! Redaction by the crate's own list: listed fields, unknown fields, the marker, and that
//! redaction reaches the records an error carries and the log. The replies are
//! CONSTRUCTED (see `tests/common/mod.rs`).

mod common;

use common::*;
use mikrotik_gate::{Access, GateError, Menu, Output, OutputEnd, Policy, REDACTED, Value};

fn radius(show: bool) -> Policy {
    let builder = Policy::builder(Access::ReadOnly).allow(Menu::Radius);
    let builder = if show {
        builder.show_secrets(Menu::Radius)
    } else {
        builder
    };
    builder.build().unwrap()
}

#[tokio::test]
async fn a_listed_field_is_redacted_with_its_name_and_place_kept() {
    let (mut session, _) = open(V7_HAP_RESOURCE, vec![out(RADIUS)], radius(false)).await;
    let reply = session.read(Menu::Radius).await.unwrap();
    let record = &reply.records().unwrap().records()[0];
    let names: Vec<&str> = record.fields().iter().map(|f| f.name()).collect();
    assert_eq!(
        names,
        [
            "service",
            "address",
            "secret",
            "authentication-port",
            "accounting-port",
            "timeout",
            "new-auth-token"
        ]
    );
    assert_eq!(record.get("secret"), Some(&Value::Redacted));
    assert_eq!(record.get("secret").unwrap().to_string(), REDACTED);
    assert_eq!(record.text("address"), Some("192.0.2.10"));
    assert!(!format!("{reply:?}").contains("s3cr3t"));
}

#[tokio::test]
async fn with_secrets_shown_the_value_is_returned_as_sent() {
    let (mut session, _) = open(V7_HAP_RESOURCE, vec![out(RADIUS)], radius(true)).await;
    let reply = session.read(Menu::Radius).await.unwrap();
    let record = &reply.records().unwrap().records()[0];
    assert_eq!(record.text("secret"), Some("s3cr3t-radius"));
    assert_eq!(record.text("new-auth-token"), Some("tok-123"));
}

#[tokio::test]
async fn unknown_fields_are_redacted_in_a_secret_bearing_menu_and_by_name_elsewhere() {
    // `/radius` is secret-bearing: its unknown field is redacted, whatever its name.
    let (mut session, _) = open(V7_HAP_RESOURCE, vec![out(RADIUS)], radius(false)).await;
    let reply = session.read(Menu::Radius).await.unwrap();
    let records = reply.records().unwrap();
    let token = records.records()[0].field("new-auth-token").unwrap();
    assert!(!token.is_known());
    assert!(token.value().is_redacted());
    assert_eq!(records.unknown_fields(), ["new-auth-token"]);

    // `/ip/address` is not: an unknown name that suggests a secret is redacted, and an
    // ordinary one is passed, both marked unknown.
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::IpAddress)
        .build()
        .unwrap();
    let reply = " 0   address=192.0.2.1/24 interface=ether1 vpn-psk=hunter2 colour=blue \r\n";
    let (mut session, _) = open(V7_HAP_RESOURCE, vec![out(reply)], policy).await;
    let reply = session.read(Menu::IpAddress).await.unwrap();
    let records = reply.records().unwrap();
    let record = &records.records()[0];
    assert!(record.get("vpn-psk").unwrap().is_redacted());
    assert_eq!(record.text("colour"), Some("blue"));
    assert_eq!(records.unknown_fields(), ["vpn-psk", "colour"]);
}

#[tokio::test]
async fn every_listed_field_of_a_catalogued_menu_is_redacted() {
    for menu in Menu::ALL
        .iter()
        .filter(|m| !m.is_floor() && m.is_secret_bearing())
    {
        let fields: Vec<String> = menu
            .secret_fields()
            .iter()
            .map(|f| format!("{f}=\"listed-value\""))
            .collect();
        let reply = format!(" 0   {}\r\n", fields.join(" "));
        let policy = Policy::builder(Access::ReadOnly)
            .allow(*menu)
            .build()
            .unwrap();
        let (mut session, _) = open(V7_HAP_RESOURCE, vec![out(&reply)], policy).await;
        let reply = session.read(*menu).await.unwrap();
        let record = &reply.records().unwrap().records()[0];
        assert_eq!(record.fields().len(), menu.secret_fields().len());
        assert!(
            record.fields().iter().all(|f| f.value().is_redacted()),
            "{menu}"
        );
    }
    // The owner's exceptions are not on the list (FILTER §5).
    assert!(!mikrotik_gate::is_sensitive("/snmp/community", "name"));
    assert!(!mikrotik_gate::is_sensitive("/system/ntp/key", "key-val"));
}

#[tokio::test]
async fn redaction_reaches_the_records_an_error_carries() {
    // A complete record, then one the parser cannot read.
    let broken = format!("{RADIUS} 1   secret=\"unclosed\r\n");
    let (mut session, _) = open(V7_HAP_RESOURCE, vec![out(&broken)], radius(false)).await;
    match session.read(Menu::Radius).await {
        Err(GateError::Protocol(e)) => {
            assert_eq!(e.records.len(), 1);
            assert!(e.records[0].get("secret").unwrap().is_redacted());
            assert!(!format!("{e:?}").contains("s3cr3t") && !format!("{e:?}").contains("unclosed"));
        }
        other => panic!("expected a protocol error, got {other:?}"),
    }

    // Time ran out after one complete record.
    let partial = format!("{RADIUS} 1   secret=\"second");
    let timed_out = Output::new(
        partial.into_bytes(),
        Vec::new(),
        None,
        OutputEnd::TimedOut {
            op: "request",
            limit: std::time::Duration::from_secs(60),
        },
    );
    let (mut session, _) = open(V7_HAP_RESOURCE, vec![timed_out], radius(false)).await;
    match session.read(Menu::Radius).await {
        Err(GateError::Timeout(e)) => {
            assert_eq!(e.op, "request");
            assert_eq!(e.records.len(), 1);
            assert!(e.records[0].get("secret").unwrap().is_redacted());
            assert!(e.dropped.is_some());
            assert!(!format!("{e:?}").contains("second"));
        }
        other => panic!("expected a timeout, got {other:?}"),
    }
}

#[tokio::test]
async fn the_snmp_community_name_is_shown_and_the_v3_passwords_are_redacted() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::SnmpCommunity)
        .build()
        .unwrap();
    let (mut session, _) = open(V7_HAP_RESOURCE, vec![out(SNMP_COMMUNITY)], policy).await;
    let reply = session.read(Menu::SnmpCommunity).await.unwrap();
    let record = &reply.records().unwrap().records()[0];
    assert_eq!(record.text("name"), Some("public-ro"));
    // `*` marks the default entry.
    assert_eq!(record.flags(), "*");
    assert!(record.field("name").unwrap().is_known());
    assert!(record.get("authentication-password").unwrap().is_redacted());
    assert!(record.get("encryption-password").unwrap().is_redacted());
    assert!(!format!("{reply:?}").contains("v3-"));
}

#[tokio::test]
async fn the_ntp_key_value_is_shown() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::SystemNtpKey)
        .build()
        .unwrap();
    let (mut session, sent) = open(V7_HAP_RESOURCE, vec![out(NTP_KEYS)], policy).await;
    let reply = session.read(Menu::SystemNtpKey).await.unwrap();
    let record = &reply.records().unwrap().records()[0];
    // `key-val` holds `key`, which the name rule would catch in an unknown field; it is
    // a known, ordinary field of this menu.
    assert_eq!(record.text("key-val"), Some("ntp-shared-value"));
    assert!(record.field("key-val").unwrap().is_known());
    assert!(reply.records().unwrap().unknown_fields().is_empty());
    assert_eq!(
        sent_commands(&sent)[1],
        "/system ntp key print detail without-paging"
    );
}

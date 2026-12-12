// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reading the device's output: the list form, the properties form, quoting and escapes,
//! wrapped lines, the absent-menu rule, and hostile output. Each test calls the code the
//! session calls — the policy's authorization and `Authorized::read` — on CONSTRUCTED
//! output (see `tests/common/mod.rs`); nothing here stands in for a device.

mod common;

use std::time::Duration;

use common::*;
use mikrotik_gate::{DeviceErrorKind, GateError, MAX_OUTPUT_BYTES, Menu, OutputEnd, Reply, Value};

const DATA_POINTS: &[Menu] = &[
    Menu::SystemIdentity,
    Menu::SystemResource,
    Menu::SystemRouterboard,
    Menu::Interface,
    Menu::InterfaceEthernet,
    Menu::InterfaceBonding,
    Menu::IpAddress,
    Menu::Ipv6Address,
];

fn records(reply: &Reply) -> &[mikrotik_gate::Record] {
    reply.records().expect("records, not absent").records()
}

#[test]
fn the_list_form_keeps_order_flags_comments_and_wrapped_lines() {
    let policy = allowing(DATA_POINTS);
    let reply = read(&policy, Menu::Interface, out(V7_INTERFACES)).unwrap();
    let all = records(&reply);
    let names: Vec<&str> = all.iter().filter_map(|r| r.text("name")).collect();
    assert_eq!(
        names,
        [
            "ether1",
            "ether2",
            "ether3",
            "bond1",
            "wan-backup",
            "<pppoe-alice>",
            "lo",
            "vrf-mgmt"
        ]
    );
    assert_eq!(all[1].flags(), "RS");
    assert_eq!(
        all[3].comment().and_then(Value::as_str),
        Some("uplink bond")
    );
    assert_eq!(all[4].text("default-name"), Some("ether4"));
    assert_eq!(all[5].flags(), "DR");
    assert_eq!(all[6].text("type"), Some("loopback"));
    // A record wrapped over three lines; a date with a space in an unquoted value.
    assert_eq!(all[0].text("link-downs"), Some("0"));
    assert_eq!(
        all[0].text("last-link-up-time"),
        Some("2026-12-01 10:11:12")
    );
    // Values stay the strings the device wrote.
    assert_eq!(all[0].text("mtu"), Some("1500"));
    let legend = reply.records().unwrap().flag_legend();
    assert!(
        legend
            .iter()
            .any(|f| f.letter() == 'S' && f.meaning() == "slave")
    );
    // The legend's second line.
    assert!(
        legend
            .iter()
            .any(|f| f.letter() == 'P' && f.meaning() == "passthrough")
    );

    // Twelve records: the console right-aligns the numbers, ` 9` above `10`.
    let reply = read(&policy, Menu::IpAddress, out(V7_IP_ADDRESSES_TWELVE)).unwrap();
    let all = records(&reply);
    assert_eq!(all.len(), 12);
    assert_eq!(all[9].text("address"), Some("10.0.9.1/24"));
    assert_eq!(all[10].flags(), "X");
    assert_eq!(all[11].flags(), "D");
    assert_eq!(all[11].text("actual-interface"), Some("vlan111"));

    // Once a legend is read, only its letters are flags — a lower-case one included — so
    // a word that is not in it does not make a line a record.
    let reply = read(
        &policy,
        Menu::Ipv6Address,
        out("Flags: X - disabled; d - deprecated \r\n 0 d address=fe80::1/64 \r\n"),
    )
    .unwrap();
    assert_eq!(records(&reply)[0].flags(), "d");
    // Without a legend, only upper-case letters and `*` are flags.
    let reply = read(&policy, Menu::Interface, out(" 0 XR* name=\"a\"\r\n")).unwrap();
    assert_eq!(records(&reply)[0].flags(), "XR*");
    for not_a_record in [
        "Flags: X - disabled, R - running \r\n 0  R ;;; uplink\r\n 1 mtu mtu=5\r\n",
        "Flags: X - disabled \r\n 0 XR name=\"a\"\r\n",
        " 0 disabled name=\"a\"\r\n",
    ] {
        assert!(
            matches!(
                read(&policy, Menu::Interface, out(not_a_record)),
                Err(GateError::Protocol(_))
            ),
            "{not_a_record}"
        );
    }
}

#[test]
fn the_data_points_read_on_v6_and_v7() {
    let policy = allowing(DATA_POINTS);
    let v6 = read(&policy, Menu::Interface, out(V6_INTERFACES)).unwrap();
    assert_eq!(
        records(&v6)[0].text("last-link-up-time"),
        Some("jan/02/2024 10:11:12")
    );
    let early = read(&policy, Menu::Interface, out(V7_EARLY_INTERFACE)).unwrap();
    assert_eq!(
        records(&early)[0].text("last-link-up-time"),
        Some("jun/18/2023 05:56:20")
    );
    for bonding in [V6_BONDING, V7_BONDING] {
        let reply = read(&policy, Menu::InterfaceBonding, out(bonding)).unwrap();
        assert_eq!(records(&reply)[0].text("slaves"), Some("ether2,ether3"));
        assert_eq!(records(&reply)[0].text("mode"), Some("802.3ad"));
    }
    let ethernet = read(&policy, Menu::InterfaceEthernet, out(V7_ETHERNET)).unwrap();
    assert_eq!(records(&ethernet)[3].text("default-name"), Some("ether4"));
    let v4 = read(&policy, Menu::IpAddress, out(V7_IP_ADDRESSES)).unwrap();
    assert_eq!(records(&v4)[0].text("actual-interface"), Some("bridge"));
    assert!(records(&v4)[1].has_flag('D'));
    let v6 = read(&policy, Menu::Ipv6Address, out(V7_IPV6_ADDRESSES)).unwrap();
    assert_eq!(records(&v6)[1].flags(), "DL");
    // VLANs and bridge ports: the relations between interfaces.
    let l2 = allowing(&[Menu::InterfaceVlan, Menu::InterfaceBridgePort]);
    let vlans = read(&l2, Menu::InterfaceVlan, out(VLANS)).unwrap();
    assert_eq!(records(&vlans)[0].text("vlan-id"), Some("10"));
    assert_eq!(records(&vlans)[0].text("interface"), Some("bridge"));
    let ports = read(&l2, Menu::InterfaceBridgePort, out(BRIDGE_PORTS)).unwrap();
    assert_eq!(records(&ports)[1].flags(), "IH");
    assert_eq!(records(&ports)[1].text("pvid"), Some("20"));
    assert!(ports.records().unwrap().unknown_fields().is_empty());
    let interfaces = read(&policy, Menu::Interface, out(V7_INTERFACES)).unwrap();
    assert_eq!(records(&interfaces)[0].text("ifname"), Some("eth0"));
    assert!(interfaces.records().unwrap().unknown_fields().is_empty());
    assert_eq!(records(&v6)[0].text("from-pool"), Some(""));
}

/// The console cuts a value longer than the line inside a token: the line is full, and the
/// rest goes on deeper than the record's fields. It reads as the device's one value, a
/// quoted one too; a line that ends with a space was broken between words.
#[test]
fn a_value_cut_inside_a_token_reads_as_one_value() {
    let policy = allowing(DATA_POINTS);
    let reply = read(
        &policy,
        Menu::InterfaceEthernet,
        out(V7_ETHERNET_ADVERTISE_CUT),
    )
    .unwrap();
    let port = &records(&reply)[0];
    assert_eq!(
        port.text("advertise"),
        Some(
            "10M-baseT-half,10M-baseT-full,100M-baseT-half,100M-baseT-full,1G-baseT-half,\
             1G-baseT-full"
        )
    );
    // The fields after the cut piece, on its line and the next.
    assert_eq!(port.text("tx-flow-control"), Some("off"));
    assert_eq!(port.text("switch"), Some("switch1"));
    let reply = read(&policy, Menu::InterfaceBonding, out(V7_BONDING_QUOTED_CUT)).unwrap();
    let bond = &records(&reply)[0];
    assert_eq!(
        bond.text("arp-ip-targets"),
        Some("192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5,192.0.2.6,192.0.2.7")
    );
    assert_eq!(bond.text("up-delay"), Some("0ms"));
    // A piece only ever extends the value: what looks like a field in it is part of it.
    let reply = read(
        &policy,
        Menu::Interface,
        out(" 0  R name=\"a\" comment=x,\r\n          mtu=1 l2mtu=2 \r\n"),
    )
    .unwrap();
    assert_eq!(records(&reply)[0].text("comment"), Some("x,mtu=1"));
    assert_eq!(records(&reply)[0].text("mtu"), None);
    // After a line that ends with a space the word is joined with one, as before.
    let reply = read(
        &policy,
        Menu::Interface,
        out(" 0  R name=\"a\" comment=x, \r\n          y \r\n"),
    )
    .unwrap();
    assert_eq!(records(&reply)[0].text("comment"), Some("x, y"));
    // A quote open at a line that ends with a space, or followed by a line at the
    // fields' column, does not close: the reply fails at its field.
    for (open, shape) in [
        (
            " 0  R name=\"a b \r\n          c\"\r\n",
            "line 1: « 0  a aaaa=\"a a »",
        ),
        (
            " 0  R name=\"a b\r\n      c\"\r\n",
            "line 1: « 0  a aaaa=\"a a»",
        ),
    ] {
        match read(&policy, Menu::Interface, out(open)) {
            Err(GateError::Protocol(e)) => {
                assert_eq!(e.detail, "a quoted value that does not close on its line");
                assert_eq!(e.shape.as_deref(), Some(shape), "{open:?}");
            }
            other => panic!("{open:?}: expected a protocol error, got {other:?}"),
        }
    }
}

/// A `;;;` comment longer than the line wraps to the column its text began at (v7); v6
/// prints a second `;;;` line. Both belong to the record's comment.
#[test]
fn wrapped_and_repeated_comments_belong_to_the_record() {
    let policy = allowing(DATA_POINTS);
    let reply = read(&policy, Menu::IpAddress, out(V7_IP_ADDRESS_WRAPPED_COMMENT)).unwrap();
    let address = &records(&reply)[0];
    assert_eq!(
        address.comment().and_then(Value::as_str),
        Some(
            "uplink to the regional office through the second provider, kept as the backup \
             route"
        )
    );
    assert_eq!(address.text("actual-interface"), Some("ether1"));
    let reply = read(&policy, Menu::Interface, out(V6_INTERFACE_TWO_COMMENTS)).unwrap();
    let wlan = &records(&reply)[0];
    assert_eq!(
        wlan.comment().and_then(Value::as_str),
        Some("managed by CAPsMAN\nchannel: 2412/20/gn(20dBm), SSID: office, CAPsMAN forwarding")
    );
    assert_eq!(wlan.text("mac-address"), Some("E4:8D:8C:00:00:10"));
}

#[test]
fn the_properties_form_gives_one_record() {
    let policy = allowing(DATA_POINTS);
    let identity = read(&policy, Menu::SystemIdentity, out(IDENTITY)).unwrap();
    assert_eq!(records(&identity).len(), 1);
    assert_eq!(
        identity.single().and_then(|r| r.text("name")),
        Some("core switch 1")
    );
    // A list menu's reply of more than one record has no single record.
    let interfaces = read(&policy, Menu::Interface, out(V7_INTERFACES)).unwrap();
    assert!(records(&interfaces).len() > 1 && interfaces.single().is_none());
    assert_eq!(records(&identity)[0].text("name"), Some("core switch 1"));
    let board = read(&policy, Menu::SystemRouterboard, out(V7_ROUTERBOARD)).unwrap();
    assert_eq!(records(&board)[0].text("model"), Some("C52iG-5HaxD2HaxD"));
    // A `;;;` line before the properties is the record's comment; padded lines are
    // trimmed.
    let upgraded = read(&policy, Menu::SystemRouterboard, out(UPGRADED_ROUTERBOARD)).unwrap();
    let record = &records(&upgraded)[0];
    assert_eq!(
        record.comment().and_then(|c| c.as_str()),
        Some("Firmware upgraded successfully, please reboot for changes to take effect!")
    );
    assert_eq!(record.text("routerboard"), Some("yes"));
    assert_eq!(record.text("current-firmware"), Some("7.24.3"));
    // A second comment, or one after a property, is not the form.
    for text in [
        "  ;;; one\r\n  ;;; HOSTILE\r\n  routerboard: yes\r\n",
        "  routerboard: yes\r\n  ;;; HOSTILE\r\n",
    ] {
        match read(&policy, Menu::SystemRouterboard, out(text)) {
            Err(e @ GateError::Protocol(_)) => assert!(!format!("{e:?}").contains("HOSTILE")),
            other => panic!("{text:?}: expected a protocol error, got {other:?}"),
        }
    }
    let chr = read(&policy, Menu::SystemRouterboard, out(V6_CHR_ROUTERBOARD)).unwrap();
    assert_eq!(records(&chr)[0].text("routerboard"), Some("no"));
    // A property twice, and no property at all, are refused.
    for text in ["  name: a\r\n  name: HOSTILE\r\n", ""] {
        match read(&policy, Menu::SystemIdentity, out(text)) {
            Err(e @ GateError::Protocol(_)) => assert!(!format!("{e:?}").contains("HOSTILE")),
            other => panic!("{text:?}: expected a protocol error, got {other:?}"),
        }
    }
    let resource = read(&policy, Menu::SystemResource, out(V7_CHR_RESOURCE)).unwrap();
    assert_eq!(
        records(&resource)[0].text("board-name"),
        Some("CHR QEMU QEMU Virtual Machine")
    );
}

#[test]
fn quoting_and_escapes_give_back_the_bytes_that_were_set() {
    let policy = allowing(DATA_POINTS);
    let line = " 0  R  name=\"ether1\" comment=\"Caf\\C3\\A9 \\\"A=B, C\\\"\" note=\"\\FF\"\r\n";
    let reply = read(&policy, Menu::Interface, out(line)).unwrap();
    let record = &records(&reply)[0];
    assert_eq!(record.text("comment"), Some("Caf\u{e9} \"A=B, C\""));
    let note = record.get("note").unwrap();
    assert!(!note.is_utf8());
    assert_eq!(note.as_bytes(), Some(&b"\xFF"[..]));
    assert_eq!(note.to_string(), "\\xFF");
}

/// A failure the device reports only by an exit status other than 0 is never a reply:
/// with output that is not a console error it is a protocol error that names the status
/// and carries nothing of the output; a console error reads as it does with status 0.
#[test]
fn an_exit_status_other_than_0_is_never_a_reply() {
    let policy = allowing(DATA_POINTS);
    for (menu, text, status) in [
        (Menu::Interface, "", 1),
        (Menu::Interface, V7_INTERFACES, 255),
        (Menu::SystemIdentity, IDENTITY, 2),
    ] {
        let output = written(text.into(), Vec::new(), Some(status), OutputEnd::Complete);
        match read(&policy, menu, output) {
            Err(GateError::Protocol(e)) => {
                let shown = format!("{e} {e:?}");
                assert!(shown.contains(&format!("exit status {status}")), "{shown}");
                for word in ["ether1", "core switch"] {
                    assert!(!shown.contains(word), "{word} in {shown}");
                }
                assert!(e.records.is_empty() && e.shape.is_none());
            }
            other => panic!("{menu}, status {status}: expected a protocol error, got {other:?}"),
        }
    }
    let absent = written(NO_IPV6.into(), Vec::new(), Some(1), OutputEnd::Complete);
    assert!(
        read(&policy, Menu::Ipv6Address, absent)
            .unwrap()
            .is_absent()
    );
    let refused = written(
        b"not enough permissions (9)\r\n".to_vec(),
        Vec::new(),
        Some(1),
        OutputEnd::Complete,
    );
    assert!(matches!(
        read(&policy, Menu::Interface, refused),
        Err(GateError::Device(_))
    ));
}

#[test]
fn only_the_catalogued_word_gives_the_absent_outcome() {
    let policy = allowing(DATA_POINTS);
    assert_eq!(
        read(&policy, Menu::SystemRouterboard, out(NO_ROUTERBOARD)).unwrap(),
        Reply::Absent(Menu::SystemRouterboard)
    );
    // `/ipv6/address` has two words: `address` as v6 names it, and `ipv6`.
    for absent in [NO_IPV6, "bad command name ipv6 (line 1 column 2)\r\n"] {
        assert_eq!(
            read(&policy, Menu::Ipv6Address, out(absent)).unwrap(),
            Reply::Absent(Menu::Ipv6Address)
        );
    }
    let ntp = allowing(&[Menu::SystemNtpKey]);
    assert_eq!(
        read(
            &ntp,
            Menu::SystemNtpKey,
            out("bad command name key (line 1 column 13)\r\n")
        )
        .unwrap(),
        Reply::Absent(Menu::SystemNtpKey)
    );
    // On standard error, as the whole output, it reads the same.
    let on_stderr = written(Vec::new(), NO_IPV6.into(), Some(1), OutputEnd::Complete);
    assert!(
        read(&policy, Menu::Ipv6Address, on_stderr)
            .unwrap()
            .is_absent()
    );
    // v7 with IPv6 disabled: the menu exists, and is empty.
    let empty = read(&policy, Menu::Ipv6Address, out(V7_IPV6_DISABLED)).unwrap();
    assert!(!empty.is_absent() && records(&empty).is_empty());
    // Another word, or a menu that may not be absent: a device error, with its kind.
    for (menu, line, kind) in [
        (
            Menu::SystemRouterboard,
            NO_IPV6,
            DeviceErrorKind::BadCommand,
        ),
        // `address` is an absent word of `/ipv6/address` only.
        (Menu::IpAddress, NO_IPV6, DeviceErrorKind::BadCommand),
        (
            Menu::Interface,
            "bad command name interface (line 1 column 2)\r\n",
            DeviceErrorKind::BadCommand,
        ),
        (
            Menu::Interface,
            "not enough permissions (9)\r\n",
            DeviceErrorKind::NotEnoughPermissions,
        ),
    ] {
        match read(&policy, menu, out(line)) {
            Err(GateError::Device(e)) => {
                assert_eq!(e.message, line.trim_end());
                assert_eq!(e.kind, kind);
            }
            other => panic!("{menu}: expected a device error, got {other:?}"),
        }
    }
}

/// Hostile output: each gives an error, never a reply, and no error carries the text
/// marked `HOSTILE`, which the parser did not accept.
#[test]
fn hostile_output_is_an_error_without_the_unparsed_text() {
    let policy = allowing(DATA_POINTS);
    let mut big = b" 0  R name=\"".to_vec();
    big.extend(std::iter::repeat_n(b'x', MAX_OUTPUT_BYTES));
    big.extend_from_slice(b"HOSTILE\"\r\n");
    // A legend of 65 entries, wrapped as the console wraps one — past the bound, and past
    // the 52 letters there are — and a legend that names a letter twice: both refused.
    let letters: Vec<char> = ('A'..='Z').chain('a'..='z').collect();
    let mut long_legend = format!("Flags: {} - HOSTILE\r\n", letters[0]);
    for letter in &letters[1..] {
        long_legend.push_str(&format!("  {letter} - x\r\n"));
    }
    for letter in &letters[..13] {
        long_legend.push_str(&format!("  {letter} - y\r\n"));
    }
    long_legend.push_str(" 0  A name=\"a\"\r\n");
    let cases: Vec<(Menu, Written)> = vec![
        (Menu::Interface, out(&long_legend)),
        (
            Menu::Interface,
            out("Flags: R - running, R - HOSTILE\r\n 0  R name=\"a\"\r\n"),
        ),
        (Menu::Interface, out(" 0  R name=\"ether1\" HOSTILE=\"cut")),
        (
            Menu::Interface,
            out(" 0  R name=\"ether1 HOSTILE\r\n   rest\"\r\n"),
        ),
        (Menu::Interface, out(" 0  R name=\"a\\qHOSTILE\"\r\n")),
        (Menu::Interface, out(" 0  R name=\"\x1b[31mHOSTILE\"\r\n")),
        (
            Menu::Interface,
            out(" 0  R name=\"a\"\r\n 5  R name=\"HOSTILE\"\r\n"),
        ),
        (
            Menu::Interface,
            out(" 0  R name=\"a\" name=\"HOSTILE\"\r\n"),
        ),
        (Menu::Interface, out("[admin@MikroTik] > HOSTILE\r\n")),
        // A legend-like line after the records is no continuation of the legend.
        (Menu::Interface, out(" 0  R name=\"a\"\r\nX - HOSTILE\r\n")),
        (Menu::Interface, out(" 0  R name=\"ether1\" HOSTILE\r\n")),
        (
            Menu::SystemIdentity,
            out("  name: router\r\n    wrapped HOSTILE\r\n"),
        ),
        (
            Menu::SystemRouterboard,
            out("bad command name routerboard\r\nHOSTILE\r\n"),
        ),
        (
            Menu::Interface,
            written(big, Vec::new(), Some(0), OutputEnd::Complete),
        ),
        (
            Menu::Interface,
            written(
                b"HOSTILE".to_vec(),
                b"HOSTILE".to_vec(),
                Some(0),
                OutputEnd::Complete,
            ),
        ),
    ];
    for (menu, output) in cases {
        match read(&policy, menu, output) {
            Err(e @ GateError::Protocol(_)) => {
                let shown = format!("{e} {e:?}");
                assert!(!shown.contains("HOSTILE"), "unparsed text in: {shown}");
            }
            other => panic!("{menu}: expected a protocol error, got {other:?}"),
        }
    }
}

#[test]
fn errors_carry_only_the_records_complete_before_the_failure() {
    let policy = allowing(DATA_POINTS);
    let broken = " 0  R name=\"ether1\"\r\n 1  R name=\"ether2\"\r\n 2  R name=\"HOSTILE\r\n";
    match read(&policy, Menu::Interface, out(broken)) {
        Err(GateError::Protocol(e)) => {
            assert_eq!(e.records.len(), 2);
            assert_eq!(e.dropped.unwrap().at, broken.find(" 2").unwrap());
        }
        other => panic!("expected a protocol error, got {other:?}"),
    }
    let partial = " 0  R name=\"ether1\"\r\n 1  R name=\"ether2\"\r\n 2  R name=\"HOSTILE";
    let timed_out = written(
        partial.into(),
        Vec::new(),
        None,
        OutputEnd::TimedOut {
            op: "request",
            limit: Duration::from_secs(60),
        },
    );
    // A control character: what is dropped begins where the record it falls in began, and
    // covers everything after.
    let bell = " 0  R name=\"ether1\"\r\n 1  R name=\"ether2\"\r\n 2  R name=\"x\x07y\"\r\n";
    match read(&policy, Menu::Interface, out(bell)) {
        Err(GateError::Protocol(e)) => {
            assert_eq!(e.records.len(), 1);
            let dropped = e.dropped.unwrap();
            assert_eq!(dropped.at, bell.find(" 1").unwrap());
            assert_eq!(dropped.at + dropped.len, bell.len());
        }
        other => panic!("expected a protocol error, got {other:?}"),
    }
    // The properties form accepts its one record only whole: all of it is dropped.
    let single = "  name: router\r\n  bad line\r\n";
    match read(&policy, Menu::SystemIdentity, out(single)) {
        Err(GateError::Protocol(e)) => {
            let dropped = e.dropped.unwrap();
            assert_eq!((dropped.at, dropped.len), (0, single.len()));
        }
        other => panic!("expected a protocol error, got {other:?}"),
    }
    match read(&policy, Menu::Interface, timed_out) {
        Err(GateError::Timeout(e)) => {
            // The third record had begun, so the first two ended.
            assert_eq!(e.records.len(), 2);
            let dropped = e.dropped.unwrap();
            assert_eq!(dropped.at + dropped.len, partial.len());
            assert!(!format!("{e:?}").contains("HOSTILE"));
        }
        other => panic!("expected a timeout, got {other:?}"),
    }
    // A record is complete only once the next one has begun: a continuation line does not
    // end it, and digits alone may begin a word that continues the last value.
    for (partial, complete) in [
        (
            " 0  R name=\"ether1\"\r\n 1  R name=\"ether2\"\r\n   mtu=15",
            1,
        ),
        (" 0  R last-link-up-time=jan/02\r\n 1", 0),
        // A quote still open leaves its record unfinished, though the next has begun.
        (" 0  R name=\"ether1\"\r\n 1  R comment=\"cut\r\n 2  R ", 1),
    ] {
        let timed_out = written(
            partial.into(),
            Vec::new(),
            None,
            OutputEnd::TimedOut {
                op: "request",
                limit: Duration::from_secs(60),
            },
        );
        match read(&policy, Menu::Interface, timed_out) {
            Err(GateError::Timeout(e)) => assert_eq!(e.records.len(), complete, "{partial:?}"),
            other => panic!("expected a timeout, got {other:?}"),
        }
    }
}

/// A malformed reply gives the shape of what could not be read: only the catalogue's
/// field names for the menu on a record's first line, the due record numbers and the
/// legend's flag letters stay; every other byte becomes its class (`a` letter, `9` digit,
/// `*` other, `^` control), lengths kept, and a continuation line is masked whole.
#[test]
fn a_protocol_error_carries_a_masked_shape_and_no_values() {
    let policy = allowing(DATA_POINTS);
    let reply = "Flags: R - running; S - slave\r\n 0  R name=\"core-sw\" mtu=1500\r\n \
                 1  RS name=\"uplink\" comment=\"site secret\r\n";
    match read(&policy, Menu::Interface, out(reply)) {
        Err(GateError::Protocol(e)) => {
            assert_eq!(
                e.shape.as_deref(),
                Some(
                    "line 2: « 0  R name=\"aaaa*aa\" mtu=9999»; \
                     line 3: « 1  RS name=\"aaaaaa\" aaaaaaa=\"aaaa aaaaaa»"
                )
            );
            assert!(e.to_string().contains("this shape, which holds no values"));
        }
        other => panic!("expected a protocol error, got {other:?}"),
    }

    // Probes: no word of the device's own may survive, only allowed field names.
    let words = [
        "Main",
        "Street",
        "door",
        "code",
        "ABCD",
        "22",
        "secret",
        "words",
        "here",
        "12",
        "apikey",
        "abc123",
        "2024",
        "TopSecret",
        "Password",
        "secretname",
        "hunter2",
    ];
    let probes: Vec<(Menu, Written)> = vec![
        // A wrapped comment line.
        (
            Menu::Interface,
            out(" 0  R ;;; note\r\n      22 Main Street door code ABCD\r\n"),
        ),
        // Standard error.
        (
            Menu::Interface,
            written(
                Vec::new(),
                b"12 secret words here\r\n".to_vec(),
                Some(1),
                OutputEnd::Complete,
            ),
        ),
        // A name the catalogue does not list, before a colon.
        (Menu::Interface, out("apikey: abc123\r\n")),
        // The properties form, a line that is no property.
        (
            Menu::SystemIdentity,
            out("  name: router\r\n2024 TopSecret\r\n"),
        ),
        // A quoted value holding what looks like a field.
        (
            Menu::Interface,
            out(" 0  R Password=\"a b secretname=c d\"\r\n"),
        ),
        // A name the catalogue does not list, on a continuation line.
        (
            Menu::Interface,
            out(" 0  R name=\"a\"\r\n  hunter2: x y\r\n"),
        ),
    ];
    for (menu, output) in probes {
        match read(&policy, menu, output) {
            Err(GateError::Protocol(e)) => {
                let shape = e.shape.clone().expect("a shape");
                for word in words {
                    assert!(!shape.contains(word), "{word} in {shape}");
                }
            }
            other => panic!("{menu}: expected a protocol error, got {other:?}"),
        }
    }

    // A catalogued name on a continuation line is masked with the rest of the line; with
    // no legend, no flag letter shows.
    match read(
        &policy,
        Menu::Interface,
        out(" 0  R ;;; see\r\n   name=hunter2 x=\"\r\n"),
    ) {
        Err(GateError::Protocol(e)) => {
            assert_eq!(
                e.shape.as_deref(),
                Some("line 1: « 0  a ;;; aaa»; line 2: «   aaaa=aaaaaa9 a=\"»")
            );
        }
        other => panic!("expected a protocol error, got {other:?}"),
    }

    // Structure shows only on a line the parser started a record on: a second record 0,
    // out of order, is masked whole, its number and flags included.
    let bearing = allowing(&[Menu::SystemLicense, Menu::SnmpCommunity]);
    let shape_of = |menu: Menu, output: Written| match read(
        if menu.is_secret_bearing() {
            &bearing
        } else {
            &policy
        },
        menu,
        output,
    ) {
        Err(GateError::Protocol(e)) => e.shape.expect("a shape"),
        other => panic!("{menu}: expected a protocol error, got {other:?}"),
    };
    assert_eq!(
        shape_of(
            Menu::Interface,
            out(
                "Flags: X - disabled, R - running, S - slave, D - dynamic\r\n \
                 0  R ;;; door code\r\n 0 RXSD name=hunter2 mtu=4711 comment=x\r\n"
            ),
        ),
        "line 2: « 0  R ;;; aaaa aaaa»; line 3: « 9 aaaa aaaa=aaaaaa9 aaa=9999 aaaaaaa=a»"
    );
    // A line indented past the record numbers after a comment starts no record, however
    // it begins: the parser refuses it, and it shows nothing.
    assert_eq!(
        shape_of(
            Menu::Interface,
            out(" 0  R ;;; note\r\n      1 RX name=\"x\"\r\n 1 R name=\"y\"\r\n"),
        ),
        "line 1: « 0  a ;;; aaaa»; line 2: «      9 aa aaaa=\"a\"»"
    );

    // A secret's value is redacted without its length or classes, and in a
    // secret-bearing menu so is every value and every line without structure.
    let license = shape_of(
        Menu::SystemLicense,
        out("  software-id: X\r\n     password: s3cret9\r\n2024 junk\r\n"),
    );
    assert_eq!(
        license,
        "line 2: «     password: [redacted]»; line 3: «[redacted]»"
    );
    let community = shape_of(
        Menu::SnmpCommunity,
        out(" 0 name=\"public\" authentication-password=\"a1b2c3\" x\r\n"),
    );
    assert!(
        community.contains("authentication-password=[redacted]")
            && community.contains("name=[redacted]")
            && !community.contains("a9a9a9"),
        "{community}"
    );
    // Standard error in a secret-bearing menu: masked whole, without lengths or classes.
    let on_stderr = written(
        Vec::new(),
        b"public a1b2c3\r\n".to_vec(),
        Some(1),
        OutputEnd::Complete,
    );
    assert_eq!(
        shape_of(Menu::SnmpCommunity, on_stderr),
        "line 1: \u{ab}[redacted]\u{bb}"
    );
}

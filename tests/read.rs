// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reading the device's output: the list form, the properties form, quoting and escapes,
//! wrapped lines, the absent-menu rule, and hostile output. Each test calls the code the
//! session calls — the policy's authorization and `Authorized::read` — on CONSTRUCTED
//! output (see `tests/common/mod.rs`); nothing here stands in for a device.

mod common;

use std::time::Duration;

use common::*;
use mikrotik_gate::{
    Absence, Access, DeviceErrorKind, GateError, MAX_OUTPUT_BYTES, Menu, Operation, Output,
    OutputEnd, Policy, Recovery, Reply, Request, Target, Value,
};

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
    for addresses in [V6_IP_ADDRESSES, V7_IP_ADDRESSES] {
        let v4 = read(&policy, Menu::IpAddress, out(addresses)).unwrap();
        assert_eq!(records(&v4)[0].text("actual-interface"), Some("bridge"));
        assert!(records(&v4)[1].has_flag('D'));
    }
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

/// CONSTRUCTED: `/system resource cpu print detail without-paging` and
/// `/ip dhcp-server lease print detail without-paging` on v7, each read in the list form.
#[test]
fn the_cpu_and_lease_lists_read() {
    let policy = allowing(&[Menu::SystemResourceCpu, Menu::IpDhcpServerLease]);
    let cpu = "\
 0   cpu=cpu0 load=3% irq=0% disk=0% \r
\r
 1   cpu=cpu1 load=1% irq=0% disk=0% \r
";
    let reply = read(&policy, Menu::SystemResourceCpu, out(cpu)).unwrap();
    assert_eq!(records(&reply).len(), 2);
    assert_eq!(records(&reply)[1].text("load"), Some("1%"));
    assert!(reply.records().unwrap().unknown_fields().is_empty());

    let lease = "\
Flags: X - disabled, R - radius, D - dynamic, B - blocked \r
 0 D address=192.168.88.254 mac-address=02:00:00:00:00:01 server=defconf \r
     status=bound expires-after=9m50s last-seen=10s active-address=192.168.88.254 \r
     active-mac-address=02:00:00:00:00:01 active-server=defconf host-name=\"example\" \r
";
    let reply = read(&policy, Menu::IpDhcpServerLease, out(lease)).unwrap();
    assert_eq!(records(&reply)[0].flags(), "D");
    assert_eq!(records(&reply)[0].text("host-name"), Some("example"));
    assert!(reply.records().unwrap().unknown_fields().is_empty());
}

/// The count of `/ip/route`, CONSTRUCTED `text`, read as the session reads it.
fn count_routes(text: &str) -> Result<Reply, GateError> {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::IpRoute)
        .allow_operation(Menu::IpRoute, Operation::Count)
        .build()
        .unwrap();
    let authorized = policy
        .authorize(Request::new(Menu::IpRoute, Operation::Count))
        .unwrap();
    assert_eq!(authorized.command().as_str(), "/ip route print count-only");
    let output = Output::new(
        authorized.command(),
        text.as_bytes().to_vec(),
        Vec::new(),
        Some(0),
        OutputEnd::Complete,
    );
    authorized.read(output)
}

/// CONSTRUCTED: `/ip route print count-only` reads in the count form, one record with one
/// field, `count`, the digits as the device wrote them.
#[test]
fn a_count_reads_as_one_record() {
    let reply = count_routes("1234\r\n").unwrap();
    assert_eq!(records(&reply).len(), 1);
    assert_eq!(records(&reply)[0].fields().len(), 1);
    assert_eq!(records(&reply)[0].text("count"), Some("1234"));
    assert!(reply.records().unwrap().unknown_fields().is_empty());
}

/// CONSTRUCTED: anything but one line holding a whole number no greater than `u64` holds is
/// a `Protocol` error: empty output, a sign, a space inside, two lines, 21 digits.
#[test]
fn a_count_in_another_form_fails() {
    let not_digits = "a count that is not a whole number in ASCII digits alone";
    for (text, detail) in [
        ("", "no count in the output: it is empty"),
        ("-1\r\n", not_digits),
        ("12 34\r\n", not_digits),
        (
            "12\r\n34\r\n",
            "more than one line in the output of a count",
        ),
        (
            "100000000000000000000\r\n",
            "a count greater than u64 holds",
        ),
    ] {
        match count_routes(text) {
            Err(GateError::Protocol(e)) => assert_eq!(e.detail, detail, "{text:?}"),
            other => panic!("{text:?}: expected a Protocol error, got {other:?}"),
        }
    }
}

/// `/interface reset-counters "ether1"`, with CONSTRUCTED `text` on standard output, read as
/// the session reads it.
fn reset_counters(text: &str) -> Result<Reply, GateError> {
    let policy = Policy::all_free(Access::ReadWrite).unwrap();
    let authorized = policy
        .authorize(Request::reset_counters(
            Menu::Interface,
            Target::new("ether1").unwrap(),
        ))
        .unwrap();
    let output = Output::new(
        authorized.command(),
        text.as_bytes().to_vec(),
        Vec::new(),
        Some(0),
        OutputEnd::Complete,
    );
    authorized.read(output)
}

/// CONSTRUCTED: an action that prints nothing, with exit status 0, is a reply with no
/// records.
#[test]
fn an_action_with_no_output_is_a_reply_with_no_records() {
    let reply = reset_counters("").unwrap();
    assert!(records(&reply).is_empty());
    assert_eq!(reply.records().unwrap().summary(), None);
}

/// CONSTRUCTED: an action whose output is one line is a `Protocol` error.
#[test]
fn an_action_with_output_fails() {
    match reset_counters("done\r\n") {
        Err(GateError::Protocol(e)) => assert_eq!(
            e.detail,
            "output where the action prints nothing when it succeeds"
        ),
        other => panic!("expected a Protocol error, got {other:?}"),
    }
}

/// CONSTRUCTED `text` on standard output, with exit status 0, read as the answer to the
/// action `request` under the open policy at the writing level.
fn action(request: Request, text: &str) -> Result<Reply, GateError> {
    let policy = Policy::all_free(Access::ReadWrite).unwrap();
    let authorized = policy.authorize(request).unwrap();
    let output = Output::new(
        authorized.command(),
        text.as_bytes().to_vec(),
        Vec::new(),
        Some(0),
        OutputEnd::Complete,
    );
    authorized.read(output)
}

/// CONSTRUCTED: a confirmation prompt in answer to an action, with or without a line end
/// after it, is a device error of kind `Prompted`, which says nothing was done.
#[test]
fn a_confirmation_prompt_is_a_device_error() {
    for text in ["Reboot, yes? [y/N]:", "Reboot, yes? [y/N]: \r\n"] {
        match action(Request::reboot(), text) {
            Err(GateError::Device(device)) => {
                assert_eq!(device.kind, DeviceErrorKind::Prompted);
                assert_eq!(device.message, "Reboot, yes? [y/N]:");
                let e = GateError::Device(device);
                assert_eq!(e.recovery(), Recovery::Report);
                assert!(e.to_string().contains("nothing was done"), "{e}");
            }
            other => panic!("{text:?}: expected a device error, got {other:?}"),
        }
    }
}

/// CONSTRUCTED from the manual's example in
/// [Ethernet](https://manual.mikrotik.com/docs/wired-connections/ethernet/): a cable test
/// redrawn once reads as its last frame.
#[test]
fn a_redrawn_cable_test_reads_as_its_last_frame() {
    let text = concat!(
        "name: ether2\r\n",
        "status: initializing\r\n",
        "name: ether2\r\n",
        "status: no-link\r\n",
        "cable-pairs: open:4,open:4,open:4,open:4\r\n",
    );
    let request = Request::cable_test(Menu::InterfaceEthernet, Target::new("ether2").unwrap());
    let reply = action(request, text).unwrap();
    let record = reply.single().expect("one record, the last frame");
    assert_eq!(record.text("status"), Some("no-link"));
    assert_eq!(
        record.text("cable-pairs"),
        Some("open:4,open:4,open:4,open:4")
    );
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
    // A quoted value cut over three lines; an escape cut between its backslash and the
    // escaped quote.
    let reply = read(
        &policy,
        Menu::InterfaceBonding,
        out(V7_BONDING_QUOTED_CUT_THREE_LINES),
    )
    .unwrap();
    let targets: Vec<String> = (1..=16).map(|n| format!("192.0.2.{n}")).collect();
    assert_eq!(
        records(&reply)[0].text("arp-ip-targets"),
        Some(targets.join(",").as_str())
    );
    let reply = read(
        &policy,
        Menu::Interface,
        out(" 0  R name=\"a\" comment=\"x\\\r\n          \"y\" mtu=1\r\n"),
    )
    .unwrap();
    assert_eq!(records(&reply)[0].text("comment"), Some("x\"y"));
    // A quoted value is no unquoted one: a deeper line after it is read as fields.
    let reply = read(
        &policy,
        Menu::Interface,
        out(" 0  R name=\"a\" comment=\"x\"\r\n          mtu=1\r\n"),
    )
    .unwrap();
    assert_eq!(records(&reply)[0].text("mtu"), Some("1"));
    // A carried quote's close followed by anything but a space fails the reply.
    match read(
        &policy,
        Menu::Interface,
        out(" 0  R name=\"a\" comment=\"x,\r\n          y\"mtu=1\r\n"),
    ) {
        Err(GateError::Protocol(e)) => assert_eq!(
            e.detail,
            "a quoted value followed by something other than a space"
        ),
        other => panic!("expected a protocol error, got {other:?}"),
    }
    // A piece that begins like a field may be the value's rest or a field: the reply fails.
    match read(
        &policy,
        Menu::Interface,
        out(" 0  R name=\"a\" comment=x,\r\n          mtu=1 l2mtu=2 \r\n"),
    ) {
        Err(GateError::Protocol(e)) => {
            assert_eq!(e.detail, "a value cut onto a line that begins with a field");
        }
        other => panic!("expected a protocol error, got {other:?}"),
    }
    // After a line that ends with a space the word is joined with one, as before.
    let reply = read(
        &policy,
        Menu::Interface,
        out(" 0  R name=\"a\" comment=x, \r\n          y \r\n"),
    )
    .unwrap();
    assert_eq!(records(&reply)[0].text("comment"), Some("x, y"));
    // A quote open at a line that ends with a space, or followed by a line at the
    // fields' column, does not close: the reply fails.
    for open in [
        " 0  R name=\"a b \r\n          c\"\r\n",
        " 0  R name=\"a b\r\n      c\"\r\n",
    ] {
        match read(&policy, Menu::Interface, out(open)) {
            Err(GateError::Protocol(e)) => assert_eq!(
                e.detail, "a quoted value that does not close on its line",
                "{open:?}"
            ),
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
    // A comment wraps to exactly that column: a line deeper is no comment text.
    assert!(matches!(
        read(
            &policy,
            Menu::IpAddress,
            out(" 0   ;;; uplink\r\n          to the office\r\n")
        ),
        Err(GateError::Protocol(_))
    ));
    // A field at the column of the comment's text could be either: the reply fails.
    let radius = allowing(&[Menu::Radius]);
    match read(
        &radius,
        Menu::Radius,
        out(" 0   ;;; uplink\r\n         secret=\"s3cr3t\" address=192.0.2.1\r\n"),
    ) {
        Err(GateError::Protocol(e)) => {
            assert_eq!(e.detail, "a field at the column of the comment's text");
        }
        other => panic!("expected a protocol error, got {other:?}"),
    }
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
    // `/system resource` on v6 and v7: one record, with its `version`.
    for (sample, version) in [
        (V6_CHR_RESOURCE, "6.49.7 (long-term)"),
        (V6_X86_RESOURCE, "6.49.24 (long-term)"),
        (V7_CHR_RESOURCE, "7.24.8 (long-term)"),
        (V7_HAP_RESOURCE, "7.25.3 (stable)"),
    ] {
        let resource = read(&policy, Menu::SystemResource, out(sample)).unwrap();
        assert_eq!(
            resource.single().and_then(|r| r.text("version")),
            Some(version)
        );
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
        Reply::Absent(Menu::SystemRouterboard, Absence::Device)
    );
    // `/ipv6/address` has two words: `address` as v6 names it, and `ipv6`.
    for absent in [NO_IPV6, "bad command name ipv6 (line 1 column 2)\r\n"] {
        assert_eq!(
            read(&policy, Menu::Ipv6Address, out(absent)).unwrap(),
            Reply::Absent(Menu::Ipv6Address, Absence::Device)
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
        Reply::Absent(Menu::SystemNtpKey, Absence::Device)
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

/// A malformed reply gives the shape of what could not be read, as the session builds it:
/// the catalogue's field names for the menu and the reply's legend letters show, every
/// other byte becomes its class. The shape's grammar is held exactly by the unit test in
/// `src/parse.rs`; here, one shape end to end, and probes that hold that no word of the
/// device's own survives.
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
        "s3cret9",
        "junk",
        "public",
        "a1b2c3",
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
        // A secret-bearing menu: a secret's value, a line without structure, every value
        // of a record, and standard error.
        (
            Menu::SystemLicense,
            out("  software-id: X\r\n     password: s3cret9\r\n2024 junk\r\n"),
        ),
        (
            Menu::SnmpCommunity,
            out(" 0 name=\"public\" authentication-password=\"a1b2c3\" x\r\n"),
        ),
        (
            Menu::SnmpCommunity,
            written(
                Vec::new(),
                b"public a1b2c3\r\n".to_vec(),
                Some(1),
                OutputEnd::Complete,
            ),
        ),
    ];
    let probed = allowing(&[
        Menu::Interface,
        Menu::SystemIdentity,
        Menu::SystemLicense,
        Menu::SnmpCommunity,
    ]);
    for (menu, output) in probes {
        match read(&probed, menu, output) {
            Err(GateError::Protocol(e)) => {
                let shape = e.shape.clone().expect("a shape");
                for word in words {
                    assert!(!shape.contains(word), "{word} in {shape}");
                }
                // In a secret-bearing menu a value leaves not even its classes: no digit
                // shows as `9`.
                if menu.is_secret_bearing() {
                    assert!(!shape.contains('9'), "a class in {shape}");
                }
            }
            other => panic!("{menu}: expected a protocol error, got {other:?}"),
        }
    }
}

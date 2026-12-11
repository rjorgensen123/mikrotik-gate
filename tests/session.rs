// SPDX-License-Identifier: MIT OR Apache-2.0
//! The session against the mock transport, with CONSTRUCTED v6 and v7 replies (see
//! `tests/common/mod.rs`): the version read at open, the five data points of the first
//! release, absent menus, and that a refused request sends nothing.

mod common;

use common::*;
use mikrotik_gate::{
    Access, Branch, GateError, Menu, MockTransport, Output, Policy, PolicyError, Reply, Session,
    VERSION_COMMAND, Value,
};

fn first_release() -> Policy {
    Policy::builder(Access::ReadOnly)
        .allow(Menu::SystemIdentity)
        .allow(Menu::SystemResource)
        .allow(Menu::SystemRouterboard)
        .allow(Menu::Interface)
        .allow(Menu::InterfaceEthernet)
        .allow(Menu::InterfaceBonding)
        .allow(Menu::IpAddress)
        .allow(Menu::Ipv6Address)
        .build()
        .unwrap()
}

fn records(reply: &Reply) -> &[mikrotik_gate::Record] {
    reply.records().expect("records, not absent").records()
}

#[tokio::test]
async fn the_version_is_read_at_open_and_nothing_else_is_kept() {
    let (session, sent) = open(V6_CHR_RESOURCE, vec![], Policy::deny_all()).await;
    assert_eq!(session.facts().version(), "6.49.7 (long-term)");
    assert_eq!(session.facts().major(), Some(6));
    assert_eq!(sent_commands(&sent), [VERSION_COMMAND]);

    let (session, _) = open(V7_HAP_RESOURCE, vec![], Policy::deny_all()).await;
    assert_eq!(session.facts().version(), "7.25.3 (stable)");
    assert_eq!(session.facts().major(), Some(7));
    assert!(session.facts().host_key().is_none());
}

#[tokio::test]
async fn a_failed_version_read_does_not_open_the_session() {
    for reply in [
        out("bad command name resource (line 1 column 9)\r\n"),
        out("  uptime: 1d\r\n"),
        out("garbage that is no form\r\n"),
        Output::new(
            Vec::new(),
            b"something".to_vec(),
            None,
            mikrotik_gate::OutputEnd::Complete,
        ),
    ] {
        let mock = MockTransport::new(vec![reply]);
        match Session::establish(mock, Policy::deny_all()).await {
            Err(GateError::Device(e)) => assert_eq!(e.menu, None),
            Err(GateError::Protocol(e)) => {
                assert!(e.records.is_empty());
                assert!(!format!("{e:?}").contains("garbage"));
            }
            Err(e) => panic!("unexpected error: {e}"),
            Ok(_) => panic!("the session opened without a version"),
        }
    }
}

#[tokio::test]
async fn an_empty_policy_sends_nothing_beyond_the_version_read() {
    let (mut session, sent) = open(V7_HAP_RESOURCE, vec![], Policy::deny_all()).await;
    for menu in Menu::ALL {
        match session.read(*menu).await {
            Err(GateError::Policy(_)) => {}
            other => panic!("{menu} was not refused: {other:?}"),
        }
    }
    assert_eq!(sent_commands(&sent), [VERSION_COMMAND]);
}

#[tokio::test]
async fn a_menu_the_policy_does_not_allow_is_refused_and_nothing_is_sent() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::SystemIdentity)
        .build()
        .unwrap();
    let (mut session, sent) = open(V7_HAP_RESOURCE, vec![out(IDENTITY)], policy).await;
    match session.read(Menu::IpAddress).await {
        Err(GateError::Policy(PolicyError::NotAllowed(Menu::IpAddress))) => {}
        other => panic!("not refused: {other:?}"),
    }
    match session.read(Menu::User).await {
        Err(GateError::Policy(PolicyError::RefusedByFloor(Menu::User))) => {}
        other => panic!("not refused by the floor: {other:?}"),
    }
    assert_eq!(sent_commands(&sent), [VERSION_COMMAND]);
    session.read(Menu::SystemIdentity).await.unwrap();
    assert_eq!(
        sent_commands(&sent),
        [VERSION_COMMAND, "/system identity print"]
    );
}

#[tokio::test]
async fn the_hostname_comes_back_as_the_device_wrote_it() {
    let (mut session, sent) = open(V6_CHR_RESOURCE, vec![out(IDENTITY)], first_release()).await;
    let reply = session.read(Menu::SystemIdentity).await.unwrap();
    let identity = records(&reply);
    assert_eq!(identity.len(), 1);
    assert_eq!(identity[0].text("name"), Some("core switch 1"));
    assert_eq!(identity[0].flags(), "");
    assert_eq!(sent_commands(&sent)[1], "/system identity print");
}

#[tokio::test]
async fn the_model_comes_from_routerboard_or_is_absent() {
    // v7 hardware: a routerboard record.
    let (mut session, _) = open(V7_HAP_RESOURCE, vec![out(V7_ROUTERBOARD)], first_release()).await;
    let reply = session.read(Menu::SystemRouterboard).await.unwrap();
    assert_eq!(records(&reply)[0].text("model"), Some("C52iG-5HaxD2HaxD"));
    assert_eq!(
        records(&reply)[0].text("serial-number"),
        Some("HE0123456789")
    );

    // v7 CHR: the menu is absent, a distinct outcome.
    let (mut session, _) = open(
        V7_CHR_RESOURCE,
        vec![out(NO_ROUTERBOARD), out(V7_CHR_RESOURCE)],
        first_release(),
    )
    .await;
    let reply = session.read(Menu::SystemRouterboard).await.unwrap();
    assert!(reply.is_absent());
    assert_eq!(reply, Reply::Absent(Menu::SystemRouterboard));
    let resource = session.read(Menu::SystemResource).await.unwrap();
    assert_eq!(
        records(&resource)[0].text("board-name"),
        Some("CHR QEMU QEMU Virtual Machine")
    );

    // v6 CHR: a record that says there is no routerboard.
    let (mut session, _) = open(
        V6_CHR_RESOURCE,
        vec![out(V6_CHR_ROUTERBOARD)],
        first_release(),
    )
    .await;
    let reply = session.read(Menu::SystemRouterboard).await.unwrap();
    assert_eq!(records(&reply)[0].text("routerboard"), Some("no"));
    assert_eq!(records(&reply)[0].fields().len(), 1);

    // v6 x86 that is not CHR.
    let (mut session, _) = open(V6_X86_RESOURCE, vec![out(V6_X86_RESOURCE)], first_release()).await;
    let reply = session.read(Menu::SystemResource).await.unwrap();
    assert_eq!(records(&reply)[0].text("board-name"), Some("x86"));
}

#[tokio::test]
async fn v7_interfaces_keep_their_state_comment_and_order() {
    let (mut session, sent) =
        open(V7_HAP_RESOURCE, vec![out(V7_INTERFACES)], first_release()).await;
    let reply = session.read(Menu::Interface).await.unwrap();
    assert_eq!(
        sent_commands(&sent)[1],
        "/interface print detail without-paging"
    );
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
    assert!(all[1].has_flag('S') && all[1].has_flag('R'));
    assert_eq!(
        all[3].comment().and_then(Value::as_str),
        Some("uplink bond")
    );
    assert_eq!(all[4].flags(), "X");
    assert_eq!(all[4].text("default-name"), Some("ether4"));
    assert_eq!(all[5].flags(), "DR");
    assert_eq!(all[5].text("type"), Some("pppoe-in"));
    assert_eq!(all[6].text("type"), Some("loopback"));
    assert_eq!(all[7].text("type"), Some("vrf"));
    assert_eq!(
        all[0].text("last-link-up-time"),
        Some("2026-12-01 10:11:12")
    );
    // Values stay strings: no conversion to numbers.
    assert_eq!(all[0].text("mtu"), Some("1500"));
    let legend = reply.records().unwrap().flag_legend();
    assert!(
        legend
            .iter()
            .any(|f| f.letter() == 'S' && f.meaning() == "slave")
    );
}

#[tokio::test]
async fn v6_interfaces_read_in_the_same_form() {
    let (mut session, _) = open(V6_CHR_RESOURCE, vec![out(V6_INTERFACES)], first_release()).await;
    let reply = session.read(Menu::Interface).await.unwrap();
    let all = records(&reply);
    assert_eq!(all.len(), 4);
    assert_eq!(all[0].text("name"), Some("ether1-gateway"));
    assert_eq!(all[0].text("default-name"), Some("ether1"));
    assert_eq!(
        all[0].text("last-link-up-time"),
        Some("jan/02/2024 10:11:12")
    );
    assert!(!all.iter().any(|r| r.text("type") == Some("loopback")));
}

#[tokio::test]
async fn ethernet_ports_carry_their_default_name_and_switch() {
    let (mut session, _) = open(V7_HAP_RESOURCE, vec![out(V7_ETHERNET)], first_release()).await;
    let reply = session.read(Menu::InterfaceEthernet).await.unwrap();
    let all = records(&reply);
    assert_eq!(all.len(), 4);
    assert_eq!(all[3].text("default-name"), Some("ether4"));
    assert_eq!(all[0].text("switch"), Some("switch1"));
    // Known, so not taken for a `pin` by its `ping`.
    assert!(all[0].field("power-cycle-ping-enabled").unwrap().is_known());
    assert!(reply.records().unwrap().unknown_fields().is_empty());
}

#[tokio::test]
async fn bonding_gives_members_and_mode_in_both_versions() {
    for (resource, bonding) in [(V6_CHR_RESOURCE, V6_BONDING), (V7_HAP_RESOURCE, V7_BONDING)] {
        let (mut session, _) = open(resource, vec![out(bonding)], first_release()).await;
        let reply = session.read(Menu::InterfaceBonding).await.unwrap();
        let bond = &records(&reply)[0];
        assert_eq!(bond.text("slaves"), Some("ether2,ether3"));
        assert_eq!(bond.text("mode"), Some("802.3ad"));
    }
    let (mut session, _) = open(V7_HAP_RESOURCE, vec![out(V7_BONDING)], first_release()).await;
    let reply = session.read(Menu::InterfaceBonding).await.unwrap();
    // An LACP key, classified as ordinary.
    assert_eq!(records(&reply)[0].text("lacp-user-key"), Some("0"));
    assert_eq!(
        records(&reply)[0].text("transmit-hash-policy"),
        Some("encap-3-and-4")
    );
}

#[tokio::test]
async fn addresses_carry_interface_and_actual_interface() {
    let (mut session, _) = open(
        V7_HAP_RESOURCE,
        vec![out(V7_IP_ADDRESSES), out(V7_IPV6_ADDRESSES)],
        first_release(),
    )
    .await;
    let v4 = session.read(Menu::IpAddress).await.unwrap();
    let all = records(&v4);
    assert_eq!(all[0].text("interface"), Some("ether2"));
    assert_eq!(all[0].text("actual-interface"), Some("bridge"));
    assert_eq!(all[0].comment().and_then(Value::as_str), Some("defconf"));
    assert!(all[1].has_flag('D'));
    assert_eq!(all[2].flags(), "X");
    let v6 = session.read(Menu::Ipv6Address).await.unwrap();
    let all = records(&v6);
    assert_eq!(all[0].text("address"), Some("2001:db8::1/64"));
    assert_eq!(all[0].text("from-pool"), Some(""));
    assert_eq!(all[1].flags(), "DL");

    let (mut session, _) = open(V6_CHR_RESOURCE, vec![out(V6_IP_ADDRESSES)], first_release()).await;
    let v4 = session.read(Menu::IpAddress).await.unwrap();
    assert_eq!(records(&v4)[1].text("interface"), Some("ether1-gateway"));
}

#[tokio::test]
async fn ipv6_without_the_package_is_absent_and_disabled_ipv6_is_empty() {
    let (mut session, _) = open(V6_CHR_RESOURCE, vec![out(NO_IPV6)], first_release()).await;
    assert_eq!(
        session.read(Menu::Ipv6Address).await.unwrap(),
        Reply::Absent(Menu::Ipv6Address)
    );

    let (mut session, _) = open(
        V7_HAP_RESOURCE,
        vec![out(V7_IPV6_DISABLED)],
        first_release(),
    )
    .await;
    let reply = session.read(Menu::Ipv6Address).await.unwrap();
    assert!(!reply.is_absent());
    assert!(records(&reply).is_empty());
}

#[tokio::test]
async fn only_the_catalogued_word_gives_the_absent_outcome() {
    // `/interface` may not be absent: the same error form is a device error.
    let (mut session, _) = open(
        V7_HAP_RESOURCE,
        vec![
            out("bad command name interface (line 1 column 2)\r\n"),
            out(NO_IPV6),
        ],
        first_release(),
    )
    .await;
    match session.read(Menu::Interface).await {
        Err(GateError::Device(e)) => {
            assert_eq!(e.menu, Some(Menu::Interface));
            assert_eq!(e.message, "bad command name interface (line 1 column 2)");
        }
        other => panic!("expected a device error, got {other:?}"),
    }
    // A word other than the one the catalogue names for the menu.
    match session.read(Menu::SystemRouterboard).await {
        Err(GateError::Device(_)) => {}
        other => panic!("expected a device error, got {other:?}"),
    }
}

#[tokio::test]
async fn values_come_back_as_the_bytes_that_were_set() {
    let interface = " 0  R  name=\"ether1\" comment=\"Caf\\C3\\A9 \\\"A=B, C\\\"\" \
                     note=\"\\FF\" mtu=1500\r\n";
    let (mut session, _) = open(
        V7_HAP_RESOURCE,
        vec![out("  name: r\u{f8}uter \"main\"\r\n"), out(interface)],
        first_release(),
    )
    .await;
    let identity = session.read(Menu::SystemIdentity).await.unwrap();
    assert_eq!(
        records(&identity)[0].text("name"),
        Some("r\u{f8}uter \"main\"")
    );
    let reply = session.read(Menu::Interface).await.unwrap();
    let record = &records(&reply)[0];
    assert_eq!(record.text("comment"), Some("Caf\u{e9} \"A=B, C\""));
    let note = record.get("note").unwrap();
    assert!(!note.is_utf8());
    assert_eq!(note.as_bytes(), Some(&b"\xFF"[..]));
    assert_eq!(note.to_string(), "\\xFF");
}

#[tokio::test]
async fn a_branch_allows_its_menus_and_requests_go_out_in_order() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow_branch(Branch::Interface)
        .build()
        .unwrap();
    let (mut session, sent) = open(
        V7_HAP_RESOURCE,
        vec![out(V7_INTERFACES), out(V7_ETHERNET), out(V7_BONDING)],
        policy,
    )
    .await;
    session.read(Menu::Interface).await.unwrap();
    session.read(Menu::InterfaceEthernet).await.unwrap();
    session.read(Menu::InterfaceBonding).await.unwrap();
    assert!(session.read(Menu::IpAddress).await.is_err());
    assert_eq!(
        sent_commands(&sent),
        [
            VERSION_COMMAND,
            "/interface print detail without-paging",
            "/interface ethernet print detail without-paging",
            "/interface bonding print detail without-paging",
        ]
    );
    session.close().await.unwrap();
}

// SPDX-License-Identifier: MIT OR Apache-2.0
//! The policy: default-deny, the floor no filter opens, the open policy that reads it,
//! the access levels, secrets shown per single allowed menu, the operations
//! it allows per menu, the fields and records a filter selects, and its account of itself. A refused request gets no
//! command, so nothing can be sent for it; the session asks the policy before it touches
//! the transport. The output is CONSTRUCTED (see `tests/common/mod.rs`).

mod common;

use common::*;

use mikrotik_gate::{
    Access, Address, Branch, Count, Decision, GateError, MacAddress, Menu, Named, Operation,
    Output, OutputEnd, Policy, PolicyError, Request, StreamDuration, StreamLimits, StreamRecords,
    Target,
};

/// The floor menus FILTER §4.2 lists by path, then the command entries FILTER §5 places under
/// the floor.
const FLOOR: &[&str] = &[
    "/user",
    "/user/group",
    "/user/ssh-keys",
    "/file",
    "/system/backup",
    "/system/script",
    "/system/script/environment",
    "/system/scheduler",
    "/ip/ipsec/installed-sa",
    "/zerotier",
    "/system/shutdown",
    "/system/reset-configuration",
];

fn floor_menus() -> Vec<Menu> {
    Menu::ALL.iter().copied().filter(|m| m.is_floor()).collect()
}

fn allowable_menus() -> Vec<Menu> {
    Menu::ALL
        .iter()
        .copied()
        .filter(|m| !m.is_floor())
        .collect()
}

#[test]
fn an_empty_policy_authorizes_nothing() {
    let policy = Policy::deny_all();
    assert_eq!(policy.access(), Access::ReadOnly);
    for menu in Menu::ALL {
        assert!(policy.authorize(Request::list(*menu)).is_err(), "{menu}");
    }
    assert!(policy.describe().contains("allows: nothing"));
    let one = Policy::builder(Access::ReadOnly)
        .allow(Menu::SystemIdentity)
        .build()
        .unwrap();
    assert_eq!(
        one.authorize(Request::list(Menu::IpAddress)),
        Err(PolicyError::NotAllowed(Menu::IpAddress))
    );
    let authorized = one.authorize(Request::list(Menu::SystemIdentity)).unwrap();
    assert_eq!(authorized.command().as_str(), "/system identity print");
    assert!(!authorized.shows_secrets());
}

#[test]
fn no_filter_opens_the_floor() {
    let paths: Vec<&str> = floor_menus().iter().map(|m| m.path()).collect();
    assert_eq!(paths, FLOOR);
    for menu in floor_menus() {
        assert_eq!(
            Policy::builder(Access::ReadOnly).allow(menu).build(),
            Err(PolicyError::FloorMenuNamed(menu))
        );
        assert_eq!(
            Policy::builder(Access::ReadOnly)
                .allow_branch(Branch::System)
                .show_secrets(menu)
                .build(),
            Err(PolicyError::FloorMenuNamed(menu))
        );
    }
    let mut everything = Policy::builder(Access::ReadOnly);
    for menu in allowable_menus() {
        everything = everything.allow(menu).show_secrets(menu);
    }
    for branch in Branch::ALL {
        everything = everything.allow_branch(*branch);
    }
    for policy in [Policy::deny_all(), everything.build().unwrap()] {
        for menu in floor_menus() {
            assert_eq!(policy.decide(menu), Decision::RefusedByFloor);
            assert_eq!(
                policy.authorize(Request::list(menu)),
                Err(PolicyError::RefusedByFloor(menu))
            );
        }
    }
}

/// CONSTRUCTED `/user print detail without-paging` output: under the open policy the floor
/// menu is read, and its `password` is returned as the device wrote it.
#[test]
fn the_open_policy_reads_a_floor_menu_and_shows_its_secrets() {
    let policy = Policy::all_free(Access::ReadOnly).unwrap();
    assert_eq!(
        policy.decide(Menu::User),
        Decision::Send { show_secrets: true }
    );
    let authorized = policy.authorize(Request::list(Menu::User)).unwrap();
    assert_eq!(
        authorized.command().as_str(),
        "/user print detail without-paging"
    );
    let output = Output::new(
        authorized.command(),
        b" 0   name=\"admin\" group=full password=\"example-secret\" \r\n".to_vec(),
        Vec::new(),
        Some(0),
        OutputEnd::Complete,
    );
    let reply = authorized.read(output).unwrap();
    let record = &reply.records().unwrap().records()[0];
    assert_eq!(record.text("password"), Some("example-secret"));
    assert_eq!(record.text("name"), Some("admin"));
}

#[test]
fn the_open_policy_says_it_is_open() {
    let policy = Policy::all_free(Access::ReadOnly).unwrap();
    assert!(policy.is_all_free());
    assert!(!Policy::deny_all().is_all_free());
    assert_eq!(policy.allowed(), Menu::ALL);
    assert_eq!(policy.secrets_shown(), Menu::ALL);
    assert_eq!(
        policy.describe(),
        "access: read-only\nopen policy: all_free\n\
         allows: every catalogued menu, the floor menus included\n\
         allows operations: every operation the catalogue gives each menu but the actions\n\
         shows secrets: in every menu\n"
    );
}

/// The writing level builds, as a filter and as the open policy; the floor holds under it.
#[test]
fn the_writing_level_builds_and_the_floor_holds_under_it() {
    let filter = Policy::builder(Access::ReadWrite)
        .allow(Menu::SystemIdentity)
        .build()
        .unwrap();
    assert_eq!(filter.access(), Access::ReadWrite);
    assert!(filter.allows(Menu::SystemIdentity));
    let open = Policy::all_free(Access::ReadWrite).unwrap();
    assert_eq!(open.access(), Access::ReadWrite);
    assert!(open.is_all_free());
    assert_eq!(
        Policy::builder(Access::ReadWrite).allow(Menu::User).build(),
        Err(PolicyError::FloorMenuNamed(Menu::User))
    );
    assert_eq!(Access::ReadWrite.to_string(), "read-write");
}

#[test]
fn secrets_are_shown_only_for_a_single_allowed_menu() {
    assert_eq!(
        Policy::builder(Access::ReadOnly)
            .show_secrets(Menu::Radius)
            .build(),
        Err(PolicyError::SecretsForMenuNotAllowed(Menu::Radius))
    );
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::Radius)
        .allow(Menu::SnmpCommunity)
        .show_secrets(Menu::Radius)
        .build()
        .unwrap();
    assert_eq!(
        policy.decide(Menu::Radius),
        Decision::Send { show_secrets: true }
    );
    assert_eq!(
        policy.decide(Menu::SnmpCommunity),
        Decision::Send {
            show_secrets: false
        }
    );
    assert_eq!(policy.secrets_shown(), [Menu::Radius]);
}

#[test]
fn a_branch_covers_its_menus_and_says_which_floor_menus_it_does_not() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow_branch(Branch::System)
        .build()
        .unwrap();
    assert_eq!(
        policy.allowed(),
        [
            Menu::SystemIdentity,
            Menu::SystemResource,
            Menu::SystemRouterboard,
            Menu::SystemNtpKey,
            Menu::SystemLicense,
            Menu::SystemPackage,
            Menu::SystemDeviceMode,
            Menu::SystemHistory,
            Menu::SystemHealth,
            Menu::SystemResourceCpu,
            Menu::SystemResourceIrq,
            Menu::SystemPackageUpdate,
            Menu::SystemReboot
        ]
    );
    // A branch is a path prefix of whole words: /ip does not hold /ipv6.
    assert!(!Branch::Ip.contains(Menu::Ipv6Address));
    let text = policy.describe();
    assert!(text.starts_with("access: read-only\n"));
    assert!(text.contains("allows branch: /system"));
    for floor in ["/system/backup", "/system/script", "/system/scheduler"] {
        assert!(
            text.contains(&format!("not covered, under the floor: {floor}")),
            "{text}"
        );
    }
}

/// A field selection removes every other field and keeps the flags; the comment stays only
/// when the selection names it, and a secret field in it is still redacted.
#[test]
fn a_field_selection_keeps_only_the_named_fields_and_the_flags() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::IpAddress)
        .allow(Menu::Radius)
        .select_fields(Menu::IpAddress, &["address", "interface"])
        .select_fields(Menu::Radius, &["address", "secret"])
        .build()
        .unwrap();
    let reply = read(&policy, Menu::IpAddress, out(V7_IP_ADDRESSES)).unwrap();
    let rows = reply.rows();
    assert_eq!(rows.len(), 3);
    for row in rows {
        let names: Vec<&str> = row.fields().iter().map(|f| f.name()).collect();
        assert_eq!(names, ["address", "interface"]);
        assert_eq!(row.comment(), None);
    }
    assert_eq!(rows[1].flags(), "D");
    assert_eq!(rows[2].flags(), "X");

    let with_comment = Policy::builder(Access::ReadOnly)
        .allow(Menu::IpAddress)
        .select_fields(Menu::IpAddress, &["address", "comment"])
        .build()
        .unwrap();
    let reply = read(&with_comment, Menu::IpAddress, out(V7_IP_ADDRESSES)).unwrap();
    assert_eq!(
        reply.rows()[0].comment().and_then(|c| c.as_str()),
        Some("defconf")
    );

    let reply = read(&policy, Menu::Radius, out(RADIUS)).unwrap();
    let names: Vec<&str> = reply.rows()[0].fields().iter().map(|f| f.name()).collect();
    assert_eq!(names, ["address", "secret"]);
    assert!(reply.rows()[0].get("secret").unwrap().is_redacted());
}

/// A record selection keeps the records whose ordinary field equals a value, or one of a
/// list; one that keeps none gives an empty reply. It reads back and describes itself.
#[test]
fn a_record_selection_keeps_records_by_equality_or_one_of() {
    let one = Policy::builder(Access::ReadOnly)
        .allow(Menu::IpAddress)
        .select_records(Menu::IpAddress, "interface", &["ether1"])
        .build()
        .unwrap();
    let reply = read(&one, Menu::IpAddress, out(V7_IP_ADDRESSES)).unwrap();
    let addresses: Vec<&str> = reply
        .rows()
        .iter()
        .filter_map(|r| r.text("address"))
        .collect();
    assert_eq!(addresses, ["203.0.113.7/24"]);

    let either = Policy::builder(Access::ReadOnly)
        .allow(Menu::IpAddress)
        .select_records(Menu::IpAddress, "interface", &["ether2", "wan-backup"])
        .build()
        .unwrap();
    let reply = read(&either, Menu::IpAddress, out(V7_IP_ADDRESSES)).unwrap();
    let addresses: Vec<&str> = reply
        .rows()
        .iter()
        .filter_map(|r| r.text("address"))
        .collect();
    assert_eq!(addresses, ["192.168.88.1/24", "198.51.100.1/30"]);
    assert_eq!(
        either.selected_records(Menu::IpAddress),
        [("interface", vec!["ether2", "wan-backup"])]
    );
    assert!(either.describe().contains(
        "selects records: /ip/address: interface is one of \"ether2\", \"wan-backup\"\n"
    ));

    let none = Policy::builder(Access::ReadOnly)
        .allow(Menu::IpAddress)
        .select_records(Menu::IpAddress, "interface", &["ether9"])
        .select_fields(Menu::IpAddress, &["address"])
        .build()
        .unwrap();
    let reply = read(&none, Menu::IpAddress, out(V7_IP_ADDRESSES)).unwrap();
    assert!(!reply.is_absent() && reply.rows().is_empty());
    assert_eq!(none.selected_fields(Menu::IpAddress), Some(vec!["address"]));
    assert!(
        none.describe()
            .contains("selects fields: /ip/address: address\n")
    );
}

/// A record selection on `topics` of `/log`, a list field, keeps a record whose list holds
/// the value as one whole item: `info` keeps `system,info`, not `information`.
#[test]
fn a_record_selection_on_a_list_field_matches_whole_items() {
    let log = "\
 0   time=2026-12-01 10:00:00 topics=system,info message=\"example\" \r
\r
 1   time=2026-12-01 10:00:01 topics=information message=\"example\" \r
";
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::Log)
        .select_records(Menu::Log, "topics", &["info"])
        .build()
        .unwrap();
    let reply = read(&policy, Menu::Log, out(log)).unwrap();
    let topics: Vec<&str> = reply
        .rows()
        .iter()
        .filter_map(|r| r.text("topics"))
        .collect();
    assert_eq!(topics, ["system,info"]);
    assert!(
        policy
            .describe()
            .contains("selects records: /log: topics holds \"info\"")
    );
}

/// A selection on a secret field, on a field the catalogue does not know, or in a menu the
/// policy does not allow fails to build.
#[test]
fn a_selection_on_a_secret_or_unknown_field_fails_to_build() {
    assert_eq!(
        Policy::builder(Access::ReadOnly)
            .allow(Menu::Radius)
            .select_records(Menu::Radius, "secret", &["x"])
            .build(),
        Err(PolicyError::RecordSelectionOnSecretField(
            Menu::Radius,
            "secret"
        ))
    );
    assert_eq!(
        Policy::builder(Access::ReadOnly)
            .allow(Menu::IpAddress)
            .select_fields(Menu::IpAddress, &["address", "adress"])
            .build(),
        Err(PolicyError::UnknownField(Menu::IpAddress, "adress"))
    );
    assert_eq!(
        Policy::builder(Access::ReadOnly)
            .allow(Menu::IpAddress)
            .select_records(Menu::IpAddress, "colour", &["blue"])
            .build(),
        Err(PolicyError::UnknownField(Menu::IpAddress, "colour"))
    );
    // A menu with an entry per major version: a field must be known on every version it
    // exists on, or a record selection could tell a value another version redacts.
    assert_eq!(
        Policy::builder(Access::ReadOnly)
            .allow(Menu::RoutingBgpSession)
            .select_records(Menu::RoutingBgpSession, "name", &["peer1"])
            .build(),
        Err(PolicyError::UnknownField(Menu::RoutingBgpSession, "name"))
    );
    assert_eq!(
        Policy::builder(Access::ReadOnly)
            .allow(Menu::IpAddress)
            .select_fields(Menu::Interface, &["name"])
            .build(),
        Err(PolicyError::SelectionForMenuNotAllowed(Menu::Interface))
    );
}

/// A request for statistics on `/interface`.
fn interface_stats() -> Request {
    Request::new(Menu::Interface, Operation::Stats)
}

/// Allowing a menu allows listing it, not its statistics: they are refused like a menu the
/// filter does not allow.
#[test]
fn a_filter_that_allows_a_menu_refuses_its_statistics() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::Interface)
        .build()
        .unwrap();
    assert_eq!(policy.operations(Menu::Interface), [Operation::List]);
    assert_eq!(
        policy.authorize(interface_stats()),
        Err(PolicyError::NotAllowed(Menu::Interface))
    );
    assert!(policy.authorize(Request::list(Menu::Interface)).is_ok());
}

/// Statistics are allowed only for a menu the filter allows and the catalogue gives them.
#[test]
fn statistics_on_a_menu_without_them_fail_to_build() {
    let without = Policy::builder(Access::ReadOnly)
        .allow(Menu::IpAddress)
        .allow_operation(Menu::IpAddress, Operation::Stats)
        .build();
    assert_eq!(
        without,
        Err(PolicyError::OperationNotAllowed(
            Menu::IpAddress,
            Operation::Stats
        ))
    );
    assert!(
        without
            .unwrap_err()
            .to_string()
            .contains("the catalogue does not give the menu")
    );
    let not_allowed = Policy::builder(Access::ReadOnly)
        .allow_operation(Menu::Interface, Operation::Stats)
        .build();
    assert_eq!(
        not_allowed,
        Err(PolicyError::OperationNotAllowed(
            Menu::Interface,
            Operation::Stats
        ))
    );
    assert!(
        not_allowed
            .unwrap_err()
            .to_string()
            .contains("which it does not allow")
    );
}

/// A branch allows listing its menus, nothing more.
#[test]
fn a_branch_gives_no_statistics() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow_branch(Branch::Interface)
        .build()
        .unwrap();
    assert_eq!(
        policy.authorize(interface_stats()),
        Err(PolicyError::NotAllowed(Menu::Interface))
    );
    assert!(policy.authorize(Request::list(Menu::Interface)).is_ok());
}

/// `/system/backup` has no read operation: the device cannot print it, so the open policy
/// gives it none, and refuses its request before anything is sent.
#[test]
fn the_open_policy_has_no_read_of_the_backup_menu() {
    let policy = Policy::all_free(Access::ReadOnly).unwrap();
    assert!(policy.operations(Menu::SystemBackup).is_empty());
    assert_eq!(Menu::SystemBackup.command(), None);
    assert_eq!(
        policy.authorize(Request::list(Menu::SystemBackup)),
        Err(PolicyError::NotAllowed(Menu::SystemBackup))
    );
}

/// `/ip/firewall/connection` is counted only: a filter that allows it, with counting, refuses
/// a request to list it before anything is sent, as the open policy does.
#[test]
fn the_connection_table_is_counted_and_never_listed() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::IpFirewallConnection)
        .allow_operation(Menu::IpFirewallConnection, Operation::Count)
        .build()
        .unwrap();
    assert_eq!(
        policy.operations(Menu::IpFirewallConnection),
        [Operation::Count]
    );
    assert_eq!(Menu::IpFirewallConnection.command(), None);
    for policy in [policy, Policy::all_free(Access::ReadOnly).unwrap()] {
        assert_eq!(
            policy.authorize(Request::list(Menu::IpFirewallConnection)),
            Err(PolicyError::NotAllowed(Menu::IpFirewallConnection))
        );
        assert_eq!(
            policy
                .authorize(Request::new(Menu::IpFirewallConnection, Operation::Count))
                .unwrap()
                .command()
                .as_str(),
            "/ip firewall connection print count-only"
        );
    }
}

/// A filter that selects records in a menu and allows counting it fails to build: the count
/// would tell how many records the selection leaves out.
#[test]
fn counting_under_a_record_selection_fails_to_build() {
    let built = Policy::builder(Access::ReadOnly)
        .allow(Menu::IpRoute)
        .allow_operation(Menu::IpRoute, Operation::Count)
        .select_records(Menu::IpRoute, "routing-table", &["main"])
        .build();
    assert_eq!(
        built,
        Err(PolicyError::CountUnderRecordSelection(Menu::IpRoute))
    );
    assert!(
        built
            .unwrap_err()
            .to_string()
            .contains("the policy selects records in /ip/route and allows counting it")
    );
    assert_eq!(
        Policy::named(Named::Status)
            .select_records(Menu::IpRoute, "routing-table", &["main"])
            .build(),
        Err(PolicyError::CountUnderRecordSelection(Menu::IpRoute))
    );
}

/// The open policy allows every operation the catalogue gives, and no other.
#[test]
fn the_open_policy_gives_statistics() {
    let policy = Policy::all_free(Access::ReadOnly).unwrap();
    assert_eq!(
        policy.operations(Menu::Interface),
        [
            Operation::List,
            Operation::Stats,
            Operation::MonitorTraffic,
            Operation::MonitorTrafficFollow
        ]
    );
    assert!(
        Policy::all_free(Access::ReadWrite)
            .unwrap()
            .operations(Menu::Interface)
            .contains(&Operation::ResetCounters)
    );
    assert!(policy.authorize(interface_stats()).is_ok());
    assert_eq!(
        policy.authorize(Request::new(Menu::IpAddress, Operation::Stats)),
        Err(PolicyError::NotAllowed(Menu::IpAddress))
    );
}

/// Statistics allowed by name on `/interface`: the command, the read-back and the
/// description.
#[test]
fn statistics_on_interface_have_their_own_command() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::Interface)
        .allow_operation(Menu::Interface, Operation::Stats)
        .build()
        .unwrap();
    let authorized = policy.authorize(interface_stats()).unwrap();
    assert_eq!(
        authorized.command().as_str(),
        "/interface print stats-detail without-paging"
    );
    assert_eq!(
        policy.operations(Menu::Interface),
        [Operation::List, Operation::Stats]
    );
    assert!(
        policy
            .describe()
            .contains("allows operation: /interface: statistics\n")
    );
}

/// Statistics on `/interface/ethernet`, allowed by name: their own command.
#[test]
fn statistics_on_ethernet_have_their_own_command() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::InterfaceEthernet)
        .allow_operation(Menu::InterfaceEthernet, Operation::Stats)
        .build()
        .unwrap();
    let authorized = policy
        .authorize(Request::new(Menu::InterfaceEthernet, Operation::Stats))
        .unwrap();
    assert_eq!(
        authorized.command().as_str(),
        "/interface ethernet print stats-detail without-paging"
    );
}

/// A target value holds only `A–Z a–z 0–9`, the space and `- _ . , : / @ + =`, and is not
/// empty; a refusal does not quote the value.
#[test]
fn a_target_holds_only_its_set() {
    for value in ["ether1", "sfp-sfpplus1", "bond 1", "vlan.10_a,b:c/d@e+f=g"] {
        assert!(Target::new(value).is_ok(), "{value:?}");
    }
    for value in [
        "ether\"1",
        "ether\\1",
        "$ether1",
        "ether1;quit",
        "ether1\nquit",
        "",
    ] {
        let error = Target::new(value).unwrap_err();
        let text = format!("{error} {error:?}");
        assert!(
            value.is_empty() || !text.contains(value),
            "{value:?}: {text}"
        );
        assert!(!text.contains("ether1") && !text.contains("quit"), "{text}");
    }
}

/// The three monitoring operations, each with its target in double quotes where the
/// catalogue puts it; an operation that names a target is not sent without one.
#[test]
fn monitoring_once_writes_the_target_in_double_quotes() {
    let policy = Policy::all_free(Access::ReadOnly).unwrap();
    let target = || Target::new("bond 1").unwrap();
    for (request, command) in [
        (
            Request::monitor(Menu::InterfaceEthernet, target()),
            "/interface ethernet monitor \"bond 1\" once",
        ),
        (
            Request::monitor_traffic(Menu::Interface, target()),
            "/interface monitor-traffic \"bond 1\" once",
        ),
        (
            Request::monitor_slaves(Menu::InterfaceBonding, target()),
            "/interface bonding monitor-slaves bond=\"bond 1\" once",
        ),
        (
            Request::monitor(Menu::InterfacePppoeClient, target()),
            "/interface pppoe-client monitor \"bond 1\" once",
        ),
    ] {
        assert_eq!(
            policy.authorize(request).unwrap().command().as_str(),
            command
        );
    }
    assert_eq!(
        policy.authorize(Request::new(Menu::InterfaceEthernet, Operation::Monitor)),
        Err(PolicyError::TargetMissing(
            Menu::InterfaceEthernet,
            Operation::Monitor
        ))
    );
}

/// An address is an IPv4 or IPv6 address or a DNS name, whose last label holds a letter;
/// anything else is refused, and the refusal does not quote the value.
#[test]
fn an_address_is_an_ip_address_or_a_dns_name() {
    for value in ["192.0.2.1", "2001:db8::1", "router.example.com"] {
        assert!(Address::new(value).is_ok(), "{value:?}");
    }
    let long_label = format!("{}.example.com", "a".repeat(64));
    for value in [
        "router\".example.com",
        "router example.com",
        "$router.example.com",
        long_label.as_str(),
        "",
        "1.2.3",
        "999.1.1.1",
    ] {
        let error = Address::new(value).unwrap_err();
        let text = format!("{error} {error:?}");
        assert!(
            value.is_empty() || !text.contains(value),
            "{value:?}: {text}"
        );
    }
}

/// A MAC address is six pairs of hexadecimal digits joined by `:`, in either case; anything
/// else is refused.
#[test]
fn a_mac_address_is_six_hexadecimal_pairs() {
    for value in ["00:00:5E:00:53:01", "00:00:5e:00:53:af"] {
        assert!(MacAddress::new(value).is_ok(), "{value:?}");
    }
    for value in [
        "00:00:5E:00:53",
        "00-00-5E-00-53-01",
        "00:00:5E:00:53:0G",
        "00:00:5E:00:53:001",
    ] {
        assert!(MacAddress::new(value).is_err(), "{value:?}");
    }
}

/// `wol` is `/tool wol`, the MAC address after `mac=`, the interface in double quotes.
#[test]
fn wol_writes_the_mac_address_and_the_interface() {
    let policy = Policy::named(Named::Diagnostics).build().unwrap();
    let request = Request::wol(
        MacAddress::new("00:00:5E:00:53:01").unwrap(),
        Target::new("ether1").unwrap(),
    );
    assert_eq!(
        policy.authorize(request).unwrap().command().as_str(),
        "/tool wol mac=00:00:5E:00:53:01 interface=\"ether1\""
    );
}

/// A count is 1 to 100, refused outside, never clamped; the default is 5.
#[test]
fn a_count_is_one_to_a_hundred() {
    assert!(Count::new(0).is_err());
    assert!(Count::new(101).is_err());
    assert_eq!(Count::default(), Count::new(5).unwrap());
}

/// The diagnostics named filter allows `ping` on `/ping` and `wol` on `/tool/wol`; the
/// status named filter does not.
#[test]
fn the_diagnostics_filter_allows_ping() {
    let policy = Policy::named(Named::Diagnostics).build().unwrap();
    assert_eq!(policy.named_filter(), Some(Named::Diagnostics));
    assert_eq!(policy.operations(Menu::Ping), [Operation::Ping]);
    assert_eq!(policy.operations(Menu::ToolWol), [Operation::Wol]);
    let status = Policy::named(Named::Status).build().unwrap();
    assert!(!status.allows(Menu::Ping));
    assert!(!status.allows(Menu::ToolWol));
}

/// `reset-counters` is an action: a filter at read-only that allows it fails to build.
#[test]
fn an_action_in_a_read_only_filter_fails_to_build() {
    let built = Policy::builder(Access::ReadOnly)
        .allow(Menu::Interface)
        .allow_operation(Menu::Interface, Operation::ResetCounters)
        .build();
    let error = built.unwrap_err();
    assert_eq!(
        error,
        PolicyError::NeedsWritingLevel(Menu::Interface, Operation::ResetCounters)
    );
    assert_eq!(
        error.to_string(),
        "the policy allows reset-counters on /interface, an action, at read-only, and an \
         action needs the writing level; the policy was not built — build the policy with \
         Access::ReadWrite, or do not allow the action"
    );
    assert_eq!(
        Policy::builder(Access::ReadOnly)
            .allow(Menu::InterfaceEthernet)
            .allow_operation(Menu::InterfaceEthernet, Operation::CableTest)
            .build(),
        Err(PolicyError::NeedsWritingLevel(
            Menu::InterfaceEthernet,
            Operation::CableTest
        ))
    );
}

/// Each new action sends its command, under the open policy at the writing level.
#[test]
fn each_action_sends_its_command() {
    let policy = Policy::all_free(Access::ReadWrite).unwrap();
    let ether1 = || Target::new("ether1").unwrap();
    for (request, command) in [
        (
            Request::cable_test(Menu::InterfaceEthernet, ether1()),
            "/interface ethernet cable-test \"ether1\" once",
        ),
        (
            Request::disconnect(Menu::PppActive, Target::new("user1").unwrap()),
            "/ppp active remove \"user1\"",
        ),
        (
            Request::check_for_updates(Menu::SystemPackageUpdate),
            "/system package update check-for-updates once",
        ),
        (
            Request::renew(Menu::IpDhcpClient, ether1()),
            "/ip dhcp-client renew \"ether1\"",
        ),
        (Request::reboot(), "/system reboot"),
        (Request::shutdown(), "/system shutdown"),
        (
            Request::reset_configuration(),
            "/system reset-configuration",
        ),
        (
            Request::release(Menu::IpDhcpClient, ether1()),
            "/ip dhcp-client release \"ether1\"",
        ),
        (
            Request::install(Menu::SystemPackageUpdate),
            "/system package update install",
        ),
        (
            Request::upgrade(Menu::SystemRouterboard),
            "/system routerboard upgrade",
        ),
    ] {
        let authorized = policy.authorize(request).unwrap();
        assert_eq!(authorized.command().as_str(), command);
    }
}

/// Shutting down is a floor menu and releasing a lease a floor operation: a filter that names
/// either fails to build, and a request for the release under a filter is refused by the
/// floor. The open policy runs both at the writing level, and at read-only refuses them for
/// their level.
#[test]
fn the_floor_holds_for_shutting_down_and_releasing_a_lease() {
    let ether1 = || Target::new("ether1").unwrap();
    assert_eq!(
        Policy::builder(Access::ReadWrite)
            .allow(Menu::SystemShutdown)
            .build(),
        Err(PolicyError::FloorMenuNamed(Menu::SystemShutdown))
    );
    let error = Policy::builder(Access::ReadWrite)
        .allow(Menu::IpDhcpClient)
        .allow_operation(Menu::IpDhcpClient, Operation::Release)
        .build()
        .unwrap_err();
    assert_eq!(
        error,
        PolicyError::FloorOperationNamed(Menu::IpDhcpClient, Operation::Release)
    );
    assert!(
        error
            .to_string()
            .ends_with("— remove the operation from the policy"),
        "{error}"
    );
    let filter = Policy::builder(Access::ReadWrite)
        .allow(Menu::IpDhcpClient)
        .allow_operation(Menu::IpDhcpClient, Operation::Renew)
        .build()
        .unwrap();
    assert_eq!(
        filter.authorize(Request::release(Menu::IpDhcpClient, ether1())),
        Err(PolicyError::OperationRefusedByFloor(
            Menu::IpDhcpClient,
            Operation::Release
        ))
    );
    let writing = Policy::all_free(Access::ReadWrite).unwrap();
    let read_only = Policy::all_free(Access::ReadOnly).unwrap();
    for (request, menu, operation) in [
        (
            Request::shutdown(),
            Menu::SystemShutdown,
            Operation::Shutdown,
        ),
        (
            Request::release(Menu::IpDhcpClient, ether1()),
            Menu::IpDhcpClient,
            Operation::Release,
        ),
    ] {
        assert!(writing.authorize(request.clone()).is_ok(), "{menu}");
        assert_eq!(
            read_only.authorize(request),
            Err(PolicyError::RefusedForLevel(menu, Some(operation)))
        );
    }
}

/// The writing named filter is at the writing level and holds the actions that change
/// state; neither it nor the actions named filter holds rebooting or an operation under the
/// floor.
#[test]
fn the_writing_filter_holds_the_actions_and_not_reboot() {
    let policy = Policy::named(Named::Writing).build().unwrap();
    assert_eq!(policy.access(), Access::ReadWrite);
    assert_eq!(policy.named_filter(), Some(Named::Writing));
    for (menu, operation) in [
        (Menu::Interface, Operation::ResetCounters),
        (Menu::InterfaceEthernet, Operation::CableTest),
        (Menu::PppActive, Operation::Disconnect),
        (Menu::SystemPackageUpdate, Operation::CheckForUpdates),
        (Menu::IpDhcpClient, Operation::Renew),
    ] {
        assert!(policy.operations(menu).contains(&operation), "{menu}");
    }
    for named in [Named::Actions, Named::Writing] {
        let policy = Policy::named(named).build().unwrap();
        assert!(!policy.allows(Menu::SystemReboot), "{named}");
        for menu in Menu::ALL.iter().copied() {
            assert!(
                policy.operations(menu).iter().all(|op| !op.is_floor()),
                "{named}: {menu}"
            );
        }
    }
}

/// The open policy at read-only refuses an action for its level, naming the operation.
#[test]
fn the_open_policy_at_read_only_refuses_an_action_for_its_level() {
    let policy = Policy::all_free(Access::ReadOnly).unwrap();
    let error = policy
        .authorize(Request::reset_counters(
            Menu::Interface,
            Target::new("ether1").unwrap(),
        ))
        .unwrap_err();
    assert!(
        matches!(error, PolicyError::RefusedForLevel(_, Some(_))),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "reset-counters on /interface is an action and needs the writing level, and the \
         policy is read-only; nothing was sent — build the policy with Access::ReadWrite"
    );
}

/// At the writing level, the open policy and a filter that allows it by name send
/// `reset-counters` with the interface in double quotes.
#[test]
fn an_action_is_sent_at_the_writing_level() {
    let filter = Policy::builder(Access::ReadWrite)
        .allow(Menu::Interface)
        .allow_operation(Menu::Interface, Operation::ResetCounters)
        .build()
        .unwrap();
    for policy in [Policy::all_free(Access::ReadWrite).unwrap(), filter] {
        let authorized = policy
            .authorize(Request::reset_counters(
                Menu::Interface,
                Target::new("ether1").unwrap(),
            ))
            .unwrap();
        assert_eq!(
            authorized.command().as_str(),
            "/interface reset-counters \"ether1\""
        );
    }
}

/// The actions named filter is at the writing level and allows `reset-counters`; the
/// diagnostics named filter does not.
#[test]
fn the_actions_filter_allows_reset_counters_at_the_writing_level() {
    let policy = Policy::named(Named::Actions).build().unwrap();
    assert_eq!(policy.access(), Access::ReadWrite);
    assert_eq!(policy.named_filter(), Some(Named::Actions));
    assert!(
        policy
            .operations(Menu::Interface)
            .contains(&Operation::ResetCounters)
    );
    assert_eq!(policy.operations(Menu::Ping), [Operation::Ping]);
    let diagnostics = Policy::named(Named::Diagnostics).build().unwrap();
    assert!(
        !diagnostics
            .operations(Menu::Interface)
            .contains(&Operation::ResetCounters)
    );
}

/// Monitoring is allowed as statistics are: by name, for one menu the filter allows and the
/// catalogue gives it; not by allowing the menu, not by a branch; by the open policy.
#[test]
fn monitoring_is_allowed_by_name_as_statistics_are() {
    let ether1 = || Request::monitor(Menu::InterfaceEthernet, Target::new("ether1").unwrap());
    let menu_only = Policy::builder(Access::ReadOnly)
        .allow(Menu::InterfaceEthernet)
        .build()
        .unwrap();
    assert_eq!(
        menu_only.authorize(ether1()),
        Err(PolicyError::NotAllowed(Menu::InterfaceEthernet))
    );
    let branch = Policy::builder(Access::ReadOnly)
        .allow_branch(Branch::Interface)
        .build()
        .unwrap();
    assert_eq!(
        branch.authorize(ether1()),
        Err(PolicyError::NotAllowed(Menu::InterfaceEthernet))
    );
    assert_eq!(
        Policy::builder(Access::ReadOnly)
            .allow(Menu::InterfaceBonding)
            .allow_operation(Menu::InterfaceBonding, Operation::Monitor)
            .build(),
        Err(PolicyError::OperationNotAllowed(
            Menu::InterfaceBonding,
            Operation::Monitor
        ))
    );
    let named = Policy::builder(Access::ReadOnly)
        .allow(Menu::InterfaceEthernet)
        .allow_operation(Menu::InterfaceEthernet, Operation::Monitor)
        .build()
        .unwrap();
    assert!(named.authorize(ether1()).is_ok());
    assert_eq!(
        named.operations(Menu::InterfaceEthernet),
        [Operation::List, Operation::Monitor]
    );
    assert!(
        named
            .describe()
            .contains("allows operation: /interface/ethernet: monitor\n")
    );
    assert!(
        Policy::all_free(Access::ReadOnly)
            .unwrap()
            .authorize(ether1())
            .is_ok()
    );
}

/// A monitoring reply is read in the properties form, and only from the output of the
/// command with its own target. The output is CONSTRUCTED.
#[test]
fn a_monitoring_read_takes_only_its_own_targets_output() {
    let policy = Policy::all_free(Access::ReadOnly).unwrap();
    let request =
        |name: &str| Request::monitor(Menu::InterfaceEthernet, Target::new(name).unwrap());
    let output = |authorized: &mikrotik_gate::Authorized| {
        Output::new(
            authorized.command(),
            b"    name: ether1\r\n  status: link-ok\r\n    rate: 1Gbps\r\n".to_vec(),
            Vec::new(),
            Some(0),
            OutputEnd::Complete,
        )
    };
    let ether1 = policy.authorize(request("ether1")).unwrap();
    let ether2 = policy.authorize(request("ether2")).unwrap();
    let reply = ether1.read(output(&ether2));
    assert!(matches!(
        reply,
        Err(GateError::Policy(PolicyError::OutputOfAnotherCommand(
            Menu::InterfaceEthernet
        )))
    ));
    let ether1 = policy.authorize(request("ether1")).unwrap();
    let own = output(&ether1);
    let reply = ether1.read(own).unwrap();
    let records = reply.records().unwrap().records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].text("status"), Some("link-ok"));
}

/// The menus that are not under the floor and have listing, read from the catalogue through
/// the open policy, which allows every operation the catalogue gives.
fn listable_allowable_menus() -> Vec<Menu> {
    let open = Policy::all_free(Access::ReadOnly).unwrap();
    allowable_menus()
        .into_iter()
        .filter(|m| open.operations(*m).contains(&Operation::List))
        .collect()
}

#[test]
fn the_configuration_filter_lists_every_allowable_menu_and_nothing_more() {
    let policy = Policy::named(Named::Configuration).build().unwrap();
    assert_eq!(policy.access(), Access::ReadOnly);
    assert_eq!(policy.named_filter(), Some(Named::Configuration));
    for menu in floor_menus() {
        assert!(!policy.allows(menu), "{menu}");
    }
    assert_eq!(policy.allowed(), listable_allowable_menus());
    for menu in policy.allowed() {
        assert_eq!(policy.operations(menu), vec![Operation::List], "{menu}");
    }
    let description = policy.describe();
    let mut lines = description.lines();
    assert_eq!(lines.next(), Some("access: read-only"));
    assert_eq!(lines.next(), Some("named filter: configuration"));
    assert_eq!(Policy::deny_all().named_filter(), None);
}

#[test]
fn the_status_filter_also_holds_the_status_operations() {
    let policy = Policy::named(Named::Status).build().unwrap();
    assert_eq!(policy.access(), Access::ReadOnly);
    assert_eq!(policy.named_filter(), Some(Named::Status));
    // Every allowable menu with listing, and `/ip/firewall/connection`, which is counted only.
    let mut status_menus = listable_allowable_menus();
    status_menus.push(Menu::IpFirewallConnection);
    status_menus.sort();
    assert_eq!(policy.allowed(), status_menus);
    assert_eq!(
        policy.operations(Menu::IpFirewallConnection),
        [Operation::Count]
    );
    assert!(policy.operations(Menu::IpRoute).contains(&Operation::Count));
    assert!(
        policy
            .operations(Menu::Interface)
            .contains(&Operation::Stats)
    );
    assert!(
        policy
            .operations(Menu::InterfaceEthernet)
            .contains(&Operation::Monitor)
    );
    assert!(
        policy
            .operations(Menu::InterfaceEthernet)
            .contains(&Operation::Stats)
    );
}

#[test]
fn the_floor_holds_under_a_named_filter() {
    let policy = Policy::named(Named::Status).build().unwrap();
    assert_eq!(
        policy.authorize(Request::list(Menu::User)),
        Err(PolicyError::RefusedByFloor(Menu::User))
    );
}

#[test]
fn a_named_filter_is_narrowed_with_the_builder() {
    let policy = Policy::named(Named::Status)
        .select_fields(Menu::SystemIdentity, &["name"])
        .build()
        .unwrap();
    assert_eq!(policy.named_filter(), Some(Named::Status));
    assert_eq!(
        policy.selected_fields(Menu::SystemIdentity),
        Some(vec!["name"])
    );
}

/// `follow` on `/log` is allowed by name and sent as the list form's words with `follow`.
#[test]
fn follow_on_log_is_sent_with_its_own_command() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::Log)
        .allow_operation(Menu::Log, Operation::Follow)
        .build()
        .unwrap();
    let authorized = policy
        .authorize(Request::new(Menu::Log, Operation::Follow))
        .unwrap();
    assert_eq!(
        authorized.command().as_str(),
        "/log print detail follow without-paging"
    );
}

/// A monitor without `once` is allowed by name and sent as the monitor's words and its target
/// alone: `monitor` on `/interface/lte`, `monitor-traffic` on `/interface`.
#[test]
fn a_monitor_stream_is_sent_without_once() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::InterfaceLte)
        .allow_operation(Menu::InterfaceLte, Operation::MonitorFollow)
        .allow(Menu::Interface)
        .allow_operation(Menu::Interface, Operation::MonitorTrafficFollow)
        .build()
        .unwrap();
    let lte = policy
        .authorize(Request::monitor_follow(
            Menu::InterfaceLte,
            Target::new("lte1").unwrap(),
        ))
        .unwrap();
    assert_eq!(lte.command().as_str(), "/interface lte monitor \"lte1\"");
    let traffic = policy
        .authorize(Request::monitor_traffic_follow(
            Menu::Interface,
            Target::new("ether1").unwrap(),
        ))
        .unwrap();
    assert_eq!(
        traffic.command().as_str(),
        "/interface monitor-traffic \"ether1\""
    );
}

/// A stream's duration is 1 to 3600 seconds and its number of records 1 to 10000, each
/// refused outside, never clamped; the defaults are 60 seconds and 1000 records.
#[test]
fn a_streams_limits_are_refused_outside_their_ranges() {
    use std::time::Duration;
    for seconds in [0, 3601] {
        assert!(StreamDuration::new(Duration::from_secs(seconds)).is_err());
    }
    assert!(StreamDuration::new(Duration::from_millis(999)).is_err());
    for seconds in [1, 3600] {
        assert!(StreamDuration::new(Duration::from_secs(seconds)).is_ok());
    }
    for records in [0, 10_001] {
        assert!(StreamRecords::new(records).is_err());
    }
    for records in [1, 10_000] {
        assert!(StreamRecords::new(records).is_ok());
    }
    let limits = StreamLimits::default();
    assert_eq!(limits.duration.get(), Duration::from_secs(60));
    assert_eq!(limits.records.get(), 1000);
}

/// No named filter holds a stream: the status filter does not allow `follow` on `/log`, nor
/// a monitor without `once` on `/interface/lte` or `/interface`; the open policy does.
#[test]
fn the_status_filter_holds_no_stream_and_the_open_policy_does() {
    let status = Policy::named(Named::Status).build().unwrap();
    let open = Policy::all_free(Access::ReadOnly).unwrap();
    for (menu, stream) in [
        (Menu::Log, Operation::Follow),
        (Menu::InterfaceLte, Operation::MonitorFollow),
        (Menu::Interface, Operation::MonitorTrafficFollow),
    ] {
        assert!(status.allows(menu));
        assert!(!status.operations(menu).contains(&stream), "{menu}");
        assert!(open.operations(menu).contains(&stream), "{menu}");
    }
    assert!(
        status
            .operations(Menu::InterfaceLte)
            .contains(&Operation::Monitor)
    );
}

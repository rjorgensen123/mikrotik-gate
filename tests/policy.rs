// SPDX-License-Identifier: MIT OR Apache-2.0
//! The policy: default-deny, the floor no filter opens, the open policy that reads it,
//! read-only as the only access level, secrets shown per single allowed menu, the operations
//! it allows per menu, the fields and records a filter selects, and its account of itself. A refused request gets no
//! command, so nothing can be sent for it; the session asks the policy before it touches
//! the transport. The output is CONSTRUCTED (see `tests/common/mod.rs`).

mod common;

use common::*;

use mikrotik_gate::{
    Access, Branch, Decision, Menu, Operation, Output, OutputEnd, Policy, PolicyError, Request,
};

/// The floor menus FILTER §4.2 lists by path.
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
fn the_open_policy_is_read_only_too() {
    assert_eq!(
        Policy::all_free(Access::ReadWrite),
        Err(PolicyError::AccessNotImplemented(Access::ReadWrite))
    );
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
         allows operations: every operation the catalogue gives each menu\n\
         shows secrets: in every menu\n"
    );
}

#[test]
fn any_access_level_but_read_only_is_not_implemented() {
    assert_eq!(
        Policy::builder(Access::ReadWrite)
            .allow(Menu::SystemIdentity)
            .build(),
        Err(PolicyError::AccessNotImplemented(Access::ReadWrite))
    );
    // The access level is refused before the menus are looked at, a floor menu among them.
    assert_eq!(
        Policy::builder(Access::ReadWrite).allow(Menu::User).build(),
        Err(PolicyError::AccessNotImplemented(Access::ReadWrite))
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
            Menu::SystemHistory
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

/// The open policy allows every operation the catalogue gives, and no other.
#[test]
fn the_open_policy_gives_statistics() {
    let policy = Policy::all_free(Access::ReadOnly).unwrap();
    assert_eq!(
        policy.operations(Menu::Interface),
        [Operation::List, Operation::Stats]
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

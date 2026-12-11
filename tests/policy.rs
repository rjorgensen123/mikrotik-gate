// SPDX-License-Identifier: MIT OR Apache-2.0
//! The policy: the access level, default-deny, the floor no policy can open, secrets
//! shown per single menu, and the policy's account of itself.

use mikrotik_gate::{
    Access, Branch, Decision, Menu, MenuClass, MockTransport, Policy, PolicyError,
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
fn the_catalogue_holds_every_floor_menu_of_the_filter() {
    let paths: Vec<&str> = floor_menus().iter().map(|m| m.path()).collect();
    assert_eq!(paths, FLOOR);
    for menu in floor_menus() {
        assert!(matches!(menu.class(), MenuClass::Floor(reason) if !reason.is_empty()));
        assert_eq!(menu.command(), None);
    }
    for path in [
        "/system/identity",
        "/system/routerboard",
        "/system/resource",
        "/interface",
        "/interface/ethernet",
        "/interface/bonding",
        "/ip/address",
        "/ipv6/address",
    ] {
        let menu = Menu::ALL.iter().find(|m| m.path() == path).unwrap();
        assert_eq!(menu.class(), MenuClass::Allowable);
    }
    assert_eq!(Menu::SystemRouterboard.may_be_absent(), Some("routerboard"));
    assert_eq!(Menu::Ipv6Address.may_be_absent(), Some("ipv6"));
    let absent: Vec<Menu> = Menu::ALL
        .iter()
        .copied()
        .filter(|m| m.may_be_absent().is_some())
        .collect();
    assert_eq!(absent, [Menu::SystemRouterboard, Menu::Ipv6Address]);
}

#[test]
fn a_policy_that_names_a_floor_menu_fails_to_build() {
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
}

/// Every policy the public surface can build from these pieces refuses every floor
/// menu by the floor.
#[test]
fn no_policy_the_surface_can_build_opens_the_floor() {
    let mut policies = vec![Policy::deny_all()];
    let mut everything = Policy::builder(Access::ReadOnly);
    for menu in allowable_menus() {
        everything = everything.allow(menu).show_secrets(menu);
        policies.push(
            Policy::builder(Access::ReadOnly)
                .allow(menu)
                .build()
                .unwrap(),
        );
    }
    for branch in Branch::ALL {
        everything = everything.allow_branch(*branch);
        policies.push(
            Policy::builder(Access::ReadOnly)
                .allow_branch(*branch)
                .build()
                .unwrap(),
        );
    }
    policies.push(everything.build().unwrap());
    for policy in &policies {
        for menu in floor_menus() {
            assert_eq!(policy.decide(menu), Decision::RefusedByFloor, "{menu}");
            assert!(!policy.allows(menu));
        }
    }
}

#[test]
fn any_access_level_but_read_only_is_not_implemented() {
    let (_mock, sent) = MockTransport::recording(Vec::new());
    let built = Policy::builder(Access::ReadWrite)
        .allow(Menu::SystemIdentity)
        .build();
    assert_eq!(
        built,
        Err(PolicyError::AccessNotImplemented(Access::ReadWrite))
    );
    let text = built.unwrap_err().to_string();
    assert!(text.contains("read-write is not implemented"), "{text}");
    // There is no policy, so no session can be opened, and nothing was sent.
    assert!(sent.lock().unwrap().is_empty());
}

#[test]
fn an_empty_policy_allows_nothing() {
    let policy = Policy::deny_all();
    assert_eq!(policy.access(), Access::ReadOnly);
    assert!(policy.allowed().is_empty());
    for menu in allowable_menus() {
        assert_eq!(policy.decide(menu), Decision::NotAllowed);
    }
    assert!(policy.describe().contains("allows: nothing"));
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
    // A menu allowed through a branch can have its secrets shown, alone.
    let policy = Policy::builder(Access::ReadOnly)
        .allow_branch(Branch::Interface)
        .show_secrets(Menu::InterfaceBonding)
        .build()
        .unwrap();
    assert_eq!(
        policy.decide(Menu::Interface),
        Decision::Send {
            show_secrets: false
        }
    );
    assert_eq!(policy.secrets_shown(), [Menu::InterfaceBonding]);
}

#[test]
fn a_branch_with_floor_menus_is_accepted_and_says_what_it_does_not_cover() {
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
            Menu::SystemNtpKey
        ]
    );
    let text = policy.describe();
    assert!(text.contains("allows branch: /system"));
    for floor in ["/system/backup", "/system/script", "/system/scheduler"] {
        assert!(
            text.contains(&format!("not covered, under the floor: {floor}")),
            "{text}"
        );
    }
}

#[test]
fn the_policy_reads_back() {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::IpAddress)
        .allow(Menu::IpAddress)
        .allow_branch(Branch::Ipv6)
        .build()
        .unwrap();
    assert_eq!(policy.menus(), [Menu::IpAddress]);
    assert_eq!(policy.branches(), [Branch::Ipv6]);
    assert!(policy.secrets_shown().is_empty());
    assert_eq!(policy.allowed(), [Menu::IpAddress, Menu::Ipv6Address]);
    let text = policy.describe();
    assert!(text.starts_with("access: read-only\n"));
    assert!(text.contains("allows menu: /ip/address"));
    assert!(text.contains("shows secrets: in no menu"));
}

// SPDX-License-Identifier: MIT OR Apache-2.0
//! The policy: default-deny, the floor no policy opens, read-only as the only access
//! level, secrets shown per single allowed menu, and its account of itself. A refused
//! request gets no command, so nothing can be sent for it; the session asks the policy
//! before it touches the transport.

use mikrotik_gate::{Access, Branch, Decision, Menu, Policy, PolicyError, Request};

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
fn no_policy_the_surface_can_build_opens_the_floor() {
    let paths: Vec<&str> = floor_menus().iter().map(|m| m.path()).collect();
    assert_eq!(paths, FLOOR);
    for menu in floor_menus() {
        assert_eq!(menu.command(), None);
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

#[test]
fn any_access_level_but_read_only_is_not_implemented() {
    let built = Policy::builder(Access::ReadWrite)
        .allow(Menu::SystemIdentity)
        .build();
    assert_eq!(
        built,
        Err(PolicyError::AccessNotImplemented(Access::ReadWrite))
    );
    let text = built.unwrap_err().to_string();
    assert!(text.contains("read-write is not implemented"), "{text}");
    // The access level is refused before the menus are looked at, a floor menu among them.
    assert_eq!(
        Policy::builder(Access::ReadWrite).allow(Menu::User).build(),
        Err(PolicyError::AccessNotImplemented(Access::ReadWrite))
    );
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
            Menu::SystemLicense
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

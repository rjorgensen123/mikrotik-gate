// SPDX-License-Identifier: MIT OR Apache-2.0
//! The safe values: where the crate chooses for the consumer it chooses the safe value, a
//! value is refused just outside its range and taken at its ends, and the crate widens
//! nothing on its own. The output is CONSTRUCTED (see `tests/common/mod.rs`).

mod common;

use std::time::Duration;

use common::*;
use mikrotik_gate::{
    BandwidthDirection, BandwidthDuration, BandwidthProtocol, Count, Decision, DiagnosticDuration,
    Menu, Named, Policy, Timeouts,
};

/// The time limits by default are those `docs/API.md` gives: 30 seconds to connect, 60 per
/// request, five minutes for the session and as the ceiling.
#[test]
fn the_time_limits_by_default_are_the_documented_values() {
    let timeouts = Timeouts::default();
    assert_eq!(timeouts.connect, Duration::from_secs(30));
    assert_eq!(timeouts.per_request, Duration::from_secs(60));
    assert_eq!(timeouts.total, Duration::from_secs(300));
    assert_eq!(timeouts.max_total, Duration::from_secs(300));
    assert!(timeouts.validate().is_ok());
}

/// The diagnostics choose the safe values by default: 10 seconds for a diagnostic and for a
/// bandwidth test, and a bandwidth test over TCP in which the device receives.
#[test]
fn the_diagnostics_choose_the_safe_values_by_default() {
    assert_eq!(DiagnosticDuration::default().get(), Duration::from_secs(10));
    assert_eq!(BandwidthDuration::default().get(), Duration::from_secs(10));
    assert_eq!(BandwidthProtocol::default(), BandwidthProtocol::Tcp);
    assert_eq!(BandwidthDirection::default(), BandwidthDirection::Receive);
}

/// A count is taken at 1 and at 100; a diagnostic's duration at one second and at 60, a
/// bandwidth test's at one second and at 30, each refused just below and just above;
/// `connect` and `per_request` at one second and at `MAX_CEILING`, and refused just below and
/// just above; `total` at one second and at `max_total`, and refused just below; `connect`
/// equal to `total` is taken.
#[test]
fn each_bound_takes_its_ends_and_refuses_just_outside() {
    for value in [1, 100] {
        assert!(Count::new(value).is_ok(), "count {value}");
    }
    let tick = Duration::from_millis(1);
    for (max, diagnostic) in [(60, true), (30, false)] {
        let max = Duration::from_secs(max);
        for (value, valid) in [
            (Duration::from_secs(1), true),
            (max, true),
            (Duration::from_secs(1) - tick, false),
            (max + tick, false),
        ] {
            let made = if diagnostic {
                DiagnosticDuration::new(value).is_ok()
            } else {
                BandwidthDuration::new(value).is_ok()
            };
            assert_eq!(made, valid, "duration {value:?}, up to {max:?}");
        }
    }
    let widest = Timeouts {
        total: Timeouts::MAX_CEILING,
        max_total: Timeouts::MAX_CEILING,
        ..Timeouts::default()
    };
    let just_below = Duration::from_secs(1) - Duration::from_millis(1);
    let just_above = Timeouts::MAX_CEILING + Duration::from_millis(1);
    for (value, valid) in [
        (Duration::from_secs(1), true),
        (Timeouts::MAX_CEILING, true),
        (just_below, false),
        (just_above, false),
    ] {
        let connect = Timeouts {
            connect: value,
            ..widest
        };
        assert_eq!(connect.validate().is_ok(), valid, "connect {value:?}");
        let per_request = Timeouts {
            per_request: value,
            ..widest
        };
        assert_eq!(
            per_request.validate().is_ok(),
            valid,
            "per_request {value:?}"
        );
    }
    for (total, valid) in [
        (Duration::from_secs(1), true),
        (Timeouts::default().max_total, true),
        (just_below, false),
    ] {
        let timeouts = Timeouts {
            connect: Duration::from_secs(1),
            total,
            ..Timeouts::default()
        };
        assert_eq!(timeouts.validate().is_ok(), valid, "total {total:?}");
    }
    let even = Timeouts {
        connect: Duration::from_secs(300),
        ..Timeouts::default()
    };
    assert!(even.validate().is_ok());
}

/// No named filter widens anything: none is the open policy, none allows a floor menu, and
/// none shows a secret — a secret of a menu it allows is redacted.
#[test]
fn no_named_filter_opens_the_floor_or_shows_a_secret() {
    for named in [
        Named::Configuration,
        Named::Status,
        Named::Diagnostics,
        Named::Actions,
        Named::Writing,
    ] {
        let policy = Policy::named(named).build().unwrap();
        assert!(!policy.is_all_free(), "{named}");
        assert!(policy.secrets_shown().is_empty(), "{named}");
        for menu in Menu::ALL.iter().copied() {
            match policy.decide(menu) {
                Decision::Send { show_secrets } => {
                    assert!(!menu.is_floor(), "{named} allows {menu}");
                    assert!(!show_secrets, "{named} shows the secrets of {menu}");
                }
                Decision::RefusedByFloor => assert!(menu.is_floor(), "{named}: {menu}"),
                _ => assert!(!menu.is_floor(), "{named}: {menu}"),
            }
        }
    }
    let policy = Policy::named(Named::Configuration).build().unwrap();
    assert!(policy.allows(Menu::Radius));
    let reply = read(&policy, Menu::Radius, out(RADIUS)).unwrap();
    let record = &reply.records().unwrap().records()[0];
    assert!(record.field("secret").unwrap().value().is_redacted());
}

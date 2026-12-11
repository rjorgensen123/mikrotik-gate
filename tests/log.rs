// SPDX-License-Identifier: MIT OR Apache-2.0
//! The log: the crate's events reach a subscriber the consumer attaches, and none carries
//! a secret or device text the parser did not accept. One test in a file of its own,
//! with a global subscriber, so no other test's thread can race it for the callsites.
//! The replies are CONSTRUCTED (see `tests/common/mod.rs`).

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use mikrotik_gate::{Access, Menu, Policy};

/// A subscriber that keeps every event's fields as text.
struct Capture(Arc<Mutex<Vec<String>>>);

struct Fields(String);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={:?} ", field.name(), value));
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = Fields(String::new());
        event.record(&mut fields);
        self.0.lock().unwrap().push(fields.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test]
async fn no_log_event_carries_a_secret_or_device_text() {
    let events = Arc::new(Mutex::new(Vec::new()));
    tracing::subscriber::set_global_default(Capture(Arc::clone(&events))).unwrap();
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::Radius)
        .show_secrets(Menu::Radius)
        .build()
        .unwrap();
    let (mut session, _) = open(
        V7_HAP_RESOURCE,
        vec![out(RADIUS), out("garbage-in-the-output\r\n")],
        policy,
    )
    .await;
    session.read(Menu::Radius).await.unwrap();
    assert!(session.read(Menu::Radius).await.is_err());
    assert!(session.read(Menu::User).await.is_err());

    let events = events.lock().unwrap();
    for expected in ["session_open", "request_sent", "request_refused"] {
        assert!(
            events.iter().any(|e| e.contains(expected)),
            "no {expected} event in {events:?}"
        );
    }
    for event in events.iter() {
        assert!(
            !event.contains("s3cr3t") && !event.contains("garbage"),
            "{event}"
        );
    }
}

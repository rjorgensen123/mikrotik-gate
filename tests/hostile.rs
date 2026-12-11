// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hostile replies (SPEC §10.1): each gives an error, never a reply, and no error carries
//! the text the parser did not accept. Every reply here is CONSTRUCTED, and carries the
//! marker `HOSTILE` in the part that must not come back.

mod common;

use std::time::Duration;

use common::*;
use mikrotik_gate::{Access, GateError, MAX_OUTPUT_BYTES, Menu, Output, OutputEnd, Policy};

const MARK: &str = "HOSTILE";

fn policy() -> Policy {
    Policy::builder(Access::ReadOnly)
        .allow(Menu::Interface)
        .allow(Menu::SystemIdentity)
        .allow(Menu::SystemRouterboard)
        .build()
        .unwrap()
}

/// Read `menu` with `output` as the device's answer, and return the error.
async fn read_error(menu: Menu, output: Output) -> GateError {
    let (mut session, _) = open(V7_HAP_RESOURCE, vec![output], policy()).await;
    match session.read(menu).await {
        Err(e) => {
            let shown = format!("{e} {e:?}");
            assert!(
                !shown.contains(MARK),
                "the error carries unparsed text: {shown}"
            );
            e
        }
        Ok(reply) => panic!("a hostile reply gave a reply: {reply:?}"),
    }
}

#[tokio::test]
async fn malformed_list_output_is_a_protocol_error() {
    let cases = [
        // Truncated: the record does not end.
        " 0  R name=\"ether1\" HOSTILE=\"cut",
        // A quote that does not close on its line: a value wrapped inside its quotes.
        " 0  R name=\"ether1 HOSTILE\r\n       rest\"\r\n",
        // An escape the form does not define.
        " 0  R name=\"a\\qHOSTILE\"\r\n",
        // A terminal escape sequence.
        " 0  R name=\"\x1b[31mHOSTILE\"\r\n",
        // A bare line break inside a value.
        " 0  R name=\"a\rHOSTILE\"\r\n",
        // A line that is no part of the form.
        "Welcome to RouterOS HOSTILE\r\n",
        // A record number out of order.
        " 0  R name=\"ether1\"\r\n 5  R name=\"HOSTILE\"\r\n",
        // The same field twice.
        " 0  R name=\"ether1\" name=\"HOSTILE\"\r\n",
        // A quote in an unquoted value.
        " 0  R name=eth\"HOSTILE\r\n",
        // Something in the flag column that is not a flag.
        " 0  R! name=\"HOSTILE\"\r\n",
        // Non-ASCII in the flag column.
        " 0  \u{e9} name=\"HOSTILE\"\r\n",
        // A word with no `=` after a quoted value.
        " 0  R name=\"ether1\" HOSTILE\r\n",
        // A Flags line that is not a legend.
        "Flags: HOSTILE\r\n",
        // Two commands' worth of output run together, or an echo of the prompt.
        "[admin@MikroTik] > HOSTILE\r\n",
    ];
    for case in cases {
        match read_error(Menu::Interface, out(case)).await {
            GateError::Protocol(e) => assert_eq!(e.menu, Some(Menu::Interface)),
            other => panic!("{case:?}: expected a protocol error, got {other}"),
        }
    }
}

#[tokio::test]
async fn malformed_properties_output_is_a_protocol_error() {
    for case in [
        "  name: router\r\n    wrapped HOSTILE\r\n",
        "  name: router\r\n  name: HOSTILE\r\n",
        "  name:HOSTILE\r\n",
        "  name: router\x1b[0mHOSTILE\r\n",
        "",
    ] {
        match read_error(Menu::SystemIdentity, out(case)).await {
            GateError::Protocol(_) => {}
            other => panic!("{case:?}: expected a protocol error, got {other}"),
        }
    }
}

#[tokio::test]
async fn a_bad_command_for_another_word_is_never_absent() {
    for case in [
        "bad command name ipv6 (line 1 column 2)\r\n",
        "bad command name system (line 1 column 2)\r\n",
        "syntax error (line 1 column 9)\r\n",
    ] {
        match read_error(Menu::SystemRouterboard, out(case)).await {
            GateError::Device(e) => assert_eq!(e.message, case.trim_end()),
            other => panic!("{case:?}: expected a device error, got {other}"),
        }
    }
    // The right word with more after it is not the error form at all.
    match read_error(
        Menu::SystemRouterboard,
        out("bad command name routerboard\r\nHOSTILE\r\n"),
    )
    .await
    {
        GateError::Protocol(_) => {}
        other => panic!("expected a protocol error, got {other}"),
    }
}

#[tokio::test]
async fn output_past_the_bound_is_refused_and_dropped() {
    let mut big = b" 0  R name=\"".to_vec();
    big.extend(std::iter::repeat_n(b'x', MAX_OUTPUT_BYTES));
    big.extend_from_slice(b"HOSTILE\"\r\n");
    match read_error(Menu::Interface, Output::stdout(big)).await {
        GateError::Protocol(e) => {
            assert!(e.records.is_empty());
            assert!(e.dropped.unwrap().len > MAX_OUTPUT_BYTES);
        }
        other => panic!("expected a protocol error, got {other}"),
    }
    let overflow = Output::new(
        b" 0  R name=\"HOSTILE".to_vec(),
        Vec::new(),
        None,
        OutputEnd::Overflow { dropped: 10 },
    );
    assert!(matches!(
        read_error(Menu::Interface, overflow).await,
        GateError::Protocol(_)
    ));
}

#[tokio::test]
async fn standard_error_is_read_only_in_a_recognised_form() {
    let both = Output::new(
        b" 0  R name=\"ether1\"\r\n".to_vec(),
        b"HOSTILE".to_vec(),
        Some(0),
        OutputEnd::Complete,
    );
    assert!(matches!(
        read_error(Menu::Interface, both).await,
        GateError::Protocol(_)
    ));
    let stderr = Output::new(
        Vec::new(),
        b"HOSTILE\r\n".to_vec(),
        Some(1),
        OutputEnd::Complete,
    );
    assert!(matches!(
        read_error(Menu::Interface, stderr).await,
        GateError::Protocol(_)
    ));
    // The absent form on standard error is read as it is on standard output.
    let (mut session, _) = open(
        V7_HAP_RESOURCE,
        vec![Output::new(
            Vec::new(),
            NO_ROUTERBOARD.as_bytes().to_vec(),
            Some(1),
            OutputEnd::Complete,
        )],
        policy(),
    )
    .await;
    assert!(
        session
            .read(Menu::SystemRouterboard)
            .await
            .unwrap()
            .is_absent()
    );
}

#[tokio::test]
async fn a_timeout_carries_only_complete_records() {
    let partial = " 0  R name=\"ether1\"\r\n 1  R name=\"ether2\"\r\n 2  R name=\"HOSTILE";
    let output = Output::new(
        partial.as_bytes().to_vec(),
        Vec::new(),
        None,
        OutputEnd::TimedOut {
            op: "request",
            limit: Duration::from_secs(60),
        },
    );
    match read_error(Menu::Interface, output).await {
        GateError::Timeout(e) => {
            // The third record had begun, so the first two are complete.
            assert_eq!(e.records.len(), 2);
            assert_eq!(e.records[1].text("name"), Some("ether2"));
            let dropped = e.dropped.unwrap();
            assert_eq!(dropped.at + dropped.len, partial.len());
        }
        other => panic!("expected a timeout, got {other}"),
    }
}

#[tokio::test]
async fn records_before_a_failure_come_with_the_error() {
    let case = " 0  R name=\"ether1\"\r\n 1  R name=\"ether2\"\r\n 2  R name=\"HOSTILE\r\n";
    match read_error(Menu::Interface, out(case)).await {
        GateError::Protocol(e) => {
            assert_eq!(e.records.len(), 2);
            assert_eq!(e.dropped.unwrap().at, case.find(" 2").unwrap());
        }
        other => panic!("expected a protocol error, got {other}"),
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0
//! The diagnostics beyond `ping` and `wol`: the command each sends, the checked values it is
//! made from, and its output read as the session reads it — the policy's authorization, then
//! `Authorized::read`. The outputs are the examples of MikroTik's manual, with documentation
//! addresses in place of the manual's own, each padded so that every run of text overlaps the
//! same column name as in the manual; and CONSTRUCTED outputs built from them, marked so.

use std::time::Duration;

use mikrotik_gate::{
    Address, AddressRange, BandwidthDirection, BandwidthDuration, BandwidthProtocol, Count,
    DiagnosticDuration, GateError, Named, Output, OutputEnd, Policy, Record, Reply, Request,
    Target, Url,
};

/// `text`, on standard output with exit status 0, read as the answer to `request` under the
/// diagnostics named filter.
fn read(request: Request, text: &str) -> Result<Reply, GateError> {
    let policy = Policy::named(Named::Diagnostics).build().unwrap();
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

/// The command `request` sends, under the diagnostics named filter.
fn command(request: Request) -> String {
    let policy = Policy::named(Named::Diagnostics).build().unwrap();
    policy
        .authorize(request)
        .unwrap()
        .command()
        .as_str()
        .to_string()
}

/// A record's fields as `name=value`, joined by `, `.
fn as_text(record: &Record) -> String {
    record
        .fields()
        .iter()
        .map(|field| format!("{}={}", field.name(), field.value()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The rows of `reply` as text, after checking that the catalogue knows every field.
fn rows(reply: &Reply) -> Vec<String> {
    let records = reply.records().expect("records, not absent");
    assert!(records.unknown_fields().is_empty(), "{records:?}");
    records.records().iter().map(as_text).collect()
}

fn traceroute() -> Request {
    Request::traceroute(
        Address::new("198.51.100.10").unwrap(),
        Count::new(3).unwrap(),
    )
}

fn torch() -> Request {
    Request::torch(
        Target::new("bridge").unwrap(),
        DiagnosticDuration::default(),
    )
}

fn bandwidth_test() -> Request {
    Request::bandwidth_test(
        Address::new("192.0.2.2").unwrap(),
        BandwidthDuration::default(),
        BandwidthProtocol::default(),
        BandwidthDirection::default(),
    )
}

fn fetch() -> Request {
    Request::fetch(
        Url::new("https://example.com/state.txt").unwrap(),
        DiagnosticDuration::default(),
        true,
    )
}

/// Each diagnostic sends its command under `/tool`, its checked values where it puts them;
/// `fetch` checks an `https` certificate unless told not to, and says nothing of it for `http`.
#[test]
fn each_diagnostic_sends_its_command() {
    let seconds = |n| DiagnosticDuration::new(Duration::from_secs(n)).unwrap();
    for (request, expected) in [
        (traceroute(), "/tool traceroute \"198.51.100.10\" count=3"),
        (torch(), "/tool torch interface=\"bridge\" duration=10s"),
        (
            Request::ip_scan(
                Target::new("bridge").unwrap(),
                AddressRange::new("192.0.2.0/24").unwrap(),
                seconds(30),
            ),
            "/tool ip-scan interface=\"bridge\" address-range=192.0.2.0/24 duration=30s",
        ),
        (
            Request::mac_scan(Target::new("ether2").unwrap(), seconds(8)),
            "/tool mac-scan interface=\"ether2\" duration=8s",
        ),
        (
            bandwidth_test(),
            "/tool bandwidth-test address=192.0.2.2 duration=10s protocol=tcp direction=receive",
        ),
        (
            Request::bandwidth_test(
                Address::new("192.0.2.2").unwrap(),
                BandwidthDuration::new(Duration::from_secs(30)).unwrap(),
                BandwidthProtocol::Udp,
                BandwidthDirection::Both,
            ),
            "/tool bandwidth-test address=192.0.2.2 duration=30s protocol=udp direction=both",
        ),
        (
            fetch(),
            "/tool fetch url=\"https://example.com/state.txt\" output=user idle-timeout=10s \
             check-certificate=yes",
        ),
        (
            Request::fetch(
                Url::new("https://example.com/state.txt").unwrap(),
                seconds(5),
                false,
            ),
            "/tool fetch url=\"https://example.com/state.txt\" output=user idle-timeout=5s \
             check-certificate=no",
        ),
        (
            Request::fetch(
                Url::new("http://192.0.2.10/state.txt").unwrap(),
                seconds(5),
                true,
            ),
            "/tool fetch url=\"http://192.0.2.10/state.txt\" output=user idle-timeout=5s",
        ),
    ] {
        assert_eq!(command(request), expected);
    }
}

/// An address range is two IPv4 addresses joined by `-`, the first not above the last, or an
/// IPv4 address with a prefix length of 0 to 32; anything else is refused.
#[test]
fn an_address_range_is_two_addresses_or_a_prefix() {
    for value in ["192.0.2.1-192.0.2.254", "192.0.2.0/24"] {
        assert!(AddressRange::new(value).is_ok(), "{value:?}");
    }
    for value in [
        "192.0.2.50",
        "192.0.2.0/33",
        "2001:db8::/32",
        "192.0.2.1 - 192.0.2.9",
        "192.0.2.9-192.0.2.1",
    ] {
        assert!(AddressRange::new(value).is_err(), "{value:?}");
    }
}

/// A URL is `http://` or `https://`, a host with an optional port, and a path of the narrow
/// set; a query, a user name and password, a `%` escape or another scheme is refused.
#[test]
fn a_url_is_http_or_https_with_a_narrow_path() {
    for value in [
        "http://192.0.2.10/state.txt",
        "https://[2001:db8::10]:8443/a/b-c_d.~txt",
    ] {
        assert!(Url::new(value).is_ok(), "{value:?}");
    }
    for value in [
        "https://example.com/state?x=1",
        "https://user:password@example.com/",
        "https://example.com/a%20b",
        "ftp://example.com/file",
    ] {
        assert!(Url::new(value).is_err(), "{value:?}");
    }
}

/// FROM THE MANUAL, [Traceroute]: a trace of three hops, and a trace a router answers with an
/// error, read in the table form: `#` first, a `STATUS` column, and the empty row of the hop
/// the probes did not reach.
///
/// [Traceroute]: https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/traceroute/
#[test]
fn the_manual_traceroute_examples_read_as_hops() {
    let three = concat!(
        "Columns: ADDRESS, LOSS, SENT, LAST, AVG, BEST, WORST, STD-DEV\n",
        "#  ADDRESS        LOSS  SENT  LAST   AVG  BEST  WORST  STD-DEV\n",
        "0  203.0.113.1    0%       3  0.3ms  0.4  0.3   0.4          0\n",
        "1  203.0.113.6    0%       3  0.4ms  0.4  0.4   0.4          0\n",
        "2  198.51.100.10  0%       3  0.5ms  0.5  0.5   0.5          0\n",
    );
    assert_eq!(
        rows(&read(traceroute(), three).unwrap()),
        [
            "#=0, ADDRESS=203.0.113.1, LOSS=0%, SENT=3, LAST=0.3ms, AVG=0.4, BEST=0.3, WORST=0.4, STD-DEV=0",
            "#=1, ADDRESS=203.0.113.6, LOSS=0%, SENT=3, LAST=0.4ms, AVG=0.4, BEST=0.4, WORST=0.4, STD-DEV=0",
            "#=2, ADDRESS=198.51.100.10, LOSS=0%, SENT=3, LAST=0.5ms, AVG=0.5, BEST=0.5, WORST=0.5, STD-DEV=0",
        ]
    );
    assert_eq!(
        rows(&read(traceroute(), REJECTED).unwrap()),
        [
            "#=0, ADDRESS=203.0.113.1, LOSS=0%, SENT=1, LAST=0.4ms, AVG=0.4, BEST=0.4, WORST=0.4, STD-DEV=0",
            "#=1, ADDRESS=203.0.113.1, LOSS=0%, SENT=1, LAST=0.3ms, AVG=0.3, BEST=0.3, WORST=0.3, STD-DEV=0, STATUS=host unreachable from 203.0.113.1",
            "#=2, LOSS=0%, SENT=0, LAST=0ms",
        ]
    );
}

/// The manual's trace a router answers with an error, with a `STATUS` column.
const REJECTED: &str = concat!(
    "Columns: ADDRESS, LOSS, SENT, LAST, AVG, BEST, WORST, STD-DEV, STATUS\n",
    "#  ADDRESS      LOSS  SENT  LAST   AVG  BEST  WORST  STD-DEV  STATUS\n",
    "0  203.0.113.1  0%       1  0.4ms  0.4  0.4   0.4          0\n",
    "1  203.0.113.1  0%       1  0.3ms  0.3  0.3   0.3          0  host unreachable from 203.0.113.1\n",
    "2               0%       0  0ms\n",
);

/// FROM THE MANUAL, [Torch]: two headers — with the port columns, whose values hold a space,
/// and with `VLAN-ID` first —, each read by its own `Columns:` line and header.
///
/// [Torch]: https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/torch/
#[test]
fn the_manual_torch_examples_read_as_flows() {
    let ports = concat!(
        "Columns: MAC-PROTOCOL, IP-PROTOCOL, DSCP, SRC-ADDRESS, SRC-PORT, DST-ADDRESS, DST-PORT, TX, RX, TX-PACKETS, RX-PACKETS\n",
        "MAC-PROTOCOL  IP-PROTOCOL  DSCP  SRC-ADDRESS    SRC-PORT  DST-ADDRESS   DST-PORT        TX         RX         TX-PACKETS  RX-PACKETS\n",
        "ip            icmp            0  192.0.2.21               192.0.2.1                     197.3kbps  197.3kbps          48          48\n",
        "ip            tcp             0  192.0.2.20        58910  192.0.2.1     2000 (btserv)   1152bps    1152bps             2           2\n",
        "ip            udp             0  192.0.2.20         2257  192.0.2.1     2001 (glimpse)  2.0Mbps    0bps              172           0\n",
    );
    assert_eq!(
        rows(&read(torch(), ports).unwrap()),
        [
            "MAC-PROTOCOL=ip, IP-PROTOCOL=icmp, DSCP=0, SRC-ADDRESS=192.0.2.21, DST-ADDRESS=192.0.2.1, TX=197.3kbps, RX=197.3kbps, TX-PACKETS=48, RX-PACKETS=48",
            "MAC-PROTOCOL=ip, IP-PROTOCOL=tcp, DSCP=0, SRC-ADDRESS=192.0.2.20, SRC-PORT=58910, DST-ADDRESS=192.0.2.1, DST-PORT=2000 (btserv), TX=1152bps, RX=1152bps, TX-PACKETS=2, RX-PACKETS=2",
            "MAC-PROTOCOL=ip, IP-PROTOCOL=udp, DSCP=0, SRC-ADDRESS=192.0.2.20, SRC-PORT=2257, DST-ADDRESS=192.0.2.1, DST-PORT=2001 (glimpse), TX=2.0Mbps, RX=0bps, TX-PACKETS=172, RX-PACKETS=0",
        ]
    );
    let vlan = concat!(
        "Columns: VLAN-ID, MAC-PROTOCOL, IP-PROTOCOL, DSCP, SRC-ADDRESS, DST-ADDRESS, TX, RX, TX-PACKETS, RX-PACKETS\n",
        "VLAN-ID  MAC-PROTOCOL  IP-PROTOCOL  DSCP  SRC-ADDRESS   DST-ADDRESS   TX         RX         TX-PACKETS  RX-PACKETS\n",
        "     99  ip            icmp           46  198.51.100.1  198.51.100.2  237.3kbps  235.7kbps          48          48\n",
        "         ip            icmp            0  203.0.113.1   203.0.113.2   120.5kbps  120.5kbps          48          48\n",
    );
    assert_eq!(
        rows(&read(torch(), vlan).unwrap()),
        [
            "VLAN-ID=99, MAC-PROTOCOL=ip, IP-PROTOCOL=icmp, DSCP=46, SRC-ADDRESS=198.51.100.1, DST-ADDRESS=198.51.100.2, TX=237.3kbps, RX=235.7kbps, TX-PACKETS=48, RX-PACKETS=48",
            "MAC-PROTOCOL=ip, IP-PROTOCOL=icmp, DSCP=0, SRC-ADDRESS=203.0.113.1, DST-ADDRESS=203.0.113.2, TX=120.5kbps, RX=120.5kbps, TX-PACKETS=48, RX-PACKETS=48",
        ]
    );
}

/// FROM THE MANUAL, [IP Scan] and [MAC server]: a scan of a subnet and a scan for MikroTik
/// neighbours, each a host or a device per row.
///
/// [IP Scan]: https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/ip-scan/
/// [MAC server]: https://manual.mikrotik.com/docs/management-tools/mac-server/
#[test]
fn the_manual_scan_examples_read_as_hosts() {
    let ip_scan = concat!(
        "Columns: ADDRESS, MAC-ADDRESS, TIME, DNS, SNMP\n",
        "ADDRESS        MAC-ADDRESS        TIME  DNS                  SNMP\n",
        "192.0.2.1                         1ms\n",
        "192.0.2.20     00:00:5E:00:53:16  1ms   printer.example.     Test2\n",
        "192.0.2.21     00:00:5E:00:53:34  1ms\n",
    );
    let request = Request::ip_scan(
        Target::new("bridge").unwrap(),
        AddressRange::new("192.0.2.0/24").unwrap(),
        DiagnosticDuration::default(),
    );
    assert_eq!(
        rows(&read(request, ip_scan).unwrap()),
        [
            "ADDRESS=192.0.2.1, TIME=1ms",
            "ADDRESS=192.0.2.20, MAC-ADDRESS=00:00:5E:00:53:16, TIME=1ms, DNS=printer.example., SNMP=Test2",
            "ADDRESS=192.0.2.21, MAC-ADDRESS=00:00:5E:00:53:34, TIME=1ms",
        ]
    );
    let mac_scan = concat!(
        "Columns: MAC-ADDRESS, ADDRESS, AGE\n",
        "MAC-ADDRESS        ADDRESS      AGE\n",
        "00:00:5E:00:53:B6  203.0.113.1   17\n",
    );
    let request = Request::mac_scan(
        Target::new("ether2").unwrap(),
        DiagnosticDuration::default(),
    );
    assert_eq!(
        rows(&read(request, mac_scan).unwrap()),
        ["MAC-ADDRESS=00:00:5E:00:53:B6, ADDRESS=203.0.113.1, AGE=17"]
    );
}

/// The manual's test of a link in both directions, [Bandwidth test], as the device ends it.
///
/// [Bandwidth test]: https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/bandwidth-test/
const BANDWIDTH_DONE: &str = concat!(
    "                status: done testing\r\n",
    "              duration: 11s\r\n",
    "            tx-current: 50.3Mbps\r\n",
    "  tx-10-second-average: 49.9Mbps\r\n",
    "      tx-total-average: 49.9Mbps\r\n",
    "            rx-current: 51.3Mbps\r\n",
    "  rx-10-second-average: 49.8Mbps\r\n",
    "      rx-total-average: 49.8Mbps\r\n",
    "           random-data: no\r\n",
    "             direction: both\r\n",
    "      connection-count: 20\r\n",
    "        local-cpu-load: 9%\r\n",
    "       remote-cpu-load: 0%\r\n",
);

/// The record the manual's bandwidth test reads as.
const BANDWIDTH_RECORD: &str = "status=done testing, duration=11s, tx-current=50.3Mbps, \
     tx-10-second-average=49.9Mbps, tx-total-average=49.9Mbps, rx-current=51.3Mbps, \
     rx-10-second-average=49.8Mbps, rx-total-average=49.8Mbps, random-data=no, direction=both, \
     connection-count=20, local-cpu-load=9%, remote-cpu-load=0%";

/// FROM THE MANUAL: the bandwidth test reads in the properties form as one record.
#[test]
fn the_manual_bandwidth_test_example_reads_as_one_record() {
    assert_eq!(
        rows(&read(bandwidth_test(), BANDWIDTH_DONE).unwrap()),
        [BANDWIDTH_RECORD]
    );
}

/// CONSTRUCTED from the manual's examples: a trace redrawn after a first round with no
/// `STATUS` column, and a bandwidth test redrawn while it connects and runs, each read as its
/// last frame.
#[test]
fn a_redrawn_output_reads_as_its_last_frame() {
    let first = concat!(
        "Columns: ADDRESS, LOSS, SENT, LAST, AVG, BEST, WORST, STD-DEV\n",
        "#  ADDRESS      LOSS  SENT  LAST   AVG  BEST  WORST  STD-DEV\n",
        "0  203.0.113.1  0%       1  0.4ms  0.4  0.4   0.4          0\n",
    );
    let trace = read(traceroute(), &format!("{first}{REJECTED}")).unwrap();
    assert_eq!(rows(&trace), rows(&read(traceroute(), REJECTED).unwrap()));
    let running = concat!(
        "  status: connecting\r\n",
        "      status: running\r\n",
        "    duration: 1s\r\n",
        "  tx-current: 48.1Mbps\r\n",
    );
    let test = read(bandwidth_test(), &format!("{running}{BANDWIDTH_DONE}")).unwrap();
    assert_eq!(rows(&test), [BANDWIDTH_RECORD]);
}

/// CONSTRUCTED from the manual's first trace: a header out of the catalogue's order, and a
/// header that differs from its `Columns:` line, are `Protocol` errors.
#[test]
fn a_header_out_of_order_or_unlike_its_columns_line_fails() {
    for (text, detail) in [
        (
            concat!(
                "#  LOSS  ADDRESS      SENT\n",
                "0  0%    203.0.113.1     1\n",
            ),
            "a table header the catalogue does not expect for the operation",
        ),
        (
            concat!(
                "Columns: ADDRESS, LOSS, SENT\n",
                "#  ADDRESS      LOSS  SENT  LAST\n",
                "0  203.0.113.1  0%       1  0.4ms\n",
            ),
            "a table header that differs from its Columns: line",
        ),
    ] {
        match read(traceroute(), text) {
            Err(GateError::Protocol(e)) => assert_eq!(e.detail, detail, "{text:?}"),
            other => panic!("{text:?}: expected a Protocol error, got {other:?}"),
        }
    }
}

/// CONSTRUCTED: `fetch` into memory, its body `length` bytes long, as the device prints it
/// once connected.
fn fetched(length: usize) -> String {
    format!(
        "      status: connecting\r\n      status: finished\r\n  downloaded: 63KiB\r\n        \
         data: {}\r\n",
        "x".repeat(length)
    )
}

/// A body of exactly 64512 bytes, the most the device stores, may be cut; one byte shorter
/// is whole.
#[test]
fn a_fetched_body_of_the_limit_may_be_cut() {
    for (length, cut) in [(64512, true), (64511, false)] {
        let reply = read(fetch(), &fetched(length)).unwrap();
        let records = reply.records().unwrap();
        assert_eq!(records.body_may_be_cut(), cut, "{length}");
        let record = reply.single().unwrap();
        assert_eq!(record.text("status"), Some("finished"));
        assert_eq!(
            record.get("data").unwrap().as_bytes().unwrap().len(),
            length
        );
    }
}

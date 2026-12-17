// SPDX-License-Identifier: MIT OR Apache-2.0
//! Corrupted input: no output makes the crate panic, an error carries no device text, and
//! reading stays linear in time.
//!
//! For each form a reply reads — the list form, the properties form, the count form, the
//! empty form, the table form as frames (`traceroute`), the properties form as frames
//! (`bandwidth-test`) and the fetched form (`fetch`) — a valid sample, CONSTRUCTED (see
//! `tests/common/mod.rs`) or from MikroTik's manual, is corrupted in four
//! ways (a byte flipped, the output cut, a control byte inserted, a line duplicated), and
//! each corrupted output is read as the session reads it: the policy's authorization, then
//! `Authorized::read`. The read gives a reply or an error, never a panic, and an error's
//! text holds none of the sample's own words. Then one long output of a pathological shape
//! per form is read within a generous time. The corruptions come from a generator with a
//! fixed seed, so every run reads the same outputs. The table form with a fixed header
//! (`ping`) and the stream readers, of the list form and of the properties form as frames, are
//! reached only inside the crate; their part is in the unit tests of `src/session.rs`.

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use common::*;
use mikrotik_gate::{
    Access, Address, BandwidthDirection, BandwidthDuration, BandwidthProtocol, Count,
    DiagnosticDuration, GateError, Menu, Named, Operation, Output, OutputEnd, Policy, Reply,
    Request, Target, Url,
};

/// The seed the generator starts from for every sample.
const SEED: u64 = 0x6d69_6b72_6f74_696b;
/// Corrupted outputs read per sample.
const ITERATIONS: usize = 100;
/// The longest one long output may take to read.
const SLOW: Duration = Duration::from_secs(5);
/// The length of a long output: 1 MiB.
const LONG: usize = 1 << 20;
/// Bytes of a corrupted output shown when a read panics on it.
const SHOWN_BYTES: usize = 512;

/// xorshift64, so every run makes the same corruptions.
struct Rng(u64);

impl Rng {
    /// A number below `n`.
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n.max(1) as u64) as usize
    }

    /// `input` with one corruption, the `n`th kind of four: a byte flipped, the output
    /// cut, a control byte inserted, a line duplicated in place. An empty `input` gets a
    /// control byte inserted.
    fn corrupt(&mut self, input: &[u8], n: usize) -> Vec<u8> {
        let mut out = input.to_vec();
        if input.is_empty() {
            out.push(self.control());
            return out;
        }
        let at = self.below(input.len());
        match n % 4 {
            0 => out[at] ^= 1 + self.below(255) as u8,
            1 => out.truncate(at),
            2 => {
                let byte = self.control();
                out.insert(at, byte);
            }
            _ => {
                let start = input[..at]
                    .iter()
                    .rposition(|b| *b == b'\n')
                    .map_or(0, |i| i + 1);
                let end = input[at..]
                    .iter()
                    .position(|b| *b == b'\n')
                    .map_or(input.len(), |i| at + i + 1);
                out.splice(end..end, input[start..end].iter().copied());
            }
        }
        out
    }

    /// A control byte: `0x00` to `0x1f`, or `0x7f`.
    fn control(&mut self) -> u8 {
        match self.below(33) {
            32 => 0x7f,
            b => b as u8,
        }
    }
}

/// A read of an output as the session reads it for one form.
type Read = fn(Vec<u8>) -> Result<Reply, GateError>;

/// A form, the reads of its sample, and the sample's own words.
struct Form {
    name: &'static str,
    /// Read an output as the session reads it for this form.
    read: Read,
    sample: &'static str,
    /// Words of the sample's values, none of which an error's text may hold.
    words: &'static [&'static str],
}

/// The list form: `/interface`.
fn list(stdout: Vec<u8>) -> Result<Reply, GateError> {
    let policy = allowing(&[Menu::Interface]);
    read(
        &policy,
        Menu::Interface,
        written(stdout, Vec::new(), Some(0), OutputEnd::Complete),
    )
}

/// The properties form: `/system routerboard`.
fn properties(stdout: Vec<u8>) -> Result<Reply, GateError> {
    let policy = allowing(&[Menu::SystemRouterboard]);
    read(
        &policy,
        Menu::SystemRouterboard,
        written(stdout, Vec::new(), Some(0), OutputEnd::Complete),
    )
}

/// The count form: `/ip route print count-only`.
fn count(stdout: Vec<u8>) -> Result<Reply, GateError> {
    let policy = Policy::builder(Access::ReadOnly)
        .allow(Menu::IpRoute)
        .allow_operation(Menu::IpRoute, Operation::Count)
        .build()
        .unwrap();
    let authorized = policy
        .authorize(Request::new(Menu::IpRoute, Operation::Count))
        .unwrap();
    let output = Output::new(
        authorized.command(),
        stdout,
        Vec::new(),
        Some(0),
        OutputEnd::Complete,
    );
    authorized.read(output)
}

/// The empty form: `/interface reset-counters "ether1"`.
fn empty(stdout: Vec<u8>) -> Result<Reply, GateError> {
    let policy = Policy::all_free(Access::ReadWrite).unwrap();
    let authorized = policy
        .authorize(Request::reset_counters(
            Menu::Interface,
            Target::new("ether1").unwrap(),
        ))
        .unwrap();
    let output = Output::new(
        authorized.command(),
        stdout,
        Vec::new(),
        Some(0),
        OutputEnd::Complete,
    );
    authorized.read(output)
}

/// `stdout` read as the answer to the diagnostic `request`, under the diagnostics named filter.
fn diagnostic(request: Request, stdout: Vec<u8>) -> Result<Reply, GateError> {
    let policy = Policy::named(Named::Diagnostics).build().unwrap();
    let authorized = policy.authorize(request).unwrap();
    let output = Output::new(
        authorized.command(),
        stdout,
        Vec::new(),
        Some(0),
        OutputEnd::Complete,
    );
    authorized.read(output)
}

/// The table form as frames: `/tool traceroute "198.51.100.10" count=3`.
fn table(stdout: Vec<u8>) -> Result<Reply, GateError> {
    let request = Request::traceroute(
        Address::new("198.51.100.10").unwrap(),
        Count::new(3).unwrap(),
    );
    diagnostic(request, stdout)
}

/// The properties form as frames: `/tool bandwidth-test address=192.0.2.2 …`.
fn frames(stdout: Vec<u8>) -> Result<Reply, GateError> {
    let request = Request::bandwidth_test(
        Address::new("192.0.2.2").unwrap(),
        BandwidthDuration::default(),
        BandwidthProtocol::default(),
        BandwidthDirection::default(),
    );
    diagnostic(request, stdout)
}

/// The fetched form: `/tool fetch url="https://example.com/state.txt" output=user …`.
fn fetched(stdout: Vec<u8>) -> Result<Reply, GateError> {
    let request = Request::fetch(
        Url::new("https://example.com/state.txt").unwrap(),
        DiagnosticDuration::default(),
        true,
    );
    diagnostic(request, stdout)
}

/// FROM THE MANUAL: a trace of three hops, redrawn once, [Traceroute].
///
/// [Traceroute]: https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/traceroute/
const TRACE: &str = concat!(
    "Columns: ADDRESS, LOSS, SENT, LAST, AVG, BEST, WORST, STD-DEV
",
    "#  ADDRESS        LOSS  SENT  LAST   AVG  BEST  WORST  STD-DEV
",
    "0  203.0.113.1    0%       1  0.3ms  0.3  0.3   0.3          0
",
    "Columns: ADDRESS, LOSS, SENT, LAST, AVG, BEST, WORST, STD-DEV
",
    "#  ADDRESS        LOSS  SENT  LAST   AVG  BEST  WORST  STD-DEV
",
    "0  203.0.113.1    0%       3  0.3ms  0.4  0.3   0.4          0
",
    "1  203.0.113.6    0%       3  0.4ms  0.4  0.4   0.4          0
",
    "2  198.51.100.10  0%       3  0.5ms  0.5  0.5   0.5          0
",
);

/// CONSTRUCTED from the manual's bandwidth test: redrawn while it runs, then as it ends.
const BANDWIDTH: &str = concat!(
    "      status: running
",
    "    duration: 1s
",
    "  rx-current: 47.2Mbps
",
    "      status: done testing
",
    "    duration: 11s
",
    "  rx-current: 51.3Mbps
",
    "   direction: both
",
);

/// CONSTRUCTED: `fetch` into memory of a short body.
const FETCHED: &str = concat!(
    "      status: connecting
",
    "      status: finished
",
    "  downloaded: 1KiB
",
    "        data: Kestrel ready
",
);

const FORMS: &[Form] = &[
    Form {
        name: "list",
        read: list,
        sample: V7_INTERFACES,
        words: &["uplink", "alice", "backup", "mgmt"],
    },
    Form {
        name: "properties",
        read: properties,
        sample: V7_ROUTERBOARD,
        words: &["C52iG", "HE0123456789", "ipq5000"],
    },
    Form {
        name: "count",
        read: count,
        sample: "48213\r\n",
        words: &["48213"],
    },
    Form {
        name: "empty",
        read: empty,
        sample: "",
        words: &[],
    },
    Form {
        name: "table",
        read: table,
        sample: TRACE,
        words: &["203.0.113.6", "198.51.100.10", "0.5ms"],
    },
    Form {
        name: "frames",
        read: frames,
        sample: BANDWIDTH,
        words: &["47.2Mbps", "51.3Mbps", "done testing"],
    },
    Form {
        name: "fetched",
        read: fetched,
        sample: FETCHED,
        words: &["Kestrel", "1KiB"],
    },
];

/// `output` as it is shown when a read panics on it: its first bytes, escaped.
fn shown(output: &[u8]) -> String {
    let end = output.len().min(SHOWN_BYTES);
    format!("{:?}", String::from_utf8_lossy(&output[..end]))
}

/// Each corrupted sample reads as a reply or an error, never a panic; an error's text holds
/// none of the sample's own words.
#[test]
fn corrupted_output_is_a_reply_or_an_error_never_a_panic() {
    for form in FORMS {
        let mut rng = Rng(SEED);
        for n in 0..ITERATIONS {
            let output = rng.corrupt(form.sample.as_bytes(), n);
            let read = catch_unwind(AssertUnwindSafe(|| (form.read)(output.clone())))
                .unwrap_or_else(|_| {
                    panic!(
                        "{} form, corruption {n}: the read panicked on {}",
                        form.name,
                        shown(&output)
                    )
                });
            if let Err(e) = read {
                let text = e.to_string();
                for word in form.words {
                    assert!(
                        !text.contains(word),
                        "{} form, corruption {n}: {word} in {text}",
                        form.name
                    );
                }
            }
        }
    }
}

/// `output` read by `read`: how long it took, and whether it gave a reply. A panic fails
/// the test.
fn timed(read: Read, output: Vec<u8>) -> (Duration, bool) {
    let start = Instant::now();
    let replied = read(output).is_ok();
    (start.elapsed(), replied)
}

/// One long output of a pathological shape per form, about 1 MiB, reads within a generous
/// time: one quoted value of the whole length, many short records, and one value cut over
/// many lines for the list form; many short properties; one number of the whole length;
/// many short lines where the empty form expects none; many short frames of a table; many
/// short frames of properties; and one `data` of the whole length.
#[test]
fn a_long_output_reads_in_linear_time() {
    let mut huge_value = b" 0  R name=\"".to_vec();
    huge_value.extend(std::iter::repeat_n(b'x', LONG));
    huge_value.extend_from_slice(b"\"\r\n");

    let mut short_records = Vec::new();
    for n in 0.. {
        if short_records.len() >= LONG {
            break;
        }
        short_records.extend_from_slice(format!("{n:>6}  R name=\"a\"\r\n").as_bytes());
    }

    // A quoted value cut over full lines, each going on deeper than the field column.
    let piece = "x".repeat(70);
    let mut continued = format!(" 0  R comment=\"{piece}\r\n").into_bytes();
    while continued.len() < LONG {
        continued.extend_from_slice(format!("          {piece}\r\n").as_bytes());
    }
    continued.extend_from_slice(b"          x\"\r\n");

    let mut short_properties = Vec::new();
    for n in 0.. {
        if short_properties.len() >= LONG {
            break;
        }
        short_properties.extend_from_slice(format!("  field-{n}: v\r\n").as_bytes());
    }

    let mut digits = vec![b'7'; LONG];
    digits.extend_from_slice(b"\r\n");

    let short_lines = b"x\r\n".repeat(LONG / 3);

    let frame = "Columns: ADDRESS\n#  ADDRESS\n0  203.0.113.1\n";
    let table_frames = frame.repeat(LONG / frame.len()).into_bytes();

    let property_frames = b"  status: running\r\n".repeat(LONG / 19);

    let mut long_data = b"  status: finished\r\n  downloaded: 1024KiB\r\n  data: ".to_vec();
    long_data.extend(std::iter::repeat_n(b'x', LONG));
    long_data.extend_from_slice(b"\r\n");

    let long: Vec<(&str, Read, Vec<u8>)> = vec![
        ("list, one huge quoted value", list, huge_value),
        ("list, many short records", list, short_records),
        ("list, one value cut over many lines", list, continued),
        (
            "properties, many short properties",
            properties,
            short_properties,
        ),
        ("count, one long number", count, digits),
        ("empty, many short lines", empty, short_lines),
        ("table, many short frames", table, table_frames),
        ("frames, many short frames", frames, property_frames),
        ("fetched, one long data", fetched, long_data),
    ];
    for (name, read, output) in long {
        let len = output.len();
        let (took, replied) = timed(read, output);
        let outcome = if replied { "a reply" } else { "an error" };
        eprintln!("{name}: {len} bytes in {took:?}, {outcome}");
        assert!(took < SLOW, "{name}: {len} bytes took {took:?}");
    }
}

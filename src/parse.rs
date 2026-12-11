// SPDX-License-Identifier: MIT OR Apache-2.0
//! The strict parser for RouterOS console output. Crate-internal, and kept in this one
//! module so the forms it reads can be adjusted without touching anything else.
//!
//! It reads two forms (`DEVELOPMENT.md` says why these two):
//!
//! - **The list form**, `print detail without-paging`, for a menu that holds a list. An
//!   optional `Flags:` legend, which may wrap onto further lines of `L - meaning`
//!   entries, then the records. A record begins on a line that
//!   starts with its number — 0, 1, 2, in order — followed by its flags (letters, and `*`
//!   for a default entry), and then
//!   either a `;;;` comment, which takes the rest of that line, or its first fields. Its
//!   further fields are on lines that begin with a space. Blank lines separate records.
//!   A field is `name=value`; a value is either quoted, `"…"`, with the console's
//!   escapes, or a run of characters up to a space. A word with no `=` after an unquoted
//!   value continues that value, joined by one space: dates print as
//!   `last-link-up-time=jan/02/2024 10:11:12`. A quoted value never continues.
//! - **The properties form**, `print`, for a menu that holds one record: one `name: value`
//!   per line, the value to the end of the line, trailing spaces removed.
//!
//! And it recognises a small set of the console's own error lines
//! ([`device_message`]).
//!
//! Anything outside these forms fails the whole reply: a line it cannot place, a quote
//! that does not close on its line, an escape it does not know, a record number out of
//! order, a field twice in one record, output that does not end with a line end, and
//! every control character other than the line end — terminal escape sequences
//! included. Bytes from 0x80 up are taken as they are, inside a value. The parser never
//! skips what it cannot read; on failure it says where, and hands back only the records
//! that were complete before that point.

use std::collections::HashSet;

use crate::reply::Flag;

/// A record as the parser accepted it, before redaction.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct RawRecord {
    /// The flag letters, in the device's order.
    pub(crate) flags: String,
    /// The `;;;` comment, trailing spaces removed.
    pub(crate) comment: Option<Vec<u8>>,
    /// The fields, in the device's order: name and value, escaping undone.
    pub(crate) fields: Vec<(String, Vec<u8>)>,
}

/// What the parser accepted.
#[derive(Debug, Default)]
pub(crate) struct Parsed {
    pub(crate) legend: Vec<Flag>,
    pub(crate) records: Vec<RawRecord>,
}

/// Why the parser stopped, where, and what was complete before it.
#[derive(Debug)]
pub(crate) struct Failure {
    /// What is wrong, in the crate's own words.
    pub(crate) reason: &'static str,
    /// The records complete before the failure.
    pub(crate) accepted: Vec<RawRecord>,
    /// The offset where the output the parser does not accept begins.
    pub(crate) at: usize,
}

/// One of the console's error lines, as the crate recognises it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DeviceMessage {
    /// The path word a `bad command name` error names; `None` for the other errors.
    pub(crate) bad_command: Option<String>,
    /// The whole line, without trailing spaces. It holds only printable ASCII.
    pub(crate) line: String,
}

/// The output's lines, each with its offset and without its line end (`\n`, or `\r\n`).
/// A control character, or output that does not end with a line end, is an error at its
/// offset.
struct Lines<'a> {
    out: &'a [u8],
    at: usize,
}

impl<'a> Lines<'a> {
    fn new(out: &'a [u8]) -> Self {
        Lines { out, at: 0 }
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = Result<(usize, &'a [u8]), (&'static str, usize)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.at >= self.out.len() {
            return None;
        }
        let start = self.at;
        let rest = &self.out[start..];
        let Some(end) = rest.iter().position(|b| *b == b'\n') else {
            self.at = self.out.len();
            return Some(Err((
                "the output does not end with a line end: it is cut off",
                start,
            )));
        };
        self.at = start + end + 1;
        let mut line = &rest[..end];
        if let Some(stripped) = line.strip_suffix(b"\r") {
            line = stripped;
        }
        if let Some(bad) = line.iter().position(|b| *b < 0x20 || *b == 0x7f) {
            self.at = self.out.len();
            return Some(Err((
                "a control character or terminal escape sequence in the output",
                start + bad,
            )));
        }
        Some(Ok((start, line)))
    }
}

fn is_blank(line: &[u8]) -> bool {
    line.iter().all(|b| *b == b' ')
}

fn trim_start(line: &[u8]) -> &[u8] {
    let skip = line.iter().take_while(|b| **b == b' ').count();
    &line[skip..]
}

fn trim_end(line: &[u8]) -> &[u8] {
    let keep = line.len() - line.iter().rev().take_while(|b| **b == b' ').count();
    &line[..keep]
}

/// A flag as the console prints it: a letter, or `*`, which marks a default entry.
fn is_flag(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'*'
}

fn is_name_start(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.'
}

fn is_name_char(b: u8) -> bool {
    is_name_start(b) || b == b'-'
}

/// Read the list form: `print detail without-paging`.
pub(crate) fn parse_list(out: &[u8]) -> Result<Parsed, Failure> {
    let mut list = List::default();
    for line in Lines::new(out) {
        match line {
            Ok((at, text)) => list.line(at, text)?,
            Err((reason, at)) => return Err(list.fail(reason, at)),
        }
    }
    Ok(list.finish())
}

/// The complete records in what has arrived of a list-form output that did not end: the
/// lines that ended are read, and the last record is left out — it may have gone on —
/// unless the line that did not end begins the next record. Returns the records and the
/// offset of what was not accepted.
pub(crate) fn parse_list_prefix(out: &[u8]) -> (Vec<RawRecord>, usize) {
    let ended = out
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |end| end + 1);
    let mut list = List::default();
    for line in Lines::new(&out[..ended]) {
        let step = match line {
            Ok((at, text)) => list.line(at, text),
            Err((reason, at)) => Err(list.fail(reason, at)),
        };
        if let Err(failure) = step {
            return (failure.accepted, failure.at);
        }
    }
    let Some((start, last)) = list.current.take() else {
        return (list.records, ended);
    };
    let next = list.records.len() + 1;
    // The number and the space after it: a tail of digits alone may be the start of a
    // longer word that continues the last value.
    let tail_begins_next = record_start(&out[ended..]).is_some_and(|(number, rest)| {
        !rest.is_empty() && usize::try_from(number).ok() == Some(next)
    });
    if tail_begins_next {
        list.records.push(last);
        (list.records, ended)
    } else {
        (list.records, start)
    }
}

#[derive(Default)]
struct List {
    legend: Vec<Flag>,
    legend_read: bool,
    records: Vec<RawRecord>,
    /// The record being read, and the offset of its first line.
    current: Option<(usize, RawRecord)>,
    /// The field names of the record being read, for the duplicate check.
    names: HashSet<String>,
    /// Whether the last value read was unquoted, so a word with no `=` continues it.
    continues: bool,
}

impl List {
    fn fail(&mut self, reason: &'static str, at: usize) -> Failure {
        let at = self.current.as_ref().map_or(at, |(start, _)| *start);
        Failure {
            reason,
            accepted: std::mem::take(&mut self.records),
            at,
        }
    }

    fn line(&mut self, at: usize, text: &[u8]) -> Result<(), Failure> {
        if is_blank(text) {
            self.continues = false;
            return Ok(());
        }
        let trimmed = trim_start(text);
        if self.current.is_none()
            && self.records.is_empty()
            && !self.legend_read
            && let Some(legend) = trimmed.strip_prefix(b"Flags:")
        {
            self.legend = parse_legend(legend)
                .ok_or_else(|| self.fail("a Flags: line that is not a legend", at))?;
            self.legend_read = true;
            return Ok(());
        }
        // The console may wrap the legend: a line of `L - meaning` entries before the
        // first record continues it.
        if self.legend_read
            && self.current.is_none()
            && self.records.is_empty()
            && record_start(text).is_none()
            && let Some(more) = parse_legend(trimmed).filter(|l| !l.is_empty())
        {
            self.legend.extend(more);
            return Ok(());
        }
        if let Some((number, rest)) = record_start(text) {
            let expected = self.records.len() + usize::from(self.current.is_some());
            if usize::try_from(number).ok() != Some(expected) {
                return Err(self.fail("a record number out of order", at));
            }
            if let Some((_, done)) = self.current.take() {
                self.records.push(done);
            }
            self.current = Some((at, RawRecord::default()));
            self.names.clear();
            self.continues = false;
            return self.first_line(at, rest);
        }
        if text.first() == Some(&b' ') && self.current.is_some() {
            return self.fields(at, text);
        }
        Err(self.fail("a line that is neither a record nor part of one", at))
    }

    /// The rest of a record's first line, after its number: flag letters, then a
    /// `;;;` comment or fields.
    fn first_line(&mut self, at: usize, rest: &[u8]) -> Result<(), Failure> {
        let mut pos = 0;
        loop {
            while rest.get(pos) == Some(&b' ') {
                pos += 1;
            }
            if pos >= rest.len() {
                return Ok(());
            }
            let token_end = rest[pos..]
                .iter()
                .position(|b| *b == b' ')
                .map_or(rest.len(), |n| pos + n);
            let token = &rest[pos..token_end];
            if token.starts_with(b";;;") {
                let comment = trim_end(&rest[pos + 3..]);
                let comment = comment.strip_prefix(b" ").unwrap_or(comment);
                if let Some((_, record)) = self.current.as_mut() {
                    record.comment = Some(comment.to_vec());
                }
                return Ok(());
            }
            if token.contains(&b'=') {
                return self.fields(at, &rest[pos..]);
            }
            if !token.iter().all(|b| is_flag(*b)) {
                return Err(self.fail("something in the flag column that is not a flag", at));
            }
            if let Some((_, record)) = self.current.as_mut() {
                record.flags.extend(token.iter().map(|b| char::from(*b)));
            }
            pos = token_end;
        }
    }

    /// `name=value` fields, separated by spaces, to the end of the line.
    fn fields(&mut self, at: usize, line: &[u8]) -> Result<(), Failure> {
        let mut pos = 0;
        loop {
            while line.get(pos) == Some(&b' ') {
                pos += 1;
            }
            if pos >= line.len() {
                return Ok(());
            }
            let mut name_end = pos;
            while name_end < line.len() && is_name_char(line[name_end]) {
                name_end += 1;
            }
            let is_field =
                name_end > pos && is_name_start(line[pos]) && line.get(name_end) == Some(&b'=');
            if !is_field {
                let end = line[pos..]
                    .iter()
                    .position(|b| *b == b' ')
                    .map_or(line.len(), |n| pos + n);
                let word = &line[pos..end];
                let plain = !word.iter().any(|b| matches!(b, b'"' | b'=' | b'\\'));
                let last = self.current.as_mut().and_then(|(_, r)| r.fields.last_mut());
                match last {
                    Some((_, value)) if self.continues && plain => {
                        value.push(b' ');
                        value.extend_from_slice(word);
                        pos = end;
                        continue;
                    }
                    _ => {
                        return Err(
                            self.fail("a word that is neither a field nor part of a value", at)
                        );
                    }
                }
            }
            let name = String::from_utf8_lossy(&line[pos..name_end]).into_owned();
            let (value, next, quoted) = match read_value(line, name_end + 1) {
                Ok(read) => read,
                Err(reason) => return Err(self.fail(reason, at)),
            };
            if self.current.is_none() {
                return Err(self.fail("a field outside a record", at));
            }
            if !self.names.insert(name.clone()) {
                return Err(self.fail("a field that appears twice in one record", at));
            }
            if let Some((_, record)) = self.current.as_mut() {
                record.fields.push((name, value));
            }
            self.continues = !quoted;
            pos = next;
        }
    }

    fn finish(mut self) -> Parsed {
        if let Some((_, record)) = self.current.take() {
            self.records.push(record);
        }
        Parsed {
            legend: self.legend,
            records: self.records,
        }
    }
}

/// A record's first line: optional spaces, its number, and a space or the line's end.
/// Returns the number and the rest of the line.
fn record_start(line: &[u8]) -> Option<(u64, &[u8])> {
    let trimmed = trim_start(line);
    let digits = trimmed.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || digits > 9 {
        return None;
    }
    let rest = &trimmed[digits..];
    if !(rest.is_empty() || rest[0] == b' ') {
        return None;
    }
    let number = std::str::from_utf8(&trimmed[..digits]).ok()?.parse().ok()?;
    Some((number, rest))
}

/// The legend after `Flags:`: entries `L - meaning`, separated by `,` or `;`.
fn parse_legend(text: &[u8]) -> Option<Vec<Flag>> {
    let text = std::str::from_utf8(text).ok()?;
    if !text.is_ascii() {
        return None;
    }
    let mut legend = Vec::new();
    for item in text.split([',', ';']) {
        let item = item.trim_matches(' ');
        if item.is_empty() {
            continue;
        }
        let mut chars = item.chars();
        let letter = chars.next()?;
        let meaning = chars.as_str().strip_prefix(" - ")?;
        if !u8::try_from(letter).is_ok_and(is_flag) || meaning.is_empty() {
            return None;
        }
        legend.push(Flag::new(letter, meaning.to_string()));
    }
    Some(legend)
}

/// A value starting at `pos`: quoted or not. Returns the bytes with escaping undone,
/// where the value ends, and whether it was quoted.
fn read_value(line: &[u8], pos: usize) -> Result<(Vec<u8>, usize, bool), &'static str> {
    if line.get(pos) != Some(&b'"') {
        let end = line[pos..]
            .iter()
            .position(|b| *b == b' ')
            .map_or(line.len(), |n| pos + n);
        let value = &line[pos..end];
        if value.iter().any(|b| matches!(b, b'"' | b'\\')) {
            return Err("an unquoted value that holds a quote or a backslash");
        }
        return Ok((value.to_vec(), end, false));
    }
    let mut value = Vec::new();
    let mut i = pos + 1;
    loop {
        let Some(&c) = line.get(i) else {
            return Err("a quoted value that does not close on its line");
        };
        match c {
            b'"' => {
                i += 1;
                break;
            }
            b'\\' => {
                let (byte, len) = unescape(&line[i + 1..])?;
                value.push(byte);
                i += 1 + len;
            }
            _ => {
                value.push(c);
                i += 1;
            }
        }
    }
    if !(i == line.len() || line[i] == b' ') {
        return Err("a quoted value followed by something other than a space");
    }
    Ok((value, i, true))
}

/// The console's escapes, after the backslash: one of `" \ n r t a b f v $ ? _`, or two
/// hex digits in upper case. A single letter takes precedence over hex, as the manual
/// says; hex digits are upper case only, so the two never meet. Returns the byte and how
/// many bytes the escape took after the backslash.
fn unescape(after: &[u8]) -> Result<(u8, usize), &'static str> {
    let single = match after.first() {
        None => return Err("an escape at the end of a line"),
        Some(b'"') => Some(b'"'),
        Some(b'\\') => Some(b'\\'),
        Some(b'n') => Some(b'\n'),
        Some(b'r') => Some(b'\r'),
        Some(b't') => Some(b'\t'),
        Some(b'a') => Some(0x07),
        Some(b'b') => Some(0x08),
        Some(b'f') => Some(0x0c),
        Some(b'v') => Some(0x0b),
        Some(b'$') => Some(b'$'),
        Some(b'?') => Some(b'?'),
        Some(b'_') => Some(b' '),
        Some(_) => None,
    };
    if let Some(byte) = single {
        return Ok((byte, 1));
    }
    let hex = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    match (
        after.first().copied().and_then(hex),
        after.get(1).copied().and_then(hex),
    ) {
        (Some(high), Some(low)) => Ok((high << 4 | low, 2)),
        _ => Err("an escape the form does not define"),
    }
}

/// Read the properties form: `print` of a menu that holds one record.
pub(crate) fn parse_single(out: &[u8]) -> Result<Parsed, Failure> {
    let fail = |reason, at| Failure {
        reason,
        accepted: Vec::new(),
        at,
    };
    let mut record = RawRecord::default();
    let mut names = HashSet::new();
    for line in Lines::new(out) {
        let (at, text) = line.map_err(|(reason, at)| fail(reason, at))?;
        if is_blank(text) {
            continue;
        }
        let trimmed = trim_start(text);
        let name_len = trimmed.iter().take_while(|b| is_name_char(**b)).count();
        if name_len == 0 || !is_name_start(trimmed[0]) || trimmed.get(name_len) != Some(&b':') {
            return Err(fail("a line that is not a name: value property", at));
        }
        let rest = &trimmed[name_len + 1..];
        let value = match rest.first() {
            None => &[][..],
            Some(b' ') => trim_end(&rest[1..]),
            Some(_) => return Err(fail("a property whose name is not followed by ': '", at)),
        };
        let name = String::from_utf8_lossy(&trimmed[..name_len]).into_owned();
        if !names.insert(name.clone()) {
            return Err(fail("a property that appears twice", at));
        }
        record.fields.push((name, value.to_vec()));
    }
    if record.fields.is_empty() {
        return Err(fail("no properties in the output", 0));
    }
    Ok(Parsed {
        legend: Vec::new(),
        records: vec![record],
    })
}

/// One of the console's error lines, when the output is exactly that: one line, apart
/// from blank ones, that reads
///
/// - `bad command name <word>`, or
/// - `syntax error`, `expected end of command`, `not enough permissions`, or
///   `not enough permissions (<n>)`,
///
/// each optionally followed by ` (line <n> column <n>)`. `None` for anything else.
pub(crate) fn device_message(out: &[u8]) -> Option<DeviceMessage> {
    let mut found = None;
    for line in Lines::new(out) {
        let (_, text) = line.ok()?;
        if is_blank(text) {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(trim_end(text));
    }
    let line = std::str::from_utf8(found?).ok()?;
    if !line.is_ascii() {
        return None;
    }
    let core = strip_position(line);
    let bad_command = if let Some(word) = core.strip_prefix("bad command name ") {
        if word.is_empty()
            || !word
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
        Some(word.to_string())
    } else if matches!(
        core,
        "syntax error" | "expected end of command" | "not enough permissions"
    ) || core
        .strip_prefix("not enough permissions (")
        .and_then(|rest| rest.strip_suffix(')'))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    {
        None
    } else {
        return None;
    };
    Some(DeviceMessage {
        bad_command,
        line: line.to_string(),
    })
}

/// `line` without a trailing ` (line <n> column <n>)`, if it has one.
fn strip_position(line: &str) -> &str {
    let Some((core, position)) = line.rsplit_once(" (line ") else {
        return line;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let valid = position
        .strip_suffix(')')
        .and_then(|p| p.split_once(" column "))
        .is_some_and(|(l, c)| digits(l) && digits(c));
    if valid { core } else { line }
}

#[cfg(test)]
mod tests {
    use super::{device_message, parse_list, parse_list_prefix, parse_single};

    fn fields(out: &[u8]) -> Vec<Vec<(String, Vec<u8>)>> {
        parse_list(out)
            .map_err(|f| f.reason)
            .unwrap()
            .records
            .into_iter()
            .map(|r| r.fields)
            .collect()
    }

    #[test]
    fn a_record_spans_lines_and_keeps_flags_and_comment() {
        let out = b"Flags: X - disabled, I - invalid, D - dynamic \r\n \
                    0   ;;; defconf\r\n     address=192.168.88.1/24 network=192.168.88.0 \r\n     \
                    interface=bridge actual-interface=bridge \r\n\r\n 1 D address=10.0.0.5/24 \r\n";
        let parsed = parse_list(out).map_err(|f| f.reason).unwrap();
        assert_eq!(parsed.legend.len(), 3);
        assert_eq!(parsed.records.len(), 2);
        assert_eq!(parsed.records[0].comment.as_deref(), Some(&b"defconf"[..]));
        assert_eq!(parsed.records[0].fields.len(), 4);
        assert_eq!(parsed.records[1].flags, "D");
    }

    #[test]
    fn quoting_and_escapes_are_undone() {
        let out = b" 0  R name=\"a \\\"b\\\" c=d,e\" comment=\"caf\\C3\\A9\" mtu=1500\n";
        let records = fields(out);
        assert_eq!(records[0][0].1, b"a \"b\" c=d,e");
        assert_eq!(records[0][1].1, "caf\u{e9}".as_bytes());
        assert_eq!(records[0][2].1, b"1500");
    }

    #[test]
    fn a_word_without_equals_continues_an_unquoted_value() {
        let out = b" 0 last-link-up-time=jan/02/2024 10:11:12 link-downs=0\n";
        assert_eq!(fields(out)[0][0].1, b"jan/02/2024 10:11:12");
        assert!(parse_list(b" 0 name=\"x\" 10:11:12\n").is_err());
    }

    #[test]
    fn a_failure_hands_back_only_complete_records() {
        let failure = parse_list(b" 0 name=a\n 1 name=b\n 2 name=\"c\n").unwrap_err();
        assert_eq!(failure.accepted.len(), 2);
        assert_eq!(failure.at, 20);
        let (records, at) = parse_list_prefix(b" 0 name=a\n 1 name=b\n   mtu=15");
        assert_eq!(records.len(), 1);
        assert_eq!(at, 10);
        // The next record has begun, so the last one ended.
        let (records, at) = parse_list_prefix(b" 0 name=a\n 1 name=b\n 2 name=\"c");
        assert_eq!(records.len(), 2);
        assert_eq!(at, 20);
        // Digits alone may begin a word that continues the last value.
        let (records, _) = parse_list_prefix(b" 0 t=jan/02\n 1");
        assert!(records.is_empty());
    }

    #[test]
    fn the_properties_form_reads_name_and_value() {
        let out =
            b"                   uptime: 1d2h\r\n                  version: 6.49.7 (long-term)\r\n";
        let parsed = parse_single(out).map_err(|f| f.reason).unwrap();
        assert_eq!(parsed.records[0].fields[1].1, b"6.49.7 (long-term)");
        assert!(parse_single(b"  name: a\n  name: b\n").is_err());
        assert!(parse_single(b"  name: a\n    wrapped\n").is_err());
        assert!(parse_single(b"").is_err());
    }

    #[test]
    fn console_errors_are_recognised_only_in_their_form() {
        let m = device_message(b"bad command name routerboard (line 1 column 9)\r\n").unwrap();
        assert_eq!(m.bad_command.as_deref(), Some("routerboard"));
        assert!(device_message(b"syntax error (line 1 column 7)\n").is_some());
        assert!(device_message(b"bad command name ipv6\nmore\n").is_none());
        assert!(device_message(b"name: bad command name x\n").is_none());
        assert!(device_message(b"bad command name Ipv6\n").is_none());
    }
}

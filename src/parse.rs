// SPDX-License-Identifier: MIT OR Apache-2.0
//! The strict parser for RouterOS console output. Crate-internal, and kept in this one
//! module so the forms it reads can be adjusted without touching anything else.
//!
//! It reads two forms (`DEVELOPMENT.md` says why these two):
//!
//! - **The list form**, `print detail without-paging`, for a menu that holds a list. An
//!   optional `Flags:` legend, which may wrap onto further lines of `L - meaning`
//!   entries, then the records. A record begins on a line that
//!   starts with its number — 0, 1, 2, in order — followed by its flags (upper-case
//!   letters — once a legend is read, only its letters — and `*` for a default entry), and then
//!   either a `;;;` comment, which takes the rest of that line, or its first fields. Its
//!   further fields are on lines that begin with a space. A record's number begins no
//!   further right than the first record's number ended — the console aligns them — so a
//!   line indented past that, a wrapped comment holding digits among them, starts no
//!   record. Blank lines separate records.
//!   A field is `name=value`; a value is either quoted, `"…"`, with the console's
//!   escapes, or a run of characters up to a space. A word with no `=` after an unquoted
//!   value continues that value, joined by one space: dates print as
//!   `last-link-up-time=jan/02/2024 10:11:12`. A quoted value never continues.
//! - **The properties form**, `print`, for a menu that holds one record: one `name: value`
//!   per line, the value to the end of the line, trailing spaces removed. A `;;;` line
//!   before the first property is the record's comment.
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
    /// The offset of the line, or the byte, the parser stopped at: what [`shape`] shows.
    pub(crate) line: usize,
    /// The offsets of the lines the parser accepted as the start of a record (list form)
    /// or as a property (properties form): the only lines [`shape`] shows structure on.
    pub(crate) starts: Vec<usize>,
    /// The offset of the byte the parser stopped at: on an accepted line, structure
    /// shows only before it.
    pub(crate) stop: usize,
}

/// One of the console's error lines, as the crate recognises it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DeviceMessage {
    /// The path word a `bad command name` error names; `None` for the other errors.
    pub(crate) bad_command: Option<String>,
    /// Which error line it is.
    pub(crate) kind: crate::error::DeviceErrorKind,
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

/// Why a line could not be read: the reason, the offset of the line's start, and the
/// offset of the byte the line stops being readable at.
type LineError = (&'static str, usize, usize);

impl<'a> Iterator for Lines<'a> {
    type Item = Result<(usize, &'a [u8]), LineError>;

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
                start,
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

/// A flag a legend may name: a letter, or `*`, which marks a default entry.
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
            Err((reason, at, stop)) => return Err(list.fail_at(reason, at, stop)),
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
            Err((reason, at, stop)) => Err(list.fail_at(reason, at, stop)),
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
    let tail_begins_next = list
        .record_start(&out[ended..])
        .is_some_and(|(number, rest)| {
            !rest.is_empty() && usize::try_from(number).ok() == Some(next)
        });
    if tail_begins_next {
        list.records.push(last);
        (list.records, ended)
    } else {
        (list.records, start)
    }
}

/// The most entries a `Flags:` legend may hold. RouterOS legends hold a dozen or so; a
/// legend past this is not one the crate reads.
const MAX_LEGEND: usize = 64;

#[derive(Default)]
struct List {
    legend: Vec<Flag>,
    legend_read: bool,
    /// The legend's letters as a set, bit `b` for the ASCII letter `b`.
    letters: u128,
    records: Vec<RawRecord>,
    /// The record being read, and the offset of its first line.
    current: Option<(usize, RawRecord)>,
    /// The field names of the record being read, for the duplicate check.
    names: HashSet<String>,
    /// Whether the last value read was unquoted, so a word with no `=` continues it.
    continues: bool,
    /// The offsets of the lines that started a record.
    starts: Vec<usize>,
    /// The offset just past the line being read: a suffix of it, `s`, begins at
    /// `line_end - s.len()`.
    line_end: usize,
    /// The column where the first record's number ended. A later record's number begins
    /// no further right: the console aligns the numbers, and a line indented past that is
    /// a continuation — a wrapped comment that holds digits does not start a record.
    number_end: Option<usize>,
}

impl List {
    fn fail(&mut self, reason: &'static str, line: usize) -> Failure {
        self.fail_at(reason, line, line)
    }

    /// A failure on the line at `line`, at the byte at `stop`.
    fn fail_at(&mut self, reason: &'static str, line: usize, stop: usize) -> Failure {
        let at = self.current.as_ref().map_or(line, |(start, _)| *start);
        Failure {
            reason,
            accepted: std::mem::take(&mut self.records),
            at,
            line,
            starts: std::mem::take(&mut self.starts),
            stop,
        }
    }

    /// The offset of `suffix[pos]`, where `suffix` is a suffix of the line being read.
    fn offset(&self, suffix: &[u8], pos: usize) -> usize {
        self.line_end - suffix.len() + pos
    }

    /// Whether `b` may stand in a record's flag column: `*` for a default entry, and an
    /// upper-case letter — once a legend is read, only its letters. Without a legend a word
    /// such as `disabled` is not read as flags.
    fn is_record_flag(&self, b: u8) -> bool {
        if b == b'*' {
            return true;
        }
        if !self.legend_read {
            return b.is_ascii_uppercase();
        }
        b < 128 && self.letters & (1 << b) != 0
    }

    /// Add legend entries: refused when a letter repeats or the legend passes
    /// [`MAX_LEGEND`] entries.
    fn add_legend(&mut self, entries: Vec<Flag>, at: usize) -> Result<(), Failure> {
        for flag in entries {
            // `parse_legend` takes only ASCII letters, so the bit fits.
            let bit = 1u128 << (u32::from(flag.letter()) & 0x7f);
            if self.letters & bit != 0 || self.legend.len() == MAX_LEGEND {
                return Err(self.fail(
                    "a Flags: legend with a repeated letter or more than 64 entries",
                    at,
                ));
            }
            self.letters |= bit;
            self.legend.push(flag);
        }
        Ok(())
    }

    /// [`record_start`], for a line at a record number's place: indented no further than
    /// the first record's number ended.
    fn record_start<'t>(&self, text: &'t [u8]) -> Option<(u64, &'t [u8])> {
        let indent = text.len() - trim_start(text).len();
        match self.number_end {
            Some(end) if indent > end => None,
            _ => record_start(text),
        }
    }

    fn line(&mut self, at: usize, text: &[u8]) -> Result<(), Failure> {
        self.line_end = at + text.len();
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
            let entries = parse_legend(legend)
                .ok_or_else(|| self.fail("a Flags: line that is not a legend", at))?;
            self.add_legend(entries, at)?;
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
            self.add_legend(more, at)?;
            return Ok(());
        }
        if let Some((number, rest)) = self.record_start(text) {
            let expected = self.records.len() + usize::from(self.current.is_some());
            if usize::try_from(number).ok() != Some(expected) {
                return Err(self.fail("a record number out of order", at));
            }
            if let Some((_, done)) = self.current.take() {
                self.records.push(done);
            }
            if self.number_end.is_none() {
                self.number_end = Some(text.len() - rest.len());
            }
            self.starts.push(at);
            self.current = Some((at, RawRecord::default()));
            // A new set, not `clear`: clearing costs the largest capacity reached so far,
            // so one record of many fields would make every later record that costly.
            self.names = HashSet::new();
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
            if !token.iter().all(|b| self.is_record_flag(*b)) {
                let stop = self.offset(rest, pos);
                return Err(self.fail_at(
                    "something in the flag column that is not a flag",
                    at,
                    stop,
                ));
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
                        let stop = self.offset(line, pos);
                        return Err(self.fail_at(
                            "a word that is neither a field nor part of a value",
                            at,
                            stop,
                        ));
                    }
                }
            }
            let name = String::from_utf8_lossy(&line[pos..name_end]).into_owned();
            let stop = self.offset(line, pos);
            let (value, next, quoted) = match read_value(line, name_end + 1) {
                Ok(read) => read,
                Err(reason) => return Err(self.fail_at(reason, at, stop)),
            };
            if self.current.is_none() {
                return Err(self.fail_at("a field outside a record", at, stop));
            }
            if !self.names.insert(name.clone()) {
                return Err(self.fail_at("a field that appears twice in one record", at, stop));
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
    let mut starts = Vec::new();
    let mut record = RawRecord::default();
    let mut names = HashSet::new();
    for line in Lines::new(out) {
        // The one record is accepted only once the output has ended: on a failure nothing
        // is accepted, and what is dropped begins at the output's start.
        let fail = |reason, line, stop| Failure {
            reason,
            accepted: Vec::new(),
            at: 0,
            line,
            starts: starts.clone(),
            stop,
        };
        let (at, text) = line.map_err(|(reason, line, stop)| fail(reason, line, stop))?;
        if is_blank(text) {
            continue;
        }
        let trimmed = trim_start(text);
        // A `;;;` line before the first property is the record's comment, as in the list
        // form: `/system routerboard print` begins with one after a firmware upgrade.
        if let Some(comment) = trimmed.strip_prefix(b";;;")
            && record.fields.is_empty()
            && record.comment.is_none()
        {
            let comment = trim_end(comment);
            record.comment = Some(comment.strip_prefix(b" ").unwrap_or(comment).to_vec());
            continue;
        }
        let name_len = trimmed.iter().take_while(|b| is_name_char(**b)).count();
        if name_len == 0 || !is_name_start(trimmed[0]) || trimmed.get(name_len) != Some(&b':') {
            return Err(fail("a line that is not a name: value property", at, at));
        }
        let rest = &trimmed[name_len + 1..];
        let value = match rest.first() {
            None => &[][..],
            Some(b' ') => trim_end(&rest[1..]),
            Some(_) => {
                return Err(fail(
                    "a property whose name is not followed by ': '",
                    at,
                    at,
                ));
            }
        };
        let name = String::from_utf8_lossy(&trimmed[..name_len]).into_owned();
        if !names.insert(name.clone()) {
            return Err(fail("a property that appears twice", at, at));
        }
        record.fields.push((name, value.to_vec()));
        starts.push(at);
    }
    if record.fields.is_empty() {
        return Err(Failure {
            reason: "no properties in the output",
            accepted: Vec::new(),
            at: 0,
            line: 0,
            starts,
            stop: 0,
        });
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
    use crate::error::DeviceErrorKind as Kind;
    let (bad_command, kind) = if let Some(word) = core.strip_prefix("bad command name ") {
        if word.is_empty()
            || !word
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
        (Some(word.to_string()), Kind::BadCommand)
    } else if core == "syntax error" {
        (None, Kind::SyntaxError)
    } else if core == "expected end of command" {
        (None, Kind::ExpectedEnd)
    } else if core == "not enough permissions"
        || core
            .strip_prefix("not enough permissions (")
            .and_then(|rest| rest.strip_suffix(')'))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    {
        (None, Kind::NotEnoughPermissions)
    } else {
        return None;
    };
    Some(DeviceMessage {
        bad_command,
        kind,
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

/// The longest part of a line [`shape`] shows, counted in the masked text: a cut never
/// depends on the length of what was redacted.
const SHAPE_LINE: usize = 200;

/// What [`shape`] may show as it is, and what it redacts. Everything else is masked.
/// [`ShapeAllow::none`] shows no word at all.
#[derive(Default)]
pub(crate) struct ShapeAllow<'a> {
    /// Whether the output is in the list form: names then show before `=` on a line that
    /// started a record; otherwise, the properties form, before `:` on a line the parser
    /// accepted as a property.
    pub(crate) list: bool,
    /// The field names the catalogue lists for the menu, shown at a field's place.
    pub(crate) names: Vec<&'a str>,
    /// The menu's secret field names: their values are redacted.
    pub(crate) secret_names: Vec<&'a str>,
    /// Whether the menu is secret-bearing: every value, and every line without structure,
    /// is redacted.
    pub(crate) secret_bearing: bool,
    /// The offsets of the lines the parser accepted as a record's start or a property
    /// ([`Failure::starts`]): the only lines that show structure.
    pub(crate) starts: Vec<usize>,
    /// Where the parser stopped ([`Failure::stop`]): on an accepted line, structure shows
    /// only before it.
    pub(crate) stop: Option<usize>,
    /// Flag letters, shown in a word of at most four of them right after a record number.
    pub(crate) flags: String,
}

impl ShapeAllow<'_> {
    /// No word is shown: for standard error, and wherever nothing is known.
    pub(crate) fn none() -> Self {
        ShapeAllow::default()
    }

    /// Whether the value of the field `name` is redacted in the shape: in a secret-bearing
    /// menu, for a secret field of the menu, and for a name that suggests a secret.
    fn redacts(&self, name: &[u8]) -> bool {
        let name = std::str::from_utf8(name).unwrap_or("");
        self.secret_bearing
            || self.secret_names.contains(&name)
            || crate::redact::suggests_secret(name)
    }
}

/// What [`shape`] writes for a redacted value: no length, no class.
const REDACTED_SHAPE: &str = "[redacted]";

/// The letters of the `Flags:` legend on the output's first line, if it has one.
pub(crate) fn legend_letters(out: &[u8]) -> String {
    let first = out.split(|b| *b == b'\n').next().unwrap_or_default();
    let first = first.strip_suffix(b"\r").unwrap_or(first);
    trim_start(first)
        .strip_prefix(b"Flags:")
        .and_then(parse_legend)
        .map(|legend| legend.iter().map(Flag::letter).collect())
        .unwrap_or_default()
}

/// The shape of the line holding byte `at` of `out`, and of the line before it, without
/// their data: see `ProtocolError::shape`. `None` when `out` is empty.
pub(crate) fn shape(out: &[u8], at: usize, allow: &ShapeAllow<'_>) -> Option<String> {
    if out.is_empty() {
        return None;
    }
    let at = at.min(out.len() - 1);
    let start = out[..at]
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |n| n + 1);
    let number = out[..start].iter().filter(|b| **b == b'\n').count() + 1;
    let line_at = |from: usize| {
        let end = out[from..]
            .iter()
            .position(|b| *b == b'\n')
            .map_or(out.len(), |n| from + n);
        // The line end is no part of the line, as for the parser.
        let line = &out[from..end];
        line.strip_suffix(b"\r").unwrap_or(line)
    };
    // How much of the line at `from` shows structure: all of an accepted line, up to
    // where the parser stopped; nothing of any other line.
    let shown = |from: usize, len: usize| {
        if !allow.starts.contains(&from) {
            return 0;
        }
        match allow.stop {
            Some(stop) if (from..from + len).contains(&stop) => stop - from,
            _ => len,
        }
    };
    let render = |from: usize| {
        let line = line_at(from);
        mask_line(line, shown(from, line.len()), allow)
    };
    let mut lines = Vec::new();
    if start > 0 {
        let before = out[..start - 1]
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |n| n + 1);
        lines.push(format!("line {}: «{}»", number - 1, render(before)));
    }
    lines.push(format!("line {number}: «{}»", render(start)));
    Some(lines.join("; "))
}

/// A byte by its class: a letter `a`, a digit `9`, a control byte `^`; the form's own
/// punctuation — `=`, `:`, `"`, `\`, a space — as it is; anything else `*`.
fn class(b: u8) -> char {
    match b {
        b'a'..=b'z' | b'A'..=b'Z' => 'a',
        b'0'..=b'9' => '9',
        b'=' | b':' | b'"' | b'\\' | b' ' => char::from(b),
        b if b < 0x20 || b == 0x7f => '^',
        _ => '*',
    }
}

/// Every byte of `bytes` by its [`class`].
fn masked(bytes: &[u8]) -> String {
    bytes.iter().map(|b| class(*b)).collect()
}

/// The index just past the quote that closes the one at `open`, escapes followed; the
/// line's end when it does not close.
fn quoted_end(line: &[u8], open: usize) -> usize {
    let mut k = open + 1;
    while k < line.len() {
        match line[k] {
            b'\\' => k += 2,
            b'"' => return k + 1,
            _ => k += 1,
        }
    }
    line.len()
}

/// The end of the word at `from`: the next space outside quotes, or the line's end.
fn word_end(line: &[u8], from: usize) -> usize {
    let mut k = from;
    while k < line.len() && line[k] != b' ' {
        k = if line[k] == b'"' {
            quoted_end(line, k)
        } else {
            k + 1
        };
    }
    k.min(line.len())
}

/// The length of the field name that begins `word` and is followed by `end`, if it is.
fn field_name(word: &[u8], end: u8) -> Option<usize> {
    let n = word.iter().take_while(|b| is_name_char(**b)).count();
    (n > 0 && is_name_start(word[0]) && word.get(n) == Some(&end)).then_some(n)
}

/// `line` with every byte replaced by its [`class`] — but for what `allow` lets through
/// as it is, and what it redacts — cut at [`SHAPE_LINE`] characters of the result.
///
/// Only the first `structured` bytes of a line can show anything of their own: all of a
/// line the parser accepted as a record's start or a property, up to where it stopped,
/// and nothing of any other. In the list form: the record number, the legend's flags
/// right after it (a word of at most four), the `;;;` marker with its comment masked —
/// `[redacted]` in a secret-bearing menu — and each catalogued field name directly before
/// its `=`. In the properties form: a catalogued name as the line's first word, directly
/// before its `:`. Everything else is masked whole. Wherever a field's value stands, a
/// value [`ShapeAllow::redacts`] is [`REDACTED_SHAPE`], empty or not and without its
/// length, and so is every word that continues it up to the next field; in a
/// secret-bearing menu so is every word that is not a name, and every line, or rest of a
/// line, without structure. A quote is followed to its close, so nothing inside a value
/// can pass as a name.
fn mask_line(line: &[u8], structured: usize, allow: &ShapeAllow<'_>) -> String {
    let indent = line.iter().take_while(|b| **b == b' ').count();
    let mut out = masked(&line[..indent]);
    let mut i = indent;
    let first_end = word_end(line, i);
    let first = &line[i..first_end];
    if structured > i && allow.list {
        // The parser accepted this line as a record's start: its first word is the number.
        out.push_str(std::str::from_utf8(first).unwrap_or(""));
        i = first_end;
        let mut after_number = true;
        let mut redacting = false;
        while i < structured.min(line.len()) {
            if line[i] == b' ' {
                out.push(' ');
                i += 1;
                continue;
            }
            if line[i..].starts_with(b";;;") {
                out.push_str(";;;");
                let comment = &line[i + 3..];
                if allow.secret_bearing && !trim_start(comment).is_empty() {
                    out.push(' ');
                    out.push_str(REDACTED_SHAPE);
                } else {
                    out.push_str(&masked(comment));
                }
                i = line.len();
                break;
            }
            let end = word_end(line, i);
            let word = &line[i..end];
            if after_number
                && word.len() <= 4
                && word.iter().all(|b| allow.flags.as_bytes().contains(b))
            {
                out.push_str(std::str::from_utf8(word).unwrap_or(""));
            } else if let Some(n) = field_name(word, b'=') {
                let (text, redacted) = field(word, n, true, allow);
                out.push_str(&text);
                redacting = redacted && word.get(n + 1) != Some(&b'"');
            } else if redacting || allow.secret_bearing {
                out.push_str(REDACTED_SHAPE);
            } else {
                out.push_str(&masked(word));
            }
            after_number = false;
            i = end;
        }
        // Past where the parser stopped, nothing more shows.
        if i < line.len() {
            out.push_str(&mask_plain(&line[i..], false, redacting, allow));
        }
    } else if let (false, true, Some(n)) = (allow.list, structured > i, field_name(first, b':')) {
        out.push_str(&shown_name(&first[..n], allow));
        out.push(':');
        let rest = &line[i + n + 1..];
        if allow.redacts(&first[..n]) {
            out.push(' ');
            out.push_str(REDACTED_SHAPE);
        } else {
            out.push_str(&masked(rest));
        }
    } else {
        out.push_str(&mask_plain(&line[i..], true, false, allow));
    }
    cut(out)
}

/// `text` cut at [`SHAPE_LINE`] characters, ` [cut]` marking a cut.
fn cut(mut text: String) -> String {
    if text.len() > SHAPE_LINE {
        let mut at = SHAPE_LINE;
        while !text.is_char_boundary(at) {
            at -= 1;
        }
        text.truncate(at);
        text.push_str(" [cut]");
    }
    text
}

/// A catalogued name as it is; any other masked.
fn shown_name(name: &[u8], allow: &ShapeAllow<'_>) -> String {
    let text = std::str::from_utf8(name).unwrap_or("");
    if allow.names.contains(&text) {
        text.to_string()
    } else {
        masked(name)
    }
}

/// A `name=value` word whose name is `n` bytes long: the name shown when `show` and
/// catalogued, masked otherwise; the value masked, or [`REDACTED_SHAPE`]. Returns the
/// text and whether the value was redacted.
fn field(word: &[u8], n: usize, show: bool, allow: &ShapeAllow<'_>) -> (String, bool) {
    let name = if show {
        shown_name(&word[..n], allow)
    } else {
        masked(&word[..n])
    };
    if allow.redacts(&word[..n]) {
        (format!("{name}={REDACTED_SHAPE}"), true)
    } else {
        (format!("{name}={}", masked(&word[n + 1..])), false)
    }
}

/// Text without structure, masked whole: in a secret-bearing menu [`REDACTED_SHAPE`];
/// otherwise every byte by its class, but the value of a `name=` or, as the text's first
/// word when `line_start`, a `name:` that [`ShapeAllow::redacts`] is redacted, with the
/// words that continue it. `redacting` carries a redacted value from before the text.
fn mask_plain(
    text: &[u8],
    line_start: bool,
    mut redacting: bool,
    allow: &ShapeAllow<'_>,
) -> String {
    if allow.secret_bearing {
        let lead = text.iter().take_while(|b| **b == b' ').count();
        return if lead == text.len() {
            masked(text)
        } else {
            format!("{}{REDACTED_SHAPE}", masked(&text[..lead]))
        };
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut first = line_start;
    while i < text.len() {
        if text[i] == b' ' {
            out.push(' ');
            i += 1;
            continue;
        }
        let end = word_end(text, i);
        let word = &text[i..end];
        match (field_name(word, b'='), field_name(word, b':')) {
            (Some(n), _) => {
                let (shown, redacted) = field(word, n, false, allow);
                out.push_str(&shown);
                redacting = redacted && word.get(n + 1) != Some(&b'"');
            }
            (None, Some(n)) if first && allow.redacts(&word[..n]) => {
                out.push_str(&masked(&word[..=n]));
                out.push(' ');
                out.push_str(REDACTED_SHAPE);
                break;
            }
            _ if redacting => out.push_str(REDACTED_SHAPE),
            _ => out.push_str(&masked(word)),
        }
        first = false;
        i = end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::device_message;

    #[test]
    fn the_shape_keeps_only_what_is_allowed() {
        use super::{ShapeAllow, mask_line};
        const ALL: usize = usize::MAX;
        let allow = ShapeAllow {
            list: true,
            names: vec!["name", "mtu", "user", "password"],
            secret_names: vec!["password"],
            starts: vec![0, 33],
            flags: "RXS".to_string(),
            ..ShapeAllow::none()
        };
        let out = b" 0  R name=\"secret one\" mtu=1500\n 1  X ;;; private note\n  user: alice\n";
        let shape = super::shape(out, 40, &allow).unwrap();
        assert_eq!(
            shape,
            "line 1: « 0  R name=\"aaaaaa aaa\" mtu=9999»; line 2: « 1  X ;;; aaaaaaa aaaa»"
        );
        // A line the parser did not start a record on shows nothing, a number included.
        let wrapped = super::shape(out, out.len() - 2, &allow).unwrap();
        assert!(wrapped.ends_with("line 3: «  aaaa: aaaaa»"), "{wrapped}");
        assert_eq!(
            mask_line(b" 0 RXSD name=hunter2", 0, &allow),
            " 9 aaaa aaaa=aaaaaa9"
        );
        // A secret's value is redacted without its length, wherever it stands.
        assert_eq!(
            mask_line(b" 2 R password=\"hunter2\" name=x", ALL, &allow),
            " 2 R password=[redacted] name=a"
        );
        assert_eq!(
            mask_line(b"  api-token=abc123 x", 0, &allow),
            "  aaa*aaaaa=[redacted] [redacted]"
        );
        // The properties form: a listed name as an accepted line's first word, before `:`.
        let single = ShapeAllow {
            list: false,
            ..allow
        };
        assert_eq!(mask_line(b"  user: alice", ALL, &single), "  user: aaaaa");
        assert_eq!(mask_line(b"  user: alice", 0, &single), "  aaaa: aaaaa");
        assert_eq!(
            mask_line(b"  password: s3cret", ALL, &single),
            "  password: [redacted]"
        );
        assert_eq!(
            mask_line(b"apikey: abc123", 0, &ShapeAllow::none()),
            "aaaaaa: [redacted]"
        );
        // A secret-bearing menu: every value, and every line without structure.
        let bearing = ShapeAllow {
            secret_bearing: true,
            ..single
        };
        assert_eq!(mask_line(b"  name: x", ALL, &bearing), "  name: [redacted]");
        assert_eq!(mask_line(b"   any 12", 0, &bearing), "   [redacted]");
        // An empty secret value is redacted as well.
        assert_eq!(
            mask_line(b"  password:", ALL, &bearing),
            "  password: [redacted]"
        );
        assert_eq!(
            mask_line(b"junk \x1b[31m", 0, &ShapeAllow::none()),
            "aaaa ^*99a"
        );
    }

    /// A line is cut in its masked form, so what fits before the cut never depends on the
    /// length of a redacted value.
    #[test]
    fn the_cut_does_not_tell_a_secrets_length() {
        use super::{ShapeAllow, mask_line};
        let allow = ShapeAllow {
            list: true,
            names: vec!["name", "comment"],
            secret_names: vec!["password"],
            starts: vec![0],
            ..ShapeAllow::none()
        };
        let shapes: Vec<String> = [1, 10, 20]
            .iter()
            .map(|n| {
                let line = format!(
                    " 0 password=\"{}\" name=\"{}\" comment=\"{}\"",
                    "s".repeat(*n),
                    "x".repeat(120),
                    "y".repeat(120)
                );
                mask_line(line.as_bytes(), usize::MAX, &allow)
            })
            .collect();
        assert!(shapes[0].ends_with(" [cut]"), "{}", shapes[0]);
        assert_eq!(shapes[0], shapes[1]);
        assert_eq!(shapes[1], shapes[2]);
    }

    /// Structure stops where the parser stopped; a redacted value's continuation words
    /// and, in a secret-bearing menu, a comment are redacted.
    #[test]
    fn the_shape_follows_the_parser_and_the_redaction() {
        use super::{ShapeAllow, mask_line};
        let allow = ShapeAllow {
            list: true,
            names: vec!["name", "mtu", "password"],
            secret_names: vec!["password"],
            flags: "R".to_string(),
            ..ShapeAllow::none()
        };
        assert_eq!(
            mask_line(b" 0 R name=x bad mtu=5", 12, &allow),
            " 0 R name=a aaa aaa=9"
        );
        assert_eq!(
            mask_line(b" 0 R password=ab cd ef name=x", usize::MAX, &allow),
            " 0 R password=[redacted] [redacted] [redacted] name=a"
        );
        assert_eq!(
            mask_line(b" 0 password= name=x", usize::MAX, &allow),
            " 0 password=[redacted] name=a"
        );
        let bearing = ShapeAllow {
            secret_bearing: true,
            ..allow
        };
        assert_eq!(
            mask_line(b" 0 R ;;; door code", usize::MAX, &bearing),
            " 0 R ;;; [redacted]"
        );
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

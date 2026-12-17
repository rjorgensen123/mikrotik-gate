// SPDX-License-Identifier: MIT OR Apache-2.0
//! The strict parser for RouterOS console output. Crate-internal, and kept in this one
//! module so the forms it reads can be adjusted without touching anything else.
//!
//! It reads these forms (`DEVELOPMENT.md` says why these):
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
//!   `last-link-up-time=jan/02/2024 10:11:12`. A quoted value is never continued by a word.
//!   The console cuts a token longer than the line: the line ends with the token, no space
//!   after it, and the token goes on at the start of the next line, indented deeper than
//!   the record's field column — where its first field, or its `;;;` marker, begins. Such
//!   a line's first token is joined to the last value with no separator, an open quote
//!   carried across, and the rest of the line is read as fields; outside a quote, a first
//!   token that begins with a field name and `=` fails the reply. Before the first field, a
//!   line indented to where the comment's text began continues the comment, joined by a
//!   space — unless its first token is a field name and `=`: then the reply fails — and a
//!   `;;;` line adds a line to it.
//! - **The properties form**, `print`, for a menu that holds one record: one `name: value`
//!   per line, the value to the end of the line, trailing spaces removed. A `;;;` line
//!   before the first property is the record's comment.
//!   Read as frames ([`parse_frames`]), for an operation that redraws its output, a field name
//!   the frame already holds begins a new frame, and the reply is the last frame; a stream
//!   ([`FrameStream`]) hands out each frame as one record once it is whole. The fetched
//!   form ([`parse_fetched`]) is that, whose last frame holds `status`, `downloaded` and
//!   `data`.
//! - **The count form**, `print count-only`: exactly one line holding a non-negative whole
//!   number in ASCII digits, no greater than `u64` holds, nothing before or after it on the
//!   line. It is read as one record with one field, `count`.
//! - **The table form**: an optional `Columns:` line, a header line of column names from the
//!   catalogue's list for the operation, in its order — all of them, for `ping`, which prints
//!   no `Columns:` line —, then one row per line, then an optional last line of `name=value`
//!   pairs, the summary. A run of text in a row — the characters between spaces — belongs to
//!   the column whose name it overlaps in the header line; runs one after another in one
//!   column are its value; the last column takes the rest of the row. Each row is one record,
//!   its fields named by the header; the summary is a record of its own. For an operation
//!   that redraws the table, a `Columns:` line or a header line begins a new frame, and the
//!   reply is the last frame. Another header, a header that differs from its `Columns:`
//!   line, a second header line where the table is not redrawn, a blank line, or a run that
//!   overlaps no name or two, or one left of the run before it, fail.
//! - **The empty form**, an action's success, and `wol`'s: no output at all, read as no
//!   records. Any output fails, a line end alone included.
//!
//! And it recognises a small set of the console's own error lines
//! ([`device_message`]).
//!
//! Anything outside these forms fails the whole reply: a line it cannot place, a quote
//! that does not close, an escape it does not know, a record number out of
//! order, a field twice in one record, output that does not end with a line end, and
//! every control character other than the line end — terminal escape sequences
//! included. Bytes from 0x80 up are taken as they are, inside a value. The parser never
//! skips what it cannot read; on failure it says where, and hands back only the records
//! that were complete before that point.
//!
//! The parser also keeps, for the last lines it accepted, what it read where: the spans
//! of each number, flag word, comment, field name and value. [`shape`] builds the masked
//! shape of a failure from those spans, so what the shape shows as structure is what the
//! parser read, by construction. Text the parser did not accept is split into words by
//! the same token reader ([`word_end`], [`field_name`]).

use std::collections::{HashSet, VecDeque};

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
    /// The table form's summary line, when it has one.
    pub(crate) summary: Option<RawRecord>,
}

/// What a [`Span`] of an accepted line holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Part {
    /// A record's number.
    Number,
    /// A word of flags after a record's number.
    Flags,
    /// A `;;;` comment: the marker and its text, to the line's end.
    Comment,
    /// A field's name.
    Name,
    /// A piece of a field's value — all of it, or a word joined to it — with the offsets
    /// of the field's name, wherever that stands.
    Value { name: (usize, usize) },
}

/// Where the parser read one [`Part`]: offsets into the output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Span {
    part: Part,
    start: usize,
    end: usize,
}

/// A line the parser accepted, whole or up to where it stopped, and what it read on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Accepted {
    /// The offset of the line.
    at: usize,
    /// Whether the line started a record (list form) or is a property (properties form):
    /// the only lines whose number, flags and names [`shape`] shows.
    start: bool,
    /// What the parser read on the line, in order.
    spans: Vec<Span>,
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
    /// The lines [`shape`] shows that the parser accepted — the line it stopped at and the
    /// one before — with what it read on them: the only lines [`shape`] shows structure
    /// on.
    pub(crate) starts: Vec<Accepted>,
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

/// The length of the field name that begins `text`, when `sep` follows it: `=` in the
/// list form, `:` in the properties form. The one name reader of the parser and the
/// shape.
fn field_name(text: &[u8], sep: u8) -> Option<usize> {
    let n = text.iter().take_while(|b| is_name_char(**b)).count();
    (n > 0 && is_name_start(text[0]) && text.get(n) == Some(&sep)).then_some(n)
}

/// Where the quoted text `bytes` closes — the index of the closing quote, escapes
/// followed — or `None` when it does not.
fn quote_close(bytes: &[u8]) -> Option<usize> {
    quote_scan(bytes, false).ok()
}

/// [`quote_close`], for quoted text that goes on from an earlier piece: `escaped` when that
/// piece ended in the middle of an escape. `Err` holds the same for the end of `bytes`, so
/// each byte of a quoted value cut over several lines is scanned once.
fn quote_scan(bytes: &[u8], mut escaped: bool) -> Result<usize, bool> {
    for (i, b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if *b == b'\\' {
            escaped = true;
        } else if *b == b'"' {
            return Ok(i);
        }
    }
    Err(escaped)
}

/// The end of the token at `from`: the next space outside quotes, or the line's end. The
/// one token reader of the parser and the shape.
fn word_end(line: &[u8], from: usize) -> usize {
    let mut k = from;
    while k < line.len() && line[k] != b' ' {
        k = if line[k] == b'"' {
            quote_close(&line[k + 1..]).map_or(line.len(), |n| k + n + 2)
        } else {
            k + 1
        };
    }
    k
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
    list.finish()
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
    // A quoted value still open leaves its record unfinished, whatever follows.
    if list.pending.is_some() {
        return (list.records, start);
    }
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
    /// How many whole records a stream has taken out of `records`: they count for the
    /// record numbers, and a legend comes only before the first record.
    taken: usize,
    /// The record being read, and the offset of its first line.
    current: Option<(usize, RawRecord)>,
    /// The field names of the record being read, for the duplicate check.
    names: HashSet<String>,
    /// Whether the last value read was unquoted, so a word with no `=` continues it.
    continues: bool,
    /// The offset just past the line being read: a suffix of it, `s`, begins at
    /// `line_end - s.len()`.
    line_end: usize,
    /// The column where the first record's number ended. A later record's number begins
    /// no further right: the console aligns the numbers, and a line indented past that is
    /// a continuation — a wrapped comment that holds digits does not start a record.
    number_end: Option<usize>,
    /// The offsets of the last field's name.
    last_name: (usize, usize),
    /// The lines [`shape`] may show that the parser accepted: the line being read and the
    /// one before.
    lines: VecDeque<Accepted>,
    /// The record's field column: where its first field, or its `;;;` marker, begins. A
    /// line indented deeper may continue a value the console cut inside a token.
    field_col: Option<usize>,
    /// Before the record's first field, the column where the text of its last `;;;` line
    /// began: a line indented to it continues the comment, wrapped.
    comment_col: Option<usize>,
    /// Whether the line before was full — not blank, and not ending with a space — as a
    /// line the console cut inside a token is.
    prev_full: bool,
    /// Whether the line before ended with the record's last value: no field, flag or
    /// comment after it.
    value_at_end: bool,
    /// A quoted value whose closing quote has not come yet.
    pending: Option<Pending>,
}

/// A quoted value open at the end of its line, carried to the next.
struct Pending {
    /// The field's name, and its offsets.
    name: String,
    name_span: (usize, usize),
    /// The value's bytes after the opening quote so far, escapes not yet undone.
    raw: Vec<u8>,
    /// Whether `raw` ends in the middle of an escape.
    escaped: bool,
    /// The offset of the line the quote opened on, and of its field: where a quote that
    /// never closes is reported.
    line: usize,
    stop: usize,
    /// The lines [`shape`] shows for that report: the opening line and the one before.
    window: Vec<Accepted>,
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
            starts: std::mem::take(&mut self.lines).into(),
            stop,
        }
    }

    /// The failure of a quoted value that never closes: at the line it opened on, at its
    /// field, as when it is the output's last line.
    fn fail_pending(&mut self) -> Failure {
        let pending = self.pending.take();
        let (line, stop) = pending.as_ref().map_or((0, 0), |p| (p.line, p.stop));
        let mut failure =
            self.fail_at("a quoted value that does not close on its line", line, stop);
        if let Some(p) = pending {
            failure.starts = p.window;
        }
        failure
    }

    /// The offset of `suffix[pos]`, where `suffix` is a suffix of the line being read.
    fn offset(&self, suffix: &[u8], pos: usize) -> usize {
        self.line_end - suffix.len() + pos
    }

    /// Begin keeping the spans of the line at `at`; of the lines before it, only the last
    /// is kept.
    fn begin(&mut self, at: usize, start: bool) {
        while self.lines.len() > 1 {
            self.lines.pop_front();
        }
        self.lines.push_back(Accepted {
            at,
            start,
            spans: Vec::new(),
        });
    }

    /// Note what the parser read from `start` to `end` on the line being read: the first
    /// [`LINE_SPANS`] of the line, all [`shape`] can show.
    fn span(&mut self, part: Part, start: usize, end: usize) {
        if let Some(line) = self.lines.back_mut()
            && line.spans.len() < LINE_SPANS
        {
            line.spans.push(Span { part, start, end });
        }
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
        let trimmed = trim_start(text);
        let indent = text.len() - trimmed.len();
        // A line the console cut inside a token is full, and the next goes on with the
        // token, indented deeper than the record's fields; a line broken between fields
        // ends with a space where the console prints one.
        let cut = std::mem::take(&mut self.value_at_end)
            && self.prev_full
            && !trimmed.is_empty()
            && self.field_col.is_some_and(|col| indent > col);
        self.prev_full = text.last().is_some_and(|b| *b != b' ');
        if self.pending.is_some() {
            if !cut {
                return Err(self.fail_pending());
            }
            self.begin(at, false);
            return self.close_quote(at, trimmed);
        }
        if trimmed.is_empty() {
            self.continues = false;
            return Ok(());
        }
        if self.current.is_none()
            && self.records.is_empty()
            && self.taken == 0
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
            && self.taken == 0
            && record_start(text).is_none()
            && let Some(more) = parse_legend(trimmed).filter(|l| !l.is_empty())
        {
            self.add_legend(more, at)?;
            return Ok(());
        }
        if let Some((number, rest)) = self.record_start(text) {
            let expected = self.taken + self.records.len() + usize::from(self.current.is_some());
            if usize::try_from(number).ok() != Some(expected) {
                return Err(self.fail("a record number out of order", at));
            }
            if let Some((_, done)) = self.current.take() {
                self.records.push(done);
            }
            let number_end = text.len() - rest.len();
            if self.number_end.is_none() {
                self.number_end = Some(number_end);
            }
            self.begin(at, true);
            self.span(
                Part::Number,
                at + text.len() - trimmed.len(),
                at + number_end,
            );
            self.current = Some((at, RawRecord::default()));
            // A new set, not `clear`: clearing costs the largest capacity reached so far,
            // so one record of many fields would make every later record that costly.
            self.names = HashSet::new();
            self.continues = false;
            self.field_col = None;
            self.comment_col = None;
            return self.first_line(at, rest);
        }
        if text.first() == Some(&b' ') && self.current.is_some() {
            self.begin(at, false);
            let fieldless = self
                .current
                .as_ref()
                .is_some_and(|(_, record)| record.fields.is_empty());
            if let (true, Some(col)) = (fieldless, self.comment_col) {
                // A second `;;;` line, as v6 prints one, or the comment wrapped to the
                // column its text began at, as v7 wraps a long one.
                if trimmed.starts_with(b";;;") {
                    self.comment(at, trimmed, b'\n');
                    return Ok(());
                }
                if indent == col {
                    // A field there could be the comment's text or the record's first
                    // field.
                    if field_name(&trimmed[..word_end(trimmed, 0)], b'=').is_some() {
                        return Err(self.fail_at(
                            "a field at the column of the comment's text",
                            at,
                            self.offset(trimmed, 0),
                        ));
                    }
                    self.comment(at, trimmed, b' ');
                    return Ok(());
                }
            }
            if cut && self.continues {
                return self.cut_piece(at, trimmed);
            }
            return self.fields(at, text, false);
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
            let start = self.offset(rest, pos);
            if token.starts_with(b";;;") {
                self.field_col = Some(start - at);
                self.comment(at, &rest[pos..], b'\n');
                return Ok(());
            }
            if token.contains(&b'=') {
                return self.fields(at, &rest[pos..], false);
            }
            if !token.iter().all(|b| self.is_record_flag(*b)) {
                return Err(self.fail_at(
                    "something in the flag column that is not a flag",
                    at,
                    start,
                ));
            }
            if let Some((_, record)) = self.current.as_mut() {
                record.flags.extend(token.iter().map(|b| char::from(*b)));
            }
            self.span(Part::Flags, start, start + token.len());
            pos = token_end;
        }
    }

    /// A comment's line: `text`, the rest of the line, is a `;;;` line — the record's
    /// comment, or one more line of it, joined by `join` — or, after an earlier one, the
    /// comment's text wrapped, joined by a space.
    fn comment(&mut self, at: usize, text: &[u8], join: u8) {
        let start = self.offset(text, 0);
        let marked = text.starts_with(b";;;");
        let mut body = if marked { &text[3..] } else { text };
        if marked {
            let space = body.first() == Some(&b' ');
            body = &body[usize::from(space)..];
            self.comment_col = Some(start - at + 3 + usize::from(space));
        }
        let body = trim_end(body);
        if let Some((_, record)) = self.current.as_mut() {
            match record.comment.as_mut() {
                Some(comment) => {
                    comment.push(join);
                    comment.extend_from_slice(body);
                }
                None => record.comment = Some(body.to_vec()),
            }
        }
        self.span(Part::Comment, start, self.line_end);
    }

    /// A line that goes on with an unquoted value the console cut inside a token: its
    /// first token, `text`'s, is joined to the value with no separator, and the rest of
    /// the line is read as fields. A piece that begins with a field name and `=` could be
    /// the value's rest or a field: the reply fails.
    fn cut_piece(&mut self, at: usize, text: &[u8]) -> Result<(), Failure> {
        let end = text.iter().position(|b| *b == b' ').unwrap_or(text.len());
        let piece = &text[..end];
        let start = self.offset(text, 0);
        // The piece is its field's in the shape, also when it fails the reply: a failure
        // stops after it.
        let name = self.last_name;
        self.span(Part::Value { name }, start, start + end);
        if piece.iter().any(|b| matches!(b, b'"' | b'\\')) {
            return Err(self.fail_at(
                "an unquoted value that holds a quote or a backslash",
                at,
                start + end,
            ));
        }
        if field_name(piece, b'=').is_some() {
            return Err(self.fail_at(
                "a value cut onto a line that begins with a field",
                at,
                start + end,
            ));
        }
        if let Some((_, value)) = self.current.as_mut().and_then(|(_, r)| r.fields.last_mut()) {
            value.extend_from_slice(piece);
        }
        self.fields(at, &text[end..], true)
    }

    /// A line that goes on with a quoted value the console cut inside a token: `text`, the
    /// line after its indent, up to the closing quote, if it comes, is joined to the value
    /// with no separator, and the rest of the line is read as fields.
    fn close_quote(&mut self, at: usize, text: &[u8]) -> Result<(), Failure> {
        let start = self.offset(text, 0);
        let Some(mut pending) = self.pending.take() else {
            return Ok(());
        };
        let name = pending.name_span;
        let close = match quote_scan(text, pending.escaped) {
            Ok(close) => close,
            Err(escaped) => {
                pending.raw.extend_from_slice(text);
                pending.escaped = escaped;
                self.pending = Some(pending);
                self.span(Part::Value { name }, start, self.line_end);
                self.value_at_end = true;
                return Ok(());
            }
        };
        pending.raw.extend_from_slice(&text[..close]);
        // As for a cut piece: the value's rest is its field's in the shape, a failure
        // stops after it — after the whole token, when the close is followed by more.
        let spaced = close + 1 == text.len() || text[close + 1] == b' ';
        let end = start
            + if spaced {
                close + 1
            } else {
                word_end(text, close + 1)
            };
        self.span(Part::Value { name }, start, end);
        if !spaced {
            return Err(self.fail_at(
                "a quoted value followed by something other than a space",
                at,
                end,
            ));
        }
        let value = match unescape_all(&pending.raw) {
            Ok(value) => value,
            Err(reason) => return Err(self.fail_at(reason, at, end)),
        };
        if let Some((_, record)) = self.current.as_mut() {
            record.fields.push((pending.name, value));
        }
        self.continues = false;
        self.fields(at, &text[close + 1..], true)
    }

    /// `name=value` fields, separated by spaces, to the end of the line. `value_before`:
    /// whether what came before `line` on the line ended with a value.
    fn fields(&mut self, at: usize, line: &[u8], value_before: bool) -> Result<(), Failure> {
        let mut pos = 0;
        let mut at_value = value_before;
        loop {
            while line.get(pos) == Some(&b' ') {
                pos += 1;
            }
            if pos >= line.len() {
                self.value_at_end = at_value;
                return Ok(());
            }
            let end = word_end(line, pos);
            let word = &line[pos..end];
            let stop = self.offset(line, pos);
            let Some(n) = field_name(word, b'=') else {
                let plain = !word.iter().any(|b| matches!(b, b'"' | b'=' | b'\\'));
                let last = self.current.as_mut().and_then(|(_, r)| r.fields.last_mut());
                match last {
                    Some((_, value)) if self.continues && plain => {
                        value.push(b' ');
                        value.extend_from_slice(word);
                        let name = self.last_name;
                        self.span(Part::Value { name }, stop, stop + word.len());
                        at_value = true;
                        pos = end;
                        continue;
                    }
                    // A word in a value's place that cannot continue it is still the
                    // value's in the shape: the failure stops after it.
                    Some(_) if self.continues => {
                        let name = self.last_name;
                        let end = stop + word.len();
                        self.span(Part::Value { name }, stop, end);
                        return Err(self.fail_at(
                            "a word that is neither a field nor part of a value",
                            at,
                            end,
                        ));
                    }
                    _ => {
                        return Err(self.fail_at(
                            "a word that is neither a field nor part of a value",
                            at,
                            stop,
                        ));
                    }
                }
            };
            let raw = &word[n + 1..];
            // A quote still open at the line's end: the value may go on on the next line.
            let open = match raw.strip_prefix(b"\"") {
                Some(inner) => quote_scan(inner, false).err(),
                None => None,
            };
            let read = match open {
                Some(_) => None,
                None => match read_value(raw) {
                    Ok(read) => Some(read),
                    Err(reason) => return Err(self.fail_at(reason, at, stop)),
                },
            };
            if self.current.is_none() {
                return Err(self.fail_at("a field outside a record", at, stop));
            }
            let name = String::from_utf8_lossy(&word[..n]).into_owned();
            if !self.names.insert(name.clone()) {
                return Err(self.fail_at("a field that appears twice in one record", at, stop));
            }
            if self.field_col.is_none() {
                self.field_col = Some(stop - at);
            }
            self.last_name = (stop, stop + n);
            self.span(Part::Name, stop, stop + n);
            self.span(
                Part::Value {
                    name: self.last_name,
                },
                stop + n + 1,
                stop + word.len(),
            );
            let Some((value, quoted)) = read else {
                // `word` runs to the line's end.
                self.pending = Some(Pending {
                    name,
                    name_span: self.last_name,
                    raw: raw[1..].to_vec(),
                    escaped: open.unwrap_or(false),
                    line: at,
                    stop,
                    window: self.lines.iter().cloned().collect(),
                });
                self.value_at_end = true;
                return Ok(());
            };
            if let Some((_, record)) = self.current.as_mut() {
                record.fields.push((name, value));
            }
            self.continues = !quoted;
            at_value = true;
            pos = end;
        }
    }

    fn finish(mut self) -> Result<Parsed, Failure> {
        if self.pending.is_some() {
            return Err(self.fail_pending());
        }
        if let Some((_, record)) = self.current.take() {
            self.records.push(record);
        }
        Ok(Parsed {
            legend: self.legend,
            records: self.records,
            summary: None,
        })
    }
}

/// The list form read as it comes, for a stream (`print detail follow without-paging`): the
/// lines that have ended are read as the list form is, and each record is handed out once it
/// is whole — the next record has begun, or the device ended the command — exactly when the
/// list form holds it complete. Offsets count from the stream's first byte.
#[derive(Default)]
pub(crate) struct ListStream {
    list: List,
    /// What has arrived of a line that has not ended.
    partial: Vec<u8>,
    /// The offset of `partial`'s first byte.
    offset: usize,
}

impl ListStream {
    /// Read `data`, the next of the stream's output: the records that are whole once the
    /// lines that ended are read, in order. A failure carries the whole records read before
    /// it in this call. Only `data` is searched for a line end: `partial` holds none, so each
    /// byte is looked at a bounded number of times however the output is cut into pieces.
    pub(crate) fn push(&mut self, data: &[u8]) -> Result<Vec<RawRecord>, Failure> {
        let before = self.partial.len();
        self.partial.extend_from_slice(data);
        let Some(last) = data.iter().rposition(|b| *b == b'\n').map(|at| before + at) else {
            return Ok(Vec::new());
        };
        let ended: Vec<u8> = self.partial.drain(..=last).collect();
        let base = self.offset;
        self.offset += ended.len();
        for line in Lines::new(&ended) {
            match line {
                Ok((at, text)) => self.list.line(base + at, text)?,
                Err((reason, at, stop)) => {
                    return Err(self.list.fail_at(reason, base + at, base + stop));
                }
            }
        }
        Ok(self.take())
    }

    /// The end of the stream's output, when the device ended the command: the record being
    /// read is whole. A line that did not end, or a quoted value that did not close, fails.
    pub(crate) fn finish(&mut self) -> Result<Vec<RawRecord>, Failure> {
        if !self.partial.is_empty() {
            let at = self.offset;
            return Err(self.list.fail_at(
                "the output does not end with a line end: it is cut off",
                at,
                at,
            ));
        }
        if self.list.pending.is_some() {
            return Err(self.list.fail_pending());
        }
        if let Some((_, done)) = self.list.current.take() {
            self.list.records.push(done);
        }
        Ok(self.take())
    }

    /// Whether a record has begun: before it, the output may be one of the console's error
    /// lines.
    pub(crate) fn begun(&self) -> bool {
        self.list.taken > 0 || !self.list.records.is_empty() || self.list.current.is_some()
    }

    /// The whole records read so far, taken out.
    fn take(&mut self) -> Vec<RawRecord> {
        let records = std::mem::take(&mut self.list.records);
        self.list.taken += records.len();
        records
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

/// A value as [`word_end`] delimits it: quoted or not. Returns the bytes with escaping
/// undone, and whether it was quoted.
fn read_value(raw: &[u8]) -> Result<(Vec<u8>, bool), &'static str> {
    let Some(inner) = raw.strip_prefix(b"\"") else {
        if raw.iter().any(|b| matches!(b, b'"' | b'\\')) {
            return Err("an unquoted value that holds a quote or a backslash");
        }
        return Ok((raw.to_vec(), false));
    };
    let Some(close) = quote_close(inner) else {
        return Err("a quoted value that does not close on its line");
    };
    if close + 1 != inner.len() {
        return Err("a quoted value followed by something other than a space");
    }
    Ok((unescape_all(&inner[..close])?, true))
}

/// The bytes of a quoted value, between its quotes, with the console's escapes undone.
fn unescape_all(inner: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut value = Vec::with_capacity(inner.len());
    let mut i = 0;
    while let Some(&c) = inner.get(i) {
        if c == b'\\' {
            let (byte, len) = unescape(&inner[i + 1..])?;
            value.push(byte);
            i += 1 + len;
        } else {
            value.push(c);
            i += 1;
        }
    }
    Ok(value)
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
    parse_properties(out, false)
}

/// Read the properties form as frames, the output of an operation that redraws it while it
/// runs (`bandwidth-test`): a field name the frame already holds begins a new frame, each
/// frame is read as strictly as [`parse_single`] reads one record, and the reply is one
/// record, the last frame.
pub(crate) fn parse_frames(out: &[u8]) -> Result<Parsed, Failure> {
    parse_properties(out, true)
}

/// The fields the last frame of `fetch` must hold.
const FETCHED: &[&str] = &["status", "downloaded", "data"];

/// Read the fetched form, `fetch` into memory: the properties form as frames
/// ([`parse_frames`]), whose last frame holds `status`, `downloaded` and `data`. A last frame
/// without one of them fails.
pub(crate) fn parse_fetched(out: &[u8]) -> Result<Parsed, Failure> {
    let parsed = parse_frames(out)?;
    let whole = parsed.records.iter().all(|record| {
        FETCHED
            .iter()
            .all(|name| record.fields.iter().any(|(held, _)| held == name))
    });
    if !whole {
        return Err(Failure {
            reason: "the last frame of a fetch lacks status, downloaded or data",
            accepted: Vec::new(),
            at: 0,
            line: 0,
            starts: Vec::new(),
            stop: 0,
        });
    }
    Ok(parsed)
}

/// Read the properties form, one record, or, with `frames`, the last of its frames.
fn parse_properties(out: &[u8], frames: bool) -> Result<Parsed, Failure> {
    let mut properties = Properties::new(frames);
    for line in Lines::new(out) {
        match line {
            // A frame the next one ended is not the reply: only the last is.
            Ok((at, text)) => drop(properties.line(at, text)?),
            Err((reason, line, stop)) => return Err(properties.fail(reason, line, stop)),
        }
    }
    if properties.record.fields.is_empty() {
        return Err(Failure {
            reason: "no properties in the output",
            accepted: Vec::new(),
            at: 0,
            line: 0,
            starts: properties.lines.into(),
            stop: 0,
        });
    }
    Ok(Parsed {
        legend: Vec::new(),
        records: vec![properties.record],
        summary: None,
    })
}

/// The properties form read a line at a time: one record, or, with `frames`, a sequence of
/// frames, where a field name the frame already holds begins the next.
struct Properties {
    frames: bool,
    /// The record, or the frame, being read.
    record: RawRecord,
    /// Its field names, for the duplicate check and the start of the next frame.
    names: HashSet<String>,
    /// The offset of its first line.
    start: usize,
    /// The last two lines accepted, with what was read on them, for the shape.
    lines: VecDeque<Accepted>,
}

impl Properties {
    fn new(frames: bool) -> Properties {
        Properties {
            frames,
            record: RawRecord::default(),
            names: HashSet::new(),
            start: 0,
            lines: VecDeque::new(),
        }
    }

    /// A failure on the line at `line`, at the byte at `stop`. A reply's one record is
    /// accepted only once the output has ended: nothing is accepted, and what is dropped
    /// begins at the output's start.
    fn fail(&self, reason: &'static str, line: usize, stop: usize) -> Failure {
        Failure {
            reason,
            accepted: Vec::new(),
            at: 0,
            line,
            starts: self.lines.iter().cloned().collect(),
            stop,
        }
    }

    /// Keep `line` among the last two lines accepted.
    fn keep(&mut self, line: Accepted) {
        if self.lines.len() == 2 {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
    }

    /// Whether the record, or the frame, being read has begun: a property or a comment.
    fn begun(&self) -> bool {
        !self.record.fields.is_empty() || self.record.comment.is_some()
    }

    /// Read `text`, the line at `at` without its line end. The frame it ended, when its
    /// field name begins the next one.
    fn line(&mut self, at: usize, text: &[u8]) -> Result<Option<RawRecord>, Failure> {
        if is_blank(text) {
            return Ok(None);
        }
        let trimmed = trim_start(text);
        let indent = at + text.len() - trimmed.len();
        // A `;;;` line before the first property is the record's comment, as in the list
        // form: `/system routerboard print` begins with one after a firmware upgrade.
        if let Some(comment) = trimmed.strip_prefix(b";;;")
            && self.record.fields.is_empty()
            && self.record.comment.is_none()
        {
            let comment = trim_end(comment);
            self.record.comment = Some(comment.strip_prefix(b" ").unwrap_or(comment).to_vec());
            self.start = at;
            self.keep(Accepted {
                at,
                start: false,
                spans: vec![Span {
                    part: Part::Comment,
                    start: indent,
                    end: at + text.len(),
                }],
            });
            return Ok(None);
        }
        let Some(name_len) = field_name(trimmed, b':') else {
            return Err(self.fail("a line that is not a name: value property", at, at));
        };
        let rest = &trimmed[name_len + 1..];
        let value = match rest.first() {
            None => &[][..],
            Some(b' ') => trim_end(&rest[1..]),
            Some(_) => {
                return Err(self.fail("a property whose name is not followed by ': '", at, at));
            }
        };
        let name = String::from_utf8_lossy(&trimmed[..name_len]).into_owned();
        let mut ended = None;
        if self.frames && self.names.contains(&name) {
            // A name the frame already holds begins the next frame.
            ended = Some(std::mem::take(&mut self.record));
            self.names.clear();
        }
        if !self.begun() {
            self.start = at;
        }
        if !self.names.insert(name.clone()) {
            return Err(self.fail("a property that appears twice", at, at));
        }
        self.record.fields.push((name, value.to_vec()));
        let name = (indent, indent + name_len);
        let value_start = name.1 + 1 + usize::from(!value.is_empty());
        self.keep(Accepted {
            at,
            start: true,
            spans: vec![
                Span {
                    part: Part::Name,
                    start: name.0,
                    end: name.1,
                },
                Span {
                    part: Part::Value { name },
                    start: value_start,
                    end: value_start + value.len(),
                },
            ],
        });
        Ok(ended)
    }
}

/// The properties form as frames, read as it comes, for a stream (a monitor without
/// `once`): the lines that have ended are read as [`parse_frames`] reads them, and each frame
/// is handed out once it is whole — the next frame has begun, or the device ended the
/// command. Offsets count from the stream's first byte.
pub(crate) struct FrameStream {
    properties: Properties,
    /// How many whole frames have been handed out.
    taken: usize,
    /// What has arrived of a line that has not ended.
    partial: Vec<u8>,
    /// The offset of `partial`'s first byte.
    offset: usize,
}

impl Default for FrameStream {
    fn default() -> FrameStream {
        FrameStream {
            properties: Properties::new(true),
            taken: 0,
            partial: Vec::new(),
            offset: 0,
        }
    }
}

impl FrameStream {
    /// Read `data`, the next of the stream's output: the frames that are whole once the
    /// lines that ended are read, in order. A failure carries the whole frames read before
    /// it in this call. Only `data` is searched for a line end: `partial` holds none, so each
    /// byte is looked at a bounded number of times however the output is cut into pieces.
    pub(crate) fn push(&mut self, data: &[u8]) -> Result<Vec<RawRecord>, Failure> {
        let before = self.partial.len();
        self.partial.extend_from_slice(data);
        let Some(last) = data.iter().rposition(|b| *b == b'\n').map(|at| before + at) else {
            return Ok(Vec::new());
        };
        let ended: Vec<u8> = self.partial.drain(..=last).collect();
        let base = self.offset;
        self.offset += ended.len();
        let mut whole = Vec::new();
        for line in Lines::new(&ended) {
            let read = match line {
                Ok((at, text)) => self.properties.line(base + at, text),
                Err((reason, at, stop)) => {
                    Err(self.properties.fail(reason, base + at, base + stop))
                }
            };
            match read {
                Ok(Some(frame)) => whole.push(frame),
                Ok(None) => {}
                Err(failure) => return Err(self.failed(failure, whole)),
            }
        }
        self.taken += whole.len();
        Ok(whole)
    }

    /// The end of the stream's output, when the device ended the command: the frame being
    /// read is whole. A line that did not end, or a frame of only a comment, fails.
    pub(crate) fn finish(&mut self) -> Result<Vec<RawRecord>, Failure> {
        if !self.partial.is_empty() {
            let at = self.offset;
            let failure = self.properties.fail(
                "the output does not end with a line end: it is cut off",
                at,
                at,
            );
            return Err(self.failed(failure, Vec::new()));
        }
        if !self.properties.begun() {
            return Ok(Vec::new());
        }
        if self.properties.record.fields.is_empty() {
            let at = self.properties.start;
            let failure = self.properties.fail("no properties in the output", at, at);
            return Err(self.failed(failure, Vec::new()));
        }
        self.properties.names.clear();
        self.taken += 1;
        Ok(vec![std::mem::take(&mut self.properties.record)])
    }

    /// Whether a frame has begun: before it, the output may be one of the console's error
    /// lines.
    pub(crate) fn begun(&self) -> bool {
        self.taken > 0 || self.properties.begun()
    }

    /// `failure` as the stream's: it carries `whole`, the frames read before it in this
    /// call, and what is dropped begins at the frame being read, or at the failing line
    /// when none has begun.
    fn failed(&self, failure: Failure, whole: Vec<RawRecord>) -> Failure {
        let at = if self.properties.begun() {
            self.properties.start
        } else {
            failure.line
        };
        Failure {
            accepted: whole,
            at,
            ..failure
        }
    }
}

/// The reader of a stream's output, by the form its operation prints: the list form
/// ([`ListStream`]), or the properties form as frames ([`FrameStream`]).
pub(crate) enum StreamReader {
    List(Box<ListStream>),
    Frames(FrameStream),
}

impl StreamReader {
    /// The reader of the properties form as frames when `frames` holds, of the list form
    /// otherwise.
    pub(crate) fn new(frames: bool) -> StreamReader {
        if frames {
            StreamReader::Frames(FrameStream::default())
        } else {
            StreamReader::List(Box::default())
        }
    }

    /// [`ListStream::push`] or [`FrameStream::push`].
    pub(crate) fn push(&mut self, data: &[u8]) -> Result<Vec<RawRecord>, Failure> {
        match self {
            StreamReader::List(list) => list.push(data),
            StreamReader::Frames(frames) => frames.push(data),
        }
    }

    /// [`ListStream::finish`] or [`FrameStream::finish`].
    pub(crate) fn finish(&mut self) -> Result<Vec<RawRecord>, Failure> {
        match self {
            StreamReader::List(list) => list.finish(),
            StreamReader::Frames(frames) => frames.finish(),
        }
    }

    /// [`ListStream::begun`] or [`FrameStream::begun`].
    pub(crate) fn begun(&self) -> bool {
        match self {
            StreamReader::List(list) => list.begun(),
            StreamReader::Frames(frames) => frames.begun(),
        }
    }
}

/// Read the count form: `print count-only`. The output is exactly one line holding a
/// non-negative whole number in ASCII digits, nothing before or after it on the line; empty
/// output, a sign, a space or any other character, a further line, or a number greater than
/// `u64` holds fails. The one record has one field, `count`, holding the digits as the
/// device wrote them.
pub(crate) fn parse_count(out: &[u8]) -> Result<Parsed, Failure> {
    let fail = |reason, line, stop| Failure {
        reason,
        accepted: Vec::new(),
        at: 0,
        line,
        starts: Vec::new(),
        stop,
    };
    let mut lines = Lines::new(out);
    let (at, text) = match lines.next() {
        None => return Err(fail("no count in the output: it is empty", 0, 0)),
        Some(Err((reason, line, stop))) => return Err(fail(reason, line, stop)),
        Some(Ok(line)) => line,
    };
    if let Some(next) = lines.next() {
        let line = match next {
            Ok((line, _)) | Err((_, line, _)) => line,
        };
        return Err(fail(
            "more than one line in the output of a count",
            line,
            line,
        ));
    }
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return Err(fail(
            "a count that is not a whole number in ASCII digits alone",
            at,
            at,
        ));
    }
    // Only ASCII digits are left, so the text is UTF-8; `u64` refuses a number beyond it.
    if std::str::from_utf8(text)
        .ok()
        .and_then(|digits| digits.parse::<u64>().ok())
        .is_none()
    {
        return Err(fail("a count greater than u64 holds", at, at));
    }
    Ok(Parsed {
        legend: Vec::new(),
        records: vec![RawRecord {
            fields: vec![("count".to_string(), text.to_vec())],
            ..RawRecord::default()
        }],
        summary: None,
    })
}

/// Read the empty form: an action's success, and `wol`'s, no output at all. It gives no
/// records; any output, a line end alone included, fails.
pub(crate) fn parse_empty(out: &[u8]) -> Result<Parsed, Failure> {
    if out.is_empty() {
        return Ok(Parsed::default());
    }
    Err(Failure {
        reason: "output where the action prints nothing when it succeeds",
        accepted: Vec::new(),
        at: 0,
        line: 0,
        starts: Vec::new(),
        stop: 0,
    })
}

/// One column of a table's header line: its name, and where the name stands on the line,
/// from its first byte to the byte after its last.
struct Column<'a> {
    name: &'a [u8],
    start: usize,
    end: usize,
}

/// The runs of text of `line` — the characters between spaces — each with where it stands,
/// from its first byte to the byte after its last.
fn runs(line: &[u8]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(start) = (at..line.len()).find(|k| line[*k] != b' ') {
        let end = (start..line.len())
            .find(|k| line[*k] == b' ')
            .unwrap_or(line.len());
        found.push((start, end));
        at = end;
    }
    found
}

/// The word a table's `Columns:` line begins with.
const COLUMNS_LINE: &[u8] = b"Columns:";

/// The names of a `Columns:` line: `Columns: ` and the names joined by `, `, trailing spaces
/// removed. `None` when the line is not in that form.
fn columns_names(line: &[u8]) -> Option<Vec<&[u8]>> {
    let names = trim_end(line).strip_prefix(b"Columns: ")?;
    let mut found = Vec::new();
    let mut rest = names;
    loop {
        let (name, after) = match rest.windows(2).position(|pair| pair == b", ") {
            Some(at) => (&rest[..at], Some(&rest[at + 2..])),
            None => (rest, None),
        };
        if name.is_empty() || name.contains(&b' ') || name.contains(&b',') {
            return None;
        }
        found.push(name);
        match after {
            Some(after) => rest = after,
            None => return Some(found),
        }
    }
}

/// The columns of `line`, when it is a header line for an operation that can print
/// `columns`, in the device's order: one or more runs of text, each one of `columns`, in their
/// order — every one of them, when `whole`. `None` for any other line.
fn header<'a>(line: &'a [u8], columns: &[&str], whole: bool) -> Option<Vec<Column<'a>>> {
    let found = runs(line);
    if found.is_empty() {
        return None;
    }
    let mut next = 0;
    let mut read = Vec::new();
    for (start, end) in found {
        let name = &line[start..end];
        let at = next
            + columns
                .get(next..)?
                .iter()
                .position(|column| column.as_bytes() == name)?;
        if whole && at != next {
            return None;
        }
        next = at + 1;
        read.push(Column { name, start, end });
    }
    (!whole || next == columns.len()).then_some(read)
}

/// Whether `line` is a table's summary: one or more runs, each a field name, `=` and a
/// value.
fn is_summary(line: &[u8]) -> bool {
    let found = runs(line);
    !found.is_empty()
        && found
            .iter()
            .all(|(start, end)| field_name(&line[*start..*end], b'=').is_some())
}

/// One row of a table as a record: each run of text belongs to the column whose name it
/// overlaps; runs one after another in one column are its value, the spaces between them
/// included; the last column takes the rest of the row, trailing spaces removed. A column with
/// no run gives no field. `Err` holds why the row cannot be read and the offset in the line
/// where that is.
fn table_row(line: &[u8], columns: &[Column<'_>]) -> Result<RawRecord, (&'static str, usize)> {
    let found = runs(line);
    if found.is_empty() {
        return Err(("a blank line in a table", 0));
    }
    let last = columns.len().saturating_sub(1);
    let name = |n: usize| String::from_utf8_lossy(columns[n].name).into_owned();
    let mut fields: Vec<(String, Vec<u8>)> = Vec::new();
    // The column being read, and where its value begins and ends so far.
    let mut current: Option<(usize, usize, usize)> = None;
    for (start, end) in found {
        let overlapped: Vec<usize> = columns
            .iter()
            .enumerate()
            .filter(|(_, column)| column.start < end && start < column.end)
            .map(|(n, _)| n)
            .collect();
        let n = match overlapped.as_slice() {
            [n] => *n,
            [] => return Err(("a run of text in a row overlaps no column's name", start)),
            _ => {
                return Err((
                    "a run of text in a row overlaps more than one column's name",
                    start,
                ));
            }
        };
        match current {
            Some((held, from, _)) if held == n => current = Some((n, from, end)),
            Some((held, _, _)) if n < held => {
                return Err((
                    "a run of text in a row overlaps a column's name left of the run before it",
                    start,
                ));
            }
            _ => {
                if let Some((held, from, to)) = current {
                    fields.push((name(held), line[from..to].to_vec()));
                }
                current = Some((n, start, end));
            }
        }
        if n == last {
            let from = current.map_or(start, |(_, from, _)| from);
            fields.push((name(n), trim_end(&line[from..]).to_vec()));
            current = None;
            break;
        }
    }
    if let Some((held, from, to)) = current {
        fields.push((name(held), line[from..to].to_vec()));
    }
    Ok(RawRecord {
        fields,
        ..RawRecord::default()
    })
}

/// A table's summary line, which [`is_summary`] holds, as a record: each run a field.
/// `Err` holds why it cannot be read and the offset in the line where that is.
fn table_summary(line: &[u8]) -> Result<RawRecord, (&'static str, usize)> {
    let mut fields: Vec<(String, Vec<u8>)> = Vec::new();
    for (start, end) in runs(line) {
        let run = &line[start..end];
        let Some(n) = field_name(run, b'=') else {
            return Err(("a run of the summary is not a name and a value", start));
        };
        // A field name holds only ASCII, so it is UTF-8.
        let name = String::from_utf8_lossy(&run[..n]).into_owned();
        if fields.iter().any(|(held, _)| *held == name) {
            return Err(("a field twice in the summary of a table", start));
        }
        fields.push((name, run[n + 1..].to_vec()));
    }
    Ok(RawRecord {
        fields,
        ..RawRecord::default()
    })
}

/// Read the table form (`DEVELOPMENT.md`, «The output forms») of an operation that can print
/// `columns`, in the device's order.
///
/// When the operation does not `refresh` (`ping`), the output is one table: a header line
/// holding exactly `columns`, in that order, then one row per line, then an optional last line
/// of `name=value` pairs, the summary; a second header line fails.
///
/// When it refreshes (`traceroute`, `torch`, the scans), the output is a sequence of frames.
/// A frame is an optional `Columns:` line, a header line, its rows and an optional last line
/// of `name=value` pairs; a `Columns:` line, or a header line that does not follow one, begins
/// the next frame. A header line names one or more of `columns`, in their order; a `Columns:`
/// line names the header's columns but `#`, joined by `, `. Each frame is read as strictly as
/// one table, and the reply is the last frame: its rows, and its summary.
///
/// A run of text in a row — the characters between spaces — belongs to the column whose name
/// it overlaps in the header line, since the device aligns some columns to the right; runs one
/// after another in one column are its value, the spaces between them included, and the last
/// column takes the rest of the row, trailing spaces removed. Each row is one record, its
/// fields named by the header as the device wrote it; a column with no run gives no field.
/// The summary is a record of its own. Empty output, another header, a `Columns:` line not in
/// its form, not followed by a header line or naming other columns than the header, a blank
/// line, a run that overlaps no column's name or more than one, or one left of the run before
/// it, and a field twice in the summary fail; the rows of the frame read before the failure
/// are handed back.
pub(crate) fn parse_table(out: &[u8], columns: &[&str], refresh: bool) -> Result<Parsed, Failure> {
    let fail = |reason, accepted, line, stop| Failure {
        reason,
        accepted,
        at: line,
        line,
        starts: Vec::new(),
        stop,
    };
    let mut read: Vec<(usize, &[u8])> = Vec::new();
    let mut broken = None;
    for line in Lines::new(out) {
        match line {
            Ok(line) => read.push(line),
            Err(error) => {
                broken = Some(error);
                break;
            }
        }
    }
    if read.is_empty() {
        let (reason, line, stop) =
            broken.unwrap_or(("no header line in the output: it is empty", 0, 0));
        return Err(fail(reason, Vec::new(), line, stop));
    }
    // Where a frame begins, in a table the device redraws.
    let begins_frame = |line: &[u8]| {
        refresh && (line.starts_with(COLUMNS_LINE) || header(line, columns, false).is_some())
    };
    let mut next = 0;
    loop {
        let (begin_at, begin) = read[next];
        let listed = if refresh && begin.starts_with(COLUMNS_LINE) {
            let Some(names) = columns_names(begin) else {
                return Err(fail(
                    "a Columns: line not in the form Columns: NAME, NAME",
                    Vec::new(),
                    begin_at,
                    begin_at,
                ));
            };
            next += 1;
            if next == read.len() {
                let (reason, line, stop) = broken.unwrap_or((
                    "a Columns: line with no header line after it",
                    begin_at,
                    begin_at,
                ));
                return Err(fail(reason, Vec::new(), line, stop));
            }
            Some(names)
        } else {
            None
        };
        let (header_at, header_line) = read[next];
        let Some(head) = header(header_line, columns, !refresh) else {
            return Err(fail(
                "a table header the catalogue does not expect for the operation",
                Vec::new(),
                header_at,
                header_at,
            ));
        };
        if let Some(listed) = listed {
            let named: Vec<&[u8]> = head
                .iter()
                .map(|column| column.name)
                .filter(|name| *name != b"#")
                .collect();
            if named != listed {
                return Err(fail(
                    "a table header that differs from its Columns: line",
                    Vec::new(),
                    header_at,
                    header_at,
                ));
            }
        }
        next += 1;
        let end = (next..read.len())
            .find(|k| begins_frame(read[*k].1))
            .unwrap_or(read.len());
        let last_frame = end == read.len();
        let lines = &read[next..end];
        // The summary is the frame's last line; in the last frame, only when the output ends
        // there.
        let summary_line = match lines.last() {
            Some(line) if is_summary(line.1) && !(last_frame && broken.is_some()) => Some(*line),
            _ => None,
        };
        let rows = &lines[..lines.len() - usize::from(summary_line.is_some())];
        let mut records = Vec::new();
        for (at, line) in rows {
            if !refresh && header(line, columns, true).is_some() {
                return Err(fail("a second header line in a table", records, *at, *at));
            }
            match table_row(line, &head) {
                Ok(record) => records.push(record),
                Err((reason, offset)) => return Err(fail(reason, records, *at, at + offset)),
            }
        }
        if last_frame && let Some((reason, line, stop)) = broken {
            return Err(fail(reason, records, line, stop));
        }
        let summary = match summary_line {
            None => None,
            Some((at, line)) => match table_summary(line) {
                Ok(summary) => Some(summary),
                Err((reason, offset)) => return Err(fail(reason, records, at, at + offset)),
            },
        };
        if last_frame {
            return Ok(Parsed {
                legend: Vec::new(),
                records,
                summary,
            });
        }
        next = end;
    }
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

/// The console's confirmation prompt, when the output ends with one: its last line that is
/// not blank, without trailing spaces, ends with `[y/N]:` and holds only printable ASCII. The
/// output may end with that line or with line ends after it; the lines before it are not
/// kept. `None` for anything else.
pub(crate) fn prompt(out: &[u8]) -> Option<DeviceMessage> {
    let line = out
        .split(|b| *b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .rfind(|line| !is_blank(line))?;
    let line = trim_end(line);
    if !line.ends_with(PROMPT) || !line.iter().all(|b| (b' '..=b'~').contains(b)) {
        return None;
    }
    Some(DeviceMessage {
        bad_command: None,
        kind: crate::error::DeviceErrorKind::Prompted,
        line: String::from_utf8(line.to_vec()).ok()?,
    })
}

/// How the console's confirmation prompt ends.
const PROMPT: &[u8] = b"[y/N]:";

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

/// The most spans the parser keeps of one line. Each span, with what stands between it and
/// the span before, adds at least one character to the masked line, so a span past these
/// falls past the cut at [`SHAPE_LINE`], and a line's shape is the same without it.
const LINE_SPANS: usize = SHAPE_LINE;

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
    /// The lines the parser accepted, with what it read on them ([`Failure::starts`]): the
    /// only lines that show structure.
    pub(crate) starts: Vec<Accepted>,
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
    let mut lines = Vec::new();
    if start > 0 {
        let before = out[..start - 1]
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |n| n + 1);
        lines.push(format!(
            "line {}: «{}»",
            number - 1,
            mask_line(out, before, allow)
        ));
    }
    lines.push(format!("line {number}: «{}»", mask_line(out, start, allow)));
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

/// The line of `out` that begins at `from`, every byte replaced by its [`class`] — but
/// for what `allow` lets through as it is, and what it redacts — cut at [`SHAPE_LINE`]
/// characters of the result.
///
/// Only a line the parser accepted ([`ShapeAllow::starts`]) shows anything of its own,
/// and only what it read before it stopped. On a line that started a record: the record
/// number, the legend's flags right after it (a word of at most four), the `;;;` marker
/// with its comment masked — `[redacted]` in a secret-bearing menu — and each catalogued
/// field name directly before its `=`. On a property: a catalogued name before its `:`.
/// Wherever the parser read a field's value, a value [`ShapeAllow::redacts`] is
/// [`REDACTED_SHAPE`], empty or not and without its length, and so is every word or piece
/// the parser joined to it, on any line. Everything else is masked whole; text the parser
/// did not accept as [`mask_plain`] says. In a secret-bearing menu every value, every word
/// that is not a name, and every line or rest of a line without structure is redacted.
fn mask_line(out: &[u8], from: usize, allow: &ShapeAllow<'_>) -> String {
    let end = out[from..]
        .iter()
        .position(|b| *b == b'\n')
        .map_or(out.len(), |n| from + n);
    // The line end is no part of the line, as for the parser.
    let line = &out[from..end];
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let indent = line.iter().take_while(|b| **b == b' ').count();
    let mut text = masked(&line[..indent]);
    // Structure shows only before the point where the parser stopped.
    let limit = match allow.stop {
        Some(stop) if (from..from + line.len()).contains(&stop) => stop - from,
        _ => line.len(),
    };
    match allow.starts.iter().find(|accepted| accepted.at == from) {
        Some(accepted) if accepted.start && !allow.list => {
            text.push_str(&mask_property(out, line, from, accepted, allow));
        }
        // A continuation line that begins with what reads as a `name:` property of a
        // secret is masked as text without structure, that value `[redacted]`, whatever
        // the parser joined it to.
        Some(accepted)
            if accepted.start
                || !(allow.secret_bearing || secret_property(&line[indent..], allow)) =>
        {
            text.push_str(&mask_spans(out, line, from, indent, limit, accepted, allow));
        }
        _ => text.push_str(&mask_plain(&line[indent..], true, false, allow)),
    }
    cut(text)
}

/// Whether `text`, a line after its indent, begins with a `name:` whose value
/// [`ShapeAllow::redacts`]: [`mask_plain`] redacts the rest of such a line.
fn secret_property(text: &[u8], allow: &ShapeAllow<'_>) -> bool {
    let word = &text[..word_end(text, 0)];
    field_name(word, b':').is_some_and(|n| allow.redacts(&word[..n]))
}

/// An accepted property, after its indent: its name, shown when catalogued, its `:`, and
/// the rest masked, or ` [redacted]` and nothing after it.
fn mask_property(
    out: &[u8],
    line: &[u8],
    from: usize,
    accepted: &Accepted,
    allow: &ShapeAllow<'_>,
) -> String {
    let Some(name) = accepted.spans.iter().find(|s| s.part == Part::Name) else {
        return String::new();
    };
    let bytes = &out[name.start..name.end];
    let mut text = shown_name(bytes, allow);
    text.push(':');
    if allow.redacts(bytes) {
        text.push(' ');
        text.push_str(REDACTED_SHAPE);
    } else {
        text.push_str(&masked(&line[name.end - from + 1..]));
    }
    text
}

/// An accepted list-form line, after its indent, from what the parser read on it up to
/// `limit`; the rest as [`mask_plain`] masks text the parser did not accept.
fn mask_spans(
    out: &[u8],
    line: &[u8],
    from: usize,
    indent: usize,
    limit: usize,
    accepted: &Accepted,
    allow: &ShapeAllow<'_>,
) -> String {
    let mut text = String::new();
    let mut i = indent;
    let mut redacting = false;
    let mut after_number = false;
    let mut after_name = false;
    for span in &accepted.spans {
        let (start, end) = (span.start - from, span.end - from);
        if end > limit {
            break;
        }
        // Between spans the parser read only spaces and `=`.
        text.push_str(&masked(&line[i..start]));
        let bytes = &line[start..end];
        let shown = |b: &[u8]| std::str::from_utf8(b).unwrap_or("").to_string();
        let piece = match span.part {
            Part::Number if accepted.start => shown(bytes),
            Part::Flags
                if accepted.start
                    && after_number
                    && bytes.len() <= 4
                    && bytes.iter().all(|b| allow.flags.as_bytes().contains(b)) =>
            {
                shown(bytes)
            }
            Part::Comment if accepted.start => {
                let comment = &bytes[3..];
                if allow.secret_bearing && !trim_start(comment).is_empty() {
                    format!(";;; {REDACTED_SHAPE}")
                } else {
                    format!(";;;{}", masked(comment))
                }
            }
            Part::Comment => mask_plain(bytes, start == indent, false, allow),
            Part::Name if accepted.start => shown_name(bytes, allow),
            Part::Value { name } if allow.redacts(&out[name.0..name.1]) => {
                // A quoted value is never continued by a word.
                redacting = bytes.last() != Some(&b'"');
                REDACTED_SHAPE.to_string()
            }
            // The part of a value right after its name.
            Part::Value { .. } if after_name => {
                redacting = false;
                masked(bytes)
            }
            // A word joined to a value, or a piece of a value cut onto this line: masked
            // as text the parser did not accept would be, so that what looks like a
            // secret there is redacted as it would be on a line not read.
            Part::Value { .. } => {
                let (text, more) = mask_words(bytes, start == indent, redacting, allow);
                redacting = more;
                text
            }
            Part::Flags if allow.secret_bearing => REDACTED_SHAPE.to_string(),
            _ => masked(bytes),
        };
        text.push_str(&piece);
        after_number = span.part == Part::Number;
        after_name = span.part == Part::Name;
        i = end;
    }
    // Past where the parser stopped, nothing more shows.
    if i < line.len() {
        text.push_str(&mask_plain(&line[i..], i == indent, redacting, allow));
    }
    text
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

/// Text the parser did not accept, masked whole: in a secret-bearing menu
/// [`REDACTED_SHAPE`]; otherwise every byte by its class, but the value of a `name=` or, as
/// the text's first word when `line_start`, a `name:` that [`ShapeAllow::redacts`] is
/// redacted, with the words that continue it. Words are split as the parser splits them
/// ([`word_end`], [`field_name`]), a quote followed to its close, so nothing inside a value
/// can pass as a name. `redacting` carries a redacted value from before the text.
fn mask_plain(text: &[u8], line_start: bool, redacting: bool, allow: &ShapeAllow<'_>) -> String {
    mask_words(text, line_start, redacting, allow).0
}

/// [`mask_plain`], and whether a redacted value runs on to the text's end, so the words
/// that continue it after the text are redacted too. It stops once its output is longer
/// than [`SHAPE_LINE`]: the line it is part of is cut there, so what follows never shows.
fn mask_words(
    text: &[u8],
    line_start: bool,
    mut redacting: bool,
    allow: &ShapeAllow<'_>,
) -> (String, bool) {
    if allow.secret_bearing {
        let lead = text.iter().take_while(|b| **b == b' ').count();
        return if lead == text.len() {
            (masked(text), redacting)
        } else {
            (format!("{}{REDACTED_SHAPE}", masked(&text[..lead])), true)
        };
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut first = line_start;
    // Past the cut at `SHAPE_LINE` nothing shows: the rest is not expanded.
    while i < text.len() && out.len() <= SHAPE_LINE {
        if text[i] == b' ' {
            out.push(' ');
            i += 1;
            continue;
        }
        let end = word_end(text, i);
        let word = &text[i..end];
        match (field_name(word, b'='), field_name(word, b':')) {
            (Some(n), _) => {
                let redacted = allow.redacts(&word[..n]);
                out.push_str(&masked(&word[..=n]));
                if redacted {
                    out.push_str(REDACTED_SHAPE);
                } else {
                    out.push_str(&masked(&word[n + 1..]));
                }
                redacting = redacted && word.get(n + 1) != Some(&b'"');
            }
            (None, Some(n)) if first && allow.redacts(&word[..n]) => {
                out.push_str(&masked(&word[..=n]));
                out.push(' ');
                out.push_str(REDACTED_SHAPE);
                return (out, true);
            }
            _ if redacting => out.push_str(REDACTED_SHAPE),
            _ => out.push_str(&masked(word)),
        }
        first = false;
        i = end;
    }
    (out, redacting)
}

#[cfg(test)]
mod tests {
    use super::{
        Accepted, ListStream, ShapeAllow, device_message, legend_letters, mask_line, parse_list,
        parse_single, shape,
    };

    /// CONSTRUCTED: a record whose comment goes on after a blank line, then its fields. The
    /// stream hands it over only once the device has ended the command, as the read gives
    /// it: the whole comment and the fields.
    #[test]
    fn the_stream_hands_over_a_record_as_the_read_gives_it() {
        let text: &[u8] = b" 0 ;;; first part of a comment\r\n\r\n       second part\r\n      time=1 topics=system\r\n\r\n";
        let read = parse_list(text).expect("the read gives the record").records;
        let mut stream = ListStream::default();
        assert!(stream.push(text).expect("the lines read").is_empty());
        assert_eq!(stream.finish().expect("the record is whole"), read);
        assert_eq!(
            read[0].comment.as_deref(),
            Some(&b"first part of a comment second part"[..])
        );
        assert_eq!(read[0].fields.len(), 2);
    }

    /// The lines of `text` the parser accepts, with what it read on each: `text` read up to
    /// and including each line, then stopped by a line it refuses.
    fn accepted(text: &[u8], list: bool) -> Vec<Accepted> {
        let mut all: Vec<Accepted> = Vec::new();
        for end in (0..text.len()).filter(|i| text[*i] == b'\n') {
            let mut prefix = text[..=end].to_vec();
            prefix.extend_from_slice(b"!\n");
            let read = if list {
                parse_list(&prefix)
            } else {
                parse_single(&prefix)
            };
            for line in read.expect_err("a refused line").starts {
                if !all.iter().any(|l| l.at == line.at) {
                    all.push(line);
                }
            }
        }
        all
    }

    /// Line `n` of `text` as [`mask_line`] shows it: as the parser read it when `parsed`,
    /// up to `stop` bytes into the line; otherwise as text it did not accept.
    fn render(
        text: &str,
        n: usize,
        parsed: bool,
        stop: Option<usize>,
        allow: &mut ShapeAllow<'_>,
    ) -> String {
        let text = format!("{text}\n");
        let from: usize = text.split_inclusive('\n').take(n).map(str::len).sum();
        allow.starts = if parsed {
            accepted(text.as_bytes(), allow.list)
        } else {
            Vec::new()
        };
        allow.stop = stop.map(|s| from + s);
        mask_line(text.as_bytes(), from, allow)
    }

    /// The shape of `text` where the parser refuses it, built as the session builds it: at
    /// the line the parser reports, from the lines it accepted, where it stopped, and the
    /// legend's letters.
    fn refused(text: &str, allow: &mut ShapeAllow<'_>) -> String {
        let text = text.as_bytes();
        let failure = if allow.list {
            parse_list(text)
        } else {
            parse_single(text)
        }
        .expect_err("a refused reply");
        allow.starts = failure.starts;
        allow.stop = Some(failure.stop);
        allow.flags = legend_letters(text);
        shape(text, failure.line, allow).expect("a shape")
    }

    /// The grammar of the masked shape, held exactly: what shows as it is, what is masked
    /// by class with its length, what is redacted without it, and where a line is cut.
    #[test]
    fn the_shape_keeps_only_what_is_allowed() {
        const ALL: Option<usize> = None;
        let menu = || ShapeAllow {
            list: true,
            names: vec!["name", "mtu", "user", "password"],
            secret_names: vec!["password"],
            flags: "RXS".to_string(),
            ..ShapeAllow::none()
        };
        let mut allow = menu();

        // The line and the one before it, every byte by its class, lengths kept. Structure
        // shows only on a line that started a record: its number, the legend's flags right
        // after it, `;;;` with its comment masked, and the catalogued names before `=`.
        let out = b" 0  R name=\"secret one\" mtu=1500\n 1  X ;;; private note\n  user: alice\n";
        allow.starts = accepted(out, true);
        assert_eq!(
            shape(out, 40, &allow).unwrap(),
            "line 1: « 0  R name=\"aaaaaa aaa\" mtu=9999»; line 2: « 1  X ;;; aaaaaaa aaaa»"
        );
        let wrapped = shape(out, out.len() - 2, &allow).unwrap();
        assert!(wrapped.ends_with("line 3: «  aaaa: aaaaa»"), "{wrapped}");
        assert_eq!(
            render("junk \x1b[31m", 0, false, ALL, &mut ShapeAllow::none()),
            "aaaa ^*99a"
        );
        // Structure stops where the parser stopped; past it, words that continue a
        // secret's value are redacted with it.
        assert_eq!(
            render(" 0 R name=x bad mtu=5", 0, true, Some(12), &mut allow),
            " 0 R name=a aaa aaa=9"
        );
        assert_eq!(
            render(" 0 R password=ab cd mtu=5", 0, true, Some(17), &mut allow),
            " 0 R password=[redacted] [redacted] aaa=9"
        );

        // Replies the parser refuses, shaped where it reports the failure. A second record
        // 0, out of order, is masked whole, its number and flags included; a line indented
        // past the record numbers after a comment starts no record; a catalogued name on a
        // continuation line is masked with the rest of the line; with no legend, no flag
        // letter shows.
        for (text, expected) in [
            (
                "Flags: X - disabled, R - running, S - slave, D - dynamic\r\n \
                 0  R ;;; door code\r\n 0 RXSD name=hunter2 mtu=4711 comment=x\r\n",
                "line 2: « 0  R ;;; aaaa aaaa»; line 3: « 9 aaaa aaaa=aaaaaa9 aaa=9999 aaaaaaa=a»",
            ),
            (
                " 0  R ;;; note\r\n      1 RX name=\"x\"\r\n 1 R name=\"y\"\r\n",
                "line 1: « 0  a ;;; aaaa»; line 2: «      9 aa aaaa=\"a\"»",
            ),
            (
                " 0  R ;;; see\r\n   name=hunter2 x=\"\r\n",
                "line 1: « 0  a ;;; aaa»; line 2: «   aaaa=aaaaaa9 a=\"»",
            ),
            // A quote that does not close — open at a line that ends with a space, or
            // followed by a line at the fields' column — at the line it opened on, at its
            // field.
            (
                " 0  R name=\"a b \r\n          c\"\r\n",
                "line 1: « 0  a aaaa=\"a a »",
            ),
            (
                " 0  R name=\"a b\r\n      c\"\r\n",
                "line 1: « 0  a aaaa=\"a a»",
            ),
            // Carried over a cut first, its structure is that of the lines kept when it
            // opened.
            (
                " 0  R name=\"a\"\r\n      comment=\"x,\r\n          yz\r\n      mtu=1\r\n",
                "line 1: « 0  a name=\"a\"»; line 2: «      aaaaaaa=\"a*»",
            ),
            // A secret's cut piece, the close of its carried quote, and a word joined to
            // it, each failing the reply at its first token: still the secret's.
            (
                " 0 R password=ab\r\n       c\"d mtu=1\r\n",
                "line 1: « 0 a password=[redacted]»; line 2: «       [redacted] aaa=9»",
            ),
            (
                " 0 R password=\"ab\r\n       c\"d mtu=1\r\n",
                "line 1: « 0 a password=[redacted]»; line 2: «       [redacted] aaa=9»",
            ),
            (
                " 0 R password=ab\r\n     c\\d mtu=1\r\n",
                "line 1: « 0 a password=[redacted]»; line 2: «     [redacted] aaa=9»",
            ),
        ] {
            assert_eq!(refused(text, &mut menu()), expected, "{text:?}");
        }

        // A secret's value is `[redacted]`, without its length, wherever it stands, empty
        // too, and so is every word or piece the parser joined to it, on the next line too.
        for (text, n, expected) in [
            (
                " 0\n 1\n 2 R password=\"hunter2\" name=x",
                2,
                " 2 R password=[redacted] name=a",
            ),
            (
                " 0 R password=ab cd ef name=x",
                0,
                " 0 R password=[redacted] [redacted] [redacted] name=a",
            ),
            (" 0 password= name=x", 0, " 0 password=[redacted] name=a"),
            (" 0 R password=ab\n   cd ef", 1, "   [redacted] [redacted]"),
            // A piece cut onto the next line and joined to an ordinary value is masked as
            // text the parser did not accept: what looks like a secret there is redacted,
            // with the words that continue it.
            (
                " 0 R name=x,\n        password=ab cd",
                1,
                "        aaaaaaaa=[redacted] [redacted]",
            ),
            // A secret's value cut inside a token, unquoted or quoted: its piece is
            // `[redacted]` on the next line, the fields after it masked.
            (
                " 0 R password=ab\n       cd mtu=1",
                1,
                "       [redacted] aaa=9",
            ),
            (
                " 0 R password=\"ab\n       cd\" mtu=1",
                1,
                "       [redacted] aaa=9",
            ),
            // A continuation line that begins with a secret's `name:` is redacted after it.
            (" 0 R name=ab\n   key: cd", 1, "   aaa: [redacted]"),
        ] {
            assert_eq!(render(text, n, true, ALL, &mut allow), expected, "{text:?}");
        }
        // On text the parser did not accept: a name that suggests a secret, before `=` or
        // as the line's first word before `:`.
        assert_eq!(
            render("  api-token=abc123 x", 0, false, ALL, &mut allow),
            "  aaa*aaaaa=[redacted] [redacted]"
        );
        assert_eq!(
            render("apikey: abc123", 0, false, ALL, &mut ShapeAllow::none()),
            "aaaaaa: [redacted]"
        );

        // The properties form: a catalogued name as an accepted line's first word, before
        // `:`.
        let mut single = ShapeAllow {
            list: false,
            ..menu()
        };
        for (text, parsed, expected) in [
            ("  user: alice", true, "  user: aaaaa"),
            ("  user: alice", false, "  aaaa: aaaaa"),
            ("  password: s3cret", true, "  password: [redacted]"),
        ] {
            assert_eq!(render(text, 0, parsed, ALL, &mut single), expected);
        }

        // A secret-bearing menu: every value, empty or not, every comment, and every line
        // without structure.
        let mut bearing = ShapeAllow {
            list: false,
            secret_bearing: true,
            ..menu()
        };
        for (text, parsed, expected) in [
            ("  name: x", true, "  name: [redacted]"),
            ("  password:", true, "  password: [redacted]"),
            ("   any 12", false, "   [redacted]"),
        ] {
            assert_eq!(render(text, 0, parsed, ALL, &mut bearing), expected);
        }
        let mut bearing = ShapeAllow {
            secret_bearing: true,
            ..menu()
        };
        assert_eq!(
            render(" 0 R ;;; door code", 0, true, ALL, &mut bearing),
            " 0 R ;;; [redacted]"
        );

        // A line is cut in its masked form, so what fits before the cut never depends on
        // the length of a redacted value.
        let mut long = ShapeAllow {
            list: true,
            names: vec!["name", "comment"],
            secret_names: vec!["password"],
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
                render(&line, 0, true, ALL, &mut long)
            })
            .collect();
        assert!(shapes[0].ends_with(" [cut]"), "{}", shapes[0]);
        assert_eq!(shapes[0], shapes[1]);
        assert_eq!(shapes[1], shapes[2]);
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

// SPDX-License-Identifier: MIT OR Apache-2.0
//! What a read returns: the menu's records as the device gave them, or the distinct fact
//! that the menu is absent on this device.
//!
//! There is no model layer. A [`Record`] is an ordered set of [`Field`]s, each a name and
//! a [`Value`] as the device wrote it once the output form's own quoting and escaping is
//! undone: a string of digits stays the string it was. The record's state — dynamic,
//! disabled, running, slave and the rest — is kept as the flag letters the device
//! printed ([`Record::flags`]), and the reply carries the device's own legend for them
//! ([`Records::flag_legend`]).

use std::fmt;

use crate::catalogue::{Menu, Variant};
use crate::parse::RawRecord;
use crate::redact::{Class, REDACTED, classify};
use crate::wire::printable_bytes;

/// A field's value.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value {
    /// The value as the device wrote it: raw bytes, once the output form's quoting and
    /// escaping is undone. RouterOS defines no character encoding; the crate never
    /// re-encodes and never guesses one. [`as_str`](Value::as_str) reads valid UTF-8 as
    /// text.
    Bytes(Vec<u8>),
    /// Hidden by the crate because the field is sensitive. The policy shows it when it
    /// shows secrets for the menu.
    Redacted,
}

impl Value {
    /// The value as text, when it is valid UTF-8; `None` when it is not, or redacted.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Bytes(bytes) => std::str::from_utf8(bytes).ok(),
            Value::Redacted => None,
        }
    }

    /// The value's bytes; `None` when it is redacted.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(bytes) => Some(bytes),
            Value::Redacted => None,
        }
    }

    /// Whether the value is valid UTF-8. A redacted value is not.
    pub fn is_utf8(&self) -> bool {
        self.as_str().is_some()
    }

    /// Whether the crate hid the value.
    pub fn is_redacted(&self) -> bool {
        matches!(self, Value::Redacted)
    }
}

/// Printable: control characters and bytes that are not valid UTF-8 are written as
/// `\xNN` and a backslash is doubled; a redacted value prints as [`REDACTED`].
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Bytes(bytes) => f.write_str(&printable_bytes(bytes)),
            Value::Redacted => f.write_str(REDACTED),
        }
    }
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Bytes(_) => write!(f, "\"{self}\""),
            Value::Redacted => f.write_str("Redacted"),
        }
    }
}

/// One field of a record: a name and a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    name: String,
    value: Value,
    known: bool,
}

impl Field {
    /// The field's name, as the device wrote it.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The field's value, or [`Value::Redacted`].
    pub fn value(&self) -> &Value {
        &self.value
    }

    /// Whether the crate's catalogue knows the field. An unknown field was passed or
    /// redacted under the rules in [`crate::redact`].
    pub fn is_known(&self) -> bool {
        self.known
    }
}

/// One item of a menu: an ordered set of fields, its state as flag letters, and its
/// comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    flags: String,
    comment: Option<Value>,
    fields: Vec<Field>,
}

impl Record {
    /// The record's flags as the device printed them, letter by letter in its order —
    /// `D` dynamic, `X` disabled, `R` running, `S` slave and the rest; what each letter
    /// means on this device is in [`Records::flag_legend`]. Empty when the device
    /// printed none, and always for a menu that holds one record.
    pub fn flags(&self) -> &str {
        &self.flags
    }

    /// Whether the device printed the flag `letter` for the record.
    pub fn has_flag(&self, letter: char) -> bool {
        self.flags.contains(letter)
    }

    /// The record's comment, which the device prints after `;;;`. In the list form it begins
    /// on the record's first line: a line indented to where its text began continues it,
    /// joined by one space — one that begins with a field name and `=` fails the reply — and
    /// a further `;;;` line adds a line, joined by a line feed. In
    /// the properties form it is one line before the first property; published output shows
    /// one in `/system routerboard print` after a firmware upgrade. It is free text, each line
    /// with its trailing spaces removed; it is never redacted (see [`crate::redact`]).
    pub fn comment(&self) -> Option<&Value> {
        self.comment.as_ref()
    }

    /// The fields, in the order the device gave them.
    pub fn fields(&self) -> &[Field] {
        &self.fields
    }

    /// The field named `name`, if the device gave it. A field the device did not give
    /// is absent; an empty value is an empty value.
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == name)
    }

    /// The value of the field named `name`, if the device gave it.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.field(name).map(Field::value)
    }

    /// The value of the field named `name` as text, if the device gave it, it is valid
    /// UTF-8 and not redacted.
    pub fn text(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(Value::as_str)
    }

    /// A record from what the parser accepted, redacted for `variant`, the catalogue entry
    /// read for the device's major version: secret fields, and suspect unknown ones, become
    /// [`Value::Redacted`] unless `show_secrets`.
    pub(crate) fn redacted(variant: &Variant, raw: RawRecord, show_secrets: bool) -> Record {
        let fields = raw
            .fields
            .into_iter()
            .map(|(name, bytes)| {
                let class = classify(variant, &name);
                let hide = !show_secrets && matches!(class, Class::Secret | Class::UnknownSuspect);
                Field {
                    known: matches!(class, Class::Secret | Class::Ordinary),
                    value: if hide {
                        Value::Redacted
                    } else {
                        Value::Bytes(bytes)
                    },
                    name,
                }
            })
            .collect();
        Record {
            flags: raw.flags,
            comment: raw.comment.map(Value::Bytes),
            fields,
        }
    }

    /// A record of the count form from what the parser accepted: its one field, `count`, is
    /// the device's own number, a field the crate knows, and it is never redacted.
    pub(crate) fn count(raw: RawRecord) -> Record {
        Record {
            flags: raw.flags,
            comment: raw.comment.map(Value::Bytes),
            fields: raw
                .fields
                .into_iter()
                .map(|(name, bytes)| Field {
                    name,
                    value: Value::Bytes(bytes),
                    known: true,
                })
                .collect(),
        }
    }
}

/// One entry of the device's flag legend: a letter and what the device says it means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flag {
    letter: char,
    meaning: String,
}

impl Flag {
    pub(crate) fn new(letter: char, meaning: String) -> Flag {
        Flag { letter, meaning }
    }

    /// The letter, as the device prints it: `D`.
    pub fn letter(&self) -> char {
        self.letter
    }

    /// What the device says it means, as it wrote it: `dynamic`, or `DYNAMIC`.
    pub fn meaning(&self) -> &str {
        &self.meaning
    }
}

/// The records of a menu, in the order the device gave them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Records {
    menu: Menu,
    records: Vec<Record>,
    legend: Vec<Flag>,
    summary: Option<Record>,
    body_may_be_cut: bool,
}

impl Records {
    pub(crate) fn new(
        menu: Menu,
        records: Vec<Record>,
        legend: Vec<Flag>,
        summary: Option<Record>,
        body_may_be_cut: bool,
    ) -> Records {
        Records {
            menu,
            records,
            legend,
            summary,
            body_may_be_cut,
        }
    }

    /// The menu read.
    pub fn menu(&self) -> Menu {
        self.menu
    }

    /// The records, in the device's order. A menu with one record gives one. For an
    /// operation read in the table form — `ping`, `traceroute`, `torch`, `ip-scan`,
    /// `mac-scan` — one record per row of the last frame, the summary not among them.
    pub fn records(&self) -> &[Record] {
        &self.records
    }

    /// The summary of an operation read in the table form: the record the last line of
    /// `name=value` pairs of the last frame gives — for `ping`, `sent`, `received`,
    /// `packet-loss` and, when a reply came, `min-rtt`, `avg-rtt` and `max-rtt` —, selected
    /// and redacted as the rows are. `None` when the device printed none, when a record
    /// selection does not keep it, and for every other form.
    pub fn summary(&self) -> Option<&Record> {
        self.summary.as_ref()
    }

    /// Whether the body `fetch` returned may be cut: the device stores at most 64512 bytes
    /// of a body in `data` and cuts a longer one without an error, so a `data` the reply
    /// returns exactly 64512 bytes long may be the start of a longer body. `false` for a
    /// shorter `data`, for a reply without `data` — a field selection that leaves it out
    /// among them —, and for every other operation.
    pub fn body_may_be_cut(&self) -> bool {
        self.body_may_be_cut
    }

    /// The device's legend for the flag letters, as its `Flags:` line gave it; empty when
    /// it printed none.
    pub fn flag_legend(&self) -> &[Flag] {
        &self.legend
    }

    /// The names of the fields the catalogue does not know, each once, in the order
    /// first met, the summary's last: what the catalogue needs to classify.
    pub fn unknown_fields(&self) -> Vec<&str> {
        let mut seen = std::collections::HashSet::new();
        self.records
            .iter()
            .chain(&self.summary)
            .flat_map(|r| &r.fields)
            .filter(|field| !field.known && seen.insert(field.name.as_str()))
            .map(|field| field.name.as_str())
            .collect()
    }

    /// The records, taken out; the summary is not among them.
    pub fn into_records(self) -> Vec<Record> {
        self.records
    }
}

/// Why a menu is absent on a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Absence {
    /// The device answered so: its error named exactly a path word the catalogue allows to
    /// be missing for that menu ([`Menu::may_be_absent`]).
    Device,
    /// The device's major version, which this holds: the catalogue holds no entry for the
    /// menu on that major version, so nothing was sent.
    Version(u32),
}

/// The outcome of a read that succeeded: the menu's records, or the fact that the menu
/// does not exist on this device, or, for an action that takes the device away, that the
/// device accepted the command and the connection ended. None can be mistaken for another: an empty
/// menu is `Records` with no records.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reply {
    /// The menu's records.
    Records(Records),
    /// The menu is absent on this device, and why: the device answered so, or the catalogue
    /// holds no entry for the menu on the device's major version.
    Absent(Menu, Absence),
    /// An action that takes the device away
    /// ([`Class::TakesDeviceAway`](crate::Class::TakesDeviceAway)), rebooting among them, was
    /// accepted by the device on the menu, and the connection ended before an answer. It says only that: the
    /// crate cannot tell it from a connection that broke for another reason at the same
    /// moment, so it never says that the device rebooted. A new session confirms it.
    Disconnected(Menu),
}

impl Reply {
    /// The menu read.
    pub fn menu(&self) -> Menu {
        match self {
            Reply::Records(records) => records.menu(),
            Reply::Absent(menu, _) | Reply::Disconnected(menu) => *menu,
        }
    }

    /// The records, or `None` when the menu is absent or the connection ended after an
    /// action that takes the device away.
    pub fn records(&self) -> Option<&Records> {
        match self {
            Reply::Records(records) => Some(records),
            Reply::Absent(..) | Reply::Disconnected(_) => None,
        }
    }

    /// Whether the menu is absent on this device.
    pub fn is_absent(&self) -> bool {
        matches!(self, Reply::Absent(..))
    }

    /// The records, in the device's order; empty when the menu is absent, and after
    /// [`Reply::Disconnected`]. For a menu whose absence matters, look at
    /// [`is_absent`](Self::is_absent) as well.
    pub fn rows(&self) -> &[Record] {
        match self {
            Reply::Records(records) => records.records(),
            Reply::Absent(..) | Reply::Disconnected(_) => &[],
        }
    }

    /// The one record of a single-record menu (`/system/identity`, `/system/resource`,
    /// `/system/routerboard`, `/system/license`): `Some` only when the reply holds exactly
    /// one record, and `None` when the menu is absent, empty or holds more than one — a
    /// list menu's first record is never taken for the one.
    pub fn single(&self) -> Option<&Record> {
        match self.rows() {
            [one] => Some(one),
            _ => None,
        }
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0
//! Making text printable before it goes into an error, a log event or a `Display`.
//!
//! Every text the crate hands out that did not come from its own source passes through
//! here first: a control character or a terminal escape sequence never reaches a log or
//! a terminal unescaped.

use std::fmt::Write as _;

/// `text` with every control character written as `\xNN` and a backslash doubled, so
/// the result holds no control character and can be read back unambiguously.
pub(crate) fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        push_char(&mut out, c);
    }
    out
}

/// `bytes` as printable text: valid UTF-8 as in [`printable`], and every byte that is
/// not part of valid UTF-8 written as `\xNN`.
pub(crate) fn printable_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            push_char(&mut out, c);
        }
        for b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02X}");
        }
    }
    out
}

fn push_char(out: &mut String, c: char) {
    if c == '\\' {
        out.push_str("\\\\");
    } else if c.is_control() {
        let _ = write!(out, "\\x{:02X}", u32::from(c));
    } else {
        out.push(c);
    }
}

#[cfg(test)]
mod tests {
    use super::{printable, printable_bytes};

    #[test]
    fn control_characters_and_backslashes_are_written_out() {
        assert_eq!(printable("a\nb\x1b[31mc\\"), "a\\x0Ab\\x1B[31mc\\\\");
    }

    #[test]
    fn bytes_that_are_not_utf8_are_written_out() {
        assert_eq!(printable_bytes(b"caf\xC3\xA9 \xFF"), "caf\u{e9} \\xFF");
    }
}

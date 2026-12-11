// SPDX-License-Identifier: MIT OR Apache-2.0
//! Doc guard: `docs/API.md` and the public surface name the same things.
//!
//! - Every public module, re-export, function, method, constant, type and trait in the
//!   sources, every variant of a public enum and every public field, appears in
//!   `docs/API.md` by name.
//! - Every item `docs/API.md` declares in its code blocks — `pub fn`, `pub struct`,
//!   `pub enum`, `pub const`, `pub trait`, `pub type`, `pub mod` — exists in the sources.
//!
//! A surface change that skips the contract, or a contract that promises something the
//! code does not have, fails `cargo test`.

use std::collections::BTreeSet;
use std::fs;

const SOURCES: &[&str] = &[
    "lib.rs",
    "catalogue.rs",
    "error.rs",
    "policy.rs",
    "redact.rs",
    "reply.rs",
    "russh_transport.rs",
    "session.rs",
    "transport.rs",
];

const DECLARATIONS: &[&str] = &[
    "pub async fn ",
    "pub const fn ",
    "pub fn ",
    "pub const ",
    "pub struct ",
    "pub enum ",
    "pub trait ",
    "pub type ",
    "pub mod ",
];

fn read(rel: &str) -> String {
    fs::read_to_string(format!("{}/{rel}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

fn ident_prefix(s: &str) -> String {
    s.chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

/// Whether `text` holds `name` as a whole identifier.
fn mentions(text: &str, name: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(name).any(|(at, _)| {
        !text[..at].chars().next_back().is_some_and(word)
            && !text[at + name.len()..].chars().next().is_some_and(word)
    })
}

/// The name a line declares, if it begins with one of `DECLARATIONS`.
fn declared(line: &str) -> Option<String> {
    let line = line.trim_start();
    DECLARATIONS.iter().find_map(|prefix| {
        let name = ident_prefix(line.strip_prefix(prefix)?);
        (!name.is_empty()).then_some(name)
    })
}

/// Every public name in the sources: declarations, the root re-exports, the variants
/// of public enums, and public fields.
fn public_names() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let lib = read("src/lib.rs");
    let mut rest = lib.as_str();
    while let Some(i) = rest.find("pub use ") {
        rest = &rest[i + 8..];
        let (Some(open), Some(close)) = (rest.find('{'), rest.find('}')) else {
            break;
        };
        if open < close {
            for n in rest[open + 1..close].split(',') {
                let n = n.trim();
                if !n.is_empty() {
                    names.insert(n.to_string());
                }
            }
        }
        rest = &rest[close..];
    }
    for file in SOURCES {
        let text = read(&format!("src/{file}"));
        let mut in_enum: Option<usize> = None;
        for line in text.lines() {
            let indent = line.len() - line.trim_start().len();
            let trimmed = line.trim_start();
            if let Some(name) = declared(line) {
                names.insert(name);
            }
            if let Some(field) = trimmed.strip_prefix("pub ").map(ident_prefix)
                && !field.is_empty()
                && trimmed[4 + field.len()..].starts_with(':')
            {
                names.insert(field);
            }
            match in_enum {
                Some(at) if indent == at && trimmed.starts_with('}') => in_enum = None,
                Some(at)
                    if indent == at + 4
                        && trimmed.starts_with(|c: char| c.is_ascii_uppercase()) =>
                {
                    names.insert(ident_prefix(trimmed));
                }
                _ => {}
            }
            if trimmed.starts_with("pub enum ") && trimmed.ends_with('{') {
                in_enum = Some(indent);
            }
        }
    }
    names
}

/// Every item `docs/API.md` declares inside its code blocks.
fn contract_declarations(api: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut in_code = false;
    for (number, line) in api.lines().enumerate() {
        if let Some(rest) = line.trim_start().strip_prefix("```") {
            // An opening fence may name a language; a closing fence holds nothing more.
            // Text after a closing fence would leave the block open past it.
            assert!(
                (!in_code && !rest.contains([' ', '`'])) || (in_code && rest.trim().is_empty()),
                "docs/API.md:{}: a code fence with text after it: {line}",
                number + 1
            );
            in_code = !in_code;
            continue;
        }
        if in_code && let Some(name) = declared(line) {
            names.insert(name);
        }
    }
    names
}

/// The names a set of `pub use` lines re-exports: `pub use a::{B, C};`, `pub use a::B;`
/// and `pub use a::B as C;` (which re-exports `C`), with any attribute before them.
fn reexports(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut rest = text;
    while let Some(i) = rest.find("pub use ") {
        rest = &rest[i + 8..];
        let end = rest.find(';').unwrap_or(rest.len());
        let item = &rest[..end];
        let list: Vec<&str> = match (item.find('{'), item.find('}')) {
            (Some(open), Some(close)) => item[open + 1..close].split(',').collect(),
            _ => vec![item],
        };
        for entry in list {
            let entry = entry.split("//").next().unwrap_or("").trim();
            let name = entry
                .rsplit(" as ")
                .next()
                .unwrap_or(entry)
                .rsplit("::")
                .next()
                .unwrap_or("")
                .trim();
            if !name.is_empty() {
                names.insert(name.to_string());
            }
        }
        rest = &rest[end..];
    }
    names
}

/// The root re-exports of `src/lib.rs` and the "Root exports" block of `docs/API.md` name
/// the same items, both ways.
#[test]
fn the_root_reexports_match_the_contract() {
    let code: String = read("src/lib.rs")
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let in_code = reexports(&code);
    for name in [
        "SecretString",
        "SecretError",
        "SshPolicy",
        "Recovery",
        "Menu",
    ] {
        assert!(
            in_code.contains(name),
            "the extractor did not collect {name}"
        );
    }
    let api = read("docs/API.md");
    let section = api
        .split("\n## ")
        .find(|part| part.starts_with("Root exports"))
        .expect("docs/API.md has a section «Root exports»");
    let block = section
        .split("```")
        .nth(1)
        .expect("a code block in «Root exports»");
    let in_api = reexports(block);
    let missing: Vec<&String> = in_code.difference(&in_api).collect();
    let extra: Vec<&String> = in_api.difference(&in_code).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "root re-exports differ: in src/lib.rs only {missing:?}; in docs/API.md only {extra:?}"
    );
}

#[test]
fn every_public_name_is_in_the_contract() {
    let names = public_names();
    // Positive controls: an extractor that finds nothing passes for nothing.
    assert!(names.len() >= 150, "only {} names found", names.len());
    for name in [
        "authorize",
        "observe_host_key",
        "RefusedByFloor",
        "dropped",
        "deny_all",
    ] {
        assert!(names.contains(name), "the extractor did not collect {name}");
    }
    let api = read("docs/API.md");
    let missing: Vec<&String> = names.iter().filter(|n| !mentions(&api, n)).collect();
    assert!(
        missing.is_empty(),
        "docs/API.md does not mention these public names: {missing:?}"
    );
}

#[test]
fn the_contract_declares_nothing_the_code_does_not_have() {
    let names = public_names();
    let declared = contract_declarations(&read("docs/API.md"));
    assert!(
        declared.len() >= 80,
        "only {} declarations found",
        declared.len()
    );
    let unknown: Vec<&String> = declared.iter().filter(|n| !names.contains(*n)).collect();
    assert!(
        unknown.is_empty(),
        "docs/API.md declares items the code does not have: {unknown:?}"
    );
}

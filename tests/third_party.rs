// SPDX-License-Identifier: MIT OR Apache-2.0
//! Third-party guard.
//!
//! `THIRD_PARTY_LICENSES.md` lists every package in `Cargo.lock` other than
//! `mikrotik-gate` itself, each with the license it declares and what builds it. Each row is
//! held against `cargo metadata`: a dependency added without a row, a row left behind for a
//! dependency that is gone, a crate listed twice, a license that is not the `license` field
//! of the crate's manifest, and a "Used by" that is not what the dependency graph gives all
//! fail here. The published crate carries both files, so nothing here is skipped.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Command;

const DOCUMENT: &str = "THIRD_PARTY_LICENSES.md";
const RUST_SECTION: &str = "Rust crates";
const OWN_PACKAGE: &str = "mikrotik-gate";

/// The "Used by" values, in the order a package is placed in them: the first that holds it.
const LIBRARY: &str = "mikrotik-gate";
const TRANSPORT: &str = "mikrotik-gate with russh-transport";
const TESTS_AND_BUILD: &str = "tests and build only";
const NOT_BUILT: &str = "not built";

fn read(rel: &str) -> String {
    fs::read_to_string(format!("{}/{rel}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// The table rows, as cells, under `## <title>` in the document; the header
/// row and the separator row are left out.
fn rows(title: &str) -> Vec<Vec<String>> {
    let text = read(DOCUMENT);
    let body = text
        .split("\n## ")
        .find_map(|part| part.strip_prefix(&format!("{title}\n")))
        .unwrap_or_else(|| panic!("{DOCUMENT} has no section '## {title}'"));
    let rows: Vec<Vec<String>> = body
        .lines()
        .filter(|line| line.starts_with('|'))
        .filter(|line| !line.chars().all(|c| matches!(c, '|' | '-' | ':' | ' ')))
        .map(|line| {
            line.trim()
                .trim_matches('|')
                .split('|')
                .map(|cell| cell.trim().to_string())
                .collect()
        })
        .skip(1)
        .collect();
    assert!(
        !rows.is_empty(),
        "the section '## {title}' in {DOCUMENT} has no table rows"
    );
    rows
}

/// A JSON value, as `cargo metadata` writes it. Numbers are not needed here, and are kept
/// as their presence alone.
enum Json {
    Null,
    Bool(bool),
    Number,
    Text(String),
    List(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    /// The field `key` of an object, or `None` when the object has no such field.
    fn field(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(fields) => fields.get(key),
            _ => panic!("cargo metadata: '{key}' asked of a value that is not an object"),
        }
    }

    /// The field `key` of an object, which must be there.
    fn get(&self, key: &str) -> &Json {
        self.field(key)
            .unwrap_or_else(|| panic!("cargo metadata: an object without '{key}'"))
    }

    /// The text of a string; `None` for `null`.
    fn text(&self) -> Option<&str> {
        match self {
            Json::Text(text) => Some(text),
            Json::Null => None,
            _ => panic!("cargo metadata: a value that is neither a string nor null"),
        }
    }

    /// The text of the field `key`, which must be a string.
    fn string(&self, key: &str) -> &str {
        self.get(key)
            .text()
            .unwrap_or_else(|| panic!("cargo metadata: '{key}' is null"))
    }

    fn list(&self) -> &[Json] {
        match self {
            Json::List(items) => items,
            _ => panic!("cargo metadata: a value that is not a list"),
        }
    }
}

/// A JSON reader over the bytes `cargo metadata` writes; it refuses anything that is not
/// one complete JSON value.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn fail(&self, what: &str) -> ! {
        panic!("cargo metadata: {what} at byte {}", self.at)
    }

    fn skip_space(&mut self) {
        while matches!(self.bytes.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> bool {
        self.skip_space();
        let found = self.bytes.get(self.at) == Some(&byte);
        if found {
            self.at += 1;
        }
        found
    }

    fn expect(&mut self, byte: u8) {
        if !self.eat(byte) {
            self.fail(&format!("expected '{}'", byte as char));
        }
    }

    fn value(&mut self) -> Json {
        self.skip_space();
        match self.bytes.get(self.at) {
            Some(b'{') => {
                self.at += 1;
                let mut fields = BTreeMap::new();
                if !self.eat(b'}') {
                    loop {
                        self.skip_space();
                        let key = self.string();
                        self.expect(b':');
                        fields.insert(key, self.value());
                        if self.eat(b'}') {
                            break;
                        }
                        self.expect(b',');
                    }
                }
                Json::Object(fields)
            }
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                if !self.eat(b']') {
                    loop {
                        items.push(self.value());
                        if self.eat(b']') {
                            break;
                        }
                        self.expect(b',');
                    }
                }
                Json::List(items)
            }
            Some(b'"') => Json::Text(self.string()),
            Some(b't') => self.word("true", Json::Bool(true)),
            Some(b'f') => self.word("false", Json::Bool(false)),
            Some(b'n') => self.word("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => {
                while matches!(
                    self.bytes.get(self.at),
                    Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                ) {
                    self.at += 1;
                }
                Json::Number
            }
            _ => self.fail("expected a value"),
        }
    }

    fn word(&mut self, word: &str, value: Json) -> Json {
        if !self.bytes[self.at..].starts_with(word.as_bytes()) {
            self.fail("expected a value");
        }
        self.at += word.len();
        value
    }

    fn hex4(&mut self) -> u32 {
        let digits = self
            .bytes
            .get(self.at..self.at + 4)
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|d| u32::from_str_radix(d, 16).ok())
            .unwrap_or_else(|| self.fail("a \\u escape without four hex digits"));
        self.at += 4;
        digits
    }

    fn string(&mut self) -> String {
        if self.bytes.get(self.at) != Some(&b'"') {
            self.fail("expected a string");
        }
        self.at += 1;
        let mut text = String::new();
        loop {
            let start = self.at;
            while !matches!(self.bytes.get(self.at), None | Some(b'"' | b'\\')) {
                self.at += 1;
            }
            text.push_str(
                std::str::from_utf8(&self.bytes[start..self.at])
                    .unwrap_or_else(|_| self.fail("a string that is not UTF-8")),
            );
            match self.bytes.get(self.at) {
                Some(b'"') => {
                    self.at += 1;
                    return text;
                }
                Some(b'\\') => {
                    let escape = self.bytes.get(self.at + 1).copied();
                    self.at += 2;
                    let decoded = match escape {
                        Some(b'"') => '"',
                        Some(b'\\') => '\\',
                        Some(b'/') => '/',
                        Some(b'b') => '\u{8}',
                        Some(b'f') => '\u{c}',
                        Some(b'n') => '\n',
                        Some(b'r') => '\r',
                        Some(b't') => '\t',
                        Some(b'u') => {
                            let mut code = self.hex4();
                            if (0xd800..0xdc00).contains(&code) {
                                if !self.bytes[self.at..].starts_with(b"\\u") {
                                    self.fail("a high surrogate without its low half");
                                }
                                self.at += 2;
                                let low = self.hex4();
                                if !(0xdc00..0xe000).contains(&low) {
                                    self.fail("a high surrogate without its low half");
                                }
                                code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                            }
                            char::from_u32(code)
                                .unwrap_or_else(|| self.fail("a \\u escape that is no character"))
                        }
                        _ => self.fail("an unknown escape"),
                    };
                    text.push(decoded);
                }
                _ => self.fail("an unterminated string"),
            }
        }
    }
}

/// `cargo metadata` for this crate, with `features` (cargo's own flags), read from the
/// lock file as it stands.
fn metadata(features: &[&str]) -> Json {
    let output = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--manifest-path",
        ])
        .arg(format!("{}/Cargo.toml", env!("CARGO_MANIFEST_DIR")))
        .args(features)
        .output()
        .unwrap_or_else(|e| panic!("cannot run cargo metadata: {e}"));
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut reader = Reader {
        bytes: &output.stdout,
        at: 0,
    };
    let value = reader.value();
    reader.skip_space();
    if reader.at != reader.bytes.len() {
        reader.fail("more after the value");
    }
    value
}

/// Whether the dependency a graph edge from `package` names `extern_name` stands for is
/// built: it is declared with one of `kinds` (`None` is a normal dependency), and it is
/// not optional, or a feature cargo resolved for the package turns it on.
fn turned_on(package: &Json, node: &Json, extern_name: &str, kinds: &[Option<&str>]) -> bool {
    let mut optional = Vec::new();
    for declared in package.get("dependencies").list() {
        let name = declared
            .get("rename")
            .text()
            .unwrap_or_else(|| declared.string("name"));
        if name.replace('-', "_") != extern_name || !kinds.contains(&declared.get("kind").text()) {
            continue;
        }
        if !matches!(declared.get("optional"), Json::Bool(true)) {
            return true;
        }
        optional.push(name);
    }
    let features = package.get("features");
    node.get("features").list().iter().any(|on| {
        let on = on.text().unwrap_or_default();
        optional.contains(&on)
            || features.field(on).is_some_and(|enables| {
                enables.list().iter().any(|enabled| {
                    let enabled = enabled.text().unwrap_or_default();
                    optional.iter().any(|name| {
                        enabled == format!("dep:{name}") || enabled.starts_with(&format!("{name}/"))
                    })
                })
            })
    })
}

/// The names of the packages a build of this crate compiles, as `metadata` resolves it,
/// over dependency edges of `kinds` (`None` is a normal dependency, then `build` and
/// `dev`), on any target platform.
fn reached(metadata: &Json, kinds: &[Option<&str>]) -> BTreeSet<String> {
    let packages: BTreeMap<&str, &Json> = metadata
        .get("packages")
        .list()
        .iter()
        .map(|p| (p.string("id"), p))
        .collect();
    let resolve = metadata.get("resolve");
    let nodes: BTreeMap<&str, &Json> = resolve
        .get("nodes")
        .list()
        .iter()
        .map(|n| (n.string("id"), n))
        .collect();
    let mut seen = BTreeSet::new();
    let mut next = vec![resolve.string("root")];
    while let Some(id) = next.pop() {
        if !seen.insert(id) {
            continue;
        }
        let node = nodes[id];
        for edge in node.get("deps").list() {
            let edge_kinds: Vec<Option<&str>> = edge
                .get("dep_kinds")
                .list()
                .iter()
                .map(|k| k.get("kind").text())
                .filter(|k| kinds.contains(k))
                .collect();
            if !edge_kinds.is_empty()
                && turned_on(packages[id], node, edge.string("name"), &edge_kinds)
            {
                next.push(edge.string("pkg"));
            }
        }
    }
    seen.iter()
        .map(|id| packages[id].string("name").to_string())
        .collect()
}

/// Every crate in the lock file has one row, and its license and "Used by" are what
/// `cargo metadata` gives; no row names a crate the lock file does not hold.
#[test]
fn the_list_matches_cargo_metadata() {
    let library = metadata(&[]);
    let transport = metadata(&["--features", "russh-transport"]);
    let normal = [None];
    let every = [None, Some("build"), Some("dev")];
    let in_library = reached(&library, &normal);
    let in_transport = reached(&transport, &normal);
    let in_any: BTreeSet<String> = reached(&library, &every)
        .union(&reached(&transport, &every))
        .cloned()
        .collect();
    // Positive control: empty sets would place every crate in `not built`.
    assert!(
        in_library.contains("krypto") && in_transport.contains("russh"),
        "cargo metadata does not give the graph expected"
    );

    let mut expected: BTreeMap<String, (String, &str)> = BTreeMap::new();
    for package in transport.get("packages").list() {
        let name = package.string("name");
        if name == OWN_PACKAGE {
            continue;
        }
        let license = package
            .get("license")
            .text()
            .unwrap_or_else(|| panic!("{name} declares no license field"));
        let used_by = if in_library.contains(name) {
            LIBRARY
        } else if in_transport.contains(name) {
            TRANSPORT
        } else if in_any.contains(name) {
            TESTS_AND_BUILD
        } else {
            NOT_BUILT
        };
        if let Some((other, _)) = expected.insert(name.to_string(), (license.to_string(), used_by))
        {
            assert_eq!(
                other, license,
                "the versions of {name} in Cargo.lock declare different licenses"
            );
        }
    }

    let mut listed: BTreeMap<String, (String, String)> = BTreeMap::new();
    for row in rows(RUST_SECTION) {
        let [name, license, used_by] = <[String; 3]>::try_from(row).unwrap_or_else(|row| {
            panic!(
                "a row under '## {RUST_SECTION}' in {DOCUMENT} does not have three cells: {row:?}"
            )
        });
        assert!(
            listed.insert(name.clone(), (license, used_by)).is_none(),
            "{name} is listed twice"
        );
    }

    let mut differences = Vec::new();
    for (name, (license, used_by)) in &expected {
        match listed.get(name) {
            None => differences.push(format!("{name}: missing")),
            Some((l, u)) if l != license || u != used_by => differences.push(format!(
                "{name}: listed as '{l}' | '{u}', cargo metadata gives '{license}' | '{used_by}'"
            )),
            Some(_) => {}
        }
    }
    for name in listed.keys().filter(|name| !expected.contains_key(*name)) {
        differences.push(format!("{name}: not in Cargo.lock"));
    }
    assert!(
        differences.is_empty(),
        "{DOCUMENT} does not match cargo metadata:\n{}",
        differences.join("\n")
    );
}

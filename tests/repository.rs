// SPDX-License-Identifier: MIT OR Apache-2.0
//! Repository guard: rules about the files around the code. They cover the SPDX line of
//! every source file, the version SECURITY.md states by hand, the comment on
//! `rust-version` in the manifest, and the two CI files.

use std::fs;
use std::path::{Path, PathBuf};

const SPDX_LINE: &str = "// SPDX-License-Identifier: MIT OR Apache-2.0";
const GITEA_CI: &str = ".gitea/workflows/ci.yml";
const GITHUB_CI: &str = ".github/workflows/ci.yml";

fn read(rel: &str) -> String {
    fs::read_to_string(format!("{}/{rel}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// The manifest as it was written, and its file name: the published crate carries it as
/// `Cargo.toml.orig` beside a rewritten `Cargo.toml` without comments, so
/// `Cargo.toml.orig` is read when it exists and `Cargo.toml` otherwise.
fn manifest() -> (&'static str, String) {
    let orig = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml.orig");
    let name = if orig.exists() {
        "Cargo.toml.orig"
    } else {
        "Cargo.toml"
    };
    (name, read(name))
}

/// Every `.rs` file under `dir`, at any depth.
fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
    let entries =
        fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
    for entry in entries {
        let path = entry
            .unwrap_or_else(|e| panic!("cannot read an entry of {}: {e}", dir.display()))
            .path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn every_source_file_starts_with_its_spdx_line() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for dir in ["src", "tests", "examples"] {
        rust_files(&root.join(dir), &mut files);
    }
    files.sort();
    // Positive control: finding no files would let the check pass for nothing.
    assert!(
        files.len() >= 20,
        "found {} .rs files under src/, tests/ and examples/, fewer than the 20 expected",
        files.len()
    );
    let without: Vec<String> = files
        .iter()
        .filter(|path| {
            let text = fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
            text.lines().next() != Some(SPDX_LINE)
        })
        .map(|path| {
            path.strip_prefix(root)
                .unwrap_or(path)
                .display()
                .to_string()
        })
        .collect();
    assert!(
        without.is_empty(),
        "these files do not begin with the line `{SPDX_LINE}`: {without:?}"
    );
}

#[test]
fn security_md_names_this_version() {
    let (major, minor) = (
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
    );
    let text = read("SECURITY.md");
    let section = text
        .split("\n## ")
        .find_map(|part| part.strip_prefix("Supported versions\n"))
        .expect("SECURITY.md has no section '## Supported versions'");
    let rows: Vec<Vec<String>> = section
        .lines()
        .filter(|line| line.starts_with('|'))
        .skip(2)
        .map(|line| {
            line.trim()
                .trim_matches('|')
                .split('|')
                .map(|cell| cell.trim().to_string())
                .collect()
        })
        .collect();
    assert_eq!(
        rows.first(),
        Some(&vec![format!("{major}.{minor}.x"), "yes".to_string()]),
        "the first row under '## Supported versions' in SECURITY.md does not name this version"
    );
}

#[test]
fn the_rust_version_comment_matches_rust_version() {
    let (name, manifest) = manifest();
    let lines: Vec<&str> = manifest.lines().collect();
    let (at, version) = lines
        .iter()
        .enumerate()
        .find_map(|(at, line)| {
            let version = line.strip_prefix("rust-version = \"")?.strip_suffix('"')?;
            (!version.is_empty()).then_some((at, version))
        })
        .unwrap_or_else(|| panic!("{name} has no line `rust-version = \"…\"`"));
    let mut comment: Vec<&str> = lines[..at]
        .iter()
        .rev()
        .take_while(|line| line.trim_start().starts_with('#'))
        .copied()
        .collect();
    comment.reverse();
    assert!(
        comment.iter().any(|line| line.contains(version)),
        "the comment lines directly above `rust-version = \"{version}\"` in {name} do not \
         name {version}: {comment:?}"
    );
}

/// The lines of a workflow file the two CI files must share, with their line numbers.
/// Left out: blank lines, comment lines, every checkout step, and the top-level
/// `permissions:` block.
fn shared_lines(text: &str) -> Vec<(usize, &str)> {
    let mut kept = Vec::new();
    let mut checkout_indent: Option<usize> = None;
    let mut in_permissions = false;
    for (number, line) in text.lines().enumerate() {
        let unindented = line.trim_start_matches(' ');
        if line.trim().is_empty() || unindented.starts_with('#') {
            continue;
        }
        let indent = line.len() - unindented.len();
        let trimmed = line.trim();
        if in_permissions {
            if indent > 0 {
                continue;
            }
            in_permissions = false;
        }
        if let Some(step_indent) = checkout_indent {
            if !(trimmed.starts_with("- name:") && indent == step_indent) {
                continue;
            }
            checkout_indent = None;
        }
        if trimmed.starts_with("- name: Checkout") {
            checkout_indent = Some(indent);
            continue;
        }
        if indent == 0 && trimmed.starts_with("permissions:") {
            in_permissions = true;
            continue;
        }
        kept.push((number + 1, line));
    }
    kept
}

#[test]
fn both_ci_files_run_the_same_steps() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    match (root.join(GITEA_CI).exists(), root.join(GITHUB_CI).exists()) {
        (true, true) => {}
        (false, false) => {
            eprintln!("the published crate does not carry the CI files: nothing to compare");
            return;
        }
        (gitea, _) => {
            let (present, absent) = if gitea {
                (GITEA_CI, GITHUB_CI)
            } else {
                (GITHUB_CI, GITEA_CI)
            };
            panic!("{present} exists and {absent} does not");
        }
    }
    let (gitea_text, github_text) = (read(GITEA_CI), read(GITHUB_CI));
    let (gitea, github) = (shared_lines(&gitea_text), shared_lines(&github_text));
    let show = |file: &str, lines: &[(usize, &str)], at: usize| match lines.get(at) {
        Some((number, line)) => format!("{file}:{number}: {line}"),
        None => format!("{file}: no more lines"),
    };
    if let Some(at) = (0..gitea.len().max(github.len()))
        .find(|&at| gitea.get(at).map(|l| l.1) != github.get(at).map(|l| l.1))
    {
        panic!(
            "the CI files differ with blank lines, comments, the checkout steps and the \
             top-level `permissions:` block left out; the first difference:\n{}\n{}",
            show(GITEA_CI, &gitea, at),
            show(GITHUB_CI, &github, at)
        );
    }
}

#[test]
fn both_ci_files_build_and_test_both_forms() {
    for file in [GITEA_CI, GITHUB_CI] {
        if !Path::new(env!("CARGO_MANIFEST_DIR")).join(file).exists() {
            continue;
        }
        let text = read(file);
        for step in [
            "cargo clippy --all-targets --locked -- -D warnings",
            "cargo clippy --all-targets --locked --features russh-transport -- -D warnings",
            "cargo test --locked --all-targets",
            "cargo test --locked --all-targets --features russh-transport",
            "cargo test --locked --doc",
            "cargo deny check",
        ] {
            assert!(
                text.lines()
                    .any(|line| line.trim() == format!("run: {step}")),
                "{file} has no step `run: {step}`"
            );
        }
    }
}

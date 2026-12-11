# Changelog — mikrotik-gate

Every notable change to this crate is recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/).

> **Note:** before 1.0 the API can change between minor versions.

## [0.0.0] — 2026-12-11

Reserves the name on crates.io. The package contains no functionality.

### Added

- The crate root: documentation and `#![forbid(unsafe_code)]`, nothing else.
- The licence: MIT OR Apache-2.0, at the recipient's choice.
- The publishing destination: crates.io, and only crates.io. `publish` in `Cargo.toml` names
  `crates-io` alone, and `.cargo/config.toml` makes it what a bare `cargo publish` means.
- `README.md`, `docs/Home.md`, `CONTRIBUTING.md` and `SECURITY.md`.
- `spec/SURVEY-management-interfaces-v1.md`: the interfaces MikroTik offers for automation —
  the RouterOS API, REST, SSH, SNMP and the rest, and SwOS — with sources.
- `spec/SURVEY-routeros-data-points-v1.md`: where hostname, model, interfaces, bonding and IP
  addresses are found in RouterOS v6 and v7, with sources.
- CI on GitHub Actions and Gitea Actions: format check, clippy with warnings as errors, tests,
  documentation build and `cargo deny check`. `deny.toml` holds the dependency policy.

`spec/` and the CI workflows are not part of the package; `exclude` in `Cargo.toml` leaves
them out.

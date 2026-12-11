# Developing mikrotik-gate

How the crate is built: the modules and what each owns, the output forms it reads and why, the
build forms, the tests and the gates, and the dependencies. Why the crate exists and the frame it
is built in are in [`spec/`](spec/); the public contract is [`docs/API.md`](docs/API.md).

## Repository layout

```
src/
  lib.rs              crate root: re-exports, VERSION, #![forbid(unsafe_code)]
  catalogue.rs        Menu, Branch: every known menu, classified; the command for each
  policy.rs           Policy, PolicyBuilder, Access, Decision: the build rules and the decision
  redact.rs           SENSITIVE_FIELDS, SECRET_HINTS, REDACTED: the field classification
  reply.rs            Reply, Records, Record, Field, Value, Flag: what a read returns
  parse.rs            (private) the strict parser for the console's output forms
  session.rs          Session, Request, Operation, Facts: open, judge, send, read, redact
  error.rs            GateError and its five cases
  transport.rs        Transport, Command, Output, ConnectOptions, HostKey, Timeouts
  mock.rs             MockTransport: in-memory, records what it was sent
  russh_transport.rs  (feature russh-transport) RusshTransport, observe_host_key
  wire.rs             (private) making text printable
examples/inventory.rs the example program of the first release
tests/                integration tests; tests/common/mod.rs holds the constructed replies
docs/                 API.md (contract), Usage.md (guide), Filter.md (policy), Home.md
spec/                 the specification, the policy model and the surveys (not packaged)
```

## What each module owns

- **`catalogue`** is the only place a menu is defined. Each entry has its path, its class
  (allowable or floor, with the reason), its shape (`List` or `Single`), the path word that may be
  missing, and its known ordinary fields. Secret fields are not kept here: they come from
  `redact::SENSITIVE_FIELDS` by path, so the list is the single source. `Menu::command` builds the
  command line from the path and the shape. Adding a menu: an enum variant, a `CATALOGUE` entry in
  the same position as in `Menu::ALL`, its ordinary fields, and a CHANGELOG line naming it.
- **`policy`** holds the rules of FILTER-v1 §1, §2 and §8. A `Policy` can only come from
  `PolicyBuilder::build` or `Policy::deny_all`, so every value has passed the rules. The floor is
  checked in `decide` before anything else, for every policy.
- **`redact`** classifies a field of a menu as secret, ordinary, unknown-and-suspect or
  unknown-and-passed. `Record::redacted` (in `reply`) applies the classification and the policy's
  choice to a parsed record.
- **`parse`** reads output and nothing else. It knows no menu, no policy and no transport, so it
  can be changed on its own once real devices have been read. It returns raw records, and on
  failure the records complete before the failure and the offset where it failed.
- **`session`** is where the pieces meet: the version read at open, the policy decision before
  anything is sent, the choice between the console error, the list form and the properties form,
  redaction, and the errors that carry only what the parser accepted.
- **`transport`** is the boundary below the session. A transport gets a `Command`, which only the
  crate can build, and returns an `Output`. It keeps the time limits.
- **`russh_transport`** is the SSH transport and the enrollment probe. It opens one connection
  and one channel per command, so the output of one command can never run into the next one's.

## The output forms

`print` has several forms (`terse`, `detail`, `as-value`, `value-list`); MikroTik documents none
as a stable machine format, and `:serialize` exists only from 7.13. The crate reads two:

| Shape | Command | Form |
|---|---|---|
| `List` | `/<path with spaces> print detail without-paging` | the list form |
| `Single` | `/<path with spaces> print` | the properties form |
| version read | `/system resource print` | the properties form |

Why these:

- **`detail` quotes string values.** `print terse` writes values as they are: a name such as
  `teste mtu=1400` comes out as `name=teste mtu=1400`, indistinguishable from two fields, and an
  empty value cannot be told from `""`. `as-value` needs `:put` around it — a scripting command —
  and separates records and fields with `;`, which a value may hold. `detail` writes strings in
  quotes with the console's escapes, so a value with spaces, quotes, `=`, commas or non-ASCII
  bytes is one unambiguous token, and undoing the escapes gives the bytes back.
- **Both exist on v6 and v7**, with the same command words and the path written with spaces, as
  both versions' consoles accept.
- **`without-paging`** keeps the output in one piece whatever the device believes the terminal is.
- **Single-record menus print `name: value` lines**; `detail` adds nothing there. A value in that
  form is taken to the end of its line, trailing spaces removed — a documented limit of the form.
- **The terminal.** The crate logs in as `<user>+ct`: colours off, terminal detection off, the
  controls the manual documents. The width suffix is not used; the list form is read the same
  however its lines are wrapped (below).

How the list form is read (`parse::parse_list`):

- An optional `Flags: L - meaning, …` line (entries separated by `,` or `;`) is the legend.
- A record starts on a line whose first token is its number; numbers must run 0, 1, 2 in order.
  Then come its flags (ASCII letters, and `*` for a default entry), then either `;;; comment` to
  the end of the line or fields. Lines that begin with a space continue the record, so a record
  the console wraps at field boundaries reads the same whatever the width.
- A field is `name=value`, the name `[a-z0-9.][a-z0-9.-]*`. A quoted value must close on its line;
  its escapes are `\" \\ \n \r \t \a \b \f \v \$ \? \_` and `\XX` (two upper-case hex digits). An
  unquoted value runs to the next space. A word with no `=` after an unquoted value continues it,
  joined by one space: the console prints dates as `last-link-up-time=jan/02/2024 10:11:12`.
- Control characters other than the line end (`\n`, or `\r\n`) fail the reply, terminal escape
  sequences included; output must end with a line end.

How errors are read (`parse::device_message`): the whole output, one line, is
`bad command name <word>`, `syntax error`, `expected end of command` or `not enough permissions`,
each with an optional ` (line <n> column <n>)`. `bad command name <word>` with exactly the menu's
`may_be_absent` word is the absent outcome; every other recognised line is a device error, and
anything else a protocol error.

The forms rest on what the console is documented or reported to print. Where output captured
from a real device differs, the capture is right: add it, with identifying data and secrets
replaced, as a fixture next to the constructed replies, and adjust `parse.rs`. These points decide
whether the forms hold on a given version:

- `print detail` quotes every string value, on v6 and v7, and escapes `"`, `\` and non-ASCII
  bytes in the console's escapes;
- the console wraps detail lines only between fields;
- the absent menus answer `bad command name routerboard` / `bad command name ipv6`, on standard
  output or standard error, as the whole output;
- `/system routerboard print`, `/system identity print` and `/system resource print` print one
  `name: value` per line;
- several exec channels may be opened in turn on one SSH connection;
- `<user>+ct` is accepted as the login of `<user>`.

## Build forms

| Form | Command | What it builds |
|---|---|---|
| Without the transport | `cargo build` | catalogue, policy, redaction, parser, session, mock; no russh, no tokio |
| With the transport | `cargo build --features russh-transport` | adds `russh_transport` and `Session::connect` |

The example needs the feature (`required-features` in `Cargo.toml`). docs.rs builds with every
feature.

## Tests

One simple test per point, against the mock transport with constructed replies; the loopback
tests run russh's own server.

| File | What it shows |
|---|---|
| `tests/session.rs` | the version read at open; the five data points on v6 and v7; absent menus; an empty policy sends nothing beyond the version read; a refused request sends nothing |
| `tests/policy.rs` | the floor under every policy; the access level; secrets per single menu; `describe` |
| `tests/redact.rs` | listed fields, unknown fields, the owner's exceptions, redaction in error records |
| `tests/hostile.rs` | malformed, truncated, oversized and unrecognised output: an error, never a reply, never the unparsed text |
| `tests/log.rs` | no event carries a secret or unparsed device text |
| `tests/ssh_policy.rs` | the algorithm lists; refusals before connecting (feature) |
| `tests/russh_loopback.rs` | the pin before the login, the user-name suffix, a channel per command, a rejected login, a refused command, a command that does not end (feature) |
| `tests/docs.rs` | every public name appears in `docs/API.md` |
| `tests/version.rs` | `VERSION` and the changelog entry |
| `tests/repository.rs` | SPDX lines, SECURITY.md, the `rust-version` comment, the two CI files |
| `tests/third_party.rs` | `THIRD_PARTY_LICENSES.md` matches `Cargo.lock` |

**Constructed replies are marked as constructed** in `tests/common/mod.rs`; they are built from
the data-point survey. Captured replies, when added, sit beside them and say where they came from;
where the two disagree, the capture is right.

No key file is created: the loopback server's host key is made in memory from a fixed seed.

## Gates

```sh
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --locked --all-features -- -D warnings
cargo test --locked --all-targets
cargo test --locked --all-targets --all-features
cargo test --locked --doc
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features
cargo deny check
```

CI runs the same steps on GitHub and Gitea, with the Rust version `rust-version` in `Cargo.toml` names.

## Dependencies

| Crate | Why |
|---|---|
| `krypto` | `SecretString`, the only type the password is taken as; `ct_eq` for the host-key comparison |
| `async-trait` | the `Transport` trait is async |
| `tracing` | the logging facade; the consumer attaches the subscriber |
| `russh` (feature) | SSH. `default-features = false` with `ring`, so aws-lc is never in the tree (`deny.toml` bans it). Features: DH and ECDH key exchange, the SHA-1 names a consumer may allow for one device, AES-CTR/GCM/CBC, ECDSA and RSA host keys |
| `tokio` (feature) | the runtime russh needs; TCP and timers |
| `zeroize` (feature) | wipes the transient copy of the password made for the login |

crates.io only: no `path`, no `git`, no `registry` in `Cargo.toml`; `deny.toml` enforces it.
`THIRD_PARTY_LICENSES.md` lists every crate in `Cargo.lock` with its license.

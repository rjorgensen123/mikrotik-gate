# Development

How mikrotik-gate's code is laid out, the output forms it reads and why, and the rules a change
has to follow. Several of the rules are held by tests, named as the guard under the rule. A guard
checks what is said beside it; where that is only a part of the rule, the text says which part.
Why the crate exists and the frame it is built in are in [`spec/`](spec/); the public contract is
[`docs/API.md`](docs/API.md).

## Layout

```
src/
  lib.rs              crate root: re-exports, VERSION, #![forbid(unsafe_code)]
  catalogue.rs        Menu, Branch: every known menu, classified; the command for each
  policy.rs           Policy, PolicyBuilder, Access, Decision: the build rules and the decision
  redact.rs           SENSITIVE_FIELDS, SECRET_HINTS, REDACTED: the field classification
  reply.rs            Reply, Records, Record, Field, Value, Flag: what a read returns
  parse.rs            (private) the strict parser for the console's output forms
  session.rs          Session, Request, Operation, Target, Authorized, Facts, Stream: open, authorize, send, read
  error.rs            GateError and its six cases
  transport.rs        Transport, Command, Output, StreamOutput, ConnectOptions, HostKey, Timeouts
  russh_transport.rs  (feature russh-transport) RusshTransport, observe_host_key
  wire.rs             (private) making text printable
examples/inventory.rs the example program of the first release
examples/embed.rs     how an application embeds the crate
examples/password/    the password read both examples include (Unix terminals)
tests/                integration tests; tests/common/mod.rs holds the constructed replies
tests/inspect/        saved /console/inspect trees and the catalogue's paths (see below)
tools/inspect/        the developer tool that saves a device's inspect tree (not packaged)
docs/                 API.md (contract), Usage.md (guide), Filter.md (policy), Home.md, Reviews.md
.github/, .gitea/     the CI workflows, one per segment, the same on both
spec/                 the specification, the policy model and the surveys; README.md is the index (not packaged)
```

### What each module owns

- **`catalogue`** is the only place a menu is defined. Each entry has its class (allowable or
  floor, with the reason) and its path, its shape (`List` or `Single`), the path words an absent
  menu's error may name and its known ordinary fields — once, or once per major version where the
  device differs; the session picks by the version it read at open. Secret fields are not kept here: they come from
  `redact::SENSITIVE_FIELDS` by path, so the list is the single source. `Menu::command` builds the
  command line from the path and the shape. Adding a menu: an enum variant, its place in `Menu::ALL`,
  a `CATALOGUE` entry in the same position, its ordinary fields, its classification in FILTER §5,
  its row in the menu table of `docs/API.md`, and a CHANGELOG line naming it.
- **`policy`** holds the rules of FILTER §1, §2 and §8. A `Policy` can only come from
  `PolicyBuilder::build`, `Policy::deny_all` or `Policy::all_free`, so every value has passed the
  rules. The floor is checked in `decide` before anything else, for every filter; the open policy
  is decided before it. `authorize` is the only place a
  command for a menu is built: it returns an `Authorized` request or a refusal, so a refused
  request has nothing to send, by construction.
- **`redact`** classifies a field of a menu as secret, ordinary, unknown-and-suspect or
  unknown-and-passed. `Record::redacted` (in `reply`) applies the classification and the policy's
  choice to a parsed record.
- **`parse`** reads output and nothing else. It knows no menu, no policy and no transport, so it
  can be changed on its own once real devices have been read. It returns raw records, and on
  failure the records complete before the failure and the offset where it failed.
- **`session`** is where the pieces meet. `Session::request` calls `Policy::authorize` before it
  touches the transport, runs the authorized command, and hands the output to
  `Authorized::read`: the choice between the console error, the list form and the properties
  form, redaction, and the errors that carry only what the parser accepted. An `Output` is
  bound to the `Command` the transport was given, and `Authorized::read` refuses one bound to
  another command, so one menu's output is never read, nor its secrets shown, under another
  menu's authorization; the version read checks the same. `Authorized::read`
  depends only on the output (it also emits log events), which is what the tests call. The version read at open is here
  too. `Session::stream` authorizes a stream as `request` does, and its `Stream` reads each
  output the transport hands it through the same steps, record by record, until a bound ends it;
  it borrows the session, so nothing else is sent while it is open.
- **`transport`** is the boundary below the session. A transport gets a `Command`, which only the
  crate can build, and returns an `Output`. It keeps the time limits. Its one implementation is
  the SSH transport; the abstraction is where the binary API over TLS would fit later.
- **`russh_transport`** is the SSH transport and the enrollment probe. It opens one connection
  and one channel per command, so the output of one command can never run into the next one's.
  It keeps the channel of the command in progress: russh's channel does not close when dropped,
  so a cancelled `run` leaves it there, and the next `run`, or `close`, closes it first. An open
  stream's channel is the channel in progress, closed the same way when the stream is left
  open.

## Fixed design constraints

- **Wherever the crate chooses for the consumer, it chooses the safe value; every value has an
  upper bound the crate keeps; and the consumer overrides, on purpose, in its own code.** The
  default is a filter, not the open policy; secrets redacted; a small count and a short duration
  for an operation that sends or waits (`Count` 5, `StreamLimits` 60 seconds and 1000 records);
  a time limit on every request and on the session (`Timeouts`). A value outside its range is
  refused when it is made, never clamped. Within the bounds the consumer names another count,
  duration or time limit; beyond the filters it names the open policy, `Policy::all_free`, which
  lifts them and leaves the risk to the consumer. The crate never widens anything on its own,
  and never quietly narrows what the consumer chose. Guards, for the bounds and the defaults of
  the values: `a_count_is_one_to_a_hundred` in `tests/policy.rs`, which fails when `Count::new`
  takes 0 or 101, or `Count::default()` is not 5;
  `a_streams_limits_are_refused_outside_their_ranges` there, which fails when `StreamDuration::new`
  takes less than one second or more than 3600, `StreamRecords::new` takes 0 or 10 001, either
  refuses the edges of its range, or `StreamLimits::default()` is not 60 seconds and 1000
  records; and `time_limits_out_of_range_are_refused` in `src/transport.rs`, which fails when
  `Timeouts::validate` refuses the default, takes a zero `per_request`, a `total` over
  `max_total`, a ceiling outside 60 to 600 seconds or a `connect` longer than `total`, or refuses
  a ceiling of 60 or 600 seconds; `the_time_limits_by_default_are_the_documented_values` in
  `tests/safe_defaults.rs`, which fails when `Timeouts::default()` is not 30, 60, 300 and 300
  seconds; `each_bound_takes_its_ends_and_refuses_just_outside` there, which fails when
  `Count::new` refuses 1 or 100, `Timeouts::validate` refuses a `connect` or `per_request` of one
  second or `MAX_CEILING`, or takes one just below one second or just above `MAX_CEILING`,
  refuses a `total` of one second or of `max_total`, or takes one just below one second, or
  refuses a `connect` equal to `total`; and `no_named_filter_opens_the_floor_or_shows_a_secret`
  there, which fails when a named filter is the open policy, allows a floor menu or shows a
  menu's secrets, or a read of `/radius` under `Named::Configuration` returns `secret` as the
  device wrote it. The rest has no guard: it is read against the code.
- **Default-deny: a session cannot be opened without a policy, and an empty policy reads
  nothing.** What is not expressly allowed is refused. `Session::establish` and
  `Session::connect` take a `Policy`. Guard: `an_empty_policy_authorizes_nothing` in
  `tests/policy.rs`, which fails when `Policy::deny_all` authorizes a request for a catalogued
  menu, or a filter that allows one menu authorizes another.
- **An absolute floor for every filter: some menus are refused under every filter, and a filter
  can only narrow what it may do inside the floor, never open it.** Guards:
  `no_filter_opens_the_floor` in `tests/policy.rs`, which fails when the floor menus are not the
  paths FILTER §4.2 lists, when a filter that names one, to allow it or to show its secrets, is
  built, or when `Policy::deny_all` or a filter that allows every allowable menu and every branch
  decides or authorizes a floor menu as anything but refused by the floor;
  `the_floor_holds_under_a_named_filter` there, which fails when `Named::Status` authorizes
  `/user`; and `the_writing_level_builds_and_the_floor_holds_under_it`, which fails when a filter
  at `Access::ReadWrite` that names `/user` is built.
- **One deliberate way out: the open policy, `Policy::all_free`, allows every catalogued menu,
  the floor menus included, and shows secrets; the consumer has it only by naming it.** FILTER §7
  gives the decision and its reasons. Guards: `the_open_policy_reads_a_floor_menu_and_shows_its_secrets`
  in `tests/policy.rs`, which fails when the open policy does not authorize `/user`, or does not
  return its `password` as the device wrote it, and `the_open_policy_says_it_is_open`, which fails
  when `is_all_free` or `describe` does not say that a policy is the open policy, or says it of
  `Policy::deny_all`. That it is had only by naming it has no guard: it is read against the code.
- **No free text to the device: the consumer chooses a menu and an operation from the catalogue,
  as typed values, and the crate builds the command itself.** There is no lower-level path
  around the policy. Guards: the `compile_fail` doctests on `Command` in `src/transport.rs` and
  on `Authorized` in `src/session.rs`, which fail when either can be built outside the crate, and
  those on `Menu` in `src/catalogue.rs` and on `Operation` in `src/session.rs`, which fail when
  `Menu::IpFirewallFilter` or `Operation::Set` can be named; they run with
  `cargo test --locked --doc`. `a_target_holds_only_its_set` in `tests/policy.rs`, which fails
  when `Target::new` takes `"`, `\`, `$`, `;`, a line feed or an empty value, or its error quotes
  the value, and `an_address_is_an_ip_address_or_a_dns_name` there, which fails when
  `Address::new` takes a quote, a space, `$`, a label of 64 characters, an empty value, `1.2.3`
  or `999.1.1.1`, and `a_mac_address_is_six_hexadecimal_pairs` there, which fails when
  `MacAddress::new` takes five pairs, `-` between them, a digit outside hexadecimal or a pair of
  three; and `a_refused_value_is_not_quoted` in `tests/error_text.rs`, which fails when
  the error of `Target::new`, `Address::new`, `MacAddress::new`, `Count::new`,
  `StreamDuration::new` or `StreamRecords::new` quotes the value it refused. That there is no other path has no guard: it
  is read against the code.
- **Fail-closed: device output the crate cannot read with certainty is an error, never a partial
  or guessed result,** within the limits of the output forms it reads (`docs/API.md`, "What the
  parser reads"). Guards: `hostile_output_is_an_error_without_the_unparsed_text` in
  `tests/read.rs`, which fails when one of the hostile outputs it lists is not a `Protocol`
  error, or the error's text holds the unparsed text; `an_exit_status_other_than_0_is_never_a_reply`
  there, which fails when output with an exit status other than 0 that is not a console error is
  not a `Protocol` error that names the status and carries no records and no shape;
  `errors_carry_only_the_records_complete_before_the_failure` there, which fails when a protocol
  error carries a record that was not complete before the failure, or what it drops does not
  begin where that record began; `corrupted_output_is_a_reply_or_an_error_never_a_panic` in
  `tests/corrupted_input.rs`, which fails when a read of a corrupted sample of the list, the
  properties, the count or the empty form panics, or its error's text holds a word of the
  sample; `a_corrupted_table_or_stream_is_records_or_an_error_never_a_panic` in
  `src/session.rs`, which fails the same way for the table form and the stream reader; and
  `an_error_from_hostile_output_holds_none_of_its_words` in `tests/error_text.rs`, which fails
  when hostile output around one of the console's error lines is not a device or protocol
  error, or the error's text or `Debug` holds a word of the output that is not the line.
- **Reads are gated, and secrets are redacted: every read goes through the policy, and the
  device's secrets are taken out of every reply before it reaches the consumer, unless the policy
  says otherwise for that menu.** Guards: `a_read_refuses_the_output_of_another_command` in
  `tests/redact.rs`, which fails when an authorization reads the output of another menu's
  command, or the refusal's text holds that output; `a_listed_field_is_redacted_in_place_unless_shown`
  there, which fails when a field `SENSITIVE_FIELDS` lists comes back as the device wrote it, or
  redacted when the policy shows the menu's secrets; `unknown_fields_are_redacted_by_menu_or_by_name`
  there, which fails when an unknown field in a secret-bearing menu, or one whose name holds a
  hint word, is not redacted; `secrets_are_shown_only_for_a_single_allowed_menu` in
  `tests/policy.rs`, which fails when a filter that shows the secrets of a menu it does not allow
  is built, or shows the secrets of a menu it did not name; and the `compile_fail` doctests on
  `Output` and `StreamOutput` in `src/transport.rs`, which fail when the raw text of either can be
  read outside the crate.
- **No model layer: the crate returns what the device says, as the device structures it.** What
  it means is the consumer's business. This rule has no guard: it is read against the code.
- **Small enough to reason about: no connection pooling, no retry, no scheduler, no inventory,
  and a session deals with one device.** This rule has no guard: it is read against the code.
- **The device password is taken only as krypto's `SecretString`,** re-exported as
  `mikrotik_gate::SecretString`. For the login the SSH transport makes one transient copy, wiped
  with zeroize; russh keeps its own while it logs in, outside the crate's reach. Guards: the
  `compile_fail` doctest on `ConnectOptions` in `src/transport.rs`, which fails when
  `ConnectOptions::new` takes a `String` for the password, and
  `options_that_cannot_be_right_are_refused_before_connecting` in `tests/ssh_policy.rs`, run with
  `russh-transport`, which fails when the `Debug` of `ConnectOptions` holds the password. The
  transient copy has no guard: it is read against the code.
- **No `unsafe`, and no public item without a doc comment:** `src/lib.rs` has
  `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]`. The compiler holds both.
- **The SSH transport runs one command per channel, so the output of one command can never run
  into the next one's.** The channel of a cancelled command is closed before the next one opens.
  Guard, for the cancelled command's channel: `a_cancelled_read_leaves_no_channel_open` in
  `tests/russh_loopback.rs`, run with `russh-transport`, which fails when, against a server that
  holds one channel at a time, the read after a cancelled one gets no channel. The rest has no
  guard: it is read against the code.
- **The crate never holds unbounded device output.** `MAX_OUTPUT_BYTES` (8 MiB) bounds a
  command's output: past it a reply is a `Protocol` error with everything dropped, and a stream
  ends as `StreamEnd::Output`. Guards: `output_past_the_bound_is_counted_and_dropped` in
  `src/russh_transport.rs`, run with `russh-transport`, which fails when the SSH transport keeps
  more than `MAX_OUTPUT_BYTES` of a command's output, or does not count what it drops, and
  `hostile_output_is_an_error_without_the_unparsed_text` in `tests/read.rs`, which fails when
  output longer than the bound is not a `Protocol` error; and
  `a_stream_past_the_output_bound_ends_at_it` in `tests/russh_loopback.rs`, run with
  `russh-transport`, which fails when a stream whose output passes `MAX_OUTPUT_BYTES` before its
  other bounds does not end with `StreamEnd::Output`.
- **The SSH transport is optional:** the feature `russh-transport`, off by default. Without it
  the crate builds without russh and tokio, and its own dependency on zeroize comes with the
  feature. CI builds and tests both forms. Guard: `the_list_matches_cargo_metadata` in
  `tests/third_party.rs`, which fails when a build without features compiles russh or tokio while
  `THIRD_PARTY_LICENSES.md` gives them as used only with `russh-transport`.

## Input

**Input is validated when it is made, and a value outside its range is refused, never clamped.**
The values a consumer makes, as `docs/API.md` gives them:

- `Target::new`: not empty, of only `A–Z a–z 0–9`, the space and `- _ . , : / @ + =`. The set
  leaves out every character RouterOS reads specially inside a quoted string — `"`, `\`, `$` —
  so the value can neither end the string nor run an expression; nothing is escaped.
- `Address::new`: an IPv4 or an IPv6 address, or a DNS name: labels of `A–Z a–z 0–9 -`, each 1
  to 63 characters, none beginning or ending with `-`, joined by single dots, at most 253
  characters in all, without a dot at the end, with a letter in the last label.
- `Count::new`: 1 to 100, 5 by default. `StreamDuration::new`: 1 to 3600 seconds, 60 by
  default. `StreamRecords::new`: 1 to 10 000, 1000 by default.
- `Timeouts::validate`: `connect` at least one second, at most `MAX_CEILING` and at most
  `total`; `per_request` at least one second and at most `MAX_CEILING`; `total` at least one
  second and at most `max_total`; `max_total` from `MIN_CEILING` (60 seconds) to `MAX_CEILING`
  (600 seconds). The defaults are 30, 60, 300 and 300 seconds.
- `ConnectOptions::validate`: a host with no whitespace and no control character, a port other
  than 0, a user name that is not empty and holds no `+` and no control character, and a host
  key. `HostKey::new` refuses a fingerprint not of the form `SHA256:` and 43 base64 characters.

A refusal is a `ConfigError`, whose recovery is `FixConfig`; the one from `Target::new` or
`Address::new` does not quote the value.

**What the device sends is bounded:** at most `MAX_OUTPUT_BYTES` (8 MiB) of a command's output,
and a `Flags:` legend of at most 64 entries (below, under «Formats»).

**Device input never panics the crate.** Malformed, truncated, oversized or hostile output gives
an error.

## Answers

**An error says what failed, and what to do.** `GateError` has the cases a consumer tells apart
without parsing text: `Policy`, `Transport`, `Device`, `Protocol` and `Timeout`, and
`WriteNotImplemented` for a write under the writing level; §7 of `docs/API.md` says when each
comes and what the device saw. Each carries what the consumer needs to act — the observed host
key and its type on a mismatch, the offered algorithms on a negotiation failure, the device's
recognised error line on a device error —, and `GateError::recovery()` answers what to do from
the error alone: `Retry`, `Reconnect`, `ReconnectLater`, `FixConfig`, `FixAccount`, `ReEnroll`,
`UseLegacy` or `Report`. An absent menu is no error: it is `Reply::Absent`.

**Device text reaches the consumer only through the strict parser.** A timeout or protocol error
may carry complete records the parser accepted, redacted under the session's policy as a reply
is; a device error carries the console's error line the parser recognised, made printable;
everything else is dropped, and the error says only how much and where (`Dropped`). A protocol
error may carry the masked shape of what it could not read (below, under «Formats»), which holds
no values.

**Logging goes through the `tracing` facade, and the consumer attaches the subscriber.** No event
carries the password, a field's value, or device text the parser has not accepted, but the
masked shape of `reply_not_understood`. The events and their fields are part of the contract, in
the logging section of `docs/API.md`.

## Formats

### The output forms

`print` has several forms (`terse`, `detail`, `as-value`, `value-list`); MikroTik documents none
as a stable machine format, and `:serialize` exists only from 7.13. The crate reads these:

| Shape | Command | Form |
|---|---|---|
| `List` | `/<path with spaces> print detail without-paging` | the list form |
| `Single` | `/<path with spaces> print` | the properties form |
| version read | `/system resource print` | the properties form |
| counting | `/<path with spaces> print count-only` | the count form |
| `ping` | v7 `/tool ping "<address>" count=<n>`; v6 `/ping "<address>" count=<n>` | the table form |
| `traceroute` | `/tool traceroute "<address>" count=<n>` | the table form, as frames |
| `torch` | `/tool torch interface="<name>" duration=<n>s` | the table form, as frames |
| `ip-scan` | `/tool ip-scan interface="<name>" address-range=<range> duration=<n>s` | the table form, as frames |
| `mac-scan` | `/tool mac-scan interface="<name>" duration=<n>s` | the table form, as frames |
| `bandwidth-test` | `/tool bandwidth-test address=<address> duration=<n>s protocol=<tcp\|udp> direction=<receive\|transmit\|both>` | the properties form, as frames |
| `fetch` | `/tool fetch url="<url>" output=user idle-timeout=<n>s`, and `check-certificate=yes` or `no` for `https` | the fetched form |
| `wol` | `/tool wol mac=<MAC> interface="<name>"` | the empty form |
| `reset-counters` | `/interface reset-counters "<name>"` | the empty form |
| `cable-test` | `/interface ethernet cable-test "<name>" once` | the properties form, as frames |
| `disconnect` | `/ppp active remove "<name>"` | the empty form |
| `check-for-updates` | `/system package update check-for-updates once` | the properties form, as frames |
| `renew` | `/ip dhcp-client renew "<interface>"` | the empty form |
| `reboot` | `/system reboot` | the empty form |
| `shutdown`, `reset-configuration` | `/system shutdown`, `/system reset-configuration` | the empty form |
| `release` | `/ip dhcp-client release "<interface>"` | the empty form |
| `install` | `/system package update install` | the empty form |
| `upgrade` | `/system routerboard upgrade` | the empty form |
| `follow` | `/log print detail follow without-paging` | the list form, record by record |
| monitor without `once` | `/<path with spaces> monitor "<name>"`; `/interface monitor-traffic "<name>"` | the properties form as frames, frame by frame |

Why these:

- **`detail` quotes string values.** `print terse` writes values as they are: a name such as
  `teste mtu=1400` comes out as `name=teste mtu=1400`, indistinguishable from two fields, and an
  empty value cannot be told from `""`. `as-value` needs `:put` around it — a scripting command —
  and separates records and fields with `;`, which a value may hold. `detail` writes strings in
  quotes with the console's escapes, so a value with spaces, `=`, commas or non-ASCII bytes is
  one token, and undoing the escapes gives the bytes back. A `"` inside a value is not escaped in
  published v7 output, so there a value that holds one is not one unambiguous token
  (assumption 23).
- **Both exist on v6 and v7**, with the same command words and the path written with spaces, as
  both versions' consoles accept.
- **`without-paging`** keeps the output in one piece whatever the device believes the terminal is.
- **Single-record menus print `name: value` lines**; `detail` adds nothing there. A value in that
  form is taken to the end of its line, trailing spaces removed — a documented limit of the form.
- **The terminal.** The crate logs in as `<user>+ct`: colours off, terminal detection off, the
  controls the manual documents. The width suffix is not used; the list form is read the same
  however its lines are wrapped (below).

### The parser

How the list form is read (`parse::parse_list`):

- An optional `Flags: L - meaning, …` line (entries separated by `,` or `;`) is the legend.
- A record starts on a line whose first token is its number; numbers must run 0, 1, 2 in order,
  and a number begins no further right than the first record's number ended (the console
  right-aligns them), so a deeper-indented line that begins with digits continues a record.
  Then come its flags (upper-case ASCII letters — once a legend is read, only its letters,
  lower-case ones included — and `*` for a default entry), then either `;;; comment` to
  the end of the line or fields. Lines that begin with a space continue the record, so a record
  the console wraps at field boundaries reads the same whatever the width.
- A field is `name=value`, the name `[a-z0-9.][a-z0-9.-]*`. A quoted value closes on its line, or
  on a line that goes on with a cut token (below); its escapes are
  `\" \\ \n \r \t \a \b \f \v \$ \? \_` and `\XX` (two upper-case hex digits). An unquoted value runs
  to the next space. A word with no `=` after an unquoted value continues it, joined by one
  space: the console prints dates as `last-link-up-time=jan/02/2024 10:11:12`, and v6 prints a
  reference to a name with spaces unquoted (`interface=<two or three words>`). Its limits: two
  spaces inside such a name come back as one, and a word of the name that holds `=` is read as
  a field.
- A record's field column is the column where its first field begins — or its `;;;` marker, when
  its first line holds a comment: the marker stands where the fields do, and the comment's text
  begins after `;;; `. When the first line holds only the number and flags, it is the column of
  the first field on a later line. Published output puts the record's other lines at that
  column, or one to the left of it (v6 bridge ports).
- The console cuts a token longer than the line, and goes on with it on the next line, indented
  deeper. A continuation line goes on with the record's last value, not its fields, when it is
  indented deeper than the field column and the line before is full: it ended with that value
  and without a space after it. A line broken between fields ends with a space where the console
  prints one; a line cut inside a token never does, and where the console prints no space after
  a field (v6, some v7) the indentation alone tells the two apart. The line's first token is
  then joined to the value with no separator; a quote open at the end of the line before is
  carried, so the value may close on this line, and each of its bytes is scanned once. After
  that token the line is read as fields. Inside an open quote every byte of the piece is value
  text. Outside one, a piece that begins with a field name and `=` could be the value's rest or
  a field, and fails the reply. A quote that does not close this way fails the reply at the
  line it opened on, at its field.
- Before the record's first field, a line indented to the column where the comment's text began
  continues the comment, joined by one space (v7 wraps a long comment so), and a line that
  begins with `;;;` adds a line to it, joined by a line feed (v6 prints a second `;;;` line).
  A line at that column whose first token is a field name and `=` could be the comment's text
  or the record's first field, and fails the reply.
- Control characters other than the line end (`\n`, or `\r\n`) fail the reply, terminal escape
  sequences included; output must end with a line end.

How the count form is read (`parse::parse_count`): the output is exactly one line, ended as in the
list form, holding a non-negative whole number in ASCII digits and nothing before or after it.
Empty output, a sign, a space or any other character, a further line, or a number greater than
`u64` holds fails the reply. It is read as one record with one field, `count`, the digits as the
device wrote them; the record is neither selected nor redacted, since the device counts every
record it holds.

How the table form is read (`parse::parse_table`), for `ping`, `traceroute`, `torch`, `ip-scan`
and `mac-scan`. The catalogue holds, for each, every column it can print, in the device's order
(`catalogue::Table`):

- **`ping` has a fixed header.** The first line is the header: the column names, separated by
  spaces, exactly the names the catalogue holds, in their order; any other header fails the
  reply. For `ping` they are `SEQ HOST SIZE TTL TIME STATUS`, the header every example in
  MikroTik's manual shows
  ([Ping](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/ping/)). It
  prints no `Columns:` line, and a second header line fails the reply.
- **The others print the columns that have a value.** `traceroute`, `torch` and the scans print
  only the columns some row has a value for, and name them first on a line
  `Columns: NAME, NAME, …`. The header that follows names one or more of the catalogue's columns,
  in its order, and must equal the `Columns:` line — but for `#`, `traceroute`'s hop number, which
  that line leaves out. The `Columns:` line is optional. A header with a name the catalogue does
  not hold, or out of its order, a `Columns:` line not in that form or with no header after it,
  and a header that differs from its `Columns:` line fail the reply.
- **What the device redraws is read as frames.** For `traceroute`, `torch` and the scans, a
  `Columns:` line, or a header line that does not follow one, begins a new frame. Each frame is
  read as strictly as one table, with its own header's columns, and the reply is the last frame:
  its rows, and its summary.
- Each further line is a row, one record. The device aligns some columns to the right, so a
  value can begin before its column's name: a run of text — the characters between spaces —
  belongs to the column whose name it overlaps in the header line. Runs one after another in one
  column are its value, the spaces between them included: `torch` prints a port with its service
  name, `2000 (btserv)`. The last column takes the rest of the row, spaces included, trailing
  spaces removed. The fields keep the device's names (`SEQ`, `HOST`, …); a column with no run in
  the row gives no field.
- The last line of a frame is the summary when every run on it is a field name, `=` and a value
  (`sent=3 received=3 packet-loss=0% …`). It is a record of its own, `Records::summary`, selected
  and redacted as the rows are.
- A blank line, a run that overlaps no column's name or more than one, or one left of the run
  before it, and a field twice in the summary fail the reply. Lines end as in the list form, and
  control characters fail it: a redraw by cursor movement or by clearing a line is a control
  sequence, and fails.

How the properties form is read as frames (`parse::parse_frames`), for `bandwidth-test`,
`cable-test` and `check-for-updates`, which redraw their output while they run: each line as in the properties form, and a field name the
frame already holds begins a new frame. Each frame is read as strictly as one record, and the
reply is one record, the last frame. The fetched form (`parse::parse_fetched`), for `fetch` into
memory, is the same, and its last frame must hold `status`, `downloaded` and `data`; the session
says the body may be cut (`Records::body_may_be_cut`) when the `data` it returns is exactly 64512
bytes long, the most the device stores.

How the empty form is read (`parse::parse_empty`), for an operation that prints nothing when it
succeeds, the actions but `cable-test` and `check-for-updates`, and the diagnostic `wol`: no output at all, with exit status 0, is a reply with no records. A
console error line the crate recognises is a device error, as for every read; any other output,
a line end alone included, fails the reply.

How a confirmation prompt is read (`parse::prompt`), for every action, after the console's
error lines: output whose last line that is not blank, its trailing spaces removed, ends with
`[y/N]:` and holds only printable ASCII — with or without a line end after it — is a device
error of kind `Prompted`, its message that line; the lines before it are not kept. The crate
sends nothing after the command, so the device was answered no prompt, and nothing was done.

How a stream reads the list form (`parse::ListStream`), for `follow`: the lines that have ended
are read as by `parse::parse_list`, record numbers counted over the whole stream, and each
record is handed out once it is whole — the next record has begun, or the device ended the
command —, exactly when `parse::parse_list` holds it complete. When the device ends the command,
the record being read is whole; a line that did not end, or a quoted value that did not close,
fails.
Before a record has begun the output may be a console error line, read as for a reply.

How a stream reads the properties form as frames (`parse::FrameStream`), for a monitor without
`once`: the lines that have ended are read as by `parse::parse_frames`, and each frame is handed
out as one record once it is whole — a field name the frame already holds has begun the next, or
the device ended the command. When the device ends the command, the frame being read is whole;
a line that did not end, or a frame of only a `;;;` line, fails. Before a frame has begun the
output may be a console error line, read as for a reply.

Reading any form takes time in proportion to the output: each byte is looked at a bounded
number of times — the legend holds at most 64 entries, a quoted value cut over lines is scanned
once, and each record's duplicate check is its own — and the output is bounded by
`MAX_OUTPUT_BYTES`, so parsing has no time limit of its own.

How errors are read (`parse::device_message`): the whole output, one line, is
`bad command name <word>`, `syntax error`, `expected end of command`, `not enough permissions` or
`not enough permissions (<n>)`, each with an optional ` (line <n> column <n>)`. `bad command name <word>` with exactly one of the
menu's `may_be_absent` words is the absent outcome; every other recognised line is a device error, and
anything else a protocol error. An exit status other than 0 with output that is not a recognised
line is a protocol error, never records and never the absent outcome.

The forms rest on what the console is documented or reported to print. Where output captured
from a real device differs, the capture is right: add it, with identifying data and secrets
replaced, as a fixture next to the constructed replies, and adjust `parse.rs`. These points decide
whether the forms hold on a given version:

- `print detail` quotes every string value, on v6 and v7, and escapes `"`, `\` and non-ASCII
  bytes in the console's escapes;
- the console wraps detail lines between fields, and cuts a token or a comment only as above
  (assumptions 13, 23, 24 and 28 below say what published output shows);
- the absent menus answer `bad command name routerboard`, `bad command name address` (or
  `ipv6`) and `bad command name key`, on standard output or standard error, as the whole output;
- `/system routerboard print`, `/system identity print` and `/system resource print` print one
  `name: value` per line;
- several exec channels may be opened in turn on one SSH connection;
- `<user>+ct` is accepted as the login of `<user>`.

### The masked shape

What `ProtocolError::shape` keeps of output the parser could not read (SPEC §9.2 says why);
`parse::shape` builds it, from an allow-list the session fills from the catalogue and the
parser's failure:

- The offending line and the one before it, every byte replaced by its class (`a` letter, `9`
  digit, `*` other, `^` control), lengths kept, each line cut at 200 characters of the masked text
  — so a cut never depends on the length of what was redacted.
- Structure shows only on a line the parser accepted as a record's start or a property, and only
  up to where it stopped: in the list form the record number, the legend's flag letters right
  after it (a word of at most four), `;;;` with its comment masked, and each field name the
  catalogue lists for the menu directly before its `=`; in the properties form a catalogued name
  as the line's first word, directly before its `:`. `=`, `:`, quotes, backslashes and spaces
  stay everywhere.
- Every other line — standard error, comment text, continuation lines — is masked whole.
- A value of a secret field of the menu, or of a field whose name suggests a secret, is
  `[redacted]`, without its length, and so is every word that continues it up to the next field.
  In a secret-bearing menu so is every value, every comment and every line, or rest of a line,
  without structure.
- A quote is followed to its close, so nothing inside a value can pass as a name.

### The catalogue against inspect

`/console/inspect` describes RouterOS's command tree (SPEC §10.3). The catalogue is checked
against trees saved from it, one file per RouterOS version and platform in `tests/inspect/`.

**The check** is the unit test `the_catalogue_agrees_with_every_saved_tree` in
`src/catalogue.rs`. For each tree it takes the catalogue entry of each menu for the tree's major
version and platform, as a session would, and checks it: the path is in the tree, or the tree
records it as absent and the entry has `may_be_absent` words; each operation the menu gives has
its command and the argument words the crate's command line uses (`print` with `detail` and
`without-paging` for a list, `print` with `count-only` for counting, `monitor` and the actions that name a target — `reset-counters`, `cable-test`, `disconnect`, `renew`, `release` — with the target as `numbers`, `monitor`, `cable-test` and `check-for-updates` with `once`, `monitor-slaves` with `bond`
and `once`, …). A command without a menu of its own — `ping` at `/tool/ping` on v7, `wol` at
`/tool/wol`, `traceroute`, `torch`, `ip-scan`, `mac-scan`, `bandwidth-test` and `fetch` under
`/tool`, and `reboot`, `shutdown` and `reset-configuration` under `/system` — is the command of
its own path: its name is the path's last word, and a value in
quotes is the argument the tree names, so `ping` and `traceroute` are checked with `address`
and `count`, `wol` with `mac` and `interface`, and each other diagnostic with every argument word
its command line uses — `fetch` with `url`, `output`, `idle-timeout` and `check-certificate`.
It fails with every
such difference it finds. The fields the catalogue knows are the union over versions and
platforms, so a known ordinary or secret field the tree does not name is listed, not failed: the
test prints them, one line per path (`cargo test -- --nocapture` shows them). Inspect describes;
it never classifies: which fields are secret stays `SENSITIVE_FIELDS`.

**`tests/inspect/paths.txt`** lists every catalogue path per major version, in catalogue order,
one `<major> <path>` per line. The test `the_paths_file_holds_every_catalogue_path` holds it
equal to the catalogue, so a menu added to the catalogue is added there too.

**The format** of a tree is one item per line, its words separated by one space; a line that
begins with `#` is a comment, and says where the tree came from:

| Line | Meaning |
|---|---|
| `version <text>` | the version the tree was read from, the rest of the line as the device wrote it |
| `architecture <text>` | the device's `architecture-name`, which gives the platform |
| `path <path>` | the path is in the tree |
| `absent <path>` | the path is not in the tree |
| `command <path> <name> <arg> …` | a command of the path, with the names of its arguments; for a path that is a command itself (`/tool/ping`), that command, named by the path's last word |
| `field <path> <name>` | a field name: a completion of `print proplist` or `get value-name` |

Each file holds one `version` and one `architecture` line, and each path a `path` or an `absent`
line, before its `command` and `field` lines. The file name is `<version>-<architecture>.txt`.
A tree holds names only, never a value from the device.

**The tool**, `tools/inspect/`, is a crate of its own, outside the crate's package and its
workspace, that saves such a tree from a device. It has its own SSH connection and uses none of
the crate's code, so the crate keeps no way to send free text. Run it by hand, against a device
you choose:

```sh
cd tools/inspect
cargo run --locked -- <host> <port> <user> SHA256:<host-key> ../../tests/inspect/paths.txt \
    > ../../tests/inspect/<version>-<architecture>.txt
```

The password is the first line of standard input. The host key fingerprint is pinned: a device
that presents another key, or a certificate, is refused before the login. The tool reads the
version and the architecture with `:put`, then walks the paths `paths.txt` lists for the
device's major version with `/console/inspect as-value`, `request=child` for the commands and
their arguments and `request=completion` for the field names of `print proplist` and
`get value-name`, and writes the tree to standard output only when every answer was read.
Whether v6 has inspect in the same form is for the tool to establish.

## The public surface

**`docs/API.md` is the contract.** It covers the whole public surface: every public module, type,
function, method, constant, trait, enum variant, public field, feature and log event. It and the
public surface agree in both directions, and a divergence is a defect to report. Guard:
`tests/docs.rs`, which fails when a public name — an item, a root re-export, an enum variant, a
public field, a feature or a log event — is missing from the document, when the document declares
an item, a root re-export, a variant, a public field or a log event the code does not have, and
when a public function's signature there — its type, parameters and return type — differs from
the code's.

**Two rules bind whoever changes the surface,** as `docs/API.md` states them. The policy cannot
be bypassed: no public item may send text the crate did not build, or return device output the
strict parser did not accept. The feedback contract: what the crate answers — replies, errors,
log events — is written in `docs/API.md`, and an answer not written there is a gap in the
contract, to be reported, not interpreted.

**`Menu` is `#[non_exhaustive]`:** the catalogue grows release by release, and every new menu is
classified when it is added.

## Dependencies

| Crate | Why |
|---|---|
| `krypto` | `SecretString`, the only type the password is taken as, re-exported as `mikrotik_gate::SecretString`; `ct_eq` for the host-key comparison |
| `async-trait` | the `Transport` trait is async |
| `tracing` | the logging facade; the consumer attaches the subscriber |
| `russh` (feature) | SSH. `default-features = false` with `ring`, so aws-lc is never in the tree (`deny.toml` bans it). Features: DH and ECDH key exchange, the SHA-1 names a consumer may allow for one device, AES-CTR/GCM/CBC, ECDSA and RSA host keys |
| `tokio` (feature) | the runtime russh needs; the crate itself uses its TCP stream and timers (`net`, `time`) |
| `zeroize` (feature) | wipes the transient copy of the password made for the login |

Each dependency in `Cargo.toml` names, as its lowest version, the release `Cargo.lock` holds,
`krypto` among them. `Cargo.lock` is committed, and CI builds with `--locked`. When a dependency moves, its line
in `Cargo.toml`, `Cargo.lock` and `THIRD_PARTY_LICENSES.md` move together.

crates.io only: no `path`, no `git`, no `registry` in `Cargo.toml`; `deny.toml` enforces it,
refuses wildcard requirements, and bans aws-lc and OpenSSL so ring stays the one cryptographic
backend. `THIRD_PARTY_LICENSES.md` lists every crate in `Cargo.lock` with its license.

The published crate holds what `include` in `Cargo.toml` names: the code, the tests and the
files they read, the examples, `docs/API.md` and `docs/Usage.md`, the licences and
`Cargo.lock`, so its tests can run from the extracted package.

## Language, changelog and commits

- Everything in the repository is in English: code, comments, docs, README, `CHANGELOG.md` and
  commit messages. Correct and fact-oriented.
- `CHANGELOG.md` follows Keep a Changelog. An entry is added under the section of the version
  being worked on, saying what changed and why; nothing already in the file is changed.
- One commit per natural change. A commit that changes what the code does carries its
  `CHANGELOG.md` line in the same commit.
- The repository holds no status: code, comments, docs, README, `CHANGELOG.md` and commit
  messages say what the code does and what changed and why — never "tested", "passing",
  "pending", "remains", "not yet verified against …". Where the work stands, what has been
  measured and what is next is never kept in this repository.
- A commit message is formal and tight: what changed and why. Nothing that is committed refers to
  anything outside this crate and its purpose.

## Reviews

A review of mikrotik-gate is recorded in `docs/Reviews.md`, which says how a review is done and
what an entry holds: its date, reviewer, version, scope, findings and the outcome of each finding.
The Reviews section of `README.md` points there.

## Versions and comments

- The version is written in `Cargo.toml`, and is the owner's; `CHANGELOG.md` has a heading for it,
  and the code derives it from there, `VERSION` being `env!("CARGO_PKG_VERSION")`. Which
  catalogue, floor and sensitive-field list a version carries is in `CHANGELOG.md`. Guard:
  `changelog_has_an_entry_for_the_current_version` in `tests/version.rs`, which fails when
  `CHANGELOG.md` has no `## [<version>]` heading. Written by hand, and held in
  `tests/repository.rs`: `security_md_names_this_version`, which fails when the first row under
  «Supported versions» in `SECURITY.md` is not `major.minor.x` and `yes`.
- Every `.rs` file in `src/`, `tests/` and `examples/` starts with its SPDX line,
  `// SPDX-License-Identifier: MIT OR Apache-2.0`. Guard:
  `every_source_file_starts_with_its_spdx_line` in `tests/repository.rs`, which fails when one of
  them does not begin with that line, or when it finds fewer than 20 of them.
- A comment is in English, and says what the code does and why, with no status.

## Tests

**There is no mock, fake device or test mode** — not in the crate and not in `tests/`. Nothing
ships that production does not use. The tests call the crate's own code directly, on constructed
samples; what needs a session against RouterOS needs a real device, and the automated suite does
not cover it.

What each test file covers:

- `tests/read.rs` — the list, properties and count forms, the data points on v6 and v7 (each
  `/system resource` sample as one record, with its `version`), quoting and escapes, wrapped
  lines and a wrapped legend, the absent-menu rule, hostile and truncated output as errors
  without device text, the records a failure or a timeout hands back (a record is complete
  once the next has begun), one masked shape of what could not be read, and probes — on
  standard output and standard error, in secret-bearing menus too — that hold that no word of
  the device's own survives in a shape, and an exit status other than 0 as a protocol error;
  through `Policy::authorize` and `Authorized::read`, as the session calls them.
- `tests/policy.rs` — default-deny, no filter opens the floor and the open policy reads it,
  read-only as the only level (refused before the menus, a floor menu among them, are looked
  at), secrets per single allowed menu, field and record selections (a secret or unknown field
  refused when the filter is built), branches and `describe`.
- `tests/redact.rs` — a listed field, the name rule with every hint word and unknown fields (any
  name in a secret-bearing menu), the SNMP community and NTP key exceptions, the records a protocol error
  and a timeout carry, and a read that refuses the output of another menu's command.
- `tests/log.rs` — no event carries a secret or unparsed device text.
- `tests/corrupted_input.rs` — corrupted samples of the list, properties, count and empty forms,
  the table form as frames (`traceroute`), the properties form as frames (`bandwidth-test`) and
  the fetched form (a byte flipped, the output cut, a control byte inserted, a line duplicated;
  a generator with a fixed seed) read as a reply or an error, never a panic, and an error holds
  none of the sample's words; one long output of a pathological shape per form reads within a
  generous time; through `Policy::authorize` and `Authorized::read`. The table form with a fixed
  header (`ping`) and the stream reader, which only the crate reaches, are in the unit tests of
  `src/session.rs`.
- `tests/diagnostics.rs` — the diagnostics beyond `ping` and `wol`: the command each sends,
  `AddressRange` and `Url` accepted and refused, the manual's examples of `traceroute`, `torch`,
  `ip-scan`, `mac-scan` and `bandwidth-test` read as records, a redrawn output read as its last
  frame, a header out of the catalogue's order or unlike its `Columns:` line refused, and
  `fetch`'s body at 64512 bytes said to be possibly cut.
- `tests/error_text.rs` — what the errors say: every `PolicyError`, every `TransportError` and
  every case of `GateError` a read builds ends with what to do after one ` — `, each list
  checked against the variants `src/error.rs` declares; a refused `Target`, `Address`, `Count`,
  `StreamDuration`, `StreamRecords`, `AddressRange`, `Url`, `DiagnosticDuration` or
  `BandwidthDuration` is not quoted back; and an error from hostile output holds none of its
  words.
- `tests/safe_defaults.rs` — the time limits by default, the diagnostics' durations, protocol and
  direction by default, each bound taken at its ends and refused just outside, and no named
  filter that opens the floor or shows a secret.
- `tests/ssh_policy.rs` (feature) — the algorithm lists, what `SshPolicy::Modern` and `Legacy`
  offer, `ExtraAlgorithm::LEGACY` by name, their text form, the refusals before connecting, and
  `ConnectOptions` printed without the password.
- `tests/russh_loopback.rs` (feature) — against an in-process SSH server that does SSH only: the
  pin checked before the password, the pinned type, enrollment and a probe key type the device
  lacks, the login suffix, a connection or channel that ends before the command does — at open,
  the open ends with it — a command that completes with end-of-file and the channel's close and
  no exit status, one that completes with the exit status and the channel's close and no
  end-of-file, a cancelled read whose channel is closed before the next read's opens, a
  read the device never answers, a `Timeout` that names the menu and recovers by `Retry`, and a
  device offering only a SHA-1 key exchange and MAC, refused under
  `Modern` and reached under `Legacy`, a device whose only host key is RSA, reached with
  `ssh-rsa` under `Legacy`; a stream that ends at its number of records, at its duration and at
  `MAX_OUTPUT_BYTES` (`StreamEnd::Output`), a closed or dropped stream whose channel is closed, a
  stream through `request` and a request through `stream` refused before anything is sent; the
  connect and read futures are `Send`.
- `tests/docs.rs` — `docs/API.md` and the code, both ways: every public item, the root
  re-exports, each enum's variants and each struct's public fields, every public function's
  signature with the type it belongs to, the log events, and the features; `docs/API.md`
  declares nothing the code lacks.
- `tests/version.rs` — the changelog entry for the version.
- `tests/repository.rs` — SPDX lines, SECURITY.md, the CI segments.
- `tests/third_party.rs` — `THIRD_PARTY_LICENSES.md` matches what `cargo metadata` resolves, with
  and without `russh-transport`: every crate, its licence and the crates that use it.
- Unit tests in `src/` — what the files above cannot reach from outside: the recovery table,
  walked with a representative error of every case and held character for character in the
  crate documentation and `docs/API.md`; the parser's console-error recognition; the masked
  shape's grammar, held exactly in one test — what shows, what is masked by class, what is
  redacted without its length, the cut after masking, and replies the parser refuses, shaped
  as the session shapes them; the version read, the catalogue, host keys and time limits (the
  ceiling's range among them), and the output bound; in `src/session.rs`, the table form and
  the stream reader read from corrupted samples as records or an error, never a panic, and
  from one long output of a pathological shape within a generous time, and the stream reader
  hands over the same records and failure whether the output comes in one piece or a byte at
  a time, and reads a 1 MiB value in 64-byte pieces within five times what it takes in one.

The `compile_fail` doctests show that the password cannot be a plain string, that a request cannot
name an operation the type does not have, that a menu the catalogue lacks cannot be named, that an
`Output` cannot be read and that neither a `Command` nor an `Authorized` can be built outside the
crate.

The code blocks of `README.md` and `docs/Usage.md` are doctests too: `src/lib.rs` includes both
documents in items that exist only under `cfg(doctest)`, the guide's only with `russh-transport`,
because its blocks connect. A block that no longer compiles fails `cargo test --doc`; blocks that
connect to a device are `no_run`, and blocks that are not Rust are fenced as what they are.

**Constructed samples are marked as constructed** in `tests/common/mod.rs`; they are built from
the data-point survey. Captured output, when added, sits beside them and says where it came from;
where the two disagree, the capture is right.

No key file is created: the loopback server's host key is made in memory from a fixed seed.

**Needs a real device; the automated suite does not cover it:** the login and host-key check
against RouterOS, the version read, the absent menus end to end, and the examples
(SPEC §10.2, §11.4).

### Assumptions about device behaviour

What the crate assumes about RouterOS where the specification says it must be established on real
devices (SPEC §10.2), where the code depends on it, and what an application sees if the assumption
is wrong. Output captured from a device decides each one; the list above of points that decide the
forms is the parser's side of the same assumptions.

| # | The crate assumes | Where it depends on it | If it is wrong |
|---|---|---|---|
| 1 | Both consoles take a path written with spaces (`/interface bridge port`) | `Menu::command` | `Device` of kind `BadCommand` or `SyntaxError`: `Report` |
| 2 | An account whose group has the `ssh` and `read` policies reads every catalogued menu | the account guidance; `FixAccount`'s text | `Device` of kind `NotEnoughPermissions`: `FixAccount` |
| 3 | A read leaves nothing in `/system/history` | nothing in the code | nothing fails; the device's history shows the reads |
| 4 | Several exec channels may be opened in turn on one SSH connection | `russh_transport`: one channel per command | `Transport(Refused)` from the second command on: `FixConfig`, or `ReconnectLater` when the device gives a resource shortage as the reason |
| 5 | A command has completed once the device has sent end-of-file and its exit status, or either of them and then the channel's close; whether the status always comes before the close is not relied on. MikroTik's manual and forum give the status as always 0, with errors written as output | `russh_transport`: the command loop; `Authorized::read` | a channel closed with neither end-of-file nor an exit status before it is `Transport(Closed)`: `Reconnect`; a status other than 0 with output that is not a console error is `Protocol`: `Report` |
| 6 | Records come on standard output; standard error carries only a console error. Published sources give console errors as ordinary output, which the crate reads from either stream | `Authorized::read` | output on both, or unrecognised text on standard error, is `Protocol`: `Report` |
| 7 | A console error is the whole output, one of four lines (`bad command name <word>`, `syntax error`, `expected end of command`, `not enough permissions`, with an optional position or ` (<n>)`) | `parse::device_message` | `Protocol`: `Report` |
| 8 | An operator can read the device's own host-key fingerprint through a trusted path, to confirm what enrollment observed. MikroTik's manual documents a read-only `host-key-fingerprint` in `/ip/ssh/print` from RouterOS 7.25 on, and does not state the value's form; for versions before 7.25 it documents no place that shows the fingerprint | the enrollment guidance | nothing fails; an unconfirmed key could be pinned |
| 9 | RouterOS v7 negotiates under `SshPolicy::Modern`; v6 commonly needs `Legacy` | `SshPolicy`, `ExtraAlgorithm::LEGACY` | `Transport(Negotiation)`: `UseLegacy`, or `Report` when the legacy set does not meet the offer |
| 10 | A v7 device with an RSA host key signs with `rsa-sha2-256` or `rsa-sha2-512` | the RSA host-key verification under `Modern` | `Transport(Negotiation)`: `UseLegacy` when `suggests_legacy()` is `true` |
| 11 | `/system resource print` gives the properties form with a `version:` line on v6 and v7 | the version read at open | `Protocol` at open, the session not opened: `Report` |
| 12 | `print` and `print detail without-paging` read and change nothing | the catalogue's commands | nothing fails; it is the safety assumption the floor rests on |
| 13 | The list form quotes every string value and wraps between fields; a token longer than the line is cut, its line ends without a space, and the rest goes on indented deeper than the record's field column. The properties form, sent without `without-paging`, prints one `name: value` per line, neither wrapped nor paged, after an optional `;;;` line. Published output shows exec output 80 columns wide whatever the width suffix, and long values cut mid-token — the default `advertise` of a v7 gigabit port among them | `parse::parse_list`, `parse::parse_single` | a cut the parser does not see as one: an unquoted value comes back joined with a space — a wrong value, no error — and a quoted one is `Protocol`: `Report`; a deeper line after a full one that is not a cut piece is joined to the last value: a wrong value, no error — or, when it begins with a field name and `=` after an unquoted value, `Protocol`: `Report` |
| 14 | The printed forms carry no record identity | `Record` holds none | an identity field would come back as an unknown field, passed or redacted by the name rule |
| 15 | A missing menu answers `bad command name <word>` with one of the catalogue's words, on either stream, as the whole output | `Menu::may_be_absent`, `Authorized::read` | `Device` of kind `BadCommand`, or `Protocol`: `Report`, instead of `Reply::Absent` |
| 16 | Quoted values escape `"` and `\`, and write a byte outside printable ASCII as `\XX` or as the raw byte; control characters never appear outside a line end | `parse::parse_list` | `Protocol`: `Report` |
| 17 | `slaves` in `/interface/bonding` holds the member names separated by commas, empty for none | the guidance and the examples only | the crate returns the value as printed; an application's split gives the wrong members |
| 18 | `/interface` gives `type` on v6 as on v7 | the guidance and the examples only | `Record::text("type")` is `None` |
| 19 | Identity on v6 may hold any bytes | nothing: values are bytes | `Record::text` is `None` for a value that is not UTF-8; `Value::as_bytes` gives it |
| 20 | Certificates, PPP secrets, User Manager and the Dude are reachable only through menus the catalogue does not hold | the catalogue | nothing: a menu not catalogued cannot be named |
| 21 | `SENSITIVE_FIELDS` holds every secret field of the catalogued menus on v6 and v7 | `redact` | in a secret-bearing menu an unlisted field is redacted; elsewhere a secret whose name holds no hint word is returned, and listed in `Records::unknown_fields` |
| 22 | `<user>+ct` is accepted as the login of `<user>` | `TERMINAL_SUFFIX`, the login | `Transport(AuthRejected)`: `FixAccount` |
| 23 | `print detail` escapes `"` inside a quoted value. Published v7 output does not, and nothing in the form tells such a `"` from the closing quote; the crate adds no rule for it | `parse::parse_list` | a record holding such a value fails the reply where the parser cannot read it: `Protocol`: `Report`; a value shaped `x" name="y` reads as two fields — part of the value in a field of its own — unless that name appears again in the record, which the duplicate check refuses |
| 24 | A `;;;` comment wraps, before the record's first field, only to the column its text began at, and a further `;;;` line comes before the first field too: published v7 output wraps a long comment so, and v6 prints a second `;;;` line | `parse::parse_list` | `Protocol`: `Report` |
| 25 | A `Flags:` legend is `L - meaning` entries, each flag a letter or `*`, on one line or wrapped onto more. Published v7 output of a menu outside the catalogue (`/ip route`) shows a legend line cut short with `>` and a flag `+` | `parse::parse_list` | `Protocol`: `Report` |
| 26 | A line's last token is whole, or cut as assumption 13 says. Output in a wide terminal shows a line's last token cut short with `>` and not continued; exec output has not shown it | `parse::parse_list` | a quoted value so cut is `Protocol`: `Report`; an unquoted one comes back as the cut text with its `>`: a wrong value, no error |
| 27 | Every record of a list begins with its number. Published v7 output of a menu outside the catalogue (`/ip route`) prints dynamic records without one, the flags in its place | `parse::parse_list` | `Protocol`: `Report`: after the blank line that separates records, such a line is a continuation whose flags are no field |
| 28 | The rest of a token the console cuts stands on the next line, deeper than the record's field column. Published v6 output, and some published v7 output, put it at the column equal to the length of the field's `name=`; other published v7 output puts it at a fixed column deeper than the fields. The crate relies only on the rest standing deeper than the record's fields, after a full line | `parse::parse_list` | a cut whose rest is not deeper than the fields: an unquoted value comes back joined with a space — a wrong value, no error — and a quoted one is `Protocol`: `Report` |
| 29 | A `Columns:` line begins its line, names the header's columns joined by `, `, and leaves out only `#`, `traceroute`'s hop number, as every example in the manual shows | `parse::parse_table` | `Protocol`: `Report` |
| 30 | Over an exec channel `traceroute`, `torch` and the scans print each redraw as a whole frame — a `Columns:` line or a header line, then its rows —, one after another, with no blank line and no cursor movement or clearing between them; `bandwidth-test` and `fetch` print each redraw as whole `name: value` lines, beginning with a field the frame before holds (`status`) | `parse::parse_table`, `parse::parse_frames` | a blank line or a control sequence is `Protocol`: `Report`; a redraw of the properties form that begins with a field the frame before lacks is joined to that frame: the reply is the last frame from its first repeated field on — a record without the fields before it, no error |
| 31 | The catalogue holds every column each table can print, in the device's order: `traceroute` prints no column for its read-only `error`, and `torch` prints `CPU` before `VLAN-ID` when it prints both — the manual shows each alone, and its reference lists `cpu` first | `catalogue::TRACEROUTE_COLUMNS`, `TORCH_COLUMNS`, `IP_SCAN_COLUMNS`, `MAC_SCAN_COLUMNS` | a header with another column, or in another order, is `Protocol`: `Report` |
| 32 | A value with spaces in a column that is not the last stands as runs that each overlap only that column's name, as `torch`'s `2000 (btserv)` does in the manual | `parse::parse_table` | a run that overlaps the next column's name too is `Protocol`: `Report`; one that overlaps only the next column's name goes to that column: a wrong value, no error |
| 33 | `traceroute`, `torch` and the scans print at least a header line, also when they found nothing | `parse::parse_table` | empty output is `Protocol`: `Report`, not a reply with no records |
| 34 | `fetch` with `output=user` prints `data: <body>` on one line of the properties form, the body as it came, with `status` and `downloaded`; a failed fetch prints no such last frame | `parse::parse_fetched`, `Records::body_may_be_cut` | a body with a line end or a control character, and a failure the device prints as `failure: …` without them, are `Protocol`: `Report`; a body's trailing spaces are removed, as in every value of the form, so the cut is not seen for a body of 64512 bytes that ends in spaces |
| 35 | Where `ip-scan` and `mac-scan` do not exist (SMIPS), the device answers with a console error | the catalogue: neither has `may_be_absent` words | `Device` of kind `BadCommand`: `Report`, not `Reply::Absent` |
| 36 | An action that asks for confirmation over an exec channel prints its prompt as the output's last line that is not blank, ending with `[y/N]:`, on either stream, and does nothing without an answer. Which actions prompt is not established (COMMANDS §9); the crate looks for a prompt after every action | `parse::prompt`, `Authorized::read` | a prompt in another form is `Protocol`: `Report`, without saying that nothing was done; an action's output whose last line ends with `[y/N]:` for another reason is `Device` of kind `Prompted`: `Report` |
| 37 | `cable-test "<name>" once` and `check-for-updates once` print the properties form, redrawn as `bandwidth-test`'s is, and end on their own. What `check-for-updates` prints and whether it ends is not established (COMMANDS §9) | `Variant::form_for` | another form is `Protocol`: `Report`; one that does not end runs into `Timeouts::per_request`: a `Timeout` of `action`, `Reconnect` |
| 38 | `disconnect` on `/ppp/active`, `renew` on `/ip/dhcp-client` and `reboot` print nothing when they succeed | `Variant::form_for`: the empty form | any output is `Protocol`: `Report`, and the action may have been done |
| 39 | The documentation does not say what `shutdown`, `reset-configuration`, `release`, `install` and `upgrade` print; the crate reads each in the empty form, the strictest, so only no output at all is a reply. `install` without `once` may redraw its status until the device goes away | `Variant::form_for`: the empty form | any output is `Protocol`: `Report`, and the action may have been done; a connection that ends first is `Reply::Disconnected` |
| 40 | The target in quotes of `disconnect` (`/ppp active remove`) names the active session by its `name`, the user name, and that of `renew` and `release` names the DHCP client by its interface; the 7.25.3 tree names the argument `numbers`, and also gives a DHCP client a `name` of its own | `Variant::command_for` | a target the device does not match is an error line the crate does not recognise: `Protocol`: `Report`; one that matches more than one record acts on what the device chooses |
| 41 | Over an exec channel a monitor without `once` prints each refresh as a whole block of `name: value` lines, each block beginning with the same field, with no cursor control between them | `parse::FrameStream`, `Variant::form_for` | a cursor movement or a cleared line is a control sequence: `Protocol`, which ends the stream: `Report`; a refresh that begins with a field the frame before lacks is joined to that frame up to its first repeated field: a record that holds fields of two refreshes, no error |

### Build forms

| Form | Command | What it builds |
|---|---|---|
| Without the transport | `cargo build` | catalogue, policy, redaction, parser, session over a consumer's transport; no russh, no tokio |
| With the transport | `cargo build --features russh-transport` | adds `russh_transport` and `Session::connect` |

The examples need the feature (`required-features` in `Cargo.toml`). docs.rs builds with every
feature and `--cfg docsrs`, which marks each feature-gated item with its feature.

### Gates

```sh
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --locked --all-features -- -D warnings
cargo test --locked --all-targets
cargo test --locked --all-targets --all-features
cargo test --locked --doc
cargo test --locked --doc --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features
cargo deny check
```

Run them all before a commit that touches code. CI runs only what a change touches.

### CI

Small workflows, one per segment, each with path filters, the same on GitHub
(`.github/workflows/`) and Gitea (`.gitea/workflows/`) but for the checkout and GitHub's
`permissions` block; each installs the Rust version `rust-version` in `Cargo.toml` names, and
each job stops after 15 minutes. A run is cancelled when a newer run of the same workflow
starts on the same ref (`concurrency:`; GitHub, and Gitea from 1.26). Every workflow runs when
its own two files change.
`tests/repository.rs` holds the two sets equal.

| Workflow | Runs when these change | Steps |
|---|---|---|
| `rust.yml` | `src/**`, `tests/**`, `examples/**`, `Cargo.toml`, `Cargo.lock`, and every file a test reads: `CHANGELOG.md`, `SECURITY.md`, `THIRD_PARTY_LICENSES.md`, `docs/API.md`, `docs/Usage.md`, `README.md` (its code blocks are doctests), the workflows | fmt, clippy, tests and doctests — default build; `cargo package --locked` |
| `ssh.yml` | `src/**` — the transport builds on the whole crate — `tests/**`, `examples/**`, `Cargo.toml`, `Cargo.lock`, `README.md` and `docs/Usage.md` (their code blocks are doctests), its own files | clippy, tests and doctests with `russh-transport`; `cargo doc` with every feature, warnings as errors |
| `deny.yml` | `Cargo.toml`, `Cargo.lock`, `deny.toml`, its own files; and weekly, for advisories published against an unchanged lock file | `cargo deny check`, the archive checked against its SHA-256 |

A change to documents, the specification or other Markdown that no test reads runs no Rust
job. The local gates above build both forms.

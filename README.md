# mikrotik-gate — a narrow client for MikroTik RouterOS

> **This repository is a mirror.** Development happens elsewhere and is pushed here;
> every sync overwrites what is here, so a pull request cannot be merged and a commit
> made here is lost. Issues are read — see [CONTRIBUTING.md](CONTRIBUTING.md) for the
> form a change has to arrive in, and [SECURITY.md](SECURITY.md) for vulnerabilities.

A Rust library for reading configuration and state from MikroTik RouterOS devices,
v6 and v7, built so that a program can talk to network equipment **without being
trusted to do it responsibly.**

Its choices follow one thought: safe defaults the consumer can override. Where the crate
chooses, it chooses the safe value — a filter rather than the open policy, secrets redacted,
small counts and short durations, a time limit on every request and on the session. Every value
has an upper bound the crate keeps: a value outside it is refused, never clamped. The consumer
overrides a default on purpose, in its own code: another value within the bounds, or, beyond
the filters, the open policy `all_free`.

- **Type:** Rust library
- **License:** MIT or Apache-2.0, at your choice
- **Devices:** MikroTik RouterOS v6 and v7
- **Transport:** SSH, behind the `russh-transport` feature; without it the crate builds the
  catalogue, the policy, the parser and redaction, and the session over a transport of the
  consumer's
- **Secrets:** the device password is taken *only* as a `krypto` secret type. The SSH layer
  needs it as text for the login: one transient copy is made there and wiped after use, and
  the SSH library holds its own while it logs in
- **Safety:** `#![forbid(unsafe_code)]`
- **Docs:** overview [`docs/Home.md`](docs/Home.md) · guide [`docs/Usage.md`](docs/Usage.md) ·
  policy [`docs/Filter.md`](docs/Filter.md) · contract [`docs/API.md`](docs/API.md) ·
  reviews [`docs/Reviews.md`](docs/Reviews.md) · design in [`spec/`](spec/) · building it
  [`DEVELOPMENT.md`](DEVELOPMENT.md)
- **Changes:** [`CHANGELOG.md`](CHANGELOG.md)

## Status

**0.3.0-rc1 is a release candidate, and it is not ready for production.** It reads
configuration and state from MikroTik RouterOS v6 and v7 over SSH, runs status operations,
diagnostics and streams, and, at the writing level `Access::ReadWrite`, actions, all through the
policy.
Its output forms are built from MikroTik's documentation; output captured from a device takes
precedence where the two differ.

## Why this crate exists

A program that wants something from the network should not also hold the connection to
it. An application grows, gets new callers, gets a bug, gets an operator in a hurry, and
whatever is wrong in it ends up pointed at live equipment.

So the connection belongs in a small module that does nothing but speak to the device,
and that carries a policy for what is allowed to pass. The consumer hardcodes the policy
it wants, in its own source, and hands it to the session. From then on no request the
consumer's code can construct reaches the device unless the policy already allowed it —
not through a bug, not through a caller it did not anticipate, not through input that got
further than it should have.

The design follows from that:

- **Default-deny.** A session cannot be opened without a policy, and a policy permits only the
  menus it names.
- **Fail-closed.** Device output the strict parser cannot read is an error, never a partial or
  guessed reply, within the limits of the output forms
  ([`docs/API.md`](docs/API.md#what-the-parser-reads), "What the parser reads").
- **Reads are gated too.** Sensitive parts of the configuration are gated, and device
  secrets are redacted before they reach the consumer unless the policy says otherwise.
- **Reading comes first.** Writing is a separate, later concern, because RouterOS applies
  every change at once: it has no candidate configuration and no commit.

## What RouterOS offers

RouterOS has no NETCONF and no YANG model. What it offers for automation is its own
binary API (all of v7, and v6 from 6.43 with the current login), a REST interface in v7,
the SSH command line, and SNMP. [`spec/`](spec/) surveys these interfaces, with sources,
and maps where the device's identity, model, interfaces, bonding and addresses are found
in v6 and v7.

## What it does, and what it does not

It does:

- read RouterOS menus — `/system/identity`, `/system/resource`, `/system/routerboard`,
  `/interface`, `/interface/ethernet`, `/interface/bonding`, `/ip/address`, `/ipv6/address`,
  `/interface/vlan`, `/interface/bridge`, `/interface/bridge/port`, `/radius`, `/snmp/community`,
  `/system/ntp/key`, `/system/license`, and the status and configuration menus
  `/system/package`, `/system/device-mode`, `/system/history`, `/log`, `/interface/bridge/host`,
  `/interface/bridge/vlan`, `/ip/arp`, `/ip/route`, `/ipv6/route`, `/ip/neighbor`,
  `/routing/ospf/neighbor`, the BGP sessions (`/routing/bgp/session` on v7,
  `/routing/bgp/peer` on v6, chosen by the device's major version), `/system/health` (on v7
  chosen by the device's platform: a list on hardware, one record on x86), `/system/resource/cpu`,
  `/ip/dhcp-server/lease`, `/interface/wireless/registration-table`,
  `/interface/wifi/registration-table` (v7), `/system/resource/irq`, and the menus monitored
  once, `/interface/wifi` (v7), `/interface/wireless`, `/interface/lte`, the PPP clients `/interface/pppoe-client`,
  `/interface/l2tp-client`, `/interface/sstp-client`, `/interface/ovpn-client` and
  `/interface/pptp-client`, and the tunnels `/interface/l2tp-ether` (v7), `/interface/vpls` and
  `/interface/macsec` (v7) — through a policy the program builds in its own source;
- read the statistics of `/interface` and `/interface/ethernet`, an operation the policy allows by
  name for each menu;
- monitor once an Ethernet interface's link state, an interface's traffic, a bond's members, or
  the state of a Wi-Fi, wireless, LTE, PPP client or tunnel interface — for LTE the LTE information —,
  named by a target value checked when it is made and written in double quotes, operations the
  policy allows by name;
- count the records of `/ip/route`, `/ipv6/route` and `/ip/firewall/connection`, which is
  counted only and never listed, an operation the policy allows by name for each menu;
- ping an address, an IPv4 or IPv6 address or a DNS name checked when it is made and written in
  double quotes, 1 to 100 times (5 unless the program says otherwise), the diagnostic `ping`
  (`/tool/ping` on v7, `/ping` on v6), which the policy allows by name; each reply row is a
  record, and the summary line a record of its own;
- send one wake-on-LAN packet, the diagnostic `wol` (`/tool/wol`), to a MAC address checked when
  it is made, on an interface the program must name, which the policy allows by name; the
  device's success, no output at all, is a reply with no records;
- run the other diagnostics under `/tool`, each allowed by name and each bounded by a value
  checked when it is made: `traceroute` to an address for 1 to 100 rounds; `torch`, `mac-scan`
  and `ip-scan` — over an address range of two IPv4 addresses or a prefix — on an interface for
  1 to 60 seconds; `bandwidth-test` to a server that asks no login for 1 to 30 seconds, TCP and
  receiving unless the program says otherwise; and `fetch` of an `http` or `https` URL into the
  reply, never to a file, the certificate checked unless the program turns it off, saying when
  the body may be cut. Output the device redraws while it runs is read as frames, and the reply
  is the last;
- reset an interface's counters, the action `reset-counters` on `/interface`, named by a target
  value checked when it is made and written in double quotes, which the policy allows by name,
  and only at the writing level; the device's success, no output at all, is a reply with no
  records;
- run the other actions the same way, each allowed by name at the writing level: test an
  Ethernet port's cable (`cable-test`), disconnect a PPP session (`disconnect` on `/ppp/active`),
  check for updates (`check-for-updates`), renew a DHCP client's lease (`renew`), and reboot
  (`/system reboot`), which no named filter holds; a connection that ends after the device
  accepted a reboot is a reply that says only that, never that the device rebooted. The crate answers no
  prompt: a device that asks to confirm an action is a device error, and nothing was done;
- follow the log as it is written, the stream `follow` on `/log`, and an interface's state or
  traffic as it changes, a monitor without `once`, whose redrawn output is read frame by frame;
  the policy allows each stream by name and no named filter holds one: each record — for a
  monitor, each frame — is handed over once it is whole, selected and redacted, until the
  stream's duration, its number of records, the bound on output or the session's lifetime ends
  it, or the program closes it;
- select, per allowed menu, the fields it reads and the records it keeps, by an ordinary field,
  on the records it has parsed: nothing of the selection goes on the command line;
- start a policy from a named filter, `configuration`, `status` or `diagnostics`, read-only, or
  `actions` or `writing`, at the writing level, a group at a time, and narrow or extend it from
  there;
- refuse the floor under every filter — every policy but the open one: `/user` and below,
  `/file`, `/system/backup`, `/system/script` and below, `/system/scheduler`,
  `/ip/ipsec/installed-sa`, `/zerotier`, shutting down, resetting the configuration, releasing a
  DHCP lease, installing updates and upgrading the RouterBOARD firmware;
- return each menu's records as the device gave them, or the distinct fact that the menu is
  absent on this device, and why: the device answered so, or the catalogue holds no entry for
  the menu on the device's major version;
- redact the device's secrets by its own list, unless the policy shows them for that menu;
- connect over SSH with a pinned host key checked before the password is sent, and learn a key
  without any credential.

It does not write to the device yet: its one write call, `Session::write`, is refused for its
level under a read-only policy (`PolicyError::RefusedForLevel(menu, None)`) and answers
`GateError::WriteNotImplemented` under a policy at the writing level, `Access::ReadWrite`; it
sends nothing either way. It does not send any command it did not build itself, export the
configuration, log in with SSH keys, pool or retry connections, or interpret what it reads.

A policy has an access level. `Access::ReadOnly` covers the configuration, the status, the
diagnostics and the streams; the writing level, `Access::ReadWrite`, adds the actions and leads to
the write call. A read-only filter that names an action fails to build, with
`PolicyError::NeedsWritingLevel`; the open policy at read-only refuses an action for its level.

The one way out of the filters is the open policy, `all_free`: it reads every catalogued menu that
has a read, the floor menus included, and redacts no field. A program has it only by naming it:

```rust
use mikrotik_gate::{Access, Policy};

// `all_free` reads everything the crate can read, secrets included. Choose it on purpose.
let policy = Policy::all_free(Access::ReadOnly).expect("read-only");
assert!(policy.is_all_free());
```

## Getting started

The SSH transport is the `russh-transport` feature; the password is a `krypto::SecretString`,
which the crate re-exports as `mikrotik_gate::SecretString`.

```toml
[dependencies]
mikrotik-gate = { version = "0.3.0-rc1", features = ["russh-transport"] }
```

Learn the device's host key — no credential is sent — and have a person compare it with the
device's own:

```sh
cargo run --example inventory --features russh-transport -- --enroll 192.0.2.1
```

Then read the device, with that key pinned; the password is asked for on the terminal, never taken
from the command line:

```sh
cargo run --example inventory --features russh-transport -- \
    192.0.2.1 reader "ssh-ed25519 SHA256:…"
```

The examples are for Unix terminals: they read the password from `/dev/tty` or `/dev/stdin`.

**RouterOS v6 devices commonly offer only older SSH algorithms** (SHA-1 key exchange and MACs,
CBC, `ssh-rsa` signatures). Add `--ssh-policy legacy` for such a device; in an application, set
`options.ssh_policy = SshPolicy::Legacy` for it once the operator accepts older algorithms. The
crate assumes RouterOS v7 works with the default, `modern`. A device that needs the legacy policy says so in the error
text.

Use a RouterOS account with only the `ssh` and `read` policies, which the crate assumes suffice,
`test` as well to run `ping` and `traceroute`, `sniff` to run `torch`, `reboot` for rebooting,
`write` for the other actions, such as `reset-counters`,
and no SSH key of its own. The
walkthrough is [`docs/Usage.md`](docs/Usage.md); how an application embeds the crate — the
session's lifecycle, errors as operator actions, reconnecting, storing the pin — is its section 9
and [`examples/embed.rs`](examples/embed.rs).

## Using it in an application

Start at the crate documentation on [docs.rs](https://docs.rs/mikrotik-gate): it is the
integration guide — the dependency line, enrollment and pin storage, the SSH policy per device,
the policy, connecting, one code block per data point, the session's lifecycle, and every error
with what to do. [`docs/Usage.md`](docs/Usage.md) is the longer guide, its section 9 covers
embedding — runtime, sharing, reconnecting, offline tests — and
[`examples/embed.rs`](examples/embed.rs) is that pattern as a program. The complete contract is
[`docs/API.md`](docs/API.md).

What an application gets back from a device it cannot see: every error's text ends with what to
do, `GateError::recovery()` gives the same answer as a value — retry, reconnect, reconnect
later, fix the configuration or the account, re-enroll, use the legacy SSH policy, or report —
and an output the crate could not read is reported with its masked shape — catalogued field
names and punctuation, never a value — so the cause can be found from the application's log
alone.

## Test

```sh
cargo test --all-targets                              # without the SSH transport
cargo test --all-targets --features russh-transport   # with it, loopback SSH included
cargo test --doc
```

The suite needs no device. It tests the parser, the policy, redaction and the catalogue directly,
on constructed v6 and v7 output marked as constructed, and the SSH transport against an SSH server
in the same process that does the key exchange and the login and nothing else. There is no mock
and no test mode in the crate. What needs a RouterOS device — the login, the version read, the
absent menus end to end, the example program — needs a real device; the automated suite does not
cover it.
[`DEVELOPMENT.md`](DEVELOPMENT.md) lists every gate.

## Reviews

Independent reviews, and what came of their findings, are recorded in
[`docs/Reviews.md`](docs/Reviews.md).


## Author

**Roger Jørgensen** — rogerj@gmail.com

Design, architecture and structure; the decision to put the policy below the consumer
rather than inside it; the contracts the crate presents outwards; and the decisions about
what it does and deliberately does not do.

The code and documentation are written by Claude AI (Opus and Fable).

Not affiliated with or endorsed by MikroTik. MikroTik and RouterOS are trademarks of
their owner.

## License

MIT **or** Apache-2.0, at the recipient's choice.
See [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE).

Both permit the same use. They differ on patents, and that is the reason for offering both:
MIT is silent on them, Apache-2.0 grants one explicitly and withdraws it from anyone who sues
over it (§3). Organisations differ on which of the two their own rules already accept.
Offering both means you take the one you are already cleared for, without having to ask.

### Contributions

**Reports are what is wanted here — not patches.** If something behaves differently from what
the documentation says, or a guarantee does not hold, say so and show how to see it. That is
the most useful thing anyone outside can send. The crate is deliberately narrow, with one
canonical way of doing each thing, so a fix has to fit that canon — and it is quicker and safer
for the fix to be made here than for a patch to be reviewed and reshaped into it.

Code is not refused. It is simply not what is being asked for, and it is not prioritised.
**If you do send it, it is accepted only under the same terms as the crate.** By submitting
code for inclusion you license it as MIT **or** Apache-2.0, at the recipient's choice, with no
additional conditions. Code offered on other terms cannot be merged — not as a judgement on it,
but because the choice this crate gives its users only holds if it holds for every line in it.
A single file on other terms breaks that promise for everyone downstream.

[CONTRIBUTING.md](CONTRIBUTING.md) says how to file a report. [SECURITY.md](SECURITY.md) covers
vulnerabilities, which do not go in the issue tracker.

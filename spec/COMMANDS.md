# mikrotik-gate — status, diagnostics and actions

This document sets the direction and the frame for everything the crate does on a RouterOS device
beyond reading configuration and writing it: reading the device's status, running diagnostics,
reading its logs, and acting on it. Reading configuration is in [SPEC.md](SPEC.md), the policy
model in [FILTER.md](FILTER.md), writing in [WRITE.md](WRITE.md). The goal is that a consumer can
do everything an operator does on the device, each part through the same kind of policy, and each
part specified before it is built. It is not the design of the code; where it leaves a choice, it
says so and states the requirement.

Facts about RouterOS are cited from MikroTik's manual by URL, and from the surveys as **MI §n** and
**DP §n**. The manual read for this document is the v7 manual; what it says is not established for
v6 until a v6 source or a v6 device shows it.

## 1. The groups

Everything the crate does falls into one of five groups. A filter allows what it allows
operation by operation (FILTER §8); the named filters (section 7) take a group at a time.

| Group | What it does to the device | Examples |
|---|---|---|
| **Configuration** | Reads it | `print` of a menu (SPEC §6) |
| **Status** | Reads what the device reports about itself, and ends | statistics, `monitor … once`, CPU and health, counts, tables the device keeps (leases, neighbours, registrations), the log as it stands |
| **Diagnostics** | Makes the device send, listen or test, for a bounded time, and ends | `ping`, `traceroute`, `torch`, `ip-scan`, `mac-scan`, `bandwidth-test`, `cable-test`, `wol`, `fetch` into memory |
| **Actions** | Changes the device's state, not its configuration | resetting counters, renewing a DHCP lease, disconnecting a PPP session, checking for updates, rebooting |
| **Writing** | Changes its configuration | [WRITE.md](WRITE.md) |

## 2. What every operation in these groups must satisfy

The principles of reading (SPEC §2.3) hold. Each operation added here:

- **is a typed operation of a catalogue menu**, never command text (SPEC §6.1). A target is a
  checked target value (SPEC §6.1), in the one place the catalogue defines for it; any other
  argument is the crate's own text. Each kind of target has its own form, checked when the target
  is made, inside the narrow set of SPEC §6.1:

  | Target | Form |
  |---|---|
  | An interface, a bond | A name as the device writes it |
  | An address | An IPv4 or IPv6 address, or a DNS name |
  | An address range | Two IPv4 addresses joined by `-`, or an address with a prefix length |
  | A MAC address | Six pairs of hexadecimal digits joined by `:` |
  | A URL | `http://` or `https://`, a host and a path, within the narrow set; a URL that needs `?`, `&` or `%` is refused until it is established how the command line carries them (the console reads `?` as a request for help); a URL with a user name or password in it (`user:password@host`) is refused |

- **ends within a bound the crate sets.** The bound is a checked number (SPEC §6.1); the consumer
  chooses it within the crate's range:
  a count from 1 to 100, 4 by default; a duration from 1 to 60 seconds, 10 by default; and never
  past the session's time limit for a request (SPEC §5.7), whichever is shorter. A bandwidth test
  is held to 30 seconds.
- **ends on its own.** The crate sets the bound itself — `count=`, `duration=`, `once` — as the
  bullet above says. The manual says `ping`, `traceroute`,
  `torch`, `mac-scan`, `ip-scan` and `bandwidth-test` run until stopped unless bounded
  ([ping](https://manual.mikrotik.com/docs/cli-reference/tool/ping/),
  [traceroute](https://manual.mikrotik.com/docs/cli-reference/tool/traceroute/),
  [torch](https://manual.mikrotik.com/docs/cli-reference/tool/torch/),
  [mac-scan](https://manual.mikrotik.com/docs/cli-reference/tool/mac-scan/),
  [ip-scan](https://manual.mikrotik.com/docs/cli-reference/tool/ip-scan/),
  [bandwidth-test](https://manual.mikrotik.com/docs/cli-reference/tool/bandwidth-test/)), and that
  `once` makes a monitor run a single time
  ([scripting tips](https://manual.mikrotik.com/docs/developer-guides/scripting/scripting-tips-and-tricks/)).
  An operation that never ends on its own is a stream, bounded and closed by the crate
  (section 6).
- **has a class**, which the policy judges: it reads only; it makes the device send or receive
  traffic; it changes the device's state; or it takes the device away for a while (a reboot).
- **is established on v6 and v7** before it is offered: that it ends, what it touches, and the form
  of its output, which the strict parser reads like any other (SPEC §6.4, §9.3).
- **returns what the device reports, redacted** like any reply (FILTER §5, §6). A status operation
  or a diagnostic returns records, read by the strict parser. An action returns what the device
  did: done, refused by the device in an established error form, or unknown when no answer came.
  An action that takes the device away ends the connection as it goes down; its outcome says that
  the action was sent and the device went away, never a bare transport error.
- **needs the device account to allow it**: `test` for `ping` and `traceroute`, `sniff` for
  `torch` [MI §8], `reboot` for rebooting, `write` for actions that change state; the
  documentation names each.

## 2a. The output forms

The parser reads two forms today, the list form and the properties form (SPEC §6.4). The
operations here add three; each is read as strictly as those two (SPEC §6.4, §9.3), and a form
that does not match is an error, never a guessed reply.

| Form | What it looks like | Read as | Used by |
|---|---|---|---|
| **list**, **properties** | As SPEC §6.4 | Records | Listing, statistics, `monitor … once`, the status tables |
| **count** | One line holding a non-negative whole number | One record with one field, `count` | `print count-only` |
| **table** | A header line of column names, then one row per line with each value under its column, then an optional last line of `name=value` pairs | One record per row, its fields named by the header; the last line as one record of its own, the summary | `ping`, `traceroute`, the scans, `mac-scan`, `cable-test` |
| **none** | Nothing on success | An empty reply | Actions that print nothing when they succeed |

- **A table is read by its header.** Each column begins where its name begins in the header line;
  a row's value is the text under it, trimmed. A row with text outside every column, or a header
  the catalogue does not expect for the operation, fails the reply.
- **What the device redraws is not a form.** An operation whose output redraws the terminal —
  cursor movement, clearing a line — is refused as a control sequence (SPEC §6.4), and is offered
  only once a form for it is established. `torch` and `bandwidth-test` are expected to redraw; each
  is offered when its output over an exec channel, with `duration=`, is shown to be one table.
- **Each operation's form is established on v6 and v7**, with captured output as fixtures, before
  it is offered (section 9); the catalogue names the form for each operation.

## 3. Status

Reading what the device reports about itself. Every operation here reads only and ends. Candidates,
each classified when added:

- statistics on further menus (`print stats-detail`), and `print status` where a menu has it;
- `monitor … once` on further menus: wireless and Wi-Fi interfaces, LTE, SFP, PPP clients and
  tunnels, where each has `monitor`;
- `/system/resource/cpu`, `/system/resource/irq`, and `/system/health` (SPEC §6.2);
- counts without the records (`print count-only`), for tables too large to read whole, such as the
  connection tracking table and the routing table;
- the tables the device keeps: DHCP leases, wireless and Wi-Fi registration tables
  ([wifi registration-table](https://manual.mikrotik.com/docs/cli-reference/interface/wifi/registration-table/)),
  neighbours, LTE information;
- the log as it stands (`/log print`, already catalogued), with selection by topic.

The menus for wireless and Wi-Fi differ between v6 and v7 and between packages; each takes the
catalogue entry per version (SPEC §6.2).

## 4. Diagnostics

Operations that make the device send, listen or test. They read nothing secret of their own, but
they act on the network, and the policy allows each by name (section 7).

| Operation | Bound | Target | What it does |
|---|---|---|---|
| `ping` | `count=` | an address | Sends ICMP or ARP echo |
| `traceroute` | `count=` | an address | Sends probes with rising TTL |
| `torch` | `duration=` | an interface | Reads traffic passing an interface, as totals per flow |
| `ip-scan`, `mac-scan` | `duration=` | an interface, an address range | Probes a network for hosts |
| `bandwidth-test` | `duration=` | an address | Sends as much traffic as the path takes; needs a server on the other side |
| `cable-test` | to be established; not offered until it is | an Ethernet interface | Tests a cable; whether it interrupts the link must be established |
| `wol` | one packet | a MAC address, an interface | Sends one wake-on-LAN packet |
| `fetch` into memory | the crate's duration, with the device's own idle timeout under it | a URL | Pulls data from a server into the reply, never to a file (`output=user`); the device cuts a body longer than 64512 bytes without an error, and the reply must say so ([fetch](https://manual.mikrotik.com/docs/cli-reference/tool/fetch/)) |

`bandwidth-test` is offered only against a server that asks no login (`authenticate=no`), since a
password for the other side is not a value the crate carries. Not offered here: the packet sniffer, which captures payload and can carry any secret on the wire;
it stays under the floor for every filter (FILTER §4.1).

## 5. Actions

Operations that change the device's state without changing its configuration. They need a writing
access level, as a write does; status and diagnostics need read-only. Each is classified by what
it costs:

| Operation | Class |
|---|---|
| Resetting counters on an interface | Changes state |
| Releasing or renewing a DHCP client lease | Changes state; can cut the management path |
| Disconnecting an active PPP session | Changes state |
| Checking for updates (`/system/package/update/check-for-updates`) | Makes the device reach the update server; changes nothing on the device |
| Rebooting | Takes the device away for a while; it comes back by itself |
| Shutting down | Takes the device away until someone powers it on |
| Resetting the configuration, installing or upgrading packages, upgrading the RouterBOARD firmware | Takes the device away and changes what it is |

**How an action is sent and what it returns.**

- **The crate never answers a prompt.** Some actions ask for confirmation in the console
  (`reboot`, `reset-configuration`). The crate sends no input after the command. An action is
  offered only where the device runs it over an exec channel without a prompt, or where a
  documented argument runs it without one; which, for each action, is established on v6 and v7.
  A device that answers with a prompt is a refusal by the device, and the outcome says so;
  nothing was done.
- **Done** is the device ending the command with its success form (often nothing; section 2a).
- **Refused** is the device's error in an established form.
- **Unknown** is a command that got no answer it could read: the action may or may not have been
  done, and a new session finds out.
- **Sent, the device went away** is an action that takes the device away (rebooting), whose
  connection ends after the command was sent and before an answer. The crate cannot tell that
  from a connection that broke for another reason at the same moment, so the outcome says what
  it knows — the command was sent, and the connection ended — and never claims that the device
  rebooted. The consumer confirms it on a new session.

An action has no inverse, so the dead-man restore of WRITE.md §11 cannot bring the device back from
one. Under a filter, therefore: rebooting is allowed only by name, at the writing level; an action
that can cut the management path with nothing to bring it back — releasing a DHCP lease, shutting
down — stays under the floor; renewing a lease is allowed by name. Resetting the configuration,
installing and upgrading stay under the floor for every filter. The open policy can run them all;
there the consumer chooses the risk (FILTER §7).

## 6. Operations that never end: streams

`log print follow`, `listen`, `follow` and a monitor without `once` run until stopped
([log](https://manual.mikrotik.com/docs/cli-reference/log/)). They are a stream, not a reply.

- **A stream is an operation of its own**, allowed by name like any other (FILTER §8), and named
  by none of the named filters but the open policy.
- **The consumer receives records as they come.** Each record is read by the strict parser as
  soon as it is whole, selected and redacted under the policy as a reply's record would be, and
  handed over; nothing unparsed is ever handed over. A record the parser cannot read ends the
  stream with an error.
- **Every stream is bounded by the crate.** It ends at the first of: a duration the consumer
  chooses within the crate's range, a number of records, the bound on output (SPEC §6.8), the
  session's time limit, or the consumer closing it. The crate closes the channel when it ends, so
  the device stops; the end says which bound ended it.
- **One stream at a time, on its own channel.** While a stream is open, the session sends
  nothing else; the stream's channel is closed before the next command's is opened, as a
  cancelled read's is.
- **How the records are handed over** — an iterator, a channel, a callback — is the developer's
  choice; the requirement is that the consumer can stop at any record, and that stopping closes
  the device's side.
- `follow` on `/log` (`log print follow`) is the first stream: the log as it is written.

## 7. Named filters

Beside the building blocks — allow a menu, a subtree, an operation, show secrets for a menu, select
fields and records (FILTER §8) — the crate offers named filters along the groups of section 1, so a
consumer can take a sensible whole in one line and narrow it from there:

| Named filter | What it allows |
|---|---|
| nothing | Nothing (`Policy::deny_all`) |
| configuration | Listing every allowable menu, secrets redacted |
| status | Configuration, and every status operation (section 3) |
| diagnostics | Status, and every diagnostic operation (section 4) |
| operations | Diagnostics, and every action that neither cuts the management path nor takes the device away (section 5); a writing access level |
| writing | Operations, and writing as WRITE.md allows it under a filter |
| everything | The open policy, `all_free`, at the writing level (FILTER §1, §7) |

- **No named filter includes rebooting**; a filter allows it only by naming it (section 5).
- **Each named filter is a filter**: the floor holds under it, secrets are redacted unless shown,
  and every guard of a filter applies. Only the open policy lifts them.
- **Each grows with the catalogue, visibly.** A named filter covers what the catalogue classifies in
  its groups, as a subtree covers new menus under it (FILTER §8); the changelog names what a release
  adds to each. A consumer that wants a fixed set names its menus and operations one by one.
- **A named filter describes itself**, like any policy (FILTER §11).
- **How a filter allows these operations.** A diagnostic or an action is an operation of a menu,
  and a filter allows it by naming the operation on that menu, as it allows statistics
  (FILTER §8). A named filter allows the operations of its groups on every menu that has them.
  A named filter is reached in one call and narrowed from there; how they are named in code is the
  developer's choice.

## 8. Order of introduction

Reading and status come before writing, and each group before the next:

1. Status (section 3), on the menus already catalogued and then on new ones.
2. The named filters for configuration and status (section 7).
3. Diagnostics (section 4), starting with `ping` and `traceroute`, operations allowed by name
   (FILTER §4.1).
4. The actions that change state without risk (section 5), and with them the writing level.
5. Writing (WRITE.md §15), and with it rebooting and renewing a lease.
6. Streams (section 6), starting with `log print follow`.

## 9. What must be established on devices

For every operation, on v6 and v7: that it ends with the bound the crate sets; what it sends or
changes; the form of its output (section 2a) and a captured example of it; and the error forms
when the target is wrong. For every action: whether it prompts over an exec channel, and how it
ends. For every stream: that closing the channel stops it on the device. In particular:
whether `cable-test` interrupts the link; whether `torch` and the scans end with `duration=` on v6;
what `check-for-updates` prints and whether it ends; and which status menus have `monitor`,
`print stats-detail` and `print status`, on v6 and v7.

## 10. References

- MikroTik, v7 manual: [ping](https://manual.mikrotik.com/docs/cli-reference/tool/ping/),
  [traceroute](https://manual.mikrotik.com/docs/cli-reference/tool/traceroute/),
  [torch](https://manual.mikrotik.com/docs/cli-reference/tool/torch/),
  [mac-scan](https://manual.mikrotik.com/docs/cli-reference/tool/mac-scan/),
  [ip-scan](https://manual.mikrotik.com/docs/cli-reference/tool/ip-scan/),
  [bandwidth-test](https://manual.mikrotik.com/docs/cli-reference/tool/bandwidth-test/),
  [fetch](https://manual.mikrotik.com/docs/cli-reference/tool/fetch/),
  [log](https://manual.mikrotik.com/docs/cli-reference/log/),
  [wifi registration-table](https://manual.mikrotik.com/docs/cli-reference/interface/wifi/registration-table/),
  [reset-configuration](https://manual.mikrotik.com/docs/cli-reference/system/reset-configuration/),
  [check-for-updates](https://manual.mikrotik.com/docs/cli-reference/system/package/update/check-for-updates/),
  [scripting tips](https://manual.mikrotik.com/docs/developer-guides/scripting/scripting-tips-and-tricks/).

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
operation by operation (FILTER §8); the named filters (section 7) take a group at a time. A
stream (section 6) belongs to the group of what it reads — following the log is status — but never
ends, so it is an operation of its own that no named filter takes.

| Group | What it does to the device | Examples |
|---|---|---|
| **Configuration** | Reads it | `print` of a menu (SPEC §6) |
| **Status** | Reads what the device reports about itself, and ends | statistics, `monitor … once`, CPU and health, counts, tables the device keeps (leases, neighbours, registrations), the log as it stands |
| **Diagnostics** | Makes the device send, listen or test, for a bounded time, and ends | `ping`, `traceroute`, `torch`, `ip-scan`, `mac-scan`, `bandwidth-test`, `wol`, `fetch` into memory |
| **Actions** | Changes the device's state, not its configuration | resetting counters, testing a cable, renewing a DHCP lease, disconnecting a PPP session, checking for updates, rebooting |
| **Writing** | Changes its configuration | [WRITE.md](WRITE.md) |

## 2. What every operation in these groups must satisfy

The principles of reading (SPEC §2.3) hold. Each operation added here:

- **is a typed operation of a catalogue entry**, never command text (SPEC §6.1): a command
  without a menu of its own (`ping`, `reboot`) is an entry whose only operation is the command; an
  action on a menu's records (resetting counters) is an operation of that menu. A target is a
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

- **ends on its own, within a bound the crate sets** — `count=`, `duration=`, `once`. The bound is
  a checked number (SPEC §6.1), chosen by the consumer within the crate's range, and a number
  outside the range is refused when it is made, never clamped:

  | Bound | Range | Default |
  |---|---|---|
  | A count | 1 to 100 | 5 |
  | A duration, in whole seconds | 1 to 60 seconds | 10 seconds |
  | A duration of `bandwidth-test` | 1 to 30 seconds | 10 seconds |
  | A stream's duration (section 6) | 1 to 3600 seconds | 60 seconds |
  | A stream's number of records | 1 to 10000 | 1000 |

  Each bound, like the session's time limits, is a safe default the consumer can override within
  its range (SPEC §2.4). The session's time limit for a request (SPEC §5.7) still ends any
  operation that runs past it, as a timeout: an operation that takes about a second per count,
  `ping` among them, needs a request time limit to match when the consumer raises the count. The manual says `ping`, `traceroute`, `torch`, `mac-scan`, `ip-scan` and
  `bandwidth-test` run until stopped unless bounded
  ([ping](https://manual.mikrotik.com/docs/cli-reference/tool/ping/),
  [traceroute](https://manual.mikrotik.com/docs/cli-reference/tool/traceroute/),
  [torch](https://manual.mikrotik.com/docs/cli-reference/tool/torch/),
  [mac-scan](https://manual.mikrotik.com/docs/cli-reference/tool/mac-scan/),
  [ip-scan](https://manual.mikrotik.com/docs/cli-reference/tool/ip-scan/),
  [bandwidth-test](https://manual.mikrotik.com/docs/cli-reference/tool/bandwidth-test/)), and that
  `once` makes a monitor run a single time
  ([scripting tips](https://manual.mikrotik.com/docs/developer-guides/scripting/scripting-tips-and-tricks/)).
  An operation that never ends on its own is a stream (section 6).
- **has a class**, which the policy judges: it reads only; it makes the device send or receive
  traffic; it changes the device's state; or it takes the device away for a while (a reboot).
- **is built from MikroTik's documentation** — the command tree of the RouterOS release the crate
  checks against, and the manual's description and examples — and its output is read by the
  strict parser like any other (SPEC §6.4, §9.3). Where the documentation leaves a point open,
  the crate takes the reading that fails closed, and the point is listed for verification on
  equipment (section 9). Verifying is separate from building: an operation is offered once it is
  built, and what the verification finds changes it.
- **returns what the device reports, redacted** like any reply (FILTER §5, §6). A status operation
  or a diagnostic returns records, read by the strict parser. An action returns its outcome
  (section 5): as a reply when it was done, or sent and its connection ended; as an error when the
  device refused it (a device error, SPEC §9.1) or no answer came (a timeout or a transport error,
  whose outcome is unknown).
- **needs the device account to allow it**: `test` for `ping` and `traceroute`, `sniff` for
  `torch` [MI §8], `reboot` for rebooting, `write` for actions that change state. For the other
  operations the policy each needs is established on the device, and the documentation names it.

## 2a. The output forms

Reading began with two forms, the list form and the properties form (DEVELOPMENT.md, «The output
forms»; SPEC §6.4). The operations here add three; each is read as strictly as those two
(SPEC §6.4, §9.3), and a form that does not match is an error, never a guessed reply.

| Form | What it looks like | Read as | Used by |
|---|---|---|---|
| **list**, **properties** | As DEVELOPMENT.md, «The output forms» | Records | Listing, statistics, `monitor … once`, the status tables |
| **count** | One line holding a non-negative whole number | One record with one field, `count` | `print count-only` |
| **table** | An optional `Columns:` line naming the columns, a header line of column names, then one row per line with each value under its column, then an optional last line of `name=value` pairs | One record per row, its fields named by the header; the last line as one record of its own, the summary | `ping`, `traceroute`, `torch`, `ip-scan`, `mac-scan` |
| **empty** | Nothing on success | An empty reply | Actions that print nothing when they succeed |
| **fetched** | The properties form with `status`, `downloaded` and `data` | One record; `data` is the body as text, and when `data` is 64512 bytes long the reply says the body may be cut (section 4) | `fetch` into memory |

- **A table is read by its header.** The device aligns some columns to the left and some to the
  right, so a value can begin before its column's name. A run of text in a row — the characters
  between spaces — belongs to the column whose name it overlaps in the header line; the last
  column takes the rest of the row, spaces included. A run that overlaps no column's name, or
  more than one, fails the reply.
- **The header holds the columns that have a value.** `traceroute`, `torch` and the scans print
  only the columns some row has a value for, and name them first on a `Columns:` line. The
  catalogue holds every column each operation can print, in the device's order; a header whose
  names are not among them, in that order, or that differs from its `Columns:` line, fails the
  reply. `ping` prints its whole header and no `Columns:` line.
- **What the device redraws is read as frames.** An operation that refreshes its output while it
  runs — `traceroute`, `torch`, the scans, `bandwidth-test`, a monitor without `once` — is read as
  a sequence of frames: in a table a new frame begins with a `Columns:` line or a header line, in
  the properties form with a field name the frame already holds. Each frame is read as strictly
  as one reply. A reply is the last frame, which holds the state when the operation ended; a
  stream hands over each frame as one record. Cursor movement and clearing a line stay control
  sequences and fail the reply (SPEC §6.4).
- **The catalogue names the form for each operation**; how each prints over an exec channel on v6
  and v7 is verified on equipment (section 9).

## 3. Status

Reading what the device reports about itself. Every operation here reads only and ends. The first
set, each classified in FILTER §5 when it is added:

| Operation | Menu | Form | Notes |
|---|---|---|---|
| Statistics | `/interface/ethernet` | list (`print stats-detail without-paging`) | beside `/interface`, which has it |
| CPU load | `/system/resource/cpu` | list | |
| Count of records | `/ip/firewall/connection`, `/ip/route`, `/ipv6/route` | count (`print count-only`) | for tables too large to read whole |
| DHCP leases | `/ip/dhcp-server/lease` | list | not secret-bearing: no field is on MikroTik's list; an unknown field whose name suggests a secret is redacted (FILTER §6) |
| Wireless registrations | `/interface/wireless/registration-table` | list | v6, and v7 with the wireless package; may be absent (`wireless`) |
| Wi-Fi registrations | `/interface/wifi/registration-table` | list | v7 with the Wi-Fi package; may be absent (`wifi`); not on v6 (SPEC §6.2) |
| The log by topic | `/log` (already catalogued) | list | a record selection on `topics`, a list field (SPEC §6.9); nothing goes on the command line; the bound on output holds for the whole log |

A count is of every record the device holds in the menu: the device counts, so a selection
(SPEC §6.9) cannot narrow it. A filter that selects records in a menu therefore cannot also allow
counting it, and fails to build: the number would tell how many records the selection leaves out.
A field selection does not apply to the count's one field.

Monitoring once, `monitor "<name>" once` read in the properties form, on the menus whose state it
reports; the RouterOS 7.25.3 command tree gives each of them `monitor` with `once` and the target
as `numbers`:

| Menu | Notes |
|---|---|
| `/interface/ethernet` | already catalogued; its monitor reports an SFP module's state too, so SFP needs no entry of its own |
| `/interface/wifi` (v7) | may be absent (`wifi`); not on v6 |
| `/interface/wireless` | v6, and v7 with the wireless package; may be absent (`wireless`) |
| `/interface/lte` | may be absent (`lte`); its monitor is the LTE information (operator, cell, signal, `imei`, `imsi`, `iccid`) — there is no `info` command for it in 7.25.3 |
| `/interface/pppoe-client`, `/interface/l2tp-client`, `/interface/sstp-client`, `/interface/ovpn-client`, `/interface/pptp-client` | the PPP clients |
| `/interface/l2tp-ether` (v7), `/interface/vpls`, `/interface/macsec` (v7) | the tunnels that have a monitor; the others (GRE, EoIP, IPIP, VXLAN, WireGuard and the like) have `print` only |

`/system/resource/irq` is a status table read in the list form. No menu here has `print status`
in 7.25.3: where `status` appears, it is a field of the monitor's output, so the crate offers no
`print status`.

## 4. Diagnostics

Operations that make the device send, listen or test. They read nothing secret of their own, but
they act on the network, and the policy allows each by name (section 7).

| Operation | Bound | Target | What it does |
|---|---|---|---|
| `ping` | `count=` | an address | Sends ICMP or ARP echo |
| `traceroute` | `count=` | an address | Sends probes with rising TTL; a table of hops, refreshed each round |
| `torch` | `duration=` | an interface | Reads traffic passing an interface, as rates per flow; while it runs the device turns off its fast path and FastTrack ([torch](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/torch/)) |
| `ip-scan` | `duration=` | an interface and an address range | Probes a network for hosts by ARP and ICMP |
| `mac-scan` | `duration=` | an interface | Lists the MAC addresses heard on an interface |
| `bandwidth-test` | `duration=` | an address | Sends as much traffic as the path takes; needs a server on the other side. TCP and the direction `receive` by default, the consumer may choose UDP and `transmit` or `both`; read in the properties form, the last frame |
| `cable-test` | `once` | an Ethernet interface | Tests a cable, read in the properties form. The manual does not say whether it interrupts the link, so it is classed as changing state, an action at the writing level, until equipment shows it does not |
| `wol` | one packet | a MAC address, an interface | Sends one wake-on-LAN packet as an Ethernet frame on the interface; it prints nothing. The interface is required: without it the device sends the packet as UDP to 255.255.255.255 through its default route, usually out to the internet ([wol](https://manual.mikrotik.com/docs/cli-reference/tool/wol/)) |
| `fetch` into memory | a duration, set as the device's `idle-timeout` | a URL | Pulls data from a server into the reply, never to a file (`output=user`); the device cuts a body longer than 64512 bytes without an error, and the reply must say so: the sign is a `data` exactly 64512 bytes long, since `downloaded` and `total` count whole KiB ([fetch](https://manual.mikrotik.com/docs/cli-reference/tool/fetch/)). `user`, `password`, `http-auth-scheme`, `dst-path`, `src-path`, `upload`, `http-data`, `http-header-field` and any method but `get` are never sent, nor a URL with credentials in it. An `https` certificate is checked by default (`check-certificate=yes`); the consumer may turn the check off. The reply is read in the properties form |

`bandwidth-test` is offered only against a server that asks no login (`authenticate=no` on the
server), since a password for the other side is not a value the crate carries: `user` and
`password` are never sent. Not offered here: the packet sniffer, which captures payload and can carry any secret on the wire;
it stays under the floor for every filter (FILTER §4.1).

## 5. Actions

Operations that change the device's state without changing its configuration. They need a writing
access level, as a write does; status and diagnostics need read-only. Each is classified by what
it costs:

| Operation | Class |
|---|---|
| Resetting counters on an interface | Changes state |
| Renewing a DHCP client lease (`/ip/dhcp-client renew`) | Changes state |
| Releasing a DHCP client lease (`/ip/dhcp-client release`) | Cuts the management path when the device is reached over that lease |
| Disconnecting an active PPP session (`/ppp/active remove`) | Changes state |
| Testing a cable (`cable-test`, section 4) | Changes state, until equipment shows it does not interrupt the link |
| Checking for updates (`/system/package/update/check-for-updates once`, the properties form) | Makes the device reach the update server and records what it found; classed as changing state |
| Rebooting (`/system reboot`) | Takes the device away for a while; it comes back by itself |
| Shutting down (`/system shutdown`) | Takes the device away until someone powers it on |
| Resetting the configuration (`/system reset-configuration`), installing the newer packages the update check found (`/system/package/update install`), upgrading the RouterBOARD firmware (`/system routerboard upgrade`) | Takes the device away and changes what it is |

**How an action is sent and what it returns.**

- **The crate never answers a prompt.** Some actions ask for confirmation in the console
  (`reboot`, `reset-configuration`), with a line that ends `[y/N]:`. The crate sends no input
  after the command. A device that answers with such a prompt is a refusal by the device, and the
  outcome says so; nothing was done. Whether each action prompts over an exec channel is verified
  on equipment (section 9).
- **Done** is the device ending the command with its success form (often empty; section 2a): a
  reply.
- **Refused by the device** is the device's error in an established form: a device error
  (SPEC §9.1).
- **Unknown** is a command that got no answer it could read: a timeout or a transport error, whose
  outcome says the action may or may not have been done, and a new session finds out.
- **Sent, the device went away** is an action that takes the device away (rebooting), whose
  connection ends after the command was sent and before an answer. The crate cannot tell that
  from a connection that broke for another reason at the same moment, so the outcome says what
  it knows — the command was sent, and the connection ended — and never claims that the device
  rebooted. The consumer confirms it on a new session. It is a reply.

An action has no inverse, so the dead-man restore of WRITE.md §11 cannot bring the device back from
one. Under a filter, therefore: rebooting is allowed only by name, at the writing level; an action
that can cut the management path with nothing to bring it back — releasing a DHCP lease, shutting
down — stays under the floor; renewing a lease is allowed by name. Resetting the configuration,
installing and upgrading stay under the floor for every filter. The open policy can run them all;
there the consumer chooses the risk (FILTER §7).

## 6. Operations that never end: streams

`log print follow` and a monitor without `once` (each frame one record, section 2a) run until stopped
([log](https://manual.mikrotik.com/docs/cli-reference/log/)). They are a stream, not a reply.

- **A stream is an operation of its own**, of the class that reads only, at read-only; allowed by
  name like any other (FILTER §8), and named by none of the named filters; the open policy, which
  is not a filter, allows it. A stream is read only through the stream call, and every other
  operation only through the request call: the wrong call is refused before anything is sent.
- **The consumer receives records as they come.** Each record is read by the strict parser as
  soon as it is whole — when the next record has begun, or the command has ended, so the newest
  record of a quiet log waits for the next one — selected and redacted under the policy as a
  reply's record would be, and handed over; nothing unparsed is ever handed over. A record the parser cannot read ends the
  stream with an error.
- **Every stream is bounded by the crate.** It ends at the first of: a duration the consumer
  chooses within the crate's range, a number of records, the bound on output (SPEC §6.8), the
  session's time limit, or the consumer closing it. It also ends when the device ends the command,
  and, without sending or after the device's own answer, when the menu is absent on the device,
  as a read's reply says (SPEC §6.6). The crate closes the channel when it ends, so the device
  stops, and when an error ends it; the end says which of these ended it.
- **One stream at a time, on its own channel.** While a stream is open, the session sends
  nothing else: the open stream holds the session, so no request can be made meanwhile, and
  nothing is sent; the stream's channel is closed before the next command's is opened, as a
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
| configuration | Listing every allowable menu, secrets redacted; read-only |
| status | Configuration, and every status operation (section 3); read-only |
| diagnostics | Status, and every diagnostic operation (section 4) but `cable-test`, which is classed as an action; read-only |
| actions | Diagnostics, and every action that neither cuts the management path nor takes the device away (section 5); the writing level |
| writing | Actions, and the write call (WRITE.md §0); the writing level. When writing is built, the menus and fields a filter writes are still named one by one (WRITE.md §10.1) |

The ladder has two ends beside the named filters: nothing (`Policy::deny_all`), and everything —
the open policy, `all_free`, at the writing level (FILTER §1, §7), which is not a filter.

- **No named filter includes rebooting**; a filter allows it only by naming it (section 5).
- **Each named filter is a filter**: the floor holds under it, secrets are redacted unless shown,
  and every guard of a filter applies. Only the open policy lifts them.
- **Each grows with the catalogue, visibly.** A named filter covers what the catalogue classifies in
  its groups, as a subtree covers new menus under it (FILTER §8); the changelog names what a release
  adds to each. A consumer that wants a fixed set names its menus and operations one by one.
- **A named filter describes itself**, like any policy (FILTER §11).
- **How a filter allows these operations.** A diagnostic or an action is an operation of a catalogue entry,
  and a filter allows it by naming the operation on that menu, as it allows statistics
  (FILTER §8). A named filter allows the operations of its groups on every menu that has them.
  A named filter is reached in one call; from there the consumer narrows what it returns with
  selections (FILTER §8) or adds entries to it. A consumer that wants fewer menus or operations
  names them one by one. How they are named in code is the developer's choice.

## 8. Order of introduction

Reading and status come before writing, and each group before the next:

1. Status (section 3), on the menus already catalogued and then on new ones.
2. The named filters (section 7), each as its groups come.
3. Diagnostics (section 4), operations allowed by name (FILTER §4.1).
4. The actions (section 5).
5. Streams (section 6), starting with `log print follow`.
6. Writing (WRITE.md §15). Until it is built, every write goes to the one write call, which
   answers that writing is not implemented yet (WRITE.md §0), whatever code for writing exists.

## 9. What must be established on devices

What this section lists is verified when the crate is tested against equipment; it does not hold
an operation back. Each point is recorded where the code depends on it
(DEVELOPMENT.md, «Assumptions about device behaviour»), and what the verification finds changes
the operation.

For every operation, on v6 and v7: that it ends with the bound the crate sets; what it sends or
changes; the form of its output (section 2a) and a captured example of it; and the error forms
when the target is wrong. For every action: whether it prompts over an exec channel, and how it
ends. For every stream: that closing the channel stops it on the device. In particular:
whether `cable-test` interrupts the link; whether `torch` and the scans end with `duration=` on v6;
what `check-for-updates` prints and whether it ends; how the frames of a refreshing operation
appear over an exec channel; which actions prompt; and which status menus have `monitor` and
`print stats-detail`, on v6 and v7.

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

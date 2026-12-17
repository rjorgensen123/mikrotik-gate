# The policy, for consumers

What a mikrotik-gate policy decides, what it can never allow, and what it hides. The model and
its reasons are in the specification (`spec/FILTER.md` in the repository); the exact surface is
in [`API.md`](API.md).

## What the policy decides

For every request, before anything is sent:

1. **May it be sent?** Under a filter — a policy the program builds — only if neither the menu
   nor the operation is under the floor, and the filter allows it. Under the open policy, `Policy::all_free`, every
   catalogued menu may be sent.
2. **What of the reply may be seen?** Under a filter, every secret field is redacted unless the
   filter shows secrets for that menu. The open policy shows them in every reply.

A filter can also narrow what a read of an allowed menu returns: the fields it reads, and the
records it keeps (below).

The session asks `Policy::authorize` before it touches the transport. A refused request returns
`GateError::Policy` and has no command; only an allowed one comes back as an `Authorized` request
that holds the command the crate built. A request is a menu and an operation — a read, a status
operation, a diagnostic, an action or a stream —, both typed values, with checked values where the
operation takes them. There is no command text: a program cannot name a menu the catalogue lacks,
an operation the catalogue does not give the menu, or any argument but a checked value: a
`Target`, an `Address`, a `Count`, an `AddressRange`, a `Url`, a `MacAddress`, a duration
(`DiagnosticDuration`, `BandwidthDuration`), the bandwidth test's `BandwidthProtocol` and
`BandwidthDirection`, and fetch's certificate check; no free text.

## Building a policy

```rust
use mikrotik_gate::{Access, Branch, Menu, Policy};

let policy = Policy::builder(Access::ReadOnly)
    .allow(Menu::SystemIdentity)       // one menu
    .allow_branch(Branch::Interface)   // /interface and every catalogued menu below it
    .allow(Menu::Radius)
    .show_secrets(Menu::Radius)        // one menu's secrets, never a branch
    .build()
    .unwrap();
```

A policy builds at `Access::ReadOnly` and at `Access::ReadWrite`, the writing level. `ReadWrite`
covers actions — an operation whose `class()` is `Class::ChangesState` or
`Class::TakesDeviceAway`, such as `Operation::ResetCounters` — and leads to `Session::write`,
which answers that writing is not implemented yet; its reads are as under `ReadOnly`, and it is
never silently downgraded.

| The rule | What happens otherwise |
|---|---|
| No floor menu is named | `PolicyError::FloorMenuNamed`, at build |
| No operation under the floor is named | `PolicyError::FloorOperationNamed`, at build |
| Secrets are shown only for a menu the policy allows | `PolicyError::SecretsForMenuNotAllowed`, at build |
| A selection is made only in a menu the policy allows | `PolicyError::SelectionForMenuNotAllowed`, at build |
| A selection names a field the catalogue knows for the menu | `PolicyError::UnknownField`, at build |
| Records are selected by an ordinary field, never a secret one | `PolicyError::RecordSelectionOnSecretField`, at build |
| An operation beyond listing is allowed only for a menu the policy allows, and only where the catalogue gives it | `PolicyError::OperationNotAllowed`, at build |
| An action is allowed only in a filter at `Access::ReadWrite` | `PolicyError::NeedsWritingLevel`, at build |
| A menu the policy selects records in is not also counted: the count would tell how many records the selection leaves out | `PolicyError::CountUnderRecordSelection`, at build |

RouterOS v7 leaves sensitive values out of `print` unless `show-sensitive` is given
([MikroTik's manual](https://manual.mikrotik.com/docs/getting-started/configuration-management/list-of-menus-with-sensitive-parameters/)), and the crate never sends it: a policy that shows secrets may
receive none from a v7 device.

- **Default-deny.** `Policy::deny_all()` reads nothing; a session opened with it sends only the
  version read at open.
- **Branches skip the floor.** `Branch::System` covers `/system/identity`, `/system/resource`,
  `/system/routerboard`, `/system/ntp/key`, `/system/license`, `/system/package`,
  `/system/device-mode`, `/system/history`, `/system/health`, `/system/resource/cpu`,
  `/system/resource/irq`, `/system/package/update` and `/system/reboot`, which has no listing, so
  the branch allows nothing there, and never `/system/backup`, `/system/script`,
  `/system/scheduler`, `/system/shutdown` or `/system/reset-configuration`; `describe()` lists
  those as not covered. A branch also covers menus added
  to the catalogue later — the changelog lists every new entry. Name menus one by one to read
  exactly what you name.
- **Fixed for the session.** The policy is given at open; there is no way to widen or replace it.
- **It answers for itself.** `is_all_free()`, `named_filter()`, `menus()`, `branches()`, `secrets_shown()`,
  `allowed()`, `decide(menu)`, `operations(menu)`, `selected_fields(menu)`,
  `selected_records(menu)` and `describe()` read it back.

## Named filters

```rust
use mikrotik_gate::{Menu, Named, Policy};

let policy = Policy::named(Named::Status)   // a group at a time, read-only
    .select_fields(Menu::SystemIdentity, &["name"])
    .build()
    .unwrap();
```

A named filter takes a group at a time. `Named::Configuration` allows listing every catalogued
menu that is not under the floor; `Named::Status` allows the same, and every status operation the
catalogue gives a menu that is not under the floor, so it also allows `/ip/firewall/connection`,
which is counted only. A record selection in a menu `Named::Status` counts, `/ip/route` or
`/ipv6/route`, fails to build. `Named::Diagnostics` allows what `Named::Status` allows, and every
diagnostic operation the catalogue gives: `Operation::Ping` on `Menu::Ping`,
`Operation::Traceroute` on `Menu::ToolTraceroute`, `Operation::Torch` on `Menu::ToolTorch`,
`Operation::IpScan` on `Menu::ToolIpScan`, `Operation::MacScan` on `Menu::ToolMacScan`,
`Operation::BandwidthTest` on `Menu::ToolBandwidthTest`, `Operation::Fetch` on `Menu::ToolFetch`
and `Operation::Wol` on `Menu::ToolWol`. These three are
read-only. `Named::Actions` allows what `Named::Diagnostics` allows, and every action that changes
state the catalogue gives — `Operation::ResetCounters` on `/interface`, `Operation::CableTest` on
`/interface/ethernet`, `Operation::Disconnect` on `/ppp/active`, `Operation::CheckForUpdates` on
`/system/package/update`, `Operation::Renew` on `/ip/dhcp-client` —, at `Access::ReadWrite`; it
never allows an action that takes the device away: not rebooting, which a filter allows only by
naming it, and no operation under the floor. `Named::Writing` allows what `Named::Actions`
allows, at the writing level, which leads to the write call, `Session::write`. None of the five
allows a stream, `Operation::Follow` on `/log` or a monitor without `once`,
`Operation::MonitorFollow` and `Operation::MonitorTrafficFollow`: a filter allows it by naming
it, and the open policy allows it. All five are filled from the catalogue when
`Policy::named` is called: they grow with it, and the changelog lists new entries. The consumer
narrows what a named filter returns with selections (`select_fields`, `select_records`) or extends
it with entries (`allow`, `allow_operation`, …); a consumer that wants fewer menus or operations
names them one by one with `Policy::builder`. It is a filter: the floor, redaction and every rule above
hold under it. `named_filter()` reads it back, and `describe()` writes `named filter: status`
after the access level.

## Operations

```rust
use mikrotik_gate::{Access, Menu, Operation, Policy};

let policy = Policy::builder(Access::ReadOnly)
    .allow(Menu::Interface)                                // listing
    .allow_operation(Menu::Interface, Operation::Stats)    // and its statistics, by name
    .build()
    .unwrap();
```

The catalogue says which operations each menu has: listing, which every menu has but
`/system/backup`, which the device cannot print and which has no read under any policy,
`/ip/firewall/connection`, which is counted only, and the commands without a menu of their own —
`/tool/ping` (`/ping` on v6), `/tool/wol`, `/tool/traceroute`, `/tool/torch`, `/tool/ip-scan`,
`/tool/mac-scan`, `/tool/bandwidth-test`, `/tool/fetch`, `/system/reboot`, `/system/shutdown` and
`/system/reset-configuration` —, each of whose only operation is its command, statistics for `/interface` and
`/interface/ethernet` (`print stats-detail without-paging`), monitoring once, which
names its target: `Operation::Monitor` for `/interface/ethernet`, `/interface/wifi` (v7),
`/interface/wireless`, `/interface/lte`, the PPP clients `/interface/pppoe-client`, `/interface/l2tp-client`,
`/interface/sstp-client`, `/interface/ovpn-client` and `/interface/pptp-client`, and the tunnels
`/interface/l2tp-ether` (v7), `/interface/vpls` and `/interface/macsec` (v7) (`monitor "<name>" once`),
`Operation::MonitorTraffic` for `/interface` (`monitor-traffic "<name>" once`) and
`Operation::MonitorSlaves` for `/interface/bonding` (`monitor-slaves bond="<name>" once`), and
counting, `Operation::Count`, for `/ip/route`, `/ipv6/route` and `/ip/firewall/connection`
(`print count-only`). `Menu::Ping` is a command without a menu of its own, `/tool/ping` on v7 and
`/ping` on v6: its one operation is the diagnostic `Operation::Ping`
(`/tool ping "<address>" count=<n>` on v7), which names an address and a count, and it has no
listing. A filter allows it by name, `allow(Menu::Ping)` and
`allow_operation(Menu::Ping, Operation::Ping)`. `Menu::ToolWol`, `/tool/wol`, is another: its
one operation is the diagnostic `Operation::Wol` (`/tool wol mac=<MAC> interface="<name>"`),
which names a MAC address and the interface, and a filter allows it by name,
`allow(Menu::ToolWol)` and `allow_operation(Menu::ToolWol, Operation::Wol)`. The other
diagnostics are commands of their own under `/tool` too, each allowed by name the same way:
`Menu::ToolTraceroute` with `Operation::Traceroute` (`/tool traceroute "<address>" count=<n>`),
`Menu::ToolTorch` with `Operation::Torch` (`/tool torch interface="<name>" duration=<n>s`),
`Menu::ToolIpScan` with `Operation::IpScan`
(`/tool ip-scan interface="<name>" address-range=<range> duration=<n>s`), `Menu::ToolMacScan`
with `Operation::MacScan` (`/tool mac-scan interface="<name>" duration=<n>s`),
`Menu::ToolBandwidthTest` with `Operation::BandwidthTest`
(`/tool bandwidth-test address=<address> duration=<n>s protocol=<tcp|udp> direction=<…>`) and
`Menu::ToolFetch` with `Operation::Fetch`
(`/tool fetch url="<url>" output=user idle-timeout=<n>s`, and `check-certificate=` for an `https`
URL). The action
`Operation::ResetCounters` for
`/interface` (`reset-counters "<name>"`) names its target, and a filter allows it by name only at
`Access::ReadWrite`; at `Access::ReadOnly` the filter fails to build,
`PolicyError::NeedsWritingLevel`. The other actions are allowed the same way:
`Operation::CableTest` for `/interface/ethernet` (`cable-test "<name>" once`),
`Operation::Disconnect` for `/ppp/active` (`remove "<name>"`), `Operation::CheckForUpdates` for
`/system/package/update` (`check-for-updates once`), `Operation::Renew` for `/ip/dhcp-client`
(`renew "<interface>"`), and `Operation::Reboot`, the one operation of `Menu::SystemReboot`,
`/system/reboot`, which has no listing: `allow(Menu::SystemReboot)` and
`allow_operation(Menu::SystemReboot, Operation::Reboot)`. Rebooting is in no named filter. The stream `Operation::Follow` for `/log`
(`print detail follow without-paging`) reads only; a filter allows it by name,
`allow(Menu::Log)` and `allow_operation(Menu::Log, Operation::Follow)`, and no named filter holds
it. It is read with `Session::stream`, not `Session::request`. The streams of a monitor without
`once` are allowed the same way, and read the same: `Operation::MonitorFollow` for each menu that
has `Operation::Monitor` (`monitor "<name>"`), and `Operation::MonitorTrafficFollow` for
`/interface` (`monitor-traffic "<name>"`), each with `allow` of the menu and `allow_operation`;
their frames are redacted as a reply of monitoring once is.

- **Allowing a menu allows listing it.** Any other operation is allowed by name, for one menu the
  filter also allows, and only where the catalogue gives the menu that operation.
- **A branch allows listing its menus**, nothing more: `Branch::Ip` gives
  `/ip/firewall/connection` nothing.
- **The open policy** allows every operation the catalogue gives each menu; at `ReadOnly` it
  refuses an action for its level, `PolicyError::RefusedForLevel` with the operation, before
  anything is sent.
- **A request for an operation the policy does not allow** is refused like a menu it does not
  allow, `PolicyError::NotAllowed`, before anything is sent.
- **A request for an operation that names a target, without one**, is refused,
  `PolicyError::TargetMissing`, before anything is sent.
- The selections and redaction apply to a statistics, monitoring or diagnostic reply, and to each
  record a stream hands over, as to a listing: to each row of a reply in the table form — `ping`,
  `traceroute`, `torch`, the scans —, and to its summary, a record of its own. A count
  is of every record the device holds: no selection applies to it, it is never redacted, and a
  filter that selects records in a menu cannot also count it.

## Selecting fields and records

```rust
use mikrotik_gate::{Access, Menu, Policy};

let policy = Policy::builder(Access::ReadOnly)
    .allow(Menu::IpAddress)
    .select_fields(Menu::IpAddress, &["address", "interface"]) // only these fields
    .select_records(Menu::IpAddress, "interface", &["ether1", "ether2"]) // one of these
    .build()
    .unwrap();
```

The crate makes both on the records it has parsed; nothing goes on the command line, and the
bound on output still applies to everything the device sends. The order is fixed: parse, keep
the selected records, remove the fields outside the selection, then redact.

- **A field selection** keeps only the named fields of each record; the rest are removed, not
  marked. The flags stay. The comment is free text, so it stays only when the selection names
  `comment`. A secret field in the selection is still redacted unless the filter shows secrets
  for the menu.
- **A record selection** keeps the records whose ordinary field equals a value, or one of a
  list, exactly as the device wrote it. On a field the catalogue marks as a comma-separated
  list, `topics` of `/log`, it keeps the records whose list holds the value, or one of the
  values, as one whole item: `info` keeps `system,info`, not `information`. A selection on a secret field fails to build, so which
  records come back never tells a secret. One that keeps no record gives an empty reply.
- **The open policy has no selections.** A program that wants less builds a filter.

## The floor

Refused under every filter; a filter that names one fails to build:

| Menu | Why |
|---|---|
| `/user`, `/user/group`, `/user/ssh-keys` | The device's own access control: passwords, keys, account rights |
| `/file` | Exports with secrets and backups; an uploaded `*.auto.rsc` is executed |
| `/system/backup` | A full binary copy of the device |
| `/system/script`, `/system/script/environment` | Code and stored values that can hold any secret |
| `/system/scheduler` | Runs scripts, and holds script text |
| `/ip/ipsec/installed-sa` | The live security associations, with the keys that encrypt the traffic now |
| `/zerotier` | The device's ZeroTier identity, whose secret half lets anyone act as the device |
| `/system/shutdown` | Takes the device away, with nothing to bring it back |
| `/system/reset-configuration` | Takes the device away and changes what it is |

These operations are under the floor too (`Operation::is_floor`): a filter that names one fails to
build, `PolicyError::FloorOperationNamed`, and a request for one under a filter is refused,
`PolicyError::OperationRefusedByFloor`, before anything is sent:

| Operation | Why |
|---|---|
| `Operation::Release` on `/ip/dhcp-client` | Cuts the management path when the device is reached over that lease, with nothing to bring it back |
| `Operation::Install` on `/system/package/update` | Takes the device away and changes what it is |
| `Operation::Upgrade` on `/system/routerboard` | Takes the device away and changes what it is |

Only the open policy, at `Access::ReadWrite`, runs them, and the commands of
`/system/shutdown` and `/system/reset-configuration`.

No request executes anything; the one write call, `Session::write`,
answers that writing is not implemented yet and sends nothing. No entry in a filter opens the
floor; the one way out is the open policy.

## The open policy: `all_free`

```rust
use mikrotik_gate::{Access, Policy};

// The open policy reads every menu that has a read, and redacts nothing. Choose it on purpose.
let policy = Policy::all_free(Access::ReadOnly).unwrap();
```

The open policy allows every catalogued menu, the floor menus included, and redacts no field.
It is for a program that needs everything and chooses it on purpose; it is never a shortcut for a
filter that was hard to write. `is_all_free()` says it is the open policy, and `describe()` writes
`open policy: all_free`, so a reviewer sees it in one line.

What it lifts: default-deny, the floor menus and operations, and the redaction of fields. What still holds:

- the access level: `all_free(Access::ReadOnly)` refuses an action for its level,
  `PolicyError::RefusedForLevel`; `all_free(Access::ReadWrite)` builds, as `build` does, sends
  an action, and leads to `Session::write`, which answers that writing is not implemented yet;
- the typed request: catalogue menus and the operations the catalogue gives them, with no
  argument but a checked value — a target, an address, a count, an address range, a URL, a MAC
  address, a duration, the bandwidth test's protocol and direction, fetch's certificate check —,
  no free text and no command text;
- the strict parser and the bound on output; a read takes only the output of its own command;
- the masking of device text in errors and in the device's error stream;
- what the device itself withholds from the account.

## Redaction

The crate keeps its own list of secret fields, `SENSITIVE_FIELDS` — MikroTik's list of menus with
sensitive parameters, and the crate's additions (the change history's `action`, `undo` and
`redo`; the log's `message`, which is free text; fields that hold script source; the v6 BGP
peer's `tcp-md5-key`) — and applies it
to every reply, whatever the device did.

- A redacted field keeps its **name and place**; its value is `Value::Redacted`, which prints as
  a marker saying the crate hid it and how to see it.
- **Unknown fields** — not in the catalogue for that menu — are redacted in a secret-bearing menu
  (among them `/radius`, `/snmp/community`, `/system/license`, `/system/history`, `/log`,
  `/routing/bgp/peer` on v6, `/interface/wifi`, `/interface/wireless`, `/interface/lte`, the PPP clients,
  `/interface/l2tp-ether`, `/interface/macsec` and `/ip/dhcp-client`), and elsewhere when the name holds `password`, `pass`, `secret`,
  `key`, `passphrase`, `psk`, `pin`, `token` or `credential`. `Records::unknown_fields()` lists
  them.
- **Shown by decision:** the SNMP community `name` and the NTP key `key-val` in `/system/ntp/key`
  are returned in clear. An operator needs them to troubleshoot and to set up devices, and anyone
  who can log in to the device can almost always see them. The SNMP v3 `authentication-password`
  and `encryption-password` are redacted.
- **Ordinary although they sound secret:** `pin-status`, `imei`, `imsi` and `iccid` of
  `/interface/lte`'s monitor, which identify the modem and the subscription, and `key-server` of
  `/interface/macsec`. The LTE `pin` and the MACsec `cak` are redacted.
- **Showing secrets** for a menu returns its secret and unknown fields as the device wrote them.
  The crate cannot show what the device itself withholds from an account without the `sensitive`
  policy.
- **Free text is a known limit.** A secret typed into a comment is returned; the crate cannot
  recognise it by name.

## Tightening and loosening

Adding a menu to the floor or a field to the sensitive list may happen in any release, as a
security fix: a policy naming a new floor menu then fails to build, loudly. Loosening is never
silent — the changelog and the specification state it with its reason.

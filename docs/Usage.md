# Using mikrotik-gate

How a program reads a RouterOS device through mikrotik-gate. The walkthrough follows
[`examples/inventory.rs`](../examples/inventory.rs), which reads the hostname, the model, the
interfaces, bonding and the addresses of one device, and beside them its VLANs, bridges, bridge
ports and licence. The exact surface is in [`API.md`](API.md);
the policy rules in prose are in [`Filter.md`](Filter.md).

## 1. Dependencies

```toml
[dependencies]
mikrotik-gate = { version = "0.3.0-rc1", features = ["russh-transport"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
# Only to implement `Transport` yourself, as in §9's offline tests:
async-trait = "0.1"
```

Any tokio runtime works: `rt-multi-thread` for `#[tokio::main]`'s default multi-thread
runtime, or `rt` alone for `#[tokio::main(flavor = "current_thread")]`. The futures of
`Session::connect` and `Session::read` are `Send`, so a session can live in a spawned task.

The password's type is `mikrotik_gate::SecretString`, which the crate re-exports from `krypto`
with its error, `mikrotik_gate::SecretError`: the application needs no `krypto` line of its own,
and the two can never be different versions.

Without `russh-transport` the crate builds without russh and tokio: the catalogue, the policy,
the parser and redaction, and a `Session` over a transport of your own.

## 2. The device account

The crate logs in as a RouterOS user over SSH, with a password.

- **Make the account narrow.** The policies `ssh` and `read` describe what the crate does,
  `test` as well for `ping` and `traceroute`, `sniff` for `torch`, `reboot` for rebooting, and
  `write` for the other actions, such as
  `reset-counters`. The
  device's own group policy is a second wall under the crate's; the default `read` group also
  carries `sensitive` and `reboot`, and MikroTik recommends custom groups. The crate's policy and
  redaction hold whatever the account may do, but a narrow account is the operator's own wall.
- **No SSH key on the account.** Under the default setting, RouterOS refuses password login for a
  user that has an SSH key.
- **A plain user name.** No `+` in it: RouterOS reads what follows `+` as terminal controls, and
  the crate adds its own (`+ct`: colours off, terminal detection off).

## 3. Enrollment: learn the host key, with no credential

A session sends the password, so it must know who it is sending it to: it requires a pinned host
key. To learn a device's key, connect without credentials and read it:

```rust,no_run
use mikrotik_gate::russh_transport::observe_host_key;
use mikrotik_gate::{GateError, SshPolicy, Timeouts};

async fn enroll() -> Result<(), GateError> {
    let key =
        observe_host_key("192.0.2.1", 22, None, &SshPolicy::Modern, &Timeouts::default()).await?;
    println!("{key}"); // ssh-ed25519 SHA256:…
    Ok(())
}
```

```sh
cargo run --example inventory --features russh-transport -- --enroll 192.0.2.1
```

The examples are for Unix terminals: they read the password from `/dev/tty` or `/dev/stdin`.

`observe_host_key` takes no user name, no password and no read policy; it pins nothing. **A person
compares the fingerprint with the device's own before it is pinned** — the crate never trusts on
first use. A RouterOS device presents one SSH host key, of the type it is configured with: new
installations have an Ed25519 key, upgraded ones keep their RSA key. The probe reports that key
with its type; store it in the typed form (§9), which also restricts later negotiations to that
type.

**Where the device shows its own fingerprint.** MikroTik's manual documents a read-only
`host-key-fingerprint` in `/ip/ssh/print` from RouterOS 7.25 on
([`/ip ssh`](https://manual.mikrotik.com/docs/cli-reference/ip/ssh/)); the operator reads it over a path already trusted, not
over the connection being enrolled. The manual does not state the value's form: the operator
compares it with the `SHA256:…` the crate reports, and what it means when the two forms differ is
not documented. For versions before 7.25 the manual documents no place that shows the fingerprint.

## 4. The policy

The program builds its policy in its own source. The data menus are `Menu::INVENTORY`, a
fixed list that no later release changes: name it, or the exact menus — never `Menu::ALL`, which
holds the floor menus and grows with the catalogue. The inventory is not free of secrets:
`/system/license` holds the licence's `password`, a secret field. More catalogued menus are
outside the inventory, for an application that needs them: `/radius` and `/snmp/community`, which hold secrets
(the RADIUS shared secrets, the SNMP v3 passwords), and `/system/ntp/key`, whose keys are shown as
configuration; and the status and configuration menus `/system/package`, `/system/device-mode`,
`/system/history`, `/log`, `/interface/bridge/host`, `/interface/bridge/vlan`, `/ip/arp`,
`/ip/route`, `/ipv6/route`, `/ip/neighbor`, `/routing/ospf/neighbor`, `/system/resource/cpu`,
`/ip/dhcp-server/lease`, the wireless registration table (`wireless`, which may be absent) and
the Wi-Fi registration table (`wifi`, v7 only, which may be absent), `/system/resource/irq`, the
menus monitored once — `/interface/wifi` (`wifi`, v7 only, which may be absent),
`/interface/wireless` (`wireless`, which may be absent), `/interface/lte`
(`lte`, which may be absent), the PPP clients `/interface/pppoe-client`,
`/interface/l2tp-client`, `/interface/sstp-client`, `/interface/ovpn-client` and
`/interface/pptp-client`, and the tunnels `/interface/l2tp-ether` (v7 only), `/interface/vpls`
and `/interface/macsec` (v7 only) —, the menus of the actions `/ip/dhcp-client`,
`/ppp/active` and `/system/package/update`, `/ip/firewall/connection`,
which is counted only and never listed, `Menu::Ping` (`/tool/ping` on v7, `/ping` on v6), a
command whose one operation is the diagnostic `ping`, `Menu::ToolWol` (`/tool/wol`), a command
whose one operation is the diagnostic `wol`, the other diagnostics' commands under `/tool` —
`Menu::ToolTraceroute`, `Menu::ToolTorch`, `Menu::ToolIpScan`, `Menu::ToolMacScan`,
`Menu::ToolBandwidthTest`, `Menu::ToolFetch` —, and the BGP sessions
(`Menu::RoutingBgpSession`: `/routing/bgp/session` on v7, `/routing/bgp/peer` on v6, the session
sending the one for the device's major version), and `/system/health` (`Menu::SystemHealth`: on
v7 a list of `name`, `value` and `type` on hardware and one record on x86, CHR among them, the
session choosing by the device's `architecture-name`; one record on v6), of which `/system/history` (`action`, `undo`,
`redo`), `/log` (`message`, free text), `/routing/bgp/peer` (`tcp-md5-key`), `/interface/wifi`
(`passphrase`, `eap-password`), `/interface/wireless` (`nv2-preshared-key`), `/interface/lte` (`pin`), the PPP clients (`password`, and
`ipsec-secret` for L2TP), `/interface/l2tp-ether` (`ipsec-secret`) and `/interface/macsec`
(`cak`) hold secrets, as does `/ip/dhcp-client` (`script`), the menu of the action `renew`. The
inventory example allows exactly `Menu::INVENTORY`, reads every menu of it,
and shows no secrets: the licence's `password` comes back redacted. Spelled out, that policy is:

```rust
use mikrotik_gate::{Access, Menu, Policy};

let policy = Policy::builder(Access::ReadOnly)
    .allow(Menu::SystemIdentity)
    .allow(Menu::SystemResource)
    .allow(Menu::SystemRouterboard)
    .allow(Menu::SystemLicense)
    .allow(Menu::Interface)
    .allow(Menu::InterfaceEthernet)
    .allow(Menu::InterfaceVlan)
    .allow(Menu::InterfaceBridge)
    .allow(Menu::InterfaceBridgePort)
    .allow(Menu::InterfaceBonding)
    .allow(Menu::IpAddress)
    .allow(Menu::Ipv6Address)
    .build()
    .expect("read-only, allowable menus");
print!("{}", policy.describe());
```

`build` fails at once for a floor menu (`/user`, `/file`, `/system/script`, …), or an operation
under the floor (`Operation::Release`, `Install`, `Upgrade`, …), before any connection. `Access::ReadWrite` builds; it covers actions, and leads to `Session::write`, which
answers that writing is not implemented yet. A branch — `allow_branch(Branch::Interface)` — allows every catalogued menu below it
except floor menus. `show_secrets(menu)` returns one allowed menu's secret fields as the device
wrote them. RouterOS v7 leaves sensitive values out of `print` unless `show-sensitive` is given
([MikroTik's manual](https://manual.mikrotik.com/docs/getting-started/configuration-management/list-of-menus-with-sensitive-parameters/)), and the crate never sends it: a policy that shows secrets may
receive none from a v7 device.

A filter can narrow what a read of an allowed menu returns. `select_fields(menu, &[…])` keeps
only the named fields of each record — the flags stay, the comment only when the list names
`comment` — and `select_records(menu, field, &[…])` keeps the records whose ordinary field equals
one of the values, exactly as the device wrote it. The crate does both on the records it has
parsed, before redaction, and nothing goes on the command line. A name the catalogue does not
know for the menu, or a record selection on a secret field, fails at `build`; a selection that
keeps no record gives an empty reply. `describe()` lists the selections.

```rust
use mikrotik_gate::{Access, Menu, Policy};

let policy = Policy::builder(Access::ReadOnly)
    .allow(Menu::IpRoute)
    .select_fields(Menu::IpRoute, &["dst-address", "gateway", "distance"])
    .select_records(Menu::IpRoute, "routing-table", &["main"])
    .build()
    .expect("allowed menu, catalogued ordinary fields");
assert_eq!(policy.selected_records(Menu::IpRoute), [("routing-table", vec!["main"])]);
```

Allowing a menu allows listing it, where the menu has listing. Any other operation the catalogue gives the menu —
statistics for `/interface` and `/interface/ethernet`, `Operation::Stats`, monitoring once: `Operation::Monitor` for
`/interface/ethernet` and the Wi-Fi, wireless, LTE, PPP client and tunnel menus above, `Operation::MonitorTraffic` for `/interface`, `Operation::MonitorSlaves`
for `/interface/bonding`, counting, `Operation::Count`, for `/ip/route`, `/ipv6/route` and
`/ip/firewall/connection`, the diagnostics `Operation::Ping` for `Menu::Ping`,
`Operation::Traceroute`, `Torch`, `IpScan`, `MacScan`, `BandwidthTest` and `Fetch` for their
`/tool` commands, and `Operation::Wol` for `Menu::ToolWol`, the actions
`Operation::ResetCounters` for `/interface`, `Operation::CableTest` for `/interface/ethernet`,
`Operation::Disconnect` for `/ppp/active`, `Operation::CheckForUpdates` for
`/system/package/update`, `Operation::Renew` for `/ip/dhcp-client` and `Operation::Reboot` for
`Menu::SystemReboot`, or the streams `Operation::Follow` for `/log`, `Operation::MonitorFollow`
for each menu that has `Operation::Monitor` and `Operation::MonitorTrafficFollow` for `/interface`
(§6) — is allowed by name, for one menu the filter also allows; a branch allows listing, nothing more. An operation on a menu the filter does not allow,
or one the catalogue does not give the menu, fails at `build` with
`PolicyError::OperationNotAllowed`; an action in a filter at `Access::ReadOnly` fails with
`PolicyError::NeedsWritingLevel`, as an action needs the writing level; a filter that selects records in a menu and allows counting
it fails with `PolicyError::CountUnderRecordSelection`, as the count would tell how many records
the selection leaves out; a request for an operation the policy does not allow is
refused like a menu it does not allow. `operations(menu)` and `describe()` read them back.

```rust
use mikrotik_gate::{Access, Menu, Operation, Policy};

let policy = Policy::builder(Access::ReadOnly)
    .allow(Menu::Interface)
    .allow_operation(Menu::Interface, Operation::Stats)
    .build()
    .expect("allowed menu, an operation the catalogue gives it");
assert_eq!(policy.operations(Menu::Interface), [Operation::List, Operation::Stats]);
```

The one way out of these filters is the open policy, for a program that needs everything and
chooses it on purpose. It allows every catalogued menu, the floor menus included, and every
operation the catalogue gives each, and redacts no field; at `Access::ReadOnly` it refuses an
action for its level, `PolicyError::RefusedForLevel`, before anything is sent;
`Access::ReadWrite` builds, as from `build`, sends an action, and leads to `Session::write`,
which answers that writing is not implemented yet. The
typed request, the parser, the bound on output and the masking of device text in errors hold
under it as under every filter, and `describe()` writes `open policy: all_free`:

```rust
use mikrotik_gate::{Access, Menu, Policy};

// The open policy reads every menu that has a read, and redacts nothing. Choose it on purpose.
let policy = Policy::all_free(Access::ReadOnly).expect("read-only");
assert!(policy.is_all_free() && policy.allows(Menu::User));
```

## 5. Connecting

```rust,no_run
use mikrotik_gate::{ConnectOptions, HostKey, Policy, SecretString, Session};

// `from_store` is the password as the application's secret store gives it.
async fn connect(policy: Policy, from_store: String) -> Result<(), Box<dyn std::error::Error>> {
    let password = SecretString::from_string(from_store)?;
    let key: HostKey = "ssh-ed25519 SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s".parse()?;
    let options = ConnectOptions::new("192.0.2.1", "reader", password, key).with_port(22);
    options.validate()?; // the checks connect makes, without connecting
    let mut session = Session::connect(options, policy).await?;
    println!("version: {}", session.facts().version());
    session.close().await?;
    Ok(())
}
```

- The password is a `mikrotik_gate::SecretString` and nothing else: krypto's type,
  [documented on docs.rs](https://docs.rs/krypto/0.10.0/krypto/struct.SecretString.html),
  built with `pub fn from_string(s: String) -> Result<SecretString, SecretError>`. It moves the
  `String` into memory of its own, locked in RAM and kept out of core dumps, and wipes the
  `String` on every path; it fails with a
  [`SecretError`](https://docs.rs/krypto/0.10.0/krypto/enum.Error.html) when that memory
  cannot be had or locked (`LockedMemory`, usually the locked-memory limit `RLIMIT_MEMLOCK`: the
  secret is then not made, and never placed in ordinary memory instead) or the text is longer
  than krypto's limit (`Format`). Either is `Recovery::FixConfig`: raise the process's
  locked-memory limit, or store a shorter password. `Display` and `Debug` print
  `SecretString([REDACTED], len=N)`, never the secret. The example, on a Unix terminal, reads
  the password from the terminal with echo off, or from standard input with `--password-stdin`. An application may take
  it from its secret store or from the environment — read once into the `String` that
  `from_string` wipes, the variable removed — never from the command line, where the process list
  would show it.
- A key that is not the pin fails as `TransportError::HostKey`, carrying the key the device
  presented; the password was not sent.
- At open the session reads `/system/resource` once and keeps `version`
  (`session.facts().version()`), channel included: `7.16.2 (stable)`, and `architecture-name`
  (`session.facts().architecture()`): `x86_64`. On v7 the architecture chooses the form of
  `/system/health`; when the session could not read it, a request for that menu fails with
  `PolicyError::PlatformUnknown`, and nothing is sent.
- `Timeouts` bounds
  connecting (`connect`, 30 s), each request (`per_request`, 60 s) and the session's life (`total`,
  5 minutes). `total` may not exceed `max_total`, the ceiling: 5 minutes by default, settable
  from 1 to 10 minutes, so a `total` above 5 minutes needs `max_total` raised with it. Values out of range are refused, not clamped.
  `with_port`, `with_ssh_policy` and `with_timeouts` set the options in a chain; `validate()` checks host, port, user name and time limits without
  connecting, as `connect` does again before anything is sent.
- **The SSH policy, per device: modern for RouterOS v7, commonly legacy for v6.** The crate
  assumes RouterOS v7 negotiates with `SshPolicy::Modern`, the default. **RouterOS v6 devices commonly offer only older
  key exchanges, MACs and RSA signatures** (SHA-1, CBC, `ssh-rsa`): connect to them with `options.ssh_policy =
  SshPolicy::Legacy` once the operator accepts older algorithms for that device. Legacy adds
  `ExtraAlgorithm::LEGACY` after the modern algorithms, so a device that has a modern one still
  uses it. `SshPolicy::Custom(vec![…])` adds exactly the algorithms listed. Store the choice with
  the device as text — `"modern"`, `"legacy"`, `"custom:<names>"` — and read it back with
  `.parse::<SshPolicy>()`. Start with `modern`: a device that needs more fails with
  `Transport(Negotiation)`, whose `suggests_legacy()` is `true`, whose `recovery()` is
  `Recovery::UseLegacy`, and whose text ends "connect with SshPolicy::Legacy" — after "the device
  offers only older algorithms (…)", or, when it offers other algorithms too, "SshPolicy::Legacy
  meets the device's offer (older algorithms: …)". A device that offers no host key of the pinned
  type is not a case for Legacy: it is a host-key change, `Recovery::ReEnroll`. A legacy
  connection is logged at `warn`, and the added algorithms are in
  `session.facts().extra_algorithms()`.
- The pin is best stored in the typed form, `ssh-ed25519 SHA256:…`, which also restricts the
  negotiation to that key type. A bare fingerprint, `SHA256:…`, is accepted for stores that hold
  only that; `"…".parse::<HostKey>()` reads both. `session.facts().host_key()` is the key the
  device presented, typed, so an application holding a bare fingerprint can upgrade its store.

## 6. Reading

```rust,no_run
use mikrotik_gate::{GateError, Menu, Session, Transport};

async fn read<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
    let reply = session.read(Menu::Interface).await?;
    if let Some(interfaces) = reply.records() {
        for record in interfaces.records() {
            println!(
                "{} type {} flags {}",
                record.text("name").unwrap_or("-"),
                record.text("type").unwrap_or("-"),
                record.flags()
            );
        }
    }
    Ok(())
}
```

- **Records as the device gave them.** Fields keep the device's names and order; values are its
  bytes with the list form's quoting undone, and in the properties form as printed, without
  unescaping: `mtu` is the string `"1500"`. The limits of the forms are in
  [`API.md`](API.md#what-the-parser-reads), "What the parser reads". `Value` is valid
  UTF-8 through `as_str`, and available as bytes through `as_bytes` unless it is redacted.
- **State is flags.** `record.flags()` holds the letters the device printed (`D`, `X`, `R`, `S`,
  …), and `flag_legend()` says what each means on that device.
- **Absent is not empty.** `/system/routerboard` on a v7 CHR or x86, `/ipv6/address` on a v6
  without the IPv6 package, `/system/ntp/key` where the device has no NTP keys menu,
  `/system/device-mode` on v6, and `/ipv6/route` without the IPv6 package give
  `Reply::Absent(menu, Absence::Device)`: the device answered so. A menu the catalogue does not
  hold for the device's major version gives `Reply::Absent(menu, Absence::Version(major))`, and
  nothing is sent. An empty menu is `Reply::Records` with no
  records.
- **Secrets are redacted** unless the policy shows them for that menu: the field keeps its name
  and place, its value is `Value::Redacted`. `unknown_fields()` lists fields the catalogue does
  not know.
- **Statistics** are a request of their own,
  `session.request(Request::new(Menu::Interface, Operation::Stats))`, which the policy must allow
  (§4). The crate sends `/interface print stats-detail without-paging` (for
  `/interface/ethernet`, `/interface ethernet print stats-detail without-paging`) and reads the
  output in the list form, with the policy's selections and redaction, as a list.
- **Counting** is a request of its own,
  `session.request(Request::new(Menu::IpRoute, Operation::Count))`, which the policy must allow
  (§4). The crate sends `/ip route print count-only` and reads the output in the count form: one
  line holding a whole number. The reply is one record with one field, `count`, the digits as the
  device wrote them; no selection applies to it and it is never redacted. Any other output is a
  `Protocol` error. `/ip/firewall/connection` is counted only: a request to list it is refused
  before anything is sent.
- **Monitoring once** names its target, a `Target`, made with `Target::new("ether1")`, which
  refuses an empty value or any character outside `A–Z a–z 0–9`, the space and
  `- _ . , : / @ + =` with a `ConfigError` that does not quote it. The request is
  `Request::monitor(Menu::InterfaceEthernet, target)` — or the same with `Menu::InterfaceWifi`,
  `Menu::InterfaceWireless`,
  `Menu::InterfaceLte`, a PPP client's or a tunnel's menu —,
  `Request::monitor_traffic(Menu::Interface, target)` or
  `Request::monitor_slaves(Menu::InterfaceBonding, target)`, which the policy must
  allow (§4). The crate writes the target in double quotes —
  `/interface ethernet monitor "ether1" once` — and reads the output in the properties form, one
  record, with the policy's selections and redaction. In a secret-bearing menu, such as
  `/interface/lte`, a field of the monitor's output the catalogue does not know is redacted;
  the LTE monitor's `pin-status`, `imei`, `imsi` and `iccid` are ordinary, and returned.
- **Ping** names an `Address`, made with `Address::new("192.0.2.1")` — an IPv4 or IPv6 address,
  or a DNS name; anything else is refused with a `ConfigError` that does not quote it — and a
  `Count`, 1 to 100, made with `Count::new(3)` or `Count::default()`, 5; a number outside the range
  is refused, never clamped. A ping takes about a second per count, so a count raised beyond what
  `Timeouts::per_request` covers needs that limit raised too. The request is
  `Request::ping(address, count)`, which the policy must allow (§4): `allow(Menu::Ping)` and `allow_operation(Menu::Ping, Operation::Ping)`. The crate
  sends `/tool ping "192.0.2.1" count=3` to a v7 device, `/ping "192.0.2.1" count=3` to a v6
  one, and reads the output in the table form: each row is a record,
  its fields named by the header as the device wrote them (`SEQ`, `HOST`, `SIZE`, `TTL`, `TIME`,
  `STATUS`), and the last line of `name=value` pairs (`sent`, `received`, `packet-loss`, …) is the
  summary, `records.summary()`, a record of its own. The policy's selections and redaction apply to
  the rows and to the summary. Any other header, a second header line, or a value the crate cannot
  place under one column is a `Protocol` error.
- **Wake-on-LAN** names a `MacAddress`, made with `MacAddress::new("00:00:5E:00:53:01")` — six
  pairs of hexadecimal digits joined by `:`, in either case; anything else is refused with a
  `ConfigError` that does not quote it — and the interface to send on, a `Target`, which is
  required: without it the device would send the packet as UDP to 255.255.255.255 through its
  default route. The request is `Request::wol(mac, interface)`, which the policy must allow (§4):
  `allow(Menu::ToolWol)` and `allow_operation(Menu::ToolWol, Operation::Wol)`, or
  `Policy::named(Named::Diagnostics)`. The crate sends
  `/tool wol mac=00:00:5E:00:53:01 interface="ether1"`. The device prints nothing when it
  succeeds: no output, with exit status 0, is a reply with no records. A console error the crate
  recognises is a `Device` error; any other output is a `Protocol` error.
- **Traceroute** names an `Address` and a `Count`, the number of rounds:
  `Request::traceroute(address, count)` sends `/tool traceroute "198.51.100.10" count=3`.
  **Torch** and **MAC scan** name the interface, a `Target`, and a `DiagnosticDuration`, 1 to 60
  whole seconds, 10 by default: `Request::torch(interface, duration)` sends
  `/tool torch interface="bridge" duration=10s`, `Request::mac_scan(interface, duration)`
  `/tool mac-scan interface="ether2" duration=10s`. **IP scan** names an `AddressRange` as well,
  made with `AddressRange::new("192.0.2.0/24")` or `AddressRange::new("192.0.2.1-192.0.2.254")`:
  `Request::ip_scan(interface, range, duration)` sends
  `/tool ip-scan interface="bridge" address-range=192.0.2.0/24 duration=10s`. The device redraws
  each of these tables while it runs; the reply is the last frame, one record per row, its fields
  named by the header as the device wrote them (`ADDRESS`, `LOSS`, `SENT`, … for `traceroute`).
  The header must name columns the catalogue knows for the operation, in its order, and match the
  `Columns:` line before it; any other header is a `Protocol` error. `torch` turns off the
  device's fast path and FastTrack while it runs, and needs the `sniff` policy on the account.
- **Bandwidth test** names the server's `Address`, a `BandwidthDuration`, 1 to 30 whole seconds,
  10 by default, a `BandwidthProtocol`, `Tcp` by default, and a `BandwidthDirection`, `Receive`
  by default: `Request::bandwidth_test(address, duration, protocol, direction)` sends
  `/tool bandwidth-test address=192.0.2.2 duration=10s protocol=tcp direction=receive`. The
  crate never sends `user` or `password`, so the server must ask no login. The reply is one
  record, the state when the test ended (`status`, `tx-current`, `rx-total-average`, …).
- **Fetch** into memory names a `Url`, made with `Url::new("https://example.com/state.txt")` —
  `http://` or `https://`, a host and an optional port, and a path of `A–Z a–z 0–9 - . _ ~ /`;
  a query, `&`, a `%` escape, a user name or password and anything else are refused with a
  `ConfigError` that does not quote it —, an idle timeout, a `DiagnosticDuration`, and whether an
  `https` certificate is checked: `Request::fetch(url, idle_timeout, true)` sends
  `/tool fetch url="https://example.com/state.txt" output=user idle-timeout=10s
  check-certificate=yes`; `false` sends `check-certificate=no`, and an `http` URL sends neither.
  The reply is one record with `status`, `downloaded` and `data`, the body as text. The device
  cuts a body longer than 64512 bytes without an error: `records.body_may_be_cut()` is `true`
  when `data` is exactly that long.
- Each of these is allowed by name (§4), `allow(menu)` and `allow_operation(menu, operation)`,
  or with `Policy::named(Named::Diagnostics)`; a duration raised beyond what
  `Timeouts::per_request` covers needs that limit raised too.
- **Resetting counters** is an action: it changes the device's state, not its configuration. It
  names its target, a `Target`; the request is
  `Request::reset_counters(Menu::Interface, target)`, which the policy must allow at
  `Access::ReadWrite` (§4): `allow(Menu::Interface)` and
  `allow_operation(Menu::Interface, Operation::ResetCounters)`, or `Policy::named(Named::Actions)`.
  The crate sends `/interface reset-counters "ether1"`. The device prints nothing when it
  succeeds: no output, with exit status 0, is a reply with no records. A console error the crate
  recognises is a `Device` error; any other output is a `Protocol` error.
- **The other actions** are made the same way, each with its own request and each allowed by
  name at `Access::ReadWrite`: `Request::cable_test(Menu::InterfaceEthernet, target)`
  (`/interface ethernet cable-test "ether1" once`, one record, the last frame),
  `Request::disconnect(Menu::PppActive, target)` (`/ppp active remove "<name>"`),
  `Request::check_for_updates(Menu::SystemPackageUpdate)`
  (`/system package update check-for-updates once`, one record, the last frame),
  `Request::renew(Menu::IpDhcpClient, target)` (`/ip dhcp-client renew "ether1"`), and
  `Request::reboot()` (`/system reboot`). `Policy::named(Named::Actions)` and
  `Policy::named(Named::Writing)` hold all but rebooting, which a filter allows only by naming
  it: `allow(Menu::SystemReboot)` and `allow_operation(Menu::SystemReboot, Operation::Reboot)`.
- **The crate answers no prompt.** A device that asks to confirm an action — a last line that
  ends with `[y/N]:` — gives a `Device` error of kind `Prompted`: nothing was done.
- **A reboot whose connection ends** after the device accepted it and before an answer is
  `Reply::Disconnected(menu)`: the device accepted the command and the connection ended. It never says
  that the device rebooted; confirm it on a new session.
- **Under the floor**: shutting down (`Request::shutdown()`), resetting the configuration
  (`Request::reset_configuration()`), releasing a lease (`Request::release`), installing updates
  (`Request::install`) and upgrading the RouterBOARD firmware (`Request::upgrade`). A filter that
  names one fails to build, and a request for one under a filter is refused; only the open
  policy at `Access::ReadWrite` runs them.

### Streams

A stream is an operation that does not end on its own; the first is following the log,
`Operation::Follow` on `Menu::Log`, which the crate sends as
`/log print detail follow without-paging`. A monitor without `once` is a stream too:
`Operation::MonitorFollow` on each menu that has `Operation::Monitor`, sent as
`monitor "<name>"`, and `Operation::MonitorTrafficFollow` on `Menu::Interface`, sent as
`monitor-traffic "<name>"`; `Request::monitor_follow(menu, target)` and
`Request::monitor_traffic_follow(menu, target)` make the request. A stream is read with
`session.stream(request, limits)`, not `request`: each call refuses the other's operations with
`PolicyError::WrongCall`, before anything is sent. The policy must allow it by name —
`allow(Menu::Log)` and `allow_operation(Menu::Log, Operation::Follow)`, or
`allow(Menu::InterfaceLte)` and `allow_operation(Menu::InterfaceLte, Operation::MonitorFollow)` —
or be the open policy; no named filter holds it.

```rust,no_run
use mikrotik_gate::{
    GateError, Menu, Operation, Request, Session, StreamLimits, StreamRecords, Transport,
};

async fn follow<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
    let limits = StreamLimits {
        records: StreamRecords::new(100).expect("1 to 10000"),
        ..StreamLimits::default()
    };
    let mut stream = session
        .stream(Request::new(Menu::Log, Operation::Follow), limits)
        .await?;
    while let Some(record) = stream.next().await? {
        println!("{} {}", record.text("time").unwrap_or("-"), record.text("topics").unwrap_or("-"));
    }
    println!("ended by {:?}", stream.end());
    Ok(())
}
```

- **Records as they come.** `next()` hands over each record once it is whole — the next record
  has begun, or the device ended the command, so the newest record of a quiet log waits for the
  next one —, read in the list form, with the policy's
  selections and redaction: `message` is a secret of `/log`, redacted unless the policy shows the
  menu's secrets. A monitor's output is read in the properties form as frames: the device
  redraws it, a field name the frame already holds begins the next frame, and each whole frame
  is one record, handed over when the next frame has begun or the device ended the command,
  selected and redacted as the record of a reply of monitoring once is. A record the parser
  cannot read, or a console error, ends the stream with that error.
- **Every stream is bounded.** It ends at the first of its duration (`StreamDuration`, 1 to 3600
  seconds, 60 by default), its number of records (`StreamRecords`, 1 to 10000, 1000 by default),
  the bound on output over the whole stream, and the session's lifetime — or when the device ends
  it. A value outside its range is refused with a `ConfigError`, never clamped. `next()` then
  gives `None`, and `end()` says which bound ended it; the crate closes the stream's channel, so
  the device stops.
- **One stream at a time.** The stream borrows the session, so nothing else is sent while it is
  open. `close()` stops it at any record; a stream dropped open is closed before the session's
  next command, or at its `close`.

The program, not the crate, decides what the data means. The inventory example marks Ethernet
ports by matching `/interface` names against `/interface/ethernet`, and takes the model from
`/system/routerboard` — or, where that is absent or says `routerboard: no`, from
`/system/resource`'s `board-name`.

## 7. Errors

Match on `GateError` without parsing text:

| Variant | What it means | What the device saw |
|---|---|---|
| `Policy` | refused by the floor or the policy, a policy that could not be built, the output of another command handed to a read, or a stream asked through `request` or a request through `stream` | nothing; for the output of another command, that command |
| `Transport` | options, network, SSH, host key, negotiation, login | a connection; the command only when the failure came while it ran (`Refused`, `Closed`, `Io` on an established connection) |
| `Device` | the console's own error line, made printable; a confirmation prompt in answer to an action (`Prompted`), and nothing was done | the command |
| `Protocol` | output the strict parser could not read | the command |
| `Timeout` | a time limit ran out; `op` says which | possibly the command |
| `WriteNotImplemented(Menu)` | a write through `Session::write` under a policy at the writing level: writing is not implemented yet | nothing |

A `Protocol` or `Timeout` error may carry the complete records the parser accepted, redacted, and
says how many bytes of the output it dropped and where; it never carries the text it could not
read. A `Protocol` error carries the **masked shape** of what it could not read — the offending
line and the one before, every byte replaced by its class (`a` letter, `9` digit, `*` other, `^`
control), lengths kept, each line cut at 200 characters of the masked text. Structure shows only
on a line the parser accepted as a record's start or a property, up to where the parser stopped:
its record number, the legend's flag letters, `;;;`, and the catalogue's field names for the menu
at a field's place; `=`, `:`, quotes, backslashes and spaces stay everywhere. Other lines —
standard error, comment text, continuation lines — are masked whole. A secret's value, and the
words that continue it, is `[redacted]`, without its length; in a secret-bearing menu so is every
value, every comment and every line without structure. A format mismatch can so be fixed from the application's log without any
device data in it.

**Every error's text ends with what to do**, after its last ` — `: logging `error.to_string()`
gives the operator the action. `error.recovery()` gives the same answer as a value, and
`Recovery`'s `Display` a short text for an operator. Which error gives which answer is the table
in [`API.md`](API.md#what-to-do-recovery); §9 says how an application acts on it.

## 8. What happens before anything is sent, and reading output yourself

`Session::request` asks the policy first. `Policy::authorize` either refuses the request — the
transport is not touched, and there is no command to send — or returns an `Authorized` request
holding the one command the crate built. `Authorized::read` turns what the device wrote into a
`Reply`; it is the same function the session uses. A program can call both itself, to see what a
policy would send, or to check how it handles a reply captured from a device:

```rust
use mikrotik_gate::{Access, Menu, Output, OutputEnd, Policy, Request};

let policy = Policy::builder(Access::ReadOnly).allow(Menu::SystemIdentity).build().unwrap();
assert!(policy.authorize(Request::list(Menu::IpAddress)).is_err()); // nothing to send
let authorized = policy.authorize(Request::list(Menu::SystemIdentity)).unwrap();
assert_eq!(authorized.command().as_str(), "/system identity print");

// Output captured from a device, with identifying data replaced, as the answer to the command.
let output = Output::new(
    authorized.command(),
    b"  name: router-1\r\n".to_vec(),
    Vec::new(),
    Some(0),
    OutputEnd::Complete,
);
let reply = authorized.read(output).unwrap();
assert_eq!(reply.records().unwrap().records()[0].text("name"), Some("router-1"));
```

An output is bound to the command it answers, and `Authorized::read` reads only the output of
its own command: the output of another, handed to it, is refused as
`Policy(OutputOfAnotherCommand)` before anything of it is read, so one menu's secrets are never
shown under another menu's policy.

The crate has no mock transport and no test mode. What needs a device — the login, the version
read, absent menus end to end — needs a real device; the automated suite does not cover it.

## 9. Embedding in an application

`examples/embed.rs` is the pattern this section describes: one device read as a task of its own,
every error turned into an operator action.

**Runtime.** The SSH transport runs on tokio: the application calls it from a tokio runtime,
current-thread or multi-thread. A `Session<RusshTransport>` is `Send`, so it can move into a
spawned task; it is used through `&mut self`, one request at a time. Open one session per task,
or hold a shared one in a `tokio::sync::Mutex`.

**Lifecycle.** A session lives for one task, at most `Timeouts::total` (§5). It has no keepalive, no retry and no reconnect.
`GateError::recovery()` decides from the error alone what to do — whether the session is still
usable (`Retry`), a new one is needed (`Reconnect`), or the device was not reached or is short of
resources (`ReconnectLater`) — without the caller tracking whether it was connecting or reading.
`ConfigError::recovery()` is always `FixConfig`, and so is a `SecretError`. `Recovery` is
`#[non_exhaustive]`: treat a wildcard arm as `Recovery::Report`. `Session::is_closed()` says only
whether the connection has ended or the lifetime passed: after `Transport(Io)` on a live
connection, or `Transport(Closed)` without `session_ended`, it may still be `false` while
`recovery()` says `Reconnect`. Follow `recovery()`.

Which `recovery()` each error gives is the table in
[`API.md`](API.md#what-to-do-recovery).

`Retry` holds only while the session is open; once `is_closed()` is `true`, open a new one.
`Reconnect` may follow at once. `ReconnectLater` waits: a first wait of seconds, longer each time
up to a cap of minutes, never a tight loop.

**Reconnecting needs the password again.** `ConnectOptions` takes the `SecretString` by value,
the crate wipes it after the login, and it is not `Clone`: fetch it from the application's store
for every session. Close a session with `close()`, also after an error: it is safe on a session
whose connection has ended, sends the SSH disconnect if the connection is still there, waits at
most one second for a left channel's close and five seconds for the disconnect, and returns
`Ok(())`. One that is dropped ends its connection too, without the
SSH disconnect message.

**Enrollment.** Store a pin once, after a person has compared it with the device's own:

1. `observe_host_key(host, 22, None, &ssh_policy, &Timeouts::default())` — no credential is sent;
2. show `key.to_string()` (`ssh-ed25519 SHA256:…`) to an operator, who compares it with what the
   device shows of its own host key (§3 says where the manual documents it);
3. store `key.to_string()`, the typed form, with the device — always; a bare
   `key.fingerprint()` is accepted only for stores that already hold that form;
4. at each session, `stored.parse::<HostKey>()` and pass it in `ConnectOptions`.

A changed key then fails as `Transport(HostKey)`, with the key the device presented, and the
password is not sent. A device that no longer offers a host key of the pinned type fails as
`Transport(Negotiation)` of kind `HostKey`, with what it offered: a host-key change too,
`Recovery::ReEnroll`, not a case for Legacy. The probe itself, asked for a key type the device does
not have, says so and is `Recovery::FixConfig`: enroll without a key type, or with the type the
device offers. A host certificate, pinned or probed, is never accepted: `FixConfig`, the device
must present its plain host key.

**The model.** Read `/system/routerboard`. When it is `Reply::Absent` (v7 CHR, x86) or its one
record says `routerboard: no` (v6 CHR), read `/system/resource` and take `board-name` instead.

**Bonding members** are in `slaves`, as the device prints them; the crate assumes names
separated by commas, `ether2,ether3`, and empty for a bond without members. Splitting them is the application's:
`text("slaves").unwrap_or("").split(',').filter(|m| !m.is_empty())`.

**VLANs and bridges.** `/interface/vlan` gives each VLAN's `vlan-id` and its parent in
`interface`; `/interface/bridge/port` each port's `bridge`, `interface`, `pvid` and `hw`, with
flags such as `I` (inactive) and `H` (hardware-offloaded) as the device's legend names them.

**Testing the application without a device.** The crate ships no mock. An application that wants
offline tests writes its own `Transport` — a few lines that answer `run` with captured output
through `Output::new`, bound to the command `run` was given: the session refuses an output bound
to another command — and opens a session over it with `Session::establish`. **The first `run`
is the version read at open** (`VERSION_COMMAND`): answer it with a `/system resource print`
capture that holds a `version:` line, such as `  version: 7.16.2 (stable)\r\n`; the reads follow
in order.

```rust
use async_trait::async_trait;
use mikrotik_gate::{Command, GateError, Menu, Output, OutputEnd, Policy, Session, Transport};

// The answers in the order the session asks: the version read first, then each read.
struct Captured(Vec<&'static str>);

#[async_trait]
impl Transport for Captured {
    async fn run(&mut self, command: &Command) -> Result<Output, GateError> {
        let text = self.0.remove(0);
        Ok(Output::new(command, text.as_bytes().to_vec(), Vec::new(), Some(0), OutputEnd::Complete))
    }
    async fn close(self) -> Result<(), GateError> {
        Ok(())
    }
}

async fn offline(policy: Policy) -> Result<(), GateError> {
    let captured = Captured(vec![
        "  version: 7.16.2 (stable)\r\n", // the version read at open
        "  name: router-1\r\n",           // the read of /system/identity
    ]);
    let mut session = Session::establish(captured, policy).await?;
    let reply = session.read(Menu::SystemIdentity).await?;
    assert_eq!(reply.single().and_then(|r| r.text("name")), Some("router-1"));
    session.close().await
}
```

The output goes through the same parser and redaction as a device's; the policy is asked before
`run` is called, so a refused request never reaches it.

## 10. Logging

The crate emits `tracing` events and never decides where they go; attach a subscriber to see
them. No event carries the password, a field's value or device text the parser did not accept;
`reply_not_understood` carries the masked shape, which holds no values.
The events are listed in [`API.md`](API.md#logging--the-tracing-facade).

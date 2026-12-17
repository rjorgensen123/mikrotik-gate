# mikrotik-gate — API contract

The whole public surface of `mikrotik-gate`, name for name — precise enough to reimplement the
crate from. How to *use* the crate is in [`Usage.md`](Usage.md); the policy rules told in prose,
in [`Filter.md`](Filter.md); what the crate is, in [`Home.md`](Home.md). Why it is built this way
is in the specification, `spec/` in the repository.

**This document is the contract.** It and the public surface agree in both directions, which
`tests/docs.rs` holds; a divergence is a defect to report. This document covers the whole public surface: every public module, type, function, method,
constant, trait, enum variant, public field, feature and log event. `tests/docs.rs` fails the
build when a public name — an item, a root re-export, an enum variant, a public field, a feature
or a log event — is missing here, when this document declares an item, a root re-export, a
variant, a public field or a log event the code does not have, and when a public function's
signature here — its type, parameters and return type — differs from the code's. The `VERSION` constant
mirrors `Cargo.toml`; which catalogue, floor and sensitive-field list a version carries is in
`CHANGELOG.md`.

Two rules bind whoever changes the surface:

- **The policy cannot be bypassed.** No public item may send text the crate did not build, or
  return device output the strict parser did not accept. A request is typed; a refusal sends
  nothing; an error carries only parsed, redacted records and the crate's own words.
- **The feedback contract.** What the crate answers — replies, errors, log events — is written
  here. An answer not written here is a gap in the contract, to be reported, not interpreted.

---

## What the crate is

A narrow, asynchronous client that **reads** configuration and state from **MikroTik RouterOS v6
and v7** over SSH, through a policy the consumer builds in its own source. No model layer: a
reply holds the menu's records as the device gave them. `#![forbid(unsafe_code)]`. The device
password is taken **only** as a `krypto::SecretString` (krypto 0.10.0).

## Root exports — 1:1 with `lib.rs`

```rust
pub const VERSION: &str; // the crate version, mirrors Cargo.toml

pub mod catalogue; pub mod error; pub mod policy; pub mod redact;
pub mod reply; pub mod session; pub mod transport;
#[cfg(feature = "russh-transport")] pub mod russh_transport;

pub use catalogue::{Branch, Menu, MenuClass, Shape};
pub use error::{
    ConfigError, DeviceError, DeviceErrorKind, Dropped, GateError, NegotiationKind, PolicyError,
    ProtocolError, Recovery, TimeoutError, TransportError,
};
#[doc(no_inline)] pub use krypto::SecretString;      // the password's type
#[doc(no_inline)] pub use krypto::Error as SecretError; // SecretString::from_string's error
pub use policy::{Access, Decision, Named, Policy, PolicyBuilder};
pub use redact::{
    REDACTED, SECRET_HINTS, SENSITIVE_FIELDS, SensitiveField, is_sensitive, suggests_secret,
};
pub use reply::{Absence, Field, Flag, Record, Records, Reply, Value};
pub use session::{
    Address, AddressRange, Authorized, BandwidthDirection, BandwidthDuration, BandwidthProtocol,
    Class, Count, DiagnosticDuration, Facts, MacAddress, Operation, Request, Session, Stream,
    StreamDuration, StreamEnd, StreamLimits, StreamRecords, Target, Url, VERSION_COMMAND,
};
pub use transport::{
    Command, ConnectOptions, ExtraAlgorithm, HostKey, HostKeyType, MAX_OUTPUT_BYTES, Output,
    OutputEnd, SshPolicy, StreamOutput, StreamOutputEnd, TERMINAL_SUFFIX, Timeouts, Transport,
};
```

**The password type is re-exported.** An application takes it as `mikrotik_gate::SecretString` —
`krypto::SecretString`, the same type the crate takes — and its error as
`mikrotik_gate::SecretError`, without naming `krypto` as a dependency of its own. Both are
`#[doc(no_inline)]`: docs.rs links to krypto's own pages,
[`SecretString`](https://docs.rs/krypto/0.10.0/krypto/struct.SecretString.html) and
[`Error`](https://docs.rs/krypto/0.10.0/krypto/enum.Error.html). The password is built with
`pub fn from_string(s: String) -> Result<SecretString, SecretError>`, which moves `s` into memory
of its own, locked in RAM and kept out of core dumps, and wipes `s` on every path; it fails when
that memory cannot be had or locked (krypto's `LockedMemory`, usually the locked-memory limit
`RLIMIT_MEMLOCK`; the secret is then not made, and never placed in ordinary memory instead) or `s`
is longer than krypto's limit (`Format`). Either is `Recovery::FixConfig` (§7): raise the
process's locked-memory limit, or store a shorter password. Its `Display` and `Debug` print
`SecretString([REDACTED], len=N)`, never the secret. The password may come from the application's
secret store or the environment — read once into the `String` that `from_string` wipes, the
variable removed — never from the command line, where the process list shows it.

**Features:** one, `russh-transport`, off by default. It adds the `russh_transport` module and
`Session::connect`, and pulls in russh, tokio and zeroize. Without it the crate builds with none
of them: the catalogue, the policy, redaction, the parser (through `Authorized::read`) and a
`Session` over a `Transport` the consumer supplies.

**The guarantees, in one place:**

- **Nothing is sent before the policy has said yes.** A command for a menu exists only inside an
  `Authorized`, which only `Policy::authorize` returns; `Session::request` asks it before it
  touches the transport. A refused request returns `GateError::Policy` and has no command to send.
- **No free text reaches the device.** `Command` has no public constructor; `Request` holds two
  typed values and, for an operation that names a target, the values its request constructor
  takes (§5), each checked when it is made.
- **The floor is absolute for every filter.** No filter — a policy built with `Policy::builder`,
  or `Policy::deny_all` — allows a floor menu; `PolicyBuilder::build` refuses one by name. The one
  way out is the open policy, `Policy::all_free`, chosen by name: it allows every catalogued menu,
  the floor menus included, and redacts no field.
- **No device text the parser did not accept leaves the crate**, in a reply, an error or a log
  event — but the masked shape of a protocol error (§7), which holds no values.
- **The password is only a `krypto::SecretString`**, and is never logged or put in an error.

**Derived and implemented traits.** `Menu`, `Branch`, `Access`, `Named`, `Shape`, `MenuClass`,
`Decision`, `Operation`, `Class`, `HostKeyType`, `ExtraAlgorithm`, `DeviceErrorKind`, `NegotiationKind`,
`Recovery`, `Dropped`, `Absence`, `Count`, `DiagnosticDuration`, `BandwidthDuration`,
`BandwidthProtocol`, `BandwidthDirection`, `StreamDuration`, `StreamRecords`, `StreamLimits`,
`StreamEnd` and `StreamOutputEnd` are `Debug`, `Clone`, `Copy`, `PartialEq`, `Eq` (and
`Menu`, `Branch` also `Hash`, `PartialOrd`, `Ord`; `HostKeyType`, `ExtraAlgorithm` also `Hash`;
`Count`, `DiagnosticDuration`, `BandwidthDuration`, `BandwidthProtocol`, `BandwidthDirection`,
`StreamDuration`, `StreamRecords` and `StreamLimits` also `Default`). `Policy`, `Request`, `Target`, `Address`, `MacAddress`, `AddressRange`, `Url`, `Authorized`, `Facts`, `Reply`, `Records`, `Record`, `Field`, `Value`, `Flag`,
`HostKey`, `Command`, `OutputEnd`, `SshPolicy`, `PolicyError`, `DeviceError`, `ProtocolError`,
`TimeoutError`, `ConfigError`, `SensitiveField`, `Timeouts` and `russh_transport::Algorithms` are
`Debug`, `Clone`, `PartialEq`, `Eq` (`HostKey` also `Hash`; `PolicyError`, `SensitiveField` and
`Timeouts` also `Copy`; `SshPolicy` also `Default`). `PolicyBuilder` is `Debug` and `Clone`.
`GateError` and `TransportError` are `Debug`. `GateError`, `PolicyError`, `TransportError`,
`DeviceError`, `ProtocolError`, `TimeoutError` and `ConfigError` implement `Display` and
`std::error::Error`; `Recovery` implements `Display`, a short text for an operator. `Value`'s
`Debug` is written by the crate: a value's `Display` in double quotes, and `Redacted` for a
redacted one. `ConnectOptions` has a `Debug` that prints the password as `[secret]`; `Output` is
only `Debug`, which prints the command and lengths, never the device's text: it has no `Clone`, `PartialEq` or
`Eq`, so the raw text cannot be copied out or probed by comparison; `StreamOutput` likewise. `Session`, `Stream`, `RusshTransport` and
`ConnectOptions` are not `Clone`. `Session<T>` is `Send`, as every `Transport` is, and so are the
futures of `Session::connect`, `establish`, `read`, `request`, `stream` and `close`.

---

## 1. The catalogue — `catalogue`

```rust
#[non_exhaustive]
pub enum Menu {
    SystemIdentity, SystemResource, SystemRouterboard,
    Interface, InterfaceEthernet, InterfaceBonding,
    InterfaceVlan, InterfaceBridge, InterfaceBridgePort,
    IpAddress, Ipv6Address, Radius, SnmpCommunity, SystemNtpKey, SystemLicense,
    SystemPackage, SystemDeviceMode, SystemHistory, Log,
    InterfaceBridgeHost, InterfaceBridgeVlan, IpArp, IpRoute, Ipv6Route, IpNeighbor,
    RoutingOspfNeighbor, RoutingBgpSession, SystemHealth,
    SystemResourceCpu, IpDhcpServerLease,
    InterfaceWirelessRegistrationTable, InterfaceWifiRegistrationTable,
    IpFirewallConnection,
    Ping, // a command without a menu of its own
    InterfaceWifi, InterfaceWireless, InterfaceLte,
    InterfacePppoeClient, InterfaceL2tpClient, InterfaceSstpClient, InterfaceOvpnClient,
    InterfacePptpClient, InterfaceL2tpEther, InterfaceVpls, InterfaceMacsec,
    SystemResourceIrq,
    ToolWol, // a command without a menu of its own
    ToolTraceroute, ToolTorch, ToolIpScan, ToolMacScan, ToolBandwidthTest,
    ToolFetch, // commands without a menu of their own
    PppActive, IpDhcpClient, SystemPackageUpdate,
    SystemReboot, // a command without a menu of its own
    // under the floor:
    User, UserGroup, UserSshKeys, File,
    SystemBackup, SystemScript, SystemScriptEnvironment, SystemScheduler,
    IpIpsecInstalledSa, Zerotier,
    SystemShutdown, SystemResetConfiguration, // commands without a menu of their own
}

impl Menu {
    pub const ALL: &'static [Menu];
    pub const INVENTORY: &'static [Menu];               // the 12 data menus, fixed
    pub fn path(self) -> &'static str;                  // "/ip/address"
    pub fn class(self) -> MenuClass;
    pub fn is_floor(self) -> bool;
    pub fn floor_reason(self) -> Option<&'static str>;
    pub fn shape(self) -> Shape;
    pub fn may_be_absent(self) -> &'static [&'static str]; // the path words an absent menu's error names
    pub fn secret_fields(self) -> Vec<&'static str>;
    pub fn is_secret_bearing(self) -> bool;
    pub fn ordinary_fields(self) -> &'static [&'static str];
    pub fn command(self) -> Option<String>;             // None for SystemBackup, IpFirewallConnection and the diagnostics' and actions' commands
}
impl Display for Menu; // the path
```

A menu the catalogue lacks cannot be named — it does not compile:

```rust,compile_fail,E0599
let menu = mikrotik_gate::Menu::IpFirewallFilter;
```

```rust

#[non_exhaustive] pub enum Shape { List, Single }
#[non_exhaustive] pub enum MenuClass { Allowable, Floor(&'static str /* reason */) }

#[non_exhaustive]
pub enum Branch { System, Interface, Ip, Ipv6 }
impl Branch {
    pub const ALL: &'static [Branch];
    pub fn path(self) -> &'static str;      // "/system"
    pub fn contains(self, menu: Menu) -> bool; // floor menus included
    pub fn menus(self) -> Vec<Menu>;        // the allowable menus it covers
    pub fn floor_menus(self) -> Vec<Menu>;  // the floor menus in it, never covered
}
impl Display for Branch;
```

| Menu | Path | Class | Shape | May be absent | Secret-bearing |
|---|---|---|---|---|---|
| `SystemIdentity` | `/system/identity` | allowable | `Single` | — | no |
| `SystemResource` | `/system/resource` | allowable | `Single` | — | no |
| `SystemRouterboard` | `/system/routerboard` | allowable | `Single` | `routerboard` | no |
| `Interface` | `/interface` | allowable | `List` | — | no |
| `InterfaceEthernet` | `/interface/ethernet` | allowable | `List` | — | no |
| `InterfaceBonding` | `/interface/bonding` | allowable | `List` | — | no |
| `InterfaceVlan` | `/interface/vlan` | allowable | `List` | — | no |
| `InterfaceBridge` | `/interface/bridge` | allowable | `List` | — | no |
| `InterfaceBridgePort` | `/interface/bridge/port` | allowable | `List` | — | no |
| `IpAddress` | `/ip/address` | allowable | `List` | — | no |
| `Ipv6Address` | `/ipv6/address` | allowable | `List` | `ipv6`, `address` | no |
| `Radius` | `/radius` | allowable | `List` | — | yes |
| `SnmpCommunity` | `/snmp/community` | allowable | `List` | — | yes (the v3 passwords; `name` is shown) |
| `SystemNtpKey` | `/system/ntp/key` | allowable | `List` | `key` | no (`key-val` is shown) |
| `SystemLicense` | `/system/license` | allowable | `Single` | — | yes (`password`) |
| `SystemPackage` | `/system/package` | allowable | `List` | — | no |
| `SystemDeviceMode` | `/system/device-mode` | allowable | `Single` | `device-mode` | no |
| `SystemHistory` | `/system/history` | allowable | `List` | — | yes (`action`, `undo`, `redo`) |
| `Log` | `/log` | allowable | `List` | — | yes (`message`, free text) |
| `InterfaceBridgeHost` | `/interface/bridge/host` | allowable | `List` | — | no |
| `InterfaceBridgeVlan` | `/interface/bridge/vlan` | allowable | `List` | — | no |
| `IpArp` | `/ip/arp` | allowable | `List` | — | no |
| `IpRoute` | `/ip/route` | allowable | `List` | — | no |
| `Ipv6Route` | `/ipv6/route` | allowable | `List` | `ipv6` | no |
| `IpNeighbor` | `/ip/neighbor` | allowable | `List` | — | no |
| `RoutingOspfNeighbor` | `/routing/ospf/neighbor` | allowable | `List` | — | no |
| `RoutingBgpSession` | v7 `/routing/bgp/session`; v6 `/routing/bgp/peer` | allowable | `List` | — | v7 no; v6 yes (`tcp-md5-key`) |
| `SystemHealth` | `/system/health` | allowable | v7 hardware `List`; v7 x86 and v6 `Single` | — | no |
| `SystemResourceCpu` | `/system/resource/cpu` | allowable | `List` | — | no |
| `IpDhcpServerLease` | `/ip/dhcp-server/lease` | allowable | `List` | — | no |
| `InterfaceWirelessRegistrationTable` | `/interface/wireless/registration-table` | allowable | `List` | `wireless` | no |
| `InterfaceWifiRegistrationTable` | v7 `/interface/wifi/registration-table`; none on v6 | allowable | `List` | `wifi` | no |
| `IpFirewallConnection` | `/ip/firewall/connection` | allowable | `List` | — | no |
| `Ping` | v7 `/tool/ping`; v6 `/ping` | allowable | `List` | — | no |
| `InterfaceWifi` | v7 `/interface/wifi`; none on v6 | allowable | `List` | `wifi` | yes (`passphrase`, `eap-password`) |
| `InterfaceWireless` | `/interface/wireless` | allowable | `List` | `wireless` | yes (`nv2-preshared-key`) |
| `InterfaceLte` | `/interface/lte` | allowable | `List` | `lte` | yes (`pin`) |
| `InterfacePppoeClient` | `/interface/pppoe-client` | allowable | `List` | — | yes (`password`) |
| `InterfaceL2tpClient` | `/interface/l2tp-client` | allowable | `List` | — | yes (`password`, `ipsec-secret`) |
| `InterfaceSstpClient` | `/interface/sstp-client` | allowable | `List` | — | yes (`password`) |
| `InterfaceOvpnClient` | `/interface/ovpn-client` | allowable | `List` | — | yes (`password`) |
| `InterfacePptpClient` | `/interface/pptp-client` | allowable | `List` | — | yes (`password`) |
| `InterfaceL2tpEther` | v7 `/interface/l2tp-ether`; none on v6 | allowable | `List` | — | yes (`ipsec-secret`) |
| `InterfaceVpls` | `/interface/vpls` | allowable | `List` | — | no |
| `InterfaceMacsec` | v7 `/interface/macsec`; none on v6 | allowable | `List` | — | yes (`cak`) |
| `SystemResourceIrq` | `/system/resource/irq` | allowable | `List` | — | no |
| `ToolWol` | `/tool/wol` | allowable | `List` | — | no |
| `ToolTraceroute` | `/tool/traceroute` | allowable | `List` | — | no |
| `ToolTorch` | `/tool/torch` | allowable | `List` | — | no |
| `ToolIpScan` | `/tool/ip-scan` | allowable | `List` | — | no |
| `ToolMacScan` | `/tool/mac-scan` | allowable | `List` | — | no |
| `ToolBandwidthTest` | `/tool/bandwidth-test` | allowable | `Single` | — | no |
| `ToolFetch` | `/tool/fetch` | allowable | `Single` | — | no |
| `PppActive` | `/ppp/active` | allowable | `List` | — | no |
| `IpDhcpClient` | `/ip/dhcp-client` | allowable | `List` | — | yes (`script`) |
| `SystemPackageUpdate` | `/system/package/update` | allowable | `Single` | — | no |
| `SystemReboot` | `/system/reboot` | allowable | `List` | — | no |
| `User`, `UserGroup`, `UserSshKeys` | `/user`, `/user/group`, `/user/ssh-keys` | floor | `List` | — | `User` yes (`password`) |
| `File` | `/file` | floor | `List` | — | no |
| `SystemBackup` | `/system/backup` | floor | `List` | — | yes (`password`) |
| `SystemScript`, `SystemScriptEnvironment` | `/system/script`, `/system/script/environment` | floor | `List` | — | `SystemScript` yes (`source`) |
| `SystemScheduler` | `/system/scheduler` | floor | `List` | — | yes (`on-event`) |
| `IpIpsecInstalledSa` | `/ip/ipsec/installed-sa` | floor | `List` | — | yes (`auth-key`, `enc-key`) |
| `Zerotier` | `/zerotier` | floor | `List` | `zerotier` | yes (`identity`) |
| `SystemShutdown` | `/system/shutdown` | floor | `List` | — | no |
| `SystemResetConfiguration` | `/system/reset-configuration` | floor | `List` | — | no |

**`floor_reason`** is the reason `MenuClass::Floor` holds: for `User`, `UserGroup` and
`UserSshKeys`, "the device's own access control: passwords, the keys that log in, and what each
account may do"; for `File`, "holds exports with secrets and backups, and a file named `*.auto.rsc`
is executed when uploaded"; for `SystemBackup`, "a full binary copy of the device, made to be
restored, not read"; for `SystemScript` and `SystemScriptEnvironment`, "code and stored values
that can hold any secret, and where execution starts"; for `SystemScheduler`, "runs scripts at
set times, and its entries hold script text"; for `IpIpsecInstalledSa`, "the live security
associations, with the keys that encrypt the traffic now"; for `Zerotier`, "the device's ZeroTier
identity, whose secret half lets anyone act as the device"; for `SystemShutdown`, "it takes the
device away, or cuts the management path, with nothing to bring it back"; for
`SystemResetConfiguration`, "it takes the device away and changes what it is". The `Display` of
`PolicyError::FloorMenuNamed` and `RefusedByFloor` names it in parentheses. An operation under
the floor (§5) has a reason of its own, named the same way in `FloorOperationNamed` and
`OperationRefusedByFloor`: for `Shutdown` and `Release` the one of `SystemShutdown`, for
`ResetConfiguration`, `Install` and `Upgrade` the one of `SystemResetConfiguration`.

**`INVENTORY`** is the twelve data menus — `SystemIdentity`, `SystemResource`,
`SystemRouterboard`, `SystemLicense`, `Interface`, `InterfaceEthernet`, `InterfaceVlan`,
`InterfaceBridge`, `InterfaceBridgePort`, `InterfaceBonding`, `IpAddress`, `Ipv6Address` — a
fixed list no later release adds to, so a policy built from it allows the same menus in every
release. A policy names it or the exact menus, never `ALL`, which holds the floor menus and grows
with the catalogue. It is not free of secrets: `SystemLicense` is secret-bearing, its `password`
redacted unless the policy shows secrets for it. `Radius` and `SnmpCommunity`, which also hold
secrets, and `SystemNtpKey` are catalogued outside it, for an application that needs them, and
so are the status and configuration menus from `SystemPackage` to `IpFirewallConnection`, and
from `InterfaceWifi` to `SystemResourceIrq`; `SystemHistory`, `Log` and the Wi-Fi, wireless,
LTE, PPP client, L2TP Ethernet and MACsec menus among them hold secrets. `IpRoute` and `Ipv6Route` can be large: the
bound on output applies to the whole table; both can be counted instead (§5).
`IpFirewallConnection` is counted only, never listed: it has no listing, and no fields the
catalogue knows. `IpNeighbor`'s values come from other devices. `Ping` is a command without a menu
of its own, a diagnostic, `/tool/ping` on v7 and `/ping` on v6: its one operation is
`Operation::Ping` (§5), it has no listing, and its known fields are the columns and the summary of its output.
`ToolWol` is another, a diagnostic, `/tool/wol` on v6 and v7: its one operation is
`Operation::Wol` (§5), it has no listing, and no known fields, since its output is empty.
`ToolTraceroute`, `ToolTorch`, `ToolIpScan`, `ToolMacScan`, `ToolBandwidthTest` and `ToolFetch`
are the other diagnostics, each a command without a menu of its own under `/tool`, the same on v6
and v7: the one operation of each is the command — `Operation::Traceroute`, `Torch`, `IpScan`,
`MacScan`, `BandwidthTest`, `Fetch` (§5) —, and none has a listing. The known fields of
`traceroute`, `torch` and the scans are every column each can print, in the device's order;
`bandwidth-test`'s and `fetch`'s are the printed fields of the RouterOS 7.25.3 command tree, but
`fetch`'s `http-headers`, which `output=user` does not print; all are ordinary. Their `shape` is
`Single` for the two read in the properties form, `List` for the four read in the table form.
`InterfaceWifi`, `InterfaceWireless`, `InterfaceLte`, the PPP clients — `InterfacePppoeClient`, `InterfaceL2tpClient`,
`InterfaceSstpClient`, `InterfaceOvpnClient`, `InterfacePptpClient` — and the tunnels that have a
monitor — `InterfaceL2tpEther`, `InterfaceVpls`, `InterfaceMacsec` — are listed and monitored once
(§5). Their known fields are the printed fields of the RouterOS 7.25.3 command tree, and for
`InterfaceLte` the monitor's `pin-status`, `imei`, `imsi` and `iccid`, for `InterfaceMacsec` its
`key-server`, all ordinary (FILTER §5); a printed field whose name suggests a secret is not
listed, and is unknown. `InterfaceWifi` prints its fields dotted (`security.passphrase`): the
dotted names are unknown, and redacted, since the menu is secret-bearing. `InterfaceWireless`
comes with the wireless package, which the tree's base build lacks: it lists no ordinary fields,
so every field is unknown, and redacted, since the menu is secret-bearing.
`PppActive`, `IpDhcpClient` and `SystemPackageUpdate` are listed, and have the actions of §5:
disconnecting a PPP session (`Operation::Disconnect`), renewing a DHCP client's lease
(`Operation::Renew`) and checking for updates (`Operation::CheckForUpdates`); releasing a lease
(`Operation::Release`) and installing what the check found (`Operation::Install`) are operations
under the floor, as is upgrading the RouterBOARD firmware (`Operation::Upgrade`) on
`SystemRouterboard`. Their known fields are the printed fields of the RouterOS 7.25.3 command
tree, all ordinary but `IpDhcpClient`'s `script`, a secret; its `reconfigure-key` is not
classified, and is unknown, and redacted, since the menu is secret-bearing. `SystemReboot` is a
command without a menu of its own, an action, `/system/reboot` on v6 and v7: its one operation is
`Operation::Reboot`, it has no listing and no known fields. `SystemShutdown` and
`SystemResetConfiguration` are commands without a menu of their own under the floor,
`/system/shutdown` and `/system/reset-configuration`: the one operation of each is the command,
`Operation::Shutdown` and `Operation::ResetConfiguration`, and neither has a listing.

**`command`** is the exact line the crate sends to list the menu: the path with spaces, then
`print detail without-paging` for a `List` menu, `print` for a `Single` one —
`/ip address print detail without-paging`, `/system identity print`. It is the same on v6 and v7,
but for a menu whose entry differs by major version, or by platform on v7 (below). Every menu has one, a floor menu too (`/user print detail without-paging`): under a filter a floor
menu is refused before its command is used; the open policy reads it. `SystemBackup` has none:
the device cannot print `/system/backup`, so it has no read operation, under any policy, and the
open policy's request for it is refused as `PolicyError::NotAllowed`, before anything is sent.
`IpFirewallConnection` has none either: it is counted only, and a request to list it is refused
as `PolicyError::NotAllowed`, under every policy, before anything is sent. Nor have `Ping`,
`ToolWol` and the other diagnostics' commands, nor `SystemReboot`, `SystemShutdown` and
`SystemResetConfiguration`, whose one operation is the command: a request to list one is refused
the same way.

**An entry per major version.** Where a menu's path or output form differs between v6 and v7, its
entry holds one for each major version, each classified on its own, and the menu is the same
`Menu` value. `RoutingBgpSession` is one: `/routing/bgp/session` on v7, `/routing/bgp/peer` on v6.
`Ping` is another: `/tool/ping` on v7, `/ping` on v6, with the same known fields.
A session sends the command of the entry for the major version it read at open (§5); `path`,
`shape`, `may_be_absent`, `secret_fields`, `is_secret_bearing`, `ordinary_fields`, `command` and
`Display` describe the v7 entry. The v6 entry's secret field is on `SENSITIVE_FIELDS` under its
own path (`/routing/bgp/peer` `tcp-md5-key`), and it lists no ordinary fields, so every other
field there is unknown, and redacted. `InterfaceWifiRegistrationTable`, `InterfaceWifi`,
`InterfaceL2tpEther` and `InterfaceMacsec` hold a
v7 entry only: on v6 a session gives `Reply::Absent` with `Absence::Version(6)` and sends nothing.
A menu whose entry differs by major version, or by platform on v7 (below), holds no entry for a
major version other than 6 and 7: on such a device a session gives `Reply::Absent` with
`Absence::Version(major)` and sends nothing. A menu whose entry is the same on v6 and v7 is read
on every major version.

**An entry per platform on v7.** Where a menu's output form differs between platforms within v7,
its entry holds one for v6, on every platform, and on v7 one for x86 and one for hardware, every
other platform, and the menu is the same `Menu` value. `SystemHealth` is one: on v7 hardware a
list of records with `name`, `value` and `type`, `/system health print detail without-paging`;
on v7 x86, CHR among them, and on v6, one record, `/system health print`. The platform is the
`architecture-name` read at open (`Facts::architecture`, §5): `x86` and `x86_64` are x86, any
other value hardware. A session on v7 sends the command of the entry for that platform; on v6 it
sends the v6 one, whatever the platform. `path`, `shape`, `may_be_absent`, `secret_fields`,
`is_secret_bearing`, `ordinary_fields`, `command` and `Display` describe the v7 hardware entry.
The v7 x86 entry's ordinary fields are those of MikroTik's manual; the v6 entry lists none, so
every field there is unknown.

---

## 2. The policy — `policy`

```rust
#[non_exhaustive] pub enum Access { ReadOnly, ReadWrite }
impl Display for Access; // "read-only", "read-write"

#[non_exhaustive] pub enum Named { Configuration, Status, Diagnostics, Actions, Writing }
impl Display for Named; // "configuration", "status", "diagnostics", "actions", "writing"

pub struct Policy { /* private */ }
impl Policy {
    pub fn builder(access: Access) -> PolicyBuilder;
    pub fn named(named: Named) -> PolicyBuilder;  // a named filter; Actions and Writing at ReadWrite
    pub fn deny_all() -> Policy;                 // read-only, allows nothing
    pub fn all_free(access: Access) -> Result<Policy, PolicyError>; // the open policy
    pub fn access(&self) -> Access;
    pub fn is_all_free(&self) -> bool;
    pub fn named_filter(&self) -> Option<Named>; // None but from Policy::named
    pub fn menus(&self) -> Vec<Menu>;            // named one by one
    pub fn branches(&self) -> Vec<Branch>;
    pub fn secrets_shown(&self) -> Vec<Menu>;    // every menu under the open policy
    pub fn selected_fields(&self, menu: Menu) -> Option<Vec<&'static str>>; // None: every field
    pub fn selected_records(&self, menu: Menu) -> Vec<(&'static str, Vec<&str>)>; // field, values
    pub fn operations(&self, menu: Menu) -> Vec<Operation>; // empty when the menu is not allowed
    pub fn allowed(&self) -> Vec<Menu>;          // named and covered by branches
    pub fn allows(&self, menu: Menu) -> bool;
    pub fn decide(&self, menu: Menu) -> Decision;
    pub fn authorize(&self, request: Request) -> Result<Authorized, PolicyError>; // no major version
    pub fn describe(&self) -> String;
}

#[must_use] pub struct PolicyBuilder { /* private */ }
impl PolicyBuilder {
    pub fn allow(self, menu: Menu) -> Self;
    pub fn allow_branch(self, branch: Branch) -> Self;
    pub fn allow_operation(self, menu: Menu, operation: Operation) -> Self;
    pub fn show_secrets(self, menu: Menu) -> Self;
    pub fn select_fields(self, menu: Menu, fields: &[&'static str]) -> Self;
    pub fn select_records(self, menu: Menu, field: &'static str, values: &[&str]) -> Self;
    pub fn build(self) -> Result<Policy, PolicyError>;
}

#[non_exhaustive]
pub enum Decision { Send { show_secrets: bool }, RefusedByFloor, NotAllowed }
```

`build` builds at `Access::ReadOnly` and at `Access::ReadWrite`, the writing level, which covers
actions — an operation whose `class` is `Class::ChangesState` or `Class::TakesDeviceAway` (§5) —
and leads to `Session::write` (§5), which answers that writing is not implemented yet; reads
under it are as under `ReadOnly`. It checks, in order: every allowed menu against the floor
(`FloorMenuNamed`), every menu secrets are shown for against the floor (`FloorMenuNamed`) and
against what the policy allows, named or by branch (`SecretsForMenuNotAllowed`), then every
selection: its menu against the floor (`FloorMenuNamed`) and against what the policy allows
(`SelectionForMenuNotAllowed`), and its field names against the catalogue — a record selection
by a secret field is `RecordSelectionOnSecretField`, a name the catalogue does not know for the
menu `UnknownField` — then every operation `allow_operation` names against the floor: an
operation under the floor (`Operation::is_floor`, §5) is `FloorOperationNamed`; then every
operation `allow_operation` names, against what the policy
allows and the operations the catalogue gives the menu (`OperationNotAllowed`), then every action
`allow_operation` names against the access level: an action at `ReadOnly` is
`NeedsWritingLevel`, and last every
menu the policy allows counting against its record selections: a count is of every record the
device holds, so it would tell how many records the selection leaves out, and a filter that
selects records in a menu and allows counting it is `CountUnderRecordSelection`. A policy from
`build` or `deny_all` is a filter: every one has passed these
rules. Under a filter `decide`
refuses a floor menu as `RefusedByFloor`, before anything else, and `authorize` refuses an
operation under the floor as `OperationRefusedByFloor`, before whether the filter allows the
menu.

`all_free` is the open policy, the one way out of the filters. `all_free(Access::ReadOnly)` allows
every catalogued menu, the floor menus included, and redacts no field: `decide` is
`Send { show_secrets: true }` for every menu; it refuses an action for its level, as
`PolicyError::RefusedForLevel(menu, Some(operation))`, before anything is sent.
`all_free(Access::ReadWrite)` builds too, as from `build`, sends an action, and leads to
`Session::write`, which answers that writing is not implemented yet. Under
it the access level, the
typed request, the strict parser, the bound on output, a read taking only the output of its own
command, and the masking of device text in errors and in the device's error stream hold as under
every filter. `is_all_free` is `true` for it alone; it names no menu and no branch, and `allowed`
and `secrets_shown` are every menu. It allows every operation the catalogue gives each menu; at
`ReadOnly`, `operations` leaves out the actions, which it refuses for their level.

**Named filters** (COMMANDS §7) take a group at a time. `named` returns a builder at
`Access::ReadOnly` — at `Access::ReadWrite` for `Named::Actions` and `Named::Writing` —, filled
from the catalogue when
it is called, so it grows with the catalogue:
`Named::Configuration` allows, as `allow` does, every catalogued menu that is not under the floor
and has listing; `Named::Status` allows the same menus, and every other menu that is not under
the floor and has a status operation — `IpFirewallConnection`, counted only — and, as
`allow_operation` does, every status operation the catalogue gives each of them: every operation
beyond listing of `Class::Reads` but a stream. A record selection in a menu `Named::Status` allows
counting, `IpRoute` or `Ipv6Route`, fails to build with `CountUnderRecordSelection`.
`Named::Diagnostics` allows what `Named::Status` allows, and every other menu that is not under
the floor and has a diagnostic operation — `Ping`, `ToolTraceroute`, `ToolTorch`, `ToolIpScan`,
`ToolMacScan`, `ToolBandwidthTest`, `ToolFetch`, `ToolWol` — with every diagnostic operation the
catalogue gives it, of `Class::SendsTraffic`: `Operation::Ping`, `Traceroute`, `Torch`, `IpScan`,
`MacScan`, `BandwidthTest`, `Fetch`, `Wol`. `Named::Actions` allows what
`Named::Diagnostics` allows, and every operation of `Class::ChangesState` the catalogue gives a
menu that is not under the floor: `Operation::ResetCounters` on `Menu::Interface`,
`Operation::CableTest` on `Menu::InterfaceEthernet`, `Operation::Disconnect` on `Menu::PppActive`,
`Operation::CheckForUpdates` on `Menu::SystemPackageUpdate`, `Operation::Renew` on
`Menu::IpDhcpClient`; never an operation of `Class::TakesDeviceAway` — not `Operation::Reboot`,
which a filter allows only by naming it, and no operation under the floor. `Named::Writing`
allows what `Named::Actions` allows, at the writing level, which leads to the write call,
`Session::write` (§5). No named filter allows a stream — `Operation::Follow`,
`Operation::MonitorFollow`, `Operation::MonitorTrafficFollow` (COMMANDS §6): a filter allows it by
naming it, and the open policy allows it. The consumer narrows or extends it
with the builder's methods, and `build` checks it as any filter: the floor, redaction and every
rule above hold under it. `named_filter` reads back the named filter a policy was started from;
it is `None` for a policy from `builder`, `deny_all` or `all_free`.

**Operations** are named per menu. Allowing a menu allows listing it, `Operation::List`, where
the menu has listing; a branch allows listing its menus, nothing more, so `Branch::Ip` gives
`IpFirewallConnection` nothing. Any other operation is allowed by name with
`allow_operation`, for one menu the policy also allows, named or by branch, and only where the
catalogue gives the menu the operation: `Operation::Stats` on `Menu::Interface` and
`Menu::InterfaceEthernet`, `Operation::MonitorTraffic` on `Menu::Interface`, `Operation::Monitor`
on `Menu::InterfaceEthernet`, `Menu::InterfaceWifi`, `Menu::InterfaceWireless`, `Menu::InterfaceLte`, the PPP clients'
and the tunnels' menus (§1), `Operation::MonitorSlaves` on `Menu::InterfaceBonding`,
`Operation::Count` on `Menu::IpRoute`, `Menu::Ipv6Route` and `Menu::IpFirewallConnection`, and
the diagnostic `Operation::Ping` on `Menu::Ping`, which has no listing: a filter allows it with
`allow(Menu::Ping)` and `allow_operation(Menu::Ping, Operation::Ping)`, the diagnostics
`Operation::Traceroute` on `Menu::ToolTraceroute`, `Operation::Torch` on `Menu::ToolTorch`,
`Operation::IpScan` on `Menu::ToolIpScan`, `Operation::MacScan` on `Menu::ToolMacScan`,
`Operation::BandwidthTest` on `Menu::ToolBandwidthTest`, `Operation::Fetch` on `Menu::ToolFetch`
and `Operation::Wol` on `Menu::ToolWol`, each allowed the same way, the actions
`Operation::ResetCounters` on `Menu::Interface`, `Operation::CableTest` on
`Menu::InterfaceEthernet`, `Operation::Disconnect` on `Menu::PppActive`, `Operation::CheckForUpdates`
on `Menu::SystemPackageUpdate`, `Operation::Renew` on `Menu::IpDhcpClient` and
`Operation::Reboot` on `Menu::SystemReboot`, which has no listing, each only in a filter at
`Access::ReadWrite`, and the
streams, read with `Session::stream` (§5): `Operation::Follow` on `Menu::Log`,
`Operation::MonitorFollow` on each menu that has `Operation::Monitor`, and
`Operation::MonitorTrafficFollow` on `Menu::Interface`. `operations` reads them back for a menu, in catalogue order: listing when the policy allows the
menu and the menu has listing, then
the operations it names there; under the open policy, every operation the catalogue gives the
menu; empty for a menu the policy does not allow.

**Selections** (SPEC §6.9) narrow what a read of an allowed menu returns; the crate makes them
on the records it has parsed, and nothing of them goes on the command line. `select_fields`
names the fields the policy reads: each is an ordinary or a secret field of the menu on every
entry the menu holds (§1) — for a menu with one entry, one of its `ordinary_fields` or
`secret_fields` —, or `comment`, the record's comment. Every other field is removed from each
record, not replaced by a marker; the flags are kept, and the comment only when the selection
names `comment`. A secret field in it is redacted unless the policy shows secrets for the menu.
`select_records` keeps the records whose `field`, an ordinary field of the menu on every entry
the menu holds, equals one
of `values`, compared with the bytes the device wrote; one value is equality, and a record
without the field is not kept. For a field the catalogue marks as a comma-separated list —
`topics` of `Menu::Log` — a record is kept when its list holds one of `values` as one whole
item: `info` keeps `system,info`, not `information`. A selection that keeps no record gives `Reply::Records` with no
records. Called again for the same menu, `select_fields` adds to the fields, and a record is kept
when it meets every `select_records`. The order is fixed: parse, keep the selected records,
remove the fields outside the selection, redact — in replies and in the records an error
carries alike. They apply to each row of a `ping` reply, and to its summary, a record of its own
(§4). The bound on output applies to the whole output the device sends. No selection
applies to a count, which is of every record the device holds; a record selection in a menu the
policy allows counting fails to build (`CountUnderRecordSelection`). The open
policy and `deny_all` have no selections: `selected_fields` is `None` and `selected_records`
empty for every menu.

`authorize` judges one request: `Err(PolicyError::RefusedByFloor(menu))` for a floor menu under a
filter, `Err(PolicyError::OperationRefusedByFloor(menu, operation))` for an operation under the
floor under a filter, `Err(PolicyError::NotAllowed(menu))` for a menu the policy does not allow, or an operation
it does not allow on the menu, `Err(PolicyError::RefusedForLevel(menu, Some(operation)))` for an
action the catalogue gives the menu, under the open policy at read-only,
`Err(PolicyError::TargetMissing(menu, operation))` for an
operation that names a target when the request holds none — each logged as `request_refused` —
and otherwise an `Authorized` (§5) holding the command for the menu, the operation and the
values its request constructor gave it — its target, `ping`'s address and count, `wol`'s MAC
address and interface, and the others of §5 —, whether its secrets are shown, and what the policy selects in it. It is the only public way to obtain a
command for a menu; the session asks the policy the same way, with the device's major version.
It knows no device, so no major version: a menu whose entry differs by major version, or by
platform on v7 (§1), is, once the policy allows it, `Err(PolicyError::MajorVersionUnknown(menu))`, also logged as
`request_refused`. A session judges such a menu by the major version it read at open, and on v7
a menu whose entry differs by platform by the platform it read at open.

**Reading back.** `menus`, `allowed` and `secrets_shown` are in catalogue order, the order of
`Menu::ALL`, each menu once; `branches` in the order of `Branch::ALL`, each once;
`selected_fields` in name order, `comment` among them when a field selection names it;
`selected_records` one entry per `select_records` call, in the order of the calls.

`describe` writes one item per line: `access: read-only` (or `access: read-write`), then, for a
policy started from a named filter, `named filter: configuration` (or `named filter: status`,
`named filter: diagnostics`, `named filter: actions`, `named filter: writing`),
then `allows: nothing`,
`allows menu: /ip/address`, `allows branch: /system (covers: …)`,
`  not covered, under the floor: /system/backup`, `allows operation: /interface: statistics`,
`shows secrets: in no menu` or
`shows secrets: /radius`, then per menu its selections:
`selects fields: /ip/address: address, interface` and
`selects records: /ip/address: interface = "ether1"` or
`selects records: /ip/address: interface is one of "ether1", "ether2"`, and for a list field `selects records: /log: topics holds "info"` — a value in quotes, its
control characters escaped; an empty list is written `nothing`. The open policy writes its access level, `open policy: all_free`,
`allows: every catalogued menu, the floor menus included`,
`allows operations: every operation the catalogue gives each menu` (at read-only, with
` but the actions` at the end) and
`shows secrets: in every menu`. An operation is written by its name, in `describe` and in the
`Display` of a `PolicyError`: `listing`, `statistics`, `monitor`, `monitor-traffic`,
`monitor-slaves`, `counting`, `ping`, `traceroute`, `torch`, `ip-scan`, `mac-scan`,
`bandwidth-test`, `fetch`, `wol`, `reset-counters`, `cable-test`, `disconnect`,
`check-for-updates`, `renew`, `reboot`, `shutdown`, `reset-configuration`, `release`, `install`,
`upgrade`, `follow`, `monitor-follow`, `monitor-traffic-follow`.

---

## 3. Redaction — `redact`

```rust
#[non_exhaustive]
pub struct SensitiveField { pub menu: &'static str, pub field: &'static str }

pub const SENSITIVE_FIELDS: &[SensitiveField]; // MikroTik's list + the crate's additions
pub const SECRET_HINTS: &[&str];               // password pass secret key passphrase psk pin token credential
pub const REDACTED: &str;                      // what a redacted value prints as

pub fn is_sensitive(menu_path: &str, field: &str) -> bool;
pub fn suggests_secret(field: &str) -> bool;
```

`REDACTED` is `[redacted by mikrotik-gate: sensitive field; a policy that shows secrets for this
menu shows it]`. `is_sensitive` is whether `SENSITIVE_FIELDS` holds the field by its exact name
under the exact path; `suggests_secret` whether the name holds one of `SECRET_HINTS` as a
substring, compared case for case.

A field is redacted — `Value::Redacted` in its own place, its name kept — unless the policy
shows secrets for the menu, when it is (1) on `SENSITIVE_FIELDS` for that menu, by exact name;
(2) unknown — on neither that list nor `Menu::ordinary_fields` — in a secret-bearing menu; or
(3) unknown, with a name that holds one of `SECRET_HINTS`. Redaction holds whatever the device
did — omitted, masked or sent the field. It applies to replies and to the records an error
carries. A comment is never redacted: free text is a documented limit. RouterOS v7 leaves sensitive values out of `print` unless `show-sensitive` is given
([MikroTik's manual](https://manual.mikrotik.com/docs/getting-started/configuration-management/list-of-menus-with-sensitive-parameters/)), and the crate never sends it: a policy that shows secrets may
receive none from a v7 device.

Two fields are deliberately shown (FILTER §5): the SNMP community `name` in `/snmp/community`
and `key-val` in `/system/ntp/key`. Neither is on `SENSITIVE_FIELDS`, both are ordinary fields of
their menus, and `community` is not a hint. The SNMP v3 `authentication-password` and
`encryption-password` are redacted.

---

## 4. Replies — `reply`

```rust
#[non_exhaustive]
pub enum Reply { Records(Records), Absent(Menu, Absence), Disconnected(Menu) }
#[non_exhaustive]
pub enum Absence { Device, Version(u32) } // why: the device answered so, or the major version
impl Reply {
    pub fn menu(&self) -> Menu;
    pub fn records(&self) -> Option<&Records>; // None when absent or disconnected
    pub fn is_absent(&self) -> bool;
    pub fn rows(&self) -> &[Record];            // the records; empty when absent or disconnected
    pub fn single(&self) -> Option<&Record>;   // Some only when there is exactly one record
}

pub struct Records { /* private */ }
impl Records {
    pub fn menu(&self) -> Menu;
    pub fn records(&self) -> &[Record];        // the device's order
    pub fn flag_legend(&self) -> &[Flag];      // from the device's `Flags:` line
    pub fn summary(&self) -> Option<&Record>;  // a table's summary line; None for every other form
    pub fn body_may_be_cut(&self) -> bool;     // fetch's data exactly 64512 bytes long
    pub fn unknown_fields(&self) -> Vec<&str>; // each once, in order first met, the summary's last
    pub fn into_records(self) -> Vec<Record>;  // the summary not among them
}

pub struct Record { /* private */ }
impl Record {
    pub fn flags(&self) -> &str;               // as printed: "DR", "*"
    pub fn has_flag(&self, letter: char) -> bool;
    pub fn comment(&self) -> Option<&Value>;   // the `;;;` text; wrapped lines joined by a space, further `;;;` lines by "\n"
    pub fn fields(&self) -> &[Field];          // the device's order
    pub fn field(&self, name: &str) -> Option<&Field>;
    pub fn get(&self, name: &str) -> Option<&Value>;
    pub fn text(&self, name: &str) -> Option<&str>; // UTF-8 and not redacted
}

pub struct Field { /* private */ }
impl Field {
    pub fn name(&self) -> &str;
    pub fn value(&self) -> &Value;
    pub fn is_known(&self) -> bool;
}

#[non_exhaustive]
pub enum Value { Bytes(Vec<u8>), Redacted }
impl Value {
    pub fn as_str(&self) -> Option<&str>;   // valid UTF-8, not redacted
    pub fn as_bytes(&self) -> Option<&[u8]>; // not redacted
    pub fn is_utf8(&self) -> bool;
    pub fn is_redacted(&self) -> bool;
}
impl Display for Value; // printable: control bytes and invalid UTF-8 as \xNN, `\` doubled; Redacted as REDACTED

pub struct Flag { /* private */ }
impl Flag {
    pub fn letter(&self) -> char;
    pub fn meaning(&self) -> &str; // as the device wrote it
}
```

A value is the device's bytes once the output form's quoting and escaping is undone, with no
other conversion. A field the device did not give is absent from the record; an empty value is
`Value::Bytes(vec![])`. A `Single` menu gives exactly one record, with no flags; a `;;;` line
before its first property is the record's comment (`/system routerboard print` after a firmware
upgrade). `Absent` is returned in two cases, and says which. `Absence::Device`: the whole output is
the device's `bad command name` error and it names exactly one of the menu's `may_be_absent`
words. `Absence::Version(major)`: the catalogue holds no entry for the menu on the device's major
version, `major` (§1); nothing was sent.

`Disconnected(menu)` is the outcome of an action that takes the device away
(`Class::TakesDeviceAway`, §5) — rebooting, and the operations under the floor — whose connection
ended after the device accepted the command and before an answer: `Session::request` gives it for
`Transport(Closed)` with `session_ended`, or `Transport(Io)` without `connecting`, in answer to
such an action, when the transport says the device accepted the command
(`Transport::command_sent`, §6); a failure before that — while the channel opens, or before the
device's acceptance arrives — stays the error. It says that the device accepted the command and the connection ended, and never that the
device rebooted: the crate cannot tell it from a connection that broke for another reason at the
same moment. The consumer confirms it on a new session. It has no records.

A reply in the table form (`ping`, `traceroute`, `torch`, `ip-scan`, `mac-scan`, §5) holds one
record per row, in the device's order, its fields named by the header as the device wrote it; a
column with no value in a row gives no field. The last line of `name=value` pairs, when the
device printed one, is `summary`, a record of its own, not among `records`. The policy's
selections and redaction apply to it as to the rows: a record selection by a column keeps no
summary, which holds none of the columns. For an operation the device redraws while it runs —
`traceroute`, `torch`, the scans, `bandwidth-test`, `fetch` — the reply is the last frame, the
state when the operation ended (§6, "What the parser reads"); so is the reply of `cable-test`
and `check-for-updates`, read in the properties form as frames.

`body_may_be_cut` is `true` when the reply is `fetch`'s and the `data` it returns is exactly
64512 bytes long: the device stores at most that much of a body and cuts a longer one without an
error, so such a `data` may be the start of a longer body. It is `false` for a shorter `data`,
for a reply without `data` — a field selection that leaves it out among them —, and for every
other operation.

---

## 5. The session — `session`

```rust
pub const VERSION_COMMAND: &str = "/system resource print";

#[non_exhaustive]
pub enum Operation {
    List, Stats, Monitor, MonitorTraffic, MonitorSlaves, Count, Ping,
    Traceroute, Torch, IpScan, MacScan, BandwidthTest, Fetch, Wol, ResetCounters,
    CableTest, Disconnect, CheckForUpdates, Renew, Reboot,
    Shutdown, ResetConfiguration, Release, Install, Upgrade, // under the floor
    Follow, MonitorFollow, MonitorTrafficFollow,              // streams
}
impl Operation {
    pub fn class(self) -> Class;
    pub fn is_floor(self) -> bool;
}

#[non_exhaustive] pub enum Class { Reads, SendsTraffic, ChangesState, TakesDeviceAway }

pub struct Target { /* private; made only by Target::new */ }
impl Target {
    pub fn new(value: &str) -> Result<Target, ConfigError>; // A–Z a–z 0–9, space, - _ . , : / @ + =
}

pub struct Address { /* private; made only by Address::new */ }
impl Address {
    pub fn new(value: &str) -> Result<Address, ConfigError>; // an IPv4 or IPv6 address, or a DNS name
}

pub struct MacAddress { /* private; made only by MacAddress::new */ }
impl MacAddress {
    pub fn new(value: &str) -> Result<MacAddress, ConfigError>; // six hexadecimal pairs joined by :
}

pub struct Count { /* private; made only by Count::new and Count::default */ }
impl Count {
    pub fn new(value: u32) -> Result<Count, ConfigError>; // 1 to 100, never clamped
}
impl Default for Count; // 5

pub struct DiagnosticDuration { /* private; made only by DiagnosticDuration::new and default */ }
impl DiagnosticDuration {
    pub fn new(value: Duration) -> Result<DiagnosticDuration, ConfigError>; // 1 to 60 whole seconds, never clamped
    pub fn get(self) -> Duration;
}
impl Default for DiagnosticDuration; // 10 seconds

pub struct BandwidthDuration { /* private; made only by BandwidthDuration::new and default */ }
impl BandwidthDuration {
    pub fn new(value: Duration) -> Result<BandwidthDuration, ConfigError>; // 1 to 30 whole seconds, never clamped
    pub fn get(self) -> Duration;
}
impl Default for BandwidthDuration; // 10 seconds

#[non_exhaustive] pub enum BandwidthProtocol { Tcp, Udp }                  // default Tcp
#[non_exhaustive] pub enum BandwidthDirection { Receive, Transmit, Both }  // default Receive

pub struct AddressRange { /* private; made only by AddressRange::new */ }
impl AddressRange {
    pub fn new(value: &str) -> Result<AddressRange, ConfigError>; // a-b of IPv4 with a <= b, or IPv4/0..32
}

pub struct Url { /* private; made only by Url::new */ }
impl Url {
    pub fn new(value: &str) -> Result<Url, ConfigError>; // http:// or https://, a host, a narrow path
}

pub struct StreamDuration { /* private; made only by StreamDuration::new and default */ }
impl StreamDuration {
    pub fn new(value: Duration) -> Result<StreamDuration, ConfigError>; // 1 to 3600 s, never clamped
    pub fn get(self) -> Duration;
}
impl Default for StreamDuration; // 60 seconds

pub struct StreamRecords { /* private; made only by StreamRecords::new and default */ }
impl StreamRecords {
    pub fn new(value: u32) -> Result<StreamRecords, ConfigError>; // 1 to 10000, never clamped
    pub fn get(self) -> u32;
}
impl Default for StreamRecords; // 1000

#[derive(Default)]
pub struct StreamLimits {
    pub duration: StreamDuration,
    pub records: StreamRecords,
}

#[non_exhaustive]
pub enum StreamEnd { Duration, Records, Output, SessionLifetime, DeviceEnded, Absent(Absence) }

pub struct Request { /* private */ }
impl Request {
    pub fn new(menu: Menu, operation: Operation) -> Request;      // without a target
    pub fn list(menu: Menu) -> Request;
    pub fn monitor(menu: Menu, target: Target) -> Request;         // Operation::Monitor
    pub fn monitor_traffic(menu: Menu, target: Target) -> Request; // Operation::MonitorTraffic
    pub fn monitor_slaves(menu: Menu, target: Target) -> Request;  // Operation::MonitorSlaves
    pub fn monitor_follow(menu: Menu, target: Target) -> Request;  // Operation::MonitorFollow
    pub fn monitor_traffic_follow(menu: Menu, target: Target) -> Request; // Operation::MonitorTrafficFollow
    pub fn ping(address: Address, count: Count) -> Request;        // Operation::Ping on Menu::Ping
    pub fn traceroute(address: Address, count: Count) -> Request;  // Operation::Traceroute
    pub fn torch(interface: Target, duration: DiagnosticDuration) -> Request; // Operation::Torch
    pub fn ip_scan(interface: Target, range: AddressRange, duration: DiagnosticDuration)
        -> Request;                                                // Operation::IpScan
    pub fn mac_scan(interface: Target, duration: DiagnosticDuration) -> Request; // Operation::MacScan
    pub fn bandwidth_test(address: Address, duration: BandwidthDuration,
        protocol: BandwidthProtocol, direction: BandwidthDirection) -> Request; // Operation::BandwidthTest
    pub fn fetch(url: Url, idle_timeout: DiagnosticDuration, check_certificate: bool)
        -> Request;                                                // Operation::Fetch
    pub fn wol(mac: MacAddress, interface: Target) -> Request;     // Operation::Wol on Menu::ToolWol
    pub fn reset_counters(menu: Menu, target: Target) -> Request;  // Operation::ResetCounters
    pub fn cable_test(menu: Menu, target: Target) -> Request;      // Operation::CableTest
    pub fn disconnect(menu: Menu, target: Target) -> Request;          // Operation::Disconnect
    pub fn check_for_updates(menu: Menu) -> Request;               // Operation::CheckForUpdates
    pub fn renew(menu: Menu, target: Target) -> Request;           // Operation::Renew
    pub fn reboot() -> Request;                                    // Operation::Reboot on Menu::SystemReboot
    pub fn shutdown() -> Request;                                  // Operation::Shutdown on Menu::SystemShutdown
    pub fn reset_configuration() -> Request;                       // Operation::ResetConfiguration
    pub fn release(menu: Menu, target: Target) -> Request;         // Operation::Release
    pub fn install(menu: Menu) -> Request;                         // Operation::Install
    pub fn upgrade(menu: Menu) -> Request;                         // Operation::Upgrade
    pub fn menu(&self) -> Menu;
    pub fn operation(&self) -> Operation;
}

pub struct Authorized { /* private; only Policy::authorize makes one */ }
impl Authorized {
    pub fn menu(&self) -> Menu;
    pub fn shows_secrets(&self) -> bool;
    pub fn command(&self) -> &Command;
    pub fn read(self, output: Output) -> Result<Reply, GateError>; // only its own command's output
}

pub struct Session<T: Transport> { /* private */ }
impl<T: Transport> Session<T> {
    pub async fn establish(transport: T, policy: Policy) -> Result<Session<T>, GateError>;
    pub fn facts(&self) -> &Facts;
    pub fn policy(&self) -> &Policy;
    pub async fn read(&mut self, menu: Menu) -> Result<Reply, GateError>;
    pub async fn request(&mut self, request: Request) -> Result<Reply, GateError>;
    pub async fn stream(&mut self, request: Request, limits: StreamLimits)
        -> Result<Stream<'_, T>, GateError>; // borrows the session while it is open
    pub fn write(&self, menu: Menu) -> Result<(), GateError>; // the only write call
    pub fn is_closed(&self) -> bool;
    pub async fn close(self) -> Result<(), GateError>;
}
#[cfg(feature = "russh-transport")]
impl Session<russh_transport::RusshTransport> {
    pub async fn connect(options: ConnectOptions, policy: Policy) -> Result<Self, GateError>;
}

pub struct Stream<'s, T: Transport> { /* private; only Session::stream makes one */ }
impl<'s, T: Transport> Stream<'s, T> {
    pub async fn next(&mut self) -> Result<Option<Record>, GateError>; // None: it has ended
    pub fn end(&self) -> Option<StreamEnd>;  // which bound ended it
    pub async fn close(self);
}

pub struct Facts { /* private */ }
impl Facts {
    pub fn version(&self) -> &str;            // as the device wrote it: "7.16.2 (stable)"
    pub fn major(&self) -> Option<u32>;       // chooses a menu's entry where v6 and v7 differ
    pub fn architecture(&self) -> Option<&str>; // "x86_64": chooses a menu's entry by platform on v7
    pub fn host_key(&self) -> Option<&HostKey>;  // the key the device presented, typed
    pub fn extra_algorithms(&self) -> &[ExtraAlgorithm];
}
```

- **Open.** `establish` (and `connect`) runs `VERSION_COMMAND`, keeps the `version` field and
  the `architecture-name` field, and discards the rest. `Facts::architecture` is `None` when
  the read gave no `architecture-name`, or one that is empty or holds anything but printable
  ASCII without spaces; the session opens either way. The read is in the properties form (§6,
  "What the parser reads"). `Facts::version` is the `version` value, printable ASCII with
  spaces allowed; `Facts::major` is the number its leading digits make, `None` when it begins
  with no digit. An output bound to another command is refused as a read refuses it,
  `Policy(OutputOfAnotherCommand)` with `Menu::SystemResource`, whose command `VERSION_COMMAND`
  is. A failure of that read — a device error, unrecognised output on standard error, an exit
  status other than 0, output the parser cannot read,
  no `version` field, a version that is empty or not printable — is the open's error, and the
  session does not exist. Such an error carries no records.
- **`Facts::host_key`** is the key the device presented, with its type — also when the pin was
  a bare fingerprint — so an application can learn the type and store the typed form.
- **A request.** `request` (and `read`, which is `request(Request::list(menu))`) refuses a
  stream — `Operation::Follow`, `Operation::MonitorFollow`, `Operation::MonitorTrafficFollow` —
  as `Policy(WrongCall)`, before the policy is asked; then it calls
  `Policy::authorize`: a floor menu under a filter is `Policy(RefusedByFloor)`, an operation under
  the floor under a filter `Policy(OperationRefusedByFloor)`, a menu the policy does not
  allow `Policy(NotAllowed)`, an action under the open policy at read-only
  `Policy(RefusedForLevel)` with the operation, an operation that names a target without the
  values its request constructor gives it — a target, `ping`'s address and count, `wol`'s MAC
  address and interface, and the others of §5 — `Policy(TargetMissing)`, and the transport is not touched. Then the menu's entry is the one
  for `Facts::major` (§1): a menu the catalogue does not hold on that major version is
  `Reply::Absent(menu, Absence::Version(major))`, and a menu whose entry differs by major version,
  or by platform on v7, when `major()` is `None` is `Policy(MajorVersionUnknown)`; on v7, a menu whose entry differs
  by platform when `architecture()` is `None` is `Policy(PlatformUnknown)`; in each the
  transport is not touched.
  Then the transport runs `Authorized::command`. For an action that takes the device away
  (`Class::TakesDeviceAway`), a connection that ends after the device accepted the command
  (`Transport::command_sent`) and before an answer — `Transport(Closed)` with `session_ended`, or
  `Transport(Io)` without `connecting` — is `Reply::Disconnected(menu)` (§4); a failure before
  the device accepted the command, and every other action and operation, keep the error. `Authorized::read` reads the output:
  0. an output bound to another command than `Authorized::command` → `Policy(OutputOfAnotherCommand)`
     with the authorization's menu, before anything of it is read: one menu's output is never
     read, nor its secrets shown, under another menu's policy;
  1. `OutputEnd::TimedOut` → `Timeout`, with the complete records of what had arrived (list
     form only) and what was dropped; for an action, a timeout of `request` is one of `action`
     (`TimeoutError::ACTION`), whose outcome is unknown;
  2. `OutputEnd::Overflow`, or more than `MAX_OUTPUT_BYTES` → `Protocol`, everything dropped;
  3. output on both standard output and standard error → `Protocol`;
  4. one of the console's error lines (§6, "What the parser reads") → `Reply::Absent` with `Absence::Device` when it is
     `bad command name <word>` and `<word>` is exactly one of the menu's `may_be_absent` words; otherwise
     `Device` with the line; for an action, output whose last line that is not blank ends with
     `[y/N]:`, a confirmation prompt, → `Device` of kind `Prompted` with that line: the crate
     answers no prompt, and nothing was done;
  5. anything else on standard error → `Protocol`;
  6. an exit status other than 0 → `Protocol`, naming the status: never records, never
     `Reply::Absent`;
  7. the form of the menu and the operation, parsed → `Reply::Records`, selected (§2) and
     redacted; or `Protocol` with the records that were complete before the failure. Statistics
     are read in the list form, whatever the menu's shape, monitoring once in the
     properties form, counting in the count form, whose one record is neither selected nor
     redacted, `ping` in the table form, whose rows are the records and whose summary line is
     `Records::summary` (§4), `cable-test` and `check-for-updates` in the properties form as
     frames, the last frame the one record, and `wol` and the other actions in the empty form: no
     output at all is `Reply::Records` with no records, and any output is `Protocol`.
- **A stream.** `stream(request, limits)` reads an operation that does not end on its own
  (COMMANDS §6): `Operation::Follow` on `Menu::Log`, `Operation::MonitorFollow` on a menu that
  has `Operation::Monitor`, `Operation::MonitorTrafficFollow` on `Menu::Interface`. An operation that is not a stream is
  `Policy(WrongCall)`, before the policy is asked, and nothing is sent. Then the policy and the
  catalogue judge it exactly as for `request`, each refusal before the transport is touched;
  then `Transport::open_stream` starts the command (§6) and `stream` returns a `Stream`, which
  borrows the session mutably, so no other request can be made while it is open. Its duration
  is counted from the call. `Stream::next` hands over each record once it is whole — the next
  record has begun, or the device ended the command, so the newest record of a quiet log waits
  for the next one —, read by the strict parser in the list form, or, for a monitor, in the
  properties form as frames, each frame one record, whole once a field name the frame already
  holds begins the next or the device ended the command,
  selected (§2) and redacted as a reply's records are; nothing unparsed is handed over. In
  order, for each output the transport reads: an output bound to another command than the
  stream's → `Policy(OutputOfAnotherCommand)`; output past `MAX_OUTPUT_BYTES` over the whole
  stream ends it as `StreamEnd::Output`, that output dropped, not read; output on both
  standard output and standard error, over the whole stream, → `Protocol`; then its standard
  output is read: one of the console's error lines (§6, "What the parser reads"), as the whole
  output before a record has begun, → the end `StreamEnd::Absent(Absence::Device)`, the channel
  closed, when it is `bad command name <word>` and `<word>` is exactly one of the menu's
  `may_be_absent` words, as a read gives `Reply::Absent`, and `Device` with the line otherwise;
  a record the parser cannot read → `Protocol` with the whole records read before it in the
  same output, selected and redacted, and no shape. Standard error is kept, and judged whenever
  the stream ends: when the device ends the command, and when a bound — `Duration`, `Records`,
  `Output`, `SessionLifetime` — ends it. One of the console's error lines → the end
  `StreamEnd::Absent(Absence::Device)` or `Device`, as above, anything else → `Protocol`,
  carrying no device text; either ends the stream in place of the bound, so an error on standard
  error never ends as a clean bound. When the device ended the command, then an exit status
  other than 0 → `Protocol`, naming the status; then the rest of the standard output is read,
  as above. `Stream::close` consumes the stream and reports nothing: standard error not yet
  judged is dropped with it. Each
  error ends the stream and closes its channel; `end()` stays `None`, and `next` then gives
  `Ok(None)`. `Ok(None)` says it has ended, and `end()` which bound ended it, the first of:
  `Duration`, its `StreamLimits::duration` passed; `Records`, it handed over
  `StreamLimits::records` records — the bound counts the records handed over, after the
  selection, and it ends at the last one; `Output`; `SessionLifetime`, `Timeouts::total`
  passed; `DeviceEnded`, the device ended the command, after which the last record is handed
  over; `Absent`, the menu is absent — `Absence::Device` as above, or `Absence::Version(major)`
  when the catalogue holds no entry for the menu on the device's major version, in which case
  nothing is sent and the stream `stream` returns has already ended. The consumer ends it at any record with `Stream::close`, which takes the stream. At each the crate closes the stream's channel
  (`Transport::close_stream`), so the device stops. `close` closes it at any record and returns
  no device text. A stream dropped open leaves its channel to the transport, which closes it
  before the next command's channel is opened, or at the session's `close`.
  `StreamDuration::new` takes 1 to 3600 seconds and `StreamRecords::new` 1 to 10000, each
  refusing any other value with a `ConfigError`, never clamping it; `StreamLimits::default()`
  is 60 seconds and 1000 records.
- **Order.** One request at a time (`&mut self`); a reply never holds another request's output.
  To share a session between tasks, hold it in a `tokio::sync::Mutex`; better, open one per task.
- **Close** ends the connection and returns no device text; the SSH transport logs
  `ssh_session_closed`. It is
  safe after any error and on a session whose connection has ended: the SSH transport sends the
  disconnect if the connection is still there, waits at most one second for a left channel's
  close and five seconds for the disconnect, and returns `Ok(())` either way. A session dropped without `close` ends its connection too, without the SSH
  disconnect message.
- **The policy is fixed** for the session's life; there is no setter.
- **`write`** is the crate's only write call. Under a policy at `Access::ReadOnly` it fails with
  `Policy(RefusedForLevel(menu, None))`; at `Access::ReadWrite` with
  `WriteNotImplemented(menu)`. It sends nothing, logs nothing and applies no other check: not
  the floor, not the filter's menus, not whether the session is closed.
- **`is_closed`** says whether the session can no longer send: its connection has ended or its
  lifetime has passed. It does no I/O. It does not decide what follows an error: after
  `Transport(Io)` on a live connection, or `Transport(Closed)` without `session_ended`, it may
  still be `false` while `recovery()` says `Reconnect`.

### The session's lifecycle

A session lives for one task, counted from the start of the connection. `Timeouts` bounds
connecting (`connect`, 30 s), each request (`per_request`, 60 s) and the session's life (`total`,
5 minutes). `total` may not exceed `max_total`, the ceiling: 5 minutes by default, settable from 1
to 10 minutes, so a `total` above 5 minutes needs `max_total` raised with it. It has no
keepalive, no retry and no reconnect. Whether it is still usable after an error is said by the
error itself, `GateError::recovery()` (§7): `Retry` when it is, `Reconnect` when a new session is
needed, `ReconnectLater` when the device was not reached or is short of resources. Opening — `connect` or `establish` —
fails, and no session exists, with `Transport(InvalidOptions | HostKey | Negotiation |
UnusableHostKey | AuthRejected)`, `Transport(Io)` with `connecting`, or `Timeout(op: "ssh-connect")` while
connecting, `Timeout(op: "session-ttl")` when `total` runs out before the connection is made,
and, from the version read, with `Policy(OutputOfAnotherCommand)`, `Device`, `Protocol`, `Timeout(op: "request")` with no menu,
`Timeout(op: "session-ttl")`, `Transport(Refused | Io)`, or `Transport(Closed)` — which
`establish` always gives with `session_ended: true`, as no session exists.
**Reconnecting needs the password again:** `ConnectOptions` takes the `SecretString` by value and
the crate wipes it after the login, and `SecretString` is not `Clone`, so an application fetches
the password from its store for each new session.

**Operations.** `Operation::List` lists every record of the menu, with every field the device
gives; every menu has it but `SystemBackup`, which has no read operation, and
`IpFirewallConnection`, which is counted only, and the diagnostics' commands — `Ping`, `ToolWol`
and the others under `/tool` — and the actions' commands — `SystemReboot`, `SystemShutdown`,
`SystemResetConfiguration` —, whose one operation is the command. `Operation::Stats` reads the menu's statistics, for the menus the
catalogue gives it — `Menu::Interface` and `Menu::InterfaceEthernet` — with
`print stats-detail without-paging` on the path: `/interface print stats-detail without-paging`,
`/interface ethernet print stats-detail without-paging`. Its output is read in the list form; another
form is a `Protocol` error, never a reply. `Request::new(menu, operation)` names it; the policy
must allow it (§2).

**Counting**, `Operation::Count`, counts the records the device holds in the menu, for the menus
the catalogue gives it — `Menu::IpRoute`, `Menu::Ipv6Route` and `Menu::IpFirewallConnection` —
with `print count-only` on the path: `/ip route print count-only`. Its output is read in the
count form: exactly one line holding a non-negative whole number in ASCII digits, nothing before
or after it. Empty output, a sign, a space or any other character, more than one line, or a
number greater than `u64` holds is a `Protocol` error, never a reply. The reply is one record
with one field, `count`, holding the digits as the device wrote them; it is never redacted, and
no selection applies to it: the device counts every record it holds. `count` is a field the
crate knows: `Field::is_known` is `true`, and `Records::unknown_fields` is empty. `Request::new(menu,
Operation::Count)` names it; the policy must allow it (§2).

**Monitoring once** names its target, a `Target`, which the crate writes in double quotes where
the catalogue puts it: `Operation::Monitor` on `Menu::InterfaceEthernet`, an Ethernet
interface's link state, `/interface ethernet monitor "<name>" once`, and on `Menu::InterfaceWifi`,
`Menu::InterfaceWireless`,
`Menu::InterfaceLte`, the PPP clients' and the tunnels' menus (§1), the interface's state,
`/interface lte monitor "<name>" once` — for LTE the LTE information, operator, cell, signal,
`imei`, `imsi`, `iccid`; `Operation::MonitorTraffic`
on `Menu::Interface`, an interface's traffic, `/interface monitor-traffic "<name>" once`;
`Operation::MonitorSlaves` on `Menu::InterfaceBonding`, a bond's members,
`/interface bonding monitor-slaves bond="<name>" once`. Its output is read in the properties
form, one record; another form is a `Protocol` error, never a reply. `Request::monitor`,
`Request::monitor_traffic` and `Request::monitor_slaves` make the request, each with its own
operation, so an operation that names no target cannot be given one; a request made with
`Request::new` for an operation that names a target holds none, and is refused as
`Policy(TargetMissing)`, nothing sent. The policy must allow the operation (§2). The command
holds the target, so `Authorized::read` takes only the output of the command with its own
target.

`Target::new` is the only way to make a `Target`. It takes a value of only the characters
`A–Z a–z 0–9`, the space and `- _ . , : / @ + =`, not empty: a name as the device writes it.
Anything else is refused with a `ConfigError` (§7) that does not quote the value. The set leaves
out every character RouterOS reads specially inside a quoted string — `"`, `\`, `$` — so the
value can neither end the string nor run an expression; nothing is escaped.

**Ping**, `Operation::Ping`, is the one operation of `Menu::Ping`, a command without a menu of
its own, and a diagnostic (COMMANDS §4): `/tool ping "<address>" count=<n>` on v7,
`/ping "<address>" count=<n>` on v6, the address in double quotes. Its entry differs by major
version, so `Policy::authorize`, which knows no device, refuses it as `MajorVersionUnknown`; a
session sends the one for the major version it read at open. `Request::ping(address, count)` makes the request, with an `Address` and a `Count`; a
request made with `Request::new(Menu::Ping, Operation::Ping)` holds neither, and is refused as
`Policy(TargetMissing)`, nothing sent. The policy must allow the operation (§2). Its output is
read in the table form (§6, "What the parser reads"): a header line of exactly `SEQ HOST SIZE TTL
TIME STATUS`, the header every example of MikroTik's manual shows
([Ping](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/ping/)), one
record per row, its fields named by the header, and the last line of `name=value` pairs —
`sent`, `received`, `packet-loss` and, when a reply came, `min-rtt`, `avg-rtt`, `max-rtt` — as
`Records::summary` (§4). Another form is a `Protocol` error, never a reply. The device account
needs the `test` policy for it (COMMANDS §2).

`Address::new` is the only way to make an `Address`. It takes an IPv4 or an IPv6 address, as the
standard library reads one, or a DNS name: labels of `A–Z a–z 0–9 -`, each 1 to 63 characters,
none beginning or ending with `-`, joined by single dots, at most 253 characters in all, without
a dot at the end, with a letter in the last label, so `1.2.3` and `999.1.1.1` are no names.
Anything else is refused with a `ConfigError` (§7) that does not quote the
value. Every form it accepts lies inside a `Target`'s set. `Count::new` takes 1 to 100 and refuses
any other number with a `ConfigError`, never clamping it; `Count::default()` is 5. A ping takes
about a second per count, so a count raised beyond what `Timeouts::per_request` covers needs that
limit raised too.

**Traceroute**, `Operation::Traceroute`, is the one operation of `Menu::ToolTraceroute`, a command
without a menu of its own, and a diagnostic (COMMANDS §4): `/tool traceroute "<address>"
count=<n>`, the address an `Address` in double quotes, the count a `Count`, the number of rounds.
`Request::traceroute(address, count)` makes the request. It runs about a second per round, as
`ping` does per count. The device account needs the `test` policy for it (COMMANDS §2).

**Torch**, `Operation::Torch`, on `Menu::ToolTorch`: `/tool torch interface="<name>"
duration=<n>s`, the rates of the traffic passing an interface, per flow; while it runs the device
turns off its fast path and FastTrack
([torch](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/torch/)).
`Request::torch(interface, duration)` makes the request, with a `Target` and a
`DiagnosticDuration`. The device account needs the `sniff` policy for it (COMMANDS §2).

**IP scan**, `Operation::IpScan`, on `Menu::ToolIpScan`: `/tool ip-scan interface="<name>"
address-range=<range> duration=<n>s`, the hosts of a range that answer ARP or ICMP.
`Request::ip_scan(interface, range, duration)` makes the request, with a `Target`, an
`AddressRange` and a `DiagnosticDuration`. **MAC scan**, `Operation::MacScan`, on
`Menu::ToolMacScan`: `/tool mac-scan interface="<name>" duration=<n>s`, the devices heard on an
interface by MikroTik neighbour discovery. `Request::mac_scan(interface, duration)` makes the
request.

`traceroute`, `torch` and the scans are read in the table form, as frames (§6, "What the parser
reads"): the device redraws the table while the operation runs, so the reply is the last frame,
one record per row. Each prints only the columns some row has a value for, which a `Columns:`
line may name first; the header must name columns the catalogue holds for the operation, in its
order — `traceroute`: `#`, `ADDRESS`, `LOSS`, `SENT`, `LAST`, `AVG`, `BEST`, `WORST`, `STD-DEV`,
`STATUS`; `torch`: `CPU`, `VLAN-ID`, `MAC-PROTOCOL`, `IP-PROTOCOL`, `DSCP`, `SRC-ADDRESS`,
`SRC-PORT`, `DST-ADDRESS`, `DST-PORT`, `TX`, `RX`, `TX-PACKETS`, `RX-PACKETS`; `ip-scan`:
`ADDRESS`, `MAC-ADDRESS`, `TIME`, `DNS`, `SNMP`, `NETBIOS`; `mac-scan`: `MAC-ADDRESS`, `ADDRESS`,
`AGE` —, and, after a `Columns:` line, equal it but for `#`, which that line leaves out. Another form is a `Protocol` error,
never a reply.

**Bandwidth test**, `Operation::BandwidthTest`, on `Menu::ToolBandwidthTest`:
`/tool bandwidth-test address=<address> duration=<n>s protocol=<tcp|udp>
direction=<receive|transmit|both>`, against the bandwidth test server of another RouterOS
device. `Request::bandwidth_test(address, duration, protocol, direction)` makes the request,
with an `Address`, a `BandwidthDuration`, a `BandwidthProtocol` and a `BandwidthDirection`; the
crate always sends the protocol and the direction, TCP and `receive` by default. `user` and
`password` are never sent, so the server must ask no login (`authenticate=no`). Its output is
read in the properties form, as frames: the reply is one record, the last frame.

**Fetch** into memory, `Operation::Fetch`, on `Menu::ToolFetch`: `/tool fetch url="<url>"
output=user idle-timeout=<n>s`, then, for an `https` URL, `check-certificate=yes`, or
`check-certificate=no` when the consumer turns the check off; for an `http` URL nothing.
`Request::fetch(url, idle_timeout, check_certificate)` makes the request, with a `Url` and a
`DiagnosticDuration`, the idle timeout. The body comes into the reply, never to a file; `user`,
`password`, `http-auth-scheme`, `dst-path`, `src-path`, `upload`, `http-data`,
`http-header-field` and `http-method` are never sent. Its output is read in the fetched form: the
properties form, as frames, whose last frame — the one record of the reply — holds `status`,
`downloaded` and `data`, the body as text. The device cuts a body longer than 64512 bytes without
an error; `Records::body_may_be_cut` (§4) says when `data` is exactly that long.

Each of these makes its request with its own operation and menu; a request made with
`Request::new` for one holds none of its values, and is refused as `Policy(TargetMissing)`,
nothing sent. The policy must allow the operation (§2).

`DiagnosticDuration::new` takes 1 to 60 whole seconds and `BandwidthDuration::new` 1 to 30;
each refuses any other duration with a `ConfigError` (§7), never clamping or rounding it, and
each is 10 seconds by default. The crate writes it as `<n>s`. A duration raised beyond what
`Timeouts::per_request` covers needs that limit raised too. `AddressRange::new` takes two IPv4
addresses joined by `-`, or an IPv4 address, `/` and a prefix length of 0 to 32 without leading
zeros, and the crate writes it after `address-range=` without quotes. `Url::new` takes `http://`
or `https://`, a host — a DNS name in the form `Address::new` takes, an IPv4 address, or an IPv6
address in `[` `]` — with an optional port of 1 to 65535 written without leading zeros, and a path that begins with `/` and
holds only `A–Z a–z 0–9 - . _ ~ /`, or none; a query (`?`), `&`, a `%` escape, a user name or a
password (`@`), a space and every other character are refused. Each refuses with a `ConfigError`
that does not quote the value.

**Wake-on-LAN**, `Operation::Wol`, is the one operation of `Menu::ToolWol`, a command without a
menu of its own, and a diagnostic (COMMANDS §4): `/tool wol mac=<MAC> interface="<name>"`, the
MAC address after `mac=`, the interface a `Target` in double quotes. It sends one wake-on-LAN
packet as an Ethernet frame on the interface. The interface is required: without it the device
sends the packet as UDP to 255.255.255.255 through its default route, usually out to the
internet ([wol](https://manual.mikrotik.com/docs/cli-reference/tool/wol/)).
`Request::wol(mac, interface)` makes the request; a request made with
`Request::new(Menu::ToolWol, Operation::Wol)` holds neither, and is refused as
`Policy(TargetMissing)`, nothing sent. The policy must allow the operation (§2). Its output is
read in the empty form, as `reset-counters`' is (below). `MacAddress::new` is the only way to
make a `MacAddress`. It takes six pairs of hexadecimal digits, `0–9 A–F a–f`, joined by `:`, kept
as given; anything else is refused with a `ConfigError` (§7) that does not quote the value.

**Resetting counters**, `Operation::ResetCounters`, is an action (COMMANDS §5) on
`Menu::Interface`: it resets an interface's counters, `/interface reset-counters "<name>"`, the
name a `Target` in double quotes. `Request::reset_counters(menu, target)` makes the request; a
request made with `Request::new` holds no target, and is refused as `Policy(TargetMissing)`,
nothing sent. Its output is read in the empty form (§6, "What the parser reads"): no output at
all, with exit status 0, is `Reply::Records` with no records; a console error line the crate
recognises is `Device`, as for every read; any other output is a `Protocol` error, never a reply.
It needs the writing level: a filter at `Access::ReadOnly` that allows it fails to build
(`NeedsWritingLevel`), and the open policy at `ReadOnly` refuses it (`RefusedForLevel`). The
device account needs the `write` policy for it (COMMANDS §2).

**The other actions** (COMMANDS §5) are built the same way, each with its own request
constructor, and each needs the writing level as `reset-counters` does:

| Operation | Menu | Command | Form | Class |
|---|---|---|---|---|
| `CableTest` | `InterfaceEthernet` | `/interface ethernet cable-test "<name>" once` | properties, last frame | `ChangesState` |
| `Disconnect` | `PppActive` | `/ppp active remove "<name>"` | empty | `ChangesState` |
| `CheckForUpdates` | `SystemPackageUpdate` | `/system package update check-for-updates once` | properties, last frame | `ChangesState` |
| `Renew` | `IpDhcpClient` | `/ip dhcp-client renew "<interface>"` | empty | `ChangesState` |
| `Reboot` | `SystemReboot` | `/system reboot` | empty | `TakesDeviceAway` |
| `Shutdown` | `SystemShutdown` (floor) | `/system shutdown` | empty | `TakesDeviceAway`, under the floor |
| `ResetConfiguration` | `SystemResetConfiguration` (floor) | `/system reset-configuration` | empty | `TakesDeviceAway`, under the floor |
| `Release` | `IpDhcpClient` | `/ip dhcp-client release "<interface>"` | empty | `TakesDeviceAway`, under the floor |
| `Install` | `SystemPackageUpdate` | `/system package update install` | empty | `TakesDeviceAway`, under the floor |
| `Upgrade` | `SystemRouterboard` | `/system routerboard upgrade` | empty | `TakesDeviceAway`, under the floor |

A target is a `Target` in double quotes; a request made with `Request::new` for an operation that
names one holds none, and is refused as `Policy(TargetMissing)`, nothing sent. `cable-test` is
classed as changing state because the manual does not say whether it interrupts the link.
Rebooting is in no named filter: a filter allows it only by naming it, with
`allow(Menu::SystemReboot)` and `allow_operation(Menu::SystemReboot, Operation::Reboot)`.
**`is_floor`** is `true` for `Shutdown`, `ResetConfiguration`, `Release`, `Install` and
`Upgrade`: a filter that names one fails to build (`FloorOperationNamed`), a request for one
under a filter is refused (`OperationRefusedByFloor`), and only the open policy at
`Access::ReadWrite` runs them; at `ReadOnly` it refuses them for their level. The crate answers no
prompt: a device that asks to confirm an action is `Device` of kind `Prompted`, and nothing was
done. A connection that ends after an action of `TakesDeviceAway` was sent is
`Reply::Disconnected` (§4). The device account needs the `reboot` policy for rebooting, and
`write` for the other actions (COMMANDS §2).

**Following the log**, `Operation::Follow`, is the first stream (COMMANDS §6) and an operation
of `Menu::Log`: `/log print detail follow without-paging`, the log as it is written, read in the
list form, each record as it comes, with `Session::stream`; `Session::request` refuses it as
`Policy(WrongCall)`. `Request::new(Menu::Log, Operation::Follow)` makes the request. It reads
only, at read-only; the policy must allow it by name (§2), and no named filter holds it. `message`
is a secret field of `/log`, redacted unless the policy shows the menu's secrets.

**Monitoring as a stream**, `Operation::MonitorFollow` on each menu that has
`Operation::Monitor` and `Operation::MonitorTrafficFollow` on `Menu::Interface`, is the
monitor without `once` (COMMANDS §6): `/interface lte monitor "<name>"`,
`/interface monitor-traffic "<name>"`, the target a `Target` in double quotes as for monitoring
once. The device redraws its output while it runs; it is read in the properties form as frames
(COMMANDS §2a), with `Session::stream`: a field name the frame already holds begins the next
frame, and each whole frame is one record, selected and redacted as the record of a reply of
monitoring once is, handed over when the next frame has begun or the device ended the command.
`Session::request` refuses it as `Policy(WrongCall)`. `Request::monitor_follow` and
`Request::monitor_traffic_follow` make the request. It reads only, at read-only; the policy must
allow it by name (§2), and no named filter holds it.

**`class`** says what an operation does to the device (COMMANDS §2): `Class::Reads` for
listing, statistics, monitoring, once or as a stream, counting and following the log; `Class::SendsTraffic`, which
makes the device send or receive traffic, for the diagnostics — `ping`, `traceroute`, `torch`,
`ip-scan`, `mac-scan`, `bandwidth-test`, `fetch` and `wol`;
`Class::ChangesState` for `reset-counters`, `cable-test`, `disconnect`, `check-for-updates` and
`renew`; `Class::TakesDeviceAway` for `reboot` and the operations under the floor, `shutdown`,
`reset-configuration`, `release`, `install` and `upgrade`.
`ChangesState` and `TakesDeviceAway` are actions, and need the writing level; `Reads` and
`SendsTraffic` need read-only.

`Operation` holds these operations today, none with an argument but the checked values its
request constructor gives it; a write goes through `Session::write` (§5), not an operation:

```rust,compile_fail,E0599
let op = mikrotik_gate::Operation::Set;
```

---

## 6. The transport — `transport`

```rust
pub const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
pub const TERMINAL_SUFFIX: &str = "ct";

#[async_trait]
pub trait Transport: Send + Sized {
    async fn run(&mut self, command: &Command) -> Result<Output, GateError>;
    async fn open_stream(&mut self, command: &Command) -> Result<(), GateError> { /* fails */ }
    async fn read_stream(&mut self, deadline: Instant) -> Result<StreamOutput, GateError> {
        /* fails */
    }
    async fn close_stream(&mut self) {}
    async fn close(self) -> Result<(), GateError>;
    fn host_key(&self) -> Option<HostKey> { None }
    fn extra_algorithms(&self) -> Vec<ExtraAlgorithm> { Vec::new() }
    fn is_closed(&self) -> bool { false }
    fn command_sent(&self) -> bool { false } // whether the device accepted the last run's command
}

pub struct Command { /* private; built only by the crate */ }
impl Command { pub fn as_str(&self) -> &str; }
impl Display for Command;

pub struct Output { /* private: the command, standard output, standard error, exit status, end */ }
impl Output {
    pub fn new(command: &Command, stdout: Vec<u8>, stderr: Vec<u8>, exit_status: Option<u32>,
               end: OutputEnd) -> Output;
}
impl Debug for Output; // the command and lengths, never the device's text

#[non_exhaustive]
pub enum OutputEnd {
    Complete,
    TimedOut { op: &'static str, limit: Duration },
    Overflow { dropped: usize },
}

pub struct StreamOutput { /* private: the command, standard output, standard error, end */ }
impl StreamOutput {
    pub fn new(command: &Command, stdout: Vec<u8>, stderr: Vec<u8>, end: StreamOutputEnd)
        -> StreamOutput;
}
impl Debug for StreamOutput; // the command and lengths, never the device's text

#[non_exhaustive]
pub enum StreamOutputEnd {
    Running,
    Deadline,
    SessionLifetime,
    DeviceEnded { exit_status: Option<u32> },
}
```

A transport carries a command the crate built and returns what the device wrote; it never sees
the request or the policy. `run` is called only with the command of an `Authorized` request, and
once at open with the version read. The time limits are the transport's to keep; the session's
one clock is a stream's duration, which it gives `read_stream` as a deadline. A transport the consumer writes gets the same guarantees: it cannot obtain a command
the policy did not allow, and what it returns goes through the parser and redaction. The crate's
own implementation is `russh_transport::RusshTransport`.

A transport that ends an output `OutputEnd::TimedOut` sets `op` to `TimeoutError::REQUEST` when
its time limit for the command ran out — on a read, `recovery()` is then `Retry` and the session
stays usable; on the version read at open, `Reconnect`; on an action, the session makes it
`TimeoutError::ACTION`, whose outcome is unknown: `Reconnect` — or to `TimeoutError::SESSION_TTL` when
the session's lifetime ran out: `Reconnect`. `limit` is the limit that ran out.

`Output::new` is how a transport returns what the device wrote, bound to the command it was
given; `Command::as_str` is the line to send. **An output is read only as the answer to its own
command**: `Authorized::read` refuses an output bound to another command as
`Policy(OutputOfAnotherCommand)`, and the version read at open does the same, so a transport —
the crate's or the consumer's — cannot have one menu's output read, or its secrets shown, under
another menu's policy. **An `Output` cannot be read outside the crate**: its fields are private and it has no
accessor, so a consumer that runs a transport itself — `RusshTransport::connect` and `run` —
still gets the device's text only through `Authorized::read`, the parser and redaction:

```rust,compile_fail,E0616
use mikrotik_gate::{Access, Menu, Output, OutputEnd, Policy, Request};
let policy = Policy::builder(Access::ReadOnly).allow(Menu::SystemIdentity).build().unwrap();
let authorized = policy.authorize(Request::list(Menu::SystemIdentity)).unwrap();
let output = Output::new(authorized.command(), b"secret".to_vec(), Vec::new(), Some(0),
                         OutputEnd::Complete);
let raw = output.stdout;
```

**A stream** (§5) runs on the transport's stream methods. `open_stream` starts the command of
an `Authorized` stream and returns once it runs; while it is open the transport runs nothing
else, and a stream left open is closed before the next command starts and at `close`.
`read_stream(deadline)` waits until output arrives, the device ends the command, `deadline`
passes or the session's lifetime does, and returns a `StreamOutput`, bound to the stream's command
as an `Output` is: what the device wrote since the last read, and `StreamOutputEnd::Running`,
`Deadline`, `SessionLifetime` or `DeviceEnded` with the exit status, if the device sent one.
`close_stream` closes the stream, which stops its command on the device, and returns no device
text. The three have default bodies, so a transport written before streams compiles unchanged:
`open_stream` and `read_stream` fail as `Transport(InvalidOptions)` — the transport cannot run a
stream, and nothing is sent — and `close_stream` does nothing. A `StreamOutput` cannot be read
outside the crate either: its fields are private and it has no accessor.

Neither `Command` nor `Authorized` can be built outside the crate:

```rust,compile_fail,E0451
let command = mikrotik_gate::Command { text: String::from("/user print") };
```

`HostKey::new` refuses a fingerprint not of the form `SHA256:` and 43 base64 characters, the
base64 of 32 bytes without padding, whose last is one of `A E I M Q U Y c g k o s w 0 4 8`
(the `Err` text does not echo it); `HostKey::from_str` refuses text that is not
`<type> <fingerprint>` or a bare fingerprint, and `HostKeyType::from_str` and `ExtraAlgorithm::from_str` an unknown
name, and `SshPolicy::from_str` an unknown form, an algorithm name it does not know, an empty
`custom:` list (the default set is `modern`) or a name given twice; its error names no part of the text but an algorithm named twice.
`ConnectOptions::new` sets port 22, `SshPolicy::Modern` and `Timeouts::default()`, and checks
nothing; `with_port`, `with_ssh_policy` and `with_timeouts` return the options with that one value
set. `ConnectOptions::validate` checks the host (not empty, no whitespace or control character),
the port (not 0), the user name (not empty, no `+` or control character) and `Timeouts::validate`,
and returns the first problem without echoing the host or the user name; `RusshTransport::connect`
runs this check first, and only this one: it refuses with `InvalidOptions` holding exactly the text
`validate()` gives (§8). `Timeouts::validate` returns the first limit out of range, with
the value and the range; nothing is clamped. It checks, in order: `max_total` from `MIN_CEILING`
to `MAX_CEILING`; `total` from one second to `max_total`; `connect`, then `per_request`, from one
second to `MAX_CEILING`; last, `connect` no longer than `total`. In a `custom:` list,
`SshPolicy::from_str` skips an empty name between commas, so `custom:,` is the empty list.

### Connecting

```rust
pub struct ConnectOptions {
    pub host: String,                 // no whitespace, no control character
    pub port: u16,                    // 22 by default; 0 refused
    pub username: String,             // no '+', no control character, not empty
    pub password: krypto::SecretString,
    pub host_key: HostKey,            // required
    pub ssh_policy: SshPolicy,        // Modern by default; commonly Legacy for RouterOS v6
    pub timeouts: Timeouts,
}
impl ConnectOptions {
    pub fn new(host: impl Into<String>, username: impl Into<String>,
               password: krypto::SecretString, host_key: HostKey) -> ConnectOptions;
    pub fn with_port(self, port: u16) -> ConnectOptions;
    pub fn with_ssh_policy(self, ssh_policy: SshPolicy) -> ConnectOptions;
    pub fn with_timeouts(self, timeouts: Timeouts) -> ConnectOptions;
    pub fn validate(&self) -> Result<(), ConfigError>;
}
impl Debug for ConnectOptions; // the password as "[secret]"

#[non_exhaustive]
pub enum HostKeyType { Ed25519, EcdsaP256, EcdsaP384, EcdsaP521, Rsa }
impl HostKeyType {
    pub const ALL: &'static [HostKeyType];
    pub fn name(self) -> &'static str; // "ssh-ed25519", "ecdsa-sha2-nistp256", …, "ssh-rsa"
}
impl Display for HostKeyType; impl FromStr for HostKeyType;

pub struct HostKey { /* private */ }
impl HostKey {
    pub fn new(key_type: HostKeyType, fingerprint: &str) -> Result<HostKey, ConfigError>;
    pub fn fingerprint_only(fingerprint: &str) -> Result<HostKey, ConfigError>;
    pub fn key_type(&self) -> Option<HostKeyType>; // always Some for an observed key
    pub fn fingerprint(&self) -> &str;              // "SHA256:" + 43 base64 characters
}
impl Display for HostKey;  // "ssh-ed25519 SHA256:…", or the bare fingerprint without a type
impl FromStr for HostKey;  // either form; Err = ConfigError

#[non_exhaustive]
pub enum ExtraAlgorithm {
    KexEcdhNistp256, KexEcdhNistp384, KexEcdhNistp521,
    KexDhGroup14Sha1, KexDhGroupExchangeSha1, KexDhGroup1Sha1,
    CipherAes128Gcm, CipherAes128Cbc, CipherAes192Cbc, CipherAes256Cbc,
    MacHmacSha1, MacHmacSha1Etm,
    HostKeySshRsa, // "ssh-rsa": RSA host-key signatures with SHA-1
}
impl ExtraAlgorithm {
    pub const LEGACY: &'static [ExtraAlgorithm]; // SHA-1 key exchanges, AES-CBC, SHA-1 MACs, ssh-rsa; stronger first
    pub const ALL: &'static [ExtraAlgorithm];
    pub fn name(self) -> &'static str; // the SSH name
}
impl Display for ExtraAlgorithm; impl FromStr for ExtraAlgorithm;

#[non_exhaustive]
pub enum SshPolicy {
    Modern,                       // default: the library's set without ssh-rsa; RouterOS v7
    Legacy,                       // Modern + ExtraAlgorithm::LEGACY; commonly RouterOS v6
    Custom(Vec<ExtraAlgorithm>),  // Modern + exactly these
}
impl SshPolicy {
    pub fn extra_algorithms(&self) -> Vec<ExtraAlgorithm>; // what it adds to Modern, in order
    pub fn is_legacy(&self) -> bool; // allows any of ExtraAlgorithm::LEGACY, ssh-rsa included
}
impl Default for SshPolicy;  // Modern
impl Display for SshPolicy;  // "modern", "legacy", "custom:<name>,<name>…"
impl FromStr for SshPolicy;  // the same forms; Err = ConfigError

pub struct Timeouts {
    pub connect: Duration,     // ≥ 1s, ≤ MAX_CEILING, ≤ total; default 30s
    pub per_request: Duration, // ≥ 1s, ≤ MAX_CEILING; default 60s
    pub total: Duration,       // ≥ 1s, ≤ max_total; default 300s
    pub max_total: Duration,   // MIN_CEILING..=MAX_CEILING; default 300s
}
impl Timeouts {
    pub const MIN_CEILING: Duration; // 60s
    pub const MAX_CEILING: Duration; // 600s
    pub fn validate(&self) -> Result<(), ConfigError>;
}
impl Default for Timeouts;
```

The password is a `SecretString` and nothing else:

```rust,compile_fail,E0308
let options = mikrotik_gate::ConnectOptions::new(
    "192.0.2.1", "reader", String::from("plain text"),
    "ssh-ed25519 SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s".parse().unwrap(),
);
```

### What the parser reads

The parser is crate-internal. It reads:

- **the list form** — an optional `Flags: L - meaning, …` legend; records that begin with their
  number (0, 1, 2 in order, beginning no further right than the first record's number ended —
  a deeper-indented line continues a record), then flags (upper-case letters — once a `Flags:`
  legend is read, only its letters, lower-case ones included — and `*` for a default entry), then a `;;; comment` to the end of the line or
  `name=value` fields; further fields on lines that begin with a space. A value is `"quoted"`
  with the console's escapes (`\" \\ \n \r \t \a \b \f \v \$ \? \_` and `\XX`, two upper-case
  hex digits), or unquoted to the next space, holding no `"` or `\`; a word that holds no `=`,
  `"` or `\`, after an unquoted value, continues it with one space. A token the console cuts at the line's end — the line ends with
  it, no space after, and the next line goes on with it indented deeper than the record's fields
  (where its first field, or its `;;;` marker, begins) — is joined back with no separator, a
  quoted one included. Outside a quote, such a next line that begins with a field name and `=`
  fails the reply: it could be the value's rest or a field. Before the first field, a line
  indented to where the comment's text began continues the comment, joined by a space — unless
  its first token is a field name and `=`, which fails the reply — and a further `;;;` line adds
  a line to it, joined by a line feed. A field name is lower-case letters, digits, `.` and `-`,
  and does not begin with `-`; a record number has at most nine digits. The legend's entries
  are separated by `,` or `;`, in ASCII, each a letter or `*`, ` - ` and a meaning, and a line of
  further entries before the first record continues the legend. Blank lines are skipped, and no
  output at all is a list with no records;
- **the properties form** — one `name: value` per line, trailing spaces removed, after an
  optional `;;;` comment line. A name is as a field name in the list form, followed by `: ` and
  the value, or by `:` and the line's end for an empty value; blank lines are skipped, and
  output that holds no property fails the reply. For an operation the device redraws, `bandwidth-test`,
  `cable-test` and `check-for-updates`, it is read as frames: a field name the frame already holds begins a new frame, each frame is read as
  strictly as one record, and the reply is the last frame;
- **the fetched form**, for `fetch` — the properties form as frames, whose last frame holds
  `status`, `downloaded` and `data`; a last frame without one of them fails the reply;
- **the count form** — exactly one line holding a non-negative whole number in ASCII digits, no
  greater than `u64` holds, nothing before or after it;
- **the table form** — for `ping`, a header line of exactly the column names the catalogue
  expects, with no `Columns:` line; for `traceroute`, `torch` and the scans, an optional
  `Columns: NAME, NAME` line, then a header line of names from the catalogue's list for the
  operation, in its order, equal to the `Columns:` line but for `#`, which that line leaves out.
  Then one row per line, then an optional last line of `name=value` pairs, the summary. A run of
  text in a row — the characters between spaces — belongs to the column whose name it overlaps in
  the header line, since the device aligns some columns to the right; runs one after another in
  one column are its value, the spaces between them included (`2000 (btserv)`), and the last
  column takes the rest of the row, spaces included, trailing spaces removed. For `traceroute`,
  `torch` and the scans, which the device redraws while they run, a `Columns:` line or a header
  line begins a new frame; each frame is read as strictly as one table, and the reply is the last
  frame. Another header, a header that differs from its `Columns:` line, a `Columns:` line not
  in its form or with no header after it, a second header line for `ping`, a blank line, a run
  that overlaps no column's name or more than one, or one left of the run before it, or a field
  twice in the summary fails the reply, and so does output with no header line at all;
- **the empty form** — an action's success, and `wol`'s: no output at all, read as a reply with
  no records.
  Any output, a line end alone included, fails the reply;
- **the console's error lines** — `bad command name <word>`, `syntax error`,
  `expected end of command`, `not enough permissions` with an optional ` (<n>)`, each with an
  optional ` (line <n> column <n>)`, as the whole output: one line, blank lines aside, in ASCII,
  its trailing spaces removed — `<word>` lower-case letters, digits and `-`, each `<n>` digits —,
  on standard output or, when standard output is empty, on standard error;
- **a confirmation prompt**, in answer to an action — output whose last line that is not blank,
  its trailing spaces removed, ends with `[y/N]:` and holds only printable ASCII, with or without
  a line end after it; the lines before it are not kept.

The forms cannot tell every case apart, and in these the reply is not what the device holds:

- **The one-space join.** A word joined to an unquoted value with one space — v6 prints a
  reference to a name with spaces unquoted — gives two spaces inside the name back as one, and a
  word of the name that begins with a field name and `=` is read as a field: a wrong value, no
  error; another word of it that holds `=`, `"` or `\` fails the reply (`Protocol`).
- **An unescaped `"`.** Published v7 output does not escape a `"` inside a quoted value, and
  nothing in the form tells it from the closing quote: such a record fails the reply
  (`Protocol`) where the parser cannot read it, and a value shaped `x" name="y` reads as two
  fields — a wrong value, no error — unless that name appears again in the record.
- **A break read as a cut.** A line that ends in an unquoted value with no space after it,
  followed by a line indented deeper than the record's fields, is read as a token the device cut
  there: where the device broke the line between two words of the value instead, they come back
  joined with no space — a wrong value, no error — or, when the second word begins with a field
  name and `=`, the reply fails (`Protocol`).
- **A value cut short with `>`.** An unquoted value the device cut short with `>` and did not
  continue, as published output in a wide terminal shows, comes back as the cut text with its
  `>` — a wrong value, no error; a quoted one so cut fails the reply (`Protocol`).
- **The properties form** cannot tell a value's trailing spaces from the console's: they are
  removed. A value in it is taken as the device printed it, without unescaping.

Anything else fails: a line it cannot place, an unclosed quote, an unknown escape, a record
number out of order, a field twice in a record, a legend that names a letter twice or holds more
than 64 entries, output that does not end with a line end, and every control character but the
line end. What a failure drops begins where the first unaccepted record began — in the
properties form and the count form, at the output's start; in the table form, at the line the
parser stopped at — and runs to the output's end.

---

## 7. Errors — `error`

```rust
#[non_exhaustive]
pub enum GateError {
    Policy(PolicyError),
    Transport(TransportError),
    Device(DeviceError),
    Protocol(ProtocolError),
    Timeout(TimeoutError),
    WriteNotImplemented(Menu), // a write under the writing level; nothing was sent
}
impl Display for GateError; impl std::error::Error for GateError;
impl Display for PolicyError; impl Display for TransportError; impl Display for DeviceError;
impl Display for ProtocolError; impl Display for TimeoutError; impl Display for Dropped;
// PolicyError, TransportError, DeviceError, ProtocolError, TimeoutError, ConfigError:
// impl std::error::Error
impl From<PolicyError> for GateError; impl From<TransportError> for GateError;

#[non_exhaustive]
pub enum PolicyError {
    FloorMenuNamed(Menu),
    FloorOperationNamed(Menu, Operation), // an operation under the floor allowed in a filter
    SecretsForMenuNotAllowed(Menu),
    SelectionForMenuNotAllowed(Menu),
    UnknownField(Menu, &'static str),              // the field a selection names
    RecordSelectionOnSecretField(Menu, &'static str),
    OperationNotAllowed(Menu, Operation), // allowed for a menu not allowed, or one without it
    CountUnderRecordSelection(Menu), // counting allowed in a menu the policy selects records in
    NeedsWritingLevel(Menu, Operation), // an action allowed in a filter at read-only
    RefusedByFloor(Menu),
    OperationRefusedByFloor(Menu, Operation), // an operation under the floor requested under a filter
    NotAllowed(Menu),
    RefusedForLevel(Menu, Option<Operation>), // a write (None) under a read-only policy, or an action under the open policy at read-only
    TargetMissing(Menu, Operation), // an operation that names a target, requested without one
    OutputOfAnotherCommand(Menu), // a read handed the output of another command
    MajorVersionUnknown(Menu),    // the menu's entry differs by major version, or by platform on v7, and the major version is not known
    PlatformUnknown(Menu),        // on v7 the menu's entry differs by platform, which is not known
    WrongCall(Menu, Operation),   // a stream through Session::request, or a request through stream
}

#[non_exhaustive]
pub enum TransportError {
    InvalidOptions(String),
    HostKey { pinned: HostKey, observed: Option<HostKey>, certificate: bool, detail: String },
    Negotiation {
        kind: NegotiationKind,              // the kind that had no algorithm in common
        offered: Vec<String>,               // the device's offer for that kind, in its order
        pinned_type: Option<HostKeyType>,   // the pin's type, or the type the probe asked for
        probe: bool,                        // from observe_host_key: nothing was pinned
        detail: String,
    },
    UnusableHostKey { certificate: bool, detail: String }, // a host key that cannot be used
    AuthRejected { username: String, remaining_methods: Vec<String>, partial_success: bool },
    Refused { detail: String, resource_shortage: bool }, // resource_shortage: a transient refusal
    Closed { detail: String, session_ended: bool }, // false: only the command's channel closed
    Io { detail: String, connecting: bool },        // connecting: no session existed
}
impl TransportError {
    pub fn suggests_legacy(&self) -> bool;
}

#[non_exhaustive]
pub enum NegotiationKind { KeyExchange, HostKey, Cipher, Mac, Unknown }

#[non_exhaustive]
pub enum DeviceErrorKind { BadCommand, SyntaxError, ExpectedEnd, NotEnoughPermissions, Prompted }

#[non_exhaustive]
pub struct DeviceError { pub menu: Option<Menu>, pub kind: DeviceErrorKind, pub message: String }
#[non_exhaustive] pub struct ProtocolError {
    pub menu: Option<Menu>, pub detail: String, pub records: Vec<Record>, pub dropped: Option<Dropped>,
    pub shape: Option<String>, // the masked shape of what could not be read; never a value
}
#[non_exhaustive] pub struct TimeoutError {
    pub op: &'static str, pub limit: Duration, pub menu: Option<Menu>,
    pub records: Vec<Record>, pub dropped: Option<Dropped>,
    pub reached: bool, // ssh-connect: the TCP connection was made, the handshake or login ran out
}
impl TimeoutError {
    pub const CONNECT: &'static str = "ssh-connect";     // connecting, and the enrollment probe
    pub const REQUEST: &'static str = "request";         // one command and its output
    pub const ACTION: &'static str = "action";           // a request for an action; its outcome unknown
    pub const SESSION_TTL: &'static str = "session-ttl"; // the session's lifetime
}
#[non_exhaustive] pub struct Dropped { pub at: usize, pub len: usize }

pub struct ConfigError { /* private */ }
impl ConfigError {
    pub fn message(&self) -> &str;
    pub fn recovery(&self) -> Recovery; // always FixConfig
}

#[non_exhaustive]
pub enum Recovery {
    Retry, Reconnect, ReconnectLater, FixConfig, FixAccount, ReEnroll, UseLegacy, Report,
}
impl Display for Recovery; // a short text for an operator: "open a new session, with a fresh password"
impl GateError {
    pub fn recovery(&self) -> Recovery;
}
```

| Case | When | What the device saw |
|---|---|---|
| `Policy` | A policy could not be built, the policy refused a request, a read was handed the output of another command (`OutputOfAnotherCommand`), or a request was made through the call that does not read its operation (`WrongCall`: a stream through `Session::request`, an operation that is not one through `Session::stream`) | Nothing; for the output of another command, that command |
| `Transport` | Options refused before connecting, or a stream asked of a transport that cannot run one (`InvalidOptions`); host key not the pin (`HostKey`, with the key the device presented, and `certificate` set when it came as a host certificate, which is never accepted); no algorithm of one kind in common (`Negotiation`, with the kind and every name the device offered for it, and `probe` when it came from the enrollment probe); a host key the crate cannot use (`UnusableHostKey`: to the enrollment probe, a host certificate or a key of an unknown type; to the probe or a connection, a key the device did not prove it holds — a bad signature, never read as another key); login refused or incomplete (`AuthRejected`, `partial_success` when the password was accepted and more is required); a channel or the command refused (`Refused`, `resource_shortage` when the device gave a resource shortage as the reason it opened no channel); a command that did not complete (`Closed`: `session_ended` when the connection ended, not when only its channel closed or the command ended on a signal); the network or SSH failed (`Io`: `connecting` while connecting, when no session existed; otherwise on an established connection, its state unknown) | A connection, and the command only when the failure came while it ran (`Refused`, `Closed`, or `Io` on an established connection) |
| `Device` | One of the console's error lines, other than an absent menu; a confirmation prompt in answer to an action (`Prompted`: the crate answers none, and nothing was done) | The command |
| `Protocol` | Output the parser could not read, output past the bound, output on both standard output and standard error, output on standard error the crate does not recognise, an exit status other than 0 with output that is not a console error, or a version read without a printable `version` field | The command |
| `Timeout` | `ssh-connect` (`TimeoutError::CONNECT`), `request` (`REQUEST`), `action` (`ACTION`: a request for an action, which may or may not have been done) or `session-ttl` (`SESSION_TTL`) ran out; a session-ttl refusal of a request names the menu | Possibly the command |
| `WriteNotImplemented` | A write through `Session::write` under a policy at the writing level: writing is not implemented yet | Nothing |

### What to do: `recovery()`

`GateError::recovery()` answers what to do from the error alone — the caller tracks neither the
phase nor `Session::is_closed`. `ConfigError::recovery()` is always `FixConfig`; a
`SecretError` from `SecretString::from_string` is `FixConfig` too. `Recovery` is
`#[non_exhaustive]`: treat a wildcard arm as `Recovery::Report`. This table is the same in the
crate documentation, and a test holds it to the code:

| Error | `recovery()` | What to do |
|---|---|---|
| `Transport(HostKey)` without `certificate`; `Transport(Negotiation)` of kind `HostKey` under a typed pin, unless `suggests_legacy()` | `ReEnroll` | not the pinned key: re-enroll only after an operator has confirmed it on the device |
| `Transport(Negotiation)` with `suggests_legacy()` | `UseLegacy` | store `SshPolicy::Legacy` for the device, if the operator accepts older algorithms |
| `Transport(AuthRejected)`; `Device` of kind `NotEnoughPermissions` | `FixAccount` | fix the account: user, password, no SSH key, a group with the `ssh` and `read` policies, `test` for ping, `reboot` for rebooting, and `write` for the other actions |
| `Transport(InvalidOptions)`; `Transport(Refused)` without `resource_shortage`; `Transport(HostKey)` or `Transport(UnusableHostKey)` with `certificate`; `Transport(Negotiation)` of kind `HostKey` from the enrollment probe under a key type, unless `suggests_legacy()`; `Policy(_)`; `WriteNotImplemented`; `ConfigError`; `SecretError` | `FixConfig` | fix the stored settings, the device's SSH service or host-key setting, the policy in code, or the process's locked-memory limit |
| `Transport(Io)` with `connecting`; `Timeout` of `ssh-connect`; `Transport(Refused)` with `resource_shortage` | `ReconnectLater` | the device was not reached, or is short of resources: try again later, backing off — seconds at first, longer each time up to a cap, never a tight loop |
| `Transport(Io)` without `connecting`; `Transport(Closed)`; `Timeout` of `session-ttl`; `Timeout` of `request` with no menu (the version read at open); `Timeout` of `action` (the action may or may not have been done: find out on the new session); `Timeout` of any other tag, from a consumer's transport | `Reconnect` | open a new session, with a fresh password |
| `Timeout` of `request` with a menu | `Retry` | the session is usable: retry the read, while `is_closed()` is `false` |
| `Protocol(_)`; `Device` of kind `BadCommand`, `SyntaxError`, `ExpectedEnd` or `Prompted`; `Transport(UnusableHostKey)` without `certificate`; any other `Negotiation`; a variant a later release adds | `Report` | report the error text — it holds no values — with the device's version |

`Retry` holds only while the session is open; once `is_closed()` is `true`, a new session is
needed. `Reconnect` may follow at once. `ReconnectLater` waits: a first wait of seconds, longer
each time up to a cap of minutes, never a tight loop.

`TransportError::suggests_legacy()` is `true` only when `SshPolicy::Legacy` would offer an
algorithm the device offered for the kind that had none in common: a key exchange, cipher or MAC
of `ExtraAlgorithm::LEGACY`, or `ssh-rsa` when the pin is an RSA key or has no type. A device
that offers no host key of the pinned type is a host-key change (`ReEnroll`), not a case for
Legacy; from the enrollment probe, it is the key type asked for that is wrong (`FixConfig`).

**Every `GateError`'s `Display` ends with what to do**, after its last ` — ` — every text holds exactly
one — consistent with that table. `Policy` names the menu or the access level and what to change
in the policy. A host-key mismatch says to treat it as a host-key change and re-enroll only after
an operator has confirmed the key; a host certificate, that the device must present its plain
host key. A host-key negotiation under a typed pin, unless `suggests_legacy()`, says "the device
offers no host key of the pinned type <type> (it offered <names>)" — "(the SSH library did not
say what it offered)" when `offered` is empty — that the password was not sent, and to treat it
as a host-key change; from the probe, "the device has no host key of type <type> (…)" and to
enroll without a key type, or with the type it offers. `UnusableHostKey` says what the device
presented: with `certificate`, that nothing was pinned; without it, that no key was accepted,
that no password was sent, and to report it. `AuthRejected` says to check the user and the password, with no `+`
in the user name and no SSH key assigned to the account, or, with `partial_success`, that the
account must log in with a password alone. `Negotiation`, when `suggests_legacy()`, ends "connect
with SshPolicy::Legacy", after "the device offers only older algorithms (<names>)" when the offer
holds nothing else, or "SshPolicy::Legacy meets the device's offer (older algorithms: <names>)"
when it holds other algorithms too; otherwise it says to report it — with an empty `offered` it
claims no missing algorithm. `InvalidOptions` says what is wrong, that nothing was sent, and to
fix the connection options; `Refused` to check the SSH service and the `ssh` policy, or, with
`resource_shortage`, that the device is short of resources and to try again later, backing off; `Closed`
that the session has ended, or that the command did not complete, and that a new session is
needed; `Io` while connecting that the device was not reached and to try again
later, and otherwise that the connection's state is unknown and a new session is needed; `Device`
by its kind (`NotEnoughPermissions`: the account's group needs at least the `ssh` and `read`
policies, `test` for ping, `reboot` for rebooting, and `write` for the other actions; `BadCommand`: the device does not know the command's path, to report it with the device's version); `Protocol` to
report it with the device's version, and with the shape when there is one — output past the
bound and output on both streams say so in the text and carry no shape; `Timeout` by its tag,
`ssh-connect` that the device was not reached in time — or, with `reached`, that it was reached
but did not answer in time — `request` during a read that the session is usable, `request` at
open that no session was opened, `action` that the action may or may not have been done and to
find out on a new session, `session-ttl` to open a new session or raise `Timeouts::total`, and
any other tag, from a consumer's transport, to open a new session. An application that logs
`error.to_string()` gives its operator the action.

`GateError`'s `Display` begins with its case — `policy: `, `transport: `, `device: `,
`protocol: `, `timeout: ` — followed by the inner error's text; `WriteNotImplemented` says that
writing is not implemented yet and nothing was sent for the menu, and to leave the write out
until the crate writes. `Device` of kind `SyntaxError` or `ExpectedEnd` says that the device did
not accept the command and to report it with the device's version; of kind `Prompted`, that the
device asked for a confirmation, which the crate never gives, so nothing was done, and to report
it. `Dropped`'s `Display` is `<len> bytes dropped from offset <at>`, which `Protocol` and
`Timeout` write in parentheses.

**`ProtocolError::shape`** shows what could not be read without its data: the offending line
and the line before it, as `line <n>: «…»; line <n>: «…»`. Each is cut at 200 characters of the
masked text, marked ` [cut]`, so what fits before a cut never depends on the length of a
redacted value. What stays as it is is decided by an allow-list:

- `=`, `:`, `"`, `\` and spaces, wherever they are;
- in the list form, only on a line the parser itself accepted as the start of a record, and
  only before the point where the parser stopped: its record number; a word of at most four
  flag letters right after it, each named by the reply's own `Flags:` legend; the `;;;` marker;
  and a field name the catalogue lists for the menu, directly before its `=`, at a field's
  place;
- in the properties form, only on a line the parser accepted as a property: a field name the
  catalogue lists for the menu as its first word, directly before its `:`.

Every other byte becomes its class — a letter `a`, a digit `9`, a control byte `^`, anything else
`*` — lengths kept: every value, all comment text, every other word, everything after the point
where the parser stopped, every line the parser did not accept as a record's start or a property
(continuation lines, a wrapped comment, a record number out of order), and all of standard error.
A secret's value — of a field the catalogue lists as secret for the menu, or whose name holds one
of `SECRET_HINTS` — is `[redacted]`, empty or not, without its length or its characters'
classes, and so is every word that continues an unquoted one up to the next field. In a
secret-bearing menu every value, every word that is not a name, every comment, and every line or
rest of a line without structure is `[redacted]`. A quote is followed to its close, so nothing
inside a value passes as a name or a field's place. The shape is in `Display` and in the
`reply_not_understood` debug event, so a format mismatch can be fixed from an application's log;
no value is ever in it.

`DeviceError::kind` says which error line: `BadCommand` (`bad command name <word>`),
`SyntaxError`, `ExpectedEnd`, `NotEnoughPermissions`, or `Prompted`, a confirmation prompt in
answer to an action; the enum is `#[non_exhaustive]`, so a
`match` has a wildcard arm for kinds a later release adds. `ConfigError` is what parsing a
`HostKey`, `HostKeyType`, `ExtraAlgorithm` or `SshPolicy`, `HostKey::new`,
`HostKey::fingerprint_only`, `Target::new`, `Address::new`, `MacAddress::new`, `Count::new`,
`DiagnosticDuration::new`, `BandwidthDuration::new`, `AddressRange::new`, `Url::new`,
`StreamDuration::new`, `StreamRecords::new`, `ConnectOptions::validate` and
`Timeouts::validate` return; it implements
`std::error::Error`, so `?` carries it into an application's error type or `Box<dyn Error>`.
It does not convert into `GateError` — only `PolicyError` and `TransportError` do — so `?` on a
parsed `HostKey` or `SshPolicy` does not compile in a function that returns `GateError`. Its message never
echoes a fingerprint, a pin, a password, a target value, an address, an address range, a URL or a
MAC address; it may name a key type, an algorithm name or a
duration that was given. `menu` is `None` for the version read at open. `detail` is the crate's own words. `message` is
the recognised error line, printable ASCII. `records` are complete records, redacted under the
session's policy; `dropped` is the device output not accepted, by offset and length. `HostKey`'s
error says the password was not sent. Every `Display` text is printable.

---

## 8. `russh_transport` — real SSH *(feature `russh-transport`)*

```rust
pub struct RusshTransport { /* private */ }
impl RusshTransport {
    pub async fn connect(options: ConnectOptions) -> Result<RusshTransport, GateError>;
}
impl Transport for RusshTransport;

pub async fn observe_host_key(host: &str, port: u16, key_type: Option<HostKeyType>,
                              ssh_policy: &SshPolicy, timeouts: &Timeouts)
    -> Result<HostKey, GateError>;

#[non_exhaustive]
pub struct Algorithms { pub kex: Vec<String>, pub host_key: Vec<String>,
                        pub cipher: Vec<String>, pub mac: Vec<String> }
pub fn algorithms(key_type: Option<HostKeyType>, ssh_policy: &SshPolicy) -> Algorithms;
```

- **`connect`**, in order: `ConnectOptions::validate` — host, port, user name and `Timeouts` —
  (`InvalidOptions` with exactly the text `validate()` gives, nothing sent); TCP; key exchange offering the host-key algorithms of the pinned type, or every
  type when the pin is a bare fingerprint; the host key compared with the pin — its type when
  the pin has one, and its fingerprint, in constant time — a host
  certificate is refused — `TransportError::HostKey` with `certificate: true`, logged as
  `ssh_host_key_mismatch` with `observed` naming the certificate's key; a bad signature in the
  key exchange, which russh checks before the pin, is `UnusableHostKey` (`Report`); the login as `<username>+ct`, with the password taken out of its
  secret type into a copy that is wiped after it, and the secret type dropped after the login.
  A rejected login is `AuthRejected`; a login that fails naming no method on a connection that
  has ended is `Io` with `connecting: true`, as is any other failure of TCP, the handshake or
  the login. Every step runs under `Timeouts::connect`, never past `total`.
- **`run`**: a session channel of its own per command, `exec`, then standard output, standard
  error (extended data) and the exit status until the command has completed: at the first of
  end-of-file and the exit status both arrived — the transport does not wait for the channel's
  close after that — or the channel closed after end-of-file alone, when the exit status is
  `None`, or after the exit status alone. The transport does not depend on the device sending an
  exit status. A channel the device closes with neither end-of-file nor an exit status before
  it, an exit signal, and a connection that ends are `Closed`, never a complete output. The
  command runs under `per_request`, never past `total`; past `total` nothing is sent
  (`Timeout`, `session-ttl`); when time runs out the channel is closed and the output so far
  ends `TimedOut`. Closing a
  channel is outside that budget and waits at most one second: before the command for a channel
  a cancelled `run` left, and after it for the command's own. The channel
  of a `run` that is cancelled — its future dropped — is closed before the next command's
  channel is opened, or at `close`. A channel whose opening was cancelled before the device
  confirmed it cannot be closed by the crate and stays until the connection ends. An exec the
  device refuses, or a channel open it refuses, is `Refused` — with `resource_shortage` when the
  device gives a resource shortage as the reason, which is transient (`ReconnectLater`); a channel that cannot be opened
  because the connection is gone is `Closed`. Another failure on a live connection is `Io` with
  `connecting: false`. Output past `MAX_OUTPUT_BYTES` is dropped and the channel closed
  (`Overflow`).
- **A stream**: `open_stream` closes a channel left open, as `run` does, then opens a session
  channel of its own and runs `exec` on it, under `per_request`, never past `total` — running
  out is a `Timeout` and closes the channel; past `total` nothing is sent (`Timeout`,
  `session-ttl`). The channel stays the channel in progress until the stream is closed: one
  channel at a time. `read_stream` returns each piece of standard output or standard error as
  it arrives, `Deadline` once the deadline passes, `SessionLifetime` once `total` does, and
  `DeviceEnded` when the command has completed as for `run`; a close with neither end-of-file
  nor an exit status, an exit signal, a refused exec and a connection that ends are errors as
  for `run`. `read_stream` with no stream open is `Closed` without `session_ended`.
  `close_stream` closes the channel, waiting at most one second. A stream left open
  is closed before the next command's channel is opened, or at `close`.
- **`close`** closes a channel a cancelled `run` or a stream left, waiting at most one second for it, sends
  an SSH disconnect, waiting at most five seconds for it, and returns `Ok`, also when the
  connection has already ended.
- **Algorithms.** russh's defaults (`russh::Preferred::DEFAULT` with the crate's features): the
  key exchanges curve25519 and Diffie-Hellman group exchange and groups 14–18 with SHA-2;
  `ssh-ed25519`, ECDSA, `rsa-sha2-512` and `rsa-sha2-256` host-key signatures — not `ssh-rsa`
  (SHA-1), which russh's default holds and the crate leaves out; chacha20-poly1305, aes256-gcm and
  aes-ctr; hmac-sha2 with encrypt-then-MAC first. Restricted to the pinned host-key type, when the
  pin has one. This is `SshPolicy::Modern`. `SshPolicy::Legacy` appends `ExtraAlgorithm::LEGACY`
  — the SHA-1 key exchanges, AES-CBC, the SHA-1 MACs and `ssh-rsa`, which RouterOS v6 devices
  commonly need — and `SshPolicy::Custom` exactly the algorithms it lists, each after the defaults
  of its kind, so a device that has a modern algorithm uses it. Each name is offered once. A legacy connection logs `ssh_connect` at
  `warn`, and every policy that adds algorithms logs `ssh_extra_algorithms`. Strict key exchange is always asked for. No null cipher, no 3DES. Compression is
  set to `none` explicitly. **The default lists follow the russh features of the application's
  whole build:** cargo unifies features, so if another crate in the tree enables, for example,
  russh's post-quantum key exchanges, `russh::Preferred::DEFAULT` — and so this crate's list —
  includes them; `algorithms()` reports the lists as built.
- **`algorithms`** returns the four lists a connection offers for `key_type` and `ssh_policy`,
  in order of preference, by SSH name; `Algorithms` holds them. They are public so an
  application can show an operator exactly what an `SshPolicy` offers — what `Legacy` adds to
  `Modern`, say — before `Legacy` is chosen for a device.
- **`observe_host_key`** takes no credential and no read policy: it runs the key exchange, keeps the
  key the device presented and disconnects. It pins nothing. It first checks, in order, the host
  (not empty, no whitespace or control character), the port (not 0) and `Timeouts::validate`,
  and refuses the first problem with `InvalidOptions` holding exactly its text, without echoing
  the host, logged as `ssh_host_key_probe_refused`, before anything is sent. It then logs
  `ssh_host_key_probe`, and `ssh_extra_algorithms` when `ssh_policy` adds algorithms; a failed
  handshake is logged as `ssh_host_key_probe_failed`, and the key it returns as
  `ssh_host_key_observed`. A handshake that ends without a key to observe is `Io` with
  `connecting: true`. `key_type` restricts the
  negotiation to one type; `None` offers all. It runs under `timeouts.connect`
  (`ssh-connect`). The `HostKey` it returns always has its type: `Display` gives the typed
  form, `ssh-ed25519 SHA256:…`, and `fingerprint()` the bare one. Store the typed form, and
  parse it back with `str::parse::<HostKey>()`; it also restricts the negotiation. A bare
  fingerprint is accepted for stores that hold only that. A `key_type` the device has no key of
  is `Negotiation` of kind `HostKey` with `probe: true` (`FixConfig`, unless
  `suggests_legacy()`); a host certificate, a key of a type the crate does not know, or a key
  the device did not prove it holds is `UnusableHostKey` (`FixConfig` for a certificate,
  `Report` otherwise); TCP or handshake
  failures are `Io` with `connecting: true`. A host certificate is also logged as
  `ssh_host_key_mismatch`, its `pinned` reading `none (enrollment)`.
- **`is_closed`** is `true` once the connection has ended or `Timeouts::total` has passed.
- **`command_sent`** is `true` once the device has accepted the last `run`'s exec request — its
  success reply has arrived —, and `false` when the run ended before that: while the channel was
  opened, or before the reply.
- **A connection that ends** under an established session — while a command runs, or when a
  channel cannot be opened on it — is `TransportError::Closed` with `session_ended: true`, logged
  as `ssh_session_failed`. A channel the device closes with neither end-of-file nor an exit
  status before it, and a command that ends on a signal, are `Closed` with
  `session_ended: false`: the connection is up, and `recovery()` is `Reconnect`, since the
  device may close the channel the same way at every attempt.
- **Negotiation errors** carry the `kind` russh reports; `offered`, every name the device's
  key-exchange offer listed for that kind, in the device's order and as it named them, made
  printable — empty when the device listed none, or, with `kind` `Unknown`, when russh did not
  say what the device offered; `pinned_type`, the host-key type the negotiation was restricted
  to (the pin's, or the probe's `key_type`); and `probe`, whether the probe made it.

---

## Logging — the tracing facade

The crate emits events through `tracing` and never decides where they go. No event carries the
password, a field's value, or device text the parser has not accepted — but the masked shape of
`reply_not_understood`, which holds no values.

| Event | Level | Fields |
|---|---|---|
| `session_open` | info | `access`, `allowed` |
| `request_sent` | debug | `menu` |
| `request_refused` | warn | `reason` |
| `menu_absent` | info | `menu`, `absence` |
| `reply` | debug | `menu`, `records`, `unknown_fields` |
| `ssh_connect` | info; warn when `legacy` | `host`, `port`, `username`, `host_key`, `ssh_policy`, `legacy` |
| `ssh_extra_algorithms` | warn | `host`, `ssh_policy`, `legacy`, `algorithms` |
| `reply_not_understood` | debug | `menu`, `detail`, `shape` — the masked shape, never a value |
| `ssh_connect_refused`, `ssh_host_key_probe_refused` | warn | `reason` |
| `ssh_host_key_verified` | debug | `host_key` |
| `ssh_host_key_mismatch` | warn | `pinned`, `observed` |
| `ssh_connect_failed`, `ssh_host_key_probe_failed` | warn | `host`, `error` |
| `ssh_auth_failed` | warn | `host`, `username`, `partial_success`, `remaining_methods` |
| `ssh_session_established` | info | `host`, `username` |
| `ssh_session_failed` | warn | `error` — the connection ended under a session (`Closed` with `session_ended`) |
| `ssh_session_closed` | info | — `close` ended the session |
| `ssh_host_key_probe` | info | `host`, `port`, `ssh_policy`, `legacy` |
| `ssh_host_key_observed` | info | `host`, `port`, `host_key` |

---

## Known limits

- **Free text is not redacted.** A secret typed into a comment cannot be recognised by its name.
- **russh's own copy of the password** while it logs in is outside the crate's reach.
- **The properties form** cannot tell a value's trailing spaces from the console's; they are
  removed. A value in it is taken as the device printed it, without unescaping.
- **No record identity.** The crate assumes the printed forms carry a record's position, not its
  internal id; it keeps the order and does not invent an identity.
- **SSH keys are not used.** The account must have no SSH key assigned on the device: under the default
  setting RouterOS refuses password login for a user with a key.

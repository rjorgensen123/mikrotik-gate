# Changelog — mikrotik-gate

Every notable change to this crate is recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/).

> **Note:** before 1.0 the API can change between minor versions.

## [0.3.0-rc1] — 2026-12-17

### Added

- 2026-12-17 — `Policy::all_free(access)`, the open policy: the one deliberate way out of the
  filters, for a program that needs everything and chooses it on purpose. With `Access::ReadOnly`
  it allows every catalogued menu, the floor menus included, and redacts no field; any other level
  fails with `PolicyError::AccessNotImplemented`, as `build` does. The access level, the typed
  request, the parser, the bound on output, a read taking only the output of its own command, and
  the masking of device text in errors still hold under it. `Policy::is_all_free` and `describe`
  say that a policy is the open policy, so a reviewer sees it in one line.
- 2026-12-17 — Status and configuration menus in the catalogue, allowable and outside the
  inventory set, each classified: `/system/package` (`Menu::SystemPackage`), `/system/device-mode`
  (`SystemDeviceMode`, may be absent: `device-mode`), `/system/history` (`SystemHistory`,
  secret-bearing: `action`, `undo`, `redo`), `/log` (`Log`), `/interface/bridge/host`
  (`InterfaceBridgeHost`), `/interface/bridge/vlan` (`InterfaceBridgeVlan`), `/ip/arp` (`IpArp`),
  `/ip/route` (`IpRoute`), `/ipv6/route` (`Ipv6Route`, may be absent: `ipv6`), `/ip/neighbor`
  (`IpNeighbor`) and `/routing/ospf/neighbor` (`RoutingOspfNeighbor`). `Branch::System`,
  `Branch::Interface`, `Branch::Ip` and `Branch::Ipv6` cover those below them.
- 2026-12-17 — `/log` `message` on `SENSITIVE_FIELDS`: a log line is free text and can quote a
  command that sets a secret, so `/log` is secret-bearing.
- 2026-12-17 — Field and record selection per allowed menu: `PolicyBuilder::select_fields` keeps
  only the named fields of each record — the flags stay, the comment only when the selection names
  `comment` — and `PolicyBuilder::select_records` keeps the records whose ordinary field equals a
  value or one of a list. The crate does both on the records it has parsed, before redaction, so
  nothing goes on the command line. A selection in a menu the policy does not allow, on a field
  the catalogue does not know for the menu, or of records by a secret field fails to build
  (`PolicyError::SelectionForMenuNotAllowed`, `UnknownField`, `RecordSelectionOnSecretField`).
  `Policy::selected_fields`, `selected_records` and `describe` read the selections back. The open
  policy has none.
- 2026-12-17 — `/mpls/ldp` `tcp-md5-key` on `SENSITIVE_FIELDS`, next to `/mpls/ldp/neighbor`
  `tcp-md5-key`: the LDP TCP MD5 key is a secret in both menus.
- 2026-12-17 — Catalogue entries per major version: where a menu's path or output form differs
  between v6 and v7, its entry holds one for each, each classified on its own, and the menu stays
  one `Menu` value. The session chooses the entry by the major version it read at open
  (`Facts::major`). A menu the catalogue does not hold on that major version is not sent and gives
  the absent outcome, `Absence::Version(major)`; when the major version is not known, a menu whose
  entry differs is not sent and the request fails with `PolicyError::MajorVersionUnknown`, as does
  `Policy::authorize`, which has no device. The methods of `Menu` describe the v7 entry. Entries
  the same on v6 and v7 are unchanged.
- 2026-12-17 — BGP sessions in the catalogue, allowable and outside the inventory set:
  `Menu::RoutingBgpSession`, `/routing/bgp/session` on v7 and `/routing/bgp/peer` on v6.
  `/routing/bgp/peer` `tcp-md5-key` is on `SENSITIVE_FIELDS`, so the v6 entry is secret-bearing.
- 2026-12-17 — Read operations per menu, and statistics: the catalogue gives each menu its read
  operations, listing, which every menu has, and statistics for `/interface`, `Operation::Stats`,
  sent as `/interface print stats-detail without-paging` and read in the list form; another form
  is a protocol error. Allowing a menu allows listing it; `PolicyBuilder::allow_operation` allows
  another operation by name, for one menu the filter also allows, and only where the catalogue
  gives the menu the operation, or the filter fails to build with
  `PolicyError::OperationNotAllowed`. A branch allows listing, nothing more, and the open policy
  every operation the catalogue gives. A request for an operation the policy does not allow is
  refused as `PolicyError::NotAllowed`, before anything is sent. Selections and redaction apply to
  a statistics reply as to a list. `Policy::operations` and `describe` read the operations back.
- 2026-12-17 — Target values, and monitoring once. `Target::new` makes a target value, the name of
  what an operation reads as the device writes it, from only `A–Z a–z 0–9`, the space and `- _ . ,
  : / @ + =`, not empty; anything else is refused with a `ConfigError` that does not quote the
  value, and there is no other way to make one. The crate writes it in double quotes, where the
  catalogue puts it, and escapes nothing: the set leaves out `"`, `\` and `$`, which RouterOS
  reads specially inside a quoted string. Monitoring once uses it: `Operation::Monitor` on
  `/interface/ethernet` (`/interface ethernet monitor "<name>" once`), `Operation::MonitorTraffic`
  on `/interface` (`/interface monitor-traffic "<name>" once`) and `Operation::MonitorSlaves` on
  `/interface/bonding` (`/interface bonding monitor-slaves bond="<name>" once`), each read in the
  properties form. `Request::monitor`, `Request::monitor_traffic` and `Request::monitor_slaves`
  make the request with its target, so an operation that names none cannot be given one; a request
  made with `Request::new` for an operation that names a target is refused as
  `PolicyError::TargetMissing`, before anything is sent. The policy allows them as statistics: by
  name with `allow_operation`, for one menu the filter allows; a branch does not, and the open
  policy does, so its `operations(Menu::Interface)` holds `Operation::MonitorTraffic` too.
  Selections and redaction apply to the reply. A read takes only the output of the command with
  its own target.
- 2026-12-17 — The platform, and catalogue entries by platform on v7. The session keeps
  `architecture-name` from the version read at open, next to the version, as
  `Facts::architecture`; it is `None` when the read gave none, or one that is empty or holds
  anything but printable ASCII without spaces, and the session opens either way. Where a menu's
  output form differs between platforms within v7, its entry holds one for v6, on every platform,
  and on v7 one for x86 (`x86` and `x86_64`, CHR among them) and one for hardware, every other
  platform; the menu stays one `Menu` value, and its methods describe the v7 hardware entry. On
  v7, when the platform is not known, such a menu is not sent and the request fails with
  `PolicyError::PlatformUnknown`; on v6 the platform is not needed.
- 2026-12-17 — `/system/health` in the catalogue, allowable and outside the inventory set:
  `Menu::SystemHealth`, voltages, temperatures and fans. On v7 hardware it is a list of records
  with `name`, `value` and `type`, sent as `/system health print detail without-paging`; on v7 x86
  and on v6 it is one record, sent as `/system health print`. The v7 x86 entry knows the fields of
  MikroTik's manual; the v6 entry lists none. It is not secret-bearing.
- 2026-12-17 — The write call, `Session::write(menu)`, the crate's one way to ask for a write,
  which stands until the write path is built. Under a policy at the writing level,
  `Access::ReadWrite`, it fails with `GateError::WriteNotImplemented`: writing is not implemented
  yet. Under a read-only policy it fails with `PolicyError::RefusedForLevel`. It sends nothing and
  applies no other check. Actions are not writes.
- 2026-12-17 — Named filters, `Policy::named(Named)`: a whole group in one call, as a builder the
  consumer narrows or extends. `Named::Configuration` allows listing every catalogue menu that is
  not under the floor; `Named::Status` adds every status operation the catalogue gives those
  menus. Both are read-only filters, filled from the catalogue, so each grows with it: the floor,
  redaction and every guard of a filter hold. `Policy::named_filter` and `describe` (`named
  filter: status`) say which a policy was started from.
- 2026-12-17 — Status menus in the catalogue, allowable and outside the inventory set, not
  secret-bearing, each read in the list form: `/system/resource/cpu` (`Menu::SystemResourceCpu`),
  `/ip/dhcp-server/lease` (`IpDhcpServerLease`), `/interface/wireless/registration-table`
  (`InterfaceWirelessRegistrationTable`, may be absent: `wireless`) and
  `/interface/wifi/registration-table` (`InterfaceWifiRegistrationTable`, v7 only, may be absent:
  `wifi`). On `/ip/dhcp-server/lease`, `reconfigure-key` is not on the catalogue's field list, so
  the name rule for unknown fields redacts it. `Branch::System`, `Branch::Interface` and
  `Branch::Ip` cover them, and `Named::Configuration` and `Named::Status` include them.
- 2026-12-17 — Statistics for `/interface/ethernet`, `Operation::Stats`, sent as `/interface
  ethernet print stats-detail without-paging` and read in the list form.
- 2026-12-17 — List fields: a record selection on a field the catalogue marks as a list keeps a
  record whose comma-separated value holds the selected value, or one of the values, as one whole
  item. `/log` `topics` is the first, so `select_records(Menu::Log, "topics", &["info"])` keeps
  the log by topic. `describe` writes such a selection as `topics holds "info"`.
- 2026-12-17 — Counting, `Operation::Count`, a status operation: `print count-only`, read in the
  count form, one line holding a non-negative whole number in ASCII digits; anything else is a
  protocol error. The reply is one record with one field, `count`, never redacted, and no
  selection applies to it. It is given for `/ip/route`, `/ipv6/route` and
  `/ip/firewall/connection` (`Menu::IpFirewallConnection`, allowable, outside the inventory set,
  not secret-bearing), which is counted only and never listed. A filter that selects records in a
  menu and allows counting it fails to build with `PolicyError::CountUnderRecordSelection`: the
  count would tell how many records the selection leaves out. `Named::Status` covers every menu
  with a status operation, `/ip/firewall/connection` included.
- 2026-12-17 — `ping`, the first diagnostic: `Menu::Ping` with its one operation,
  `Operation::Ping`, made with `Request::ping(address, count)`, sent as `/tool ping "<address>"
  count=<n>` on v7 and `/ping "<address>" count=<n>` on v6, and read in the table form.
  `Address::new` makes the address, an IPv4 or IPv6 address or a DNS name whose last label holds a
  letter, and refuses anything else with a `ConfigError` that does not quote the value;
  `Count::new` makes the count, 1 to 100, 4 by default, refused outside and never clamped. A ping
  request made otherwise is refused as `PolicyError::TargetMissing`. A filter allows it by name,
  at read-only, as counting is allowed; `Named::Diagnostics` holds everything `Named::Status` does
  and every diagnostic. The device account needs the `test` policy for it.
- 2026-12-17 — The table form: a header line holding exactly the column names the catalogue
  expects, one record per row, each run of text placed in the column whose name it overlaps and
  the last column taking the rest of the row, and an optional summary line of `name=value` pairs,
  read as a record of its own and given by `Records::summary`. Another header, a second header
  line, a blank line, or a run that overlaps no name or two is a protocol error.
- 2026-12-17 — Actions, starting with resetting an interface's counters:
  `Operation::ResetCounters` on `/interface`, made with `Request::reset_counters(menu, target)`,
  sent as `/interface reset-counters "<name>"` and read in the empty form: no output when it
  succeeds, a reply with no records; any other output is a protocol error, and the device's
  refusal a device error. Each operation has a class, `Operation::class`: `Class::Reads`,
  `SendsTraffic`, `ChangesState` or `TakesDeviceAway`; the last two are actions and need the
  writing level. A filter at read-only that allows an action fails to build with
  `PolicyError::NeedsWritingLevel`; the open policy at read-only refuses one for its level,
  `PolicyError::RefusedForLevel(menu, Some(operation))`, and leaves the actions out of
  `operations` and `describe`. `Named::Actions`, at the writing level, holds everything
  `Named::Diagnostics` does and every action that changes state. The device account needs the
  `write` policy for it.
- 2026-12-17 — Streams, starting with the log as it is written: `Operation::Follow` on `/log`,
  sent as `/log print detail follow without-paging` and read with `Session::stream(request,
  limits)`. The `Stream` holds the session, so nothing else is sent while it is open;
  `Stream::next` hands over each record once the next has begun or the device has ended the
  command, read by the strict parser, selected and redacted under the policy as a reply's records
  are. It ends at the first of its bounds, `StreamLimits`: a duration (`StreamDuration`, 1 to 3600
  seconds, 60 by default), a number of records (`StreamRecords`, 1 to 10000, 1000 by default), the
  bound on output over the whole stream, or the session's lifetime; `Stream::end` says which
  (`StreamEnd`), and the crate closes the channel so the device stops. `Stream::close` ends it at
  any record. A record the parser cannot read, or a console error, ends it with that error. A
  stream is allowed by name, at read-only, under no named filter; the open policy allows it.
  `Session::request` with a stream, or `Session::stream` with anything else, fails before anything
  is sent with `PolicyError::WrongCall`. `Transport` gains `open_stream`, `read_stream` and
  `close_stream`, with defaults for a transport that cannot stream, and `RusshTransport`
  implements them on one exec channel.
- 2026-12-17 — `TimeoutError::ACTION`: an action that runs past its request time limit may or may
  not have been done, so its timeout says so and its `recovery()` is `Reconnect`, to find out on a
  new session; a read's timeout is unchanged.
- 2026-12-17 — The crate's documentation states the thought behind its choices: safe defaults,
  upper bounds the crate keeps, and overrides the consumer makes on purpose in its own code.
- 2026-12-17 — A ping count is 5 by default, where it was 4; a count raised beyond what
  `Timeouts::per_request` covers needs that limit raised too, since a ping takes about a second
  per count.
- 2026-12-17 — Monitoring once on more status menus, each allowable, outside the inventory set,
  listed and monitored with `Operation::Monitor` and a `Target`: `/interface/wifi`
  (`Menu::InterfaceWifi`, v7, may be absent: `wifi`), `/interface/wireless` (`InterfaceWireless`,
  may be absent: `wireless`), `/interface/lte` (`InterfaceLte`, may be absent: `lte`; its monitor
  is the LTE information), the PPP clients `/interface/pppoe-client`, `l2tp-client`,
  `sstp-client`, `ovpn-client` and `pptp-client`, and the tunnels `/interface/l2tp-ether` (v7),
  `/interface/vpls` and `/interface/macsec` (v7). All but `/interface/vpls` are secret-bearing, so
  every field the catalogue does not know is redacted in their replies.
- 2026-12-17 — `/system/resource/irq` (`Menu::SystemResourceIrq`), a status table in the list
  form.
- 2026-12-17 — `wol`: `Menu::ToolWol` with `Operation::Wol`, made with `Request::wol(mac,
  interface)`, sent as `/tool wol mac=<mac> interface="<name>"` and read in the empty form; the
  interface is required, so the packet goes out on it and not through the default route.
  `MacAddress::new` makes the MAC address, six pairs of hexadecimal digits joined by `:`, and
  refuses anything else with a `ConfigError` that does not quote the value. `Named::Diagnostics`
  covers it.
- 2026-12-17 — The remaining diagnostics, each its own catalogue entry with its one operation,
  allowed by name at read-only and covered by `Named::Diagnostics`: `traceroute`
  (`Request::traceroute(address, count)`), `torch` (`Request::torch(interface, duration)`),
  `ip-scan` (`Request::ip_scan( interface, range, duration)`, with `AddressRange::new`),
  `mac-scan`, `bandwidth-test` (`Request::bandwidth_test`, TCP and the direction `receive` by
  default, `BandwidthProtocol` and `BandwidthDirection` to choose others, `user` and `password`
  never sent) and `fetch` into memory (`Request::fetch(url, idle_timeout, check_certificate)`,
  with `Url::new`, which refuses credentials, `?`, `&` and `%`; the certificate of an `https` URL
  checked by default; the arguments that would write a file, send credentials or send data never
  sent; `Records::body_may_be_cut` when `data` is 64512 bytes long). `DiagnosticDuration` (1 to 60
  seconds, 10 by default) and `BandwidthDuration` (1 to 30 seconds, 10 by default) bound them,
  refused outside their range.
- 2026-12-17 — The table form takes an optional `Columns:` line and a header of only the columns
  that have a value, from the operation's full list in the catalogue in its order; output that
  refreshes is read as frames, each as strictly as one reply, and the reply is the last frame, in
  a table and in the properties form. Runs of text that follow each other in one column form one
  value.
- 2026-12-17 — The remaining actions, each needing the writing level: `cable-test` on
  `/interface/ethernet` (properties form, the last frame), disconnecting an active PPP session on
  `/ppp/active` (`Operation::Disconnect`), checking for updates on `/system/package/update`,
  renewing a DHCP client lease on `/ip/dhcp-client`, and rebooting (`/system/reboot`), which a
  filter allows only by name. The new menus `/ppp/active`, `/ip/dhcp-client` (secret-bearing by
  `script`) and `/system/package/update` are allowable and listed. `Named::Actions` holds the
  actions that change state; `Named::Writing`, at the writing level, holds the same and leads to
  the write call; neither holds rebooting.
- 2026-12-17 — Floor operations: shutting down (`/system/shutdown`) and resetting the
  configuration (`/system/reset-configuration`) are floor menus, and releasing a DHCP lease,
  installing the packages an update check found and upgrading the RouterBOARD firmware are floor
  operations of allowable menus (`Operation::is_floor`). A filter that names one fails to build
  with `PolicyError::FloorOperationNamed`, a request for one under a filter is refused with
  `PolicyError::OperationRefusedByFloor`, and only the open policy at the writing level runs them.
- 2026-12-17 — A confirmation prompt (a last line ending `[y/N]:`) is a device error of kind
  `DeviceErrorKind::Prompted`: the crate answers none, and nothing was done.
- 2026-12-17 — `Reply::Disconnected(menu)`: an action that takes the device away whose connection
  ended after the command was sent, as the transport confirms with `Transport::command_sent`; it
  says the command was sent and the connection ended, never that the device rebooted.
- 2026-12-17 — A monitor without `once` as a stream: `Operation::MonitorFollow` on every menu that
  is monitored once, and `Operation::MonitorTrafficFollow` on `/interface`, made with
  `Request::monitor_follow` and `Request::monitor_traffic_follow`, read with `Session::stream`;
  each refresh, a frame of the properties form, is one record, selected and redacted as a
  monitor's reply is. In no named filter; the open policy allows them.
- 2026-12-17 — `StreamEnd::Absent`: a stream on a menu the device does not have, by the catalogue
  for its major version or by the device's own answer, ends with the reason, as a read's
  `Reply::Absent`. A command counts as sent, for `Transport::command_sent` and
  `Reply::Disconnected`, only once the device has accepted the exec request.
- 2026-12-17 — `StreamOutput` and `StreamOutputEnd` (`Running`, `Deadline`, `SessionLifetime`,
  `DeviceEnded { exit_status }`), what `Transport::read_stream` returns: a chunk of standard
  output or standard error with how the stream stands; `StreamOutput::new` makes one for a
  consumer's transport.
- 2026-12-17 — The `Request` constructors of the actions: `Request::cable_test`, `disconnect`,
  `check_for_updates`, `renew` and `reboot`, and, for the open policy, `release`, `install`,
  `upgrade`, `shutdown` and `reset_configuration`; and `Request::mac_scan`. Each makes its request
  with its target where the command takes one.

### Changed

- 2026-12-17 — **Breaking:** `Menu::command` is `Some` for every menu, where it was `None` for a
  floor menu; code that read `None` as a floor menu asks `Menu::is_floor` instead. Each floor menu
  has a read command of the same form as the other menus (`/user print detail without-paging`),
  which the open policy sends. Under a filter a floor menu is refused before its command is used,
  as before.
- 2026-12-17 — The text of `PolicyError::RefusedByFloor` says the menu is refused under every
  filter and that no filter can allow it, where it said every policy and no policy: the open
  policy reads it.
- 2026-12-17 — Two more floor menus in the catalogue, refused under every filter:
  `/ip/ipsec/installed-sa` (`Menu::IpIpsecInstalledSa`), the live security associations with the
  keys that encrypt the traffic now, and `/zerotier` (`Menu::Zerotier`), the device's ZeroTier
  identity, whose secret half lets anyone act as the device. Both are new in the catalogue, so no
  filter can have named them. Each has a read command of the same form as the other floor menus,
  which only the open policy sends. `Branch::Ip` does not cover `/ip/ipsec/installed-sa`, and a
  policy's description names it among the floor menus the branch skips.
- 2026-12-17 — **Breaking:** `Reply::Absent` carries why the menu is absent, `Reply::Absent(Menu,
  Absence)`: `Absence::Device` when the device's error named a word the catalogue allows to be
  missing, as before, and `Absence::Version(major)` when the catalogue holds no entry for the menu
  on the device's major version and nothing was sent. A pattern `Reply::Absent(menu)` becomes
  `Reply::Absent(menu, _)`; `is_absent`, `menu`, `records` and `rows` are unchanged.
- 2026-12-17 — **Breaking:** `Request` is no longer `Copy`, as it may hold a `Target`; it is
  `Clone`. Code that uses a request after passing it to `authorize` or `request` passes a clone.
- 2026-12-17 — `/system/backup` (`Menu::SystemBackup`) has no read operation, under any policy:
  the device has no `print` for it. `Menu::command` is `None` for it, the open policy's
  `operations` holds nothing for it, and its request is refused as `PolicyError::NotAllowed`,
  before anything is sent. It stays under the floor for every filter.
- 2026-12-17 — `/zerotier` (`Menu::Zerotier`) may be absent, with the path word `zerotier`: it is
  a package of its own, and the device's `bad command name zerotier` gives the absent outcome.
- 2026-12-17 — **Breaking:** a policy builds at the writing level, `Access::ReadWrite`, as a
  filter and as the open policy, and `PolicyError::AccessNotImplemented` is gone. Reads under it
  are as under read-only; the level leads to the write call. Code that matched the removed variant
  drops that arm.
- 2026-12-17 — **Breaking:** `PolicyError::RefusedForLevel` carries the operation refused for its
  level, `RefusedForLevel(Menu, Option<Operation>)`: `None` for the write call, `Some` for an
  action.
- 2026-12-17 — The text of a `DeviceError` says the device refused the request for the menu, where
  it said the read: an action is not a read.
- 2026-12-17 — `Menu::command` is `None` for every menu without a listing: `/system/backup`,
  `/ip/firewall/connection`, the menus of the diagnostics (`ping`, `traceroute`, `torch`,
  `ip-scan`, `mac-scan`, `bandwidth-test`, `fetch`, `wol`), `/system/reboot`, `/system/shutdown`
  and `/system/reset-configuration`; it is `Some` for every other menu, the floor menus with a
  listing among them.
- 2026-12-17 — Under a filter, a request for shutting down or resetting the configuration is
  refused as `PolicyError::RefusedByFloor`, since their menus are floor menus;
  `PolicyError::OperationRefusedByFloor` is for the floor operations of allowable menus: releasing
  a lease, installing updates and upgrading the RouterBOARD firmware.
- 2026-12-17 — `Named::Configuration` allows listing every catalogue menu that is not under the
  floor and has a listing; a menu without one is in the named filter of its operations' class, or
  in none.
- 2026-12-17 — The text of `PolicyError::FloorMenuNamed` says no filter can name the menu, where
  it said no policy: the open policy reads it.
- 2026-12-17 — The text of `DeviceErrorKind::NotEnoughPermissions` and the advice of
  `Recovery::FixAccount` name the policies the device account needs: `ssh` and `read`, `test` for
  the diagnostics, `reboot` for rebooting and `write` for the other actions.
- 2026-12-17 — `GateError::WriteNotImplemented` is recovered by fixing the program: `recovery()`
  is `FixConfig`.
- 2026-12-17 — A stream that holds output on standard error when it ends, by any bound, ends with
  that error — a console error read as such, anything else a protocol error with no device text —
  instead of the bound: an error the device wrote is never dropped.
- 2026-12-17 — The `menu_absent` log event carries the absence, `absence`, and is logged for a
  menu absent by the catalogue for the device's major version too, in a read and in a stream.
- 2026-12-17 — `AddressRange::new` refuses a range whose first address is above its last.

## [0.2.0-rc4]

### Changed

- **Breaking:** `krypto` is `0.10.0`, the release, instead of exactly `0.10.0-rc4`, and is named
  like the other dependencies, by the release `Cargo.lock` holds. An application that names
  krypto itself, for the `SecretString` the crate re-exports, names `0.10.0`.

## [0.2.0-rc3]

### Fixed

- A command whose channel the device closes after the exit status, without end-of-file, completes
  with its output; it was `TransportError::Closed`. RouterOS 7.24.1 ends every command this way,
  so no session could be opened against it. A close with neither end-of-file nor an exit status
  before it stays `Closed`.
- The examples give the terminal its echo back when Ctrl-C is pressed at the password prompt;
  it stayed off.

## [0.1.0-rc2] — 2026-12-12

The second release candidate. Not ready for production.

An entry marked **Breaking:** needs a change in the code or the error handling of an application
built on 0.1.0-rc1; it says what to change.

### Changed

- **Breaking:** `Output::new` takes the `&Command` the output answers as its first argument; a
  `Transport` passes the command `run` was given. `Authorized::read` and the version read refuse
  an output of another command as `PolicyError::OutputOfAnotherCommand`: one menu's secrets
  could be shown by reading its output under another menu's authorization.
- **Breaking:** `TransportError::Refused` is a struct variant,
  `Refused { detail, resource_shortage }`; a pattern on it names its fields or `..`. A channel
  the device refuses for want of resources is transient, `ReconnectLater`, no longer `FixConfig`.
- **Breaking:** `Menu::may_be_absent` returns the list of path words an absent menu's error may
  name (`&'static [&'static str]`, empty for most menus), no longer one optional word; code that
  read the `Option` reads the list.
- **Breaking:** `Dropped` is `#[non_exhaustive]`, so fields can be added to it: outside the
  crate it cannot be built with a struct literal, and a pattern on it ends with `..`.
- **Breaking:** `Reply::single()` gives `Some` only when the reply holds exactly one record; it
  gave a list menu's first record. Code that wants the first record uses `rows().first()`.
- **Breaking:** A channel closed before end-of-file, and an exit signal, are `Transport(Closed)`
  with recovery `Reconnect`, no longer `Retry`, since the device may fail the same way at every
  attempt; an application that retried on them opens a new session.
- **Breaking:** A bad host-key signature in the key exchange is `UnusableHostKey` (`Report`)
  from `connect` too, no longer `HostKey` with "re-enroll": it does not show which key the
  device has. An application that re-enrolled on it reports it.
- **Breaking:** `Device` errors of kind `BadCommand` say to report them with the device's
  version, no longer that the version lacks the menu, and `UnusableHostKey` without
  `certificate` says that no key was accepted and no password was sent; an application that
  matched the text matches the kind or the variant.
- **Breaking:** `tokio` is asked only for the features the crate uses, `net` and `time`; an
  application that used another tokio feature through this crate names it in its own `tokio`
  line.
- `krypto` is held to exactly `0.10.0-rc4`, since the crate re-exports its `SecretString`; the
  other dependencies name the release `Cargo.lock` holds.
- The package holds only the files `include` names; `DEVELOPMENT.md`, `CONTRIBUTING.md`,
  `deny.toml`, `.cargo/` and the documents other than `docs/API.md` and `docs/Usage.md` no
  longer ship.
- docs.rs marks each item of the `russh-transport` feature with the feature.
- `deny.toml` also bans `openssl-sys` and wildcard requirements and denies unsoundness advisories.
- CI runs each workflow when its own files change, runs the feature doctests and `cargo doc`, and
  audits dependencies weekly.
- The code blocks of `README.md` and `docs/Usage.md` are compiled as doctests, and CI runs them
  when either document changes.
- `examples/inventory.rs` allows and reads every menu of `Menu::INVENTORY`, VLANs, bridges, bridge
  ports and the licence included. Both examples share one password reader, for Unix terminals.
- The enrollment guidance names where MikroTik's manual documents the device's own host-key
  fingerprint: `host-key-fingerprint` in `/ip/ssh/print`, from RouterOS 7.25.
- Ordinary fields added from published output: `radsec-timeout` and `status` in `/radius`,
  `denied-oids` in `/snmp/community` (both secret-bearing, so they were redacted as unknown),
  eleven `/interface/bridge` fields and `external-fdb` in `/interface/bridge/port`.
- The documentation and the specification state device behaviour the crate relies on as
  assumptions; `DEVELOPMENT.md` lists each with the error an application sees if it is wrong.
- The masked shape of a protocol error is built from what the parser read, not from a second
  reading of the line: a word the parser joined to a secret's value is `[redacted]` on a
  continuation line too, and a `;;;` read as part of a value is masked as that value.

### Fixed

- An exit status other than 0, with output that is not a console error the crate recognises, is
  a protocol error that names the status: empty output with status 1 was read as a menu without
  records.
- A `Flags:` legend that repeats a letter or holds more than 64 entries is a protocol error, and
  flags are checked against the legend in constant time: a hostile legend made one reply cost
  minutes of CPU.
- Without a `Flags:` legend, only upper-case letters and `*` are read as flags: a word such as
  `disabled` in the flag column is a protocol error, no longer read as flags.
- A value the console cuts inside a token — the line full, the rest indented deeper than the
  record's fields — reads as one value: an unquoted one was joined with a space, a quoted one
  failed the reply. Published output shows a v7 gigabit port's default `advertise` cut so.
- `/ipv6/address` is `Reply::Absent` when a v6 device without the IPv6 package answers
  `bad command name address`, as published output shows, not only `… ipv6`; it was a `Device`
  error.
- A `;;;` line before the properties of a single-record menu is the record's comment, in
  `Record::comment`, no longer a protocol error: published output shows one in
  `/system routerboard print` after a firmware upgrade.
- A command over SSH has completed once end-of-file has come and either the exit status or the
  channel's close: a device that sends no exit status could not be read.
- A cancelled read no longer leaves its SSH channel open on the device: the transport closes it
  before the next command's channel is opened, or at `close`.
- `Dropped` begins where the unaccepted output begins: at the line of a control character, and
  at the start of a properties-form output.
- Reading the list form takes time in proportion to the output: one record of very many fields
  no longer makes every later record cost as much.
- A `;;;` comment wrapped to the column its text began at, as published v7 output wraps it, and
  a second `;;;` line, as published v6 output prints it, belong to the record's comment, no
  longer fail the reply.
- `examples/inventory.rs` no longer echoes the value of `--password=…` or of an unknown option.
- A line that continues an unquoted value cut inside a token and begins with a field name and
  `=` fails the reply: it could be a field, and was joined to the value, a secret with it.
- Before a record's first field, a line at the column of its comment's text that begins with a
  field name and `=` fails the reply: it was read as comment text, a secret with it.
- In the masked shape, a secret's cut piece, the close of its carried quote to the end of its
  token, or a word joined to it that fails the reply is `[redacted]`: it showed by class.
- The parser and the masked shape keep, of each line, only what the shape can show: a line of
  very many words cost many times the output in memory.

## [0.1.0-rc1] — 2026-12-11

The first release: a read-only client for RouterOS v6 and v7 over SSH. Not ready for production.

### Added

- The catalogue (`Menu`, `Branch`, `MenuClass`, `Shape`). Allowable: `/system/identity`,
  `/system/resource`, `/system/routerboard` (may be absent: `routerboard`), `/interface`,
  `/interface/ethernet`, `/interface/bonding`, `/ip/address`, `/ipv6/address` (may be absent:
  `ipv6`), `/interface/vlan`, `/interface/bridge`, `/interface/bridge/port`, `/radius`,
  `/snmp/community`, `/system/ntp/key` (may be absent: `key`) and `/system/license` (one record,
  secret-bearing: `password`). `Branch::Interface` covers the VLAN, bridge and bridge-port menus,
  and `Branch::System` the licence and the NTP keys (SPEC §15). Under the floor, refused under every policy:
  `/user`, `/user/group`, `/user/ssh-keys`, `/file`, `/system/backup`, `/system/script`,
  `/system/script/environment` and `/system/scheduler`. Each menu gives the exact command the
  crate sends for it.
- The policy (`Policy`, `PolicyBuilder`, `Access`, `Decision`): built in the consumer's code
  from catalogue values, default-deny, with menus and branches to allow and single menus to
  show secrets for. A policy that names a floor menu, or any access level other than
  read-only, fails to build; `Access::ReadWrite` fails as not implemented.
- Redaction by the crate's own list (`SENSITIVE_FIELDS`, `SECRET_HINTS`, `REDACTED`):
  MikroTik's list of menus with sensitive parameters, and the crate's additions — the change
  history's `action`, `undo` and `redo`, and fields that hold script source. Unknown fields are redacted in a secret-bearing menu, and elsewhere when
  their name suggests a secret; the reply lists them.
- Two fields are deliberately shown, not redacted (FILTER §5): the SNMP community `name` in
  `/snmp/community`, and the NTP authentication key `key-val` in `/system/ntp/key`, which
  MikroTik's list marks sensitive. Both are commonly treated as sensitive, and both must be
  readable: an operator needs the value to troubleshoot, to put it on new devices and to roll
  out new devices; anyone who can log in to the device can almost always see it anyway; and a
  v2c community grants read access only. They are ordinary fields of their menus, so the name rule for unknown
  fields does not catch them; `community` is not among `SECRET_HINTS`. The SNMP v3
  `authentication-password` and `encryption-password` stay redacted.
- The strict parser for the console's list form (`print detail without-paging`) and
  properties form (`print`), and for the console's own error lines. A record's number begins no
  further right than the first record's number ended, so a deeper-indented line — a wrapped
  comment holding digits — starts no record; once a `Flags:` legend is read, only its letters
  are flags, so a word such as `mtu` does not make a line a record.
- The session (`Session`, `Request`, `Operation`, `Authorized`, `Facts`): opened with a policy,
  it reads the version with one fixed command (`VERSION_COMMAND`) and keeps only that. Each
  request goes to `Policy::authorize` before the transport is touched; only an `Authorized`
  request holds a command, and `Authorized::read` reads the device's output. A reply holds the records as the device gave them, or the
  distinct absent outcome (`Reply::Absent`) for the three menus that may be missing:
  `/system/routerboard` (`routerboard`), `/ipv6/address` (`ipv6`) and `/system/ntp/key` (`key`).
- The error model (`GateError` with `PolicyError`, `TransportError`, `DeviceError`,
  `ProtocolError`, `TimeoutError`): an error carries only records the parser accepted, and
  says how much device output it dropped and where. `DeviceError::kind` (`DeviceErrorKind`)
  says which console error line it was. `TransportError::Closed` is a connection that ended
  under a session, and also a command's channel the device closes before the command ended;
  `AuthRejected::partial_success` says the password was accepted and more is
  required. Timeouts are tagged `"ssh-connect"`, `"request"` and `"session-ttl"`
  (`TimeoutError::CONNECT`, `REQUEST`, `SESSION_TTL`); a session-ttl refusal of a request
  names the menu; `TimeoutError::reached` says a connect timeout came after the device was
  reached, and a timeout of another tag, from a consumer's transport, asks for a new session.
  `TransportError::Io` says whether it failed while connecting (`connecting`), when no session
  existed, and `UnusableHostKey` is a host certificate, a key of an unknown type or a key the
  device did not prove it holds, seen by the enrollment probe. A channel closed during the version read at open ends the
  open (`Closed` with `session_ended`). Parsing a host key, key type or algorithm name,
  `ConnectOptions::validate` and `Timeouts::validate` — which also holds `connect` to at most
  `total` — return `ConfigError`, an `std::error::Error`.
- `ConnectOptions::validate` checks host, port, user name and time limits without connecting,
  as `RusshTransport::connect` does first; `with_port`, `with_ssh_policy` and `with_timeouts` set
  the options in a chain.
- `Menu::INVENTORY`: the twelve data menus of 0.1.0, a fixed list for an inventory policy, so a
  policy never needs `Menu::ALL`. It is not free of secrets: `/system/license` holds its
  `password`.
- `SshPolicy` — `Modern` (the default, for RouterOS v7: the library's set without `ssh-rsa`
  SHA-1 signatures), `Legacy` (adds `ExtraAlgorithm::LEGACY`: SHA-1 key exchanges and MACs,
  AES-CBC and `ssh-rsa` signatures, which RouterOS v6 devices commonly need) and `Custom` — set
  per device in `ConnectOptions::ssh_policy` and taken by `observe_host_key` and
  `russh_transport::algorithms`. It reads and writes as `modern`, `legacy` or `custom:<names>`;
  `custom:` refuses an empty list and a name given twice, and an error names no part of the text
  but an algorithm named twice. `is_legacy` covers `ssh-rsa` too. `ssh_connect` carries `ssh_policy` and `legacy`, and a
  legacy connection is logged at `warn`.
- `TransportError::Negotiation` carries the `kind` that had no algorithm in common
  (`NegotiationKind`), every name the device offered for it, and the pin's type.
  `TransportError::suggests_legacy` says whether `SshPolicy::Legacy` would offer one of them,
  and the text then names it — "only older algorithms" only when the offer holds nothing else.
  A device that offers no host key of the pinned type is reported as a host-key change, not as
  a missing algorithm; from the enrollment probe (`probe`), as a key type to fix.
- `Recovery` and `GateError::recovery`: one answer to what to do — retry, reconnect, reconnect
  later when the device was not reached, fix the configuration or the account, re-enroll, use
  the legacy policy, report — decided from the error alone, with backoff guidance for
  `ReconnectLater`; `Recovery`'s `Display` is a short text for an operator. A host certificate
  is a configuration to fix, not a re-enrollment. `TransportError::Closed` carries
  `session_ended` and `Io` carries `connecting` for that. The table is the same in the crate
  documentation, `docs/Usage.md` and `docs/API.md`, and a test holds it to the code.
- Every error's `Display` ends with what to do, after its one ` — `, consistent with that
  table. The error types implement `std::error::Error`.
- `ProtocolError::shape`: the shape of what could not be read — the offending line and the one
  before, each cut at 200 characters of the masked text, so a cut never tells a redacted value's
  length — kept by an allow-list. Structure shows only on a line the parser itself accepted as a
  record's start or a property, and only before the point where it stopped: its record number,
  the legend's flag letters right after it, `;;;`, and a field name the catalogue lists for the
  menu before `=` or `:`; `=`, `:`, quotes, backslashes and spaces stay everywhere. Every other
  byte becomes its class (`a`, `9`, `*`, `^` for a control byte), lengths kept; standard error,
  comment text and continuation lines are masked whole. A secret's value, empty or not, and the
  words that continue it are `[redacted]`, without length or classes; in a secret-bearing menu
  every value, every comment and every line without structure is. It is in the error's text and
  in the `reply_not_understood` debug event, so a format mismatch can be fixed from an
  application's log without device data.
- `Reply::rows` and `Reply::single`.
- `pub use krypto::Error as SecretError`, the error of `SecretString::from_string`.
- `Session::is_closed`, and the lifecycle in `docs/API.md` §5: which errors leave a session
  usable and which end it. `ssh_session_closed` and `ssh_session_failed` are logged.
- `pub use krypto::SecretString`: an application names the password type as
  `mikrotik_gate::SecretString`.
- The transport abstraction (`Transport`, `Command`, `Output`), with the SSH transport as its
  implementation. A transport builds an `Output`; only the crate can read it, through the parser
  and redaction, so running a transport directly gives no raw device text. The crate ships no
  mock, fake device or test mode. `ConnectOptions`, `HostKey`, `HostKeyType`,
  `ExtraAlgorithm` and `Timeouts` describe a connection; the password is a
  `krypto::SecretString` and nothing else.
- The SSH transport, behind the feature `russh-transport` (`russh_transport::RusshTransport`,
  `Session::connect`): one connection, one channel per command. The host key is checked
  against the pin, type and fingerprint, before the password is sent; under a typed pin the
  negotiation offers only host-key algorithms of the pinned type. The user name may not hold
  `+`; the crate appends its own terminal controls (`+ct`). The password leaves its secret type at
  the login, into a copy that is wiped. The algorithms are russh's defaults, and others only
  as the consumer's choice per device (`ExtraAlgorithm`), logged and kept in the session's
  facts; `russh_transport::algorithms` gives the lists. Time limits for connecting, for each
  request and for the session are kept by the transport; a command that runs out of time has
  its channel closed. A command whose channel closes before the device has sent both its exit
  status and end-of-file is `TransportError::Closed`, never a complete output. A host
  certificate is refused, and the host-key error says so (`certificate`).
- Enrollment without a credential (`russh_transport::observe_host_key`): it reads the
  device's host-key type and fingerprint and disconnects without logging in. A pin may be the
  typed form, `ssh-ed25519 SHA256:…`, which restricts the negotiation to that type and is the
  one to store, or the bare fingerprint (`HostKey::fingerprint_only`), compared alone, for stores
  that hold only that. `Facts::host_key` is the key the device presented, with its type.
  `ExtraAlgorithm::LEGACY` is the SHA-1 and CBC set an older device needs. Compression is set
  to none explicitly.
- `examples/inventory.rs` (needs `russh-transport`): prints a device's hostname, model,
  interfaces with type and state, bonding with members and mode, IPv4 and IPv6 addresses
  with their interfaces, and its version, under a policy of exactly those menus and no
  secrets. The password is read from the terminal with echo off or from standard input,
  never from the command line, without buffering, into a buffer allocated once and wiped;
  `--enroll` prints the host key and does nothing else.
- `examples/embed.rs` (needs `russh-transport`): a service-style read of the identity, the
  model, the interfaces, bonding, VLANs and the IPv4 and IPv6 addresses as a task of its own,
  with each error mapped to an operator action, the SSH policy stored per device and the
  password fetched for each session. Both examples take
  `--ssh-policy modern|legacy|custom:<names>`.
- The crate documentation is the integration guide: the dependency, the steps, enrollment and the
  pin, the SSH policy per device, the policy for the 0.1.0 menus, connecting, one code block per
  data point, the lifecycle and the errors with their actions. README has a section on using the
  crate in an application.
- `docs/Usage.md` §9, embedding in an application: the runtime, `Send`, the session's
  lifecycle, errors as operator actions, reconnecting with a fresh password, the enrollment
  flow, the model recipe, bonding members, VLANs and bridges, and an application's own
  `Transport` for offline tests.
- `docs/API.md`, the public contract, held to the code by `tests/docs.rs`; `docs/Usage.md`, the
  guide, walking through the inventory example; `docs/Filter.md`, the policy for consumers;
  `docs/Reviews.md`, how independent reviews are recorded and their findings followed to fixes;
  `DEVELOPMENT.md`; `THIRD_PARTY_LICENSES.md`, held to `Cargo.lock` by `tests/third_party.rs`.
  `tests/docs.rs` fails when a public item, root re-export, enum variant, public field, feature
  or log event is missing from `docs/API.md`, when `docs/API.md` declares an item, root
  re-export, variant, public field or log event the code does not have, or when a public
  function's signature differs between the two.

### Changed

- CI runs in small segments with path filters, the same on GitHub and Gitea: the default build
  (fmt, clippy, tests) when code, tests, the manifest or a file a test reads changes; the
  `russh-transport` build when any source file, the SSH tests, the example or the manifest
  change; `cargo deny` when dependencies change; and the contract guard alone when
  `docs/API.md` changes. Documents no test reads run no Rust job. Each installs the Rust version
  `rust-version` names, and `deny.yml` checks the `cargo-deny` archive against its SHA-256.
  `deny.toml` bans aws-lc and fails on an unmaintained crate anywhere in the tree.
- `docs/Home.md` and `README.md` describe what the crate does and does not do, how to start and
  how to test.

## [0.0.0] — 2026-12-11

Reserves the name on crates.io. The package contains no functionality.

### Added

- The crate root: documentation and `#![forbid(unsafe_code)]`, nothing else.
- The licence: MIT OR Apache-2.0, at the recipient's choice.
- The publishing destination: crates.io, and only crates.io. `publish` in `Cargo.toml` names
  `crates-io` alone, and `.cargo/config.toml` makes it what a bare `cargo publish` means.
- `README.md`, `docs/Home.md`, `CONTRIBUTING.md` and `SECURITY.md`.
- `spec/SURVEY-management-interfaces.md`: the interfaces MikroTik offers for automation —
  the RouterOS API, REST, SSH, SNMP and the rest, and SwOS — with sources.
- `spec/SURVEY-routeros-data-points.md`: where hostname, model, interfaces, bonding and IP
  addresses are found in RouterOS v6 and v7, with sources.
- CI on GitHub Actions and Gitea Actions: format check, clippy with warnings as errors, tests,
  documentation build and `cargo deny check`. `deny.toml` holds the dependency policy.

`spec/` and the CI workflows are not part of the package; `exclude` in `Cargo.toml` leaves
them out.

[Unreleased]: https://github.com/rjorgensen123/mikrotik-gate/compare/0.1.0-rc2...HEAD
[0.1.0-rc2]: https://github.com/rjorgensen123/mikrotik-gate/compare/0.1.0-rc1...0.1.0-rc2
[0.1.0-rc1]: https://github.com/rjorgensen123/mikrotik-gate/releases/tag/0.1.0-rc1

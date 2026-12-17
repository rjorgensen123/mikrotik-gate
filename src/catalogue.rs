// SPDX-License-Identifier: MIT OR Apache-2.0
//! The catalogue: every menu the crate knows, each one classified.
//!
//! A [`Menu`] is a typed value. A consumer cannot name a menu the catalogue lacks, so a
//! request, and a policy entry, can only ever name a classified menu. Each menu says:
//!
//! - its path, written with slashes (`/ip/address`), and the command the crate sends to
//!   read it ([`Menu::command`]);
//! - whether it is under the floor — refused under every filter — and why
//!   ([`Menu::floor_reason`]);
//! - which of its fields carry secrets ([`Menu::secret_fields`], from
//!   [`SENSITIVE_FIELDS`](crate::SENSITIVE_FIELDS)), and so whether the menu is
//!   secret-bearing ([`Menu::is_secret_bearing`]);
//! - which of its fields are known and ordinary ([`Menu::ordinary_fields`]): a field in
//!   neither list is unknown, and is treated with suspicion (see [`crate::redact`]);
//! - whether it may be absent on some versions or platforms, and which path words the
//!   device's error names when it is ([`Menu::may_be_absent`]);
//! - whether it holds a list of records or exactly one ([`Shape`]);
//! - which read operations it has: listing, which every menu has, statistics for
//!   `/interface`, and monitoring once, which names its target ([`Target`](crate::Target)),
//!   for `/interface/ethernet`, `/interface` and `/interface/bonding`
//!   ([`Operation`](crate::Operation)).
//!
//! Where a menu's path or output form differs between v6 and v7, its entry holds one for
//! each major version, and the menu is the same typed value to the consumer. A session
//! chooses by the major version it read at open
//! ([`Facts::major`](crate::Facts::major)); the methods of [`Menu`] describe the v7
//! entry of such a menu. [`Menu::RoutingBgpSession`] is one.
//!
//! [`Branch`] names a part of the menu tree a policy can allow as a whole.

use std::fmt;

use crate::session::{Operation, Target};

/// A menu in the crate's catalogue. `#[non_exhaustive]`: the catalogue grows release by
/// release, and every new menu is classified when it is added. A menu the catalogue lacks
/// cannot be named:
///
/// ```compile_fail,E0599
/// let menu = mikrotik_gate::Menu::IpFirewallFilter;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Menu {
    /// `/system/identity` — the device's name. One record.
    SystemIdentity,
    /// `/system/resource` — version, board name, architecture, CPU and memory. One
    /// record.
    SystemResource,
    /// `/system/routerboard` — model, serial number, revision, firmware. One record.
    /// Absent on CHR and x86 in v7 (path word `routerboard`).
    SystemRouterboard,
    /// `/interface` — every interface, physical and virtual, dynamic included.
    Interface,
    /// `/interface/ethernet` — the Ethernet ports.
    InterfaceEthernet,
    /// `/interface/bonding` — bonding interfaces, their member ports and mode.
    InterfaceBonding,
    /// `/interface/vlan` — VLAN interfaces: `vlan-id` and the parent `interface`.
    InterfaceVlan,
    /// `/interface/bridge` — the bridges.
    InterfaceBridge,
    /// `/interface/bridge/port` — the bridge ports: `bridge`, `interface`, `pvid`, `hw`.
    InterfaceBridgePort,
    /// `/ip/address` — the IPv4 addresses and the interface each is on.
    IpAddress,
    /// `/ipv6/address` — the IPv6 addresses and the interface each is on. Absent on v6
    /// without the IPv6 package (path word `address`, or `ipv6`).
    Ipv6Address,
    /// `/radius` — the RADIUS servers. Secret-bearing: `secret`.
    Radius,
    /// `/snmp/community` — the SNMP communities. Secret-bearing: the SNMP v3
    /// `authentication-password` and `encryption-password`. The community `name` is
    /// ordinary and shown, by design (FILTER §5).
    SnmpCommunity,
    /// `/system/ntp/key` — the NTP authentication keys. `key-val` is ordinary and shown,
    /// by design (FILTER §5), although MikroTik's [list of menus with sensitive
    /// parameters](https://manual.mikrotik.com/docs/getting-started/configuration-management/list-of-menus-with-sensitive-parameters/) marks it sensitive.
    /// May be absent (path word `key`): v6 may not have the menu.
    SystemNtpKey,
    /// `/system/license` — the licence: `software-id` and `nlevel` on hardware and x86,
    /// `system-id` and `level` on CHR. One record. Secret-bearing: `password`.
    SystemLicense,
    /// `/system/package` — the installed packages and their versions.
    SystemPackage,
    /// `/system/device-mode` — the device mode and the features it allows. One record.
    /// v7 only: may be absent (path word `device-mode`).
    SystemDeviceMode,
    /// `/system/history` — the device's own record of changes. Secret-bearing: `action`,
    /// `undo` and `redo`, which record changes, and a change can set a secret.
    SystemHistory,
    /// `/log` — the device's log. Secret-bearing: `message` is free text, and a log line can
    /// quote a command that sets a secret.
    Log,
    /// `/interface/bridge/host` — the bridges' MAC tables.
    InterfaceBridgeHost,
    /// `/interface/bridge/vlan` — the bridges' VLAN tables.
    InterfaceBridgeVlan,
    /// `/ip/arp` — the ARP table.
    IpArp,
    /// `/ip/route` — the IPv4 routing table. It can be large; the bound on output applies.
    IpRoute,
    /// `/ipv6/route` — the IPv6 routing table. It can be large; the bound on output
    /// applies. May be absent (path word `ipv6`).
    Ipv6Route,
    /// `/ip/neighbor` — the neighbours found by discovery. Its values come from other
    /// devices.
    IpNeighbor,
    /// `/routing/ospf/neighbor` — the OSPF neighbours.
    RoutingOspfNeighbor,
    /// BGP sessions: the BGP peers and the state of each session. Its entry differs by
    /// major version: `/routing/bgp/session` on v7, `/routing/bgp/peer` on v6, where it is
    /// secret-bearing (`tcp-md5-key`). The methods of [`Menu`] describe the v7 entry.
    RoutingBgpSession,
    /// `/user` — under the floor.
    User,
    /// `/user/group` — under the floor.
    UserGroup,
    /// `/user/ssh-keys` — under the floor.
    UserSshKeys,
    /// `/file` — under the floor.
    File,
    /// `/system/backup` — under the floor.
    SystemBackup,
    /// `/system/script` — under the floor.
    SystemScript,
    /// `/system/script/environment` — under the floor.
    SystemScriptEnvironment,
    /// `/system/scheduler` — under the floor.
    SystemScheduler,
    /// `/ip/ipsec/installed-sa` — under the floor.
    IpIpsecInstalledSa,
    /// `/zerotier` — under the floor.
    Zerotier,
}

/// Whether a menu holds a list of records or exactly one, which decides the output form
/// the crate asks for and reads (see `DEVELOPMENT.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Shape {
    /// A list of records: `print detail without-paging`.
    List,
    /// Exactly one record, its properties one per line: `print`.
    Single,
}

/// Whether a menu may be requested at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MenuClass {
    /// May be read, if a policy allows it.
    Allowable,
    /// Under the floor: refused under every filter. The text is the reason.
    Floor(&'static str),
}

/// What a catalogue entry holds for one major version, or for v6 and v7 alike: the path,
/// the shape, the path words an absent menu's error may name, and the known ordinary
/// fields.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Variant {
    path: &'static str,
    shape: Shape,
    may_be_absent: &'static [&'static str],
    ordinary: &'static [&'static str],
}

impl Variant {
    /// The path, with slashes.
    pub(crate) fn path(&self) -> &'static str {
        self.path
    }

    /// Whether it holds a list of records or exactly one.
    pub(crate) fn shape(&self) -> Shape {
        self.shape
    }

    /// The path words whose `bad command name <word>` error means the menu is missing.
    pub(crate) fn may_be_absent(&self) -> &'static [&'static str] {
        self.may_be_absent
    }

    /// The fields the crate knows and classifies as ordinary.
    pub(crate) fn ordinary_fields(&self) -> &'static [&'static str] {
        self.ordinary
    }

    /// The fields that carry secrets, from [`SENSITIVE_FIELDS`](crate::SENSITIVE_FIELDS)
    /// by the path.
    pub(crate) fn secret_fields(&self) -> Vec<&'static str> {
        crate::redact::SENSITIVE_FIELDS
            .iter()
            .filter(|s| s.menu == self.path)
            .map(|s| s.field)
            .collect()
    }

    /// Whether the path holds any field from the sensitive list.
    pub(crate) fn is_secret_bearing(&self) -> bool {
        crate::redact::SENSITIVE_FIELDS
            .iter()
            .any(|s| s.menu == self.path)
    }

    /// The command line that lists it: [`command_for`](Self::command_for) listing.
    pub(crate) fn command(&self) -> String {
        self.command_for(Operation::List, None).unwrap_or_default()
    }

    /// The command line for `operation`: the path with spaces, the fixed words of the
    /// operation and the output form, and, for an operation that names a target, `target`
    /// in double quotes where the operation puts it. `None` for an operation that names a
    /// target when `target` is `None`; an operation that names none takes no target.
    pub(crate) fn command_for(
        &self,
        operation: Operation,
        target: Option<&Target>,
    ) -> Option<String> {
        let words = self.path.trim_start_matches('/').replace('/', " ");
        let quoted = || target.map(|t| format!("\"{}\"", t.as_str()));
        Some(match (operation, self.shape) {
            (Operation::List, Shape::List) => format!("/{words} print detail without-paging"),
            (Operation::List, Shape::Single) => format!("/{words} print"),
            (Operation::Stats, _) => format!("/{words} print stats-detail without-paging"),
            (Operation::Monitor, _) => format!("/{words} monitor {} once", quoted()?),
            (Operation::MonitorTraffic, _) => {
                format!("/{words} monitor-traffic {} once", quoted()?)
            }
            (Operation::MonitorSlaves, _) => {
                format!("/{words} monitor-slaves bond={} once", quoted()?)
            }
        })
    }

    /// The form the output of `operation` is read in: the shape for listing, the list form
    /// for statistics, the properties form for monitoring once.
    pub(crate) fn shape_for(&self, operation: Operation) -> Shape {
        match operation {
            Operation::List => self.shape,
            Operation::Stats => Shape::List,
            Operation::Monitor | Operation::MonitorTraffic | Operation::MonitorSlaves => {
                Shape::Single
            }
        }
    }
}

/// The variants of an entry: one for v6 and v7 alike, or one per major version, `None`
/// where the menu does not exist on that version.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Variants {
    /// The same on v6 and v7.
    Same(Variant),
    /// One for each major version.
    PerMajor {
        /// The v6 variant; `None` when the menu does not exist on v6.
        v6: Option<Variant>,
        /// The v7 variant; `None` when the menu does not exist on v7.
        v7: Option<Variant>,
    },
}

/// Why no variant of an entry can be chosen for a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoVariant {
    /// The catalogue holds no variant of the menu for this major version.
    NotOnMajor(u32),
    /// The entry differs by major version, and the major version is not known.
    MajorUnknown,
}

impl Variants {
    /// The variant for a device of major version `major` (`None` when it is not known):
    /// the one variant of an entry that is the same on v6 and v7, whatever `major` is;
    /// for an entry that differs by major version, the one for `major` when the entry
    /// holds one. No other version's variant is ever chosen in its place.
    pub(crate) fn on(&'static self, major: Option<u32>) -> Result<&'static Variant, NoVariant> {
        match self {
            Variants::Same(variant) => Ok(variant),
            Variants::PerMajor { v6, v7 } => {
                let major = major.ok_or(NoVariant::MajorUnknown)?;
                let held = match major {
                    6 => v6.as_ref(),
                    7 => v7.as_ref(),
                    _ => None,
                };
                held.ok_or(NoVariant::NotOnMajor(major))
            }
        }
    }

    /// Every variant the entry holds: the one, or one for each major version the menu
    /// exists on.
    pub(crate) fn each(&self) -> impl Iterator<Item = &Variant> {
        let (first, second) = match self {
            Variants::Same(variant) => (Some(variant), None),
            Variants::PerMajor { v6, v7 } => (v6.as_ref(), v7.as_ref()),
        };
        first.into_iter().chain(second)
    }

    /// The variant the methods of [`Menu`] describe: the one variant, or for an entry
    /// that differs by major version the v7 one, and the v6 one when it has no v7.
    fn described(&self) -> &Variant {
        // Every entry holds at least one variant; the test
        // `commands_use_spaces_and_the_fixed_words` holds that, for every menu.
        match self {
            Variants::Same(variant) => variant,
            Variants::PerMajor { v6, v7 } => v7
                .as_ref()
                .or(v6.as_ref())
                .expect("every catalogue entry holds a variant"),
        }
    }
}

/// One catalogue entry.
struct Entry {
    menu: Menu,
    class: MenuClass,
    variants: Variants,
    /// The read operations the menu has beyond listing.
    operations: &'static [Operation],
}

const ACCOUNTS: &str = "the device's own access control: passwords, the keys that log in, and \
                        what each account may do";
const SCRIPTS: &str = "code and stored values that can hold any secret, and where execution starts";

/// The fields of `/interface` the crate knows, all ordinary.
const INTERFACE_FIELDS: &[&str] = &[
    "name",
    "default-name",
    "type",
    "mtu",
    "actual-mtu",
    "l2mtu",
    "max-l2mtu",
    "mac-address",
    "last-link-down-time",
    "last-link-up-time",
    "link-downs",
    "fast-path",
    "vrf",
    "id",
    "ifindex",
    "ifname",
    "status",
];

/// The fields of `/interface/ethernet` the crate knows, all ordinary. The
/// `power-cycle-ping-*` fields are listed so that `ping` is not read as `pin`.
const ETHERNET_FIELDS: &[&str] = &[
    "name",
    "default-name",
    "mtu",
    "l2mtu",
    "mac-address",
    "orig-mac-address",
    "arp",
    "arp-timeout",
    "auto-negotiation",
    "advertise",
    "speed",
    "full-duplex",
    "bandwidth",
    "tx-flow-control",
    "rx-flow-control",
    "switch",
    "master-port",
    "loop-protect",
    "loop-protect-status",
    "loop-protect-send-interval",
    "loop-protect-disable-time",
    "disable-running-check",
    "mdix-enable",
    "combo-mode",
    "fec-mode",
    "cable-settings",
    "sfp-shutdown-temperature",
    "sfp-rate-select",
    "sfp-ignore-rx-los",
    "poe-out",
    "poe-priority",
    "poe-lldp-enabled",
    "power-cycle-ping-enabled",
    "power-cycle-ping-address",
    "power-cycle-ping-timeout",
    "power-cycle-interval",
];

/// The fields of `/interface/bonding` the crate knows, all ordinary — `lacp-user-key`
/// included: it is an LACP key, not a secret (FILTER §5).
const BONDING_FIELDS: &[&str] = &[
    "name",
    "slaves",
    "mode",
    "lacp-rate",
    "lacp-mode",
    "lacp-strict",
    "lacp-user-key",
    "lacp-system-id",
    "lacp-system-priority",
    "transmit-hash-policy",
    "link-monitoring",
    "mii-interval",
    "arp-interval",
    "arp-ip-targets",
    "down-delay",
    "up-delay",
    "min-links",
    "primary",
    "forced-mac-address",
    "mac-address",
    "mtu",
    "actual-mtu",
    "l2mtu",
    "arp",
    "arp-timeout",
    "mlag-id",
    "esi",
];

const IP_ADDRESS_FIELDS: &[&str] = &[
    "address",
    "network",
    "netmask",
    "broadcast",
    "interface",
    "actual-interface",
    "vrf",
];

const IPV6_ADDRESS_FIELDS: &[&str] = &[
    "address",
    "from-pool",
    "from-pool-policy",
    "interface",
    "actual-interface",
    "eui-64",
    "advertise",
    "no-dad",
    "auto-link-local",
    "vrf",
    "valid",
    "preferred",
];

const RESOURCE_FIELDS: &[&str] = &[
    "uptime",
    "version",
    "build-time",
    "factory-software",
    "minimum-version",
    "free-memory",
    "total-memory",
    "cpu",
    "cpu-count",
    "cpu-frequency",
    "cpu-load",
    "free-hdd-space",
    "total-hdd-space",
    "write-sect-since-reboot",
    "write-sect-total",
    "bad-blocks",
    "architecture-name",
    "board-name",
    "platform",
];

const ROUTERBOARD_FIELDS: &[&str] = &[
    "routerboard",
    "board-name",
    "model",
    "revision",
    "serial-number",
    "firmware-type",
    "factory-firmware",
    "minimum-firmware",
    "current-firmware",
    "upgrade-firmware",
];

const RADIUS_FIELDS: &[&str] = &[
    "service",
    "called-id",
    "domain",
    "address",
    "protocol",
    "authentication-port",
    "accounting-port",
    "timeout",
    "accounting-backup",
    "realm",
    "src-address",
    "certificate",
    "require-message-auth",
    "radsec-timeout",
    "status",
];

/// The community `name` is listed here, as ordinary, by design (FILTER §5).
const SNMP_COMMUNITY_FIELDS: &[&str] = &[
    "name",
    "addresses",
    "security",
    "read-access",
    "write-access",
    "authentication-protocol",
    "encryption-protocol",
    "default",
    "denied-oids",
];

/// The fields of `/system/ntp/key`, all ordinary — `key-val` included, by design
/// (FILTER §5), so neither the sensitive list nor the name rule hides it.
const NTP_KEY_FIELDS: &[&str] = &["key-id", "key-type", "key-val"];

const VLAN_FIELDS: &[&str] = &[
    "name",
    "mtu",
    "actual-mtu",
    "l2mtu",
    "mac-address",
    "arp",
    "arp-timeout",
    "vlan-id",
    "interface",
    "use-service-tag",
    "loop-protect",
    "loop-protect-status",
    "loop-protect-send-interval",
    "loop-protect-disable-time",
    "mvrp",
    "l3-hw-offloading",
];

const BRIDGE_FIELDS: &[&str] = &[
    "name",
    "mtu",
    "actual-mtu",
    "l2mtu",
    "arp",
    "arp-timeout",
    "mac-address",
    "admin-mac",
    "auto-mac",
    "protocol-mode",
    "priority",
    "max-message-age",
    "forward-delay",
    "transmit-hold-count",
    "ageing-time",
    "max-hops",
    "region-name",
    "region-revision",
    "fast-forward",
    "igmp-snooping",
    "igmp-version",
    "mld-version",
    "multicast-router",
    "multicast-querier",
    "dhcp-snooping",
    "add-dhcp-option82",
    "vlan-filtering",
    "ether-type",
    "pvid",
    "frame-types",
    "ingress-filtering",
    "mvrp",
    "port-cost-mode",
    "dhcpv6-snooping",
    "ra-guard",
    "max-learned-entries",
    "mlag-heartbeat",
    "mlag-init-delay",
    "mlag-lacp-fallback",
    "mlag-peer-port",
    "mlag-priority",
    "current-mac",
    "current-mac-src",
    "forward-reserved-addresses",
];

const BRIDGE_PORT_FIELDS: &[&str] = &[
    "interface",
    "bridge",
    "priority",
    "path-cost",
    "internal-path-cost",
    "horizon",
    "learn",
    "edge",
    "point-to-point",
    "auto-isolate",
    "restricted-role",
    "restricted-tcn",
    "bpdu-guard",
    "trusted",
    "hw",
    "pvid",
    "frame-types",
    "ingress-filtering",
    "tag-stacking",
    "multicast-router",
    "fast-leave",
    "broadcast-flood",
    "unknown-unicast-flood",
    "unknown-multicast-flood",
    "status",
    "role",
    "port-number",
    "root-path-cost",
    "designated-bridge",
    "designated-cost",
    "designated-port-number",
    "edge-port",
    "edge-port-discovery",
    "external-fdb-status",
    "point-to-point-port",
    "sending-rstp",
    "learning",
    "forwarding",
    "debug-info",
    "external-fdb",
];

/// The licence's fields: those of hardware and x86 (v6 and v7) and those of CHR (v7).
/// `password` is on the sensitive list.
const LICENSE_FIELDS: &[&str] = &[
    "software-id",
    "nlevel",
    "features",
    "upgradable-to",
    "system-id",
    "level",
    "limited-upgrades",
    "next-renewal-at",
    "deadline-at",
];

/// The fields of `/system/package` in MikroTik's manual.
const PACKAGE_FIELDS: &[&str] = &[
    "name",
    "version",
    "build-time",
    "scheduled",
    "bundle",
    "size",
];

/// The fields of `/system/device-mode` in MikroTik's manual: the mode, and the features
/// it allows.
const DEVICE_MODE_FIELDS: &[&str] = &[
    "mode",
    "allowed-versions",
    "flagged",
    "flagging-enabled",
    "scheduler",
    "socks",
    "fetch",
    "pptp",
    "l2tp",
    "bandwidth-test",
    "traffic-gen",
    "sniffer",
    "ipsec",
    "romon",
    "proxy",
    "hotspot",
    "smb",
    "email",
    "zerotier",
    "container",
    "install-any-version",
    "partitions",
    "routerboard",
    "attempt-count",
];

/// The ordinary fields of `/system/history`; `action`, `undo` and `redo` are on the
/// sensitive list.
const HISTORY_FIELDS: &[&str] = &["by", "policy", "time", "trace"];

/// The ordinary fields of `/log`; `message` is on the sensitive list.
const LOG_FIELDS: &[&str] = &["time", "topics"];

const BRIDGE_HOST_FIELDS: &[&str] = &[
    "mac-address",
    "vid",
    "interface",
    "bridge",
    "on-interface",
    "remote-ip",
    "dhcpv4-ip",
    "dhcpv4-server-id",
    "dhcpv4-status",
    "dhcpv4-expires-after",
];

const BRIDGE_VLAN_FIELDS: &[&str] = &[
    "bridge",
    "vlan-ids",
    "tagged",
    "untagged",
    "mvrp-forbidden",
    "current-tagged",
    "current-untagged",
];

const ARP_FIELDS: &[&str] = &[
    "address",
    "mac-address",
    "interface",
    "published",
    "status",
    "vrf",
];

const IP_ROUTE_FIELDS: &[&str] = &[
    "dst-address",
    "routing-table",
    "pref-src",
    "gateway",
    "blackhole",
    "check-gateway",
    "distance",
    "scope",
    "target-scope",
    "vrf-interface",
    "suppress-hw-offload",
    "immediate-gw",
    "local-address",
];

const IPV6_ROUTE_FIELDS: &[&str] = &[
    "dst-address",
    "routing-table",
    "pref-src",
    "gateway",
    "blackhole",
    "check-gateway",
    "distance",
    "scope",
    "target-scope",
    "vrf-interface",
    "suppress-hw-offload",
    "immediate-gw",
];

const NEIGHBOR_FIELDS: &[&str] = &[
    "interface",
    "address",
    "address4",
    "address6",
    "mac-address",
    "identity",
    "platform",
    "version",
    "unpack",
    "age",
    "uptime",
    "software-id",
    "board",
    "ipv6",
    "interface-name",
    "system-description",
    "system-caps",
    "system-caps-enabled",
    "discovered-by",
    "running",
];

const OSPF_NEIGHBOR_FIELDS: &[&str] = &[
    "instance",
    "area",
    "interface",
    "address",
    "priority",
    "router-id",
    "dr",
    "bdr",
    "state",
    "state-changes",
    "ls-retransmits",
    "ls-requests",
    "db-summaries",
    "adjacency",
    "timeout",
];

/// The read-only fields of `/routing/bgp/session` (v7) in MikroTik's manual, all ordinary.
const BGP_SESSION_FIELDS: &[&str] = &[
    "name",
    "instance",
    "remote.address",
    "remote.port",
    "remote.as",
    "remote.id",
    "remote.refused-cap-opt",
    "remote.capabilities",
    "remote.afi",
    "remote.hold-time",
    "remote.messages",
    "remote.bytes",
    "remote.gr-restart",
    "remote.gr-time",
    "remote.gr-afi",
    "remote.gr-afi-fwp",
    "remote.eor",
    "remote.role",
    "local.role",
    "local.address",
    "local.port",
    "local.as",
    "local.id",
    "local.cluster-id",
    "local.capabilities",
    "local.afi",
    "local.messages",
    "local.bytes",
    "local.eor",
    "output.affinity",
    "output.procid",
    "output.filter-select",
    "output.filter-chain",
    "output.network",
    "output.add-path",
    "output.remove-private-as",
    "output.default-originate",
    "output.default-prepend",
    "output.no-client-to-client-reflection",
    "output.no-early-cut",
    "output.keep-sent-attributes",
    "output.last-notification",
    "input.affinity",
    "input.procid",
    "input.filter",
    "input.allow-as",
    "input.as-override",
    "input.ignore-as-path-len",
    "input.limit-process-routes",
    "input.add-path",
    "input.last-notification",
    "vrf",
    "ibgp",
    "ebgp",
    "limit-exceeded",
    "stopped",
    "routing-table",
    "nexthop-choice",
    "cisco-vpls-nlri-len-fmt",
    "multihop",
    "hold-time",
    "keepalive-time",
    "use-bfd",
    "uptime",
    "last-started",
    "last-stopped",
    "save-to",
    "prefix-count",
    "keepalive-timer",
    "restart-timer",
];

pub(crate) const fn variant(
    path: &'static str,
    shape: Shape,
    may_be_absent: &'static [&'static str],
    ordinary: &'static [&'static str],
) -> Variant {
    Variant {
        path,
        shape,
        may_be_absent,
        ordinary,
    }
}

const fn allowable(
    menu: Menu,
    path: &'static str,
    shape: Shape,
    may_be_absent: &'static [&'static str],
    ordinary: &'static [&'static str],
) -> Entry {
    Entry {
        menu,
        class: MenuClass::Allowable,
        variants: Variants::Same(variant(path, shape, may_be_absent, ordinary)),
        operations: &[],
    }
}

/// An allowable entry that differs by major version.
const fn allowable_per_major(menu: Menu, v6: Option<Variant>, v7: Option<Variant>) -> Entry {
    Entry {
        menu,
        class: MenuClass::Allowable,
        variants: Variants::PerMajor { v6, v7 },
        operations: &[],
    }
}

const fn floor(menu: Menu, path: &'static str, reason: &'static str) -> Entry {
    Entry {
        menu,
        class: MenuClass::Floor(reason),
        variants: Variants::Same(variant(path, Shape::List, &[], &[])),
        operations: &[],
    }
}

/// The catalogue, in the order of [`Menu::ALL`].
const CATALOGUE: &[Entry] = &[
    allowable(
        Menu::SystemIdentity,
        "/system/identity",
        Shape::Single,
        &[],
        &["name"],
    ),
    allowable(
        Menu::SystemResource,
        "/system/resource",
        Shape::Single,
        &[],
        RESOURCE_FIELDS,
    ),
    allowable(
        Menu::SystemRouterboard,
        "/system/routerboard",
        Shape::Single,
        &["routerboard"],
        ROUTERBOARD_FIELDS,
    ),
    Entry {
        operations: &[Operation::Stats, Operation::MonitorTraffic],
        ..allowable(
            Menu::Interface,
            "/interface",
            Shape::List,
            &[],
            INTERFACE_FIELDS,
        )
    },
    Entry {
        operations: &[Operation::Monitor],
        ..allowable(
            Menu::InterfaceEthernet,
            "/interface/ethernet",
            Shape::List,
            &[],
            ETHERNET_FIELDS,
        )
    },
    Entry {
        operations: &[Operation::MonitorSlaves],
        ..allowable(
            Menu::InterfaceBonding,
            "/interface/bonding",
            Shape::List,
            &[],
            BONDING_FIELDS,
        )
    },
    allowable(
        Menu::InterfaceVlan,
        "/interface/vlan",
        Shape::List,
        &[],
        VLAN_FIELDS,
    ),
    allowable(
        Menu::InterfaceBridge,
        "/interface/bridge",
        Shape::List,
        &[],
        BRIDGE_FIELDS,
    ),
    allowable(
        Menu::InterfaceBridgePort,
        "/interface/bridge/port",
        Shape::List,
        &[],
        BRIDGE_PORT_FIELDS,
    ),
    allowable(
        Menu::IpAddress,
        "/ip/address",
        Shape::List,
        &[],
        IP_ADDRESS_FIELDS,
    ),
    allowable(
        Menu::Ipv6Address,
        "/ipv6/address",
        Shape::List,
        &["ipv6", "address"],
        IPV6_ADDRESS_FIELDS,
    ),
    allowable(Menu::Radius, "/radius", Shape::List, &[], RADIUS_FIELDS),
    allowable(
        Menu::SnmpCommunity,
        "/snmp/community",
        Shape::List,
        &[],
        SNMP_COMMUNITY_FIELDS,
    ),
    allowable(
        Menu::SystemNtpKey,
        "/system/ntp/key",
        Shape::List,
        &["key"],
        NTP_KEY_FIELDS,
    ),
    allowable(
        Menu::SystemLicense,
        "/system/license",
        Shape::Single,
        &[],
        LICENSE_FIELDS,
    ),
    allowable(
        Menu::SystemPackage,
        "/system/package",
        Shape::List,
        &[],
        PACKAGE_FIELDS,
    ),
    allowable(
        Menu::SystemDeviceMode,
        "/system/device-mode",
        Shape::Single,
        &["device-mode"],
        DEVICE_MODE_FIELDS,
    ),
    allowable(
        Menu::SystemHistory,
        "/system/history",
        Shape::List,
        &[],
        HISTORY_FIELDS,
    ),
    allowable(Menu::Log, "/log", Shape::List, &[], LOG_FIELDS),
    allowable(
        Menu::InterfaceBridgeHost,
        "/interface/bridge/host",
        Shape::List,
        &[],
        BRIDGE_HOST_FIELDS,
    ),
    allowable(
        Menu::InterfaceBridgeVlan,
        "/interface/bridge/vlan",
        Shape::List,
        &[],
        BRIDGE_VLAN_FIELDS,
    ),
    allowable(Menu::IpArp, "/ip/arp", Shape::List, &[], ARP_FIELDS),
    allowable(
        Menu::IpRoute,
        "/ip/route",
        Shape::List,
        &[],
        IP_ROUTE_FIELDS,
    ),
    allowable(
        Menu::Ipv6Route,
        "/ipv6/route",
        Shape::List,
        &["ipv6"],
        IPV6_ROUTE_FIELDS,
    ),
    allowable(
        Menu::IpNeighbor,
        "/ip/neighbor",
        Shape::List,
        &[],
        NEIGHBOR_FIELDS,
    ),
    allowable(
        Menu::RoutingOspfNeighbor,
        "/routing/ospf/neighbor",
        Shape::List,
        &[],
        OSPF_NEIGHBOR_FIELDS,
    ),
    // The fields of `/routing/bgp/peer` on v6 are not listed: every field there is
    // unknown, and redacted, since the path is secret-bearing.
    allowable_per_major(
        Menu::RoutingBgpSession,
        Some(variant("/routing/bgp/peer", Shape::List, &[], &[])),
        Some(variant(
            "/routing/bgp/session",
            Shape::List,
            &[],
            BGP_SESSION_FIELDS,
        )),
    ),
    floor(Menu::User, "/user", ACCOUNTS),
    floor(Menu::UserGroup, "/user/group", ACCOUNTS),
    floor(Menu::UserSshKeys, "/user/ssh-keys", ACCOUNTS),
    floor(
        Menu::File,
        "/file",
        "holds exports with secrets and backups, and a file named *.auto.rsc is executed \
         when uploaded",
    ),
    floor(
        Menu::SystemBackup,
        "/system/backup",
        "a full binary copy of the device, made to be restored, not read",
    ),
    floor(Menu::SystemScript, "/system/script", SCRIPTS),
    floor(
        Menu::SystemScriptEnvironment,
        "/system/script/environment",
        SCRIPTS,
    ),
    floor(
        Menu::SystemScheduler,
        "/system/scheduler",
        "runs scripts at set times, and its entries hold script text",
    ),
    floor(
        Menu::IpIpsecInstalledSa,
        "/ip/ipsec/installed-sa",
        "the live security associations, with the keys that encrypt the traffic now",
    ),
    floor(
        Menu::Zerotier,
        "/zerotier",
        "the device's ZeroTier identity, whose secret half lets anyone act as the device",
    ),
];

impl Menu {
    /// Every menu in the catalogue, allowable and floor alike.
    pub const ALL: &'static [Menu] = &[
        Menu::SystemIdentity,
        Menu::SystemResource,
        Menu::SystemRouterboard,
        Menu::Interface,
        Menu::InterfaceEthernet,
        Menu::InterfaceBonding,
        Menu::InterfaceVlan,
        Menu::InterfaceBridge,
        Menu::InterfaceBridgePort,
        Menu::IpAddress,
        Menu::Ipv6Address,
        Menu::Radius,
        Menu::SnmpCommunity,
        Menu::SystemNtpKey,
        Menu::SystemLicense,
        Menu::SystemPackage,
        Menu::SystemDeviceMode,
        Menu::SystemHistory,
        Menu::Log,
        Menu::InterfaceBridgeHost,
        Menu::InterfaceBridgeVlan,
        Menu::IpArp,
        Menu::IpRoute,
        Menu::Ipv6Route,
        Menu::IpNeighbor,
        Menu::RoutingOspfNeighbor,
        Menu::RoutingBgpSession,
        Menu::User,
        Menu::UserGroup,
        Menu::UserSshKeys,
        Menu::File,
        Menu::SystemBackup,
        Menu::SystemScript,
        Menu::SystemScriptEnvironment,
        Menu::SystemScheduler,
        Menu::IpIpsecInstalledSa,
        Menu::Zerotier,
    ];

    /// The data menus — identity, resource, routerboard, licence, the
    /// interfaces, Ethernet, VLANs, bridges and bridge ports, bonding, and the IPv4 and
    /// IPv6 addresses — for a policy that reads a device's inventory. A fixed list: a
    /// later release does not add to it, so a policy built from it allows the same menus
    /// in every release. Name it, or the exact menus; never [`Menu::ALL`], which holds
    /// the floor menus and grows with the catalogue. It is not free of secrets: the
    /// licence's `password` is a secret field, redacted unless the policy shows secrets
    /// for `/system/license`.
    ///
    /// ```
    /// use mikrotik_gate::{Access, Menu, Policy};
    ///
    /// let policy = Menu::INVENTORY
    ///     .iter()
    ///     .fold(Policy::builder(Access::ReadOnly), |b, menu| b.allow(*menu))
    ///     .build()
    ///     .expect("allowable menus");
    /// assert!(policy.allows(Menu::IpAddress) && !policy.allows(Menu::Radius));
    /// ```
    pub const INVENTORY: &'static [Menu] = &[
        Menu::SystemIdentity,
        Menu::SystemResource,
        Menu::SystemRouterboard,
        Menu::SystemLicense,
        Menu::Interface,
        Menu::InterfaceEthernet,
        Menu::InterfaceVlan,
        Menu::InterfaceBridge,
        Menu::InterfaceBridgePort,
        Menu::InterfaceBonding,
        Menu::IpAddress,
        Menu::Ipv6Address,
    ];

    fn entry(self) -> &'static Entry {
        // `CATALOGUE` holds one entry per menu, in the order of `ALL`; the test
        // `the_catalogue_matches_all` holds that, so the lookup always finds one.
        CATALOGUE
            .iter()
            .find(|entry| entry.menu == self)
            .expect("every menu has a catalogue entry")
    }

    /// The variants of the menu's entry.
    pub(crate) fn variants(self) -> &'static Variants {
        &self.entry().variants
    }

    /// The read operations the menu has: listing, then those its entry gives beyond it.
    pub(crate) fn operations(self) -> Vec<Operation> {
        std::iter::once(Operation::List)
            .chain(self.entry().operations.iter().copied())
            .collect()
    }

    /// Whether the menu has `operation`.
    pub(crate) fn gives(self, operation: Operation) -> bool {
        operation == Operation::List || self.entry().operations.contains(&operation)
    }

    /// The variant the methods below describe.
    fn described(self) -> &'static Variant {
        self.entry().variants.described()
    }

    /// The menu path, with slashes: `/ip/address`. For a menu whose entry differs by
    /// major version, the v7 path.
    pub fn path(self) -> &'static str {
        self.described().path()
    }

    /// Whether the menu is allowable or under the floor.
    pub fn class(self) -> MenuClass {
        self.entry().class
    }

    /// Whether the menu is under the floor: refused under every filter.
    pub fn is_floor(self) -> bool {
        matches!(self.class(), MenuClass::Floor(_))
    }

    /// Why the menu is under the floor; `None` for an allowable menu.
    pub fn floor_reason(self) -> Option<&'static str> {
        match self.class() {
            MenuClass::Floor(reason) => Some(reason),
            MenuClass::Allowable => None,
        }
    }

    /// Whether the menu holds a list of records or exactly one.
    pub fn shape(self) -> Shape {
        self.described().shape()
    }

    /// The path words whose `bad command name <word>` error means the menu is missing on
    /// that version or platform: `routerboard` for `/system/routerboard`; `ipv6` and
    /// `address` for `/ipv6/address` (v6 without the IPv6 package names `address`);
    /// `key` for `/system/ntp/key`; `device-mode` for `/system/device-mode`; `ipv6` for
    /// `/ipv6/route`. Empty for every other menu: no other menu can give the absent outcome
    /// from the device's error.
    pub fn may_be_absent(self) -> &'static [&'static str] {
        self.described().may_be_absent()
    }

    /// The menu's fields that carry secrets, from
    /// [`SENSITIVE_FIELDS`](crate::SENSITIVE_FIELDS).
    pub fn secret_fields(self) -> Vec<&'static str> {
        self.described().secret_fields()
    }

    /// Whether the menu holds any field from the sensitive list. In a secret-bearing
    /// menu every unknown field is redacted.
    pub fn is_secret_bearing(self) -> bool {
        self.described().is_secret_bearing()
    }

    /// The menu's fields the crate knows and classifies as ordinary — names that only
    /// sound secret among them. A field that is neither here nor in
    /// [`secret_fields`](Self::secret_fields) is unknown.
    pub fn ordinary_fields(self) -> &'static [&'static str] {
        self.described().ordinary_fields()
    }

    /// The command the crate sends to list the menu, exactly as it is sent; `Some` for
    /// every menu, the floor menus included, which the open policy reads
    /// ([`Policy::all_free`](crate::Policy::all_free)). Under a filter a floor menu is
    /// refused before its command is used.
    ///
    /// It is built from the crate's own text alone: the menu path as the command line
    /// writes it, with spaces, and the fixed words of the read and the output form. It is
    /// one line, and the same on v6 and v7 — but for a menu whose entry differs by major
    /// version, where it is the v7 command, and a session sends the one for the major
    /// version it read at open.
    pub fn command(self) -> Option<String> {
        Some(self.described().command())
    }
}

impl fmt::Display for Menu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.path())
    }
}

/// A part of the menu tree a policy can allow as a whole. A branch covers every
/// catalogued menu whose path lies below it, except floor menus, which stay refused.
/// `#[non_exhaustive]`: more branches can arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Branch {
    /// `/system`.
    System,
    /// `/interface`, the menu itself included.
    Interface,
    /// `/ip`.
    Ip,
    /// `/ipv6`.
    Ipv6,
}

impl Branch {
    /// Every branch.
    pub const ALL: &'static [Branch] =
        &[Branch::System, Branch::Interface, Branch::Ip, Branch::Ipv6];

    /// The branch's path: `/system`.
    pub fn path(self) -> &'static str {
        match self {
            Branch::System => "/system",
            Branch::Interface => "/interface",
            Branch::Ip => "/ip",
            Branch::Ipv6 => "/ipv6",
        }
    }

    /// Whether `menu` lies in this branch — floor menus included; whether a policy
    /// covers a menu is [`Policy::allows`](crate::Policy::allows).
    pub fn contains(self, menu: Menu) -> bool {
        let path = menu.path();
        let root = self.path();
        path == root
            || path
                .strip_prefix(root)
                .is_some_and(|rest| rest.starts_with('/'))
    }

    /// The allowable menus this branch covers.
    pub fn menus(self) -> Vec<Menu> {
        Menu::ALL
            .iter()
            .copied()
            .filter(|m| self.contains(*m) && !m.is_floor())
            .collect()
    }

    /// The floor menus that lie in this branch, which it does not cover.
    pub fn floor_menus(self) -> Vec<Menu> {
        Menu::ALL
            .iter()
            .copied()
            .filter(|m| self.contains(*m) && m.is_floor())
            .collect()
    }
}

impl fmt::Display for Branch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.path())
    }
}

#[cfg(test)]
mod tests {
    use super::{CATALOGUE, Menu, Shape};

    #[test]
    fn the_catalogue_matches_all() {
        assert_eq!(CATALOGUE.len(), Menu::ALL.len());
        for (entry, menu) in CATALOGUE.iter().zip(Menu::ALL) {
            assert_eq!(entry.menu, *menu);
        }
    }

    #[test]
    fn commands_use_spaces_and_the_fixed_words() {
        assert_eq!(
            Menu::IpAddress.command().as_deref(),
            Some("/ip address print detail without-paging")
        );
        assert_eq!(
            Menu::SystemIdentity.command().as_deref(),
            Some("/system identity print")
        );
        assert_eq!(
            Menu::User.command().as_deref(),
            Some("/user print detail without-paging")
        );
        for menu in Menu::ALL {
            let command = menu.command().expect("every menu has a command");
            assert!(!command.contains('\n') && !command.contains('\r'));
        }
        assert_eq!(Menu::SystemResource.shape(), Shape::Single);
    }
}

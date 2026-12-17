// SPDX-License-Identifier: MIT OR Apache-2.0
//! The catalogue: every menu the crate knows, each one classified.
//!
//! A [`Menu`] is a typed value. A consumer cannot name a menu the catalogue lacks, so a
//! request, and a policy entry, can only ever name a classified menu. Each menu says:
//!
//! - its path, written with slashes (`/ip/address`), and the command the crate sends to
//!   read it ([`Menu::command`]);
//! - whether it is under the floor — refused under every filter — and why
//!   ([`Menu::floor_reason`]); an operation can be under the floor too
//!   ([`Operation::is_floor`]);
//! - which of its fields carry secrets ([`Menu::secret_fields`], from
//!   [`SENSITIVE_FIELDS`](crate::SENSITIVE_FIELDS)), and so whether the menu is
//!   secret-bearing ([`Menu::is_secret_bearing`]);
//! - which of its fields are known and ordinary ([`Menu::ordinary_fields`]): a field in
//!   neither list is unknown, and is treated with suspicion (see [`crate::redact`]);
//! - whether it may be absent on some versions or platforms, and which path words the
//!   device's error names when it is ([`Menu::may_be_absent`]);
//! - whether it holds a list of records or exactly one ([`Shape`]);
//! - which operations it has: listing, which every menu has but `/system/backup`, which
//!   the device cannot print, `/ip/firewall/connection`, which is counted only, and
//!   [`Menu::Ping`], [`Menu::ToolWol`] and the other diagnostics' commands, statistics for
//!   `/interface` and
//!   `/interface/ethernet`, monitoring once, which names its target
//!   ([`Target`](crate::Target)), for `/interface/ethernet`, `/interface`,
//!   `/interface/bonding`, and the Wi-Fi, wireless, LTE, PPP client and tunnel menus that have a
//!   monitor, counting for `/ip/route`, `/ipv6/route` and `/ip/firewall/connection`, the
//!   diagnostic `ping`, the one operation of [`Menu::Ping`], a command without a menu of its
//!   own — `/tool/ping` on v7, `/ping` on v6 —, the diagnostics `traceroute`, `torch`,
//!   `ip-scan`, `mac-scan`, `bandwidth-test` and `fetch`, each the one operation of a command
//!   without a menu of its own under `/tool`, the diagnostic `wol`, the one operation of
//!   [`Menu::ToolWol`], `/tool/wol`, the actions — `reset-counters` for `/interface`,
//!   `cable-test` for `/interface/ethernet`, `disconnect` for `/ppp/active`, `renew` and, under the
//!   floor, `release` for `/ip/dhcp-client`, each of which names its target,
//!   `check-for-updates` and, under the floor, `install` for `/system/package/update`,
//!   `upgrade`, under the floor, for `/system/routerboard`, and `reboot`, `shutdown` and
//!   `reset-configuration`, the one operation of [`Menu::SystemReboot`],
//!   [`Menu::SystemShutdown`] and [`Menu::SystemResetConfiguration`] —, and the streams:
//!   `follow` for `/log`, and monitoring without `once` for every menu monitored once but
//!   `/interface/bonding` ([`Operation`]);
//! - which of its fields hold a comma-separated list, which a record selection compares item
//!   by item: `topics` of `/log`.
//!
//! Where a menu's path or output form differs between v6 and v7, its entry holds one for
//! each major version, and the menu is the same typed value to the consumer. A session
//! chooses by the major version it read at open
//! ([`Facts::major`](crate::Facts::major)); the methods of [`Menu`] describe the v7
//! entry of such a menu. [`Menu::RoutingBgpSession`] is one.
//!
//! Where a menu's output form differs between platforms within v7, its entry holds one for
//! v6, one for x86 on v7 and one for the other v7 platforms, the hardware; a session chooses
//! on v7 by the platform the `architecture-name` it read at open names
//! ([`Facts::architecture`](crate::Facts::architecture)), and the methods of [`Menu`]
//! describe the v7 hardware entry. [`Menu::SystemHealth`] is one.
//!
//! [`Branch`] names a part of the menu tree a policy can allow as a whole.

use std::fmt;

use crate::session::{Argument, Operation};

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
    /// `/system/health` — voltages, temperatures and fans. Its entry differs by platform on
    /// v7: a list of records with `name`, `value` and `type` on hardware, one record on x86
    /// (CHR among them); one record on v6, on every platform. The methods of [`Menu`]
    /// describe the v7 hardware entry.
    SystemHealth,
    /// `/system/resource/cpu` — the load of each CPU core.
    SystemResourceCpu,
    /// `/ip/dhcp-server/lease` — the DHCP server's leases.
    IpDhcpServerLease,
    /// `/interface/wireless/registration-table` — the clients registered to the wireless
    /// interfaces, and on a station the access point it is registered to. May be absent (path
    /// word `wireless`): the menu comes with the wireless package.
    InterfaceWirelessRegistrationTable,
    /// `/interface/wifi/registration-table` — the clients registered to the Wi-Fi interfaces.
    /// v7 only: on v6 it gives the absent outcome without asking the device. May be absent on
    /// v7 (path word `wifi`).
    InterfaceWifiRegistrationTable,
    /// `/ip/firewall/connection` — the connection tracking table. Counted only
    /// ([`Operation::Count`]), never listed: it has no listing, and no fields the catalogue
    /// knows.
    IpFirewallConnection,
    /// `ping` — a command without a menu of its own, a diagnostic: its one operation is
    /// [`Operation::Ping`], and it has no listing. Its entry differs by major version:
    /// `/tool/ping` on v7, `/ping` on v6. The methods of [`Menu`] describe the v7 entry.
    Ping,
    /// `/interface/wifi` — the Wi-Fi interfaces, monitored once ([`Operation::Monitor`]) and as a
    /// stream ([`Operation::MonitorFollow`]). v7 only: on v6 it gives the absent outcome without
    /// asking the device. May be absent on v7 (path word `wifi`). Secret-bearing: `passphrase` and
    /// `eap-password`; its printed fields are dotted (`security.passphrase`), and every field the
    /// catalogue does not know is redacted.
    InterfaceWifi,
    /// `/interface/wireless` — the wireless interfaces of the wireless package, monitored once and
    /// as a stream. May be absent (path word `wireless`). Secret-bearing: `nv2-preshared-key`. It
    /// lists no ordinary fields: the saved 7.25.3 tree, of the base build, does not hold the menu,
    /// so every field is unknown, and redacted.
    InterfaceWireless,
    /// `/interface/lte` — the LTE interfaces, monitored once and as a stream: the monitor is the
    /// LTE information — operator, cell, signal, `imei`, `imsi`, `iccid` —, which with `pin-status`
    /// is ordinary. May be absent (path word `lte`). Secret-bearing: `pin`.
    InterfaceLte,
    /// `/interface/pppoe-client` — the PPPoE clients, monitored once and as a stream.
    /// Secret-bearing: `password`.
    InterfacePppoeClient,
    /// `/interface/l2tp-client` — the L2TP clients, monitored once and as a stream. Secret-bearing:
    /// `password` and `ipsec-secret`.
    InterfaceL2tpClient,
    /// `/interface/sstp-client` — the SSTP clients, monitored once and as a stream. Secret-bearing:
    /// `password`.
    InterfaceSstpClient,
    /// `/interface/ovpn-client` — the OpenVPN clients, monitored once and as a stream.
    /// Secret-bearing: `password`.
    InterfaceOvpnClient,
    /// `/interface/pptp-client` — the PPTP clients, monitored once and as a stream. Secret-bearing:
    /// `password`.
    InterfacePptpClient,
    /// `/interface/l2tp-ether` — the L2TP Ethernet tunnels, monitored once and as a stream. v7
    /// only: on v6 it gives the absent outcome without asking the device. Secret-bearing:
    /// `ipsec-secret`.
    InterfaceL2tpEther,
    /// `/interface/vpls` — the VPLS tunnels, monitored once and as a stream.
    InterfaceVpls,
    /// `/interface/macsec` — the MACsec interfaces, monitored once and as a stream. v7 only: on v6
    /// it gives the absent outcome without asking the device. Secret-bearing: `cak`; `key-server`
    /// is ordinary.
    InterfaceMacsec,
    /// `/system/resource/irq` — the interrupts, and the CPU each is handled on.
    SystemResourceIrq,
    /// `wol` — a command without a menu of its own, a diagnostic: its one operation is
    /// [`Operation::Wol`], and it has no listing. `/tool/wol` on v6 and v7.
    ToolWol,
    /// `traceroute` — a command without a menu of its own, a diagnostic: its one operation is
    /// [`Operation::Traceroute`], and it has no listing. `/tool/traceroute` on v6 and v7.
    ToolTraceroute,
    /// `torch` — a command without a menu of its own, a diagnostic: its one operation is
    /// [`Operation::Torch`], and it has no listing. `/tool/torch` on v6 and v7.
    ToolTorch,
    /// `ip-scan` — a command without a menu of its own, a diagnostic: its one operation is
    /// [`Operation::IpScan`], and it has no listing. `/tool/ip-scan` on v6 and v7.
    ToolIpScan,
    /// `mac-scan` — a command without a menu of its own, a diagnostic: its one operation is
    /// [`Operation::MacScan`], and it has no listing. `/tool/mac-scan` on v6 and v7.
    ToolMacScan,
    /// `bandwidth-test` — a command without a menu of its own, a diagnostic: its one operation
    /// is [`Operation::BandwidthTest`], and it has no listing. `/tool/bandwidth-test` on v6 and
    /// v7.
    ToolBandwidthTest,
    /// `fetch` into memory — a command without a menu of its own, a diagnostic: its one
    /// operation is [`Operation::Fetch`], and it has no listing. `/tool/fetch` on v6 and v7.
    /// `fetch` to a file is not offered (FILTER §4.1).
    ToolFetch,
    /// `/ppp/active` — the active PPP sessions. Disconnecting one is an action on it,
    /// [`Operation::Disconnect`].
    PppActive,
    /// `/ip/dhcp-client` — the DHCP clients. Secret-bearing: `script`. Renewing a lease is an
    /// action on it, [`Operation::Renew`]; releasing one, [`Operation::Release`], is under the
    /// floor.
    IpDhcpClient,
    /// `/system/package/update` — the update channel and what the last check found. One
    /// record. Checking for updates is an action on it, [`Operation::CheckForUpdates`];
    /// installing what it found, [`Operation::Install`], is under the floor.
    SystemPackageUpdate,
    /// `reboot` — a command without a menu of its own, an action that takes the device away
    /// for a while: its one operation is [`Operation::Reboot`], and it has no listing.
    /// `/system/reboot` on v6 and v7. A filter allows it only by naming it.
    SystemReboot,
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
    /// `shutdown` — a command without a menu of its own, under the floor: its one operation
    /// is [`Operation::Shutdown`], and it has no listing. `/system/shutdown` on v6 and v7.
    SystemShutdown,
    /// `reset-configuration` — a command without a menu of its own, under the floor: its one
    /// operation is [`Operation::ResetConfiguration`], and it has no listing.
    /// `/system/reset-configuration` on v6 and v7.
    SystemResetConfiguration,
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
    /// operation and the output form, and, for an operation that names a target, the checked
    /// values of `argument` where the operation puts them: a monitoring operation's target,
    /// the target of `reset-counters`, `cable-test`, `disconnect`, `renew` and `release`, the
    /// address of `ping` and `traceroute`, the interface of
    /// `torch`, `ip-scan`, `mac-scan` and `wol`, and `fetch`'s URL, each in double quotes; the
    /// count of `ping` and `traceroute`, a duration as `<n>s`, `ip-scan`'s address range,
    /// `bandwidth-test`'s address, protocol and direction, `fetch`'s `output=user` and, for an
    /// `https` URL, its certificate check, and `wol`'s MAC address, each without quotes;
    /// `follow` adds `follow` to the list form's words; a monitor without `once` is the
    /// monitor's words and its target alone; `cable-test` and `check-for-updates`
    /// add `once`; `reboot`, `shutdown` and `reset-configuration` are the path alone. `None` for an
    /// operation that names a target when `argument` does not hold the values it takes; an
    /// operation that names none takes no argument.
    pub(crate) fn command_for(
        &self,
        operation: Operation,
        argument: Option<&Argument>,
    ) -> Option<String> {
        let words = self.path.trim_start_matches('/').replace('/', " ");
        let quoted = || match argument {
            Some(Argument::Target(target)) => Some(format!("\"{}\"", target.as_str())),
            _ => None,
        };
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
            (Operation::Count, _) => format!("/{words} print count-only"),
            (Operation::Ping | Operation::Traceroute, _) => match argument {
                Some(Argument::Address(address, count)) => {
                    format!("/{words} \"{}\" count={}", address.as_str(), count.get())
                }
                _ => return None,
            },
            (Operation::Torch | Operation::MacScan, _) => match argument {
                Some(Argument::Interface(interface, duration)) => format!(
                    "/{words} interface=\"{}\" duration={}s",
                    interface.as_str(),
                    duration.seconds()
                ),
                _ => return None,
            },
            (Operation::IpScan, _) => match argument {
                Some(Argument::IpScan(interface, range, duration)) => format!(
                    "/{words} interface=\"{}\" address-range={} duration={}s",
                    interface.as_str(),
                    range.as_str(),
                    duration.seconds()
                ),
                _ => return None,
            },
            (Operation::BandwidthTest, _) => match argument {
                Some(Argument::BandwidthTest(address, duration, protocol, direction)) => format!(
                    "/{words} address={} duration={}s protocol={} direction={}",
                    address.as_str(),
                    duration.seconds(),
                    protocol.word(),
                    direction.word()
                ),
                _ => return None,
            },
            (Operation::Fetch, _) => match argument {
                Some(Argument::Fetch(url, idle_timeout, check_certificate)) => {
                    let check = match (url.is_https(), check_certificate) {
                        (false, _) => "",
                        (true, true) => " check-certificate=yes",
                        (true, false) => " check-certificate=no",
                    };
                    format!(
                        "/{words} url=\"{}\" output=user idle-timeout={}s{check}",
                        url.as_str(),
                        idle_timeout.seconds()
                    )
                }
                _ => return None,
            },
            (Operation::Wol, _) => match argument {
                Some(Argument::Wol(mac, interface)) => format!(
                    "/{words} mac={} interface=\"{}\"",
                    mac.as_str(),
                    interface.as_str()
                ),
                _ => return None,
            },
            (Operation::ResetCounters, _) => format!("/{words} reset-counters {}", quoted()?),
            (Operation::CableTest, _) => format!("/{words} cable-test {} once", quoted()?),
            (Operation::Disconnect, _) => format!("/{words} remove {}", quoted()?),
            (Operation::CheckForUpdates, _) => format!("/{words} check-for-updates once"),
            (Operation::Renew, _) => format!("/{words} renew {}", quoted()?),
            (Operation::Release, _) => format!("/{words} release {}", quoted()?),
            (Operation::Install, _) => format!("/{words} install"),
            (Operation::Upgrade, _) => format!("/{words} upgrade"),
            // A command without a menu of its own: the path is the command.
            (Operation::Reboot | Operation::Shutdown | Operation::ResetConfiguration, _) => {
                format!("/{words}")
            }
            (Operation::Follow, _) => format!("/{words} print detail follow without-paging"),
            (Operation::MonitorFollow, _) => format!("/{words} monitor {}", quoted()?),
            (Operation::MonitorTrafficFollow, _) => {
                format!("/{words} monitor-traffic {}", quoted()?)
            }
        })
    }

    /// The form the output of `operation` is read in: the shape for listing, the list form
    /// for statistics, the properties form for monitoring once, the count form for counting,
    /// the table form with `ping`'s fixed header for `ping`, the table form as frames, with the
    /// operation's columns, for `traceroute`, `torch`, `ip-scan` and `mac-scan`, the properties
    /// form as frames for `bandwidth-test`, `cable-test` and `check-for-updates`, the fetched
    /// form for `fetch`, the empty form for `wol` and the other actions, the list form for
    /// `follow`, each record as it comes, and the properties form as frames for a monitor
    /// without `once`, each frame as it comes.
    pub(crate) fn form_for(&self, operation: Operation) -> Form {
        match operation {
            Operation::List => Form::Records(self.shape),
            Operation::Stats | Operation::Follow => Form::Records(Shape::List),
            Operation::Monitor | Operation::MonitorTraffic | Operation::MonitorSlaves => {
                Form::Records(Shape::Single)
            }
            Operation::Count => Form::Count,
            Operation::Ping => Form::Table(Table {
                columns: PING_HEADER,
                refreshes: false,
            }),
            Operation::Traceroute => Form::Table(Table {
                columns: TRACEROUTE_COLUMNS,
                refreshes: true,
            }),
            Operation::Torch => Form::Table(Table {
                columns: TORCH_COLUMNS,
                refreshes: true,
            }),
            Operation::IpScan => Form::Table(Table {
                columns: IP_SCAN_COLUMNS,
                refreshes: true,
            }),
            Operation::MacScan => Form::Table(Table {
                columns: MAC_SCAN_COLUMNS,
                refreshes: true,
            }),
            Operation::BandwidthTest
            | Operation::CableTest
            | Operation::CheckForUpdates
            | Operation::MonitorFollow
            | Operation::MonitorTrafficFollow => Form::Frames,
            Operation::Fetch => Form::Fetched,
            Operation::Wol
            | Operation::ResetCounters
            | Operation::Disconnect
            | Operation::Renew
            | Operation::Reboot
            | Operation::Shutdown
            | Operation::ResetConfiguration
            | Operation::Release
            | Operation::Install
            | Operation::Upgrade => Form::Empty,
        }
    }
}

/// The form an operation's output is read in (`DEVELOPMENT.md`, «The output forms»).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// Records: the list form for [`Shape::List`], the properties form for
    /// [`Shape::Single`].
    Records(Shape),
    /// The properties form, as frames: a field name the frame already holds begins a new
    /// frame, and the reply is one record, the last frame; a stream hands over each frame
    /// as one record.
    Frames,
    /// The count form: one line holding a non-negative whole number.
    Count,
    /// The table form, with the columns the operation can print.
    Table(Table),
    /// The empty form, an action's success: no output at all.
    Empty,
    /// The fetched form: the properties form, as frames, whose last frame holds `status`,
    /// `downloaded` and `data`.
    Fetched,
}

/// The columns an operation read in the table form can print, and how its header is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Table {
    /// Every column the operation can print, in the device's order.
    pub(crate) columns: &'static [&'static str],
    /// Whether the device redraws the table while the operation runs. When it does, the
    /// header names the columns some row has a value for, in the order of `columns`, after an
    /// optional `Columns:` line that names the same columns but `#`; a `Columns:` line or a
    /// header line begins a new frame, and the reply is the last frame. When it does not, the
    /// header is exactly `columns`, with no `Columns:` line, and a second header line fails.
    pub(crate) refreshes: bool,
}

/// The header `ping` prints, the column names in their order, as MikroTik's manual shows it
/// in every example of [Ping](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/ping/):
/// `SEQ HOST SIZE TTL TIME STATUS`.
const PING_HEADER: &[&str] = &["SEQ", "HOST", "SIZE", "TTL", "TIME", "STATUS"];

/// The columns `traceroute` can print, in the device's order: the hop's number, `#`, then
/// those the manual's [Traceroute](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/traceroute/)
/// shows. Its `Columns:` line names them without `#`. They are its fields the crate knows, all
/// ordinary.
const TRACEROUTE_COLUMNS: &[&str] = &[
    "#", "ADDRESS", "LOSS", "SENT", "LAST", "AVG", "BEST", "WORST", "STD-DEV", "STATUS",
];

/// The columns `torch` can print, in the device's order: the order of the examples of
/// [Torch](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/torch/),
/// which show `CPU` and `VLAN-ID` first, each in its own example, and `CPU` before `VLAN-ID`
/// as the [torch](https://manual.mikrotik.com/docs/cli-reference/tool/torch/) reference lists
/// them. They are its fields the crate knows, all ordinary.
const TORCH_COLUMNS: &[&str] = &[
    "CPU",
    "VLAN-ID",
    "MAC-PROTOCOL",
    "IP-PROTOCOL",
    "DSCP",
    "SRC-ADDRESS",
    "SRC-PORT",
    "DST-ADDRESS",
    "DST-PORT",
    "TX",
    "RX",
    "TX-PACKETS",
    "RX-PACKETS",
];

/// The columns `ip-scan` can print, in the device's order, as the manual's
/// [IP Scan](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/ip-scan/)
/// describes them. They are its fields the crate knows, all ordinary.
const IP_SCAN_COLUMNS: &[&str] = &["ADDRESS", "MAC-ADDRESS", "TIME", "DNS", "SNMP", "NETBIOS"];

/// The columns `mac-scan` can print, in the device's order, as the manual's example in
/// [MAC server](https://manual.mikrotik.com/docs/management-tools/mac-server/) shows them.
/// They are its fields the crate knows, all ordinary.
const MAC_SCAN_COLUMNS: &[&str] = &["MAC-ADDRESS", "ADDRESS", "AGE"];

/// The fields of `bandwidth-test` the crate knows, all ordinary: the names the saved 7.25.3
/// tree gives its `proplist`.
const BANDWIDTH_TEST_FIELDS: &[&str] = &[
    "connection-count",
    "direction",
    "duration",
    "local-cpu-load",
    "lost-packets",
    "random-data",
    "remote-cpu-load",
    "rx-10-second-average",
    "rx-current",
    "rx-size",
    "rx-total-average",
    "status",
    "tcp-info",
    "tx-10-second-average",
    "tx-current",
    "tx-size",
    "tx-total-average",
];

/// The fields of `fetch` the crate knows, all ordinary: the names the saved 7.25.3 tree gives
/// its `proplist`, but `http-headers`, which `output=user` does not print.
const FETCH_FIELDS: &[&str] = &[
    "code",
    "data",
    "downloaded",
    "duration",
    "status",
    "total",
    "uploaded",
];

/// The fields of `ping` the crate knows, all ordinary: the columns of its header, then the
/// names its summary line gives, as the manual's [ping](https://manual.mikrotik.com/docs/cli-reference/tool/ping/)
/// reference lists them.
const PING_FIELDS: &[&str] = &[
    "SEQ",
    "HOST",
    "SIZE",
    "TTL",
    "TIME",
    "STATUS",
    "sent",
    "received",
    "packet-loss",
    "min-rtt",
    "avg-rtt",
    "max-rtt",
];

/// The variants of an entry: one for v6 and v7 alike, one per major version, `None` where
/// the menu does not exist on that version, or one for v6 and one per platform on v7.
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
    /// One for v6, on every platform, and on v7 one for x86 and one for hardware: only v7
    /// needs the platform.
    PerPlatformOnV7 {
        /// The v6 variant.
        v6: Variant,
        /// The v7 variant for x86, CHR among them.
        v7_x86: Variant,
        /// The v7 variant for every other platform.
        v7_hardware: Variant,
    },
}

/// The platform a device runs on, as far as the catalogue tells platforms apart: x86, CHR
/// among them, or hardware, every other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Platform {
    /// `architecture-name` is `x86` or `x86_64`.
    X86,
    /// Any other `architecture-name`.
    Hardware,
}

impl Platform {
    /// The platform `architecture-name` names: [`Platform::X86`] for `x86` and `x86_64`,
    /// [`Platform::Hardware`] for any other value.
    pub(crate) fn of(architecture: &str) -> Platform {
        match architecture {
            "x86" | "x86_64" => Platform::X86,
            _ => Platform::Hardware,
        }
    }
}

/// Why no variant of an entry can be chosen for a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoVariant {
    /// The catalogue holds no variant of the menu for this major version.
    NotOnMajor(u32),
    /// The entry differs by major version, and the major version is not known.
    MajorUnknown,
    /// The entry differs by platform on this major version, and the platform is not known.
    PlatformUnknown,
}

impl Variants {
    /// The variant for a device of major version `major` and platform `platform` (`None`
    /// when it is not known): the one variant of an entry that is the same on v6 and v7,
    /// whatever `major` is; for an entry that differs by major version, the one for `major`
    /// when the entry holds one; for an entry that differs by platform on v7, the v6 one on
    /// v6, whatever `platform` is, and on v7 the one for `platform`. No other version's or
    /// platform's variant is ever chosen in its place.
    pub(crate) fn on(
        &'static self,
        major: Option<u32>,
        platform: Option<Platform>,
    ) -> Result<&'static Variant, NoVariant> {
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
            Variants::PerPlatformOnV7 {
                v6,
                v7_x86,
                v7_hardware,
            } => match major.ok_or(NoVariant::MajorUnknown)? {
                6 => Ok(v6),
                7 => match platform.ok_or(NoVariant::PlatformUnknown)? {
                    Platform::X86 => Ok(v7_x86),
                    Platform::Hardware => Ok(v7_hardware),
                },
                other => Err(NoVariant::NotOnMajor(other)),
            },
        }
    }

    /// The variants for a device of major version `major`, on every platform: those `on`
    /// can choose for it. `major` is 6 or 7; any other gives none.
    #[cfg(test)]
    pub(crate) fn on_major(&self, major: u32) -> Vec<&Variant> {
        match (self, major) {
            (Variants::Same(variant), 6 | 7) => vec![variant],
            (Variants::PerMajor { v6, .. }, 6) => v6.iter().collect(),
            (Variants::PerMajor { v7, .. }, 7) => v7.iter().collect(),
            (Variants::PerPlatformOnV7 { v6, .. }, 6) => vec![v6],
            (
                Variants::PerPlatformOnV7 {
                    v7_x86,
                    v7_hardware,
                    ..
                },
                7,
            ) => vec![v7_x86, v7_hardware],
            _ => Vec::new(),
        }
    }

    /// Every variant the entry holds: the one, one for each major version the menu exists
    /// on, or the v6 one and each v7 platform's.
    pub(crate) fn each(&self) -> impl Iterator<Item = &Variant> {
        let held: [Option<&Variant>; 3] = match self {
            Variants::Same(variant) => [Some(variant), None, None],
            Variants::PerMajor { v6, v7 } => [v6.as_ref(), v7.as_ref(), None],
            Variants::PerPlatformOnV7 {
                v6,
                v7_x86,
                v7_hardware,
            } => [Some(v6), Some(v7_x86), Some(v7_hardware)],
        };
        held.into_iter().flatten()
    }

    /// The variant the methods of [`Menu`] describe: the one variant, for an entry that
    /// differs by major version the v7 one, and the v6 one when it has no v7, and for an
    /// entry that differs by platform on v7 the v7 hardware one.
    fn described(&self) -> &Variant {
        // Every entry holds at least one variant; the test
        // `commands_use_spaces_and_the_fixed_words` holds that, for every menu.
        match self {
            Variants::Same(variant) => variant,
            Variants::PerMajor { v6, v7 } => v7
                .as_ref()
                .or(v6.as_ref())
                .expect("every catalogue entry holds a variant"),
            Variants::PerPlatformOnV7 { v7_hardware, .. } => v7_hardware,
        }
    }
}

/// One catalogue entry.
struct Entry {
    menu: Menu,
    class: MenuClass,
    variants: Variants,
    /// Whether the menu has listing: every menu but `/system/backup`, which the device
    /// cannot print, and `/ip/firewall/connection`, which is counted only.
    lists: bool,
    /// The operations the menu has beyond listing.
    operations: &'static [Operation],
    /// The fields whose value is a comma-separated list of items.
    list_fields: &'static [&'static str],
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

/// The fields of `/system/health` on v7 hardware, in MikroTik's manual: one record per
/// sensor.
const HEALTH_LIST_FIELDS: &[&str] = &["name", "value", "type"];

/// The fields of `/system/health` on v7 x86, in MikroTik's manual: the sensors, one
/// property each, and the monitoring state.
const HEALTH_X86_FIELDS: &[&str] = &[
    "core",
    "3.3v",
    "5v",
    "12v",
    "lm87-temp",
    "cpu-temp",
    "board-temp",
    "voltage1",
    "voltage2",
    "voltage3",
    "voltage4",
    "voltage5",
    "voltage6",
    "voltage7",
    "voltage8",
    "voltage9",
    "voltage10",
    "temp1",
    "temp2",
    "temp3",
    "fan1",
    "fan2",
    "fan3",
    "state",
    "state-after-reboot",
];

/// The fields of `/system/resource/cpu`, from the saved 7.25.3 tree.
const CPU_FIELDS: &[&str] = &["cpu", "disk", "irq", "load"];

/// The ordinary fields of `/ip/dhcp-server/lease`, from the saved 7.25.3 tree.
const DHCP_LEASE_FIELDS: &[&str] = &[
    "active-address",
    "active-agent-circuit-id",
    "active-agent-circuit-id-ascii",
    "active-agent-remote-id",
    "active-agent-remote-id-ascii",
    "active-client-id",
    "active-mac-address",
    "active-server",
    "address",
    "address-lists",
    "age",
    "agent-circuit-id",
    "agent-remote-id",
    "allow-dual-stack-queue",
    "always-broadcast",
    "block-access",
    "blocked",
    "class-id",
    "client-id",
    "dhcp-option",
    "dhcp-option-set",
    "disabled",
    "dynamic",
    "expires-after",
    "host-name",
    "insert-queue-before",
    "last-seen",
    "lease-time",
    "mac-address",
    "parent-queue",
    "queue-type",
    "radius",
    "rate-limit",
    "reconfigure-last-sent",
    "reconfigure-status",
    "routes",
    "server",
    "src-mac-address",
    "status",
    "use-src-mac",
];

/// The fields of `/interface/wireless/registration-table` in MikroTik's manual.
const WIRELESS_REGISTRATION_FIELDS: &[&str] = &[
    "interface",
    "radio-name",
    "mac-address",
    "ap",
    "wds",
    "bridge",
    "rx-rate",
    "tx-rate",
    "packets",
    "bytes",
    "frames",
    "frame-bytes",
    "hw-frames",
    "hw-frame-bytes",
    "packed-frames",
    "packed-bytes",
    "tx-frames-timed-out",
    "uptime",
    "last-activity",
    "signal-strength",
    "signal-to-noise",
    "signal-strength-ch0",
    "signal-strength-ch1",
    "signal-strength-ch2",
    "signal-strength-ch3",
    "tx-signal-strength-ch0",
    "tx-signal-strength-ch1",
    "tx-signal-strength-ch2",
    "tx-signal-strength-ch3",
    "evm-ch0",
    "evm-ch1",
    "evm-ch2",
    "evm-ch3",
    "tx-evm-ch0",
    "tx-evm-ch1",
    "tx-evm-ch2",
    "tx-evm-ch3",
    "strength-at-rates",
    "tx-signal-strength",
    "tx-ccq",
    "rx-ccq",
    "p-throughput",
    "ack-timeout",
    "distance",
    "nstreme",
    "nstreme-plus",
    "framing-mode",
    "framing-limit",
    "framing-current-size",
    "routeros-version",
    "last-ip",
    "ap-tx-limit",
    "client-tx-limit",
    "802.1x-port-enabled",
    "authentication-type",
    "encryption",
    "group-encryption",
    "management-protection",
    "compression",
    "wmm-enabled",
    "wmm-ps-enabled",
    "tx-rate-set",
    "vlan-id",
    "tdma-timing-offset",
    "tdma-tx-size",
    "tdma-rx-size",
    "tdma-retx",
    "tdma-winfull",
    "eap-identity",
];

/// The fields of `/interface/wifi/registration-table`, from the saved 7.25.3 tree.
const WIFI_REGISTRATION_FIELDS: &[&str] = &[
    "auth-type",
    "authorized",
    "band",
    "bytes",
    "dhcp-address",
    "dhcp-hostname",
    "eap-identity",
    "eap-username",
    "interface",
    "last-activity",
    "mac-address",
    "mfp",
    "mld-interfaces",
    "mld-link-addresses",
    "packets",
    "rx-bits-per-second",
    "rx-bits-per-second-per-link",
    "rx-bytes-per-link",
    "rx-packets-per-link",
    "rx-rate",
    "rx-rate-per-link",
    "signal",
    "signal-per-link",
    "ssid",
    "tx-bits-per-second",
    "tx-bits-per-second-per-link",
    "tx-bytes-per-link",
    "tx-packets-per-link",
    "tx-rate",
    "tx-rate-per-link",
    "uptime",
    "vlan-id",
];

/// The ordinary fields of `/interface/wifi`, from the saved 7.25.3 tree. `passphrase` and
/// `eap-password` are on the sensitive list; the device prints them dotted
/// (`security.passphrase`), and those names, like every name that suggests a secret, are not
/// listed: they are unknown, and redacted, since the menu is secret-bearing.
const WIFI_FIELDS: &[&str] = &[
    "aaa",
    "aaa.called-format",
    "aaa.calling-format",
    "aaa.interim-update",
    "aaa.mac-caching",
    "aaa.nas-identifier",
    "aaa.username-format",
    "arp",
    "arp-timeout",
    "bound",
    "cap",
    "channel",
    "channel.afc",
    "channel.band",
    "channel.deprioritize-unii-3-4",
    "channel.frequency",
    "channel.preamble-puncturing",
    "channel.reselect-interval",
    "channel.reselect-time",
    "channel.secondary-frequency",
    "channel.skip-dfs-channels",
    "channel.width",
    "configuration",
    "configuration.antenna-gain",
    "configuration.beacon-interval",
    "configuration.chains",
    "configuration.country",
    "configuration.distance",
    "configuration.dtim-period",
    "configuration.hide-ssid",
    "configuration.hw-protection-mode",
    "configuration.installation",
    "configuration.manager",
    "configuration.max-clients",
    "configuration.mode",
    "configuration.multicast-enhance",
    "configuration.qos-classifier",
    "configuration.ssid",
    "configuration.station-roaming",
    "configuration.tx-chains",
    "configuration.tx-power",
    "datapath",
    "datapath.bridge",
    "datapath.bridge-cost",
    "datapath.bridge-horizon",
    "datapath.client-isolation",
    "datapath.interface-list",
    "datapath.traffic-processing",
    "datapath.vlan-id",
    "default-name",
    "disable-running-check",
    "disabled",
    "dynamic",
    "inactive",
    "interworking",
    "interworking.3gpp-info",
    "interworking.3gpp-info-raw",
    "interworking.authentication-types",
    "interworking.connection-capabilities",
    "interworking.domain-names",
    "interworking.esr",
    "interworking.hessid",
    "interworking.hotspot20",
    "interworking.hotspot20-dgaf",
    "interworking.internet",
    "interworking.ipv4-availability",
    "interworking.ipv6-availability",
    "interworking.network-type",
    "interworking.operational-classes",
    "interworking.operator-names",
    "interworking.realms",
    "interworking.realms-raw",
    "interworking.roaming-ois",
    "interworking.uesa",
    "interworking.venue",
    "interworking.venue-names",
    "interworking.wan-at-capacity",
    "interworking.wan-downlink",
    "interworking.wan-downlink-load",
    "interworking.wan-measurement-duration",
    "interworking.wan-status",
    "interworking.wan-symmetric",
    "interworking.wan-uplink",
    "interworking.wan-uplink-load",
    "l2mtu",
    "mac-address",
    "master",
    "master-interface",
    "mld-interface",
    "mld-name",
    "mtu",
    "name",
    "network",
    "radio-mac",
    "running",
    "security",
    "security.authentication-types",
    "security.beacon-protection",
    "security.connect-group",
    "security.connect-priority",
    "security.dh-groups",
    "security.disable-pmkid",
    "security.eap-accounting",
    "security.eap-anonymous-identity",
    "security.eap-certificate-mode",
    "security.eap-methods",
    "security.eap-tls-certificate",
    "security.eap-username",
    "security.encryption",
    "security.ft",
    "security.ft-mobility-domain",
    "security.ft-nas-identifier",
    "security.ft-over-ds",
    "security.ft-preserve-vlanid",
    "security.ft-reassociation-deadline",
    "security.group-encryption",
    "security.management-encryption",
    "security.management-protection",
    "security.owe-transition-interface",
    "security.sae-anti-clogging-threshold",
    "security.sae-max-failure-rate",
    "security.sae-pwe",
    "security.wps",
    "steering",
    "steering.2g-probe-delay",
    "steering.neighbor-group",
    "steering.rrm",
    "steering.transition-request-count",
    "steering.transition-request-period",
    "steering.transition-threshold",
    "steering.transition-threshold-time",
    "steering.transition-time",
    "steering.wnm",
];

/// The ordinary fields of `/interface/lte`: those of the saved 7.25.3 tree, then the monitor's
/// `pin-status`, `imei`, `imsi` and `iccid` (FILTER §5). `pin` is on the sensitive list.
/// `modem-init` is not listed: it holds AT commands, which can set the PIN, so it is unknown,
/// and redacted, since the menu is secret-bearing.
const LTE_FIELDS: &[&str] = &[
    "advertised-mtu",
    "allow-roaming",
    "apn-profiles",
    "band",
    "default-name",
    "disabled",
    "inactive",
    "master",
    "mtu",
    "name",
    "network-mode",
    "nr-band",
    "operator",
    "running",
    "sms-protocol",
    "sms-read",
    "pin-status",
    "imei",
    "imsi",
    "iccid",
];

/// The ordinary fields of `/interface/pppoe-client`, from the saved 7.25.3 tree. `password`
/// is on the sensitive list.
const PPPOE_CLIENT_FIELDS: &[&str] = &[
    "ac-name",
    "add-default-route",
    "allow",
    "default-route-distance",
    "dial-on-demand",
    "disabled",
    "host-uniq",
    "interface",
    "invalid",
    "keepalive-timeout",
    "max-mru",
    "max-mtu",
    "mrru",
    "name",
    "profile",
    "running",
    "service-name",
    "use-peer-dns",
    "user",
];

/// The ordinary fields of `/interface/l2tp-client`, from the saved 7.25.3 tree. `password`
/// and `ipsec-secret` are on the sensitive list.
const L2TP_CLIENT_FIELDS: &[&str] = &[
    "add-default-route",
    "allow",
    "allow-fast-path",
    "connect-to",
    "default-route-distance",
    "dial-on-demand",
    "disabled",
    "keepalive-timeout",
    "l2tp-proto-version",
    "l2tpv3-circuit-id",
    "l2tpv3-cookie-length",
    "l2tpv3-digest-hash",
    "max-mru",
    "max-mtu",
    "mrru",
    "name",
    "profile",
    "random-source-port",
    "running",
    "src-address",
    "use-ipsec",
    "use-peer-dns",
    "user",
];

/// The ordinary fields of `/interface/sstp-client`, from the saved 7.25.3 tree. `password`
/// is on the sensitive list.
const SSTP_CLIENT_FIELDS: &[&str] = &[
    "add-default-route",
    "add-sni",
    "authentication",
    "certificate",
    "ciphers",
    "connect-to",
    "default-route-distance",
    "dial-on-demand",
    "disabled",
    "http-proxy",
    "hw-crypto",
    "keepalive-timeout",
    "max-mru",
    "max-mtu",
    "mrru",
    "name",
    "pfs",
    "port",
    "profile",
    "proxy-port",
    "running",
    "tls-version",
    "user",
    "verify-server-address-from-certificate",
    "verify-server-certificate",
];

/// The ordinary fields of `/interface/ovpn-client`, from the saved 7.25.3 tree. `password`
/// is on the sensitive list. `tls-auth` and `tls-crypt` are not listed: whether they hold a
/// key is not established, so they are unknown, and redacted, since the menu is
/// secret-bearing.
const OVPN_CLIENT_FIELDS: &[&str] = &[
    "add-default-route",
    "auth",
    "certificate",
    "cipher",
    "connect-to",
    "disabled",
    "disconnect-notify",
    "hw-crypto",
    "mac-address",
    "max-mtu",
    "mode",
    "name",
    "port",
    "profile",
    "protocol",
    "route-nopull",
    "running",
    "tls-version",
    "use-peer-dns",
    "user",
    "verify-server-certificate",
];

/// The ordinary fields of `/interface/pptp-client`, from the saved 7.25.3 tree. `password`
/// is on the sensitive list.
const PPTP_CLIENT_FIELDS: &[&str] = &[
    "add-default-route",
    "allow",
    "connect-to",
    "default-route-distance",
    "dial-on-demand",
    "disabled",
    "keepalive-timeout",
    "max-mru",
    "max-mtu",
    "mrru",
    "name",
    "profile",
    "running",
    "use-peer-dns",
    "user",
];

/// The ordinary fields of `/interface/l2tp-ether`, from the saved 7.25.3 tree.
/// `ipsec-secret` is on the sensitive list.
const L2TP_ETHER_FIELDS: &[&str] = &[
    "actual-mtu",
    "allow-fast-path",
    "circuit-id",
    "connect-to",
    "cookie-length",
    "digest-hash",
    "disabled",
    "dynamic",
    "l2tp-proto-version",
    "local-address",
    "local-session-id",
    "local-tunnel-id",
    "mac-address",
    "mtu",
    "name",
    "peer-cookie",
    "remote-session-id",
    "remote-tunnel-id",
    "running",
    "send-cookie",
    "unmanaged",
    "unmanaged-mode",
    "use-ipsec",
    "use-l2-specific-sublayer",
];

/// The fields of `/interface/vpls`, from the saved 7.25.3 tree, all ordinary.
const VPLS_FIELDS: &[&str] = &[
    "arp",
    "arp-timeout",
    "bgp-signaled",
    "bgp-vpls",
    "bgp-vpls-prfx",
    "bridge",
    "bridge-cost",
    "bridge-horizon",
    "bridge-pvid",
    "cisco-bgp-signaled",
    "cisco-static-id",
    "disable-running-check",
    "disabled",
    "dynamic",
    "mac-address",
    "mtu",
    "name",
    "peer",
    "pw-control-word",
    "pw-l2mtu",
    "pw-type",
    "running",
    "vpls-id",
];

/// The ordinary fields of `/interface/macsec`: those of the saved 7.25.3 tree, then the
/// monitor's `key-server` (FILTER §5). `cak` is on the sensitive list.
const MACSEC_FIELDS: &[&str] = &[
    "ckn",
    "disabled",
    "hw-offloaded",
    "inactive",
    "interface",
    "mtu",
    "name",
    "profile",
    "running",
    "rx-bad-tag",
    "rx-no-sci",
    "rx-no-tag",
    "rx-overrun",
    "rx-sa-invalid",
    "rx-sa-not-using-sa",
    "rx-sa-not-valid",
    "rx-sa-ok",
    "rx-sa-unused-sa",
    "rx-sc-decrypted-byte",
    "rx-sc-delayed",
    "rx-sc-invalid",
    "rx-sc-late",
    "rx-sc-not-using-sa",
    "rx-sc-not-valid",
    "rx-sc-ok",
    "rx-sc-unchecked",
    "rx-sc-unused-sa",
    "rx-sc-validated-byte",
    "rx-unknown-sci",
    "rx-untagged",
    "status",
    "tx-sa-encrypted",
    "tx-sa-protected",
    "tx-sc-encrypted-byte",
    "tx-sc-encrypted-packet",
    "tx-sc-protected-byte",
    "tx-sc-protected-packet",
    "tx-too-long",
    "tx-untagged",
    "key-server",
];

/// The fields of `/system/resource/irq`, from the saved 7.25.3 tree, all ordinary.
const IRQ_FIELDS: &[&str] = &[
    "active-cpu",
    "count",
    "cpu",
    "irq",
    "per-cpu-count",
    "read-only",
    "users",
];

/// The fields of `/ppp/active` the crate knows, all ordinary, from the saved 7.25.3 tree.
const PPP_ACTIVE_FIELDS: &[&str] = &[
    "address",
    "caller-id",
    "encoding",
    "limit-bytes-in",
    "limit-bytes-out",
    "name",
    "radius",
    "service",
    "session-id",
    "uptime",
];

/// The ordinary fields of `/ip/dhcp-client`, from the saved 7.25.3 tree. `script` is secret;
/// `reconfigure-key` is not classified, and is redacted as an unknown field of a
/// secret-bearing menu.
const DHCP_CLIENT_FIELDS: &[&str] = &[
    "add-default-route",
    "address",
    "allow-reconfigure",
    "caps-managers",
    "check-gateway",
    "custom-hostname-suffix",
    "custom-source-mac-address",
    "default-route-distance",
    "default-route-tables",
    "dhcp-options",
    "dhcp-server",
    "disabled",
    "dscp",
    "dynamic",
    "expires-after",
    "gateway",
    "interface",
    "invalid",
    "name",
    "netmask",
    "primary-dns",
    "primary-ntp",
    "reconfigure-last-counter",
    "secondary-dns",
    "secondary-ntp",
    "status",
    "use-broadcast",
    "use-peer-dns",
    "use-peer-ntp",
    "vlan-priority",
];

/// The fields of `/system/package/update` the crate knows, all ordinary, from the saved 7.25.3
/// tree.
const PACKAGE_UPDATE_FIELDS: &[&str] = &[
    "channel",
    "check-certificate",
    "installed-version",
    "ip-version",
    "latest-version",
    "mode",
    "status",
];

/// Why shutting the device down is under the floor (FILTER §4.1).
const SHUTDOWN: &str =
    "it takes the device away, or cuts the management path, with nothing to bring it back";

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
        lists: true,
        operations: &[],
        list_fields: &[],
    }
}

/// An allowable entry that differs by major version.
const fn allowable_per_major(menu: Menu, v6: Option<Variant>, v7: Option<Variant>) -> Entry {
    Entry {
        menu,
        class: MenuClass::Allowable,
        variants: Variants::PerMajor { v6, v7 },
        lists: true,
        operations: &[],
        list_fields: &[],
    }
}

const fn floor(menu: Menu, path: &'static str, reason: &'static str) -> Entry {
    Entry {
        menu,
        class: MenuClass::Floor(reason),
        variants: Variants::Same(variant(path, Shape::List, &[], &[])),
        lists: true,
        operations: &[],
        list_fields: &[],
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
    // Upgrading the RouterBOARD firmware is an operation under the floor.
    Entry {
        operations: &[Operation::Upgrade],
        ..allowable(
            Menu::SystemRouterboard,
            "/system/routerboard",
            Shape::Single,
            &["routerboard"],
            ROUTERBOARD_FIELDS,
        )
    },
    Entry {
        operations: &[
            Operation::Stats,
            Operation::MonitorTraffic,
            Operation::MonitorTrafficFollow,
            Operation::ResetCounters,
        ],
        ..allowable(
            Menu::Interface,
            "/interface",
            Shape::List,
            &[],
            INTERFACE_FIELDS,
        )
    },
    Entry {
        operations: &[
            Operation::Stats,
            Operation::Monitor,
            Operation::MonitorFollow,
            Operation::CableTest,
        ],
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
    // `topics` is a comma-separated list of the log line's topics.
    Entry {
        operations: &[Operation::Follow],
        list_fields: &["topics"],
        ..allowable(Menu::Log, "/log", Shape::List, &[], LOG_FIELDS)
    },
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
    Entry {
        operations: &[Operation::Count],
        ..allowable(
            Menu::IpRoute,
            "/ip/route",
            Shape::List,
            &[],
            IP_ROUTE_FIELDS,
        )
    },
    Entry {
        operations: &[Operation::Count],
        ..allowable(
            Menu::Ipv6Route,
            "/ipv6/route",
            Shape::List,
            &["ipv6"],
            IPV6_ROUTE_FIELDS,
        )
    },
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
    // The fields of `/system/health` on v6 are not listed: every field there is unknown.
    Entry {
        menu: Menu::SystemHealth,
        class: MenuClass::Allowable,
        variants: Variants::PerPlatformOnV7 {
            v6: variant("/system/health", Shape::Single, &[], &[]),
            v7_x86: variant("/system/health", Shape::Single, &[], HEALTH_X86_FIELDS),
            v7_hardware: variant("/system/health", Shape::List, &[], HEALTH_LIST_FIELDS),
        },
        lists: true,
        operations: &[],
        list_fields: &[],
    },
    allowable(
        Menu::SystemResourceCpu,
        "/system/resource/cpu",
        Shape::List,
        &[],
        CPU_FIELDS,
    ),
    allowable(
        Menu::IpDhcpServerLease,
        "/ip/dhcp-server/lease",
        Shape::List,
        &[],
        DHCP_LEASE_FIELDS,
    ),
    allowable(
        Menu::InterfaceWirelessRegistrationTable,
        "/interface/wireless/registration-table",
        Shape::List,
        &["wireless"],
        WIRELESS_REGISTRATION_FIELDS,
    ),
    allowable_per_major(
        Menu::InterfaceWifiRegistrationTable,
        None,
        Some(variant(
            "/interface/wifi/registration-table",
            Shape::List,
            &["wifi"],
            WIFI_REGISTRATION_FIELDS,
        )),
    ),
    // `/ip/firewall/connection` is counted only, never listed.
    Entry {
        lists: false,
        operations: &[Operation::Count],
        ..allowable(
            Menu::IpFirewallConnection,
            "/ip/firewall/connection",
            Shape::List,
            &[],
            &[],
        )
    },
    // `ping` is a command without a menu of its own: its one operation is `ping`. It is
    // `/tool/ping` on v7 and `/ping` on v6.
    Entry {
        lists: false,
        operations: &[Operation::Ping],
        ..allowable_per_major(
            Menu::Ping,
            Some(variant("/ping", Shape::List, &[], PING_FIELDS)),
            Some(variant("/tool/ping", Shape::List, &[], PING_FIELDS)),
        )
    },
    // `/interface/wifi` is v7 only; it is monitored once and as a stream.
    Entry {
        operations: &[Operation::Monitor, Operation::MonitorFollow],
        ..allowable_per_major(
            Menu::InterfaceWifi,
            None,
            Some(variant(
                "/interface/wifi",
                Shape::List,
                &["wifi"],
                WIFI_FIELDS,
            )),
        )
    },
    // `/interface/wireless` comes with the wireless package; the saved tree, of the base build,
    // does not hold it, so it lists no ordinary fields.
    Entry {
        operations: &[Operation::Monitor, Operation::MonitorFollow],
        ..allowable(
            Menu::InterfaceWireless,
            "/interface/wireless",
            Shape::List,
            &["wireless"],
            &[],
        )
    },
    Entry {
        operations: &[Operation::Monitor, Operation::MonitorFollow],
        ..allowable(
            Menu::InterfaceLte,
            "/interface/lte",
            Shape::List,
            &["lte"],
            LTE_FIELDS,
        )
    },
    Entry {
        operations: &[Operation::Monitor, Operation::MonitorFollow],
        ..allowable(
            Menu::InterfacePppoeClient,
            "/interface/pppoe-client",
            Shape::List,
            &[],
            PPPOE_CLIENT_FIELDS,
        )
    },
    Entry {
        operations: &[Operation::Monitor, Operation::MonitorFollow],
        ..allowable(
            Menu::InterfaceL2tpClient,
            "/interface/l2tp-client",
            Shape::List,
            &[],
            L2TP_CLIENT_FIELDS,
        )
    },
    Entry {
        operations: &[Operation::Monitor, Operation::MonitorFollow],
        ..allowable(
            Menu::InterfaceSstpClient,
            "/interface/sstp-client",
            Shape::List,
            &[],
            SSTP_CLIENT_FIELDS,
        )
    },
    Entry {
        operations: &[Operation::Monitor, Operation::MonitorFollow],
        ..allowable(
            Menu::InterfaceOvpnClient,
            "/interface/ovpn-client",
            Shape::List,
            &[],
            OVPN_CLIENT_FIELDS,
        )
    },
    Entry {
        operations: &[Operation::Monitor, Operation::MonitorFollow],
        ..allowable(
            Menu::InterfacePptpClient,
            "/interface/pptp-client",
            Shape::List,
            &[],
            PPTP_CLIENT_FIELDS,
        )
    },
    // `/interface/l2tp-ether` is v7 only; it is monitored once and as a stream.
    Entry {
        operations: &[Operation::Monitor, Operation::MonitorFollow],
        ..allowable_per_major(
            Menu::InterfaceL2tpEther,
            None,
            Some(variant(
                "/interface/l2tp-ether",
                Shape::List,
                &[],
                L2TP_ETHER_FIELDS,
            )),
        )
    },
    Entry {
        operations: &[Operation::Monitor, Operation::MonitorFollow],
        ..allowable(
            Menu::InterfaceVpls,
            "/interface/vpls",
            Shape::List,
            &[],
            VPLS_FIELDS,
        )
    },
    // `/interface/macsec` is v7 only; it is monitored once and as a stream.
    Entry {
        operations: &[Operation::Monitor, Operation::MonitorFollow],
        ..allowable_per_major(
            Menu::InterfaceMacsec,
            None,
            Some(variant(
                "/interface/macsec",
                Shape::List,
                &[],
                MACSEC_FIELDS,
            )),
        )
    },
    allowable(
        Menu::SystemResourceIrq,
        "/system/resource/irq",
        Shape::List,
        &[],
        IRQ_FIELDS,
    ),
    // `wol` is a command without a menu of its own: its one operation is `wol`. Its output is
    // empty, so it has no fields.
    Entry {
        lists: false,
        operations: &[Operation::Wol],
        ..allowable(Menu::ToolWol, "/tool/wol", Shape::List, &[], &[])
    },
    // The other diagnostics are commands without a menu of their own, each under `/tool`,
    // the same on v6 and v7: the one operation of each is the command.
    Entry {
        lists: false,
        operations: &[Operation::Traceroute],
        ..allowable(
            Menu::ToolTraceroute,
            "/tool/traceroute",
            Shape::List,
            &[],
            TRACEROUTE_COLUMNS,
        )
    },
    Entry {
        lists: false,
        operations: &[Operation::Torch],
        ..allowable(
            Menu::ToolTorch,
            "/tool/torch",
            Shape::List,
            &[],
            TORCH_COLUMNS,
        )
    },
    Entry {
        lists: false,
        operations: &[Operation::IpScan],
        ..allowable(
            Menu::ToolIpScan,
            "/tool/ip-scan",
            Shape::List,
            &[],
            IP_SCAN_COLUMNS,
        )
    },
    Entry {
        lists: false,
        operations: &[Operation::MacScan],
        ..allowable(
            Menu::ToolMacScan,
            "/tool/mac-scan",
            Shape::List,
            &[],
            MAC_SCAN_COLUMNS,
        )
    },
    Entry {
        lists: false,
        operations: &[Operation::BandwidthTest],
        ..allowable(
            Menu::ToolBandwidthTest,
            "/tool/bandwidth-test",
            Shape::Single,
            &[],
            BANDWIDTH_TEST_FIELDS,
        )
    },
    Entry {
        lists: false,
        operations: &[Operation::Fetch],
        ..allowable(
            Menu::ToolFetch,
            "/tool/fetch",
            Shape::Single,
            &[],
            FETCH_FIELDS,
        )
    },
    Entry {
        operations: &[Operation::Disconnect],
        ..allowable(
            Menu::PppActive,
            "/ppp/active",
            Shape::List,
            &[],
            PPP_ACTIVE_FIELDS,
        )
    },
    // Releasing a lease is an operation under the floor.
    Entry {
        operations: &[Operation::Renew, Operation::Release],
        ..allowable(
            Menu::IpDhcpClient,
            "/ip/dhcp-client",
            Shape::List,
            &[],
            DHCP_CLIENT_FIELDS,
        )
    },
    // Installing what the check found is an operation under the floor.
    Entry {
        operations: &[Operation::CheckForUpdates, Operation::Install],
        ..allowable(
            Menu::SystemPackageUpdate,
            "/system/package/update",
            Shape::Single,
            &[],
            PACKAGE_UPDATE_FIELDS,
        )
    },
    // `reboot` is a command without a menu of its own: its one operation is `reboot`. Its
    // output is empty, so it has no fields.
    Entry {
        lists: false,
        operations: &[Operation::Reboot],
        ..allowable(Menu::SystemReboot, "/system/reboot", Shape::List, &[], &[])
    },
    floor(Menu::User, "/user", ACCOUNTS),
    floor(Menu::UserGroup, "/user/group", ACCOUNTS),
    floor(Menu::UserSshKeys, "/user/ssh-keys", ACCOUNTS),
    floor(
        Menu::File,
        "/file",
        "holds exports with secrets and backups, and a file named *.auto.rsc is executed \
         when uploaded",
    ),
    // `/system/backup` has no `print`: it has no read operation, under any policy.
    Entry {
        lists: false,
        ..floor(
            Menu::SystemBackup,
            "/system/backup",
            "a full binary copy of the device, made to be restored, not read",
        )
    },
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
    // `/zerotier` is a package of its own, and may be absent (path word `zerotier`).
    Entry {
        variants: Variants::Same(variant("/zerotier", Shape::List, &["zerotier"], &[])),
        ..floor(
            Menu::Zerotier,
            "/zerotier",
            "the device's ZeroTier identity, whose secret half lets anyone act as the device",
        )
    },
    // Shutting down and resetting the configuration are commands without a menu of their
    // own, under the floor: the one operation of each is the command, and neither has a read.
    Entry {
        lists: false,
        operations: &[Operation::Shutdown],
        ..floor(Menu::SystemShutdown, "/system/shutdown", SHUTDOWN)
    },
    Entry {
        lists: false,
        operations: &[Operation::ResetConfiguration],
        ..floor(
            Menu::SystemResetConfiguration,
            "/system/reset-configuration",
            "it takes the device away and changes what it is",
        )
    },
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
        Menu::SystemHealth,
        Menu::SystemResourceCpu,
        Menu::IpDhcpServerLease,
        Menu::InterfaceWirelessRegistrationTable,
        Menu::InterfaceWifiRegistrationTable,
        Menu::IpFirewallConnection,
        Menu::Ping,
        Menu::InterfaceWifi,
        Menu::InterfaceWireless,
        Menu::InterfaceLte,
        Menu::InterfacePppoeClient,
        Menu::InterfaceL2tpClient,
        Menu::InterfaceSstpClient,
        Menu::InterfaceOvpnClient,
        Menu::InterfacePptpClient,
        Menu::InterfaceL2tpEther,
        Menu::InterfaceVpls,
        Menu::InterfaceMacsec,
        Menu::SystemResourceIrq,
        Menu::ToolWol,
        Menu::ToolTraceroute,
        Menu::ToolTorch,
        Menu::ToolIpScan,
        Menu::ToolMacScan,
        Menu::ToolBandwidthTest,
        Menu::ToolFetch,
        Menu::PppActive,
        Menu::IpDhcpClient,
        Menu::SystemPackageUpdate,
        Menu::SystemReboot,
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
        Menu::SystemShutdown,
        Menu::SystemResetConfiguration,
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

    /// The operations the menu has: listing, where it has it, then those its entry gives
    /// beyond it.
    pub(crate) fn operations(self) -> Vec<Operation> {
        let entry = self.entry();
        entry
            .lists
            .then_some(Operation::List)
            .into_iter()
            .chain(entry.operations.iter().copied())
            .collect()
    }

    /// The menu's fields whose value is a comma-separated list of items: a record selection
    /// on one keeps a record whose list holds a selected value as one whole item.
    pub(crate) fn list_fields(self) -> &'static [&'static str] {
        self.entry().list_fields
    }

    /// Whether the menu has `operation`.
    pub(crate) fn gives(self, operation: Operation) -> bool {
        let entry = self.entry();
        if operation == Operation::List {
            entry.lists
        } else {
            entry.operations.contains(&operation)
        }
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
    /// `/ipv6/route`; `wireless` for `/interface/wireless/registration-table`; `wifi` for
    /// `/interface/wifi/registration-table` and `/interface/wifi`; `wireless` for
    /// `/interface/wireless`; `lte` for `/interface/lte`;
    /// `zerotier` for `/zerotier`. Empty for every other menu: no other menu can give the
    /// absent outcome from the device's error.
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
    /// ([`Policy::all_free`](crate::Policy::all_free)), but `None` for `/system/backup`,
    /// which the device cannot print, and which has no read under any policy, for
    /// `/ip/firewall/connection`, which is counted only, and for the diagnostics' commands —
    /// `ping`, `traceroute`, `torch`, `ip-scan`, `mac-scan`, `bandwidth-test`, `fetch` and
    /// `wol` — and of `reboot`, `shutdown` and `reset-configuration`, commands whose one
    /// operation is the command. Under a filter a floor menu is refused before its
    /// command is used.
    ///
    /// It is built from the crate's own text alone: the menu path as the command line
    /// writes it, with spaces, and the fixed words of the read and the output form. It is
    /// one line, and the same on v6 and v7 — but for a menu whose entry differs by major
    /// version, where it is the v7 command, and a session sends the one for the major
    /// version it read at open, and for a menu whose entry differs by platform on v7, where
    /// it is the v7 hardware command, and a session sends the one for the major version and
    /// the platform it read at open.
    pub fn command(self) -> Option<String> {
        self.gives(Operation::List)
            .then(|| self.described().command())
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

    /// `/zerotier` is a package of its own: the device's `bad command name zerotier` means the
    /// menu is absent.
    #[test]
    fn zerotier_may_be_absent() {
        assert_eq!(Menu::Zerotier.may_be_absent(), ["zerotier"]);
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
            match menu.command() {
                Some(command) => assert!(!command.contains('\n') && !command.contains('\r')),
                None => assert!(
                    [
                        Menu::SystemBackup,
                        Menu::IpFirewallConnection,
                        Menu::Ping,
                        Menu::ToolWol,
                        Menu::ToolTraceroute,
                        Menu::ToolTorch,
                        Menu::ToolIpScan,
                        Menu::ToolMacScan,
                        Menu::ToolBandwidthTest,
                        Menu::ToolFetch,
                        Menu::SystemReboot,
                        Menu::SystemShutdown,
                        Menu::SystemResetConfiguration,
                    ]
                    .contains(menu),
                    "only /system/backup, /ip/firewall/connection, the diagnostics' commands and \
                     the actions' commands have no listing command"
                ),
            }
        }
        assert_eq!(Menu::SystemResource.shape(), Shape::Single);
    }
}

/// The catalogue against the device's own command tree (SPEC §10.3): the saved
/// `/console/inspect` trees in `tests/inspect/`, and the list of paths the tool that saves
/// them walks. `DEVELOPMENT.md` describes the format.
#[cfg(test)]
mod inspect_trees {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::Path;

    use super::{CATALOGUE, Platform, Variants};
    use crate::session::{
        Address, AddressRange, Argument, BandwidthDirection, BandwidthDuration, BandwidthProtocol,
        Count, DiagnosticDuration, MacAddress, Operation, Target, Url,
    };

    /// The list of every catalogue path per major version, which the tool reads.
    const PATHS_FILE: &str = "paths.txt";

    fn inspect_dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/inspect")
    }

    /// What a saved tree holds for one path.
    #[derive(Default)]
    struct Node {
        /// Each command, with the names of its arguments.
        commands: BTreeMap<String, BTreeSet<String>>,
        /// The names of the fields the device gives.
        fields: BTreeSet<String>,
    }

    /// One saved tree: the version and architecture it was read from, the paths it holds,
    /// and the paths it records as absent.
    struct Tree {
        version: String,
        architecture: String,
        paths: BTreeMap<String, Node>,
        absent: BTreeSet<String>,
    }

    impl Tree {
        /// The tree in `text`, the file `name`; a line that is not in the format fails with
        /// the file, the line number and what is wrong.
        fn parse(name: &str, text: &str) -> Tree {
            let mut version = None;
            let mut architecture = None;
            let mut paths: BTreeMap<String, Node> = BTreeMap::new();
            let mut absent = BTreeSet::new();
            for (number, line) in text.lines().enumerate() {
                let at = format!("{name}:{}", number + 1);
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                // The version and the architecture are the rest of their line, as the device
                // wrote them: `version 7.16.2 (stable)`.
                if let Some(value) = line.strip_prefix("version ") {
                    assert!(version.is_none(), "{at}: a second `version` line");
                    assert!(!value.is_empty(), "{at}: an empty version");
                    version = Some(value.to_string());
                    continue;
                }
                if let Some(value) = line.strip_prefix("architecture ") {
                    assert!(architecture.is_none(), "{at}: a second `architecture` line");
                    assert!(!value.is_empty(), "{at}: an empty architecture");
                    architecture = Some(value.to_string());
                    continue;
                }
                let words: Vec<&str> = line.split(' ').collect();
                assert!(
                    words.iter().all(|w| !w.is_empty()),
                    "{at}: words are separated by exactly one space"
                );
                let node = |paths: &mut BTreeMap<String, Node>, path: &str| {
                    assert!(
                        paths.contains_key(path),
                        "{at}: {path} has no `path` line before this one"
                    );
                };
                match words.as_slice() {
                    ["path", path] => {
                        assert!(
                            paths.insert((*path).to_string(), Node::default()).is_none(),
                            "{at}: {path} appears twice"
                        );
                    }
                    ["absent", path] => {
                        assert!(
                            absent.insert((*path).to_string()),
                            "{at}: {path} appears twice"
                        );
                    }
                    ["command", path, command, args @ ..] => {
                        node(&mut paths, path);
                        let entry = paths.get_mut(*path).expect("checked above");
                        let args = args.iter().map(|a| (*a).to_string()).collect();
                        assert!(
                            entry
                                .commands
                                .insert((*command).to_string(), args)
                                .is_none(),
                            "{at}: the command {command} of {path} appears twice"
                        );
                    }
                    ["field", path, field] => {
                        node(&mut paths, path);
                        let entry = paths.get_mut(*path).expect("checked above");
                        assert!(
                            entry.fields.insert((*field).to_string()),
                            "{at}: the field {field} of {path} appears twice"
                        );
                    }
                    _ => panic!(
                        "{at}: not a line of the format: `version`, `architecture`, `path`, \
                         `absent`, `command` or `field`, with its words"
                    ),
                }
            }
            for path in &absent {
                assert!(
                    !paths.contains_key(path),
                    "{name}: {path} is both present and absent"
                );
            }
            Tree {
                version: version.unwrap_or_else(|| panic!("{name}: no `version` line")),
                architecture: architecture
                    .unwrap_or_else(|| panic!("{name}: no `architecture` line")),
                paths,
                absent,
            }
        }

        /// The major version the tree's version begins with.
        fn major(&self) -> u32 {
            let digits: String = self
                .version
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            digits
                .parse()
                .unwrap_or_else(|_| panic!("the version {} has no major version", self.version))
        }
    }

    /// Whether `operation` is the operation of a command without a menu of its own: the
    /// path's last word is then the command — the diagnostics, `ping`, `traceroute`, `torch`,
    /// `ip-scan`, `mac-scan`, `bandwidth-test`, `fetch` and `wol`, and the actions `reboot`,
    /// `shutdown` and `reset-configuration`.
    fn is_command_entry(operation: Operation) -> bool {
        matches!(
            operation,
            Operation::Ping
                | Operation::Traceroute
                | Operation::Torch
                | Operation::IpScan
                | Operation::MacScan
                | Operation::BandwidthTest
                | Operation::Fetch
                | Operation::Wol
                | Operation::Reboot
                | Operation::Shutdown
                | Operation::ResetConfiguration
        )
    }

    /// The name the tree gives the value in quotes of `operation`, when it is the operation of a
    /// command without a menu of its own and the value in quotes is an argument of it.
    /// `None` for any other operation.
    fn command_entry_argument(operation: Operation) -> Option<&'static str> {
        match operation {
            Operation::Ping | Operation::Traceroute => Some("address"),
            _ => None,
        }
    }

    /// The name the tree gives the target in quotes of `operation`, an operation of a menu,
    /// where the check holds it to that argument: `numbers` for `monitor`, with `once` and
    /// without, and for the actions that name a target, `reset-counters`, `cable-test`,
    /// `disconnect`, `renew` and `release`. `None` for an operation whose target in quotes is
    /// left out.
    fn target_argument(operation: Operation) -> Option<&'static str> {
        match operation {
            Operation::Monitor
            | Operation::MonitorFollow
            | Operation::ResetCounters
            | Operation::CableTest
            | Operation::Disconnect
            | Operation::Renew
            | Operation::Release => Some("numbers"),
            _ => None,
        }
    }

    /// The command and the argument names of `line`, a command line the catalogue builds
    /// for `path`: the word after the path's words, then each further word, the target in
    /// quotes left out unless `target` names it, and an argument's value after `=` left off.
    /// For the operation of a command entry, `command_entry` holds, the command is the path's
    /// last word, and `entry_argument` names the value in quotes.
    fn command_words(
        path: &str,
        line: &str,
        command_entry: bool,
        entry_argument: Option<&str>,
        target: Option<&str>,
    ) -> (String, BTreeSet<String>) {
        let path_words: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let mut words = line
            .trim_start_matches('/')
            .split(' ')
            .skip(path_words.len());
        let command = if command_entry {
            (*path_words.last().expect("a path word")).to_string()
        } else {
            words.next().expect("a command word").to_string()
        };
        let args = words
            .filter_map(|w| match (w.starts_with('"'), entry_argument) {
                (true, Some(name)) => Some(name.to_string()),
                (true, None) => target.map(str::to_string),
                (false, _) => Some(w.split('=').next().unwrap_or(w).to_string()),
            })
            .collect();
        (command, args)
    }

    /// How the catalogue entries the tree's version and platform choose differ from the tree:
    /// first what fails the check — a path the tree lacks, or records as absent where the
    /// entry may not be, and a command or an argument an operation uses that the tree does not
    /// have —, then, path by path, the fields the catalogue knows that the tree does not name.
    /// The known fields are the union over versions and platforms, so the second is listed,
    /// not failed (SPEC §10.3).
    fn differences(tree: &Tree) -> (Vec<String>, Vec<(&'static str, Vec<&'static str>)>) {
        let major = tree.major();
        let platform = Platform::of(&tree.architecture);
        let target = Argument::Target(Target::new("example").expect("a valid target"));
        let address = Argument::Address(
            Address::new("192.0.2.1").expect("a valid address"),
            Count::default(),
        );
        let wol = Argument::Wol(
            MacAddress::new("00:00:5E:00:53:01").expect("a valid MAC address"),
            Target::new("example").expect("a valid target"),
        );
        let interface = Argument::Interface(
            Target::new("example").expect("a valid target"),
            DiagnosticDuration::default(),
        );
        let ip_scan = Argument::IpScan(
            Target::new("example").expect("a valid target"),
            AddressRange::new("192.0.2.0/24").expect("a valid address range"),
            DiagnosticDuration::default(),
        );
        let bandwidth_test = Argument::BandwidthTest(
            Address::new("192.0.2.1").expect("a valid address"),
            BandwidthDuration::default(),
            BandwidthProtocol::default(),
            BandwidthDirection::default(),
        );
        // An `https` URL, so the command holds `check-certificate` too.
        let fetch = Argument::Fetch(
            Url::new("https://example.com/index.html").expect("a valid URL"),
            DiagnosticDuration::default(),
            true,
        );
        let mut found = Vec::new();
        let mut fields_missing = Vec::new();
        for entry in CATALOGUE {
            let variants: &'static Variants = &entry.variants;
            let Ok(variant) = variants.on(Some(major), Some(platform)) else {
                continue;
            };
            let path = variant.path();
            if tree.absent.contains(path) {
                if variant.may_be_absent().is_empty() {
                    found.push(format!(
                        "{path}: absent, and the catalogue does not allow it"
                    ));
                }
                continue;
            }
            let Some(node) = tree.paths.get(path) else {
                found.push(format!("{path}: not in the tree"));
                continue;
            };
            for operation in entry.menu.operations() {
                let argument = match operation {
                    Operation::Ping | Operation::Traceroute => &address,
                    Operation::Torch | Operation::MacScan => &interface,
                    Operation::IpScan => &ip_scan,
                    Operation::BandwidthTest => &bandwidth_test,
                    Operation::Fetch => &fetch,
                    Operation::Wol => &wol,
                    _ => &target,
                };
                let line = variant
                    .command_for(operation, Some(argument))
                    .expect("a command with its argument");
                let (command, args) = command_words(
                    path,
                    &line,
                    is_command_entry(operation),
                    command_entry_argument(operation),
                    target_argument(operation),
                );
                match node.commands.get(&command) {
                    None => found.push(format!("{path}: no command {command} ({line})")),
                    Some(held) => {
                        for arg in args.difference(held) {
                            found.push(format!("{path}: {command} has no argument {arg}"));
                        }
                    }
                }
            }
            let secret = variant.secret_fields();
            let missing: Vec<&'static str> = variant
                .ordinary_fields()
                .iter()
                .chain(&secret)
                .copied()
                .filter(|field| !node.fields.contains(*field))
                .collect();
            if !missing.is_empty() {
                fields_missing.push((path, missing));
            }
        }
        (found, fields_missing)
    }

    /// Each saved tree in `tests/inspect/` agrees with the catalogue entries for its version
    /// and platform: the path exists, or the entry allows it to be absent, and the operations
    /// it gives exist. The known fields the tree does not name are printed, one line per path
    /// (`cargo test -- --nocapture` shows them).
    #[test]
    fn the_catalogue_agrees_with_every_saved_tree() {
        let mut trees = 0;
        let mut found = Vec::new();
        let mut names: Vec<_> = fs::read_dir(inspect_dir())
            .expect("tests/inspect/ is readable")
            .map(|entry| entry.expect("an entry of tests/inspect/").file_name())
            .collect();
        names.sort();
        for name in names {
            let name = name.to_string_lossy().into_owned();
            if name == PATHS_FILE {
                continue;
            }
            let text = fs::read_to_string(inspect_dir().join(&name))
                .unwrap_or_else(|e| panic!("cannot read tests/inspect/{name}: {e}"));
            let tree = Tree::parse(&name, &text);
            trees += 1;
            let (failed, fields_missing) = differences(&tree);
            found.extend(failed.into_iter().map(|d| format!("{name}: {d}")));
            if !fields_missing.is_empty() {
                println!("{name}: known fields the tree does not name:");
                for (path, fields) in fields_missing {
                    println!("  {path}: {}", fields.join(", "));
                }
            }
        }
        // Positive control: no tree would let the check pass for nothing.
        assert!(trees > 0, "tests/inspect/ holds no saved tree");
        assert!(
            found.is_empty(),
            "the catalogue and the saved trees differ:\n{}",
            found.join("\n")
        );
    }

    /// Counting is checked as `print` with `count-only`: a saved tree whose `/ip/route` `print`
    /// lacks the argument fails the check.
    #[test]
    fn the_check_holds_counting_to_print_count_only() {
        let name = "7.25.3-x86_64.txt";
        let text = fs::read_to_string(inspect_dir().join(name))
            .unwrap_or_else(|e| panic!("cannot read tests/inspect/{name}: {e}"));
        let print = "command /ip/route print ";
        let without: String = text
            .lines()
            .map(|line| {
                if line.starts_with(print) {
                    line.replace(" count-only", "")
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert_ne!(without, text.trim_end());
        let (found, _) = differences(&Tree::parse(name, &without));
        assert_eq!(found, ["/ip/route: print has no argument count-only"]);
        let (found, _) = differences(&Tree::parse(name, &text));
        assert!(found.is_empty(), "{found:?}");
    }

    /// `ping` is checked as the command of its own path, `/tool/ping`, with `address` and
    /// `count`: a saved tree whose `ping` lacks `count` fails the check.
    #[test]
    fn the_check_holds_ping_to_its_count() {
        let name = "7.25.3-x86_64.txt";
        let text = fs::read_to_string(inspect_dir().join(name))
            .unwrap_or_else(|e| panic!("cannot read tests/inspect/{name}: {e}"));
        let ping = "command /tool/ping ping ";
        let without: String = text
            .lines()
            .map(|line| {
                if line.starts_with(ping) {
                    line.replace(" count", "")
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert_ne!(without, text.trim_end());
        let (found, _) = differences(&Tree::parse(name, &without));
        assert_eq!(found, ["/tool/ping: ping has no argument count"]);
    }

    /// `reset-counters` is checked as the command of `/interface` with `numbers`, the argument
    /// its target in quotes is: a saved tree whose `reset-counters` lacks `numbers` fails the
    /// check, and one without `reset-counters` fails it too.
    #[test]
    fn the_check_holds_reset_counters_to_its_numbers() {
        let name = "7.25.3-x86_64.txt";
        let text = fs::read_to_string(inspect_dir().join(name))
            .unwrap_or_else(|e| panic!("cannot read tests/inspect/{name}: {e}"));
        let reset = "command /interface reset-counters numbers";
        assert!(
            text.lines().any(|line| line == reset),
            "{name} lacks {reset}"
        );
        let edited = |replacement: Option<&str>| -> String {
            text.lines()
                .filter_map(|line| {
                    if line == reset {
                        replacement
                    } else {
                        Some(line)
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let (found, _) = differences(&Tree::parse(
            name,
            &edited(Some("command /interface reset-counters")),
        ));
        assert_eq!(
            found,
            ["/interface: reset-counters has no argument numbers"]
        );
        let (found, _) = differences(&Tree::parse(name, &edited(None)));
        assert_eq!(
            found,
            ["/interface: no command reset-counters (/interface reset-counters \"example\")"]
        );
    }

    /// `monitor` is checked with `numbers`, the argument its target in quotes is, with `once`
    /// and without: a saved tree whose `/interface/lte` `monitor` lacks `numbers` fails the
    /// check for both, and one that lacks `once` fails it for monitoring once only.
    #[test]
    fn the_check_holds_monitor_to_its_numbers_and_once() {
        let name = "7.25.3-x86_64.txt";
        let text = fs::read_to_string(inspect_dir().join(name))
            .unwrap_or_else(|e| panic!("cannot read tests/inspect/{name}: {e}"));
        let monitor = "command /interface/lte monitor ";
        let without = |argument: &str| -> String {
            text.lines()
                .map(|line| {
                    if line.starts_with(monitor) {
                        line.replace(argument, "")
                    } else {
                        line.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let (found, _) = differences(&Tree::parse(name, &without(" numbers")));
        assert_eq!(
            found,
            ["/interface/lte: monitor has no argument numbers"; 2]
        );
        let (found, _) = differences(&Tree::parse(name, &without(" once")));
        assert_eq!(found, ["/interface/lte: monitor has no argument once"]);
    }

    /// `wol` is checked as the command of its own path, `/tool/wol`, with `mac` and
    /// `interface`: a saved tree whose `wol` lacks either fails the check.
    #[test]
    fn the_check_holds_wol_to_its_mac_and_interface() {
        let name = "7.25.3-x86_64.txt";
        let text = fs::read_to_string(inspect_dir().join(name))
            .unwrap_or_else(|e| panic!("cannot read tests/inspect/{name}: {e}"));
        let wol = "command /tool/wol wol ";
        let without = |argument: &str| -> String {
            text.lines()
                .map(|line| {
                    if line.starts_with(wol) {
                        line.replace(argument, "")
                    } else {
                        line.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let (found, _) = differences(&Tree::parse(name, &without(" mac")));
        assert_eq!(found, ["/tool/wol: wol has no argument mac"]);
        let (found, _) = differences(&Tree::parse(name, &without(" interface")));
        assert_eq!(found, ["/tool/wol: wol has no argument interface"]);
    }

    /// The other diagnostics are each checked as the command of its own path, with every
    /// argument word its command line uses: a saved tree whose command lacks one of them fails
    /// the check, one argument at a time.
    #[test]
    fn the_check_holds_each_diagnostic_to_its_argument_words() {
        let name = "7.25.3-x86_64.txt";
        let text = fs::read_to_string(inspect_dir().join(name))
            .unwrap_or_else(|e| panic!("cannot read tests/inspect/{name}: {e}"));
        for (path, command, arguments) in [
            ("/tool/traceroute", "traceroute", &["address", "count"][..]),
            ("/tool/torch", "torch", &["interface", "duration"][..]),
            (
                "/tool/ip-scan",
                "ip-scan",
                &["interface", "address-range", "duration"][..],
            ),
            ("/tool/mac-scan", "mac-scan", &["interface", "duration"][..]),
            (
                "/tool/bandwidth-test",
                "bandwidth-test",
                &["address", "duration", "protocol", "direction"][..],
            ),
            (
                "/tool/fetch",
                "fetch",
                &["url", "output", "idle-timeout", "check-certificate"][..],
            ),
        ] {
            let line = format!("command {path} {command} ");
            for argument in arguments {
                let without: String = text
                    .lines()
                    .map(|held| {
                        if held.starts_with(&line) {
                            held.replace(&format!(" {argument} "), " ")
                                .trim_end_matches(&format!(" {argument}"))
                                .to_string()
                        } else {
                            held.to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                assert_ne!(without, text.trim_end(), "{path} {argument}");
                let (found, _) = differences(&Tree::parse(name, &without));
                assert_eq!(
                    found,
                    [format!("{path}: {command} has no argument {argument}")],
                    "{path} {argument}"
                );
            }
        }
    }

    /// `tests/inspect/paths.txt` lists every catalogue path per major version, in catalogue
    /// order, each once: `<major> <path>`.
    #[test]
    fn the_paths_file_holds_every_catalogue_path() {
        let mut expected = Vec::new();
        for major in [6, 7] {
            let mut seen = BTreeSet::new();
            for entry in CATALOGUE {
                for variant in entry.variants.on_major(major) {
                    if seen.insert(variant.path()) {
                        expected.push(format!("{major} {}", variant.path()));
                    }
                }
            }
        }
        let text = fs::read_to_string(inspect_dir().join(PATHS_FILE))
            .expect("tests/inspect/paths.txt is readable");
        let held: Vec<String> = text
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_string)
            .collect();
        assert_eq!(
            held, expected,
            "tests/inspect/paths.txt differs from the catalogue"
        );
    }
}

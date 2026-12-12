// SPDX-License-Identifier: MIT OR Apache-2.0
//! CONSTRUCTED RouterOS output, shared by the tests. None of it was captured from a
//! device: each is built from the fields and values the data-point survey documents
//! (`spec/SURVEY-routeros-data-points.md`, DP §1–§6), written in the output forms the
//! crate reads — the list form of `print detail without-paging` and the properties form
//! of `print`. Where a capture from a real device disagrees with one of these, the
//! capture is right and the constructed reply is corrected. Some are modelled on the
//! layout of output published from real devices, as each says; none is a copy of it.

#![allow(dead_code)]

use mikrotik_gate::{Access, GateError, Menu, Output, OutputEnd, Policy, Reply, Request};

/// CONSTRUCTED: `/system resource print` on a v6 CHR (DP §2: `board-name: CHR`,
/// `architecture-name: x86_64`).
pub const V6_CHR_RESOURCE: &str = "\
                   uptime: 3d4h5m6s\r
                  version: 6.49.7 (long-term)\r
               build-time: Sep/26/2022 07:51:50\r
         factory-software: 6.44.6\r
              free-memory: 223.4MiB\r
             total-memory: 256.0MiB\r
                      cpu: QEMU\r
                cpu-count: 1\r
            cpu-frequency: 2399MHz\r
                 cpu-load: 0%\r
           free-hdd-space: 72.6MiB\r
          total-hdd-space: 89.2MiB\r
  write-sect-since-reboot: 1234\r
         write-sect-total: 1234\r
        architecture-name: x86_64\r
               board-name: CHR\r
                 platform: MikroTik\r
";

/// CONSTRUCTED: `/system resource print` on a v7 hAP (DP §2: `board-name` is the
/// marketing name; `minimum-version` from 7.24).
pub const V7_HAP_RESOURCE: &str = "\
                   uptime: 1w2d3h\r
                  version: 7.25.3 (stable)\r
               build-time: 2026-11-26 12:22:37\r
          minimum-version: 7.5\r
              free-memory: 812.4MiB\r
             total-memory: 1024.0MiB\r
                      cpu: ARM64\r
                cpu-count: 4\r
            cpu-frequency: 864MHz\r
                 cpu-load: 1%\r
           free-hdd-space: 98.2MiB\r
          total-hdd-space: 128.0MiB\r
        architecture-name: arm64\r
               board-name: hAP ax^2\r
                 platform: MikroTik\r
";

/// CONSTRUCTED: `/system resource print` on a v7 CHR, with hypervisor text in
/// `board-name` (DP §2).
pub const V7_CHR_RESOURCE: &str = "\
                   uptime: 2h\r
                  version: 7.24.8 (long-term)\r
        architecture-name: arm64\r
               board-name: CHR QEMU QEMU Virtual Machine\r
                 platform: MikroTik\r
";

/// CONSTRUCTED: `/system resource print` on a v6 x86 that is not a CHR (DP §2:
/// `board-name: x86`).
pub const V6_X86_RESOURCE: &str = "\
                  version: 6.49.24 (long-term)\r
        architecture-name: x86\r
               board-name: x86\r
                 platform: MikroTik\r
";

/// CONSTRUCTED: `/system identity print`, a name with spaces.
pub const IDENTITY: &str = "  name: core switch 1\r\n";

/// CONSTRUCTED: `/system routerboard print` on a v7 hAP (DP §2, v7 field set).
pub const V7_ROUTERBOARD: &str = "\
       routerboard: yes\r
        board-name: hAP ax^2\r
             model: C52iG-5HaxD2HaxD\r
          revision: r2\r
     serial-number: HE0123456789\r
     firmware-type: ipq5000\r
  minimum-firmware: 7.15\r
  current-firmware: 7.25.3\r
  upgrade-firmware: 7.25.3\r
";

/// CONSTRUCTED: `/system routerboard print` on v7 after a firmware upgrade, before the
/// reboot, modelled on the layout of published output: a `;;;` line before the
/// properties, and each line right-padded with spaces to a common width.
pub const UPGRADED_ROUTERBOARD: &str = "\
                ;;; Firmware upgraded successfully, please reboot for changes to take effect!\r
       routerboard: yes                \r
             model: C52iG-5HaxD2HaxD   \r
          revision: r2                 \r
     serial-number: HE0123456789       \r
     firmware-type: ipq5000            \r
  current-firmware: 7.24.3             \r
  upgrade-firmware: 7.25.3\r
";

/// CONSTRUCTED: `/system routerboard print` on a v6 CHR: only `routerboard: no` (DP §2).
pub const V6_CHR_ROUTERBOARD: &str = "  routerboard: no\r\n";

/// CONSTRUCTED: the v7 answer where `/system routerboard` does not exist, CHR and x86
/// (DP §2, from a weak forum source).
pub const NO_ROUTERBOARD: &str = "bad command name routerboard (line 1 column 9)\r\n";

/// CONSTRUCTED: the v6 answer where the IPv6 package is not installed (DP §6), modelled
/// on published v6 output: the console names `address`, the word after `/ipv6`.
pub const NO_IPV6: &str = "bad command name address (line 1 column 7)\r\n";

/// CONSTRUCTED: `/interface print detail without-paging` on v7: Ethernet ports, two of
/// them bonding members (S), a bond with a comment, a port renamed from its
/// `default-name` and disabled (X), a dynamic PPPoE session (D), and the loopback and a
/// VRF that v7 shows from 7.14 (DP §3, §5, §7). The `Flags:` legend wraps onto a second
/// line, its meanings in lower case as published 7.1x output has them; the first record
/// carries `ifname`, `ifindex` and `id`, as published v7 output does.
pub const V7_INTERFACES: &str = "\
Flags: D - dynamic; X - disabled, R - running; S - slave; \r
  P - passthrough \r
 0  R  name=\"ether1\" default-name=\"ether1\" type=\"ether\" mtu=1500 actual-mtu=1500 \r
       l2mtu=1568 max-l2mtu=9214 mac-address=48:A9:8A:00:00:01 \r
       ifname=\"eth0\" ifindex=5 id=1 last-link-up-time=2026-12-01 10:11:12 link-downs=0 \r
\r
 1  RS name=\"ether2\" default-name=\"ether2\" type=\"ether\" mtu=1500 actual-mtu=1500 \r
       mac-address=48:A9:8A:00:00:02 link-downs=1 \r
\r
 2  RS name=\"ether3\" default-name=\"ether3\" type=\"ether\" mtu=1500 actual-mtu=1500 \r
       mac-address=48:A9:8A:00:00:03 link-downs=0 \r
\r
 3  R  ;;; uplink bond\r
       name=\"bond1\" type=\"bond\" mtu=1500 actual-mtu=1500 mac-address=48:A9:8A:00:00:02 \r
\r
 4 X   name=\"wan-backup\" default-name=\"ether4\" type=\"ether\" mtu=1500 \r
       mac-address=48:A9:8A:00:00:04 \r
\r
 5 DR  name=\"<pppoe-alice>\" type=\"pppoe-in\" mtu=1480 actual-mtu=1480 \r
\r
 6  R  name=\"lo\" type=\"loopback\" mtu=65536 actual-mtu=65536 mac-address=00:00:00:00:00:00 \r
\r
 7  R  name=\"vrf-mgmt\" type=\"vrf\" mtu=65536 actual-mtu=65536 \r
";

/// CONSTRUCTED: `/interface print detail without-paging` on an early v7 (before about
/// 7.10), modelled on published output: dates still in the v6 form.
pub const V7_EARLY_INTERFACE: &str = "\
Flags: D - dynamic; X - disabled, R - running; S - slave \r
 0  R  name=\"ether1\" default-name=\"ether1\" type=\"ether\" mtu=1500 actual-mtu=1500 \r
       mac-address=48:A9:8A:00:00:01 last-link-up-time=jun/18/2023 05:56:20 link-downs=0 \r
";

/// CONSTRUCTED: `/interface print detail without-paging` on v6: no loopback, no VRF,
/// dates in the v6 form. Whether and how v6 gives `type` the surveys do not say (DP §3);
/// this reply assumes it does, as v7 does.
pub const V6_INTERFACES: &str = "\
Flags: D - dynamic, X - disabled, R - running, S - slave \r
 0  R  name=\"ether1-gateway\" default-name=\"ether1\" type=\"ether\" mtu=1500 actual-mtu=1500 \r
       l2mtu=1598 max-l2mtu=4074 mac-address=E4:8D:8C:00:00:01 \r
       last-link-up-time=jan/02/2024 10:11:12 link-downs=0 \r
\r
 1  RS name=\"ether2\" default-name=\"ether2\" type=\"ether\" mtu=1500 actual-mtu=1500 \r
       mac-address=E4:8D:8C:00:00:02 \r
\r
 2  RS name=\"ether3\" default-name=\"ether3\" type=\"ether\" mtu=1500 actual-mtu=1500 \r
       mac-address=E4:8D:8C:00:00:03 \r
\r
 3  R  name=\"bond1\" type=\"bond\" mtu=1500 actual-mtu=1500 mac-address=E4:8D:8C:00:00:02 \r
";

/// CONSTRUCTED: `/interface ethernet print detail without-paging` on v7 (DP §3, §4).
pub const V7_ETHERNET: &str = "\
Flags: X - DISABLED, R - RUNNING; S - SLAVE \r
 0 R  name=\"ether1\" default-name=\"ether1\" mtu=1500 l2mtu=1568 mac-address=48:A9:8A:00:00:01 \r
      orig-mac-address=48:A9:8A:00:00:01 arp=enabled arp-timeout=auto loop-protect=default \r
      auto-negotiation=yes advertise=10M-baseT-half,10M-baseT-full,100M-baseT-full \r
      switch=switch1 power-cycle-ping-enabled=no \r
\r
 1 RS name=\"ether2\" default-name=\"ether2\" mtu=1500 mac-address=48:A9:8A:00:00:02 \r
      orig-mac-address=48:A9:8A:00:00:02 switch=switch1 \r
\r
 2 RS name=\"ether3\" default-name=\"ether3\" mtu=1500 mac-address=48:A9:8A:00:00:03 \r
      orig-mac-address=48:A9:8A:00:00:03 switch=switch1 \r
\r
 3 X  name=\"wan-backup\" default-name=\"ether4\" mtu=1500 mac-address=48:A9:8A:00:00:04 \r
      orig-mac-address=48:A9:8A:00:00:04 switch=switch1 \r
";

/// CONSTRUCTED: `/interface ethernet print detail without-paging` on v7.12 or later, in the
/// layout of published output: 80 columns, a space after each field, and the default
/// `advertise` of a gigabit port longer than a line, cut inside a token after a comma with
/// the rest indented deeper than the fields and no space before the cut.
pub const V7_ETHERNET_ADVERTISE_CUT: &str = "\
Flags: X - DISABLED, R - RUNNING; S - SLAVE \r
 0 R  name=\"ether1\" default-name=\"ether1\" mtu=1500 l2mtu=1568 \r
      mac-address=48:A9:8A:00:00:01 orig-mac-address=48:A9:8A:00:00:01 \r
      arp=enabled arp-timeout=auto loop-protect=default auto-negotiation=yes \r
      advertise=10M-baseT-half,10M-baseT-full,100M-baseT-half,100M-baseT-full,\r
          1G-baseT-half,1G-baseT-full rx-flow-control=off tx-flow-control=off \r
      switch=switch1 \r
";

/// CONSTRUCTED: `/interface bonding print detail without-paging` on v7, 80 columns: a
/// quoted `arp-ip-targets` cut inside the quotes, in the middle of an address, its rest
/// indented deeper than the fields, and the record's fields going on after the closing
/// quote.
pub const V7_BONDING_QUOTED_CUT: &str = "\
Flags: X - DISABLED, R - RUNNING \r
 0  R name=\"bond1\" mtu=1500 mac-address=48:A9:8A:00:00:02 arp=enabled \r
      arp-timeout=auto slaves=ether2,ether3 mode=active-backup primary=ether2 \r
      link-monitoring=arp arp-interval=100ms \r
      arp-ip-targets=\"192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5,192.0.\r
          2.6,192.0.2.7\" mii-interval=100ms down-delay=0ms up-delay=0ms \r
";

/// CONSTRUCTED: `/interface bonding print detail without-paging` on v7, modelled on the
/// layout of published output with a quoted value cut over three lines: no space at a line's
/// end, the number at the line's start, the fields at column 5, each line cut at 79
/// characters, and the value's rest at column 8.
pub const V7_BONDING_QUOTED_CUT_THREE_LINES: &str = "\
Flags: X - DISABLED; R - RUNNING\r
0  R name=\"bond1\" mode=broadcast link-monitoring=arp arp-interval=100ms\r
     arp-ip-targets=\"192.0.2.1,192.0.2.2,192.0.2.3,192.0.2.4,192.0.2.5,192.0.2.\r
        6,192.0.2.7,192.0.2.8,192.0.2.9,192.0.2.10,192.0.2.11,192.0.2.12,192.0.\r
        2.13,192.0.2.14,192.0.2.15,192.0.2.16\" mii-interval=100ms up-delay=0ms\r
";

/// CONSTRUCTED: `/ip address print detail without-paging` on v7, modelled on the layout of
/// published output: a `;;;` comment longer than the line, wrapped to the column its text
/// began at.
pub const V7_IP_ADDRESS_WRAPPED_COMMENT: &str = "\
Flags: X - DISABLED, I - INVALID; D - DYNAMIC; S - SLAVE \r
 0   ;;; uplink to the regional office through the second provider, kept as the\r
         backup route\r
     address=192.0.2.1/24 network=192.0.2.0 interface=ether1 \r
     actual-interface=ether1 \r
";

/// CONSTRUCTED: `/interface print detail without-paging` on v6, modelled on the layout of
/// published output: a wireless interface whose comment the console prints as two `;;;`
/// lines.
pub const V6_INTERFACE_TWO_COMMENTS: &str = "\
Flags: D - dynamic, X - disabled, R - running, S - slave \r
 0  R  ;;; managed by CAPsMAN\r
       ;;; channel: 2412/20/gn(20dBm), SSID: office, CAPsMAN forwarding\r
       name=\"wlan1\" type=\"wlan\" mtu=1500 l2mtu=1600 \r
       mac-address=E4:8D:8C:00:00:10 \r
";

/// CONSTRUCTED: `/interface bonding print detail without-paging` on v6: the base field
/// set (DP §5). The form of `slaves` the surveys leave open; this assumes the comma
/// list of the CLI examples.
pub const V6_BONDING: &str = "\
Flags: X - disabled, R - running \r
 0  R name=\"bond1\" mtu=1500 mac-address=E4:8D:8C:00:00:02 arp=enabled arp-timeout=auto \r
      slaves=ether2,ether3 mode=802.3ad primary=none link-monitoring=mii arp-interval=100ms \r
      arp-ip-targets=\"\" mii-interval=100ms down-delay=0ms up-delay=0ms lacp-rate=30secs \r
      transmit-hash-policy=layer-2 min-links=0 \r
";

/// CONSTRUCTED: `/interface bonding print detail without-paging` on v7: the v7 fields
/// and transmit hash policies (DP §5, §7).
pub const V7_BONDING: &str = "\
Flags: X - DISABLED, R - RUNNING \r
 0  R name=\"bond1\" mtu=1500 mac-address=48:A9:8A:00:00:02 arp=enabled arp-timeout=auto \r
      slaves=ether2,ether3 mode=802.3ad primary=none link-monitoring=mii mii-interval=100ms \r
      down-delay=0ms up-delay=0ms lacp-rate=30secs lacp-mode=active lacp-user-key=0 \r
      transmit-hash-policy=encap-3-and-4 min-links=0 mlag-id=10 \r
";

/// CONSTRUCTED: `/ip address print detail without-paging` on v7: a static address on a
/// bridge port, whose `actual-interface` is the bridge, and a dynamic one (DP §6).
pub const V7_IP_ADDRESSES: &str = "\
Flags: X - DISABLED, I - INVALID; D - DYNAMIC; S - SLAVE \r
 0   ;;; defconf\r
     address=192.168.88.1/24 network=192.168.88.0 interface=ether2 actual-interface=bridge \r
\r
 1 D address=203.0.113.7/24 network=203.0.113.0 interface=ether1 actual-interface=ether1 \r
\r
 2 X address=198.51.100.1/30 network=198.51.100.0 interface=wan-backup \r
     actual-interface=wan-backup \r
";

/// CONSTRUCTED: `/ip address print detail without-paging` on v6 (DP §6).
pub const V6_IP_ADDRESSES: &str = "\
Flags: X - disabled, I - invalid, D - dynamic \r
 0   ;;; default configuration\r
     address=192.168.88.1/24 network=192.168.88.0 interface=ether2 actual-interface=bridge \r
\r
 1 D address=10.0.2.15/24 network=10.0.2.0 interface=ether1-gateway \r
     actual-interface=ether1-gateway \r
";

/// CONSTRUCTED: `/ip address print detail without-paging` on v7 with twelve addresses: the
/// console right-aligns the record numbers, ` 9` above `10`, and the flag column follows
/// them; continuation lines begin at the column of the first field (DP §6).
pub const V7_IP_ADDRESSES_TWELVE: &str = "\
Flags: X - DISABLED, I - INVALID; D - DYNAMIC; S - SLAVE \r
 0   address=10.0.0.1/24 network=10.0.0.0 interface=vlan100 \r
     actual-interface=vlan100 \r
\r
 1   address=10.0.1.1/24 network=10.0.1.0 interface=vlan101 \r
     actual-interface=vlan101 \r
\r
 2   address=10.0.2.1/24 network=10.0.2.0 interface=vlan102 \r
     actual-interface=vlan102 \r
\r
 3   address=10.0.3.1/24 network=10.0.3.0 interface=vlan103 \r
     actual-interface=vlan103 \r
\r
 4   address=10.0.4.1/24 network=10.0.4.0 interface=vlan104 \r
     actual-interface=vlan104 \r
\r
 5   address=10.0.5.1/24 network=10.0.5.0 interface=vlan105 \r
     actual-interface=vlan105 \r
\r
 6   address=10.0.6.1/24 network=10.0.6.0 interface=vlan106 \r
     actual-interface=vlan106 \r
\r
 7   address=10.0.7.1/24 network=10.0.7.0 interface=vlan107 \r
     actual-interface=vlan107 \r
\r
 8   address=10.0.8.1/24 network=10.0.8.0 interface=vlan108 \r
     actual-interface=vlan108 \r
\r
 9   address=10.0.9.1/24 network=10.0.9.0 interface=vlan109 \r
     actual-interface=vlan109 \r
\r
10 X address=10.0.10.1/24 network=10.0.10.0 interface=vlan110 \r
     actual-interface=vlan110 \r
\r
11 D address=10.0.11.1/24 network=10.0.11.0 interface=vlan111 \r
     actual-interface=vlan111 \r
";

/// CONSTRUCTED: `/ipv6 address print detail without-paging` on v7: a global address and
/// a dynamic link-local one (DP §6).
pub const V7_IPV6_ADDRESSES: &str = "\
Flags: X - DISABLED, I - INVALID; D - DYNAMIC; G - GLOBAL, L - LINK-LOCAL; S - SLAVE; d - DEPRECATED \r
 0  G address=2001:db8::1/64 from-pool=\"\" interface=bridge actual-interface=bridge eui-64=no \r
      advertise=yes no-dad=no \r
\r
 1 DL address=fe80::4aa9:8aff:fe00:1/64 from-pool=\"\" interface=ether1 actual-interface=ether1 \r
      eui-64=no advertise=no no-dad=no \r
";

/// CONSTRUCTED: `/ipv6 address print detail without-paging` on v7 with
/// `disable-ipv6=yes`: the menu exists, and holds no address.
pub const V7_IPV6_DISABLED: &str =
    "Flags: X - DISABLED, I - INVALID; D - DYNAMIC; G - GLOBAL, L - LINK-LOCAL; S - SLAVE \r\n";

/// CONSTRUCTED: `/radius print detail without-paging` with a shared secret sent in
/// clear: `/radius` is secret-bearing, `secret` is on the sensitive list.
pub const RADIUS: &str = "\
Flags: X - disabled \r
 0   service=login address=192.0.2.10 secret=\"s3cr3t-radius\" authentication-port=1812 \r
     accounting-port=1813 timeout=300ms new-auth-token=\"tok-123\" \r
";

/// CONSTRUCTED: `/snmp community print detail without-paging`: a v2c community and the two
/// SNMP v3 passwords, sent in clear.
pub const SNMP_COMMUNITY: &str = "\
Flags: * - default \r
 0 * name=\"public-ro\" addresses=192.0.2.0/24 security=none read-access=yes write-access=no \r
     authentication-protocol=SHA1 encryption-protocol=AES \r
     authentication-password=\"v3-auth-secret\" encryption-password=\"v3-priv-secret\" \r
";

/// CONSTRUCTED: `/system ntp key print detail without-paging` (v7): one NTP
/// authentication key.
pub const NTP_KEYS: &str = "\
 0   key-id=1 key-type=sha1 key-val=\"ntp-shared-value\" \r
";

/// CONSTRUCTED: `/interface vlan print detail without-paging` (DP §4): a VLAN on a bridge.
pub const VLANS: &str = "\
Flags: X - disabled, R - running \r
 0 R  name=\"vlan10\" mtu=1500 l2mtu=1588 mac-address=48:A9:8A:00:00:10 arp=enabled \r
      arp-timeout=auto loop-protect=default vlan-id=10 interface=bridge use-service-tag=no \r
";

/// CONSTRUCTED: `/interface bridge port print detail without-paging` (DP §4): two ports,
/// hardware-offloaded, under the legend published v7 detail output prints.
pub const BRIDGE_PORTS: &str = "\
Flags: X - disabled, I - inactive; D - dynamic; H - hw-offload \r
 0   H interface=ether2 bridge=bridge priority=0x80 path-cost=10 pvid=1 hw=yes \r
 1 I H interface=ether5 bridge=bridge priority=0x80 path-cost=10 pvid=20 hw=yes \r
";

/// CONSTRUCTED: `/system license print` on a v7 CHR (DP §2), with a `password` field.
pub const CHR_LICENSE: &str = "\
        system-id: AbCdEf12345\r
            level: free\r
  next-renewal-at: 2026-12-31 00:00:00\r
         password: chr-account-secret\r
";

/// What the device wrote, before a transport binds it to the command it answers with
/// [`Output::new`]: [`read`] binds it to the command of the authorization it reads with.
pub struct Written {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_status: Option<u32>,
    end: OutputEnd,
}

/// What the device wrote: the arguments of [`Output::new`] after the command.
pub fn written(
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_status: Option<u32>,
    end: OutputEnd,
) -> Written {
    Written {
        stdout,
        stderr,
        exit_status,
        end,
    }
}

/// A complete output: `text` on standard output, exit status 0.
pub fn out(text: &str) -> Written {
    written(
        text.as_bytes().to_vec(),
        Vec::new(),
        Some(0),
        OutputEnd::Complete,
    )
}

/// Read `written` as the device's answer to a request for `menu` that `policy` allows:
/// the policy's authorization, the output bound to its command as a transport binds it,
/// then [`Authorized::read`], as the session does.
pub fn read(policy: &Policy, menu: Menu, written: Written) -> Result<Reply, GateError> {
    let authorized = policy
        .authorize(Request::list(menu))
        .unwrap_or_else(|e| panic!("the policy refused {menu}: {e}"));
    let output = Output::new(
        authorized.command(),
        written.stdout,
        written.stderr,
        written.exit_status,
        written.end,
    );
    authorized.read(output)
}

/// A read-only policy that allows `menus`.
pub fn allowing(menus: &[Menu]) -> Policy {
    menus
        .iter()
        .fold(Policy::builder(Access::ReadOnly), |b, m| b.allow(*m))
        .build()
        .unwrap()
}

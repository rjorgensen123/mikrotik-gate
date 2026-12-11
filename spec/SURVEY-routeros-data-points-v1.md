# Survey — RouterOS v6 and v7 data points: hostname, model, interfaces, bonding, IP addresses

This document maps where in RouterOS v6 and v7 the data points it covers are located:

1. hostname
2. model
3. all interfaces, physical and virtual
4. LAG/LACP (bonding) and the member ports
5. IP addresses (IPv4 and IPv6) and the interface each one is on

The channels available in both versions are the binary API and the SSH CLI; REST exists only in v7. See
[SURVEY-management-interfaces-v1.md](SURVEY-management-interfaces-v1.md) for the channels.
This document describes where the data is located, not how it is to be read or used.

Surveyed on 2026-12-11.

**Source labels:**

| Label | Meaning |
|---|---|
| **[M7]** | Current MikroTik manual (v7), manual.mikrotik.com |
| **[W6]** | The old MikroTik wiki (v6), read via archive.org; wiki.mikrotik.com now redirects to the manual |
| **[CL]** | MikroTik's changelog, `download.mikrotik.com/routeros/<version>/CHANGELOG` |
| **[F]** | Forum or third party |

The CLI reference pages in the manual can be fetched as raw markdown: `https://manual.mikrotik.com/docs/cli-reference/<path>.md`.

---

## 0. Overview

| Data point | Menu (API path) | Field | v6 | v7 |
|---|---|---|---|---|
| Hostname | `/system/identity` | `name` | yes | yes |
| Model | `/system/routerboard` | `model`, `serial-number`, `revision` | yes (not CHR/x86) | yes (not CHR/x86) |
| Model, alternative | `/system/resource` | `board-name`, `architecture-name`, `version` | yes | yes |
| Interfaces | `/interface` | `name`, `default-name`, `type`, `mac-address`, flags | yes | yes |
| Physical ports | `/interface/ethernet` | `default-name`, `switch`, `orig-mac-address` | yes | yes |
| VLAN | `/interface/vlan` | `name`, `vlan-id`, `interface` (parent) | yes | yes |
| Bridge and bridge ports | `/interface/bridge`, `/interface/bridge/port` | `bridge`, `interface` | yes | yes |
| LAG/LACP | `/interface/bonding` | `name`, `slaves`, `mode` | yes | yes |
| LACP state | `/interface/bonding/monitor-slaves` | `port`, `partner-*`, `flags` | yes | yes |
| IPv4 | `/ip/address` | `address`, `interface`, `actual-interface` | yes | yes |
| IPv6 | `/ipv6/address` | `address`, `interface`, `actual-interface` | only with the ipv6 package | built in |

The command paths are the same in v6 and v7 (spaces in the CLI become `/` in the API). [M7: [api](https://manual.mikrotik.com/docs/developer-guides/api/)]

---

## 1. Hostname — `/system identity`

- The field is `name`. [M7: [cli-reference/system/identity](https://manual.mikrotik.com/docs/cli-reference/system/identity/),
  [identity](https://manual.mikrotik.com/docs/system-information-and-utilities/identity/)]
- **v7:** up to 64 characters; spaces and other characters are allowed. Longer names are rejected with
  `could not change identity: too long`. The default is `MikroTik`. The manual recommends letters, digits
  and hyphens for the sake of DNS and DHCP. [M7]
- **From 7.23:** "system – make default identity based on board name". The default name is then not
  necessarily `MikroTik`. [CL: [7.23](https://download.mikrotik.com/routeros/7.23/CHANGELOG)]
- **v6:** the wiki page for identity is empty. A forum post gives the same limit of 64 characters. No
  official source for the character set in v6. [F: [128181](https://forum.mikrotik.com/t/switch-identity-character-length-and-possible-bug/128181)]
- The identity is also used as the CLI prompt, the name in neighbour discovery (MNDP/LLDP/CDP), SNMP `sysName`,
  the host name in the DHCP client and the default SSID on older wireless. [M7]

**Things confused with the hostname**
- `/ip cloud` `dns-name`: read-only, the DDNS name "12 character serial number appended by
  .sn.mynetname.net"; exists only after a successful DDNS request. [W6: Manual:IP/Cloud]
- `/system routerboard` `serial-number`: in forum examples the identity is set equal to the serial number. [F]

---

## 2. Model — `/system routerboard` and `/system resource`

**`/system routerboard`**
- **v7:** `routerboard` (yes/no), `board-name`, `model`, `revision`, `serial-number`,
  `firmware-type`, `minimum-firmware`, `current-firmware`, `upgrade-firmware`. The menu does not exist on
  i386. [M7: [cli-reference/system/routerboard](https://manual.mikrotik.com/docs/cli-reference/system/routerboard/)]
- **7.24** renamed `factory-firmware` to `minimum-firmware`. [CL: 7.24]
- **v6:** `routerboard`, `model`, `serial-number`, `current-firmware`, `upgrade-firmware` [W6:
  Manual:RouterBOARD_settings]; actual output from 6.43 also has `board-name: hAP lite`,
  `model: RB941-2nD`, `firmware-type`, `factory-firmware`. [F: [126858](https://forum.mikrotik.com/t/routerboard-naming-not-consistent/126858)]

**`/system resource`**
- `version`, `build-time`, `minimum-version` (before 7.24: `factory-software`), `cpu`, `cpu-count`,
  `architecture-name`, `board-name` ("RouterBOARD model name"), `platform` ("usually MikroTik").
  [M7: [cli-reference/system/resource](https://manual.mikrotik.com/docs/cli-reference/system/resource/); W6: Manual:System/Resource]
- `version` includes the channel in parentheses: `7.16.2 (stable)`. [F: [182032](https://forum.mikrotik.com/t/ccr-2004-1g-12s-2xs-new-release-r3/182032)]

**The model string is not consistent**
- Identical hAP lite units have returned `RouterBOARD 941-2nD` and `RB941-2nD`. The string is set at the factory
  and does not change on firmware upgrade. [F: [126858](https://forum.mikrotik.com/t/routerboard-naming-not-consistent/126858)]
- CCR2004 on 7.16.2: `model: CCR2004-1G-12S+2XS` and `revision: r3`; `/system resource`
  `board-name` is the same string. [F: [182032](https://forum.mikrotik.com/t/ccr-2004-1g-12s-2xs-new-release-r3/182032)]
- On hAP, `board-name` is the marketing name (`hAP ax^2`, `hAP ac^3`), not the model code. [M7]
- MikroTik's naming convention for products: [hardware/product-naming](https://manual.mikrotik.com/docs/hardware/product-naming/) [M7]

**CHR and x86 (virtual or PC installation)**
- MikroTik employee (7.0beta): "x86 and CHR won't have routerboard menu" — the command returns
  `bad command name routerboard`. [F: [134283](https://forum.mikrotik.com/t/7-0-beta2-script-bug/134283)]
- CHR 6.49.7: `/system routerboard print` returns only `routerboard: no`; `/system resource` returns
  `board-name: CHR`, `architecture-name: x86_64`. [F: [checkmk 42875](https://forum.checkmk.com/t/mikrotik-plugin-v2-4-0-and-chr/42875)]
- Generic x86: `board-name: x86`. [F: [104992](https://forum.mikrotik.com/t/x86-64-ros-64bit-mikrotik/104992)]
- arm64 CHR in 2026: `board-name: "CHR QEMU QEMU Virtual Machine"`; in v7, board-name can therefore
  contain hypervisor text. [F: [173805](https://forum.mikrotik.com/t/chr-using-apple-virtualization-qemu-for-linux-ready-to-use/173805)]

**`/system license`** (v7) [M7: [cli-reference/system/license](https://manual.mikrotik.com/docs/cli-reference/system/license/)]
- Hardware and x86: `software-id`, `nlevel` (0–6), `features`.
- CHR: `system-id`, `level` (`free`, `p1`, `p10`, `p-unlimited`), `limited-upgrades`,
  `next-renewal-at`, `deadline-at`.

---

## 3. Interfaces — `/interface`

**v7** [M7: [cli-reference/interface](https://manual.mikrotik.com/docs/cli-reference/interface/)]
- Flags: D dynamic, X disabled, I inactive, R running, S slave ("member of a bridge or bond"),
  P passthrough, w power-limited.
- Settable: `name`, `mtu`, `l2mtu`.
- Read-only: `default-name`, `type`, `actual-mtu`, `max-l2mtu`, `vrf`, `mac-address`,
  `last-link-down-time`, `last-link-up-time`, `link-downs`, rx/tx counters.
- The API response also has `.id`, `disabled`, `running`, `slave`, `dynamic`, `comment`. Boolean values
  arrive as the strings `"true"`/`"false"` without `.json`.

**v6** [W6: Manual:Interface]
- `name`, `mtu`, `l2mtu`; read-only: `default-name`, `dynamic`, `fast-path`, `id`, `ifindex`,
  `ifname`, `mac-address`, `max-l2mtu`, `running`, `slave` ("for example Bonding"), `status`,
  rx/tx counters.
- Some interfaces (e.g. EoIP) always report `running`.

**Loopback and VRF**
- 7.14: "system – expose "lo" and "vrf" interfaces". [CL: 7.14]
- In v7, `lo` has `type=loopback` and MTU 65536; VRFs appear as `type=vrf`. [M7]
- The forum: `lo` existed hidden before 7.14, and an additional loopback cannot be created; the common
  workaround is a bridge without ports. [F: [174549](https://forum.mikrotik.com/t/lo-interface-loopback/174549)]
- v6 has no visible `lo`.

**`type` values**
- MikroTik publishes no complete list.
- Confirmed in the v7 manual: `ether`, `vlan`, `bridge`, `wifi`, `loopback`, `vrf`. Confirmed in the forum:
  `pppoe-in`.
- Commonly stated, but no source found: `bond`, `wlan`, `pppoe-out`, `l2tp-in`, `l2tp-out`,
  `gre-tunnel`, `eoip-tunnel`, `ipip-tunnel`, `wg`, `veth`, `vrrp`, `vxlan`.

**Physical or virtual**
- A physical port appears in `/interface/ethernet` with `default-name` and `switch`. `default-name`
  keeps the factory name when the interface is renamed. [M7][W6]

**Dynamic interfaces**
- PPP and VPN sessions appear as `<pppoe-USER>` or `<l2tp-USER>` with the D flag. [M7]

**Interface names**
- No source found for maximum length or allowed characters.

---

## 4. Relationship menus

**`/interface vlan`**
- v6: `name`, `vlan-id`, `interface` (parent), `use-service-tag`, `mtu`, `arp`. [W6: Manual:Interface/VLAN]
- v7 adds `mvrp`, `l3-hw-offloading`, `loop-protect*`, `mac-address`, `l2mtu`.
  [M7: [cli-reference/interface/vlan](https://manual.mikrotik.com/docs/cli-reference/interface/vlan/)]

**`/interface bridge port`**
- `bridge`, `interface`, `hw` (flag H), `pvid`, etc.
  [M7: [cli-reference/interface/bridge/port](https://manual.mikrotik.com/docs/cli-reference/interface/bridge/port/)]
- v6.41 replaced `master-port` with hardware offloading in the bridge and introduced bridge VLAN filtering.
  In v6, only CRS3xx can combine VLAN filtering with hardware offloading.
  [W6: Manual:Interface/Bridge]

**`/interface ethernet`**
- v6: `name`, `mac-address`, `orig-mac-address`, `master-port` (deprecated), `switch`. [W6]
- v7: `default-name`, `switch`, `orig-mac-address`, and others.
  [M7: [cli-reference/interface/ethernet](https://manual.mikrotik.com/docs/cli-reference/interface/ethernet/)]
- CRS1xx/2xx have their own switch-chip menus:
  [crs1xx-2xx-series-switches-examples](https://manual.mikrotik.com/docs/bridging-and-switching/user-guides/crs1xx-2xx-series-switches-examples/) [M7]

---

## 5. LAG/LACP — `/interface bonding`

**v6** [W6: Manual:Interface/Bonding]
- `name`, `slaves` ("at least two ethernet-like interfaces separated by a comma"), `mode`,
  `lacp-rate` (`1sec` | `30secs`), `transmit-hash-policy` (`layer-2` | `layer-2-and-3` |
  `layer-3-and-4`), `link-monitoring` (`arp` | `mii` | `none`), `mii-interval`, `arp-interval`,
  `arp-ip-targets`, `down-delay`, `up-delay`, `min-links`, `primary`, `forced-mac-address`, `mtu`,
  `arp`, `comment`, `disabled`.
- `mode`: `802.3ad` (LACP), `active-backup`, `balance-alb`, `balance-rr` (default), `balance-tlb`,
  `balance-xor`, `broadcast`.

**v7** [M7: [cli-reference/interface/bonding](https://manual.mikrotik.com/docs/cli-reference/interface/bonding/)]
- `slaves` is still named `slaves`, typed as a list (`multi`).
- `transmit-hash-policy` additionally gets `encap-2-and-3` and `encap-3-and-4`.
- New fields: `mlag-id`, `lacp-user-key` (7.3), `lacp-mode` (active/passive, 7.19), `lacp-strict`,
  `lacp-system-id` and `lacp-system-priority` (7.21), `esi`, `mac-address`. [CL]
- Hardware offloading on Marvell Prestera and the switch chips 88E6393X/88E6191X/88E6190, only for
  `802.3ad`, `balance-xor` and `active-backup` (the latter from 7.17). [M7][CL]

**Member ports**
- Have the S flag in `/interface`. [M7][W6]
- The CLI examples write `slaves=ether1,ether2`. No source shows the raw API response for `slaves`.

**LACP state — `monitor-slaves bond=X`** [M7: [monitor-slaves](https://manual.mikrotik.com/docs/cli-reference/interface/bonding/monitor-slaves/)]
- Returns `port`, `key`, `flags` (A T G S C D F E), `partner-sys-id`, `partner-sys-priority`,
  `partner-key`, `partner-flags`. A = active, P = partner.

---

## 6. IP addresses

**`/ip address`**
- **v7:** flags X disabled, I invalid, D dynamic, S slave. Fields: `address` (CIDR), `network`,
  `netmask`, `broadcast`, `interface`. Read-only: `actual-interface`, `vrf`.
  [M7: [cli-reference/ip/address](https://manual.mikrotik.com/docs/cli-reference/ip/address/)]
- **`interface` and `actual-interface`:** `interface` is the interface the address is configured on.
  `actual-interface`: "if address was configured on ethernet interface and ethernet interface was
  added to bridge, then actual interface is bridge". [M7]
- **v6:** the same `address`, `network`, `interface`, `actual-interface` with the same meaning; the wiki example
  shows only the flags X, I and D. [W6: Manual:IP/Address]
- Dynamic addresses (DHCP client, PPP, ZeroTier, etc.) have the D flag. [M7]

**`/ipv6 address`**
- **v7:** flags X, I, D, G global, L link-local, S slave, d deprecated. Fields: `address`, `from-pool`,
  `from-pool-policy`, `interface`, `eui-64`, `advertise`, `no-dad`, `auto-link-local`. Read-only:
  `actual-interface`, `vrf`, `valid`, `preferred`.
  [M7: [cli-reference/ipv6/address](https://manual.mikrotik.com/docs/cli-reference/ipv6/address/)]
- **v6:** `address`, `advertise`, `comment`, `disabled`, `eui-64`, `from-pool`, `no-dad`,
  `interface`; read-only: `actual-interface`, `dynamic`, `global`, `invalid`, `link-local`.
  Link-local is created automatically with the flags DL. [W6: Manual:IPv6/Address]

**Is IPv6 available?**
- **v6:** IPv6 is a separate package, often disabled by default; it is enabled with
  `/system package enable ipv6` and a reboot. Without the package the `/ipv6` menus do not exist.
  [F: [121219](https://forum.mikrotik.com/t/ipv6-by-default/121219)]
- **v7:** IPv6 is built in and cannot be removed, but can be disabled with
  `/ipv6 settings set disable-ipv6=yes`. [F: [158282](https://forum.mikrotik.com/t/testing-v7-no-need-for-ipv6/158282)]

---

## 7. Differences between v6 and v7 for these data points

| Area | v6 | v7 |
|---|---|---|
| API login | Before 6.43: challenge (`=ret=` + MD5). From 6.43: plaintext. Challenge "no longer supported in versions above 6.45.1". | Plaintext |
| REST | Does not exist | From 7.1beta4 |
| Loopback `lo` | Not visible | Visible from 7.14 (`type=loopback`) |
| VRF | — | `vrf` field on interfaces and addresses; `type=vrf` |
| IPv6 | Separate package, often off | Built in |
| Bonding | The base set | Additionally `mlag-id`, `lacp-mode`, `lacp-system-*`, `encap-*`, etc. |
| `/system routerboard` | `factory-firmware` | `minimum-firmware` from 7.24 |
| `/system resource` | `factory-software` | `minimum-version` from 7.24 |
| Default identity | `MikroTik` | based on board name from 7.23 |

No renames found in `/ip address`, `/interface` or `slaves`.
[M7: [api](https://manual.mikrotik.com/docs/developer-guides/api/); W6: Manual:API; CL: 7.14, 7.23, 7.24]

---

## 8. What the sources do not cover

- Maximum length and allowed characters in interface names.
- A complete list of `type` values in `/interface`.
- The raw API response for `slaves` in `/interface/bonding`.
- Character set of identity on v6.

---

## 9. Sources

**MikroTik manual (v7) [M7]**
- https://manual.mikrotik.com/docs/developer-guides/api/
- https://manual.mikrotik.com/docs/cli-reference/system/identity/
- https://manual.mikrotik.com/docs/system-information-and-utilities/identity/
- https://manual.mikrotik.com/docs/cli-reference/system/routerboard/
- https://manual.mikrotik.com/docs/cli-reference/system/resource/
- https://manual.mikrotik.com/docs/cli-reference/system/license/
- https://manual.mikrotik.com/docs/hardware/product-naming/
- https://manual.mikrotik.com/docs/cli-reference/interface/
- https://manual.mikrotik.com/docs/cli-reference/interface/vlan/
- https://manual.mikrotik.com/docs/cli-reference/interface/bridge/port/
- https://manual.mikrotik.com/docs/cli-reference/interface/ethernet/
- https://manual.mikrotik.com/docs/cli-reference/interface/bonding/
- https://manual.mikrotik.com/docs/cli-reference/interface/bonding/monitor-slaves/
- https://manual.mikrotik.com/docs/cli-reference/ip/address/
- https://manual.mikrotik.com/docs/cli-reference/ipv6/address/
- https://manual.mikrotik.com/docs/bridging-and-switching/user-guides/crs1xx-2xx-series-switches-examples/

**MikroTik wiki (v6) [W6]**, via archive.org (wiki.mikrotik.com/wiki/…):
- Manual:API, Manual:Interface, Manual:Interface/VLAN, Manual:Interface/Bridge,
  Manual:Interface/Bonding, Manual:IP/Address, Manual:IPv6/Address, Manual:IP/Cloud,
  Manual:System/Resource, Manual:RouterBOARD_settings

**Changelogs [CL]**
- https://download.mikrotik.com/routeros/7.14/CHANGELOG
- https://download.mikrotik.com/routeros/7.23/CHANGELOG
- https://download.mikrotik.com/routeros/7.24/CHANGELOG

**Forum and third party [F]**
- Identity length: https://forum.mikrotik.com/t/switch-identity-character-length-and-possible-bug/128181
- Loopback: https://forum.mikrotik.com/t/lo-interface-loopback/174549
- Model string discrepancy: https://forum.mikrotik.com/t/routerboard-naming-not-consistent/126858
- CCR2004: https://forum.mikrotik.com/t/ccr-2004-1g-12s-2xs-new-release-r3/182032
- CHR without routerboard: https://forum.mikrotik.com/t/7-0-beta2-script-bug/134283
- CHR 6.49.7: https://forum.checkmk.com/t/mikrotik-plugin-v2-4-0-and-chr/42875
- x86: https://forum.mikrotik.com/t/x86-64-ros-64bit-mikrotik/104992
- arm64 CHR: https://forum.mikrotik.com/t/chr-using-apple-virtualization-qemu-for-linux-ready-to-use/173805
- IPv6 in v6: https://forum.mikrotik.com/t/ipv6-by-default/121219
- IPv6 in v7: https://forum.mikrotik.com/t/testing-v7-no-need-for-ipv6/158282

# mikrotik-gate — the policy model

This document holds the model of the policy that stands between a consumer and a RouterOS device:
what it decides, the floor no filter can open, the open policy that is the one way out, the fields the crate treats as secret, what happens
to anything the crate cannot place, and why. The crate's specification,
[SPEC.md](SPEC.md), summarises it in its section 7 and uses the
same terms. Facts about RouterOS are cited from the surveys as **MI §n**
([SURVEY-management-interfaces.md](SURVEY-management-interfaces.md)) and **DP §n**
([SURVEY-routeros-data-points.md](SURVEY-routeros-data-points.md)). Menu paths are written
with slashes (`/ip/address`), as in the specification (SPEC §1). Lists in this document change here
first; the crate's documentation describes what the policy does, and this document says why.

## 1. What the policy decides

A request is two typed values from the crate's catalogue: one menu and one operation the
catalogue gives it, with a checked target where the operation has one (SPEC §6.1). For every request, before anything is sent, the policy decides two things:

1. **May it be sent?** Under a filter — a policy the consumer builds — yes only if neither the
   menu nor the operation is under the floor (section 4) and the filter allows both. Under the
   open policy, `all_free`, yes for everything the catalogue offers at its access level
   (section 7).
2. **What of the reply may be seen?** Under a filter, every field the crate classifies as secret
   is redacted, unless the filter shows secrets for that menu. The open policy shows them in every
   reply.

**A policy carries an access level.** Read-only covers configuration, status and diagnostics. The
writing level covers actions and writes as well; it is the write filter, and a policy can be
built with it now. Until the write path is built, the write filter leads to the one write call
the crate offers, which answers that writing is not implemented yet (WRITE.md §0). The open
policy takes an access level too: at read-only it runs everything the catalogue offers at that
level, at the writing level everything; an action or a write under it at read-only is refused for
its level. It is never a silent downgrade to read-only, and never a generic refusal. The floor and
default-deny apply on top of the level. A read-only filter cannot allow an action: it fails to
build (section 8), so a request for one under it is refused by the policy. The write call is
judged by its level before anything else (WRITE.md §0).

A request ends in one of these ways:

| Outcome | When | What the device sees |
|---|---|---|
| Refused by the floor | The policy is a filter, and the menu or the operation is under the floor (section 4) | Nothing |
| Refused by the policy | The policy does not allow the menu or the operation | Nothing |
| Refused for its level | The operation needs the writing level and the policy is read-only (an action or a write under the open policy at read-only) | Nothing |
| Sent | The policy allows it | One command, built by the crate |

The refusal says which of them it is, and why. A menu outside the catalogue, or an operation
the catalogue does not give the menu, cannot be requested at all: the request type cannot express
it (section 10).

## 2. Default-deny

- **A session is opened with a policy.** The policy is a required part of opening a session. An
  empty policy denies everything.
- **A menu is readable only if the policy names it**, alone or within a subtree the policy allows
  (section 8). Nothing is readable because nobody thought to forbid it.
- **The open policy is the one exception, and it is chosen by name.** `all_free` allows every
  catalogued menu; a consumer has it only by asking for it (section 7).
- **The policy is fixed for the session.** It cannot be replaced or widened after the session is
  opened. A policy that could change mid-session would be a setting, not a boundary.
- **The consumer hardcodes it.** The crate provides the mechanism. Which menus a program reads is
  decided in that program's source, not in input it receives.

## 3. What the policy sees

The policy judges a request the consumer cannot phrase freely. The consumer chooses a menu and an
operation as typed values from the crate's catalogue; the crate builds the command (SPEC §6.3).
This is what makes the policy hold:

- There is no command text to parse, so abbreviations, separators, line breaks and quoting cannot
  make the policy and the device read the same request differently.
- Every menu the crate can request is in its catalogue, classified when it was added: under the
  floor, or allowable; secret-bearing or not; with its known secret fields; possibly absent or not
  (SPEC §6.2).

The output form the crate wraps around a read — options that make output machine-readable,
unpaged and free of terminal codes (SPEC §6.3, §6.4) — is fixed by the crate, holds no consumer
input, and is not something a request can choose. It must itself be shown, on v6 and v7, to read
and do nothing else.

The crate makes one read the consumer did not request. At open, after the host key is verified and
the login succeeds, it reads `/system/resource` with one fixed command that must work identically
on v6 and v7, keeps `version` and `architecture-name` as facts of the session, and discards the
rest (SPEC §5.7). It reads nothing else on its own when it reads. A write reads more, as part of
the change the policy judged: the record before and after, the change history, and the device's
clock for a dead-man restore (WRITE.md §6, §9, §11); what those reads return is redacted under the
policy like any reply.

## 4. The floor

The floor is what the crate refuses under every filter. No entry in a filter opens it. The open
policy, chosen on purpose, lifts it (section 7): it reads the menus of section 4.2 and runs the
operations of section 4.1 that the catalogue offers. What the catalogue does not offer as an
operation, and the arguments and channels of sections 4.3 and 4.4, cannot be expressed under any
policy. Each
entry has a one-line reason.

### 4.1 Operations — under the floor for every filter

A request names an operation the catalogue gives a menu: listing, the status operations, the
diagnostics and the actions of [COMMANDS.md](COMMANDS.md), and the changes of
[WRITE.md](WRITE.md). Each of those is allowed by name under a filter. These stay under the floor
for every filter; the open policy runs what the catalogue offers of them:

| Entry | Reason |
|---|---|
| Resetting the configuration, installing or upgrading packages, upgrading the RouterBOARD firmware | Takes the device away and changes what it is [MI §6, §8] |
| Shutting down, releasing a DHCP client lease | Takes the device away, or cuts the management path, with nothing to bring it back (COMMANDS §5) |
| Saving or restoring a backup | Writes a full copy of the device to a file, or replaces the device's state with one; restoring reboots [MI §6] |
| `/execute`, scripting commands, running a script | Executes code on the device [MI §6, §10] |
| Running the packet sniffer | Captures the payload of traffic passing the device, which can carry any secret [MI §8] |
| Sending e-mail, and `fetch` to a file | Sends the device's data out, or writes to its storage [MI §8, §10] |

These are not offered under any policy, the open policy included, since the crate never uses
them (WRITE.md §4):

| Entry | Reason |
|---|---|
| `/import` | Runs configuration commands, and stops at the first failure with earlier lines in effect [MI §10] |
| `/undo`, `/redo`, Safe Mode | `/undo` acts on every session's changes, not one's own; Safe Mode is out of reach for a program [MI §10] |

Diagnostics that make the device send (`ping`, `traceroute`, `bandwidth-test`, the scans, `wol`),
`torch`, `fetch` into memory, and the actions of COMMANDS §5 that are not in the first table
above were under this floor in 0.1.0; they are now operations a filter allows by name, each
bounded by the crate (COMMANDS §2). Rebooting is allowed only by name; shutting down and releasing
a DHCP lease are in the first table above (COMMANDS §5). Of the first table, the catalogue offers
shutting down, releasing a DHCP lease, resetting the configuration, installing the packages the
update check found and upgrading the RouterBOARD firmware, each an action at the writing level that
only the open policy runs; it offers none of the rest (backups, scripts, the sniffer, e-mail,
`fetch` to a file).

The settings menus of these tools — where the e-mail server or the sniffer is configured, for
example — are not under the floor. They are readable like any other menu, with their secret
fields redacted (section 5).

### 4.2 Menus — refused whole

These are the floor menus the surveys support, on v6 and v7:

| Menu | Reason |
|---|---|
| `/user` and everything below it, including `/user/group` and `/user/ssh-keys` | The device's own access control: passwords, the keys that log in, and what each account may do [MI §5, §8] |
| `/file` | Holds exports with secrets and backups, and a file named `*.auto.rsc` is executed when uploaded [MI §6, §10] |
| `/system/backup` | A full binary copy of the device, made to be restored, not read [MI §6] |
| `/system/script` and everything below it, including `/system/script/environment` | Code and stored values that can hold any secret, and where execution starts [MI §6, §10] |
| `/system/scheduler` | Runs scripts at set times, and its entries hold script text [MI §10] |
| `/ip/ipsec/installed-sa` | The live security associations, with the keys that encrypt the traffic now |
| `/zerotier` | The device's ZeroTier identity, whose secret half lets anyone act as the device |

These are under the floor too. Their exact menus the implementation must establish on v6 and v7;
each is then recorded here first, and in the crate after:

| Entry | Reason |
|---|---|
| Certificates and their keys | Private keys and their passwords; even `/export` never includes certificates [MI §6, §8] |
| PPP secrets | A credential store: PPP passwords [MI §8] |
| User Manager | A credential store; its passwords have leaked to a user without `sensitive`, and its database is never exported [MI §6, §8] |
| The Dude database | Never included even in `/export` [MI §6, §12] |
| Any other menu whose records are credentials, or that holds or runs scripts | Same reasons as the entries above |

Under the open policy, a catalogued floor menu is read like any other menu; the catalogue holds a
read for each floor menu that the device can print. `/zerotier` may be absent, without its
package (`zerotier`). `/system/backup` has no `print`, so it has no
read, under any policy. A floor menu the crate has not catalogued
cannot be named under any policy (section 10).

### 4.3 Arguments and forms — not expressible

A request carries no arguments but a checked target value where the catalogue gives an operation
one (SPEC §6.1). These stay under the floor for every operation:

| Entry | Reason |
|---|---|
| `show-sensitive`, and any argument that asks the device to reveal what it hides | It exists to undo the device's own hiding [MI §6] |
| Export with secrets, including any export on v6 that does not hide them | v6 shows secrets in `/export` by default, and the hiding in v7 has leaked [MI §6, §8, §16] |
| Any argument that writes a file (`file=` on export, `file-name=` on `:serialize`) | Writes to the device's storage, where files can be fetched or executed [MI §6, §10] |

### 4.4 Channels

| Entry | Reason |
|---|---|
| File transfer: SFTP on the SSH port, and FTP | Reads and writes files; an uploaded `*.auto.rsc` is executed [MI §1, §10, §12] |

## 5. The sensitive fields

These fields are redacted in every reply unless the policy shows secrets for the menu they are in
(section 9). The list starts from MikroTik's own list of menus with sensitive parameters, as the
survey gives it [MI §8]:

| Where | Field |
|---|---|
| Tunnels | `ipsec-secret` |
| PPP | passwords |
| WireGuard | `private-key`, `preshared-key` |
| Wi-Fi | `passphrase` |
| IPsec | secrets |
| BGP, LDP | `tcp-md5-key` |
| OSPF | `auth-key` |
| `/radius` | `secret` |
| `/user` | `password` (the menu is under the floor as well) |
| SNMP v3 | passwords |
| E-mail, SMS, TR-069, MQTT, container, disk | passwords |
| Certificates | passwords (under the floor as well) |
| `/ip/cloud` | keys |
| `/system/swos/password` | `new-password`, `confirm-new-password` |

**Passwords in URLs.** A field whose value is a URL can carry a password in it
(`scheme://user:password@host`). When a menu with such a field is catalogued, the password part of
the URL is redacted and the user name stays, as a filter's redaction does for any secret; the rest
of the value is returned. No catalogued menu has such a field yet.

**What the device itself withholds.** The crate never sends `show-sensitive` (section 4.3), under
any policy. On v7, `print` leaves out the fields MikroTik marks sensitive unless the account has
the `sensitive` policy [MI §8]; the open policy redacts nothing, but it cannot return what the
device did not send (section 9).

MikroTik's page lists more than the survey names ("and others", MI §8), and the page is the v7
manual. The implementation must:

- carry the complete list from that page, and check it against each RouterOS release it targets;
- for every catalogued menu that exists on v6, check its fields on a v6 device, since v6 showed
  secrets where v7 hides them [MI §8, §16];
- classify each field by its exact name in its exact menu.

The crate adds, by its own decision:

| Where | Field | Reason |
|---|---|---|
| `/system/history` | `action`, `undo`, `redo` [MI §9] | They record changes, and a change can set a secret |
| `/log` | `message` | Free text: a log line can quote a command, and a command can set a secret |
| `/system/license` | `password` | The password a licence upgrade logs in to MikroTik's account with |
| The menus whose fields hold script source or command text, each field by name: `/system/script` `source`, `/system/scheduler` `on-event`, `/tool/netwatch` `up-script`, `down-script` and `test-script`, `/ip/dhcp-server` `lease-script`, `/ip/dhcp-client` `script`, `/ppp/profile` `on-up` and `on-down`, `/ip/hotspot/user/profile` `on-login` and `on-logout` | those fields | Code and commands can carry any secret. A script field of a menu not named here is added when its menu is catalogued |

**Deliberately not treated as secret, by design.** Both fields below are commonly
treated as highly sensitive, but they must be readable. An operator must be able to see the value
to troubleshoot when SNMP, or NTP authentication, does not answer, to put it on new devices, and
to roll out new devices. Anyone who can log in to the device can almost always see the value
anyway, so redacting it in what this crate returns protects nothing and only gets in the way. An
SNMP v2c community grants read access to the device's SNMP data, not write. The crate reads
`/snmp/community` as SNMP v2c needs; reading the SNMP v3 configuration is a later direction
(SPEC §12.5), and its authentication and encryption passwords stay redacted until it is taken up.

| Where | Field | Reason |
|---|---|---|
| `/snmp/community` | `name`, the community name | It must be visible to whoever reads the SNMP configuration. The SNMP v3 passwords in the same menu, `authentication-password` and `encryption-password`, stay on the list |
| `/system/ntp/key` | `key-val`, the NTP authentication key | It must be shown, although MikroTik's list of menus with sensitive parameters marks it sensitive (<https://manual.mikrotik.com/docs/getting-started/configuration-management/list-of-menus-with-sensitive-parameters/>). It is classified as an ordinary field, so the name rule for unknown fields (section 6) does not catch it either |

**The allowable menus of the catalogue, classified.** Every menu is classified on the way
in (section 13):

| Menu | Secret-bearing | May be absent | Notes |
|---|---|---|---|
| `/system/identity`, `/system/resource`, `/system/routerboard` | no | `/system/routerboard` (`routerboard`) | |
| `/system/license` | yes: `password` | no | |
| `/system/ntp/key` | no | `key` | `key-val` is shown (above) |
| `/interface`, `/interface/ethernet`, `/interface/bonding` | no | no | `lacp-user-key` is ordinary |
| `/interface/vlan`, `/interface/bridge`, `/interface/bridge/port` | no | no | |
| `/ip/address` | no | no | |
| `/ipv6/address` | no | `ipv6`, `address` | |
| `/radius` | yes: `secret` | no | |
| `/snmp/community` | yes: the SNMP v3 passwords | no | `name` is shown (above) |
| `/system/package`, `/interface/bridge/host`, `/interface/bridge/vlan`, `/ip/arp`, `/ip/neighbor` | no | no | |
| `/system/device-mode` | no | `device-mode` | |
| `/system/health` | no | to be established | One entry per platform (SPEC §6.2) |
| `/system/history` | yes: `action`, `undo`, `redo` | no | |
| `/log` | yes: `message` | no | `message` is free text, and treated as secret |
| `/ip/route`, `/ipv6/route` | no | `/ipv6/route` (`ipv6`) | |
| `/routing/ospf/neighbor` | no | to be established | |
| `/routing/bgp/session` (v7) | no | not on v6: the entry for v6 is `/routing/bgp/peer` | |
| `/routing/bgp/peer` (v6) | yes: `tcp-md5-key` | not on v7: the entry for v7 is `/routing/bgp/session` | |
| `/system/resource/cpu`, `/ip/dhcp-server/lease` | no | no | Status (COMMANDS §3) |
| `/ip/firewall/connection` | no | no | Status; counted only (`print count-only`), never listed |
| `/interface/wireless/registration-table` | no | `wireless` | Status |
| `/interface/wifi/registration-table` (v7) | no | `wifi`; not on v6 | Status |
| `/interface/wifi` (v7) | yes: `passphrase`, `eap-password` | `wifi`; not on v6 | Status: monitored once. Its printed fields are dotted (`security.passphrase`); in a secret-bearing menu every field the catalogue does not know is redacted |
| `/interface/wireless` | yes: `nv2-preshared-key` | `wireless` | Status: monitored once. Its other keys are in the security profiles, which are not catalogued |
| `/interface/lte` | yes: `pin` | `lte` | Status: monitored once. `pin-status` is ordinary; `imei`, `imsi` and `iccid` identify the modem and the subscription and are ordinary |
| `/interface/pppoe-client`, `/interface/sstp-client`, `/interface/ovpn-client`, `/interface/pptp-client` | yes: `password` | no | Status: monitored once |
| `/interface/l2tp-client` | yes: `password`, `ipsec-secret` | no | Status: monitored once |
| `/interface/l2tp-ether` (v7) | yes: `ipsec-secret` | not on v6 | Status: monitored once |
| `/interface/vpls` | no | no | Status: monitored once |
| `/interface/macsec` (v7) | yes: `cak` | not on v6 | Status: monitored once. `key-server` is ordinary |
| `/system/resource/irq` | no | no | Status |
| `/ppp/active` | no | no | Status; disconnecting a session is an action on it (COMMANDS §5) |
| `/ip/dhcp-client` | yes: `script` | no | Renewing a lease is an action on it; releasing one is an operation under the floor |
| `/system/package/update` | no | no | One record; checking for updates is an action on it, installing what it found an operation under the floor |
| `/system/reboot` | no | no | A command entry: rebooting, an action at the writing level, allowed only by name |
| `/interface/ethernet` `cable-test` | – | – | An action on `/interface/ethernet` (COMMANDS §4) |

The command entries `/system/shutdown` and `/system/reset-configuration` are floor menus, and
releasing a DHCP lease, installing the packages an update check found and upgrading the RouterBOARD
firmware (`/system/routerboard upgrade`) are floor operations of allowable menus: a filter that
names one fails to build, a request for one under a filter is refused by the floor, and only the
open policy, at the writing level, runs them (section 4.1, COMMANDS §5).

**Not every name that sounds secret is one.** Fields that name a key in another sense are
classified as ordinary when they are added to the catalogue — for example the LACP keys in
`/interface/bonding` (`lacp-user-key`) and in `monitor-slaves` (`key`, `partner-key`) [DP §5].

A menu that holds any field from these lists is **secret-bearing**. That classification decides
how fields the crate does not know are treated (section 6).

## 6. Fields the crate does not know

RouterOS adds fields between releases — bonding alone gained several in v7 [DP §5, §7] — so a reply
can carry a field the catalogue does not list. Refusing such a reply would break the crate with
every RouterOS release. Passing it blindly would repeat the device's own mistake: a WireGuard
private key that the device did not mark as sensitive leaked under `hide-sensitive` [MI §8].

So:

- **In a secret-bearing menu, an unknown field is redacted.** The menu is known to hold secrets,
  and a new field in it is treated as one until classified.
- **In any other menu, an unknown field is redacted if its name suggests a secret** — it contains
  `password`, `pass`, `secret`, `key`, `passphrase`, `psk`, `pin`, `token` or `credential`.
  Otherwise it is passed. `community` is not among them: the community name is not treated as
  secret (section 5).
- **The reply makes visible which fields the crate did not know**, so the catalogue can be brought
  up to date. How is the developer's choice.

In doubt, the crate redacts too much rather than too little: a harmless unknown field whose name
merely contains one of these words is hidden until it is classified. Showing secrets for the menu
shows unknown fields as well.

## 7. The open policy: `all_free`

The model has filters the consumer chooses, and one deliberate way out: the open policy,
`all_free`. A filter allows or refuses, and refuses what it does not allow. The open policy allows
everything the catalogue offers at its access level. It is for a consumer that needs everything and chooses it on
purpose; it is never a shortcut for a filter that was hard to write.

| | Under a filter | Under the open policy |
|---|---|---|
| Menus | Those the filter allows; floor menus never | Every catalogued menu, the floor menus included |
| Secrets | Redacted, unless the filter shows them for that menu | Shown in every reply |
| Access level | Read-only, or the writing level | The same |

**What the open policy lifts:** default-deny, the floor of section 4 for what the catalogue
offers — the menus of section 4.2 and the operations of section 4.1 — and the redaction of fields
(sections 5, 6 and 9).

**What still holds, because it is the form and not the access:**

- the access level: read-only, or the writing level (section 1);
- the typed request: catalogue menus and their operations, no arguments but a checked target
  value where the catalogue gives one (SPEC §6.1), no command text. What the catalogue does not
  offer as an operation (section 4.1), and the arguments and channels of sections 4.3 and 4.4,
  stay inexpressible;
- the strict parser and the bound on output; a read takes only the output of its own command;
- the masking of device text in errors and in the device's error stream: unparsed device text
  never reaches the consumer (section 10);
- what the device itself withholds: the crate cannot show what the device account may not see
  (section 9).

What the open policy lets through is the consumer's choice, never a fault of the crate. **Under
the open policy everything is free: the crate does not hold the consumer's hand.** The consumer
chooses what it reads and what risk it takes; the guards that make a filter safe are its own to
use or not.

The reasons:

- **A gate no consumer can step outside makes the crate useless to the program that needs
  everything**, and that program then reads the device with no gate at all. The open policy
  keeps the typed request, the parser and the bounds for it.
- **The choice is explicit and visible.** A consumer has the open policy only by naming it, and
  the policy reads back and describes itself as open (section 11), so a reviewer sees it in one
  line.
- **The filters stay absolute.** No entry in a filter opens the floor, so "under this filter,
  these things are never read" holds for every filter.

Writing follows the same model: filters under a floor of their own, and the open policy as the
way out ([WRITE.md](WRITE.md) §10).

## 8. What a consumer can allow

| The consumer can | Effect |
|---|---|
| Set the access level | Read-only, or the writing level, which leads to the write call (section 1; WRITE.md §0) |
| Allow a menu | Requests for that menu are sent |
| Allow a subtree | Requests for a menu and every catalogued menu below it are sent — except floor menus, which stay refused |
| Show secrets for a single allowed menu | Secret fields in that menu's replies are returned as the device wrote them (section 9) |
| Select fields in an allowed menu | Only the named fields of each record are returned, with its state flags; the rest are removed (SPEC §6.9) |
| Select records in an allowed menu | Only the records whose ordinary field equals a value, or one of a list of values, are returned (SPEC §6.9) |
| Allow an operation beyond listing for an allowed menu | Requests for that operation on that menu are sent; the catalogue must give the menu the operation |
| Choose the open policy, `all_free` | Every catalogued menu is read, the floor menus included, and secrets are shown in every reply (section 7) |

Rules for building a policy:

- **Policy entries are typed catalogue values**, like requests. A consumer cannot name a menu the
  catalogue lacks.
- **A policy entry naming a floor menu fails to build.** A policy that says it allows something it
  cannot allow is a mistake the consumer must see at once, not at the first request.
- **A subtree that contains floor menus is accepted**, and the policy's own description lists the
  floor menus it does not cover.
- **Showing secrets names single menus only** — never a subtree, never globally — and only menus
  the policy also allows. A program that needs one menu's secrets does not get another's because
  it sits nearby. Nor through another menu's read: a read takes only the output of its own
  menu's command, and refuses one bound to another command before anything of it is read.
- **Selections name fields the catalogue knows for the menu**, and only menus the filter also
  allows. A record selection on a secret field fails to build: which records are kept must not
  tell what a secret is. Nor does a record selection in a menu the filter also allows counting
  (COMMANDS §3): the count would tell how many records the selection leaves out.
- **Named sets** for common cases are offered by the crate: the named filters of COMMANDS §7, and
  the inventory set (`Menu::INVENTORY`): a fixed, named list of allowable menus whose membership never changes
  meaning across releases — a later release does not add to it. The consumer allows its menus one
  by one, as ordinary entries, so a policy built from it says exactly which menus it reads.

**Operations are named per menu.** The catalogue says which operations each menu has: listing,
which every menu has but `/system/backup`, and statistics, monitoring, the status operations,
diagnostics and actions for the menus it names (SPEC §6.1, §6.3, COMMANDS.md).

- Allowing a menu allows listing it. Any other operation is allowed by name, for a single menu the
  filter also allows, and only where the catalogue gives the menu that operation and the filter's
  access level covers it — an action needs the writing level; otherwise the filter fails to build.
- A subtree allows listing its menus, nothing more.
- The open policy allows every operation the catalogue gives each menu.
- A request for an operation the policy does not allow is refused like a menu it does not allow.

Adding a menu to the catalogue widens nothing for a policy that names menus one by one. A policy
that allows a subtree covers new catalogue entries in it, under the floor and with redaction; the
changelog lists new entries so this is visible (SPEC §15).

## 9. Reading secrets and redaction

There are two layers, and they answer different questions:

1. **The menu gate** — may this menu be read at all? Under a filter, floor menus never, and other
   menus if the filter allows them. Under the open policy, every catalogued menu.
2. **Field redaction** — of what is read, what may be seen? Secret fields are replaced by a marker
   that keeps the field's name and place, says that the crate hid it because it is sensitive, and
   says how to see it. Under the open policy no field is redacted.

A filter's selections (section 8) come between the two: the records are selected and the fields
outside the selection removed before redaction, and a selection never looks at a secret field.

Showing secrets for a menu returns its secret fields as the device wrote them. The crate cannot
show what the device itself withholds: a device account without the `sensitive` policy may get
those fields omitted or masked [MI §8]. Seeing them then takes two decisions — the consumer's
policy, and the operator's choice of device account. That is intended: the device's own boundary
stays a second wall under the crate's.

Redaction does not depend on the device. It holds whether the device omitted, masked or sent the
field (SPEC §8.2). It reaches replies, the records an error carries, and log events alike.

**A known limit.** Redaction is by field. A secret typed into a comment or another free-text field
cannot be recognised by its name, and is returned. The crate's documentation says so.

## 10. Anything the crate cannot place

A request cannot name anything the crate does not know: menus and operations are typed catalogue
values, and a request carries no arguments but a checked target value where the catalogue gives
an operation one (SPEC §6.1). Operations that never end on their own, such as `follow` and a
monitor without `once` [MI §3, §5], are expressible only as streams, which the crate bounds and closes itself
(COMMANDS §6).

"Unclassified" therefore applies to device output: a form, an error or a line the strict parser
cannot place. That is an error, and its unparsed text never reaches the consumer (SPEC §9.2). A
"bad command" for a path other than the one the catalogue allows to be missing is an error too,
never an absent menu (SPEC §6.6).

"Not classified" is never read as "not forbidden". The catalogue grows by classifying menus, one
at a time; it does not grow by letting unknown ones through.

## 11. The policy answers for itself

- A policy can be read back: its access level, whether it is the open policy, which menus and
  subtrees it allows, and in which menus it shows secrets.
- Its selections can be read back and described with it, per menu.
- It can describe itself in plain text for a log or an operator, including the floor menus a
  subtree does not cover.
- The catalogue, the floor and the sensitive-field list are public and readable from the crate.

A consumer with its own rule system can then choose a policy per task and still show exactly
what applies. The crate answers that question about itself, rather than asking to be trusted on
the strength of a document.

## 12. Rationale

- **Default-deny because the failure modes are asymmetric.** A menu wrongly refused is noticed at
  once and fixed in one line. A menu wrongly readable is noticed only after its contents have gone
  somewhere.
- **Reading has a floor because reading leaks.** The device's secrets are in its configuration
  [MI §8], and a reader that can reach them will, in time, put them in a log or a database.
- **Typed requests because text is the bypass.** A filter that parses command text must read it
  exactly as the device does, forever, on every version. A crate that never accepts command text
  removes that whole class of error.
- **The crate's own list because the device's marking is not enough.** MikroTik's documentation
  contradicts itself on how hidden fields appear, and fields have leaked [MI §8].
- **Secrets shown per menu, never by subtree or globally,** so a program that needs one key does
  not see all of them.
- **An explicit error for what is not built,** because a consumer that asked for more than it got
  must know at once: the write call answers that writing is not implemented yet (WRITE.md §0).
- **Unknown output refused, unknown fields treated with suspicion,** because RouterOS changes
  between releases [DP §7, MI §16], and the crate must not become less safe when the device is
  upgraded.
- **One deliberate way out,** the open policy, for the reasons in section 7; every filter stays
  under the floor.

## 13. Maintaining the lists

- The floor (section 4) and the sensitive fields (section 5) change here first, then in the crate.
- **Tightening** — adding to the floor or to the sensitive fields — may happen in any release, as a
  security fix (SPEC §15). It fails closed, and loudly: after a release that adds a menu to the
  floor, a policy naming that menu fails to build, a subtree containing it no longer covers it,
  and the changelog says so, naming the menu.
- **Loosening** — moving something out of the floor, or a field off the sensitive list — is stated
  here with its reason, and in the changelog.
- The sensitive-field list is checked against MikroTik's list of sensitive parameters [MI §8] for
  each RouterOS release the crate targets, and against v6 devices for each catalogued v6 menu.
- Every menu added to the catalogue is classified on the way in: floor or allowable, secret-bearing
  or not, possibly absent or not, with its secret fields and its ordinary fields that only sound
  secret.

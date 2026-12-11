# Survey — management interfaces MikroTik offers for automation

This document surveys how a program can communicate with MikroTik equipment: RouterOS (routers and
CRS switches) and SwOS / SwOS Lite (CSS switches, and CRS3xx when booted into SwOS). The emphasis is
on **reading** configuration and operational state; writing is covered where it exists. The document
describes what MikroTik offers, not how this crate uses it.

**RouterOS is the primary target.** SwOS is included for reference (§15).

Surveyed on 2026-12-11; version numbers and "new in" notes apply up to that date.

**Source labels:**

| Label | Meaning |
|---|---|
| **[MikroTik]** | MikroTik's own manual (manual.mikrotik.com, version 7.26 unless stated otherwise), MikroTik's changelogs or download server |
| **[Forum]** | The MikroTik forum; user statements, not documentation |
| **[Third party]** | Third party: other people's code, blogs, reverse engineering |
| **[Inferred]** | Conclusion drawn from documented parts; not described anywhere as a whole |

MikroTik moved its documentation from help.mikrotik.com to manual.mikrotik.com; the old addresses
redirect to the front page. Pages on manual.mikrotik.com respond with a trailing slash in the address.

---

## 1. Overview

| Channel | Platform | Port (default) | Security | Read | Write | Structured data | Documented |
|---|---|---|---|---|---|---|---|
| **API** (binary) | RouterOS v6/v7 | TCP 8728 / 8729 (TLS) | TLS only on 8729, requires certificate | Everything `print` reaches | Everything the console reaches | Yes: key/value words, optional JSON | [MikroTik] |
| **REST** | RouterOS v7 (from 7.1beta4) | TCP 443 (www-ssl) / 80 (www) | HTTPS requires certificate; Basic auth | Everything `print` reaches | Everything the console reaches | Yes: JSON | [MikroTik] |
| **SSH CLI** | RouterOS | TCP 22 | SSH, password or key | Everything | Everything | No: human-readable text; `/export terse` and `:serialize` come closest | [MikroTik] |
| **SFTP / FTP** | RouterOS | 22 / 21 | SSH / none | Files (export, backup) | Files; `*.auto.rsc` is executed on upload | Files | [MikroTik] |
| **SNMP** | RouterOS, SwOS | UDP 161 | v3 auth/priv on RouterOS; v1/v2c on SwOS | Selected MIBs | Very limited (RouterOS), none (SwOS) | Yes: OIDs/values | [MikroTik] |
| **Telnet** | RouterOS | TCP 23 | None | As SSH | As SSH | No | [MikroTik] |
| **WinBox** | RouterOS | TCP 8291 | Proprietary (ECSRP + AES128) | — | — | Undocumented protocol | [MikroTik] |
| **MAC-Telnet / MAC-WinBox** | RouterOS | UDP 20561, layer 2 | Password | As CLI | As CLI | No | [MikroTik] |
| **TR-069 (CWMP)** | RouterOS (separate package) | Outbound to ACS | HTTP(S) | TR-181 model | Yes | Yes: TR-181 | [MikroTik] |
| **CMR** (MikroTik's central management platform) | RouterOS 7.26rc | TCP 54321, TLS | Pairing | Inventory, topology | Scripts, upgrades, provisioning | Undocumented protocol | [MikroTik] |
| **Web `.b` endpoints** | SwOS / SwOS Lite | TCP 80 | HTTP Digest, no HTTPS | Everything in the web UI | Everything in the web UI | Custom JS-like text | [Third party] only |
| **NETCONF / YANG / gNMI / OpenConfig** | — | — | — | — | — | — | Does not exist, see §2 |

---

## 2. What does not exist

- **NETCONF, YANG, gNMI, OpenConfig and streaming telemetry** do not exist in RouterOS. Searching
  the changelogs for 7.17–7.26rc2 and the manual's index
  ([llms.txt](https://manual.mikrotik.com/llms.txt)) gives no hits for netconf, yang, gnmi, grpc,
  openconfig or telemetry. [MikroTik]
- The only explicit statement is from a forum moderator in 2016: "There is no support for NETCONF
  on RouterOS", with a reference to the API.
  [forum.mikrotik.com/t/netconf-yang/102346](https://forum.mikrotik.com/t/netconf-yang/102346) [Forum]
- MikroTik employee (sergejs, 2022) on central management: they will not "stick to a specific
  implementation or standard, but build our own".
  [forum.mikrotik.com/t/158354](https://forum.mikrotik.com/t/158354) [Forum]. The result is CMR, §12.
- **No candidate configuration, no commit, no commit confirmed, no transaction spanning several
  changes.** The manual describes no such mechanism. Each change takes effect and is saved
  immediately. Safe Mode (§10) is the only grouping with rollback.
  [configuration-management](https://manual.mikrotik.com/docs/getting-started/configuration-management/) [MikroTik]
- **No official machine-readable model or schema** for the configuration. See §7.

---

## 3. RouterOS API (binary protocol)

Source: [developer-guides/api](https://manual.mikrotik.com/docs/developer-guides/api/) [MikroTik] unless stated otherwise.

**Transport**
- TCP 8728 (`api`) and 8729 (`api-ssl`). Both are enabled in the default configuration (§13).
- `api-ssl` without a certificate offers only anonymous Diffie-Hellman ciphers, which modern TLS
  clients reject; the handshake fails. With a certificate assigned to the service it becomes
  ordinary TLS.

**Framing**
- A *word* is a length followed by that many bytes. The length is encoded in 1–5 bytes, most
  significant first:

  | Length | Bytes |
  |---|---|
  | 0 – 0x7F | 1 |
  | 0x80 – 0x3FFF | 2 |
  | 0x4000 – 0x1FFFFF | 3 |
  | 0x200000 – 0xFFFFFFF | 4 |
  | ≥ 0x10000000 | 5: `0xF0` + the length as four bytes |

  A first byte ≥ 0xF8 is a reserved control byte; the manual says these are not used. The manual
  gives the table, not the bit masks for the 2–4-byte forms.
- A *sentence* is a sequence of words terminated by a word of length 0. The first word is the
  command.
- Word types: command (`/interface/vlan/remove`, the CLI path with `/`), attribute (`=name=value`,
  the value may contain `=`), API attribute (`.tag=`, `.proplist=`, `.id=`), query (`?…`) and reply
  (`!…`).

**Replies**
- `!re` (a record with data), `!done` (last reply to a sentence; may carry `=ret=`), `!trap` (error),
  `!empty` (command without data), `!fatal` (the connection is closed, with a reason).
- `!trap` categories: 0 missing item or command, 1 argument value failure, 2 execution interrupted,
  3 scripting failure, 4 general failure, 5 API failure, 6 TTY failure, 7 value returned by
  `:return`. Not every `!trap` has a category.

**Login**
- From 6.43: `/login =name=… =password=…` in plain text (hence TLS). The old MD5 challenge-response
  is rejected by current versions.
- The number and size of sentences before login are limited; figures are not given.

**Reading**
- `print` (alias `getall`) returns one `!re` per record, with `.id` in the form `*1A`.
- `.proplist=a,b,c` restricts the fields. Without it all fields are fetched, including slow ones.
- Queries on `print`: `?name` (exists), `?-name` (does not exist), `?name=x`, `?<name=x`, `?>name=x`
  and the stack operation `?#` with `!` `&` `|` `.`. Regular expressions are not supported.
- `.json`: the reply comes as one `!re` with a `.json=` word holding typed JSON values. Without
  `.json` all values are strings, and multi-value fields are comma-separated. `.json.options`:
  `pretty`, `time-as-duration`, `no-string-conversion`. Applies only to commands that return records
  (`print`, `getall`, `monitor-traffic`, `/tool/ping`). [MikroTik; new in 7.26rc according to the changelog]
- `<field>.oid` in `.proplist` returns the SNMP OID of the field.

**Concurrency and streaming**
- `.tag=x` on a sentence marks all its replies with the same tag; several commands can run
  concurrently on one connection.
- `listen` exists wherever `print` exists ("may not work everywhere"): it sends `!re` when a record
  changes, `=.dead=true` when it is deleted, and never terminates on its own.
- `/cancel` (optionally `=tag=`) stops commands; the cancelled command replies with `!trap`
  category 2 and `!done`.

**Writing**
- `add`, `set`, `remove`, `move` and arbitrary commands, with the same permissions as the console.
- `set` does not take queries; `.id` is fetched first with `print`.

---

## 4. RouterOS REST

Source: [developer-guides/rest-api](https://manual.mikrotik.com/docs/developer-guides/rest-api/) [MikroTik] unless stated otherwise.

**Basics**
- Introduced in RouterOS 7.1beta4 (2021-02-03): "api – added support for REST API".
  [forum.mikrotik.com/t/v7-1beta4-development-is-released/146644](https://forum.mikrotik.com/t/v7-1beta4-development-is-released/146644) [MikroTik changelog]
- REST is a JSON wrapper around the API: the web server logs in to the API as the user and runs
  each request as an API command. Same menus and permissions as the console. Does not depend on the
  `api` service being enabled.

**Transport and authentication**
- `www-ssl` (HTTPS) or `www` (HTTP, allowed from 7.9). `www-ssl` is disabled by default (§13).
- `www-ssl` requires a certificate; without a certificate HTTPS fails as with `api-ssl`. TLS 1.0–1.2;
  `tls-version=only-1.2` blocks the older ones.
- `/ip/service/webserver/set rest-plain=no` blocks REST over HTTP (returns 403).
- HTTP Basic on every request. No token or cookie. The router keeps the API login for 10 minutes;
  changed group policies take effect when the login is renewed.

**URL and methods**
- `/ip/address` → `https://<router>/rest/ip/address`; a single record: `/rest/ip/address/*1` (the
  asterisk is sent unencoded). Menus without records (`/system/identity`) return a single object.

  | Method | Console command | Response |
  |---|---|---|
  | GET | print | 200, record or list |
  | PUT | add | 201, new record, `Location` header |
  | PATCH | set | 200, modified record |
  | DELETE | remove | 204 |
  | POST | arbitrary command (`/rest/<menu>/<command>`) | 200 |

- The body must have `Content-Type: application/json`, otherwise 415. [Forum]: `; charset=utf-8`
  also gives 415.

**Values and filtering**
- All values in responses are JSON strings (`"mtu":"1500"`, `"disabled":"false"`), unless `".json":""`
  is sent in a POST to a command that returns records.
- GET parameters filter on exact equality; `.proplist` restricts fields. `.query` in a POST body to
  `print` takes the API's query stack without `?`.

**Limitations**
- A request is terminated after 60 seconds with 400 `Session closed`, regardless of parameters. No
  streaming; the response arrives when the command has finished. Long jobs: `/execute` without
  `as-string` returns a job id, and the result ends up in the log or a file.
- Requests from the same user are run one at a time in order; different users in parallel.
- Errors: JSON with `error` (number), `message` and usually `detail`. 401 wrong login or missing
  `rest-api`; 500 "not allowed (9)" has `rest-api` but lacks `api`; 500 "not enough permissions
  (9)" lacks the policy for the command; 404 unknown id.
- No CORS; `OPTIONS` returns 503.

---

## 5. SSH and CLI

Sources: [management-tools/ssh](https://manual.mikrotik.com/docs/management-tools/ssh/),
[management-tools/console](https://manual.mikrotik.com/docs/management-tools/console/),
[cli-reference/ip/ssh](https://manual.mikrotik.com/docs/cli-reference/ip/ssh/) [MikroTik] unless stated otherwise.

**Execution without an interactive session**
- `ssh user@host "/export terse"` works. The RouterOS SSH server provides no pseudo-tty. From 7.25
  multi-line commands are also executed.
- SSH commands are logged in `/system/history` with a trace such as `ssh-cmd:admin@192.0.2.10/…`.

**Controlling the terminal via the user name**

  | Suffix | Default | Meaning |
  |---|---|---|
  | `w` | auto | terminal width (`80w`) |
  | `h` | auto | terminal height |
  | `c` | on | colours on/off |
  | `t` | off | disable terminal auto-detection |
  | `e` | on | "dumb" terminal |

  Example from the manual: `admin+ct80w`.

**Output**
- `/export` wraps long lines with `\`. `/export terse` gives one command per line with the full menu
  path.
  [Forum: [forum.mikrotik.com/t/export-without-line-wrap/50156](https://forum.mikrotik.com/t/export-without-line-wrap/50156)]
- `print terse`, `print detail`, `print as-value`, `without-paging`, `value-list`, `follow`.
  `print` columns and `detail` are made for humans; no CLI output is documented as a stable machine
  format. [MikroTik: [developer-guides/scripting](https://manual.mikrotik.com/docs/developer-guides/scripting/)]
- `:put [:serialize to=json [/ip/address/print as-value]]` produces JSON from the CLI (§6).

**The SSH server**
- Host key: rsa, ed25519, secp256r1, secp384r1, secp521r1. New installations get Ed25519;
  upgraded ones keep RSA.
- Ciphers: aes-gcm, aes-ctr, aes-cbc, 3des-cbc, null, auto. `strong-crypto=yes` (default `no`) gives
  stronger ciphers and HMAC, larger DH primes, and blocks the null cipher and `ssh-rsa` (SHA-1).
- `password-authentication`: yes, no, yes-if-no-key (default). Users with a key in
  `/user/ssh-keys` are refused password login under the default setting.
- Key exchange and MACs are not in the manual. [Third party/Forum]: banner `SSH-2.0-ROSSSH`,
  `curve25519-sha256` is offered; with `strong-crypto` only `diffie-hellman-group-exchange-sha256`.
  [lisenet.com](https://www.lisenet.com/2024/ssh-hardening-on-mikrotik-l009uigs-2haxd/),
  [forum.mikrotik.com/t/…/162211](https://forum.mikrotik.com/t/ssh-server-support-diffie-hellman-group14-sha256-per-rfc-9142-will-improve-compatibility-with-ssh-clients/162211)

---

## 6. The configuration as text and JSON

**`/export`** [MikroTik: [configuration-management](https://manual.mikrotik.com/docs/getting-started/configuration-management/)]
- Parameters: `file`, `verbose` (also default values), `terse`, `compact` (default),
  `show-sensitive`, `hide-sensitive` (default in v7), `path` (`!` excludes a menu), `where`.
  An export from a submenu covers only that menu and what lies below it. The flags are written
  without a value; `show-sensitive=yes` is rejected [Forum].
- The format is RouterOS commands (`.rsc`) that can be imported again.
- The export never includes user passwords, certificates, or the Dude or User Manager database.
- A menu that times out gives an error for that menu; the export continues.

**How the export is retrieved**
- **SSH:** directly as text (§5).
- **REST:** `POST /rest/export {"file":"x"}` writes a file on the router; the file is read with
  `POST /rest/file/read` in chunks of up to 32,768 bytes (`offset` is increased until
  `[{"data":""}]`) and deleted with `DELETE`. Requires `ftp` (write file) and `ftp`+`test` (read
  file). [MikroTik]
- **API:** `/export` without `file=` returns only `!done` with no content; the same detour via a
  file applies.
  [Forum: [79409](https://forum.mikrotik.com/t/export-configuration-via-api/79409),
  [47531](https://forum.mikrotik.com/t/api-bug-report-export-command/47531),
  [143170](https://forum.mikrotik.com/t/export-over-api-differs-from-export-over-terminal/143170)
  — the last one: export over the API on 6.47 wrote `true`/`false` where the terminal wrote `yes`/`no`]
- **`/execute as-string`:** blocks and returns the output in `ret`; scripts are limited to 64 kB.
  Whether this carries a large `/export` is not documented.
  [Forum: [181070](https://forum.mikrotik.com/t/execute-output-to-console-or-any-other-method/181070)]
- **SFTP/FTP:** fetch the export file or backup as a file (§12).

**`:serialize` / `:deserialize`** [MikroTik: [developer-guides/scripting](https://manual.mikrotik.com/docs/developer-guides/scripting/)]
- `:serialize <value> to=json|dsv [options=json.pretty,json.no-string-conversion,…] [file-name=]`.
- Introduced in 7.13 (2023-12-14) [Forum/changelog mirror]. Known bug: strings that look like
  numbers (`"0123"`) are converted to numbers without `json.no-string-conversion`.
  [Forum: [178959](https://forum.mikrotik.com/t/bug-report-incorrect-conversion-of-numeric-strings-to-json-in-routeros/178959)]
- `/execute script=":put [:serialize to=json [/ip/address/print as-value]]" as-string` over API/REST
  should return JSON in `ret` [Inferred; the parts are documented separately].

**`/system/backup`**
- Binary, optionally encrypted, a full copy for the same device. Restoring reboots the router.
  Not a format for reading.

---

## 7. Model and schema

- **`/console/inspect`** describes the command tree, also via API and REST. [MikroTik:
  [console-inspect](https://manual.mikrotik.com/docs/developer-guides/scripting/console-inspect/),
  [cli-reference/console/inspect](https://manual.mikrotik.com/docs/cli-reference/console/inspect/)]
  - `request`: `self`, `child`, `completion`, `syntax`, `highlight` (can be combined).
    `path` is comma-separated: `ip,address,add`.
  - Fields: `type`, `name`, `node-type` (`path`/`dir`/`cmd`/`arg`), `completion`, `style`, `offset`,
    `preference`, `show`, `highlight`, `symbol`, `symbol-type`, `nested`, `nonorm`, `text`.
  - Does **not** provide a structured type, value range, enum or read-only flag. The type exists only
    as help text in `syntax` (`"0..32 (integer number)"`); enum values indirectly via `completion`.
- **The CLI reference in the manual** has tables of "Argument" and "Read-only Argument" with types
  (`enum`, `num`, `multi`, …), but only as HTML. [MikroTik]
- **[Third party] tikoci/restraml** ([github.com/tikoci/restraml](https://github.com/tikoci/restraml),
  Unlicense) starts a CHR in QEMU daily, walks `/console/inspect` and publishes RAML, OpenAPI and
  raw inspect JSON per RouterOS version. The project itself states that it is limited to what
  inspect provides, and that all parameters are marked optional.

---

## 8. Permissions and secrets

**User groups and policies** [MikroTik: [cli-reference/user/group](https://manual.mikrotik.com/docs/cli-reference/user/group/)]

| Policy | Grants |
|---|---|
| local | login on the local console |
| telnet / ssh / web / winbox | login via the channel |
| ftp | FTP login; read, write and delete files |
| reboot | reboot |
| read | read the configuration |
| write | change the configuration except user management; does not grant `read` |
| policy | user management (together with write) |
| test | ping, traceroute, bandwidth-test, fetch, e-mail etc. |
| password | change own password |
| sniff | packet sniffer, torch |
| sensitive | view and change sensitive information |
| api | API access |
| rest-api | REST; also requires `api` |
| romon | RoMON |

- The default groups `read`, `write` and `full`: **`read` includes `sensitive` and `reboot`.**
  The manual recommends custom groups, e.g. `policy=read,api,rest-api`.

**Sensitive fields** [MikroTik: [list-of-menus-with-sensitive-parameters](https://manual.mikrotik.com/docs/getting-started/configuration-management/list-of-menus-with-sensitive-parameters/)]
- The manual lists the fields that are hidden: tunnel `ipsec-secret`, PPP passwords, WireGuard
  `private-key` and `preshared-key`, Wi-Fi `passphrase`, IPsec secrets, BGP/LDP `tcp-md5-key`, OSPF
  `auth-key`, `/radius secret`, `/user password`, SNMP v3 passwords, e-mail, SMS, TR-069, MQTT,
  container, disk and certificate passwords, `/ip/cloud` keys, `/system/swos/password` and others.
- **The manual contradicts itself** on how hidden fields appear without `sensitive`: the list page
  says the field is omitted (no parameter in the export, no column in `print`); the user page says
  `/export show-sensitive` shows `*****`. What API/REST `print` looks like is not described. [MikroTik]
- **[Forum] Known leaks:** a REST user without `sensitive` saw User Manager passwords
  ([169084](https://forum.mikrotik.com/t/rest-api-policy/169084)); the Back To Home WireGuard
  `private-key` was not marked sensitive and leaked under `hide-sensitive` in 7.21rc2, reported
  fixed in 7.21rc5/7.20.7, with an unconfirmed report that it was still present in 7.22.1
  ([267287](https://forum.mikrotik.com/t/critical-flaw-with-hide-sensitive-config-export/267287)).
- In v6 `/export` showed secrets by default; in v7 they are hidden. [MikroTik/Forum]

---

## 9. Changes and events — what a reader can follow

- **`listen`** (API) gives changes in real time per menu (§3). [Forum]: `/interface/listen` does not
  report deletion of dynamic interfaces; deeper paths gave no `.dead`.
  ([126522](https://forum.mikrotik.com/t/api-listening-interfaces-and-bridges-doesnt-report-deletions/126522))
- **`/system/history`** records changes from all sessions (CLI, GUI, API) with the fields `action`,
  `by`, `policy`, `time`, `trace`, `undo`, `redo`. It keeps the **last 100** and is **cleared on
  reboot**.
  [MikroTik: [cli-reference/system/history](https://manual.mikrotik.com/docs/cli-reference/system/history/)]
- **No documented serial number or timestamp for the last configuration change.** The export's
  header carries the time and version of the export, not of the change. [MikroTik]
- **Outgoing events:** SNMP traps (v1/v2c/v3); syslog over UDP, TCP or TLS (RFC 3164 or CEF, not
  RFC 5424); Traffic-Flow (NetFlow v1/v5/v9, IPFIX; only traffic the CPU sees); Netwatch.
  No built-in webhooks apart from CMR alerts; otherwise scripts with `/tool/fetch`.
  [MikroTik: [log](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/log/),
  [traffic-flow](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/traffic-flow/)]

---

## 10. Writing and safety nets

Source: [configuration-management](https://manual.mikrotik.com/docs/getting-started/configuration-management/) [MikroTik] unless stated otherwise.

- **No commit model** (§2). Changes via API, REST and CLI take effect immediately.
- **Safe Mode:** Ctrl+X or F4 in the CLI, a button in WinBox. Changes made while it is on are rolled
  back if the session disappears without Safe Mode being released. The manual says this applies
  "including changes from other sessions". At most 100 changes; beyond that Safe Mode is left
  without rollback. Only one session can hold it at a time.
  - Timeout: the current manual says "about 15 minutes"; the 7.24 manual said "TCP timeout is 9
    minutes".
  - **Not available via API or REST**; only the interactive terminal and WinBox. The manual does
    not mention API/REST; the forum confirms.
    [Forum: [55104](https://forum.mikrotik.com/t/safe-mode-api/55104),
    [98028](https://forum.mikrotik.com/t/feature-request-safe-mode-for-api/98028),
    [136626](https://forum.mikrotik.com/t/accessing-safe-mode-with-paramiko/136626)]
- **`/undo` and `/redo`** step backwards and forwards in `/system/history`. Global, last-in
  first-out, not per session. Whether they can be called via API/REST is not stated in the manual.
- **`/import`** stops at the first line that fails; the lines before it remain in effect. `dry-run`
  checks syntax only. Import adds and removes nothing.
  [MikroTik: [cli-reference/import](https://manual.mikrotik.com/docs/cli-reference/import/)]
- **`*.auto.rsc`** uploaded via FTP or SFTP is executed automatically; the result ends up in
  `*.auto.log`.
- **Scheduler** can run a script at a given time. `start-date`/`start-time` default to the moment
  the entry is added. [MikroTik: [cli-reference/system/scheduler](https://manual.mikrotik.com/docs/cli-reference/system/scheduler/)]
  [Third party]: several tools build a dead man's switch from this (a scheduled restore that is
  removed when the change is confirmed), and have hit the pitfall that the job runs immediately if
  the start time is not set explicitly. [github.com/AliKarami/MikroMCP/pull/137](https://github.com/AliKarami/MikroMCP/pull/137)

---

## 11. SNMP

**RouterOS** [MikroTik: [snmp](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/snmp/)]
- Disabled by default; UDP 161. The community `public` is readable from `::/0` when SNMP is enabled.
- v1, v2c, v3. v3: MD5, SHA1, SHA256/384/512 (SHA-2 from 7.25); DES, AES, AES256 (7.26rc).
  `denied-oids` per community from 7.25. Maximum message size 4 kB (from 7.20).
- **Writing only to a fixed set:** `sysName.0`; the script table `1.3.6.1.4.1.14988.1.1.8` (SET
  runs a script; a GET on `…1.1.18.1.1.2.<id>` runs a script and returns its output); reboot
  `1.3.6.1.4.1.14988.1.1.7.1.0`. Everything else is read-only.
- MIBs: MIB-2, IF-MIB, HOST-RESOURCES-MIB, IP-MIB, IP-FORWARD-MIB, IPV6-MIB, BRIDGE-MIB (partial;
  only one bridge), Q-BRIDGE-MIB (FDB and port VLAN), LLDP-MIB (`lldpRemTable`), from 7.25 also
  OSPF-MIB, VRRP, Netwatch and CAPsMAN. ENTITY-MIB is not listed.
- MIKROTIK-MIB (enterprise 14988) is published per version, e.g.
  [download.mikrotik.com/routeros/7.25.3/mikrotik.mib](https://download.mikrotik.com/routeros/7.25.3/mikrotik.mib).
- `print oid` in the CLI and `<field>.oid` in the API map menu fields to OIDs.

**SwOS:** see §15.

---

## 12. Other RouterOS channels

| Channel | What it is | Source |
|---|---|---|
| **WinBox** (8291) | Proprietary, undocumented protocol (ECSRP + AES128-CBC-SHA). The manual: "not an automation interface, and there is no headless mode". | [MikroTik: [winbox](https://manual.mikrotik.com/docs/management-tools/winbox/)] |
| **MAC-Telnet / MAC-WinBox** (UDP 20561) | Layer 2, not filtered by the IP firewall, password only. Default: only on the LAN list. For recovery. | [MikroTik: [mac-server](https://manual.mikrotik.com/docs/management-tools/mac-server/)] |
| **Telnet** (23) | CLI without encryption. Disabled in the default configuration from 7.26rc. | [MikroTik] |
| **FTP** (21) / **SFTP** (22) | File transfer: export, backup, `*.auto.rsc`. FTP disabled in the default configuration from 7.26rc. | [MikroTik] |
| **TR-069** | Separate package `tr069-client`, disabled by default. The router connects out to an ACS. TR-181 Issue 2 (2.15) plus MikroTik parameters; can run scripts, upgrade, upload configuration. | [MikroTik: [tr-069](https://manual.mikrotik.com/docs/management-tools/tr-069/)] |
| **The Dude** | Discontinued, "legacy". | [MikroTik: [dude](https://manual.mikrotik.com/docs/management-tools/dude/)] |
| **RoMON** | MAC-layer overlay (EtherType 0x88bf) without its own encryption; carries SSH and WinBox. For recovery. | [MikroTik: [romon](https://manual.mikrotik.com/docs/management-tools/romon/)] |
| **Back To Home** | WireGuard VPN via MikroTik's relay (7.12+). Remote access, not a management API. | [MikroTik: [back-to-home](https://manual.mikrotik.com/docs/network-management/cloud/back-to-home/)] |
| **CMR** | MikroTik's own central management platform, new in 7.26rc. The server requires the `cmr` package (arm, arm64, x86); the client is built in. TCP 54321 with TLS and pairing. Inventory, upgrades, alerts (log, script, webhook), `run-script` on many devices, topology, Wi-Fi/VLAN provisioning. The protocol is undocumented; the manual says the menus may change. | [MikroTik: [cmr](https://manual.mikrotik.com/docs/management-tools/cmr/)] |

---

## 13. Default services and device-mode

**`/ip/service` by default** [MikroTik: [services](https://manual.mikrotik.com/docs/system-information-and-utilities/services/)]

| Service | Port | Default |
|---|---|---|
| ftp | 21 | on (off in the default configuration from 7.26rc) |
| ssh | 22 | on |
| telnet | 23 | on (off in the default configuration from 7.26rc) |
| www | 80 | on |
| www-ssl | 443 | off |
| winbox | 8291 | on |
| api | 8728 | on |
| api-ssl | 8729 | on (but unusable for ordinary TLS clients without a certificate) |

- SNMP is off; MNDP (UDP 5678) and the MAC server are on. 7.24 renamed `address` to
  `available-from`.

**Device-mode** [MikroTik: [device-mode](https://manual.mikrotik.com/docs/system-information-and-utilities/device-mode/)]
- Modes `advanced` (formerly `enterprise`), `home`, `basic`, `rose`. Factory mode from 7.17:
  `advanced` on CCR and the 1100 series, `home` on home routers, `basic` otherwise. Devices made
  before 7.17 remain `advanced` through upgrades.
- Changing it requires a physical button press or a power cycle.
- Lockable features: bandwidth-test, container, email, fetch, hotspot, install-any-version, ipsec,
  l2tp, partitions, pptp, proxy, romon, routerboard, scheduler, smb, sniffer, socks, traffic-gen,
  zerotier. `home` disables, among others, scheduler and fetch.
- **API, REST, SSH and SNMP are not among what device-mode locks.**
- Readable with `/system/device-mode/print`.

---

## 14. Common read targets in RouterOS

| Target | Menu | Method |
|---|---|---|
| Version, CPU, memory, uptime | `/system/resource` | print. [Forum]: use `version` from here, not package index 0 |
| Hardware, firmware | `/system/routerboard` | print |
| Name | `/system/identity` | print |
| Packages | `/system/package` | print |
| Temperature, voltage | `/system/health` | print |
| Interfaces and counters | `/interface` | print (`stats`, `stats-detail`) |
| Ethernet link, SFP DDM | `/interface/ethernet/monitor` | `monitor … once`, otherwise it streams |
| Traffic rate | `/interface/monitor-traffic` | `once` |
| Addresses | `/ip/address`, `/ipv6/address` | print |
| ARP | `/ip/arp` | print |
| Routes | `/routing/route` (v7, all families), `/ip/route`, `/ipv6/route` | print. [Forum]: a full BGP table over the API took 35–150 s versus 1–2 s in the CLI ([111603](https://forum.mikrotik.com/t/bad-api-performance-on-ip-route-print/111603)); REST hits the 60 s limit |
| Bridge: MAC table, VLAN | `/interface/bridge/host`, `/interface/bridge/vlan` | print |
| Neighbours (MNDP, CDP, LLDP) | `/ip/neighbor`, `/ip/neighbor/lldp` | print |
| BGP state | `/routing/bgp/session` (read-only; the `E` flag = established) | print. `prefix-count` is updated periodically |
| OSPF neighbours | `/routing/ospf/neighbor` | print |
| Log | `/log` | print |
| Change history | `/system/history` | print |
| Device-mode | `/system/device-mode` | print |

Sources: [ip/neighbor](https://manual.mikrotik.com/docs/cli-reference/ip/neighbor/),
[routing/route](https://manual.mikrotik.com/docs/cli-reference/routing/route/),
[bgp/peering-sessions](https://manual.mikrotik.com/docs/user-guides/routing-and-networking-protocols/unicast/bgp/peering-sessions/),
[interface/ethernet/monitor](https://manual.mikrotik.com/docs/cli-reference/interface/ethernet/monitor/) [MikroTik].

---

## 15. SwOS and SwOS Lite

**What MikroTik itself says** [MikroTik: [bridging-and-switching/swos](https://manual.mikrotik.com/docs/bridging-and-switching/swos/)]
- "SwOS is configured exclusively through a standard web browser (HTTP) over IPv4. It does not
  support CLI… SSH, API access, WinBox, or other alternative management protocols." No HTTPS,
  no IPv6.
- SNMP v1 and v2c, read-only (Get, GetNext, GetBulk), no traps. MIBs: IF-MIB, SNMPv2-MIB,
  BRIDGE-MIB, and MIKROTIK-MIB for health, PoE and SFP.
- No LLDP, only MNDP.

**Hardware**
- **CRS3xx** can dual-boot: `/system/routerboard/settings set boot-os=swos` (requires device-mode
  `routerboard=yes`). RouterOS also has `/system/swos` (identity, IP, allow-from). [MikroTik]
- **CSS326, CSS318, CSS106** run full SwOS. **CSS610** (all variants) and GPEN21 run SwOS Lite,
  without dual boot. [MikroTik]
- The model prefix does not reliably indicate which platform is running. [Third party]

**Versions**
- SwOS 2.18 (2025-07-03), 2.19 (around September 2026), 2.20rc3 offered in the update menu.
  SwOS Lite 2.20 (2025-06-06). No official changelog page for SwOS. [Forum:
  [262443](https://forum.mikrotik.com/t/262443), [271818](https://forum.mikrotik.com/t/271818),
  [273391](https://forum.mikrotik.com/t/273391), [184086](https://forum.mikrotik.com/t/184086)]
- No statement from MikroTik on the future of SwOS was found.

**The web interface's data endpoints** — reverse engineering only [Third party:
[github.com/lanrat/python-mikrotik-swos](https://github.com/lanrat/python-mikrotik-swos), in particular
`SWOS_API.md`, `swos/swos_map.py`, `webui_reference/`]
- HTTP Digest authentication.
- Endpoints (full SwOS): `sys.b`, `link.b`, `poe.b`, `sfp.b`, `lacp.b`, `fwd.b`, `vlan.b`,
  `rstp.b`, `host.b`, `!dhost.b`, `!igmp.b`, `acl.b`, `snmp.b`, `stats.b`, `fan.b`, `!pwd.b`, and
  `backup.swb` (binary backup). Actions: `/reboot`, `/reset`, `/resetstats`, `/resethist`,
  `/upgrade`. SwOS Lite has `!stats.b` and `!aclstats.b`, not `fan.b`.
- Format: a JavaScript-like object with unquoted keys, e.g.
  `{i01:0x03ff,i0a:['506f727431','506f727432']}`. Numbers in hex (`0x…`), strings as hex-encoded
  ASCII in single quotes, ports as bit masks (bit 0 = port 1), IPv4 as little-endian u32
  (`192.168.88.1` = `0x0158a8c0`).
- **Full SwOS uses descriptive keys** (`id`, `ver`, `brd`, `upt`, `mac`, `ip`, …), **SwOS Lite
  uses hex keys** (`i01`, `i0a`, …). The difference is used to tell them apart.
- Writing: POST to the same `.b` endpoint with the writable fields, `Content-Type: text/plain`.
  The change takes effect and is saved immediately. Field names and writability can be read from
  the web UI's `engine.js`.
- The backup file `.swb` is binary and model- and version-specific.
- [Third party] Unimus fetches SwOS backups with `wget … http://<switch>/backup.swb`.
  [blog.unimus.net](https://blog.unimus.net/automating-mikrotik-swos-with-unimus-a-how-to-guide/)

---

## 16. Versions (2026-12-11)

| Branch | Version | Source |
|---|---|---|
| v7 stable | 7.25.3 | [upgrade.mikrotik.com/routeros/NEWESTa7.stable](https://upgrade.mikrotik.com/routeros/NEWESTa7.stable) |
| v7 long-term | 7.24.8 | `…/NEWESTa7.long-term` |
| v7 testing | 7.26rc2 | `…/NEWESTa7.testing` |
| v6 | 6.49.24 | [mikrotik.com/download/changelogs](https://mikrotik.com/download/changelogs) |

**Differences v6 → v7 relevant to reading** [MikroTik: [upgrading-to-v7](https://manual.mikrotik.com/docs/getting-started/upgrading-to-v7)]
- REST exists only in v7.
- BGP: v6 `/routing/bgp/instance` + `peer`; v7 `instance`/`template`/`connection`/`session`.
- `/routing/route` exists only in v7; routing rules moved from `/ip/route/rule` to `/routing/rule`.
- Wireless: v6 `/interface/wireless`; newer hardware `/interface/wifi`.
- `/export` showed secrets by default in v6, hides them in v7.
- `:serialize` from 7.13; the API's `.json` from 7.26rc.
- API login in plain text from 6.43.

---

## 17. Character encoding

- The manual only says that an API word is "length followed by that many bytes"; the character
  encoding is not defined. [MikroTik]
- [Forum] API words are raw bytes without conversion. WinBox 3 writes the Windows code page
  (cp1250/1252 depending on locale), WinBox 4 assumes UTF-8; older text can therefore come out
  mixed. MikroTik has stated that the console and API are ASCII. Client libraries have failed on
  non-ASCII in comments.
  ([96541](https://forum.mikrotik.com/t/api-encoding/96541))

---

## 18. Sources

**[MikroTik]**
- API: https://manual.mikrotik.com/docs/developer-guides/api/
- REST API: https://manual.mikrotik.com/docs/developer-guides/rest-api/
- Scripting: https://manual.mikrotik.com/docs/developer-guides/scripting/
- Console inspect: https://manual.mikrotik.com/docs/developer-guides/scripting/console-inspect/ and https://manual.mikrotik.com/docs/cli-reference/console/inspect/
- Configuration Management: https://manual.mikrotik.com/docs/getting-started/configuration-management/
- Sensitive parameters: https://manual.mikrotik.com/docs/getting-started/configuration-management/list-of-menus-with-sensitive-parameters/
- Upgrading to v7: https://manual.mikrotik.com/docs/getting-started/upgrading-to-v7
- SSH: https://manual.mikrotik.com/docs/management-tools/ssh/ and https://manual.mikrotik.com/docs/cli-reference/ip/ssh/
- Console (login suffixes): https://manual.mikrotik.com/docs/management-tools/console/
- WinBox: https://manual.mikrotik.com/docs/management-tools/winbox/
- MAC server: https://manual.mikrotik.com/docs/management-tools/mac-server/
- TR-069: https://manual.mikrotik.com/docs/management-tools/tr-069/
- The Dude: https://manual.mikrotik.com/docs/management-tools/dude/
- RoMON: https://manual.mikrotik.com/docs/management-tools/romon/
- CMR: https://manual.mikrotik.com/docs/management-tools/cmr/
- Back To Home: https://manual.mikrotik.com/docs/network-management/cloud/back-to-home/
- Services: https://manual.mikrotik.com/docs/system-information-and-utilities/services/
- Device-mode: https://manual.mikrotik.com/docs/system-information-and-utilities/device-mode/
- SNMP: https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/snmp/
- Log: https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/log/
- Traffic-Flow: https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/traffic-flow/
- User groups: https://manual.mikrotik.com/docs/cli-reference/user/group/
- User: https://manual.mikrotik.com/docs/authentication-authorization-accounting/user/
- System history: https://manual.mikrotik.com/docs/cli-reference/system/history/
- Scheduler: https://manual.mikrotik.com/docs/cli-reference/system/scheduler/
- Import: https://manual.mikrotik.com/docs/cli-reference/import/
- IP neighbor: https://manual.mikrotik.com/docs/cli-reference/ip/neighbor/
- Routing route: https://manual.mikrotik.com/docs/cli-reference/routing/route/
- BGP peering sessions: https://manual.mikrotik.com/docs/user-guides/routing-and-networking-protocols/unicast/bgp/peering-sessions/
- Ethernet monitor: https://manual.mikrotik.com/docs/cli-reference/interface/ethernet/monitor/
- SwOS: https://manual.mikrotik.com/docs/bridging-and-switching/swos/
- Manual index: https://manual.mikrotik.com/llms.txt
- Versions: https://upgrade.mikrotik.com/routeros/NEWESTa7.stable, https://mikrotik.com/download/changelogs
- MIKROTIK-MIB: https://download.mikrotik.com/routeros/7.25.3/mikrotik.mib
- REST introduced, 7.1beta4: https://forum.mikrotik.com/t/v7-1beta4-development-is-released/146644

**[Forum]**
- NETCONF/YANG: https://forum.mikrotik.com/t/netconf-yang/102346
- MikroTik on its own controller: https://forum.mikrotik.com/t/158354, https://forum.mikrotik.com/t/178791
- Export over API: https://forum.mikrotik.com/t/export-configuration-via-api/79409, https://forum.mikrotik.com/t/api-bug-report-export-command/47531, https://forum.mikrotik.com/t/export-over-api-differs-from-export-over-terminal/143170
- `/execute` output: https://forum.mikrotik.com/t/execute-output-to-console-or-any-other-method/181070
- Export line wrapping: https://forum.mikrotik.com/t/export-without-line-wrap/50156
- `:serialize` number conversion: https://forum.mikrotik.com/t/bug-report-incorrect-conversion-of-numeric-strings-to-json-in-routeros/178959
- Sensitive via REST: https://forum.mikrotik.com/t/rest-api-policy/169084
- hide-sensitive leak: https://forum.mikrotik.com/t/critical-flaw-with-hide-sensitive-config-export/267287
- Safe Mode and API: https://forum.mikrotik.com/t/safe-mode-api/55104, https://forum.mikrotik.com/t/feature-request-safe-mode-for-api/98028, https://forum.mikrotik.com/t/accessing-safe-mode-with-paramiko/136626
- `listen` and deletion: https://forum.mikrotik.com/t/api-listening-interfaces-and-bridges-doesnt-report-deletions/126522
- Route printing over API: https://forum.mikrotik.com/t/bad-api-performance-on-ip-route-print/111603
- API character encoding: https://forum.mikrotik.com/t/api-encoding/96541
- SSH KEX: https://forum.mikrotik.com/t/ssh-server-support-diffie-hellman-group14-sha256-per-rfc-9142-will-improve-compatibility-with-ssh-clients/162211
- SwOS versions: https://forum.mikrotik.com/t/262443, https://forum.mikrotik.com/t/271818, https://forum.mikrotik.com/t/273391, https://forum.mikrotik.com/t/184086
- SwOS without API: https://forum.mikrotik.com/t/swos-api/94068, https://forum.mikrotik.com/t/switchos-cli/118612

**[Third party]**
- SwOS HTTP interface: https://github.com/lanrat/python-mikrotik-swos
- SwOS backup with Unimus: https://blog.unimus.net/automating-mikrotik-swos-with-unimus-a-how-to-guide/
- Schema from `/console/inspect`: https://github.com/tikoci/restraml
- Scheduler as dead man's switch: https://github.com/AliKarami/MikroMCP/pull/137
- SSH hardening/ssh-audit: https://www.lisenet.com/2024/ssh-hardening-on-mikrotik-l009uigs-2haxd/

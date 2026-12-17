# mikrotik-gate — specification

`mikrotik-gate` is a Rust library that reads configuration and state from MikroTik RouterOS
devices, v6 and v7, through a policy the consuming program cannot get around, and grows towards
doing everything an operator does on the device: status, diagnostics, actions and writing
([COMMANDS.md](COMMANDS.md), [WRITE.md](WRITE.md)). The connection
lives in a small module below the consumer. The consumer states, in its own source, which parts
of the device it may read, and hands that policy to the session when it opens it. The crate builds
every command itself from a typed request, refuses anything the policy does not allow, refuses
outright a floor of menus no filter can open, offers one deliberate way out — the open policy —, and takes the device's secrets out of what it
returns. It returns RouterOS records as the device gives them, with no model layer on top. The
first release reads over SSH: of the channels MikroTik documents for automation, it is the one
that does not send the password in clear and needs no certificate on the device [MI §5, §13].
Writing was out of scope for the first release; section 12.4 gives the reasons, and
[WRITE.md](WRITE.md) the write path.

## 1. About this document

**What this document is.** The direction and the frame for the crate: why it exists, what it is,
what it is not, and the background that decides it. It is not the design of the code. How
something is built — types, modules, function names, algorithms, file layout, the tests for a
given function — is the developer's to decide, and belongs in `DEVELOPMENT.md`. Where this
document leaves a choice to the developer, it says so in one line and states the requirement the
choice must meet.

**The policy has its own document.** [FILTER.md](FILTER.md) holds the policy model, the
floor, the list of sensitive fields and the rationale. Section 7 here is a summary of it.

**Facts about RouterOS come from the two surveys** in this directory, and are cited by section
rather than repeated:

| Short form | Document |
|---|---|
| **MI §n** | [SURVEY-management-interfaces.md](SURVEY-management-interfaces.md), section n |
| **DP §n** | [SURVEY-routeros-data-points.md](SURVEY-routeros-data-points.md), section n |

The sources behind each fact, and how strong they are (MikroTik's manual, forum, third party,
inferred), are given in the surveys. Where this specification needs something the surveys do not
establish, it is written as a requirement on the implementation to establish it on real devices
("must establish"), not as a fact.

**Menu paths** are written in one form throughout: with slashes, as in `/ip/address` and
`/system/identity`. This is a spelling for the reader, not a claim about the command line. How each
version's command line is given a path — with spaces, with slashes, or either — the implementation
must establish on v6 and v7.

**Terms used throughout:**

| Term | Meaning here |
|---|---|
| **menu** | A RouterOS command path such as `/ip/address` — the unit RouterOS organises its configuration and state in |
| **request** | What the consumer asks for: one menu and one operation the catalogue gives it, both typed values from the crate's catalogue, with a checked target where the operation has one |
| **record** | One item the device returns from a menu: an ordered set of named fields with values |
| **reply** | The outcome of one request: the records, the explicit fact that the menu is absent on this device, or, for an action, what the device did (COMMANDS §2) |
| **catalogue** | The crate's own list of the menus it knows, each one classified, with the operations each has |
| **operation** | What a request does with a menu: listing, a status operation, a diagnostic, an action, or a change (COMMANDS §1); each has a class |
| **class** | Of an operation: what it does to the device — reads only, sends or receives traffic, changes state, or takes the device away (COMMANDS §2). Not the same as the classification of a menu (floor or allowable, secret-bearing or not; FILTER §5) |
| **target** | A checked value from the consumer in a place the catalogue defines for an operation: a name, an address, a MAC address, a URL, a record's identity (section 6.1) |
| **policy** | The consumer's statement of what it may do: its access level, the menus and operations it allows, what it selects, and where it may see secrets |
| **floor** | What the crate refuses under every filter: menus, operations, arguments and channels (FILTER §4), and for writing its own floor (WRITE.md §10.3) |
| **filter** | A policy the consumer builds: it allows what it names, and refuses the rest |
| **open policy** | `all_free`: the one way out, chosen on purpose; it allows everything the catalogue offers at its access level, redacts no field, and does not hold the consumer's hand |
| **named filter** | A filter offered by name for a group: configuration, status, diagnostics, actions, writing (COMMANDS §7) |
| **writing level** | The access level that allows actions and writes, beside read-only (FILTER §1) |
| **redaction** | Replacing a secret field's value with a marker before the record leaves the crate |
| **session** | The crate's dealings with one device under one policy, from open to close |
| **transport** | The layer that carries commands to the device and output back; SSH in 0.1.0 |

## 2. Purpose and principle

### 2.1 The problem

A program that can reach network equipment can also harm it. The usual arrangement lets the
application that holds the intent also hold the connection. Then whatever goes wrong in that
application — a bug, a new caller, input that got further than it should, an operator in a
hurry — is pointed at live equipment.

Reading is not harmless either. A device's configuration holds its secrets: user passwords,
tunnel and VPN keys, RADIUS secrets, Wi-Fi passphrases [MI §8]. A program that only meant to list
interfaces can, through the same connection, read all of them, and they end up in a log, an
inventory or a backup.

### 2.2 The principle

The connection belongs in a small module that does nothing but speak to the device, and that
carries a policy for what may pass. The consumer hardcodes the policy it wants and hands it to
the session. From then on, no request the consumer's code can construct reaches the device unless
the policy already allowed it — not through a bug, not through a caller nobody anticipated, not
through input that got too far. The protection sits below the thing that might be wrong.

**The policy is the product.** Everything else in the crate exists to make it hold.

### 2.3 What follows from the principle

- **Default-deny.** A session cannot be opened without a policy, and an empty policy reads
  nothing. What is not expressly allowed is refused.
- **An absolute floor for every filter.** Some menus are refused under every filter. A filter can
  only narrow what it may do inside the floor, never open it.
- **One deliberate way out.** The open policy, `all_free`, allows every catalogued menu and shows
  secrets; the consumer has it only by naming it ([FILTER.md](FILTER.md) §7 gives the decision and
  its reasons).
- **No free text to the device.** The consumer never writes a command. It chooses a menu and an
  operation from the crate's catalogue, as typed values, and the crate builds the command
  itself. There is no lower-level path around the policy.
- **Fail-closed.** Device output the crate cannot read with certainty is an error, never a partial
  or guessed result, within the limits of the output forms it reads (`docs/API.md`, "What the
  parser reads").
- **Reads are gated, and secrets are redacted.** Every read goes through the policy. The device's
  secrets are taken out of every reply before it reaches the consumer, unless the policy says
  otherwise for that menu.
- **No model layer.** The crate returns what the device says, as the device structures it. What it
  means is the consumer's business.
- **Small enough to reason about.** No connection pooling, no retry, no scheduler, no inventory.
  A session deals with one device.

### 2.4 The thought behind the choices: safe defaults the consumer can override

Better safe than sorry. Wherever the crate chooses for the consumer, it chooses the safe value,
and the consumer can choose another:

- **The default is the safe one.** A filter, not the open policy; secrets redacted; a small count
  and a short duration for an operation that sends or waits; a time limit on every request and on
  the session.
- **Every value has an upper bound the crate keeps.** A value outside its range is refused when it
  is made, never clamped, so the consumer sees at once what it asked for and did not get.
- **The consumer overrides, on purpose, in its own code.** Within the bounds it names another
  count, duration or time limit; beyond the filters it names the open policy, `all_free`, which
  lifts them and leaves the risk to the consumer (FILTER §7). The crate never widens anything on
  its own, and never quietly narrows what the consumer chose.

Each choice in this specification, in [FILTER.md](FILTER.md), [COMMANDS.md](COMMANDS.md) and
[WRITE.md](WRITE.md) follows this thought.

## 3. Scope

### 3.1 In scope

- MikroTik RouterOS v6 and v7, on routers and on CRS switches running RouterOS (section 4).
- Reading: configuration and state, menu by menu, through the policy; and, as set out in
  COMMANDS.md and WRITE.md, status, diagnostics, actions and writing.
- One transport, SSH, for real devices (section 5).
- Host-key verification, with an enrollment path that takes no credential (section 5.4).
- Redaction of device secrets in every reply, error and log event (section 8).
- An example program that reads the five data points of the first release (section 11).

### 3.2 Out of scope for 0.1.0

This section records the first release. What has come since is named at its end.

- **Writing to the device.** Section 12.4 explains why reading comes first, and what a write path
  would have to satisfy.
- **Any transport other than SSH.** The binary API is named as a later transport (section 5.8).
- **Read operations other than listing a menu's records** — monitoring, statistics, export
  (section 12; statistics and monitoring have since come, sections 6.3 and 12.2).
- **Menus beyond those section 11.2 names**: the menus of the five data points, the four read
  beside them, and the three catalogued outside them; section 11.2.1 names those added since. The
  long-term direction is to read everything (section 12.1).

What is out of scope altogether is listed in section 13. What came after 0.1.0, and the direction
from here, is in sections 6.9, 11.2.1 and 12, in [WRITE.md](WRITE.md) for writing, and in
[COMMANDS.md](COMMANDS.md) for status, diagnostics and actions.

## 4. The devices

### 4.1 What RouterOS offers, and what it does not

RouterOS has no NETCONF, no YANG model, no gNMI or OpenConfig, and no streaming telemetry [MI §2].
It has no official machine-readable model or schema of its configuration [MI §2, §7]. What it
offers for automation is its own binary API, a REST interface in v7, the SSH command line, and
SNMP [MI §1].

The configuration is organised in menus. A menu holds records, and a record holds named fields.
For the menus of the first release, the paths are the same in v6 and v7 [DP §0]. That does not hold
for RouterOS as a whole: some menus exist only in one version or moved between them, BGP and
routing rules among them [MI §16]. A catalogue entry may therefore differ per version. Some menus
hold many records (`/interface`), some hold exactly one (`/system/identity`) [MI §4, DP §1].

### 4.2 What is not RouterOS

SwOS and SwOS Lite run on MikroTik's CSS switches, and on CRS3xx when booted into SwOS. They have
no command line, no SSH and no API [MI §15]. They are not a target. A CRS3xx booted into SwOS is
not reachable by this crate.

### 4.3 Versions

The survey records 6.49.24 as the newest v6 release, and 7.25.3 stable, 7.24.8 long-term and
7.26rc2 testing for v7 [MI §16].

The crate refuses no RouterOS version. The acceptance criteria (section 11.4) are run on at least
one v6 device on the 6.49 line and one v7 device on a stable or long-term release. Older v6 and v7
releases answer through the same rules as every other device: what the implementation has not
established for a version's output is read strictly, and fails closed.

### 4.4 Differences between v6 and v7 that matter to a reader

The crate surfaces these differences; it does not hide them. A consumer that reads both versions
sees what each device says.

| Area | Difference | Source |
|---|---|---|
| IPv6 | A separate package in v6, often disabled; without it the `/ipv6` menus do not exist. Built in on v7, where it can be disabled | DP §6 |
| Model | `/system/routerboard` does not exist on CHR and x86 in v7; on a v6 CHR it holds only `routerboard: no`. `/system/resource` `board-name` is the alternative | DP §2 |
| Model string | Not consistent between identical units; on hAP, `board-name` is the marketing name | DP §2 |
| Loopback and VRF | `lo` and VRF interfaces are visible from 7.14; v6 has neither | DP §3, §7 |
| Bonding | v7 adds fields and transmit hash policies to `/interface/bonding`; member ports are still named `slaves` | DP §5, §7 |
| Renamed fields | `factory-firmware` became `minimum-firmware`, and `factory-software` became `minimum-version`, in 7.24 | DP §2, §7 |
| Default identity | `MikroTik` in v6; based on the board name from 7.23 | DP §1, §7 |
| Export | v6 shows secrets in `/export` by default; v7 hides them | MI §8, §16 |
| SSH commands | From 7.25, multi-line commands sent over SSH are executed too | MI §5 |
| JSON from the CLI | `:serialize` exists from 7.13 | MI §6 |
| REST | Exists only in v7 | MI §4, §16 |

### 4.5 The device account

The crate logs in as a RouterOS user, and the device enforces that user's group policies as a
second boundary under the crate's own [MI §8]. The policies `ssh` (login over SSH) and `read`
(read the configuration) describe what the crate does when it reads [MI §8]; the implementation
must establish on v6 and v7 that an account with only these two reads every menu in the
catalogue. Diagnostics, actions and writing need more of the device account — `test` for `ping`
and `traceroute`, `sniff` for `torch` [MI §8], `reboot`, `write` — and COMMANDS §2 and WRITE.md §9
name what each needs. The default
group `read` also carries `sensitive` and `reboot` [MI §8]; MikroTik's manual recommends custom
groups [MI §8].

The crate does not depend on the device account being narrow. Its policy and redaction hold
whatever the account may do. But a narrow account is the operator's own wall, and the crate's
documentation must say so.

## 5. The transport

### 5.1 Why SSH for 0.1.0

| Channel | Why it is or is not the transport for 0.1.0 | Source |
|---|---|---|
| **SSH, port 22** | Encrypted, enabled by default, and needs no certificate on the device: the device has its own host key. Reaches every menu the console reaches | MI §1, §5, §13 |
| **API, port 8728** | Enabled by default, but the login sends the password in clear text (from 6.43 on) | MI §3, §13, DP §7 |
| **API-SSL, port 8729** | Enabled by default, but without a certificate it offers only anonymous ciphers that ordinary TLS clients reject. A certificate would have to be installed on every device | MI §3, §13 |
| **REST** | Exists only in v7. HTTPS needs a certificate and is off by default; over plain HTTP the password goes with every request | MI §4, §13 |
| **SNMP** | Off by default, and covers only selected MIBs, not the configuration | MI §11 |

SSH is the documented automation channel that works against an unmodified v6 or v7 device without
sending the password in clear and without a certificate on the device. That decides it for 0.1.0.

### 5.2 What SSH costs, and what must be established

SSH carries the command line, and the command line is made for people. MikroTik documents no CLI
output as a stable machine format [MI §5]. The crate therefore takes on the parsing of device
output, and section 6.4 sets the requirements for it.

Properties of the RouterOS SSH server the crate must live with [MI §5]:

- A command can be run without an interactive session. The server provides no pseudo-terminal
  for it.
- From 7.25, multi-line commands are executed too.
- The terminal is controlled through suffixes on the user name — width, colours,
  auto-detection.
- SSH commands are logged in `/system/history` with a trace naming the user and the source
  address. The implementation must establish whether reads appear there.

What the surveys do not say, the implementation must establish on v6 and v7:

- whether several commands can be run over one SSH connection;
- whether a command's exit status is reported, and what it means;
- what the device writes to standard output and what to standard error;
- how a device error — a refused command, an unknown path, a missing permission — is signalled.

If only one command per connection works, a session may open a connection per request. Each such
connection checks the host key against the same pin (section 5.4). The policy and the session's
semantics stay the same; only the number of connections changes.

The same port also serves SFTP [MI §1, §12]. The crate never opens file transfer (FILTER §4.4).

### 5.3 The transport abstraction

Everything above the wire is written against a transport abstraction, never against a particular
SSH library. Requirements:

- **One transport in 0.1.0: real SSH**, behind a cargo feature, so the crate and its tests build
  without the SSH library. The crate ships no mock, fake device or test mode: nothing that is not
  used in production.
- **The policy, the request building, the parsing and the redaction live above the transport.**
  A transport carries a command the crate built and returns what the device wrote. It never sees
  the consumer's request, and it cannot widen what the policy allowed.
- **A later transport fits under the same abstraction** — the binary API is the one named
  (section 5.8). The consumer's requests, the policy and the shape of a reply do not change with
  the transport. What may differ between transports is stated where it differs.
- **The policy is asked before the transport is touched.** A command for a menu exists only once
  the policy has allowed the request, so "a refused request sends nothing" holds by construction,
  and is shown by testing the policy alone.

How the abstraction is shaped is the developer's choice; the requirement is that the policy and
the redaction cannot be bypassed by choosing or writing a transport.

### 5.4 Host-key trust

A session authenticates, which means it sends the device password. It must know who it is sending
it to.

- **A connection that authenticates requires a pinned host key.** The consumer supplies the key it
  expects. A connection without one is refused before anything is sent.
- **The pin is the fingerprint, and may carry the key type.** A RouterOS device presents one SSH
  host key, of the type it is configured with: new installations have an Ed25519 key, upgraded
  ones keep their RSA key [MI §5]. With a type in the pin, negotiation is restricted to that type;
  without one, the fingerprint alone is compared. The typed form is the one to store; a bare
  fingerprint is accepted for stores that hold only that. The session's facts report the key the
  device presented, with its type.
- **A different key is a failure**, never a silent acceptance. The error carries the fingerprint
  the device presented, so the consumer does not need to connect again to see it.
- **No trust on first use.** The crate never pins a key by itself.
- **Enrollment without a credential.** A device presents its host key during the key exchange,
  before authentication. The crate offers a way to connect, read the key's type and fingerprint,
  and disconnect without authenticating. That path takes no credential and no read policy, only
  the SSH algorithm policy, so no password can leak from it and nothing is read. It pins nothing:
  the step from "observed" to "approved" belongs to the consumer, and should involve a person.

The crate must accept the host-key types the RouterOS SSH server offers [MI §5]. The
fingerprint format is the developer's choice; the requirement is that it is the form an operator
sees in common SSH clients. MikroTik's manual documents a read-only `host-key-fingerprint` in
`/ip/ssh/print` from RouterOS 7.25 on ([`/ip ssh`](https://manual.mikrotik.com/docs/cli-reference/ip/ssh/)), without stating the
value's form, and documents no place that shows the fingerprint on earlier versions. The
implementation must establish on real devices how that value compares with the fingerprint the
crate reports, and where an operator reads the device's own fingerprint before 7.25, so an
operator can compare the observed key with the device's own.

### 5.5 Authentication

- **Password authentication.** The password is taken only as a secret type from the `krypto`
  crate, never as a plain string. The crate holds it in that type until the moment of
  authentication, and wipes every copy it makes itself. Copies held inside the SSH library are
  outside the crate's reach; that is a documented limit.
- **SSH key authentication is out of scope for 0.1.0.** Under the default RouterOS setting, a user
  with an SSH key installed on the device is refused password login [MI §5]. The account the
  crate uses must therefore be one without a key, and the crate's documentation must say so.
- **The user name is validated.** RouterOS reads suffixes on the user name as terminal controls
  [MI §5]. A user name the consumer supplies must not carry them: the crate refuses a user name
  that contains the suffix separator (`+` in the manual's example, MI §5) or a control character.
  If the crate needs terminal controls, it adds them itself.
- **The host and port are validated** before use, and refused if they hold control characters.

### 5.6 SSH algorithms

The RouterOS SSH server offers a range of host-key types and ciphers, changed by its
`strong-crypto` setting, which is off by default; with it on, `ssh-rsa` signatures (SHA-1) are
blocked [MI §5]. Key exchange and MACs are not in the manual; third-party sources give some
[MI §5].

- The crate must reach devices with `strong-crypto` both off and on.
- The implementation must establish, on real v6 and v7 devices, which key exchanges, ciphers,
  MACs and host-key signature algorithms are offered.
- **The default set is the defaults of the SSH library the crate uses, without `ssh-rsa`
  (SHA-1) host-key signatures**: the modern policy. An algorithm outside that set — a key
  exchange, cipher, MAC or host-key signature algorithm — is allowed only as an explicit choice
  by the consumer **per device**, never global. What the policy allows is visible in the
  session's facts and in the log; the algorithms the connection actually negotiated are not
  reported. A legacy policy is that choice made once: the SHA-1 key exchanges and MACs, CBC ciphers
  and `ssh-rsa` signatures, which RouterOS v6 devices commonly need. The null cipher is never
  accepted.
- **An upgraded device that keeps an RSA host key** [MI §5] is reached under the modern policy
  when it signs with SHA-2, and only through the explicit choice if its key can be used only
  with `ssh-rsa` signatures. The implementation must establish which RSA signature algorithms
  v6 and v7 offer. The first acceptance criterion (section 11.4) may need the choice on such a
  device.
- When negotiation fails, the error says what the device offered. A device that offers no host
  key of the pinned type is a host-key change, not a missing algorithm: the error says so, and
  does not point to the legacy policy.

### 5.7 The session

- **A session is opened with a policy.** The policy is a required part of opening a session; an
  empty policy denies everything. It is fixed for the life of the session and cannot be widened or
  replaced.
- **One session, one device.** No pooling, no retry, no reconnect, no keepalive. A session lives
  for one task; the next task opens a new one. Whether a session holds one connection or opens one
  per request follows from section 5.2.
- **The version is read at open.** After the host key is verified and the login succeeds, and
  before any request, the crate reads `/system/resource` [DP §2, MI §14] with one fixed command
  that must work identically on v6 and v7; the implementation must establish which. Of that read,
  the `version` field is kept, as a fact of the session, as the device wrote it, channel
  included [DP §2], and `architecture-name`, which tells a platform whose output differs (section
  6.2). The rest is discarded: none of its values is returned or logged; a failed
  version read carries only the masked shape of the output, or the console's recognised error
  line (section 9.2). When it reads, this is the one read the crate makes that the consumer did not
  request; a write makes its own reads as part of the change the policy judged (WRITE.md §6, §9,
  §11). It
  is needed because the commands the crate builds may differ between versions (sections 6.2,
  6.3). If
  it fails, the session does not open. If it succeeds and the major version or the platform cannot
  be told from what the device wrote, the session opens with it unknown, and a menu whose entry
  depends on it is not sent (section 6.2).
- **A read that is cancelled leaves no channel the next command can meet.** Its channel is closed
  before the next command's is opened, so a late answer is never read as the next command's; a
  channel whose opening the device had not yet confirmed cannot be closed, and stays, unread,
  until the connection ends (`docs/API.md`, «Known limits»).
- **Time limits are the consumer's to set**, and are real: for connecting, for each request, and
  for the session as a whole, with an absolute ceiling. A value outside a sane range is refused,
  not clamped. When the session's lifetime runs out, it says so with an error distinct from a
  network failure. How the limits are expressed is the developer's choice.
- **Requests are answered in order**, and a reply never carries output that belongs to another
  request.
- **Closing** ends the connection. It returns no device text.

### 5.8 The binary API as a later transport

The API exists in v6 and v7 and gives structured key/value replies, with typed error categories
and an optional JSON form from 7.26rc [MI §3]. It removes the need to parse human-oriented
output. It is the named candidate for a second transport, under the same abstraction.

Two constraints apply when it is built:

- **Only over TLS.** The API on port 8728 sends the password in clear text [MI §3], and the crate
  will not offer it. API-SSL on 8729 needs a certificate on every device [MI §3, §13]; that cost
  falls on the operator, and the crate's documentation must state it. The certificate must be
  verified, with the same no-trust-on-first-use rule as the SSH
  host key.
- **The same records.** A reply over the API has the same shape as a reply over SSH, so a consumer
  can change transport without changing anything else. Where the two give different values for
  the same field — the survey records one such case for export over the API on 6.47 [MI §6] — the
  crate surfaces the difference and does not hide it.

## 6. Requests and replies

### 6.1 Typed requests

The consumer never sends text to the device. A request is made of two typed values from the
crate's catalogue:

- **a menu**, and
- **an operation** the catalogue gives the menu: listing every record with every field, which
  every configuration menu has but `/system/backup`; for the menus the catalogue names,
  statistics (section 6.3) and monitoring (section 12.2); and the status operations, diagnostics
  and actions of [COMMANDS.md](COMMANDS.md). A command such as `ping` or `reboot` is a catalogue
  entry of its own, whose only operations are its command (section 6.2).

The crate builds the command from these values alone. A consumer cannot name a menu the catalogue
lacks, an operation the catalogue does not give the menu, or an argument of any kind: the request
type cannot express them. How the values are typed is the developer's choice; the requirement is
that this holds by construction, not by a check at run time.

**The exceptions: checked values in the places the catalogue defines.** A request carries a value
from the consumer only where the catalogue gives the operation a place for one, one value per
place, and never as text the crate copies without checking:

- **A target**: what an operation acts on — an interface or a bond to monitor (section 12.2); an
  address, an address range, a MAC address or a URL for a diagnostic (COMMANDS §2); a record's
  identity for a change (WRITE.md §6). An operation may have more than one place (`wol` takes a
  MAC address and an interface).
- **A bound**: a count or a duration, a number the consumer chooses within the crate's range
  (COMMANDS §2). It is a number, checked when it is made; it carries no text.
- **A field value of a change**, held to the form of WRITE.md §7.2.

A target is held to these rules:

- **The value is a type of its own, checked when it is made.** It holds only the characters
  `A–Z a–z 0–9`, the space and `- _ . , : / @ + =`, and is not empty; anything else is refused
  when the value is made, before any request exists, and the refusal does not quote the value.
- **The crate writes it in double quotes, always.** The set leaves out every character RouterOS
  reads specially inside a quoted string — `"`, `\`, `$` — so the value can neither end the
  string nor run an expression. Nothing is escaped: what cannot be written plainly is refused.
- **It goes only where the catalogue puts it.** An operation without a target takes none, and
  the request type cannot give it one.

Each kind of target has its own form inside this set (COMMANDS §2). A record's identity is the
one target outside it: an asterisk followed by hexadecimal digits (`*1A`), checked as that form
alone (WRITE.md §6). Reading does not need it; it comes with writing.

### 6.2 The catalogue

The crate keeps its own catalogue of menus. Each entry says:

- the menu path, per version where it differs (section 4.1);
- whether the menu is under the floor (refused under every filter) or may be allowed;
- which of its fields carry secrets (FILTER §5);
- whether the menu carries secrets at all, which changes how unknown fields are treated
  (FILTER §6);
- whether the menu may be absent on some versions or platforms, and if so, which path word is the
  one that may be missing (section 6.6);
- which operations it has, each with its class (COMMANDS §2) and the places it has for values
  (section 6.1). A configuration menu has listing; a command (`ping`, `reboot`) has only its own
  operation.

**An entry per major version where the device differs.** Where a menu's path or output form
differs between v6 and v7, the entry holds one for each major version, and the menu is the same
typed value to the consumer. The session chooses by the major version it read at open (section
5.7); the consumer does not choose, and the crate never maps one version's menu onto the other's
by guessing. Each path is classified on its own (FILTER §5), since the fields differ with it.

- **A menu that does not exist on the device's major version** is not sent, and gives the absent
  outcome (section 6.6), which says that the version is why and names it.
- **When the session cannot tell the major version**, a menu whose entry differs by version is not
  sent: the request fails, rather than send one version's command to a device of the other.
- **By platform where the form differs.** A menu whose form differs between platforms rather
  than versions has an entry for each, chosen by the `architecture-name` read at open:
  `/system/health` is a list of named values on v7 hardware, and one record on x86 (CHR among
  them) and on every v6 platform. Where the entries differ only within one major version, only
  that version needs the platform: on v7, when the session cannot tell the platform, such a menu is
  not sent; on v6 it is sent as its one v6 entry.
- Finer distinctions, by minor version, are added when a menu needs them.
- A menu's public description — its path, shape and fields — gives its v7 entry; the secret
  fields of every path, the v6 ones included, are on the public sensitive-field list (FILTER §5).

The catalogue grows release by release towards the long-term direction (section 12.1); every new
entry is classified when it is added. The catalogue is public: a consumer can read it, with each
menu's classification, from the crate.

### 6.3 The command the crate sends

- **One request, one command, one line.** The command contains no line break. From 7.25,
  multi-line commands sent over SSH are executed [MI §5], and the device must run exactly the one
  command the policy judged.
- **Built only from the crate's own text and checked values**: the menu path from the catalogue,
  the fixed words of the operation and output form, and the checked values of section 6.1 in the
  places the catalogue defines. The dead-man restore of WRITE.md §11 is the one command built
  from values the device gave: the inverse of a change, each value held to WRITE.md §7.2.
- **Does what its class says, and no more.** The implementation must establish, on v6 and v7, that
  each command it builds does what its operation's class says — a read reads and nothing else; a
  diagnostic sends what it is meant to and ends; no command writes a file on the device
  (FILTER §4.1).
- **Output complete and unpaged, independent of the terminal.** Output must not depend on terminal
  width, wrapping, colours or paging. RouterOS wraps long lines in some outputs, colours output by
  default, and has options to disable paging [MI §5]. How this is achieved — command options,
  user-name suffixes, or both — is the developer's choice; the requirement is that the output the
  parser sees is the same whatever terminal the device believes it is talking to.
- **One command form per operation.** The forms the crate reads are the list form and the
  properties form (DEVELOPMENT.md, «The output forms»), and those of COMMANDS §2a. Listing is
  `print detail without-paging` (`print` for a
  menu of one record). Statistics are `print stats-detail without-paging`, on the menus the
  catalogue gives the operation, starting with `/interface`; the implementation must establish on
  v6 and v7 that it reads only and gives the list form the parser reads. Until then a form the
  parser does not read is a protocol error, never a reply.
- **Version-dependent where it must be.** If v6 and v7 need different commands for the same
  request, the crate chooses by the version read at open (section 5.7). The choice is visible in
  the session's facts.

### 6.4 The machine-readable form

`print` has several output forms: `terse`, `detail`, `as-value`, `without-paging`, `value-list`
[MI §5]. From 7.13, `:serialize` turns a value into JSON, but it converts strings that look like
numbers into numbers unless told not to [MI §6], and it does not exist in v6. None of these is
documented as a stable machine format [MI §5].

The choice of form is the developer's. The requirements on it:

- **It exists on both v6 and v7**, or the crate uses one form per version and gives the same
  records from both.
- **One record is one unit**, and the boundary between records is unambiguous.
- **Field names and values are separated unambiguously**, including when a value contains spaces,
  quotes, `=`, commas, non-ASCII bytes or what looks like the start of another field.
- **Undoing the form's own quoting and escaping is part of parsing.** It is not a conversion of
  the value. Beyond that, values arrive as the device holds them: a string of digits stays the
  string it was.
- **The parser is strict.** Anything outside the expected form — a line it cannot place, a quote
  that does not close, an escape it does not know, a record that does not end, a stray control
  sequence — fails the whole reply. The parser never skips what it cannot read.
- **The implementation must establish the form on real devices** for each menu in the catalogue,
  and keep captured examples as test fixtures (section 10).

The operations of COMMANDS.md add the count form, the table form and an empty reply
(COMMANDS §2a), held to the same requirements.

### 6.5 Records

A reply to a successful request is the menu path and the menu's records, in the order the device
gave them.

- **A record is an ordered set of fields.** Each field is a name and a value, as the device wrote
  it. The crate does not convert values to numbers, booleans, addresses or durations.
- **A field the device did not give is absent**, not empty. An empty value is an empty value.
- **The record's state is kept.** RouterOS marks records as dynamic, disabled, running, inactive,
  invalid, slave and more [DP §3, §6]. Whether the chosen output form gives this as fields or as
  flags, the record must carry it, under the name or letter the device used, with no translation
  beyond what the device states.
- **Record identity is kept where the device gives one.** The API identifies records with an
  internal id [MI §3]. The implementation must establish whether the chosen output form carries
  it, and keep it if it does. A position in a printed list is not an identity.
- **A menu with one record** (`/system/identity`, `/system/resource`, `/system/routerboard`,
  `/system/license`) gives a reply with one record.
- **Redaction applies before the reply leaves the crate** (section 8).

### 6.6 Absent menus

A menu can be missing on a device: `/ipv6` on v6 without the IPv6 package, `/system/routerboard`
on CHR and x86 in v7 [DP §2, §6]. A forum statement from the 7.0 beta gives the v7 answer as
`bad command name routerboard` [DP §2]; that source is weak.

- **An absent menu is a distinct outcome** — neither an empty menu nor an error. The consumer can
  tell "this device has no such menu" from "the menu has no records" and from "the request
  failed".
- **It is allowed only where the catalogue allows it.** A catalogue entry marked as possibly
  absent names the path word that may be missing: for example `/system/routerboard`
  (`routerboard`), `/ipv6/address` (`ipv6`, or `address`, which output published from a v6
  device without the IPv6 package names) and `/system/ntp/key` (`key`, which v6 may lack); the
  full list is FILTER §5, and `/zerotier` (`zerotier`, without its package) among the floor menus
  the open policy reads. No other menu can give the absent outcome from the device's error.
- **It is given only when the device's error names exactly that path word**, in the error form
  the implementation has established. The implementation must establish the exact error text on
  v6 and v7.
- **Every other "bad command" is an error** — a device error if its form is established, a
  protocol error otherwise. Output that is none of the known cases is never read as "absent".
- **It is also given, without asking the device, for a menu the catalogue does not hold for the
  device's major version** (section 6.2). The outcome then says that the version is why, and
  names it; an absent outcome from the device's error says that the device answered so.
- How the outcome is expressed is the developer's choice; the requirement is that it cannot be
  mistaken for an empty result.

### 6.7 Character encoding

RouterOS defines no character encoding. Values are raw bytes. Text written by different tools can
arrive in different encodings, and client libraries have failed on non-ASCII in comments. MikroTik
has stated that the console and the API are ASCII [MI §17]; a value can nonetheless hold other
bytes.

- **The implementation must establish how v6 and v7 represent non-ASCII and control bytes** in
  the chosen output form — as they are, escaped, or replaced.
- **Values are returned without loss**, once the form's escaping is undone (section 6.4). The
  crate never re-encodes, never replaces bytes it cannot decode, and never guesses an encoding.
  If the form itself loses bytes, that is a documented limit of the form, and the consumer can see
  where it applies.
- **Valid UTF-8 can be read as text**, and a value that is not valid UTF-8 is still available as
  its bytes, with the fact made visible to the consumer. How is the developer's choice.
- **The parser is not misled by encoding.** A non-ASCII byte inside a value does not end the
  value, the field or the record.

### 6.8 Limits

- A reply larger than a bound is refused, not truncated, as a protocol error. The bound is the developer's choice; the
  requirement is that the crate never holds unbounded device output.
- A request that runs past its time limit fails. Reading a large menu can be slow [MI §14]. What
  the timeout error may carry from the device is set by section 9.2.

### 6.9 Selecting fields and records

A filter can narrow what a read returns, per allowed menu, in two ways: the fields of each record
(a field selection), and the records themselves (a record selection). Both are done by the crate
on records it has already parsed. Nothing the consumer supplies goes on the command line: the
command stays the catalogue's own (section 6.1).

- **A field selection** names the fields a filter reads from a menu. Every other field is removed
  from each record before the record leaves the crate, not replaced by a marker. A record keeps its
  state flags. Its comment is free text that can hold anything (FILTER §9), so it is kept only
  when the selection names it. A secret field in the selection is redacted as before, unless the
  filter shows secrets for the menu.
- **A record selection** keeps the records whose field equals a value, or equals one of a list of
  values. It compares the value the device wrote, exactly. For a field the catalogue marks as a
  list — the comma-separated `topics` of `/log` is the first — it keeps the records whose list
  holds the value, or one of the values, as one whole item. It may name only ordinary fields: a
  selection on a secret field fails to build, so the crate never reveals a secret by which records
  it keeps. A selection that keeps no record gives an empty reply, not an error.
- **Field names are checked when the filter is built.** A selection that names a field the
  catalogue does not know for the menu fails to build, so a misspelt name is seen at once. Where a
  menu has an entry per major version (section 6.2), the field must be known on every version the
  menu exists on, and a record selection's field ordinary on each: which records are kept must
  not tell the value of a field one version redacts.
- **The order is fixed:** parse, keep the selected records, remove the fields outside the
  selection, then redact.
- **The open policy has no selections.** It reads everything; a consumer that wants less builds a
  filter.

The bound on output (section 6.8) still applies to the whole reply the device sends: a selection
narrows what is returned, not what is read. The masked shape a protocol error carries (section
9.2) describes the output as the device sent it, before any selection: it can show the names of
fields outside a field selection and the shape of a comment, never a value.

## 7. The policy

The full model is in [FILTER.md](FILTER.md). In short:

- **The policy decides two things per request:** whether the request may be sent, and whether the
  secret fields in its reply are shown.
- **A policy carries an access level.** Read-only covers configuration, status and diagnostics;
  the writing level covers actions and writes as well (COMMANDS §5, WRITE.md §0, §10.1). Both can
  be built. Never a silent downgrade to read-only, never a generic refusal. The floor and
  default-deny apply on top of the level.
- **Default-deny.** A session is opened with a policy; an empty policy refuses every request. A
  menu is readable only if the policy names it, alone or as part of a subtree the consumer allowed.
- **The floor is absolute for every filter.** The floor refuses, under every filter, the floor menus the catalogue
  lists: the device's accounts and the keys that authenticate them, files and backups, scripts
  and the scheduler (FILTER §4.2). A menu that is not catalogued — a credential store or the
  certificates among them — cannot be named at all (section 6.1). An operation the catalogue does
  not offer cannot be expressed in a request at all, and the operations FILTER §4.1 keeps under
  the floor are refused under every filter. A policy that names a floor menu fails to build.
- **The open policy is the one way out.** `all_free` allows every catalogued menu, the floor menus
  among them, and redacts no field; the access level, the typed request, the parser, the bounds
  and the masking of device text still hold. FILTER §7 records this decision and why.
- **Secrets are redacted unless the policy shows them for that menu.** Showing secrets names
  single menus only — never a subtree, never globally — and only menus the policy also allows.
- **The policy is fixed for the session.** It is given at open and cannot be widened or replaced
  afterwards.
- **The policy answers for itself.** It can be read back and described in plain text, so a
  consumer can log or show what applies.
- **The consumer hardcodes it.** The crate gives the mechanism; which menus a program reads is the
  program's decision, made in its own source.

## 8. Secrets and redaction

### 8.1 The device password

- Taken only as a `krypto` secret type (section 5.5). The public surface accepts no plain string
  in its place.
- Never logged, never in an error, never in a debug representation.
- Never sent before the host key has been verified (section 5.4).

### 8.2 The device's secrets

RouterOS marks some fields as sensitive and hides them from users without the `sensitive` policy.
That marking cannot be relied on:

- MikroTik's own manual contradicts itself on how a hidden field appears — omitted, or shown as
  `*****` [MI §8].
- It does not describe what `print` shows over the API or REST [MI §8].
- Fields have leaked: User Manager passwords to a REST user without `sensitive`, and a WireGuard
  private key that was not marked sensitive and appeared under `hide-sensitive` [MI §8].
- The default `read` group includes `sensitive` [MI §8], so an ordinary reading account sees the
  secrets anyway.

So the crate keeps its own list of sensitive fields and redacts them itself, in every reply,
whatever the device did. The requirements:

- **Redaction is by field.** A redacted field keeps its name and its place in the record. Its value
  is replaced by a marker that says the value was hidden by the crate because it is sensitive, and
  how to see it (the policy shows secrets for that menu).
- **Redaction does not depend on the device.** It holds whether the device omitted the field,
  masked it, or sent it in clear.
- **Unknown fields are treated with suspicion.** The rules for a field the crate does not know are
  in FILTER §6.
- **Redaction reaches everything the crate gives out:** replies, the records an error may carry,
  and log events.
- **The list is public**, readable from the crate, and maintained in FILTER §5.
- **Free text is a known limit.** A secret written into a comment or another free-text field
  cannot be recognised by its field name. The crate's documentation must say so. Free-text fields
  known to hold commands or code are on the sensitive list (FILTER §5).

### 8.3 Logging

- The crate emits structured events through a logging facade and never decides where they go. The
  consumer attaches the destination. The choice of facade is the developer's.
- No event carries the password, a secret field's value, or device text the strict parser has not
  accepted. What an event may carry from the device follows the same rule as an error
  (section 9.2), and is made printable first: control characters and terminal escape sequences
  never reach a log unescaped.
- Connecting, host-key verification and mismatch, negotiation, authentication failure, policy
  refusals and an SSH policy that allows algorithms outside the default set are events the
  consumer can see.

## 9. Errors and failing closed

### 9.1 What the consumer must be able to tell apart

Without parsing text, the consumer must be able to tell:

| Case | Meaning | What the device saw |
|---|---|---|
| **Policy** | The consumer's policy refused the request (or refused it for its access level), a policy could not be built (a floor menu named, an action allowed at read-only), or a read was handed the output of another command | Nothing; for the output of another command, that command |
| **Transport** | The network, SSH, negotiation, authentication or the host key failed | A connection, and the command only when the failure came while it ran (the device refused the command's channel, the channel or connection closed, or a network failure on an established connection) |
| **Device** | The device refused or failed the command, in an error form the implementation has established | The command |
| **Protocol** | The device's output could not be placed: a form the crate does not know, or text it cannot read with certainty | The command |
| **Timeout** | A time limit ran out; says which | Possibly the command |

An absent menu is not in this table. It is an outcome of a successful request (section 6.6).

A request for a menu outside the catalogue, or for an operation the catalogue does not give it, is
not in the table either: it cannot be expressed (section 6.1). "Unclassified" applies only to device output
the crate cannot place, and that is a protocol error.

The exact error types are the developer's choice; the requirement is that these cases are distinct
and that each carries what the consumer needs to act — the observed host key and its type on a
mismatch, the offered algorithms on a negotiation failure, the device's recognised error message
on a device error. Each error also answers, by itself, what to do — retry, reconnect, reconnect
later when the device was not reached, fix the configuration or the account, re-enroll, use the
legacy SSH policy, or report — so a consumer
that cannot see the device need not reconstruct it from the phase it was in.

### 9.2 What an error may carry from the device

Device text reaches the consumer only through the strict parser.

- **A timeout or protocol error may carry complete records the parser accepted**, redacted under
  the session's policy as a reply is.
- **A device error may carry the device's error message** only where the parser recognised it as
  an error in an established form. It is made printable.
- **Anything else is dropped** — an incomplete tail, text the parser could not place, output past
  the bound. The error says only how much was dropped and where: its length, and its position in
  the output.
- **A protocol error may carry the masked shape of what it could not read**, because a format
  mismatch on a device the developer cannot see has to be fixable from the application's log,
  and that log must hold no device data. The shape may reveal the structure around the failure —
  where it is, how the lines are laid out, and what the crate itself defines or the parser
  accepted as structure — with every other byte reduced to its class. It may not reveal a value.
  What stays is decided by an allow-list, never by guessing what is data, and a secret, or any
  value in a menu that holds secrets, shows neither its length nor its characters' classes. The
  masked shape is allowed; values never are.

### 9.3 Failing closed

- **A request is checked before anything is sent.** A refusal means the device saw nothing.
- **What cannot be read is an error.** The crate never returns a partial reply as if it were
  whole, never skips a line it does not understand, and never guesses.
- **Device input never panics the crate.** Malformed, truncated, oversized or hostile output gives
  an error.
- **No unsafe code** in the whole crate.

## 10. Testing frame

### 10.1 Without hardware

There is no mock, fake device or test mode anywhere — not in the crate and not in its tests. The
tests call the crate's own code directly, as production calls it, on constructed samples:

- **The parser**, through the same function the session reads output with, on constructed v6 and
  v7 output for each catalogued menu, built from the fields and values the data-point survey
  documents [DP §1–§6]. The samples include CHR without routerboard; v6 x86 that is not CHR; v6
  without the IPv6 package; v7 with IPv6 disabled (`disable-ipv6=yes`); v7 loopback and VRF;
  bonding in both versions; interfaces renamed from their `default-name`; and dynamic and
  disabled records. A constructed sample is marked as constructed, so it is never mistaken for a
  capture.
- **Captured output** from real v6 and v7 devices, with identifying data and secrets replaced, is
  added as samples beside the constructed ones. Where a capture and a constructed sample
  disagree, the capture is right and the constructed one is corrected.
- **Hostile output.** Truncated output, records that do not end, values with quotes, `=`,
  commas, line breaks and non-ASCII bytes, escapes the form does not define, terminal escape
  sequences, lines wrapped other than the way the form is documented to wrap them
  (DEVELOPMENT.md), output larger than the bound, "bad command" errors for paths other than the
  one the catalogue allows to be missing, and output that matches no known case. Each must give
  an error, never a reply, and no error may carry the unparsed text.
- **The policy.** No filter opens a floor menu; the open policy reads one. An empty policy
  authorizes nothing. A refused request gets no command, so it has nothing to send.
- **Redaction.** Every listed sensitive field is redacted unless shown by the policy for that
  menu; unknown fields follow FILTER §6; the marker keeps the field's name and place;
  redaction reaches the records an error carries and log events.
- **The catalogue and the surface.** The password cannot be passed as a plain string; the
  enrollment path has no credential parameter; the request type cannot express an operation the
  catalogue does not give a menu, nor a menu the catalogue lacks.
- **The SSH transport** may be run against an SSH server in the same process that does SSH only —
  the key exchange and the login — and plays no part of a RouterOS device.

### 10.2 With hardware

Everything that needs a session — the host-key check against a device, the login, the version
read at open, the absent-menu outcome end to end, and the example program — is verified on real
devices, outside the automated suite. The acceptance criteria in section 11.4 are what those runs
must show. The SSH transport's negotiation, host-key handling, the output form and every "must
establish" in this document are established on real devices, not assumed.

### 10.3 The catalogue against the device's own command tree

`/console/inspect` describes RouterOS's command tree [MI §7]. The catalogue is checked against it,
so a path, an operation or a field the catalogue claims for a version is one the device has:

- **Saved trees, checked by a test.** A tree saved for a RouterOS version is kept in the
  repository, reduced to the paths the catalogue holds. A test checks each catalogue entry for
  that version against it: the path exists, or the entry allows it to be absent, and the
  operations it gives exist. The fields the catalogue knows are the union over versions and
  platforms, so a known field the tree lacks is listed by the test, not failed: a known field the
  device does not send does no harm, and a field the device sends that the catalogue does not know
  is treated as unknown (FILTER §6). A tree may come from the project that publishes
  inspect output per v7 version (its licence allows it) or from a device.
- **A tool for a device.** A developer tool, run by hand against a device the developer chooses,
  walks `/console/inspect` for the catalogue's paths and saves the tree in the same form. It has
  its own SSH connection, is not part of the crate or its package, and never runs in a session:
  the crate itself keeps no way to send free text. Whether v6 has inspect in the same form is for
  the tool to establish.
- Inspect describes; it never classifies. Which fields are secret stays the crate's own list
  (FILTER §5).

DEVELOPMENT.md, section "Assumptions about device behaviour", lists each assumption the
implementation makes about the device, where the code depends on it, and what an application
sees if it is wrong.

## 11. The first release, 0.1.0

### 11.1 Goal

A proof of concept: read from real RouterOS v6 and v7 devices, over SSH, through the policy, five
things — the hostname, the model, every interface, bonding with its member ports, and the IPv4 and
IPv6 addresses with the interface each is on. An example program shows all five.

### 11.2 The five data points and their menus

| Data point | Menu | Fields that answer it | Notes | Source |
|---|---|---|---|---|
| Hostname | `/system/identity` | `name` | One record | DP §1 |
| Model | `/system/routerboard` | `model`, `serial-number`, `revision`, `routerboard` | Absent on CHR and x86 in v7; holds only `routerboard: no` on a v6 CHR. May be absent (`routerboard`) | DP §2 |
| Model, where there is no routerboard | `/system/resource` | `board-name`, `architecture-name`, `version` | `board-name` is `CHR`, `x86`, a marketing name on hAP, or may carry hypervisor text | DP §2 |
| All interfaces | `/interface` | `name`, `default-name`, `type`, `mac-address`, state | Physical and virtual, dynamic included; `type` tells Ethernet, radios, VLANs, bridges and others apart | DP §3 |
| Ethernet ports | `/interface/ethernet` | `default-name`, `switch`, `orig-mac-address` | The Ethernet ports | DP §3, §4 |
| Bonding and members | `/interface/bonding` | `name`, `slaves`, `mode` | Members also carry the slave state in `/interface` | DP §5 |
| IPv4 addresses | `/ip/address` | `address`, `network`, `interface`, `actual-interface`, state | `actual-interface` is the bridge when the configured interface is a bridge port | DP §6 |
| IPv6 addresses | `/ipv6/address` | `address`, `interface`, `actual-interface`, state | Absent on v6 without the IPv6 package. May be absent (`ipv6`, `address`) | DP §6 |
| VLANs | `/interface/vlan` | `name`, `vlan-id`, `interface` (the parent) | v6 and v7 | DP §4 |
| Bridges | `/interface/bridge` | `name`, `vlan-filtering`, `protocol-mode` | v6 and v7 | DP §4 |
| Bridge ports | `/interface/bridge/port` | `bridge`, `interface`, `pvid`, `hw` | v6 and v7 | DP §4 |
| Licence | `/system/license` | `software-id`, `nlevel` (hardware, x86); `system-id`, `level` (CHR) | One record. Secret-bearing: `password` (FILTER §5) | DP §2 |

The catalogue for 0.1.0 held these menus as allowable, and the floor menus listed in FILTER §4.2;
section 11.2.1 names the menus added since.
The VLAN, bridge, bridge-port and licence menus are read beside the five data points, for the
relations between interfaces and the platform's licence. The crate returns every field each menu
gives, not only those in the table.

Three more menus are catalogued as allowable, outside the inventory set (FILTER §8), each
classified in FILTER §5:

- `/radius`, the RADIUS servers the device uses: a list menu whose shared `secret` is on
  MikroTik's list of sensitive parameters, read with that field redacted.
- `/snmp/community`: the SNMP v2c community name an operator needs to troubleshoot SNMP and to
  roll out new devices; the SNMP v3 passwords in it stay redacted.
- `/system/ntp/key` (may be absent: `key`): the NTP authentication keys an operator needs for the
  same reasons.

What the surveys leave open, the implementation must establish on real devices: the form of
`slaves` in the chosen output [DP §5, §8]; whether and how v6 gives `type` in `/interface`, for
which the v6 sources list no such field [DP §3]; and the character set of identity on v6 [DP §8].

### 11.2.1 Status and configuration menus

The catalogue grows with menus a reading program needs for status and configuration, each
classified in FILTER §5. These are allowable, outside the inventory set:

| Menu | What it holds | Notes |
|---|---|---|
| `/system/package` | Installed packages and their versions | |
| `/system/device-mode` | The device mode and the features it allows | v7 only. May be absent (`device-mode`) |
| `/system/history` | The device's own record of changes | Secret-bearing: `action`, `undo`, `redo` (FILTER §5) |
| `/log` | The device's log | Secret-bearing: `message` is free text (FILTER §5) |
| `/interface/bridge/host` | The bridges' MAC tables | |
| `/interface/bridge/vlan` | The bridges' VLAN tables | |
| `/ip/arp` | The ARP table | |
| `/ip/route`, `/ipv6/route` | The routing tables | Can be large; the bound on output applies (section 6.8). `/ipv6/route` may be absent (`ipv6`) |
| `/ip/neighbor` | Neighbours found by discovery | Values come from other devices |
| `/routing/ospf/neighbor` | OSPF neighbours | May be absent where routing is not installed; the word must be established |
| BGP sessions | The BGP peers and the state of each session | One entry per major version: `/routing/bgp/session` on v7, `/routing/bgp/peer` on v6 (section 6.2) |

`/system/health` (voltages, temperatures, fans) has an entry by platform (section 6.2); it is
not secret-bearing.

### 11.3 The example program

- Takes a host, a user name, a pinned host key, and the password, which it reads so that it never
  appears on the command line or in the process list.
- Offers the credential-free enrollment path: given only a host, it prints the device's host-key
  type and fingerprint and does nothing else.
- Opens the session with a policy that allows exactly the inventory set, `Menu::INVENTORY` (FILTER
  §8) — the menus of the five data points and the VLAN, bridge, bridge-port and licence menus read
  beside them (section 11.2) — and no secrets, and reads every menu of it.
- Prints the five data points, and the VLANs, bridges, bridge ports and licence. The program, not the crate, decides how to present them: it marks
  the Ethernet ports by combining `/interface` with `/interface/ethernet`, and takes the model from
  `/system/resource` where `/system/routerboard` is absent or reports no routerboard. That logic
  lives in the example as an illustration of what a consumer does; the crate does not interpret.
- Prints the device's version from the session's facts.

### 11.4 Acceptance criteria

0.1.0 meets its goal when all of the following can be observed.

**Against real devices** — at least one v6 device on the 6.49 line and one v7 device on a stable
or long-term release:

1. The example program prints the identity, the model, every interface listed by `/interface`
   with its type and state, every bonding interface with its member ports and mode, and every IPv4
   and IPv6 address with its interface — matching what the device's own console shows for the
   same menus. A v6 device commonly needs the legacy SSH policy (older key exchanges, MACs and
   RSA signatures), and a device that keeps an RSA host key may need the explicit per-device
   algorithm choice (section 5.6).
2. On a v7 device without `/system/routerboard` (CHR or x86), the routerboard request gives the
   absent-menu outcome; on a v6 CHR it gives a record that says no routerboard. In both cases the
   example takes the model from `board-name`.
3. On a v6 device without the IPv6 package, the IPv6 request gives the absent-menu outcome, not an
   empty list.
4. A connection with a wrong pinned key fails before authentication, and the error carries the
   fingerprint the device presented. The enrollment path prints the same type and fingerprint
   without any credential given.
5. In a list menu, values with spaces, quotes and non-ASCII characters — an interface name or a
   field value set for the purpose — come back as the bytes that were set, after the output form's
   escaping is undone. The single-record form (`/system/identity`, `/system/resource`,
   `/system/routerboard`, `/system/license`) and `;;;` comments are returned as printed, without
   unescaping.

**Without hardware**, in the automated suite:

6. An empty policy authorizes no request, so a session opened with it sends nothing beyond the
   fixed version read at open, whatever is requested.
7. Every floor menu the catalogue lists (FILTER §4.2, the first table) is refused under every
   filter, and a filter that names one fails to build; under the open policy it is read where it
   has a read; a menu that
   is not catalogued cannot be named at all. The request type cannot express an operation the
   catalogue does not give the menu.
8. A request for a menu the policy does not allow is refused by the policy, which the session
   asks before it touches the transport, and gets no command to send.
9. A constructed reply carrying a listed sensitive field returns it redacted, field name kept;
   with secrets shown for that menu, it returns the value as sent.
10. Every hostile reply in section 10.1 gives an error, none gives a partial reply, and no error
    carries unparsed device text.
11. The crate builds and its suite passes without the SSH feature, and builds with it.
12. The public surface accepts the password only as a `krypto` secret type; the enrollment path
    takes no credential.
13. Under a policy at the writing level, the write call answers that writing is not implemented
    yet, and nothing is sent (WRITE.md §0).

## 12. Later directions

These are directions; each is specified when it is taken up. Section 12.2 is specified now, for
monitoring once, as are COMMANDS.md and WRITE.md for what they cover.

### 12.1 Read everything, as the device structures it

The long-term direction is a catalogue that covers every readable menu in RouterOS, each one
classified, with replies structured as the device structures them — menu by menu, record by
record. `/console/inspect` describes the command tree [MI §7] and is a possible source for
building and checking the catalogue; it gives no types or value ranges [MI §7]. The menus MI §14
names as commonly read are a natural next set.

### 12.2 More read operations

Monitoring once names its target with a target value (section 6.1): Ethernet link state with
`/interface/ethernet monitor "<name>" once` [MI §14], an interface's traffic with
`/interface monitor-traffic "<name>" once` [MI §14], a bond's members with
`/interface/bonding monitor-slaves bond="<name>" once` [DP §5]. Each is a read operation of its
menu (FILTER §8); the implementation must establish on v6 and v7 that each ends on its own with
`once`, reads only, and gives the one-record form the parser reads. Statistics are section 6.3;
selecting fields and records is section 6.9. Each new operation is classified like a
menu: it must be shown to do what its class says and nothing else, and it terminates
(COMMANDS §2). Operations that never end on their own, such as `follow` and a monitor without `once` [MI §3, §5],
are streams, which the crate bounds and closes itself (COMMANDS §6).

Status beyond statistics and monitoring, diagnostics such as `ping` and `traceroute`, actions on
the device's state, and the named filters are set out in [COMMANDS.md](COMMANDS.md).

### 12.3 Export

`/export` gives the whole configuration as RouterOS commands [MI §6]. It is attractive and
dangerous: v6 shows secrets in it by default, v7 hides them, and the hiding has leaked [MI §6,
§8]. Export with secrets is under the floor (FILTER §4.3). Export without secrets may become a
read operation only when the crate can redact its text with the same field list, and when the
implementation has established on v6 that secrets can be kept out of it.

### 12.4 Writing

**Why reading comes first.** RouterOS has no candidate configuration, no commit, no commit
confirmed and no transaction over several changes. Each change takes effect and is saved at once
[MI §2, §10]. Safe Mode, the one grouping with rollback, is available only in the interactive
terminal and WinBox, not over the API or REST; it holds at most 100 changes, and only one session
can hold it at a time [MI §10]. `/undo` is global and last-in first-out, not per session [MI §10].
`/import` stops at the first failing line and leaves the lines before it in effect [MI §10]. A
write path therefore cannot lean on the device to make a change safe, and it is a separate concern
from reading.

**What a write path would have to satisfy**, without designing it:

- The same principle: typed requests, no free text, default-deny, an absolute floor of its own,
  fail-closed, redaction of what comes back.
- Before anything is sent, the crate knows exactly which changes it will make, and the policy has
  judged each of them.
- After sending, the crate can show what the device holds, so the consumer can verify the result.
- A defined outcome when a sequence of changes is applied in part, because the device will not
  undo it by itself.
- No reliance on a safety mechanism the surveys show to be unavailable over the transport in use.
  Whether Safe Mode can be held over an SSH command channel is something an implementation would
  have to establish. Scheduled self-restore has known pitfalls [MI §10].
- A decision, stated in its own specification, on whether writing needs any escape from the floor
  — taken in WRITE.md §10.4.

The write path is specified in [WRITE.md](WRITE.md): compare before write, a drift check and
verification, one change at a time; the open policy as the way out, as for reading; and a dead-man
restore the crate offers on every write, required under a filter for a change that can cut the
management path, and the consumer's choice under the open policy.

### 12.5 SNMP v3 configuration

Reading the SNMP v3 configuration in full. The crate reads `/snmp/community` as SNMP v2c needs:
the community name is shown (FILTER §5). The SNMP v3 `authentication-password` and
`encryption-password` stay redacted until reading the v3 configuration is taken up.

## 13. Non-goals

These are not gaps. They keep the crate small enough to reason about.

- **A model layer.** No normalised types for interfaces, addresses or devices. RouterOS has no
  model to offer [MI §2, §7], and inventing one would hide the differences between versions that
  section 4.4 requires the crate to surface.
- **Interpretation.** Deciding which interface is physical, which model string is right, or what a
  device is for is the consumer's business.
- **Other vendors or other MikroTik systems.** SwOS has no SSH and no API [MI §15].
- **REST as a transport.** It exists only in v7 [MI §4]; the crate's frame is v6 and v7.
- **SNMP, Telnet, WinBox, MAC-Telnet, FTP, TR-069, RoMON, CMR** [MI §1, §11, §12]. None is a
  reading channel this crate uses.
- **Connection pooling, retry, reconnect, scheduling, inventory.** One session, one device, one
  task. Managing many devices belongs in the layer above.
- **Credential management.** The consumer supplies the credentials for each session.
- **A raw path to the device.** There is no way to send a command the crate did not build.

## 14. Dependencies and build

- **crates.io only.** No git or path dependencies in a published release.
- **`krypto`** for the password's secret type.
- **`russh`** for real SSH, behind a cargo feature.
- **TLS**, for the later API transport (section 5.8): `rustls` (WRITE.md §12).
- **Asynchronous.** The public surface is async.
- **No unsafe code.**
- Other dependencies are the developer's choice, under the repository's dependency policy.

## 15. Versioning and compatibility

- **Semantic versioning.** Before 1.0, a minor version may change the public surface; the
  changelog says what changed.
- **The floor and the sensitive-field list may be tightened in any release.** Adding a menu to the
  floor or a field to the sensitive list is a security fix, not a breaking change, even when it
  makes a consumer's existing policy read less.
- **Tightening fails closed, and loudly.** After a release that adds a menu to the floor, a policy
  that names that menu fails to build, and a subtree that contains it no longer covers it. The
  changelog says so, naming the menu.
- **Loosening is never silent.** Moving a menu out of the floor or a field off the sensitive list
  is stated in the changelog with its reason, and in FILTER.
- **Adding a menu to the catalogue** as allowable widens nothing on its own: a consumer reads it
  only if its policy names it, or names a subtree it falls in. The changelog lists new catalogue
  entries, so a consumer that allows subtrees can see what its policy now covers.
- **RouterOS versions.** The crate refuses no RouterOS version (section 4.3). A new RouterOS
  release that changes a menu or a field is handled by updating the catalogue, not by hiding the
  change.

## 16. References

- [SURVEY-management-interfaces.md](SURVEY-management-interfaces.md) — the interfaces
  MikroTik offers for automation, with sources (cited as MI).
- [SURVEY-routeros-data-points.md](SURVEY-routeros-data-points.md) — where hostname, model,
  interfaces, bonding and addresses are found in v6 and v7, with sources (cited as DP).
- [COMMANDS.md](COMMANDS.md) — status, diagnostics, actions, and the named filters.
- [WRITE.md](WRITE.md) — the write path: the flow of a change, its outcomes, the write floor, the
  dead-man restore and the order in which writing comes.
- [FILTER.md](FILTER.md) — the policy model, the floor, the sensitive fields and the
  rationale.

# mikrotik-gate — the threat model

This document states the threat model of `mikrotik-gate`: what the crate is for this purpose,
what it protects, who is on the other side, what it promises against each of them, what it leaves
to the consumer, what it does not do, what the promises assume, and the limits that are known.

It stands on mikrotik-gate alone. Each statement points to the document that states it and
explains how; this document adds no rule of its own. The short forms are:

| Short form | Document |
|---|---|
| **SPEC §n** | [SPEC.md](SPEC.md), section n |
| **FILTER §n** | [FILTER.md](FILTER.md), section n |
| **COMMANDS §n** | [COMMANDS.md](COMMANDS.md), section n |
| **WRITE.md §n** | [WRITE.md](WRITE.md), section n |
| **API §n**, **API «…»** | [`docs/API.md`](../docs/API.md), the numbered section or the named one |
| **DEVELOPMENT.md «…»** | [`DEVELOPMENT.md`](../DEVELOPMENT.md), the named section |
| **SECURITY.md «…»** | [`SECURITY.md`](../SECURITY.md), the named section |

## 1. What mikrotik-gate is, for this purpose

mikrotik-gate is a small module below the consumer that speaks to one MikroTik RouterOS device,
v6 or v7, over SSH, and carries a policy for what may pass (SPEC §2.2, §5.7). The consumer
hardcodes the policy and hands it to the session when it opens it. From then on, no request the
consumer's code can construct reaches the device unless the policy already allowed it (SPEC §2.2).
The policy is the product; everything else in the crate exists to make it hold (SPEC §2.2).

The crate reads configuration and state, and runs the status operations, diagnostics, actions and
streams that [COMMANDS.md](COMMANDS.md) sets out. It offers one write call, which answers that
writing is not implemented yet (WRITE.md §0). It returns RouterOS records as the device gives
them, with no model layer (SPEC §2.3).

What the crate holds: the device password, in a `krypto` secret type until the moment of
authentication (SPEC §5.5); the `version` and `architecture-name` read at open, the rest of that
read discarded (SPEC §5.7); and a command's output, up to a fixed bound, while it is parsed,
selected and redacted (SPEC §6.8, §6.9).

The terms used below are those of SPEC §1:

- A **filter** is a policy the consumer builds: it allows what it names, and refuses the rest.
- The **open policy**, `all_free`, is the one way out, chosen on purpose: it allows everything the
  catalogue offers at its access level, and redacts no field.
- The **floor** is what the crate refuses under every filter: menus, operations, arguments and
  channels (FILTER §4).
- The **catalogue** is the crate's own list of the menus it knows, each classified, with the
  operations each has.
- A **target** is a checked value from the consumer in a place the catalogue defines for an
  operation.
- The **writing level** is the access level that allows actions and writes, beside read-only.
- The **pin** is the fingerprint of the device's SSH host key, which may carry the key type,
  supplied by the consumer (SPEC §5.4).

## 2. What is protected

| Ref | Asset | Examples |
|---|---|---|
| A1 | The device's configuration and running state, against operations the policy does not allow | resetting the configuration, installing packages, running a script, the packet sniffer, a file written on the device, a reboot (FILTER §4.1, COMMANDS §5) |
| A2 | The device's secrets, as they pass through the crate to the consumer | user passwords, tunnel and VPN keys, RADIUS secrets, Wi-Fi passphrases (SPEC §2.1); the fields FILTER §5 lists |
| A3 | The device password | the password of the RouterOS user the crate logs in as (SPEC §5.5, §8.1) |
| A4 | The certainty about which device is answering | the host key the device presents, held against the pin (SPEC §5.4) |
| A5 | The truth of what the consumer is told | a refusal that sent nothing; an absent menu told apart from an empty one and from a failure; an action whose outcome is unknown (SPEC §6.6, §9.1, COMMANDS §5) |

**Not protected, and not treated as secret.** The SNMP v2c community name and the NTP
authentication key are readable by design: an operator must see them to troubleshoot and to roll
out new devices, and anyone who can log in to the device can almost always see them anyway
(FILTER §5). Fields that name a key in another sense, such as the LACP keys, are ordinary
(FILTER §5). The catalogue, the floor and the sensitive-field list are public (FILTER §11). The
host key is read by the enrollment path with no credential (SPEC §5.4).

## 3. Who is on the other side

| Ref | Actor | Can do |
|---|---|---|
| T1 | The consumer's own program being wrong | ask for anything its code can construct: through a bug, a new caller, input that got further than it should, an operator in a hurry (SPEC §2.1); run a transport of its own (API §6) |
| T2 | Someone on the network path between the consumer and the device | receive the connection in the device's place, and with it the password, unless the host key is checked (SPEC §5.4) |
| T3 | A device that is faulty, misconfigured or hostile | send malformed, truncated, oversized or hostile output (SPEC §9.3); terminal escape sequences (SPEC §10.1); fields the catalogue does not know (FILTER §6); secrets it does not mark as sensitive (SPEC §8.2); values that come from other devices (SPEC §11.2.1); a prompt instead of an answer (COMMANDS §5) |
| T4 | Whoever reads what the consumer keeps | read its logs, its error reports, an inventory or a backup, where secrets read from the device end up (SPEC §2.1, §8.3) |

**Outside the model:**

- A flaw in RouterOS itself, which is MikroTik's to fix (SECURITY.md «Scope»).
- A flaw in a dependency, which is that project's to fix; the crate is exposed to it
  (SECURITY.md «Scope»). The SSH library keeps its own copy of the password while it logs in,
  outside the crate's reach (SPEC §5.5).

## 4. What mikrotik-gate promises

Each promise is given with the document that states it.

### 4.1 Against the consumer's own program (T1)

- **Nothing is allowed without a policy.** A session cannot be opened without one, and an empty
  policy reads nothing; what is not expressly allowed is refused (SPEC §2.3, FILTER §2). A session
  opened with an empty policy sends nothing beyond the fixed version read at open (SPEC §11.4).
- **The policy is asked before the transport is touched.** A command exists only once the policy
  has allowed the request, so a refused request sends nothing, by construction (SPEC §5.3). A
  refusal means the device saw nothing (SPEC §9.3), and it says which refusal it is and why
  (FILTER §1).
- **The policy is fixed for the session.** It is given at open and cannot be widened or replaced
  (SPEC §5.7, FILTER §2).
- **No free text reaches the device.** The consumer chooses a menu and an operation from the
  catalogue, as typed values, and the crate builds the command itself. The request type cannot
  express a menu the catalogue lacks, an operation the catalogue does not give the menu, or an
  argument; this holds by construction, not by a check at run time (SPEC §6.1, FILTER §3). There is
  no raw path to the device (SPEC §13). Policy entries are typed catalogue values too (FILTER §8).
- **A transport cannot widen the policy.** A transport carries a command the crate built and
  returns what the device wrote; it never sees the request or the policy (SPEC §5.3). A transport
  the consumer writes cannot obtain a command the policy did not allow, and what it returns goes
  through the parser and redaction (API §6).
- **A value from the consumer is checked when it is made.** A target holds only `A–Z a–z 0–9`, the
  space and `- _ . , : / @ + =`, is written in double quotes, and goes only where the catalogue
  puts it; nothing is escaped, and what cannot be written plainly is refused. The refusal does not
  quote the value (SPEC §6.1). A count or a duration is a checked number (SPEC §6.1, COMMANDS §2).
- **One request, one command, one line.** The command contains no line break, so the device runs
  exactly the one command the policy judged (SPEC §6.3).
- **The floor holds under every filter.** No entry in a filter opens it (FILTER §4). A policy that
  names a floor menu fails to build; a subtree that contains floor menus is accepted and does not
  cover them (FILTER §8). Each named filter is a filter, and the floor holds under it
  (COMMANDS §7). A menu that is not catalogued, a credential store or the certificates among them,
  cannot be named at all (SPEC §7, FILTER §4.2).
- **Some things are inexpressible under every policy, the open one included:** `show-sensitive`
  and any argument that asks the device to reveal what it hides, export with secrets, any argument
  that writes a file, file transfer over SFTP or FTP (FILTER §4.3, §4.4), and `/import`, `/undo`,
  `/redo` and Safe Mode (FILTER §4.1).
- **An action needs the writing level.** A filter at read-only that allows an action fails to
  build, and the open policy at read-only refuses an action for its level. A policy is never
  silently downgraded to read-only (FILTER §1, COMMANDS §5).
- **Secrets are shown for single menus only,** never for a subtree and never globally, and only
  for menus the policy also allows. A read takes only the output of its own menu's command, so one
  menu's secrets are not shown through another menu's read (FILTER §8).
- **A selection does not reveal a secret.** A record selection on a secret field fails to build,
  and so does a filter that selects records in a menu and allows counting it (SPEC §6.9, FILTER §8).
- **Safe defaults, and bounds the crate keeps** (SPEC §2.4). The default is a filter, not the open
  policy; secrets are redacted; an operation that sends or waits has a small count and a short
  duration; every request and the session have a time limit. Every value has an upper bound, and a
  value outside its range is refused when it is made, never clamped. The crate never widens
  anything on its own, and never quietly narrows what the consumer chose (SPEC §2.4,
  DEVELOPMENT.md «Fixed design constraints»). The ranges and defaults are in COMMANDS §2 and
  SPEC §5.7.
- **Every operation ends on its own, within a bound the crate sets** (COMMANDS §2). A stream is
  bounded by the crate and its channel closed when it ends (COMMANDS §6). An operation is offered
  only once it is established on v6 and v7 (COMMANDS §2).
- **The crate never answers a prompt.** It sends no input after the command (COMMANDS §5).
- **A diagnostic carries no credential.** A URL with a user name or password in it is refused;
  `fetch` never sends `user` or `password`; `bandwidth-test` is offered only against a server that
  asks no login (COMMANDS §2, §4).
- **The policy answers for itself.** It can be read back and described in plain text, including
  whether it is the open policy and the floor menus a subtree does not cover (FILTER §11).

### 4.2 Against someone on the network path (T2)

- **A connection that authenticates requires a pin.** A connection without one is refused before
  anything is sent (SPEC §5.4).
- **The password is never sent before the host key has been verified** (SPEC §8.1).
- **A different key is a failure,** never a silent acceptance, and the error carries the
  fingerprint the device presented. The crate never pins a key by itself (SPEC §5.4). The pin is
  compared in constant time, and a host certificate is refused (API §8).
- **Enrollment takes no credential.** It reads the device's host key and disconnects without
  authenticating; it takes no read policy and pins nothing (SPEC §5.4).
- **Only the modern algorithm set is offered by default:** the SSH library's defaults without
  `ssh-rsa` (SHA-1) host-key signatures. An algorithm outside that set is allowed only as an
  explicit choice by the consumer per device, never globally, and what the policy allows is
  visible in the session's facts and in the log. The null cipher is never accepted (SPEC §5.6).
  Strict key exchange is always asked for, and there is no 3DES and no compression (API §8).
- **The password does not travel in clear.** SSH is the channel that works against an unmodified
  device without sending the password in clear and without a certificate on it (SPEC §5.1). The
  API on port 8728, which sends the password in clear, is never offered (SPEC §5.8).
- **The connection options are checked before use.** The host and port are refused if they hold
  control characters, and a user name that holds the suffix separator or a control character is
  refused (SPEC §5.5).
- **A failure of the network is told apart** from a device's refusal and from output that could
  not be read (SPEC §9.1). An action whose command got no answer the crate could read has an
  unknown outcome, never "done" (COMMANDS §5).

### 4.3 Against a faulty or hostile device (T3)

- **The parser is strict.** Anything outside the expected form fails the whole reply; the parser
  never skips what it cannot read (SPEC §6.4). What cannot be read is an error, never a partial or
  guessed reply (SPEC §9.3), within the limits of the output forms it reads (SPEC §2.3,
  API §6 «What the parser reads»).
- **Device input never panics the crate,** and the crate has no unsafe code (SPEC §9.3).
- **The crate never holds unbounded device output.** A reply larger than the bound is refused as
  a protocol error, not truncated (SPEC §6.8); the bound is 8 MiB (DEVELOPMENT.md «Fixed design
  constraints»). Connecting, each request and the session have time limits, with an absolute
  ceiling (SPEC §5.7).
- **A reply never carries output that belongs to another request.** Requests are answered in
  order, and a cancelled read's channel is closed before the next command's is opened (SPEC §5.7).
  The SSH transport runs one command per channel (DEVELOPMENT.md «Fixed design constraints»), and
  an output is read only as the answer to its own command (API §6).
- **A menu is absent only when the catalogue allows it.** The absent outcome is given only when the
  device's error names exactly the path word the catalogue allows to be missing; every other "bad
  command" is an error (SPEC §6.6).
- **The crate never guesses a version.** When the session cannot tell the major version, a menu
  whose entry differs by version is not sent (SPEC §6.2).
- **Redaction does not depend on the device.** The crate keeps its own list of sensitive fields,
  because the device's marking cannot be relied on, and redaction holds whether the device omitted
  a field, masked it, or sent it in clear (SPEC §8.2).
- **An unknown field is treated with suspicion.** In a secret-bearing menu it is redacted; in any
  other menu it is redacted if its name suggests a secret. The reply shows which fields the crate
  did not know (FILTER §6).
- **Device text reaches the consumer only through the strict parser.** A device error carries the
  device's message only in an established form, made printable. Anything else is dropped, and the
  error says only its length and position. A protocol error may carry the masked shape of what it
  could not read, which never reveals a value (SPEC §9.2).
- **Device text is made printable before it reaches a log:** control characters and terminal
  escape sequences never reach a log unescaped (SPEC §8.3).
- **Values are returned without loss.** The crate never re-encodes, never replaces bytes it cannot
  decode, and never guesses an encoding (SPEC §6.7).
- **The crate does not act on its own judgement of the device:** no retry, no reconnect, no
  keepalive (SPEC §5.7).
- **An action that takes the device away is reported for what is known:** the command was sent
  and the connection ended. The crate never claims that the device rebooted (COMMANDS §5).

### 4.4 Against readers of the consumer's logs and error reports (T4)

- **The password is taken only as a `krypto` secret type.** The public surface accepts no plain
  string in its place. It is never logged, never in an error, and never in a debug representation
  (SPEC §8.1). The SSH transport makes one transient copy for the login and wipes it
  (DEVELOPMENT.md «Fixed design constraints»).
- **Secrets are redacted in everything the crate gives out:** replies, the records an error may
  carry, and log events. A redacted field keeps its name and its place, and its value is replaced
  by a marker that says the crate hid it and how to see it (SPEC §8.2).
- **No log event carries the password, a field's value, or device text the parser has not
  accepted,** except the masked shape of `reply_not_understood`, which holds no values (API
  «Logging»). The crate never decides where events go; the consumer attaches the destination
  (SPEC §8.3). The events of a connection name its host, its port and its user (API «Logging»).
- **An error does not echo what the consumer gave.** A configuration error never echoes a
  fingerprint, a pin, a password, a target value or an address (API §7).
- **The read at open leaves nothing behind.** Beyond `version` and `architecture-name`, none of its
  values is returned or logged (SPEC §5.7).

## 5. What is the consumer's

The crate gives the mechanism; these are left to the consumer.

- **Choosing the policy.** Which menus a program reads is decided in that program's source, not in
  input it receives (FILTER §2, SPEC §7).
- **Choosing the open policy, and owning what it gives up.** The open policy lifts default-deny,
  the floor for what the catalogue offers, and redaction. The access level, the typed request, the
  strict parser, the bound on output, the masking of device text, and what the device itself
  withholds still hold (FILTER §7). A consumer has it only by naming it, and the policy describes
  itself as open (FILTER §7). Under the open policy everything is free: the crate does not hold the
  consumer's hand, and what it lets through is the consumer's choice, never a fault of the crate
  (FILTER §7).
- **Choosing to override a safe default.** Showing secrets for a menu, a larger count or duration,
  a longer time limit, and an SSH algorithm outside the default set per device are each a choice
  made in the consumer's own code (SPEC §2.4, §5.6).
- **Deciding that an observed host key is the right one.** The step from "observed" to "approved"
  belongs to the consumer, and should involve a person (SPEC §5.4).
- **The device account.** A narrow account is the operator's own wall (SPEC §4.5). The account
  must have no SSH key installed on the device (SPEC §5.5).
- **The credentials.** The consumer supplies the credentials for each session (SPEC §13).
- **What becomes of a reply.** What it means is the consumer's business (SPEC §2.3). A secret the
  policy shows is returned as the device wrote it (FILTER §9).
- **What to do after an error.** Each error says what to do (SPEC §9.1); the crate does not retry
  or reconnect (SPEC §5.7). The outcome of an action that got no answer is found on a new session
  (COMMANDS §5).
- **Managing many devices.** Pooling, retry, reconnect, scheduling and inventory belong in the
  layer above (SPEC §13).

## 6. What mikrotik-gate does not do

- **Writing is not built.** The one write call answers that writing is not implemented yet, and
  sends nothing (WRITE.md §0). [WRITE.md](WRITE.md) sets the frame a write path must satisfy;
  until it is built, the crate changes no configuration.
- **It does not interpret.** No model layer, and no decision on what a device is for (SPEC §13).
- **It uses no channel but SSH.** REST, SNMP, Telnet, WinBox, MAC-Telnet, FTP, TR-069, RoMON and
  CMR are not channels this crate uses, and SwOS is not a target (SPEC §13).
- **It cannot show what the device withholds.** Showing secrets returns what the device sent; a
  device account without the `sensitive` policy may get those fields omitted or masked (FILTER §9).

## 7. Assumptions

- The consumer sets the policy in its own source (FILTER §2).
- The pinned key is the device's: an operator has confirmed the observed key through a trusted
  path (SPEC §5.4; DEVELOPMENT.md «Assumptions about device behaviour», 8).
- Each command the crate builds does what its operation's class says: a read reads and nothing
  else (SPEC §6.3). That `print` reads and changes nothing is the safety assumption the floor rests
  on (DEVELOPMENT.md «Assumptions about device behaviour», 12).
- The sensitive-field list holds every secret field of the catalogued menus on v6 and v7
  (DEVELOPMENT.md «Assumptions about device behaviour», 21); it is checked against MikroTik's list
  for each RouterOS release the crate targets (FILTER §13).
- Certificates, PPP secrets, User Manager and the Dude are reachable only through menus the
  catalogue does not hold (DEVELOPMENT.md «Assumptions about device behaviour», 20).
- The device enforces its account's group policies, a second boundary under the crate's own. The
  crate's policy and redaction do not depend on the account being narrow (SPEC §4.5).
- What has not been established for a version's output is read strictly, and fails closed
  (SPEC §4.3).

## 8. Known limits

- **Free text is not redacted.** A secret written into a comment or another free-text field cannot
  be recognised by its field name, and is returned (SPEC §8.2, FILTER §9).
- **A secret field the list lacks, in a menu that is not secret-bearing,** is returned when its
  name holds no hint word, and is listed among the unknown fields
  (DEVELOPMENT.md «Assumptions about device behaviour», 21).
- **The SSH library's copy of the password** while it logs in is outside the crate's reach
  (SPEC §5.5).
- **The algorithms the connection negotiated are not reported;** what the policy allows is
  (SPEC §5.6). The default lists follow the SSH library's features in the application's whole
  build (API §8).
- **The output forms cannot tell every case apart.** In the cases API §6 «What the parser reads»
  names, a reply holds a wrong value with no error.
- **A selection narrows what is returned, not what is read.** The masked shape of a protocol error
  describes the output before any selection: it can show the names of fields outside a field
  selection and the shape of a comment, never a value (SPEC §6.9).
- **A channel whose opening was cancelled** before the device confirmed it cannot be closed by the
  crate, and stays until the connection ends (API §8).
- **An action that takes the device away** cannot be told from a connection that broke for another
  reason at the same moment (COMMANDS §5).

## 9. References

Inside mikrotik-gate:

- [SPEC.md](SPEC.md) — the purpose and the principle, the transport, requests and replies,
  secrets and redaction, errors and failing closed, non-goals.
- [FILTER.md](FILTER.md) — the policy model, the floor, the sensitive fields, the open policy.
- [COMMANDS.md](COMMANDS.md) — status, diagnostics, actions, streams and the named filters.
- [WRITE.md](WRITE.md) — the write path and the write call until it is built.
- [`DEVELOPMENT.md`](../DEVELOPMENT.md) — the fixed design constraints and the assumptions about
  device behaviour.
- [`docs/API.md`](../docs/API.md) — the contract: the transport, errors, logging and known limits.
- [`SECURITY.md`](../SECURITY.md) — the scope of a vulnerability report.

Outside mikrotik-gate: the sources each document above names.

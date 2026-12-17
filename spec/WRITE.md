# mikrotik-gate — writing configuration

This document sets the direction and the frame for a write path in `mikrotik-gate`: changing the
configuration of MikroTik RouterOS v6 and v7 devices through the same kind of policy that guards
reading. It says why writing is a separate concern on RouterOS, what "safe" can and cannot mean
there, what a write path must satisfy, what the policy must be able to express for it, and in which
order writing is introduced. It is not the design of the code. How something is built is the
developer's to decide; where this document leaves a choice, it says so and states the requirement
the choice must meet.

The crate's specification, [SPEC.md](SPEC.md), states in its section 12.4 why reading came first
and what a write path would have to satisfy. This document takes that section up. The policy model is in [FILTER.md](FILTER.md); this document names the
points where the write path needs the policy, and leaves the model to that document.

## 0. Until the write path is built

Writing is the crate's direction, and every consumer reaches the device through the crate's API,
so the API is where a write meets the crate. Until the write path is built:

- **The crate offers one write call.** It is the only way to ask for a write or a change of the
  device's configuration. It takes the menu the write would change. Actions are operations of
  their own (COMMANDS §5), not writes.
- **One write filter leads to it**: a policy at the writing level (FILTER §1), a filter or the
  open policy. Under a read-only policy the write call is refused for its level before anything
  else is looked at.
- **The write call answers that writing is not implemented yet**, in one plain error, and sends
  nothing. No other filter, rule or check is applied to it.
- **Reading, status and diagnostics are not affected.**

This section, the write call's answer and the error go when the first write is built (section 15,
step 3).

## 1. About this document

**Facts about RouterOS** are cited from the surveys by section, or from a public source by URL:

| Short form | Document |
|---|---|
| **MI §n** | [SURVEY-management-interfaces.md](SURVEY-management-interfaces.md), section n |
| **DP §n** | [SURVEY-routeros-data-points.md](SURVEY-routeros-data-points.md), section n |
| **SPEC §n** | [SPEC.md](SPEC.md), section n |
| **FILTER §n** | [FILTER.md](FILTER.md), section n |

Where this document needs something no source establishes, it is written as something the
implementation must establish on real v6 and v7 devices, not as a fact. Menu paths are written
with slashes, as in SPEC §1.

**Terms used here, beyond those of SPEC §1:**

| Term | Meaning here |
|---|---|
| **change** | One operation on one record of one menu: set fields, enable, disable, add, remove or move |
| **change set** | The changes the consumer asks for in one go, in the order they are to be applied |
| **before-state** | The record as the device held it when the change was computed and judged |
| **drift** | A difference between the before-state and what the device holds just before the change is sent |
| **verification** | Reading the record back after the change, and comparing it with what the change was meant to leave |
| **inverse** | The change that would put a record back to its before-state |
| **dead-man restore** | A restore the device carries out by itself at a set time unless it is called off |
| **outcome** | What a write says happened at the device: nothing sent, applied, applied in part, or unknown |
| **management path** | What the crate's own session depends on to reach the device: the service it connects to, the address and interface it arrives on, the route back, the firewall rules on the way, the account it logs in as |

## 2. Why writing is its own concern on RouterOS

RouterOS gives a writer none of the tools that make a change safe on equipment with a commit model:

- **No candidate, no commit, no commit confirmed, no transaction over several changes.** Each change
  takes effect and is saved at once, over the API, REST and the command line alike [MI §2, §10].
- **Safe Mode is the only grouping with rollback, and it is out of reach.** It is taken in the
  interactive terminal or in WinBox; it is not available over the API or REST; it holds at most 100
  changes, beyond which it is left without rollback; and only one session can hold it at a time
  [MI §10]. The SSH server provides no pseudo-terminal [MI §5]
  ([ssh](https://manual.mikrotik.com/docs/management-tools/ssh/)); the manual says nothing of Safe
  Mode over an SSH command channel, and a forum answer says it works only interactively
  ([forum 136626](https://forum.mikrotik.com/t/accessing-safe-mode-with-paramiko/136626)).
- **The change history is short-lived and shared.** `/system/history` records changes from every
  session — CLI, GUI and API — with who made them and from where, keeps the last 100, and is cleared
  on reboot [MI §9]
  ([system/history](https://manual.mikrotik.com/docs/cli-reference/system/history/)). It has no
  documented entry identifier.
- **Undo is global.** `/undo` and `/redo` step back and forth through that history, last in first
  out, across every session; there is no documented way to undo one chosen entry [MI §10]
  ([system/history](https://manual.mikrotik.com/docs/cli-reference/system/history/)).
- **Import applies in part.** `/import` stops at the first failing line and leaves the lines before
  it in effect; its dry run checks syntax only [MI §10].
- **Scheduled actions have a known pitfall.** The scheduler runs a script at a set time, and a start
  time left unset defaults to the moment the entry is added, so the script runs at once [MI §10].
- **Changes carry no serial number or timestamp of the configuration as a whole** [MI §9].

So a write path cannot borrow safety from the device. Whatever safety it has comes from the
sequence the crate itself follows around each change, and some risks cannot be removed, only
narrowed and reported truthfully. That is the frame for everything below.

## 3. Principles

**Better safe than sorry, under a filter.** The write path is there to keep a change from going
wrong. Under a filter, where a change carries risk, the crate guards it, and the guard is not
optional; where the crate is in doubt, it refuses. A refusal too many is seen at once and costs a line; a change that should not
have gone through may cost the device. The open policy is the deliberate exception: there the
consumer chooses the risk (section 10.4).

The principles of reading (SPEC §2.3) hold for writing unchanged: the policy is the product;
filters the consumer chooses, each under a floor, and the open policy as the one deliberate way
out (FILTER §7); no free text to the device; fail-closed; redaction of everything that comes back;
one session, one device, no retry. Writing adds these:

- **What is sent is what was judged, and what was judged is what is shown.** Before anything is
  sent, the crate knows every change it will make, the policy has judged each of them, and the
  consumer can show them to a person. Nothing is computed, widened or reordered after the judgement.
- **One change at a time, each one checked on both sides.** The record is read before the change
  and after it. The device's answer to the change alone is never taken as proof that the change is
  what was meant.
- **Nothing is written on top of a device that changed.** If the record no longer holds its
  before-state when the change is about to be sent, nothing is sent.
- **The outcome says what happened at the device**, told apart without reading text: nothing was
  sent; it was applied and verified; it was applied and the device holds something else; it was
  applied in part; or the outcome is unknown. A write whose outcome is unknown is never reported as
  failed or as done.
- **The crate never claims more safety than it gives.** Where RouterOS leaves a window open — between
  the last read and the change, or between a change and a restore — the documentation says so.
- **Refuse more until it is established.** A form of change, a value, a menu or an operation whose
  behaviour on the device has not been established is refused. Loosening later breaks no consumer;
  a hole found later has already been used.
- **What cannot be read is not "empty", and what was not answered is not "no".** A before-state,
  a verification or a history that could not be read stops the write or makes its outcome unknown;
  it is never taken as a clean device.

## 4. What "safe" can mean on RouterOS

Seven mechanisms are available or commonly used. None of them is a commit.

| Mechanism | What it gives | What it does not give | Failure modes |
|---|---|---|---|
| **Safe Mode** | Rollback of a group of changes if the session holding it disappears [MI §10] | Not over the API or REST; not established over an SSH command channel; one holder at a time; at most 100 changes; the manual says it covers other sessions' changes too [MI §10] | Out of reach for a program; taking it can fail because another session holds it |
| **History and `/undo`** | A record of who changed what, from which session [MI §9] | Undo is global and last in first out: it takes back whatever was last, also another administrator's change; no entry identifier; cleared on reboot; 100 entries [MI §9, §10] | Undoing someone else's change; nothing to undo after a reboot; an entry pushed out by 100 later changes |
| **`/import` of a saved configuration** | Re-applies a configuration as commands [MI §6, §10] | Stops at the first error with earlier lines applied; adds and removes nothing by itself; an export leaves out passwords and certificates [MI §6, §10] | A restore that is itself partial; secrets lost; in v6 an export carries secrets by default [MI §8, §16] |
| **Backup restore** | A full copy of the device back [MI §6] | Restoring reboots the device [MI §6]; the backup is a file, under the read floor [FILTER §4.2] | The device is away during the reboot; every change since the backup is lost, others' included |
| **Dead-man restore via the scheduler** | The device restores by itself at a set time unless the restore is called off; it survives the loss of the session | The restore is a script, and the scheduler and scripts are under the floor [FILTER §4.2]; device-mode `home` disables the scheduler [MI §13]; the start-time pitfall [MI §10]; it restores over anything changed after it was set | Runs at once if the start time is wrong; runs at the wrong time if the device clock is wrong; overwrites a later change by someone else; must be established across a reboot |
| **Compare before write, with drift check and verification** | The change is made only on the record as it was judged; the result is read back and compared | No lock exists on RouterOS, so a change by someone else between the last read and the change can only be narrowed, not excluded; no rollback | A concurrent change in the window; a verification that cannot be read; a lost connection after sending |
| **Per-change inverse** | For each change, the change that undoes it, computed from the before-state | An inverse of a removal cannot restore the record's internal identity or what referred to it; an inverse applied after someone else changed the record overwrites their change | A lossy inverse; an inverse that fails half-way; an inverse that undoes the wrong thing |

Desired-state tools that compute a change from a whole menu's wanted content — and, when told to,
remove the records the wanted content does not list, as public automation modules for RouterOS do
([community.routeros api_modify](https://docs.ansible.com/ansible/latest/collections/community/routeros/api_modify_module.html))
— are a model layer over the device, and are outside this crate (SPEC §13); section 13 says more.

**Direction.** The base of the write path is **compare before write, with a drift check and
verification, one change at a time, with the inverse of each change computed and reported.** It
needs nothing from the device beyond reading and the change itself, works the same on v6 and v7,
and its windows can be stated precisely. **The change history is evidence, not a mechanism**: the
crate may read it to recognise its own change and to see another session's (section 9), never to
undo. **Undo, import, backup restore and Safe Mode are not used.** A **dead-man restore** is offered on
every write, for the consumer to choose (section 11); under a filter it is required for a change
that can cut the management path (section 10.3), and under the open policy the consumer decides
(section 10.4).

## 5. Failure modes

Each failure mode has a defined outcome. The table states the frame; how each is detected is the
developer's to decide, under the requirement that the outcome is right.

| Failure | What can be true at the device | What the crate does |
|---|---|---|
| **The record changed after it was judged** | Someone else changed it | Nothing is sent; the outcome carries the before-state and the fresh state, redacted, so a person can see what changed |
| **The device refused the change** | Must establish, on v6 and v7, that a refused change leaves the record as it was, also when several fields are set at once | The device's recognised error, made printable; the record is read back if the session is still in step |
| **The change was sent and no answer came** — a time limit, a broken connection | The change may or may not have been applied | The outcome is unknown; the session sends nothing more (section 9); the consumer reads the record on a new session to find out |
| **Applied, and the record holds something else** | A concurrent change, a value the device normalised, or a change that did more than was meant | Reported as applied with a difference, carrying both, redacted; never as success and never as nothing sent |
| **Applied, and the verification could not be read** | The change is live | Reported as applied, unverified; never as verified |
| **A change set stops part-way** | The earlier changes are live | Reported as applied in part: which changes went in, which failed, which were not sent, with the inverse of those that went in |
| **The change cut the management path** | The device is out of reach for this crate — possibly only for new connections, while the session's own goes on working | Under a filter such a change is always made with the dead-man restore (sections 10.3, 11), which is then the remedy; under the open policy, as the consumer chose |
| **The device rebooted during the write** | The history is cleared [MI §9]; a scheduled restore persists or not, to be established | The outcome is unknown; the history cannot be used as evidence across the reboot |
| **Another administrator works at the same time** | RouterOS has no lock | Seen through drift, through verification, and through entries in the history by another user; reported, never resolved by the crate |

## 6. The change

**A change is one operation on one record of one menu.** It is a typed value, like a read request
(SPEC §6.1): a menu from the catalogue, an operation from the catalogue's operations for that menu,
the record it acts on, and — for set and add — the fields and their values. The consumer never
writes a command.

**A record is named by its identity, never by its position.** The API names records by an internal
identifier [MI §3]; the CLI's item numbers are assigned by the last print in that session
([scripting](https://manual.mikrotik.com/docs/developer-guides/scripting/)) and are not an identity.
The API also accepts a record's name in place of its identity
([API](https://manual.mikrotik.com/docs/developer-guides/api/)); the write path names a record by
its identity only, so a name that looks like an identity, or an identity that looks like a name,
cannot point a change at another record. The write path needs the identity in every reply it acts
on, so the read path will carry it when writing begins (SPEC §6.5; section 15, step 1). The identity is a
target of its own form, an asterisk followed by hexadecimal digits (SPEC §6.1). The implementation must establish, on v6 and v7 and for each transport, how the
identity is read and how a change names a record by it, and whether it survives a reboot. A menu
with one record (`/system/identity`) has no identity to name and needs none.

**The flow of one change**, as a frame:

1. **Compute and judge.** The change is built from typed values and judged by the policy, with
   nothing sent if it is refused.
2. **Read the before-state** of the record, and keep it as the device gave it, secrets included,
   inside the crate.
3. **Show.** The consumer gets the change and the before-state, redacted, to show a person or to
   log. Whether a person approves in between is the consumer's choice; the crate offers both a flow
   in one call and a flow in two steps with an approval between them.
4. **Re-read and compare.** Just before sending, the record is read again and compared with the
   before-state as the device wrote it — not as it was shown, since a change inside a redacted value
   would otherwise go unseen. Any difference is drift, and nothing is sent.
5. **Send** the one change.
6. **Read back and verify** that the record holds what the change was meant to leave, and that the
   fields the change did not name are as they were. Fields that are state rather than configuration
   — counters, running flags, values the device computes — are told apart in the catalogue, so they
   do not read as a difference.
7. **Report the outcome** (section 8), with the inverse of the change.

**An approval kept across time** — stored, and used in a new session — carries only what could be
shown. A drift check against it compares like with like: redacted against redacted, so a policy that
shows secrets does not turn every such approval into drift. A change inside a redacted value is then
not seen by this path, and the documentation must say so.

**A change set** is applied in order, one change at a time, each through the whole flow. It stops
at the first change that does not end as applied and verified. If that is the first change, the
set's outcome is that change's outcome; once a change has gone in, it is "applied in part", naming
the change that stopped it and its own outcome, unknown included. What happens to the changes already
applied is the consumer's decision, made with the outcome in hand; the crate does not undo by
itself, since an inverse applied over someone else's later change would do more harm than the
change it undoes.

## 7. Operations and values

### 7.1 Operations

RouterOS offers `add`, `set`, `remove`, `move` and other commands on a menu, with the console's
permissions [MI §3]; REST maps add, set and remove onto its methods [MI §4]. Each operation is
classified before it is offered, as each read operation is (SPEC §12.2):

| Operation | What it does | Inverse | Order of introduction |
|---|---|---|---|
| **set** of named fields | Changes values on one record | Set the same fields to the before-state | First, one field at a time |
| **enable, disable** | Changes whether a record takes effect | The opposite | After set |
| **add** | Creates a record; the device gives its identity [MI §3] | Remove the record with that identity | After enable and disable |
| **remove** | Deletes a record | Add it back from the before-state — lossy: a new identity, and what referred to the old one is not restored | Late; disable first where the menu has it |
| **move** | Changes a record's position in an ordered menu | Move it back — depends on the positions of others | Last of the record operations |
| **other commands** | Act on the device rather than its configuration | — | Status, diagnostics and actions, in COMMANDS.md; what stays under the floor is FILTER §4.1 |

### 7.2 Values

A value is the one place where the consumer's text reaches the device. It is therefore held to a
form before the policy judges the change, under every policy:

- **Bounded, and free of control characters and line breaks.** A line break is a second command on
  the command line ([scripting](https://manual.mikrotik.com/docs/developer-guides/scripting/)).
- **Carried so the device reads it as the value and nothing else.** On the command line, RouterOS
  expands variables and expressions inside a quoted string and has its own escape sequences
  ([scripting](https://manual.mikrotik.com/docs/developer-guides/scripting/)); a value written there
  must be encoded so no part of it is read as anything but text, and the implementation must
  establish the encoding on v6 and v7. Until it is established, a value that holds a character the
  command line treats specially is refused. Over the API, a value is one word of its own [MI §3],
  and this risk does not arise.
- **Checked against the field where the catalogue knows the field's form.** RouterOS publishes no
  machine-readable types [MI §7], so the catalogue classifies the fields it allows to be written, one
  by one, as it classifies menus.
- **Bytes as given.** The crate does not re-encode a value. Non-ASCII is as the read path finds it
  [SPEC §6.7]; whether a non-ASCII value comes back as the same bytes must be established before it
  is allowed.

## 8. Outcomes

A write ends in one of these, told apart without reading text:

| Outcome | What it tells the consumer about the device |
|---|---|
| **Refused** | The policy or the form refused the change. Nothing was sent |
| **Drift** | The record was not as judged. Nothing was sent. Carries the before-state and the fresh state |
| **Applied and verified** | The change went in, and the record reads back as meant |
| **Applied, different** | The change went in, and the record reads back otherwise. Carries both |
| **Applied, unverified** | The change went in, and the read-back failed |
| **Refused by the device** | The device said no, in an established error form. Whether anything changed is as established for that form (section 5) |
| **Unknown** | The change was sent, and no answer that could be read came back |
| **Applied in part** | A change set stopped part-way; says which changes went in, which failed and which were not sent |

Every outcome after something was sent carries the inverse of what went in, as typed changes the
consumer can show, judge and send. Every outcome carries device content only as the strict parser
accepted it, redacted under the session's policy (SPEC §9.2).

## 9. The session when writing

- **One request at a time, and nothing on top of a request that got no answer.** After a change, a
  verification or an evidence read that got no answer, the session refuses every further request
  with nothing sent. A late answer would otherwise be read as the answer to what is sent next, and
  for a write that means judging one state and changing another. Finding out what happened is done
  on a new session.
- **The crate recognises its own change only when it can tell.** Reading `/system/history` [MI §9]
  before and after a change, the crate may take one new entry, made by the user the session logged
  in as, as its own. More than one new entry, or one by another user, is reported as a concurrent
  change. A history that cannot be read before the change stops the write; one that cannot be read
  after makes the evidence absent, never clean. The fields of the history that record what was
  changed are secret (FILTER §5) and are never shown. The implementation must establish, on v6 and
  v7, that changes over its transport appear in the history, under which user and trace, and how
  two entries are told apart without an identifier.
- **Time limits** are the consumer's, as for reading (SPEC §5.7), with a limit for a change and a
  limit for the reads around it. Running out after a change was sent makes the outcome unknown.
- **The policy is fixed for the session**, as for reading.
- **The device account is the second wall.** A writing account needs the `write` policy, and not
  `policy`, which allows user management [MI §8]. Writing does not grant reading [MI §8]; the
  account must read too, for the before-state and the verification. Verifying a secret field needs
  `sensitive` [MI §8]. The documentation must recommend a custom group with exactly what the write
  path needs.

## 10. What the policy must express for writing

The policy model belongs to [FILTER.md](FILTER.md). The write path needs it to express the
following; how is that document's to decide.

### 10.1 The access level and what it opens

- **An access level that permits writing**, distinct from read-only. Read-only stays what it is: no
  change passes, whatever else the policy holds. The writing level can be built now; until the
  write path is built it leads to the write call of section 0.
- **Writing a menu is allowed separately from reading it.** A policy that reads a menu does not write
  it; a policy that writes a menu must also read it, since the flow reads before and after.
- **Operations per menu.** Set, enable and disable, add, remove and move are allowed one by one, per
  menu, never all at once by a single word — as the read operations are (FILTER §8).
- **Fields per menu.** Set and add name the fields they may write. A field not named is refused. A
  subtree may be allowed for reading (FILTER §8); for writing, menus and fields are named one by
  one.
- **Records, where the consumer wants it narrower.** A policy may confine a write to records that
  match on a field the catalogue allows to be matched — for example a name — and the before-state
  is judged against it.
- **Values, where the consumer wants it narrower.** A policy may confine a field to values the
  consumer lists or to a form, beyond the form every value is held to (section 7.2).
- **The policy answers for itself** (FILTER §11): what it allows to be written, by menu, operation
  and field, can be read back and described in plain text.

### 10.2 Secrets on write

- **A secret value is taken only as a `krypto` secret type**, as the password is (SPEC §5.5). It
  never appears in what the crate shows, logs or puts in an error; the change and its outcome
  carry the marker in its place.
- **Writing a secret field is allowed separately from showing it.** A policy may let a program set a
  key without letting it read one, and the other way round.
- **Drift and verification of a secret field compare inside the crate** and report only whether the
  value matches. Reading the value back needs a device account with `sensitive` [MI §8]; without
  it, the outcome says that the secret field could not be verified.
- **The inverse of a change to a secret field** holds the old secret. It is handed over as a secret,
  only under a policy that shows secrets for that menu; otherwise the outcome says the inverse
  exists and cannot be shown.

### 10.3 The floor for writing

Everything under the read floor (FILTER §4) is under the write floor: a menu that may not be read
may not be written. `/import`, `/undo`, `/redo` and Safe Mode are never used, under any policy
(FILTER §4.1). Beyond them, **no filter can open these for writing** (the open policy can,
section 10.4):

| Entry | Reason |
|---|---|
| The device's accounts, groups and keys | The device's own access control [MI §8] |
| Services, and the settings of the SSH server | They decide whether and how the crate reaches the device at all [MI §5, §13] |
| Device-mode, packages, upgrades, the boot operating system, reset of the configuration | They change what the device is, or take it away [MI §13, §15] |
| Scripts, the scheduler | They change the configuration in ways the policy cannot judge change by change [MI §10] |
| Files and backups | They write to the device's storage, where files can be executed [MI §10] |
| Any change that would cut the management path, without the dead-man restore | Without it nothing brings the device back (section 11); MikroTik's own advice for such changes over a remote connection is Safe Mode ([securing your router](https://manual.mikrotik.com/docs/getting-started/securing-your-router/)), which a program cannot use (section 2) |

The catalogue marks each writable menu whose changes can cut the management path. The first are
`/ip/address`, `/ip/route`, enabling and disabling in `/interface`, and `/ip/firewall/filter`; the
implementation must establish the list on v6 and v7, and a menu it has not established is not
marked writable. Under a filter, a change to a marked menu is always made with the dead-man
restore, and cannot be made without it; where the restore cannot be placed (section 11) the change
is refused before anything is sent. Under the open policy the consumer decides (section 10.4).

### 10.4 The way out, and the crate's own restore

**The open policy is the way out, as for reading** (FILTER §7). `all_free` with a writing access
level allows every write the catalogue offers, on every menu the catalogue holds, the write floor
of section 10.3 and its menus included, and redacts nothing. What still holds under it is the
form, not the access: the change is a typed value; a value is held to its form (section 7.2);
the flow of section 6 — the before-state, the drift check, the verification, the outcome — runs as
under a filter; and what the catalogue does not offer as an operation (FILTER §4.1) stays
inexpressible.

**Under the open policy everything is free, and the crate does not hold the consumer's hand.** The
consumer chooses what risk it takes: the dead-man restore is offered, and the consumer decides
whether to use it, also for a change that can cut the management path; the write floor does not
apply. A change that goes wrong under the open policy is the consumer's choice, never a fault of
the crate.

**The crate places its own dead-man restore** (section 11). It is a scheduler entry the crate
builds from its own text, holding only the inverse of the changes it covers, placed before the
first of them and removed after they are verified. No request can shape it: the scheduler and
scripts stay under the floor for the consumer under every filter; the restore is the crate's own
mechanism, as a confirmed commit is a device's own.

## 11. The dead-man restore — offered on every write

A change to the management path is the one change a program cannot recover from by itself: when it
goes wrong, the session that would repair it is gone. On equipment with a commit model, a commit
that must be confirmed covers this. On RouterOS only a restore the device runs by itself can.

**The crate offers the restore on every write, and the consumer chooses.** Any change, or change
set, can be made with the restore in place. Under a filter, where there is risk — a change to a
menu that can cut the management path (section 10.3) — it is always used and cannot be turned off;
every other change has it off by default, and the consumer turns it on when it wants it. Under the
open policy the consumer decides for every change, the risky ones included (section 10.4). The consumer sets how long the
device waits before it restores; the default is 600 seconds, the default time a confirmed commit
waits on equipment that has one (RFC 6241).

What the restore must satisfy:

- **Placed after the re-read finds no drift and before the change is sent, removed after
  verification** and after the management path is checked over a new connection; the outcome
  says whether it is still in place. If that check fails, the restore is left to run.
- **Its content is the inverse of exactly the changes it covers**, built by the crate, never a full
  restore of the configuration — import applies in part and leaves secrets out, and a backup restore
  reboots [MI §6, §10].
- **Its time is set explicitly**, never left to the default [MI §10], and is computed from the
  device's own clock, read in the same session, not the consumer's. The start date and time default
  to the moment the entry is added
  ([system/scheduler](https://manual.mikrotik.com/docs/cli-reference/system/scheduler/)), and a
  third-party implementation of this pattern found that an interval alone does not delay the first
  run ([MikroMCP #137](https://github.com/AliKarami/MikroMCP/pull/137)). The console's date format
  changed within v7 ([forum 166576](https://forum.mikrotik.com/t/warning-routeros-v7-10-will-break-all-scripts-based-on-system-clock-get-date-or-other-date-s/166576)),
  so the form is chosen per version. The implementation must establish what the device's clock and
  the scheduler do across a reboot, and on devices without a battery-backed clock.
- **The management path is checked over a new connection** — the one connection the crate makes
  beyond the session's own, for this check only, pinned and logged in like the first — not over
  the session's own. A firewall
  rule that drops new connections lets an established one go on working, as the same third-party
  implementation found ([MikroMCP #137](https://github.com/AliKarami/MikroMCP/pull/137)); only a new
  connection, pinned like the first, shows that the next session can still reach the device. The
  restore is called off only after that check.
- **It is not available where the scheduler is disabled** — device-mode `home` disables it, and
  changing the mode needs physical confirmation at the device [MI §13]
  ([device-mode](https://manual.mikrotik.com/docs/system-information-and-utilities/device-mode/)).
  A change that needs the restore is then refused.
- **What it cannot do is stated**: it restores over any change someone else made to the same records
  in the meantime; it does not run if the device is down at its time; its own removal can fail, and
  the outcome says so.
- **The account must be allowed to use the scheduler**, and the entry runs with policies of its own,
  by default those of the user who added it
  ([system/scheduler](https://manual.mikrotik.com/docs/cli-reference/system/scheduler/)); what that
  means for the device account must be established.

## 12. The transport for writing

| Transport | For writing | Against | v6 / v7 |
|---|---|---|---|
| **SSH command line** | The read path's transport already, with its host key pin [SPEC §5]; no certificate on the device [MI §13] | Errors are human text; values pass through the scripting language's quoting and expansion ([scripting](https://manual.mikrotik.com/docs/developer-guides/scripting/)); record identity on the command line must be established | Both [MI §5] |
| **API over TLS (API-SSL)** | Structured replies; errors in typed categories; a value is one word, with no quoting; `add` returns the new identity; one sentence is one command [MI §3] | A certificate on every device [MI §3, §13]; the login is plain text inside the TLS tunnel [MI §3] | Both [MI §3] |
| **API without TLS** | — | The password travels in clear [MI §3] | Never offered (SPEC §5.8) |
| **REST** | JSON; methods map onto add, set and remove [MI §4] | v7 only; a certificate for HTTPS; a password with every request; a 60-second limit per request [MI §4] | v7 only; outside the crate's frame (SPEC §13) |

**Direction.** The first writes — one field, a narrow set of values — may go over SSH, under the
rule that a value holding any character the command line treats specially is refused (section 7.2).
**API-SSL is the intended transport for writing beyond that.** It removes the quoting problem and
gives structured errors and identities, on v6 and v7 alike.

What API-SSL requires, beyond SPEC §5.8:

- **A certificate on every device**, assigned to the `api-ssl` service; without one the service
  offers only anonymous ciphers that ordinary TLS clients refuse [MI §3, §13]. RouterOS can create
  and sign a certificate itself, and services refer to a certificate by name
  ([certificates](https://manual.mikrotik.com/docs/authentication-authorization-accounting/certificates/)).
  The operator places it; the documentation must say how and why. Connecting with anonymous ciphers,
  as some client libraries allow, is never offered: it has no server identity to pin.
- **The certificate is pinned**, with the same rules as the SSH host key (SPEC §5.4): no trust on
  first use, an enrollment path that connects, reads the certificate's fingerprint and sends no
  credential, and a mismatch that fails with the observed fingerprint.
- **The TLS client is `rustls`.** RouterOS offers TLS up to 1.2 with RSA and ECDSA keys on
  `api-ssl`; the crate's TLS client speaks to that, not to a peer of its own design. Which protocol
  versions, cipher suites and key types RouterOS offers, on v6 and v7, must be established; anything
  outside the strongest the client offers by default is a per-device choice made visible, as for
  SSH algorithms (SPEC §5.6).
- **One sentence at a time.** The API can run several commands at once on one connection, told
  apart by tag [MI §3]; the write path does not, so every answer belongs to the one command in
  flight.
- **The same records.** A record read over the API has the same shape as over SSH (SPEC §5.8), so
  the before-state and the verification mean the same thing on both.

## 13. Non-goals for writing

- **Desired state of a whole menu.** Computing additions and removals from a list of wanted records,
  and removing what the list leaves out, is a model layer and a consumer's business (SPEC §13). The
  crate changes the records it is told to change.
- **Undoing by itself.** The crate computes and reports the inverse; applying it is the consumer's
  decision.
- **Import and undo.** The crate never uses them (FILTER §4.1). Scripts, backup restore, upgrade
  and reset are under the floor for every filter; reboot is an action, guarded (COMMANDS §5).
- **Retry.** A change whose outcome is unknown is not sent again by the crate.
- **Locking out other administrators.** RouterOS offers no lock, and the crate does not imitate one.

## 14. What must be established on devices

Before the step that depends on it, on at least one v6 device on the 6.49 line and one v7 device on
a stable or long-term release:

1. How a record's identity is read over each transport, and how a change names a record by it on
   the command line; whether identities survive a reboot.
2. That one change naming several fields is applied whole or not at all when the device refuses
   one of the values, and what a refused change leaves.
3. The error forms of a refused set, add, remove and move, over each transport.
4. Whether a change sent over an SSH command channel is applied when the connection breaks right
   after sending.
5. How a value must be encoded on the command line so it is read as text and nothing else, and
   which characters can be carried at all; whether non-ASCII values come back as the same bytes.
6. That changes over each transport appear in `/system/history`, with which user and trace, and how
   two entries are told apart.
7. Which fields of each writable menu are state rather than configuration, so verification does not
   read them as a difference.
8. Whether Safe Mode can be held over an SSH command channel. A negative answer is expected and is
   enough.
9. For the dead-man restore: the scheduler with an explicit start time in each version's date
   form, the device clock with and without a battery-backed clock, what happens across a reboot, the
   policies the entry runs with, and that a change which drops new connections is seen over a new
   connection while the session's own goes on working.
10. For API-SSL: the protocol versions, cipher suites and certificate key types offered on v6 and
    v7, and how an operator places a certificate.

## 15. Order of introduction

Writing comes in steps, each with the risk of the one before it and a little more, on v6 and v7
from the first step. The first is the least dangerous change there is: the `comment` of one record,
which changes nothing the device does, verified by reading it back.

1. Record identity carried in every reply the write path acts on, and reading one record by its
   identity as a read operation of its own.
2. The policy for writing beyond the write filter of section 0, and the change as a typed value,
   judged with nothing sent.
3. Set of the `comment` of one record, over SSH, with a narrow value form, the drift check, the
   verification and the evidence from the change history (section 9); this replaces the write call
  of section 0; the history must be readable
   before and after, or the write stops.
4. The dead-man restore, offered on every write from here on (section 11).
5. Set of several fields on one record; enable and disable, on menus the catalogue does not mark as
   able to cut the management path.
6. API-SSL as a transport, with a pinned certificate; wider values; writing a secret field, with a
   permission of its own, apart from showing it (section 10.2).
7. Add, with the identity the device returns; then remove, under a permission of its own, after
   disable where the menu has it.
8. Change sets, with the outcome "applied in part".
9. Menus that can cut the management path, with the dead-man restore (section 10.3).
10. Move, last, and only with the dead-man restore.

Rebooting and renewing a DHCP lease, the actions COMMANDS §5 brings with writing, come with step 5.

Each step is specified in this document, or a successor, when it is taken up, and each has
acceptance criteria on real devices, as the first release had (SPEC §11.4).

## 16. References

- [SPEC.md](SPEC.md) — the crate's specification (SPEC).
- [FILTER.md](FILTER.md) — the policy model, the floor, the sensitive fields (FILTER).
- [SURVEY-management-interfaces.md](SURVEY-management-interfaces.md) — the interfaces
  MikroTik offers for automation (MI).
- [SURVEY-routeros-data-points.md](SURVEY-routeros-data-points.md) — where the first data
  points are found (DP).
- MikroTik: [system/history](https://manual.mikrotik.com/docs/cli-reference/system/history/),
  [system/scheduler](https://manual.mikrotik.com/docs/cli-reference/system/scheduler/),
  [scripting](https://manual.mikrotik.com/docs/developer-guides/scripting/),
  [configuration management](https://manual.mikrotik.com/docs/getting-started/configuration-management/),
  [API](https://manual.mikrotik.com/docs/developer-guides/api/),
  [REST API](https://manual.mikrotik.com/docs/developer-guides/rest-api/),
  [SSH](https://manual.mikrotik.com/docs/management-tools/ssh/),
  [device-mode](https://manual.mikrotik.com/docs/system-information-and-utilities/device-mode/),
  [certificates](https://manual.mikrotik.com/docs/authentication-authorization-accounting/certificates/),
  [securing your router](https://manual.mikrotik.com/docs/getting-started/securing-your-router/).
- Forum: [Safe Mode from a scripted SSH client](https://forum.mikrotik.com/t/accessing-safe-mode-with-paramiko/136626),
  [date format in v7.10](https://forum.mikrotik.com/t/warning-routeros-v7-10-will-break-all-scripts-based-on-system-clock-get-date-or-other-date-s/166576).
- Third party: [MikroMCP pull request 137](https://github.com/AliKarami/MikroMCP/pull/137) (scheduled
  restore with an inverse command, probe over a new connection),
  [community.routeros api_modify](https://docs.ansible.com/ansible/latest/collections/community/routeros/api_modify_module.html)
  (desired state per menu).

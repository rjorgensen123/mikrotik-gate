# 2. The five groups

Everything the crate does on a device falls into one of five groups (COMMANDS §1). A filter
allows operation by operation; the named filters take a group at a time (COMMANDS §1, §7).

![The five groups](02-groups.png)

| Group | What it does to the device | Examples | Specified in |
|---|---|---|---|
| Configuration | Reads it | `print` of a menu | SPEC §6 |
| Status | Reads what the device reports about itself, and ends | statistics, `monitor … once`, health, tables the device keeps, the log as it stands | COMMANDS §3 |
| Diagnostics | Makes the device send, listen or test, for a bounded time, and ends | `ping`, `traceroute`, `torch`, the scans, `bandwidth-test`, `wol`, `fetch` into memory | COMMANDS §4 |
| Actions | Changes the device's state, not its configuration | resetting counters, renewing a DHCP lease, rebooting | COMMANDS §5 |
| Writing | Changes its configuration | set, enable, disable, add, remove, move | WRITE §7 |

- **Access levels.** Read-only covers configuration, status and diagnostics. The writing level
  covers actions and writes as well, and a policy builds with it; until the write path is built it
  leads to the one write call, which answers that writing is not implemented yet (FILTER §1,
  WRITE §0).
- **Commands are catalogue entries.** `ping`, `reboot` and the like are entries of their own, each
  with only its own operation, its class, and its places for checked values (SPEC §6.1, §6.2).
- **Bounds.** Every operation ends on its own within a bound the crate sets. The bound is a checked
  number: a count from 1 to 100, 4 by default; a duration from 1 to 60 seconds, 10 by default; a
  bandwidth test at most 30 seconds (COMMANDS §2).
- **What comes back.** A status operation or a diagnostic returns records. An action returns what
  the device did: done, refused by the device in an established error form, or unknown when no
  answer came. An action that takes the device away, such as a reboot, says that it was sent and
  the device went away, never a bare transport error (COMMANDS §2).
- **The device account** must allow the operation too: `test` for `ping` and `traceroute`, `sniff`
  for `torch`, `reboot` for rebooting, `write` for actions that change state (COMMANDS §2).
- An operation that never ends on its own (`follow`, `listen`, a monitor without `once`) is not
  offered (COMMANDS §6).

## Actions under a filter

An action has no inverse, so the dead-man restore cannot bring the device back from one
(COMMANDS §5). A filter allows an action by naming it on its entry (FILTER §8).

| Action | Class | Under a filter |
|---|---|---|
| Resetting counters, disconnecting a PPP session, checking for updates | Changes state, or reaches the update server | Allowed by name |
| Renewing a DHCP client lease | Changes state; can cut the management path | Allowed by name |
| Rebooting | Takes the device away for a while | Allowed only by name, at the writing level |
| Releasing a DHCP client lease, shutting down | Can cut the management path, or takes the device away until powered on | Under the floor |
| Resetting the configuration, installing or upgrading | Takes the device away and changes what it is | Under the floor |

The open policy can run them all; there the consumer chooses the risk (COMMANDS §5, FILTER §7).

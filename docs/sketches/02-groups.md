# 2. The five groups

Everything the crate does on a device falls into one of five groups (COMMANDS §1). A filter
allows operation by operation; the named filters take a group at a time (COMMANDS §1, §7).

![The five groups](02-groups.png)

| Group | What it does to the device | Examples | Specified in |
|---|---|---|---|
| Configuration | Reads it | `print` of a menu | SPEC §6 |
| Status | Reads what the device reports about itself, and ends | statistics, `monitor … once`, CPU load, counts of records, tables the device keeps (leases, registrations), the log as it stands | COMMANDS §3 |
| Diagnostics | Makes the device send, listen or test, for a bounded time, and ends | `ping`, `traceroute`, `torch`, `ip-scan`, `mac-scan`, `bandwidth-test`, `wol`, `fetch` into memory | COMMANDS §4 |
| Actions | Changes the device's state, not its configuration | resetting counters, testing a cable, renewing a DHCP lease, disconnecting a PPP session, checking for updates, rebooting | COMMANDS §5 |
| Writing | Changes its configuration | set, enable, disable, add, remove, move | WRITE §7 |

- **Access levels.** Read-only covers configuration, status and diagnostics. The writing level
  covers actions and writes as well, and a policy builds with it; until the write path is built it
  leads to the one write call, which answers that writing is not implemented yet and sends
  nothing (FILTER §1, WRITE §0). Reading, status and diagnostics are not affected by it.
- **Commands are catalogue entries.** `ping`, `reboot` and the like are entries of their own, each
  with only its own operation, its class, and its places for checked values (SPEC §6.1, §6.2).
- **Each operation has a class**, which the policy judges: it reads only; it makes the device send
  or receive traffic; it changes the device's state; or it takes the device away for a while
  (COMMANDS §2).
- **Bounds.** Every operation ends on its own within a bound the crate sets. The bound is a checked
  number the consumer chooses within the crate's range; a number outside the range is refused
  when it is made, never clamped. Each default is the safe one, and the consumer can override it
  within its range (COMMANDS §2, SPEC §2.4):

  | Bound | Range | Default |
  |---|---|---|
  | A count | 1 to 100 | 5 |
  | A duration | 1 to 60 seconds | 10 seconds |
  | A duration of `bandwidth-test` | 1 to 30 seconds | 10 seconds |
  | A stream's duration | 1 to 3600 seconds | 60 seconds |
  | A stream's number of records | 1 to 10000 | 1000 |

  The session's time limit for a request still ends any operation that runs past it, as a
  timeout; a higher count needs a request time limit to match (COMMANDS §2).
- **Offered once established.** An operation is offered when it is shown on v6 and v7 that it
  ends, what it touches, and the form of its output (COMMANDS §2, §2a, §9).
- **What comes back.** A status operation or a diagnostic returns records, read by the strict
  parser in the operation's output form (COMMANDS §2a). An action returns what the device did:
  done, refused by the device, unknown when no answer came, or sent and the device went away
  ([sketch 10](10-action-outcomes.md), COMMANDS §5).
- **The device account** must allow the operation too: `test` for `ping` and `traceroute`, `sniff`
  for `torch`, `reboot` for rebooting, `write` for actions that change state (COMMANDS §2).
- **A stream** — `log print follow`, a monitor without `once` — never ends on its own. It belongs
  to the group of what it reads (following the log is status), but is an operation of its own that
  no named filter takes, of the class that reads only, at read-only, allowed by name; the crate
  bounds it and closes it ([sketch 9](09-stream.md), COMMANDS §6).

## Actions under a filter

Actions need the writing level. An action has no inverse, so the dead-man restore cannot bring
the device back from one (COMMANDS §5). A filter allows an action by naming it on its entry
(FILTER §8).

| Action | Class | Under a filter |
|---|---|---|
| Resetting counters, disconnecting a PPP session | Changes state | Allowed by name |
| Testing a cable | Changes state, until equipment shows it does not interrupt the link | Allowed by name |
| Checking for updates | Makes the device reach the update server and records what it found; changes state | Allowed by name |
| Renewing a DHCP client lease | Changes state; comes with writing (COMMANDS §8) | Allowed by name |
| Rebooting | Takes the device away for a while; it comes back by itself; comes with writing (COMMANDS §8) | Allowed only by name; in no named filter |
| Releasing a DHCP client lease, shutting down | Cuts the management path when the device is reached over that lease, or takes the device away until someone powers it on | Under the floor |
| Resetting the configuration, installing or upgrading packages, upgrading the RouterBOARD firmware | Takes the device away and changes what it is | Under the floor |

The open policy can run them all; there the consumer chooses the risk (COMMANDS §5, FILTER §7).

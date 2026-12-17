# 3. Filters and the open policy

A policy is either a filter the consumer builds, or the open policy, `all_free`, chosen by name.
Both carry an access level: read-only, or the writing level. The default is the safe one: a
filter, not the open policy, with secrets redacted; the consumer chooses the open policy on purpose,
in its own code (FILTER §1, SPEC §2.4).

## What the policy decides for a request

![Filters and the open policy](03-filters-and-open-policy.png)

- The policy decides two things per request: whether it may be sent, and what of the reply may be
  seen. A refused request ends in one of three refusals, and the refusal says which, and why: by
  the floor, by the policy, or for its level. None of them sends anything (FILTER §1).
- **For its level.** Read-only covers configuration, status and diagnostics; the writing level
  covers actions and writes as well. The write call is judged by its level before anything else:
  under a read-only policy it is refused for its level. Under the open policy at read-only, an
  action is refused for its level. A read-only filter cannot allow an action: it fails to build,
  so a request for one under it is refused by the policy. Never a silent downgrade to read-only,
  never a generic refusal (FILTER §1, §8, WRITE §0).
- **Default-deny.** An empty policy refuses every request; a menu is read only if the filter names
  it, alone or in a subtree (FILTER §2).
- **The floor** is refused under every filter: the device's accounts and their keys, files and
  backups, scripts and the scheduler, the live IPsec keys and the ZeroTier identity (FILTER §4.2);
  and operations such as resetting the configuration, installing or upgrading, shutting down,
  releasing a DHCP lease, running a script, the packet sniffer, sending e-mail and `fetch` to a
  file (FILTER §4.1, COMMANDS §5). A filter that names a floor menu fails to build; a subtree that
  contains one is accepted and does not cover it (FILTER §8).
- **What a filter can allow** (FILTER §8): the access level, a menu, a subtree, an operation beyond
  listing on one allowed entry where the level covers it (an action needs the writing level, or
  the filter fails to build), secrets shown for one allowed menu (never a subtree, never
  globally), and a selection of fields, each record keeping its state flags, and of records, in
  an allowed menu (SPEC §6.9). A record selection in a menu the filter also allows counting fails
  to build: the count would tell how many records the selection leaves out (COMMANDS §3).
- **Named sets** are offered: the named filters of [sketch 4](04-named-filters.md) and the
  inventory set, `Menu::INVENTORY` (FILTER §8).
- **The write call.** At the writing level, under a filter or the open policy, the write call
  answers that writing is not implemented yet, and sends nothing; no other filter, rule or check
  is applied to it ([sketch 6](06-write.md), WRITE §0).

## What `all_free` lifts, and what still holds

- `all_free` allows everything the catalogue offers at its access level, the floor menus and floor
  operations among them, and shows secrets in every reply (SPEC §1, FILTER §1, §7).
- Under the open policy everything is free: the crate does not hold the consumer's hand. What it
  lets through is the consumer's choice, never a fault of the crate (FILTER §7, WRITE §10.4).
- It has no selections: a consumer that wants less builds a filter (SPEC §6.9).
- The choice is visible: the policy reads back and describes itself as open (FILTER §7, §11).
- The access level, the typed request, the strict parser, the bounds and the masking of device
  text still hold under it (SPEC §7, FILTER §7).
- `/import`, `/undo`, `/redo` and Safe Mode are never used, under any policy (FILTER §4.1,
  WRITE §10.3).
- When writing is built, the flow of a change still runs under it: the before-state, the drift
  check, the verification and the outcome; the dead-man restore is offered, and the consumer
  decides (WRITE §10.4, §11).

# 4. The named filters

The named filters follow the groups as a staircase: each step allows what the one before it
allows, and one group more (COMMANDS §7).

![The named filters](04-named-filters.png)

| Named filter | What it allows |
|---|---|
| configuration | Listing every allowable menu, secrets redacted; read-only |
| status | Configuration, and every status operation; read-only |
| diagnostics | Status, and every diagnostic operation; read-only |
| actions | Diagnostics, and every action that neither cuts the management path nor takes the device away; the writing level |
| writing | Actions, and the write call, which answers that writing is not implemented yet; the writing level. When writing is built, the menus and fields a filter writes are still named one by one |

- **The two ends.** Below the named filters is nothing, `Policy::deny_all`; above them is
  everything, the open policy `all_free` at the writing level, which is not a filter (COMMANDS §7,
  FILTER §1, §7).
- **Each named filter is a filter.** The floor holds under it, secrets are redacted unless shown,
  and every guard of a filter applies. Only the open policy lifts them (COMMANDS §7, FILTER §7).
- **One line, then narrowed.** A consumer takes a sensible whole in one call and narrows what it
  returns with selections, or adds entries to it, with the building blocks of FILTER §8. A named
  filter allows the operations of its groups on every menu that has them. A consumer that wants
  fewer menus or operations names them one by one (COMMANDS §7).
- **Each grows with the catalogue, visibly**, as a subtree covers new menus under it; the
  changelog names what a release adds to each. A consumer that wants a fixed set names its menus
  and operations one by one (COMMANDS §7).
- **Access levels.** Read-only covers configuration, status and diagnostics; the writing level
  covers actions and writes as well, and a policy builds with it; until the write path is built it
  leads to the one write call, which answers that writing is not implemented yet (FILTER §1,
  WRITE §0).
- **In no named filter.** Rebooting takes the device away, so no named filter includes it; a
  filter allows it only by naming it, at the writing level (COMMANDS §5, §7). A stream is named by
  none of the named filters either; a filter allows it by name, and the open policy allows it
  (COMMANDS §6).
- **Each describes itself**, like any policy (COMMANDS §7, FILTER §11).

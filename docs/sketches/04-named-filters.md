# 4. The named filters

The named filters follow the groups as a staircase: each step allows what the one before it
allows, and one group more (COMMANDS §7).

![The named filters](04-named-filters.png)

- **Each named filter is a filter.** The floor holds under it, secrets are redacted unless shown,
  and every guard of a filter applies. Only the last step, the open policy at the writing level,
  lifts them (COMMANDS §7, FILTER §7).
- **One line, then narrowed.** A consumer takes a sensible whole in one call and narrows it from
  there with the building blocks of FILTER §8. A named filter allows the operations of its groups
  on every entry that has them (COMMANDS §7).
- **Each grows with the catalogue, visibly**, as a subtree covers new menus under it; the
  changelog names what a release adds to each. A consumer that wants a fixed set names its menus
  and operations one by one (COMMANDS §7).
- **Access levels.** Read-only covers configuration, status and diagnostics; the writing level
  covers actions and writes as well, and a policy builds with it; until the write path is built it
  leads to the one write call, which answers that writing is not implemented yet (FILTER §1,
  WRITE §0).
- **Rebooting** takes the device away, so it is not in "operations"; a filter allows it only by
  name, at the writing level (COMMANDS §5, §7).
- **Each describes itself**, like any policy (COMMANDS §7, FILTER §11).

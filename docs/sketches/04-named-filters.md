# 4. The named filters

The named filters follow the groups as a staircase: each step allows what the one before it
allows, and one group more (COMMANDS §7).

```mermaid
flowchart LR
    subgraph filters["Filters: the floor holds, secrets redacted unless shown"]
        nfNothing["nothing<br/>Policy::deny_all"]
        nfConfiguration["configuration<br/>listing every allowable menu<br/>read-only"]
        nfStatus["status<br/>and every status operation<br/>read-only"]
        nfDiagnostics["diagnostics<br/>and every diagnostic<br/>read-only"]
        nfOperations["operations<br/>and every action that neither cuts the<br/>management path nor takes the device away<br/>writing level"]
        nfWriting["writing<br/>and writing as WRITE allows it under a filter<br/>writing level"]
    end
    subgraph wayOut["The open policy"]
        nfEverything["everything<br/>all_free at the writing level"]
    end
    nfNothing --> nfConfiguration --> nfStatus --> nfDiagnostics --> nfOperations --> nfWriting --> nfEverything
```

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
  covers actions and writes as well. The writing level is implemented with the first action; until
  then a policy with it fails to build as not implemented (FILTER §1, COMMANDS §8).
- **Rebooting** takes the device away, so it is not in "operations"; a filter allows it only by
  name, at the writing level (COMMANDS §5, §7).
- **Each describes itself**, like any policy (COMMANDS §7, FILTER §11).

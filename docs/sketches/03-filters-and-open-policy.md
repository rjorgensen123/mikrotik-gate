# 3. Filters and the open policy

A policy is either a filter the consumer builds, or the open policy, `all_free`, chosen by name.
Both carry an access level: read-only, or the writing level (FILTER §1).

## What the policy decides for a request

```mermaid
flowchart TB
    req["Request: catalogue entry + operation"]
    kind{"Which policy?"}
    judge{"The filter judges"}
    byFloor["Refused by the floor<br/>nothing sent"]
    byPolicy["Refused by the policy<br/>nothing sent"]
    sentFilter["Sent<br/>reply: selections applied,<br/>secrets redacted unless shown for this menu"]
    sentOpen["Sent<br/>reply: no selections,<br/>no field redacted"]

    req --> kind
    kind -->|"a filter"| judge
    judge -->|"under the floor"| byFloor
    judge -->|"not allowed by the filter"| byPolicy
    judge -->|"allowed, and not under the floor"| sentFilter
    kind -->|"all_free"| sentOpen
```

- The policy decides two things per request: whether it may be sent, and what of the reply may be
  seen. A refusal says which of the two refusals it is, and why (FILTER §1).
- **Default-deny.** An empty policy refuses every request; a menu is read only if the filter names
  it, alone or in a subtree (FILTER §2).
- **The floor** is refused under every filter: the device's accounts and their keys, files and
  backups, scripts and the scheduler, the live IPsec keys and the ZeroTier identity (FILTER §4.2);
  and operations such as resetting the configuration, installing or upgrading, running a script,
  the packet sniffer (FILTER §4.1), shutting down and releasing a DHCP lease (COMMANDS §5). A
  filter that names a floor menu fails to build; a subtree that contains one is accepted and does
  not cover it (FILTER §8).
- **What a filter can allow** (FILTER §8): a menu, a subtree, an operation beyond listing on one
  allowed entry, secrets shown for one allowed menu (never a subtree, never globally), and a
  selection of fields, each record keeping its state flags, and of records, in an allowed menu
  (SPEC §6.9).
- **Named sets** are offered: the named filters of [sketch 4](04-named-filters.md) and the
  inventory set, `Menu::INVENTORY` (FILTER §8).

## What `all_free` lifts, and what still holds

```mermaid
flowchart LR
    subgraph lifted["Lifted by all_free: the access"]
        l1["Default-deny"]
        l2["The floor, for what the catalogue offers:<br/>floor menus and floor operations"]
        l3["Redaction of secret fields"]
        l4["For writing: the write floor, and the<br/>dead-man restore as a requirement"]
    end
    subgraph holds["Still holds under all_free: the form"]
        h1["The access level:<br/>read-only runs what the catalogue offers at read-only,<br/>the writing level runs everything"]
        h2["The typed request: catalogue entries and operations,<br/>checked values in the places the catalogue defines"]
        h3["What the catalogue does not offer stays inexpressible:<br/>import, undo, show-sensitive, file arguments, file transfer"]
        h4["The strict parser and the bound on output,<br/>a read takes only its own command's output"]
        h5["The masking of device text in errors"]
        h6["What the device account itself withholds"]
        h7["For writing: the value form and the flow of a change"]
    end
```

- `all_free` allows everything the catalogue offers at its access level, the floor menus and floor
  operations among them, and shows secrets in every reply (SPEC §1, FILTER §1, §7).
- Under the open policy everything is free: the crate does not hold the consumer's hand. What it
  lets through is the consumer's choice, never a fault of the crate (FILTER §7, WRITE §10.4).
- It has no selections: a consumer that wants less builds a filter (SPEC §6.9).
- The choice is visible: the policy reads back and describes itself as open (FILTER §7, §11).
- `/import`, `/undo`, `/redo` and Safe Mode are never used, under any policy (FILTER §4.1,
  WRITE §10.3).
- For writing, the flow of a change still runs under it: the before-state, the drift check, the
  verification and the outcome; the dead-man restore is offered, and the consumer decides
  (WRITE §10.4, §11).

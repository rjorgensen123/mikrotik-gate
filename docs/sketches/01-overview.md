# 1. Overview

What a consumer hands the crate, what the crate does with it, and what comes back.

```mermaid
flowchart LR
    consumer["Consumer program<br/>states its policy in its own source"]
    subgraph gate["mikrotik-gate"]
        policy["Policy<br/>an access level and what it allows,<br/>fixed for the session"]
        session["Session<br/>one device"]
    end
    ssh["SSH<br/>pinned host key"]
    device["RouterOS device<br/>v6 or v7"]

    consumer -->|"typed request"| policy
    policy -->|"allowed"| session
    policy -->|"refused: nothing sent"| consumer
    session -->|"one command the crate built"| ssh
    ssh --> device
    device -->|"output"| ssh
    ssh --> session
    session -->|"reply: records"| consumer
    session -->|"absent: no such menu"| consumer
    session -->|"for an action: what the device did"| consumer
    session -->|"error"| consumer
```

- The consumer opens a session with a policy: an access level, and the menus and operations it
  allows, what it selects and where it may see secrets. The policy is fixed for the session and
  cannot be widened or replaced (SPEC §1, §2.2, §5.7).
- A request is a catalogue entry and one of its operations, as typed values. A configuration menu
  has listing; a command such as `ping` or `reboot` is an entry of its own whose only operation is
  its command (SPEC §6.1, §6.2).
- The consumer never writes command text. It gives checked values only in the places the catalogue
  defines: a target, a bound as a number, a record's identity, a change's field values
  (SPEC §6.1).
- The policy judges every request before the transport is touched. A refused request sends nothing
  (SPEC §5.3, FILTER §1).
- An allowed request becomes one command, on one line, built from the crate's own text and the
  checked values, and sent over SSH to a device whose host key is pinned (SPEC §5.4, §6.3).
- What comes back: a reply with records, as the device gave them, secrets redacted (SPEC §6.5,
  §8.2); the absent outcome, when the device has no such menu (SPEC §6.6); for an action, what the
  device did (COMMANDS §2); or an error the consumer tells apart without reading text: policy,
  transport, device, protocol or timeout (SPEC §9.1).
- The crate returns what the device says, with no model layer on top (SPEC §2.3).

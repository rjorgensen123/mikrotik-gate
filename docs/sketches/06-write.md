# 6. One write from start to end

WRITE.md sets the direction and the frame for writing. A write needs the writing level, which is
implemented with the first action; until then a policy with it fails to build as not implemented
(FILTER §1, WRITE §10.1).

## The flow of one change

A change is one operation on one record of one menu. The record is named by its identity, a
checked value of its own form, an asterisk followed by hexadecimal digits (`*1A`), never by its
position (SPEC §6.1, WRITE §6).

```mermaid
flowchart TB
    s1["Step 1: Compute and judge<br/>the change is a typed value, the policy judges it"]
    refused["Refused<br/>nothing sent"]
    s2["Step 2: Read the before-state<br/>kept inside the crate, secrets included"]
    s3["Step 3: Show<br/>the change and the before-state, redacted"]
    s4{"Step 4: Re-read and compare<br/>with the before-state as the device wrote it"}
    drift["Drift<br/>nothing sent"]
    place["If used: place the dead-man restore<br/>the inverse of the change,<br/>its time from the device's own clock"]
    s5["Step 5: Send the one change"]
    s6["Step 6: Read back and verify"]
    probe["Check the management path<br/>over a new pinned connection"]
    callOff["Call off the restore"]
    s7["Step 7: Report the outcome<br/>with the inverse of the change"]

    s1 -->|"policy or value form refuses"| refused
    s1 -->|"allowed"| s2
    s2 --> s3
    s3 -->|"in one call, or after an approval"| s4
    s4 -->|"different"| drift
    s4 -->|"the same"| s5
    place -.->|"placed before the change"| s5
    s5 --> s6
    s6 -->|"verified, restore in place"| probe
    s6 -->|"otherwise"| s7
    probe --> callOff
    callOff --> s7
```

- **Compute and judge.** Nothing is computed, widened or reordered after the judgement; what is
  sent is what was judged and shown (WRITE §3, §6).
- **The write's own reads are part of the judged change:** the record before and after, the change
  history, and the device's clock for a dead-man restore. What they return is redacted under the
  policy like any reply (FILTER §3, WRITE §6, §9, §11).
- **Show.** The crate offers a flow in one call and a flow in two steps with an approval between
  them; whether a person approves is the consumer's choice (WRITE §6).
- **Re-read and compare** against the before-state as the device wrote it, not as it was shown, so
  a change inside a redacted value is seen. Any difference is drift, and nothing is sent (WRITE §6).
- **Read back and verify** that the record holds what the change meant to leave, and that the
  fields it did not name are as they were (WRITE §6).
- **The restore** is placed before the change and removed after verification; it is called off
  only after the management path has been checked over a new connection, pinned like the first.
  The outcome says whether it is still in place (WRITE §11).
- **A change set** is applied in order, one change at a time, each through the whole flow, and
  stops at the first change that does not end as applied and verified. The crate does not undo by
  itself (WRITE §6). The outcomes are in [sketch 7](07-write-outcomes.md).

## When the dead-man restore is used

```mermaid
flowchart TB
    change["A change"]
    policy{"Which policy?"}
    marked{"A menu marked as able to<br/>cut the management path?"}
    required["Required<br/>cannot be turned off"]
    restoreOptional["Off by default<br/>the consumer may turn it on"]
    placeable{"Can the restore be placed?"}
    refused["Refused<br/>nothing sent"]
    withRestore["The change is made<br/>with the restore"]
    choice["The consumer's choice,<br/>for every change, the risky ones included"]

    change --> policy
    policy -->|"a filter"| marked
    marked -->|"yes"| required
    marked -->|"no"| restoreOptional
    required --> placeable
    placeable -->|"no, the scheduler is disabled"| refused
    placeable -->|"yes"| withRestore
    policy -->|"all_free"| choice
```

- The crate offers the restore on every write. Under a filter it is required for a change to a
  menu that can cut the management path, and the change is refused where the restore cannot be
  placed; every other change has it off by default. Under the open policy the consumer decides
  (WRITE §10.3, §10.4, §11).
- The consumer sets how long the device waits before it restores; the default is 600 seconds
  (WRITE §11).
- The restore is the crate's own scheduler entry, holding only the inverse of the changes it
  covers; no request can shape it. It is the one command built from values the device gave, each
  value held to the form of WRITE §7.2 (SPEC §6.3, WRITE §10.4).
- What it cannot do is stated: it restores over a change someone else made to the same records in
  the meantime, it does not run if the device is down at its time, and its own removal can fail
  (WRITE §11).
- An action has no inverse, so the restore cannot bring the device back from one; the actions
  under a filter are in [sketch 2](02-groups.md) (COMMANDS §5).

# 6. One write from start to end

WRITE.md sets the direction and the frame for writing. A write needs the writing level, and a policy
builds with it. Until the write path is built, the one write call answers that writing is not
implemented yet, and sends nothing (FILTER §1, WRITE §0).

## The flow of one change

A change is one operation on one record of one menu. The record is named by its identity, a
checked value of its own form, an asterisk followed by hexadecimal digits (`*1A`), never by its
position (SPEC §6.1, WRITE §6).

![One write from start to end](06-write.png)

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

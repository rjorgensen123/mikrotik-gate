# 6. One write from start to end

WRITE.md sets the direction and the frame for writing. The first part of the drawing is the write
call as it is now; the rest is the flow WRITE.md sets for when the write path is built.

![One write from start to end](06-write.png)

## The write call, until the write path is built

- **The crate offers one write call.** It is the only way to ask for a write or a change of the
  device's configuration, and it takes the menu the write would change. Actions are operations of
  their own, not writes ([sketch 10](10-action-outcomes.md), WRITE §0).
- **One write filter leads to it:** a policy at the writing level, a filter or the open policy.
  Under a read-only policy the write call is refused for its level before anything else is looked
  at (WRITE §0, FILTER §1).
- **It answers that writing is not implemented yet**, in one plain error, and sends nothing. No
  other filter, rule or check is applied to it (WRITE §0).
- **Reading, status and diagnostics are not affected** (WRITE §0).
- The write call, its answer and the error go when the first write is built (WRITE §0, §15).

## When the write path is built: the flow of one change

A change is one operation on one record of one menu. The record is named by its identity, a
checked value of its own form, an asterisk followed by hexadecimal digits (`*1A`), never by its
position (SPEC §6.1, WRITE §6).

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

## When the write path is built: when the dead-man restore is used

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

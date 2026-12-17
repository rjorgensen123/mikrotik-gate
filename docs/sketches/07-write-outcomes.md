# 7. The outcomes of a write

A write, once the write path is built, ends in one of these outcomes, told apart without reading
text (WRITE §8). Until then, the one write call answers that writing is not implemented yet
([sketch 6](06-write.md), WRITE §0).

![The outcomes of a write](07-write-outcomes.png)

| Outcome | Sent | What it tells the consumer about the device |
|---|---|---|
| Refused | no | The policy or the form refused the change |
| Drift | no | The record was not as judged; carries the before-state and the fresh state |
| Applied and verified | yes | The change went in, and the record reads back as meant |
| Applied, different | yes | The change went in, and the record reads back otherwise; carries both |
| Applied, unverified | yes | The change went in, and the read-back failed |
| Refused by the device | yes | The device said no; whether anything changed is as established for that error form |
| Unknown | yes | No answer that could be read came back |
| Applied in part | yes | A change set stopped part-way |

- **Unknown is never failed and never done.** After a change that got no answer, the session
  refuses every further request with nothing sent; finding out is done on a new session (WRITE §3,
  §9).
- **Every outcome after something was sent carries the inverse** of what went in, as typed changes
  the consumer can show, judge and send (WRITE §8).
- **Device content** in an outcome is only what the strict parser accepted, redacted under the
  session's policy (WRITE §8).
- **A change set** stops at the first change that does not end as applied and verified. What
  happens to the changes already applied is the consumer's decision; the crate does not undo by
  itself (WRITE §6, §13).

# 7. The outcomes of a write

A write ends in one of these outcomes, told apart without reading text (WRITE §8).

```mermaid
flowchart TB
    write["A change"]
    sent{"Was anything sent?"}
    why{"Why not?"}
    answer{"A readable answer<br/>from the device?"}
    readBack{"The read-back"}
    refused["Refused<br/>the policy or the form said no"]
    drift["Drift<br/>carries the before-state and the fresh state"]
    unknown["Unknown<br/>the session sends nothing more"]
    byDevice["Refused by the device<br/>in an established error form"]
    unverified["Applied, unverified"]
    verified["Applied and verified"]
    different["Applied, different<br/>carries both"]
    inPart["Applied in part<br/>which changes went in, which failed,<br/>which were not sent"]

    write --> sent
    sent -->|"no"| why
    why -->|"refused before sending"| refused
    why -->|"the record was not as judged"| drift
    sent -->|"yes"| answer
    answer -->|"no answer"| unknown
    answer -->|"the device said no"| byDevice
    answer -->|"applied"| readBack
    readBack -->|"could not be read"| unverified
    readBack -->|"as meant"| verified
    readBack -->|"otherwise"| different
    verified -->|"next change in a change set"| write
    stops["In a change set: a change that does<br/>not end as applied and verified"]
    stops --> inPart
```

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

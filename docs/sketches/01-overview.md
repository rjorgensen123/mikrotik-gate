# 1. Overview

What a consumer hands the crate, what the crate does with it, and what comes back.

![Overview](01-overview.png)

- The consumer opens a session with a policy: an access level, and the menus and operations it
  allows, what it selects and where it may see secrets. The policy is fixed for the session and
  cannot be widened or replaced (SPEC §1, §2.2, §5.7).
- **The defaults are the safe ones**, and the consumer overrides them on purpose, in its own code:
  a filter, not the open policy; secrets redacted; a small count and a short duration for an
  operation that sends or waits; a time limit on every request and on the session. Every value
  has an upper bound the crate keeps; a value outside its range is refused when it is made, never
  clamped (SPEC §2.4).
- A request is a catalogue entry and one of its operations, as typed values. A configuration menu
  has listing; a command such as `ping` or `reboot` is an entry of its own whose only operation is
  its command (SPEC §6.1, §6.2).
- The consumer never writes command text. It gives checked values only in the places the catalogue
  defines: a target, a bound as a number, a record's identity, a change's field values
  (SPEC §6.1).
- The policy judges every request before the transport is touched. A refused request sends
  nothing, and the refusal says whether it was refused by the floor, by the policy, or for its
  level (SPEC §5.3, FILTER §1).
- An allowed request becomes one command, on one line, built from the crate's own text and the
  checked values, and sent over SSH to a device whose host key is pinned (SPEC §5.4, §6.3).
- What comes back: a reply with records, as the device gave them, secrets redacted (SPEC §6.5,
  §8.2); the absent outcome, when the device has no such menu (SPEC §6.6); for an action, what the
  device did ([sketch 10](10-action-outcomes.md), COMMANDS §5); for a stream, records as they
  come until a bound ends it ([sketch 9](09-stream.md), COMMANDS §6); or an error the consumer
  tells apart without reading text: policy, transport, device, protocol or timeout (SPEC §9.1).
- Until the write path is built, the one write call answers that writing is not implemented yet,
  and sends nothing ([sketch 6](06-write.md), WRITE §0).
- The crate returns what the device says, with no model layer on top (SPEC §2.3).

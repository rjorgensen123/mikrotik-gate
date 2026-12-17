# 5. A request from start to end

One request, from the consumer's typed values to what comes back, with every place it can end
otherwise. Listing, status operations and diagnostics return records. An action returns what the
device did, in [sketch 10](10-action-outcomes.md); a stream hands over records as they come, in
[sketch 9](09-stream.md); a write goes to the one write call, in [sketch 6](06-write.md).

## A request that returns records

![A request from start to end](05-request.png)

- **The request** is typed values. The consumer gives a value only where the catalogue defines a
  place for one, one value per place: a target (an interface, an address, an address range, a MAC
  address, a URL; `wol` has two places), or a bound, which is a number. A target is checked when it
  is made, against a narrow character set and the form of its kind, and written in double quotes by
  the crate; a bound outside its range is refused when it is made, never clamped (SPEC §6.1,
  COMMANDS §2).
- **The policy** is asked before the transport is touched. A refusal by the floor, by the policy or
  for its level means the device saw nothing, and says which of them it is
  ([sketch 3](03-filters-and-open-policy.md), SPEC §5.3, §9.3, FILTER §1).
- **The entry** is chosen by the version and platform read at open, as part of building the
  command, which exists only once the policy has allowed the request (SPEC §5.3, §6.2, §6.3); see
  [sketch 8](08-version-and-platform.md).
- **The command** is one line, built from the catalogue's path, the operation's fixed words and
  the checked values, with output complete, unpaged and independent of the terminal (SPEC §6.3).
- **The time limits.** The session's time limit for a request ends any operation that runs past
  it, as a timeout (SPEC §5.7, COMMANDS §2).
- **The bound.** A reply larger than the bound is refused, not truncated (SPEC §6.8).
- **The parser** is strict: what it cannot place fails the whole reply (SPEC §6.4). A "bad
  command" gives the absent outcome only for the path word the catalogue allows to be missing;
  every other one is an error (SPEC §6.6).
- **The output form.** The catalogue names the form of each operation's output, and each is read
  as strictly as the others; a form that does not match is an error, never a guessed reply
  (COMMANDS §2a):

  | Form | Read as | Used by |
  |---|---|---|
  | list, properties | Records | Listing, statistics, `monitor … once`, the status tables |
  | count | One record with one field, `count` | `print count-only` |
  | properties, as frames | One record, the last frame; a field name the frame already holds begins a new frame | `cable-test`, `bandwidth-test`, `check-for-updates` |
  | table | One record per row, its fields named by the header; an optional last line of `name=value` pairs as one record of its own, the summary; a table the device redraws is read as frames, and the reply is the last | `ping`, `traceroute`, `torch`, `ip-scan`, `mac-scan` |
  | empty | An empty reply | Actions that print nothing when they succeed |
  | fetched | One record; `data` is the body as text, and when `data` is 64512 bytes long the reply says the body may be cut (COMMANDS §4) | `fetch` into memory |

  Output the device redraws while the operation runs is read as frames; only cursor movement and
  clearing a line are refused, as control sequences (COMMANDS §2a).
- **The order after parsing is fixed:** keep the selected records, remove the fields outside the
  selection, then redact (SPEC §6.9). Selections exist only in a filter; under the open policy no
  field is redacted (FILTER §7).
- **What an error may carry** from the device: complete records the parser accepted, redacted, for
  a timeout or a protocol error; the recognised error message for a device error; and the masked
  shape of what could not be read for a protocol error. Unparsed device text never reaches the
  consumer (SPEC §9.2).

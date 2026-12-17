# 5. A request from start to end

One request, from the consumer's typed values to what comes back, with every place it can end
otherwise. Listing, status operations and diagnostics return records; an action returns what the
device did. A write has its own flow, in [sketch 6](06-write.md).

## A request that returns records

```mermaid
flowchart TB
    start["Consumer: typed request<br/>catalogue entry + operation +<br/>checked values in the places the catalogue defines"]
    judge{"The policy judges"}
    refused["Policy error: refused<br/>the device sees nothing"]
    entry{"The entry for the device's<br/>version and platform"}
    absentVersion["Absent: the version is why<br/>nothing sent"]
    notSent["Not sent<br/>the version, or on v7 the platform,<br/>cannot be told"]
    command["The crate builds one command, one line,<br/>from its own text and the checked values"]
    transport["SSH: the command goes to the device"]
    transportError["Transport error"]
    timeout["Timeout error"]
    bound{"Within the bound on output?"}
    tooLarge["Error: refused, not truncated"]
    parse{"The strict parser"}
    protocolError["Protocol error<br/>masked shape, never a value"]
    deviceError["Device error<br/>recognised message, made printable"]
    absentDevice["Absent: the device answered so"]
    keepRecords["Keep the selected records"]
    keepFields["Remove the fields outside the field selection"]
    redact["Redact secret fields<br/>unless shown for this menu"]
    reply["Reply: the path and its records,<br/>in the device's order"]

    start --> judge
    judge -->|"under the floor, or not allowed"| refused
    judge -->|"allowed"| entry
    entry -->|"no entry for this major version"| absentVersion
    entry -->|"cannot choose"| notSent
    entry -->|"entry found"| command
    command --> transport
    transport -->|"network, SSH or channel failure"| transportError
    transport -->|"a time limit runs out"| timeout
    transport -->|"output"| bound
    bound -->|"no"| tooLarge
    bound -->|"yes"| parse
    parse -->|"output it cannot place"| protocolError
    parse -->|"device error in an established form"| deviceError
    parse -->|"bad command naming the path word<br/>the catalogue allows to be missing"| absentDevice
    parse -->|"records"| keepRecords
    keepRecords --> keepFields
    keepFields --> redact
    redact --> reply
```

- **The request** is typed values. The consumer gives a value only where the catalogue defines a
  place for one, one value per place: a target (an interface, an address, an address range, a MAC
  address, a URL; `wol` has two places), or a bound, which is a number. A target is checked when it
  is made, against a narrow character set and the form of its kind, and written in double quotes by
  the crate (SPEC §6.1, COMMANDS §2).
- **The policy** is asked before the transport is touched. A refusal by the floor or by the policy
  means the device saw nothing (SPEC §5.3, §9.3, FILTER §1).
- **The entry** is chosen by the version and platform read at open, as part of building the
  command, which exists only once the policy has allowed the request (SPEC §5.3, §6.2, §6.3); see
  [sketch 8](08-version-and-platform.md).
- **The command** is one line, built from the catalogue's path, the operation's fixed words and
  the checked values, with output complete, unpaged and independent of the terminal (SPEC §6.3).
- **The bound.** A reply larger than the bound is refused, not truncated (SPEC §6.8).
- **The parser** is strict: what it cannot place fails the whole reply (SPEC §6.4). A "bad
  command" gives the absent outcome only for the path word the catalogue allows to be missing;
  every other one is an error (SPEC §6.6).
- **The order after parsing is fixed:** keep the selected records, remove the fields outside the
  selection, then redact (SPEC §6.9). Selections exist only in a filter; under the open policy no
  field is redacted (FILTER §7).
- **What an error may carry** from the device: complete records the parser accepted, redacted, for
  a timeout or a protocol error; the recognised error message for a device error; and the masked
  shape of what could not be read for a protocol error. Unparsed device text never reaches the
  consumer (SPEC §9.2).

## What an action returns

```mermaid
flowchart TB
    sendAction["The action's command is sent"]
    answer{"The device's answer"}
    done["Done"]
    byDevice["Refused by the device<br/>in an established error form"]
    unknown["Unknown<br/>no answer came"]
    wentAway["Sent, and the device went away"]

    sendAction --> answer
    answer -->|"done"| done
    answer -->|"the device said no"| byDevice
    answer -->|"no answer"| unknown
    answer -->|"an action that takes the device away:<br/>the connection ends as it goes down"| wentAway
```

- An action is judged and built as above; what comes back is what the device did: done, refused by
  the device in an established error form, or unknown when no answer came (COMMANDS §2).
- An action that takes the device away, such as a reboot, ends the connection as the device goes
  down; its outcome says that the action was sent and the device went away, never a bare transport
  error (COMMANDS §2).

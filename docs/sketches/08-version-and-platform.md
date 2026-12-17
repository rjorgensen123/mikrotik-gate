# 8. Version and platform

The session reads the device's version and architecture once, at open, and chooses each menu's
catalogue entry by them. The consumer does not choose (SPEC §5.7, §6.2).

## At open

```mermaid
sequenceDiagram
    participant C as Consumer
    participant G as mikrotik-gate
    participant D as RouterOS device
    C->>G: open a session with a policy
    G->>D: SSH key exchange
    D-->>G: host key
    Note over G: compared with the pinned key before the password is sent
    G->>D: log in
    G->>D: read /system/resource with one fixed command
    D-->>G: output
    Note over G: keeps version and architecture-name, discards the rest
    alt the read fails
        G-->>C: the session does not open
    else the read succeeds
        G-->>C: an open session, with the version in its facts
    end
```

- This is the one read the crate makes that the consumer did not request (SPEC §5.7, FILTER §3).
- `version` is kept as the device wrote it, channel included; `architecture-name` tells a platform
  whose output differs. None of the other values is returned or logged (SPEC §5.7).
- The crate refuses no RouterOS version (SPEC §4.3).

## For each request

```mermaid
flowchart TB
    request["An allowed request for a menu"]
    byVersion{"Does the menu's entry<br/>differ by major version?"}
    versionKnown{"Can the session tell<br/>the major version?"}
    versionFails["Not sent<br/>the request fails"]
    hasEntry{"An entry for this<br/>major version?"}
    absentVersion["Absent: the version is why,<br/>and it is named<br/>nothing sent"]
    byPlatform{"Does the entry differ<br/>by platform?"}
    platformKnown{"Can the session tell<br/>the platform?"}
    platformNotSent["Not sent"]
    sendEntry["Send the chosen entry's command"]
    deviceAnswer{"The device's answer"}
    absentDevice["Absent: the device answered so"]
    errorOut["Device error or protocol error"]
    reply["Reply"]

    request --> byVersion
    byVersion -->|"no"| byPlatform
    byVersion -->|"yes"| versionKnown
    versionKnown -->|"no"| versionFails
    versionKnown -->|"yes"| hasEntry
    hasEntry -->|"no"| absentVersion
    hasEntry -->|"yes"| byPlatform
    byPlatform -->|"no"| sendEntry
    byPlatform -->|"yes, on v6: the one v6 entry"| sendEntry
    byPlatform -->|"yes, on v7"| platformKnown
    platformKnown -->|"no"| platformNotSent
    platformKnown -->|"yes"| sendEntry
    sendEntry --> deviceAnswer
    deviceAnswer -->|"bad command naming the path word<br/>the entry allows to be missing"| absentDevice
    deviceAnswer -->|"any other bad command, or output it cannot place"| errorOut
    deviceAnswer -->|"records"| reply
```

- **By major version.** Where a menu's path or output differs between v6 and v7, the entry holds
  one for each, and the menu is the same typed value to the consumer. BGP is one: its sessions on
  v7, its peers on v6 (SPEC §6.2, §11.2.1).
- **By platform.** `/system/health` is a list of named values on v7 hardware, and one record on x86
  (CHR among them) and on every v6 platform (SPEC §6.2).
- **Never by guessing.** The crate never maps one version's menu onto the other's; when it cannot
  tell, it does not send (SPEC §6.2).
- **Two kinds of absent.** Absent by version is given without asking the device, and names the
  version; absent from the device is given only when the device's error names exactly the path
  word the catalogue allows to be missing, such as `routerboard` on CHR and x86 in v7, or `ipv6` on
  v6 without the IPv6 package. Every other "bad command" is an error (SPEC §6.6).
- **Absent is its own outcome**, neither an empty menu nor an error (SPEC §6.6).

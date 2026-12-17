# 8. Version and platform

The session reads the device's version and architecture once, at open, and chooses each menu's
catalogue entry by them. The consumer does not choose (SPEC §5.7, §6.2).

## At open

![Version and platform](08-version-and-platform.png)

- This is the one read the crate makes that the consumer did not request (SPEC §5.7, FILTER §3);
  when writing is built, a write reads more, as part of the change the policy judged.
- `version` is kept as the device wrote it, channel included; `architecture-name` tells a platform
  whose output differs. None of the other values is returned or logged (SPEC §5.7).
- The crate refuses no RouterOS version (SPEC §4.3).

## For each request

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

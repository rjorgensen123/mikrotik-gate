# mikrotik-gate

**In short:** a small building block that lets a program read configuration and state from
MikroTik RouterOS devices — v6 and v7 — through a policy the program cannot get around.

Its choices follow one thought: safe defaults the consumer can override. Where the crate
chooses, it chooses the safe value — a filter rather than the open policy, secrets redacted,
small counts and short durations, a time limit on every request and on the session. Every value
has an upper bound the crate keeps: a value outside it is refused, never clamped. The consumer
overrides a default on purpose, in its own code: another value within the bounds, or, beyond
the filters, the open policy `all_free`.

## Why does it exist?

Because a program that can reach the network can also damage it.

The usual approach is to let the application that has the intent also hold the connection.
Then everything that can go wrong in that application — a bug, a new caller, unexpected
input, an operator in a hurry — ends up pointed at live equipment, and the network does not
get a second chance.

mikrotik-gate pulls the connection out into a small module that does nothing but talk to the
device, and puts a policy in front of it. The consumer decides the policy in its own source
and hands it over. After that, nothing the consumer's code can construct reaches the device
unless the policy already allowed it.

## What does it talk to?

MikroTik RouterOS, v6 and v7, over **SSH** (port 22 by default). RouterOS does not offer NETCONF or a YANG
model; of the interfaces it does offer, SSH is the one that works against an unmodified device
without sending the password in clear and without a certificate on the device:

| Interface | Available in | What it is |
|---|---|---|
| **SSH** | v6 and v7 | The command line. What this crate reads through |
| **API** | v6 and v7 (TCP 8728, TLS on 8729) | MikroTik's binary protocol; a candidate for a later transport, over TLS only |
| **REST** | v7 only (HTTPS) | A JSON wrapper around the same API |
| **SNMP** | v6 and v7 | Standard and MikroTik MIBs; not a channel this crate uses |

The surveys in [`spec/`](../spec/) describe each of these in detail, with sources, and map
where a device's identity, model, interfaces, bonding and addresses are found in v6 and v7.

## What it does

- **Reads menus through a policy.** The program names the menus it may read — `/system/identity`,
  `/interface`, `/ip/address` and the rest of the crate's catalogue — and the crate refuses
  everything else before anything is sent.
- **Refuses a floor under every filter:** the device's accounts, files and backups, scripts and
  the scheduler, the live IPsec keys and the ZeroTier identity. The one way out is the open
  policy, `all_free`, chosen by name: it reads every catalogued menu that has a read and hides no
  secret.
- **Returns what the device says.** Each menu's records, field by field, as the device gave them,
  with their state flags; or the plain fact that a menu does not exist on this device.
- **Hides secrets.** The crate's own list of secret fields is applied to every reply, unless a
  filter shows secrets for that one menu, or the policy is the open policy.
- **Checks who it talks to.** The device's host key is pinned, and checked before the password is
  sent. Learning the key takes no password at all.

The guide is [`Usage.md`](Usage.md); the policy rules are in [`Filter.md`](Filter.md); the exact
surface is in [`API.md`](API.md); independent reviews are recorded in [`Reviews.md`](Reviews.md).
Functional sketches of how the crate works, seen from the outside, are in
[`sketches/`](sketches/README.md).

## What it does not do

- **It does not invent a model of RouterOS.** RouterOS has none to offer; what the device
  reports is what the consumer gets.
- **It does not write to the device yet.** Its one write call answers that writing is not
  implemented yet. Reading comes first. RouterOS applies every change at
  once, with no candidate configuration and no commit, so writing is a separate concern.
- **It does not decide what the data means.** Which device is which, and where the data goes
  next, is the consumer's business.
- **It does not manage credentials.** The consumer supplies them for each session.
- **It does not pool, retry or schedule.** One session, one device, one task.

## Author

**Roger Jørgensen** — rogerj@gmail.com

The code and documentation are written by Claude AI (Opus and Fable).

## License

Open source: **MIT / Apache-2.0** — your choice. Free to use and build on.

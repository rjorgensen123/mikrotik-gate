# mikrotik-gate

**In short:** a small building block that lets a program read configuration and state from
MikroTik RouterOS devices — v6 and v7 — through a policy the program cannot get around.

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

MikroTik RouterOS, v6 and v7. RouterOS does not offer NETCONF or a YANG model; it offers its
own interfaces:

| Interface | Available in | What it is |
|---|---|---|
| **API** | v6 and v7 (TCP 8728, TLS on 8729) | MikroTik's binary protocol: structured key/value replies, everything the console can print |
| **REST** | v7 only (HTTPS) | A JSON wrapper around the same API |
| **SSH** | v6 and v7 | The command line; the only way to get the full configuration as text directly (`/export`) |
| **SNMP** | v6 and v7 | Standard and MikroTik MIBs; read-only apart from a few fixed objects |

The surveys in [`spec/`](../spec/) describe each of these in detail, with sources, and map
where a device's identity, model, interfaces, bonding and addresses are found in v6 and v7.

## What it does not do

- **It does not invent a model of RouterOS.** RouterOS has none to offer; what the device
  reports is what the consumer gets.
- **It does not write to the device.** Reading comes first. RouterOS applies every change at
  once, with no candidate configuration and no commit, so writing is a separate concern.
- **It does not decide what the data means.** Which device is which, and where the data goes
  next, is the consumer's business.
- **It does not manage credentials.** The consumer supplies them for each session.

## Author

**Roger Jørgensen** — rogerj@gmail.com

The code and documentation are written by Claude AI (Opus and Fable).

## License

Open source: **MIT / Apache-2.0** — your choice. Free to use and build on.

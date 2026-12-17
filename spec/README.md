# The specification of mikrotik-gate

These documents say why mikrotik-gate exists, what it is, and the frame it is built in. They are
not the design of the code: how something is built is the developer's to decide, and belongs in
[`DEVELOPMENT.md`](../DEVELOPMENT.md). The contract with the outside world is
[`docs/API.md`](../docs/API.md).

| Document | What it holds |
|---|---|
| [SPEC.md](SPEC.md) | the specification: the purpose and the principle, the scope, the devices, the transport, requests and replies, the policy in summary, secrets and redaction, errors and failing closed, the testing frame, the first release, later directions, non-goals, dependencies and versioning |
| [FILTER.md](FILTER.md) | the policy model: what the policy decides, default-deny, the floor no filter can open, the sensitive fields, fields the crate does not know, the open policy `all_free`, what a consumer can allow, redaction, and the rationale |
| [COMMANDS.md](COMMANDS.md) | status, diagnostics, actions and streams: the groups, what every operation in them must satisfy, the output forms, named filters and the order of introduction |
| [WRITE.md](WRITE.md) | writing configuration: why it is its own concern on RouterOS, the principles, what "safe" can mean, the change, its outcomes, what the policy must express, the dead-man restore and the order of introduction |
| [THREAT-MODEL.md](THREAT-MODEL.md) | the threat model: what the crate protects, who is on the other side, what it promises against each, what is the consumer's, what it does not do, the assumptions and the known limits |
| [SURVEY-management-interfaces.md](SURVEY-management-interfaces.md) | the interfaces MikroTik offers for automation, on RouterOS and SwOS, cited as **MI §n** |
| [SURVEY-routeros-data-points.md](SURVEY-routeros-data-points.md) | where hostname, model, interfaces, bonding and IP addresses are in RouterOS v6 and v7, cited as **DP §n** |

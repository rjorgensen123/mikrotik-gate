# mikrotik-gate — a narrow client for MikroTik RouterOS

> **This repository is a mirror.** Development happens elsewhere and is pushed here;
> every sync overwrites what is here, so a pull request cannot be merged and a commit
> made here is lost. Issues are read — see [CONTRIBUTING.md](CONTRIBUTING.md) for the
> form a change has to arrive in, and [SECURITY.md](SECURITY.md) for vulnerabilities.

A Rust library for reading configuration and state from MikroTik RouterOS devices,
v6 and v7, built so that a program can talk to network equipment **without being
trusted to do it responsibly.**

- **Type:** Rust library
- **License:** MIT or Apache-2.0, at your choice
- **Devices:** MikroTik RouterOS v6 and v7
- **Docs:** overview [`docs/Home.md`](docs/Home.md) · background surveys in [`spec/`](spec/)
- **Changes:** [`CHANGELOG.md`](CHANGELOG.md)

## Status

Version 0.0.0 reserves the name on crates.io and contains no functionality.

## Why this crate exists

A program that wants something from the network should not also hold the connection to
it. An application grows, gets new callers, gets a bug, gets an operator in a hurry, and
whatever is wrong in it ends up pointed at live equipment.

So the connection belongs in a small module that does nothing but speak to the device,
and that carries a policy for what is allowed to pass. The consumer hardcodes the policy
it wants, in its own source, and hands it to the session. From then on no request the
consumer's code can construct reaches the device unless the policy already allowed it —
not through a bug, not through a caller it did not anticipate, not through input that got
further than it should have.

The design follows from that:

- **Default-deny.** A session without a policy permits nothing.
- **Fail-closed.** A request that cannot be understood well enough to judge is refused.
- **Reads are gated too.** Sensitive parts of the configuration are gated, and device
  secrets are redacted before they reach the consumer unless the policy says otherwise.
- **Reading comes first.** Writing is a separate, later concern, because RouterOS applies
  every change at once: it has no candidate configuration and no commit.

## What RouterOS offers

RouterOS has no NETCONF and no YANG model. What it offers for automation is its own
binary API (all of v7, and v6 from 6.43 with the current login), a REST interface in v7,
the SSH command line, and SNMP. [`spec/`](spec/) surveys these interfaces, with sources,
and maps where the device's identity, model, interfaces, bonding and addresses are found
in v6 and v7.

## Author

**Roger Jørgensen** — rogerj@gmail.com

Design, architecture and structure; the decision to put the policy below the consumer
rather than inside it; the contracts the crate presents outwards; and the decisions about
what it does and deliberately does not do.

The code and documentation are written by Claude AI (Opus and Fable).

Not affiliated with or endorsed by MikroTik. MikroTik and RouterOS are trademarks of
their owner.

## License

MIT **or** Apache-2.0, at the recipient's choice.
See [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE).

Both permit the same use. They differ on patents, and that is the reason for offering both:
MIT is silent on them, Apache-2.0 grants one explicitly and withdraws it from anyone who sues
over it (§3). Organisations differ on which of the two their own rules already accept.
Offering both means you take the one you are already cleared for, without having to ask.

### Contributions

**Reports are what is wanted here — not patches.** If something behaves differently from what
the documentation says, or a guarantee does not hold, say so and show how to see it. That is
the most useful thing anyone outside can send. The crate is deliberately narrow, with one
canonical way of doing each thing, so a fix has to fit that canon — and it is quicker and safer
for the fix to be made here than for a patch to be reviewed and reshaped into it.

Code is not refused. It is simply not what is being asked for, and it is not prioritised.
**If you do send it, it is accepted only under the same terms as the crate.** By submitting
code for inclusion you license it as MIT **or** Apache-2.0, at the recipient's choice, with no
additional conditions. Code offered on other terms cannot be merged — not as a judgement on it,
but because the choice this crate gives its users only holds if it holds for every line in it.
A single file on other terms breaks that promise for everyone downstream.

[CONTRIBUTING.md](CONTRIBUTING.md) says how to file a report. [SECURITY.md](SECURITY.md) covers
vulnerabilities, which do not go in the issue tracker.

# 10. The outcomes of an action

An action changes the device's state, not its configuration: resetting counters, renewing a DHCP
lease, disconnecting a PPP session, checking for updates, rebooting. What comes back is what the
device did (COMMANDS §5).

![The outcomes of an action](10-action-outcomes.png)

- **Judged like any request.** An action needs the writing level: under the open policy at
  read-only it is refused for its level, and a read-only filter cannot allow one, so it is refused
  by the policy. A filter allows an action by naming it on its entry; releasing a DHCP lease,
  shutting down, resetting the configuration, installing and upgrading stay under the
  floor; the open policy can run them all ([sketch 2](02-groups.md),
  [sketch 3](03-filters-and-open-policy.md), COMMANDS §5, FILTER §1, §8).
- **The crate never answers a prompt.** It sends no input after the command. An action is offered
  only where the device runs it over an exec channel without a prompt, or where a documented
  argument runs it without one, established on v6 and v7 (COMMANDS §5, §9).

| Outcome | When | Returned as |
|---|---|---|
| Done | The device ends the command with its success form, often empty | A reply |
| Refused by the device | The device's error in an established form; a prompt is a refusal by the device, and nothing was done | A device error (SPEC §9.1) |
| Unknown | No answer the crate could read: a timeout or a transport error. The action may or may not have been done, and a new session finds out | An error |
| Sent, the device went away | An action that takes the device away, such as rebooting, whose connection ends after the command was sent and before an answer. The crate cannot tell that from a connection that broke for another reason at the same moment, so it says what it knows — the command was sent, and the connection ended — and never claims that the device rebooted; the consumer confirms it on a new session | A reply |

- **No inverse.** An action has no inverse, so the dead-man restore of WRITE §11 cannot bring the
  device back from one (COMMANDS §5).

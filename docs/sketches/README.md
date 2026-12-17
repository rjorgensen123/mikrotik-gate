# Functional sketches

These sketches show how `mikrotik-gate` works seen from the outside: what a consumer gets, what is
decided, what goes to the device and what comes back. They draw what the specification says, and
each refers to the section it draws from. The specification is the authority:
[SPEC.md](../../spec/SPEC.md), [FILTER.md](../../spec/FILTER.md),
[WRITE.md](../../spec/WRITE.md) and [COMMANDS.md](../../spec/COMMANDS.md), cited as SPEC, FILTER,
WRITE and COMMANDS.

| Sketch | What it shows |
|---|---|
| [1. Overview](01-overview.md) | Consumer, policy, crate, SSH and device, and what comes back: a refusal, a reply, absent, what an action did, a stream, an error |
| [2. The five groups](02-groups.md) | Configuration, status, diagnostics, actions and writing: what each does to the device, what it returns, the access level it needs, the bounds, and the actions under a filter |
| [3. Filters and the open policy](03-filters-and-open-policy.md) | What a filter allows and refuses: by the floor, by the policy, for its level; and what `all_free` lifts and what still holds under it |
| [4. The named filters](04-named-filters.md) | The staircase from nothing to everything: configuration, status, diagnostics, actions, writing |
| [5. A request from start to end](05-request.md) | From the typed request to the reply, every place it can end in a refusal, absent or an error, and the output forms the parser reads |
| [6. One write from start to end](06-write.md) | The write call until the write path is built; then the flow of one change, and when the dead-man restore is used |
| [7. The outcomes of a write](07-write-outcomes.md) | The outcomes a write can end in, once the write path is built |
| [8. Version and platform](08-version-and-platform.md) | The version read at open, the choice of catalogue entry, and absent by version |
| [9. A stream from open to end](09-stream.md) | Records as they come, one stream at a time, the bounds that end it, and the channel closed |
| [10. The outcomes of an action](10-action-outcomes.md) | Done, refused by the device, unknown, or sent and the device went away |

The drawings are PNG images, drawn from the SVG sources in [svg/](svg/).

## [1. Overview](01-overview.md)

![Overview](01-overview.png)

## [2. The five groups](02-groups.md)

![The five groups](02-groups.png)

## [3. Filters and the open policy](03-filters-and-open-policy.md)

![Filters and the open policy](03-filters-and-open-policy.png)

## [4. The named filters](04-named-filters.md)

![The named filters](04-named-filters.png)

## [5. A request from start to end](05-request.md)

![A request from start to end](05-request.png)

## [6. One write from start to end](06-write.md)

![One write from start to end](06-write.png)

## [7. The outcomes of a write](07-write-outcomes.md)

![The outcomes of a write](07-write-outcomes.png)

## [8. Version and platform](08-version-and-platform.md)

![Version and platform](08-version-and-platform.png)

## [9. A stream from open to end](09-stream.md)

![A stream from open to end](09-stream.png)

## [10. The outcomes of an action](10-action-outcomes.md)

![The outcomes of an action](10-action-outcomes.png)

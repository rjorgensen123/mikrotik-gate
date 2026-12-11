# The policy, for consumers

What a mikrotik-gate policy decides, what it can never allow, and what it hides. The model and
its reasons are in the specification (`spec/FILTER.md` in the repository); the exact surface is
in [`API.md`](API.md).

## What the policy decides

For every request, before anything is sent:

1. **May it be sent?** Only if the menu is not under the floor, and the policy allows it.
2. **What of the reply may be seen?** Every secret field is redacted unless the policy shows
   secrets for that menu.

The session asks `Policy::authorize` before it touches the transport. A refused request returns
`GateError::Policy` and has no command; only an allowed one comes back as an `Authorized` request
that holds the command the crate built. A request is a menu and a read operation, both typed
values. There is no command text: a program
cannot name a menu the catalogue lacks, an operation other than listing a menu, or an argument.

## Building a policy

```rust
use mikrotik_gate::{Access, Branch, Menu, Policy};

let policy = Policy::builder(Access::ReadOnly)
    .allow(Menu::SystemIdentity)       // one menu
    .allow_branch(Branch::Interface)   // /interface and every catalogued menu below it
    .allow(Menu::Radius)
    .show_secrets(Menu::Radius)        // one menu's secrets, never a branch
    .build()
    .unwrap();
```

| The rule | What happens otherwise |
|---|---|
| The access level is `ReadOnly` | `PolicyError::AccessNotImplemented` — `ReadWrite` is not implemented, and never silently downgraded |
| No floor menu is named | `PolicyError::FloorMenuNamed`, at build |
| Secrets are shown only for a menu the policy allows | `PolicyError::SecretsForMenuNotAllowed`, at build |

RouterOS v7 leaves sensitive values out of `print` unless `show-sensitive` is given
([MikroTik's manual](https://manual.mikrotik.com/docs/getting-started/configuration-management/list-of-menus-with-sensitive-parameters/)), and the crate never sends it: a policy that shows secrets may
receive none from a v7 device.

- **Default-deny.** `Policy::deny_all()` reads nothing; a session opened with it sends only the
  version read at open.
- **Branches skip the floor.** `Branch::System` covers `/system/identity`, `/system/resource`,
  `/system/routerboard`, `/system/ntp/key` and `/system/license`, and never `/system/backup`, `/system/script` or
  `/system/scheduler`; `describe()` lists those as not covered. A branch also covers menus added
  to the catalogue later — the changelog lists every new entry. Name menus one by one to read
  exactly what you name.
- **Fixed for the session.** The policy is given at open; there is no way to widen or replace it.
- **It answers for itself.** `menus()`, `branches()`, `secrets_shown()`, `allowed()`,
  `decide(menu)` and `describe()` read it back.

## The floor

Refused under every policy; a policy that names one fails to build:

| Menu | Why |
|---|---|
| `/user`, `/user/group`, `/user/ssh-keys` | The device's own access control: passwords, keys, account rights |
| `/file` | Exports with secrets and backups; an uploaded `*.auto.rsc` is executed |
| `/system/backup` | A full binary copy of the device |
| `/system/script`, `/system/script/environment` | Code and stored values that can hold any secret |
| `/system/scheduler` | Runs scripts, and holds script text |

Anything that writes, executes or makes the device act cannot be expressed at all. There is no
switch that opens the floor or turns the policy off.

## Redaction

The crate keeps its own list of secret fields, `SENSITIVE_FIELDS` — MikroTik's list of menus with
sensitive parameters, and the crate's additions (the change history's `action`, `undo` and
`redo`; fields that hold script source) — and applies it to every reply, whatever the device did.

- A redacted field keeps its **name and place**; its value is `Value::Redacted`, which prints as
  a marker saying the crate hid it and how to see it.
- **Unknown fields** — not in the catalogue for that menu — are redacted in a secret-bearing menu
  (`/radius`, `/snmp/community`, `/system/license`), and elsewhere when the name holds `password`, `pass`, `secret`,
  `key`, `passphrase`, `psk`, `pin`, `token` or `credential`. `Records::unknown_fields()` lists
  them.
- **Shown by decision:** the SNMP community `name` and the NTP key `key-val` in `/system/ntp/key`
  are returned in clear. An operator needs them to troubleshoot and to set up devices, and anyone
  who can log in to the device can almost always see them. The SNMP v3 `authentication-password`
  and `encryption-password` are redacted.
- **Showing secrets** for a menu returns its secret and unknown fields as the device wrote them.
  The crate cannot show what the device itself withholds from an account without the `sensitive`
  policy.
- **Free text is a known limit.** A secret typed into a comment is returned; the crate cannot
  recognise it by name.

## Tightening and loosening

Adding a menu to the floor or a field to the sensitive list may happen in any release, as a
security fix: a policy naming a new floor menu then fails to build, loudly. Loosening is never
silent — the changelog and the specification state it with its reason.

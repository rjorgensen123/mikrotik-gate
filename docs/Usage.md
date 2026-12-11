# Using mikrotik-gate

How a program reads a RouterOS device through mikrotik-gate. The walkthrough follows
[`examples/inventory.rs`](../examples/inventory.rs), which reads the hostname, the model, the
interfaces, bonding and the addresses of one device. The exact surface is in [`API.md`](API.md);
the policy rules in prose are in [`Filter.md`](Filter.md).

## 1. Dependencies

```toml
[dependencies]
mikrotik-gate = { version = "…", features = ["russh-transport"] }
krypto = "0.10.0-rc4"   # the password's secret type
tokio = { version = "1", features = ["macros", "rt"] }
```

Without `russh-transport` the crate builds without russh and tokio: the catalogue, the policy,
the parser and redaction, and a `Session` over a transport of your own.

## 2. The device account

The crate logs in as a RouterOS user over SSH, with a password.

- **Make the account narrow.** The policies `ssh` and `read` describe what the crate does. The
  device's own group policy is a second wall under the crate's; the default `read` group also
  carries `sensitive` and `reboot`, and MikroTik recommends custom groups. The crate's policy and
  redaction hold whatever the account may do, but a narrow account is the operator's own wall.
- **No SSH key on the account.** Under the default setting, RouterOS refuses password login for a
  user that has an SSH key.
- **A plain user name.** No `+` in it: RouterOS reads what follows `+` as terminal controls, and
  the crate adds its own (`+ct`: colours off, terminal detection off).

## 3. Enrollment: learn the host key, with no credential

A session sends the password, so it must know who it is sending it to: it requires a pinned host
key. To learn a device's key, connect without credentials and read it:

```rust,no_run
use mikrotik_gate::Timeouts;
use mikrotik_gate::russh_transport::observe_host_key;

# async fn enroll() -> Result<(), mikrotik_gate::GateError> {
let key = observe_host_key("192.0.2.1", 22, None, &[], &Timeouts::default()).await?;
println!("{key}"); // ssh-ed25519 SHA256:…
# Ok(())
# }
```

```text
cargo run --example inventory --features russh-transport -- --enroll 192.0.2.1
```

`observe_host_key` takes no user name, no password and no policy; it pins nothing. **A person
compares the fingerprint with the device's own before it is pinned** — the crate never trusts on
first use. The pin carries the key type, and the negotiation is restricted to it: a device that
holds both an RSA and an Ed25519 key is pinned by one of them. Ask for a type with
`Some(HostKeyType::Rsa)` where it matters.

## 4. The policy

The program builds its policy in its own source. The inventory example allows exactly the menus it
reads, and shows no secrets:

```rust
use mikrotik_gate::{Access, Menu, Policy};

let policy = Policy::builder(Access::ReadOnly)
    .allow(Menu::SystemIdentity)
    .allow(Menu::SystemResource)
    .allow(Menu::SystemRouterboard)
    .allow(Menu::Interface)
    .allow(Menu::InterfaceEthernet)
    .allow(Menu::InterfaceBonding)
    .allow(Menu::IpAddress)
    .allow(Menu::Ipv6Address)
    .build()
    .expect("read-only, allowable menus");
print!("{}", policy.describe());
```

`build` fails at once for a floor menu (`/user`, `/file`, `/system/script`, …) and for any access
level but read-only: `Access::ReadWrite` is `PolicyError::AccessNotImplemented`, before any
connection. A branch — `allow_branch(Branch::Interface)` — allows every catalogued menu below it
except floor menus. `show_secrets(menu)` returns one allowed menu's secret fields as the device
wrote them.

## 5. Connecting

```rust,no_run
use mikrotik_gate::{ConnectOptions, Policy, Session};

# async fn connect(policy: Policy) -> Result<(), Box<dyn std::error::Error>> {
let password = krypto::SecretString::from_string(read_password_somehow())?;
let key = "ssh-ed25519 SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s".parse()?;
let options = ConnectOptions::new("192.0.2.1", "reader", password, key);
let mut session = Session::connect(options, policy).await?;
println!("version: {}", session.facts().version());
# Ok(())
# }
# fn read_password_somehow() -> String { String::new() }
```

- The password is a `krypto::SecretString` and nothing else. The example reads it from the
  terminal with echo off, or from standard input with `--password-stdin` — never from the command
  line, where the process list would show it.
- A key that is not the pin fails as `TransportError::HostKey`, carrying the key the device
  presented; the password was not sent.
- At open the session reads `/system/resource` once and keeps only `version`
  (`session.facts().version()`), channel included: `7.16.2 (stable)`.
- `ConnectOptions::timeouts` bounds connecting, each request and the session's life; values out of
  range are refused, not clamped.
- An older device may need an algorithm outside the SSH library's defaults: allow it for that
  device only, `options.extra_algorithms.push(ExtraAlgorithm::KexDhGroup14Sha1)`. The use is logged
  at `warn` and is in `session.facts().extra_algorithms()`.

## 6. Reading

```rust,no_run
# use mikrotik_gate::{Menu, Session, Transport};
# async fn read<T: Transport>(session: &mut Session<T>) -> Result<(), mikrotik_gate::GateError> {
let reply = session.read(Menu::Interface).await?;
if let Some(interfaces) = reply.records() {
    for record in interfaces.records() {
        println!(
            "{} type {} flags {}",
            record.text("name").unwrap_or("-"),
            record.text("type").unwrap_or("-"),
            record.flags()
        );
    }
}
# Ok(())
# }
```

- **Records as the device gave them.** Fields keep the device's names and order; values are its
  bytes with the output form's quoting undone — `mtu` is the string `"1500"`. `Value` is valid
  UTF-8 through `as_str`, and always available as bytes through `as_bytes`.
- **State is flags.** `record.flags()` holds the letters the device printed (`D`, `X`, `R`, `S`,
  …), and `flag_legend()` says what each means on that device.
- **Absent is not empty.** `/system/routerboard` on a v7 CHR or x86, `/ipv6/address` on a v6
  without the IPv6 package, and `/system/ntp/key` where the device has no NTP keys menu give
  `Reply::Absent(menu)`. An empty menu is `Reply::Records` with no
  records.
- **Secrets are redacted** unless the policy shows them for that menu: the field keeps its name
  and place, its value is `Value::Redacted`. `unknown_fields()` lists fields the catalogue does
  not know.

The program, not the crate, decides what the data means. The inventory example marks Ethernet
ports by matching `/interface` names against `/interface/ethernet`, and takes the model from
`/system/routerboard` — or, where that is absent or says `routerboard: no`, from
`/system/resource`'s `board-name`.

## 7. Errors

Match on `GateError` without parsing text:

| Variant | What it means | What the device saw |
|---|---|---|
| `Policy` | refused by the floor or the policy, or a policy that could not be built | nothing |
| `Transport` | options, network, SSH, host key, negotiation, login | never a command |
| `Device` | the console's own error line, made printable | the command |
| `Protocol` | output the strict parser could not read | the command |
| `Timeout` | a time limit ran out; `op` says which | possibly the command |

A `Protocol` or `Timeout` error may carry the complete records the parser accepted, redacted, and
says how many bytes of the output it dropped and where; it never carries the text it could not
read.

## 8. What happens before anything is sent, and reading output yourself

`Session::request` asks the policy first. `Policy::authorize` either refuses the request — the
transport is not touched, and there is no command to send — or returns an `Authorized` request
holding the one command the crate built. `Authorized::read` turns what the device wrote into a
`Reply`; it is the same function the session uses. A program can call both itself, to see what a
policy would send, or to check how it handles a reply captured from a device:

```rust
use mikrotik_gate::{Access, Menu, Output, OutputEnd, Policy, Request};

let policy = Policy::builder(Access::ReadOnly).allow(Menu::SystemIdentity).build().unwrap();
assert!(policy.authorize(Request::list(Menu::IpAddress)).is_err()); // nothing to send
let authorized = policy.authorize(Request::list(Menu::SystemIdentity)).unwrap();
assert_eq!(authorized.command().as_str(), "/system identity print");

// Output captured from a device, with identifying data replaced.
let output = Output::new(b"  name: router-1\r\n".to_vec(), Vec::new(), Some(0), OutputEnd::Complete);
let reply = authorized.read(output).unwrap();
assert_eq!(reply.records().unwrap().records()[0].text("name"), Some("router-1"));
```

The crate has no mock transport and no test mode. What needs a device — the login, the version
read, absent menus end to end — needs a real device; the automated suite does not cover it.

## 9. Logging

The crate emits `tracing` events and never decides where they go; attach a subscriber to see
them. No event carries the password, a field's value or device text the parser did not accept.
The events are listed in [`API.md`](API.md#logging--the-tracing-facade).

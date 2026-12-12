# Using mikrotik-gate

How a program reads a RouterOS device through mikrotik-gate. The walkthrough follows
[`examples/inventory.rs`](../examples/inventory.rs), which reads the hostname, the model, the
interfaces, bonding and the addresses of one device, and beside them its VLANs, bridges, bridge
ports and licence. The exact surface is in [`API.md`](API.md);
the policy rules in prose are in [`Filter.md`](Filter.md).

## 1. Dependencies

```toml
[dependencies]
mikrotik-gate = { version = "0.1.0-rc1", features = ["russh-transport"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
# Only to implement `Transport` yourself, as in §9's offline tests:
async-trait = "0.1"
```

Any tokio runtime works: `rt-multi-thread` for `#[tokio::main]`'s default multi-thread
runtime, or `rt` alone for `#[tokio::main(flavor = "current_thread")]`. The futures of
`Session::connect` and `Session::read` are `Send`, so a session can live in a spawned task.

The password's type is `mikrotik_gate::SecretString`, which the crate re-exports from `krypto`
with its error, `mikrotik_gate::SecretError`: the application needs no `krypto` line of its own,
and the two can never be different versions.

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
use mikrotik_gate::russh_transport::observe_host_key;
use mikrotik_gate::{GateError, SshPolicy, Timeouts};

async fn enroll() -> Result<(), GateError> {
    let key =
        observe_host_key("192.0.2.1", 22, None, &SshPolicy::Modern, &Timeouts::default()).await?;
    println!("{key}"); // ssh-ed25519 SHA256:…
    Ok(())
}
```

```sh
cargo run --example inventory --features russh-transport -- --enroll 192.0.2.1
```

The examples are for Unix terminals: they read the password from `/dev/tty` or `/dev/stdin`.

`observe_host_key` takes no user name, no password and no read policy; it pins nothing. **A person
compares the fingerprint with the device's own before it is pinned** — the crate never trusts on
first use. A RouterOS device presents one SSH host key, of the type it is configured with: new
installations have an Ed25519 key, upgraded ones keep their RSA key. The probe reports that key
with its type; store it in the typed form (§9), which also restricts later negotiations to that
type.

## 4. The policy

The program builds its policy in its own source. The data menus of 0.1.0 are `Menu::INVENTORY`, a
fixed list that no later release changes: name it, or the exact menus — never `Menu::ALL`, which
holds the floor menus and grows with the catalogue. The inventory is not free of secrets:
`/system/license` holds the licence's `password`, a secret field. Three catalogued menus are
outside the inventory, for an application that needs them: `/radius` and `/snmp/community`, which hold secrets
(the RADIUS shared secrets, the SNMP v3 passwords), and `/system/ntp/key`, whose keys are shown as
configuration. The inventory example allows exactly `Menu::INVENTORY`, reads every menu of it,
and shows no secrets: the licence's `password` comes back redacted. Spelled out, that policy is:

```rust
use mikrotik_gate::{Access, Menu, Policy};

let policy = Policy::builder(Access::ReadOnly)
    .allow(Menu::SystemIdentity)
    .allow(Menu::SystemResource)
    .allow(Menu::SystemRouterboard)
    .allow(Menu::SystemLicense)
    .allow(Menu::Interface)
    .allow(Menu::InterfaceEthernet)
    .allow(Menu::InterfaceVlan)
    .allow(Menu::InterfaceBridge)
    .allow(Menu::InterfaceBridgePort)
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
wrote them. RouterOS v7 leaves sensitive values out of `print` unless `show-sensitive` is given
([MikroTik's manual](https://manual.mikrotik.com/docs/getting-started/configuration-management/list-of-menus-with-sensitive-parameters/)), and the crate never sends it: a policy that shows secrets may
receive none from a v7 device.

## 5. Connecting

```rust,no_run
use mikrotik_gate::{ConnectOptions, HostKey, Policy, SecretString, Session};

// `from_store` is the password as the application's secret store gives it.
async fn connect(policy: Policy, from_store: String) -> Result<(), Box<dyn std::error::Error>> {
    let password = SecretString::from_string(from_store)?;
    let key: HostKey = "ssh-ed25519 SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s".parse()?;
    let options = ConnectOptions::new("192.0.2.1", "reader", password, key).with_port(22);
    options.validate()?; // the checks connect makes, without connecting
    let mut session = Session::connect(options, policy).await?;
    println!("version: {}", session.facts().version());
    session.close().await?;
    Ok(())
}
```

- The password is a `mikrotik_gate::SecretString` and nothing else: krypto's type,
  [documented on docs.rs](https://docs.rs/krypto/0.10.0-rc4/krypto/struct.SecretString.html),
  built with `pub fn from_string(s: String) -> Result<SecretString, SecretError>`. It moves the
  `String` into memory of its own, locked in RAM and kept out of core dumps, and wipes the
  `String` on every path; it fails with a
  [`SecretError`](https://docs.rs/krypto/0.10.0-rc4/krypto/enum.Error.html) when that memory
  cannot be had or locked (`LockedMemory`, usually the locked-memory limit `RLIMIT_MEMLOCK`: the
  secret is then not made, and never placed in ordinary memory instead) or the text is longer
  than krypto's limit (`Format`). Either is `Recovery::FixConfig`: raise the process's
  locked-memory limit, or store a shorter password. `Display` and `Debug` print
  `SecretString([REDACTED], len=N)`, never the secret. The example, on a Unix terminal, reads
  the password from the terminal with echo off, or from standard input with `--password-stdin`. An application may take
  it from its secret store or from the environment — read once into the `String` that
  `from_string` wipes, the variable removed — never from the command line, where the process list
  would show it.
- A key that is not the pin fails as `TransportError::HostKey`, carrying the key the device
  presented; the password was not sent.
- At open the session reads `/system/resource` once and keeps only `version`
  (`session.facts().version()`), channel included: `7.16.2 (stable)`.
- `Timeouts` bounds
  connecting (`connect`, 30 s), each request (`per_request`, 60 s) and the session's life (`total`,
  5 minutes). `total` may not exceed `max_total`, the ceiling: 5 minutes by default, settable
  from 1 to 10 minutes, so a `total` above 5 minutes needs `max_total` raised with it. Values out of range are refused, not clamped.
  `with_port`, `with_ssh_policy` and `with_timeouts` set the options in a chain; `validate()` checks host, port, user name and time limits without
  connecting, as `connect` does again before anything is sent.
- **The SSH policy, per device: modern for RouterOS v7, commonly legacy for v6.** The crate
  assumes RouterOS v7 negotiates with `SshPolicy::Modern`, the default. **RouterOS v6 devices commonly offer only older
  key exchanges, MACs and RSA signatures** (SHA-1, CBC, `ssh-rsa`): connect to them with `options.ssh_policy =
  SshPolicy::Legacy` once the operator accepts older algorithms for that device. Legacy adds
  `ExtraAlgorithm::LEGACY` after the modern algorithms, so a device that has a modern one still
  uses it. `SshPolicy::Custom(vec![…])` adds exactly the algorithms listed. Store the choice with
  the device as text — `"modern"`, `"legacy"`, `"custom:<names>"` — and read it back with
  `.parse::<SshPolicy>()`. Start with `modern`: a device that needs more fails with
  `Transport(Negotiation)`, whose `suggests_legacy()` is `true`, whose `recovery()` is
  `Recovery::UseLegacy`, and whose text ends "connect with SshPolicy::Legacy" — after "the device
  offers only older algorithms (…)", or, when it offers other algorithms too, "SshPolicy::Legacy
  meets the device's offer (older algorithms: …)". A device that offers no host key of the pinned
  type is not a case for Legacy: it is a host-key change, `Recovery::ReEnroll`. A legacy
  connection is logged at `warn`, and the added algorithms are in
  `session.facts().extra_algorithms()`.
- The pin is best stored in the typed form, `ssh-ed25519 SHA256:…`, which also restricts the
  negotiation to that key type. A bare fingerprint, `SHA256:…`, is accepted for stores that hold
  only that; `"…".parse::<HostKey>()` reads both. `session.facts().host_key()` is the key the
  device presented, typed, so an application holding a bare fingerprint can upgrade its store.

## 6. Reading

```rust,no_run
use mikrotik_gate::{GateError, Menu, Session, Transport};

async fn read<T: Transport>(session: &mut Session<T>) -> Result<(), GateError> {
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
    Ok(())
}
```

- **Records as the device gave them.** Fields keep the device's names and order; values are its
  bytes with the output form's quoting undone — `mtu` is the string `"1500"`. `Value` is valid
  UTF-8 through `as_str`, and available as bytes through `as_bytes` unless it is redacted.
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
| `Policy` | refused by the floor or the policy, a policy that could not be built, or the output of another command handed to a read | nothing; for the output of another command, that command |
| `Transport` | options, network, SSH, host key, negotiation, login | a connection; the command only when the failure came while it ran (`Refused`, `Closed`, `Io` on an established connection) |
| `Device` | the console's own error line, made printable | the command |
| `Protocol` | output the strict parser could not read | the command |
| `Timeout` | a time limit ran out; `op` says which | possibly the command |

A `Protocol` or `Timeout` error may carry the complete records the parser accepted, redacted, and
says how many bytes of the output it dropped and where; it never carries the text it could not
read. A `Protocol` error carries the **masked shape** of what it could not read — the offending
line and the one before, every byte replaced by its class (`a` letter, `9` digit, `*` other, `^`
control), lengths kept, each line cut at 200 characters of the masked text. Structure shows only
on a line the parser accepted as a record's start or a property, up to where the parser stopped:
its record number, the legend's flag letters, `;;;`, and the catalogue's field names for the menu
at a field's place; `=`, `:`, quotes, backslashes and spaces stay everywhere. Other lines —
standard error, comment text, continuation lines — are masked whole. A secret's value, and the
words that continue it, is `[redacted]`, without its length; in a secret-bearing menu so is every
value, every comment and every line without structure. A format mismatch can so be fixed from the application's log without any
device data in it.

**Every error's text ends with what to do**, after its last ` — `: logging `error.to_string()`
gives the operator the action. `error.recovery()` gives the same answer as a value, and
`Recovery`'s `Display` a short text for an operator; the table is in §9.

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

// Output captured from a device, with identifying data replaced, as the answer to the command.
let output = Output::new(
    authorized.command(),
    b"  name: router-1\r\n".to_vec(),
    Vec::new(),
    Some(0),
    OutputEnd::Complete,
);
let reply = authorized.read(output).unwrap();
assert_eq!(reply.records().unwrap().records()[0].text("name"), Some("router-1"));
```

An output is bound to the command it answers, and `Authorized::read` reads only the output of
its own command: the output of another, handed to it, is refused as
`Policy(OutputOfAnotherCommand)` before anything of it is read, so one menu's secrets are never
shown under another menu's policy.

The crate has no mock transport and no test mode. What needs a device — the login, the version
read, absent menus end to end — needs a real device; the automated suite does not cover it.

## 9. Embedding in an application

`examples/embed.rs` is the pattern this section describes: one device read as a task of its own,
every error turned into an operator action.

**Runtime.** The SSH transport runs on tokio: the application calls it from a tokio runtime,
current-thread or multi-thread. A `Session<RusshTransport>` is `Send`, so it can move into a
spawned task; it is used through `&mut self`, one request at a time. Open one session per task,
or hold a shared one in a `tokio::sync::Mutex`.

**Lifecycle.** A session lives for one task, at most `Timeouts::total` (§5). It has no keepalive, no retry and no reconnect.
`GateError::recovery()` decides from the error alone what to do — whether the session is still
usable (`Retry`), a new one is needed (`Reconnect`), or the device was not reached or is short of
resources (`ReconnectLater`) — without the caller tracking whether it was connecting or reading.
`ConfigError::recovery()` is always `FixConfig`, and so is a `SecretError`. `Recovery` is
`#[non_exhaustive]`: treat a wildcard arm as `Recovery::Report`. `Session::is_closed()` says only
whether the connection has ended or the lifetime passed: after `Transport(Io)` on a live
connection it may still be `false` while `recovery()` says `Reconnect`. Follow `recovery()`.

| Error | `recovery()` | What to do |
|---|---|---|
| `Transport(HostKey)` without `certificate`; `Transport(Negotiation)` of kind `HostKey` under a typed pin, unless `suggests_legacy()` | `ReEnroll` | not the pinned key: re-enroll only after an operator has confirmed it on the device |
| `Transport(Negotiation)` with `suggests_legacy()` | `UseLegacy` | store `SshPolicy::Legacy` for the device, if the operator accepts older algorithms |
| `Transport(AuthRejected)`; `Device` of kind `NotEnoughPermissions` | `FixAccount` | fix the account: user, password, no SSH key, a group with the `ssh` and `read` policies |
| `Transport(InvalidOptions)`; `Transport(Refused)` without `resource_shortage`; `Transport(HostKey)` or `Transport(UnusableHostKey)` with `certificate`; `Transport(Negotiation)` of kind `HostKey` from the enrollment probe under a key type, unless `suggests_legacy()`; `Policy(_)`; `ConfigError`; `SecretError` | `FixConfig` | fix the stored settings, the device's SSH service or host-key setting, the policy in code, or the process's locked-memory limit |
| `Transport(Io)` with `connecting`; `Timeout` of `ssh-connect`; `Transport(Refused)` with `resource_shortage` | `ReconnectLater` | the device was not reached, or is short of resources: try again later, backing off — seconds at first, longer each time up to a cap, never a tight loop |
| `Transport(Io)` without `connecting`; `Transport(Closed)`; `Timeout` of `session-ttl`; `Timeout` of `request` with no menu (the version read at open); `Timeout` of any other tag, from a consumer's transport | `Reconnect` | open a new session, with a fresh password |
| `Timeout` of `request` with a menu | `Retry` | the session is usable: retry the read, while `is_closed()` is `false` |
| `Protocol(_)`; `Device` of kind `BadCommand`, `SyntaxError` or `ExpectedEnd`; `Transport(UnusableHostKey)` without `certificate`; any other `Negotiation`; a variant a later release adds | `Report` | report the error text — it holds no values — with the device's version |

`Retry` holds only while the session is open; once `is_closed()` is `true`, open a new one.
`Reconnect` may follow at once. `ReconnectLater` waits: a first wait of seconds, longer each time
up to a cap of minutes, never a tight loop.

**Reconnecting needs the password again.** `ConnectOptions` takes the `SecretString` by value,
the crate wipes it after the login, and it is not `Clone`: fetch it from the application's store
for every session. Close a session with `close()`, also after an error: it is safe on a session
whose connection has ended, sends the SSH disconnect if the connection is still there, waits at
most five seconds, and returns `Ok(())`. One that is dropped ends its connection too, without the
SSH disconnect message.

**Enrollment.** Store a pin once, after a person has compared it with the device's own:

1. `observe_host_key(host, 22, None, &ssh_policy, &Timeouts::default())` — no credential is sent;
2. show `key.to_string()` (`ssh-ed25519 SHA256:…`) to an operator, who compares it with what the
   device shows of its own host key;
3. store `key.to_string()`, the typed form, with the device — always; a bare
   `key.fingerprint()` is accepted only for stores that already hold that form;
4. at each session, `stored.parse::<HostKey>()` and pass it in `ConnectOptions`.

A changed key then fails as `Transport(HostKey)`, with the key the device presented, and the
password is not sent. A device that no longer offers a host key of the pinned type fails as
`Transport(Negotiation)` of kind `HostKey`, with what it offered: a host-key change too,
`Recovery::ReEnroll`, not a case for Legacy. The probe itself, asked for a key type the device does
not have, says so and is `Recovery::FixConfig`: enroll without a key type, or with the type the
device offers. A host certificate, pinned or probed, is never accepted: `FixConfig`, the device
must present its plain host key.

**The model.** Read `/system/routerboard`. When it is `Reply::Absent` (v7 CHR, x86) or its one
record says `routerboard: no` (v6 CHR), read `/system/resource` and take `board-name` instead.

**Bonding members** are in `slaves`, as the device prints them; the crate assumes names
separated by commas, `ether2,ether3`, and empty for a bond without members. Splitting them is the application's:
`text("slaves").unwrap_or("").split(',').filter(|m| !m.is_empty())`.

**VLANs and bridges.** `/interface/vlan` gives each VLAN's `vlan-id` and its parent in
`interface`; `/interface/bridge/port` each port's `bridge`, `interface`, `pvid` and `hw`, with
flags such as `I` (inactive) and `H` (hardware-offloaded) as the device's legend names them.

**Testing the application without a device.** The crate ships no mock. An application that wants
offline tests writes its own `Transport` — a few lines that answer `run` with captured output
through `Output::new`, bound to the command `run` was given: the session refuses an output bound
to another command — and opens a session over it with `Session::establish`. **The first `run`
is the version read at open** (`VERSION_COMMAND`): answer it with a `/system resource print`
capture that holds a `version:` line, such as `  version: 7.16.2 (stable)\r\n`; the reads follow
in order.

```rust
use async_trait::async_trait;
use mikrotik_gate::{Command, GateError, Menu, Output, OutputEnd, Policy, Session, Transport};

// The answers in the order the session asks: the version read first, then each read.
struct Captured(Vec<&'static str>);

#[async_trait]
impl Transport for Captured {
    async fn run(&mut self, command: &Command) -> Result<Output, GateError> {
        let text = self.0.remove(0);
        Ok(Output::new(command, text.as_bytes().to_vec(), Vec::new(), Some(0), OutputEnd::Complete))
    }
    async fn close(self) -> Result<(), GateError> {
        Ok(())
    }
}

async fn offline(policy: Policy) -> Result<(), GateError> {
    let captured = Captured(vec![
        "  version: 7.16.2 (stable)\r\n", // the version read at open
        "  name: router-1\r\n",           // the read of /system/identity
    ]);
    let mut session = Session::establish(captured, policy).await?;
    let reply = session.read(Menu::SystemIdentity).await?;
    assert_eq!(reply.single().and_then(|r| r.text("name")), Some("router-1"));
    session.close().await
}
```

The output goes through the same parser and redaction as a device's; the policy is asked before
`run` is called, so a refused request never reaches it.

## 10. Logging

The crate emits `tracing` events and never decides where they go; attach a subscriber to see
them. No event carries the password, a field's value or device text the parser did not accept;
`reply_not_understood` carries the masked shape, which holds no values.
The events are listed in [`API.md`](API.md#logging--the-tracing-facade).

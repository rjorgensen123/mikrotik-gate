# mikrotik-gate — API contract

The whole public surface of `mikrotik-gate`, name for name — precise enough to reimplement the
crate from. How to *use* the crate is in [`Usage.md`](Usage.md); the policy rules told in prose,
in [`Filter.md`](Filter.md); what the crate is, in [`Home.md`](Home.md). Why it is built this way
is in the specification, `spec/` in the repository.

**The authoritative source is `src/lib.rs` and `CHANGELOG.md`; on divergence the code wins.**
This document covers the whole public surface: every public module, type, function, method,
constant, trait, enum variant, public field and feature. `tests/docs.rs` fails the build when a
public name is missing here, and when this document declares an item the code does not have. The `VERSION` constant
mirrors `Cargo.toml`; which catalogue, floor and sensitive-field list a version carries is in
`CHANGELOG.md`.

Two rules bind whoever changes the surface:

- **The policy cannot be bypassed.** No public item may send text the crate did not build, or
  return device output the strict parser did not accept. A request is typed; a refusal sends
  nothing; an error carries only parsed, redacted records and the crate's own words.
- **The feedback contract.** What the crate answers — replies, errors, log events — is written
  here. An answer not written here is a gap in the contract, to be reported, not interpreted.

---

## What the crate is

A narrow, asynchronous client that **reads** configuration and state from **MikroTik RouterOS v6
and v7** over SSH, through a policy the consumer builds in its own source. No model layer: a
reply holds the menu's records as the device gave them. `#![forbid(unsafe_code)]`. The device
password is taken **only** as a `krypto::SecretString` (krypto 0.10.0-rc4).

## Root exports — 1:1 with `lib.rs`

```rust
pub const VERSION: &str; // the crate version, mirrors Cargo.toml

pub mod catalogue; pub mod error; pub mod policy; pub mod redact;
pub mod reply; pub mod session; pub mod transport;
#[cfg(feature = "russh-transport")] pub mod russh_transport;

pub use catalogue::{Branch, Menu, MenuClass, Shape};
pub use error::{
    ConfigError, DeviceError, DeviceErrorKind, Dropped, GateError, PolicyError, ProtocolError,
    TimeoutError, TransportError,
};
pub use krypto::SecretString; // the password's type
pub use policy::{Access, Decision, Policy, PolicyBuilder};
pub use redact::{
    REDACTED, SECRET_HINTS, SENSITIVE_FIELDS, SensitiveField, is_sensitive, suggests_secret,
};
pub use reply::{Field, Flag, Record, Records, Reply, Value};
pub use session::{Authorized, Facts, Operation, Request, Session, VERSION_COMMAND};
pub use transport::{
    Command, ConnectOptions, ExtraAlgorithm, HostKey, HostKeyType, MAX_OUTPUT_BYTES, Output,
    OutputEnd, TERMINAL_SUFFIX, Timeouts, Transport,
};
```

**The password type is re-exported.** An application takes it as `mikrotik_gate::SecretString` —
`krypto::SecretString`, the same type the crate takes — without naming `krypto` as a dependency of
its own and keeping the two versions in step.

**Features:** one, `russh-transport`, off by default. It adds the `russh_transport` module and
`Session::connect`, and pulls in russh, tokio and zeroize. Without it the crate builds with none
of them: the catalogue, the policy, redaction, the parser (through `Authorized::read`) and a
`Session` over a `Transport` the consumer supplies.

**The guarantees, in one place:**

- **Nothing is sent before the policy has said yes.** A command for a menu exists only inside an
  `Authorized`, which only `Policy::authorize` returns; `Session::request` asks it before it
  touches the transport. A refused request returns `GateError::Policy` and has no command to send.
- **No free text reaches the device.** `Command` has no public constructor; `Request` holds two
  typed values.
- **The floor is absolute.** No `Policy` value allows a floor menu; `PolicyBuilder::build` refuses
  one by name.
- **No device text the parser did not accept leaves the crate**, in a reply, an error or a log
  event.
- **The password is only a `krypto::SecretString`**, and is never logged or put in an error.

**Derived and implemented traits.** `Menu`, `Branch`, `Access`, `Shape`, `MenuClass`,
`Decision`, `Operation`, `HostKeyType`, `ExtraAlgorithm`, `Dropped` and `Request` are `Debug`,
`Clone`, `Copy`, `PartialEq`, `Eq` (and `Menu`, `Branch` also `Hash`, `PartialOrd`, `Ord`;
`HostKeyType`, `ExtraAlgorithm` also `Hash`). `Policy`, `Authorized`, `Facts`, `Reply`,
`Records`, `Record`, `Field`, `Value`, `Flag`, `HostKey`, `Command`, `OutputEnd`,
`PolicyError`, `DeviceError`, `ProtocolError`, `TimeoutError`, `SensitiveField`, `Timeouts` and
`russh_transport::Algorithms` are
`Debug`, `Clone`, `PartialEq`, `Eq` (`HostKey` also `Hash`; `PolicyError`, `SensitiveField` and
`Timeouts` also `Copy`). `PolicyBuilder` is `Debug` and `Clone`. `GateError` and `TransportError`
are `Debug`. `ConnectOptions` has a `Debug` that prints the password as `[secret]`; `Output` is
only `Debug`, which prints lengths, never the device's text: it has no `Clone`, `PartialEq` or
`Eq`, so the raw text cannot be copied out or probed by comparison. `Session`, `RusshTransport` and
`ConnectOptions` are not `Clone`.

---

## 1. The catalogue — `catalogue`

```rust
#[non_exhaustive]
pub enum Menu {
    SystemIdentity, SystemResource, SystemRouterboard,
    Interface, InterfaceEthernet, InterfaceBonding,
    InterfaceVlan, InterfaceBridge, InterfaceBridgePort,
    IpAddress, Ipv6Address, Radius, SnmpCommunity, SystemNtpKey, SystemLicense,
    // under the floor:
    User, UserGroup, UserSshKeys, File,
    SystemBackup, SystemScript, SystemScriptEnvironment, SystemScheduler,
}

impl Menu {
    pub const ALL: &'static [Menu];
    pub fn path(self) -> &'static str;                  // "/ip/address"
    pub fn class(self) -> MenuClass;
    pub fn is_floor(self) -> bool;
    pub fn floor_reason(self) -> Option<&'static str>;
    pub fn shape(self) -> Shape;
    pub fn may_be_absent(self) -> Option<&'static str>; // the path word that may be missing
    pub fn secret_fields(self) -> Vec<&'static str>;
    pub fn is_secret_bearing(self) -> bool;
    pub fn ordinary_fields(self) -> &'static [&'static str];
    pub fn command(self) -> Option<String>;             // None for a floor menu
}
impl Display for Menu; // the path
```

A menu the catalogue lacks cannot be named — it does not compile:

```rust,compile_fail,E0599
let menu = mikrotik_gate::Menu::IpFirewallFilter;
```

```rust

#[non_exhaustive] pub enum Shape { List, Single }
#[non_exhaustive] pub enum MenuClass { Allowable, Floor(&'static str /* reason */) }

#[non_exhaustive]
pub enum Branch { System, Interface, Ip, Ipv6 }
impl Branch {
    pub const ALL: &'static [Branch];
    pub fn path(self) -> &'static str;      // "/system"
    pub fn contains(self, menu: Menu) -> bool; // floor menus included
    pub fn menus(self) -> Vec<Menu>;        // the allowable menus it covers
    pub fn floor_menus(self) -> Vec<Menu>;  // the floor menus in it, never covered
}
impl Display for Branch;
```

| Menu | Path | Class | Shape | May be absent | Secret-bearing |
|---|---|---|---|---|---|
| `SystemIdentity` | `/system/identity` | allowable | `Single` | — | no |
| `SystemResource` | `/system/resource` | allowable | `Single` | — | no |
| `SystemRouterboard` | `/system/routerboard` | allowable | `Single` | `routerboard` | no |
| `Interface` | `/interface` | allowable | `List` | — | no |
| `InterfaceEthernet` | `/interface/ethernet` | allowable | `List` | — | no |
| `InterfaceBonding` | `/interface/bonding` | allowable | `List` | — | no |
| `IpAddress` | `/ip/address` | allowable | `List` | — | no |
| `Ipv6Address` | `/ipv6/address` | allowable | `List` | `ipv6` | no |
| `Radius` | `/radius` | allowable | `List` | — | yes |
| `SnmpCommunity` | `/snmp/community` | allowable | `List` | — | yes (the v3 passwords; `name` is shown) |
| `SystemNtpKey` | `/system/ntp/key` | allowable | `List` | `key` | no (`key-val` is shown) |
| `InterfaceVlan` | `/interface/vlan` | allowable | `List` | — | no |
| `InterfaceBridge` | `/interface/bridge` | allowable | `List` | — | no |
| `InterfaceBridgePort` | `/interface/bridge/port` | allowable | `List` | — | no |
| `SystemLicense` | `/system/license` | allowable | `Single` | — | yes (`password`) |
| `User`, `UserGroup`, `UserSshKeys` | `/user`, `/user/group`, `/user/ssh-keys` | floor | — | — | — |
| `File` | `/file` | floor | — | — | — |
| `SystemBackup` | `/system/backup` | floor | — | — | — |
| `SystemScript`, `SystemScriptEnvironment` | `/system/script`, `/system/script/environment` | floor | — | — | — |
| `SystemScheduler` | `/system/scheduler` | floor | — | — | — |

**`command`** is the exact line the crate sends: the path with spaces, then
`print detail without-paging` for a `List` menu, `print` for a `Single` one —
`/ip address print detail without-paging`, `/system identity print`. It is the same on v6 and v7.
A floor menu has none.

---

## 2. The policy — `policy`

```rust
#[non_exhaustive] pub enum Access { ReadOnly, ReadWrite }
impl Display for Access; // "read-only", "read-write"

pub struct Policy { /* private */ }
impl Policy {
    pub fn builder(access: Access) -> PolicyBuilder;
    pub fn deny_all() -> Policy;                 // read-only, allows nothing
    pub fn access(&self) -> Access;
    pub fn menus(&self) -> Vec<Menu>;            // named one by one
    pub fn branches(&self) -> Vec<Branch>;
    pub fn secrets_shown(&self) -> Vec<Menu>;
    pub fn allowed(&self) -> Vec<Menu>;          // named and covered by branches
    pub fn allows(&self, menu: Menu) -> bool;
    pub fn decide(&self, menu: Menu) -> Decision;
    pub fn authorize(&self, request: Request) -> Result<Authorized, PolicyError>;
    pub fn describe(&self) -> String;
}

#[must_use] pub struct PolicyBuilder { /* private */ }
impl PolicyBuilder {
    pub fn allow(self, menu: Menu) -> Self;
    pub fn allow_branch(self, branch: Branch) -> Self;
    pub fn show_secrets(self, menu: Menu) -> Self;
    pub fn build(self) -> Result<Policy, PolicyError>;
}

#[non_exhaustive]
pub enum Decision { Send { show_secrets: bool }, RefusedByFloor, NotAllowed }
```

`build` checks, in order: the access level (anything but `ReadOnly` →
`PolicyError::AccessNotImplemented`), every allowed menu against the floor
(`FloorMenuNamed`), every menu secrets are shown for against the floor (`FloorMenuNamed`) and
against what the policy allows, named or by branch (`SecretsForMenuNotAllowed`). Every `Policy`
value has passed these rules; there is no other constructor. `decide` refuses a floor menu as
`RefusedByFloor` under every policy, before anything else.

`authorize` judges one request: `Err(PolicyError::RefusedByFloor(menu))` for a floor menu,
`Err(PolicyError::NotAllowed(menu))` for a menu the policy does not allow — each logged as
`request_refused` — and otherwise an `Authorized` (§5) holding the menu's command and whether its
secrets are shown. It is the only way to obtain a command for a menu.

`describe` writes one item per line: `access: read-only`, `allows: nothing`,
`allows menu: /ip/address`, `allows branch: /system (covers: …)`,
`  not covered, under the floor: /system/backup`, `shows secrets: in no menu` or
`shows secrets: /radius`.

---

## 3. Redaction — `redact`

```rust
#[non_exhaustive]
pub struct SensitiveField { pub menu: &'static str, pub field: &'static str }

pub const SENSITIVE_FIELDS: &[SensitiveField]; // MikroTik's list + the crate's additions
pub const SECRET_HINTS: &[&str];               // password pass secret key passphrase psk pin token credential
pub const REDACTED: &str;                      // what a redacted value prints as

pub fn is_sensitive(menu_path: &str, field: &str) -> bool;
pub fn suggests_secret(field: &str) -> bool;
```

A field is redacted — `Value::Redacted` in its own place, its name kept — unless the policy
shows secrets for the menu, when it is (1) on `SENSITIVE_FIELDS` for that menu, by exact name;
(2) unknown — on neither that list nor `Menu::ordinary_fields` — in a secret-bearing menu; or
(3) unknown, with a name that holds one of `SECRET_HINTS`. Redaction holds whatever the device
did — omitted, masked or sent the field. It applies to replies and to the records an error
carries. A comment is never redacted: free text is a documented limit.

Two fields are deliberately shown (FILTER §5): the SNMP community `name` in `/snmp/community`
and `key-val` in `/system/ntp/key`. Neither is on `SENSITIVE_FIELDS`, both are ordinary fields of
their menus, and `community` is not a hint. The SNMP v3 `authentication-password` and
`encryption-password` are redacted.

---

## 4. Replies — `reply`

```rust
#[non_exhaustive]
pub enum Reply { Records(Records), Absent(Menu) }
impl Reply {
    pub fn menu(&self) -> Menu;
    pub fn records(&self) -> Option<&Records>; // None when absent
    pub fn is_absent(&self) -> bool;
}

pub struct Records { /* private */ }
impl Records {
    pub fn menu(&self) -> Menu;
    pub fn records(&self) -> &[Record];        // the device's order
    pub fn flag_legend(&self) -> &[Flag];      // from the device's `Flags:` line
    pub fn unknown_fields(&self) -> Vec<&str>; // each once, in order first met
    pub fn into_records(self) -> Vec<Record>;
}

pub struct Record { /* private */ }
impl Record {
    pub fn flags(&self) -> &str;               // as printed: "DR", "*"
    pub fn has_flag(&self, letter: char) -> bool;
    pub fn comment(&self) -> Option<&Value>;   // the `;;;` line
    pub fn fields(&self) -> &[Field];          // the device's order
    pub fn field(&self, name: &str) -> Option<&Field>;
    pub fn get(&self, name: &str) -> Option<&Value>;
    pub fn text(&self, name: &str) -> Option<&str>; // UTF-8 and not redacted
}

pub struct Field { /* private */ }
impl Field {
    pub fn name(&self) -> &str;
    pub fn value(&self) -> &Value;
    pub fn is_known(&self) -> bool;
}

#[non_exhaustive]
pub enum Value { Bytes(Vec<u8>), Redacted }
impl Value {
    pub fn as_str(&self) -> Option<&str>;   // valid UTF-8, not redacted
    pub fn as_bytes(&self) -> Option<&[u8]>; // not redacted
    pub fn is_utf8(&self) -> bool;
    pub fn is_redacted(&self) -> bool;
}
impl Display for Value; // printable: control bytes and invalid UTF-8 as \xNN, `\` doubled; Redacted as REDACTED

pub struct Flag { /* private */ }
impl Flag {
    pub fn letter(&self) -> char;
    pub fn meaning(&self) -> &str; // as the device wrote it
}
```

A value is the device's bytes once the output form's quoting and escaping is undone, with no
other conversion. A field the device did not give is absent from the record; an empty value is
`Value::Bytes(vec![])`. A `Single` menu gives exactly one record, with no flags. `Absent` is
returned only for a menu whose `may_be_absent` word the device's `bad command name` error names
exactly.

---

## 5. The session — `session`

```rust
pub const VERSION_COMMAND: &str = "/system resource print";

#[non_exhaustive] pub enum Operation { List }

pub struct Request { /* private */ }
impl Request {
    pub fn new(menu: Menu, operation: Operation) -> Request;
    pub fn list(menu: Menu) -> Request;
    pub fn menu(&self) -> Menu;
    pub fn operation(&self) -> Operation;
}

pub struct Authorized { /* private; only Policy::authorize makes one */ }
impl Authorized {
    pub fn menu(&self) -> Menu;
    pub fn shows_secrets(&self) -> bool;
    pub fn command(&self) -> &Command;
    pub fn read(self, output: Output) -> Result<Reply, GateError>;
}

pub struct Session<T: Transport> { /* private */ }
impl<T: Transport> Session<T> {
    pub async fn establish(transport: T, policy: Policy) -> Result<Session<T>, GateError>;
    pub fn facts(&self) -> &Facts;
    pub fn policy(&self) -> &Policy;
    pub async fn read(&mut self, menu: Menu) -> Result<Reply, GateError>;
    pub async fn request(&mut self, request: Request) -> Result<Reply, GateError>;
    pub fn is_closed(&self) -> bool;
    pub async fn close(self) -> Result<(), GateError>;
}
#[cfg(feature = "russh-transport")]
impl Session<russh_transport::RusshTransport> {
    pub async fn connect(options: ConnectOptions, policy: Policy) -> Result<Self, GateError>;
}

pub struct Facts { /* private */ }
impl Facts {
    pub fn version(&self) -> &str;            // as the device wrote it: "7.16.2 (stable)"
    pub fn major(&self) -> Option<u32>;
    pub fn host_key(&self) -> Option<&HostKey>;  // the key the device presented, typed
    pub fn extra_algorithms(&self) -> &[ExtraAlgorithm];
}
```

- **Open.** `establish` (and `connect`) runs `VERSION_COMMAND`, keeps only the `version` field
  and discards the rest. A failure of that read — a device error, unrecognised output on standard error, output the parser cannot read,
  no `version` field, a version that is empty or not printable — is the open's error, and the
  session does not exist. Such an error carries no records.
- **`Facts::host_key`** is the key the device presented, with its type — also when the pin was
  a bare fingerprint — so an application can learn the type and store the typed form.
- **A request.** `request` (and `read`, which is `request(Request::list(menu))`) calls
  `Policy::authorize` first: a floor menu is `Policy(RefusedByFloor)`, a menu the policy does not
  allow `Policy(NotAllowed)`, and the transport is not touched. Then the transport runs
  `Authorized::command`, and `Authorized::read` reads the output:
  1. `OutputEnd::TimedOut` → `Timeout`, with the complete records of what had arrived (list
     form only) and what was dropped;
  2. `OutputEnd::Overflow`, or more than `MAX_OUTPUT_BYTES` → `Protocol`, everything dropped;
  3. output on both standard output and standard error → `Protocol`;
  4. one of the console's error lines (§6.3) → `Reply::Absent` when it is
     `bad command name <word>` and `<word>` is exactly the menu's `may_be_absent`; otherwise
     `Device` with the line;
  5. anything else on standard error → `Protocol`;
  6. the menu's form, parsed → `Reply::Records`, redacted; or `Protocol` with the records that
     were complete before the failure.
- **Order.** One request at a time (`&mut self`); a reply never holds another request's output.
  To share a session between tasks, hold it in a `tokio::sync::Mutex`; better, open one per task.
- **Close** ends the connection, logs `ssh_session_closed`, and returns no device text. A
  session dropped without `close` ends its connection too, without the SSH disconnect message.
- **The policy is fixed** for the session's life; there is no setter.
- **`is_closed`** says whether the session can no longer send: its connection has ended or its
  lifetime has passed. It does no I/O.

### The session's lifecycle

| What came back | The session after it | What to do |
|---|---|---|
| `Ok(Reply)` | usable | — |
| `Policy(_)` | usable; nothing was sent | fix the request or the policy |
| `Device(_)` | usable | read `kind`; `NotEnoughPermissions` means the device account lacks a policy |
| `Protocol(_)` | usable | the output was not in a known form; report it with the device's version |
| `Timeout(op: "request")` | usable; that command's channel was closed | retry later, or raise `per_request` |
| `Timeout(op: "session-ttl")` | ended: `is_closed()` is `true` | open a new session |
| `Transport(Closed)` | ended when `is_closed()` is `true` (the connection is gone); otherwise the device closed that command's channel early | open a new session; for a closed channel, retry the read |
| `Transport(Refused)` | usable; the device would not run that command | check the device's SSH settings |
| `Transport(Io)` | state unknown | close it and open a new session |

Opening — `connect` or `establish` — fails, and no session exists, with
`Transport(InvalidOptions | HostKey | Negotiation | AuthRejected | Io)` or
`Timeout(op: "ssh-connect")` while connecting, or `Timeout(op: "session-ttl")` when `total` is
shorter than the connection took; and, from the version read, with `Device`, `Protocol`,
`Timeout(op: "request")`, `Transport(Closed)` or `Transport(Refused)`. The lifetime is `Timeouts::total` (five
minutes by default), counted from the start of the connection, within the ceiling `max_total`
(one to ten minutes). **Reconnecting needs the password again:** `ConnectOptions` takes the
`SecretString` by value and the crate wipes it after the login, and `SecretString` is not
`Clone`, so an application fetches the password from its store for each new session.

`Operation` cannot express anything but listing a menu:

```rust,compile_fail,E0599
let op = mikrotik_gate::Operation::Set;
```

---

## 6. The transport — `transport`

```rust
pub const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
pub const TERMINAL_SUFFIX: &str = "ct";

#[async_trait]
pub trait Transport: Send + Sized {
    async fn run(&mut self, command: &Command) -> Result<Output, GateError>;
    async fn close(self) -> Result<(), GateError>;
    fn host_key(&self) -> Option<HostKey> { None }
    fn extra_algorithms(&self) -> Vec<ExtraAlgorithm> { Vec::new() }
    fn is_closed(&self) -> bool { false }
}

pub struct Command { /* private; built only by the crate */ }
impl Command { pub fn as_str(&self) -> &str; }
impl Display for Command;

pub struct Output { /* private: standard output, standard error, exit status, end */ }
impl Output {
    pub fn new(stdout: Vec<u8>, stderr: Vec<u8>, exit_status: Option<u32>, end: OutputEnd) -> Output;
}
impl Debug for Output; // lengths only, never the device's text

#[non_exhaustive]
pub enum OutputEnd {
    Complete,
    TimedOut { op: &'static str, limit: Duration },
    Overflow { dropped: usize },
}
```

A transport carries a command the crate built and returns what the device wrote; it never sees
the request or the policy. `run` is called only with the command of an `Authorized` request, and
once at open with the version read. The time limits are the transport's to keep; the session has
no clock. A transport the consumer writes gets the same guarantees: it cannot obtain a command
the policy did not allow, and what it returns goes through the parser and redaction. The crate's
own implementation is `russh_transport::RusshTransport`.

`Output::new` is how a transport returns what the device wrote; `Command::as_str` is the line to
send. **An `Output` cannot be read outside the crate**: its fields are private and it has no
accessor, so a consumer that runs a transport itself — `RusshTransport::connect` and `run` —
still gets the device's text only through `Authorized::read`, the parser and redaction:

```rust,compile_fail,E0616
use mikrotik_gate::{Output, OutputEnd};
let output = Output::new(b"secret".to_vec(), Vec::new(), Some(0), OutputEnd::Complete);
let raw = output.stdout;
```

Neither `Command` nor `Authorized` can be built outside the crate:

```rust,compile_fail,E0451
let command = mikrotik_gate::Command { text: String::from("/user print") };
```

`HostKey::new` refuses a fingerprint not of the form `SHA256:` and 43 base64 characters
(the `Err` text does not echo it); `HostKey::from_str` refuses text that is not
`<type> <fingerprint>` or a bare fingerprint, and `HostKeyType::from_str` and `ExtraAlgorithm::from_str` an unknown
name. `ConnectOptions::new` sets port 22, no extra algorithms and `Timeouts::default()`; it checks
nothing — `RusshTransport::connect` does (§8). `Timeouts::validate` returns the first limit out of
range, with the value and the range; nothing is clamped.

### Connecting

```rust
pub struct ConnectOptions {
    pub host: String,                 // no whitespace, no control character
    pub port: u16,                    // 22 by default; 0 refused
    pub username: String,             // no '+', no control character, not empty
    pub password: krypto::SecretString,
    pub host_key: HostKey,            // required
    pub ssh_policy: SshPolicy,        // Modern by default; commonly Legacy for RouterOS v6
    pub timeouts: Timeouts,
}
impl ConnectOptions {
    pub fn new(host: impl Into<String>, username: impl Into<String>,
               password: krypto::SecretString, host_key: HostKey) -> ConnectOptions;
}
impl Debug for ConnectOptions; // the password as "[secret]"

#[non_exhaustive]
pub enum HostKeyType { Ed25519, EcdsaP256, EcdsaP384, EcdsaP521, Rsa }
impl HostKeyType {
    pub const ALL: &'static [HostKeyType];
    pub fn name(self) -> &'static str; // "ssh-ed25519", "ecdsa-sha2-nistp256", …, "ssh-rsa"
}
impl Display for HostKeyType; impl FromStr for HostKeyType;

pub struct HostKey { /* private */ }
impl HostKey {
    pub fn new(key_type: HostKeyType, fingerprint: &str) -> Result<HostKey, ConfigError>;
    pub fn fingerprint_only(fingerprint: &str) -> Result<HostKey, ConfigError>;
    pub fn key_type(&self) -> Option<HostKeyType>; // always Some for an observed key
    pub fn fingerprint(&self) -> &str;              // "SHA256:" + 43 base64 characters
}
impl Display for HostKey;  // "ssh-ed25519 SHA256:…", or the bare fingerprint without a type
impl FromStr for HostKey;  // either form; Err = ConfigError

#[non_exhaustive]
pub enum ExtraAlgorithm {
    KexEcdhNistp256, KexEcdhNistp384, KexEcdhNistp521,
    KexDhGroup14Sha1, KexDhGroupExchangeSha1, KexDhGroup1Sha1,
    CipherAes128Gcm, CipherAes128Cbc, CipherAes192Cbc, CipherAes256Cbc,
    MacHmacSha1, MacHmacSha1Etm,
}
impl ExtraAlgorithm {
    pub const LEGACY: &'static [ExtraAlgorithm]; // SHA-1 key exchanges, AES-CBC, SHA-1 MACs; stronger first
    pub const ALL: &'static [ExtraAlgorithm];
    pub fn name(self) -> &'static str; // the SSH name
}
impl Display for ExtraAlgorithm; impl FromStr for ExtraAlgorithm;

#[non_exhaustive]
pub enum SshPolicy { Modern /* default */, Legacy, Custom(Vec<ExtraAlgorithm>) }
impl SshPolicy {
    pub fn extra_algorithms(&self) -> Vec<ExtraAlgorithm>; // what it adds to Modern, in order
    pub fn is_legacy(&self) -> bool; // allows any algorithm of ExtraAlgorithm::LEGACY
}
impl Default for SshPolicy;  // Modern
impl Display for SshPolicy;  // "modern", "legacy", "custom:<name>,<name>…"
impl FromStr for SshPolicy;  // the same forms; Err = ConfigError

pub struct Timeouts {
    pub connect: Duration,     // ≥ 1s, ≤ MAX_CEILING; default 30s
    pub per_request: Duration, // ≥ 1s, ≤ MAX_CEILING; default 60s
    pub total: Duration,       // ≥ 1s, ≤ max_total; default 300s
    pub max_total: Duration,   // MIN_CEILING..=MAX_CEILING; default 300s
}
impl Timeouts {
    pub const MIN_CEILING: Duration; // 60s
    pub const MAX_CEILING: Duration; // 600s
    pub fn validate(&self) -> Result<(), ConfigError>;
}
impl Default for Timeouts;
```

The password is a `SecretString` and nothing else:

```rust,compile_fail,E0308
let options = mikrotik_gate::ConnectOptions::new(
    "192.0.2.1", "reader", String::from("plain text"),
    "ssh-ed25519 SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s".parse().unwrap(),
);
```

### 6.3 What the parser reads

The parser is crate-internal. It reads:

- **the list form** — an optional `Flags: L - meaning, …` legend; records that begin with their
  number (0, 1, 2 in order), then flags (letters, and `*` for a default entry), then a `;;; comment` to the end of the line or
  `name=value` fields; further fields on lines that begin with a space. A value is `"quoted"`
  with the console's escapes (`\" \\ \n \r \t \a \b \f \v \$ \? \_` and `\XX`, two upper-case
  hex digits), or unquoted to the next space; a word with no `=` after an unquoted value
  continues it with one space;
- **the properties form** — one `name: value` per line, trailing spaces removed;
- **the console's error lines** — `bad command name <word>`, `syntax error`,
  `expected end of command`, `not enough permissions` with an optional ` (<n>)`, each with an
  optional ` (line <n> column <n>)`, as the whole output.

Anything else fails: a line it cannot place, an unclosed quote, an unknown escape, a record
number out of order, a field twice in a record, output that does not end with a line end, and
every control character but the line end.

---

## 7. Errors — `error`

```rust
#[non_exhaustive]
pub enum GateError {
    Policy(PolicyError),
    Transport(TransportError),
    Device(DeviceError),
    Protocol(ProtocolError),
    Timeout(TimeoutError),
}
impl Display for GateError; impl std::error::Error for GateError;
impl Display for PolicyError; impl Display for TransportError; impl Display for DeviceError;
impl Display for ProtocolError; impl Display for TimeoutError; impl Display for Dropped;
impl From<PolicyError> for GateError; impl From<TransportError> for GateError;

#[non_exhaustive]
pub enum PolicyError {
    AccessNotImplemented(Access),
    FloorMenuNamed(Menu),
    SecretsForMenuNotAllowed(Menu),
    RefusedByFloor(Menu),
    NotAllowed(Menu),
}

#[non_exhaustive]
pub enum TransportError {
    InvalidOptions(String),
    HostKey { pinned: HostKey, observed: Option<HostKey>, certificate: bool, detail: String },
    Negotiation { offered: Vec<String>, detail: String },
    AuthRejected { username: String, remaining_methods: Vec<String>, partial_success: bool },
    Refused(String),
    Closed { detail: String },
    Io(String),
}

#[non_exhaustive]
pub enum DeviceErrorKind { BadCommand, SyntaxError, ExpectedEnd, NotEnoughPermissions }

#[non_exhaustive]
pub struct DeviceError { pub menu: Option<Menu>, pub kind: DeviceErrorKind, pub message: String }
#[non_exhaustive] pub struct ProtocolError {
    pub menu: Option<Menu>, pub detail: String, pub records: Vec<Record>, pub dropped: Option<Dropped>,
    pub shape: Option<String>, // the masked shape of what could not be read; never a value
}
#[non_exhaustive] pub struct TimeoutError {
    pub op: &'static str, pub limit: Duration, pub menu: Option<Menu>,
    pub records: Vec<Record>, pub dropped: Option<Dropped>,
}
impl TimeoutError {
    pub const CONNECT: &'static str = "ssh-connect";     // connecting, and the enrollment probe
    pub const REQUEST: &'static str = "request";         // one command and its output
    pub const SESSION_TTL: &'static str = "session-ttl"; // the session's lifetime
}
pub struct Dropped { pub at: usize, pub len: usize }

pub struct ConfigError { /* private */ }
impl ConfigError { pub fn message(&self) -> &str; }
impl Display for ConfigError; impl std::error::Error for ConfigError;
```

| Case | When | What the device saw |
|---|---|---|
| `Policy` | A policy could not be built, or the policy refused a request | Nothing |
| `Transport` | Options refused before connecting (`InvalidOptions`); host key not the pin (`HostKey`, with the key the device presented, and `certificate` set when it came as a host certificate, which is never accepted); no common algorithm (`Negotiation`, with what the device offered); login refused or incomplete (`AuthRejected`, `partial_success` when the password was accepted and more is required); a channel or the command refused (`Refused`); the connection ended under a session (`Closed`); the network or SSH failed (`Io`) | Possibly a connection, never a command — but `Refused` |
| `Device` | One of the console's error lines, other than an absent menu | The command |
| `Protocol` | Output the parser could not read, output past the bound, or output on standard error | The command |
| `Timeout` | `ssh-connect` (`TimeoutError::CONNECT`), `request` (`REQUEST`) or `session-ttl` (`SESSION_TTL`) ran out; a session-ttl refusal of a request names the menu | Possibly the command |

**Every error's `Display` ends with what to do**, after ` — `, consistent with the lifecycle
table in §5: a host-key mismatch says to pin the presented key only after an operator has
confirmed it (or that a certificate is not accepted); `AuthRejected` to check the user and the
password, with no `+` in the user name and no SSH key on the account; `Negotiation` — when the
device offered only algorithms `SshPolicy::Legacy` adds — "the device offers only older
algorithms (<names>); connect with SshPolicy::Legacy"; `Device` by its kind
(`NotEnoughPermissions`: the account's group needs at least the `ssh` and `read` policies;
`BadCommand`: this device's RouterOS version does not have the menu); `Protocol` to report it
with the device's version and its shape; `Timeout` which limit to raise; `Closed` and `Io` to
open a new session. An application that logs `error.to_string()` gives its operator the action.

**`ProtocolError::shape`** shows what could not be read without its data: the offending line
and the line before it, each at most 200 bytes, as `line <n>: «…»; line <n>: «…»`. Every byte
of a value — quoted or not — and of a `;;;` comment is replaced by `*`, every control byte by
`^`, lengths kept; field names, `=`, `:`, quotes, backslashes, spaces, record numbers, the flag
letters after them and the `;;;` marker stay. A word that is none of these is masked whole. It
is in `Display`, and in the `reply_not_understood` debug event, so a format mismatch can be
fixed from an application's log; no value is ever in it.

`DeviceError::kind` says which error line: `BadCommand` (`bad command name <word>`),
`SyntaxError`, `ExpectedEnd`, `NotEnoughPermissions`; the enum is `#[non_exhaustive]`, so a
`match` has a wildcard arm for kinds a later release adds. `ConfigError` is what parsing a
`HostKey`, `HostKeyType` or `ExtraAlgorithm` and `Timeouts::validate` return; it implements
`std::error::Error`, so `?` carries it into an application's error type. Its message never
echoes a fingerprint, a pin or a password; it may name a key type, an algorithm name or a
duration that was given. `menu` is `None` for the version read at open. `detail` is the crate's own words. `message` is
the recognised error line, printable ASCII. `records` are complete records, redacted under the
session's policy; `dropped` is the device output not accepted, by offset and length. `HostKey`'s
error says the password was not sent. Every `Display` text is printable.

---

## 8. `russh_transport` — real SSH *(feature `russh-transport`)*

```rust
pub struct RusshTransport { /* private */ }
impl RusshTransport {
    pub async fn connect(options: ConnectOptions) -> Result<RusshTransport, GateError>;
}
impl Transport for RusshTransport;

pub async fn observe_host_key(host: &str, port: u16, key_type: Option<HostKeyType>,
                              ssh_policy: &SshPolicy, timeouts: &Timeouts)
    -> Result<HostKey, GateError>;

#[non_exhaustive]
pub struct Algorithms { pub kex: Vec<String>, pub host_key: Vec<String>,
                        pub cipher: Vec<String>, pub mac: Vec<String> }
pub fn algorithms(key_type: Option<HostKeyType>, ssh_policy: &SshPolicy) -> Algorithms;
```

- **`connect`**, in order: host, port, user name and `Timeouts` checked (`InvalidOptions`,
  nothing sent); TCP; key exchange offering the host-key algorithms of the pinned type, or every
  type when the pin is a bare fingerprint; the host key compared with the pin — its type when
  the pin has one, and its fingerprint, in constant time — a host
  certificate is refused — `TransportError::HostKey` with `certificate: true`, logged as
  `ssh_host_key_mismatch` with `observed` naming the certificate's key; the login as `<username>+ct`, with the password taken out of its
  secret type into a copy that is wiped after it, and the secret type dropped after the login.
  A rejected login is `AuthRejected`; a login that fails naming no method on a connection that
  has ended is `Io`. Every step runs under `Timeouts::connect`, never past `total`.
- **`run`**: a session channel of its own per command, `exec`, then standard output, standard
  error (extended data) and the exit status until the command ends: as soon as the device has
  sent both its exit status and end-of-file — the transport does not wait for the channel's
  close after that. A channel the device closes before both have arrived, and a connection that
  ends, are `Closed`, never a complete output. The command runs under
  `per_request`, never past `total`; past `total` nothing is sent (`Timeout`, `session-ttl`);
  when time runs out the channel is closed and the output so far ends `TimedOut`. An exec the
  device refuses, or a channel open it refuses, is `Refused`; a channel that cannot be opened
  because the connection is gone is `Closed`. Another failure on a live connection is `Io`. Output past `MAX_OUTPUT_BYTES` is dropped and the
  channel closed (`Overflow`).
- **`close`** sends an SSH disconnect, waits at most five seconds, and returns `Ok`.
- **Algorithms.** russh's defaults (`russh::Preferred::DEFAULT` with the crate's features): the
  key exchanges curve25519 and Diffie-Hellman group exchange and groups 14–18 with SHA-2;
  `ssh-ed25519`, ECDSA, `rsa-sha2-512`, `rsa-sha2-256` and `ssh-rsa` host keys; chacha20-poly1305,
  aes256-gcm and aes-ctr; hmac-sha2 with encrypt-then-MAC first. Restricted to the pinned host-key
  type, when the pin has one. This is `SshPolicy::Modern`. `SshPolicy::Legacy` appends
  `ExtraAlgorithm::LEGACY` — the SHA-1 key exchanges, AES-CBC and the SHA-1 MACs, which RouterOS v6
  devices commonly need — and `SshPolicy::Custom` exactly the algorithms it lists, each after the
  defaults of its kind, so a device that has a modern algorithm uses it. `ssh-rsa` host-key
  signatures (SHA-1) are already in the default set. A legacy connection logs `ssh_connect` at
  `warn`, and every policy that adds algorithms logs `ssh_extra_algorithms`. Strict key exchange is always asked for. No null cipher, no 3DES. Compression is
  set to `none` explicitly. **The default lists follow the russh features of the application's
  whole build:** cargo unifies features, so if another crate in the tree enables, for example,
  russh's post-quantum key exchanges, `russh::Preferred::DEFAULT` — and so this crate's list —
  includes them; `algorithms()` reports the lists as built.
- **`algorithms`** returns the four lists a connection offers for `key_type` and `ssh_policy`,
  in order of preference, by SSH name; `Algorithms` holds them.
- **`observe_host_key`** takes no credential and no policy: it runs the key exchange, keeps the
  key the device presented and disconnects. It pins nothing. `key_type` restricts the
  negotiation to one type; `None` offers all. It runs under `timeouts.connect`
  (`ssh-connect`). The `HostKey` it returns always has its type: `Display` gives the typed
  form, `ssh-ed25519 SHA256:…`, and `fingerprint()` the bare one. Store the typed form, and
  parse it back with `str::parse::<HostKey>()`; it also restricts the negotiation. A bare
  fingerprint is accepted for stores that hold only that.
- **`is_closed`** is `true` once the connection has ended or `Timeouts::total` has passed.
- **A connection that ends** under an established session — while a command runs, or when a
  channel cannot be opened on it — is `TransportError::Closed`, logged as `ssh_session_failed`.

---

## Logging — the tracing facade

The crate emits events through `tracing` and never decides where they go. No event carries the
password, a field's value, or device text the parser has not accepted.

| Event | Level | Fields |
|---|---|---|
| `session_open` | info | `access`, `allowed` |
| `request_sent` | debug | `menu` |
| `request_refused` | warn | `reason` |
| `menu_absent` | info | `menu` |
| `reply` | debug | `menu`, `records`, `unknown_fields` |
| `ssh_connect` | info; warn when `legacy` | `host`, `port`, `username`, `host_key`, `ssh_policy`, `legacy` |
| `ssh_extra_algorithms` | warn | `host`, `ssh_policy`, `legacy`, `algorithms` |
| `reply_not_understood` | debug | `menu`, `detail`, `shape` — the masked shape, never a value |
| `ssh_connect_refused`, `ssh_host_key_probe_refused` | warn | `reason` |
| `ssh_host_key_verified` | debug | `host_key` |
| `ssh_host_key_mismatch` | warn | `pinned`, `observed` |
| `ssh_connect_failed`, `ssh_host_key_probe_failed` | warn | `host`, `error` |
| `ssh_auth_failed` | warn | `host`, `username`, `partial_success`, `remaining_methods` |
| `ssh_session_established` | info | `host`, `username` |
| `ssh_session_failed` | warn | `error` — the connection ended under a session |
| `ssh_session_closed` | info | — `close` ended the session |
| `ssh_host_key_probe`, `ssh_host_key_observed` | info | `host`, `port`, (`host_key`) |

---

## Known limits

- **Free text is not redacted.** A secret typed into a comment cannot be recognised by its name.
- **russh's own copy of the password** while it logs in is outside the crate's reach.
- **The properties form** cannot tell a value's trailing spaces from the console's; they are
  removed. A value in it is taken as the device printed it, without unescaping.
- **No record identity.** The list form prints a record's position, not its internal id; the
  crate keeps the order and does not invent an identity.
- **SSH keys are not used.** The account must have no SSH key on the device: under the default
  setting RouterOS refuses password login for a user with a key.

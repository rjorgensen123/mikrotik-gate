// SPDX-License-Identifier: MIT OR Apache-2.0
//! How an application embeds the crate: a service-style read of one device, run as a task
//! of its own, with every error turned into what an operator should do.
//!
//! ```text
//! cargo run --example embed --features russh-transport -- \
//!     192.0.2.1 reader "ssh-ed25519 SHA256:…" [--ssh-policy modern|legacy] < password-file
//! ```
//!
//! The device's settings — host, user, pin, SSH policy — come from the
//! application's own store; here, from the command line. The password comes from the
//! first line of standard input and is fetched again for every session: the crate takes
//! it by value and wipes it after the login.

use std::io::Read;
use std::process::ExitCode;

use mikrotik_gate::{
    Access, ConnectOptions, DeviceErrorKind, GateError, HostKey, Menu, Policy, PolicyError,
    Records, Reply, SecretString, Session, SshPolicy, TimeoutError, Transport, TransportError,
};
use zeroize::Zeroizing;

/// One device, as an application stores it.
#[derive(Clone)]
struct Device {
    host: String,
    user: String,
    /// Typed (`ssh-ed25519 SHA256:…`) or bare (`SHA256:…`), as stored at enrollment.
    pin: HostKey,
    /// The device's SSH policy, stored as text: `modern` for RouterOS v7, commonly
    /// `legacy` for v6.
    ssh_policy: SshPolicy,
}

/// What the application keeps of a read.
#[derive(Default)]
struct Inventory {
    version: String,
    hostname: Option<String>,
    model: Option<String>,
    /// Name, type, flags.
    interfaces: Vec<(String, String, String)>,
    /// Name, mode, members as printed (comma-separated).
    bonds: Vec<(String, String, String)>,
    /// Name, VLAN id, parent.
    vlans: Vec<(String, String, String)>,
    /// Address, interface.
    addresses: Vec<(String, String)>,
}

/// The policy: exactly the menus this application reads, and no secrets.
fn policy() -> Result<Policy, PolicyError> {
    [
        Menu::SystemIdentity,
        Menu::SystemResource,
        Menu::SystemRouterboard,
        Menu::Interface,
        Menu::InterfaceBonding,
        Menu::InterfaceVlan,
        Menu::IpAddress,
        Menu::Ipv6Address,
    ]
    .into_iter()
    .fold(Policy::builder(Access::ReadOnly), |builder, menu| {
        builder.allow(menu)
    })
    .build()
}

fn text(records: &Records, at: usize, name: &str) -> Option<String> {
    records.records().get(at)?.text(name).map(str::to_string)
}

fn rows(records: Option<&Records>, names: [&str; 3]) -> Vec<(String, String, String)> {
    let Some(records) = records else {
        return Vec::new();
    };
    records
        .records()
        .iter()
        .map(|r| {
            let get = |n: &str| r.text(n).unwrap_or("").to_string();
            let third = if names[2] == "flags" {
                r.flags().to_string()
            } else {
                get(names[2])
            };
            (get(names[0]), get(names[1]), third)
        })
        .collect()
}

/// Every read of one session. Any error ends this read; the caller decides what to do.
async fn read_all<T: Transport>(session: &mut Session<T>) -> Result<Inventory, GateError> {
    let mut inventory = Inventory {
        version: session.facts().version().to_string(),
        ..Inventory::default()
    };
    let identity = session.read(Menu::SystemIdentity).await?;
    inventory.hostname = identity.records().and_then(|r| text(r, 0, "name"));

    // The model: the routerboard's, unless the menu is absent (v7 CHR, x86) or says there
    // is no routerboard (v6 CHR); then the resource's board-name.
    let routerboard = session.read(Menu::SystemRouterboard).await?;
    inventory.model = match routerboard.records() {
        Some(r) if text(r, 0, "routerboard").as_deref() != Some("no") => text(r, 0, "model"),
        _ => {
            let resource = session.read(Menu::SystemResource).await?;
            resource.records().and_then(|r| text(r, 0, "board-name"))
        }
    };

    let interfaces = session.read(Menu::Interface).await?;
    inventory.interfaces = rows(interfaces.records(), ["name", "type", "flags"]);
    let bonds = session.read(Menu::InterfaceBonding).await?;
    inventory.bonds = rows(bonds.records(), ["name", "mode", "slaves"]);
    let vlans = session.read(Menu::InterfaceVlan).await?;
    inventory.vlans = rows(vlans.records(), ["name", "vlan-id", "interface"]);

    for menu in [Menu::IpAddress, Menu::Ipv6Address] {
        // `/ipv6/address` is absent on v6 without the IPv6 package: no addresses, no error.
        if let Reply::Records(records) = session.read(menu).await? {
            for r in records.records() {
                let get = |n: &str| r.text(n).unwrap_or("").to_string();
                inventory.addresses.push((get("address"), get("interface")));
            }
        }
    }
    Ok(inventory)
}

/// One session, opened and closed for this task. The password is moved in, and wiped by
/// the crate after the login.
async fn read_device(device: Device, password: SecretString) -> Result<Inventory, GateError> {
    let mut options = ConnectOptions::new(&device.host, &device.user, password, device.pin);
    options.ssh_policy = device.ssh_policy;
    let mut session = Session::connect(options, policy()?).await?;
    let result = read_all(&mut session).await;
    // Close whatever happened; a session that has ended has nothing left to close.
    if !session.is_closed() {
        let _ = session.close().await;
    }
    result
}

/// What an operator should do about an error.
fn operator_action(error: &GateError) -> &'static str {
    match error {
        GateError::Transport(TransportError::HostKey { .. }) => {
            "the device is not the one pinned, or someone is in between: do not retry; \
             compare its key with the device's own before pinning again"
        }
        GateError::Transport(TransportError::AuthRejected {
            partial_success: true,
            ..
        }) => "the device wants a second factor, which this client does not offer",
        GateError::Transport(TransportError::AuthRejected { .. }) => {
            "wrong user or password, or the user has an SSH key on the device"
        }
        GateError::Transport(TransportError::Negotiation { .. }) => {
            "no common SSH algorithm: store SshPolicy::Legacy for this device if the operator accepts \
             older algorithms, or upgrade the device"
        }
        GateError::Transport(TransportError::InvalidOptions(_)) => "fix the device's settings",
        GateError::Transport(TransportError::Closed { .. }) => {
            "the connection ended: retry with a new session"
        }
        GateError::Transport(TransportError::Refused(_)) => {
            "the device would not run the command: check the SSH settings on the device"
        }
        GateError::Transport(_) => "the device is unreachable: retry later",
        GateError::Timeout(t) if t.op == TimeoutError::SESSION_TTL => {
            "the session's lifetime ran out: retry with a new session, or raise Timeouts::total"
        }
        GateError::Timeout(_) => "the device did not answer in time: retry later",
        GateError::Device(e) if e.kind == DeviceErrorKind::NotEnoughPermissions => {
            "the account may not read this: check the account's group policies (ssh, read)"
        }
        GateError::Device(_) => "the device refused the read: report it with its version",
        GateError::Protocol(_) => {
            "the device's output was not in a known form: report it with its version"
        }
        GateError::Policy(_) => "a programming error: the policy does not allow the read",
        _ => "an error this application does not know: report it",
    }
}

fn print(inventory: &Inventory) {
    let none = || "-".to_string();
    println!("version:  {}", inventory.version);
    println!(
        "hostname: {}",
        inventory.hostname.clone().unwrap_or_else(none)
    );
    println!("model:    {}", inventory.model.clone().unwrap_or_else(none));
    for (name, kind, flags) in &inventory.interfaces {
        println!("interface {name} type {kind} flags {flags}");
    }
    for (name, mode, members) in &inventory.bonds {
        println!("bond {name} mode {mode} members {members}");
    }
    for (name, id, parent) in &inventory.vlans {
        println!("vlan {name} id {id} on {parent}");
    }
    for (address, interface) in &inventory.addresses {
        println!("address {address} on {interface}");
    }
}

fn parse_args() -> Result<Device, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut ssh_policy = SshPolicy::Modern;
    let mut positional = Vec::new();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if arg == "--ssh-policy" {
            let text = rest.next().ok_or("--ssh-policy needs a value")?;
            ssh_policy = text.parse().map_err(|e| format!("the SSH policy: {e}"))?;
        } else {
            positional.push(arg);
        }
    }
    let [host, user, pin] = positional[..] else {
        return Err(
            "usage: embed HOST USER PIN [--ssh-policy modern|legacy] < password".to_string(),
        );
    };
    Ok(Device {
        host: host.clone(),
        user: user.clone(),
        pin: pin.parse().map_err(|e| format!("the pin: {e}"))?,
        ssh_policy,
    })
}

/// The most bytes a password may have here: the buffer is allocated once, at this size.
const MAX_PASSWORD: usize = 1024;

/// The first line of standard input — in an application, its secret store. It is read a
/// byte at a time from `/dev/stdin`, without the standard library's buffer, into a buffer
/// allocated once and wiped when dropped, and moved without a copy into the secret type,
/// which wipes the `String` it takes. Not wiped: the kernel's buffers and the pipe.
fn fetch_password() -> Result<SecretString, String> {
    let mut stdin = std::fs::File::open("/dev/stdin")
        .map_err(|e| format!("cannot open standard input: {e}"))?;
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD));
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        match stdin.read(&mut byte[..]) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) if line.len() == MAX_PASSWORD => {
                return Err(format!("the password is longer than {MAX_PASSWORD} bytes"));
            }
            Ok(_) => line.push(byte[0]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("cannot read the password: {e}")),
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    let text = String::from_utf8(std::mem::take(&mut *line)).map_err(|e| {
        drop(Zeroizing::new(e.into_bytes()));
        "the password is not valid UTF-8".to_string()
    })?;
    SecretString::from_string(text).map_err(|e| format!("cannot hold the password: {e}"))
}

#[tokio::main]
async fn main() -> ExitCode {
    let device = match parse_args() {
        Ok(device) => device,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let password = match fetch_password() {
        Ok(password) => password,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    // A task of its own: the session is Send, and lives and ends inside the task.
    let task = tokio::spawn(read_device(device, password));
    match task.await {
        Ok(Ok(inventory)) => {
            print(&inventory);
            ExitCode::SUCCESS
        }
        Ok(Err(e)) => {
            eprintln!("error: {e}\nwhat to do: {}", operator_action(&e));
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("the task failed: {e}");
            ExitCode::FAILURE
        }
    }
}

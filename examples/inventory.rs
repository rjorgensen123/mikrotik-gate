// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reads every menu of `Menu::INVENTORY` from one RouterOS device, over SSH, through a
//! policy that allows exactly that list and shows no secrets: the five data points of the
//! first release — the hostname, the model, every interface, bonding with its member
//! ports, and the IPv4 and IPv6 addresses with their interfaces — and beside them the
//! VLANs, the bridges and their ports, and the licence; and the device's version.
//!
//! For Unix terminals: the password is read from `/dev/tty` or `/dev/stdin`, with `stty`
//! turning the terminal's echo off.
//!
//! Enrollment, with no credential — prints the device's host-key type and fingerprint
//! and does nothing else:
//!
//! ```text
//! cargo run --example inventory --features russh-transport -- --enroll 192.0.2.1
//! ```
//!
//! Inventory, with the key a person has approved pinned:
//!
//! ```text
//! cargo run --example inventory --features russh-transport -- \
//!     192.0.2.1 reader "ssh-ed25519 SHA256:…"
//! ```
//!
//! The password is read from the terminal with echo off, or with `--password-stdin` as
//! the first line of standard input; never from the command line. Options:
//! `--port N`, `--key-type TYPE` (enrollment), and `--ssh-policy modern|legacy|custom:<names>`:
//! `modern`, the default, for RouterOS v7; `legacy` for a v6 device that offers only older
//! algorithms (its error then says so).
//!
//! How the data is presented is this program's decision, not the crate's: it marks the
//! Ethernet ports by combining `/interface` with `/interface/ethernet`, and takes the
//! model from `/system/resource` where `/system/routerboard` is absent or says there is
//! no routerboard.

mod password;

use std::process::ExitCode;

use mikrotik_gate::russh_transport::observe_host_key;
use mikrotik_gate::{
    Access, ConnectOptions, HostKey, HostKeyType, Menu, Policy, Record, Records, Reply, Session,
    SshPolicy, Timeouts, Transport,
};

const USAGE: &str = "\
usage: inventory --enroll HOST [--port N] [--key-type TYPE] [--ssh-policy POLICY]
       inventory HOST USER \"TYPE FINGERPRINT\" [--port N] [--ssh-policy POLICY] [--password-stdin]
POLICY: modern (the default, RouterOS v7), legacy (older devices, commonly RouterOS v6),
        or custom:<name>,<name>… (exactly those algorithms beyond modern)";

/// What the command line asks for.
enum Mode {
    Enroll {
        host: String,
        key_type: Option<HostKeyType>,
    },
    Inventory {
        host: String,
        user: String,
        key: HostKey,
        password_stdin: bool,
    },
}

struct Args {
    mode: Mode,
    port: u16,
    ssh_policy: SshPolicy,
}

fn parse_args() -> Result<Args, String> {
    let mut positional = Vec::new();
    let mut enroll = false;
    let mut port = 22;
    let mut key_type = None;
    let mut ssh_policy = SshPolicy::Modern;
    let mut password_stdin = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "--enroll" => enroll = true,
            "--password-stdin" => password_stdin = true,
            "--port" => {
                port = value("--port")?
                    .parse()
                    .map_err(|_| "--port takes a number".to_string())?;
            }
            "--key-type" => {
                key_type = Some(value("--key-type")?.parse().map_err(|e| format!("{e}"))?);
            }
            "--ssh-policy" => {
                ssh_policy = value("--ssh-policy")?.parse().map_err(|e| format!("{e}"))?;
            }
            // `--password=…` too: the value is never echoed, not even in an error.
            other if other == "--password" || other.starts_with("--password=") => {
                return Err("the password is never taken on the command line".to_string());
            }
            // Only the option's name is shown, never a value given with `=`.
            other if other.starts_with("--") => {
                let name = other.split('=').next().unwrap_or(other);
                return Err(format!("unknown option {name}"));
            }
            _ => positional.push(arg),
        }
    }
    let mode = match (enroll, positional.as_slice()) {
        (true, [host]) => Mode::Enroll {
            host: host.clone(),
            key_type,
        },
        (false, [host, user, key]) => Mode::Inventory {
            host: host.clone(),
            user: user.clone(),
            key: key.parse().map_err(|e| format!("{e}"))?,
            password_stdin,
        },
        _ => return Err(USAGE.to_string()),
    };
    Ok(Args {
        mode,
        port,
        ssh_policy,
    })
}

/// The policy: exactly the menus of `Menu::INVENTORY`, each an ordinary allow entry, and
/// no secrets — the licence's `password` comes back redacted.
fn policy() -> Policy {
    Menu::INVENTORY
        .iter()
        .fold(Policy::builder(Access::ReadOnly), |builder, menu| {
            builder.allow(*menu)
        })
        .build()
        .expect("a read-only policy of allowable menus builds")
}

fn text(record: &Record, name: &str) -> String {
    record
        .get(name)
        .map_or_else(|| "-".to_string(), |value| value.to_string())
}

/// A record's flags, spelled out with the device's own legend.
fn state(records: &Records, record: &Record) -> String {
    let words: Vec<String> = record
        .flags()
        .chars()
        .map(|letter| {
            records
                .flag_legend()
                .iter()
                .find(|f| f.letter() == letter)
                .map_or_else(|| letter.to_string(), |f| f.meaning().to_lowercase())
        })
        .collect();
    if words.is_empty() {
        "-".to_string()
    } else {
        words.join(",")
    }
}

async fn read<T: Transport>(session: &mut Session<T>, menu: Menu) -> Result<Reply, String> {
    session
        .read(menu)
        .await
        .map_err(|e| format!("reading {menu}: {e}"))
}

fn records(reply: &Reply) -> Option<&Records> {
    reply.records()
}

/// Read every menu of the inventory, and print the five data points and what lies beside
/// them.
async fn inventory<T: Transport>(session: &mut Session<T>) -> Result<(), String> {
    println!("version:   {}", session.facts().version());
    if let Some(key) = session.facts().host_key() {
        println!("host key:  {key}");
    }

    let identity = read(session, Menu::SystemIdentity).await?;
    if let Some(record) = records(&identity).and_then(|r| r.records().first()) {
        println!("hostname:  {}", text(record, "name"));
    }

    let routerboard = read(session, Menu::SystemRouterboard).await?;
    let resource = read(session, Menu::SystemResource).await?;
    let board = records(&routerboard)
        .and_then(|r| r.records().first())
        .filter(|r| r.text("routerboard") != Some("no"));
    match board {
        Some(record) => println!(
            "model:     {} (serial {}, revision {})",
            text(record, "model"),
            text(record, "serial-number"),
            text(record, "revision")
        ),
        None => {
            if let Some(record) = records(&resource).and_then(|r| r.records().first()) {
                println!(
                    "model:     {} ({}; no routerboard)",
                    text(record, "board-name"),
                    text(record, "architecture-name")
                );
            }
        }
    }

    // The licence: `software-id` and `nlevel` on hardware and x86, `system-id` and `level`
    // on CHR. Its `password` is a secret field, redacted by this policy, and not printed.
    let licence = read(session, Menu::SystemLicense).await?;
    if let Some(record) = records(&licence).and_then(|r| r.records().first()) {
        let (id, level) = match record.get("system-id") {
            Some(_) => ("system-id", "level"),
            None => ("software-id", "nlevel"),
        };
        println!(
            "licence:   {id} {}, {level} {}",
            text(record, id),
            text(record, level)
        );
    }

    let interfaces = read(session, Menu::Interface).await?;
    let ethernet = read(session, Menu::InterfaceEthernet).await?;
    let ports: Vec<String> = records(&ethernet)
        .map(|r| r.records().iter().map(|p| text(p, "name")).collect())
        .unwrap_or_default();
    if let Some(all) = records(&interfaces) {
        println!("\ninterfaces ({}):", all.records().len());
        for record in all.records() {
            let name = text(record, "name");
            let port = if ports.contains(&name) {
                format!(
                    " ethernet port, default name {}",
                    text(record, "default-name")
                )
            } else {
                String::new()
            };
            println!(
                "  {name:<20} type {:<12} state {}{port}",
                text(record, "type"),
                state(all, record)
            );
        }
    }

    let bonding = read(session, Menu::InterfaceBonding).await?;
    if let Some(all) = records(&bonding) {
        println!("\nbonding ({}):", all.records().len());
        for record in all.records() {
            println!(
                "  {:<20} mode {:<14} members {}",
                text(record, "name"),
                text(record, "mode"),
                text(record, "slaves")
            );
        }
    }

    let vlans = read(session, Menu::InterfaceVlan).await?;
    if let Some(all) = records(&vlans) {
        println!("\nVLANs ({}):", all.records().len());
        for record in all.records() {
            println!(
                "  {:<20} id {:<6} on {}",
                text(record, "name"),
                text(record, "vlan-id"),
                text(record, "interface")
            );
        }
    }

    let bridges = read(session, Menu::InterfaceBridge).await?;
    let bridge_ports = read(session, Menu::InterfaceBridgePort).await?;
    if let Some(all) = records(&bridges) {
        println!("\nbridges ({}):", all.records().len());
        for record in all.records() {
            println!(
                "  {:<20} vlan-filtering {:<4} protocol {}",
                text(record, "name"),
                text(record, "vlan-filtering"),
                text(record, "protocol-mode")
            );
        }
    }
    if let Some(all) = records(&bridge_ports) {
        println!("\nbridge ports ({}):", all.records().len());
        for record in all.records() {
            println!(
                "  {:<20} in {:<16} pvid {:<6} hw {:<4} state {}",
                text(record, "interface"),
                text(record, "bridge"),
                text(record, "pvid"),
                text(record, "hw"),
                state(all, record)
            );
        }
    }

    for (menu, label) in [(Menu::IpAddress, "IPv4"), (Menu::Ipv6Address, "IPv6")] {
        let reply = read(session, menu).await?;
        match records(&reply) {
            None => println!("\n{label} addresses: {menu} is absent on this device"),
            Some(all) => {
                println!("\n{label} addresses ({}):", all.records().len());
                for record in all.records() {
                    println!(
                        "  {:<42} on {} (actual {}) state {}",
                        text(record, "address"),
                        text(record, "interface"),
                        text(record, "actual-interface"),
                        state(all, record)
                    );
                }
            }
        }
    }
    Ok(())
}

async fn run(args: Args) -> Result<(), String> {
    let timeouts = Timeouts::default();
    match args.mode {
        Mode::Enroll { host, key_type } => {
            let key = observe_host_key(&host, args.port, key_type, &args.ssh_policy, &timeouts)
                .await
                .map_err(|e| e.to_string())?;
            println!("{key}");
            eprintln!(
                "Compare it with the device's own before you pin it: this program pins nothing."
            );
            Ok(())
        }
        Mode::Inventory {
            host,
            user,
            key,
            password_stdin,
        } => {
            let password = password::read_password(password_stdin)?;
            let mut options = ConnectOptions::new(host, user, password, key);
            options.port = args.port;
            options.ssh_policy = args.ssh_policy;
            let mut session = Session::connect(options, policy())
                .await
                .map_err(|e| e.to_string())?;
            let result = inventory(&mut session).await;
            session.close().await.map_err(|e| e.to_string())?;
            result
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

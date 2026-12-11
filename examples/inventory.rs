// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reads the five data points of the first release from one RouterOS device, over SSH,
//! through a policy that allows exactly the menus they need and no secrets: the
//! hostname, the model, every interface, bonding with its member ports, and the IPv4 and
//! IPv6 addresses with their interfaces — and the device's version.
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

use std::io::{Read, Write};
use std::process::ExitCode;

use mikrotik_gate::russh_transport::observe_host_key;
use mikrotik_gate::{
    Access, ConnectOptions, HostKey, HostKeyType, Menu, Policy, Record, Records, Reply, Session,
    Timeouts, Transport,
};
use mikrotik_gate::{SecretString, SshPolicy};
use zeroize::Zeroizing;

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

/// The most bytes a password may have here: the buffer is allocated once at this size
/// and never grows, so no copy of a part of the password is left behind by a reallocation.
const MAX_PASSWORD: usize = 1024;

/// One line from `reader`, a byte at a time, into a buffer of `MAX_PASSWORD` bytes
/// allocated once, without the line end. The buffer and the one-byte read slot are wiped
/// when they are dropped, on every path.
fn read_line(reader: &mut impl Read) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD));
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        match reader.read(&mut byte[..]) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) if line.len() == MAX_PASSWORD => {
                // Read and discard the rest of the line, so it is not left for the next
                // read of the terminal; each byte passes through the wiped slot alone.
                while matches!(reader.read(&mut byte[..]), Ok(1) if byte[0] != b'\n') {}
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
    Ok(line)
}

/// The password, from the terminal with echo off, or from the first line of standard
/// input — never from the command line.
///
/// What is wiped: the line is read without buffering — straight from `/dev/tty`, or from
/// `/dev/stdin` rather than through the standard library's buffered stdin — into the
/// fixed buffer of [`read_line`], which is wiped on every error path; on success its bytes
/// move, without a copy, into a `String` and then into the secret type, which wipes that
/// `String` as it takes it. What is not: the terminal's and the kernel's own buffers, the
/// pipe that fed standard input, and the copy the SSH library makes when it logs in.
fn read_password(from_stdin: bool) -> Result<SecretString, String> {
    let line = if from_stdin {
        let mut stdin = std::fs::File::open("/dev/stdin")
            .map_err(|e| format!("cannot open standard input: {e}"))?;
        read_line(&mut stdin)?
    } else {
        let mut tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|e| {
                format!("no terminal to read the password from ({e}); use --password-stdin")
            })?;
        let stty = |tty: &std::fs::File, arg: &str| {
            std::process::Command::new("stty")
                .arg(arg)
                .stdin(tty.try_clone().map_err(|e| e.to_string())?)
                .status()
                .map_err(|e| e.to_string())
                .and_then(|s| s.success().then_some(()).ok_or("stty failed".to_string()))
        };
        eprint!("password: ");
        let _ = std::io::stderr().flush();
        stty(&tty, "-echo").map_err(|e| format!("cannot turn the terminal's echo off: {e}"))?;
        let read = read_line(&mut tty);
        let restored = stty(&tty, "echo");
        eprintln!();
        let line = read?;
        restored.map_err(|e| format!("cannot turn the terminal's echo back on: {e}"))?;
        line
    };
    let mut line = line;
    let bytes = std::mem::take(&mut *line);
    let text = String::from_utf8(bytes).map_err(|e| {
        drop(Zeroizing::new(e.into_bytes()));
        "the password is not valid UTF-8".to_string()
    })?;
    SecretString::from_string(text).map_err(|e| format!("cannot hold the password: {e}"))
}

/// The policy: exactly the menus of the five data points, and no secrets.
fn policy() -> Policy {
    Policy::builder(Access::ReadOnly)
        .allow(Menu::SystemIdentity)
        .allow(Menu::SystemResource)
        .allow(Menu::SystemRouterboard)
        .allow(Menu::Interface)
        .allow(Menu::InterfaceEthernet)
        .allow(Menu::InterfaceBonding)
        .allow(Menu::IpAddress)
        .allow(Menu::Ipv6Address)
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

/// Read and print the five data points.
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
            let resource = read(session, Menu::SystemResource).await?;
            if let Some(record) = records(&resource).and_then(|r| r.records().first()) {
                println!(
                    "model:     {} ({}; no routerboard)",
                    text(record, "board-name"),
                    text(record, "architecture-name")
                );
            }
        }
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
            let password = read_password(password_stdin)?;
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

// SPDX-License-Identifier: MIT OR Apache-2.0
//! Saves a RouterOS device's `/console/inspect` tree for the catalogue's paths, in the form
//! the catalogue check in `src/catalogue.rs` reads (`DEVELOPMENT.md`, "The catalogue against
//! inspect").
//!
//! ```text
//! mikrotik-gate-inspect <host> <port> <user> <host-key> <paths-file> > tree.txt
//! ```
//!
//! `<host-key>` is the device's SSH host key fingerprint, `SHA256:` and the base64 of the
//! digest; a device that presents another key, or a certificate, is refused before the login.
//! The password is the first line of standard input. `<paths-file>` is
//! `tests/inspect/paths.txt`: the tool walks the paths it lists for the device's major
//! version, and writes the tree to standard output. Nothing is written unless every answer
//! the device gave was read.
//!
//! It runs by hand, against a device the developer chooses, and only reads: `:put` of the
//! version and the architecture, and `/console/inspect` with `request=child` and
//! `request=completion`, the latter only for the field names of `print proplist` and
//! `get value-name`.

use std::fmt::Write as _;
use std::io::Read;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::{HashAlg, PublicKeyOrCertificate};
use zeroize::Zeroizing;

/// The login suffix that turns colours and terminal detection off, as the crate logs in.
const LOGIN_SUFFIX: &str = "ct";

/// The limit on connecting, on the login, and on each command.
const TIMEOUT: Duration = Duration::from_secs(30);

/// The most bytes one command's output may have.
const MAX_OUTPUT: usize = 1 << 20;

/// The most bytes the password may have.
const MAX_PASSWORD: usize = 1024;

/// The SSH handler: it accepts the one host key whose fingerprint is the pin.
struct Pinned {
    fingerprint: String,
}

impl russh::client::Handler for Pinned {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        match server_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                Ok(key.fingerprint(HashAlg::Sha256).to_string() == self.fingerprint)
            }
            PublicKeyOrCertificate::Certificate(_) => Ok(false),
        }
    }
}

/// What the command line gives.
struct Arguments {
    host: String,
    port: u16,
    user: String,
    fingerprint: String,
    paths_file: String,
}

/// The command line, checked: five arguments, each in its form.
fn arguments() -> Result<Arguments, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [host, port, user, fingerprint, paths_file] = args.as_slice() else {
        return Err(
            "usage: mikrotik-gate-inspect <host> <port> <user> <host-key> <paths-file>; the \
             password is the first line of standard input"
                .to_string(),
        );
    };
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the host is empty or holds a character that is not printable ASCII".into());
    }
    let port: u16 = port
        .parse()
        .ok()
        .filter(|p| *p != 0)
        .ok_or("the port is not a number from 1 to 65535")?;
    if user.is_empty() || !user.bytes().all(|b| b.is_ascii_graphic() && b != b'+') {
        return Err(
            "the user is empty, or holds `+` or a character that is not printable ASCII".into(),
        );
    }
    let digest = fingerprint
        .strip_prefix("SHA256:")
        .ok_or("the host key is not `SHA256:` and the base64 of the digest")?;
    if digest.len() != 43
        || !digest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return Err("the host key's digest is not 43 characters of unpadded base64".into());
    }
    Ok(Arguments {
        host: host.clone(),
        port,
        user: user.clone(),
        fingerprint: fingerprint.clone(),
        paths_file: paths_file.clone(),
    })
}

/// The paths of `text`, a paths file, for major version `major`. A line is `<major> <path>`,
/// the path `/` and words of `a-z`, `0-9` and `-` separated by `/`; any other line fails.
fn paths_for(text: &str, major: u32) -> Result<Vec<String>, String> {
    let mut paths = Vec::new();
    for (number, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = number + 1;
        let (held, path) = line
            .split_once(' ')
            .ok_or(format!("paths file line {at}: not `<major> <path>`"))?;
        let held: u32 = held
            .parse()
            .map_err(|_| format!("paths file line {at}: the major version is not a number"))?;
        let words_ok = path.strip_prefix('/').is_some_and(|rest| {
            rest.split('/').all(|word| {
                !word.is_empty()
                    && word
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        });
        if !words_ok {
            return Err(format!(
                "paths file line {at}: the path is not `/` and words of a-z, 0-9 and -"
            ));
        }
        if held == major {
            paths.push(path.to_string());
        }
    }
    if paths.is_empty() {
        return Err(format!("the paths file lists no path for v{major}"));
    }
    Ok(paths)
}

/// The password: the first line of standard input, read a byte at a time from
/// `/dev/stdin` into a buffer allocated once and wiped when it is dropped.
fn password() -> Result<Zeroizing<String>, String> {
    let mut input = std::fs::File::open("/dev/stdin")
        .map_err(|e| format!("cannot open standard input for the password: {e}"))?;
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD));
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        match input.read(&mut byte[..]) {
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
    if line.is_empty() {
        return Err("the password is empty".to_string());
    }
    let text = String::from_utf8(std::mem::take(&mut *line))
        .map_err(|_| "the password is not UTF-8".to_string())?;
    Ok(Zeroizing::new(text))
}

/// Whether `word` is a name the device gives a node or a field: `A–Z a–z 0–9 . _ -`.
fn is_name(word: &str) -> bool {
    !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// One SSH connection to the device, logged in.
struct Device {
    handle: russh::client::Handle<Pinned>,
}

impl Device {
    /// Connect, check the host key against the pin, and log in.
    async fn connect(args: &Arguments, password: Zeroizing<String>) -> Result<Device, String> {
        let config = Arc::new(russh::client::Config {
            inactivity_timeout: Some(TIMEOUT),
            ..Default::default()
        });
        let handler = Pinned {
            fingerprint: args.fingerprint.clone(),
        };
        let mut handle = tokio::time::timeout(
            TIMEOUT,
            russh::client::connect(config, (args.host.as_str(), args.port), handler),
        )
        .await
        .map_err(|_| "connecting took longer than the limit".to_string())?
        .map_err(|e| match e {
            russh::Error::UnknownKey => {
                "the device presented another host key than the pin, or a certificate; \
                 nothing was sent"
                    .to_string()
            }
            other => format!("cannot connect: {other}"),
        })?;
        let login = format!("{}+{LOGIN_SUFFIX}", args.user);
        let result = tokio::time::timeout(
            TIMEOUT,
            handle.authenticate_password(login, password.as_str()),
        )
        .await
        .map_err(|_| "the login took longer than the limit".to_string())?
        .map_err(|e| format!("the login failed: {e}"))?;
        drop(password);
        if !matches!(result, russh::client::AuthResult::Success) {
            return Err("the device refused the user and password".to_string());
        }
        Ok(Device { handle })
    }

    /// Run `command` on its own channel and return its output lines, without line ends
    /// and empty lines. Output on standard error, an exit status other than 0, more than
    /// `MAX_OUTPUT` bytes, output that is not UTF-8 and a control character fail.
    async fn run(&self, command: &str) -> Result<Vec<String>, String> {
        tokio::time::timeout(TIMEOUT, self.exchange(command))
            .await
            .map_err(|_| format!("`{command}` took longer than the limit"))?
    }

    async fn exchange(&self, command: &str) -> Result<Vec<String>, String> {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| format!("the device opened no channel: {e}"))?;
        channel
            .exec(true, command)
            .await
            .map_err(|e| format!("cannot send `{command}`: {e}"))?;
        let mut out = Vec::new();
        let mut status = None;
        while let Some(message) = channel.wait().await {
            match message {
                russh::ChannelMsg::Data { data } => {
                    if out.len() + data.len() > MAX_OUTPUT {
                        return Err(format!("`{command}` wrote more than {MAX_OUTPUT} bytes"));
                    }
                    out.extend_from_slice(&data);
                }
                russh::ChannelMsg::ExtendedData { .. } => {
                    return Err(format!("`{command}` wrote on standard error"));
                }
                russh::ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                russh::ChannelMsg::ExitSignal { .. } => {
                    return Err(format!("`{command}` ended on a signal"));
                }
                russh::ChannelMsg::Close => break,
                _ => {}
            }
        }
        if status.is_some_and(|s| s != 0) {
            return Err(format!("`{command}` ended with exit status {status:?}"));
        }
        let text = String::from_utf8(out)
            .map_err(|_| format!("`{command}` wrote text that is not UTF-8"))?;
        let lines: Vec<String> = text
            .split('\n')
            .map(|line| line.strip_suffix('\r').unwrap_or(line).to_string())
            .filter(|line| !line.is_empty())
            .collect();
        if lines.iter().any(|line| line.chars().any(char::is_control)) {
            return Err(format!("`{command}` wrote a control character"));
        }
        Ok(lines)
    }

    /// The one line `command` writes.
    async fn one_line(&self, command: &str) -> Result<String, String> {
        match self.run(command).await?.as_slice() {
            [line] => Ok(line.clone()),
            _ => Err(format!("`{command}` did not write exactly one line")),
        }
    }

    /// The children of the node at `words`, each its node type and its name:
    /// `/console/inspect request=child`, the entries of type `child`.
    async fn children(&self, words: &[&str]) -> Result<Vec<(String, String)>, String> {
        let command = format!(
            ":foreach i in=[/console/inspect as-value request=child path=\"{}\"] do={{:put \
             (($i->\"type\") . \" \" . ($i->\"node-type\") . \" \" . ($i->\"name\"))}}",
            words.join(",")
        );
        let mut children = Vec::new();
        for line in self.run(&command).await? {
            let mut parts = line.splitn(3, ' ');
            let (Some(kind), Some(node), name) = (parts.next(), parts.next(), parts.next()) else {
                return Err(format!("`{command}` wrote a line that is not three words"));
            };
            if kind != "child" {
                continue;
            }
            let name = name.unwrap_or_default();
            if !is_name(node) || !is_name(name) {
                return Err(format!(
                    "`{command}` wrote a child whose node type or name is not a name"
                ));
            }
            children.push((node.to_string(), name.to_string()));
        }
        Ok(children)
    }

    /// The completions shown for the argument at `words`: `/console/inspect
    /// request=completion`, the entries whose `show` is true.
    async fn completions(&self, words: &[&str]) -> Result<Vec<String>, String> {
        let command = format!(
            ":foreach i in=[/console/inspect as-value request=completion path=\"{}\"] \
             do={{:if (([:tostr ($i->\"show\")] = \"true\") || ([:tostr ($i->\"show\")] = \
             \"yes\")) do={{:put ($i->\"completion\")}}}}",
            words.join(",")
        );
        let lines = self.run(&command).await?;
        if lines.iter().any(|line| !is_name(line)) {
            return Err(format!(
                "`{command}` wrote a completion that is not a field name"
            ));
        }
        Ok(lines)
    }
}

/// The tree's lines for `path`: `absent`, or `path`, its commands with their arguments, and
/// the field names of `print proplist` and `get value-name`.
async fn walk(device: &Device, path: &str, tree: &mut String) -> Result<(), String> {
    let words: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let (name, parent) = words.split_last().expect("a path has a word");
    let present = device
        .children(parent)
        .await?
        .iter()
        .any(|(node, child)| child == name && (node == "dir" || node == "path"));
    if !present {
        let _ = writeln!(tree, "absent {path}");
        return Ok(());
    }
    let _ = writeln!(tree, "path {path}");
    let mut fields = std::collections::BTreeSet::new();
    for (node, command) in device.children(&words).await? {
        if node != "cmd" {
            continue;
        }
        let mut at = words.clone();
        at.push(&command);
        let args: Vec<String> = device
            .children(&at)
            .await?
            .into_iter()
            .filter(|(node, _)| node == "arg")
            .map(|(_, arg)| arg)
            .collect();
        let mut line = format!("command {path} {command}");
        for arg in &args {
            line.push(' ');
            line.push_str(arg);
        }
        let _ = writeln!(tree, "{line}");
        for (cmd, arg) in [("print", "proplist"), ("get", "value-name")] {
            if command == cmd && args.iter().any(|a| a == arg) {
                let mut at = at.clone();
                at.push(arg);
                fields.extend(device.completions(&at).await?);
            }
        }
    }
    for field in fields {
        let _ = writeln!(tree, "field {path} {field}");
    }
    Ok(())
}

async fn run() -> Result<String, String> {
    let args = arguments()?;
    let paths_text = std::fs::read_to_string(&args.paths_file)
        .map_err(|e| format!("cannot read the paths file: {e}"))?;
    let device = Device::connect(&args, password()?).await?;
    let version = device
        .one_line(":put [/system resource get version]")
        .await?;
    let architecture = device
        .one_line(":put [/system resource get architecture-name]")
        .await?;
    if !version.bytes().all(|b| b.is_ascii_graphic() || b == b' ') || !is_name(&architecture) {
        return Err("the version or the architecture is not in the form expected".to_string());
    }
    let major: u32 = version
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .map_err(|_| "the version does not begin with its major version".to_string())?;
    let paths = paths_for(&paths_text, major)?;
    let mut tree = String::new();
    let _ = writeln!(
        tree,
        "# A /console/inspect tree of RouterOS {version}, reduced to the catalogue's v{major} \
         paths\n# (tests/inspect/paths.txt): for each path its commands with their arguments, \
         and the field\n# names of `print proplist` and `get value-name`. Read from a device by \
         tools/inspect.\nversion {version}\narchitecture {architecture}"
    );
    for path in &paths {
        walk(&device, path, &mut tree).await?;
    }
    let _ = device
        .handle
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    Ok(tree)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(tree) => {
            print!("{tree}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("mikrotik-gate-inspect: {e}");
            ExitCode::FAILURE
        }
    }
}

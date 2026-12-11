// SPDX-License-Identifier: MIT OR Apache-2.0
//! The session: one device, one policy, from open to close.
//!
//! A session is opened with a [`Policy`]; there is no way to open one without. Before
//! anything else it reads the device's version, with one fixed command,
//! [`VERSION_COMMAND`], and keeps only the `version` field as a fact of the session
//! ([`Facts`]); the rest is discarded. That is the one read the crate makes that the
//! consumer did not request. If it fails, the session does not open.
//!
//! After that, every [`Request`] is judged by the policy before anything is sent. A
//! request the policy allows becomes the one command the crate builds for the menu; what
//! comes back is read by the strict parser and redacted under the policy, and becomes a
//! [`Reply`] — or an error that carries nothing the parser did not accept. Requests are
//! answered in order, one at a time.

use crate::catalogue::{Menu, Shape};
use crate::error::{DeviceError, Dropped, GateError, PolicyError, ProtocolError, TimeoutError};
use crate::parse::{self, RawRecord};
use crate::policy::{Decision, Policy};
use crate::reply::{Record, Records, Reply};
use crate::transport::{
    Command, ExtraAlgorithm, HostKey, MAX_OUTPUT_BYTES, Output, OutputEnd, Transport,
};

/// The command the crate sends at open to read the device's version, on v6 and v7
/// alike. Only the `version` field of what it returns is kept.
pub const VERSION_COMMAND: &str = "/system resource print";

/// What the session knows about the device and the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    version: String,
    host_key: Option<HostKey>,
    extra_algorithms: Vec<ExtraAlgorithm>,
}

impl Facts {
    /// The device's version, as it wrote it in `/system/resource`, channel included:
    /// `7.16.2 (stable)`.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The major version, read from the digits the version begins with: 6 or 7. `None`
    /// when it does not begin with digits. The commands the crate builds are the same on
    /// v6 and v7, so nothing depends on it yet.
    pub fn major(&self) -> Option<u32> {
        let digits: String = self
            .version
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse().ok()
    }

    /// The host key the transport verified; `None` for a transport without one.
    pub fn host_key(&self) -> Option<&HostKey> {
        self.host_key.as_ref()
    }

    /// The algorithms outside the SSH library's default set this connection was allowed
    /// to use; empty when there are none.
    pub fn extra_algorithms(&self) -> &[ExtraAlgorithm] {
        &self.extra_algorithms
    }
}

/// A read operation. There is one: list every record of the menu, with every field. The
/// type cannot express anything else — no write, no argument:
///
/// ```compile_fail
/// let op = mikrotik_gate::Operation::Set;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Operation {
    /// List every record in the menu, with every field.
    List,
}

/// A request: a menu and a read operation, both typed values from the catalogue. Nothing
/// the consumer supplies goes into the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    menu: Menu,
    operation: Operation,
}

impl Request {
    /// A request for `operation` on `menu`.
    pub fn new(menu: Menu, operation: Operation) -> Request {
        Request { menu, operation }
    }

    /// A request to list `menu`'s records.
    pub fn list(menu: Menu) -> Request {
        Request::new(menu, Operation::List)
    }

    /// The menu.
    pub fn menu(&self) -> Menu {
        self.menu
    }

    /// The operation.
    pub fn operation(&self) -> Operation {
        self.operation
    }
}

/// A session with one device, under one policy.
pub struct Session<T: Transport> {
    transport: T,
    policy: Policy,
    facts: Facts,
}

impl<T: Transport> Session<T> {
    /// Open a session over a transport that is already connected: read the version and
    /// bind the policy. The policy is fixed for the session's life.
    pub async fn establish(mut transport: T, policy: Policy) -> Result<Session<T>, GateError> {
        let command = Command::new(VERSION_COMMAND.to_string());
        let output = transport.run(&command).await?;
        let version = read_version(output)?;
        let facts = Facts {
            version,
            host_key: transport.host_key(),
            extra_algorithms: transport.extra_algorithms(),
        };
        tracing::info!(
            event = "session_open",
            access = %policy.access(),
            allowed = policy.allowed().len(),
            "session open, policy bound"
        );
        Ok(Session {
            transport,
            policy,
            facts,
        })
    }

    /// What the session knows about the device and the connection.
    pub fn facts(&self) -> &Facts {
        &self.facts
    }

    /// The policy the session was opened with.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// List `menu`'s records: [`request`](Self::request) with [`Request::list`].
    pub async fn read(&mut self, menu: Menu) -> Result<Reply, GateError> {
        self.request(Request::list(menu)).await
    }

    /// Run `request`, if the policy allows it. A refusal sends nothing.
    pub async fn request(&mut self, request: Request) -> Result<Reply, GateError> {
        let menu = request.menu();
        let show_secrets = match self.policy.decide(menu) {
            Decision::Send { show_secrets } => show_secrets,
            Decision::RefusedByFloor => return Err(refused(PolicyError::RefusedByFloor(menu))),
            Decision::NotAllowed => return Err(refused(PolicyError::NotAllowed(menu))),
        };
        let Some(text) = menu.command() else {
            // A floor menu has no command, and the policy has refused it above.
            return Err(refused(PolicyError::RefusedByFloor(menu)));
        };
        let command = match request.operation() {
            Operation::List => Command::new(text),
        };
        tracing::debug!(event = "request_sent", menu = %menu, "request sent");
        let output = self.transport.run(&command).await?;
        let reply = interpret(menu, output, show_secrets)?;
        match &reply {
            Reply::Absent(_) => {
                tracing::info!(event = "menu_absent", menu = %menu, "the menu is absent on the device");
            }
            Reply::Records(records) => {
                tracing::debug!(
                    event = "reply",
                    menu = %menu,
                    records = records.records().len(),
                    unknown_fields = records.unknown_fields().len(),
                    "reply read"
                );
            }
        }
        Ok(reply)
    }

    /// End the session and its connection. It returns no device text.
    pub async fn close(self) -> Result<(), GateError> {
        self.transport.close().await
    }
}

#[cfg(feature = "russh-transport")]
impl Session<crate::russh_transport::RusshTransport> {
    /// Connect to the device over SSH, log in, read the version and bind the policy
    /// (feature `russh-transport`). See
    /// [`RusshTransport::connect`](crate::russh_transport::RusshTransport::connect) for
    /// what is checked before anything is sent.
    pub async fn connect(
        options: crate::transport::ConnectOptions,
        policy: Policy,
    ) -> Result<Self, GateError> {
        let transport = crate::russh_transport::RusshTransport::connect(options).await?;
        Session::establish(transport, policy).await
    }
}

fn refused(e: PolicyError) -> GateError {
    tracing::warn!(event = "request_refused", reason = %e, "request refused, nothing sent");
    GateError::Policy(e)
}

fn whole(len: usize) -> Option<Dropped> {
    (len > 0).then_some(Dropped { at: 0, len })
}

/// The version from the output of [`VERSION_COMMAND`]. Nothing else of it is kept, and
/// no error carries any of it.
fn read_version(output: Output) -> Result<String, GateError> {
    let protocol = |detail: &str, dropped| {
        GateError::Protocol(ProtocolError {
            menu: None,
            detail: detail.to_string(),
            records: Vec::new(),
            dropped,
        })
    };
    let total = output.stdout.len() + output.stderr.len();
    match output.end {
        OutputEnd::Complete => {}
        OutputEnd::TimedOut { op, limit } => {
            return Err(GateError::Timeout(TimeoutError {
                op,
                limit,
                menu: None,
                records: Vec::new(),
                dropped: whole(total),
            }));
        }
        OutputEnd::Overflow { dropped } => {
            return Err(protocol(
                "the output passed the bound on output",
                whole(total + dropped),
            ));
        }
    }
    if total > MAX_OUTPUT_BYTES {
        return Err(protocol(
            "the output passed the bound on output",
            whole(total),
        ));
    }
    let text = if output.stdout.is_empty() {
        &output.stderr
    } else if output.stderr.is_empty() {
        &output.stdout
    } else {
        return Err(protocol(
            "the device wrote on both standard output and standard error",
            whole(total),
        ));
    };
    if let Some(message) = parse::device_message(text) {
        return Err(GateError::Device(DeviceError {
            menu: None,
            message: message.line,
        }));
    }
    let parsed = parse::parse_single(text).map_err(|f| protocol(f.reason, whole(total)))?;
    let version = parsed
        .records
        .into_iter()
        .flat_map(|r| r.fields)
        .find(|(name, _)| name == "version")
        .map(|(_, value)| value)
        .ok_or_else(|| protocol("the version read gave no version field", whole(total)))?;
    match String::from_utf8(version) {
        Ok(version)
            if !version.is_empty()
                && version.bytes().all(|b| b.is_ascii_graphic() || b == b' ') =>
        {
            Ok(version)
        }
        _ => Err(protocol(
            "the version field is empty or not printable text",
            whole(total),
        )),
    }
}

fn redact_all(menu: Menu, raw: Vec<RawRecord>, show_secrets: bool) -> Vec<Record> {
    raw.into_iter()
        .map(|r| Record::redacted(menu, r, show_secrets))
        .collect()
}

/// A request's output, read through the parser and redacted: a reply, or an error that
/// carries only what the parser accepted.
fn interpret(menu: Menu, output: Output, show_secrets: bool) -> Result<Reply, GateError> {
    let total = output.stdout.len() + output.stderr.len();
    let protocol = |detail: &str, records: Vec<RawRecord>, dropped| {
        GateError::Protocol(ProtocolError {
            menu: Some(menu),
            detail: detail.to_string(),
            records: redact_all(menu, records, show_secrets),
            dropped,
        })
    };
    match output.end {
        OutputEnd::Complete => {}
        OutputEnd::TimedOut { op, limit } => {
            let (records, at) = match menu.shape() {
                Shape::List if output.stderr.is_empty() => parse::parse_list_prefix(&output.stdout),
                _ => (Vec::new(), 0),
            };
            let dropped = (at < total).then_some(Dropped {
                at,
                len: total - at,
            });
            return Err(GateError::Timeout(TimeoutError {
                op,
                limit,
                menu: Some(menu),
                records: redact_all(menu, records, show_secrets),
                dropped,
            }));
        }
        OutputEnd::Overflow { dropped } => {
            return Err(protocol(
                "the output passed the bound on output",
                Vec::new(),
                whole(total + dropped),
            ));
        }
    }
    if total > MAX_OUTPUT_BYTES {
        return Err(protocol(
            "the output passed the bound on output",
            Vec::new(),
            whole(total),
        ));
    }
    let (text, on_stderr) = if output.stdout.is_empty() {
        (&output.stderr, !output.stderr.is_empty())
    } else if output.stderr.is_empty() {
        (&output.stdout, false)
    } else {
        return Err(protocol(
            "the device wrote on both standard output and standard error",
            Vec::new(),
            whole(total),
        ));
    };
    if let Some(message) = parse::device_message(text) {
        let absent = menu.may_be_absent().is_some()
            && message.bad_command.as_deref() == menu.may_be_absent();
        if absent {
            return Ok(Reply::Absent(menu));
        }
        return Err(GateError::Device(DeviceError {
            menu: Some(menu),
            message: message.line,
        }));
    }
    if on_stderr {
        return Err(protocol(
            "the device wrote on standard error, and not in a form the crate recognises",
            Vec::new(),
            whole(total),
        ));
    }
    let parsed = match menu.shape() {
        Shape::List => parse::parse_list(text),
        Shape::Single => parse::parse_single(text),
    };
    match parsed {
        Ok(parsed) => Ok(Reply::Records(Records::new(
            menu,
            redact_all(menu, parsed.records, show_secrets),
            parsed.legend,
        ))),
        Err(failure) => Err(protocol(
            failure.reason,
            failure.accepted,
            Some(Dropped {
                at: failure.at,
                len: text.len() - failure.at,
            }),
        )),
    }
}

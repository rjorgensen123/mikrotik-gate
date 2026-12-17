// SPDX-License-Identifier: MIT OR Apache-2.0
//! The session: one device, one policy, from open to close.
//!
//! A session is opened with a [`Policy`]; there is no way to open one without. Before
//! anything else it reads the device's version, with one fixed command,
//! [`VERSION_COMMAND`], and keeps the `version` field and the `architecture-name` field as
//! facts of the session ([`Facts`]); the rest is discarded. That is the one read the crate makes that the
//! consumer did not request; when writing is built, a write reads more, as part of the change
//! the policy judged (FILTER §3). If it fails, the session does not open.
//!
//! After that, every [`Request`] goes to the policy first: [`Policy::authorize`] either
//! refuses it, before the transport is touched, or returns an [`Authorized`] request
//! holding the one command the crate built for the menu. What comes back is read by
//! [`Authorized::read`] — the strict parser, the policy's selections, then redaction under
//! the policy — into a
//! [`Reply`], or an error that carries nothing the parser did not accept but the masked
//! shape of what it could not read, which holds no values. Requests are answered in
//! order, one at a time.

use crate::catalogue::{Form, Menu, Platform, Shape, Variant};
use crate::error::{
    ConfigError, DeviceError, Dropped, GateError, PolicyError, ProtocolError, TimeoutError,
    TransportError,
};
use crate::parse::{self, RawRecord};
use crate::policy::{Access, Judged, Policy, Selection};
use crate::reply::{Absence, Record, Records, Reply};
use crate::transport::{
    Command, ExtraAlgorithm, HostKey, MAX_OUTPUT_BYTES, Output, OutputEnd, Transport,
};

/// The command the crate sends at open to read the device's version, on v6 and v7
/// alike. Only the `version` and `architecture-name` fields of what it returns are kept.
pub const VERSION_COMMAND: &str = "/system resource print";

/// What the session knows about the device and the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    version: String,
    architecture: Option<String>,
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
    /// when it does not begin with digits. The session chooses by it the catalogue entry of
    /// a menu whose entry differs by major version; for such a menu, `None` means the
    /// request fails with [`PolicyError::MajorVersionUnknown`], and nothing is sent.
    pub fn major(&self) -> Option<u32> {
        let digits: String = self
            .version
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse().ok()
    }

    /// The device's `architecture-name`, as it wrote it in `/system/resource`: `x86_64`,
    /// `arm64`. `None` when the read at open gave none, or one that is empty or holds
    /// anything but printable ASCII without spaces. On v7 the session chooses by it the
    /// catalogue entry of a menu whose entry differs by platform; for such a menu, `None`
    /// means the request fails with [`PolicyError::PlatformUnknown`], and nothing is sent.
    pub fn architecture(&self) -> Option<&str> {
        self.architecture.as_deref()
    }

    /// The platform [`architecture`](Self::architecture) names; `None` when it is `None`.
    pub(crate) fn platform(&self) -> Option<Platform> {
        self.architecture.as_deref().map(Platform::of)
    }

    /// The host key the device presented and the transport verified against the pin, with
    /// its type — also when the pin was a bare fingerprint, so an application can learn the
    /// type and store the typed form. `None` for a transport without one.
    pub fn host_key(&self) -> Option<&HostKey> {
        self.host_key.as_ref()
    }

    /// The algorithms outside the SSH library's default set that the SSH policy allowed
    /// for this connection; empty when there are none. Which algorithms the connection
    /// negotiated is not reported.
    pub fn extra_algorithms(&self) -> &[ExtraAlgorithm] {
        &self.extra_algorithms
    }
}

/// A read operation, one the catalogue gives the menu: listing, which every menu has but
/// `/system/backup`, which has none, and `/ip/firewall/connection`, which is counted only,
/// statistics, for the menus the catalogue names — `/interface` and `/interface/ethernet` —,
/// monitoring once, which names its target ([`Target`]): `/interface/ethernet`, `/interface`
/// and `/interface/bonding`, and counting, for `/ip/route`, `/ipv6/route` and
/// `/ip/firewall/connection`. A filter's selections then narrow what is returned, but for a
/// count, which they never narrow. These are the
/// operations it holds today; none takes an argument but its target, and a write goes through
/// [`Session::write`], not an operation:
///
/// ```compile_fail,E0599
/// let op = mikrotik_gate::Operation::Set;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Operation {
    /// List every record in the menu, with every field the device gives.
    List,
    /// Read the menu's statistics, with every field the device gives:
    /// `print stats-detail without-paging`, read in the list form.
    Stats,
    /// Read an Ethernet interface's link state once: `monitor "<name>" once`, read in the
    /// properties form. It names its target; [`Request::monitor`] makes the request.
    Monitor,
    /// Read an interface's traffic once: `monitor-traffic "<name>" once`, read in the
    /// properties form. It names its target; [`Request::monitor_traffic`] makes the request.
    MonitorTraffic,
    /// Read a bond's members once: `monitor-slaves bond="<name>" once`, read in the
    /// properties form. It names its target; [`Request::monitor_slaves`] makes the request.
    MonitorSlaves,
    /// Count the records the device holds in the menu: `print count-only`, read in the count
    /// form, one line holding a whole number. The reply is one record with one field,
    /// `count`, holding the digits as the device wrote them; it is never redacted, and no
    /// selection applies to it.
    Count,
}

impl Operation {
    /// The operation's name in a policy's description and its errors.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Operation::List => "listing",
            Operation::Stats => "statistics",
            Operation::Monitor => "monitor",
            Operation::MonitorTraffic => "monitor-traffic",
            Operation::MonitorSlaves => "monitor-slaves",
            Operation::Count => "counting",
        }
    }

    /// Whether the operation names a target.
    pub(crate) fn takes_target(self) -> bool {
        match self {
            Operation::List | Operation::Stats | Operation::Count => false,
            Operation::Monitor | Operation::MonitorTraffic | Operation::MonitorSlaves => true,
        }
    }
}

/// A target value: the name of what an operation that names a target reads — an interface,
/// a bond — as the device writes it. It holds only the characters `A–Z a–z 0–9`, the space and
/// `- _ . , : / @ + =`, and is not empty. [`Target::new`] is the only way to make one, and
/// refuses anything else. The crate writes it in double quotes, always: the set leaves out
/// every character RouterOS reads specially inside a quoted string — `"`, `\`, `$` — so
/// nothing is escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    value: String,
}

impl Target {
    /// A target value from `value`. An empty value, or one that holds a character outside
    /// `A–Z a–z 0–9`, the space and `- _ . , : / @ + =`, is refused, without quoting it.
    pub fn new(value: &str) -> Result<Target, ConfigError> {
        if value.is_empty() {
            return Err(ConfigError::new(
                "the target value is empty; no target was made",
            ));
        }
        if !value.bytes().all(is_target_byte) {
            return Err(ConfigError::new(
                "the target value holds a character outside A–Z a–z 0–9, the space and \
                 - _ . , : / @ + =; no target was made, and nothing is escaped",
            ));
        }
        Ok(Target {
            value: value.to_string(),
        })
    }

    /// The value, as it is written between the double quotes.
    pub(crate) fn as_str(&self) -> &str {
        &self.value
    }
}

/// Whether `byte` is in a target value's set.
fn is_target_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b" -_.,:/@+=".contains(&byte)
}

/// A request: a menu, a read operation, both typed values from the catalogue, and, for an
/// operation that names a target, the [`Target`]. Nothing else the consumer supplies goes into
/// the command line. Only [`monitor`](Self::monitor), [`monitor_traffic`](Self::monitor_traffic)
/// and [`monitor_slaves`](Self::monitor_slaves) give a request a target, each with its own
/// operation, so an operation that names none cannot be given one. A request for an operation
/// that names a target made with [`new`](Self::new) holds none, and the policy refuses it,
/// [`PolicyError::TargetMissing`]: nothing is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    menu: Menu,
    operation: Operation,
    target: Option<Target>,
}

impl Request {
    /// A request for `operation` on `menu`, without a target.
    pub fn new(menu: Menu, operation: Operation) -> Request {
        Request {
            menu,
            operation,
            target: None,
        }
    }

    /// A request to list `menu`'s records.
    pub fn list(menu: Menu) -> Request {
        Request::new(menu, Operation::List)
    }

    /// A request to read the link state of the Ethernet interface `target` once,
    /// [`Operation::Monitor`] on `menu` — [`Menu::InterfaceEthernet`].
    pub fn monitor(menu: Menu, target: Target) -> Request {
        Request::with_target(menu, Operation::Monitor, target)
    }

    /// A request to read the traffic of the interface `target` once,
    /// [`Operation::MonitorTraffic`] on `menu` — [`Menu::Interface`].
    pub fn monitor_traffic(menu: Menu, target: Target) -> Request {
        Request::with_target(menu, Operation::MonitorTraffic, target)
    }

    /// A request to read the members of the bond `target` once,
    /// [`Operation::MonitorSlaves`] on `menu` — [`Menu::InterfaceBonding`].
    pub fn monitor_slaves(menu: Menu, target: Target) -> Request {
        Request::with_target(menu, Operation::MonitorSlaves, target)
    }

    /// A request for `operation`, one that names a target, on `menu`, with `target`.
    fn with_target(menu: Menu, operation: Operation, target: Target) -> Request {
        Request {
            menu,
            operation,
            target: Some(target),
        }
    }

    /// The menu.
    pub fn menu(&self) -> Menu {
        self.menu
    }

    /// The operation.
    pub fn operation(&self) -> Operation {
        self.operation
    }

    /// The target, for an operation that names one.
    pub(crate) fn target(&self) -> Option<&Target> {
        self.target.as_ref()
    }
}

/// A request the policy has allowed: the menu, the operation, whether its secrets are shown,
/// what the policy selects in it, and the one command the crate built for it. Only the policy
/// makes one — [`Policy::authorize`], or the session for the device's major version — so a
/// command for a menu exists only once the policy has said yes; it cannot be built outside
/// the crate:
///
/// ```compile_fail,E0451
/// use mikrotik_gate::{Authorized, Menu};
/// let authorized = Authorized { menu: Menu::User, show_secrets: true, command: todo!() };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorized {
    menu: Menu,
    operation: Operation,
    variant: &'static Variant,
    show_secrets: bool,
    command: Command,
    selection: Selection,
}

impl Authorized {
    /// Called by [`Policy::authorize`] once the policy has allowed `operation` on `menu`,
    /// with `variant`, the catalogue entry for the device's version and platform, whose command for
    /// the operation `command` is.
    pub(crate) fn new(
        menu: Menu,
        operation: Operation,
        variant: &'static Variant,
        show_secrets: bool,
        command: Command,
        selection: Selection,
    ) -> Authorized {
        Authorized {
            menu,
            operation,
            variant,
            show_secrets,
            command,
            selection,
        }
    }

    /// The menu.
    pub fn menu(&self) -> Menu {
        self.menu
    }

    /// Whether the policy shows secrets for the menu.
    pub fn shows_secrets(&self) -> bool {
        self.show_secrets
    }

    /// The command to send, exactly as it is sent.
    pub fn command(&self) -> &Command {
        &self.command
    }

    /// Read what the device wrote in answer to [`command`](Self::command): through the
    /// strict parser, then the policy's selections — the records it keeps, then the fields
    /// it reads — then redacted under the policy, in replies and in the records an error
    /// carries alike. In order:
    ///
    /// 0. an output bound to another command than [`command`](Self::command) is refused,
    ///    before anything of it is read, as [`PolicyError::OutputOfAnotherCommand`] with
    ///    this menu: one menu's output is never read, nor its secrets shown, under another
    ///    menu's policy;
    /// 1. [`OutputEnd::TimedOut`] is a [`GateError::Timeout`] with the complete records
    ///    of what had arrived (list form only);
    /// 2. [`OutputEnd::Overflow`], or more than [`MAX_OUTPUT_BYTES`], is a
    ///    [`GateError::Protocol`] with everything dropped;
    /// 3. output on both standard output and standard error is a `Protocol` error;
    /// 4. one of the console's error lines is [`Reply::Absent`] with [`Absence::Device`]
    ///    when it is `bad command name <word>` and `<word>` is exactly one of the menu's
    ///    [`may_be_absent`](Menu::may_be_absent) words, and a [`GateError::Device`]
    ///    otherwise;
    /// 5. anything else on standard error is a `Protocol` error;
    /// 6. an exit status other than 0 is a `Protocol` error that names the status, never
    ///    records and never [`Reply::Absent`];
    /// 7. the form of the menu and the operation is parsed into [`Reply::Records`] — the
    ///    list form for statistics, the properties form for monitoring once, the count form
    ///    for counting, whose one record is neither selected nor redacted —, or a
    ///    `Protocol` error with the records that were complete before the failure.
    ///
    /// No error carries device text the parser did not accept; a `Protocol` error carries
    /// the masked shape of what it could not read ([`ProtocolError::shape`]), which holds
    /// no values.
    pub fn read(self, output: Output) -> Result<Reply, GateError> {
        let menu = self.menu;
        if output.command != self.command {
            return Err(GateError::Policy(PolicyError::OutputOfAnotherCommand(menu)));
        }
        let reply = interpret(
            menu,
            self.variant,
            self.variant.form_for(self.operation),
            output,
            self.show_secrets,
            &self.selection,
        )
        .inspect_err(|e| {
            if let GateError::Protocol(p) = e {
                tracing::debug!(
                    event = "reply_not_understood",
                    menu = %menu,
                    detail = %p.detail,
                    shape = p.shape.as_deref().unwrap_or(""),
                    "the device's output could not be read; the shape holds no values"
                );
            }
        })?;
        match &reply {
            Reply::Absent(..) => {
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
        // No session exists until the version is read: a channel the device closed
        // early ends the open as well as the read.
        let output = transport.run(&command).await.map_err(|e| match e {
            GateError::Transport(TransportError::Closed { detail, .. }) => {
                GateError::Transport(TransportError::Closed {
                    detail,
                    session_ended: true,
                })
            }
            other => other,
        })?;
        let (version, architecture) = read_version(&command, output)?;
        let facts = Facts {
            version,
            architecture,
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

    /// List `menu`'s records: [`request`](Self::request) with [`Request::list`]. The
    /// future is `Send`, so a read can run in a spawned task.
    pub async fn read(&mut self, menu: Menu) -> Result<Reply, GateError> {
        self.request(Request::list(menu)).await
    }

    /// Run `request`, if the policy allows it. The policy is asked first
    /// ([`Policy::authorize`]); a refusal returns before the transport is touched, so
    /// nothing is sent. The catalogue entry is then the one for the major version read at
    /// open ([`Facts::major`]): for a menu the catalogue does not hold on that version the
    /// reply is [`Reply::Absent`] with [`Absence::Version`], and nothing is sent; for a menu
    /// whose entry differs by major version, when the major version is not known, the
    /// request fails with [`PolicyError::MajorVersionUnknown`], and nothing is sent. On v7,
    /// for a menu whose entry differs by platform, the entry is the one for the platform read
    /// at open ([`Facts::architecture`]); when the platform is not known, the request fails
    /// with [`PolicyError::PlatformUnknown`], and nothing is sent. The
    /// transport then runs the one command the authorization holds, and
    /// [`Authorized::read`] reads what came back.
    pub async fn request(&mut self, request: Request) -> Result<Reply, GateError> {
        let authorized =
            match self
                .policy
                .authorize_on(request, self.facts.major(), self.facts.platform())?
            {
                Judged::Send(authorized) => authorized,
                Judged::Absent(reply) => return Ok(reply),
            };
        let menu = authorized.menu();
        tracing::debug!(event = "request_sent", menu = %menu, "request sent");
        let output = self
            .transport
            .run(authorized.command())
            .await
            .map_err(|e| match e {
                // A refusal of the transport's own clock names the menu it refused.
                GateError::Timeout(mut timeout) if timeout.menu.is_none() => {
                    timeout.menu = Some(menu);
                    GateError::Timeout(timeout)
                }
                other => other,
            })?;
        authorized.read(output)
    }

    /// Ask for a write to `menu`: the crate's only write call, the one way to ask for a
    /// change of the device's configuration. It stands until the write path is built
    /// (WRITE.md §0). Actions are operations of their own, not writes.
    ///
    /// Under a read-only policy it fails with [`PolicyError::RefusedForLevel`]; under a
    /// policy at the writing level, [`Access::ReadWrite`], with
    /// [`GateError::WriteNotImplemented`]. It sends nothing, and applies no other check: not
    /// the floor, not the filter's menus, not whether the session is closed.
    pub fn write(&self, menu: Menu) -> Result<(), GateError> {
        match self.policy.access() {
            Access::ReadOnly => Err(GateError::Policy(PolicyError::RefusedForLevel(menu))),
            _ => Err(GateError::WriteNotImplemented(menu)),
        }
    }

    /// Whether the session can no longer send: its connection has ended, or its lifetime
    /// ([`Timeouts::total`](crate::Timeouts::total)) has passed. A closed session answers
    /// every further request with an error; the next task opens a new session, with a
    /// fresh password. A session over a transport that cannot tell says `false`. It is
    /// not what decides after an error: after `Transport(Io)` on a live connection, or
    /// `Transport(Closed)` without `session_ended`, it may still say `false` while
    /// [`GateError::recovery`] says `Reconnect`; follow `recovery()`.
    pub fn is_closed(&self) -> bool {
        self.transport.is_closed()
    }

    /// End the session and its connection. It returns no device text. It is safe after
    /// any error, and on a session whose connection has ended: the SSH transport sends a
    /// disconnect if the connection is still there, waits at most one second for a left
    /// channel's close and five seconds for the disconnect, and returns `Ok(())` either way.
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

fn whole(len: usize) -> Option<Dropped> {
    (len > 0).then_some(Dropped { at: 0, len })
}

/// The records `raw` gives under `selection` (SPEC §6.9), redacted for `variant`: the
/// records it keeps, narrowed to the fields it reads, then redacted.
fn redact_all(
    variant: &Variant,
    raw: Vec<RawRecord>,
    show_secrets: bool,
    selection: &Selection,
) -> Vec<Record> {
    selection
        .apply(raw)
        .into_iter()
        .map(|r| Record::redacted(variant, r, show_secrets))
        .collect()
}

/// A protocol error for `menu` (`None` for the version read) that carries no records.
fn protocol(menu: Option<Menu>, detail: &str, dropped: Option<Dropped>) -> GateError {
    GateError::Protocol(ProtocolError {
        menu,
        detail: detail.to_string(),
        records: Vec::new(),
        dropped,
        shape: None,
    })
}

/// What an output holds once the steps every read shares have passed.
enum Selected<'a> {
    /// One of the console's error lines, as the whole output.
    Message(parse::DeviceMessage),
    /// Standard output, to be read in the form the command prints.
    Form(&'a [u8]),
}

/// The steps the version read and a request's read share, in order: how the output
/// ended, the bound on output, standard output or standard error, the console's error
/// lines, and an exit status other than 0. `menu` is `None` for the version read; with a
/// menu, the catalogue entry read for it and the form the read parses, a timeout carries the
/// complete records of what had arrived (list form only), selected under `selection` and
/// redacted under `show_secrets`.
fn select<'a>(
    output: &'a Output,
    menu: Option<(Menu, &Variant, Form)>,
    show_secrets: bool,
    selection: &Selection,
) -> Result<Selected<'a>, GateError> {
    let variant = menu.map(|(_, variant, form)| (variant, form));
    let menu = menu.map(|(menu, _, _)| menu);
    let total = output.stdout.len() + output.stderr.len();
    match output.end {
        OutputEnd::Complete => {}
        OutputEnd::TimedOut { op, limit } => {
            let (records, at) = match variant {
                Some((variant, Form::Records(Shape::List))) if output.stderr.is_empty() => {
                    let (raw, at) = parse::parse_list_prefix(&output.stdout);
                    (redact_all(variant, raw, show_secrets, selection), at)
                }
                _ => (Vec::new(), 0),
            };
            let dropped = (at < total).then_some(Dropped {
                at,
                len: total - at,
            });
            return Err(GateError::Timeout(TimeoutError {
                op,
                limit,
                menu,
                records,
                dropped,
                reached: false,
            }));
        }
        OutputEnd::Overflow { dropped } => {
            return Err(protocol(
                menu,
                "the output passed the bound on output",
                whole(total + dropped),
            ));
        }
    }
    if total > MAX_OUTPUT_BYTES {
        return Err(protocol(
            menu,
            "the output passed the bound on output",
            whole(total),
        ));
    }
    let (text, on_stderr) = if output.stdout.is_empty() {
        (&output.stderr, !output.stderr.is_empty())
    } else if output.stderr.is_empty() {
        (&output.stdout, false)
    } else {
        return Err(protocol(
            menu,
            "the device wrote on both standard output and standard error",
            whole(total),
        ));
    };
    if let Some(message) = parse::device_message(text) {
        return Ok(Selected::Message(message));
    }
    if on_stderr {
        let allow =
            variant.map_or_else(parse::ShapeAllow::none, |(variant, _)| parse::ShapeAllow {
                secret_names: variant.secret_fields(),
                secret_bearing: variant.is_secret_bearing(),
                ..parse::ShapeAllow::none()
            });
        return Err(with_shape(
            protocol(
                menu,
                "the device wrote on standard error, and not in a form the crate recognises",
                whole(total),
            ),
            text,
            0,
            &allow,
        ));
    }
    // A failure the device reports only by its exit status is never a reply: not records,
    // and not the absent outcome.
    if let Some(status) = output.exit_status.filter(|&status| status != 0) {
        return Err(protocol(
            menu,
            &format!(
                "the command ended with exit status {status}, and its output is not a console \
                 error the crate recognises"
            ),
            whole(total),
        ));
    }
    Ok(Selected::Form(text))
}

/// The device error for one of the console's error lines.
fn device_error(menu: Option<Menu>, message: parse::DeviceMessage) -> GateError {
    GateError::Device(DeviceError {
        menu,
        kind: message.kind,
        message: message.line,
    })
}

/// The version and the architecture from the output of [`VERSION_COMMAND`], `command`. An
/// output bound to another command is refused, as a read refuses it, under the menu whose
/// command [`VERSION_COMMAND`] is. The architecture is `None` when the output gives no
/// `architecture-name`, or one that is empty or holds anything but printable ASCII without
/// spaces. Nothing else of it is kept, and no error carries any of it.
fn read_version(command: &Command, output: Output) -> Result<(String, Option<String>), GateError> {
    if output.command != *command {
        return Err(GateError::Policy(PolicyError::OutputOfAnotherCommand(
            Menu::SystemResource,
        )));
    }
    let total = output.stdout.len() + output.stderr.len();
    let text = match select(&output, None, false, &Selection::default())? {
        Selected::Form(text) => text,
        Selected::Message(message) => return Err(device_error(None, message)),
    };
    let parsed = parse::parse_single(text).map_err(|f| {
        let resource = parse::ShapeAllow {
            names: Menu::SystemResource.ordinary_fields().to_vec(),
            starts: f.starts,
            stop: Some(f.stop),
            ..parse::ShapeAllow::none()
        };
        with_shape(
            protocol(None, f.reason, whole(total)),
            text,
            f.line,
            &resource,
        )
    })?;
    let mut version = None;
    let mut architecture = None;
    for (name, value) in parsed.records.into_iter().flat_map(|r| r.fields) {
        match name.as_str() {
            "version" if version.is_none() => version = Some(value),
            "architecture-name" if architecture.is_none() => architecture = Some(value),
            _ => {}
        }
    }
    let version = version
        .ok_or_else(|| protocol(None, "the version read gave no version field", whole(total)))?;
    let version = match String::from_utf8(version) {
        Ok(version)
            if !version.is_empty()
                && version.bytes().all(|b| b.is_ascii_graphic() || b == b' ') =>
        {
            version
        }
        _ => {
            return Err(protocol(
                None,
                "the version field is empty or not printable text",
                whole(total),
            ));
        }
    };
    let architecture = architecture
        .and_then(|value| String::from_utf8(value).ok())
        .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic()));
    Ok((version, architecture))
}

/// A request's output for `menu`, read through the parser in the form `form` by `variant`,
/// the catalogue entry read for the device's version and platform, and redacted: a reply, or an
/// error that carries only what the parser accepted. A count is neither selected nor
/// redacted.
fn interpret(
    menu: Menu,
    variant: &Variant,
    form: Form,
    output: Output,
    show_secrets: bool,
    selection: &Selection,
) -> Result<Reply, GateError> {
    let text = match select(
        &output,
        Some((menu, variant, form)),
        show_secrets,
        selection,
    )? {
        Selected::Form(text) => text,
        Selected::Message(message) => {
            let absent = message
                .bad_command
                .as_deref()
                .is_some_and(|word| variant.may_be_absent().contains(&word));
            if absent {
                return Ok(Reply::Absent(menu, Absence::Device));
            }
            return Err(device_error(Some(menu), message));
        }
    };
    let parsed = match form {
        Form::Records(Shape::List) => parse::parse_list(text),
        Form::Records(Shape::Single) => parse::parse_single(text),
        Form::Count => parse::parse_count(text),
    };
    match parsed {
        Ok(parsed) => {
            let records = if form == Form::Count {
                parsed.records.into_iter().map(Record::count).collect()
            } else {
                redact_all(variant, parsed.records, show_secrets, selection)
            };
            Ok(Reply::Records(Records::new(menu, records, parsed.legend)))
        }
        Err(failure) => {
            // Structure shows only on the lines the parser accepted, with only the
            // catalogue's own field names for this menu and the reply's own flag letters;
            // a secret's value is redacted without its length.
            let secrets = variant.secret_fields();
            let mut names: Vec<&str> = variant.ordinary_fields().to_vec();
            names.extend(&secrets);
            let allow = parse::ShapeAllow {
                list: form == Form::Records(Shape::List),
                names,
                secret_names: secrets,
                secret_bearing: variant.is_secret_bearing(),
                starts: failure.starts,
                stop: Some(failure.stop),
                flags: parse::legend_letters(text),
            };
            Err(with_shape(
                GateError::Protocol(ProtocolError {
                    menu: Some(menu),
                    detail: failure.reason.to_string(),
                    records: redact_all(variant, failure.accepted, show_secrets, selection),
                    dropped: Some(Dropped {
                        at: failure.at,
                        len: text.len() - failure.at,
                    }),
                    shape: None,
                }),
                text,
                failure.line,
                &allow,
            ))
        }
    }
}

/// A protocol error with the masked shape of `text` at `at` (see
/// [`ProtocolError::shape`]).
fn with_shape(
    error: GateError,
    text: &[u8],
    at: usize,
    allow: &parse::ShapeAllow<'_>,
) -> GateError {
    match error {
        GateError::Protocol(mut e) => {
            e.shape = parse::shape(text, at, allow);
            GateError::Protocol(e)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::{Request, VERSION_COMMAND, read_version};
    use crate::catalogue::Menu;
    use crate::error::{GateError, PolicyError};
    use crate::policy::{Access, Judged, Policy};
    use crate::transport::{Command, Output, OutputEnd};

    fn version_command() -> Command {
        Command::new(VERSION_COMMAND.to_string())
    }

    fn out(text: &str) -> Output {
        Output::new(
            &version_command(),
            text.as_bytes().to_vec(),
            Vec::new(),
            Some(0),
            OutputEnd::Complete,
        )
    }

    /// CONSTRUCTED `/system resource print` output: only `version` and
    /// `architecture-name` are kept, and a read that gives no version, or cannot be read,
    /// opens no session and carries nothing of it.
    #[test]
    fn the_version_read_keeps_the_version_and_the_architecture() {
        let command = version_command();
        let resource = "  uptime: 1d\r\n  version: 6.49.7 (long-term)\r\n  board-name: CHR\r\n";
        assert_eq!(
            read_version(&command, out(resource)).unwrap(),
            ("6.49.7 (long-term)".to_string(), None)
        );
        let with_architecture = "  version: 7.16.2 (stable)\r\n  architecture-name: x86_64\r\n";
        assert_eq!(
            read_version(&command, out(with_architecture)).unwrap(),
            ("7.16.2 (stable)".to_string(), Some("x86_64".to_string()))
        );
        // An architecture that is empty or not one printable word is not known.
        for text in [
            "  version: 7.16.2 (stable)\r\n  architecture-name: \r\n",
            "  version: 7.16.2 (stable)\r\n  architecture-name: arm 64\r\n",
        ] {
            assert_eq!(read_version(&command, out(text)).unwrap().1, None);
        }
        assert!(matches!(
            read_version(
                &command,
                out("bad command name resource (line 1 column 9)\r\n")
            ),
            Err(GateError::Device(_))
        ));
        // Standard error alone, not in a form the crate recognises, is refused too.
        let on_stderr = Output::new(
            &command,
            Vec::new(),
            b"  version: 7.1\r\n".to_vec(),
            Some(1),
            OutputEnd::Complete,
        );
        assert!(matches!(
            read_version(&command, on_stderr),
            Err(GateError::Protocol(_))
        ));
        for text in ["  uptime: 1d\r\n", "secret-garbage\r\n", "  version: \r\n"] {
            match read_version(&command, out(text)) {
                Err(GateError::Protocol(e)) => {
                    assert!(e.records.is_empty() && !format!("{e:?}").contains("garbage"));
                }
                other => panic!("{text:?}: expected a protocol error, got {other:?}"),
            }
        }
        // The output of another command is refused before anything of it is read.
        let identity = Command::new("/system identity print".to_string());
        let other = Output::new(
            &identity,
            resource.as_bytes().to_vec(),
            Vec::new(),
            Some(0),
            OutputEnd::Complete,
        );
        assert!(matches!(
            read_version(&command, other),
            Err(GateError::Policy(PolicyError::OutputOfAnotherCommand(
                Menu::SystemResource
            )))
        ));
    }

    /// CONSTRUCTED `/routing bgp peer print detail without-paging` output (v6): the TCP MD5
    /// key is redacted.
    #[test]
    fn the_v6_bgp_peer_key_is_redacted() {
        let policy = Policy::builder(Access::ReadOnly)
            .allow(Menu::RoutingBgpSession)
            .build()
            .unwrap();
        let authorized =
            match policy.authorize_on(Request::list(Menu::RoutingBgpSession), Some(6), None) {
                Ok(Judged::Send(authorized)) => authorized,
                other => panic!("expected a command, got {other:?}"),
            };
        let output = Output::new(
            authorized.command(),
            b" 0   name=\"peer1\" remote-address=192.0.2.1 tcp-md5-key=\"example-key\" \r\n"
                .to_vec(),
            Vec::new(),
            Some(0),
            OutputEnd::Complete,
        );
        let reply = authorized.read(output).unwrap();
        let key = reply.rows()[0].field("tcp-md5-key").unwrap();
        assert!(key.value().is_redacted() && key.is_known());
        assert!(!format!("{reply:?}").contains("example-key"));
    }
}

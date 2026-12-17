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
//!
//! A stream — an operation that does not end on its own, `follow` on `/log`, a monitor
//! without `once` — is read with [`Session::stream`] instead: the policy is asked as for a
//! request, and the [`Stream`] it returns hands over each record — for a monitor, each
//! frame — once it is whole, read by the strict parser, selected and
//! redacted as a reply's records are, until one of its bounds ends it ([`StreamEnd`]). The
//! stream borrows the session, so nothing else is sent while it is open.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::catalogue::{Form, Menu, Platform, Shape, Variant};
use crate::error::{
    ConfigError, DeviceError, Dropped, GateError, PolicyError, ProtocolError, TimeoutError,
    TransportError,
};
use crate::parse::{self, RawRecord};
use crate::policy::{Access, Judged, Policy, Selection};
use crate::reply::{Absence, Record, Records, Reply, Value};
use crate::transport::{
    Command, ExtraAlgorithm, HostKey, MAX_OUTPUT_BYTES, Output, OutputEnd, StreamOutput,
    StreamOutputEnd, Transport,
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

/// An operation, one the catalogue gives the menu: listing, which every menu has but
/// `/system/backup`, which has none, `/ip/firewall/connection`, which is counted only, and the
/// commands without a menu of their own, statistics, for the menus the catalogue names —
/// `/interface` and `/interface/ethernet` —, monitoring once, which names its target
/// ([`Target`]): `/interface/ethernet`, `/interface`, `/interface/bonding`, and the Wi-Fi,
/// wireless, LTE, PPP client and tunnel menus that have a monitor, counting, for `/ip/route`,
/// `/ipv6/route` and `/ip/firewall/connection`, the diagnostics — each the one operation of a
/// command without a menu of its own: `ping` and `traceroute`, which name an address
/// ([`Address`]) and a count ([`Count`]), `torch` and `mac-scan`, which name an interface
/// ([`Target`]) and a duration ([`DiagnosticDuration`]), `ip-scan`, which names an interface,
/// an address range ([`AddressRange`]) and a duration, `bandwidth-test`, which names an
/// address, a duration ([`BandwidthDuration`]), a protocol ([`BandwidthProtocol`]) and a
/// direction ([`BandwidthDirection`]), `fetch` into memory, which names a URL ([`Url`]) and
/// an idle timeout, a [`DiagnosticDuration`], and `wol`, which names its MAC address
/// ([`MacAddress`]) and its interface ([`Target`]) —, the actions — `reset-counters`, for
/// `/interface`, `cable-test`, for `/interface/ethernet`, `disconnect`, for `/ppp/active`,
/// `renew` and `release`, for `/ip/dhcp-client`, each of which names its target,
/// `check-for-updates` and `install`, for `/system/package/update`, `upgrade`, for
/// `/system/routerboard`, and `reboot`, `shutdown` and `reset-configuration`, each the one
/// operation of a command without a menu of its own —, and the streams, read with
/// [`Session::stream`]: `follow`, for `/log`, and monitoring without `once`, for every menu
/// that is monitored once but `/interface/bonding`, each naming its target. Each has a [`Class`] ([`Operation::class`]), and some are
/// under the floor ([`Operation::is_floor`]). A filter's selections
/// then narrow what is returned, but for a count, which they never narrow. These are the
/// operations it holds today; none takes an argument but the checked values its request
/// constructor gives it, and a write goes through [`Session::write`], not an operation:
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
    /// Read the state of one of the menu's interfaces once — an Ethernet port's link, a
    /// Wi-Fi, wireless or LTE interface, a PPP client, a tunnel —: `monitor "<name>" once`, read in the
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
    /// Ping an address, a diagnostic: `/tool ping "<address>" count=<n>` on v7,
    /// `/ping "<address>" count=<n>` on v6, read in the table form.
    /// Each row is one record, its fields named by the header the catalogue expects — `SEQ`,
    /// `HOST`, `SIZE`, `TTL`, `TIME`, `STATUS` —, and the last line of `name=value` pairs is
    /// the summary ([`Records::summary`]). It names its address and its count;
    /// [`Request::ping`] makes the request.
    Ping,
    /// Trace the path to an address, a diagnostic: `/tool traceroute "<address>" count=<n>`,
    /// read in the table form, as frames: the reply is the last frame, the state when the
    /// trace ended. Each row is one hop, its fields named by the header — `#`, `ADDRESS`,
    /// `LOSS`, `SENT`, `LAST`, `AVG`, `BEST`, `WORST`, `STD-DEV`, `STATUS`, those the device
    /// prints. It names its address and its count, the number of rounds;
    /// [`Request::traceroute`] makes the request.
    Traceroute,
    /// Read the traffic passing an interface, as rates per flow, a diagnostic:
    /// `/tool torch interface="<name>" duration=<n>s`, read in the table form, as frames: the
    /// reply is the last frame. Each row is one flow, its fields named by the header — `CPU`,
    /// `VLAN-ID`, `MAC-PROTOCOL`, `IP-PROTOCOL`, `DSCP`, `SRC-ADDRESS`, `SRC-PORT`,
    /// `DST-ADDRESS`, `DST-PORT`, `TX`, `RX`, `TX-PACKETS`, `RX-PACKETS`, those the device
    /// prints. While it runs the device turns off its fast path and FastTrack. It names its
    /// interface and its duration; [`Request::torch`] makes the request.
    Torch,
    /// Probe an address range for hosts, a diagnostic:
    /// `/tool ip-scan interface="<name>" address-range=<range> duration=<n>s`, read in the
    /// table form, as frames: the reply is the last frame. Each row is one host, its fields
    /// named by the header — `ADDRESS`, `MAC-ADDRESS`, `TIME`, `DNS`, `SNMP`, `NETBIOS`, those
    /// the device prints. It names its interface, its address range and its duration;
    /// [`Request::ip_scan`] makes the request.
    IpScan,
    /// List the devices heard on an interface by neighbour discovery, a diagnostic:
    /// `/tool mac-scan interface="<name>" duration=<n>s`, read in the table form, as frames:
    /// the reply is the last frame. Each row is one device, its fields named by the header —
    /// `MAC-ADDRESS`, `ADDRESS`, `AGE`, those the device prints. It names its interface and its
    /// duration; [`Request::mac_scan`] makes the request.
    MacScan,
    /// Test the bandwidth to a server that asks no login, a diagnostic:
    /// `/tool bandwidth-test address=<address> duration=<n>s protocol=<tcp|udp>
    /// direction=<receive|transmit|both>`, read in the properties form, as frames: the reply
    /// is one record, the last frame. `user` and `password` are never sent. It names its
    /// address, its duration, its protocol and its direction; [`Request::bandwidth_test`]
    /// makes the request.
    BandwidthTest,
    /// Fetch a URL into the reply, never to a file, a diagnostic:
    /// `/tool fetch url="<url>" output=user idle-timeout=<n>s`, with `check-certificate=yes`
    /// or `check-certificate=no` after it for an `https` URL, read in the fetched form: the
    /// properties form, as frames, whose last frame holds `status`, `downloaded` and `data`,
    /// the body as text. The device cuts a body longer than 64512 bytes without an error;
    /// [`Records::body_may_be_cut`] says when `data` is exactly that long. It names its URL,
    /// its idle timeout and whether the certificate is checked; [`Request::fetch`] makes the
    /// request.
    Fetch,
    /// Send one wake-on-LAN packet, a diagnostic: `/tool wol mac=<MAC> interface="<name>"`,
    /// sent as an Ethernet frame on the interface, read in the empty form: no output at all
    /// on success, a reply with no records. It names its MAC address and its interface, which
    /// is required: without it the device sends the packet as UDP to 255.255.255.255 through
    /// its default route. [`Request::wol`] makes the request.
    Wol,
    /// Reset an interface's counters, an action: `reset-counters "<name>"`, read in the
    /// empty form: no output at all on success, a reply with no records. It names its
    /// target; [`Request::reset_counters`] makes the request. It needs the writing level,
    /// [`Access::ReadWrite`].
    ResetCounters,
    /// Test the cable of an Ethernet port, an action: `cable-test "<name>" once`, read in the
    /// properties form, as frames: the reply is one record, the last frame. The manual does
    /// not say whether it interrupts the link, so it is classed as changing state. It names
    /// its target; [`Request::cable_test`] makes the request. It needs the writing level.
    CableTest,
    /// Disconnect an active PPP session, an action: `remove "<name>"` on `/ppp/active`, read
    /// in the empty form. It names its target; [`Request::disconnect`] makes the request. It needs
    /// the writing level.
    Disconnect,
    /// Check for updates, an action: `check-for-updates once`, read in the properties form,
    /// as frames: the reply is one record, the last frame. The device reaches the update
    /// server and records what it found. [`Request::check_for_updates`] makes the request.
    /// It needs the writing level.
    CheckForUpdates,
    /// Renew a DHCP client's lease, an action: `renew "<interface>"`, read in the empty form.
    /// It names its target, the client's interface; [`Request::renew`] makes the request. It
    /// needs the writing level.
    Renew,
    /// Reboot the device, an action that takes it away for a while: `/system reboot`, read
    /// in the empty form. A connection that ends after the device accepted it and before an
    /// answer is [`Reply::Disconnected`]. [`Request::reboot`] makes the request. It needs the writing
    /// level, and a filter allows it only by naming it.
    Reboot,
    /// Shut the device down, an action under the floor: `/system shutdown`, read in the empty
    /// form. Only the open policy, at the writing level, runs it. [`Request::shutdown`] makes
    /// the request.
    Shutdown,
    /// Reset the device's configuration, an action under the floor:
    /// `/system reset-configuration`, read in the empty form. Only the open policy, at the
    /// writing level, runs it. [`Request::reset_configuration`] makes the request.
    ResetConfiguration,
    /// Release a DHCP client's lease, an action under the floor: `release "<interface>"`,
    /// read in the empty form. Only the open policy, at the writing level, runs it. It names
    /// its target, the client's interface; [`Request::release`] makes the request.
    Release,
    /// Install the packages the update check found, an action under the floor: `install` on
    /// `/system/package/update`, read in the empty form. Only the open policy, at the writing
    /// level, runs it. [`Request::install`] makes the request.
    Install,
    /// Upgrade the RouterBOARD firmware, an action under the floor: `upgrade` on
    /// `/system/routerboard`, read in the empty form. Only the open policy, at the writing
    /// level, runs it. [`Request::upgrade`] makes the request.
    Upgrade,
    /// Follow the log as it is written, a stream: `print detail follow without-paging`,
    /// read in the list form, each record as it comes. It does not end on its own; it is
    /// read with [`Session::stream`], within the bounds of [`StreamLimits`], and
    /// [`Session::request`] refuses it ([`PolicyError::WrongCall`]).
    Follow,
    /// Monitor one of the menu's interfaces as its state changes, a stream: `monitor "<name>"`
    /// without `once`, on every menu that has [`Operation::Monitor`], read in the properties
    /// form as frames, each frame one record as it comes. It does not end on its own; it is
    /// read with [`Session::stream`], within the bounds of [`StreamLimits`], and
    /// [`Session::request`] refuses it ([`PolicyError::WrongCall`]). It names its target;
    /// [`Request::monitor_follow`] makes the request.
    MonitorFollow,
    /// Monitor an interface's traffic as it changes, a stream: `monitor-traffic "<name>"`
    /// without `once`, on [`Menu::Interface`], read as [`Operation::MonitorFollow`] is. It
    /// names its target; [`Request::monitor_traffic_follow`] makes the request.
    MonitorTrafficFollow,
}

/// What an operation does to the device (COMMANDS §2), which the policy judges.
/// `#[non_exhaustive]`: classes can arrive. [`Class::ChangesState`] and
/// [`Class::TakesDeviceAway`] are actions, and need the writing level,
/// [`Access::ReadWrite`]; [`Class::Reads`] and [`Class::SendsTraffic`] need read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Class {
    /// It reads only: listing, statistics, monitoring, counting, following the log.
    Reads,
    /// It makes the device send or receive traffic: `ping`, `traceroute`, `torch`, `ip-scan`,
    /// `mac-scan`, `bandwidth-test`, `fetch`, `wol`.
    SendsTraffic,
    /// It changes the device's state, not its configuration: `reset-counters`, `cable-test`,
    /// `disconnect` on `/ppp/active`, `check-for-updates`, `renew`.
    ChangesState,
    /// It takes the device away for a while, or cuts the management path: `reboot`, and the
    /// operations under the floor — `shutdown`, `reset-configuration`, `release`, `install`,
    /// `upgrade`.
    TakesDeviceAway,
}

impl Class {
    /// Whether the class is an action's, and so needs the writing level.
    pub(crate) fn is_action(self) -> bool {
        match self {
            Class::Reads | Class::SendsTraffic => false,
            Class::ChangesState | Class::TakesDeviceAway => true,
        }
    }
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
            Operation::Ping => "ping",
            Operation::Traceroute => "traceroute",
            Operation::Torch => "torch",
            Operation::IpScan => "ip-scan",
            Operation::MacScan => "mac-scan",
            Operation::BandwidthTest => "bandwidth-test",
            Operation::Fetch => "fetch",
            Operation::Wol => "wol",
            Operation::ResetCounters => "reset-counters",
            Operation::CableTest => "cable-test",
            Operation::Disconnect => "disconnect",
            Operation::CheckForUpdates => "check-for-updates",
            Operation::Renew => "renew",
            Operation::Reboot => "reboot",
            Operation::Shutdown => "shutdown",
            Operation::ResetConfiguration => "reset-configuration",
            Operation::Release => "release",
            Operation::Install => "install",
            Operation::Upgrade => "upgrade",
            Operation::Follow => "follow",
            Operation::MonitorFollow => "monitor-follow",
            Operation::MonitorTrafficFollow => "monitor-traffic-follow",
        }
    }

    /// What the operation does to the device: [`Class::Reads`] for listing, statistics,
    /// monitoring, once or as a stream, counting and following the log, [`Class::SendsTraffic`] for the
    /// diagnostics — `ping`, `traceroute`, `torch`, `ip-scan`, `mac-scan`, `bandwidth-test`,
    /// `fetch` and `wol` —, [`Class::ChangesState`] for `reset-counters`, `cable-test`,
    /// `disconnect`, `check-for-updates` and `renew`, [`Class::TakesDeviceAway`] for `reboot`,
    /// `shutdown`, `reset-configuration`, `release`, `install` and `upgrade`.
    pub fn class(self) -> Class {
        match self {
            Operation::List
            | Operation::Stats
            | Operation::Monitor
            | Operation::MonitorTraffic
            | Operation::MonitorSlaves
            | Operation::Count
            | Operation::Follow
            | Operation::MonitorFollow
            | Operation::MonitorTrafficFollow => Class::Reads,
            Operation::Ping
            | Operation::Traceroute
            | Operation::Torch
            | Operation::IpScan
            | Operation::MacScan
            | Operation::BandwidthTest
            | Operation::Fetch
            | Operation::Wol => Class::SendsTraffic,
            Operation::ResetCounters
            | Operation::CableTest
            | Operation::Disconnect
            | Operation::CheckForUpdates
            | Operation::Renew => Class::ChangesState,
            Operation::Reboot
            | Operation::Shutdown
            | Operation::ResetConfiguration
            | Operation::Release
            | Operation::Install
            | Operation::Upgrade => Class::TakesDeviceAway,
        }
    }

    /// Whether the operation is under the floor (FILTER §4.1): `shutdown`,
    /// `reset-configuration`, `release`, `install` and `upgrade`. A filter that names one fails
    /// to build ([`PolicyError::FloorOperationNamed`]), a request for one under a filter is
    /// refused ([`PolicyError::OperationRefusedByFloor`]), and only the open policy, at the
    /// writing level, runs it.
    pub fn is_floor(self) -> bool {
        self.floor_reason().is_some()
    }

    /// Why the operation is under the floor, as FILTER §4.1 gives it; `None` for an
    /// operation that is not.
    pub(crate) fn floor_reason(self) -> Option<&'static str> {
        match self {
            Operation::Shutdown | Operation::Release => Some(
                "it takes the device away, or cuts the management path, with nothing to bring \
                 it back",
            ),
            Operation::ResetConfiguration | Operation::Install | Operation::Upgrade => {
                Some("it takes the device away and changes what it is")
            }
            _ => None,
        }
    }

    /// Whether the operation names a target: an interface or a bond for monitoring and for
    /// `reset-counters`, an address for `ping`, `traceroute` and `bandwidth-test`, an interface
    /// for `torch`, `ip-scan` and `mac-scan`, a URL for `fetch`, a MAC address and an interface
    /// for `wol`, an Ethernet port for `cable-test`, a PPP session for `disconnect`, a DHCP
    /// client's interface for `renew` and `release`.
    pub(crate) fn takes_target(self) -> bool {
        match self {
            Operation::List
            | Operation::Stats
            | Operation::Count
            | Operation::Follow
            | Operation::CheckForUpdates
            | Operation::Reboot
            | Operation::Shutdown
            | Operation::ResetConfiguration
            | Operation::Install
            | Operation::Upgrade => false,
            Operation::Monitor
            | Operation::MonitorTraffic
            | Operation::MonitorSlaves
            | Operation::MonitorFollow
            | Operation::MonitorTrafficFollow
            | Operation::Ping
            | Operation::Traceroute
            | Operation::Torch
            | Operation::IpScan
            | Operation::MacScan
            | Operation::BandwidthTest
            | Operation::Fetch
            | Operation::Wol
            | Operation::ResetCounters
            | Operation::CableTest
            | Operation::Disconnect
            | Operation::Renew
            | Operation::Release => true,
        }
    }

    /// Whether the operation is a stream: it does not end on its own, and is read with
    /// [`Session::stream`] — `follow` on `/log`, and monitoring without `once`.
    pub(crate) fn is_stream(self) -> bool {
        matches!(
            self,
            Operation::Follow | Operation::MonitorFollow | Operation::MonitorTrafficFollow
        )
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

/// An address a diagnostic acts on: an IPv4 or an IPv6 address, or a DNS name.
/// [`Address::new`] is the only way to make one, and refuses anything else. Every form it
/// accepts lies inside a [`Target`]'s set, and the crate writes it in double quotes, always,
/// as it writes a target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    value: String,
}

impl Address {
    /// The longest DNS name an address holds, in characters.
    const MAX_NAME: usize = 253;
    /// The longest label of a DNS name, in characters.
    const MAX_LABEL: usize = 63;

    /// An address from `value`: an IPv4 or an IPv6 address, as the standard library reads
    /// one, or a DNS name — labels of `A–Z a–z 0–9 -`, each 1 to 63 characters long, none
    /// beginning or ending with `-`, joined by single dots, at most 253 characters in all,
    /// with no dot at the end, and a letter in the last label, so `1.2.3` and `999.1.1.1` are
    /// no names. Anything else is refused, without quoting it.
    pub fn new(value: &str) -> Result<Address, ConfigError> {
        let is_ip = value.parse::<std::net::Ipv4Addr>().is_ok()
            || value.parse::<std::net::Ipv6Addr>().is_ok();
        if !is_ip && !Address::is_dns_name(value) {
            return Err(ConfigError::new(
                "the address is neither an IPv4 or IPv6 address nor a DNS name of labels of \
                 A–Z a–z 0–9 -, each 1 to 63 characters, not beginning or ending with -, \
                 joined by single dots, at most 253 characters, without a dot at the end, \
                 with a letter in the last label; no address was made",
            ));
        }
        Ok(Address {
            value: value.to_string(),
        })
    }

    /// Whether `value` is a DNS name in the form [`new`](Self::new) accepts.
    fn is_dns_name(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= Address::MAX_NAME
            && value.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= Address::MAX_LABEL
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            && value
                .rsplit('.')
                .next()
                .is_some_and(|last| last.bytes().any(|b| b.is_ascii_alphabetic()))
    }

    /// The address, as it is written between the double quotes.
    pub(crate) fn as_str(&self) -> &str {
        &self.value
    }
}

/// A MAC address a diagnostic acts on: six pairs of hexadecimal digits joined by `:`, in
/// either case, kept as it was given. [`MacAddress::new`] is the only way to make one, and
/// refuses anything else. The crate writes it after `mac=`, without quotes: every character
/// it holds lies inside a [`Target`]'s set, and none is read specially by RouterOS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacAddress {
    value: String,
}

impl MacAddress {
    /// A MAC address from `value`: six pairs of hexadecimal digits, `0–9 A–F a–f`, joined by
    /// single `:` — `00:00:5E:00:53:01`. Anything else is refused, without quoting it.
    pub fn new(value: &str) -> Result<MacAddress, ConfigError> {
        let pairs: Vec<&str> = value.split(':').collect();
        let well_formed = pairs.len() == 6
            && pairs
                .iter()
                .all(|pair| pair.len() == 2 && pair.bytes().all(|b| b.is_ascii_hexdigit()));
        if !well_formed {
            return Err(ConfigError::new(
                "the MAC address is not six pairs of hexadecimal digits, 0–9 A–F a–f, joined \
                 by :; no MAC address was made",
            ));
        }
        Ok(MacAddress {
            value: value.to_string(),
        })
    }

    /// The MAC address, as it is written after `mac=`.
    pub(crate) fn as_str(&self) -> &str {
        &self.value
    }
}

/// How many times a diagnostic sends: 1 to 100. [`Count::new`] refuses a number outside the
/// range, never clamps it; [`Count::default`] is 5. A ping takes about a second per count, so
/// a count raised beyond what [`Timeouts::per_request`](crate::Timeouts::per_request) covers
/// needs that limit raised too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    value: u32,
}

impl Count {
    /// The smallest count.
    const MIN: u32 = 1;
    /// The largest count.
    const MAX: u32 = 100;

    /// A count of `value`, when it is 1 to 100; any other number is refused, not clamped.
    pub fn new(value: u32) -> Result<Count, ConfigError> {
        if !(Count::MIN..=Count::MAX).contains(&value) {
            return Err(ConfigError::new(
                "the count is outside 1 to 100; no count was made, and it is not clamped",
            ));
        }
        Ok(Count { value })
    }

    /// The number, as it is written after `count=`.
    pub(crate) fn get(self) -> u32 {
        self.value
    }
}

/// A count of 5.
impl Default for Count {
    fn default() -> Count {
        Count { value: 5 }
    }
}

/// `value` as whole seconds, when it is `min` to `max` seconds and a whole number of them;
/// `what` names the value in the refusal, which never quotes it.
fn whole_seconds(value: Duration, min: u32, max: u32, what: &str) -> Result<u32, ConfigError> {
    let range = Duration::from_secs(u64::from(min))..=Duration::from_secs(u64::from(max));
    if !range.contains(&value) {
        return Err(ConfigError::new(format!(
            "{what} is outside {min} to {max} seconds; no duration was made, and it is not \
             clamped"
        )));
    }
    if value.subsec_nanos() != 0 {
        return Err(ConfigError::new(format!(
            "{what} is not a whole number of seconds; no duration was made, and it is not \
             rounded"
        )));
    }
    // Within the range, so at most `max`, which `u32` holds.
    Ok(u32::try_from(value.as_secs()).unwrap_or(max))
}

/// How long a diagnostic runs: 1 to 60 whole seconds — `torch`, `ip-scan` and `mac-scan` run
/// for that long, and `fetch` gives up when nothing has arrived for that long, its idle
/// timeout. [`DiagnosticDuration::new`] refuses a duration outside the range, or one that is not
/// a whole number of seconds, and never clamps or rounds it; [`DiagnosticDuration::default`] is
/// 10 seconds. The crate writes it as `<n>s`. A duration raised beyond what
/// [`Timeouts::per_request`](crate::Timeouts::per_request) covers needs that limit raised too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticDuration {
    seconds: u32,
}

impl DiagnosticDuration {
    /// The shortest duration, in seconds.
    const MIN: u32 = 1;
    /// The longest duration, in seconds.
    const MAX: u32 = 60;

    /// A duration of `value`, when it is 1 to 60 whole seconds; any other duration is
    /// refused, not clamped or rounded.
    pub fn new(value: Duration) -> Result<DiagnosticDuration, ConfigError> {
        let seconds = whole_seconds(
            value,
            DiagnosticDuration::MIN,
            DiagnosticDuration::MAX,
            "the diagnostic's duration",
        )?;
        Ok(DiagnosticDuration { seconds })
    }

    /// The duration.
    pub fn get(self) -> Duration {
        Duration::from_secs(u64::from(self.seconds))
    }

    /// The number of seconds, as it is written before `s`.
    pub(crate) fn seconds(self) -> u32 {
        self.seconds
    }
}

/// A duration of 10 seconds.
impl Default for DiagnosticDuration {
    fn default() -> DiagnosticDuration {
        DiagnosticDuration { seconds: 10 }
    }
}

/// How long `bandwidth-test` runs: 1 to 30 whole seconds. [`BandwidthDuration::new`] refuses a
/// duration outside the range, or one that is not a whole number of seconds, and never clamps
/// or rounds it; [`BandwidthDuration::default`] is 10 seconds. The crate writes it as `<n>s`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandwidthDuration {
    seconds: u32,
}

impl BandwidthDuration {
    /// The shortest duration, in seconds.
    const MIN: u32 = 1;
    /// The longest duration, in seconds.
    const MAX: u32 = 30;

    /// A duration of `value`, when it is 1 to 30 whole seconds; any other duration is
    /// refused, not clamped or rounded.
    pub fn new(value: Duration) -> Result<BandwidthDuration, ConfigError> {
        let seconds = whole_seconds(
            value,
            BandwidthDuration::MIN,
            BandwidthDuration::MAX,
            "the bandwidth test's duration",
        )?;
        Ok(BandwidthDuration { seconds })
    }

    /// The duration.
    pub fn get(self) -> Duration {
        Duration::from_secs(u64::from(self.seconds))
    }

    /// The number of seconds, as it is written before `s`.
    pub(crate) fn seconds(self) -> u32 {
        self.seconds
    }
}

/// A duration of 10 seconds.
impl Default for BandwidthDuration {
    fn default() -> BandwidthDuration {
        BandwidthDuration { seconds: 10 }
    }
}

/// The traffic `bandwidth-test` sends. `#[non_exhaustive]`. The default is TCP, which adapts
/// its rate to the path; the device's own default, UDP, is sent only when the consumer
/// chooses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum BandwidthProtocol {
    /// TCP connections: `protocol=tcp`.
    #[default]
    Tcp,
    /// UDP packets: `protocol=udp`.
    Udp,
}

impl BandwidthProtocol {
    /// The word written after `protocol=`.
    pub(crate) fn word(self) -> &'static str {
        match self {
            BandwidthProtocol::Tcp => "tcp",
            BandwidthProtocol::Udp => "udp",
        }
    }
}

/// Which side of `bandwidth-test` sends. `#[non_exhaustive]`. The default is
/// [`BandwidthDirection::Receive`]: the server sends, the device receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum BandwidthDirection {
    /// The server sends, the device receives: `direction=receive`.
    #[default]
    Receive,
    /// The device sends, the server receives: `direction=transmit`.
    Transmit,
    /// Both send at the same time: `direction=both`.
    Both,
}

impl BandwidthDirection {
    /// The word written after `direction=`.
    pub(crate) fn word(self) -> &'static str {
        match self {
            BandwidthDirection::Receive => "receive",
            BandwidthDirection::Transmit => "transmit",
            BandwidthDirection::Both => "both",
        }
    }
}

/// An address range `ip-scan` probes: two IPv4 addresses joined by `-`
/// (`192.0.2.1-192.0.2.254`), or an IPv4 address with a prefix length of 0 to 32
/// (`192.0.2.0/24`). [`AddressRange::new`] is the only way to make one, and refuses anything
/// else. The crate writes it after `address-range=`, without quotes: it holds only digits and
/// `.`, `-` or `/`, none of which RouterOS reads specially.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRange {
    value: String,
}

impl AddressRange {
    /// An address range from `value`: two IPv4 addresses, as the standard library reads one,
    /// joined by one `-`, the first not above the last, or an IPv4 address, `/` and a prefix
    /// length of 0 to 32 written without leading zeros. Anything else — a single address, an
    /// IPv6 address, a range that runs backwards, spaces — is refused, without quoting it.
    pub fn new(value: &str) -> Result<AddressRange, ConfigError> {
        let is_v4 = |text: &str| text.parse::<std::net::Ipv4Addr>().is_ok();
        let well_formed = if let Some((first, last)) = value.split_once('-') {
            matches!(
                (first.parse::<std::net::Ipv4Addr>(), last.parse::<std::net::Ipv4Addr>()),
                (Ok(first), Ok(last)) if first <= last
            )
        } else if let Some((address, length)) = value.split_once('/') {
            is_v4(address)
                && length
                    .parse::<u8>()
                    .is_ok_and(|n| n <= 32 && n.to_string() == length)
        } else {
            false
        };
        if !well_formed {
            return Err(ConfigError::new(
                "the address range is neither two IPv4 addresses joined by -, the first not \
                 above the last, nor an IPv4 address with a prefix length of 0 to 32 after /; \
                 no address range was made",
            ));
        }
        Ok(AddressRange {
            value: value.to_string(),
        })
    }

    /// The range, as it is written after `address-range=`.
    pub(crate) fn as_str(&self) -> &str {
        &self.value
    }
}

/// A URL `fetch` reads into memory: `http://` or `https://`, a host — a DNS name, an IPv4
/// address, or an IPv6 address in brackets — with an optional port, and a path of
/// `A–Z a–z 0–9 - . _ ~ /` that begins with `/`, or none. [`Url::new`] is the only way to make
/// one, and refuses anything else: a query (`?`), `&`, a `%` escape, a user name or a password
/// (`@`), a space. The crate writes it in double quotes, after `url=`: the set leaves out every
/// character RouterOS reads specially inside a quoted string, and `?`, which the console reads
/// as a request for help.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    value: String,
    https: bool,
}

impl Url {
    /// A URL from `value`: `http://` or `https://` in lower case; then the host, a DNS name in
    /// the form [`Address::new`] accepts, an IPv4 address, or an IPv6 address in `[` `]`;
    /// then, optionally, `:` and a port of 1 to 65535 written without leading zeros; then a
    /// path that begins with `/` and holds only `A–Z a–z 0–9 - . _ ~ /`, or nothing. Anything
    /// else is refused, without quoting it.
    pub fn new(value: &str) -> Result<Url, ConfigError> {
        let refused = |what: &str| Err(ConfigError::new(format!("{what}; no URL was made")));
        if value.contains('@') {
            return refused("the URL holds @, a user name or a password");
        }
        let (rest, https) = if let Some(rest) = value.strip_prefix("https://") {
            (rest, true)
        } else if let Some(rest) = value.strip_prefix("http://") {
            (rest, false)
        } else {
            return refused("the URL does not begin with http:// or https://");
        };
        let (authority, path) = rest.find('/').map_or((rest, ""), |at| rest.split_at(at));
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            match bracketed.split_once(']') {
                Some((inner, after)) if inner.parse::<std::net::Ipv6Addr>().is_ok() => {
                    match after {
                        "" => (None, None),
                        _ => match after.strip_prefix(':') {
                            Some(port) => (None, Some(port)),
                            None => {
                                return refused("the URL's host is followed by neither : nor /");
                            }
                        },
                    }
                }
                _ => return refused("the URL's host in brackets is not an IPv6 address"),
            }
        } else {
            match authority.split_once(':') {
                Some((host, port)) => (Some(host), Some(port)),
                None => (Some(authority), None),
            }
        };
        if let Some(host) = host
            && host.parse::<std::net::Ipv4Addr>().is_err()
            && !Address::is_dns_name(host)
        {
            return refused(
                "the URL's host is not a DNS name, an IPv4 address or an IPv6 address in \
                 brackets",
            );
        }
        if let Some(port) = port
            && !port
                .parse::<u16>()
                .is_ok_and(|n| n != 0 && n.to_string() == port)
        {
            return refused("the URL's port is not a number from 1 to 65535");
        }
        if !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~/".contains(&b))
        {
            return refused(
                "the URL's path holds a character outside A–Z a–z 0–9 - . _ ~ /: a query (?), \
                 &, a % escape and a space are refused",
            );
        }
        Ok(Url {
            value: value.to_string(),
            https,
        })
    }

    /// The URL, as it is written between the double quotes.
    pub(crate) fn as_str(&self) -> &str {
        &self.value
    }

    /// Whether the URL begins with `https://`.
    pub(crate) fn is_https(&self) -> bool {
        self.https
    }
}

/// How long a stream may run: 1 to 3600 seconds. [`StreamDuration::new`] refuses a duration
/// outside the range, never clamps it; [`StreamDuration::default`] is 60 seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamDuration {
    value: Duration,
}

impl StreamDuration {
    /// The shortest duration.
    const MIN: Duration = Duration::from_secs(1);
    /// The longest duration.
    const MAX: Duration = Duration::from_secs(3600);

    /// A duration of `value`, when it is 1 to 3600 seconds; any other duration is refused,
    /// not clamped.
    pub fn new(value: Duration) -> Result<StreamDuration, ConfigError> {
        if !(StreamDuration::MIN..=StreamDuration::MAX).contains(&value) {
            return Err(ConfigError::new(
                "the stream's duration is outside 1 to 3600 seconds; no duration was made, \
                 and it is not clamped",
            ));
        }
        Ok(StreamDuration { value })
    }

    /// The duration.
    pub fn get(self) -> Duration {
        self.value
    }
}

/// A duration of 60 seconds.
impl Default for StreamDuration {
    fn default() -> StreamDuration {
        StreamDuration {
            value: Duration::from_secs(60),
        }
    }
}

/// How many records a stream may hand over: 1 to 10000. [`StreamRecords::new`] refuses a
/// number outside the range, never clamps it; [`StreamRecords::default`] is 1000.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamRecords {
    value: u32,
}

impl StreamRecords {
    /// The fewest records.
    const MIN: u32 = 1;
    /// The most records.
    const MAX: u32 = 10_000;

    /// A number of records of `value`, when it is 1 to 10000; any other number is refused,
    /// not clamped.
    pub fn new(value: u32) -> Result<StreamRecords, ConfigError> {
        if !(StreamRecords::MIN..=StreamRecords::MAX).contains(&value) {
            return Err(ConfigError::new(
                "the stream's number of records is outside 1 to 10000; no number was made, \
                 and it is not clamped",
            ));
        }
        Ok(StreamRecords { value })
    }

    /// The number.
    pub fn get(self) -> u32 {
        self.value
    }
}

/// 1000 records.
impl Default for StreamRecords {
    fn default() -> StreamRecords {
        StreamRecords { value: 1000 }
    }
}

/// The bounds the consumer chooses for a stream, each within the crate's range: how long it
/// may run, and how many records it may hand over. The default is 60 seconds and 1000
/// records. The bound on output, [`MAX_OUTPUT_BYTES`] over the whole stream, and the
/// session's lifetime bound it as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamLimits {
    /// How long the stream may run, counted from when it is opened.
    pub duration: StreamDuration,
    /// How many records the stream may hand over.
    pub records: StreamRecords,
}

/// The checked values a request carries for its operation, in the places the catalogue
/// defines: a target for monitoring, an address and a count for `ping` and `traceroute`, an
/// interface and a duration for `torch` and `mac-scan`, an interface, an address range and a
/// duration for `ip-scan`, an address, a duration, a protocol and a direction for
/// `bandwidth-test`, a URL, an idle timeout and the certificate check for `fetch`, a MAC
/// address and an interface for `wol`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Argument {
    /// The interface or the bond a monitoring operation reads, or what an action acts on: an
    /// interface, a PPP session, a DHCP client's interface.
    Target(Target),
    /// The address a diagnostic acts on, and how many times it sends.
    Address(Address, Count),
    /// The interface a diagnostic listens on, and how long it runs.
    Interface(Target, DiagnosticDuration),
    /// The interface `ip-scan` scans out of, the range it probes, and how long it runs.
    IpScan(Target, AddressRange, DiagnosticDuration),
    /// The server `bandwidth-test` tests against, how long it runs, the protocol and the
    /// direction.
    BandwidthTest(
        Address,
        BandwidthDuration,
        BandwidthProtocol,
        BandwidthDirection,
    ),
    /// The URL `fetch` reads, its idle timeout, and whether an `https` certificate is
    /// checked.
    Fetch(Url, DiagnosticDuration, bool),
    /// The MAC address `wol` wakes, and the interface it sends the packet on.
    Wol(MacAddress, Target),
}

/// A request: a menu, an operation, both typed values from the catalogue, and, for an
/// operation that names a target, its checked values: the [`Target`] of a monitoring
/// operation and of `reset-counters`, `cable-test`, `disconnect`, `renew` and `release`, the
/// [`Address`] and the [`Count`] of `ping` and
/// `traceroute`, the interface, a [`Target`], and the [`DiagnosticDuration`] of `torch` and
/// `mac-scan`, with the [`AddressRange`] of `ip-scan`, the [`Address`], the
/// [`BandwidthDuration`], the [`BandwidthProtocol`] and the [`BandwidthDirection`] of
/// `bandwidth-test`, the [`Url`], the idle timeout, a [`DiagnosticDuration`], and the
/// certificate check of `fetch`, the [`MacAddress`] and the interface, a [`Target`], of `wol`.
/// Nothing else the consumer supplies goes into the command line. Only
/// [`monitor`](Self::monitor), [`monitor_traffic`](Self::monitor_traffic),
/// [`monitor_slaves`](Self::monitor_slaves), [`monitor_follow`](Self::monitor_follow),
/// [`monitor_traffic_follow`](Self::monitor_traffic_follow), [`ping`](Self::ping),
/// [`traceroute`](Self::traceroute), [`torch`](Self::torch), [`ip_scan`](Self::ip_scan),
/// [`mac_scan`](Self::mac_scan), [`bandwidth_test`](Self::bandwidth_test),
/// [`fetch`](Self::fetch), [`wol`](Self::wol), [`reset_counters`](Self::reset_counters),
/// [`cable_test`](Self::cable_test), [`disconnect`](Self::disconnect), [`renew`](Self::renew) and
/// [`release`](Self::release) give a request its values, each with its own operation, so an
/// operation that names none cannot be given one. A request for an operation that names a
/// target made with [`new`](Self::new) holds none, and the policy refuses it,
/// [`PolicyError::TargetMissing`]: nothing is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    menu: Menu,
    operation: Operation,
    argument: Option<Argument>,
}

impl Request {
    /// A request for `operation` on `menu`, without a target.
    pub fn new(menu: Menu, operation: Operation) -> Request {
        Request {
            menu,
            operation,
            argument: None,
        }
    }

    /// A request to list `menu`'s records.
    pub fn list(menu: Menu) -> Request {
        Request::new(menu, Operation::List)
    }

    /// A request to read the state of the interface `target` once, [`Operation::Monitor`] on
    /// `menu` — [`Menu::InterfaceEthernet`], [`Menu::InterfaceWifi`],
    /// [`Menu::InterfaceWireless`], [`Menu::InterfaceLte`],
    /// a PPP client's menu such as [`Menu::InterfacePppoeClient`], or a tunnel's such as
    /// [`Menu::InterfaceVpls`].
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

    /// A request to monitor the interface `target` as its state changes, a stream,
    /// [`Operation::MonitorFollow`] on `menu` — a menu [`monitor`](Self::monitor) takes.
    pub fn monitor_follow(menu: Menu, target: Target) -> Request {
        Request::with_target(menu, Operation::MonitorFollow, target)
    }

    /// A request to monitor the traffic of the interface `target` as it changes, a stream,
    /// [`Operation::MonitorTrafficFollow`] on `menu` — [`Menu::Interface`].
    pub fn monitor_traffic_follow(menu: Menu, target: Target) -> Request {
        Request::with_target(menu, Operation::MonitorTrafficFollow, target)
    }

    /// A request to ping `address` `count` times, [`Operation::Ping`] on [`Menu::Ping`].
    pub fn ping(address: Address, count: Count) -> Request {
        Request {
            menu: Menu::Ping,
            operation: Operation::Ping,
            argument: Some(Argument::Address(address, count)),
        }
    }

    /// A request to trace the path to `address`, `count` rounds, [`Operation::Traceroute`] on
    /// [`Menu::ToolTraceroute`].
    pub fn traceroute(address: Address, count: Count) -> Request {
        Request {
            menu: Menu::ToolTraceroute,
            operation: Operation::Traceroute,
            argument: Some(Argument::Address(address, count)),
        }
    }

    /// A request to read the traffic passing the interface `interface` for `duration`,
    /// [`Operation::Torch`] on [`Menu::ToolTorch`].
    pub fn torch(interface: Target, duration: DiagnosticDuration) -> Request {
        Request {
            menu: Menu::ToolTorch,
            operation: Operation::Torch,
            argument: Some(Argument::Interface(interface, duration)),
        }
    }

    /// A request to probe `range` out of the interface `interface` for `duration`,
    /// [`Operation::IpScan`] on [`Menu::ToolIpScan`].
    pub fn ip_scan(
        interface: Target,
        range: AddressRange,
        duration: DiagnosticDuration,
    ) -> Request {
        Request {
            menu: Menu::ToolIpScan,
            operation: Operation::IpScan,
            argument: Some(Argument::IpScan(interface, range, duration)),
        }
    }

    /// A request to list the devices heard on the interface `interface` for `duration`,
    /// [`Operation::MacScan`] on [`Menu::ToolMacScan`].
    pub fn mac_scan(interface: Target, duration: DiagnosticDuration) -> Request {
        Request {
            menu: Menu::ToolMacScan,
            operation: Operation::MacScan,
            argument: Some(Argument::Interface(interface, duration)),
        }
    }

    /// A request to test the bandwidth to the server at `address` for `duration`, with
    /// `protocol` in `direction`, [`Operation::BandwidthTest`] on
    /// [`Menu::ToolBandwidthTest`]. The server must ask no login: `user` and `password` are
    /// never sent.
    pub fn bandwidth_test(
        address: Address,
        duration: BandwidthDuration,
        protocol: BandwidthProtocol,
        direction: BandwidthDirection,
    ) -> Request {
        Request {
            menu: Menu::ToolBandwidthTest,
            operation: Operation::BandwidthTest,
            argument: Some(Argument::BandwidthTest(
                address, duration, protocol, direction,
            )),
        }
    }

    /// A request to fetch `url` into the reply, giving up when nothing has arrived for
    /// `idle_timeout`, [`Operation::Fetch`] on [`Menu::ToolFetch`]. For an `https` URL,
    /// `check_certificate` sends `check-certificate=yes`, `false` sends
    /// `check-certificate=no`; for an `http` URL it sends nothing.
    pub fn fetch(url: Url, idle_timeout: DiagnosticDuration, check_certificate: bool) -> Request {
        Request {
            menu: Menu::ToolFetch,
            operation: Operation::Fetch,
            argument: Some(Argument::Fetch(url, idle_timeout, check_certificate)),
        }
    }

    /// A request to send one wake-on-LAN packet to `mac` on the interface `interface`,
    /// [`Operation::Wol`] on [`Menu::ToolWol`]. The interface is required.
    pub fn wol(mac: MacAddress, interface: Target) -> Request {
        Request {
            menu: Menu::ToolWol,
            operation: Operation::Wol,
            argument: Some(Argument::Wol(mac, interface)),
        }
    }

    /// A request to reset the counters of the interface `target`, an action,
    /// [`Operation::ResetCounters`] on `menu` — [`Menu::Interface`].
    pub fn reset_counters(menu: Menu, target: Target) -> Request {
        Request::with_target(menu, Operation::ResetCounters, target)
    }

    /// A request to test the cable of the Ethernet port `target`, an action,
    /// [`Operation::CableTest`] on `menu` — [`Menu::InterfaceEthernet`].
    pub fn cable_test(menu: Menu, target: Target) -> Request {
        Request::with_target(menu, Operation::CableTest, target)
    }

    /// A request to disconnect the active PPP session `target`, an action,
    /// [`Operation::Disconnect`] on `menu` — [`Menu::PppActive`].
    pub fn disconnect(menu: Menu, target: Target) -> Request {
        Request::with_target(menu, Operation::Disconnect, target)
    }

    /// A request to check for updates, an action, [`Operation::CheckForUpdates`] on `menu` —
    /// [`Menu::SystemPackageUpdate`].
    pub fn check_for_updates(menu: Menu) -> Request {
        Request::new(menu, Operation::CheckForUpdates)
    }

    /// A request to renew the lease of the DHCP client on the interface `target`, an action,
    /// [`Operation::Renew`] on `menu` — [`Menu::IpDhcpClient`].
    pub fn renew(menu: Menu, target: Target) -> Request {
        Request::with_target(menu, Operation::Renew, target)
    }

    /// A request to reboot the device, an action that takes it away for a while,
    /// [`Operation::Reboot`] on [`Menu::SystemReboot`].
    pub fn reboot() -> Request {
        Request::new(Menu::SystemReboot, Operation::Reboot)
    }

    /// A request to shut the device down, an action under the floor,
    /// [`Operation::Shutdown`] on [`Menu::SystemShutdown`].
    pub fn shutdown() -> Request {
        Request::new(Menu::SystemShutdown, Operation::Shutdown)
    }

    /// A request to reset the device's configuration, an action under the floor,
    /// [`Operation::ResetConfiguration`] on [`Menu::SystemResetConfiguration`].
    pub fn reset_configuration() -> Request {
        Request::new(
            Menu::SystemResetConfiguration,
            Operation::ResetConfiguration,
        )
    }

    /// A request to release the lease of the DHCP client on the interface `target`, an
    /// action under the floor, [`Operation::Release`] on `menu` — [`Menu::IpDhcpClient`].
    pub fn release(menu: Menu, target: Target) -> Request {
        Request::with_target(menu, Operation::Release, target)
    }

    /// A request to install the packages the update check found, an action under the floor,
    /// [`Operation::Install`] on `menu` — [`Menu::SystemPackageUpdate`].
    pub fn install(menu: Menu) -> Request {
        Request::new(menu, Operation::Install)
    }

    /// A request to upgrade the RouterBOARD firmware, an action under the floor,
    /// [`Operation::Upgrade`] on `menu` — [`Menu::SystemRouterboard`].
    pub fn upgrade(menu: Menu) -> Request {
        Request::new(menu, Operation::Upgrade)
    }

    /// A request for `operation`, one that names a target, on `menu`, with `target`.
    fn with_target(menu: Menu, operation: Operation, target: Target) -> Request {
        Request {
            menu,
            operation,
            argument: Some(Argument::Target(target)),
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

    /// The checked values, for an operation that names a target.
    pub(crate) fn argument(&self) -> Option<&Argument> {
        self.argument.as_ref()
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
    ///    of what had arrived (list form only); for an action, a timeout of `request` is one
    ///    of [`TimeoutError::ACTION`], whose outcome is unknown;
    /// 2. [`OutputEnd::Overflow`], or more than [`MAX_OUTPUT_BYTES`], is a
    ///    [`GateError::Protocol`] with everything dropped;
    /// 3. output on both standard output and standard error is a `Protocol` error;
    /// 4. one of the console's error lines is [`Reply::Absent`] with [`Absence::Device`]
    ///    when it is `bad command name <word>` and `<word>` is exactly one of the menu's
    ///    [`may_be_absent`](Menu::may_be_absent) words, and a [`GateError::Device`]
    ///    otherwise; for an action, output whose last line that is not blank ends with
    ///    `[y/N]:`, a confirmation prompt, is a [`GateError::Device`] of kind
    ///    [`DeviceErrorKind::Prompted`](crate::DeviceErrorKind::Prompted): the crate answers
    ///    none, and nothing was done;
    /// 5. anything else on standard error is a `Protocol` error;
    /// 6. an exit status other than 0 is a `Protocol` error that names the status, never
    ///    records and never [`Reply::Absent`];
    /// 7. the form of the menu and the operation is parsed into [`Reply::Records`] — the
    ///    list form for statistics, the properties form for monitoring once, the count form
    ///    for counting, whose one record is neither selected nor redacted, the table form
    ///    for `ping`, `traceroute`, `torch`, `ip-scan` and `mac-scan`, whose rows are the
    ///    records and whose summary is [`Records::summary`] — of the last frame for an
    ///    operation the device redraws —, the properties form as frames for
    ///    `bandwidth-test`, `cable-test` and `check-for-updates`, whose last frame is the one
    ///    record, the fetched form for `fetch`, whose last frame is the one record and whose
    ///    `data` exactly 64512 bytes long sets [`Records::body_may_be_cut`], the empty form for
    ///    `wol` and the other actions, where no output at all is a reply with no records and
    ///    any output is a `Protocol` error —,
    ///    or a `Protocol` error with the records that were complete before the failure.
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
            self.operation.class().is_action(),
            output,
            self.show_secrets,
            &self.selection,
        )
        .map_err(|e| of_operation(self.operation, e))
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
            Reply::Absent(_, absence) => log_menu_absent(menu, *absence),
            Reply::Records(records) => {
                tracing::debug!(
                    event = "reply",
                    menu = %menu,
                    records = records.records().len(),
                    unknown_fields = records.unknown_fields().len(),
                    "reply read"
                );
            }
            // A read of the device's output never gives it: only a request whose connection
            // ended does.
            Reply::Disconnected(_) => {}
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
    ///
    /// For an action that takes the device away ([`Class::TakesDeviceAway`]: rebooting and
    /// the operations under the floor), a connection that ends after the device accepted the
    /// command ([`Transport::command_sent`]) and before an answer — [`TransportError::Closed`]
    /// with `session_ended`, or [`TransportError::Io`] without `connecting` — is
    /// [`Reply::Disconnected`]: the device accepted the command and the connection ended,
    /// which does not say that the device rebooted. Every other action and operation, and a
    /// connection that ends before the device accepted the command, keep the error.
    ///
    /// A stream — [`Operation::Follow`], [`Operation::MonitorFollow`],
    /// [`Operation::MonitorTrafficFollow`] — is read with [`stream`](Self::stream): a request
    /// for one fails with [`PolicyError::WrongCall`] before the policy is asked, and nothing
    /// is sent.
    pub async fn request(&mut self, request: Request) -> Result<Reply, GateError> {
        if request.operation().is_stream() {
            return Err(wrong_call(&request));
        }
        let authorized =
            match self
                .policy
                .authorize_on(request, self.facts.major(), self.facts.platform())?
            {
                Judged::Send(authorized) => authorized,
                Judged::Absent(menu, absence) => {
                    log_menu_absent(menu, absence);
                    return Ok(Reply::Absent(menu, absence));
                }
            };
        let menu = authorized.menu();
        let operation = authorized.operation;
        tracing::debug!(event = "request_sent", menu = %menu, "request sent");
        let output = match self.transport.run(authorized.command()).await {
            Ok(output) => output,
            // An action that takes the device away was sent, and the connection ended before
            // an answer: that is its outcome, and a reply.
            Err(GateError::Transport(
                TransportError::Closed {
                    session_ended: true,
                    ..
                }
                | TransportError::Io {
                    connecting: false, ..
                },
            )) if operation.class() == Class::TakesDeviceAway && self.transport.command_sent() => {
                return Ok(Reply::Disconnected(menu));
            }
            // A refusal of the transport's own clock names the menu it refused.
            Err(GateError::Timeout(mut timeout)) if timeout.menu.is_none() => {
                timeout.menu = Some(menu);
                return Err(of_operation(operation, GateError::Timeout(timeout)));
            }
            Err(e) => return Err(of_operation(operation, e)),
        };
        authorized.read(output)
    }

    /// Open a stream, `request` for an operation that does not end on its own —
    /// [`Operation::Follow`] on [`Menu::Log`], [`Operation::MonitorFollow`] on a menu that is
    /// monitored once, [`Operation::MonitorTrafficFollow`] on [`Menu::Interface`] —, if the
    /// policy allows it, bounded by
    /// `limits`. An operation that is not a stream fails with [`PolicyError::WrongCall`]
    /// before the policy is asked. Then the policy and the catalogue judge it exactly as
    /// [`request`](Self::request) does, and a refusal returns before the transport is
    /// touched, so nothing is sent. For a menu the catalogue does not hold on the device's
    /// major version, nothing is sent either, and the stream returned has already ended, as
    /// [`StreamEnd::Absent`] with [`Absence::Version`]. The transport then starts the one command the
    /// authorization holds ([`Transport::open_stream`]), and the [`Stream`] reads it.
    ///
    /// The stream borrows the session mutably: no other request can be made while it is
    /// open. Its duration is counted from this call.
    pub async fn stream(
        &mut self,
        request: Request,
        limits: StreamLimits,
    ) -> Result<Stream<'_, T>, GateError> {
        if !request.operation().is_stream() {
            return Err(wrong_call(&request));
        }
        let deadline = Instant::now() + limits.duration.get();
        let judged =
            self.policy
                .authorize_on(request, self.facts.major(), self.facts.platform())?;
        let authorized = match judged {
            Judged::Send(authorized) => authorized,
            // The catalogue holds no entry for the menu on the device's major version: nothing
            // is sent, and the stream has ended at once, absent.
            Judged::Absent(menu, absence) => {
                log_menu_absent(menu, absence);
                let mut stream = Stream::new(self, None, limits, deadline);
                stream.end = Some(StreamEnd::Absent(absence));
                return Ok(stream);
            }
        };
        let menu = authorized.menu();
        tracing::debug!(event = "request_sent", menu = %menu, "request sent");
        self.transport
            .open_stream(authorized.command())
            .await
            .map_err(|e| match e {
                // A refusal of the transport's own clock names the menu it refused.
                GateError::Timeout(mut timeout) if timeout.menu.is_none() => {
                    timeout.menu = Some(menu);
                    GateError::Timeout(timeout)
                }
                other => other,
            })?;
        Ok(Stream::new(self, Some(authorized), limits, deadline))
    }

    /// Ask for a write to `menu`: the crate's only write call, the one way to ask for a
    /// change of the device's configuration. It stands until the write path is built
    /// (WRITE.md §0). Actions are operations of their own, not writes.
    ///
    /// Under a read-only policy it fails with [`PolicyError::RefusedForLevel`], without an
    /// operation; under a policy at the writing level, [`Access::ReadWrite`], with
    /// [`GateError::WriteNotImplemented`]. It sends nothing, and applies no other check: not
    /// the floor, not the filter's menus, not whether the session is closed.
    pub fn write(&self, menu: Menu) -> Result<(), GateError> {
        match self.policy.access() {
            Access::ReadOnly => Err(GateError::Policy(PolicyError::RefusedForLevel(menu, None))),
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

/// `e` as the error of a request for `operation`: a timeout of `request` for an action is
/// [`TimeoutError::ACTION`], since the action may or may not have been done (COMMANDS §5);
/// any other error is returned as it is.
fn of_operation(operation: Operation, e: GateError) -> GateError {
    match e {
        GateError::Timeout(mut timeout)
            if timeout.op == TimeoutError::REQUEST && operation.class().is_action() =>
        {
            timeout.op = TimeoutError::ACTION;
            GateError::Timeout(timeout)
        }
        other => other,
    }
}

/// Log `menu` as absent on the device, and why, as `menu_absent`.
fn log_menu_absent(menu: Menu, absence: Absence) {
    tracing::info!(
        event = "menu_absent",
        menu = %menu,
        absence = ?absence,
        "the menu is absent on the device"
    );
}

/// The refusal of `request` made through the call that does not read its operation, logged
/// as `request_refused`.
fn wrong_call(request: &Request) -> GateError {
    let e = PolicyError::WrongCall(request.menu(), request.operation());
    tracing::warn!(event = "request_refused", reason = %e, "request refused, nothing sent");
    GateError::Policy(e)
}

/// Which bound ended a stream (COMMANDS §6). `#[non_exhaustive]`: bounds can arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamEnd {
    /// Its duration, [`StreamLimits::duration`], passed.
    Duration,
    /// It handed over its number of records, [`StreamLimits::records`].
    Records,
    /// Its output passed [`MAX_OUTPUT_BYTES`], counted over the whole stream; the output
    /// past it was dropped, not read.
    Output,
    /// The session's lifetime, [`Timeouts::total`](crate::Timeouts::total), passed.
    SessionLifetime,
    /// The device ended the command.
    DeviceEnded,
    /// The menu is absent, and why: the catalogue holds no entry for it on the device's major
    /// version, and nothing was sent; or the device answered, before any record, with
    /// `bad command name <word>` and `<word>` one of the menu's
    /// [`may_be_absent`](Menu::may_be_absent) words, as a read gives [`Reply::Absent`].
    Absent(Absence),
}

/// A stream the policy allowed, open on the session it borrows: [`next`](Self::next) hands
/// over each record once it is whole — the next record has begun, or the device ended the
/// command —, read by the strict parser, selected and redacted under the policy as a reply's records
/// are; nothing unparsed is handed over. A monitor's record is one frame of the properties
/// form: a field name the frame already holds begins the next. It ends at the first of its bounds
/// ([`StreamEnd`]), and then the crate closes its channel, so the device stops; a record the
/// parser cannot read, or one of the console's error lines, ends it with that error. Standard
/// error the device wrote is judged when the stream ends, by the device or by a bound, and
/// then ends it in place of the bound: an error is never dropped for a clean end.
///
/// [`close`](Self::close) closes it at any record. A stream dropped open leaves its channel
/// to the transport, which closes it before the next command's channel is opened, or at the
/// session's close.
pub struct Stream<'s, T: Transport> {
    session: &'s mut Session<T>,
    /// The stream's authorization; `None` when nothing was sent.
    authorized: Option<Authorized>,
    limits: StreamLimits,
    /// When the stream's duration passes.
    deadline: Instant,
    /// The reader of the stream's form: the list form, or the properties form as frames.
    parser: parse::StreamReader,
    /// Records read, selected and redacted, not yet handed over.
    ready: VecDeque<Record>,
    /// How many records were handed over.
    handed: u32,
    /// The bytes read, standard output and standard error together.
    received: usize,
    /// The bytes read on standard output.
    stdout_len: usize,
    /// What the device wrote on standard error.
    stderr: Vec<u8>,
    /// Standard output while no record has begun: it may be one of the console's error
    /// lines.
    head: Vec<u8>,
    /// The bound that ended the stream.
    end: Option<StreamEnd>,
    /// Whether the stream has ended, by a bound, an error, or with nothing sent.
    done: bool,
}

impl<'s, T: Transport> Stream<'s, T> {
    fn new(
        session: &'s mut Session<T>,
        authorized: Option<Authorized>,
        limits: StreamLimits,
        deadline: Instant,
    ) -> Stream<'s, T> {
        let done = authorized.is_none();
        let frames = authorized
            .as_ref()
            .is_some_and(|a| a.variant.form_for(a.operation) == Form::Frames);
        Stream {
            session,
            authorized,
            limits,
            deadline,
            parser: parse::StreamReader::new(frames),
            ready: VecDeque::new(),
            handed: 0,
            received: 0,
            stdout_len: 0,
            stderr: Vec::new(),
            head: Vec::new(),
            end: None,
            done,
        }
    }

    /// The next record, once it is whole — the next record, or a monitor's next frame, has
    /// begun, or the command has ended, so the newest record of a quiet log waits for the
    /// next one; `Ok(None)` when
    /// the stream has ended, and [`end`](Self::end) says which bound ended it. In order: the
    /// output of another command than the stream's is refused, as
    /// [`PolicyError::OutputOfAnotherCommand`]; output past [`MAX_OUTPUT_BYTES`] over the
    /// whole stream ends it ([`StreamEnd::Output`]), dropped;
    /// output on both standard output and standard error is a [`GateError::Protocol`]; one
    /// of the console's error lines, as the whole output before a record has begun, or on
    /// standard error, ends it as [`StreamEnd::Absent`] with [`Absence::Device`] when it is
    /// `bad command name <word>` with one of the menu's
    /// [`may_be_absent`](Menu::may_be_absent) words, and is a [`GateError::Device`]
    /// otherwise, anything else on standard error a
    /// `Protocol` error that carries no device text; standard error is judged so whenever the
    /// stream ends, when the device ends the command and when a bound ends it, and then ends
    /// the stream in place of the bound; an exit status other than 0 is a `Protocol` error
    /// that names it;
    /// a record the parser cannot read is a `Protocol` error with the whole records read
    /// before it in the same output, selected and redacted, and no shape. An error, or an
    /// error of the transport, ends the stream, closes its channel, and leaves
    /// [`end`](Self::end) `None`; after it, `next` gives `Ok(None)`.
    pub async fn next(&mut self) -> Result<Option<Record>, GateError> {
        loop {
            if let Some(record) = self.ready.pop_front() {
                self.handed += 1;
                if self.handed >= self.limits.records.get() {
                    self.ready.clear();
                    self.stop(StreamEnd::Records).await?;
                }
                return Ok(Some(record));
            }
            if self.done {
                return Ok(None);
            }
            let read = self.session.transport.read_stream(self.deadline).await;
            let result = match read {
                Ok(output) => self.take(output),
                Err(e) => Err(e),
            };
            match result {
                Ok(Some(end)) => self.stop(end).await?,
                Ok(None) => {}
                Err(e) => {
                    self.ready.clear();
                    self.done = true;
                    self.session.transport.close_stream().await;
                    return Err(e);
                }
            }
        }
    }

    /// Which bound ended the stream; `None` while it is open, and after an error.
    pub fn end(&self) -> Option<StreamEnd> {
        self.end
    }

    /// Close the stream, which stops its command on the device: the transport closes its
    /// channel ([`Transport::close_stream`]). It returns no device text and reports nothing:
    /// standard error received and not yet judged, which [`next`](Self::next) ends the stream
    /// with at a bound, is dropped with the stream.
    pub async fn close(mut self) {
        if !self.done {
            self.done = true;
            self.session.transport.close_stream().await;
        }
    }

    /// End the stream by `end`, the first bound to end it, and close its channel. Standard
    /// error received and not yet judged ends it instead ([`judge_stderr`](Self::judge_stderr)):
    /// as [`StreamEnd::Absent`], or with the error, and then [`end`](Self::end) stays `None`.
    async fn stop(&mut self, end: StreamEnd) -> Result<(), GateError> {
        if self.done {
            return Ok(());
        }
        self.done = true;
        self.session.transport.close_stream().await;
        match self.judge_stderr() {
            None => self.end = Some(end),
            Some(Ok(judged)) => self.end = Some(judged),
            Some(Err(e)) => {
                self.ready.clear();
                return Err(e);
            }
        }
        Ok(())
    }

    /// Judge the standard error received and not yet judged, if any, which is then judged:
    /// one of the console's error lines is the end [`StreamEnd::Absent`] when it says the
    /// menu is absent ([`absent_or_error`]) and a device error otherwise; anything else is a
    /// protocol error that carries no device text.
    fn judge_stderr(&mut self) -> Option<Result<StreamEnd, GateError>> {
        if self.stderr.is_empty() {
            return None;
        }
        let stderr = std::mem::take(&mut self.stderr);
        let authorized = self.authorized.as_ref()?;
        let (menu, variant) = (authorized.menu, authorized.variant);
        if let Some(message) = parse::device_message(&stderr) {
            return Some(absent_or_error(variant, menu, message));
        }
        Some(Err(protocol(
            Some(menu),
            "the device wrote on standard error, and not in a form the crate recognises",
            whole(self.received),
        )))
    }

    /// Read `output`, the stream's next: its records go to `ready`. The bound it ends the
    /// stream by, if any.
    fn take(&mut self, output: StreamOutput) -> Result<Option<StreamEnd>, GateError> {
        let Some(authorized) = self.authorized.as_ref() else {
            return Ok(Some(StreamEnd::DeviceEnded));
        };
        let menu = authorized.menu;
        if output.command != authorized.command {
            return Err(GateError::Policy(PolicyError::OutputOfAnotherCommand(menu)));
        }
        let size = output.stdout.len() + output.stderr.len();
        if self.received + size > MAX_OUTPUT_BYTES {
            return Ok(Some(StreamEnd::Output));
        }
        self.received += size;
        if !output.stderr.is_empty() {
            self.stderr.extend_from_slice(&output.stderr);
        }
        if !output.stdout.is_empty() {
            if !self.parser.begun() {
                self.head.extend_from_slice(&output.stdout);
            }
            self.stdout_len += output.stdout.len();
        }
        if self.stdout_len > 0 && !self.stderr.is_empty() {
            return Err(protocol(
                Some(menu),
                "the device wrote on both standard output and standard error",
                whole(self.received),
            ));
        }
        if !output.stdout.is_empty() {
            let pushed = self.parser.push(&output.stdout);
            if let Some(end) = self.hand(pushed)? {
                return Ok(Some(end));
            }
            if self.parser.begun() {
                self.head = Vec::new();
            }
        }
        match output.end {
            StreamOutputEnd::Running => Ok(None),
            StreamOutputEnd::Deadline => Ok(Some(StreamEnd::Duration)),
            StreamOutputEnd::SessionLifetime => Ok(Some(StreamEnd::SessionLifetime)),
            StreamOutputEnd::DeviceEnded { exit_status } => {
                if let Some(judged) = self.judge_stderr() {
                    return judged.map(Some);
                }
                if let Some(status) = exit_status.filter(|&status| status != 0) {
                    return Err(protocol(
                        Some(menu),
                        &format!(
                            "the command ended with exit status {status}, and its output is \
                             not a console error the crate recognises"
                        ),
                        whole(self.received),
                    ));
                }
                let finished = self.parser.finish();
                if let Some(end) = self.hand(finished)? {
                    return Ok(Some(end));
                }
                Ok(Some(StreamEnd::DeviceEnded))
            }
        }
    }

    /// Select and redact `parsed`, the whole records the parser read, into `ready`; or what
    /// its failure is: one of the console's error lines, as the whole output before a record
    /// has begun, is the end [`StreamEnd::Absent`] when it says the menu is absent
    /// ([`absent_or_error`]) and a device error otherwise; anything else is a protocol error.
    fn hand(
        &mut self,
        parsed: Result<Vec<parse::RawRecord>, parse::Failure>,
    ) -> Result<Option<StreamEnd>, GateError> {
        let Some(authorized) = self.authorized.as_ref() else {
            return Ok(None);
        };
        let menu = authorized.menu;
        let (variant, show_secrets, selection) = (
            authorized.variant,
            authorized.show_secrets,
            &authorized.selection,
        );
        match parsed {
            Ok(raw) => {
                self.ready
                    .extend(redact_all(variant, raw, show_secrets, selection));
                Ok(None)
            }
            Err(failure) => {
                if !self.parser.begun()
                    && failure.accepted.is_empty()
                    && let Some(message) = parse::device_message(&self.head)
                {
                    return absent_or_error(variant, menu, message).map(Some);
                }
                Err(GateError::Protocol(ProtocolError {
                    menu: Some(menu),
                    detail: failure.reason.to_string(),
                    records: redact_all(variant, failure.accepted, show_secrets, selection),
                    dropped: Some(Dropped {
                        at: failure.at,
                        len: self.stdout_len.saturating_sub(failure.at),
                    }),
                    shape: None,
                }))
            }
        }
    }
}

/// One of the console's error lines, as a stream's whole output before any record: the end
/// [`StreamEnd::Absent`] with [`Absence::Device`] when it is `bad command name <word>` and
/// `<word>` is exactly one of `variant`'s may-be-absent words, as a read gives
/// [`Reply::Absent`]; a device error for `menu` otherwise.
fn absent_or_error(
    variant: &Variant,
    menu: Menu,
    message: parse::DeviceMessage,
) -> Result<StreamEnd, GateError> {
    let absent = message
        .bad_command
        .as_deref()
        .is_some_and(|word| variant.may_be_absent().contains(&word));
    if absent {
        return Ok(StreamEnd::Absent(Absence::Device));
    }
    Err(device_error(Some(menu), message))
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
/// lines — and, when `action` holds, a confirmation prompt — and an exit status other than 0.
/// `menu` is `None` for the version read; with a menu, the catalogue entry read for it and the
/// form the read parses, a timeout carries the complete records of what had arrived (list form
/// only), selected under `selection` and redacted under `show_secrets`.
fn select<'a>(
    output: &'a Output,
    menu: Option<(Menu, &Variant, Form)>,
    action: bool,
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
    // The crate answers no prompt: an action the device asks to confirm was not done.
    if let Some(message) = action.then(|| parse::prompt(text)).flatten() {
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
    let text = match select(&output, None, false, false, &Selection::default())? {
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

/// The most bytes of a body `fetch` stores in `data` with `output=user`: the device cuts a
/// longer body to this length without an error.
const FETCH_LIMIT: usize = 64512;

/// A request's output for `menu`, read through the parser in the form `form` by `variant`,
/// the catalogue entry read for the device's version and platform, and redacted: a reply, or an
/// error that carries only what the parser accepted. A count is neither selected nor
/// redacted. For an action, `action` holds, and a confirmation prompt is a device error.
fn interpret(
    menu: Menu,
    variant: &Variant,
    form: Form,
    action: bool,
    output: Output,
    show_secrets: bool,
    selection: &Selection,
) -> Result<Reply, GateError> {
    let text = match select(
        &output,
        Some((menu, variant, form)),
        action,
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
        Form::Frames => parse::parse_frames(text),
        Form::Count => parse::parse_count(text),
        Form::Table(table) => parse::parse_table(text, table.columns, table.refreshes),
        Form::Empty => parse::parse_empty(text),
        Form::Fetched => parse::parse_fetched(text),
    };
    match parsed {
        Ok(parsed) => {
            let records = if form == Form::Count {
                parsed.records.into_iter().map(Record::count).collect()
            } else {
                redact_all(variant, parsed.records, show_secrets, selection)
            };
            // The summary is a record of its own, selected and redacted as the rows are.
            let summary = parsed.summary.and_then(|summary| {
                redact_all(variant, vec![summary], show_secrets, selection)
                    .into_iter()
                    .next()
            });
            // The body may be cut when the `data` the reply returns is exactly as long as the
            // most the device stores.
            let body_may_be_cut = form == Form::Fetched
                && records
                    .first()
                    .and_then(|record| record.get("data"))
                    .and_then(Value::as_bytes)
                    .is_some_and(|data| data.len() == FETCH_LIMIT);
            Ok(Reply::Records(Records::new(
                menu,
                records,
                parsed.legend,
                summary,
                body_may_be_cut,
            )))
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
    use super::{Address, Count, Operation, Request, VERSION_COMMAND, read_version};
    use crate::catalogue::Menu;
    use crate::error::{GateError, PolicyError};
    use crate::policy::{Access, Judged, Policy};
    use crate::reply::{Record, Reply};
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

    /// `ping` of `192.0.2.1` on a v7 device, three times, reading `text` as the session
    /// reads it.
    fn ping(text: &str) -> Result<Reply, GateError> {
        ping_output(text.as_bytes().to_vec())
    }

    /// `ping` of `192.0.2.1` on a v7 device, three times, reading `stdout` as the session
    /// reads it.
    fn ping_output(stdout: Vec<u8>) -> Result<Reply, GateError> {
        let policy = Policy::builder(Access::ReadOnly)
            .allow(Menu::Ping)
            .allow_operation(Menu::Ping, Operation::Ping)
            .build()
            .unwrap();
        let request = Request::ping(Address::new("192.0.2.1").unwrap(), Count::new(3).unwrap());
        let authorized = match policy.authorize_on(request, Some(7), None) {
            Ok(Judged::Send(authorized)) => authorized,
            other => panic!("expected a command, got {other:?}"),
        };
        let output = Output::new(
            authorized.command(),
            stdout,
            Vec::new(),
            Some(0),
            OutputEnd::Complete,
        );
        authorized.read(output)
    }

    /// A record's fields as `name=value`, joined by `, `.
    fn as_text(record: &Record) -> String {
        record
            .fields()
            .iter()
            .map(|field| format!("{}={}", field.name(), field.value()))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The example output of every `ping` in MikroTik's manual,
    /// <https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/ping/>,
    /// with documentation addresses in place of the manual's own, each padded so that every
    /// run of text overlaps the same column name as in the manual; everything else as the
    /// manual prints it. Each comes with the rows and the summary it reads as.
    const PING_EXAMPLES: &[(&str, &[&str], &str)] = &[
        (
            concat!(
                "  SEQ HOST                                     SIZE TTL TIME       STATUS\n",
                "    0 192.0.2.1                                  56  60 1ms45us\n",
                "    1 192.0.2.1                                  56  60 1ms89us\n",
                "    2 192.0.2.1                                  56  60 1ms163us\n",
                "    sent=3 received=3 packet-loss=0% min-rtt=1ms45us avg-rtt=1ms99us max-rtt=1ms163us\n",
            ),
            &[
                "SEQ=0, HOST=192.0.2.1, SIZE=56, TTL=60, TIME=1ms45us",
                "SEQ=1, HOST=192.0.2.1, SIZE=56, TTL=60, TIME=1ms89us",
                "SEQ=2, HOST=192.0.2.1, SIZE=56, TTL=60, TIME=1ms163us",
            ],
            "sent=3, received=3, packet-loss=0%, min-rtt=1ms45us, avg-rtt=1ms99us, max-rtt=1ms163us",
        ),
        (
            concat!(
                "  SEQ HOST                                     SIZE TTL TIME       STATUS\n",
                "    0 203.0.113.205                              56  55 1ms582us\n",
                "    1 203.0.113.205                              56  55 1ms450us\n",
                "    2 203.0.113.205                              56  55 1ms513us\n",
                "    sent=3 received=3 packet-loss=0% min-rtt=1ms450us avg-rtt=1ms515us max-rtt=1ms582us\n",
            ),
            &[
                "SEQ=0, HOST=203.0.113.205, SIZE=56, TTL=55, TIME=1ms582us",
                "SEQ=1, HOST=203.0.113.205, SIZE=56, TTL=55, TIME=1ms450us",
                "SEQ=2, HOST=203.0.113.205, SIZE=56, TTL=55, TIME=1ms513us",
            ],
            "sent=3, received=3, packet-loss=0%, min-rtt=1ms450us, avg-rtt=1ms515us, max-rtt=1ms582us",
        ),
        (
            concat!(
                "  SEQ HOST                                     SIZE TTL TIME       STATUS\n",
                "    0 203.0.113.1                                84  64 20ms894us  TTL exceeded\n",
                "    1 203.0.113.1                                84  64 20ms404us  TTL exceeded\n",
                "    sent=2 received=0 packet-loss=100%\n",
            ),
            &[
                "SEQ=0, HOST=203.0.113.1, SIZE=84, TTL=64, TIME=20ms894us, STATUS=TTL exceeded",
                "SEQ=1, HOST=203.0.113.1, SIZE=84, TTL=64, TIME=20ms404us, STATUS=TTL exceeded",
            ],
            "sent=2, received=0, packet-loss=100%",
        ),
        (
            concat!(
                "  SEQ HOST                                     SIZE TTL TIME       STATUS\n",
                "    0 203.0.113.6                               576  63 893us      fragmentation needed and DF set\n",
                "    1                                                              packet too large and cannot be fragmented\n",
                "    sent=2 received=0 packet-loss=100%\n",
            ),
            &[
                "SEQ=0, HOST=203.0.113.6, SIZE=576, TTL=63, TIME=893us, STATUS=fragmentation needed and DF set",
                "SEQ=1, STATUS=packet too large and cannot be fragmented",
            ],
            "sent=2, received=0, packet-loss=100%",
        ),
        (
            concat!(
                "  SEQ HOST                                     SIZE TTL TIME       STATUS\n",
                "    0                                                              packet too large and cannot be fragmented\n",
                "    sent=1 received=0 packet-loss=100%\n",
            ),
            &["SEQ=0, STATUS=packet too large and cannot be fragmented"],
            "sent=1, received=0, packet-loss=100%",
        ),
        (
            concat!(
                "  SEQ HOST                                     SIZE TTL TIME       STATUS\n",
                "    0 198.51.100.10                            1400  62 1ms347us\n",
                "    1 198.51.100.10                            1400  62 1ms41us\n",
                "    sent=2 received=2 packet-loss=0% min-rtt=1ms41us avg-rtt=1ms194us max-rtt=1ms347us\n",
            ),
            &[
                "SEQ=0, HOST=198.51.100.10, SIZE=1400, TTL=62, TIME=1ms347us",
                "SEQ=1, HOST=198.51.100.10, SIZE=1400, TTL=62, TIME=1ms41us",
            ],
            "sent=2, received=2, packet-loss=0%, min-rtt=1ms41us, avg-rtt=1ms194us, max-rtt=1ms347us",
        ),
        (
            concat!(
                "  SEQ HOST                                     SIZE TTL TIME       STATUS\n",
                "    0 192.0.2.20                                                   timeout\n",
                "    1 192.0.2.20                                                   timeout\n",
                "    sent=2 received=0 packet-loss=100%\n",
            ),
            &[
                "SEQ=0, HOST=192.0.2.20, STATUS=timeout",
                "SEQ=1, HOST=192.0.2.20, STATUS=timeout",
            ],
            "sent=2, received=0, packet-loss=100%",
        ),
        (
            concat!(
                "  SEQ HOST                                     SIZE TTL TIME       STATUS\n",
                "    0 00:00:5E:00:53:5B                                 386us\n",
                "    1 00:00:5E:00:53:5B                                 346us\n",
                "    sent=2 received=2 packet-loss=0% min-rtt=346us avg-rtt=366us max-rtt=386us\n",
            ),
            &[
                "SEQ=0, HOST=00:00:5E:00:53:5B, TIME=386us",
                "SEQ=1, HOST=00:00:5E:00:53:5B, TIME=346us",
            ],
            "sent=2, received=2, packet-loss=0%, min-rtt=346us, avg-rtt=366us, max-rtt=386us",
        ),
        (
            concat!(
                "  SEQ HOST                                     SIZE TTL TIME       STATUS\n",
                "    0 2001:db8::2                                       622us\n",
                "    1 2001:db8::2                                       581us\n",
                "    sent=2 received=2 packet-loss=0% min-rtt=581us avg-rtt=601us max-rtt=622us\n",
            ),
            &[
                "SEQ=0, HOST=2001:db8::2, TIME=622us",
                "SEQ=1, HOST=2001:db8::2, TIME=581us",
            ],
            "sent=2, received=2, packet-loss=0%, min-rtt=581us, avg-rtt=601us, max-rtt=622us",
        ),
        (
            concat!(
                "  SEQ HOST                                     SIZE TTL TIME       STATUS\n",
                "    0 2001:db8::3                                56  64 395us      echo reply\n",
                "    0 2001:db8::2                                56  64 1ms87us    echo reply\n",
                "    sent=1 received=2 packet-loss=-100% min-rtt=395us avg-rtt=741us max-rtt=1ms87us\n",
            ),
            &[
                "SEQ=0, HOST=2001:db8::3, SIZE=56, TTL=64, TIME=395us, STATUS=echo reply",
                "SEQ=0, HOST=2001:db8::2, SIZE=56, TTL=64, TIME=1ms87us, STATUS=echo reply",
            ],
            "sent=1, received=2, packet-loss=-100%, min-rtt=395us, avg-rtt=741us, max-rtt=1ms87us",
        ),
        (
            concat!(
                "  SEQ HOST                                     SIZE TTL TIME       STATUS\n",
                "    0 00:00:5E:00:53:5B                          70     775us\n",
                "    1 00:00:5E:00:53:5B                          70     579us\n",
                "    sent=2 received=2 packet-loss=0% min-rtt=579us avg-rtt=677us max-rtt=775us\n",
            ),
            &[
                "SEQ=0, HOST=00:00:5E:00:53:5B, SIZE=70, TIME=775us",
                "SEQ=1, HOST=00:00:5E:00:53:5B, SIZE=70, TIME=579us",
            ],
            "sent=2, received=2, packet-loss=0%, min-rtt=579us, avg-rtt=677us, max-rtt=775us",
        ),
    ];

    /// FROM THE MANUAL: each `ping` example reads in the table form, one record per row,
    /// each field named by the header and placed by the column name it overlaps, and the
    /// summary as a record of its own.
    #[test]
    fn the_manual_ping_examples_read_as_rows_and_a_summary() {
        for (text, rows, summary) in PING_EXAMPLES {
            let reply = ping(text).unwrap_or_else(|e| panic!("{text}: {e:?}"));
            let records = reply.records().expect("records, not absent");
            let read: Vec<String> = records.records().iter().map(as_text).collect();
            assert_eq!(read, *rows, "{text}");
            assert_eq!(records.summary().map(as_text).as_deref(), Some(*summary));
            assert!(records.unknown_fields().is_empty(), "{text}");
        }
    }

    /// CONSTRUCTED from the manual's first `ping` example: a second header line, and a run of
    /// text that overlaps two column names, are `Protocol` errors.
    #[test]
    fn a_ping_table_in_another_form_fails() {
        let header = "  SEQ HOST                                     SIZE TTL TIME       STATUS\n";
        let row = "    0 192.0.2.1                                  56  60 1ms45us\n";
        let summary = "    sent=1 received=1 packet-loss=0%\n";
        for (text, detail) in [
            (
                format!("{header}{row}{header}{summary}"),
                "a second header line in a table",
            ),
            (
                format!(
                    "{header}    0x192.0.2.1                                56  60 1ms45us\n{summary}"
                ),
                "a run of text in a row overlaps more than one column's name",
            ),
        ] {
            match ping(&text) {
                Err(GateError::Protocol(e)) => assert_eq!(e.detail, detail, "{text:?}"),
                other => panic!("{text:?}: expected a Protocol error, got {other:?}"),
            }
        }
    }

    /// xorshift64, so every run makes the same corruptions, as `tests/corrupted_input.rs`
    /// makes them.
    struct Rng(u64);

    impl Rng {
        /// A number below `n`.
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n.max(1) as u64) as usize
        }

        /// `input`, which is not empty, with one corruption, the `n`th kind of four: a byte
        /// flipped, the output cut, a control byte inserted, a line duplicated in place.
        fn corrupt(&mut self, input: &[u8], n: usize) -> Vec<u8> {
            let mut out = input.to_vec();
            let at = self.below(input.len());
            match n % 4 {
                0 => out[at] ^= 1 + self.below(255) as u8,
                1 => out.truncate(at),
                2 => {
                    let byte = match self.below(33) {
                        32 => 0x7f,
                        b => b as u8,
                    };
                    out.insert(at, byte);
                }
                _ => {
                    let start = input[..at]
                        .iter()
                        .rposition(|b| *b == b'\n')
                        .map_or(0, |i| i + 1);
                    let end = input[at..]
                        .iter()
                        .position(|b| *b == b'\n')
                        .map_or(input.len(), |i| at + i + 1);
                    out.splice(end..end, input[start..end].iter().copied());
                }
            }
            out
        }
    }

    /// The seed the generator starts from.
    const SEED: u64 = 0x6d69_6b72_6f74_696b;
    /// Corrupted outputs read per sample.
    const ITERATIONS: usize = 100;
    /// The longest one long output may take to read.
    const SLOW: std::time::Duration = std::time::Duration::from_secs(5);
    /// The length of a long output: 1 MiB.
    const LONG: usize = 1 << 20;

    /// CONSTRUCTED: three records of `/log print detail follow without-paging`, in the list
    /// form, each with a blank line after it; `Kestrel` is the device's own word.
    const LOG: &str = " 0 time=10:00:00 topics=system,info message=\"user Kestrel logged in\"\r\n\r\n \
                       1 time=10:00:01 topics=system,info message=\"user Kestrel logged out\"\r\n\r\n \
                       2 time=10:00:02 topics=system,info message=\"user Kestrel logged in\"\r\n\r\n";

    /// CONSTRUCTED: three frames of `/interface lte monitor "lte1"`, in the properties form,
    /// each beginning with `status`; `Kestrel` is the device's own word.
    const MONITOR: &str = "    status: connected\r\n  operator: Kestrel\r\n      rssi: -70dBm\r\n    \
                           status: connected\r\n  operator: Kestrel\r\n      rssi: -71dBm\r\n    \
                           status: connected\r\n  operator: Kestrel\r\n      rssi: -72dBm\r\n";

    /// What the stream reader hands over: every record, those a failure carries included, and
    /// the failure's reason and offset, if it failed.
    type Streamed = (Vec<crate::parse::RawRecord>, Option<(&'static str, usize)>);

    /// `output` read by the stream reader of the list form, in pieces of `piece(rng)` bytes,
    /// then ended as the device ends the command.
    fn stream_read(output: &[u8], rng: &mut Rng, piece: fn(&mut Rng) -> usize) -> Streamed {
        reader_read(false, output, rng, piece)
    }

    /// `output` read by the stream reader of the properties form as frames, as
    /// [`stream_read`] reads the list form.
    fn frames_read(output: &[u8], rng: &mut Rng, piece: fn(&mut Rng) -> usize) -> Streamed {
        reader_read(true, output, rng, piece)
    }

    /// `output` read by the stream reader of the properties form as frames when `frames`
    /// holds, of the list form otherwise, in pieces of `piece(rng)` bytes, then ended as the
    /// device ends the command.
    fn reader_read(
        frames: bool,
        output: &[u8],
        rng: &mut Rng,
        piece: fn(&mut Rng) -> usize,
    ) -> Streamed {
        let mut stream = crate::parse::StreamReader::new(frames);
        let mut records = Vec::new();
        let mut rest = output;
        while !rest.is_empty() {
            let (now, later) = rest.split_at(piece(rng).min(rest.len()));
            match stream.push(now) {
                Ok(whole) => records.extend(whole),
                Err(failure) => {
                    records.extend(failure.accepted);
                    return (records, Some((failure.reason, failure.at)));
                }
            }
            rest = later;
        }
        match stream.finish() {
            Ok(whole) => {
                records.extend(whole);
                (records, None)
            }
            Err(failure) => {
                records.extend(failure.accepted);
                (records, Some((failure.reason, failure.at)))
            }
        }
    }

    /// The table form (`ping`) and the stream reader, which only the crate reaches: each
    /// corrupted sample, as `tests/corrupted_input.rs` corrupts one, reads as records or an
    /// error, never a panic, and an error's text holds none of the sample's own words. The
    /// stream reader is handed the output in pieces of 1 to 64 bytes.
    #[test]
    fn a_corrupted_table_or_stream_is_records_or_an_error_never_a_panic() {
        let table = PING_EXAMPLES[0].0.as_bytes();
        let mut rng = Rng(SEED);
        for n in 0..ITERATIONS {
            let output = rng.corrupt(table, n);
            if let Err(e) = ping_output(output) {
                let text = e.to_string();
                for word in ["192.0.2.1", "1ms45us", "1ms163us"] {
                    assert!(!text.contains(word), "corruption {n}: {word} in {text}");
                }
            }
        }
        for (sample, frames) in [(LOG, false), (MONITOR, true)] {
            let mut rng = Rng(SEED);
            assert_eq!(
                reader_read(frames, sample.as_bytes(), &mut rng, |_| 16).1,
                None
            );
            for n in 0..ITERATIONS {
                let output = rng.corrupt(sample.as_bytes(), n);
                let read = reader_read(frames, &output, &mut rng, |rng| 1 + rng.below(64));
                if let (_, Some((reason, _))) = read {
                    assert!(!reason.contains("Kestrel"), "corruption {n}: {reason}");
                }
            }
        }
    }

    /// The stream reader of the properties form as frames hands over each frame as one
    /// record: three frames of a monitor, in pieces of 1 to 8 bytes, are three records, the
    /// last handed over when the device ends the command.
    #[test]
    fn three_frames_in_small_pieces_are_three_records() {
        let (records, failed) =
            frames_read(MONITOR.as_bytes(), &mut Rng(SEED), |rng| 1 + rng.below(8));
        assert_eq!(failed, None);
        let rssi: Vec<&[u8]> = records
            .iter()
            .map(|record| {
                assert_eq!(record.fields.len(), 3, "{record:?}");
                record.fields[2].1.as_slice()
            })
            .collect();
        assert_eq!(rssi, [&b"-70dBm"[..], b"-71dBm", b"-72dBm"]);
    }

    /// One long output of a pathological shape, about 1 MiB, reads within a generous time:
    /// many short rows of a table; and, handed to the stream reader in pieces of 4 KiB, one
    /// quoted value of the whole length, many short records, and one value cut over many
    /// lines.
    #[test]
    fn a_long_table_or_stream_reads_in_linear_time() {
        let mut rows = PING_EXAMPLES[0]
            .0
            .lines()
            .next()
            .map(|header| format!("{header}\n"))
            .unwrap()
            .into_bytes();
        for n in 0.. {
            if rows.len() >= LONG {
                break;
            }
            rows.extend_from_slice(
                format!("{n:>5} 192.0.2.1                                  56  60 1ms45us\n")
                    .as_bytes(),
            );
        }
        let len = rows.len();
        let start = std::time::Instant::now();
        let replied = ping_output(rows).is_ok();
        let took = start.elapsed();
        eprintln!("table, many short rows: {len} bytes in {took:?}, replied: {replied}");
        assert!(took < SLOW, "table: {len} bytes took {took:?}");

        let mut huge_value = b" 0 message=\"".to_vec();
        huge_value.extend(std::iter::repeat_n(b'x', LONG));
        huge_value.extend_from_slice(b"\"\r\n");
        let mut short_records = Vec::new();
        for n in 0.. {
            if short_records.len() >= LONG {
                break;
            }
            short_records.extend_from_slice(format!("{n:>6} time=1 topics=a\r\n").as_bytes());
        }
        let piece = "x".repeat(70);
        let mut continued = format!(" 0 message=\"{piece}\r\n").into_bytes();
        while continued.len() < LONG {
            continued.extend_from_slice(format!("          {piece}\r\n").as_bytes());
        }
        continued.extend_from_slice(b"          x\"\r\n");
        for (name, output) in [
            ("one huge quoted value", huge_value),
            ("many short records", short_records),
            ("one value cut over many lines", continued),
        ] {
            let start = std::time::Instant::now();
            let (_, failed) = stream_read(&output, &mut Rng(SEED), |_| 4096);
            let took = start.elapsed();
            eprintln!(
                "stream, {name}: {} bytes in {took:?}, failed: {failed:?}",
                output.len()
            );
            assert!(
                took < SLOW,
                "stream, {name}: {} bytes took {took:?}",
                output.len()
            );
        }
    }

    /// The stream reader hands over the same records and the same failure, at the same
    /// offset, whether the output comes in one piece or a byte at a time: for each corrupted
    /// sample of the log.
    #[test]
    fn the_stream_reader_hands_over_the_same_in_any_pieces() {
        let mut rng = Rng(SEED);
        for n in 0..ITERATIONS {
            let output = rng.corrupt(LOG.as_bytes(), n);
            let whole = stream_read(&output, &mut rng, |_| usize::MAX);
            let bytes = stream_read(&output, &mut rng, |_| 1);
            assert_eq!(whole, bytes, "corruption {n}");
        }
    }

    /// A quoted value of 1 MiB handed to the stream reader in pieces of 64 bytes reads within
    /// five times what it takes in one piece: each byte is looked at a bounded number of
    /// times, however the output is cut. The best of three runs of each is compared.
    #[test]
    fn a_value_in_small_pieces_reads_about_as_fast_as_in_one() {
        let mut value = b" 0 message=\"".to_vec();
        value.extend(std::iter::repeat_n(b'x', LONG));
        value.extend_from_slice(b"\"\r\n");
        let best = |piece: fn(&mut Rng) -> usize| {
            (0..3)
                .map(|_| {
                    let start = std::time::Instant::now();
                    let (records, failed) = stream_read(&value, &mut Rng(SEED), piece);
                    assert!(records.len() == 1 && failed.is_none());
                    start.elapsed()
                })
                .min()
                .unwrap()
        };
        let whole = best(|_| usize::MAX);
        let small = best(|_| 64);
        eprintln!("stream, 1 MiB value: in one piece {whole:?}, in 64-byte pieces {small:?}");
        assert!(
            small < whole * 5,
            "{small:?} against {whole:?} in one piece"
        );
    }

    /// The same for the stream reader of the properties form as frames: a value of 1 MiB,
    /// then about 1 MiB of short frames, each in pieces of 64 bytes, read within five times
    /// what each takes in one piece. The best of three runs of each is compared.
    #[test]
    fn a_frame_stream_in_small_pieces_reads_about_as_fast_as_in_one() {
        let mut value = b"status: ".to_vec();
        value.extend(std::iter::repeat_n(b'x', LONG));
        value.extend_from_slice(b"\r\n");
        let frame: &[u8] = b"status: connected\r\nrssi: -70dBm\r\n";
        let frames = frame.repeat(LONG.div_ceil(frame.len()));
        let short = frames.len() / frame.len();
        for (name, output, count) in [("1 MiB value", value, 1), ("short frames", frames, short)] {
            let best = |piece: fn(&mut Rng) -> usize| {
                (0..3)
                    .map(|_| {
                        let start = std::time::Instant::now();
                        let (records, failed) = frames_read(&output, &mut Rng(SEED), piece);
                        assert!(records.len() == count && failed.is_none(), "{name}");
                        start.elapsed()
                    })
                    .min()
                    .unwrap()
            };
            let whole = best(|_| usize::MAX);
            let small = best(|_| 64);
            eprintln!("frames, {name}: in one piece {whole:?}, in 64-byte pieces {small:?}");
            assert!(
                small < whole * 5,
                "{name}: {small:?} against {whole:?} in one piece"
            );
        }
    }
}

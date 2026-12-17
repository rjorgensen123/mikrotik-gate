// SPDX-License-Identifier: MIT OR Apache-2.0
//! The policy: which menus a session may read, and in which it may see secrets.
//!
//! The consumer builds it in its own source, from typed catalogue values, and hands it
//! to the session when it opens it. It is fixed for the life of the session.
//!
//! - **An access level.** [`Access::ReadOnly`] covers configuration, status and
//!   diagnostics. [`Access::ReadWrite`] is the writing level: it covers actions as well —
//!   an operation of [`Class::ChangesState`] or [`Class::TakesDeviceAway`] —, and it leads to
//!   [`Session::write`](crate::Session::write), which answers that writing is not
//!   implemented yet. Reads under it are as under read-only; never a silent downgrade to
//!   read-only.
//! - **Default-deny.** Under a filter — a policy built with [`Policy::builder`] — a menu
//!   is readable only if the filter names it ([`PolicyBuilder::allow`]) or a branch it
//!   lies in ([`PolicyBuilder::allow_branch`]). [`Policy::deny_all`] reads nothing.
//! - **The floor is absolute for every filter.** A filter that names a floor menu, or an
//!   operation under the floor ([`Operation::is_floor`]), fails to build, and a branch never
//!   covers a floor menu.
//! - **One deliberate way out.** [`Policy::all_free`], the open policy, allows every
//!   catalogued menu, the floor menus included, and redacts no field. A consumer has it
//!   only by naming it.
//! - **Secrets per single menu.** [`PolicyBuilder::show_secrets`] names one menu, which
//!   the policy must also allow; never a branch, never globally.
//! - **Operations per menu.** Allowing a menu allows listing it, where the menu has listing.
//!   Any other operation the catalogue gives the menu — statistics for `/interface` and
//!   `/interface/ethernet`, monitoring once for `/interface/ethernet`, `/interface`,
//!   `/interface/bonding`, and the Wi-Fi, wireless, LTE, PPP client and tunnel menus that have a
//!   monitor, counting for `/ip/route`, `/ipv6/route` and `/ip/firewall/connection`, the
//!   diagnostics, each on its command — `ping` for [`Menu::Ping`], `traceroute`, `torch`,
//!   `ip-scan`, `mac-scan`, `bandwidth-test` and `fetch` for their `/tool` commands, `wol` for
//!   [`Menu::ToolWol`] —, the actions — `reset-counters` for `/interface`, `cable-test` for
//!   `/interface/ethernet`, `disconnect` for `/ppp/active`, `check-for-updates` for
//!   `/system/package/update`, `renew` for `/ip/dhcp-client`, `reboot` for
//!   [`Menu::SystemReboot`] —, the streams — `follow` for `/log`, monitoring without `once`
//!   for the menus monitored once but `/interface/bonding` — is allowed by name,
//!   for one menu the filter also allows ([`PolicyBuilder::allow_operation`]), and an action
//!   only at the writing level; a branch allows listing, nothing more. The open policy allows
//!   every operation the catalogue gives; at read-only it refuses an action for its level.
//! - **Selections per single allowed menu.** [`PolicyBuilder::select_fields`] names the
//!   fields a filter reads from a menu, and [`PolicyBuilder::select_records`] the records it
//!   keeps, by an ordinary field (SPEC §6.9). The crate does both on records it has
//!   parsed, a table's rows and its summary among them: nothing goes on the command line.
//!   A count is of every record the device holds, so no selection applies to it, and a
//!   filter that selects records in a menu cannot also allow counting it. The open policy
//!   has none.
//! - **Named filters.** [`Policy::named`] starts a filter from a group at a time —
//!   [`Named::Configuration`], listing every allowable menu, [`Named::Status`], that and
//!   every status operation the catalogue gives an allowable menu, [`Named::Diagnostics`],
//!   that and every diagnostic operation, each read-only, [`Named::Actions`], that and
//!   every action that changes state, and [`Named::Writing`], the same, which leads to the
//!   write call, each at the writing level; none holds a stream, rebooting or an operation
//!   under the floor. It is
//!   filled from the catalogue when it is called, is narrowed or extended like any builder,
//!   and is a filter: the floor, redaction and every rule of a filter hold under it.
//! - **It answers for itself.** It can be read back, and [`Policy::describe`] writes it
//!   out in plain text, the named filter it started from, the floor menus its branches do
//!   not cover, its operations and its selections included.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use crate::catalogue::{Branch, Menu, NoVariant, Platform, Variants};
use crate::error::PolicyError;
use crate::parse::RawRecord;
use crate::reply::Absence;
use crate::session::{Authorized, Class, Operation, Request};
use crate::transport::Command;
use crate::wire::printable;

/// The name a field selection gives a record's comment, which is not one of its fields.
const COMMENT: &str = "comment";

/// What a filter selects in one menu: the fields it reads, and the conditions a record
/// meets to be kept, each a field, the values it may equal, and whether the field is a list
/// the catalogue marks, whose items are compared one by one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Selection {
    fields: Option<BTreeSet<&'static str>>,
    records: Vec<(&'static str, Vec<String>, bool)>,
}

impl Selection {
    /// The records of `raw` that meet every record condition, in their order, each with
    /// only the selected fields — and its comment only when the selection names it. The
    /// flags are kept. Without a field selection every field is kept. A condition on a list
    /// field holds when one comma-separated item of the value equals a selected value; on
    /// any other field, when the whole value does.
    pub(crate) fn apply(&self, raw: Vec<RawRecord>) -> Vec<RawRecord> {
        raw.into_iter()
            .filter(|record| {
                self.records.iter().all(|(field, values, list)| {
                    record
                        .fields
                        .iter()
                        .find(|(name, _)| name == field)
                        .is_some_and(|(_, value)| {
                            values.iter().any(|v| {
                                if *list {
                                    value.split(|b| *b == b',').any(|item| item == v.as_bytes())
                                } else {
                                    v.as_bytes() == value.as_slice()
                                }
                            })
                        })
                })
            })
            .map(|mut record| {
                if let Some(names) = &self.fields {
                    record
                        .fields
                        .retain(|(name, _)| names.contains(name.as_str()));
                    if !names.contains(COMMENT) {
                        record.comment = None;
                    }
                }
                record
            })
            .collect()
    }
}

/// What the policy and the catalogue say about a request on one device, when the policy
/// allows it.
#[derive(Debug)]
pub(crate) enum Judged {
    /// Send the authorized command.
    Send(Authorized),
    /// Send nothing: the catalogue holds no entry for the menu on the device's major
    /// version, and this is why the menu is absent.
    Absent(Menu, Absence),
}

/// The access level a policy carries. `#[non_exhaustive]`: levels can arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Access {
    /// Read configuration, status and diagnostics.
    ReadOnly,
    /// The writing level. It covers actions as well, and it leads to
    /// [`Session::write`](crate::Session::write), which answers that writing is not
    /// implemented yet. Reads under it are as under [`Access::ReadOnly`].
    ReadWrite,
}

impl fmt::Display for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Access::ReadOnly => "read-only",
            Access::ReadWrite => "read-write",
        })
    }
}

/// A named filter (COMMANDS §7): a group at a time, started with [`Policy::named`].
/// `#[non_exhaustive]`: named filters arrive with their groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Named {
    /// Listing every catalogued menu that is not under the floor and has listing.
    Configuration,
    /// Configuration, and every status operation the catalogue gives a menu that is not
    /// under the floor, a menu without listing included. Never a stream
    /// ([`Operation::Follow`], [`Operation::MonitorFollow`],
    /// [`Operation::MonitorTrafficFollow`]).
    Status,
    /// Status, and every diagnostic operation the catalogue gives a menu that is not under
    /// the floor: `ping` on [`Menu::Ping`], `traceroute` on [`Menu::ToolTraceroute`], `torch`
    /// on [`Menu::ToolTorch`], `ip-scan` on [`Menu::ToolIpScan`], `mac-scan` on
    /// [`Menu::ToolMacScan`], `bandwidth-test` on [`Menu::ToolBandwidthTest`], `fetch` on
    /// [`Menu::ToolFetch`], `wol` on [`Menu::ToolWol`].
    Diagnostics,
    /// Diagnostics, and every action that changes state ([`Class::ChangesState`]) the
    /// catalogue gives a menu that is not under the floor: `reset-counters` on
    /// [`Menu::Interface`], `cable-test` on [`Menu::InterfaceEthernet`], `disconnect` on
    /// [`Menu::PppActive`], `check-for-updates` on [`Menu::SystemPackageUpdate`], `renew` on
    /// [`Menu::IpDhcpClient`]; at the writing level, [`Access::ReadWrite`]. Never an action
    /// that takes the device away ([`Class::TakesDeviceAway`]) — rebooting among them — and
    /// never an operation under the floor.
    Actions,
    /// The same as [`Named::Actions`], at the writing level, which leads to the write call,
    /// [`Session::write`](crate::Session::write).
    Writing,
}

impl fmt::Display for Named {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Named::Configuration => "configuration",
            Named::Status => "status",
            Named::Diagnostics => "diagnostics",
            Named::Actions => "actions",
            Named::Writing => "writing",
        })
    }
}

/// What the policy says about one request, before anything is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Decision {
    /// The request may be sent. `show_secrets` says whether the reply's secret fields
    /// are returned as the device wrote them.
    Send {
        /// Whether the policy shows secrets for the menu.
        show_secrets: bool,
    },
    /// The menu is under the floor: refused under every filter.
    RefusedByFloor,
    /// The policy does not allow the menu.
    NotAllowed,
}

/// A policy: a filter, built with [`Policy::builder`] or [`Policy::deny_all`], or the
/// open policy, [`Policy::all_free`]. Every value of this type has passed the rules of
/// the constructor it came from: there is no other way to make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    access: Access,
    open: bool,
    /// The named filter the policy was started from, if any.
    named: Option<Named>,
    menus: BTreeSet<Menu>,
    branches: BTreeSet<Branch>,
    secrets: BTreeSet<Menu>,
    selections: BTreeMap<Menu, Selection>,
    /// The operations beyond listing the policy allows per menu, in catalogue order.
    operations: BTreeMap<Menu, Vec<Operation>>,
}

/// Builds a [`Policy`]. The rules are checked in [`build`](Self::build), all of them,
/// before any connection.
#[derive(Debug, Clone)]
#[must_use = "a builder does nothing until build() is called"]
pub struct PolicyBuilder {
    access: Access,
    named: Option<Named>,
    menus: Vec<Menu>,
    branches: Vec<Branch>,
    secrets: Vec<Menu>,
    field_selections: Vec<(Menu, Vec<&'static str>)>,
    record_selections: Vec<(Menu, &'static str, Vec<String>)>,
    operations: Vec<(Menu, Operation)>,
}

impl Policy {
    /// A builder for a policy with the access level `access`.
    pub fn builder(access: Access) -> PolicyBuilder {
        PolicyBuilder {
            access,
            named: None,
            menus: Vec::new(),
            branches: Vec::new(),
            secrets: Vec::new(),
            field_selections: Vec::new(),
            record_selections: Vec::new(),
            operations: Vec::new(),
        }
    }

    /// A builder for the named filter `named`, at [`Access::ReadOnly`] — at
    /// [`Access::ReadWrite`] for [`Named::Actions`] and [`Named::Writing`] —, filled from the
    /// catalogue when it is called, so it grows with the catalogue:
    ///
    /// - [`Named::Configuration`] allows, as [`PolicyBuilder::allow`] does, every catalogued
    ///   menu that is not under the floor and has listing.
    /// - [`Named::Status`] allows the same menus, and every other menu that is not under the
    ///   floor and has a status operation — `/ip/firewall/connection`, which is counted
    ///   only —, and on each, as [`PolicyBuilder::allow_operation`] does, every status
    ///   operation the catalogue gives it: every operation beyond listing of
    ///   [`Class::Reads`] but a stream. With it, a record selection in a menu it allows
    ///   counting fails to build ([`PolicyError::CountUnderRecordSelection`]).
    /// - [`Named::Diagnostics`] allows what [`Named::Status`] allows, and every other menu
    ///   that is not under the floor and has a diagnostic operation — [`Menu::Ping`],
    ///   [`Menu::ToolTraceroute`], [`Menu::ToolTorch`], [`Menu::ToolIpScan`],
    ///   [`Menu::ToolMacScan`], [`Menu::ToolBandwidthTest`], [`Menu::ToolFetch`],
    ///   [`Menu::ToolWol`] —, with every diagnostic operation the catalogue gives it, of
    ///   [`Class::SendsTraffic`]: [`Operation::Ping`], [`Operation::Traceroute`],
    ///   [`Operation::Torch`], [`Operation::IpScan`], [`Operation::MacScan`],
    ///   [`Operation::BandwidthTest`], [`Operation::Fetch`], [`Operation::Wol`].
    /// - [`Named::Actions`] allows what [`Named::Diagnostics`] allows, and every operation of
    ///   [`Class::ChangesState`] the catalogue gives a menu that is not under the floor:
    ///   [`Operation::ResetCounters`] on [`Menu::Interface`], [`Operation::CableTest`] on
    ///   [`Menu::InterfaceEthernet`], [`Operation::Disconnect`] on [`Menu::PppActive`],
    ///   [`Operation::CheckForUpdates`] on [`Menu::SystemPackageUpdate`] and
    ///   [`Operation::Renew`] on [`Menu::IpDhcpClient`]. It never allows an operation of
    ///   [`Class::TakesDeviceAway`]: not [`Operation::Reboot`], which a filter allows only by
    ///   naming it, and no operation under the floor.
    /// - [`Named::Writing`] allows what [`Named::Actions`] allows, at the writing level, which
    ///   leads to the write call, [`Session::write`](crate::Session::write).
    ///
    /// No named filter allows a stream — [`Operation::Follow`], [`Operation::MonitorFollow`],
    /// [`Operation::MonitorTrafficFollow`]: a filter allows it by naming it, and the open
    /// policy allows it.
    ///
    /// The consumer narrows what it returns with selections
    /// ([`select_fields`](PolicyBuilder::select_fields),
    /// [`select_records`](PolicyBuilder::select_records)) or extends it with entries
    /// ([`allow`](PolicyBuilder::allow), [`allow_operation`](PolicyBuilder::allow_operation)
    /// and the others of the builder). A consumer that wants fewer menus or operations names
    /// them one by one with [`Policy::builder`]. It is a filter: the
    /// floor, redaction and every rule [`build`](PolicyBuilder::build) checks hold as for any
    /// filter. The policy it builds remembers the named filter
    /// ([`named_filter`](Self::named_filter)).
    ///
    /// ```
    /// use mikrotik_gate::{Menu, Named, Operation, Policy};
    ///
    /// let policy = Policy::named(Named::Status).build().expect("a named filter builds");
    /// assert_eq!(policy.named_filter(), Some(Named::Status));
    /// assert!(policy.operations(Menu::Interface).contains(&Operation::Stats));
    /// assert!(!policy.allows(Menu::User));
    /// ```
    pub fn named(named: Named) -> PolicyBuilder {
        let (classes, access): (&[Class], Access) = match named {
            Named::Configuration => (&[], Access::ReadOnly),
            Named::Status => (&[Class::Reads], Access::ReadOnly),
            Named::Diagnostics => (&[Class::Reads, Class::SendsTraffic], Access::ReadOnly),
            Named::Actions | Named::Writing => (
                &[Class::Reads, Class::SendsTraffic, Class::ChangesState],
                Access::ReadWrite,
            ),
        };
        let mut builder = Policy::builder(access);
        builder.named = Some(named);
        for menu in Menu::ALL.iter().copied().filter(|m| !m.is_floor()) {
            let beyond: Vec<Operation> = menu
                .operations()
                .into_iter()
                .filter(|op| {
                    *op != Operation::List && !op.is_stream() && classes.contains(&op.class())
                })
                .collect();
            if !menu.gives(Operation::List) && beyond.is_empty() {
                continue;
            }
            builder = builder.allow(menu);
            for operation in beyond {
                builder = builder.allow_operation(menu, operation);
            }
        }
        builder
    }

    /// The empty policy: read-only, and it allows nothing. A session opened with it
    /// sends nothing beyond the fixed version read at open.
    pub fn deny_all() -> Policy {
        Policy {
            access: Access::ReadOnly,
            open: false,
            named: None,
            menus: BTreeSet::new(),
            branches: BTreeSet::new(),
            secrets: BTreeSet::new(),
            selections: BTreeMap::new(),
            operations: BTreeMap::new(),
        }
    }

    /// The open policy: the one deliberate way out of the filters. It allows every
    /// catalogued menu, the floor menus included, and redacts no field. It is for a
    /// consumer that needs everything and chooses it on purpose.
    ///
    /// What is not the policy's holds under it as under every filter: the access level,
    /// the typed request, the strict parser, the bound on output, a read taking only the
    /// output of its own command, and the masking of device text in errors and in the
    /// device's error stream. It reads back and describes itself as open
    /// ([`is_all_free`](Self::is_all_free), [`describe`](Self::describe)).
    ///
    /// It builds at [`Access::ReadOnly`] and at [`Access::ReadWrite`]. At read-only it
    /// refuses an action for its level, [`PolicyError::RefusedForLevel`] with the
    /// operation; at the writing level it sends it, and it leads to
    /// [`Session::write`](crate::Session::write), which answers that writing is not
    /// implemented yet; its reads are as at read-only.
    ///
    /// ```
    /// use mikrotik_gate::{Access, Menu, Policy};
    ///
    /// // The open policy reads every menu that has a read, and redacts nothing. Choose it on purpose.
    /// let policy = Policy::all_free(Access::ReadOnly).expect("read-only");
    /// assert!(policy.is_all_free() && policy.allows(Menu::User));
    /// assert!(Policy::all_free(Access::ReadWrite).is_ok());
    /// ```
    pub fn all_free(access: Access) -> Result<Policy, PolicyError> {
        Ok(Policy {
            access,
            open: true,
            named: None,
            menus: BTreeSet::new(),
            branches: BTreeSet::new(),
            secrets: BTreeSet::new(),
            selections: BTreeMap::new(),
            operations: BTreeMap::new(),
        })
    }

    /// The access level.
    pub fn access(&self) -> Access {
        self.access
    }

    /// Whether the policy is the open policy, [`Policy::all_free`].
    pub fn is_all_free(&self) -> bool {
        self.open
    }

    /// The named filter the policy was started from ([`Policy::named`]); `None` for a
    /// policy from [`Policy::builder`], [`Policy::deny_all`] or [`Policy::all_free`].
    pub fn named_filter(&self) -> Option<Named> {
        self.named
    }

    /// The menus the policy names one by one, in catalogue order.
    pub fn menus(&self) -> Vec<Menu> {
        self.menus.iter().copied().collect()
    }

    /// The branches the policy allows.
    pub fn branches(&self) -> Vec<Branch> {
        self.branches.iter().copied().collect()
    }

    /// The menus the policy shows secrets for: every catalogued menu under the open
    /// policy.
    pub fn secrets_shown(&self) -> Vec<Menu> {
        if self.open {
            return Menu::ALL.to_vec();
        }
        self.secrets.iter().copied().collect()
    }

    /// The fields the policy selects in `menu`, in name order — `comment` among them when
    /// the selection keeps the record's comment; `None` when it selects no fields there, and
    /// so reads every field. Always `None` under the open policy.
    pub fn selected_fields(&self, menu: Menu) -> Option<Vec<&'static str>> {
        let fields = self.selections.get(&menu)?.fields.as_ref()?;
        Some(fields.iter().copied().collect())
    }

    /// The record selections of `menu`, each a field and the values it may equal; a record
    /// is kept when it meets every one. Empty when the policy keeps every record there, and
    /// always under the open policy.
    pub fn selected_records(&self, menu: Menu) -> Vec<(&'static str, Vec<&str>)> {
        self.selections.get(&menu).map_or_else(Vec::new, |s| {
            s.records
                .iter()
                .map(|(field, values, _)| (*field, values.iter().map(String::as_str).collect()))
                .collect()
        })
    }

    /// The operations the policy allows on `menu`, in catalogue order: listing when it allows
    /// the menu and the menu has listing, and the operations beyond it the policy names for
    /// the menu. Under the open
    /// policy, every operation the catalogue gives the menu; empty when the policy does not
    /// allow the menu.
    pub fn operations(&self, menu: Menu) -> Vec<Operation> {
        if self.open {
            return menu
                .operations()
                .into_iter()
                .filter(|op| self.access != Access::ReadOnly || !op.class().is_action())
                .collect();
        }
        if !self.allows(menu) {
            return Vec::new();
        }
        let named = self.operations.get(&menu);
        menu.operations()
            .into_iter()
            .filter(|op| *op == Operation::List || named.is_some_and(|n| n.contains(op)))
            .collect()
    }

    /// Every menu the policy allows: those it names and those its branches cover.
    pub fn allowed(&self) -> Vec<Menu> {
        Menu::ALL
            .iter()
            .copied()
            .filter(|m| self.allows(*m))
            .collect()
    }

    /// Whether a request for `menu` may be sent: under the open policy, always; under a
    /// filter, when it is not under the floor and the filter names it or a branch it lies
    /// in.
    pub fn allows(&self, menu: Menu) -> bool {
        matches!(self.decide(menu), Decision::Send { .. })
    }

    /// What the policy says about a request for `menu`.
    pub fn decide(&self, menu: Menu) -> Decision {
        if self.open {
            return Decision::Send { show_secrets: true };
        }
        if menu.is_floor() {
            return Decision::RefusedByFloor;
        }
        let named = self.menus.contains(&menu);
        let in_branch = self.branches.iter().any(|b| b.contains(menu));
        if named || in_branch {
            Decision::Send {
                show_secrets: self.secrets.contains(&menu),
            }
        } else {
            Decision::NotAllowed
        }
    }

    /// Judge `request`: refused — [`PolicyError::RefusedByFloor`] for a floor menu under a
    /// filter, [`PolicyError::OperationRefusedByFloor`] for an operation under the floor
    /// ([`Operation::is_floor`]) under a filter, [`PolicyError::NotAllowed`] for a menu the
    /// policy does not allow, or for an
    /// operation it does not allow on the menu ([`operations`](Self::operations)),
    /// [`PolicyError::RefusedForLevel`] with the operation for an action under a read-only
    /// policy, [`PolicyError::TargetMissing`] for an operation that names a target when the request
    /// holds none, logged as `request_refused` — or allowed, as an [`Authorized`] request that
    /// holds the one command the crate builds for the menu, the operation and its target,
    /// whether its secrets are shown, and what the policy selects in it. This is the only way
    /// to obtain a command for a menu: a refused request has none to send.
    ///
    /// It knows no device, so it has no major version: a menu whose entry differs by major
    /// version is refused, after the policy has allowed it, with
    /// [`PolicyError::MajorVersionUnknown`]. A session authorizes such a menu by the major
    /// version it read at open.
    pub fn authorize(&self, request: Request) -> Result<Authorized, PolicyError> {
        match self.authorize_on(request, None, None)? {
            Judged::Send(authorized) => Ok(authorized),
            // Without a major version no menu is judged absent; were one, it is refused as
            // a menu whose version is not known.
            Judged::Absent(menu, _) => Err(PolicyError::MajorVersionUnknown(menu)),
        }
    }

    /// Judge `request` for a device of major version `major` and platform `platform`
    /// (`None` when it is not known): first the policy, as [`authorize`](Self::authorize)
    /// does, then the catalogue entry for that version and platform.
    pub(crate) fn authorize_on(
        &self,
        request: Request,
        major: Option<u32>,
        platform: Option<Platform>,
    ) -> Result<Judged, PolicyError> {
        let variants = request.menu().variants();
        self.judge(request, variants, major, platform)
    }

    /// [`authorize_on`](Self::authorize_on), with the entry's variants given.
    fn judge(
        &self,
        request: Request,
        variants: &'static Variants,
        major: Option<u32>,
        platform: Option<Platform>,
    ) -> Result<Judged, PolicyError> {
        let menu = request.menu();
        let refused = |e: PolicyError| {
            tracing::warn!(event = "request_refused", reason = %e, "request refused, nothing sent");
            e
        };
        let operation = request.operation();
        let show_secrets = match self.decide(menu) {
            Decision::RefusedByFloor => return Err(refused(PolicyError::RefusedByFloor(menu))),
            // Under a filter an operation under the floor is refused as a floor menu is, before
            // whether the filter allows the menu.
            _ if !self.open && operation.is_floor() => {
                return Err(refused(PolicyError::OperationRefusedByFloor(
                    menu, operation,
                )));
            }
            Decision::Send { show_secrets } => show_secrets,
            Decision::NotAllowed => return Err(refused(PolicyError::NotAllowed(menu))),
        };
        if self.open
            && self.access == Access::ReadOnly
            && operation.class().is_action()
            && menu.operations().contains(&operation)
        {
            return Err(refused(PolicyError::RefusedForLevel(menu, Some(operation))));
        }
        if !self.operations(menu).contains(&operation) {
            return Err(refused(PolicyError::NotAllowed(menu)));
        }
        if operation.takes_target() && request.argument().is_none() {
            return Err(refused(PolicyError::TargetMissing(menu, operation)));
        }
        let variant = match variants.on(major, platform) {
            Ok(variant) => variant,
            Err(NoVariant::NotOnMajor(major)) => {
                return Ok(Judged::Absent(menu, Absence::Version(major)));
            }
            Err(NoVariant::MajorUnknown) => {
                return Err(refused(PolicyError::MajorVersionUnknown(menu)));
            }
            Err(NoVariant::PlatformUnknown) => {
                return Err(refused(PolicyError::PlatformUnknown(menu)));
            }
        };
        let Some(command) = variant.command_for(operation, request.argument()) else {
            return Err(refused(PolicyError::TargetMissing(menu, operation)));
        };
        let command = Command::new(command);
        let selection = self.selections.get(&menu).cloned().unwrap_or_default();
        Ok(Judged::Send(Authorized::new(
            menu,
            operation,
            variant,
            show_secrets,
            command,
            selection,
        )))
    }

    /// The policy in plain text, for a log or an operator: the access level, the named
    /// filter it was started from, if any, each menu
    /// and branch it allows — with the menus a branch covers and the floor menus it does
    /// not —, the operations beyond listing it allows, menu by menu, the menus it shows
    /// secrets for, and its selections, menu by menu. One item per line; a selected value is
    /// written in quotes, its control characters escaped. The open policy says
    /// that it is open, that it allows every catalogued menu, the floor menus included,
    /// and every operation the catalogue gives each menu — at read-only, every one but the
    /// actions —, and that it shows secrets in every menu.
    pub fn describe(&self) -> String {
        let mut out = format!("access: {}\n", self.access);
        if let Some(named) = self.named {
            let _ = writeln!(out, "named filter: {named}");
        }
        if self.open {
            out.push_str("open policy: all_free\n");
            out.push_str("allows: every catalogued menu, the floor menus included\n");
            out.push_str(if self.access == Access::ReadOnly {
                "allows operations: every operation the catalogue gives each menu but the actions\n"
            } else {
                "allows operations: every operation the catalogue gives each menu\n"
            });
            out.push_str("shows secrets: in every menu\n");
            return out;
        }
        if self.menus.is_empty() && self.branches.is_empty() {
            out.push_str("allows: nothing\n");
        }
        for menu in &self.menus {
            let _ = writeln!(out, "allows menu: {menu}");
        }
        for branch in &self.branches {
            let covered: Vec<&str> = branch.menus().iter().map(|m| m.path()).collect();
            let _ = writeln!(
                out,
                "allows branch: {branch} (covers: {})",
                if covered.is_empty() {
                    "nothing".to_string()
                } else {
                    covered.join(", ")
                }
            );
            for floor in branch.floor_menus() {
                let _ = writeln!(out, "  not covered, under the floor: {floor}");
            }
        }
        for (menu, operations) in &self.operations {
            for operation in operations {
                let _ = writeln!(out, "allows operation: {menu}: {}", operation.name());
            }
        }
        if self.secrets.is_empty() {
            out.push_str("shows secrets: in no menu\n");
        }
        for menu in &self.secrets {
            let _ = writeln!(out, "shows secrets: {menu}");
        }
        for (menu, selection) in &self.selections {
            if let Some(fields) = &selection.fields {
                let names: Vec<&str> = fields.iter().copied().collect();
                let _ = writeln!(
                    out,
                    "selects fields: {menu}: {}",
                    if names.is_empty() {
                        "nothing".to_string()
                    } else {
                        names.join(", ")
                    }
                );
            }
            for (field, values, list) in &selection.records {
                let quoted: Vec<String> = values
                    .iter()
                    .map(|v| format!("\"{}\"", printable(v)))
                    .collect();
                let condition = match (quoted.as_slice(), list) {
                    ([one], false) => format!("{field} = {one}"),
                    ([one], true) => format!("{field} holds {one}"),
                    ([], false) => format!("{field} is one of nothing"),
                    ([], true) => format!("{field} holds one of nothing"),
                    (many, false) => format!("{field} is one of {}", many.join(", ")),
                    (many, true) => format!("{field} holds one of {}", many.join(", ")),
                };
                let _ = writeln!(out, "selects records: {menu}: {condition}");
            }
        }
        out
    }
}

impl PolicyBuilder {
    /// Allow `menu`. A floor menu makes [`build`](Self::build) fail.
    pub fn allow(mut self, menu: Menu) -> Self {
        self.menus.push(menu);
        self
    }

    /// Allow every catalogued menu in `branch`, except the floor menus in it, which
    /// stay refused. A branch also covers menus added to the catalogue later; the
    /// changelog lists new entries.
    pub fn allow_branch(mut self, branch: Branch) -> Self {
        self.branches.push(branch);
        self
    }

    /// Show the secret fields in `menu`'s replies as the device wrote them. `menu` must
    /// be one the policy allows, named or in a branch, and not under the floor.
    pub fn show_secrets(mut self, menu: Menu) -> Self {
        self.secrets.push(menu);
        self
    }

    /// Allow `operation` on `menu`, an operation beyond listing — [`Operation::Stats`] on
    /// [`Menu::Interface`] and [`Menu::InterfaceEthernet`], monitoring once:
    /// [`Operation::Monitor`] on [`Menu::InterfaceEthernet`] and on the Wi-Fi, wireless, LTE, PPP client
    /// and tunnel menus that have a monitor, [`Operation::MonitorTraffic`] on [`Menu::Interface`],
    /// [`Operation::MonitorSlaves`] on [`Menu::InterfaceBonding`], [`Operation::Count`] on
    /// [`Menu::IpRoute`], [`Menu::Ipv6Route`] and [`Menu::IpFirewallConnection`], the
    /// diagnostics [`Operation::Ping`] on [`Menu::Ping`], [`Operation::Traceroute`] on
    /// [`Menu::ToolTraceroute`], [`Operation::Torch`] on [`Menu::ToolTorch`],
    /// [`Operation::IpScan`] on [`Menu::ToolIpScan`], [`Operation::MacScan`] on
    /// [`Menu::ToolMacScan`], [`Operation::BandwidthTest`] on [`Menu::ToolBandwidthTest`],
    /// [`Operation::Fetch`] on [`Menu::ToolFetch`] and [`Operation::Wol`] on
    /// [`Menu::ToolWol`], the actions
    /// [`Operation::ResetCounters`] on [`Menu::Interface`], [`Operation::CableTest`] on
    /// [`Menu::InterfaceEthernet`], [`Operation::Disconnect`] on [`Menu::PppActive`],
    /// [`Operation::CheckForUpdates`] on [`Menu::SystemPackageUpdate`], [`Operation::Renew`]
    /// on [`Menu::IpDhcpClient`] and [`Operation::Reboot`] on [`Menu::SystemReboot`], or the
    /// streams [`Operation::Follow`] on [`Menu::Log`], [`Operation::MonitorFollow`] on each
    /// menu that has [`Operation::Monitor`] and [`Operation::MonitorTrafficFollow`] on
    /// [`Menu::Interface`]. `menu` must be one the policy allows, named or
    /// in a branch, and
    /// one the catalogue gives the operation; otherwise [`build`](Self::build) fails with
    /// [`PolicyError::OperationNotAllowed`]. An operation under the floor
    /// ([`Operation::is_floor`]) fails with [`PolicyError::FloorOperationNamed`]. An action
    /// needs the writing level: at
    /// [`Access::ReadOnly`], `build` fails with [`PolicyError::NeedsWritingLevel`]. Counting a menu the policy selects records in
    /// fails with [`PolicyError::CountUnderRecordSelection`]. Allowing a menu, or a branch,
    /// allows listing, and nothing more.
    pub fn allow_operation(mut self, menu: Menu, operation: Operation) -> Self {
        self.operations.push((menu, operation));
        self
    }

    /// Select the fields the policy reads from `menu`: every other field is removed from
    /// each of its records before the record leaves the crate, and the record's comment is
    /// kept only when `fields` names `comment`. The flags are kept. A secret field among
    /// them is redacted as before, unless the policy shows secrets for the menu. `menu`
    /// must be one the policy allows, and each name a field the catalogue knows for it
    /// ([`Menu::ordinary_fields`], [`Menu::secret_fields`]) or `comment`. Called again for
    /// the same menu, it adds to the fields.
    pub fn select_fields(mut self, menu: Menu, fields: &[&'static str]) -> Self {
        self.field_selections.push((menu, fields.to_vec()));
        self
    }

    /// Keep only the records of `menu` whose `field` equals one of `values`, exactly as
    /// the device wrote it; one value is equality. For a field the catalogue marks as a
    /// comma-separated list — `topics` of [`Menu::Log`] — a record is kept when its list holds
    /// one of `values` as one whole item: `info` keeps `system,info`, not `information`. A
    /// record without the field is not kept.
    /// A selection that keeps no record gives an empty reply. `menu` must be one the policy
    /// allows, and `field` one of its [`Menu::ordinary_fields`]: a selection on a secret
    /// field fails to build, and so does one in a menu the policy allows counting
    /// ([`PolicyError::CountUnderRecordSelection`]). Called again for the same menu, a record
    /// is kept when it meets every selection.
    pub fn select_records(mut self, menu: Menu, field: &'static str, values: &[&str]) -> Self {
        self.record_selections.push((
            menu,
            field,
            values.iter().map(|v| (*v).to_string()).collect(),
        ));
        self
    }

    /// Build the policy, or say what is wrong with it. It builds at [`Access::ReadOnly`]
    /// and at [`Access::ReadWrite`]. Checked in this order: every allowed menu against the
    /// floor, every menu secrets are shown for against the floor and against what the
    /// policy allows, then every selection: its menu against the floor and against what the policy allows, and its field names
    /// against the catalogue; then every operation against the floor: an operation under the
    /// floor fails with [`PolicyError::FloorOperationNamed`]; then every operation: its menu
    /// against what the policy allows, and against the operations the catalogue gives it;
    /// then every action against the
    /// access level: an action at [`Access::ReadOnly`] fails with
    /// [`PolicyError::NeedsWritingLevel`]; last, every menu the policy allows
    /// counting against its record selections: a filter that selects records in a menu and
    /// allows counting it fails with [`PolicyError::CountUnderRecordSelection`].
    pub fn build(self) -> Result<Policy, PolicyError> {
        if let Some(menu) = self.menus.iter().find(|m| m.is_floor()) {
            return Err(PolicyError::FloorMenuNamed(*menu));
        }
        let policy = Policy {
            access: self.access,
            open: false,
            named: self.named,
            menus: self.menus.into_iter().collect(),
            branches: self.branches.into_iter().collect(),
            secrets: BTreeSet::new(),
            selections: BTreeMap::new(),
            operations: BTreeMap::new(),
        };
        for menu in &self.secrets {
            if menu.is_floor() {
                return Err(PolicyError::FloorMenuNamed(*menu));
            }
            if !policy.allows(*menu) {
                return Err(PolicyError::SecretsForMenuNotAllowed(*menu));
            }
        }
        let check_menu = |menu: Menu| {
            if menu.is_floor() {
                Err(PolicyError::FloorMenuNamed(menu))
            } else if !policy.allows(menu) {
                Err(PolicyError::SelectionForMenuNotAllowed(menu))
            } else {
                Ok(())
            }
        };
        let mut selections: BTreeMap<Menu, Selection> = BTreeMap::new();
        for (menu, fields) in self.field_selections {
            check_menu(menu)?;
            // A field is selected on every major version the menu exists on, so it must be
            // known on each of them.
            if let Some(field) = fields.iter().find(|f| {
                **f != COMMENT
                    && menu.variants().each().any(|variant| {
                        !variant.ordinary_fields().contains(f)
                            && !variant.secret_fields().contains(f)
                    })
            }) {
                return Err(PolicyError::UnknownField(menu, field));
            }
            selections
                .entry(menu)
                .or_default()
                .fields
                .get_or_insert_with(BTreeSet::new)
                .extend(fields);
        }
        for (menu, field, values) in self.record_selections {
            check_menu(menu)?;
            // Records are selected on every major version the menu exists on: the field
            // must be ordinary on each of them, or which records are kept could tell the
            // value of a field another version redacts.
            if menu
                .variants()
                .each()
                .any(|variant| variant.secret_fields().contains(&field))
            {
                return Err(PolicyError::RecordSelectionOnSecretField(menu, field));
            }
            if menu
                .variants()
                .each()
                .any(|variant| !variant.ordinary_fields().contains(&field))
            {
                return Err(PolicyError::UnknownField(menu, field));
            }
            let list = menu.list_fields().contains(&field);
            selections
                .entry(menu)
                .or_default()
                .records
                .push((field, values, list));
        }
        if let Some((menu, operation)) = self
            .operations
            .iter()
            .find(|(_, operation)| operation.is_floor())
        {
            return Err(PolicyError::FloorOperationNamed(*menu, *operation));
        }
        if let Some((menu, operation)) = self
            .operations
            .iter()
            .find(|(menu, operation)| !policy.allows(*menu) || !menu.gives(*operation))
        {
            return Err(PolicyError::OperationNotAllowed(*menu, *operation));
        }
        if let Some((menu, operation)) = self
            .operations
            .iter()
            .find(|(_, operation)| operation.class().is_action() && self.access == Access::ReadOnly)
        {
            return Err(PolicyError::NeedsWritingLevel(*menu, *operation));
        }
        // A count is of every record the device holds: under a record selection it would
        // tell how many records the selection leaves out.
        if let Some((menu, _)) = self.operations.iter().find(|(menu, operation)| {
            *operation == Operation::Count
                && selections
                    .get(menu)
                    .is_some_and(|selection| !selection.records.is_empty())
        }) {
            return Err(PolicyError::CountUnderRecordSelection(*menu));
        }
        // Each menu's operations beyond listing, once each, in catalogue order.
        let mut operations: BTreeMap<Menu, Vec<Operation>> = BTreeMap::new();
        for menu in policy.allowed() {
            let named: Vec<Operation> = menu
                .operations()
                .into_iter()
                .filter(|op| *op != Operation::List && self.operations.contains(&(menu, *op)))
                .collect();
            if !named.is_empty() {
                operations.insert(menu, named);
            }
        }
        Ok(Policy {
            secrets: self.secrets.into_iter().collect(),
            selections,
            operations,
            ..policy
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Access, Judged, Policy};
    use crate::catalogue::{Menu, Platform};
    use crate::error::PolicyError;
    use crate::reply::Absence;
    use crate::session::{Address, Count, Operation, Request, Target};

    fn allowing(menus: &[Menu]) -> Policy {
        menus
            .iter()
            .fold(Policy::builder(Access::ReadOnly), |b, menu| b.allow(*menu))
            .build()
            .unwrap()
    }

    /// `/interface/wifi/registration-table` holds no v6 variant: on a v6 device it gives the
    /// absent outcome with the version as its reason, and no command, so nothing is sent.
    #[test]
    fn a_menu_not_on_the_major_version_is_absent_and_nothing_is_sent() {
        let menu = Menu::InterfaceWifiRegistrationTable;
        let policy = allowing(&[menu]);
        match policy.authorize_on(Request::list(menu), Some(6), None) {
            Ok(Judged::Absent(absent, absence)) => {
                assert_eq!((absent, absence), (menu, Absence::Version(6)));
            }
            other => panic!("expected the absent outcome, got {other:?}"),
        }
        assert!(matches!(
            policy.authorize_on(Request::list(menu), Some(7), None),
            Ok(Judged::Send(_))
        ));
    }

    /// `/interface/wifi` holds no v6 variant: monitoring it on a v6 device gives the absent
    /// outcome with the version as its reason, and nothing is sent.
    #[test]
    fn monitoring_wifi_on_v6_is_absent_and_nothing_is_sent() {
        let menu = Menu::InterfaceWifi;
        let policy = Policy::all_free(Access::ReadOnly).unwrap();
        let request = Request::monitor(menu, Target::new("wifi1").unwrap());
        match policy.authorize_on(request, Some(6), None) {
            Ok(Judged::Absent(absent, absence)) => {
                assert_eq!((absent, absence), (menu, Absence::Version(6)));
            }
            other => panic!("expected the absent outcome, got {other:?}"),
        }
    }

    /// The path of a menu whose entry differs by major version is the one for the version;
    /// an entry the same on v6 and v7 is sent whatever the version, known or not.
    #[test]
    fn the_path_is_chosen_by_the_major_version() {
        let policy = allowing(&[Menu::RoutingBgpSession, Menu::SystemIdentity]);
        for (major, command) in [
            (6, "/routing bgp peer print detail without-paging"),
            (7, "/routing bgp session print detail without-paging"),
        ] {
            match policy.authorize_on(Request::list(Menu::RoutingBgpSession), Some(major), None) {
                Ok(Judged::Send(authorized)) => {
                    assert_eq!(authorized.command().as_str(), command);
                }
                other => panic!("v{major}: expected a command, got {other:?}"),
            }
        }
        for major in [Some(6), Some(7), None] {
            match policy.authorize_on(Request::list(Menu::SystemIdentity), major, None) {
                Ok(Judged::Send(authorized)) => {
                    assert_eq!(authorized.command().as_str(), "/system identity print");
                }
                other => panic!("{major:?}: expected a command, got {other:?}"),
            }
        }
    }

    /// `ping` is `/tool ping` on v7 and `/ping` on v6, the address in double quotes, then the
    /// count; a request for it made without them is not sent.
    #[test]
    fn ping_writes_the_address_in_double_quotes_and_the_count() {
        let policy = Policy::builder(Access::ReadOnly)
            .allow(Menu::Ping)
            .allow_operation(Menu::Ping, Operation::Ping)
            .build()
            .unwrap();
        let request = || Request::ping(Address::new("192.0.2.1").unwrap(), Count::default());
        for (major, command) in [
            (7, "/tool ping \"192.0.2.1\" count=5"),
            (6, "/ping \"192.0.2.1\" count=5"),
        ] {
            match policy.authorize_on(request(), Some(major), None) {
                Ok(Judged::Send(authorized)) => {
                    assert_eq!(authorized.command().as_str(), command);
                }
                other => panic!("v{major}: expected a command, got {other:?}"),
            }
        }
        assert_eq!(
            policy.authorize(Request::new(Menu::Ping, Operation::Ping)),
            Err(PolicyError::TargetMissing(Menu::Ping, Operation::Ping))
        );
    }

    /// When the major version is not known, a menu whose entry differs by version is not
    /// sent: the request fails, after the policy has allowed it.
    #[test]
    fn an_unknown_major_version_sends_no_menu_whose_entry_differs() {
        let request = Request::list(Menu::RoutingBgpSession);
        let policy = allowing(&[Menu::RoutingBgpSession]);
        assert!(matches!(
            policy.authorize_on(request.clone(), None, None),
            Err(PolicyError::MajorVersionUnknown(Menu::RoutingBgpSession))
        ));
        assert_eq!(
            policy.authorize(request.clone()),
            Err(PolicyError::MajorVersionUnknown(Menu::RoutingBgpSession))
        );
        assert_eq!(
            Policy::deny_all().authorize(request),
            Err(PolicyError::NotAllowed(Menu::RoutingBgpSession))
        );
    }

    /// `/system/health` is chosen by the platform on v7 — the list form on hardware, one
    /// record on x86 — and on v6 it is one record whatever the platform, known or not.
    #[test]
    fn the_health_form_is_chosen_by_the_platform_on_v7_and_not_on_v6() {
        let policy = allowing(&[Menu::SystemHealth]);
        for (major, platform, command) in [
            (
                7,
                Some(Platform::Hardware),
                "/system health print detail without-paging",
            ),
            (7, Some(Platform::X86), "/system health print"),
            (6, None, "/system health print"),
            (6, Some(Platform::Hardware), "/system health print"),
            (6, Some(Platform::X86), "/system health print"),
        ] {
            match policy.authorize_on(Request::list(Menu::SystemHealth), Some(major), platform) {
                Ok(Judged::Send(authorized)) => {
                    assert_eq!(authorized.command().as_str(), command);
                }
                other => panic!("v{major} {platform:?}: expected a command, got {other:?}"),
            }
        }
        assert_eq!(Platform::of("x86_64"), Platform::X86);
        assert_eq!(Platform::of("x86"), Platform::X86);
        assert_eq!(Platform::of("arm64"), Platform::Hardware);
    }

    /// On v7, when the platform is not known, `/system/health` is not sent: the request
    /// fails, after the policy has allowed it, and no command is made.
    #[test]
    fn an_unknown_platform_on_v7_sends_no_health() {
        let policy = allowing(&[Menu::SystemHealth]);
        assert!(matches!(
            policy.authorize_on(Request::list(Menu::SystemHealth), Some(7), None),
            Err(PolicyError::PlatformUnknown(Menu::SystemHealth))
        ));
    }
}

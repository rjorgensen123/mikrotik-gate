// SPDX-License-Identifier: MIT OR Apache-2.0
//! The policy: which menus a session may read, and in which it may see secrets.
//!
//! The consumer builds it in its own source, from typed catalogue values, and hands it
//! to the session when it opens it. It is fixed for the life of the session.
//!
//! - **An access level.** [`Access::ReadOnly`] is the only level implemented. Building a
//!   policy with any other level fails at once with
//!   [`PolicyError::AccessNotImplemented`] — never a silent downgrade to read-only.
//! - **Default-deny.** Under a filter — a policy built with [`Policy::builder`] — a menu
//!   is readable only if the filter names it ([`PolicyBuilder::allow`]) or a branch it
//!   lies in ([`PolicyBuilder::allow_branch`]). [`Policy::deny_all`] reads nothing.
//! - **The floor is absolute for every filter.** A filter that names a floor menu fails
//!   to build, and a branch never covers one.
//! - **One deliberate way out.** [`Policy::all_free`], the open policy, allows every
//!   catalogued menu, the floor menus included, and redacts no field. A consumer has it
//!   only by naming it.
//! - **Secrets per single menu.** [`PolicyBuilder::show_secrets`] names one menu, which
//!   the policy must also allow; never a branch, never globally.
//! - **It answers for itself.** It can be read back, and [`Policy::describe`] writes it
//!   out in plain text, the floor menus its branches do not cover included.

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};

use crate::catalogue::{Branch, Menu};
use crate::error::PolicyError;
use crate::session::{Authorized, Operation, Request};
use crate::transport::Command;

/// The access level a policy carries. `#[non_exhaustive]`: levels can arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Access {
    /// Read configuration and state. The only level implemented.
    ReadOnly,
    /// Read and change. Not implemented: a policy with this level fails to build with
    /// [`PolicyError::AccessNotImplemented`].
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
    menus: BTreeSet<Menu>,
    branches: BTreeSet<Branch>,
    secrets: BTreeSet<Menu>,
}

/// Builds a [`Policy`]. The rules are checked in [`build`](Self::build), all of them,
/// before any connection.
#[derive(Debug, Clone)]
#[must_use = "a builder does nothing until build() is called"]
pub struct PolicyBuilder {
    access: Access,
    menus: Vec<Menu>,
    branches: Vec<Branch>,
    secrets: Vec<Menu>,
}

impl Policy {
    /// A builder for a policy with the access level `access`.
    pub fn builder(access: Access) -> PolicyBuilder {
        PolicyBuilder {
            access,
            menus: Vec::new(),
            branches: Vec::new(),
            secrets: Vec::new(),
        }
    }

    /// The empty policy: read-only, and it allows nothing. A session opened with it
    /// sends nothing beyond the fixed version read at open.
    pub fn deny_all() -> Policy {
        Policy {
            access: Access::ReadOnly,
            open: false,
            menus: BTreeSet::new(),
            branches: BTreeSet::new(),
            secrets: BTreeSet::new(),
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
    /// [`Access::ReadOnly`] is the only level implemented: any other fails with
    /// [`PolicyError::AccessNotImplemented`], as [`PolicyBuilder::build`] does.
    ///
    /// ```
    /// use mikrotik_gate::{Access, Menu, Policy};
    ///
    /// // The open policy reads every catalogued menu and redacts nothing. Choose it on purpose.
    /// let policy = Policy::all_free(Access::ReadOnly).expect("read-only");
    /// assert!(policy.is_all_free() && policy.allows(Menu::User));
    /// assert!(Policy::all_free(Access::ReadWrite).is_err());
    /// ```
    pub fn all_free(access: Access) -> Result<Policy, PolicyError> {
        if access != Access::ReadOnly {
            return Err(PolicyError::AccessNotImplemented(access));
        }
        Ok(Policy {
            access,
            open: true,
            menus: BTreeSet::new(),
            branches: BTreeSet::new(),
            secrets: BTreeSet::new(),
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
    /// filter, [`PolicyError::NotAllowed`] for a menu the policy does not allow, logged as
    /// `request_refused` — or allowed, as an [`Authorized`] request that holds the one
    /// command the crate builds for the menu and whether its secrets are shown. This is
    /// the only way to obtain a command for a menu: a refused request has none to send.
    pub fn authorize(&self, request: Request) -> Result<Authorized, PolicyError> {
        let menu = request.menu();
        let refused = |e: PolicyError| {
            tracing::warn!(event = "request_refused", reason = %e, "request refused, nothing sent");
            e
        };
        // Every catalogued menu has a command; under a filter `decide` refuses every floor
        // menu, and that refusal is the last arm.
        let (show_secrets, text) = match (self.decide(menu), menu.command()) {
            (Decision::Send { show_secrets }, Some(text)) => (show_secrets, text),
            (Decision::NotAllowed, _) => return Err(refused(PolicyError::NotAllowed(menu))),
            _ => return Err(refused(PolicyError::RefusedByFloor(menu))),
        };
        let command = match request.operation() {
            Operation::List => Command::new(text),
        };
        Ok(Authorized::new(menu, show_secrets, command))
    }

    /// The policy in plain text, for a log or an operator: the access level, each menu
    /// and branch it allows — with the menus a branch covers and the floor menus it does
    /// not — and the menus it shows secrets for. One item per line. The open policy says
    /// that it is open, that it allows every catalogued menu, the floor menus included,
    /// and that it shows secrets in every menu.
    pub fn describe(&self) -> String {
        let mut out = format!("access: {}\n", self.access);
        if self.open {
            out.push_str("open policy: all_free\n");
            out.push_str("allows: every catalogued menu, the floor menus included\n");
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
        if self.secrets.is_empty() {
            out.push_str("shows secrets: in no menu\n");
        }
        for menu in &self.secrets {
            let _ = writeln!(out, "shows secrets: {menu}");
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

    /// Build the policy, or say what is wrong with it. Checked in this order: the
    /// access level, every allowed menu against the floor, every menu secrets are shown
    /// for against the floor and against what the policy allows.
    pub fn build(self) -> Result<Policy, PolicyError> {
        if self.access != Access::ReadOnly {
            return Err(PolicyError::AccessNotImplemented(self.access));
        }
        if let Some(menu) = self.menus.iter().find(|m| m.is_floor()) {
            return Err(PolicyError::FloorMenuNamed(*menu));
        }
        let policy = Policy {
            access: self.access,
            open: false,
            menus: self.menus.into_iter().collect(),
            branches: self.branches.into_iter().collect(),
            secrets: BTreeSet::new(),
        };
        for menu in &self.secrets {
            if menu.is_floor() {
                return Err(PolicyError::FloorMenuNamed(*menu));
            }
            if !policy.allows(*menu) {
                return Err(PolicyError::SecretsForMenuNotAllowed(*menu));
            }
        }
        Ok(Policy {
            secrets: self.secrets.into_iter().collect(),
            ..policy
        })
    }
}

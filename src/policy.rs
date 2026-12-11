// SPDX-License-Identifier: MIT OR Apache-2.0
//! The policy: which menus a session may read, and in which it may see secrets.
//!
//! The consumer builds it in its own source, from typed catalogue values, and hands it
//! to the session when it opens it. It is fixed for the life of the session.
//!
//! - **An access level.** [`Access::ReadOnly`] is the only level implemented. Building a
//!   policy with any other level fails at once with
//!   [`PolicyError::AccessNotImplemented`] — never a silent downgrade to read-only.
//! - **Default-deny.** A menu is readable only if the policy names it
//!   ([`PolicyBuilder::allow`]) or a branch it lies in ([`PolicyBuilder::allow_branch`]).
//!   [`Policy::deny_all`] reads nothing.
//! - **The floor is absolute.** A policy that names a floor menu fails to build, and a
//!   branch never covers one. There is no switch that turns the policy off.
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
    /// The menu is under the floor: refused under every policy.
    RefusedByFloor,
    /// The policy does not allow the menu.
    NotAllowed,
}

/// A policy, built with [`Policy::builder`] or [`Policy::deny_all`]. Every value of
/// this type has passed the build rules: there is no other way to make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    access: Access,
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
            menus: BTreeSet::new(),
            branches: BTreeSet::new(),
            secrets: BTreeSet::new(),
        }
    }

    /// The access level.
    pub fn access(&self) -> Access {
        self.access
    }

    /// The menus the policy names one by one, in catalogue order.
    pub fn menus(&self) -> Vec<Menu> {
        self.menus.iter().copied().collect()
    }

    /// The branches the policy allows.
    pub fn branches(&self) -> Vec<Branch> {
        self.branches.iter().copied().collect()
    }

    /// The menus the policy shows secrets for.
    pub fn secrets_shown(&self) -> Vec<Menu> {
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

    /// Whether a request for `menu` may be sent: it is not under the floor, and the
    /// policy names it or a branch it lies in.
    pub fn allows(&self, menu: Menu) -> bool {
        matches!(self.decide(menu), Decision::Send { .. })
    }

    /// What the policy says about a request for `menu`.
    pub fn decide(&self, menu: Menu) -> Decision {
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

    /// Judge `request`: refused — [`PolicyError::RefusedByFloor`] for a floor menu,
    /// [`PolicyError::NotAllowed`] for a menu the policy does not allow, logged as
    /// `request_refused` — or allowed, as an [`Authorized`] request that holds the one
    /// command the crate builds for the menu and whether its secrets are shown. This is
    /// the only way to obtain a command for a menu: a refused request has none to send.
    pub fn authorize(&self, request: Request) -> Result<Authorized, PolicyError> {
        let menu = request.menu();
        let refused = |e: PolicyError| {
            tracing::warn!(event = "request_refused", reason = %e, "request refused, nothing sent");
            e
        };
        let show_secrets = match self.decide(menu) {
            Decision::Send { show_secrets } => show_secrets,
            Decision::RefusedByFloor => return Err(refused(PolicyError::RefusedByFloor(menu))),
            Decision::NotAllowed => return Err(refused(PolicyError::NotAllowed(menu))),
        };
        // A floor menu has no command, and `decide` has refused it above.
        let text = menu
            .command()
            .ok_or_else(|| refused(PolicyError::RefusedByFloor(menu)))?;
        let command = match request.operation() {
            Operation::List => Command::new(text),
        };
        Ok(Authorized::new(menu, show_secrets, command))
    }

    /// The policy in plain text, for a log or an operator: the access level, each menu
    /// and branch it allows — with the menus a branch covers and the floor menus it does
    /// not — and the menus it shows secrets for. One item per line.
    pub fn describe(&self) -> String {
        let mut out = format!("access: {}\n", self.access);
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

// SPDX-License-Identifier: MIT OR Apache-2.0
//! Redaction: the crate's own list of the device's secret fields, and the rules for the
//! fields it does not know.
//!
//! RouterOS marks some fields as sensitive, and that marking cannot be relied on, so the
//! crate keeps its own list, [`SENSITIVE_FIELDS`], and redacts by it in every reply,
//! whatever the device did — omitted the field, masked it, or sent it in clear.
//!
//! A field is redacted, unless the policy shows secrets for the menu, when it is:
//!
//! 1. on the sensitive list for the menu it is in (by its exact name in its exact menu);
//! 2. unknown — neither on the list nor among the menu's
//!    [`ordinary_fields`](crate::Menu::ordinary_fields) — in a secret-bearing menu;
//! 3. unknown, in any other menu, with a name that holds one of [`SECRET_HINTS`].
//!
//! A redacted field keeps its name and its place in the record; its value becomes
//! [`Value::Redacted`](crate::Value::Redacted), which prints as [`REDACTED`].
//!
//! **A known limit:** redaction is by field. A secret typed into a comment or another
//! free-text field cannot be recognised by its name, and is returned.

/// One entry of the sensitive list: a field, by its exact name, in a menu, by its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SensitiveField {
    /// The menu path, with slashes: `/radius`.
    pub menu: &'static str,
    /// The field name: `secret`.
    pub field: &'static str,
}

const fn s(menu: &'static str, field: &'static str) -> SensitiveField {
    SensitiveField { menu, field }
}

/// What a redacted value prints as.
pub const REDACTED: &str = "[redacted by mikrotik-gate: sensitive field; a policy that shows secrets for this menu shows it]";

/// The words that make an unknown field's name suggest a secret (FILTER §6). In doubt
/// the crate redacts too much rather than too little.
pub const SECRET_HINTS: &[&str] = &[
    "password",
    "pass",
    "secret",
    "key",
    "passphrase",
    "psk",
    "pin",
    "token",
    "credential",
];

/// The crate's list of secret fields: MikroTik's list of menus with sensitive
/// parameters, as the v7 manual gives it, and the crate's own additions (FILTER §5).
///
/// Two fields are deliberately left out, by the owner's decision (FILTER §5): the SNMP
/// community `name`, and the NTP authentication key `key-val` in `/system/ntp/key`,
/// although MikroTik's list marks it sensitive. An operator needs both to troubleshoot and
/// to set up devices, and anyone who can log in to the device can almost always see them. Both are ordinary fields of their catalogued menus, so the name
/// rule for unknown fields does not catch them either.
/// A menu with any field here is secret-bearing. The list is public, and may be
/// tightened in any release.
pub const SENSITIVE_FIELDS: &[SensitiveField] = &[
    // MikroTik's list of menus with sensitive parameters.
    s("/caps-man/access-list", "private-passphrase"),
    s("/caps-man/security", "passphrase"),
    s("/certificate", "export-passphrase"),
    s("/certificate", "passphrase"),
    s("/certificate", "challenge-password"),
    s("/certificate", "pin"),
    s("/certificate", "key-passphrase"),
    s("/certificate", "challenge-passphrase"),
    s("/container/config", "password"),
    s("/disk", "smb-password"),
    s("/disk", "smb-server-password"),
    s("/disk", "sshfs-password"),
    s("/disk", "nvme-tcp-password"),
    s("/disk", "nvme-tcp-server-password"),
    s("/disk", "self-encryption-password"),
    s("/disk", "encryption-key"),
    s("/interface/6to4", "ipsec-secret"),
    s("/interface/dot1x/client", "password"),
    s("/interface/eoip", "ipsec-secret"),
    s("/interface/eoipv6", "ipsec-secret"),
    s("/interface/gre", "ipsec-secret"),
    s("/interface/gre6", "ipsec-secret"),
    s("/interface/ipip", "ipsec-secret"),
    s("/interface/ipipv6", "ipsec-secret"),
    s("/interface/l2tp-client", "password"),
    s("/interface/l2tp-client", "ipsec-secret"),
    s("/interface/l2tp-ether", "ipsec-secret"),
    s("/interface/l2tp-server/server", "ipsec-secret"),
    s("/interface/lte", "pin"),
    s("/interface/lte/apn", "password"),
    s("/interface/macsec", "cak"),
    s("/interface/ovpn-client", "password"),
    s("/interface/ppp-client", "password"),
    s("/interface/ppp-client", "pin"),
    s("/interface/pppoe-client", "password"),
    s("/interface/pptp-client", "password"),
    s("/interface/sstp-client", "password"),
    s("/interface/vrrp", "password"),
    s("/interface/w60g", "password"),
    s("/interface/wifi", "passphrase"),
    s("/interface/wifi", "eap-password"),
    s("/interface/wireguard", "private-key"),
    s("/interface/wireguard/peers", "private-key"),
    s("/interface/wireguard/peers", "preshared-key"),
    s("/interface/wireless", "nv2-preshared-key"),
    s("/interface/wireless/access-list", "private-key"),
    s("/interface/wireless/access-list", "private-pre-shared-key"),
    s(
        "/interface/wireless/access-list",
        "management-protection-key",
    ),
    s(
        "/interface/wireless/security-profiles",
        "wpa-pre-shared-key",
    ),
    s(
        "/interface/wireless/security-profiles",
        "wpa2-pre-shared-key",
    ),
    s("/interface/wireless/security-profiles", "static-key-0"),
    s("/interface/wireless/security-profiles", "static-key-1"),
    s("/interface/wireless/security-profiles", "static-key-2"),
    s("/interface/wireless/security-profiles", "static-key-3"),
    s(
        "/interface/wireless/security-profiles",
        "static-sta-private-key",
    ),
    s(
        "/interface/wireless/security-profiles",
        "management-protection-key",
    ),
    s("/interface/wireless/security-profiles", "mschapv2-password"),
    s("/iot/lora/servers", "key"),
    s("/iot/mqtt/brokers", "password"),
    s("/ip/cloud", "vpn-private-key"),
    s("/ip/cloud", "vpn-peer-private-key"),
    s("/ip/cloud", "private-key"),
    s("/ip/hotspot/profile", "mac-auth-password"),
    s("/ip/hotspot/user", "password"),
    s("/ip/hotspot/user", "otp-secret"),
    s("/ip/ipsec/identity", "secret"),
    s("/ip/ipsec/identity", "password"),
    s("/ip/ipsec/installed-sa", "auth-key"),
    s("/ip/ipsec/installed-sa", "enc-key"),
    s("/ip/ipsec/key", "key"),
    s("/ip/ipsec/key", "passphrase"),
    s("/ip/ipsec/peer", "ppk-secret"),
    s("/ip/smb/users", "password"),
    s("/ip/socks/users", "password"),
    s("/ip/ssh", "passphrase"),
    s("/mpls/ldp/neighbor", "tcp-md5-key"),
    s("/password", "old-password"),
    s("/password", "new-password"),
    s("/password", "confirm-new-password"),
    s("/ppp/l2tp-secret", "secret"),
    s("/ppp/secret", "password"),
    s("/radius", "secret"),
    s("/routing/bgp/connection", "tcp-md5-key"),
    s("/routing/ospf/interface-template", "auth-key"),
    s("/routing/rip/interface-template", "password"),
    s("/routing/rip/keys", "key"),
    s("/snmp/community", "authentication-password"),
    s("/snmp/community", "encryption-password"),
    s("/system/backup", "password"),
    s("/system/license", "password"),
    s("/system/package/local-update/mirror", "password"),
    s("/system/ssh-exec", "password"),
    s("/system/swos/password", "new-password"),
    s("/system/swos/password", "confirm-new-password"),
    s("/tool/e-mail", "password"),
    s("/tool/romon", "secrets"),
    s("/tool/romon/port", "secrets"),
    s("/tool/sms", "secret"),
    s("/tool/sms", "sim-pin"),
    s("/tr069-client", "password"),
    s("/tr069-client", "connection-request-password"),
    s("/user", "password"),
    s("/user-manager/user", "password"),
    s("/user-manager/user", "otp-secret"),
    s("/user-manager/router", "shared-secret"),
    s("/user-manager/advanced", "paypal-password"),
    s("/user-manager/advanced", "web-private-password"),
    s("/zerotier", "identity"),
    // The crate's own additions (FILTER §5): the change history records changes, and a
    // change can set a secret; fields that hold script source or command text can carry
    // any secret.
    s("/system/history", "action"),
    s("/system/history", "undo"),
    s("/system/history", "redo"),
    s("/system/script", "source"),
    s("/system/scheduler", "on-event"),
    s("/tool/netwatch", "up-script"),
    s("/tool/netwatch", "down-script"),
    s("/tool/netwatch", "test-script"),
    s("/ip/dhcp-server", "lease-script"),
    s("/ip/dhcp-client", "script"),
    s("/ppp/profile", "on-up"),
    s("/ppp/profile", "on-down"),
    s("/ip/hotspot/user/profile", "on-login"),
    s("/ip/hotspot/user/profile", "on-logout"),
];

/// Whether `field` is on the sensitive list for the menu at `menu_path`.
pub fn is_sensitive(menu_path: &str, field: &str) -> bool {
    SENSITIVE_FIELDS
        .iter()
        .any(|s| s.menu == menu_path && s.field == field)
}

/// Whether a field name holds one of [`SECRET_HINTS`].
pub fn suggests_secret(field: &str) -> bool {
    SECRET_HINTS.iter().any(|hint| field.contains(hint))
}

/// How the crate classifies a field of a menu, before the policy is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    /// Known and ordinary: passed.
    Ordinary,
    /// On the sensitive list: redacted unless shown.
    Secret,
    /// Unknown, and redacted unless shown: in a secret-bearing menu, or a name that
    /// suggests a secret.
    UnknownSuspect,
    /// Unknown, and passed.
    UnknownPassed,
}

pub(crate) fn classify(menu: crate::Menu, field: &str) -> Class {
    if is_sensitive(menu.path(), field) {
        Class::Secret
    } else if menu.ordinary_fields().contains(&field) {
        Class::Ordinary
    } else if menu.is_secret_bearing() || suggests_secret(field) {
        Class::UnknownSuspect
    } else {
        Class::UnknownPassed
    }
}

#[cfg(test)]
mod tests {
    use super::{Class, classify, suggests_secret};
    use crate::Menu;

    #[test]
    fn fields_are_classified_by_name_in_their_menu() {
        assert_eq!(classify(Menu::Radius, "secret"), Class::Secret);
        assert_eq!(classify(Menu::Radius, "address"), Class::Ordinary);
        assert_eq!(classify(Menu::Radius, "new-field"), Class::UnknownSuspect);
        assert_eq!(classify(Menu::IpAddress, "new-field"), Class::UnknownPassed);
        assert_eq!(classify(Menu::IpAddress, "new-key"), Class::UnknownSuspect);
        assert_eq!(
            classify(Menu::InterfaceBonding, "lacp-user-key"),
            Class::Ordinary
        );
        // `secret` is on the list for `/radius`, not for `/ip/address`: there it is an
        // unknown field whose name suggests a secret.
        assert_eq!(classify(Menu::IpAddress, "secret"), Class::UnknownSuspect);
        // The owner's exceptions (FILTER §5): ordinary, not caught by the name rule.
        assert_eq!(classify(Menu::SnmpCommunity, "name"), Class::Ordinary);
        assert_eq!(classify(Menu::SystemNtpKey, "key-val"), Class::Ordinary);
        assert_eq!(
            classify(Menu::SnmpCommunity, "authentication-password"),
            Class::Secret
        );
    }

    #[test]
    fn hints_match_inside_a_name() {
        assert!(suggests_secret("wpa-pre-shared-key"));
        assert!(!suggests_secret("snmp-community"));
        assert!(!suggests_secret("mtu"));
    }
}

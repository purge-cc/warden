//! Agent access `[api] allow_from` validation — frozen-strings test.
//!
//! Pins every operator-facing refusal const that `check_api` emits for
//! `allow_from` byte-for-byte. If a string drifts the test fails: update
//! the literal here in the same commit, deliberately.

use purge_warden::cli::commands::agent::firewall;
use purge_warden::config::schema::validator::{
    API_ALLOW_FROM_HOST_BITS, API_ALLOW_FROM_INVALID, API_ALLOW_FROM_MAPPED,
    API_ALLOW_FROM_TOO_WIDE,
};

#[test]
fn allow_from_invalid_byte_for_byte() {
    assert_eq!(
        API_ALLOW_FROM_INVALID,
        "api: `allow_from` entry '{entry}' is not a valid CIDR ({reason}). \
         Use forms like 192.168.1.0/24 or 10.10.1.94/32."
    );
}

#[test]
fn allow_from_too_wide_byte_for_byte() {
    assert_eq!(
        API_ALLOW_FROM_TOO_WIDE,
        "api: `allow_from` entry '{entry}' is a /0 or an IPv6 block that \
         contains ::ffff:0:0/96 (all of IPv4 in the mapped form); neither is \
         accepted for `/mcp`. List the local subnet instead, e.g. \
         192.168.1.0/24."
    );
}

#[test]
fn allow_from_host_bits_byte_for_byte() {
    assert_eq!(
        API_ALLOW_FROM_HOST_BITS,
        "api: `allow_from` entry '{entry}' has host bits set below its prefix, \
         so it covers more than the address suggests. Write the network \
         address (e.g. 192.168.1.0/24) or a single host (/32 for IPv4, /128 \
         for IPv6)."
    );
}

#[test]
fn allow_from_mapped_byte_for_byte() {
    assert_eq!(
        API_ALLOW_FROM_MAPPED,
        "api: `allow_from` entry '{entry}' is an IPv4-mapped IPv6 block, \
         which matches no peer: IPv4 clients reach `/mcp` as IPv4 addresses. \
         Write the IPv4 form a.b.c.d/N instead, e.g. 192.168.1.0/24."
    );
}

#[test]
fn allow_from_consts_are_scoped_and_name_the_entry() {
    for s in [
        API_ALLOW_FROM_HOST_BITS,
        API_ALLOW_FROM_INVALID,
        API_ALLOW_FROM_MAPPED,
        API_ALLOW_FROM_TOO_WIDE,
    ] {
        assert!(s.starts_with("api:"), "must be scoped: {s}");
        assert!(s.contains("'{entry}'"), "must name the entry: {s}");
    }
}

/// The firewall texts of `warden agent enable` and `warden agent disable`.
/// The blocks they make are pinned in the tests of
/// `src/cli/commands/agent/firewall.rs`.
#[test]
fn firewall_texts_byte_for_byte() {
    assert_eq!(firewall::INDENT, "  ");
    assert_eq!(firewall::DISABLE_COMMAND, "warden agent disable");
    assert_eq!(
        firewall::GUIDE_OPEN,
        "Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-open"
    );
    assert_eq!(
        firewall::GUIDE_ZONE,
        "Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-zone"
    );
    assert_eq!(
        firewall::GUIDE_UNCLEAR,
        "Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-unclear"
    );
    assert_eq!(
        firewall::GUIDE_STOPPED,
        "Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-stopped"
    );
    assert_eq!(
        firewall::GUIDE_CLOSE,
        "Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-close"
    );
    assert_eq!(
        firewall::HEAD_RUNNING,
        "Firewall: firewalld is running. Warden changes no firewall rule."
    );
    assert_eq!(
        firewall::HEAD_UNCLEAR,
        [
            "Firewall: Warden changes no firewall rule. It could not tell whether",
            "firewalld runs. First, run this command as root on this Warden host:",
        ]
    );
    assert_eq!(firewall::STATE_COMMAND, "firewall-cmd --state");
    assert_eq!(
        firewall::STATE_RESULT,
        [
            "It prints running, or not running after about 10 seconds.",
            "If it prints running, do the steps below.",
            "If it prints not running, stop here and see the firewall guide below.",
        ]
    );
    assert_eq!(
        firewall::ZONE_NOTE,
        [
            "Where a command has ZONE, Warden could not find the firewalld zone",
            "of its source. Put that zone in place of ZONE in each command and",
            "in each check. To find the zone, see the firewall guide below.",
        ]
    );
    assert_eq!(
        firewall::RUN_ENABLE,
        [
            "Before the agent connects, run these commands as root on this",
            "Warden host, in this order:",
        ]
    );
    assert_eq!(
        firewall::RUN_DISABLE,
        "Run these commands as root on this Warden host, in this order:"
    );
    assert_eq!(
        firewall::ADD_NOTE,
        [
            "A command without --permanent opens the port now.",
            "A command with --permanent keeps it open after a reboot or reload.",
            "No reload is needed.",
        ]
    );
    assert_eq!(
        firewall::REMOVE_NOTE,
        [
            "A command without --permanent removes the rule now.",
            "A command with --permanent keeps it removed after a reboot or reload.",
            "No reload is needed.",
            "Another rule, in this zone or another, can still open the port.",
        ]
    );
    assert_eq!(
        firewall::CHECK,
        "To check, run these commands as root on this Warden host."
    );
    assert_eq!(firewall::CHECK_YES, "Each must print yes:");
    assert_eq!(firewall::CHECK_NO, "Each must print no:");
    assert_eq!(
        firewall::NOT_RUNNING_HEAD,
        "Firewall: firewalld is not running on this Warden host."
    );
    assert_eq!(
        firewall::NO_FIREWALL_CMD_HEAD,
        "Firewall: Warden found no firewall-cmd on this Warden host."
    );
    assert_eq!(firewall::SOURCE, "Source: ");
    assert_eq!(
        firewall::NOT_RUNNING_ENABLE_HEAD,
        "Warden changes no firewall rule. If another firewall runs on this"
    );
    assert_eq!(
        firewall::NOT_RUNNING_ENABLE_TAIL,
        [
            "Do this as root on this Warden host. The firewall guide has the",
            "commands for ufw and nftables. With no firewall, nothing is needed.",
        ]
    );
    assert_eq!(
        firewall::LATER_ENABLE,
        "firewalld commands, run this command on this Warden host:"
    );
    assert_eq!(
        firewall::NOT_RUNNING_DISABLE_TAIL,
        [
            "firewall that holds it. To close the port, remove that rule as root",
            "on this Warden host. The firewall guide has the commands for ufw",
            "and nftables.",
        ]
    );
    assert_eq!(
        firewall::LATER_DISABLE,
        [
            "If firewalld starts later, a rule added with --permanent applies",
            "again. Then, to get the commands that remove it, run this command",
            "on this Warden host:",
        ]
    );
    assert_eq!(
        firewall::SHARED_OFF,
        [
            "Agents cannot connect once the daemon applies the config, because",
            "/mcp is off. warden status shows whether agent access still runs.",
        ]
    );
    assert_eq!(
        firewall::SHARED_WRITTEN,
        "Once the reload succeeds, agents cannot connect, because /mcp is off."
    );
    assert_eq!(
        firewall::WRAP_NOTE,
        [
            "This window wraps long commands, and a mouse selection breaks them.",
            "To get each command on one line, run this command in a shell on",
            "this Warden host. It changes nothing and issues no new secret:",
        ]
    );
}

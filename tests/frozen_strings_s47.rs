//! an earlier release (Query Log Quick-Action UX) — T5 frozen-strings test.
//!
//! Pins byte-for-byte the three neutral footer messages introduced in
//! T2 (`QUERY_NOT_ACTIONABLE_*` in `src/tui/tabs/query_log.rs`).
//!
//! See the design notes §3 for the authoritative
//! status → message mapping the three strings implement.
//!
//! When a string MUST change for legitimate reasons (UX re-wording,
//! typo fix), update the literal here AND the §3 design-doc table in the
//! same commit. Byte-for-byte equality has no escape
//! hatch — that is the entire point of this trip-wire.

use purge_warden::tui::{
    QUERY_NOT_ACTIONABLE_LOCAL, QUERY_NOT_ACTIONABLE_REFUSED, QUERY_NOT_ACTIONABLE_UNKNOWN,
};

// ── an earlier release — neutral-status footer messages ────────────────────

#[test]
fn query_not_actionable_local_byte_for_byte() {
    assert_eq!(
        QUERY_NOT_ACTIONABLE_LOCAL,
        "Local DNS records are managed in the Local DNS tab."
    );
}

#[test]
fn query_not_actionable_refused_byte_for_byte() {
    // Note: em-dash (U+2014) between "rule" and "allow/deny".
    // Reworded when the tunneling shape gate was retired: the old text
    // claimed "before filtering", which is false for the post-filter
    // subdomain-rate refusals, and named no remedy.
    assert_eq!(
        QUERY_NOT_ACTIONABLE_REFUSED,
        "Refused by a security check, not by a filter rule — allow/deny do not apply. \
         False positive? warden security tunneling exempt <domain>"
    );
}

#[test]
fn query_not_actionable_unknown_byte_for_byte() {
    assert_eq!(
        QUERY_NOT_ACTIONABLE_UNKNOWN,
        "This query status is not actionable from the Query Log."
    );
}

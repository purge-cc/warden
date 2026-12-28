//! an earlier release (Lists Management) — SN3 frozen-strings test (R3).
//!
//! Pins every operator-facing string declared in
//! the design notes §2 SN3 byte-for-byte. The test
//! BLOCKS the `v0.4.6-lists-management` tag: if any const drifts from
//! the table, the tag step refuses to cut.
//!
//! Layout: one assertion per const + one substitution test per format
//! helper. The consts live in their respective home modules (see §2
//! SN3 "Status" column).
//!
//! When a string MUST change for legitimate reasons (ux re-wording,
//! typo fix), update the literal here AND the §2 SN3 table in the
//! design doc in the same commit, then add a §14.N delta-vs-intent
//! note documenting why the byte-for-byte pin slipped.

use purge_warden::cli::commands::rules::RULES_BATCH_DEFAULT_CONFIRM;
use purge_warden::config::schema::validator::{format_list_prune_warn, LIST_PRUNE_WARN};
use purge_warden::ipc::{format_rule_reload_batched, RULE_RELOAD_BATCHED};
use purge_warden::tui::LISTS_TAB_EMPTY;

// ── T2 — visibility surfaces ─────────────────────────────────────────

#[test]
fn lists_tab_empty_byte_for_byte() {
    assert_eq!(
        LISTS_TAB_EMPTY,
        "No blocklists configured. Run `warden blocklist add <id> --url <url>` to add one."
    );
}

// ── T3 — list↔profile assignment ergonomics ──────────────────────────
//
// `rule_dangling_ref_byte_for_byte` and
// `rule_dangling_ref_format_substitutes_id_n_and_list` were deleted with
// the const they pinned. Both are recorded here rather than removed
// silently, because a shrinking frozen suite is exactly the shape of an
// assertion someone dropped to make a build pass.
//
// The string recommended `--cascade`, a flag cli-h5 removed, and worded a
// refusal with no production emitter: the profile↔list join became tags,
// so no profile enumerates a blocklist id and the cross-reference the
// refusal reported cannot occur. Its second assertion above literally
// required the text to keep naming the deleted flag
// (`assert!(s.contains("--cascade"))`) — a pin holding a string to a lie.
//
// Retired deliberately, with the operator's decision, in the same commit
// as the const. See `src/cli/commands/blocklists.rs` for the full note.

// ── T4 — per-device overlay foundation ───────────────────────────────

#[test]
fn rule_reload_batched_byte_for_byte() {
    assert_eq!(
        RULE_RELOAD_BATCHED,
        "{n} rule changes batched in this reload window."
    );
}

#[test]
fn rule_reload_batched_format_substitutes_n() {
    assert_eq!(
        format_rule_reload_batched(7),
        "7 rule changes batched in this reload window."
    );
}

#[test]
fn list_prune_warn_byte_for_byte() {
    assert_eq!(
        LIST_PRUNE_WARN,
        "Device '{id}' has {n} rules (soft cap: 64). Run `warden device rules {id} prune` to clean up dead refs."
    );
}

#[test]
fn list_prune_warn_format_substitutes_id_and_n() {
    let s = format_list_prune_warn("pc-gioele", 70);
    assert!(s.contains("'pc-gioele'"), "{s}");
    assert!(s.contains("70 rules"), "{s}");
    assert!(s.contains("soft cap: 64"), "{s}");
    assert!(s.contains("warden device rules pc-gioele prune"), "{s}");
}

// ── T5 — confirmation of the default scope ───────────────────────────
//
// The other T5 texts (the applied, refused, undo and invalid-domain
// messages) were deleted with the rule writers that printed them. The
// refusal that took their place is pinned on the real program in
// `tests/cli_exit_code_fence.rs`.

#[test]
fn rules_batch_default_confirm_byte_for_byte() {
    assert_eq!(
        RULES_BATCH_DEFAULT_CONFIRM,
        "This affects every unknown device on your network. Type DEFAULT to confirm: "
    );
}

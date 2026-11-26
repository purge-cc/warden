//! Coverage guard: every CLI function that writes config must record the
//! write through the single audit seam [`persist_cli_mutation_audit`]. It is a
//! source scan, a sibling of the `tests/frozen_strings_*` suite, so a new
//! `warden <verb>` that changes config but forgets its audit line fails the
//! build instead of shrinking coverage without notice.
//!
//! Mechanism: per-function scan of the modules in [`SOURCES`]. A function is a
//! WRITER when its body calls one of [`WRITER_CALLS`]. An AUDIT HELPER is a
//! function of the same module that calls the seam and writes nothing. A
//! writer records its write when it calls the seam or a helper of its module.
//! Every writer must record unless it is listed with its reason:
//!
//! - [`AUDIT_DELEGATED`]: the record is written by the callers named with it,
//!   because the write sits in a helper that holds the caller's guard. Each
//!   caller must record.
//! - [`RETIRED_WRITERS`]: the body refuses before it writes, so the write is
//!   unreachable.
//!
//! Both lists are explicit so each exemption is a reviewed decision, and the
//! guard fails when an entry or a caller names a function the scan no longer
//! finds.
//!
//! The daemon's legacy IPC config writers cannot use the seam, which prints to
//! stderr, so a second scan of [`IPC_SOURCE`] requires each of them to call
//! [`IPC_RECORD`].

/// Command modules and the TUI that can mutate config.
const SOURCES: &[(&str, &str)] = &[
    ("rules.rs", include_str!("../src/cli/commands/rules.rs")),
    ("rewrite.rs", include_str!("../src/cli/commands/rewrite.rs")),
    (
        "local_dns.rs",
        include_str!("../src/cli/commands/local_dns.rs"),
    ),
    (
        "blocklists.rs",
        include_str!("../src/cli/commands/blocklists.rs"),
    ),
    ("devices.rs", include_str!("../src/cli/commands/devices.rs")),
    ("groups.rs", include_str!("../src/cli/commands/groups.rs")),
    ("labels.rs", include_str!("../src/cli/commands/labels.rs")),
    ("subnets.rs", include_str!("../src/cli/commands/subnets.rs")),
    ("lists.rs", include_str!("../src/cli/commands/lists.rs")),
    (
        "schedules.rs",
        include_str!("../src/cli/commands/schedules.rs"),
    ),
    (
        "security.rs",
        include_str!("../src/cli/commands/security.rs"),
    ),
    (
        "lists_knobs.rs",
        include_str!("../src/cli/commands/lists_knobs.rs"),
    ),
    ("token.rs", include_str!("../src/cli/commands/token.rs")),
    (
        "credential.rs",
        include_str!("../src/cli/commands/credential.rs"),
    ),
    (
        "agent/cert.rs",
        include_str!("../src/cli/commands/agent/cert.rs"),
    ),
    (
        "config/edit.rs",
        include_str!("../src/cli/commands/config/edit.rs"),
    ),
    (
        "config/restore.rs",
        include_str!("../src/cli/commands/config/restore.rs"),
    ),
    (
        "config/relocate.rs",
        include_str!("../src/cli/commands/config/relocate.rs"),
    ),
    (
        "config/recover.rs",
        include_str!("../src/cli/commands/config/recover.rs"),
    ),
    ("tui/mod.rs", include_str!("../src/tui/mod.rs")),
];

/// The calls through which a CLI function writes the config tree. Restore and
/// relocate count from their locked entry points, below which the policy
/// transaction and the renames run; recover counts from the abandon, which
/// writes the transaction's terminal receipt.
const WRITER_CALLS: &[&str] = &[
    "write_value_validated_locked(",
    "write_values_validated_locked(",
    "commit_prevalidated_single_write(",
    "hardened_atomic_write",
    "hardened_atomic_create_only_at(",
    "restore_staged_locked(",
    "relocate_locked(",
    "abandon_active(",
];

/// The audit seam.
const SEAM: &str = "persist_cli_mutation_audit";

/// Fewest writer functions the scan must find. Fewer means a writer call was
/// renamed and the scan lost it.
const MIN_WRITERS: usize = 47;

/// Writers whose record is written by each of the callers listed with them.
const AUDIT_DELEGATED: &[(&str, &[&str])] = &[
    (
        "devices.rs::apply_set_inline_locked",
        &[
            "devices.rs::run_set",
            "devices.rs::run_block",
            "devices.rs::run_unblock",
        ],
    ),
    (
        "blocklists.rs::run_add_silent_with_direction_locked",
        &["blocklists.rs::run_add_silent_with_direction"],
    ),
    // Through the emit_audit closure each caller passes.
    (
        "blocklists.rs::set_kind_write",
        &[
            "blocklists.rs::run_set_kind_with_ack",
            "blocklists.rs::set_kind_without_reload",
        ],
    ),
    // After the staged writes; each caller records the removal.
    (
        "blocklists.rs::write_locked",
        &[
            "blocklists.rs::run_remove_silent_locked",
            "lists.rs::run_remove",
        ],
    ),
    // After the transaction.
    (
        "blocklists.rs::commit_config",
        &["blocklists.rs::run_import_local"],
    ),
    // The managed list body, recorded with the config after the transaction.
    (
        "blocklists.rs::publish_body",
        &["blocklists.rs::run_import_local"],
    ),
    // The quiet record lists the pruned ids and their files.
    (
        "schedules.rs::prune_expired_schedules_locked",
        &["devices.rs::run_quiet"],
    ),
    (
        "token.rs::write_token_hash_to_master",
        &["token.rs::run_generate", "token.rs::run_regenerate"],
    ),
    // apply_list_edit for a promote.
    (
        "tui/mod.rs::remove_source_from_master_locked",
        &[
            "tui/mod.rs::remove_source_from_master",
            "tui/mod.rs::apply_list_edit",
        ],
    ),
];

/// The silent TUI worker path of `set_kind_write` appends its record through
/// the writer itself, so that an audit failure prints nothing on the screen.
const DIRECT_APPEND: &str = "append_cli_mutation";

/// Writers that call `reject_legacy_rule_write()?` before they write: the
/// legacy rule store is retired, so the write is unreachable.
const RETIRED_WRITERS: &[&str] = &[
    "rules.rs::add_inner_locked",
    "rules.rs::remove_inner_matching_locked",
    "rules.rs::move_admin_rule_without_reload",
    "rules.rs::remove_admin_rule_by_id_without_reload",
    "rules.rs::undo_inner_locked",
    "rules.rs::prune_inner_locked",
];

/// Split a source file into `(fn_name, fn_body)` pairs, scanning only
/// non-test code (everything before the `#[cfg(test)] mod tests` block).
/// Body is captured by brace-balancing from the signature's opening brace.
/// A declaration without a body (a trait method) is skipped.
fn functions(src: &str) -> Vec<(String, String)> {
    let scan = match src.find("#[cfg(test)]\nmod tests") {
        Some(i) => &src[..i],
        None => src,
    };
    let bytes = scan.as_bytes();
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = scan[cursor..].find("fn ") {
        let fn_kw = cursor + rel;
        cursor = fn_kw + 3;
        // Word-boundary before `fn` so we skip `fn` inside identifiers.
        let boundary_ok = fn_kw == 0
            || !scan[..fn_kw]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if !boundary_ok {
            continue;
        }
        let after = &scan[cursor..];
        let name: String = after
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            continue;
        }
        // Real definitions are followed by `(` (args) or `<` (generics);
        // this filters the word "fn" appearing in comments / prose.
        let next = after[name.len()..].trim_start().chars().next();
        if !matches!(next, Some('(') | Some('<')) {
            continue;
        }
        // The body opens at the first `{` outside the argument list; a `;`
        // there first ends a declaration.
        let mut nesting = 0i32;
        let mut body_start = None;
        for (k, &b) in bytes[fn_kw..].iter().enumerate() {
            match b {
                b'(' | b'[' => nesting += 1,
                b')' | b']' => nesting -= 1,
                b';' if nesting == 0 => break,
                b'{' if nesting == 0 => {
                    body_start = Some(fn_kw + k);
                    break;
                }
                _ => {}
            }
        }
        let Some(body_start) = body_start else {
            continue;
        };
        let mut depth = 0i32;
        let mut end = body_start;
        for (k, &b) in bytes[body_start..].iter().enumerate() {
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    end = body_start + k + 1;
                    break;
                }
            }
        }
        out.push((name, scan[body_start..end].to_string()));
    }
    out
}

/// Whether `body` calls the function `name`.
fn calls(body: &str, name: &str) -> bool {
    body.match_indices(name).any(|(i, _)| {
        !body[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_')
            && body[i + name.len()..].starts_with('(')
    })
}

fn writes(body: &str) -> bool {
    WRITER_CALLS.iter().any(|call| body.contains(call))
}

/// Every function in [`SOURCES`] as `(module::name, body, records)`.
fn scanned() -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    for (file, src) in SOURCES {
        let functions = functions(src);
        let helpers: Vec<&str> = functions
            .iter()
            .filter(|(_, body)| !writes(body) && calls(body, SEAM))
            .map(|(name, _)| name.as_str())
            .collect();
        for (name, body) in &functions {
            let records = calls(body, SEAM) || helpers.iter().any(|helper| calls(body, helper));
            out.push((format!("{file}::{name}"), body.clone(), records));
        }
    }
    out
}

/// Every writer in [`SOURCES`] as `(module::name, body, records)`.
fn writers() -> Vec<(String, String, bool)> {
    scanned()
        .into_iter()
        .filter(|(_, body, _)| writes(body))
        .collect()
}

fn delegated(key: &str) -> bool {
    AUDIT_DELEGATED.iter().any(|(writer, _)| *writer == key)
}

#[test]
fn every_config_writer_routes_through_the_audit_seam() {
    let offenders: Vec<String> = writers()
        .into_iter()
        .filter(|(key, body, records)| {
            !records
                && !delegated(key)
                && !(RETIRED_WRITERS.contains(&key.as_str())
                    && body.contains("reject_legacy_rule_write()?"))
        })
        .map(|(key, ..)| key)
        .collect();
    assert!(
        offenders.is_empty(),
        "these CLI fns write config but do not route through the audit seam.\n\
         Fix one of two ways: add a `persist_cli_mutation_audit` emit; or, if \
         the caller that holds the guard records on their behalf, add the key \
         to AUDIT_DELEGATED with that caller:\n  {}",
        offenders.join("\n  ")
    );
}

#[test]
fn every_delegated_caller_records() {
    let scanned = scanned();
    let silent: Vec<String> = AUDIT_DELEGATED
        .iter()
        .flat_map(|(writer, callers)| callers.iter().map(move |caller| (writer, caller)))
        .filter(|(_, caller)| {
            !scanned.iter().any(|(key, body, records)| {
                key == *caller && (*records || calls(body, DIRECT_APPEND))
            })
        })
        .map(|(writer, caller)| format!("{caller} (for {writer})"))
        .collect();
    assert!(
        silent.is_empty(),
        "these callers are named in AUDIT_DELEGATED but write no record. Add \
         the `persist_cli_mutation_audit` emit back, or name the caller that \
         records:\n  {}",
        silent.join("\n  ")
    );
}

#[test]
fn every_exemption_names_a_scanned_function() {
    let found: Vec<String> = writers().into_iter().map(|(key, ..)| key).collect();
    let functions: Vec<String> = scanned().into_iter().map(|(key, ..)| key).collect();
    let mut stale: Vec<&str> = AUDIT_DELEGATED
        .iter()
        .map(|(writer, _)| *writer)
        .chain(RETIRED_WRITERS.iter().copied())
        .filter(|key| !found.iter().any(|writer| writer == key))
        .collect();
    stale.extend(
        AUDIT_DELEGATED
            .iter()
            .flat_map(|(_, callers)| callers.iter().copied())
            .filter(|caller| !functions.iter().any(|function| function == caller)),
    );
    assert!(
        stale.is_empty(),
        "these exemptions name no writer, or these callers no function, the \
         scan finds. Give a renamed function its new name; drop the entry of \
         a function that no longer writes:\n  {}",
        stale.join("\n  ")
    );
}

#[test]
fn writer_scan_finds_at_least_min_writers() {
    let found = writers().len();
    assert!(
        found >= MIN_WRITERS,
        "the scan found {found} writer functions, fewer than MIN_WRITERS \
         ({MIN_WRITERS}). If a writer call was renamed, add its new name to \
         WRITER_CALLS. If writers were merged into shared functions on \
         purpose, lower MIN_WRITERS to the new count."
    );
}

/// The daemon module whose IPC handlers write config.
const IPC_SOURCE: &str = include_str!("../src/ipc/socket_server.rs");

/// The node lifecycle apply. An IPC handler writes the config tree through
/// it or through one of the CLI [`WRITER_CALLS`].
const IPC_LIFECYCLE_APPLY: &str = "apply_with_active_pair(";

/// The helper an IPC writer records through.
const IPC_RECORD: &str = "append_ipc_record";

/// Fewest IPC writer functions the scan must find: the seven handlers and
/// `handle_nodes_apply`.
const MIN_IPC_WRITERS: usize = 8;

/// Every function of [`IPC_SOURCE`] that writes the config tree.
fn ipc_writers() -> Vec<(String, String)> {
    functions(IPC_SOURCE)
        .into_iter()
        .filter(|(_, body)| writes(body) || body.contains(IPC_LIFECYCLE_APPLY))
        .collect()
}

#[test]
fn every_ipc_config_writer_records() {
    let offenders: Vec<String> = ipc_writers()
        .into_iter()
        .filter(|(_, body)| !calls(body, IPC_RECORD))
        .map(|(name, _)| format!("socket_server.rs::{name}"))
        .collect();
    assert!(
        offenders.is_empty(),
        "these IPC fns write config but append no audit record. Call \
         `append_ipc_record` once the config guard is released:\n  {}",
        offenders.join("\n  ")
    );
}

#[test]
fn ipc_writer_scan_finds_at_least_min_writers() {
    let found = ipc_writers().len();
    assert!(
        found >= MIN_IPC_WRITERS,
        "the scan found {found} IPC writer functions, fewer than \
         MIN_IPC_WRITERS ({MIN_IPC_WRITERS}). If a writer call was renamed, \
         put its new name in WRITER_CALLS or IPC_LIFECYCLE_APPLY. If writers \
         were merged on purpose, lower MIN_IPC_WRITERS to the new count."
    );
}

#[test]
fn audit_seam_defined_once_outside_command_modules() {
    // The policy seam lives in exactly one place (audit_emit.rs). A command
    // module re-defining `fn persist_cli_mutation_audit` would reintroduce
    // the per-verb failure-handling drift this guard exists to prevent
    // (audit-02).
    for (file, src) in SOURCES {
        assert!(
            !src.contains("fn persist_cli_mutation_audit"),
            "{file} defines its own persist_cli_mutation_audit — the seam must \
             live only in cli/commands/audit_emit.rs"
        );
    }
    let seam = include_str!("../src/cli/commands/audit_emit.rs");
    assert_eq!(
        seam.matches("pub fn persist_cli_mutation_audit").count(),
        1,
        "audit_emit.rs must define the audit seam exactly once"
    );
}

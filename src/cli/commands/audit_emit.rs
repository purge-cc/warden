//! The single CLI-mutation audit seam.
//!
//! Every `warden <verb>` that writes config routes its per-mutation
//! [`AuditEvent::CliMutation`](crate::config::audit::AuditEvent::CliMutation)
//! record through [`persist_cli_mutation_audit`] — one emit path, one
//! failure policy — so audit coverage cannot silently drift per-verb.
//! `warden config restore` writes an
//! [`AuditEvent::Restore`](crate::config::audit::AuditEvent::Restore) record
//! through the same seam. The companion coverage guard
//! `tests/cli_audit_coverage_guard.rs` fails the build if a config-writing
//! verb forgets to call this.
//!
//! Failure policy: the config write has already landed on disk
//! by the time this runs — verbs emit AFTER `validate_or_revert`. A failed
//! audit append is therefore an observability gap, not a write failure to
//! propagate: surfacing it as a non-zero exit would falsely tell the
//! operator the change failed and invite a re-run. So we warn LOUD
//! (`tracing::warn` + stderr) and return — the mutation stands, the
//! operator is told it went unrecorded. This is the "visibility fix, not a
//! new trust boundary" stance previously local to the local-dns verbs,
//! now applied uniformly.

use std::path::Path;

use crate::config::audit::{AuditRecord, AuditWriter};

use super::audit::audit_log_path_for;

/// Emit one CLI-mutation audit record for a config write rooted at
/// `config_path`. `build` is invoked only once the writer opens, so callers
/// may move the mutation context into it freely.
///
/// Never propagates: on any audit I/O error the change (already on disk) is
/// kept and the operator is warned on stderr that it went unrecorded. See
/// the module doc for the rationale.
///
/// Run as root, it appends only to a log that already exists as a regular
/// file: the writer creates a missing log owned by whoever runs it, and a
/// root-owned log stops the daemon from opening it at boot. The record is
/// then skipped with a warning.
pub fn persist_cli_mutation_audit(config_path: &Path, build: impl FnOnce() -> AuditRecord) {
    // SAFETY: geteuid() takes no arguments and cannot fail.
    persist_as(config_path, unsafe { libc::geteuid() }, build);
}

/// [`persist_cli_mutation_audit`] for a process whose effective uid is `euid`.
fn persist_as(config_path: &Path, euid: u32, build: impl FnOnce() -> AuditRecord) {
    let path = audit_log_path_for(config_path);
    if euid == 0 && !std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_file()) {
        tracing::warn!(
            path = %path.display(),
            "cli mutation audit: no audit log yet (change is applied but UNAUDITED)"
        );
        eprintln!(
            "warning: config change applied but NOT recorded: no audit log at {} \
             (the daemon creates it when it starts)",
            path.display()
        );
        return;
    }
    let writer = match AuditWriter::open(path.clone()) {
        Ok(w) => w,
        Err(e) => {
            tracing::warn!(
                error = %e,
                path = %path.display(),
                "cli mutation audit: cannot open writer (change is applied but UNAUDITED)"
            );
            eprintln!(
                "warning: config change applied but NOT recorded in the audit log ({}): {e}",
                path.display()
            );
            return;
        }
    };
    let record = build();
    if let Err(e) = writer.append(&record) {
        tracing::warn!(
            error = %e,
            path = %path.display(),
            "cli mutation audit: append failed (change is applied but UNAUDITED)"
        );
        eprintln!(
            "warning: config change applied but NOT recorded in the audit log ({}): {e}",
            path.display()
        );
    }
}

/// uid of the invoking operator, for the audit `uid` field. The CLI process
/// is short-lived and runs as the operator, so this reflects who ran the
/// verb (not the daemon runtime uid).
pub fn current_uid() -> Option<u32> {
    // SAFETY: getuid() takes no arguments, cannot fail, and cannot alias.
    Some(unsafe { libc::getuid() })
}

/// The newest record of the audit log for `config_path`.
#[cfg(test)]
pub(crate) fn last_record(config_path: &Path) -> AuditRecord {
    let (line, record) = crate::config::audit::tail(&audit_log_path_for(config_path), 1)
        .unwrap()
        .pop()
        .expect("the audit log has a record");
    record.unwrap_or_else(|e| panic!("{line}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::audit::{AuditEvent, AuditResult};

    #[test]
    fn root_run_records_only_into_an_existing_log() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config.toml");
        let log = audit_log_path_for(&config);
        let record = || AuditRecord::new(AuditEvent::CliMutation, AuditResult::Ok);

        persist_as(&config, 0, || panic!("no record is built without a log"));
        assert!(!log.exists(), "root must not create the audit log");
        assert!(!log.parent().unwrap().exists());

        persist_as(&config, 1000, record);
        assert_eq!(last_record(&config).event, AuditEvent::CliMutation);

        persist_as(&config, 0, || record().with_action("as.root"));
        assert_eq!(last_record(&config).action.as_deref(), Some("as.root"));

        // A symlink in place of the log is no log.
        std::fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("elsewhere"), &log).unwrap();
        persist_as(&config, 0, || panic!("no record is built without a log"));
        assert!(!tmp.path().join("elsewhere").exists());
    }

    #[test]
    fn alias_run_records_into_the_canonical_log() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(root.join("real")).unwrap();
        std::fs::create_dir_all(root.join("alias")).unwrap();
        let master = root.join("real/config.toml");
        std::fs::write(&master, "").unwrap();
        let alias = root.join("alias/config.toml");
        std::os::unix::fs::symlink(&master, &alias).unwrap();

        persist_as(&alias, 1000, || {
            AuditRecord::new(AuditEvent::CliMutation, AuditResult::Ok).with_action("via.alias")
        });
        assert_eq!(last_record(&master).action.as_deref(), Some("via.alias"));
        assert!(!root.join("alias/audit").exists());
    }
}

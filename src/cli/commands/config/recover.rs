//! `warden config recover`: show an interrupted policy transaction that
//! normal recovery refuses, and abandon it offline.

use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context};

use crate::cli::commands::audit_emit::{current_uid, persist_cli_mutation_audit};
use crate::config::audit::{AuditEvent, AuditRecord, AuditResult};
use crate::config::migration_journal::{self, FenceState};
use crate::config::policy_transaction::{self, ActiveReport, ReceiptStore, RecoveryOutcome};
use crate::config::{runtime_lease, state_dir, write_lock};
use crate::tui::text::terminal_safe;

const NOTHING_TO_DO: &str = "No interrupted policy transaction. Nothing to do.";

/// Print the interrupted transaction, or with `abandon` settle it when normal
/// recovery refuses. Runs only with the daemon stopped.
pub fn run_recover(config_path: &Path, pid_file: &Path, abandon: bool) -> anyhow::Result<()> {
    let lease = runtime_lease::acquire_for_migration(config_path, pid_file)?;
    let (root, report, transaction) = {
        let guard = write_lock::acquire_for_migration(config_path)?;
        lease.verify_migration_tree(&guard)?;
        let state = state_dir::open_for_migration(&guard)?;
        if !abandon {
            // The preview never creates the receipt store.
            let Some(receipts) = ReceiptStore::open_existing(&state, &guard)? else {
                ensure!(
                    migration_journal::inspect(guard.tree_io())? == FenceState::Absent,
                    "an interrupted policy transaction exists, but its receipt store is missing from {}; `warden config recover --abandon` runs normal recovery, which creates it",
                    state_dir::for_config_parent(&guard.identity().root)
                        .join(policy_transaction::RECEIPT_DIR)
                        .display()
                );
                println!("{NOTHING_TO_DO}");
                return Ok(());
            };
            match policy_transaction::inspect_active(&guard, &receipts)? {
                Some(report) => print_report(&report),
                None => println!("{NOTHING_TO_DO}"),
            }
            return Ok(());
        }
        let receipts = ReceiptStore::open(&state, &guard)?;
        let refusal = match policy_transaction::recover_active(&guard, &receipts) {
            Ok(outcome) => return print_recovered(outcome),
            Err(error) => error,
        };
        println!(
            "Normal recovery refused: {}",
            terminal_safe(&format!("{refusal:#}"))
        );
        let report = policy_transaction::inspect_active(&guard, &receipts)?
            .context("the interrupted transaction disappeared after recovery refused")?;
        print_report(&report);
        let receipt = policy_transaction::abandon_active(&guard, &receipts)?
            .context("the interrupted transaction disappeared before the abandon")?;
        (
            guard.identity().root.clone(),
            report,
            receipt.transaction_id,
        )
    };
    // The audit writer takes its own locks, so the config write lock is
    // released first; the runtime lease still keeps the daemon out.
    let files: Vec<PathBuf> = report.drift.iter().map(|path| root.join(path)).collect();
    let target = transaction.clone();
    persist_cli_mutation_audit(config_path, move || {
        AuditRecord::new(AuditEvent::CliMutation, AuditResult::Ok)
            .with_uid(current_uid())
            .with_action("config.recover.abandon")
            .with_target_id(target)
            .with_files(files)
    });
    println!(
        "Abandoned transaction {transaction}: recorded {}. Every member file is kept as it is.",
        report.abandon.as_deref().unwrap_or("its terminal state")
    );
    if !report.drift.is_empty() {
        println!(
            "Members that do not hold the recorded state: {}",
            terminal_safe(&report.drift.join(", "))
        );
    }
    println!("Run `warden config lint` before you start the daemon.");
    Ok(())
}

fn print_recovered(outcome: RecoveryOutcome) -> anyhow::Result<()> {
    match outcome {
        RecoveryOutcome::Absent => println!("{NOTHING_TO_DO}"),
        RecoveryOutcome::SetupRemoved => {
            println!(
                "Normal recovery removed an interrupted transaction setup. Nothing was abandoned."
            );
        }
        RecoveryOutcome::Recovered(receipt) => println!(
            "Normal recovery finished transaction {} as {:?}. Nothing was abandoned.",
            receipt.transaction_id, receipt.persistence
        ),
        RecoveryOutcome::LegacyActive => {
            bail!("an interrupted v3-to-v4 migration requires `warden migrate v3-to-v4` recovery")
        }
    }
    Ok(())
}

fn print_report(report: &ActiveReport) {
    let receipt = &report.receipt;
    println!("Interrupted policy transaction, phase {}", report.phase);
    println!("  receipt:    {}", receipt.transaction_id);
    println!("  actor:      {}", terminal_safe(&receipt.actor));
    println!("  request id: {}", terminal_safe(&receipt.request_id));
    println!("  operation:  {}", terminal_safe(&receipt.operation));
    println!("  members:");
    for member in &report.members {
        println!(
            "    {}: {}",
            terminal_safe(&member.path),
            member.state.as_str()
        );
        println!(
            "      expected before {}, after {}; found {}",
            digest(member.before_digest.as_deref()),
            digest(member.after_digest.as_deref()),
            digest(member.found_digest.as_deref())
        );
    }
    match &report.abandon {
        Some(phase) => println!(
            "If normal recovery refuses, `warden config recover --abandon` records {phase} and keeps every member file as it is."
        ),
        None => println!("The transaction never published; normal recovery removes it."),
    }
}

fn digest(value: Option<&str>) -> String {
    value.map_or_else(|| "none".to_owned(), |digest| format!("sha256:{digest}"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;

    use super::*;
    use crate::config::migration_journal::{JOURNAL_NAME, TXN_DIR_NAME};
    use crate::config::policy_revision::{
        PolicyMemberKind, PolicyRevisionInventory, PolicyRevisionMember,
    };
    use crate::config::policy_transaction::{Persistence, TransactionRequest};

    const MASTER: &str = "schema_version = 5\n\n[server]\nlisten = \"127.0.0.1:15353\"\ndefault_profile = \"default\"\n\n[profiles.default]\ndisplay_name = \"Default\"\ntags = [\"uncategorized\"]\n\n[upstream]\nservers = [\"192.0.2.1:53\"]\n";
    const EDIT: &str = "# operator edit\n";

    fn inventory(master: &str) -> PolicyRevisionInventory {
        PolicyRevisionInventory::new(vec![PolicyRevisionMember::present(
            PolicyMemberKind::Master,
            PathBuf::from("config.toml"),
            master.as_bytes().to_vec(),
        )
        .unwrap()])
        .unwrap()
    }

    /// A node whose policy write published its intent and stopped before commit.
    fn interrupted() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        let master = root.path().join("config.toml");
        fs::write(&master, MASTER).unwrap();
        let before = inventory(MASTER);
        let after = inventory(&format!("{MASTER}# after\n"));
        let guard = write_lock::acquire_for_migration(&master).unwrap();
        let receipts =
            ReceiptStore::open(&state_dir::open_for_migration(&guard).unwrap(), &guard).unwrap();
        let request = TransactionRequest {
            request_id: "request-1".into(),
            actor: "operator-1".into(),
            origin: "cli".into(),
            operation: "import".into(),
            payload: Vec::new(),
            expected_revision: before.revision(),
            source_schema: 5,
            target_schema: 5,
        };
        policy_transaction::fail_after_prepared_for_test();
        assert!(
            policy_transaction::prepare(&guard, &receipts, &request, &before, &after, || Ok(()))
                .is_err()
        );
        assert!(root.path().join(TXN_DIR_NAME).exists());
        root
    }

    fn persistence(master: &Path) -> Persistence {
        let guard = write_lock::acquire_for_migration(master).unwrap();
        let receipts =
            ReceiptStore::open(&state_dir::open_for_migration(&guard).unwrap(), &guard).unwrap();
        policy_transaction::lookup_receipt(&guard, &receipts, "operator-1", "request-1")
            .unwrap()
            .unwrap()
            .persistence
    }

    fn abandon_lines(master: &Path) -> Vec<String> {
        fs::read_to_string(crate::cli::commands::audit::audit_log_path_for(master))
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains("config.recover.abandon"))
            .map(str::to_owned)
            .collect()
    }

    /// Bytes of the master and of every transaction, receipt and undo entry.
    fn transaction_state(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        let mut state = BTreeMap::new();
        let master = root.join("config.toml");
        state.insert(master.clone(), Some(fs::read(master).unwrap()));
        let mut pending: Vec<PathBuf> = [
            TXN_DIR_NAME,
            policy_transaction::RECEIPT_DIR,
            policy_transaction::STORE_DIR_NAME,
        ]
        .iter()
        .map(|name| root.join(name))
        .filter(|path| path.exists())
        .collect();
        while let Some(directory) = pending.pop() {
            for entry in fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                if fs::symlink_metadata(&path).unwrap().is_dir() {
                    pending.push(path.clone());
                    state.insert(path, None);
                } else {
                    let bytes = fs::read(&path).unwrap();
                    state.insert(path, Some(bytes));
                }
            }
        }
        state
    }

    #[test]
    fn recover_refuses_while_pid_lease_held() {
        let root = interrupted();
        let master = root.path().join("config.toml");
        let pid = root.path().join("warden.pid");
        let _daemon = crate::cli::commands::pid::acquire_pid_lock(&pid).unwrap();
        let before = transaction_state(root.path());
        for abandon in [false, true] {
            let error = format!("{:#}", run_recover(&master, &pid, abandon).unwrap_err());
            assert!(error.contains("NodeNotOffline"), "{error}");
        }
        assert_eq!(transaction_state(root.path()), before);
    }

    #[test]
    fn preview_changes_nothing() {
        let root = interrupted();
        let master = root.path().join("config.toml");
        fs::write(&master, format!("{MASTER}{EDIT}")).unwrap();
        let before = transaction_state(root.path());
        run_recover(&master, &root.path().join("warden.pid"), false).unwrap();
        assert_eq!(transaction_state(root.path()), before);
        assert!(abandon_lines(&master).is_empty());
    }

    #[test]
    fn abandon_when_recovery_succeeds_abandons_nothing() {
        let root = interrupted();
        let master = root.path().join("config.toml");
        run_recover(&master, &root.path().join("warden.pid"), true).unwrap();
        assert!(!root.path().join(TXN_DIR_NAME).exists());
        assert_eq!(fs::read_to_string(&master).unwrap(), MASTER);
        assert_eq!(persistence(&master), Persistence::Aborted);
        assert!(abandon_lines(&master).is_empty());
    }

    #[test]
    fn abandon_then_boot_recovery_succeeds() {
        let root = interrupted();
        let master = root.path().join("config.toml");
        let edited = format!("{MASTER}{EDIT}");
        fs::write(&master, &edited).unwrap();
        let refusal = format!(
            "{:#}",
            crate::cli::commands::start::recover_policy_transaction_before_load(&master)
                .unwrap_err()
        );
        assert!(refusal.contains("`warden config recover`"), "{refusal}");

        run_recover(&master, &root.path().join("warden.pid"), true).unwrap();
        assert_eq!(fs::read_to_string(&master).unwrap(), edited);
        assert!(!root.path().join(TXN_DIR_NAME).exists());
        crate::cli::commands::start::recover_policy_transaction_before_load(&master).unwrap();
        assert_eq!(persistence(&master), Persistence::Aborted);
        let lines = abandon_lines(&master);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("config.toml"), "{}", lines[0]);
    }

    #[test]
    fn preview_on_a_fresh_tree_creates_no_receipt_store() {
        let root = tempfile::tempdir().unwrap();
        let master = root.path().join("config.toml");
        fs::write(&master, MASTER).unwrap();
        let before = transaction_state(root.path());
        run_recover(&master, &root.path().join("warden.pid"), false).unwrap();
        assert_eq!(transaction_state(root.path()), before);
        assert!(!root.path().join(policy_transaction::RECEIPT_DIR).exists());
    }

    #[test]
    fn abandon_refusal_names_the_reason_and_changes_nothing() {
        let root = interrupted();
        let master = root.path().join("config.toml");
        fs::write(&master, format!("{MASTER}{EDIT}")).unwrap();
        fs::File::options()
            .write(true)
            .open(root.path().join(TXN_DIR_NAME).join(JOURNAL_NAME))
            .unwrap()
            .set_len(16)
            .unwrap();
        let before = transaction_state(root.path());
        let error = format!(
            "{:#}",
            run_recover(&master, &root.path().join("warden.pid"), true).unwrap_err()
        );
        assert!(
            error.contains("invalid migration format discriminator"),
            "{error}"
        );
        assert_eq!(transaction_state(root.path()), before);
        assert!(abandon_lines(&master).is_empty());
    }

    #[test]
    fn abandon_unblocks_a_drifted_schema_migration() {
        use crate::config::migration::v4_to_v5;

        const SCHEMA4: &str = "schema_version = 4\n\n[server]\ndefault_profile = \"base\"\n\n[profiles.base]\ndisplay_name = \"Base\"\nadmin_rules = [\"deny-example\"]\n\n[[admin_rules]]\nid = \"deny-example\"\nrule = \"||example.test^\"\n\n[upstream]\nservers = [\"192.0.2.1:53\"]\n";
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("packs")).unwrap();
        let master = root.path().join("config.toml");
        let pid = root.path().join("warden.pid");
        fs::write(&master, SCHEMA4).unwrap();
        let planned = v4_to_v5::plan(&master, None).unwrap();
        policy_transaction::fail_after_prepared_for_test();
        assert!(
            v4_to_v5::apply_with_pid_file(&master, &pid, &planned, &planned.plan_hash).is_err()
        );
        let edited = format!("{SCHEMA4}{EDIT}");
        fs::write(&master, &edited).unwrap();
        let migration = {
            let guard = write_lock::acquire_for_migration(&master).unwrap();
            let receipts =
                ReceiptStore::open(&state_dir::open_for_migration(&guard).unwrap(), &guard)
                    .unwrap();
            policy_transaction::inspect_active(&guard, &receipts)
                .unwrap()
                .unwrap()
                .receipt
        };

        run_recover(&master, &pid, true).unwrap();
        assert_eq!(fs::read_to_string(&master).unwrap(), edited);
        crate::cli::commands::start::recover_policy_transaction_before_load(&master).unwrap();
        {
            let guard = write_lock::acquire_for_migration(&master).unwrap();
            let receipts =
                ReceiptStore::open(&state_dir::open_for_migration(&guard).unwrap(), &guard)
                    .unwrap();
            let receipt = policy_transaction::lookup_receipt(
                &guard,
                &receipts,
                &migration.actor,
                &migration.request_id,
            )
            .unwrap()
            .unwrap();
            assert_eq!(receipt.persistence, Persistence::Aborted);
        }
        assert_eq!(
            v4_to_v5::finalize_with_pid_file(&master, &pid, &migration.transaction_id).unwrap(),
            v4_to_v5::FinalizeResultV1::Finalized {
                receipt_id: migration.transaction_id.clone()
            }
        );
        let replanned = v4_to_v5::plan(&master, None).unwrap();
        let applied =
            v4_to_v5::apply_with_pid_file(&master, &pid, &replanned, &replanned.plan_hash).unwrap();
        assert_eq!(applied.persistence, "committed");
    }
}

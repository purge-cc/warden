use super::*;
use std::fs;
use std::os::unix::fs::symlink;

fn test_receipts(guard: &MigrationWriteLock) -> ReceiptStore {
    let path = guard.tree_io().identity.root.join("node-data");
    fs::create_dir_all(&path).unwrap();
    ReceiptStore::open(&File::open(path).unwrap(), guard).unwrap()
}

fn prepare<'g>(
    guard: &'g MigrationWriteLock,
    request: &TransactionRequest,
    before: &PolicyRevisionInventory,
    after: &PolicyRevisionInventory,
    validate: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<PrepareOutcome<'g>> {
    super::prepare(
        guard,
        &test_receipts(guard),
        request,
        before,
        after,
        validate,
    )
}

/// The failure a receipt keeps for a graph that no longer validates
/// holds a TOML syntax error's line number, not the config line it
/// quotes.
#[test]
fn a_graph_failure_holds_no_quoted_config_line() {
    use crate::config::error::{ConfigError, ErrorContext};
    let reason = "toml parse error: TOML parse error at line 4, column 22\n  |\n\
                  4 | note = \"marker-7f3a\" oops\n  |                      ^\n\
                  expected newline";
    let error = graph_validation_error(vec![ConfigError::Parse(ErrorContext::new(reason))]);
    let text = format!("{error:#}");
    assert!(
        text.starts_with("RevisionConflict: effective policy graph no longer validates: "),
        "{text}"
    );
    assert!(!text.contains("marker-7f3a"), "{text}");
    assert!(text.contains("line 4"), "{text}");
}

#[test]
fn transaction_identity_refuses_bidi_marks() {
    for mark in ['\u{061C}', '\u{200F}', '\u{202E}', '\u{2066}'] {
        let actor = format!("mcp:cred{mark}1");
        let error =
            validate_request_fields([actor.as_str(), "req", "mcp", "op"], b"", 5, 5).unwrap_err();
        assert_eq!(error.to_string(), "invalid transaction identity");
    }
    validate_request_fields(["mcp:cred-1", "req", "mcp", "op"], b"", 5, 5).unwrap();
}

fn apply(
    guard: &MigrationWriteLock,
    request: &TransactionRequest,
    before: &PolicyRevisionInventory,
    after: &PolicyRevisionInventory,
    validate: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<BaseReceipt> {
    super::apply(
        guard,
        &test_receipts(guard),
        request,
        before,
        after,
        validate,
    )
}

fn lookup_receipt(
    guard: &MigrationWriteLock,
    actor: &str,
    request_id: &str,
) -> anyhow::Result<Option<BaseReceipt>> {
    super::lookup_receipt(guard, &test_receipts(guard), actor, request_id)
}

fn recover_active(guard: &MigrationWriteLock) -> anyhow::Result<RecoveryOutcome> {
    super::recover_active(guard, &test_receipts(guard))
}

fn rollback(
    guard: &MigrationWriteLock,
    actor: &str,
    request_id: &str,
) -> anyhow::Result<RollbackOutcome> {
    super::rollback(guard, &test_receipts(guard), actor, request_id)
}

struct Fixture {
    root: tempfile::TempDir,
    before: PolicyRevisionInventory,
    after: PolicyRevisionInventory,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("packs")).unwrap();
        let before = inventory(&[
            (
                PolicyMemberKind::Master,
                "config.toml",
                "schema_version = 4\nincludes = [\"include.toml\"]\n# before\n[upstream]\nservers = [\"192.0.2.1:53\"]\n\n[[custom_lists]]\nid = \"old\"\n\n[[custom_lists]]\nid = \"kept\"\n",
            ),
            (
                PolicyMemberKind::Include,
                "include.toml",
                "# original include\n",
            ),
            (PolicyMemberKind::Pack, "packs/old.txt", "old.example\n"),
            (
                PolicyMemberKind::Pack,
                "packs/kept.txt",
                "changed-kept.example\n",
            ),
        ]);
        let after = inventory(&[
            (
                PolicyMemberKind::Master,
                "config.toml",
                "schema_version = 4\nincludes = [\"include.toml\"]\n# after\n[upstream]\nservers = [\"192.0.2.1:53\"]\n\n[[custom_lists]]\nid = \"new\"\n\n[[custom_lists]]\nid = \"kept\"\n",
            ),
            (
                PolicyMemberKind::Include,
                "include.toml",
                "# changed include\n",
            ),
            (PolicyMemberKind::Pack, "packs/new.txt", "new.example\n"),
            (PolicyMemberKind::Pack, "packs/kept.txt", "kept.example\n"),
        ]);
        for member in before.members() {
            let path = root.path().join(member.path());
            fs::write(&path, member_bytes(member).unwrap()).unwrap();
            fs::set_permissions(path, Permissions::from_mode(0o640)).unwrap();
        }
        fs::write(root.path().join("packs/orphan.txt"), b"orphan.example\n").unwrap();
        Self {
            root,
            before,
            after,
        }
    }

    fn master(&self) -> PathBuf {
        self.root.path().join("config.toml")
    }

    fn guard(&self) -> MigrationWriteLock {
        super::super::write_lock::acquire_for_migration(&self.master()).unwrap()
    }

    fn request(&self) -> TransactionRequest {
        TransactionRequest {
            request_id: "request-1".into(),
            actor: "operator-1".into(),
            origin: "cli".into(),
            operation: "import".into(),
            payload: b"candidate".to_vec(),
            expected_revision: self.before.revision(),
            source_schema: 4,
            target_schema: 4,
        }
    }

    fn assert_inventory(&self, inventory: &PolicyRevisionInventory) {
        for member in inventory.members() {
            assert_eq!(
                fs::read(self.root.path().join(member.path())).unwrap(),
                member_bytes(member).unwrap()
            );
        }
    }

    fn prepare<'g>(&self, guard: &'g MigrationWriteLock) -> PreparedTransaction<'g> {
        match prepare(guard, &self.request(), &self.before, &self.after, || Ok(())).unwrap() {
            PrepareOutcome::Prepared(transaction) => *transaction,
            PrepareOutcome::Replay(_) => panic!("unexpected replay"),
        }
    }
}

#[test]
fn master_namespace_keeps_fixed_vectors() {
    for (master, expected) in [
        (
            "/var/lib/purge-warden/config.toml",
            "592595b4fa0bc4a675f2c818662983f0d7bf3a80d0244a5f838985488e29824c",
        ),
        (
            "/etc/purge-warden/config.toml",
            "ca438020c8b77b9dfd9f37933bf966d91d96ce2e6b24093f31f9002a9ba87aaf",
        ),
    ] {
        assert_eq!(master_namespace(Path::new(master)), expected);
    }
}

#[test]
fn relocate_inspectors_read_only_and_rebind_is_idempotent() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let data_path = fixture.root.path().join("node-data");
    fs::create_dir(&data_path).unwrap();
    let data = File::open(&data_path).unwrap();
    relocate_receipts_settled(&guard, &data).unwrap();
    relocate_transactions_settled(&guard).unwrap();
    assert!(ReceiptStore::open_existing(&data, &guard)
        .unwrap()
        .is_none());
    assert!(!data_path.join(RECEIPT_DIR).exists());

    fixture.prepare(&guard).commit().unwrap();
    relocate_receipts_settled(&guard, &data).unwrap();
    relocate_transactions_settled(&guard).unwrap();

    let key = request_key("operator-1", "request-1");
    let journal = fixture
        .root
        .path()
        .join(STORE_DIR_NAME)
        .join(master_namespace(guard.canonical_master()))
        .join(&key)
        .join(JOURNAL_NAME);
    let receipt = data_path
        .join(RECEIPT_DIR)
        .join(master_namespace(guard.canonical_master()))
        .join(format!("{key}.json"));
    let edit = |path: &Path, field: &str, value: &str| -> Vec<u8> {
        let original = fs::read(path).unwrap();
        let mut json: serde_json::Value = serde_json::from_slice(&original).unwrap();
        let target = match field {
            "phase" => &mut json["phase"],
            _ => &mut json["receipt"]["persistence"],
        };
        *target = value.into();
        fs::write(path, serde_json::to_vec(&json).unwrap()).unwrap();
        original
    };
    let original = edit(&journal, "phase", "committing");
    assert!(relocate_transactions_settled(&guard).is_err());
    fs::write(&journal, original).unwrap();
    for persistence in ["prepared", "durability_uncertain"] {
        let original = edit(&receipt, "persistence", persistence);
        assert!(relocate_receipts_settled(&guard, &data).is_err());
        fs::write(&receipt, original).unwrap();
    }
    relocate_receipts_settled(&guard, &data).unwrap();
    relocate_transactions_settled(&guard).unwrap();

    let root = guard.tree_io().root.metadata().unwrap();
    let here = (root.dev(), root.ino());
    // The identity ignores the device, so `elsewhere` must differ from the
    // root and the receipt store directory by inode.
    let store = fs::metadata(receipt.parent().unwrap()).unwrap();
    let elsewhere = (u64::MAX, u64::MAX);
    assert!(![root.ino(), store.ino()].contains(&elsewhere.1));
    assert!(rebind_root(&guard, &data, (u64::MAX - 1, u64::MAX - 1), elsewhere).is_err());
    assert_eq!(rebind_root(&guard, &data, here, elsewhere).unwrap(), 2);
    assert_eq!(rebind_root(&guard, &data, here, elsewhere).unwrap(), 0);
    assert!(lookup_receipt(&guard, "operator-1", "request-1").is_err());
    assert_eq!(rebind_root(&guard, &data, elsewhere, here).unwrap(), 2);
    let receipt = lookup_receipt(&guard, "operator-1", "request-1")
        .unwrap()
        .unwrap();
    assert_eq!(receipt.persistence, Persistence::Committed);
    relocate_transactions_settled(&guard).unwrap();
}

fn assert_no_write_stages(root: &Path) {
    for directory in [root.to_path_buf(), root.join("packs")] {
        for entry in fs::read_dir(directory).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(
                !name.as_bytes().starts_with(WRITE_STAGE_PREFIX.as_bytes()),
                "staging residue remained at {}",
                root.join(name).display()
            );
        }
    }
}

fn assert_policy_loadable(fixture: &Fixture, guard: &MigrationWriteLock) {
    validate_flat_packs(guard.tree_io()).unwrap();
    super::super::loader::load_config_for_schema_under_migration_guard(
        guard,
        &fixture.master(),
        4,
        time::OffsetDateTime::UNIX_EPOCH,
    )
    .unwrap();
}

fn inventory(entries: &[(PolicyMemberKind, &str, &str)]) -> PolicyRevisionInventory {
    PolicyRevisionInventory::new(
        entries
            .iter()
            .map(|(kind, path, body)| {
                PolicyRevisionMember::present(*kind, PathBuf::from(path), body.as_bytes().to_vec())
                    .unwrap()
            })
            .collect(),
    )
    .unwrap()
}

fn schema5_inventory(master: &[u8]) -> PolicyRevisionInventory {
    PolicyRevisionInventory::new(vec![
        PolicyRevisionMember::present(
            PolicyMemberKind::Master,
            PathBuf::from("config.toml"),
            master.to_vec(),
        )
        .unwrap(),
        PolicyRevisionMember::present(
            PolicyMemberKind::Pack,
            PathBuf::from("packs/streaming.txt"),
            include_bytes!("../../../tests/fixtures/target-v5/packs/streaming.txt").to_vec(),
        )
        .unwrap(),
        PolicyRevisionMember::present(
            PolicyMemberKind::Pack,
            PathBuf::from("packs/archive.txt"),
            include_bytes!("../../../tests/fixtures/target-v5/packs/archive.txt").to_vec(),
        )
        .unwrap(),
    ])
    .unwrap()
}

fn schema5_master_with_token_ref(reference: &str) -> Vec<u8> {
    let mut master = include_bytes!("../../../tests/fixtures/target-v5/config.toml").to_vec();
    master.extend_from_slice(
        format!(
            "\n[[blocklists]]\nid = \"private-source\"\ndisplay_name = \"Private source\"\nurl = \"https://lists.example.invalid/private.txt\"\nauth_token_ref = \"{reference}\"\n"
        )
        .as_bytes(),
    );
    master
}

fn write_schema5_inventory(root: &Path, inventory: &PolicyRevisionInventory) {
    fs::create_dir_all(root.join("packs")).unwrap();
    for member in inventory.members() {
        fs::write(root.join(member.path()), member_bytes(member).unwrap()).unwrap();
    }
}

fn with_fault<T>(point: FaultPoint, skip: usize, body: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_FAULT.with(|fault| *fault.borrow_mut() = None);
        }
    }
    TEST_FAULT.with(|fault| *fault.borrow_mut() = Some((point, skip)));
    let _reset = Reset;
    body()
}

fn repair_request(destinations: &RepairDestinationSet<'_>) -> RepairRequest {
    RepairRequest {
        request_id: "repair-1".into(),
        actor: "operator-1".into(),
        origin: "cli".into(),
        operation: "config.restore.repair".into(),
        payload: b"archive".to_vec(),
        expected_destinations: destinations.revision(),
        source_schema: 4,
        target_schema: 4,
    }
}

fn prepared_repair<'g>(
    fixture: &Fixture,
    guard: &'g MigrationWriteLock,
) -> PreparedTransaction<'g> {
    let destinations = RepairDestinationSet::capture(guard, &fixture.after).unwrap();
    let request = repair_request(&destinations);
    match prepare_repair(&test_receipts(guard), &request, destinations, || Ok(())).unwrap() {
        PrepareOutcome::Prepared(transaction) => *transaction,
        PrepareOutcome::Replay(_) => panic!("unexpected repair replay"),
    }
}

#[test]
fn repair_captures_present_and_absent_master_include_and_pack_preserving_metadata() {
    for missing in 0..8 {
        let fixture = Fixture::new();
        for (bit, name) in ["config.toml", "include.toml", "packs/kept.txt"]
            .iter()
            .enumerate()
        {
            if missing & (1 << bit) != 0 {
                fs::remove_file(fixture.root.path().join(name)).unwrap();
            } else {
                fs::set_permissions(
                    fixture.root.path().join(name),
                    Permissions::from_mode(0o600),
                )
                .unwrap();
            }
        }
        let orphan = fixture.root.path().join("packs/orphan.txt");
        let orphan_inode = fs::metadata(&orphan).unwrap().ino();
        let guard = fixture.guard();
        let transaction = prepared_repair(&fixture, &guard);
        assert!(transaction
            .journal
            .borrow()
            .members
            .iter()
            .all(|member| member.operation != Some(MemberOperation::Delete)));
        let receipt = transaction.commit().unwrap();
        assert_eq!(receipt.persistence, Persistence::Committed);
        assert_eq!(
            receipt.revision_scope,
            RevisionScope::RepairDestinationSetV1
        );
        fixture.assert_inventory(&fixture.after);
        for (bit, name) in ["config.toml", "include.toml", "packs/kept.txt"]
            .iter()
            .enumerate()
        {
            let metadata = fs::metadata(fixture.root.path().join(name)).unwrap();
            assert_eq!(
                metadata.mode() & 0o777,
                if missing & (1 << bit) == 0 {
                    0o600
                } else {
                    0o640
                }
            );
            assert_eq!(
                metadata.uid(),
                fs::metadata(fixture.root.path()).unwrap().uid()
            );
            assert_eq!(
                metadata.gid(),
                fs::metadata(fixture.root.path()).unwrap().gid()
            );
        }
        assert_eq!(fs::metadata(&orphan).unwrap().ino(), orphan_inode);
        assert_eq!(
            fs::read(fixture.root.path().join("packs/old.txt")).unwrap(),
            b"old.example\n"
        );
        assert_policy_loadable(&fixture, &guard);
    }
}

#[test]
fn repair_noop_has_a_distinct_scope_and_preserves_named_inodes() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let inode = fs::metadata(fixture.master()).unwrap().ino();
    let destinations = RepairDestinationSet::capture(&guard, &fixture.before).unwrap();
    let request = repair_request(&destinations);
    let receipt = super::apply_repair(&test_receipts(&guard), &request, destinations, || {
        fs::write(
            fixture.root.path().join("packs/orphan.txt"),
            b"external edit\n",
        )?;
        Ok(())
    })
    .unwrap();
    assert_eq!(receipt.changed_members, 0);
    assert_eq!(receipt.before_revision, receipt.after_revision);
    assert_ne!(
        receipt.before_revision,
        fixture.before.revision().to_string()
    );
    assert_eq!(fs::metadata(fixture.master()).unwrap().ino(), inode);
    assert_eq!(
        fs::read(fixture.root.path().join("packs/orphan.txt")).unwrap(),
        b"external edit\n"
    );
}

#[test]
fn repair_replay_checks_payload_and_typed_precondition() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let destinations = RepairDestinationSet::capture(&guard, &fixture.after).unwrap();
    let request = repair_request(&destinations);
    let receipt =
        super::apply_repair(&test_receipts(&guard), &request, destinations, || Ok(())).unwrap();
    let destinations = RepairDestinationSet::capture(&guard, &fixture.after).unwrap();
    let replay = super::apply_repair(&test_receipts(&guard), &request, destinations, || {
        bail!("replay must not validate")
    })
    .unwrap();
    assert_eq!(receipt, replay);
    for payload in [false, true] {
        let destinations = RepairDestinationSet::capture(&guard, &fixture.after).unwrap();
        let mut changed = request.clone();
        if payload {
            changed.payload.push(0);
        } else {
            changed.expected_destinations = destinations.revision();
        }
        let error = super::apply_repair(&test_receipts(&guard), &changed, destinations, || Ok(()))
            .unwrap_err();
        assert!(
            error.to_string().contains("IdempotencyConflict"),
            "{error:#}"
        );
    }
}

#[test]
fn repair_terminal_undo_restores_an_absent_master_and_retains_unnamed_changes() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.master()).unwrap();
    let guard = fixture.guard();
    prepared_repair(&fixture, &guard).commit().unwrap();
    fs::write(
        fixture.root.path().join("packs/orphan.txt"),
        b"# external edit\n",
    )
    .unwrap();
    let RollbackOutcome::Restored(receipt) = rollback(&guard, "operator-1", "repair-1").unwrap()
    else {
        panic!("expected repair undo");
    };
    assert!(receipt.rollback_restored);
    assert_eq!(
        receipt.revision_scope,
        RevisionScope::RepairDestinationSetV1
    );
    assert!(!fixture.master().exists());
    assert_eq!(
        fs::read(fixture.root.path().join("include.toml")).unwrap(),
        b"# original include\n"
    );
    assert_eq!(
        fs::read(fixture.root.path().join("packs/orphan.txt")).unwrap(),
        b"# external edit\n"
    );
    assert!(!fixture.root.path().join("packs/new.txt").exists());
}

#[test]
fn repair_named_drift_before_intent_and_during_recovery_is_never_overwritten() {
    for after_intent in [false, true] {
        for replace_inode in [false, true] {
            let fixture = Fixture::new();
            let guard = fixture.guard();
            let named = fixture.root.path().join("include.toml");
            let destinations = RepairDestinationSet::capture(&guard, &fixture.after).unwrap();
            let request = repair_request(&destinations);
            let transaction = if after_intent {
                match prepare_repair(&test_receipts(&guard), &request, destinations, || Ok(()))
                    .unwrap()
                {
                    PrepareOutcome::Prepared(transaction) => Some(transaction),
                    _ => unreachable!(),
                }
            } else {
                if replace_inode {
                    fs::rename(&named, fixture.root.path().join("detached.toml")).unwrap();
                }
                fs::write(&named, b"# external edit\n").unwrap();
                let error =
                    super::apply_repair(&test_receipts(&guard), &request, destinations, || Ok(()))
                        .unwrap_err();
                assert!(error.to_string().contains("RevisionConflict"), "{error:#}");
                assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
                None
            };
            if let Some(transaction) = transaction {
                if replace_inode {
                    fs::rename(&named, fixture.root.path().join("detached.toml")).unwrap();
                }
                fs::write(&named, b"# external edit\n").unwrap();
                assert_eq!(
                    transaction.commit().unwrap().persistence,
                    Persistence::DurabilityUncertain
                );
                assert!(recover_active(&guard)
                    .unwrap_err()
                    .to_string()
                    .contains("RecoveryConflict"));
            }
            assert_eq!(fs::read(&named).unwrap(), b"# external edit\n");
            assert_eq!(
                fs::read(fixture.root.path().join("packs/orphan.txt")).unwrap(),
                b"orphan.example\n"
            );
        }
    }
}

#[test]
fn repair_rejects_named_drift_inside_candidate_validation_before_intent() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let destinations = RepairDestinationSet::capture(&guard, &fixture.after).unwrap();
    let request = repair_request(&destinations);
    let error = super::apply_repair(&test_receipts(&guard), &request, destinations, || {
        fs::write(
            fixture.root.path().join("include.toml"),
            b"# external edit\n",
        )?;
        Ok(())
    })
    .unwrap_err();
    assert!(error.to_string().contains("RevisionConflict"));
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
}

#[test]
fn repair_scope_decoder_is_strict_and_legacy_defaults_to_policy_tree() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let transaction = fixture.prepare(&guard);
    let mut legacy = serde_json::to_value(&*transaction.journal.borrow()).unwrap();
    legacy.as_object_mut().unwrap().remove("revision_scope");
    legacy["receipt"]
        .as_object_mut()
        .unwrap()
        .remove("revision_scope");
    assert_eq!(
        decode(&serde_json::to_vec(&legacy).unwrap(), guard.tree_io())
            .unwrap()
            .revision_scope,
        RevisionScope::PolicyTreeV1
    );
    for value in [
        serde_json::json!("future"),
        serde_json::json!(null),
        serde_json::json!({}),
        serde_json::json!(4),
    ] {
        for receipt in [false, true] {
            let mut malformed = legacy.clone();
            if receipt {
                malformed["receipt"]["revision_scope"] = value.clone();
            } else {
                malformed["revision_scope"] = value.clone();
            }
            assert!(decode(&serde_json::to_vec(&malformed).unwrap(), guard.tree_io()).is_err());
        }
    }
    let mut mismatch = legacy;
    mismatch["revision_scope"] = serde_json::json!("repair_destination_set_v1");
    assert!(decode(&serde_json::to_vec(&mismatch).unwrap(), guard.tree_io()).is_err());
}

#[test]
fn repair_plans_cannot_capture_or_serialize_deletions() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let deletion = PolicyRevisionInventory::new(vec![
        fixture.after.members()[0].clone(),
        PolicyRevisionMember::absent(PolicyMemberKind::Include, PathBuf::from("include.toml"))
            .unwrap(),
    ])
    .unwrap();
    assert!(RepairDestinationSet::capture(&guard, &deletion).is_err());
    let transaction = prepared_repair(&fixture, &guard);
    let mut journal = transaction.journal.borrow().clone();
    let member = journal
        .members
        .iter_mut()
        .find(|member| member.role == MemberRole::Include)
        .unwrap();
    member.operation = Some(MemberOperation::Delete);
    member.after = None;
    assert!(encode(&journal)
        .unwrap_err()
        .to_string()
        .contains("deletions"));
    assert!(decode(&serde_json::to_vec(&journal).unwrap(), guard.tree_io()).is_err());
}

#[test]
fn repair_promotion_faults_restore_absent_and_invalid_preimages() {
    for missing_master in [false, true] {
        for point in [FaultPoint::BeforePromotion, FaultPoint::AfterPromotion] {
            for skip in 0..4 {
                let fixture = Fixture::new();
                if missing_master {
                    fs::remove_file(fixture.master()).unwrap();
                } else {
                    fs::write(fixture.master(), b"[broken").unwrap();
                }
                let guard = fixture.guard();
                let transaction = prepared_repair(&fixture, &guard);
                assert_eq!(
                    with_fault(point, skip, || transaction.commit())
                        .unwrap()
                        .persistence,
                    Persistence::DurabilityUncertain
                );
                let RecoveryOutcome::Recovered(receipt) = recover_active(&guard).unwrap() else {
                    panic!("expected recovery")
                };
                assert_eq!(receipt.persistence, Persistence::Aborted);
                assert_eq!(
                    receipt.revision_scope,
                    RevisionScope::RepairDestinationSetV1
                );
                if missing_master {
                    assert!(!fixture.master().exists());
                } else {
                    assert_eq!(fs::read(fixture.master()).unwrap(), b"[broken");
                }
                assert_eq!(
                    fs::read(fixture.root.path().join("include.toml")).unwrap(),
                    b"# original include\n"
                );
                assert!(!fixture.root.path().join("packs/new.txt").exists());
                assert_no_write_stages(fixture.root.path());
            }
        }
    }
}

#[test]
fn mixed_commit_is_private_preserves_metadata_and_leaves_orphans() {
    let fixture = Fixture::new();
    fs::set_permissions(
        fixture.root.path().join("include.toml"),
        Permissions::from_mode(0o604),
    )
    .unwrap();
    let original = fs::metadata(fixture.root.path().join("include.toml")).unwrap();
    let guard = fixture.guard();
    let transaction = fixture.prepare(&guard);
    assert_eq!(transaction.receipt().persistence, Persistence::Prepared);
    assert!(migration_journal::refuse_normal_access(guard.tree_io()).is_err());
    let receipt = transaction.commit().unwrap();
    assert_eq!(receipt.persistence, Persistence::Committed);
    assert_eq!(receipt.changed_members, 5);
    fixture.assert_inventory(&fixture.after);
    assert!(!fixture.root.path().join("packs/old.txt").exists());
    assert_eq!(
        fs::read(fixture.root.path().join("packs/orphan.txt")).unwrap(),
        b"orphan.example\n"
    );
    let replaced = fs::metadata(fixture.root.path().join("include.toml")).unwrap();
    assert_eq!(
        (original.uid(), original.gid(), original.mode()),
        (replaced.uid(), replaced.gid(), replaced.mode())
    );
    let store = fixture.root.path().join(STORE_DIR_NAME);
    assert_eq!(fs::metadata(&store).unwrap().mode() & 0o7777, 0o700);
    let namespace = store.join(master_namespace(guard.canonical_master()));
    assert_eq!(fs::metadata(&namespace).unwrap().mode() & 0o7777, 0o700);
    let undo = namespace.join(request_key("operator-1", "request-1"));
    assert_eq!(fs::metadata(&undo).unwrap().mode() & 0o7777, 0o700);
    for entry in fs::read_dir(undo).unwrap() {
        let meta = entry.unwrap().metadata().unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert_eq!(meta.nlink(), 1);
    }
    migration_journal::refuse_normal_write(guard.tree_io()).unwrap();
}

#[test]
fn stale_revision_and_stale_member_fail_before_intent() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let mut request = fixture.request();
    request.expected_revision = fixture.after.revision();
    assert!(
        apply(&guard, &request, &fixture.before, &fixture.after, || Ok(()))
            .unwrap_err()
            .to_string()
            .contains("RevisionConflict")
    );
    fs::write(
        fixture.root.path().join("packs/old.txt"),
        b"external.example\n",
    )
    .unwrap();
    let error = apply(
        &guard,
        &fixture.request(),
        &fixture.before,
        &fixture.after,
        || Ok(()),
    )
    .unwrap_err();
    assert!(
        matches!(
            error.downcast_ref(),
            Some(PreIntentRefusal::Revision(reason)) if reason.ends_with("packs/old.txt")
        ),
        "{error:#}"
    );
    assert!(
        error.to_string().starts_with("RevisionConflict: "),
        "{error}"
    );
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
}

#[test]
fn validator_failure_does_not_publish_intent() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    assert!(apply(
        &guard,
        &fixture.request(),
        &fixture.before,
        &fixture.after,
        || bail!("invalid candidate graph")
    )
    .is_err());
    fixture.assert_inventory(&fixture.before);
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
}

#[test]
fn restart_replay_is_identical_and_payload_or_precondition_reuse_conflicts() {
    let fixture = Fixture::new();
    let first = {
        let guard = fixture.guard();
        apply(
            &guard,
            &fixture.request(),
            &fixture.before,
            &fixture.after,
            || Ok(()),
        )
        .unwrap()
    };
    let guard = fixture.guard();
    let replay = apply(
        &guard,
        &fixture.request(),
        &fixture.before,
        &fixture.after,
        || bail!("must not revalidate replay"),
    )
    .unwrap();
    assert_eq!(first, replay);
    assert_eq!(
        lookup_receipt(&guard, "operator-1", "request-1").unwrap(),
        Some(first)
    );
    let mut request = fixture.request();
    request.payload.push(b'!');
    assert!(
        apply(&guard, &request, &fixture.before, &fixture.after, || Ok(()))
            .unwrap_err()
            .to_string()
            .contains("IdempotencyConflict")
    );
    request = fixture.request();
    request.expected_revision = fixture.after.revision();
    assert!(
        apply(&guard, &request, &fixture.before, &fixture.after, || Ok(()))
            .unwrap_err()
            .to_string()
            .contains("IdempotencyConflict")
    );
}

#[test]
fn admission_saturates_without_eviction_and_store_failures_precede_mutation() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    fixture.prepare(&guard).commit().unwrap();
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let store = open_store(tree, &owner, false).unwrap().unwrap();
    assert!(test_receipts(&guard)
        .admit(
            tree,
            &store,
            unix_seconds().unwrap(),
            ActorClass::Operator,
            1
        )
        .unwrap_err()
        .to_string()
        .starts_with("IdempotencyStoreFull:"));
    assert_eq!(MAX_RECEIPTS, 4096);
    assert_eq!(MIN_RETENTION_SECONDS, 86_400);
    fs::set_permissions(
        fixture.root.path().join(STORE_DIR_NAME),
        Permissions::from_mode(0o755),
    )
    .unwrap();
    let mut request = fixture.request();
    request.request_id = "second".into();
    request.expected_revision = fixture.after.revision();
    assert!(apply(&guard, &request, &fixture.after, &fixture.after, || Ok(())).is_err());
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
}

#[test]
fn abandoned_prepared_intent_recovers_and_retry_returns_aborted_receipt() {
    let fixture = Fixture::new();
    let original = {
        let guard = fixture.guard();
        let transaction = fixture.prepare(&guard);
        transaction.receipt()
    };
    let guard = fixture.guard();
    let RecoveryOutcome::Recovered(receipt) = recover_active(&guard).unwrap() else {
        panic!("expected recovery");
    };
    assert_eq!(receipt.transaction_id, original.transaction_id);
    assert_eq!(receipt.persistence, Persistence::Aborted);
    fixture.assert_inventory(&fixture.before);
    assert_eq!(
        apply(
            &guard,
            &fixture.request(),
            &fixture.before,
            &fixture.after,
            || Ok(())
        )
        .unwrap(),
        *receipt
    );
    assert_eq!(recover_active(&guard).unwrap(), RecoveryOutcome::Absent);
}

/// The promoted tree of an unfinished transaction is on disk here, and the
/// fence keeps every capture away from it until recovery has undone it.
#[test]
fn no_copy_can_be_taken_of_a_transaction_that_recovery_undoes() {
    let fixture = Fixture::new();
    {
        let guard = fixture.guard();
        let transaction = fixture.prepare(&guard);
        with_fault(FaultPoint::AfterPromotion, 4, || transaction.commit()).unwrap();
    }
    assert!(super::super::write_lock::acquire_for_read(&fixture.master()).is_err());
    let guard = fixture.guard();
    let RecoveryOutcome::Recovered(receipt) = recover_active(&guard).unwrap() else {
        panic!("expected recovery");
    };
    assert_eq!(receipt.persistence, Persistence::Aborted);
    fixture.assert_inventory(&fixture.before);
    drop(guard);
    assert!(super::super::write_lock::acquire_for_read(&fixture.master()).is_ok());
}

#[test]
fn promotion_interruptions_restore_create_replace_delete_after_restart() {
    for skip in 0..5 {
        let fixture = Fixture::new();
        {
            let guard = fixture.guard();
            let transaction = fixture.prepare(&guard);
            let receipt =
                with_fault(FaultPoint::AfterPromotion, skip, || transaction.commit()).unwrap();
            assert_eq!(receipt.persistence, Persistence::DurabilityUncertain);
        }
        let guard = fixture.guard();
        let RecoveryOutcome::Recovered(receipt) = recover_active(&guard).unwrap() else {
            panic!("expected recovery");
        };
        assert_eq!(receipt.persistence, Persistence::Aborted);
        fixture.assert_inventory(&fixture.before);
        assert!(!fixture.root.path().join("packs/new.txt").exists());
    }
}

#[test]
fn handled_pre_promotion_failure_clears_owned_pack_staging() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let transaction = fixture.prepare(&guard);
    let receipt = with_fault(FaultPoint::BeforePromotion, 1, || transaction.commit()).unwrap();
    assert_eq!(receipt.persistence, Persistence::DurabilityUncertain);
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let fence = private_dir(tree.root, TXN_DIR_NAME, &owner, false).unwrap();
    assert!(read_journal(&fence, &owner, tree)
        .unwrap()
        .members
        .iter()
        .all(|member| member.linked_staging.is_none()));
    assert!(matches!(
        recover_active(&guard).unwrap(),
        RecoveryOutcome::Recovered(_)
    ));
    fixture.assert_inventory(&fixture.before);
    assert_policy_loadable(&fixture, &guard);
    assert_no_write_stages(fixture.root.path());
}

#[test]
fn another_crash_during_recovery_remains_recoverable() {
    let fixture = Fixture::new();
    {
        let guard = fixture.guard();
        let transaction = fixture.prepare(&guard);
        with_fault(FaultPoint::AfterPromotion, 2, || transaction.commit()).unwrap();
    }
    {
        let guard = fixture.guard();
        assert!(with_fault(FaultPoint::AfterPromotion, 0, || recover_active(&guard)).is_err());
        assert!(fixture.root.path().join(TXN_DIR_NAME).exists());
    }
    let guard = fixture.guard();
    assert!(matches!(
        recover_active(&guard).unwrap(),
        RecoveryOutcome::Recovered(_)
    ));
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn terminal_reconciliation_cannot_change_an_aborted_decision() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    drop(fixture.prepare(&guard));
    recover_active(&guard).unwrap();
    let receipts = test_receipts(&guard);
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let key = request_key("operator-1", "request-1");
    let store = open_store(tree, &owner, false).unwrap().unwrap();
    let undo = private_dir(&store, &key, &owner, false).unwrap();
    let mut journal = read_journal(&undo, &owner, tree).unwrap();
    assert_eq!(journal.phase, Phase::Aborted);
    journal.phase = Phase::Committed;
    journal.receipt.persistence = Persistence::Committed;
    // Supply structurally valid forged promotion evidence so rejection
    // must come from the durable aborted decision, not journal shape.
    for member in &mut journal.members {
        if matches!(
            member.operation,
            Some(MemberOperation::Create | MemberOperation::Replace)
        ) {
            member.promoted_inode = Some(Inode::of(&tree.root.metadata().unwrap()));
        }
    }
    write_journal(&undo, &owner, &journal).unwrap();
    let before = read_optional_private(
        &receipts.directory,
        &format!("{key}.json"),
        &receipts.owner,
        MAX_MANIFEST_BYTES,
    )
    .unwrap();
    let error = lookup_receipt(&guard, "operator-1", "request-1").unwrap_err();
    assert!(error.to_string().contains("regresses"), "{error:#}");
    assert_eq!(
        read_optional_private(
            &receipts.directory,
            &format!("{key}.json"),
            &receipts.owner,
            MAX_MANIFEST_BYTES
        )
        .unwrap(),
        before
    );
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn terminal_reconciliation_preserves_newer_activation_and_audit_observations() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipt = fixture.prepare(&guard).commit().unwrap();
    let receipts = test_receipts(&guard);
    super::complete_receipt_activation(
        &guard,
        &receipts,
        &receipt.actor,
        &receipt.request_id,
        &receipt.transaction_id,
        ReceiptCompletion::Applied {
            correlation_id: "verified-reload".into(),
            active_config_revision: receipt.after_revision.clone(),
            active_policy_hash: "a".repeat(64),
            daemon_instance_id: "daemon-1".into(),
        },
    )
    .unwrap();
    let observed = super::mark_receipt_audit_recorded(
        &guard,
        &receipts,
        &receipt.actor,
        &receipt.request_id,
        &receipt.transaction_id,
    )
    .unwrap();
    // The retained terminal journal still predates these observations.
    let recovered = lookup_receipt(&guard, &receipt.actor, &receipt.request_id)
        .unwrap()
        .unwrap();
    assert_eq!(recovered, observed);
    assert_eq!(recovered.activation.state, ReceiptActivationState::Applied);
    assert!(!recovered.audit_pending);
}

#[test]
fn rename_and_fsync_failures_report_uncertainty_and_recover_commit_decision() {
    for point in [
        FaultPoint::BeforeTerminalRename,
        FaultPoint::AfterTerminalRename,
        FaultPoint::RootFsync,
    ] {
        let fixture = Fixture::new();
        {
            let guard = fixture.guard();
            let transaction = fixture.prepare(&guard);
            let receipt = with_fault(point, 0, || transaction.commit()).unwrap();
            assert_eq!(receipt.persistence, Persistence::DurabilityUncertain);
        }
        let guard = fixture.guard();
        let receipt = lookup_receipt(&guard, "operator-1", "request-1")
            .unwrap()
            .unwrap();
        assert_eq!(receipt.persistence, Persistence::Committed);
        fixture.assert_inventory(&fixture.after);
        migration_journal::refuse_normal_write(guard.tree_io()).unwrap();
    }
}

#[test]
fn journal_rename_and_fsync_failures_never_promote_without_durable_preimages() {
    for point in [
        FaultPoint::JournalRename,
        FaultPoint::JournalFsync,
        FaultPoint::WriteBlob,
    ] {
        let fixture = Fixture::new();
        {
            let guard = fixture.guard();
            assert!(with_fault(point, 1, || prepare(
                &guard,
                &fixture.request(),
                &fixture.before,
                &fixture.after,
                || Ok(())
            ))
            .is_err());
            fixture.assert_inventory(&fixture.before);
        }
        let guard = fixture.guard();
        assert!(!matches!(
            recover_active(&guard).unwrap(),
            RecoveryOutcome::LegacyActive
        ));
        fixture.assert_inventory(&fixture.before);
    }
}

#[test]
fn rollback_restores_mixed_plan_and_is_idempotent() {
    let fixture = Fixture::new();
    {
        let guard = fixture.guard();
        fixture.prepare(&guard).commit().unwrap();
    }
    let guard = fixture.guard();
    let RollbackOutcome::Restored(receipt) = rollback(&guard, "operator-1", "request-1").unwrap()
    else {
        panic!("expected restore");
    };
    assert!(receipt.rollback_restored);
    assert_eq!(receipt.persistence, Persistence::Committed);
    fixture.assert_inventory(&fixture.before);
    assert!(!fixture.root.path().join("packs/new.txt").exists());
    assert_eq!(
        rollback(&guard, "operator-1", "request-1").unwrap(),
        RollbackOutcome::Restored(receipt)
    );
    migration_journal::refuse_normal_write(guard.tree_io()).unwrap();
}

#[test]
fn unchanged_member_evidence_attests_the_full_inventory_without_live_recapture() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let request = fixture.request();
    let receipt = apply(
        &guard,
        &request,
        &fixture.before,
        &fixture.before,
        || Ok(()),
    )
    .unwrap();
    assert_eq!(receipt.changed_members, 0);
    let receipts = test_receipts(&guard);
    let (stored, evidence) = lookup_operation_member_evidence(
        &guard,
        &receipts,
        &request.actor,
        &receipt.transaction_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(stored, receipt);
    assert_eq!(evidence.len(), fixture.before.members().len());
    assert!(evidence.iter().all(|member| member.operation.is_none()
        && member.before_digest == member.after_digest
        && member.before_length == member.after_length
        && member.before_uid == member.after_uid
        && member.before_gid == member.after_gid
        && member.before_mode == member.after_mode
        && member.before_inode.is_some()
        && member.before_device.is_some()
        && member.promoted_inode.is_none()
        && member.promoted_device.is_none()
        && member.restored_inode.is_none()
        && member.restored_digest.is_none()));
    fs::remove_file(fixture.root.path().join("packs/kept.txt")).unwrap();
    fs::write(
        fixture.root.path().join("packs/kept.txt"),
        b"foreign replacement",
    )
    .unwrap();
    let (_, retained) = lookup_operation_member_evidence(
        &guard,
        &receipts,
        &request.actor,
        &receipt.transaction_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(retained, evidence);
}

#[test]
fn terminal_member_evidence_comes_from_the_owned_journal() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipt = fixture.prepare(&guard).commit().unwrap();
    let receipts = test_receipts(&guard);
    let (stored, evidence) =
        lookup_operation_member_evidence(&guard, &receipts, "operator-1", &receipt.transaction_id)
            .unwrap()
            .unwrap();
    assert_eq!(stored, receipt);
    assert_eq!(
        evidence
            .iter()
            .filter(|member| member.operation.is_some())
            .count(),
        receipt.changed_members
    );
    let created = evidence
        .iter()
        .find(|entry| entry.operation == Some(MemberOperation::Create))
        .unwrap();
    assert!(created.after_digest.is_some());
    assert!(created.promoted_device.is_some());
    assert!(created.promoted_inode.is_some());
    assert!(created.before_digest.is_none());
    assert!(created.restored_digest.is_none());
    let deleted = evidence
        .iter()
        .find(|entry| entry.operation == Some(MemberOperation::Delete))
        .unwrap();
    assert!(deleted.after_digest.is_none());
    assert!(deleted.promoted_device.is_none());
    assert!(deleted.promoted_inode.is_none());
    assert!(deleted.before_digest.is_some());
    assert!(deleted.before_device.is_some());
    assert!(deleted.before_inode.is_some());
    assert!(deleted.restored_digest.is_none());

    fs::remove_file(fixture.root.path().join(&created.path)).unwrap();
    fs::write(
        fixture.root.path().join(&created.path),
        b"foreign replacement",
    )
    .unwrap();
    let (_, recorded) =
        lookup_operation_member_evidence(&guard, &receipts, "operator-1", &receipt.transaction_id)
            .unwrap()
            .unwrap();
    assert_eq!(recorded, evidence);
}

#[test]
fn rolled_back_member_evidence_records_the_restored_inode_across_reopen() {
    let fixture = Fixture::new();
    let operation_id;
    let expected;
    {
        let guard = fixture.guard();
        let committed = fixture.prepare(&guard).commit().unwrap();
        operation_id = committed.transaction_id;
        let RollbackOutcome::Restored(restored) =
            rollback(&guard, "operator-1", "request-1").unwrap()
        else {
            panic!("expected restore");
        };
        let receipts = test_receipts(&guard);
        let (stored, evidence) =
            lookup_operation_member_evidence(&guard, &receipts, "operator-1", &operation_id)
                .unwrap()
                .unwrap();
        assert_eq!(stored, *restored);
        let replaced = evidence
            .iter()
            .find(|entry| entry.operation == Some(MemberOperation::Replace))
            .unwrap();
        assert_eq!(replaced.restored_digest, replaced.before_digest);
        assert_eq!(replaced.restored_length, replaced.before_length);
        assert_eq!(replaced.restored_uid, replaced.before_uid);
        assert_eq!(replaced.restored_gid, replaced.before_gid);
        assert_eq!(replaced.restored_mode, replaced.before_mode);
        assert!(replaced.restored_device.is_some());
        assert!(replaced.restored_inode.is_some());
        assert_ne!(replaced.restored_inode, replaced.promoted_inode);
        expected = evidence;
    }

    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    let (_, reopened) =
        lookup_operation_member_evidence(&guard, &receipts, "operator-1", &operation_id)
            .unwrap()
            .unwrap();
    assert_eq!(reopened, expected);
}

#[test]
fn versioned_operation_manifest_is_durable_before_promotion() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    let manifest = serde_json::json!({
        "manifest_version": 1,
        "kind": "test_publication",
        "members": ["config.toml"]
    });
    let outcome = super::prepare_with_hook(
        &guard,
        &receipts,
        &fixture.request(),
        PolicyRevisionTransition::new(&fixture.before, &fixture.after),
        ReceiptPreparationContext {
            operator_plan_hash: None,
            semantic: ReceiptSemanticContext::default(),
            operation_manifest: Some(manifest.clone()),
        },
        || Ok(()),
        |prepared| assert_eq!(prepared.operation_manifest.as_ref(), Some(&manifest)),
    )
    .unwrap();
    let receipt = match outcome {
        PrepareOutcome::Prepared(transaction) => transaction.commit().unwrap(),
        PrepareOutcome::Replay(_) => panic!("unexpected replay"),
    };
    assert_eq!(receipt.operation_manifest, Some(manifest));
    assert_eq!(
        lookup_receipt(&guard, "operator-1", "request-1")
            .unwrap()
            .unwrap()
            .operation_manifest,
        receipt.operation_manifest
    );
}

#[test]
fn schema5_candidate_commits_and_terminal_undo_revalidates_offline() {
    let root = tempfile::tempdir().unwrap();
    let before_master = include_bytes!("../../../tests/fixtures/target-v5/config.toml");
    let mut after_master = before_master.to_vec();
    after_master.extend_from_slice(b"\n# committed candidate\n");
    let before = schema5_inventory(before_master);
    let after = schema5_inventory(&after_master);
    write_schema5_inventory(root.path(), &before);
    let master = root.path().join("config.toml");
    let guard = super::super::write_lock::acquire_for_migration(&master).unwrap();
    let request = TransactionRequest {
        request_id: "schema5-commit".into(),
        actor: "operator".into(),
        origin: "offline".into(),
        operation: "edit".into(),
        payload: Vec::new(),
        expected_revision: before.revision(),
        source_schema: 5,
        target_schema: 5,
    };

    assert_eq!(
        apply(&guard, &request, &before, &after, || Ok(()))
            .unwrap()
            .persistence,
        Persistence::Committed
    );
    assert_eq!(fs::read(&master).unwrap(), after_master);
    let orphan = root.path().join("packs/orphan.txt");
    fs::write(&orphan, b"orphan.example\n").unwrap();
    let orphan_inode = fs::metadata(&orphan).unwrap().ino();
    assert!(matches!(
        rollback(&guard, "operator", "schema5-commit").unwrap(),
        RollbackOutcome::Restored(_)
    ));
    assert_eq!(fs::read(&master).unwrap(), before_master);
    assert_eq!(fs::metadata(&orphan).unwrap().ino(), orphan_inode);
    assert_eq!(fs::read(&orphan).unwrap(), b"orphan.example\n");
}

/// A commit checks its graph without logging the validator warnings;
/// the boot or reload that loads the graph logs them.
#[test]
fn schema5_commit_validates_its_graph_without_logging_its_warnings() {
    let root = tempfile::tempdir().unwrap();
    let before = schema5_inventory(include_bytes!(
        "../../../tests/fixtures/target-v5/config.toml"
    ));
    write_schema5_inventory(root.path(), &before);
    // The unmounted archive list gets a rule that names a public suffix.
    let mut members = before.members().to_vec();
    members.retain(|member| member.path() != Path::new("packs/archive.txt"));
    members.push(
        PolicyRevisionMember::present(
            PolicyMemberKind::Pack,
            PathBuf::from("packs/archive.txt"),
            b"||com^\n".to_vec(),
        )
        .unwrap(),
    );
    let after = PolicyRevisionInventory::new(members).unwrap();
    let master = root.path().join("config.toml");
    let guard = super::super::write_lock::acquire_for_migration(&master).unwrap();
    let request = TransactionRequest {
        request_id: "schema5-quiet".into(),
        actor: "operator".into(),
        origin: "offline".into(),
        operation: "edit".into(),
        payload: Vec::new(),
        expected_revision: before.revision(),
        source_schema: 5,
        target_schema: 5,
    };
    let warns = |events: Vec<(tracing::Level, String)>| -> Vec<String> {
        events
            .into_iter()
            .filter(|(level, _)| *level == tracing::Level::WARN)
            .map(|(_, message)| message)
            .collect()
    };

    crate::common::log_capture::arm_log_capture();
    let receipt = apply(&guard, &request, &before, &after, || Ok(())).unwrap();
    let committed = warns(crate::common::log_capture::take_log_capture());
    assert_eq!(receipt.persistence, Persistence::Committed);
    assert_eq!(committed, Vec::<String>::new());
    drop(guard);

    let warning = "custom list archive: rule ||com^ names com, which has no registrable";
    crate::common::log_capture::arm_log_capture();
    let (loaded, collected) = crate::config::loader::load_current_config_emitting_collect(
        &master,
        time::OffsetDateTime::now_utc(),
    );
    let booted = warns(crate::common::log_capture::take_log_capture());
    loaded.unwrap();
    assert!(
        collected.iter().any(|line| line.starts_with(warning)),
        "{collected:?}"
    );
    assert!(
        booted.iter().any(|line| line.starts_with(warning)),
        "{booted:?}"
    );
}

/// The quiet graph check still refuses a graph that does not validate:
/// the commit is left uncertain, and recovery restores the before image.
#[test]
fn schema5_commit_refuses_a_graph_that_does_not_validate() {
    let root = tempfile::tempdir().unwrap();
    let before_master = include_bytes!("../../../tests/fixtures/target-v5/config.toml");
    let after_master = String::from_utf8(before_master.to_vec()).unwrap().replace(
        "default_profile = \"streaming\"",
        "default_profile = \"missing\"",
    );
    let before = schema5_inventory(before_master);
    let after = schema5_inventory(after_master.as_bytes());
    write_schema5_inventory(root.path(), &before);
    let master = root.path().join("config.toml");
    let guard = super::super::write_lock::acquire_for_migration(&master).unwrap();
    let request = TransactionRequest {
        request_id: "schema5-invalid".into(),
        actor: "operator".into(),
        origin: "offline".into(),
        operation: "edit".into(),
        payload: Vec::new(),
        expected_revision: before.revision(),
        source_schema: 5,
        target_schema: 5,
    };
    let receipt = apply(&guard, &request, &before, &after, || Ok(())).unwrap();
    assert_eq!(receipt.persistence, Persistence::DurabilityUncertain);
    let failure = receipt.failure.as_deref().unwrap_or_default();
    assert!(
        failure
            .starts_with("RevisionConflict: effective schema-5 policy graph no longer validates"),
        "{failure}"
    );
    assert!(matches!(
        recover_active(&guard).unwrap(),
        RecoveryOutcome::Recovered(_)
    ));
    assert_eq!(fs::read(&master).unwrap(), before_master);
}

#[test]
fn schema5_terminal_undo_checks_loaded_secret_references() {
    for (reference, should_restore) in [
        ("missing-private-token", false),
        ("known-private-token", true),
    ] {
        let root = tempfile::tempdir().unwrap();
        let before_master = include_bytes!("../../../tests/fixtures/target-v5/config.toml");
        let after_master = schema5_master_with_token_ref(reference);
        let before = schema5_inventory(before_master);
        let after = schema5_inventory(&after_master);
        write_schema5_inventory(root.path(), &before);
        let secrets = root.path().join(super::super::secrets::SECRETS_FILENAME);
        fs::write(&secrets, "known-private-token = \"secret\"\n").unwrap();
        fs::set_permissions(&secrets, Permissions::from_mode(0o600)).unwrap();
        let master = root.path().join("config.toml");
        let guard = super::super::write_lock::acquire_for_migration(&master).unwrap();
        let request = TransactionRequest {
            request_id: format!("schema5-secret-{reference}"),
            actor: "operator".into(),
            origin: "offline".into(),
            operation: "edit".into(),
            payload: Vec::new(),
            expected_revision: before.revision(),
            source_schema: 5,
            target_schema: 5,
        };
        let receipt = apply(&guard, &request, &before, &after, || Ok(())).unwrap();

        let outcome = rollback(&guard, "operator", &request.request_id).unwrap();
        if should_restore {
            assert_eq!(receipt.persistence, Persistence::Committed);
            assert!(matches!(outcome, RollbackOutcome::Restored(_)));
            assert_eq!(fs::read(&master).unwrap(), before_master);
        } else {
            assert_eq!(receipt.persistence, Persistence::DurabilityUncertain);
            assert_eq!(outcome, RollbackOutcome::RollbackNotApplicable);
            assert_eq!(fs::read(&master).unwrap(), before_master);
        }
    }
}

#[test]
fn schema5_terminal_undo_refuses_unsafe_foreign_pack_entries() {
    for variant in ["nested", "symlink", "hardlink", "fifo"] {
        let root = tempfile::tempdir().unwrap();
        let before_master = include_bytes!("../../../tests/fixtures/target-v5/config.toml");
        let mut after_master = before_master.to_vec();
        after_master.extend_from_slice(format!("\n# {variant} candidate\n").as_bytes());
        let before = schema5_inventory(before_master);
        let after = schema5_inventory(&after_master);
        write_schema5_inventory(root.path(), &before);
        let master = root.path().join("config.toml");
        let guard = super::super::write_lock::acquire_for_migration(&master).unwrap();
        let request = TransactionRequest {
            request_id: format!("schema5-unsafe-{variant}"),
            actor: "operator".into(),
            origin: "offline".into(),
            operation: "edit".into(),
            payload: Vec::new(),
            expected_revision: before.revision(),
            source_schema: 5,
            target_schema: 5,
        };
        apply(&guard, &request, &before, &after, || Ok(())).unwrap();
        let packs = root.path().join("packs");
        match variant {
            "nested" => fs::create_dir(packs.join("nested.txt")).unwrap(),
            "symlink" => symlink("../config.toml", packs.join("linked.txt")).unwrap(),
            "hardlink" => {
                let source = root.path().join("foreign-source");
                fs::write(&source, b"foreign\n").unwrap();
                fs::hard_link(source, packs.join("linked.txt")).unwrap();
            }
            "fifo" => {
                let path = CString::new(packs.join("special.txt").as_os_str().as_bytes()).unwrap();
                // SAFETY: path is a valid, NUL-terminated pathname in the owned fixture.
                assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            }
            _ => unreachable!(),
        }

        assert_eq!(
            rollback(&guard, "operator", &request.request_id).unwrap(),
            RollbackOutcome::RollbackNotApplicable,
            "variant {variant}"
        );
        assert_eq!(
            fs::read(&master).unwrap(),
            after_master,
            "variant {variant}"
        );
        assert_eq!(
            fs::read(root.path().join("packs/streaming.txt")).unwrap(),
            include_bytes!("../../../tests/fixtures/target-v5/packs/streaming.txt"),
            "variant {variant}"
        );
    }
}

#[test]
fn interrupted_schema5_commit_recovers_through_target_validation() {
    let root = tempfile::tempdir().unwrap();
    let before_master = include_bytes!("../../../tests/fixtures/target-v5/config.toml");
    let mut after_master = before_master.to_vec();
    after_master.extend_from_slice(b"\n# interrupted candidate\n");
    let before = schema5_inventory(before_master);
    let after = schema5_inventory(&after_master);
    write_schema5_inventory(root.path(), &before);
    let master = root.path().join("config.toml");
    let guard = super::super::write_lock::acquire_for_migration(&master).unwrap();
    let request = TransactionRequest {
        request_id: "schema5-recovery".into(),
        actor: "operator".into(),
        origin: "offline".into(),
        operation: "edit".into(),
        payload: Vec::new(),
        expected_revision: before.revision(),
        source_schema: 5,
        target_schema: 5,
    };
    let PrepareOutcome::Prepared(transaction) =
        prepare(&guard, &request, &before, &after, || Ok(())).unwrap()
    else {
        panic!("unexpected replay");
    };
    assert_eq!(
        with_fault(FaultPoint::AfterPromotion, 0, || transaction.commit())
            .unwrap()
            .persistence,
        Persistence::DurabilityUncertain
    );

    let RecoveryOutcome::Recovered(receipt) = recover_active(&guard).unwrap() else {
        panic!("expected schema-5 recovery");
    };
    assert_eq!(receipt.persistence, Persistence::Aborted);
    assert_eq!(fs::read(&master).unwrap(), before_master);
    let receipts = test_receipts(&guard);
    let (stored, evidence) =
        lookup_operation_member_evidence(&guard, &receipts, "operator", &receipt.transaction_id)
            .unwrap()
            .unwrap();
    assert_eq!(stored, *receipt);
    assert_eq!(receipt.changed_members, 1);
    let replaced = evidence
        .iter()
        .find(|member| member.operation == Some(MemberOperation::Replace))
        .unwrap();
    assert_eq!(replaced.restored_digest, replaced.before_digest);
    assert_eq!(replaced.restored_length, replaced.before_length);
    assert_eq!(replaced.restored_uid, replaced.before_uid);
    assert_eq!(replaced.restored_gid, replaced.before_gid);
    assert_eq!(replaced.restored_mode, replaced.before_mode);
    assert!(replaced.restored_device.is_some());
    assert!(replaced.restored_inode.is_some());
    assert_ne!(replaced.restored_inode, replaced.promoted_inode);
    assert!(evidence
        .iter()
        .filter(|member| member.operation.is_none())
        .all(|member| member.before_digest == member.after_digest
            && member.before_length == member.after_length
            && member.before_uid == member.after_uid
            && member.before_gid == member.after_gid
            && member.before_mode == member.after_mode
            && member.before_device.is_some()
            && member.before_inode.is_some()
            && member.promoted_device.is_none()
            && member.promoted_inode.is_none()
            && member.restored_device.is_none()
            && member.restored_inode.is_none()
            && member.restored_digest.is_none()));
}

#[test]
fn schema3_commit_and_interrupted_recovery_use_the_historical_loader() {
    for interrupted in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let before_master =
            "schema_version = 3\n# before\n[upstream]\nservers = [\"192.0.2.1:53\"]\n";
        let after_master =
            "schema_version = 3\n# after\n[upstream]\nservers = [\"192.0.2.1:53\"]\n";
        let before = inventory(&[(PolicyMemberKind::Master, "config.toml", before_master)]);
        let after = inventory(&[(PolicyMemberKind::Master, "config.toml", after_master)]);
        let master = root.path().join("config.toml");
        fs::write(&master, before_master).unwrap();
        let guard = super::super::write_lock::acquire_for_migration(&master).unwrap();
        let request = TransactionRequest {
            request_id: format!("schema3-{interrupted}"),
            actor: "operator".into(),
            origin: "offline".into(),
            operation: "edit".into(),
            payload: Vec::new(),
            expected_revision: before.revision(),
            source_schema: 3,
            target_schema: 3,
        };

        if interrupted {
            let PrepareOutcome::Prepared(transaction) =
                prepare(&guard, &request, &before, &after, || Ok(())).unwrap()
            else {
                panic!("unexpected replay");
            };
            assert_eq!(
                with_fault(FaultPoint::AfterPromotion, 0, || transaction.commit())
                    .unwrap()
                    .persistence,
                Persistence::DurabilityUncertain
            );
            assert!(matches!(
                recover_active(&guard).unwrap(),
                RecoveryOutcome::Recovered(_)
            ));
            assert_eq!(fs::read(&master).unwrap(), before_master.as_bytes());
        } else {
            assert_eq!(
                apply(&guard, &request, &before, &after, || Ok(()))
                    .unwrap()
                    .persistence,
                Persistence::Committed
            );
            assert_eq!(fs::read(&master).unwrap(), after_master.as_bytes());
            assert!(matches!(
                rollback(&guard, "operator", &request.request_id).unwrap(),
                RollbackOutcome::Restored(_)
            ));
            assert_eq!(fs::read(&master).unwrap(), before_master.as_bytes());
        }
    }
}

#[test]
fn terminal_undo_allows_later_edit_and_old_rollback_becomes_inapplicable() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    fixture.prepare(&guard).commit().unwrap();
    migration_journal::refuse_normal_write(guard.tree_io()).unwrap();
    let mut second = fixture.request();
    second.request_id = "second".into();
    second.expected_revision = fixture.after.revision();
    let mut members = fixture.after.members().to_vec();
    members.retain(|member| member.path() != Path::new("packs/new.txt"));
    members.push(
        PolicyRevisionMember::present(
            PolicyMemberKind::Pack,
            PathBuf::from("packs/new.txt"),
            b"later.example\n".to_vec(),
        )
        .unwrap(),
    );
    let later = PolicyRevisionInventory::new(members).unwrap();
    assert_eq!(
        apply(&guard, &second, &fixture.after, &later, || Ok(()))
            .unwrap()
            .persistence,
        Persistence::Committed
    );
    assert_eq!(
        rollback(&guard, "operator-1", "request-1").unwrap(),
        RollbackOutcome::RollbackNotApplicable
    );
    fixture.assert_inventory(&later);
}

#[test]
fn terminal_undo_rejects_a_new_glob_selected_include() {
    let root = tempfile::tempdir().unwrap();
    let includes = root.path().join("profiles.d");
    fs::create_dir(&includes).unwrap();
    let master = root.path().join("config.toml");
    let before_master = "schema_version = 4\nincludes = [\"profiles.d/*.toml\"]\n# before\n[upstream]\nservers = [\"192.0.2.1:53\"]\n";
    let after_master = "schema_version = 4\nincludes = [\"profiles.d/*.toml\"]\n# after\n[upstream]\nservers = [\"192.0.2.1:53\"]\n";
    let before = inventory(&[
        (PolicyMemberKind::Master, "config.toml", before_master),
        (
            PolicyMemberKind::Include,
            "profiles.d/existing.toml",
            "# existing before\n",
        ),
    ]);
    let after = inventory(&[
        (PolicyMemberKind::Master, "config.toml", after_master),
        (
            PolicyMemberKind::Include,
            "profiles.d/existing.toml",
            "# existing after\n",
        ),
    ]);
    for member in before.members() {
        fs::write(
            root.path().join(member.path()),
            member_bytes(member).unwrap(),
        )
        .unwrap();
    }
    let guard = super::super::write_lock::acquire_for_migration(&master).unwrap();
    let request = TransactionRequest {
        request_id: "glob-undo".into(),
        actor: "operator".into(),
        origin: "cli".into(),
        operation: "edit".into(),
        payload: Vec::new(),
        expected_revision: before.revision(),
        source_schema: 4,
        target_schema: 4,
    };
    assert_eq!(
        apply(&guard, &request, &before, &after, || Ok(()))
            .unwrap()
            .persistence,
        Persistence::Committed
    );
    fs::write(includes.join("late.toml"), b"# late policy\n").unwrap();

    assert_eq!(
        rollback(&guard, "operator", "glob-undo").unwrap(),
        RollbackOutcome::RollbackNotApplicable
    );
    assert_eq!(fs::read(&master).unwrap(), after_master.as_bytes());
    assert_eq!(
        fs::read(includes.join("existing.toml")).unwrap(),
        b"# existing after\n"
    );
    assert_eq!(
        fs::read(includes.join("late.toml")).unwrap(),
        b"# late policy\n"
    );
}

#[test]
fn content_or_inode_drift_prevents_recovery_overwrite() {
    // A replaced member, and one that the transaction created: recovery
    // restores the first and deletes the second.
    for (member, skip) in [("include.toml", 0), ("packs/new.txt", 4)] {
        for (new_inode, new_bytes) in [(false, true), (true, false), (true, true)] {
            let fixture = Fixture::new();
            {
                let guard = fixture.guard();
                let transaction = fixture.prepare(&guard);
                with_fault(FaultPoint::AfterPromotion, skip, || transaction.commit()).unwrap();
            }
            let path = fixture.root.path().join(member);
            let mut expected = fs::read(&path).unwrap();
            if new_bytes {
                expected = b"# foreign mutation\n".to_vec();
            }
            if new_inode {
                let foreign = fixture.root.path().join("foreign");
                fs::write(&foreign, &expected).unwrap();
                fs::set_permissions(&foreign, Permissions::from_mode(0o640)).unwrap();
                fs::rename(foreign, &path).unwrap();
            } else {
                fs::write(&path, &expected).unwrap();
            }
            let guard = fixture.guard();
            let error = recover_active(&guard).unwrap_err().to_string();
            assert!(error.contains("RecoveryConflict"), "{member}: {error}");
            assert_eq!(fs::read(path).unwrap(), expected, "{member}");
            assert!(fixture.root.path().join(TXN_DIR_NAME).exists());
        }
    }
}

#[test]
fn same_inode_content_drift_after_prepare_is_detected_before_promotion() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let transaction = fixture.prepare(&guard);
    let path = fixture.root.path().join("include.toml");
    fs::write(&path, b"# altered in place\n").unwrap();
    let receipt = transaction.commit().unwrap();
    assert_eq!(receipt.persistence, Persistence::DurabilityUncertain);
    assert_eq!(fs::read(path).unwrap(), b"# altered in place\n");
}

#[test]
fn unsupported_pack_subtree_links_and_specials_fail_before_fence() {
    for variant in 0..4 {
        let fixture = Fixture::new();
        let path = fixture.root.path().join("packs/bad.txt");
        match variant {
            0 => fs::create_dir(&path).unwrap(),
            1 => symlink("kept.txt", &path).unwrap(),
            2 => fs::hard_link(fixture.root.path().join("packs/kept.txt"), &path).unwrap(),
            _ => {
                let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
                // SAFETY: cpath is a valid NUL-terminated path and mode is valid.
                assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
            }
        }
        let guard = fixture.guard();
        assert!(prepare(
            &guard,
            &fixture.request(),
            &fixture.before,
            &fixture.after,
            || Ok(())
        )
        .is_err());
        assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
    }
}

#[test]
fn decoder_rejects_unknown_duplicate_path_role_blob_and_staging_fields() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let transaction = fixture.prepare(&guard);
    let bytes = encode(&transaction.journal.borrow()).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    for mutation in 0..6 {
        let mut invalid = value.clone();
        match mutation {
            0 => {
                invalid["future_field"] = true.into();
            }
            1 => {
                invalid["format_version"] = 3.into();
            }
            2 => {
                invalid["members"][0]["path"] = "../escape".into();
            }
            3 => {
                invalid["members"][0]["before"]["blob"] = "../escape".into();
            }
            4 => {
                invalid["members"][1]["path"] = invalid["members"][0]["path"].clone();
            }
            _ => {
                invalid["members"][0]["role"] = "directory_tree".into();
            }
        }
        assert!(decode(&serde_json::to_vec(&invalid).unwrap(), guard.tree_io()).is_err());
    }

    // The undamaged record must pass, or the refusals below prove nothing.
    // `parent` is missing from the damage: the cleanup checks it, not decode.
    let refusal = |journal: &serde_json::Value| {
        let bytes = serde_json::to_vec(journal).unwrap();
        format!("{:#}", decode(&bytes, guard.tree_io()).unwrap_err())
    };
    let after = value["members"][0]["after"].clone();
    let plus_one = |field: &str| serde_json::json!(after[field].as_u64().unwrap() + 1);
    let mut linked = value.clone();
    linked["members"][0]["promoted_inode"] = serde_json::json!({"device": 1, "inode": 2});
    linked["members"][0]["linked_staging"] = serde_json::json!({
        "parent": {"device": 1, "inode": 1},
        "name": ".warden-write-abcdef0123456789abcdef0123456789",
        "payload": {"device": 1, "inode": 2},
        "payload_uid": after["uid"],
        "payload_gid": after["gid"],
        "payload_mode": after["mode"],
        "payload_length": after["length"],
        "payload_digest": after["digest"]
    });
    decode(&serde_json::to_vec(&linked).unwrap(), guard.tree_io()).unwrap();
    let shape = "invalid linked staging receipt shape";
    let state = "linked staging receipt does not match member state";
    for (field, damage, expected) in [
        ("name", "../escape".into(), shape),
        (
            "payload",
            serde_json::json!({"device": 1, "inode": 3}),
            state,
        ),
        ("payload_uid", plus_one("uid"), state),
        ("payload_gid", plus_one("gid"), state),
        ("payload_mode", plus_one("mode"), state),
        ("payload_length", plus_one("length"), state),
        ("payload_digest", "0".repeat(64).into(), state),
        ("future_field", true.into(), "unknown field `future_field`"),
    ] {
        let mut invalid = linked.clone();
        invalid["members"][0]["linked_staging"][field] = damage;
        let error = refusal(&invalid);
        assert!(error.contains(expected), "{field}: {error}");
    }

    // No version has written this record. A journal that holds it is refused,
    // never read without it.
    let mut old = value.clone();
    old["members"][0]["promoted_inode"] = serde_json::json!({"device": 1, "inode": 2});
    old["members"][0]["staging"] = serde_json::json!({
        "parent": {"device": 1, "inode": 1},
        "name": ".warden-write-ABCDEF0123456789ABCDEF0123456789",
        "directory": {"device": 1, "inode": 3},
        "directory_uid": after["uid"],
        "directory_gid": after["gid"],
        "directory_mode": 448,
        "payload": {"device": 1, "inode": 2},
        "payload_uid": after["uid"],
        "payload_gid": after["gid"],
        "payload_mode": after["mode"],
        "payload_links": 1,
        "payload_length": after["length"],
        "payload_digest": after["digest"]
    });
    let error = refusal(&old);
    assert!(error.contains("unknown field `staging`"), "{error}");

    let duplicate = String::from_utf8(bytes).unwrap().replacen(
        "\"format_version\":2",
        "\"format_version\":2,\"format_version\":2",
        1,
    );
    assert!(decode(duplicate.as_bytes(), guard.tree_io()).is_err());
}

#[test]
fn legacy_format_is_not_decoded_or_mutated_by_format2() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    migration_journal::create_fence(&guard).unwrap();
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let fence = private_dir(tree.root, TXN_DIR_NAME, &owner, false).unwrap();
    let bytes = br#"{"format_version":1,"legacy":"opaque"}"#;
    write_new(&fence, JOURNAL_NAME, bytes, &owner).unwrap();
    assert_eq!(
        recover_active(&guard).unwrap(),
        RecoveryOutcome::LegacyActive
    );
    assert_eq!(
        read_optional_private(&fence, JOURNAL_NAME, &owner, MAX_MANIFEST_BYTES)
            .unwrap()
            .unwrap(),
        bytes
    );
}

#[test]
fn noop_receipt_keeps_revision_and_inode() {
    let fixture = Fixture::new();
    let before_inode = Inode::of(&fs::metadata(fixture.master()).unwrap());
    let guard = fixture.guard();
    let receipt = apply(
        &guard,
        &fixture.request(),
        &fixture.before,
        &fixture.before,
        || Ok(()),
    )
    .unwrap();
    assert_eq!(receipt.changed_members, 0);
    assert_eq!(receipt.before_revision, receipt.after_revision);
    assert_eq!(
        before_inode,
        Inode::of(&fs::metadata(fixture.master()).unwrap())
    );
}

#[test]
fn format2_setup_is_identified_atomically_on_both_sides_of_rename() {
    for point in [FaultPoint::SetupReady, FaultPoint::FencePublished] {
        let fixture = Fixture::new();
        {
            let guard = fixture.guard();
            assert!(with_fault(point, 0, || prepare(
                &guard,
                &fixture.request(),
                &fixture.before,
                &fixture.after,
                || Ok(())
            ))
            .is_err());
            if fixture.root.path().join(TXN_DIR_NAME).exists() {
                assert_eq!(
                    fs::read(fixture.root.path().join(TXN_DIR_NAME).join(SETUP_MARKER)).unwrap(),
                    b"2\n"
                );
            }
        }
        let guard = fixture.guard();
        assert_eq!(
            recover_active(&guard).unwrap(),
            RecoveryOutcome::SetupRemoved
        );
        fixture.assert_inventory(&fixture.before);
    }
}

#[test]
fn format2_setup_cleanup_survives_sigkill() {
    for point in [
        FaultPoint::SetupCleanupPublished,
        FaultPoint::SetupCleanupMemberUnlinked,
    ] {
        let fixture = Fixture::new();
        child_crash(fixture.root.path(), FaultPoint::JournalRename, 0, false);
        child_crash(fixture.root.path(), point, 0, true);
        let guard = fixture.guard();
        assert_eq!(
            recover_active(&guard).unwrap(),
            RecoveryOutcome::SetupRemoved
        );
        assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
        assert!(!fixture.root.path().join(SETUP_STAGE).exists());
        fixture.assert_inventory(&fixture.before);
    }
}

#[test]
fn active_format2_marker_must_be_exact() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let fence = publish_fence(tree, &owner).unwrap();
    unlink_at(&fence, OsStr::new(SETUP_MARKER)).unwrap();
    write_new(&fence, SETUP_MARKER, b"", &owner).unwrap();
    assert!(recover_active(&guard)
        .unwrap_err()
        .to_string()
        .contains("invalid format2 setup marker"));
    assert!(fixture.root.path().join(TXN_DIR_NAME).exists());
}

#[test]
fn snapshot_matching_accepts_empty_and_exact_size_and_rejects_other_lengths() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    for bytes in [b"".as_slice(), b"exact bytes".as_slice()] {
        let member = fixture.root.path().join("snapshot.toml");
        fs::write(&member, bytes).unwrap();
        let plan = guard
            .tree_io()
            .plan_root_file_no_follow(Path::new("snapshot.toml"))
            .unwrap();
        let metadata = plan.original_metadata().unwrap();
        let inode = Inode::of(metadata);
        let state = FileState::new(bytes, metadata, "unused".into());
        assert_eq!(
            read_plan(&plan, bytes.len() as u64).unwrap(),
            Some(bytes.to_vec())
        );
        assert!(plan_matches(&plan, Some(&state), Some(&inode)).unwrap());

        let longer = FileState::new(b"a longer candidate image", metadata, "unused".into());
        assert!(!plan_matches(&plan, Some(&longer), Some(&inode)).unwrap());
        if !bytes.is_empty() {
            let shorter = FileState::new(b"", metadata, "unused".into());
            assert!(!plan_matches(&plan, Some(&shorter), Some(&inode)).unwrap());
            assert!(read_plan(&plan, 0).is_err());
        }
    }
}

/// The retained undo directory of the fixture request, with its owner and
/// journal.
fn retained_undo(guard: &MigrationWriteLock) -> (File, Metadata, Journal) {
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let store = open_store(tree, &owner, false).unwrap().unwrap();
    let key = request_key("operator-1", "request-1");
    let undo = private_dir(&store, &key, &owner, false).unwrap();
    let journal = read_journal(&undo, &owner, tree).unwrap();
    (undo, owner, journal)
}

#[test]
fn an_intact_committed_tree_passes_the_inventory_check() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    fixture.prepare(&guard).commit().unwrap();
    let (undo, owner, journal) = retained_undo(&guard);
    verify_inventory(&guard, &undo, &owner, &journal, false).unwrap();
}

#[test]
fn a_member_absent_in_the_journal_and_on_disk_passes_the_inventory_check() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    fixture.prepare(&guard).commit().unwrap();
    assert!(matches!(
        rollback(&guard, "operator-1", "request-1").unwrap(),
        RollbackOutcome::Restored(_)
    ));
    let (undo, owner, journal) = retained_undo(&guard);
    let created = journal
        .members
        .iter()
        .find(|member| member.path == "packs/new.txt")
        .unwrap();
    assert!(created.before.is_none());
    assert!(!fixture.root.path().join(&created.path).exists());
    verify_inventory(&guard, &undo, &owner, &journal, true).unwrap();
}

#[test]
fn the_same_content_under_another_inode_is_reported_as_drift() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    fixture.prepare(&guard).commit().unwrap();
    let (undo, owner, journal) = retained_undo(&guard);
    let displaced = tempfile::tempdir().unwrap();
    replace_with_copy(&fixture.master(), &displaced.path().join("config.toml"));
    let error = verify_inventory(&guard, &undo, &owner, &journal, false).unwrap_err();
    assert!(
        format!("{error:#}").contains("RecoveryConflict: member drift: config.toml"),
        "{error:#}"
    );
}

#[test]
fn member_plan_admits_combined_blobs_at_exact_budget_and_rejects_plus_one() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let before_bytes = "before";
    let after_bytes = "after!!";
    fs::write(&master, before_bytes).unwrap();
    let guard = super::super::write_lock::acquire_for_migration(&master).unwrap();
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let before = inventory(&[(PolicyMemberKind::Master, "config.toml", before_bytes)]);
    let after = inventory(&[(PolicyMemberKind::Master, "config.toml", after_bytes)]);
    let exact = (before_bytes.len() + after_bytes.len()) as u64;

    let (_, _, blobs) =
        plan_members_with_blob_budget(tree, Some(&before), &after, &owner, exact).unwrap();
    assert_eq!(
        blobs.values().map(|bytes| bytes.len() as u64).sum::<u64>(),
        exact
    );
    let error = plan_members_with_blob_budget(tree, Some(&before), &after, &owner, exact - 1)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("blob budget exceeded"), "{error}");
}

#[test]
fn repair_capture_applies_the_combined_budget_before_retaining_images() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let before_bytes = "old";
    let after_bytes = "new!";
    fs::write(&master, before_bytes).unwrap();
    let guard = super::super::write_lock::acquire_for_migration(&master).unwrap();
    let desired = inventory(&[(PolicyMemberKind::Master, "config.toml", after_bytes)]);
    let exact = (before_bytes.len() + after_bytes.len()) as u64;

    RepairDestinationSet::capture_with_blob_budget(&guard, &desired, exact).unwrap();
    let error = RepairDestinationSet::capture_with_blob_budget(&guard, &desired, exact - 1)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("blob budget exceeded"), "{error}");
}

#[test]
fn recovery_accepts_either_image_when_before_and_after_have_different_lengths() {
    for (old, new) in [("", "longer image"), ("longer image", ""), ("same", "size")] {
        for committed in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let master = root.path().join("config.toml");
            let master_bytes = "schema_version = 4\n[upstream]\nservers = [\"192.0.2.1:53\"]\n\n[[custom_lists]]\nid = \"payload\"\n";
            fs::write(&master, master_bytes).unwrap();
            fs::create_dir(root.path().join("packs")).unwrap();
            let pack = root.path().join("packs/payload.txt");
            fs::write(&pack, old).unwrap();
            let guard = super::super::write_lock::acquire_for_migration(&master).unwrap();
            let before = inventory(&[
                (PolicyMemberKind::Master, "config.toml", master_bytes),
                (PolicyMemberKind::Pack, "packs/payload.txt", old),
            ]);
            let after = inventory(&[
                (PolicyMemberKind::Master, "config.toml", master_bytes),
                (PolicyMemberKind::Pack, "packs/payload.txt", new),
            ]);
            let request = TransactionRequest {
                request_id: "recovery-lengths".into(),
                actor: "operator".into(),
                origin: "cli".into(),
                operation: "edit".into(),
                payload: Vec::new(),
                expected_revision: before.revision(),
                source_schema: 4,
                target_schema: 4,
            };
            let PrepareOutcome::Prepared(transaction) =
                prepare(&guard, &request, &before, &after, || Ok(())).unwrap()
            else {
                panic!("unexpected replay");
            };
            if committed {
                assert_eq!(
                    transaction.commit().unwrap().persistence,
                    Persistence::Committed
                );
                assert!(matches!(
                    rollback(&guard, "operator", "recovery-lengths").unwrap(),
                    RollbackOutcome::Restored(_)
                ));
            } else {
                drop(transaction);
                assert!(matches!(
                    recover_active(&guard).unwrap(),
                    RecoveryOutcome::Recovered(_)
                ));
            }
            assert_eq!(fs::read(&master).unwrap(), master_bytes.as_bytes());
            assert_eq!(fs::read(&pack).unwrap(), old.as_bytes());
        }
    }
}

#[test]
fn root_replacement_before_prepare_or_during_validation_never_publishes_intent() {
    for during_validation in [false, true] {
        let fixture = Fixture::new();
        let guard = fixture.guard();
        let receipts = test_receipts(&guard);
        let displaced = tempfile::tempdir().unwrap();
        let detached = displaced.path().join("detached");
        let replace = || {
            fs::rename(fixture.root.path(), &detached).unwrap();
            fs::create_dir(fixture.root.path()).unwrap();
        };
        if !during_validation {
            replace();
        }

        let result = super::prepare(
            &guard,
            &receipts,
            &fixture.request(),
            &fixture.before,
            &fixture.after,
            || {
                if during_validation {
                    replace();
                }
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
        assert!(!detached.join(TXN_DIR_NAME).exists());
        assert!(!detached.join(SETUP_STAGE).exists());
        for member in fixture.before.members() {
            assert_eq!(
                fs::read(detached.join(member.path())).unwrap(),
                member_bytes(member).unwrap()
            );
        }
        assert!(directory_names(&receipts.directory, 1).unwrap().is_empty());
    }
}

#[test]
fn root_replacement_refuses_recovery_without_touching_the_detached_intent() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    drop(fixture.prepare(&guard));
    let journal = fs::read(fixture.root.path().join(TXN_DIR_NAME).join(JOURNAL_NAME)).unwrap();
    let displaced = tempfile::tempdir().unwrap();
    let detached = displaced.path().join("detached");
    fs::rename(fixture.root.path(), &detached).unwrap();
    fs::create_dir(fixture.root.path()).unwrap();

    assert!(super::recover_active(&guard, &receipts).is_err());
    assert_eq!(
        fs::read(detached.join(TXN_DIR_NAME).join(JOURNAL_NAME)).unwrap(),
        journal
    );
    assert!(fs::read_dir(fixture.root.path()).unwrap().next().is_none());
}

fn assert_independent_masters(masters: &[PathBuf; 2], data: &File) {
    const BEFORE: &str = "schema_version = 4\n# before\n[upstream]\nservers = [\"192.0.2.1:53\"]\n";
    const AFTER: &str = "schema_version = 4\n# after\n[upstream]\nservers = [\"192.0.2.1:53\"]\n";
    let mut completed = Vec::new();
    for (index, master) in masters.iter().enumerate() {
        let name = master.file_name().unwrap().to_str().unwrap();
        let before = inventory(&[(PolicyMemberKind::Master, name, BEFORE)]);
        let after = inventory(&[(PolicyMemberKind::Master, name, AFTER)]);
        fs::create_dir_all(master.parent().unwrap()).unwrap();
        fs::write(master, BEFORE).unwrap();
        let guard = super::super::write_lock::acquire_for_migration(master).unwrap();
        let receipts = ReceiptStore::open(data, &guard).unwrap();
        assert!(is_hash(&receipts.namespace));
        let request = TransactionRequest {
            request_id: "same-request".into(),
            actor: "same-actor".into(),
            origin: "cli".into(),
            operation: "edit".into(),
            payload: vec![index as u8],
            expected_revision: before.revision(),
            source_schema: 4,
            target_schema: 4,
        };
        let receipt =
            super::apply(&guard, &receipts, &request, &before, &after, || Ok(())).unwrap();
        assert_eq!(receipt.persistence, Persistence::Committed);
        completed.push((request, before, after, receipt, receipts.namespace));
    }
    assert_ne!(completed[0].4, completed[1].4);
    for (master, (request, before, after, expected, namespace)) in masters.iter().zip(completed) {
        let guard = super::super::write_lock::acquire_for_migration(master).unwrap();
        let receipts = ReceiptStore::open(data, &guard).unwrap();
        assert_eq!(receipts.namespace, namespace);
        assert_eq!(
            super::recover_active(&guard, &receipts).unwrap(),
            RecoveryOutcome::Absent
        );
        assert_eq!(
            super::apply(&guard, &receipts, &request, &before, &after, || {
                bail!("retry must replay without validation")
            })
            .unwrap(),
            expected
        );
        assert_eq!(fs::read(master).unwrap(), AFTER.as_bytes());
    }
}

#[test]
fn nested_config_roots_sharing_data_have_independent_receipts_and_retry_keys() {
    let base = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    assert_independent_masters(
        &[
            base.path().join("config.toml"),
            base.path().join("staging/config.toml"),
        ],
        &File::open(data.path()).unwrap(),
    );
}

#[test]
fn different_masters_in_one_root_have_independent_receipts_undo_and_retry_keys() {
    let base = tempfile::tempdir().unwrap();
    assert_independent_masters(
        &[
            base.path().join("first.toml"),
            base.path().join("second.toml"),
        ],
        &File::open(base.path()).unwrap(),
    );
}

#[test]
fn recovery_does_not_parse_a_foreign_masters_receipts() {
    let fixture = Fixture::new();
    let foreign = Fixture::new();
    let data = tempfile::tempdir().unwrap();
    let directory = File::open(data.path()).unwrap();
    let guard = fixture.guard();
    let foreign_guard = foreign.guard();
    let receipts = ReceiptStore::open(&directory, &guard).unwrap();
    let foreign_receipts = ReceiptStore::open(&directory, &foreign_guard).unwrap();
    let key = request_key("same-actor", "same-request");
    write_new(
        &foreign_receipts.directory,
        &format!("{key}.json"),
        b"invalid foreign JSON",
        &foreign_receipts.owner,
    )
    .unwrap();

    assert_eq!(
        super::recover_active(&guard, &receipts).unwrap(),
        RecoveryOutcome::Absent
    );
    assert!(receipts.read(&key, guard.tree_io()).unwrap().is_none());
    assert!(foreign_receipts
        .read(&key, foreign_guard.tree_io())
        .is_err());
    assert!(super::recover_active(&guard, &foreign_receipts)
        .unwrap_err()
        .to_string()
        .contains("ReceiptStoreMismatch"));
}

#[test]
fn receipt_base_and_master_namespace_refuse_mode_changes_and_replacement() {
    for namespace in [false, true] {
        let fixture = Fixture::new();
        let guard = fixture.guard();
        let data = tempfile::tempdir().unwrap();
        let directory = File::open(data.path()).unwrap();
        let receipts = ReceiptStore::open(&directory, &guard).unwrap();
        let path = if namespace {
            data.path().join(RECEIPT_DIR).join(&receipts.namespace)
        } else {
            data.path().join(RECEIPT_DIR)
        };
        fs::set_permissions(&path, Permissions::from_mode(0o750)).unwrap();
        assert!(receipts.check().is_err());
        assert!(ReceiptStore::open(&directory, &guard).is_err());
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        receipts.check().unwrap();
        fs::rename(&path, data.path().join("detached")).unwrap();
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        assert!(receipts.check().is_err());
    }
}

#[test]
fn receipt_store_is_node_local_and_mismatch_or_replacement_refuses_recovery() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let data = tempfile::tempdir().unwrap();
    let receipts = ReceiptStore::open(&File::open(data.path()).unwrap(), &guard).unwrap();
    let transaction = match super::prepare(
        &guard,
        &receipts,
        &fixture.request(),
        &fixture.before,
        &fixture.after,
        || Ok(()),
    )
    .unwrap()
    {
        PrepareOutcome::Prepared(transaction) => transaction,
        _ => panic!("unexpected replay"),
    };
    let key = request_key("operator-1", "request-1");
    assert!(data
        .path()
        .join(RECEIPT_DIR)
        .join(master_namespace(guard.canonical_master()))
        .join(format!("{key}.json"))
        .exists());
    assert!(!fixture.root.path().join(RECEIPT_DIR).exists());
    drop(transaction);
    let unrelated_data = tempfile::tempdir().unwrap();
    let unrelated =
        ReceiptStore::open(&File::open(unrelated_data.path()).unwrap(), &guard).unwrap();
    assert!(super::recover_active(&guard, &unrelated)
        .unwrap_err()
        .to_string()
        .contains("ReceiptStoreMismatch"));
    fs::rename(data.path().join(RECEIPT_DIR), data.path().join("detached")).unwrap();
    fs::create_dir(data.path().join(RECEIPT_DIR)).unwrap();
    fs::set_permissions(data.path().join(RECEIPT_DIR), Permissions::from_mode(0o700)).unwrap();
    assert!(receipts.check().is_err());
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn inode_identity_ignores_the_device_and_keeps_it_in_the_format() {
    let inode = |device, inode| Inode { device, inode };
    assert_eq!(inode(1, 5), inode(2, 5));
    assert_ne!(inode(1, 5), inode(1, 6));
    assert_eq!(
        serde_json::to_value(inode(1, 5)).unwrap(),
        serde_json::json!({"device": 1, "inode": 5})
    );
}

/// The receipt and the retained undo journal of the fixture request.
fn record_paths(fixture: &Fixture, guard: &MigrationWriteLock) -> (PathBuf, PathBuf) {
    let namespace = master_namespace(guard.canonical_master());
    let key = request_key("operator-1", "request-1");
    (
        fixture
            .root
            .path()
            .join("node-data")
            .join(RECEIPT_DIR)
            .join(&namespace)
            .join(format!("{key}.json")),
        fixture
            .root
            .path()
            .join(STORE_DIR_NAME)
            .join(&namespace)
            .join(&key)
            .join(JOURNAL_NAME),
    )
}

/// Move `path` to `original` and copy it back with its modes, owners and
/// times. The original stays linked, so the copy cannot reuse its inode.
fn replace_with_copy(path: &Path, original: &Path) {
    fs::rename(path, original).unwrap();
    let status = std::process::Command::new("cp")
        .arg("-a")
        .arg(original)
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn committed_records_survive_a_device_number_change() {
    let fixture = Fixture::new();
    let committed = {
        let guard = fixture.guard();
        apply(
            &guard,
            &fixture.request(),
            &fixture.before,
            &fixture.after,
            || Ok(()),
        )
        .unwrap()
    };
    assert!(shift_devices_for_test(fixture.root.path()) >= 2);
    let guard = fixture.guard();
    assert_eq!(recover_active(&guard).unwrap(), RecoveryOutcome::Absent);
    assert_eq!(
        lookup_receipt(&guard, "operator-1", "request-1").unwrap(),
        Some(committed.clone())
    );
    let replay = apply(
        &guard,
        &fixture.request(),
        &fixture.before,
        &fixture.after,
        || bail!("must not revalidate replay"),
    )
    .unwrap();
    assert_eq!(replay, committed);
    let RollbackOutcome::Restored(restored) = rollback(&guard, "operator-1", "request-1").unwrap()
    else {
        panic!("expected restore");
    };
    assert!(restored.rollback_restored);
    fixture.assert_inventory(&fixture.before);

    // Retention reclaims a record written before the change.
    let fixture = Fixture::new();
    fixture.prepare(&fixture.guard()).commit().unwrap();
    shift_devices_for_test(fixture.root.path());
    let guard = fixture.guard();
    let tree = guard.tree_io();
    let receipts = test_receipts(&guard);
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let undo = open_store(tree, &owner, false).unwrap().unwrap();
    let key = request_key("operator-1", "request-1");
    let record = receipts.read(&key, tree).unwrap().unwrap();
    assert_ne!(record.tree.device, tree.root.metadata().unwrap().dev());
    receipts
        .admit(tree, &undo, record.retain_until, ActorClass::Operator, 1)
        .unwrap();
    assert!(receipts.read(&key, tree).unwrap().is_none());
    assert!(inspect_at(&undo, OsStr::new(&key)).unwrap().is_none());
}

#[test]
fn records_with_another_inode_still_refuse_after_a_device_number_change() {
    for (journal, field, expected) in [
        (false, "tree", "receipt identity mismatch"),
        (true, "root", "transaction tree identity mismatch"),
        (true, "receipt_store", "ReceiptStoreMismatch"),
    ] {
        let fixture = Fixture::new();
        let guard = fixture.guard();
        fixture.prepare(&guard).commit().unwrap();
        shift_devices_for_test(fixture.root.path());
        let (receipt, undo) = record_paths(&fixture, &guard);
        let path = if journal { undo } else { receipt };
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let inode = json[field]["inode"].as_u64().unwrap();
        json[field]["inode"] = inode.wrapping_add(1).into();
        fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
        let error = lookup_receipt(&guard, "operator-1", "request-1").unwrap_err();
        assert!(
            format!("{error:#}").contains(expected),
            "{field}: {error:#}"
        );
    }
}

#[test]
fn interrupted_transactions_recover_after_a_device_number_change() {
    for point in [
        FaultPoint::BeforePromotion,
        FaultPoint::AfterPromotionRename,
        FaultPoint::AfterRollbackStageLink,
        FaultPoint::RollbackReady,
        FaultPoint::AfterTerminalRename,
    ] {
        let fixture = Fixture::new();
        child_crash(fixture.root.path(), point, 0, false);
        assert!(shift_devices_for_test(fixture.root.path()) > 0, "{point:?}");
        let guard = fixture.guard();
        let outcome = recover_active(&guard)
            .unwrap_or_else(|error| panic!("recovery failed at {point:?}: {error:#}"));
        assert_ne!(outcome, RecoveryOutcome::LegacyActive);
        let receipt = lookup_receipt(&guard, "operator-1", "request-1").unwrap();
        if point == FaultPoint::AfterTerminalRename {
            assert_eq!(receipt.unwrap().persistence, Persistence::Committed);
            fixture.assert_inventory(&fixture.after);
        } else {
            assert!(
                receipt.is_none_or(|receipt| receipt.persistence == Persistence::Aborted),
                "{point:?}"
            );
            fixture.assert_inventory(&fixture.before);
        }
        assert_no_write_stages(fixture.root.path());
        assert_policy_loadable(&fixture, &guard);
    }

    // A recovery killed in its turn leaves records written in two boots.
    let fixture = Fixture::new();
    child_crash(fixture.root.path(), FaultPoint::AfterPromotion, 4, false);
    shift_devices_for_test(fixture.root.path());
    child_crash(
        fixture.root.path(),
        FaultPoint::AfterRollbackRestoreRename,
        2,
        true,
    );
    shift_devices_for_test(fixture.root.path());
    let guard = fixture.guard();
    assert!(matches!(
        recover_active(&guard).unwrap(),
        RecoveryOutcome::Recovered(_)
    ));
    fixture.assert_inventory(&fixture.before);
    assert_no_write_stages(fixture.root.path());
}

#[test]
fn a_copied_root_or_receipt_store_still_refuses_after_a_device_number_change() {
    let fixture = Fixture::new();
    drop(fixture.prepare(&fixture.guard()));
    shift_devices_for_test(fixture.root.path());
    let journal = fs::read(fixture.root.path().join(TXN_DIR_NAME).join(JOURNAL_NAME)).unwrap();
    let displaced = tempfile::tempdir().unwrap();
    let detached = displaced.path().join("detached");
    replace_with_copy(fixture.root.path(), &detached);
    let error = recover_active(&fixture.guard()).unwrap_err();
    assert!(
        format!("{error:#}").contains("transaction tree identity mismatch"),
        "{error:#}"
    );
    for root in [fixture.root.path(), detached.as_path()] {
        assert_eq!(
            fs::read(root.join(TXN_DIR_NAME).join(JOURNAL_NAME)).unwrap(),
            journal
        );
    }

    let fixture = Fixture::new();
    fixture.prepare(&fixture.guard()).commit().unwrap();
    shift_devices_for_test(fixture.root.path());
    let data = fixture.root.path().join("node-data");
    replace_with_copy(&data.join(RECEIPT_DIR), &data.join("detached"));
    let error = lookup_receipt(&fixture.guard(), "operator-1", "request-1").unwrap_err();
    assert!(
        format!("{error:#}").contains("ReceiptStoreMismatch"),
        "{error:#}"
    );
}

#[test]
fn legacy_base_receipt_without_operator_plan_hash_still_decodes() {
    let encoded = serde_json::json!({
        "revision_scope": "policy_tree_v1",
        "transaction_id": "0".repeat(32),
        "request_id": "legacy-request",
        "actor": "legacy-actor",
        "origin": "legacy-origin",
        "operation": "legacy-operation",
        "payload_hash": "1".repeat(64),
        "plan_hash": "2".repeat(64),
        "before_revision": "3".repeat(64),
        "after_revision": "4".repeat(64),
        "created_unix_seconds": 1,
        "persistence": "committed",
        "changed_members": 1,
        "rollback_restored": false,
        "audit_pending": false,
        "failure": null
    });
    let receipt: BaseReceipt = serde_json::from_value(encoded).unwrap();
    assert_eq!(receipt.operator_plan_hash, None);
}

#[test]
fn expiry_reclaims_only_terminal_records_after_retention_promise() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipt = fixture.prepare(&guard).commit().unwrap();
    let tree = guard.tree_io();
    let receipts = test_receipts(&guard);
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let undo = open_store(tree, &owner, false).unwrap().unwrap();
    let key = request_key("operator-1", "request-1");
    let record = receipts.read(&key, tree).unwrap().unwrap();
    assert!(record.retain_until >= receipt.created_unix_seconds + MIN_RETENTION_SECONDS);
    assert!(receipts
        .admit(
            tree,
            &undo,
            record.retain_until - 1,
            ActorClass::Operator,
            1
        )
        .is_err());
    assert!(receipts.read(&key, tree).unwrap().is_some());
    receipts
        .admit(tree, &undo, record.retain_until, ActorClass::Operator, 1)
        .unwrap();
    assert!(receipts.read(&key, tree).unwrap().is_none());
    assert!(inspect_at(&undo, OsStr::new(&key)).unwrap().is_none());
    fixture.assert_inventory(&fixture.after);
}

/// Write `name` into the receipt namespace of `test_receipts` as the
/// daemon would, 0600, and return its path.
fn write_receipt_member(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    name: &str,
    bytes: &[u8],
) -> PathBuf {
    write_new(&receipts.directory, name, bytes, &receipts.owner).unwrap();
    guard
        .tree_io()
        .identity
        .root
        .join("node-data")
        .join(RECEIPT_DIR)
        .join(master_namespace(guard.canonical_master()))
        .join(name)
}

#[test]
fn corrupt_receipt_is_skipped_by_admission_and_named() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let tree = guard.tree_io();
    let receipts = test_receipts(&guard);
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let undo = open_store(tree, &owner, true).unwrap().unwrap();
    let corrupt =
        write_receipt_member(&guard, &receipts, &format!("{}.json", "a".repeat(64)), b"{");

    let skipped = receipts
        .admit(
            tree,
            &undo,
            unix_seconds().unwrap(),
            ActorClass::Operator,
            2,
        )
        .unwrap()
        .skipped;
    assert_eq!(skipped, vec![corrupt.clone()]);
    assert!(corrupt.exists());
    assert_eq!(
        fixture.prepare(&guard).commit().unwrap().persistence,
        Persistence::Committed
    );
    assert!(corrupt.exists());
}

#[test]
fn unexpected_receipt_member_is_skipped_and_named() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let tree = guard.tree_io();
    let receipts = test_receipts(&guard);
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let undo = open_store(tree, &owner, true).unwrap().unwrap();
    let stray = write_receipt_member(&guard, &receipts, "stray.txt", b"stray");
    let stage = write_receipt_member(&guard, &receipts, "not-a-key.next", b"stage");

    let skipped = receipts
        .admit(
            tree,
            &undo,
            unix_seconds().unwrap(),
            ActorClass::Operator,
            3,
        )
        .unwrap()
        .skipped;
    assert_eq!(skipped, vec![stage.clone(), stray.clone()]);
    assert!(stray.exists() && stage.exists());
    assert_eq!(
        super::lookup_operation_receipt(&guard, &receipts, "operator-1", &"0".repeat(32)).unwrap(),
        None
    );
}

#[test]
fn corrupt_receipt_does_not_block_recover_active() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    let committed = fixture.prepare(&guard).commit().unwrap();
    let corrupt =
        write_receipt_member(&guard, &receipts, &format!("{}.json", "a".repeat(64)), b"{");

    assert_eq!(
        super::recover_active(&guard, &receipts).unwrap(),
        RecoveryOutcome::Absent
    );
    assert!(super::pending_completion_receipts(&guard, &receipts)
        .unwrap()
        .is_empty());
    assert_eq!(
        super::lookup_operation_receipt(&guard, &receipts, "operator-1", &committed.transaction_id)
            .unwrap(),
        Some(committed)
    );
    assert!(corrupt.exists());
}

#[test]
fn corrupt_receipt_lookup_of_same_key_fails_naming_file() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    fixture.prepare(&guard).commit().unwrap();
    let (receipt, _) = record_paths(&fixture, &guard);
    fs::write(&receipt, b"{").unwrap();

    let error = lookup_receipt(&guard, "operator-1", "request-1").unwrap_err();
    let path = fs::canonicalize(&receipt).unwrap();
    assert!(
        format!("{error:#}").contains(&path.display().to_string()),
        "{error:#}"
    );
    assert!(apply(
        &guard,
        &fixture.request(),
        &fixture.before,
        &fixture.after,
        || Ok(())
    )
    .is_err());
    assert_eq!(fs::read(&receipt).unwrap(), b"{");
}

#[test]
fn corrupt_receipt_counts_toward_capacity() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let tree = guard.tree_io();
    let receipts = test_receipts(&guard);
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let undo = open_store(tree, &owner, true).unwrap().unwrap();
    write_receipt_member(&guard, &receipts, &format!("{}.json", "a".repeat(64)), b"{");

    assert!(receipts
        .admit(
            tree,
            &undo,
            unix_seconds().unwrap(),
            ActorClass::Operator,
            1
        )
        .unwrap_err()
        .to_string()
        .starts_with("IdempotencyStoreFull:"));
}

#[test]
fn malformed_undo_entry_is_skipped_by_budget_with_path() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let store = open_store(tree, &owner, true).unwrap().unwrap();
    let namespace = fs::canonicalize(
        fixture
            .root
            .path()
            .join(STORE_DIR_NAME)
            .join(master_namespace(guard.canonical_master())),
    )
    .unwrap();
    let file = namespace.join("a".repeat(64));
    write_new(&store, &"a".repeat(64), b"not a directory", &owner).unwrap();
    let open = namespace.join(format!("retired-{}", "b".repeat(64)));
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, Permissions::from_mode(0o755)).unwrap();

    let usage = test_receipts(&guard)
        .admit(
            tree,
            &store,
            unix_seconds().unwrap(),
            ActorClass::Operator,
            1,
        )
        .unwrap();
    assert_eq!(usage.skipped, vec![file.clone(), open.clone()]);
    assert_eq!(usage.operator, ShareUsage::default());
    ensure_undo_budget(&usage, 0, 0).unwrap();
    assert_eq!(
        fixture.prepare(&guard).commit().unwrap().persistence,
        Persistence::Committed
    );
    assert!(file.exists() && open.exists());
}

#[test]
fn failed_expiry_keeps_receipt_live_and_admits() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    fixture.prepare(&guard).commit().unwrap();
    let tree = guard.tree_io();
    let receipts = test_receipts(&guard);
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let undo = open_store(tree, &owner, false).unwrap().unwrap();
    let key = request_key("operator-1", "request-1");
    let record = receipts.read(&key, tree).unwrap().unwrap();
    let (_, journal) = record_paths(&fixture, &guard);
    let undo_dir = fs::canonicalize(journal.parent().unwrap()).unwrap();
    let unexpected = undo_dir.join("unexpected");
    fs::write(&unexpected, b"x").unwrap();
    fs::set_permissions(&unexpected, Permissions::from_mode(0o600)).unwrap();

    assert_eq!(
        receipts
            .admit(tree, &undo, record.retain_until, ActorClass::Operator, 2)
            .unwrap()
            .skipped,
        vec![undo_dir.clone()]
    );
    assert!(receipts.read(&key, tree).unwrap().is_some());
    assert!(unexpected.exists());
    assert!(receipts
        .admit(tree, &undo, record.retain_until, ActorClass::Operator, 1)
        .unwrap_err()
        .to_string()
        .starts_with("IdempotencyStoreFull:"));
}

/// Commit one write and leave its receipt an unsettled operator-rule
/// receipt with a Pending activation. Returns its key and retention.
fn commit_unsettled(
    fixture: &Fixture,
    guard: &MigrationWriteLock,
    audit_pending: bool,
) -> (String, u64) {
    fixture.prepare(guard).commit().unwrap();
    let receipts = test_receipts(guard);
    let key = request_key("operator-1", "request-1");
    let mut record = receipts.read(&key, guard.tree_io()).unwrap().unwrap();
    record.receipt.operator_plan_hash = Some("a".repeat(64));
    record.receipt.audit_pending = audit_pending;
    record.receipt.activation.state = ReceiptActivationState::Pending;
    receipts.write_record(&key, &record).unwrap();
    (key, record.retain_until)
}

#[test]
fn pending_activation_expires_after_24h_grace() {
    assert_eq!(ACTIVATION_GRACE_SECONDS, 86_400);
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let (key, retain_until) = commit_unsettled(&fixture, &guard, false);
    let tree = guard.tree_io();
    let receipts = test_receipts(&guard);
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let undo = open_store(tree, &owner, false).unwrap().unwrap();
    let deadline = retain_until + ACTIVATION_GRACE_SECONDS;

    receipts
        .admit(tree, &undo, deadline - 1, ActorClass::Operator, 2)
        .unwrap();
    assert!(receipts.read(&key, tree).unwrap().is_some());
    assert!(inspect_at(&undo, OsStr::new(&key)).unwrap().is_some());
    receipts
        .admit(tree, &undo, deadline + 1, ActorClass::Operator, 2)
        .unwrap();
    assert!(receipts.read(&key, tree).unwrap().is_none());
    assert!(inspect_at(&undo, OsStr::new(&key)).unwrap().is_none());
}

#[test]
fn audit_pending_receipt_never_expires_by_time() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let (key, _) = commit_unsettled(&fixture, &guard, true);
    let tree = guard.tree_io();
    let receipts = test_receipts(&guard);
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let undo = open_store(tree, &owner, false).unwrap().unwrap();
    let mut record = receipts.read(&key, tree).unwrap().unwrap();
    for state in [
        ReceiptActivationState::Pending,
        ReceiptActivationState::Applied,
    ] {
        record.receipt.activation.state = state;
        receipts.write_record(&key, &record).unwrap();
        receipts
            .admit(tree, &undo, u64::MAX, ActorClass::Operator, 2)
            .unwrap();
        assert!(receipts.read(&key, tree).unwrap().is_some(), "{state:?}");
        assert!(inspect_at(&undo, OsStr::new(&key)).unwrap().is_some());
    }
}

#[test]
fn store_full_names_unsettled_receipts() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    commit_unsettled(&fixture, &guard, true);
    let tree = guard.tree_io();
    let receipts = test_receipts(&guard);
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let undo = open_store(tree, &owner, false).unwrap().unwrap();
    let path = fs::canonicalize(record_paths(&fixture, &guard).0).unwrap();

    let message = receipts
        .admit(
            tree,
            &undo,
            unix_seconds().unwrap(),
            ActorClass::Operator,
            1,
        )
        .unwrap_err()
        .to_string();
    assert!(message.starts_with("IdempotencyStoreFull:"), "{message}");
    assert!(
        message.contains("1 receipts await completion (1 audit pending, 1 activation pending)"),
        "{message}"
    );
    assert!(message.contains(&path.display().to_string()), "{message}");
    assert!(message.contains("audit.log"), "{message}");
}

#[test]
fn unavailable_receipt_store_does_not_promote() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    receipts
        .directory
        .set_permissions(Permissions::from_mode(0o500))
        .unwrap();
    assert!(super::prepare(
        &guard,
        &receipts,
        &fixture.request(),
        &fixture.before,
        &fixture.after,
        || Ok(())
    )
    .is_err());
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn rollback_stage_failure_before_readiness_preserves_every_member_and_aborts() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let transaction = fixture.prepare(&guard);
    let receipt = with_fault(FaultPoint::BeforeRollbackStageLink, 2, || {
        transaction.commit()
    })
    .unwrap();
    assert_eq!(receipt.persistence, Persistence::DurabilityUncertain);
    fixture.assert_inventory(&fixture.before);
    let RecoveryOutcome::Recovered(receipt) = recover_active(&guard).unwrap() else {
        panic!("expected aborted recovery");
    };
    assert_eq!(receipt.persistence, Persistence::Aborted);
    fixture.assert_inventory(&fixture.before);
    assert_no_write_stages(fixture.root.path());
}

#[test]
fn restore_pack_preflight_accepts_only_receipted_format2_rollback_stages() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let transaction = fixture.prepare(&guard);
    stage_rollback_members(
        transaction.guard,
        &transaction.fence,
        &transaction.owner,
        &transaction.journal,
        &transaction.targets,
    )
    .unwrap();
    let journal_before =
        fs::read(fixture.root.path().join(TXN_DIR_NAME).join(JOURNAL_NAME)).unwrap();

    preflight_restore_pack_tree(&guard).unwrap();
    assert_eq!(
        fs::read(fixture.root.path().join(TXN_DIR_NAME).join(JOURNAL_NAME)).unwrap(),
        journal_before
    );

    let foreign = fixture.root.path().join("packs").join(format!(
        "{WRITE_STAGE_PREFIX}ffffffffffffffffffffffffffffffff"
    ));
    fs::write(&foreign, b"foreign\n").unwrap();
    assert!(preflight_restore_pack_tree(&guard).is_err());
    assert!(foreign.exists());
}

#[test]
fn restore_pack_preflight_is_strict_without_a_format2_receipt() {
    for variant in ["foreign-stage", "nested", "special"] {
        let root = tempfile::tempdir().unwrap();
        let master = root.path().join("config.toml");
        fs::write(&master, "schema_version = 4\n").unwrap();
        let packs = root.path().join("packs");
        fs::create_dir(&packs).unwrap();
        match variant {
            "foreign-stage" => {
                fs::write(
                    packs.join(format!(
                        "{WRITE_STAGE_PREFIX}ffffffffffffffffffffffffffffffff"
                    )),
                    b"foreign\n",
                )
                .unwrap();
            }
            "nested" => fs::create_dir(packs.join("nested.txt")).unwrap(),
            "special" => symlink(&master, packs.join("linked.txt")).unwrap(),
            _ => unreachable!(),
        }
        let guard = super::super::write_lock::acquire_for_migration(&master).unwrap();
        assert!(
            preflight_restore_pack_tree(&guard).is_err(),
            "{variant} must be rejected"
        );
    }
}

#[test]
fn transaction_pack_scan_skips_entries_that_are_not_packs() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    fs::write(&master, "schema_version = 4\n").unwrap();
    let packs = root.path().join("packs");
    fs::create_dir_all(packs.join("sub")).unwrap();
    symlink(&master, packs.join("sub/inner.txt")).unwrap();
    fs::write(packs.join(".x.txt.swp"), b"swap\n").unwrap();
    let guard = super::super::write_lock::acquire_for_migration(&master).unwrap();
    validate_flat_packs(guard.tree_io()).unwrap();

    fs::create_dir(packs.join("x.txt")).unwrap();
    assert!(validate_flat_packs(guard.tree_io()).is_err());
}

#[test]
fn restore_pack_preflight_does_not_exempt_stages_for_setup_or_legacy_journals() {
    for active in ["absent", "setup", "legacy"] {
        let root = tempfile::tempdir().unwrap();
        let master = root.path().join("config.toml");
        fs::write(&master, "schema_version = 4\n").unwrap();
        let packs = root.path().join("packs");
        fs::create_dir(&packs).unwrap();
        let foreign = packs.join(format!(
            "{WRITE_STAGE_PREFIX}ffffffffffffffffffffffffffffffff"
        ));
        fs::write(&foreign, b"foreign\n").unwrap();
        let guard = super::super::write_lock::acquire_for_migration(&master).unwrap();
        if active != "absent" {
            let tree = guard.tree_io();
            let owner = tree.identity.owner_metadata(tree.root).unwrap();
            let fence = private_dir(tree.root, TXN_DIR_NAME, &owner, true).unwrap();
            if active == "setup" {
                write_new(&fence, SETUP_MARKER, b"2\n", &owner).unwrap();
            } else {
                write_new(&fence, JOURNAL_NAME, br#"{"format_version":1}"#, &owner).unwrap();
            }
        }

        assert!(
            preflight_restore_pack_tree(&guard).is_err(),
            "{active} must not exempt a foreign stage"
        );
        assert!(foreign.exists());
    }
}

#[test]
fn decoder_rejects_terminal_rollback_readiness_and_receipts() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let transaction = fixture.prepare(&guard);
    let mut terminal = transaction.journal.borrow().clone();
    terminal.phase = Phase::Committed;
    terminal.receipt.persistence = Persistence::Committed;
    terminal.rollback_ready = true;
    assert!(decode(&serde_json::to_vec(&terminal).unwrap(), guard.tree_io()).is_err());

    terminal.rollback_ready = false;
    let member = terminal
        .members
        .iter_mut()
        .find(|member| member.operation == Some(MemberOperation::Replace))
        .unwrap();
    let state = member.before.as_ref().unwrap();
    member.rollback_staging = Some(RollbackStagingReceipt {
        parent: Inode {
            device: 1,
            inode: 1,
        },
        name: format!("{WRITE_STAGE_PREFIX}00000000000000000000000000000000"),
        payload: Inode {
            device: 1,
            inode: 2,
        },
        payload_uid: state.uid,
        payload_gid: state.gid,
        payload_mode: state.mode,
        payload_length: state.length,
        payload_digest: state.digest.clone(),
        linked: true,
    });
    assert!(decode(&serde_json::to_vec(&terminal).unwrap(), guard.tree_io()).is_err());
}

fn child_crash(root: &Path, point: FaultPoint, skip: usize, recovering: bool) {
    child_crash_scoped(root, point, skip, recovering, false);
}

fn add_atomic_write_crash_boundaries(
    points: &mut Vec<(FaultPoint, usize)>,
    staging_operations: usize,
    promotion_operations: usize,
) {
    for skip in 0..staging_operations {
        for point in [
            FaultPoint::BeforeAnonymousInodeFsync,
            FaultPoint::AfterAnonymousInodeFsync,
            FaultPoint::BeforeStagingLink,
            FaultPoint::AfterStagingLink,
            FaultPoint::BeforeStagingLinkParentFsync,
            FaultPoint::AfterStagingLinkParentFsync,
        ] {
            points.push((point, skip));
        }
    }
    for skip in 0..promotion_operations {
        for point in [
            FaultPoint::BeforePromotionRename,
            FaultPoint::AfterPromotionRename,
            FaultPoint::BeforePostRenameParentFsync,
            FaultPoint::AfterPostRenameParentFsync,
        ] {
            points.push((point, skip));
        }
    }
}

fn add_blob_fsync_crash_boundaries(points: &mut Vec<(FaultPoint, usize)>, blob_count: usize) {
    for skip in 0..blob_count {
        points.push((FaultPoint::BeforeBlobFsync, skip));
        points.push((FaultPoint::AfterBlobFsync, skip));
    }
}

fn child_crash_scoped(root: &Path, point: FaultPoint, skip: usize, recovering: bool, repair: bool) {
    use std::os::unix::process::ExitStatusExt;
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "config::policy_transaction::tests::subprocess_crash_driver",
            "--nocapture",
        ])
        .env("WARDEN_POLICY_CRASH_ROOT", root)
        .env("WARDEN_POLICY_CRASH_POINT", format!("{point:?}"))
        .env("WARDEN_POLICY_CRASH_SKIP", skip.to_string())
        .env("WARDEN_POLICY_CRASH_REPAIR", if repair { "1" } else { "0" })
        .env(
            "WARDEN_POLICY_CRASH_RECOVER",
            if recovering { "1" } else { "0" },
        )
        .output()
        .unwrap();
    assert_eq!(
        output.status.signal(),
        Some(libc::SIGKILL),
        "child did not reach crash boundary {point:?}/{skip}: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn subprocess_crash_driver() {
    let Some(root) = std::env::var_os("WARDEN_POLICY_CRASH_ROOT") else {
        return;
    };
    let fixture = Fixture::new();
    let guard =
        super::super::write_lock::acquire_for_migration(&PathBuf::from(root).join("config.toml"))
            .unwrap();
    let point = FaultPoint::named(&std::env::var("WARDEN_POLICY_CRASH_POINT").unwrap())
        .expect("unknown crash point");
    let skip = std::env::var("WARDEN_POLICY_CRASH_SKIP")
        .unwrap()
        .parse()
        .unwrap();
    kill_at_for_test(point, skip);
    if std::env::var("WARDEN_POLICY_CRASH_RECOVER").unwrap() == "1" {
        recover_active(&guard).unwrap();
    } else if std::env::var("WARDEN_POLICY_CRASH_REPAIR").unwrap() == "1" {
        let destinations = RepairDestinationSet::capture(&guard, &fixture.after).unwrap();
        let request = repair_request(&destinations);
        super::apply_repair(&test_receipts(&guard), &request, destinations, || Ok(())).unwrap();
    } else {
        apply(
            &guard,
            &fixture.request(),
            &fixture.before,
            &fixture.after,
            || Ok(()),
        )
        .unwrap();
    }
    panic!("requested crash point was not reached");
}

#[test]
fn every_fault_point_is_armable_by_name() {
    for point in FaultPoint::ALL {
        assert_eq!(FaultPoint::named(&format!("{point:?}")), Some(*point));
    }
    assert!(FaultPoint::ALL.contains(&FaultPoint::ReceiptWrite));
    assert_eq!(FaultPoint::named("NoSuchPoint"), None);
}

#[test]
fn receipt_write_failure_after_fence_recovers_to_before() {
    let fixture = Fixture::new();
    {
        let guard = fixture.guard();
        fail_at_for_test(FaultPoint::ReceiptWrite, 0);
        let error = apply(
            &guard,
            &fixture.request(),
            &fixture.before,
            &fixture.after,
            || Ok(()),
        )
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(libc::ENOSPC),
            "{error:#}"
        );
        assert!(fixture.root.path().join(TXN_DIR_NAME).exists());
        fixture.assert_inventory(&fixture.before);
    }
    let guard = fixture.guard();
    // No receipt published, so recovery removes the setup.
    assert_eq!(
        recover_active(&guard).unwrap(),
        RecoveryOutcome::SetupRemoved
    );
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
    fixture.assert_inventory(&fixture.before);
    assert_eq!(
        lookup_receipt(&guard, "operator-1", "request-1").unwrap(),
        None
    );
}

#[test]
fn receipt_write_kill_after_fence_recovers_to_before() {
    let fixture = Fixture::new();
    child_crash(fixture.root.path(), FaultPoint::ReceiptWrite, 0, false);
    assert!(fixture.root.path().join(TXN_DIR_NAME).exists());
    let guard = fixture.guard();
    assert_eq!(
        recover_active(&guard).unwrap(),
        RecoveryOutcome::SetupRemoved
    );
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn repair_sigkill_restart_recovers_create_replace_and_terminal_boundaries() {
    let base_points = vec![
        (FaultPoint::SetupReady, 0),
        (FaultPoint::FencePublished, 0),
        (FaultPoint::JournalRename, 0),
        (FaultPoint::JournalFsync, 0),
        (FaultPoint::BeforeTerminalRename, 0),
        (FaultPoint::AfterTerminalRename, 0),
        (FaultPoint::RootFsync, 0),
    ];
    for missing_master in [false, true] {
        let mut points = base_points.clone();
        for skip in 0..4 {
            points.push((FaultPoint::BeforePromotion, skip));
            points.push((FaultPoint::AfterPromotion, skip));
        }
        add_atomic_write_crash_boundaries(&mut points, if missing_master { 6 } else { 7 }, 4);
        add_blob_fsync_crash_boundaries(&mut points, if missing_master { 6 } else { 7 });
        for &(point, skip) in &points {
            let fixture = Fixture::new();
            if missing_master {
                fs::remove_file(fixture.master()).unwrap();
            } else {
                fs::write(fixture.master(), b"[broken").unwrap();
            }
            child_crash_scoped(fixture.root.path(), point, skip, false, true);
            let guard = fixture.guard();
            assert_ne!(
                recover_active(&guard).unwrap(),
                RecoveryOutcome::LegacyActive
            );
            let receipt = lookup_receipt(&guard, "operator-1", "repair-1").unwrap();
            if matches!(
                point,
                FaultPoint::BeforeTerminalRename
                    | FaultPoint::AfterTerminalRename
                    | FaultPoint::RootFsync
            ) {
                let receipt = receipt.unwrap();
                assert_eq!(receipt.persistence, Persistence::Committed);
                assert_eq!(
                    receipt.revision_scope,
                    RevisionScope::RepairDestinationSetV1
                );
                fixture.assert_inventory(&fixture.after);
                assert_policy_loadable(&fixture, &guard);
            } else {
                assert!(receipt.is_none_or(|receipt| receipt.persistence == Persistence::Aborted));
                if missing_master {
                    assert!(!fixture.master().exists());
                } else {
                    assert_eq!(fs::read(fixture.master()).unwrap(), b"[broken");
                }
                assert_eq!(
                    fs::read(fixture.root.path().join("include.toml")).unwrap(),
                    b"# original include\n"
                );
                assert!(!fixture.root.path().join("packs/new.txt").exists());
                assert!(
                    super::super::loader::load_config_for_schema_under_migration_guard(
                        &guard,
                        &fixture.master(),
                        4,
                        time::OffsetDateTime::UNIX_EPOCH
                    )
                    .is_err()
                );
            }
            assert_eq!(
                fs::read(fixture.root.path().join("packs/old.txt")).unwrap(),
                b"old.example\n"
            );
            assert_eq!(
                fs::read(fixture.root.path().join("packs/orphan.txt")).unwrap(),
                b"orphan.example\n"
            );
            assert_no_write_stages(fixture.root.path());
        }
    }
}

#[test]
fn repair_recovery_survives_another_sigkill_and_preserves_unnamed_edits() {
    let fixture = Fixture::new();
    fs::remove_file(fixture.master()).unwrap();
    child_crash_scoped(
        fixture.root.path(),
        FaultPoint::AfterPromotion,
        3,
        false,
        true,
    );
    fs::write(
        fixture.root.path().join("packs/orphan.txt"),
        b"# external edit\n",
    )
    .unwrap();
    child_crash_scoped(
        fixture.root.path(),
        FaultPoint::BeforeRollbackRestoreRename,
        0,
        true,
        true,
    );
    let guard = fixture.guard();
    assert!(matches!(
        recover_active(&guard).unwrap(),
        RecoveryOutcome::Recovered(_)
    ));
    assert!(!fixture.master().exists());
    assert_eq!(
        fs::read(fixture.root.path().join("packs/orphan.txt")).unwrap(),
        b"# external edit\n"
    );
    assert_no_write_stages(fixture.root.path());
}

#[test]
fn sigkill_restart_recovers_each_publication_boundary() {
    let mut points = vec![
        (FaultPoint::SetupReady, 0),
        (FaultPoint::FencePublished, 0),
        (FaultPoint::JournalRename, 0),
        (FaultPoint::JournalFsync, 0),
        (FaultPoint::BeforeTerminalRename, 0),
        (FaultPoint::AfterTerminalRename, 0),
        (FaultPoint::RootFsync, 0),
    ];
    for skip in 0..5 {
        points.push((FaultPoint::BeforePromotion, skip));
        points.push((FaultPoint::AfterPromotion, skip));
    }
    for skip in 0..4 {
        points.push((FaultPoint::BeforeRollbackStageLink, skip));
        points.push((FaultPoint::AfterRollbackStageLink, skip));
        points.push((FaultPoint::BeforeRollbackStageUnlink, skip));
        points.push((FaultPoint::AfterRollbackStageUnlink, skip));
    }
    add_atomic_write_crash_boundaries(&mut points, 8, 4);
    add_blob_fsync_crash_boundaries(&mut points, 8);
    points.push((FaultPoint::RollbackReady, 0));
    for (point, skip) in points {
        let fixture = Fixture::new();
        child_crash(fixture.root.path(), point, skip, false);
        let guard = fixture.guard();
        let outcome = recover_active(&guard)
            .unwrap_or_else(|error| panic!("recovery failed at {point:?}/{skip}: {error:#}"));
        assert_ne!(outcome, RecoveryOutcome::LegacyActive);
        let receipt = lookup_receipt(&guard, "operator-1", "request-1").unwrap();
        if matches!(
            point,
            FaultPoint::BeforeTerminalRename
                | FaultPoint::AfterTerminalRename
                | FaultPoint::RootFsync
                | FaultPoint::BeforeRollbackStageUnlink
                | FaultPoint::AfterRollbackStageUnlink
        ) {
            assert_eq!(receipt.unwrap().persistence, Persistence::Committed);
            fixture.assert_inventory(&fixture.after);
        } else {
            assert!(receipt.is_none_or(|receipt| receipt.persistence == Persistence::Aborted));
            fixture.assert_inventory(&fixture.before);
        }
        assert_no_write_stages(fixture.root.path());
        assert_policy_loadable(&fixture, &guard);
    }
}

#[test]
fn recovery_refuses_replaced_modified_or_hardlinked_staging_payloads() {
    for variant in 0..3 {
        let fixture = Fixture::new();
        child_crash(fixture.root.path(), FaultPoint::AfterStagingLink, 6, false);
        let guard = fixture.guard();
        let tree = guard.tree_io();
        let owner = tree.identity.owner_metadata(tree.root).unwrap();
        let fence = private_dir(tree.root, TXN_DIR_NAME, &owner, false).unwrap();
        let journal = read_journal(&fence, &owner, tree).unwrap();
        let (path, staging) = journal
            .members
            .iter()
            .find_map(|member| {
                member
                    .linked_staging
                    .clone()
                    .map(|staging| (member.path.clone(), staging))
            })
            .expect("forward staging receipt");
        let stage = fixture
            .root
            .path()
            .join(Path::new(&path).parent().unwrap_or(Path::new("")))
            .join(&staging.name);
        let expected = match variant {
            0 => {
                fs::write(&stage, b"in-place drift\n").unwrap();
                fs::read(&stage).unwrap()
            }
            1 => {
                fs::remove_file(&stage).unwrap();
                fs::write(&stage, b"replacement\n").unwrap();
                fs::set_permissions(&stage, Permissions::from_mode(staging.payload_mode)).unwrap();
                fs::read(&stage).unwrap()
            }
            _ => {
                let extra = fixture.root.path().join("foreign-stage-link");
                fs::hard_link(&stage, &extra).unwrap();
                fs::read(&extra).unwrap()
            }
        };
        let error = recover_active(&guard).unwrap_err().to_string();
        assert!(error.contains("RecoveryConflict"), "{error}");
        if variant == 2 {
            assert_eq!(
                fs::read(fixture.root.path().join("foreign-stage-link")).unwrap(),
                expected
            );
        } else {
            assert_eq!(fs::read(&stage).unwrap(), expected);
        }
        assert!(stage.exists());
        assert!(fixture.root.path().join(TXN_DIR_NAME).exists());
    }
}

#[test]
fn sigkill_during_rollback_recovery_is_restartable() {
    for point in [
        FaultPoint::BeforeRollbackRestoreRename,
        FaultPoint::AfterRollbackRestoreRename,
        FaultPoint::BeforeRollbackRestoreParentFsync,
        FaultPoint::AfterRollbackRestoreParentFsync,
    ] {
        for skip in 0..2 {
            let fixture = Fixture::new();
            {
                let guard = fixture.guard();
                let transaction = fixture.prepare(&guard);
                with_fault(FaultPoint::AfterPromotion, 2, || transaction.commit()).unwrap();
            }
            child_crash(fixture.root.path(), point, skip, true);
            let guard = fixture.guard();
            assert!(matches!(
                recover_active(&guard).unwrap(),
                RecoveryOutcome::Recovered(_)
            ));
            fixture.assert_inventory(&fixture.before);
            assert_no_write_stages(fixture.root.path());
        }
    }
}

#[test]
fn sigkill_while_recreating_a_deleted_member_keeps_the_journal_recoverable() {
    for (point, skip) in [
        (FaultPoint::BeforeRollbackRestoreRename, 2),
        (FaultPoint::AfterRollbackRestoreRename, 2),
        (FaultPoint::BeforeRollbackRestoreParentFsync, 2),
        (FaultPoint::AfterRollbackRestoreParentFsync, 2),
    ] {
        let fixture = Fixture::new();
        child_crash(fixture.root.path(), FaultPoint::AfterPromotion, 4, false);
        child_crash(fixture.root.path(), point, skip, true);

        let guard = fixture.guard();
        assert!(matches!(
            recover_active(&guard).unwrap(),
            RecoveryOutcome::Recovered(_)
        ));
        fixture.assert_inventory(&fixture.before);
        assert_no_write_stages(fixture.root.path());
    }
}

/// Crash before the receipt is durable, then save the master with
/// identical bytes the way an editor does (new inode). Recovery must still
/// remove the unpublished setup.
fn unpublished_recovers_after_identical_rename_save(skip: usize, phase: &str) {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new();
    {
        let guard = fixture.guard();
        assert!(with_fault(FaultPoint::JournalFsync, skip, || prepare(
            &guard,
            &fixture.request(),
            &fixture.before,
            &fixture.after,
            || Ok(())
        ))
        .is_err());
    }
    let fence = fixture.root.path().join(TXN_DIR_NAME);
    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(fence.join(JOURNAL_NAME)).unwrap()).unwrap();
    assert_eq!(journal["phase"], phase);
    let master = fs::read(fixture.master()).unwrap();
    let mode = fs::metadata(fixture.master()).unwrap().permissions().mode();
    let saved = fixture.root.path().join("config.toml.save");
    fs::write(&saved, &master).unwrap();
    fs::set_permissions(&saved, fs::Permissions::from_mode(mode)).unwrap();
    fs::rename(&saved, fixture.master()).unwrap();

    let guard = fixture.guard();
    assert_eq!(
        recover_active(&guard).unwrap(),
        RecoveryOutcome::SetupRemoved
    );
    assert_eq!(fs::read(fixture.master()).unwrap(), master);
    assert!(!fence.exists());
}

#[test]
fn unpublished_setup_recovers_after_identical_rename_save() {
    unpublished_recovers_after_identical_rename_save(0, "setup");
}

#[test]
fn unpublished_prepared_recovers_after_identical_rename_save() {
    unpublished_recovers_after_identical_rename_save(1, "prepared");
}

#[test]
fn unpublished_setup_recovery_removes_stale_receipt_stage() {
    let fixture = Fixture::new();
    {
        let guard = fixture.guard();
        assert!(with_fault(FaultPoint::JournalFsync, 0, || prepare(
            &guard,
            &fixture.request(),
            &fixture.before,
            &fixture.after,
            || Ok(())
        ))
        .is_err());
    }
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    let stage = write_receipt_member(
        &guard,
        &receipts,
        &format!("{}.next", request_key("operator-1", "request-1")),
        b"{}",
    );

    assert_eq!(
        super::recover_active(&guard, &receipts).unwrap(),
        RecoveryOutcome::SetupRemoved
    );
    assert!(!stage.exists());
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn repair_undo_cap_refuses_operator_and_exempts_migration() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            set_undo_cap_for_test(None);
        }
    }
    for origin in ["cli", "migration"] {
        let fixture = Fixture::new();
        let guard = fixture.guard();
        let destinations = RepairDestinationSet::capture(&guard, &fixture.after).unwrap();
        let request = RepairRequest {
            origin: origin.into(),
            ..repair_request(&destinations)
        };
        set_undo_cap_for_test(Some(1));
        let _reset = Reset;
        match prepare_repair(&test_receipts(&guard), &request, destinations, || Ok(())) {
            Err(error) if origin == "cli" => {
                assert!(format!("{error:#}").contains("UndoStoreFull"), "{error:#}");
                assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
                fixture.assert_inventory(&fixture.before);
            }
            Ok(PrepareOutcome::Prepared(transaction)) if origin == "migration" => {
                assert_eq!(
                    transaction.commit().unwrap().persistence,
                    Persistence::Committed
                );
            }
            Err(error) => panic!("{origin}: {error:#}"),
            Ok(_) => panic!("{origin}: unexpected outcome"),
        }
    }
}

/// Commit one write, then revert it from `origin` under a 1-byte cap.
fn second_write_under_tiny_cap(origin: &str) -> (Fixture, anyhow::Result<BaseReceipt>) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_UNDO_CAP.with(|cap| cap.set(None));
        }
    }
    let fixture = Fixture::new();
    let result = {
        let guard = fixture.guard();
        apply(
            &guard,
            &fixture.request(),
            &fixture.before,
            &fixture.after,
            || Ok(()),
        )
        .unwrap();
        let request = TransactionRequest {
            request_id: "request-2".into(),
            origin: origin.into(),
            expected_revision: fixture.after.revision(),
            ..fixture.request()
        };
        TEST_UNDO_CAP.with(|cap| cap.set(Some(1)));
        let _reset = Reset;
        apply(&guard, &request, &fixture.after, &fixture.before, || Ok(()))
    };
    (fixture, result)
}

fn undo_namespace_listing(fixture: &Fixture) -> Vec<String> {
    let namespace = fixture
        .root
        .path()
        .join(STORE_DIR_NAME)
        .join(master_namespace(&fixture.master()));
    let mut names = fs::read_dir(namespace)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[test]
fn undo_cap_refuses_operator_write() {
    let (fixture, result) = second_write_under_tiny_cap("cli");

    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("UndoStoreFull"), "{error}");
    fixture.assert_inventory(&fixture.after);
    assert_eq!(undo_namespace_listing(&fixture).len(), 1);
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
}

#[test]
fn undo_cap_exempts_migration_origin() {
    let (fixture, result) = second_write_under_tiny_cap("migration");

    assert_eq!(result.unwrap().persistence, Persistence::Committed);
    fixture.assert_inventory(&fixture.before);
    assert_eq!(undo_namespace_listing(&fixture).len(), 2);
}

#[test]
fn undo_cap_is_two_gib() {
    assert_eq!(MAX_UNDO_BYTES, 2 << 30);
}

#[test]
fn pre_intent_refusals_are_typed() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let mut request = fixture.request();
    request.expected_revision = fixture.after.revision();
    let error = apply(&guard, &request, &fixture.before, &fixture.after, || Ok(())).unwrap_err();
    assert!(
        matches!(error.downcast_ref(), Some(PreIntentRefusal::Revision(_))),
        "{error:#}"
    );
    assert_eq!(error.to_string(), "RevisionConflict: stale base revision");

    let destinations = RepairDestinationSet::capture(&guard, &fixture.after).unwrap();
    let request = RepairRequest {
        expected_destinations: RepairDestinationRevision("0".repeat(64)),
        ..repair_request(&destinations)
    };
    let Err(error) = prepare_repair(&test_receipts(&guard), &request, destinations, || Ok(()))
    else {
        panic!("a stale repair destination set must refuse");
    };
    assert!(
        matches!(error.downcast_ref(), Some(PreIntentRefusal::Revision(_))),
        "{error:#}"
    );

    let destinations = RepairDestinationSet::capture(&guard, &fixture.after).unwrap();
    let request = repair_request(&destinations);
    let changed = fixture.root.path().join("packs/new.txt");
    fs::write(&changed, b"external.example\n").unwrap();
    let Err(error) = prepare_repair(&test_receipts(&guard), &request, destinations, || Ok(()))
    else {
        panic!("a changed repair destination must refuse");
    };
    assert!(
        matches!(
            error.downcast_ref(),
            Some(PreIntentRefusal::Revision(reason)) if reason.ends_with("packs/new.txt")
        ),
        "{error:#}"
    );
    fs::remove_file(changed).unwrap();

    set_undo_cap_for_test(Some(1));
    let error = apply(
        &guard,
        &fixture.request(),
        &fixture.before,
        &fixture.after,
        || Ok(()),
    )
    .unwrap_err();
    set_undo_cap_for_test(None);
    assert!(
        matches!(
            error.downcast_ref(),
            Some(PreIntentRefusal::UndoCapacity(_))
        ),
        "{error:#}"
    );
    assert!(error.to_string().starts_with("UndoStoreFull: "), "{error}");

    fixture.prepare(&guard).commit().unwrap();
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let store = open_store(tree, &owner, false).unwrap().unwrap();
    let error = test_receipts(&guard)
        .admit(
            tree,
            &store,
            unix_seconds().unwrap(),
            ActorClass::Operator,
            1,
        )
        .unwrap_err();
    assert!(
        matches!(
            error.downcast_ref(),
            Some(PreIntentRefusal::ReceiptCapacity(_))
        ),
        "{error:#}"
    );
    assert!(
        error.to_string().starts_with("IdempotencyStoreFull: "),
        "{error}"
    );
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
}

const GIB: u64 = 1 << 30;

/// 10 GiB and a million inodes: the reserve is 1 % of each.
fn space(free_bytes: u64, free_inodes: u64) -> SpaceStat {
    SpaceStat {
        device: 1,
        free_bytes,
        total_bytes: 10 * GIB,
        free_inodes,
        total_inodes: 1_000_000,
    }
}

/// Filesystem sizes and their byte reserve: 1 %, the 64 MiB floor and
/// the 1 GiB ceiling.
const BYTE_RESERVES: [(u64, u64); 3] =
    [(10 * GIB, 10 * GIB / 100), (GIB, 64 << 20), (1 << 40, GIB)];

/// Inode counts and their reserve: 1 % and the 1024 floor.
const INODE_RESERVES: [(u64, u64); 2] = [(1_000_000, 10_000), (50_000, 1024)];

#[test]
fn space_verdict_refuses_one_byte_below_reserve() {
    for (total_bytes, reserve) in BYTE_RESERVES {
        let stat = SpaceStat {
            total_bytes,
            ..space(reserve + 99, u64::MAX)
        };
        let shortfall = space_verdict(stat, 100, 1).unwrap_err();
        assert_eq!(shortfall.reserve_bytes, reserve, "{total_bytes}");
    }
}

#[test]
fn space_verdict_admits_at_reserve() {
    for (total_bytes, reserve) in BYTE_RESERVES {
        let stat = SpaceStat {
            total_bytes,
            ..space(reserve + 100, u64::MAX)
        };
        assert_eq!(space_verdict(stat, 100, 1), Ok(()), "{total_bytes}");
    }
}

#[test]
fn space_verdict_refuses_one_inode_below_reserve() {
    for (total_inodes, reserve) in INODE_RESERVES {
        let stat = SpaceStat {
            total_inodes,
            ..space(u64::MAX, reserve + 9)
        };
        let shortfall = space_verdict(stat, 0, 10).unwrap_err();
        assert_eq!(shortfall.reserve_inodes, reserve, "{total_inodes}");
    }
}

#[test]
fn space_verdict_admits_at_inode_reserve() {
    for (total_inodes, reserve) in INODE_RESERVES {
        let stat = SpaceStat {
            total_inodes,
            ..space(u64::MAX, reserve + 10)
        };
        assert_eq!(space_verdict(stat, 0, 10), Ok(()), "{total_inodes}");
    }
}

#[test]
fn space_verdict_skips_inodes_when_fs_reports_none() {
    let stat = SpaceStat {
        total_inodes: 0,
        ..space(u64::MAX, 0)
    };
    assert_eq!(space_verdict(stat, 0, 10), Ok(()));
    let shortfall = space_verdict(
        SpaceStat {
            free_bytes: 0,
            ..stat
        },
        1,
        10,
    )
    .unwrap_err();
    assert_eq!(shortfall.reserve_inodes, 0);
    assert!(!shortfall.to_string().contains("inodes"), "{shortfall}");
}

/// Report fixed space for both filesystems until dropped.
struct SpaceOverride;

impl SpaceOverride {
    fn set(tree: SpaceStat, receipts: SpaceStat) -> Self {
        set_space_for_test(SpaceTarget::Tree, Some(tree));
        set_space_for_test(SpaceTarget::Receipts, Some(receipts));
        Self
    }
}

impl Drop for SpaceOverride {
    fn drop(&mut self) {
        set_space_for_test(SpaceTarget::Tree, None);
        set_space_for_test(SpaceTarget::Receipts, None);
    }
}

fn space_refusal(error: &anyhow::Error) -> (SpaceTarget, &Path) {
    match error.downcast_ref() {
        Some(PreIntentRefusal::Space {
            filesystem, path, ..
        }) => (*filesystem, path),
        _ => panic!("not a space refusal: {error:#}"),
    }
}

/// Plenty on the tree, nothing on a receipt store on another device.
fn full_receipt_store() -> SpaceOverride {
    SpaceOverride::set(
        space(u64::MAX, u64::MAX),
        SpaceStat {
            device: 2,
            ..space(0, u64::MAX)
        },
    )
}

#[test]
fn space_refusal_names_path_and_amounts() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let _space = SpaceOverride::set(space(1, 2), space(u64::MAX, u64::MAX));
    let error = apply(
        &guard,
        &fixture.request(),
        &fixture.before,
        &fixture.after,
        || Ok(()),
    )
    .unwrap_err();
    let root = &guard.tree_io().identity.root;
    assert_eq!(space_refusal(&error), (SpaceTarget::Tree, root.as_path()));
    let message = error.to_string();
    assert!(
        message.starts_with(&format!(
            "insufficient transaction space (ENOSPC) on the config tree filesystem at {}: 1 B free, ",
            root.display()
        )),
        "{message}"
    );
    assert!(
        message.contains(&format!(
            " B needed plus a {} B reserve; 2 inodes free, ",
            10 * GIB / 100
        )),
        "{message}"
    );
    assert!(
        message.ends_with(" needed plus a 10000 reserve"),
        "{message}"
    );
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn receipt_store_full_refuses_before_fence() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let space = full_receipt_store();
    let error = apply(
        &guard,
        &fixture.request(),
        &fixture.before,
        &fixture.after,
        || Ok(()),
    )
    .unwrap_err();
    assert_eq!(space_refusal(&error).0, SpaceTarget::Receipts, "{error:#}");
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
    fixture.assert_inventory(&fixture.before);
    drop(space);
    fixture.prepare(&guard).commit().unwrap();
    fixture.assert_inventory(&fixture.after);
}

#[test]
fn receipt_store_full_refuses_repair_before_fence() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let destinations = RepairDestinationSet::capture(&guard, &fixture.after).unwrap();
    let request = repair_request(&destinations);
    let _space = full_receipt_store();
    let Err(error) = prepare_repair(&test_receipts(&guard), &request, destinations, || Ok(()))
    else {
        panic!("a full receipt store must refuse the repair");
    };
    assert_eq!(space_refusal(&error).0, SpaceTarget::Receipts, "{error:#}");
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn same_device_checks_summed_need() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    // The tree needs one manifest and the receipt store two: each fits
    // alone, both do not.
    let free = 10 * GIB / 100 + 3 * MAX_MANIFEST_BYTES - 1;
    let other_device = SpaceStat {
        device: 2,
        ..space(free, u64::MAX)
    };
    let _space = SpaceOverride::set(space(free, u64::MAX), other_device);
    preflight_space(guard.tree_io(), &receipts, 0, 0, &[]).unwrap();
    set_space_for_test(SpaceTarget::Receipts, Some(space(free, u64::MAX)));
    let error = preflight_space(guard.tree_io(), &receipts, 0, 0, &[]).unwrap_err();
    assert_eq!(space_refusal(&error).0, SpaceTarget::Tree);
    assert!(
        error
            .to_string()
            .contains(&format!(" {} B needed ", 3 * MAX_MANIFEST_BYTES)),
        "{error}"
    );
    set_space_for_test(SpaceTarget::Tree, Some(space(free + 1, u64::MAX)));
    set_space_for_test(SpaceTarget::Receipts, Some(space(free + 1, u64::MAX)));
    preflight_space(guard.tree_io(), &receipts, 0, 0, &[]).unwrap();
}

#[test]
fn space_refusal_names_receipt_filesystem() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    let _space = SpaceOverride::set(
        space(u64::MAX, u64::MAX),
        SpaceStat {
            device: 2,
            ..space(5, 6)
        },
    );
    let error = preflight_space(guard.tree_io(), &receipts, 0, 0, &[]).unwrap_err();
    assert_eq!(
        space_refusal(&error),
        (SpaceTarget::Receipts, receipts.path.as_path())
    );
    assert_eq!(
        error.to_string(),
        format!(
            "insufficient transaction space (ENOSPC) on the receipt store filesystem at {}: \
             5 B free, {} B needed plus a {} B reserve; 6 inodes free, 2 needed plus a 10000 reserve",
            receipts.path.display(),
            2 * MAX_MANIFEST_BYTES,
            10 * GIB / 100
        )
    );
}

/// After the terminal rename the fence descriptor is the retained undo
/// journal. A later failure must not write the uncertain receipt into it,
/// or member evidence never matches the reconciled receipt again.
#[test]
fn a_failure_after_the_terminal_rename_keeps_member_evidence_terminal() {
    for point in [FaultPoint::AfterTerminalRename, FaultPoint::RootFsync] {
        let fixture = Fixture::new();
        let guard = fixture.guard();
        let transaction = fixture.prepare(&guard);
        let uncertain = with_fault(point, 0, || transaction.commit()).unwrap();
        assert_eq!(uncertain.persistence, Persistence::DurabilityUncertain);

        let settled = lookup_receipt(&guard, "operator-1", "request-1")
            .unwrap()
            .unwrap();
        assert_eq!(settled.persistence, Persistence::Committed, "{point:?}");
        let (evidence_receipt, evidence) = super::lookup_operation_member_evidence(
            &guard,
            &test_receipts(&guard),
            "operator-1",
            &uncertain.transaction_id,
        )
        .unwrap_or_else(|error| panic!("{point:?}: {error:#}"))
        .unwrap();
        assert_eq!(evidence_receipt, settled, "{point:?}");
        assert!(!evidence.is_empty(), "{point:?}");
        fixture.assert_inventory(&fixture.after);
    }
}

/// Leave a published Prepared fence whose include member was edited after
/// publish. Returns the edited path.
fn prepared_with_drift(
    fixture: &Fixture,
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
) -> PathBuf {
    let include = fixture.root.path().join("include.toml");
    let prepared = with_fault(FaultPoint::AfterPreparedReceiptHook, 0, || {
        super::prepare_with_hook(
            guard,
            receipts,
            &fixture.request(),
            PolicyRevisionTransition::new(&fixture.before, &fixture.after),
            ReceiptPreparationContext::default(),
            || Ok(()),
            |_| fs::write(&include, b"# operator edit\n").unwrap(),
        )
    });
    assert!(prepared.is_err());
    include
}

/// Leave a Committed fence whose terminal rename failed.
fn committed_fence(fixture: &Fixture) {
    let guard = fixture.guard();
    let transaction = fixture.prepare(&guard);
    let receipt = with_fault(FaultPoint::BeforeTerminalRename, 0, || transaction.commit()).unwrap();
    assert_eq!(receipt.persistence, Persistence::DurabilityUncertain);
    let journal: serde_json::Value = serde_json::from_slice(
        &fs::read(fixture.root.path().join(TXN_DIR_NAME).join(JOURNAL_NAME)).unwrap(),
    )
    .unwrap();
    assert_eq!(journal["phase"], "committed");
}

fn stored_persistence(guard: &MigrationWriteLock, receipts: &ReceiptStore) -> Persistence {
    receipts
        .read(&request_key("operator-1", "request-1"), guard.tree_io())
        .unwrap()
        .unwrap()
        .receipt
        .persistence
}

fn tree_snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut snapshot = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if fs::symlink_metadata(&path).unwrap().is_dir() {
                pending.push(path.clone());
                snapshot.insert(path, None);
            } else {
                let bytes = fs::read(&path).unwrap();
                snapshot.insert(path, Some(bytes));
            }
        }
    }
    snapshot
}

#[test]
fn abandon_after_member_drift_in_prepared_keeps_current_files() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    let include = prepared_with_drift(&fixture, &guard, &receipts);
    let refusal = format!(
        "{:#}",
        super::recover_active(&guard, &receipts).unwrap_err()
    );
    assert!(refusal.contains("member drift"), "{refusal}");

    let receipt = super::abandon_active(&guard, &receipts).unwrap().unwrap();
    assert_eq!(receipt.persistence, Persistence::Aborted);
    assert!(!receipt.rollback_restored);
    assert_eq!(
        receipt.failure.as_deref(),
        Some("abandoned: member drift at include.toml")
    );
    assert_eq!(fs::read(&include).unwrap(), b"# operator edit\n");
    for member in fixture.before.members() {
        if member.path() != Path::new("include.toml") {
            assert_eq!(
                fs::read(fixture.root.path().join(member.path())).unwrap(),
                member_bytes(member).unwrap()
            );
        }
    }
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());

    assert_eq!(
        super::recover_active(&guard, &receipts).unwrap(),
        RecoveryOutcome::Absent
    );
    let stored = receipts
        .read(&request_key("operator-1", "request-1"), guard.tree_io())
        .unwrap()
        .unwrap();
    assert_eq!(stored.receipt.persistence, Persistence::Aborted);
    assert_eq!(stored.receipt.failure, receipt.failure);
    let looked_up = lookup_receipt(&guard, "operator-1", "request-1")
        .unwrap()
        .unwrap();
    assert_eq!(looked_up.persistence, Persistence::Aborted);
    assert_eq!(looked_up.failure, receipt.failure);
    let stored = receipts
        .read(&request_key("operator-1", "request-1"), guard.tree_io())
        .unwrap()
        .unwrap();
    assert_eq!(stored.receipt.failure, receipt.failure);
}

#[test]
fn abandon_committed_drift_records_aborted() {
    let fixture = Fixture::new();
    committed_fence(&fixture);
    let include = fixture.root.path().join("include.toml");
    fs::write(&include, b"# operator edit\n").unwrap();
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    let refusal = format!(
        "{:#}",
        super::recover_active(&guard, &receipts).unwrap_err()
    );
    assert!(refusal.contains("member drift"), "{refusal}");

    let receipt = super::abandon_active(&guard, &receipts).unwrap().unwrap();
    assert_eq!(receipt.persistence, Persistence::Aborted);
    assert!(!receipt.rollback_restored);
    let failure = receipt.failure.unwrap();
    assert!(
        failure.starts_with("abandoned: member drift at ") && failure.contains("include.toml"),
        "{failure}"
    );
    assert_eq!(fs::read(&include).unwrap(), b"# operator edit\n");
    assert!(fs::read_to_string(fixture.master())
        .unwrap()
        .contains("# after"));
    assert_eq!(
        super::recover_active(&guard, &receipts).unwrap(),
        RecoveryOutcome::Absent
    );
    assert_eq!(stored_persistence(&guard, &receipts), Persistence::Aborted);
}

#[test]
fn abandon_committed_without_drift_records_committed() {
    let fixture = Fixture::new();
    committed_fence(&fixture);
    let fence = fixture.root.path().join(TXN_DIR_NAME);
    let blob = fs::read_dir(&fence)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.file_name().unwrap().as_bytes().starts_with(b"a"))
        .unwrap();
    let mut bytes = fs::read(&blob).unwrap();
    bytes[0] ^= 0xff;
    fs::write(&blob, bytes).unwrap();
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    let refusal = format!(
        "{:#}",
        super::recover_active(&guard, &receipts).unwrap_err()
    );
    assert!(refusal.contains("blob digest mismatch"), "{refusal}");

    let receipt = super::abandon_active(&guard, &receipts).unwrap().unwrap();
    assert_eq!(receipt.persistence, Persistence::Committed);
    assert!(!receipt.rollback_restored);
    assert_eq!(receipt.failure, None);
    fixture.assert_inventory(&fixture.after);
    assert!(!fence.exists());
    assert_eq!(
        super::recover_active(&guard, &receipts).unwrap(),
        RecoveryOutcome::Absent
    );
    assert_eq!(
        stored_persistence(&guard, &receipts),
        Persistence::Committed
    );
}

#[test]
fn inspect_active_writes_nothing() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    prepared_with_drift(&fixture, &guard, &receipts);
    let before = tree_snapshot(fixture.root.path());

    let report = super::inspect_active(&guard, &receipts).unwrap().unwrap();
    assert_eq!(tree_snapshot(fixture.root.path()), before);
    assert_eq!(report.phase, "Prepared");
    assert_eq!(report.receipt.request_id, "request-1");
    assert_eq!(report.abandon.as_deref(), Some("Aborted"));
    assert_eq!(report.drift, ["include.toml"]);
    for member in &report.members {
        if member.path == "include.toml" {
            assert_eq!(member.state, MemberState::Foreign);
            assert_eq!(member.found_digest, Some(hash(b"# operator edit\n")));
        } else {
            assert_eq!(member.state, MemberState::MatchesBefore, "{}", member.path);
        }
    }
}

#[test]
fn abandon_without_fence_reports_nothing() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    assert!(super::inspect_active(&guard, &receipts).unwrap().is_none());
    assert!(super::abandon_active(&guard, &receipts).unwrap().is_none());
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn abandon_refuses_foreign_owner() {
    // An unprivileged test cannot chown; the same check refuses a foreign mode.
    for (fence_mode, journal_mode, reason) in [
        (
            0o750,
            0o600,
            "unsafe transaction directory ownership or permissions",
        ),
        (
            0o700,
            0o644,
            "unsafe transaction file type, owner, mode or size",
        ),
    ] {
        let fixture = Fixture::new();
        let guard = fixture.guard();
        let receipts = test_receipts(&guard);
        prepared_with_drift(&fixture, &guard, &receipts);
        let fence = fixture.root.path().join(TXN_DIR_NAME);
        let journal = fs::read(fence.join(JOURNAL_NAME)).unwrap();
        fs::set_permissions(
            fence.join(JOURNAL_NAME),
            Permissions::from_mode(journal_mode),
        )
        .unwrap();
        fs::set_permissions(&fence, Permissions::from_mode(fence_mode)).unwrap();

        let refusal = format!(
            "{:#}",
            super::abandon_active(&guard, &receipts).unwrap_err()
        );
        assert!(refusal.contains(reason), "{refusal}");
        assert_eq!(fs::read(fence.join(JOURNAL_NAME)).unwrap(), journal);
        assert_eq!(stored_persistence(&guard, &receipts), Persistence::Prepared);
    }
}

#[test]
fn abandon_crash_after_terminal_rename_reconciles() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    let include = prepared_with_drift(&fixture, &guard, &receipts);
    assert!(with_fault(FaultPoint::AfterTerminalRename, 0, || {
        super::abandon_active(&guard, &receipts)
    })
    .is_err());
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
    assert_eq!(stored_persistence(&guard, &receipts), Persistence::Prepared);

    assert_eq!(
        super::recover_active(&guard, &receipts).unwrap(),
        RecoveryOutcome::Absent
    );
    assert_eq!(stored_persistence(&guard, &receipts), Persistence::Aborted);
    let stored = receipts
        .read(&request_key("operator-1", "request-1"), guard.tree_io())
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.receipt.failure.as_deref(),
        Some("abandoned: member drift at include.toml")
    );
    assert_eq!(fs::read(&include).unwrap(), b"# operator edit\n");
}

/// Rewrite the phase of the active journal in place. A cleanup phase whose
/// rollback copies are gone holds the same records as the terminal phase
/// that follows it.
fn set_fence_phase(fixture: &Fixture, phase: &str) {
    let path = fixture.root.path().join(TXN_DIR_NAME).join(JOURNAL_NAME);
    let mut journal: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    journal["phase"] = phase.into();
    fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
}

fn fence_phase(fixture: &Fixture) -> serde_json::Value {
    let path = fixture.root.path().join(TXN_DIR_NAME).join(JOURNAL_NAME);
    serde_json::from_slice::<serde_json::Value>(&fs::read(path).unwrap()).unwrap()["phase"].clone()
}

/// The terminal journal an abandon moved into the undo store, checked
/// against the stored receipt as every later lookup checks it.
fn abandoned_journal(guard: &MigrationWriteLock, receipts: &ReceiptStore) -> Journal {
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let store = open_store(tree, &owner, false).unwrap().unwrap();
    let key = request_key("operator-1", "request-1");
    let undo = private_dir(&store, &key, &owner, false).unwrap();
    let journal = read_journal(&undo, &owner, tree).unwrap();
    validate_journal_receipt(&journal, receipts.read(&key, tree).unwrap().as_ref()).unwrap();
    journal
}

#[test]
fn abandon_never_regresses_a_durable_commit_or_rollback() {
    for (case, phase, recorded) in [
        ("rollback intent", "rolling_back", Phase::Committed),
        ("rollback ready", "rolling_back", Phase::Committed),
        (
            "rollback moved the undo back",
            "committed",
            Phase::Committed,
        ),
        ("rollback restored", "rollback_cleanup", Phase::RolledBack),
        ("rollback finished", "rolled_back", Phase::RolledBack),
        ("abort restored", "abort_cleanup", Phase::Aborted),
    ] {
        let fixture = Fixture::new();
        let guard = fixture.guard();
        let receipts = test_receipts(&guard);
        if case == "abort restored" {
            drop(fixture.prepare(&guard));
            assert!(with_fault(FaultPoint::BeforeTerminalRename, 0, || {
                super::recover_active(&guard, &receipts)
            })
            .is_err());
        } else {
            fixture.prepare(&guard).commit().unwrap();
            let point = match case {
                "rollback intent" => FaultPoint::JournalFsync,
                "rollback ready" => FaultPoint::RollbackReady,
                "rollback moved the undo back" => FaultPoint::JournalRename,
                _ => FaultPoint::BeforeTerminalRename,
            };
            assert!(
                with_fault(point, 0, || rollback(&guard, "operator-1", "request-1")).is_err(),
                "{case}"
            );
        }
        if phase.ends_with("_cleanup") {
            set_fence_phase(&fixture, phase);
        }
        assert_eq!(fence_phase(&fixture), phase, "{case}");
        let include = fixture.root.path().join("include.toml");
        fs::write(&include, b"# operator edit\n").unwrap();
        let refusal = format!(
            "{:#}",
            super::recover_active(&guard, &receipts).unwrap_err()
        );
        assert!(refusal.contains("RecoveryConflict"), "{case}: {refusal}");

        let receipt = super::abandon_active(&guard, &receipts)
            .unwrap_or_else(|error| panic!("{case}: {error:#}"))
            .unwrap();
        let persistence = if recorded == Phase::Aborted {
            Persistence::Aborted
        } else {
            Persistence::Committed
        };
        assert_eq!(receipt.persistence, persistence, "{case}");
        assert_eq!(
            receipt.rollback_restored,
            recorded == Phase::RolledBack,
            "{case}"
        );
        assert_eq!(
            receipt.failure.as_deref(),
            Some("abandoned: member drift at include.toml"),
            "{case}"
        );
        assert_eq!(fs::read(&include).unwrap(), b"# operator edit\n", "{case}");
        assert_eq!(
            abandoned_journal(&guard, &receipts).phase,
            recorded,
            "{case}"
        );
        assert_eq!(
            super::recover_active(&guard, &receipts).unwrap(),
            RecoveryOutcome::Absent,
            "{case}"
        );
        assert_eq!(stored_persistence(&guard, &receipts), persistence, "{case}");
        assert_no_write_stages(fixture.root.path());
    }
}

#[test]
fn abandon_forgets_a_rollback_stage_its_restore_consumed() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    let transaction = fixture.prepare(&guard);
    with_fault(FaultPoint::AfterPromotion, 2, || transaction.commit()).unwrap();
    assert!(with_fault(FaultPoint::AfterRollbackRestoreRename, 0, || {
        super::recover_active(&guard, &receipts)
    })
    .is_err());
    let restored = {
        let tree = guard.tree_io();
        let owner = tree.identity.owner_metadata(tree.root).unwrap();
        let fence = private_dir(tree.root, TXN_DIR_NAME, &owner, false).unwrap();
        read_journal(&fence, &owner, tree)
            .unwrap()
            .members
            .into_iter()
            .find(|member| member.restored_inode.is_some() && member.rollback_staging.is_some())
            .unwrap()
            .path
    };
    let path = fixture.root.path().join(&restored);
    fs::write(&path, b"# operator edit\n").unwrap();
    let refusal = format!(
        "{:#}",
        super::recover_active(&guard, &receipts).unwrap_err()
    );
    assert!(refusal.contains("foreign member"), "{refusal}");

    let receipt = super::abandon_active(&guard, &receipts).unwrap().unwrap();
    assert_eq!(receipt.persistence, Persistence::Aborted);
    let failure = receipt.failure.unwrap();
    assert!(failure.contains(&restored), "{failure}");
    assert_eq!(fs::read(&path).unwrap(), b"# operator edit\n");
    assert_eq!(
        super::recover_active(&guard, &receipts).unwrap(),
        RecoveryOutcome::Absent
    );
    assert_no_write_stages(fixture.root.path());
}

#[test]
fn abandon_refuses_an_unreadable_journal_or_another_receipt_store() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let receipts = test_receipts(&guard);
    prepared_with_drift(&fixture, &guard, &receipts);
    let other_data = fixture.root.path().join("other-data");
    fs::create_dir(&other_data).unwrap();
    let other = ReceiptStore::open(&File::open(&other_data).unwrap(), &guard).unwrap();
    let before = tree_snapshot(fixture.root.path());
    let refusal = format!("{:#}", super::abandon_active(&guard, &other).unwrap_err());
    assert!(refusal.contains("ReceiptStoreMismatch"), "{refusal}");
    assert_eq!(tree_snapshot(fixture.root.path()), before);

    let journal = fixture.root.path().join(TXN_DIR_NAME).join(JOURNAL_NAME);
    File::options()
        .write(true)
        .open(&journal)
        .unwrap()
        .set_len(16)
        .unwrap();
    let before = tree_snapshot(fixture.root.path());
    let refusal = format!(
        "{:#}",
        super::abandon_active(&guard, &receipts).unwrap_err()
    );
    assert!(
        refusal.contains("invalid migration format discriminator"),
        "{refusal}"
    );
    assert_eq!(tree_snapshot(fixture.root.path()), before);
}

const EDITED_INCLUDE: &str = "# edited include\n";

/// `before` with only `include.toml` changed: three members have no
/// operation.
fn include_edit(before: &PolicyRevisionInventory) -> PolicyRevisionInventory {
    PolicyRevisionInventory::new(
        before
            .members()
            .iter()
            .map(|member| {
                let bytes = if member.path() == Path::new("include.toml") {
                    EDITED_INCLUDE.as_bytes().to_vec()
                } else {
                    member_bytes(member).unwrap().to_vec()
                };
                PolicyRevisionMember::present(member.kind(), member.path().to_path_buf(), bytes)
                    .unwrap()
            })
            .collect(),
    )
    .unwrap()
}

/// Commit the fixture's include edit; returns its receipt and undo directory.
fn commit_include_edit(fixture: &Fixture, guard: &MigrationWriteLock) -> (BaseReceipt, PathBuf) {
    let after = include_edit(&fixture.before);
    let receipt = apply(
        guard,
        &fixture.request(),
        &fixture.before,
        &after,
        || Ok(()),
    )
    .unwrap();
    assert_eq!(receipt.changed_members, 1);
    let (_, journal) = record_paths(fixture, guard);
    (receipt, journal.parent().unwrap().to_path_buf())
}

fn blob_names(dir: &Path) -> Vec<String> {
    let mut names = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".blob"))
        .collect::<Vec<_>>();
    names.sort();
    names
}

fn directory_bytes(dir: &Path) -> u64 {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum()
}

fn changed_member_blobs(journal: &Journal) -> Vec<String> {
    let mut names = journal
        .members
        .iter()
        .filter(|member| member.operation.is_some())
        .flat_map(|member| [member.before.as_ref(), member.after.as_ref()])
        .flatten()
        .map(|state| state.blob.clone())
        .collect::<Vec<_>>();
    names.sort();
    names
}

fn fixture_journal(guard: &MigrationWriteLock) -> Journal {
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let store = open_store(tree, &owner, false).unwrap().unwrap();
    let key = request_key("operator-1", "request-1");
    read_journal(
        &private_dir(&store, &key, &owner, false).unwrap(),
        &owner,
        tree,
    )
    .unwrap()
}

/// Blob bytes a transaction from `before` to `after` stages.
fn staged_bytes(before: &PolicyRevisionInventory, after: &PolicyRevisionInventory) -> u64 {
    before
        .members()
        .iter()
        .chain(after.members())
        .map(|member| member_bytes(member).unwrap().len() as u64)
        .sum()
}

/// Apply `before` to `after` as `request-2` under an undo cap one byte
/// below `needed`, which refuses before intent, then at `needed`.
fn assert_undo_cap_boundary(
    fixture: &Fixture,
    guard: &MigrationWriteLock,
    before: &PolicyRevisionInventory,
    after: &PolicyRevisionInventory,
    needed: u64,
) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            set_undo_cap_for_test(None);
        }
    }
    let _reset = Reset;
    let request = TransactionRequest {
        request_id: "request-2".into(),
        expected_revision: before.revision(),
        ..fixture.request()
    };
    set_undo_cap_for_test(Some(needed - 1));
    let error = apply(guard, &request, before, after, || Ok(())).unwrap_err();
    assert!(
        matches!(
            error.downcast_ref(),
            Some(PreIntentRefusal::UndoCapacity(_))
        ),
        "{error:#}"
    );
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
    fixture.assert_inventory(before);
    set_undo_cap_for_test(Some(needed));
    assert_eq!(
        apply(guard, &request, before, after, || Ok(()))
            .unwrap()
            .persistence,
        Persistence::Committed
    );
    fixture.assert_inventory(after);
}

#[test]
fn terminal_undo_keeps_only_changed_member_blobs() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let (_, undo) = commit_include_edit(&fixture, &guard);
    let journal = fixture_journal(&guard);
    assert_eq!(FORMAT_VERSION, 2);
    assert_eq!(journal.format_version, FORMAT_VERSION);
    // The journal still names every member and every blob it planned.
    assert_eq!(journal.members.len(), fixture.before.members().len());
    assert!(journal
        .members
        .iter()
        .all(|member| member.before.is_some() && member.after.is_some()));
    let kept = changed_member_blobs(&journal);
    assert_eq!(kept.len(), 2);
    assert_eq!(blob_names(&undo), kept);
    assert!(undo.join(JOURNAL_NAME).is_file());

    // A schema migration keeps every image for its revision proof.
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let manifest = serde_json::json!({"manifest_version": 1, "kind": "v4_to_v5_migration"});
    let after = include_edit(&fixture.before);
    let PrepareOutcome::Prepared(transaction) = super::prepare_with_hook(
        &guard,
        &test_receipts(&guard),
        &fixture.request(),
        PolicyRevisionTransition::new(&fixture.before, &after),
        ReceiptPreparationContext {
            operation_manifest: Some(manifest),
            ..ReceiptPreparationContext::default()
        },
        || Ok(()),
        |_| {},
    )
    .unwrap() else {
        panic!("unexpected replay");
    };
    transaction.commit().unwrap();
    let (_, journal_path) = record_paths(&fixture, &guard);
    assert_eq!(
        blob_names(journal_path.parent().unwrap()).len(),
        2 * fixture.before.members().len()
    );
}

#[test]
fn thinned_point_validates_and_expires() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let (receipt, undo) = commit_include_edit(&fixture, &guard);
    assert_eq!(blob_names(&undo).len(), 2);

    assert_eq!(recover_active(&guard).unwrap(), RecoveryOutcome::Absent);
    assert_eq!(
        lookup_receipt(&guard, "operator-1", "request-1")
            .unwrap()
            .unwrap(),
        receipt
    );
    let receipts = test_receipts(&guard);
    let (stored, evidence) =
        lookup_operation_member_evidence(&guard, &receipts, "operator-1", &receipt.transaction_id)
            .unwrap()
            .unwrap();
    assert_eq!(stored, receipt);
    assert_eq!(evidence.len(), fixture.before.members().len());
    assert!(evidence
        .iter()
        .filter(|member| member.operation.is_none())
        .all(
            |member| member.before_digest.is_some() && member.before_digest == member.after_digest
        ));
    relocate_transactions_settled(&guard).unwrap();

    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let store = open_store(tree, &owner, false).unwrap().unwrap();
    let key = request_key("operator-1", "request-1");
    let record = receipts.read(&key, tree).unwrap().unwrap();
    receipts
        .admit(tree, &store, record.retain_until, ActorClass::Operator, 2)
        .unwrap();
    assert!(!undo.exists());
    assert!(receipts.read(&key, tree).unwrap().is_none());
}

#[test]
fn rollback_after_thinning_restores_changed_members() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let kept = fixture.root.path().join("packs/kept.txt");
    let kept_inode = fs::metadata(&kept).unwrap().ino();
    let (receipt, undo) = commit_include_edit(&fixture, &guard);
    assert_eq!(blob_names(&undo).len(), 2);

    let RollbackOutcome::Restored(restored) = rollback(&guard, "operator-1", "request-1").unwrap()
    else {
        panic!("expected restore");
    };
    assert_eq!(restored.transaction_id, receipt.transaction_id);
    assert!(restored.rollback_restored);
    fixture.assert_inventory(&fixture.before);
    assert_eq!(fs::metadata(&kept).unwrap().ino(), kept_inode);
    assert_eq!(
        blob_names(&undo),
        changed_member_blobs(&fixture_journal(&guard))
    );
    let (_, evidence) = lookup_operation_member_evidence(
        &guard,
        &test_receipts(&guard),
        "operator-1",
        &receipt.transaction_id,
    )
    .unwrap()
    .unwrap();
    let include = evidence
        .iter()
        .find(|member| member.operation == Some(MemberOperation::Replace))
        .unwrap();
    assert_eq!(include.path, "include.toml");
    assert_eq!(include.restored_digest, include.before_digest);
    assert!(matches!(
        rollback(&guard, "operator-1", "request-1").unwrap(),
        RollbackOutcome::Restored(_)
    ));
}

/// A rollback moves the thinned point back into the active fence; a
/// crash there leaves a fence without the images of unchanged members.
#[test]
fn crashed_rollback_of_a_thinned_point_recovers() {
    for point in [
        FaultPoint::BeforeRollbackStageLink,
        FaultPoint::BeforeRollbackRestoreRename,
        FaultPoint::AfterRollbackRestoreRename,
        FaultPoint::BeforeRollbackRestoreParentFsync,
    ] {
        let fixture = Fixture::new();
        let guard = fixture.guard();
        let (receipt, undo) = commit_include_edit(&fixture, &guard);
        let edited = include_edit(&fixture.before);
        let crashed = with_fault(point, 0, || rollback(&guard, "operator-1", "request-1"));
        assert!(crashed.is_err(), "{point:?}");
        assert!(!undo.exists(), "{point:?}");
        assert_eq!(
            blob_names(&fixture.root.path().join(TXN_DIR_NAME)).len(),
            2,
            "{point:?}"
        );

        let RecoveryOutcome::Recovered(recovered) = recover_active(&guard).unwrap() else {
            panic!("{point:?}: expected a recovered fence");
        };
        assert_eq!(recovered.transaction_id, receipt.transaction_id);
        assert_eq!(recovered.persistence, Persistence::Committed);
        if point == FaultPoint::BeforeRollbackStageLink {
            // No member changed before the crash: the point stays committed.
            assert!(!recovered.rollback_restored);
            fixture.assert_inventory(&edited);
        } else {
            assert!(recovered.rollback_restored, "{point:?}");
            fixture.assert_inventory(&fixture.before);
        }
        assert_eq!(
            blob_names(&undo),
            changed_member_blobs(&fixture_journal(&guard)),
            "{point:?}"
        );
        assert_no_write_stages(fixture.root.path());
    }
}

#[test]
fn crash_between_terminal_rename_and_thinning_leaves_valid_point() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let after = include_edit(&fixture.before);
    let PrepareOutcome::Prepared(transaction) =
        prepare(&guard, &fixture.request(), &fixture.before, &after, || {
            Ok(())
        })
        .unwrap()
    else {
        panic!("unexpected replay");
    };
    let uncertain =
        with_fault(FaultPoint::AfterTerminalRename, 0, || transaction.commit()).unwrap();
    assert_eq!(uncertain.persistence, Persistence::DurabilityUncertain);
    let (_, journal) = record_paths(&fixture, &guard);
    let undo = journal.parent().unwrap().to_path_buf();
    let full = 2 * fixture.before.members().len();
    assert_eq!(blob_names(&undo).len(), full);

    let settled = lookup_receipt(&guard, "operator-1", "request-1")
        .unwrap()
        .unwrap();
    assert_eq!(settled.persistence, Persistence::Committed);
    let (_, evidence) = lookup_operation_member_evidence(
        &guard,
        &test_receipts(&guard),
        "operator-1",
        &settled.transaction_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(evidence.len(), fixture.before.members().len());
    assert_eq!(blob_names(&undo).len(), full);
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let store = open_store(tree, &owner, false).unwrap().unwrap();
    assert_eq!(
        undo_directory_bytes(&store, &request_key("operator-1", "request-1"), &owner).unwrap(),
        directory_bytes(&undo)
    );
    fixture.assert_inventory(&after);
    assert!(matches!(
        rollback(&guard, "operator-1", "request-1").unwrap(),
        RollbackOutcome::Restored(_)
    ));
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn undo_bytes_count_only_changed_members_after_thinning() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let (_, undo) = commit_include_edit(&fixture, &guard);
    let used = directory_bytes(&undo);
    let bookkeeping: u64 = [JOURNAL_NAME, SETUP_MARKER]
        .into_iter()
        .filter_map(|name| fs::metadata(undo.join(name)).ok())
        .map(|metadata| metadata.len())
        .sum();
    assert_eq!(
        used,
        bookkeeping + ("# original include\n".len() + EDITED_INCLUDE.len()) as u64
    );
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let store = open_store(tree, &owner, false).unwrap().unwrap();
    assert_eq!(
        undo_directory_bytes(&store, &request_key("operator-1", "request-1"), &owner).unwrap(),
        used
    );
    let edited = include_edit(&fixture.before);
    assert_undo_cap_boundary(
        &fixture,
        &guard,
        &edited,
        &fixture.before,
        used + staged_bytes(&edited, &fixture.before),
    );
}

#[test]
fn operator_admission_unchanged_at_4095_live() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    fixture.prepare(&guard).commit().unwrap();
    let (receipt_path, _) = record_paths(&fixture, &guard);
    let mut record: serde_json::Value =
        serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    // Plain writes without fsync keep 4094 receipts fast to stage.
    for index in 0..MAX_RECEIPTS - 2 {
        let request_id = format!("synthetic-{index}");
        record["receipt"]["request_id"] = request_id.clone().into();
        let path =
            receipt_path.with_file_name(format!("{}.json", request_key("operator-1", &request_id)));
        fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    }

    let revert = TransactionRequest {
        request_id: "request-2".into(),
        expected_revision: fixture.after.revision(),
        ..fixture.request()
    };
    assert_eq!(
        apply(&guard, &revert, &fixture.after, &fixture.before, || Ok(()))
            .unwrap()
            .persistence,
        Persistence::Committed
    );
    let again = TransactionRequest {
        request_id: "request-3".into(),
        ..fixture.request()
    };
    let error = apply(&guard, &again, &fixture.before, &fixture.after, || Ok(())).unwrap_err();
    assert!(
        matches!(
            error.downcast_ref(),
            Some(PreIntentRefusal::ReceiptCapacity(_))
        ),
        "{error:#}"
    );
    assert!(error.to_string().starts_with("IdempotencyStoreFull:"));
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn operator_undo_cap_unchanged_with_usage_scan() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    fixture.prepare(&guard).commit().unwrap();
    let (_, journal) = record_paths(&fixture, &guard);
    let used = directory_bytes(journal.parent().unwrap());
    assert_undo_cap_boundary(
        &fixture,
        &guard,
        &fixture.after,
        &fixture.before,
        used + staged_bytes(&fixture.after, &fixture.before),
    );
}

#[test]
fn usage_scan_counts_receipts_and_undo_bytes_per_class() {
    assert_eq!(actor_class("mcp", "mcp:token-a"), ActorClass::Agent);
    assert_eq!(actor_class("mcp", "operator-1"), ActorClass::Operator);
    assert_eq!(actor_class("cli", "mcp:token-a"), ActorClass::Operator);

    let fixture = Fixture::new();
    let guard = fixture.guard();
    fixture.prepare(&guard).commit().unwrap();
    let agent = TransactionRequest {
        request_id: "agent-1".into(),
        actor: "mcp:token-a".into(),
        origin: "mcp".into(),
        expected_revision: fixture.after.revision(),
        ..fixture.request()
    };
    agent_apply(
        &guard,
        &agent,
        PolicyRevisionTransition::new(&fixture.after, &fixture.before),
    )
    .unwrap();

    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let store = open_store(tree, &owner, false).unwrap().unwrap();
    let (_, journal) = record_paths(&fixture, &guard);
    let namespace = journal.parent().unwrap().parent().unwrap();
    let undo_bytes = |actor: &str, request_id: &str| {
        directory_bytes(&namespace.join(request_key(actor, request_id)))
    };
    let usage = test_receipts(&guard)
        .admit(
            tree,
            &store,
            unix_seconds().unwrap(),
            ActorClass::Operator,
            3,
        )
        .unwrap();
    assert_eq!(
        usage.operator,
        ShareUsage {
            receipts: 1,
            undo_bytes: undo_bytes("operator-1", "request-1"),
        }
    );
    assert_eq!(
        usage.agent,
        ShareUsage {
            receipts: 1,
            undo_bytes: undo_bytes("mcp:token-a", "agent-1"),
        }
    );
    assert!(usage.skipped.is_empty());
    let point = &usage.agent_points[&request_key("mcp:token-a", "agent-1")];
    assert_eq!(point.undo_bytes, usage.agent.undo_bytes);
    assert!(point.settled);
    // Each share has its own cap: agent data never refuses an operator write.
    test_receipts(&guard)
        .admit(
            tree,
            &store,
            unix_seconds().unwrap(),
            ActorClass::Operator,
            2,
        )
        .unwrap();
    assert!(test_receipts(&guard)
        .admit(
            tree,
            &store,
            unix_seconds().unwrap(),
            ActorClass::Operator,
            1
        )
        .unwrap_err()
        .to_string()
        .starts_with("IdempotencyStoreFull:"));
    let used = usage.operator.undo_bytes;
    ensure_undo_budget(&usage, 1, used + 1).unwrap();
    assert!(matches!(
        ensure_undo_budget(&usage, 2, used + 1)
            .unwrap_err()
            .downcast_ref(),
        Some(PreIntentRefusal::UndoCapacity(_))
    ));
}

fn agent_request(
    fixture: &Fixture,
    actor: &str,
    request_id: &str,
    base: &PolicyRevisionInventory,
) -> TransactionRequest {
    TransactionRequest {
        request_id: request_id.into(),
        actor: actor.into(),
        origin: "mcp".into(),
        expected_revision: base.revision(),
        ..fixture.request()
    }
}

/// Apply an agent write as the operator-rules service does: with an
/// operator plan hash, then with its audit and activation settled.
fn agent_apply(
    guard: &MigrationWriteLock,
    request: &TransactionRequest,
    transition: PolicyRevisionTransition<'_>,
) -> anyhow::Result<BaseReceipt> {
    let plan_hash = "a".repeat(64);
    let receipts = test_receipts(guard);
    let receipt = match super::prepare_with_hook(
        guard,
        &receipts,
        request,
        transition,
        ReceiptPreparationContext {
            operator_plan_hash: Some(&plan_hash),
            ..ReceiptPreparationContext::default()
        },
        || Ok(()),
        |_| {},
    )? {
        PrepareOutcome::Prepared(transaction) => transaction.commit()?,
        PrepareOutcome::Replay(receipt) => return Ok(*receipt),
    };
    let key = request_key(&receipt.actor, &receipt.request_id);
    let mut record = receipts
        .read(&key, guard.tree_io())?
        .context("agent receipt")?;
    record.receipt.audit_pending = false;
    if record.receipt.activation.state == ReceiptActivationState::Pending {
        record.receipt.activation.state = ReceiptActivationState::Applied;
    }
    receipts.write_record(&key, &record)?;
    Ok(record.receipt)
}

/// Commit agent writes, one second apart, that flip the tree between
/// `trees`, starting from `trees.0`; returns their undo directories.
fn agent_flips(
    fixture: &Fixture,
    guard: &MigrationWriteLock,
    trees: (&PolicyRevisionInventory, &PolicyRevisionInventory),
    writes: &[(&str, &str)],
) -> Vec<PathBuf> {
    let mut path = trees;
    writes
        .iter()
        .enumerate()
        .map(|(index, (actor, request_id))| {
            if index > 0 {
                // Each write gets its own creation second.
                std::thread::sleep(std::time::Duration::from_millis(1001));
            }
            let request = agent_request(fixture, actor, request_id, path.0);
            agent_apply(
                guard,
                &request,
                PolicyRevisionTransition::new(path.0, path.1),
            )
            .unwrap();
            path = (path.1, path.0);
            undo_path(guard.tree_io(), &request_key(actor, request_id))
        })
        .collect()
}

/// Admission's view of the store at `now` for an agent write.
fn agent_usage(guard: &MigrationWriteLock, now: u64) -> (ReceiptStore, File, StoreUsage) {
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let store = open_store(tree, &owner, false).unwrap().unwrap();
    let receipts = test_receipts(guard);
    let usage = receipts
        .admit(tree, &store, now, ActorClass::Agent, MAX_RECEIPTS)
        .unwrap();
    (receipts, store, usage)
}

fn has_receipt(guard: &MigrationWriteLock, actor: &str, request_id: &str) -> bool {
    test_receipts(guard)
        .read(&request_key(actor, request_id), guard.tree_io())
        .unwrap()
        .is_some()
}

fn is_agent_share_full(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref(),
        Some(PreIntentRefusal::AgentShareFull(_))
    ) && error
        .to_string()
        .starts_with("AgentShareFull: agent share holds ")
}

/// Caps the agent share on this thread until it drops.
struct AgentShareCap;

impl AgentShareCap {
    fn set(receipts: usize, undo_bytes: u64) -> Self {
        set_agent_share_cap_for_test(Some((receipts, undo_bytes)));
        Self
    }
}

impl Drop for AgentShareCap {
    fn drop(&mut self) {
        set_agent_share_cap_for_test(None);
    }
}

#[test]
fn mcp_origin_requires_mcp_actor() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let request = TransactionRequest {
        origin: "mcp".into(),
        ..fixture.request()
    };
    let error = apply(&guard, &request, &fixture.before, &fixture.after, || Ok(())).unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("invalid transaction identity"),
        "{error:#}"
    );
    assert!(!has_receipt(&guard, "operator-1", "request-1"));
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn mcp_actor_requires_mcp_origin() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    for origin in ["cli", "rest", "ipc"] {
        let request = TransactionRequest {
            actor: "mcp:cred-a".into(),
            origin: origin.into(),
            ..fixture.request()
        };
        let error =
            apply(&guard, &request, &fixture.before, &fixture.after, || Ok(())).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("invalid transaction identity"),
            "{origin}: {error:#}"
        );
    }
    assert!(!has_receipt(&guard, "mcp:cred-a", "request-1"));
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn agent_write_needs_an_operator_plan_hash() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let request = agent_request(&fixture, "mcp:cred-a", "a1", &fixture.before);
    let error = apply(&guard, &request, &fixture.before, &fixture.after, || Ok(())).unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("invalid transaction identity"),
        "{error:#}"
    );
    assert!(!has_receipt(&guard, "mcp:cred-a", "a1"));
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
    fixture.assert_inventory(&fixture.before);

    let destinations = RepairDestinationSet::capture(&guard, &fixture.after).unwrap();
    let repair = RepairRequest {
        actor: "mcp:cred-a".into(),
        origin: "mcp".into(),
        ..repair_request(&destinations)
    };
    let Err(error) = prepare_repair(&test_receipts(&guard), &repair, destinations, || Ok(()))
    else {
        panic!("an agent repair was admitted");
    };
    assert!(
        error
            .to_string()
            .starts_with("invalid transaction identity"),
        "{error:#}"
    );
    assert!(!has_receipt(&guard, "mcp:cred-a", "repair-1"));
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn agent_retention_is_seven_days_operator_one_day() {
    assert_eq!(AGENT_RETENTION_SECONDS, 7 * 86_400);
    assert_eq!(AGENT_MAX_RECEIPTS, 2048);
    assert_eq!(AGENT_MAX_UNDO_BYTES, 512 * 1024 * 1024);
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let operator = fixture.prepare(&guard).commit().unwrap();
    let request = agent_request(&fixture, "mcp:cred-a", "agent-1", &fixture.after);
    let agent = agent_apply(
        &guard,
        &request,
        PolicyRevisionTransition::new(&fixture.after, &fixture.before),
    )
    .unwrap();
    let retention = |receipt: &BaseReceipt| {
        test_receipts(&guard)
            .read(
                &request_key(&receipt.actor, &receipt.request_id),
                guard.tree_io(),
            )
            .unwrap()
            .unwrap()
            .retain_until
            - receipt.created_unix_seconds
    };
    assert!((MIN_RETENTION_SECONDS..MIN_RETENTION_SECONDS + 60).contains(&retention(&operator)));
    assert!((AGENT_RETENTION_SECONDS..AGENT_RETENTION_SECONDS + 60).contains(&retention(&agent)));

    let day = agent.created_unix_seconds + MIN_RETENTION_SECONDS + 60;
    let (_, _, usage) = agent_usage(&guard, day);
    assert_eq!((usage.operator.receipts, usage.agent.receipts), (0, 1));
    assert!(!has_receipt(&guard, "operator-1", "request-1"));
    let undo = undo_path(guard.tree_io(), &request_key("mcp:cred-a", "agent-1"));
    assert!(undo.exists());
    let week = agent.created_unix_seconds + AGENT_RETENTION_SECONDS + 60;
    let (_, _, usage) = agent_usage(&guard, week);
    assert_eq!(usage.agent.receipts, 0);
    assert!(!has_receipt(&guard, "mcp:cred-a", "agent-1"));
    assert!(!undo.exists());
}

#[test]
fn agent_pending_activation_gets_24h_past_seven_days() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let undo = agent_flips(
        &fixture,
        &guard,
        (&fixture.before, &fixture.after),
        &[("mcp:cred-a", "a1")],
    );
    let receipts = test_receipts(&guard);
    let key = request_key("mcp:cred-a", "a1");
    let mut record = receipts.read(&key, guard.tree_io()).unwrap().unwrap();
    record.receipt.activation.state = ReceiptActivationState::Pending;
    receipts.write_record(&key, &record).unwrap();
    let week = record.receipt.created_unix_seconds + AGENT_RETENTION_SECONDS;
    assert!((week..week + 60).contains(&record.retain_until));
    let deadline = record.retain_until + ACTIVATION_GRACE_SECONDS;

    for now in [record.retain_until + 1, deadline - 1] {
        agent_usage(&guard, now);
        assert!(has_receipt(&guard, "mcp:cred-a", "a1") && undo[0].exists());
    }
    agent_usage(&guard, deadline + 1);
    assert!(!has_receipt(&guard, "mcp:cred-a", "a1") && !undo[0].exists());
}

#[test]
fn agent_bytes_evict_oldest_but_keep_newest_per_credential_24h() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let trees = (&fixture.before, &fixture.after);
    let undo = agent_flips(
        &fixture,
        &guard,
        trees,
        &[
            ("mcp:cred-a", "a1"),
            ("mcp:cred-b", "b1"),
            ("mcp:cred-a", "a2"),
        ],
    );
    let incoming = staged_bytes(&fixture.after, &fixture.before);
    let now = unix_seconds().unwrap();
    let (receipts, store, mut usage) = agent_usage(&guard, now);
    let tree = guard.tree_io();

    // a1 is the only image that is not its credential's newest.
    let _cap = AgentShareCap::set(100, usage.agent.undo_bytes + incoming - 1);
    receipts
        .fit_agent_share(tree, &store, &mut usage, incoming, None)
        .unwrap();
    assert_eq!(
        undo.iter().map(|dir| dir.exists()).collect::<Vec<_>>(),
        [false, true, true]
    );
    assert!(has_receipt(&guard, "mcp:cred-a", "a1"));
    assert_eq!(usage.agent.receipts, 3);

    // The newest image of each credential stays for 24 h.
    let _cap = AgentShareCap::set(100, usage.agent.undo_bytes + incoming - 1);
    let error = receipts
        .fit_agent_share(tree, &store, &mut usage, incoming, None)
        .unwrap_err();
    assert!(is_agent_share_full(&error), "{error:#}");
    assert!(
        error.to_string().contains("becomes evictable in"),
        "{error:#}"
    );
    assert!(undo[1].exists() && undo[2].exists());

    let (receipts, store, mut usage) = agent_usage(&guard, now + MIN_RETENTION_SECONDS + 1);
    receipts
        .fit_agent_share(tree, &store, &mut usage, incoming, None)
        .unwrap();
    assert_eq!(undo.iter().filter(|dir| dir.exists()).count(), 1);
    assert_eq!(usage.agent.receipts, 3);
}

#[test]
fn agent_newest_restore_point_outlives_a_later_no_op_write() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let real = agent_flips(
        &fixture,
        &guard,
        (&fixture.before, &fixture.after),
        &[("mcp:cred-a", "a1")],
    );
    std::thread::sleep(std::time::Duration::from_millis(1001));
    let request = agent_request(&fixture, "mcp:cred-a", "a2", &fixture.after);
    let no_op = agent_apply(
        &guard,
        &request,
        PolicyRevisionTransition::new(&fixture.after, &fixture.after),
    )
    .unwrap();
    assert_eq!(no_op.changed_members, 0);
    let no_op_undo = undo_path(guard.tree_io(), &request_key("mcp:cred-a", "a2"));
    assert!(no_op_undo.exists());

    // The no-op write is newer but restores nothing: a1 stays protected.
    let (receipts, store, mut usage) = agent_usage(&guard, unix_seconds().unwrap());
    let _cap = AgentShareCap::set(100, usage.agent.undo_bytes);
    receipts
        .fit_agent_share(guard.tree_io(), &store, &mut usage, 1, None)
        .unwrap();
    assert!(real[0].exists() && !no_op_undo.exists());
    assert!(has_receipt(&guard, "mcp:cred-a", "a2"));
}

#[test]
fn agent_count_evicts_oldest_settled_older_than_24h() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let writes = [
        ("mcp:cred-a", "x1"),
        ("mcp:cred-a", "x2"),
        ("mcp:cred-a", "x3"),
    ];
    let undo = agent_flips(&fixture, &guard, (&fixture.before, &fixture.after), &writes);
    let key = |request_id: &str| request_key("mcp:cred-a", request_id);
    let now = unix_seconds().unwrap();
    let tree = guard.tree_io();
    let age = |usage: &mut StoreUsage, request_id: &str, seconds: u64| {
        usage
            .agent_points
            .get_mut(&key(request_id))
            .unwrap()
            .created = now - seconds;
    };

    let _cap = AgentShareCap::set(3, u64::MAX);
    let (receipts, store, mut usage) = agent_usage(&guard, now);
    age(&mut usage, "x1", MIN_RETENTION_SECONDS + 10);
    age(&mut usage, "x2", 2 * MIN_RETENTION_SECONDS);
    receipts
        .fit_agent_share(tree, &store, &mut usage, 1, None)
        .unwrap();
    assert_eq!(usage.agent.receipts, 2);
    assert!(!has_receipt(&guard, "mcp:cred-a", "x2") && !undo[1].exists());
    assert!(has_receipt(&guard, "mcp:cred-a", "x1") && undo[0].exists());

    let _cap = AgentShareCap::set(1, u64::MAX);
    let (receipts, store, mut usage) = agent_usage(&guard, now);
    age(&mut usage, "x1", MIN_RETENTION_SECONDS + 10);
    let error = receipts
        .fit_agent_share(tree, &store, &mut usage, 1, None)
        .unwrap_err();
    assert!(is_agent_share_full(&error), "{error:#}");
    assert!(!has_receipt(&guard, "mcp:cred-a", "x1") && !undo[0].exists());
    assert!(has_receipt(&guard, "mcp:cred-a", "x3") && undo[2].exists());
    assert_eq!(usage.agent.receipts, 1);
}

#[test]
fn agent_unsettled_receipts_are_not_evicted() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let writes = [
        ("mcp:cred-a", "p1"),
        ("mcp:cred-a", "p2"),
        ("mcp:cred-a", "p3"),
    ];
    let undo = agent_flips(&fixture, &guard, (&fixture.before, &fixture.after), &writes);
    let tree = guard.tree_io();
    let receipts = test_receipts(&guard);
    for (_, request_id) in writes {
        let key = request_key("mcp:cred-a", request_id);
        let mut record = receipts.read(&key, tree).unwrap().unwrap();
        let receipt = &mut record.receipt;
        match request_id {
            "p1" => receipt.persistence = Persistence::Prepared,
            "p2" => receipt.persistence = Persistence::DurabilityUncertain,
            _ => {
                receipt.operator_plan_hash = Some("a".repeat(64));
                receipt.audit_pending = true;
            }
        }
        receipts.write_record(&key, &record).unwrap();
    }

    let _cap = AgentShareCap::set(1, 0);
    let now = unix_seconds().unwrap();
    let (receipts, store, mut usage) = agent_usage(&guard, now);
    for point in usage.agent_points.values_mut() {
        assert!(!point.settled);
        point.created = now - 2 * MIN_RETENTION_SECONDS;
    }
    let error = receipts
        .fit_agent_share(tree, &store, &mut usage, 1, None)
        .unwrap_err();
    assert!(is_agent_share_full(&error), "{error:#}");
    assert!(error
        .to_string()
        .ends_with("it frees as pending agent receipts settle"));
    for ((_, request_id), dir) in writes.iter().zip(&undo) {
        assert!(has_receipt(&guard, "mcp:cred-a", request_id) && dir.exists());
    }
}

#[test]
fn agent_share_full_refuses_agent_only() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let _cap = AgentShareCap::set(1, u64::MAX);
    agent_flips(
        &fixture,
        &guard,
        (&fixture.before, &fixture.after),
        &[("mcp:cred-a", "a1")],
    );
    let request = agent_request(&fixture, "mcp:cred-a", "a2", &fixture.after);
    let error = agent_apply(
        &guard,
        &request,
        PolicyRevisionTransition::new(&fixture.after, &fixture.before),
    )
    .unwrap_err();
    assert!(is_agent_share_full(&error), "{error:#}");
    assert!(!fixture.root.path().join(TXN_DIR_NAME).exists());
    assert!(!has_receipt(&guard, "mcp:cred-a", "a2"));
    fixture.assert_inventory(&fixture.after);

    let operator = TransactionRequest {
        expected_revision: fixture.after.revision(),
        ..fixture.request()
    };
    let receipt = apply(
        &guard,
        &operator,
        &fixture.after,
        &fixture.before,
        || Ok(()),
    )
    .unwrap();
    assert_eq!(receipt.persistence, Persistence::Committed);
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn operator_write_admitted_with_full_agent_share_by_count() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let _cap = AgentShareCap::set(1, u64::MAX);
    let undo = agent_flips(
        &fixture,
        &guard,
        (&fixture.before, &fixture.after),
        &[("mcp:cred-a", "a1")],
    );
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            set_receipt_cap_for_test(None);
        }
    }
    let _reset = Reset;
    set_receipt_cap_for_test(Some(2));
    let mut trees = (&fixture.after, &fixture.before);
    for request_id in ["op-1", "op-2"] {
        let request = TransactionRequest {
            request_id: request_id.into(),
            expected_revision: trees.0.revision(),
            ..fixture.request()
        };
        let receipt = apply(&guard, &request, trees.0, trees.1, || Ok(())).unwrap();
        assert_eq!(receipt.persistence, Persistence::Committed);
        trees = (trees.1, trees.0);
    }
    let request = TransactionRequest {
        request_id: "op-3".into(),
        expected_revision: trees.0.revision(),
        ..fixture.request()
    };
    let error = apply(&guard, &request, trees.0, trees.1, || Ok(())).unwrap_err();
    assert!(
        matches!(
            error.downcast_ref(),
            Some(PreIntentRefusal::ReceiptCapacity(_))
        ),
        "{error:#}"
    );
    assert!(has_receipt(&guard, "mcp:cred-a", "a1") && undo[0].exists());
}

#[test]
fn operator_write_admitted_with_full_agent_share_by_bytes() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let undo = agent_flips(
        &fixture,
        &guard,
        (&fixture.before, &fixture.after),
        &[("mcp:cred-a", "a1")],
    );
    let (_, _, usage) = agent_usage(&guard, unix_seconds().unwrap());
    let _cap = AgentShareCap::set(100, usage.agent.undo_bytes);
    assert_undo_cap_boundary(
        &fixture,
        &guard,
        &fixture.after,
        &fixture.before,
        staged_bytes(&fixture.after, &fixture.before),
    );
    assert!(undo[0].exists());
    let request = agent_request(&fixture, "mcp:cred-a", "a2", &fixture.before);
    let error = agent_apply(
        &guard,
        &request,
        PolicyRevisionTransition::new(&fixture.before, &fixture.after),
    )
    .unwrap_err();
    assert!(is_agent_share_full(&error), "{error:#}");
    assert!(undo[0].exists());
}

#[test]
fn operator_undo_never_evicted_for_agent() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    fixture.prepare(&guard).commit().unwrap();
    let operator_undo = undo_path(guard.tree_io(), &request_key("operator-1", "request-1"));
    let agent = agent_flips(
        &fixture,
        &guard,
        (&fixture.after, &fixture.before),
        &[("mcp:cred-a", "a1")],
    );
    let now = unix_seconds().unwrap();
    let tree = guard.tree_io();
    for receipts_cap in [100, 0] {
        let _cap = AgentShareCap::set(receipts_cap, 0);
        let (receipts, store, mut usage) = agent_usage(&guard, now);
        for point in usage.agent_points.values_mut() {
            point.created = now - 2 * MIN_RETENTION_SECONDS;
        }
        let error = receipts
            .fit_agent_share(tree, &store, &mut usage, 1, None)
            .unwrap_err();
        assert!(is_agent_share_full(&error), "{error:#}");
        assert_eq!(usage.operator.receipts, 1);
        assert!(!agent[0].exists());
        assert!(has_receipt(&guard, "operator-1", "request-1") && operator_undo.exists());
    }
    assert!(!has_receipt(&guard, "mcp:cred-a", "a1"));
}

/// `base` with the member at `path` replaced by `bytes`.
fn replace_member(
    base: &PolicyRevisionInventory,
    path: &str,
    bytes: &[u8],
) -> PolicyRevisionInventory {
    PolicyRevisionInventory::new(
        base.members()
            .iter()
            .map(|member| {
                let content = if member.path() == Path::new(path) {
                    bytes
                } else {
                    member_bytes(member).unwrap()
                };
                PolicyRevisionMember::present(
                    member.kind(),
                    member.path().to_path_buf(),
                    content.to_vec(),
                )
                .unwrap()
            })
            .collect(),
    )
    .unwrap()
}

#[test]
fn large_pack_agent_write_evicts_older_images() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let pack = 4 << 20;
    let big_a = "a.example\n".repeat(pack / 10);
    let big_b = "b.example\n".repeat(pack / 10);
    let master = [
        fs::read(fixture.master()).unwrap(),
        b"\n[custom_list_limits]\nmax_file_bytes = 8388608\n".to_vec(),
    ]
    .concat();
    let base = replace_member(&fixture.before, "config.toml", &master);
    let a = replace_member(&base, "packs/kept.txt", big_a.as_bytes());
    let b = replace_member(&base, "packs/kept.txt", big_b.as_bytes());
    fs::write(fixture.master(), &master).unwrap();
    fs::write(fixture.root.path().join("packs/kept.txt"), &big_a).unwrap();
    let _cap = AgentShareCap::set(100, 20 << 20);
    let undo = agent_flips(
        &fixture,
        &guard,
        (&a, &b),
        &[
            ("mcp:cred-a", "p1"),
            ("mcp:cred-a", "p2"),
            ("mcp:cred-a", "p3"),
        ],
    );
    assert_eq!(
        undo.iter().map(|dir| dir.exists()).collect::<Vec<_>>(),
        [false, true, true]
    );
    for dir in &undo[1..] {
        assert!(directory_bytes(dir) > 2 * big_a.len() as u64);
    }
    let p1 = lookup_receipt(&guard, "mcp:cred-a", "p1").unwrap().unwrap();
    assert_eq!(p1.persistence, Persistence::Committed);
    fixture.assert_inventory(&b);
}

#[test]
fn evicted_point_replays_receipt() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let writes = [("mcp:cred-a", "a1"), ("mcp:cred-a", "a2")];
    let request = agent_request(&fixture, "mcp:cred-a", "a1", &fixture.before);
    let undo = agent_flips(&fixture, &guard, (&fixture.before, &fixture.after), &writes);
    let original = lookup_receipt(&guard, "mcp:cred-a", "a1").unwrap().unwrap();
    let (receipts, store, mut usage) = agent_usage(&guard, unix_seconds().unwrap());
    let _cap = AgentShareCap::set(100, usage.agent.undo_bytes - 1);
    receipts
        .fit_agent_share(guard.tree_io(), &store, &mut usage, 0, None)
        .unwrap();
    assert!(!undo[0].exists() && undo[1].exists());

    let replay = agent_apply(
        &guard,
        &request,
        PolicyRevisionTransition::new(&fixture.before, &fixture.after),
    )
    .unwrap();
    assert_eq!(replay, original);
    assert!(!undo[0].exists());
    fixture.assert_inventory(&fixture.before);
}

#[test]
fn restore_never_evicts_its_own_point() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let writes = [("mcp:cred-a", "a1"), ("mcp:cred-a", "a2")];
    let undo = agent_flips(&fixture, &guard, (&fixture.before, &fixture.after), &writes);
    let incoming = staged_bytes(&fixture.before, &fixture.after);
    let (_, _, usage) = agent_usage(&guard, unix_seconds().unwrap());
    let _cap = AgentShareCap::set(100, usage.agent.undo_bytes + incoming - 1);
    let restore = |request_id: &str, pinned: bool| -> anyhow::Result<BaseReceipt> {
        let request = agent_request(&fixture, "mcp:cred-a", request_id, &fixture.before);
        let mut transition = PolicyRevisionTransition::new(&fixture.before, &fixture.after);
        if pinned {
            transition = transition.restoring("mcp:cred-a", "a1");
        }
        agent_apply(&guard, &request, transition)
    };
    let error = restore("restore-1", true).unwrap_err();
    assert!(is_agent_share_full(&error), "{error:#}");
    assert!(undo[0].exists() && undo[1].exists());
    fixture.assert_inventory(&fixture.before);

    assert_eq!(
        restore("restore-2", false).unwrap().persistence,
        Persistence::Committed
    );
    assert!(!undo[0].exists() && undo[1].exists());
}

fn point_state(guard: &MigrationWriteLock, actor: &str, request_id: &str) -> RestorePointState {
    restore_point_state(guard, &test_receipts(guard), actor, request_id).unwrap()
}

/// Evict the images of the oldest evictable agent point.
fn evict_oldest_agent_images(guard: &MigrationWriteLock) {
    let (receipts, store, mut usage) = agent_usage(guard, unix_seconds().unwrap());
    let _cap = AgentShareCap::set(100, usage.agent.undo_bytes - 1);
    receipts
        .fit_agent_share(guard.tree_io(), &store, &mut usage, 0, None)
        .unwrap();
}

#[test]
fn restore_point_state_retained_evicted_gone() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let writes = [("mcp:cred-a", "a1"), ("mcp:cred-a", "a2")];
    let undo = agent_flips(&fixture, &guard, (&fixture.before, &fixture.after), &writes);
    assert_eq!(
        point_state(&guard, "mcp:cred-a", "a1"),
        RestorePointState::Retained
    );
    evict_oldest_agent_images(&guard);
    assert!(!undo[0].exists() && undo[1].exists());
    assert_eq!(
        point_state(&guard, "mcp:cred-a", "a1"),
        RestorePointState::Evicted
    );
    assert_eq!(
        point_state(&guard, "mcp:cred-a", "a2"),
        RestorePointState::Retained
    );
    assert_eq!(
        point_state(&guard, "mcp:cred-a", "a3"),
        RestorePointState::Gone
    );
    assert_eq!(
        point_state(&guard, "mcp:cred-b", "a2"),
        RestorePointState::Gone
    );

    let created = lookup_receipt(&guard, "mcp:cred-a", "a2")
        .unwrap()
        .unwrap()
        .created_unix_seconds;
    agent_usage(&guard, created + AGENT_RETENTION_SECONDS + 60);
    for request_id in ["a1", "a2"] {
        assert_eq!(
            point_state(&guard, "mcp:cred-a", request_id),
            RestorePointState::Gone
        );
    }
}

#[test]
fn undo_images_returns_changed_members_of_thinned_point() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let edited = replace_member(&fixture.before, "include.toml", EDITED_INCLUDE.as_bytes());
    let writes = [("mcp:cred-a", "a1"), ("mcp:cred-a", "a2")];
    let undo = agent_flips(&fixture, &guard, (&fixture.before, &edited), &writes);
    assert_eq!(blob_names(&undo[0]).len(), 2);
    let images = undo_images(&guard, &test_receipts(&guard), "mcp:cred-a", "a1")
        .unwrap()
        .unwrap();
    assert_eq!(
        images.receipt,
        lookup_receipt(&guard, "mcp:cred-a", "a1").unwrap().unwrap()
    );
    assert_eq!(
        images.members,
        [UndoImage {
            path: "include.toml".into(),
            role: MemberRole::Include,
            operation: MemberOperation::Replace,
            before: Some(b"# original include\n".to_vec()),
            after: Some(EDITED_INCLUDE.as_bytes().to_vec()),
        }]
    );
    assert!(
        undo_images(&guard, &test_receipts(&guard), "mcp:cred-a", "a3")
            .unwrap()
            .is_none()
    );

    evict_oldest_agent_images(&guard);
    assert!(!undo[0].exists() && undo[1].exists());
    assert!(
        undo_images(&guard, &test_receipts(&guard), "mcp:cred-a", "a1")
            .unwrap()
            .is_none()
    );
}

#[test]
fn share_diagnostic_reports_restore_depth() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let empty = agent_share_diagnostic(&guard, &test_receipts(&guard)).unwrap();
    assert_eq!(
        empty,
        AgentShareDiagnostic {
            receipts: 0,
            max_receipts: AGENT_MAX_RECEIPTS,
            undo_bytes: 0,
            max_undo_bytes: AGENT_MAX_UNDO_BYTES,
            restore_depth: 0,
            unsettled: 0,
        }
    );

    let writes = [
        ("mcp:cred-a", "a1"),
        ("mcp:cred-a", "a2"),
        ("mcp:cred-b", "b1"),
        ("mcp:cred-a", "a3"),
    ];
    let undo = agent_flips(&fixture, &guard, (&fixture.before, &fixture.after), &writes);
    assert!(matches!(
        rollback(&guard, "mcp:cred-a", "a3").unwrap(),
        RollbackOutcome::Restored(_)
    ));
    evict_oldest_agent_images(&guard);
    assert!(!undo[0].exists() && undo[1].exists());
    let tree = guard.tree_io();
    let receipts = test_receipts(&guard);
    let key = request_key("mcp:cred-b", "b1");
    let mut record = receipts.read(&key, tree).unwrap().unwrap();
    record.receipt.audit_pending = true;
    receipts.write_record(&key, &record).unwrap();
    let operator = TransactionRequest {
        expected_revision: fixture.after.revision(),
        ..fixture.request()
    };
    apply(
        &guard,
        &operator,
        &fixture.after,
        &fixture.before,
        || Ok(()),
    )
    .unwrap();

    let (_, _, usage) = agent_usage(&guard, unix_seconds().unwrap());
    let diagnostic = agent_share_diagnostic(&guard, &receipts).unwrap();
    assert_eq!(
        diagnostic,
        AgentShareDiagnostic {
            receipts: 4,
            undo_bytes: usage.agent.undo_bytes,
            restore_depth: 2,
            unsettled: 1,
            ..empty
        }
    );
    let _cap = AgentShareCap::set(7, 9);
    let capped = agent_share_diagnostic(&guard, &receipts).unwrap();
    assert_eq!((capped.max_receipts, capped.max_undo_bytes), (7, 9));
}

/// The synthetic tree the agent share measurement writes to.
struct MeasuredTree {
    device_names: Vec<String>,
    profile_ttls: Vec<u32>,
    pack: String,
}

impl MeasuredTree {
    fn master(&self) -> String {
        let mut text = String::from(
            "schema_version = 4\nincludes = [\"devices.toml\"]\n\n[upstream]\nservers = [\"192.0.2.1:53\"]\n",
        );
        for (index, ttl) in self.profile_ttls.iter().enumerate() {
            text.push_str(&format!(
                "\n[profiles.p{index}]\ndisplay_name = \"Profile {index}\"\nblock_response = \"zero\"\nblocked_ttl_secs = {ttl}\n"
            ));
        }
        for id in ["agent", "small-a", "small-b"] {
            text.push_str(&format!("\n[[custom_lists]]\nid = \"{id}\"\n"));
        }
        text
    }

    fn devices(&self) -> String {
        let mut text = String::new();
        for (index, name) in self.device_names.iter().enumerate() {
            text.push_str(&format!(
                "[[devices]]\nid = \"dev-{index:02}\"\ndisplay_name = \"{name}\"\nip = \"198.51.100.{}\"\nmac = \"02:00:00:00:00:{index:02x}\"\nprofile = \"p{}\"\ndevice_type = \"Laptop\"\n\n",
                index + 10,
                index % self.profile_ttls.len(),
            ));
        }
        text
    }

    fn inventory(&self, small: &str) -> PolicyRevisionInventory {
        let (master, devices) = (self.master(), self.devices());
        inventory(&[
            (PolicyMemberKind::Master, "config.toml", &master),
            (PolicyMemberKind::Include, "devices.toml", &devices),
            (PolicyMemberKind::Pack, "packs/agent.txt", &self.pack),
            (PolicyMemberKind::Pack, "packs/small-a.txt", small),
            (PolicyMemberKind::Pack, "packs/small-b.txt", small),
        ])
    }
}

/// Measures the undo data of agent-shaped writes against the agent share.
/// Run with `cargo test --lib -- --ignored --nocapture agent_share_measurement`.
#[test]
#[ignore = "measurement, prints the undo sizes of 200 agent writes"]
fn agent_share_measurement() {
    const WRITES: usize = 200;
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("packs")).unwrap();
    let mut pack = String::new();
    for index in 0.. {
        if pack.len() >= 1_045_000 {
            break;
        }
        pack.push_str(&format!("h{index:06}.blocked.example\n"));
    }
    let small = (0..200)
        .map(|index| format!("s{index:04}.small.example\n"))
        .collect::<String>();
    let pack_start = pack.len();
    let mut tree = MeasuredTree {
        device_names: (0..40).map(|index| format!("Device {index:02}")).collect(),
        profile_ttls: vec![60; 8],
        pack,
    };
    let mut current = tree.inventory(&small);
    for member in current.members() {
        let path = root.path().join(member.path());
        fs::write(&path, member_bytes(member).unwrap()).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o640)).unwrap();
    }
    let guard =
        super::super::write_lock::acquire_for_migration(&root.path().join("config.toml")).unwrap();
    let actor = "mcp:cred-measure";
    let mut written = Vec::new();
    for index in 0..WRITES {
        let kind = match index % 3 {
            0 => {
                let device = index % tree.device_names.len();
                tree.device_names[device] = format!("Renamed device {index:03}");
                "device rename"
            }
            1 => {
                let profile = index % tree.profile_ttls.len();
                tree.profile_ttls[profile] += 1;
                "profile edit"
            }
            _ => {
                tree.pack.push_str(&format!("a{index:05}.added.example\n"));
                "rule add"
            }
        };
        let next = tree.inventory(&small);
        let request = TransactionRequest {
            request_id: format!("measure-{index:03}"),
            actor: actor.into(),
            origin: "mcp".into(),
            operation: "agent_apply".into(),
            payload: kind.as_bytes().to_vec(),
            expected_revision: current.revision(),
            source_schema: 4,
            target_schema: 4,
        };
        let receipt = agent_apply(
            &guard,
            &request,
            PolicyRevisionTransition::new(&current, &next),
        )
        .unwrap();
        assert_eq!(receipt.persistence, Persistence::Committed);
        written.push((kind, request_key(actor, &request.request_id)));
        current = next;
    }

    let du = |path: &Path| -> u64 {
        let output = std::process::Command::new("du")
            .arg("-sb")
            .arg(path)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    let mut sizes = Vec::new();
    let mut by_kind: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    for (kind, key) in &written {
        let bytes = du(&undo_path(guard.tree_io(), key));
        sizes.push(bytes);
        by_kind.entry(kind).or_default().push(bytes);
    }
    let summary = |values: &mut Vec<u64>| {
        values.sort_unstable();
        let p95 = values[(values.len() * 95).div_ceil(100) - 1];
        let mean = values.iter().sum::<u64>() / values.len() as u64;
        (
            values[0],
            values[values.len() / 2],
            mean,
            p95,
            values[values.len() - 1],
        )
    };
    let (min, median, mean, p95, max) = summary(&mut sizes);
    let needed = 30 * 24 * p95;
    let (_, _, usage) = agent_usage(&guard, unix_seconds().unwrap());
    let store = undo_path(guard.tree_io(), &written[0].1);
    let store = store.parent().unwrap();
    println!("agent share measurement: {WRITES} agent writes, actor {actor}, origin mcp");
    println!(
        "tree: config.toml {} B, devices.toml {} B (40 devices), packs/agent.txt {} B at start, 2 packs of {} B",
        tree.master().len(),
        tree.devices().len(),
        pack_start,
        small.len()
    );
    println!(
        "undo dir du -sb: min {min} B, median {median} B, mean {mean} B, p95 {p95} B, max {max} B"
    );
    for (kind, values) in &mut by_kind {
        let (min, median, mean, p95, max) = summary(values);
        println!(
            "  {kind}: {} writes, min {min} B, median {median} B, mean {mean} B, p95 {p95} B, max {max} B",
            values.len()
        );
    }
    println!(
        "agent share after the run: {} receipts, {} B undo data (file bytes); undo store du -sb {} B",
        usage.agent.receipts,
        usage.agent.undo_bytes,
        du(store)
    );
    println!(
        "needed = 30 x 24 x p95 = {needed} B ({:.1} MiB); AGENT_MAX_UNDO_BYTES {} B (512 MiB): {}",
        needed as f64 / (1024.0 * 1024.0),
        AGENT_MAX_UNDO_BYTES,
        if needed <= AGENT_MAX_UNDO_BYTES {
            "fits"
        } else {
            "does not fit"
        }
    );
    println!(
        "receipts: 30 x 24 = 720 a day, {} in 7 days; AGENT_MAX_RECEIPTS {}: {}",
        30 * 24 * 7,
        AGENT_MAX_RECEIPTS,
        if 30 * 24 * 7 <= AGENT_MAX_RECEIPTS {
            "fits"
        } else {
            "does not fit 7 days"
        }
    );
}

#[test]
fn journal_receipts_map_retained_evicted_and_gone_points() {
    use crate::config::audit::AuditWriter;
    use crate::config::journal::{
        append_journal_intent, read_journal, JournalIntent, JournalOutcome, JournalQuery,
        JournalRestore,
    };
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let writes = [
        ("mcp:cred-a", "evicted"),
        ("mcp:cred-a", "gone"),
        ("mcp:cred-a", "retained"),
    ];
    agent_flips(&fixture, &guard, (&fixture.before, &fixture.after), &writes);
    evict_oldest_agent_images(&guard);
    // Past its retention but not yet removed by an admission.
    let receipts = test_receipts(&guard);
    let key = request_key("mcp:cred-a", "gone");
    let mut record = receipts.read(&key, guard.tree_io()).unwrap().unwrap();
    record.receipt.created_unix_seconds -= 2 * MIN_RETENTION_SECONDS;
    record.retain_until = record.receipt.created_unix_seconds + MIN_RETENTION_SECONDS;
    receipts.write_record(&key, &record).unwrap();
    assert_eq!(
        point_state(&guard, "mcp:cred-a", "gone"),
        RestorePointState::Gone
    );

    let listed = journal_receipts(&guard, &receipts).unwrap();
    let mut images: Vec<(&str, bool)> = listed
        .iter()
        .map(|live| (live.receipt.request_id.as_str(), live.images_retained))
        .collect();
    images.sort_unstable();
    assert_eq!(images, [("evicted", false), ("retained", true)]);
    drop(guard);

    let now = unix_seconds().unwrap();
    let audit = fixture.root.path().join("audit/audit.log");
    let writer = AuditWriter::open(audit.clone()).unwrap();
    for (created, (actor, request_id)) in (now - 10..).zip(writes) {
        let intent = JournalIntent {
            actor: actor.into(),
            request_id: request_id.into(),
            credential_id: Some("cred-a".into()),
            tier: 1,
            approved_by: None,
            level: None,
            created_unix_seconds: created,
            operations: vec![format!("device.rename {request_id}")],
            inverse: Vec::new(),
            payload_hash: listed[0].receipt.payload_hash.clone(),
        };
        append_journal_intent(&writer, &intent).unwrap();
    }
    let query = JournalQuery {
        before: None,
        now_unix_seconds: now,
    };
    let page = read_journal(&audit, &listed, &query).unwrap();
    let states: Vec<(&str, &JournalOutcome, &JournalRestore)> = page
        .entries
        .iter()
        .map(|entry| (entry.request_id.as_str(), &entry.outcome, &entry.restore))
        .collect();
    let not_restorable = |reason: &str| JournalRestore::NotRestorable {
        reason: reason.into(),
    };
    let applied = &JournalOutcome::Applied;
    assert_eq!(
        states,
        [
            ("retained", applied, &JournalRestore::Restorable),
            (
                "gone",
                &JournalOutcome::OutcomeUnknown,
                &not_restorable("outcome unknown")
            ),
            ("evicted", applied, &not_restorable("restore point evicted")),
        ]
    );
}

#[test]
fn journal_receipts_list_past_a_damaged_undo_journal_and_a_pending_receipt() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let writes = [
        ("mcp:cred-a", "damaged"),
        ("mcp:cred-a", "good"),
        ("mcp:cred-a", "pending"),
    ];
    let undo = agent_flips(&fixture, &guard, (&fixture.before, &fixture.after), &writes);
    fs::write(undo[0].join("journal.json"), b"{").unwrap();
    // A prepared receipt with no transaction intent.
    fs::remove_dir_all(&undo[2]).unwrap();
    let receipts = test_receipts(&guard);
    let key = request_key("mcp:cred-a", "pending");
    let mut record = receipts.read(&key, guard.tree_io()).unwrap().unwrap();
    record.receipt.persistence = Persistence::Prepared;
    receipts.write_record(&key, &record).unwrap();
    // A lookup of either key still refuses.
    for request_id in ["damaged", "pending"] {
        assert!(
            lookup_receipt_after_recovery(&guard, &receipts, "mcp:cred-a", request_id).is_err()
        );
    }

    let listed = journal_receipts(&guard, &receipts).unwrap();
    let mut states: Vec<(&str, Persistence, bool)> = listed
        .iter()
        .map(|live| {
            let receipt = &live.receipt;
            (
                receipt.request_id.as_str(),
                receipt.persistence,
                live.images_retained,
            )
        })
        .collect();
    states.sort_unstable_by_key(|state| state.0);
    assert_eq!(
        states,
        [
            ("damaged", Persistence::Committed, true),
            ("good", Persistence::Committed, true),
            ("pending", Persistence::Prepared, false),
        ]
    );
}

#[test]
fn non_utf8_receipt_member_is_skipped_but_relocate_refuses() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let tree = guard.tree_io();
    let receipts = test_receipts(&guard);
    let committed = fixture.prepare(&guard).commit().unwrap();
    let stray = tree
        .identity
        .root
        .join("node-data")
        .join(RECEIPT_DIR)
        .join(master_namespace(guard.canonical_master()))
        .join(OsStr::from_bytes(b"\xff.json"));
    fs::write(&stray, b"{").unwrap();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let undo = open_store(tree, &owner, false).unwrap().unwrap();

    let skipped = receipts
        .admit(
            tree,
            &undo,
            unix_seconds().unwrap(),
            ActorClass::Operator,
            3,
        )
        .unwrap()
        .skipped;
    assert_eq!(skipped, vec![stray.clone()]);
    assert_eq!(
        super::recover_active(&guard, &receipts).unwrap(),
        RecoveryOutcome::Absent
    );
    assert_eq!(
        lookup_receipt(&guard, "operator-1", "request-1").unwrap(),
        Some(committed.clone())
    );
    assert_eq!(
        super::lookup_operation_receipt(&guard, &receipts, "operator-1", &committed.transaction_id)
            .unwrap(),
        Some(committed)
    );
    let data = File::open(tree.identity.root.join("node-data")).unwrap();
    let refused = relocate_receipts_settled(&guard, &data).unwrap_err();
    assert!(
        format!("{refused:#}").contains("non-UTF8 transaction artifact"),
        "{refused:#}"
    );
    assert!(stray.exists());
}

#[test]
fn non_utf8_undo_entry_does_not_refuse_a_write() {
    let fixture = Fixture::new();
    let guard = fixture.guard();
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root).unwrap();
    let store = open_store(tree, &owner, true).unwrap().unwrap();
    let namespace = fs::canonicalize(
        fixture
            .root
            .path()
            .join(STORE_DIR_NAME)
            .join(master_namespace(guard.canonical_master())),
    )
    .unwrap();
    let entry = namespace.join(OsStr::from_bytes(b"\xff"));
    fs::create_dir(&entry).unwrap();

    let usage = test_receipts(&guard)
        .admit(
            tree,
            &store,
            unix_seconds().unwrap(),
            ActorClass::Operator,
            1,
        )
        .unwrap();
    assert_eq!(usage.skipped, vec![namespace.join("\u{FFFD}")]);
    assert_eq!(usage.operator, ShareUsage::default());
    assert_eq!(
        fixture.prepare(&guard).commit().unwrap().persistence,
        Persistence::Committed
    );
    assert!(entry.exists());
}

#[test]
fn a_packs_directory_swapped_after_prepare_is_not_written_through() {
    let fixture = Fixture::new();
    let outside = tempfile::tempdir().unwrap();
    let external = outside.path().join("kept.txt");
    fs::write(&external, b"external\n").unwrap();
    let guard = fixture.guard();
    let transaction = fixture.prepare(&guard);
    let packs = fixture.root.path().join("packs");
    fs::rename(&packs, fixture.root.path().join("parked")).unwrap();
    symlink(outside.path(), &packs).unwrap();

    let receipt = transaction.commit().unwrap();
    assert_eq!(receipt.persistence, Persistence::DurabilityUncertain);
    let failure = receipt.failure.unwrap();
    assert!(failure.contains("parent is a symlink"), "{failure}");
    assert_eq!(fs::read(&external).unwrap(), b"external\n");
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1);
}

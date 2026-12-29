use super::*;

fn identity() -> ArtifactIdentity {
    ArtifactIdentity {
        primary_lineage: "a".repeat(64),
        policy_epoch: 1,
        artifact_hash: "b".repeat(64),
        config_revision: "c".repeat(64),
        operator_policy_hash: "d".repeat(64),
    }
}

fn source(bytes: &[u8]) -> CorpusSource {
    CorpusSource {
        source: SourceIdentity {
            representative: "https://lists.example.test/rules".into(),
            fetch_url: "https://lists.example.test/rules".into(),
            canonical_url: "https://lists.example.test/rules".into(),
            aliases: vec![],
            ids: vec![],
            max_entries: 100,
            update_interval_secs: 60,
            format: "Domains".into(),
            trust: "RemoteUnsigned".into(),
        },
        body: ObjectRef::of(bytes),
        fetched_at: 1_800_000_000,
    }
}

fn put(store: &CorpusStore, bytes: &[u8]) {
    let mut stage = store.stage(&ObjectRef::of(bytes)).unwrap();
    for chunk in bytes.chunks(3) {
        stage.write_chunk(chunk).unwrap();
    }
    stage.finish(store).unwrap();
}

#[test]
fn corrupt_truncated_and_oversize_objects_never_become_owned() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    let expected = ObjectRef::of(b"blocked.example\n");
    let mut stage = store.stage(&expected).unwrap();
    stage.write_chunk(b"truncated").unwrap();
    assert!(stage.finish(&store).is_err());
    assert!(!store.has_object(&expected));
    let mut stage = store.stage(&expected).unwrap();
    assert!(stage
        .write_chunk(b"too many bytes for the reservation")
        .is_err());
    drop(stage);
    let mut stage = store.stage(&expected).unwrap();
    stage.write_chunk(b"another.example\n").unwrap();
    assert!(stage.finish(&store).is_err());
    assert_eq!(
        std::fs::read_dir(store.root.join("objects"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn candidate_missing_body_keeps_persisted_and_active_pair_across_reopen() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let store = CorpusStore::open(&master).unwrap();
    let bytes = b"old.example\n";
    put(&store, bytes);
    let old = CorpusManifest::new(identity(), vec![source(bytes)], vec![]).unwrap();
    store.install_manifest(&old).unwrap();
    store.mark_active(&old.generation, &old.artifact).unwrap();
    let candidate =
        CorpusManifest::new(identity(), vec![source(b"new.example\n")], vec![]).unwrap();
    store.record_desired(&candidate).unwrap();
    assert!(store.install_manifest(&candidate).is_err());
    let reopened = CorpusStore::open(&master).unwrap();
    assert!(reopened.manifest(&candidate.generation).is_err());
    assert_eq!(
        reopened
            .manifest_metadata(&candidate.generation)
            .unwrap()
            .artifact,
        candidate.artifact
    );
    assert!(reopened.verify_manifest_objects(&candidate).is_err());
    assert_eq!(
        reopened.pair_state().unwrap().persisted,
        Some(old.generation.clone())
    );
    assert_eq!(reopened.pair_state().unwrap().active, Some(old.generation));
    assert_eq!(
        reopened.pair_state().unwrap().desired,
        Some(candidate.generation)
    );
}

#[test]
fn desired_metadata_refuses_substitution_and_does_not_mask_corrupt_installed_manifest() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    let candidate = CorpusManifest::new(identity(), vec![], vec![]).unwrap();
    store.record_desired(&candidate).unwrap();
    let substitute = "e".repeat(64);
    std::fs::copy(
        store.root.join("candidates").join(&candidate.generation),
        store.root.join("candidates").join(&substitute),
    )
    .unwrap();
    assert!(store.manifest_metadata(&substitute).is_err());
    assert!(store.manifest_metadata("../pair.json").is_err());
    std::fs::write(
        store.root.join("manifests").join(&candidate.generation),
        b"invalid manifest",
    )
    .unwrap();
    assert!(store.manifest_metadata(&candidate.generation).is_err());
}

#[test]
fn list_only_change_requires_separate_runtime_activation_and_reuses_objects() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    let bytes = b"blocked.example\n";
    put(&store, bytes);
    let first = CorpusManifest::new(identity(), vec![source(bytes)], vec![]).unwrap();
    store.install_manifest(&first).unwrap();
    store
        .mark_active(&first.generation, &first.artifact)
        .unwrap();
    let mut refreshed = source(bytes);
    refreshed.fetched_at += 60;
    let second = CorpusManifest::new(identity(), vec![refreshed], vec![]).unwrap();
    assert_ne!(first.generation, second.generation);
    store.install_manifest(&second).unwrap();
    assert_eq!(store.pair_state().unwrap().active, Some(first.generation));
    assert_eq!(
        std::fs::read_dir(store.root.join("objects"))
            .unwrap()
            .count(),
        1
    );
    store
        .mark_active(&second.generation, &second.artifact)
        .unwrap();
    assert_eq!(store.pair_state().unwrap().active, Some(second.generation));
}

#[test]
fn intentional_empty_removes_inventory_and_gc_requires_released_ownership() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    put(&store, b"old.example\n");
    let old = CorpusManifest::new(identity(), vec![source(b"old.example\n")], vec![]).unwrap();
    store.install_manifest(&old).unwrap();
    store.mark_active(&old.generation, &old.artifact).unwrap();
    let empty = CorpusManifest::new(identity(), vec![], vec![]).unwrap();
    store.install_manifest(&empty).unwrap();
    assert_eq!(store.collect_unreferenced().unwrap(), 0);
    assert!(store.has_object(&old.sources[0].body));
    store
        .mark_active(&empty.generation, &empty.artifact)
        .unwrap();
    put(&store, b"unselected.example\n");
    assert_eq!(store.collect_unreferenced().unwrap(), 2);
    assert!(!store.has_object(&old.sources[0].body));
    assert!(store
        .manifest_for_artifact(&empty.artifact.artifact_hash)
        .unwrap()
        .sources
        .is_empty());
}

#[test]
fn manifest_tamper_policy_binding_auxiliary_and_quotas_fail_closed() {
    let mut manifest = CorpusManifest::new(identity(), vec![source(b"x")], vec![]).unwrap();
    manifest.artifact.policy_epoch += 1;
    assert!(manifest.validate().is_err());
    let mut oversized = source(b"x");
    oversized.body.bytes = MAX_OBJECT_BYTES + 1;
    assert!(CorpusManifest::new(identity(), vec![oversized], vec![]).is_err());
    let manifest = CorpusManifest::new(identity(), vec![], vec![]).unwrap();
    assert!(manifest
        .verify_auxiliary(&["https://lists.example.test/ip".into()])
        .is_err());
    assert!(CorpusManifest::new(identity(), vec![source(b"x"), source(b"x")], vec![]).is_err());
}

#[cfg(unix)]
#[test]
fn object_symlink_and_path_escape_are_rejected() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    let object = ObjectRef::of(b"body");
    let outside = root.path().join("outside");
    std::fs::write(&outside, b"body").unwrap();
    std::os::unix::fs::symlink(&outside, store.object_path(&object.sha256).unwrap()).unwrap();
    assert!(store.verified_object(&object).is_err());
    assert!(store.open_object("../../outside").is_err());
}

#[test]
fn prepared_list_only_candidate_does_not_replace_recovered_committed_pair() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let store = CorpusStore::open(&master).unwrap();
    put(&store, b"old.example\n");
    let old = CorpusManifest::new(identity(), vec![source(b"old.example\n")], vec![]).unwrap();
    store.install_manifest(&old).unwrap();
    store.mark_active(&old.generation, &old.artifact).unwrap();
    let candidate =
        CorpusManifest::new(identity(), vec![source(b"candidate.example\n")], vec![]).unwrap();
    store.record_desired(&candidate).unwrap();
    put(&store, b"candidate.example\n");
    store.prepare_manifest(&candidate).unwrap();
    assert_eq!(
        store.pair_state().unwrap().persisted,
        Some(old.generation.clone())
    );
    let recovered = CorpusStore::open(&master)
        .unwrap()
        .recover_committed_pair(&identity())
        .unwrap();
    assert_eq!(recovered, old);
    assert_eq!(
        store
            .manifest_for_artifact(&identity().artifact_hash)
            .unwrap(),
        old
    );
    assert_eq!(
        store.pair_state().unwrap().desired,
        Some(candidate.generation)
    );
}

#[test]
fn a_prepared_generation_leaves_the_pointer_on_the_committed_pair_until_the_install() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    put(&store, b"old.example\n");
    let old = CorpusManifest::new(identity(), vec![source(b"old.example\n")], vec![]).unwrap();
    store.install_manifest(&old).unwrap();
    store.mark_active(&old.generation, &old.artifact).unwrap();
    put(&store, b"next.example\n");
    let next = CorpusManifest::new(identity(), vec![source(b"next.example\n")], vec![]).unwrap();

    store.prepare_manifest(&next).unwrap();
    let hash = identity().artifact_hash;
    assert_eq!(store.manifest_for_artifact(&hash).unwrap(), old);

    store.install_manifest(&next).unwrap();
    assert_eq!(store.manifest_for_artifact(&hash).unwrap(), next);
}

/// Without a committed pair behind the pointer the apply path reads the
/// newest prepared generation: a first one the local config refused must
/// not hold the artifact for ever.
#[test]
fn a_prepared_generation_of_an_uncommitted_artifact_moves_the_pointer() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    let committed = CorpusManifest::new(identity(), vec![], vec![]).unwrap();
    store.install_manifest(&committed).unwrap();
    put(&store, b"first.example\n");
    put(&store, b"second.example\n");
    let mut other = identity();
    other.artifact_hash = "e".repeat(64);
    let first = CorpusManifest::new(other.clone(), vec![source(b"first.example\n")], vec![]);
    let first = first.unwrap();
    let second = CorpusManifest::new(other.clone(), vec![source(b"second.example\n")], vec![]);
    let second = second.unwrap();

    store.prepare_manifest(&first).unwrap();
    let hash = other.artifact_hash;
    assert_eq!(store.manifest_for_artifact(&hash).unwrap(), first);
    store.prepare_manifest(&second).unwrap();
    assert_eq!(store.manifest_for_artifact(&hash).unwrap(), second);
}

/// An artifact seen before: its pointer names an old generation, and the
/// committed pair belongs to another artifact.
#[test]
fn a_prepared_generation_replaces_the_pointer_of_an_old_visit() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    let first = CorpusManifest::new(identity(), vec![], vec![]).unwrap();
    store.install_manifest(&first).unwrap();
    let mut other = identity();
    other.artifact_hash = "e".repeat(64);
    let between = CorpusManifest::new(other, vec![], vec![]).unwrap();
    store.install_manifest(&between).unwrap();
    put(&store, b"again.example\n");
    let again = CorpusManifest::new(identity(), vec![source(b"again.example\n")], vec![]).unwrap();

    store.prepare_manifest(&again).unwrap();
    assert_eq!(
        store
            .manifest_for_artifact(&identity().artifact_hash)
            .unwrap(),
        again
    );
}

#[test]
fn independent_store_handles_serialize_pair_updates_without_lost_fields() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let store = CorpusStore::open(&master).unwrap();
    let old = CorpusManifest::new(identity(), vec![], vec![]).unwrap();
    store.install_manifest(&old).unwrap();
    let mut next_identity = identity();
    next_identity.policy_epoch += 1;
    let next = CorpusManifest::new(next_identity, vec![], vec![]).unwrap();
    let a = CorpusStore::open(&master).unwrap();
    let b = CorpusStore::open(&master).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    std::thread::scope(|scope| {
        let barrier_a = std::sync::Arc::clone(&barrier);
        let old_ref = &old;
        scope.spawn(move || {
            barrier_a.wait();
            a.mark_active(&old_ref.generation, &old_ref.artifact)
                .unwrap();
        });
        let next_ref = &next;
        scope.spawn(move || {
            barrier.wait();
            b.record_desired(next_ref).unwrap();
        });
    });
    let state = store.pair_state().unwrap();
    assert_eq!(state.active, Some(old.generation));
    assert_eq!(state.desired, Some(next.generation));
}

#[test]
fn list_only_refreshes_do_not_exhaust_manifest_quota() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    put(&store, b"blocked.example\n");
    for generation in 0..257 {
        let mut item = source(b"blocked.example\n");
        item.fetched_at += generation as i64;
        let manifest = CorpusManifest::new(identity(), vec![item], vec![]).unwrap();
        store.install_manifest(&manifest).unwrap();
        store
            .mark_active(&manifest.generation, &manifest.artifact)
            .unwrap();
    }
    assert_eq!(
        std::fs::read_dir(store.root.join("manifests"))
            .unwrap()
            .count(),
        1
    );
    assert_eq!(
        std::fs::read_dir(store.root.join("objects"))
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn gc_keeps_pending_transfer_objects_until_candidate_ownership_is_released() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    let pending =
        CorpusManifest::new(identity(), vec![source(b"pending.example\n")], vec![]).unwrap();
    store.record_desired(&pending).unwrap();
    put(&store, b"pending.example\n");
    assert_eq!(store.collect_unreferenced().unwrap(), 0);
    assert!(store.has_object(&pending.sources[0].body));
}

#[test]
fn read_only_open_never_creates_corpus_state() {
    let root = tempfile::tempdir().unwrap();
    assert!(CorpusStore::open_existing(&root.path().join("config.toml"))
        .unwrap()
        .is_none());
    assert!(!root.path().join(".warden-node-corpus").exists());
}

#[test]
fn orphan_parser_cache_recovery_requires_receipt_and_released_directory_lease() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let store = CorpusStore::open(&master).unwrap();
    let (workspace, lease) = store.parser_workspace().unwrap();
    assert_eq!(
        std::fs::metadata(workspace.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    std::fs::write(workspace.path().join("spill.bin"), b"parser spill").unwrap();
    let orphan = workspace.keep();
    let unowned = tempfile::Builder::new()
        .prefix("parser-")
        .tempdir_in(&store.root)
        .unwrap();
    CorpusStore::open(&master).unwrap();
    assert!(orphan.is_dir());
    drop(lease);
    CorpusStore::open(&master).unwrap();
    assert!(!orphan.exists());
    assert!(unowned.path().is_dir());
}

#[test]
fn superseded_transfer_ownership_expires_only_after_its_live_lease() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let receiver = CorpusStore::open(&master).unwrap();
    let collector = CorpusStore::open(&master).unwrap();
    let abandoned =
        CorpusManifest::new(identity(), vec![source(b"old.example\n")], vec![]).unwrap();
    let lease = receiver.record_desired(&abandoned).unwrap();
    put(&receiver, b"old.example\n");
    let current = CorpusManifest::new(identity(), vec![source(b"new.example\n")], vec![]).unwrap();
    collector.record_desired(&current).unwrap();
    assert_eq!(collector.collect_unreferenced().unwrap(), 0);
    assert!(collector.has_object(&abandoned.sources[0].body));
    drop(lease);
    assert_eq!(collector.collect_unreferenced().unwrap(), 1);
    assert!(!collector.has_object(&abandoned.sources[0].body));
    assert_eq!(
        std::fs::read_dir(collector.root.join("candidates"))
            .unwrap()
            .count(),
        1
    );
    assert_eq!(
        collector.pair_state().unwrap().desired,
        Some(current.generation)
    );
}

#[test]
fn verified_retransmission_repairs_corrupt_owned_digest_atomically() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    let bytes = b"correct.example\n";
    put(&store, bytes);
    let object = ObjectRef::of(bytes);
    std::fs::write(store.object_path(&object.sha256).unwrap(), b"corrupt").unwrap();
    assert!(!store.has_object(&object));
    put(&store, bytes);
    let mut file = store.verified_object(&object).unwrap();
    let mut actual = Vec::new();
    file.read_to_end(&mut actual).unwrap();
    assert_eq!(actual, bytes);
}

#[test]
fn primary_import_is_pinned_against_another_manager_gc_until_capture_or_drop() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let collector = CorpusStore::open(&master).unwrap();
    let incoming = CorpusStore::open(&master).unwrap();
    let bytes = b"incoming.example\n";
    let mut input = tempfile::tempfile().unwrap();
    input.write_all(bytes).unwrap();
    incoming
        .import_file(&ObjectRef::of(bytes), &mut input)
        .unwrap();
    assert_eq!(collector.collect_unreferenced().unwrap(), 0);
    drop(incoming);
    assert_eq!(collector.collect_unreferenced().unwrap(), 1);
}

#[test]
fn authoritative_policy_retirement_preserves_runtime_and_pending_ownership() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    let old = CorpusManifest::new(identity(), vec![], vec![]).unwrap();
    store.install_manifest(&old).unwrap();
    store.mark_active(&old.generation, &old.artifact).unwrap();
    let mut next_identity = identity();
    next_identity.artifact_hash = "e".repeat(64);
    next_identity.policy_epoch += 1;
    let next = CorpusManifest::new(next_identity, vec![], vec![]).unwrap();
    store.install_manifest(&next).unwrap();
    let retained = BTreeSet::from([next.artifact.artifact_hash.clone()]);
    store.retain_policy_artifacts(&retained).unwrap();
    assert!(store
        .manifest_for_artifact(&old.artifact.artifact_hash)
        .is_ok());
    store.mark_active(&next.generation, &next.artifact).unwrap();
    store.retain_policy_artifacts(&retained).unwrap();
    assert!(store
        .manifest_for_artifact(&old.artifact.artifact_hash)
        .is_err());
    assert!(store
        .manifest_for_artifact(&next.artifact.artifact_hash)
        .is_ok());
}

#[test]
fn etc_master_without_legacy_corpus_uses_the_var_lib_state_dir() {
    assert_eq!(
        choose_corpus_root(Path::new("/etc/purge-warden"), false),
        Path::new("/var/lib/purge-warden/.warden-node-corpus")
    );
}

#[test]
fn etc_master_keeps_an_existing_legacy_corpus() {
    assert_eq!(
        choose_corpus_root(Path::new("/etc/purge-warden"), true),
        Path::new("/etc/purge-warden/.warden-node-corpus")
    );
}

#[test]
fn var_lib_and_self_contained_masters_keep_the_corpus_beside_the_config() {
    for master_dir in ["/var/lib/purge-warden", "/tmp/warden", ""] {
        for legacy_exists in [false, true] {
            assert_eq!(
                choose_corpus_root(Path::new(master_dir), legacy_exists),
                Path::new(master_dir).join(".warden-node-corpus")
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn a_symlinked_master_dir_shares_the_corpus_of_its_target() {
    let root = tempfile::tempdir().unwrap();
    let real = root.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let alias = root.path().join("alias");
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    assert_eq!(
        corpus_root(&alias.join("config.toml")).unwrap(),
        corpus_root(&real.join("config.toml")).unwrap()
    );
}

#[test]
fn relocate_fence_refuses_a_corpus_open() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let active = root.path().join(crate::config::relocate_receipt::ACTIVE);
    std::fs::write(&active, b"").unwrap();
    let error = CorpusStore::open(&master).err().unwrap().to_string();
    assert!(error.contains("RelocateInProgress"), "{error}");
    assert!(!root.path().join(CORPUS_DIR).exists());
    std::fs::remove_file(&active).unwrap();
    drop(CorpusStore::open(&master).unwrap());
}

#[test]
fn cache_ownership_receipts_bind_the_inode_not_the_device() {
    use std::os::unix::fs::MetadataExt;
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let store = CorpusStore::open(&master).unwrap();
    let record = |directory: &Path, device: u64, inode: u64| {
        let meta = std::fs::metadata(directory).unwrap();
        let name = directory.file_name().unwrap().to_str().unwrap();
        std::fs::write(
            store.root.join(format!("cache-owner-{name}")),
            serde_json::to_vec(&(meta.dev() + device, meta.ino() + inode)).unwrap(),
        )
        .unwrap();
    };
    let (primary, lease) = store.parser_workspace().unwrap();
    let primary = primary.keep();
    drop(lease);
    record(&primary, 1, 0);
    store.set_primary_cache_dir(&primary).unwrap();
    drop(store.lease_primary_cache().unwrap().unwrap());
    record(&primary, 0, 1);
    let error = store.set_primary_cache_dir(&primary).unwrap_err();
    assert!(
        error.to_string().contains("CorpusCacheOwnershipChanged"),
        "{error:#}"
    );
    record(&primary, 1, 0);

    let (retired, lease) = store.parser_workspace().unwrap();
    let retired = retired.keep();
    drop(lease);
    record(&retired, 0, 1);
    let error = store.collect_retired_caches().unwrap_err();
    assert!(
        error.to_string().contains("CorpusCacheOwnershipChanged"),
        "{error:#}"
    );
    // The open only logs the refusal; the cache stays.
    CorpusStore::open(&master).unwrap();
    assert!(retired.is_dir());
    record(&retired, 1, 0);
    CorpusStore::open(&master).unwrap();
    assert!(!retired.exists());
    assert!(primary.is_dir());
}

/// A cache the store created, then left unleased and unselected.
fn unleased_cache(store: &CorpusStore) -> PathBuf {
    let (cache, lease) = store.parser_workspace().unwrap();
    drop(lease);
    cache.keep()
}

/// Three unleased caches, with unknown cache owners created before and after
/// them. A cleanup that stops at the first bad entry keeps a cache unless the
/// directory lists every receipt before every stray: never in creation order
/// or its reverse, 1 in 35 for a random order.
fn caches_among_strays(store: &CorpusStore) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let stray = |name: &str| {
        let path = store.root.join(format!("cache-owner-stray-{name}"));
        std::fs::write(&path, b"").unwrap();
        path
    };
    let first = stray("a");
    // Held leases keep each cache from the cleanup of the next workspace.
    let leased: Vec<_> = (0..3).map(|_| store.parser_workspace().unwrap()).collect();
    let strays = vec![first, stray("b"), stray("c"), stray("d")];
    let caches = leased
        .into_iter()
        .map(|(cache, _lease)| cache.keep())
        .collect();
    (caches, strays)
}

#[test]
fn open_survives_an_unknown_cache_owner_and_retires_the_rest() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let store = CorpusStore::open(&master).unwrap();
    let (caches, strays) = caches_among_strays(&store);
    CorpusStore::open(&master).unwrap();
    assert!(strays.iter().all(|stray| stray.is_file()));
    assert!(caches.iter().all(|cache| !cache.exists()), "{caches:?}");
}

#[test]
fn parser_workspace_survives_an_unknown_cache_owner() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    let (caches, _) = caches_among_strays(&store);
    let (workspace, _lease) = store.parser_workspace().unwrap();
    assert!(workspace.path().is_dir());
    assert!(caches.iter().all(|cache| !cache.exists()), "{caches:?}");
}

#[test]
fn open_with_a_corrupt_primary_cache_record_retires_nothing() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let store = CorpusStore::open(&master).unwrap();
    let retired = unleased_cache(&store);
    std::fs::write(store.root.join("primary-cache.json"), b"not json").unwrap();
    CorpusStore::open(&master).unwrap();
    assert!(retired.is_dir());
}

#[test]
fn a_primary_cache_record_naming_a_missing_directory_counts_as_none() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let store = CorpusStore::open(&master).unwrap();
    let primary = unleased_cache(&store);
    store.set_primary_cache_dir(&primary).unwrap();
    std::fs::remove_dir_all(&primary).unwrap();
    assert_eq!(store.primary_cache_dir().unwrap(), None);
    CorpusStore::open(&master).unwrap();
    let next = unleased_cache(&store);
    store.set_primary_cache_dir(&next).unwrap();
    assert_eq!(store.primary_cache_dir().unwrap(), Some(next));
}

#[test]
fn a_publication_repairs_an_unusable_primary_cache_record() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let store = CorpusStore::open(&master).unwrap();
    std::fs::write(store.primary_cache_record(), b"not json").unwrap();
    let kept = unleased_cache(&store);
    let next = unleased_cache(&store);
    assert!(store.primary_cache_dir().is_err());
    assert!(store.lease_primary_cache().is_err());
    CorpusStore::open(&master).unwrap();
    assert!(kept.is_dir(), "an unusable record retires nothing");
    store.set_primary_cache_dir(&next).unwrap();
    assert_eq!(store.primary_cache_dir().unwrap(), Some(next.clone()));
    assert!(next.is_dir());
    assert!(!kept.exists(), "a good record lets retirement run");
}

#[tokio::test]
async fn acquire_auxiliary_honours_client_timeouts() {
    // Accepts the connection (kernel backlog) and never answers the TLS hello.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(500))
        .resolve("silent.example.test", silent.local_addr().unwrap())
        .build()
        .unwrap();
    let root = tempfile::tempdir().unwrap();
    let store = std::sync::Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        acquire_auxiliary(store, &client, "https://silent.example.test/ips", 1 << 20),
    )
    .await
    .expect("a per-request timeout replaced the client's limit");
    assert!(result.is_err());
}

#[test]
fn cached_preparation_only_publishes_a_complete_verified_generation() {
    let dir = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&dir.path().join("config.toml")).unwrap();
    let bytes = b"old.example\n";
    put(&store, bytes);
    let active = CorpusManifest::new(identity(), vec![source(bytes)], vec![]).unwrap();
    store.install_manifest(&active).unwrap();
    store
        .mark_active(&active.generation, &active.artifact)
        .unwrap();

    let mut policy = identity();
    policy.artifact_hash = "e".repeat(64);
    let cached = CorpusManifest::new(policy.clone(), vec![source(bytes)], vec![]).unwrap();
    let _lease = store.record_desired(&cached).unwrap();
    assert!(store.prepare_cached(&cached).unwrap().is_empty());
    assert_eq!(
        store.manifest_for_artifact(&policy.artifact_hash).unwrap(),
        cached
    );
    let pair = store.pair_state().unwrap();
    assert_eq!(pair.active.as_ref(), Some(&active.generation));
    assert_eq!(pair.persisted, pair.active);

    let body = b"new.example\n";
    let next = CorpusManifest::new(policy.clone(), vec![source(body)], vec![]).unwrap();
    let _next_lease = store.record_desired(&next).unwrap();
    let missing = store.prepare_cached(&next).unwrap();
    assert_eq!(missing, [ObjectRef::of(body)]);
    let path = store.object_path(&missing[0].sha256).unwrap();
    std::fs::write(&path, b"bad.example\n").unwrap();
    assert_eq!(store.prepare_cached(&next).unwrap(), missing);
    assert_eq!(
        store.manifest_for_artifact(&policy.artifact_hash).unwrap(),
        cached
    );
    put(&store, body);
    store.prepare_manifest(&next).unwrap();
    assert_eq!(
        store.manifest_for_artifact(&policy.artifact_hash).unwrap(),
        next
    );
    assert_eq!(store.pair_state().unwrap().active, Some(active.generation));
}

#[test]
fn cached_preparation_deduplicates_repairs_and_refuses_conflicting_lengths() {
    let dir = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&dir.path().join("config.toml")).unwrap();
    let cached = b"one.example\n";
    put(&store, cached);
    let absent = ObjectRef::of(b"two.example\n");
    let aux = |index, body| CorpusAuxSource {
        url: format!("https://aux.example.test/{index}"),
        body,
        fetched_at: 1_800_000_000,
    };
    let candidate = |len| {
        let mut second = absent.clone();
        second.bytes = len;
        CorpusManifest::new(
            identity(),
            vec![source(cached)],
            vec![aux(1, absent.clone()), aux(2, second)],
        )
        .unwrap()
    };
    let err = store
        .prepare_cached(&candidate(absent.bytes + 1))
        .unwrap_err();
    assert!(err.to_string().contains("CorpusConflictingObjectSize"));
    let candidate = candidate(absent.bytes);
    assert_eq!(store.prepare_cached(&candidate).unwrap(), [absent]);
    assert!(store.pair_state().unwrap().desired.is_none());
}

#[test]
fn cache_import_keeps_an_independent_verified_object_after_source_mutation() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    let bytes = vec![b'x'; 131_075];
    let expected = ObjectRef::of(&bytes);
    let mut input = tempfile::tempfile_in(root.path()).unwrap();
    input.write_all(&bytes).unwrap();
    store.import_file(&expected, &mut input).unwrap();
    input.set_len(0).unwrap();
    let mut copy = store.verified_object(&expected).unwrap();
    let mut content = Vec::new();
    copy.read_to_end(&mut content).unwrap();
    assert_eq!(content, bytes);
}

#[test]
fn cache_import_rejects_bad_length_and_digest_without_publishing() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    let expected = ObjectRef::of(b"valid");
    let mut input = tempfile::tempfile_in(root.path()).unwrap();
    for body in [b"bad".as_slice(), b"wrong", b"longer"] {
        input.set_len(0).unwrap();
        input.rewind().unwrap();
        input.write_all(body).unwrap();
        assert!(store.import_file(&expected, &mut input).is_err());
        assert!(!store.has_object(&expected));
    }
    assert_eq!(
        std::fs::read_dir(store.root.join("objects"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn streamed_object_counts_only_bytes_accepted_within_its_reservation() {
    let root = tempfile::tempdir().unwrap();
    let store = CorpusStore::open(&root.path().join("config.toml")).unwrap();
    let bytes = b"blocked.example\n";
    let mut stage = store.stage(&ObjectRef::of(bytes)).unwrap();
    let before = crate::tracking::disk_writes::NODE_OBJECTS.snapshot();
    stage.write_chunk(bytes).unwrap();
    let after = crate::tracking::disk_writes::NODE_OBJECTS.snapshot();
    assert!(after.bytes - before.bytes >= bytes.len() as u64);
    assert!(after.operations > before.operations);
    assert!(stage.write_chunk(b"x").is_err());
    stage.finish(&store).unwrap();
}

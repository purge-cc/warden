use super::*;
use crate::cluster::corpus::{source_inventory, CorpusManifest, CorpusSource, CorpusStore};
use crate::cluster::dto::ArtifactIdentity;
use crate::cluster::manifest::ObjectRef;
use std::collections::BTreeMap;

fn artifact() -> ArtifactIdentity {
    ArtifactIdentity {
        primary_lineage: "a".repeat(64),
        policy_epoch: 1,
        artifact_hash: "b".repeat(64),
        config_revision: "c".repeat(64),
        operator_policy_hash: "d".repeat(64),
    }
}

fn plan(urls: &[&str]) -> ResolvedSourcePlan {
    ResolvedSourcePlan::build_for_schema(
        &Catalog::from_entries(vec![]),
        &urls.iter().map(|url| (*url).to_owned()).collect::<Vec<_>>(),
        &[],
        &BTreeMap::new(),
        Default::default(),
        5,
    )
    .unwrap()
}

fn manifest(store: &CorpusStore, plan: &ResolvedSourcePlan, bodies: &[&[u8]]) -> CorpusManifest {
    let sources = source_inventory(plan)
        .into_iter()
        .zip(bodies)
        .map(|(source, bytes)| {
            let body = ObjectRef::of(bytes);
            let mut stage = store.stage(&body).unwrap();
            stage.write_chunk(bytes).unwrap();
            stage.finish(store).unwrap();
            CorpusSource {
                source,
                body,
                fetched_at: 1_800_000_000,
            }
        })
        .collect();
    let manifest = CorpusManifest::new(artifact(), sources, vec![]).unwrap();
    store.install_manifest(&manifest).unwrap();
    manifest
}

fn manager(plan: ResolvedSourcePlan, filter: Arc<FilterEngine>) -> ListManager {
    built_with(plan, filter, None)
}

fn built_with(
    plan: ResolvedSourcePlan,
    filter: Arc<FilterEngine>,
    cache_dir: Option<PathBuf>,
) -> ListManager {
    let bits = SourceBitMap::from_plan(&plan).unwrap();
    ListManager::with_plan_and_tokens(
        reqwest::Client::new(),
        filter,
        plan,
        Duration::from_secs(60),
        bits,
        SourceTokenMap::default(),
        1024 * 1024,
        100_000,
        cache_dir,
    )
}

fn write_list(dir: &Path, url: &str, body: &str) {
    write_cache_to_disk(dir, url, url, body, None, None, OffsetDateTime::now_utc()).unwrap();
}

/// A manager the way `start.rs` builds one, on the lists directory.
fn on_lists(urls: &[&str], lists: &Path) -> ListManager {
    built_with(
        plan(urls),
        Arc::new(FilterEngine::new()),
        Some(lists.to_owned()),
    )
}

/// What a reload does with no network: isolate, load, then publish.
async fn reload(store: &Arc<CorpusStore>, urls: &[&str], lists: &Path) -> ListManager {
    let mut candidate = on_lists(urls, lists);
    candidate.isolate_candidate_cache(store).unwrap();
    candidate.load_disk_cache();
    candidate.refresh_with_mode(RefreshMode::CacheOnly).await;
    assert_serves(&candidate, urls.len());
    candidate
        .set_node_corpus_primary(Arc::clone(store), artifact(), vec![])
        .unwrap();
    candidate
}

/// What a start does with no network, before `load_corpus_before_bind`.
async fn boot(store: &Arc<CorpusStore>, urls: &[&str], lists: &Path) -> ListManager {
    let mut primary = on_lists(urls, lists);
    primary
        .set_node_corpus_primary(Arc::clone(store), artifact(), vec![])
        .unwrap();
    primary.load_disk_cache();
    primary.refresh_with_mode(RefreshMode::CacheOnly).await;
    primary
}

fn assert_serves(manager: &ListManager, count: usize) {
    assert_eq!(manager.served_state(), ServedState::Complete);
    assert_eq!(manager.filter.domain_count(), count);
    manager.verify_node_corpus().unwrap();
}

#[tokio::test]
async fn secondary_force_and_scheduled_refresh_use_only_pinned_body_and_private_spill() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let url = "https://origin.example.test/rules";
    let plan = plan(&[url]);
    let manifest = manifest(&store, &plan, &[b"blocked.example\n"]);
    let filter = Arc::new(FilterEngine::new());
    let mut manager = manager(plan, Arc::clone(&filter));
    manager
        .set_node_corpus_secondary(Arc::clone(&store), manifest)
        .unwrap();
    for mode in [
        RefreshMode::CacheOnly,
        RefreshMode::Force,
        RefreshMode::Scheduled,
    ] {
        assert_eq!(manager.refresh_with_mode(mode).await, 1);
        manager.verify_node_corpus().unwrap();
    }
    assert!(manager
        .download_list(url, url)
        .await
        .err()
        .unwrap()
        .to_string()
        .contains("only from its primary corpus"));
    assert!(manager.cache.is_empty());
    assert!(std::fs::read_dir(manager.cache_dir.as_ref().unwrap())
        .unwrap()
        .next()
        .is_none());
}

#[tokio::test]
async fn secondary_wait_ignores_origin_attempts_and_preserves_the_ledger() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let plan = plan(&["https://origin.example.test/rules"]);
    let manifest = manifest(&store, &plan, &[b"blocked.example\n"]);
    let mut live = manager(plan, Arc::new(FilterEngine::new()));
    live.set_node_corpus_secondary(store, manifest).unwrap();
    live.refresh_interval = Duration::from_secs(12 * 60 * 60);
    let key = live.source_schedules.values().next().unwrap().key.clone();
    let path = root.path().join("list_schedule_state.toml");
    let now = time::macros::datetime!(2026-09-05 10:00:00 UTC);
    for attempt in [
        None,
        Some(now - time::Duration::days(30)),
        Some(now - time::Duration::seconds(1)),
        Some(now + time::Duration::days(1)),
    ] {
        let mut ledger = ListScheduleState::default();
        if let Some(at) = attempt {
            ledger.record_success(key.clone(), at);
        }
        ledger.write_atomic(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        live.set_schedule_state(ledger.clone(), Some(path.clone()), true);
        live.refresh_at_with_mode(now, RefreshMode::Scheduled).await;
        assert_serves(&live, 1);
        assert_eq!(live.next_loop_wait(now), live.refresh_interval);
        assert_eq!(live.schedule_state, ledger);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    live.status_registry.record_cycle_with_qualifiers(
        CycleOutcome::SpillRollbackFailed,
        true,
        true,
        1,
    );
    assert_eq!(live.next_loop_wait(now), MAX_DEGRADED_REFRESH_INTERVAL);
    live.refresh_at_with_mode(now, RefreshMode::Scheduled).await;
    assert_serves(&live, 1);
    assert_eq!(live.next_loop_wait(now), live.refresh_interval);

    live.refresh_interval = Duration::from_secs(i64::MAX as u64);
    let wait = live.next_loop_wait(now);
    assert!(wait >= MIN_REFRESH_INTERVAL);
    assert!(tokio::time::Instant::now().checked_add(wait).is_some());
}

#[tokio::test(start_paused = true)]
async fn loaded_secondary_waits_a_full_interval_before_each_scheduled_check() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let plan = plan(&["https://origin.example.test/rules"]);
    let manifest = manifest(&store, &plan, &[b"blocked.example\n"]);
    let filter = Arc::new(FilterEngine::new());
    let mut live = manager(plan, Arc::clone(&filter));
    live.set_node_corpus_secondary(store, manifest.clone())
        .unwrap();
    live.refresh_with_mode(RefreshMode::CacheOnly).await;
    assert_serves(&live, 1);
    let shards = filter.filter_gen_ids();
    let registry = live.status_registry();
    let (tx, rx) = mpsc::channel(1);
    live.set_command_channel(rx);
    let (started, mut worker) = oneshot::channel();
    let (release, resume) = std::sync::mpsc::channel();
    let mut started = Some(started);
    live.set_worker_hook_for_test(move |at| {
        if at == "start" {
            started.take().unwrap().send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(10)).unwrap();
        }
    });
    let task = live.spawn_refresh_loop();

    // A same-body rebind waits behind any active worker without starting a cycle.
    let rebind = || async {
        let (completed, result) = oneshot::channel();
        tx.send(ListManagerCommand::RebindSecondary {
            manifest: manifest.clone(),
            completed,
        })
        .await
        .unwrap();
        result.await.unwrap().unwrap();
    };
    tokio::time::advance(Duration::from_secs(59)).await;
    tokio::select! {
        _ = &mut worker => panic!("worker started before the first deadline"),
        _ = rebind() => {}
    }
    tokio::time::advance(Duration::from_secs(2)).await;
    worker.await.unwrap();
    // A slow check spans several heartbeats. Its next interval starts on completion.
    tokio::time::advance(Duration::from_secs(45)).await;
    release.send(()).unwrap();
    for (seconds, expected) in [(0, 2), (59, 2), (2, 3)] {
        tokio::time::advance(Duration::from_secs(seconds)).await;
        rebind().await;
        assert_eq!(registry.cycle().seq, expected);
        assert_eq!(filter.filter_gen_ids(), shards);
    }
    task.retire().await.unwrap();
}

/// A policy-only manifest moves a live secondary without a parse, and the
/// pair it names can then be marked active. A manifest with another body, a
/// damaged one, or a live corpus that never verified is refused.
#[tokio::test]
async fn secondary_rebind_takes_a_same_body_manifest_and_keeps_every_shard() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let plan = plan(&["https://origin.example.test/rules"]);
    let other = manifest(&store, &plan, &[b"other.example\n"]);
    let old = manifest(&store, &plan, &[b"blocked.example\n"]);
    store.mark_active(&old.generation, &old.artifact).unwrap();
    let secondary = |filter: &Arc<FilterEngine>| {
        let mut manager = manager(plan.clone(), Arc::clone(filter));
        manager
            .set_node_corpus_secondary(Arc::clone(&store), old.clone())
            .unwrap();
        manager
    };
    let mut policy = artifact();
    policy.artifact_hash = "e".repeat(64);
    policy.config_revision = "f".repeat(64);
    let next = CorpusManifest::new(policy, old.sources.clone(), vec![]).unwrap();
    store.install_manifest(&next).unwrap();

    let mut unbuilt = secondary(&Arc::new(FilterEngine::new()));
    let refused = unbuilt.rebind_secondary(next.clone()).unwrap_err();
    assert!(
        refused.to_string().starts_with("CorpusPreparationFailed"),
        "{refused:#}"
    );

    let filter = Arc::new(FilterEngine::new());
    let mut live = secondary(&filter);
    assert_eq!(live.refresh_with_mode(RefreshMode::CacheOnly).await, 1);
    let shards = filter.filter_gen_ids();
    let mut damaged = next.clone();
    damaged.generation = "0".repeat(64);
    for (manifest, error) in [
        (other, "CorpusSecondaryBodiesChanged"),
        (damaged, "CorpusManifestHashMismatch"),
    ] {
        let refused = live.rebind_secondary(manifest).unwrap_err();
        assert!(refused.to_string().starts_with(error), "{refused:#}");
        assert_eq!(live.node_corpus_generation(), Some(old.generation.as_str()));
    }

    live.rebind_secondary(next.clone()).unwrap();
    assert_eq!(
        live.node_corpus_generation(),
        Some(next.generation.as_str())
    );
    // Again through the controller, as a reload sends it.
    let (tx, rx) = mpsc::channel(8);
    live.set_command_channel(rx);
    let task = live.spawn_refresh_loop_after_refresh();
    let (completed_tx, completed_rx) = oneshot::channel();
    tx.send(ListManagerCommand::RebindSecondary {
        manifest: next.clone(),
        completed: completed_tx,
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), completed_rx)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(filter.filter_gen_ids(), shards);
    store.mark_active(&next.generation, &next.artifact).unwrap();
    assert_eq!(
        store.pair_state().unwrap().active.as_deref(),
        Some(next.generation.as_str())
    );
    task.retire().await.unwrap();
}

#[tokio::test]
async fn corrupt_one_source_preserves_complete_live_generation_without_origin_fallback() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let plan = plan(&[
        "https://origin.example.test/a",
        "https://origin.example.test/b",
    ]);
    let manifest = manifest(&store, &plan, &[b"first.example\n", b"second.example\n"]);
    let damaged = store.object_path(&manifest.sources[1].body.sha256).unwrap();
    let filter = Arc::new(FilterEngine::new());
    let mut manager = manager(plan, Arc::clone(&filter));
    manager.set_node_corpus_secondary(store, manifest).unwrap();
    assert_eq!(manager.refresh_with_mode(RefreshMode::Force).await, 2);
    std::fs::write(damaged, b"corrupted").unwrap();
    assert_eq!(manager.refresh_with_mode(RefreshMode::Force).await, 2);
    assert_eq!(filter.domain_count(), 2);
    assert!(manager.verify_node_corpus().is_err());
}

#[tokio::test]
async fn detached_secondary_quota_does_not_use_cold_start_exception() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let plan = plan(&["https://origin.example.test/a"]);
    let manifest = manifest(&store, &plan, &[b"first.example\nsecond.example\n"]);
    let filter = Arc::new(FilterEngine::new());
    let mut manager = manager(plan, Arc::clone(&filter));
    manager.set_max_total_domains(1);
    manager.set_node_corpus_secondary(store, manifest).unwrap();
    manager.refresh_with_mode(RefreshMode::CacheOnly).await;
    assert!(manager.verify_node_corpus().is_err());
    assert_eq!(filter.domain_count(), 0);
}

#[tokio::test]
async fn empty_inventory_is_valid_and_removal_contributes_no_old_domains() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let filter = Arc::new(FilterEngine::new());
    let full_plan = plan(&["https://origin.example.test/a"]);
    let full = manifest(&store, &full_plan, &[b"first.example\n"]);
    let mut old = manager(full_plan, Arc::clone(&filter));
    old.set_node_corpus_secondary(Arc::clone(&store), full)
        .unwrap();
    old.refresh_with_mode(RefreshMode::Force).await;
    assert_eq!(filter.domain_count(), 1);
    let empty_plan = plan(&[]);
    let empty = manifest(&store, &empty_plan, &[]);
    let mut replacement = manager(empty_plan, Arc::clone(&filter));
    replacement.set_node_corpus_secondary(store, empty).unwrap();
    replacement.refresh_with_mode(RefreshMode::Force).await;
    replacement.verify_node_corpus().unwrap();
    assert_eq!(filter.domain_count(), 0);
}

#[tokio::test]
async fn primary_publishes_installed_durable_inputs_and_refuses_missing_selected_body() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let url = "https://origin.example.test/a";
    let body_path = write_cache_to_disk(
        cache.path(),
        url,
        url,
        "blocked.example\n",
        None,
        None,
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let mut manager = manager(plan(&[url]), Arc::new(FilterEngine::new()));
    manager.cache_dir = Some(cache.path().to_owned());
    manager
        .set_node_corpus_primary(Arc::clone(&store), artifact(), vec![])
        .unwrap();
    assert!(store
        .manifest_for_artifact(&artifact().artifact_hash)
        .is_err());
    manager.load_disk_cache();
    manager.refresh_with_mode(RefreshMode::CacheOnly).await;
    let published = store
        .manifest_for_artifact(&artifact().artifact_hash)
        .unwrap();
    assert_eq!(
        published.sources[0].body,
        ObjectRef::of(b"blocked.example\n")
    );
    assert_eq!(
        store.pair_state().unwrap().active,
        Some(published.generation.clone())
    );
    std::fs::remove_file(body_path).unwrap();
    assert!(manager.publish_node_corpus().is_err());
    assert_eq!(
        store
            .manifest_for_artifact(&artifact().artifact_hash)
            .unwrap(),
        published
    );
}

#[tokio::test]
async fn primary_candidate_cache_isolated_then_recovered_after_publication() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let store = Arc::new(CorpusStore::open(&master).unwrap());
    let url = "https://origin.example.test/a";
    write_cache_to_disk(
        cache.path(),
        url,
        url,
        "blocked.example\n",
        None,
        None,
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let meta = cache
        .path()
        .join(format!("{}.meta", source_to_cache_stem(url)));
    let original = std::fs::read(&meta).unwrap();
    let mut candidate = manager(plan(&[url]), Arc::new(FilterEngine::new()));
    candidate.cache_dir = Some(cache.path().to_owned());
    candidate.isolate_candidate_cache(&store).unwrap();
    let private = candidate.cache_dir.clone().unwrap();
    assert_ne!(private, cache.path());
    candidate.load_disk_cache();
    candidate.refresh_with_mode(RefreshMode::CacheOnly).await;
    candidate.verify_node_corpus().unwrap();
    assert_eq!(std::fs::read(&meta).unwrap(), original);
    candidate
        .set_node_corpus_primary(Arc::clone(&store), artifact(), vec![])
        .unwrap();
    drop(candidate);
    assert!(private.is_dir());
    let reopened = Arc::new(CorpusStore::open(&master).unwrap());
    let mut restarted = manager(plan(&[url]), Arc::new(FilterEngine::new()));
    restarted
        .set_node_corpus_primary(reopened, artifact(), vec![])
        .unwrap();
    assert_eq!(restarted.cache_dir, Some(private));
    restarted.load_disk_cache();
    restarted.refresh_with_mode(RefreshMode::CacheOnly).await;
    restarted.verify_node_corpus().unwrap();
}

#[tokio::test]
async fn repeated_primary_cache_publications_bound_retention_and_preserve_live_owners() {
    let root = tempfile::tempdir().unwrap();
    let original = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let store = Arc::new(CorpusStore::open(&master).unwrap());
    let url = "https://origin.example.test/a";
    write_cache_to_disk(
        original.path(),
        url,
        url,
        "blocked.example\n",
        None,
        None,
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let mut live: Option<ListManager> = None;
    let mut abandoned = manager(plan(&[url]), Arc::new(FilterEngine::new()));
    abandoned.cache_dir = Some(original.path().to_owned());
    abandoned.isolate_candidate_cache(&store).unwrap();
    let pending_path = abandoned.cache_dir.clone().unwrap();
    for _ in 0..8 {
        let mut next = manager(plan(&[url]), Arc::new(FilterEngine::new()));
        next.cache_dir = Some(original.path().to_owned());
        next.isolate_candidate_cache(&store).unwrap();
        next.load_disk_cache();
        next.refresh_with_mode(RefreshMode::CacheOnly).await;
        next.verify_node_corpus().unwrap();
        next.set_node_corpus_primary(Arc::clone(&store), artifact(), vec![])
            .unwrap();
        if let Some(previous) = &live {
            assert!(previous.cache_dir.as_ref().unwrap().is_dir());
        }
        assert!(pending_path.is_dir());
        let previous_path = live.as_ref().and_then(|manager| manager.cache_dir.clone());
        drop(live.take());
        CorpusStore::open(&master).unwrap();
        if let Some(path) = previous_path {
            assert!(!path.exists());
        }
        let count = std::fs::read_dir(root.path().join(".warden-node-corpus"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with("parser-"))
            .count();
        assert_eq!(
            count, 2,
            "only the selected and live detached candidate remain"
        );
        live = Some(next);
    }
    let selected_before_failure = store.primary_cache_dir().unwrap().unwrap();
    abandoned.load_disk_cache();
    abandoned.refresh_with_mode(RefreshMode::CacheOnly).await;
    abandoned.verify_node_corpus().unwrap();
    let stem = source_to_cache_stem(url);
    let meta = load_meta_file(&pending_path.join(format!("{stem}.meta")));
    let missing = manifest_from_meta(&stem, &meta).unwrap();
    std::fs::remove_file(pending_path.join(missing.body)).unwrap();
    assert!(abandoned
        .set_node_corpus_primary(Arc::clone(&store), artifact(), vec![])
        .is_err());
    assert_eq!(
        store.primary_cache_dir().unwrap(),
        Some(selected_before_failure.clone())
    );
    assert!(selected_before_failure.is_dir());
    drop(abandoned);
    drop(live);
    let reopened = Arc::new(CorpusStore::open(&master).unwrap());
    let selected = reopened.primary_cache_dir().unwrap().unwrap();
    let mut restarted = manager(plan(&[url]), Arc::new(FilterEngine::new()));
    restarted
        .set_node_corpus_primary(reopened, artifact(), vec![])
        .unwrap();
    assert_eq!(restarted.cache_dir, Some(selected));
    restarted.load_disk_cache();
    restarted.refresh_with_mode(RefreshMode::CacheOnly).await;
    restarted.verify_node_corpus().unwrap();
    assert!(original.path().is_dir());
    assert!(!pending_path.exists());
}

#[tokio::test]
async fn periodic_auxiliary_change_publishes_only_after_complete_domain_cycle() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let mut manager = manager(plan(&[]), Arc::new(FilterEngine::new()));
    manager.cache_dir = Some(cache.path().to_owned());
    manager
        .set_node_corpus_primary(Arc::clone(&store), artifact(), vec![])
        .unwrap();
    manager.refresh_with_mode(RefreshMode::CacheOnly).await;
    let before = store.pair_state().unwrap().active;
    let activated = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let activate_flag = Arc::clone(&activated);
    manager.set_node_auxiliary_refresh(Arc::new(move |store, _client| {
        let activated = Arc::clone(&activate_flag);
        Box::pin(async move {
            let body = ObjectRef::of(b"192.0.2.1\n");
            let mut input = tempfile::tempfile()?;
            input.write_all(b"192.0.2.1\n")?;
            store.import_file(&body, &mut input)?;
            Ok(crate::cluster::corpus::PreparedAuxiliary {
                sources: vec![crate::cluster::corpus::CorpusAuxSource {
                    url: "https://origin.example.test/ip".into(),
                    body,
                    fetched_at: 1_800_000_000,
                }],
                activate: Box::new(move || {
                    activated.store(true, std::sync::atomic::Ordering::SeqCst)
                }),
            })
        })
    }));
    manager.refresh_with_mode(RefreshMode::Force).await;
    assert!(activated.load(std::sync::atomic::Ordering::SeqCst));
    let published = store
        .manifest_for_artifact(&artifact().artifact_hash)
        .unwrap();
    assert_eq!(published.auxiliary.len(), 1);
    assert_ne!(store.pair_state().unwrap().active, before);
    let complete = store.pair_state().unwrap().active;
    manager.set_node_auxiliary_refresh(Arc::new(|_, _| {
        Box::pin(async { anyhow::bail!("origin unavailable") })
    }));
    manager.refresh_with_mode(RefreshMode::Force).await;
    assert_eq!(store.pair_state().unwrap().active, complete);
    assert!(manager.verify_node_corpus().is_err());
}

#[tokio::test]
async fn refused_domain_refresh_never_activates_prepared_auxiliary_inputs() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let url = "http://origin.example.test/a";
    let selected = write_cache_to_disk(
        cache.path(),
        url,
        url,
        "blocked.example\n",
        None,
        None,
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let mut manager = manager(plan(&[url]), Arc::new(FilterEngine::new()));
    manager.cache_dir = Some(cache.path().to_owned());
    manager
        .set_node_corpus_primary(Arc::clone(&store), artifact(), vec![])
        .unwrap();
    manager.load_disk_cache();
    manager.refresh_with_mode(RefreshMode::CacheOnly).await;
    let before = store.pair_state().unwrap().active;
    let activated = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let activate_flag = Arc::clone(&activated);
    manager.set_node_auxiliary_refresh(Arc::new(move |_, _| {
        let activated = Arc::clone(&activate_flag);
        Box::pin(async move {
            Ok(crate::cluster::corpus::PreparedAuxiliary {
                sources: vec![],
                activate: Box::new(move || {
                    activated.store(true, std::sync::atomic::Ordering::SeqCst)
                }),
            })
        })
    }));
    std::fs::remove_file(selected).unwrap();
    manager.refresh_with_mode(RefreshMode::Force).await;
    assert!(!activated.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(store.pair_state().unwrap().active, before);
    assert_eq!(manager.filter.domain_count(), 1);
}

#[tokio::test]
async fn prepared_status_install_preserves_success_and_live_sequence_waiters() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let empty_plan = plan(&[]);
    let manifest = manifest(&store, &empty_plan, &[]);
    let mut candidate = manager(empty_plan, Arc::new(FilterEngine::new()));
    candidate
        .set_node_corpus_secondary(store, manifest)
        .unwrap();
    candidate.refresh_with_mode(RefreshMode::CacheOnly).await;
    candidate.verify_node_corpus().unwrap();
    let live = Arc::new(ListStatusRegistry::new(&[]));
    for _ in 0..5 {
        live.record_cycle(CycleOutcome::Refused);
    }
    let previous = live.cycle().seq;
    candidate.install_prepared_status_registry(Arc::clone(&live));
    candidate.verify_node_corpus().unwrap();
    assert_eq!(live.cycle().seq, previous + 1);
    assert_eq!(live.cycle().served_state, ServedState::IntentionalEmpty);
    assert!(Arc::ptr_eq(&candidate.status_registry, &live));
}

#[tokio::test]
async fn cached_primary_can_wait_only_after_publication_with_no_auxiliary_work() {
    let root = tempfile::tempdir().unwrap();
    let lists = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    write_list(lists.path(), FIRST, "blocked.example\n");
    let mut primary = boot(&store, &[FIRST], lists.path()).await;
    assert_serves(&primary, 1);
    let now = OffsetDateTime::now_utc();
    let schedule = primary.source_schedules[FIRST].clone();
    primary.schedule_state.record_success(schedule.key, now);
    assert_eq!(primary.initial_loop_wait(now), schedule.interval);
    primary.set_node_auxiliary_refresh(Arc::new(|_, _| unreachable!()));
    assert_eq!(primary.initial_loop_wait(now), Duration::ZERO);

    let mut unpublished = on_lists(&[FIRST], lists.path());
    unpublished.set_node_ip_sources(vec![SECOND.to_owned()]);
    unpublished
        .set_node_corpus_primary(store, artifact(), vec![])
        .unwrap();
    unpublished.load_disk_cache();
    unpublished.refresh_with_mode(RefreshMode::CacheOnly).await;
    unpublished.schedule_state = primary.schedule_state.clone();
    assert_eq!(unpublished.served_state(), ServedState::Complete);
    assert!(unpublished.node_corpus_generation().is_none());
    assert_eq!(unpublished.initial_loop_wait(now), Duration::ZERO);
}

#[tokio::test]
async fn failed_primary_refresh_clears_live_pair_proof_until_successful_publication() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let url = "https://origin.example.test/a";
    let selected = write_cache_to_disk(
        cache.path(),
        url,
        url,
        "blocked.example\n",
        None,
        None,
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let mut manager = manager(plan(&[url]), Arc::new(FilterEngine::new()));
    manager.cache_dir = Some(cache.path().to_owned());
    manager
        .set_node_corpus_primary(store, artifact(), vec![])
        .unwrap();
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let unknown = Arc::clone(&events);
    manager
        .set_node_pair_unconfirmed_hook(Arc::new(move || unknown.lock().unwrap().push("unknown")));
    let confirmed = Arc::clone(&events);
    manager.set_node_active_pair_hook(Arc::new(move |_, _| {
        confirmed.lock().unwrap().push("active")
    }));
    manager.load_disk_cache();
    manager.refresh_with_mode(RefreshMode::CacheOnly).await;
    std::fs::remove_file(selected).unwrap();
    manager.refresh_with_mode(RefreshMode::CacheOnly).await;
    assert_eq!(
        *events.lock().unwrap(),
        vec!["unknown", "active", "unknown"]
    );
    assert_eq!(manager.filter.domain_count(), 1);
}

/// Boot binds a primary that serves `Partial`; nothing may publish or
/// claim a pair until a cycle covers every source.
#[tokio::test]
async fn cold_partial_primary_boot_never_publishes_or_claims_a_pair() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let first = "https://origin.example.test/a";
    let second = "https://origin.example.test/b";
    write_cache_to_disk(
        cache.path(),
        first,
        first,
        "first.example\n",
        None,
        None,
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let mut manager = manager(plan(&[first, second]), Arc::new(FilterEngine::new()));
    manager.cache_dir = Some(cache.path().to_owned());
    manager
        .set_node_corpus_primary(Arc::clone(&store), artifact(), vec![])
        .unwrap();
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let unknown = Arc::clone(&events);
    manager
        .set_node_pair_unconfirmed_hook(Arc::new(move || unknown.lock().unwrap().push("unknown")));
    let confirmed = Arc::clone(&events);
    manager.set_node_active_pair_hook(Arc::new(move |_, _| {
        confirmed.lock().unwrap().push("active")
    }));
    manager.load_disk_cache();
    manager.refresh_with_mode(RefreshMode::CacheOnly).await;
    assert_eq!(manager.served_state(), ServedState::Partial);
    assert_eq!(manager.filter.domain_count(), 1);
    assert!(store
        .manifest_for_artifact(&artifact().artifact_hash)
        .is_err());
    assert_eq!(store.pair_state().unwrap().active, None);
    assert!(manager.verify_node_corpus().is_err());
    assert_eq!(*events.lock().unwrap(), vec!["unknown"]);

    write_cache_to_disk(
        cache.path(),
        second,
        second,
        "second.example\n",
        None,
        None,
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    manager.load_disk_cache();
    manager.refresh_with_mode(RefreshMode::CacheOnly).await;
    let published = store
        .manifest_for_artifact(&artifact().artifact_hash)
        .unwrap();
    assert_eq!(published.sources.len(), 2);
    assert_eq!(
        store.pair_state().unwrap().active,
        Some(published.generation)
    );
    manager.verify_node_corpus().unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        vec!["unknown", "unknown", "active"]
    );
}

#[test]
fn corrupt_primary_cache_record_keeps_lists_dir_cache() {
    let root = tempfile::tempdir().unwrap();
    let lists = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    std::fs::write(
        root.path().join(".warden-node-corpus/primary-cache.json"),
        b"not json",
    )
    .unwrap();
    let mut primary = manager(
        plan(&["https://origin.example.test/a"]),
        Arc::new(FilterEngine::new()),
    );
    primary.cache_dir = Some(lists.path().to_owned());
    primary
        .set_node_corpus_primary(store, artifact(), vec![])
        .unwrap();
    assert_eq!(primary.cache_dir.as_deref(), Some(lists.path()));
    assert!(primary.node_cache_lease.is_none());
}

/// With an unusable record a reload runs from the lists directory and keeps
/// every parser cache; the first good publication repairs the record.
#[tokio::test]
async fn corrupt_primary_cache_record_admits_a_reload_and_publication_repairs_it() {
    let root = tempfile::tempdir().unwrap();
    let lists = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let store = Arc::new(CorpusStore::open(&master).unwrap());
    let url = "https://origin.example.test/a";
    write_cache_to_disk(
        lists.path(),
        url,
        url,
        "blocked.example\n",
        None,
        None,
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let (kept, lease) = store.parser_workspace().unwrap();
    drop(lease);
    let kept = kept.keep();
    let record = root.path().join(".warden-node-corpus/primary-cache.json");
    std::fs::write(&record, b"not json").unwrap();
    let candidate_for = |lists: &Path| {
        let mut candidate = manager(plan(&[url]), Arc::new(FilterEngine::new()));
        candidate.cache_dir = Some(lists.to_owned());
        candidate
    };
    let unpublished = |store: &CorpusStore, record: &Path, kept: &Path| {
        assert!(store.primary_cache_dir().is_err());
        assert_eq!(std::fs::read(record).unwrap(), b"not json");
        assert!(kept.is_dir());
    };

    let mut abandoned = candidate_for(lists.path());
    abandoned.isolate_candidate_cache(&store).unwrap();
    assert_ne!(abandoned.cache_dir.as_deref(), Some(lists.path()));
    unpublished(&store, &record, &kept);
    drop(abandoned);
    CorpusStore::open(&master).unwrap();
    unpublished(&store, &record, &kept);

    let mut failed = candidate_for(lists.path());
    failed.isolate_candidate_cache(&store).unwrap();
    failed.load_disk_cache();
    failed.refresh_with_mode(RefreshMode::CacheOnly).await;
    failed.verify_node_corpus().unwrap();
    let private = failed.cache_dir.clone().unwrap();
    let stem = source_to_cache_stem(url);
    let meta = load_meta_file(&private.join(format!("{stem}.meta")));
    std::fs::remove_file(private.join(manifest_from_meta(&stem, &meta).unwrap().body)).unwrap();
    assert!(failed
        .set_node_corpus_primary(Arc::clone(&store), artifact(), vec![])
        .is_err());
    unpublished(&store, &record, &kept);
    drop(failed);

    let mut published = candidate_for(lists.path());
    published.isolate_candidate_cache(&store).unwrap();
    published.load_disk_cache();
    published.refresh_with_mode(RefreshMode::CacheOnly).await;
    published.verify_node_corpus().unwrap();
    let private = published.cache_dir.clone().unwrap();
    published
        .set_node_corpus_primary(Arc::clone(&store), artifact(), vec![])
        .unwrap();
    assert_eq!(store.primary_cache_dir().unwrap(), Some(private));
    assert!(!kept.exists(), "a good record lets retirement run");
}

#[test]
fn unsafe_primary_cache_record_is_never_followed() {
    let root = tempfile::tempdir().unwrap();
    let lists = tempfile::tempdir().unwrap();
    let outside = root.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let url = "https://origin.example.test/a";
    let write = |dir: &Path, body: &str| {
        write_cache_to_disk(dir, url, url, body, None, None, OffsetDateTime::now_utc()).unwrap();
    };
    write(lists.path(), "blocked.example\n");
    write(&outside, "planted.example\n");
    let corpus = root.path().join(".warden-node-corpus");
    std::os::unix::fs::symlink(&outside, corpus.join("parser-link")).unwrap();
    let record = corpus.join("primary-cache.json");
    let stem = source_to_cache_stem(url);
    for unsafe_record in [r#""parser-x/../../outside""#, r#""parser-link""#] {
        std::fs::write(&record, unsafe_record).unwrap();
        assert!(store.primary_cache_dir().is_err());
        let mut candidate = manager(plan(&[url]), Arc::new(FilterEngine::new()));
        candidate.cache_dir = Some(lists.path().to_owned());
        candidate.isolate_candidate_cache(&store).unwrap();
        let private = candidate.cache_dir.clone().unwrap();
        let meta = load_meta_file(&private.join(format!("{stem}.meta")));
        assert_eq!(
            manifest_from_meta(&stem, &meta).unwrap().sha256,
            ObjectRef::of(b"blocked.example\n").sha256
        );
        assert_eq!(std::fs::read(&record).unwrap(), unsafe_record.as_bytes());
        assert!(outside.is_dir());
    }
}

const FIRST: &str = "https://origin.example.test/a";
const SECOND: &str = "https://origin.example.test/b";
const THIRD: &str = "https://origin.example.test/c";

/// A parser cache that holds only `FIRST`, beside a lists directory with both.
async fn reduced_parser_cache(store: &Arc<CorpusStore>, lists: &Path) -> PathBuf {
    write_list(lists, FIRST, "first.example\n");
    write_list(lists, SECOND, "second.example\n");
    let reduced = reload(store, &[FIRST], lists).await;
    let leased = reduced.cache_dir.clone().unwrap();
    assert!(!leased
        .join(format!("{}.meta", source_to_cache_stem(SECOND)))
        .exists());
    leased
}

#[tokio::test]
async fn source_missing_from_the_leased_cache_loads_from_the_lists_dir_at_boot() {
    let root = tempfile::tempdir().unwrap();
    let lists = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let leased = reduced_parser_cache(&store, lists.path()).await;
    let primary = boot(&store, &[FIRST, SECOND], lists.path()).await;
    assert_eq!(primary.cache_dir, Some(leased.clone()));
    assert_serves(&primary, 2);
    assert_eq!(store.primary_cache_dir().unwrap(), Some(leased));
    assert_eq!(
        store
            .manifest_for_artifact(&artifact().artifact_hash)
            .unwrap()
            .sources
            .len(),
        2
    );
}

#[tokio::test]
async fn source_missing_from_the_parser_cache_loads_from_the_lists_dir_through_isolate() {
    let root = tempfile::tempdir().unwrap();
    let lists = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let reduced = reduced_parser_cache(&store, lists.path()).await;
    let candidate = reload(&store, &[FIRST, SECOND], lists.path()).await;
    let private = candidate.cache_dir.clone().unwrap();
    assert_ne!(private, reduced);
    assert_ne!(private, lists.path());
    assert_serves(&candidate, 2);
    assert_eq!(store.primary_cache_dir().unwrap(), Some(private));
}

/// A leased cache can hold the body under its generation name with no manifest
/// that selects it, as an interrupted commit leaves it.
#[tokio::test]
async fn boot_adopts_an_unselected_body_the_lists_dir_vouches_for() {
    let root = tempfile::tempdir().unwrap();
    let lists = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    write_list(lists.path(), FIRST, "first.example\n");
    write_list(lists.path(), SECOND, "second.example\n");
    let full = reload(&store, &[FIRST, SECOND], lists.path()).await;
    let leased = full.cache_dir.clone().unwrap();
    drop(full);
    let meta = leased.join(format!("{}.meta", source_to_cache_stem(SECOND)));
    std::fs::remove_file(meta).unwrap();
    assert_serves(&boot(&store, &[FIRST, SECOND], lists.path()).await, 2);
}

/// A body the lists directory cannot vouch for stays out, whichever flow asks,
/// while the healthy `THIRD` beside it loads. A journal rules out the directory.
#[tokio::test]
async fn unusable_lists_dir_body_is_refused_and_its_source_stays_absent() {
    let stem = source_to_cache_stem(SECOND);
    for damage in ["sha256", "size", "identity", "journal"] {
        for at_boot in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let lists = tempfile::tempdir().unwrap();
            let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
            reduced_parser_cache(&store, lists.path()).await;
            write_list(lists.path(), THIRD, "third.example\n");
            let urls = [FIRST, SECOND, THIRD];
            let meta = load_meta_file(&lists.path().join(format!("{stem}.meta")));
            let body = lists
                .path()
                .join(manifest_from_meta(&stem, &meta).unwrap().body);
            match damage {
                "sha256" => std::fs::write(&body, b"planted.exampl\n").unwrap(),
                "size" => std::fs::write(&body, b"second.example\n\n").unwrap(),
                "identity" => {
                    let moved = "https://other.example.test/b";
                    let now = OffsetDateTime::now_utc();
                    let list = "second.example\n";
                    write_cache_to_disk(lists.path(), SECOND, moved, list, None, None, now)
                        .unwrap();
                }
                _ => std::fs::write(rollback_journal_path(lists.path()), b"{}").unwrap(),
            }
            let primary = if at_boot {
                boot(&store, &urls, lists.path()).await
            } else {
                let mut candidate = on_lists(&urls, lists.path());
                candidate.isolate_candidate_cache(&store).unwrap();
                candidate.load_disk_cache();
                candidate.refresh_with_mode(RefreshMode::CacheOnly).await;
                candidate
            };
            let cache = primary.cache_dir.as_deref().unwrap();
            assert!(!cache.join(format!("{stem}.meta")).exists(), "{damage}");
            assert!(generation_body_paths(cache, &stem).is_empty(), "{damage}");
            assert_eq!(primary.served_state(), ServedState::Partial, "{damage}");
            let served = if damage == "journal" { 1 } else { 2 };
            assert_eq!(primary.filter.domain_count(), served, "{damage}");
            assert!(primary.verify_node_corpus().is_err(), "{damage}");
        }
    }
}

/// A local user who can write to the lists directory could plant a matching
/// body and `.meta`, so a valid pair there is still not used.
#[tokio::test]
async fn lax_lists_dir_is_not_a_fallback() {
    use std::os::unix::fs::PermissionsExt;
    let stem = source_to_cache_stem(SECOND);
    for at_boot in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let lists = tempfile::tempdir().unwrap();
        let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
        reduced_parser_cache(&store, lists.path()).await;
        std::fs::set_permissions(lists.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        let primary = if at_boot {
            boot(&store, &[FIRST, SECOND], lists.path()).await
        } else {
            let mut candidate = on_lists(&[FIRST, SECOND], lists.path());
            candidate.isolate_candidate_cache(&store).unwrap();
            candidate.load_disk_cache();
            candidate.refresh_with_mode(RefreshMode::CacheOnly).await;
            candidate
        };
        let cache = primary.cache_dir.as_deref().unwrap();
        assert!(!cache.join(format!("{stem}.meta")).exists());
        assert!(generation_body_paths(cache, &stem).is_empty());
        assert_eq!(primary.served_state(), ServedState::Partial);
        assert_eq!(primary.filter.domain_count(), 1);
    }
}

/// The mode bits of a symlink's target or of another uid's directory do not
/// keep anyone out, so a valid pair there is not used. A directory the check
/// cannot read is refused too.
#[tokio::test]
async fn lists_dir_that_is_not_the_daemons_own_is_not_a_fallback() {
    let stem = source_to_cache_stem(SECOND);
    let root = tempfile::tempdir().unwrap();
    let lists = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    reduced_parser_cache(&store, lists.path()).await;
    let link = root.path().join("lists-link");
    std::os::unix::fs::symlink(lists.path(), &link).unwrap();

    let primary = boot(&store, &[FIRST, SECOND], &link).await;
    let cache = primary.cache_dir.as_deref().unwrap();
    assert!(!cache.join(format!("{stem}.meta")).exists());
    assert_eq!(primary.served_state(), ServedState::Partial);
    assert_eq!(primary.filter.domain_count(), 1);

    let fallback = |dir: &Path| {
        let manager = on_lists(&[FIRST], dir);
        manager.lists_fallback(root.path()).map(Path::to_owned)
    };
    assert_eq!(fallback(lists.path()), Some(lists.path().to_owned()));
    assert_eq!(fallback(&root.path().join("nope")), None);
    // Root owns `/`, so as root nothing here is foreign.
    if unsafe { libc::geteuid() } != 0 {
        assert_eq!(fallback(Path::new("/")), None);
    }
}

/// A forget whose fetch then fails must not get the body back at the next
/// start.
#[tokio::test]
async fn forget_removes_the_copy_in_the_lists_dir() {
    let stem = source_to_cache_stem(SECOND);
    let root = tempfile::tempdir().unwrap();
    let lists = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    reduced_parser_cache(&store, lists.path()).await;
    let mut primary = boot(&store, &[FIRST, SECOND], lists.path()).await;
    assert_serves(&primary, 2);

    assert!(primary.forget_source(SECOND));
    assert!(!lists.path().join(format!("{stem}.meta")).exists());
    assert!(generation_body_paths(lists.path(), &stem).is_empty());
    drop(primary);

    let primary = boot(&store, &[FIRST, SECOND], lists.path()).await;
    assert_eq!(primary.served_state(), ServedState::Partial);
    assert_eq!(primary.filter.domain_count(), 1);
}

/// The lists directory is a fallback: trouble in it is logged and the forget
/// of the parser cache stands.
#[tokio::test]
async fn forget_stands_when_the_lists_dir_keeps_its_copy() {
    let stem = source_to_cache_stem(SECOND);
    let root = tempfile::tempdir().unwrap();
    let lists = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    reduced_parser_cache(&store, lists.path()).await;
    let mut primary = boot(&store, &[FIRST, SECOND], lists.path()).await;
    let cache = primary.cache_dir.clone().unwrap();
    let kept = lists.path().join(format!("{stem}.meta"));
    std::fs::remove_file(&kept).unwrap();
    std::fs::create_dir(&kept).unwrap();

    assert!(primary.forget_source(SECOND));
    assert!(kept.is_dir());
    assert!(!cache.join(format!("{stem}.meta")).exists());
}

/// `load_disk_cache` recovers or refuses a journal; nothing may write first.
#[tokio::test]
async fn boot_fills_nothing_into_a_cache_it_cannot_recover() {
    let root = tempfile::tempdir().unwrap();
    let lists = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let leased = reduced_parser_cache(&store, lists.path()).await;
    let journal = rollback_journal_path(&leased);
    std::fs::write(&journal, b"not a journal").unwrap();
    let primary = boot(&store, &[FIRST, SECOND], lists.path()).await;
    assert_eq!(primary.cache_dir, Some(leased.clone()));
    assert!(!leased
        .join(format!("{}.meta", source_to_cache_stem(SECOND)))
        .exists());
    drop(primary);
    std::fs::remove_file(journal).unwrap();
    assert_serves(&boot(&store, &[FIRST, SECOND], lists.path()).await, 2);
}

/// A reduced list set once retired every other body from the parser cache, and
/// offline the lists never came back.
#[tokio::test]
async fn reduced_list_sets_never_lose_a_source_offline() {
    let root = tempfile::tempdir().unwrap();
    let lists = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let store = Arc::new(CorpusStore::open(&master).unwrap());
    write_list(lists.path(), FIRST, "first.example\n");
    write_list(lists.path(), SECOND, "second.example\n");
    write_list(lists.path(), THIRD, "third.example\n");
    let full = [FIRST, SECOND, THIRD];

    let started = boot(&store, &full, lists.path()).await;
    assert_serves(&started, 3);
    assert_eq!(started.cache_dir.as_deref(), Some(lists.path()));

    let first_reduced = reload(&store, &[FIRST], lists.path()).await;
    assert_serves(&first_reduced, 1);
    drop(started);
    let retired = first_reduced.cache_dir.clone().unwrap();

    let second_reduced = reload(&store, &[SECOND], lists.path()).await;
    assert_serves(&second_reduced, 1);
    drop(first_reduced);
    CorpusStore::open(&master).unwrap();
    assert!(!retired.exists());
    let retired = second_reduced.cache_dir.clone().unwrap();
    drop(second_reduced);

    let restarted = boot(&store, &full, lists.path()).await;
    assert_serves(&restarted, 3);
    assert_eq!(restarted.cache_dir, Some(retired.clone()));

    let reloaded = reload(&store, &full, lists.path()).await;
    assert_serves(&reloaded, 3);
    drop(restarted);
    CorpusStore::open(&master).unwrap();
    assert!(!retired.exists());
    assert_eq!(store.primary_cache_dir().unwrap(), reloaded.cache_dir);
}

#[tokio::test]
async fn isolate_copies_body_across_filesystems() {
    use std::os::unix::fs::MetadataExt;
    let root = tempfile::tempdir().unwrap();
    let Ok(cache) = tempfile::tempdir_in("/dev/shm") else {
        eprintln!("skipped: /dev/shm unavailable");
        return;
    };
    let device = |path: &std::path::Path| std::fs::metadata(path).unwrap().dev();
    if device(cache.path()) == device(root.path()) {
        eprintln!("skipped: /dev/shm shares the corpus filesystem");
        return;
    }
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let url = "https://origin.example.test/a";
    write_cache_to_disk(
        cache.path(),
        url,
        url,
        "blocked.example\n",
        None,
        None,
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let mut candidate = manager(plan(&[url]), Arc::new(FilterEngine::new()));
    candidate.cache_dir = Some(cache.path().to_owned());
    candidate.isolate_candidate_cache(&store).unwrap();
    let private = candidate.cache_dir.clone().unwrap();
    let stem = source_to_cache_stem(url);
    let meta = load_meta_file(&private.join(format!("{stem}.meta")));
    let body = manifest_from_meta(&stem, &meta).unwrap().body;
    assert!(private.join(body).is_file());
    candidate.load_disk_cache();
    candidate.refresh_with_mode(RefreshMode::CacheOnly).await;
    candidate.verify_node_corpus().unwrap();
}

#[tokio::test]
async fn legacy_lists_cache_survives_isolation_and_publishes() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    // The downloader refuses this host, like an unreachable source.
    let url = "https://127.0.0.1/legacy.txt";
    let stem = source_to_cache_stem(url);
    let legacy = cache.path().join(format!("{stem}.cache"));
    let meta = cache.path().join(format!("{stem}.meta"));
    std::fs::write(&legacy, "blocked.example\n").unwrap();
    std::fs::write(&meta, "etag=\nlast-modified=\n").unwrap();
    // A pre-manifest body never publishes a generation, so a policy-only
    // reload cannot rebind and rebuilds through an isolated candidate.
    let mut candidate = manager(plan(&[url]), Arc::new(FilterEngine::new()));
    candidate.cache_dir = Some(cache.path().to_owned());
    candidate.isolate_candidate_cache(&store).unwrap();
    candidate.load_disk_cache();
    assert_eq!(candidate.refresh_with_mode(RefreshMode::Scheduled).await, 1);
    candidate.verify_node_corpus().unwrap();
    candidate
        .set_node_corpus_primary(Arc::clone(&store), artifact(), vec![])
        .unwrap();
    assert!(candidate.node_corpus_generation().is_some());
    // The lists dir is left as it was.
    assert!(legacy.is_file());
    assert_eq!(
        std::fs::read_to_string(&meta).unwrap(),
        "etag=\nlast-modified=\n"
    );
}

#[test]
fn primary_does_not_publish_an_unverified_corpus() {
    let root = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let url = "https://origin.example.test/a";
    write_cache_to_disk(
        cache.path(),
        url,
        url,
        "blocked.example\n",
        None,
        None,
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let mut manager = manager(plan(&[url]), Arc::new(FilterEngine::new()));
    manager.cache_dir = Some(cache.path().to_owned());
    // A digest that no Complete cycle vouches for.
    manager.installed_corpus_digest = Some([0; 32]);
    manager
        .set_node_corpus_primary(Arc::clone(&store), artifact(), vec![])
        .unwrap();
    assert!(store
        .manifest_for_artifact(&artifact().artifact_hash)
        .is_err());
}

#[tokio::test]
async fn an_undownloadable_list_names_itself_in_the_corpus_refusal() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    // The downloader refuses this host before any connection, and no cache
    // holds a body to fall back on.
    let url = "https://127.0.0.1/e2-a.txt?token=secret";
    let refusal = |map: HashMap<String, (crate::config::schema::Id, u32)>| {
        let store = Arc::clone(&store);
        async move {
            let mut manager = manager(plan(&[url]), Arc::new(FilterEngine::new()));
            manager.set_source_blocklist_map(map);
            manager
                .set_node_corpus_primary(store, artifact(), vec![])
                .unwrap();
            manager.refresh_with_mode(RefreshMode::Force).await;
            manager.verify_node_corpus().unwrap_err().to_string()
        }
    };
    let id = crate::config::schema::Id::new("e2-a").unwrap();
    assert_eq!(
        refusal(HashMap::from([(url.to_owned(), (id, 3))])).await,
        "CorpusPreparationFailed: download failed for list e2-a \
         (URL host 127.0.0.1 is a disallowed address)"
    );
    let unnamed = refusal(HashMap::new()).await;
    assert_eq!(
        unnamed,
        "CorpusPreparationFailed: download failed for list https://127.0.0.1/e2-a.txt \
         (URL host 127.0.0.1 is a disallowed address)"
    );
    assert!(!unnamed.contains("token"), "{unnamed}");
}

#[test]
fn download_failure_cause_keeps_the_label_alone() {
    let cause = |reason: String| {
        download_failure_cause(&ListError::Download {
            url: "https://1.1.1.1/e2-a.txt?k=v".to_owned(),
            reason,
        })
    };
    assert_eq!(
        cause(
            "timeout (peer did not respond before the deadline, e.g. overloaded or slow-path): \
             error sending request for url (https://1.1.1.1/e2-a.txt?k=v)"
                .to_owned()
        ),
        "timeout"
    );
    assert_eq!(
        cause(
            "connection refused (host up but nothing listening — proxy/upstream down): \
             error sending request for url (https://1.1.1.1/e2-a.txt?k=v)"
                .to_owned()
        ),
        "connection refused"
    );
    assert_eq!(
        cause(format!("HTTP {}", reqwest::StatusCode::NOT_FOUND)),
        "HTTP 404 Not Found"
    );
    assert_eq!(
        cause(
            "redirect refused: cdn.example resolves only to private or local addresses".to_owned()
        ),
        "redirect refused"
    );
    let LocalBridgeOutcome::Refused(local) = try_bridge_imported_local(
        "https://imported.local/e2-a.txt?k=v",
        BlocklistTrust::RemoteUnsigned,
        Path::new("/nonexistent"),
        1024,
    ) else {
        panic!("a remote trust must refuse an imported-local URL");
    };
    let local = cause(local);
    assert!(
        local.starts_with("imported-local URL requires trust=local"),
        "{local}"
    );
    assert!(!local.contains("://") && !local.contains('?'), "{local}");
    assert_eq!(
        download_failure_cause(&ListError::TooLarge {
            url: "https://1.1.1.1/e2-a.txt?k=v".to_owned(),
            size: 2,
            max: 1,
        }),
        "response too large"
    );
}

#[test]
fn corpus_refusal_names_three_lists_then_counts_the_rest() {
    let failures: Vec<(String, String)> = [
        ("a", "timeout"),
        ("b", "HTTP 404"),
        ("c", "connection refused"),
        ("d", "timeout"),
        ("e", "timeout"),
    ]
    .iter()
    .map(|(name, cause)| ((*name).to_owned(), (*cause).to_owned()))
    .collect();
    assert_eq!(
        corpus_refusal(&failures),
        "CorpusPreparationFailed: download failed for lists a (timeout), b (HTTP 404), \
         c (connection refused) and 2 more"
    );
    assert_eq!(
        corpus_refusal(&failures[..1]),
        "CorpusPreparationFailed: download failed for list a (timeout)"
    );
    assert_eq!(
        corpus_refusal(&[]),
        "CorpusPreparationFailed: parser, quota or complete inventory admission refused"
    );
}

#[tokio::test]
async fn a_primary_publishes_no_corpus_until_every_ip_source_has_a_body() {
    let root = tempfile::tempdir().unwrap();
    let lists = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    write_list(lists.path(), FIRST, "first.example\n");
    let ips = ["https://ips.example.test/a", "https://ips.example.test/b"].map(str::to_owned);
    let mut primary = on_lists(&[FIRST], lists.path());
    primary.set_node_ip_sources(ips.to_vec());
    primary
        .set_node_corpus_primary(Arc::clone(&store), artifact(), vec![])
        .unwrap();
    primary.load_disk_cache();
    primary.refresh_with_mode(RefreshMode::CacheOnly).await;
    assert_eq!(primary.served_state(), ServedState::Complete);
    assert_eq!(primary.node_corpus_generation(), None);
    assert!(store
        .manifest_for_artifact(&artifact().artifact_hash)
        .is_err());
    for refused in [primary.verify_node_corpus(), primary.publish_node_corpus()] {
        let refused = refused.unwrap_err().to_string();
        assert!(
            refused.starts_with("CorpusAuxiliaryIncomplete"),
            "{refused}"
        );
    }

    let sources: Vec<_> = ips
        .iter()
        .zip(["192.0.2.1\n", "192.0.2.2\n"])
        .map(|(url, bytes)| {
            let body = ObjectRef::of(bytes.as_bytes());
            let mut stage = store.stage(&body).unwrap();
            stage.write_chunk(bytes.as_bytes()).unwrap();
            stage.finish(&store).unwrap();
            crate::cluster::corpus::CorpusAuxSource {
                url: url.clone(),
                body,
                fetched_at: 1_800_000_000,
            }
        })
        .collect();
    let reversed = vec![sources[1].clone(), sources[0].clone()];
    primary
        .set_node_corpus_primary(Arc::clone(&store), artifact(), reversed)
        .unwrap();
    assert_eq!(
        primary.node_corpus_generation(),
        None,
        "a wrong order published"
    );
    primary
        .set_node_corpus_primary(Arc::clone(&store), artifact(), sources)
        .unwrap();
    assert!(primary.node_corpus_generation().is_some());
    store
        .manifest_for_artifact(&artifact().artifact_hash)
        .unwrap()
        .verify_auxiliary(&ips)
        .unwrap();
}

#[test]
fn live_secondary_preflight_spills_only_changed_sources_until_retirement() {
    use crate::cli::commands::start::{preflight_polled_manifest, preflight_received_manifest};

    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let store = Arc::new(CorpusStore::open(&master).unwrap());
    let urls = [
        "https://origin.example.test/a",
        "https://origin.example.test/b",
    ];
    let mut config = crate::config::schema::ConfigV1::test_scaffold();
    config.lists.sources = urls.iter().map(|url| (*url).to_owned()).collect();
    let plan = plan(&urls);
    let retained = b"kept.example\nshared.example\n";
    let first = manifest(&store, &plan, &[retained, b"old.example\n"]);
    store
        .mark_active(&first.generation, &first.artifact)
        .unwrap();
    let initial = preflight_received_manifest(&master, &config, &first, false)
        .unwrap()
        .unwrap();
    let mut live = manager(plan.clone(), Arc::new(FilterEngine::new()));
    live.set_node_corpus_secondary(store.clone(), first)
        .unwrap();
    assert_eq!(
        live.adopt_secondary(&initial, &initial.fingerprint),
        Some(3)
    );
    drop(initial);
    let prior = live.secondary_inputs().unwrap();

    let next = manifest(&store, &plan, &[retained, b"new.example\nshared.example\n"]);
    let prepare = |active| {
        preflight_polled_manifest(&master, &config, &next, active, Some(&prior))
            .unwrap()
            .unwrap()
    };
    fail_nth_shard_spill_write_for_test(3);
    let candidate = prepare(true);
    assert!(fail_shard_spill_write_for_test());
    assert_eq!(candidate.filter.domain_count(), 3);
    let bits = |filter: &FilterEngine, domain: &str| {
        filter
            .installed_shard(FilterEngine::shard_index(domain))
            .iter()
            .find_map(|(name, mask)| (name == domain).then_some(mask))
    };
    assert_eq!(bits(&candidate.filter, "shared.example"), Some(3));
    assert_eq!(bits(&candidate.filter, "new.example"), Some(2));
    assert_eq!(bits(&candidate.filter, "old.example"), None);
    assert_eq!(bits(&live.filter, "old.example"), Some(2));

    fail_nth_shard_spill_write_for_test(5);
    assert_eq!(prepare(false).filter.domain_count(), 3);
    assert!(fail_shard_spill_write_for_test());

    drop(live);
    assert!(prior.inputs.upgrade().is_none());
    assert!(prior.filter.upgrade().is_none());
    fail_nth_shard_spill_write_for_test(5);
    assert_eq!(prepare(true).filter.domain_count(), 3);
    assert!(fail_shard_spill_write_for_test());
}

#[tokio::test]
async fn verified_secondary_requires_exact_manifest_and_fingerprint_and_keeps_history() {
    use crate::cli::commands::start::ListsFingerprint;
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let url = "https://origin.example.test/rules";
    let plan = plan(&[url]);
    let first = manifest(&store, &plan, &[b"blocked.example\n"]);
    store
        .mark_active(&first.generation, &first.artifact)
        .unwrap();
    let make = |manifest| {
        let mut m = manager(plan.clone(), Arc::new(FilterEngine::new()));
        m.set_node_corpus_secondary(store.clone(), manifest)
            .unwrap();
        m
    };
    let mut origin = make(first.clone());
    origin.refresh_with_mode(RefreshMode::CacheOnly).await;
    let mut config = crate::config::schema::ConfigV1::test_scaffold();
    let fingerprint = |cfg: &crate::config::schema::ConfigV1| {
        ListsFingerprint::compute(cfg, &plan, &SourceTokenMap::default(), root.path())
    };
    let input = fingerprint(&config);
    let prepared = origin.prepared_secondary(input.clone()).unwrap();
    drop(origin);
    let mut next = make(first.clone());
    config.lists.max_entries += 1;
    assert_eq!(next.adopt_secondary(&prepared, &fingerprint(&config)), None);
    assert_eq!(next.filter.domain_count(), 0);
    let different = manifest(&store, &plan, &[b"changed.example\n"]);
    let mut mismatch = make(different);
    assert_eq!(mismatch.adopt_secondary(&prepared, &input), None);
    assert_eq!(mismatch.filter.domain_count(), 0);
    let mut history = (*next.status_registry.status_for_url(url).unwrap()).clone();
    let last = Some(OffsetDateTime::now_utc());
    history.last_refresh_at = last;
    next.status_registry.update_for_url(url, history);
    assert_eq!(next.adopt_secondary(&prepared, &input), Some(1));
    assert_serves(&next, 1);
    let snapshot = next.status_registry.consistent_snapshot();
    assert_eq!(snapshot.domain_count, 1);
    assert_eq!(snapshot.rows[0].1.entries, 1);
    assert_eq!(snapshot.rows[0].1.last_refresh_at, last);
    assert_eq!(next.adopt_secondary(&prepared, &input), None);
    std::fs::remove_file(store.object_path(&first.sources[0].body.sha256).unwrap()).unwrap();
    assert!(next.verify_node_corpus().is_err());
}

#[tokio::test(start_paused = true)]
async fn secondary_preflight_expires_only_the_matching_candidate() {
    use crate::cli::commands::start::ListsFingerprint;
    use crate::filter::operator_rules::{CompileAdmission, RuleCompileLimits};
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(CorpusStore::open(&root.path().join("config.toml")).unwrap());
    let plan = plan(&["https://origin.example.test/rules"]);
    let fingerprint = ListsFingerprint::compute(
        &crate::config::schema::ConfigV1::test_scaffold(),
        &plan,
        &SourceTokenMap::default(),
        root.path(),
    );
    let mut origin = manager(plan.clone(), Arc::new(FilterEngine::new()));
    let first = manifest(&store, &plan, &[b"first.example\n"]);
    origin
        .set_node_corpus_secondary(store.clone(), first.clone())
        .unwrap();
    origin.refresh_with_mode(RefreshMode::CacheOnly).await;
    let limits = RuleCompileLimits::default();
    let runtime = Arc::new(crate::operator_rules::PolicyCandidateRuntime::new(
        CompileAdmission::new(limits.max_compiled_bytes_total, 1).unwrap(),
    ));
    let stage = |secs| {
        runtime.stage_secondary(
            origin.prepared_secondary(fingerprint.clone()).unwrap(),
            Duration::from_secs(secs),
        )
    };
    stage(2);
    tokio::task::yield_now().await;
    stage(10);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(runtime.take_secondary("different generation").is_none());
    assert!(runtime.take_secondary(&first.generation).is_some());
    assert!(runtime.take_secondary(&first.generation).is_none());
    stage(2);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(runtime.take_secondary(&first.generation).is_none());
}

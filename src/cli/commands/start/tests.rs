use super::reload::*;
use super::*;
use std::collections::BTreeMap;

use crate::config::schema::{ConfigV1, Profile};
use crate::config::settings::DnssecMode;

#[test]
fn node_rename_is_live_but_identity_change_requires_restart() {
    let mut config = ConfigV1::test_scaffold();
    config.node.ensure_identity().unwrap();
    let baseline = RestartOnlyRuntimeFingerprint::from_config(&config).unwrap();
    config.node.name = Some("renamed node".into());
    assert_eq!(
        baseline,
        RestartOnlyRuntimeFingerprint::from_config(&config).unwrap()
    );
    config.node.id = Some(crate::config::schema::node::generate_node_id().unwrap());
    assert_eq!(
        baseline.changed_sections(&RestartOnlyRuntimeFingerprint::from_config(&config).unwrap()),
        ["node identity"]
    );
}

#[test]
fn query_bound_change_requires_restart() {
    let mut config = ConfigV1::test_scaffold();
    let baseline = RestartOnlyRuntimeFingerprint::from_config(&config).unwrap();
    config.server.max_in_flight_queries += 1;
    assert_eq!(
        baseline.changed_sections(&RestartOnlyRuntimeFingerprint::from_config(&config).unwrap()),
        ["server startup fields"]
    );
}

#[test]
fn node_control_listener_change_requires_restart() {
    let mut config = ConfigV1::test_scaffold();
    let baseline = RestartOnlyRuntimeFingerprint::from_config(&config).unwrap();
    config.node.control_listen = Some("127.0.0.1:8443".parse().unwrap());
    assert_eq!(
        baseline.changed_sections(&RestartOnlyRuntimeFingerprint::from_config(&config).unwrap()),
        ["node control listener"]
    );
}

#[cfg(feature = "cluster")]
#[test]
fn modern_ip_only_primary_keeps_periodic_manager_and_reloadable_ip_policy() {
    let mut config = ConfigV1::test_scaffold();
    config.cluster.enabled = true;
    config.cluster.membership_version = Some(1);
    config.cluster.role = crate::config::schema::ClusterRole::Primary;
    config.ip_blocklists.enabled = true;
    config.ip_blocklists.sources = vec!["https://list.example.test/ips".into()];
    assert!(modern_primary_auxiliary(&config));
    let baseline = RestartOnlyRuntimeFingerprint::from_config(&config).unwrap();
    config.ip_blocklists.inline.push("192.0.2.1".into());
    assert_eq!(
        baseline,
        RestartOnlyRuntimeFingerprint::from_config(&config).unwrap()
    );
    config.cluster.role = crate::config::schema::ClusterRole::Secondary;
    assert!(!modern_primary_auxiliary(&config));
}

#[test]
fn restart_only_fingerprint_tracks_only_boot_built_runtime_sections() {
    let mut config = ConfigV1::test_scaffold();
    let baseline = RestartOnlyRuntimeFingerprint::from_config(&config).unwrap();

    config.upstream.timeout_ms += 1;
    config.server.allow_from.push("127.0.0.0/8".into());
    config.server.enforce_device_mac = !config.server.enforce_device_mac;
    config.tracking.query_log_enabled = !config.tracking.query_log_enabled;
    config.api.token_hash = Some("replacement".into());
    config.security.rrl.responses_per_second += 1;
    config.security.rate_limit.burst += 1;
    config.security.tunneling.window_secs += 1;
    config.local_dns.ttl_secs += 1;
    let hot_reloadable = RestartOnlyRuntimeFingerprint::from_config(&config).unwrap();
    assert_eq!(baseline, hot_reloadable);

    config.server.tcp_timeout_secs += 1;
    config.custom_list_limits.max_file_bytes += 1;
    config.cache.max_entries += 1;
    config.tracking.top_n_limit += 1;
    config.socket.path.push("replacement");
    config.api.metrics_enabled = !config.api.metrics_enabled;
    config.ip_blocklists.enabled = !config.ip_blocklists.enabled;
    config.anti_bypass.enabled = !config.anti_bypass.enabled;
    config.security.rrl.enabled = !config.security.rrl.enabled;
    config.resource_budget.tick_secs += 1;
    config.cluster.enabled = !config.cluster.enabled;
    let restart_only = RestartOnlyRuntimeFingerprint::from_config(&config).unwrap();
    assert_eq!(
        baseline.changed_sections(&restart_only),
        [
            "server startup fields",
            "custom_list_limits",
            "cache",
            "tracking runtime",
            "socket",
            "api runtime",
            "ip_blocklists",
            "anti_bypass",
            "security enabled flags",
            "resource_budget",
            "cluster",
        ]
    );
}

/// `[local_dns]` applies on reload, so no field of it may reject a
/// reload. A global record added from the CLI used to freeze every later
/// reload until a restart.
#[test]
fn local_dns_change_is_not_restart_only() {
    use crate::config::settings::{LocalDnsRecord, LocalDnsRecordType};

    let mut config = ConfigV1::test_scaffold();
    let baseline = RestartOnlyRuntimeFingerprint::from_config(&config).unwrap();
    config.local_dns.records.push(LocalDnsRecord {
        domain: "nas.example".into(),
        record_type: LocalDnsRecordType::A,
        value: "192.0.2.50".into(),
        match_subdomains: true,
        ttl_secs: Some(60),
    });
    config.local_dns.ttl_secs += 1;
    config.local_dns.dynamic_ttl_secs += 1;
    config.local_dns.nodata_for_missing_types = !config.local_dns.nodata_for_missing_types;
    let candidate = RestartOnlyRuntimeFingerprint::from_config(&config).unwrap();
    assert!(
        baseline.changed_sections(&candidate).is_empty(),
        "{:?}",
        baseline.changed_sections(&candidate)
    );
}

fn test_compile_admission() -> Arc<crate::operator_rules::PolicyCandidateRuntime> {
    Arc::new(crate::operator_rules::PolicyCandidateRuntime::new(
        crate::filter::operator_rules::CompileAdmission::new(
            RuleCompileLimits::HARD_CEILINGS.max_compiled_bytes_total * 2,
            1,
        )
        .unwrap(),
    ))
}

#[tokio::test]
async fn failed_dns_bind_does_not_attest_the_runtime_capability() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    std::fs::write(&master, runtime_gate_master("[]", 5_000_000, false)).unwrap();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut config =
        crate::config::loader::load_current_config(&master, time::OffsetDateTime::now_utc())
            .unwrap()
            .config;
    config.server.listen = occupied.local_addr().unwrap();
    let pid_file = root.path().join("daemon.pid");
    let lease = crate::config::runtime_lease::acquire_for_daemon(&master).unwrap();

    let error = run_start(
        &config,
        &crate::config::custom_list::CustomListStore::new(),
        &master,
        &pid_file,
        None,
        lease,
        RuntimeCapabilityAttestation::AuthoritativeSchema5Tree,
        signal(SignalKind::hangup()).unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::AddrInUse),
        "{error:#}"
    );
    let error = crate::config::runtime_lease::acquire_for_offline_operation(&master).unwrap_err();
    assert!(error.to_string().contains("LeaseCapabilityMissing"));
}

#[test]
fn safe_mode_dns_ready_does_not_attest_the_authoritative_tree() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("missing.toml");
    let lease = crate::config::runtime_lease::acquire_for_daemon(&master).unwrap();

    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = tcp.local_addr().unwrap();
    let udp = std::net::UdpSocket::bind(address).unwrap();
    attest_runtime_capability_after_dns_ready(
        &lease,
        RuntimeCapabilityAttestation::Disabled,
        safe_mode_config().schema_version,
    )
    .unwrap();
    drop((tcp, udp, lease));

    let error = crate::config::runtime_lease::acquire_for_offline_operation(&master).unwrap_err();
    assert!(error.to_string().contains("LeaseCapabilityMissing"));
}

#[test]
fn a_boot_on_the_copy_does_not_attest_the_authoritative_tree() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("missing.toml");
    let lease = crate::config::runtime_lease::acquire_for_daemon(&master).unwrap();
    let boot = LastGoodBoot {
        first_error: "broken".into(),
        revision: "revision".into(),
        refreshed_at: 0,
    };
    attest_runtime_capability_after_dns_ready(
        &lease,
        RuntimeCapabilityAttestation::LastKnownGoodCopy(&boot),
        safe_mode_config().schema_version,
    )
    .unwrap();
    drop(lease);

    let error = crate::config::runtime_lease::acquire_for_offline_operation(&master).unwrap_err();
    assert!(error.to_string().contains("LeaseCapabilityMissing"));
}

#[test]
fn policy_recovery_runs_before_config_validation() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    std::fs::write(&master, b"[broken").unwrap();
    let fence = root
        .path()
        .join(crate::config::migration_journal::TXN_DIR_NAME);
    std::fs::create_dir(&fence).unwrap();
    std::fs::set_permissions(&fence, std::fs::Permissions::from_mode(0o700)).unwrap();
    let marker = fence.join("format2.setup");
    std::fs::write(&marker, b"2\n").unwrap();
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).unwrap();

    assert!(crate::config::loader::load_config(&master, time::OffsetDateTime::UNIX_EPOCH).is_err());
    recover_policy_transaction_before_load(&master).unwrap();

    assert!(!fence.exists());
    assert!(crate::config::loader::load_config(&master, time::OffsetDateTime::UNIX_EPOCH).is_err());
}

#[test]
fn unresolved_legacy_recovery_refuses_startup_without_loading_config() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    let original = b"[broken";
    std::fs::write(&master, original).unwrap();
    let fence = root
        .path()
        .join(crate::config::migration_journal::TXN_DIR_NAME);
    std::fs::create_dir(&fence).unwrap();
    std::fs::set_permissions(&fence, std::fs::Permissions::from_mode(0o700)).unwrap();

    let error = recover_policy_transaction_before_load(&master)
        .unwrap_err()
        .to_string();

    assert!(error.contains("v3-to-v4 migration"), "{error}");
    assert!(fence.exists());
    assert_eq!(std::fs::read(&master).unwrap(), original);
}

#[test]
fn boot_recovery_error_names_kept_fence_and_next_step() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    std::fs::write(&master, b"[broken").unwrap();
    let fence = root
        .path()
        .join(crate::config::migration_journal::TXN_DIR_NAME);
    std::fs::create_dir(&fence).unwrap();
    std::fs::set_permissions(&fence, std::fs::Permissions::from_mode(0o700)).unwrap();
    let marker = fence.join("format2.setup");
    std::fs::write(&marker, b"x\n").unwrap();
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).unwrap();

    let error = format!(
        "{:#}",
        recover_policy_transaction_before_load(&master).unwrap_err()
    );

    assert!(
        error.contains("policy-transaction recovery failed before start"),
        "{error}"
    );
    assert!(error.contains("invalid format2 setup marker"), "{error}");
    assert!(error.contains(&fence.display().to_string()), "{error}");
    assert!(error.contains("Do not delete it"), "{error}");
    assert!(error.contains("reset-failed"), "{error}");
    assert!(fence.exists());
}

#[test]
fn boot_recovery_error_without_fence_does_not_name_it() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    std::fs::write(&master, b"[broken").unwrap();
    // A temp root is its own state directory; a file blocks the receipt store.
    std::fs::write(
        root.path()
            .join(crate::config::policy_transaction::RECEIPT_DIR),
        b"",
    )
    .unwrap();

    let error = format!(
        "{:#}",
        recover_policy_transaction_before_load(&master).unwrap_err()
    );

    assert!(
        error.contains("policy-transaction recovery failed before start"),
        "{error}"
    );
    assert!(
        !error.contains(crate::config::migration_journal::TXN_DIR_NAME),
        "{error}"
    );
}

#[test]
fn daemon_lease_refusal_for_an_active_relocate_names_reset_failed() {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    // A temp root is its own state directory.
    std::fs::write(
        root.path().join(crate::config::relocate_receipt::ACTIVE),
        b"",
    )
    .unwrap();

    let error = format!("{:#}", acquire_daemon_lease(&master).err().unwrap());
    assert!(error.contains("RelocateInProgress"), "{error}");
    assert!(error.contains("config relocate --dry-run"), "{error}");
    assert!(
        error.contains("`systemctl reset-failed purge-warden`"),
        "{error}"
    );

    let state = std::fs::File::open(root.path()).unwrap();
    let _held = crate::config::runtime_lease::hold_for_relocate(&state, false)
        .unwrap()
        .unwrap();
    let error = format!("{:#}", acquire_daemon_lease(&master).err().unwrap());
    assert!(error.contains("NodeNotOffline"), "{error}");
    assert!(!error.contains("reset-failed"), "{error}");
}

/// The raw lease call in the daemon start would drop the restart steps above
/// without failing any other test.
#[test]
fn daemon_start_takes_the_lease_through_the_relocate_wrapper() {
    let main_src = include_str!("../../../main.rs");
    assert!(main_src.contains("cli::commands::start::acquire_daemon_lease(&config_path)"));
    assert!(!main_src.contains("runtime_lease::acquire_for_daemon("));
}

#[test]
fn boot_secrets_refusal_names_chmod_and_reset_failed() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("secrets.toml");
    std::fs::write(&path, b"token = \"x\"\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

    let error = format!("{:#}", load_boot_secrets(&path).unwrap_err());
    assert!(error.contains("secrets file rejected"), "{error}");
    assert!(error.contains("chmod 0600"), "{error}");
    assert!(
        error.contains("`systemctl reset-failed purge-warden`"),
        "{error}"
    );
}

// ── shared list-manager wiring ───────────────────────────────────

fn wiring_blocklist(id: &str, url: &str, enabled: bool) -> crate::config::schema::Blocklist {
    crate::config::schema::Blocklist {
        id: crate::config::schema::Id::new(id).unwrap(),
        display_name: id.to_string(),
        url: url.to_string(),
        format: crate::config::schema::BlocklistFormat::Hosts,
        update_interval_hours: None,
        max_entries: None,
        enabled,
        auth_token_ref: None,
        base: crate::config::schema::BlocklistBase::Deny,
        trust: crate::config::schema::BlocklistTrust::RemoteUnsigned,
        accept_unsigned_allow: false,
        max_consecutive_failures: 7,
    }
}

/// A source string reaches the manager in three shapes depending on
/// how the operator pinned the list, and all three have to resolve
/// back to the same row — the bearer-token fallback, the declared
/// parse format and the retry state machine all key on this map.
#[test]
fn build_source_maps_keys_every_shape_a_source_arrives_in() {
    let lists = vec![wiring_blocklist(
        "privacy-tracking",
        "https://lists.example.test/tracking.txt",
        true,
    )];
    let plan = crate::lists::source_key::ResolvedSourcePlan::build(
        &crate::lists::catalog::Catalog::fallback(),
        &[],
        &lists,
        &BTreeMap::new(),
    )
    .expect("source plan");
    let (by_source, formats, caps) = plan.manager_source_maps();

    let id = crate::config::schema::Id::new("privacy-tracking").unwrap();
    for key in [
        "https://lists.example.test/tracking.txt",
        "privacy/tracking",
        "privacy-tracking",
    ] {
        assert_eq!(
            by_source.get(key),
            Some(&(id.clone(), 7u32)),
            "{key} must resolve to the canonical id and its own threshold"
        );
        assert_eq!(
            formats.get(key),
            Some(&crate::lists::detector::ListFormat::Hosts),
            "{key} must carry the declared parse format"
        );
        assert_eq!(caps.get(key), Some(&20_000_000));
    }
}

/// An omitted format must stay absent rather than resolve to a
/// guess: absence is what leaves the parse dispatch on content
/// auto-detection. A disabled row is not refreshed, so it has no
/// business in either map.
#[test]
fn build_source_maps_omits_undeclared_formats_and_disabled_rows() {
    let mut plain = wiring_blocklist("ads-basic", "https://lists.example.test/ads.txt", true);
    plain.format = crate::config::schema::BlocklistFormat::Domains;
    let off = wiring_blocklist("ads-off", "https://lists.example.test/off.txt", false);
    let plan = crate::lists::source_key::ResolvedSourcePlan::build(
        &crate::lists::catalog::Catalog::fallback(),
        &[],
        &[plain, off],
        &BTreeMap::new(),
    )
    .expect("source plan");
    let (by_source, formats, caps) = plan.manager_source_maps();

    assert!(by_source.contains_key("https://lists.example.test/ads.txt"));
    assert!(
        !formats.contains_key("https://lists.example.test/ads.txt"),
        "a `domains` row must leave the format map untouched"
    );
    assert!(
        !by_source.contains_key("https://lists.example.test/off.txt"),
        "a disabled row is never refreshed and must not be mapped"
    );
    assert_eq!(
        caps.get("https://lists.example.test/ads.txt"),
        Some(&20_000_000)
    );
}

#[test]
fn declared_empty_plan_is_rejected_but_partial_and_operator_empty_plans_are_not() {
    let catalog =
        crate::lists::catalog::Catalog::from_entries(vec![crate::lists::catalog::CatalogEntry {
            scope: "team".to_string(),
            topic: Some("live".to_string()),
            name: "Live".to_string(),
            url: "https://lists.test/live.txt".to_string(),
            entries: 1,
            updated_at: String::new(),
            format: crate::config::schema::BlocklistFormat::Domains,
        }]);
    let mut partial_config = ConfigV1::test_scaffold();
    partial_config.lists.sources = vec!["team/live".to_string(), "team/orphan".to_string()];
    let partial = ResolvedSourcePlan::build(
        &catalog,
        &partial_config.lists.sources,
        &partial_config.blocklists,
        &partial_config.profiles,
    )
    .unwrap();
    assert!(
        !rejects_declared_empty_plan(&partial_config, &partial),
        "an unmatched legacy source retains its warning-only compatibility while another source is usable"
    );

    let mut broken_config = ConfigV1::test_scaffold();
    broken_config.lists.sources = vec!["team/orphan".to_string()];
    let broken = ResolvedSourcePlan::build(
        &catalog,
        &broken_config.lists.sources,
        &broken_config.blocklists,
        &broken_config.profiles,
    )
    .unwrap();
    assert!(broken.is_empty());
    assert!(
        rejects_declared_empty_plan(&broken_config, &broken),
        "a catalog outage or empty catalog must not clear a live generation"
    );

    let empty_config = ConfigV1::test_scaffold();
    assert!(
        !rejects_declared_empty_plan(&empty_config, &ResolvedSourcePlan::default()),
        "only a genuinely empty configuration may request ClearedNoSources"
    );
}

fn wiring_for(config: &ConfigV1, config_path: &Path, wb: ListStateWriteback) -> ManagerWiring {
    let plan = crate::lists::source_key::ResolvedSourcePlan::build(
        &crate::lists::catalog::Catalog::fallback(),
        &config.lists.sources,
        &config.blocklists,
        &config.profiles,
    )
    .expect("source plan");
    let bits = crate::lists::source_key::SourceBitMap::from_plan(&plan).expect("bit assignment");
    let masks = bits.project_policy(&config.blocklists, &config.profiles);
    ManagerWiring::from_config(
        config,
        config_path,
        &plan,
        config_path.parent().unwrap().to_path_buf(),
        masks,
        wb,
    )
}

/// Every field must be derived, not defaulted. The destructuring is
/// the assertion: a field added to `ManagerWiring` and left out of
/// `from_config` stops this compiling, which is the only thing that
/// caught the last three setters after they were added at one site
/// and forgotten at the other two.
#[test]
fn manager_wiring_derives_every_field_from_config() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    let mut config = ConfigV1::test_scaffold();
    config.blocklists = vec![wiring_blocklist(
        "privacy-tracking",
        "https://lists.example.test/tracking.txt",
        true,
    )];
    config.lists.max_total_domains = 4_242_424;
    config.lists.shrink_guard_enabled = true;
    config.lists.shrink_guard_max_drop_pct = 33;

    let ManagerWiring {
        source_trust,
        bridge_config_dir,
        policy_masks,
        shrink_guard_enabled,
        shrink_guard_max_drop_pct,
        max_total_domains,
        source_to_blocklist,
        source_to_format,
        source_to_max_entries,
        list_state,
        list_state_path: state_path,
        schedule_state,
        schedule_state_path,
        schedule_state_allows_legacy_seed,
    } = wiring_for(&config, &config_path, ListStateWriteback::Persist);

    assert!(shrink_guard_enabled);
    assert_eq!(shrink_guard_max_drop_pct, 33);
    assert_eq!(max_total_domains, 4_242_424);
    assert!(!source_to_blocklist.is_empty(), "token fallback needs this");
    assert!(!source_to_format.is_empty(), "parse dispatch needs this");
    assert!(
        !source_to_max_entries.is_empty(),
        "per-source caps need this"
    );
    assert_eq!(state_path, Some(list_state_path(&config_path)));
    assert!(schedule_state.schedules.is_empty());
    assert_eq!(
        schedule_state_path,
        Some(list_schedule_state_path(&config_path))
    );
    assert!(schedule_state_allows_legacy_seed);
    assert_eq!(bridge_config_dir.as_path(), dir.path());
    // Bound so the pattern stays exhaustive; these carry no cheap
    // assertion of their own.
    let _ = (source_trust, policy_masks, list_state);
}

#[test]
fn corrupt_schedule_sidecar_suppresses_compatibility_seeding() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    let schedule_path = list_schedule_state_path(&config_path);
    std::fs::create_dir_all(schedule_path.parent().unwrap()).unwrap();
    std::fs::write(&schedule_path, "[schedules.bad]\noutcome = \"success\"\n").unwrap();

    let wiring = wiring_for(
        &ConfigV1::test_scaffold(),
        &config_path,
        ListStateWriteback::Persist,
    );

    assert!(wiring.schedule_state.schedules.is_empty());
    assert!(!wiring.schedule_state_allows_legacy_seed);
}

#[test]
fn schema4_row_cap_reaches_manager_through_shared_wiring() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    let mut config = ConfigV1::test_scaffold();
    config.schema_version = 4;
    config.lists.max_entries = 10;
    let mut row = wiring_blocklist("ads", "https://lists.example.test/ads.txt", true);
    row.max_entries = Some(3);
    config.blocklists = vec![row];
    let plan = crate::lists::source_key::ResolvedSourcePlan::build_for_schema(
        &crate::lists::catalog::Catalog::fallback(),
        &config.lists.sources,
        &config.blocklists,
        &config.profiles,
        crate::lists::source_key::RowControlDefaults {
            max_entries: config.lists.max_entries,
            update_interval_secs: config.lists.update_interval_secs,
        },
        config.schema_version,
    )
    .unwrap();
    let bits = crate::lists::source_key::SourceBitMap::from_plan(&plan).unwrap();
    let masks = bits.project_policy(&config.blocklists, &config.profiles);
    let mut mgr = crate::lists::manager::ListManager::with_plan_and_tokens(
        reqwest::Client::new(),
        std::sync::Arc::new(crate::filter::FilterEngine::new()),
        plan.clone(),
        std::time::Duration::from_secs(3600),
        bits,
        crate::lists::source_key::SourceTokenMap::default(),
        config.lists.max_body_bytes,
        config.lists.max_entries,
        None,
    );
    ManagerWiring::from_config(
        &config,
        &config_path,
        &plan,
        dir.path().to_path_buf(),
        masks,
        ListStateWriteback::ReadOnly,
    )
    .apply(&mut mgr);
    assert_eq!(
        mgr.source_max_entries_for("https://lists.example.test/ads.txt"),
        3
    );
}

/// The foreground refresh reads list state but must not write it
/// back — a one-shot command clobbering the counters the running
/// daemon owns is worse than a foreground run that records nothing.
#[test]
fn foreground_writeback_is_read_only_while_the_daemon_persists() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    let config = ConfigV1::test_scaffold();

    let daemon = wiring_for(&config, &config_path, ListStateWriteback::Persist);
    let foreground = wiring_for(&config, &config_path, ListStateWriteback::ReadOnly);

    assert!(daemon.list_state_path.is_some());
    assert!(foreground.list_state_path.is_none());
}

/// The shared wiring only defends anything if it is the only path.
///
/// These setters were hand-maintained at three sites; the manager's
/// constructor defaults each of them, so a site that omits one fails
/// neither the compiler nor the suite — it just degrades, silently,
/// from the first reload on. Pinning that each appears exactly once
/// in `start.rs` and `reload.rs` together, inside `ManagerWiring::apply`,
/// and never in the foreground refresh, is what makes the next omission
/// impossible rather than merely discouraged.
#[test]
fn shared_manager_setters_have_exactly_one_call_site() {
    let daemon_src = [include_str!("../start.rs"), include_str!("reload.rs")].concat();
    let update_src = include_str!("../update.rs");
    assert!(
        update_src.contains("async fn refresh_foreground_filter("),
        "the foreground refresh left update.rs; scan the file that has it now"
    );
    for setter in [
        "local_bridge",
        "list_policy",
        "shrink_guard",
        "max_total_domains",
        "source_blocklist_map",
        "source_format_map",
        "source_max_entries",
        "list_state",
    ] {
        // Assembled at runtime so the needle cannot match itself in
        // the source text it is scanning.
        let needle = format!("mgr.set_{setter}(");
        assert_eq!(
            daemon_src.matches(&needle).count(),
            1,
            "{needle} must have exactly one call site, inside ManagerWiring::apply"
        );
        assert_eq!(
            update_src.matches(&needle).count(),
            0,
            "the foreground refresh must reach {needle} through ManagerWiring::apply"
        );
    }
}

// ── N1 — the drop is loud at boot too ────────────────────────────
//
// There is no second emitter here, and that is a measured decision
// rather than an omission. `main.rs` loads the config BEFORE
// `init_tracing` (it needs `server.log_level` out of it), so the
// validator's WARN from that load really is dropped — but
// `run_start` then calls `collect_loaded_files` for the audit Boot
// record, which runs a second full `load_config` with the subscriber
// already installed. That is what puts every validator audit WARN on
// the boot log.
//
// A dedicated re-emitter was written here first and deleted after
// running the daemon: it printed the whole paragraph TWICE at every
// start. Verified by booting the debug binary on 127.0.0.1:15353
// with `enabled = true, extra_domains = []` — the log carries the
// anti-bypass line and `PROFILE_CONTRIBUTES_NO_TAGS`, neither of
// which has any emitter outside the validator.
//
// The residual fragility is real but systemic, not specific to this
// warning: boot visibility for ALL of them rides on that audit-path
// load. Guarding one warning with a bespoke emitter while twelve
// others stay exposed buys inconsistency, not safety. Flagged at the
// call site; the general fix belongs in its own change.

fn cfg_with_anti_bypass(enabled: bool, domains: &[&str]) -> ConfigV1 {
    let mut c = ConfigV1::test_scaffold();
    c.anti_bypass.enabled = enabled;
    c.anti_bypass.extra_domains = domains.iter().map(|d| d.to_string()).collect();
    c
}

/// Safe mode inherits `AntiBypassConfig::default()` — off, empty — so
/// it does not trip the toothless-anti-bypass predicate. Safe mode
/// REFUSEs every query, so nothing bypasses anything, and the config it
/// reports says so. Pinned so the next person to touch safe mode sees
/// the coupling.
#[test]
fn safe_mode_carries_no_toothless_anti_bypass() {
    use crate::config::schema::validator::anti_bypass_has_no_domain_source;
    assert!(
        !anti_bypass_has_no_domain_source(&safe_mode_config()),
        "safe mode carries AntiBypassConfig::default() — off, empty"
    );
    // Control: the predicate is not vacuously false.
    assert!(anti_bypass_has_no_domain_source(&cfg_with_anti_bypass(
        true,
        &[]
    )));
    assert!(!anti_bypass_has_no_domain_source(&cfg_with_anti_bypass(
        true,
        &["doh.example.net"]
    )));
    assert!(!anti_bypass_has_no_domain_source(&cfg_with_anti_bypass(
        false,
        &[]
    )));
}

/// neutrality-07 — safe mode must not name a third-party resolver.
///
/// Safe mode used to hardcode `1.1.1.1:53`, so a recovery session sent
/// its DNS to one named company chosen by warden. It is dead
/// configuration to boot: safe mode sets `default_profile = None`, so
/// the resolver REFUSEs at level 5 and the upstream is never reached —
/// the entry exists only to satisfy the validator's non-empty check.
/// A reserved documentation address (RFC 5737 TEST-NET-1) satisfies it
/// while naming nobody and staying unroutable. See the project rules
/// §Neutrality.
#[test]
fn neutrality07_safe_mode_names_no_third_party_resolver() {
    let cfg = safe_mode_config();
    assert!(
        cfg.server.default_profile.is_none(),
        "safe mode REFUSEs every query; if this ever changes the upstream \
         below stops being unreachable and needs rethinking, not just renaming"
    );
    for probe in [
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "208.67.", "94.140.",
    ] {
        assert!(
            !cfg.upstream.servers.iter().any(|s| s.contains(probe)),
            "safe mode must not route recovery traffic to {probe}"
        );
    }
    assert!(
        !cfg.upstream.servers.is_empty(),
        "the validator refuses an empty server list, so safe mode still needs one entry"
    );
}

/// A DNSSEC mode of `off` is always accepted, on any build.
#[test]
fn check_dnssec_build_accepts_off_on_any_build() {
    let config = ConfigV1::test_scaffold(); // dnssec.mode defaults to Off
    assert!(check_dnssec_build(&config).is_ok());
}

/// Without the `dnssec` feature, a non-`off` mode is refused with an
/// actionable error (mirrors the DoQ feature bail).
#[cfg(not(feature = "dnssec"))]
#[test]
fn check_dnssec_build_errors_when_feature_off() {
    let mut config = ConfigV1::test_scaffold();
    config.dnssec.mode = DnssecMode::Validate;
    let err = check_dnssec_build(&config).unwrap_err().to_string();
    assert!(err.contains("--features dnssec"), "actionable hint: {err}");
}

/// With the `dnssec` feature, a non-`off` mode is accepted (the engine is
/// present; response-path wiring is §4.10-4).
#[cfg(feature = "dnssec")]
#[test]
fn check_dnssec_build_accepts_mode_when_feature_on() {
    let mut config = ConfigV1::test_scaffold();
    config.dnssec.mode = DnssecMode::Validate;
    assert!(check_dnssec_build(&config).is_ok());
}

/// Sprint A of `lists_categories_v2` (D1, D5) removed
/// `Profile.blocklists`. The companion helper `profiles_with_empty_lists`
/// is currently a Sprint-B-deferred stub that returns `Vec::new()`.
/// This test pins the stub behaviour: every config — empty or not —
/// yields an empty "no lists subscribed" set until Sprint B rewires
/// the function around tag intersection.
///
/// The Sprint A.5 sweep dropped the two companion tests
/// (`profiles_with_empty_lists_flags_empty_profile`,
/// `profiles_with_empty_lists_sorted_alphabetically`) because they
/// pinned the v1-shape (single explicit `Profile::default()` →
/// flagged) which the stub no longer reports. Sprint B will
/// reintroduce equivalents around the tag-intersection model.
#[test]
fn profiles_with_empty_lists_pinned_to_sprint_a_stub() {
    let mut config = ConfigV1::test_scaffold();
    config.schema_version = 4;
    config.profiles.insert("default".into(), Profile::default());
    config.profiles.insert("kids".into(), Profile::default());

    // Stub returns empty regardless of profile state.
    assert!(profiles_with_empty_lists(&config).is_empty());
}

/// an earlier release: the audit log path resolves next to the config
/// master. On the pre-S34 monolithic CT layout that places it at
/// `/var/lib/purge-warden/audit/audit.log`.
#[test]
fn audit_log_path_is_sibling_audit_dir() {
    let p = audit_log_path(Path::new("/var/lib/purge-warden/config.toml"));
    assert_eq!(p, Path::new("/var/lib/purge-warden/audit/audit.log"));
}

/// an earlier release: when the master lives under `/etc/<pkg>/`, the audit log
/// is redirected to `/var/lib/<pkg>/audit/audit.log` because `/etc` is
/// read-only under the daemon's `ProtectSystem=strict` hardening.
#[test]
fn audit_log_path_etc_master_redirects_to_var_lib() {
    let p = audit_log_path(Path::new("/etc/purge-warden/config.toml"));
    assert_eq!(p, Path::new("/var/lib/purge-warden/audit/audit.log"));
}

#[test]
fn state_dir_for_passes_through_non_etc_paths() {
    // Dev / single-file install: state beside the config.
    assert_eq!(
        state_dir_for(Path::new("/tmp/my-dev-dir")),
        Path::new("/tmp/my-dev-dir"),
    );
    assert_eq!(
        state_dir_for(Path::new("/var/lib/purge-warden")),
        Path::new("/var/lib/purge-warden"),
    );
}

#[test]
fn state_dir_for_etc_master_redirects_to_var_lib() {
    // v1 FHS layout.
    assert_eq!(
        state_dir_for(Path::new("/etc/purge-warden")),
        Path::new("/var/lib/purge-warden"),
    );
    // Any subpath under /etc/<pkg>/ still maps to /var/lib/<pkg>/.
    assert_eq!(
        state_dir_for(Path::new("/etc/purge-warden/staging")),
        Path::new("/var/lib/purge-warden"),
    );
}

/// cli-h9 defect 4: `--daemon` computed its log directory as
/// `<config-parent>/logs` instead of routing through [`state_dir_for`]
/// like the audit log, lists cache, stats snapshot and query log all
/// do. On the production layout that is `/etc/purge-warden/logs` — a
/// path under `ProtectSystem=strict`, where `open_panic_fallback_log`'s
/// `create_dir_all` takes EACCES and the daemon never launches.
///
/// The assertion is on the `/etc` master specifically: every other
/// input produced the same answer before and after the fix, so a test
/// built on a dev path would pass on the bug.
#[test]
fn daemon_log_dir_for_etc_master_lands_under_var_lib() {
    assert_eq!(
        daemon_log_dir(Path::new("/etc/purge-warden/config.toml")),
        Path::new("/var/lib/purge-warden/logs"),
    );
}

/// …and the dev workflow keeps logs beside the config. `state_dir_for`
/// is the identity outside `/etc`, so routing through it must not move
/// a repo-local or temp-dir daemon's logs.
#[test]
fn daemon_log_dir_stays_beside_a_non_etc_config() {
    assert_eq!(
        daemon_log_dir(Path::new("/tmp/my-dev-dir/config.toml")),
        Path::new("/tmp/my-dev-dir/logs"),
    );
    assert_eq!(
        daemon_log_dir(Path::new("/var/lib/purge-warden/config.toml")),
        Path::new("/var/lib/purge-warden/logs"),
    );
}

// §4.24 Phase 2 P2-B: the former `build_source_tokens_*` tests
// moved to `lists::source_key::tests::token_map_*` when the helper
// graduated into `SourceTokenMap::build`. They cover the same
// kebab→slash key shape AND the new typed v1-id lookup.

/// H-22: a freshly created `daemon-stderr.log` lands at mode 0o600,
/// not the umask-default 0o644 — panic output may carry config
/// fragments or stack frames that should not be readable by other
/// local users.
#[test]
fn panic_fallback_log_created_with_mode_0o600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let (_file, path) = open_panic_fallback_log(dir.path()).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "daemon-stderr.log mode = {mode:o}, want 600");
}

/// H-22: an existing `daemon-stderr.log` at a wider mode (e.g. left
/// behind by an earlier build before this fix) is forced back to
/// 0o600 on the next daemon boot. `OpenOptions::mode` only affects
/// creation, so the explicit `set_permissions` call is what closes
/// the upgrade path.
#[test]
fn panic_fallback_log_existing_file_forced_to_0o600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("daemon-stderr.log");
    std::fs::write(&path, b"prior boot output\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let pre_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(pre_mode, 0o644, "test setup mode = {pre_mode:o}, want 644");

    let (_file, _path) = open_panic_fallback_log(dir.path()).unwrap();

    let post_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        post_mode, 0o600,
        "post-open mode = {post_mode:o}, want 600 (existing file should be re-chmod'd)"
    );
}

/// H-22: the helper creates the log directory if missing — daemon
/// boot must not fail just because `<config_dir>/logs/` does not
/// exist yet on first start.
#[test]
fn panic_fallback_log_creates_missing_directory() {
    let parent = tempfile::tempdir().unwrap();
    let nested = parent.path().join("nested").join("logs");
    assert!(!nested.exists());
    let (_file, path) = open_panic_fallback_log(&nested).unwrap();
    assert!(nested.exists(), "log dir should be created");
    assert!(path.exists(), "log file should be created");
}

/// The refusal has to name the flag, say what it actually did, and
/// point at the verb that works — it is the only explanation an
/// operator whose script just broke will get.
#[test]
fn blocklist_flag_refusal_names_the_flag_and_the_replacement() {
    let msg = START_BLOCKLIST_FLAG_RETIRED;
    assert!(msg.contains("--blocklist"), "must name the flag: {msg}");
    assert!(
        msg.contains("warden blocklist import-local"),
        "must name the verb that loads a local file: {msg}"
    );
    assert!(
        msg.contains("--kind"),
        "the suggested command must be one that actually runs: {msg}"
    );
}

/// What a reload reads in these tests: no runtime, resolver, stats, security
/// layer or cluster. The audit log is `audit.log` beside the config.
struct ReloadFixture {
    config_path: PathBuf,
    client: reqwest::Client,
    filter: Arc<FilterEngine>,
    candidate_runtime: Arc<crate::operator_rules::PolicyCandidateRuntime>,
    audit_writer: AuditWriter,
    api_token_hash: Arc<arc_swap::ArcSwap<Option<String>>>,
    acl_handle: Arc<arc_swap::ArcSwapOption<Vec<crate::config::cidr::Cidr>>>,
    registry: Arc<ListStatusRegistry>,
    notification_tx: tokio::sync::broadcast::Sender<crate::ipc::protocol::IpcNotification>,
    list_cmd_tx_swap: Arc<arc_swap::ArcSwap<ListManagerEndpoint>>,
}

impl ReloadFixture {
    fn new(config_path: PathBuf) -> Self {
        Self {
            client: reqwest::Client::new(),
            filter: Arc::new(FilterEngine::new()),
            candidate_runtime: test_compile_admission(),
            audit_writer: AuditWriter::open(config_path.with_file_name("audit.log")).unwrap(),
            api_token_hash: Arc::new(arc_swap::ArcSwap::from_pointee(None)),
            acl_handle: Arc::new(arc_swap::ArcSwapOption::empty()),
            registry: Arc::new(ListStatusRegistry::new(&[])),
            notification_tx: tokio::sync::broadcast::channel(8).0,
            list_cmd_tx_swap: Arc::new(arc_swap::ArcSwap::from_pointee(
                ListManagerEndpoint::EmptyStable,
            )),
            config_path,
        }
    }

    fn inputs(&self) -> ReloadInputs<'_> {
        ReloadInputs {
            config_path: &self.config_path,
            list_client: &self.client,
            runtime_reload: None,
            filter: &self.filter,
            profiles: None,
            candidate_runtime: &self.candidate_runtime,
            audit_writer: &self.audit_writer,
            api_token_hash: &self.api_token_hash,
            acl_handle: &self.acl_handle,
            stats: None,
            list_status_registry: Some(&self.registry),
            notification_tx: &self.notification_tx,
            list_cmd_tx_swap: &self.list_cmd_tx_swap,
            #[cfg(feature = "cluster")]
            cluster_state: None,
            #[cfg(not(feature = "cluster"))]
            cluster_state: std::marker::PhantomData,
            security: None,
        }
    }
}

/// The signal loop on `fixture`, with no operator jobs and no managed restart.
async fn run_signal_loop(
    fixture: &ReloadFixture,
    state: &mut ReloadState,
    ipc_shutdown_rx: &mut mpsc::Receiver<Option<u32>>,
    ipc_reload_rx: &mut mpsc::Receiver<crate::ipc::ReloadBatch>,
    activation_rx: &mut mpsc::Receiver<ActivationRequest>,
    sigterm: &mut Signal,
    sighup: &mut Signal,
) -> anyhow::Result<SignalLoopExit> {
    #[cfg(feature = "cluster")]
    let (_managed_restart, mut managed_restart_rx) = crate::cluster::managed_restart::channel(1);
    #[cfg(not(feature = "cluster"))]
    let mut managed_restart_rx = std::marker::PhantomData;
    let sources = SignalSources {
        ipc_shutdown_rx,
        ipc_reload_rx,
        activation_rx,
        operator_jobs_handle: &mut None,
        managed_restart_rx: &mut managed_restart_rx,
        sigterm,
        sighup,
    };
    signal_loop(fixture.inputs(), state, sources, false, false).await
}

// Minimal current-schema master with a distinguishable `token_hash`
// and an empty list set, so a reload either (a) aborts at the secrets gate
// before the auth-hash store, or (b) reaches the relocated store via the
// empty-sources success path. Both arms avoid any network fetch.
fn write_reload_master(dir: &Path) -> PathBuf {
    let config_path = dir.join("config.toml");
    std::fs::write(
        &config_path,
        "schema_version = 5\n\n\
         [server]\nlisten = \"127.0.0.1:15353\"\ndefault_profile = \"default\"\n\
         allow_from = [\"10.0.0.0/24\"]\n\n\
         [api]\ntoken_hash = \"NEWHASH\"\n\n\
         [lists]\nsources = []\n\n\
         [profiles.default]\ndisplay_name = \"Default\"\n\n[upstream]\nservers = [\"192.0.2.1:53\"]\n",
    )
    .unwrap();
    config_path
}

/// start-01: a reload rejected at the secrets gate must rotate NOTHING —
/// the in-memory admin token hash stays the pre-reload value even though
/// the on-disk config carries a new one. Pins "a rejected reload changes
/// nothing" against the pre-fix ordering (store-before-secrets-gate).
#[cfg(not(feature = "cluster"))]
#[tokio::test]
async fn reload_rejected_secrets_leaves_token_hash_unchanged() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let config_path = write_reload_master(dir.path());

    // Sibling secrets file at a WIDENED mode (0644) — `load_secrets`
    // rejects any group/other access, aborting the reload at the gate.
    let secrets_path = secrets::secrets_path_for(&config_path);
    std::fs::write(&secrets_path, "x = \"y\"\n").unwrap();
    let mut perm = std::fs::metadata(&secrets_path).unwrap().permissions();
    perm.set_mode(0o644);
    std::fs::set_permissions(&secrets_path, perm).unwrap();

    let fixture = ReloadFixture::new(config_path);
    fixture
        .api_token_hash
        .store(Arc::new(Some("OLDHASH".to_string())));
    let verdict = handle_reload(fixture.inputs(), &mut ReloadState::default(), None)
        .await
        .unwrap();

    // The caller reads the same reason the audit record keeps.
    let audit = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
    let record: serde_json::Value = serde_json::from_str(audit.lines().last().unwrap()).unwrap();
    assert_eq!(record["result"], "rejected");
    let reason = record["errors"][0].as_str().unwrap();
    assert!(
        reason.contains("secrets file has permission mode"),
        "{reason}"
    );
    assert_eq!(verdict, ReloadVerdict::Rejected(reason.to_owned()));
    assert_eq!(verdict.has_schedules(), None);

    assert_eq!(
        fixture.api_token_hash.load_full().as_ref(),
        &Some("OLDHASH".to_string()),
        "a reload rejected at the secrets gate must NOT rotate the token hash"
    );
    // P0-5: the ACL store sits past the secrets gate, so a rejected reload
    // must leave the ACL untouched (still empty here) even though the
    // on-disk config carries an `allow_from`.
    assert!(
        fixture.acl_handle.load().is_none(),
        "a reload rejected at the secrets gate must NOT swap the source ACL"
    );
}

/// start-01 (no regression): a reload that passes every gate still rotates
/// the hash. With no secrets file (gate trivially passes) and empty sources,
/// the reload reaches the relocated store and the hash becomes the new one.
#[cfg(not(feature = "cluster"))]
#[tokio::test]
async fn reload_accepted_rotates_token_hash() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = write_reload_master(dir.path());
    // No secrets file → `load_secrets` returns Ok(empty); the gate passes.

    // P0-5: the ACL starts empty, so the assertion below proves the accepted
    // reload itself derived + swapped it from the on-disk `allow_from`.
    let fixture = ReloadFixture::new(config_path);
    fixture
        .api_token_hash
        .store(Arc::new(Some("OLDHASH".to_string())));
    let verdict = handle_reload(fixture.inputs(), &mut ReloadState::default(), None)
        .await
        .unwrap();

    assert_eq!(
        verdict,
        ReloadVerdict::Applied {
            has_schedules: false,
            refused: None
        }
    );
    assert_eq!(
        fixture.api_token_hash.load_full().as_ref(),
        &Some("NEWHASH".to_string()),
        "a fully-accepted reload must still rotate the token hash"
    );
    // P0-5 hot-reload: the accepted reload must live-swap the ACL from the
    // config's `allow_from = ["10.0.0.0/24"]` — the fix for the pre-sprint
    // "ACL is restart-only" bug.
    let acl = fixture
        .acl_handle
        .load_full()
        .expect("accepted reload must set the ACL");
    assert_eq!(
        acl.len(),
        1,
        "reloaded ACL must carry the single configured CIDR"
    );
}

#[tokio::test]
async fn a_failed_copy_refresh_keeps_the_reload_and_a_later_success_clears_the_reason() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = write_reload_master(dir.path());
    let blocker = dir.path().join(last_good::DIR_NAME);

    let fixture = ReloadFixture::new(config_path);
    let mut state = ReloadState::default();

    for blocked in [true, false] {
        if blocked {
            std::fs::write(&blocker, "").unwrap();
        } else {
            std::fs::remove_file(&blocker).unwrap();
        }
        fixture.api_token_hash.store(Arc::new(None));
        let hash_before = state.current_hash.clone();

        let verdict = handle_reload(fixture.inputs(), &mut state, None)
            .await
            .unwrap();

        assert_eq!(
            verdict,
            ReloadVerdict::Applied {
                has_schedules: false,
                refused: None
            }
        );
        assert_eq!(
            fixture.api_token_hash.load_full().as_ref(),
            &Some("NEWHASH".to_string()),
            "the activation stands whatever the copy does"
        );
        assert_eq!(
            fixture
                .registry
                .health()
                .copy_refresh_failed
                .load(std::sync::atomic::Ordering::Relaxed),
            blocked
        );
        // The record goes from the old hash to the new one, and the next
        // record starts from there.
        let audit = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
        let record: serde_json::Value =
            serde_json::from_str(audit.lines().last().unwrap()).unwrap();
        assert!(state.current_hash.is_some());
        assert_eq!(record["pre_hash"], serde_json::json!(hash_before));
        assert_eq!(record["post_hash"], serde_json::json!(state.current_hash));
    }
    assert!(last_good::read_copy(&fixture.config_path)
        .unwrap()
        .is_some());
}

/// The peers of a primary get a reloaded policy last: after it serves here, and
/// after the refresh of the copy that a restart boots on. Here the refresh works.
/// If it fails, the previous copy stays in use and the peers still get the policy.
#[cfg(feature = "cluster")]
#[test]
fn a_reload_gives_the_policy_to_the_peers_after_its_copy_is_on_disk() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let fixture = ReloadFixture::new(write_reload_master(dir.path()));
        let captured = capture_operator_policy(
            &fixture.config_path,
            "daemon-test",
            &fixture.candidate_runtime,
            AuditWarningEmission::Quiet,
        )
        .unwrap();
        let revision = captured.identity.config_revision.clone();
        let resolver = Arc::new(ProfileResolver::build_with_operator_rules(
            &captured.projected,
            Arc::clone(&captured.compiled),
        ));
        let state = Arc::new(crate::cluster::ClusterState::new(
            crate::config::schema::ClusterRole::Primary,
            1,
            "a".repeat(64),
            Vec::new(),
        ));
        let cluster = prepare_cluster_policy(
            &fixture.config_path,
            Some(&state),
            captured.cluster_snapshot,
        )
        .await
        .unwrap();
        let inputs = ReloadInputs {
            profiles: Some(&resolver),
            cluster_state: Some(&state),
            ..fixture.inputs()
        };
        let prepared = PreparedReload {
            config: &captured.projected,
            upstream: None,
            acl: None,
            listener: None,
            compiled: captured.compiled,
            identity: captured.identity,
            policy_snapshot: captured.policy_snapshot,
            cluster,
        };

        // The copy needs the only blocking thread, which this task holds.
        let (release, held) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || held.recv());
        let mut publish = std::pin::pin!(publish_reload(inputs, prepared));
        tokio::select! {
            biased;
            _ = &mut publish => panic!("the copy must hold the publication"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(resolver.active_policy_identity().config_revision, revision);
        assert!(state.policy().manifest.is_none());

        drop(release);
        publish.await;
        assert!(last_good::read_copy(&fixture.config_path)
            .unwrap()
            .is_some());
        let manifest = state.policy().manifest.clone().unwrap();
        assert_eq!(manifest.config_revision, revision);
    });
}

#[cfg(not(feature = "cluster"))]
#[tokio::test]
async fn reload_replacement_worker_panic_is_fatal_to_signal_loop_and_audited() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    std::fs::write(
        &config_path,
        runtime_gate_master("[\"https://lists.example.invalid/a.txt\"]", 100_000, false),
    )
    .unwrap();
    // The local proxy rejects catalog traffic; the injected worker must panic
    // before any list request, and the test never reaches a public network.
    let (addr, _) = spawn_connection_counter();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{addr}")).unwrap())
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let attempted_hash = audit::tree_hash(collect_loaded_files(&config_path).iter()).unwrap();
    let mut state = ReloadState {
        current_files: vec![config_path.clone()],
        current_hash: Some("last-complete-config".to_string()),
        ..ReloadState::default()
    };
    let mut fixture = ReloadFixture::new(config_path.clone());
    fixture.client = client;
    let mut old_manager = ListManager::new(
        fixture.client.clone(),
        fixture.filter.clone(),
        vec![],
        Catalog::fallback(),
        Duration::from_secs(3600),
        SourceBitMap::default(),
        1024,
        1000,
        None,
    );
    let (old_tx, old_rx) = mpsc::channel(8);
    old_manager.set_command_channel(old_rx);
    state.refresh_handle = Some(old_manager.spawn_refresh_loop_after_refresh());
    fixture
        .list_cmd_tx_swap
        .store(Arc::new(ListManagerEndpoint::running(old_tx.clone())));
    let (_shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
    let (reload_tx, mut reload_rx) = mpsc::channel(1);
    let (_activation_tx, mut activation_rx) = mpsc::channel(1);
    reload_tx
        .send(crate::ipc::ReloadBatch::unanswered(Some(1234)))
        .await
        .unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        PANIC_RELOAD_WORKER.scope(
            true,
            run_signal_loop(
                &fixture,
                &mut state,
                &mut shutdown_rx,
                &mut reload_rx,
                &mut activation_rx,
                &mut signal(SignalKind::terminate()).unwrap(),
                &mut signal(SignalKind::hangup()).unwrap(),
            ),
        ),
    )
    .await
    .expect("fatal reload must exit the signal loop");
    let error = result.expect_err("worker panic must trigger daemon teardown");
    assert!(error
        .to_string()
        .contains("fatal reload replacement list worker failure"));
    assert!(error
        .downcast_ref::<tokio::task::JoinError>()
        .unwrap()
        .is_panic());
    assert!(state.refresh_handle.is_none());
    assert!(old_tx.is_closed());
    assert!(state.lists_fingerprint.is_none());
    assert!(matches!(
        fixture.list_cmd_tx_swap.load().as_ref(),
        ListManagerEndpoint::Transitioning
    ));
    assert!(
        state.current_hash.is_none(),
        "a half-applied config has no known live tree hash"
    );
    assert_eq!(fixture.registry.cycle().seq, 0);
    let records: Vec<serde_json::Value> = std::fs::read_to_string(dir.path().join("audit.log"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record["event"], "reload");
    assert_eq!(record["result"], "rejected");
    assert_eq!(record["uid"], 1234);
    assert_eq!(record["pre_hash"], "last-complete-config");
    assert!(record["post_hash"].is_null());
    assert!(record["errors"][0]
        .as_str()
        .unwrap()
        .contains(&attempted_hash));
    assert!(record["errors"][0]
        .as_str()
        .unwrap()
        .contains("partially applied"));
    assert!(record["files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|path| path == config_path.to_str().unwrap()));
}

/// Run the signal loop on a reload whose worker is held at `start`, then stop
/// it: over IPC with `stop_uid`, or with SIGUSR2 when that is `None`. With
/// `hang_download`, the worker runs on to its list download instead, and the
/// stop comes once a proxy holds that request unanswered. Checks what every
/// stop leaves and returns the exit and the one audit record.
async fn stop_a_held_reload(
    batch: Option<crate::ipc::ReloadBatch>,
    activation: Option<ActivationRequest>,
    stop_uid: Option<u32>,
    hang_download: bool,
    sigterm: &mut Signal,
    sighup: &mut Signal,
) -> (SignalLoopExit, serde_json::Value) {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    std::fs::write(
        &config_path,
        runtime_gate_master("[\"https://lists.example.invalid/a.txt\"]", 100_000, false),
    )
    .unwrap();
    // The local proxy rejects catalog traffic, so nothing reaches a network.
    // The holding proxy also never answers the list, and the long client
    // timeout leaves the stop as the only way out of that request.
    let (addr, list_held, timeout) = if hang_download {
        let (addr, held) = spawn_list_holding_proxy();
        (addr, Some(held), 600)
    } else {
        (spawn_connection_counter().0, None, 2)
    };
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{addr}")).unwrap())
        .timeout(Duration::from_secs(timeout))
        .build()
        .unwrap();
    let mut state = ReloadState {
        current_files: vec![config_path.clone()],
        current_hash: Some("last-complete-config".to_string()),
        ..ReloadState::default()
    };
    let mut fixture = ReloadFixture::new(config_path.clone());
    fixture.client = client;
    fixture.filter.swap_blocklist(
        std::iter::once(compact_str::CompactString::from("blocked.example")).collect(),
    );
    let mut old_manager = ListManager::new(
        fixture.client.clone(),
        fixture.filter.clone(),
        vec![],
        Catalog::fallback(),
        Duration::from_secs(3600),
        SourceBitMap::default(),
        1024,
        1000,
        None,
    );
    let (old_tx, old_rx) = mpsc::channel(8);
    old_manager.set_command_channel(old_rx);
    state.refresh_handle = Some(old_manager.spawn_refresh_loop_after_refresh());
    fixture
        .list_cmd_tx_swap
        .store(Arc::new(ListManagerEndpoint::running(old_tx)));
    let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
    let (reload_tx, mut reload_rx) = mpsc::channel(1);
    let (activation_tx, mut activation_rx) = mpsc::channel(1);
    if let Some(batch) = batch {
        reload_tx.send(batch).await.unwrap();
    }
    if let Some(request) = activation {
        activation_tx.send(request).await.unwrap();
    }

    let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
    // Dropping the sender lets the worker go, so a failed test cannot hang.
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let mut hold = Some((reached_tx, release_rx));
    let points = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = points.clone();
    let (finished_tx, finished_rx) = tokio::sync::oneshot::channel::<()>();
    let hook: Box<dyn FnMut(&str) + Send> = Box::new(move |at| {
        // The hook ends with the worker, and takes this sender with it.
        let _ = &finished_tx;
        seen.lock().unwrap().push(at.to_owned());
        if hang_download && at != "http_send" {
            return;
        }
        if let Some((reached, release)) = hold.take() {
            let _ = reached.send(());
            if !hang_download {
                let _ = release.recv();
            }
        }
    });
    let stop = async {
        reached_rx.await.expect("the reload must reach its worker");
        if let Some(held) = &list_held {
            held.notified().await;
        }
        match stop_uid {
            Some(uid) => shutdown_tx.send(Some(uid)).await.unwrap(),
            None => assert_eq!(unsafe { libc::raise(libc::SIGUSR2) }, 0),
        }
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            RELOAD_WORKER_HOOK.scope(
                std::cell::RefCell::new(Some(hook)),
                run_signal_loop(
                    &fixture,
                    &mut state,
                    &mut shutdown_rx,
                    &mut reload_rx,
                    &mut activation_rx,
                    sigterm,
                    sighup,
                ),
            ),
            stop,
        )
    })
    .await
    .expect("a stop must end the signal loop while the reload worker is held");
    drop(release_tx);
    let exit = result.expect("a stop is not a fatal reload");

    // The stop cancelled the worker: it reaches no point past the held one.
    let _ = tokio::time::timeout(Duration::from_secs(10), finished_rx)
        .await
        .expect("a cancelled worker must end");
    let points = points.lock().unwrap().clone();
    if hang_download {
        assert!(points.iter().any(|at| at == "http_send"), "{points:?}");
        assert!(!points.iter().any(|at| at == "http_headers"), "{points:?}");
    } else {
        assert_eq!(points, ["start"]);
    }

    // Nothing the reload had not finished may look live, and the map stays.
    assert_eq!(state.current_hash.as_deref(), Some("last-complete-config"));
    assert_eq!(state.current_files, [config_path]);
    assert!(fixture.filter.is_blocked("blocked.example"));
    // A cluster build prepares the corpus beside the live manager, so the
    // shutdown still retires that one; a plain build retired it first.
    assert_eq!(state.refresh_handle.is_some(), cfg!(feature = "cluster"));
    assert_eq!(
        matches!(
            fixture.list_cmd_tx_swap.load().as_ref(),
            ListManagerEndpoint::Transitioning
        ),
        !cfg!(feature = "cluster")
    );
    if let Some(manager) = state.refresh_handle.take() {
        manager.retire().await.unwrap();
    }
    let audit = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
    let records: Vec<serde_json::Value> = audit
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 1, "one record per reload: {records:?}");
    let record = records.into_iter().next().unwrap();
    assert_eq!(record["event"], "reload");
    assert_eq!(record["result"], "rejected");
    assert_eq!(record["pre_hash"], "last-complete-config");
    assert_eq!(record["post_hash"], "last-complete-config");
    assert!(record["errors"][0].as_str().unwrap().contains("cancelled"));
    (exit, record)
}

/// `warden stop` during an IPC reload. The reload's caller hears the reason
/// in the audit record, and the record keeps the reload's uid, not the stop's.
#[tokio::test]
async fn stop_during_reload_ends_the_signal_loop_within_ten_seconds() {
    let (batch, reply) = crate::ipc::ReloadBatch::single(Some(1234));
    let (exit, record) = stop_a_held_reload(
        Some(batch),
        None,
        Some(4321),
        false,
        &mut signal(SignalKind::terminate()).unwrap(),
        &mut signal(SignalKind::hangup()).unwrap(),
    )
    .await;
    assert!(matches!(exit, SignalLoopExit::Stopped(Some(4321))));
    assert_eq!(record["uid"], 1234);
    assert_eq!(
        reply.await.unwrap(),
        crate::ipc::ReloadReply::Rejected(record["errors"][0].as_str().unwrap().to_owned())
    );
}

/// The activation arm: its reload may have applied in part, so the operation
/// ends as unknown, as a request the stop never reached does.
#[tokio::test]
async fn stop_during_activation_reload_answers_outcome_unknown() {
    let (completion, outcome) = tokio::sync::oneshot::channel();
    let request = ActivationRequest {
        operation_id: "operation".into(),
        request_id: "request".into(),
        actor: "test".into(),
        correlation_id: "correlation".into(),
        expected_config_revision: "revision".into(),
        expected_policy_hash: "policy".into(),
        completion,
    };
    let (exit, record) = stop_a_held_reload(
        None,
        Some(request),
        Some(4321),
        false,
        &mut signal(SignalKind::terminate()).unwrap(),
        &mut signal(SignalKind::hangup()).unwrap(),
    )
    .await;
    assert!(matches!(exit, SignalLoopExit::Stopped(Some(4321))));
    assert!(record["uid"].is_null());
    let ActivationResult::Unknown { reason, .. } = outcome.await.unwrap() else {
        panic!("a cancelled activation is an unknown outcome");
    };
    assert_eq!(record["errors"][0], reason);
}

/// Every test that registers or raises SIGUSR1 or SIGUSR2 takes this first:
/// a raised signal reaches every listener in the process.
static SIGNAL_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The SIGHUP arm and the SIGTERM stop. The loop takes its signals as
/// arguments: SIGUSR1 and SIGUSR2 stand in, because a real SIGTERM would also
/// reach the loop of every test running beside this one.
#[tokio::test]
async fn sigterm_during_sighup_reload_ends_the_signal_loop() {
    let _signals = SIGNAL_TESTS.lock().await;
    let mut sigterm = signal(SignalKind::user_defined2()).unwrap();
    let mut sighup = signal(SignalKind::user_defined1()).unwrap();
    assert_eq!(unsafe { libc::raise(libc::SIGUSR1) }, 0);
    let (exit, record) =
        stop_a_held_reload(None, None, None, false, &mut sigterm, &mut sighup).await;
    assert!(matches!(exit, SignalLoopExit::Stopped(None)));
    assert!(record["uid"].is_null());
}

/// The IPC arm and the SIGTERM stop, while the worker waits on a list
/// download that never answers. The caller hears the cancel text.
#[tokio::test]
async fn sigterm_during_a_hung_list_download_ends_the_signal_loop() {
    let _signals = SIGNAL_TESTS.lock().await;
    let mut sigterm = signal(SignalKind::user_defined2()).unwrap();
    let mut sighup = signal(SignalKind::user_defined1()).unwrap();
    let (batch, reply) = crate::ipc::ReloadBatch::single(Some(1234));
    let (exit, record) =
        stop_a_held_reload(Some(batch), None, None, true, &mut sigterm, &mut sighup).await;
    assert!(matches!(exit, SignalLoopExit::Stopped(None)));
    assert_eq!(record["uid"], 1234);
    assert_eq!(
        reply.await.unwrap(),
        crate::ipc::ReloadReply::Rejected(crate::ipc::errors::RELOAD_CANCELLED.to_owned())
    );
}

// ── reload-gate (incident 2026-07-27 F2) ────────────────────────
//
// The gate's predicate is "did anything the list pipeline consumes
// change?", NOT "did the config tree hash change". The operator's
// real workflow — adding an allow rule to a device — changes the
// tree hash but nothing the pipeline consumes, and must still skip
// the 9.9 M-domain rebuild. These tests pin both directions.

/// Write `body` as a v1 master in `dir` and load it. Panics on a
/// validation error so a malformed fixture fails loudly rather than
/// silently degrading the assertion below it.
#[cfg(not(feature = "cluster"))]
fn load_fixture(dir: &Path, body: &str) -> (PathBuf, crate::config::schema::ConfigV1) {
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, body).unwrap();
    let loaded = crate::config::loader::load_config(&config_path, time::OffsetDateTime::now_utc())
        .unwrap_or_else(|errs| {
            panic!(
                "fixture must validate: {}",
                errs.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        });
    (config_path, loaded.config)
}

#[cfg(not(feature = "cluster"))]
fn load_runtime_fixture(dir: &Path, body: &str) -> (PathBuf, crate::config::schema::ConfigV1) {
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, body).unwrap();
    let loaded =
        crate::config::loader::load_current_config(&config_path, time::OffsetDateTime::now_utc())
            .unwrap_or_else(|errors| {
                panic!(
                    "fixture must validate: {}",
                    errors
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("; ")
                )
            });
    (config_path, loaded.config)
}

/// A master with one list source, one admin allow rule, and one
/// device referencing it. `extra_allow` appends a second rule id to
/// the device so a caller can vary ONLY the device's allow set.
#[cfg(not(feature = "cluster"))]
fn gate_master(sources: &str, max_entries: u64, extra_allow: bool) -> String {
    let device_allow = if extra_allow {
        "[\"allow-one\", \"allow-two\"]"
    } else {
        "[\"allow-one\"]"
    };
    format!(
        "schema_version = 4\n\n\
         [server]\nlisten = \"127.0.0.1:15353\"\ndefault_profile = \"default\"\n\n\
         [lists]\nsources = {sources}\nmax_entries = {max_entries}\n\n\
         [profiles.default]\ndisplay_name = \"Default\"\n\n\
         [[admin_rules]]\nid = \"allow-one\"\nrule = \"@@||example.com^\"\n\n\
         [[admin_rules]]\nid = \"allow-two\"\nrule = \"@@||example.org^\"\n\n\
         [[devices]]\nid = \"pc-test\"\ndisplay_name = \"Test PC\"\n\
         ip = \"10.0.0.5\"\nallow_rules = {device_allow}\n\n[upstream]\nservers = [\"192.0.2.1:53\"]\n"
    )
}

fn runtime_gate_master(sources: &str, max_entries: u64, block_all: bool) -> String {
    format!(
        "schema_version = 5\n\n\
         [server]\nlisten = \"127.0.0.1:15353\"\ndefault_profile = \"default\"\n\n\
         [lists]\nsources = {sources}\nmax_entries = {max_entries}\n\n\
         [profiles.default]\ndisplay_name = \"Default\"\nblock_all = {block_all}\n\n\
         [upstream]\nservers = [\"192.0.2.1:53\"]\n"
    )
}

/// The operator's real case: adding an allow rule to a device
/// changes the config tree hash but nothing the list pipeline
/// consumes. The fingerprint must be identical — a gate built on
/// the tree hash would leave the bug exactly in the flow that
/// caused the incident.
#[cfg(not(feature = "cluster"))]
#[test]
fn lists_fingerprint_ignores_a_device_allow_rule_change() {
    let dir = tempfile::tempdir().unwrap();
    let before = dir.path().join("before");
    let after = dir.path().join("after");
    std::fs::create_dir_all(&before).unwrap();
    std::fs::create_dir_all(&after).unwrap();
    let src = "[\"https://lists.example.invalid/a.txt\"]";
    let (_, cfg_a) = load_fixture(&before, &gate_master(src, 5_000_000, false));
    let (_, cfg_b) = load_fixture(&after, &gate_master(src, 5_000_000, true));

    let secrets = crate::config::secrets::Secrets::default();
    assert_eq!(
        ListsFingerprint::from_config(&cfg_a, &secrets, &before),
        ListsFingerprint::from_config(&cfg_b, &secrets, &after),
        "a device allow-rule change must not invalidate the list fingerprint"
    );
}

/// The boot helper hands the store to the resolver it builds.
///
/// `build_profile_resolver` is the daemon's cold-start path, and the
/// seam test in the loader covers `load_config` -> `ProfileResolver`
/// directly, not this. Without an assertion here the boot wiring is
/// proven by the type system alone: passing an empty store instead of
/// the loaded one type-checks, and would leave the daemon filtering
/// with none of the operator's own rules while every test stays green.
#[test]
fn the_boot_resolver_carries_the_custom_list_store() {
    use crate::config::custom_list::{CompiledCustomList, CustomListStore};
    use compact_str::CompactString;

    let mut config = crate::config::schema::ConfigV1 {
        schema_version: 4,
        ..Default::default()
    };
    config.profiles.insert(
        "kids".into(),
        crate::config::schema::Profile {
            custom_lists: vec![crate::config::schema::Id::new("minecraft").unwrap()],
            ..Default::default()
        },
    );
    config.server.default_profile = Some(crate::config::schema::Id::new("kids").unwrap());

    let mut store = CustomListStore::new();
    store.insert(
        crate::config::schema::Id::new("minecraft").unwrap(),
        CompiledCustomList {
            allow: vec![CompactString::new("mc.example.com")],
            deny: vec![CompactString::new("ads.example.com")],
            skipped: 0,
        },
    );

    let resolver = build_profile_resolver(&config, &store);
    let rp = resolver
        .default_profile()
        .expect("default_profile must resolve to kids");
    assert!(
        rp.allow_domains.contains("mc.example.com"),
        "the boot resolver must carry the pack's allow rule"
    );
    assert!(
        rp.deny_domains.contains("ads.example.com"),
        "the boot resolver must carry the pack's deny rule"
    );
}

/// A custom list edit reaches the resolver without paying for a
/// corpus rebuild. Two halves, both required.
///
/// (a) alone is green for a feature that compiles nothing. (b) alone is
/// green for an implementation that rebuilds the whole domain corpus on
/// every rule the operator adds from the query log — seconds of stall
/// for one domain.
///
/// Modelled on `lists_fingerprint_ignores_a_device_allow_rule_change`:
/// a device allow rule is also compiled into the resolver and also sits
/// outside the list pipeline. One directory for both loads, so the pack
/// edit is the only variable.
#[cfg(not(feature = "cluster"))]
#[test]
fn a_custom_list_edit_does_not_invalidate_the_list_fingerprint() {
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("config.toml");
    std::fs::write(
        &master,
        "schema_version = 4\n\n\
         [server]\nlisten = \"127.0.0.1:15353\"\ndefault_profile = \"kids\"\n\n\
         [lists]\nsources = [\"https://lists.example.invalid/a.txt\"]\n\n\
         [[custom_lists]]\nid = \"minecraft\"\n\n\
         [profiles.kids]\ncustom_lists = [\"minecraft\"]\n\n\
         [upstream]\nservers = [\"192.0.2.1:53\"]\n",
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("packs")).unwrap();
    let pack = dir.path().join("packs").join("minecraft.txt");
    std::fs::write(&pack, "@@||one.example.com^\n").unwrap();

    let now = time::OffsetDateTime::now_utc();
    let secrets = crate::config::secrets::Secrets::default();
    let before = crate::config::loader::load_config(&master, now).expect("fixture must load");
    let fp_before = ListsFingerprint::from_config(&before.config, &secrets, dir.path());

    std::fs::write(&pack, "@@||one.example.com^\n@@||two.example.com^\n").unwrap();
    let after = crate::config::loader::load_config(&master, now).expect("fixture must reload");
    let fp_after = ListsFingerprint::from_config(&after.config, &secrets, dir.path());

    // (a) the corpus rebuild is NOT triggered
    assert_eq!(
        fp_before, fp_after,
        "a custom list edit must not invalidate the list fingerprint — \
         the resolver swap sits above that gate and already applied it"
    );

    // (b) but the edit IS live
    let id = crate::config::schema::Id::new("minecraft").unwrap();
    assert_eq!(after.custom_lists[&id].allow.len(), 2);
    assert!(after.custom_lists[&id]
        .allow
        .iter()
        .any(|d| d == "two.example.com"));
}

/// Adding a list source must invalidate the fingerprint — the
/// pipeline genuinely has new work to do.
#[cfg(not(feature = "cluster"))]
#[test]
fn lists_fingerprint_changes_when_a_source_is_added() {
    let dir = tempfile::tempdir().unwrap();
    let before = dir.path().join("before");
    let after = dir.path().join("after");
    std::fs::create_dir_all(&before).unwrap();
    std::fs::create_dir_all(&after).unwrap();
    let (_, cfg_a) = load_fixture(
        &before,
        &gate_master(
            "[\"https://lists.example.invalid/a.txt\"]",
            5_000_000,
            false,
        ),
    );
    let (_, cfg_b) = load_fixture(
        &after,
        &gate_master(
            "[\"https://lists.example.invalid/a.txt\", \"https://lists.example.invalid/b.txt\"]",
            5_000_000,
            false,
        ),
    );

    let secrets = crate::config::secrets::Secrets::default();
    assert_ne!(
        ListsFingerprint::from_config(&cfg_a, &secrets, &before),
        ListsFingerprint::from_config(&cfg_b, &secrets, &after),
        "a new list source must invalidate the fingerprint"
    );
}

#[test]
fn lists_fingerprint_changes_when_only_exact_catalog_fetch_url_changes() {
    let mut config = ConfigV1::test_scaffold();
    config.lists.sources = vec!["privacy/ads".to_string()];
    let entry = |url: &str| crate::lists::catalog::CatalogEntry {
        scope: "privacy".to_string(),
        topic: Some("ads".to_string()),
        name: "Ads".to_string(),
        url: url.to_string(),
        entries: 1,
        updated_at: String::new(),
        format: crate::config::schema::BlocklistFormat::Domains,
    };
    let first = crate::lists::catalog::Catalog::from_entries(vec![entry(
        "https://LISTS.example.test:443/ads.txt/",
    )]);
    let second = crate::lists::catalog::Catalog::from_entries(vec![entry(
        "https://lists.example.test/ads.txt",
    )]);
    let first_plan = ResolvedSourcePlan::build(
        &first,
        &config.lists.sources,
        &config.blocklists,
        &config.profiles,
    )
    .unwrap();
    let second_plan = ResolvedSourcePlan::build(
        &second,
        &config.lists.sources,
        &config.blocklists,
        &config.profiles,
    )
    .unwrap();
    assert_eq!(
        first_plan.sources().next().unwrap().canonical_url(),
        second_plan.sources().next().unwrap().canonical_url(),
        "precondition: these URLs differ only in canonical-equivalent bytes"
    );
    let secrets = crate::config::secrets::Secrets::default();
    let dir = tempfile::tempdir().unwrap();
    let live = ListsFingerprint::compute(
        &config,
        &first_plan,
        &SourceTokenMap::from_plan(&first_plan, &secrets),
        dir.path(),
    );
    let reloaded = ListsFingerprint::compute(
        &config,
        &second_plan,
        &SourceTokenMap::from_plan(&second_plan, &secrets),
        dir.path(),
    );
    assert_ne!(live, reloaded);
    assert!(!should_reuse_live_lists(true, Some(&live), &reloaded));
}

#[test]
fn lists_fingerprint_changes_when_only_a_profile_override_changes() {
    let dir = tempfile::tempdir().unwrap();
    let mut before = ConfigV1::test_scaffold();
    before.blocklists = vec![wiring_blocklist(
        "privacy-ads",
        "https://lists.example.test/ads.txt",
        true,
    )];
    before.profiles.insert(
        "default".into(),
        Profile {
            display_name: "Default".into(),
            ..Default::default()
        },
    );
    let mut after = before.clone();
    after.profiles.get_mut("default").unwrap().lists.insert(
        crate::config::schema::Id::new("privacy-ads").unwrap(),
        crate::config::schema::ListPolicy::Allow,
    );
    let secrets = crate::config::secrets::Secrets::default();
    let live = ListsFingerprint::from_config(&before, &secrets, dir.path());
    let reloaded = ListsFingerprint::from_config(&after, &secrets, dir.path());
    assert_ne!(live, reloaded);
    assert!(!should_reuse_live_lists(true, Some(&live), &reloaded));
}

/// Trap #1 of the incident brief: `lists.max_entries` changes what
/// the parser *keeps* from an unchanged URL set. A naive gate that
/// only diffs source URLs misses it and would serve a truncated map
/// while reporting success.
#[cfg(not(feature = "cluster"))]
#[test]
fn lists_fingerprint_changes_when_only_max_entries_changes() {
    let dir = tempfile::tempdir().unwrap();
    let before = dir.path().join("before");
    let after = dir.path().join("after");
    std::fs::create_dir_all(&before).unwrap();
    std::fs::create_dir_all(&after).unwrap();
    let src = "[\"https://lists.example.invalid/a.txt\"]";
    let (_, cfg_a) = load_fixture(&before, &gate_master(src, 5_000_000, false));
    let (_, cfg_b) = load_fixture(&after, &gate_master(src, 1_000_000, false));

    let secrets = crate::config::secrets::Secrets::default();
    assert_ne!(
        ListsFingerprint::from_config(&cfg_a, &secrets, &before),
        ListsFingerprint::from_config(&cfg_b, &secrets, &after),
        "max_entries changes the parse result on an unchanged URL set"
    );
}

/// lane-C 2026-08-17: `max_total_domains` changes what the corpus
/// guard enforces on an unchanged URL set — same class of trap as
/// `max_entries` above, and it shipped missing from the struct.
/// Mutation prediction written first: deleting the
/// `max_total_domains: config.lists.max_total_domains,` line from
/// `ListsFingerprint::compute` makes this test the only one that goes
/// red — every other fingerprint test holds the ceiling fixed and
/// varies something else, so none of them would notice.
#[cfg(not(feature = "cluster"))]
#[test]
fn lists_fingerprint_changes_when_only_max_total_domains_changes() {
    let dir = tempfile::tempdir().unwrap();
    let before = dir.path().join("before");
    let after = dir.path().join("after");
    std::fs::create_dir_all(&before).unwrap();
    std::fs::create_dir_all(&after).unwrap();
    let src = "[\"https://lists.example.invalid/a.txt\"]";
    let base = gate_master(src, 5_000_000, false);
    let low = base.replacen(
        "max_entries = 5000000\n",
        "max_entries = 5000000\nmax_total_domains = 8000000\n",
        1,
    );
    let high = base.replacen(
        "max_entries = 5000000\n",
        "max_entries = 5000000\nmax_total_domains = 20000000\n",
        1,
    );
    let (_, cfg_a) = load_fixture(&before, &low);
    let (_, cfg_b) = load_fixture(&after, &high);

    let secrets = crate::config::secrets::Secrets::default();
    let live = ListsFingerprint::from_config(&cfg_a, &secrets, &before);
    let reloaded = ListsFingerprint::from_config(&cfg_b, &secrets, &after);
    assert_ne!(
        live, reloaded,
        "max_total_domains changes what the corpus guard enforces on an \
         unchanged URL set — a fingerprint that misses it lets the reuse \
         gate skip the rebuild, so `warden lists set max_total_domains` \
         reports success while the live corpus_guard keeps the old ceiling"
    );
    assert!(
        !should_reuse_live_lists(true, Some(&live), &reloaded),
        "a max_total_domains-only change must force a rebuild so the new \
         ceiling actually reaches ListManager::set_max_total_domains"
    );
}

/// A minimal master with one `[[blocklists]]` row on the
/// `imported.local` bridge, `trust = "local"`. No devices or admin
/// rules — `sighup-ignores-bridge-body` is about the bridge's own
/// file, not the device-allow-rule trap `gate_master` exists for.
#[cfg(not(feature = "cluster"))]
fn local_source_master(list_id: &str) -> String {
    format!(
        "schema_version = 4\n\n\
         [server]\nlisten = \"127.0.0.1:15353\"\ndefault_profile = \"default\"\n\n\
         [profiles.default]\ndisplay_name = \"Default\"\n\n\
         [[blocklists]]\nid = \"{list_id}\"\ndisplay_name = \"Local\"\n\
         url = \"https://imported.local/{list_id}.txt\"\ntrust = \"local\"\n\n\
         [upstream]\nservers = [\"192.0.2.1:53\"]\n"
    )
}

/// `sighup-ignores-bridge-body`. The bridge
/// (`lists::manager::try_bridge_imported_local`) re-reads this file
/// fresh on every `refresh()` call — but nothing in `[[blocklists]]`
/// changes when the operator edits the file's *content* in place, so
/// the fingerprint must stat the file itself. Mutation prediction
/// written first: reverting the `local_stamp` field to always `None`
/// (as if `BlocklistFingerprint` never grew it) makes this test the
/// only one that goes red — every other fingerprint test uses a
/// remote URL and never touches a `trust = local` row.
#[cfg(not(feature = "cluster"))]
#[test]
fn lists_fingerprint_changes_when_a_local_source_file_is_edited() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("lists")).unwrap();
    let list_path = dir.path().join("lists").join("housepolicy.txt");
    std::fs::write(&list_path, "ads.example\n").unwrap();

    let (_, cfg) = load_fixture(dir.path(), &local_source_master("housepolicy"));
    let secrets = crate::config::secrets::Secrets::default();
    let before_edit = ListsFingerprint::from_config(&cfg, &secrets, dir.path());

    // Same path, same config row, DIFFERENT content — an in-place
    // edit, exactly what an operator's editor does. Sleep past
    // typical filesystem mtime granularity so the timestamp genuinely
    // moves; size also changes here as a second, timestamp-independent
    // signal.
    std::thread::sleep(std::time::Duration::from_millis(10));
    std::fs::write(
        &list_path,
        "ads.example\ntracker.example\nnew-entry.example\n",
    )
    .unwrap();

    let after_edit = ListsFingerprint::from_config(&cfg, &secrets, dir.path());

    assert_ne!(
        before_edit, after_edit,
        "editing a trust=local list's on-disk content must invalidate the \
         fingerprint — otherwise a SIGHUP right after the edit takes the \
         reuse-gate skip path, logs 'reusing live blocklist (no rebuild)', \
         and the daemon keeps serving the pre-edit file indefinitely"
    );
    assert!(
        !should_reuse_live_lists(true, Some(&before_edit), &after_edit),
        "an edited local source must force a rebuild so refresh() actually \
         re-reads the file through the imported.local bridge"
    );
}

/// The companion direction: an untouched local file must NOT force a
/// rebuild on every unrelated reload (e.g. a device allow-rule edit
/// sent as its own SIGHUP). Same fail-safe-only-one-way discipline as
/// `lists_fingerprint_ignores_a_device_allow_rule_change`.
#[cfg(not(feature = "cluster"))]
#[test]
fn lists_fingerprint_ignores_an_untouched_local_source() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("lists")).unwrap();
    std::fs::write(
        dir.path().join("lists").join("housepolicy.txt"),
        "ads.example\n",
    )
    .unwrap();

    let (_, cfg) = load_fixture(dir.path(), &local_source_master("housepolicy"));
    let secrets = crate::config::secrets::Secrets::default();
    let fp_a = ListsFingerprint::from_config(&cfg, &secrets, dir.path());
    let fp_b = ListsFingerprint::from_config(&cfg, &secrets, dir.path());

    assert_eq!(
        fp_a, fp_b,
        "an unchanged local source must not spuriously invalidate the fingerprint"
    );
}

/// DoD #2 + #3 at the gate rather than at the fingerprint: a moved
/// fingerprint must actually decide "rebuild". Kept as a predicate
/// test because the rebuild itself calls
/// `fetch_catalog_or_fallback` → `lists.purge.cc`, and this suite
/// takes no network.
#[cfg(not(feature = "cluster"))]
#[test]
fn reuse_gate_rebuilds_when_the_pipeline_inputs_moved() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let c = dir.path().join("c");
    for d in [&a, &b, &c] {
        std::fs::create_dir_all(d).unwrap();
    }
    let one = "[\"https://lists.example.invalid/a.txt\"]";
    let two = "[\"https://lists.example.invalid/a.txt\", \"https://lists.example.invalid/b.txt\"]";
    let secrets = crate::config::secrets::Secrets::default();

    let (_, base) = load_fixture(&a, &gate_master(one, 5_000_000, false));
    let (_, added_source) = load_fixture(&b, &gate_master(two, 5_000_000, false));
    let (_, tighter_cap) = load_fixture(&c, &gate_master(one, 1_000_000, false));

    let live = ListsFingerprint::from_config(&base, &secrets, &a);

    assert!(
        !should_reuse_live_lists(
            true,
            Some(&live),
            &ListsFingerprint::from_config(&added_source, &secrets, &b)
        ),
        "a new list source must force a rebuild"
    );
    assert!(
        !should_reuse_live_lists(
            true,
            Some(&live),
            &ListsFingerprint::from_config(&tighter_cap, &secrets, &c)
        ),
        "a max_entries change must force a rebuild even though every URL is \
         identical — the naive URL-only gate misses exactly this"
    );
    assert!(
        should_reuse_live_lists(true, Some(&live), &live),
        "an unchanged pipeline must reuse the live manager"
    );
}

#[test]
fn fingerprint_uses_resolved_row_cap_mode_and_effective_caps() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = crate::config::secrets::Secrets::default();
    let mut v3 = ConfigV1::test_scaffold();
    v3.schema_version = 3;
    v3.lists.max_entries = 10;
    v3.blocklists = vec![wiring_blocklist(
        "ads",
        "https://lists.example.test/ads.txt",
        true,
    )];
    v3.blocklists[0].max_entries = Some(5);
    let mut v3_changed = v3.clone();
    v3_changed.blocklists[0].max_entries = Some(4);
    assert_eq!(
        ListsFingerprint::from_config(&v3, &secrets, dir.path()),
        ListsFingerprint::from_config(&v3_changed, &secrets, dir.path()),
        "schema 3 resolves both rows to the inherited global cap"
    );

    let mut v4 = v3;
    v4.schema_version = 4;
    let mut v4_changed = v4.clone();
    v4_changed.blocklists[0].max_entries = Some(4);
    assert_ne!(
        ListsFingerprint::from_config(&v4, &secrets, dir.path()),
        ListsFingerprint::from_config(&v4_changed, &secrets, dir.path()),
        "an honored row cap is parser input and must rebuild"
    );
}

#[test]
fn schema3_fingerprint_ignores_row_update_interval_hours() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = crate::config::secrets::Secrets::default();
    let mut configured = ConfigV1::test_scaffold();
    configured.schema_version = 3;
    configured.blocklists = vec![wiring_blocklist(
        "ads",
        "https://lists.example.test/ads.txt",
        true,
    )];
    configured.blocklists[0].update_interval_hours = Some(1);
    let mut changed = configured.clone();
    changed.blocklists[0].update_interval_hours = Some(24);

    assert_eq!(
        ListsFingerprint::from_config(&configured, &secrets, dir.path()),
        ListsFingerprint::from_config(&changed, &secrets, dir.path()),
        "schema 3 row cadence is modeled but not yet consumed by the runtime"
    );
}

#[test]
fn fingerprint_compares_effective_cadence_not_schema_control_mode() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = crate::config::secrets::Secrets::default();
    let mut schema3 = ConfigV1::test_scaffold();
    schema3.schema_version = 3;
    schema3.lists.update_interval_secs = 7_200;
    schema3.blocklists = vec![wiring_blocklist(
        "ads",
        "https://lists.example.test/ads.txt",
        true,
    )];
    schema3.blocklists[0].update_interval_hours = Some(1);

    let mut schema4_equivalent = schema3.clone();
    schema4_equivalent.schema_version = 4;
    schema4_equivalent.blocklists[0].update_interval_hours = Some(2);
    assert_eq!(
        ListsFingerprint::from_config(&schema3, &secrets, dir.path()),
        ListsFingerprint::from_config(&schema4_equivalent, &secrets, dir.path()),
        "equal resolved cadence vectors must reuse across schema controls"
    );

    let mut schema4_changed = schema4_equivalent.clone();
    schema4_changed.blocklists[0].update_interval_hours = Some(1);
    assert_ne!(
        ListsFingerprint::from_config(&schema4_equivalent, &secrets, dir.path()),
        ListsFingerprint::from_config(&schema4_changed, &secrets, dir.path()),
        "a schema-4 effective cadence change must rebuild"
    );
}

#[test]
fn fingerprint_keeps_effective_cadence_in_fixed_source_order() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = crate::config::secrets::Secrets::default();
    let mut config = ConfigV1::test_scaffold();
    config.schema_version = 4;
    config.lists.sources = vec![
        "https://lists.example.test/one.txt".to_string(),
        "https://lists.example.test/two.txt".to_string(),
    ];
    config.blocklists = vec![
        wiring_blocklist("one", "https://lists.example.test/one.txt", true),
        wiring_blocklist("two", "https://lists.example.test/two.txt", true),
    ];
    config.blocklists[0].update_interval_hours = Some(1);
    config.blocklists[1].update_interval_hours = Some(2);
    let mut swapped = config.clone();
    swapped.blocklists[0].update_interval_hours = Some(2);
    swapped.blocklists[1].update_interval_hours = Some(1);

    assert_ne!(
        ListsFingerprint::from_config(&config, &secrets, dir.path()),
        ListsFingerprint::from_config(&swapped, &secrets, dir.path()),
        "fixed source identities with swapped cadence assignments must rebuild"
    );
}

/// With no live refresh loop there is no live `ListManager` to
/// reuse, so a matching fingerprint must NOT be enough to skip.
/// Fail-safe direction: when in doubt, rebuild.
#[cfg(not(feature = "cluster"))]
#[test]
fn reuse_gate_rebuilds_when_no_live_refresh_loop_exists() {
    let dir = tempfile::tempdir().unwrap();
    let (_, cfg) = load_fixture(
        dir.path(),
        &gate_master(
            "[\"https://lists.example.invalid/a.txt\"]",
            5_000_000,
            false,
        ),
    );
    let fp = ListsFingerprint::from_config(
        &cfg,
        &crate::config::secrets::Secrets::default(),
        dir.path(),
    );

    assert!(
        !should_reuse_live_lists(false, Some(&fp), &fp),
        "a matching fingerprint with no live refresh loop must still rebuild"
    );
    assert!(
        !should_reuse_live_lists(true, None, &fp),
        "an unseeded fingerprint must rebuild"
    );
}

/// A controller that has already exited can still occupy the `Option` until
/// reload inspects it. It is not a reusable manager generation.
#[cfg(not(feature = "cluster"))]
#[tokio::test]
async fn reload_reuse_gate_rejects_a_finished_manager_task() {
    let task = crate::lists::manager::ListManagerTask::finished_for_test();
    tokio::task::yield_now().await;
    assert!(task.is_finished(), "fixture task must have exited");
    assert!(
        !has_live_list_manager(Some(&task)),
        "Some(finished task) must rebuild rather than claim a live manager"
    );
}

/// What survived a reload — every field is an observable the
/// incident brief names as a trap, read directly rather than through
/// a log line.
#[cfg(not(feature = "cluster"))]
struct GateOutcome {
    /// `None` means the reload was *rejected*; the skip path is a
    /// success path and must not be confused with one.
    returned: Option<bool>,
    /// The live refresh loop must not be aborted or orphaned.
    refresh_alive: bool,
    /// The `ForgetList` IPC sender must not be replaced — the
    /// handler would then be talking to a dead channel.
    cmd_tx_preserved: bool,
    cmd_tx_open: bool,
    /// an earlier release: exactly one audit record per call, and the
    /// post-hash must be written back or the *next* reload's
    /// `pre_hash` lies.
    audit_ok_records: usize,
    hash_written: bool,
}

/// Drive `handle_reload` against `reload_body` with the live-manager
/// state seeded from `seed_body`. Both bodies land at the SAME path,
/// which is how a real reload sees an operator's edit.
#[cfg(not(feature = "cluster"))]
async fn drive_gate_reload(dir: &Path, seed_body: &str, reload_body: &str) -> GateOutcome {
    let (config_path, seed_cfg) = load_runtime_fixture(dir, seed_body);
    let seed_fp =
        ListsFingerprint::from_config(&seed_cfg, &crate::config::secrets::Secrets::default(), dir);
    std::fs::write(&config_path, reload_body).unwrap();

    // Stand-in for a live manager generation. Its long cadence keeps the
    // test off the network; `is_finished()` afterwards tells us whether a
    // reuse-gated reload retired it.
    let mut seed_manager = ListManager::new(
        reqwest::Client::new(),
        Arc::new(FilterEngine::new()),
        vec![],
        Catalog::fallback(),
        Duration::from_secs(12 * 60 * 60),
        SourceBitMap::default(),
        200 * 1024 * 1024,
        crate::lists::parser::DEFAULT_MAX_LIST_ENTRIES,
        None,
    );
    let (_seed_tx, seed_rx) = tokio::sync::mpsc::channel(1);
    seed_manager.set_command_channel(seed_rx);
    let mut state = ReloadState {
        refresh_handle: Some(seed_manager.spawn_refresh_loop()),
        lists_fingerprint: Some(seed_fp),
        ..ReloadState::default()
    };
    let (list_cmd_tx, _list_cmd_rx) = tokio::sync::mpsc::channel(16);
    let seeded_tx = Arc::new(crate::ipc::socket_server::ListManagerEndpoint::running(
        list_cmd_tx,
    ));
    let mut fixture = ReloadFixture::new(config_path);
    fixture.list_cmd_tx_swap.store(seeded_tx.clone());

    // Every reload with sources fetches the catalog before the skip gate.
    // This client's proxy is a bound socket that never listens, so the fetch
    // is refused at once, the reload falls back, and the bound below measures
    // the skip path. A gate that fails to fire falls through to a full
    // refresh; the timeout turns that regression into a named failure instead
    // of a hang, and the skip path returns in ~1 ms.
    let refuser = tokio::net::TcpSocket::new_v4().unwrap();
    refuser.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    fixture.client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", refuser.local_addr().unwrap())).unwrap())
        .build()
        .unwrap();
    let returned = tokio::time::timeout(
        Duration::from_secs(20),
        handle_reload(fixture.inputs(), &mut state, None),
    )
    .await
    .expect("skip path must not reach the network: handle_reload did not return promptly")
    .expect("reload must not fail fatally")
    .has_schedules();

    let audit_ok_records = std::fs::read_to_string(dir.join("audit.log"))
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains("\"result\":\"ok\""))
        .count();

    GateOutcome {
        returned,
        refresh_alive: state
            .refresh_handle
            .as_ref()
            .is_some_and(|h| !h.is_finished()),
        cmd_tx_preserved: Arc::ptr_eq(&seeded_tx, &fixture.list_cmd_tx_swap.load_full()),
        cmd_tx_open: matches!(
            fixture.list_cmd_tx_swap.load().as_ref(),
            crate::ipc::socket_server::ListManagerEndpoint::Running { sender, .. }
            if !sender.is_closed()
        ),
        audit_ok_records,
        hash_written: state.current_hash.is_some(),
    }
}

/// DoD #1: a reload whose config is byte-identical must reuse the
/// live manager. Asserted on the live-state observables, never on a
/// log line.
#[cfg(not(feature = "cluster"))]
#[tokio::test]
async fn reload_with_identical_config_reuses_the_live_manager() {
    let dir = tempfile::tempdir().unwrap();
    let body = runtime_gate_master(
        "[\"https://lists.example.invalid/a.txt\"]",
        5_000_000,
        false,
    );
    let out = drive_gate_reload(dir.path(), &body, &body).await;

    assert!(
        out.refresh_alive,
        "the skip path must not abort or orphan the live refresh loop"
    );
    assert!(
        out.cmd_tx_preserved,
        "the skip path must not replace list_cmd_tx_swap — ForgetList would \
         then hold a sender to a dead channel"
    );
    assert!(
        out.cmd_tx_open,
        "the preserved ForgetList sender must be live"
    );
    assert_eq!(
        out.returned,
        Some(false),
        "a skip is a SUCCESS path: None would mean 'rejected' and freeze the \
         schedule-tick gate"
    );
    assert_eq!(
        out.audit_ok_records, 1,
        "an earlier release: exactly one audit record per reload, skip included"
    );
    assert!(
        out.hash_written,
        "the post-hash must be written back or the NEXT reload's pre_hash lies"
    );
}

/// A profile-policy change moves the tree hash but does not alter the external
/// list pipeline, so the live list manager can be reused.
#[cfg(not(feature = "cluster"))]
#[tokio::test]
async fn reload_after_a_profile_policy_change_reuses_the_live_manager() {
    let dir = tempfile::tempdir().unwrap();
    let src = "[\"https://lists.example.invalid/a.txt\"]";
    let before = runtime_gate_master(src, 5_000_000, false);
    let after = runtime_gate_master(src, 5_000_000, true);
    assert_ne!(before, after, "the fixture must actually differ on disk");

    let out = drive_gate_reload(dir.path(), &before, &after).await;

    assert!(
        out.refresh_alive,
        "changing profile policy must not cost a blocklist rebuild"
    );
    assert!(
        out.cmd_tx_preserved,
        "list_cmd_tx_swap must survive the skip"
    );
    assert_eq!(out.returned, Some(false), "a skip is a success path");
    assert_eq!(out.audit_ok_records, 1, "exactly one audit record");
    assert!(out.hash_written, "the new tree hash must still be recorded");
}

// ── boot_list_persistence.md §2.1 / §2.4 — the pre-bind load ─────
//
// Boot ordering is not directly unit-testable: `run_server` is one
// ~1200-line function that ends in a socket bind. What IS testable is
// the piece the bind now depends on — `load_corpus_before_bind` — plus
// the predicate that decides which side of it a node lands on. The two
// things these tests cannot reach are stated in the task report rather
// than papered over with an assertion that would pass either way:
// that the caller binds only after this returns, and that the gate seed
// spells `!spawn_lists` at that one call site.

/// A source URL that cannot resolve to anything: port 1 on loopback,
/// refused instantly and with no DNS lookup. Neutral — RFC-reserved
/// loopback, no third-party host (the neutrality rule).
const DEAD_SOURCE: &str = "https://127.0.0.1:1/blocklist.txt";

fn boot_test_manager(cache_dir: &Path, source: &str) -> ListManager {
    let sources = vec![source.to_string()];
    let bits = crate::lists::manager::build_source_bit_map(&sources)
        .expect("one source is inside the 64-bit cap");
    ListManager::new(
        // The *tight* client, exactly as `run_server` builds it, so a
        // test that observes a bulk client has observed an install.
        crate::lists::http_client::build_list_client(Duration::from_secs(30)).unwrap(),
        Arc::new(FilterEngine::new()),
        vec![source.to_string()],
        Catalog::fallback(),
        Duration::from_secs(3600),
        bits,
        200 * 1024 * 1024,
        crate::lists::parser::DEFAULT_MAX_LIST_ENTRIES,
        Some(cache_dir.to_path_buf()),
    )
}

/// Branch (a): a populated cache boots the map with **no** network.
///
/// The count alone cannot prove that — on a download failure the `Err`
/// arm re-parses the retained `.cache`, so `1` comes back either way.
/// The registry can: it records what was *attempted*. Against this
/// fixture (a source that can never succeed) `last_outcome` is what
/// discriminates — `NeverFetched` under `CacheOnly`, `Failed` once a
/// download is actually attempted and refused. `last_refresh_at` stays
/// `None` either way: it stamps only on a *successful* refresh
/// (`lists::status::ListStatus`, distinct from `fetched_at`, which
/// stamps on any attempt), so asserting it here pins §2.8 — a cache
/// read is never recorded as list health — without itself telling
/// this mutant apart from correct code.
///
/// Mutation caught: `RefreshMode::CacheOnly` → `Network` in
/// `load_corpus_before_bind`. The source is unreachable, so that
/// variant still returns 1 from the cache fallback and still returns
/// promptly — `last_outcome` is what separates them.
///
/// Deliberately does NOT assert on the download client. It is bulk here
/// too, but asserting it after the call proves only that the install
/// happened *somewhere* — see the refusal test below for the ordered
/// version.
#[tokio::test]
async fn boot_loads_the_disk_cache_without_attempting_a_download() {
    use crate::lists::status::LastOutcome;
    use time::format_description::well_known::Rfc3339;

    let dir = tempfile::tempdir().unwrap();
    let stem = crate::lists::manager::source_to_cache_stem(DEAD_SOURCE);
    std::fs::write(
        dir.path().join(format!("{stem}.cache")),
        "cached.example.com\n",
    )
    .unwrap();
    // Older than `boot_test_manager`'s 3600s refresh interval, so a
    // `CacheOnly` -> `Network` mutant cannot take the `is_cache_fresh`
    // shortcut and skip HTTP for a reason unrelated to the mode under
    // test — it must instead hit the refused loopback source and fall
    // into the `Err` arm that re-parses this retained cache. No
    // `size=` line: `load_meta_file` leaves `size: None` and
    // `validate_cached_body_size` then accepts the body, so the
    // assertions below are unchanged.
    let stale_fetch = time::OffsetDateTime::now_utc() - time::Duration::hours(2);
    std::fs::write(
        dir.path().join(format!("{stem}.meta")),
        format!("fetched-at={}\n", stale_fetch.format(&Rfc3339).unwrap()),
    )
    .unwrap();

    let mut mgr = boot_test_manager(dir.path(), DEAD_SOURCE);
    let reg = mgr.status_registry();

    let count = tokio::time::timeout(
        Duration::from_secs(20),
        load_corpus_before_bind(&mut mgr, Duration::from_secs(3600)),
    )
    .await
    .expect("a populated cache must let boot return — it must not reach branch (c)");

    assert_eq!(count, 1, "the cached domain must be installed");
    let status = reg
        .status_for_url(DEAD_SOURCE)
        .expect("the source must have a registry slot");
    assert!(
        matches!(status.last_outcome, LastOutcome::NeverFetched),
        "boot must not record a refresh attempt it never made: got {:?}",
        status.last_outcome
    );
    assert!(
        status.last_refresh_at.is_none(),
        "boot must leave the freshness baseline unstamped (§2.8): got {:?}",
        status.last_refresh_at
    );
}

#[tokio::test]
async fn boot_returns_from_an_accepted_empty_disk_corpus() {
    use time::format_description::well_known::Rfc3339;

    let dir = tempfile::tempdir().unwrap();
    let stem = crate::lists::manager::source_to_cache_stem(DEAD_SOURCE);
    std::fs::write(dir.path().join(format!("{stem}.cache")), "# no domains\n").unwrap();
    let stale_fetch = time::OffsetDateTime::now_utc() - time::Duration::hours(2);
    std::fs::write(
        dir.path().join(format!("{stem}.meta")),
        format!("fetched-at={}\n", stale_fetch.format(&Rfc3339).unwrap()),
    )
    .unwrap();

    let mut mgr = boot_test_manager(dir.path(), DEAD_SOURCE);
    let reg = mgr.status_registry();
    let count = tokio::time::timeout(
        Duration::from_secs(20),
        load_corpus_before_bind(&mut mgr, Duration::from_secs(3600)),
    )
    .await
    .expect("an accepted empty cache must let boot bind");

    assert_eq!(count, 0);
    assert_eq!(
        reg.cycle().served_state,
        crate::lists::status::ServedState::IntentionalEmpty
    );
}

/// Branch (c): with lists configured and nothing obtainable from either
/// disk or network, the pre-bind load **never returns**, so the caller
/// never reaches the bind. §2.4's primary guard.
///
/// The timing margin is deliberate and one-sided. The retry backoff is
/// injected as an hour, so the correct implementation is parked in a
/// sleep for the whole test; the mutant — branch (c) deleted — returns
/// after one refused TCP connect on loopback, three orders of magnitude
/// inside the 2 s deadline. A wall-clock assertion in a suite that is
/// flaky under load is only honest with a margin like that.
///
/// The second assertion is obligation §4.8: `mgr.download_client()` is
/// observed at the moment the future is dropped, mid-sleep inside
/// branch (c) — so this proves the bulk client is installed **before
/// branch (c) parks**, no more. It cannot distinguish "installed first"
/// from "installed after branch (b)'s Network cycle but before the
/// sleep": both leave the client bulk by the time this test looks.
///
/// Mutations caught: (1) branch (c)'s readiness loop removed —
/// the timeout returns `Ok(0)`; (2) `install_bulk_download_client`
/// deleted, or moved to after the `tokio::time::sleep` this test parks
/// in — the client observed is still the tight one, because that
/// statement never runs before the future is dropped.
#[tokio::test]
async fn boot_refuses_to_return_when_no_map_can_be_built() {
    let dir = tempfile::tempdir().unwrap();
    let mut mgr = boot_test_manager(dir.path(), DEAD_SOURCE);
    let reg = mgr.status_registry();

    let tight = format!(
        "{:?}",
        crate::lists::http_client::build_list_client(Duration::from_secs(30)).unwrap()
    );
    let bulk = format!(
        "{:?}",
        crate::lists::http_client::build_bulk_list_client().unwrap()
    );
    assert_ne!(
        tight, bulk,
        "the instrument must discriminate: if `reqwest` stops printing \
         its deadlines, this test proves nothing and must fail loudly \
         rather than pass vacuously"
    );

    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        load_corpus_before_bind(&mut mgr, Duration::from_secs(3600)),
    )
    .await;

    assert!(
        outcome.is_err(),
        "with lists configured and no map obtainable, the pre-bind load \
         must not return — returning is the bind, and binding without a \
         filter map is the failure this whole change exists to prevent. \
         Returned {outcome:?}"
    );
    assert_eq!(
        format!("{:?}", mgr.download_client()),
        bulk,
        "the bulk client must already be installed before branch (c) \
         parks (§4.8)"
    );
    assert_eq!(
        reg.cycle().served_state,
        crate::lists::status::ServedState::Uninitialized,
        "an unavailable configured source must not become an empty generation"
    );
}

/// §2.1 — the background loop's first tick fires immediately, not after
/// `update_interval_secs`.
///
/// It lives here rather than in `lists::manager` because it is a
/// property of the boot contract: the skip was correct only while
/// `start.rs` refreshed inline. Without it, a box restarted more often
/// than its refresh interval (12 h by default) would never update its
/// lists at all — the amplification loop this sprint exists to break.
///
/// Observed through the status registry, not the domain count: the
/// cache fallback keeps the count identical across "refreshed" and
/// "did not refresh", which is exactly the blindness §4.1 warns about.
/// A stamped `last_refresh_at` means a cycle genuinely ran.
///
/// Mutation caught: restoring `ticker.tick().await; // skip it` in
/// `spawn_refresh_loop` — the registry then stays unstamped, because
/// the next tick is an hour away.
#[tokio::test]
async fn the_background_loop_does_not_discard_its_first_tick() {
    let dir = tempfile::tempdir().unwrap();
    let stem = crate::lists::manager::source_to_cache_stem(DEAD_SOURCE);
    std::fs::write(
        dir.path().join(format!("{stem}.cache")),
        "cached.example.com\n",
    )
    .unwrap();

    let mut mgr = boot_test_manager(dir.path(), DEAD_SOURCE);
    mgr.load_disk_cache();
    let reg = mgr.status_registry();
    assert!(
        reg.status_for_url(DEAD_SOURCE)
            .is_none_or(|s| s.last_refresh_at.is_none()),
        "fixture precondition: nothing has refreshed yet"
    );

    // An hour: the mutant's next tick is far outside any margin this
    // test could plausibly be granted by a loaded machine.
    let handle = mgr.spawn_refresh_loop();

    let mut stamped = false;
    for _ in 0..250 {
        if reg
            .status_for_url(DEAD_SOURCE)
            .is_some_and(|s| s.last_refresh_at.is_some())
        {
            stamped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    handle.retire().await.unwrap();

    assert!(
        stamped,
        "the first tick must run a refresh cycle immediately after the \
         bind; discarding it leaves a restarted box up to one full \
         update interval behind"
    );
}

/// §2.4 / §4.5c — the gate seed follows `spawn_lists`, and `spawn_lists`
/// is not "are any blocklists configured".
///
/// A config whose sources live only in `[lists].sources` has an empty
/// `config.blocklists` while being fully configured: it must build its
/// own map, so the gate seeds CLOSED (`!true`).
///
/// Mutation caught: reading the predicate off `config.blocklists`
/// instead of the merged sources — that variant returns `false` here,
/// seeding the gate open on a node that has no map yet, which is the
/// unfiltered-answer P0.
#[test]
fn sources_only_in_the_lists_section_still_build_a_map() {
    let config = ConfigV1::test_scaffold();
    assert!(
        config.blocklists.is_empty(),
        "fixture precondition: the obvious wrong predicate must be \
         empty here, or this test cannot tell the two apart"
    );
    assert!(
        boot_spawns_list_manager(
            &["https://lists.example.invalid/a.txt".to_string()],
            &config
        ),
        "a node with sources builds its own map — the readiness gate \
         seeds closed and branches (b)/(c) apply"
    );
}

/// §2.4's one legitimate empty-map bind — branch (d). No sources means
/// no manager, so the refusal in `load_corpus_before_bind` is never
/// reached (it is only called inside `if spawn_lists`), and the gate
/// seeds OPEN (`!false`) because nothing on this node would ever open
/// it. Without this, obligation §4.3 could be "satisfied" by refusing
/// every empty map, which would take DNS down on every install that
/// deliberately runs unfiltered.
///
/// Mutation caught: `merged_sources.is_empty()` early return deleted or
/// inverted.
#[test]
fn no_sources_means_no_list_manager_and_an_open_gate() {
    let config = ConfigV1::test_scaffold();
    assert!(
        !boot_spawns_list_manager(&[], &config),
        "filtering disabled must stay bindable"
    );
}

/// Phase 1b S1: replication carries **policy, not the built map**, so a
/// secondary derives its own Tier-1 bitmask from the replicated policy
/// exactly as a standalone node does. It therefore runs its own list
/// manager, and the readiness gate seeds CLOSED — the manager it does run
/// is what opens it.
///
/// This test asserts the *opposite* of the one it replaces, deliberately.
/// The predicate carried an `is_cluster_secondary` early return from the
/// era when sync shipped the domain map; S1 deleted that transfer while
/// this branch was in flight, and the two met at the merge. Had the early
/// return landed, a secondary would have had no map from either direction:
/// none built locally, and none arriving. The old test would have kept
/// that green.
///
/// Mutation caught: re-adding any secondary-specific early return — the
/// second assertion goes red the moment the role changes the answer.
///
/// Feature-gated because `ClusterRole` is; run with
/// `cargo test --features cluster`.
#[cfg(feature = "cluster")]
#[test]
fn a_cluster_secondary_builds_its_own_map() {
    use crate::config::schema::ClusterRole;
    let sources = vec!["https://lists.example.invalid/a.txt".to_string()];

    let mut config = ConfigV1::test_scaffold();
    assert!(
        boot_spawns_list_manager(&sources, &config),
        "fixture precondition: with sources present and no cluster role \
         this must already be true, or the role cannot be shown to be \
         irrelevant below"
    );

    config.cluster.enabled = true;
    config.cluster.role = ClusterRole::Secondary;
    assert!(
        boot_spawns_list_manager(&sources, &config),
        "S1 made replication policy-only: a secondary builds its own map, \
         so the role must not change this answer. Returning false here \
         leaves the node with no filter map at all"
    );
}

// --- catalog preference (boot_list_persistence §3.0) ------------

/// Bind a loopback listener that counts every inbound connection and
/// answers each one with a proxy error, then drops it.
///
/// Pointing a `reqwest` client's proxy at this address makes every
/// request — whatever URL `Catalog::fetch` hardcodes — terminate here
/// instead of on the internet, and makes "did the code attempt a
/// network call at all?" **directly observable** rather than inferred
/// from a return value both branches produce. The 502 (rather than a
/// bare drop) keeps the failure deterministic and immediate.
fn spawn_connection_counter() -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = count.clone();
    tokio::spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    (addr, count)
}

/// Bind a loopback proxy that holds every request for `lists.example.invalid`
/// unanswered until the client closes, and answers anything else with a 502.
/// The `Notify` fires once such a request head has arrived.
fn spawn_list_holding_proxy() -> (std::net::SocketAddr, Arc<tokio::sync::Notify>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let held = Arc::new(tokio::sync::Notify::new());
    let notify = held.clone();
    tokio::spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        while let Ok((stream, _)) = listener.accept().await {
            let notify = notify.clone();
            tokio::spawn(async move {
                let mut stream = tokio::io::BufReader::new(stream);
                let mut head = String::new();
                let mut line = String::from("start");
                while line != "\r\n" {
                    line.clear();
                    match stream.read_line(&mut line).await {
                        Ok(n) if n > 0 => head.push_str(&line),
                        _ => return,
                    }
                }
                if head.contains("lists.example.invalid") {
                    notify.notify_one();
                    let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
                } else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
            });
        }
    });
    (addr, held)
}

/// A catalog carrying an id that is deliberately **not** in
/// `FALLBACK_ENTRIES`, so "this came from disk" is distinguishable
/// from "this is `Catalog::fallback()`". Without the distinctive id an
/// implementation that ignored the persisted file entirely would pass.
fn probe_catalog() -> Catalog {
    Catalog::from_entries(vec![crate::lists::catalog::CatalogEntry {
        scope: "probe".to_string(),
        topic: Some("marker".to_string()),
        name: "probe".to_string(),
        url: "http://127.0.0.1:1/probe.txt".to_string(),
        entries: 0,
        updated_at: String::new(),
        format: crate::config::schema::BlocklistFormat::Domains,
    }])
}

/// The policy itself, which is the part a future edit is most likely
/// to get backwards.
///
/// With a catalog on disk and a client whose every request lands on a
/// dead loopback proxy:
/// - `Disk` returns the persisted entries **with zero connections** —
///   this is the load-bearing assertion, and it is what fails if the
///   `Disk` early return is dropped and boot goes back to fetching in
///   front of the bind.
/// - `Network` returns the same entries via the fetch-failure arm, but
///   only after actually trying — pinning that the persisted copy beats
///   `FALLBACK_ENTRIES` on a reload with no egress.
#[tokio::test]
async fn catalog_preference_disk_skips_the_network_and_network_tries_it() {
    let dir = tempfile::tempdir().unwrap();
    probe_catalog().save_to_disk(dir.path()).expect("save");

    let (addr, connections) = spawn_connection_counter();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{addr}")).unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let from_disk = fetch_catalog_or_fallback(&client, dir.path(), CatalogPreference::Disk).await;
    assert_eq!(
        from_disk.resolve("probe/marker").as_deref(),
        Some("http://127.0.0.1:1/probe.txt"),
        "Disk must return the persisted catalog, not FALLBACK_ENTRIES"
    );
    assert_eq!(
        connections.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "Disk must not touch the network: this call sits ~530 lines in \
         front of the DNS bind, and a dead link there is up to 30s of \
         household downtime"
    );

    let from_network =
        fetch_catalog_or_fallback(&client, dir.path(), CatalogPreference::Network).await;
    assert_eq!(
        from_network.resolve("probe/marker").as_deref(),
        Some("http://127.0.0.1:1/probe.txt"),
        "a failed fetch must fall back to the persisted copy, which is \
         newer than the compiled-in FALLBACK_ENTRIES"
    );
    assert!(
        connections.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "Network must actually attempt the fetch — it is the only path \
         that ever refreshes the persisted catalog"
    );
}

/// The other half of the fallback chain: no persisted catalog and no
/// reachable network must still yield a usable catalog, never an empty
/// one. `FALLBACK_ENTRIES` is the floor under both preferences.
#[tokio::test]
async fn no_disk_copy_and_no_network_falls_back_to_builtin_entries() {
    let dir = tempfile::tempdir().unwrap();
    let (addr, _connections) = spawn_connection_counter();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{addr}")).unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    for pref in [CatalogPreference::Disk, CatalogPreference::Network] {
        let catalog = fetch_catalog_or_fallback(&client, dir.path(), pref).await;
        assert!(
            catalog.resolve("privacy/ads").is_some(),
            "{pref:?} with neither disk nor network must still resolve the \
             built-in slugs — an empty catalog makes every source unresolvable"
        );
    }
    assert!(
        Catalog::load_from_disk(dir.path()).is_none(),
        "a failed fetch must never persist Catalog::fallback(): freezing \
         the compiled-in entries onto disk stops the next boot from ever \
         fetching a real catalog"
    );
}

/// The `Ok`-arm persistence guard (Minor 3, task 5 review): a fetch
/// that succeeds with zero entries must not be persisted. Predicate
/// test for the same reason the reuse gate
/// (`reuse_gate_rebuilds_when_the_pipeline_inputs_moved`) is one —
/// `Catalog::fetch` hardcodes `https://lists.purge.cc/index.json`, so
/// no offline test can drive `fetch_catalog_or_fallback` into its
/// `Ok` arm at all; this is the seam that actually can be exercised
/// without egress.
#[test]
fn empty_fetched_catalog_is_not_worth_persisting() {
    assert!(
        !catalog_worth_persisting(&Catalog::from_entries(vec![])),
        "an HTTP 200 carrying zero entries must not be persisted — it \
         would freeze every later boot onto an empty catalog"
    );
    let selected =
        admit_fetched_catalog(Catalog::from_entries(vec![]), Some(probe_catalog()), |_| {
            panic!("an unusable fetched catalog must never reach the save boundary")
        });
    assert!(
        selected.resolve("probe/marker").is_some(),
        "the unusable fetch must fall back to the persisted viable catalog"
    );
}

/// Companion to the above: a normal non-empty fetch must still be
/// persisted — a guard that is inverted, or that always returns
/// `false`, would silently make catalog persistence inert.
#[test]
fn nonempty_fetched_catalog_is_worth_persisting() {
    assert!(
        catalog_worth_persisting(&probe_catalog()),
        "a non-empty fetched catalog must still be persisted"
    );
}

#[test]
fn failed_catalog_save_uses_the_prior_reproducible_catalog() {
    let fetched = Catalog::from_entries(vec![crate::lists::catalog::CatalogEntry {
        scope: "new".to_string(),
        topic: Some("only".to_string()),
        name: "New".to_string(),
        url: "https://lists.test/new.txt".to_string(),
        entries: 1,
        updated_at: String::new(),
        format: crate::config::schema::BlocklistFormat::Domains,
    }]);
    let selected = admit_fetched_catalog(fetched, Some(probe_catalog()), |_| {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    });
    assert!(selected.resolve("probe/marker").is_some());
    assert!(
        selected.resolve("new/only").is_none(),
        "a catalog that missed its save boundary must not select URLs for cache stamps"
    );
}

#[test]
fn empty_persisted_catalog_is_not_a_viable_disk_fallback() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("catalog.json"), b"[]").unwrap();
    assert!(
        Catalog::load_from_disk(dir.path()).is_none(),
        "a zero-entry disk catalog must fall through to a viable fallback"
    );
}

/// The one property **no offline test can observe**: that a
/// *successful* fetch persists.
///
/// `Catalog::fetch` hardcodes `https://lists.purge.cc/index.json`, so
/// the `Ok` arm is unreachable without egress — and deleting
/// `save_to_disk` from it leaves the entire offline suite green (47
/// tests, measured) while making the feature inert in production:
/// nothing is ever written, so every boot finds no disk copy and
/// fetches in front of the bind, exactly as before this task.
///
/// Ignored and never wired into the tri-gate, for the reason spelled
/// out on `lists::catalog::tests::fetch_live_catalog`: a network test
/// that gates commits is one purge.cc outage away from blocking all
/// work. Run it when touching this helper:
/// `cargo test --lib -- --ignored cli::commands::start::tests::network_preference_persists`
#[tokio::test]
#[ignore = "hits real https://lists.purge.cc — run with `cargo test -- --ignored`"]
async fn network_preference_persists_a_fetched_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let client = reqwest::Client::builder()
        .user_agent("purge-warden/test")
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let fetched = fetch_catalog_or_fallback(&client, dir.path(), CatalogPreference::Network).await;
    // Discriminates "we reached the live catalog" from "the fetch failed
    // and we got FALLBACK_ENTRIES" — the fallback carries no timestamps,
    // and both resolve the same slugs, so slug resolution cannot tell
    // them apart. Without this the test would fail on a box with no
    // egress and blame the feature.
    assert!(
        fetched
            .entries()
            .first()
            .is_some_and(|e| !e.updated_at.is_empty()),
        "precondition: this test needs egress to lists.purge.cc — it got \
         the compiled-in fallback instead of a live catalog"
    );

    let persisted = Catalog::load_from_disk(dir.path()).expect(
        "a successful fetch must leave a catalog on disk — without this the \
         feature is inert: boot finds nothing and fetches, every time, in \
         front of the bind",
    );
    assert_eq!(
        persisted.resolve("privacy/ads"),
        fetched.resolve("privacy/ads"),
        "the persisted copy must be the catalog just fetched"
    );
}

/// Shutdown publication must close list-manager admission atomically.
#[test]
fn shutdown_publication_closes_list_manager_admission() {
    let (sender, _receiver) = tokio::sync::mpsc::channel(1);
    let endpoint = Arc::new(arc_swap::ArcSwap::from_pointee(
        crate::ipc::socket_server::ListManagerEndpoint::running(sender),
    ));

    publish_list_manager_transitioning(&endpoint);

    assert!(matches!(
        &**endpoint.load(),
        crate::ipc::socket_server::ListManagerEndpoint::Transitioning
    ));
}

/// Keep shutdown admission closed before audit and cleanup can yield.
#[test]
fn shutdown_unpublishes_list_manager_immediately_after_signal_loop() {
    let source = include_str!("../start.rs");
    let signal_loop = source
        .find("let exit_result = signal_loop(")
        .expect("run_server must await the signal loop");
    let unpublish = source
        .find("publish_list_manager_transitioning(&list_cmd_tx_swap);")
        .expect("shutdown must unpublish the list manager");
    let shutdown_audit = source
        .find("// Audit the shutdown before we tear anything down")
        .expect("shutdown audit anchor must remain present");

    assert!(signal_loop < unpublish && unpublish < shutdown_audit);
}

/// Credentials apply once the candidate passed the build and fingerprint
/// checks. The restart-only check is the next one that can reject a reload,
/// then the secrets gate. Credentials applied after either would leave a
/// revoked token working, agent access turned off still on, and the range a
/// narrower `allow_from` drops still admitted, whenever that check or any
/// later one rejects the reload. The list pipeline comes long after.
#[test]
fn a_reload_applies_agent_credentials_before_the_checks_that_can_reject_it() {
    let source = include_str!("reload.rs");
    let find = |anchor: &str| {
        source
            .find(anchor)
            .unwrap_or_else(|| panic!("{anchor} must remain present"))
    };
    let fingerprint = find("\"reload aborted: runtime fingerprint rejected\"");
    let credentials = find("context.hub.reload(&config.api);");
    let narrow = find("context.api_listener.narrow_allow_from(&config.api);");
    let access_off = find("context.api_listener.turn_agent_access_off();");
    let restart_only = find("\"config reload rejected\"");
    let secrets = find("\"reload aborted: secrets file rejected\"");
    let catalog_fetch = find("CatalogPreference::Network).await");
    assert!(fingerprint < credentials && credentials < access_off);
    assert!(credentials < narrow && narrow < restart_only);
    assert!(access_off < restart_only && restart_only < secrets);
    assert!(secrets < catalog_fetch);
}

/// Each reason suffix names what the credential block applied. The marker
/// the CLI advice reads comes first, and the wire cut of a long reason keeps
/// the whole tail.
#[test]
fn a_reload_rejected_after_the_credential_block_names_what_applied() {
    use crate::ipc::errors::{reload_wire_reason, RELOAD_CREDENTIALS_APPLIED};
    for narrowed in [false, true] {
        assert_eq!(credentials_applied_suffix(false, true, narrowed), "");
        assert_eq!(
            credentials_applied_suffix(true, false, narrowed),
            format!("{RELOAD_CREDENTIALS_APPLIED} and agent access is off")
        );
    }
    assert_eq!(
        credentials_applied_suffix(true, true, false),
        RELOAD_CREDENTIALS_APPLIED
    );
    let narrower = credentials_applied_suffix(true, true, true);
    assert_eq!(
        narrower,
        "; the agent credentials were applied and the narrower [api] allow_from is live"
    );
    assert!(narrower.starts_with(RELOAD_CREDENTIALS_APPLIED));

    let wire = reload_wire_reason(&format!("{}{narrower}", "x".repeat(1000)));
    assert!(wire.starts_with('x') && wire.ends_with(&narrower), "{wire}");
    assert_eq!(wire.chars().count(), 512, "cut to the wire limit");
}

/// A `Rejected` record reads as "nothing changed". After the credential
/// block that is false, so every record written there says what applied,
/// through the one helper; the records of the checks before it do not.
#[test]
fn every_reload_rejected_after_the_credential_block_says_what_applied() {
    let source = include_str!("reload.rs");
    let body = source
        .split_once("\npub(super) async fn handle_reload(")
        .and_then(|(_, rest)| rest.split_once("\n}\n"))
        .expect("handle_reload must remain present")
        .0;
    let (before, after) = body
        .split_once("context.hub.reload(&config.api);")
        .expect("the credential block must remain in handle_reload");
    let helper = "credentials_applied(";
    assert!(before.contains("reject_reload("));
    assert!(!before.contains(helper), "{before}");
    let rejected =
        after.matches("AuditResult::Rejected").count() + after.matches("reject_reload(").count();
    assert!(rejected > 0);
    assert_eq!(after.matches(helper).count(), rejected);
}

#[cfg(feature = "cluster")]
#[test]
fn node_rebind_gate_requires_disabled_ip_and_unchanged_live_sources() {
    // Standalone first: no cluster section at all.
    let mut config = ConfigV1::test_scaffold();
    config.ip_blocklists.enabled = false;
    let secrets = crate::config::secrets::Secrets::default();
    let live = ListsFingerprint::from_config(&config, &secrets, Path::new("."));
    // Each input alone closes the gate, and the log line names it. Columns:
    // runtime, live manager, live fingerprint, artifact, running.
    let (l, n) = (Some(&live), None);
    for (runtime, manager, live_fingerprint, artifact, running, closed_by) in [
        (true, true, l, true, true, None),
        (false, true, l, true, true, Some("runtime")),
        (true, false, l, true, true, Some("live_manager")),
        (true, true, n, true, true, Some("live_fingerprint")),
        (true, true, l, false, true, Some("enrollment_artifact")),
        (true, true, l, true, false, Some("manager_running")),
    ] {
        let gate = node_rebind_gate(
            &config,
            runtime,
            manager,
            live_fingerprint,
            &live,
            artifact,
            running,
        );
        assert_eq!(gate.closed_by(), closed_by, "{gate:?}");
    }
    let closed_by = |config: &ConfigV1, next: &ListsFingerprint| {
        node_rebind_gate(config, true, true, Some(&live), next, true, true).closed_by()
    };
    // A legacy cluster config without membership rebinds too.
    config.cluster.enabled = true;
    config.cluster.membership_version = None;
    assert_eq!(closed_by(&config, &live), None);
    config.ip_blocklists.enabled = true;
    let gate = node_rebind_gate(&config, true, true, Some(&live), &live, true, true);
    assert_eq!(gate.closed_by(), Some("ip_lists_off"));
    // The line prints every input with its value.
    assert_eq!(
        format!("{gate:?}"),
        "NodeRebindGate { runtime: true, ip_lists_off: false, \
         live_manager: true, live_fingerprint: true, fingerprint_unchanged: true, \
         enrollment_artifact: true, manager_running: true }"
    );
    config.ip_blocklists.enabled = false;
    config.lists.max_entries += 1;
    let changed = ListsFingerprint::from_config(&config, &secrets, Path::new("."));
    assert_eq!(closed_by(&config, &changed), Some("fingerprint_unchanged"));
    // A fingerprint change names the fields that moved.
    assert_eq!(live.changed_fields(&changed), ["max_entries"]);
    assert!(live.changed_fields(&live).is_empty());
}

#[cfg(feature = "cluster")]
#[test]
fn node_rebind_rejects_enabled_to_disabled_ip_transition() {
    let mut config = ConfigV1::test_scaffold();
    config.cluster.enabled = true;
    config.cluster.membership_version = Some(1);
    config.cluster.role = crate::config::schema::ClusterRole::Primary;
    config.ip_blocklists.enabled = true;
    config.ip_blocklists.inline.push("192.0.2.1".into());
    config
        .ip_blocklists
        .sources
        .push("https://lists.example.test/ips.txt".into());
    let secrets = crate::config::secrets::Secrets::default();
    let live = ListsFingerprint::from_config(&config, &secrets, Path::new("."));
    config.ip_blocklists.enabled = false;
    let next = ListsFingerprint::from_config(&config, &secrets, Path::new("."));
    assert!(!should_reuse_live_lists(true, Some(&live), &next));
    assert_eq!(
        node_rebind_gate(&config, true, true, Some(&live), &next, true, true).closed_by(),
        Some("fingerprint_unchanged")
    );
    assert_eq!(live.changed_fields(&next), ["ip_blocklists_enabled"]);
}

#[cfg(feature = "cluster")]
#[test]
fn post_swap_commit_error_never_classifies_activation_as_applied() {
    let identity = ActivePolicyIdentity {
        daemon_instance_id: "daemon".into(),
        config_revision: "revision".into(),
        operator_policy_hash: "policy".into(),
        resolver_generation: 2,
    };
    let (completion, _rx) = tokio::sync::oneshot::channel();
    let request = ActivationRequest {
        operation_id: "operation".into(),
        request_id: "request".into(),
        actor: "test".into(),
        correlation_id: "correlation".into(),
        expected_config_revision: identity.config_revision.clone(),
        expected_policy_hash: identity.operator_policy_hash.clone(),
        completion,
    };
    assert!(matches!(
        classify_activation(&request, Some(identity), Err("corpus commit failed".into())),
        ActivationResult::Unknown { .. }
    ));
}

/// The full text of the refusal of a boot whose tree does not load.
fn boot_load_refusal(path: &Path) -> String {
    let refused = load_boot_config(path, time::OffsetDateTime::now_utc());
    format!("{:#}", refused.unwrap_err())
}

#[test]
fn schema4_node_bootstrap_refusal_reads_as_plain_text() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        "schema_version = 4\n[server]\ndefault_profile = \"default\"\n[profiles.default]\ndisplay_name = \"Default\"\n[upstream]\nservers = [\"192.0.2.1:53\"]\n",
    )
    .unwrap();
    let message = boot_load_refusal(&path);
    assert!(message.contains("this candidate requires 5"), "{message}");
    assert!(message.contains("suggestion: "), "{message}");
    assert!(!message.contains("VersionMismatch"), "{message}");
}

/// A schema-5 master whose default profile mounts a pack with no file.
#[cfg(feature = "cluster")]
fn missing_pack_master(dir: &Path) -> PathBuf {
    let path = dir.join("config.toml");
    std::fs::write(
        &path,
        "schema_version = 5\n[server]\ndefault_profile = \"default\"\n\
         [profiles.default]\ndisplay_name = \"Default\"\ncustom_lists = [\"minecraft\"]\n\
         [upstream]\nservers = [\"192.0.2.1:53\"]\n\
         [[custom_lists]]\nid = \"minecraft\"\n",
    )
    .unwrap();
    path
}

#[cfg(feature = "cluster")]
#[test]
fn boot_refusal_for_a_missing_mounted_pack_names_lint_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = missing_pack_master(dir.path());
    let message = boot_load_refusal(&path);
    assert!(message.contains("minecraft.txt"), "{message}");
    assert!(
        message.contains("the daemon does not start until the config loads"),
        "{message}"
    );
    assert!(message.contains("`warden config lint`"), "{message}");
    assert!(
        message.contains("`systemctl reset-failed purge-warden`"),
        "{message}"
    );
    assert!(
        message.contains("`systemctl start purge-warden`"),
        "{message}"
    );
    assert!(!message.contains("--safe-mode"), "{message}");
    assert!(!message.contains("config restore"), "{message}");
}

#[cfg(feature = "cluster")]
#[test]
fn boot_refusal_names_restore_when_an_archive_exists() {
    let dir = tempfile::tempdir().unwrap();
    let path = missing_pack_master(dir.path());
    let backups = dir.path().join("backups");
    std::fs::create_dir(&backups).unwrap();
    std::fs::write(backups.join("config-20261001T000000Z.tar.gz"), b"").unwrap();
    let message = boot_load_refusal(&path);
    assert!(
        message.contains("`warden config restore --list`"),
        "{message}"
    );
    assert!(
        message.contains("`warden config restore ARCHIVE`"),
        "{message}"
    );
    assert!(!message.contains("--latest"), "{message}");
    assert!(
        message.contains("`systemctl reset-failed purge-warden`"),
        "{message}"
    );
}

/// The archives sit in the `[backup] dir` of the master that does not
/// load, not in the default `backups` next to it.
#[cfg(feature = "cluster")]
#[test]
fn boot_refusal_names_restore_from_the_configured_backup_dir() {
    let dir = tempfile::tempdir().unwrap();
    let path = missing_pack_master(dir.path());
    let configured = dir.path().join("configured");
    std::fs::create_dir(&configured).unwrap();
    std::fs::write(configured.join("config-20261001T000000Z.tar.gz"), b"").unwrap();
    let mut master = std::fs::read_to_string(&path).unwrap();
    master.push_str(&format!("[backup]\ndir = {configured:?}\n"));
    std::fs::write(&path, master).unwrap();
    let message = boot_load_refusal(&path);
    assert!(message.contains("minecraft.txt"), "{message}");
    assert!(
        message.contains("`warden config restore --list`"),
        "{message}"
    );
    assert!(!dir.path().join("backups").exists());
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn secondary_bootstrap_refusal_names_the_primary_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        format!(
            "schema_version = 5\n[server]\nlisten = \"127.0.0.1:15354\"\n\
             [node]\nid = \"33333333-3333-4333-8333-333333333333\"\n\
             [cluster]\nenabled = true\nrole = \"secondary\"\npeer = \"https://192.0.2.1\"\n\
             membership_version = 1\ncluster_id = \"11111111-1111-4111-8111-111111111111\"\n\
             primary_node_id = \"22222222-2222-4222-8222-222222222222\"\n\
             primary_cert_fingerprint = \"{}\"\n",
            "a".repeat(64)
        ),
    )
    .unwrap();
    let message = format!("{:#}", prepare_nodes_before_load(&path).await.unwrap_err());
    assert!(message.contains("node credential absent"), "{message}");
    assert!(
        message.contains("a complete corpus from its primary https://192.0.2.1"),
        "{message}"
    );
    assert!(message.contains("serves no DNS"), "{message}");
    assert!(
        message.contains("`systemctl reset-failed purge-warden`"),
        "{message}"
    );
    assert!(
        message.contains("\"Cluster secondaries\" in docs/UPGRADE_RECOVERY.md"),
        "{message}"
    );
    assert!(
        include_str!("../../../../docs/UPGRADE_RECOVERY.md").contains("\n## Cluster secondaries\n")
    );
}

#[cfg(feature = "cluster")]
#[test]
fn failed_rebind_commit_shows_proof_only_for_unchanged_pair() {
    assert!(rebind_left_pair_unchanged(
        Some("old"),
        Ok(Some("old".into()))
    ));
    assert!(!rebind_left_pair_unchanged(
        Some("old"),
        Ok(Some("new".into()))
    ));
    assert!(!rebind_left_pair_unchanged(Some("old"), Ok(None)));
    assert!(!rebind_left_pair_unchanged(
        Some("old"),
        Err(anyhow::anyhow!("pair unreadable"))
    ));
}

/// A Partial boot or reload hides the pair proof and leaves the pair
/// unclaimed; the next complete publication must show and claim it.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn complete_publication_restores_a_hidden_pair_proof() {
    use crate::cluster::node_control::ActivePairProvider;
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    std::fs::create_dir(dir.path().join("lists")).unwrap();
    std::fs::write(
        dir.path().join("lists/fixture.txt"),
        "blocked.example.com\n",
    )
    .unwrap();
    let mut config = ConfigV1::test_scaffold();
    config.schema_version = 4;
    let mut row = wiring_blocklist("fixture", "https://imported.local/fixture.txt", true);
    row.trust = crate::config::schema::BlocklistTrust::Local;
    config.blocklists = vec![row];
    let plan = crate::lists::source_key::ResolvedSourcePlan::build_for_schema(
        &crate::lists::catalog::Catalog::fallback(),
        &config.lists.sources,
        &config.blocklists,
        &config.profiles,
        crate::lists::source_key::RowControlDefaults {
            max_entries: config.lists.max_entries,
            update_interval_secs: config.lists.update_interval_secs,
        },
        config.schema_version,
    )
    .unwrap();
    let bits = crate::lists::source_key::SourceBitMap::from_plan(&plan).unwrap();
    let masks = bits.project_policy(&config.blocklists, &config.profiles);
    let mut mgr = ListManager::with_plan_and_tokens(
        reqwest::Client::new(),
        Arc::new(FilterEngine::new()),
        plan.clone(),
        Duration::from_secs(3600),
        bits,
        crate::lists::source_key::SourceTokenMap::default(),
        config.lists.max_body_bytes,
        config.lists.max_entries,
        Some(dir.path().join("cache")),
    );
    ManagerWiring::from_config(
        &config,
        &config_path,
        &plan,
        dir.path().to_path_buf(),
        masks,
        ListStateWriteback::ReadOnly,
    )
    .apply(&mut mgr);
    let context = nodes_runtime::NodeCorpusRuntime::load(&config_path, &config, true)
        .unwrap()
        .unwrap();
    let provider = context.active_pair_provider(true);
    provider.set_proof_available(false);
    let observe = Arc::new(crate::cluster::ClusterObserve::new_secondary(
        None,
        "https://192.0.2.10:8053".into(),
        45,
    ));
    let active_policy = || {
        let mut status = crate::cluster::lifecycle::LifecycleStatus::default();
        observe.enrich_nodes_status(&mut status);
        status.active_policy
    };
    nodes_runtime::wire_live_manager(
        &mut mgr,
        &config,
        None,
        Some(&observe),
        None,
        Some(&provider),
    );
    let artifact = crate::cluster::dto::ArtifactIdentity {
        primary_lineage: "a".repeat(64),
        policy_epoch: 1,
        artifact_hash: "b".repeat(64),
        config_revision: "c".repeat(64),
        operator_policy_hash: "d".repeat(64),
    };
    // The previous policy's pair is still active in the store.
    let previous = crate::cluster::dto::ArtifactIdentity {
        artifact_hash: "e".repeat(64),
        ..artifact.clone()
    };
    context
        .publish_primary(None, &previous, Vec::new())
        .unwrap();
    context
        .finish_activation(
            Some(&mut mgr),
            Some(&observe),
            None,
            Some(&artifact),
            Vec::new(),
        )
        .unwrap();
    assert!(provider.enrollment_pair().await.is_err());
    assert_eq!(active_policy(), None, "the previous pair was claimed");
    mgr.refresh_with_mode(crate::lists::manager::RefreshMode::Force)
        .await;
    assert_eq!(provider.enrollment_pair().await.unwrap().policy, artifact);
    assert_eq!(active_policy(), Some(artifact));
}

/// Boot and refresh a node whose one IP source never downloaded and has no
/// retained body, as `primary` (a cluster primary) or as a standalone with
/// `None`. Returns the store's manifest for the new policy, whether the pair
/// proof is available, the active policy, and the configured IP sources.
#[cfg(feature = "cluster")]
async fn publish_without_an_ip_body(
    primary: Option<&Arc<crate::cluster::ClusterState>>,
) -> (
    anyhow::Result<crate::cluster::corpus::CorpusManifest>,
    bool,
    Option<crate::cluster::dto::ArtifactIdentity>,
    Vec<String>,
) {
    use crate::cluster::node_control::ActivePairProvider;
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    std::fs::create_dir(dir.path().join("lists")).unwrap();
    std::fs::write(
        dir.path().join("lists/fixture.txt"),
        "blocked.example.com\n",
    )
    .unwrap();
    let mut config = ConfigV1::test_scaffold();
    config.schema_version = 4;
    let mut row = wiring_blocklist("fixture", "https://imported.local/fixture.txt", true);
    row.trust = crate::config::schema::BlocklistTrust::Local;
    config.blocklists = vec![row];
    // A literal private address: the fetch is refused before any connection.
    config.ip_blocklists.enabled = true;
    config.ip_blocklists.sources = vec!["https://192.168.0.1/ips".into()];
    let plan = crate::lists::source_key::ResolvedSourcePlan::build_for_schema(
        &crate::lists::catalog::Catalog::fallback(),
        &config.lists.sources,
        &config.blocklists,
        &config.profiles,
        crate::lists::source_key::RowControlDefaults {
            max_entries: config.lists.max_entries,
            update_interval_secs: config.lists.update_interval_secs,
        },
        config.schema_version,
    )
    .unwrap();
    let bits = crate::lists::source_key::SourceBitMap::from_plan(&plan).unwrap();
    let masks = bits.project_policy(&config.blocklists, &config.profiles);
    let mut mgr = ListManager::with_plan_and_tokens(
        reqwest::Client::new(),
        Arc::new(FilterEngine::new()),
        plan.clone(),
        Duration::from_secs(3600),
        bits,
        crate::lists::source_key::SourceTokenMap::default(),
        config.lists.max_body_bytes,
        config.lists.max_entries,
        Some(dir.path().join("cache")),
    );
    ManagerWiring::from_config(
        &config,
        &config_path,
        &plan,
        dir.path().to_path_buf(),
        masks,
        ListStateWriteback::ReadOnly,
    )
    .apply(&mut mgr);
    let context = nodes_runtime::NodeCorpusRuntime::load(&config_path, &config, true)
        .unwrap()
        .unwrap();
    let provider = context.active_pair_provider(true);
    provider.set_proof_available(false);
    let observe = Arc::new(crate::cluster::ClusterObserve::new_secondary(
        None,
        "https://192.0.2.10:8053".into(),
        45,
    ));
    nodes_runtime::wire_live_manager(
        &mut mgr,
        &config,
        None,
        Some(&observe),
        primary,
        Some(&provider),
    );
    let artifact = crate::cluster::dto::ArtifactIdentity {
        primary_lineage: "a".repeat(64),
        policy_epoch: 1,
        artifact_hash: "b".repeat(64),
        config_revision: "c".repeat(64),
        operator_policy_hash: "d".repeat(64),
    };
    // The previous policy's pair is still active in the store.
    let previous = crate::cluster::dto::ArtifactIdentity {
        artifact_hash: "e".repeat(64),
        ..artifact.clone()
    };
    context
        .publish_primary(None, &previous, Vec::new())
        .unwrap();
    // The lenient boot found no body for the IP source: no auxiliary.
    context
        .finish_activation(
            Some(&mut mgr),
            Some(&observe),
            primary,
            Some(&artifact),
            Vec::new(),
        )
        .unwrap();
    mgr.refresh_with_mode(crate::lists::manager::RefreshMode::Force)
        .await;
    let mut status = crate::cluster::lifecycle::LifecycleStatus::default();
    observe.enrich_nodes_status(&mut status);
    (
        context.store.manifest_for_artifact(&artifact.artifact_hash),
        provider.enrollment_pair().await.is_ok(),
        status.active_policy,
        config.ip_blocklists.sources,
    )
}

/// Every secondary would refuse a corpus without the configured IP list, so
/// a primary publishes none and keeps its pair proof hidden.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn an_ip_source_without_a_body_publishes_no_corpus() {
    let primary = Arc::new(crate::cluster::ClusterState::new(
        crate::config::schema::ClusterRole::Primary,
        1,
        "a".repeat(64),
        Vec::new(),
    ));
    let (published, pair, active, sources) = publish_without_an_ip_body(Some(&primary)).await;
    assert!(
        published
            .as_ref()
            .is_err_and(crate::cluster::corpus::is_not_found),
        "a secondary refuses this corpus: {:?}",
        published.map(|manifest| manifest.verify_auxiliary(&sources))
    );
    assert!(!pair, "the pair proof is available");
    assert_eq!(active, None);
}

/// Nothing reads a standalone node's corpus, so the IP list it lacks does not
/// hold back its publication.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_standalone_publishes_its_corpus_without_an_ip_body() {
    let (published, pair, _, _) = publish_without_an_ip_body(None).await;
    assert!(published.unwrap().auxiliary.is_empty());
    assert!(pair, "the pair proof is hidden");
}

#[test]
fn audit_log_path_through_an_alias_is_the_canonical_path() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let etc = root.join("etc-purge-warden");
    let state = root.join("var-lib-purge-warden");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::write(etc.join("config.toml"), "").unwrap();
    let alias = root.join("alias");
    std::os::unix::fs::symlink(&etc, &alias).unwrap();
    let _mapping = crate::config::state_dir::map_for_test(&etc, &state);
    assert_eq!(
        audit_log_path(&alias.join("config.toml")),
        audit_log_path(&etc.join("config.toml"))
    );
    assert_eq!(
        audit_log_path(&alias.join("config.toml")),
        state.join("audit/audit.log")
    );
}

/// A Nodes listener that came after prepare refuses the listener commit,
/// when the rest of the reload is already live. The refusal names what did
/// apply, the gate values did, and the old listener keeps serving.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_refused_listener_commit_says_what_the_reload_applied() {
    use crate::cluster::node_control::NodeListenerControl;
    use crate::config::settings::ApiConfig;
    use std::os::unix::fs::PermissionsExt;

    let (transport, listener) = listener_with_nodes();
    let dir = tempfile::tempdir().unwrap();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, key) = (dir.path().join("api.crt"), dir.path().join("api.key"));
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    std::fs::write(&key, certified.key_pair.serialize_pem()).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let api = |listen, mcp_enabled| ApiConfig {
        enabled: true,
        listen,
        mcp_enabled,
        tls_cert: Some(cert.clone()),
        tls_key: Some(key.clone()),
        ..ApiConfig::default()
    };
    // Both bound at once, so the two ports differ.
    let probes = [(); 2].map(|()| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let [old, moved] = probes.map(|probe| probe.local_addr().unwrap());
    let (old, new) = (api(old, false), api(moved, true));
    listener.start(&old).await.unwrap();
    listener.remember_accepted(&old);
    let prepared = listener
        .prepare(&ApiConfig {
            allow_from: vec!["192.0.2.0/24".into()],
            ..new
        })
        .await
        .unwrap();
    // A Nodes listener shares the old socket, with the pair it lends.
    let lent = transport.existing_material(old.listen).await.unwrap();
    transport.prepare(lent.unwrap()).await.unwrap();

    let failed = std::sync::atomic::AtomicBool::new(true);
    let change = Some(ListenerChange::Prepared(prepared));
    let refusal = commit_and_record_api_listener(change, &listener, &failed, &api(moved, true))
        .await
        .unwrap();
    assert!(
        refusal.starts_with("API listener change not applied: "),
        "{refusal}"
    );
    assert!(
        !failed.load(std::sync::atomic::Ordering::Relaxed),
        "the old listener serves"
    );
    assert!(matches!(
        ReloadVerdict::Applied {
            has_schedules: false,
            refused: Some(refusal.clone()),
        }
        .reply(),
        crate::ipc::ReloadReply::Rejected(_)
    ));
    assert!(refusal.contains("also serve the Nodes peers"), "{refusal}");
    assert!(
        refusal.contains("Nodes tab, Edit this node, new port"),
        "{refusal}"
    );
    assert!(
        refusal.ends_with(
            "The rest of the reload applied, [api] mcp_enabled, allow_from and the agent credentials included"
        ),
        "{refusal}"
    );
    let client = reqwest::Client::builder()
        .resolve("localhost", old.listen)
        .add_root_certificate(
            reqwest::Certificate::from_pem(certified.cert.pem().as_bytes()).unwrap(),
        )
        .build()
        .unwrap();
    let url = format!("https://localhost:{}", old.listen.port());
    client.get(format!("{url}/healthz")).send().await.unwrap();
    // On, and this client is outside the new allow_from.
    let agent = client.post(format!("{url}/mcp")).send().await.unwrap();
    assert_eq!(agent.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(
        std::net::TcpStream::connect(moved).is_err(),
        "{moved} serves"
    );
    let status = listener.status();
    assert_eq!(status.endpoint, Some(old.listen));
    assert!(status.mcp, "the gate values apply");
    assert_eq!(commit_api_listener(None).await, None);
    // The refused config stays out of the retry: the old one still runs.
    listener.retry_start().await.unwrap();
    assert_eq!(listener.status().endpoint, Some(old.listen));
    listener.shutdown().await;
    transport.shutdown().await;
}

/// The old socket could not come back after the refusal, so the listener
/// serves nothing and the retry has to bring it up.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_refused_commit_with_nothing_served_sets_the_flag() {
    use crate::cluster::node_control::NodeListenerControl;
    use crate::config::settings::ApiConfig;
    use std::os::unix::fs::PermissionsExt;

    let (transport, listener) = listener_with_nodes();
    let dir = tempfile::tempdir().unwrap();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, key) = (dir.path().join("api.crt"), dir.path().join("api.key"));
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    std::fs::write(&key, certified.key_pair.serialize_pem()).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let api = |listen| ApiConfig {
        enabled: true,
        listen,
        tls_cert: Some(cert.clone()),
        tls_key: Some(key.clone()),
        ..ApiConfig::default()
    };
    let probe = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let wildcard = probe.local_addr().unwrap();
    drop(probe);
    let specific = std::net::SocketAddr::from(([127, 0, 0, 1], wildcard.port()));

    listener.start(&api(wildcard)).await.unwrap();
    // A move between a wildcard and a specific address stops the old socket.
    let prepared = listener.prepare(&api(specific)).await.unwrap();
    let lent = transport.existing_material(wildcard).await.unwrap();
    transport.prepare(lent.unwrap()).await.unwrap();
    // Another address on the port keeps the wildcard from binding again.
    let _foreign = std::net::TcpListener::bind(("127.0.0.2", wildcard.port())).unwrap();

    let failed = std::sync::atomic::AtomicBool::new(false);
    let change = Some(ListenerChange::Prepared(prepared));
    let refusal = commit_and_record_api_listener(change, &listener, &failed, &api(specific))
        .await
        .unwrap();
    assert!(refusal.contains("is down too"), "{refusal}");
    assert!(failed.load(std::sync::atomic::Ordering::Relaxed));
    listener.shutdown().await;
    transport.shutdown().await;
}

/// A listener that shares its pair with the Nodes transport.
#[cfg(feature = "cluster")]
fn listener_with_nodes() -> (
    Arc<crate::api::node_transport::NodeTransport>,
    Arc<crate::api::listener::ApiListener>,
) {
    let transport = crate::api::node_transport::NodeTransport::new();
    transport.install_node_router(axum::Router::new()).unwrap();
    let listener = crate::api::listener::ApiListener::new(crate::api::listener::ApiListenerParts {
        api_state: crate::api::handlers::tests::test_state_with_stats(),
        rest_enabled: true,
        metrics_enabled: false,
        runtime_enabled: true,
        mcp: Some(Arc::new(|_listen, _names| {
            Ok(axum::Router::new().route("/mcp", axum::routing::post(|| async {})))
        })),
        transport: Arc::clone(&transport),
    });
    (transport, listener)
}

fn plain_api_listener() -> Arc<crate::api::listener::ApiListener> {
    plain_api_listener_with(true)
}

fn plain_api_listener_with(rest_enabled: bool) -> Arc<crate::api::listener::ApiListener> {
    crate::api::listener::ApiListener::new(crate::api::listener::ApiListenerParts {
        api_state: crate::api::handlers::tests::test_state_with_stats(),
        rest_enabled,
        metrics_enabled: false,
        runtime_enabled: false,
        mcp: None,
        #[cfg(feature = "cluster")]
        transport: crate::api::node_transport::NodeTransport::new(),
    })
}

fn plain_api(listen: std::net::SocketAddr) -> crate::config::settings::ApiConfig {
    crate::config::settings::ApiConfig {
        enabled: true,
        listen,
        ..crate::config::settings::ApiConfig::default()
    }
}

/// After a failed start at boot nothing is served, and rejecting a reload
/// would protect nothing. A prepare that fails the same way lets the rest
/// of the reload apply, and the reload's record carries the error.
#[tokio::test]
async fn a_failed_prepare_with_nothing_served_lets_the_reload_apply() {
    let listener = plain_api_listener();
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let api = plain_api(held.local_addr().unwrap());
    assert!(listener.start(&api).await.is_err(), "the port is held");
    assert_eq!(listener.status().endpoint, None);

    let change = prepare_api_listener(&listener, &api).await.unwrap();
    let error = commit_api_listener(Some(change)).await.unwrap();
    assert!(error.starts_with("API listener not started: "), "{error}");
    assert!(error.contains("Address already in use"), "{error}");
    assert!(
        error.ends_with("The rest of the reload applied, the agent credentials included"),
        "{error}"
    );
    assert_eq!(listener.status().endpoint, None);
}

/// A reload that finds nothing served applied, so it answers success with
/// its reason, and the health model reports the API.
#[tokio::test]
async fn a_failed_prepare_with_nothing_served_sets_the_flag_and_answers_success() {
    let listener = plain_api_listener();
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let api = plain_api(held.local_addr().unwrap());
    let failed = std::sync::atomic::AtomicBool::new(false);

    let change = prepare_api_listener(&listener, &api).await.unwrap();
    let reason = commit_and_record_api_listener(Some(change), &listener, &failed, &api)
        .await
        .unwrap();
    assert!(failed.load(std::sync::atomic::Ordering::Relaxed));
    let reply = ReloadVerdict::Applied {
        has_schedules: false,
        refused: Some(reason.clone()),
    }
    .reply();
    assert_eq!(reply, crate::ipc::ReloadReply::AppliedWithoutApi(reason));

    // Nothing runs, so the reload's config is the one to retry.
    drop(held);
    listener.retry_start().await.unwrap();
    assert_eq!(listener.status().endpoint, Some(api.listen));
    listener.shutdown().await;
}

#[tokio::test]
async fn a_committed_listener_clears_the_flag() {
    let listener = plain_api_listener();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let free = probe.local_addr().unwrap();
    drop(probe);
    let failed = std::sync::atomic::AtomicBool::new(true);

    let change = prepare_api_listener(&listener, &plain_api(free))
        .await
        .unwrap();
    let refused =
        commit_and_record_api_listener(Some(change), &listener, &failed, &plain_api(free)).await;
    assert_eq!(refused, None);
    assert!(!failed.load(std::sync::atomic::Ordering::Relaxed));
    listener.retry_start().await.unwrap();
    listener.shutdown().await;

    // A config with the API off serves nothing, and nothing failed.
    let off = plain_api_listener_with(false);
    failed.store(true, std::sync::atomic::Ordering::Relaxed);
    let change = prepare_api_listener(&off, &plain_api(free)).await.unwrap();
    let refused =
        commit_and_record_api_listener(Some(change), &off, &failed, &plain_api(free)).await;
    assert_eq!(refused, None);
    assert_eq!(off.status().endpoint, None);
    assert!(!failed.load(std::sync::atomic::Ordering::Relaxed));
}

#[tokio::test]
async fn the_retry_starts_the_listener_once_its_port_is_free_and_clears_the_flag() {
    let listener = plain_api_listener();
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let api = plain_api(held.local_addr().unwrap());
    listener.remember_accepted(&api);
    let failed = std::sync::atomic::AtomicBool::new(true);
    let mut last_error = None;

    retry_api_listener(&listener, &failed, &mut last_error).await;
    assert!(failed.load(std::sync::atomic::Ordering::Relaxed));
    assert_eq!(listener.status().endpoint, None);

    drop(held);
    retry_api_listener(&listener, &failed, &mut last_error).await;
    assert!(!failed.load(std::sync::atomic::Ordering::Relaxed));
    assert_eq!(listener.status().endpoint, Some(api.listen));
    listener.shutdown().await;
}

/// Each new reason shows once, as when Nodes takes the port, and a repeat
/// does not. A success forgets the reason, so the same one shows again.
#[tokio::test]
async fn a_failed_retry_logs_at_error_only_when_its_reason_changes() {
    let listener = plain_api_listener();
    // All bound at once, so the ports differ.
    let [first, second, free] =
        [(); 3].map(|()| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let endpoint = |held: &std::net::TcpListener| plain_api(held.local_addr().unwrap());
    let failed = std::sync::atomic::AtomicBool::new(true);
    let mut last_error = None;

    crate::common::log_capture::arm_log_capture();
    listener.remember_accepted(&endpoint(&first));
    retry_api_listener(&listener, &failed, &mut last_error).await;
    retry_api_listener(&listener, &failed, &mut last_error).await;
    listener.remember_accepted(&endpoint(&second));
    retry_api_listener(&listener, &failed, &mut last_error).await;
    retry_api_listener(&listener, &failed, &mut last_error).await;

    listener.remember_accepted(&endpoint(&free));
    drop(free);
    retry_api_listener(&listener, &failed, &mut last_error).await;
    assert!(!failed.load(std::sync::atomic::Ordering::Relaxed));
    listener.remember_accepted(&endpoint(&second));
    retry_api_listener(&listener, &failed, &mut last_error).await;

    let errors = crate::common::log_capture::take_log_capture()
        .into_iter()
        .filter(|(level, message)| {
            *level == tracing::Level::ERROR && message.contains("API listener retry failed")
        })
        .count();
    assert_eq!(errors, 3);
    listener.shutdown().await;
}

/// A config with the API off serves nothing too, so the retry goes by the
/// flag and not by the listener status.
#[test]
fn the_api_retry_arm_runs_only_on_the_health_flag() {
    assert!(include_str!("../start.rs").contains(
        "api_retry_tick.tick(), if inputs.runtime_reload.is_some_and(api_listener_down) =>"
    ));
}

/// A boot on the copy has no node corpus, so without this arm it fetches every
/// list before the DNS bind, which fails on a host that resolves through itself.
#[test]
fn a_boot_on_the_copy_takes_the_ip_filter_from_the_retained_bodies() {
    assert!(include_str!("../start.rs").contains(
        "else if on_copy && config.ip_blocklists.enabled {\n        \
         Some(copy_boot_ip_filter(config_path, config, &list_client).await)"
    ));
}

/// A boot on the copy never reaches `remember_accepted`, so even a tick that
/// fires has nothing to start the API from.
#[tokio::test]
async fn the_retry_starts_nothing_before_a_config_was_accepted() {
    let listener = plain_api_listener();
    let failed = std::sync::atomic::AtomicBool::new(true);
    let mut last_error = None;
    retry_api_listener(&listener, &failed, &mut last_error).await;
    assert!(failed.load(std::sync::atomic::Ordering::Relaxed));
    let error = last_error.unwrap();
    assert!(error.contains("no accepted [api] config"), "{error}");
}

/// A serving listener keeps its last config, so its refused prepare still
/// rejects the reload.
#[tokio::test]
async fn a_refused_prepare_on_a_serving_listener_rejects_the_reload() {
    let listener = plain_api_listener();
    // Both bound at once, so the two ports differ.
    let [probe, held] = [(); 2].map(|()| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let served = probe.local_addr().unwrap();
    drop(probe);
    listener.start(&plain_api(served)).await.unwrap();

    let refused = prepare_api_listener(&listener, &plain_api(held.local_addr().unwrap())).await;
    assert!(refused.is_err());
    assert_eq!(listener.status().endpoint, Some(served));
    listener.shutdown().await;
}

/// A regression guard: agent credentials were never in the restart-only
/// fingerprint, and a credential write, even one with a bad entry, must
/// not put them there. Agent access turned on and a new `allow_from` must
/// not make a reload restart-only either.
#[test]
fn a_reload_after_a_credential_write_with_a_bad_entry_is_not_refused_as_restart_only() {
    let mut config = ConfigV1::test_scaffold();
    let baseline = RestartOnlyRuntimeFingerprint::from_config(&config).unwrap();
    let mut bad = toml::Table::new();
    bad.insert("name".into(), "no hash".into());
    bad.insert("unknown".into(), toml::Value::Table(toml::Table::new()));
    config.api.credentials.push(bad);
    config.api.mcp_enabled = true;
    config.api.allow_from.push("192.0.2.0/24".into());
    let candidate = RestartOnlyRuntimeFingerprint::from_config(&config).unwrap();
    assert!(
        baseline.changed_sections(&candidate).is_empty(),
        "{:?}",
        baseline.changed_sections(&candidate)
    );
}

/// The first `warden agent cert regenerate` sets `[api] tls_cert` and
/// `tls_key`, and the API listener applies a new pair or a new `listen` on
/// reload.
#[test]
fn a_reload_after_agent_cert_regenerate_is_accepted() {
    let mut config = ConfigV1::test_scaffold();
    let baseline = RestartOnlyRuntimeFingerprint::from_config(&config).unwrap();
    config.api.tls_cert = Some("/var/lib/purge-warden/.warden-agent-tls/agent.crt".into());
    config.api.tls_key = Some("/var/lib/purge-warden/.warden-agent-tls/agent.key".into());
    config.api.listen = "192.0.2.7:8053".parse().unwrap();
    let candidate = RestartOnlyRuntimeFingerprint::from_config(&config).unwrap();
    assert!(
        baseline.changed_sections(&candidate).is_empty(),
        "{:?}",
        baseline.changed_sections(&candidate)
    );
}

/// Batches still queued when the daemon stops read `Undelivered` at once,
/// and the closed channel refuses the next send.
#[tokio::test]
async fn queued_reloads_are_answered_when_the_daemon_stops() {
    let (tx, mut rx) = mpsc::channel(1);
    let (batch, reply) = crate::ipc::ReloadBatch::single(None);
    tx.send(batch).await.unwrap();

    retire_reload_queue(&mut rx);

    assert_eq!(reply.await, Ok(crate::ipc::ReloadReply::Undelivered));
    assert!(tx
        .send(crate::ipc::ReloadBatch::unanswered(None))
        .await
        .is_err());
}

/// A listener change that did not apply answers the callers as a
/// rejection with its reason, though the rest of the reload is live.
#[test]
fn a_listener_refusal_answers_rejected() {
    let refused = ReloadVerdict::Applied {
        has_schedules: true,
        refused: Some("x".into()),
    };
    assert_eq!(
        refused.reply(),
        crate::ipc::ReloadReply::Rejected("x".into())
    );
    let applied = ReloadVerdict::Applied {
        has_schedules: true,
        refused: None,
    };
    assert_eq!(applied.reply(), crate::ipc::ReloadReply::Applied);
}

#[tokio::test]
async fn a_failed_dns_server_gives_its_reason_and_a_stop() {
    let (stop, mut stops) = mpsc::channel(1);
    let (handle, mut failed) =
        spawn_dns_server(async { Err(anyhow::anyhow!("socket gone")) }, stop);
    assert!(handle.await.unwrap().is_err());
    assert_eq!(failed.try_recv().unwrap(), "socket gone");
    assert_eq!(stops.try_recv().unwrap(), None);
}

#[tokio::test]
async fn a_queued_stop_does_not_hold_up_a_failed_dns_server() {
    let (stop, mut stops) = mpsc::channel(1);
    stop.try_send(Some(7)).unwrap();
    let (handle, mut failed) =
        spawn_dns_server(async { Err(anyhow::anyhow!("socket gone")) }, stop);
    let ended = tokio::time::timeout(Duration::from_secs(5), handle).await;
    assert!(ended
        .expect("a full channel hung the task")
        .unwrap()
        .is_err());
    assert_eq!(failed.try_recv().unwrap(), "socket gone");
    assert_eq!(stops.try_recv().unwrap(), Some(7));
}

#[tokio::test]
async fn a_clean_end_of_the_dns_server_gives_neither() {
    let (stop, mut stops) = mpsc::channel(1);
    let (handle, mut failed) = spawn_dns_server(async { Ok(()) }, stop);
    assert!(handle.await.unwrap().is_ok());
    assert!(failed.try_recv().is_err());
    assert!(stops.try_recv().is_err());
}

#[test]
fn a_failed_dns_server_turns_a_stop_into_an_error() {
    let failure = || Some("socket gone".to_string());
    assert_eq!(
        start_outcome(Ok(SignalLoopExit::Stopped(None)), None).unwrap(),
        StartOutcome::Stopped
    );
    assert_eq!(
        start_outcome(Ok(SignalLoopExit::Stopped(Some(0))), failure())
            .unwrap_err()
            .to_string(),
        "DNS server stopped: socket gone"
    );
    assert_eq!(
        start_outcome(Err(anyhow::anyhow!("signal loop failed")), failure())
            .unwrap_err()
            .to_string(),
        "signal loop failed",
        "a signal loop error must not be lost"
    );
}

#[cfg(feature = "cluster")]
#[test]
fn a_managed_restart_stands_over_a_failed_dns_server() {
    let exit = SignalLoopExit::ManagedRestart(ManagedRestartSignal {
        operation_id: "operation".into(),
        step_id: "step".into(),
    });
    assert!(matches!(
        start_outcome(Ok(exit), Some("socket gone".into())),
        Ok(StartOutcome::ManagedRestart(_))
    ));
}

#[cfg(feature = "cluster")]
#[test]
fn pinned_parse_ignores_only_resolved_credentials() {
    use crate::config::secrets::{load_secrets, Secrets};
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let mut file = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
    writeln!(file, "fixture = \"example\"").unwrap();
    let mut config = ConfigV1::test_scaffold();
    let mut source = wiring_blocklist("private", "https://lists.example.test/private", true);
    source.auth_token_ref = Some("fixture".to_owned());
    config.blocklists = vec![source];
    let prepared = ListsFingerprint::from_config(&config, &Secrets::empty(), dir.path());
    let secrets = load_secrets(file.path()).unwrap();
    let resolved = ListsFingerprint::from_config(&config, &secrets, dir.path());
    assert_ne!(prepared, resolved);
    assert!(resolved.matches_pinned_inputs(&prepared));
    config.blocklists[0].auth_token_ref = None;
    let changed = ListsFingerprint::from_config(&config, &secrets, dir.path());
    assert!(!changed.matches_pinned_inputs(&prepared));
}

use super::*;
use crate::ipc::errors::IPC_ERROR_TRACKING_NOT_ENABLED;
use crate::lists::status::{CorpusFreeze, CorpusRefusal, CycleMark, CycleOutcome, ServedState};
use time::macros::datetime;

// ── the tracking block without the admin token ───────────────────

#[test]
fn only_a_token_refusal_says_tracking_needs_the_token() {
    let error = |message: &str| IpcResponse::Error {
        message: message.to_owned(),
    };
    for refusal in [
        NO_TOKEN_FILE_MSG,
        NO_TOKEN_CONFIGURED_MSG,
        IPC_ERROR_TOKEN_REQUIRED,
        IPC_ERROR_TOKEN_MISMATCH,
        "could not read the token file at /var/lib/purge-warden/token: denied.",
    ] {
        let reply = Some(error(refusal));
        assert!(tracking_needs_token(None, reply.as_ref()), "{refusal}");
        assert!(
            tracking_needs_token(Some(true), reply.as_ref()),
            "{refusal}"
        );
        assert!(
            !tracking_needs_token(Some(false), reply.as_ref()),
            "{refusal}"
        );
    }
    for other in [IPC_ERROR_TRACKING_NOT_ENABLED, "connection reset by peer"] {
        assert!(!tracking_needs_token(None, Some(&error(other))), "{other}");
    }
    assert!(!tracking_needs_token(None, None));
    let not_an_error = IpcResponse::Ok {
        message: NO_TOKEN_FILE_MSG.to_owned(),
    };
    assert!(!tracking_needs_token(None, Some(&not_an_error)));
}

// ── the daemon-unreachable `lists:` line ─────────────────────────

/// A v1 config with `[[blocklists]]` and no legacy array must not be
/// reported as having no lists.
///
/// Checking only `cfg.lists.sources.is_empty()` would print `(none)`
/// for every pure-v1 config, misreading a healthy config's lists as
/// having failed to load.
#[test]
fn v1_blocklists_are_not_reported_as_no_lists() {
    let lines = format_config_lists_lines(13, 13, &[]).join("\n");
    assert!(
        !lines.contains("(none)"),
        "thirteen configured lists were reported as none: {lines}"
    );
    assert!(lines.contains("13"), "{lines}");
}

/// `(none)` is still correct, but only when BOTH surfaces are empty.
#[test]
fn none_is_reserved_for_a_config_with_no_lists_at_all() {
    assert_eq!(
        format_config_lists_lines(0, 0, &[]),
        vec!["lists:      (none)".to_string()]
    );
}

/// The count of disabled entries is shown only when it is non-zero —
/// and it must be shown, since a disabled list filters nothing.
#[test]
fn disabled_entries_are_called_out_and_healthy_configs_stay_quiet() {
    let mixed = format_config_lists_lines(10, 13, &[]).join("\n");
    assert!(mixed.contains("10 enabled"), "{mixed}");
    assert!(mixed.contains("3 disabled"), "{mixed}");

    let healthy = format_config_lists_lines(13, 13, &[]).join("\n");
    assert!(
        !healthy.contains("enabled"),
        "a fully-enabled config should not carry a redundant tally: {healthy}"
    );
}

/// The legacy array is still honoured by the loader, so hiding it
/// would be the same defect pointing the other way.
#[test]
fn the_legacy_sources_array_is_still_reported_in_both_shapes() {
    let both = format_config_lists_lines(2, 2, &["https://a.example/l.txt".to_string()]).join("\n");
    assert!(both.contains("2 configured"), "{both}");
    assert!(both.contains("https://a.example/l.txt"), "{both}");

    // Legacy-only: the label has to move onto the line that exists.
    let legacy_only =
        format_config_lists_lines(0, 0, &["https://a.example/l.txt".to_string()]).join("\n");
    assert!(
        legacy_only.starts_with("lists:"),
        "the legacy-only line lost its label: {legacy_only}"
    );
    assert!(!legacy_only.contains("(none)"), "{legacy_only}");
}

// ── the `domains:` line ──────────────────────────────────────────

/// Zero domains under a standing refusal is the daemon's worst state
/// — up, listening, filtering nothing — and must not render as a bare
/// counter.
#[test]
fn a_zero_domain_count_under_a_refusal_says_nothing_is_filtered() {
    let r = CorpusRefusal {
        unique: 14_359_682,
        ceiling: 14_000_000,
        novel_by_source: vec![],
    };
    let line = format_domains_line(0, Some(&r));
    assert!(line.contains("UNFILTERED"), "{line}");
    assert_ne!(line, "domains:    0", "the bare zero is the defect");
}

/// A non-zero count under a refusal describes the PREVIOUS
/// generation, which is a different claim and must read as one.
#[test]
fn a_nonzero_count_under_a_refusal_is_marked_as_the_previous_generation() {
    let r = CorpusRefusal {
        unique: 14_359_682,
        ceiling: 14_000_000,
        novel_by_source: vec![],
    };
    let line = format_domains_line(12_300_000, Some(&r));
    assert!(line.contains("PREVIOUS"), "{line}");
    assert!(
        !line.contains("UNFILTERED"),
        "a serving generation must not be described as unfiltered: {line}"
    );
}

/// With no refusal the line stays exactly as it was — the annotation
/// is for the abnormal state, and would be noise on every healthy run.
#[test]
fn the_domains_line_is_unchanged_when_nothing_is_refused() {
    assert_eq!(
        format_domains_line(12_300_000, None),
        "domains:    12300000"
    );
}

#[test]
fn cleared_registry_renders_zero_rows_and_unfiltered_not_legacy_counts() {
    let cleared = CycleMark {
        seq: 4,
        outcome: Some(CycleOutcome::ClearedNoSources),
        source_coverage_incomplete: false,
        generation_degraded: false,
        served_state: ServedState::Cleared,
    };
    let lines =
        format_reported_lists_lines(9, 0, 0, 0, 0, None, None, Some(&cleared), None).join("\n");
    assert!(lines.contains("0/0 source rows"), "{lines}");
    assert!(lines.contains("BLOCKLIST CLEARED"), "{lines}");
    assert!(lines.contains("filtering nothing"), "{lines}");
    assert!(!lines.contains("9 sources"), "{lines}");

    let domains = format_domains_line_for_cycle(0, None, Some(&cleared));
    assert!(domains.contains("CLEARED"), "{domains}");
    assert!(domains.contains("UNFILTERED"), "{domains}");

    let legacy = format_reported_lists_lines(9, 0, 0, 0, 0, None, None, None, None);
    assert_eq!(legacy, vec!["lists:      9 sources"]);
}

// ── the `cache:` line ────────────────────────────────────────────

/// The modern pair printed is weight-vs-weight
/// (`cache_weighted_size`/`cache_cap`), not count-vs-weight. Guards
/// against reverting to printing `cache_entries` against `cache_cap`
/// directly.
#[test]
fn the_modern_cache_line_compares_weight_against_weight() {
    let line = format_cache_line(741, 8_234, 10_000);
    assert_eq!(
        line,
        "cache:      8234/10000 weight (741 entries; positive=10, negative=1 per \
         [cache] max_entries)"
    );
}

/// A count-vs-count/POSITIVE_WEIGHT framing can invert under a
/// negative-heavy workload (more raw entries than `cap/10`) — this
/// pins that the printed pair never reads as a count exceeding its
/// own weight ceiling for that reason, because both sides are weight.
#[test]
fn the_cache_line_pair_cannot_invert_under_a_negative_heavy_workload() {
    // 9,000 negative entries (weight 1 each) plus 100 positive
    // (weight 10 each): 9,000 raw entries, far more than
    // `cap / POSITIVE_WEIGHT` (1,000) would allow if entries were
    // compared against that derived ceiling instead of weight.
    let line = format_cache_line(9_100, 10_000, 10_000);
    assert_eq!(line, "cache:      10000/10000 weight (9100 entries; positive=10, negative=1 per [cache] max_entries)");
}

/// A daemon predating weighted reporting (`cache_cap == 0`) must
/// still render byte-for-byte identically to the original
/// single-number fallback — the weighted format must not leak into
/// the path that has no cap to compare against.
#[test]
fn the_legacy_fallback_cache_line_is_unchanged() {
    assert_eq!(format_cache_line(1234, 0, 0), "cache:      1234 entries");
}

// ── exit-code contract ───────────────────────────────────────────
//
// `warden status` is what a monitoring probe calls. Returning 0 for
// "the daemon is down" made it useless in exactly the state it was
// deployed to detect.

/// The two renderers must agree about what "running" means.
///
/// A daemon that answers `IpcResponse::Error` has told us nothing about
/// its status. The text path has always treated that as a failure
/// (`bail!`). The JSON path matched on `IpcResponse::Status` with an
/// `if let`, so an `Error` reply fell through, emitted an object with
/// none of the status fields, and returned 0 — and once the `running`
/// discriminator was added, that object positively asserted
/// `running: true`. A monitoring script would have read a daemon
/// reporting an internal error as healthy.
///
/// The fence in `tests/cli_exit_code_fence.rs` cannot catch this: it
/// never has a live daemon, so it only ever drives the down path.
#[test]
fn a_daemon_error_reply_is_not_reported_as_running() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        "schema_version = 5\n\n[server]\ndefault_profile = \"default\"\n\n\
         [profiles.default]\ndisplay_name = \"Default\"\ntags = [\"uncategorized\"]\n\n[upstream]\nservers = [\"192.0.2.1:53\"]\n",
    )
    .unwrap();

    let err_reply = IpcResponse::Error {
        message: "internal failure".into(),
    };
    for reply in [
        err_reply,
        IpcResponse::Ok {
            message: "unexpected".into(),
        },
    ] {
        let json = render_live_status_json(&config, reply.clone(), None).unwrap();
        let body: serde_json::Value = serde_json::from_str(&json.stdout).unwrap();
        assert_eq!(json.code, FAILURE);
        assert_eq!(body["running"], false);
        assert!(body["daemon_error"].is_string());
        assert!(body.get("daemon_state").is_none());
        let text = render_live_status(&config, reply, None);
        assert_eq!(text.code, FAILURE);
        assert!(text.stdout.is_empty());
        assert!(!text.stderr.is_empty());
    }
}

/// Daemon down, config fine → FAILURE, not SUCCESS.
#[test]
fn status_offline_with_a_good_config_exits_failure() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        "schema_version = 5\n\n[server]\ndefault_profile = \"default\"\n\n\
         [profiles.default]\ndisplay_name = \"Default\"\ntags = [\"uncategorized\"]\n\n[upstream]\nservers = [\"192.0.2.1:53\"]\n",
    )
    .unwrap();
    let pid = dir.path().join("absent.pid");

    assert_eq!(render_offline_status(&config, &pid, None).code, FAILURE);
    assert_eq!(
        render_offline_status_json(&config, &pid, None).code,
        FAILURE
    );
}

/// Daemon down AND the config will not load → CONFIG. The config
/// problem dominates: without it we cannot even resolve the socket
/// path, so "the daemon is down" is not a claim we can make.
#[test]
fn status_offline_with_an_unloadable_config_exits_config() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no-such-config.toml");
    let pid = dir.path().join("absent.pid");

    assert_eq!(render_offline_status(&missing, &pid, None).code, CONFIG);
    assert_eq!(
        render_offline_status_json(&missing, &pid, None).code,
        CONFIG
    );
}

/// The `--json` flag was never consulted on the daemon-down branch,
/// so a script asking for JSON got human prose. Assert the offline
/// renderer emits a parseable object carrying the `running`
/// discriminator — and that it says `false`, which is the whole
/// point of calling it.
#[test]
fn status_offline_json_emits_a_parseable_object_marked_not_running() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        "schema_version = 5\n\n[server]\nlisten = \"127.0.0.1:15353\"\n\
         default_profile = \"default\"\n\n[profiles.default]\n\
         display_name = \"Default\"\ntags = [\"uncategorized\"]\n\n[upstream]\nservers = [\"192.0.2.1:53\"]\n",
    )
    .unwrap();
    let pid = dir.path().join("absent.pid");

    let output = render_offline_status_json(&config, &pid, None);
    assert_eq!(output.code, FAILURE);
    let body: serde_json::Value = serde_json::from_str(&output.stdout).unwrap();
    assert_eq!(body["running"], false);
}

mod output;

fn status_with_health(health: serde_json::Value) -> IpcResponse {
    serde_json::from_value(serde_json::json!({"type":"status", "pid":1,
        "listen":"127.0.0.1:53", "upstream_mode":"plain", "upstream_count":1,
        "domain_count":0, "cache_entries":0, "list_count":0, "uptime_secs":0,
        "health": health}))
    .unwrap()
}

#[test]
fn the_exit_code_follows_the_health_level() {
    let table = [
        (serde_json::Value::Null, SUCCESS),
        (serde_json::json!({"level":"ok", "reasons":[]}), SUCCESS),
        (
            serde_json::json!({"level":"degraded", "reasons":[]}),
            DEGRADED,
        ),
        (
            serde_json::json!({"level":"failing", "reasons":[]}),
            FAILURE,
        ),
    ];
    for (health, code) in table {
        assert_eq!(
            live_exit_code(&status_with_health(health.clone())),
            code,
            "{health}"
        );
    }
    let error = IpcResponse::Error {
        message: "no".into(),
    };
    assert_eq!(live_exit_code(&error), FAILURE);
}

#[test]
fn health_lines_give_the_level_then_each_reason_with_its_sentence() {
    assert!(format_health_lines(None).is_empty(), "older daemon");
    let health = Health {
        level: HealthLevel::Degraded,
        reasons: vec![crate::health::HealthReason {
            code: "copy_refresh_failed".into(),
            sentence: "The refresh failed.".into(),
        }],
    };
    assert_eq!(
        format_health_lines(Some(&health)),
        [
            "health:     degraded",
            "            copy_refresh_failed: The refresh failed.",
        ]
    );
}

#[test]
fn safe_mode_fails_status_while_the_gate_is_open() {
    let registry = crate::lists::status::ListStatusRegistry::new(&[]);
    let signals = registry.health();
    signals
        .filter_gate
        .set(crate::lists::readiness::ReadinessGate::new(true))
        .unwrap();
    signals
        .safe_mode
        .store(true, std::sync::atomic::Ordering::Relaxed);

    let health = crate::health::evaluate(crate::health::read_inputs(
        Some(&registry),
        &crate::filter::FilterEngine::new(),
        None,
        None,
        #[cfg(feature = "cluster")]
        None,
    ));
    assert_eq!(
        live_exit_code(&status_with_health(serde_json::to_value(&health).unwrap())),
        FAILURE
    );
    assert_eq!(
        format_health_lines(Some(&health)),
        [
            "health:     failing",
            "            safe_mode: Safe mode refuses every DNS query. Fix the config and restart.",
        ]
    );
}

// ── daemon liveness on the IPC-failed branch ─────────────────────

/// A PID file whose number the kernel has recycled onto an unrelated
/// live process is stale, and `status` must say so.
///
/// The bare `kill(pid, 0)` probe this branch used to run passes here —
/// the PID exists, it is this test process — so a box whose daemon is
/// gone was reported as "running", and the JSON path emitted
/// `ipc_unreachable` (transient, retry) instead of `stale_pid_file`
/// (dead, page someone). No `flock` is held on the file below, which
/// is exactly what a daemon leaves behind when it dies.
#[test]
fn a_live_unrelated_pid_in_an_unlocked_file_reads_as_stale() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("warden.pid");
    std::fs::write(&pid_file, std::process::id().to_string()).unwrap();

    assert_eq!(
        classify_offline_daemon(&pid_file),
        OfflineDaemonState::StalePidFile(std::process::id()),
    );
}

/// Negative control. Without it the test above is equally satisfied by
/// a classifier that answers `StalePidFile` unconditionally — which
/// would report every live-but-IPC-broken daemon as dead, the same
/// defect with the sign flipped.
#[test]
fn a_locked_pid_file_still_reads_as_a_live_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("warden.pid");
    // Holds `LOCK_EX` for the guard's lifetime and writes our PID.
    // `flock` denies a second descriptor even inside one process, so
    // this stands in for a daemon without forking one.
    let _guard = pid::acquire_pid_lock(&pid_file).unwrap();

    assert_eq!(
        classify_offline_daemon(&pid_file),
        OfflineDaemonState::Live(std::process::id()),
    );
}

/// "Never started" is a third state, not a flavour of stale — the JSON
/// renderer emits `not_running` for it and a null `pid`.
#[test]
fn an_absent_pid_file_is_not_reported_as_stale() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        classify_offline_daemon(&dir.path().join("absent.pid")),
        OfflineDaemonState::NoPidFile,
    );
}

#[test]
fn format_uptime_minutes() {
    assert_eq!(format_uptime(300), "5m");
}

/// A refused cycle can report success on every row while the daemon
/// continues serving a previous corpus.
#[test]
fn a_refused_cycle_never_reads_as_all_sources_active() {
    let refusal = CorpusRefusal {
        unique: 15_000_000,
        ceiling: 14_000_000,
        novel_by_source: vec![
            ("security/malicious".to_string(), 4_000_000),
            ("privacy/ads".to_string(), 1_000_000),
        ],
    };

    let refused = format_lists_lines(8, 8, 8, 0, Some(&refusal), None, None, false).join("\n");
    assert!(
        !refused.contains("sources loaded"),
        "a refused cycle still described its sources as loaded:\n{refused}"
    );
    assert!(
        refused.contains("REFUSED"),
        "the refusal is not stated:\n{refused}"
    );
    assert!(
        refused.contains("15000000") && refused.contains("14000000"),
        "the measured corpus and the ceiling must both be named:\n{refused}"
    );
    // Actionable: naming the largest novel contributor is the only way
    // the operator knows which list to drop.
    assert!(
        refused.contains("security/malicious"),
        "the refusal names no source to act on:\n{refused}"
    );
    // ...and it must say so is order-dependent, because it is: a
    // shared domain is attributed to whichever source merged first.
    assert!(
        refused.contains("order-dependent"),
        "the novelty diagnostic is presented as if it were exact:\n{refused}"
    );

    let healthy = format_lists_lines(8, 8, 8, 0, None, None, None, false).join("\n");
    assert!(
        healthy.contains("8/8 sources loaded"),
        "the healthy line changed:\n{healthy}"
    );
    assert!(!healthy.contains("REFUSED"));

    // And the pre-existing truncation suffix still works, refusal or
    // not — this line has three states now, not two.
    let truncated = format_lists_lines(8, 8, 8, 2, None, None, None, false).join("\n");
    assert!(
        truncated.contains("2 REFUSED by max_entries"),
        "{truncated}"
    );
}

#[test]
fn cache_loaded_sources_are_named_instead_of_reading_as_down() {
    assert_eq!(
        format_lists_lines(0, 16, 16, 0, None, None, None, false),
        [
            "lists:      16/16 sources loaded, 16 from cache (next fetch pending)",
            "            last refresh OK since startup: 0/16",
        ]
    );
    assert_eq!(
        format_lists_lines(3, 8, 8, 0, None, None, None, false),
        [
            "lists:      8/8 sources loaded, 5 from cache (next fetch pending)",
            "            last refresh OK since startup: 3/8",
        ]
    );
    // A daemon predating the loaded count reports zero even after success.
    for loaded in [8, 0] {
        assert_eq!(
            format_lists_lines(8, loaded, 8, 0, None, None, None, false),
            [
                "lists:      8/8 sources loaded",
                "            last refresh OK since startup: 8/8",
            ]
        );
    }
    assert_eq!(
        format_lists_lines(0, 0, 1, 0, None, None, None, false),
        [
            "lists:      0/1 sources loaded",
            "            last refresh OK since startup: 0/1",
        ]
    );
}

#[test]
fn incomplete_coverage_never_looks_healthy_for_hot_or_cold_cycles() {
    let hot = CycleMark {
        seq: 3,
        outcome: Some(CycleOutcome::SpillRollbackFailed),
        source_coverage_incomplete: true,
        generation_degraded: true,
        served_state: ServedState::Complete,
    };
    let held = format_lists_lines(8, 8, 8, 0, None, None, Some(&hot), false).join("\n");
    assert!(held.contains("SOURCE COVERAGE INCOMPLETE"), "{held}");
    assert!(
        held.contains("previous complete generation remains serving"),
        "{held}"
    );
    assert!(held.contains("8/8 source rows"), "{held}");
    assert!(
        !held.contains("8/8 sources loaded"),
        "an N/N hot hold cannot look healthy: {held}"
    );

    let cold = CycleMark {
        seq: 4,
        outcome: Some(CycleOutcome::Installed),
        source_coverage_incomplete: true,
        generation_degraded: false,
        served_state: ServedState::Partial,
    };
    let partial = format_lists_lines(8, 8, 8, 0, None, None, Some(&cold), false).join("\n");
    assert!(partial.contains("SOURCE COVERAGE INCOMPLETE"), "{partial}");
    assert!(partial.contains("partial corpus installed"), "{partial}");
    assert!(partial.contains("8/8 source rows"), "{partial}");
    assert!(
        !partial.contains("8/8 sources loaded"),
        "an N/N cold partial install cannot look healthy: {partial}"
    );

    let degraded = CycleMark {
        seq: 5,
        outcome: Some(CycleOutcome::SpillRollbackFailed),
        source_coverage_incomplete: false,
        generation_degraded: true,
        served_state: ServedState::Partial,
    };
    let held = format_lists_lines(8, 8, 8, 0, None, None, Some(&degraded), false).join("\n");
    assert!(held.contains("partial generation is serving"), "{held}");
    assert!(held.contains("8/8 source rows"), "{held}");
    assert!(
        !held.contains("8/8 sources loaded"),
        "an N/N degraded generation cannot look healthy: {held}"
    );
}

#[test]
fn degraded_generation_names_the_served_state_without_guessing() {
    let cases = [
        (
            ServedState::Complete,
            "previous complete generation remains serving",
        ),
        (
            ServedState::Partial,
            "partial generation is serving; retry expected",
        ),
        (
            ServedState::Uninitialized,
            "no generation is installed; DNS is answering unfiltered",
        ),
        (
            ServedState::IntentionalEmpty,
            "accepted complete empty generation is serving; filtering nothing",
        ),
        (
            ServedState::Unknown,
            "served-generation completeness cannot be determined (legacy)",
        ),
    ];

    for (served_state, expected) in cases {
        let cycle = CycleMark {
            seq: 6,
            outcome: Some(CycleOutcome::SpillRollbackFailed),
            source_coverage_incomplete: false,
            generation_degraded: true,
            served_state,
        };
        let lines = format_lists_lines(8, 8, 8, 0, None, None, Some(&cycle), false).join("\n");
        assert!(lines.contains(expected), "{served_state:?}: {lines}");
        assert!(
            !lines.contains("NO complete generation installed"),
            "{served_state:?}: {lines}"
        );
    }
}

/// A refusal that does not say *when* reads the same on day one and
/// on day fourteen — node_b served a frozen corpus for two weeks and
/// nine cycles with `warden status` printing the identical block every
/// time. The line is byte-pinned because an operator greps it and a
/// scraper matches it.
#[test]
fn a_standing_freeze_states_its_age_and_its_horizon() {
    let refusal = CorpusRefusal {
        unique: 15_012_024,
        ceiling: 14_000_000,
        novel_by_source: vec![("security/malicious".to_string(), 4_000_000)],
    };
    let freeze = CorpusFreeze {
        since: Some(datetime!(2026-08-04 03:00:00 UTC)),
        consecutive: 9,
    };

    let out = format_lists_lines(8, 8, 8, 0, Some(&refusal), Some(&freeze), None, false).join("\n");
    assert!(
        out.contains(
            "            FROZEN since 2026-08-04T03:00:00Z (9 refused cycles, \
             counted since this daemon started)"
        ),
        "the frozen line drifted:\n{out}"
    );
    // Directly under the headline: the age is what separates a blip
    // from an outage, so it must not sit below the detail lines an
    // operator scans past.
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines[0].contains("CORPUS REFUSED"), "{out}");
    assert!(lines[1].contains("FROZEN since"), "{out}");

    // The horizon is stated, not implied. Without it "9 refused
    // cycles" reads as an all-time total, and a daemon restarted
    // mid-freeze would understate a recurring outage.
    assert!(
        out.contains("since this daemon started"),
        "the count is presented as if it were all-time:\n{out}"
    );

    // Control arm: a refusal with no freeze reported (an older daemon)
    // still renders every pre-existing line, and adds nothing.
    let no_freeze = format_lists_lines(8, 8, 8, 0, Some(&refusal), None, None, false).join("\n");
    assert!(no_freeze.contains("CORPUS REFUSED"), "{no_freeze}");
    assert!(
        !no_freeze.contains("FROZEN since"),
        "a daemon that cannot report the freeze must not have one invented \
         for it:\n{no_freeze}"
    );

    // A later non-installing manager cycle can clear the refusal payload
    // while the standing freeze remains actionable; never hide its age.
    let healthy = format_lists_lines(8, 8, 8, 0, None, Some(&freeze), None, false).join("\n");
    assert!(healthy.contains("FROZEN since"), "{healthy}");
}

#[test]
fn refusal_and_config_rejection_take_precedence_over_standing_coverage() {
    let refusal = CorpusRefusal {
        unique: 10,
        ceiling: 2,
        novel_by_source: vec![],
    };
    let refused = CycleMark {
        seq: 1,
        outcome: Some(CycleOutcome::Refused),
        source_coverage_incomplete: true,
        generation_degraded: false,
        served_state: ServedState::Complete,
    };
    let refused_lines = format_lists_lines(1, 1, 2, 0, Some(&refusal), None, Some(&refused), false);
    assert_eq!(
        refused_lines,
        [
            "lists:      1/2 sources fetched, CORPUS REFUSED — NOT INSTALLED",
            "            10 unique domains exceeds max_total_domains 2; nothing from this cycle was installed",
            "            SOURCE COVERAGE INCOMPLETE (supplementary; refusal is this cycle's result)",
        ]
    );
    assert!(format_domains_line(0, Some(&refusal)).contains("NOTHING IS INSTALLED"));

    let rejected = CycleMark {
        seq: 2,
        outcome: Some(CycleOutcome::ConfigRejected),
        source_coverage_incomplete: true,
        generation_degraded: false,
        served_state: ServedState::Complete,
    };
    let rejected_lines =
        format_lists_lines(1, 1, 2, 0, None, None, Some(&rejected), false).join("\n");
    assert!(
        rejected_lines.contains("CONFIG REJECTED"),
        "{rejected_lines}"
    );
    assert!(
        rejected_lines.contains("standing SOURCE COVERAGE"),
        "{rejected_lines}"
    );
}

/// The worst state the daemon has — refused, with no previous
/// generation to fall back on — still gets the age, and the pairing is
/// a decision rather than an oversight.
///
/// The word "FROZEN" is loose there: nothing is being served, so
/// nothing is frozen. It is printed anyway because "9 refused cycles
/// since <t>" is exactly true and is the most actionable fact an
/// operator has in that state, and because the sharp version of the
/// truth arrives one line further down, from `format_domains_line`,
/// which is the function that knows the domain count. Suppressing the
/// age here would withhold it precisely where it matters most.
#[test]
fn a_refusal_with_nothing_installed_still_states_its_age() {
    let refusal = CorpusRefusal {
        unique: 30_000_000,
        ceiling: 14_000_000,
        novel_by_source: vec![],
    };
    let freeze = CorpusFreeze {
        since: Some(datetime!(2026-08-04 03:00:00 UTC)),
        consecutive: 9,
    };
    let lists =
        format_lists_lines(8, 8, 8, 0, Some(&refusal), Some(&freeze), None, false).join("\n");
    assert!(
        lists.contains("FROZEN since 2026-08-04T03:00:00Z"),
        "{lists}"
    );
    assert!(lists.contains("9 refused cycles"), "{lists}");

    // The line that does know: unfiltered is stated where the count is.
    let domains = format_domains_line(0, Some(&refusal));
    assert!(domains.contains("NOTHING IS INSTALLED"), "{domains}");
    assert!(domains.contains("UNFILTERED"), "{domains}");
}

/// `since` carries the `Option` only to reuse a serde helper. A value
/// that somehow lacks it must drop the line rather than print
/// "FROZEN since unknown", which reads as a daemon bug.
#[test]
fn a_freeze_without_a_start_prints_no_line() {
    let refusal = CorpusRefusal {
        unique: 15_012_024,
        ceiling: 14_000_000,
        novel_by_source: vec![],
    };
    let freeze = CorpusFreeze {
        since: None,
        consecutive: 4,
    };
    let out = format_lists_lines(8, 8, 8, 0, Some(&refusal), Some(&freeze), None, false).join("\n");
    assert!(!out.contains("FROZEN"), "{out}");
    assert!(!out.contains("unknown"), "{out}");
    assert!(out.contains("CORPUS REFUSED"), "{out}");
}

#[test]
fn format_uptime_hours() {
    assert_eq!(format_uptime(7200), "2h 0m");
}

#[test]
fn format_uptime_days() {
    assert_eq!(format_uptime(90061), "1d 1h 1m");
}

#[test]
fn format_lc2_list_diagnostics_frozen_string_labels() {
    let d = crate::ipc::protocol::ListDiagnostics {
        active: 4,
        pending: 0,
        failed: 1,
        stale_over_7d: 2,
    };
    let lines = format_lc2_list_diagnostics(&d, false);
    assert_eq!(
        lines,
        vec![
            String::new(),
            "List retry history (configured sources):".to_string(),
            "  Active (prior success):  4".to_string(),
            "  Pending first success:   0".to_string(),
            "  Failed (limit reached):  1".to_string(),
            "  Active, stale > 7d:      2".to_string(),
            "  Failed lists can still filter using cached data.".to_string(),
        ],
    );
}

// ── Inert list section ───────────────────────────────────────────

/// Zero inert lists must print NOTHING — not `inert: 0`. A row that
/// is always there is a row the operator stops reading, which is
/// exactly the failure this section exists to fix.
#[test]
fn tmc_no_inert_lists_renders_nothing() {
    assert!(format_inert_lists(&[]).is_empty());
}

/// The count line plus one indented sentence per list, each of them
/// the validator's own frozen string so `status`, `config lint` and
/// the journal cannot drift apart.
///
/// **Two rows, and that is load-bearing.** The property is "one line
/// *per* list"; a single-row fixture is satisfied by a renderer that
/// emits exactly one reason line and ignores the rest of the slice, so
/// it would pin the count line and nothing else. The two ids differ so
/// a renderer that formatted the first row twice is caught too.
///
/// Both rows are `BaseIgnore` because it is the only variant
/// `inert_blocklists` produces — using two distinct reasons here
/// would render operator sentences the daemon has no way to reach.
#[test]
fn tmc_inert_lists_render_count_then_one_reason_per_list() {
    let rows = [
        ("mycompany", InertListReason::BaseIgnore),
        ("orphan", InertListReason::BaseIgnore),
    ];
    let lines = format_inert_lists(&rows);
    assert_eq!(
        lines,
        vec![
            "inert:      2".to_string(),
            "  list \"mycompany\" has base = \"ignore\" — it is downloaded and refreshed but filters nothing in any profile that does not override it".to_string(),
            "  list \"orphan\" has base = \"ignore\" — it is downloaded and refreshed but filters nothing in any profile that does not override it"
                .to_string(),
        ],
    );
}

#[test]
fn format_ignored_pack_entries_renders_a_count_then_one_row_each() {
    assert!(format_ignored_pack_entries(&IgnoredPackEntries::default()).is_empty());

    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "schema_version = 5\n").unwrap();
    std::fs::create_dir_all(dir.path().join("packs/sub")).unwrap();
    std::fs::write(dir.path().join("packs/a.txt"), b"").unwrap();
    std::fs::write(dir.path().join("packs/.a.txt.swp"), b"").unwrap();
    assert_eq!(
        format_ignored_pack_entries(&ignored_pack_entries(&config)),
        vec![
            "ignored:    2 (packs/ holds entries that are not packs and are ignored)".to_string(),
            "  packs/.a.txt.swp".to_string(),
            "  packs/sub".to_string(),
        ],
    );
    let mut map = serde_json::Map::new();
    insert_ignored_pack_json(&mut map, &config);
    assert_eq!(
        serde_json::Value::Object(map),
        serde_json::json!({
            "ignored_pack_entries": ["packs/.a.txt.swp", "packs/sub"],
            "ignored_pack_entries_omitted": 0,
        })
    );

    for n in 0..15 {
        std::fs::write(dir.path().join(format!("packs/a.txt.{n}.bak")), b"").unwrap();
    }
    let rows = format_ignored_pack_entries(&ignored_pack_entries(&config));
    assert_eq!(rows.len(), 18, "{rows:?}");
    assert!(rows[0].starts_with("ignored:    17 "), "{rows:?}");
    assert_eq!(rows[17], "  (and 1 more)");
    let mut map = serde_json::Map::new();
    insert_ignored_pack_json(&mut map, &config);
    assert_eq!(map["ignored_pack_entries"].as_array().unwrap().len(), 16);
    assert_eq!(map["ignored_pack_entries_omitted"], 1);
    assert!(ignored_pack_entries(&dir.path().join("missing.toml")).is_empty());
}

/// An unreadable / missing config must not break `warden status`
/// against a live daemon: the live stats are still valid. No
/// section, no error.
#[test]
fn tmc_unreadable_config_yields_no_inert_section() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("no-such-config.toml");
    assert!(inert_list_lines(&missing).is_empty());
}

/// End-to-end over a real config: the section is derived from
/// `validator::inert_blocklists`, not re-detected here.
#[test]
fn tmc_inert_section_is_derived_from_a_real_config() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        r#"schema_version = 5

[server]
default_profile = "default"

[profiles.default]
display_name = "Default"
tags = ["uncategorized"]

[[blocklists]]
id = "working"
display_name = "Working"
url = "https://example.com/deny.txt"

[[blocklists]]
id = "mycompany"
display_name = "My Company"
url = "https://example.com/allow.txt"
base = "allow"
trust = "local"

[[blocklists]]
id = "shelved"
display_name = "Shelved"
url = "https://example.com/shelved.txt"
base = "ignore"

[upstream]
servers = ["192.0.2.1:53"]
"#,
    )
    .unwrap();
    let lines = inert_list_lines(&path);
    assert_eq!(lines.len(), 2, "count line + one reason: {lines:?}");
    assert_eq!(lines[0], "inert:      1");
    // `base = "ignore"` is the ONLY inert reason.
    assert!(lines[1].contains("shelved"), "{lines:?}");
    // Two control arms, both pinning a premise that is GONE — they are
    // the point of the test, not decoration. If either reason comes
    // back, `inert_blocklists` has regressed to tag-era logic and this
    // is where it shows.
    //
    // `mycompany`: an allow-direction list is inherited by every profile
    // that does not override it, tagged or not. Calling it inert was a
    // false positive on a security-relevant direction, and it invited
    // the operator to "fix" it with a tag verb that no longer exists.
    assert!(!lines[1].contains("mycompany"), "{lines:?}");
    // `working`: a deny list is not inert either — it is `base` that
    // reaches every profile, not a tag.
    assert!(!lines[1].contains("working"), "{lines:?}");
}

/// Zero-everywhere diagnostics emit no output — the operator only
/// sees the section when there's signal to show. An older daemon
/// sends default-empty `ListDiagnostics`, and we don't want to
/// clutter the status page with empty health blocks for those.
#[test]
fn format_lc2_list_diagnostics_no_signal_omits_section() {
    let d = crate::ipc::protocol::ListDiagnostics::default();
    let lines = format_lc2_list_diagnostics(&d, false);
    assert!(
        lines.is_empty(),
        "no list_state wired ⇒ no section, not empty rows",
    );
}

// ── the agent block ──────────────────────────────────────────────

const AGENT_NOW: time::OffsetDateTime = datetime!(2026-11-02 12:00 UTC);
const AGENT_HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

fn agent_config(api: &str) -> String {
    format!(
        "schema_version = 5\n\n[server]\ndefault_profile = \"default\"\n\n\
         [profiles.default]\ndisplay_name = \"Default\"\ntags = [\"uncategorized\"]\n\n\
         [upstream]\nservers = [\"192.0.2.1:53\"]\n\n{api}"
    )
}

fn credential_entry(name: &str, id: &str, rest: &str) -> String {
    format!(
        "[[api.credentials]]\nname = \"{name}\"\nid = \"{id}\"\nhash = \"{AGENT_HASH}\"\n\
         {rest}\n"
    )
}

fn agent_row(name: &str, id: &str) -> AgentCredentialStatus {
    AgentCredentialStatus {
        name: name.into(),
        id: id.into(),
        level: "read-only".into(),
        logs: false,
        expires: None,
        expired: false,
        expires_in_days: None,
        last_used: None,
        peer: None,
        client_name: None,
        client_version: None,
    }
}

fn agent_block(credentials: Vec<AgentCredentialStatus>) -> AgentAccessStatus {
    AgentAccessStatus {
        enabled: true,
        listen: "127.0.0.1:8053".into(),
        url: "http://127.0.0.1:8053/mcp".into(),
        tls: "plain".into(),
        fingerprint: None,
        cert_not_after_unix: None,
        cert_error: None,
        serving: Some(true),
        read_only: false,
        allow_from: Vec::new(),
        credentials,
        disabled: Vec::new(),
        usage_as_of: None,
    }
}

fn section_of(status: AgentAccessStatus, dir: &tempfile::TempDir) -> AgentSection {
    agent_section(status, &dir.path().join("config.toml"), AGENT_NOW)
}

#[test]
fn agent_access_off_is_one_line_that_warns_of_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut expired = agent_row("old", "aaaaaaaaaaaa");
    expired.expired = true;
    let status = AgentAccessStatus {
        enabled: false,
        allow_from: vec!["198.51.100.0/24".into()],
        ..agent_block(vec![expired])
    };
    let section = section_of(status, &dir);
    assert!(section.warnings.is_empty());
    assert_eq!(agent_lines(&section), ["agent:      off"]);
}

#[test]
fn with_no_credential_the_block_names_credential_add() {
    let dir = tempfile::tempdir().unwrap();
    let lines = agent_lines(&section_of(agent_block(Vec::new()), &dir));
    assert_eq!(lines[0], "agent:      on, http://127.0.0.1:8053/mcp");
    assert_eq!(lines[1], "            TLS: none, plain HTTP on loopback");
    assert_eq!(lines[2], "            allow_from: loopback only");
    assert!(
        lines[3].contains("no credential; add one with `warden credential add NAME"),
        "{lines:?}"
    );
    assert_eq!(lines.len(), 4);
}

#[test]
fn expired_and_never_used_credentials_are_marked() {
    let dir = tempfile::tempdir().unwrap();
    let mut ci = agent_row("ci", "bbbbbbbbbbbb");
    ci.level = "ask-for-approval".into();
    ci.logs = true;
    ci.expires = Some("2026-11-01".into());
    ci.expired = true;
    ci.last_used = Some("2026-10-31T09:00:00Z".into());
    ci.peer = Some("192.0.2.7".into());
    ci.client_name = Some("claude-code".into());
    ci.client_version = Some("2.1.246".into());
    let section = section_of(
        agent_block(vec![agent_row("laptop", "aaaaaaaaaaaa"), ci]),
        &dir,
    );
    let lines = agent_lines(&section);
    assert_eq!(
        lines[3..7],
        [
            "            laptop (id aaaaaaaaaaaa): read-only, query-log rows no, expires never",
            "              last use: never",
            "            ci (id bbbbbbbbbbbb): ask-for-approval, query-log rows yes, \
             expires 2026-11-01, expired",
            "              last use: 2026-10-31T09:00:00Z from 192.0.2.7 by claude-code 2.1.246",
        ]
    );
    assert_eq!(
        section.warnings,
        ["credential ci expired, its secret is refused; run `warden credential replace ci`"]
    );
    assert_eq!(
        lines.last().unwrap(),
        "warning: credential ci expired, its secret is refused; run \
         `warden credential replace ci`"
    );

    // No daemon and no saved state: nothing says the first was never used.
    let offline = AgentAccessStatus {
        serving: None,
        ..agent_block(vec![agent_row("laptop", "aaaaaaaaaaaa")])
    };
    let lines = agent_lines(&section_of(offline, &dir));
    assert_eq!(lines[4], "              last use: unknown");
}

#[test]
fn the_offline_block_reads_the_config_and_the_state_file() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let credentials = [
        credential_entry("laptop", "aaaaaaaaaaaa", "level = \"read-only\""),
        credential_entry(
            "ci",
            "bbbbbbbbbbbb",
            "level = \"automatic\"\nexpires = 2027-01-31",
        ),
    ]
    .concat();
    std::fs::write(
        &config,
        agent_config(&format!(
            "[api]\nmcp_enabled = true\nlisten = \"127.0.0.1:8053\"\n\n{credentials}"
        )),
    )
    .unwrap();
    let loaded = load_current_config(&config, AGENT_NOW).unwrap();

    // No state file yet: last use is unknown.
    let block = offline_agent_block(&config, &loaded.config, AGENT_NOW);
    assert!(block.enabled);
    assert_eq!(block.url, "http://127.0.0.1:8053/mcp");
    assert_eq!((block.serving, block.usage_as_of.as_deref()), (None, None));
    let names: Vec<_> = block.credentials.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["laptop", "ci"]);
    assert_eq!(block.credentials[1].level, "automatic");

    std::fs::create_dir_all(dir.path().join(".warden-agent-state")).unwrap();
    std::fs::write(
        dir.path()
            .join(".warden-agent-state/credentials_state.json"),
        r#"{"version":1,"saved_at":"2026-11-02T11:59:00Z","credentials":{
                "bbbbbbbbbbbb":{"last_used":"2026-11-02T11:58:00Z","peer":"192.0.2.7"}}}"#,
    )
    .unwrap();
    let block = offline_agent_block(&config, &loaded.config, AGENT_NOW);
    assert_eq!(block.usage_as_of.as_deref(), Some("2026-11-02T11:59:00Z"));
    let ci = &block.credentials[1];
    assert_eq!(ci.last_used.as_deref(), Some("2026-11-02T11:58:00Z"));
    assert_eq!(ci.peer.as_deref(), Some("192.0.2.7"));
    let lines = agent_lines(&agent_section(block, &config, AGENT_NOW));
    assert!(
        lines.contains(&"              last use: never".to_string()),
        "{lines:?}"
    );
    assert!(lines.contains(&"            last use as of 2026-11-02T11:59:00Z".to_string()));

    // One section for both renderers: the JSON carries the same facts.
    let block = offline_agent_block(&config, &loaded.config, AGENT_NOW);
    let json = serde_json::to_value(agent_section(block, &config, AGENT_NOW)).unwrap();
    assert_eq!(json["enabled"], true);
    assert_eq!(json["credentials"][1]["last_used"], "2026-11-02T11:58:00Z");
    assert_eq!(json["warnings"], serde_json::json!([]));
}

#[test]
fn a_secondary_says_agent_access_is_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let status = AgentAccessStatus {
        read_only: true,
        ..agent_block(Vec::new())
    };
    let lines = agent_lines(&section_of(status, &dir));
    assert_eq!(
        lines[3],
        "            read-only: this node is a cluster secondary"
    );
}

#[test]
fn a_credential_warns_from_14_days_before_its_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let raw: toml::Table = toml::from_str(
        &[
            credential_entry(
                "soon",
                "aaaaaaaaaaaa",
                "level = \"read-only\"\nexpires = 2026-11-16",
            ),
            credential_entry(
                "later",
                "bbbbbbbbbbbb",
                "level = \"read-only\"\nexpires = 2026-11-17",
            ),
            credential_entry(
                "last",
                "cccccccccccc",
                "level = \"read-only\"\nexpires = 2026-11-03",
            ),
        ]
        .concat(),
    )
    .unwrap();
    let entries: Vec<toml::Table> = raw["api"]["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry.as_table().unwrap().clone())
        .collect();
    let (credentials, _) = crate::mcp::credential::parse_entries(&entries, AGENT_NOW);
    let api = crate::config::settings::ApiConfig {
        mcp_enabled: true,
        ..Default::default()
    };
    let block = agent_status::build(
        agent_status::Inputs {
            api: &api,
            state_dir: dir.path(),
            credentials: &crate::mcp::credential::CredentialSet::new(credentials),
            usage: &crate::mcp::usage::UsageSnapshot::default(),
            served: None,
            read_only: false,
            disabled: &[],
        },
        AGENT_NOW,
    );
    assert_eq!(
        section_of(block, &dir).warnings,
        [
            "credential soon expires in 14 days; run `warden credential replace soon`",
            "credential last expires in 1 day; run `warden credential replace last`",
        ]
    );
}

#[test]
fn credential_entries_that_do_not_load_warn_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let status = AgentAccessStatus {
        disabled: vec!["broken".into(), "api.credentials[4]".into()],
        ..agent_block(Vec::new())
    };
    assert_eq!(
        section_of(status, &dir).warnings,
        [
            "these credential entries do not load and their secrets are refused: broken, \
          api.credentials[4]; see `warden credential list`"
        ]
    );
}

#[test]
fn a_public_allow_from_range_warns_and_a_local_one_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let status = AgentAccessStatus {
        allow_from: vec!["192.168.1.0/24".into(), "0.0.0.0/0".into()],
        ..agent_block(Vec::new())
    };
    let section = section_of(status, &dir);
    assert_eq!(
        section.warnings,
        [
            "[api] allow_from entry 0.0.0.0/0 is a public range: hosts outside the local \
          network can reach /mcp"
        ]
    );
    let lines = agent_lines(&section);
    assert_eq!(
        lines[2],
        "            allow_from: 192.168.1.0/24, 0.0.0.0/0"
    );
}

#[test]
fn the_agent_certificate_warns_from_30_days_before_it_expires() {
    let dir = tempfile::tempdir().unwrap();
    let day = 86_400;
    let now = AGENT_NOW.unix_timestamp();
    let block = |tls: &str, not_after: i64| AgentAccessStatus {
        tls: tls.into(),
        url: "https://192.0.2.5:8053/mcp".into(),
        fingerprint: Some("ab".repeat(32)),
        cert_not_after_unix: Some(not_after),
        ..agent_block(Vec::new())
    };
    assert!(section_of(block("generated", now + 31 * day), &dir)
        .warnings
        .is_empty());
    let section = section_of(block("generated", now + 29 * day), &dir);
    assert_eq!(
        section.warnings,
        [
            "the agent certificate expires within 30 days or has expired; run `warden agent \
          cert regenerate`, then give every agent the new WARDEN_TLS_SHA256"
        ]
    );
    assert_eq!(
        agent_lines(&section)[1],
        format!(
            "            TLS: generated certificate, SHA-256 {}, valid until 2026-12-01",
            "ab".repeat(32)
        )
    );
    let section = section_of(block("operator", now - day), &dir);
    assert!(
        section.warnings[0].contains("; renew it, then give"),
        "{section:?}"
    );

    let broken = AgentAccessStatus {
        tls: "operator".into(),
        cert_error: Some("cannot read /etc/own.pem".into()),
        ..agent_block(Vec::new())
    };
    let section = section_of(broken, &dir);
    assert_eq!(
        section.warnings,
        ["the agent certificate does not load: cannot read /etc/own.pem"]
    );
    assert_eq!(
        agent_lines(&section)[1],
        "            TLS: operator certificate, fingerprint unknown"
    );
}

#[test]
fn restored_credentials_warn_until_each_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let raw: toml::Table = toml::from_str(
        &[
            credential_entry("laptop", "aaaaaaaaaaaa", "level = \"read-only\""),
            credential_entry("ci", "bbbbbbbbbbbb", "level = \"read-only\""),
        ]
        .concat(),
    )
    .unwrap();
    let entries: Vec<toml::Table> = raw["api"]["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry.as_table().unwrap().clone())
        .collect();
    agent_status::note_restore(dir.path(), &entries, AGENT_NOW).unwrap();

    let both = agent_block(vec![
        agent_row("laptop", "aaaaaaaaaaaa"),
        agent_row("ci", "bbbbbbbbbbbb"),
    ]);
    assert_eq!(
        section_of(both, &dir).warnings,
        [
            "agent credentials came back from a restore on 2026-11-02: laptop, ci; if this is \
          a new host, replace them (`warden credential replace NAME`)"
        ]
    );
    // `replace` gives a new id, so a replaced credential drops out.
    let one = agent_block(vec![
        agent_row("laptop", "cccccccccccc"),
        agent_row("ci", "bbbbbbbbbbbb"),
    ]);
    assert!(section_of(one, &dir).warnings[0].contains(": ci; if"));
    let none = agent_block(vec![
        agent_row("laptop", "cccccccccccc"),
        agent_row("ci", "dddddddddddd"),
    ]);
    assert!(section_of(none, &dir).warnings.is_empty());

    // A marker that does not read still warns, with the reason.
    let marker = dir.path().join(".warden-agent-restore.json");
    std::fs::write(&marker, "{not json").unwrap();
    let warnings = section_of(agent_block(Vec::new()), &dir).warnings;
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].starts_with("the restore marker does not read (cannot parse "),
        "{warnings:?}"
    );
    std::fs::remove_file(&marker).unwrap();
    std::fs::create_dir(&marker).unwrap();
    let warnings = section_of(agent_block(Vec::new()), &dir).warnings;
    assert!(
        warnings[0].starts_with("the restore marker does not read (cannot read "),
        "{warnings:?}"
    );
}

#[test]
fn the_agent_block_shows_no_hash_and_a_cleaned_client_name() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let credentials = credential_entry("laptop", "aaaaaaaaaaaa", "level = \"read-only\"");
    std::fs::write(
        &config,
        agent_config(&format!("[api]\nmcp_enabled = true\n\n{credentials}")),
    )
    .unwrap();
    // Any process that can write the state file can put anything there.
    let hostile = format!("\u{1b}]52;c;{}\u{7}{}", "x".repeat(10), "y".repeat(200));
    let state = serde_json::json!({
        "version": 1,
        "saved_at": "2026-11-02T11:59:00Z",
        "credentials": {"aaaaaaaaaaaa": {
            "last_used": "2026-11-02T11:58:00Z",
            "client_name": hostile,
            "client_version": "\u{1b}[2J1.0",
        }},
    });
    std::fs::create_dir_all(dir.path().join(".warden-agent-state")).unwrap();
    std::fs::write(
        dir.path()
            .join(".warden-agent-state/credentials_state.json"),
        state.to_string(),
    )
    .unwrap();
    let loaded = load_current_config(&config, AGENT_NOW).unwrap();

    let section = || {
        let block = offline_agent_block(&config, &loaded.config, AGENT_NOW);
        agent_section(block, &config, AGENT_NOW)
    };
    let text = agent_lines(&section()).join("\n");
    let json = serde_json::to_string(&section()).unwrap();
    for out in [&text, &json] {
        assert!(!out.contains(AGENT_HASH), "{out}");
        assert!(!out.contains('\u{1b}') && !out.contains('\u{7}'), "{out}");
        assert!(!out.contains("\\u001b"), "{out}");
    }
    let name = section().status.credentials[0].client_name.clone().unwrap();
    assert_eq!(name.chars().count(), crate::mcp::usage::CLIENT_FIELD_MAX);
    assert!(name.starts_with('\u{FFFD}'), "{name}");
    assert!(text.contains(&format!(" by {name} ")), "{text}");
}

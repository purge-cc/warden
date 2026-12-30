use super::*;

const VALID_CONFIG: &str = r#"schema_version = 5
[server]
listen = "127.0.0.1:15353"
default_profile = "default"
[socket]
path = "./control.sock"
[profiles.default]
display_name = "Default"
tags = ["uncategorized"]
[upstream]
servers = ["192.0.2.1:53"]
"#;

fn check(output: StatusOutput, code: i32, stdout: &str, stderr: &str) {
    // run_status supplies one final newline per nonempty stream.
    assert_eq!(output.code, code);
    assert_eq!(output.stdout, stdout.strip_suffix('\n').unwrap_or(stdout));
    assert_eq!(output.stderr, stderr.strip_suffix('\n').unwrap_or(stderr));
}

fn check_reply(reply: IpcResponse, code: i32, text: &str, stderr: &str, json: &str) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, VALID_CONFIG).unwrap();
    let tracking = matches!(reply, IpcResponse::Status { .. }).then(|| IpcResponse::Error {
        message: NO_TOKEN_FILE_MSG.into(),
    });
    check(
        render_live_status(&config, reply.clone(), tracking.clone()),
        code,
        text,
        stderr,
    );
    check(
        render_live_status_json(&config, reply, tracking).unwrap(),
        code,
        json,
        "",
    );
}

fn status(
    outcome: CycleOutcome,
    served: ServedState,
    count: u64,
    level: HealthLevel,
) -> IpcResponse {
    let rows = u64::from(served != ServedState::Cleared);
    let mut reply = serde_json::json!({
        "type": "status", "pid": 1, "listen": "127.0.0.1:15353",
        "upstream_mode": "plain", "upstream_count": 1, "domain_count": count,
        "cache_entries": 0, "list_count": rows, "uptime_secs": 1,
        "lists_active": rows, "lists_loaded": rows, "lists_total": rows,
        "lists_cycle": {"seq": 1, "outcome": outcome, "served_state": served},
        "health": {"level": level, "reasons": []}, "tracking_enabled": true
    });
    if outcome == CycleOutcome::Refused {
        reply["lists_corpus_refusal"] = serde_json::json!({
            "unique": 15, "ceiling": 14, "novel_by_source": [["source", 15]]
        });
    }
    serde_json::from_value(reply).unwrap()
}

#[test]
fn live() {
    check_reply(
        status(
            CycleOutcome::Installed,
            ServedState::Complete,
            12,
            HealthLevel::Ok,
        ),
        SUCCESS,
        include_str!("live.txt"),
        "",
        include_str!("live.json"),
    );
}

#[test]
fn replica_reports_coverage_and_sync_independently_of_local_history() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let mut reply = status(
        CycleOutcome::Installed,
        ServedState::Complete,
        12,
        HealthLevel::Ok,
    );
    let IpcResponse::Status {
        lists_active,
        lists_loaded,
        lists_total,
        lists_replication,
        lc2_list_diagnostics,
        ..
    } = &mut reply
    else {
        unreachable!()
    };
    *lists_active = 0;
    *lists_loaded = 16;
    *lists_total = 16;
    *lists_replication = Some(ListReplication {
        active_corpus: Some("a".repeat(64)),
        last_poll_ok: true,
        last_sync_secs: Some(5),
    });
    lc2_list_diagnostics.active = 3;
    lc2_list_diagnostics.stale_over_7d = 3;
    let text = render_live_status(&config, reply.clone(), None).stdout;
    assert!(text.contains("16/16 sources loaded from primary"));
    assert!(text.contains("last direct origin refresh OK since startup: 0/16"));
    assert!(text.contains(&format!("active replicated corpus: {}", "a".repeat(64))));
    assert!(text.contains("primary sync: confirmed 5s ago"));
    assert!(text.contains("Local origin retry history"));
    assert!(text.contains("Last success > 7d ago:   3"));
    assert!(!text.contains("next fetch pending") && !text.contains("stale"));
    let out = render_live_status_json(&config, reply, None).unwrap();
    let value: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(value["lists_loaded"], 16);
    assert_eq!(value["lists_active"], 0);
    assert_eq!(value["lists_origin"]["last_refresh_ok"], 0);
    assert_eq!(
        value["lists_origin"]["retry_history"],
        value["lc2_list_diagnostics"]
    );
    assert_eq!(value["lc2_list_diagnostics"]["stale_over_7d"], 3);
    assert_eq!(value["lists_replication"]["active_corpus"], "a".repeat(64));
    assert_eq!(value["lists_replication"]["last_sync_secs"], 5);
}

#[test]
fn rejected_replica_keeps_the_refusal_and_distinguishes_expired_and_missing_sync() {
    let dir = tempfile::tempdir().unwrap();
    let mut reply = status(
        CycleOutcome::Refused,
        ServedState::Complete,
        12,
        HealthLevel::Degraded,
    );
    for (last_sync_secs, message) in [
        (None, "unconfirmed since startup"),
        (Some(90), "stale (last success 90s ago)"),
    ] {
        let IpcResponse::Status {
            lists_replication, ..
        } = &mut reply
        else {
            unreachable!()
        };
        *lists_replication = Some(ListReplication {
            last_sync_secs,
            ..Default::default()
        });
        let out = render_live_status(&dir.path().join("config.toml"), reply.clone(), None);
        assert_eq!(out.code, DEGRADED);
        assert!(out.stdout.contains("CORPUS REFUSED"));
        assert!(!out.stdout.contains("sources loaded"));
        assert!(out.stdout.contains("active replicated corpus: unconfirmed"));
        assert!(out.stdout.contains(message));
    }
}

#[test]
fn live_with_tracking() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, VALID_CONFIG).unwrap();
    let [reply, tracking]: [IpcResponse; 2] =
        serde_json::from_str(include_str!("tracked_replies.json")).unwrap();
    check(
        render_live_status(&config, reply.clone(), Some(tracking.clone())),
        SUCCESS,
        include_str!("tracked.txt"),
        "",
    );
    check(
        render_live_status_json(&config, reply, Some(tracking)).unwrap(),
        SUCCESS,
        include_str!("tracked.json"),
        "",
    );
}

#[test]
fn cleared() {
    check_reply(
        status(
            CycleOutcome::ClearedNoSources,
            ServedState::Cleared,
            0,
            HealthLevel::Ok,
        ),
        SUCCESS,
        include_str!("cleared.txt"),
        "",
        include_str!("cleared.json"),
    );
}

#[test]
fn refused_without_a_previous_generation() {
    check_reply(
        status(
            CycleOutcome::Refused,
            ServedState::Uninitialized,
            0,
            HealthLevel::Failing,
        ),
        FAILURE,
        include_str!("refused.txt"),
        "",
        include_str!("refused.json"),
    );
}

#[test]
fn serving_the_previous_generation() {
    check_reply(
        status(
            CycleOutcome::Refused,
            ServedState::Complete,
            12,
            HealthLevel::Degraded,
        ),
        DEGRADED,
        include_str!("previous.txt"),
        "",
        include_str!("previous.json"),
    );
}

#[test]
fn daemon_error() {
    check_reply(
        IpcResponse::Error {
            message: "status not available".into(),
        },
        FAILURE,
        "",
        "Error: daemon error: status not available\n",
        include_str!("error.json"),
    );
}

fn check_offline(contents: &str, code: i32, text: &str, stderr: &str, json: &str) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, contents).unwrap();
    let pid = dir.path().join("absent.pid");
    let error = anyhow::anyhow!("No such file or directory (os error 2)");
    let expand = |expected: &str| expected.replace("{config}", &config.to_string_lossy());
    check(
        render_offline_status(&config, &pid, Some(&error)),
        code,
        &expand(text),
        &expand(stderr),
    );
    check(
        render_offline_status_json(&config, &pid, Some(&error)),
        code,
        &expand(json),
        "",
    );
}

#[test]
fn unavailable() {
    check_offline(
        VALID_CONFIG,
        FAILURE,
        include_str!("unavailable.txt"),
        "",
        include_str!("unavailable.json"),
    );
}

#[test]
fn invalid_config() {
    check_offline(
        "schema_version = [\n",
        CONFIG,
        include_str!("invalid.txt"),
        include_str!("invalid.stderr"),
        include_str!("invalid.json"),
    );
}

//! Show live daemon status or an offline summary of the configuration.
//!
//! **Entry point:** [`run_status`] requests status and optional tracking data.
//!
//! **Belongs here:** text and JSON rendering, diagnostics and the exit code.
//! A healthy daemon returns success, degraded service returns DEGRADED and
//! a failing or absent daemon returns FAILURE. An unreadable offline config
//! takes precedence and returns CONFIG.
//!
//! **Must hold:** renderers return [`StatusOutput`]. Only [`run_status`] prints.
//! Its `println!` lets the CLI panic hook map a closed stdout to exit code 141.
//!
//! **Tests:** `cargo test --lib cli::commands::status::` and
//! `cargo test --test cli_broken_pipe`.

use std::path::Path;

use crate::cli::exit_codes::{CONFIG, DEGRADED, FAILURE, SUCCESS};
use crate::config::custom_list::{
    validate_flat_pack_tree, IgnoredPackEntries, IGNORED_PACK_ENTRIES,
};
use crate::config::loader::load_current_config;
use crate::config::schema::validator::{inert_blocklists, InertListReason};
use crate::config::schema::{ClusterRole, ConfigV1};
use crate::health::{Health, HealthLevel};
use crate::ipc::auth_token::{NO_TOKEN_CONFIGURED_MSG, NO_TOKEN_FILE_MSG};
use crate::ipc::errors::{IPC_ERROR_TOKEN_MISMATCH, IPC_ERROR_TOKEN_REQUIRED};
use crate::ipc::protocol::{
    AgentAccessStatus, AgentCredentialStatus, IpcCommand, IpcResponse, ListReplication,
};
use crate::ipc::socket_client;
use crate::lists::status::ServedState;
use crate::mcp::status::{self as agent_status, RestoreMarker};

use super::pid;

#[derive(Debug, Default, PartialEq, Eq)]
struct StatusOutput {
    stdout: String,
    stderr: String,
    code: i32,
}

/// Run the status command. Returns the intended process exit code;
/// `main.rs` translates it via [`crate::cli::exit_codes::exit_with`].
pub async fn run_status(
    config_path: &Path,
    pid_file: &Path,
    socket_path: &Path,
    json: bool,
) -> anyhow::Result<i32> {
    let output = match socket_client::send_command(socket_path, &IpcCommand::Status).await {
        Ok(resp) => {
            // A daemon error is a reply, but it contains no status to augment.
            let tracking = if matches!(resp, IpcResponse::Status { .. }) {
                Some(
                    socket_client::send_command(
                        socket_path,
                        &IpcCommand::TrackingStats { token: None },
                    )
                    .await
                    .unwrap_or_else(|e| IpcResponse::Error {
                        message: e.to_string(),
                    }),
                )
            } else {
                None
            };
            if json {
                render_live_status_json(config_path, resp, tracking)?
            } else {
                render_live_status(config_path, resp, tracking)
            }
        }
        Err(e) if json => render_offline_status_json(config_path, pid_file, Some(&e)),
        Err(e) => render_offline_status(config_path, pid_file, Some(&e)),
    };

    // The CLI panic hook translates a closed stdout into exit code 141.
    if !output.stdout.is_empty() {
        println!("{}", output.stdout);
    }
    if !output.stderr.is_empty() {
        eprintln!("{}", output.stderr);
    }
    Ok(output.code)
}

/// A daemon that predates the health model reports no level, and that is not
/// a problem to report.
fn live_exit_code(resp: &IpcResponse) -> i32 {
    let IpcResponse::Status { health, .. } = resp else {
        return FAILURE;
    };
    match health.as_ref().map(|health| health.level) {
        None | Some(HealthLevel::Ok) => SUCCESS,
        Some(HealthLevel::Degraded) => DEGRADED,
        Some(HealthLevel::Failing) => FAILURE,
    }
}

/// Whether the tracking block is missing for want of the admin token. The
/// client refuses on its own when it has no token to send, and the daemon
/// refuses one it does not accept. With tracking off, no token would help.
fn tracking_needs_token(tracking_enabled: Option<bool>, tracking: Option<&IpcResponse>) -> bool {
    if tracking_enabled == Some(false) {
        return false;
    }
    let Some(IpcResponse::Error { message }) = tracking else {
        return false;
    };
    [
        NO_TOKEN_FILE_MSG,
        NO_TOKEN_CONFIGURED_MSG,
        IPC_ERROR_TOKEN_REQUIRED,
        IPC_ERROR_TOKEN_MISMATCH,
    ]
    .contains(&message.as_str())
        || message.starts_with("could not read the token file")
}

fn format_health_lines(health: Option<&Health>) -> Vec<String> {
    let Some(health) = health else {
        return Vec::new();
    };
    let mut lines = vec![format!("health:     {}", health.level.as_str())];
    lines.extend(
        health
            .reasons
            .iter()
            .map(|reason| format!("            {}: {}", reason.code, reason.sentence)),
    );
    lines
}

/// Build the `warden status` upstream line from the per-server list:
/// distinct kinds in first-seen order, each rendered `kind · addr, addr`,
/// groups joined by ` | `. No truncation — the terminal is wide, unlike
/// the TUI's narrow KPI column.
fn format_upstream_status_line(servers: &[crate::ipc::protocol::UpstreamServerInfo]) -> String {
    let mut kinds: Vec<&str> = Vec::new();
    for s in servers {
        if !kinds.contains(&s.kind.as_str()) {
            kinds.push(s.kind.as_str());
        }
    }
    kinds
        .iter()
        .map(|k| {
            let addrs: Vec<&str> = servers
                .iter()
                .filter(|s| s.kind.as_str() == *k)
                .map(|s| s.address.as_str())
                .collect();
            format!("{k} \u{b7} {}", addrs.join(", "))
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

fn render_live_status(
    config_path: &Path,
    resp: IpcResponse,
    tracking: Option<IpcResponse>,
) -> StatusOutput {
    let code = live_exit_code(&resp);
    let mut lines = Vec::new();
    match resp {
        IpcResponse::Status {
            pid,
            listen,
            upstream_mode,
            upstream_count,
            domain_count,
            cache_entries,
            list_count,
            uptime_secs,
            query_log_drops,
            version,
            cache_cap,
            cache_weighted_size,
            lists_active,
            lists_total,
            lists_loaded,
            lists_replication,
            lists_truncated,
            lists_corpus_refusal,
            lists_corpus_freeze,
            // Not printed here, and that is the right call: this summary
            // already renders `CORPUS REFUSED — NOT INSTALLED` off
            // `lists_corpus_refusal`, which is the fact an operator reading
            // `status` needs. The cycle mark exists for callers that must
            // wait for a cycle to END — `lists refresh` — and a sequence
            // number in a human summary is noise. Destructured to keep the
            // pattern exhaustive.
            lists_cycle,
            lc2_list_diagnostics,
            // resource_budget is surfaced through the TUI Dashboard, not
            // the text CLI summary; the field is destructured here to
            // keep the pattern exhaustive but intentionally not printed.
            dns_load: _,
            disk_writes: _,
            resource_budget: _,
            lists_memory_bytes: _,
            query_log_client_ips_supported: _,
            tracking_enabled,
            top_lists_24h_supported: _,
            upstream_servers,
            agent_access,
            health,
        } => {
            // Surface the daemon binary version in the header line when
            // it's reported (a daemon that predates this field sends "").
            if version.is_empty() {
                lines.push(format!("purge-warden is running (PID {pid})"));
            } else {
                lines.push(format!("purge-warden v{version} is running (PID {pid})"));
            }
            lines.push(String::new());
            lines.extend(format_health_lines(health.as_ref()));
            lines.push(format!("listen:     {listen}"));
            // List the literal resolver addresses, kind-led and grouped,
            // when the daemon reports them; fall back to the legacy
            // `mode (N servers)` collapse for a daemon that does not.
            if upstream_servers.is_empty() {
                lines.push(format!(
                    "upstream:   {upstream_mode} ({upstream_count} servers)"
                ));
            } else {
                lines.push(format!(
                    "upstream:   {}",
                    format_upstream_status_line(&upstream_servers)
                ));
            }
            lines.extend(format_reported_lists_lines(
                list_count,
                lists_active,
                lists_loaded,
                lists_total,
                lists_truncated,
                lists_corpus_refusal.as_ref(),
                lists_corpus_freeze.as_ref(),
                lists_cycle.as_ref(),
                lists_replication.as_ref(),
            ));
            // A loaded source can still be unreachable from every profile.
            lines.extend(inert_list_lines(config_path));
            lines.extend(format_ignored_pack_entries(&ignored_pack_entries(
                config_path,
            )));
            lines.push(format_domains_line_for_cycle(
                domain_count,
                lists_corpus_refusal.as_ref(),
                lists_cycle.as_ref(),
            ));
            // `cache_cap` is a moka *weight* ceiling, not an entry count
            // (see `format_cache_line`), so the pair printed must be
            // weight-vs-weight, not count-vs-weight.
            lines.push(format_cache_line(
                cache_entries,
                cache_weighted_size,
                cache_cap,
            ));
            lines.push(format!("uptime:     {}", format_uptime(uptime_secs)));

            // Surface query-log silent-drop counters so the operator has
            // a signal that logging is degraded before the file ends up
            // incomplete. Skip the line when the writer isn't attached —
            // "logging disabled" is its own state and shouldn't render
            // misleading zeros.
            if let Some(drops) = query_log_drops {
                lines.push(format!(
                    "qlog drops: channel_full={} flush_open_errors={} flush_write_errors={}",
                    drops.channel_full, drops.flush_open_errors, drops.flush_write_errors,
                ));
            }

            lines.extend(format_lc2_list_diagnostics(
                &lc2_list_diagnostics,
                lists_replication.is_some(),
            ));
            if let Some(block) = agent_access {
                let now = time::OffsetDateTime::now_utc();
                lines.extend(agent_lines(&agent_section(block, config_path, now)));
            }

            if tracking_needs_token(tracking_enabled, tracking.as_ref()) {
                lines.push(String::new());
                lines.push("tracking:   not shown, needs the admin token".into());
            }

            // Show tracking stats if available
            if let Some(IpcResponse::TrackingStats {
                queries_total,
                blocked_total,
                blocked_pct,
                cache_hit_rate,
                refused_security_total,
                top_blocked,
                prefetch_pool_size,
                prefetch_promotions_total,
                prefetch_demotions_total,
                ..
            }) = tracking
            {
                lines.push(String::new());
                lines.push(format!(
                    "queries:    {} (blocked: {:.1}%)",
                    queries_total, blocked_pct
                ));
                lines.push(format!("blocked:    {blocked_total}"));
                if refused_security_total > 0 {
                    lines.push(format!(
                        "refused:    {refused_security_total} (security, inside blocked)"
                    ));
                }
                lines.push(format!("cache rate: {cache_hit_rate:.1}%"));
                // Surface the prefetch hit-tracker so operators can
                // watch the pool fill on a live deploy. Only print when
                // the tracker has observed at least one promotion
                // (avoids three zero-lines when the tracker is disabled,
                // the default).
                if prefetch_promotions_total > 0 || prefetch_pool_size > 0 {
                    lines.push(format!(
                        "prefetch:   pool_size={prefetch_pool_size} \
                         promotions_total={prefetch_promotions_total} \
                         demotions_total={prefetch_demotions_total}"
                    ));
                }
                if !top_blocked.is_empty() {
                    lines.push(String::new());
                    lines.push("Top blocked:".into());
                    for (i, entry) in top_blocked.iter().take(5).enumerate() {
                        lines.push(super::stats::top_line(i + 1, entry));
                    }
                }
            }

            StatusOutput {
                stdout: lines.join("\n"),
                code,
                ..Default::default()
            }
        }
        IpcResponse::Error { message } => StatusOutput {
            stderr: format!("Error: daemon error: {message}"),
            code,
            ..Default::default()
        },
        _ => StatusOutput {
            stderr: "Error: unexpected response from daemon".into(),
            code,
            ..Default::default()
        },
    }
}

fn render_live_status_json(
    config_path: &Path,
    resp: IpcResponse,
    tracking: Option<IpcResponse>,
) -> anyhow::Result<StatusOutput> {
    let code = live_exit_code(&resp);
    let running = matches!(resp, IpcResponse::Status { .. });
    // Captured before the destructuring below consumes `resp`.
    let daemon_error = match &resp {
        IpcResponse::Status { .. } => None,
        IpcResponse::Error { message } => Some(message.clone()),
        other => Some(format!("unexpected response from daemon: {other:?}")),
    };

    // Build a combined JSON object
    let mut map = serde_json::Map::new();

    // The discriminator both JSON paths emit. Additive — no existing key
    // changes meaning — and it is what lets a monitoring script parse one
    // shape instead of guessing which renderer produced the object.
    map.insert("running".into(), serde_json::Value::Bool(running));
    if let Some(msg) = daemon_error {
        // Present only when the daemon answered but did not report status,
        // so a consumer can tell that case from an unreachable socket
        // (which renders `daemon_state`/`ipc_error` instead).
        map.insert("daemon_error".into(), msg.into());
    }

    // Same signal as the text form, so a script watching for inert lists
    // does not have to scrape stdout. Additive — absent-when-empty would
    // make consumers special-case the key, so it is always present
    // (possibly an empty array).
    let now = time::OffsetDateTime::now_utc();
    let inert: Vec<serde_json::Value> = match load_current_config(config_path, now) {
        Ok(loaded) => inert_blocklists(&loaded.config)
            .into_iter()
            .map(|(id, reason)| serde_json::json!({ "id": id, "reason": reason.message(id) }))
            .collect(),
        Err(_) => Vec::new(),
    };
    map.insert("inert_lists".into(), serde_json::Value::Array(inert));
    insert_ignored_pack_json(&mut map, config_path);

    if let IpcResponse::Status {
        pid,
        listen,
        upstream_mode,
        upstream_count,
        domain_count,
        cache_entries,
        list_count,
        uptime_secs,
        query_log_drops,
        dns_load,
        disk_writes,
        version,
        cache_cap,
        cache_weighted_size,
        lists_active,
        lists_total,
        lists_loaded,
        lists_replication,
        lists_truncated,
        lists_corpus_refusal,
        lists_cycle,
        lists_corpus_freeze,
        lc2_list_diagnostics,
        resource_budget,
        lists_memory_bytes,
        query_log_client_ips_supported,
        tracking_enabled,
        top_lists_24h_supported,
        upstream_servers,
        agent_access,
        health,
    } = resp
    {
        // `null` means a daemon that predates the model.
        map.insert(
            "health".into(),
            serde_json::to_value(&health).unwrap_or(serde_json::Value::Null),
        );
        map.insert("pid".into(), pid.into());
        map.insert("listen".into(), listen.into());
        map.insert("upstream_mode".into(), upstream_mode.into());
        map.insert("upstream_count".into(), upstream_count.into());
        map.insert("domain_count".into(), domain_count.into());
        map.insert("cache_entries".into(), cache_entries.into());
        map.insert("list_count".into(), list_count.into());
        map.insert("uptime_secs".into(), uptime_secs.into());
        // Only emit the counters when the writer is attached, so JSON
        // consumers can distinguish "logging disabled" (`null`) from
        // "zero drops".
        map.insert(
            "query_log_drops".into(),
            serde_json::to_value(query_log_drops).unwrap_or(serde_json::Value::Null),
        );
        // `null` means a daemon that predates the counters.
        map.insert(
            "dns_load".into(),
            serde_json::to_value(dns_load).unwrap_or(serde_json::Value::Null),
        );
        map.insert("disk_writes".into(), serde_json::to_value(disk_writes)?);
        // Always emit these fields — defaults (empty string, 0) are
        // themselves a meaningful "older daemon" signal.
        map.insert("version".into(), version.into());
        map.insert("cache_cap".into(), cache_cap.into());
        // The weight-unit counterpart to `cache_entries` — see
        // `format_cache_line`'s doc comment for why the two are not
        // directly comparable and this field is.
        map.insert("cache_weighted_size".into(), cache_weighted_size.into());
        map.insert("lists_active".into(), lists_active.into());
        map.insert(
            "lists_origin".into(),
            serde_json::json!({
                "last_refresh_ok": lists_active,
                "retry_history": lc2_list_diagnostics,
            }),
        );
        if let Some(replication) = lists_replication {
            map.insert(
                "lists_replication".into(),
                serde_json::to_value(replication)?,
            );
        }
        map.insert("lists_total".into(), lists_total.into());
        // An older daemon sends no count (0); loaded never falls below active.
        map.insert("lists_loaded".into(), lists_loaded.max(lists_active).into());
        map.insert("lists_truncated".into(), lists_truncated.into());
        // Emitted unconditionally, `null` when the last cycle installed.
        // A JSON consumer that only ever saw per-source rows would read a
        // refused cycle as fully healthy — every source is `ok`, because
        // every source genuinely parsed.
        map.insert(
            "lists_corpus_refusal".into(),
            serde_json::to_value(&lists_corpus_refusal).unwrap_or(serde_json::Value::Null),
        );
        // Also unconditional, and `null` carries real information here: it
        // means the daemon does not report cycles at all, not that none has
        // run. A consumer waiting on `seq` has to be able to tell those
        // apart or it waits forever.
        map.insert(
            "lists_cycle".into(),
            serde_json::to_value(lists_cycle).unwrap_or(serde_json::Value::Null),
        );
        // Unconditional too, and it can be non-`null` while
        // `lists_corpus_refusal` is `null`: the arms that fail to install
        // without refusing leave the previous generation serving, so the
        // corpus is still frozen. A scraper alerting on age reads this one.
        map.insert(
            "lists_corpus_freeze".into(),
            serde_json::to_value(&lists_corpus_freeze).unwrap_or(serde_json::Value::Null),
        );
        // Emit the four per-state counts even when zero, so JSON
        // consumers always see the canonical shape and can distinguish
        // "section absent" (older daemon, no field) from "all zeros"
        // (no list_state wired).
        map.insert(
            "lc2_list_diagnostics".into(),
            serde_json::to_value(&lc2_list_diagnostics).unwrap_or(serde_json::Value::Null),
        );
        // Surface the resource-budget sample so JSON consumers
        // (Prometheus scrapers, monitoring dashboards) can ingest RSS /
        // CPU / fd counts without spawning the TUI. `null` distinguishes
        // "no sample yet / non-Linux daemon" from a real reading.
        map.insert(
            "resource_budget".into(),
            serde_json::to_value(resource_budget).unwrap_or(serde_json::Value::Null),
        );
        map.insert("lists_memory_bytes".into(), lists_memory_bytes.into());
        map.insert("tracking_enabled".into(), tracking_enabled.into());
        map.insert(
            "tracking_needs_token".into(),
            tracking_needs_token(tracking_enabled, tracking.as_ref()).into(),
        );
        map.insert(
            "top_lists_24h_supported".into(),
            top_lists_24h_supported.into(),
        );
        map.insert(
            "query_log_client_ips_supported".into(),
            query_log_client_ips_supported.into(),
        );
        // Emit the per-server upstream list (empty array for a
        // older daemon — `upstream_mode`/`upstream_count` above remain
        // the legacy signal). Addresses are the operator's own resolvers,
        // not secrets.
        map.insert(
            "upstream_servers".into(),
            serde_json::to_value(&upstream_servers).unwrap_or_default(),
        );
        // `null` from a daemon that sends no agent block.
        map.insert(
            "agent_access".into(),
            agent_access
                .map(|block| agent_section(block, config_path, now))
                .and_then(|section| serde_json::to_value(section).ok())
                .unwrap_or_default(),
        );
    }

    if let Some(IpcResponse::TrackingStats {
        queries_total,
        blocked_total,
        blocked_pct,
        cache_hit_rate,
        queries_failed,
        refused_security_total,
        top_blocked,
        top_queried,
        hourly,
        daily,
        ..
    }) = tracking
    {
        map.insert("queries_total".into(), queries_total.into());
        map.insert("blocked_total".into(), blocked_total.into());
        map.insert("queries_failed".into(), queries_failed.into());
        map.insert(
            "refused_security_total".into(),
            refused_security_total.into(),
        );
        map.insert(
            "blocked_pct".into(),
            serde_json::Number::from_f64(blocked_pct)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null),
        );
        map.insert(
            "cache_hit_rate".into(),
            serde_json::Number::from_f64(cache_hit_rate)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null),
        );
        map.insert(
            "top_blocked".into(),
            serde_json::to_value(top_blocked).unwrap_or_default(),
        );
        map.insert(
            "top_queried".into(),
            serde_json::to_value(top_queried).unwrap_or_default(),
        );
        map.insert(
            "hourly".into(),
            serde_json::to_value(hourly).unwrap_or_default(),
        );
        map.insert(
            "daily".into(),
            serde_json::to_value(daily).unwrap_or_default(),
        );
    }

    Ok(StatusOutput {
        stdout: serde_json::to_string_pretty(&serde_json::Value::Object(map))?,
        code,
        ..Default::default()
    })
}

/// What the PID file says about the daemon on the branch reached only
/// after IPC has already failed to answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfflineDaemonState {
    /// The PID file names a daemon that is still up — IPC is the thing
    /// that is broken, not the process.
    Live(u32),
    /// The PID file is readable but nothing is behind it.
    StalePidFile(u32),
    /// No PID file, or its contents are not a PID.
    NoPidFile,
}

/// Classify the daemon from its PID file.
///
/// `daemon_is_live`, not `is_process_alive`: the bare existence probe
/// passes on a stale PID file whose number the kernel has since recycled
/// onto an unrelated process, so a dead daemon reads as running. The
/// advisory lock separates them — only a live daemon holds it.
///
/// Both renderers share this so the text and JSON paths cannot disagree
/// about the same PID file. The JSON one carries the sharper consequence:
/// a monitoring probe told `ipc_unreachable` retries, where
/// `stale_pid_file` means the daemon is gone and someone must be paged.
fn classify_offline_daemon(pid_file: &Path) -> OfflineDaemonState {
    match pid::read_pid_file(pid_file) {
        Ok(daemon_pid) if pid::daemon_is_live(pid_file, daemon_pid) => {
            OfflineDaemonState::Live(daemon_pid)
        }
        Ok(daemon_pid) => OfflineDaemonState::StalePidFile(daemon_pid),
        Err(_) => OfflineDaemonState::NoPidFile,
    }
}

/// Render the daemon-is-down status page and return the exit code.
///
/// Returns [`CONFIG`] when the config also fails to load, else [`FAILURE`].
/// Never [`SUCCESS`]: reaching this function means IPC did not answer.
///
/// The config-load failure is printed rather than propagated as an `Err`,
/// because the PID/liveness lines above it are still real information —
/// bubbling the error out would discard the one fact the operator came for.
fn render_offline_status(
    config_path: &Path,
    pid_file: &Path,
    ipc_error: Option<&anyhow::Error>,
) -> StatusOutput {
    let mut lines = Vec::new();
    match classify_offline_daemon(pid_file) {
        OfflineDaemonState::Live(daemon_pid) => {
            lines.push(format!("purge-warden is running (PID {daemon_pid})"));
            if let Some(e) = ipc_error {
                lines.push(format!("IPC unavailable: {e}"));
                lines.push("hint: showing config only (no live stats)".into());
            }
        }
        OfflineDaemonState::StalePidFile(daemon_pid) => {
            lines.push(format!(
                "purge-warden is not running (stale PID file: {daemon_pid})"
            ));
        }
        OfflineDaemonState::NoPidFile => {
            lines.push("purge-warden is not running (no PID file)".into());
        }
    }

    // The printed fields are pass-through sections on `ConfigV1`
    // (`server`/`upstream`/`lists`/`cache`).
    let now = time::OffsetDateTime::now_utc();
    let loaded = match load_current_config(config_path, now) {
        Ok(l) => l,
        Err(errs) => {
            let mut errors = vec![format!(
                "cannot load config {} ({} error(s)):",
                config_path.display(),
                errs.len()
            )];
            errors.extend(errs.into_iter().map(|err| format!("  - {err}")));
            return StatusOutput {
                stdout: lines.join("\n"),
                stderr: errors.join("\n"),
                code: CONFIG,
            };
        }
    };
    let cfg = &loaded.config;
    lines.push(String::new());
    lines.push(format!("config:     {}", config_path.display()));
    lines.push(format!("listen:     {}", cfg.server.listen));
    lines.push(format!("log_level:  {}", cfg.server.log_level));
    lines.push(format!(
        "upstream:   {} ({})",
        cfg.upstream
            .servers
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .join(", "),
        cfg.upstream.mode
    ));

    lines.extend(format_config_lists_lines(
        cfg.blocklists.iter().filter(|b| b.enabled).count(),
        cfg.blocklists.len(),
        &cfg.lists.sources,
    ));
    // The config is already loaded here, so this path reads it directly
    // instead of re-loading.
    lines.extend(format_inert_lists(&inert_blocklists(cfg)));
    lines.extend(format_ignored_pack_entries(&ignored_pack_entries(
        config_path,
    )));
    lines.push(format!("update:     {}s", cfg.lists.update_interval_secs));
    lines.push(format!("cache max:  {} entries", cfg.cache.max_entries));
    let agent = offline_agent_block(config_path, cfg, now);
    lines.extend(agent_lines(&agent_section(agent, config_path, now)));

    StatusOutput {
        stdout: lines.join("\n"),
        code: FAILURE,
        ..Default::default()
    }
}

/// `--json` on the daemon-is-down path.
///
/// Before this existed, `warden status --json` silently fell through to the
/// human renderer whenever the daemon was down — so a monitoring script got
/// neither a usable exit code nor parseable output, in precisely the state
/// it was deployed to detect. The `json` flag was simply never consulted on
/// that branch.
///
/// The object is deliberately a *subset* of the live one, sharing the key
/// names (`listen`, `config`, …) plus the `running` discriminator that both
/// paths now emit. A consumer parses one shape and reads `running` to know
/// which fields to expect, rather than needing two parsers.
fn render_offline_status_json(
    config_path: &Path,
    pid_file: &Path,
    ipc_error: Option<&anyhow::Error>,
) -> StatusOutput {
    let mut map = serde_json::Map::new();
    map.insert("running".into(), serde_json::Value::Bool(false));
    map.insert("config".into(), config_path.display().to_string().into());

    // The PID file distinguishes "never started" from "died leaving a stale
    // entry" — a real operational difference, so it is not collapsed.
    match classify_offline_daemon(pid_file) {
        OfflineDaemonState::Live(daemon_pid) => {
            map.insert("pid".into(), daemon_pid.into());
            map.insert("daemon_state".into(), "ipc_unreachable".into());
        }
        OfflineDaemonState::StalePidFile(daemon_pid) => {
            map.insert("pid".into(), daemon_pid.into());
            map.insert("daemon_state".into(), "stale_pid_file".into());
        }
        OfflineDaemonState::NoPidFile => {
            map.insert("pid".into(), serde_json::Value::Null);
            map.insert("daemon_state".into(), "not_running".into());
        }
    }
    map.insert(
        "ipc_error".into(),
        match ipc_error {
            Some(e) => e.to_string().into(),
            None => serde_json::Value::Null,
        },
    );

    let now = time::OffsetDateTime::now_utc();
    let code = match load_current_config(config_path, now) {
        Ok(loaded) => {
            let cfg = &loaded.config;
            map.insert("listen".into(), cfg.server.listen.to_string().into());
            map.insert("log_level".into(), cfg.server.log_level.to_string().into());
            map.insert("upstream_mode".into(), cfg.upstream.mode.to_string().into());
            map.insert("upstream_count".into(), cfg.upstream.servers.len().into());
            map.insert(
                "inert_lists".into(),
                serde_json::Value::Array(
                    inert_blocklists(cfg)
                        .into_iter()
                        .map(|(id, reason)| {
                            serde_json::json!({ "id": id, "reason": reason.message(id) })
                        })
                        .collect(),
                ),
            );
            insert_ignored_pack_json(&mut map, config_path);
            let agent = offline_agent_block(config_path, cfg, now);
            map.insert(
                "agent_access".into(),
                serde_json::to_value(agent_section(agent, config_path, now)).unwrap_or_default(),
            );
            map.insert("config_errors".into(), serde_json::Value::Array(Vec::new()));
            FAILURE
        }
        Err(errs) => {
            // Emitted as data, not prose on stderr: a consumer that already
            // parses this object should not need a second channel to learn
            // why the fields it expected are missing.
            map.insert(
                "config_errors".into(),
                serde_json::Value::Array(
                    errs.iter()
                        .map(|e| serde_json::Value::String(e.to_string()))
                        .collect(),
                ),
            );
            CONFIG
        }
    };

    match serde_json::to_string_pretty(&serde_json::Value::Object(map)) {
        Ok(stdout) => StatusOutput {
            stdout,
            code,
            ..Default::default()
        },
        Err(e) => StatusOutput {
            stderr: format!("cannot serialise status JSON: {e}"),
            code,
            ..Default::default()
        },
    }
}

/// The directory of the master config, below whose state directory the
/// daemon and `warden config restore` keep their agent files.
fn config_dir(config_path: &Path) -> &Path {
    config_path.parent().unwrap_or_else(|| Path::new("."))
}

/// The agent block of the daemon-down page: the config, the state file and
/// the configured certificate. An unreadable state file reads as no last use
/// known.
fn offline_agent_block(
    config_path: &Path,
    config: &ConfigV1,
    now: time::OffsetDateTime,
) -> AgentAccessStatus {
    let parent = config_dir(config_path);
    let state_dir = crate::config::state_dir::for_config_parent(parent);
    let usage = crate::mcp::usage::read_snapshot(&state_dir).unwrap_or_default();
    let (credentials, issues) = crate::mcp::credential::parse_entries(&config.api.credentials, now);
    agent_status::build(
        agent_status::Inputs {
            api: &config.api,
            state_dir: &state_dir,
            credentials: &crate::mcp::credential::CredentialSet::new(credentials),
            usage: &usage,
            served: None,
            read_only: config.cluster.enabled && config.cluster.role == ClusterRole::Secondary,
            disabled: &agent_status::disabled_names(&issues),
        },
        now,
    )
}

/// The agent block as both renderers show it: the facts and the warnings.
#[derive(Debug, serde::Serialize)]
struct AgentSection {
    #[serde(flatten)]
    status: AgentAccessStatus,
    warnings: Vec<String>,
}

/// With agent access off the section is one line and nothing warns: the
/// credentials and the certificate serve no one.
fn agent_section(
    status: AgentAccessStatus,
    config_path: &Path,
    now: time::OffsetDateTime,
) -> AgentSection {
    let mut warnings = Vec::new();
    if status.enabled {
        let restored = agent_status::read_restore(config_dir(config_path));
        warnings = agent_warnings(
            &status,
            restored.as_ref().ok().and_then(Option::as_ref),
            now,
        );
        if let Err(error) = restored {
            warnings.push(format!(
                "the restore marker does not read ({error:#}), so status cannot say whether \
                 agent credentials came back from a restore"
            ));
        }
    }
    AgentSection { status, warnings }
}

fn agent_warnings(
    status: &AgentAccessStatus,
    restored: Option<&RestoreMarker>,
    now: time::OffsetDateTime,
) -> Vec<String> {
    let mut out = Vec::new();
    for credential in &status.credentials {
        let name = &credential.name;
        if credential.expired {
            out.push(format!(
                "credential {name} expired, its secret is refused; run \
                 `warden credential replace {name}`"
            ));
        } else if let Some(days) = credential.expires_in_days {
            out.push(format!(
                "credential {name} expires in {days} day{}; run `warden credential replace {name}`",
                if days == 1 { "" } else { "s" }
            ));
        }
    }
    if !status.disabled.is_empty() {
        out.push(format!(
            "these credential entries do not load and their secrets are refused: {}; see \
             `warden credential list`",
            status.disabled.join(", ")
        ));
    }
    for entry in status
        .allow_from
        .iter()
        .filter(|entry| agent_status::public_range(entry))
    {
        out.push(format!(
            "[api] allow_from entry {entry} is a public range: hosts outside the local network \
             can reach /mcp"
        ));
    }
    if status
        .cert_not_after_unix
        .is_some_and(|not_after| crate::api::agent_tls::expires_soon(not_after, now))
    {
        let renew = if status.tls == "generated" {
            "run `warden agent cert regenerate`"
        } else {
            "renew it"
        };
        out.push(format!(
            "the agent certificate expires within {} days or has expired; {renew}, then give \
             every agent the new WARDEN_TLS_SHA256",
            crate::api::tls_pair::EXPIRY_WARN_DAYS
        ));
    }
    if let Some(error) = &status.cert_error {
        out.push(format!("the agent certificate does not load: {error}"));
    }
    if let Some(marker) = restored {
        let names: Vec<&str> = status
            .credentials
            .iter()
            .filter(|credential| marker.ids.contains(&credential.id))
            .map(|credential| credential.name.as_str())
            .collect();
        if !names.is_empty() {
            out.push(format!(
                "agent credentials came back from a restore on {}: {}; if this is a new host, \
                 replace them (`warden credential replace NAME`)",
                super::credential::day(marker.restored_at.date()),
                names.join(", ")
            ));
        }
    }
    out
}

/// The section as text.
fn agent_lines(section: &AgentSection) -> Vec<String> {
    let status = &section.status;
    if !status.enabled {
        return vec!["agent:      off".into()];
    }
    let served = match status.serving {
        Some(false) => " (not served; see the daemon log)",
        _ => "",
    };
    let mut lines = vec![
        format!("agent:      on, {}{served}", status.url),
        format!("            TLS: {}", agent_tls_text(status)),
        format!(
            "            allow_from: {}",
            if status.allow_from.is_empty() {
                "loopback only".into()
            } else {
                status.allow_from.join(", ")
            }
        ),
    ];
    if status.read_only {
        lines.push("            read-only: this node is a cluster secondary".into());
    }
    if status.credentials.is_empty() {
        lines.push(
            "            no credential; add one with \
             `warden credential add NAME --level read-only`"
                .into(),
        );
    }
    // With no daemon and no saved state, nothing says whether a credential
    // was ever used.
    let unknown = status.serving.is_none() && status.usage_as_of.is_none();
    for credential in &status.credentials {
        lines.push(format!("            {}", agent_credential_line(credential)));
        lines.push(format!(
            "              last use: {}",
            agent_last_use(credential, unknown)
        ));
    }
    if let Some(at) = &status.usage_as_of {
        lines.push(format!("            last use as of {at}"));
    }
    lines.extend(
        section
            .warnings
            .iter()
            .map(|warning| format!("warning: {warning}")),
    );
    lines
}

fn agent_tls_text(status: &AgentAccessStatus) -> String {
    let kind = match status.tls.as_str() {
        "plain" => return "none, plain HTTP on loopback".into(),
        "generated" => "generated certificate",
        "operator" => "operator certificate",
        other => other,
    };
    let Some(fingerprint) = &status.fingerprint else {
        return format!("{kind}, fingerprint unknown");
    };
    let until = status
        .cert_not_after_unix
        .and_then(|at| time::OffsetDateTime::from_unix_timestamp(at).ok())
        .map(|at| format!(", valid until {}", super::credential::day(at.date())))
        .unwrap_or_default();
    format!("{kind}, SHA-256 {fingerprint}{until}")
}

/// The words of `warden credential list`.
fn agent_credential_line(credential: &AgentCredentialStatus) -> String {
    format!(
        "{} (id {}): {}, query-log rows {}, expires {}{}",
        credential.name,
        credential.id,
        credential.level,
        if credential.logs { "yes" } else { "no" },
        credential.expires.as_deref().unwrap_or("never"),
        if credential.expired { ", expired" } else { "" }
    )
}

fn agent_last_use(credential: &AgentCredentialStatus, unknown: bool) -> String {
    let Some(at) = &credential.last_used else {
        return if unknown { "unknown" } else { "never" }.into();
    };
    let mut text = at.clone();
    if let Some(peer) = &credential.peer {
        text.push_str(&format!(" from {peer}"));
    }
    if let Some(name) = &credential.client_name {
        text.push_str(&format!(" by {name}"));
        if let Some(version) = &credential.client_version {
            text.push_str(&format!(" {version}"));
        }
    }
    text
}

/// Render the inert-list section — a count plus one line per list
/// explaining why it filters nothing.
///
/// Zero inert lists renders **nothing at all**, not `inert: 0`: the
/// section exists to be noticed, and a permanent zero row trains the
/// operator to skim past it. Same rule as
/// [`format_lc2_list_diagnostics`] below.
///
/// The per-list sentences are the validator's own frozen strings, so
/// `warden status`, `warden config lint` and the journal all describe an
/// inert list identically — detection lives in exactly one place
/// (`validator::inert_blocklists`) and this only renders it.
fn format_inert_lists(rows: &[(&str, InertListReason)]) -> Vec<String> {
    if rows.is_empty() {
        return Vec::new();
    }
    let mut out = vec![format!("inert:      {}", rows.len())];
    for (id, reason) in rows {
        out.push(format!("  {}", reason.message(id)));
    }
    out
}

/// Load the config purely to compute the inert-list section.
///
/// **Best-effort by design.** `warden status` against a running daemon
/// must not start failing because the config on disk is mid-edit or
/// unreadable — the live stats are still valid and still worth printing.
/// An unreadable config yields no section, exactly like zero inert lists.
fn inert_list_lines(config_path: &Path) -> Vec<String> {
    let now = time::OffsetDateTime::now_utc();
    let Ok(loaded) = load_current_config(config_path, now) else {
        return Vec::new();
    };
    format_inert_lists(&inert_blocklists(&loaded.config))
}

/// Render the `packs/` entries the loader ignores: a count, then one row
/// per entry. None renders nothing, like the inert-list section.
fn format_ignored_pack_entries(ignored: &IgnoredPackEntries) -> Vec<String> {
    if ignored.is_empty() {
        return Vec::new();
    }
    let mut out = vec![format!(
        "ignored:    {} ({IGNORED_PACK_ENTRIES})",
        ignored.len()
    )];
    out.extend(ignored.display_paths().map(|path| format!("  {path}")));
    if ignored.omitted() != 0 {
        out.push(format!("  (and {} more)", ignored.omitted()));
    }
    out
}

/// Scan `packs/` next to the master for entries the loader ignores.
///
/// Best effort, like [`inert_list_lines`]: a `packs/` this operator cannot
/// read, or one the loader refuses, yields nothing and no error.
fn ignored_pack_entries(config_path: &Path) -> IgnoredPackEntries {
    std::fs::canonicalize(config_path)
        .ok()
        .and_then(|master| validate_flat_pack_tree(master.parent()?).ok())
        .map(|inventory| inventory.ignored().clone())
        .unwrap_or_default()
}

/// The JSON twin of [`format_ignored_pack_entries`]: the capped paths, and
/// the count left out so a script can tell a full list from a capped one.
fn insert_ignored_pack_json(
    map: &mut serde_json::Map<String, serde_json::Value>,
    config_path: &Path,
) {
    let ignored = ignored_pack_entries(config_path);
    map.insert(
        "ignored_pack_entries".into(),
        ignored
            .paths()
            .iter()
            .map(|path| path.display().to_string())
            .collect(),
    );
    map.insert(
        "ignored_pack_entries_omitted".into(),
        ignored.omitted().into(),
    );
}

/// Format a freeze's start as RFC3339, or `None` when it has none.
///
/// `since` is `Option` only so the wire type can reuse one serde helper;
/// every value this daemon publishes carries it. A hand-built payload
/// that does not gets no line at all rather than a line reading
/// "FROZEN since unknown", which states less than silence and reads like
/// a bug in the daemon rather than in the payload.
pub(crate) fn format_frozen_since(freeze: &crate::lists::status::CorpusFreeze) -> Option<String> {
    freeze.since.and_then(|t| {
        t.format(&time::format_description::well_known::Rfc3339)
            .ok()
    })
}

/// Render the completed-registry `lists:` summary.
///
/// An entry-cap refusal marks its source failed, though a retained
/// last-good cache can still protect. Its overshoot remains visible through
/// later non-cap failures until a source succeeds, so it cannot be read as
/// the most recent attempt without the per-source row.
///
/// A **refused cycle** is the sharper case of the same defect. Every
/// source fetched, parsed and reported `Ok`, so the fraction is a
/// perfectly truthful `N/N` about downloading and a complete lie about
/// serving — the daemon is on the previous generation. So that state does
/// not get the word *active* at all: it reports what was fetched, states
/// plainly that nothing was installed, and names the source that would
/// free the most room.
#[allow(clippy::too_many_arguments)]
fn format_lists_lines(
    lists_active: u32,
    lists_loaded: u32,
    lists_total: u32,
    lists_truncated: u32,
    refusal: Option<&crate::lists::status::CorpusRefusal>,
    freeze: Option<&crate::lists::status::CorpusFreeze>,
    cycle: Option<&crate::lists::status::CycleMark>,
    replicated: bool,
) -> Vec<String> {
    let outcome = cycle.and_then(|c| c.outcome);
    let coverage_incomplete = cycle.is_some_and(|c| c.source_coverage_incomplete);
    let generation_degraded = cycle.is_some_and(|c| c.generation_degraded);
    let degraded_served_state = cycle.map(|c| c.served_state);
    let frozen_line = || {
        freeze.and_then(|f| Some((f, format_frozen_since(f)?)))
            .map(|(f, since)| {
                format!(
                    "            FROZEN since {since} ({} refused cycles, counted since this daemon \
                     started)",
                    f.consecutive
                )
            })
    };

    if outcome == Some(crate::lists::status::CycleOutcome::ClearedNoSources) {
        let mut lines = vec![format!(
            "lists:      {lists_active}/{lists_total} source rows, BLOCKLIST CLEARED — filtering nothing"
        )];
        if generation_degraded {
            lines.push(format_degraded_served_state_line(
                degraded_served_state.unwrap_or_default(),
            ));
        }
        return lines;
    }

    // A config rejection is the result of this cycle. Coverage is a standing
    // fact from a prior manager attempt and must not relabel the rejection.
    if outcome == Some(crate::lists::status::CycleOutcome::ConfigRejected) {
        let mut lines = vec![format!(
            "lists:      {lists_active}/{lists_total} source rows, CONFIG REJECTED — previous configuration remains in force"
        )];
        if coverage_incomplete {
            lines.push(
                "            standing SOURCE COVERAGE INCOMPLETE (most recent manager list attempt)"
                    .to_string(),
            );
        }
        if generation_degraded {
            lines.push(format_degraded_served_state_line(
                degraded_served_state.unwrap_or_default(),
            ));
        }
        if let Some(line) = frozen_line() {
            lines.push(line);
        }
        return lines;
    }

    // Refusal is likewise primary. In particular, cold incomplete + hard-cap
    // refusal must not be rendered as a retained corpus; `domains: 0` states
    // the resulting unfiltered condition explicitly below this summary.
    if outcome == Some(crate::lists::status::CycleOutcome::Refused) || refusal.is_some() {
        let mut lines = vec![format!(
            "lists:      {lists_active}/{lists_total} sources fetched, CORPUS REFUSED \
             — NOT INSTALLED"
        )];
        // Directly under the headline, because it is the line that separates a
        // blip from an outage. A refusal that started this morning may clear
        // itself when a list shrinks; one standing for a fortnight is a host
        // that stopped tracking upstream, and the refusal payload alone reads
        // the same either way. The horizon is stated rather than implied — the
        // streak lives on the registry, so a restart resets it, and a count
        // presented as all-time would understate a recurring freeze.
        if let Some(line) = frozen_line() {
            lines.push(line);
        }
        if let Some(r) = refusal {
            lines.push(format!(
                "            {} unique domains exceeds max_total_domains {}; nothing from this cycle was installed",
                r.unique, r.ceiling
            ));
            if let Some((source, novel)) = r.novel_by_source.first() {
                lines.push(format!(
                    "            largest contributor: {source} (+{novel} domains no other list \
                     supplies; order-dependent)"
                ));
            }
        }
        if coverage_incomplete {
            lines.push(
                "            SOURCE COVERAGE INCOMPLETE (supplementary; refusal is this cycle's result)"
                    .to_string(),
            );
        }
        if generation_degraded {
            lines.push(format_degraded_served_state_line(
                degraded_served_state.unwrap_or_default(),
            ));
        }
        if lists_truncated > 0 {
            lines.push(format!(
                "            {lists_truncated} sources have an uncleared REFUSED-by-max_entries overshoot"
            ));
        }
        return lines;
    }

    // A previous generation can remain in service. Its coverage cannot be
    // inferred from the rows of the latest attempt.
    let mut lines = if coverage_incomplete || generation_degraded {
        vec![format!(
            "lists:      {lists_active}/{lists_total} source rows with a successful last refresh"
        )]
    } else if replicated {
        vec![
            format!("lists:      {lists_loaded}/{lists_total} sources loaded from primary"),
            format!("            last direct origin refresh OK since startup: {lists_active}/{lists_total}"),
        ]
    } else {
        // Older daemons omit lists_loaded. Every successful refresh qualifies.
        let loaded = lists_loaded.max(lists_active);
        let mut summary = format!("lists:      {loaded}/{lists_total} sources loaded");
        if loaded > lists_active {
            summary.push_str(&format!(
                ", {} from cache (next fetch pending)",
                loaded - lists_active
            ));
        }
        vec![
            summary,
            format!("            last refresh OK since startup: {lists_active}/{lists_total}"),
        ]
    };
    if lists_truncated > 0 {
        lines.push(format!(
            "            {lists_truncated} REFUSED by max_entries (last uncleared overshoot since daemon start; run `warden blocklist show` for counts)"
        ));
    }
    if coverage_incomplete {
        let detail = match outcome {
            Some(crate::lists::status::CycleOutcome::Installed) => "partial corpus installed",
            Some(crate::lists::status::CycleOutcome::SkippedUnchanged) => {
                "standing result from the most recent manager list attempt"
            }
            _ if generation_degraded => {
                degraded_served_state_detail(degraded_served_state.unwrap_or_default())
            }
            _ => "standing result from the most recent manager list attempt",
        };
        lines.push(format!("            SOURCE COVERAGE INCOMPLETE — {detail}"));
    }
    if generation_degraded && !coverage_incomplete {
        lines.push(format_degraded_served_state_line(
            degraded_served_state.unwrap_or_default(),
        ));
    }
    if let Some(line) = frozen_line() {
        lines.push(line);
    }
    lines
}

/// `generation_degraded` says a refresh did not complete; the served state
/// says what remains live, so never derive the latter from the former.
fn degraded_served_state_detail(state: ServedState) -> &'static str {
    match state {
        ServedState::Complete => "previous complete generation remains serving",
        ServedState::Partial => "partial generation is serving; retry expected",
        ServedState::Uninitialized => "no generation is installed; DNS is answering unfiltered",
        ServedState::IntentionalEmpty => {
            "accepted complete empty generation is serving; filtering nothing"
        }
        ServedState::Cleared => "config-cleared corpus is serving; filtering nothing",
        ServedState::Unknown => {
            "served-generation completeness cannot be determined (legacy); inspect the journal; daemon will retry automatically"
        }
    }
}

fn format_degraded_served_state_line(state: ServedState) -> String {
    format!(
        "            SERVED STATE — {}",
        degraded_served_state_detail(state)
    )
}

/// Select completed-registry counters only when the daemon reports a cycle.
/// A reported 0/0 is an intentional empty registry; no marker is legacy.
#[allow(clippy::too_many_arguments)]
fn format_reported_lists_lines(
    list_count: usize,
    lists_active: u32,
    lists_loaded: u32,
    lists_total: u32,
    lists_truncated: u32,
    refusal: Option<&crate::lists::status::CorpusRefusal>,
    freeze: Option<&crate::lists::status::CorpusFreeze>,
    cycle: Option<&crate::lists::status::CycleMark>,
    replication: Option<&ListReplication>,
) -> Vec<String> {
    let mut lines = match cycle {
        Some(cycle) => format_lists_lines(
            lists_active,
            lists_loaded,
            lists_total,
            lists_truncated,
            refusal,
            freeze,
            Some(cycle),
            replication.is_some(),
        ),
        None => vec![format!("lists:      {list_count} sources")],
    };
    if let Some(replica) = replication {
        let active = replica.active_corpus.as_deref().unwrap_or("unconfirmed");
        lines.push(format!("            active replicated corpus: {active}"));
        let sync = match (replica.last_sync_secs, replica.last_poll_ok) {
            (Some(age), true) => format!("confirmed {age}s ago"),
            (Some(age), false) => format!("stale (last success {age}s ago)"),
            (None, _) => "unconfirmed since startup".into(),
        };
        lines.push(format!("            primary sync: {sync}"));
    }
    lines
}

/// Render the `domains:` line, annotated when a refusal is standing.
///
/// The bare number is only self-explanatory when the last cycle
/// installed. Under a refusal it describes the **previous** generation,
/// and at zero it does not describe a generation at all — it means
/// nothing is installed and every query is being answered unfiltered.
/// Printed bare, that zero read as an ordinary counter sitting a few
/// lines under correct refusal text, and the refusal lines are the ones
/// an operator scans past because they are long.
///
/// Zero-with-a-refusal is rarer since a cold start over the ceiling
/// installs rather than refusing (`lists::manager::cold_start_hard_cap`),
/// but it is still reachable past the hard cap, and it is the single
/// worst state the daemon has: up, listening, filtering nothing.
#[cfg(test)]
fn format_domains_line(
    domain_count: usize,
    refusal: Option<&crate::lists::status::CorpusRefusal>,
) -> String {
    format_domains_line_for_cycle(domain_count, refusal, None)
}

fn format_domains_line_for_cycle(
    domain_count: usize,
    refusal: Option<&crate::lists::status::CorpusRefusal>,
    cycle: Option<&crate::lists::status::CycleMark>,
) -> String {
    if domain_count == 0
        && cycle.and_then(|mark| mark.outcome)
            == Some(crate::lists::status::CycleOutcome::ClearedNoSources)
    {
        return "domains:    0 — BLOCKLIST CLEARED, DNS IS ANSWERING UNFILTERED (filtering nothing)"
            .to_string();
    }
    match refusal {
        None => format!("domains:    {domain_count}"),
        Some(_) if domain_count == 0 => format!(
            "domains:    {domain_count} — NOTHING IS INSTALLED, DNS IS ANSWERING UNFILTERED \
             (the corpus was refused and no previous generation exists)"
        ),
        Some(_) => format!(
            "domains:    {domain_count} (the PREVIOUS generation — the last refresh was refused, \
             see the lists lines above)"
        ),
    }
}

/// Render the `cache:` line, with both printed numbers in the same unit.
///
/// `[cache] max_entries` is a moka *weight* ceiling
/// (`dns/cache.rs::DnsCache::new`: a positive entry costs 10 units, a
/// negative costs 1, so an NXDOMAIN flood cannot evict real
/// answers), not an entry count. Printing `cache_entries` — a raw count —
/// against `cache_cap` — a weight — silently compared two different
/// units, which is how a live, actively-hit cache read as "0 / 10000
/// entries". The primary pair here is `cache_weighted_size` vs.
/// `cache_cap`: both are weight, so this pair can never invert (a
/// count-vs-count/POSITIVE_WEIGHT framing *can* — a negative-heavy
/// workload, the exact shape the weigher exists to survive, can hold far
/// more than `cap/10` raw entries). `cache_entries` is kept as an
/// informational aside for the "how many answers" intuition.
///
/// `cache_cap == 0` is the fallback signal for a daemon that predates
/// weighted reporting entirely, and reproduces that fallback's exact
/// byte-for-byte text; `cache_weighted_size` defaulting
/// to 0 on an old daemon reads the same as a genuinely empty cache; that
/// is an already-established ambiguity (see `cache_cap`'s own doc
/// comment in `ipc/protocol.rs`), not a new one introduced here.
fn format_cache_line(cache_entries: u64, cache_weighted_size: u64, cache_cap: u64) -> String {
    if cache_cap > 0 {
        format!(
            "cache:      {cache_weighted_size}/{cache_cap} weight ({cache_entries} entries; \
             positive=10, negative=1 per [cache] max_entries)"
        )
    } else {
        format!("cache:      {cache_entries} entries")
    }
}

/// Render the `lists:` line on the **daemon-unreachable** path, from the
/// config file alone.
///
/// Checking only the legacy `[lists].sources` array is not enough:
/// lists are `[[blocklists]]` entities under the v1 schema, so on a
/// pure-v1 config that array is empty by construction, and a check
/// against it alone would print `lists:      (none)`
/// **unconditionally**, healthy or not — reading as evidence the lists
/// had failed to load on a config that has plenty of them.
///
/// The wording is `configured`, deliberately not `active`: this path
/// cannot reach the daemon, so it knows what the operator asked for and
/// nothing at all about what is serving. The live renderer owns `active`
/// (see [`format_lists_lines`]), and the two must not be confusable.
///
/// Both sources are reported because both are honoured by the loader —
/// showing one and hiding the other is how this defect started.
fn format_config_lists_lines(enabled: usize, configured: usize, legacy: &[String]) -> Vec<String> {
    if configured == 0 && legacy.is_empty() {
        return vec!["lists:      (none)".to_string()];
    }

    let mut out = Vec::new();
    if configured > 0 {
        // `enabled` is only worth a number when it differs; on a healthy
        // config it always matches and would be noise on every run.
        out.push(if enabled == configured {
            format!("lists:      {configured} configured")
        } else {
            format!(
                "lists:      {configured} configured, {enabled} enabled ({} disabled)",
                configured - enabled
            )
        });
    }
    if !legacy.is_empty() {
        // 12-column continuation, matching `format_lists_lines`. Takes the
        // label itself when there are no `[[blocklists]]` to hold it.
        let label = if out.is_empty() {
            "lists:     "
        } else {
            "           "
        };
        out.push(format!(
            "{label} legacy [lists].sources: {}",
            legacy.join(", ")
        ));
    }
    out
}

/// A list stays active through transient failures after a success. Retry
/// state persists across restarts independently of the current source rows.
fn format_lc2_list_diagnostics(
    diagnostics: &crate::ipc::protocol::ListDiagnostics,
    replicated: bool,
) -> Vec<String> {
    let total = diagnostics.active + diagnostics.pending + diagnostics.failed;
    if total == 0 {
        return Vec::new();
    }
    if replicated {
        return vec![
            String::new(),
            "Local origin retry history (independent of the replicated corpus):".into(),
            format!("  Prior success:           {}", diagnostics.active),
            format!("  Pending first success:   {}", diagnostics.pending),
            format!("  Failed (limit reached):  {}", diagnostics.failed),
            format!("  Last success > 7d ago:   {}", diagnostics.stale_over_7d),
        ];
    }
    let mut lines = vec![
        String::new(),
        "List retry history (configured sources):".to_string(),
        format!("  Active (prior success):  {}", diagnostics.active),
        format!("  Pending first success:   {}", diagnostics.pending),
        format!("  Failed (limit reached):  {}", diagnostics.failed),
        format!("  Active, stale > 7d:      {}", diagnostics.stale_over_7d),
    ];
    if diagnostics.failed > 0 {
        lines.push("  Failed lists can still filter using cached data.".to_string());
    }
    lines
}

fn format_uptime(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

#[cfg(test)]
mod tests;

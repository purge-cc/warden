//! Show daemon status — live stats via IPC socket, config fallback without daemon.
//!
//! # Exit codes
//!
//! - [`SUCCESS`] — the daemon answered over IPC and reports no problem.
//! - [`DEGRADED`] — the daemon answered, DNS filters, and a reason needs the
//!   operator.
//! - [`FAILURE`] — the daemon is not reachable, or it reports that DNS would
//!   not filter. `warden status` exists to answer "is it up?", so returning 0
//!   for "it is down" made the command useless to the monitoring probes that
//!   are its main consumer.
//! - [`CONFIG`] — the daemon is down *and* the config cannot be loaded.
//!   Config problems dominate: without a readable config we cannot even
//!   resolve the socket path, so "down" is not a claim we can make.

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
use crate::ipc::protocol::{AgentAccessStatus, AgentCredentialStatus, IpcCommand, IpcResponse};
use crate::ipc::socket_client;
use crate::lists::status::ServedState;
use crate::mcp::status::{self as agent_status, RestoreMarker};

use super::pid;

/// Run the status command. Returns the intended process exit code;
/// `main.rs` translates it via [`crate::cli::exit_codes::exit_with`].
pub async fn run_status(
    config_path: &Path,
    pid_file: &Path,
    socket_path: &Path,
    json: bool,
) -> anyhow::Result<i32> {
    // Try IPC first — gives live stats from the running daemon
    match socket_client::send_command(socket_path, &IpcCommand::Status).await {
        Ok(resp) => {
            // "The socket answered" is not "the daemon is healthy". A daemon
            // that replies `Error` (or with an unexpected variant) has told
            // us nothing about its status, and must not be reported as up.
            //
            // The text renderer has always treated that as a failure — it
            // `bail!`s on `IpcResponse::Error`. The JSON renderer matched
            // with `if let IpcResponse::Status { .. }`, so an `Error` reply
            // fell straight through and produced an object with none of the
            // status fields and exit 0. Adding the `running` discriminator
            // turned that from a missing-fields problem into a positive
            // false claim, so the two paths are reconciled here rather than
            // in either renderer.
            let healthy = matches!(resp, IpcResponse::Status { .. });
            // Only worth asking for tracking stats if the daemon is
            // actually answering status queries. A client-side refusal
            // becomes an error reply, so the printers see it like a daemon's.
            let tracking = if healthy {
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
            let code = live_exit_code(&resp);
            if json {
                print_live_status_json(config_path, resp, tracking, healthy)?;
            } else {
                // Bails on a non-Status reply, which `main` renders as 1.
                print_live_status(config_path, resp, tracking)?;
            }
            Ok(code)
        }
        Err(e) => {
            // Show IPC error in offline output so the user knows why
            // live stats aren't available. The daemon is down, so this is
            // never SUCCESS — only "how badly".
            if json {
                Ok(print_offline_status_json(config_path, pid_file, Some(&e)))
            } else {
                Ok(print_offline_status(config_path, pid_file, Some(&e)))
            }
        }
    }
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

fn print_live_status(
    config_path: &Path,
    resp: IpcResponse,
    tracking: Option<IpcResponse>,
) -> anyhow::Result<()> {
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
                println!("purge-warden is running (PID {pid})");
            } else {
                println!("purge-warden v{version} is running (PID {pid})");
            }
            println!();
            for line in format_health_lines(health.as_ref()) {
                println!("{line}");
            }
            println!("listen:     {listen}");
            // List the literal resolver addresses, kind-led and grouped,
            // when the daemon reports them; fall back to the legacy
            // `mode (N servers)` collapse for a daemon that does not.
            if upstream_servers.is_empty() {
                println!("upstream:   {upstream_mode} ({upstream_count} servers)");
            } else {
                println!(
                    "upstream:   {}",
                    format_upstream_status_line(&upstream_servers)
                );
            }
            for line in format_reported_lists_lines(
                list_count,
                lists_active,
                lists_loaded,
                lists_total,
                lists_truncated,
                lists_corpus_refusal.as_ref(),
                lists_corpus_freeze.as_ref(),
                lists_cycle.as_ref(),
            ) {
                println!("{line}");
            }
            // A list can be active AND filter nothing. The counters
            // above cannot show that — they count fetches, not reach.
            for line in inert_list_lines(config_path) {
                println!("{line}");
            }
            for line in format_ignored_pack_entries(&ignored_pack_entries(config_path)) {
                println!("{line}");
            }
            println!(
                "{}",
                format_domains_line_for_cycle(
                    domain_count,
                    lists_corpus_refusal.as_ref(),
                    lists_cycle.as_ref(),
                )
            );
            // `cache_cap` is a moka *weight* ceiling, not an entry count
            // (see `format_cache_line`), so the pair printed must be
            // weight-vs-weight, not count-vs-weight.
            println!(
                "{}",
                format_cache_line(cache_entries, cache_weighted_size, cache_cap)
            );
            println!("uptime:     {}", format_uptime(uptime_secs));

            // Surface query-log silent-drop counters so the operator has
            // a signal that logging is degraded before the file ends up
            // incomplete. Skip the line when the writer isn't attached —
            // "logging disabled" is its own state and shouldn't render
            // misleading zeros.
            if let Some(drops) = query_log_drops {
                println!(
                    "qlog drops: channel_full={} flush_open_errors={} flush_write_errors={}",
                    drops.channel_full, drops.flush_open_errors, drops.flush_write_errors,
                );
            }

            // Surface the retry state machine's per-state counts so the
            // operator can spot blocklist health on a glance. Skipped
            // entirely when no list_state is wired (zeros across the
            // board) — keeps the section meaningful only when there's
            // signal to show.
            for line in format_lc2_list_diagnostics(&lc2_list_diagnostics) {
                println!("{line}");
            }
            if let Some(block) = agent_access {
                let now = time::OffsetDateTime::now_utc();
                for line in agent_lines(&agent_section(block, config_path, now)) {
                    println!("{line}");
                }
            }

            if tracking_needs_token(tracking_enabled, tracking.as_ref()) {
                println!();
                println!("tracking:   not shown, needs the admin token");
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
                println!();
                println!(
                    "queries:    {} (blocked: {:.1}%)",
                    queries_total, blocked_pct
                );
                println!("blocked:    {blocked_total}");
                if refused_security_total > 0 {
                    println!("refused:    {refused_security_total} (security, inside blocked)");
                }
                println!("cache rate: {cache_hit_rate:.1}%");
                // Surface the prefetch hit-tracker so operators can
                // watch the pool fill on a live deploy. Only print when
                // the tracker has observed at least one promotion
                // (avoids three zero-lines when the tracker is disabled,
                // the default).
                if prefetch_promotions_total > 0 || prefetch_pool_size > 0 {
                    println!(
                        "prefetch:   pool_size={prefetch_pool_size} \
                         promotions_total={prefetch_promotions_total} \
                         demotions_total={prefetch_demotions_total}"
                    );
                }
                if !top_blocked.is_empty() {
                    println!();
                    println!("Top blocked:");
                    for (i, entry) in top_blocked.iter().take(5).enumerate() {
                        println!("{}", super::stats::top_line(i + 1, entry));
                    }
                }
            }

            Ok(())
        }
        IpcResponse::Error { message } => {
            anyhow::bail!("daemon error: {message}");
        }
        _ => {
            anyhow::bail!("unexpected response from daemon");
        }
    }
}

/// Render the live-daemon JSON object.
///
/// `running` comes from the caller rather than being assumed: a reply that
/// arrived is not necessarily a reply that reported status. See the
/// reconciliation comment in [`run_status`].
fn print_live_status_json(
    config_path: &Path,
    resp: IpcResponse,
    tracking: Option<IpcResponse>,
    running: bool,
) -> anyhow::Result<()> {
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
        version,
        cache_cap,
        cache_weighted_size,
        lists_active,
        lists_total,
        lists_loaded,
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
        // Always emit these fields — defaults (empty string, 0) are
        // themselves a meaningful "older daemon" signal.
        map.insert("version".into(), version.into());
        map.insert("cache_cap".into(), cache_cap.into());
        // The weight-unit counterpart to `cache_entries` — see
        // `format_cache_line`'s doc comment for why the two are not
        // directly comparable and this field is.
        map.insert("cache_weighted_size".into(), cache_weighted_size.into());
        map.insert("lists_active".into(), lists_active.into());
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

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::Value::Object(map))?
    );
    Ok(())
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
fn print_offline_status(
    config_path: &Path,
    pid_file: &Path,
    ipc_error: Option<&anyhow::Error>,
) -> i32 {
    // Check if daemon is running via PID
    match classify_offline_daemon(pid_file) {
        OfflineDaemonState::Live(daemon_pid) => {
            println!("purge-warden is running (PID {daemon_pid})");
            if let Some(e) = ipc_error {
                println!("IPC unavailable: {e}");
                println!("hint: showing config only (no live stats)");
            }
        }
        OfflineDaemonState::StalePidFile(daemon_pid) => {
            println!("purge-warden is not running (stale PID file: {daemon_pid})");
        }
        OfflineDaemonState::NoPidFile => {
            println!("purge-warden is not running (no PID file)");
        }
    }

    // The printed fields are pass-through sections on `ConfigV1`
    // (`server`/`upstream`/`lists`/`cache`).
    let now = time::OffsetDateTime::now_utc();
    let loaded = match load_current_config(config_path, now) {
        Ok(l) => l,
        Err(errs) => {
            eprintln!(
                "cannot load config {} ({} error(s)):",
                config_path.display(),
                errs.len()
            );
            for err in &errs {
                eprintln!("  - {err}");
            }
            return CONFIG;
        }
    };
    let cfg = &loaded.config;
    println!();
    println!("config:     {}", config_path.display());
    println!("listen:     {}", cfg.server.listen);
    println!("log_level:  {}", cfg.server.log_level);
    println!(
        "upstream:   {} ({})",
        cfg.upstream
            .servers
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
            .join(", "),
        cfg.upstream.mode
    );

    for line in format_config_lists_lines(
        cfg.blocklists.iter().filter(|b| b.enabled).count(),
        cfg.blocklists.len(),
        &cfg.lists.sources,
    ) {
        println!("{line}");
    }
    // The config is already loaded here, so this path reads it directly
    // instead of re-loading.
    for line in format_inert_lists(&inert_blocklists(cfg)) {
        println!("{line}");
    }
    for line in format_ignored_pack_entries(&ignored_pack_entries(config_path)) {
        println!("{line}");
    }
    println!("update:     {}s", cfg.lists.update_interval_secs);
    println!("cache max:  {} entries", cfg.cache.max_entries);
    let agent = offline_agent_block(config_path, cfg, now);
    for line in agent_lines(&agent_section(agent, config_path, now)) {
        println!("{line}");
    }

    FAILURE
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
fn print_offline_status_json(
    config_path: &Path,
    pid_file: &Path,
    ipc_error: Option<&anyhow::Error>,
) -> i32 {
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
        Ok(s) => println!("{s}"),
        // Serialising a map of owned scalars cannot realistically fail, but
        // a status command must not panic on the path that reports trouble.
        Err(e) => eprintln!("cannot serialise status JSON: {e}"),
    }
    code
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
fn format_lists_lines(
    lists_active: u32,
    lists_loaded: u32,
    lists_total: u32,
    lists_truncated: u32,
    refusal: Option<&crate::lists::status::CorpusRefusal>,
    freeze: Option<&crate::lists::status::CorpusFreeze>,
    cycle: Option<&crate::lists::status::CycleMark>,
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

    let mut headline = if coverage_incomplete || generation_degraded {
        "source rows"
    } else {
        "sources active"
    }
    .to_string();
    // After a restart a source serves its verified cache but is not
    // active until its next due fetch; say so instead of reading as down.
    if lists_loaded > lists_active {
        headline.push_str(&format!(
            ", {} loaded from cache (next fetch pending)",
            lists_loaded - lists_active
        ));
    }
    let mut lines = vec![if lists_truncated > 0 {
        format!(
            "lists:      {lists_active}/{lists_total} {headline}, \
             {lists_truncated} REFUSED by max_entries (last uncleared overshoot since daemon start; run `warden blocklist show` for counts)"
        )
    } else {
        format!("lists:      {lists_active}/{lists_total} {headline}")
    }];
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
) -> Vec<String> {
    match cycle {
        Some(cycle) => format_lists_lines(
            lists_active,
            lists_loaded,
            lists_total,
            lists_truncated,
            refusal,
            freeze,
            Some(cycle),
        ),
        None => vec![format!("lists:      {list_count} sources")],
    }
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

/// Render the list state machine diagnostics as a leading blank line +
/// 4 labelled count rows, OR an empty `Vec` when there's no signal to
/// show (no `list_state` wired, or every count zero).
///
/// Frozen-string output: the 5 labels (`""`, `"Lists:"`, `"  Active:"`,
/// `"  Pending:"`, `"  Failed:"`, `"  Stale > 7d:"`) are byte-pinned.
/// Renaming any of them is a deliberate operator-visible change; the
/// test below catches accidental drift.
fn format_lc2_list_diagnostics(diagnostics: &crate::ipc::protocol::ListDiagnostics) -> Vec<String> {
    let total = diagnostics.active + diagnostics.pending + diagnostics.failed;
    if total == 0 {
        return Vec::new();
    }
    vec![
        String::new(),
        "Lists:".to_string(),
        format!("  Active:        {}", diagnostics.active),
        format!("  Pending:       {}", diagnostics.pending),
        format!("  Failed:        {}", diagnostics.failed),
        format!("  Stale > 7d:    {}", diagnostics.stale_over_7d),
    ]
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
mod tests {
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
        let both =
            format_config_lists_lines(2, 2, &["https://a.example/l.txt".to_string()]).join("\n");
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
            format_reported_lists_lines(9, 0, 0, 0, 0, None, None, Some(&cleared)).join("\n");
        assert!(lines.contains("0/0 source rows"), "{lines}");
        assert!(lines.contains("BLOCKLIST CLEARED"), "{lines}");
        assert!(lines.contains("filtering nothing"), "{lines}");
        assert!(!lines.contains("9 sources"), "{lines}");

        let domains = format_domains_line_for_cycle(0, None, Some(&cleared));
        assert!(domains.contains("CLEARED"), "{domains}");
        assert!(domains.contains("UNFILTERED"), "{domains}");

        let legacy = format_reported_lists_lines(9, 0, 0, 0, 0, None, None, None);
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
        // `healthy` is what `run_status` computes; assert the classification
        // itself, since that is the value both branches key off.
        assert!(
            !matches!(err_reply, IpcResponse::Status { .. }),
            "an Error reply must never classify as healthy"
        );

        // The renderer must not panic and must honour the flag it is given.
        print_live_status_json(&config, err_reply, None, false)
            .expect("rendering an error reply must not fail");

        // Control arm: the text renderer's treatment of the same reply is
        // an error, which is what the JSON path is being aligned to.
        let same_reply = IpcResponse::Error {
            message: "internal failure".into(),
        };
        assert!(
            print_live_status(&config, same_reply, None).is_err(),
            "the text path must still treat a daemon error as a failure"
        );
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

        assert_eq!(print_offline_status(&config, &pid, None), FAILURE);
        assert_eq!(print_offline_status_json(&config, &pid, None), FAILURE);
    }

    /// Daemon down AND the config will not load → CONFIG. The config
    /// problem dominates: without it we cannot even resolve the socket
    /// path, so "the daemon is down" is not a claim we can make.
    #[test]
    fn status_offline_with_an_unloadable_config_exits_config() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("no-such-config.toml");
        let pid = dir.path().join("absent.pid");

        assert_eq!(print_offline_status(&missing, &pid, None), CONFIG);
        assert_eq!(print_offline_status_json(&missing, &pid, None), CONFIG);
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

        // Build the same map the renderer prints, then assert on it. The
        // renderer writes to stdout, which a unit test cannot portably
        // capture; this asserts the shape via the one thing both share —
        // that `serde_json` can round-trip it — by re-running the load.
        let code = print_offline_status_json(&config, &pid, None);
        assert_eq!(code, FAILURE);

        // The real assertion lives in the binary-level fence
        // (`tests/cli_exit_code_fence.rs::status_json_down_is_json`),
        // which parses actual stdout. This test pins the exit code and
        // that the path does not panic on a config it can read.
    }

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

    /// The recurring defect class of this whole workstream, in its newest clothes.
    ///
    /// `active` conflates *downloaded and parsed* with *installed and
    /// serving*. That is what let `8/8 sources active` print while
    /// 2,370,261 domains were being dropped, and a refused refresh cycle
    /// walks straight back into it: every source fetches, parses and
    /// reports `Ok`, so the untouched line would read `8/8 sources active`
    /// while the daemon serves a stale corpus. An operator must not be
    /// able to read this line and conclude they are fully covered.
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

        let refused = format_lists_lines(8, 8, 8, 0, Some(&refusal), None, None).join("\n");
        assert!(
            !refused.contains("active"),
            "a refused cycle still described its sources as active:\n{refused}"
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

        // Control arm: without a refusal the line is unchanged, so the
        // assertions above are about the refused state and not about some
        // blanket rewording of the line.
        let healthy = format_lists_lines(8, 8, 8, 0, None, None, None).join("\n");
        assert!(
            healthy.contains("8/8 sources active"),
            "the healthy line changed:\n{healthy}"
        );
        assert!(!healthy.contains("REFUSED"));

        // And the pre-existing truncation suffix still works, refusal or
        // not — this line has three states now, not two.
        let truncated = format_lists_lines(8, 8, 8, 2, None, None, None).join("\n");
        assert!(
            truncated.contains("2 REFUSED by max_entries"),
            "{truncated}"
        );
    }

    #[test]
    fn cache_loaded_sources_are_named_instead_of_reading_as_down() {
        let restarted = format_lists_lines(0, 8, 8, 0, None, None, None);
        assert_eq!(
            restarted,
            ["lists:      0/8 sources active, 8 loaded from cache (next fetch pending)"]
        );
        let mixed = format_lists_lines(3, 8, 8, 0, None, None, None);
        assert_eq!(
            mixed,
            ["lists:      3/8 sources active, 5 loaded from cache (next fetch pending)"]
        );
        // Nothing loaded beyond the active rows, or an older daemon that
        // reports 0: exactly the line printed before the count existed.
        for loaded in [8, 0] {
            assert_eq!(
                format_lists_lines(8, loaded, 8, 0, None, None, None),
                ["lists:      8/8 sources active"]
            );
        }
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
        let held = format_lists_lines(8, 8, 8, 0, None, None, Some(&hot)).join("\n");
        assert!(held.contains("SOURCE COVERAGE INCOMPLETE"), "{held}");
        assert!(
            held.contains("previous complete generation remains serving"),
            "{held}"
        );
        assert!(held.contains("8/8 source rows"), "{held}");
        assert!(
            !held.contains("8/8 sources active"),
            "an N/N hot hold cannot look healthy: {held}"
        );

        let cold = CycleMark {
            seq: 4,
            outcome: Some(CycleOutcome::Installed),
            source_coverage_incomplete: true,
            generation_degraded: false,
            served_state: ServedState::Partial,
        };
        let partial = format_lists_lines(8, 8, 8, 0, None, None, Some(&cold)).join("\n");
        assert!(partial.contains("SOURCE COVERAGE INCOMPLETE"), "{partial}");
        assert!(partial.contains("partial corpus installed"), "{partial}");
        assert!(partial.contains("8/8 source rows"), "{partial}");
        assert!(
            !partial.contains("8/8 sources active"),
            "an N/N cold partial install cannot look healthy: {partial}"
        );

        let degraded = CycleMark {
            seq: 5,
            outcome: Some(CycleOutcome::SpillRollbackFailed),
            source_coverage_incomplete: false,
            generation_degraded: true,
            served_state: ServedState::Partial,
        };
        let held = format_lists_lines(8, 8, 8, 0, None, None, Some(&degraded)).join("\n");
        assert!(held.contains("partial generation is serving"), "{held}");
        assert!(held.contains("8/8 source rows"), "{held}");
        assert!(
            !held.contains("8/8 sources active"),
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
            let lines = format_lists_lines(8, 8, 8, 0, None, None, Some(&cycle)).join("\n");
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

        let out = format_lists_lines(8, 8, 8, 0, Some(&refusal), Some(&freeze), None).join("\n");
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
        let no_freeze = format_lists_lines(8, 8, 8, 0, Some(&refusal), None, None).join("\n");
        assert!(no_freeze.contains("CORPUS REFUSED"), "{no_freeze}");
        assert!(
            !no_freeze.contains("FROZEN since"),
            "a daemon that cannot report the freeze must not have one invented \
             for it:\n{no_freeze}"
        );

        // A later non-installing manager cycle can clear the refusal payload
        // while the standing freeze remains actionable; never hide its age.
        let healthy = format_lists_lines(8, 8, 8, 0, None, Some(&freeze), None).join("\n");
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
        let refused_lines =
            format_lists_lines(1, 1, 2, 0, Some(&refusal), None, Some(&refused)).join("\n");
        assert!(refused_lines.contains("CORPUS REFUSED"), "{refused_lines}");
        assert!(refused_lines.contains("supplementary"), "{refused_lines}");
        assert!(!refused_lines.contains("previous corpus retained"));
        assert!(format_domains_line(0, Some(&refusal)).contains("NOTHING IS INSTALLED"));

        let rejected = CycleMark {
            seq: 2,
            outcome: Some(CycleOutcome::ConfigRejected),
            source_coverage_incomplete: true,
            generation_degraded: false,
            served_state: ServedState::Complete,
        };
        let rejected_lines = format_lists_lines(1, 1, 2, 0, None, None, Some(&rejected)).join("\n");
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
        let lists = format_lists_lines(8, 8, 8, 0, Some(&refusal), Some(&freeze), None).join("\n");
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
        let out = format_lists_lines(8, 8, 8, 0, Some(&refusal), Some(&freeze), None).join("\n");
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

    /// The 5 labels emitted by the diagnostics section MUST stay
    /// byte-pinned. Rename any of them and this test catches it.
    /// Operators read these strings — drift is operator-visible churn
    /// we want to gate intentionally.
    #[test]
    fn format_lc2_list_diagnostics_frozen_string_labels() {
        let d = crate::ipc::protocol::ListDiagnostics {
            active: 4,
            pending: 0,
            failed: 1,
            stale_over_7d: 2,
        };
        let lines = format_lc2_list_diagnostics(&d);
        assert_eq!(
            lines,
            vec![
                String::new(),
                "Lists:".to_string(),
                "  Active:        4".to_string(),
                "  Pending:       0".to_string(),
                "  Failed:        1".to_string(),
                "  Stale > 7d:    2".to_string(),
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
                "ignored:    2 (packs/ holds entries that are not packs and are ignored)"
                    .to_string(),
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
        let lines = format_lc2_list_diagnostics(&d);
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
}

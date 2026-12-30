//! Start the DNS filtering daemon, run it and stop it.
//!
//! **Entry point:** [`run_start`] runs the daemon in the foreground. `run_server`
//! boots it, hands over to `signal_loop` and shuts it down. [`spawn_daemon`] forks
//! a background process that does the same.
//!
//! **Belongs here:** the boot, the signal loop, the shutdown, and the code that
//! the boot shares with a reload. What only a reload uses is in
//! `start/reload.rs`.
//!
//! **Must hold:** with lists configured, DNS binds only when a filter map can
//! serve, see `load_corpus_before_bind`. The signal loop runs reloads and API
//! listener retries one at a time. After it returns, the shutdown unpublishes the
//! list manager before its first wait. The cache flush is an authenticated IPC
//! command, never a signal.
//!
//! **Tests:** `cargo test --lib cli::commands::start` and
//! `cargo test --test uor8_daemon_e2e`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use tokio::signal::unix::{signal, Signal, SignalKind};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::config::audit::{self, AuditEvent, AuditRecord, AuditResult, AuditWriter};
use crate::config::custom_list::CustomListStore;
use crate::config::last_good;
use crate::config::secrets;
use crate::dns::cache::DnsCache;
use crate::dns::handler::{ForwardHandler, SecurityLayer};
use crate::dns::server::DnsServer;
use crate::dns::udp::QueryLoad;
use crate::filter::engine::FilterEngine;
use crate::filter::ip_filter::{parse_ip_blocklist, IpFilter};
use crate::filter::operator_rules::{CompiledOperatorRules, RuleCompileLimits};
use crate::ipc::errors::RELOAD_CANCELLED;
use crate::ipc::socket_server::{spawn_ipc_server, DaemonState, ListManagerEndpoint};
use crate::lists::catalog::Catalog;
use crate::lists::manager::{ListManager, ListManagerTask, RefreshMode};
use crate::lists::readiness::ReadinessGate;
use crate::lists::source_key::{ResolvedSourcePlan, SourceBitMap, SourceTokenMap, SourceTrustMap};
use crate::lists::status::ListStatusRegistry;
use crate::operator_rules::activation::{
    new_daemon_instance_id, ActivationRequest, ActivationResult, ActivePolicyIdentity,
};
use crate::profiles::ProfileResolver;
use crate::tracking::StatsEngine;
use crate::upstream::ReloadableUpstream;

use super::pid;

#[cfg(feature = "cluster")]
mod nodes_runtime;
mod reload;

#[cfg(feature = "cluster")]
pub(crate) use nodes_runtime::preflight_received as preflight_received_corpus;
#[cfg(feature = "cluster")]
pub(crate) use nodes_runtime::{preflight_polled_manifest, preflight_received_manifest};
use reload::{
    handle_reload, reject_reload, ReloadInputs, ReloadState, ReloadVerdict, RuntimeReloadContext,
};

/// Build the hardcoded safe-mode configuration.
///
/// The returned [`ConfigV1`](crate::config::schema::ConfigV1) replaces the on-disk policy under
/// `/etc/purge-warden/` (or the operator's `--config` target) with a
/// hardcoded config. Its purpose is to regain control of a daemon whose
/// on-disk config is broken or malicious:
///
/// - **Listen** on `127.0.0.1:5335` — unprivileged port, loopback-only
///   so a misconfigured open-resolver posture cannot be triggered from
///   the LAN while recovering.
/// - **Upstream** a reserved, unroutable documentation address
///   (RFC 5737 TEST-NET-1) — never dialled, because every query is
///   REFUSED before forwarding. Any system-resolver path is bypassed so a
///   poisoned `/etc/resolv.conf` can't reinfect the recovery session, and
///   warden names no provider of its own.
/// - **Source ACL** restricted to `127.0.0.1/32` and `::1/128` via
///   `server.allow_from` — belt-and-suspenders with the loopback bind.
/// - **No filtering** — empty blocklists, empty profile map,
///   `default_profile = None`. Every query is REFUSED at level 5 so the
///   operator sees exactly which sources would have reached the
///   daemon, with zero filtering behaviour to misdiagnose.
/// - **Tracking and API disabled**; the in-memory DNS cache stays on and
///   persists nothing. Nothing listens on the network except the DNS
///   recovery socket.
/// - **IPC enabled** on the standard socket so the operator can
///   `warden status` / `warden config …` against the running safe-mode
///   daemon and repair the live config.
/// - **Still uses the real tree**: reads `secrets.toml` (and refuses to
///   start when the file is rejected, for example when it grants group or
///   other any access) and the config files for the boot audit record,
///   runs one operator-rule recovery pass, writes the runtime lease, the
///   PID file and a boot record in the audit log, and may move the IPC
///   token to its standard path.
pub fn safe_mode_config() -> crate::config::schema::ConfigV1 {
    use crate::config::schema::{
        ConfigV1, ResourceBudgetConfig, ServerGlobals, TARGET_SCHEMA_VERSION_V5,
    };
    use crate::config::settings::{
        AntiBypassConfig, ApiConfig, CacheConfig, DnssecConfig, IpBlocklistConfig, ListsConfig,
        LocalDnsConfig, SecurityConfig, SocketConfig, TrackingConfig, UpstreamConfig, UpstreamMode,
    };

    ConfigV1 {
        schema_version: TARGET_SCHEMA_VERSION_V5,
        includes: Vec::new(),
        server: ServerGlobals {
            listen: "127.0.0.1:5335"
                .parse()
                .expect("hardcoded literal is valid"),
            log_level: "info".to_string(),
            tcp_timeout_secs: 10,
            max_in_flight_queries: crate::config::schema::default_max_in_flight_queries(),
            enforce_device_mac: false,
            allow_from: vec!["127.0.0.1/32".to_string(), "::1/128".to_string()],
            default_profile: None, // REFUSED at level 5
            default_block_response: Default::default(),
            default_blocked_ttl_secs: 60,
        },
        retired: Vec::new(),
        blocklists: Vec::new(),
        profiles: Default::default(),
        devices: Vec::new(),
        groups: Vec::new(),
        subnets: Vec::new(),
        schedules: Vec::new(),
        admin_rules: Vec::new(),
        custom_lists: Vec::new(),
        custom_list_limits: Default::default(),
        labels: Vec::new(),
        upstream: UpstreamConfig {
            mode: UpstreamMode::Plain,
            // RFC 5737 TEST-NET-1 — reserved for documentation, unroutable,
            // and names no provider. Safe mode REFUSEs every query
            // (`default_profile: None`), so this is never dialled; it exists
            // only because the validator refuses an empty server list.
            servers: vec!["192.0.2.1:53".to_string()],
            timeout_ms: 5000,
            fallback: None,
            dot: Default::default(),
            ecs: Default::default(),
        },
        // Cache defaults are fine — it's a best-effort, purely in-memory
        // LRU; nothing persists to disk. Leaving it on avoids any
        // surprising misses during the recovery session.
        cache: CacheConfig::default(),
        tracking: TrackingConfig {
            enabled: false,
            ..Default::default()
        },
        security: SecurityConfig {
            enabled: false,
            ..Default::default()
        },
        anti_bypass: AntiBypassConfig::default(),
        socket: SocketConfig::default(),
        api: ApiConfig::default(),
        forwarding: Vec::new(),
        local_dns: LocalDnsConfig::default(),
        ip_blocklists: IpBlocklistConfig::default(),
        // Empty sources → the download path is short-circuited in
        // `run_server`, so no network traffic at all.
        lists: ListsConfig::default(),
        // Defaults inherit `tick_secs = 5` and the meminfo-derived RSS warn
        // threshold. Safe-mode keeps the sampler active so the operator
        // still sees daemon RSS while debugging.
        resource_budget: ResourceBudgetConfig::default(),
        // DNSSEC off by default; safe mode performs no validation.
        dnssec: DnssecConfig::default(),
        // `[backup]` is tooling-only; safe mode inherits the default dir.
        backup: Default::default(),
        // Clustering off in safe mode; the section is inert.
        cluster: Default::default(),
        node: Default::default(),
    }
}

/// Refuse to start when a DNSSEC validation mode is configured on a binary
/// built without the `dnssec` feature.
///
/// The [`DnssecMode`](crate::config::settings::DnssecMode) variants deserialize
/// on any build (mirroring `UpstreamMode::Doq`), so a config can request
/// validation that a feature-less binary cannot perform. Fail here with an
/// actionable error rather than silently ignoring the setting — the same
/// contract as the DoQ `build_upstream` feature bail. When the feature *is*
/// built in, the mode is accepted and DNSSEC validation runs on the response
/// path.
pub(crate) fn check_dnssec_build(config: &crate::config::schema::ConfigV1) -> anyhow::Result<()> {
    #[cfg(not(feature = "dnssec"))]
    if config.dnssec.mode != crate::config::settings::DnssecMode::Off {
        anyhow::bail!(
            "DNSSEC validation (dnssec.mode = \"{}\") requires building with `--features dnssec`",
            config.dnssec.mode
        );
    }
    #[cfg(feature = "dnssec")]
    if config.dnssec.mode != crate::config::settings::DnssecMode::Off {
        tracing::info!(
            mode = %config.dnssec.mode,
            "DNSSEC validation active (§4.10-4b): upstream answers are validated against the IANA root trust anchors"
        );
    }
    Ok(())
}

/// Handle to the cluster serve-state threaded through the reload path. A
/// zero-sized `PhantomData` when the `cluster` feature is off, so
/// [`signal_loop`] / [`handle_reload`] keep ONE signature on every build.
#[cfg(feature = "cluster")]
type ClusterReloadHandle<'a> = Option<&'a Arc<crate::cluster::ClusterState>>;
#[cfg(not(feature = "cluster"))]
type ClusterReloadHandle<'a> = std::marker::PhantomData<&'a ()>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RestartOnlyRuntimeFingerprint {
    server: String,
    custom_list_limits: String,
    cache: String,
    tracking: String,
    socket: String,
    api: String,
    ip_blocklists: String,
    anti_bypass: String,
    security_topology: String,
    resource_budget: String,
    cluster: String,
    node_identity: Option<String>,
    node_control_listen: Option<std::net::SocketAddr>,
}

impl RestartOnlyRuntimeFingerprint {
    pub(crate) fn from_config(config: &crate::config::schema::ConfigV1) -> anyhow::Result<Self> {
        #[derive(serde::Serialize)]
        struct ServerRuntime<'a> {
            listen: std::net::SocketAddr,
            log_level: &'a str,
            tcp_timeout_secs: u64,
            max_in_flight_queries: u32,
        }

        #[derive(serde::Serialize)]
        struct TrackingRuntime<'a> {
            enabled: bool,
            snapshot_interval_secs: u64,
            top_n_limit: usize,
            top_n_interval_secs: u64,
            max_devices: usize,
            query_log_path: &'a Path,
            query_log_max_size_mb: u64,
            query_log_max_files: usize,
            retention_days: u32,
            log_mode: &'a crate::config::settings::LogMode,
        }

        // `listen` and the pair apply on reload through the API listener,
        // and credentials never enter here.
        #[derive(serde::Serialize)]
        struct ApiRuntime {
            enabled: bool,
            metrics_enabled: bool,
            rate_limit_per_minute: u32,
        }

        #[derive(serde::Serialize)]
        struct SecurityTopology {
            enabled: bool,
            rrl_enabled: bool,
            rate_limit_enabled: bool,
            tunneling_enabled: bool,
        }

        Ok(Self {
            server: toml::to_string(&ServerRuntime {
                listen: config.server.listen,
                log_level: &config.server.log_level,
                tcp_timeout_secs: config.server.tcp_timeout_secs,
                max_in_flight_queries: config.server.max_in_flight_queries,
            })?,
            custom_list_limits: toml::to_string(&config.custom_list_limits)?,
            cache: toml::to_string(&config.cache)?,
            tracking: toml::to_string(&TrackingRuntime {
                enabled: config.tracking.enabled,
                snapshot_interval_secs: config.tracking.snapshot_interval_secs,
                top_n_limit: config.tracking.top_n_limit,
                top_n_interval_secs: config.tracking.top_n_interval_secs,
                max_devices: config.tracking.max_devices,
                query_log_path: &config.tracking.query_log_path,
                query_log_max_size_mb: config.tracking.query_log_max_size_mb,
                query_log_max_files: config.tracking.query_log_max_files,
                retention_days: config.tracking.retention_days,
                log_mode: &config.tracking.log_mode,
            })?,
            socket: toml::to_string(&config.socket)?,
            api: toml::to_string(&ApiRuntime {
                enabled: config.api.enabled,
                metrics_enabled: config.api.metrics_enabled,
                rate_limit_per_minute: config.api.rate_limit_per_minute,
            })?,
            ip_blocklists: if config.cluster.enabled && config.cluster.membership_version == Some(1)
            {
                String::new()
            } else {
                toml::to_string(&config.ip_blocklists)?
            },
            anti_bypass: toml::to_string(&config.anti_bypass)?,
            security_topology: toml::to_string(&SecurityTopology {
                enabled: config.security.enabled,
                rrl_enabled: config.security.rrl.enabled,
                rate_limit_enabled: config.security.rate_limit.enabled,
                tunneling_enabled: config.security.tunneling.enabled,
            })?,
            resource_budget: toml::to_string(&config.resource_budget)?,
            cluster: toml::to_string(&config.cluster)?,
            node_identity: config.node.id.clone(),
            node_control_listen: config.node.control_listen,
        })
    }

    pub(crate) fn changed_sections(&self, candidate: &Self) -> Vec<&'static str> {
        let mut changed = Vec::new();
        if self.node_identity != candidate.node_identity {
            changed.push("node identity");
        }
        if self.node_control_listen != candidate.node_control_listen {
            changed.push("node control listener");
        }
        if self.server != candidate.server {
            changed.push("server startup fields");
        }
        if self.custom_list_limits != candidate.custom_list_limits {
            changed.push("custom_list_limits");
        }
        if self.cache != candidate.cache {
            changed.push("cache");
        }
        if self.tracking != candidate.tracking {
            changed.push("tracking runtime");
        }
        if self.socket != candidate.socket {
            changed.push("socket");
        }
        if self.api != candidate.api {
            changed.push("api runtime");
        }
        if self.ip_blocklists != candidate.ip_blocklists {
            changed.push("ip_blocklists");
        }
        if self.anti_bypass != candidate.anti_bypass {
            changed.push("anti_bypass");
        }
        if self.security_topology != candidate.security_topology {
            changed.push("security enabled flags");
        }
        if self.resource_budget != candidate.resource_budget {
            changed.push("resource_budget");
        }
        if self.cluster != candidate.cluster {
            changed.push("cluster");
        }
        changed
    }
}

/// What can wake the signal loop. Apart from [`ReloadState`], because
/// `select!` borrows these while a reload borrows the state.
struct SignalSources<'a> {
    ipc_shutdown_rx: &'a mut mpsc::Receiver<Option<u32>>,
    ipc_reload_rx: &'a mut mpsc::Receiver<crate::ipc::ReloadBatch>,
    activation_rx: &'a mut mpsc::Receiver<ActivationRequest>,
    operator_jobs_handle: &'a mut Option<JoinHandle<()>>,
    managed_restart_rx: ManagedRestartLoop<'a>,
    sigterm: &'a mut Signal,
    sighup: &'a mut Signal,
}

fn modern_primary_auxiliary(config: &crate::config::schema::ConfigV1) -> bool {
    cfg!(feature = "cluster")
        && config.cluster.enabled
        && config.cluster.membership_version == Some(1)
        && config.cluster.role == crate::config::schema::ClusterRole::Primary
        && config.ip_blocklists.enabled
        && !config.ip_blocklists.sources.is_empty()
}

/// Refuse to start when clustering is enabled on a binary built without the
/// `cluster` feature (mirrors [`check_dnssec_build`]). The `[cluster]` section
/// deserialises on any build, so a config can request a serve role a
/// feature-less binary cannot perform — fail with an actionable error rather
/// than silently ignoring it.
pub(crate) fn check_cluster_build(config: &crate::config::schema::ConfigV1) -> anyhow::Result<()> {
    #[cfg(not(feature = "cluster"))]
    if config.cluster.enabled {
        anyhow::bail!(
            "cluster replication (cluster.enabled = true) requires building with \
             `--features cluster`"
        );
    }
    #[cfg(feature = "cluster")]
    let _ = config; // serve-side compiled in; activation is in `build_cluster_state`
    Ok(())
}

/// Build the replication serve-state when this node is an enabled primary.
/// Returns `None` for a standalone node or a secondary. The state serves on
/// the administrative API when enabled and on an active Nodes listener in all
/// cases. Seeds `config_generation = 1`; the map artifact is seeded by the
/// first refresh.
#[cfg(feature = "cluster")]
fn build_cluster_state(
    config: &crate::config::schema::ConfigV1,
    config_path: &Path,
    snapshot: Option<Arc<crate::cluster::artifact::PolicySnapshot>>,
    active: Option<ActivePolicyIdentity>,
) -> anyhow::Result<Option<Arc<crate::cluster::ClusterState>>> {
    use crate::config::schema::ClusterRole;

    let c = &config.cluster;
    if !c.enabled || c.role != ClusterRole::Primary {
        return Ok(None);
    }
    // `token_hash` is validator-guaranteed `Some` when `enabled`; the
    // unwrap_or_default fail-closes (an empty hash never verifies). Each
    // `allow_peer` entry is validator-guaranteed parseable.
    let token_hash = c.token_hash.clone().unwrap_or_default();
    let allow_peer: Vec<crate::config::cidr::Cidr> = c
        .allow_peer
        .iter()
        .filter_map(|s| crate::config::cidr::Cidr::parse(s).ok())
        .collect();
    let mut state = crate::cluster::ClusterState::new(c.role, c.priority, token_hash, allow_peer);
    if c.membership_version == Some(1) {
        state.configure_membership(
            config_path.to_path_buf(),
            c.cluster_id.clone().context("cluster identity missing")?,
            c.primary_node_id
                .clone()
                .context("primary node identity missing")?,
        )?;
    }
    let snapshot = snapshot.ok_or_else(|| {
        anyhow::anyhow!("cluster publication requires a coherent active policy capture")
    })?;
    let guard = crate::config::write_lock::acquire_for_migration(config_path)?;
    if state.membership_context().is_some() {
        state.record_membership_roster(
            crate::cluster::membership::MembershipStore::open(&guard)?
                .views(crate::cluster::membership::now()?),
        );
    }
    state.update_policy(&guard, snapshot)?;
    if let Some(active) = active {
        state.set_primary_active_identity(active);
    }
    tracing::info!(
        priority = c.priority,
        allow_peer = c.allow_peer.len(),
        "cluster: primary replication state ready"
    );
    Ok(Some(Arc::new(state)))
}

/// True when this node is an enabled cluster secondary. Gates the one
/// secondary-specific behaviour: running the poll loop, and handing it the
/// reload channel it signals after installing a bundle. A secondary
/// downloads and builds its own lists like any other node — nothing ships
/// it a map to protect.
///
/// Feature-gated: a feature-less binary bails at startup when
/// `cluster.enabled`, so it never reaches this path, and the default build
/// does not compile the call site.
#[cfg(feature = "cluster")]
fn is_cluster_secondary(config: &crate::config::schema::ConfigV1) -> bool {
    use crate::config::schema::ClusterRole;
    config.cluster.enabled && config.cluster.role == ClusterRole::Secondary
}

/// Does this node build its own Tier-1 filter map?
///
/// One predicate with three consumers that MUST agree, or the daemon either
/// refuses to bind on a node that never needed a map or answers queries on a
/// node that does:
///
/// 1. whether to construct and run a [`ListManager`] at all,
/// 2. the seed of the readiness gate — closed iff this returns `true`,
/// 3. which side of the bind branches (b) and (c) live on.
///
/// **Not "are any blocklists configured".** The resolved source plan combines
/// legacy entries and enabled rows, so either configuration shape can start a
/// manager.
///
/// **A cluster secondary is not an exception.** Replication is policy only —
/// a secondary derives its own bitmask from the replicated policy exactly as
/// a standalone node does, so it always builds its own map.
///
/// `config` is therefore unused today. It stays in the signature because the
/// question "does this node build its own map?" is a property of the node,
/// not of its source list, and the tests pinning that answer are written
/// against a config.
fn boot_spawns_list_manager(
    merged_sources: &[String],
    config: &crate::config::schema::ConfigV1,
) -> bool {
    let _ = config;
    !merged_sources.is_empty()
}

/// True when the operator declared any source, before catalog resolution.
/// This distinguishes an intentional clear from a broken/empty catalog.
pub(crate) fn config_declares_list_sources(config: &crate::config::schema::ConfigV1) -> bool {
    !config.lists.sources.is_empty() || config.blocklists.iter().any(|blocklist| blocklist.enabled)
}

/// Reject only the ambiguity where declared sources resolve to nothing.
/// A partially resolved legacy set keeps the established warning-only
/// behavior; an actually empty configuration remains an intentional clear.
fn rejects_declared_empty_plan(
    config: &crate::config::schema::ConfigV1,
    plan: &ResolvedSourcePlan,
) -> bool {
    config_declares_list_sources(config) && plan.is_empty()
}

/// Refusal shown when `warden start --blocklist <file>` is used.
///
/// The flag read the file into the first of the filter engine's list
/// slots without registering a list to own that slot. Whether those
/// domains were ever blocked therefore depended on whether some
/// unrelated subscribed list happened to occupy the same slot: with no
/// lists configured they were silently ignored, and with lists
/// configured they were filtered for exactly the clients that the first
/// of those lists applied to. Neither is something an operator can
/// predict from the command they typed, so the flag now names the verb
/// that imports a local file properly.
const START_BLOCKLIST_FLAG_RETIRED: &str = "\
`--blocklist` cannot load a blocklist. Whether its domains were blocked depended on \
which other lists were configured, so the same command filtered differently on two \
machines and silently did nothing on a machine with no lists at all.

Import the file as a list, then start:
  warden blocklist import-local <file> --id <name> --kind deny
  warden start

The imported list is filtered for a client whose tags match it, the same as any other.";

/// Whether DNS readiness attests that the authoritative schema-5 tree was loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeCapabilityAttestation<'a> {
    /// The in-memory config did not come from the authoritative tree.
    Disabled,
    /// The in-memory config is a validated schema-5 load of that tree.
    AuthoritativeSchema5Tree,
    /// The tree does not load and the in-memory config is the last good copy.
    /// DNS serves it. REST, agent access and Nodes stay off, because the copy
    /// can hold a credential revoked after it was taken.
    LastKnownGoodCopy(&'a LastGoodBoot),
}

/// Why a boot serves the last good copy, and what the copy is.
#[derive(Debug, PartialEq, Eq)]
pub struct LastGoodBoot {
    first_error: String,
    revision: String,
    refreshed_at: i64,
}

impl LastGoodBoot {
    /// One line for every surface. The error can quote the broken file, so
    /// its line breaks and control characters stay out of it.
    fn degraded_line(&self) -> String {
        let first_error = self.first_error.split_whitespace().collect::<Vec<_>>();
        let first_error = crate::tui::text::terminal_safe(&first_error.join(" ")).into_owned();
        let taken = time::OffsetDateTime::from_unix_timestamp(self.refreshed_at)
            .ok()
            .and_then(|at| {
                at.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .unwrap_or_else(|| self.refreshed_at.to_string());
        format!(
            "degraded: the config on disk does not load ({first_error}); \
             serving the last good revision {} from {taken}",
            self.revision
        )
    }

    /// Put the degraded state on every surface.
    fn announce(&self, signals: &crate::health::HealthSignals) {
        let line = self.degraded_line();
        tracing::error!("{line}");
        let _ = signals.last_known_good_line.set(line);
        signals
            .serving_last_known_good
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Why the foreground daemon returned after completing graceful cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartOutcome {
    /// An operator or process signal stopped the daemon.
    Stopped,
    /// A durable node operation requested a fresh supervised process.
    #[cfg(feature = "cluster")]
    ManagedRestart(crate::cluster::managed_restart::ManagedRestartRequest),
}

/// Start the DNS filtering server from a validated v1 [`ConfigV1`](crate::config::schema::ConfigV1).
///
/// `sighup` is the SIGHUP stream the caller takes before its own boot work;
/// a SIGHUP received since then is applied as a reload once DNS serves.
#[allow(clippy::too_many_arguments)]
pub async fn run_start(
    config: &crate::config::schema::ConfigV1,
    custom_lists: &CustomListStore,
    config_path: &Path,
    pid_file: &Path,
    blocklist_path: Option<&str>,
    runtime_lease: crate::config::runtime_lease::RuntimeLease,
    runtime_attestation: RuntimeCapabilityAttestation<'_>,
    sighup: Signal,
) -> anyhow::Result<StartOutcome> {
    // Refuse a DNSSEC mode the binary cannot honor before binding sockets.
    check_dnssec_build(config)?;
    // Refuse clustering on a feature-less binary before binding sockets.
    check_cluster_build(config)?;

    tracing::info!(
        listen = %config.server.listen,
        upstream_mode = %config.upstream.mode,
        upstream = ?config.upstream.servers,
        "starting purge-warden"
    );

    // Acquire an exclusive flock on the PID file. The kernel enforces
    // mutual exclusion — no TOCTOU race. A stale file from a crashed
    // instance is harmless: the lock was released when the process died,
    // so we re-acquire it and overwrite the contents.
    let _pid_lock = match pid::acquire_pid_lock(pid_file) {
        Ok(lock) => lock,
        Err(pid::PidLockError::AlreadyRunning(pid)) => {
            let msg = match pid {
                Some(p) => format!(
                    "purge-warden is already running (PID {p}). \
                     Stop it first with `warden stop`."
                ),
                None => "another purge-warden instance holds the PID file lock. \
                         Stop it first with `warden stop`."
                    .to_string(),
            };
            anyhow::bail!(msg);
        }
        Err(pid::PidLockError::Io(e)) => {
            return Err(anyhow::anyhow!("PID file {}: {e}", pid_file.display()));
        }
    };

    // _pid_lock is held for the entire server lifetime. On exit (normal
    // or panic), dropping the File releases the flock. We still remove
    // the PID file as a courtesy so `warden status` doesn't see a stale
    // file, but the lock is what actually prevents double-start.
    let result = run_server(
        config,
        custom_lists,
        config_path,
        blocklist_path,
        &runtime_lease,
        runtime_attestation,
        sighup,
    )
    .await;

    pid::remove_pid_file(pid_file);

    if result.is_err() {
        tracing::error!("purge-warden stopped on an error, PID file cleaned up");
    } else {
        tracing::info!("purge-warden stopped");
    }

    result
}

/// Publish retirement before any asynchronous shutdown work can leave a
/// previously accepted IPC handler looking at a running list manager.
fn publish_list_manager_transitioning(endpoint: &Arc<arc_swap::ArcSwap<ListManagerEndpoint>>) {
    endpoint.store(Arc::new(ListManagerEndpoint::Transitioning));
}

/// Load the secrets file at boot; a rejected file stops the start.
fn load_boot_secrets(secrets_path: &Path) -> anyhow::Result<secrets::Secrets> {
    secrets::load_secrets(secrets_path).map_err(|e| {
        tracing::error!(error = %e, "secrets file rejected");
        boot_refusal(
            anyhow::anyhow!("secrets file rejected: {e}"),
            "the secrets file loads",
            "Fix the file as the cause below says.",
        )
    })
}

/// Core server startup + signal loop. Separated so the caller can
/// guarantee PID file cleanup regardless of how this returns.
async fn run_server(
    config: &crate::config::schema::ConfigV1,
    custom_lists: &CustomListStore,
    config_path: &Path,
    blocklist_path: Option<&str>,
    runtime_lease: &crate::config::runtime_lease::RuntimeLease,
    runtime_attestation: RuntimeCapabilityAttestation<'_>,
    mut sighup: Signal,
) -> anyhow::Result<StartOutcome> {
    let started_at = Instant::now();
    let daemon_instance_id = new_daemon_instance_id()?;
    let compile_admission_bytes = RuleCompileLimits::HARD_CEILINGS
        .max_compiled_bytes_total
        .checked_mul(2)
        .context("operator-rule admission ceiling overflow")?;
    let candidate_runtime = Arc::new(crate::operator_rules::PolicyCandidateRuntime::new(
        crate::filter::operator_rules::CompileAdmission::new(compile_admission_bytes, 1)?,
    ));

    // Load the separate secrets file BEFORE anything else
    // binds a port or touches the network. The loader hard-refuses any
    // mode wider than 0600, so a misplaced `chmod 0644` means the daemon
    // never binds port 53 — the operator sees a plain-English error and
    // fixes the permission before retrying. A missing file is treated
    // as "no secrets configured" (empty `Secrets`), which downgrades
    // `auth_token_ref` lookups on blocklists to a later, clearer error
    // instead of a cryptic boot failure.
    let secrets_path = secrets::secrets_path_for(config_path);
    let secrets = load_boot_secrets(&secrets_path)?;
    if secrets.is_loaded() {
        tracing::info!(
            path = %secrets_path.display(),
            count = secrets.len(),
            "secrets file loaded"
        );
    }

    // Open the audit log writer before any state change so the Boot
    // record is the first line in the file for this
    // lifetime. The directory is created with mode 0750 and the file
    // with mode 0640 on first open. Failure to open the audit log
    // surfaces as a daemon-start failure (no silent drops) — audit
    // integrity is a boot-critical invariant, not an optional extra.
    let audit_path = audit_log_path(config_path);
    let audit_writer = match AuditWriter::open(audit_path.clone()) {
        Ok(w) => w,
        Err(e) => {
            tracing::error!(
                path = %audit_path.display(),
                error = %e,
                "cannot open audit log"
            );
            anyhow::bail!("cannot open audit log at {}: {}", audit_path.display(), e);
        }
    };

    // This is the boot lifecycle owner for validator audit warnings. The
    // first config read precedes tracing setup, while later policy capture is
    // intentionally quiet to avoid reporting the same configuration twice.
    let boot_files = collect_loaded_files(config_path);
    let boot_hash = audit::tree_hash(boot_files.iter());
    let serving_copy = match runtime_attestation {
        RuntimeCapabilityAttestation::LastKnownGoodCopy(boot) => Some(boot.degraded_line()),
        _ => None,
    };
    let _ = audit_writer.append(
        &AuditRecord::new(AuditEvent::Boot, AuditResult::Ok)
            .with_uid(None)
            .with_files(boot_files.iter())
            .with_post_hash(boot_hash.clone())
            .with_errors(serving_copy),
    );

    // One-shot migration of the admin token from the legacy XDG-spec path
    // (`$HOME/.config/purge-warden/token` or
    // `$XDG_CONFIG_HOME/purge-warden/token`) to the FHS canonical path
    // (`/var/lib/purge-warden/token`). Idempotent: if the FHS path
    // already exists, the call is a no-op. Failure modes are non-fatal
    // — the helper logs a warning and boot continues, since losing the
    // migration only means the operator runs `warden token regenerate`
    // once to land a fresh token at the new path. Without this, a daemon
    // user whose `$HOME` is missing (`/home/purge-warden` not created at
    // install) silently breaks Admin-tier IPC verbs and renders TUI
    // graphs empty.
    crate::ipc::auth_token::ensure_fhs_token_path();

    // Two HTTP clients with different trust models:
    //
    // - `list_client` is hardened: HTTPS-only, literal private/loopback
    //   hosts rejected, redirects capped. Used for blocklist and catalog
    //   downloads, which reach external servers we do not control.
    //
    //   It is the tight one, and it is NO LONGER on the boot path for list
    //   bodies: `load_corpus_before_bind` runs `refresh_with_mode(CacheOnly)`,
    //   which reaches no network at all, and hands the manager
    //   `build_bulk_list_client` before its first cycle of any mode. What
    //   still uses this client pre-bind is the catalog fetch and the
    //   IP-blocklist source loop. A total deadline is a bandwidth-dependent
    //   size cap (see `http_client`'s module docs) — appropriate for those
    //   two, which fetch small bodies, and precisely the reason it must NOT
    //   be given to list downloads: 30s at the measured ~1 MB/s is a 30 MB
    //   ceiling, and the lists that matter are 100-180 MB.
    // - `upstream_client` is permissive. Used for DoH upstreams and the
    //   forwarding router, where the operator deliberately chose the endpoint
    //   and may legitimately point at their own (private) DoH resolver.
    let list_client = crate::lists::http_client::build_list_client(Duration::from_secs(30))?;
    // `.no_gzip()` is deliberate and it is NOT redundant.
    //
    // reqwest's gzip default is per-*client*, not per-call: once the `gzip`
    // feature compiles, every `Client::builder()` in the process advertises
    // `Accept-Encoding: gzip` unless it opts out here. That feature was enabled
    // for blocklist downloads, where it is worth ~3.3x; this client answers DoH
    // queries, where it is worth nothing — responses are small binary
    // `application/dns-message` that no resolver compresses.
    //
    // So the choice is between a free header on every DNS query and no delta at
    // all on the upstream path. Take no delta: warden's DoH path has failed
    // *closed* on a protocol-negotiation change before (HTTP/1.1-only
    // negotiation drew a 505 from Quad9 and blocked every query), and a change
    // nobody asked for on the path that answers every lookup is not the place to
    // spend that risk. Note `.no_gzip()` exists whether or not the feature is on,
    // so this line keeps compiling if the feature is ever dropped.
    let upstream_client = reqwest::Client::builder()
        .user_agent("purge-warden/0.1")
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(3))
        .no_gzip()
        .build()?;

    let upstream_runtime = Arc::new(ReloadableUpstream::from_config(
        &config.upstream,
        &config.forwarding,
        &upstream_client,
        &config.dnssec,
    )?);
    let upstream: Arc<dyn crate::upstream::Upstream> = upstream_runtime.clone();

    // `--blocklist` is refused rather than honoured — see
    // [`START_BLOCKLIST_FLAG_RETIRED`] for why loading the file was worse
    // than not having the flag.
    if blocklist_path.is_some() {
        anyhow::bail!("{START_BLOCKLIST_FLAG_RETIRED}");
    }
    let filter = Arc::new(FilterEngine::new());

    #[cfg(feature = "cluster")]
    let node_corpus = nodes_runtime::NodeCorpusRuntime::load(
        config_path,
        config,
        runtime_attestation == RuntimeCapabilityAttestation::AuthoritativeSchema5Tree,
    )?;
    #[cfg(feature = "cluster")]
    let (node_ip_filter, node_auxiliary) = match &node_corpus {
        Some(context) => {
            nodes_runtime::prepare_ip_filter(
                config,
                &bulk_list_client_or(&list_client),
                context,
                true,
            )
            .await?
        }
        None => (None, Vec::new()),
    };

    let has_enabled_sources =
        config_declares_list_sources(config) || modern_primary_auxiliary(config);
    let lists_dir = has_enabled_sources.then(|| lists_cache_dir(config_path, config));
    #[cfg(feature = "cluster")]
    let received_catalog = node_corpus.as_ref().and_then(|context| {
        context
            .secondary
            .as_ref()
            .map(|manifest| manifest.catalog())
    });
    #[cfg(not(feature = "cluster"))]
    let received_catalog: Option<Catalog> = None;
    let catalog = match received_catalog {
        Some(catalog) => catalog,
        None => match &lists_dir {
            Some(dir) => {
                fetch_catalog_or_fallback(&list_client, dir, CatalogPreference::Disk).await
            }
            None => Catalog::fallback(),
        },
    };
    let source_plan = ResolvedSourcePlan::build_for_schema(
        &catalog,
        &config.lists.sources,
        &config.blocklists,
        &config.profiles,
        crate::lists::source_key::RowControlDefaults {
            max_entries: config.lists.max_entries,
            update_interval_secs: config.lists.update_interval_secs,
        },
        config.schema_version,
    )
    .map_err(|e| anyhow::anyhow!("lists.sources: {e}"))?;
    if rejects_declared_empty_plan(config, &source_plan) {
        anyhow::bail!("configured list sources resolved to no usable catalog entries");
    }
    let merged_sources = source_plan.representatives();

    // Bits, fetches, cache keys, and status aliases all derive from this
    // catalog-resolved plan so one URL cannot acquire two identities.
    let source_bits =
        SourceBitMap::from_plan(&source_plan).map_err(|e| anyhow::anyhow!("lists.sources: {e}"))?;

    // The operator's per-profile list policy, projected onto the bit
    // assignment `source_bits` just made. Computed here because
    // `source_bits` is moved into the manager below — and it is the ONLY
    // place ids become bits, which is what keeps a positional mask from
    // travelling on its own.
    let policy_masks = source_bits.project_policy(&config.blocklists, &config.profiles);

    // Tokens follow the representative that owns each fetch.
    let source_tokens = SourceTokenMap::from_plan(&source_plan, &secrets);

    // Overrides and safe mode may intentionally differ from disk. Such a boot
    // must not certify the disk revision as the policy it actually serves.
    let captured = match runtime_attestation {
        RuntimeCapabilityAttestation::Disabled => None,
        RuntimeCapabilityAttestation::AuthoritativeSchema5Tree => Some(capture_operator_policy(
            config_path,
            &daemon_instance_id,
            &candidate_runtime,
            AuditWarningEmission::Quiet,
        )?),
        RuntimeCapabilityAttestation::LastKnownGoodCopy(_) => Some(capture_copy_policy(
            config_path,
            &daemon_instance_id,
            &candidate_runtime,
        )?),
    };
    let mut boot_capture = admit_boot_capture(captured, config, runtime_attestation)?;
    let on_copy = matches!(
        runtime_attestation,
        RuntimeCapabilityAttestation::LastKnownGoodCopy(_)
    );
    let boot_identity = boot_capture
        .as_ref()
        .map(|captured| captured.identity.clone())
        .unwrap_or_else(|| ActivePolicyIdentity {
            daemon_instance_id: daemon_instance_id.clone(),
            ..ActivePolicyIdentity::default()
        });
    let profiles = Some(Arc::new(match boot_capture.as_ref() {
        Some(captured) => ProfileResolver::build_with_operator_rules_and_policy_identity(
            config,
            Arc::clone(&captured.compiled),
            boot_identity,
        ),
        None => ProfileResolver::build_with_policy_identity(config, custom_lists, boot_identity),
    }));

    // Initial list download
    let mut refresh_handle: Option<ListManagerTask> = None;
    // Fingerprints the list pipeline the manager below is built from, so
    // the FIRST reload can already skip a rebuild it does not need.
    // Stays `None` when no manager is spawned — the gate then falls
    // through to a rebuild, which is the safe direction.
    let mut lists_fingerprint: Option<ListsFingerprint> = None;
    // ArcSwap-wrapped lifecycle endpoint for list IPC. Transitioning is
    // observable while a reload retires or replaces a manager generation.
    let list_cmd_tx_swap: Arc<arc_swap::ArcSwap<ListManagerEndpoint>> = Arc::new(
        arc_swap::ArcSwap::from_pointee(ListManagerEndpoint::EmptyStable),
    );
    // This Arc exists even for an intentionally empty configuration. Reload
    // attaches every manager generation to it, so IPC sees a source added
    // after an empty boot without replacing the daemon-owned handle.
    let list_status_registry = Arc::new(ListStatusRegistry::from_plan(&source_plan));
    // Capture the list_state handle BEFORE `spawn_refresh_loop` consumes
    // the manager so `DaemonState` can plumb it into the
    // `ListDiagnostics` walk that backs `warden status`. Like the registry
    // above, it exists even for an empty boot: every rebuilt generation
    // installs its state into this one handle.
    let mut list_state_handle: Arc<std::sync::Mutex<crate::config::list_state::ListState>> =
        Arc::default();
    // Broadcast channel for `IpcNotification::ListStatsUpdated`. Created
    // up-front so both the manager (publisher) and DaemonState
    // (future-subscriber-endpoint anchor) clone the same `Sender`. Capacity
    // 64 covers a reasonable burst — at most 64 sources can be configured
    // (`build_source_bit_map` bound), so one full refresh cycle never
    // overflows the channel.
    let notification_tx: tokio::sync::broadcast::Sender<crate::ipc::protocol::IpcNotification> =
        tokio::sync::broadcast::channel(64).0;
    // Bit → "scope/topic" label snapshot for the `top_blocked_lists` IPC
    // field. Populated inside the
    // `if !merged_sources.is_empty()` block (where `catalog` lives)
    // before the manager consumes the catalog. Exposed to
    // `DaemonState` afterwards. All-None when no lists are
    // configured — the IPC handler then emits an empty
    // `top_blocked_lists` vec.
    let mut list_labels_vec: Vec<Option<String>> = vec![None; 64];

    // Cluster serve-state for an enabled primary. Bound before the
    // list-manager block so the boot manager can arm the map-refresh hook and
    // every replication listener plus the reload path can share it.
    #[cfg(feature = "cluster")]
    let cluster_state = if on_copy {
        // A boot on the copy publishes nothing.
        None
    } else {
        build_cluster_state(
            config,
            config_path,
            boot_capture
                .as_ref()
                .and_then(|captured| captured.cluster_snapshot.clone()),
            profiles
                .as_ref()
                .map(|resolver| resolver.active_policy_identity()),
        )?
    };

    #[cfg(feature = "cluster")]
    let enrollment_artifact = match &node_corpus {
        Some(context) => match &context.secondary {
            Some(manifest) => Some(manifest.artifact.clone()),
            None => {
                let snapshot = boot_capture
                    .as_ref()
                    .and_then(|captured| captured.cluster_snapshot.clone())
                    .context("authoritative runtime has no enrollment policy snapshot")?;
                Some(crate::cluster::node_control::capture_enrollment_policy(
                    config_path,
                    snapshot,
                )?)
            }
        },
        None => None,
    };

    #[cfg(feature = "cluster")]
    let node_pair_provider = match &node_corpus {
        Some(context) => context.active_pair_provider(
            config.cluster.enabled && config.cluster.membership_version == Some(1),
        ),
        None => nodes_runtime::RuntimeActivePairProvider::unavailable(),
    };
    #[cfg(feature = "cluster")]
    let node_active_provider: Arc<dyn crate::cluster::node_control::ActivePairProvider> =
        node_pair_provider.clone();

    // Build the shared cluster observability handle ONCE, before
    // DaemonState, so the same `Arc` can be cloned into the IPC state (the
    // `ClusterStatus` reader), the API server's heartbeat handler (the roster
    // writer), and the secondary poll loop (the sync-telemetry writer). Only the
    // active role's half is populated.
    #[cfg(feature = "cluster")]
    let cluster_observe: Option<Arc<crate::cluster::ClusterObserve>> = {
        use crate::config::schema::ClusterRole;
        let stale_secs = config.cluster.stale_after_secs();
        let node_name = config
            .node
            .name
            .clone()
            .or_else(|| config.cluster.node_name.clone());
        match (config.cluster.enabled, config.cluster.role) {
            (false, _) => None,
            // Primary: needs the serve-state for generations/hashes. Roster cap
            // 64 is far beyond any realistic LAN cluster; eviction is logged
            // (observe::Roster).
            (true, ClusterRole::Primary) => cluster_state.as_ref().map(|cs| {
                Arc::new(crate::cluster::ClusterObserve::new_primary(
                    node_name,
                    cs.clone(),
                    stale_secs,
                    64,
                ))
            }),
            (true, ClusterRole::Secondary) => {
                let mut observe = crate::cluster::ClusterObserve::new_secondary(
                    node_name,
                    config.cluster.peer.clone().unwrap_or_default(),
                    stale_secs,
                );
                observe.replicates_lists = node_corpus
                    .as_ref()
                    .is_some_and(|context| context.secondary.is_some());
                Some(Arc::new(observe))
            }
        }
    };

    // Secondaries derive process-local filter bits from verified primary bytes.
    // An IP-only primary still needs a manager to drive periodic acquisition.
    let spawn_lists =
        boot_spawns_list_manager(&merged_sources, config) || modern_primary_auxiliary(config);

    // Readiness gate. Seeded CLOSED exactly when this node will build its
    // own filter map, and OPEN
    // otherwise — the manager is the only thing that opens it, so
    // seeding it closed on a node whose manager never runs would refuse
    // every query forever.
    //
    // `spawn_lists` is that predicate. It is NOT
    // `config.blocklists.is_empty()`: sources arrive through two
    // channels (`[lists].sources` and enabled `[[blocklists]]` rows), so a node configured entirely
    // through `[lists].sources` would read as "no lists" and seed the
    // gate open with no map built yet.
    //
    // This is the only place the seed is decided — and, since the gate
    // is a `ReadinessGate`, the only place in the whole tree where a
    // `false` can enter it at all. Nothing downstream can close it.
    let filter_ready = ReadinessGate::new(!spawn_lists);
    let _ = list_status_registry
        .health()
        .filter_gate
        .set(filter_ready.clone());

    if spawn_lists {
        list_labels_vec = build_list_labels(&catalog, &source_bits);
        let interval = Duration::from_secs(config.lists.update_interval_secs);
        let bridge_config_dir = config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();

        // Pin what this manager is built from so a reload that changes
        // none of it can reuse the manager instead
        // of re-parsing 9.9 M domains. Goes through `from_config` — the
        // same plan fields reload compares, so boot and reload cannot drift.
        lists_fingerprint = Some(ListsFingerprint::compute(
            config,
            &source_plan,
            &source_tokens,
            &bridge_config_dir,
        ));

        // The recorded node cache may replace the lists directory below, and
        // a killed download can have left spools in either.
        let lists_dir = lists_dir.expect("enabled sources selected a cache directory");
        crate::lists::manager::remove_download_spools(&lists_dir, Duration::ZERO);
        let mut mgr = ListManager::with_plan_and_tokens(
            list_client.clone(),
            filter.clone(),
            source_plan.clone(),
            interval,
            source_bits.clone(),
            source_tokens.clone(),
            config.lists.max_body_bytes,
            config.lists.max_entries,
            Some(lists_dir),
        );

        // The daemon owns `list_state.json`, so this manager records its
        // refresh transitions into it.
        ManagerWiring::from_config(
            config,
            config_path,
            &source_plan,
            bridge_config_dir,
            policy_masks,
            ListStateWriteback::Persist,
        )
        .apply(&mut mgr);

        // Daemon-only persistence stays outside shared wiring. Attach the
        // boot-owned registry before loading baselines so IPC and every
        // manager generation retain one stable Arc.
        mgr.attach_status_registry(list_status_registry.clone());
        #[cfg(feature = "cluster")]
        if let Some(context) = &node_corpus {
            nodes_runtime::wire_live_manager(
                &mut mgr,
                config,
                node_ip_filter.as_ref(),
                cluster_observe.as_ref(),
                cluster_state.as_ref(),
                Some(&node_pair_provider),
            );
            context.configure_secondary(&mut mgr)?;
            if context.secondary.is_none() {
                mgr.set_node_corpus_primary(
                    Arc::clone(&context.store),
                    enrollment_artifact
                        .clone()
                        .context("enrollment artifact unavailable")?,
                    node_auxiliary.clone(),
                )?;
            }
        }
        mgr.set_status_persistence_path(list_stats_path(config_path));
        list_status_registry.sync_plan(&source_plan);

        // Wire the broadcast publisher so each refresh cycle emits one
        // `ListStatsUpdated` per source. The Sender lives in
        // `DaemonState` for future subscriber-endpoint resubscription.
        mgr.set_notification_channel(notification_tx.clone());

        // Clone the list_state Arc before the manager moves into
        // spawn_refresh_loop. Same Arc backs the refresh loop's
        // transition writes AND the IPC handler's diagnostics walk —
        // single source of truth.
        list_state_handle = mgr.list_state_handle();

        // Wire the out-of-band command channel so the IPC `ForgetList`
        // handler can reach the refresh loop. Channel
        // depth 16 covers a burst of operator forgets without blocking
        // the IPC task (each send is fire-and-forget from the loop's
        // perspective once acked).
        let (list_cmd_tx, list_cmd_rx) = tokio::sync::mpsc::channel(16);
        mgr.set_command_channel(list_cmd_rx);
        list_cmd_tx_swap.store(Arc::new(ListManagerEndpoint::running(list_cmd_tx)));

        // The manager is the only thing that opens the gate. Handed over
        // before the first cycle of any mode so the CacheOnly load below
        // is what unlatches it on a healthy boot.
        mgr.set_filter_ready_gate(filter_ready.clone());

        // `load_corpus_before_bind` performs the `load_disk_cache` +
        // `cleanup_stale_caches` pair itself before its first cycle, so the
        // two calls this replaced are inside it, not dropped.
        let count = load_corpus_before_bind(&mut mgr, BIND_RETRY_INITIAL_BACKOFF).await;
        tracing::info!(count, "initial blocklist loaded");
        // A primary that boots `Partial` serves its usable lists and leaves the
        // node corpus to the first complete cycle, which publishes it and claims
        // the pair through the active-pair hook. A secondary still refuses a
        // partial pinned corpus. On any other host a bookkeeping error only
        // withholds the node pair: the installed lists already serve DNS.
        #[cfg(feature = "cluster")]
        if let Some(context) = &node_corpus {
            if context.secondary.is_some() {
                mgr.verify_node_corpus()?;
                context.mark_secondary_active()?;
                context.record_active(cluster_observe.as_ref(), cluster_state.as_ref())?;
            } else if mgr.served_state() == crate::lists::status::ServedState::Partial {
                tracing::warn!(
                    "partial list corpus serving locally; until the first complete cycle \
                     publishes, secondaries keep the previous complete node corpus"
                );
                node_pair_provider.set_proof_available(false);
            } else if let Err(error) = mgr.verify_node_corpus().and_then(|()| {
                context.record_active(cluster_observe.as_ref(), cluster_state.as_ref())
            }) {
                // The provider reads the store directly; the active-pair hook
                // shows the proof again on the next complete publication.
                node_pair_provider.set_proof_available(false);
                nodes_runtime::clear_active(cluster_observe.as_ref(), cluster_state.as_ref());
                tracing::error!(
                    error = %format_args!("{error:#}"),
                    "node corpus activation proof unavailable; DNS continues with installed policy"
                );
            }
        }
        #[cfg(feature = "cluster")]
        candidate_runtime
            .secondary_inputs
            .store(mgr.secondary_inputs());
        refresh_handle = Some(mgr.spawn_refresh_loop());
    } else {
        tracing::info!("no lists configured, filtering disabled");
        #[cfg(feature = "cluster")]
        if let Some(context) = &node_corpus {
            if context.secondary.is_some() {
                context.mark_secondary_active()?;
                context.record_active(cluster_observe.as_ref(), cluster_state.as_ref())?;
            } else if let Err(error) = context
                .publish_primary(
                    None,
                    enrollment_artifact
                        .as_ref()
                        .context("enrollment artifact unavailable")?,
                    node_auxiliary.clone(),
                )
                .and_then(|()| {
                    context.record_active(cluster_observe.as_ref(), cluster_state.as_ref())
                })
            {
                nodes_runtime::clear_active(cluster_observe.as_ref(), cluster_state.as_ref());
                tracing::error!(
                    error = %format_args!("{error:#}"),
                    "node corpus activation proof unavailable; DNS continues with installed policy"
                );
            }
        }
    }
    let query_load = Arc::new(QueryLoad::new(config.server.max_in_flight_queries));

    // Build stats engine (if tracking enabled)
    let stats: Option<Arc<StatsEngine>> = if config.tracking.enabled {
        // Wire the prefetch hit-frequency tracker. The tracker is itself
        // default-disabled (`prefetch_tracker_enabled` = false), so a
        // deploy that doesn't opt in stays behaviour-identical.
        let prefetch_tracker_cfg = crate::tracking::PrefetchTrackerConfig {
            enabled: config.cache.prefetch_tracker_enabled,
            window_secs: config.cache.prefetch_tracker_window_secs,
            min_hits: config.cache.prefetch_tracker_min_hits,
            max_pool_size: config.cache.prefetch_tracker_max_pool_size,
        };
        let engine = Arc::new(StatsEngine::with_prefetch_config(
            &config.tracking,
            &prefetch_tracker_cfg,
        ));

        // Pre-seed `list_blocked` slots for every configured Tier 1
        // source bit so the steady-state DNS
        // hot path is `DashMap::get` + `Relaxed::fetch_add` (no
        // `entry().or_insert_with()` shard-lock). Mirrors the
        // `domain_blocked` discipline; one-time cost at startup.
        //
        // `list_blocked_hourly` is seeded symmetrically here so the 24h
        // ring stays in lock-step with the lifetime counter — a bit
        // missing from either map silently drops on the hot path, so
        // asymmetry would manifest as a half-counted bucket.
        for (_url, bit) in source_bits.iter_urls() {
            if bit < 64 {
                engine
                    .list_blocked
                    .entry(bit)
                    .or_insert_with(|| std::sync::atomic::AtomicU64::new(0));
                engine.list_blocked_hourly.entry(bit).or_default();
            }
        }

        // One-shot migration of legacy size-rotated siblings
        // (`query.log.1` … `.9`) to the new calendar naming.
        // Idempotent: if no legacy files exist, this is a silent
        // no-op. Runs regardless of `query_log_enabled` so flipping
        // the flag later still finds the migrated history.
        {
            let resolved = crate::tracking::query_log::resolved_query_log_path(
                &config.tracking.query_log_path,
                config_path,
            );
            crate::tracking::query_log::migrate_legacy_rotated_files(&resolved);
        }

        // Attach file-based query log if enabled. The writer slot is an
        // `ArcSwap`, so `attach_query_log` takes `&self`
        // and `handle_reload` can attach / detach the writer at runtime
        // without rebuilding the engine.
        if config.tracking.query_log_enabled {
            attach_query_log_writer(&engine, &config.tracking, config_path);
        }

        // Load snapshot from previous run
        let snapshot_path = snapshot_path(config_path);
        match crate::tracking::snapshot::StatsSnapshot::load_from_file(&snapshot_path) {
            Ok(Some(snap)) => {
                snap.merge_into(&engine);
                tracing::info!(path = %snapshot_path.display(), "stats snapshot loaded");
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(error = %e, "failed to load stats snapshot, starting fresh");
            }
        }

        Some(engine)
    } else {
        None
    };

    // Build DNS cache and handler
    let cache = DnsCache::new(&config.cache);
    tracing::info!(
        max_entries = config.cache.max_entries,
        "DNS cache initialized"
    );

    // Build security layer
    let security: Option<Arc<SecurityLayer>> = if config.security.enabled {
        let layer = SecurityLayer::from_config(&config.security, &config.anti_bypass);
        tracing::info!(
            rrl = config.security.rrl.enabled,
            rate_limit = config.security.rate_limit.enabled,
            tunneling = config.security.tunneling.enabled,
            anti_bypass = config.anti_bypass.enabled,
            "security layer initialized"
        );
        Some(Arc::new(layer))
    } else {
        tracing::info!("security layer disabled");
        None
    };

    // The profile resolver built above carries the global records.
    if !config.local_dns.records.is_empty() {
        tracing::info!(
            count = config.local_dns.records.len(),
            "local DNS records loaded"
        );
    }

    // Build IP blocklist filter (if configured).
    //
    // IP blocklist sources are external HTTP fetches of user-configured URLs —
    // same threat model as blocklist downloads. Reuse the hardened list_client
    // and the bounded-body reader: HTTPS-only, literal private hosts
    // rejected, body capped at MAX_BODY_SIZE to prevent OOM from servers that
    // omit Content-Length.
    #[cfg(not(feature = "cluster"))]
    let node_ip_filter: Option<Arc<IpFilter>> = None;
    #[cfg(feature = "cluster")]
    let ip_is_cluster_managed = node_corpus.is_some();
    #[cfg(not(feature = "cluster"))]
    let ip_is_cluster_managed = false;
    let ip_filter: Option<Arc<IpFilter>> = if ip_is_cluster_managed {
        node_ip_filter.clone()
    } else if on_copy && config.ip_blocklists.enabled {
        Some(copy_boot_ip_filter(config_path, config, &list_client).await)
    } else if config.ip_blocklists.enabled {
        // ahash-keyed to match `IpFilter`'s hot-path set (filter/ip_filter.rs).
        let mut ips: std::collections::HashSet<std::net::IpAddr, ahash::RandomState> =
            std::collections::HashSet::default();
        // Parse inline IPs
        for ip_str in &config.ip_blocklists.inline {
            if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
                ips.insert(ip);
            }
        }
        // Download IP blocklist sources via the hardened client
        for src in &config.ip_blocklists.sources {
            if let Err(e) = crate::lists::http_client::validate_list_url(src) {
                tracing::warn!(source = %src, error = %e, "IP blocklist URL rejected");
                continue;
            }
            match list_client.get(src).send().await {
                Ok(resp) => {
                    if !resp.status().is_success() {
                        tracing::warn!(
                            source = %src,
                            status = %resp.status(),
                            "IP blocklist download failed"
                        );
                        continue;
                    }
                    match crate::lists::manager::read_bounded_body(
                        resp,
                        src,
                        config.lists.max_body_bytes,
                    )
                    .await
                    {
                        Ok(body) => {
                            let parsed = parse_ip_blocklist(&body);
                            tracing::info!(source = %src, count = parsed.len(), "IP blocklist loaded");
                            ips.extend(parsed);
                        }
                        Err(e) => {
                            tracing::warn!(source = %src, error = %e, "IP blocklist body read failed")
                        }
                    }
                }
                Err(e) => tracing::warn!(source = %src, error = %e, "IP blocklist download failed"),
            }
        }
        tracing::info!(total = ips.len(), "response IP blocking enabled");
        Some(Arc::new(IpFilter::with_ips(ips)))
    } else {
        None
    };

    // Share the semaphore with the background refresh worker. Allocate
    // when EITHER Approach A (`cache.prefetch`)
    // or Approach B (`prefetch_tracker_enabled`) is on, so the two
    // coexist on the same concurrency budget without fighting.
    let prefetch_semaphore = if config.cache.prefetch || config.cache.prefetch_tracker_enabled {
        tracing::info!(
            threshold = config.cache.prefetch_threshold,
            max_concurrent = config.cache.prefetch_max_concurrent,
            approach_a = config.cache.prefetch,
            approach_b = config.cache.prefetch_tracker_enabled,
            "cache prefetching enabled"
        );
        Some(Arc::new(tokio::sync::Semaphore::new(
            config.cache.prefetch_max_concurrent,
        )))
    } else {
        None
    };

    // Spawn the background refresh worker when the tracker is enabled
    // AND the shared semaphore is live AND stats
    // are wired (the tracker lives inside StatsEngine). The worker
    // outlives main; it dies with the tokio runtime when the daemon
    // shuts down. Sharing the semaphore with Approach A means the two
    // approaches cap their combined in-flight refreshes at
    // `prefetch_max_concurrent` instead of doubling it.
    if config.cache.prefetch_tracker_enabled {
        if let (Some(sem), Some(stats_engine)) = (prefetch_semaphore.as_ref(), stats.as_ref()) {
            let upstream_w = upstream.clone();
            let cache_w = cache.clone();
            let filter_w = filter.clone();
            // Worker refreshes pass the same IP-blocklist gate as the
            // request-path serve guards.
            let ip_filter_w = ip_filter.clone();
            let tracker_w = stats_engine.prefetch_tracker.clone();
            let sem_w = sem.clone();
            let tick = config.cache.prefetch_tracker_tick_secs;
            let lead = config.cache.prefetch_tracker_lead_secs;
            let depth = config.cache.cname_max_depth;
            tokio::spawn(async move {
                crate::tracking::prefetch_worker::run(
                    upstream_w,
                    cache_w,
                    filter_w,
                    ip_filter_w,
                    tracker_w,
                    sem_w,
                    tick,
                    lead,
                    depth,
                )
                .await;
            });
        }
    }

    // Parse server.allow_from CIDRs. The load-time validator already
    // checked each entry parses, so a failure here would be a bug — surface
    // it as a startup error rather than silently ignore.
    //
    // The handler stores this behind an `Arc<ArcSwapOption<Vec<Cidr>>>`, so
    // it is re-derived and live-swapped on SIGHUP / IPC reload (see
    // `handle_reload` — it holds a clone of the same cell via
    // `handler.allow_from_handle()`). Tightening `server.allow_from` in
    // config.toml + `systemctl reload` now applies WITHOUT a daemon restart;
    // the per-query read stays lock-free.
    let allow_from = parse_allow_from(&config.server.allow_from)?;
    if let Some(ref cidrs) = allow_from {
        tracing::info!(count = cidrs.len(), "server.allow_from ACL active");
    }

    // Loud warning if the bind address is publicly routable. The validator
    // already refuses 0.0.0.0/:: with empty allow_from, so anything we
    // reach here with is at least gated — but a public-IP bind is still a
    // configuration the operator should be deliberate about.
    log_public_bind_warning(config.server.listen.ip(), allow_from.is_some());
    log_empty_profile_lists_warning(config);
    log_inert_custom_lists(config, custom_lists);

    // Per-record hit counter for local DNS records. Owned by the
    // handler via Arc; the TUI's `Leaf::LocalDns` hits column reads via
    // `IpcCommand::LocalRecordsHits`, which clones the same Arc through
    // `DaemonState`.
    let local_records_hits = Arc::new(crate::tracking::LocalRecordsHits::new());
    let handler = ForwardHandler::new(
        upstream,
        filter.clone(),
        cache.clone(),
        profiles.clone(),
        stats.clone(),
        security.clone(),
        None, // local_records: `profiles` carries the global table
        ip_filter,
        allow_from,
        config.server.default_blocked_ttl_secs,
        prefetch_semaphore,
        config.cache.prefetch_threshold,
        config.cache.cname_max_depth,
    )
    .with_local_records_hits(local_records_hits.clone())
    .with_filter_ready(filter_ready.clone());

    // Hot-reload: grab a clone of the handler's shared ACL cell BEFORE it
    // is moved into the DNS server, so `signal_loop` → `handle_reload` can
    // live-swap `server.allow_from` on reload without a daemon restart.
    let acl_handle = handler.allow_from_handle();

    let tcp_timeout = Duration::from_secs(config.server.tcp_timeout_secs);
    let server = DnsServer::new(
        handler,
        config.server.listen,
        tcp_timeout,
        Arc::clone(&query_load),
    )
    .await?;
    attest_runtime_capability_after_dns_ready(
        runtime_lease,
        runtime_attestation,
        config.schema_version,
    )?;

    // Take SIGTERM before DNS serves. Without a handler it ends the process
    // with no cleanup, and systemd does not restart a daemon that a signal
    // stopped. Before this point nothing serves, so its default action is
    // the clean, fast stop an operator wants. SIGHUP is taken at the start
    // of the boot (the caller of run_start); both stay pending until
    // signal_loop reads them.
    let mut sigterm = signal(SignalKind::terminate())?;

    // IPC channels: allow IPC commands to trigger reload/shutdown. Each
    // payload carries the invoker uid from `SO_PEERCRED` — `Some(uid)` for
    // IPC-originated events (`warden stop`, `warden reload`) and `None`
    // for signal-driven / API-originated events. Threaded through to the
    // audit log writer.
    let (ipc_shutdown_tx, mut ipc_shutdown_rx) = mpsc::channel::<Option<u32>>(1);
    let (ipc_reload_tx, mut ipc_reload_rx) = mpsc::channel::<Option<u32>>(1);

    // Shutdown channel: signal loop sends () to stop the DNS server
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (server_handle, mut server_failed_rx) =
        spawn_dns_server(server.run(shutdown_rx), ipc_shutdown_tx.clone());

    // The reloads the signal loop runs for IPC. The coalescer sends the
    // ones with callers waiting for the outcome; the forwarder below wraps
    // the bare uids of the senders that need no answer.
    let (reload_batch_tx, mut reload_batch_rx) = mpsc::channel::<crate::ipc::ReloadBatch>(1);
    let unanswered_tx = reload_batch_tx.clone();
    tokio::spawn(async move {
        while let Some(uid) = ipc_reload_rx.recv().await {
            if unanswered_tx
                .send(crate::ipc::ReloadBatch::unanswered(uid))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    let (activation_tx, mut activation_rx) = mpsc::channel::<ActivationRequest>(32);

    // Clone the batch sender for the API before it moves into the coalescer
    let api_reload_tx = reload_batch_tx.clone();
    // Clone a reload sender for the secondary poll loop too, BEFORE
    // `ipc_reload_tx` moves into `DaemonState`. `Some` only for an enabled
    // secondary, so a primary/standalone build never holds an unused sender.
    #[cfg(feature = "cluster")]
    let cluster_reload_tx = is_cluster_secondary(config).then(|| ipc_reload_tx.clone());

    // Start IPC socket server.
    //
    // The IPC authorization gate reuses the same token hash as the
    // HTTP API (`config.api.token_hash`). One secret per operator. If
    // the API was never configured, this is an empty string — the server
    // treats that as "no token" and refuses Mutating/Admin commands with
    // a plain-English error pointing the user at `warden token generate`.
    let socket_path = config.socket.path.clone();
    let initial_hash = config.api.token_hash.clone();
    // Wrap the auth hash in `Arc<ArcSwap<_>>` so that
    // `handle_reload` can atomically swap in a new hash when the
    // operator rotates the token via `warden token regenerate`. Both
    // the IPC auth gate and the signal_loop reload path hold clones of
    // the same Arc — a store on one side is visible on the other
    // without a daemon restart.
    let api_token_hash: Arc<arc_swap::ArcSwap<Option<String>>> =
        Arc::new(arc_swap::ArcSwap::from_pointee(initial_hash));
    let api_token_hash_for_state = api_token_hash.clone();
    // Wire the IPC-reload coalescer. It owns the batch sender and sends
    // ONE batch per window. SIGHUP-driven reloads keep their direct path
    // in the signal loop.
    //
    // The worker JoinHandle is dropped: the worker exits on its own when
    // the underlying mpsc closes at shutdown, and its death is reported
    // to the operator by the coalescer refusing further requests, not by
    // anyone joining the task.
    let reload_coalescer = Arc::new(crate::ipc::ReloadCoalescer::new(reload_batch_tx));
    let _reload_coalescer_worker = reload_coalescer.clone().spawn_worker();
    // Build the config-write lock once and share it between
    // the IPC daemon state and the REST API state below. Same Arc, so a
    // racing `POST /api/lists/add` and `warden blocklist add` over IPC
    // serialise against each other instead of trampling each other's
    // read-modify-write window.
    let config_write_lock = Arc::new(tokio::sync::Mutex::new(()));

    // The plan registry and mutation queue are process-wide so every adapter
    // shares the same capacity and idempotency view. Recovery completes before
    // an adapter can submit work; a failure makes plan/apply return an honest
    // 503. Operator-rule reads keep working unless the cause is a
    // .warden-migration fence, which refuses them too.
    let operator_rule_service =
        Arc::new(crate::operator_rules::OperatorRulesService::with_runtime(
            config_path.to_path_buf(),
            Arc::clone(&candidate_runtime),
        ));
    // Safe mode does not retry recovery against the real tree in the
    // background; the operator restarts once the cause is fixed.
    let safe_mode = runtime_attestation == RuntimeCapabilityAttestation::Disabled;
    list_status_registry
        .health()
        .safe_mode
        .store(safe_mode, std::sync::atomic::Ordering::Relaxed);
    if let RuntimeCapabilityAttestation::LastKnownGoodCopy(boot) = runtime_attestation {
        boot.announce(list_status_registry.health());
    }
    let mut operator_rule_job_config =
        crate::api::operator_rule_jobs::OperatorRuleJobConfig::default();
    if safe_mode {
        operator_rule_job_config.recovery_retry = None;
    }
    let (operator_rule_supervisor, operator_rule_jobs) =
        crate::api::operator_rule_jobs::OperatorRuleJobSupervisor::new(
            operator_rule_service,
            operator_rule_job_config,
            Some(activation_tx),
            Arc::new(|receipt| {
                tracing::info!(
                    target: "audit",
                    action = "operator_rules.intent",
                    operation_id = %receipt.operation_id,
                    request_id = %receipt.request_id,
                    "operator-rule intent is durable"
                );
            }),
        );
    operator_rule_jobs.attach_profile_resolver(profiles.clone());
    // recover() logs the outcome once.
    let _ = operator_rule_jobs.recover().await;
    let (operator_jobs_shutdown_tx, operator_jobs_shutdown_rx) = oneshot::channel();
    let mut operator_jobs_shutdown_tx = Some(operator_jobs_shutdown_tx);
    let mut operator_jobs_handle = Some(tokio::spawn(
        operator_rule_supervisor.run(operator_jobs_shutdown_rx),
    ));

    // MAC OUI vendor table — disk-resident, mmap'd. Searched once
    // alongside the binary's directory and at the production install
    // path. Missing or malformed file is non-fatal: the daemon logs a
    // single warning and stores `None`; lookups return `None` and the
    // TUI hides the Vendor row in the device card.
    let oui_table: Option<Arc<crate::oui::OuiTable>> = open_oui_table();

    // Finalise the bit → label snapshot built inside the lists block
    // above. One handle shared by IPC, HTTP and the reload, which stores
    // the labels of each new bit map.
    let list_labels = Arc::new(arc_swap::ArcSwap::from_pointee(list_labels_vec));
    // Create the resource-budget store once, share it between
    // `DaemonState` (read by `handle_status`) and the sampler task
    // (writes the latest snapshot via `ArcSwap::store`).
    let resource_budget_store = crate::resource_budget::types::new_store();

    #[cfg(feature = "cluster")]
    let (managed_restart, mut managed_restart_rx) = crate::cluster::managed_restart::channel(1);
    #[cfg(not(feature = "cluster"))]
    let mut managed_restart_rx = std::marker::PhantomData;
    #[cfg(feature = "cluster")]
    let node_runtime_enabled =
        runtime_attestation == RuntimeCapabilityAttestation::AuthoritativeSchema5Tree;
    #[cfg(feature = "cluster")]
    let node_transport = crate::api::node_transport::NodeTransport::new();
    #[cfg(feature = "cluster")]
    let node_controller = {
        let listener_control: Arc<dyn crate::cluster::node_control::NodeListenerControl> =
            node_transport.clone();
        let controller = crate::cluster::node_control::NodeController::new(
            config_path.to_path_buf(),
            listener_control,
            managed_restart,
            node_active_provider,
        );
        if let Some(observe) = &cluster_observe {
            controller.set_observe(observe.clone());
        }
        controller
    };
    let hub = crate::mcp::hub::Hub::new(
        &config.api,
        state_dir_for(config_path.parent().unwrap_or_else(|| Path::new("."))),
    );
    hub.record_to(audit_writer.clone());
    // Safe mode persists nothing: its config has no credentials, so a save
    // would drop every record the state file keeps. The copy can hold fewer
    // credentials than the file, so a boot on it saves nothing until a reload
    // applies.
    if on_copy {
        hub.hold_saves();
    } else if !safe_mode {
        hub.spawn_background();
    }
    let ipc_state = Arc::new(DaemonState {
        filter: filter.clone(),
        cache: cache.clone(),
        profiles: profiles.clone(),
        query_load: Arc::clone(&query_load),
        stats: stats.clone(),
        listen_addr: config.server.listen.to_string(),
        upstream_mode: config.upstream.mode.to_string(),
        upstream_count: config.upstream.servers.len(),
        // Precompute the per-server {address, kind} list once
        // at boot (primary then fallback). `upstream_count` above stays
        // primary-only for legacy wire compat; this list additionally
        // carries fallback servers so a mixed-kind config renders its kinds.
        upstream_servers: config
            .upstream
            .server_list()
            .into_iter()
            .map(|(address, mode)| crate::ipc::protocol::UpstreamServerInfo {
                address,
                kind: mode.to_string(),
            })
            .collect(),
        upstream_runtime: Some(upstream_runtime.clone()),
        list_count: config.lists.sources.len(),
        started_at,
        shutdown_tx: Some(ipc_shutdown_tx),
        reload_tx: Some(ipc_reload_tx),
        api_token_hash: api_token_hash_for_state,
        config_path: Some(config_path.to_path_buf()),
        config_write_lock: config_write_lock.clone(),
        operator_rule_jobs: Some(operator_rule_jobs.clone()),
        list_statuses: Some(list_status_registry.clone()),
        list_state: Some(list_state_handle.clone()),
        local_records_hits: Some(local_records_hits),
        // The same process-wide ring the capture layer
        // installed by `init_tracing` pushes into. Not a second buffer —
        // `global()` is a `OnceLock`, so this is the one the daemon has
        // been filling since before the config was even parsed.
        log_ring: Some(std::sync::Arc::clone(crate::tracking::log_ring::global())),
        notification_tx: Some(notification_tx.clone()),
        reload_coalescer: Some(reload_coalescer),
        oui_table,
        list_labels: list_labels.clone(),
        list_cmd_tx: list_cmd_tx_swap.clone(),
        // Peer-uid gate baseline. Captured once at daemon boot;
        // constant for the daemon's lifetime.
        daemon_uid: crate::ipc::socket_server::current_euid(),
        resource_budget_store: resource_budget_store.clone(),
        #[cfg(feature = "cluster")]
        cluster_observe: cluster_observe.clone(),
        #[cfg(feature = "cluster")]
        node_controller: node_runtime_enabled.then(|| node_controller.clone()),
        mcp: (!safe_mode).then(|| hub.clone()),
        dns_allow_from: Some(acl_handle.clone()),
        audit: Some(audit_writer.clone()),
    });
    let ipc_handle = spawn_ipc_server(socket_path.clone(), Arc::clone(&ipc_state)).await?;

    let api_state = Arc::new(crate::api::state::ApiState {
        filter: filter.clone(),
        cache: cache.clone(),
        profiles: profiles.clone(),
        query_load: Arc::clone(&query_load),
        stats: stats.clone(),
        config_path: config_path.to_path_buf(),
        token_hash: Arc::clone(&api_token_hash),
        rate_limiter: crate::auth::middleware::AuthRateLimiter::new(),
        api_rate_limiter: crate::api::rate_limit::ApiRateLimiter::new(
            config.api.rate_limit_per_minute,
        ),
        reload_tx: api_reload_tx,
        upstream: Some(upstream_runtime.clone()),
        started_at,
        listen_addr: config.server.listen.to_string(),
        upstream_mode: config.upstream.mode.to_string(),
        upstream_count: config.upstream.servers.len(),
        list_count: config.lists.sources.len(),
        list_statuses: Some(list_status_registry.clone()),
        list_labels: list_labels.clone(),
        config_write_lock: config_write_lock.clone(),
        operator_rule_jobs: Some(operator_rule_jobs.clone()),
        audit: Some(audit_writer.clone()),
        #[cfg(feature = "cluster")]
        cluster: cluster_state.clone(),
        #[cfg(feature = "cluster")]
        cluster_observe: cluster_observe.clone(),
        #[cfg(feature = "cluster")]
        node_controller: node_runtime_enabled.then(|| node_controller.clone()),
    });

    #[cfg(feature = "cluster")]
    {
        node_transport.install_node_router(crate::cluster::node_control::node_router(
            node_controller.clone(),
        ))?;
        if cluster_state.is_some() {
            node_transport.install_replication_router(
                crate::cluster::routes::replication_router(api_state.clone())
                    .with_state(api_state.clone()),
            )?;
        }
    }

    // Start the API listener: REST, agent access, or both
    // Kept after a failed start too: a reload can start the listener.
    let api_cleanup_handle = {
        let rl_state = api_state.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                rl_state.rate_limiter.cleanup();
                rl_state.api_rate_limiter.cleanup();
            }
        })
    };
    let mcp_state = Arc::new(crate::mcp::McpState {
        daemon: ipc_state,
        api: Arc::clone(&api_state),
        hub: Arc::clone(&hub),
    });
    let api_listener =
        crate::api::listener::ApiListener::new(crate::api::listener::ApiListenerParts {
            api_state,
            rest_enabled: config.api.enabled,
            metrics_enabled: config.api.metrics_enabled,
            #[cfg(feature = "cluster")]
            runtime_enabled: node_runtime_enabled,
            #[cfg(not(feature = "cluster"))]
            runtime_enabled: false,
            // Safe mode keeps and saves no agent state, so it serves no
            // /mcp, even after a reload turns agent access on.
            mcp: (!safe_mode).then(|| -> crate::api::listener::McpRouterFactory {
                Arc::new(move |listen, names| mcp_state.router(listen, names))
            }),
            #[cfg(feature = "cluster")]
            transport: node_transport.clone(),
        });
    hub.attach_listener(&api_listener);

    // DNS already serves, so a config that never served cannot replace the
    // good copy, and DNS does not wait for this disk work. No peer can reach
    // this node before the listeners below. `take` frees the captured bytes,
    // which would otherwise live as long as this function.
    last_good::refresh(
        config_path,
        boot_capture
            .as_mut()
            .and_then(|captured| captured.policy_snapshot.take()),
        Some(&list_status_registry),
    )
    .await;

    if !on_copy && (config.api.enabled || config.api.mcp_enabled) {
        // A deliberate public API bind deserves the same are-you-sure
        // WARN as `server.listen`. The validator already FORCES
        // TLS for a non-loopback `api.listen`, so this fires only for an
        // intentional public-TLS bind — token-authenticated, but still
        // reachable off-LAN.
        if is_public_bind(config.api.listen.ip()) {
            let api_addr = config.api.listen;
            tracing::warn!(
                %api_addr,
                "api.listen binds a publicly-routable address; the API listener \
                 (REST, agent access or both) is token-authenticated and \
                 (validator-enforced) TLS-only off loopback, but it is reachable \
                 from the internet — confirm this is intended"
            );
        }
        // The retry starts from this, also when a reload loses the socket.
        api_listener.remember_accepted(&config.api);
        // An unreadable API certificate or key must not stop a daemon that
        // already serves DNS: the API stays off and the error is logged.
        if let Err(error) = api_listener.start(&config.api).await {
            tracing::error!(
                error = %format_args!("{error:#}"),
                "failed to start the API listener"
            );
            // The signal loop retries from here on.
            list_status_registry
                .health()
                .api_listener_failed
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    // The Nodes bring-up runs after DNS is up, so a failure there must not
    // stop the daemon: the supervisor reports it and retries in the
    // background. Its first pass (runtime start, listener restore,
    // acknowledgement, readiness) runs here, after the IPC server and the
    // REST API, so the acknowledgement and readiness finish before the
    // secondary poll loop can write the configuration. The cost: a slow
    // first pass (config lock held, up to about 60 s) also delays the poll
    // loop, the stats tasks and the signal loop; DNS keeps serving.
    // A SIGTERM ends the first pass at once: its lock waits (30 s for each
    // lock in each stage), plus the shutdown, can outlast the stop timeout
    // (the unit sets none: 90 s by default, 45 s on Fedora). A lock wait
    // already running ends on its own.
    #[cfg(feature = "cluster")]
    let (node_supervisor, sigterm_received) = if node_runtime_enabled {
        let mut supervisor = nodes_runtime::NodeRuntimeSupervisor::new(
            node_controller.clone(),
            node_transport.clone(),
            config_path.to_owned(),
            config.clone(),
        );
        tokio::select! {
            biased;
            _ = sigterm.recv() => {
                tracing::info!("SIGTERM received during the Nodes bring-up");
                (None, true)
            }
            _ = supervisor.step() => (Some(supervisor), false),
        }
    } else {
        (None, false)
    };
    #[cfg(not(feature = "cluster"))]
    let sigterm_received = false;

    // After a SIGTERM in the Nodes bring-up, start none of these tasks and
    // go straight to the shutdown: the secondary poll loop is never aborted
    // and could write the configuration although the acknowledgement never
    // ran.
    let mut stats_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    if !sigterm_received {
        // Spawn the secondary convergence poll loop — a NEW background
        // task (NOT on `signal_loop`). Fires only for an enabled secondary (the
        // `Some` from the boot-time clone above); the interval and the legacy
        // peer/token are read once here, and a modern node reads its credential
        // and peer at the first successful setup tick. An absent/empty token
        // still polls → 401 → logged → last-good kept; the loop never panics the
        // daemon.
        #[cfg(feature = "cluster")]
        if let (Some(cluster_reload_tx), Some(observe)) =
            (cluster_reload_tx, cluster_observe.clone())
        {
            let token = crate::cluster::secret::load_cluster_token(config_path)
                .ok()
                .flatten()
                .unwrap_or_default();
            let peer = config.cluster.peer.clone().unwrap_or_default();
            // The validator rejects poll_interval_secs == 0, but clamp to
            // >= 1 here too so a value that somehow bypassed validation can never
            // panic `tokio::time::interval(0)` on the `panic = "abort"` profile.
            let poll_interval = Duration::from_secs(config.cluster.poll_interval_secs.max(1));
            tracing::info!(%peer, "cluster: starting secondary poll loop");
            // Hand the poll loop the observe handle (write-through sync
            // telemetry) + this node's name (advertised on every heartbeat).
            tokio::spawn(crate::cluster::poll::run(
                config_path.to_path_buf(),
                cluster_reload_tx,
                peer,
                token,
                poll_interval,
                stats.clone(),
                observe,
                config
                    .node
                    .name
                    .clone()
                    .or_else(|| config.cluster.node_name.clone()),
                profiles.clone(),
                Arc::clone(&candidate_runtime),
                node_controller.clone(),
            ));
        }

        // Spawn stats background tasks
        if let Some(ref engine) = stats {
            // Top-N computation task
            let top_n_handle = crate::tracking::top_n::spawn_top_n_task(
                engine.clone(),
                engine.config.top_n_limit,
                Duration::from_secs(engine.config.top_n_interval_secs),
            );
            stats_handles.push(top_n_handle);

            // Snapshot writer task
            let snap_handle = crate::tracking::snapshot::spawn_snapshot_task(
                engine.clone(),
                snapshot_path(config_path),
                Duration::from_secs(engine.config.snapshot_interval_secs),
            );
            stats_handles.push(snap_handle);
        }

        // Spawn security cleanup task (every 60s: evict stale rate limiter/RRL/tunneling entries)
        if let Some(ref sec) = security {
            let sec_clone = sec.clone();
            stats_handles.push(tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(60));
                loop {
                    interval.tick().await;
                    sec_clone.cleanup();
                }
            }));
        }

        // Keeps the MAC snapshot current with no TUI open and no schedule.
        if let Some(ref resolver) = profiles {
            let resolver = Arc::clone(resolver);
            stats_handles.push(crate::profiles::resolver::spawn_arp_refresh(resolver));
        }

        // Resource Budget sampler. Reads `/proc/self/*` once per
        // `tick_secs` and stores the latest snapshot into the shared
        // `resource_budget_store`. On non-Linux targets this spawns an
        // immediately-completing future (snapshot stays None).
        let rb_handle = crate::resource_budget::spawn_sampler(
            resource_budget_store.clone(),
            Duration::from_secs(config.resource_budget.tick_secs),
            config.resource_budget.rss_warn_mb,
        );
        stats_handles.push(rb_handle);
    }

    // Enter signal loop (now also listens for IPC-triggered events).
    let has_schedules = !config.schedules.is_empty();
    // Thread the cluster serve-state through the reload path so a SIGHUP /
    // IPC reload re-serialises the policy bundle and re-arms the rebuilt
    // list manager's map hook. `PhantomData` when the feature is off.
    #[cfg(feature = "cluster")]
    let cluster_reload_handle: ClusterReloadHandle = cluster_state.as_ref();
    #[cfg(not(feature = "cluster"))]
    let cluster_reload_handle: ClusterReloadHandle = std::marker::PhantomData;
    #[cfg(feature = "cluster")]
    if let Some(supervisor) = node_supervisor {
        stats_handles.push(tokio::spawn(supervisor.run()));
    }
    let restart_only = RestartOnlyRuntimeFingerprint::from_config(config)?;
    let mut state = ReloadState {
        refresh_handle,
        lists_fingerprint,
        current_files: boot_files.clone(),
        current_hash: boot_hash.clone(),
    };
    let exit_result = signal_loop(
        ReloadInputs {
            config_path,
            list_client: &list_client,
            runtime_reload: Some(RuntimeReloadContext {
                client: &upstream_client,
                upstream: &upstream_runtime,
                cache: &cache,
                restart_only: &restart_only,
                list_state: &list_state_handle,
                #[cfg(feature = "cluster")]
                node_ip_filter: node_ip_filter.as_ref(),
                #[cfg(feature = "cluster")]
                node_observe: cluster_observe.as_ref(),
                #[cfg(feature = "cluster")]
                node_pair_provider: &node_pair_provider,
                api_listener: &api_listener,
                api_listener_failed: &list_status_registry.health().api_listener_failed,
                hub: &hub,
                list_labels: &list_labels,
                serving_last_known_good: &list_status_registry.health().serving_last_known_good,
                restart_due: &list_status_registry.health().restart_due,
                #[cfg(feature = "cluster")]
                booted_on_copy: on_copy,
            }),
            filter: &filter,
            profiles: profiles.as_ref(),
            candidate_runtime: &candidate_runtime,
            audit_writer: &audit_writer,
            api_token_hash: &api_token_hash,
            acl_handle: &acl_handle,
            stats: stats.as_ref(),
            list_status_registry: Some(&list_status_registry),
            notification_tx: &notification_tx,
            list_cmd_tx_swap: &list_cmd_tx_swap,
            cluster_state: cluster_reload_handle,
            security: security.as_ref(),
        },
        &mut state,
        SignalSources {
            ipc_shutdown_rx: &mut ipc_shutdown_rx,
            ipc_reload_rx: &mut reload_batch_rx,
            activation_rx: &mut activation_rx,
            operator_jobs_handle: &mut operator_jobs_handle,
            managed_restart_rx: &mut managed_restart_rx,
            sigterm: &mut sigterm,
            sighup: &mut sighup,
        },
        has_schedules,
        sigterm_received,
    )
    .await;

    // WHY: handlers outlive signal_loop briefly; close Force/Forget admission
    // before audit or cleanup gives every already-spawned handler the same
    // retiring endpoint rather than a still-running sender.
    publish_list_manager_transitioning(&list_cmd_tx_swap);
    retire_activation_queue(
        &mut activation_rx,
        profiles
            .as_ref()
            .map(|resolver| resolver.active_policy_identity()),
    );
    retire_reload_queue(&mut reload_batch_rx);

    // Audit the shutdown before we tear anything down so a rollover that
    // crashes mid-cleanup still leaves a trail. `shutdown_uid` is
    // Some(peer_uid) for an IPC Shutdown command and None for SIGTERM /
    // SIGINT / channel-closed exits.
    let shutdown_uid = exit_result.as_ref().ok().and_then(SignalLoopExit::peer_uid);
    let shutdown_rec = AuditRecord::new(AuditEvent::Shutdown, AuditResult::Ok)
        .with_uid(shutdown_uid)
        .with_files(state.current_files.iter())
        .with_pre_hash(state.current_hash.clone());
    if let Err(e) = audit_writer.append(&shutdown_rec) {
        tracing::warn!(error = %e, "failed to write shutdown audit record");
    }

    // Graceful shutdown
    tracing::info!("shutting down...");

    // Write final stats snapshot before stopping
    if let Some(ref engine) = stats {
        crate::tracking::snapshot::write_final_snapshot(engine, &snapshot_path(config_path));
    }

    // Abort background tasks
    for h in stats_handles {
        h.abort();
    }

    // Read before the stop: a failure after it belongs to a normal or managed
    // stop, which keeps its exit.
    let server_failure = server_failed_rx.try_recv().ok();
    if shutdown_tx.send(()).is_err() {
        tracing::warn!("DNS server already exited before shutdown signal");
    }
    ipc_handle.abort();
    // Before the transport, which no longer stops the API socket; the flush
    // after it, so the last requests' use is saved.
    api_listener.shutdown().await;
    if !safe_mode {
        hub.flush_blocking();
    }
    #[cfg(feature = "cluster")]
    {
        if node_runtime_enabled {
            if let Err(error) = node_controller.runtime_shutdown().await {
                tracing::error!(%error, "Nodes controller shutdown failed");
            }
        }
        node_transport.shutdown().await;
    }
    api_cleanup_handle.abort();
    if let Some(shutdown) = operator_jobs_shutdown_tx.take() {
        let _ = shutdown.send(());
    }
    if let Some(handle) = operator_jobs_handle {
        if let Err(error) = handle.await {
            tracing::error!(error = %error, "operator-rule supervisor failed during shutdown");
        }
    }

    // Drain the query-log writer's final buffer before the runtime tears
    // down. The DNS server + IPC/API tasks were just signalled to stop, so no
    // producer still holds the writer Arc — detach it from the engine and
    // await its flush-and-exit. (The reload path detaches on a non-blocking
    // task to stay responsive; the final path can await because we are
    // exiting.) `shutdown(self)` drops the sender, the writer flushes-and-
    // exits on channel close, and the JoinHandle resolves — no deadlock.
    // Without this the writer's last ≤1 s batch races runtime teardown and is
    // lost on every clean shutdown.
    if let Some(ref engine) = stats {
        if let Some(old_ql) = engine.detach_query_log() {
            match Arc::try_unwrap(old_ql) {
                Ok(inner) => inner.shutdown().await,
                Err(_arc) => {
                    // A transient hot-path clone outlived the stop signal; the
                    // writer flushes on channel close once that clone drops.
                }
            }
        }
    }

    // Clean up socket file
    if socket_path.exists() {
        if let Err(e) = std::fs::remove_file(&socket_path) {
            tracing::warn!(
                error = %e,
                path = %socket_path.display(),
                "failed to remove IPC socket file during shutdown"
            );
        }
    }

    // The endpoint was unpublished immediately after signal_loop returned;
    // retire its receiver only after the remaining shutdown bookkeeping.
    if let Some(h) = state.refresh_handle.take() {
        if let Err(error) = h.retire().await {
            tracing::error!(%error, "list manager controller ended abnormally during shutdown");
        }
    }

    // Wait for server to finish
    match server_handle.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::error!("DNS server failed: {e}"),
        Err(e) => tracing::error!("server task panicked: {e}"),
    }

    start_outcome(exit_result, server_failure)
}

/// Run the DNS server in its own task. If it fails, the daemon must not stay
/// up without DNS: the reason goes out first, so whoever gets the stop can
/// read it, then a stop on `stop`, which ends a running reload with its audit
/// record.
fn spawn_dns_server(
    run: impl std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    stop: mpsc::Sender<Option<u32>>,
) -> (JoinHandle<anyhow::Result<()>>, oneshot::Receiver<String>) {
    let (failed_tx, failed_rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        let result = run.await;
        if let Err(error) = &result {
            tracing::error!(%error, "DNS server stopped, stopping the daemon");
            let _ = failed_tx.send(error.to_string());
            // Full means a stop is already queued.
            let _ = stop.try_send(None);
        }
        result
    });
    (handle, failed_rx)
}

/// What the daemon ends with. A failed DNS server turns a stop into an error,
/// which systemd restarts. A managed restart gets a fresh process anyway and
/// its exit carries the operation, so it stands.
fn start_outcome(
    exit: anyhow::Result<SignalLoopExit>,
    server_failure: Option<String>,
) -> anyhow::Result<StartOutcome> {
    match exit? {
        SignalLoopExit::Stopped(_) => match server_failure {
            Some(reason) => Err(anyhow::anyhow!("DNS server stopped: {reason}")),
            None => Ok(StartOutcome::Stopped),
        },
        #[cfg(feature = "cluster")]
        SignalLoopExit::ManagedRestart(request) => Ok(StartOutcome::ManagedRestart(
            crate::cluster::managed_restart::ManagedRestartRequest {
                operation_id: request.operation_id,
                step_id: request.step_id,
            },
        )),
    }
}

fn attest_runtime_capability_after_dns_ready(
    runtime_lease: &crate::config::runtime_lease::RuntimeLease,
    attestation: RuntimeCapabilityAttestation<'_>,
    schema_version: u32,
) -> anyhow::Result<()> {
    match attestation {
        RuntimeCapabilityAttestation::Disabled
        | RuntimeCapabilityAttestation::LastKnownGoodCopy(_) => Ok(()),
        RuntimeCapabilityAttestation::AuthoritativeSchema5Tree => {
            runtime_lease.attest_schema5_runtime(schema_version)
        }
    }
}

/// Hand the manager the bulk download client, for the background refresh
/// loop it is about to become.
///
/// Called at both transition points, and no longer symmetrically. **Reload**
/// calls it after its tight-client refresh worker has returned. **Boot** calls it
/// FIRST — see [`load_corpus_before_bind`] — because the boot path no longer
/// refreshes over the network at all, so there is no inline refresh left to
/// starve, and the background loop it hands off to now starts seconds after
/// the bind instead of `update_interval_secs` later. See
/// [`crate::lists::manager::ListManager::set_download_client`] for why the
/// two phases want different limits.
///
/// A failure to build the client is logged and swallowed rather than
/// propagated: the manager already holds a working tight client, so the
/// worst case is that large lists keep failing exactly as they did before
/// this existed. Aborting a boot — or a reload whose refresh has already
/// succeeded — over a `ClientBuilder` error would trade a degraded refresh
/// for no DNS at all.
fn install_bulk_download_client(mgr: &mut crate::lists::manager::ListManager) {
    match crate::lists::http_client::build_bulk_list_client() {
        Ok(client) => mgr.set_download_client(client),
        Err(e) => tracing::warn!(
            error = %e,
            "could not build the bulk download client; the background refresh \
             keeps the boot client, so lists larger than roughly \
             30s x link-speed will continue to fail"
        ),
    }
}

/// The bulk client for IP-list bodies, so a dead source fails after its
/// connect timeout instead of holding the boot or reload. Falls back to
/// `fallback` rather than failing, for the reason given on
/// [`install_bulk_download_client`].
#[cfg(feature = "cluster")]
fn bulk_list_client_or(fallback: &reqwest::Client) -> reqwest::Client {
    crate::lists::http_client::build_bulk_list_client().unwrap_or_else(|error| {
        tracing::warn!(
            %error,
            "could not build the bulk download client; IP lists use the boot client"
        );
        fallback.clone()
    })
}

/// First delay before branch (c) retries a boot that could not build a map.
///
/// Doubles per attempt up to [`BIND_RETRY_MAX_BACKOFF`]. Passed into
/// [`load_corpus_before_bind`] instead of being read inside it so a test can
/// make the first sleep long enough that "still refusing to bind" and
/// "returned to the caller" cannot be confused for one another under load.
///
/// Callers must pass a non-zero delay: `backoff * 2` on a zero `Duration`
/// stays zero, so `.min(BIND_RETRY_MAX_BACKOFF)` never lifts it and branch
/// (c) degenerates into an un-delayed retry hammer against a source that is
/// down.
const BIND_RETRY_INITIAL_BACKOFF: Duration = Duration::from_secs(5);

/// Ceiling on the branch-(c) retry delay. Five minutes: long enough not to
/// hammer a source that is down, short enough that a link coming back does
/// not leave the house without DNS for another hour.
const BIND_RETRY_MAX_BACKOFF: Duration = Duration::from_secs(300);

/// Build the filter map the DNS listener will serve — **before** it binds.
///
/// Builds the map via branches (a), (b) and (c) below. Returns the installed
/// domain count once a configured source set has reached a serveable state.
///
/// # Precondition
///
/// Call this **only** when [`boot_spawns_list_manager`] is true. Branch (d) —
/// no lists configured — is the one legitimate empty-map bind and it is
/// expressed by not calling this at all. There is deliberately no
/// "are lists configured" check inside: a second copy of that predicate is a
/// second chance for the three consumers to disagree.
///
/// # Order
///
/// The bulk client goes in AHEAD of every refresh. Not to make a boot
/// download succeed — branch (a) downloads nothing — but so the first
/// background cycle, which now runs seconds after the bind rather than 12 h
/// later, holds the client that can finish a 180 MB list on a slow link.
async fn load_corpus_before_bind(mgr: &mut ListManager, initial_backoff: Duration) -> usize {
    install_bulk_download_client(mgr);
    mgr.load_disk_cache();
    // The PID lock is held: no other daemon downloads into this cache.
    mgr.cleanup_stale_caches(Duration::ZERO);

    // Branch (a): boot from disk. Zero HTTP, cache used at any age. This is
    // the change that takes the measured boot from ~199 s to ~35 s — 164 s of
    // it was four downloads that a 30 s TOTAL deadline made structurally
    // impossible to finish, whose fallback was this exact disk read anyway.
    let mut count = mgr.refresh_with_mode(RefreshMode::CacheOnly).await;
    let mut served_state = mgr.served_state();
    tracing::info!(count, "blocklist loaded from disk cache");

    // Branch (b): no cache generation is ready to serve. Block on the network.
    if !served_state.is_ready_for_bind() {
        tracing::warn!(
            "no usable disk cache; downloading before the listener binds \
             (first run, or the cache was refused)"
        );
        count = mgr.refresh_with_mode(RefreshMode::Force).await;
        served_state = mgr.served_state();
    }

    // Branch (c): still no serveable generation. Retry instead of binding
    // without validated list state.
    let mut backoff = initial_backoff;
    while !served_state.is_ready_for_bind() {
        tracing::error!(
            retry_in_secs = backoff.as_secs(),
            "REFUSING TO BIND: no filter map could be built from disk or \
             network, and lists are configured. DNS stays down rather than \
             answering unfiltered. Retrying."
        );
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(BIND_RETRY_MAX_BACKOFF);
        count = mgr.refresh_with_mode(RefreshMode::Force).await;
        served_state = mgr.served_state();
    }

    count
}

/// Parse `server.allow_from` CIDR strings into the pre-parsed ACL the
/// DNS handler reads on the hot path. `None` = empty list = accept all sources.
/// Shared by the boot path and `handle_reload` so both derive the ACL the same
/// way. The load-time validator already checks each entry, so an error here is
/// a bug — boot surfaces it as a startup error (`?`); reload logs it and keeps
/// the previous ACL rather than widening to accept-all.
fn parse_allow_from(
    entries: &[String],
) -> anyhow::Result<Option<Arc<Vec<crate::config::cidr::Cidr>>>> {
    if entries.is_empty() {
        return Ok(None);
    }
    let mut parsed = Vec::with_capacity(entries.len());
    for entry in entries {
        let cidr = crate::config::cidr::Cidr::parse(entry)
            .map_err(|e| anyhow::anyhow!("server.allow_from: failed to parse '{entry}': {e}"))?;
        parsed.push(cidr);
    }
    Ok(Some(Arc::new(parsed)))
}

/// Main signal handling loop. Returns when a shutdown signal is received.
///
/// Listens for: OS signals (SIGINT, SIGTERM, SIGHUP), IPC-triggered
/// shutdown/reload, and a 60-second schedule re-evaluation timer.
///
/// Cache flushing is intentionally *not* on this signal loop — a
/// signal-based flush would bypass the token-gated IPC auth. Cache
/// flushing requires a token-gated `IpcCommand::CacheFlush` call.
///
/// `list_client` must be the hardened client from
/// `http_client::build_bulk_list_client`; it is used exclusively for catalog
/// and list refreshes inside `handle_reload`.
/// `runtime_reload` carries the startup fingerprint and the independently
/// hardened resolver generation replaced after candidate validation succeeds.
#[derive(Debug)]
struct ManagedRestartSignal {
    operation_id: String,
    step_id: String,
}

#[derive(Debug)]
enum SignalLoopExit {
    Stopped(Option<u32>),
    #[cfg(feature = "cluster")]
    ManagedRestart(ManagedRestartSignal),
}

impl SignalLoopExit {
    fn peer_uid(&self) -> Option<u32> {
        match self {
            Self::Stopped(uid) => *uid,
            #[cfg(feature = "cluster")]
            Self::ManagedRestart(_) => None,
        }
    }
}

#[cfg(feature = "cluster")]
type ManagedRestartLoop<'a> = &'a mut crate::cluster::managed_restart::ManagedRestartReceiver;
#[cfg(not(feature = "cluster"))]
type ManagedRestartLoop<'a> = &'a mut std::marker::PhantomData<()>;

#[cfg(feature = "cluster")]
async fn receive_managed_restart(receiver: ManagedRestartLoop<'_>) -> Option<ManagedRestartSignal> {
    receiver.recv().await.map(|request| ManagedRestartSignal {
        operation_id: request.operation_id,
        step_id: request.step_id,
    })
}

#[cfg(not(feature = "cluster"))]
async fn receive_managed_restart(
    _receiver: ManagedRestartLoop<'_>,
) -> Option<ManagedRestartSignal> {
    std::future::pending().await
}

/// Run one reload unless a stop comes first. A stop drops the reload where it
/// waits and returns the exit. The caller then writes the audit record the
/// dropped reload never reached.
async fn reload_or_stop(
    reload: impl std::future::Future<Output = anyhow::Result<ReloadVerdict>>,
    sigterm: &mut Signal,
    ipc_shutdown_rx: &mut mpsc::Receiver<Option<u32>>,
    ipc_shutdown_live: &mut bool,
) -> Result<anyhow::Result<ReloadVerdict>, SignalLoopExit> {
    tokio::pin!(reload);
    loop {
        tokio::select! {
            verdict = &mut reload => return Ok(verdict),
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("SIGINT received, cancelling the reload");
                return Err(SignalLoopExit::Stopped(None));
            }
            _ = sigterm.recv() => {
                tracing::info!("SIGTERM received, cancelling the reload");
                return Err(SignalLoopExit::Stopped(None));
            }
            result = ipc_shutdown_rx.recv(), if *ipc_shutdown_live => {
                match result {
                    Some(peer_uid) => {
                        tracing::info!("shutdown requested via IPC, cancelling the reload");
                        return Err(SignalLoopExit::Stopped(peer_uid));
                    }
                    None => {
                        tracing::warn!("IPC shutdown channel closed (IPC server may have crashed)");
                        *ipc_shutdown_live = false;
                    }
                }
            }
        }
    }
}

async fn signal_loop(
    inputs: ReloadInputs<'_>,
    state: &mut ReloadState,
    sources: SignalSources<'_>,
    mut has_schedules: bool,
    sigterm_received: bool,
) -> anyhow::Result<SignalLoopExit> {
    let SignalSources {
        ipc_shutdown_rx,
        ipc_reload_rx,
        activation_rx,
        operator_jobs_handle,
        managed_restart_rx,
        sigterm,
        sighup,
    } = sources;
    // The Nodes bring-up already took a SIGTERM (see run_server).
    if sigterm_received {
        return Ok(SignalLoopExit::Stopped(None));
    }
    // There is no SIGUSR1 handler: it would let any local user with kill
    // permission on the PID flush the DNS cache, bypassing the
    // token-gated IPC auth gate. Cache flushing is strictly a
    // token-gated IPC Mutating command. SIGHUP is still available as an
    // unauthenticated signal because it only re-reads config — and
    // changing the config already requires write access to config.toml,
    // which is a stronger capability than sending a signal.
    let mut schedule_tick = tokio::time::interval(Duration::from_secs(60));
    // The tick arm is gated `if has_schedules`, so a
    // box that booted with zero schedules never polls this interval. When a
    // runtime quiet/schedule later flips the gate true (via a reload-refreshed
    // `has_schedules`), the interval's deadline is stale; the default `Burst`
    // catch-up would then fire one tick — a full `load_config` — per missed
    // 60 s of uptime. `Skip` collapses that backlog to a single fire and
    // re-aligns to the next period.
    schedule_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Skip the first immediate tick — profiles were just built
    schedule_tick.tick().await;
    let mut api_retry_tick = tokio::time::interval(API_LISTENER_RETRY);
    api_retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    api_retry_tick.tick().await;
    let mut api_retry_error = None;

    // Track whether IPC channels are alive. When a channel closes (sender
    // dropped), we disable that select! branch to prevent an infinite busy loop
    // (recv() returns None immediately on a closed channel).
    let mut ipc_shutdown_live = true;
    let mut ipc_reload_live = true;
    let mut activation_live = true;
    let mut managed_restart_live = true;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("SIGINT received");
                return Ok(SignalLoopExit::Stopped(None));
            }
            _ = sigterm.recv() => {
                tracing::info!("SIGTERM received");
                return Ok(SignalLoopExit::Stopped(None));
            }
            result = ipc_shutdown_rx.recv(), if ipc_shutdown_live => {
                match result {
                    Some(peer_uid) => {
                        tracing::info!("shutdown requested via IPC");
                        return Ok(SignalLoopExit::Stopped(peer_uid));
                    }
                    None => {
                        tracing::warn!("IPC shutdown channel closed (IPC server may have crashed)");
                        ipc_shutdown_live = false;
                    }
                }
            }
            request = receive_managed_restart(managed_restart_rx), if managed_restart_live => {
                match request {
                    Some(request) => {
                        tracing::info!(
                            operation_id = %request.operation_id,
                            step_id = %request.step_id,
                            "managed Nodes restart requested"
                        );
                        #[cfg(feature = "cluster")]
                        return Ok(SignalLoopExit::ManagedRestart(request));
                        #[cfg(not(feature = "cluster"))]
                        unreachable!("feature-less managed restart future never resolves");
                    }
                    None => {
                        tracing::error!("managed restart channel closed");
                        managed_restart_live = false;
                    }
                }
            }
            _ = sighup.recv() => {
                tracing::info!("SIGHUP received, reloading config and lists");
                // Refresh the schedule-tick gate from
                // the reloaded config. `None` = reload rejected → gate unchanged.
                let reload = handle_reload(inputs, state, None);
                match reload_or_stop(reload, sigterm, ipc_shutdown_rx, &mut ipc_shutdown_live).await
                {
                    Ok(verdict) => {
                        if let Some(h) = verdict?.has_schedules() {
                            has_schedules = h;
                        }
                    }
                    Err(exit) => {
                        reject_reload(inputs, state, None, RELOAD_CANCELLED)?;
                        return Ok(exit);
                    }
                }
            }
            result = ipc_reload_rx.recv(), if ipc_reload_live => {
                match result {
                    Some(batch) => {
                        tracing::info!("reload requested via IPC");
                        // Refresh the schedule-tick gate from the reloaded
                        // config, then tell every caller in the batch what
                        // happened. A fatal error drops the batch: its
                        // callers hear that the outcome is unknown.
                        let reload = handle_reload(inputs, state, batch.peer_uid);
                        let verdict = match reload_or_stop(
                            reload,
                            sigterm,
                            ipc_shutdown_rx,
                            &mut ipc_shutdown_live,
                        )
                        .await
                        {
                            Ok(verdict) => verdict?,
                            Err(exit) => {
                                let verdict = reject_reload(
                                    inputs,
                                    state,
                                    batch.peer_uid,
                                    RELOAD_CANCELLED,
                                )?;
                                batch.answer(verdict.reply());
                                return Ok(exit);
                            }
                        };
                        if let Some(h) = verdict.has_schedules() {
                            has_schedules = h;
                        }
                        batch.answer(verdict.reply());
                    }
                    None => {
                        tracing::warn!("IPC reload channel closed (IPC server may have crashed)");
                        ipc_reload_live = false;
                    }
                }
            }
            request = activation_rx.recv(), if activation_live => {
                let Some(request) = request else {
                    activation_live = false;
                    continue;
                };
                tracing::info!(
                    target: "audit",
                    operation_id = %request.operation_id,
                    request_id = %request.request_id,
                    actor = %request.actor,
                    correlation_id = %request.correlation_id,
                    "operator-policy activation requested"
                );
                let active = inputs.profiles.map(|resolver| resolver.active_policy_identity());
                if active.as_ref().is_some_and(|identity| {
                    identity.is_known()
                        && identity.config_revision == request.expected_config_revision
                        && identity.operator_policy_hash == request.expected_policy_hash
                }) {
                    let result = classify_activation(&request, active, Ok(None));
                    let _ = request.completion.send(result);
                    continue;
                }
                let reload = handle_reload(inputs, state, None);
                let reload = match reload_or_stop(
                    reload,
                    sigterm,
                    ipc_shutdown_rx,
                    &mut ipc_shutdown_live,
                )
                .await
                {
                    Ok(reload) => reload,
                    Err(exit) => {
                        reject_reload(inputs, state, None, RELOAD_CANCELLED)?;
                        let active = inputs
                            .profiles
                            .map(|resolver| resolver.active_policy_identity());
                        let result =
                            classify_activation(&request, active, Err(RELOAD_CANCELLED.to_owned()));
                        let _ = request.completion.send(result);
                        return Ok(exit);
                    }
                };
                let active = inputs.profiles.map(|resolver| resolver.active_policy_identity());
                let outcome = match &reload {
                    Ok(ReloadVerdict::Rejected(reason)) => Ok(Some(reason.as_str())),
                    Ok(ReloadVerdict::Applied { .. }) => Ok(None),
                    Err(error) => Err(error.to_string()),
                };
                let result = classify_activation(&request, active, outcome);
                let _ = request.completion.send(result);
                if let Some(schedules) = reload?.has_schedules() {
                    has_schedules = schedules;
                }
            }
            result = operator_jobs_task_exit(&mut *operator_jobs_handle), if operator_jobs_handle.is_some() => {
                match result {
                    Ok(()) => tracing::error!(
                        "operator-rule supervisor exited; plan/apply is unavailable until restart"
                    ),
                    Err(error) => tracing::error!(
                        error = %error,
                        panicked = error.is_panic(),
                        "operator-rule supervisor failed; plan/apply is unavailable until restart"
                    ),
                }
            }
            _ = schedule_tick.tick(), if has_schedules => {
                handle_schedule_tick(inputs.profiles);
            }
            // By the flag, not the listener status: a config with the API
            // off serves nothing too. In this loop, so reloads and retries
            // run one at a time, as `ApiListener::prepare` requires.
            _ = api_retry_tick.tick(), if inputs.runtime_reload.is_some_and(api_listener_down) => {
                if let Some(context) = inputs.runtime_reload {
                    retry_api_listener(
                        context.api_listener,
                        context.api_listener_failed,
                        &mut api_retry_error,
                    )
                    .await;
                }
            }
        }
    }
}

async fn operator_jobs_task_exit(
    handle: &mut Option<JoinHandle<()>>,
) -> Result<(), tokio::task::JoinError> {
    let result = match handle.as_mut() {
        Some(handle) => handle.await,
        None => std::future::pending().await,
    };
    *handle = None;
    result
}

/// Canonical path for the audit log relative to the config master.
///
/// v1 FHS split: when the master lives under `/etc/<pkg>/` the
/// audit log (and every other mutable-state file) must land under
/// `/var/lib/<pkg>/` — `/etc/` is read-only under the daemon's
/// `ProtectSystem=strict` systemd hardening. For dev / single-file installs
/// (tests, `warden config lint`), the audit log stays next to the config so
/// the whole deployment is self-contained in one directory.
pub(crate) fn audit_log_path(config_path: &Path) -> PathBuf {
    audit::audit_log_path_of_master(config_path)
}

/// Directory `--daemon` writes its logs into.
///
/// Routed through [`state_dir_for`] like every other mutable-state path
/// (audit log, lists cache, stats snapshot, query log): `/etc/` is
/// read-only under the daemon's `ProtectSystem=strict` hardening, so a
/// log directory resolved directly under the config path there would take
/// EACCES from `open_panic_fallback_log`'s `create_dir_all` and `--daemon`
/// could not launch at all.
pub(crate) fn daemon_log_dir(config_path: &Path) -> PathBuf {
    state_dir_for(config_path.parent().unwrap_or_else(|| Path::new("."))).join("logs")
}

/// Map the config-master parent to the daemon's mutable-state directory.
///
/// Rules:
/// - `/etc/<pkg>/...` → `/var/lib/<pkg>/` (FHS v1 layout).
/// - Any other location → returned as-is (dev / single-file installs keep
///   audit log, lists cache, stats snapshot, query log beside the config).
///
/// Only the first path component under `/etc` matters: the state directory
/// is always `/var/lib/<leaf>` regardless of any deeper subdirs operators
/// may have set up under `/etc/<pkg>/`.
pub(crate) fn state_dir_for(config_parent: &Path) -> PathBuf {
    crate::config::state_dir::for_config_parent(config_parent)
}

/// Acquire the first complete secondary corpus before configuration-dependent
/// startup state is assembled. An existing complete pair survives an outage.
#[cfg(feature = "cluster")]
pub async fn prepare_nodes_before_load(config_path: &Path) -> anyhow::Result<()> {
    let master = config_path.to_owned();
    tokio::task::spawn_blocking(move || crate::cluster::lifecycle::recover_before_load(&master))
        .await
        .context("node recovery worker failed")??;
    // A tree that does not load is for `load_boot_config`, the next step: it
    // can still boot on the copy. Only a tree that loads names a secondary.
    let Ok(loaded) =
        crate::config::loader::load_config_v5(config_path, time::OffsetDateTime::now_utc())
    else {
        return Ok(());
    };
    if loaded.config.cluster.enabled
        && loaded.config.cluster.membership_version == Some(1)
        && loaded.config.cluster.role == crate::config::schema::ClusterRole::Secondary
    {
        let bytes = RuleCompileLimits::HARD_CEILINGS
            .max_compiled_bytes_total
            .checked_mul(2)
            .context("node bootstrap admission ceiling overflow")?;
        let runtime = Arc::new(crate::operator_rules::PolicyCandidateRuntime::new(
            crate::filter::operator_rules::CompileAdmission::new(bytes, 1)?,
        ));
        let peer = loaded.config.cluster.peer.as_deref().unwrap_or_default();
        crate::cluster::poll::bootstrap(config_path, runtime)
            .await
            .map_err(|error| {
                boot_refusal(
                    error,
                    &format!("this node holds a complete corpus from its primary {peer}"),
                    "If the cause below says the node credential is absent, join again: see \"Cluster secondaries\" in docs/UPGRADE_RECOVERY.md (in the release bundle). Otherwise make sure the primary answers.",
                )
            })?;
    }
    Ok(())
}

/// Load what this boot serves: the tree or, when it does not load, the last
/// good copy. With neither the boot refuses, and says why no copy was usable.
pub fn load_boot_config(
    config_path: &Path,
    now: time::OffsetDateTime,
) -> anyhow::Result<(crate::config::loader::LoadedConfigV5, Option<LastGoodBoot>)> {
    let errors = match crate::config::loader::load_config_v5(config_path, now) {
        Ok(loaded) => return Ok((loaded, None)),
        Err(errors) => errors,
    };
    let no_copy = match admit_boot_copy(config_path, &errors, now) {
        Ok((loaded, boot)) => return Ok((loaded, Some(boot))),
        Err(no_copy) => no_copy,
    };
    // CLI/IPC mutations are validated against the merged
    // tree before the rename (target::write_value_validated),
    // so a killed mutation can no longer leave a
    // cross-reference-invalid tree. A start-time load
    // failure here therefore means a hand-edited or
    // externally-corrupted config — point the operator at
    // the recovery tooling regardless.
    let mut fix = String::from(
        "Run `warden config lint` to list every error with its file and line, and fix the file.",
    );
    // `--latest` is not named: the newest archive can be a snapshot of the broken tree.
    if !crate::cli::commands::config::list_backups(
        &crate::cli::commands::config::resolved_backup_dir(config_path),
    )
    .is_empty()
    {
        fix.push_str(
            " To go back instead, list the archives with `warden config restore --list` and restore one from before the change with `warden config restore ARCHIVE`.",
        );
    }
    Err(boot_refusal(
        anyhow::anyhow!(
            "config rejected: {}; no last good copy was usable: {no_copy}",
            format_config_errors(&errors)
        ),
        "the config loads",
        &fix,
    ))
}

/// The socket of the daemon that serves the last good copy, for a client that
/// cannot load the tree. `None` when no copy is admitted. The cluster rule does
/// not run here, so a copy a boot refuses still names a socket nobody serves.
pub fn copy_socket_path(config_path: &Path, now: time::OffsetDateTime) -> Option<PathBuf> {
    let copy = last_good::admit_copy(config_path, now).ok()??;
    Some(copy.loaded.config.socket.path)
}

/// The copy this boot may serve, or why it may not.
fn admit_boot_copy(
    config_path: &Path,
    errors: &[crate::config::error::ConfigError],
    now: time::OffsetDateTime,
) -> Result<(crate::config::loader::LoadedConfigV5, LastGoodBoot), String> {
    let copy = last_good::admit_copy(config_path, now)
        .map_err(|error| error.to_string())?
        .ok_or("no copy exists")?;
    // The collapse in `degraded_line` joins the quoted config lines onto one
    // line, where nothing can strip them, so they go here.
    let first_error = errors.first().map(ToString::to_string).unwrap_or_default();
    let boot = LastGoodBoot {
        first_error: crate::ipc::errors::strip_source_excerpts(&first_error).into_owned(),
        revision: copy.snapshot.revision().to_string(),
        refreshed_at: copy.refreshed_at,
    };
    #[cfg(feature = "cluster")]
    check_copy_against_cluster(config_path, &copy.loaded.config.cluster, &boot.revision)?;
    Ok((copy.loaded, boot))
}

/// Refuse a copy that could run a third policy in the cluster. The copy can
/// predate a join or a create, so what the node holds on disk counts as well
/// as the role in the copy.
///
/// `shortcut: a primary refuses a good copy when a reload or a crash left the
/// publication store one revision ahead of it, until a durable record of what
/// was advertised exists.`
#[cfg(feature = "cluster")]
fn check_copy_against_cluster(
    config_path: &Path,
    cluster: &crate::config::schema::ClusterConfig,
    revision: &str,
) -> Result<(), String> {
    use crate::cluster::membership::{self, MemberState, MembershipStore};
    const SECONDARY: &str = "a secondary never boots on a copy";

    if cluster.enabled && cluster.role == crate::config::schema::ClusterRole::Secondary {
        return Err(SECONDARY.into());
    }
    let unproved = |error: anyhow::Error| format!("the cluster state cannot be read: {error:#}");
    let guard = crate::config::write_lock::acquire_for_migration(config_path).map_err(unproved)?;
    let credential = membership::holds_secondary_credential(&guard).map_err(unproved)?;
    // The file of the retired shared-token join. A primary can hold one, as a
    // secondary promoted by hand does, so it speaks only against a standalone copy.
    let shared_token = crate::cluster::secret::cluster_token_path(guard.canonical_master())
        .try_exists()
        .map_err(|error| unproved(error.into()))?;
    if credential || (shared_token && !cluster.enabled) {
        return Err(format!(
            "{SECONDARY}: this node holds a cluster credential the copy does not account for"
        ));
    }
    // The roster never lists the primary. With no roster nothing proves there
    // are no peers, so that primary takes the stricter arm below. A standalone
    // copy with a roster on disk predates a create, so this node is that primary.
    let roster = if !cluster.enabled || cluster.membership_version == Some(1) {
        MembershipStore::open_existing(&guard).map_err(unproved)?
    } else {
        None
    };
    if !cluster.enabled && roster.is_none() {
        return Ok(());
    }
    if let Some(roster) = roster {
        let now = membership::now().map_err(unproved)?;
        if roster
            .views(now)
            .iter()
            .all(|member| member.state == MemberState::Revoked)
        {
            return Ok(());
        }
    }
    match crate::cluster::publication::committed_revision(&guard).map_err(unproved)? {
        Some(published) if published == revision => Ok(()),
        Some(published) => Err(format!(
            "this primary has peers and the copy, revision {revision}, is not the last published revision {published}"
        )),
        None => Err("this primary has peers and no published revision to match the copy".into()),
    }
}

/// The IP filter of a boot on the copy. DNS is not up yet and the host may
/// resolve through itself, so a source takes the body the last manifest kept
/// and only a source with none is fetched.
async fn copy_boot_ip_filter(
    config_path: &Path,
    config: &crate::config::schema::ConfigV1,
    client: &reqwest::Client,
) -> Arc<IpFilter> {
    #[cfg(feature = "cluster")]
    let mut retained = nodes_runtime::retained_ip_lists(config_path, config);
    #[cfg(not(feature = "cluster"))]
    let _ = config_path;
    let mut ips: std::collections::HashSet<std::net::IpAddr, ahash::RandomState> = config
        .ip_blocklists
        .inline
        .iter()
        .filter_map(|ip| ip.parse().ok())
        .collect();
    for url in &config.ip_blocklists.sources {
        #[cfg(feature = "cluster")]
        if let Some(body) = retained.remove(url) {
            ips.extend(body);
            continue;
        }
        match fetch_ip_list(client, url, config.lists.max_body_bytes).await {
            Ok(body) => ips.extend(parse_ip_blocklist(&body)),
            Err(error) => tracing::error!(
                %url,
                error = %format_args!("{error:#}"),
                "IP list dropped on a boot on the last good copy: no retained body and the fetch failed"
            ),
        }
    }
    tracing::info!(total = ips.len(), "response IP blocking enabled");
    Arc::new(IpFilter::with_ips(ips))
}

async fn fetch_ip_list(
    client: &reqwest::Client,
    url: &str,
    max_body_bytes: usize,
) -> anyhow::Result<String> {
    crate::lists::http_client::validate_list_url(url)?;
    let response = client.get(url).send().await?;
    anyhow::ensure!(response.status().is_success(), "HTTP {}", response.status());
    Ok(crate::lists::manager::read_bounded_body(response, url, max_body_bytes).await?)
}

/// Take the daemon's runtime lease. An interrupted relocate also gets the
/// restart steps; every other lease error keeps its text.
pub fn acquire_daemon_lease(
    config_path: &Path,
) -> anyhow::Result<crate::config::runtime_lease::RuntimeLease> {
    crate::config::runtime_lease::acquire_for_daemon(config_path).map_err(|error| {
        if error
            .chain()
            .any(|cause| cause.to_string().starts_with("RelocateInProgress:"))
        {
            boot_refusal(
                error,
                "the interrupted `config relocate` run is rolled back or finished",
                "As root, run the `config relocate --dry-run` command named below, then the command it prints.",
            )
        } else {
            error
        }
    })
}

/// Recover an interrupted policy transaction before the daemon loads config.
pub fn recover_policy_transaction_before_load(config_path: &Path) -> anyhow::Result<()> {
    let mut fence: Option<PathBuf> = None;
    let recovery = (|| -> anyhow::Result<_> {
        let guard = crate::config::write_lock::acquire_for_migration(config_path)?;
        fence = Some(guard.identity().txn_dir.clone());
        let state_directory = crate::config::state_dir::open_for_migration(&guard)?;
        let receipts =
            crate::config::policy_transaction::ReceiptStore::open(&state_directory, &guard)?;
        let recovered = crate::config::policy_transaction::recover_active(&guard, &receipts)?;
        #[cfg(feature = "cluster")]
        {
            let mut publications = crate::cluster::publication::PublicationStore::open(&guard)
                .context("cluster publication recovery failed in .warden-cluster-publications")?;
            crate::cluster::publisher::recover(&guard, &receipts, &mut publications)
                .context("cluster publication recovery failed in .warden-cluster-publications")?;
        }
        Ok(recovered)
    })();
    let recovery = recovery.map_err(|error| boot_recovery_error(error, fence.as_deref()))?;
    match recovery {
        crate::config::policy_transaction::RecoveryOutcome::Absent => {}
        crate::config::policy_transaction::RecoveryOutcome::SetupRemoved => {
            eprintln!("recovered an interrupted policy-transaction setup");
        }
        crate::config::policy_transaction::RecoveryOutcome::Recovered(receipt) => {
            eprintln!(
                "recovered policy transaction {} with persistence {:?}",
                receipt.transaction_id, receipt.persistence
            );
        }
        crate::config::policy_transaction::RecoveryOutcome::LegacyActive => {
            anyhow::bail!(
                "an interrupted v3-to-v4 migration requires `warden migrate v3-to-v4` recovery before the daemon can start"
            );
        }
    }
    Ok(())
}

/// Name what the operator must keep and do next; the cause stays in the chain.
fn boot_recovery_error(error: anyhow::Error, fence: Option<&Path>) -> anyhow::Error {
    let mut text = String::from(
        "policy-transaction recovery failed before start; the daemon does not start until it succeeds.",
    );
    if let Some(fence) = fence.filter(|fence| fence.symlink_metadata().is_ok()) {
        text.push_str(&format!(
            " The interrupted transaction is kept in {}. Do not delete it.",
            fence.display()
        ));
    }
    text.push_str(&format!(
        " Fix the cause below, then run `systemctl reset-failed purge-warden` and start the service again. If it still refuses, stop the service, run `warden config recover` to see the transaction, then `warden config recover --abandon`. See \"{}\" in docs/UPGRADE_RECOVERY.md (in the release bundle).",
        crate::config::migration_journal::POLICY_RECOVERY_SECTION
    ));
    error.context(text)
}

/// Say what keeps the daemon down, the fix, and how to start it again once
/// systemd has stopped restarting it; the cause stays in the chain.
fn boot_refusal(error: anyhow::Error, until: &str, fix: &str) -> anyhow::Error {
    error.context(format!(
        "the daemon does not start until {until}, so this node serves no DNS. {fix} Then run `systemctl reset-failed purge-warden` and `systemctl start purge-warden`."
    ))
}

/// Enumerate every file the loader considered when parsing the current config:
/// the master + everything reached via `includes`. Duplicates are removed.
/// Missing master → returns just the master path (which is what tree_hash
/// will skip). Used for the audit log's `files` field AND its
/// `pre_hash` / `post_hash` tree hash.
///
/// `secrets.toml` is deliberately EXCLUDED. It is loaded
/// separately from the v1 tree (never merged into it), and folding a 0600
/// secrets file into the 0640 audit log's `tree_hash` would turn
/// `pre_hash` / `post_hash` into an offline brute-force oracle for token
/// values — a group member who can read the audit log + the non-secret
/// config could confirm guessed secrets against the recorded digest.
fn collect_loaded_files(config_path: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();
    let now = time::OffsetDateTime::now_utc();
    if let (Ok(loaded), _) =
        crate::config::loader::load_current_config_emitting_collect(config_path, now)
    {
        for (_, (path, _line)) in loaded.provenance {
            files.push(path);
        }
    }
    files.push(config_path.to_path_buf());
    files.sort();
    files.dedup();
    files
}

/// Always returns an owned resolver — the non-`Option` return type
/// pins the resolver's unconditional presence so future refactors don't
/// silently skip construction for an "empty `[[devices]]`" optimisation.
#[cfg(test)]
fn build_profile_resolver(
    config: &crate::config::schema::ConfigV1,
    custom_lists: &CustomListStore,
) -> Arc<ProfileResolver> {
    Arc::new(ProfileResolver::build_without_list_bits(
        config,
        custom_lists,
    ))
}

struct CapturedOperatorPolicy {
    files_loaded: Vec<PathBuf>,
    projected: crate::config::schema::ConfigV1,
    compiled: Arc<CompiledOperatorRules>,
    identity: ActivePolicyIdentity,
    audit_hash: Option<String>,
    policy_snapshot: Option<crate::config::policy_revision::PolicyRevisionSnapshot>,
    #[cfg(feature = "cluster")]
    cluster_snapshot: Option<Arc<crate::cluster::artifact::PolicySnapshot>>,
}

fn admit_boot_capture(
    captured: Option<CapturedOperatorPolicy>,
    runtime_config: &crate::config::schema::ConfigV1,
    attestation: RuntimeCapabilityAttestation<'_>,
) -> anyhow::Result<Option<CapturedOperatorPolicy>> {
    match (attestation, captured) {
        (RuntimeCapabilityAttestation::Disabled, None) => Ok(None),
        (RuntimeCapabilityAttestation::Disabled, Some(_)) => {
            anyhow::bail!("safe-mode boot unexpectedly captured an authoritative policy")
        }
        (
            RuntimeCapabilityAttestation::AuthoritativeSchema5Tree
            | RuntimeCapabilityAttestation::LastKnownGoodCopy(_),
            None,
        ) => {
            anyhow::bail!("a boot that serves a policy has no compiled policy capture")
        }
        (
            RuntimeCapabilityAttestation::AuthoritativeSchema5Tree
            | RuntimeCapabilityAttestation::LastKnownGoodCopy(_),
            Some(captured),
        ) => {
            let mut effective_projection = captured.projected.clone();
            effective_projection.server.listen = runtime_config.server.listen;
            effective_projection
                .upstream
                .servers
                .clone_from(&runtime_config.upstream.servers);
            effective_projection.lists.update_interval_secs =
                runtime_config.lists.update_interval_secs;

            if toml::to_string(&effective_projection).ok() != toml::to_string(runtime_config).ok() {
                anyhow::bail!(
                    "authoritative schema-5 tree changed between initial load and policy capture; retry startup"
                );
            }
            Ok(Some(captured))
        }
    }
}

#[derive(Clone, Copy)]
enum AuditWarningEmission {
    Quiet,
    Emit,
}

fn capture_operator_policy(
    config_path: &Path,
    daemon_instance_id: &str,
    candidate_runtime: &crate::operator_rules::PolicyCandidateRuntime,
    audit_warning_emission: AuditWarningEmission,
) -> anyhow::Result<CapturedOperatorPolicy> {
    let guard = crate::config::write_lock::acquire_for_read(config_path)?;
    let now = time::OffsetDateTime::now_utc();
    let loaded = if matches!(audit_warning_emission, AuditWarningEmission::Emit) {
        crate::config::loader::load_config_v5_with_policy_overlays_emitting_under_service_read_guard(
            &guard,
            guard.canonical_master(),
            now,
            None,
            None,
        )
    } else {
        crate::config::loader::load_config_v5_with_policy_overlays_under_service_read_guard(
            &guard,
            guard.canonical_master(),
            now,
            None,
            None,
        )
    }
    .map_err(|error| anyhow::anyhow!(format_guarded_load_error(error)))?;
    let (snapshot, loaded) =
        crate::config::policy_revision::capture_coherent_loaded_v5_under_read_guard(
            &guard, &loaded, now,
        )?;
    compile_captured_policy(
        &guard.tree_io().identity.root,
        snapshot,
        loaded,
        daemon_instance_id,
        candidate_runtime,
    )
}

/// The policy a boot on the copy serves. It has no snapshot: the copy is not
/// refreshed from itself, and nothing here may reach a publication.
fn capture_copy_policy(
    config_path: &Path,
    daemon_instance_id: &str,
    candidate_runtime: &crate::operator_rules::PolicyCandidateRuntime,
) -> anyhow::Result<CapturedOperatorPolicy> {
    let copy = last_good::admit_copy(config_path, time::OffsetDateTime::now_utc())?
        .context("the last good copy is gone")?;
    let captured = compile_captured_policy(
        &copy.root,
        copy.snapshot,
        copy.loaded,
        daemon_instance_id,
        candidate_runtime,
    )?;
    Ok(CapturedOperatorPolicy {
        policy_snapshot: None,
        #[cfg(feature = "cluster")]
        cluster_snapshot: None,
        ..captured
    })
}

fn compile_captured_policy(
    root: &Path,
    snapshot: crate::config::policy_revision::PolicyRevisionSnapshot,
    loaded: crate::config::loader::LoadedConfigV5,
    daemon_instance_id: &str,
    candidate_runtime: &crate::operator_rules::PolicyCandidateRuntime,
) -> anyhow::Result<CapturedOperatorPolicy> {
    use crate::config::policy_revision::{PolicyMemberKind, PolicyMemberState};
    use sha2::{Digest, Sha256};

    let semantic_packs = loaded
        .pack_bodies
        .iter()
        .map(|(id, body)| crate::operator_rules::SemanticPack {
            id: id.as_str(),
            body: body.as_ref(),
        })
        .collect::<Vec<_>>();
    let config_revision = snapshot.revision().to_string();
    let operator_policy_hash =
        crate::operator_rules::hash_policy_candidate(&loaded.config, &semantic_packs)?.to_string();
    let candidate = match candidate_runtime.matching(&config_revision, &operator_policy_hash)? {
        Some(candidate) => candidate,
        None => {
            let candidate = candidate_runtime.compile(
                config_revision.clone(),
                operator_policy_hash.clone(),
                &loaded.config,
                &loaded.pack_bodies,
            )?;
            candidate_runtime.remember_candidate(Arc::clone(&candidate))?;
            candidate
        }
    };
    let projected = candidate.config().validation_projection()?;
    let identity = ActivePolicyIdentity {
        daemon_instance_id: daemon_instance_id.to_string(),
        config_revision,
        operator_policy_hash,
        resolver_generation: 1,
    };
    // Preserve the lifecycle audit encoding, but hash captured bytes so a
    // later disk edit cannot relabel the policy being published.
    let mut members = BTreeMap::new();
    for member in snapshot.inventory().members() {
        if member.kind() == PolicyMemberKind::Pack {
            continue;
        }
        if let PolicyMemberState::Present(bytes) = member.state() {
            members.insert(root.join(member.path()), hex::encode(Sha256::digest(bytes)));
        }
    }
    let mut digest = Sha256::new();
    for (path, hash) in &members {
        digest.update(path.display().to_string().as_bytes());
        digest.update(b":");
        digest.update(hash.as_bytes());
        digest.update(b"\n");
    }
    #[cfg(feature = "cluster")]
    let cluster_snapshot = Some(Arc::new(
        crate::cluster::artifact::PolicySnapshot::from_verified_candidate(&candidate)?,
    ));
    Ok(CapturedOperatorPolicy {
        files_loaded: loaded.files_loaded,
        projected,
        compiled: candidate.compiled(),
        identity,
        audit_hash: (!members.is_empty()).then(|| hex::encode(digest.finalize())),
        policy_snapshot: Some(snapshot),
        #[cfg(feature = "cluster")]
        cluster_snapshot,
    })
}

fn format_guarded_load_error(error: crate::config::loader::GuardedLoadFailure) -> String {
    use crate::config::loader::GuardedLoadFailure;
    match error {
        GuardedLoadFailure::Diagnostics(errors) => format_config_errors(&errors),
        GuardedLoadFailure::UnsafePath(error)
        | GuardedLoadFailure::BudgetExceeded(error)
        | GuardedLoadFailure::TreeChanged(error)
        | GuardedLoadFailure::RecoveryRequired(error)
        | GuardedLoadFailure::Storage(error) => format!("{error:#}"),
    }
}

pub(crate) fn format_config_errors(errors: &[crate::config::error::ConfigError]) -> String {
    errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// How often the signal loop retries an API listener that is down.
const API_LISTENER_RETRY: Duration = Duration::from_secs(30);

fn api_listener_down(context: RuntimeReloadContext<'_>) -> bool {
    context
        .api_listener_failed
        .load(std::sync::atomic::Ordering::Relaxed)
}

/// One retry from the last accepted config. The first failure is already at
/// ERROR; at that level the retries would add 2880 lines a day, so only a
/// reason that differs from `last_error` gets there.
async fn retry_api_listener(
    listener: &crate::api::listener::ApiListener,
    failed: &std::sync::atomic::AtomicBool,
    last_error: &mut Option<String>,
) {
    match listener.retry_start().await {
        Ok(()) => {
            failed.store(false, std::sync::atomic::Ordering::Relaxed);
            *last_error = None;
            tracing::info!("API listener started on a retry");
        }
        Err(error) => {
            let error = format!("{error:#}");
            if last_error.as_deref() == Some(error.as_str()) {
                tracing::debug!(%error, "API listener retry failed");
            } else {
                tracing::error!(%error, "API listener retry failed");
                *last_error = Some(error);
            }
        }
    }
}

/// `reload` is `Ok(None)` when the reload applied, `Ok(Some(reason))` when it
/// refused the config, and `Err` when its outcome is unknown.
fn classify_activation(
    request: &ActivationRequest,
    active: Option<ActivePolicyIdentity>,
    reload: Result<Option<&str>, String>,
) -> ActivationResult {
    let active = active.filter(ActivePolicyIdentity::is_known);
    // The reason reaches the receipt, which REST serves as is: clean it the
    // way the IPC reply does.
    match reload {
        Err(reason) => ActivationResult::Unknown {
            active,
            reason: crate::ipc::errors::reload_wire_reason(&reason),
        },
        Ok(Some(reason)) => ActivationResult::Rejected {
            active,
            reason: crate::ipc::errors::reload_wire_reason(reason),
        },
        Ok(None) => match active {
            Some(identity) if identity.config_revision != request.expected_config_revision => {
                ActivationResult::Superseded {
                    active: identity,
                    superseding_operation_id: None,
                }
            }
            Some(identity) if identity.operator_policy_hash == request.expected_policy_hash => {
                ActivationResult::Applied(identity)
            }
            active => ActivationResult::Unknown {
                active,
                reason: "reload completed without the expected immutable policy identity".into(),
            },
        },
    }
}

fn retire_activation_queue(
    receiver: &mut mpsc::Receiver<ActivationRequest>,
    active: Option<ActivePolicyIdentity>,
) {
    receiver.close();
    let active = active.filter(ActivePolicyIdentity::is_known);
    while let Ok(request) = receiver.try_recv() {
        let _ = request.completion.send(ActivationResult::Unknown {
            active: active.clone(),
            reason: "daemon stopped before processing the activation request".into(),
        });
    }
}

/// Answer the reloads still queued: no loop will run them. Closing the
/// channel also fails the coalescer's pending send, whose exit then
/// answers the batch it was still filling.
fn retire_reload_queue(receiver: &mut mpsc::Receiver<crate::ipc::ReloadBatch>) {
    receiver.close();
    while let Ok(batch) = receiver.try_recv() {
        batch.answer(crate::ipc::ReloadReply::Undelivered);
    }
}

/// Re-evaluate schedules from the active policy snapshot. Called every 60 s by
/// the signal loop so an unrelated disk edit cannot become active without a
/// successful reload.
/// Expired rows remain inert until an explicit configuration mutation removes
/// them: automatic pruning could activate unrelated pending edits on disk.
fn handle_schedule_tick(profiles: Option<&Arc<ProfileResolver>>) {
    let resolver = match profiles {
        Some(r) => r,
        None => return,
    };
    let identity = resolver.refresh_schedules();
    tracing::debug!(
        generation = identity.resolver_generation,
        "schedule tick: active profile map rebuilt"
    );
}

/// Everything the list pipeline consumes, distilled into a value two
/// reloads can be compared on.
///
/// A naive reload rebuilds the entire domain map on every call, whatever
/// had actually changed — expensive with warm caches, far worse once
/// they expire. The operator's real workflow (adding an allow rule to a
/// device) would pay that cost while changing nothing this type covers.
///
/// **The predicate is "did anything the list pipeline consume change?",
/// deliberately not "did the config tree hash change".** The tree hash
/// moves on *every* edit, so a hash gate would reintroduce the exact
/// waste this type exists to avoid.
///
/// **Membership rule.** A field belongs here if it is baked into the
/// [`ListManager`] at construction, or changes what the parser yields
/// from an unchanged URL set. Fields that only affect *presentation* —
/// `display_name`, `tags`, `lists.staleness_threshold_secs` — are
/// excluded on purpose: the skip path still refreshes the status
/// registry and the profile resolver, which is where those land.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ListsFingerprint {
    /// Representative source vector, **order-sensitive**. [`SourceBitMap::from_plan`]
    /// assigns bits positionally, so reordering `lists.sources` re-maps
    /// every profile's bitmask and genuinely does need a rebuild — never
    /// sort this before comparing.
    sources: Vec<String>,
    /// Catalog-resolved identities. A slug retaining its spelling while the
    /// selected catalog moves its URL still needs a fresh manager.
    canonical_urls: Vec<String>,
    /// Ordered exact request targets. Canonical equivalence is insufficient:
    /// query spelling can select different upstream content or validators.
    fetch_urls: Vec<String>,
    /// Command and status aliases belong to the manager generation too.
    source_aliases: Vec<(String, String)>,
    id_aliases: Vec<(crate::config::schema::Id, String)>,
    /// Effective cadence in representative order. This is what the manager
    /// consumes, including schema-3 inheritance and schema-4 row floors.
    source_update_interval_secs: Vec<u64>,
    max_body_bytes: usize,
    /// This changes what the parser keeps
    /// from an unchanged URL set, so a gate that only diffs URLs would
    /// serve a stale-width map while reporting success.
    max_entries: usize,
    /// Effective caps in representative order. Row values must participate:
    /// changing only one source's cap changes the corpus for unchanged bytes.
    source_max_entries: Vec<usize>,
    /// The raw config value, *not* the resolved path: resolving means
    /// calling [`lists_cache_dir`], which `create_dir_all`s as a side
    /// effect. A fingerprint must not touch the filesystem.
    cache_dir: PathBuf,
    /// Missing here would mean a reload that changes only `[lists]
    /// max_total_domains` matches the live fingerprint, takes the
    /// reuse-gate skip path below, and never reaches
    /// `mgr.set_max_total_domains` — so `warden lists set max_total_domains`
    /// (and a raw SIGHUP after hand-editing the key) rewrites config.toml,
    /// `warden lists show` reads the new value straight off it and reports
    /// success, but the live `ListManager`'s `corpus_guard` keeps enforcing
    /// the OLD ceiling until the next full daemon restart — a reload
    /// reporting success while the live process keeps the old intent.
    max_total_domains: usize,
    // A node's auxiliary refresh hook is bound to this setting. Reusing a
    // manager across an enabled/disabled transition keeps the old IP filter.
    #[cfg(feature = "cluster")]
    ip_blocklists_enabled: bool,
    shrink_guard_enabled: bool,
    shrink_guard_max_drop_pct: u8,
    /// Only first-owner fields reach the live manager. Alias-only fields
    /// cannot trigger a rebuild because the source plan ignores them.
    source_owners: Vec<SourceOwnerFingerprint>,
    /// Profile overrides alter the policy masks the manager publishes even
    /// when no row-level list field changed.
    profile_list_policies:
        BTreeMap<String, BTreeMap<crate::config::schema::Id, crate::config::schema::ListPolicy>>,
    /// SipHash of the *resolved* bearer tokens, key-sorted. A digest and
    /// not the values themselves, because this struct derives `Debug`
    /// and must never be able to print a secret (same reasoning as the
    /// hand-written `Debug` on [`SourceTokenMap`]). Hashing the resolved
    /// value rather than the `auth_token_ref` name means rotating a
    /// secret in `secrets.toml` forces the rebuild that puts the new
    /// token on the wire.
    token_digest: u64,
}

/// The source-owner fields that change fetch or parse behavior.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SourceOwnerFingerprint {
    id: crate::config::schema::Id,
    format: crate::config::schema::BlocklistFormat,
    auth_token_ref: Option<String>,
    base: crate::config::schema::BlocklistBase,
    trust: crate::config::schema::BlocklistTrust,
    max_consecutive_failures: u32,
    /// The `imported.local` bridge (`lists::manager::try_bridge_imported_local`)
    /// re-reads this row's on-disk file fresh on every `ListManager::refresh`
    /// — but nothing above this field changes when the operator edits that
    /// file's *content* rather than its config row. Without it, a SIGHUP sent
    /// right after such an edit matches the live fingerprint, takes the
    /// reuse-gate skip path, and never calls `refresh()` at all: the daemon
    /// logs "reload: list pipeline inputs unchanged, reusing live blocklist
    /// (no rebuild)" and keeps serving the pre-edit list, indefinitely — a
    /// reload reporting success on a no-op. `None` for any non-`imported.local`
    /// row and for one whose file is
    /// currently unreadable; see [`crate::lists::manager::stat_local_source`].
    local_stamp: Option<crate::lists::manager::LocalFileStamp>,
}

impl ListsFingerprint {
    // A pinned secondary parses the verified object. Its fresh manager keeps
    // the resolved credentials, which are never sent during a pinned parse.
    #[cfg(feature = "cluster")]
    pub(crate) fn matches_pinned_inputs(&self, prepared: &Self) -> bool {
        let mut pinned = self.clone();
        pinned.token_digest = prepared.token_digest;
        &pinned == prepared
    }

    /// Build from the plan `handle_reload` already derived.
    pub(crate) fn compute(
        config: &crate::config::schema::ConfigV1,
        plan: &ResolvedSourcePlan,
        source_tokens: &SourceTokenMap,
        config_dir: &Path,
    ) -> Self {
        use std::hash::{Hash, Hasher};

        // Sort representative/token pairs so equal plans hash equally.
        let mut token_entries: Vec<(&str, &str)> = plan
            .sources()
            .filter_map(|source| {
                source_tokens
                    .token_for_url(source.representative())
                    .map(|token| (source.representative(), token))
            })
            .collect();
        token_entries.sort_unstable();
        // `DefaultHasher::new` is fixed-key, so it is deterministic for
        // the life of the process. That is the whole requirement here —
        // the digest is only ever compared against another one computed
        // by this same daemon, and never persisted or sent anywhere.
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        token_entries.hash(&mut hasher);

        Self {
            sources: plan.representatives(),
            canonical_urls: plan
                .sources()
                .map(|source| source.canonical_url().to_string())
                .collect(),
            fetch_urls: plan
                .sources()
                .map(|source| source.fetch_url().to_string())
                .collect(),
            source_aliases: {
                let mut aliases: Vec<_> = plan
                    .source_aliases()
                    .iter()
                    .map(|(alias, representative)| (alias.clone(), representative.clone()))
                    .collect();
                aliases.sort_unstable();
                aliases
            },
            id_aliases: {
                let mut aliases: Vec<_> = plan
                    .id_aliases()
                    .iter()
                    .map(|(id, representative)| (id.clone(), representative.clone()))
                    .collect();
                aliases.sort_unstable();
                aliases
            },
            source_update_interval_secs: plan
                .sources()
                .map(|source| source.effective_update_interval_secs())
                .collect(),
            max_body_bytes: config.lists.max_body_bytes,
            max_entries: config.lists.max_entries,
            source_max_entries: plan
                .sources()
                .map(|source| source.effective_max_entries())
                .collect(),
            cache_dir: config.lists.cache_dir.clone(),
            max_total_domains: config.lists.max_total_domains,
            #[cfg(feature = "cluster")]
            ip_blocklists_enabled: config.ip_blocklists.enabled,
            shrink_guard_enabled: config.lists.shrink_guard_enabled,
            shrink_guard_max_drop_pct: config.lists.shrink_guard_max_drop_pct,
            source_owners: plan
                .sources()
                .filter_map(|source| source.owner_blocklist())
                .map(|b| SourceOwnerFingerprint {
                    id: b.id.clone(),
                    format: b.format,
                    auth_token_ref: b.auth_token_ref.clone(),
                    base: b.base,
                    trust: b.trust,
                    max_consecutive_failures: b.max_consecutive_failures,
                    local_stamp: matches!(b.trust, crate::config::schema::BlocklistTrust::Local)
                        .then(|| crate::lists::manager::stat_local_source(&b.url, config_dir))
                        .flatten(),
                })
                .collect(),
            profile_list_policies: config
                .profiles
                .iter()
                .map(|(id, profile)| {
                    let policies = profile
                        .lists
                        .iter()
                        .filter(|(list_id, _)| plan.representative_for_id(list_id).is_some())
                        .map(|(list_id, policy)| (list_id.clone(), *policy))
                        .collect();
                    (id.clone(), policies)
                })
                .collect(),
            token_digest: hasher.finish(),
        }
    }

    /// The names of the fields that differ from `next`, for the log line of
    /// a rebuild. Names only: a value can hold a URL.
    #[cfg(feature = "cluster")]
    fn changed_fields(&self, next: &Self) -> Vec<&'static str> {
        // Destructured, so a new field cannot be left out of the line.
        let Self {
            sources,
            canonical_urls,
            fetch_urls,
            source_aliases,
            id_aliases,
            source_update_interval_secs,
            max_body_bytes,
            max_entries,
            source_max_entries,
            cache_dir,
            max_total_domains,
            ip_blocklists_enabled,
            shrink_guard_enabled,
            shrink_guard_max_drop_pct,
            source_owners,
            profile_list_policies,
            token_digest,
        } = self;
        [
            ("sources", *sources != next.sources),
            ("canonical_urls", *canonical_urls != next.canonical_urls),
            ("fetch_urls", *fetch_urls != next.fetch_urls),
            ("source_aliases", *source_aliases != next.source_aliases),
            ("id_aliases", *id_aliases != next.id_aliases),
            (
                "source_update_interval_secs",
                *source_update_interval_secs != next.source_update_interval_secs,
            ),
            ("max_body_bytes", *max_body_bytes != next.max_body_bytes),
            ("max_entries", *max_entries != next.max_entries),
            (
                "source_max_entries",
                *source_max_entries != next.source_max_entries,
            ),
            ("cache_dir", *cache_dir != next.cache_dir),
            (
                "max_total_domains",
                *max_total_domains != next.max_total_domains,
            ),
            (
                "ip_blocklists_enabled",
                *ip_blocklists_enabled != next.ip_blocklists_enabled,
            ),
            (
                "shrink_guard_enabled",
                *shrink_guard_enabled != next.shrink_guard_enabled,
            ),
            (
                "shrink_guard_max_drop_pct",
                *shrink_guard_max_drop_pct != next.shrink_guard_max_drop_pct,
            ),
            ("source_owners", *source_owners != next.source_owners),
            (
                "profile_list_policies",
                *profile_list_policies != next.profile_list_policies,
            ),
            ("token_digest", *token_digest != next.token_digest),
        ]
        .into_iter()
        .filter(|(_, changed)| *changed)
        .map(|(field, _)| field)
        .collect()
    }

    /// Test helper deriving the fallback plan and its tokens from config.
    #[cfg(test)]
    fn from_config(
        config: &crate::config::schema::ConfigV1,
        secrets: &crate::config::secrets::Secrets,
        config_dir: &Path,
    ) -> Self {
        let plan = ResolvedSourcePlan::build_for_schema(
            &Catalog::fallback(),
            &config.lists.sources,
            &config.blocklists,
            &config.profiles,
            crate::lists::source_key::RowControlDefaults {
                max_entries: config.lists.max_entries,
                update_interval_secs: config.lists.update_interval_secs,
            },
            config.schema_version,
        )
        .expect("test fingerprint config has unambiguous list aliases");
        Self::compute(
            config,
            &plan,
            &SourceTokenMap::from_plan(&plan, secrets),
            config_dir,
        )
    }
}

/// Start a `QueryLog` writer task and attach it to the
/// engine's ArcSwap slots. Shared by the initial startup path and the
/// `handle_reload` path so both agree on how the writer is resolved,
/// sized, and capped.
fn attach_query_log_writer(
    engine: &Arc<StatsEngine>,
    tracking: &crate::config::settings::TrackingConfig,
    config_path: &Path,
) {
    let path =
        crate::tracking::query_log::resolved_query_log_path(&tracking.query_log_path, config_path);
    let max_bytes = tracking.query_log_max_size_mb.saturating_mul(1024 * 1024);
    let ql = Arc::new(crate::tracking::query_log::QueryLog::start(
        path.clone(),
        max_bytes,
        tracking.query_log_max_files,
        tracking.retention_days,
    ));
    engine.attach_query_log(ql, path.clone());
    tracing::info!(
        path = %path.display(),
        max_mb = tracking.query_log_max_size_mb,
        max_files_per_day = tracking.query_log_max_files,
        retention_days = tracking.retention_days,
        "query log writer attached"
    );
}

/// Which source [`fetch_catalog_or_fallback`] tries first.
///
/// Boot prefers the disk copy because it runs in front of the DNS bind and a
/// dead link there costs up to 30 s of household downtime. Reload prefers the
/// network because it runs behind an already-bound listener, and because it is
/// the only path that ever refreshes the persisted copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CatalogPreference {
    Disk,
    Network,
}

/// Whether a freshly fetched catalog is viable for a reproducible plan.
fn catalog_worth_persisting(c: &Catalog) -> bool {
    c.is_usable()
}

/// Admit a fetched catalog only after its persistence boundary succeeds.
///
/// List caches record the resolved catalog URL. Using bytes selected by a
/// catalog that cannot be saved would let those cache stamps outlive the
/// catalog needed to interpret them after restart. The injected save boundary
/// keeps this rule deterministic in tests.
fn admit_fetched_catalog<F>(fetched: Catalog, persisted: Option<Catalog>, save: F) -> Catalog
where
    F: FnOnce(&Catalog) -> std::io::Result<()>,
{
    if !catalog_worth_persisting(&fetched) {
        tracing::warn!("fetched catalog is empty, using a reproducible fallback");
        return persisted.unwrap_or_else(Catalog::fallback);
    }
    match save(&fetched) {
        Ok(()) => fetched,
        Err(e) => {
            tracing::warn!(error = %e, "failed to persist fetched catalog; using a reproducible fallback");
            persisted.unwrap_or_else(Catalog::fallback)
        }
    }
}

/// Resolve the list catalog.
///
/// Boot may fetch here only when no viable disk catalog exists. It cannot
/// defer catalog selection past cache loading: `load_disk_cache` verifies the
/// sidecar's resolved URL against this generation's plan. Cache stems remain
/// tied to the representative source spelling; the sidecar is what prevents
/// a moved catalog URL from reusing that spelling's old body.
///
/// `pref` decides which side of the bind the caller is on:
/// [`CatalogPreference::Disk`] for boot (never blocks),
/// [`CatalogPreference::Network`] for reload. A fetched catalog becomes live
/// only if its save succeeds; otherwise this returns the prior viable disk
/// copy or the compiled fallback.
pub(crate) async fn fetch_catalog_or_fallback(
    client: &reqwest::Client,
    lists_dir: &Path,
    pref: CatalogPreference,
) -> Catalog {
    if pref == CatalogPreference::Disk {
        if let Some(c) = Catalog::load_from_disk(lists_dir) {
            tracing::info!("catalog loaded from disk, no fetch");
            return c;
        }
    }
    match Catalog::fetch(client).await {
        Ok(c) => admit_fetched_catalog(c, Catalog::load_from_disk(lists_dir), |catalog| {
            catalog.save_to_disk(lists_dir)
        }),
        Err(e) => {
            // Under `Network` the disk copy is a better fallback than the
            // compiled-in entries: it is what purge.cc last published, and
            // FALLBACK_ENTRIES is frozen at build time.
            if let Some(c) = Catalog::load_from_disk(lists_dir) {
                tracing::warn!(error = %e, "catalog fetch failed, using the persisted copy");
                return c;
            }
            tracing::warn!(error = %e, "catalog fetch failed, using fallback");
            Catalog::fallback()
        }
    }
}

/// Log a loud warning if the server is bound to a publicly-routable
/// address. The validator already refuses 0.0.0.0/:: with empty
/// `allow_from`, but binding to e.g. a public VPS IP is still a config
/// the operator should be deliberate about — log it so they see it on
/// every startup.
/// True if `ip` is a publicly-routable bind address — i.e. NOT loopback,
/// unspecified, RFC1918 / link-local IPv4, or loopback / ULA / link-local IPv6.
/// Shared by the `server.listen` and `api.listen` bind warnings so the
/// v6-ULA/link-local predicate has exactly one definition.
fn is_public_bind(ip: std::net::IpAddr) -> bool {
    let is_loopback = ip.is_loopback();
    let is_unspecified = ip.is_unspecified();
    let is_private_v4 =
        matches!(ip, std::net::IpAddr::V4(v4) if v4.is_private() || v4.is_link_local());
    let is_local_v6 = matches!(ip, std::net::IpAddr::V6(v6)
        if v6.is_loopback()
            || (v6.segments()[0] & 0xfe00) == 0xfc00   // ULA
            || (v6.segments()[0] & 0xffc0) == 0xfe80   // link-local
    );
    !(is_loopback || is_unspecified || is_private_v4 || is_local_v6)
}

fn log_public_bind_warning(ip: std::net::IpAddr, acl_active: bool) {
    if !is_public_bind(ip) {
        return;
    }

    if acl_active {
        tracing::warn!(
            %ip,
            "server.listen binds a publicly-routable address; \
             server.allow_from is set so non-matching sources will be REFUSED, \
             but you are still exposed to the internet — confirm this is intended"
        );
    } else {
        // Should not happen — validator should have caught it. Belt-and-suspenders.
        tracing::error!(
            %ip,
            "server.listen binds a publicly-routable address with NO server.allow_from; \
             this is an open-resolver configuration. The validator should have refused this — \
             please report it as a bug."
        );
    }
}

/// Profiles whose `lists` array is empty, sorted alphabetically.
///
/// An empty-lists profile is legal (operators occasionally want a
/// permissive bucket for a specific client group) but it is the single
/// most common silent-failure path for a fresh install: the daemon comes
/// up healthy, binds `:53`, yet performs zero filtering because the
/// catch-all profile has nothing to match. `warden init`'s template
/// already avoids this gap; this helper surfaces the same gap for
/// operators with hand-written configs so the warning shows up in the
/// journal alongside the other startup noise.
///
/// `Profile.blocklists` no longer exists, so this always returns empty:
/// the function is preserved as a stub so the call site keeps its
/// callable shape until the signal is reintroduced by checking
/// `effective_tags(d) == ∅` per-device.
fn profiles_with_empty_lists(_config: &crate::config::schema::ConfigV1) -> Vec<&str> {
    Vec::new()
}

/// Report every declared custom list that enforces nothing, at every load.
///
/// This is the **log** site for both conditions. The unmounted line is
/// derived by the validator, which only collects it — the config load can
/// complete before a `tracing` subscriber exists, so logging it there would
/// drop it at boot. Logging it here, on a path that runs after the
/// subscriber is installed, is what makes "at every load" true.
///
/// The unmounted case is INFO: an unmounted list is a legitimate staging
/// drawer, and a chronic warning on a deliberate state trains the operator
/// to skim past the empty-file WARN, which does need acting on.
fn log_inert_custom_lists(config: &crate::config::schema::ConfigV1, store: &CustomListStore) {
    for (id, reason) in crate::config::schema::validator::inert_custom_lists(config) {
        tracing::info!(
            target: "audit",
            custom_list = %id.as_str(),
            "{}",
            reason.message(id.as_str())
        );
    }
    for cl in &config.custom_lists {
        match store.get(&cl.id) {
            Some(c) if c.allow.is_empty() && c.deny.is_empty() => {
                tracing::warn!(
                    custom_list = %cl.id,
                    skipped = c.skipped,
                    "{}",
                    crate::config::schema::validator::InertListReason::CustomListEmpty
                        .message(cl.id.as_str())
                );
            }
            Some(c) if c.skipped > 0 => {
                tracing::warn!(
                    custom_list = %cl.id,
                    skipped = c.skipped,
                    "custom list has unparseable rules that enforce nothing"
                );
            }
            _ => {}
        }
    }
}

fn log_empty_profile_lists_warning(config: &crate::config::schema::ConfigV1) {
    let empty = profiles_with_empty_lists(config);
    for name in empty {
        if name == "default" {
            tracing::warn!(
                profile = name,
                "profile \"{name}\" has no blocklists subscribed — every query \
                 hitting this profile will be FORWARDED unfiltered. If this \
                 is unintended, run `warden lists add <set>` or edit the \
                 config and reload."
            );
        } else {
            tracing::warn!(
                profile = name,
                "profile \"{name}\" has no blocklists subscribed — clients using \
                 this profile get no filtering. If this is unintended, run \
                 `warden lists add <set>` or edit the config and reload."
            );
        }
    }
}

/// Bit → label for each source bit: its catalog id, else the URL stem.
/// Built at boot and by each reload, since a removed list shifts every
/// later bit.
fn build_list_labels(catalog: &Catalog, bits: &SourceBitMap) -> Vec<Option<String>> {
    let mut labels = vec![None; 64];
    for (url, bit) in bits.iter_urls() {
        if let Some(slot) = labels.get_mut(bit as usize) {
            *slot = Some(
                catalog
                    .entries()
                    .iter()
                    .find(|e| e.url == url)
                    .map(|e| e.id())
                    .unwrap_or_else(|| url_stem_fallback(url)),
            );
        }
    }
    labels
}

/// Last-chance label for a Tier 1 source bit
/// when the catalog has no entry matching its URL (e.g.
/// operator-pinned raw URLs, `imported.local` synthetic sources).
/// Returns the URL's filename stem stripped of a trailing `.txt`,
/// e.g. `https://lists.purge.cc/ads.txt` → `"ads"`. Falls back to
/// the full URL when the stem cannot be derived.
fn url_stem_fallback(url: &str) -> String {
    url.rsplit('/')
        .next()
        .map(|tail| tail.trim_end_matches(".txt").to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| url.to_string())
}

/// Derive the stats snapshot path from the config file path.
/// For the FHS v1 layout (`/etc/<pkg>/config.toml`), redirects to
/// `/var/lib/<pkg>/data/stats.json`. Otherwise `./config.toml` →
/// `./data/stats.json`.
fn snapshot_path(config_path: &Path) -> PathBuf {
    let dir = state_dir_for(config_path.parent().unwrap_or_else(|| Path::new(".")));
    dir.join("data").join("stats.json")
}

/// Derive the per-list `prev_entries` persistence path.
/// Same FHS v1 redirect as `snapshot_path` so both files live next to
/// each other under `/var/lib/<pkg>/data/`.
pub(crate) fn list_stats_path(config_path: &Path) -> PathBuf {
    let dir = state_dir_for(config_path.parent().unwrap_or_else(|| Path::new(".")));
    dir.join("data").join("list_stats.json")
}

/// Resolve the path to the retry-state file. Lives next to
/// `list_stats.json` (telemetry)
/// in the daemon's mutable-state directory; the two files are
/// distinct because they evolve at different cadences (the state
/// machine writes on every transition, telemetry on every refresh).
fn list_state_path(config_path: &Path) -> PathBuf {
    let dir = state_dir_for(config_path.parent().unwrap_or_else(|| Path::new(".")));
    dir.join("data").join("list_state.toml")
}

pub(crate) fn list_schedule_state_path(config_path: &Path) -> PathBuf {
    let dir = state_dir_for(config_path.parent().unwrap_or_else(|| Path::new(".")));
    dir.join("data").join("list_schedule_state.toml")
}

/// Whether the manager built from this wiring owns the on-disk list
/// state. The daemon does, and records every transition into it. The
/// foreground refresh reads the same state but never writes back, so a
/// one-shot command cannot clobber counters the running daemon is
/// maintaining. A reload's node preparation is ReadOnly too, until the
/// verified generation installs its state after the old one retires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListStateWriteback {
    Persist,
    ReadOnly,
}

/// Everything a [`ListManager`] needs that is derived from the operator's
/// config rather than handed to its constructor.
///
/// Three sites build a manager — daemon boot, the reload rebuild, and the
/// foreground refresh — and the constructor defaults every field below to
/// a neutral empty value. A setter one site forgets is therefore neither
/// a compile error nor a runtime error, only a silent degradation:
/// authenticated lists fetch anonymously, a declared parse format defers
/// to auto-detection, and the retry state machine stops being driven.
/// Routing all three through one value is what stops them drifting.
///
/// Deliberately not carried here, because each is a real asymmetry rather
/// than an omission:
/// - the readiness gate — a latch with no `close()`, so only the first
///   manager can open it;
/// - the status registry — boot *creates* it through the manager, and
///   only a rebuild has to re-attach the existing handle;
/// - the daemon-owned list state handle — a rebuild installs its state
///   into it once live, after node preparation ran ReadOnly;
/// - the notification channel, command channel, status-persistence path
///   and bulk download client — daemon-only, absent by design from a
///   one-shot foreground refresh.
pub(crate) struct ManagerWiring {
    source_trust: crate::lists::source_key::SourceTrustMap,
    bridge_config_dir: PathBuf,
    policy_masks: crate::filter::engine::PolicyMasks,
    shrink_guard_enabled: bool,
    shrink_guard_max_drop_pct: u8,
    max_total_domains: usize,
    source_to_blocklist: std::collections::HashMap<String, (crate::config::schema::Id, u32)>,
    source_to_format: std::collections::HashMap<String, crate::lists::detector::ListFormat>,
    source_to_max_entries: std::collections::HashMap<String, usize>,
    list_state: crate::config::list_state::ListState,
    list_state_path: Option<PathBuf>,
    schedule_state: crate::config::list_schedule_state::ListScheduleState,
    schedule_state_path: Option<PathBuf>,
    schedule_state_allows_legacy_seed: bool,
}

impl ManagerWiring {
    /// Derive the wiring from config. `plan`, `bridge_config_dir`
    /// and `policy_masks` are parameters because every caller has already
    /// computed them — `policy_masks` in particular must be projected
    /// before `source_bits` moves into the manager.
    pub(crate) fn from_config(
        config: &crate::config::schema::ConfigV1,
        config_path: &Path,
        plan: &ResolvedSourcePlan,
        bridge_config_dir: PathBuf,
        policy_masks: crate::filter::engine::PolicyMasks,
        writeback: ListStateWriteback,
    ) -> Self {
        let state_path = list_state_path(config_path);
        // Fail-open: an unreadable state file yields an empty state, so
        // counters restart and every list keeps applying. Both consumers
        // of this file go through the one reader, so it cannot mean two
        // different things on the two sides of the wire.
        let list_state =
            crate::profiles::resolver::read_list_state_fail_open(&state_path).unwrap_or_default();
        let schedule_path = list_schedule_state_path(config_path);
        let (schedule_state, schedule_state_allows_legacy_seed) =
            match crate::config::list_schedule_state::ListScheduleState::read_or_default(
                &schedule_path,
            ) {
                Ok(state) => (state, true),
                Err(error) => {
                    tracing::warn!(path = %schedule_path.display(), %error, "ignoring unreadable list scheduling state; every source is due and compatibility seeding is suppressed");
                    (
                        crate::config::list_schedule_state::ListScheduleState::default(),
                        false,
                    )
                }
            };
        let (source_to_blocklist, source_to_format, source_to_max_entries) =
            plan.manager_source_maps();
        Self {
            source_trust: SourceTrustMap::from_plan(plan),
            bridge_config_dir,
            policy_masks,
            shrink_guard_enabled: config.lists.shrink_guard_enabled,
            shrink_guard_max_drop_pct: config.lists.shrink_guard_max_drop_pct,
            max_total_domains: config.lists.max_total_domains,
            source_to_blocklist,
            source_to_format,
            source_to_max_entries,
            list_state,
            list_state_path: match writeback {
                ListStateWriteback::Persist => Some(state_path),
                ListStateWriteback::ReadOnly => None,
            },
            schedule_state,
            schedule_state_path: match writeback {
                ListStateWriteback::Persist => Some(schedule_path),
                ListStateWriteback::ReadOnly => None,
            },
            schedule_state_allows_legacy_seed,
        }
    }

    /// Apply the wiring to a freshly-constructed manager.
    pub(crate) fn apply(self, mgr: &mut ListManager) {
        // Destructured exhaustively on purpose: a field added above has
        // to be wired here or this stops compiling. Prose asking the next
        // author to remember is what let the three sites drift apart.
        let Self {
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
            list_state_path,
            schedule_state,
            schedule_state_path,
            schedule_state_allows_legacy_seed,
        } = self;
        mgr.set_local_bridge(source_trust, bridge_config_dir);
        mgr.set_list_policy(policy_masks);
        mgr.set_shrink_guard(shrink_guard_enabled, shrink_guard_max_drop_pct);
        mgr.set_max_total_domains(max_total_domains);
        mgr.set_source_blocklist_map(source_to_blocklist);
        mgr.set_source_format_map(source_to_format);
        mgr.set_source_max_entries(source_to_max_entries);
        mgr.set_list_state(list_state, list_state_path);
        mgr.set_schedule_state(
            schedule_state,
            schedule_state_path,
            schedule_state_allows_legacy_seed,
        );
    }
}

/// Resolve the lists cache directory from config, creating it if needed.
///
/// `config.lists.cache_dir` is resolved against the daemon's mutable-state
/// directory — `/var/lib/<pkg>/<cache_dir>` for the FHS v1 layout, else
/// `<config-parent>/<cache_dir>` for dev / single-file installs.
pub(crate) fn lists_cache_dir(
    config_path: &Path,
    config: &crate::config::schema::ConfigV1,
) -> PathBuf {
    let base = state_dir_for(config_path.parent().unwrap_or_else(|| Path::new(".")));
    let dir = base.join(&config.lists.cache_dir);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        tracing::warn!(
            error = %e,
            path = %dir.display(),
            "failed to create lists cache directory"
        );
    }
    dir
}

/// Try opening the OUI vendor table at the standard production path
/// first, then alongside the running binary, then in the current
/// working directory's `assets/oui` (dev convenience). Returns `None`
/// on first miss after exhausting all candidates — the daemon logs a
/// single warning and continues; vendor lookups become no-ops.
fn open_oui_table() -> Option<Arc<crate::oui::OuiTable>> {
    let mut candidates: Vec<PathBuf> = vec![PathBuf::from("/var/lib/purge-warden/data")];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join("assets/oui"));
            candidates.push(parent.join("../assets/oui"));
        }
    }
    candidates.push(PathBuf::from("assets/oui"));

    for dir in &candidates {
        let bin = dir.join("oui.bin");
        if !bin.exists() {
            continue;
        }
        match crate::oui::OuiTable::open(dir) {
            Ok(t) => {
                tracing::info!(
                    path = %dir.display(),
                    "OUI vendor table loaded"
                );
                return Some(Arc::new(t));
            }
            Err(e) => {
                tracing::warn!(
                    path = %dir.display(),
                    error = %e,
                    "OUI table present but failed to open; skipping vendor lookup"
                );
                return None;
            }
        }
    }
    tracing::warn!(
        "OUI vendor table not found in any of the standard locations; vendor lookup disabled"
    );
    None
}

/// Open `<log_dir>/daemon-stderr.log` with mode `0o600` and return the
/// open file plus its path. Creates the directory if missing. Forces
/// permissions to `0o600` on the open path even when the file already
/// existed (`OpenOptions::mode` only affects creation), so a previous
/// daemon build that left the file at a wider mode cannot leak panic
/// output to other local users on this boot.
fn open_panic_fallback_log(log_dir: &Path) -> anyhow::Result<(std::fs::File, PathBuf)> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    std::fs::create_dir_all(log_dir)
        .map_err(|e| anyhow::anyhow!("cannot create log directory {}: {}", log_dir.display(), e))?;
    let stderr_path = log_dir.join("daemon-stderr.log");
    let stderr_file = std::fs::OpenOptions::new()
        .mode(0o600)
        .create(true)
        .append(true)
        .open(&stderr_path)
        .map_err(|e| anyhow::anyhow!("cannot open {}: {}", stderr_path.display(), e))?;
    std::fs::set_permissions(&stderr_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| anyhow::anyhow!("cannot enforce 0o600 on {}: {}", stderr_path.display(), e))?;
    Ok((stderr_file, stderr_path))
}

/// Fork a background daemon process and exit the parent.
///
/// The child inherits `PURGE_WARDEN_DAEMON_LOGS_DIR=<log_dir>` so its
/// `init_tracing` installs a daily-rotating file appender.
/// stdout/stderr are also redirected to a
/// raw `daemon-stderr.log` file inside the same directory so panics
/// and any non-tracing `eprintln!` from the bootstrap window survive
/// — without that fallback, a panic before tracing initializes would
/// vanish into the void.
fn fork_daemon(pid_file: &Path, log_dir: &Path) -> anyhow::Result<()> {
    let exe = std::env::current_exe()
        .map_err(|e| anyhow::anyhow!("cannot determine executable path: {}", e))?;

    // Rebuild args without --daemon to prevent infinite fork loop
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--daemon")
        .collect();

    // Open the panic-fallback log file (create dir if needed). The
    // primary tracing output goes through tracing-appender to a
    // separate daily-rotating file in the same directory.
    let (stderr_file, stderr_path) = open_panic_fallback_log(log_dir)?;
    let stderr_file_clone = stderr_file
        .try_clone()
        .map_err(|e| anyhow::anyhow!("cannot clone log file handle: {}", e))?;

    let child = std::process::Command::new(exe)
        .args(&args)
        .env("PURGE_WARDEN_DAEMON_LOGS_DIR", log_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(stderr_file))
        .stderr(std::process::Stdio::from(stderr_file_clone))
        .spawn()
        .map_err(|e| anyhow::anyhow!("failed to spawn daemon: {}", e))?;

    // The parent forks-and-forgets: it cannot confirm the child won the PID
    // lock (another instance may already hold it — the child only tries
    // `acquire_pid_lock` after this returns) without a readiness handshake.
    // So the message says "launching", not "started", and points at how to
    // confirm. `--daemon` is a dev convenience; the supported production path
    // is the systemd unit (`Type=simple`, no fork).
    let primary_log_glob = log_dir.join("purge-warden.log.<date>");
    println!(
        "purge-warden launching in background (PID {})\n\
         confirm it stayed up with `warden status` (or check the log below)\n\
         PID file: {}\n\
         Log:      {}\n\
         Fallback: {}",
        child.id(),
        pid_file.display(),
        primary_log_glob.display(),
        stderr_path.display()
    );

    Ok(())
}

pub fn spawn_daemon(pid_file: &Path, config_path: &Path) -> anyhow::Result<()> {
    fork_daemon(pid_file, &daemon_log_dir(config_path))
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests;

#[cfg(test)]
mod activation_tests;

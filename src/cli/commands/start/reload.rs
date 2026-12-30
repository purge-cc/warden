//! Apply a changed configuration to the running daemon.
//!
//! **Entry point:** [`handle_reload`] runs one reload. `signal_loop` in
//! `start.rs` calls it for a SIGHUP, for a reload over IPC and for an activation
//! of operator rules.
//!
//! **Belongs here:** what only a reload uses: the checks, the list rebuild or its
//! reuse, the publication and the audit record. Code that the boot also uses is
//! in `start.rs`.
//!
//! **Must hold:** [`publish_reload`] keeps this order: the runtime consumers, the
//! policy in the resolver, the copy for the next boot, the peers. The resolver
//! publishes the policy identity, which says that the consumers are live. The peers
//! wait for the attempt to refresh the copy. If it fails, the previous copy stays in
//! use and the peers still get the policy. Each verdict attempts one audit record.
//! No `.await` follows, so a stop cannot come between that and the new hash.
//!
//! **Tests:** `cargo test --lib cli::commands::start` and
//! `cargo test --test uor8_daemon_e2e`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::config::audit::{AuditEvent, AuditRecord, AuditResult, AuditWriter};
use crate::config::last_good;
use crate::config::secrets;
use crate::dns::cache::DnsCache;
use crate::dns::handler::SecurityLayer;
use crate::filter::engine::FilterEngine;
use crate::filter::operator_rules::CompiledOperatorRules;
use crate::ipc::socket_server::ListManagerEndpoint;
use crate::lists::catalog::Catalog;
use crate::lists::manager::{ListManager, ListManagerTask, RefreshMode};
use crate::lists::source_key::{ResolvedSourcePlan, SourceBitMap, SourceTokenMap};
use crate::lists::status::{CycleOutcome, ListStatusRegistry};
use crate::operator_rules::activation::{new_daemon_instance_id, ActivePolicyIdentity};
use crate::profiles::ProfileResolver;
use crate::tracking::StatsEngine;
use crate::upstream::ReloadableUpstream;

use super::{
    attach_query_log_writer, build_list_labels, capture_operator_policy, check_cluster_build,
    check_dnssec_build, config_declares_list_sources, fetch_catalog_or_fallback,
    install_bulk_download_client, list_schedule_state_path, list_state_path, list_stats_path,
    lists_cache_dir, log_empty_profile_lists_warning, modern_primary_auxiliary, parse_allow_from,
    rejects_declared_empty_plan, AuditWarningEmission, CapturedOperatorPolicy, CatalogPreference,
    ClusterReloadHandle, ListStateWriteback, ListsFingerprint, ManagerWiring,
    RestartOnlyRuntimeFingerprint,
};
#[cfg(feature = "cluster")]
use super::{bulk_list_client_or, nodes_runtime};

#[derive(Clone, Copy)]
pub(super) struct RuntimeReloadContext<'a> {
    pub(super) client: &'a reqwest::Client,
    pub(super) upstream: &'a Arc<ReloadableUpstream>,
    pub(super) cache: &'a DnsCache,
    pub(super) restart_only: &'a RestartOnlyRuntimeFingerprint,
    pub(super) list_state: &'a Arc<std::sync::Mutex<crate::config::list_state::ListState>>,
    #[cfg(feature = "cluster")]
    pub(super) node_ip_filter: Option<&'a Arc<crate::filter::ip_filter::IpFilter>>,
    #[cfg(feature = "cluster")]
    pub(super) node_observe: Option<&'a Arc<crate::cluster::ClusterObserve>>,
    #[cfg(feature = "cluster")]
    pub(super) node_pair_provider: &'a Arc<nodes_runtime::RuntimeActivePairProvider>,
    pub(super) api_listener: &'a Arc<crate::api::listener::ApiListener>,
    pub(super) api_listener_failed: &'a std::sync::atomic::AtomicBool,
    pub(super) hub: &'a Arc<crate::mcp::hub::Hub>,
    /// Bit → label snapshot IPC and HTTP read; a reload stores the labels
    /// of the bit map it installs.
    pub(super) list_labels: &'a Arc<arc_swap::ArcSwap<Vec<Option<String>>>>,
    /// Set while this process serves the last good copy.
    pub(super) serving_last_known_good: &'a std::sync::atomic::AtomicBool,
    /// Set when this process leaves the copy and still owes a restart.
    pub(super) restart_due: &'a std::sync::atomic::AtomicBool,
    /// This process booted on the copy, so it never started the Nodes runtime.
    #[cfg(feature = "cluster")]
    pub(super) booted_on_copy: bool,
}

/// What the daemon hands to every reload. A reload can store into the shared
/// cells here, but it replaces none of them.
#[derive(Clone, Copy)]
pub(super) struct ReloadInputs<'a> {
    pub(super) config_path: &'a Path,
    /// The hardened client for catalog and list downloads (see
    /// `http_client::build_bulk_list_client`).
    pub(super) list_client: &'a reqwest::Client,
    pub(super) runtime_reload: Option<RuntimeReloadContext<'a>>,
    pub(super) filter: &'a Arc<FilterEngine>,
    pub(super) profiles: Option<&'a Arc<ProfileResolver>>,
    pub(super) candidate_runtime: &'a Arc<crate::operator_rules::PolicyCandidateRuntime>,
    pub(super) audit_writer: &'a AuditWriter,
    pub(super) api_token_hash: &'a Arc<arc_swap::ArcSwap<Option<String>>>,
    pub(super) acl_handle: &'a Arc<arc_swap::ArcSwapOption<Vec<crate::config::cidr::Cidr>>>,
    pub(super) stats: Option<&'a Arc<StatsEngine>>,
    pub(super) list_status_registry: Option<&'a Arc<ListStatusRegistry>>,
    pub(super) notification_tx:
        &'a tokio::sync::broadcast::Sender<crate::ipc::protocol::IpcNotification>,
    pub(super) list_cmd_tx_swap: &'a Arc<arc_swap::ArcSwap<ListManagerEndpoint>>,
    pub(super) cluster_state: ClusterReloadHandle<'a>,
    pub(super) security: Option<&'a Arc<SecurityLayer>>,
}

/// What one reload leaves for the next one, and for the shutdown.
#[derive(Default)]
pub(super) struct ReloadState {
    pub(super) refresh_handle: Option<ListManagerTask>,
    pub(super) lists_fingerprint: Option<ListsFingerprint>,
    /// Files and tree hash of the live config, for the next audit record.
    pub(super) current_files: Vec<PathBuf>,
    pub(super) current_hash: Option<String>,
}

fn publish_active_policy(
    profiles: Option<&Arc<ProfileResolver>>,
    config: &crate::config::schema::ConfigV1,
    compiled: Arc<CompiledOperatorRules>,
    identity: ActivePolicyIdentity,
    cluster_state: ClusterReloadHandle<'_>,
) {
    // The map holds the whole `[local_dns]` section, the profile records and
    // the device names, so a query never sees only a part of an edit to them.
    let active_identity = profiles.map(|resolver| {
        resolver.swap_with_operator_rules_and_policy_identity(config, compiled, identity)
    });

    #[cfg(not(feature = "cluster"))]
    let _ = (active_identity, cluster_state);

    #[cfg(feature = "cluster")]
    if let (Some(state), Some(identity)) = (cluster_state, active_identity) {
        state.set_primary_active_identity(identity);
    }
}

/// A reload that passed every check, for [`publish_reload`].
pub(super) struct PreparedReload<'a> {
    pub(super) config: &'a crate::config::schema::ConfigV1,
    pub(super) upstream: Option<crate::upstream::PreparedUpstream>,
    pub(super) acl: Option<Arc<Vec<crate::config::cidr::Cidr>>>,
    pub(super) listener: Option<ListenerChange>,
    pub(super) compiled: Arc<CompiledOperatorRules>,
    pub(super) identity: ActivePolicyIdentity,
    pub(super) policy_snapshot: Option<crate::config::policy_revision::PolicyRevisionSnapshot>,
    #[cfg(feature = "cluster")]
    pub(super) cluster: Option<crate::cluster::state::PreparedPolicyArtifact>,
}

/// Make a prepared reload live, once its lists are. The peers get the policy
/// last: after it serves here, and after the attempt to refresh the copy that a
/// restart boots on. If that fails, the previous copy stays in use and the peers
/// still get the policy. Returns why the API listener did not change, or the
/// restart note.
pub(super) async fn publish_reload(
    inputs: ReloadInputs<'_>,
    prepared: PreparedReload<'_>,
) -> Option<String> {
    let PreparedReload {
        config,
        upstream,
        acl,
        listener,
        compiled,
        identity,
        policy_snapshot,
        #[cfg(feature = "cluster")]
        cluster,
    } = prepared;
    let refused = install_runtime_reload(inputs, config, upstream, acl, listener).await;
    publish_active_policy(
        inputs.profiles,
        config,
        compiled,
        identity,
        inputs.cluster_state,
    );
    last_good::refresh(
        inputs.config_path,
        policy_snapshot,
        inputs.list_status_registry,
    )
    .await;
    #[cfg(feature = "cluster")]
    install_cluster_policy(inputs.cluster_state, cluster);
    refused
}

async fn install_runtime_reload(
    inputs: ReloadInputs<'_>,
    config: &crate::config::schema::ConfigV1,
    prepared_upstream: Option<crate::upstream::PreparedUpstream>,
    prepared_acl: Option<Arc<Vec<crate::config::cidr::Cidr>>>,
    prepared_listener: Option<ListenerChange>,
) -> Option<String> {
    // Install only after the list pipeline has either completed or proved it
    // can be reused. An activation identity published after this function
    // therefore describes every live reloadable consumer, not a candidate
    // that can still fail in the long-running list preparation phase.
    if let (Some(context), Some(prepared)) = (inputs.runtime_reload, prepared_upstream) {
        context.upstream.install(prepared);
        // Resident entries are removed before activation is acknowledged.
        // Pre-swap misses and prefetches carry their generation into the
        // cache and evict a completed fill if this swap superseded it. That
        // check stays on the miss path; ordinary cache hits pay nothing.
        context.cache.clear().await;
    }

    if let Some(engine) = inputs.stats {
        apply_query_log_reload(engine, &config.tracking, inputs.config_path);
    }

    // Only parameters of already-built checkers reload. Their enabled
    // topology is part of RestartOnlyRuntimeFingerprint, because rebuilding
    // a checker here would reset live rate counters.
    if let Some(sec) = inputs.security {
        if let Some(td) = sec.tunneling.as_ref() {
            td.set_params(&config.security.tunneling);
        }
        if let Some(rl) = sec.rate_limiter.as_ref() {
            rl.set_params(&config.security.rate_limit);
        }
        if let Some(rrl) = sec.rrl.as_ref() {
            rrl.set_params(&config.security.rrl);
        }
    }

    inputs
        .api_token_hash
        .store(Arc::new(config.api.token_hash.clone()));
    let acl_count = prepared_acl.as_ref().map_or(0, |cidrs| cidrs.len());
    inputs.acl_handle.store(prepared_acl);
    tracing::info!(count = acl_count, "server.allow_from ACL reloaded");
    let context = inputs.runtime_reload?;
    let leaving_copy = context
        .serving_last_known_good
        .load(std::sync::atomic::Ordering::Relaxed);
    // Before the commit: from there an agent can record its use.
    if leaving_copy {
        context.hub.release_saves();
    }
    let refused = commit_and_record_api_listener(
        prepared_listener,
        context.api_listener,
        context.api_listener_failed,
        &config.api,
    )
    .await;
    if !leaving_copy {
        return refused;
    }
    // SIGHUP and the activation arm have no client for the note below, and
    // both sections are restart-only, so a later reload cannot change this.
    tracing::warn!("{}", crate::health::RESTART_DUE_SENTENCE);
    if config.cluster.enabled || config.ip_blocklists.enabled {
        context
            .restart_due
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
    // The reload answers Applied from here on.
    context
        .serving_last_known_good
        .store(false, std::sync::atomic::Ordering::Relaxed);
    tracing::info!("the config on disk applied: the last good copy no longer serves");
    #[cfg(feature = "cluster")]
    let refused = {
        let note = format!(
            "{}: this daemon booted on the last good copy. Run \
             `systemctl restart purge-warden` to bring them up.",
            crate::ipc::errors::RELOAD_NODES_RESTART
        );
        Some(refused.map_or_else(|| note.clone(), |reason| format!("{reason}. {note}")))
    };
    refused
}

/// The listener half of a reload, from its prepare to its commit.
// One per reload and never stored, so the large variant costs nothing.
#[allow(clippy::large_enum_variant)]
pub(super) enum ListenerChange {
    Prepared(crate::api::listener::PreparedListener),
    /// The prepare failed while nothing was served, as after a failed start
    /// at boot. Rejecting the reload would protect nothing, so the rest of
    /// it applies, its record carries this error, and it answers success
    /// with that reason.
    NotStarted(String),
}

/// `Err` rejects the reload, so a listener that was serving keeps its last
/// config. Read before the prepare, which can stop the old socket.
pub(super) async fn prepare_api_listener(
    listener: &crate::api::listener::ApiListener,
    api: &crate::config::settings::ApiConfig,
) -> anyhow::Result<ListenerChange> {
    let serving = listener.status().endpoint.is_some();
    match listener.prepare(api).await {
        Ok(prepared) => Ok(ListenerChange::Prepared(prepared)),
        Err(error) if !serving => Ok(ListenerChange::NotStarted(format!("{error:#}"))),
        Err(error) => Err(error),
    }
}

/// Commit the listener a reload prepared. A refused commit comes after the
/// rest of the reload is live and applies the gate values, but not the
/// move or the certificate swap. The refusal is logged once here and
/// returned for the reload's audit record, and so is a prepare that failed
/// while nothing was served.
pub(super) async fn commit_api_listener(prepared: Option<ListenerChange>) -> Option<String> {
    use crate::ipc::errors::{RELOAD_API_NOT_STARTED, RELOAD_REST_APPLIED};
    let refusal = match prepared? {
        ListenerChange::Prepared(prepared) => {
            let error = prepared.commit().await.err()?;
            format!(
                "API listener change not applied: {error:#}. {RELOAD_REST_APPLIED}, \
                 [api] mcp_enabled, allow_from and the agent credentials included"
            )
        }
        ListenerChange::NotStarted(error) => format!(
            "{RELOAD_API_NOT_STARTED}: {error}. {RELOAD_REST_APPLIED}, \
             the agent credentials included"
        ),
    };
    tracing::error!("{refusal}");
    Some(refusal)
}

/// [`commit_api_listener`], then record whether that left nothing served,
/// for the health model and the retry. A success with nothing served is a
/// config with the API off. A refused commit with the old socket still
/// served keeps the old config for the retry: that one runs.
pub(super) async fn commit_and_record_api_listener(
    prepared: Option<ListenerChange>,
    listener: &crate::api::listener::ApiListener,
    failed: &std::sync::atomic::AtomicBool,
    api: &crate::config::settings::ApiConfig,
) -> Option<String> {
    let refused = commit_api_listener(prepared).await;
    let served = listener.status().endpoint.is_some();
    if refused.is_none() || !served {
        listener.remember_accepted(api);
    }
    failed.store(
        refused.is_some() && !served,
        std::sync::atomic::Ordering::Relaxed,
    );
    refused
}

#[cfg(feature = "cluster")]
pub(super) async fn prepare_cluster_policy(
    config_path: &Path,
    cluster_state: ClusterReloadHandle<'_>,
    snapshot: Option<Arc<crate::cluster::artifact::PolicySnapshot>>,
) -> anyhow::Result<Option<crate::cluster::state::PreparedPolicyArtifact>> {
    let (Some(state), Some(snapshot)) = (cluster_state, snapshot) else {
        return Ok(None);
    };
    let state = Arc::clone(state);
    let master = config_path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let guard = crate::config::write_lock::acquire_for_migration(&master)?;
        state.prepare_policy(&guard, snapshot).map(Some)
    })
    .await?
}

#[cfg(feature = "cluster")]
fn install_cluster_policy(
    cluster_state: ClusterReloadHandle<'_>,
    prepared: Option<crate::cluster::state::PreparedPolicyArtifact>,
) {
    if let (Some(state), Some(prepared)) = (cluster_state, prepared) {
        state.install_policy(prepared);
    }
}

/// The reuse gate's predicate, isolated from `handle_reload` so it can
/// be exercised without standing up a daemon — the rebuild branch it
/// guards puts `lists.purge.cc` on the wire, so the only way to test
/// both directions offline is at this seam.
///
/// `live_refresh` is whether a refresh loop — and therefore a live
/// [`ListManager`] — actually exists to be reused. A finished task is not
/// live even while its handle is still `Some`: treating it as reusable would
/// leave the daemon with a stale map and no future refreshes. It is ANDed
/// rather than assumed: with no live loop, a matching fingerprint would
/// otherwise "reuse" a manager that is not there, leaving the daemon
/// with a stale map and nothing refreshing it. Every uncertain case
/// resolves to `false`, i.e. rebuild.
pub(super) fn should_reuse_live_lists(
    live_refresh: bool,
    live: Option<&ListsFingerprint>,
    next: &ListsFingerprint,
) -> bool {
    live_refresh && live == Some(next)
}

pub(super) fn has_live_list_manager(task: Option<&ListManagerTask>) -> bool {
    task.is_some_and(|task| !task.is_finished())
}

/// The inputs of a node reload's policy rebind, each true when it allows the
/// rebind. One false input sends the reload to a full rebuild, and the
/// rebuild log line prints them all.
#[cfg(feature = "cluster")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NodeRebindGate {
    runtime: bool,
    ip_lists_off: bool,
    live_manager: bool,
    live_fingerprint: bool,
    fingerprint_unchanged: bool,
    enrollment_artifact: bool,
    manager_running: bool,
}

#[cfg(feature = "cluster")]
impl NodeRebindGate {
    /// The first false input, or `None` when the rebind may run.
    pub(super) fn closed_by(&self) -> Option<&'static str> {
        let Self {
            runtime,
            ip_lists_off,
            live_manager,
            live_fingerprint,
            fingerprint_unchanged,
            enrollment_artifact,
            manager_running,
        } = *self;
        [
            ("runtime", runtime),
            ("ip_lists_off", ip_lists_off),
            ("live_manager", live_manager),
            ("live_fingerprint", live_fingerprint),
            ("fingerprint_unchanged", fingerprint_unchanged),
            ("enrollment_artifact", enrollment_artifact),
            ("manager_running", manager_running),
        ]
        .into_iter()
        .find(|(_, allows)| !allows)
        .map(|(input, _)| input)
    }
}

/// Read the gate. This covers primaries, secondaries, legacy cluster configs
/// and standalone hosts alike. A secondary also needs the live manager to
/// accept its received manifest, or it rebuilds.
#[cfg(feature = "cluster")]
pub(super) fn node_rebind_gate(
    config: &crate::config::schema::ConfigV1,
    runtime_available: bool,
    live_manager: bool,
    live: Option<&ListsFingerprint>,
    next: &ListsFingerprint,
    enrollment_artifact: bool,
    manager_running: bool,
) -> NodeRebindGate {
    NodeRebindGate {
        runtime: runtime_available,
        ip_lists_off: !config.ip_blocklists.enabled,
        live_manager,
        live_fingerprint: live.is_some(),
        fingerprint_unchanged: live == Some(next),
        enrollment_artifact,
        manager_running,
    }
}

/// After a failed rebind commit, show the activation proof again only when
/// the store still names the pair that was active before the commit.
#[cfg(feature = "cluster")]
pub(super) fn rebind_left_pair_unchanged(
    before: Option<&str>,
    after: anyhow::Result<Option<String>>,
) -> bool {
    after.is_ok_and(|active| active.as_deref() == before)
}

/// What one reload did, for the signal loop and for the caller that asked.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReloadVerdict {
    /// The new config is live. `refused` holds the API listener change that
    /// did not apply while the rest did.
    Applied {
        has_schedules: bool,
        refused: Option<String>,
    },
    /// The config was refused; the text is the one in the audit record.
    Rejected(String),
}

impl ReloadVerdict {
    /// The schedule-tick gate of the accepted config; `None` keeps the gate.
    pub(super) fn has_schedules(&self) -> Option<bool> {
        match self {
            Self::Applied { has_schedules, .. } => Some(*has_schedules),
            Self::Rejected(_) => None,
        }
    }

    /// The answer for the callers: a listener change that did not apply
    /// is a rejection, though the rest of the reload is live. A listener
    /// that serves nothing kept no old config, so that reload applied.
    /// A note on the restart that is due applied too.
    pub(super) fn reply(self) -> crate::ipc::ReloadReply {
        match self {
            Self::Applied { refused: None, .. } => crate::ipc::ReloadReply::Applied,
            Self::Applied {
                refused: Some(reason),
                ..
            } if reason.starts_with(crate::ipc::errors::RELOAD_API_NOT_STARTED)
                || reason.starts_with(crate::ipc::errors::RELOAD_NODES_RESTART) =>
            {
                crate::ipc::ReloadReply::AppliedWithoutApi(reason)
            }
            Self::Applied {
                refused: Some(reason),
                ..
            }
            | Self::Rejected(reason) => crate::ipc::ReloadReply::Rejected(reason),
        }
    }
}

/// Reject a reload: one audit record and a closed cycle, with the previous
/// policy still active.
pub(super) fn reject_reload(
    inputs: ReloadInputs<'_>,
    state: &ReloadState,
    invoker_uid: Option<u32>,
    error: impl std::fmt::Display,
) -> anyhow::Result<ReloadVerdict> {
    let reason = error.to_string();
    let record = AuditRecord::new(AuditEvent::Reload, AuditResult::Rejected)
        .with_uid(invoker_uid)
        .with_files(state.current_files.iter())
        .with_pre_hash(state.current_hash.clone())
        .with_post_hash(state.current_hash.clone())
        .with_errors([reason.clone()]);
    if let Err(write_error) = inputs.audit_writer.append(&record) {
        tracing::warn!(error = %write_error, "failed to write audit record");
    }
    // A rejected reload still ENDS the reload the caller asked for. Without a
    // mark the counter never moves and a waiter burns its whole timeout to
    // report that it does not know, about a cycle the daemon closed
    // deliberately.
    if let Some(registry) = inputs.list_status_registry {
        registry.record_cycle(CycleOutcome::ConfigRejected);
    }
    Ok(ReloadVerdict::Rejected(reason))
}

/// Record a reload that applied: one audit record (a failed write is only
/// logged), then the files and the hash that the next record starts from. Drop
/// either, and the next `pre_hash` describes a config that was never live. Not
/// `async`: a stop can end a reload at any `.await`, and one between the two
/// would leave them apart.
fn record_applied_reload(
    inputs: ReloadInputs<'_>,
    state: &mut ReloadState,
    invoker_uid: Option<u32>,
    new_files: Vec<PathBuf>,
    new_hash: Option<String>,
    has_schedules: bool,
    refused: Option<String>,
) -> ReloadVerdict {
    let record = AuditRecord::new(AuditEvent::Reload, AuditResult::Ok)
        .with_uid(invoker_uid)
        .with_files(new_files.iter())
        .with_pre_hash(state.current_hash.clone())
        .with_post_hash(new_hash.clone())
        .with_errors(refused.clone());
    if let Err(error) = inputs.audit_writer.append(&record) {
        tracing::warn!(%error, "failed to write audit record");
    }
    state.current_files = new_files;
    state.current_hash = new_hash;
    ReloadVerdict::Applied {
        has_schedules,
        refused,
    }
}

#[cfg(test)]
tokio::task_local! {
    pub(super) static PANIC_RELOAD_WORKER: bool;
    pub(super) static RELOAD_WORKER_HOOK: std::cell::RefCell<Option<Box<dyn FnMut(&str) + Send>>>;
}

/// What the credential block applied, for the reason of a reload rejected
/// after it: nothing without a runtime, else the credentials, and with them
/// agent access turned off or a narrower `[api] allow_from` now live. The
/// marker comes first: the CLI advice finds it, and the wire cut keeps it.
pub(super) fn credentials_applied_suffix(
    runtime: bool,
    mcp_enabled: bool,
    narrowed: bool,
) -> String {
    use crate::ipc::errors::RELOAD_CREDENTIALS_APPLIED;
    match (runtime, mcp_enabled) {
        (false, _) => String::new(),
        (true, true) if narrowed => {
            format!("{RELOAD_CREDENTIALS_APPLIED} and the narrower [api] allow_from is live")
        }
        (true, true) => RELOAD_CREDENTIALS_APPLIED.to_owned(),
        (true, false) => format!("{RELOAD_CREDENTIALS_APPLIED} and agent access is off"),
    }
}

/// Handle SIGHUP / IPC reload: re-read v1 config, validate, re-download
/// lists, rebuild profiles, swap into filter.
///
/// Every call emits exactly one audit record with the
/// invoker uid (from `SO_PEERCRED` on the IPC socket; `None` for SIGHUP),
/// the on-disk file set, and the pre/post tree hash. Rejected reloads
/// (validator errors) still emit a record with `pre_hash == post_hash`
/// and the errors listed verbatim — so a reader can tell "someone asked
/// and we refused" from "someone asked and we accepted".
///
/// A stop may drop this future at any `.await`. No `.await` follows the
/// record, so a dropped reload has written none; the signal loop writes it,
/// rejected, with the old hash on both sides.
///
/// shortcut: any wait past the start of the commit, the config copy among them,
/// can take that stop, so the record says rejected although some or all of the
/// new policy serves until the daemon exits; move those waits out of this
/// future if the record must hold for those moments.
pub(super) async fn handle_reload(
    inputs: ReloadInputs<'_>,
    state: &mut ReloadState,
    invoker_uid: Option<u32>,
) -> anyhow::Result<ReloadVerdict> {
    let ReloadInputs {
        config_path,
        list_client,
        runtime_reload,
        filter,
        profiles,
        candidate_runtime,
        audit_writer,
        api_token_hash,
        list_status_registry,
        notification_tx,
        list_cmd_tx_swap,
        cluster_state,
        ..
    } = inputs;
    #[cfg(not(feature = "cluster"))]
    let _ = cluster_state;
    let pre_hash = state.current_hash.clone();

    let daemon_instance_id = match profiles.map(|resolver| resolver.active_policy_identity()) {
        Some(identity) if !identity.daemon_instance_id.is_empty() => identity.daemon_instance_id,
        _ => new_daemon_instance_id()?,
    };
    let capture_path = config_path.to_path_buf();
    let candidate_runtime = Arc::clone(candidate_runtime);
    let captured = match tokio::task::spawn_blocking(move || {
        capture_operator_policy(
            &capture_path,
            &daemon_instance_id,
            &candidate_runtime,
            AuditWarningEmission::Emit,
        )
    })
    .await?
    {
        Ok(captured) => captured,
        Err(error) => {
            tracing::error!(%error, "config reload failed");
            return reject_reload(inputs, state, invoker_uid, error);
        }
    };
    let CapturedOperatorPolicy {
        files_loaded,
        projected,
        compiled,
        identity,
        audit_hash: new_hash,
        policy_snapshot,
        #[cfg(feature = "cluster")]
        cluster_snapshot,
    } = captured;
    let config = &projected;
    // The credential block below applies even when a later check rejects
    // the reload: each such `Rejected` record says so through this helper.
    let credentials_applied = {
        use crate::ipc::errors::RELOAD_TOKEN_LIVE;
        // Read before the credential block applies the narrower list.
        let narrowed = runtime_reload
            .is_some_and(|context| context.api_listener.narrows_allow_from(&config.api));
        let suffix =
            credentials_applied_suffix(runtime_reload.is_some(), config.api.mcp_enabled, narrowed);
        let token_changed = **api_token_hash.load() != config.api.token_hash;
        let token = if runtime_reload.is_some() && token_changed {
            RELOAD_TOKEN_LIVE
        } else {
            ""
        };
        move |error: String| format!("{error}{suffix}{token}")
    };

    if let Some(context) = runtime_reload {
        let candidate = match check_cluster_build(config)
            .and_then(|()| check_dnssec_build(config))
            .and_then(|()| RestartOnlyRuntimeFingerprint::from_config(config))
        {
            Ok(candidate) => candidate,
            Err(error) => {
                tracing::error!(%error, "reload aborted: runtime fingerprint rejected");
                return reject_reload(inputs, state, invoker_uid, error);
            }
        };
        // Before the restart-only check and the ones below, so a revoked
        // credential stops working, agent access turned off is off, and a
        // narrower `allow_from` refuses the old range, even when they reject
        // the reload. Agent access turned on, and a list that admits anything
        // new, wait for the listener commit.
        //
        // The API token moves here too, because the fetches below can hold
        // the reload for minutes while a rotated token must be live. A
        // reload rejected after this point keeps the new token and the
        // narrower list, and its reason says so. The rest waits for the
        // commit.
        context.hub.reload(&config.api);
        api_token_hash.store(Arc::new(config.api.token_hash.clone()));
        if config.api.mcp_enabled {
            context.api_listener.narrow_allow_from(&config.api);
        } else {
            context.api_listener.turn_agent_access_off();
        }
        let changed = context.restart_only.changed_sections(&candidate);
        if !changed.is_empty() {
            let error = format!(
                "{} for runtime sections: {}",
                crate::ipc::errors::RELOAD_NEEDS_RESTART,
                changed.join(", ")
            );
            tracing::error!(%error, "config reload rejected");
            return reject_reload(inputs, state, invoker_uid, credentials_applied(error));
        }
    }

    // Report this accepted config's schedule presence
    // back to the signal loop so it re-arms (or disarms) the 60 s schedule
    // tick. Every reject below returns `Rejected` (schedule gate unchanged)
    // and changes nothing beyond what applied above: the agent credentials,
    // the API token, agent access turned off, and a narrower `[api]
    // allow_from`. Every success path returns this value.
    let reload_has_schedules = !config.schedules.is_empty();

    log_empty_profile_lists_warning(config);

    // Secrets live in a separate file; reload them here so
    // that `auth_token_ref` additions or edits take effect without a full
    // daemon restart. A rejected secrets file (e.g. mode widened to 0644)
    // aborts the reload with the config already-accepted — we do NOT
    // revert to the pre-reload state, because the daemon's in-memory
    // state has not changed yet at this point.
    let secrets_path = secrets::secrets_path_for(config_path);
    let secrets_state = match secrets::load_secrets(&secrets_path) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "reload aborted: secrets file rejected");
            return reject_reload(
                inputs,
                state,
                invoker_uid,
                credentials_applied(e.to_string()),
            );
        }
    };

    // The old refresh loop is NOT retired here. This point sits above the
    // source-bitmap reject gate, the empty-sources branch, and the reuse
    // gate — retiring here would orphan the live manager on paths that
    // never re-arm one (a rejected bitmap build would leave the daemon
    // silently never refreshing its lists again), and it is incompatible
    // with reusing the live manager. Each path that genuinely retires the
    // manager retires it itself: the empty-sources branch and the rebuild
    // path.

    #[cfg(feature = "cluster")]
    let node_corpus = match nodes_runtime::NodeCorpusRuntime::load(
        config_path,
        config,
        !runtime_reload.is_some_and(|context| context.booted_on_copy),
    ) {
        Ok(context) => context,
        Err(error) => {
            tracing::error!(%error, "reload rejected: node corpus unavailable");
            return reject_reload(
                inputs,
                state,
                invoker_uid,
                credentials_applied(error.to_string()),
            );
        }
    };
    #[cfg(feature = "cluster")]
    let (prepared_node_ip, node_auxiliary) = match &node_corpus {
        Some(context) => match nodes_runtime::prepare_ip_filter(
            config,
            &bulk_list_client_or(list_client),
            context,
            false,
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(error) => {
                tracing::error!(%error, "reload rejected: IP corpus preparation failed");
                return reject_reload(
                    inputs,
                    state,
                    invoker_uid,
                    credentials_applied(error.to_string()),
                );
            }
        },
        None => (None, Vec::new()),
    };
    #[cfg(feature = "cluster")]
    let enrollment_artifact = match &node_corpus {
        Some(context) => match &context.secondary {
            Some(manifest) => Some(manifest.artifact.clone()),
            None => match cluster_snapshot.clone() {
                Some(snapshot) => match crate::cluster::node_control::capture_enrollment_policy(
                    config_path,
                    snapshot,
                ) {
                    Ok(artifact) => Some(artifact),
                    Err(error) => {
                        tracing::error!(%error, "reload rejected: enrollment policy capture failed");
                        return reject_reload(
                            inputs,
                            state,
                            invoker_uid,
                            credentials_applied(error.to_string()),
                        );
                    }
                },
                None => {
                    tracing::error!("reload rejected: enrollment policy snapshot unavailable");
                    return reject_reload(
                        inputs,
                        state,
                        invoker_uid,
                        credentials_applied("enrollment policy snapshot unavailable".into()),
                    );
                }
            },
        },
        None => None,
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
                fetch_catalog_or_fallback(list_client, dir, CatalogPreference::Network).await
            }
            None => Catalog::fallback(),
        },
    };
    let source_plan = match ResolvedSourcePlan::build_for_schema(
        &catalog,
        &config.lists.sources,
        &config.blocklists,
        &config.profiles,
        crate::lists::source_key::RowControlDefaults {
            max_entries: config.lists.max_entries,
            update_interval_secs: config.lists.update_interval_secs,
        },
        config.schema_version,
    ) {
        Ok(plan) => plan,
        Err(e) => {
            tracing::error!(error = %e, "reload aborted: source identity plan failed");
            return reject_reload(
                inputs,
                state,
                invoker_uid,
                credentials_applied(e.to_string()),
            );
        }
    };
    if rejects_declared_empty_plan(config, &source_plan) {
        // Keep the historical orphan-source warning permissive when another
        // source still resolves. Only an entirely empty plan would otherwise
        // make a declared source set indistinguishable from an operator clear.
        let error = "configured list sources resolved to no usable catalog entries";
        tracing::error!("reload aborted: {error}");
        return reject_reload(
            inputs,
            state,
            invoker_uid,
            credentials_applied(error.to_string()),
        );
    }
    let merged_sources = source_plan.representatives();

    let source_bits = match SourceBitMap::from_plan(&source_plan) {
        Ok(bits) => bits,
        Err(e) => {
            tracing::error!(error = %e, "reload aborted: source bit map build failed");
            return reject_reload(
                inputs,
                state,
                invoker_uid,
                credentials_applied(e.to_string()),
            );
        }
    };

    let prepared_upstream = match runtime_reload {
        Some(context) => {
            let upstream = config.upstream.clone();
            let forwarding = config.forwarding.clone();
            let dnssec = config.dnssec.clone();
            let client = context.client.clone();
            let runtime = Arc::clone(context.upstream);
            let prepared = tokio::task::spawn_blocking(move || {
                runtime.prepare(&upstream, &forwarding, &client, &dnssec)
            })
            .await
            .map_err(|error| anyhow::anyhow!("upstream generation worker failed: {error}"))
            .and_then(|result| result);

            match prepared {
                Ok(prepared) => prepared,
                Err(error) => {
                    tracing::error!(%error, "reload aborted: upstream generation rejected");
                    return reject_reload(
                        inputs,
                        state,
                        invoker_uid,
                        credentials_applied(error.to_string()),
                    );
                }
            }
        }
        None => None,
    };

    let prepared_acl = match parse_allow_from(&config.server.allow_from) {
        Ok(acl) => acl,
        Err(error) => {
            tracing::error!(%error, "reload aborted: server.allow_from preparation rejected");
            return reject_reload(
                inputs,
                state,
                invoker_uid,
                credentials_applied(error.to_string()),
            );
        }
    };

    // Committed in `install_runtime_reload`. A plain/TLS switch on one
    // endpoint, or a move between a wildcard and a specific address on one
    // port, stops the old socket here: the API is down until the commit, up
    // to 5 s while old connections drain, and longer when this reload also
    // refreshes the lists.
    let prepared_listener = match runtime_reload {
        Some(context) => match prepare_api_listener(context.api_listener, &config.api).await {
            Ok(change) => Some(change),
            Err(error) => {
                // A failed move can leave the old socket closed.
                context.api_listener_failed.store(
                    context.api_listener.status().endpoint.is_none(),
                    std::sync::atomic::Ordering::Relaxed,
                );
                let error = credentials_applied(format!("{error:#}"));
                tracing::error!(%error, "reload aborted: API listener preparation rejected");
                return reject_reload(inputs, state, invoker_uid, error);
            }
        },
        None => None,
    };

    #[cfg(feature = "cluster")]
    let prepared_cluster =
        match prepare_cluster_policy(config_path, cluster_state, cluster_snapshot).await {
            Ok(prepared) => prepared,
            Err(error) => {
                tracing::error!(%error, "reload aborted: cluster artifact preparation rejected");
                return reject_reload(
                    inputs,
                    state,
                    invoker_uid,
                    credentials_applied(error.to_string()),
                );
            }
        };

    let prepared = PreparedReload {
        config,
        upstream: prepared_upstream,
        acl: prepared_acl,
        listener: prepared_listener,
        compiled,
        identity,
        policy_snapshot,
        #[cfg(feature = "cluster")]
        cluster: prepared_cluster,
    };

    // Derived from the map just built — one build, not two.
    let policy_masks = source_bits.project_policy(&config.blocklists, &config.profiles);
    let new_list_labels = Arc::new(build_list_labels(&catalog, &source_bits));

    let new_files = files_loaded;

    if merged_sources.is_empty() && !modern_primary_auxiliary(config) {
        tracing::info!("no list sources in config, clearing blocklist");
        // The operator removed every source: retire the live manager so
        // its refresh loop cannot re-download the old sources and
        // re-populate the map we are about to clear.
        list_cmd_tx_swap.store(Arc::new(ListManagerEndpoint::Transitioning));
        if let Some(h) = state.refresh_handle.take() {
            if let Err(error) = h.retire().await {
                tracing::error!(%error, "list manager controller ended abnormally during reload");
            }
        }
        state.lists_fingerprint = None;
        #[cfg(feature = "cluster")]
        if node_corpus.is_some() {
            nodes_runtime::clear_active(
                runtime_reload.and_then(|runtime| runtime.node_observe),
                cluster_state,
            );
        }
        filter.swap_blocklist(Default::default());
        if let Some(runtime) = runtime_reload {
            runtime.list_labels.store(new_list_labels);
        }
        let listener_refused = publish_reload(inputs, prepared).await;
        #[cfg(feature = "cluster")]
        if let Some(context) = &node_corpus {
            if let (Some(live), Some(prepared)) = (
                runtime_reload.and_then(|runtime| runtime.node_ip_filter),
                prepared_node_ip.as_ref(),
            ) {
                live.install_prepared(prepared);
            }
            if let Err(error) = context.finish_activation(
                None,
                runtime_reload.and_then(|runtime| runtime.node_observe),
                cluster_state,
                enrollment_artifact.as_ref(),
                node_auxiliary.clone(),
            ) {
                nodes_runtime::clear_active(
                    runtime_reload.and_then(|runtime| runtime.node_observe),
                    cluster_state,
                );
                tracing::error!(%error, "node corpus activation proof unavailable; DNS continues with installed policy");
            }
        }
        let applied = record_applied_reload(
            inputs,
            state,
            invoker_uid,
            new_files,
            new_hash,
            reload_has_schedules,
            listener_refused,
        );
        // The blocklist was CLEARED, which is a completed cycle and the one
        // an operator most needs told: this host now filters nothing. It
        // never reaches the manager, so this is the only place that can say
        // so.
        if let Some(reg) = list_status_registry {
            reg.sync_plan(&source_plan);
            // An intentional no-sources clear is a new, empty corpus, not a
            // continued refusal. Clear both lifecycle payloads before the
            // completed mark makes it observable.
            reg.set_corpus_refusal(None);
            reg.clear_corpus_freeze();
            reg.record_cycle_with_source_coverage(CycleOutcome::ClearedNoSources, false, 0);
        }
        list_cmd_tx_swap.store(Arc::new(ListManagerEndpoint::EmptyStable));
        return Ok(applied);
    }

    let source_tokens = SourceTokenMap::from_plan(&source_plan, &secrets_state);

    // Computed here, ahead of the manager construction it feeds, so the
    // fingerprint can stat `trust = local` sources through the same
    // directory the bridge itself resolves against. Pure path
    // arithmetic, no I/O of its own — safe to compute before the gate
    // decides anything.
    let bridge_config_dir_for_fingerprint = config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    // ── reuse gate ──────────────────────────
    //
    // Everything above this point has been prepared but not published. Each
    // success branch installs the runtime consumers, resolver, and policy
    // identity only after the list path succeeds or is proven reusable.
    // What follows is the 9.9 M-domain rebuild — 16-25 s warm, 164 s once
    // the disk caches expire — and it is worth doing only when the list
    // pipeline's own inputs moved.
    //
    // The reuse branch must still publish the prepared profile policy;
    // otherwise an unrelated list fingerprint would hide the operator's
    // profile or device change.
    //
    // A present, unfinished `refresh_handle` is the proof that a live
    // `ListManager` exists to reuse. A finished handle is dead generation
    // state, so rebuild regardless of what the fingerprint says.
    let fingerprint = ListsFingerprint::compute(
        config,
        &source_plan,
        &source_tokens,
        &bridge_config_dir_for_fingerprint,
    );
    #[cfg(feature = "cluster")]
    if let Some(context) = node_corpus.as_ref() {
        let endpoint = list_cmd_tx_swap.load_full();
        let gate = node_rebind_gate(
            config,
            runtime_reload.is_some(),
            has_live_list_manager(state.refresh_handle.as_ref()),
            state.lists_fingerprint.as_ref(),
            &fingerprint,
            enrollment_artifact.is_some(),
            matches!(*endpoint, ListManagerEndpoint::Running { .. }),
        );
        if let Some(input) = gate.closed_by() {
            let fingerprint_changes = state
                .lists_fingerprint
                .as_ref()
                .map(|live| live.changed_fields(&fingerprint));
            tracing::info!(
                false_input = input,
                ?gate,
                ?fingerprint_changes,
                "node reload: policy rebind gate closed; rebuilding lists"
            );
        } else if let (Some(manifest), ListManagerEndpoint::Running { sender, .. }) =
            (context.secondary.as_ref(), &*endpoint)
        {
            // A secondary's received policy with the same bodies: the live
            // manager takes the manifest, and no shard changes.
            let (completed_tx, completed_rx) = tokio::sync::oneshot::channel();
            sender
                .send(crate::lists::manager::ListManagerCommand::RebindSecondary {
                    manifest: manifest.clone(),
                    completed: completed_tx,
                })
                .await
                .map_err(|_| anyhow::anyhow!("live list manager lost before secondary rebind"))?;
            match completed_rx.await {
                Ok(Ok(())) => {
                    inputs
                        .candidate_runtime
                        .discard_secondary(&manifest.generation);
                    let observe = runtime_reload.and_then(|runtime| runtime.node_observe);
                    nodes_runtime::clear_active(observe, cluster_state);
                    let listener_refused = publish_reload(inputs, prepared).await;
                    if let Err(error) = context.finish_activation(
                        None,
                        observe,
                        cluster_state,
                        enrollment_artifact.as_ref(),
                        node_auxiliary.clone(),
                    ) {
                        nodes_runtime::clear_active(observe, cluster_state);
                        tracing::error!(%error, "node corpus activation proof unavailable; DNS continues with installed policy");
                    }
                    if let Some(reg) = list_status_registry {
                        reg.sync_plan(&source_plan);
                        reg.record_cycle(CycleOutcome::SkippedUnchanged);
                    }
                    return Ok(record_applied_reload(
                        inputs,
                        state,
                        invoker_uid,
                        new_files,
                        new_hash,
                        reload_has_schedules,
                        listener_refused,
                    ));
                }
                Ok(Err(error)) if error.is::<crate::lists::manager::SecondaryBodiesChanged>() => {
                    tracing::info!("secondary list bodies changed; preparing the new corpus");
                }
                Ok(Err(error)) => {
                    tracing::warn!(%error, "secondary policy rebind refused; rebuilding lists");
                }
                Err(_) => anyhow::bail!("live list manager lost during secondary rebind"),
            }
        } else if let (Some(artifact), ListManagerEndpoint::Running { sender, .. }) =
            (enrollment_artifact.as_ref(), &*endpoint)
        {
            let (prepared_tx, prepared_rx) = tokio::sync::oneshot::channel();
            let (commit_tx, commit_rx) = tokio::sync::oneshot::channel();
            let (completed_tx, completed_rx) = tokio::sync::oneshot::channel();
            sender
                .send(
                    crate::lists::manager::ListManagerCommand::PreparePolicyRebind {
                        artifact: artifact.clone(),
                        prepared: prepared_tx,
                        commit: commit_rx,
                        completed: completed_tx,
                    },
                )
                .await
                .map_err(|_| anyhow::anyhow!("live list manager lost before policy rebind"))?;
            match prepared_rx.await {
                Ok(Ok(())) => {
                    let observe = runtime_reload.and_then(|runtime| runtime.node_observe);
                    let before = match context.store.pair_state() {
                        Ok(pair) => pair.active,
                        Err(error) => {
                            drop(commit_tx);
                            tracing::error!(%error, "reload rejected: node pair unreadable before the policy rebind; previous policy remains active");
                            return reject_reload(
                                inputs,
                                state,
                                invoker_uid,
                                credentials_applied(error.to_string()),
                            );
                        }
                    };
                    let activate = || match context.record_active(observe, cluster_state) {
                        Ok(()) => {
                            if let Some(runtime) = runtime_reload {
                                runtime.node_pair_provider.set_proof_available(true);
                            }
                        }
                        Err(error) => {
                            tracing::error!(%error, "node corpus activation proof unavailable; DNS continues with installed policy")
                        }
                    };
                    // Hide store-backed enrollment and serve proofs until both
                    // runtime and persisted corpus have the new identity.
                    if let Some(runtime) = runtime_reload {
                        runtime.node_pair_provider.set_proof_available(false);
                    }
                    nodes_runtime::clear_active(observe, cluster_state);
                    // Commit before the runtime swap, so a failed commit is a
                    // plain rejection while the previous policy still serves.
                    // ponytail: the actor resumes once the commit completes, so
                    // a queued refresh that publishes before the swap and the
                    // config copy below end shows and claims the new pair
                    // early. The pair is not the policy: peers get that only
                    // at install_cluster_policy. Hold the actor until
                    // activate() if that window ever matters.
                    commit_tx.send(true).map_err(|_| {
                        anyhow::anyhow!("fatal policy rebind: manager barrier lost before commit")
                    })?;
                    let committed = completed_rx.await.map_err(|_| {
                        anyhow::anyhow!("fatal policy rebind: manager lost during commit")
                    })?;
                    if let Err(error) = committed {
                        if rebind_left_pair_unchanged(
                            before.as_deref(),
                            context.store.pair_state().map(|pair| pair.active),
                        ) {
                            activate();
                        } else {
                            tracing::error!("node corpus pair moved during the failed policy rebind; activation proof stays hidden until the next publication");
                        }
                        tracing::error!(%error, "reload rejected: policy rebind commit failed; previous policy remains active");
                        return reject_reload(
                            inputs,
                            state,
                            invoker_uid,
                            credentials_applied(error.to_string()),
                        );
                    }
                    let listener_refused = publish_reload(inputs, prepared).await;
                    activate();
                    if let Some(reg) = list_status_registry {
                        reg.sync_plan(&source_plan);
                        reg.record_cycle(CycleOutcome::SkippedUnchanged);
                    }
                    return Ok(record_applied_reload(
                        inputs,
                        state,
                        invoker_uid,
                        new_files,
                        new_hash,
                        reload_has_schedules,
                        listener_refused,
                    ));
                }
                Ok(Err(error)) => {
                    tracing::warn!(%error, "policy rebind preparation failed; rebuilding lists");
                    drop(commit_tx);
                }
                Err(_) => anyhow::bail!("live list manager lost during policy rebind preparation"),
            }
        }
    }
    #[cfg(feature = "cluster")]
    let node_requires_preparation = node_corpus.is_some();
    #[cfg(not(feature = "cluster"))]
    let node_requires_preparation = false;
    if !node_requires_preparation
        && should_reuse_live_lists(
            has_live_list_manager(state.refresh_handle.as_ref()),
            state.lists_fingerprint.as_ref(),
            &fingerprint,
        )
    {
        // The registry follows the accepted alias plan even when the
        // manager is reused.
        if let Some(reg) = list_status_registry {
            reg.sync_plan(&source_plan);
            // A fingerprint skip IS a completed cycle. The manager can also
            // report an unchanged usable corpus after a failed source attempt,
            // but it never runs here — the function returns below — so a mark
            // written only in the manager would
            // leave the sequence frozen through this completed reload, and a
            // waiter would report "still reloading" about a cycle that
            // finished instantly.
            //
            // `corpus_refusal` is deliberately NOT cleared: no corpus was
            // built, so any standing refusal is still the truth about what
            // is installed. Clearing it here would announce a recovery that
            // did not happen.
            reg.record_cycle(CycleOutcome::SkippedUnchanged);
        }

        tracing::info!(
            sources = merged_sources.len(),
            "reload: list pipeline inputs unchanged, reusing live blocklist (no rebuild)"
        );

        let listener_refused = publish_reload(inputs, prepared).await;

        return Ok(record_applied_reload(
            inputs,
            state,
            invoker_uid,
            new_files,
            new_hash,
            reload_has_schedules,
            listener_refused,
        ));
    }

    // Past the gate: this reload genuinely retires the live manager, so
    // its refresh loop stops here.
    // Unpublish before retiring so no IPC sender can target the old
    // generation. Retire before constructing the replacement: an old worker
    // must never publish cache/filter state after the new generation exists.
    let previous_inputs = state
        .refresh_handle
        .as_ref()
        .and_then(ListManagerTask::installed_inputs);
    if !node_requires_preparation {
        list_cmd_tx_swap.store(Arc::new(ListManagerEndpoint::Transitioning));
        if let Some(h) = state.refresh_handle.take() {
            if let Err(error) = h.retire().await {
                tracing::error!(%error, "list manager controller ended abnormally during reload");
            }
        }
    }
    let prepared_filter = if node_requires_preparation {
        Arc::new(FilterEngine::new())
    } else {
        filter.clone()
    };

    let interval = Duration::from_secs(config.lists.update_interval_secs);
    // Same value the fingerprint above was stamped against — computed once
    // and reused rather than re-derived, so the two can never disagree.
    let bridge_config_dir = bridge_config_dir_for_fingerprint;

    let mut mgr = ListManager::with_plan_and_tokens(
        list_client.clone(),
        prepared_filter.clone(),
        source_plan.clone(),
        interval,
        source_bits.clone(),
        source_tokens,
        config.lists.max_body_bytes,
        config.lists.max_entries,
        Some(lists_dir.expect("enabled sources selected a cache directory")),
    );

    // Same wiring the boot path applies, rebuilt from the post-reload
    // config. A reload that skipped any of it would serve the PREVIOUS
    // generation's policy against the new corpus — and since list bits
    // are positional, that is not merely stale, it points at different
    // lists — while authenticated lists would fetch anonymously and the
    // retry state machine would stop being driven.
    ManagerWiring::from_config(
        config,
        config_path,
        &source_plan,
        bridge_config_dir,
        policy_masks,
        if node_requires_preparation {
            ListStateWriteback::ReadOnly
        } else {
            ListStateWriteback::Persist
        },
    )
    .apply(&mut mgr);
    #[cfg(feature = "cluster")]
    if let Some(context) = &node_corpus {
        let isolated = if context.secondary.is_some() {
            context.configure_secondary(&mut mgr)
        } else {
            mgr.isolate_candidate_cache(&context.store)
        };
        if let Err(error) = isolated {
            tracing::error!(%error, "reload rejected: node corpus isolation failed; previous policy remains active");
            return reject_reload(
                inputs,
                state,
                invoker_uid,
                credentials_applied(error.to_string()),
            );
        }
    }

    // Keep the registry handle DaemonState reads so stats switch with the
    // plan. `sync_plan` publishes aliases after slots exist, then retires
    // obsolete slots. A node preparation keeps its own registry until the
    // install, seeded with the live refresh history.
    if !node_requires_preparation {
        if let Some(reg) = list_status_registry {
            reg.sync_plan(&source_plan);
            mgr.attach_status_registry(reg.clone());
        }
    } else if let Some(reg) = list_status_registry {
        mgr.status_registry().seed_from(reg);
    }
    // Re-attach the broadcast publisher so the post-reload
    // manager keeps emitting `ListStatsUpdated`. Same Sender clone
    // already wired to `DaemonState.notification_tx`, so future
    // subscribers see the post-reload events without re-subscribing.
    if !node_requires_preparation {
        mgr.set_notification_channel(notification_tx.clone());
        mgr.set_status_persistence_path(list_stats_path(config_path));
    }

    // Wire a fresh out-of-band command channel for the post-reload manager,
    // but keep its sender private until the controller exists. Publishing it
    // before the rebuild worker completes would let IPC accept a command into
    // a generation with no receiver yet.
    let (list_cmd_tx, list_cmd_rx) = tokio::sync::mpsc::channel(16);
    mgr.set_command_channel(list_cmd_rx);

    mgr.load_disk_cache();
    // The live manager may still be downloading into this cache; its bulk
    // deadline is 600 s, so a spool older than 20 minutes is dead.
    mgr.cleanup_stale_caches(Duration::from_secs(20 * 60));
    #[cfg(test)]
    if PANIC_RELOAD_WORKER
        .try_with(|enabled| *enabled)
        .unwrap_or(false)
    {
        mgr.set_worker_hook_for_test(|at| {
            if at == "start" {
                panic!("injected replacement list worker panic");
            }
        });
    }
    #[cfg(test)]
    if let Ok(Some(hook)) = RELOAD_WORKER_HOOK.try_with(|hook| hook.borrow_mut().take()) {
        mgr.set_worker_hook_for_test(hook);
    }
    // Keep the tight client for this foreground reload refresh. It runs via
    // the same owned blocking worker as controller refreshes, so parsing and
    // shard work never monopolize the signal-loop runtime thread.
    #[cfg(feature = "cluster")]
    let reused = mgr
        .node_corpus_generation()
        .and_then(|generation| inputs.candidate_runtime.take_secondary(generation))
        .and_then(|candidate| {
            let count = mgr.adopt_secondary(&candidate, &fingerprint);
            if count.is_none() {
                tokio::task::spawn_blocking(move || drop(candidate));
            }
            count
        });
    #[cfg(not(feature = "cluster"))]
    let reused: Option<usize> = None;
    let refreshed = if let Some(count) = reused {
        tracing::info!(count, "secondary reused verified list preflight");
        Ok((mgr, count))
    } else {
        mgr.inherit_inputs(previous_inputs, filter);
        mgr.refresh_in_blocking(RefreshMode::Scheduled).await
    };
    let (mut mgr, count) = match refreshed {
        Ok(result) => result,
        Err(error) => {
            if node_requires_preparation {
                tracing::error!(%error, "node corpus preparation failed; previous manager remains active");
                return reject_reload(
                    inputs,
                    state,
                    invoker_uid,
                    credentials_applied(error.to_string()),
                );
            }
            // Config consumers have changed and the old manager is gone.
            // Only daemon teardown can safely resolve this half-applied reload.
            tracing::error!(%error, uid = ?invoker_uid, pre_hash = ?pre_hash,
                attempted_hash = ?new_hash, "fatal reload: replacement list worker ended abnormally");
            let rec = AuditRecord::new(AuditEvent::Reload, AuditResult::Rejected)
                .with_uid(invoker_uid)
                .with_files(new_files.iter())
                .with_pre_hash(pre_hash)
                .with_post_hash(None)
                .with_errors([credentials_applied(format!(
                    "replacement list worker failed; config partially applied, daemon stopping; attempted config hash {new_hash:?}: {error}"
                ))]);
            if let Err(write_error) = audit_writer.append(&rec) {
                tracing::error!(%write_error, "failed to append fatal reload audit");
            }
            state.current_files = new_files;
            state.current_hash = None;
            return Err(
                anyhow::Error::new(error).context("fatal reload replacement list worker failure")
            );
        }
    };
    #[cfg(feature = "cluster")]
    if node_requires_preparation {
        // A non-secondary serves a Partial corpus with a warning, as at boot;
        // the proof stays hidden until a complete cycle publishes.
        let partial = node_corpus
            .as_ref()
            .is_some_and(|context| context.secondary.is_none())
            && mgr.served_state() == crate::lists::status::ServedState::Partial;
        if partial {
            tracing::warn!(
                "partial list corpus serving locally; until the first complete cycle \
                 publishes, secondaries keep the previous complete node corpus"
            );
        } else if let Err(error) = mgr.verify_node_corpus() {
            tracing::error!(%error, "node corpus rejected; previous policy remains active");
            return reject_reload(
                inputs,
                state,
                invoker_uid,
                credentials_applied(error.to_string()),
            );
        }
        list_cmd_tx_swap.store(Arc::new(ListManagerEndpoint::Transitioning));
        if let Some(controller) = state.refresh_handle.take() {
            controller.retire().await?;
        }
        // Hide the proof only now: until the retire returns, the old
        // manager's worker can still publish and show it through its hook.
        if partial {
            if let Some(runtime) = runtime_reload {
                runtime.node_pair_provider.set_proof_available(false);
            }
        }
        nodes_runtime::clear_active(
            runtime_reload.and_then(|runtime| runtime.node_observe),
            cluster_state,
        );
        filter.install_prepared_shards(&prepared_filter);
        mgr.install_prepared_filter(filter.clone());
        if let Some(registry) = list_status_registry {
            mgr.install_prepared_status_registry(registry.clone());
        }
        mgr.set_notification_channel(notification_tx.clone());
        mgr.set_status_persistence_path(list_stats_path(config_path));
    }
    // The new bits are live on both paths: a prepared node corpus was just
    // installed, and a plain rebuild published into the live filter.
    if let Some(runtime) = runtime_reload {
        runtime.list_labels.store(new_list_labels);
    }
    // The previous controller is retired on both paths, so this generation
    // now owns the retry state IPC reads and the ledgers on disk.
    if let Some(runtime) = runtime_reload {
        mgr.install_prepared_list_state(
            runtime.list_state.clone(),
            list_state_path(config_path),
            list_schedule_state_path(config_path),
        );
    }
    tracing::info!(count, "lists reloaded");
    // The completed rebuild used the tight client above; only the background
    // controller receives the bulk client.
    install_bulk_download_client(&mut mgr);

    // Describe the manager that is now live, so
    // the next reload can compare against it. Stored only once the
    // rebuild has actually happened — an earlier store would let a
    // reload that died mid-refresh advertise a pipeline that never ran.
    state.lists_fingerprint = Some(fingerprint);

    // Each installed shard carries the profile-id policy projected against
    // its own source-bit assignment, so the shard-at-a-time list publication
    // above cannot pair new bits with masks from ProfileResolver. The resolver
    // swap below changes client-to-profile selection only after all other
    // reloadable consumers are ready.
    let listener_refused = publish_reload(inputs, prepared).await;
    #[cfg(feature = "cluster")]
    if let Some(context) = &node_corpus {
        if let (Some(live), Some(prepared)) = (
            runtime_reload.and_then(|runtime| runtime.node_ip_filter),
            prepared_node_ip.as_ref(),
        ) {
            live.install_prepared(prepared);
        }
        nodes_runtime::wire_live_manager(
            &mut mgr,
            config,
            runtime_reload.and_then(|runtime| runtime.node_ip_filter),
            runtime_reload.and_then(|runtime| runtime.node_observe),
            cluster_state,
            runtime_reload.map(|runtime| runtime.node_pair_provider),
        );
        if let Err(error) = context.finish_activation(
            Some(&mut mgr),
            runtime_reload.and_then(|runtime| runtime.node_observe),
            cluster_state,
            enrollment_artifact.as_ref(),
            node_auxiliary.clone(),
        ) {
            nodes_runtime::clear_active(
                runtime_reload.and_then(|runtime| runtime.node_observe),
                cluster_state,
            );
            tracing::error!(%error, "node corpus activation proof unavailable; DNS continues with installed policy");
        }
    }
    #[cfg(feature = "cluster")]
    inputs
        .candidate_runtime
        .secondary_inputs
        .store(mgr.secondary_inputs());
    let manager_task = mgr.spawn_refresh_loop_after_refresh();
    list_cmd_tx_swap.store(Arc::new(ListManagerEndpoint::running(list_cmd_tx)));
    state.refresh_handle = Some(manager_task);

    Ok(record_applied_reload(
        inputs,
        state,
        invoker_uid,
        new_files,
        new_hash,
        reload_has_schedules,
        listener_refused,
    ))
}

/// Detach the currently-attached writer (if any) and
/// schedule its flush-and-exit on a detached task so the reload path
/// never blocks on a slow writer drain. Best-effort `shutdown().await`
/// when we hold sole ownership of the `Arc<QueryLog>`; otherwise we
/// drop, and the writer task exits on its own once the last hot-path
/// clone (held briefly inside `log_query_event`) drops.
fn detach_query_log_writer(engine: &Arc<StatsEngine>) {
    let Some(old_ql) = engine.detach_query_log() else {
        return;
    };
    tracing::info!("query log writer detached");
    tokio::spawn(async move {
        match Arc::try_unwrap(old_ql) {
            Ok(inner) => inner.shutdown().await,
            Err(_arc) => {
                // A hot-path `log_query_event` call holds a transient
                // clone — drop our reference and the writer task exits
                // on the next `recv(None)` once that call finishes.
            }
        }
    });
}

/// Align the engine's query-log writer state with the reloaded
/// `tracking.query_log_enabled` flag. No-op when the state hasn't
/// changed.
fn apply_query_log_reload(
    engine: &Arc<StatsEngine>,
    tracking: &crate::config::settings::TrackingConfig,
    config_path: &Path,
) {
    let wants_enabled = tracking.query_log_enabled;
    let currently_attached = engine.query_log_file_path().is_some();
    match (wants_enabled, currently_attached) {
        (true, false) => attach_query_log_writer(engine, tracking, config_path),
        (false, true) => detach_query_log_writer(engine),
        _ => {}
    }
}

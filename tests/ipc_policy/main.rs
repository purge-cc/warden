//! The IPC tests that edit a profile through a real daemon socket, as one
//! test program.
//!
//! Each module below used to be its own program with its own copy of the
//! fixture. Cargo links every program with the whole crate, so four small
//! programs cost four links. The fixture is here once. Each module passes
//! its own start config to `spawn_fixture`.
//!
//! Run one module alone with `cargo test --test ipc_policy MODULE::`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use purge_warden::auth::token::hash_token;
use purge_warden::dns::cache::DnsCache;
use purge_warden::filter::FilterEngine;
use purge_warden::ipc::socket_server::{spawn_ipc_server, DaemonState};

mod ipc_profile_mutate_roundtrip;
mod plp_s4a_cli_list_policy;
mod plp_s4b_ipc_list_policy;
mod tmc_cli_profile_tags_ipc;

/// Per-test fixture. Owns the tempdir (kept alive for the test scope),
/// the spawned server `JoinHandle` (aborted on drop), the live socket
/// path the client connects to, and the master config path the daemon
/// edits.
struct Fixture {
    _tmp: tempfile::TempDir,
    _server: tokio::task::JoinHandle<()>,
    socket_path: PathBuf,
    master: PathBuf,
    token: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self._server.abort();
    }
}

/// Spawn the daemon over a tempdir socket, with `master_seed` as its config.
async fn spawn_fixture(master_seed: &str) -> Fixture {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("config.toml"), master_seed).expect("seed master config");
    spawn_fixture_in(tmp).await
}

/// Spawn the daemon on a tempdir that already holds `config.toml` in its
/// root, for a test that writes more than one config file.
async fn spawn_fixture_in(tmp: tempfile::TempDir) -> Fixture {
    let master = tmp.path().join("config.toml");
    let socket_path = tmp.path().join("control.sock");

    let token = "test-token-very-secret".to_string();
    let token_hash = hash_token(&token);

    let cache_config = purge_warden::config::settings::CacheConfig::default();
    let state = DaemonState {
        filter: Arc::new(FilterEngine::new()),
        cache: DnsCache::new(&cache_config),
        profiles: None,
        query_load: Default::default(),
        stats: None,
        listen_addr: "127.0.0.1:15353".into(),
        upstream_mode: "plain".into(),
        upstream_count: 0,
        upstream_servers: Vec::new(),
        upstream_runtime: None,
        list_count: 0,
        started_at: Instant::now(),
        shutdown_tx: None,
        reload_tx: None,
        api_token_hash: Arc::new(arc_swap::ArcSwap::from_pointee(Some(token_hash))),
        config_path: Some(master.clone()),
        config_write_lock: Arc::new(tokio::sync::Mutex::new(())),
        operator_rule_jobs: None,
        list_statuses: None,
        list_state: None,
        local_records_hits: None,
        log_ring: None,
        notification_tx: None,
        reload_coalescer: None,
        oui_table: None,
        list_labels: Arc::new(arc_swap::ArcSwap::from_pointee(vec![None; 64])),
        list_cmd_tx: Arc::new(arc_swap::ArcSwap::from_pointee(
            purge_warden::ipc::socket_server::ListManagerEndpoint::EmptyStable,
        )),
        // §4.32: integration test uses the test process's own euid so
        // the peer-uid gate is a no-op (test connects through its own
        // uid).
        daemon_uid: purge_warden::ipc::socket_server::current_euid(),
        resource_budget_store: purge_warden::resource_budget::types::new_store(),
        #[cfg(feature = "cluster")]
        cluster_observe: None,
        #[cfg(feature = "cluster")]
        node_controller: None,
        mcp: None,
        dns_allow_from: None,
        audit: None,
    };

    let handle = spawn_ipc_server(socket_path.clone(), Arc::new(state))
        .await
        .expect("spawn_ipc_server");

    // The listener is bound by `spawn_ipc_server` synchronously before
    // returning, so the very first `socket_client::send_command` would
    // succeed without a wait — but the accept loop spawns in a fresh
    // tokio task that has not necessarily polled yet. Yield once so the
    // accept loop is at `listener.accept().await` before the test fires
    // its first command.
    tokio::task::yield_now().await;

    Fixture {
        _tmp: tmp,
        _server: handle,
        socket_path,
        master,
        token,
    }
}

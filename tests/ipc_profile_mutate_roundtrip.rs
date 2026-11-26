//! §4.26 Phase 1 hotfix — end-to-end IPC roundtrip for `warden profile`
//! mutate verbs.
//!
//! Pins the regression net for the `find_target_for_id` named-map fix:
//! the §4.26 §1/2 bug was that `warden profile create <id>` succeeded
//! (writer used the dedicated [`create_profile`] path that already
//! handled the v1 `[profiles.<id>]` named-map) but every subsequent
//! mutate verb (`update`, `ecs`, `block-response`, `blocked-ttl`,
//! `block-all`, `admin-rule-add`, `admin-rule-remove`, `ecs-clear`,
//! `remove`) returned `Error: daemon refused: no profile with id "X"`
//! because the lookup helper hard-coded the v0 array-of-tables shape.
//!
//! The unit tests in `src/cli/commands/target.rs` cover the lookup
//! function in isolation. This file exercises the full IPC roundtrip:
//! tempdir master → spawn `ipc::socket_server` over a tempdir Unix
//! socket → `socket_client::send_command` for every mutate verb → assert
//! `IpcResponse::Ok` and verify the on-disk TOML reflects the change.
//!
//! [`create_profile`]: purge_warden::cli::commands::target::create_profile

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use purge_warden::auth::token::hash_token;
use purge_warden::dns::cache::DnsCache;
use purge_warden::filter::FilterEngine;
use purge_warden::ipc::protocol::{EcsPatch, IpcCommand, IpcResponse, ProfileUpdatePatch};
use purge_warden::ipc::socket_client;
use purge_warden::ipc::socket_server::{spawn_ipc_server, DaemonState};

const MASTER_SEED: &str = r#"schema_version = 5

[server]
default_profile = "default"

[profiles.default]
display_name = "Default"

[upstream]
servers = ["192.0.2.1:53"]
"#;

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

async fn spawn_fixture() -> Fixture {
    let tmp = tempfile::tempdir().expect("tempdir");
    let master = tmp.path().join("config.toml");
    std::fs::write(&master, MASTER_SEED).expect("seed master config");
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

fn read_master(fx: &Fixture) -> String {
    std::fs::read_to_string(&fx.master).expect("read master")
}

async fn expect_ok(fx: &Fixture, cmd: IpcCommand) -> String {
    match socket_client::send_command(&fx.socket_path, &cmd)
        .await
        .expect("send_command")
    {
        IpcResponse::Ok { message } => message,
        other => panic!("expected Ok, got {other:?} (cmd: {cmd:?})"),
    }
}

/// Full §4.26 Phase 1 workflow: create a profile, then exercise every
/// mutate verb, then remove. Each step must succeed; before the fix
/// the second step would fail with `no profile with id "hotfix-prof"`.
#[tokio::test]
async fn roundtrip_full_chain_create_to_remove() {
    let fx = spawn_fixture().await;
    let id = "hotfix-prof";

    // 1. create
    expect_ok(
        &fx,
        IpcCommand::ProfileCreate {
            id: id.into(),
            display_name: "Hotfix Profile".into(),
            token: Some(fx.token.clone()),
        },
    )
    .await;
    let toml = read_master(&fx);
    assert!(
        toml.contains("[profiles.hotfix-prof]"),
        "master should hold the new named-map entry. Master content:\n{toml}",
    );

    // 2. update display_name
    expect_ok(
        &fx,
        IpcCommand::ProfileUpdate {
            id: id.into(),
            patch: ProfileUpdatePatch {
                display_name: Some("Hotfix Profile Renamed".into()),
                ..Default::default()
            },
            token: Some(fx.token.clone()),
        },
    )
    .await;
    let toml = read_master(&fx);
    assert!(
        toml.contains("Hotfix Profile Renamed"),
        "display_name update should land on disk. Master content:\n{toml}",
    );

    // 3. block-response = nxdomain
    expect_ok(
        &fx,
        IpcCommand::ProfileUpdate {
            id: id.into(),
            patch: ProfileUpdatePatch {
                block_response: Some(Some(
                    purge_warden::config::schema::profile::BlockResponseV1::Nxdomain,
                )),
                ..Default::default()
            },
            token: Some(fx.token.clone()),
        },
    )
    .await;
    let toml = read_master(&fx);
    assert!(
        toml.contains("block_response = \"nxdomain\""),
        "block_response should be set on disk. Master content:\n{toml}",
    );

    // 4. blocked-ttl = 120
    expect_ok(
        &fx,
        IpcCommand::ProfileUpdate {
            id: id.into(),
            patch: ProfileUpdatePatch {
                blocked_ttl_secs: Some(Some(120)),
                ..Default::default()
            },
            token: Some(fx.token.clone()),
        },
    )
    .await;
    let toml = read_master(&fx);
    assert!(
        toml.contains("blocked_ttl_secs = 120"),
        "blocked_ttl_secs should be set on disk. Master content:\n{toml}",
    );

    // 5. ecs = coarse
    expect_ok(
        &fx,
        IpcCommand::ProfileUpdate {
            id: id.into(),
            patch: ProfileUpdatePatch {
                ecs: Some(EcsPatch {
                    mode: Some(purge_warden::config::settings::EcsMode::Coarse),
                    source_prefix_v4: None,
                    source_prefix_v6: None,
                    clear: false,
                }),
                ..Default::default()
            },
            token: Some(fx.token.clone()),
        },
    )
    .await;
    let toml = read_master(&fx);
    assert!(
        toml.contains("mode = \"coarse\""),
        "ecs.mode should be set on disk. Master content:\n{toml}",
    );

    // 6. ecs-clear
    expect_ok(
        &fx,
        IpcCommand::ProfileUpdate {
            id: id.into(),
            patch: ProfileUpdatePatch {
                ecs: Some(EcsPatch {
                    clear: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
            token: Some(fx.token.clone()),
        },
    )
    .await;
    let toml = read_master(&fx);
    assert!(
        !toml.contains("mode = \"coarse\""),
        "ecs subtree should be cleared from disk. Master content:\n{toml}",
    );

    // 7. remove
    expect_ok(
        &fx,
        IpcCommand::ProfileDelete {
            id: id.into(),
            token: Some(fx.token.clone()),
        },
    )
    .await;
    let toml = read_master(&fx);
    assert!(
        !toml.contains("[profiles.hotfix-prof]"),
        "named-map entry should be gone from disk. Master content:\n{toml}",
    );
}

/// Direct regression for the §4.26 §1/2 bug: create then immediately
/// update — the lookup must find the entry by named-map key, not by
/// `[[profiles]]` `id` field. Pre-fix this returned
/// `IpcResponse::Error { message: "no profile with id \"X\"..." }`.
#[tokio::test]
async fn roundtrip_create_then_find_for_update() {
    let fx = spawn_fixture().await;
    let id = "regression-prof";

    expect_ok(
        &fx,
        IpcCommand::ProfileCreate {
            id: id.into(),
            display_name: "Original".into(),
            token: Some(fx.token.clone()),
        },
    )
    .await;

    let resp = socket_client::send_command(
        &fx.socket_path,
        &IpcCommand::ProfileUpdate {
            id: id.into(),
            patch: ProfileUpdatePatch {
                display_name: Some("Updated".into()),
                ..Default::default()
            },
            token: Some(fx.token.clone()),
        },
    )
    .await
    .expect("send_command");

    match resp {
        IpcResponse::Ok { .. } => {}
        IpcResponse::Error { message } => panic!(
            "post-create update must succeed (regression for §4.26 §1/2 \
             `find_target_for_id` array-of-tables-only lookup). Got error: {message}"
        ),
        other => panic!("unexpected response: {other:?}"),
    }
}

/// `remove` on a named-map entry must clear the `[profiles.<id>]` block
/// from the master entirely (`remove_profile` already handled this; the
/// hotfix only fixes the LOOKUP that precedes it). Pins the post-fix
/// disk state so a future regression in either function fails here.
#[tokio::test]
async fn roundtrip_remove_clears_named_map() {
    let fx = spawn_fixture().await;
    let id = "ephemeral-prof";

    expect_ok(
        &fx,
        IpcCommand::ProfileCreate {
            id: id.into(),
            display_name: "Ephemeral".into(),
            token: Some(fx.token.clone()),
        },
    )
    .await;
    assert!(read_master(&fx).contains("[profiles.ephemeral-prof]"));

    expect_ok(
        &fx,
        IpcCommand::ProfileDelete {
            id: id.into(),
            token: Some(fx.token.clone()),
        },
    )
    .await;
    let toml = read_master(&fx);
    assert!(
        !toml.contains("[profiles.ephemeral-prof]"),
        "after ProfileDelete the named-map entry must be gone. Master content:\n{toml}",
    );
    // The default profile must survive — `remove_profile` only deletes
    // the keyed sub-table, not the whole `[profiles]` namespace.
    assert!(
        toml.contains("[profiles.default]"),
        "default profile must not be collateral damage. Master content:\n{toml}",
    );
}

/// A line diff over the longest common subsequence; each hunk names its
/// first line in the new master.
fn line_diff(out: &mut String, before: &str, after: &str) {
    if before == after {
        return;
    }
    let old: Vec<&str> = before.split_inclusive('\n').collect();
    let new: Vec<&str> = after.split_inclusive('\n').collect();
    let mut common = vec![vec![0usize; new.len() + 1]; old.len() + 1];
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            common[i][j] = if old[i] == new[j] {
                common[i + 1][j + 1] + 1
            } else {
                common[i + 1][j].max(common[i][j + 1])
            };
        }
    }
    let (mut i, mut j, mut in_hunk) = (0, 0, false);
    while i < old.len() || j < new.len() {
        if i < old.len() && j < new.len() && old[i] == new[j] {
            (i, j, in_hunk) = (i + 1, j + 1, false);
            continue;
        }
        if !in_hunk {
            out.push_str(&format!("master @@ line {}\n", j + 1));
            in_hunk = true;
        }
        if i < old.len() && (j == new.len() || common[i + 1][j] >= common[i][j + 1]) {
            out.push_str(&format!("-{}\n", old[i].trim_end_matches('\n')));
            i += 1;
        } else {
            out.push_str(&format!("+{}\n", new[j].trim_end_matches('\n')));
            j += 1;
        }
    }
}

/// Pins the reply and the master bytes of every IPC policy write, so a
/// handler that moves onto a shared stage function keeps both. To print
/// the transcript instead of comparing it, set `WARDEN_PIN_PRINT=1`.
#[tokio::test]
async fn ipc_writes_pin_replies_and_master_diffs() {
    let fx = spawn_fixture().await;
    let token = Some(fx.token.clone());
    let steps = vec![
        IpcCommand::ProfileCreate {
            id: "kids".into(),
            display_name: "Kids".into(),
            token: token.clone(),
        },
        IpcCommand::ProfileUpdate {
            id: "kids".into(),
            patch: ProfileUpdatePatch {
                display_name: Some("Kids room".into()),
                blocked_ttl_secs: Some(Some(120)),
                ..Default::default()
            },
            token: token.clone(),
        },
        IpcCommand::DeviceAdd {
            client: purge_warden::config::settings::ClientConfig {
                name: "tv".into(),
                ip: "192.0.2.20".parse().unwrap(),
                mac: Some("02:00:00:00:00:20".into()),
                mac_aliases: vec![],
                profile: "kids".into(),
                owner: None,
                device_type: Some("TV".into()),
                department: None,
                group: None,
                notes: None,
            },
            token: token.clone(),
        },
        IpcCommand::DeviceUpdate {
            name: "tv".into(),
            patch: purge_warden::ipc::protocol::DevicePatch {
                ip: Some("192.0.2.21".parse().unwrap()),
                profile: Some("default".into()),
                ..Default::default()
            },
            token: token.clone(),
        },
        IpcCommand::DevicePromote {
            ip: "192.0.2.30".parse().unwrap(),
            name: "phone".into(),
            profile: "default".into(),
            owner: None,
            device_type: None,
            department: None,
            token: token.clone(),
        },
        IpcCommand::TrackingConfigUpdate {
            patch: purge_warden::ipc::protocol::TrackingPatch {
                query_log_enabled: Some(false),
                retention_days: Some(7),
                log_mode: None,
            },
            token: token.clone(),
        },
        IpcCommand::DeviceRemove {
            name: "tv".into(),
            token: token.clone(),
        },
        IpcCommand::ProfileDelete {
            id: "default".into(),
            token: token.clone(),
        },
        IpcCommand::ProfileDelete {
            id: "kids".into(),
            token: token.clone(),
        },
    ];
    let mut actual = String::new();
    for cmd in steps {
        let before = read_master(&fx);
        let verb = format!("{cmd:?}");
        let verb = verb.split([' ', '{']).next().unwrap_or_default();
        let reply = socket_client::send_command(&fx.socket_path, &cmd)
            .await
            .expect("send_command");
        actual.push_str(&format!("> {verb}\n"));
        match reply {
            IpcResponse::Ok { message } => actual.push_str(&format!("< ok: {message}\n")),
            IpcResponse::Error { message } => actual.push_str(&format!("< error: {message}\n")),
            other => actual.push_str(&format!("< {other:?}\n")),
        }
        line_diff(&mut actual, &before, &read_master(&fx));
    }
    let actual = actual.replace(&fx._tmp.path().display().to_string(), "$ROOT");
    if std::env::var_os("WARDEN_PIN_PRINT").is_some() {
        println!(">>> ipc_writes\n{actual}<<< ipc_writes");
        return;
    }
    assert_eq!(actual, IPC_WRITES, "the pinned IPC transcript changed");
}

const IPC_WRITES: &str = r#"> ProfileCreate
< ok: created profile "kids"
master @@ line 9
+[profiles.kids]
+display_name = "Kids"
+
> ProfileUpdate
< ok: updated profile "kids"
master @@ line 10
-display_name = "Kids"
+display_name = "Kids room"
+blocked_ttl_secs = 120
> DeviceAdd
< ok: added client "tv" (192.0.2.20)
master @@ line 15
+
+[[devices]]
+device_type = "TV"
+display_name = "tv"
+id = "tv"
+ip = "192.0.2.20"
+mac = "02:00:00:00:00:20"
+profile = "kids"
> DeviceUpdate
< ok: updated client "tv"
master @@ line 20
-ip = "192.0.2.20"
+ip = "192.0.2.21"
master @@ line 22
-profile = "kids"
+profile = "default"
> DevicePromote
< error: no profile resolver wired into this daemon — promote needs access to the live ARP table to pin a MAC, and that lives on the resolver. Restart the daemon via `warden --config <path> start`.
> TrackingConfigUpdate
< ok: tracking config updated
master @@ line 23
+
+[tracking]
+query_log_enabled = false
+retention_days = 7
> DeviceRemove
< ok: removed client "tv"
master @@ line 2
+devices= []
master @@ line 17
-[[devices]]
-device_type = "TV"
-display_name = "tv"
-id = "tv"
-ip = "192.0.2.21"
-mac = "02:00:00:00:00:20"
-profile = "default"
-
> ProfileDelete
< error: the change would leave the configuration invalid; see daemon log for the validator's full report. The change was NOT saved — the original file is unchanged.
> ProfileDelete
< ok: removed profile "kids"
master @@ line 10
-[profiles.kids]
-display_name = "Kids room"
-blocked_ttl_secs = 120
-
"#;

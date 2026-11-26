//! `warden lists remove` must ask the running daemon for one reload, and
//! none when nothing was removed. Until a reload the daemon keeps downloading
//! the removed source.
//!
//! `warn_if_frozen` opens the socket first, so the stub decodes each command
//! and counts `Reload`, not connections.
//!
//! Lives in its own test binary because it mutates the process-global
//! `XDG_CONFIG_HOME`, which would race sibling tests sharing a process.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use purge_warden::cli::commands::lists;
use purge_warden::ipc::protocol::{IpcCommand, IpcResponse};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

const URL: &str = "https://lists.example.invalid/ads.txt";

const MASTER: &str = r#"schema_version = 5

[server]
default_profile = "default"

[profiles.default]
display_name = "Default"

[[blocklists]]
id = "ads"
display_name = "Ads"
url = "https://lists.example.invalid/ads.txt"

[upstream]
servers = ["192.0.2.1:53"]
"#;

/// Accept connections forever and reply `Ok`, so `attempt_reload` reads the
/// outcome as `Reloaded` and takes no retry.
fn spawn_reload_counter(path: PathBuf, reloads: Arc<AtomicU32>) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(&path).expect("bind stub socket");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (reader, mut writer) = stream.into_split();
            let mut reader = BufReader::new(reader);
            let mut line = String::new();
            let _ = reader.read_line(&mut line).await;
            if matches!(
                serde_json::from_str(line.trim()),
                Ok(IpcCommand::Reload { .. })
            ) {
                reloads.fetch_add(1, Ordering::SeqCst);
            }
            let mut body = serde_json::to_string(&IpcResponse::Ok {
                message: "stub ok".into(),
            })
            .expect("encode stub response");
            body.push('\n');
            let _ = writer.write_all(body.as_bytes()).await;
            let _ = writer.shutdown().await;
        }
    })
}

#[tokio::test]
async fn a_removal_sends_one_reload_and_a_second_remove_sends_none() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // XDG is consulted before $HOME, and only when the file exists.
    let token_dir = tmp.path().join("xdg").join("purge-warden");
    std::fs::create_dir_all(&token_dir).expect("mk token dir");
    std::fs::write(token_dir.join("token"), "ps_stub-token\n").expect("write token");
    std::env::set_var("XDG_CONFIG_HOME", tmp.path().join("xdg"));

    let master = tmp.path().join("config.toml");
    std::fs::write(&master, MASTER).expect("seed master");

    let socket = tmp.path().join("control.sock");
    let reloads = Arc::new(AtomicU32::new(0));
    let server = spawn_reload_counter(socket.clone(), reloads.clone());

    lists::run_remove(&master, &socket, URL)
        .await
        .expect("remove");
    assert!(
        !std::fs::read_to_string(&master)
            .expect("read master")
            .contains(URL),
        "the entry must be gone from the config"
    );
    assert_eq!(
        reloads.load(Ordering::SeqCst),
        1,
        "a removal must send exactly one reload"
    );

    lists::run_remove(&master, &socket, URL)
        .await
        .expect("remove again");
    assert_eq!(
        reloads.load(Ordering::SeqCst),
        1,
        "removing what is not there must not reload"
    );

    server.abort();
}

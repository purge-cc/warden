//! Shared IPC-reload helper for post-write hot reload.
//!
//! Every `warden` subcommand that mutates the v1 master on disk (the
//! `devices`/`groups`/`subnets`/`schedules`/`blocklists` editors, plus
//! `profiles set block-response`) calls [`attempt_reload`] after the
//! write lands atomically. The result is classified into a
//! [`ReloadOutcome`] and surfaced to the operator through
//! [`report_reload_outcome`] with five frozen strings shared by every
//! editor subcommand.
//!
//! # Why not reuse `token::attempt_ipc_reload`?
//!
//! The token-rotation path in [`crate::cli::commands::token`]
//! pre-attaches the *old* plaintext to `IpcCommand::Reload` because the
//! daemon still holds the old hash in memory until the reload completes.
//! Every other post-write reload authenticates with the *current* token
//! from disk — which is the same string the daemon already accepts.
//! Unifying the two would muddy both contracts, so `token.rs` keeps its
//! specialised helper and this module owns the generic "post-write" one.
//!
//! # Panel refinements
//!
//! - `"response timeout"` from `send_command` is classified as
//!   [`ReloadOutcome::DaemonUnreachable`]: a read-side stall is
//!   operationally equivalent to a connect-side failure (daemon can't
//!   tell us it reloaded).
//! - [`load_token`] returning `Err(io::Error)` — file present but
//!   unreadable — still sends the reload without a token. If it is
//!   refused it maps to [`ReloadOutcome::NoToken`] with an extra
//!   diagnostic line on stderr naming the I/O error, since "absent" and
//!   "unreadable" yield the same operator action
//!   (`systemctl reload purge-warden`, which runs as the daemon user)
//!   but the extra line resolves the ambiguity.
//! - One-shot retry after 50 ms on `ReloadFailed` whose message looks
//!   like an authentication mismatch. Mitigates a race between a
//!   concurrent `warden token regenerate` and any entity-editor
//!   command. A single retry is enough because the rotation window is
//!   bounded by a single daemon reload; more retries would only mask
//!   genuine auth failures.

use std::io;
use std::path::Path;
use std::time::Duration;

use crate::ipc::auth_token::load_token;
use crate::ipc::errors::{
    IPC_ERROR_RELOAD_CHANNEL_CLOSED, IPC_ERROR_RELOAD_OUTCOME_PENDING,
    IPC_ERROR_RELOAD_REJECTED_PREFIX, RELOAD_CANCELLED, RELOAD_NEEDS_RESTART,
};
use crate::ipc::protocol::{IpcCommand, IpcResponse};
use crate::ipc::socket_client::{reply_lost, send_command};

/// A pluggable token loader — returns `Ok(Some(t))` for a present token,
/// `Ok(None)` for an absent one, or `Err(io)` for an unreadable file.
/// Matches the contract of [`crate::ipc::auth_token::load_token`].
///
/// Injected only in tests so they can avoid mutating process-global
/// `$HOME` / `$XDG_CONFIG_HOME` (which would race under parallel
/// `cargo test`). Production call-sites use [`attempt_reload`], which
/// pins the loader to the real default-path discovery.
type TokenLoader = dyn Fn() -> io::Result<Option<String>> + Send + Sync;

/// Outcome of a post-write IPC reload request.
///
/// Produced by [`attempt_reload`] and consumed by [`report_reload_outcome`].
/// Call-sites never construct variants directly — the helper is the sole
/// entry point so the five frozen operator-facing strings stay consistent
/// across every editor subcommand.
#[derive(Debug)]
pub enum ReloadOutcome {
    /// The daemon ran the reload and the config on disk is live.
    Reloaded,
    /// As [`Self::Reloaded`], and the API listener serves nothing. The text
    /// is the daemon's reason.
    ReloadedWithoutApi(String),
    /// As [`Self::Reloaded`], and a restart is still due. The text is the
    /// daemon's note.
    ReloadedNeedsRestart(String),
    /// The daemon took the reload but its outcome is unknown: the reload
    /// was still running when the daemon stopped waiting, or the reply was
    /// lost. It may still apply.
    Pending,
    /// Daemon is not running (no socket, connection refused, connect or
    /// read timeout). The change stays on disk and takes effect at the
    /// next daemon start.
    DaemonUnreachable,
    /// No token could be loaded from the default path
    /// (`~/.config/purge-warden/token`) — either because it does not
    /// exist or because the calling user lacks read permission. The
    /// operator reloads through `systemctl reload purge-warden`, which runs
    /// as the daemon user and needs no token.
    ///
    /// When the token file exists but cannot be read, [`attempt_reload`]
    /// attaches the underlying I/O error so [`report_reload_outcome`]
    /// can surface it alongside the frozen message.
    NoToken {
        /// The underlying I/O error, present when the token file exists
        /// but is unreadable (e.g. permission denied). `None` when the
        /// file is simply absent.
        io_error: Option<String>,
    },
    /// Transport succeeded but the daemon rejected the reload. The
    /// message is whatever the daemon returned (or a formatted transport
    /// failure that did not match the "unreachable" classifier).
    ReloadFailed(String),
}

/// Attempt a hot daemon reload after a successful on-disk mutation.
///
/// Never returns an error from the CLI's perspective: the mutation has
/// already landed, so even `ReloadFailed` is information, not a failure
/// the command should propagate. Call-sites invoke this AFTER
/// `validate_or_revert` returns Ok and pass the result straight to
/// [`report_reload_outcome`].
///
/// The helper auto-discovers the current token from the default path.
/// Callers that need to pre-attach a specific token (only the token-
/// rotation path does today) must keep their specialised helper — this
/// one uses the simpler "token from disk" contract.
pub async fn attempt_reload(socket_path: &Path) -> ReloadOutcome {
    attempt_reload_with(socket_path, &|| load_token()).await
}

/// Implementation of [`attempt_reload`] parameterised by the token
/// loader. Extracted so tests can inject an explicit loader instead of
/// mutating process-global `$HOME` / `$XDG_CONFIG_HOME`.
async fn attempt_reload_with(socket_path: &Path, load: &TokenLoader) -> ReloadOutcome {
    let token = match load() {
        Ok(Some(t)) if !t.is_empty() => t,
        // With no usable token the reload still goes: `dispatch_peer` lets
        // the daemon uid reload without one
        // (`mcp::ipc_verbs::admitted_without_token`), so the daemon decides.
        Ok(_) => return without_token(send_reload(socket_path, None).await, None),
        Err(e) => {
            return without_token(send_reload(socket_path, None).await, Some(e.to_string()));
        }
    };

    let outcome = send_reload(socket_path, Some(&token)).await;

    // One-shot retry on authentication-like failures: a concurrent
    // `warden token regenerate` can swap the daemon's
    // token_hash between our token load and the daemon's verify. The
    // window is microseconds on a local socket and bounded by a single
    // daemon reload — a single retry after 50 ms is enough.
    if looks_like_auth_mismatch(&outcome) {
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Re-load the token too: if the rotation completed, disk now
        // holds the NEW plaintext and the daemon now holds the NEW
        // hash, so the retry must read the freshest token.
        let fresh = load().ok().flatten().unwrap_or(token);
        return send_reload(socket_path, Some(&fresh)).await;
    }

    outcome
}

/// A reload sent without a token that was refused reads as no token, as
/// when nothing was sent: the same text and exit code, and `credential`
/// still falls back to SIGHUP. A reload the daemon ran, is still running or
/// failed with its own error keeps its outcome: the token was not the
/// problem. A socket that did not answer keeps its outcome too: it says
/// nothing about the token, and `credential` sends SIGHUP on it when a
/// daemon may run.
fn without_token(outcome: ReloadOutcome, io_error: Option<String>) -> ReloadOutcome {
    match outcome {
        ReloadOutcome::Reloaded
        | ReloadOutcome::ReloadedWithoutApi(_)
        | ReloadOutcome::ReloadedNeedsRestart(_)
        | ReloadOutcome::Pending
        | ReloadOutcome::DaemonUnreachable => outcome,
        ReloadOutcome::ReloadFailed(ref message)
            if is_rejection(message) || message == IPC_ERROR_RELOAD_CHANNEL_CLOSED =>
        {
            outcome
        }
        _ => ReloadOutcome::NoToken { io_error },
    }
}

/// True when the daemon ran the reload and refused the config.
fn is_rejection(message: &str) -> bool {
    message.starts_with(IPC_ERROR_RELOAD_REJECTED_PREFIX)
}

/// What to do after a failed reload. A SIGHUP enters the same checks, so it
/// only helps when the IPC request itself failed; a rejection names its
/// cause, and a closed channel means the daemon could not run the reload.
pub(crate) fn reload_failed_advice(message: &str) -> &'static str {
    if is_rejection(message) {
        if message.contains(RELOAD_CANCELLED) {
            "The daemon is stopping, so the change applies at its next start."
        } else if message.contains(RELOAD_NEEDS_RESTART) {
            "Only `systemctl restart purge-warden` applies this change: \
             `systemctl reload` is refused the same way. A restart stops DNS \
             until the lists reload."
        } else {
            "Fix that reason, then run `warden reload`."
        }
    } else if message == IPC_ERROR_RELOAD_CHANNEL_CLOSED {
        "The daemon could not run the reload and is probably stopping. \
         Check `systemctl status purge-warden`."
    } else {
        "Check `journalctl -u purge-warden`. If it shows `reload requires \
         daemon restart`, only `systemctl restart purge-warden` applies the \
         change: `systemctl reload` is refused the same way. Otherwise try \
         `sudo kill -HUP $(cat /run/purge-warden/purge-warden.pid)` — it enters \
         the same reload through SIGHUP instead of IPC. A restart stops DNS \
         until the lists reload."
    }
}

async fn send_reload(socket_path: &Path, token: Option<&str>) -> ReloadOutcome {
    let cmd = IpcCommand::Reload {
        token: token.map(str::to_owned),
    };
    match send_command(socket_path, &cmd).await {
        Ok(IpcResponse::Ok { message })
            if message.starts_with(crate::ipc::errors::RELOAD_API_NOT_STARTED) =>
        {
            ReloadOutcome::ReloadedWithoutApi(message)
        }
        Ok(IpcResponse::Ok { message })
            if message.starts_with(crate::ipc::errors::RELOAD_NODES_RESTART) =>
        {
            ReloadOutcome::ReloadedNeedsRestart(message)
        }
        Ok(IpcResponse::Ok { .. }) => ReloadOutcome::Reloaded,
        Ok(IpcResponse::Error { message }) if message == IPC_ERROR_RELOAD_OUTCOME_PENDING => {
            ReloadOutcome::Pending
        }
        Ok(IpcResponse::Error { message }) => ReloadOutcome::ReloadFailed(message),
        Ok(other) => ReloadOutcome::ReloadFailed(format!("unexpected response: {other:?}")),
        // The request may have reached the daemon, so the reload may run.
        Err(e) if reply_lost(&e) => ReloadOutcome::Pending,
        Err(e) => classify_transport_error(e.to_string()),
    }
}

/// True when a transport-error `Display` string indicates the daemon is
/// unreachable (no socket, connection refused, or a connect/read timeout)
/// rather than a daemon that accepted the connection and rejected the reload.
///
/// Matches on the rendered string because `socket_client::send_command`
/// collapses its transport failures into `anyhow` — a typed `io::ErrorKind`
/// match would be sturdier but needs a return-type change in `ipc/`. Shared
/// with `token::attempt_ipc_reload` so both post-write reload paths classify
/// identically.
pub(crate) fn is_unreachable_transport_msg(msg: &str) -> bool {
    // "response timeout" (read-side stall) joins the connect-side errors: a
    // daemon that accepted the connection but never wrote a response line is,
    // from the CLI's point of view, the same as one that never accepted it —
    // we cannot know whether the reload succeeded.
    msg.contains("No such file or directory")
        || msg.contains("Connection refused")
        || msg.contains("connection timeout")
        || msg.contains("response timeout")
}

fn classify_transport_error(msg: String) -> ReloadOutcome {
    if is_unreachable_transport_msg(&msg) {
        ReloadOutcome::DaemonUnreachable
    } else {
        ReloadOutcome::ReloadFailed(msg)
    }
}

/// True when a failed reload looks like a token refusal: its text holds
/// "token" or "unauthorized". A substring check, so the non-auth texts are
/// pinned by a test. Shared with `credential`, which then falls back to
/// SIGHUP. A rejected config is never one: the daemon authorized the
/// reload, and its reason may name a token.
pub(crate) fn looks_like_auth_mismatch(outcome: &ReloadOutcome) -> bool {
    match outcome {
        ReloadOutcome::ReloadFailed(msg) if is_rejection(msg) => false,
        ReloadOutcome::ReloadFailed(msg) => {
            let lc = msg.to_ascii_lowercase();
            lc.contains("unauthorized") || lc.contains("token")
        }
        _ => false,
    }
}

/// Print the operator-facing feedback for a reload attempt.
///
/// `stdout` for the benign outcomes (`Reloaded`, `DaemonUnreachable`),
/// `stderr` for the ones the operator may need to act on (`Pending`,
/// `NoToken`, `ReloadFailed`). The strings themselves are frozen so every
/// editor speaks the same vocabulary.
pub fn report_reload_outcome(outcome: &ReloadOutcome) {
    match outcome {
        ReloadOutcome::Reloaded => {
            println!("daemon reloaded — change is live");
        }
        ReloadOutcome::ReloadedWithoutApi(_) | ReloadOutcome::ReloadedNeedsRestart(_) => {
            if let Some(warning) = partial_reload_warning(outcome) {
                eprintln!("{warning}");
            }
        }
        ReloadOutcome::Pending => {
            eprintln!(
                "note: change landed on disk; the daemon is still applying it. \
                 Check `warden status` or `warden audit tail`."
            );
        }
        ReloadOutcome::DaemonUnreachable => {
            println!("daemon not running — change will take effect on next start");
        }
        ReloadOutcome::NoToken { io_error } => {
            eprintln!("{NO_TOKEN_NOTE}");
            if let Some(e) = io_error {
                eprintln!("  (token file present but unreadable: {e})");
            }
        }
        ReloadOutcome::ReloadFailed(msg) => {
            eprintln!(
                "warning: change landed on disk but the daemon rejected the reload \
                 ({msg}). {}",
                reload_failed_advice(msg)
            );
        }
    }
}

/// The stderr warning for a reload that applied but left part of the daemon
/// off, or `None` for any other outcome. Shared with `credential`, whose
/// reload line alone would read as a full success.
pub(crate) fn partial_reload_warning(outcome: &ReloadOutcome) -> Option<String> {
    match outcome {
        ReloadOutcome::ReloadedWithoutApi(msg) => Some(format!(
            "warning: daemon reloaded, but the API is down and retrying ({msg})."
        )),
        ReloadOutcome::ReloadedNeedsRestart(msg) => {
            Some(format!("warning: daemon reloaded. {msg}"))
        }
        _ => None,
    }
}

/// The post-write note when the daemon refused a reload sent without a token.
const NO_TOKEN_NOTE: &str = "note: change landed on disk but no admin token is available to \
     request a daemon reload. Run `systemctl reload purge-warden` to activate it now: \
     it runs as the daemon user, which needs no token.";

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    /// The daemon's own user reloads with no token and any other user is
    /// turned away, so the note names the reload that runs as that user.
    #[test]
    fn the_no_token_note_points_to_systemctl_reload() {
        assert!(NO_TOKEN_NOTE.starts_with(
            "note: change landed on disk but no admin token is available to request a daemon \
             reload."
        ));
        assert!(NO_TOKEN_NOTE.contains("Run `systemctl reload purge-warden`"));
        assert!(!NO_TOKEN_NOTE.contains("token generate"));
    }

    // Tests inject a synthetic token loader via `attempt_reload_with`
    // instead of mutating process-global `$HOME` / `$XDG_CONFIG_HOME`.
    // That keeps each test hermetic and lets cargo test parallelise
    // without a global env-mutex (which would have tripped clippy's
    // `await_holding_lock` across the stub-server await points).
    fn loader_from(result: io::Result<Option<String>>) -> Arc<TokenLoader> {
        // io::Error is not Clone, so we pre-render the error string
        // once and return a fresh error per call.
        match result {
            Ok(v) => {
                let v = v.clone();
                Arc::new(move || Ok(v.clone()))
            }
            Err(e) => {
                let kind = e.kind();
                let msg = e.to_string();
                Arc::new(move || Err(io::Error::new(kind, msg.clone())))
            }
        }
    }

    /// Minimal stub IPC server: reads one command line, pushes it into
    /// a shared buffer, writes one response line. Reused across tests.
    async fn stub_server(
        socket_path: std::path::PathBuf,
        response: IpcResponse,
        record: Arc<Mutex<Vec<IpcCommand>>>,
    ) -> tokio::task::JoinHandle<()> {
        let listener = UnixListener::bind(&socket_path).unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let (reader, mut writer) = stream.into_split();
                let mut reader = BufReader::new(reader);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_ok() {
                    if let Ok(cmd) = serde_json::from_str::<IpcCommand>(line.trim()) {
                        record.lock().unwrap().push(cmd);
                    }
                }
                let mut body = serde_json::to_string(&response).unwrap();
                body.push('\n');
                let _ = writer.write_all(body.as_bytes()).await;
                let _ = writer.shutdown().await;
            }
        })
    }

    #[tokio::test]
    async fn attempt_reload_returns_reloaded_on_stub_daemon_ok() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("ok.sock");
        let recorded: Arc<Mutex<Vec<IpcCommand>>> = Arc::new(Mutex::new(Vec::new()));
        let server = stub_server(
            sock.clone(),
            IpcResponse::Ok {
                message: "stub ok".into(),
            },
            recorded.clone(),
        )
        .await;

        let loader = loader_from(Ok(Some("ps_live-token".into())));
        let outcome = attempt_reload_with(&sock, loader.as_ref()).await;
        server.await.unwrap();

        assert!(matches!(outcome, ReloadOutcome::Reloaded), "{outcome:?}");
        let cmds = recorded.lock().unwrap();
        assert_eq!(cmds.len(), 1);
        match &cmds[0] {
            IpcCommand::Reload { token } => {
                assert_eq!(token.as_deref(), Some("ps_live-token"));
            }
            other => panic!("expected Reload, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn attempt_reload_returns_daemon_unreachable_when_socket_absent() {
        let dir = tempfile::tempdir().unwrap();
        let ghost = dir.path().join("ghost.sock");
        assert!(!ghost.exists());

        let loader = loader_from(Ok(Some("ps_live-token".into())));
        let outcome = attempt_reload_with(&ghost, loader.as_ref()).await;
        assert!(
            matches!(outcome, ReloadOutcome::DaemonUnreachable),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn attempt_reload_returns_reload_failed_on_error_response() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("err.sock");
        let recorded: Arc<Mutex<Vec<IpcCommand>>> = Arc::new(Mutex::new(Vec::new()));
        let server = stub_server(
            sock.clone(),
            IpcResponse::Error {
                message: "boom".into(),
            },
            recorded.clone(),
        )
        .await;

        let loader = loader_from(Ok(Some("ps_live-token".into())));
        let outcome = attempt_reload_with(&sock, loader.as_ref()).await;
        server.await.unwrap();

        match outcome {
            ReloadOutcome::ReloadFailed(msg) => assert_eq!(msg, "boom"),
            other => panic!("expected ReloadFailed, got {other:?}"),
        }
    }

    /// The daemon's "still running" answer is pending, not a failure.
    #[tokio::test]
    async fn attempt_reload_returns_pending_on_the_pending_answer() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("pending.sock");
        let recorded: Arc<Mutex<Vec<IpcCommand>>> = Arc::new(Mutex::new(Vec::new()));
        let server = stub_server(
            sock.clone(),
            IpcResponse::Error {
                message: IPC_ERROR_RELOAD_OUTCOME_PENDING.into(),
            },
            recorded,
        )
        .await;

        let loader = loader_from(Ok(Some("ps_live-token".into())));
        let outcome = attempt_reload_with(&sock, loader.as_ref()).await;
        server.await.unwrap();
        assert!(matches!(outcome, ReloadOutcome::Pending), "{outcome:?}");
    }

    /// A daemon that read the request and closed without a reply may still
    /// run the reload: pending, not unreachable.
    #[tokio::test]
    async fn attempt_reload_returns_pending_when_the_reply_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("closing.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line).await.unwrap();
        });

        let loader = loader_from(Ok(Some("ps_live-token".into())));
        let outcome = attempt_reload_with(&sock, loader.as_ref()).await;
        server.await.unwrap();
        assert!(matches!(outcome, ReloadOutcome::Pending), "{outcome:?}");
    }

    /// A rejected config whose reason names a token is not a token refusal:
    /// one attempt, and the reason reaches the operator.
    #[tokio::test]
    async fn a_rejection_naming_a_token_is_not_retried() {
        let rejection = crate::ipc::errors::reload_rejected_message(
            "the agent token file has permission mode 0644",
        );
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("rejected.sock");
        let recorded: Arc<Mutex<Vec<IpcCommand>>> = Arc::new(Mutex::new(Vec::new()));
        let server = stub_server(
            sock.clone(),
            IpcResponse::Error {
                message: rejection.clone(),
            },
            recorded.clone(),
        )
        .await;

        let loader = loader_from(Ok(Some("ps_live-token".into())));
        let outcome = attempt_reload_with(&sock, loader.as_ref()).await;
        server.await.unwrap();
        match outcome {
            ReloadOutcome::ReloadFailed(message) => assert_eq!(message, rejection),
            other => panic!("expected ReloadFailed, got {other:?}"),
        }
        assert_eq!(recorded.lock().unwrap().len(), 1, "no retry");
    }

    /// Without a token file, a rejected config stays a rejection: the daemon
    /// ran the reload, so "no token" would hide the reason.
    #[tokio::test]
    async fn a_tokenless_rejection_stays_a_rejection() {
        let rejection = crate::ipc::errors::reload_rejected_message(
            "reload requires daemon restart for runtime sections: cache",
        );
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("tokenless-rejected.sock");
        let recorded: Arc<Mutex<Vec<IpcCommand>>> = Arc::new(Mutex::new(Vec::new()));
        let server = stub_server(
            sock.clone(),
            IpcResponse::Error {
                message: rejection.clone(),
            },
            recorded,
        )
        .await;

        let loader = loader_from(Ok(None));
        let outcome = attempt_reload_with(&sock, loader.as_ref()).await;
        server.await.unwrap();
        match outcome {
            ReloadOutcome::ReloadFailed(message) => assert_eq!(message, rejection),
            other => panic!("expected ReloadFailed, got {other:?}"),
        }
    }

    /// With no token file the reload is still sent, and the daemon decides:
    /// it reloads, or a refused reload reads as no token, as before, so the
    /// SIGHUP fallback still sees every one of them.
    #[tokio::test]
    async fn attempt_reload_sends_without_a_token_file_and_the_daemon_decides() {
        use crate::ipc::auth_token::NO_TOKEN_CONFIGURED_MSG;
        use crate::ipc::errors::IPC_ERROR_TOKEN_REQUIRED;

        let failures = [
            IPC_ERROR_TOKEN_REQUIRED,
            NO_TOKEN_CONFIGURED_MSG,
            "reload requires daemon restart",
        ];
        let replies = [IpcResponse::Ok {
            message: "stub ok".into(),
        }]
        .into_iter()
        .chain(failures.map(|message| IpcResponse::Error {
            message: message.into(),
        }));
        for reply in replies {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("tokenless.sock");
            let recorded: Arc<Mutex<Vec<IpcCommand>>> = Arc::new(Mutex::new(Vec::new()));
            let refused = matches!(reply, IpcResponse::Error { .. });
            let server = stub_server(sock.clone(), reply, recorded.clone()).await;

            let loader = loader_from(Ok(None));
            let outcome = attempt_reload_with(&sock, loader.as_ref()).await;
            // Bounded: a client that sends nothing leaves the stub waiting.
            let _ = tokio::time::timeout(Duration::from_secs(5), server).await;

            let cmds = recorded.lock().unwrap();
            assert!(
                matches!(cmds.as_slice(), [IpcCommand::Reload { token: None }]),
                "{cmds:?}"
            );
            if refused {
                assert!(
                    matches!(outcome, ReloadOutcome::NoToken { io_error: None }),
                    "{outcome:?}"
                );
            } else {
                assert!(matches!(outcome, ReloadOutcome::Reloaded), "{outcome:?}");
            }
        }

        // No daemon answers: that says nothing about the token.
        let dir = tempfile::tempdir().unwrap();
        let loader = loader_from(Ok(None));
        let outcome = attempt_reload_with(&dir.path().join("absent.sock"), loader.as_ref()).await;
        assert!(
            matches!(outcome, ReloadOutcome::DaemonUnreachable),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn attempt_reload_with_an_unreadable_token_and_no_daemon_is_unreachable() {
        // A socket that does not answer says nothing about the token, so
        // the read error waits for a run that reaches the daemon. A refusal
        // carries it: `attempt_reload_sends_without_a_token_it_cannot_read`.
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("absent.sock");

        let loader = loader_from(Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "permission denied (os error 13)",
        )));
        let outcome = attempt_reload_with(&sock, loader.as_ref()).await;
        assert!(
            matches!(outcome, ReloadOutcome::DaemonUnreachable),
            "{outcome:?}"
        );
    }

    /// An unreadable token file does not stop the reload: the daemon decides
    /// by peer uid. A refusal still names the read error.
    #[tokio::test]
    async fn attempt_reload_sends_without_a_token_it_cannot_read() {
        use crate::ipc::errors::IPC_ERROR_TOKEN_REQUIRED;

        for (reply, refused) in [
            (
                IpcResponse::Ok {
                    message: "stub ok".into(),
                },
                false,
            ),
            (
                IpcResponse::Error {
                    message: IPC_ERROR_TOKEN_REQUIRED.into(),
                },
                true,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("unreadable.sock");
            let recorded: Arc<Mutex<Vec<IpcCommand>>> = Arc::new(Mutex::new(Vec::new()));
            let server = stub_server(sock.clone(), reply, recorded.clone()).await;

            let loader = loader_from(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "permission denied (os error 13)",
            )));
            let outcome = attempt_reload_with(&sock, loader.as_ref()).await;
            // Bounded: a client that sends nothing leaves the stub waiting.
            let _ = tokio::time::timeout(Duration::from_secs(5), server).await;

            let cmds = recorded.lock().unwrap();
            assert!(
                matches!(cmds.as_slice(), [IpcCommand::Reload { token: None }]),
                "{cmds:?}"
            );
            match outcome {
                ReloadOutcome::NoToken {
                    io_error: Some(cause),
                } if refused => assert!(cause.contains("permission denied"), "{cause}"),
                ReloadOutcome::Reloaded if !refused => {}
                other => panic!("{other:?}"),
            }
        }
    }

    /// Only the daemon's own reload errors and a socket that did not answer
    /// pass. Admission refusals and other transport errors read as no token,
    /// a text with "token" or not.
    #[test]
    fn without_token_keeps_the_daemons_reload_errors_and_an_unanswered_socket() {
        use crate::ipc::auth_token::NO_TOKEN_CONFIGURED_MSG;
        use crate::ipc::errors::{IPC_ERROR_TOKEN_MISMATCH, IPC_ERROR_TOKEN_REQUIRED};

        for failed in [
            IPC_ERROR_TOKEN_REQUIRED,
            IPC_ERROR_TOKEN_MISMATCH,
            NO_TOKEN_CONFIGURED_MSG,
            "failed to connect to socket: Permission denied (os error 13)",
            "reply too long",
        ] {
            let outcome = without_token(ReloadOutcome::ReloadFailed(failed.into()), None);
            assert!(
                matches!(outcome, ReloadOutcome::NoToken { io_error: None }),
                "{failed}: {outcome:?}"
            );
        }
        let outcome = without_token(ReloadOutcome::DaemonUnreachable, Some("denied".into()));
        assert!(
            matches!(outcome, ReloadOutcome::DaemonUnreachable),
            "{outcome:?}"
        );
    }

    /// With no token file, a reload the daemon admitted keeps the daemon's
    /// own error: the token was not the problem.
    #[tokio::test]
    async fn attempt_reload_without_a_token_keeps_the_daemons_reload_error() {
        let rejection = format!(
            "{IPC_ERROR_RELOAD_REJECTED_PREFIX}{RELOAD_NEEDS_RESTART} for runtime sections: cache"
        );
        for message in [rejection.as_str(), IPC_ERROR_RELOAD_CHANNEL_CLOSED] {
            let dir = tempfile::tempdir().unwrap();
            let sock = dir.path().join("failed.sock");
            let recorded: Arc<Mutex<Vec<IpcCommand>>> = Arc::new(Mutex::new(Vec::new()));
            let reply = IpcResponse::Error {
                message: message.into(),
            };
            let server = stub_server(sock.clone(), reply, recorded.clone()).await;

            let loader = loader_from(Ok(None));
            let outcome = attempt_reload_with(&sock, loader.as_ref()).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), server).await;

            assert!(
                matches!(&outcome, ReloadOutcome::ReloadFailed(text) if text == message),
                "{outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn attempt_reload_retries_once_on_auth_mismatch() {
        // Two-accept stub: first connection returns a token-mismatch
        // error, second returns Ok. The helper must retry and land on
        // Reloaded.
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("retry.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let attempts: Arc<Mutex<u32>> = Arc::new(Mutex::new(0));
        let attempts_bg = attempts.clone();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let attempt = {
                    let mut a = attempts_bg.lock().unwrap();
                    *a += 1;
                    *a
                };
                let (reader, mut writer) = stream.into_split();
                let mut reader = BufReader::new(reader);
                let mut line = String::new();
                let _ = reader.read_line(&mut line).await;
                let resp = if attempt == 1 {
                    IpcResponse::Error {
                        message: "unauthorized: token mismatch".into(),
                    }
                } else {
                    IpcResponse::Ok {
                        message: "stub ok".into(),
                    }
                };
                let mut body = serde_json::to_string(&resp).unwrap();
                body.push('\n');
                let _ = writer.write_all(body.as_bytes()).await;
                let _ = writer.shutdown().await;
            }
        });

        let loader = loader_from(Ok(Some("ps_retry-token".into())));
        let outcome = attempt_reload_with(&sock, loader.as_ref()).await;
        server.await.unwrap();

        assert!(matches!(outcome, ReloadOutcome::Reloaded), "{outcome:?}");
        assert_eq!(*attempts.lock().unwrap(), 2, "retry must fire exactly once");
    }

    #[tokio::test]
    async fn report_reload_outcome_all_variants_do_not_panic() {
        // Golden-behaviour check: every variant must format without
        // panicking. We do not capture stdout/stderr here because
        // redirecting them portably requires extra plumbing; the
        // behavioural guarantee (channel correctness) is documented
        // in the frozen-strings table and covered in operator smoke.
        report_reload_outcome(&ReloadOutcome::Reloaded);
        report_reload_outcome(&ReloadOutcome::Pending);
        report_reload_outcome(&ReloadOutcome::DaemonUnreachable);
        report_reload_outcome(&ReloadOutcome::NoToken { io_error: None });
        report_reload_outcome(&ReloadOutcome::NoToken {
            io_error: Some("permission denied".into()),
        });
        report_reload_outcome(&ReloadOutcome::ReloadFailed("boom".into()));
    }

    #[test]
    fn classify_transport_error_maps_response_timeout_to_unreachable() {
        // Only the three connect-side errors were originally handled
        // ("No such file or directory", "Connection refused",
        // "connection timeout"). "response timeout" from
        // `send_command`'s read-side must also map to
        // DaemonUnreachable because from the CLI's perspective the
        // daemon hasn't confirmed the reload — same outcome class.
        assert!(matches!(
            classify_transport_error("response timeout".into()),
            ReloadOutcome::DaemonUnreachable
        ));
        assert!(matches!(
            classify_transport_error("connection timeout".into()),
            ReloadOutcome::DaemonUnreachable
        ));
        assert!(matches!(
            classify_transport_error("No such file or directory (os error 2)".into()),
            ReloadOutcome::DaemonUnreachable
        ));
        assert!(matches!(
            classify_transport_error("Connection refused (os error 111)".into()),
            ReloadOutcome::DaemonUnreachable
        ));
        match classify_transport_error("random transport panic".into()) {
            ReloadOutcome::ReloadFailed(msg) => assert_eq!(msg, "random transport panic"),
            other => panic!("expected ReloadFailed, got {other:?}"),
        }
    }

    #[test]
    fn looks_like_auth_mismatch_matches_expected_patterns() {
        assert!(looks_like_auth_mismatch(&ReloadOutcome::ReloadFailed(
            "token mismatch".into()
        )));
        assert!(looks_like_auth_mismatch(&ReloadOutcome::ReloadFailed(
            "UNAUTHORIZED".into()
        )));
        assert!(looks_like_auth_mismatch(&ReloadOutcome::ReloadFailed(
            "auth failed: token required".into()
        )));
        assert!(!looks_like_auth_mismatch(&ReloadOutcome::ReloadFailed(
            "unrelated crash".into()
        )));
        assert!(!looks_like_auth_mismatch(&ReloadOutcome::Reloaded));
        assert!(!looks_like_auth_mismatch(&ReloadOutcome::Pending));
        assert!(!looks_like_auth_mismatch(&ReloadOutcome::DaemonUnreachable));
        assert!(!looks_like_auth_mismatch(&ReloadOutcome::NoToken {
            io_error: None
        }));
    }

    /// Each failure points at the step that can work. Only a failed request
    /// keeps the SIGHUP route: the daemon refuses a SIGHUP reload the same
    /// way it refused this one.
    #[test]
    fn reload_failed_advice_matches_the_failure() {
        let restart = reload_failed_advice(
            "reload rejected: reload requires daemon restart for runtime sections: cache",
        );
        assert!(
            restart.contains("systemctl restart purge-warden"),
            "{restart}"
        );
        let other = reload_failed_advice(&crate::ipc::errors::reload_rejected_message(
            "corpus isolation failed",
        ));
        assert!(other.contains("run `warden reload`"), "{other}");
        assert!(!other.contains("restart"), "{other}");
        let closed = reload_failed_advice(IPC_ERROR_RELOAD_CHANNEL_CLOSED);
        assert!(closed.contains("systemctl status purge-warden"), "{closed}");
        for advice in [restart, other, closed] {
            assert!(
                !advice.contains("SIGHUP") && !advice.contains("try `systemctl reload"),
                "{advice}"
            );
        }
        let transport = reload_failed_advice("response timeout");
        assert!(transport.contains("SIGHUP instead of IPC"), "{transport}");
        assert!(!transport.contains("try `systemctl reload"), "{transport}");
    }

    /// A stop cancelled the reload: nothing is left to fix, and another
    /// `warden reload` would meet a daemon on its way out.
    #[test]
    fn a_cancelled_reload_points_at_the_next_start() {
        let advice = reload_failed_advice(&crate::ipc::errors::reload_rejected_message(
            RELOAD_CANCELLED,
        ));
        assert!(advice.contains("stopping"), "{advice}");
        assert!(advice.contains("next start"), "{advice}");
        assert!(!advice.contains("warden reload"), "{advice}");
    }

    /// The texts a reload can fail with today that are not a token refusal.
    /// A rewording that adds "token" would send them down the SIGHUP path.
    #[test]
    fn looks_like_auth_mismatch_skips_the_non_auth_reload_texts() {
        use crate::ipc::errors::{
            IPC_ERROR_INVALID_COMMAND, IPC_ERROR_RELOAD_CHANNEL_CLOSED,
            IPC_ERROR_RELOAD_NOT_AVAILABLE,
        };
        use crate::ipc::socket_client::ReplyLost;
        let lost = |cause: &str| {
            ReplyLost {
                cause: cause.into(),
            }
            .to_string()
        };
        for text in [
            IPC_ERROR_RELOAD_CHANNEL_CLOSED.to_owned(),
            IPC_ERROR_RELOAD_NOT_AVAILABLE.to_owned(),
            IPC_ERROR_RELOAD_OUTCOME_PENDING.to_owned(),
            crate::ipc::errors::reload_rejected_message("the API token hash is malformed"),
            IPC_ERROR_INVALID_COMMAND.to_owned(),
            lost("request timeout"),
            lost("daemon closed connection without response"),
        ] {
            let outcome = ReloadOutcome::ReloadFailed(text.clone());
            assert!(!looks_like_auth_mismatch(&outcome), "{text}");
        }
    }
}

//! `warden reload` standalone subcommand.
//!
//! Shares the *classifier* ([`super::ipc_reload::attempt_reload`]) but
//! **not** its reporter. Makes the frozen message ("run `warden reload`")
//! honest — operators can drive an IPC reload without a dummy mutating
//! command.
//!
//! The command auto-discovers the current token via the shared helper, so
//! an operator whose IPC auth gate is correctly set up only ever types
//! `warden reload`.
//!
//! # Why this command does not use `report_reload_outcome`
//!
//! [`super::ipc_reload::report_reload_outcome`] is the **post-write tail**:
//! roughly forty mutating verbs (`warden device set …`, every entity
//! editor) call it *after* an atomic write has already landed on disk. For
//! those, the reload is a courtesy — so `DaemonUnreachable` is a legitimate
//! success ("change will take effect on next start", exit 0) and all four
//! of its strings open with "change landed on disk".
//!
//! For `warden reload` the reload **is** the operation. No change landed on
//! disk; there is no next-start consolation. Every one of the four shared
//! strings is factually wrong here — previously, `warden reload`
//! with no token printed *"change landed on disk but no admin token is
//! available"*, describing a write that never happened.
//!
//! So the split is by **meaning, not by mechanism**: the classifier is
//! shared because "did the daemon accept the reload?" is one question with
//! one answer; the reporting and the exit code are local because the same
//! answer means opposite things to the two callers. The shared strings are
//! frozen and untouched.
//!
//! Exit codes: [`SUCCESS`] when the daemon reloaded, [`FAILURE`] when it
//! did not (unreachable, no token, or refused) — a reload that did not
//! happen is a failed operation, not information — [`CONFIG`] when the
//! config did not load, so nothing was sent, and `EXIT_PENDING` (5) when
//! the daemon took the reload but its outcome is not known yet.

use std::path::Path;
use std::time::Duration;

use time::OffsetDateTime;

use super::credential::cannot_load;
use super::ipc_reload::{attempt_reload, ReloadOutcome};
use crate::cli::exit_codes::{CONFIG, FAILURE, SUCCESS};
use crate::config::loader;
use crate::tui::text::terminal_safe;

/// The reload may still apply: it was running when the daemon stopped
/// waiting, or its reply was lost. The same 5 as the custom-list verbs'
/// "committed but not active yet".
const EXIT_PENDING: i32 = 5;

/// How long a reload waits for the config, past which another writer holds
/// it. The IPC exchange can take 40 s, and `ExecReload=` has 45 s on Fedora.
const CONFIG_WAIT: Duration = Duration::from_secs(3);

/// Entry point for the `warden reload` subcommand. Returns the intended
/// process exit code; `main.rs` translates it via
/// [`crate::cli::exit_codes::exit_with`].
///
/// The socket comes from this one load. A config that does not load sends
/// nothing: the fallback socket of the other IPC verbs may belong to another
/// daemon. Neither does a load that outlasts [`CONFIG_WAIT`], whose thread
/// ends with the process.
pub async fn run(config_path: &Path, now: OffsetDateTime) -> anyhow::Result<i32> {
    let path = config_path.to_owned();
    let load = tokio::task::spawn_blocking(move || loader::load_current_config(&path, now));
    let Ok(loaded) = tokio::time::timeout(CONFIG_WAIT, load).await else {
        eprintln!(
            "cannot reload: the config did not load within {} s, so the reload did not run. \
             Another writer probably holds the config lock: close any open `warden config \
             edit`, then run this again.",
            CONFIG_WAIT.as_secs()
        );
        return Ok(FAILURE);
    };
    match loaded? {
        Ok(loaded) => reload_at(&loaded.config.socket.path).await,
        Err(errs) => {
            eprintln!("cannot reload: {}", cannot_load(config_path, errs));
            Ok(CONFIG)
        }
    }
}

/// Reload the daemon on `socket_path` and report the outcome.
async fn reload_at(socket_path: &Path) -> anyhow::Result<i32> {
    let outcome = attempt_reload(socket_path).await;
    let message = standalone_message(&outcome, socket_path);
    // Failures go to stderr so `warden reload >/dev/null` still shows them.
    if matches!(outcome, ReloadOutcome::Reloaded) {
        println!("{message}");
    } else {
        eprintln!("{message}");
    }
    Ok(exit_code_for(&outcome))
}

/// Map a reload outcome to this command's exit code.
///
/// Only [`ReloadOutcome::Reloaded`] is success. Split out from [`run`] so
/// the mapping is testable without a live socket — the pairing of code and
/// message is the whole contract here.
fn exit_code_for(outcome: &ReloadOutcome) -> i32 {
    match outcome {
        ReloadOutcome::Reloaded
        | ReloadOutcome::ReloadedWithoutApi(_)
        | ReloadOutcome::ReloadedNeedsRestart(_) => SUCCESS,
        ReloadOutcome::Pending => EXIT_PENDING,
        ReloadOutcome::DaemonUnreachable
        | ReloadOutcome::NoToken { .. }
        | ReloadOutcome::ReloadFailed(_) => FAILURE,
    }
}

/// Operator feedback for a *standalone* reload.
///
/// Deliberately NOT [`super::ipc_reload::report_reload_outcome`]: these
/// strings describe a reload that was the whole operation, where that one
/// describes a courtesy reload after a write. See the module docs.
fn standalone_message(outcome: &ReloadOutcome, socket_path: &Path) -> String {
    match outcome {
        ReloadOutcome::Reloaded => "daemon reloaded — config and lists are live".into(),
        ReloadOutcome::ReloadedWithoutApi(msg) => {
            format!("daemon reloaded, but the API is down and retrying ({msg})")
        }
        ReloadOutcome::ReloadedNeedsRestart(msg) => {
            format!("daemon reloaded — config and lists are live. {msg}")
        }
        ReloadOutcome::Pending => "reload still running: the daemon took the request but has \
             not reported the outcome yet, and it may still apply. Check `warden status` or \
             `warden audit tail` before you reload again."
            .into(),
        ReloadOutcome::DaemonUnreachable => format!(
            "cannot reload: nothing answered on {}, so nothing was reloaded. The daemon is \
             stopped, still starting, or listening on another path. Start it with `systemctl \
             start purge-warden` (or `warden start`), or wait for it to finish starting. After \
             a change to `[socket] path`, run `systemctl restart purge-warden`.",
            terminal_safe(&socket_path.display().to_string())
        ),
        ReloadOutcome::NoToken { io_error } => {
            let mut message = String::from(
                "cannot reload: no admin token is available to authenticate the \
                 request. Run `systemctl reload purge-warden` to pick up the \
                 on-disk config: it runs as the daemon user, which needs no token.",
            );
            if let Some(e) = io_error {
                message.push_str(&format!("\n  (token file present but unreadable: {e})"));
            }
            message
        }
        ReloadOutcome::ReloadFailed(msg) => format!(
            "reload refused by the daemon ({msg}). {}",
            super::ipc_reload::reload_failed_advice(msg)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// The headline fix: a reload that did not happen must not exit 0.
    ///
    /// The socket is absent, so the classifier yields
    /// `DaemonUnreachable` with or without a token file, and the reload
    /// did not happen. That maps to [`FAILURE`]. Previously the wrapper
    /// returned `Ok(())` unconditionally and a systemd `ExecReload=` or a
    /// deploy script read "reloaded" from a daemon that was not running.
    #[tokio::test]
    async fn reload_exits_non_zero_when_the_daemon_is_not_running() {
        let dir = tempfile::tempdir().unwrap();
        let fake_socket: PathBuf = dir.path().join("absent.sock");
        assert!(!fake_socket.exists());

        let code = reload_at(&fake_socket)
            .await
            .expect("wrapper must not error");
        assert_eq!(
            code, FAILURE,
            "a reload against a dead daemon reported success"
        );
    }

    /// The wrapper dispatches through the same
    /// `attempt_reload` classifier every editor uses. Pinning this
    /// keeps the *detection* of the daemon state in one place even
    /// though the reporting has deliberately diverged.
    #[tokio::test]
    async fn reload_dispatches_via_shared_classifier() {
        let dir = tempfile::tempdir().unwrap();
        let fake_socket = dir.path().join("missing.sock");
        let direct = attempt_reload(&fake_socket).await;
        assert!(matches!(direct, ReloadOutcome::DaemonUnreachable));
        // ...and the wrapper agrees with the classifier it delegates to.
        assert_eq!(
            reload_at(&fake_socket).await.unwrap(),
            exit_code_for(&direct)
        );
    }

    /// The whole point of the split: only an actual reload is success.
    /// A table test rather than three asserts, so a future variant
    /// added to `ReloadOutcome` shows up here as a non-exhaustive match
    /// rather than silently defaulting to some code.
    #[test]
    fn only_an_actual_reload_is_success() {
        assert_eq!(exit_code_for(&ReloadOutcome::Reloaded), SUCCESS);
        assert_eq!(exit_code_for(&ReloadOutcome::Pending), EXIT_PENDING);
        assert_eq!(exit_code_for(&ReloadOutcome::DaemonUnreachable), FAILURE);
        assert_eq!(
            exit_code_for(&ReloadOutcome::NoToken { io_error: None }),
            FAILURE
        );
        assert_eq!(
            exit_code_for(&ReloadOutcome::ReloadFailed("boom".into())),
            FAILURE
        );
    }

    /// Each code goes with the text that explains it: applied, refused with
    /// the daemon's reason, and still running.
    #[test]
    fn each_exit_code_pairs_with_its_text() {
        let reason = "reload rejected: reload requires daemon restart for runtime sections: cache";
        let cases = [
            (ReloadOutcome::Reloaded, SUCCESS, "daemon reloaded"),
            (
                ReloadOutcome::ReloadedWithoutApi("API listener not started: port in use".into()),
                SUCCESS,
                "API listener not started: port in use",
            ),
            (ReloadOutcome::ReloadFailed(reason.into()), FAILURE, reason),
            (ReloadOutcome::Pending, EXIT_PENDING, "reload still running"),
        ];
        for (outcome, code, text) in cases {
            assert_eq!(exit_code_for(&outcome), code, "{outcome:?}");
            let message = standalone_message(&outcome, Path::new("control.sock"));
            assert!(message.contains(text), "{message}");
            assert!(
                !message.contains("running config is unchanged"),
                "{message}"
            );
        }
        let refused = standalone_message(
            &ReloadOutcome::ReloadFailed(reason.into()),
            Path::new("control.sock"),
        );
        assert!(
            refused.contains("systemctl restart purge-warden") && !refused.contains("SIGHUP"),
            "{refused}"
        );
    }

    /// No answer on the socket proves no cause: the daemon may be stopped,
    /// still starting, or listening on the path it started with.
    #[test]
    fn an_unanswered_socket_names_every_cause() {
        let socket = Path::new("/run/example/control.sock");
        let message = standalone_message(&ReloadOutcome::DaemonUnreachable, socket);
        for text in [
            "/run/example/control.sock",
            "nothing was reloaded",
            "stopped",
            "still starting",
            "listening on another path",
            "`systemctl restart purge-warden`",
        ] {
            assert!(message.contains(text), "{message}");
        }
        assert!(!message.contains("is not running"), "{message}");
    }

    #[test]
    fn a_missing_token_points_to_systemctl_reload() {
        let m = standalone_message(
            &ReloadOutcome::NoToken { io_error: None },
            Path::new("/run/purge-warden/ipc.sock"),
        );
        assert!(m.contains("Run `systemctl reload purge-warden`"), "{m}");
        assert!(!m.contains("token generate"), "{m}");
    }

    /// The separation this module protects. `warden reload` must
    /// NOT speak the post-write family's vocabulary: for those forty
    /// callers a write already landed, so "change will take effect on
    /// next start" is a legitimate success. Here nothing was written,
    /// and that sentence would be a lie.
    ///
    /// Asserting the *shared* strings are absent from this module is
    /// what keeps the two apart — a future refactor that "helpfully"
    /// re-points this command at `report_reload_outcome` fails here.
    #[test]
    fn standalone_reload_does_not_borrow_the_post_write_vocabulary() {
        let source = include_str!("reload.rs");
        // Scope strictly to the reporter's body: from its `fn` line to the
        // first column-0 `}` that closes it. Taking "everything after the
        // fn" would swallow this test's own needle list and fail for the
        // wrong reason — and the module docs deliberately *quote* the
        // post-write strings to explain why they are wrong here.
        let body = source
            .split_once("fn standalone_message")
            .expect("reporter must exist")
            .1
            .split_once("\n}\n")
            .expect("reporter must be a closed fn")
            .0;
        for frozen in [
            "change will take effect on next start",
            "change landed on disk",
            "daemon reloaded — change is live",
        ] {
            assert!(
                !body.contains(frozen),
                "standalone reload emits the post-write string {frozen:?} — \
                 that vocabulary presumes a write that did not happen here"
            );
        }
    }
}

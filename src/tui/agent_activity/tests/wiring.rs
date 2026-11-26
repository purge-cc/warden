//! The panel through the app: keys in through `tui::handle_key`, requests
//! out to a daemon on a socket that records them, and the frame as
//! `ui::render` draws it.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crossterm::event::{KeyEvent, KeyModifiers};
use tokio::io::AsyncWriteExt;

use super::*;
use crate::tui::agent_access::secret::SecretDialog;
use crate::tui::agent_activity::panel::Part;
use crate::tui::agent_state::tests::access_status;
use crate::tui::agent_state::AgentPendingPage;
use crate::tui::app::{App, DaemonStatus, Leaf, UiJob};
use crate::tui::ipc_poller::IpcPoller;
use crate::tui::ui;

/// The title band of the token modal.
const SECRET_TITLE_BAND: &str = "AGENT CREATED";

/// The words of a daemon refusal of a stale hash.
const NOT_SHOWN: &str = "this is not the plan you were shown; read it again";

/// A daemon that answers each connection with the next reply, `None`
/// closing after the read without one, and records every request.
pub(super) struct Daemon {
    _dir: tempfile::TempDir,
    pub(super) socket: PathBuf,
    seen: Arc<Mutex<Vec<IpcCommand>>>,
}

impl Daemon {
    pub(super) fn new(replies: Vec<Option<IpcResponse>>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("warden.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut replies = replies.into_iter();
            while let Ok((stream, _)) = listener.accept().await {
                let (read, mut write) = stream.into_split();
                let mut line = String::new();
                tokio::io::BufReader::new(read)
                    .read_line(&mut line)
                    .await
                    .unwrap();
                log.lock()
                    .unwrap()
                    .push(serde_json::from_str::<IpcCommand>(&line).unwrap());
                let reply = replies.next().unwrap_or(Some(IpcResponse::Error {
                    message: "no more replies".into(),
                }));
                if let Some(reply) = reply {
                    let mut out = serde_json::to_vec(&reply).unwrap();
                    out.push(b'\n');
                    write.write_all(&out).await.unwrap();
                }
                write.shutdown().await.unwrap();
            }
        });
        Self {
            _dir: dir,
            socket,
            seen,
        }
    }

    pub(super) fn seen(&self) -> Vec<IpcCommand> {
        self.seen.lock().unwrap().clone()
    }

    async fn chord(&self, app: &mut App, code: KeyCode, modifiers: KeyModifiers) -> bool {
        let poller = IpcPoller::new(&self.socket);
        let config = self._dir.path().join("config.toml");
        crate::tui::handle_key(app, KeyEvent::new(code, modifiers), &poller, &config).await
    }

    pub(super) async fn key(&self, app: &mut App, code: KeyCode) -> bool {
        self.chord(app, code, KeyModifiers::NONE).await
    }

    pub(super) async fn typed(&self, app: &mut App, text: &str) {
        for c in text.chars() {
            self.key(app, KeyCode::Char(c)).await;
        }
    }

    /// A left click on the first cell of `text` in `rows`, the last frame
    /// drawn, as a separate press: no double click.
    async fn click(&self, app: &mut App, rows: &[String], text: &str) -> bool {
        let (column, row) =
            cell_of(rows, text).unwrap_or_else(|| panic!("{text} is not on screen: {rows:#?}"));
        self.click_at(app, column, row).await
    }

    /// A left click on cell `column`, `row` of the last frame drawn, as a
    /// separate press.
    async fn click_at(&self, app: &mut App, column: u16, row: u16) -> bool {
        app.mouse.clear_last_press();
        self.press(app, column, row).await
    }

    /// Two left presses on the first cell of `text` in `rows`, as fast as a
    /// double click.
    async fn double_click(&self, app: &mut App, rows: &[String], text: &str) {
        let (column, row) =
            cell_of(rows, text).unwrap_or_else(|| panic!("{text} is not on screen: {rows:#?}"));
        app.mouse.clear_last_press();
        self.press(app, column, row).await;
        self.press(app, column, row).await;
    }

    /// A left press on cell `column`, `row`, as the event loop hands it on.
    async fn press(&self, app: &mut App, column: u16, row: u16) -> bool {
        let event = crossterm::event::MouseEvent {
            kind: crossterm::event::MouseEventKind::Down(crossterm::event::MouseButton::Left),
            column,
            row,
            modifiers: KeyModifiers::NONE,
        };
        let poller = IpcPoller::new(&self.socket);
        let config = self._dir.path().join("config.toml");
        crate::tui::handle_mouse(app, event, &poller, &config).await
    }
}

pub(super) fn pending(plans: Vec<PendingPlan>) -> Option<IpcResponse> {
    Some(IpcResponse::Agent {
        reply: AgentReply::Pending {
            plans,
            notices: Vec::new(),
        },
    })
}

pub(super) fn refused(message: &str) -> Option<IpcResponse> {
    Some(IpcResponse::Error {
        message: message.into(),
    })
}

pub(super) fn applied() -> Option<IpcResponse> {
    Some(IpcResponse::Agent {
        reply: AgentReply::Approved {
            receipt: receipt(PersistenceState::Committed),
        },
    })
}

pub(super) fn approve(hash: &str) -> IpcCommand {
    IpcCommand::AgentApprove {
        id: "p1".into(),
        plan_hash: hash.into(),
        via: Via::Tui,
    }
}

/// `plan` submitted 90 minutes ago and expiring in 22h 30m, so the list
/// reads the same in every run.
fn fresh(mut plan: PendingPlan) -> PendingPlan {
    let now = OffsetDateTime::now_utc();
    let at = |offset: time::Duration| (now + offset).format(&Rfc3339).unwrap();
    plan.submitted = at(-time::Duration::minutes(90));
    plan.expires = at(time::Duration::minutes(22 * 60 + 30) + time::Duration::seconds(30));
    plan
}

/// The Settings tab of a primary whose last read listed `plans`: the
/// operator opens the Approvals card with [`open_activity`].
pub(super) fn app_with(plans: Vec<PendingPlan>) -> App {
    let mut builder = credential();
    builder.name = "builder".into();
    builder.id = "agentbuild02".into();
    let mut app = App::known_standalone_for_test();
    app.active_leaf = Leaf::Settings;
    app.daemon_status = Some(DaemonStatus {
        agent_access: Some(AgentAccessStatus {
            credentials: vec![credential(), builder],
            ..access_status()
        }),
        ..Default::default()
    });
    app.agent.page = Some(AgentPendingPage {
        plans,
        notices: Vec::new(),
    });
    app
}

pub(super) fn activity(app: &App) -> &Activity {
    &app.agents.activity
}

/// Give the approvals of the first agent with a plan waiting the focus, as
/// the operator does: `g a`, then `A`.
pub(super) async fn open_activity(daemon: &Daemon, app: &mut App) {
    daemon.key(app, KeyCode::Char('g')).await;
    daemon.key(app, KeyCode::Char('a')).await;
    daemon.key(app, KeyCode::Char('A')).await;
    assert!(crate::tui::tabs::agents::approvals_focused(app));
}

fn dialog(app: &App) -> &ApprovalDialog {
    activity(app).dialog.as_ref().expect("the dialog is open")
}

pub(super) fn screen(app: &mut App, width: u16, height: u16) -> Vec<String> {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal
        .draw(|f| {
            ui::render(f, app);
            crate::tui::text::scrub_buffer(f.buffer_mut());
        })
        .unwrap();
    let buffer = terminal.backend().buffer();
    (0..height)
        .map(|y| (0..width).map(|x| buffer[(x, y)].symbol()).collect())
        .collect()
}

pub(super) fn footer(app: &App) -> String {
    let mut terminal = Terminal::new(TestBackend::new(80, 1)).unwrap();
    terminal
        .draw(|f| ui::render_footer_for_test(f, f.area(), app))
        .unwrap();
    let buffer = terminal.backend().buffer();
    (0..80).map(|x| buffer[(x, 0)].symbol()).collect()
}

/// The footer of what is in front names its keys whole, and the version
/// is still at its end.
pub(super) fn assert_footer(app: &App, keys: &[&str]) {
    let line = footer(app);
    for key in keys {
        assert!(line.contains(key), "{key}: {line}");
    }
    assert!(!line.contains('\u{2026}'), "{line}");
    assert!(
        line.trim_end()
            .ends_with(concat!("v", env!("CARGO_PKG_VERSION"))),
        "{line}"
    );
}

/// Go to the Activity part, then open the dialog of the first plan, read to
/// its end.
async fn open_and_read(daemon: &Daemon, app: &mut App) {
    open_activity(daemon, app).await;
    daemon.key(app, KeyCode::Enter).await;
    screen(app, 80, 24);
    daemon.key(app, KeyCode::End).await;
    screen(app, 80, 24);
    assert!(dialog(app).seen_end());
}

#[tokio::test]
async fn a_shown_secret_keeps_every_approval_key_from_the_dialog() {
    let daemon = Daemon::new(vec![
        pending(vec![plan(vec!["Operations:".into()])]),
        applied(),
    ]);
    let mut app = app_with(vec![plan(vec!["Operations:".into()])]);
    open_and_read(&daemon, &mut app).await;
    daemon.typed(&mut app, "yes").await;
    app.agent_secret = Some(SecretDialog::for_test("WARDEN_TOKEN=secret"));
    let before = format!("{:?}", activity(&app));
    for code in [
        KeyCode::Enter,
        KeyCode::Char('r'),
        KeyCode::Esc,
        KeyCode::Backspace,
        KeyCode::Char('x'),
        KeyCode::Tab,
        KeyCode::Up,
        KeyCode::Char('q'),
    ] {
        assert!(!daemon.key(&mut app, code).await, "{code:?} quit");
        assert!(app.agent_secret.is_some(), "{code:?} closed the secret");
        assert_eq!(format!("{:?}", activity(&app)), before, "{code:?}");
    }
    assert_eq!(dialog(&app).answer, "yes");
    assert_eq!(daemon.seen(), [IpcCommand::AgentPending]);
    let rows = screen(&mut app, 80, 24);
    assert!(on_screen(&rows, SECRET_TITLE_BAND), "{rows:#?}");
    assert!(!on_screen(&rows, "APPROVE AGENT PLAN"), "{rows:#?}");
    // The secret closes on its own two Enters; the next one is the dialog's.
    daemon.key(&mut app, KeyCode::Enter).await;
    daemon.key(&mut app, KeyCode::Enter).await;
    assert!(app.agent_secret.is_none());
    assert_eq!(daemon.seen(), [IpcCommand::AgentPending]);
    daemon.key(&mut app, KeyCode::Enter).await;
    assert_eq!(daemon.seen(), [IpcCommand::AgentPending, approve("hash1")]);
}

#[tokio::test]
async fn d_then_yes_and_enter_sends_no_reject() {
    let daemon = Daemon::new(Vec::new());
    let mut app = app_with(vec![fresh(plan(Vec::new()))]);
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Char('d')).await;
    let reject = activity(&app)
        .reject
        .as_ref()
        .expect("the question is open");
    assert!(!reject.primary, "it opens on Cancel");
    assert_footer(&app, &["choose", "Enter confirm", "Esc cancel"]);
    for height in [24, 32] {
        let rows = screen(&mut app, 80, height);
        assert!(on_screen(
            &rows,
            "Reject plan p1 from agent helper (agentagent01)?"
        ));
        assert!(on_screen(&rows, " Cancel "), "{rows:#?}");
        capture(&format!("agent-activity-reject-80x{height}"), &rows);
    }
    daemon.typed(&mut app, "yes").await;
    assert!(activity(&app).reject.is_some(), "a letter answers nothing");
    daemon.key(&mut app, KeyCode::Enter).await;
    assert!(activity(&app).reject.is_none());
    assert!(daemon.seen().is_empty(), "{:?}", daemon.seen());
}

#[tokio::test]
async fn reject_sends_only_after_confirm() {
    let rejected = Some(IpcResponse::Agent {
        reply: AgentReply::Rejected { id: "p1".into() },
    });
    let daemon = Daemon::new(vec![rejected]);
    let mut app = app_with(vec![plan(Vec::new())]);
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Char('d')).await;
    daemon.key(&mut app, KeyCode::Right).await;
    assert!(activity(&app).reject.as_ref().unwrap().primary);
    daemon.key(&mut app, KeyCode::Char('y')).await;
    assert!(daemon.seen().is_empty());
    daemon.key(&mut app, KeyCode::Enter).await;
    let want = IpcCommand::AgentReject {
        id: "p1".into(),
        via: Via::Tui,
    };
    assert_eq!(daemon.seen(), [want]);
    assert_eq!(
        activity(&app).result,
        ["Rejected plan p1. Nothing changed; the agent sees it as rejected."]
    );
    assert_footer(&app, &["Enter/Esc close"]);
    daemon.key(&mut app, KeyCode::Char('x')).await;
    assert!(
        !activity(&app).result.is_empty(),
        "only Enter or Esc clears it"
    );
    daemon.key(&mut app, KeyCode::Esc).await;
    assert!(activity(&app).result.is_empty());
}

#[tokio::test]
async fn a_poll_never_changes_the_hash_of_the_open_dialog() {
    let daemon = Daemon::new(vec![
        pending(vec![plan(vec!["  1. old".into()])]),
        applied(),
    ]);
    let mut app = app_with(vec![plan(vec!["  1. old".into()])]);
    open_and_read(&daemon, &mut app).await;
    let mut polled = plan(vec!["  1. new".into()]);
    polled.plan_hash = "hash2".into();
    app.agent.page = Some(AgentPendingPage {
        plans: vec![polled],
        notices: Vec::new(),
    });
    let rows = screen(&mut app, 80, 24);
    assert!(on_screen(&rows, "  1. old"), "{rows:#?}");
    assert!(!on_screen(&rows, "  1. new"), "{rows:#?}");
    assert_eq!(dialog(&app).plan().plan_hash, "hash1");
    daemon.typed(&mut app, "yes").await;
    daemon.key(&mut app, KeyCode::Enter).await;
    assert_eq!(daemon.seen(), [IpcCommand::AgentPending, approve("hash1")]);
}

#[tokio::test]
async fn a_refusal_with_a_new_hash_shows_the_new_view_and_wants_a_second_yes() {
    let mut changed = long_plan(150);
    changed.plan_hash = "hash2".into();
    changed
        .lines
        .push("  151. custom list spare: remove".into());
    let daemon = Daemon::new(vec![
        pending(vec![long_plan(150)]),
        refused(NOT_SHOWN),
        pending(vec![changed.clone()]),
        applied(),
    ]);
    let mut app = app_with(vec![long_plan(150)]);
    open_and_read(&daemon, &mut app).await;
    daemon.typed(&mut app, "yes").await;
    daemon.key(&mut app, KeyCode::Enter).await;
    let shown = dialog(&app);
    assert_eq!(shown.plan(), &changed);
    assert_eq!((shown.top, shown.answer.as_str()), (0, ""));
    assert!(!shown.seen_end());
    for height in [24, 32] {
        let rows = screen(&mut app, 80, height);
        assert!(on_screen(&rows, "This plan changed. Review it again."));
        assert!(on_screen(&rows, "error: this is not the plan"), "{rows:#?}");
        assert!(
            on_screen(&rows, "Scroll to the end to answer ("),
            "{rows:#?}"
        );
        assert!(on_screen(&rows, "Lines 1-"), "{rows:#?}");
        capture(&format!("agent-activity-changed-80x{height}"), &rows);
    }
    daemon.typed(&mut app, "yes").await;
    daemon.key(&mut app, KeyCode::Enter).await;
    assert_eq!(daemon.seen().len(), 3, "sent before the end was read");
    // The end of the 80x32 frame is not the end of an 80x24 one.
    screen(&mut app, 80, 24);
    daemon.key(&mut app, KeyCode::End).await;
    screen(&mut app, 80, 24);
    daemon.typed(&mut app, "yes").await;
    daemon.key(&mut app, KeyCode::Enter).await;
    let seen = daemon.seen();
    assert_eq!(seen[1], approve("hash1"));
    assert_eq!(seen[2], IpcCommand::AgentPending);
    assert_eq!(seen[3..], [approve("hash2")]);
    assert!(activity(&app).dialog.is_none());
    assert!(activity(&app).result[0].starts_with("Applied as operation op1"));
    for height in [24, 32] {
        let rows = screen(&mut app, 80, height);
        assert!(on_screen(&rows, "Applied as operation op1"), "{rows:#?}");
        capture(&format!("agent-activity-result-80x{height}"), &rows);
    }
}

#[tokio::test]
async fn a_refusal_with_the_same_hash_keeps_the_view_and_clears_the_answer() {
    let refusal = "a role change is pending on this node; approve it again once it ends";
    let daemon = Daemon::new(vec![
        pending(vec![long_plan(150)]),
        refused(refusal),
        pending(vec![long_plan(150)]),
    ]);
    let mut app = app_with(vec![long_plan(150)]);
    open_and_read(&daemon, &mut app).await;
    let top = dialog(&app).top;
    daemon.typed(&mut app, "yes").await;
    daemon.key(&mut app, KeyCode::Enter).await;
    let shown = dialog(&app);
    assert_eq!((shown.top, shown.answer.as_str()), (top, ""));
    assert!(shown.seen_end());
    assert_eq!(
        shown.banner.as_deref(),
        Some(format!("error: {refusal}").as_str())
    );
    let rows = screen(&mut app, 80, 24);
    assert!(
        on_screen(&rows, "error: a role change is pending"),
        "{rows:#?}"
    );
    assert!(on_screen(&rows, "Type yes to apply"), "{rows:#?}");
}

#[tokio::test]
async fn a_refusal_with_the_plan_gone_returns_to_the_list() {
    let gone = "no pending plan has this id; it expired or was rejected";
    let daemon = Daemon::new(vec![
        pending(vec![plan(Vec::new())]),
        refused(gone),
        pending(Vec::new()),
    ]);
    let mut app = app_with(vec![plan(Vec::new())]);
    open_and_read(&daemon, &mut app).await;
    daemon.typed(&mut app, "yes").await;
    daemon.key(&mut app, KeyCode::Enter).await;
    assert!(activity(&app).dialog.is_none());
    assert_eq!(
        activity(&app).result,
        [
            format!("error: {gone}"),
            "No pending plan has the id p1. It may have expired, or been approved or rejected."
                .to_owned()
        ]
    );
    let rows = screen(&mut app, 80, 24);
    assert!(
        on_screen(&rows, "No pending plan has the id p1."),
        "{rows:#?}"
    );
    daemon.key(&mut app, KeyCode::Enter).await;
    let rows = screen(&mut app, 80, 24);
    assert!(on_screen(&rows, "for 1 plan:"), "{rows:#?}");
    assert_eq!(daemon.seen().len(), 3);
}

/// Neither an unknown outcome nor a lost reply is shown as applied, and
/// neither leads to a second request of any kind.
#[tokio::test]
async fn an_unknown_outcome_is_never_reported_as_applied_or_retried() {
    let unknown = Some(IpcResponse::Agent {
        reply: unknown_reply(),
    });
    let prepared = Some(IpcResponse::Agent {
        reply: AgentReply::Approved {
            receipt: receipt(PersistenceState::Prepared),
        },
    });
    for reply in [unknown, prepared, None] {
        let daemon = Daemon::new(vec![pending(vec![plan(Vec::new())]), reply.clone()]);
        let mut app = app_with(vec![plan(Vec::new())]);
        open_and_read(&daemon, &mut app).await;
        daemon.typed(&mut app, "yes").await;
        daemon.key(&mut app, KeyCode::Enter).await;
        let result = activity(&app).result.join(" ");
        // A lost reply reads as the CLI prints it.
        let unsure = result.contains("is unknown") || result.contains("may have received");
        assert!(unsure, "{reply:?}: {result}");
        if reply.is_none() {
            for height in [24, 32] {
                let rows = screen(&mut app, 80, height);
                capture(&format!("agent-activity-result-lost-80x{height}"), &rows);
            }
        }
        assert!(!result.contains("Applied"), "{reply:?}: {result}");
        assert!(activity(&app).dialog.is_none());
        daemon.key(&mut app, KeyCode::Enter).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            daemon.seen(),
            [IpcCommand::AgentPending, approve("hash1")],
            "{reply:?}"
        );
    }
}

/// The daemon keeps at most five plans per credential and the TUI adds no
/// cap: the five plans of each of two agents are all in its approvals at
/// 80x24, and none of the other agent's.
#[tokio::test]
async fn five_plans_of_two_credentials_are_all_listed() {
    let plans: Vec<PendingPlan> = (1..=10)
        .map(|n| {
            let mut plan = fresh(plan(Vec::new()));
            plan.id = format!("plan{n:02}");
            if n > 5 {
                plan.credential_name = "builder".into();
                plan.credential_id = "agentbuild02".into();
            }
            plan
        })
        .collect();
    let daemon = Daemon::new(Vec::new());
    let mut app = app_with(plans.clone());
    open_activity(&daemon, &mut app).await;
    assert_footer(&app, &["Enter open", "d reject", "j journal", "Esc list"]);
    for height in [24, 32] {
        let rows = screen(&mut app, 80, height);
        assert!(
            on_screen(&rows, "plan plan01, credential agentagent01"),
            "{rows:#?}"
        );
        assert!(
            on_screen(&rows, "helper  1h 30m ago  in 22h 30m"),
            "{rows:#?}"
        );
        assert!(!on_screen(&rows, "agentbuild02"), "{rows:#?}");
        capture(&format!("agent-activity-list-80x{height}"), &rows);
    }
    for (index, plan) in plans.iter().take(5).enumerate() {
        let rows = screen(&mut app, 80, 24);
        let ids = format!("plan {}, credential {}", plan.id, plan.credential_id);
        assert!(on_screen(&rows, &ids), "{index}: {rows:#?}");
        daemon.key(&mut app, KeyCode::Down).await;
    }
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("plan05"),
        "Down stops at the last plan"
    );
    // The other agent's plans are under its own details.
    daemon.key(&mut app, KeyCode::Esc).await;
    daemon.key(&mut app, KeyCode::Down).await;
    daemon.key(&mut app, KeyCode::Char('w')).await;
    for (index, plan) in plans.iter().skip(5).enumerate() {
        let rows = screen(&mut app, 80, 24);
        let ids = format!("plan {}, credential {}", plan.id, plan.credential_id);
        assert!(on_screen(&rows, &ids), "{index}: {rows:#?}");
        assert!(!on_screen(&rows, "credential agentagent01"), "{rows:#?}");
        daemon.key(&mut app, KeyCode::Down).await;
    }
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("plan10")
    );
    assert!(daemon.seen().is_empty());
}

/// The dialog shows the daemon's lines in its order: the coverage before
/// the operations, and a pending restore's section diff in full.
#[tokio::test]
async fn coverage_rows_render_before_the_operations() {
    let lines: Vec<String> = [
        "Plan p1 from agent helper (credential agentagent01)",
        "1 operation.",
        "Coverage changes:",
        "  profile household no longer denies list ads, for 2 devices",
        "  device tv moves from profile kids to profile household",
        "Operations:",
        "  1. device tv: set profile household",
    ]
    .map(str::to_owned)
    .to_vec();
    let daemon = Daemon::new(vec![pending(vec![plan(lines.clone())])]);
    let mut app = app_with(vec![plan(lines)]);
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Enter).await;
    let rows = screen(&mut app, 80, 32);
    capture("agent-activity-dialog-80x32", &rows);
    let rows = screen(&mut app, 80, 24);
    capture("agent-activity-dialog-80x24", &rows);
    let at = |text: &str| rows.iter().position(|row| row.contains(text));
    let coverage = at("no longer denies list ads").expect("coverage shown");
    let moved = at("device tv moves").expect("move shown");
    let operations = at("OPERATIONS ─").expect("operations shown");
    assert!(coverage < moved && moved < operations, "{rows:#?}");
    assert!(on_screen(&rows, "Credential now: helper, Ask for approval"));

    let restore: Vec<String> = [
        "Plan p1 from agent helper (credential agentagent01)",
        "Restore of operation op7.",
        "Restored object by object on the current files.",
        "Later changes this restore discards:",
        "  operation op9 by the operator",
        "Section diff:",
        "  warden.toml: changed",
        "    [api]: changed",
    ]
    .map(str::to_owned)
    .to_vec();
    let daemon = Daemon::new(vec![pending(vec![plan(restore.clone())])]);
    let mut app = app_with(vec![plan(restore.clone())]);
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Enter).await;
    let rows = screen(&mut app, 80, 24);
    // A heading reads as its rule, every other line as it came.
    for line in &restore {
        let shown = match shape(line) {
            Shape::Heading(label) => format!("{} ─", label.to_uppercase()),
            _ => line.clone(),
        };
        assert!(on_screen(&rows, &shown), "{line}: {rows:#?}");
    }
}

#[tokio::test]
async fn a_secondary_shows_the_refusal_and_no_approve_key() {
    let daemon = Daemon::new(Vec::new());
    let mut app = app_with(vec![plan(Vec::new())]);
    if let Some(DaemonStatus {
        agent_access: Some(access),
        ..
    }) = app.daemon_status.as_mut()
    {
        access.read_only = true;
    }
    open_activity(&daemon, &mut app).await;
    for height in [24, 32] {
        let rows = screen(&mut app, 80, height);
        assert!(
            on_screen(&rows, "Agents on this secondary can read only"),
            "{rows:#?}"
        );
        assert!(!on_screen(&rows, "plan p1"), "{rows:#?}");
        capture(&format!("agent-activity-secondary-80x{height}"), &rows);
    }
    assert_footer(&app, &["j journal"]);
    assert!(!footer(&app).contains("reject"));
    for code in [KeyCode::Enter, KeyCode::Char('d')] {
        daemon.key(&mut app, code).await;
        assert!(activity(&app).dialog.is_none() && activity(&app).reject.is_none());
    }
    assert!(daemon.seen().is_empty());
    // The card keeps its one action, as a button that is the key.
    let rows = screen(&mut app, 80, 24);
    assert!(on_screen(&rows, "Journal (j)"), "{rows:#?}");
    daemon.click(&mut app, &rows, "Journal (j)").await;
    assert_eq!(activity(&app).part, Part::Journal);

    // A refused read replaces the list the same way.
    let mut app = app_with(vec![plan(Vec::new())]);
    app.agent.page = None;
    let mut jobs = crate::tui::jobs::ReadScheduler::new(Arc::new(IpcPoller::new(&daemon.socket)));
    jobs.request(
        crate::tui::jobs::ReadRequest::AgentPending,
        crate::tui::jobs::ReadReason::Explicit,
    );
    let task = jobs
        .take_ready()
        .into_iter()
        .next()
        .expect("the read is ready");
    app.read_jobs = Some(jobs);
    let refusal = "this node is a cluster secondary; approve plans on the primary";
    crate::tui::reads::apply(&mut app, task.complete_for_test(Err(refusal.into())));
    open_activity(&daemon, &mut app).await;
    let rows = screen(&mut app, 80, 24);
    assert!(on_screen(&rows, &format!("error: {refusal}")), "{rows:#?}");
    assert!(on_screen(&rows, "Journal (j)"), "{rows:#?}");
    daemon.key(&mut app, KeyCode::Enter).await;
    daemon.key(&mut app, KeyCode::Char('d')).await;
    assert!(activity(&app).dialog.is_none() && activity(&app).reject.is_none());
    assert!(daemon.seen().is_empty());
}

#[tokio::test]
async fn esc_while_approving_detaches_and_reports_the_outcome() {
    let daemon = Daemon::new(vec![pending(vec![plan(Vec::new())]), applied()]);
    let mut app = app_with(vec![plan(Vec::new())]);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<UiJob>();
    app.job_tx = Some(tx);
    let settle = |app: &mut App, job: UiJob| crate::tui::apply_job_result(app, job);
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Enter).await;
    assert!(app.pending_action.is_some(), "the read runs as a job");
    let job = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .unwrap()
        .unwrap();
    settle(&mut app, job);
    screen(&mut app, 80, 24);
    daemon.typed(&mut app, "yes").await;
    daemon.key(&mut app, KeyCode::Enter).await;
    assert!(app.pending_action.is_some(), "the approval runs as a job");
    daemon.key(&mut app, KeyCode::Esc).await;
    assert!(activity(&app).dialog.is_none(), "Esc closed the dialog");
    let job = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .unwrap()
        .unwrap();
    settle(&mut app, job);
    assert!(app.pending_action.is_none());
    let status = app
        .last_status
        .as_ref()
        .expect("the outcome is on the status line");
    assert!(
        status.text.starts_with("Applied as operation op1"),
        "{}",
        status.text
    );
    assert!(activity(&app).result[0].starts_with("Applied as operation op1"));
    assert!(activity(&app).dialog.is_none(), "nothing reopened it");
    assert_eq!(daemon.seen(), [IpcCommand::AgentPending, approve("hash1")]);
}

/// Esc while the plan is read leaves the approvals and drops the read's
/// dialog: nothing opens behind the operator.
#[tokio::test]
async fn leaving_the_section_while_the_plan_is_read_opens_nothing() {
    let daemon = Daemon::new(vec![pending(vec![plan(Vec::new())])]);
    let mut app = app_with(vec![plan(Vec::new())]);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<UiJob>();
    app.job_tx = Some(tx);
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Enter).await;
    assert!(app.pending_action.is_some(), "the read runs as a job");
    daemon.key(&mut app, KeyCode::Esc).await;
    assert!(!crate::tui::tabs::agents::approvals_focused(&app));
    assert!(
        app.pending_action.as_ref().unwrap().detached,
        "leaving detached the read"
    );
    let job = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .unwrap()
        .unwrap();
    crate::tui::apply_job_result(&mut app, job);
    assert!(app.pending_action.is_none());
    assert!(
        activity(&app).dialog.is_none(),
        "a detached read opens nothing"
    );
    daemon.key(&mut app, KeyCode::Char('A')).await;
    let rows = screen(&mut app, 80, 24);
    assert!(!on_screen(&rows, "APPROVE AGENT PLAN"), "{rows:#?}");
}

/// ← from the section goes back to the agent's details, which keep the
/// focus. While a plan is read the busy gate takes ←: the section keeps
/// the focus and the read its owner, and only Esc leaves, detaching it.
#[tokio::test]
async fn left_goes_back_to_the_details_and_waits_while_a_plan_is_read() {
    let daemon = Daemon::new(vec![pending(vec![plan(Vec::new())])]);
    let mut app = app_with(vec![plan(Vec::new())]);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<UiJob>();
    app.job_tx = Some(tx);
    open_activity(&daemon, &mut app).await;
    let details = |app: &App| crate::tui::detail_panel::focused(app, crate::tui::app::Leaf::Agents);
    // The details take the focus from a frame that drew them.
    screen(&mut app, 120, 40);
    daemon.key(&mut app, KeyCode::Char('w')).await;
    assert!(details(&app));
    daemon.key(&mut app, KeyCode::Left).await;
    assert!(!crate::tui::tabs::agents::approvals_focused(&app));
    assert!(details(&app), "back to the details, not to the list");
    daemon.key(&mut app, KeyCode::Char('w')).await;
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
    daemon.key(&mut app, KeyCode::Enter).await;
    assert!(app.pending_action.is_some(), "the read runs as a job");
    daemon.key(&mut app, KeyCode::Left).await;
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
    assert!(!app.pending_action.as_ref().unwrap().detached);
    daemon.key(&mut app, KeyCode::Esc).await;
    assert!(!crate::tui::tabs::agents::approvals_focused(&app));
    assert!(
        app.pending_action.as_ref().unwrap().detached,
        "leaving detached the read"
    );
    let job = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .unwrap()
        .unwrap();
    crate::tui::apply_job_result(&mut app, job);
    assert!(app.pending_action.is_none());
    assert!(
        activity(&app).dialog.is_none(),
        "a detached read opens nothing"
    );
    for (width, height) in [(120, 40), (80, 24)] {
        let rows = screen(&mut app, width, height);
        assert!(!on_screen(&rows, "APPROVE AGENT PLAN"), "{rows:#?}");
    }
}

/// A click on the agent's details takes the focus from its approvals, as
/// ← does: d then asks to revoke the agent, not to reject a plan. While a
/// plan is read the click leaves the focus and the read where they are.
#[tokio::test]
async fn a_click_on_the_details_takes_the_focus_as_left_does() {
    let daemon = Daemon::new(vec![pending(vec![plan(Vec::new())])]);
    let mut app = app_with(vec![plan(Vec::new())]);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<UiJob>();
    app.job_tx = Some(tx);
    open_activity(&daemon, &mut app).await;
    let details = |app: &App| crate::tui::detail_panel::focused(app, Leaf::Agents);
    let rows = screen(&mut app, 120, 40);
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
    daemon.click(&mut app, &rows, "Expires").await;
    assert!(!crate::tui::tabs::agents::approvals_focused(&app));
    assert!(details(&app), "the details keep the focus");
    daemon.key(&mut app, KeyCode::Char('d')).await;
    assert!(activity(&app).reject.is_none(), "no reject question");
    assert!(app.agents.access.confirm.is_some(), "the revoke confirm");
    daemon.key(&mut app, KeyCode::Esc).await;
    assert!(app.agents.access.confirm.is_none());

    daemon.key(&mut app, KeyCode::Char('w')).await;
    daemon.key(&mut app, KeyCode::Enter).await;
    assert!(app.pending_action.is_some(), "the read runs as a job");
    let rows = screen(&mut app, 120, 40);
    daemon.click(&mut app, &rows, "Expires").await;
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
    assert!(!app.pending_action.as_ref().unwrap().detached);
    let job = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .unwrap()
        .unwrap();
    crate::tui::apply_job_result(&mut app, job);
    assert!(activity(&app).dialog.is_some(), "the read opens its plan");
}

/// Three plans of the first agent, p1 to p3.
fn three_plans() -> Vec<PendingPlan> {
    (1..=3)
        .map(|n| PendingPlan {
            id: format!("p{n}"),
            ..plan(Vec::new())
        })
        .collect()
}

/// The second press of a double click on Cancel lands on nothing: at 160
/// columns the details lie under it, and they would take the focus.
#[tokio::test]
async fn a_double_click_on_cancel_leaves_the_focus_on_the_approvals() {
    let daemon = Daemon::new(Vec::new());
    let mut app = app_with(three_plans());
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Char('d')).await;
    let rows = screen(&mut app, 160, 40);
    daemon.double_click(&mut app, &rows, "Cancel").await;
    assert!(
        activity(&app).reject.is_none(),
        "Cancel closed the question"
    );
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("p1")
    );
    assert!(daemon.seen().is_empty());
}

/// The second press of a double click on Close lands on nothing: at 80x24
/// a later plan lies under it, and it would take the highlight.
#[tokio::test]
async fn a_double_click_on_close_keeps_the_highlight() {
    let daemon = Daemon::new(vec![pending(three_plans())]);
    let mut app = app_with(three_plans());
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Enter).await;
    let rows = screen(&mut app, 80, 24);
    assert!(activity(&app).dialog.is_some());
    daemon.double_click(&mut app, &rows, "Close (Esc)").await;
    assert!(activity(&app).dialog.is_none(), "Close closed the dialog");
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("p1"),
        "the plan read keeps the highlight"
    );
    assert_eq!(daemon.seen(), [IpcCommand::AgentPending]);
}

/// Back from the details, the highlight is on the plan it was on, wherever
/// the list moved it; on the first plan when that one is gone.
#[tokio::test]
async fn back_from_the_details_the_highlight_follows_its_plan() {
    let daemon = Daemon::new(Vec::new());
    let mut app = app_with(three_plans());
    open_activity(&daemon, &mut app).await;
    screen(&mut app, 120, 40);
    daemon.key(&mut app, KeyCode::Down).await;
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("p2")
    );
    daemon.key(&mut app, KeyCode::Left).await;
    app.agent.page.as_mut().unwrap().plans.remove(0);
    screen(&mut app, 120, 40);
    daemon.key(&mut app, KeyCode::Right).await;
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("p2")
    );

    daemon.key(&mut app, KeyCode::Left).await;
    app.agent.page.as_mut().unwrap().plans.remove(0);
    screen(&mut app, 120, 40);
    daemon.key(&mut app, KeyCode::Right).await;
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("p3"),
        "p2 is gone"
    );
}

/// A refresh that drops another plan leaves the highlight on its plan,
/// and d then the confirm rejects that plan; one that drops the
/// highlighted plan moves the highlight to the first, and d asks about
/// it, named by its summary.
#[tokio::test]
async fn a_refresh_that_drops_another_plan_keeps_the_highlight() {
    let rejected = Some(IpcResponse::Agent {
        reply: AgentReply::Rejected { id: "p2".into() },
    });
    let daemon = Daemon::new(vec![rejected]);
    let plans = three_plans().into_iter().map(|plan| PendingPlan {
        summary: format!("custom list spare: delete {} {}", plan.id, "x".repeat(80)),
        more: 2,
        ..plan
    });
    let mut app = app_with(plans.collect());
    let highlighted = |app: &App| crate::tui::agent_activity::selected_plan(app);
    open_activity(&daemon, &mut app).await;
    screen(&mut app, 120, 40);
    daemon.key(&mut app, KeyCode::Down).await;
    assert_eq!(highlighted(&app).as_deref(), Some("p2"));
    app.agent.page.as_mut().unwrap().plans.remove(0);
    screen(&mut app, 120, 40);
    assert_eq!(highlighted(&app).as_deref(), Some("p2"));
    daemon.key(&mut app, KeyCode::Char('d')).await;
    let reject = activity(&app).reject.as_ref().expect("the question");
    assert_eq!(reject.plan.id, "p2");
    daemon.key(&mut app, KeyCode::Right).await;
    daemon.key(&mut app, KeyCode::Enter).await;
    let want = IpcCommand::AgentReject {
        id: "p2".into(),
        via: Via::Tui,
    };
    assert_eq!(daemon.seen(), std::slice::from_ref(&want));
    daemon.key(&mut app, KeyCode::Esc).await;
    assert!(activity(&app).result.is_empty());

    app.agent.page.as_mut().unwrap().plans.remove(0);
    screen(&mut app, 120, 40);
    assert_eq!(highlighted(&app).as_deref(), Some("p3"), "p2 is gone");
    daemon.key(&mut app, KeyCode::Char('d')).await;
    assert_eq!(activity(&app).reject.as_ref().unwrap().plan.id, "p3");
    let rows = screen(&mut app, 120, 40);
    capture("agent-activity-reject-120x40", &rows);
    // The summary is cut to the row, and its count is not.
    let named = rows
        .iter()
        .find(|row| row.contains("Plan: custom list spare: delete p3 xxx"));
    assert!(
        named.is_some_and(|row| row.contains("\u{2026} +2 more")),
        "{rows:#?}"
    );
    daemon.key(&mut app, KeyCode::Esc).await;
    assert_eq!(daemon.seen(), [want], "the question alone sends nothing");
}

/// A click on the row of the agent whose approvals were left for the
/// details starts them over: back in them, the highlight is on the first
/// plan.
#[tokio::test]
async fn a_click_on_the_agent_row_starts_the_section_on_the_first_plan() {
    let daemon = Daemon::new(Vec::new());
    let mut app = app_with(three_plans());
    open_activity(&daemon, &mut app).await;
    screen(&mut app, 120, 40);
    daemon.key(&mut app, KeyCode::Down).await;
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("p2")
    );
    daemon.key(&mut app, KeyCode::Left).await;
    let rows = screen(&mut app, 120, 40);
    daemon.click(&mut app, &rows, "helper").await;
    assert_eq!(app.agents.selected_id.as_deref(), Some("agentagent01"));
    assert!(!crate::tui::detail_panel::focused(&app, Leaf::Agents));
    daemon.key(&mut app, KeyCode::Right).await;
    daemon.key(&mut app, KeyCode::Right).await;
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("p1")
    );
    assert!(daemon.seen().is_empty());
}

/// A click on another agent's row while a plan of the first is read
/// detaches the read: its reply opens no dialog, so neither w nor the
/// first agent's approvals later show that plan over the other agent, and
/// nothing is sent after the read.
#[tokio::test]
async fn a_plan_read_for_one_agent_never_opens_over_another() {
    let daemon = Daemon::new(vec![pending(vec![plan(Vec::new())])]);
    let mut app = app_with(vec![plan(Vec::new())]);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<UiJob>();
    app.job_tx = Some(tx);
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Enter).await;
    assert!(app.pending_action.is_some(), "the read runs as a job");
    let rows = screen(&mut app, 120, 40);
    daemon.click(&mut app, &rows, "builder").await;
    assert_eq!(app.agents.selected_id.as_deref(), Some("agentbuild02"));
    assert!(
        app.pending_action.as_ref().unwrap().detached,
        "the click detached the read"
    );
    let job = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .unwrap()
        .unwrap();
    crate::tui::apply_job_result(&mut app, job);
    assert!(app.pending_action.is_none());
    assert!(
        activity(&app).dialog.is_none(),
        "a detached read opens nothing"
    );
    daemon.key(&mut app, KeyCode::Char('w')).await;
    let rows = screen(&mut app, 120, 40);
    assert!(!on_screen(&rows, "APPROVE AGENT PLAN"), "{rows:#?}");
    assert_eq!(daemon.seen(), [IpcCommand::AgentPending]);
}

/// While p1 is read, a click on p2 of the same agent keeps the highlight
/// on p1, the plan whose dialog then opens.
#[tokio::test]
async fn a_click_on_another_plan_while_one_is_read_keeps_the_highlight() {
    let second = PendingPlan {
        id: "p2".into(),
        ..plan(Vec::new())
    };
    let daemon = Daemon::new(vec![pending(vec![plan(Vec::new()), second.clone()])]);
    let mut app = app_with(vec![plan(Vec::new()), second]);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<UiJob>();
    app.job_tx = Some(tx);
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Enter).await;
    assert!(app.pending_action.is_some(), "the read runs as a job");
    let rows = screen(&mut app, 120, 40);
    daemon.click(&mut app, &rows, "plan p2").await;
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("p1")
    );
    let job = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .unwrap()
        .unwrap();
    crate::tui::apply_job_result(&mut app, job);
    assert_eq!(dialog(&app).plan().id, "p1");
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("p1")
    );
}

/// A read whose reply lands after the selection moved to another agent by
/// any other way opens nothing either: the dialog opens only for the agent
/// the approvals in front belong to, and the status line says why.
#[tokio::test]
async fn a_plan_opens_only_over_the_agent_that_sent_it() {
    let daemon = Daemon::new(vec![pending(vec![plan(Vec::new())])]);
    let mut app = app_with(vec![plan(Vec::new())]);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<UiJob>();
    app.job_tx = Some(tx);
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Enter).await;
    // The selection moves under the read without detaching it.
    app.agents.selected_id = Some("agentbuild02".into());
    app.agents.selected_name = Some("builder".into());
    let job = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .unwrap()
        .unwrap();
    crate::tui::apply_job_result(&mut app, job);
    assert!(
        activity(&app).dialog.is_none(),
        "p1 is helper's, not builder's"
    );
    let said = app.last_status.as_ref().map(|status| status.text.clone());
    assert!(
        said.as_deref().is_some_and(|text| text.contains("Plan p1")),
        "{said:?}"
    );
    let rows = screen(&mut app, 120, 40);
    assert!(!on_screen(&rows, "APPROVE AGENT PLAN"), "{rows:#?}");
    assert_eq!(daemon.seen(), [IpcCommand::AgentPending]);
}

/// In the plans, e opens no level form of the agent: the section never acts
/// on the agent with it.
#[tokio::test]
async fn e_in_the_plans_opens_no_level_form() {
    let daemon = Daemon::new(Vec::new());
    let mut app = app_with(vec![plan(Vec::new())]);
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Char('e')).await;
    assert!(app.agents.access.form.is_none());
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
    assert!(daemon.seen().is_empty());
}

/// A click on a plan selects it and sends nothing; a second click on it is
/// Enter, which reads the plan and opens it to be read. Neither approves.
#[tokio::test]
async fn a_click_selects_a_plan_and_a_second_click_only_opens_it() {
    let plans: Vec<PendingPlan> = ["p1", "p2", "p3"]
        .into_iter()
        .map(|id| {
            let mut plan = fresh(plan(vec!["Operations:".into()]));
            plan.id = id.into();
            plan
        })
        .collect();
    let daemon = Daemon::new(vec![pending(plans.clone())]);
    let mut app = app_with(plans);
    open_activity(&daemon, &mut app).await;
    for (width, height) in [(80, 24), (120, 40)] {
        let rows = screen(&mut app, width, height);
        // The card is centered: a click on the row's own text is inside it.
        let (column, row) = cell_of(&rows, "plan p2, credential").expect("the second plan");
        daemon.click_at(&mut app, column, row).await;
        assert_eq!(
            crate::tui::agent_activity::selected_plan(&app).as_deref(),
            Some("p2"),
            "{width}x{height}"
        );
        assert!(activity(&app).dialog.is_none());
        assert!(daemon.seen().is_empty(), "a click sends nothing");
        app.mouse.clear_row_click();
        daemon.key(&mut app, KeyCode::Home).await;
    }
    let rows = screen(&mut app, 80, 24);
    let (column, row) = cell_of(&rows, "plan p3, credential").expect("the third plan");
    daemon.click_at(&mut app, column, row - 1).await;
    screen(&mut app, 80, 24);
    daemon.click_at(&mut app, column, row).await;
    assert_eq!(daemon.seen(), [IpcCommand::AgentPending]);
    let open = activity(&app).dialog.as_ref().expect("the plan is open");
    assert_eq!(open.plan().id, "p3");
    let rows = screen(&mut app, 80, 24);
    assert!(on_screen(&rows, "APPROVE AGENT PLAN"), "{rows:#?}");
    assert!(!on_screen(&rows, "Applied"), "{rows:#?}");
}

/// Each button of the list does what its key does: Journal is j, Reject is
/// d and opens the question on Cancel, Open plan is Enter and reads the plan
/// first. With no plan waiting only Journal is there.
#[tokio::test]
async fn a_click_on_a_list_button_does_what_its_key_does() {
    let daemon = Daemon::new(vec![pending(vec![fresh(plan(Vec::new()))])]);
    let mut app = app_with(vec![fresh(plan(Vec::new()))]);
    open_activity(&daemon, &mut app).await;
    for (width, height) in [(120, 40), (80, 24)] {
        let rows = screen(&mut app, width, height);
        capture(
            &format!("agent-activity-list-1-plan-{width}x{height}"),
            &rows,
        );
    }
    let rows = screen(&mut app, 80, 24);
    daemon.click(&mut app, &rows, "Journal (j)").await;
    assert_eq!(activity(&app).part, Part::Journal);
    daemon.key(&mut app, KeyCode::Char('j')).await;
    let rows = screen(&mut app, 80, 24);
    daemon.click(&mut app, &rows, "Reject (d)").await;
    let reject = activity(&app)
        .reject
        .as_ref()
        .expect("the question is open");
    assert!(!reject.primary, "it opens on Cancel");
    assert!(daemon.seen().is_empty(), "{:?}", daemon.seen());
    daemon.key(&mut app, KeyCode::Esc).await;
    let rows = screen(&mut app, 80, 24);
    daemon.click(&mut app, &rows, "Open plan (Enter)").await;
    assert!(activity(&app).dialog.is_some(), "the plan is open");
    assert_eq!(daemon.seen(), [IpcCommand::AgentPending]);

    let mut app = app_with(Vec::new());
    open_activity(&daemon, &mut app).await;
    for (width, height) in [(120, 40), (80, 24)] {
        let rows = screen(&mut app, width, height);
        capture(
            &format!("agent-activity-list-0-plans-{width}x{height}"),
            &rows,
        );
        assert!(on_screen(&rows, "Journal (j)"), "{rows:#?}");
        assert!(!on_screen(&rows, "Open plan"), "{rows:#?}");
    }
    let rows = screen(&mut app, 80, 24);
    daemon.click(&mut app, &rows, "Journal (j)").await;
    assert_eq!(activity(&app).part, Part::Journal);
}

/// Approve by click is Enter: before the end has been drawn, and at the
/// end before the typed yes, it changes nothing; after it, it sends the
/// hash shown, once. Close is Esc.
#[tokio::test]
async fn a_click_on_approve_runs_the_checks_of_enter() {
    let daemon = Daemon::new(vec![pending(vec![long_plan(150)]), applied()]);
    let mut app = app_with(vec![long_plan(150)]);
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Enter).await;
    for (width, height) in [(120, 40), (80, 24)] {
        let rows = screen(&mut app, width, height);
        capture(
            &format!("agent-activity-dialog-long-{width}x{height}"),
            &rows,
        );
    }
    let rows = screen(&mut app, 80, 24);
    assert!(!dialog(&app).seen_end());
    let before = format!("{:?}", activity(&app));
    daemon.click(&mut app, &rows, "Approve (Enter)").await;
    assert_eq!(format!("{:?}", activity(&app)), before, "before the end");
    daemon.key(&mut app, KeyCode::End).await;
    screen(&mut app, 80, 24);
    assert!(dialog(&app).seen_end());
    daemon.typed(&mut app, "ye").await;
    let rows = screen(&mut app, 80, 24);
    let before = format!("{:?}", activity(&app));
    daemon.click(&mut app, &rows, "Approve (Enter)").await;
    assert_eq!(format!("{:?}", activity(&app)), before, "before the yes");
    assert_eq!(daemon.seen(), [IpcCommand::AgentPending]);
    daemon.typed(&mut app, "s").await;
    let rows = screen(&mut app, 80, 24);
    daemon.click(&mut app, &rows, "Approve (Enter)").await;
    assert_eq!(daemon.seen(), [IpcCommand::AgentPending, approve("hash1")]);
    assert!(activity(&app).dialog.is_none());
    assert!(activity(&app).result[0].starts_with("Applied as operation op1"));

    let daemon = Daemon::new(vec![pending(vec![reviewed_plan()])]);
    let mut app = app_with(vec![reviewed_plan()]);
    open_and_read(&daemon, &mut app).await;
    daemon.typed(&mut app, "yes").await;
    for (width, height) in [(120, 40), (80, 24)] {
        let rows = screen(&mut app, width, height);
        capture(
            &format!("agent-activity-dialog-short-{width}x{height}"),
            &rows,
        );
    }
    let rows = screen(&mut app, 80, 24);
    daemon.click(&mut app, &rows, "Close (Esc)").await;
    assert!(activity(&app).dialog.is_none(), "Close closed the dialog");
    assert_eq!(daemon.seen(), [IpcCommand::AgentPending]);
}

/// The dialog's last row holds both buttons at its right, under a blank
/// row, and nothing at its left. A click on Approve there, after the typed
/// yes, approves.
#[tokio::test]
async fn the_last_row_holds_both_buttons_alone() {
    for (width, height) in SIZES {
        let daemon = Daemon::new(vec![pending(vec![reviewed_plan()]), applied()]);
        let mut app = app_with(vec![reviewed_plan()]);
        open_and_read(&daemon, &mut app).await;
        daemon.typed(&mut app, "yes").await;
        let rows = screen(&mut app, width, height);
        let (left, _) = cell_of(&rows, "Lines ").expect("the position row");
        let (close, y) = cell_of(&rows, "Close (Esc)").expect("Close");
        let (yes, at) = cell_of(&rows, "Approve (Enter)").expect("Approve");
        assert_eq!(at, y, "{rows:#?}");
        assert!(close < yes, "{rows:#?}");
        let y = usize::from(y);
        let above: String = rows[y - 1]
            .chars()
            .skip(usize::from(left))
            .take(usize::from(yes - left) + "Approve (Enter)".len())
            .collect();
        assert_eq!(above.trim(), "", "{rows:#?}");
        // The row under the buttons is the dialog's border.
        let under = rows[y + 1].chars().nth(usize::from(yes)).unwrap();
        assert!(('\u{2500}'..='\u{257f}').contains(&under), "{rows:#?}");
        let before: String = rows[y]
            .chars()
            .skip(usize::from(left))
            .take(usize::from(close - left))
            .collect();
        assert_eq!(before.trim(), "", "{rows:#?}");
        daemon.click(&mut app, &rows, "Approve (Enter)").await;
        assert_eq!(daemon.seen(), [IpcCommand::AgentPending, approve("hash1")]);
    }
}

/// While the dialog is open the keys are named once each: Enter and Esc by
/// the buttons only, the scroll keys by the footer only, at both sizes.
#[tokio::test]
async fn the_footer_names_the_scroll_keys_and_the_buttons_name_enter_and_esc() {
    for (width, height) in SIZES {
        let daemon = Daemon::new(vec![pending(vec![reviewed_plan()])]);
        let mut app = app_with(vec![reviewed_plan()]);
        open_and_read(&daemon, &mut app).await;
        let rows = screen(&mut app, width, height);
        capture(&format!("dialog-screen-{width}x{height}"), &rows);
        // The row that held the keys still holds the buttons: no plan row is lost.
        let plan_rows = if width == 120 { 12 } else { 11 };
        assert!(dialog(&app).view.get().height >= plan_rows, "{rows:#?}");
        let (footer, dialog_rows) = rows.split_last().unwrap();
        for key in ["Enter approve", "Esc close", "Enter/Esc"] {
            assert!(!footer.contains(key), "{key}: {rows:#?}");
        }
        assert!(
            footer.contains("\u{2191}\u{2193} PgUp/PgDn Home/End scroll"),
            "{rows:#?}"
        );
        assert!(
            dialog_rows.iter().all(|row| !row.contains("PgUp")),
            "{rows:#?}"
        );
        // The leaf behind the dialog names its own keys: count in the dialog.
        let top = rows
            .iter()
            .position(|row| row.contains("APPROVE AGENT PLAN"));
        let end = rows.iter().position(|row| row.contains("Approve (Enter)"));
        let dialog_rows = &rows[top.unwrap()..=end.unwrap()];
        let named = |text: &str| dialog_rows.iter().filter(|row| row.contains(text)).count();
        assert_eq!(named("Esc"), 1, "{rows:#?}");
        assert_eq!(named("Enter"), 1, "{rows:#?}");
    }
}

/// The dialog, the reject question and a result own every key while they
/// are open. On the plans the global keys work as on every leaf, and Esc
/// goes back to the list of agents.
#[tokio::test]
async fn a_dialog_a_reject_or_a_result_owns_every_key() {
    let kind = |app: &App| {
        let activity = activity(app);
        (
            activity.dialog.is_some(),
            activity.reject.is_some(),
            activity.result.is_empty(),
        )
    };
    for open in ["dialog", "reject", "result"] {
        let daemon = Daemon::new(vec![pending(vec![plan(Vec::new())])]);
        let mut app = app_with(vec![plan(Vec::new())]);
        open_activity(&daemon, &mut app).await;
        match open {
            "dialog" => daemon.key(&mut app, KeyCode::Enter).await,
            "reject" => daemon.key(&mut app, KeyCode::Char('d')).await,
            _ => {
                app.agents.activity.result = vec!["done".into()];
                false
            }
        };
        let before = kind(&app);
        for code in crate::tui::agent_access::tests::GLOBAL_KEYS {
            daemon.key(&mut app, code).await;
            assert_eq!(kind(&app), before, "{open}: {code:?} closed it");
            assert!(
                crate::tui::tabs::agents::approvals_focused(&app),
                "{open}: {code:?} left the approvals"
            );
            assert!(
                !app.show_help && !app.paused && !app.pending_goto && app.resolver_modal.is_none(),
                "{open}: {code:?} reached a global key"
            );
        }
        let reads = if open == "dialog" {
            vec![IpcCommand::AgentPending]
        } else {
            Vec::new()
        };
        assert_eq!(daemon.seen(), reads, "{open}");
    }
    let daemon = Daemon::new(Vec::new());
    let mut app = app_with(vec![plan(Vec::new())]);
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Char('p')).await;
    assert!(app.paused, "p paused from the plans");
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
    daemon.key(&mut app, KeyCode::Esc).await;
    assert!(!crate::tui::tabs::agents::approvals_focused(&app));
    assert!(!crate::tui::detail_panel::focused(&app, Leaf::Agents));
    assert!(daemon.seen().is_empty());
}

/// `q` is a letter of the answer in the dialog and quits everywhere else;
/// Ctrl+C quits from both.
#[tokio::test]
async fn q_is_typed_in_the_dialog_and_quits_from_the_list() {
    let daemon = Daemon::new(vec![pending(vec![plan(Vec::new())])]);
    let mut app = app_with(vec![plan(Vec::new())]);
    open_and_read(&daemon, &mut app).await;
    assert!(!daemon.key(&mut app, KeyCode::Char('q')).await);
    assert_eq!(dialog(&app).answer, "q");
    assert_footer(&app, &["scroll"]);
    assert!(
        daemon
            .chord(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL)
            .await
    );
    daemon.key(&mut app, KeyCode::Esc).await;
    assert!(daemon.key(&mut app, KeyCode::Char('q')).await);
}

/// The list's buttons are gone under the dialog: a click where Open plan
/// (Enter) was, with the plan read and yes typed, approves nothing.
#[tokio::test]
async fn a_click_where_open_plan_was_does_not_approve_from_the_dialog() {
    let daemon = Daemon::new(vec![pending(vec![plan(Vec::new())]), applied()]);
    let mut app = app_with(vec![plan(Vec::new())]);
    open_activity(&daemon, &mut app).await;
    let list = screen(&mut app, 80, 24);
    let (column, row) = cell_of(&list, "Open plan (Enter)").expect("the list button");
    daemon.key(&mut app, KeyCode::Enter).await;
    screen(&mut app, 80, 24);
    daemon.key(&mut app, KeyCode::End).await;
    screen(&mut app, 80, 24);
    daemon.typed(&mut app, "yes").await;
    assert!(dialog(&app).seen_end());
    let rows = screen(&mut app, 80, 24);
    capture("agent-activity-dialog-over-the-list-80x24", &rows);
    for x in column..column + u16::try_from("Open plan (Enter)".len()).unwrap() {
        daemon.click_at(&mut app, x, row).await;
        assert_eq!(daemon.seen(), [IpcCommand::AgentPending], "{x},{row}");
        assert!(
            activity(&app).dialog.is_some(),
            "{x},{row}: the dialog closed"
        );
        screen(&mut app, 80, 24);
    }
    assert_eq!(dialog(&app).answer, "yes");
}

/// The secret of a new credential, shown over whatever is open.
fn secret() -> Option<SecretDialog> {
    Some(SecretDialog::for_test("WARDEN_TOKEN=secret"))
}

/// A dialog under the secret of a new credential is not drawn, so it does
/// not count as read.
#[tokio::test]
async fn a_dialog_under_the_secret_does_not_count_as_read() {
    // A short plan reads to its end in the first frame that shows it.
    let daemon = Daemon::new(vec![pending(vec![plan(Vec::new())])]);
    let mut app = app_with(vec![plan(Vec::new())]);
    open_activity(&daemon, &mut app).await;
    daemon.key(&mut app, KeyCode::Enter).await;
    assert!(activity(&app).dialog.is_some());
    app.agent_secret = secret();
    let rows = screen(&mut app, 80, 24);
    assert!(on_screen(&rows, SECRET_TITLE_BAND), "{rows:#?}");
    assert!(!dialog(&app).seen_end(), "{rows:#?}");
}

/// The answer field of a dialog under the secret does not take the
/// terminal cursor.
#[tokio::test]
async fn a_dialog_under_the_secret_does_not_take_the_cursor() {
    let daemon = Daemon::new(vec![pending(vec![plan(Vec::new())])]);
    let mut app = app_with(vec![plan(Vec::new())]);
    open_and_read(&daemon, &mut app).await;
    daemon.typed(&mut app, "yes").await;
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
    terminal.draw(|f| ui::render(f, &mut app)).unwrap();
    let field = terminal.get_cursor_position().unwrap();
    let rows = rows_of(terminal.backend().buffer());
    assert!(
        rows[usize::from(field.y)].contains("Type yes to apply"),
        "{field:?}: {rows:#?}"
    );
    terminal.set_cursor_position(Position::ORIGIN).unwrap();
    app.agent_secret = secret();
    terminal.draw(|f| ui::render(f, &mut app)).unwrap();
    assert_ne!(terminal.get_cursor_position().unwrap(), field);
}

//! The journal part through the app: keys in through `tui::handle_key`,
//! reads out to a daemon on a socket that records them, replies applied as
//! the event loop applies them, and the frame as `ui::render` draws it.

use std::sync::Arc;
use std::time::Duration;

use super::wiring::{
    activity, app_with, applied, approve, assert_footer, footer, open_activity, pending, refused,
    screen, Daemon,
};
use super::*;
use crate::tui::agent_activity::panel::Part;
use crate::tui::app::{App, DaemonStatus, UiJob};
use crate::tui::ipc_poller::IpcPoller;
use crate::tui::jobs::{ReadReason, ReadResource, ReadScheduler};

/// An entry `minutes` old by the clock the panel reads, so ages are fixed.
fn at(minutes: i64, operations: &[&str]) -> JournalEntry {
    let mut made = entry(Some("agentagent01"), 0, operations);
    let then = OffsetDateTime::now_utc() - time::Duration::minutes(minutes);
    made.created_unix_seconds = u64::try_from(then.unix_timestamp()).unwrap();
    made
}

fn journal(entries: Vec<JournalEntry>, next: Option<JournalCursor>) -> Option<IpcResponse> {
    Some(IpcResponse::Agent {
        reply: AgentReply::Journal {
            page: JournalPage {
                entries,
                next_cursor: next,
            },
        },
    })
}

fn read_before(before: Option<JournalCursor>) -> IpcCommand {
    IpcCommand::AgentJournal { before }
}

/// A primary whose reads go to `daemon`.
fn app_reading(daemon: &Daemon) -> App {
    let mut app = app_with(Vec::new());
    app.read_jobs = Some(ReadScheduler::new(Arc::new(IpcPoller::new(&daemon.socket))));
    app
}

/// Run the reads that are ready and apply each reply, as the event loop does.
async fn settle(app: &mut App) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<UiJob>();
    let tasks = app.read_jobs.as_mut().expect("reads are on").take_ready();
    for task in tasks {
        task.spawn(tx.clone(), UiJob::ReadFinished);
    }
    drop(tx);
    while let Some(job) = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("a read finished")
    {
        crate::tui::apply_job_result(app, job);
    }
}

fn ready(app: &mut App) -> Vec<ReadResource> {
    let tasks = app.read_jobs.as_mut().expect("reads are on").take_ready();
    tasks.iter().map(|task| task.resource()).collect()
}

fn read_only(app: &mut App) {
    if let Some(DaemonStatus {
        agent_access: Some(access),
        ..
    }) = app.daemon_status.as_mut()
    {
        access.read_only = true;
    }
}

#[tokio::test]
async fn j_moves_between_the_plans_and_the_journal() {
    let daemon = Daemon::new(vec![journal(vec![at(12, &["change one"])], None)]);
    let mut app = app_reading(&daemon);
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    assert_footer(&app, &["j journal", "Esc list"]);
    assert!(!on_screen(&screen(&mut app, 80, 24), "change one"));
    daemon.key(&mut app, KeyCode::Char('j')).await;
    assert_footer(&app, &["j plans", "Esc list"]);
    let rows = screen(&mut app, 80, 24);
    assert!(on_screen(&rows, "12m ago  helper  change one"), "{rows:#?}");
    daemon.key(&mut app, KeyCode::Char('j')).await;
    assert_footer(&app, &["j journal"]);
    // Esc in the journal goes back to the list of agents, as on the plans.
    daemon.key(&mut app, KeyCode::Char('j')).await;
    daemon.key(&mut app, KeyCode::Esc).await;
    assert!(!crate::tui::tabs::agents::approvals_focused(&app));
    assert_eq!(daemon.seen(), [read_before(None)]);
}

/// In the journal, Enter, e, d and Delete do nothing: an entry has no
/// action, and none of them reaches the agent's level form or its revoke.
#[tokio::test]
async fn the_journal_keeps_enter_e_d_and_delete_to_itself() {
    let daemon = Daemon::new(vec![journal(vec![at(12, &["change one"])], None)]);
    let mut app = app_reading(&daemon);
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    daemon.key(&mut app, KeyCode::Char('j')).await;
    for code in [
        KeyCode::Enter,
        KeyCode::Char('e'),
        KeyCode::Char('d'),
        KeyCode::Delete,
    ] {
        daemon.key(&mut app, code).await;
        let panel = &app.agents.access;
        assert!(panel.form.is_none() && panel.confirm.is_none(), "{code:?}");
        assert!(
            crate::tui::tabs::agents::approvals_focused(&app),
            "{code:?}"
        );
        assert_eq!(activity(&app).part, Part::Journal, "{code:?}");
    }
    assert_eq!(daemon.seen(), [read_before(None)]);
}

/// The journal part with entries at 80x24 and 120x40, through the real
/// frame, for the lane's notes.
#[tokio::test]
async fn journal_captures() {
    let daemon = Daemon::new(vec![journal(
        vec![
            at(12, &["custom list spare: mount on profile household"]),
            at(95, &["rule block ads.example: add"]),
        ],
        Some(cursor(1)),
    )]);
    let mut app = app_reading(&daemon);
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    daemon.key(&mut app, KeyCode::Char('j')).await;
    for (width, height) in [(80, 24), (120, 40)] {
        println!("=== capture agents-journal-entries-{width}x{height} ===");
        for row in screen(&mut app, width, height) {
            println!("{}", row.trim_end());
        }
        println!("=== end ===");
    }
}

/// An entry without a credential id counts for the agent its `mcp:` actor
/// names; one of another agent, or of the operator, does not.
#[test]
fn an_entry_without_a_credential_id_counts_by_its_actor() {
    let mut app = app_with(Vec::new());
    app.active_leaf = crate::tui::app::Leaf::Agents;
    let mut older = entry(None, 30, &["older change"]);
    older.actor = "mcp:agentagent01".into();
    let mut operator = entry(None, 40, &["operator change"]);
    operator.actor = "operator:1000".into();
    let page = JournalPage {
        entries: vec![
            entry(Some("agentagent01"), 10, &["own change"]),
            older,
            entry(Some("agentbuild02"), 20, &["other change"]),
            operator,
        ],
        next_cursor: None,
    };
    let (own, named) = super::super::panel::journal_entries(&app, &page);
    let ops: Vec<&str> = own
        .iter()
        .map(|entry| entry.operations[0].as_str())
        .collect();
    assert_eq!(ops, ["own change", "older change"]);
    assert!(named);
}

#[tokio::test]
async fn the_next_page_uses_the_cursor_of_the_last_page() {
    let daemon = Daemon::new(vec![
        journal(
            vec![at(12, &["change one"]), at(30, &["change two"])],
            Some(cursor(1)),
        ),
        journal(vec![at(90, &["change three"])], Some(cursor(2))),
        journal(vec![at(200, &["change four"])], None),
    ]);
    let mut app = app_reading(&daemon);
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    daemon.key(&mut app, KeyCode::Char('j')).await;
    let rows = screen(&mut app, 80, 24);
    assert!(on_screen(&rows, "change two") && !on_screen(&rows, "change three"));
    assert_footer(&app, &["n older", "j plans"]);

    daemon.key(&mut app, KeyCode::Char('n')).await;
    settle(&mut app).await;
    daemon.key(&mut app, KeyCode::Char('n')).await;
    settle(&mut app).await;
    let want = [
        read_before(None),
        read_before(Some(cursor(1))),
        read_before(Some(cursor(2))),
    ];
    assert_eq!(daemon.seen(), want);
    let rows = screen(&mut app, 80, 40);
    for text in ["change one", "change two", "change three", "change four"] {
        assert!(on_screen(&rows, text), "{text}: {rows:#?}");
    }

    // No cursor is left: `n` sends nothing and the footer stops naming it.
    daemon.key(&mut app, KeyCode::Char('n')).await;
    assert!(ready(&mut app).is_empty());
    assert_eq!(daemon.seen().len(), 3);
    assert!(!footer(&app).contains("n older"), "{}", footer(&app));
}

/// ← to the details and → back keep the highlighted plan, the part and
/// the journal pages read, and read no journal again; w starts over.
#[tokio::test]
async fn left_then_right_keeps_the_plan_the_part_and_the_journal() {
    let daemon = Daemon::new(vec![journal(vec![at(5, &["change one"])], Some(cursor(1)))]);
    let plans: Vec<PendingPlan> = (1..=3)
        .map(|n| PendingPlan {
            id: format!("p{n}"),
            ..plan(Vec::new())
        })
        .collect();
    let mut app = app_with(plans);
    app.read_jobs = Some(ReadScheduler::new(Arc::new(IpcPoller::new(&daemon.socket))));
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    assert_eq!(daemon.seen(), [read_before(None)]);
    screen(&mut app, 120, 40);
    daemon.key(&mut app, KeyCode::Down).await;
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("p2")
    );
    daemon.key(&mut app, KeyCode::Left).await;
    assert!(!crate::tui::tabs::agents::approvals_focused(&app));
    screen(&mut app, 120, 40);
    daemon.key(&mut app, KeyCode::Right).await;
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("p2"),
        "the plan highlighted before"
    );
    assert!(!ready(&mut app).contains(&ReadResource::AgentJournal));
    daemon.key(&mut app, KeyCode::Char('j')).await;
    daemon.key(&mut app, KeyCode::Left).await;
    screen(&mut app, 120, 40);
    daemon.key(&mut app, KeyCode::Right).await;
    assert_eq!(activity(&app).part, Part::Journal);
    assert!(activity(&app).journal.page.is_some(), "the page read stays");
    assert!(!ready(&mut app).contains(&ReadResource::AgentJournal));
    assert_eq!(daemon.seen(), [read_before(None)]);
    // w starts over: the plans, the first one, and a new journal read.
    daemon.key(&mut app, KeyCode::Left).await;
    daemon.key(&mut app, KeyCode::Char('w')).await;
    assert_eq!(activity(&app).part, Part::Pending);
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("p1")
    );
    assert_eq!(ready(&mut app), [ReadResource::AgentJournal]);
}

/// The approvals keep their state only for a bounce to the details and
/// back: from the list, from another agent or from another leaf they
/// start over on the first plan and read the journal again.
#[tokio::test]
async fn only_a_bounce_to_the_details_keeps_the_approvals() {
    let daemon = Daemon::new(vec![journal(vec![at(5, &["change one"])], None)]);
    let plans: Vec<PendingPlan> = (1..=3)
        .map(|n| PendingPlan {
            id: format!("p{n}"),
            ..plan(Vec::new())
        })
        .collect();
    let mut app = app_with(plans);
    app.read_jobs = Some(ReadScheduler::new(Arc::new(IpcPoller::new(&daemon.socket))));
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    screen(&mut app, 120, 40);
    daemon.key(&mut app, KeyCode::Down).await;
    for key in [
        KeyCode::Left,
        KeyCode::Left,
        KeyCode::Down,
        KeyCode::Up,
        KeyCode::Right,
    ] {
        daemon.key(&mut app, key).await;
        screen(&mut app, 120, 40);
    }
    assert!(!crate::tui::tabs::agents::approvals_focused(&app));
    daemon.key(&mut app, KeyCode::Right).await;
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
    assert_eq!(
        crate::tui::agent_activity::selected_plan(&app).as_deref(),
        Some("p1"),
        "from the list it starts over"
    );
    assert_eq!(ready(&mut app), [ReadResource::AgentJournal]);

    // Away to another leaf: a frame drawn there forgets the approvals.
    daemon.key(&mut app, KeyCode::Down).await;
    daemon.key(&mut app, KeyCode::Left).await;
    assert!(activity(&app).back_from.is_some());
    daemon.key(&mut app, KeyCode::Tab).await;
    assert_ne!(app.active_leaf, crate::tui::app::Leaf::Agents);
    crate::tui::reconcile_active_leaf_selection(&mut app);
    assert!(activity(&app).back_from.is_none(), "another leaf was drawn");
}

/// Back from the details with no journal page, as after a reply that came
/// while away, the newest page is read at once.
#[tokio::test]
async fn back_with_no_journal_page_reads_the_newest() {
    let daemon = Daemon::new(vec![journal(vec![at(5, &["change one"])], None)]);
    let mut app = app_with(vec![plan(Vec::new())]);
    app.read_jobs = Some(ReadScheduler::new(Arc::new(IpcPoller::new(&daemon.socket))));
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    screen(&mut app, 120, 40);
    daemon.key(&mut app, KeyCode::Left).await;
    app.agents.activity.journal = super::super::journal::Journal::default();
    daemon.key(&mut app, KeyCode::Right).await;
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
    assert_eq!(ready(&mut app), [ReadResource::AgentJournal]);
}

#[tokio::test]
async fn n_waits_for_the_read_that_is_running() {
    let daemon = Daemon::new(vec![journal(vec![at(5, &["change one"])], Some(cursor(1)))]);
    let mut app = app_reading(&daemon);
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    daemon.key(&mut app, KeyCode::Char('j')).await;
    daemon.key(&mut app, KeyCode::Char('n')).await;
    // The read is queued and not yet answered: a second `n` adds none.
    daemon.key(&mut app, KeyCode::Char('n')).await;
    let rows = screen(&mut app, 80, 24);
    assert!(on_screen(&rows, "Reading the journal."), "{rows:#?}");
    assert_eq!(ready(&mut app), [ReadResource::AgentJournal]);
    // Sent and not yet answered: `n` still adds none, and the footer does not
    // name it.
    assert!(!footer(&app).contains("n older"), "{}", footer(&app));
    assert_footer(&app, &["move", "j plans"]);
    daemon.key(&mut app, KeyCode::Char('n')).await;
    assert!(ready(&mut app).is_empty());
}

#[tokio::test]
async fn a_list_hidden_by_the_status_names_no_list_key_and_n_reads_nothing() {
    let entries = vec![at(5, &["change one"]), at(9, &["change two"])];
    let daemon = Daemon::new(vec![journal(entries, Some(cursor(1)))]);
    let mut app = app_reading(&daemon);
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    daemon.key(&mut app, KeyCode::Char('j')).await;
    assert_footer(&app, &["n older"]);

    read_only(&mut app);
    let rows = screen(&mut app, 80, 24);
    assert!(
        on_screen(&rows, "Agents on this secondary can read only")
            && !on_screen(&rows, "change one"),
        "{rows:#?}"
    );
    let saw = |app: &App| (activity(app).journal.selected, daemon.seen().len());
    let before = saw(&app);
    for _ in 0..2 {
        let line = footer(&app);
        assert!(
            !line.contains("n older") && !line.contains("move"),
            "{line}"
        );
        assert_footer(&app, &["j plans"]);
        daemon.key(&mut app, KeyCode::Char('n')).await;
        daemon.key(&mut app, KeyCode::Down).await;
        assert!(ready(&mut app).is_empty());
        assert_eq!(saw(&app), before);
        // The daemon then stops sending agent status.
        app.daemon_status.as_mut().unwrap().agent_access = None;
    }
}

#[tokio::test]
async fn a_secondary_heartbeat_reads_no_journal() {
    let daemon = Daemon::new(Vec::new());
    let mut app = app_reading(&daemon);
    read_only(&mut app);
    open_activity(&daemon, &mut app).await;
    // The read the part made when it came on screen is gone, and no page
    // came.
    crate::tui::reads::invalidate_all(&mut app);
    crate::tui::reads::request_heartbeat(&mut app, ReadReason::Automatic);
    let reads = ready(&mut app);
    assert!(reads.contains(&ReadResource::Status), "{reads:?}");
    assert!(!reads.contains(&ReadResource::AgentJournal), "{reads:?}");
}

/// A secondary keeps its one refused journal read across a bounce to the
/// details and back.
#[tokio::test]
async fn a_secondary_reads_the_journal_once_across_a_bounce() {
    let refusal = "this node is a cluster secondary; agents change policy only on the \
                   primary, and its journal is there";
    let daemon = Daemon::new(vec![refused(refusal)]);
    let mut app = app_reading(&daemon);
    read_only(&mut app);
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    assert_eq!(daemon.seen(), [read_before(None)]);
    screen(&mut app, 120, 40);
    daemon.key(&mut app, KeyCode::Left).await;
    assert!(!crate::tui::tabs::agents::approvals_focused(&app));
    screen(&mut app, 120, 40);
    daemon.key(&mut app, KeyCode::Right).await;
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
    let reads = ready(&mut app);
    assert!(!reads.contains(&ReadResource::AgentJournal), "{reads:?}");
    assert_eq!(daemon.seen(), [read_before(None)]);
}

#[tokio::test]
async fn an_empty_page_with_a_cursor_offers_n_and_n_reads_with_that_cursor() {
    let daemon = Daemon::new(vec![
        journal(Vec::new(), Some(cursor(7))),
        journal(vec![at(5, &["change older"])], None),
    ]);
    let mut app = app_reading(&daemon);
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    daemon.key(&mut app, KeyCode::Char('j')).await;
    let rows = screen(&mut app, 80, 24);
    assert!(
        on_screen(&rows, "No change by this agent in this part of the journal"),
        "{rows:#?}"
    );
    assert!(on_screen(&rows, "Press n to read older entries."));
    assert_footer(&app, &["n older"]);

    daemon.key(&mut app, KeyCode::Char('n')).await;
    settle(&mut app).await;
    assert_eq!(
        daemon.seen(),
        [read_before(None), read_before(Some(cursor(7)))]
    );
    let rows = screen(&mut app, 80, 24);
    assert!(on_screen(&rows, "change older"), "{rows:#?}");
    assert!(!on_screen(&rows, "Press n"));
}

#[tokio::test]
async fn a_failed_older_page_shows_its_error_and_keeps_the_list() {
    let daemon = Daemon::new(vec![
        journal(vec![at(12, &["change one"])], Some(cursor(1))),
        None,
        journal(vec![at(90, &["change two"])], None),
    ]);
    let mut app = app_reading(&daemon);
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    daemon.key(&mut app, KeyCode::Char('j')).await;
    daemon.key(&mut app, KeyCode::Char('n')).await;
    settle(&mut app).await;
    let rows = screen(&mut app, 80, 24);
    assert!(on_screen(&rows, "change one"), "{rows:#?}");
    assert!(
        on_screen(&rows, "error: daemon closed connection without response"),
        "{rows:#?}"
    );
    assert!(!on_screen(&rows, "carried it out"), "a read is not a write");
    assert!(app.last_status.is_none(), "a journal read never toasts");
    capture("agent-activity-journal-error-80x24", &rows);

    // The cursor is unchanged, so `n` asks for the same page again.
    daemon.key(&mut app, KeyCode::Char('n')).await;
    settle(&mut app).await;
    assert_eq!(daemon.seen()[2], read_before(Some(cursor(1))));
    let rows = screen(&mut app, 80, 24);
    assert!(on_screen(&rows, "change two") && !on_screen(&rows, "error:"));
}

/// The reply of the daemon is one line with no cap on its size: a page of
/// 50 large entries, escaped, is far past the 32 KiB the engine reads.
#[tokio::test]
async fn a_page_of_large_entries_is_read_whole() {
    let big = "x".repeat(6000);
    let entries: Vec<JournalEntry> = (1..=50)
        .map(|n| at(n, &[&format!("change {n} {big}")]))
        .collect();
    let reply = journal(entries, Some(cursor(1)));
    let size = serde_json::to_vec(&reply).unwrap().len();
    assert!(size > 256 * 1024, "{size}");
    let daemon = Daemon::new(vec![reply]);
    let mut app = app_reading(&daemon);
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    let jobs = app.read_jobs.as_ref().unwrap();
    assert_eq!(jobs.error(ReadResource::AgentJournal), None);
    assert_eq!(
        activity(&app).journal.page.as_ref().unwrap().entries.len(),
        50
    );
    daemon.key(&mut app, KeyCode::Char('j')).await;
    let rows = screen(&mut app, 80, 24);
    assert!(
        on_screen(&rows, "1m ago  helper  change 1 xxx"),
        "{rows:#?}"
    );
}

#[tokio::test]
async fn a_secondary_shows_why_and_the_daemons_refusal_in_the_journal_part() {
    let refusal = "this node is a cluster secondary; agents change policy only on the \
                   primary, and its journal is there";
    let daemon = Daemon::new(vec![refused(refusal)]);
    let mut app = app_reading(&daemon);
    read_only(&mut app);
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    daemon.key(&mut app, KeyCode::Char('j')).await;
    for height in [24, 32] {
        let rows = screen(&mut app, 80, height);
        assert!(
            on_screen(&rows, "Agents on this secondary can read only"),
            "{rows:#?}"
        );
        assert!(
            on_screen(&rows, "error: this node is a cluster secondary"),
            "{rows:#?}"
        );
        capture(
            &format!("agent-activity-journal-secondary-80x{height}"),
            &rows,
        );
    }
    assert_footer(&app, &["j plans"]);
    daemon.key(&mut app, KeyCode::Char('n')).await;
    assert!(ready(&mut app).is_empty());
    assert_eq!(daemon.seen(), [read_before(None)]);
}

#[tokio::test]
async fn the_heartbeat_asks_again_for_a_first_page_a_mutation_dropped() {
    let daemon = Daemon::new(Vec::new());
    let mut app = app_reading(&daemon);
    crate::tui::reads::request_heartbeat(&mut app, ReadReason::Automatic);
    assert!(!ready(&mut app).contains(&ReadResource::AgentJournal));

    open_activity(&daemon, &mut app).await;
    // An action drops every read that has not answered.
    crate::tui::reads::invalidate_all(&mut app);
    assert!(ready(&mut app).is_empty());
    crate::tui::reads::request_heartbeat(&mut app, ReadReason::Automatic);
    assert!(ready(&mut app).contains(&ReadResource::AgentJournal));
}

#[tokio::test]
async fn an_applied_plan_reads_the_journal_again() {
    let daemon = Daemon::new(vec![
        journal(vec![at(12, &["old change"])], None),
        pending(vec![plan(Vec::new())]),
        applied(),
        journal(vec![at(1, &["new change"]), at(12, &["old change"])], None),
    ]);
    let mut app = app_reading(&daemon);
    app.agent.page = Some(crate::tui::agent_state::AgentPendingPage {
        plans: vec![plan(Vec::new())],
        notices: Vec::new(),
    });
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    daemon.key(&mut app, KeyCode::Enter).await;
    screen(&mut app, 80, 24);
    daemon.key(&mut app, KeyCode::End).await;
    screen(&mut app, 80, 24);
    daemon.typed(&mut app, "yes").await;
    daemon.key(&mut app, KeyCode::Enter).await;
    settle(&mut app).await;
    assert_eq!(
        daemon.seen(),
        [
            read_before(None),
            IpcCommand::AgentPending,
            approve("hash1"),
            read_before(None)
        ]
    );
    daemon.key(&mut app, KeyCode::Enter).await;
    daemon.key(&mut app, KeyCode::Char('j')).await;
    let rows = screen(&mut app, 80, 24);
    assert!(on_screen(&rows, "new change"), "{rows:#?}");
}

#[tokio::test]
async fn captures_of_the_journal_part() {
    let long = format!(
        "custom list spare: set metadata; description = \"{}\"",
        "d".repeat(200)
    );
    let mut refused = not_restorable(at(3 * 24 * 60, &["list mine: refresh"]), "not applied");
    refused.outcome = JournalOutcome::NotApplied {
        reason: "aborted".into(),
    };
    let mut gone = at(26 * 60, &["profile guests: add device tablet"]);
    gone.credential_id = Some("agentgone001".into());
    let entries = vec![
        at(
            12,
            &[
                "custom list spare: mount on profile household",
                "custom list spare: add rule \"||a.example^\"",
                "profile household: set mode confirm",
            ],
        ),
        not_restorable(
            at(200, &["custom list spare: unmount"]),
            "restore point expired",
        ),
        gone,
        at(300, &[long.as_str()]),
        refused,
    ];
    let daemon = Daemon::new(vec![journal(entries, Some(cursor(1)))]);
    let mut app = app_reading(&daemon);
    open_activity(&daemon, &mut app).await;
    settle(&mut app).await;
    daemon.key(&mut app, KeyCode::Char('j')).await;
    daemon.key(&mut app, KeyCode::Down).await;
    for height in [24, 32] {
        let rows = screen(&mut app, 80, height);
        assert!(on_screen(
            &rows,
            "12m ago  helper  custom list spare: mount"
        ));
        assert!(on_screen(&rows, "+2 more"), "{rows:#?}");
        assert!(on_screen(&rows, "not restorable: restore point expired"));
        capture(&format!("agent-activity-journal-80x{height}"), &rows);
    }
    assert_footer(&app, &["move", "n older", "j plans"]);
}

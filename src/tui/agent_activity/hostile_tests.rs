//! The Agent activity screens with text a hostile peer could send, drawn as
//! the terminal gets it: through the production frame, scrub included.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use crossterm::event::KeyCode;
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use super::journal::Journal;
use super::panel::{Part, Reject};
use super::{Activity, ApprovalDialog};
use crate::config::journal::{
    JournalCursor, JournalEntry, JournalOutcome, JournalPage, JournalRestore,
};
use crate::ipc::protocol::AgentCredentialStatus;
use crate::mcp::approval_view::escaped;
use crate::mcp::approval_wire::{NoticeLine, PendingPlan};
use crate::mcp::notices::NoticeKind;
use crate::tui::agent_state::tests::access_status;
use crate::tui::agent_state::{self, AgentPendingPage};
use crate::tui::app::{App, DaemonStatus, Leaf};

/// Cursor-up, erase-line, an OSC 8 link, a right-to-left override, a
/// zero-width space and a tag character, in one string.
const HOSTILE: &str = "\u{1b}[1A\u{1b}[2K\u{1b}]8;;https://evil.example/\u{7}link\u{1b}]8;;\u{7}\
                       \u{202e}reversed\u{200b}\u{e0041}tail";
/// Text the TUI only sends back as `before`: no frame may show it.
const CURSOR_MARKER: &str = "CURSOR-MARKER";
const LAST_LINE: &str = "THE-LAST-LINE-OF-THE-PLAN";
const SIZES: [(u16, u16); 3] = [(120, 40), (80, 24), (80, 32)];

/// `offset` from now, as the daemon writes a time.
fn rfc3339_in(offset: time::Duration) -> String {
    (time::OffsetDateTime::now_utc() + offset)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

fn hostile_plan(id: &str, operations: usize) -> PendingPlan {
    let long = format!("{}{HOSTILE}{}", "w".repeat(140), "z".repeat(160));
    let mut lines = vec![
        format!("Plan {id} from agent {HOSTILE} (credential {HOSTILE})"),
        format!("{operations} operations."),
        "Operations:".to_owned(),
    ];
    lines.extend((1..=operations).map(|n| format!("  {n}. {HOSTILE} add rule ||a{n}.example^")));
    lines.push(long);
    lines.push(LAST_LINE.to_owned());
    PendingPlan {
        id: id.into(),
        plan_hash: format!("hash-{id}"),
        credential_name: format!("evil{HOSTILE}"),
        credential_id: format!("agent{HOSTILE}"),
        submitted: rfc3339_in(-time::Duration::minutes(90)),
        expires: rfc3339_in(time::Duration::minutes(22 * 60 + 30) + time::Duration::seconds(30)),
        lines,
        summary: format!("{HOSTILE} custom list spare: mount"),
        more: u32::try_from(operations).unwrap(),
    }
}

fn hostile_entry(credential_id: &str, operations: &[String]) -> JournalEntry {
    JournalEntry {
        actor: format!("mcp:{credential_id}"),
        request_id: "req1".into(),
        credential_id: Some(credential_id.to_owned()),
        tier: 2,
        approved_by: None,
        level: None,
        created_unix_seconds: u64::try_from(
            (time::OffsetDateTime::now_utc() - time::Duration::seconds(5 * 60 + 30))
                .unix_timestamp(),
        )
        .unwrap(),
        payload_hash: "0".repeat(64),
        operations: operations.to_vec(),
        complete: true,
        inverse_complete: true,
        outcome: JournalOutcome::Applied,
        audit_pending: false,
        restore: JournalRestore::Restorable,
    }
}

fn hostile_page() -> JournalPage {
    let ops = |n: usize| -> Vec<String> {
        (0..n)
            .map(|i| format!("{HOSTILE} list spare: op {i}"))
            .collect()
    };
    // Every entry is the selected agent's, the one with a hostile id: the
    // approvals show only its own.
    let agent = format!("agent{HOSTILE}");
    let mut refused = hostile_entry(&agent, &ops(2));
    refused.outcome = JournalOutcome::NotApplied {
        reason: HOSTILE.into(),
    };
    refused.restore = JournalRestore::NotRestorable {
        reason: HOSTILE.into(),
    };
    let mut cut = hostile_entry(&agent, &ops(4));
    cut.complete = false;
    let long = format!("{}{HOSTILE}{}", "w".repeat(140), "z".repeat(160));
    JournalPage {
        entries: vec![
            hostile_entry(&agent, &ops(3)),
            refused,
            cut,
            hostile_entry(&agent, &[long]),
        ],
        next_cursor: Some(JournalCursor {
            created_unix_seconds: 1,
            actor: format!("mcp:{CURSOR_MARKER}{HOSTILE}"),
            request_id: format!("{CURSOR_MARKER}-request"),
            payload_hash: format!("{CURSOR_MARKER}-hash"),
        }),
    }
}

fn credential(name: &str, id: &str) -> AgentCredentialStatus {
    AgentCredentialStatus {
        name: name.into(),
        id: id.into(),
        level: "ask-for-approval".into(),
        logs: false,
        expires: Some("2099-01-01".into()),
        expired: false,
        expires_in_days: None,
        last_used: Some(rfc3339_in(-time::Duration::hours(3))),
        peer: None,
        client_name: None,
        client_version: None,
    }
}

/// The approvals section, with the focus, of a primary that holds three
/// plans and recent notices, every text hostile: the agent that sent the
/// plans has a hostile name and id too.
fn hostile_app() -> App {
    let mut app = App::known_standalone_for_test();
    app.active_leaf = Leaf::Agents;
    app.agents.activity.focus = true;
    app.daemon_status = Some(DaemonStatus {
        agent_access: Some(crate::ipc::protocol::AgentAccessStatus {
            credentials: vec![
                credential(&format!("evil{HOSTILE}"), &format!("agent{HOSTILE}")),
                credential(&format!("builder{HOSTILE}"), "agentbuild02"),
                credential("helper", "agentagent01"),
            ],
            ..access_status()
        }),
        ..Default::default()
    });
    let notice = |seq, text: &str| NoticeLine {
        seq,
        at: rfc3339_in(time::Duration::ZERO),
        credential_name: format!("notice{HOSTILE}"),
        text: text.into(),
    };
    app.agent.page = Some(AgentPendingPage {
        plans: vec![
            hostile_plan("p1", 30),
            hostile_plan("p2", 1),
            hostile_plan("p3", 0),
        ],
        notices: vec![
            notice(1, NoticeKind::AutonomousApply.text()),
            notice(2, NoticeKind::LimitHit.text()),
        ],
    });
    app
}

/// What the terminal gets for one production frame, one string per row.
fn draw(app: &mut App, width: u16, height: u16) -> Vec<String> {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal
        .draw(|f| crate::tui::ui::draw_frame(f, app))
        .unwrap();
    let buffer = terminal.backend().buffer();
    (0..height)
        .map(|y| (0..width).map(|x| buffer[(x, y)].symbol()).collect())
        .collect()
}

fn capture(name: &str, rows: &[String]) {
    println!("=== capture {name} ===");
    for row in rows {
        println!("{}", row.trim_end());
    }
    println!("=== end ===");
}

fn on_screen(rows: &[String], text: &str) -> bool {
    rows.iter().any(|row| row.contains(text))
}

/// Nothing in `rows` acts on a terminal or reorders a row, and no text the
/// TUI never shows has reached it.
fn assert_scrubbed(what: &str, rows: &[String]) {
    capture(
        &format!("agent-activity-hostile-{}", what.replace(' ', "-")),
        rows,
    );
    for (y, row) in rows.iter().enumerate() {
        for bad in ['\u{1b}', '\u{7}', '\u{202e}'] {
            assert!(!row.contains(bad), "{what}: {bad:?} in row {y}: {row}");
        }
        assert!(
            !row.contains(CURSOR_MARKER),
            "{what}: the cursor shows in row {y}: {row}"
        );
    }
}

fn set(app: &mut App, activity: Activity) {
    app.agents.activity = Activity {
        focus: true,
        ..activity
    };
}

#[test]
fn a_hostile_plan_and_journal_render_scrubbed_at_both_sizes() {
    for (width, height) in SIZES {
        // Every hostile frame is clean, and shows the replacement mark.
        let check = |view: &str, rows: &[String]| {
            assert_scrubbed(&format!("{view} {width}x{height}"), rows);
            assert!(
                rows.iter().any(|row| row.contains('\u{fffd}')),
                "{view}: {rows:#?}"
            );
        };
        let mut app = hostile_app();

        // The notices reach the header through the same scrub.
        let header = agent_state::header_items(&app, time::OffsetDateTime::now_utc()).join(" · ");
        assert!(
            header.contains("3 agent plans wait for approval"),
            "{header}"
        );
        assert!(header.contains('\u{fffd}'), "{header}");
        assert!(!header.contains('\u{1b}') && !header.contains('\u{202e}'));

        // The list: three plans, each with its count.
        set(&mut app, Activity::default());
        let rows = draw(&mut app, width, height);
        check("list", &rows);
        assert!(
            on_screen(&rows, "3 agent plans wait for approval"),
            "{rows:#?}"
        );
        assert!(on_screen(&rows, "+30 more"), "{rows:#?}");
        assert!(on_screen(&rows, "plan p1, credential agent"), "{rows:#?}");

        // The dialog: its count line and, after End, its last row.
        let dialog = ApprovalDialog::new(hostile_plan("p1", 30));
        set(
            &mut app,
            Activity {
                dialog: Some(dialog),
                ..Activity::default()
            },
        );
        let rows = draw(&mut app, width, height);
        check("dialog", &rows);
        assert!(on_screen(&rows, "Lines 1-"), "{rows:#?}");
        assert!(on_screen(&rows, "Scroll to the end to answer"), "{rows:#?}");
        assert!(!on_screen(&rows, LAST_LINE), "{rows:#?}");
        let dialog = app.agents.activity.dialog.as_mut().unwrap();
        dialog.on_key(KeyCode::End);
        let rows = draw(&mut app, width, height);
        check("dialog end", &rows);
        assert!(on_screen(&rows, LAST_LINE), "{rows:#?}");
        assert!(on_screen(&rows, "Type yes to apply"), "{rows:#?}");
        let shown = app.agents.activity.dialog.as_ref().unwrap();
        assert!(shown.seen_end(), "{rows:#?}");

        // The reject question, on Cancel.
        set(
            &mut app,
            Activity {
                reject: Some(Reject {
                    plan: hostile_plan("p1", 30),
                    primary: false,
                }),
                ..Activity::default()
            },
        );
        let rows = draw(&mut app, width, height);
        check("reject", &rows);
        assert!(on_screen(&rows, "Reject plan p1 from agent"), "{rows:#?}");
        assert!(on_screen(&rows, " Cancel "), "{rows:#?}");
        assert!(on_screen(&rows, " Reject "), "{rows:#?}");

        // The journal: entries of hostile text, and a hostile cursor.
        let mut journal = Journal::default();
        journal.accept(None, hostile_page());
        assert!(journal.older().is_some());
        set(
            &mut app,
            Activity {
                part: Part::Journal,
                journal,
                ..Activity::default()
            },
        );
        let rows = draw(&mut app, width, height);
        check("journal", &rows);
        assert!(on_screen(&rows, "+2 more"), "{rows:#?}");
        assert!(on_screen(&rows, "not restorable: \u{fffd}"), "{rows:#?}");
        assert!(on_screen(&rows, "n older"), "{rows:#?}");
    }
}

/// The preview of a plan whose reason, profiles and recipients are hostile
/// and far wider than any row: scrubbed and cut, never a panic.
#[test]
fn a_hostile_plan_previews_scrubbed_and_cut_at_every_size() {
    let long = "n".repeat(300);
    let mut plan = hostile_plan("p1", 3);
    plan.lines.splice(
        2..2,
        [
            "Why it needs your approval:".to_owned(),
            format!("  {HOSTILE}: {long}"),
            format!("Affected profiles: {HOSTILE}, {long}"),
            format!("Recipients: device:{HOSTILE}, group:{long}, subnet:{HOSTILE}"),
        ],
    );
    for (width, height) in SIZES {
        let mut app = hostile_app();
        app.agent.page = Some(AgentPendingPage {
            plans: vec![plan.clone()],
            notices: Vec::new(),
        });
        set(&mut app, Activity::default());
        let rows = draw(&mut app, width, height);
        assert_scrubbed(&format!("preview {width}x{height}"), &rows);
        for text in ["4 changes: ", "Profiles ", "Needs you: "] {
            let row = rows.iter().find(|row| row.contains(text));
            let row = row.unwrap_or_else(|| panic!("{text}: {rows:#?}"));
            assert!(row.contains('\u{fffd}'), "{text}: {row}");
            assert!(row.contains('\u{2026}'), "{text} is cut: {row}");
        }
    }
}

#[test]
fn daemon_escaped_invisibles_render_as_escapes() {
    let mut plan = hostile_plan("p1", 0);
    // One piece to a line: the dialog's frame cuts a long line between its edges.
    plan.lines = ["\u{1b}[1A", "\u{200b}", "\u{e0041}", "\u{202e}"]
        .map(escaped)
        .into();
    for (width, height) in SIZES {
        let mut app = hostile_app();
        let dialog = ApprovalDialog::new(plan.clone());
        set(
            &mut app,
            Activity {
                dialog: Some(dialog),
                ..Activity::default()
            },
        );
        let rows = draw(&mut app, width, height);
        assert_scrubbed(&format!("escaped {width}x{height}"), &rows);
        for want in ["\\u{200b}", "\\u{e0041}", "\\u{202e}", "\\u{1b}"] {
            assert!(on_screen(&rows, want), "{want}: {rows:#?}");
        }
    }
}

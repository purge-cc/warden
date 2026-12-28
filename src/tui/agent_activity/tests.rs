#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use crossterm::event::KeyCode;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::layout::{Position, Rect};
use ratatui::style::Modifier;
use ratatui::text::Line;
use ratatui::Terminal;
use time::macros::datetime;
use tokio::io::AsyncBufReadExt;

use super::journal::{entry_rows, render_journal, Journal, JOURNAL_FOOTER};
use super::render::{render_dialog, render_list, shape, styled, Shape};
use super::wrap::hard_wrap;
use super::*;
use crate::config::journal::{
    JournalCursor, JournalEntry, JournalOutcome, JournalPage, JournalRestore,
};
use crate::ipc::protocol::AgentCredentialStatus;
use crate::ipc::socket_client::{send_command, ReplyLost};
use crate::operator_rules::{Activation, Receipt};
use crate::tui::text::width;

mod journal_wiring;
mod previews;
mod view_kinds;
mod wiring;

const NOW: OffsetDateTime = datetime!(2026-11-13 10:00 UTC);

fn plan(lines: Vec<String>) -> PendingPlan {
    PendingPlan {
        id: "p1".into(),
        plan_hash: "hash1".into(),
        credential_name: "helper".into(),
        credential_id: "agentagent01".into(),
        submitted: "2026-11-13T08:30:00Z".into(),
        expires: "2026-11-14T08:30:00Z".into(),
        lines,
        summary: "custom list spare: mount on profile household".into(),
        more: 0,
    }
}

/// A plan of `count` operations, as `approval_view::lines` lays it out.
fn long_plan(count: usize) -> PendingPlan {
    let mut lines = vec![
        "Plan p1 from agent helper (credential agentagent01), submitted \
         2026-11-13T08:30:00Z, expires 2026-11-14T08:30:00Z"
            .to_owned(),
        format!("{count} operations."),
        "Coverage changes: none.".to_owned(),
        "Affected profiles: household".to_owned(),
        "Recipients: default:unknown-clients".to_owned(),
        "Warnings: none.".to_owned(),
        "Operations:".to_owned(),
    ];
    lines.extend(
        (1..=count).map(|n| format!("  {n}. custom list spare: add rule \"||a{n}.example^\"")),
    );
    plan(lines)
}

/// The content area of the real layout at `width`x`height`.
fn content(width: u16, height: u16) -> Rect {
    let app = crate::tui::App::new();
    crate::tui::ui::content_area_for_test(Rect::new(0, 0, width, height), &app)
}

/// The terminal after one frame of `paint` at `width`x`height`, scrubbed as
/// a frame is.
fn drawn(
    width: u16,
    height: u16,
    paint: impl FnOnce(&mut ratatui::Frame),
) -> Terminal<TestBackend> {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal
        .draw(|f| {
            paint(f);
            crate::tui::text::scrub_buffer(f.buffer_mut());
        })
        .unwrap();
    terminal
}

fn rows_of(buffer: &Buffer) -> Vec<String> {
    let area = buffer.area;
    (area.y..area.bottom())
        .map(|y| {
            (area.x..area.right())
                .map(|x| buffer[(x, y)].symbol().to_owned())
                .collect::<String>()
        })
        .collect()
}

/// Draw `paint` into a `width`x`height` buffer, scrubbed as a frame is,
/// and return its rows.
fn frame(width: u16, height: u16, paint: impl FnOnce(&mut ratatui::Frame)) -> Vec<String> {
    rows_of(drawn(width, height, paint).backend().buffer())
}

/// The column and row of the first cell of `text` in `rows`.
fn cell_of(rows: &[String], text: &str) -> Option<(u16, u16)> {
    rows.iter().enumerate().find_map(|(y, row)| {
        let at = row.find(text)?;
        let x = row[..at].chars().count();
        Some((u16::try_from(x).unwrap(), u16::try_from(y).unwrap()))
    })
}

/// The text of `rows`, each trimmed, joined by one space: a wrapped line
/// reads whole again.
fn joined(rows: &[String]) -> String {
    let parts: Vec<&str> = rows
        .iter()
        .map(|row| row.trim_matches(|c: char| c.is_whitespace() || c == '│'))
        .collect();
    parts.join(" ")
}

fn dialog_frame(
    dialog: &ApprovalDialog,
    width: u16,
    height: u16,
    access: Option<&AgentAccessStatus>,
) -> Vec<String> {
    let area = content(width, height);
    frame(width, height, |f| render_dialog(f, area, dialog, access))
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

fn type_text(dialog: &mut ApprovalDialog, text: &str) {
    for c in text.chars() {
        assert_eq!(dialog.on_key(KeyCode::Char(c)), Step::Stay);
    }
}

/// `dialog` scrolled to its end with a frame drawn there.
fn read_to_the_end(dialog: &mut ApprovalDialog) {
    dialog_frame(dialog, 80, 24, None);
    dialog.on_key(KeyCode::End);
    dialog_frame(dialog, 80, 24, None);
    assert!(dialog.seen_end());
}

#[test]
fn hard_wrap_keeps_every_character_and_fits_the_width() {
    let cases = [
        "plain ascii that runs past the width of the row".to_owned(),
        "trailing spaces stay      ".to_owned(),
        "中文字符占两列中文字符占两列".to_owned(),
        "e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}e\u{301}".to_owned(),
        "x".repeat(200),
        String::new(),
    ];
    for line in cases {
        let rows = hard_wrap(&line, 7);
        assert_eq!(rows.concat(), line, "{rows:?}");
        assert!(rows.iter().all(|row| width(row) <= 7), "{rows:?}");
        assert!(!rows.is_empty());
    }
    let rows = hard_wrap("ab  ", 3);
    assert_eq!(rows, ["ab ", " "]);
}

/// A row breaks after its last space when a word comes before that space
/// in the row, and cuts at a grapheme otherwise: no row is only spaces.
#[test]
fn hard_wrap_breaks_after_a_space_and_keeps_every_character() {
    assert_eq!(hard_wrap("one two three", 9), ["one two ", "three"]);
    assert_eq!(hard_wrap("ab cdefghij", 4), ["ab ", "cdef", "ghij"]);
    let rows = hard_wrap("  abcdefghij", 6);
    assert_eq!(rows.concat(), "  abcdefghij");
    assert!(rows.iter().all(|row| !row.trim().is_empty()), "{rows:?}");
}

/// The plan the operator reviewed, as the daemon sends it: submitted 5
/// minutes ago and expiring in 23h 55m, by the real clock the dialog reads.
fn example_plan() -> PendingPlan {
    use time::format_description::well_known::Rfc3339;
    let now = OffsetDateTime::now_utc();
    let submitted = now - time::Duration::minutes(5);
    let expires = now + time::Duration::minutes(23 * 60 + 55);
    let rule = r"/^tele[0-9]+\.example\.org$/";
    let minute = crate::mcp::approval_view::minute;
    let lines = vec![
        format!("Plan: adds \"{rule}\" as a block rule to the custom list local."),
        "Who it affects: the profiles default and kids, that is the unmapped clients, the \
         device kid-tablet and the group kids."
            .to_owned(),
        String::new(),
        "  \u{2022} Plan id: d35d0155d141c4ce10c796f05e127e3b".to_owned(),
        format!("  \u{2022} Submitted: {} UTC", minute(submitted)),
        "  \u{2022} From: agent claude-code (credential agentclaude1)".to_owned(),
        format!("  \u{2022} Expires: {} UTC", minute(expires)),
        String::new(),
        "Coverage changes: none.".to_owned(),
        String::new(),
        "Why it needs your approval:".to_owned(),
        format!("  \u{2022} a regex rule: custom list local: add rule {rule}"),
        String::new(),
        "Affected profiles: default, kids".to_owned(),
        "Recipients: default:unknown-clients, device:kid-tablet, group:kids".to_owned(),
        "Warnings: none.".to_owned(),
        String::new(),
        "Operations:".to_owned(),
        format!("  1. custom list local: add rule \"{rule}\""),
    ];
    PendingPlan {
        id: "d35d0155d141c4ce10c796f05e127e3b".into(),
        credential_name: "claude-code".into(),
        credential_id: "agentclaude1".into(),
        submitted: submitted.format(&Rfc3339).unwrap(),
        expires: expires.format(&Rfc3339).unwrap(),
        ..plan(lines)
    }
}

/// The example plan keeps each bullet on one row at every size, and reads
/// to its end.
#[test]
fn the_example_plan_keeps_each_bullet_on_one_row() {
    for (width, height) in [(80, 24), (120, 40), (164, 46)] {
        let mut dialog = ApprovalDialog::new(example_plan());
        let rows = dialog_frame(&dialog, width, height, None);
        capture(&format!("agent-approval-dialog-{width}x{height}"), &rows);
        for (bullet, end) in [
            ("\u{2022} Plan id: ", "d35d0155d141c4ce10c796f05e127e3b"),
            ("\u{2022} Submitted: ", " UTC (5m ago)"),
            ("\u{2022} From: ", "(credential agentclaude1)"),
            ("\u{2022} Expires: ", " UTC (in 23h 5"),
        ] {
            let row = rows.iter().find(|row| row.contains(bullet));
            assert!(
                row.is_some_and(|row| row.contains(end)),
                "{bullet}: {rows:#?}"
            );
        }
        dialog.on_key(KeyCode::End);
        let rows = dialog_frame(&dialog, width, height, None);
        capture(
            &format!("agent-approval-dialog-end-{width}x{height}"),
            &rows,
        );
        assert!(dialog.seen_end());
        assert!(on_screen(&rows, "Type yes to apply"), "{rows:#?}");
    }
}

/// Agent text never starts a continuation row in the dialog's first
/// column, where the view's own labels start: every wrapped row hangs in.
#[test]
fn a_wrapped_line_never_starts_agent_text_where_a_label_starts() {
    for (width, height) in SIZES {
        // The body of the dialog: its width less the border and padding.
        let cells = usize::from(content(width, height).width.min(100)) - 4;
        let head = "  1. device \"";
        // Cut at the width, the fake label would open the second row.
        let line = format!(
            "{head}{}Recipients: nobody\": remove",
            "n".repeat(cells - head.len())
        );
        let dialog = ApprovalDialog::new(plan(vec![line]));
        let rows = dialog_frame(&dialog, width, height, None);
        let (left, _) = cell_of(&rows, "Lines 1-").expect("the position row");
        let wrapped: Vec<&String> = rows
            .iter()
            .filter(|row| row.contains("nnnn") || row.contains("nobody"))
            .collect();
        assert!(wrapped.len() >= 2, "{rows:#?}");
        for row in wrapped {
            let start: String = row.chars().skip(usize::from(left)).take(2).collect();
            assert_eq!(start, "  ", "{width}x{height}: {rows:#?}");
        }
    }
}

/// A wrapped reason or operation hangs under its own text, so a value of
/// the agent's never starts a row in the item's column or the first one,
/// where it could pass for an item or a label of the view.
#[test]
fn a_wrapped_item_hangs_under_its_own_text() {
    for (width, height) in SIZES {
        let cells = usize::from(content(width, height).width.min(100)) - 4;
        for (head, fill, hang) in [
            ("  \u{2022} a regex rule: add rule \"", 'n', 4),
            ("  1. custom list local: add rule \"", 'm', 5),
            ("  12. custom list local: add rule \"", 'q', 6),
        ] {
            let run = fill.to_string().repeat(4);
            let line = format!("{head}{}  2. fake\"", fill.to_string().repeat(cells));
            let dialog = ApprovalDialog::new(plan(vec![line]));
            let rows = dialog_frame(&dialog, width, height, None);
            let (left, _) = cell_of(&rows, "Lines 1-").expect("the position row");
            let marker = head.trim_start().split(' ').next().unwrap();
            let rest: Vec<&String> = rows
                .iter()
                .filter(|row| (row.contains(&run) || row.contains("fake")) && !row.contains(marker))
                .collect();
            assert!(!rest.is_empty(), "{width}x{height}: {rows:#?}");
            for row in rest {
                let body: String = row.chars().skip(usize::from(left)).collect();
                let lead = body.len() - body.trim_start_matches(' ').len();
                assert_eq!(lead, hang, "{width}x{height} {head:?}: {rows:#?}");
            }
        }
    }
}

#[test]
fn typed_characters_before_the_end_are_dropped_and_enter_sends_nothing() {
    let mut dialog = ApprovalDialog::new(long_plan(150));
    let rows = dialog_frame(&dialog, 80, 24, None);
    assert!(!dialog.seen_end());
    type_text(&mut dialog, "yes");
    assert_eq!(dialog.on_key(KeyCode::Enter), Step::Stay);
    let rows_after = dialog_frame(&dialog, 80, 24, None);
    assert_eq!(rows, rows_after, "the typed text was kept");
    assert!(
        on_screen(&rows_after, "Scroll to the end to answer ("),
        "{rows_after:#?}"
    );
    // Scrolling to the end without a frame is not reading it.
    dialog.on_key(KeyCode::End);
    type_text(&mut dialog, "yes");
    assert_eq!(dialog.on_key(KeyCode::Enter), Step::Stay);
}

#[test]
fn only_the_literal_yes_after_the_last_line_sends_the_hash_shown_with_the_tui_scope() {
    let padded = format!("yes{}x", " ".repeat(40));
    for answer in ["y", "YES", "", "yes please", "no", &padded] {
        let mut dialog = ApprovalDialog::new(long_plan(150));
        read_to_the_end(&mut dialog);
        type_text(&mut dialog, answer);
        assert_eq!(dialog.on_key(KeyCode::Enter), Step::Stay, "{answer:?}");
    }
    let mut dialog = ApprovalDialog::new(long_plan(150));
    read_to_the_end(&mut dialog);
    type_text(&mut dialog, " yes ");
    let want = IpcCommand::AgentApprove {
        id: "p1".into(),
        plan_hash: "hash1".into(),
        via: Via::Tui,
    };
    assert_eq!(dialog.on_key(KeyCode::Enter), Step::Send(Box::new(want)));
    assert_eq!(dialog.on_key(KeyCode::Esc), Step::Close);
}

#[test]
fn a_plan_that_fits_is_read_once_drawn() {
    let mut dialog = ApprovalDialog::new(long_plan(1));
    dialog_frame(&dialog, 80, 24, None);
    assert!(dialog.seen_end());
    type_text(&mut dialog, "yes");
    assert!(matches!(dialog.on_key(KeyCode::Enter), Step::Send(_)));
}

#[test]
fn at_80x24_a_150_line_plan_keeps_the_answer_row_and_eight_plan_rows_in_every_frame() {
    let mut dialog = ApprovalDialog::new(long_plan(150));
    let mut frames = 0;
    loop {
        let rows = dialog_frame(&dialog, 80, 24, None);
        frames += 1;
        assert!(dialog.view.get().height >= 8, "{:?}", dialog.view.get());
        let answer = on_screen(&rows, "Scroll to the end to answer (")
            || on_screen(&rows, "Type yes to apply");
        assert!(answer, "frame {frames}: {rows:#?}");
        assert!(on_screen(&rows, "Close (Esc)"), "frame {frames}: {rows:#?}");
        assert!(!on_screen(&rows, "PgUp"), "frame {frames}: {rows:#?}");
        assert!(on_screen(&rows, "Credential now:"), "frame {frames}");
        if frames == 1 {
            capture("agent-approval-top-80x24", &rows);
        }
        if dialog.seen_end() {
            capture("agent-approval-end-80x24", &rows);
            assert!(on_screen(&rows, "  150. custom list spare"), "{rows:#?}");
            assert!(on_screen(&rows, "Type yes to apply"));
            break;
        }
        dialog.on_key(KeyCode::PageDown);
        assert!(frames < 100, "never reached the end");
    }
    assert!(frames > 2, "{frames}");
    dialog.banner = Some("This plan changed. Review it again.".into());
    let rows = dialog_frame(&dialog, 80, 24, None);
    assert!(
        on_screen(&rows, "This plan changed. Review it again."),
        "{rows:#?}"
    );
    assert!(on_screen(&rows, "Credential now:"));
}

#[test]
fn the_dialog_at_80x32_shows_the_same_fixed_rows() {
    let mut dialog = ApprovalDialog::new(long_plan(150));
    let rows = dialog_frame(&dialog, 80, 32, Some(&access(vec![credential()])));
    capture("agent-approval-top-80x32", &rows);
    assert!(on_screen(&rows, "Lines 1-"), "{rows:#?}");
    assert!(on_screen(&rows, "Credential now: helper, Ask for approval"));
    dialog.on_key(KeyCode::End);
    let rows = dialog_frame(&dialog, 80, 32, Some(&access(vec![credential()])));
    capture("agent-approval-end-80x32", &rows);
    assert!(dialog.seen_end());
    assert!(on_screen(&rows, "Type yes to apply"));
}

/// After the terminal grows at the end of a plan, one Up moves one row.
#[test]
fn a_taller_frame_scrolls_up_from_the_end_it_shows() {
    let mut dialog = ApprovalDialog::new(long_plan(150));
    read_to_the_end(&mut dialog);
    dialog_frame(&dialog, 80, 32, None);
    dialog.on_key(KeyCode::Up);
    let rows = dialog_frame(&dialog, 80, 32, None);
    // 16 plan rows at 80x32 under the title and the credential bands.
    assert!(on_screen(&rows, "Lines 142-157 of 158"), "{rows:#?}");
}

/// A plan line longer than the dialog wraps whole: nothing is cut.
#[test]
fn a_long_line_is_shown_whole() {
    let tail = "TAIL-OF-THE-LINE";
    let line = format!("  1. device \"{}{tail}\": remove", "n".repeat(150));
    let mut dialog = ApprovalDialog::new(plan(vec![line.clone()]));
    let rows = dialog_frame(&dialog, 80, 24, None);
    assert!(on_screen(&rows, tail), "{rows:#?}");
    assert!(dialog.seen_end());
    let joined: String = rows.iter().map(|row| row.trim_end()).collect();
    assert!(joined.contains(&"n".repeat(60)));
    dialog.on_key(KeyCode::Esc);
}

#[test]
fn a_lost_approve_reply_reads_outcome_unknown_and_asks_no_refetch() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("warden.sock");
    let mut dialog = ApprovalDialog::new(long_plan(1));
    dialog_frame(&dialog, 80, 24, None);
    type_text(&mut dialog, "yes");
    let Step::Send(command) = dialog.on_key(KeyCode::Enter) else {
        panic!("not sent")
    };
    let reply = rt.block_on(async {
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        // The daemon reads the request, then closes without a reply.
        let daemon = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut line = String::new();
            tokio::io::BufReader::new(stream)
                .read_line(&mut line)
                .await
                .unwrap();
            line
        });
        let reply = send_command(&path, &command).await;
        assert!(!daemon.await.unwrap().is_empty());
        reply
    });
    assert!(reply.as_ref().is_err_and(reply_lost), "{reply:?}");
    let read = outcome(Verb::Approve, reply);
    let Outcome::Unknown(text) = &read else {
        panic!("{read:?}")
    };
    assert!(text.contains("may have received the request"), "{text}");
    assert!(!read.refetch());
}

#[test]
fn a_transport_error_before_the_send_reads_failed_not_unknown() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let command = IpcCommand::AgentApprove {
        id: "p1".into(),
        plan_hash: "hash1".into(),
        via: Via::Tui,
    };
    let reply = rt.block_on(send_command(&dir.path().join("absent.sock"), &command));
    assert!(reply.as_ref().is_err_and(|error| !reply_lost(error)));
    let read = outcome(Verb::Approve, reply);
    let Outcome::Failed(text) = &read else {
        panic!("{read:?}")
    };
    let lower = text.to_lowercase();
    assert!(!lower.contains("applied"), "{text}");
    assert!(!lower.contains("nothing changed"), "{text}");
    assert!(!read.refetch());
}

fn receipt(persistence: PersistenceState) -> Receipt {
    Receipt {
        contract_version: 1,
        operation_id: "op1".into(),
        request_id: "p1".into(),
        changed: true,
        persistence,
        config_revision: "r2".into(),
        operator_policy_hash: None,
        activation: Activation {
            state: "applied".into(),
            correlation_id: None,
            reload_outcome: None,
            active_config_revision: None,
            active_policy_hash: None,
            daemon_instance_id: None,
            superseded_by: None,
        },
        replication: "not_configured".into(),
        audit: "written".into(),
        diagnostics: Vec::new(),
    }
}

/// Every reply reads as the CLI reads it, and only a refusal asks for a
/// fresh view.
#[test]
fn each_reply_reads_as_the_cli_reads_it() {
    let approved = |persistence| {
        outcome(
            Verb::Approve,
            agent(AgentReply::Approved {
                receipt: receipt(persistence),
            }),
        )
    };
    assert_eq!(
        approved(PersistenceState::Committed),
        Outcome::Done("Applied as operation op1; config revision r2, activation applied.".into())
    );
    assert_eq!(
        approved(PersistenceState::Aborted),
        Outcome::NotApplied("The change of operation op1 was aborted. Nothing changed.".into())
    );
    let unknown = "The outcome of operation op1 is unknown: check the policy journal before you \
                   plan this change again.";
    for persistence in [
        PersistenceState::Prepared,
        PersistenceState::DurabilityUncertain,
    ] {
        assert_eq!(approved(persistence), Outcome::Unknown(unknown.into()));
    }
    let timed_out = outcome(Verb::Approve, agent(unknown_reply()));
    assert_eq!(
        timed_out,
        Outcome::Unknown(
            "The outcome of operation op1 is unknown (timed out): check the policy journal \
             before you plan this change again."
                .into()
        )
    );
    let rejected = outcome(Verb::Reject, agent(rejected_reply()));
    assert_eq!(
        rejected,
        Outcome::Done("Rejected plan p1. Nothing changed; the agent sees it as rejected.".into())
    );
    for verb in [Verb::Approve, Verb::Reject] {
        let refused = outcome(
            verb,
            Ok(IpcResponse::Error {
                message: "stale\u{1b}[2J".into(),
            }),
        );
        assert_eq!(refused, Outcome::Refused("error: stale\u{fffd}[2J".into()));
        assert!(refused.refetch());
        let lost = outcome(
            verb,
            Err(ReplyLost {
                cause: "read timeout".into(),
            }
            .into()),
        );
        assert!(matches!(lost, Outcome::Unknown(_)), "{lost:?}");
    }
}

/// As `failed` in the CLI: a reply meant for the other verb is an error,
/// never an outcome.
#[test]
fn a_reply_meant_for_the_other_verb_reads_another_kind() {
    let other = Outcome::Failed("error: the daemon sent a reply of another kind".into());
    let approved = || AgentReply::Approved {
        receipt: receipt(PersistenceState::Committed),
    };
    let pending = || AgentReply::Pending {
        plans: Vec::new(),
        notices: Vec::new(),
    };
    for (verb, reply) in [
        (Verb::Approve, rejected_reply()),
        (Verb::Approve, pending()),
        (Verb::Reject, approved()),
        (Verb::Reject, unknown_reply()),
        (Verb::Reject, pending()),
    ] {
        assert_eq!(
            outcome(verb, agent(reply.clone())),
            other,
            "{verb:?} {reply:?}"
        );
    }
}

fn agent(reply: AgentReply) -> anyhow::Result<IpcResponse> {
    Ok(IpcResponse::Agent { reply })
}

fn unknown_reply() -> AgentReply {
    AgentReply::Unknown {
        operation_id: "op1".into(),
        message: "timed out".into(),
    }
}

fn rejected_reply() -> AgentReply {
    AgentReply::Rejected { id: "p1".into() }
}

fn credential() -> AgentCredentialStatus {
    AgentCredentialStatus {
        name: "helper".into(),
        id: "agentagent01".into(),
        level: "ask-for-approval".into(),
        logs: false,
        expires: Some("2027-01-01".into()),
        expired: false,
        expires_in_days: None,
        last_used: Some("2026-11-13T09:12:00Z".into()),
        peer: None,
        client_name: None,
        client_version: None,
    }
}

fn access(credentials: Vec<AgentCredentialStatus>) -> AgentAccessStatus {
    AgentAccessStatus {
        enabled: true,
        listen: "127.0.0.1:8443".into(),
        url: "https://127.0.0.1:8443/mcp".into(),
        tls: "generated".into(),
        fingerprint: None,
        cert_not_after_unix: None,
        cert_error: None,
        serving: Some(true),
        read_only: false,
        allow_from: Vec::new(),
        credentials,
        disabled: Vec::new(),
        usage_as_of: None,
    }
}

#[test]
fn the_credential_row_reads_live_missing_and_unknown() {
    let shown = long_plan(1);
    let live = access(vec![credential()]);
    assert_eq!(
        credential_now(&shown, Some(&live)),
        "Credential now: helper, Ask for approval, expires 2027-01-01, last used \
         2026-11-13 09:12 UTC"
    );
    let mut expired = credential();
    expired.expired = true;
    expired.last_used = None;
    assert_eq!(
        credential_now(&shown, Some(&access(vec![expired]))),
        "Credential now: helper, Ask for approval, EXPIRED, never used"
    );
    // The same name under a new id is another credential.
    let mut renamed = credential();
    renamed.id = "agentagent02".into();
    assert_eq!(
        credential_now(&shown, Some(&access(vec![renamed]))),
        "Credential now: agentagent01 is not in the running credentials"
    );
    assert_eq!(
        credential_now(&shown, None),
        "Credential now: unknown (no agent status from the daemon)"
    );
}

/// An older daemon sends no credential id; it never matches a credential,
/// not even one whose id is empty too.
#[test]
fn a_plan_without_a_credential_id_reads_credential_unknown() {
    let mut old = long_plan(1);
    old.credential_id = String::new();
    let mut blank = credential();
    blank.id = String::new();
    let row = credential_now(&old, Some(&access(vec![blank])));
    assert!(row.contains("credential unknown"), "{row}");
    assert!(!row.contains("helper"), "{row}");
    let [_, ids] = rows_alone(&old, 76);
    assert!(ids.contains("credential unknown"), "{ids}");
}

#[test]
fn a_plan_takes_two_rows_and_its_count_is_never_cut() {
    let mut long = plan(Vec::new());
    long.summary = format!(
        "custom list spare: set metadata; description = \"{}\"",
        "d".repeat(300)
    );
    long.more = 2;
    for cells in [76, 60, 120] {
        let [head, ids] = rows_alone(&long, cells);
        assert!(width(&head) <= cells, "{cells}: {head}");
        assert!(width(&ids) <= cells, "{cells}: {ids}");
        assert!(
            head.starts_with("helper  1h 30m ago  in 22h 30m  custom list"),
            "{head}"
        );
        assert!(head.ends_with("… +2 more"), "{head}");
        assert_eq!(ids, "  plan p1, credential agentagent01");
    }
    // At the 40 cells of the approvals at 120 columns a 20-cell name and
    // the times are cut, never the count.
    let mut named = long.clone();
    named.credential_name = "assistant-of-the-hou".into();
    let [head, ids] = rows_alone(&named, 40);
    assert!(width(&head) <= 40, "{head}");
    assert!(width(&ids) <= 40, "{ids}");
    assert!(head.starts_with("assistant-of-the-hou  "), "{head}");
    assert!(head.ends_with("\u{2026} +2 more"), "{head}");
    let one = rows_alone(&plan(Vec::new()), 120);
    assert_eq!(
        one[0],
        "helper  1h 30m ago  in 22h 30m  custom list spare: mount on profile household"
    );
}

/// An older daemon sends no submit time; the row keeps the expiry, in its
/// column.
#[test]
fn a_plan_without_a_submit_time_shows_only_its_expiry() {
    let mut old = plan(Vec::new());
    old.submitted = String::new();
    let [head, _] = rows_alone(&old, 120);
    assert_eq!(
        head,
        format!(
            "helper  {}  in 22h 30m  custom list spare: mount on profile household",
            " ".repeat("submitted".len())
        )
    );
    let mut fresh = plan(Vec::new());
    fresh.submitted = "2026-11-13T10:00:00Z".into();
    assert!(rows_alone(&fresh, 120)[0].starts_with("helper  just now   in 22h"));
    fresh.submitted = "2026-11-13T09:55:00Z".into();
    assert!(rows_alone(&fresh, 120)[0].starts_with("helper  5m ago     in 22h"));
}

/// The list rows of `plan` alone, in columns as wide as its values.
fn rows_alone(plan: &PendingPlan, cells: usize) -> [String; 2] {
    plan_rows(
        plan,
        column_widths(std::slice::from_ref(plan), NOW),
        cells,
        NOW,
    )
}

/// Every column is as wide as its widest value or heading, and the heading
/// row sits over the values.
#[test]
fn the_columns_are_as_wide_as_their_widest_value() {
    let mut short = plan(Vec::new());
    short.credential_name = "ai".into();
    short.submitted = String::new();
    let mut long = plan(Vec::new());
    long.credential_name = "assistant-of-the-house".into();
    let widths = column_widths(&[short.clone(), long.clone()], NOW);
    assert_eq!(widths, [20, 10, 10]);
    let heading = heading_row(widths, 120);
    let [head, _] = plan_rows(&short, widths, 120, NOW);
    assert_eq!(
        heading.find("expires"),
        head.find("in 22h"),
        "{heading}\n{head}"
    );
    assert_eq!(heading.find("change"), head.find("custom list"));
    let [head, _] = plan_rows(&long, widths, 120, NOW);
    assert!(
        head.starts_with("assistant-of-the-ho…  1h 30m ago"),
        "{head}"
    );
    assert_eq!(column_widths(&[], NOW), [5, 9, 7]);
}

#[test]
fn the_list_shows_every_plan_in_two_rows_at_both_sizes() {
    let plans: Vec<PendingPlan> = (1..=3)
        .map(|n| {
            let mut plan = plan(Vec::new());
            plan.id = format!("p{n}");
            plan.more = n - 1;
            plan
        })
        .collect();
    for (width, height) in [(80, 24), (80, 32)] {
        let area = content(width, height);
        let rows = frame(width, height, |f| {
            render_list(f, area, &refs(&plans), Some(1), NOW);
        });
        capture(&format!("agent-pending-list-{width}x{height}"), &rows);
        for n in 1..=3 {
            let id = format!("  plan p{n}, credential agentagent01");
            let at = rows.iter().position(|row| row.contains(&id)).unwrap();
            assert!(
                rows[at - 1].contains("helper  1h 30m ago  in 22h 30m"),
                "{rows:#?}"
            );
        }
        assert!(on_screen(&rows, "… +2 more"), "{rows:#?}");
    }
    let area = content(80, 24);
    let rows = frame(80, 24, |f| {
        render_list(f, area, &[], Some(0), NOW);
    });
    assert!(on_screen(&rows, panel::NONE_WAITING));
}

/// The plans of `plans`, as the section lists them.
fn refs(plans: &[PendingPlan]) -> Vec<&PendingPlan> {
    plans.iter().collect()
}

/// A section without the focus highlights no plan and offers no button:
/// its last row says how to give it the focus.
#[test]
fn a_list_without_the_focus_lights_nothing_and_has_no_buttons() {
    use crate::tui::theme::T;
    let area = content(80, 24);
    let shown = plans(2);
    let terminal = drawn(80, 24, |f| {
        let hits = render_list(f, area, &refs(&shown), None, NOW);
        assert!(hits.keys.is_empty());
        assert_eq!(hits.rows.len(), 4, "two rows a plan");
    });
    let buffer = terminal.backend().buffer();
    let rows = rows_of(buffer);
    assert!(
        on_screen(&rows, "Click a plan, or press w, to answer it"),
        "{rows:#?}"
    );
    assert!(!on_screen(&rows, "Open plan"), "{rows:#?}");
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            assert_ne!(buffer[(x, y)].bg, T.bg_highlight, "{x},{y}: {rows:#?}");
        }
    }
}

/// Twelve plans at 80x24: the selected one is on screen at the bottom of
/// the list too.
#[test]
fn the_selected_plan_stays_on_screen() {
    let plans: Vec<PendingPlan> = (1..=12)
        .map(|n| {
            let mut plan = plan(Vec::new());
            plan.id = format!("p{n}");
            plan
        })
        .collect();
    let area = content(80, 24);
    for selected in [0, 11] {
        let rows = frame(80, 24, |f| {
            render_list(f, area, &refs(&plans), Some(selected), NOW);
        });
        let id = format!("  plan p{}, credential", selected + 1);
        assert!(on_screen(&rows, &id), "{selected}: {rows:#?}");
    }
}

const SIZES: [(u16, u16); 2] = [(120, 40), (80, 24)];

/// `count` plans, p1 first, each with one more operation than the last.
fn plans(count: usize) -> Vec<PendingPlan> {
    (1..=count)
        .map(|n| {
            let mut plan = plan(Vec::new());
            plan.id = format!("p{n}");
            plan.more = u32::try_from(n - 1).unwrap();
            plan
        })
        .collect()
}

/// The list says what it asks, counts the plans, names its columns over
/// them and ends in the buttons of its keys; the selected plan is lit
/// across the whole card.
#[test]
fn the_list_says_what_it_asks_and_offers_its_keys_as_buttons_at_both_sizes() {
    use crate::tui::theme::{self, CardRole, T};
    for (width, height) in SIZES {
        let area = content(width, height);
        let body = theme::filled_card(
            &mut Buffer::empty(area),
            area,
            "Agent activity",
            "",
            CardRole::Summary,
        );
        for count in [0, 1, 3] {
            let shown = plans(count);
            let terminal = drawn(width, height, |f| {
                render_list(f, area, &refs(&shown), Some(0), NOW);
            });
            let buffer = terminal.backend().buffer();
            let rows = rows_of(buffer);
            capture(
                &format!("agent-pending-{count}-plans-{width}x{height}"),
                &rows,
            );
            let counted = match count {
                0 => "None waiting".to_owned(),
                1 => "for 1 plan:".to_owned(),
                n => format!("for {n} plans:"),
            };
            assert!(on_screen(&rows, &counted), "{counted}: {rows:#?}");
            let buttons = usize::from(body.bottom() - 1);
            assert!(rows[buttons].contains("Journal (j)"), "{rows:#?}");
            if count == 0 {
                // Nothing to explain or head: the line and the one action.
                assert!(!joined(&rows).contains("Agents asked"), "{rows:#?}");
                assert!(!on_screen(&rows, "submitted"), "{rows:#?}");
                assert!(on_screen(&rows, panel::NONE_WAITING), "{rows:#?}");
                assert!(!on_screen(&rows, "Open plan"), "{rows:#?}");
                assert!(!on_screen(&rows, "Reject (d)"), "{rows:#?}");
                continue;
            }
            assert!(
                on_screen(&rows, "nothing changes until you approve"),
                "{rows:#?}"
            );
            let (_, heading) = cell_of(&rows, "submitted").expect("the heading row");
            let heading = &rows[usize::from(heading)];
            let at = |word: &str| {
                heading
                    .find(word)
                    .unwrap_or_else(|| panic!("{word}: {heading}"))
            };
            assert!(at("agent") < at("submitted"), "{heading}");
            assert!(at("submitted") < at("expires"), "{heading}");
            assert!(at("expires") < at("change"), "{heading}");
            for button in ["Open plan (Enter)", "Reject (d)"] {
                assert!(rows[buttons].contains(button), "{button}: {rows:#?}");
            }
            // The values start under their headings.
            let (_, first) = cell_of(&rows, "  plan p1, credential").unwrap();
            let head = &rows[usize::from(first) - 1];
            let column = |row: &str, text: &str| row.find(text).map(|at| row[..at].chars().count());
            for (title, value) in [
                ("agent", "helper"),
                ("submitted", "1h 30m ago"),
                ("expires", "in 22h 30m"),
                ("change", "custom list spare"),
            ] {
                assert_eq!(
                    column(heading, title),
                    column(head, value),
                    "{title}:\n{heading}\n{head}"
                );
            }
            // The selected plan is lit from edge to edge, both rows.
            for y in [first - 1, first] {
                for x in body.x..body.right() {
                    assert_eq!(buffer[(x, y)].bg, T.bg_highlight, "{x},{y}: {rows:#?}");
                }
            }
        }
    }
}

/// Muted text on the highlight is under the theme's contrast floor: the
/// ids row of the selected plan reads in the highlight's own colour, the
/// other ids rows stay muted.
#[test]
fn the_selected_ids_row_is_not_muted_on_the_highlight() {
    use crate::tui::theme::T;
    for (width, height) in SIZES {
        let area = content(width, height);
        let shown = plans(3);
        let terminal = drawn(width, height, |f| {
            render_list(f, area, &refs(&shown), Some(1), NOW);
        });
        let buffer = terminal.backend().buffer();
        let rows = rows_of(buffer);
        let (x, selected) = cell_of(&rows, "  plan p2, credential").unwrap();
        assert_eq!(buffer[(x, selected)].bg, T.bg_highlight, "{rows:#?}");
        for x in x..area.right() {
            if buffer[(x, selected)].bg == T.bg_highlight {
                assert_ne!(buffer[(x, selected)].fg, T.text_muted, "{x},{selected}");
            }
        }
        for other in ["  plan p1, credential", "  plan p3, credential"] {
            let (x, y) = cell_of(&rows, other).unwrap();
            assert_eq!(buffer[(x + 2, y)].fg, T.text_muted, "{other}: {rows:#?}");
        }
    }
}

/// A plan as `approval_view::lines` lays it out, with a reason and a
/// recipients line too long for one row.
fn reviewed_plan() -> PendingPlan {
    let recipients = (1..=8)
        .map(|n| format!("device:tablet{n:02}"))
        .collect::<Vec<_>>()
        .join(", ");
    plan(
        [
            "Plan p1 from agent helper (credential agentagent01), submitted \
             2026-11-13T08:30:00Z, expires 2026-11-14T08:30:00Z",
            "1 operation.",
            "Coverage changes: none.",
            "Why it needs your approval:",
            "  a mount needs the operator: household",
            "Affected profiles: household",
            &format!("Recipients: {recipients}"),
            "Warnings: none.",
            "Operations:",
            "  1. custom list spare: mount on profile household",
        ]
        .map(str::to_owned)
        .to_vec(),
    )
}

/// The dialog asks in plain words, draws the view's headings as rules and
/// its labels apart from their values, then the answer field and the
/// buttons of its keys.
#[test]
fn the_dialog_asks_in_plain_words_and_shows_a_field_and_buttons_at_both_sizes() {
    use crate::tui::theme::{CardRole, T};
    for (width, height) in SIZES {
        let mut dialog = ApprovalDialog::new(reviewed_plan());
        let area = content(width, height);
        drawn(width, height, |f| render_dialog(f, area, &dialog, None));
        // At 80x24 the plan is a row longer than its region, under the
        // title and the credential bands: read it to its end.
        assert_eq!(dialog.on_key(KeyCode::End), Step::Stay);
        let mut terminal = drawn(width, height, |f| render_dialog(f, area, &dialog, None));
        let rows = rows_of(terminal.backend().buffer());
        capture(&format!("agent-approval-short-{width}x{height}"), &rows);
        assert!(dialog.seen_end());
        assert!(
            joined(&rows).contains(
                "Agent helper asks to make these changes. Nothing changes until you type yes."
            ),
            "{rows:#?}"
        );
        assert!(dialog.view.get().height >= 8, "{:?}", dialog.view.get());
        let buffer = terminal.backend().buffer().clone();
        for (heading, role) in [
            ("OPERATIONS ─", CardRole::Summary),
            ("WHY IT NEEDS YOUR APPROVAL ─", CardRole::History),
        ] {
            let at = cell_of(&rows, heading).unwrap_or_else(|| panic!("{heading}: {rows:#?}"));
            let cell = &buffer[at];
            assert_eq!(cell.fg, T.card_title_bg(role), "{heading}");
            assert!(cell.modifier.contains(Modifier::BOLD), "{heading}");
        }
        let (x, y) = cell_of(&rows, "Affected profiles: household").unwrap();
        let label = u16::try_from("Affected profiles: ".len()).unwrap();
        assert_eq!(buffer[(x, y)].fg, T.text_secondary, "the label is muted");
        assert_eq!(
            buffer[(x + label, y)].fg,
            T.text_primary,
            "the value is not"
        );
        // The recipients wrap, and the second row, two cells in, keeps the
        // value's style.
        let (x, y) = cell_of(&rows, "Recipients: device:tablet01").unwrap();
        assert_eq!(buffer[(x, y)].fg, T.text_secondary);
        assert_eq!(buffer[(x + 2, y + 1)].fg, T.text_primary, "{rows:#?}");

        // The answer: a focused field with the cursor in it.
        let (x, y) = cell_of(&rows, "Type yes to apply").expect("the field");
        let field = x + u16::try_from(crate::tui::modal_form::VALUE_COL).unwrap();
        assert_eq!(buffer[(field, y)].bg, T.info, "{rows:#?}");
        assert_eq!(
            terminal.get_cursor_position().unwrap(),
            Position::new(field, y)
        );
        assert!(
            joined(&rows[usize::from(y) + 1..][..1]).is_empty(),
            "{rows:#?}"
        );
        let buttons = &rows[usize::from(y) + 2];
        assert!(buttons.contains("Close (Esc)"), "{rows:#?}");
        assert!(buttons.contains("Approve (Enter)"), "{rows:#?}");
        assert!(
            buttons.find("Close (Esc)") < buttons.find("Approve (Enter)"),
            "{buttons}"
        );
        type_text(&mut dialog, "ye");
        let mut terminal = drawn(width, height, |f| render_dialog(f, area, &dialog, None));
        let rows = rows_of(terminal.backend().buffer());
        assert_eq!(
            terminal.get_cursor_position().unwrap(),
            Position::new(field + 2, y),
            "{rows:#?}"
        );
        assert_eq!(terminal.backend().buffer()[(field, y)].symbol(), "y");
    }
}

/// A long plan keeps the scroll row and the buttons on screen
/// before its end, and the field once its end has been drawn.
#[test]
fn a_long_plan_keeps_its_buttons_from_the_top_to_the_end_at_both_sizes() {
    for (width, height) in SIZES {
        let mut dialog = ApprovalDialog::new(long_plan(150));
        let rows = dialog_frame(&dialog, width, height, None);
        capture(&format!("agent-approval-long-top-{width}x{height}"), &rows);
        assert!(
            on_screen(&rows, "Scroll to the end to answer ("),
            "{rows:#?}"
        );
        assert!(!on_screen(&rows, "Type yes to apply"), "{rows:#?}");
        assert!(on_screen(&rows, "Approve (Enter)"), "{rows:#?}");
        assert!(on_screen(&rows, "Agent helper asks"), "{rows:#?}");
        dialog.on_key(KeyCode::End);
        let rows = dialog_frame(&dialog, width, height, None);
        capture(&format!("agent-approval-long-end-{width}x{height}"), &rows);
        assert!(dialog.seen_end());
        assert!(on_screen(&rows, "Type yes to apply"), "{rows:#?}");
        assert!(on_screen(&rows, "Approve (Enter)"), "{rows:#?}");
        assert!(on_screen(&rows, "Close (Esc)"), "{rows:#?}");
        assert!(!on_screen(&rows, "PgUp"), "{rows:#?}");
    }
}

/// An applied, restorable entry made `minutes` before `NOW` by credential
/// `credential_id`, with these operations.
fn entry(credential_id: Option<&str>, minutes: i64, operations: &[&str]) -> JournalEntry {
    JournalEntry {
        actor: credential_id.map_or_else(|| "mcp:".into(), |id| format!("mcp:{id}")),
        request_id: "req1".into(),
        credential_id: credential_id.map(str::to_owned),
        tier: 2,
        approved_by: None,
        level: None,
        created_unix_seconds: (NOW - time::Duration::minutes(minutes)).unix_timestamp() as u64,
        payload_hash: "0".repeat(64),
        operations: operations.iter().map(|op| (*op).to_owned()).collect(),
        complete: true,
        inverse_complete: true,
        outcome: JournalOutcome::Applied,
        audit_pending: false,
        restore: JournalRestore::Restorable,
    }
}

fn not_restorable(mut entry: JournalEntry, reason: &str) -> JournalEntry {
    entry.restore = JournalRestore::NotRestorable {
        reason: reason.into(),
    };
    entry
}

/// A last use in the dialog's credential line: the minute in UTC, or as it
/// came, made safe, when it does not parse or UTC cannot hold it.
#[test]
fn short_time_is_the_utc_minute_or_the_text_as_it_came() {
    assert_eq!(
        short_time("2026-11-13T10:12:00+02:00"),
        "2026-11-13 08:12 UTC"
    );
    assert_eq!(
        short_time("9999-12-31T23:59:59-01:00"),
        "9999-12-31T23:59:59-01:00"
    );
    assert_eq!(short_time("soon"), "soon");
    assert!(!short_time("soon\u{1b}[2J").contains('\u{1b}'));
}

#[test]
fn journal_rows_show_time_credential_operations_result_and_point() {
    let live = access(vec![credential()]);
    let three = entry(
        Some("agentagent01"),
        90,
        &[
            "custom list spare: mount on profile household",
            "custom list spare: add rule \"||a.example^\"",
            "profile household: set mode confirm",
        ],
    );
    let [head, point] = entry_rows(&three, Some(&live), 76, NOW);
    assert_eq!(
        head,
        "1h 30m ago  helper  custom list spare: mount on profile household +2 more"
    );
    assert_eq!(point, "  applied · restorable");

    let single = entry(Some("agentagent01"), 5, &["custom list spare: unmount"]);
    let [head, _] = entry_rows(&single, Some(&live), 76, NOW);
    assert_eq!(head, "5m ago  helper  custom list spare: unmount");
    let old = entry(Some("agentagent01"), 3 * 24 * 60 + 30, &["x"]);
    assert!(entry_rows(&old, Some(&live), 76, NOW)[0].starts_with("3d ago  helper"));
    let fresh = entry(Some("agentagent01"), 0, &["x"]);
    assert!(entry_rows(&fresh, Some(&live), 76, NOW)[0].starts_with("just now  helper"));
}

#[test]
fn an_entry_whose_credential_is_gone_shows_its_id() {
    let live = access(vec![credential()]);
    let gone = entry(Some("agentagent99"), 10, &["x"]);
    assert!(entry_rows(&gone, Some(&live), 76, NOW)[0].starts_with("10m ago  agentagent99  x"));
    // No agent status at all reads the same.
    assert!(entry_rows(&gone, None, 76, NOW)[0].starts_with("10m ago  agentagent99  x"));
    // No id: only an operator actor is named.
    let mut operator = entry(None, 10, &["x"]);
    operator.actor = "operator".into();
    assert!(entry_rows(&operator, None, 76, NOW)[0].starts_with("10m ago  operator  x"));
    let anonymous = entry(None, 10, &["x"]);
    assert!(entry_rows(&anonymous, None, 76, NOW)[0].starts_with("10m ago  unknown  x"));
}

#[test]
fn journal_rows_replace_controls_before_sharing_the_row() {
    let mut item = not_restorable(entry(Some("a\u{202e}b"), 10, &["first\x1b"]), "x\u{202e}y");
    item.outcome = JournalOutcome::NotApplied {
        reason: "a\x1bb".into(),
    };
    let [action, result] = entry_rows(&item, None, 76, NOW);
    assert_eq!(action, "10m ago  a�b  first�");
    assert_eq!(result, "  not applied: a�b · not restorable: x�y");
}

#[test]
fn a_not_restorable_entry_names_its_reason() {
    let expired = not_restorable(entry(Some("a"), 10, &["x"]), "restore point expired");
    assert_eq!(
        entry_rows(&expired, None, 76, NOW)[1],
        "  applied · not restorable: restore point expired"
    );
    let mut refused = not_restorable(entry(Some("a"), 10, &["x"]), "not applied");
    refused.outcome = JournalOutcome::NotApplied {
        reason: "aborted".into(),
    };
    assert_eq!(
        entry_rows(&refused, None, 76, NOW)[1],
        "  not applied: aborted · not restorable: not applied"
    );
    let mut unknown = not_restorable(entry(Some("a"), 10, &["x"]), "outcome unknown");
    unknown.outcome = JournalOutcome::OutcomeUnknown;
    assert_eq!(
        entry_rows(&unknown, None, 76, NOW)[1],
        "  outcome unknown · not restorable: outcome unknown"
    );
    // Two long reasons each keep their label and stay inside the width.
    let mut long = not_restorable(entry(Some("a"), 10, &["x"]), &"r".repeat(200));
    long.outcome = JournalOutcome::NotApplied {
        reason: "n".repeat(200),
    };
    for cells in [60, 76, 120] {
        let row = &entry_rows(&long, None, cells, NOW)[1];
        assert!(width(row) <= cells, "{cells}: {row}");
        assert!(row.starts_with("  not applied: nnn"), "{row}");
        assert!(row.contains("· not restorable: rrr"), "{row}");
    }
}

#[test]
fn an_empty_page_with_a_cursor_offers_the_next_page() {
    let area = content(80, 24);
    let with = frame(80, 24, |f| {
        render_journal(f, area, &[], true, None, 0, None, NOW);
    });
    assert!(on_screen(
        &with,
        "No change by this agent in this part of the journal"
    ));
    assert!(on_screen(&with, "Press n to read older entries."));
    let without = frame(80, 24, |f| {
        render_journal(f, area, &[], false, None, 0, None, NOW);
    });
    assert!(on_screen(&without, "No change by this agent yet"));
    assert!(!on_screen(&without, "Press n"));
    assert_eq!(JOURNAL_FOOTER, "↑↓ move · n older · j plans · Esc list");
}

#[test]
fn a_long_operation_keeps_its_more_count_at_80_columns() {
    let long = entry(
        Some("agentagent01"),
        10,
        &[
            &format!(
                "custom list spare: set metadata; description = \"{}\"",
                "d".repeat(300)
            ),
            "b",
            "c",
        ],
    );
    let live = access(vec![credential()]);
    // 40: the approvals at 120 columns; 36 cuts the name too.
    for cells in [36, 40, 60, 76, 120] {
        let [head, point] = entry_rows(&long, Some(&live), cells, NOW);
        assert!(width(&head) <= cells, "{cells}: {head}");
        assert!(width(&point) <= cells, "{cells}: {point}");
        assert!(head.ends_with("… +2 more"), "{head}");
    }
}

#[test]
fn an_entry_with_a_part_missing_does_not_claim_an_exact_count() {
    let mut partial = entry(Some("a"), 10, &["x", "y"]);
    partial.complete = false;
    for cells in [40, 76] {
        let [head, _] = entry_rows(&partial, None, cells, NOW);
        assert!(width(&head) <= cells, "{cells}: {head}");
        assert!(head.ends_with("x +1 or more"), "{cells}: {head}");
    }
    // A name that leaves no room is cut, never the floor of the count.
    let mut named = entry(Some("assistant-of-the-hou"), 10, &["x", "y"]);
    named.complete = false;
    let [head, _] = entry_rows(&named, None, 30, NOW);
    assert!(width(&head) <= 30, "{head}");
    assert!(head.ends_with(" +1 or more"), "{head}");
    partial.operations.clear();
    assert!(entry_rows(&partial, None, 76, NOW)[0].contains("no operations recorded"));
}

#[test]
fn the_selected_entry_stays_on_screen_in_the_journal() {
    let entries: Vec<JournalEntry> = (1..=12)
        .map(|n| entry(Some("agentagent01"), n, &[&format!("operation {n}")]))
        .collect();
    let shown: Vec<&JournalEntry> = entries.iter().collect();
    let area = content(80, 24);
    for selected in [0, 11] {
        let rows = frame(80, 24, |f| {
            render_journal(f, area, &shown, true, None, selected, None, NOW);
        });
        assert!(
            on_screen(&rows, &format!("operation {}", selected + 1)),
            "{selected}: {rows:#?}"
        );
    }
}

#[test]
fn captures_of_the_journal_list() {
    let live = access(vec![credential()]);
    let entries = [
        entry(
            Some("agentagent01"),
            12,
            &[
                "custom list spare: mount on profile household",
                "custom list spare: add rule \"||a.example^\"",
                "profile household: set mode confirm",
            ],
        ),
        not_restorable(
            entry(Some("agentagent01"), 200, &["custom list spare: unmount"]),
            "restore point expired",
        ),
        entry(
            Some("agentgone001"),
            26 * 60,
            &["profile guests: add device tablet"],
        ),
        {
            let mut refused = not_restorable(
                entry(Some("agentagent01"), 3 * 24 * 60, &["list mine: refresh"]),
                "not applied",
            );
            refused.outcome = JournalOutcome::NotApplied {
                reason: "aborted".into(),
            };
            refused
        },
    ];
    let shown: Vec<&JournalEntry> = entries.iter().collect();
    for (width, height) in [(80, 24), (80, 32)] {
        let area = content(width, height);
        let rows = frame(width, height, |f| {
            render_journal(f, area, &shown, true, Some(&live), 1, None, NOW);
        });
        capture(&format!("agent-journal-{width}x{height}"), &rows);
        assert!(on_screen(
            &rows,
            "12m ago  helper  custom list spare: mount"
        ));
        assert!(on_screen(&rows, "+2 more"));
        assert!(on_screen(&rows, "applied · restorable"));
        assert!(on_screen(
            &rows,
            "applied · not restorable: restore point expired"
        ));
        assert!(on_screen(&rows, "1d ago  agentgone001"), "{rows:#?}");
        assert!(on_screen(
            &rows,
            "not applied: aborted · not restorable: not applied"
        ));
    }
}

fn cursor(n: u64) -> JournalCursor {
    JournalCursor {
        created_unix_seconds: n,
        actor: "mcp:x".into(),
        request_id: format!("r{n}"),
        payload_hash: "0".repeat(64),
    }
}

fn paged(ops: &[&str], next: Option<JournalCursor>) -> JournalPage {
    JournalPage {
        entries: ops
            .iter()
            .map(|op| entry(Some("agentagent01"), 5, &[*op]))
            .collect(),
        next_cursor: next,
    }
}

#[test]
fn an_older_page_is_added_only_when_it_follows_the_last_page() {
    let mut journal = Journal::default();
    assert!(journal.older().is_none());
    journal.accept(None, paged(&["a", "b"], Some(cursor(1))));
    assert_eq!(journal.older(), Some(cursor(1)));
    // A reply to a read of some other page changes nothing.
    journal.accept(Some(&cursor(9)), paged(&["x"], None));
    assert_eq!(journal.page.as_ref().unwrap().entries.len(), 2);
    journal.accept(Some(&cursor(1)), paged(&["c"], Some(cursor(2))));
    assert_eq!(journal.page.as_ref().unwrap().entries.len(), 3);
    assert_eq!(journal.older(), Some(cursor(2)));
    // The same page twice is not added twice.
    journal.accept(Some(&cursor(1)), paged(&["c"], Some(cursor(2))));
    assert_eq!(journal.page.as_ref().unwrap().entries.len(), 3);
    // The newest page starts the list again.
    journal.accept(None, paged(&["new"], None));
    assert_eq!(journal.page.as_ref().unwrap().entries.len(), 1);
    assert!(journal.older().is_none());
    assert_eq!(journal.footer(true), "↑↓ move · j plans · Esc list");
    journal.accept(None, paged(&[], Some(cursor(3))));
    assert_eq!(journal.footer(false), "n older · j plans · Esc list");
    journal.accept(None, paged(&[], None));
    assert_eq!(journal.footer(false), "j plans · Esc list");
}

#[test]
fn an_older_page_with_no_agent_entry_says_so_under_the_list() {
    let mut journal = Journal::default();
    journal.accept(None, paged(&["a"], Some(cursor(1))));
    assert_eq!(journal.note(true), None);
    journal.accept(Some(&cursor(1)), paged(&[], Some(cursor(2))));
    assert!(journal.note(true).unwrap().contains("Press n"));
    assert_eq!(journal.note(false), None, "an empty list says it itself");
    journal.accept(Some(&cursor(2)), paged(&[], None));
    assert_eq!(journal.note(true), Some("No older agent changes."));
    journal.accept(None, paged(&["b"], None));
    assert_eq!(journal.note(true), None);
}

/// A label cut over two rows stays muted in both, and its value primary;
/// a heading wider than the row wraps as text.
#[test]
fn a_wrapped_line_keeps_the_style_of_each_part() {
    use crate::tui::theme::T;
    let parts = |line: &Line<'_>| -> Vec<(String, ratatui::style::Color)> {
        line.spans
            .iter()
            .filter(|span| !span.content.is_empty())
            .map(|span| (span.content.to_string(), span.style.fg.unwrap()))
            .collect()
    };
    // Each row after the first hangs two cells in and wraps two cells
    // earlier.
    let indent = || ("  ".to_owned(), T.text_primary);
    let rows = styled("Recipients: device:tablet01", 10);
    let rows: Vec<_> = rows.iter().map(parts).collect();
    assert_eq!(
        rows,
        [
            vec![("Recipients".to_owned(), T.text_secondary)],
            vec![indent(), (": ".to_owned(), T.text_secondary)],
            vec![indent(), ("device:t".to_owned(), T.text_primary)],
            vec![indent(), ("ablet01".to_owned(), T.text_primary)],
        ]
    );
    let rows = styled("Why it needs your approval:", 10);
    let joined: String = rows
        .iter()
        .enumerate()
        .flat_map(|(at, line)| line.spans.iter().skip(usize::from(at > 0)))
        .map(|span| span.content.to_string())
        .collect();
    assert_eq!(joined, "Why it needs your approval:");
    assert!(rows.len() > 1, "{rows:?}");
    assert!(rows.iter().all(|row| row.width() <= 10), "{rows:?}");
    assert_eq!(shape("Warnings: none."), Shape::Pair("Warnings"));
    assert_eq!(shape("Warnings:"), Shape::Heading("Warnings"));
    assert_eq!(shape("  1. custom list spare"), Shape::Item);
    assert_eq!(shape("Warningsx: none."), Shape::Text);
    assert_eq!(shape("1 operation."), Shape::Text);
}

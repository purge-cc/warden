//! Configuration › Agents through the app: the leaf in the menu, the plain
//! Tab cycle, the list, the details and the approvals section in three
//! columns or the details over the approvals, the Agent access card, the
//! modals over the leaf, and what each of them keeps to itself.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use crate::ipc::protocol::AgentAccessStatus;
use crate::mcp::approval_wire::PendingPlan;
use crate::tui::agent_state::tests::access_status;
use crate::tui::agent_state::AgentPendingPage;
use crate::tui::app::{App, DaemonStatus, Leaf, Section};
use crate::tui::ipc_poller::IpcPoller;
use crate::tui::ui;

fn credential(name: &str) -> crate::ipc::protocol::AgentCredentialStatus {
    crate::tui::agent_access::tests::credential(name)
}

/// A primary whose daemon reports agent access on with `credentials` and
/// whose last read listed `plans`.
fn app_on(leaf: Leaf, plans: Vec<PendingPlan>) -> App {
    let mut app = App::known_standalone_for_test();
    app.active_leaf = leaf;
    let mut helper = credential("helper");
    helper.level = "ask-for-approval".into();
    app.daemon_status = Some(DaemonStatus {
        agent_access: Some(AgentAccessStatus {
            credentials: vec![helper],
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

/// Plan `id` of the agent `helper`.
fn plan(id: &str) -> PendingPlan {
    PendingPlan {
        credential_id: "id-helper".into(),
        ..crate::tui::agent_state::tests::plan(id)
    }
}

/// Plan `id` of the agent `name` of [`two_agents`].
fn plan_of(id: &str, name: &str) -> PendingPlan {
    PendingPlan {
        credential_id: format!("id-{name}"),
        credential_name: name.into(),
        ..crate::tui::agent_state::tests::plan(id)
    }
}

async fn press(app: &mut App, code: KeyCode) -> bool {
    let temp = tempfile::tempdir().unwrap();
    let poller = IpcPoller::new(&temp.path().join("absent.sock"));
    crate::tui::handle_key(
        app,
        KeyEvent::new(code, KeyModifiers::NONE),
        &poller,
        &temp.path().join("config.toml"),
    )
    .await
}

fn rows(app: &mut App, width: u16, height: u16) -> Vec<String> {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|f| ui::render(f, app)).unwrap();
    let buf = term.backend().buffer();
    (0..buf.area.height)
        .map(|y| {
            (0..buf.area.width)
                .map(|x| buf[(x, y)].symbol())
                .collect::<String>()
        })
        .collect()
}

/// The leaf sits in Configuration after Nodes (or Labels), takes `g a`,
/// and its label fits the leaf row at 80 columns.
#[tokio::test]
async fn the_leaf_sits_in_configuration_and_g_a_reaches_it() {
    let leaves = Section::Configuration.leaves();
    let at = leaves
        .iter()
        .position(|leaf| *leaf == Leaf::Agents)
        .unwrap();
    assert_eq!(leaves[at + 1], Leaf::Settings);
    #[cfg(feature = "cluster")]
    assert_eq!(leaves[at - 1], Leaf::Nodes);
    #[cfg(not(feature = "cluster"))]
    assert_eq!(leaves[at - 1], Leaf::Labels);
    assert_eq!(Leaf::from_mnemonic('a'), Some(Leaf::Agents));

    let mut app = app_on(Leaf::Dashboard, Vec::new());
    press(&mut app, KeyCode::Char('g')).await;
    press(&mut app, KeyCode::Char('a')).await;
    assert_eq!(app.active_leaf, Leaf::Agents);
    for (width, height) in [(80, 24), (120, 40)] {
        let screen = rows(&mut app, width, height);
        let leaf_row = screen
            .iter()
            .find(|row| row.contains("LABELS"))
            .unwrap_or_else(|| panic!("no leaf row: {screen:#?}"));
        for label in ["LABELS", "AGENTS", "SETTINGS", "LOG MESSAGES"] {
            assert!(leaf_row.contains(label), "{label} at {width}: {leaf_row}");
        }
        let order: Vec<usize> = ["LABELS", "AGENTS", "SETTINGS", "LOG MESSAGES"]
            .iter()
            .map(|label| leaf_row.find(label).unwrap())
            .collect();
        assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{leaf_row}");
    }
}

/// The approval dialog draws only over the approvals with the focus: without
/// it the dialog is not on screen, so it is not read and owns no key.
#[test]
fn the_dialog_is_not_drawn_or_read_without_the_focused_approvals() {
    let mut app = app_on(Leaf::Agents, vec![plan("p1")]);
    app.agents.activity.dialog = Some(crate::tui::agent_activity::ApprovalDialog::new(plan("p1")));
    for (width, height) in [(80, 24), (120, 40)] {
        let screen = rows(&mut app, width, height).join("\n");
        assert!(!screen.contains("APPROVE AGENT PLAN"), "{screen}");
    }
    let dialog = app.agents.activity.dialog.as_ref().unwrap();
    assert!(!dialog.seen_end(), "a dialog nobody saw counts as unread");
    assert!(!crate::tui::tabs::agents::modal_open(&app));
    // The same dialog over the focused approvals is drawn, and read.
    app.agents.activity.focus = true;
    let screen = rows(&mut app, 80, 24).join("\n");
    assert!(screen.contains("APPROVE AGENT PLAN"), "{screen}");
    assert!(app.agents.activity.dialog.as_ref().unwrap().seen_end());
    assert!(crate::tui::tabs::agents::modal_open(&app));
}

const FINGERPRINT: &str = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56a1b2";

/// On, with two agents: `reader` reads only and reads query-log rows,
/// `changer` asks for approval.
fn two_agents() -> AgentAccessStatus {
    let mut reader = credential("reader");
    reader.logs = true;
    reader.last_used = Some("2026-11-12T10:30:00Z".into());
    reader.peer = Some("10.0.0.5".into());
    reader.client_name = Some("claude-code".into());
    reader.client_version = Some("2.1.0".into());
    let mut changer = credential("changer");
    changer.level = "ask-for-approval".into();
    changer.expires = Some("2027-02-01".into());
    AgentAccessStatus {
        fingerprint: Some(FINGERPRINT.into()),
        cert_not_after_unix: Some(1_798_761_600),
        allow_from: vec!["10.0.0.0/24".into()],
        credentials: vec![reader, changer],
        usage_as_of: Some("2026-11-12T10:31:00Z".into()),
        ..access_status()
    }
}

/// The Agents part with `access` as the daemon's agent status.
fn agents_with(access: Option<AgentAccessStatus>) -> App {
    let mut app = App::known_standalone_for_test();
    app.active_leaf = Leaf::Agents;
    app.daemon_status = Some(DaemonStatus {
        agent_access: access,
        ..Default::default()
    });
    app
}

/// The column and row of the first cell of `text` in `screen`.
fn cell_of(screen: &[String], text: &str) -> Option<(u16, u16)> {
    screen.iter().enumerate().find_map(|(y, row)| {
        let at = row.find(text)?;
        let x = row[..at].chars().count();
        Some((u16::try_from(x).unwrap(), u16::try_from(y).unwrap()))
    })
}

/// A left click on cell `column`, `row`, handled as the loop handles it.
async fn click_at(app: &mut App, column: u16, row: u16) {
    let temp = tempfile::tempdir().unwrap();
    let poller = IpcPoller::new(&temp.path().join("absent.sock"));
    let event = crossterm::event::MouseEvent {
        kind: crossterm::event::MouseEventKind::Down(crossterm::event::MouseButton::Left),
        column,
        row,
        modifiers: KeyModifiers::NONE,
    };
    crate::tui::handle_mouse(app, event, &poller, &temp.path().join("config.toml")).await;
}

/// A left click on `text` in a frame of `width`x`height`, as a fresh press.
async fn click(app: &mut App, width: u16, height: u16, text: &str) {
    let screen = rows(app, width, height);
    let (column, row) =
        cell_of(&screen, text).unwrap_or_else(|| panic!("{text} not on screen: {screen:#?}"));
    app.mouse.clear_last_press();
    click_at(app, column, row).await;
}

/// What is open over the leaf, as text to compare.
fn opened(app: &App) -> String {
    let panel = &app.agents.access;
    format!(
        "form {:?} confirm {:?} primary {:?} access card {} approvals {} details {}",
        panel.form.as_ref().map(|form| form.kind),
        panel
            .confirm
            .as_ref()
            .map(|confirm| format!("{:?}", confirm.act)),
        panel.confirm.as_ref().map(|confirm| confirm.primary),
        app.agents.access_card,
        app.agents.activity.focus,
        crate::tui::detail_panel::focused(app, Leaf::Agents),
    )
}

#[tokio::test]
async fn two_agents_show_as_two_rows_with_their_levels_in_words() {
    for (width, height) in [(200, 46), (80, 24)] {
        let mut app = agents_with(Some(two_agents()));
        let screen = rows(&mut app, width, height);
        let text = screen.join("\n");
        let row = |name: &str| {
            screen
                .iter()
                .find(|row| {
                    row.contains(name)
                        && (row.contains("Read only") || row.contains("Ask for approval"))
                })
                .unwrap_or_else(|| panic!("no row for {name} at {width}x{height}:\n{text}"))
                .clone()
        };
        let reader = row("reader");
        assert!(reader.contains("Read only"), "{reader}");
        let changer = row("changer");
        assert!(changer.contains("Ask for approval"), "{changer}");
        // All five columns in their order, at 200 columns beside the
        // details and the approvals too, and none shows Expires.
        let heading = screen
            .iter()
            .find(|row| row.contains("APPROVALS") && row.contains("LEVEL"))
            .unwrap_or_else(|| panic!("no heading at {width}x{height}:\n{text}"));
        let order = ["APPROVALS", "AGENT", "LEVEL", "QUERY LOG", "LAST USED"];
        assert!(reader.contains("yes"), "the query-log column: {reader}");
        assert!(changer.contains(" no "), "{changer}");
        // Last used as a time ago, never before a first use.
        assert!(reader.contains("d ago"), "{reader}");
        assert!(changer.contains("never"), "{changer}");
        let at: Vec<usize> = order
            .iter()
            .map(|name| {
                heading
                    .find(name)
                    .unwrap_or_else(|| panic!("{name}: {heading}"))
            })
            .collect();
        assert!(at.windows(2).all(|pair| pair[0] < pair[1]), "{heading}");
        assert!(!text.contains("EXPIRES"), "{width}x{height}:\n{text}");
        assert!(
            text.contains("2 agents \u{b7} each with its own key"),
            "{width}x{height}:\n{text}"
        );
    }
    // The details say what the selected agent may do, in a sentence, and
    // when it expires.
    let mut app = agents_with(Some(two_agents()));
    let text = rows(&mut app, 164, 46).join("\n");
    assert!(
        text.contains("Reads only: it cannot change anything."),
        "{text}"
    );
    assert!(text.contains("yes: it reads query-log rows"), "{text}");
    assert!(text.contains("Expires"), "{text}");
    // Last use as the list says it, with the minute in UTC.
    assert!(text.contains("d ago (2026-11-12 10:30 UTC)"), "{text}");
    assert!(!text.contains("2026-11-12T10:30:00Z"), "{text}");
    // The rest is a scroll away.
    press(&mut app, KeyCode::Right).await;
    press(&mut app, KeyCode::End).await;
    let text = rows(&mut app, 164, 46).join("\n");
    assert!(
        text.contains("credential \u{b7} warden credential"),
        "{text}"
    );
}

/// The Approvals column counts each agent's waiting plans: muted at none,
/// in the warning colour above.
#[test]
fn the_approvals_column_counts_each_agents_plans() {
    use crate::tui::theme::T;
    let mut app = agents_with(Some(two_agents()));
    app.agent.page = Some(AgentPendingPage {
        plans: vec![plan_of("p1", "changer"), plan_of("p2", "changer")],
        notices: Vec::new(),
    });
    for (width, height) in [(80, 24), (120, 40)] {
        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        term.draw(|f| ui::render(f, &mut app)).unwrap();
        let buffer = term.backend().buffer();
        let screen: Vec<String> = (0..height)
            .map(|y| (0..width).map(|x| buffer[(x, y)].symbol()).collect())
            .collect();
        // The list's heading, not the approvals' title beside it.
        let heading = screen
            .iter()
            .position(|row| row.contains("APPROVALS") && row.contains("LEVEL"))
            .unwrap();
        let column = screen[heading].find("APPROVALS").unwrap();
        let x = u16::try_from(screen[heading][..column].chars().count()).unwrap();
        for (name, count, colour) in [("reader", "0", T.text_muted), ("changer", "2", T.warning)] {
            let y = screen
                .iter()
                .position(|row| row.contains(name) && row.contains("  "))
                .unwrap_or_else(|| panic!("{name}: {screen:#?}"));
            let cell = buffer[(x, u16::try_from(y).unwrap())].clone();
            assert_eq!(
                cell.symbol(),
                count,
                "{name} at {width}x{height}: {screen:#?}"
            );
            if name == "changer" {
                // Unselected: its colour is its own.
                assert_eq!(cell.fg, colour, "{name}");
            }
        }
    }
}

/// The list keeps its five columns at 80x24, beside the details at 119
/// columns, and beside the details and the approvals at 200x46: short
/// words, a time ago, a long name cut with an ellipsis. Below 116 columns
/// the list has the whole width.
#[test]
fn the_list_keeps_five_columns_with_short_cells() {
    let mut access = two_agents();
    access.credentials[0].name = "a-very-long-agent-name-for-the-list".into();
    for (width, height, beside) in [(80, 24, false), (119, 40, true), (200, 46, true)] {
        let mut app = agents_with(Some(access.clone()));
        let screen = rows(&mut app, width, height);
        let text = screen.join("\n");
        let heading = screen
            .iter()
            .find(|row| row.contains("APPROVALS") && row.contains("LEVEL"))
            .unwrap_or_else(|| panic!("{width}x{height}:\n{text}"));
        for column in ["AGENT", "LEVEL", "QUERY LOG", "LAST USED"] {
            assert!(
                heading.contains(column),
                "{column} at {width}x{height}: {heading}"
            );
        }
        assert_eq!(
            text.contains("AGENT DETAILS"),
            beside,
            "{width}x{height}:\n{text}"
        );
        let row = screen
            .iter()
            .find(|row| row.contains("a-very-long"))
            .unwrap_or_else(|| panic!("{width}x{height}:\n{text}"));
        assert!(row.contains('\u{2026}') && row.contains("d ago"), "{row}");
    }
    let mut app = agents_with(Some(access));
    let text = rows(&mut app, 115, 30).join("\n");
    assert!(
        !text.contains("AGENT DETAILS"),
        "one at a time below 116:\n{text}"
    );
}

/// Last used in the list: a time ago by the minute, the hour and the day,
/// `never`, or `unknown` when the daemon cannot say.
#[test]
fn last_used_reads_as_a_time_ago() {
    use crate::tui::tabs::agents::last_used_ago;
    let now = time::OffsetDateTime::parse(
        "2026-11-16T12:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let mut agent = credential("helper");
    for (at, want) in [
        (None, "never"),
        (Some("2026-11-16T12:00:00Z"), "just now"),
        (Some("2026-11-16T11:55:00Z"), "5m ago"),
        (Some("2026-11-16T09:59:00Z"), "2h ago"),
        (Some("2026-11-13T11:00:00Z"), "3d ago"),
        (Some("not a time"), "not a time"),
    ] {
        agent.last_used = at.map(str::to_owned);
        assert_eq!(last_used_ago(&agent, false, now), want, "{at:?}");
    }
    agent.last_used = None;
    assert_eq!(last_used_ago(&agent, true, now), "unknown");
    // The details add the minute in UTC; a time that does not parse shows
    // whole, as it came.
    use crate::tui::tabs::agents::last_used_at;
    for (at, want) in [
        (None, "never"),
        (
            Some("2026-11-13T11:00:00Z"),
            "3d ago (2026-11-13 11:00 UTC)",
        ),
        (
            Some("2026-11-16T13:55:00+02:00"),
            "5m ago (2026-11-16 11:55 UTC)",
        ),
        (Some("yesterday at noon"), "yesterday at noon"),
        // Parses, but in UTC it is past the last date `time` holds.
        (
            Some("9999-12-31T23:59:59-01:00"),
            "9999-12-31T23:59:59-01:00",
        ),
    ] {
        agent.last_used = at.map(str::to_owned);
        assert_eq!(last_used_at(&agent, false, now), want, "{at:?}");
    }
    agent.last_used = None;
    assert_eq!(last_used_at(&agent, true, now), "unknown");
}

/// The selection stays on its agent when the agent gets a new id, as after
/// Regenerate token: by name, for the second of three agents.
#[tokio::test]
async fn the_selection_follows_an_agent_to_its_new_id() {
    let mut access = two_agents();
    access.credentials.push(credential("third"));
    let mut app = agents_with(Some(access.clone()));
    rows(&mut app, 120, 40);
    press(&mut app, KeyCode::Down).await;
    assert_eq!(app.agents.selected_id.as_deref(), Some("id-changer"));
    access.credentials[1].id = "id-changer-new".into();
    app.daemon_status.as_mut().unwrap().agent_access = Some(access);
    // Before a frame: the keys act on the same agent.
    assert_eq!(
        crate::tui::agent_access::focused(&app).map(|agent| agent.name.as_str()),
        Some("changer")
    );
    let text = rows(&mut app, 120, 40).join("\n");
    assert_eq!(app.agents.selected_id.as_deref(), Some("id-changer-new"));
    assert_eq!(app.agents.table_state.selected(), Some(1));
    assert!(text.contains("Name           changer"), "{text}");
    // A name that is gone too falls back to the first agent.
    let mut access = two_agents();
    access.credentials.retain(|agent| agent.name != "changer");
    app.daemon_status.as_mut().unwrap().agent_access = Some(access);
    rows(&mut app, 120, 40);
    assert_eq!(app.agents.selected_id.as_deref(), Some("id-reader"));
}

/// The Approvals button says the plans are being read until the first read,
/// and the column shows an ellipsis; after an empty read, None waiting and
/// a muted 0.
#[test]
fn before_the_first_read_the_approvals_say_reading() {
    let mut app = agents_with(Some(two_agents()));
    let text = rows(&mut app, 120, 40).join("\n");
    assert!(
        text.contains("Approvals \u{b7} Reading\u{2026} (w)"),
        "{text}"
    );
    assert!(!text.contains("None waiting (w)"), "{text}");
    let reader = text
        .lines()
        .find(|row| row.contains("reader"))
        .unwrap()
        .to_owned();
    assert!(reader.trim_start().starts_with('\u{2026}'), "{reader}");
    app.agent.page = Some(AgentPendingPage {
        plans: Vec::new(),
        notices: Vec::new(),
    });
    let text = rows(&mut app, 120, 40).join("\n");
    assert!(text.contains("Approvals \u{b7} None waiting (w)"), "{text}");
    let reader = text
        .lines()
        .find(|row| row.contains("reader"))
        .unwrap()
        .to_owned();
    assert!(reader.trim_start().starts_with('0'), "{reader}");
}

/// Each button of the details and of the Agent access card does what its
/// key does.
#[tokio::test]
async fn each_button_click_is_its_key() {
    let cases: [(&str, KeyCode, bool); 5] = [
        ("Regenerate token (t)", KeyCode::Char('t'), false),
        (
            "Approvals \u{b7} Reading\u{2026} (w)",
            KeyCode::Char('w'),
            false,
        ),
        ("Turn off (o)", KeyCode::Char('o'), true),
        ("Address (l)", KeyCode::Char('l'), true),
        ("New certificate (c)", KeyCode::Char('c'), true),
    ];
    for (label, code, in_card) in cases {
        for (width, height) in [(120, 40), (80, 24)] {
            let mut pressed = agents_with(Some(two_agents()));
            let mut clicked = agents_with(Some(two_agents()));
            for app in [&mut pressed, &mut clicked] {
                app.agents.selected_id = Some("id-changer".into());
                rows(app, width, height);
                // The details are beside the list, or after → when narrow.
                press(
                    app,
                    if in_card {
                        KeyCode::Char('o')
                    } else {
                        KeyCode::Right
                    },
                )
                .await;
            }
            press(&mut pressed, code).await;
            click(&mut clicked, width, height, label).await;
            assert_eq!(
                opened(&clicked),
                opened(&pressed),
                "{label} at {width}x{height}"
            );
        }
    }
    // The Approvals button gives the approvals under it the focus.
    let mut app = agents_with(Some(two_agents()));
    rows(&mut app, 120, 40);
    click(&mut app, 120, 40, "Approvals \u{b7} Reading\u{2026} (w)").await;
    assert!(crate::tui::tabs::agents::approvals_focused(&app));
}

/// No card has a button for a key of the list: the footer names them, and
/// they still fit in 80 columns with the global keys.
#[tokio::test]
async fn the_list_keys_are_in_the_footer_and_on_no_button() {
    let mut app = agents_with(Some(two_agents()));
    app.agents.selected_id = Some("id-changer".into());
    for (width, height) in [(80, 24), (120, 40)] {
        let text = rows(&mut app, width, height).join("\n");
        for gone in [
            "New agent (a)",
            "Change level (Enter)",
            "Revoke (d)",
            "Approvals (A)",
            "Agent access (o)",
        ] {
            assert!(!text.contains(gone), "{gone} at {width}x{height}:\n{text}");
        }
    }
    let line = footer(&app);
    for key in ["a new", "Enter level", "d revoke", "o access"] {
        assert!(line.contains(key), "{key}: {line}");
    }
    assert!(
        line.trim_end()
            .ends_with(concat!("v", env!("CARGO_PKG_VERSION"))),
        "{line}"
    );
    // Off, `o` sets it up; a read-only agent changes its level too.
    let mut off = agents_with(Some(AgentAccessStatus {
        enabled: false,
        ..two_agents()
    }));
    let line = footer(&off);
    assert!(
        line.contains("o set up") && line.contains("Enter level"),
        "{line}"
    );
    press(&mut off, KeyCode::Right).await;
    rows(&mut off, 80, 24);
    press(&mut off, KeyCode::Right).await;
    let line = footer(&off);
    for key in ["scroll", "Esc list"] {
        assert!(line.contains(key), "{key}: {line}");
    }
    // The button carries w; no action is both a button and a footer key.
    assert!(!line.contains("w approvals"), "{line}");
}

/// The footer line at 80 columns.
fn footer(app: &App) -> String {
    let mut term = Terminal::new(TestBackend::new(80, 1)).unwrap();
    term.draw(|f| ui::render_footer_for_test(f, f.area(), app))
        .unwrap();
    (0..80)
        .map(|x| term.backend().buffer()[(x, 0)].symbol().to_owned())
        .collect()
}

/// Ctrl+S, as a form takes it.
async fn save(app: &mut App) {
    let temp = tempfile::tempdir().unwrap();
    let poller = IpcPoller::new(&temp.path().join("absent.sock"));
    crate::tui::handle_key(
        app,
        KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL),
        &poller,
        &temp.path().join("config.toml"),
    )
    .await;
}

/// A double click on a row is Enter: it opens the level form, and nothing
/// else, on a read-only agent too.
#[tokio::test]
async fn a_double_click_on_a_row_opens_the_level_form_only() {
    for name in ["changer", "reader"] {
        let mut app = agents_with(Some(two_agents()));
        let screen = rows(&mut app, 80, 24);
        let row = screen
            .iter()
            .position(|row| row.contains(name) && row.contains("  "))
            .map(|y| u16::try_from(y).unwrap())
            .expect("the row");
        app.mouse.clear_last_press();
        click_at(&mut app, 4, row).await;
        rows(&mut app, 80, 24);
        click_at(&mut app, 4, row).await;
        let panel = &app.agents.access;
        assert_eq!(
            panel.form.as_ref().map(|form| format!("{:?}", form.kind)),
            Some("Level".to_owned()),
            "{name}"
        );
        assert!(
            panel.confirm.is_none() && app.pending_action.is_none(),
            "{name}"
        );
    }
}

/// Revoke, Regenerate token, Turn off and New certificate ask first, and the
/// question opens on Cancel.
#[tokio::test]
async fn revoke_turn_off_and_new_certificate_open_their_confirm_on_cancel() {
    for keys in [
        vec![KeyCode::Char('d')],
        vec![KeyCode::Char('t')],
        vec![KeyCode::Char('o'), KeyCode::Char('o')],
        vec![KeyCode::Char('o'), KeyCode::Char('c')],
    ] {
        let mut app = agents_with(Some(two_agents()));
        for code in &keys {
            press(&mut app, *code).await;
        }
        if app.agents.access.form.is_some() {
            let temp = tempfile::tempdir().unwrap();
            let poller = IpcPoller::new(&temp.path().join("absent.sock"));
            crate::tui::handle_key(
                &mut app,
                KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL),
                &poller,
                &temp.path().join("config.toml"),
            )
            .await;
        }
        let confirm = app
            .agents
            .access
            .confirm
            .as_ref()
            .unwrap_or_else(|| panic!("{keys:?} asked nothing"));
        assert!(!confirm.primary, "{keys:?} opened on its action");
        assert!(app.pending_action.is_none());
    }
}

/// The column and row of the confirm button `label`: on the row of the
/// question's Cancel, after it.
fn confirm_button(screen: &[String], label: &str) -> (u16, u16) {
    screen
        .iter()
        .enumerate()
        .find_map(|(y, row)| {
            let cancel = row.find(" Cancel ")?;
            let at = cancel + row[cancel..].find(&format!(" {label} "))? + 1;
            let x = row[..at].chars().count();
            Some((u16::try_from(x).unwrap(), u16::try_from(y).unwrap()))
        })
        .unwrap_or_else(|| panic!("no {label} button: {screen:#?}"))
}

/// The second press of a double click on Revoke or Regenerate token answers
/// nothing. The question opens with its key, so the first press, an
/// opener's, is recorded on the cell of the question's button: the guard in
/// `press_allowed` must drop the second.
#[tokio::test]
async fn a_double_click_on_revoke_writes_nothing() {
    for (key, label) in [('d', "Revoke"), ('t', "Regenerate token")] {
        let mut app = agents_with(Some(two_agents()));
        rows(&mut app, 120, 40);
        press(&mut app, KeyCode::Char(key)).await;
        assert!(app.agents.access.confirm.is_some(), "the opener asks");
        let (x, y) = confirm_button(&rows(&mut app, 120, 40), label);
        // The opener's press, as if it had landed on that cell an instant ago.
        app.mouse.clear_last_press();
        assert!(app.mouse.press_allowed(
            x,
            y,
            crate::tui::mouse::MouseAction::Key(KeyCode::Char(key)),
            std::time::Instant::now(),
            false,
        ));
        click_at(&mut app, x, y).await;
        let confirm = app
            .agents
            .access
            .confirm
            .as_ref()
            .expect("the question stays");
        assert!(!confirm.primary, "{label}");
        assert!(app.pending_action.is_none(), "{label}");
        assert!(app.agents.access.result.is_empty(), "{label}");
        // A press of its own there is the button: it answers.
        app.mouse.clear_last_press();
        click_at(&mut app, x, y).await;
        assert!(
            app.agents.access.confirm.is_none(),
            "the cell is the question's {label}"
        );
    }
}

/// While the card `i` opened owns every key, the footer names none of the
/// part's keys.
#[tokio::test]
async fn the_footer_names_no_part_key_while_the_card_is_open() {
    let mut app = agents_with(Some(two_agents()));
    press(&mut app, KeyCode::Char('i')).await;
    assert!(app.information.is_some());
    let mut term = Terminal::new(TestBackend::new(80, 1)).unwrap();
    term.draw(|f| ui::render_footer_for_test(f, f.area(), &app))
        .unwrap();
    let line: String = (0..80)
        .map(|x| term.backend().buffer()[(x, 0)].symbol().to_owned())
        .collect();
    assert!(line.contains("Esc close"), "{line}");
    for dead in ["a new", "revoke", "o on/off", "Enter level"] {
        assert!(!line.contains(dead), "{dead}: {line}");
    }
    // `a` goes to the card, not to a new-agent form.
    press(&mut app, KeyCode::Char('a')).await;
    assert!(app.agents.access.form.is_none());
}

/// An agent whose level this build does not know: it says so, and opens no
/// level form; a read-only agent opens one, to raise it.
#[tokio::test]
async fn an_unknown_level_says_so() {
    let mut access = two_agents();
    access.credentials[1].level = "later".into();
    let mut app = agents_with(Some(access));
    app.agents.selected_id = Some("id-changer".into());
    let text = rows(&mut app, 164, 46).join("\n");
    assert!(text.contains("Level unknown to this TUI"), "{text}");
    assert!(
        text.contains("(later)"),
        "the details show what came: {text}"
    );
    press(&mut app, KeyCode::Enter).await;
    assert!(app.agents.access.form.is_none());
    assert_eq!(
        app.last_status.as_ref().map(|status| status.text.as_str()),
        Some(crate::tui::agent_access::levels::UNKNOWN)
    );
    // A read-only agent opens the level form at Read only.
    app.agents.selected_id = Some("id-reader".into());
    app.last_status = None;
    let text = rows(&mut app, 164, 46).join("\n");
    assert!(!text.contains("Level unknown to this TUI"), "{text}");
    press(&mut app, KeyCode::Enter).await;
    assert_eq!(
        app.agents
            .access
            .form
            .as_ref()
            .and_then(|form| form.target.clone()),
        Some(("reader".to_owned(), crate::mcp::credential::Level::ReadOnly))
    );
    assert!(app.last_status.is_none());
}

/// The list column of `screen`, left of the details beside it when wide,
/// read as one text: its lines wrap.
fn list_words(screen: &[String], width: u16) -> String {
    let list = cell_of(screen, "AGENT DETAILS").map_or(usize::from(width), |(x, _)| {
        usize::from(x).saturating_sub(2)
    });
    let words: Vec<String> = screen
        .iter()
        .map(|row| row.chars().take(list).collect())
        .collect();
    words
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[tokio::test]
async fn access_off_sets_up_and_on_or_unknown_opens_the_card() {
    let off = AgentAccessStatus {
        enabled: false,
        ..access_status()
    };
    for (width, height) in [(80, 24), (120, 40)] {
        let screen = rows(&mut agents_with(Some(off.clone())), width, height);
        let text = screen.join("\n");
        assert!(
            list_words(&screen, width)
                .contains("Agent access is off: agents cannot connect. Press o to set it up."),
            "{text}"
        );
        let text = rows(&mut agents_with(Some(two_agents())), width, height).join("\n");
        assert!(
            !text.contains("Agent access is"),
            "no line while it is on: {text}"
        );
        assert!(!text.contains("https://127.0.0.1:8443/mcp"), "{text}");
        let mut unknown = agents_with(None);
        let screen = rows(&mut unknown, width, height);
        let text = screen.join("\n");
        assert!(
            list_words(&screen, width).contains("Agent access status unavailable"),
            "{text}"
        );
        press(&mut unknown, KeyCode::Char('o')).await;
        let text = rows(&mut unknown, width, height).join("\n");
        assert!(
            text.contains("Set up (o)") && text.contains("Turn off (x)"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn the_selection_by_id_survives_a_status_reorder() {
    let mut app = agents_with(Some(two_agents()));
    press(&mut app, KeyCode::Down).await;
    assert_eq!(app.agents.selected_id.as_deref(), Some("id-changer"));
    let mut reordered = two_agents();
    reordered.credentials.reverse();
    app.daemon_status.as_mut().unwrap().agent_access = Some(reordered);
    let text = rows(&mut app, 164, 46).join("\n");
    assert_eq!(app.agents.selected_id.as_deref(), Some("id-changer"));
    // Only the details show an expiry.
    assert!(text.contains("2027-02-01"), "{text}");
    assert_eq!(
        crate::tui::agent_access::focused(&app).map(|row| row.name.as_str()),
        Some("changer")
    );
}

#[tokio::test]
async fn a_click_on_a_row_selects_by_id() {
    for (width, height) in [(80, 24), (120, 40)] {
        let mut app = agents_with(Some(two_agents()));
        let screen = rows(&mut app, width, height);
        let (_, row) = screen
            .iter()
            .enumerate()
            .find(|(_, row)| row.contains("changer") && row.contains("Ask for approval"))
            .map(|(y, row)| (row.clone(), u16::try_from(y).unwrap()))
            .expect("the changer row");
        app.mouse.clear_last_press();
        click_at(&mut app, 4, row).await;
        assert_eq!(app.agents.selected_id.as_deref(), Some("id-changer"));
        assert!(!app.agents.access.is_open(), "one click selects only");
    }
}

/// When narrow, → shows the details over the approvals, full width, and ←
/// the list again.
#[tokio::test]
async fn right_and_left_switch_the_list_and_the_details_at_80x24() {
    let mut app = agents_with(Some(two_agents()));
    let text = rows(&mut app, 80, 24).join("\n");
    assert!(!text.contains("AGENT DETAILS"), "{text}");
    assert!(
        !text.contains("APPROVALS \u{2502}") && !text.contains("None waiting"),
        "{text}"
    );
    press(&mut app, KeyCode::Right).await;
    let screen = rows(&mut app, 80, 24);
    let text = screen.join("\n");
    let details = cell_of(&screen, "AGENT DETAILS").expect("the details");
    let approvals = cell_of(&screen, " APPROVALS").expect("the approvals");
    assert!(details.1 < approvals.1, "stacked: {text}");
    assert!(text.contains("Name           reader"), "{text}");
    press(&mut app, KeyCode::Left).await;
    let text = rows(&mut app, 80, 24).join("\n");
    assert!(!text.contains("AGENT DETAILS"), "{text}");
    assert!(text.contains("2 agents"), "{text}");
}

/// The focus goes list, → details, ↓ past their end into the approvals,
/// and back: ↑ above the first plan to the details, Esc to the list. Tab
/// stays the leaf cycle throughout.
#[tokio::test]
async fn down_past_the_details_goes_into_the_approvals_and_back() {
    for (width, height) in [(80, 24), (120, 40), (164, 46)] {
        let mut app = app_on(Leaf::Agents, vec![plan("p1"), plan("p2"), plan("p3")]);
        rows(&mut app, width, height);
        press(&mut app, KeyCode::Right).await;
        assert!(crate::tui::detail_panel::focused(&app, Leaf::Agents));
        for _ in 0..60 {
            rows(&mut app, width, height);
            press(&mut app, KeyCode::Down).await;
            if crate::tui::tabs::agents::approvals_focused(&app) {
                break;
            }
        }
        assert!(
            crate::tui::tabs::agents::approvals_focused(&app),
            "{width}x{height}: Down never reached the approvals"
        );
        let screen = rows(&mut app, width, height);
        for id in ["plan p1,", "plan p2,", "plan p3,"] {
            assert!(
                cell_of(&screen, id).is_some(),
                "{id} at {width}x{height}: {screen:#?}"
            );
        }
        press(&mut app, KeyCode::Down).await;
        assert_eq!(
            crate::tui::agent_activity::selected_plan(&app).as_deref(),
            Some("p2")
        );
        press(&mut app, KeyCode::Up).await;
        press(&mut app, KeyCode::Up).await;
        assert!(!crate::tui::tabs::agents::approvals_focused(&app));
        assert!(crate::tui::detail_panel::focused(&app, Leaf::Agents));
        press(&mut app, KeyCode::Char('w')).await;
        assert!(crate::tui::tabs::agents::approvals_focused(&app));
        press(&mut app, KeyCode::Esc).await;
        assert!(!crate::tui::tabs::agents::approvals_focused(&app));
        assert!(!crate::tui::detail_panel::focused(&app, Leaf::Agents));
        press(&mut app, KeyCode::Char('w')).await;
        press(&mut app, KeyCode::Tab).await;
        assert_eq!(
            app.active_leaf,
            Leaf::Agents.next(),
            "Tab is the leaf cycle"
        );
    }
}

/// `A` selects the first agent with a plan waiting and gives its approvals
/// the focus; on Settings too.
#[tokio::test]
async fn shift_a_goes_to_the_first_agent_with_a_plan_waiting() {
    for leaf in [Leaf::Agents, Leaf::Settings] {
        let mut app = agents_with(Some(two_agents()));
        app.active_leaf = leaf;
        app.agent.page = Some(AgentPendingPage {
            plans: vec![plan_of("p9", "changer")],
            notices: Vec::new(),
        });
        press(&mut app, KeyCode::Char('A')).await;
        assert_eq!(app.active_leaf, Leaf::Agents);
        assert_eq!(
            app.agents.selected_id.as_deref(),
            Some("id-changer"),
            "{leaf:?}"
        );
        assert!(crate::tui::tabs::agents::approvals_focused(&app));
        let text = rows(&mut app, 80, 24).join("\n");
        assert!(text.contains("plan p9, credential id-changer"), "{text}");
        assert!(text.contains("for 1 plan:"), "{text}");
    }
}

/// What the approvals say over their plans, and with none the line under
/// it, wrap at words in the column at 120x40: the whole sentence is on
/// screen and no row ends inside a word. At 80x24 each fits one row, and
/// the three plans still show.
#[tokio::test]
async fn the_approvals_column_wraps_what_it_says_at_words() {
    let plans: Vec<PendingPlan> = ["p1", "p2", "p3"].into_iter().map(plan).collect();
    for (count, said) in [
        (0, "No plan of this agent waits for your approval."),
        (
            1,
            "The agent asks your approval for 1 plan: nothing changes until you approve",
        ),
        (
            3,
            "The agent asks your approval for 3 plans: nothing changes until you approve",
        ),
    ] {
        let mut app = app_on(Leaf::Agents, plans[..count].to_vec());
        press(&mut app, KeyCode::Char('A')).await;
        let screen = rows(&mut app, 120, 40);
        let top = titles_side_by_side(&screen, &TITLES).expect("three columns");
        let at = screen[top].find("APPROVALS").unwrap();
        let x = screen[top][..at].chars().count();
        let column: Vec<String> = screen[top + 1..]
            .iter()
            .map(|row| {
                row.chars()
                    .skip(x)
                    .collect::<String>()
                    .trim_end()
                    .to_owned()
            })
            .collect();
        let first = column
            .iter()
            .position(|row| !row.is_empty() && said.starts_with(row.as_str()))
            .unwrap_or_else(|| panic!("{said}: {column:#?}"));
        let mut joined = column[first].clone();
        for row in &column[first + 1..] {
            if joined.len() >= said.len() {
                break;
            }
            joined = format!("{joined} {row}");
        }
        assert_eq!(joined, said, "{column:#?}");
        let screen = rows(&mut app, 80, 24);
        assert!(screen.iter().any(|row| row.contains(said)), "{screen:#?}");
        if count == 3 {
            assert!(screen.join("\n").contains("plan p3,"), "{screen:#?}");
        }
    }
}

/// At 80x24 the details and the approvals both fit, with three plans in
/// the approvals and the details' button.
#[tokio::test]
async fn at_80x24_the_approvals_show_three_plans_under_the_details() {
    let mut app = app_on(Leaf::Agents, vec![plan("p1"), plan("p2"), plan("p3")]);
    press(&mut app, KeyCode::Char('A')).await;
    let screen = rows(&mut app, 80, 24);
    let text = screen.join("\n");
    for needle in [
        "AGENT DETAILS",
        "Approvals \u{b7} 3 waiting (w)",
        "for 3 plans:",
        "plan p1,",
        "plan p2,",
        "plan p3,",
        "Open plan (Enter)",
        "Reject (d)",
        "Journal (j)",
    ] {
        assert!(text.contains(needle), "{needle}:\n{text}");
    }
}

/// Plan `id` of the agent `helper` with `count` operations, as the plan
/// view lays it out: the lines the approvals preview reads.
fn described(id: &str, count: usize) -> PendingPlan {
    let mut lines = vec![
        "Plan: adds \"1\" to the custom list local.".to_owned(),
        "Who it affects: the profile default, that is the device tablet and the unmapped \
         clients."
            .to_owned(),
        String::new(),
        format!("  \u{2022} Plan id: {id}"),
        "  \u{2022} From: agent helper (credential id-helper)".to_owned(),
        String::new(),
        "Coverage changes: none.".to_owned(),
        String::new(),
        "Why it needs your approval:".to_owned(),
        "  \u{2022} a regex rule: custom list local: add raw rule".to_owned(),
        String::new(),
        "Affected profiles: default".to_owned(),
        "Recipients: device:tablet, default:unknown-clients".to_owned(),
        "Warnings: none.".to_owned(),
        String::new(),
        "Operations:".to_owned(),
    ];
    lines.extend((1..=count).map(|n| format!("  {n}. custom list local: add rule {n}")));
    PendingPlan {
        lines,
        summary: "custom list local: add rule 1".into(),
        more: u32::try_from(count - 1).unwrap(),
        ..plan(id)
    }
}

/// The highlighted plan's preview in the approvals: at 164x46 every line
/// beside three plans, following the highlight, and at 120x40 the start of
/// each line in the narrower column; at 80x24 the three plans stay and the
/// preview shrinks from the bottom.
#[tokio::test]
async fn the_approvals_preview_the_highlighted_plan_at_both_sizes() {
    let three: Vec<PendingPlan> = (1..=3).map(|n| described(&format!("p{n}"), n)).collect();
    for (width, height, needles) in [
        (
            164,
            46,
            [
                "1 change: custom list local: add rule 1",
                "Profiles default \u{b7} 1 device, unmapped clients",
                "Needs you: a regex rule",
            ],
        ),
        (
            120,
            40,
            [
                "1 change: custom list local",
                "Profiles default \u{b7} 1 device",
                "Needs you: a regex rule",
            ],
        ),
    ] {
        let mut app = app_on(Leaf::Agents, three.clone());
        press(&mut app, KeyCode::Char('A')).await;
        let screen = rows(&mut app, width, height).join("\n");
        assert!(screen.contains("plan p3,"), "{width}x{height}:\n{screen}");
        for needle in needles {
            assert!(
                screen.contains(needle),
                "{needle} at {width}x{height}:\n{screen}"
            );
        }
        press(&mut app, KeyCode::Down).await;
        let screen = rows(&mut app, width, height).join("\n");
        assert!(
            screen.contains("2 changes: custom list local"),
            "{width}x{height}:\n{screen}"
        );
        assert!(!screen.contains("1 change:"), "{width}x{height}:\n{screen}");
    }
    // 80x24: the card's body is 8 rows, so three plans leave no row for it,
    // and fewer plans leave the preview its lines from the top.
    for (count, what, whom, why) in [
        (3, false, false, false),
        (2, true, true, false),
        (1, true, true, true),
    ] {
        let mut app = app_on(Leaf::Agents, three[..count].to_vec());
        press(&mut app, KeyCode::Char('A')).await;
        let screen = rows(&mut app, 80, 24).join("\n");
        for n in 1..=count {
            assert!(
                screen.contains(&format!("plan p{n},")),
                "{count}:\n{screen}"
            );
        }
        assert_eq!(screen.contains("1 change:"), what, "{count}:\n{screen}");
        assert_eq!(
            screen.contains("Profiles default"),
            whom,
            "{count}:\n{screen}"
        );
        assert_eq!(screen.contains("Needs you"), why, "{count}:\n{screen}");
        assert!(screen.contains("Open plan (Enter)"), "{count}:\n{screen}");
    }
}

/// A confirm sits in the middle of the part, and a click outside it does
/// nothing: what it asks about waits under it.
#[tokio::test]
async fn a_confirm_is_centered_and_a_click_outside_does_nothing() {
    for (width, height) in [(80, 24), (120, 40)] {
        let mut app = agents_with(Some(two_agents()));
        press(&mut app, KeyCode::Char('d')).await;
        let screen = rows(&mut app, width, height);
        let (x, y) = cell_of(&screen, "Revoke agent reader?").expect("the question");
        let modal = 74.min(width);
        assert!(x >= (width - modal) / 2, "{x}: {screen:#?}");
        assert!(y > 3 && y < height - 3, "{y}: {screen:#?}");
        click_at(&mut app, 0, height - 2).await;
        click_at(&mut app, width - 1, 4).await;
        assert!(
            app.agents.access.confirm.is_some(),
            "an outside click closed it"
        );
        assert!(app.pending_action.is_none());
    }
}

#[tokio::test]
async fn a_long_result_scrolls_to_its_end_at_80x24() {
    let mut app = agents_with(Some(two_agents()));
    app.agents.access.result = (1..=40).map(|n| format!("result line {n:02}")).collect();
    let text = rows(&mut app, 80, 24).join("\n");
    assert!(
        text.contains("result line 01") && !text.contains("result line 40"),
        "{text}"
    );
    press(&mut app, KeyCode::End).await;
    let text = rows(&mut app, 80, 24).join("\n");
    assert!(
        text.contains("result line 40") && !text.contains("result line 01"),
        "{text}"
    );
    assert!(text.contains("Done"), "{text}");
    press(&mut app, KeyCode::Home).await;
    assert!(rows(&mut app, 80, 24).join("\n").contains("result line 01"));
    press(&mut app, KeyCode::Enter).await;
    assert!(app.agents.access.result.is_empty());
}

#[tokio::test]
async fn the_toast_does_not_draw_over_an_open_form() {
    for (width, height) in [(80, 24), (120, 40)] {
        let mut app = agents_with(Some(two_agents()));
        press(&mut app, KeyCode::Char('a')).await;
        app.status_info("a toast over the form".into());
        let text = rows(&mut app, width, height).join("\n");
        assert!(text.contains("NEW AGENT"), "{text}");
        assert!(!text.contains("a toast over the form"), "{text}");
    }
}

/// `app` at 80x24, 120x40 and 164x46, drawn by the production frame.
fn capture(name: &str, app: &mut App) {
    for (width, height) in [(80, 24), (120, 40), (164, 46)] {
        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        term.draw(|f| ui::draw_frame(f, app)).unwrap();
        let buffer = term.backend().buffer();
        println!("=== capture {name}-{width}x{height} ===");
        for y in 0..height {
            let row: String = (0..width).map(|x| buffer[(x, y)].symbol()).collect();
            println!("{}", row.trim_end());
        }
        println!("=== end ===");
    }
}

/// Every state of the leaf at 80x24, 120x40 and 164x46, through the real
/// frame.
#[tokio::test]
async fn captures_of_every_state() {
    let off = AgentAccessStatus {
        enabled: false,
        ..access_status()
    };
    capture("agents-access-off", &mut agents_with(Some(off.clone())));
    capture("agents-access-unknown", &mut agents_with(None));
    let none = AgentAccessStatus {
        credentials: Vec::new(),
        ..two_agents()
    };
    capture("agents-on-0-agents", &mut agents_with(Some(none)));
    let mut one = two_agents();
    one.credentials.truncate(1);
    capture("agents-on-1-agent", &mut agents_with(Some(one)));
    capture("agents-on-2-agents", &mut agents_with(Some(two_agents())));
    let mut app = agents_with(Some(two_agents()));
    press(&mut app, KeyCode::Down).await;
    capture("agents-selected-changer", &mut app);
    press(&mut app, KeyCode::Right).await;
    capture("agents-side-card-focused", &mut app);
    // The Agent access card, on and with no status.
    let mut app = agents_with(Some(two_agents()));
    press(&mut app, KeyCode::Char('o')).await;
    capture("agents-access-card", &mut app);
    let mut app = agents_with(None);
    press(&mut app, KeyCode::Char('o')).await;
    capture("agents-access-card-unknown", &mut app);
    // Each form and each confirm.
    for (name, keys) in [
        ("agents-form-new-agent", vec![KeyCode::Char('a')]),
        ("agents-form-level", vec![KeyCode::Enter]),
        (
            "agents-form-address",
            vec![KeyCode::Char('o'), KeyCode::Char('l')],
        ),
        (
            "agents-form-certificate",
            vec![KeyCode::Char('o'), KeyCode::Char('c')],
        ),
        ("agents-confirm-revoke", vec![KeyCode::Char('d')]),
        ("agents-confirm-regenerate-token", vec![KeyCode::Char('t')]),
        (
            "agents-confirm-turn-off",
            vec![KeyCode::Char('o'), KeyCode::Char('o')],
        ),
    ] {
        let mut app = agents_with(Some(two_agents()));
        app.agents.selected_id = Some("id-changer".into());
        for code in keys {
            press(&mut app, code).await;
        }
        capture(name, &mut app);
    }
    let mut app = agents_with(Some(two_agents()));
    app.agents.selected_id = Some("id-changer".into());
    press(&mut app, KeyCode::Enter).await;
    press(&mut app, KeyCode::Right).await;
    save(&mut app).await;
    capture("agents-confirm-level", &mut app);
    let mut app = agents_with(Some(two_agents()));
    press(&mut app, KeyCode::Char('o')).await;
    press(&mut app, KeyCode::Char('c')).await;
    save(&mut app).await;
    capture("agents-confirm-certificate", &mut app);
    let mut app = agents_with(Some(off));
    press(&mut app, KeyCode::Char('o')).await;
    capture("agents-form-set-up", &mut app);
    let mut app = agents_with(Some(two_agents()));
    app.agents.access.result = vec![
        "Revoked credential reader.".into(),
        "warning: the daemon is not running; the change applies when it starts".into(),
    ];
    capture("agents-result", &mut app);

    // The list with waiting plans on one agent, its details and its
    // approvals with 0, 1 and 3 plans, the journal, the reject question and
    // the approval dialog.
    let mut app = agents_with(Some(two_agents()));
    app.agent.page = Some(AgentPendingPage {
        plans: vec![plan_of("p1", "changer"), plan_of("p2", "changer")],
        notices: Vec::new(),
    });
    capture("agents-list-waiting-on-one", &mut app);
    press(&mut app, KeyCode::Down).await;
    press(&mut app, KeyCode::Right).await;
    capture("agents-details-focused", &mut app);
    let plans: Vec<PendingPlan> = ["p1", "p2", "p3"].into_iter().map(plan).collect();
    for count in [0, 1, 3] {
        let mut app = app_on(Leaf::Agents, plans[..count].to_vec());
        capture(&format!("agents-leaf-{count}-waiting"), &mut app);
        press(&mut app, KeyCode::Char('A')).await;
        capture(&format!("agents-approvals-{count}-plans"), &mut app);
    }
    let previewed: Vec<PendingPlan> = (1..=3).map(|n| described(&format!("p{n}"), n)).collect();
    for count in [1, 2, 3] {
        let mut app = app_on(Leaf::Agents, previewed[..count].to_vec());
        press(&mut app, KeyCode::Char('A')).await;
        capture(&format!("agents-approvals-preview-{count}-plans"), &mut app);
        if count > 1 {
            press(&mut app, KeyCode::Down).await;
            capture(
                &format!("agents-approvals-preview-{count}-plans-down"),
                &mut app,
            );
        }
    }
    let mut app = app_on(Leaf::Agents, plans.clone());
    press(&mut app, KeyCode::Char('A')).await;
    press(&mut app, KeyCode::Char('j')).await;
    capture("agents-approvals-journal", &mut app);
    press(&mut app, KeyCode::Char('j')).await;
    press(&mut app, KeyCode::Char('d')).await;
    capture("agents-approvals-reject", &mut app);
    let mut app = app_on(Leaf::Agents, plans.clone());
    app.agents.activity.focus = true;
    app.agents.activity.dialog = Some(crate::tui::agent_activity::ApprovalDialog::new(
        plans[0].clone(),
    ));
    capture("agents-approvals-dialog", &mut app);
}

/// Two agents with plans waiting, the approvals with the focus, then a long
/// plan open, the reject question and a result, through the real frame. A
/// test of its own: one more state in the one above overflows its stack.
#[tokio::test]
async fn captures_of_two_agents_with_plans() {
    let mut app = agents_with(Some(two_agents()));
    app.agent.page = Some(AgentPendingPage {
        plans: vec![
            long_plan("p1"),
            plan_of("p2", "changer"),
            plan_of("p3", "reader"),
        ],
        notices: Vec::new(),
    });
    capture("agents-two-agents-waiting", &mut app);
    press(&mut app, KeyCode::Char('A')).await;
    capture("agents-two-agents-approvals", &mut app);
    let plan = app.agent.page.as_ref().unwrap().plans[0].clone();
    app.agents.activity.dialog = Some(crate::tui::agent_activity::ApprovalDialog::new(plan));
    capture("agents-two-agents-dialog", &mut app);
    app.agents.activity.dialog = None;
    press(&mut app, KeyCode::Char('d')).await;
    capture("agents-two-agents-reject", &mut app);
    press(&mut app, KeyCode::Esc).await;
    app.agents.activity.result = vec!["Rejected plan p1 from agent changer.".into()];
    capture("agents-two-agents-result", &mut app);
}

/// The row of leaves from the frame: the one that names Labels and Settings.
fn leaf_row(screen: &[String]) -> String {
    screen
        .iter()
        .find(|row| row.contains("LABELS") && row.contains("SETTINGS"))
        .unwrap_or_else(|| panic!("no leaf row: {screen:#?}"))
        .clone()
}

/// The leaf row reads plain AGENTS whatever waits: the header and the
/// dashboard signal waiting plans.
#[test]
fn the_leaf_row_says_agents_with_no_count() {
    let two: Vec<PendingPlan> = ["p1", "p2"].into_iter().map(plan).collect();
    for leaf in [Leaf::Agents, Leaf::Settings] {
        for (width, height) in [(80, 24), (120, 40)] {
            let mut app = app_on(leaf, two.clone());
            let row = leaf_row(&rows(&mut app, width, height));
            assert!(
                row.contains("AGENTS") && !row.contains("AGENTS ("),
                "{leaf:?} {width}: {row}"
            );
        }
    }
}

/// No third bar: the leaf is title, list, details over approvals and
/// footer, as Nodes is; while access is on and served it says nothing of it.
#[test]
fn the_leaf_has_no_part_strip_and_no_access_box() {
    for (width, height) in [(80, 24), (120, 40)] {
        let mut app = agents_with(Some(two_agents()));
        let screen = rows(&mut app, width, height);
        let text = screen.join("\n");
        assert!(!text.contains("ACTIVITY"), "{width}x{height}:\n{text}");
        for gone in [
            "AGENT ACCESS",
            "Fingerprint",
            "Allow from",
            "valid until",
            "Agent access on",
        ] {
            assert!(!text.contains(gone), "{gone} at {width}x{height}:\n{text}");
        }
    }
    // Served or not, unknown or off: one warning that says what to do.
    let mut unserved = two_agents();
    unserved.serving = Some(false);
    for (access, said) in [
        (Some(unserved), "not served: agents cannot connect"),
        (None, "Agent access status unavailable"),
        (
            Some(AgentAccessStatus {
                enabled: false,
                ..access_status()
            }),
            "Press o to set it up.",
        ),
    ] {
        let text = rows(&mut agents_with(access), 80, 24).join("\n");
        assert!(text.contains(said), "{said}: {text}");
    }
}

/// Tab is the plain leaf cycle: it never stops twice in this leaf.
#[tokio::test]
async fn tab_is_the_plain_leaf_cycle() {
    let mut app = agents_with(Some(two_agents()));
    press(&mut app, KeyCode::Tab).await;
    assert_eq!(app.active_leaf, Leaf::Agents.next());
    press(&mut app, KeyCode::BackTab).await;
    assert_eq!(app.active_leaf, Leaf::Agents);
    press(&mut app, KeyCode::BackTab).await;
    assert_eq!(app.active_leaf, Leaf::Agents.prev());
}

/// No Approvals card is left: `A` goes to the approvals under the details
/// and Esc back to the list; `o` opens the Agent access card with the
/// details and its actions.
#[tokio::test]
async fn approvals_are_a_section_and_agent_access_a_card() {
    let mut app = app_on(Leaf::Agents, vec![plan("p1")]);
    press(&mut app, KeyCode::Char('A')).await;
    let text = rows(&mut app, 80, 24).join("\n");
    assert!(
        text.contains("APPROVALS") && text.contains("plan p1") && text.contains("AGENT DETAILS"),
        "{text}"
    );
    assert!(
        !crate::tui::tabs::agents::modal_open(&app),
        "a section, not a card"
    );
    press(&mut app, KeyCode::Esc).await;
    let text = rows(&mut app, 80, 24).join("\n");
    assert!(!text.contains("plan p1"), "{text}");

    let mut app = agents_with(Some(two_agents()));
    press(&mut app, KeyCode::Char('o')).await;
    for (width, height) in [(80, 24), (120, 40)] {
        let screen = rows(&mut app, width, height);
        let text = screen.join("\n");
        for needle in [
            "AGENT ACCESS",
            "https://127.0.0.1:8443/mcp",
            "10.0.0.0/24",
            "generated certificate, valid until 2027-01-01",
            "Turn off (o)",
            "Address (l)",
            "New certificate (c)",
        ] {
            assert!(
                text.contains(needle),
                "{needle} at {width}x{height}:\n{text}"
            );
        }
        assert!(
            screen
                .iter()
                .any(|row| row.split('\u{2502}').any(|cell| cell.trim() == FINGERPRINT)),
            "the whole fingerprint on a row at {width}x{height}:\n{text}"
        );
    }
    assert!(app.agents.access.confirm.is_none(), "o opened no question");
    press(&mut app, KeyCode::Esc).await;
    assert!(!rows(&mut app, 80, 24).join("\n").contains("Turn off (o)"));
}

/// The titles of the three columns, left to right.
const TITLES: [&str; 3] = ["AGENTS", "AGENT DETAILS", "APPROVALS"];

/// The first row of `screen` that holds each of `titles`, in their order
/// from the left.
fn titles_side_by_side(screen: &[String], titles: &[&str]) -> Option<usize> {
    screen.iter().position(|row| {
        let mut from = 0;
        titles.iter().all(|title| match row[from..].find(title) {
            Some(at) => {
                from += at + title.len();
                true
            }
            None => false,
        })
    })
}

/// The row of the approvals' title under the details: the one that names
/// APPROVALS and is not the list's heading.
fn approvals_title(screen: &[String]) -> Option<usize> {
    screen
        .iter()
        .position(|row| row.contains("APPROVALS") && !row.contains("LEVEL"))
}

/// With no agent, the hint to add one wraps in the narrowest list.
#[tokio::test]
async fn the_hint_to_add_the_first_agent_wraps_in_the_narrowest_list() {
    let mut app = agents_with(Some(AgentAccessStatus {
        credentials: Vec::new(),
        ..two_agents()
    }));
    let screen = rows(&mut app, 120, 40);
    let words = list_words(&screen, 120);
    assert!(
        words.contains("No agent yet: press a to add the first one."),
        "{}",
        screen.join("\n")
    );
}

/// The warnings over the narrowest list keep their tail: why agents only
/// read here, and the names of the agents left out.
#[tokio::test]
async fn the_access_warnings_keep_their_tail_in_the_narrowest_list() {
    for enabled in [true, false] {
        let mut app = agents_with(Some(AgentAccessStatus {
            read_only: true,
            enabled,
            disabled: vec!["gone".into()],
            ..two_agents()
        }));
        let screen = rows(&mut app, 120, 40);
        let words = list_words(&screen, 120);
        let text = screen.join("\n");
        for needle in ["they cannot change policy", "refused: gone"] {
            assert!(words.contains(needle), "{needle}, on {enabled}:\n{text}");
        }
        assert!(text.contains("changer"), "the agents stay listed:\n{text}");
    }
}

/// A detail value too long for its column wraps at its words, and the rows
/// after the first sit under the value, never under the label.
#[tokio::test]
async fn a_detail_value_wraps_at_its_words_under_its_column() {
    let mut app = agents_with(Some(two_agents()));
    let screen = rows(&mut app, 120, 40);
    let text = screen.join("\n");
    let column = |row: &str, needle: &str| row.find(needle).map(|at| row[..at].chars().count());
    for (label, first, rest) in [
        ("Query log", "yes: it reads", "query-log rows"),
        (
            "CLI name",
            "credential \u{b7}",
            "warden credential \u{2026}",
        ),
    ] {
        let (x, y) = cell_of(&screen, label).unwrap_or_else(|| panic!("{label}:\n{text}"));
        let y = usize::from(y);
        let value = column(&screen[y], first).unwrap_or_else(|| panic!("{first}:\n{text}"));
        let next: Vec<char> = screen[y + 1].chars().collect();
        assert!(
            next[usize::from(x)..value].iter().all(|c| *c == ' '),
            "{label}: the next row starts under the label:\n{text}"
        );
        let tail: String = next[value..].iter().collect();
        assert!(tail.starts_with(rest), "{label}: {tail:?}\n{text}");
    }
}

/// The three columns tile the leaf, each sharing an edge cell with the
/// next: the side cards take their room first, then the list its five
/// columns and its names.
#[test]
fn three_columns_tile_the_leaf() {
    use ratatui::layout::Rect;
    assert_eq!(super::three_columns(Rect::new(0, 6, 119, 30)), None);
    for (width, want) in [
        (120, [39, 39, 44]),
        (125, [39, 44, 44]),
        (160, [52, 55, 55]),
        (164, [56, 55, 55]),
        (200, [71, 65, 66]),
    ] {
        let [list, details, approvals] = super::three_columns(Rect::new(0, 6, width, 30)).unwrap();
        assert_eq!(
            [list.width, details.width, approvals.width],
            want,
            "{width}"
        );
        assert_eq!(details.x, list.right() - 1, "{width}");
        assert_eq!(approvals.x, details.right() - 1, "{width}");
        assert_eq!(approvals.right(), width, "{width}");
    }
}

/// From 120 columns the list, the details and the approvals are three
/// columns side by side, the list dropping Last used, then Query log, to
/// leave the side cards their room; at 116 to 119 the details are over the
/// approvals beside the list; at 80 the list is alone.
#[test]
fn three_columns_from_120_two_below_and_the_list_alone_at_80() {
    let columns = ["APPROVALS", "AGENT", "LEVEL", "QUERY LOG", "LAST USED"];
    for (width, height, shown) in [
        (120, 40, 3),
        (125, 36, 3),
        (160, 46, 4),
        (164, 46, 4),
        (200, 46, 5),
    ] {
        let mut app = agents_with(Some(two_agents()));
        let screen = rows(&mut app, width, height);
        let text = screen.join("\n");
        let titles = titles_side_by_side(&screen, &TITLES)
            .unwrap_or_else(|| panic!("three columns at {width}x{height}:\n{text}"));
        // The narrowest list still says whole what each agent has.
        assert!(
            text.contains("2 agents \u{b7} each with its own key"),
            "the list subtitle at {width}x{height}:\n{text}"
        );
        assert_eq!(
            approvals_title(&screen[titles + 1..]),
            None,
            "no approvals under the details at {width}x{height}:\n{text}"
        );
        let heading = screen
            .iter()
            .find(|row| row.contains("APPROVALS") && row.contains("LEVEL"))
            .unwrap_or_else(|| panic!("no heading at {width}x{height}:\n{text}"));
        for (at, column) in columns.iter().enumerate() {
            assert_eq!(
                heading.contains(column),
                at < shown,
                "{column} at {width}x{height}: {heading}"
            );
        }
    }
    for (width, height) in [(116, 30), (119, 40)] {
        let mut app = agents_with(Some(two_agents()));
        let screen = rows(&mut app, width, height);
        let text = screen.join("\n");
        assert_eq!(
            titles_side_by_side(&screen, &TITLES),
            None,
            "{width}x{height}:\n{text}"
        );
        let details = titles_side_by_side(&screen, &TITLES[..2])
            .unwrap_or_else(|| panic!("the details beside the list at {width}x{height}:\n{text}"));
        let approvals = approvals_title(&screen)
            .unwrap_or_else(|| panic!("the approvals at {width}x{height}:\n{text}"));
        assert!(details < approvals, "stacked at {width}x{height}:\n{text}");
    }
    let mut app = agents_with(Some(two_agents()));
    let text = rows(&mut app, 80, 24).join("\n");
    assert!(!text.contains("AGENT DETAILS"), "{text}");
}

/// → goes from the list to the details and on to the approvals, ← back one
/// step at a time, Esc from the approvals to the list, and Tab stays the
/// leaf cycle, whatever the layout.
#[tokio::test]
async fn right_walks_to_the_details_then_the_approvals_and_left_walks_back() {
    let at = |app: &App| {
        (
            crate::tui::detail_panel::focused(app, Leaf::Agents),
            crate::tui::tabs::agents::approvals_focused(app),
        )
    };
    for (width, height) in [(164, 46), (120, 40), (116, 30), (80, 24)] {
        let mut app = app_on(Leaf::Agents, vec![plan("p1"), plan("p2")]);
        rows(&mut app, width, height);
        assert_eq!(at(&app), (false, false), "{width}x{height}");
        for (code, want) in [
            (KeyCode::Right, (true, false)),
            (KeyCode::Right, (true, true)),
            (KeyCode::Down, (true, true)),
            (KeyCode::Left, (true, false)),
            (KeyCode::Left, (false, false)),
            (KeyCode::Right, (true, false)),
            (KeyCode::Right, (true, true)),
            (KeyCode::Esc, (false, false)),
        ] {
            press(&mut app, code).await;
            rows(&mut app, width, height);
            assert_eq!(at(&app), want, "{code:?} at {width}x{height}");
            if code == KeyCode::Down {
                assert_eq!(
                    crate::tui::agent_activity::selected_plan(&app).as_deref(),
                    Some("p2"),
                    "{width}x{height}"
                );
            }
        }
        press(&mut app, KeyCode::Right).await;
        press(&mut app, KeyCode::Right).await;
        assert_eq!(at(&app), (true, true), "{width}x{height}");
        press(&mut app, KeyCode::Tab).await;
        assert_eq!(app.active_leaf, Leaf::Agents.next(), "{width}x{height}");
    }
}

/// Each of the three columns takes its own clicks: a row of the list
/// selects its agent, the details' buttons are their keys, a plan of the
/// approvals takes the highlight and their buttons are their keys.
#[tokio::test]
async fn each_of_the_three_columns_takes_its_clicks() {
    for (width, height) in [(120, 40), (164, 46)] {
        let mut app = agents_with(Some(two_agents()));
        app.agent.page = Some(AgentPendingPage {
            plans: vec![plan_of("p1", "changer"), plan_of("p2", "changer")],
            notices: Vec::new(),
        });
        let screen = rows(&mut app, width, height);
        assert!(
            titles_side_by_side(&screen, &TITLES).is_some(),
            "{width}x{height}:\n{}",
            screen.join("\n")
        );
        let row = screen
            .iter()
            .position(|row| row.contains("changer") && row.contains("Ask for approval"))
            .expect("the changer row");
        app.mouse.clear_last_press();
        click_at(&mut app, 4, u16::try_from(row).unwrap()).await;
        assert_eq!(app.agents.selected_id.as_deref(), Some("id-changer"));
        click(&mut app, width, height, "Regenerate token (t)").await;
        assert!(
            app.agents.access.confirm.is_some(),
            "the token button at {width}x{height}"
        );
        press(&mut app, KeyCode::Esc).await;
        assert!(app.agents.access.confirm.is_none());
        click(&mut app, width, height, "Approvals \u{b7} 2 waiting (w)").await;
        assert!(
            crate::tui::tabs::agents::approvals_focused(&app),
            "{width}x{height}"
        );
        click(&mut app, width, height, "plan p2,").await;
        assert_eq!(
            crate::tui::agent_activity::selected_plan(&app).as_deref(),
            Some("p2"),
            "{width}x{height}"
        );
        assert!(crate::tui::tabs::agents::approvals_focused(&app));
        click(&mut app, width, height, "Reject (d)").await;
        let reject = app
            .agents
            .activity
            .reject
            .as_ref()
            .unwrap_or_else(|| panic!("the reject question at {width}x{height}"));
        assert!(!reject.primary, "on Cancel at {width}x{height}");
        press(&mut app, KeyCode::Esc).await;
        assert!(app.agents.activity.reject.is_none());
        click(&mut app, width, height, "Journal (j)").await;
        assert_eq!(
            format!("{:?}", app.agents.activity.part),
            "Journal",
            "{width}x{height}"
        );
    }
}

/// Plan `id` of `changer` of [`two_agents`] with 150 lines: longer than any
/// frame.
fn long_plan(id: &str) -> PendingPlan {
    PendingPlan {
        lines: (1..=150)
            .map(|n| format!("line {n:03} of the plan"))
            .collect(),
        ..plan_of(id, "changer")
    }
}

/// The plan rows of the dialog on `screen`.
fn plan_rows_shown(screen: &[String]) -> usize {
    screen
        .iter()
        .filter(|row| row.contains(" of the plan"))
        .count()
}

/// The approval dialog is a house modal centred over the leaf: at 120x40
/// and 164x46 the three columns' titles and the list's left edge stay in
/// view around it, and a click there does nothing; at 80x24 it may fill the
/// content area and keeps the plan rows a long request leaves.
#[tokio::test]
async fn the_dialog_is_a_centred_modal_over_the_leaf() {
    for (width, height) in [(120, 40), (164, 46)] {
        let mut app = agents_with(Some(two_agents()));
        app.agent.page = Some(AgentPendingPage {
            plans: vec![long_plan("p1"), plan_of("p2", "changer")],
            notices: Vec::new(),
        });
        press(&mut app, KeyCode::Char('A')).await;
        assert_eq!(app.agents.selected_id.as_deref(), Some("id-changer"));
        let leaf = rows(&mut app, width, height);
        let reader = leaf
            .iter()
            .position(|row| row.contains("reader") && row.contains("Read only"))
            .expect("the reader row");
        let plan = app.agent.page.as_ref().unwrap().plans[0].clone();
        app.agents.activity.dialog = Some(crate::tui::agent_activity::ApprovalDialog::new(plan));
        let screen = rows(&mut app, width, height);
        let text = screen.join("\n");
        let titles = titles_side_by_side(&screen, &TITLES)
            .unwrap_or_else(|| panic!("the leaf around the dialog at {width}x{height}:\n{text}"));
        let (x, y) = cell_of(&screen, "APPROVE AGENT PLAN")
            .unwrap_or_else(|| panic!("the dialog at {width}x{height}:\n{text}"));
        assert!(usize::from(y) > titles, "{width}x{height}:\n{text}");
        assert!(
            x > 4,
            "the list's edge in view at {width}x{height}:\n{text}"
        );
        let edge = |row: &str| row.chars().take(4).collect::<String>();
        assert_eq!(
            edge(&screen[usize::from(y)]),
            edge(&leaf[usize::from(y)]),
            "the leaf beside the dialog at {width}x{height}:\n{text}"
        );
        assert!(text.contains("Credential now: changer"), "{text}");
        assert!(text.contains("Lines 1-"), "{text}");
        assert!(plan_rows_shown(&screen) >= 8, "{width}x{height}:\n{text}");
        // A click outside, on the list's row of another agent and on a
        // button of the details still in view, does nothing.
        app.mouse.clear_last_press();
        click_at(&mut app, 4, u16::try_from(reader).unwrap()).await;
        if let Some((x, y)) = cell_of(&screen, "Regenerate token (t)") {
            app.mouse.clear_last_press();
            click_at(&mut app, x + 1, y).await;
        }
        assert!(app.agents.activity.dialog.is_some(), "{width}x{height}");
        assert_eq!(app.agents.selected_id.as_deref(), Some("id-changer"));
        assert!(app.agents.access.confirm.is_none(), "{width}x{height}");
        assert!(crate::tui::tabs::agents::approvals_focused(&app));
    }
    // 80x24: the request of an agent with a long name wraps, and the plan
    // keeps its rows.
    let mut long = long_plan("p1");
    long.credential_name = "an-agent-with-a-very-long-name-".repeat(8);
    let mut app = app_on(Leaf::Agents, vec![long.clone()]);
    press(&mut app, KeyCode::Char('A')).await;
    app.agents.activity.dialog = Some(crate::tui::agent_activity::ApprovalDialog::new(long));
    let screen = rows(&mut app, 80, 24);
    let text = screen.join("\n");
    assert!(text.contains("APPROVE AGENT PLAN"), "{text}");
    assert!(plan_rows_shown(&screen) >= 8, "{text}");
    for needle in ["Lines 1-", "Approve (Enter)", "Close (Esc)"] {
        assert!(text.contains(needle), "{needle}:\n{text}");
    }
}

/// The reject question and a result are house modals centred over the
/// leaf, which stays in view around them when wide; a click outside does
/// nothing, and Esc closes them.
#[tokio::test]
async fn the_reject_question_and_a_result_are_centred_modals() {
    for (width, height) in [(120, 40), (164, 46), (80, 24)] {
        let mut app = app_on(Leaf::Agents, vec![plan("p1"), plan("p2")]);
        press(&mut app, KeyCode::Char('A')).await;
        press(&mut app, KeyCode::Char('d')).await;
        let screen = rows(&mut app, width, height);
        let text = screen.join("\n");
        let modal = 74.min(width);
        let (x, y) = cell_of(&screen, "REJECT AGENT PLAN")
            .unwrap_or_else(|| panic!("the question at {width}x{height}:\n{text}"));
        assert!(x >= (width - modal) / 2, "{width}x{height}:\n{text}");
        assert!(y > 3 && y < height - 3, "{width}x{height}:\n{text}");
        assert!(
            text.contains("Reject plan p1 from agent helper"),
            "{width}x{height}:\n{text}"
        );
        assert!(text.contains("Cancel") && text.contains("Reject"), "{text}");
        if width >= 120 {
            assert!(
                titles_side_by_side(&screen, &TITLES).is_some(),
                "the leaf around the question at {width}x{height}:\n{text}"
            );
        }
        for (column, row) in [(0, height - 2), (width - 1, 4)] {
            app.mouse.clear_last_press();
            click_at(&mut app, column, row).await;
        }
        assert!(
            app.agents.activity.reject.is_some(),
            "an outside click closed it at {width}x{height}"
        );
        press(&mut app, KeyCode::Esc).await;
        assert!(app.agents.activity.reject.is_none());
        assert!(crate::tui::tabs::agents::approvals_focused(&app));

        app.agents.activity.result = vec!["Rejected plan p1 from agent helper.".into()];
        let screen = rows(&mut app, width, height);
        let text = screen.join("\n");
        let (x, _) = cell_of(&screen, "Rejected plan p1 from agent helper.")
            .unwrap_or_else(|| panic!("the result at {width}x{height}:\n{text}"));
        assert!(x >= (width - modal) / 2, "{width}x{height}:\n{text}");
        assert!(text.contains("Done"), "{text}");
        if width >= 120 {
            assert!(
                titles_side_by_side(&screen, &TITLES).is_some(),
                "the leaf around the result at {width}x{height}:\n{text}"
            );
        }
        for (column, row) in [(0, height - 2), (width - 1, 4)] {
            app.mouse.clear_last_press();
            click_at(&mut app, column, row).await;
        }
        assert!(!app.agents.activity.result.is_empty(), "{width}x{height}");
        press(&mut app, KeyCode::Esc).await;
        assert!(app.agents.activity.result.is_empty(), "{width}x{height}");
    }
}

use super::*;
use crate::ipc::protocol::{AgentAccessStatus, AgentCredentialStatus};
use crate::tui::agent_state::tests::access_status;
use crate::tui::app::{DaemonStatus, Leaf};
use crate::tui::ipc_poller::IpcPoller;
use crate::tui::ui;
use ratatui::{backend::TestBackend, Terminal};

mod writes;

const FINGERPRINT: &str = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56a1b2";

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

pub(crate) fn credential(name: &str) -> AgentCredentialStatus {
    AgentCredentialStatus {
        name: name.into(),
        id: format!("id-{name}"),
        level: "read-only".into(),
        logs: false,
        expires: None,
        expired: false,
        expires_in_days: None,
        last_used: None,
        peer: None,
        client_name: None,
        client_version: None,
    }
}

/// On, a generated certificate with a fingerprint, two credentials: one reads
/// query-log rows, one is expired.
fn full_access() -> AgentAccessStatus {
    let mut helper = credential("helper");
    helper.logs = true;
    helper.last_used = Some("2026-11-12T10:30:00Z".into());
    helper.peer = Some("10.0.0.5".into());
    helper.client_name = Some("claude-code".into());
    helper.client_version = Some("2.1.0".into());
    let mut old = credential("old-agent");
    old.level = "ask-for-approval".into();
    old.expires = Some("2026-10-01".into());
    old.expired = true;
    AgentAccessStatus {
        fingerprint: Some(FINGERPRINT.into()),
        cert_not_after_unix: Some(1_798_761_600),
        allow_from: vec!["10.0.0.0/24".into()],
        credentials: vec![helper, old],
        usage_as_of: Some("2026-11-12T10:31:00Z".into()),
        ..access_status()
    }
}

/// The Agents part of Configuration › Agents, with `access` as the
/// daemon's agent status.
fn app_with(access: Option<AgentAccessStatus>) -> App {
    let mut app = App::known_standalone_for_test();
    app.active_leaf = Leaf::Agents;
    app.daemon_status = Some(DaemonStatus {
        agent_access: access,
        ..Default::default()
    });
    app
}

fn open_panel(access: Option<AgentAccessStatus>) -> App {
    app_with(access)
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

fn frame(app: &mut App, width: u16, height: u16) -> String {
    rows(app, width, height).join("\n")
}

fn poller() -> (tempfile::TempDir, IpcPoller) {
    let temp = tempfile::tempdir().unwrap();
    let poller = IpcPoller::new(&temp.path().join("absent.sock"));
    (temp, poller)
}

async fn settings_key(app: &mut App, code: KeyCode) {
    let (temp, poller) = poller();
    crate::tui::handle_settings_key(app, key(code), &poller, &temp.path().join("config.toml"))
        .await;
}

/// The key through the same entry point the event loop uses.
async fn press(app: &mut App, code: KeyCode, modifiers: KeyModifiers) -> bool {
    let (temp, poller) = poller();
    crate::tui::handle_key(
        app,
        KeyEvent::new(code, modifiers),
        &poller,
        &temp.path().join("config.toml"),
    )
    .await
}

fn capture(name: &str, app: &mut App, width: u16, height: u16) {
    println!("=== capture {name}-{width}x{height} ===");
    for row in rows(app, width, height) {
        println!("{}", row.trim_end());
    }
    println!("=== end ===");
}

#[tokio::test]
async fn end_selects_the_last_settings_item() {
    let mut app = app_with(None);
    app.active_leaf = Leaf::Settings;
    let last = crate::tui::tabs::settings::ITEMS.len() - 1;
    settings_key(&mut app, KeyCode::End).await;
    assert_eq!(app.settings.selected, last);
    settings_key(&mut app, KeyCode::Down).await;
    assert_eq!(app.settings.selected, last, "Down stops at the last item");
}

#[test]
fn settings_no_longer_lists_the_agent_screens() {
    for (width, height) in [(80, 24), (125, 36)] {
        let mut app = app_with(None);
        app.active_leaf = Leaf::Settings;
        let text = frame(&mut app, width, height);
        for title in ["Tracking", "Backup", "Restore"] {
            assert!(text.contains(title), "{title} at {width}x{height}:\n{text}");
        }
        assert!(!text.contains("Agent access"), "{width}x{height}:\n{text}");
        assert!(
            !text.contains("Agent activity"),
            "{width}x{height}:\n{text}"
        );
    }
}

/// Settings `a` leads to the leaf and `A` to the approvals of its first
/// agent with a plan waiting, and each says so.
#[tokio::test]
async fn settings_a_and_shift_a_go_to_the_agents_leaf() {
    use crate::tui::tabs::agents::{ACCESS_MOVED, ACTIVITY_MOVED};
    for (letter, card, said) in [('a', false, ACCESS_MOVED), ('A', true, ACTIVITY_MOVED)] {
        let mut app = app_with(Some(full_access()));
        app.active_leaf = Leaf::Settings;
        assert!(!press(&mut app, KeyCode::Char(letter), KeyModifiers::NONE).await);
        assert_eq!(app.active_leaf, Leaf::Agents, "{letter}");
        assert_eq!(app.agents.activity.focus, card, "{letter}");
        assert_eq!(
            app.last_status.as_ref().map(|status| status.text.as_str()),
            Some(said)
        );
        assert!(!app.agents.access.is_open() && !app.agents.access_card);
    }
}

/// With nothing open the leaf is a leaf like any other: the global keys
/// work, Tab goes on to the next leaf, and `q` quits.
#[tokio::test]
async fn the_leaf_lets_the_global_keys_through() {
    let mut app = open_panel(Some(full_access()));
    assert!(!press(&mut app, KeyCode::Char('p'), KeyModifiers::NONE).await);
    assert!(app.paused, "p paused");
    assert!(!press(&mut app, KeyCode::Char('?'), KeyModifiers::NONE).await);
    assert!(app.show_help, "? opened help");
    let mut app = open_panel(Some(full_access()));
    assert!(!press(&mut app, KeyCode::Char('S'), KeyModifiers::NONE).await);
    assert!(app.resolver_modal.is_some(), "S opened the resolver");
    for (code, leaf) in [
        (KeyCode::Char('1'), Leaf::Dashboard),
        (KeyCode::Char('5'), Leaf::Labels),
    ] {
        let mut app = open_panel(Some(full_access()));
        assert!(!press(&mut app, code, KeyModifiers::NONE).await);
        assert_eq!(app.active_leaf, leaf, "{code:?}");
    }
    let mut app = open_panel(Some(full_access()));
    assert!(!press(&mut app, KeyCode::Char('g'), KeyModifiers::NONE).await);
    assert!(app.pending_goto, "g armed the jump");
    assert!(!press(&mut app, KeyCode::Char('e'), KeyModifiers::NONE).await);
    assert_eq!(app.active_leaf, Leaf::Settings);
    let mut app = open_panel(Some(full_access()));
    assert!(!press(&mut app, KeyCode::Tab, KeyModifiers::NONE).await);
    assert_eq!(app.active_leaf, Leaf::Agents.next());
    let mut app = open_panel(Some(full_access()));
    assert!(press(&mut app, KeyCode::Char('q'), KeyModifiers::NONE).await);
    let mut app = open_panel(Some(full_access()));
    assert!(press(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL).await);
}

/// The keys every leaf binds globally: what is open must own each of them.
pub(crate) const GLOBAL_KEYS: [KeyCode; 12] = [
    KeyCode::Tab,
    KeyCode::BackTab,
    KeyCode::Char('1'),
    KeyCode::Char('2'),
    KeyCode::Char('3'),
    KeyCode::Char('4'),
    KeyCode::Char('5'),
    KeyCode::Char('g'),
    KeyCode::Char('r'),
    KeyCode::Char('S'),
    KeyCode::Char('?'),
    KeyCode::Char('p'),
];

/// A form, a confirm, a result or the Agent access card owns every key;
/// only a form takes `q` as a letter.
#[tokio::test]
async fn a_form_a_confirm_a_result_or_the_card_owns_every_key_but_quit() {
    for open in ["form", "confirm", "result", "card"] {
        let mut app = open_panel(Some(full_access()));
        match open {
            "form" => assert!(!press(&mut app, KeyCode::Char('a'), KeyModifiers::NONE).await),
            "confirm" => assert!(!press(&mut app, KeyCode::Char('d'), KeyModifiers::NONE).await),
            "card" => assert!(!press(&mut app, KeyCode::Char('o'), KeyModifiers::NONE).await),
            _ => app.agents.access.result = vec!["done".into()],
        }
        assert!(
            crate::tui::tabs::agents::modal_open(&app),
            "{open} is not open"
        );
        let kind = |app: &App| {
            let panel = &app.agents.access;
            (
                panel.form.is_some(),
                panel.confirm.is_some(),
                panel.result.is_empty(),
                app.agents.access_card,
            )
        };
        let before = kind(&app);
        for code in GLOBAL_KEYS {
            assert!(!press(&mut app, code, KeyModifiers::NONE).await);
            assert_eq!(kind(&app), before, "{open}: {code:?} closed it");
            assert!(
                !app.show_help && !app.paused && !app.pending_goto,
                "{open}: {code:?} reached a global key"
            );
            assert!(app.resolver_modal.is_none(), "{open}: {code:?}");
            assert!(app.pending_action.is_none(), "{open}: {code:?}");
            assert_eq!(app.active_leaf, Leaf::Agents, "{open}: {code:?}");
        }
        let quits = app.agents.access.form.is_none();
        assert_eq!(
            press(&mut app, KeyCode::Char('q'), KeyModifiers::NONE).await,
            quits,
            "{open}"
        );
    }
}

#[tokio::test]
async fn the_leaf_and_its_card_show_on_off_address_fingerprint_and_credentials() {
    let mut app = open_panel(Some(full_access()));
    let text = frame(&mut app, 164, 46);
    for needle in ["helper", "old-agent", "yes: it reads query-log rows"] {
        assert!(text.contains(needle), "missing {needle}:\n{text}");
    }
    assert!(!text.contains("Agent access on"), "{text}");
    let text = frame(&mut app, 80, 24);
    // Last used as a time ago.
    for needle in ["helper", "old-agent", "yes", "d ago"] {
        assert!(text.contains(needle), "missing {needle} at 80x24:\n{text}");
    }
    // The access details are in the Agent access card.
    press(&mut app, KeyCode::Char('o'), KeyModifiers::NONE).await;
    let text = frame(&mut app, 164, 46);
    for needle in [
        "On",
        "https://127.0.0.1:8443/mcp",
        "10.0.0.0/24",
        "generated certificate, valid until 2027-01-01",
    ] {
        assert!(
            text.contains(needle),
            "missing {needle} in the card:\n{text}"
        );
    }
    let mut off = open_panel(Some(AgentAccessStatus {
        enabled: false,
        ..access_status()
    }));
    let text = frame(&mut off, 164, 46);
    assert!(text.contains("Agent access is off"), "{text}");
    assert!(
        !text.contains("Address") && !text.contains("Allow from"),
        "{text}"
    );
    assert!(
        text.contains("No agent yet: press a to add the first one."),
        "{text}"
    );
}

#[tokio::test]
async fn the_card_keeps_the_full_fingerprint_at_80_columns() {
    let mut app = open_panel(Some(full_access()));
    press(&mut app, KeyCode::Char('o'), KeyModifiers::NONE).await;
    let rows = rows(&mut app, 80, 24);
    assert!(
        rows.iter()
            .any(|row| row.split('\u{2502}').any(|cell| cell.trim() == FINGERPRINT)),
        "{}",
        rows.join("\n")
    );
}

#[test]
fn panel_on_a_secondary_says_read_only() {
    let mut app = open_panel(Some(AgentAccessStatus {
        read_only: true,
        ..full_access()
    }));
    let text = frame(&mut app, 80, 24);
    assert!(
        text.contains("Agents on this secondary can read only"),
        "{text}"
    );
    // The sentence wraps at 80 columns; its tail is whole on one row.
    assert!(text.contains("plans on the primary."), "{text}");
    assert_eq!(
        read_only_line(&app).unwrap(),
        "Agents on this secondary can read only; they cannot change policy. \
         Approve plans on the primary."
    );
    let mut primary = open_panel(Some(full_access()));
    assert!(!frame(&mut primary, 80, 24).contains("Agents on this secondary"));
}

#[cfg(feature = "cluster")]
#[test]
fn the_secondary_line_names_the_primary_when_known() {
    let mut app = app_with(Some(AgentAccessStatus {
        read_only: true,
        ..full_access()
    }));
    app.nodes_status = Some(crate::cluster::lifecycle::LifecycleStatus {
        primary_name: Some("pi-hole-1".into()),
        ..Default::default()
    });
    let line = read_only_line(&app).unwrap();
    assert!(line.ends_with("on the primary at pi-hole-1."), "{line}");
}

#[test]
fn panel_without_status_says_unavailable_not_off() {
    let mut app = open_panel(None);
    let text = frame(&mut app, 80, 24);
    assert!(text.contains("unavailable"), "{text}");
    assert!(!text.contains("Off"), "{text}");
    let mut no_daemon = App::known_standalone_for_test();
    no_daemon.active_leaf = Leaf::Agents;
    assert!(frame(&mut no_daemon, 80, 24).contains("unavailable"));
}

#[test]
fn panel_fits_80x24_and_80x32() {
    for height in [24, 32] {
        let mut app = open_panel(Some(full_access()));
        let rows = rows(&mut app, 80, height);
        let text = rows.join("\n");
        for needle in ["APPROVAL", "helper", "old-agent"] {
            assert!(text.contains(needle), "{needle} at 80x{height}:\n{text}");
        }
    }
}

#[test]
fn many_credentials_scroll_and_keep_the_header_and_close_row() {
    let credentials: Vec<_> = (1..=24)
        .map(|n| credential(&format!("agent-{n:02}")))
        .collect();
    let mut app = open_panel(Some(AgentAccessStatus {
        credentials,
        ..full_access()
    }));
    app.agents.selected_id = Some("id-agent-24".into());
    let text = frame(&mut app, 80, 24);
    assert!(text.contains("APPROVALS"), "header lost:\n{text}");
    assert!(text.contains("agent-24"), "focused row off screen:\n{text}");
    assert!(!text.contains("agent-01"), "window did not move:\n{text}");
    assert!(text.contains("a new"), "footer lost:\n{text}");
}

#[tokio::test]
async fn keys_move_the_selection_by_id() {
    let mut app = open_panel(Some(full_access()));
    let selected = |app: &App| focused(app).map(|credential| credential.name.clone());
    assert_eq!(selected(&app).as_deref(), Some("helper"));
    for (code, want) in [
        (KeyCode::Down, "old-agent"),
        (KeyCode::Down, "old-agent"),
        (KeyCode::Home, "helper"),
        (KeyCode::End, "old-agent"),
        (KeyCode::Up, "helper"),
    ] {
        press(&mut app, code, KeyModifiers::NONE).await;
        assert_eq!(selected(&app).as_deref(), Some(want), "{code:?}");
    }
    assert_eq!(app.agents.selected_id.as_deref(), Some("id-helper"));
}

#[test]
fn hostile_daemon_text_never_reaches_the_screen() {
    let mut bad = credential("evil\u{1b}[31mname");
    bad.client_name = Some("x\u{202e}y".into());
    let mut app = open_panel(Some(AgentAccessStatus {
        url: "https://h\u{1b}]0;t\u{7}/mcp".into(),
        credentials: vec![bad],
        disabled: vec!["gone\u{200f}".into()],
        ..full_access()
    }));
    let text = frame(&mut app, 125, 36);
    // The rows are joined with newlines, which are controls too.
    let bad: Vec<char> = rows(&mut app, 125, 36)
        .join("")
        .chars()
        .filter(|c| crate::tui::text::is_terminal_unsafe(*c))
        .collect();
    assert!(bad.is_empty(), "{bad:?}\n{text}");
}

#[test]
fn the_footer_fits_with_the_global_keys() {
    let mut app = open_panel(Some(full_access()));
    let mut term = Terminal::new(TestBackend::new(80, 1)).unwrap();
    term.draw(|f| ui::render_footer_for_test(f, f.area(), &app))
        .unwrap();
    let buf = term.backend().buffer();
    let line: String = (0..80).map(|x| buf[(x, 0)].symbol()).collect();
    assert!(
        line.contains("a new") && line.contains("d revoke") && line.contains("Tab"),
        "{line}"
    );
    assert!(!line.contains('\u{2026}'), "{line}");
    assert!(
        line.trim_end()
            .ends_with(concat!("v", env!("CARGO_PKG_VERSION"))),
        "{line}"
    );
    if let Some(DaemonStatus { agent_access, .. }) = app.daemon_status.as_mut() {
        *agent_access = None;
    }
    term.draw(|f| ui::render_footer_for_test(f, f.area(), &app))
        .unwrap();
    let buf = term.backend().buffer();
    let line: String = (0..80).map(|x| buf[(x, 0)].symbol()).collect();
    assert!(
        line.contains("o access") && !line.contains("revoke"),
        "{line}"
    );
}

/// Credentials are node-local: a secondary adds and revokes its own, so
/// the read-only policy gate does not block the keys of the leaf.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_secondary_keeps_the_keys_of_the_leaf() {
    let secondary = || {
        let mut app = app_with(Some(full_access()));
        app.nodes_status = Some(crate::cluster::lifecycle::LifecycleStatus {
            saved_role: crate::cluster::lifecycle::NodeRole::Secondary,
            active_role: Some(crate::cluster::lifecycle::NodeRole::Secondary),
            ..Default::default()
        });
        app
    };
    assert!(!crate::tui::nodes::policy_access(&secondary()).editable);
    for keys in [
        vec![KeyCode::Char('a')],
        vec![KeyCode::Char('d')],
        vec![KeyCode::Char('o'), KeyCode::Char('c')],
        vec![KeyCode::Char('o'), KeyCode::Char('o')],
    ] {
        let mut app = secondary();
        for code in &keys {
            press(&mut app, *code, KeyModifiers::NONE).await;
        }
        let panel = &app.agents.access;
        assert!(
            panel.form.is_some() || panel.confirm.is_some(),
            "{keys:?} opened nothing on a secondary"
        );
    }
}

#[test]
fn captures() {
    let mut on = open_panel(Some(full_access()));
    let mut off = open_panel(Some(AgentAccessStatus {
        enabled: false,
        ..access_status()
    }));
    let mut secondary = open_panel(Some(AgentAccessStatus {
        read_only: true,
        ..full_access()
    }));
    for (width, height) in [(80, 24), (80, 32)] {
        capture("agent-panel-on", &mut on, width, height);
        capture("agent-panel-off", &mut off, width, height);
        capture("agent-panel-secondary", &mut secondary, width, height);
    }
}

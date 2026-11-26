//! The writes the panel makes, end to end: keys in, the job pumped through
//! the loop's own `apply_job_result`, and the CLI function's result on screen.

use std::time::Duration;

use super::*;
use crate::cli::commands::agent::{cert, firewall, setup, ALREADY_OFF, DISABLED, ENABLE_UNTIL};
use crate::cli::commands::credential::{failure_text, reload_lines, Applied};
use crate::config::write_lock::AGENT_TLS_DIR;
use crate::mcp::credential::Level;
use crate::tui::agent_access::forms::{Act, Id, Kind, Value};
use crate::tui::agent_access::jobs;
use crate::tui::agent_access::jobs::OLD_TOKEN;
use crate::tui::agent_access::secret::{
    self, osc52, CLIPBOARD, COPIED, COPIED_SURE, COPIED_SURE_WRAPPED, MODAL_W, NEW_TOKEN_PLUGIN,
    QUIT_WARNING, SAVE_STEPS, SECRET_LINE, SELECT, SENT, SURE, WRAPPED,
};
use crate::tui::app::UiJob;

mod credentials;

/// What a host with Warden installed starts from: a listener address, no
/// agent access.
const CONFIG: &str = r#"schema_version = 5

[server]
listen = "127.0.0.1:15353"
default_profile = "default"

[api]
listen = "127.0.0.1:8053"
rate_limit_per_minute = 120

[profiles.default]
display_name = "Default"

[upstream]
servers = ["192.0.2.1:53"]
"#;

fn now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

/// A loopback port nothing listens on just now.
fn free_loopback() -> std::net::SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn off() -> AgentAccessStatus {
    AgentAccessStatus {
        enabled: false,
        ..access_status()
    }
}

/// On at `listen`, with the credential `turn_on` makes.
fn on(listen: std::net::SocketAddr) -> AgentAccessStatus {
    AgentAccessStatus {
        listen: listen.to_string(),
        url: format!("http://{listen}/mcp"),
        tls: "plain".into(),
        credentials: vec![credential("agent")],
        ..access_status()
    }
}

/// Everything a key can reach: the app, the config tree it writes, and the
/// jobs' channel.
struct Host {
    tree: cert::tests::Tree,
    app: App,
    rx: tokio::sync::mpsc::UnboundedReceiver<UiJob>,
}

impl Host {
    fn new(access: Option<AgentAccessStatus>) -> Self {
        Self::with(cert::tests::tree(CONFIG), access)
    }

    fn with(tree: cert::tests::Tree, access: Option<AgentAccessStatus>) -> Self {
        let mut app = open_panel(access);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        app.job_tx = Some(tx);
        app.pid_file = tree.state.join("warden.pid");
        Self { tree, app, rx }
    }

    async fn chord(&mut self, code: KeyCode, modifiers: KeyModifiers) -> bool {
        let (_temp, poller) = poller();
        crate::tui::handle_key(
            &mut self.app,
            KeyEvent::new(code, modifiers),
            &poller,
            &self.tree.master,
        )
        .await
    }

    async fn key(&mut self, code: KeyCode) -> bool {
        self.chord(code, KeyModifiers::NONE).await
    }

    async fn typed(&mut self, text: &str) {
        for c in text.chars() {
            self.key(KeyCode::Char(c)).await;
        }
    }

    async fn submit(&mut self) {
        self.chord(KeyCode::Char('s'), KeyModifiers::CONTROL).await;
    }

    /// Apply every finished job until none is pending, the reload of a write
    /// included.
    async fn settle(&mut self) {
        while self.app.pending_action.is_some() {
            let job = tokio::time::timeout(Duration::from_secs(120), self.rx.recv())
                .await
                .expect("the job finished")
                .expect("the channel is open");
            crate::tui::apply_job_result(&mut self.app, job);
        }
    }

    fn config(&self) -> String {
        cert::tests::read(&self.tree.master)
    }

    fn panel(&self) -> &Panel {
        &self.app.agents.access
    }

    fn form_mut(&mut self) -> &mut forms::Form {
        self.app
            .agents
            .access
            .form
            .as_mut()
            .expect("a form is open")
    }

    fn frame(&mut self, width: u16, height: u16) -> String {
        frame(&mut self.app, width, height)
    }

    /// The text field `id`, emptied and typed into.
    async fn fill(&mut self, id: Id, text: &str) {
        let form = self.form_mut();
        let at = form
            .shown()
            .iter()
            .position(|&index| form.fields[index].id == id)
            .expect("the field is shown");
        form.focus = at;
        let Value::Text(have) = &form.fields[form.shown()[at]].value else {
            panic!("{id:?} is not a text field");
        };
        for _ in 0..have.chars().count() {
            self.key(KeyCode::Backspace).await;
        }
        self.typed(text).await;
    }

    /// The choice field `id`, turned with Right until it shows `option`.
    async fn choose(&mut self, id: Id, option: &str) {
        let form = self.form_mut();
        form.focus = form
            .shown()
            .iter()
            .position(|&index| form.fields[index].id == id)
            .expect("the field is shown");
        for _ in 0..4 {
            let form = self.form_mut();
            let Value::Choice { options, at } = &form.fields[form.shown()[form.focus]].value else {
                panic!("{id:?} is not a choice");
            };
            if options[*at] == option {
                return;
            }
            self.key(KeyCode::Right).await;
        }
        panic!("{id:?} has no option {option:?}");
    }

    /// The address `listen`, with Loopback at Yes: what the operator answers
    /// for an address only agents on this host reach.
    async fn at_loopback(&mut self, listen: &str) {
        self.fill(Id::Listen, listen).await;
        self.choose(Id::Loopback, "Yes").await;
    }

    /// Close the token modal (two Enters: nothing was copied), then the
    /// result behind it.
    async fn dismiss(&mut self) {
        for _ in 0..3 {
            self.key(KeyCode::Enter).await;
        }
        assert!(self.app.agent_secret.is_none());
        assert!(self.panel().result.is_empty());
    }

    fn set_status(&mut self, access: AgentAccessStatus) {
        self.app.daemon_status.as_mut().unwrap().agent_access = Some(access);
    }

    /// Turn access on at a free loopback port as the panel does, up to the
    /// token modal. Returns the address.
    async fn turn_on(&mut self) -> std::net::SocketAddr {
        let listen = free_loopback();
        self.key(KeyCode::Char('o')).await;
        self.at_loopback(&listen.to_string()).await;
        self.submit().await;
        self.settle().await;
        listen
    }

    /// The token the modal shows now, read off a screen wide enough for its
    /// line.
    fn token_on_screen(&mut self) -> String {
        let text = self.frame(120, 40);
        token_in(&text).expect("the modal shows the token")
    }

    /// Everything that is not the dialog, as text.
    fn kept_text(&self) -> String {
        let panel = self.panel();
        format!(
            "{panel:?}\n{}\n{}\n{}\n{:?}",
            panel.error.clone().unwrap_or_default(),
            panel.result.join("\n"),
            self.app
                .pending_action
                .as_ref()
                .and_then(|pending| pending.written.clone())
                .unwrap_or_default(),
            self.app
                .last_status
                .as_ref()
                .map(|status| status.text.clone()),
        )
    }
}

/// The value of the `WARDEN_TOKEN=` row in `text`, up to the modal's border.
fn token_in(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (_, value) = line.split_once("WARDEN_TOKEN=")?;
        Some(
            value
                .chars()
                // A token is letters, digits and `_`: the border or the
                // scrollbar may touch it.
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect(),
        )
    })
}

/// `text` with the blanks, the borders and the line breaks out, to compare a
/// message the screen wrapped.
fn squash(text: &str) -> String {
    text.chars().filter(|c| c.is_alphanumeric()).collect()
}

/// Whether `message` is on screen whole, wrapped in a column of its own: the
/// rows from one it starts on, each read from its first column up to a
/// border, so text beside the column does not break it. Every row that holds
/// its opening words is tried, so a modal over a form that shows the same
/// words still reads.
fn reads_whole(text: &str, message: &str) -> bool {
    let rows: Vec<&str> = text.lines().collect();
    let lead: String = message
        .split_whitespace()
        .take(3)
        .collect::<Vec<_>>()
        .join(" ");
    // An error's rows start at its marker, two cells left of its text.
    let mut starts = rows.iter().enumerate().filter_map(|(y, row)| {
        let at = row.find(&lead)?;
        let marker = if row[..at].ends_with("\u{26a0} ") {
            2
        } else {
            0
        };
        Some((y, row[..at].chars().count() - marker))
    });
    starts.any(|(y, x)| {
        let column: String = rows[y..]
            .iter()
            .map(|row| {
                row.chars()
                    .skip(x)
                    .take_while(|c| *c != '\u{2502}')
                    .collect::<String>()
            })
            .collect();
        squash(&column).contains(&squash(message))
    })
}

fn footer(app: &App) -> String {
    let mut term = Terminal::new(TestBackend::new(80, 1)).unwrap();
    term.draw(|f| ui::render_footer_for_test(f, f.area(), app))
        .unwrap();
    let buf = term.backend().buffer();
    (0..80).map(|x| buf[(x, 0)].symbol()).collect()
}

/// Every pair of a footer hint is on the line, none elided, and the version
/// is still at its end.
fn assert_footer_fits(app: &App, hint: &str) {
    let line = footer(app);
    for pair in hint.split(" \u{b7} ") {
        assert!(line.contains(pair), "{pair:?} lost from {line:?}");
    }
    assert!(
        line.trim_end()
            .ends_with(concat!("v", env!("CARGO_PKG_VERSION"))),
        "{line:?}"
    );
}

#[tokio::test]
async fn the_setup_form_starts_read_only_with_no_query_log() {
    let mut host = Host::new(Some(off()));
    host.key(KeyCode::Char('o')).await;
    let form = host.form_mut();
    assert_eq!(form.kind, Kind::Setup);
    let at = |form: &forms::Form, id: Id| match &form
        .fields
        .iter()
        .find(|field| field.id == id)
        .unwrap()
        .value
    {
        Value::Choice { at, .. } => *at,
        Value::Text(_) => panic!("{id:?} is text"),
    };
    assert_eq!(at(form, Id::Logs), 0, "the query log starts at No");
    assert_eq!(at(form, Id::Level), 0, "the level starts at Read only");
    assert_eq!(
        at(form, Id::Loopback),
        0,
        "the loopback question is the operator's"
    );
}

#[tokio::test]
async fn turning_on_runs_enable_shows_the_secret_and_reloads() {
    let mut host = Host::new(Some(off()));
    host.key(KeyCode::Char('o')).await;
    host.at_loopback(&free_loopback().to_string()).await;
    host.submit().await;
    assert!(
        host.app.pending_action.is_some(),
        "the write runs as an action"
    );
    assert!(host.app.agent_secret.is_none());
    host.settle().await;

    let written: toml::Table = toml::from_str(&host.config()).unwrap();
    assert_eq!(written["api"]["mcp_enabled"], true.into());
    assert_eq!(written["api"]["credentials"].as_array().unwrap().len(), 1);
    assert!(host.app.agent_secret.is_some(), "the secret has its dialog");
    let result = host.panel().result.join("\n");
    assert!(
        result.contains("the daemon is not running; the change applies when it starts"),
        "{result}"
    );
    assert!(
        result.contains("warning: agent access is not served yet"),
        "a plain loopback secret waits for a served /mcp:\n{result}"
    );
    assert!(
        !result.contains("wmc1_"),
        "the result holds no secret:\n{result}"
    );
}

#[tokio::test]
async fn port_53_is_refused_with_the_clis_text_and_nothing_is_written() {
    let mut host = Host::new(Some(off()));
    let before = host.config();
    host.key(KeyCode::Char('o')).await;
    host.at_loopback("127.0.0.1:53").await;
    host.submit().await;
    host.settle().await;

    let request = setup::EnableRequest {
        listen: "127.0.0.1:53".parse().unwrap(),
        sans: Vec::new(),
        allow_from: None,
        loopback: true,
        name: "agent".into(),
        level: Some(Level::ReadOnly),
        logs: Some(false),
        expires: None,
        env_file: None,
        pid_file: host.app.pid_file.clone(),
    };
    let refused = setup::enable(&host.tree.master, &request, now())
        .err()
        .expect("the CLI refuses it too");
    let expected = failure_text(&refused);
    assert_eq!(host.panel().error.as_deref(), Some(expected.as_str()));
    assert!(host.panel().form.is_some(), "the form stays to be fixed");
    assert_eq!(host.config(), before);
    assert!(host.app.agent_secret.is_none());
    let text = host.frame(160, 40);
    assert!(squash(&text).contains(&squash(&expected)), "{text}");
}

#[tokio::test]
async fn a_busy_port_shows_the_in_use_text() {
    let mut host = Host::new(Some(off()));
    let before = host.config();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    host.key(KeyCode::Char('o')).await;
    host.at_loopback(&taken.local_addr().unwrap().to_string())
        .await;
    host.submit().await;
    host.settle().await;
    let error = host.panel().error.clone().expect("the write is refused");
    assert!(error.contains("is in use by another program"), "{error}");
    assert_eq!(host.config(), before);
    let text = host.frame(80, 32);
    assert!(
        squash(&text).contains(&squash("is in use by another program; pick another port")),
        "{text}"
    );
}

#[tokio::test]
async fn an_address_that_is_not_one_is_refused_before_any_job() {
    let mut host = Host::new(Some(off()));
    host.key(KeyCode::Char('o')).await;
    host.fill(Id::Listen, "not-an-address").await;
    host.submit().await;
    assert!(host.app.pending_action.is_none());
    let error = host.panel().error.clone().unwrap();
    assert!(error.contains("is not an address and port"), "{error}");
}

#[tokio::test]
async fn typing_q_or_ctrl_c_in_a_form_does_not_quit() {
    let mut host = Host::new(Some(off()));
    host.key(KeyCode::Char('o')).await;
    assert!(!host.key(KeyCode::Char('q')).await);
    assert!(!host.chord(KeyCode::Char('c'), KeyModifiers::CONTROL).await);
    assert!(host.panel().form.is_some());
    host.key(KeyCode::Esc).await;
    assert!(host.panel().form.is_none());
    assert!(host.key(KeyCode::Char('q')).await, "q quits again");
}

#[tokio::test]
async fn turning_off_asks_first_and_cancel_writes_nothing() {
    let mut host = Host::new(Some(off()));
    let listen = host.turn_on().await;
    host.dismiss().await;
    host.set_status(on(listen));
    let on_disk = host.config();

    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('o')).await;
    assert!(matches!(
        host.panel().confirm.as_ref().map(|confirm| &confirm.act),
        Some(Act::Disable { unknown: false })
    ));
    let text = host.frame(80, 24);
    assert!(text.contains("Turn agent access off?"), "{text}");
    assert!(
        host.app.pending_action.is_none(),
        "nothing runs before Enter"
    );
    assert_eq!(host.config(), on_disk);
    // Enter on the opening choice, Cancel, writes nothing.
    host.key(KeyCode::Enter).await;
    assert!(host.panel().confirm.is_none());
    assert!(host.app.pending_action.is_none());
    assert_eq!(host.config(), on_disk);

    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Tab).await;
    host.key(KeyCode::Enter).await;
    host.settle().await;
    let written: toml::Table = toml::from_str(&host.config()).unwrap();
    assert_eq!(written["api"]["mcp_enabled"], false.into());
    assert_eq!(
        written["api"]["credentials"].as_array().unwrap().len(),
        1,
        "the credential is kept"
    );
    let result = host.panel().result.clone();
    assert_eq!(result[0], DISABLED);
    assert!(
        result
            .iter()
            .any(|line| line.contains("daemon is not running")),
        "{result:?}"
    );
}

/// Off a LAN listen, the firewall block comes right after DISABLED, before
/// the reload result, which is a job of its own.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn turning_off_a_lan_listen_shows_the_firewall_block_before_the_reload() {
    let mut host = Host::new(Some(off()));
    let listen = std::net::TcpListener::bind("0.0.0.0:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let request = setup::EnableRequest {
        listen,
        sans: vec!["warden.example".into()],
        allow_from: Some(vec!["192.0.2.0/24".into()]),
        loopback: false,
        name: "agent".into(),
        level: None,
        logs: None,
        expires: None,
        env_file: None,
        pid_file: host.app.pid_file.clone(),
    };
    setup::enable(&host.tree.master, &request, now()).unwrap();
    host.set_status(on(listen));
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Tab).await;
    host.key(KeyCode::Enter).await;
    host.settle().await;
    let block = setup::firewall_close(&host.tree.master, now(), true);
    assert!(block[0].starts_with("Firewall: "), "{block:#?}");
    let result = host.panel().result.clone();
    assert_eq!(result[0], DISABLED);
    assert_eq!(result.get(1..=block.len()), Some(&block[..]), "{result:#?}");
    assert!(
        result[block.len() + 1..]
            .iter()
            .any(|line| line.contains("daemon is not running")),
        "{result:#?}"
    );
    // Off already: the block again, right after the first line.
    host.app.agents.access.result.clear();
    host.set_status(on(listen));
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Tab).await;
    host.key(KeyCode::Enter).await;
    host.settle().await;
    let block = setup::firewall_close(&host.tree.master, now(), false);
    let result = host.panel().result.clone();
    assert_eq!(result[0], ALREADY_OFF, "{result:#?}");
    assert_eq!(result.get(1..=block.len()), Some(&block[..]), "{result:#?}");
}

#[tokio::test]
async fn a_second_off_says_it_was_already_off() {
    let mut host = Host::new(None);
    let before = host.config();
    // No status: the panel offers its own key, and asks.
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('x')).await;
    assert!(matches!(
        host.panel().confirm.as_ref().map(|confirm| &confirm.act),
        Some(Act::Disable { unknown: true })
    ));
    let text = host.frame(80, 24);
    assert!(text.contains("Status unknown"), "{text}");
    host.key(KeyCode::Tab).await;
    host.key(KeyCode::Enter).await;
    host.settle().await;
    assert_eq!(host.panel().result, [ALREADY_OFF]);
    assert_eq!(host.config(), before);
}

/// A rich-rule command is wider than the result window at 80 columns: the
/// note after the block gives the command that prints each one on a line.
/// A block without firewalld has no root command, and no note, even when
/// its `warden` line is wider than the window.
#[test]
fn the_result_window_names_the_command_for_wrapped_firewall_lines() {
    const NOTE: &str = "This window wraps long commands, and a mouse selection breaks them.
To get each command on one line, run this command in a shell on
this Warden host. It changes nothing and issues no new secret:
  warden agent enable --listen 10.77.4.5:8053 --name agent";
    let pinned = firewall::enable_command("10.77.4.5:8053".parse().unwrap(), "agent");
    let want: Vec<String> = NOTE
        .lines()
        .map(str::to_owned)
        .chain([String::new()])
        .collect();
    assert_eq!(
        jobs::wrap_note(&firewall::tests::sample(true), &pinned),
        want
    );
    let close = jobs::wrap_note(&firewall::tests::sample_close(), firewall::DISABLE_COMMAND);
    assert_eq!(close[..3], firewall::WRAP_NOTE);
    assert_eq!(close[3..], ["  warden agent disable", ""]);

    let listen = "[fd12:3456:789a:bcde:f012:3456:789a:bcde]:65535";
    let long = firewall::enable_command(listen.parse().unwrap(), "agent");
    let stopped = firewall::tests::sample_stopped(listen, &["fd12:3456:789a:bcde::/64"]);
    assert!(
        stopped.contains(&format!("  {long}")) && long.chars().count() > 69,
        "{stopped:#?}"
    );
    let command = firewall::enable_command("10.10.1.5:8053".parse().unwrap(), "agent");
    for (block, command, shown) in [
        (firewall::tests::sample(true), &command, true),
        (firewall::tests::sample(false), &command, false),
        (stopped, &long, false),
    ] {
        let note = jobs::wrap_note(&block, command);
        assert_eq!(note.is_empty(), !shown, "{block:#?}");
        let mut app = open_panel(None);
        app.agents.access.result = block.into_iter().chain(note).collect();
        app.agents.access.scroll = usize::MAX;
        let text = frame(&mut app, 80, 24);
        assert_eq!(text.contains(firewall::WRAP_NOTE[0]), shown, "{text}");
        if shown {
            assert!(text.contains(command.as_str()), "{text}");
        }
    }
}

/// The result window at 80 columns, with its scroll bar, holds a row of the
/// text width the wrap note is for.
#[tokio::test]
async fn the_result_window_holds_its_text_width_at_80_columns() {
    assert_eq!(jobs::RESULT_TEXT_W, 69);
    let mut host = Host::new(Some(on(free_loopback())));
    let row: String = ('a'..='z').cycle().take(jobs::RESULT_TEXT_W).collect();
    host.app.agents.access.result = std::iter::once(row.clone())
        .chain((1..=60).map(|n| format!("line {n:02}")))
        .collect();
    let text = host.frame(80, 24);
    assert!(text.lines().any(|line| line.contains(&row)), "{text}");
}

/// At 80x24 each line of a firewalld block, wrapped, scrolls into view
/// whole: the enable block with its note, and the disable block for two
/// sources with its note.
#[tokio::test]
async fn each_firewall_line_scrolls_into_view_at_80_columns() {
    // The text column of the result window: a wrapped command goes on at
    // its left edge, not under its indent.
    fn column(text: &str) -> String {
        let rows: Vec<&str> = text.lines().collect();
        let x = rows
            .iter()
            .find_map(|row| Some(row[..row.find("\u{2502} Result")?].chars().count() + 2))
            .expect("the result window is open");
        rows.iter()
            .flat_map(|row| row.chars().skip(x).take_while(|c| *c != '\u{2502}'))
            .collect()
    }
    let command = firewall::enable_command("10.10.1.5:8053".parse().unwrap(), "agent");
    let open = firewall::tests::sample(true);
    let open_note = jobs::wrap_note(&open, &command);
    let close = firewall::tests::sample_close();
    let close_note = jobs::wrap_note(&close, firewall::DISABLE_COMMAND);
    let blocks = [[open, open_note].concat(), [close, close_note].concat()];
    for lines in blocks {
        let mut host = Host::new(Some(on(free_loopback())));
        host.app.agents.access.result = lines.clone();
        let mut shown = Vec::new();
        for _ in 0..lines.len() * 3 {
            shown.push(squash(&column(&host.frame(80, 24))));
            host.key(KeyCode::Down).await;
        }
        let last = host.frame(80, 24);
        assert!(last.contains("Done"), "{last}");
        for line in lines.iter().filter(|line| !line.is_empty()) {
            assert!(
                shown.iter().any(|text| text.contains(&squash(line))),
                "{line}\n{last}"
            );
        }
    }
}

#[tokio::test]
async fn without_a_status_no_single_key_turns_it_off() {
    let mut codes: Vec<KeyCode> = ('a'..='z')
        .chain('A'..='Z')
        .chain('0'..='9')
        .map(KeyCode::Char)
        .collect();
    codes.extend([
        KeyCode::Char(' '),
        KeyCode::Enter,
        KeyCode::Tab,
        KeyCode::BackTab,
        KeyCode::Left,
        KeyCode::Right,
        KeyCode::Delete,
    ]);
    for code in codes {
        let mut host = Host::new(None);
        let before = host.config();
        // `q` quits and so is not a way to turn it off either. `r` is the
        // global refresh, which reloads and writes nothing.
        host.key(code).await;
        assert!(
            host.app
                .pending_action
                .as_ref()
                .is_none_or(|pending| code == KeyCode::Char('r')
                    && pending.surface == crate::tui::actions::Surface::Global),
            "{code:?} started a write"
        );
        host.settle().await;
        assert_eq!(host.config(), before, "{code:?} wrote");
    }
}

#[tokio::test]
async fn changing_the_address_while_on_asks_first() {
    let mut host = Host::new(Some(off()));
    let first = host.turn_on().await;
    host.dismiss().await;
    host.set_status(on(first));
    let on_disk = host.config();
    let second = free_loopback();

    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('l')).await;
    assert_eq!(host.panel().form.as_ref().unwrap().kind, Kind::Address);
    host.at_loopback(&second.to_string()).await;
    host.submit().await;
    assert!(
        host.app.pending_action.is_none(),
        "it asks before it writes"
    );
    assert_eq!(host.config(), on_disk);
    let text = host.frame(80, 24);
    assert!(
        text.contains(&format!("from {first}"))
            || squash(&text).contains(&squash(&format!("from {first}"))),
        "{text}"
    );
    // Esc cancels the question and keeps the form.
    host.key(KeyCode::Esc).await;
    assert!(host.panel().confirm.is_none() && host.panel().form.is_some());
    assert_eq!(host.config(), on_disk);

    host.submit().await;
    host.key(KeyCode::Char('y')).await;
    host.settle().await;
    let written: toml::Table = toml::from_str(&host.config()).unwrap();
    assert_eq!(written["api"]["listen"], second.to_string().into());
    // The credential exists, so it is kept and gets no new secret.
    assert!(
        host.app.agent_secret.is_none(),
        "a kept credential issues no secret"
    );
    assert_eq!(written["api"]["credentials"].as_array().unwrap().len(), 1);
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn regenerating_asks_first_and_warns_about_the_pins() {
    let mut host = Host::new(Some(on(free_loopback())));
    let before = host.config();
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('c')).await;
    host.typed("warden.example").await;
    host.submit().await;
    assert!(
        host.app.pending_action.is_none(),
        "it asks before it writes"
    );
    let text = host.frame(80, 24);
    assert!(
        squash(&text).contains(&squash(
            "Every agent pin fails until its .env block has the new fingerprint"
        )),
        "{text}"
    );
    assert!(text.contains("warden.example"), "{text}");
    assert_eq!(host.config(), before);
    assert!(!host.tree.state.join(AGENT_TLS_DIR).exists());
    // Cancel is where the question opens.
    host.key(KeyCode::Enter).await;
    assert!(host.panel().confirm.is_none());
    assert_eq!(host.config(), before);
    assert!(!host.tree.state.join(AGENT_TLS_DIR).exists());

    host.submit().await;
    host.key(KeyCode::Char('y')).await;
    host.settle().await;
    assert!(host.panel().error.is_none(), "{:?}", host.panel().error);
    assert!(host.tree.state.join(AGENT_TLS_DIR).exists());
    let result = host.panel().result.join("\n");
    assert!(result.contains("warden.example"), "{result}");
}

/// A build without a certificate generator refuses in the CLI's words, after
/// the question, with nothing written.
#[cfg(not(feature = "cluster"))]
#[tokio::test]
async fn regenerating_without_a_generator_shows_the_clis_refusal() {
    let mut host = Host::new(Some(on(free_loopback())));
    let before = host.config();
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('c')).await;
    host.submit().await;
    assert!(host.panel().confirm.is_some(), "it asks before it writes");
    host.key(KeyCode::Char('y')).await;
    host.settle().await;
    let expected = format!(
        "{:#}",
        cert::regenerate(&host.tree.master, now(), &[]).unwrap_err()
    );
    assert_eq!(host.panel().error.as_deref(), Some(expected.as_str()));
    assert_eq!(host.config(), before);
    assert!(!host.tree.state.join(AGENT_TLS_DIR).exists());
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn regenerating_on_a_shared_primary_shows_the_clis_refusal() {
    let tree = cert::tests::tree(&cert::tests::v1_primary(&cert::tests::nodes_pair(), None));
    let mut host = Host::with(tree, Some(on(free_loopback())));
    let before = host.config();
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('c')).await;
    host.submit().await;
    host.key(KeyCode::Char('y')).await;
    host.settle().await;

    let expected = format!(
        "{:#}",
        cert::regenerate(&host.tree.master, now(), &[]).unwrap_err()
    );
    assert_eq!(host.panel().error.as_deref(), Some(expected.as_str()));
    let text = host.frame(160, 40);
    assert!(reads_whole(&text, &expected), "{text}");
    cert::tests::assert_nothing_written(&host.tree.master, &before, &host.tree.state, "tui");
}

#[tokio::test]
async fn the_secret_is_shown_once_and_kept_nowhere_else() {
    let mut host = Host::new(Some(off()));
    host.turn_on().await;
    let token = host.token_on_screen();
    assert_eq!(token.len(), 82, "{token}");
    assert!(token.starts_with("wmc1_"));
    let secret = token[token.len() - 64..].to_owned();

    // One row for the whole line, and the modal says it is shown once.
    let screen = host.frame(MODAL_W, 40);
    let line = format!("WARDEN_TOKEN={}", token_in(&screen).unwrap());
    assert_eq!(line.chars().count(), SECRET_LINE, "{screen}");
    assert!(screen.contains("AGENT CREATED"), "{screen}");
    assert!(screen.contains("not shown again"), "{screen}");
    assert!(!screen.contains(WRAPPED), "{screen}");

    // Nothing but the dialog holds it, and its Debug says nothing.
    assert!(!host.kept_text().contains(&secret));
    assert!(!host.kept_text().contains("wmc1_"));
    assert!(!format!("{:?}", host.app.agent_secret).contains(&secret));
    host.key(KeyCode::Enter).await;
    host.key(KeyCode::Enter).await;
    assert!(host.app.agent_secret.is_none());

    let text = [host.frame(80, 24), host.frame(120, 40), host.kept_text()].join("\n");
    assert!(!text.contains(&secret), "the secret outlived its dialog");
    assert!(!text.contains("wmc1_"), "the token outlived its dialog");
}

#[tokio::test]
async fn a_detached_enable_still_opens_the_dialog() {
    let mut host = Host::new(Some(off()));
    host.key(KeyCode::Char('o')).await;
    host.at_loopback(&free_loopback().to_string()).await;
    host.submit().await;
    host.key(KeyCode::Esc).await;
    assert!(
        host.panel().form.is_none(),
        "Esc closed the form while the job runs"
    );
    assert!(host.app.agent_secret.is_none());
    host.settle().await;
    assert!(
        host.app.agent_secret.is_some(),
        "a secret nobody saw is lost"
    );
}

/// Tab while a write runs goes on to the next leaf and closes the form;
/// the write goes on, and its secret still opens.
#[tokio::test]
async fn tab_while_a_write_runs_detaches_and_the_secret_still_opens() {
    let mut host = Host::new(Some(off()));
    host.key(KeyCode::Char('o')).await;
    host.at_loopback(&free_loopback().to_string()).await;
    host.submit().await;
    assert!(host.app.pending_action.is_some());
    host.key(KeyCode::Tab).await;
    assert_ne!(host.app.active_leaf, Leaf::Agents);
    assert!(host.panel().form.is_none(), "Tab closed the form");
    assert!(host.app.pending_action.is_some(), "the write goes on");
    host.settle().await;
    assert!(
        host.app.agent_secret.is_some(),
        "a secret nobody saw is lost"
    );
}

#[tokio::test]
async fn q_and_ctrl_c_wait_for_a_credential_being_created() {
    let mut host = Host::new(Some(off()));
    host.key(KeyCode::Char('o')).await;
    host.at_loopback(&free_loopback().to_string()).await;
    host.submit().await;
    assert!(host.app.pending_action.is_some());
    assert!(!host.key(KeyCode::Char('q')).await);
    assert!(!host.chord(KeyCode::Char('c'), KeyModifiers::CONTROL).await);
    assert_eq!(
        host.app
            .last_status
            .as_ref()
            .map(|status| status.text.as_str()),
        Some("a credential is being created; wait")
    );
    host.settle().await;
    assert!(host.app.agent_secret.is_some());
}

#[tokio::test]
async fn the_dialog_owns_every_key_but_its_own() {
    let mut host = Host::new(Some(off()));
    host.turn_on().await;
    for code in [
        KeyCode::Char('q'),
        KeyCode::Esc,
        KeyCode::Tab,
        KeyCode::Char('1'),
        KeyCode::Char('?'),
        KeyCode::Char('r'),
        KeyCode::Char('p'),
        KeyCode::Char('S'),
    ] {
        assert!(!host.key(code).await, "{code:?} quit");
        assert!(
            host.app.agent_secret.is_some(),
            "{code:?} closed the dialog"
        );
        assert!(
            !host.app.show_help && !host.app.paused,
            "{code:?} reached a global key"
        );
        assert_eq!(host.app.active_leaf, Leaf::Agents);
    }
}

#[tokio::test]
async fn one_enter_asks_again_and_the_second_closes() {
    let mut host = Host::new(Some(off()));
    host.turn_on().await;
    assert!(!host.key(KeyCode::Enter).await);
    assert!(host.app.agent_secret.is_some(), "one Enter is not enough");
    let text = host.frame(100, 30);
    assert!(text.contains(SURE), "{text}");
    assert_footer_fits(&host.app, "Enter close \u{b7} Esc go back");
    host.key(KeyCode::Esc).await;
    assert!(host.app.agent_secret.is_some());
    assert!(!host.frame(100, 30).contains(SURE));
    host.key(KeyCode::Enter).await;
    host.key(KeyCode::Enter).await;
    assert!(host.app.agent_secret.is_none());
}

#[tokio::test]
async fn ctrl_c_warns_then_quits_on_the_second_press() {
    let mut host = Host::new(Some(off()));
    host.turn_on().await;
    assert!(!host.chord(KeyCode::Char('c'), KeyModifiers::CONTROL).await);
    assert!(host.frame(100, 30).contains(QUIT_WARNING));
    // Any other key takes the warning back.
    host.key(KeyCode::Down).await;
    assert!(!host.frame(100, 30).contains(QUIT_WARNING));
    assert!(!host.chord(KeyCode::Char('c'), KeyModifiers::CONTROL).await);
    assert!(host.app.agent_secret.is_some());
    assert!(host.chord(KeyCode::Char('c'), KeyModifiers::CONTROL).await);
    assert!(host.app.agent_secret.is_none());
}

#[tokio::test]
async fn the_dialog_stays_in_front_of_the_policy_dialog() {
    let mut host = Host::new(Some(off()));
    host.app.operator_policy = Some(crate::tui::operator_policy::PolicyDialog {
        id: 1,
        origin: crate::tui::operator_policy::PolicyOrigin::Recovery,
        workflow: None,
        adapter: None,
        preparing: false,
        preparation_error: Some("Daemon unavailable".into()),
        prefix_outcome: None,
        discard_operations: None,
    });
    host.app.agent_secret = Some(secret::SecretDialog::for_test(
        "WARDEN_URL=http://127.0.0.1:1/mcp\n",
    ));
    let text = host.frame(100, 30);
    assert!(text.contains("AGENT CREATED"), "{text}");
    // The policy dialog's own quit key is not heard either.
    assert!(!host.key(KeyCode::Char('q')).await);
    assert!(host.app.agent_secret.is_some());
    assert!(host.app.operator_policy.is_some());
}

/// At 80 columns the write goes ahead: the block wraps, and the modal says
/// to copy it, since a wrapped line breaks a mouse selection.
#[tokio::test]
async fn at_80_columns_the_block_wraps_and_copy_is_the_way_out() {
    let mut host = Host::new(Some(off()));
    host.frame(80, 24);
    host.turn_on().await;
    let token = host.token_on_screen();
    let screen = host.frame(80, 24);
    assert!(
        squash(&screen).contains(&squash(&format!("WARDEN_TOKEN={token}"))),
        "every character of the token is on screen: {screen}"
    );
    assert!(
        token_in(&screen).is_some_and(|cut| cut.len() < token.len()),
        "{screen}"
    );
    for text in [WRAPPED, " Copy (c) ", " Done (Enter) ", "AGENT CREATED"] {
        assert!(screen.contains(text), "{text:?} in {screen}");
    }
    let wide = host.frame(MODAL_W, 30);
    assert!(!wide.contains(WRAPPED), "{wide}");
}

/// At the modal's width the token's line stays one row while the body
/// scrolls, with a blank cell between it and the scrollbar.
#[tokio::test]
async fn the_token_line_is_one_row_at_the_modal_width_while_the_body_scrolls() {
    let mut host = Host::new(Some(off()));
    host.turn_on().await;
    let token = host.token_on_screen();
    let screen = host.frame(MODAL_W, 24);
    assert!(
        !squash(&screen).contains(&squash(crate::cli::commands::credential::DATA_LEAVES)),
        "the body scrolls here: {screen}"
    );
    assert_eq!(
        token_in(&screen).as_deref(),
        Some(token.as_str()),
        "{screen}"
    );
    assert!(
        screen.contains(&format!("{token} ")),
        "the bar touches the token: {screen}"
    );
    assert!(!screen.contains(WRAPPED), "{screen}");
}

/// Under the block the modal says that a clipboard history keeps a copy and
/// that Shift selects with the mouse; then, in the CLI's own lines, how to
/// add Warden to Claude Code: the plugin, then npx with the save steps, and
/// the check.
#[tokio::test]
async fn the_modal_says_how_to_save_the_block_and_add_the_client() {
    let mut host = Host::new(Some(off()));
    host.turn_on().await;
    // The leaf keeps what `warden agent enable` printed: the same steps.
    let cli = host.panel().result.join("\n");
    for step in SAVE_STEPS {
        assert!(cli.contains(step), "{step:?} in {cli}");
    }
    assert!(cli.contains(&secret::install_line()), "{cli}");
    let screen = squash(&host.frame(120, 60));
    for line in SAVE_STEPS
        .into_iter()
        .chain([setup::CLIENT_HEAD, CLIPBOARD, SELECT])
        // The panel turns access on over plain HTTP on loopback.
        .chain(setup::LOOPBACK_ONLY)
        .chain(setup::PLUGIN_STEPS)
        .chain(setup::PLUGIN_VALUES)
        .chain([setup::NPX_HEAD, setup::NPX_THEN])
        .chain(setup::CHECK)
        .map(str::to_owned)
        .chain([secret::install_line()])
    {
        assert!(screen.contains(&squash(&line)), "{line:?} in the modal");
    }
}

/// A token-shaped `.env` block at `url`, for a modal a test builds.
fn test_block(url: &str) -> String {
    let pin = if url.starts_with("https://") {
        format!("WARDEN_TLS_SHA256={}\n", "ab".repeat(32))
    } else {
        String::new()
    };
    format!(
        "# ~/.config/warden-mcp/.env, mode 0600\nWARDEN_URL={url}\nWARDEN_TOKEN=wmc1_{}_{}\n{pin}",
        "a".repeat(12),
        "0".repeat(64)
    )
}

/// At 80x32, before any scroll, the modal shows the token, the notes and
/// that the token is not shown again: the client steps come after them.
#[tokio::test]
async fn the_first_screen_at_80x32_holds_the_token_the_notes_and_the_warning() {
    let mut host = Host::new(Some(off()));
    let block = test_block("http://127.0.0.1:8053/mcp");
    let token = block
        .lines()
        .find_map(|line| line.strip_prefix("WARDEN_TOKEN="))
        .unwrap()
        .to_owned();
    let note = "The listen address is not among the names of the certificate.";
    for (title, note) in [(secret::CREATED, note), (secret::NEW_TOKEN, OLD_TOKEN)] {
        let facts = secret::SecretDialog::for_test(&block)
            .facts_for_test()
            .clone();
        host.app.agent_secret = Some(secret::SecretDialog::new(
            title,
            facts,
            zeroize::Zeroizing::new(block.clone()),
            vec![note.to_owned()],
        ));
        let screen = host.frame(80, 32);
        let squashed = squash(&screen);
        for text in [
            format!("WARDEN_TOKEN={token}"),
            note.to_owned(),
            "This token is not shown again".to_owned(),
        ] {
            assert!(
                squashed.contains(&squash(&text)),
                "{title}: {text:?} in {screen}"
            );
        }
        // The warning comes before the steps that follow the block.
        let whole = squash(&host.frame(120, 70));
        let at = |text: &str| {
            whole
                .find(&squash(text))
                .unwrap_or_else(|| panic!("{title}: {text:?} missing: {whole}"))
        };
        assert!(
            at("This token is not shown again") < at(SAVE_STEPS[0]),
            "{title}: {whole}"
        );
    }
}

/// The loopback lines of the client part show exactly when the block's URL
/// is plain HTTP.
#[tokio::test]
async fn the_loopback_lines_show_only_for_a_plain_http_block() {
    let mut host = Host::new(Some(off()));
    for (url, shown) in [
        ("http://127.0.0.1:8053/mcp", true),
        ("https://192.0.2.10:8053/mcp", false),
    ] {
        host.app.agent_secret = Some(secret::SecretDialog::for_test(&test_block(url)));
        let screen = squash(&host.frame(120, 70));
        assert!(
            screen.contains(&squash(setup::CLIENT_HEAD)),
            "{url}: {screen}"
        );
        for line in setup::LOOPBACK_ONLY {
            assert_eq!(
                screen.contains(&squash(line)),
                shown,
                "{url}: {line:?} in {screen}"
            );
        }
    }
}

/// Copy is the only key that writes the block out, as one OSC 52 sequence.
/// Done still asks after a copy, since OSC 52 says nothing back; Esc goes
/// back to the token, and the modal keeps nothing once closed.
#[tokio::test]
async fn copy_writes_the_block_once_with_osc_52_and_done_drops_it() {
    use base64::Engine;
    let mut host = Host::new(Some(off()));
    SENT.with(|sent| sent.borrow_mut().clear());
    host.turn_on().await;
    let token = host.token_on_screen();
    for code in [
        KeyCode::Down,
        KeyCode::Up,
        KeyCode::Esc,
        KeyCode::Char('C'),
        KeyCode::Char('x'),
        KeyCode::Tab,
    ] {
        host.key(code).await;
    }
    host.chord(KeyCode::Char('c'), KeyModifiers::ALT).await;
    assert!(SENT.with(|sent| sent.borrow().is_empty()), "only c copies");
    assert!(!host.frame(100, 30).contains(COPIED));

    host.key(KeyCode::Char('c')).await;
    let sent = SENT.with(|sent| sent.borrow_mut().drain(..).collect::<Vec<_>>());
    assert_eq!(sent.len(), 1, "one write");
    let sequence = &sent[0];
    assert!(sequence.starts_with(b"\x1b]52;c;") && sequence.ends_with(b"\x07"));
    let encoded = &sequence[b"\x1b]52;c;".len()..sequence.len() - 1];
    let block = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .unwrap();
    let block = String::from_utf8(block).unwrap();
    assert!(
        block.contains(&format!("WARDEN_TOKEN={token}\n")),
        "{block}"
    );
    assert!(block.contains("WARDEN_URL="), "{block}");
    assert_eq!(*osc52(&block), *sequence);
    assert!(host.frame(100, 30).contains(COPIED));
    assert!(!host.frame(100, 30).contains(SURE));

    // Copied: Done asks once more, and Esc goes back to the token.
    host.key(KeyCode::Enter).await;
    assert!(host.app.agent_secret.is_some(), "one Done after a copy");
    let text = host.frame(120, 40);
    assert!(squash(&text).contains(&squash(COPIED_SURE)), "{text}");
    assert_footer_fits(&host.app, "Enter close \u{b7} Esc go back");
    host.key(KeyCode::Esc).await;
    assert_eq!(
        host.token_on_screen(),
        token,
        "Esc keeps the token on screen"
    );
    assert!(!squash(&host.frame(120, 40)).contains(&squash(COPIED_SURE)));
    host.key(KeyCode::Enter).await;
    assert!(host.app.agent_secret.is_some());
    host.key(KeyCode::Enter).await;
    assert!(host.app.agent_secret.is_none(), "the second Done closes");
    let secret = &token[token.len() - 64..];
    let kept = [
        host.kept_text(),
        format!("{:?}", host.app.agents),
        host.frame(120, 40),
    ]
    .join("\n");
    assert!(!kept.contains(secret), "the token outlived its modal");
    host.key(KeyCode::Char('c')).await;
    assert!(
        SENT.with(|sent| sent.borrow().is_empty()),
        "no modal, no copy"
    );
}

/// At 24 rows the lines on taking the block without Copy are on screen
/// before any scroll: right under the block, over the save steps.
#[tokio::test]
async fn the_shift_and_clipboard_lines_are_above_the_fold() {
    let mut host = Host::new(Some(off()));
    host.turn_on().await;
    // A block that wraps breaks a mouse selection: no Shift line there,
    // only the wrap note; from the modal's width both lines.
    for (width, wraps) in [(80, true), (MODAL_W, false)] {
        let screen = squash(&host.frame(width, 24));
        assert!(screen.contains(&squash(CLIPBOARD)), "{width}x24: {screen}");
        assert_eq!(
            screen.contains(&squash(SELECT)),
            !wraps,
            "{width}x24: {screen}"
        );
        assert_eq!(
            screen.contains(&squash(WRAPPED)),
            wraps,
            "{width}x24: {screen}"
        );
    }
    // The confirm after a copy says to hold Shift only where it works.
    host.key(KeyCode::Char('c')).await;
    host.key(KeyCode::Enter).await;
    for (width, wraps) in [(80, true), (MODAL_W, false)] {
        let screen = squash(&host.frame(width, 24));
        let (said, not) = if wraps {
            (COPIED_SURE_WRAPPED, COPIED_SURE)
        } else {
            (COPIED_SURE, COPIED_SURE_WRAPPED)
        };
        assert!(screen.contains(&squash(said)), "{width}x24: {screen}");
        assert!(!screen.contains(&squash(not)), "{width}x24: {screen}");
    }
    assert!(COPIED_SURE.contains("hold Shift to select"));
    assert!(!COPIED_SURE_WRAPPED.contains("Shift"));
}

/// The press on Done's cell, as the last frame at 80x24 laid it out.
fn done_press(host: &mut Host) -> crossterm::event::MouseEvent {
    use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
    let screen = host.frame(80, 24);
    let (y, row) = screen
        .lines()
        .enumerate()
        .find(|(_, row)| row.contains(" Done (Enter) "))
        .unwrap_or_else(|| panic!("Done in {screen}"));
    let x = row[..row.find(" Done (Enter) ").unwrap()].chars().count() + 2;
    MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column: u16::try_from(x).unwrap(),
        row: u16::try_from(y).unwrap(),
        modifiers: KeyModifiers::NONE,
    }
}

/// A double click on Done asks and does not close: the second press lands
/// on the confirm's Done, a button of its own. A later click, or Enter,
/// closes.
#[tokio::test]
async fn a_double_click_on_done_asks_and_does_not_close() {
    let (_temp, poller) = poller();
    for enter in [false, true] {
        let mut host = Host::new(Some(off()));
        host.turn_on().await;
        host.app.mouse.clear_last_press();
        let press = done_press(&mut host);
        crate::tui::handle_mouse(&mut host.app, press, &poller, &host.tree.master).await;
        // The second press of the double click, on the same cell of the
        // frame the first one left.
        assert_eq!(done_press(&mut host), press, "Done stays on its cell");
        crate::tui::handle_mouse(&mut host.app, press, &poller, &host.tree.master).await;
        assert!(
            host.app.agent_secret.is_some(),
            "a double click closed the token"
        );
        let text = host.frame(120, 40);
        assert!(squash(&text).contains(&squash(SURE)), "{text}");
        if enter {
            host.key(KeyCode::Enter).await;
        } else {
            // A separate click, later.
            host.app.mouse.clear_last_press();
            let press = done_press(&mut host);
            crate::tui::handle_mouse(&mut host.app, press, &poller, &host.tree.master).await;
        }
        assert!(host.app.agent_secret.is_none(), "enter {enter}");
    }
}

/// A click on Copy is `c`, and a click on Done is Enter.
#[tokio::test]
async fn the_modal_buttons_click_as_their_keys() {
    use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
    let mut host = Host::new(Some(off()));
    SENT.with(|sent| sent.borrow_mut().clear());
    host.turn_on().await;
    let (_temp, poller) = poller();
    for (label, copied) in [(" Done (Enter) ", false), (" Copy (c) ", true)] {
        let screen = host.frame(80, 24);
        let (y, row) = screen
            .lines()
            .enumerate()
            .find(|(_, row)| row.contains(label))
            .unwrap_or_else(|| panic!("{label} in {screen}"));
        let x = row[..row.find(label).unwrap()].chars().count() + 2;
        host.app.mouse.clear_last_press();
        let event = MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: u16::try_from(x).unwrap(),
            row: u16::try_from(y).unwrap(),
            modifiers: KeyModifiers::NONE,
        };
        crate::tui::handle_mouse(&mut host.app, event, &poller, &host.tree.master).await;
        assert!(host.app.agent_secret.is_some(), "{label}");
        let wrote = SENT.with(|sent| !sent.borrow().is_empty());
        assert_eq!(wrote, copied, "{label}");
    }
    assert!(host.frame(80, 24).contains(COPIED));
}

#[tokio::test]
async fn an_env_file_takes_the_block_at_any_width() {
    let mut host = Host::new(Some(off()));
    host.frame(80, 24);
    // Outside the config and state directories, where any name will do.
    let elsewhere = tempfile::tempdir().unwrap();
    let file = elsewhere.path().join("agent.env");
    host.key(KeyCode::Char('o')).await;
    host.fill(Id::EnvFile, &file.display().to_string()).await;
    host.choose(Id::Loopback, "Yes").await;
    host.submit().await;
    host.settle().await;
    assert!(
        host.app.agent_secret.is_none(),
        "the block went to the file"
    );
    assert!(host.panel().error.is_none(), "{:?}", host.panel().error);
    let block = std::fs::read_to_string(&file).unwrap();
    assert!(block.contains("WARDEN_TOKEN=wmc1_"), "{block}");
    let token = block
        .lines()
        .find_map(|line| line.strip_prefix("WARDEN_TOKEN="))
        .unwrap();
    assert!(!host.kept_text().contains(&token[token.len() - 64..]));
}

#[tokio::test]
async fn a_reload_failure_keeps_its_until_line_across_frames_and_keys() {
    let mut host = Host::new(Some(on(free_loopback())));
    let failed = Applied::Failed("the daemon refused the config".into());
    jobs::show_reload(&mut host.app, &failed, ENABLE_UNTIL, None);
    let (_, err, reloaded) = reload_lines(&failed, ENABLE_UNTIL);
    assert!(!reloaded);
    assert!(err[1].contains(ENABLE_UNTIL), "{err:?}");
    for _ in 0..2 {
        let text = host.frame(80, 24);
        for line in &err {
            assert!(reads_whole(&text, line), "{line:?} in\n{text}");
        }
    }
    host.key(KeyCode::Char('p')).await;
    let text = host.frame(80, 24);
    assert!(reads_whole(&text, &err[1]), "{text}");
    // Enter, and only Enter or Esc, clears it.
    host.key(KeyCode::Enter).await;
    assert!(host.panel().result.is_empty());
}

#[tokio::test]
async fn a_reload_that_ends_after_the_leaf_was_left_still_says_it_failed() {
    let mut host = Host::new(Some(on(free_loopback())));
    host.key(KeyCode::Tab).await;
    assert!(crate::tui::agent_access::in_front(&host.app).is_none());
    let failed = Applied::Failed("the daemon refused the config".into());
    jobs::show_reload(&mut host.app, &failed, ENABLE_UNTIL, None);
    assert_eq!(
        host.app.active_leaf,
        Leaf::Agents.next(),
        "the leaf does not come back by itself"
    );
    let said = host.app.last_status.as_ref().unwrap().text.clone();
    assert!(said.contains("the daemon refused the config"), "{said}");
    assert!(said.contains(ENABLE_UNTIL), "{said}");
    // A reload that went fine has nothing to add.
    host.app.last_status = None;
    jobs::show_reload(&mut host.app, &Applied::NotRunning, ENABLE_UNTIL, None);
    assert!(host.app.last_status.is_none());
}

#[tokio::test]
async fn the_result_scrolls_and_keeps_its_close_row() {
    let mut host = Host::new(Some(on(free_loopback())));
    host.app.agents.access.result = (1..=60).map(|n| format!("line {n:02}")).collect();
    let text = host.frame(80, 24);
    assert!(
        text.contains("line 01") && !text.contains("line 60"),
        "{text}"
    );
    for _ in 0..80 {
        host.key(KeyCode::Down).await;
    }
    let text = host.frame(80, 24);
    assert!(
        text.contains("line 60") && !text.contains("line 01"),
        "{text}"
    );
    assert!(text.contains("Done"), "{text}");
    host.key(KeyCode::Esc).await;
    assert!(host.panel().result.is_empty());
}

/// A modal taller than the frame scrolls its body; the buttons stay on
/// screen. A terminal narrowed after the write wraps the block and loses
/// nothing of it.
#[tokio::test]
async fn the_modal_body_scrolls_and_keeps_its_buttons() {
    let mut host = Host::new(Some(off()));
    host.turn_on().await;
    let token = host.token_on_screen();
    let text = host.frame(80, 24);
    assert!(squash(&text).contains(&squash(&token)), "{text}");

    let facts = secret::Facts {
        name: "helper".into(),
        level: "Read only",
        logs: false,
        expires: "never".into(),
    };
    let notes = (1..=12).map(|n| format!("warning: note {n:02}")).collect();
    host.app.agent_secret = Some(secret::SecretDialog::new(
        secret::CREATED,
        facts,
        zeroize::Zeroizing::new(format!("WARDEN_TOKEN={token}\n")),
        notes,
    ));
    let text = host.frame(80, 24);
    assert!(text.contains("Name") && !text.contains("note 12"), "{text}");
    assert!(text.contains(" Done (Enter) "), "{text}");
    host.key(KeyCode::End).await;
    let text = host.frame(80, 24);
    assert!(!text.contains("Name "), "the body did not scroll:\n{text}");
    let last = crate::cli::commands::credential::DATA_LEAVES;
    assert!(squash(&text).contains(&squash(last)), "{text}");
    assert!(text.contains(" Done (Enter) "), "{text}");
    host.key(KeyCode::Home).await;
    assert!(host.frame(80, 24).contains("Name"));
}

#[tokio::test]
async fn the_form_starts_at_the_daemons_address_and_asks_about_loopback() {
    let mut host = Host::new(Some(AgentAccessStatus {
        listen: "192.0.2.7:9000".into(),
        ..off()
    }));
    host.key(KeyCode::Char('o')).await;
    let form = host.form_mut();
    let listen = form
        .fields
        .iter()
        .find(|field| field.id == Id::Listen)
        .unwrap();
    assert!(matches!(&listen.value, Value::Text(text) if text == "192.0.2.7:9000"));

    // A loopback address left at No gets the CLI's refusal.
    let before = host.config();
    let listen = free_loopback();
    host.fill(Id::Listen, &listen.to_string()).await;
    host.submit().await;
    host.settle().await;
    let request = setup::EnableRequest {
        listen,
        sans: Vec::new(),
        allow_from: None,
        loopback: false,
        name: "agent".into(),
        level: Some(Level::ReadOnly),
        logs: Some(false),
        expires: None,
        env_file: None,
        pid_file: host.app.pid_file.clone(),
    };
    let refused = setup::enable(&host.tree.master, &request, now())
        .err()
        .expect("the CLI refuses it too");
    assert_eq!(host.panel().error, Some(failure_text(&refused)));
    assert_eq!(host.config(), before);
    assert!(host.app.agent_secret.is_none());
}

#[tokio::test]
async fn without_a_status_turning_on_asks_first() {
    let mut host = Host::new(None);
    let before = host.config();
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('o')).await;
    let listen = free_loopback();
    host.at_loopback(&listen.to_string()).await;
    host.submit().await;
    assert!(
        host.app.pending_action.is_none(),
        "it asks before it writes"
    );
    assert!(matches!(
        host.panel().confirm.as_ref().map(|confirm| &confirm.act),
        Some(Act::Address { from: None, .. })
    ));
    // Wide enough for the secret: drawing sets the width the write checks.
    let text = host.frame(100, 30);
    assert!(text.contains("Status unknown"), "{text}");
    assert!(
        squash(&text).contains(&squash(&format!("Turn agent access on at {listen}?"))),
        "{text}"
    );
    // Esc keeps the form; nothing was written.
    host.key(KeyCode::Esc).await;
    assert!(host.panel().confirm.is_none() && host.panel().form.is_some());
    assert_eq!(host.config(), before);

    host.submit().await;
    host.key(KeyCode::Char('y')).await;
    host.settle().await;
    assert!(host.app.agent_secret.is_some(), "{:?}", host.panel().error);
    let written: toml::Table = toml::from_str(&host.config()).unwrap();
    assert_eq!(written["api"]["listen"], listen.to_string().into());
}

#[tokio::test]
async fn the_reload_plan_keeps_the_warning_and_not_the_secret() {
    // `Enabled` has no Debug and no Clone, so a plan with both holds none.
    fn plain<T: std::fmt::Debug + Clone + Send>() {}
    plain::<jobs::ReloadPlan>();

    let host = Host::new(Some(off()));
    let input = forms::SetupInput {
        listen: free_loopback(),
        sans: Vec::new(),
        allow_from: None,
        loopback: true,
        name: "agent".into(),
        level: Level::ReadOnly,
        logs: false,
        env_file: None,
    };
    let done = jobs::enable_work(&host.tree.master, &host.app.pid_file, input, now());
    let dialog = done.secret.as_ref().expect("a new credential");
    let token = dialog
        .block_for_test()
        .lines()
        .find_map(|line| line.strip_prefix("WARDEN_TOKEN="))
        .unwrap();
    let plan = format!("{:?}", done.reload.as_ref().expect("the write reloads"));
    assert!(!plan.contains(token) && !plan.contains("wmc1_"), "{plan}");
    assert!(plan.contains("agent access is not served yet"), "{plan}");
}

#[tokio::test]
async fn a_paste_does_not_reach_past_the_secret_dialog() {
    let mut host = Host::new(Some(off()));
    host.turn_on().await;
    assert!(host.app.pending_action.is_none(), "both jobs are done");
    host.app.input_mode = crate::tui::app::InputMode::FilterLogs(String::new());
    crate::tui::handle_paste(&mut host.app, "pasted".into());
    assert!(matches!(
        &host.app.input_mode,
        crate::tui::app::InputMode::FilterLogs(text) if text.is_empty()
    ));
}

#[tokio::test]
async fn a_panel_left_behind_another_tab_takes_no_click_and_no_footer() {
    let mut host = Host::new(Some(on(free_loopback())));
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('y')).await;
    assert!(host.app.pending_action.is_some());
    // Tab while it runs goes on to the next leaf and closes the confirm.
    host.key(KeyCode::Tab).await;
    assert!(crate::tui::agent_access::in_front(&host.app).is_none());
    host.settle().await;
    assert!(!host.panel().result.is_empty(), "the result waits");
    let leaf = host.app.active_leaf;
    assert!(!crate::tui::mouse::modal_open(&host.app));
    let line = footer(&host.app);
    assert!(!line.contains("Enter/Esc close"), "{line}");

    let (label, target) = if leaf == Leaf::QueryLog {
        ("DASHBOARD", Leaf::Dashboard)
    } else {
        ("QUERY LOG", Leaf::QueryLog)
    };
    click(&mut host, label).await;
    assert_eq!(host.app.active_leaf, target, "from {leaf:?}");
    let line = footer(&host.app);
    assert!(!line.contains("Enter/Esc close"), "{line}");
    // Back on the leaf the result is there.
    host.app.active_leaf = Leaf::Agents;
    assert!(footer(&host.app).contains("Enter/Esc close"));
}

/// The click on `text` in the frame at 80x24, handled as the loop would.
async fn click(host: &mut Host, text: &str) {
    let (_temp, poller) = poller();
    let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
    term.draw(|f| ui::render(f, &mut host.app)).unwrap();
    let click = crate::tui::tui_port_interaction_tests::click_text(term.backend().buffer(), text);
    crate::tui::handle_mouse(&mut host.app, click, &poller, &host.tree.master).await;
}

#[tokio::test]
async fn the_buttons_of_a_confirm_click_as_their_keys() {
    let mut host = Host::new(Some(on(free_loopback())));
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('o')).await;
    click(&mut host, "Cancel").await;
    assert!(host.panel().confirm.is_none());
    assert!(host.app.pending_action.is_none());
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('o')).await;
    click(&mut host, "Turn off").await;
    assert!(host.app.pending_action.is_some(), "the click confirmed");
    host.settle().await;
    assert_eq!(host.panel().result, [ALREADY_OFF]);
}

#[tokio::test]
async fn the_dialog_takes_no_click_for_what_is_behind_it() {
    use crossterm::event::{MouseButton, MouseEvent, MouseEventKind};
    let mut host = Host::new(Some(off()));
    host.turn_on().await;
    host.frame(120, 40);
    let (_temp, poller) = poller();
    for (column, row) in [(2, 1), (10, 3), (60, 10), (118, 38)] {
        let click = MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column,
            row,
            modifiers: KeyModifiers::NONE,
        };
        crate::tui::handle_mouse(&mut host.app, click, &poller, &host.tree.master).await;
        assert!(host.app.agent_secret.is_some(), "a click at {column},{row}");
        assert_eq!(host.app.active_leaf, Leaf::Agents);
    }
}

#[tokio::test]
async fn every_footer_fits_at_80_columns() {
    // A read-only row, then a writing row: each has a level to change, and
    // one this build does not know has none.
    let mut manage = credential("b");
    manage.level = "ask-for-approval".into();
    let mut later = credential("c");
    later.level = "later".into();
    let mut host = Host::new(Some(AgentAccessStatus {
        credentials: vec![credential("a"), manage, later],
        ..on(free_loopback())
    }));
    assert_footer_fits(
        &host.app,
        "a new \u{b7} Enter level \u{b7} d revoke \u{b7} o access",
    );
    host.key(KeyCode::Down).await;
    host.key(KeyCode::Down).await;
    assert_footer_fits(&host.app, "a new \u{b7} d revoke \u{b7} o access");
    assert!(!footer(&host.app).contains("Enter level"));
    host.key(KeyCode::Up).await;
    assert_footer_fits(
        &host.app,
        "a new \u{b7} Enter level \u{b7} d revoke \u{b7} o access",
    );
    // No row: no row keys.
    let empty = Host::new(Some(AgentAccessStatus {
        credentials: Vec::new(),
        ..on(free_loopback())
    }));
    assert_footer_fits(&empty.app, "a new \u{b7} o access");
    assert!(!footer(&empty.app).contains("revoke"));
    // The Agent access card.
    host.key(KeyCode::Char('o')).await;
    assert_footer_fits(
        &host.app,
        "o turn off \u{b7} l address \u{b7} c new certificate \u{b7} Esc close",
    );
    // A form.
    host.key(KeyCode::Char('c')).await;
    assert_footer_fits(
        &host.app,
        "Tab move \u{b7} \u{2190}\u{2192} change \u{b7} Ctrl+S apply \u{b7} Esc cancel",
    );
    // A confirm.
    host.submit().await;
    assert_footer_fits(
        &host.app,
        "\u{2190}\u{2192} choose \u{b7} Enter confirm \u{b7} Esc cancel",
    );
    // A result.
    host.key(KeyCode::Esc).await;
    host.key(KeyCode::Esc).await;
    host.app.agents.access.result = vec!["done".into()];
    assert_footer_fits(&host.app, "\u{2191}\u{2193} scroll \u{b7} Enter/Esc close");
    // Off.
    let switched_off = Host::new(Some(off()));
    assert_footer_fits(&switched_off.app, "a new \u{b7} o set up");
    // No status, and its card.
    let mut none = Host::new(None);
    assert_footer_fits(&none.app, "a new \u{b7} o access");
    none.key(KeyCode::Char('o')).await;
    assert_footer_fits(
        &none.app,
        "o set up \u{b7} x turn off \u{b7} c new certificate \u{b7} Esc close",
    );
    // The token modal's keys.
    let mut dialog = Host::new(Some(off()));
    dialog.turn_on().await;
    assert_footer_fits(
        &dialog.app,
        "\u{2191}\u{2193} scroll \u{b7} c copy \u{b7} Enter done \u{b7} Ctrl+C quit",
    );
}

/// Rows between `=== capture` lines, for the lane's notes.
fn capture_both(name: &str, host: &mut Host) {
    for (width, height) in [(80, 24), (80, 32)] {
        capture(name, &mut host.app, width, height);
    }
}

/// The dialog with its secret hidden: runs of hex that are not the
/// certificate fingerprint become `x`.
fn capture_masked(name: &str, host: &mut Host, width: u16, height: u16) {
    println!("=== capture {name}-{width}x{height} ===");
    for row in rows(&mut host.app, width, height) {
        let row = row.trim_end();
        let mut out = String::new();
        let mut run = String::new();
        let masked = !row.contains("SHA256");
        let flush = |run: &mut String, out: &mut String| {
            // A wrapped token leaves a short run on its second row.
            if masked && run.len() >= 8 {
                out.push_str(&"x".repeat(run.len()));
            } else {
                out.push_str(run);
            }
            run.clear();
        };
        for c in row.chars() {
            if c.is_ascii_hexdigit() && !c.is_ascii_uppercase() {
                run.push(c);
            } else {
                flush(&mut run, &mut out);
                out.push(c);
            }
        }
        flush(&mut run, &mut out);
        println!("{out}");
    }
    println!("=== end ===");
}

#[tokio::test]
async fn captures() {
    let mut host = Host::new(Some(off()));
    host.key(KeyCode::Char('o')).await;
    capture_both("agent-setup-form", &mut host);

    host.at_loopback("127.0.0.1:53").await;
    // The refusal is the CLI's.
    host.submit().await;
    host.settle().await;
    capture_both("agent-port-53-refusal", &mut host);

    let mut host = Host::new(Some(off()));
    let listen = host.turn_on().await;
    // The token's line needs 99 columns to stay one row; narrower, it wraps.
    for (width, height) in [(80, 24), (96, 24), (96, 32), (120, 30)] {
        capture_masked("agent-secret-dialog", &mut host, width, height);
    }
    host.key(KeyCode::Enter).await;
    for (width, height) in [(96, 24), (96, 32)] {
        capture_masked("agent-secret-sure", &mut host, width, height);
    }
    host.key(KeyCode::Enter).await;
    capture_both("agent-result-after-on", &mut host);
    host.key(KeyCode::Enter).await;
    host.set_status(on(listen));
    host.key(KeyCode::Char('o')).await;
    capture_both("agent-access-card", &mut host);
    host.key(KeyCode::Char('o')).await;
    capture_both("agent-off-confirm", &mut host);
    host.key(KeyCode::Esc).await;
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('c')).await;
    host.typed("warden.example").await;
    host.submit().await;
    capture_both("agent-regenerate-confirm", &mut host);

    let mut host = Host::new(None);
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('o')).await;
    host.at_loopback("127.0.0.1:8053").await;
    host.submit().await;
    capture_both("agent-unknown-on-confirm", &mut host);

    #[cfg(feature = "cluster")]
    {
        let tree = cert::tests::tree(&cert::tests::v1_primary(&cert::tests::nodes_pair(), None));
        let mut host = Host::with(tree, Some(on(free_loopback())));
        host.key(KeyCode::Char('o')).await;
        host.key(KeyCode::Char('c')).await;
        host.submit().await;
        host.key(KeyCode::Char('y')).await;
        host.settle().await;
        capture_both("agent-regenerate-refusal", &mut host);
    }
}

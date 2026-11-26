//! The credential keys: `a` adds a credential, Enter changes the level of
//! one that writes and `d` revokes one. Each runs the CLI function and
//! shows what the CLI prints.

use super::*;
use crate::cli::commands::credential::{
    self, check_new, level_line, revoked_line, secret_text, ADD_UNTIL, DATA_LEAVES, LEVEL_UNTIL,
    OLD_SECRET_UNTIL, RAISED_SECRET,
};
use crate::tui::agent_access::forms::NewInput;
use crate::tui::agent_access::jobs::OLD_TOKEN;
use crate::tui::agent_access::levels::WARNING;
use crate::tui::agent_access::secret::Facts;

/// What a lower level's confirm says of the token.
const LOWER_KEEPS: &str = "The agent keeps its token. A later raise gives it a new token.";
/// The New Automatic Agent confirm, after the question and the warning.
const INSTEAD: &str = "Choose Ask for approval instead to approve every change in Warden.";

/// The colour of the first cell of `needle` on screen, or `None` when it
/// is not on screen.
fn colour_of(
    host: &mut Host,
    width: u16,
    height: u16,
    needle: &str,
) -> Option<ratatui::style::Color> {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|f| ui::render(f, &mut host.app)).unwrap();
    let buf = term.backend().buffer();
    (0..height).find_map(|y| {
        let row: String = (0..width).map(|x| buf[(x, y)].symbol()).collect();
        let at = row.find(needle)?;
        Some(buf[(row[..at].chars().count() as u16, y)].fg)
    })
}

/// A credential row at `level`, as the daemon names it.
fn with_level(name: &str, level: &str) -> AgentCredentialStatus {
    AgentCredentialStatus {
        level: level.into(),
        ..credential(name)
    }
}

/// Write the credential `name` as `warden credential add` does.
fn seed(host: &Host, name: &str, level: Level) {
    if let Err(error) = credential::add(&host.tree.master, now(), name, level, false, None) {
        panic!("{name}: {error:#}");
    }
}

/// The `[[api.credentials]]` entry named `name` on disk, if there is one.
fn entry(host: &Host, name: &str) -> Option<toml::Table> {
    let written: toml::Table = toml::from_str(&host.config()).unwrap();
    written
        .get("api")?
        .get("credentials")?
        .as_array()?
        .iter()
        .filter_map(toml::Value::as_table)
        .find(|entry| entry["name"].as_str() == Some(name))
        .cloned()
}

fn status_text(host: &Host) -> String {
    host.app
        .last_status
        .as_ref()
        .map(|status| status.text.clone())
        .unwrap_or_default()
}

/// The `a` form with the name typed: what most tests start from.
async fn new_credential(host: &mut Host, name: &str) {
    host.key(KeyCode::Char('a')).await;
    host.fill(Id::Name, name).await;
}

#[tokio::test]
async fn new_credential_defaults_query_log_to_no() {
    let mut host = Host::new(Some(on(free_loopback())));
    new_credential(&mut host, "laptop").await;
    assert_eq!(host.form_mut().kind, Kind::Credential);
    assert_eq!(
        host.form_mut().credential_input(now()),
        Ok(NewInput {
            name: "laptop".into(),
            level: Level::ReadOnly,
            logs: false,
        })
    );
    let text = host.frame(80, 24);
    let row = text
        .lines()
        .find(|line| line.contains("Query log"))
        .expect("the question is on screen");
    assert!(row.contains("No"), "{row}");
}

#[tokio::test]
async fn new_credential_offers_the_three_levels() {
    let mut host = Host::new(Some(on(free_loopback())));
    new_credential(&mut host, "helper").await;
    // Each option reads as the level it names.
    for level in Level::ALL {
        let label = crate::tui::agent_access::levels::of_level(level).label;
        host.choose(Id::Level, label).await;
        let chosen = host.form_mut().credential_input(now()).unwrap().level;
        assert_eq!(chosen, level, "{label}");
    }
    // Ask for approval is written as `add` writes it.
    host.choose(Id::Level, "Ask for approval").await;
    host.submit().await;
    host.settle().await;
    let written = entry(&host, "helper").expect("the credential is written");
    assert_eq!(written["level"].as_str(), Some("ask-for-approval"));
    assert!(!written.contains_key("preset") && !written.contains_key("mode"));
    assert_eq!(written["logs"].as_bool(), Some(false));
}

#[tokio::test]
async fn new_credential_refuses_a_bad_name_with_the_cli_text() {
    let mut host = Host::new(Some(on(free_loopback())));
    let before = host.config();
    new_credential(&mut host, "Not A Name").await;
    host.submit().await;
    assert!(host.app.pending_action.is_none(), "refused before any job");
    let cli = format!(
        "{:#}",
        check_new("Not A Name", Level::ReadOnly, now()).unwrap_err()
    );
    assert_eq!(host.panel().error.as_deref(), Some(cli.as_str()));
    assert!(host.panel().form.is_some(), "the form stays, to be fixed");
    let text = host.frame(80, 24);
    assert!(squash(&text).contains(&squash(&cli)), "{text}");
    assert_eq!(host.config(), before);

    // A name that exists is `add`'s own refusal, and nothing changes.
    seed(&host, "helper", Level::ReadOnly);
    let before = host.config();
    host.fill(Id::Name, "helper").await;
    host.submit().await;
    host.settle().await;
    let error = host.panel().error.clone().expect("refused");
    assert!(
        error.starts_with("a credential named helper exists"),
        "{error}"
    );
    assert!(host.app.agent_secret.is_none());
    assert_eq!(host.config(), before);
}

/// At 80 columns the credential is written and its modal shows the block
/// wrapped, with the agent it belongs to.
#[tokio::test]
async fn new_credential_at_80_columns_shows_the_wrapped_modal() {
    let mut host = Host::new(Some(on(free_loopback())));
    host.frame(80, 24);
    new_credential(&mut host, "laptop").await;
    host.choose(Id::Level, "Ask for approval").await;
    host.submit().await;
    host.settle().await;
    assert!(host.app.agent_secret.is_some(), "{:?}", host.panel().error);
    let screen = host.frame(80, 24);
    for text in [
        "AGENT CREATED",
        "laptop",
        "Ask for approval",
        WRAPPED,
        " Copy (c) ",
        " Done (Enter) ",
    ] {
        assert!(screen.contains(text), "{text:?} in {screen}");
    }
    assert!(host.config().contains("name = \"laptop\""));
}

#[tokio::test]
async fn new_credential_shows_the_secret_once_then_the_frame_holds_no_token() {
    let mut host = Host::new(Some(on(free_loopback())));
    new_credential(&mut host, "laptop").await;
    host.submit().await;
    assert!(host.app.pending_action.is_some(), "the write is an action");
    host.settle().await;

    let token = host.token_on_screen();
    assert!(token.starts_with("wmc1_"), "{token}");
    let secret = token[token.len() - 64..].to_owned();
    // The whole line is one row once the modal has room for it, under the
    // agent it belongs to.
    let wide = host.frame(MODAL_W, 70);
    let line = format!("WARDEN_TOKEN={}", token_in(&wide).unwrap());
    assert_eq!(line.chars().count(), SECRET_LINE, "{wide}");
    let screen = squash(&wide);
    for text in [
        "AGENT CREATED",
        "Name laptop",
        "Level Read only",
        "Query log no",
        "Expires never",
        DATA_LEAVES,
    ] {
        assert!(screen.contains(&squash(text)), "{text:?} in {screen}");
    }
    assert!(!host.config().contains(&secret), "the config keeps a hash");

    // The panel holds the CLI's lines, and nothing but the dialog the secret.
    let result = host.panel().result.clone();
    assert!(
        result[0].starts_with("Created credential laptop (id "),
        "{result:?}"
    );
    let (reloaded, _, _) = reload_lines(&Applied::NotRunning, ADD_UNTIL);
    assert!(result.ends_with(&reloaded), "{result:?}");
    assert!(!host.kept_text().contains(&secret));
    assert!(!host.kept_text().contains("wmc1_"));
    assert!(!format!("{:?}", host.app.agent_secret).contains(&secret));

    host.key(KeyCode::Enter).await;
    host.key(KeyCode::Enter).await;
    assert!(host.app.agent_secret.is_none());
    let mut seen = vec![
        host.frame(80, 24),
        host.frame(80, 32),
        host.frame(120, 40),
        host.kept_text(),
    ];
    // And once the result behind it is closed too.
    host.key(KeyCode::Enter).await;
    seen.extend([host.frame(120, 40), host.kept_text()]);
    let seen = seen.join("\n");
    assert!(!seen.contains(&secret), "the secret outlived its dialog");
    assert!(!seen.contains("wmc1_"), "the token outlived its dialog");
}

#[tokio::test]
async fn new_credential_secret_never_reaches_the_status_line() {
    let mut host = Host::new(Some(on(free_loopback())));
    new_credential(&mut host, "laptop").await;
    host.submit().await;
    // Quitting waits for the secret.
    assert!(!host.key(KeyCode::Char('q')).await);
    assert!(!host.chord(KeyCode::Char('c'), KeyModifiers::CONTROL).await);
    let mut said = vec![status_text(&host)];
    assert_eq!(said[0], "a credential is being created; wait");

    // The write lands: the dialog opens and the reload starts.
    let job = host.rx.recv().await.expect("the write finished");
    crate::tui::apply_job_result(&mut host.app, job);
    assert!(host.app.agent_secret.is_some());
    said.push(status_text(&host));
    let token = host.token_on_screen();
    // The dialog closes and the operator leaves the leaf before the reload
    // ends: the reload reports on the status line.
    host.key(KeyCode::Enter).await;
    host.key(KeyCode::Enter).await;
    assert!(host.app.pending_action.is_some(), "the reload still runs");
    host.key(KeyCode::Tab).await;
    assert!(crate::tui::agent_access::in_front(&host.app).is_none());
    host.settle().await;
    said.push(status_text(&host));
    let failed = Applied::Failed("the daemon refused the config".into());
    jobs::show_reload(&mut host.app, &failed, ADD_UNTIL, None);
    said.push(status_text(&host));
    assert!(said[3].contains(ADD_UNTIL), "{said:?}");
    said.push(host.frame(120, 40));

    let said = said.join("\n");
    assert!(!said.contains(&token), "{said}");
    assert!(!said.contains("wmc1_"), "{said}");
}

#[tokio::test]
async fn the_add_job_hands_the_secret_to_the_dialog_alone() {
    let host = Host::new(Some(off()));
    let input = NewInput {
        name: "laptop".into(),
        level: Level::ReadOnly,
        logs: false,
    };
    let done = jobs::add_work(&host.tree.master, input, now());
    let dialog = done.secret.as_ref().expect("a new credential");
    let block = dialog.block_for_test();
    assert!(block.starts_with("# "), "the block starts at its own line");
    let token = block
        .lines()
        .find_map(|line| line.strip_prefix("WARDEN_TOKEN="))
        .expect("the block has the token");
    assert_eq!(
        dialog.facts_for_test(),
        &Facts {
            name: "laptop".into(),
            level: "Read only",
            logs: false,
            expires: "never".into(),
        }
    );
    let lines = done.lines_for_test().join("\n");
    assert!(
        !lines.contains(token) && !lines.contains("wmc1_"),
        "{lines}"
    );
    assert!(lines.contains("Created credential laptop"), "{lines}");
    let plan = format!("{:?}", done.reload.as_ref().expect("the write reloads"));
    assert!(!plan.contains(token) && plan.contains(ADD_UNTIL), "{plan}");
}

#[tokio::test]
async fn change_level_asks_first_and_calls_set_level() {
    use crate::tui::agent_access::levels::{FIXED, LABELS};
    let listen = free_loopback();
    let mut host = Host::new(Some(on(listen)));
    seed(&host, "helper", Level::AskForApproval);
    seed(&host, "reader", Level::ReadOnly);
    host.set_status(AgentAccessStatus {
        credentials: vec![
            with_level("helper", "ask-for-approval"),
            credential("reader"),
        ],
        ..on(listen)
    });
    let before = host.config();
    let hash = entry(&host, "helper").unwrap()["hash"].clone();
    // A read-only agent opens the level form too, at Read only, with the
    // two writing levels to raise it to; Read only writes nothing.
    host.key(KeyCode::Down).await;
    host.key(KeyCode::Enter).await;
    let form = host.panel().form.as_ref().expect("the level form");
    assert_eq!(form.target, Some(("reader".to_owned(), Level::ReadOnly)));
    assert!(matches!(
        &form.fields[0].value,
        Value::Choice { options, at: 0 } if *options == LABELS.as_slice()
    ));
    let text = squash(&host.frame(80, 24));
    assert!(text.contains(&squash(FIXED)), "{text}");
    assert!(
        text.contains(&squash(
            "Query-log rows are fixed when the agent is created: add a new agent to change them."
        )),
        "{text}"
    );
    assert!(!text.contains(&squash("and so is Read only")), "{text}");
    host.submit().await;
    assert!(host.panel().form.is_none() && host.panel().confirm.is_none());
    assert_eq!(
        status_text(&host),
        "reader already Read only: nothing written"
    );
    assert_eq!(host.config(), before);
    host.key(KeyCode::Up).await;

    // The level it has writes nothing and asks nothing.
    host.key(KeyCode::Enter).await;
    let form = host.panel().form.as_ref().expect("the level form");
    assert_eq!(form.kind, Kind::Level);
    assert_eq!(
        form.target,
        Some(("helper".to_owned(), Level::AskForApproval))
    );
    // One choice, the three levels, at the one it has.
    assert_eq!(form.fields.len(), 1);
    assert!(matches!(
        &form.fields[0].value,
        Value::Choice { options, at: 1 } if *options == LABELS.as_slice()
    ));
    let text = host.frame(80, 24);
    assert!(text.contains("Ask for approval"), "{text}");
    assert!(squash(&text).contains(&squash(FIXED)), "{text}");
    host.submit().await;
    assert!(host.panel().form.is_none() && host.panel().confirm.is_none());
    assert!(host.app.pending_action.is_none());
    assert!(
        status_text(&host).contains("already Ask for approval"),
        "{}",
        status_text(&host)
    );

    // A lower level asks first, on Cancel.
    host.key(KeyCode::Char('e')).await;
    host.key(KeyCode::Left).await;
    host.submit().await;
    let confirm = host.panel().confirm.as_ref().expect("the question");
    assert!(matches!(
        &confirm.act,
        Act::Level { name, level: Level::ReadOnly, .. } if name == "helper"
    ));
    assert!(!confirm.primary);
    let text = host.frame(80, 24);
    for want in [
        "Change agent helper to \"Read only\"?",
        LOWER_KEEPS,
        "The agent can change nothing until a reload succeeds.",
        "rejects the plans it sent",
    ] {
        assert!(squash(&text).contains(&squash(want)), "{want:?} in {text}");
    }
    assert!(text.contains(" Change level "), "{text}");
    for gone in [RAISED_SECRET, "It cannot get a writing level back"] {
        assert!(!squash(&text).contains(&squash(gone)), "{gone:?} in {text}");
    }
    // Enter on Cancel writes nothing and goes back to the form.
    host.key(KeyCode::Enter).await;
    assert!(host.panel().confirm.is_none() && host.panel().form.is_some());
    assert!(host.app.pending_action.is_none());
    assert_eq!(host.config(), before);

    // A lower level keeps the secret: no token, the CLI's lines.
    host.submit().await;
    host.key(KeyCode::Char('y')).await;
    host.settle().await;
    let written = entry(&host, "helper").unwrap();
    assert_eq!(written["level"].as_str(), Some("read-only"));
    assert_eq!(written["hash"], hash, "a lower level keeps the secret");
    assert!(host.app.agent_secret.is_none());
    let result = host.panel().result.clone();
    assert_eq!(result[0], level_line("helper", Level::ReadOnly, true));
    let (reloaded, _, _) = reload_lines(&Applied::NotRunning, LEVEL_UNTIL);
    assert_eq!(result[1..], reloaded[..]);
    assert!(host.panel().form.is_none());

    // At Automatic the form starts there, and the choice left of it is
    // Ask for approval.
    host.key(KeyCode::Enter).await;
    drop(
        credential::set_level(&host.tree.master, now(), "helper", Level::Automatic, None).unwrap(),
    );
    host.set_status(AgentAccessStatus {
        credentials: vec![with_level("helper", "automatic")],
        ..on(listen)
    });
    host.key(KeyCode::Enter).await;
    host.key(KeyCode::Left).await;
    host.submit().await;
    assert!(matches!(
        host.panel().confirm.as_ref().map(|confirm| &confirm.act),
        Some(Act::Level {
            level: Level::AskForApproval,
            ..
        })
    ));
    // A lower from Automatic keeps the token too.
    let text = squash(&host.frame(80, 24));
    assert!(text.contains(&squash(LOWER_KEEPS)), "{text}");
    assert!(!text.contains(&squash(RAISED_SECRET)), "{text}");
}

/// A raise from Read only gives the agent a new token under the id it has
/// and keeps its name, its query-log choice and its expiry; one that never
/// expired gets the 90 days a new writing agent gets. The confirm says the
/// old token stops and, to Automatic, gives the warning and its own button.
#[tokio::test]
async fn a_raise_from_read_only_gives_a_new_token_and_keeps_the_rest() {
    let listen = free_loopback();
    let mut host = Host::new(Some(on(listen)));
    let today = crate::mcp::credential::utc_date(now());
    let until = today + time::Duration::days(30);
    let reader = credential::add(
        &host.tree.master,
        now(),
        "reader",
        Level::ReadOnly,
        false,
        None,
    )
    .unwrap();
    let watcher = credential::add(
        &host.tree.master,
        now(),
        "watcher",
        Level::ReadOnly,
        true,
        Some(Some(until)),
    )
    .unwrap();
    let old = [
        (
            reader.credential.id.clone(),
            token_of(&secret_text(&reader).0),
        ),
        (
            watcher.credential.id.clone(),
            token_of(&secret_text(&watcher).0),
        ),
    ];
    drop((reader, watcher));
    assert!(!entry(&host, "reader").unwrap().contains_key("expires"));
    let mut watching = credential("watcher");
    watching.logs = true;
    host.set_status(AgentAccessStatus {
        credentials: vec![credential("reader"), watching],
        ..on(listen)
    });

    for (row, name, label, level, button) in [
        (
            0,
            "reader",
            "Ask for approval",
            "ask-for-approval",
            " Change level ",
        ),
        (
            1,
            "watcher",
            "Automatic",
            "automatic",
            " Make it Automatic ",
        ),
    ] {
        host.app.agents.selected_id = Some(format!("id-{name}"));
        host.key(KeyCode::Enter).await;
        host.choose(Id::Level, label).await;
        host.submit().await;
        assert!(host.app.pending_action.is_none(), "{name}: it asks first");
        let text = host.frame(80, 24);
        for want in [
            &format!("Change agent {name} to \"{label}\"?"),
            RAISED_SECRET,
            "The agent can change nothing until a reload succeeds.",
        ] {
            assert!(reads_whole(&text, want), "{want:?} in {text}");
        }
        assert!(text.contains(button), "{button:?} in {text}");
        assert_eq!(reads_whole(&text, WARNING), level == "automatic", "{text}");
        assert!(!squash(&text).contains(&squash(LOWER_KEEPS)), "{text}");

        host.key(KeyCode::Char('y')).await;
        host.settle().await;
        assert!(host.app.agent_secret.is_some(), "{:?}", host.panel().result);
        let token = host.token_on_screen();
        let (old_id, old_token) = &old[row];
        assert!(token.starts_with("wmc1_") && token != *old_token, "{token}");
        assert!(token.contains(old_id.as_str()), "{token}");
        let secret = token[token.len() - 64..].to_owned();
        let written = entry(&host, name).expect("the agent stays");
        assert_eq!(written["level"].as_str(), Some(level));
        assert_eq!(
            written["id"].as_str(),
            Some(old_id.as_str()),
            "the id stays"
        );
        assert_eq!(
            written["logs"].as_bool(),
            Some(row == 1),
            "the logs choice stays"
        );
        let expires = if row == 0 {
            crate::mcp::credential::default_expiry(Level::AskForApproval, false, today).unwrap()
        } else {
            until
        };
        let on_disk = &written["expires"];
        assert_eq!(
            on_disk.as_datetime().map(ToString::to_string),
            Some(credential::day(expires)),
            "{on_disk:?}"
        );
        assert!(!host.config().contains(&secret));
        let screen = squash(&host.frame(120, 40));
        for text in ["NEW TOKEN", name, label, OLD_TOKEN] {
            assert!(screen.contains(&squash(text)), "{text:?} in {screen}");
        }

        // The secret is in the modal alone, and gone once it closes.
        let kept = |host: &Host| {
            [
                host.kept_text(),
                format!("{:?}", host.app.agents),
                format!("{:?}", host.app.agents.access.form),
                format!("{:?}", host.app.agents.access.confirm),
                status_text(host),
            ]
            .join("\n")
        };
        let before = [kept(&host), format!("{:?}", host.app.agent_secret)].join("\n");
        assert!(
            !before.contains(&secret) && !before.contains("wmc1_"),
            "{before}"
        );
        host.key(KeyCode::Enter).await;
        host.key(KeyCode::Enter).await;
        assert!(host.app.agent_secret.is_none());
        let after = [host.frame(80, 24), host.frame(120, 40), kept(&host)].join("\n");
        assert!(
            !after.contains(&secret) && !after.contains("wmc1_"),
            "{after}"
        );
        host.key(KeyCode::Enter).await;
        assert!(host.panel().result.is_empty());
    }
}

/// Cancel on a raise writes nothing and shows no token.
#[tokio::test]
async fn cancelling_a_raise_writes_nothing_and_shows_no_token() {
    let listen = free_loopback();
    let mut host = Host::new(Some(on(listen)));
    seed(&host, "reader", Level::ReadOnly);
    host.set_status(AgentAccessStatus {
        credentials: vec![credential("reader")],
        ..on(listen)
    });
    let before = host.config();
    host.key(KeyCode::Enter).await;
    host.choose(Id::Level, "Automatic").await;
    for cancel in [KeyCode::Enter, KeyCode::Esc, KeyCode::Char('n')] {
        host.submit().await;
        let confirm = host.panel().confirm.as_ref().expect("a raise asks first");
        assert!(!confirm.primary, "the question opens on Cancel");
        host.key(cancel).await;
        assert!(host.panel().confirm.is_none(), "{cancel:?} cancels");
        assert!(host.panel().form.is_some(), "{cancel:?} keeps the form");
        assert!(host.app.pending_action.is_none() && host.app.agent_secret.is_none());
        assert_eq!(host.config(), before, "{cancel:?}");
    }
    assert!(!host.frame(120, 40).contains("NEW TOKEN"));
}

/// The add form says what Automatic means while it is chosen, in the
/// warning colour, and only then.
#[tokio::test]
async fn the_add_form_on_automatic_shows_the_warning() {
    let mut host = Host::new(Some(on(free_loopback())));
    new_credential(&mut host, "helper").await;
    for label in ["Read only", "Ask for approval", "Automatic"] {
        host.choose(Id::Level, label).await;
        for (width, height) in [(80, 24), (120, 40)] {
            let text = host.frame(width, height);
            assert_eq!(
                reads_whole(&text, WARNING),
                label == "Automatic",
                "{label} at {width}x{height}:\n{text}"
            );
        }
    }
    let lead = &WARNING[..24];
    for (width, height) in [(80, 24), (120, 40)] {
        assert_eq!(
            colour_of(&mut host, width, height, lead),
            Some(crate::tui::theme::T.warning),
            "{width}x{height}"
        );
    }
}

/// An add at Automatic asks once more before anything is written: Cancel
/// keeps the form and writes nothing, the confirm writes the agent at
/// Automatic.
#[tokio::test]
async fn a_new_automatic_agent_asks_once_more() {
    let mut host = Host::new(Some(on(free_loopback())));
    let before = host.config();
    new_credential(&mut host, "helper").await;
    host.choose(Id::Level, "Automatic").await;
    for cancel in [KeyCode::Enter, KeyCode::Esc, KeyCode::Char('n')] {
        host.submit().await;
        assert!(
            host.app.pending_action.is_none(),
            "it asks before it writes"
        );
        let confirm = host.panel().confirm.as_ref().expect("the second question");
        assert!(!confirm.primary, "the question opens on Cancel");
        for (width, height) in [(80, 24), (120, 40)] {
            let text = host.frame(width, height);
            for want in [
                "NEW AUTOMATIC AGENT",
                "Create agent helper as \"Automatic\"?",
                WARNING,
                INSTEAD,
            ] {
                assert!(
                    reads_whole(&text, want),
                    "{want:?} at {width}x{height}: {text}"
                );
            }
            assert!(text.contains(" Create as Automatic "), "{text}");
        }
        host.key(cancel).await;
        assert!(host.panel().confirm.is_none(), "{cancel:?} cancels");
        assert!(host.panel().form.is_some(), "{cancel:?} keeps the form");
        assert!(host.app.pending_action.is_none() && host.app.agent_secret.is_none());
        assert_eq!(host.config(), before, "{cancel:?} wrote");
    }
    host.submit().await;
    host.key(KeyCode::Char('y')).await;
    assert!(
        host.app.pending_action.is_some(),
        "the confirm runs the add"
    );
    host.settle().await;
    let written = entry(&host, "helper").expect("the agent is written");
    assert_eq!(written["level"].as_str(), Some("automatic"));
    assert!(host.app.agent_secret.is_some(), "{:?}", host.panel().result);
    assert!(host.frame(120, 40).contains("AGENT CREATED"));
}

/// The setup form at Automatic shows the warning and asks the same
/// question first; the address question still follows when the status is
/// unknown, and with access off the confirm turns it on at once.
#[tokio::test]
async fn the_setup_form_on_automatic_asks_once_more_then_the_address_question() {
    let mut host = Host::new(None);
    let before = host.config();
    host.key(KeyCode::Char('o')).await;
    host.key(KeyCode::Char('o')).await;
    let listen = free_loopback();
    host.at_loopback(&listen.to_string()).await;
    host.choose(Id::Level, "Automatic").await;
    for (width, height) in [(80, 24), (120, 40)] {
        let text = host.frame(width, height);
        assert!(reads_whole(&text, WARNING), "{width}x{height}:\n{text}");
    }
    host.submit().await;
    assert!(
        host.app.pending_action.is_none(),
        "it asks before it writes"
    );
    let text = host.frame(100, 30);
    for want in ["Create agent agent as \"Automatic\"?", WARNING, INSTEAD] {
        assert!(reads_whole(&text, want), "{want:?} in {text}");
    }
    assert!(
        !text.contains("Status unknown"),
        "the address comes next: {text}"
    );
    host.key(KeyCode::Esc).await;
    assert!(host.panel().confirm.is_none() && host.panel().form.is_some());
    assert_eq!(host.config(), before);

    host.submit().await;
    host.key(KeyCode::Char('y')).await;
    assert!(
        host.app.pending_action.is_none(),
        "the address question first"
    );
    let text = host.frame(100, 30);
    assert!(text.contains("Status unknown"), "{text}");
    assert!(
        squash(&text).contains(&squash(&format!("Turn agent access on at {listen}?"))),
        "{text}"
    );
    assert_eq!(host.config(), before);
    host.key(KeyCode::Char('y')).await;
    host.settle().await;
    assert!(host.app.agent_secret.is_some(), "{:?}", host.panel().error);
    let written = entry(&host, "agent").expect("the first agent is written");
    assert_eq!(written["level"].as_str(), Some("automatic"));

    // Off: no address question, so the confirm turns it on.
    let mut host = Host::new(Some(off()));
    host.key(KeyCode::Char('o')).await;
    host.at_loopback(&free_loopback().to_string()).await;
    host.choose(Id::Level, "Automatic").await;
    host.submit().await;
    assert!(
        host.app.pending_action.is_none(),
        "it asks before it writes"
    );
    host.key(KeyCode::Char('y')).await;
    assert!(host.app.pending_action.is_some(), "the confirm runs enable");
    host.settle().await;
    let written = entry(&host, "agent").expect("the first agent is written");
    assert_eq!(written["level"].as_str(), Some("automatic"));

    // A name that exists is kept at its level, so nothing is created and
    // nothing is asked.
    let mut host = Host::new(Some(off()));
    seed(&host, "agent", Level::ReadOnly);
    host.key(KeyCode::Char('o')).await;
    host.at_loopback(&free_loopback().to_string()).await;
    host.choose(Id::Level, "Automatic").await;
    host.submit().await;
    assert!(host.panel().confirm.is_none(), "a kept agent asks nothing");
    assert!(host.app.pending_action.is_some());
    host.settle().await;
    let written = entry(&host, "agent").expect("the agent is kept");
    assert_eq!(written["level"].as_str(), Some("read-only"));
}

/// A raise gives the agent a new token under the id it has, as `warden
/// credential level` does: the token is only in the "New token" modal, and
/// nothing keeps it once the modal closes.
#[tokio::test]
async fn a_raise_shows_the_new_token_only_in_its_modal() {
    let listen = free_loopback();
    let mut host = Host::new(Some(on(listen)));
    let old = credential::add(
        &host.tree.master,
        now(),
        "helper",
        Level::AskForApproval,
        false,
        None,
    )
    .unwrap();
    let old_id = old.credential.id.clone();
    let old_token = token_of(&secret_text(&old).0);
    drop(old);
    host.set_status(AgentAccessStatus {
        credentials: vec![with_level("helper", "ask-for-approval")],
        ..on(listen)
    });
    host.key(KeyCode::Enter).await;
    host.key(KeyCode::Right).await;
    host.submit().await;
    assert!(matches!(
        host.panel().confirm.as_ref().map(|confirm| &confirm.act),
        Some(Act::Level { name, level: Level::Automatic, .. }) if name == "helper"
    ));
    let text = host.frame(80, 24);
    for want in [
        "Change agent helper to \"Automatic\"?",
        WARNING,
        RAISED_SECRET,
    ] {
        assert!(reads_whole(&text, want), "{want:?} in {text}");
    }
    assert!(text.contains(" Make it Automatic "), "{text}");
    host.key(KeyCode::Char('y')).await;
    assert!(host.app.pending_action.is_some(), "the write is an action");
    host.settle().await;
    assert!(host.app.agent_secret.is_some(), "{:?}", host.panel().result);

    let token = host.token_on_screen();
    assert!(token.starts_with("wmc1_") && token != old_token, "{token}");
    let secret = token[token.len() - 64..].to_owned();
    let written = entry(&host, "helper").expect("the agent stays");
    assert_eq!(written["level"].as_str(), Some("automatic"));
    assert_eq!(
        written["id"].as_str(),
        Some(old_id.as_str()),
        "the id stays"
    );
    assert!(token.contains(&old_id), "{token}");
    let config = host.config();
    assert!(!config.contains(&secret) && !config.contains(&old_token));
    let screen = squash(&host.frame(120, 40));
    for text in ["NEW TOKEN", "helper", "Automatic", OLD_TOKEN] {
        assert!(screen.contains(&squash(text)), "{text:?} in {screen}");
    }
    let result = host.panel().result.clone();
    assert_eq!(result[0], level_line("helper", Level::Automatic, true));
    let (reloaded, _, _) = reload_lines(&Applied::NotRunning, LEVEL_UNTIL);
    assert!(result.ends_with(&reloaded), "{result:?}");
    for kept in [
        host.kept_text(),
        format!("{:?}", host.app.agent_secret),
        format!("{:?}", host.app.agents),
        status_text(&host),
    ] {
        assert!(!kept.contains(&secret) && !kept.contains("wmc1_"), "{kept}");
    }
    host.key(KeyCode::Enter).await;
    host.key(KeyCode::Enter).await;
    assert!(host.app.agent_secret.is_none());
    let seen = [host.frame(120, 40), host.kept_text()].join("\n");
    assert!(!seen.contains(&secret) && !seen.contains("wmc1_"), "{seen}");
}

/// The level form compares with the entry on disk when it is sent, as the
/// write does, not with the daemon's last status: the level the entry has
/// writes nothing, and a raise from it says the token changes.
#[tokio::test]
async fn the_level_form_compares_with_the_entry_on_disk_at_submit() {
    let listen = free_loopback();
    let mut host = Host::new(Some(on(listen)));
    seed(&host, "helper", Level::AskForApproval);
    host.set_status(AgentAccessStatus {
        credentials: vec![credential("helper")],
        ..on(listen)
    });
    let before = host.config();
    host.key(KeyCode::Enter).await;
    // Ask for approval, which the entry on disk has: nothing written,
    // nothing asked.
    host.choose(Id::Level, "Ask for approval").await;
    host.submit().await;
    assert!(host.panel().form.is_none() && host.panel().confirm.is_none());
    assert!(host.app.pending_action.is_none());
    assert_eq!(
        status_text(&host),
        "helper already Ask for approval: nothing written"
    );
    assert_eq!(host.config(), before);
    // Automatic, a raise from it: the confirm says the token changes.
    host.key(KeyCode::Enter).await;
    host.choose(Id::Level, "Automatic").await;
    host.submit().await;
    assert!(matches!(
        host.panel().confirm.as_ref().map(|confirm| &confirm.act),
        Some(Act::Level { name, level: Level::Automatic, raise: true }) if name == "helper"
    ));
    let text = host.frame(80, 24);
    assert!(reads_whole(&text, RAISED_SECRET), "{text}");
    assert_eq!(host.config(), before);
}

/// The level form keeps the agent it opened on: a status that moves the
/// rows under it does not move the change onto another agent.
#[tokio::test]
async fn the_level_form_keeps_the_agent_it_opened_on() {
    let listen = free_loopback();
    let mut host = Host::new(Some(on(listen)));
    host.set_status(AgentAccessStatus {
        credentials: vec![
            with_level("helper", "ask-for-approval"),
            with_level("other", "automatic"),
        ],
        ..on(listen)
    });
    host.key(KeyCode::Enter).await;
    host.set_status(AgentAccessStatus {
        credentials: vec![with_level("other", "automatic")],
        ..on(listen)
    });
    host.key(KeyCode::Right).await;
    host.submit().await;
    assert!(matches!(
        host.panel().confirm.as_ref().map(|confirm| &confirm.act),
        Some(Act::Level { name, level: Level::Automatic, .. }) if name == "helper"
    ));
}

#[tokio::test]
async fn revoke_asks_first_and_cancel_writes_nothing() {
    let listen = free_loopback();
    let mut host = Host::new(Some(on(listen)));
    seed(&host, "reader", Level::ReadOnly);
    host.set_status(AgentAccessStatus {
        credentials: vec![credential("reader")],
        ..on(listen)
    });
    let before = host.config();
    for cancel in [KeyCode::Enter, KeyCode::Esc, KeyCode::Char('n')] {
        host.key(KeyCode::Char('d')).await;
        assert!(matches!(
            host.panel().confirm.as_ref().map(|confirm| &confirm.act),
            Some(Act::Revoke { name }) if name == "reader"
        ));
        let text = host.frame(80, 24);
        assert!(text.contains("Revoke agent reader?"), "{text}");
        assert!(
            squash(&text).contains(&squash(
                "Agents using it can change nothing from now on and lose access at the next reload"
            )),
            "{text}"
        );
        host.key(cancel).await;
        assert!(host.panel().confirm.is_none(), "{cancel:?} cancels");
        assert!(host.app.pending_action.is_none());
    }
    assert_eq!(host.config(), before);
}

#[tokio::test]
async fn revoke_removes_the_credential_and_reports_the_reload() {
    let listen = free_loopback();
    let mut host = Host::new(Some(on(listen)));
    seed(&host, "reader", Level::ReadOnly);
    seed(&host, "helper", Level::AskForApproval);
    host.set_status(AgentAccessStatus {
        credentials: vec![
            credential("reader"),
            with_level("helper", "ask-for-approval"),
        ],
        ..on(listen)
    });
    host.key(KeyCode::Char('d')).await;
    host.key(KeyCode::Tab).await;
    host.key(KeyCode::Enter).await;
    host.settle().await;
    assert!(entry(&host, "reader").is_none(), "{}", host.config());
    assert!(entry(&host, "helper").is_some(), "only the one is gone");
    let result = host.panel().result.clone();
    assert_eq!(result[0], revoked_line("reader"));
    let (reloaded, _, _) = reload_lines(&Applied::NotRunning, OLD_SECRET_UNTIL);
    assert_eq!(result[1..], reloaded[..]);

    // The status still lists it: a second revoke gets the CLI's refusal.
    host.key(KeyCode::Enter).await;
    let before = host.config();
    host.key(KeyCode::Char('d')).await;
    host.key(KeyCode::Char('y')).await;
    host.settle().await;
    let refusal = credential::revoke(&host.tree.master, now(), "reader").unwrap_err();
    assert_eq!(host.panel().result, [failure_text(&refusal)]);
    assert_eq!(host.config(), before);
}

/// `t` asks first, on Cancel, with the reason and what becomes of the old
/// token; a cancel writes nothing.
#[tokio::test]
async fn regenerate_token_asks_first_and_cancel_writes_nothing() {
    let listen = free_loopback();
    let mut host = Host::new(Some(on(listen)));
    seed(&host, "laptop", Level::ReadOnly);
    host.set_status(AgentAccessStatus {
        credentials: vec![credential("laptop")],
        ..on(listen)
    });
    let before = host.config();
    for cancel in [KeyCode::Enter, KeyCode::Esc, KeyCode::Char('n')] {
        host.key(KeyCode::Char('t')).await;
        let confirm = host.panel().confirm.as_ref().expect("t asks first");
        assert!(
            matches!(&confirm.act, Act::Replace { name } if name == "laptop"),
            "{:?}",
            confirm.act
        );
        assert!(!confirm.primary, "the question opens on Cancel");
        let text = host.frame(80, 24);
        for want in [
            "Give agent laptop a new token?",
            "The old token can change nothing from now on",
            "Use it if the token leaked.",
            "From now on the old token can change nothing; it can still read until the daemon \
             reloads, then it is refused.",
        ] {
            assert!(squash(&text).contains(&squash(want)), "{want:?} in {text}");
        }
        host.key(cancel).await;
        assert!(host.panel().confirm.is_none(), "{cancel:?} cancels");
        assert!(host.app.pending_action.is_none());
    }
    assert_eq!(host.config(), before);
}

/// The value of `WARDEN_TOKEN=` in a `.env` block.
fn token_of(block: &str) -> String {
    block
        .lines()
        .find_map(|line| line.strip_prefix("WARDEN_TOKEN="))
        .expect("the block has the token")
        .to_owned()
}

/// After the confirm the agent has a new id and token, as `warden
/// credential replace` gives it: the new token is only in the "New token"
/// modal, which says the old one works until the reload, and nothing keeps
/// it once the modal closes.
#[tokio::test]
async fn regenerate_token_shows_the_new_token_only_in_its_modal() {
    let listen = free_loopback();
    let mut host = Host::new(Some(on(listen)));
    let old = credential::add(
        &host.tree.master,
        now(),
        "laptop",
        Level::AskForApproval,
        false,
        None,
    )
    .unwrap();
    let old_id = old.credential.id.clone();
    let old_token = token_of(&secret_text(&old).0);
    drop(old);
    host.set_status(AgentAccessStatus {
        credentials: vec![with_level("laptop", "ask-for-approval")],
        ..on(listen)
    });
    host.key(KeyCode::Char('t')).await;
    host.key(KeyCode::Tab).await;
    host.key(KeyCode::Enter).await;
    assert!(host.app.pending_action.is_some(), "the write is an action");
    host.settle().await;
    assert!(host.app.agent_secret.is_some(), "{:?}", host.panel().result);

    let token = host.token_on_screen();
    assert!(token.starts_with("wmc1_") && token != old_token, "{token}");
    let secret = token[token.len() - 64..].to_owned();
    let written = entry(&host, "laptop").expect("the agent stays");
    let new_id = written["id"].as_str().unwrap().to_owned();
    assert_ne!(new_id, old_id, "a new id goes with the new token");
    assert!(token.contains(&new_id), "{token}");
    assert_eq!(written["level"].as_str(), Some("ask-for-approval"));
    let config = host.config();
    assert!(!config.contains(&secret) && !config.contains(&old_token));
    assert!(host.frame(80, 24).contains("NEW TOKEN"));
    for (width, height) in [(80, 32), (MODAL_W, 30), (120, 40)] {
        let screen = host.frame(width, height);
        for text in ["NEW TOKEN", "laptop", "Ask for approval", OLD_TOKEN] {
            assert!(
                squash(&screen).contains(&squash(text)),
                "{text:?} at {width}x{height}: {screen}"
            );
        }
        assert!(!screen.contains("AGENT CREATED"), "{screen}");
    }
    // A new token goes in the plugin or in the file; the client already has
    // Warden, so no install steps.
    let whole = squash(&host.frame(120, 60));
    assert!(whole.contains(&squash(SAVE_STEPS[2])), "{whole}");
    assert!(whole.contains(&squash(NEW_TOKEN_PLUGIN)), "{whole}");
    assert!(!whole.contains(&squash(setup::CLIENT_HEAD)), "{whole}");

    // The leaf keeps the CLI's lines and the grace of the old token; only
    // the modal holds the new one.
    let result = host.panel().result.clone();
    assert!(
        result[0].starts_with("Gave credential laptop (id "),
        "{result:?}"
    );
    let (reloaded, _, _) = reload_lines(&Applied::NotRunning, OLD_SECRET_UNTIL);
    assert!(result.ends_with(&reloaded), "{result:?}");
    for kept in [
        host.kept_text(),
        format!("{:?}", host.app.agent_secret),
        format!("{:?}", host.app.agents),
        status_text(&host),
    ] {
        assert!(!kept.contains(&secret) && !kept.contains("wmc1_"), "{kept}");
    }
    let failed = Applied::Failed("the daemon refused the config".into());
    jobs::show_reload(&mut host.app, &failed, OLD_SECRET_UNTIL, None);
    assert!(
        host.panel().result.join("\n").contains(OLD_SECRET_UNTIL),
        "{:?}",
        host.panel().result
    );

    host.key(KeyCode::Enter).await;
    host.key(KeyCode::Enter).await;
    assert!(host.app.agent_secret.is_none());
    let mut seen = vec![host.frame(80, 24), host.frame(120, 40), host.kept_text()];
    host.key(KeyCode::Enter).await;
    seen.extend([host.frame(120, 40), host.kept_text()]);
    let seen = seen.join("\n");
    assert!(!seen.contains(&secret), "the token outlived its modal");
    assert!(!seen.contains("wmc1_"), "the token outlived its modal");
}

/// The replace job gives the new block to the "New token" modal alone, and
/// its reload says the old token can still read until a reload succeeds.
#[tokio::test]
async fn the_replace_job_hands_the_new_token_to_the_modal_alone() {
    let host = Host::new(Some(off()));
    seed(&host, "laptop", Level::ReadOnly);
    let done = jobs::replace_work(&host.tree.master, "laptop", now());
    let dialog = done.secret.as_ref().expect("a new token");
    let token = token_of(dialog.block_for_test());
    assert_eq!(dialog.facts_for_test().name, "laptop");
    let lines = done.lines_for_test().join("\n");
    assert!(
        !lines.contains(&token) && !lines.contains("wmc1_"),
        "{lines}"
    );
    assert!(lines.contains("Gave credential laptop"), "{lines}");
    let plan = format!("{:?}", done.reload.as_ref().expect("the write reloads"));
    assert!(
        !plan.contains(&token) && plan.contains(OLD_SECRET_UNTIL),
        "{plan}"
    );

    // An agent the config does not hold gets the CLI's refusal and no modal.
    let done = jobs::replace_work(&host.tree.master, "nobody", now());
    assert!(done.secret.is_none());
    let Err(refusal) = credential::replace(&host.tree.master, now(), "nobody", None) else {
        panic!("an unknown name is refused");
    };
    assert_eq!(done.error, Some(failure_text(&refusal)));
}

/// While a job that issues a secret runs, q and Ctrl+C wait for it and the
/// status line names that job: a new agent, or a new token.
#[tokio::test]
async fn q_and_ctrl_c_name_the_secret_job_they_wait_for() {
    let listen = free_loopback();
    for (job, said) in [
        ('a', "a credential is being created; wait"),
        ('t', "a new token is being written; wait"),
    ] {
        let mut host = Host::new(Some(on(listen)));
        seed(&host, "laptop", Level::ReadOnly);
        host.set_status(AgentAccessStatus {
            credentials: vec![credential("laptop")],
            ..on(listen)
        });
        if job == 'a' {
            new_credential(&mut host, "phone").await;
            host.submit().await;
        } else {
            host.key(KeyCode::Char('t')).await;
            host.key(KeyCode::Char('y')).await;
        }
        assert!(host.app.pending_action.is_some(), "{job}");
        assert!(!host.key(KeyCode::Char('q')).await, "{job}: q waits");
        assert_eq!(status_text(&host), said, "{job}");
        assert!(
            !host.chord(KeyCode::Char('c'), KeyModifiers::CONTROL).await,
            "{job}: Ctrl+C waits"
        );
        assert_eq!(status_text(&host), said, "{job}");
        host.settle().await;
        assert!(
            host.app.agent_secret.is_some(),
            "{job}: the secret still opens"
        );
    }
}

#[tokio::test]
async fn credential_keys_on_an_empty_list_do_nothing() {
    let empty = AgentAccessStatus {
        credentials: Vec::new(),
        ..on(free_loopback())
    };
    for access in [Some(empty), None] {
        let mut host = Host::new(access);
        let before = host.config();
        for key in [
            KeyCode::Enter,
            KeyCode::Char('e'),
            KeyCode::Char('d'),
            KeyCode::Char('t'),
        ] {
            host.key(key).await;
            let panel = host.panel();
            assert!(panel.confirm.is_none() && panel.form.is_none(), "{key:?}");
            assert!(host.app.pending_action.is_none());
        }
        assert_eq!(host.config(), before);
        // A first credential needs no row.
        host.key(KeyCode::Char('a')).await;
        assert_eq!(host.form_mut().kind, Kind::Credential);
    }
}

#[tokio::test]
async fn credential_captures() {
    let listen = free_loopback();
    let mut host = Host::new(Some(on(listen)));
    new_credential(&mut host, "laptop").await;
    host.choose(Id::Level, "Ask for approval").await;
    capture_both("agent-new-credential-form", &mut host);
    host.submit().await;
    host.settle().await;
    for (width, height) in [(80, 24), (120, 40)] {
        capture_masked("agent-new-credential-secret", &mut host, width, height);
    }
    host.key(KeyCode::Enter).await;
    for (width, height) in [(80, 24), (120, 40)] {
        capture_masked("agent-new-credential-sure", &mut host, width, height);
    }
    host.key(KeyCode::Esc).await;
    host.key(KeyCode::Char('c')).await;
    for (width, height) in [(80, 24), (120, 40)] {
        capture_masked("agent-new-credential-copied", &mut host, width, height);
    }
    host.key(KeyCode::Enter).await;
    for (width, height) in [(80, 24), (120, 40)] {
        capture_masked("agent-new-credential-copied-sure", &mut host, width, height);
    }
    host.key(KeyCode::Enter).await;
    capture_both("agent-new-credential-result", &mut host);
    host.key(KeyCode::Enter).await;

    host.set_status(AgentAccessStatus {
        credentials: vec![
            with_level("laptop", "ask-for-approval"),
            credential("reader"),
        ],
        ..on(listen)
    });
    host.key(KeyCode::Enter).await;
    capture_both("agent-level-form", &mut host);
    host.key(KeyCode::Right).await;
    host.submit().await;
    capture_both("agent-level-confirm", &mut host);
    host.key(KeyCode::Esc).await;
    host.key(KeyCode::Esc).await;
    host.key(KeyCode::Char('d')).await;
    capture_both("agent-revoke-confirm", &mut host);
    host.key(KeyCode::Esc).await;
    host.key(KeyCode::Char('t')).await;
    capture_both("agent-regenerate-token-confirm", &mut host);
    host.key(KeyCode::Char('y')).await;
    host.settle().await;
    for (width, height) in [(80, 24), (120, 40)] {
        capture_masked("agent-new-token", &mut host, width, height);
    }
    host.key(KeyCode::Char('c')).await;
    for (width, height) in [(80, 24), (120, 40)] {
        capture_masked("agent-new-token-copied", &mut host, width, height);
    }
    host.key(KeyCode::Enter).await;
    for (width, height) in [(80, 24), (120, 40)] {
        capture_masked("agent-new-token-copied-sure", &mut host, width, height);
    }
}

/// The three levels in the list and the details, the Automatic warning and
/// question, the raise and lower confirms and the token after a raise, at
/// 120x40 and 80x24, for the lane's notes.
#[tokio::test]
async fn level_captures() {
    let sizes = [(120, 40), (80, 24)];
    let listen = free_loopback();
    let mut host = Host::new(Some(on(listen)));
    seed(&host, "reader", Level::ReadOnly);
    seed(&host, "asker", Level::AskForApproval);
    seed(&host, "auto", Level::Automatic);
    host.set_status(AgentAccessStatus {
        credentials: vec![
            credential("reader"),
            with_level("asker", "ask-for-approval"),
            with_level("auto", "automatic"),
        ],
        ..on(listen)
    });
    for name in ["reader", "asker", "auto"] {
        host.app.agents.selected_id = Some(format!("id-{name}"));
        for (width, height) in sizes {
            capture(&format!("agents-list-{name}"), &mut host.app, width, height);
        }
        // Narrow, the details follow the list after the arrow.
        host.key(KeyCode::Right).await;
        capture(&format!("agents-details-{name}"), &mut host.app, 80, 24);
        host.key(KeyCode::Left).await;
    }

    host.app.agents.selected_id = Some("id-reader".into());
    host.key(KeyCode::Enter).await;
    for (width, height) in sizes {
        capture("agent-level-form-read-only", &mut host.app, width, height);
    }
    host.choose(Id::Level, "Ask for approval").await;
    host.submit().await;
    for (width, height) in sizes {
        capture(
            "agent-raise-confirm-from-read-only",
            &mut host.app,
            width,
            height,
        );
    }
    host.key(KeyCode::Esc).await;
    host.choose(Id::Level, "Automatic").await;
    for (width, height) in sizes {
        capture("agent-level-form-automatic", &mut host.app, width, height);
    }
    host.submit().await;
    for (width, height) in sizes {
        capture(
            "agent-raise-confirm-to-automatic",
            &mut host.app,
            width,
            height,
        );
    }
    host.key(KeyCode::Esc).await;
    host.key(KeyCode::Esc).await;

    host.app.agents.selected_id = Some("id-auto".into());
    host.key(KeyCode::Enter).await;
    host.choose(Id::Level, "Read only").await;
    host.submit().await;
    for (width, height) in sizes {
        capture("agent-lower-confirm", &mut host.app, width, height);
    }
    host.key(KeyCode::Esc).await;
    host.key(KeyCode::Esc).await;

    host.app.agents.selected_id = Some("id-asker".into());
    host.key(KeyCode::Char('t')).await;
    for (width, height) in sizes {
        capture("agent-replace-confirm", &mut host.app, width, height);
    }
    host.key(KeyCode::Esc).await;

    host.app.agents.selected_id = Some("id-reader".into());
    host.key(KeyCode::Enter).await;
    host.choose(Id::Level, "Ask for approval").await;
    host.submit().await;
    host.key(KeyCode::Char('y')).await;
    host.settle().await;
    for (width, height) in sizes {
        capture_masked("agent-raise-new-token", &mut host, width, height);
    }

    let mut host = Host::new(Some(on(free_loopback())));
    new_credential(&mut host, "helper").await;
    host.choose(Id::Level, "Automatic").await;
    for (width, height) in sizes {
        capture("agent-new-form-automatic", &mut host.app, width, height);
    }
    host.submit().await;
    for (width, height) in sizes {
        capture("agent-new-automatic-confirm", &mut host.app, width, height);
    }

    let mut host = Host::new(Some(off()));
    host.key(KeyCode::Char('o')).await;
    host.choose(Id::Level, "Automatic").await;
    for (width, height) in sizes {
        capture("agent-setup-form-automatic", &mut host.app, width, height);
    }
}

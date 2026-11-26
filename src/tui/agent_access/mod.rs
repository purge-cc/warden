//! The agents of Configuration › Agents: the daemon's agent-access
//! status (address, certificate, credentials) read from `DaemonStatus`, and
//! the forms and confirms that change it.
//!
//! The leaf keeps no policy of its own. `None` status means the daemon sent
//! no agent block (down, safe mode); it is shown as unavailable, never as off.

mod forms;
mod jobs;
pub(crate) mod levels;
pub(crate) mod render;
pub(crate) mod secret;
#[cfg(test)]
pub(crate) mod tests;

use std::path::Path;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use forms::{Act, Confirm, Form, Kind, New, Step};

use crate::ipc::protocol::AgentCredentialStatus;
use crate::mcp::credential::Level;
use crate::tui::app::{App, Leaf};

pub(crate) use render::{render_card, render_confirm, render_form_card, render_result};

/// What the leaf remembers of its agents between frames. The focused agent is
/// `AgentsState::selected_id`.
#[derive(Debug, Clone, Default)]
pub(crate) struct Panel {
    pub(crate) form: Option<Form>,
    pub(crate) confirm: Option<Confirm>,
    /// Why the form was refused or failed; the form stays open.
    pub(crate) error: Option<String>,
    /// What the last change printed, as the CLI prints it: shown until Enter
    /// or Esc, and not cleared by any other key.
    pub(crate) result: Vec<String>,
    pub(crate) scroll: usize,
    /// Rows of the result beyond the screen, set while drawing.
    pub(crate) max_scroll: std::cell::Cell<usize>,
}

/// The agent-access block of the last daemon status.
pub(crate) use crate::tui::agent_state::access as status;

impl Panel {
    /// A form, a confirm or a result is open: it owns every key.
    pub(crate) fn is_open(&self) -> bool {
        self.form.is_some() || self.confirm.is_some() || !self.result.is_empty()
    }
}

/// The keys that quit from what is open: not while a form takes text.
pub(crate) fn quits(app: &App, key: KeyEvent) -> bool {
    app.agents.access.form.is_none()
        && (key.code == KeyCode::Char('q')
            || (key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL)))
}

/// Close what an accepted job had on screen: a form or a confirm. The job
/// goes on and writes its result into the leaf.
pub(crate) fn detach(app: &mut App) {
    let panel = &mut app.agents.access;
    panel.form = None;
    panel.confirm = None;
    panel.error = None;
}

/// The footer while the token modal is open.
pub(crate) fn secret_hint(app: &App) -> Option<&'static str> {
    secret::hint(app)
}

/// What the leaf shows, while it is on screen: a job's result can wait in
/// it behind another tab.
pub(crate) fn in_front(app: &App) -> Option<&Panel> {
    (app.active_leaf == Leaf::Agents).then_some(&app.agents.access)
}

/// The agent the selection is on, as it is drawn: by id, else by name,
/// else the first.
pub(crate) fn focused(app: &App) -> Option<&AgentCredentialStatus> {
    let credentials = &status(app)?.credentials;
    let index = crate::tui::tabs::agents::selected_row(app, credentials).unwrap_or(0);
    credentials.get(index)
}

/// The level a level form starts from: `None` for a level this build does
/// not know.
fn current_level(credential: &AgentCredentialStatus) -> Option<Level> {
    levels::of(credential).map(|row| row.level)
}

/// The footer for the leaf on screen, or `None` when it is not: the keys of
/// the list, which have no button. The global keys share the 80 columns.
pub(crate) fn footer_hint(app: &App) -> Option<&'static str> {
    let panel = in_front(app)?;
    let state = status(app).map(|access| access.enabled);
    Some(if panel.confirm.is_some() {
        "\u{2190}\u{2192} choose \u{b7} Enter confirm \u{b7} Esc cancel"
    } else if panel.form.is_some() {
        "Tab move \u{b7} \u{2190}\u{2192} change \u{b7} Ctrl+S apply \u{b7} Esc cancel"
    } else if !panel.result.is_empty() {
        "\u{2191}\u{2193} scroll \u{b7} Enter/Esc close"
    } else if app.agents.access_card {
        match state {
            Some(true) => "o turn off \u{b7} l address \u{b7} c new certificate \u{b7} Esc close",
            Some(false) => "o set up \u{b7} c new certificate \u{b7} Esc close",
            None => "o set up \u{b7} x turn off \u{b7} c new certificate \u{b7} Esc close",
        }
    } else {
        let off = state == Some(false);
        match (focused(app).map(current_level), off) {
            (None, false) => "a new \u{b7} o access",
            (None, true) => "a new \u{b7} o set up",
            (Some(None), false) => "a new \u{b7} d revoke \u{b7} o access",
            (Some(None), true) => "a new \u{b7} d revoke \u{b7} o set up",
            (Some(Some(_)), false) => "a new \u{b7} Enter level \u{b7} d revoke \u{b7} o access",
            (Some(Some(_)), true) => "a new \u{b7} Enter level \u{b7} d revoke \u{b7} o set up",
        }
    })
}

/// The keys of an open form, confirm or result: each owns every key, and the
/// ones it does not bind do nothing.
pub(crate) fn handle_key(app: &mut App, key: KeyEvent, config_path: &Path) {
    let panel = &mut app.agents.access;
    if let Some(confirm) = panel.confirm.as_mut() {
        match confirm.handle_key(key.code) {
            Some(true) => confirmed(app, config_path),
            Some(false) => panel.confirm = None,
            None => {}
        }
        return;
    }
    if let Some(form) = panel.form.as_mut() {
        panel.error = None;
        match form.handle_key(key) {
            Step::Cancel => panel.form = None,
            Step::Submit => submit_form(app, config_path),
            Step::Stay => {}
        }
        return;
    }
    if !panel.result.is_empty() {
        match key.code {
            KeyCode::Enter | KeyCode::Esc => {
                panel.result.clear();
                panel.scroll = 0;
            }
            KeyCode::Up => panel.scroll = panel.scroll.saturating_sub(1),
            KeyCode::Down => panel.scroll = (panel.scroll + 1).min(panel.max_scroll.get()),
            KeyCode::PageUp => panel.scroll = panel.scroll.saturating_sub(8),
            KeyCode::PageDown => panel.scroll = (panel.scroll + 8).min(panel.max_scroll.get()),
            KeyCode::Home => panel.scroll = 0,
            KeyCode::End => panel.scroll = panel.max_scroll.get(),
            _ => {}
        }
    }
}

/// A key of the leaf with nothing open over it. False when the key binds
/// nothing here.
pub(crate) fn leaf_key(app: &mut App, key: KeyEvent) -> bool {
    let state = status(app).map(|access| access.enabled);
    // Read now: a later status can move the rows under the form or confirm.
    let row = focused(app).map(|credential| (credential.name.clone(), current_level(credential)));
    let panel = &mut app.agents.access;
    match key.code {
        // Off sets it up at once; on and unknown open the Agent access card.
        KeyCode::Char('o') if state == Some(false) => open_setup(app, Kind::Setup),
        KeyCode::Char('o') => app.agents.access_card = true,
        KeyCode::Char('a') => panel.form = Some(Form::credential()),
        // A row's keys: nothing without a row, and a level for a level this
        // build knows.
        KeyCode::Enter | KeyCode::Char('e') => match row {
            Some((name, Some(level))) => panel.form = Some(Form::level(name, level)),
            Some((_, None)) => app.status_info(levels::UNKNOWN.into()),
            None => {}
        },
        KeyCode::Char('d') | KeyCode::Delete => {
            if let Some((name, _)) = row {
                panel.confirm = Some(Confirm::new(Act::Revoke { name }));
            }
        }
        KeyCode::Char('t') => {
            if let Some((name, _)) = row {
                panel.confirm = Some(Confirm::new(Act::Replace { name }));
            }
        }
        _ => return false,
    }
    true
}

/// A key of the Agent access card. An action closes the card and opens its
/// form or its question; the keys it does not bind do nothing.
pub(crate) fn card_key(app: &mut App, key: KeyEvent) {
    let state = status(app).map(|access| access.enabled);
    match key.code {
        KeyCode::Esc => {}
        // On turns it off, after asking; off and unknown set it up.
        KeyCode::Char('o') if state == Some(true) => {
            app.agents.access.confirm = Some(Confirm::new(Act::Disable { unknown: false }));
        }
        KeyCode::Char('o') => open_setup(app, Kind::Setup),
        // Without a status there is no on or off to flip: turning off has
        // its own key, and asks.
        KeyCode::Char('x') if state.is_none() => {
            app.agents.access.confirm = Some(Confirm::new(Act::Disable { unknown: true }));
        }
        KeyCode::Char('l') => open_setup(app, Kind::Address),
        KeyCode::Char('c') => {
            app.agents.access.form = Some(Form::regenerate());
            app.agents.access.error = None;
        }
        _ => return,
    }
    app.agents.access_card = false;
}

fn open_setup(app: &mut App, kind: Kind) {
    let form = Form::setup(kind, status(app));
    let panel = &mut app.agents.access;
    panel.form = Some(form);
    panel.error = None;
}

/// A submitted form: the setup request goes on to `enable` (see
/// [`enable_or_ask`]); the certificate waits for its confirm; a new
/// credential goes to `add`, which cuts no access. A new credential at
/// Automatic, from either form, is asked about once more first.
fn submit_form(app: &mut App, config_path: &Path) {
    let panel = &mut app.agents.access;
    let Some(form) = panel.form.as_ref() else {
        return;
    };
    if form.kind == Kind::Regenerate {
        panel.confirm = Some(Confirm::new(Act::Regenerate { sans: form.names() }));
        return;
    }
    if let Some((name, _)) = form.target.clone() {
        // The entry on disk decides, as `set_level` reads it: the daemon's
        // status may lag the config. The level it has writes nothing and
        // needs no question.
        let level = form.chosen();
        let now = time::OffsetDateTime::now_utc();
        let current = crate::cli::commands::credential::level_on_disk(config_path, &name, now);
        if current == Some(level) {
            panel.form = None;
            app.status_info(format!(
                "{} already {}: nothing written",
                crate::tui::text::terminal_safe(&name),
                levels::of_level(level).label
            ));
        } else {
            // A raise, which gives a new token, as `set_level` decides it.
            panel.confirm = Some(Confirm::new(Act::Level {
                name,
                level,
                raise: current.is_none_or(|current| level > current),
            }));
        }
        return;
    }
    let now = time::OffsetDateTime::now_utc();
    if form.kind == Kind::Credential {
        match form.credential_input(now) {
            Ok(input) if input.level == Level::Automatic => {
                panel.confirm = Some(Confirm::new(Act::NewAutomatic {
                    next: New::Add(input),
                }));
            }
            Ok(input) => jobs::add(app, input, config_path),
            Err(error) => panel.error = Some(error),
        }
        return;
    }
    let input = match form.setup_input(now) {
        Ok(input) => input,
        Err(error) => {
            panel.error = Some(error);
            return;
        }
    };
    // A name that exists is kept at its level, as `enable` keeps it.
    if input.level == Level::Automatic
        && !crate::cli::commands::agent::setup::has_credential(config_path, &input.name, now)
    {
        panel.confirm = Some(Confirm::new(Act::NewAutomatic {
            next: New::Setup(input),
        }));
        return;
    }
    enable_or_ask(app, input, config_path);
}

/// The setup request goes on to `enable`, after a confirm when it moves an
/// address that is on, or when the status is unknown.
fn enable_or_ask(app: &mut App, input: forms::SetupInput, config_path: &Path) {
    // `None`: no status; `Some(None)`: off; `Some(Some(listen))`: on there.
    let on_at = status(app).map(|access| access.enabled.then(|| access.listen.clone()));
    let panel = &mut app.agents.access;
    match on_at {
        None => panel.confirm = Some(Confirm::new(Act::Address { from: None, input })),
        Some(Some(from)) if from.parse() != Ok(input.listen) => {
            panel.confirm = Some(Confirm::new(Act::Address {
                from: Some(from),
                input,
            }));
        }
        _ => jobs::enable(app, input, config_path),
    }
}

fn confirmed(app: &mut App, config_path: &Path) {
    let Some(confirm) = app.agents.access.confirm.take() else {
        return;
    };
    match confirm.act {
        Act::Disable { .. } => jobs::disable(app, config_path),
        Act::Regenerate { sans } => jobs::regenerate(app, sans, config_path),
        Act::Address { input, .. } => jobs::enable(app, input, config_path),
        Act::Revoke { name } => jobs::revoke(app, name, config_path),
        Act::Replace { name } => jobs::replace(app, name, config_path),
        Act::Level { name, level, .. } => jobs::set_level(app, name, level, config_path),
        Act::NewAutomatic {
            next: New::Add(input),
        } => jobs::add(app, input, config_path),
        Act::NewAutomatic {
            next: New::Setup(input),
        } => enable_or_ask(app, input, config_path),
    }
}

/// Why agents cannot change anything on this node, or `None` when they can.
/// Keyed off the daemon's own flag, so a node that is not a secondary says
/// nothing.
pub(crate) fn read_only_line(app: &App) -> Option<String> {
    if !status(app)?.read_only {
        return None;
    }
    #[cfg(feature = "cluster")]
    let primary = crate::tui::nodes::policy_access(app).primary;
    #[cfg(not(feature = "cluster"))]
    let primary: Option<String> = None;
    let at = primary.map_or_else(String::new, |primary| {
        format!(" at {}", crate::tui::text::terminal_safe(&primary))
    });
    Some(format!(
        "Agents on this secondary can read only; they cannot change policy. \
         Approve plans on the primary{at}."
    ))
}

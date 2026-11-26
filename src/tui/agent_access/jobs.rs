//! The writes of Configuration › Agents and its Agent access card. Each one
//! runs the CLI function on the blocking pool and shows what the CLI would
//! print. A write that committed shows at once, so a secret never waits for
//! a slow daemon; the reload is a second job that adds its lines.

use std::path::{Path, PathBuf};

use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::forms::{NewInput, SetupInput};
use super::secret::{Facts, SecretDialog, CREATED, NEW_TOKEN};
use crate::cli::commands::agent::{
    cert, firewall, setup, ALREADY_OFF, DISABLED, DISABLE_UNTIL, ENABLE_UNTIL,
};
use crate::cli::commands::credential::{
    self as cli_credential, created_line, failure_text, level_line, reload, reload_lines,
    replaced_line, revoked_line, secret_text, Applied, Issued, LevelChange, ADD_UNTIL, DATA_LEAVES,
    LEVEL_UNTIL, OLD_SECRET_UNTIL, SECRET_HEAD,
};
use crate::config::loader;
use crate::mcp::credential::{self, Credential, Level};
use crate::tui::actions::{self, Surface};
use crate::tui::app::App;

/// What a write left behind. A secret can be in it, so it has no Debug and
/// no Clone.
pub(super) struct Done {
    /// The modal with the `.env` block of a new credential, its secret in
    /// it.
    pub(super) secret: Option<SecretDialog>,
    /// What the CLI prints, a line each, with no secret.
    lines: Vec<String>,
    /// Why nothing was written, or the write failed.
    pub(super) error: Option<String>,
    pub(super) reload: Option<ReloadPlan>,
}

/// What follows a write: a reload, and for `enable` the warning that a secret
/// already shown is at risk until the daemon serves it. It holds no secret:
/// `Enabled` is dropped before the reload starts, which `Debug` and `Clone`
/// here keep true, since `Enabled` has neither.
#[derive(Debug, Clone)]
pub(super) struct ReloadPlan {
    until: &'static str,
    unserved: Option<String>,
}

impl Done {
    fn lines(lines: Vec<String>) -> Self {
        Self {
            secret: None,
            lines,
            error: None,
            reload: None,
        }
    }

    #[cfg(test)]
    pub(super) fn lines_for_test(&self) -> &[String] {
        &self.lines
    }

    fn failed(error: String) -> Self {
        Self {
            error: Some(error),
            ..Self::lines(Vec::new())
        }
    }
}

fn text_lines(text: &str) -> Vec<String> {
    text.lines().map(str::to_owned).collect()
}

/// The text width of the result window at 80 columns: the modal's 74 less
/// its border and padding (4) and the scroll bar (1).
pub(super) const RESULT_TEXT_W: usize = 69;

/// What to run for the root commands of a firewall `block` on one line each,
/// when the result window wraps one of them: `command` prints them again in
/// a shell. Nothing when none wraps: a long `warden` line alone is no
/// reason.
pub(super) fn wrap_note(block: &[String], command: &str) -> Vec<String> {
    let wraps = block
        .iter()
        .any(|line| firewall::is_root_command(line) && line.chars().count() > RESULT_TEXT_W);
    if !wraps {
        return Vec::new();
    }
    let mut note: Vec<String> = firewall::WRAP_NOTE.map(str::to_owned).into();
    note.push(format!("{}{command}", firewall::INDENT));
    note.push(String::new());
    note
}

/// Run `work` on the blocking pool as one action, then apply what it left.
fn launch(
    app: &mut App,
    config_path: &Path,
    surface: Surface,
    label: &str,
    work: impl FnOnce() -> Done + Send + 'static,
) {
    let config_path = config_path.to_owned();
    let pid_file = app.pid_file.clone();
    let future = async move {
        tokio::task::spawn_blocking(work)
            .await
            .unwrap_or_else(|error| {
                Done::failed(format!(
                    "operation interrupted; outcome may be incomplete: {error}"
                ))
            })
    };
    let started = actions::start(app, surface, label, future, move |app, _attached, done| {
        applied(app, done, config_path, pid_file)
    });
    if !started {
        app.agents.access.error = Some("another change is still running; wait for it".into());
    }
}

/// The write finished. The secret opens its modal whether or not the leaf
/// is still on screen: a credential nobody saw is lost. The result waits in
/// the leaf for an operator who left it.
fn applied(app: &mut App, done: Done, config_path: PathBuf, pid_file: PathBuf) {
    let Done {
        secret,
        lines,
        error,
        reload,
    } = done;
    if secret.is_some() {
        app.agent_secret = secret;
    }
    let panel = &mut app.agents.access;
    panel.confirm = None;
    if lines.is_empty() && error.is_some() && panel.form.is_some() {
        // A refusal: the form stays, to be fixed and sent again.
        panel.error = error;
    } else {
        panel.form = None;
        panel.error = None;
        panel.scroll = 0;
        panel.result = lines;
        panel.result.extend(error);
    }
    if let Some(plan) = reload {
        start_reload(app, plan, config_path, pid_file);
    }
}

fn start_reload(app: &mut App, plan: ReloadPlan, config_path: PathBuf, pid_file: PathBuf) {
    let now = OffsetDateTime::now_utc();
    let ReloadPlan { until, unserved } = plan;
    let work = async move {
        let applied = reload(&config_path, &pid_file, now).await;
        let unserved = setup::unserved_after(unserved, &applied);
        (applied, unserved)
    };
    // A second job cannot start while this one holds the slot; a result
    // already on screen then carries what the write did.
    actions::start(
        app,
        Surface::AgentAccess,
        "Reloading the daemon",
        work,
        move |app, _attached, (applied, unserved)| show_reload(app, &applied, until, unserved),
    );
}

/// Add what the reload did to the result, as the CLI prints it. An
/// operator who left the leaf while it ran also reads a failure or a
/// warning on the status line: the write itself was already on screen.
pub(super) fn show_reload(app: &mut App, applied: &Applied, until: &str, unserved: Option<String>) {
    let (out, err, reloaded) = reload_lines(applied, until);
    let warning = unserved.map(|warning| format!("warning: {warning}"));
    if super::in_front(app).is_none() {
        let mut said = if reloaded { Vec::new() } else { err.clone() };
        said.extend(warning.clone());
        if !said.is_empty() {
            app.status_err(said.join("; "));
        }
    }
    let panel = &mut app.agents.access;
    panel.result.extend(out);
    panel.result.extend(err);
    panel.result.extend(warning);
}

/// Turn agent access on, or move it, with the request `enable` takes.
pub(super) fn enable(app: &mut App, input: SetupInput, config_path: &Path) {
    let (path, pid_file) = (config_path.to_owned(), app.pid_file.clone());
    launch(
        app,
        config_path,
        // This one can issue a secret, so quitting waits for it.
        Surface::AgentSecret,
        "Turning on agent access",
        move || enable_work(&path, &pid_file, input, OffsetDateTime::now_utc()),
    );
}

pub(super) fn enable_work(
    config_path: &Path,
    pid_file: &Path,
    input: SetupInput,
    now: OffsetDateTime,
) -> Done {
    // A credential that exists is kept: it gets no secret and no level.
    let kept = setup::has_credential(config_path, &input.name, now);
    let request = setup::EnableRequest {
        listen: input.listen,
        sans: input.sans.clone(),
        allow_from: input.allow_from.clone(),
        loopback: input.loopback,
        name: input.name.clone(),
        level: (!kept).then_some(input.level),
        logs: (!kept).then_some(input.logs),
        expires: None,
        env_file: input.env_file.clone(),
        pid_file: pid_file.to_path_buf(),
    };
    let enabled = match setup::enable(config_path, &request, now) {
        Ok(enabled) => enabled,
        Err(error) => {
            let mut done = Done::failed(failure_text(&error));
            if let Some(uncertain) = error.downcast_ref::<setup::UncertainCommit>() {
                done.lines.push(format!("warning: {}", uncertain.warning));
            }
            return done;
        }
    };
    let text = Zeroizing::new(setup::render(&enabled));
    let mut done = Done::lines(Vec::new());
    match enabled.secret_block() {
        Some(block) => {
            // The block goes in the modal; the rest, which has no secret,
            // stays in the leaf once it is closed. The modal says the last
            // line (where the data goes) in a place of its own.
            let rest = text.replacen(block, "", 1).replace("\n\n\n", "\n\n");
            let rest = rest
                .strip_suffix(&format!("{DATA_LEAVES}\n"))
                .unwrap_or(&rest)
                .trim_end()
                .to_owned();
            done.lines = text_lines(&rest);
            let facts = stored(config_path, &input.name, now).unwrap_or_else(|| Facts {
                name: input.name.clone(),
                level: super::levels::of_level(input.level).label,
                logs: input.logs,
                expires: "unknown: see warden credential list".into(),
            });
            done.secret = Some(SecretDialog::new(
                CREATED,
                facts,
                Zeroizing::new(block.to_owned()),
                Vec::new(),
            ));
        }
        None => done.lines = text_lines(&text),
    }
    // Right after the firewall block, which ends before the data notice.
    let command = firewall::enable_command(input.listen, &input.name);
    let note = wrap_note(&enabled.firewall, &command);
    if !note.is_empty() {
        match done.lines.iter().rposition(|line| line == DATA_LEAVES) {
            Some(at) => drop(done.lines.splice(at..at, note)),
            // The secret modal shows the notice: the rest ends with the block.
            None => {
                done.lines.push(String::new());
                done.lines.extend(note);
            }
        }
    }
    done.lines.extend(
        enabled
            .warnings
            .iter()
            .map(|warning| format!("warning: {warning}")),
    );
    if enabled.changed {
        done.reload = Some(ReloadPlan {
            until: ENABLE_UNTIL,
            unserved: setup::unserved_risk(&enabled),
        });
    }
    done
}

/// Turn agent access off; credentials and the certificate stay.
pub(super) fn disable(app: &mut App, config_path: &Path) {
    let path = config_path.to_owned();
    launch(
        app,
        config_path,
        Surface::AgentAccess,
        "Turning off agent access",
        move || {
            let now = OffsetDateTime::now_utc();
            let (first, reload) = match setup::disable(&path, now) {
                Ok(false) => (ALREADY_OFF, None),
                Ok(true) => (
                    DISABLED,
                    Some(ReloadPlan {
                        until: DISABLE_UNTIL,
                        unserved: None,
                    }),
                ),
                Err(error) => return Done::failed(failure_text(&error)),
            };
            // Before the reload result, which is a job of its own.
            // A reload follows a write only.
            let block = setup::firewall_close(&path, now, reload.is_some());
            let note = wrap_note(&block, firewall::DISABLE_COMMAND);
            let mut lines = vec![first.to_owned()];
            lines.extend(block);
            lines.extend(note);
            Done {
                reload,
                ..Done::lines(lines)
            }
        },
    );
}

/// Replace the generated certificate.
pub(super) fn regenerate(app: &mut App, sans: Vec<String>, config_path: &Path) {
    let path = config_path.to_owned();
    launch(
        app,
        config_path,
        Surface::AgentAccess,
        "Regenerating the certificate",
        move || match cert::regenerate(&path, OffsetDateTime::now_utc(), &sans) {
            Ok(regenerated) => {
                let mut lines = text_lines(&cert::summary(&regenerated));
                lines.push(String::new());
                Done {
                    reload: Some(ReloadPlan {
                        until: cert::REGENERATE_UNTIL,
                        unserved: None,
                    }),
                    ..Done::lines(lines)
                }
            }
            Err(error) => Done::failed(failure_text(&error)),
        },
    );
}

/// Add a credential with the request `add` takes.
pub(super) fn add(app: &mut App, input: NewInput, config_path: &Path) {
    let path = config_path.to_owned();
    launch(
        app,
        config_path,
        // It issues a secret, so quitting waits for it.
        Surface::AgentSecret,
        "Creating a credential",
        move || add_work(&path, input, OffsetDateTime::now_utc()),
    );
}

/// The entry `name` as the config holds it now, for the modal.
fn stored(config_path: &Path, name: &str, now: OffsetDateTime) -> Option<Facts> {
    let loaded = loader::load_current_config(config_path, now).ok()?;
    let (entries, _) = credential::parse_entries(&loaded.config.api.credentials, now);
    entries
        .iter()
        .find(|entry| entry.name == name)
        .map(Facts::of)
}

pub(super) fn add_work(config_path: &Path, input: NewInput, now: OffsetDateTime) -> Done {
    match cli_credential::add(config_path, now, &input.name, input.level, input.logs, None) {
        Ok(issued) => issued_done(issued, CREATED, created_line, Vec::new(), ADD_UNTIL),
        Err(error) => Done::failed(failure_text(&error)),
    }
}

/// What the modal says after Regenerate token, under the block.
pub(super) const OLD_TOKEN: &str =
    "The old token can still read until a reload succeeds, but it can change nothing from now \
     on; after the reload only this one works.";

/// Give the credential `name` a new token, as `warden credential replace
/// NAME` does: the expiry restarts by the default rule.
pub(super) fn replace(app: &mut App, name: String, config_path: &Path) {
    let path = config_path.to_owned();
    launch(
        app,
        config_path,
        // It issues a secret, so quitting waits for it.
        Surface::AgentToken,
        "Regenerating a token",
        move || replace_work(&path, &name, OffsetDateTime::now_utc()),
    );
}

pub(super) fn replace_work(config_path: &Path, name: &str, now: OffsetDateTime) -> Done {
    match cli_credential::replace(config_path, now, name, None) {
        Ok(issued) => issued_done(
            issued,
            NEW_TOKEN,
            replaced_line,
            vec![OLD_TOKEN.into()],
            OLD_SECRET_UNTIL,
        ),
        Err(error) => Done::failed(failure_text(&error)),
    }
}

/// The modal `title` with the `.env` block of the secret `add`, `replace`
/// or a raise wrote, `notes` under it after the write's warning; the leaf
/// keeps `said` and the warning, which hold no secret.
fn issued_done(
    issued: Issued,
    title: &'static str,
    said: fn(&Credential) -> String,
    notes: Vec<String>,
    until: &'static str,
) -> Done {
    let mut lines = vec![said(&issued.credential)];
    let facts = Facts::of(&issued.credential);
    let (text, warning) = secret_text(&issued);
    // It holds the secret too, and nothing keeps it past this job.
    drop(issued);
    let text = Zeroizing::new(text);
    // Split where the CLI splits it: the block after the text that leads in.
    let block = &text[SECRET_HEAD.len()..];
    lines.extend(warning.iter().cloned());
    let notes = warning.into_iter().chain(notes).collect();
    Done {
        secret: Some(SecretDialog::new(
            title,
            facts,
            Zeroizing::new(block.to_owned()),
            notes,
        )),
        reload: Some(ReloadPlan {
            until,
            unserved: None,
        }),
        ..Done::lines(lines)
    }
}

/// Delete a credential: agents using it lose access at the reload.
pub(super) fn revoke(app: &mut App, name: String, config_path: &Path) {
    let path = config_path.to_owned();
    launch(
        app,
        config_path,
        Surface::AgentAccess,
        "Revoking a credential",
        move || match cli_credential::revoke(&path, OffsetDateTime::now_utc(), &name) {
            Ok(_) => Done {
                reload: Some(ReloadPlan {
                    until: OLD_SECRET_UNTIL,
                    unserved: None,
                }),
                ..Done::lines(vec![revoked_line(&name)])
            },
            Err(error) => Done::failed(failure_text(&error)),
        },
    );
}

/// Give the credential `name` `level`, as `warden credential level NAME
/// LEVEL` does: a raise issues a new token, shown in the token modal; a
/// level it has already is not written and needs no reload.
pub(super) fn set_level(app: &mut App, name: String, level: Level, config_path: &Path) {
    let path = config_path.to_owned();
    launch(
        app,
        config_path,
        // A raise issues a secret, so quitting waits for it.
        Surface::AgentToken,
        "Changing an agent's level",
        move || set_level_work(&path, &name, level, OffsetDateTime::now_utc()),
    );
}

pub(super) fn set_level_work(
    config_path: &Path,
    name: &str,
    level: Level,
    now: OffsetDateTime,
) -> Done {
    match cli_credential::set_level(config_path, now, name, level, None) {
        Ok(LevelChange::Same) => Done::lines(vec![level_line(name, level, false)]),
        Ok(LevelChange::Lowered) => Done {
            reload: Some(ReloadPlan {
                until: LEVEL_UNTIL,
                unserved: None,
            }),
            ..Done::lines(vec![level_line(name, level, true)])
        },
        Ok(LevelChange::Raised(issued)) => issued_done(
            *issued,
            NEW_TOKEN,
            |credential| level_line(&credential.name, credential.level, true),
            vec![OLD_TOKEN.into()],
            LEVEL_UNTIL,
        ),
        Err(error) => Done::failed(failure_text(&error)),
    }
}

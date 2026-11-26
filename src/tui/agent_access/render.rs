//! The words and the drawing of what opens over Configuration › Agents: the
//! forms, drawn in the side column (wide) or over the leaf (narrow), the
//! Agent access card, and the centered confirms and results. The leaf lays
//! out the rest (`tabs::agents`).

use ratatui::{layout::Rect, style::Style, text::Line, Frame};

use super::forms::{Act, Confirm, Form, Kind, Value};
use super::Panel;
use crate::cli::commands::credential::RAISED_SECRET;
use crate::ipc::protocol::{AgentAccessStatus, AgentCredentialStatus};
use crate::mcp::credential::Level;
use crate::tui::modal_form::{
    self, Action, ActionKind, NoticeSpec, ProseRow, ScrollBody, ValueKind,
};
use crate::tui::mouse;
use crate::tui::text::terminal_safe;
use crate::tui::theme::{self, T};

/// Width of a centered confirm or result.
const MODAL_W: u16 = 74;
/// Characters of a day, `YYYY-MM-DD`.
const DAY: usize = 10;

pub(crate) fn certificate_text(access: &AgentAccessStatus) -> String {
    let kind = match access.tls.as_str() {
        "plain" => return "none, plain HTTP on loopback".into(),
        "generated" => "generated certificate",
        "operator" => "operator certificate",
        other => other,
    };
    if let Some(error) = &access.cert_error {
        return format!("{kind}, unreadable: {error}");
    }
    let until = access
        .cert_not_after_unix
        .and_then(|at| time::OffsetDateTime::from_unix_timestamp(at).ok())
        .map(|at| {
            format!(
                ", valid until {}",
                crate::cli::commands::credential::day(at.date())
            )
        });
    if access.fingerprint.is_none() {
        return format!("{kind}, fingerprint unknown");
    }
    format!("{kind}{}", until.unwrap_or_default())
}

pub(crate) fn status_text(access: &AgentAccessStatus) -> String {
    match (access.enabled, access.serving) {
        (false, _) => "Off".into(),
        (true, Some(false)) => "On, not served; see the daemon log".into(),
        (true, _) => "On".into(),
    }
}

pub(crate) fn allow_from_text(access: &AgentAccessStatus) -> String {
    if access.allow_from.is_empty() {
        "loopback only".into()
    } else {
        terminal_safe(&access.allow_from.join(", ")).into_owned()
    }
}

pub(crate) fn expires_text(credential: &AgentCredentialStatus) -> String {
    if credential.expired {
        "expired".into()
    } else {
        credential.expires.clone().unwrap_or_else(|| "never".into())
    }
}

/// Nothing says whether a credential was used until the daemon answered or
/// saved a usage file.
pub(crate) fn usage_unknown(access: &AgentAccessStatus) -> bool {
    access.serving.is_none() && access.usage_as_of.is_none()
}

/// The day of the last use, `unknown` when nothing says.
pub(crate) fn last_use_day(credential: &AgentCredentialStatus, unknown: bool) -> String {
    match &credential.last_used {
        Some(at) => at.chars().take(DAY).collect(),
        None if unknown => "unknown".into(),
        None => "never".into(),
    }
}

/// The time of the last use, or `unknown` or `never`.
pub(crate) fn last_use_time(credential: &AgentCredentialStatus, unknown: bool) -> String {
    match &credential.last_used {
        Some(at) => at.clone(),
        None if unknown => "unknown".into(),
        None => "never".into(),
    }
}

/// The client the daemon saw last, with its version.
pub(crate) fn client_text(credential: &AgentCredentialStatus) -> Option<String> {
    let name = credential.client_name.as_ref()?;
    Some(match &credential.client_version {
        Some(version) => format!("{name} {version}"),
        None => name.clone(),
    })
}

/// The agents the daemon left out, whose secrets it refuses.
pub(crate) fn disabled_text(access: &AgentAccessStatus) -> Option<String> {
    (!access.disabled.is_empty()).then(|| {
        format!(
            "Not loaded, their secrets are refused: {}",
            access.disabled.join(", ")
        )
    })
}

/// The card heading for what is open.
fn heading(panel: &Panel) -> (&'static str, &'static str) {
    if let Some(confirm) = &panel.confirm {
        return match confirm.act {
            Act::Disable { .. } => ("Turn Off Agent Access", "Agents lose access"),
            Act::Regenerate { .. } => ("Regenerate Certificate", "Every agent pin changes"),
            Act::Address { from: Some(_), .. } => {
                ("Change Address", "Agents must dial the new one")
            }
            Act::Address { from: None, .. } => ("Turn On Agent Access", "Status unknown"),
            Act::Revoke { .. } => ("Revoke Agent", "Agents using its key lose access"),
            Act::Replace { .. } => (
                "Regenerate Token",
                "The old token can change nothing from now on",
            ),
            Act::Level { .. } => ("Change Agent Level", "How it applies changes"),
            Act::NewAutomatic { .. } => ("New Automatic Agent", "It applies changes itself"),
        };
    }
    if let Some(form) = &panel.form {
        return match form.kind {
            Kind::Setup => ("Turn On Agent Access", "Address, Sources & First Agent"),
            Kind::Address => (
                "Agent Access Address",
                "Address, Sources & Certificate Names",
            ),
            Kind::Regenerate => ("Regenerate Certificate", "New Certificate for Agents"),
            Kind::Credential => ("New Agent", "Name, Level & Query Log"),
            Kind::Level => ("Change Agent Level", "How It Applies Changes"),
        };
    }
    ("Agent Access", "Result")
}

/// The form open in `area`, as the side card is drawn: it owns every click,
/// and a click outside it does nothing, since it holds typed input.
pub(crate) fn render_form_card(f: &mut Frame, area: Rect, panel: &Panel, form: &Form) {
    mouse::begin_overlay(area);
    let (title, subtitle) = heading(panel);
    let body = theme::filled_card(
        f.buffer_mut(),
        area,
        title,
        subtitle,
        theme::CardRole::History,
    );
    if body.height >= 2 && body.width >= 2 {
        render_form(f, body, panel, form);
    }
}

/// `text` wrapped to `cells`, a prose row per line.
fn prose(text: &str, cells: usize, kind: Option<ValueKind>) -> Vec<ProseRow> {
    crate::tui::text::wrap(&terminal_safe(text), cells)
        .into_iter()
        .map(|line| match kind {
            Some(kind) => ProseRow::emphasis(line, kind),
            None => ProseRow::plain(line),
        })
        .collect()
}

/// The confirm, centered over `anchor`. A click outside it does nothing:
/// the address and the certificate names behind it are typed input.
pub(crate) fn render_confirm(f: &mut Frame, anchor: Rect, panel: &Panel, confirm: &Confirm) {
    use crossterm::event::KeyCode;
    let (title, desc) = heading(panel);
    let (text, label) = confirm_text(confirm);
    let actions = vec![
        Action::new(" Cancel ", !confirm.primary, ActionKind::Neutral, "").on_key(KeyCode::Esc),
        Action::new(label, confirm.primary, ActionKind::Destructive, "").on_key(KeyCode::Char('y')),
    ];
    modal_form::render_modal(f, anchor, MODAL_W, |width| {
        let cells = usize::from(width);
        let mut rows = Vec::new();
        for (index, paragraph) in text.iter().enumerate() {
            if index > 0 {
                rows.push(ProseRow::plain(""));
            }
            let kind = (index == 0).then_some(ValueKind::Caution);
            rows.extend(prose(paragraph, cells, kind));
        }
        let spec = NoticeSpec {
            title: title.into(),
            desc: desc.into(),
            prose: rows,
            actions: actions.clone(),
            ..NoticeSpec::default()
        };
        (modal_form::notice_body(&spec, width), ())
    });
}

/// Width of the Agent access card.
const CARD_W: u16 = 78;
/// The label column of the card.
const CARD_LABEL: usize = 13;

/// `label` and `value` as card rows: the value wrapped in its column, the
/// rows after the first indented under it.
fn card_pair(label: &str, value: &str, cells: usize) -> Vec<Line<'static>> {
    let muted = Style::default().fg(T.text_muted);
    let text = Style::default().fg(T.text_primary);
    let room = cells.saturating_sub(CARD_LABEL).max(1);
    crate::tui::text::wrap(&terminal_safe(value), room)
        .into_iter()
        .enumerate()
        .map(|(index, part)| {
            let lead = if index == 0 { label } else { "" };
            Line::from(vec![
                ratatui::text::Span::styled(format!("{lead:<CARD_LABEL$}"), muted),
                ratatui::text::Span::styled(part, text),
            ])
        })
        .collect()
}

/// The Agent access card over `anchor`: on or off, the address, where
/// agents may connect from, the certificate and its whole fingerprint, then
/// the actions as buttons. A click outside it does nothing.
pub(crate) fn render_card(f: &mut Frame, anchor: Rect, app: &crate::tui::app::App) {
    use crossterm::event::KeyCode;
    let access = super::status(app);
    let button = |label: &str, kind, key| Action::new(label, false, kind, "").on_key(key);
    let certificate = button(
        " New certificate (c) ",
        ActionKind::Neutral,
        KeyCode::Char('c'),
    );
    let set_up = button(" Set up (o) ", ActionKind::Primary, KeyCode::Char('o'));
    let actions = match access.map(|access| access.enabled) {
        None => vec![
            button(
                " Turn off (x) ",
                ActionKind::Destructive,
                KeyCode::Char('x'),
            ),
            certificate,
            set_up,
        ],
        Some(false) => vec![certificate, set_up],
        Some(true) => vec![
            button(
                " Turn off (o) ",
                ActionKind::Destructive,
                KeyCode::Char('o'),
            ),
            button(" Address (l) ", ActionKind::Neutral, KeyCode::Char('l')),
            certificate,
        ],
    };
    let desc = access.map_or_else(|| "Status unavailable".to_owned(), status_text);
    let warnings: Vec<String> = super::read_only_line(app)
        .into_iter()
        .chain(access.and_then(disabled_text))
        .collect();
    modal_form::render_modal(f, anchor, CARD_W, |width| {
        let cells = usize::from(width);
        let muted = Style::default().fg(T.text_secondary);
        let mut fields = Vec::new();
        match access {
            None => fields.extend(
                crate::tui::text::wrap(
                    "The daemon reports no agent access state (down, or in safe mode).",
                    cells,
                )
                .into_iter()
                .map(|line| Line::styled(line, muted)),
            ),
            Some(access) if !access.enabled => fields.extend(
                crate::tui::text::wrap(
                    "Agents cannot connect. Set up turns it on with an address and a first \
                     agent.",
                    cells,
                )
                .into_iter()
                .map(|line| Line::styled(line, muted)),
            ),
            Some(access) => {
                fields.extend(card_pair("Address", &access.url, cells));
                fields.extend(card_pair("Allow from", &allow_from_text(access), cells));
                fields.extend(card_pair("Certificate", &certificate_text(access), cells));
                if let Some(fingerprint) = &access.fingerprint {
                    // Whole on its own row, for an operator who compares it.
                    fields.push(Line::styled(
                        "Fingerprint",
                        Style::default().fg(T.text_muted),
                    ));
                    fields.push(Line::styled(
                        format!("  {}", terminal_safe(fingerprint)),
                        Style::default().fg(T.text_primary),
                    ));
                }
            }
        }
        for warning in &warnings {
            fields.push(Line::default());
            fields.extend(
                crate::tui::text::wrap(&terminal_safe(warning), cells)
                    .into_iter()
                    .map(|line| Line::styled(line, Style::default().fg(T.warning))),
            );
        }
        (
            ScrollBody {
                head: vec![
                    modal_form::title_band("Agent access", width),
                    modal_form::desc_band(&desc, width),
                    Line::default(),
                ],
                fields,
                tail: vec![
                    Line::default(),
                    modal_form::nav_keys_line("Esc close"),
                    modal_form::action_row(&actions, width),
                ],
                focus_row: None,
                scrollable: false,
                action_hits: modal_form::action_hits(&actions, width),
                field_hits: Vec::new(),
            },
            (),
        )
    });
}

/// A line the CLI prints on stderr reads as a warning.
fn is_alert(line: &str) -> bool {
    line.starts_with("warning:") || line.starts_with("reload failed")
}

/// What the last change printed, centered over `anchor`, scrolled by the
/// leaf's own keys. Its one button closes it.
pub(crate) fn render_result(f: &mut Frame, anchor: Rect, panel: &Panel) {
    use crossterm::event::KeyCode;
    let actions = [Action::new(" Done ", true, ActionKind::Primary, "").on_key(KeyCode::Esc)];
    modal_form::render_modal(f, anchor, MODAL_W, |width| {
        let cells = usize::from(width);
        let fields: Vec<Line<'static>> = panel
            .result
            .iter()
            .flat_map(|line| {
                let style = Style::default().fg(if is_alert(line) {
                    T.warning
                } else {
                    T.text_primary
                });
                crate::tui::text::wrap(&terminal_safe(line), cells)
                    .into_iter()
                    .map(move |part| Line::styled(part, style))
            })
            .collect();
        let tail = vec![Line::default(), modal_form::action_row(&actions, width)];
        let avail = usize::from(anchor.height.saturating_sub(2));
        let (_, view, _) = modal_form::scroll_layout(avail, 2, fields.len(), tail.len());
        panel.max_scroll.set(fields.len().saturating_sub(view));
        let top = panel.scroll.min(panel.max_scroll.get());
        (
            ScrollBody {
                head: vec![
                    modal_form::title_band("Agent access", width),
                    modal_form::desc_band("Result", width),
                ],
                fields,
                tail,
                focus_row: view.checked_sub(1).map(|last| top + last),
                scrollable: true,
                action_hits: modal_form::action_hits(&actions, width),
                field_hits: Vec::new(),
            },
            (),
        )
    });
}

/// Why a confirm cannot say what is on now.
const STATUS_UNKNOWN: &str = "Status unknown: the daemon sent no agent access state, so \
                              Warden cannot tell whether it is on.";

/// What a revoke, a new token and a level change do to the plans of the
/// agent.
const PLANS_REJECTED: &str = "The reload rejects the plans it sent that wait for your approval.";

/// What a lower level does to the token, which a raise replaces.
const LOWER_KEEPS: &str = "The agent keeps its token. A later raise gives it a new token.";

/// The lines a confirm asks, and the words of its confirming button.
fn confirm_text(confirm: &Confirm) -> (Vec<String>, &'static str) {
    match &confirm.act {
        Act::Disable { unknown } => {
            let mut lines = vec!["Turn agent access off?".to_owned()];
            if *unknown {
                lines.push(STATUS_UNKNOWN.into());
            }
            lines.push(
                "Agents lose access once the daemon reloads. The credentials and the \
                 certificate are kept."
                    .into(),
            );
            (lines, " Turn off ")
        }
        Act::Regenerate { sans } => {
            let mut lines = vec!["Replace the agent certificate?".to_owned()];
            lines
                .push("Every agent pin fails until its .env block has the new fingerprint.".into());
            if !sans.is_empty() {
                lines.push(format!("Names: {}", sans.join(", ")));
            }
            (lines, " Regenerate ")
        }
        Act::Address {
            from: Some(from),
            input,
        } => (
            vec![
                format!("Change the address from {from} to {}?", input.listen),
                "Agents that dial the old address stop working until their .env block names \
                 the new one."
                    .into(),
            ],
            " Change address ",
        ),
        Act::Address { from: None, input } => (
            vec![
                format!("Turn agent access on at {}?", input.listen),
                STATUS_UNKNOWN.into(),
                "If it is on at another address, agents that dial that one stop working until \
                 their .env block names this one."
                    .into(),
            ],
            " Turn on ",
        ),
        Act::Revoke { name } => (
            vec![
                format!("Revoke agent {name}?"),
                "Agents using it can change nothing from now on and lose access at the next \
                 reload, when the daemon starts refusing its secret. The entry is deleted, so \
                 the secret never works again."
                    .into(),
                PLANS_REJECTED.into(),
            ],
            " Revoke ",
        ),
        Act::Replace { name } => (
            vec![
                format!("Give agent {name} a new token?"),
                "Use it if the token leaked. From now on the old token can change nothing; it \
                 can still read until the daemon reloads, then it is refused. The new one is \
                 shown once, here."
                    .into(),
                "The expiry starts again: 90 days for an agent that can change or reads \
                 query-log rows, none for the others."
                    .into(),
                PLANS_REJECTED.into(),
            ],
            " Regenerate token ",
        ),
        Act::Level { name, level, raise } => {
            let row = super::levels::of_level(*level);
            (
                vec![
                    format!("Change agent {name} to \"{}\"?", row.label),
                    row.sentence.into(),
                    if *raise { RAISED_SECRET } else { LOWER_KEEPS }.into(),
                    format!(
                        "The agent can change nothing until a reload succeeds. {PLANS_REJECTED}"
                    ),
                ],
                if *level == Level::Automatic {
                    " Make it Automatic "
                } else {
                    " Change level "
                },
            )
        }
        Act::NewAutomatic { next } => (
            vec![
                format!("Create agent {} as \"Automatic\"?", next.name()),
                super::levels::WARNING.into(),
                "Choose Ask for approval instead to approve every change in Warden.".into(),
            ],
            " Create as Automatic ",
        ),
    }
}

fn placeholder(id: super::forms::Id) -> Option<&'static str> {
    use super::forms::Id;
    match id {
        Id::Names => Some("none"),
        Id::AllowFrom => Some("keep the list, or detect one"),
        Id::EnvFile => Some("show the block here"),
        _ => None,
    }
}

fn render_form(f: &mut Frame, body: Rect, panel: &Panel, form: &Form) {
    use super::forms::Id;
    use crate::tui::modal_form::{self, Action, ActionKind, FormRows, ValueKind};
    use crossterm::event::KeyCode;
    let width = body.width.saturating_sub(1);
    let mut rows = FormRows::new("", "", width);
    if let Some((name, _)) = &form.target {
        rows.line(modal_form::value_row(
            "Agent",
            &terminal_safe(name),
            false,
            ValueKind::Identity,
            None,
            width,
        ));
    }
    let chosen = form.chosen();
    let cells = usize::from(width);
    let shown = form.shown();
    for (position, &index) in shown.iter().enumerate() {
        let field = &form.fields[index];
        let focused = form.focus == position;
        match &field.value {
            Value::Text(value) => rows.text_field(
                modal_form::value_row(
                    field.label,
                    value,
                    focused,
                    ValueKind::Editable,
                    placeholder(field.id),
                    width,
                ),
                focused,
                field.hint,
                value.chars().count() as u16,
            ),
            Value::Choice { options, at } => rows.choice_field(
                modal_form::selector_row(field.label, options[*at], focused, width),
                focused,
                field.hint,
            ),
        }
        // Under the choice, what the chosen level does: in the level form
        // always, in the others the Automatic warning, as soon as it is
        // chosen.
        if field.id == Id::Level && (form.kind == Kind::Level || chosen == Level::Automatic) {
            let colour = if chosen == Level::Automatic {
                T.warning
            } else {
                T.text_primary
            };
            rows.line(Line::default());
            for line in crate::tui::text::wrap(super::levels::of_level(chosen).sentence, cells) {
                rows.line(Line::styled(line, Style::default().fg(colour)));
            }
            rows.line(Line::default());
        }
    }
    if form.kind == Kind::Level {
        // Why the query log cannot change.
        let muted = Style::default().fg(T.text_secondary);
        for line in crate::tui::text::wrap(super::levels::FIXED, cells) {
            rows.line(Line::styled(line, muted));
        }
    }
    let submit = match form.kind {
        Kind::Setup => " Turn on ",
        Kind::Address => " Apply ",
        Kind::Regenerate | Kind::Level => " Continue ",
        Kind::Credential => " Create ",
    };
    let actions = [
        Action::new(
            " Cancel ",
            form.focus == form.cancel_index(),
            ActionKind::Neutral,
            "Close without writing",
        )
        .on_key(KeyCode::Esc),
        Action::new(
            submit,
            form.focus == form.submit_index(),
            ActionKind::Primary,
            "Send the request",
        )
        .on_save(),
    ];
    // A refusal is read whole: its rows grow with it, up to a cap, where the
    // shared tail would clip it to two.
    let error = panel.error.as_deref().map(terminal_safe);
    let note = modal_form::TailNote {
        rows: error.as_deref().map_or(modal_form::HINT_ROWS, |error| {
            crate::tui::text::wrap(error, usize::from(width).saturating_sub(3))
                .len()
                .clamp(modal_form::HINT_ROWS, 6)
        }),
        ..Default::default()
    };
    let tail = modal_form::form_tail_with_note(&rows, note, error.as_deref(), "", "", &actions);
    let (mut scroll_body, cursor) = rows.finish(tail);
    scroll_body.head = vec![Line::default()];
    let view = modal_form::render_scroll_body(f, body, &scroll_body);
    if let Some((row, caret)) = cursor {
        if row >= view.offset && row < view.offset + view.view_h {
            let x = body.x + modal_form::VALUE_COL as u16 + caret;
            let y = body.y + (view.head_h + row - view.offset) as u16;
            if x < body.right() && y < body.bottom() {
                f.set_cursor_position((x, y));
            }
        }
    }
}

//! Configuration › Agents: the agents that may use agent access, each with
//! its own key and level, laid out as Configuration › Labels: the list, the
//! selected agent's details and its approvals section, with the plans that
//! wait and the journal, in three columns when wide; the details over the
//! approvals beside the list when less wide, and after → when narrow. The
//! approval dialog, the reject question, the Agent access card, with the
//! listener, the certificate and their actions, and the confirms open
//! centred over the leaf. An open card, form, confirm, dialog, reject
//! question or result owns every key; the rest of the time the global keys
//! work here as on every leaf.

use std::path::Path;

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, TableState};
use ratatui::Frame;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

use crate::ipc::protocol::AgentCredentialStatus;
use crate::tui::agent_access::{self, levels, render, Panel};
use crate::tui::agent_activity::{self, Activity, PLAN_ROW};
use crate::tui::app::{App, Leaf};
use crate::tui::detail_panel;
use crate::tui::modal_form::{self, Action, ActionKind};
use crate::tui::mouse::{self, MouseAction};
use crate::tui::text::{self, fit, terminal_safe, wrap};
use crate::tui::theme::{self, CardRole, T};

/// What Settings `a` says: the old letter leads to the leaf.
pub(crate) const ACCESS_MOVED: &str = "Agent access moved to Configuration \u{203a} Agents (g a)";
/// What Settings `A` says: the old letter leads to the approvals of the
/// first agent with a plan waiting.
pub(crate) const ACTIVITY_MOVED: &str =
    "Agent activity moved to Configuration \u{203a} Agents (g a, A)";

/// What the leaf remembers between frames.
#[derive(Debug, Clone, Default)]
pub(crate) struct AgentsState {
    /// The focused agent, by credential id; by name when the id is gone,
    /// since Regenerate token gives the agent a new one; else the first row.
    pub(crate) selected_id: Option<String>,
    pub(crate) selected_name: Option<String>,
    pub(crate) table_state: TableState,
    pub(crate) access: Panel,
    /// The Agent access card is open.
    pub(crate) access_card: bool,
    /// The approvals section of the selected agent.
    pub(crate) activity: Activity,
}

/// Whether the approvals section has the focus.
pub(crate) fn approvals_focused(app: &App) -> bool {
    app.active_leaf == Leaf::Agents && app.agents.activity.focus
}

/// The row the selection is on in `rows`: by id, else by name, else none.
pub(crate) fn selected_row(app: &App, rows: &[AgentCredentialStatus]) -> Option<usize> {
    let state = &app.agents;
    state
        .selected_id
        .as_deref()
        .and_then(|id| rows.iter().position(|row| row.id == id))
        .or_else(|| {
            let name = state.selected_name.as_deref()?;
            rows.iter().position(|row| row.name == name)
        })
}

/// Put the selection on row `index` of `rows`.
fn select_agent(app: &mut App, rows: &[AgentCredentialStatus], index: usize) {
    let Some(row) = rows.get(index) else {
        return;
    };
    app.agents.selected_id = Some(row.id.clone());
    app.agents.selected_name = Some(row.name.clone());
    app.agents.table_state.select(Some(index));
}

/// Whether a card, form, confirm, dialog, reject question or result of the
/// leaf is on screen: it owns every key and click.
pub(crate) fn modal_open(app: &App) -> bool {
    app.active_leaf == Leaf::Agents
        && (agent_activity::modal(&app.agents.activity)
            || app.agents.access_card
            || app.agents.access.is_open())
}

/// The keys that quit from what is open.
pub(crate) fn quits(app: &App, key: KeyEvent) -> bool {
    if agent_activity::modal(&app.agents.activity) {
        agent_activity::quits(app, key)
    } else {
        agent_access::quits(app, key)
    }
}

/// A key for what is open.
pub(crate) async fn handle_modal_key(
    app: &mut App,
    key: KeyEvent,
    socket: &Path,
    config_path: &Path,
) {
    if agent_activity::modal(&app.agents.activity) {
        agent_activity::handle_key(app, key, socket).await;
    } else if app.agents.access.is_open() {
        agent_access::handle_key(app, key, config_path);
    } else {
        agent_access::card_key(app, key);
    }
}

/// The footer of what is on screen: what is open, else the section with
/// the focus, else the list and the details; none while the card `i`
/// opened owns every key.
pub(crate) fn footer_hint(app: &App) -> Option<&'static str> {
    if app.active_leaf != Leaf::Agents || app.information.is_some() {
        return None;
    }
    let access_open = app.agents.access_card || app.agents.access.is_open();
    if agent_activity::modal(&app.agents.activity) || (app.agents.activity.focus && !access_open) {
        return agent_activity::footer_hint(app);
    }
    if !access_open && detail_panel::focused(app, Leaf::Agents) {
        return Some(DETAILS_FOOTER);
    }
    agent_access::footer_hint(app)
}

/// The keys of the focused details card that no button carries.
const DETAILS_FOOTER: &str = "\u{2191}\u{2193} scroll \u{b7} Esc list";

/// A key of the leaf with nothing open over it: the section's first when
/// it has the focus.
pub(crate) async fn handle_key(app: &mut App, key: KeyEvent, socket: &Path) {
    if app.agents.activity.focus && agent_activity::section_key(app, key, socket).await {
        return;
    }
    if !agents_key(app, key) {
        app.leaf_key_unhandled = true;
    }
}

/// Select the first agent with a plan waiting and give its approvals the
/// focus: `A`, here and on Settings. With none waiting, the selected
/// agent's approvals take it.
pub(crate) fn open_approvals(app: &mut App) {
    let rows = credentials(app);
    let plans = crate::tui::agent_state::pending(app).map_or(&[][..], |page| &page.plans[..]);
    let first = rows
        .iter()
        .position(|row| plans.iter().any(|plan| agent_activity::belongs(plan, row)));
    let orphans = plans
        .iter()
        .filter(|plan| !rows.iter().any(|row| agent_activity::belongs(plan, row)))
        .count();
    if orphans > 0 {
        app.status_info(format!(
            "{orphans} waiting from no listed agent: warden agent pending lists them"
        ));
    }
    if let Some(index) = first {
        select_agent(app, &rows, index);
    }
    if !rows.is_empty() {
        agent_activity::focus(app);
    }
}

/// → goes from the list to the details and on into the approvals, as ↓
/// past the end of the details does, and ← back from the details to the
/// list; the arrows move the selection by id, `i` opens the details on
/// their own, `w` the approvals of the selected agent, `A` those of the
/// first agent with a plan waiting, then the agent and access keys.
fn agents_key(app: &mut App, key: KeyEvent) -> bool {
    let has_rows = !credentials(app).is_empty();
    let onward = match key.code {
        KeyCode::Right => true,
        KeyCode::Down => detail_panel::at_end(app, Leaf::Agents),
        _ => false,
    };
    // Not from the approvals; back from them, they are as they were.
    if onward && has_rows && !app.agents.activity.focus && detail_panel::focused(app, Leaf::Agents)
    {
        agent_activity::resume(app);
        return true;
    }
    if detail_panel::handle_detail_key(app, key.code) {
        if !detail_panel::focused(app, Leaf::Agents) {
            agent_activity::forget(app);
        }
        return true;
    }
    match key.code {
        KeyCode::Char('i') => {
            app.information = Some(information(app));
            return true;
        }
        KeyCode::Char('A') => {
            open_approvals(app);
            return true;
        }
        KeyCode::Char('w') => {
            if has_rows {
                agent_activity::focus(app);
            }
            return true;
        }
        _ => {}
    }
    let rows = credentials(app);
    if !rows.is_empty() {
        let current = selected_row(app, &rows).unwrap_or(0);
        let last = rows.len() - 1;
        let next = match key.code {
            KeyCode::Down => Some((current + 1).min(last)),
            KeyCode::Up => Some(current.saturating_sub(1)),
            KeyCode::Home => Some(0),
            KeyCode::End => Some(last),
            KeyCode::PageDown => Some((current + PAGE).min(last)),
            KeyCode::PageUp => Some(current.saturating_sub(PAGE)),
            _ => None,
        };
        if let Some(index) = next {
            select_agent(app, &rows, index);
            return true;
        }
    }
    agent_access::leaf_key(app, key)
}

/// What a click on row `index` selects: a plan of the approvals section,
/// which takes the focus, or an agent, back on the list. A click takes no
/// busy gate, so a plan still being read for the agent it leaves is
/// detached: it opens nothing over another agent.
pub(crate) fn select_row(app: &mut App, index: usize) {
    if let Some(plan) = index.checked_sub(PLAN_ROW) {
        return agent_activity::select(app, plan);
    }
    let rows = credentials(app);
    if index < rows.len() {
        agent_activity::detach_request(app);
        agent_activity::forget(app);
        select_agent(app, &rows, index);
        app.agents.activity.focus = false;
        app.mouse.blur_detail(Leaf::Agents);
    }
}

/// What a second click on the same row must still name to act as Enter:
/// the plan while the section has the focus, else the agent.
pub(crate) fn selected_identity(app: &App) -> Option<String> {
    if app.agents.activity.focus {
        agent_activity::selected_plan(app).map(|id| format!("plan:{id}"))
    } else {
        app.agents
            .selected_id
            .as_ref()
            .map(|id| format!("agent:{id}"))
    }
}

/// Rows PgUp and PgDn move.
const PAGE: usize = 10;

/// The leaf: the list, the selected agent's details and its approvals in
/// three columns when wide; less wide the list beside the details over the
/// approvals; narrow the list, or the details and the approvals after →. A
/// form takes the side columns, or the whole leaf when narrow. The Agent
/// access card, a confirm and a result are drawn over it.
pub(crate) fn render(f: &mut Frame, area: Rect, app: &mut App) {
    let rows = credentials(app);
    match selected_row(app, &rows) {
        Some(index) => select_agent(app, &rows, index),
        None if rows.is_empty() => {
            app.agents.selected_id = None;
            app.agents.selected_name = None;
        }
        None => select_agent(app, &rows, 0),
    }
    if rows.is_empty() && !agent_activity::modal(&app.agents.activity) {
        // No agent, no approvals to hold the focus.
        app.agents.activity.focus = false;
    }
    let key = app.agents.selected_id.clone().unwrap_or_default();
    detail_panel::prepare(app, Leaf::Agents, &key);
    if app.agents.activity.focus {
        // The section is under the details: when narrow, both show.
        detail_panel::focus(app, Leaf::Agents);
    }
    let editing = app.agents.access.form.is_some();
    if let Some([list, details, approvals]) = three_columns(area) {
        render_list(f, list, app, &rows);
        let side = Rect::new(details.x, area.y, area.right() - details.x, area.height);
        if editing {
            render_form(f, side, app);
        } else if rows.is_empty() {
            // No agent, no approvals: the details say so across both.
            render_detail(f, side, app, &rows);
        } else {
            render_detail(f, details, app, &rows);
            agent_activity::render_section(f, approvals, app);
        }
    } else {
        render_two(f, area, app, &rows, editing);
    }
    let app = &*app;
    if app.agents.access_card {
        agent_access::render_card(f, area, app);
    }
    let panel = &app.agents.access;
    if let Some(confirm) = &panel.confirm {
        agent_access::render_confirm(f, area, panel, confirm);
    } else if panel.form.is_none() && !panel.result.is_empty() {
        agent_access::render_result(f, area, panel);
    }
}

/// The leaf below [`THREE_COLUMNS`]: the list beside the details over the
/// approvals, or one of them when narrow.
fn render_two(
    f: &mut Frame,
    area: Rect,
    app: &mut App,
    rows: &[AgentCredentialStatus],
    editing: bool,
) {
    match columns(area) {
        None if editing => render_form(f, area, app),
        None if detail_panel::focused(app, Leaf::Agents) => render_side(f, area, app, rows),
        None => render_list(f, area, app, rows),
        Some([list, side]) => {
            render_list(f, list, app, rows);
            if editing {
                render_form(f, side, app);
            } else {
                render_side(f, side, app, rows);
            }
        }
    }
}

/// From this width the leaf has three columns: the list, the details and
/// the approvals, as Configuration › Labels.
const THREE_COLUMNS: u16 = 120;
/// The cells a card takes around its body: its gutter and its padding.
const CARD_MARGINS: u16 = 4;
/// The width each side card gets before the list grows past its least.
const SIDE_CELLS: u16 = 55;
/// The Agent column at its widest in three columns: the names the journal
/// shows whole.
const AGENT_MOST: u16 = 20;
/// The approvals at their narrowest: a journal entry keeps the start of the
/// reason of both its result and its restore point.
const APPROVALS_LEAST: u16 = 44;

/// The list, the details and the approvals from [`THREE_COLUMNS`] cells,
/// each card sharing an edge cell with the next. The side cards take
/// [`SIDE_CELLS`] each before the list grows from its first three columns
/// to all five, then its names to [`AGENT_MOST`]; what is left goes to the
/// side cards in half, the approvals keeping [`APPROVALS_LEAST`]. At its
/// least the list fits its first three columns and its subtitle.
fn three_columns(area: Rect) -> Option<[Rect; 3]> {
    if area.width < THREE_COLUMNS {
        return None;
    }
    // The subtitle says whole what each agent has, up to 99 agents.
    let subtitle = u16::try_from(text::width(&list_subtitle(99))).unwrap_or(0);
    let least = needed(&[0, 1, 2]).max(subtitle) + CARD_MARGINS;
    let full = needed(&[0, 1, 2, 3, 4]) + CARD_MARGINS + AGENT_MOST - AGENT_CELLS;
    // The two shared edge cells.
    let cells = area.width + 2;
    let list = cells.saturating_sub(2 * SIDE_CELLS).clamp(least, full);
    let approvals = (cells - list).div_ceil(2).max(APPROVALS_LEAST);
    let details = cells - list - approvals;
    Some([
        Rect::new(area.x, area.y, list, area.height),
        Rect::new(area.x + list - 1, area.y, details, area.height),
        Rect::new(area.x + list + details - 2, area.y, approvals, area.height),
    ])
}

/// Below this width the leaf shows the list, or the details after →.
const TWO_COLUMNS: u16 = 116;

/// The list and the side column, half each from [`TWO_COLUMNS`] cells: the
/// details hold their two buttons, which the shared Nodes split leaves too
/// narrow, and the list its five columns from 119 cells.
fn columns(area: Rect) -> Option<[Rect; 2]> {
    if area.width < TWO_COLUMNS {
        return None;
    }
    let left = area.width / 2;
    Some([
        Rect::new(area.x, area.y, left, area.height),
        Rect::new(
            area.x + left - 1,
            area.y,
            area.width - left + 1,
            area.height,
        ),
    ])
}

/// Rows the approvals section needs for three plans: the card's margins
/// and bands, the heading row, two rows a plan and the button row.
const APPROVALS_ROWS: u16 = 4 + 1 + 6 + 1;
/// Rows the details keep at the least: the card, two lines and the buttons.
const DETAILS_ROWS: u16 = 4 + 2 + 1;

/// The selected agent's details over its approvals section, in `area`. The
/// section shares the details card's bottom margin row.
fn render_side(f: &mut Frame, area: Rect, app: &App, rows: &[AgentCredentialStatus]) {
    let section = (area.height / 2)
        .max(APPROVALS_ROWS)
        .min(area.height.saturating_sub(DETAILS_ROWS));
    let details = Rect::new(area.x, area.y, area.width, area.height - section + 1);
    render_detail(f, details.intersection(area), app, rows);
    if rows.is_empty() || section < 2 {
        return;
    }
    let below = Rect::new(area.x, area.bottom() - section, area.width, section);
    agent_activity::render_section(f, below, app);
}

/// What the list says once, for an operator who does not know there can
/// be several agents.
pub(crate) const INTRO: &str = "Each agent connects with its own key and gets only the access \
                                you give it. Add one per person or task, for example one for \
                                statistics and one for changes.";
/// The rows the list keeps under the warnings: the gap, its heading and
/// one agent.
const LIST_ROWS: u16 = 3;
/// The warning of the list while agent access is off.
pub(crate) const ACCESS_OFF: &str =
    "Agent access is off: agents cannot connect. Press o to set it up.";

/// The agents as the daemon reports them, in its order.
fn credentials(app: &App) -> Vec<AgentCredentialStatus> {
    agent_access::status(app).map_or_else(Vec::new, |access| access.credentials.clone())
}

fn render_form(f: &mut Frame, area: Rect, app: &App) {
    let panel = &app.agents.access;
    if let Some(form) = &panel.form {
        agent_access::render_form_card(f, area, panel, form);
    }
}

/// The warnings under the list title: agent access off, not served or
/// unknown, what each means and what to do; then why agents can only read
/// here, and the agents the daemon left out. None while access is on and
/// served.
fn access_lines(app: &App, width: usize) -> Vec<Line<'static>> {
    let warning = Style::default().fg(T.warning);
    let line = match agent_access::status(app) {
        None => Some(
            "Agent access status unavailable: the daemon sent none. Press o for the card."
                .to_owned(),
        ),
        Some(access) if !access.enabled => Some(ACCESS_OFF.to_owned()),
        Some(access) if access.serving == Some(false) => Some(
            "Agent access is on but not served: agents cannot connect. See the daemon log."
                .to_owned(),
        ),
        Some(_) => None,
    };
    let disabled = agent_access::status(app).and_then(render::disabled_text);
    let mut lines = Vec::new();
    for text in line
        .into_iter()
        .chain(agent_access::read_only_line(app))
        .chain(disabled)
    {
        for row in wrap(&terminal_safe(&text), width) {
            lines.push(Line::styled(row, warning));
        }
    }
    lines
}

/// `actions` as the house button row in `row`, each one a click that
/// presses its key.
fn leaf_buttons(f: &mut Frame, row: Rect, app: &App, actions: &[Action]) {
    if row.is_empty() {
        return;
    }
    f.render_widget(
        Paragraph::new(modal_form::action_row(actions, row.width)),
        row,
    );
    for (hit, key) in modal_form::action_regions(actions, row) {
        mouse::register(app, hit, MouseAction::Key(key.code));
    }
}

fn list_subtitle(count: usize) -> String {
    match count {
        1 => "1 agent \u{b7} each with its own key".to_owned(),
        n => format!("{n} agents \u{b7} each with its own key"),
    }
}

/// The master list: the warnings, one row per agent with its approvals
/// waiting and its permissions in words, and the intro under the rows
/// while there is room.
fn render_list(f: &mut Frame, area: Rect, app: &mut App, rows: &[AgentCredentialStatus]) {
    let body = theme::filled_card(
        f.buffer_mut(),
        area,
        "Agents",
        &list_subtitle(rows.len()),
        CardRole::Analytics,
    );
    if body.is_empty() {
        return;
    }
    let width = usize::from(body.width);
    let top = access_lines(app, width);
    // The warnings take the rows they wrap to while one agent still shows.
    let top_rows = u16::try_from(top.len())
        .unwrap_or(u16::MAX)
        .min(body.height.saturating_sub(LIST_ROWS));
    f.render_widget(
        Paragraph::new(top),
        Rect::new(body.x, body.y, body.width, top_rows),
    );
    // The rows under the warnings, a blank row apart.
    let gap = u16::from(top_rows > 0);
    let space = Rect::new(
        body.x,
        body.y + top_rows + gap,
        body.width,
        body.height.saturating_sub(top_rows + gap),
    );
    let intro = wrap(INTRO, width);
    let muted = Style::default().fg(T.text_secondary);
    if rows.is_empty() {
        let mut lines: Vec<Line<'static>> = intro
            .into_iter()
            .map(|row| Line::styled(row, muted))
            .collect();
        lines.push(Line::default());
        let hint = Style::default().fg(T.text_primary);
        lines.extend(
            wrap("No agent yet: press a to add the first one.", width)
                .into_iter()
                .map(|row| Line::styled(row, hint)),
        );
        f.render_widget(Paragraph::new(lines), space);
        return;
    }
    let table_rows = u16::try_from(rows.len() + 1).unwrap_or(u16::MAX);
    let intro_rows = u16::try_from(intro.len()).unwrap_or(u16::MAX);
    let table = if space.height > table_rows.saturating_add(intro_rows) {
        let below = Rect::new(
            space.x,
            space.bottom() - intro_rows,
            space.width,
            intro_rows,
        );
        let lines: Vec<Line<'static>> = intro
            .into_iter()
            .map(|row| Line::styled(row, muted))
            .collect();
        f.render_widget(Paragraph::new(lines), below);
        Rect::new(space.x, space.y, space.width, space.height - intro_rows - 1)
    } else {
        space
    };
    render_table(f, table, app, rows);
}

/// The columns of the list; Agent stretches. A narrow list drops Last
/// used, then Query log.
const COLUMNS: [(&str, Constraint); 5] = [
    ("APPROVALS", Constraint::Length(9)),
    ("AGENT", Constraint::Min(AGENT_CELLS)),
    ("LEVEL", Constraint::Length(levels::COLUMN_CELLS as u16)),
    ("QUERY LOG", Constraint::Length(9)),
    ("LAST USED", Constraint::Length(LAST_USED_CELLS)),
];
/// The least the Agent column keeps; a longer name ends in an ellipsis.
const AGENT_CELLS: u16 = 8;
const LAST_USED_CELLS: u16 = 9;
const DROP_ORDER: [usize; 2] = [4, 3];

/// The cells the columns `shown` take, the Agent column at its least, with
/// a one-cell gap between two.
fn needed(shown: &[usize]) -> u16 {
    let cells: u16 = shown
        .iter()
        .map(|&column| match COLUMNS[column].1 {
            Constraint::Length(cells) | Constraint::Min(cells) => cells,
            _ => 0,
        })
        .sum();
    let count = u16::try_from(shown.len()).unwrap_or(0);
    cells + count.saturating_sub(1)
}

/// The columns that fit in `width` cells.
fn shown_columns(width: u16) -> Vec<usize> {
    let mut keep = [true; COLUMNS.len()];
    let shown = |keep: &[bool]| -> Vec<usize> {
        (0..COLUMNS.len()).filter(|&column| keep[column]).collect()
    };
    for column in DROP_ORDER {
        if needed(&shown(&keep)) <= width {
            break;
        }
        keep[column] = false;
    }
    shown(&keep)
}

/// The label of an agent's level, or what the daemon sent for a level this
/// build does not know.
fn level_label(credential: &AgentCredentialStatus) -> String {
    match levels::of(credential) {
        Some(level) => level.label.to_owned(),
        None => terminal_safe(&credential.level).into_owned(),
    }
}

/// The plans of `credential` that wait, as the last read gave them: `None`
/// before a read.
fn waiting_of(app: &App, credential: &AgentCredentialStatus) -> Option<usize> {
    let page = crate::tui::agent_state::pending(app)?;
    Some(
        page.plans
            .iter()
            .filter(|plan| agent_activity::belongs(plan, credential))
            .count(),
    )
}

/// The Approvals cell: the count, muted at none and in the warning colour
/// above; an ellipsis before the first read.
fn approvals_cell(waiting: Option<usize>) -> Cell<'static> {
    match waiting {
        Some(0) => Cell::from("0").style(Style::default().fg(T.text_muted)),
        Some(count) => Cell::from(count.to_string()).style(Style::default().fg(T.warning)),
        None => Cell::from("\u{2026}").style(Style::default().fg(T.text_muted)),
    }
}

/// When `credential` was last used, as the list says it: `5m ago`, `2h
/// ago`, `3d ago`, `never` or `unknown`; a time that does not parse as it
/// came.
pub(crate) fn last_used_ago(
    credential: &AgentCredentialStatus,
    unknown: bool,
    now: OffsetDateTime,
) -> String {
    let Some(then) = used_at(credential) else {
        return render::last_use_day(credential, unknown);
    };
    match (now - then).whole_minutes() {
        ..=0 => "just now".into(),
        minutes @ 1..=59 => format!("{minutes}m ago"),
        minutes @ 60..=1439 => format!("{}h ago", minutes / 60),
        minutes => format!("{}d ago", minutes / 1440),
    }
}

/// When `credential` was last used, as the details say it: the list's time
/// ago and the minute in UTC, `4d ago (2026-11-12 10:30 UTC)`; `never`,
/// `unknown`, or as it came a time that does not parse or that UTC cannot
/// hold (the daemon's text: `to_offset` would panic past year 9999).
pub(crate) fn last_used_at(
    credential: &AgentCredentialStatus,
    unknown: bool,
    now: OffsetDateTime,
) -> String {
    match used_at(credential).and_then(|then| then.checked_to_offset(UtcOffset::UTC)) {
        Some(utc) => format!(
            "{} ({} UTC)",
            last_used_ago(credential, unknown, now),
            crate::tui::backup_restore_modal::format_date(utc)
        ),
        None => render::last_use_time(credential, unknown),
    }
}

/// The last use the daemon sent, when it parses as RFC 3339.
fn used_at(credential: &AgentCredentialStatus) -> Option<OffsetDateTime> {
    let at = credential.last_used.as_deref()?;
    OffsetDateTime::parse(at, &Rfc3339).ok()
}

/// The text of `column` for `credential`, cut to `agent` cells in the
/// Agent column and to the column's width elsewhere.
fn cell_text(
    credential: &AgentCredentialStatus,
    column: usize,
    unknown: bool,
    agent: usize,
    now: OffsetDateTime,
) -> String {
    let safe = |text: &str| terminal_safe(text).into_owned();
    match column {
        1 => fit(&safe(&credential.name), agent),
        2 => fit(&level_label(credential), levels::COLUMN_CELLS),
        3 => if credential.logs { "yes" } else { "no" }.to_owned(),
        _ => fit(
            &safe(&last_used_ago(credential, unknown, now)),
            usize::from(LAST_USED_CELLS),
        ),
    }
}

fn render_table(f: &mut Frame, area: Rect, app: &mut App, rows: &[AgentCredentialStatus]) {
    let unknown = agent_access::status(app).is_some_and(render::usage_unknown);
    let waiting: Vec<Option<usize>> = rows.iter().map(|row| waiting_of(app, row)).collect();
    let shown = shown_columns(area.width);
    // The Agent column takes what the others leave.
    let agent = usize::from(area.width.saturating_sub(needed(&shown)) + AGENT_CELLS);
    let now = OffsetDateTime::now_utc();
    let constraints: Vec<Constraint> = shown.iter().map(|&column| COLUMNS[column].1).collect();
    let header = Row::new(
        shown
            .iter()
            .map(|&column| Cell::from(COLUMNS[column].0).style(theme::table_heading_style(false))),
    )
    .style(theme::table_heading_style(false));
    let table_rows = rows.iter().zip(&waiting).map(|(credential, &waiting)| {
        let style = if credential.expired {
            Style::default().fg(T.text_muted)
        } else {
            Style::default().fg(T.text_primary)
        };
        Row::new(shown.iter().map(|&column| match column {
            0 => approvals_cell(waiting),
            column => Cell::from(cell_text(credential, column, unknown, agent, now)),
        }))
        .style(style)
    });
    let selected = selected_row(app, rows).or_else(|| (!rows.is_empty()).then_some(0));
    let table = Table::new(table_rows, constraints)
        .header(header)
        .column_spacing(1)
        .row_highlight_style(theme::highlight_style());
    super::render_table(f, area, table, &mut app.agents.table_state, selected);
    let visible = usize::from(area.height.saturating_sub(1));
    let offset = app.agents.table_state.offset();
    for (slot, index) in (offset..rows.len()).take(visible).enumerate() {
        let y = area.y + 1 + u16::try_from(slot).unwrap_or(u16::MAX);
        mouse::register(
            app,
            Rect::new(area.x, y, area.width, 1).intersection(area),
            MouseAction::Row(Leaf::Agents, index),
        );
    }
}

/// The cells of the side card's label column, its leading space included.
const LABEL_CELLS: usize = 16;

/// A label and its value as side card rows, `width` cells wide: the value
/// wrapped at its words, the rows after the first under the value.
fn kv(label: &str, value: impl Into<String>, width: u16) -> Vec<Line<'static>> {
    let room = usize::from(width).saturating_sub(LABEL_CELLS).max(1);
    wrap(&value.into(), room)
        .into_iter()
        .enumerate()
        .map(|(index, part)| {
            let lead = if index == 0 { label } else { "" };
            Line::from(vec![
                Span::styled(
                    format!(" {lead:<cells$}", cells = LABEL_CELLS - 1),
                    Style::default().fg(T.text_muted),
                ),
                Span::styled(part, Style::default().fg(T.text_primary)),
            ])
        })
        .collect()
}

/// The side card of `credential`: who it is, what it may do, its last use,
/// and its id and CLI name.
fn detail_lines(app: &App, credential: &AgentCredentialStatus, width: u16) -> Vec<Line<'static>> {
    let unknown = agent_access::status(app).is_some_and(render::usage_unknown);
    let safe = |text: &str| terminal_safe(text).into_owned();
    let prose = |text: &str, style: Style| -> Vec<Line<'static>> {
        wrap(&safe(text), usize::from(width).saturating_sub(2))
            .into_iter()
            .map(|row| Line::styled(format!(" {row}"), style))
            .collect()
    };
    let mut expires = render::expires_text(credential);
    if let Some(days) = credential.expires_in_days.filter(|_| !credential.expired) {
        expires.push_str(&format!(" (in {days} days)"));
    }
    let level = match levels::of(credential) {
        Some(level) => level.label.to_owned(),
        None => format!("{} ({})", levels::UNKNOWN, level_label(credential)),
    };
    let mut lines = vec![modal_form::section_rule(
        "Identity",
        width,
        CardRole::Summary,
    )];
    lines.extend(kv("Name", safe(&credential.name), width));
    lines.extend(kv("Expires", safe(&expires), width));
    lines.push(modal_form::section_rule("Access", width, CardRole::History));
    lines.extend(kv("Level", level, width));
    lines.extend(kv(
        "Query log",
        if credential.logs {
            "yes: it reads query-log rows"
        } else {
            "no"
        },
        width,
    ));
    if let Some(level) = levels::of(credential) {
        lines.extend(prose(level.sentence, Style::default().fg(T.text_primary)));
    }
    lines.extend(prose(levels::FIXED, Style::default().fg(T.text_secondary)));
    lines.push(modal_form::section_rule(
        "Last use",
        width,
        CardRole::Analytics,
    ));
    lines.extend(kv(
        "Time",
        safe(&last_used_at(
            credential,
            unknown,
            OffsetDateTime::now_utc(),
        )),
        width,
    ));
    lines.extend(kv(
        "Address",
        credential
            .peer
            .as_deref()
            .map_or_else(|| "\u{2014}".to_owned(), safe),
        width,
    ));
    lines.extend(kv(
        "Client",
        render::client_text(credential).map_or_else(|| "\u{2014}".to_owned(), |text| safe(&text)),
        width,
    ));
    lines.push(modal_form::section_rule(
        "Advanced",
        width,
        CardRole::Summary,
    ));
    lines.extend(kv("ID", safe(&credential.id), width));
    lines.extend(kv(
        "CLI name",
        "credential \u{b7} warden credential \u{2026}",
        width,
    ));
    lines
}

/// The details' button for a new token: the confirm says why and what
/// happens to the old one.
fn token_button() -> Action {
    Action::new(" Regenerate token (t) ", false, ActionKind::Neutral, "").on_key(KeyCode::Char('t'))
}

/// The details' button: how many plans of the agent wait, and the key that
/// gives the approvals under it the focus.
fn approvals_button(waiting: Option<usize>) -> Action {
    let label = match waiting {
        None => " Approvals \u{b7} Reading\u{2026} (w) ".to_owned(),
        Some(0) => " Approvals \u{b7} None waiting (w) ".to_owned(),
        Some(count) => format!(" Approvals \u{b7} {count} waiting (w) "),
    };
    Action::new(label, false, ActionKind::Neutral, "").on_key(KeyCode::Char('w'))
}

/// The details of the selected agent, with its buttons on the last rows:
/// one, or one each when the card is too narrow for both.
fn render_detail(f: &mut Frame, area: Rect, app: &App, rows: &[AgentCredentialStatus]) {
    let content = theme::filled_card(
        f.buffer_mut(),
        area,
        "Agent details",
        "Access, approval & last use",
        CardRole::History,
    );
    if content.is_empty() {
        return;
    }
    let Some(credential) = selected_row(app, rows).and_then(|index| rows.get(index)) else {
        let detail = Rect::new(
            content.x,
            content.y,
            content.width,
            content.height.saturating_sub(1),
        );
        f.render_widget(Paragraph::new(" No agent yet"), detail);
        return;
    };
    let actions = [
        token_button(),
        approvals_button(waiting_of(app, credential)),
    ];
    let stacked = modal_form::action_rows(&actions, content.width);
    // The text keeps a row at the least.
    let buttons = u16::try_from(stacked.len())
        .unwrap_or(u16::MAX)
        .min(content.height.saturating_sub(1));
    let detail = Rect::new(
        content.x,
        content.y,
        content.width,
        content.height - buttons,
    );
    let lines = detail_lines(app, credential, content.width);
    detail_panel::render(f, detail, app, Leaf::Agents, &credential.id, lines);
    for (y, actions) in (detail.bottom()..).zip(&stacked[..usize::from(buttons)]) {
        leaf_buttons(f, Rect::new(content.x, y, content.width, 1), app, actions);
    }
}

/// The side card of the selected agent, opened with `i`.
pub(crate) fn information(app: &App) -> detail_panel::Information {
    let rows = credentials(app);
    let row = selected_row(app, &rows)
        .and_then(|index| rows.get(index))
        .or(rows.first());
    detail_panel::Information::new(
        "Agent details",
        "Access, approval & last use",
        row.map(|row| detail_lines(app, row, 72))
            .unwrap_or_else(|| vec![Line::from("No agent yet")]),
    )
}

#[cfg(test)]
#[path = "../tests/agents_leaf_tests.rs"]
mod tests;

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph};
use ratatui::Frame;
use time::OffsetDateTime;

use crate::ipc::protocol::AgentAccessStatus;
use crate::mcp::approval_view;
use crate::mcp::approval_wire::PendingPlan;
use crate::tui::app::App;
use crate::tui::modal_form::{
    self, Action, ActionKind, NoticeSpec, ProseRow, ScrollBody, ValueKind,
};
use crate::tui::mouse::{self, MouseAction};
use crate::tui::text::{fit, fit_tail, terminal_safe, width, wrap};
use crate::tui::theme::{self, CardRole, T};

use super::journal::{render_journal, EVERY_AGENT};
use super::panel::{
    at, journal_entries, journal_instead, journal_status, shown, Activity, Part, Reject,
    NONE_WAITING,
};
use super::preview::preview;
use super::wrap::hanging;
use super::{approve_command, column_widths, credential_now, heading_row, plan_rows, summary_fit};
use super::{ApprovalDialog, View};

/// The rows of the dialog's body that never scroll: the banner or the
/// request, then below the plan the position, the answer, a blank row and
/// the buttons. The credential is the subtitle.
const FIXED_ROWS: u16 = 5;
/// The plan rows a long banner leaves on screen.
const MIN_PLAN_ROWS: u16 = 8;
/// The dialog's border rows and its title and subtitle bands.
const CHROME_ROWS: u16 = 2 + 2;
/// The widest the dialog gets: the leaf stays in view at its sides.
const DIALOG_W: u16 = 100;
/// The rows of the leaf's cards the dialog leaves in view above and below
/// it: the margin, the title and the subtitle.
const LEAF_ROWS: u16 = 3;
/// The content rows at 80x24, which the dialog may fill: it leaves the
/// leaf's rows in view only where it keeps as many.
const SMALLEST_ROWS: u16 = 20;
/// The width of the reject question and the result, as the Agent access
/// confirms.
const NOTICE_W: u16 = 74;

/// Plan rows of the section's clicks: an index past the agents' rows of
/// `MouseAction::Row`, so one click kind selects either.
pub(crate) const PLAN_ROW: usize = 1 << 20;

/// What the section says under the list while it has no focus.
const UNFOCUSED: &str = "Click a plan, or press w, to answer it";

/// The label of the answer field.
const ANSWER: &str = "Type yes to apply";

pub(super) const WHY: &str = "Why it needs your approval";
pub(super) const PROFILES: &str = "Affected profiles";
pub(super) const RECIPIENTS: &str = "Recipients";

/// Plans the list keeps on screen before the preview takes a row.
const KEPT_PLANS: usize = 3;

/// The fixed labels of the lines `approval_view::lines` writes. Agent text
/// is never at the start of a top-level line, so a line that starts with
/// one of these is the view's own heading or label.
const LABELS: [&str; 11] = [
    "Plan",
    "Who it affects",
    "Coverage changes",
    WHY,
    PROFILES,
    RECIPIENTS,
    "Warnings",
    "Operations",
    "Later changes this restore discards",
    "Left out of the restore",
    "Section diff",
];

/// The shape of one line of a plan view.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Shape {
    /// A label alone, with its colon: the lines under it belong to it.
    Heading(&'static str),
    /// A label, `": "` and its value.
    Pair(&'static str),
    /// An indented line: an operation, a reason, a diff row.
    Item,
    Text,
}

pub(super) fn shape(line: &str) -> Shape {
    if line.starts_with(' ') {
        return Shape::Item;
    }
    for label in LABELS {
        match line.strip_prefix(label) {
            Some(":") => return Shape::Heading(label),
            Some(rest) if rest.starts_with(": ") => return Shape::Pair(label),
            _ => {}
        }
    }
    Shape::Text
}

/// The rows of plan line `line` in `cells` columns: a heading as a section
/// rule, a label muted before its value, the rest as text. Every row of a
/// wrapped line keeps the style of its part, and every row after the first
/// hangs in as [`hanging`] says.
pub(super) fn styled(line: &str, cells: usize) -> Vec<Line<'static>> {
    let text = Style::default().fg(T.text_primary);
    let muted = Style::default().fg(T.text_secondary);
    let label = match shape(line) {
        // A rule cuts a label wider than the row; such a heading wraps.
        Shape::Heading(label) if width(line) <= cells => {
            let role = match label {
                WHY => CardRole::History,
                _ => CardRole::Summary,
            };
            let cells = u16::try_from(cells).unwrap_or(u16::MAX);
            return vec![modal_form::section_rule(label, cells, role)];
        }
        Shape::Pair(label) => label.len() + ": ".len(),
        _ => 0,
    };
    let mut start = 0;
    let (hang, rows) = hanging(line, cells);
    let indent = " ".repeat(hang);
    rows.into_iter()
        .enumerate()
        .map(|(at, row)| {
            let cut = label.saturating_sub(start).min(row.len());
            start += row.len();
            let (head, tail) = row.split_at_checked(cut).unwrap_or(("", &row));
            let indent = (at > 0).then(|| Span::styled(indent.clone(), text));
            let parts = [
                Span::styled(head.to_owned(), muted),
                Span::styled(tail.to_owned(), text),
            ];
            Line::from(indent.into_iter().chain(parts).collect::<Vec<_>>())
        })
        .collect()
}

/// The approvals section in `area`, beside or under the selected agent's
/// details: the agent's journal or its plans, with the buttons of their
/// keys while the section has the focus. The dialog, the reject question
/// and a result are drawn over the leaf by [`render_overlay`].
pub(crate) fn render_section(f: &mut Frame, area: Rect, app: &App) {
    let activity = &app.agents.activity;
    let register = |hits: Vec<(Rect, KeyEvent)>| {
        for (hit, key) in hits {
            mouse::register(app, hit, MouseAction::Key(key.code));
        }
    };
    if activity.part == Part::Journal {
        let body = match journal_instead(app, &activity.journal) {
            Some(lines) => render_lines(f, area, "Journal", &lines),
            None => render_journal_part(f, area, app, activity),
        };
        if activity.focus && !body.is_empty() {
            register(buttons(f, row(body, body.height - 1), &[plans_button()]));
        }
        return;
    }
    match shown(app) {
        Ok(plans) => {
            let selected = activity.focus.then(|| at(activity, &plans));
            let hits = render_list(f, area, &plans, selected, OffsetDateTime::now_utc());
            for (hit, index) in hits.rows {
                mouse::register(
                    app,
                    hit,
                    MouseAction::Row(crate::tui::app::Leaf::Agents, PLAN_ROW + index),
                );
            }
            register(hits.keys);
        }
        Err(line) => {
            // The section keeps its one action while no list shows.
            let body = render_lines(f, area, "Pending approvals", &[line]);
            if activity.focus && !body.is_empty() {
                register(buttons(f, row(body, body.height - 1), &[journal_button()]));
            }
        }
    }
}

/// The selected agent's journal entries, with the line a read or an older
/// page leaves under them. Returns the body of the card.
fn render_journal_part(f: &mut Frame, area: Rect, app: &App, activity: &Activity) -> Rect {
    let Some(page) = activity.journal.page.as_ref() else {
        return Rect::default();
    };
    let (entries, own) = journal_entries(app, page);
    let status =
        journal_status(app, &activity.journal).or_else(|| (!own).then(|| EVERY_AGENT.to_owned()));
    render_journal(
        f,
        area,
        &entries,
        page.next_cursor.is_some(),
        crate::tui::agent_state::access(app),
        activity.journal.selected,
        status.as_deref(),
        OffsetDateTime::now_utc(),
    )
}

/// The approval dialog, else the reject question, else the last result of
/// the section, centred over the content area `area`, while the section
/// has the focus on screen: the one that owns the keys. Each owns every
/// click, and a click outside it does nothing.
pub(crate) fn render_overlay(f: &mut Frame, area: Rect, app: &App) {
    if !crate::tui::tabs::agents::approvals_focused(app) {
        return;
    }
    let activity = &app.agents.activity;
    if let Some(dialog) = &activity.dialog {
        // The token modal is on top: a dialog under it is not drawn, so it
        // counts as read only where the operator sees it, and keeps its
        // cursor.
        if app.agent_secret.is_none() {
            render_dialog(f, area, dialog, crate::tui::agent_state::access(app));
        }
    } else if let Some(reject) = &activity.reject {
        render_reject(f, area, reject);
    } else if !activity.result.is_empty() {
        render_result(f, area, &activity.result);
    }
}

/// `lines` wrapped in the section's card, cut at its bottom, a row left
/// for a button. Returns the body of the card.
fn render_lines(f: &mut Frame, area: Rect, subtitle: &str, lines: &[String]) -> Rect {
    let body = theme::filled_card(
        f.buffer_mut(),
        area,
        "Approvals",
        subtitle,
        CardRole::Summary,
    );
    let cells = usize::from(body.width);
    let rows: Vec<Line<'static>> = lines
        .iter()
        .flat_map(|line| wrap(&terminal_safe(line), cells))
        .map(|part| Line::styled(part, Style::default().fg(T.text_primary)))
        .take(usize::from(body.height.saturating_sub(1)))
        .collect();
    f.render_widget(Paragraph::new(rows), body);
    body
}

/// The button of the `j` key, the one action of a section with no plan.
fn journal_button() -> Action {
    Action::new(" Journal (j) ", false, ActionKind::Neutral, "").on_key(KeyCode::Char('j'))
}

/// The button back from the journal to the plans.
fn plans_button() -> Action {
    Action::new(" Plans (j) ", false, ActionKind::Neutral, "").on_key(KeyCode::Char('j'))
}

/// The question before a reject, a house modal centred over `anchor`, on
/// Cancel until the operator moves to Reject. Only Cancel takes a click: a
/// reject is never one click away.
fn render_reject(f: &mut Frame, anchor: Rect, reject: &Reject) {
    let plan = &reject.plan;
    let credential = match plan.credential_id.as_str() {
        "" => "credential unknown",
        id => id,
    };
    let question = format!(
        "Reject plan {} from agent {} ({credential})?",
        plan.id, plan.credential_name
    );
    let actions = vec![
        Action::new(" Cancel ", !reject.primary, ActionKind::Neutral, "").on_key(KeyCode::Esc),
        Action::new(" Reject ", reject.primary, ActionKind::Destructive, ""),
    ];
    modal_form::render_modal(f, anchor, NOTICE_W, |width| {
        let cells = usize::from(width);
        let mut prose: Vec<ProseRow> = wrap(&terminal_safe(&question), cells)
            .into_iter()
            .map(|row| ProseRow::emphasis(row, ValueKind::Caution))
            .collect();
        // What the plan does, as the list row says it, so the id is not
        // the only thing that names it.
        let label = "Plan: ";
        let named = format!(
            "{label}{}",
            summary_fit(plan, cells.saturating_sub(label.len()))
        );
        prose.extend(
            wrap(&terminal_safe(&named), cells)
                .into_iter()
                .map(ProseRow::plain),
        );
        prose.push(ProseRow::plain(""));
        prose.extend(
            wrap(
                "Nothing changes. The agent sees the plan as rejected and can plan again.",
                cells,
            )
            .into_iter()
            .map(ProseRow::plain),
        );
        let spec = NoticeSpec {
            title: "Reject agent plan".into(),
            desc: "Pending approvals".into(),
            prose,
            actions: actions.clone(),
            ..NoticeSpec::default()
        };
        (modal_form::notice_body(&spec, width), ())
    });
}

/// What the last open, approve or reject said, a house modal centred over
/// `anchor` until Enter or Esc.
fn render_result(f: &mut Frame, anchor: Rect, result: &[String]) {
    let actions = [Action::new(" Done ", true, ActionKind::Primary, "").on_key(KeyCode::Esc)];
    modal_form::render_modal(f, anchor, NOTICE_W, |width| {
        let cells = usize::from(width);
        let fields: Vec<Line<'static>> = result
            .iter()
            .flat_map(|line| wrap(&terminal_safe(line), cells))
            .map(|part| Line::styled(part, Style::default().fg(T.text_primary)))
            .collect();
        (
            ScrollBody {
                head: vec![
                    modal_form::title_band("Approvals", width),
                    modal_form::desc_band("Result", width),
                ],
                fields,
                tail: vec![Line::default(), modal_form::action_row(&actions, width)],
                focus_row: None,
                scrollable: false,
                action_hits: modal_form::action_hits(&actions, width),
                field_hits: Vec::new(),
            },
            (),
        )
    });
}

/// Where the clicks of a plan list land: each plan's rows with its index,
/// and the buttons with their keys.
#[derive(Debug, Default)]
pub(crate) struct ListHits {
    pub(crate) rows: Vec<(Rect, usize)>,
    pub(crate) keys: Vec<(Rect, KeyEvent)>,
}

/// The subtitle of the section over `count` plans: what they ask of the
/// operator. It fits one row of the full-width section at 80x24.
fn waiting_subtitle(count: usize) -> String {
    let plans = match count {
        0 => return "None waiting".to_owned(),
        1 => "1 plan".to_owned(),
        n => format!("{n} plans"),
    };
    format!("The agent asks your approval for {plans}: nothing changes until you approve")
}

/// A card over `area` whose subtitle wraps at words: its first row in the
/// subtitle band, each further row in the band's colours over the body,
/// which it returns without them.
fn card_wrapped(f: &mut Frame, area: Rect, title: &str, subtitle: &str) -> Rect {
    let cells = usize::from(theme::card_subtitle_area(area).width);
    let lines = wrap(subtitle, cells);
    let first = lines.first().map_or("", String::as_str);
    let body = theme::filled_card(f.buffer_mut(), area, title, first, CardRole::Summary);
    let more = u16::try_from(lines.len().saturating_sub(1))
        .unwrap_or(u16::MAX)
        .min(body.height);
    let band = Style::default()
        .bg(T.card_subtitle_bg(CardRole::Summary))
        .fg(T.text_primary);
    for (y, line) in (0..more).zip(lines.iter().skip(1)) {
        // The band spans the card's surface, one cell past the body.
        let at = row(body, y);
        let surface = Rect::new(at.x.saturating_sub(1), at.y, at.width + 2, 1);
        f.render_widget(Paragraph::new("").style(band), surface);
        draw(f, at, line.clone(), band);
    }
    Rect::new(body.x, body.y + more, body.width, body.height - more)
}

/// The pending plans in `area`: the column headings, the plans two rows
/// each with `selected` kept on screen and highlighted, the preview of the
/// highlighted plan in the rows the plans leave, then the buttons of the
/// list keys. `None`: the section has no focus, so nothing is highlighted,
/// no plan is previewed and the last row says how to give it the focus.
pub(crate) fn render_list(
    f: &mut Frame,
    area: Rect,
    plans: &[&PendingPlan],
    selected: Option<usize>,
    now: OffsetDateTime,
) -> ListHits {
    let mut hits = ListHits::default();
    let body = card_wrapped(f, area, "Approvals", &waiting_subtitle(plans.len()));
    if body.is_empty() {
        return hits;
    }
    let last_row = row(body, body.height - 1);
    let muted = Style::default().fg(T.text_secondary);
    if plans.is_empty() {
        for (y, line) in
            (0..body.height.saturating_sub(1)).zip(wrap(NONE_WAITING, usize::from(body.width)))
        {
            draw(f, row(body, y), line, muted);
        }
        if selected.is_some() {
            hits.keys = buttons(f, last_row, &[journal_button()]);
        }
        return hits;
    }
    let actions = [
        journal_button(),
        // Only the question opens: a reject is never one click away.
        Action::new(" Reject (d) ", false, ActionKind::Destructive, "").on_key(KeyCode::Char('d')),
        Action::new(" Open plan (Enter) ", true, ActionKind::Primary, "").on_key(KeyCode::Enter),
    ];
    // A narrow card stacks the buttons. Without the focus one row says how
    // to give it.
    let stacked = match selected {
        Some(_) => modal_form::action_rows(&actions, body.width),
        None => Vec::new(),
    };
    let bottom = u16::try_from(stacked.len().max(1)).unwrap_or(u16::MAX);
    // The rows under the heading and over the buttons.
    let free = body.height.saturating_sub(1 + bottom);
    let cells = usize::from(body.width);
    let text = Style::default().fg(T.text_primary);
    let widths = column_widths(plans.iter().copied(), now);
    draw(f, row(body, 0), heading_row(widths, cells), muted);
    let top: u16 = 1;
    let (previewed, gap) = preview_fit(plans, selected, free);
    // The plans fill the rows down to the preview and the buttons.
    let shown = (usize::from(free).saturating_sub(previewed.len() + gap) / 2).max(1);
    let at_plan = selected.unwrap_or(0);
    let first = at_plan.saturating_sub(shown - 1);
    let mut drawn = 0;
    for (slot, (index, plan)) in plans.iter().enumerate().skip(first).take(shown).enumerate() {
        drawn = slot + 1;
        // Muted text on the highlight is under the contrast floor.
        let (style, ids_style) = if Some(index) == selected {
            (theme::highlight_style(), theme::highlight_style())
        } else {
            (text, Style::default().fg(T.text_muted))
        };
        let [head, ids] = plan_rows(plan, widths, cells, now);
        let at = top.saturating_add(u16::try_from(slot * 2).unwrap_or(u16::MAX));
        draw(f, row(body, at), head, style);
        draw(f, row(body, at.saturating_add(1)), ids, ids_style);
        // Both rows of a plan select it; a second click is Enter, which
        // only reads the plan.
        for y in [at, at.saturating_add(1)] {
            let hit = row(body, y);
            if !hit.is_empty() && y <= free {
                hits.rows.push((hit, index));
            }
        }
    }
    let below = top.saturating_add(u16::try_from(drawn * 2 + gap).unwrap_or(u16::MAX));
    for (y, line) in (below..).zip(&previewed) {
        draw(f, row(body, y), fit(&format!("  {line}"), cells), muted);
    }
    if selected.is_none() {
        draw(f, last_row, fit(UNFOCUSED, cells), muted);
        return hits;
    }
    for (y, actions) in (body.height - bottom..).zip(stacked) {
        hits.keys.extend(buttons(f, row(body, y), actions));
    }
    hits
}

/// The preview of the highlighted plan that fits under the plans in the
/// `free` rows between the heading and the buttons, and the blank row that
/// sets it apart when there is room. The plans keep their rows: the
/// preview takes only what the first few leave, its last lines going
/// first.
fn preview_fit(plans: &[&PendingPlan], selected: Option<usize>, free: u16) -> (Vec<String>, usize) {
    let spare = usize::from(free).saturating_sub(2 * plans.len().min(KEPT_PLANS));
    let plan = selected.and_then(|at| plans.get(at).or(plans.last()));
    let mut lines = plan.map_or_else(Vec::new, |plan| preview(plan));
    lines.truncate(spare);
    let gap = usize::from(!lines.is_empty() && spare > lines.len());
    (lines, gap)
}

/// The approval dialog, a house modal centred over the content area
/// `anchor`: under its title the credential as it runs now, then the
/// request, every line of the plan in a scroll region, the position, the
/// answer and, under a blank row, the scroll keys beside the buttons, which
/// stay on screen at any length. Where the content area is taller
/// than at 80x24 the leaf's card titles stay in view over and under it, and
/// at its sides from [`DIALOG_W`] columns.
pub(crate) fn render_dialog(
    f: &mut Frame,
    anchor: Rect,
    dialog: &ApprovalDialog,
    access: Option<&AgentAccessStatus>,
) {
    let inside = anchor.height.saturating_sub(2 * LEAF_ROWS);
    let anchor = if inside >= SMALLEST_ROWS {
        Rect::new(anchor.x, anchor.y + LEAF_ROWS, anchor.width, inside)
    } else {
        anchor
    };
    let w = anchor.width.min(DIALOG_W);
    // The body inside the border and the side padding.
    let cells = usize::from(w.saturating_sub(4));
    let plan = dialog.plan();
    let rows: Vec<Line<'static>> = approval_view::timed(plan, OffsetDateTime::now_utc())
        .iter()
        .flat_map(|line| styled(line, cells))
        .collect();
    let ask = format!(
        "Agent {} asks to make these changes. Nothing changes until you type yes.",
        terminal_safe(&plan.credential_name)
    );
    let said = dialog.banner.as_deref().unwrap_or(&ask);
    // As tall as the plan needs, with the plan rows a long banner leaves.
    let wanted = usize::from(CHROME_ROWS + FIXED_ROWS - 1)
        + wrap(said, cells).len()
        + rows.len().max(usize::from(MIN_PLAN_ROWS));
    let h = u16::try_from(wanted).unwrap_or(u16::MAX).min(anchor.height);
    let surface = modal_form::render_chrome_in(f, anchor, w, h, "", T.text_primary, true);
    let body = bands(
        f,
        surface,
        "Approve agent plan",
        &credential_now(plan, access),
    );
    let muted = Style::default().fg(T.text_secondary);
    let text = Style::default().fg(T.text_primary);
    let bold = text.add_modifier(Modifier::BOLD);
    // A refusal is long, and so is a long name: the head wraps, and keeps
    // a few plan rows on screen.
    let room = usize::from(body.height.saturating_sub(FIXED_ROWS + MIN_PLAN_ROWS)) + 1;
    let capped = |line: &str| {
        let mut rows = wrap(line, cells);
        if rows.len() > room {
            rows.truncate(room);
            if let Some(last) = rows.last_mut() {
                *last = fit(&format!("{last} \u{2026}"), cells);
            }
        }
        rows
    };
    let style = match dialog.banner {
        Some(_) => Style::default().fg(T.warning).add_modifier(Modifier::BOLD),
        None => bold,
    };
    let head: Vec<(String, Style)> = capped(said).into_iter().map(|row| (row, style)).collect();
    let banner_rows = u16::try_from(head.len()).unwrap_or(u16::MAX);
    let height = body
        .height
        .saturating_sub(FIXED_ROWS - 1)
        .saturating_sub(banner_rows);
    let scroll = usize::from(height);
    let last = rows.len().saturating_sub(scroll);
    let top = dialog.top.min(last);
    let end = (top + scroll).min(rows.len());
    if end == rows.len() && height > 0 {
        dialog.seen_end.set(true);
    }
    dialog.view.set(View {
        rows: rows.len(),
        height: scroll,
    });

    for (y, (line, style)) in (0..).zip(head) {
        draw(f, row(body, y), line, style);
    }
    let first = banner_rows;
    for (offset, line) in rows[top..end].iter().enumerate() {
        let y = first.saturating_add(u16::try_from(offset).unwrap_or(u16::MAX));
        draw(f, row(body, y), line.clone(), Style::default());
    }
    let below = first.saturating_add(height);
    let position = match rows.len() {
        0 => "No lines".to_owned(),
        total => format!("Lines {}-{end} of {total}", top + 1),
    };
    draw(f, row(body, below), position, muted);
    let answer = row(body, below + 1);
    if dialog.seen_end() {
        let field = modal_form::value_row(
            ANSWER,
            &dialog.answer,
            true,
            ValueKind::Editable,
            None,
            body.width,
        );
        draw(f, answer, field, Style::default());
        // The field shows the end of a long answer, where the cursor is.
        let shown = fit_tail(&dialog.answer, modal_form::value_budget(body.width, true));
        let x = u16::try_from(modal_form::VALUE_COL + width(&shown))
            .map_or(u16::MAX, |caret| body.x.saturating_add(caret));
        if !answer.is_empty() && x < body.right() {
            f.set_cursor_position(Position::new(x, answer.y));
        }
    } else {
        let left = format!(
            "Scroll to the end to answer ({} lines left)",
            rows.len() - end
        );
        draw(f, answer, fit(&left, cells), bold);
    }
    // A click is the key: Enter approves only what Enter would.
    let actions = [
        Action::new(" Close (Esc) ", false, ActionKind::Neutral, "").on_key(KeyCode::Esc),
        Action::new(
            " Approve (Enter) ",
            approve_command(dialog).is_some(),
            ActionKind::Primary,
            "",
        )
        .on_key(KeyCode::Enter),
    ];
    // The app footer names the scroll keys, so the row holds the buttons
    // alone, under a blank row.
    overlay_buttons(f, row(body, below + 3), &actions);
}

/// The house title and subtitle bands across `surface`, as
/// [`modal_form::render_header`] paints them but with no blank row under
/// them: the plan keeps it. Returns the padded body under the bands.
fn bands(f: &mut Frame, surface: Rect, title: &str, subtitle: &str) -> Rect {
    let inner = modal_form::content_rect(surface);
    let lines = [
        modal_form::title_band(title, inner.width),
        modal_form::desc_band(subtitle, inner.width),
    ];
    for (y, line) in (surface.y..surface.bottom()).zip(lines) {
        let band = Rect::new(surface.x, y, surface.width, 1);
        f.render_widget(Block::default().style(line.style), band);
        f.render_widget(Paragraph::new(line), Rect::new(inner.x, y, inner.width, 1));
    }
    let rows = inner.height.min(2);
    Rect::new(inner.x, inner.y + rows, inner.width, inner.height - rows)
}

/// `actions` as the house button row in `area`. Returns the click target
/// of each and the key it sends, for the caller to register.
fn buttons(f: &mut Frame, area: Rect, actions: &[Action]) -> Vec<(Rect, KeyEvent)> {
    if area.is_empty() {
        return Vec::new();
    }
    f.render_widget(
        Paragraph::new(modal_form::action_row(actions, area.width)),
        area,
    );
    modal_form::action_regions(actions, area)
}

/// `actions` as the house button row in `area` of an overlay, each one a
/// click target that sends its key.
fn overlay_buttons(f: &mut Frame, area: Rect, actions: &[Action]) {
    for (hit, key) in buttons(f, area, actions) {
        mouse::register_overlay(hit, key);
    }
}

/// `text` in row `area`, `style` over the whole row.
fn draw(f: &mut Frame, area: Rect, text: impl Into<Line<'static>>, style: Style) {
    if !area.is_empty() {
        f.render_widget(Paragraph::new(text.into()).style(style), area);
    }
}

/// Row `y` of `area`, empty below its bottom.
fn row(area: Rect, y: u16) -> Rect {
    if y >= area.height {
        return Rect::new(area.x, area.y, 0, 0);
    }
    Rect::new(area.x, area.y + y, area.width, 1)
}

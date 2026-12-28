//! The journal of the approvals section: the selected agent's changes read
//! so far, two rows per entry.
//!
//! The daemon has escaped every text of the page. This module only chooses
//! words and cuts them to the width; it reads no policy.

use crossterm::event::KeyCode;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::Line;
use ratatui::widgets::Paragraph;
use ratatui::Frame;
use time::OffsetDateTime;

use crate::config::journal::{
    JournalCursor, JournalEntry, JournalOutcome, JournalPage, JournalRestore,
};
use crate::ipc::protocol::AgentAccessStatus;
use crate::mcp::approval_view::span;
use crate::tui::text::{fit, terminal_safe, width, wrap};
use crate::tui::theme::{self, CardRole, T};

/// The keys of the journal with entries listed and an older page to read.
pub(crate) const JOURNAL_FOOTER: &str = "↑↓ move · n older · j plans · Esc list";
/// The same with no older page left.
pub(crate) const FOOTER_LISTED: &str = "↑↓ move · j plans · Esc list";
/// An empty list with an older page to read.
pub(crate) const FOOTER_OLDER: &str = "n older · j plans · Esc list";
/// An empty list, or no page: only the switch to the plans and Esc work.
pub(crate) const FOOTER_NONE: &str = "j plans · Esc list";
/// Over a journal whose entries name no agent.
pub(crate) const EVERY_AGENT: &str =
    "This daemon names no agent in its journal: every agent's changes are shown.";

const EMPTY_PART: &str = "No change by this agent in this part of the journal";
const EMPTY_ALL: &str = "No change by this agent yet";
const NEXT_HINT: &str = "Press n to read older entries.";
const NO_OLDER: &str = "No older agent changes.";
/// Most rows the line under the list may take.
const STATUS_ROWS: usize = 2;

/// The journal part: the entries read so far, newest first.
#[derive(Debug, Clone, Default)]
pub(crate) struct Journal {
    pub(super) page: Option<JournalPage>,
    pub(super) selected: usize,
    /// What the last older page said when it held no entry.
    note: Option<String>,
}

impl Journal {
    /// The `before` of the next older page, when one remains.
    pub(crate) fn older(&self) -> Option<JournalCursor> {
        self.page.as_ref()?.next_cursor.clone()
    }

    /// The keys that work now, with `listed` entries on screen.
    pub(crate) fn footer(&self, listed: bool) -> &'static str {
        match (listed, self.older().is_some()) {
            (true, true) => JOURNAL_FOOTER,
            (true, false) => FOOTER_LISTED,
            (false, true) => FOOTER_OLDER,
            (false, false) => FOOTER_NONE,
        }
    }

    /// Take the reply to a read made with `before`. The newest page starts
    /// the list again; an older page is added only when it follows the last
    /// page, so a late reply cannot repeat or skip entries.
    pub(crate) fn accept(&mut self, before: Option<&JournalCursor>, page: JournalPage) {
        match (before, self.page.as_mut()) {
            (None, _) => {
                *self = Self {
                    page: Some(page),
                    ..Self::default()
                };
            }
            (Some(before), Some(have)) if have.next_cursor.as_ref() == Some(before) => {
                self.note = match (page.entries.is_empty(), &page.next_cursor) {
                    (false, _) => None,
                    (true, Some(_)) => Some(format!("{EMPTY_PART}. {NEXT_HINT}")),
                    (true, None) => Some(NO_OLDER.to_owned()),
                };
                have.entries.extend(page.entries);
                have.next_cursor = page.next_cursor;
            }
            _ => {}
        }
    }

    /// Move the highlighted entry of `count` shown for an arrow, Home or End
    /// key.
    pub(crate) fn move_to(&mut self, code: KeyCode, count: usize) {
        let last = count.saturating_sub(1);
        let at = self.selected.min(last);
        self.selected = match code {
            KeyCode::Up => at.saturating_sub(1),
            KeyCode::Down => (at + 1).min(last),
            KeyCode::Home => 0,
            KeyCode::End => last,
            _ => at,
        };
    }

    /// What the last older page said, when the list has `listed` entries to
    /// say it under; an empty list says it in its own rows.
    pub(super) fn note(&self, listed: bool) -> Option<&str> {
        self.note.as_deref().filter(|_| listed)
    }
}

/// Longest credential name the first row keeps.
const NAME_CELLS: usize = 20;
const SEPARATOR: &str = " · ";

/// The two rows of `entry` in `cells` columns. The first has the age, the
/// credential, and the first operation cut to fit, then the count of the
/// rest, which is never cut. The second has the result and the restore
/// point, each cut to its share of the width.
pub(crate) fn entry_rows(
    entry: &JournalEntry,
    access: Option<&AgentAccessStatus>,
    cells: usize,
    now: OffsetDateTime,
) -> [String; 2] {
    // A part missing from the log leaves the count a floor, not the total.
    let more = match (entry.operations.len(), entry.complete) {
        (0 | 1, true) => String::new(),
        (n, true) => format!(" +{} more", n - 1),
        (n, false) => format!(" +{} or more", n.saturating_sub(1)),
    };
    let when = age(entry.created_unix_seconds, now);
    // A narrow column cuts the name, never the count.
    let name = NAME_CELLS.min(cells.saturating_sub(width(&when) + 4 + width(&more)));
    let head = format!("{when}  {}  ", fit(&who(entry, access), name));
    let first = entry
        .operations
        .first()
        .map_or("no operations recorded", String::as_str);
    let room = cells.saturating_sub(width(&head) + width(&more));
    let result = match &entry.outcome {
        JournalOutcome::Applied => "applied".to_owned(),
        JournalOutcome::NotApplied { reason } if reason.is_empty() => "not applied".to_owned(),
        JournalOutcome::NotApplied { reason } => format!("not applied: {}", terminal_safe(reason)),
        JournalOutcome::OutcomeUnknown => "outcome unknown".to_owned(),
    };
    let point = match &entry.restore {
        JournalRestore::Restorable => "restorable".to_owned(),
        JournalRestore::NotRestorable { reason } if reason.is_empty() => {
            "not restorable".to_owned()
        }
        JournalRestore::NotRestorable { reason } => {
            format!("not restorable: {}", terminal_safe(reason))
        }
    };
    [
        format!("{head}{}{more}", fit(first, room)),
        format!("  {}", share(&result, &point, cells.saturating_sub(2))),
    ]
}

/// The credential that made the change: its name now, by id, or the id when
/// no running credential has it.
fn who(entry: &JournalEntry, access: Option<&AgentAccessStatus>) -> String {
    match entry.credential_id.as_deref() {
        Some(id) => access
            .and_then(|access| access.credentials.iter().find(|c| c.id == id))
            .map_or_else(|| id.to_owned(), |c| terminal_safe(&c.name).into_owned()),
        None if entry.actor.starts_with("operator") => "operator".to_owned(),
        None => "unknown".to_owned(),
    }
}

/// How long ago, by the minute under a day and by the day after.
fn age(created_unix_seconds: u64, now: OffsetDateTime) -> String {
    let Some(at) = i64::try_from(created_unix_seconds)
        .ok()
        .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
    else {
        return "time unknown".into();
    };
    match (now - at).whole_minutes() {
        ..=0 => "just now".into(),
        minutes @ 1..=1439 => format!("{} ago", span(minutes)),
        minutes => format!("{}d ago", minutes / 1440),
    }
}

/// `first` and `second` joined in `cells`. When both do not fit, each keeps
/// half the width, and one that is short hands its slack to the other, so a
/// long reason never pushes the other part out.
fn share(first: &str, second: &str, cells: usize) -> String {
    let room = cells.saturating_sub(width(SEPARATOR));
    let (a, b) = (width(first), width(second));
    let half = room / 2;
    let (first_room, second_room) = if a + b <= room {
        (a, b)
    } else if a <= half {
        (a, room - a)
    } else if b <= half {
        (room - b, b)
    } else {
        (half, room - half)
    };
    format!(
        "{}{SEPARATOR}{}",
        fit(first, first_room),
        fit(second, second_room)
    )
}

/// What an empty list says. An `older` page may hold agent changes,
/// because the daemon stops reading after a few pages with none.
fn empty_rows(older: bool) -> Vec<&'static str> {
    if older {
        vec![EMPTY_PART, NEXT_HINT]
    } else {
        vec![EMPTY_ALL]
    }
}

/// `entries` in `area`, two rows per entry, `selected` kept on screen, and
/// `status` wrapped under the list, over a last row left for a button;
/// `older` when a page older than them can be read. Returns the body of
/// the card.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_journal(
    f: &mut Frame,
    area: Rect,
    entries: &[&JournalEntry],
    older: bool,
    access: Option<&AgentAccessStatus>,
    selected: usize,
    status: Option<&str>,
    now: OffsetDateTime,
) -> Rect {
    let body = theme::filled_card(
        f.buffer_mut(),
        area,
        "Approvals",
        "Journal",
        CardRole::Summary,
    );
    let cells = usize::from(body.width);
    let status: Vec<String> = status
        .map(|text| wrap(&terminal_safe(text), cells))
        .unwrap_or_default();
    let status_rows = status.len().min(STATUS_ROWS);
    let list = Rect::new(
        body.x,
        body.y,
        body.width,
        body.height
            .saturating_sub(u16::try_from(status_rows).unwrap_or(0) + 1),
    );
    for (n, text) in status.into_iter().take(status_rows).enumerate() {
        let y = list.bottom().saturating_add(u16::try_from(n).unwrap_or(0));
        let line = Line::styled(text, Style::default().fg(T.text_secondary));
        f.render_widget(Paragraph::new(line), Rect::new(body.x, y, body.width, 1));
    }
    if entries.is_empty() {
        let lines: Vec<Line> = empty_rows(older)
            .into_iter()
            .map(|text| Line::styled(text, Style::default().fg(T.text_secondary)))
            .collect();
        f.render_widget(Paragraph::new(lines), list);
        return body;
    }
    let selected = selected.min(entries.len() - 1);
    let shown = usize::from(list.height / 2).max(1);
    let first = selected.saturating_sub(shown - 1);
    let mut lines = Vec::new();
    for (index, entry) in entries.iter().enumerate().skip(first).take(shown) {
        let style = if index == selected {
            theme::highlight_style()
        } else {
            Style::default().fg(T.text_primary)
        };
        let [head, point] = entry_rows(entry, access, cells, now);
        lines.push(Line::styled(head, style));
        lines.push(Line::styled(point, style.fg(T.text_muted)));
    }
    f.render_widget(Paragraph::new(lines), list);
    body
}

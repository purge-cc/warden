//! The modal that shows an agent's new token once, after a new agent or
//! Regenerate token. It lives on `App`, not in the leaf: the leaf's state is
//! cloned and printed in places, and a job that finished while the leaf was
//! off screen must still show the token.
//!
//! The token leaves the screen in one place only: Copy writes the `.env`
//! block to the terminal's clipboard with OSC 52.

use std::cell::Cell;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    Frame,
};
use zeroize::Zeroizing;

use crate::cli::commands::agent::setup::{
    self, CHECK, CLIENT_HEAD, LOOPBACK_ONLY, NPX_HEAD, NPX_THEN, PLUGIN_STEPS, PLUGIN_VALUES,
};
use crate::cli::commands::credential::{day, DATA_LEAVES};
use crate::mcp::credential::{Credential, ID_LEN, TOKEN_PREFIX};
use crate::tui::app::App;
use crate::tui::modal_form::{self, Action, ActionKind, ScrollBody};
use crate::tui::text::{terminal_safe, wrap};
use crate::tui::theme::T;

/// The widest line of an `.env` block: `WARDEN_TOKEN=` and the 64 hex
/// characters of secret after the prefix, the id and one `_`.
pub(crate) const SECRET_LINE: usize = "WARDEN_TOKEN=".len() + TOKEN_PREFIX.len() + ID_LEN + 1 + 64;
/// The modal holds that line on one row inside its border and padding,
/// with a blank column and then the scrollbar of a body that scrolls, so
/// the bar never touches the line.
pub(crate) const MODAL_W: u16 = SECRET_LINE as u16 + 6;

/// The title after a new agent.
pub(crate) const CREATED: &str = "Agent created";
/// The title after Regenerate token.
pub(crate) const NEW_TOKEN: &str = "New token";
const DESC: &str = "Shown only now: take the block to the client machine";
const NOT_SHOWN_AGAIN: &str =
    "This token is not shown again. Your terminal or a multiplexer log may keep a copy.";
/// Under the block when a line of it is wider than the modal.
pub(crate) const WRAPPED: &str = "Use Copy (c): a wrapped line breaks a mouse selection";
pub(crate) const COPIED: &str = "Copied to the clipboard if your terminal allows it (OSC 52)";
/// The first Done without a copy asks again before the token is dropped.
pub(crate) const SURE: &str = "Not copied and not shown again. Enter to close, Esc to go back";
/// The first Done after a copy asks too: OSC 52 says nothing back, so a
/// terminal without it copied nothing.
pub(crate) const COPIED_SURE: &str = "Paste it once to check, or hold Shift to select: a terminal \
                                      without OSC 52 copied nothing. Enter to close, Esc to go back.";
/// The same while the block wraps, where a mouse selection breaks it.
pub(crate) const COPIED_SURE_WRAPPED: &str = "Paste it once to check: a terminal without OSC 52 \
                                              copied nothing. Enter to close, Esc to go back.";
/// Mouse capture is on: a mouse selection needs Shift.
pub(crate) const SELECT: &str = "Hold Shift to select text with the mouse.";
pub(crate) const CLIPBOARD: &str = "A clipboard history keeps a copy: clear it after pasting.";
/// Under the block: how to save it, in the words `warden agent enable`
/// prints.
pub(crate) use setup::SAVE_STEPS;
/// After a new token: the plugin keeps the old one until it is entered.
pub(crate) const NEW_TOKEN_PLUGIN: &str = "With the plugin: enter the new token as Warden token in a Claude Code session with /plugin, then reconnect with /mcp.";
/// Over the save steps of a new token.
pub(crate) const ENV_HEAD: &str = "With the .env file:";

/// The line that adds Warden to Claude Code, as `warden agent enable`
/// prints it.
pub(crate) fn install_line() -> String {
    format!("  {}", setup::install_line())
}
pub(crate) const QUIT_WARNING: &str = "Token not saved. Press Ctrl+C again to quit.";

/// What the modal says of the agent, from the entry the write made. No
/// secret is in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Facts {
    pub(crate) name: String,
    /// The level's label.
    pub(crate) level: &'static str,
    pub(crate) logs: bool,
    pub(crate) expires: String,
}

impl Facts {
    pub(crate) fn of(credential: &Credential) -> Self {
        Self {
            name: credential.name.clone(),
            level: super::levels::of_level(credential.level).label,
            logs: credential.logs,
            expires: credential.expires.map_or_else(|| "never".to_owned(), day),
        }
    }
}

/// The token's modal. No Clone, and a Debug that says nothing, so no `{:?}`
/// can print the block.
pub(crate) struct SecretDialog {
    title: &'static str,
    facts: Facts,
    /// The `.env` block, the token in it.
    block: Zeroizing<String>,
    /// Warnings of the write, under the block.
    notes: Vec<String>,
    scroll: usize,
    /// Copy wrote the block to the clipboard: Done closes at once.
    copied: bool,
    /// Why the last Copy did not reach the terminal.
    copy_error: Option<String>,
    /// The first Done without a copy was pressed: the next one closes.
    sure: bool,
    /// A Ctrl+C was pressed and a second one quits.
    quit_armed: bool,
    /// Rows the body has beyond the modal, set while drawing.
    max_scroll: Cell<usize>,
}

impl std::fmt::Debug for SecretDialog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretDialog(..)")
    }
}

impl SecretDialog {
    pub(crate) fn new(
        title: &'static str,
        facts: Facts,
        block: Zeroizing<String>,
        notes: Vec<String>,
    ) -> Self {
        Self {
            title,
            facts,
            block,
            notes,
            scroll: 0,
            copied: false,
            copy_error: None,
            sure: false,
            quit_armed: false,
            max_scroll: Cell::new(0),
        }
    }

    /// A modal with `block` for a test agent.
    #[cfg(test)]
    pub(crate) fn for_test(block: &str) -> Self {
        let facts = Facts {
            name: "helper".into(),
            level: super::levels::LEVELS[0].label,
            logs: false,
            expires: "never".into(),
        };
        Self::new(CREATED, facts, Zeroizing::new(block.to_owned()), Vec::new())
    }

    #[cfg(test)]
    pub(crate) fn block_for_test(&self) -> &str {
        &self.block
    }

    #[cfg(test)]
    pub(crate) fn facts_for_test(&self) -> &Facts {
        &self.facts
    }

    /// The line over the buttons: what the last key did, else the wrap note.
    fn message(&self, wrapped: bool) -> Option<(String, Style)> {
        let warning = Style::default().fg(T.warning);
        if self.quit_armed {
            return Some((QUIT_WARNING.into(), warning));
        }
        if self.sure {
            let text = match (self.copied, wrapped) {
                (false, _) => SURE,
                (true, false) => COPIED_SURE,
                (true, true) => COPIED_SURE_WRAPPED,
            };
            return Some((text.into(), warning));
        }
        if let Some(error) = &self.copy_error {
            return Some((format!("Copy failed: {error}"), warning));
        }
        if self.copied {
            return Some((COPIED.into(), Style::default().fg(T.success)));
        }
        wrapped.then(|| (WRAPPED.into(), warning))
    }
}

/// The footer while the modal is open.
pub(crate) fn hint(app: &App) -> Option<&'static str> {
    let dialog = app.agent_secret.as_ref()?;
    Some(if dialog.sure {
        "Enter close \u{b7} Esc go back"
    } else {
        "\u{2191}\u{2193} scroll \u{b7} c copy \u{b7} Enter done \u{b7} Ctrl+C quit"
    })
}

/// `text` as the OSC 52 sequence that sets the clipboard: ESC ] 52 ; c ;
/// base64 BEL. The copies made here are zeroed when dropped; stdout's
/// buffer and the terminal keep the bytes they were sent.
pub(crate) fn osc52(text: &str) -> Zeroizing<Vec<u8>> {
    use base64::Engine;
    let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(text));
    // Sized once, so no reallocation leaves a copy behind.
    let mut out = Zeroizing::new(Vec::with_capacity(encoded.len() + 8));
    out.extend_from_slice(b"\x1b]52;c;");
    out.extend_from_slice(encoded.as_bytes());
    out.push(0x07);
    out
}

/// Write `bytes` to the terminal, between two frames. Stdout's buffer keeps
/// them until later output overwrites it.
#[cfg(not(test))]
fn send(bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    out.write_all(bytes)?;
    out.flush()
}

#[cfg(test)]
thread_local! {
    /// What tests "wrote to the terminal", one entry per write.
    pub(crate) static SENT: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn send(bytes: &[u8]) -> std::io::Result<()> {
    SENT.with(|sent| sent.borrow_mut().push(bytes.to_vec()));
    Ok(())
}

/// The modal owns every key until it closes. True when the app quits.
pub(crate) fn handle_key(app: &mut App, key: KeyEvent) -> bool {
    let Some(dialog) = app.agent_secret.as_mut() else {
        return false;
    };
    let ctrl_c = key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
    if ctrl_c {
        if !dialog.quit_armed {
            dialog.quit_armed = true;
            return false;
        }
        // The operator chose to lose the token: Regenerate token, or
        // `warden credential replace`, gives the agent a new one.
        app.agent_secret = None;
        return crate::tui::query_rule_batch::request_quit(app);
    }
    dialog.quit_armed = false;
    let max = dialog.max_scroll.get();
    match key.code {
        KeyCode::Up => dialog.scroll = dialog.scroll.saturating_sub(1),
        KeyCode::Down => dialog.scroll = (dialog.scroll + 1).min(max),
        KeyCode::PageUp => dialog.scroll = dialog.scroll.saturating_sub(8),
        KeyCode::PageDown => dialog.scroll = (dialog.scroll + 8).min(max),
        KeyCode::Home => dialog.scroll = 0,
        KeyCode::End => dialog.scroll = max,
        KeyCode::Char('c') if !key.modifiers.contains(KeyModifiers::ALT) => {
            dialog.sure = false;
            match send(&osc52(&dialog.block)) {
                Ok(()) => {
                    dialog.copied = true;
                    dialog.copy_error = None;
                }
                Err(error) => dialog.copy_error = Some(error.to_string()),
            }
        }
        // Done always asks once: a copy may have reached no clipboard. `y`
        // is the confirm's Done button.
        KeyCode::Enter | KeyCode::Char('y') if dialog.sure => app.agent_secret = None,
        KeyCode::Enter => dialog.sure = true,
        KeyCode::Esc => dialog.sure = false,
        _ => {}
    }
    false
}

/// One label and value row of the modal.
fn fact(label: &str, value: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{label:<13}"), Style::default().fg(T.text_muted)),
        Span::styled(
            terminal_safe(value).into_owned(),
            Style::default().fg(T.text_primary),
        ),
    ])
}

/// `line` cut into rows of `cells` characters: a token has no space to
/// wrap at, and every character must stay.
fn rows_of(line: &str, cells: usize) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        return vec![String::new()];
    }
    chars
        .chunks(cells.max(1))
        .map(|chunk| chunk.iter().collect())
        .collect()
}

/// Draw the modal over `area`, the frame above its footer: the agent, the
/// block, the notes, then the message and the buttons, which stay on screen
/// at any height. A line of the block that fits is one row and selects as
/// one line.
pub(crate) fn render(f: &mut Frame, area: Rect, app: &App) {
    let Some(dialog) = app.agent_secret.as_ref() else {
        return;
    };
    let actions = [
        Action::new(" Copy (c) ", false, ActionKind::Neutral, "").on_key(KeyCode::Char('c')),
        // While Done asks, its button is a key of its own, so the second
        // press of a double click on Done is refused and does not close.
        Action::new(" Done (Enter) ", true, ActionKind::Primary, "").on_key(if dialog.sure {
            KeyCode::Char('y')
        } else {
            KeyCode::Enter
        }),
    ];
    let text = Style::default().fg(T.text_primary);
    let muted = Style::default().fg(T.text_secondary);
    let rendered = modal_form::render_modal(f, area, MODAL_W, |width| {
        let cells = usize::from(width);
        let facts = &dialog.facts;
        let mut fields = vec![
            fact("Name", &facts.name),
            fact("Level", facts.level),
            fact("Query log", if facts.logs { "yes" } else { "no" }),
            fact("Expires", &facts.expires),
            Line::default(),
        ];
        let lines: Vec<&str> = dialog.block.trim_end().lines().collect();
        let wrapped = lines.iter().any(|line| line.chars().count() > cells);
        for line in lines {
            for row in rows_of(&terminal_safe(line), cells) {
                fields.push(Line::styled(row, text.add_modifier(Modifier::BOLD)));
            }
        }
        fields.push(Line::default());
        let prose = |fields: &mut Vec<Line<'static>>, line: &str, style: Style| {
            fields.extend(
                wrap(line, cells)
                    .into_iter()
                    .map(|row| Line::styled(row, style)),
            );
        };
        // Right under the block, above the fold at 24 rows. A wrapped block
        // breaks a mouse selection: the wrap note says to use Copy instead.
        if !wrapped {
            prose(&mut fields, SELECT, muted);
        }
        prose(&mut fields, CLIPBOARD, muted);
        // The notes and the warning stay on the first screen at 80x32.
        fields.push(Line::default());
        for note in &dialog.notes {
            let warning = Style::default().fg(T.warning);
            fields.extend(
                wrap(&terminal_safe(note), cells)
                    .into_iter()
                    .map(|row| Line::styled(row, warning)),
            );
        }
        prose(&mut fields, NOT_SHOWN_AGAIN, muted);
        let paragraph = |fields: &mut Vec<Line<'static>>, lines: &[&str]| {
            fields.push(Line::default());
            for line in lines {
                prose(fields, line, text);
            }
        };
        // A new agent's client still needs Warden added, in the words
        // `warden agent enable` prints; a new token only replaces the old one.
        if dialog.title == CREATED {
            let mut head = vec![CLIENT_HEAD];
            if dialog.block.contains("WARDEN_URL=http://") {
                head.extend(LOOPBACK_ONLY);
            }
            paragraph(&mut fields, &head);
            paragraph(&mut fields, &PLUGIN_STEPS);
            paragraph(&mut fields, &PLUGIN_VALUES);
            let install = install_line();
            let npx: Vec<&str> = [NPX_HEAD]
                .into_iter()
                .chain(SAVE_STEPS)
                .chain([NPX_THEN, install.as_str()])
                .collect();
            paragraph(&mut fields, &npx);
            paragraph(&mut fields, &CHECK);
        } else {
            paragraph(&mut fields, &[NEW_TOKEN_PLUGIN]);
            paragraph(
                &mut fields,
                &[ENV_HEAD].into_iter().chain(SAVE_STEPS).collect::<Vec<_>>(),
            );
        }
        fields.push(Line::default());
        prose(&mut fields, DATA_LEAVES, muted);
        // The message wraps: the keys at its end must stay readable.
        let mut tail: Vec<Line<'static>> =
            dialog
                .message(wrapped)
                .map_or_else(Vec::new, |(text, style)| {
                    wrap(&text, cells)
                        .into_iter()
                        .map(|row| Line::styled(row, style))
                        .collect()
                });
        if tail.is_empty() {
            tail.push(Line::default());
        }
        tail.push(modal_form::action_row(&actions, width));
        let head = vec![
            modal_form::title_band(dialog.title, width),
            modal_form::desc_band(DESC, width),
        ];
        let avail = usize::from(area.height.saturating_sub(2));
        let (_, view, _) = modal_form::scroll_layout(avail, head.len(), fields.len(), tail.len());
        let max = fields.len().saturating_sub(view);
        let offset = dialog.scroll.min(max);
        (
            ScrollBody {
                head,
                fields,
                tail,
                focus_row: view.checked_sub(1).map(|last| offset + last),
                scrollable: true,
                action_hits: modal_form::action_hits(&actions, width),
                field_hits: Vec::new(),
            },
            max,
        )
    });
    dialog.max_scroll.set(rendered.cursor);
}

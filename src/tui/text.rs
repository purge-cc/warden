use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

pub(crate) fn width(value: &str) -> usize {
    UnicodeWidthStr::width(value)
}

pub(crate) fn fit(value: &str, cells: usize) -> String {
    truncate(value, cells, false)
}

pub(crate) fn fit_tail(value: &str, cells: usize) -> String {
    truncate(value, cells, true)
}

pub(crate) fn pad(value: &str, cells: usize) -> String {
    let value = fit(value, cells);
    let padding = cells.saturating_sub(width(&value));
    format!("{value}{}", " ".repeat(padding))
}

/// Wrap without splitting graphemes; prefer the last whitespace in each row.
pub(crate) fn wrap(value: &str, cells: usize) -> Vec<String> {
    if cells == 0 {
        return Vec::new();
    }
    let mut rows = Vec::new();
    for line in value.split('\n') {
        if line.is_empty() {
            rows.push(String::new());
            continue;
        }
        let mut remaining = line;
        while !remaining.is_empty() {
            let mut used = 0;
            let mut end = 0;
            let mut space = None;
            for (offset, grapheme) in remaining.grapheme_indices(true) {
                let next = width(grapheme);
                if used + next > cells {
                    break;
                }
                used += next;
                end = offset + grapheme.len();
                if grapheme.chars().all(char::is_whitespace) {
                    space = Some(end);
                }
            }
            if end == remaining.len() {
                rows.push(remaining.to_owned());
                break;
            }
            if end == 0 {
                let grapheme = remaining.graphemes(true).next().unwrap();
                rows.push(fit(grapheme, cells));
                remaining = &remaining[grapheme.len()..];
            } else {
                let cut = space.unwrap_or(end);
                rows.push(remaining[..cut].trim_end().to_owned());
                remaining = &remaining[cut..];
            }
        }
    }
    rows
}

fn truncate(value: &str, cells: usize, tail: bool) -> String {
    // Ratatui drops some control characters before the final buffer scrub.
    // Count their visible replacements when deciding what fits on one line.
    let value = terminal_safe(value);
    if width(&value) <= cells {
        return value.into_owned();
    }
    if cells == 0 {
        return String::new();
    }
    let mut used = 1;
    if tail {
        let mut start = value.len();
        for (offset, grapheme) in value.grapheme_indices(true).rev() {
            let next = width(grapheme);
            if used + next > cells {
                break;
            }
            used += next;
            start = offset;
        }
        format!("…{}", &value[start..])
    } else {
        let mut end = 0;
        for (offset, grapheme) in value.grapheme_indices(true) {
            let next = width(grapheme);
            if used + next > cells {
                break;
            }
            used += next;
            end = offset + grapheme.len();
        }
        format!("{}…", &value[..end])
    }
}

/// Characters that would act on the terminal instead of being shown: C0/C1
/// controls (ESC starts colour, cursor and title sequences) and the
/// bidirectional marks and overrides that reorder the rest of a row.
pub(crate) fn is_terminal_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Replace every cell that holds a terminal-unsafe character with U+FFFD.
/// Runs once on the finished frame, so text that reached a widget without
/// going through this module still cannot reach the terminal.
pub(crate) fn scrub_buffer(buf: &mut ratatui::buffer::Buffer) {
    for cell in &mut buf.content {
        if cell.symbol().chars().any(is_terminal_unsafe) {
            cell.set_symbol("\u{FFFD}");
        }
    }
}

/// `value` with every terminal-unsafe character replaced by U+FFFD.
pub(crate) fn terminal_safe(value: &str) -> std::borrow::Cow<'_, str> {
    if value.chars().any(is_terminal_unsafe) {
        value
            .chars()
            .map(|c| if is_terminal_unsafe(c) { '\u{FFFD}' } else { c })
            .collect::<String>()
            .into()
    } else {
        value.into()
    }
}

/// `value` with each line cleaned by [`terminal_safe`]; the line breaks stay.
pub(crate) fn terminal_safe_lines(value: &str) -> String {
    let lines: Vec<_> = value.lines().map(terminal_safe).collect();
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graphemes_survive_clipping_and_padding() {
        assert_eq!(fit("e\u{301}cole", 3), "e\u{301}c…");
        assert_eq!(fit("端末-device", 4), "端…");
        assert_eq!(fit_tail("device-端末", 4), "…末");
        assert_eq!(width(&pad("端末", 7)), 7);
        for sample in ["e\u{301}cole", "端末", "👩‍💻 laptop", "192.0.2.100"] {
            for cells in 0..20 {
                assert!(width(&fit(sample, cells)) <= cells);
                assert!(width(&fit_tail(sample, cells)) <= cells);
            }
        }
    }

    #[test]
    fn clipped_graphemes_keep_their_screen_columns_after_resize() {
        use ratatui::{backend::TestBackend, widgets::Paragraph, Terminal};

        let mut term = Terminal::new(TestBackend::new(8, 1)).unwrap();
        for columns in [8, 6, 4, 8] {
            term.backend_mut().resize(columns, 1);
            term.draw(|frame| {
                let area = frame.area();
                let label = fit("e\u{301}端👩‍💻xyz", usize::from(area.width));
                frame.render_widget(Paragraph::new(label), area);
            })
            .unwrap();
            let row = term.backend().buffer();
            assert_eq!(row[(0, 0)].symbol(), "e\u{301}");
            assert_eq!(row[(1, 0)].symbol(), "端");
            if columns >= 6 {
                assert_eq!(row[(3, 0)].symbol(), "👩‍💻");
            }
            let last = if columns == 8 { "z" } else { "…" };
            assert_eq!(row[(columns - 1, 0)].symbol(), last);
        }
    }

    #[test]
    fn wrapped_rows_stay_within_cell_budget() {
        for cells in 1..20 {
            for row in wrap("端末 e\u{301}cole 👩‍💻 laptop\nsecond line", cells) {
                assert!(width(&row) <= cells, "{cells}: {row}");
            }
        }
        assert_eq!(wrap("hello world", 6), vec!["hello", "world"]);
    }

    #[test]
    fn terminal_unsafe_characters_become_replacement_characters() {
        let mut buf = ratatui::buffer::Buffer::empty(ratatui::layout::Rect::new(0, 0, 5, 1));
        for (x, symbol) in ["\x1b", "\u{202E}", "\u{2067}", "a", "c\u{200F}"]
            .into_iter()
            .enumerate()
        {
            buf[(x as u16, 0)].set_symbol(symbol);
        }
        scrub_buffer(&mut buf);
        let symbols: Vec<&str> = (0..5).map(|x| buf[(x, 0)].symbol()).collect();
        assert_eq!(
            symbols,
            ["\u{FFFD}", "\u{FFFD}", "\u{FFFD}", "a", "\u{FFFD}"]
        );

        assert_eq!(terminal_safe("a\x1bb\u{2067}"), "a\u{FFFD}b\u{FFFD}");
        assert_eq!(
            terminal_safe_lines("a\x1b\nb\u{202E}"),
            "a\u{FFFD}\nb\u{FFFD}"
        );
        assert!(matches!(
            terminal_safe("ok"),
            std::borrow::Cow::Borrowed("ok")
        ));
    }
}

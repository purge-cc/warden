use unicode_segmentation::UnicodeSegmentation;

use crate::tui::text::width;

/// The indent the renderer draws before every row of a wrapped plan line
/// after its first, when the line is not an item.
pub(super) const INDENT: &str = "  ";

/// `line` cut into rows of at most `cells` columns, with nothing trimmed:
/// the rows joined are `line`. An approval shows every character the daemon
/// sent, so no row drops a space as `text::wrap` does. A row ends after its
/// last space when a non-space comes before that space in the row, so a
/// word moves whole to the next row; otherwise it is cut at a grapheme and
/// no row is only spaces. A grapheme wider than `cells` takes a row of its
/// own.
pub(super) fn hard_wrap(line: &str, cells: usize) -> Vec<String> {
    let mut rows = Vec::new();
    let mut row = String::new();
    let mut used = 0;
    // The byte offset just after the last space in `row` that follows a
    // non-space, and whether `row` holds a non-space yet.
    let mut after_space = None;
    let mut word = false;
    for grapheme in line.graphemes(true) {
        let next = width(grapheme);
        while used + next > cells && !row.is_empty() {
            let rest = row.split_off(after_space.take().unwrap_or(row.len()));
            rows.push(std::mem::replace(&mut row, rest));
            // What follows the last such space holds no space at all.
            used = width(&row);
            word = !row.is_empty();
        }
        row.push_str(grapheme);
        used += next;
        if grapheme == " " {
            if word {
                after_space = Some(row.len());
            }
        } else {
            word = true;
        }
    }
    rows.push(row);
    rows
}

/// `line` cut as [`hard_wrap`] cuts it, with every row after the first
/// narrower by the cells the renderer hangs those rows in, returned first:
/// under the text of a reason (`  • `) or an operation (`  N. `), else
/// [`INDENT`]. So agent text never starts a row in the column where the
/// view's labels or its items start.
pub(super) fn hanging(line: &str, cells: usize) -> (usize, Vec<String>) {
    let item = line.strip_prefix(INDENT).unwrap_or_default();
    let digits = item.bytes().take_while(u8::is_ascii_digit).count();
    let marker = if item.starts_with("\u{2022} ") {
        width("\u{2022} ")
    } else if digits > 0 && item[digits..].starts_with(". ") {
        digits + ". ".len()
    } else {
        0
    };
    // Every row keeps at least one cell of text.
    let hang = (INDENT.len() + marker).min(cells.saturating_sub(1));
    let mut rows = hard_wrap(line, cells);
    rows.truncate(1);
    let rest = &line[rows[0].len()..];
    if !rest.is_empty() {
        rows.extend(hard_wrap(rest, cells - hang));
    }
    (hang, rows)
}

//! The size budget of a tool result and the cleaning of the strings in it.
//!
//! A tool result can carry names and domains that clients and lists chose,
//! and it lands in the agent's context, so every string is cleaned and cut,
//! and rows past the budget are dropped from the end with a count.

use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{Map, Value};

use crate::mcp::catalog::ToolError;
use crate::tui::text::is_terminal_unsafe;

/// The whole serialized tool result: every content block plus
/// `structuredContent`.
pub const MAX_RESULT_BYTES: usize = 20_000;

/// Room for what comes on top of the two fitted copies: the other
/// `CallToolResult` fields (under 200 bytes), the summary block (at most
/// 300) and a margin of 250 bytes per copy, counted escaped. A key set
/// after the fit lands in both copies and the fit does not count it, so a
/// tool puts each such key in the head at its widest value before the fit
/// and does not spend this margin on it.
const WRAPPER_BYTES: usize = 1_000;

/// rmcp sends the value twice, as `structuredContent` and as its JSON text
/// in a content block, so each copy gets half of what the wrapper leaves.
pub const MAX_COPY_BYTES: usize = (MAX_RESULT_BYTES - WRAPPER_BYTES) / 2;

/// Longest string a tool returns, in characters.
pub const MAX_STRING_CHARS: usize = 256;

/// Longest numbers-only summary block a tool adds.
pub const MAX_SUMMARY_BYTES: usize = 300;

/// The fixed hint a cut page gives when it cannot give a cursor.
pub const NARROWER_FILTER_HINT: &str = "more rows matched than one reply holds: narrow the \
     filter to one client or one domain, or ask for a shorter window";

/// The fixed hint a cut `get_stats` gives: its rankings have no cursor.
pub const RANKINGS_CUT_HINT: &str =
    "rankings are cut to fit one reply; omitted counts the rows left out of each";

/// The fixed hint a daemon page gives when it is still cut after its last
/// read: the rows grew between the reads, so it has no cursor.
pub const ROWS_CHANGED_HINT: &str =
    "the rows changed while this page was read; call again with the same cursor";

/// `value` with every terminal-unsafe or invisible character replaced, cut
/// to `MAX_STRING_CHARS`. Cut first, so a 10 kB label is not scanned whole;
/// the replacement swaps characters one for one, so the cut holds.
pub fn clean(value: &str) -> String {
    value
        .chars()
        .take(MAX_STRING_CHARS)
        .map(|c| if hidden(c) { '\u{FFFD}' } else { c })
        .collect()
}

/// The one set of characters an agent never gets raw: the controls and bidi
/// marks `is_terminal_unsafe` lists, and `invisible`. `clean` replaces them
/// and `mcp::errors` escapes them.
pub(crate) fn hidden(c: char) -> bool {
    is_terminal_unsafe(c) || invisible(c)
}

/// Characters a model reads but a person does not see, beyond the controls
/// and bidi marks `terminal_safe` handles: hidden instructions would ride on
/// them. The Cf ranges are every general-category Cf character of Unicode
/// 15.1.0, generated with Python 3.13 `unicodedata`.
pub(super) fn invisible(c: char) -> bool {
    matches!(
        c,
        // General category Cf.
        '\u{AD}'
            | '\u{600}'..='\u{605}'
            | '\u{61C}'
            | '\u{6DD}'
            | '\u{70F}'
            | '\u{890}'..='\u{891}'
            | '\u{8E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            // The whole tag block, assigned or not.
            | '\u{E0000}'..='\u{E007F}'
            // Line and paragraph separators.
            | '\u{2028}'..='\u{2029}'
            // Variation selectors and the other invisible combining marks.
            | '\u{34F}'
            | '\u{180B}'..='\u{180D}'
            | '\u{180F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{E0100}'..='\u{E01EF}'
            // Hangul fillers.
            | '\u{115F}'..='\u{1160}'
            | '\u{3164}'
            | '\u{FFA0}'
            // Khmer inherent vowels and the braille blank: they show as
            // nothing or as a space, so they can pad or split a name.
            | '\u{17B4}'..='\u{17B5}'
            | '\u{2800}'
            // Private use.
            | '\u{E000}'..='\u{F8FF}'
            | '\u{F0000}'..='\u{FFFFD}'
            | '\u{100000}'..='\u{10FFFD}'
            // Noncharacters.
            | '\u{FDD0}'..='\u{FDEF}'
            | '\u{FFFE}'..='\u{FFFF}'
            | '\u{1FFFE}'..='\u{1FFFF}'
            | '\u{2FFFE}'..='\u{2FFFF}'
            | '\u{3FFFE}'..='\u{3FFFF}'
            | '\u{4FFFE}'..='\u{4FFFF}'
            | '\u{5FFFE}'..='\u{5FFFF}'
            | '\u{6FFFE}'..='\u{6FFFF}'
            | '\u{7FFFE}'..='\u{7FFFF}'
            | '\u{8FFFE}'..='\u{8FFFF}'
            | '\u{9FFFE}'..='\u{9FFFF}'
            | '\u{AFFFE}'..='\u{AFFFF}'
            | '\u{BFFFE}'..='\u{BFFFF}'
            | '\u{CFFFE}'..='\u{CFFFF}'
            | '\u{DFFFE}'..='\u{DFFFF}'
            | '\u{EFFFE}'..='\u{EFFFF}'
            | '\u{FFFFE}'..='\u{FFFFF}'
            | '\u{10FFFE}'..='\u{10FFFF}'
    )
}

/// The tool result: `value` as structured content with its text copy, then
/// the summary. Measured once, whole: over `MAX_RESULT_BYTES` it becomes a
/// fixed tool error, never a cut result.
pub fn finish(value: Value, summary: String) -> Result<CallToolResult, ToolError> {
    debug_assert!(summary.len() <= MAX_SUMMARY_BYTES, "summary over its room");
    let mut result = CallToolResult::structured(value);
    result.content.push(ContentBlock::text(summary));
    match serde_json::to_vec(&result) {
        Ok(json) if json.len() <= MAX_RESULT_BYTES => Ok(result),
        _ => Err(ToolError::Daemon {
            code: "result_too_large",
            text: "this result is larger than one reply may be; ask for less",
        }),
    }
}

/// A tool value cut to `MAX_COPY_BYTES`.
#[derive(Debug, Clone, PartialEq)]
pub struct Fitted {
    /// The head, with the kept rows under the key and `truncated` and
    /// `omitted` set.
    pub value: Value,
    pub truncated: bool,
    /// Rows dropped from the end.
    pub omitted: usize,
}

/// `head` plus as many leading `rows` under `key` as fit `MAX_COPY_BYTES`,
/// and the keys `truncated` and `omitted`; these three keys replace any of
/// the same name in `head`. Each row is serialized once. The size is taken
/// on the text copy, the larger one: written as a JSON string, every quote
/// and backslash in the value takes a second byte. A head too large alone
/// still comes back whole, with every row omitted; tools keep heads to
/// counts and cleaned strings. `key` is never `truncated` or `omitted`.
pub fn fit_rows(mut head: Map<String, Value>, key: &str, mut rows: Vec<Value>) -> Fitted {
    debug_assert!(
        key != "truncated" && key != "omitted",
        "the rows key would be overwritten"
    );
    let total = rows.len();
    // The widest values these keys take, so the final value is no larger.
    head.insert("truncated".to_owned(), Value::Bool(false));
    head.insert("omitted".to_owned(), Value::from(total));
    head.insert(key.to_owned(), Value::Array(Vec::new()));
    let mut used = head_len(&head);
    let kept = keep_leading(&mut used, &rows);
    rows.truncate(kept);
    let omitted = total - kept;
    head.insert("truncated".to_owned(), Value::Bool(omitted > 0));
    head.insert("omitted".to_owned(), Value::from(omitted));
    head.insert(key.to_owned(), Value::Array(rows));
    Fitted {
        value: Value::Object(head),
        truncated: omitted > 0,
        omitted,
    }
}

/// [`fit_rows`] for several row lists in one value: each list in turn keeps
/// its leading rows that still fit after the lists before it, so the first
/// lists are the last to lose rows. `omitted` maps each key to its count.
/// No key is `truncated` or `omitted`.
pub fn fit_lists(mut head: Map<String, Value>, lists: Vec<(&str, Vec<Value>)>) -> Fitted {
    // The widest values these keys take, so the final value is no larger.
    let totals = lists
        .iter()
        .map(|(key, rows)| ((*key).to_owned(), Value::from(rows.len())))
        .collect();
    head.insert("truncated".to_owned(), Value::Bool(false));
    head.insert("omitted".to_owned(), Value::Object(totals));
    for (key, _) in &lists {
        debug_assert!(
            *key != "truncated" && *key != "omitted",
            "a rows key would be overwritten"
        );
        head.insert((*key).to_owned(), Value::Array(Vec::new()));
    }
    let mut used = head_len(&head);
    let mut omitted = Map::new();
    let mut omitted_total = 0;
    for (key, mut rows) in lists {
        let kept = keep_leading(&mut used, &rows);
        omitted_total += rows.len() - kept;
        omitted.insert(key.to_owned(), Value::from(rows.len() - kept));
        rows.truncate(kept);
        head.insert(key.to_owned(), Value::Array(rows));
    }
    head.insert("truncated".to_owned(), Value::Bool(omitted_total > 0));
    head.insert("omitted".to_owned(), Value::Object(omitted));
    Fitted {
        value: Value::Object(head),
        truncated: omitted_total > 0,
        omitted: omitted_total,
    }
}

/// The text copy of `head`, with the two quotes around it.
fn head_len(head: &Map<String, Value>) -> usize {
    serde_json::to_vec(head).map_or(usize::MAX, |json| text_len(&json) + 2)
}

/// How many leading `rows` fit on top of `used`, which grows by them. Each
/// row is serialized once.
fn keep_leading(used: &mut usize, rows: &[Value]) -> usize {
    let mut kept = 0;
    for row in rows {
        let comma = usize::from(kept > 0);
        let next = serde_json::to_vec(row)
            .ok()
            .and_then(|json| used.checked_add(text_len(&json) + comma));
        match next {
            Some(next) if next <= MAX_COPY_BYTES => {
                *used = next;
                kept += 1;
            }
            _ => break,
        }
    }
    kept
}

/// Length of serialized JSON once it is written again inside a JSON string:
/// only `"` and `\` gain an escape, as compact serde_json output holds no
/// control bytes.
fn text_len(json: &[u8]) -> usize {
    json.len() + json.iter().filter(|b| matches!(b, b'"' | b'\\')).count()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The serialized size of the two copies rmcp sends: `structuredContent`
    /// and the text block.
    fn copy_sizes(value: &Value) -> (usize, usize) {
        let structured = serde_json::to_vec(value).unwrap().len();
        let text = serde_json::to_vec(&Value::String(value.to_string()))
            .unwrap()
            .len();
        (structured, text)
    }

    fn log_row(i: usize) -> Value {
        json!({
            "time": 1_730_000_000 + i,
            "client_ip": format!("192.0.2.{}", i % 250),
            "domain": format!("host-{i}.example.com"),
            "type": "AAAA",
            "result": "blocked",
        })
    }

    fn head() -> Map<String, Value> {
        let mut head = Map::new();
        head.insert("window_seconds".to_owned(), json!(900));
        head
    }

    #[test]
    fn a_large_seed_keeps_the_leading_rows_that_fit_each_copy() {
        let seed: Vec<Value> = (0..5_000).map(log_row).collect();
        let fitted = fit_rows(head(), "rows", seed.clone());

        let (structured, text) = copy_sizes(&fitted.value);
        assert!(structured <= MAX_COPY_BYTES, "{structured}");
        assert!(text <= MAX_COPY_BYTES, "{text}");
        let rows = fitted.value["rows"].as_array().unwrap();
        assert!(!rows.is_empty());
        assert_eq!(rows[..], seed[..rows.len()]);
        assert!(fitted.truncated);
        assert_eq!(fitted.omitted, 5_000 - rows.len());
        assert_eq!(fitted.value["truncated"], json!(true));
        assert_eq!(fitted.value["omitted"], json!(fitted.omitted));
        assert_eq!(fitted.value["window_seconds"], json!(900));

        // One more row would not have fit.
        let mut wider = fitted.value.clone();
        wider["rows"]
            .as_array_mut()
            .unwrap()
            .push(seed[rows.len()].clone());
        wider["omitted"] = json!(fitted.omitted - 1);
        assert!(copy_sizes(&wider).1 > MAX_COPY_BYTES);
    }

    #[test]
    fn no_rows_give_an_empty_list_and_nothing_omitted() {
        let fitted = fit_rows(head(), "rows", Vec::new());
        assert_eq!(
            fitted.value,
            json!({"window_seconds": 900, "rows": [], "truncated": false, "omitted": 0})
        );
        assert!(!fitted.truncated);
        assert_eq!(fitted.omitted, 0);
    }

    #[test]
    fn a_row_too_large_alone_is_omitted_with_every_row_after_it() {
        let big = json!({"label": "x".repeat(MAX_COPY_BYTES)});
        let fitted = fit_rows(head(), "rows", vec![big.clone()]);
        assert_eq!(fitted.value["rows"], json!([]));
        assert!(fitted.truncated);
        assert_eq!(fitted.omitted, 1);

        // Rows drop from the end, so a small row after the large one is not
        // shown either.
        let fitted = fit_rows(head(), "rows", vec![log_row(0), big, log_row(1)]);
        assert_eq!(fitted.value["rows"], json!([log_row(0)]));
        assert_eq!(fitted.omitted, 2);
    }

    #[test]
    fn a_text_copy_of_exactly_the_budget_fits_and_one_byte_more_does_not() {
        let rows = |pad: usize| vec![json!({"p": "x"}), json!({ "p": "x".repeat(pad) })];
        let base = copy_sizes(&fit_rows(head(), "rows", rows(0)).value).1;
        let pad = MAX_COPY_BYTES - base;

        let fitted = fit_rows(head(), "rows", rows(pad));
        assert_eq!(fitted.value["rows"].as_array().unwrap().len(), 2);
        assert_eq!(fitted.omitted, 0);
        assert_eq!(copy_sizes(&fitted.value).1, MAX_COPY_BYTES);

        let fitted = fit_rows(head(), "rows", rows(pad + 1));
        assert_eq!(fitted.value["rows"], json!([{"p": "x"}]));
        assert!(fitted.truncated);
        assert_eq!(fitted.omitted, 1);
    }

    #[test]
    fn a_head_too_large_alone_comes_back_whole_with_every_row_omitted() {
        let mut big = head();
        big.insert("label".to_owned(), json!("x".repeat(10_000)));
        let fitted = fit_rows(big, "rows", (0..3).map(log_row).collect());
        assert_eq!(fitted.value["rows"], json!([]));
        assert_eq!(fitted.value["label"], json!("x".repeat(10_000)));
        assert!(fitted.truncated);
        assert_eq!(fitted.omitted, 3);
    }

    #[test]
    fn quotes_and_backslashes_count_twice_in_the_text_copy() {
        let label = clean(&"\"\\".repeat(1_000));
        let rows: Vec<Value> = (0..200).map(|_| json!({ "label": label })).collect();
        let fitted = fit_rows(head(), "rows", rows);

        let (structured, text) = copy_sizes(&fitted.value);
        assert!(text <= MAX_COPY_BYTES, "{text}");
        assert!(fitted.omitted > 0);
        // A budget taken on the structured copy would let the text copy
        // grow to near twice the budget.
        assert!(structured * 3 / 2 < text, "{structured} {text}");
    }

    #[test]
    fn clean_replaces_controls_escape_and_bidi_marks() {
        assert_eq!(
            clean("a\u{0}b\tc\n\u{1b}[31md\u{7f}e\u{9b}f\u{202E}g\u{2066}h"),
            "a\u{FFFD}b\u{FFFD}c\u{FFFD}\u{FFFD}[31md\u{FFFD}e\u{FFFD}f\u{FFFD}g\u{FFFD}h"
        );
        assert_eq!(clean("kids-tablet ñ 日本"), "kids-tablet ñ 日本");
    }

    #[test]
    fn clean_cuts_a_10_kb_label_to_the_char_limit() {
        let label = format!("\u{1b}]0;title\u{7}\u{202E}{}", "x".repeat(10_240));
        let cleaned = clean(&label);
        assert_eq!(cleaned.chars().count(), MAX_STRING_CHARS);
        assert!(cleaned.starts_with("\u{FFFD}]0;title\u{FFFD}\u{FFFD}x"));
        assert!(!cleaned.contains(['\u{1b}', '\u{7}', '\u{202E}']));
    }

    #[test]
    fn clean_cuts_on_a_char_boundary() {
        let lead = "a".repeat(MAX_STRING_CHARS - 1);
        let at_limit = format!("{lead}é");
        assert_eq!(clean(&at_limit), at_limit);
        assert_eq!(
            clean(&format!("{lead}\u{1F600}\u{1F600}")),
            format!("{lead}\u{1F600}")
        );
        // A replaced character takes three bytes for one, but it is still
        // one character.
        assert_eq!(clean(&format!("{lead}\u{1b}x")), format!("{lead}\u{FFFD}"));
    }

    #[test]
    fn clean_drops_every_variation_selector() {
        let name = format!("tv{}", "\u{FE0F}".repeat(255));
        let cleaned = clean(&name);
        assert!(!cleaned.contains('\u{FE0F}'), "{cleaned:?}");
        assert_eq!(cleaned.chars().count(), MAX_STRING_CHARS);
    }

    #[test]
    fn clean_replaces_each_class_of_invisible_character() {
        for c in [
            '\u{AD}',
            '\u{200B}',
            '\u{200D}',
            '\u{2060}',
            '\u{FEFF}',
            '\u{2028}',
            '\u{2029}',
            '\u{180E}',
            '\u{E0001}',
            '\u{E0041}',
            '\u{E007F}',
            '\u{34F}',
            '\u{180B}',
            '\u{FE00}',
            '\u{E0100}',
            '\u{E01EF}',
            '\u{1D173}',
            '\u{115F}',
            '\u{1160}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{17B4}',
            '\u{17B5}',
            '\u{2800}',
            '\u{FDD0}',
            '\u{FFFE}',
            '\u{10FFFF}',
            '\u{E000}',
            '\u{F8FF}',
            '\u{F0000}',
            '\u{10FFFD}',
        ] {
            assert_eq!(
                clean(&format!("a{c}b")),
                "a\u{FFFD}b",
                "U+{:04X}",
                u32::from(c)
            );
        }
    }

    #[test]
    fn clean_keeps_visible_text() {
        for text in ["laptop-01", "Küche", "客厅电视", "Ж", "\u{1F600}", "a b"] {
            assert_eq!(clean(text), text);
        }
    }

    /// A row list fitted to the last byte still leaves room for the longest
    /// summary, the fixed hint and a cursor in the whole result.
    #[test]
    fn a_full_page_with_the_hint_a_cursor_and_the_longest_summary_fits() {
        let row = json!({"domain": "\"\\".repeat(40)});
        let mut fitted = fit_rows(head(), "rows", vec![row; 2_000]);
        assert!(fitted.truncated);
        let Value::Object(map) = &mut fitted.value else {
            panic!("an object")
        };
        let cursor = "0123456789abcdef0123456789abcdef";
        map.insert("hint".to_owned(), json!(NARROWER_FILTER_HINT));
        map.insert("next_cursor".to_owned(), json!(cursor));
        let addition = json!({"hint": NARROWER_FILTER_HINT, "next_cursor": cursor});
        assert!(
            copy_sizes(&addition).1 <= 250,
            "{:?}",
            copy_sizes(&addition)
        );
        let result = finish(fitted.value, "9".repeat(MAX_SUMMARY_BYTES)).unwrap();
        let size = serde_json::to_vec(&result).unwrap().len();
        assert!(size <= MAX_RESULT_BYTES, "{size}");
    }

    #[test]
    fn a_result_over_the_budget_is_a_fixed_error() {
        let value = json!({"blob": "x".repeat(MAX_RESULT_BYTES / 2)});
        assert_eq!(
            finish(value, String::new()).unwrap_err(),
            ToolError::Daemon {
                code: "result_too_large",
                text: "this result is larger than one reply may be; ask for less",
            }
        );
        let fits = finish(json!({"n": 1}), "1 row".to_owned()).unwrap();
        assert_eq!(fits.content.len(), 2, "text copy, then the summary");
    }

    #[test]
    fn fit_lists_keeps_the_first_lists_whole_and_counts_each_omission() {
        let rows = |n: usize| (0..n).map(log_row).collect::<Vec<_>>();
        let fitted = fit_lists(head(), vec![("first", rows(3)), ("second", rows(5_000))]);
        let value = &fitted.value;
        assert_eq!(value["first"].as_array().unwrap().len(), 3);
        let second = value["second"].as_array().unwrap().len();
        assert!(second > 0 && second < 5_000, "{second}");
        assert_eq!(
            value["omitted"],
            json!({"first": 0, "second": 5_000 - second})
        );
        assert_eq!(value["truncated"], json!(true));
        assert_eq!(fitted.omitted, 5_000 - second);
        let (structured, text) = copy_sizes(value);
        assert!(
            structured <= MAX_COPY_BYTES && text <= MAX_COPY_BYTES,
            "{text}"
        );
    }

    #[test]
    fn fit_lists_moves_on_past_a_row_too_large_for_what_is_left() {
        let large = json!({"blob": "x".repeat(MAX_COPY_BYTES)});
        let fitted = fit_lists(
            head(),
            vec![
                ("first", vec![large, log_row(1)]),
                ("second", vec![log_row(2)]),
            ],
        );
        assert_eq!(fitted.value["first"], json!([]));
        assert_eq!(fitted.value["second"], json!([log_row(2)]));
        assert_eq!(fitted.value["omitted"], json!({"first": 2, "second": 0}));
        assert_eq!(fitted.omitted, 2);
    }
}

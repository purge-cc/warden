//! The one seat that turns a mutated config tree back into TOML text.
//!
//! # What was wrong
//!
//! Four independent writers round-tripped config through
//! `toml::Value` → `toml::to_string_pretty`: `target.rs` (every entity
//! mutation), `token.rs` (token generate / regenerate), and `cluster.rs`
//! twice (cluster token, cluster join). `toml::to_string_pretty` has no
//! representation for a comment and emits keys in its own order, so each
//! of those writes silently deleted every comment in the file it touched
//! and could reorder it.
//!
//! Three of the four rewrite the **master** — `/etc/purge-warden/config.toml`
//! on a real install, and the most comment-dense file an operator owns.
//!
//! The part worth pausing on is that `token.rs` and `cluster.rs` both
//! *documented* the opposite. `token.rs` promised that every other
//! top-level section "is preserved **byte-for-byte** through the
//! round-trip"; `cluster.rs` said "Every other section survives
//! byte-for-byte". Neither was true, and the claim is why nobody
//! checked: a reader looking for this defect would have read those lines
//! and moved on. Both are corrected in the same commit as this module.
//!
//! # What this does instead
//!
//! [`toml_edit`] parses TOML into a document that retains formatting,
//! comments and key order, and lets you mutate it in place. This module
//! reconciles a mutated [`toml::Value`] against the original document
//! text, so the callers keep building a plain `Value` — no rewrite of
//! forty mutation sites — while the bytes that land on disk keep the
//! operator's file intact.
//!
//! Deliberately NOT a change to the write pipeline underneath. The
//! staged-then-validated promotion in `target.rs` takes a `String`; this
//! module only changes how that `String` is produced, so the guarantee
//! that a tree the loader would reject never gets renamed into place is
//! untouched.
//!
//! # The merge rule, and why it is a full three-way reconcile
//!
//! Every caller reads the *whole* file into a `Value`, mutates it, and
//! hands the whole thing back — `read_or_empty` returns the complete
//! parsed file, and the master writers parse the master themselves. So
//! the incoming `Value` is a complete description of the intended final
//! state, not a patch, and the reconcile has to honour deletions:
//!
//! - key in both, equal values → leave it alone, so its bytes stay: a
//!   multi-line array, the comments inside it, an inline table
//! - key in both, different values → recurse if both are tables, merge
//!   the rows if both are arrays of tables, otherwise overwrite the value
//!   and keep the key's own decor (its comment and spacing)
//! - key only in the incoming value → insert it
//! - key only in the document → **remove it**
//!
//! That last rule is load-bearing. `remove_id_keyed` deletes an entity by
//! dropping it from the `Value`; a merge that only added and updated
//! would resurrect every removed row and silently turn `warden device
//! remove` into a no-op.
//!
//! # Comments above a row
//!
//! `toml_edit` stores everything since the last key line in the next
//! header's prefix, so a row's prefix can hold text that is not the row's:
//! a banner, or a comment left under the row above. Only the block touching
//! the header belongs to the row. When rows match by `id`, a removed row
//! hands the text above its last blank line to the next kept row. With no
//! kept row after it, that text goes with the row. A comment touching the
//! first row's header also goes with that row: the writer cannot tell it
//! from a file comment.

use std::collections::{HashMap, HashSet};

use anyhow::Context;
use toml_edit::{ArrayOfTables, DocumentMut, Item, RawString, Table};

/// Serialise `value` as the new content of a file whose current text is
/// `original`, preserving `original`'s comments and key order wherever
/// the two still agree.
///
/// Falls back to a plain pretty-print when `original` is empty or does
/// not parse — a file we cannot read as TOML has no formatting worth
/// preserving, and refusing here would turn a recoverable state into a
/// dead end.
pub fn render_preserving(original: &str, value: &toml::Value) -> anyhow::Result<String> {
    if original.trim().is_empty() {
        return render_plain(value);
    }
    let Ok(mut doc) = original.parse::<DocumentMut>() else {
        return render_plain(value);
    };
    let mut incoming = to_document(value)?;
    normalise_shape(incoming.as_item_mut());
    let old = original.parse::<toml::Value>().ok();
    merge_table(
        doc.as_table_mut(),
        incoming.as_table(),
        old.as_ref(),
        Some(value),
    );
    Ok(doc.to_string())
}

/// Rewrite an incoming document into the *shape* a hand-written config
/// uses: standard `[table]` headers and `[[array of tables]]`, not the
/// inline `{ … }` / `[{ … }]` forms.
///
/// `toml_edit`'s serialiser emits everything inline, because from a
/// `toml::Value` there is no information about which form the author
/// chose. Without this pass the merge below never sees a table-to-table
/// pair: `Item::Value(InlineTable)` is not `Item::Table`, so every
/// section fell into the overwrite arm and the whole `[upstream]` block
/// — comments and all — was replaced by `upstream = { … }` on one line.
/// The result still reparsed to the same value, which is exactly why
/// this needed a test that reads the *text* and not just the semantics.
fn normalise_shape(item: &mut Item) {
    if item.is_inline_table() {
        let taken = std::mem::replace(item, Item::None);
        match taken.into_table() {
            Ok(table) => *item = Item::Table(table),
            // Unreachable while the `is_inline_table` guard above holds.
            // Put it back anyway: the conversion CONSUMES the item, so an
            // early return here would leave `Item::None` behind and delete
            // the section outright. That is the exact failure this module
            // exists to prevent, and it would arrive silently the day the
            // guard and the conversion stop agreeing.
            Err(original) => *item = original,
        }
    }

    // An array whose every element is a table is `[[section]]` in a
    // hand-written file. An array of scalars (`includes`, `cidrs`,
    // `servers`) is a value and must stay one.
    if item
        .as_array()
        .is_some_and(|a| !a.is_empty() && a.iter().all(|v| v.is_inline_table()))
    {
        let taken = std::mem::replace(item, Item::None);
        match taken.into_array_of_tables() {
            Ok(aot) => *item = Item::ArrayOfTables(aot),
            // Same reasoning as the inline-table arm above: restore rather
            // than leave `Item::None`, or a guard that stops matching the
            // conversion deletes every `[[section]]` it touches.
            Err(original) => *item = original,
        }
    }

    match item {
        Item::Table(t) => {
            for (_, v) in t.iter_mut() {
                normalise_shape(v);
            }
        }
        Item::ArrayOfTables(aot) => {
            for t in aot.iter_mut() {
                for (_, v) in t.iter_mut() {
                    normalise_shape(v);
                }
            }
        }
        _ => {}
    }
}

/// Pretty-print with no document to preserve — a brand-new file.
fn render_plain(value: &toml::Value) -> anyhow::Result<String> {
    toml::to_string_pretty(value).context("serialise config value as TOML")
}

/// Convert a [`toml::Value`] into an undecorated [`DocumentMut`].
///
/// Goes through `toml_edit`'s own serialiser rather than a hand-written
/// `Value` → `Item` converter: a hand-written one has to enumerate every
/// TOML type, and the one it forgets (datetimes, in practice) fails at
/// runtime on an operator's config rather than at compile time here.
fn to_document(value: &toml::Value) -> anyhow::Result<DocumentMut> {
    toml_edit::ser::to_document(value).context("convert config value to a TOML document")
}

/// Reconcile `incoming` into `target`, preserving `target`'s decor.
///
/// Recursive on tables so a comment deep inside `[profiles.kids]`
/// survives a change to a sibling key. `old` and `new` are the plain values
/// of `target` and `incoming`: they compare with no decor, layout or
/// inline-or-standard shape, so equal means the same TOML value.
fn merge_table(
    target: &mut Table,
    incoming: &Table,
    old: Option<&toml::Value>,
    new: Option<&toml::Value>,
) {
    // Remove first: keys the caller dropped from the value are keys the
    // operator asked to delete. Collected before mutating, because
    // removing while iterating borrows `target` twice.
    let doomed: Vec<String> = target
        .iter()
        .map(|(k, _)| k.to_string())
        .filter(|k| !incoming.contains_key(k))
        .collect();
    for key in doomed {
        target.remove(&key);
    }

    for (key, new_item) in incoming.iter() {
        let old_value = old.and_then(|value| value.get(key));
        let new_value = new.and_then(|value| value.get(key));
        if old_value.is_some() && old_value == new_value {
            continue;
        }
        match target.get_mut(key) {
            // Both sides are tables: recurse, so only the keys that
            // actually changed lose their formatting.
            Some(Item::Table(existing)) => match new_item {
                Item::Table(new_table) => merge_table(existing, new_table, old_value, new_value),
                other => overwrite(target, key, other),
            },
            // Both sides are arrays of tables: merge row by row, so
            // editing device 7 does not reformat devices 1-6.
            Some(Item::ArrayOfTables(existing)) => match new_item {
                Item::ArrayOfTables(incoming_aot) => {
                    merge_rows(existing, incoming_aot, old_value, new_value)
                }
                other => overwrite(target, key, other),
            },
            // Present, but not a same-shape pair. Overwrite the value
            // and put the old key's decor back, so a trailing
            // `# comment` on that line survives a value change.
            Some(_) => overwrite(target, key, new_item),
            // New key: nothing to preserve.
            None => {
                target.insert(key, new_item.clone());
            }
        }
    }
}

/// Reconcile the rows of an array of tables.
///
/// Rows match by `id` when every row on both sides has a unique string one,
/// so a removed or moved row leaves each other row its own comments. Any
/// other array merges by position, the only correspondence it has.
fn merge_rows(
    existing: &mut ArrayOfTables,
    incoming: &ArrayOfTables,
    old: Option<&toml::Value>,
    new: Option<&toml::Value>,
) {
    if !(ids_are_unique(existing) && ids_are_unique(incoming)) {
        while existing.len() > incoming.len() {
            existing.remove(existing.len() - 1);
        }
        for (i, new_row) in incoming.iter().enumerate() {
            match existing.get_mut(i) {
                Some(row) => merge_table(
                    row,
                    new_row,
                    old.and_then(|value| value.get(i)),
                    new.and_then(|value| value.get(i)),
                ),
                None => existing.push(new_row.clone()),
            }
        }
        return;
    }

    hand_down_text_of_removed_rows(existing, incoming);
    let mut rows: HashMap<String, (usize, Table)> = std::mem::take(existing)
        .into_iter()
        .enumerate()
        .filter_map(|(i, row)| Some((row_id(&row)?.to_string(), (i, row))))
        .collect();
    for (i, new_row) in incoming.iter().enumerate() {
        match row_id(new_row).and_then(|id| rows.remove(id)) {
            Some((from, mut row)) => {
                merge_table(
                    &mut row,
                    new_row,
                    old.and_then(|value| value.get(from)),
                    new.and_then(|value| value.get(i)),
                );
                existing.push(row);
            }
            None => existing.push(new_row.clone()),
        }
    }

    // `toml_edit` prints tables by parsed position and only breaks a tie by
    // array order. A moved row, or a new one ahead of a parsed row, would
    // land in file order and change the array, so such rows share one
    // position with their sub-tables and print in array order.
    let rows_print_in_order = existing
        .iter()
        .map(|row| row.position().unwrap_or(usize::MAX))
        .is_sorted();
    if !rows_print_in_order {
        if let Some(first) = existing.iter().filter_map(Table::position).min() {
            for row in existing.iter_mut() {
                set_position_with_sub_tables(row, first);
            }
        }
    }
}

/// Move the text above each removed row's last blank line to the next kept
/// row, in file order. A blank line keeps it from reading as that row's
/// comment.
fn hand_down_text_of_removed_rows(existing: &mut ArrayOfTables, incoming: &ArrayOfTables) {
    let kept: HashSet<&str> = incoming.iter().filter_map(row_id).collect();
    let mut text = String::new();
    for row in existing.iter_mut() {
        let prefix = row
            .decor()
            .prefix()
            .and_then(RawString::as_str)
            .unwrap_or_default();
        if row_id(row).is_none_or(|id| !kept.contains(id)) {
            text.push_str(above_last_blank_line(prefix));
            continue;
        }
        if !text.trim().is_empty() {
            let gap = if prefix.starts_with(['\n', '\r']) {
                ""
            } else {
                "\n"
            };
            let joined = format!("{text}{gap}{prefix}");
            row.decor_mut().set_prefix(joined);
        }
        text.clear();
    }
}

fn above_last_blank_line(prefix: &str) -> &str {
    let (mut end, mut start) = (0, 0);
    for line in prefix.split_inclusive('\n') {
        if line.ends_with('\n') && line.trim().is_empty() {
            end = start;
        }
        start += line.len();
    }
    &prefix[..end]
}

fn row_id(row: &Table) -> Option<&str> {
    row.get("id").and_then(Item::as_str)
}

fn ids_are_unique(rows: &ArrayOfTables) -> bool {
    let mut seen = HashSet::new();
    rows.iter()
        .all(|row| row_id(row).is_some_and(|id| seen.insert(id)))
}

fn set_position_with_sub_tables(table: &mut Table, position: usize) {
    table.set_position(position);
    for (_, item) in table.iter_mut() {
        match item {
            Item::Table(sub) => set_position_with_sub_tables(sub, position),
            Item::ArrayOfTables(rows) => {
                for row in rows.iter_mut() {
                    set_position_with_sub_tables(row, position);
                }
            }
            _ => {}
        }
    }
}

/// Replace `key` in `target`, carrying the old entry's decor across so no
/// comment attached to that key is lost with the value.
///
/// **There are two decors, and carrying only one is a real defect.**
///
/// ```toml
/// # Locked down until homework is done.      <- the KEY's leaf decor
/// display_name = "Kids"   # trailing note    <- the VALUE's decor
/// ```
///
/// A comment on its own line above a key belongs to the **key**, not to the
/// value it precedes. Restoring only the value's decor keeps `# trailing
/// note` and silently drops the line above it — which is how an edit to one
/// `[profiles.*]` table stripped a sibling's comment.
///
/// A value that becomes a table or rows has no key line left: `toml_edit`
/// prints a key's leaf decor inside the `[...]`, where a line break or a
/// comment does not parse. Both comments move to the header instead, the
/// first row's for an array of tables.
fn overwrite(target: &mut Table, key: &str, new_item: &Item) {
    let old_value_decor = target
        .get(key)
        .and_then(Item::as_value)
        .map(|v| v.decor().clone());
    let old_key_decor = target.key(key).map(|k| k.leaf_decor().clone());

    target.insert(key, new_item.clone());

    let header = match target.get_mut(key) {
        Some(Item::Value(value)) => {
            if let Some(decor) = old_value_decor {
                *value.decor_mut() = decor;
            }
            if let (Some(decor), Some(mut k)) = (old_key_decor, target.key_mut(key)) {
                *k.leaf_decor_mut() = decor;
            }
            return;
        }
        Some(Item::Table(table)) => Some(table),
        Some(Item::ArrayOfTables(rows)) => rows.get_mut(0),
        _ => None,
    };
    if let (Some(header), Some(key_decor), Some(value_decor)) =
        (header, old_key_decor, old_value_decor)
    {
        // An empty prefix leaves the default blank line above the header.
        if let Some(prefix) = key_decor.prefix().filter(|p| p.as_str() != Some("")) {
            header.decor_mut().set_prefix(prefix.clone());
        }
        if let Some(suffix) = value_decor.suffix() {
            header.decor_mut().set_suffix(suffix.clone());
        }
    }
}

/// Read `path`, apply `mutate` to it as a formatting-preserving
/// document, and hand back the rendered text.
///
/// This is the seat the three master-table writers share (`token.rs`
/// once, `cluster.rs` twice). Each previously carried its own
/// parse-mutate-serialise block, and all three carried the same
/// comment-destroying serialiser; one of them growing a fix that the
/// other two did not is exactly how the four writers diverged in the
/// first place.
pub fn edit_document<F>(path: &std::path::Path, mutate: F) -> anyhow::Result<String>
where
    F: FnOnce(&mut DocumentMut) -> anyhow::Result<()>,
{
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let mut doc = raw
        .parse::<DocumentMut>()
        .with_context(|| format!("cannot parse {} as TOML", path.display()))?;
    mutate(&mut doc)?;
    Ok(doc.to_string())
}

/// Convert a single [`toml::Value`] into a [`toml_edit::Item`] suitable
/// for insertion into a document.
///
/// The bridge for callers that already hold `toml::Value`s (the cluster
/// field table is built as one) and only need to place them. Goes
/// through `toml_edit`'s serialiser for the same reason [`to_document`]
/// does: a hand-written type match is a list of TOML types someone has
/// to keep complete.
pub fn value_to_item(value: &toml::Value) -> anyhow::Result<Item> {
    toml_edit::ser::to_document(&toml::toml! { v = (value.clone()) })
        .context("convert value for insertion")?
        .remove("v")
        .ok_or_else(|| anyhow::anyhow!("converted document lost its only key"))
}

/// Borrow (creating if absent) a top-level table inside `doc`.
///
/// Errors when the key exists and is not a table, which is the same
/// refusal the three hand-written writers each spelled for themselves.
pub fn table_mut<'a>(doc: &'a mut DocumentMut, key: &str) -> anyhow::Result<&'a mut Table> {
    if doc.get(key).is_none() {
        // `implicit` keeps `[api]` from being emitted as a bare header
        // when it ends up empty.
        doc.insert(key, Item::Table(Table::new()));
    }
    doc.get_mut(key)
        .and_then(Item::as_table_mut)
        .ok_or_else(|| anyhow::anyhow!("`[{key}]` must be a TOML table"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A master shaped like a real one: comments above sections, a
    /// trailing comment on a value, and keys in an order no serialiser
    /// would choose.
    const COMMENTED: &str = r#"schema_version = 4

# The upstream resolvers this household uses.
# Changed 2026-03-01 after the old pair started timing out.
[upstream]
servers = ["192.0.2.1:53"]
timeout_ms = 2000   # raised from 800, flaky link

[server]
listen = "127.0.0.1:15353"
default_profile = "default"

[profiles.default]
display_name = "Default"
"#;

    fn parse(src: &str) -> toml::Value {
        src.parse().expect("fixture must be valid TOML")
    }

    /// The headline guarantee: a comment written into the master
    /// survives a mutation of an unrelated key.
    #[test]
    fn comments_survive_a_mutation_elsewhere_in_the_file() {
        let mut value = parse(COMMENTED);
        value
            .as_table_mut()
            .unwrap()
            .entry("api".to_string())
            .or_insert_with(|| toml::Value::Table(Default::default()))
            .as_table_mut()
            .unwrap()
            .insert("token_hash".to_string(), toml::Value::String("abc".into()));

        let out = render_preserving(COMMENTED, &value).unwrap();

        assert!(
            out.contains("# The upstream resolvers this household uses."),
            "the operator's section comment was deleted:\n{out}"
        );
        assert!(
            out.contains("# Changed 2026-03-01 after the old pair started timing out."),
            "a second line of the same comment block was deleted:\n{out}"
        );
        assert!(
            out.contains("# raised from 800, flaky link"),
            "the trailing comment on a value was deleted:\n{out}"
        );
        assert!(
            out.contains("token_hash"),
            "the mutation itself did not land:\n{out}"
        );
    }

    /// The control arm, and the reason this module exists. Without it,
    /// the test above could pass against a `render_preserving` that
    /// simply returned `original` unchanged.
    #[test]
    fn the_old_serialiser_really_did_destroy_those_comments() {
        let value = parse(COMMENTED);
        let old = toml::to_string_pretty(&value).unwrap();
        assert!(
            !old.contains("# The upstream resolvers"),
            "if toml::to_string_pretty preserves comments, this module is \
             unnecessary and the test above proves nothing:\n{old}"
        );
    }

    /// Top-level key order is preserved across a mutation.
    ///
    /// Asserted as a sequence, not as "schema_version is still first":
    /// the defect is re-sorting, and a single-position check passes on a
    /// file whose first key happens to sort first anyway.
    #[test]
    fn top_level_key_order_is_preserved() {
        let order = |s: &str| -> Vec<String> {
            s.parse::<DocumentMut>()
                .unwrap()
                .as_table()
                .iter()
                .map(|(k, _)| k.to_string())
                .collect()
        };

        let before = order(COMMENTED);
        let mut value = parse(COMMENTED);
        value.as_table_mut().unwrap()["server"]
            .as_table_mut()
            .unwrap()
            .insert("tcp_timeout_secs".to_string(), toml::Value::Integer(9));

        let after = order(&render_preserving(COMMENTED, &value).unwrap());

        assert_eq!(
            before, after,
            "top-level key order changed across a CLI mutation"
        );
        // Guard the guard: `upstream` really is out of alphabetical
        // order in the fixture, so this test can actually fail.
        assert!(
            before.iter().position(|k| k == "upstream") < before.iter().position(|k| k == "server"),
            "the fixture no longer has out-of-order keys, so a sorting \
             serialiser would pass this test: {before:?}"
        );
    }

    /// Deletion must propagate. A merge that only added and updated
    /// would turn every `remove` verb into a no-op while reporting
    /// success.
    #[test]
    fn a_key_dropped_from_the_value_is_dropped_from_the_document() {
        let mut value = parse(COMMENTED);
        value.as_table_mut().unwrap().remove("profiles");

        let out = render_preserving(COMMENTED, &value).unwrap();

        assert!(
            !out.contains("[profiles.default]"),
            "a section the caller deleted survived the round-trip — every \
             `warden <entity> remove` would silently do nothing:\n{out}"
        );
        assert!(
            out.contains("[server]"),
            "the deletion took an unrelated section with it:\n{out}"
        );
    }

    /// Nested tables recurse, so an edit to one profile does not strip
    /// the comments of its sibling.
    #[test]
    fn a_comment_inside_a_nested_table_survives_a_sibling_edit() {
        const SRC: &str = r#"[profiles.kids]
# Locked down until homework is done.
display_name = "Kids"

[profiles.adults]
display_name = "Adults"
"#;
        let mut value = parse(SRC);
        value.as_table_mut().unwrap()["profiles"]
            .as_table_mut()
            .unwrap()["adults"]
            .as_table_mut()
            .unwrap()
            .insert("block_all".to_string(), toml::Value::Boolean(true));

        let out = render_preserving(SRC, &value).unwrap();
        assert!(
            out.contains("# Locked down until homework is done."),
            "editing `adults` stripped the comment inside `kids`:\n{out}"
        );
        assert!(out.contains("block_all"), "the edit did not land:\n{out}");
    }

    #[test]
    fn inline_table_trailing_comment_survives_conversion_to_a_table() {
        let source = r#"[profiles.kids]
display_name = "Kids"
lists = { privacy = "deny" } # list override comment
"#;
        let mut value = parse(source);
        value["profiles"]["kids"]["lists"]
            .as_table_mut()
            .unwrap()
            .insert("ads".into(), toml::Value::String("deny".into()));

        let rendered = render_preserving(source, &value).unwrap();
        assert!(rendered.contains("profiles.kids.lists"), "{rendered}");
        assert_eq!(rendered.matches("# list override comment").count(), 1);
        assert_eq!(parse(&rendered), value);

        let repeated = render_preserving(&rendered, &value).unwrap();
        assert_eq!(repeated.matches("# list override comment").count(), 1);
        assert_eq!(parse(&repeated), value);
    }

    /// A key whose value did not change keeps its bytes: `toml_edit` holds
    /// the layout and the inner comments of an array inside the array, where
    /// no decor carries them across an overwrite.
    #[test]
    fn an_unchanged_multi_line_array_keeps_its_bytes() {
        const SRC: &str = r#"[server]
allow_from = [
    "192.0.2.0/24", # LAN
    "127.0.0.0/8",
]
listen = "127.0.0.1:15353"
"#;
        let mut value = parse(SRC);
        value["server"]["listen"] = toml::Value::String("127.0.0.1:15354".into());

        let out = render_preserving(SRC, &value).unwrap();

        assert_eq!(out, SRC.replace("15353", "15354"));
    }

    #[test]
    fn a_changed_array_takes_the_new_value_and_keeps_its_comments() {
        const SRC: &str = r#"[server]
# Who may query.
allow_from = [
    "192.0.2.0/24",
] # trusted networks
"#;
        let mut value = parse(SRC);
        value["server"]["allow_from"]
            .as_array_mut()
            .unwrap()
            .push(toml::Value::String("198.51.100.0/24".into()));

        let out = render_preserving(SRC, &value).unwrap();

        assert_eq!(parse(&out), value, "{out}");
        assert!(out.contains("# Who may query.\nallow_from"), "{out}");
        assert!(out.contains("] # trusted networks"), "{out}");
    }

    #[test]
    fn an_unchanged_inline_table_stays_inline() {
        const SRC: &str = r#"[profiles.kids]
display_name = "Kids"
lists = { privacy = "deny" } # note
"#;
        let mut value = parse(SRC);
        value["profiles"]["kids"]["display_name"] = toml::Value::String("Children".into());

        let out = render_preserving(SRC, &value).unwrap();

        assert_eq!(out, SRC.replace("\"Kids\"", "\"Children\""));
    }

    /// Agent credentials are read as raw tables, so a rewrite must leave
    /// their `[[api.credentials]]` rows and notes alone.
    #[test]
    fn api_credentials_keep_their_rows_when_an_unrelated_key_changes() {
        const SRC: &str = r#"[api]
enabled = true

# The laptop agent.
[[api.credentials]]
id = "aaaaaaaaaaaa"
name = "laptop"

# The backup job.
[[api.credentials]]
id = "bbbbbbbbbbbb"
name = "backup" # nightly

[server]
listen = "127.0.0.1:15353"
"#;
        let mut value = parse(SRC);
        value["api"]["enabled"] = toml::Value::Boolean(false);
        value["server"]["listen"] = toml::Value::String("127.0.0.1:15354".into());

        let out = render_preserving(SRC, &value).unwrap();

        assert_eq!(
            out,
            SRC.replace("enabled = true", "enabled = false")
                .replace("15353", "15354")
        );
    }

    const ROWS: &str = r#"# note a
[[devices]]
id = "a"
ip = "192.0.2.1"

# note b
[[devices]]
id = "b"
ip = "192.0.2.2"

# note c
[[devices]]
id = "c"
ip = "192.0.2.3"
"#;

    #[test]
    fn removing_a_middle_row_keeps_each_comment_with_its_row() {
        let mut value = parse(ROWS);
        value["devices"].as_array_mut().unwrap().remove(1);

        let out = render_preserving(ROWS, &value).unwrap();

        assert_eq!(
            out,
            ROWS.replace(
                "# note b\n[[devices]]\nid = \"b\"\nip = \"192.0.2.2\"\n\n",
                ""
            )
        );
    }

    #[test]
    fn reordered_rows_keep_their_comments() {
        let mut value = parse(ROWS);
        value["devices"].as_array_mut().unwrap().reverse();

        let out = render_preserving(ROWS, &value).unwrap();

        assert_eq!(parse(&out), value, "the rows did not move:\n{out}");
        for id in ["a", "b", "c"] {
            let row = format!("# note {id}\n[[devices]]\nid = \"{id}\"");
            assert!(out.contains(&row), "{id} lost its comment:\n{out}");
        }
    }

    /// Text is printed by parsed position, so a moved row has to take its
    /// sub-table along and a new row has to land where the array puts it.
    #[test]
    fn a_moved_row_keeps_its_sub_table_and_a_new_row_lands_in_array_order() {
        const SRC: &str = r#"[[devices]]
id = "a"
[devices.meta]
note = "first" # kept with a

[server]
listen = "127.0.0.1:15353"

[[devices]]
id = "b"
[devices.meta]
note = "second"
"#;
        let mut value = parse(SRC);
        let rows = value["devices"].as_array_mut().unwrap();
        rows.reverse();
        rows.insert(0, parse("id = \"new\"\n"));

        let out = render_preserving(SRC, &value).unwrap();

        assert_eq!(parse(&out), value, "{out}");
        assert!(out.contains("note = \"first\" # kept with a"), "{out}");
    }

    /// Rows with no `id`, or a repeated one, have no identity to match on.
    /// The removed row's comment stays in place and the last one drops.
    #[test]
    fn rows_without_unique_ids_merge_by_position() {
        for key in ["name", "id"] {
            let row = |note: &str, id: &str, ip: &str| {
                format!("# note {note}\n[[rows]]\n{key} = \"{id}\"\nip = \"{ip}\"\n")
            };
            let (a, b) = (row("a", "x", "192.0.2.1"), row("b", "y", "192.0.2.2"));
            let src = format!("{a}\n{b}\n{}", row("c", "x", "192.0.2.3"));
            let mut value = parse(&src);
            value["rows"].as_array_mut().unwrap().remove(1);

            let out = render_preserving(&src, &value).unwrap();

            assert_eq!(parse(&out), value, "{out}");
            assert_eq!(out, format!("{a}\n{}", row("b", "x", "192.0.2.3")));
        }
    }

    /// The banner sits in the removed row's prefix, beside the row's own
    /// comment. Only the block touching the header is the row's.
    #[test]
    fn removing_a_row_keeps_the_banner_above_its_comment() {
        const SRC: &str = r#"schema_version = 5

# ---- Devices, keep sorted by room ----

# Hall TV
[[devices]]
id = "tv"

[[devices]]
id = "phone"
"#;
        let mut value = parse(SRC);
        value["devices"].as_array_mut().unwrap().remove(0);

        let out = render_preserving(SRC, &value).unwrap();

        assert_eq!(
            out,
            SRC.replace("# Hall TV\n[[devices]]\nid = \"tv\"\n\n", "")
        );
    }

    /// A comment under the last key of a row is stored in the next header's
    /// prefix, so it would leave with a row it has nothing to do with.
    #[test]
    fn removing_a_row_keeps_a_comment_left_under_the_row_above() {
        const SRC: &str = r#"[[devices]]
id = "a"
# ip = "192.0.2.9"  disabled until the lease moves

[[devices]]
id = "b"

[[devices]]
id = "c"
"#;
        let mut value = parse(SRC);
        value["devices"].as_array_mut().unwrap().remove(1);

        let out = render_preserving(SRC, &value).unwrap();

        assert_eq!(out, SRC.replace("[[devices]]\nid = \"b\"\n\n", ""));
    }

    /// With no kept row below it, nothing is left to hold the text.
    #[test]
    fn a_comment_above_a_removed_last_row_goes_with_it() {
        const SRC: &str = r#"[[devices]]
id = "a"
# ip = "192.0.2.9"  disabled until the lease moves

[[devices]]
id = "b"
"#;
        let mut value = parse(SRC);
        value["devices"].as_array_mut().unwrap().remove(1);

        let out = render_preserving(SRC, &value).unwrap();

        assert_eq!(out, "[[devices]]\nid = \"a\"\n");
    }

    /// Text from two removed rows lands together, and a blank line keeps it
    /// from reading as the next row's comment.
    #[test]
    fn a_kept_comment_stays_apart_from_the_next_row() {
        const SRC: &str = r#"[[devices]]
id = "a"
# first

[[devices]]
id = "b"
# second

[[devices]]
id = "c"
[[devices]]
id = "d"
"#;
        let mut value = parse(SRC);
        value["devices"].as_array_mut().unwrap().drain(1..3);

        let out = render_preserving(SRC, &value).unwrap();

        assert_eq!(
            out,
            "[[devices]]\nid = \"a\"\n# first\n# second\n\n[[devices]]\nid = \"d\"\n"
        );
    }

    /// Comparing against the row at the new index would see `ip` as
    /// unchanged and leave the old address in the file.
    #[test]
    fn a_kept_row_compares_with_its_own_old_value() {
        const SRC: &str = r#"[[devices]]
id = "a"
ip = "192.0.2.1"

[[devices]]
id = "b"
ip = "192.0.2.2"
"#;
        let mut value = parse(SRC);
        let rows = value["devices"].as_array_mut().unwrap();
        rows.remove(0);
        rows[0]["ip"] = toml::Value::String("192.0.2.1".into());

        let out = render_preserving(SRC, &value).unwrap();

        assert_eq!(parse(&out), value, "{out}");
    }

    /// One row with no `id`, on either side, sends the array to the
    /// position merge: the row stays, and so does its comment.
    #[test]
    fn a_row_without_an_id_on_one_side_merges_by_position() {
        const WITH_IDS: &str = r#"# note a
[[rows]]
id = "a"
ip = "192.0.2.1"

# note b
[[rows]]
id = "b"
ip = "192.0.2.2"
"#;
        let without_id = WITH_IDS.replace("id = \"b\"\n", "");
        for (src, target) in [
            (WITH_IDS, without_id.as_str()),
            (without_id.as_str(), WITH_IDS),
        ] {
            let value = parse(target);

            let out = render_preserving(src, &value).unwrap();

            assert_eq!(parse(&out), value, "{out}");
            assert!(out.contains("# note b\n[[rows]]"), "{out}");
        }
    }

    /// `value` with the first row of `custom_lists` in place of `[]`.
    fn with_first_list(src: &str) -> toml::Value {
        let mut value = parse(src);
        value["custom_lists"] = parse("[[rows]]\nid = \"local\"\n")["rows"].clone();
        value
    }

    /// `toml_edit` prints a key's leaf decor inside the `[[...]]` of a
    /// header, where a line break or a comment does not parse.
    #[test]
    fn a_blank_line_above_a_value_moves_above_its_new_rows() {
        const SRC: &str = r#"schema_version = 5

custom_lists = []

[server]
listen = "127.0.0.1:15353"
"#;
        let value = with_first_list(SRC);

        let out = render_preserving(SRC, &value).unwrap();

        assert_eq!(parse(&out), value, "{out}");
        assert_eq!(
            out,
            SRC.replace("custom_lists = []", "[[custom_lists]]\nid = \"local\"")
        );
    }

    #[test]
    fn a_comment_above_a_value_moves_above_its_new_rows() {
        const SRC: &str = r#"schema_version = 5
# Lists the operator adds.
custom_lists = []

[server]
listen = "127.0.0.1:15353"
"#;
        let value = with_first_list(SRC);

        let out = render_preserving(SRC, &value).unwrap();

        assert_eq!(parse(&out), value, "{out}");
        assert_eq!(
            out,
            SRC.replace("custom_lists = []", "[[custom_lists]]\nid = \"local\"")
        );
    }

    #[test]
    fn a_trailing_note_on_a_value_moves_to_its_new_rows() {
        const SRC: &str = r#"schema_version = 5
custom_lists = [] # added by hand

[server]
listen = "127.0.0.1:15353"
"#;
        let value = with_first_list(SRC);

        let out = render_preserving(SRC, &value).unwrap();

        assert_eq!(parse(&out), value, "{out}");
        assert_eq!(
            out,
            SRC.replace(
                "custom_lists = [] # added by hand",
                "\n[[custom_lists]] # added by hand\nid = \"local\""
            )
        );
    }

    #[test]
    fn a_comment_above_a_changed_inline_table_moves_above_its_header() {
        const SRC: &str = r#"[profiles.kids]
display_name = "Kids"
# Kids see no trackers.
lists = { privacy = "deny" }
"#;
        let mut value = parse(SRC);
        value["profiles"]["kids"]["lists"]
            .as_table_mut()
            .unwrap()
            .insert("ads".into(), toml::Value::String("deny".into()));

        let out = render_preserving(SRC, &value).unwrap();

        assert_eq!(parse(&out), value, "{out}");
        assert!(
            out.contains("# Kids see no trackers.\n[profiles.kids.lists]\n"),
            "{out}"
        );
    }

    /// A new file has no formatting to keep; the seat must still work.
    #[test]
    fn an_empty_original_falls_back_to_a_plain_render() {
        let value = parse("[server]\nlisten = \"127.0.0.1:15353\"\n");
        let out = render_preserving("", &value).unwrap();
        assert!(out.contains("listen"), "{out}");
    }

    /// An unparseable original must not brick the write. The mutation
    /// still has to land — the alternative is a CLI that cannot repair
    /// a file precisely when the file needs repairing.
    #[test]
    fn an_unparseable_original_falls_back_instead_of_failing() {
        let value = parse("[server]\nlisten = \"127.0.0.1:15353\"\n");
        let out = render_preserving("this is not { valid TOML", &value).unwrap();
        assert!(out.contains("listen"), "{out}");
    }

    /// Whatever comes out must parse back to exactly the value that went
    /// in. Formatting preservation is worthless if it costs semantics.
    #[test]
    fn the_rendered_text_reparses_to_the_input_value() {
        let mut value = parse(COMMENTED);
        value.as_table_mut().unwrap()["server"]
            .as_table_mut()
            .unwrap()
            .insert("log_level".to_string(), toml::Value::String("debug".into()));

        let out = render_preserving(COMMENTED, &value).unwrap();
        let round_tripped: toml::Value = out.parse().expect("output must be valid TOML");
        assert_eq!(
            round_tripped, value,
            "preserving the operator's formatting must not change what the \
             file MEANS:\n{out}"
        );
    }

    #[test]
    fn table_mut_creates_a_missing_table_and_refuses_a_non_table() {
        let mut doc = "schema_version = 4\n".parse::<DocumentMut>().unwrap();
        table_mut(&mut doc, "api")
            .unwrap()
            .insert("enabled", toml_edit::value(true));
        assert!(doc.to_string().contains("[api]"), "{doc}");

        let mut bad = "api = 3\n".parse::<DocumentMut>().unwrap();
        assert!(
            table_mut(&mut bad, "api").is_err(),
            "a scalar named `api` must be refused, not silently replaced"
        );
    }
}

//! Lists renders one flat row per blocklist without category headers.

fn lists_src() -> &'static str {
    include_str!("../src/tui/tabs/lists.rs")
}

#[test]
fn lists_tab_has_no_category_grouping_machinery() {
    let src = lists_src();
    assert!(
        src.contains("pub fn build_grouped_rows("),
        "the row builder left tabs/lists.rs; read the file that has it now"
    );
    for needle in [
        "ListRow::Header",
        "canonical_category_id",
        "category_order",
        "UNCATEGORIZED_LABEL",
        "LISTS_TAB_CATEGORY_HEADER",
        "format_lists_tab_category_header",
    ] {
        assert!(
            !src.contains(needle),
            "tabs/lists.rs must not reference `{needle}` — v2 (Sprint A) \
             removed the Category entity; the grouping-header row model \
             built on it is dead code that must be deleted, not left \
             unreachable"
        );
    }
}

#[test]
fn lists_build_grouped_rows_returns_a_flat_row_vec() {
    let src = lists_src();
    assert!(
        src.contains("pub fn build_grouped_rows(app: &App) -> Vec<ListRowMeta>"),
        "tabs/lists.rs::build_grouped_rows must return a flat \
         Vec<ListRowMeta> — one row per blocklist, no header rows \
         interleaved"
    );
}

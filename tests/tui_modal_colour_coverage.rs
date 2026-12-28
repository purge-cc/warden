//! Runtime coverage guard for the hand-rolled-colour/chrome rule across every
//! `src/tui/*_modal.rs` file and every file of a `*_modal/` directory.
//!
//! One of the 11 modal files, `backup_restore_modal.rs`, also checks the rule
//! on itself with an `include_str!` self-scan, and it adds one rule of its own
//! (no `Wrap { trim`). Because such a copy only sees its own file, a new modal
//! that forgets to add one ships unguarded and nothing notices. This test
//! closes the gap by enumerating the file set at runtime instead of by a
//! hand-written list (a hand-written list is exactly the failure mode that
//! produced the gap), so the next forgotten modal fails loud instead of
//! silently.
//!
//! Scope is deliberately the modals only, not `src/tui/tabs/`: the
//! `Style::default().fg(` / `T.brand_red` rule applies to modal surfaces
//! only, not to tab bodies, which legitimately set their own foreground.
//! Widening this scan to tabs would falsely flag files that were never in
//! violation. Tab files keep their own, separately-scoped tests.
//!
//! `modal_form.rs` is not a violator and is not scanned: it is the shared
//! chrome/colour implementation every modal delegates to (same role as
//! `theme.rs`), not a policed consumer — and it does not match the name
//! patterns this test enumerates.

use std::path::{Path, PathBuf};

/// `Borders::ALL` / `border_style(` (chrome), `Color::Rgb(` (raw rgb),
/// `Style::default().fg(` / `T.brand_red` (direct foreground). Split with
/// `concat!` so this file's own source can never match its own needles.
const FORBIDDEN_NEEDLES: &[&str] = &[
    concat!("Borders", "::ALL"),
    concat!("border", "_style("),
    concat!("Color", "::Rgb("),
    concat!("Style::default()", ".fg("),
    concat!("T", ".brand_red"),
];

/// Every needle present in `body`. Pulled out as its own function so the
/// detector itself can be exercised against a fixture, independent of
/// whether any real file currently violates the rule.
fn forbidden_hits(body: &str) -> Vec<&'static str> {
    FORBIDDEN_NEEDLES
        .iter()
        .copied()
        .filter(|needle| body.contains(needle))
        .collect()
}

fn src_tui() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tui")
}

/// Every `.rs` file under `root`, as a path below it, enumerated at
/// runtime — not named by hand. Test files are left out.
fn tui_files(root: &Path) -> Vec<PathBuf> {
    fn collect(root: &Path, dir: &Path, files: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("TUI directory must be readable") {
            let path = entry.expect("TUI entry must be readable").path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                if name != "tests" {
                    collect(root, &path, files);
                }
            } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
                files.push(path.strip_prefix(root).unwrap().to_path_buf());
            }
        }
    }
    let mut files = Vec::new();
    collect(root, root, &mut files);
    files.sort();
    files
}

/// Each `*_modal.rs`: one file per modal.
fn modals(root: &Path) -> Vec<PathBuf> {
    let mut files = tui_files(root);
    files.retain(|path| path.to_string_lossy().ends_with("_modal.rs"));
    files
}

/// Each modal and, for one split over a directory, every file of its
/// `*_modal/`.
fn modal_files(root: &Path) -> Vec<PathBuf> {
    let mut files = tui_files(root);
    files.retain(|path| {
        let path = path.to_string_lossy();
        path.ends_with("_modal.rs") || path.contains("_modal/")
    });
    files
}

fn read(root: &Path, file: &Path) -> String {
    std::fs::read_to_string(root.join(file))
        .unwrap_or_else(|e| panic!("TUI file {} must be readable: {e}", file.display()))
}

/// Each modal file under `root` that holds a needle, with the needles.
fn violations(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for file in modal_files(root) {
        let hits = forbidden_hits(&read(root, &file));
        if !hits.is_empty() {
            found.push(format!("{}: {hits:?}", file.display()));
        }
    }
    found
}

/// **The control arm.** Without it, `no_hand_rolled_colour_or_chrome_in_any_modal_file`
/// passing would be indistinguishable from `forbidden_hits` being broken and
/// never matching anything.
#[test]
fn the_detector_fires_on_a_known_bad_fixture() {
    let bad = r#"
        fn render(f: &mut Frame) {
            let block = Block::default().borders(Borders::ALL);
            let style = Style::default().fg(Color::Rgb(255, 0, 0));
        }
    "#;
    let hits = forbidden_hits(bad);
    assert!(
        !hits.is_empty(),
        "the detector found nothing in a fixture that hand-rolls Borders::ALL, \
         Color::Rgb(, and Style::default().fg( — it is not actually checking anything"
    );
}

/// **The other control arm.** Without it, an empty `read_dir` result (wrong
/// path, permissions, a moved directory) would make every assertion below
/// pass vacuously — a detector that sees nothing and a tree that contains
/// nothing are indistinguishable from the outside. An exact count: with a
/// minimum, each new modal lets another one leave the scan unseen.
#[test]
fn the_modal_set_is_complete() {
    let files = modals(&src_tui());
    assert_eq!(
        files.len(),
        11,
        "the number of *_modal.rs files under src/tui changed: {files:?} — \
         raise it for a new modal; if one is gone, make sure that the file \
         with its code is still scanned"
    );
}

/// **The control arm for a split modal.** Its `*_modal.rs` stays in place, so
/// the count above does not notice when the files beside it leave the scan.
#[test]
fn a_file_of_a_split_modal_is_scanned() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("group_modal")).unwrap();
    std::fs::write(
        dir.path().join("group_modal/form.rs"),
        "let block = Block::default().borders(Borders::ALL);\n",
    )
    .unwrap();
    assert_eq!(
        violations(dir.path()),
        [r#"group_modal/form.rs: ["Borders::ALL"]"#]
    );
}

/// Positive control per file: proves each modal still holds its own
/// renderer. Spelled with the visibility, which no test helper has.
#[test]
fn every_enumerated_file_actually_renders() {
    let root = src_tui();
    for file in modals(&root) {
        let src = read(&root, &file);
        assert!(
            src.contains("pub fn render_overlay(") || src.contains("pub(crate) fn render("),
            "{} has no renderer — is this really a modal file, or did its \
             drawing code move to a file that this test does not read?",
            file.display()
        );
    }
}

/// The guard itself: every modal file, present and future, checked
/// against the full colour/chrome needle set — whole file text, test code
/// included, so there is no `#[cfg(test)]` region to strip and nothing here
/// shares the stripper's brace-depth fragility.
#[test]
fn no_hand_rolled_colour_or_chrome_in_any_modal_file() {
    let found = violations(&src_tui());
    assert!(
        found.is_empty(),
        "these files hand-roll colour/chrome directly, but it belongs in modal_form:\n{}",
        found.join("\n")
    );
}

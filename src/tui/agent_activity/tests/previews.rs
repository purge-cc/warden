//! The preview of the highlighted plan under the approvals list: its words,
//! and the rows it takes.

use super::*;
use crate::tui::agent_activity::preview::preview;
use crate::tui::text::terminal_safe;

const FIRST: &str = "custom list local: add rule \"||a1.example^\"";

/// A plan of `count` operations as `approval_view::lines` lays it out, with
/// the first operation as its summary and `reasons` under their heading.
fn viewed(count: usize, profiles: &str, recipients: &str, reasons: &[&str]) -> PendingPlan {
    let mut lines = vec![
        "Plan: adds \"||a1.example^\" as a block rule to the custom list local.".to_owned(),
        "Who it affects: the profile default.".to_owned(),
        String::new(),
        "  \u{2022} Plan id: p1".to_owned(),
        "  \u{2022} Submitted: 2026-11-13 08:30 UTC".to_owned(),
        "  \u{2022} From: agent helper (credential agentagent01)".to_owned(),
        "  \u{2022} Expires: 2026-11-14 08:30 UTC".to_owned(),
        String::new(),
        "Coverage changes: none.".to_owned(),
        String::new(),
    ];
    if !reasons.is_empty() {
        lines.push("Why it needs your approval:".to_owned());
        lines.extend(reasons.iter().map(|reason| format!("  \u{2022} {reason}")));
        lines.push(String::new());
    }
    lines.push(format!("Affected profiles: {profiles}"));
    lines.push(format!("Recipients: {recipients}"));
    lines.push("Warnings: none.".to_owned());
    lines.push(String::new());
    lines.push("Operations:".to_owned());
    lines.extend(
        (1..=count).map(|n| format!("  {n}. custom list local: add rule \"||a{n}.example^\"")),
    );
    PendingPlan {
        summary: FIRST.to_owned(),
        more: u32::try_from(count - 1).unwrap(),
        ..plan(lines)
    }
}

/// Plan `id` of `count` operations, whose preview names `count`.
fn counted(id: &str, count: usize) -> PendingPlan {
    PendingPlan {
        id: id.to_owned(),
        ..viewed(count, "default", "default:unknown-clients", &["a delete"])
    }
}

#[test]
fn one_operation_reads_as_what_whom_and_why() {
    let one = viewed(
        1,
        "default",
        "default:unknown-clients",
        &["a regex rule: custom list local: add rule \"/a/\""],
    );
    assert_eq!(
        preview(&one),
        [
            format!("1 change: {FIRST}"),
            "Profiles default \u{b7} unmapped clients".to_owned(),
            "Needs you: a regex rule: custom list local: add rule \"/a/\"".to_owned(),
        ]
    );
}

#[test]
fn three_operations_count_every_kind_of_recipient() {
    let three = viewed(
        3,
        "default, kids",
        "device:tablet, device:phone, group:study, subnet:lan, schedule:night, \
         default:unknown-clients, profile:odd",
        &[
            "a delete: list x",
            "a rewrite changes the answer to a name for the profile's clients: y",
        ],
    );
    assert_eq!(
        preview(&three),
        [
            format!("3 changes: {FIRST} +2 more"),
            "Profiles default, kids \u{b7} 2 devices, 1 group, 1 subnet, 1 schedule, 1 other, \
             unmapped clients"
                .to_owned(),
            "Needs you: a delete: list x".to_owned(),
        ],
        "the first reason only"
    );
}

#[test]
fn a_plan_that_reaches_no_one_says_so_and_has_no_why_without_a_reason() {
    let quiet = viewed(1, "none.", "none.", &[]);
    assert_eq!(
        preview(&quiet),
        [
            format!("1 change: {FIRST}"),
            "No profiles \u{b7} no recipients".to_owned(),
        ]
    );
}

#[test]
fn a_restore_names_its_point_not_a_count() {
    let mut restore = plan(vec![
        "Restore of the change of request r1 by agent agentagent01.".into(),
        "Who it affects: the profile household, that is the group study.".into(),
        String::new(),
        "  \u{2022} Plan id: p1".into(),
        String::new(),
        "Coverage changes: none.".into(),
        String::new(),
        "Why it needs your approval:".into(),
        "  \u{2022} the point was recorded at tier 2".into(),
        String::new(),
        "Every file goes back to the bytes it had before the change.".into(),
        "Affected profiles: household".into(),
        "Recipients: group:study".into(),
        "Warnings: none.".into(),
        "Section diff: none.".into(),
    ]);
    restore.summary = "Restore of the change of request r1 by agent agentagent01.".into();
    assert_eq!(
        preview(&restore),
        [
            "Restore of the change of request r1 by agent agentagent01.".to_owned(),
            "Profiles household \u{b7} 1 group".to_owned(),
            "Needs you: the point was recorded at tier 2".to_owned(),
        ]
    );
}

#[test]
fn a_plan_from_an_older_daemon_previews_what_it_can() {
    let mut old = plan(Vec::new());
    old.summary = String::new();
    assert_eq!(preview(&old), ["open it to read the plan"]);
}

#[test]
fn a_heading_with_no_reason_under_it_gives_no_why() {
    let mut empty = viewed(1, "default", "none.", &[]);
    // The heading before the blank line of its block, with no reason.
    let effect = empty
        .lines
        .iter()
        .position(|line| line.starts_with("Affected"));
    empty
        .lines
        .insert(effect.unwrap() - 1, "Why it needs your approval:".into());
    assert_eq!(preview(&empty).len(), 2, "{:?}", preview(&empty));
}

/// Agent text sits in indented lines or in quotes, so a line that merely
/// reads like a label never is one.
#[test]
fn agent_text_that_reads_like_a_label_is_not_one() {
    let honest = viewed(2, "default", "device:a", &["a delete"]);
    let mut crafted = honest.clone();
    crafted.lines.extend([
        "  3. Recipients: device:b, device:c, device:d".to_owned(),
        "  4. Affected profiles: evil".to_owned(),
        "  5. Why it needs your approval:".to_owned(),
        "  6. nothing needs you".to_owned(),
    ]);
    assert_eq!(preview(&crafted), preview(&honest));
    // The label sits at the start of the line, never of an item.
    let mut after = honest.clone();
    after.lines.retain(|line| !line.starts_with("Recipients"));
    after.lines.push("  Recipients: device:b".to_owned());
    assert_eq!(preview(&after)[1], "Profiles default");
}

#[test]
fn every_value_passes_terminal_safe() {
    let hostile = "\u{1b}[2J\u{7}\u{202e}x";
    let mut plan = viewed(
        1,
        hostile,
        &format!("device:{hostile}"),
        &[&format!("{hostile}: {hostile}")],
    );
    plan.summary = hostile.to_owned();
    let lines = preview(&plan);
    assert_eq!(lines.len(), 3);
    for line in lines {
        assert_eq!(terminal_safe(&line), line, "{line:?}");
        assert!(line.contains('\u{fffd}'), "{line:?}");
    }
}

/// The preview of the plan `selected` in a list of `plans`, drawn in a
/// card `height` rows high, as rows.
fn listed(plans: &[PendingPlan], selected: Option<usize>, width: u16, height: u16) -> Vec<String> {
    let area = Rect::new(0, 0, width, height);
    frame(width, height, |f| {
        render_list(f, area, &refs(plans), selected, NOW);
    })
}

#[test]
fn moving_the_highlight_changes_the_preview() {
    let plans: Vec<PendingPlan> = (1..=3).map(|n| counted(&format!("p{n}"), n)).collect();
    for selected in 0..3 {
        let rows = listed(&plans, Some(selected), 120, 20);
        for count in 1..=3 {
            let said = on_screen(&rows, &format!("{count} change"));
            assert_eq!(said, count == selected + 1, "{selected}/{count}: {rows:#?}");
        }
    }
}

#[test]
fn no_plan_and_no_highlight_have_no_preview() {
    let rows = listed(&[], Some(0), 120, 20);
    assert!(on_screen(&rows, panel::NONE_WAITING), "{rows:#?}");
    assert!(!on_screen(&rows, "Needs you"), "{rows:#?}");
    assert!(!on_screen(&rows, "change:"), "{rows:#?}");
    let rows = listed(&[counted("p1", 1)], None, 120, 20);
    assert!(on_screen(&rows, "Click a plan"), "{rows:#?}");
    assert!(!on_screen(&rows, "Needs you"), "{rows:#?}");
}

#[test]
fn the_preview_sits_under_the_plans_and_above_the_buttons() {
    let plans = [counted("p1", 1), counted("p2", 2)];
    let rows = listed(&plans, Some(0), 120, 20);
    let at = |text: &str| rows.iter().position(|row| row.contains(text)).unwrap();
    // A blank row sets the preview apart from the plans while there is room.
    assert_eq!(at("plan p2,") + 2, at("1 change:"), "{rows:#?}");
    assert_eq!(at("1 change:") + 1, at("Profiles"), "{rows:#?}");
    assert_eq!(at("Profiles") + 1, at("Needs you"), "{rows:#?}");
    assert!(at("Needs you") < at("Open plan"), "{rows:#?}");
}

/// The card of the real 80x24 leaf is 12 rows high (8 for its body): three
/// plans fill it. A card of that size keeps its plans and loses the last
/// lines of the preview first.
#[test]
fn a_small_card_keeps_its_plans_and_drops_the_last_lines_first() {
    let all: Vec<PendingPlan> = (1..=3).map(|n| counted(&format!("p{n}"), n)).collect();
    for (plans, what, whom, why) in [
        (3, false, false, false),
        (2, true, true, false),
        (1, true, true, true),
    ] {
        let rows = listed(&all[..plans], Some(0), 80, 12);
        capture(&format!("agent-preview-{plans}-plans-card-12"), &rows);
        for n in 1..=plans {
            assert!(
                on_screen(&rows, &format!("plan p{n},")),
                "{plans}: {rows:#?}"
            );
        }
        assert_eq!(on_screen(&rows, "1 change:"), what, "{plans}: {rows:#?}");
        assert_eq!(on_screen(&rows, "Profiles"), whom, "{plans}: {rows:#?}");
        assert_eq!(on_screen(&rows, "Needs you"), why, "{plans}: {rows:#?}");
    }
    // Tight, the preview has no blank row; roomy, it has one.
    let at = |rows: &[String], text: &str| rows.iter().position(|row| row.contains(text)).unwrap();
    let tight = listed(&all[..2], Some(0), 80, 12);
    assert_eq!(
        at(&tight, "plan p2,") + 1,
        at(&tight, "1 change:"),
        "{tight:#?}"
    );
    let roomy = listed(&all[..1], Some(0), 80, 12);
    assert_eq!(
        at(&roomy, "plan p1,") + 2,
        at(&roomy, "1 change:"),
        "{roomy:#?}"
    );
}

/// A card of the real 120x40 leaf (16 rows) shows every line beside three
/// plans, and keeps the highlighted plan on screen among many.
#[test]
fn a_tall_card_shows_every_line_beside_three_plans() {
    let all: Vec<PendingPlan> = (1..=3).map(|n| counted(&format!("p{n}"), n)).collect();
    let rows = listed(&all, Some(2), 120, 16);
    capture("agent-preview-3-plans-card-16", &rows);
    for text in [
        "plan p1,",
        "plan p3,",
        "3 changes:",
        "Profiles",
        "Needs you",
    ] {
        assert!(on_screen(&rows, text), "{text}: {rows:#?}");
    }
    let many: Vec<PendingPlan> = (1..=12).map(|n| counted(&format!("p{n}"), 2)).collect();
    for selected in [0, 11] {
        let rows = listed(&many, Some(selected), 120, 16);
        assert!(
            on_screen(&rows, &format!("plan p{},", selected + 1)),
            "{rows:#?}"
        );
        assert!(on_screen(&rows, "2 changes:"), "{rows:#?}");
    }
}

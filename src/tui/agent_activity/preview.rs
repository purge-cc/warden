//! The short preview of the highlighted plan under the approvals list: what
//! it changes, whom it reaches and why it needs the operator, in up to
//! three lines read from the lines the daemon wrote. Display only: the
//! approval stays the dialog's.

use super::render::{shape, Shape, PROFILES, RECIPIENTS, WHY};
use super::UNREAD;
use crate::mcp::approval_wire::PendingPlan;
use crate::tui::text::terminal_safe;

/// The lines of the preview of `plan`, safe for a terminal and not yet cut
/// to a width. The lines are found by their fixed labels, which agent text
/// never starts a top-level line with; none is there when the daemon wrote
/// no such line.
pub(super) fn preview(plan: &PendingPlan) -> Vec<String> {
    let mut lines = vec![what(plan)];
    let pair = |label: &str| {
        plan.lines.iter().find_map(|line| match shape(line) {
            Shape::Pair(found) if found == label => line.get(label.len() + ": ".len()..),
            _ => None,
        })
    };
    let (profiles, recipients) = (pair(PROFILES), pair(RECIPIENTS));
    if profiles.is_some() || recipients.is_some() {
        lines.push(whom(profiles, recipients));
    }
    if let Some(reason) = reason(&plan.lines) {
        lines.push(format!("Needs you: {reason}"));
    }
    lines
        .iter()
        .map(|line| terminal_safe(line).into_owned())
        .collect()
}

/// The operation count and the first operation, or the point of a restore,
/// which has no count.
fn what(plan: &PendingPlan) -> String {
    let summary = plan.summary.as_str();
    if summary.is_empty() {
        return UNREAD.to_owned();
    }
    if summary.starts_with("Restore of ") {
        return summary.to_owned();
    }
    match plan.more {
        0 => format!("1 change: {summary}"),
        more => format!("{} changes: {summary} +{more} more", more.saturating_add(1)),
    }
}

/// The profiles the plan touches, then the recipients it reaches counted by
/// kind. The view writes `none.` for an empty list.
fn whom(profiles: Option<&str>, recipients: Option<&str>) -> String {
    let profiles = profiles.map(|list| match list {
        "none." => "No profiles".to_owned(),
        list => format!("Profiles {list}"),
    });
    let recipients = recipients.map(|list| match list {
        "none." => "no recipients".to_owned(),
        list => kinds(list),
    });
    let parts: Vec<String> = profiles.into_iter().chain(recipients).collect();
    parts.join(" \u{b7} ")
}

/// The kinds a recipient id can start with, with their words.
const KINDS: [(&str, &str, &str); 4] = [
    ("device:", "device", "devices"),
    ("group:", "group", "groups"),
    ("subnet:", "subnet", "subnets"),
    ("schedule:", "schedule", "schedules"),
];

/// The recipients of `list` (ids joined by `, `) as `2 devices, 1 group`.
fn kinds(list: &str) -> String {
    let ids: Vec<&str> = list.split(", ").collect();
    let mut parts = Vec::new();
    let mut counted = 0;
    for (prefix, one, many) in KINDS {
        let count = ids.iter().filter(|id| id.starts_with(prefix)).count();
        counted += count;
        match count {
            0 => {}
            1 => parts.push(format!("1 {one}")),
            n => parts.push(format!("{n} {many}")),
        }
    }
    let unknown = ids.contains(&"default:unknown-clients");
    match ids.len() - counted - usize::from(unknown) {
        0 => {}
        n => parts.push(format!("{n} other")),
    }
    if unknown {
        parts.push("unmapped clients".to_owned());
    }
    parts.join(", ")
}

/// The first reason under the heading of the reasons: an indented line
/// right after it, as the view writes them, without its bullet.
fn reason(lines: &[String]) -> Option<&str> {
    let mut lines = lines.iter();
    lines.find(|line| shape(line) == Shape::Heading(WHY))?;
    let line = lines
        .next()
        .filter(|line| shape(line) == Shape::Item)?
        .trim();
    Some(line.strip_prefix("\u{2022} ").unwrap_or(line))
}

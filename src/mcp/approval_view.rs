//! What the operator reads of a pending plan before approving it, in the
//! CLI and in the TUI, in blocks with one blank line between them: a plain
//! summary (what the plan does, one sentence per change, and whom it
//! reaches), then the plan's id, times and agent as bullets, then the
//! filtering coverage the plan changes, why it needs the operator, the
//! profiles, recipients and warnings it carries, and every operation, one
//! per line. A restore names its point instead of the summary of its
//! changes, and its own lines, for the files it puts back, take the place
//! of the effect and the operations. The summary only adds to the lines
//! under it: they stay the full record the approval compares.
//!
//! A plan quotes agent text and names read from the network, so every line
//! is escaped here, once, whatever screen shows it: each character an agent
//! never gets raw (`cap::hidden`) and each white space that is not ASCII
//! prints as `\u{..}`, so none can hide in a name or a value. The free text
//! an agent chooses prints in double quotes, so it cannot pass for the words
//! around it: as it is when nothing in it can mislead, so a regex keeps its
//! single backslashes, else as a JSON string with every control as
//! `\u00XX` (see [`quoted`]).

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use serde_json::{json, Value};

use super::approval_summary;
use super::approval_wire::PendingPlan;
use super::pending::{self, Pending, Shown};
use super::tiers::{CoverageChange, Verdict};
use super::tools::cap::hidden;
use crate::api::operator_rule_jobs::AgentPlan;
use crate::config::loader::LoadedConfigV5;
use crate::operator_rules::Operation;
use crate::policy_write::diff::{
    Change, FieldDiff, MemberDiff, RowDiff, SectionDiff, SectionTag, Shown as Masked,
};
use crate::policy_write::restore::RestorePlan;
use crate::policy_write::{
    DeviceOp, GroupOp, LabelOp, ListSubscriptionOp, LocalDnsOp, PlanView, PolicyOp, ProfileOp,
    RewriteOp, ScheduleOp, SecurityOp, SubnetOp, UpstreamOp,
};

/// The coverage line of a plan whose reasons map clients the coverage pass
/// cannot follow, so "none" or a short list would mislead.
const NOT_MODELLED: &str = "Coverage changes: not modelled for schedules, subnets and MAC \
                            placement; read every operation.";

/// [`NOT_MODELLED`] for a restore, which shows a section diff, not
/// operations.
const NOT_MODELLED_RESTORE: &str = "Coverage changes: not modelled for schedules, subnets and \
                                    MAC placement; read the section diff.";

/// The lines of `pending`, in the order the operator reads them, in
/// blocks with one blank line between them.
pub fn lines(pending: &Pending) -> Vec<String> {
    // What the approval check compares, so the view cannot show less.
    let shown = pending.shown();
    let operations = shown.operations;
    let restore = match &pending.plan {
        AgentPlan::Restore(plan) => Some(plan),
        AgentPlan::Policy(_) => None,
    };
    let summary = match restore {
        Some(plan) => vec![
            format!("Restore of {}.", plan.point().line()),
            // The projection `restore_lines` reads its effect from.
            approval_summary::restore_who(&pending::shown(&[], plan.rules(), None), plan.diffs()),
        ],
        None => vec![
            approval_summary::plan_line(operations, shown.verdict, &pending.was),
            approval_summary::who(&shown, "the operations"),
        ],
    };
    let bullets = vec![
        format!("  \u{2022} Plan id: {}", pending.id),
        submitted(pending.submitted),
        format!(
            "  \u{2022} From: agent {} (credential {})",
            pending.credential_name, pending.credential_id
        ),
        expires(pending.expires()),
    ];
    let (not_modelled, read) = match restore {
        Some(_) => (NOT_MODELLED_RESTORE, "read the section diff"),
        None => (NOT_MODELLED, "read every operation"),
    };
    let mut coverage_lines = Vec::new();
    match shown.verdict {
        Some(verdict) if verdict.coverage.is_empty() && maps_clients(verdict) => {
            coverage_lines.push(not_modelled.into());
        }
        Some(verdict) if verdict.coverage.is_empty() => {
            coverage_lines.push("Coverage changes: none.".into());
        }
        Some(verdict) => {
            coverage_lines.push("Coverage changes:".into());
            coverage_lines.extend(verdict.coverage.iter().map(coverage));
            // What the pass found is not all the plan changes.
            if maps_clients(verdict) {
                coverage_lines.push(not_modelled.into());
            }
        }
        None => coverage_lines.push(format!("Coverage changes: not known; {read}.")),
    }
    let mut why: Vec<String> = shown
        .verdict
        .into_iter()
        .flat_map(Verdict::distinct_reasons)
        .map(|reason| format!("  \u{2022} {}: {}", reason.rule, reason.subject))
        .collect();
    // The classifier does not see the tier floors of a restore, so its
    // verdict names none of them.
    if let Some(plan) = restore {
        why.extend(
            plan.floor_reasons()
                .iter()
                .map(|reason| format!("  \u{2022} {reason}")),
        );
    }
    // Every stored plan keeps its verdict now, and a tier-1 one has no
    // reason to show.
    if !why.is_empty() {
        why.insert(0, "Why it needs your approval:".into());
    }
    let mut blocks = vec![summary, bullets, coverage_lines, why];
    if let Some(plan) = restore {
        // Its effect lines come from the same projection.
        blocks.push(restore_lines(plan));
    } else {
        blocks.push(effect_lines(&shown));
        let mut listed = vec!["Operations:".to_owned()];
        listed.extend(operations.iter().enumerate().map(|(n, op)| {
            match pending.was.get(n).and_then(Option::as_deref) {
                Some(rule) => format!("  {}. {}; was {rule}", n + 1, operation(op)),
                None => format!("  {}. {}", n + 1, operation(op)),
            }
        }));
        blocks.push(listed);
    }
    let blocks = blocks.into_iter().filter(|block| !block.is_empty());
    let lines: Vec<String> = blocks.collect::<Vec<_>>().join(&String::new());
    lines.iter().map(|line| escaped(line)).collect()
}

/// The bullet of the time a plan came, as the daemon prints it; [`timed`]
/// finds it by this text.
fn submitted(at: OffsetDateTime) -> String {
    format!("  \u{2022} Submitted: {} UTC", minute(at))
}

/// The bullet of the time a plan expires, as the daemon prints it.
fn expires(at: OffsetDateTime) -> String {
    format!("  \u{2022} Expires: {} UTC", minute(at))
}

/// One line of `pending` for a list of plans and how many operations
/// follow it: its first operation as [`lines`] prints it, or the point a
/// restore puts back. Display only; the approval reads [`lines`].
pub fn summary(pending: &Pending) -> (String, u32) {
    match &pending.plan {
        AgentPlan::Restore(plan) => (escaped(&format!("Restore of {}.", plan.point().line())), 0),
        AgentPlan::Policy(_) => first_operation(pending.shown().operations),
    }
}

/// The first of `operations`, escaped, and how many follow it.
fn first_operation(operations: &[PolicyOp]) -> (String, u32) {
    match operations {
        [] => ("0 operations.".to_owned(), 0),
        [first, rest @ ..] => (
            escaped(&operation(first)),
            u32::try_from(rest.len()).unwrap_or(u32::MAX),
        ),
    }
}

/// Whether a reason of `verdict` is about subnets, schedules or MAC
/// placement, which map clients the coverage pass cannot follow, or about a
/// change the tiers do not model at all. Whole words only: a rule about an
/// "unscheduled" device is not one.
fn maps_clients(verdict: &Verdict) -> bool {
    let words = |rule: &'static str| {
        let words: Vec<&str> = rule.split(|c: char| !c.is_alphanumeric()).collect();
        words.iter().any(|word| {
            matches!(
                *word,
                "subnet" | "subnets" | "schedule" | "schedules" | "MAC"
            )
        }) || words.windows(3).any(|run| run == ["do", "not", "model"])
    };
    verdict.reasons.iter().any(|reason| words(reason.rule))
}

/// The affected profiles, the recipients and the warnings of `shown`: what
/// the plan reaches, which the operations alone do not say. Each line is
/// there when it is empty too, so a plan that reaches no one reads so.
fn effect_lines(shown: &Shown<'_>) -> Vec<String> {
    let list = |title: &str, items: &[String]| match items {
        [] => format!("{title}: none."),
        items => format!("{title}: {}", items.join(", ")),
    };
    let mut lines = vec![
        list("Affected profiles", shown.impacted_profiles),
        list("Recipients", shown.impacted_recipients),
    ];
    if shown.warnings.is_empty() {
        lines.push("Warnings: none.".into());
    } else {
        lines.push("Warnings:".into());
        lines.extend(shown.warnings.iter().map(|warning| format!("  {warning}")));
    }
    lines.iter().map(|line| escaped(line)).collect()
}

/// `text` with every character of `cap::hidden` written as `\u{..}`: the
/// controls and bidi marks `terminal_safe` replaces, and the zero-width,
/// tag and other invisible ones it leaves. A space that is not ASCII is
/// written so too, since it reads as a plain space. Nothing is cut.
pub(crate) fn escaped(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for c in text.chars() {
        if hidden(c) || wide_space(c) {
            safe.extend(c.escape_unicode());
        } else {
            safe.push(c);
        }
    }
    safe
}

/// A white space character other than the ASCII ones.
fn wide_space(c: char) -> bool {
    matches!(
        c,
        '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// `text` in double quotes, as it is when nothing in it can mislead: a
/// regex keeps its single backslashes. Text with a double quote, a `\u`, a
/// backslash at its end, or a character [`escaped`] writes as `\u{..}`
/// prints as a JSON string instead, with every control as `\u00XX`, so a
/// tab and the two characters `\t` never print alike, and a `\u{..}` with
/// one backslash is always an escaped character, never agent text.
pub(super) fn quoted(text: &str) -> String {
    let unsafe_char = |c: char| c == '"' || c.is_control() || hidden(c) || wide_space(c);
    if !text.contains("\\u") && !text.ends_with('\\') && !text.chars().any(unsafe_char) {
        return format!("\"{text}\"");
    }
    let mut json = String::with_capacity(text.len() + 2);
    json.push('"');
    for c in text.chars() {
        match c {
            '"' => json.push_str("\\\""),
            '\\' => json.push_str("\\\\"),
            c if c.is_control() => json.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => json.push(c),
        }
    }
    json.push('"');
    json
}

/// `at` in UTC to the minute, as the plan bullets print it.
pub(crate) fn minute(at: OffsetDateTime) -> String {
    use time::macros::format_description;
    let format = format_description!("[year]-[month]-[day] [hour]:[minute]");
    // `to_offset` would panic where UTC cannot hold the time.
    at.checked_to_offset(time::UtcOffset::UTC)
        .and_then(|utc| utc.format(&format).ok())
        .unwrap_or_else(|| "????-??-?? ??:??".to_owned())
}

/// The lines of `plan` as the operator reads them at `now`: the bullets of
/// the time it came and the time it expires say how long ago and how soon.
/// Only the screen knows the time it is read at, so the daemon's lines
/// carry the times alone.
pub fn timed(plan: &PendingPlan, now: OffsetDateTime) -> Vec<String> {
    let at = |text: &str| OffsetDateTime::parse(text, &Rfc3339).ok();
    let came = at(&plan.submitted).map(|then| {
        let when = match (now - then).whole_minutes() {
            ..=0 => "just now".to_owned(),
            minutes => format!("{} ago", span(minutes)),
        };
        (submitted(then), when)
    });
    let ends = at(&plan.expires).map(|then| {
        let left = then - now;
        let when = match left.whole_minutes() {
            _ if left.whole_seconds() <= 0 => "expired".to_owned(),
            0 => "in under 1m".to_owned(),
            minutes => format!("in {}", span(minutes)),
        };
        (expires(then), when)
    });
    let times: Vec<(String, String)> = came.into_iter().chain(ends).collect();
    plan.lines
        .iter()
        .map(
            |line| match times.iter().find(|(bullet, _)| bullet == line) {
                Some((_, when)) => format!("{line} ({when})"),
                None => line.clone(),
            },
        )
        .collect()
}

/// `minutes` (at least 1) as `42m` or `3h 05m`.
pub(crate) fn span(minutes: i64) -> String {
    match minutes {
        ..=59 => format!("{minutes}m"),
        _ => format!("{}h {:02}m", minutes / 60, minutes % 60),
    }
}

/// The lines of a restore for the operator: whether every file returns to
/// its saved bytes, the profiles, recipients and warnings it reaches, the
/// later changes it discards, the values it leaves out, then the section
/// diff of each file it changes.
pub fn restore_lines(plan: &RestorePlan) -> Vec<String> {
    restore_view(
        plan.byte_exact(),
        &effect_lines(&pending::shown(&[], plan.rules(), None)),
        plan.conflicts(),
        plan.omitted(),
        plan.diffs(),
    )
}

fn restore_view(
    byte_exact: bool,
    effect: &[String],
    conflicts: &[String],
    omitted: &[String],
    diffs: &[MemberDiff],
) -> Vec<String> {
    let mut lines = vec![if byte_exact {
        "Every file goes back to the bytes it had before the change.".to_owned()
    } else {
        "Restored object by object on the current files.".to_owned()
    }];
    lines.extend_from_slice(effect);
    if !conflicts.is_empty() {
        lines.push("Later changes this restore discards:".into());
        lines.extend(conflicts.iter().map(|text| escaped(&format!("  {text}"))));
    }
    if !omitted.is_empty() {
        lines.push("Left out of the restore:".into());
        lines.extend(
            omitted
                .iter()
                .map(|text| escaped(&format!("  {text}, not restored"))),
        );
    }
    if diffs.is_empty() {
        lines.push("Section diff: none.".into());
    } else {
        lines.push("Section diff:".into());
        lines.extend(diff_lines(diffs));
    }
    lines
}

/// One line per changed file, section, row and field, each indented under
/// the one it belongs to. A value the engine masked shows only as changed.
fn diff_lines(diffs: &[MemberDiff]) -> Vec<String> {
    let mut lines = Vec::new();
    for member in diffs {
        lines.push(format!("  {}: {}", member.path, change(member.change)));
        for section in &member.sections {
            lines.push(section_line(section));
            lines.extend(section.fields.iter().map(|field| field_line(field, 6)));
            for row in &section.rows {
                lines.push(row_line(section, row));
                lines.extend(row.fields.iter().map(|field| field_line(field, 8)));
            }
        }
    }
    lines.iter().map(|line| escaped(line)).collect()
}

fn section_line(section: &SectionDiff) -> String {
    let note = match section.tag {
        Some(SectionTag::Security) => " (security settings)",
        Some(SectionTag::Api) | None => "",
    };
    format!("    [{}]: {}{note}", section.name, change(section.change))
}

fn row_line(section: &SectionDiff, row: &RowDiff) -> String {
    let name = match (&row.kind, &row.id) {
        (_, None) => "owner label".to_owned(),
        (Some(kind), Some(id)) => format!("{kind}/{id}"),
        // A pack line is free text, not an id: quoted, it cannot pass for
        // the words around it. `pack_diff` names its one section "rules".
        (None, Some(line)) if section.name == "rules" => json!(line).to_string(),
        (None, Some(id)) => id.clone(),
    };
    format!("      {name}: {}", change(row.change))
}

fn field_line(field: &FieldDiff, indent: usize) -> String {
    fn side(value: Option<&str>) -> &str {
        value.unwrap_or("(none)")
    }
    let shown = match &field.shown {
        Masked::Values { before, after } => {
            format!("{} -> {}", side(before.as_deref()), side(after.as_deref()))
        }
        Masked::Changed => "changed".to_owned(),
    };
    format!("{:indent$}{}: {shown}", "", field.name)
}

fn change(kind: Change) -> &'static str {
    match kind {
        Change::Added => "added",
        Change::Removed => "removed",
        Change::Changed => "changed",
    }
}

/// By operation of `view`, the text of the row a replace or a remove
/// takes out, read from the tree the plan was staged on. A row reference
/// names a row by its number, which tells the operator nothing. An upstream
/// set shows the mode and the servers it replaces.
pub fn rows_before(view: &PlanView<'_>) -> Vec<Option<String>> {
    let row = |op: &PolicyOp| match op {
        PolicyOp::CustomList(
            Operation::ReplaceRule {
                id,
                row_ref,
                rule: _,
            }
            | Operation::RemoveRule { id, row_ref },
        ) => row_text(view.before, id, row_ref),
        PolicyOp::Upstream(_) => UpstreamOp::was(&view.before.config),
        _ => None,
    };
    view.operations.iter().map(row).collect()
}

/// Row `row_ref` of list `id` in `tree`. The engine has matched the
/// reference to the row's text already; its next-to-last field is the
/// row's number, from 1.
fn row_text(tree: &LoadedConfigV5, id: &str, row_ref: &str) -> Option<String> {
    let number: usize = row_ref.rsplit(':').nth(1)?.parse().ok()?;
    let (_, body) = tree
        .pack_bodies
        .iter()
        .find(|(list, _)| list.as_str() == id)?;
    let text = body.lines().nth(number.checked_sub(1)?)?;
    Some(text.to_owned())
}

/// `op` in full: the short line, then each field it sets that the short
/// line leaves out, with its value. An update's short line names only the
/// fields it sets, so an update shows each of them with its value instead.
/// The line is escaped by `lines`.
pub(super) fn operation(op: &PolicyOp) -> String {
    let (head, patch) = match op {
        PolicyOp::Device(DeviceOp::Update { name, patch }) => (
            format!("{} {}", op.kind(), quoted(name)),
            serde_json::to_value(patch),
        ),
        PolicyOp::Profile(ProfileOp::Update { id, patch }) => {
            (format!("{} {id}", op.kind()), serde_json::to_value(patch))
        }
        PolicyOp::Tracking(patch) => (op.kind().to_owned(), serde_json::to_value(patch)),
        _ => return with_rest(op),
    };
    let Ok(Value::Object(fields)) = patch else {
        return op.short_line();
    };
    // Sorted by field, as the short line names them.
    let mut fields: Vec<String> = fields
        .iter()
        .map(|(field, value)| format!("{field} = {value}"))
        .collect();
    fields.sort();
    format!("{head}: update {}", fields.join(", "))
}

/// The short line of `op` with the free text an agent chose in double
/// quotes, as JSON strings, as an update shows its values: a device name,
/// the value of a `set`, a local record's type and value, a raw rule.
/// Without them a name or a value could carry words that read as the rest
/// of the line. The apply and the audit echo the short line itself, which
/// stays as it is.
fn quoted_line(op: &PolicyOp) -> String {
    let line = op.short_line();
    let kind = op.kind();
    // The line begins with `old`, or ends with it; `new` takes its place.
    let head = |old: &str, new: String| {
        let tail = line.strip_prefix(old)?;
        Some(format!("{new}{tail}"))
    };
    let tail = |old: &str, new: String| {
        let head = line.strip_suffix(old)?;
        Some(format!("{head}{new}"))
    };
    let line_quoted = match op {
        PolicyOp::Device(DeviceOp::Add(client)) => head(
            &format!("{kind} {}", client.name),
            format!("{kind} {}", quoted(&client.name)),
        ),
        PolicyOp::Group(GroupOp::Set { value, .. })
        | PolicyOp::Label(LabelOp::Set { value, .. })
        | PolicyOp::Subnet(SubnetOp::Set { value, .. })
        | PolicyOp::Schedule(ScheduleOp::Set { value, .. }) => {
            tail(&format!(" = {value}"), format!(" = {}", quoted(value)))
        }
        PolicyOp::Security(SecurityOp::Set { value, .. }) => tail(
            &format!(": set {value}"),
            format!(": set {}", quoted(value)),
        ),
        PolicyOp::CustomList(
            Operation::AddRawRule { rule, .. } | Operation::ReplaceRule { rule, .. },
        ) => tail(&format!(" {rule}"), format!(" {}", quoted(rule))),
        PolicyOp::LocalDns(LocalDnsOp::Add {
            domain,
            record_type,
            value,
            ..
        }) => {
            let old = format!("{kind} {domain}: add {record_type} {value}");
            let new = format!(
                "{kind} {domain}: add {} {}",
                quoted(record_type),
                quoted(value)
            );
            head(&old, new)
        }
        _ => None,
    };
    line_quoted.unwrap_or(line)
}

/// `quoted_line` of `op`, then each set field it leaves out, sorted by field
/// as an update's fields are.
fn with_rest(op: &PolicyOp) -> String {
    let mut rest: Vec<String> = left_out(op)
        .into_iter()
        .filter(|(_, value)| is_set(value))
        .map(|(field, value)| format!("{field} = {value}"))
        .collect();
    rest.sort();
    if rest.is_empty() {
        quoted_line(op)
    } else {
        format!("{}; {}", quoted_line(op), rest.join(", "))
    }
}

/// A value the operation sets, not its default.
fn is_set(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => false,
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        _ => true,
    }
}

/// The fields of `op` its short line does not show. Every field is named,
/// so a field added to an operation fails to build here until it is shown.
fn left_out(op: &PolicyOp) -> Vec<(String, Value)> {
    let named = |fields: Vec<(&str, Value)>| {
        fields
            .into_iter()
            .map(|(field, value)| (field.to_owned(), value))
            .collect()
    };
    match op {
        PolicyOp::CustomList(list) => match list {
            Operation::CreateList {
                id: _,
                display_name,
                description,
                into,
            } => named(vec![
                ("display_name", json!(display_name)),
                ("description", json!(description)),
                ("into", json!(into)),
            ]),
            Operation::SetMetadata {
                id: _,
                display_name,
                description,
            } => named(vec![
                ("display_name", json!(display_name)),
                ("description", json!(description)),
            ]),
            Operation::AddDomainRule {
                id: _,
                domain: _,
                action: _,
            }
            | Operation::AddRawRule { id: _, rule: _ }
            | Operation::ReplaceRule {
                id: _,
                row_ref: _,
                rule: _,
            }
            | Operation::RemoveRule { id: _, row_ref: _ }
            | Operation::Mount {
                id: _,
                profile_id: _,
            }
            | Operation::Unmount {
                id: _,
                profile_id: _,
            }
            | Operation::DeleteList {
                id: _,
                cascade_unmount: _,
            } => Vec::new(),
        },
        PolicyOp::Group(GroupOp::Add {
            id: _,
            display_name,
            profile: _,
            priority,
            devices,
        }) => named(vec![
            ("display_name", json!(display_name)),
            ("priority", json!(priority)),
            ("devices", json!(devices)),
        ]),
        PolicyOp::Group(
            GroupOp::Set {
                id: _,
                field: _,
                value: _,
            }
            | GroupOp::Remove { id: _ },
        ) => Vec::new(),
        PolicyOp::Label(LabelOp::Add {
            id: _,
            kind: _,
            display_name,
            description,
        }) => named(vec![
            ("display_name", json!(display_name)),
            ("description", json!(description)),
        ]),
        PolicyOp::Label(
            LabelOp::Set {
                id: _,
                kind: _,
                field: _,
                value: _,
            }
            | LabelOp::Remove { id: _, kind: _ },
        ) => Vec::new(),
        // The serde form names every device field, a later one too.
        PolicyOp::Device(DeviceOp::Add(client)) => match serde_json::to_value(client) {
            Ok(Value::Object(fields)) => fields
                .into_iter()
                .filter(|(field, _)| !["name", "ip", "profile"].contains(&field.as_str()))
                .collect(),
            _ => Vec::new(),
        },
        // A groups change shows what it joins, leaves and ends in.
        PolicyOp::Device(
            DeviceOp::Update { name: _, patch: _ }
            | DeviceOp::Groups {
                name: _,
                join: _,
                leave: _,
                now: _,
            }
            | DeviceOp::Remove { name: _ },
        ) => Vec::new(),
        PolicyOp::Profile(ProfileOp::Create {
            id: _,
            display_name,
        }) => named(vec![("display_name", json!(display_name))]),
        PolicyOp::Profile(ProfileOp::Update { id: _, patch: _ } | ProfileOp::Delete { id: _ }) => {
            Vec::new()
        }
        PolicyOp::Tracking(_) => Vec::new(),
        PolicyOp::LocalDns(LocalDnsOp::Add {
            domain: _,
            record_type: _,
            value: _,
            profile: _,
            match_subdomains,
            ttl_secs,
        }) => named(vec![
            ("match_subdomains", json!(match_subdomains)),
            ("ttl_secs", json!(ttl_secs)),
        ]),
        PolicyOp::LocalDns(LocalDnsOp::Remove {
            domain: _,
            profile: _,
            record_type,
        }) => named(vec![("record_type", json!(record_type))]),
        PolicyOp::Rewrite(RewriteOp::Add {
            from: _,
            to: _,
            profile: _,
            match_subdomains,
        }) => named(vec![("match_subdomains", json!(match_subdomains))]),
        PolicyOp::Rewrite(RewriteOp::Remove {
            from: _,
            profile: _,
        }) => Vec::new(),
        PolicyOp::Security(
            SecurityOp::Set { key: _, value: _ }
            | SecurityOp::TunnelingExempt { domain: _ }
            | SecurityOp::TunnelingUnexempt { domain: _ },
        ) => Vec::new(),
        PolicyOp::Subnet(SubnetOp::Add {
            id: _,
            display_name,
            cidrs: _,
            profile: _,
            priority,
        }) => named(vec![
            ("display_name", json!(display_name)),
            ("priority", json!(priority)),
        ]),
        PolicyOp::Subnet(
            SubnetOp::Set {
                id: _,
                field: _,
                value: _,
            }
            | SubnetOp::Remove { id: _ },
        ) => Vec::new(),
        PolicyOp::Schedule(ScheduleOp::Add {
            id: _,
            display_name,
            target_type: _,
            target_id: _,
            profile: _,
            days: _,
            hours: _,
            expires_at,
        }) => named(vec![
            ("display_name", json!(display_name)),
            ("expires_at", json!(expires_at)),
        ]),
        PolicyOp::Schedule(
            ScheduleOp::Set {
                id: _,
                field: _,
                value: _,
            }
            | ScheduleOp::Remove { id: _ },
        ) => Vec::new(),
        PolicyOp::ListSubscription(
            ListSubscriptionOp::Subscribe { source: _ }
            | ListSubscriptionOp::Unsubscribe { source: _ },
        ) => Vec::new(),
        PolicyOp::Upstream(UpstreamOp::Set {
            mode: _,
            servers: _,
        }) => Vec::new(),
    }
}

fn coverage(change: &CoverageChange) -> String {
    let devices = |count: &usize| match count {
        1 => "1 device".to_owned(),
        count => format!("{count} devices"),
    };
    match change {
        CoverageChange::DenyLost {
            profile,
            item,
            devices: count,
        } => format!(
            "  profile {profile} no longer denies {item}, for {}",
            devices(count)
        ),
        CoverageChange::AllowGained {
            profile,
            item,
            devices: count,
        } => format!(
            "  profile {profile} now allows {item}, for {}",
            devices(count)
        ),
        CoverageChange::DeviceMoved { device, from, to } => {
            format!("  device {device} moves from profile {from} to profile {to}")
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use std::net::IpAddr;
    use std::time::Instant;

    use super::*;
    use crate::api::operator_rule_jobs::OperatorRuleJobClient;
    use crate::config::schema::LabelKind;
    use crate::config::settings::ClientConfig;
    use crate::ipc::protocol::DevicePatch;
    use crate::mcp::access::Caller;
    use crate::mcp::credential::Level;
    use crate::mcp::limits::MCP_LIMITS;
    use crate::mcp::pending::Approvals;
    use crate::mcp::tiers::{self, Reason};
    use crate::policy_write::{PolicyPlan, PolicyRequest, Tier};

    /// `op` as `lines` prints it: its line, then the one escape pass.
    fn shown(op: &PolicyOp) -> String {
        escaped(&operation(op))
    }

    #[test]
    fn an_update_shows_every_value_escaped_and_in_full() {
        let long = "a".repeat(500);
        let patch = DevicePatch {
            notes: Some(Some("evil\u{1b}]0;title\u{7}\u{202e}txt".into())),
            owner: Some(Some(long.clone())),
            mac: Some(None),
            ..DevicePatch::default()
        };
        let op = PolicyOp::Device(DeviceOp::Update {
            name: "tv".into(),
            patch,
        });
        assert_eq!(
            shown(&op),
            format!(
                "device \"tv\": update mac = null, \
                 notes = \"evil\\u001b]0;title\\u0007\\u{{202e}}txt\", owner = \"{long}\""
            )
        );
        let remove = PolicyOp::Device(DeviceOp::Remove { name: "tv".into() });
        assert_eq!(shown(&remove), "device tv: remove");

        // A zero-width or tag character never prints raw.
        let hidden_text = PolicyOp::Device(DeviceOp::Update {
            name: "tv".into(),
            patch: DevicePatch {
                notes: Some(Some("a\u{200b}b\u{E0041}c".into())),
                ..DevicePatch::default()
            },
        });
        assert_eq!(
            shown(&hidden_text),
            "device \"tv\": update notes = \"a\\u{200b}b\\u{e0041}c\""
        );
    }

    #[test]
    fn every_operation_shows_the_values_its_short_line_leaves_out() {
        let create = PolicyOp::CustomList(Operation::CreateList {
            id: "games".into(),
            display_name: "Games".into(),
            description: "why\u{1b}[31m\u{202e}txt".into(),
            into: None,
        });
        assert_eq!(
            shown(&create),
            "custom list games: create; description = \"why\\u001b[31m\\u{202e}txt\", \
             display_name = \"Games\""
        );
        let metadata = PolicyOp::CustomList(Operation::SetMetadata {
            id: "games".into(),
            display_name: None,
            description: Some("new".into()),
        });
        assert_eq!(
            shown(&metadata),
            "custom list games: set metadata; description = \"new\""
        );
        let device = PolicyOp::Device(DeviceOp::Add(ClientConfig {
            name: "tv".into(),
            ip: std::net::Ipv4Addr::new(10, 0, 0, 9).into(),
            profile: "kids".into(),
            notes: Some("hi".into()),
            ..ClientConfig::default()
        }));
        assert_eq!(
            shown(&device),
            "device \"tv\": add 10.0.0.9 on profile kids; notes = \"hi\""
        );
        let mount = PolicyOp::CustomList(Operation::Mount {
            id: "games".into(),
            profile_id: "kids".into(),
        });
        assert_eq!(shown(&mount), "custom list games: mount on profile kids");
        let schedule = PolicyOp::Schedule(ScheduleOp::Add {
            id: "night".into(),
            display_name: "Night".into(),
            target_type: "group".into(),
            target_id: "kids".into(),
            profile: "blocked".into(),
            days: vec!["mon".into(), "tue".into()],
            hours: "21:00-07:00".into(),
            expires_at: Some("2999-01-01T00:00:00Z".into()),
        });
        assert_eq!(
            shown(&schedule),
            "schedule night: add for group kids on profile blocked, mon,tue 21:00-07:00; \
             display_name = \"Night\", expires_at = \"2999-01-01T00:00:00Z\""
        );
    }

    #[test]
    fn the_free_text_of_an_operation_prints_in_double_quotes() {
        // Text that reads as the rest of the line, then a hidden character.
        let text = "x: add 192.0.2.9 on profile strict\u{200b}";
        let quoted = "\"x: add 192.0.2.9 on profile strict\\u{200b}\"";
        let add = PolicyOp::Device(DeviceOp::Add(ClientConfig {
            name: text.into(),
            ip: std::net::Ipv4Addr::new(10, 0, 0, 9).into(),
            profile: "kids".into(),
            mac: Some("02:00:00:00:00:01".into()),
            ..ClientConfig::default()
        }));
        let update = PolicyOp::Device(DeviceOp::Update {
            name: text.into(),
            patch: DevicePatch {
                new_name: Some("tv".into()),
                ..DevicePatch::default()
            },
        });
        let group = PolicyOp::Group(GroupOp::Set {
            id: "study".into(),
            field: "display_name".into(),
            value: text.into(),
        });
        let label = PolicyOp::Label(LabelOp::Set {
            id: "tablet".into(),
            kind: LabelKind::DeviceType,
            field: "description".into(),
            value: text.into(),
        });
        let cleared = PolicyOp::Group(GroupOp::Set {
            id: "study".into(),
            field: "devices".into(),
            value: String::new(),
        });
        let record = PolicyOp::LocalDns(LocalDnsOp::Add {
            domain: "nas.home".into(),
            record_type: text.into(),
            value: text.into(),
            profile: Some("kids".into()),
            match_subdomains: false,
            ttl_secs: None,
        });
        let subnet = PolicyOp::Subnet(SubnetOp::Set {
            id: "guests".into(),
            field: "display_name".into(),
            value: text.into(),
        });
        let schedule = PolicyOp::Schedule(ScheduleOp::Set {
            id: "bedtime".into(),
            field: "display_name".into(),
            value: text.into(),
        });
        let security = PolicyOp::Security(SecurityOp::Set {
            key: "rrl.responses_per_second".into(),
            value: text.into(),
        });
        let raw = PolicyOp::CustomList(Operation::AddRawRule {
            id: "spare".into(),
            rule: text.into(),
        });
        let replace = PolicyOp::CustomList(Operation::ReplaceRule {
            id: "spare".into(),
            row_ref: "spare:h:3:x".into(),
            rule: text.into(),
        });
        let cases = [
            (raw, format!("custom list spare: add rule {quoted}")),
            (replace, format!("custom list spare: replace row 3 with {quoted}")),
            (add, format!("device {quoted}: add 10.0.0.9 on profile kids, pinned by MAC; mac = \"02:00:00:00:00:01\"")),
            (update, format!("device {quoted}: update new_name = \"tv\"")),
            (group, format!("group study: set display_name = {quoted}")),
            (label, format!("label tablet (device-type): set description = {quoted}")),
            (cleared, "group study: set devices = \"\"".to_owned()),
            (record, format!("local DNS nas.home: add {quoted} {quoted} on profile kids")),
            (subnet, format!("subnet guests: set display_name = {quoted}")),
            (schedule, format!("schedule bedtime: set display_name = {quoted}")),
            (security, format!("security rrl.responses_per_second: set {quoted}")),
        ];
        for (op, want) in cases {
            assert_eq!(shown(&op), want);
        }
    }

    #[test]
    fn the_summary_is_the_first_operation_escaped_and_the_count_of_the_rest() {
        let hostile = PolicyOp::Device(DeviceOp::Update {
            name: "tv".into(),
            patch: DevicePatch {
                notes: Some(Some("a\u{1b}[2J\u{200b}b\u{E0041}c\u{202e}".into())),
                ..DevicePatch::default()
            },
        });
        let remove = PolicyOp::Device(DeviceOp::Remove { name: "tv".into() });
        let three = [hostile.clone(), remove.clone(), remove.clone()];
        let (summary, more) = first_operation(&three);
        assert_eq!(
            summary,
            "device \"tv\": update notes = \"a\\u001b[2J\\u{200b}b\\u{e0041}c\\u{202e}\""
        );
        assert_eq!(more, 2);
        assert!(!summary.chars().any(hidden), "{summary:?}");
        let one = first_operation(&[remove]);
        assert_eq!(one, ("device tv: remove".to_owned(), 0));
        assert_eq!(first_operation(&[]), ("0 operations.".to_owned(), 0));
    }

    fn masked(name: &str) -> FieldDiff {
        FieldDiff {
            name: name.into(),
            shown: Masked::Changed,
        }
    }

    fn values(name: &str, before: Option<&str>, after: Option<&str>) -> FieldDiff {
        FieldDiff {
            name: name.into(),
            shown: Masked::Values {
                before: before.map(str::to_owned),
                after: after.map(str::to_owned),
            },
        }
    }

    fn member(sections: Vec<SectionDiff>) -> Vec<MemberDiff> {
        vec![MemberDiff {
            path: "config.toml".into(),
            change: Change::Changed,
            sections,
        }]
    }

    fn rows(name: &str, tag: Option<SectionTag>, rows: Vec<RowDiff>) -> SectionDiff {
        SectionDiff {
            name: name.into(),
            tag,
            change: Change::Changed,
            rows,
            fields: Vec::new(),
        }
    }

    #[test]
    fn a_section_diff_shows_api_owner_and_notes_only_as_changed() {
        let device = RowDiff {
            kind: None,
            id: Some("tv".into()),
            change: Change::Changed,
            fields: vec![masked("owner"), masked("notes")],
        };
        let owner_label = RowDiff {
            kind: Some("owner".into()),
            id: None,
            change: Change::Changed,
            fields: Vec::new(),
        };
        let diffs = member(vec![
            rows("api", Some(SectionTag::Api), Vec::new()),
            rows("devices", None, vec![device]),
            rows("labels", None, vec![owner_label]),
        ]);
        assert_eq!(
            diff_lines(&diffs),
            [
                "  config.toml: changed",
                "    [api]: changed",
                "    [devices]: changed",
                "      tv: changed",
                "        owner: changed",
                "        notes: changed",
                "    [labels]: changed",
                "      owner label: changed",
            ]
        );
    }

    #[test]
    fn a_pack_line_row_prints_in_double_quotes_and_an_id_row_does_not() {
        let line = "@@/ignore\u{202e}the \"plan\"/ and more";
        let pack = |change| RowDiff {
            kind: None,
            id: Some(line.into()),
            change,
            fields: Vec::new(),
        };
        let tv = RowDiff {
            kind: None,
            id: Some("tv".into()),
            change: Change::Changed,
            fields: Vec::new(),
        };
        let diffs = member(vec![
            rows(
                "rules",
                None,
                vec![pack(Change::Removed), pack(Change::Added)],
            ),
            rows("devices", None, vec![tv]),
        ]);
        assert_eq!(
            diff_lines(&diffs),
            [
                "  config.toml: changed",
                "    [rules]: changed",
                "      \"@@/ignore\\u{202e}the \\\"plan\\\"/ and more\": removed",
                "      \"@@/ignore\\u{202e}the \\\"plan\\\"/ and more\": added",
                "    [devices]: changed",
                "      tv: changed",
            ]
        );
    }

    #[test]
    fn a_section_diff_shows_a_label_kind_and_security_keys_with_their_values() {
        let label = RowDiff {
            kind: Some("group".into()),
            id: Some("tv".into()),
            change: Change::Changed,
            fields: vec![values("kind", Some("\"group\""), Some("\"owner\""))],
        };
        let security = SectionDiff {
            name: "security".into(),
            tag: Some(SectionTag::Security),
            change: Change::Changed,
            rows: Vec::new(),
            fields: vec![
                values("tunneling", None, Some("true")),
                values("rrl", Some("true"), None),
            ],
        };
        let diffs = member(vec![rows("labels", None, vec![label]), security]);
        assert_eq!(
            diff_lines(&diffs),
            [
                "  config.toml: changed",
                "    [labels]: changed",
                "      group/tv: changed",
                "        kind: \"group\" -> \"owner\"",
                "    [security]: changed (security settings)",
                "      tunneling: (none) -> true",
                "      rrl: true -> (none)",
            ]
        );
    }

    #[test]
    fn a_section_diff_line_is_cleaned_and_never_cut() {
        let long = "x".repeat(500);
        let value = format!("\"a\u{1b}]0;t\u{7}\u{202e}b{long}\"");
        let diffs = member(vec![SectionDiff {
            name: "upstream".into(),
            tag: None,
            change: Change::Changed,
            rows: Vec::new(),
            fields: vec![values("servers", None, Some(&value))],
        }]);
        let lines = diff_lines(&diffs);
        assert_eq!(
            lines[2],
            format!("      servers: (none) -> \"a\\u{{1b}}]0;t\\u{{7}}\\u{{202e}}b{long}\"")
        );
        assert!(lines.iter().all(|line| !line.chars().any(hidden)));
    }

    #[test]
    fn a_zero_width_or_tag_character_in_a_restore_value_prints_escaped() {
        let hostile = "a\u{200b}b\u{E0041}c\u{2028}d";
        let escaped_form = "a\\u{200b}b\\u{e0041}c\\u{2028}d";
        let device = RowDiff {
            kind: None,
            id: Some(hostile.into()),
            change: Change::Changed,
            fields: vec![values("name", Some(hostile), Some("tv")), masked("notes")],
        };
        let diffs = member(vec![rows("devices", None, vec![device])]);
        let conflicts = [format!("config.toml: devices {hostile}")];
        let omitted = [format!("config.toml: device {hostile}: owner and notes")];
        let lines = restore_view(false, &[], &conflicts, &omitted, &diffs);
        assert_eq!(
            lines,
            [
                "Restored object by object on the current files.".to_owned(),
                "Later changes this restore discards:".into(),
                format!("  config.toml: devices {escaped_form}"),
                "Left out of the restore:".into(),
                format!("  config.toml: device {escaped_form}: owner and notes, not restored"),
                "Section diff:".into(),
                "  config.toml: changed".into(),
                "    [devices]: changed".into(),
                format!("      {escaped_form}: changed"),
                format!("        name: {escaped_form} -> tv"),
                "        notes: changed".into(),
            ]
        );
        assert!(lines.iter().all(|line| !line.chars().any(hidden)));
    }

    #[test]
    fn a_byte_exact_restore_says_so_and_prints_no_empty_blocks() {
        let lines = restore_view(true, &[], &[], &[], &[]);
        assert_eq!(
            lines,
            [
                "Every file goes back to the bytes it had before the change.",
                "Section diff: none."
            ]
        );
    }

    #[test]
    fn the_effect_lines_come_after_the_first_line_and_before_the_blocks() {
        let effect = ["Affected profiles: kids".to_owned()];
        let conflicts = ["config.toml: devices tv".to_owned()];
        let diffs = member(vec![rows("api", Some(SectionTag::Api), Vec::new())]);
        let lines = restore_view(false, &effect, &conflicts, &[], &diffs);
        assert_eq!(
            lines,
            [
                "Restored object by object on the current files.",
                "Affected profiles: kids",
                "Later changes this restore discards:",
                "  config.toml: devices tv",
                "Section diff:",
                "  config.toml: changed",
                "    [api]: changed",
            ]
        );
    }

    #[test]
    fn the_effect_lines_list_profiles_recipients_and_warnings_and_say_none_when_empty() {
        let warnings = ["list: duplicate rule occurrences retained".to_owned()];
        let (profiles, recipients) = (
            ["kids".to_owned(), "guest".to_owned()],
            ["device:tablet".to_owned(), "group:study".to_owned()],
        );
        let shown = Shown {
            operations: &[],
            verdict: None,
            impacted_profiles: &profiles,
            impacted_recipients: &recipients,
            warnings: &warnings,
        };
        assert_eq!(
            effect_lines(&shown),
            [
                "Affected profiles: kids, guest",
                "Recipients: device:tablet, group:study",
                "Warnings:",
                "  list: duplicate rule occurrences retained",
            ]
        );
        let none = Shown {
            impacted_profiles: &[],
            impacted_recipients: &[],
            warnings: &[],
            ..shown
        };
        assert_eq!(
            effect_lines(&none),
            [
                "Affected profiles: none.",
                "Recipients: none.",
                "Warnings: none."
            ]
        );
    }

    #[test]
    fn a_hostile_warning_or_recipient_is_escaped_and_stays_one_line() {
        let warnings = ["list \"a\u{1b}[31m\u{202e}b\u{200b}c\u{E0041}\":\nforged".to_owned()];
        let recipients = ["device:tab\u{7}let".to_owned()];
        let shown = Shown {
            operations: &[],
            verdict: None,
            impacted_profiles: &[],
            impacted_recipients: &recipients,
            warnings: &warnings,
        };
        let lines = effect_lines(&shown);
        assert_eq!(
            lines,
            [
                "Affected profiles: none.".to_owned(),
                "Recipients: device:tab\\u{7}let".into(),
                "Warnings:".into(),
                "  list \"a\\u{1b}[31m\\u{202e}b\\u{200b}c\\u{e0041}\":\\u{a}forged".into(),
            ]
        );
        assert!(lines.iter().all(|line| !line.chars().any(hidden)));
    }

    /// The plan the engine stages for credential `agentagent01` from
    /// `operations`, rated by `classify`.
    async fn staged(
        jobs: &OperatorRuleJobClient,
        operations: Vec<PolicyOp>,
        classify: impl Fn(&PlanView<'_>) -> Tier + Send + 'static,
    ) -> PolicyPlan {
        let request = PolicyRequest {
            request_id: "r1".into(),
            expected_config_revision: jobs.metadata().await.unwrap().config_revision,
            operations,
        };
        let prepared = jobs.agent_plan("agentagent01", request, MCP_LIMITS, classify);
        prepared.await.unwrap().plan
    }

    /// A plan whose tier is tier 2, whatever it holds.
    async fn mount_plan(jobs: &OperatorRuleJobClient, operations: Vec<PolicyOp>) -> PolicyPlan {
        staged(jobs, operations, |_| Tier::Two).await
    }

    /// The `job_daemon` configuration with a second profile and a device
    /// pinned by MAC.
    fn add_clients(dir: &std::path::Path) {
        let config = dir.join("config.toml");
        let text = std::fs::read_to_string(&config).unwrap();
        let more = "\n[profiles.kids]\ndisplay_name = \"Kids\"\nlists = {}\n\
                    [[devices]]\nid = \"tablet\"\ndisplay_name = \"Tablet\"\n\
                    ip = \"192.0.2.10\"\nmac = \"02:00:00:00:00:0a\"\n";
        std::fs::write(&config, format!("{text}{more}")).unwrap();
    }

    fn mount() -> PolicyOp {
        PolicyOp::CustomList(Operation::Mount {
            id: "spare".into(),
            profile_id: "household".into(),
        })
    }

    fn caller() -> Caller {
        Caller {
            credential_id: "agentagent01".into(),
            name: "helper".into(),
            level: Level::AskForApproval,
            logs: false,
            applies_per_hour: None,
            peer: IpAddr::from([127, 0, 0, 1]),
            hash: Default::default(),
        }
    }

    fn submit(approvals: &Approvals, plan: PolicyPlan, verdict: Option<Verdict>) -> Pending {
        freeze(approvals, plan, verdict, Vec::new())
    }

    fn freeze(
        approvals: &Approvals,
        plan: PolicyPlan,
        verdict: Option<Verdict>,
        was: Vec<Option<String>>,
    ) -> Pending {
        let hash = plan.rules().plan_hash.clone();
        let take = move || Ok((AgentPlan::Policy(plan), verdict, was));
        let (pending, again) = approvals
            .submit(&caller(), ("r1", &hash), Instant::now(), take)
            .unwrap();
        assert!(!again);
        pending
    }

    fn reason(rule: &'static str) -> Reason {
        Reason {
            tier: Tier::Two,
            op_index: None,
            rule,
            subject: "lan".into(),
            agent_subject: "lan".into(),
        }
    }

    #[tokio::test]
    async fn the_plan_view_prints_what_the_plan_reaches_before_its_operations() {
        let dir = tempfile::tempdir().unwrap();
        let (daemon, _stop) = crate::mcp::tests::job_daemon(dir.path()).await;
        let jobs = daemon.operator_rule_jobs.clone().unwrap();
        // A rule that names a bare suffix is the engine's own warning.
        let suffix = PolicyOp::CustomList(Operation::AddRawRule {
            id: "spare".into(),
            rule: "||com^".into(),
        });
        let plan = mount_plan(&jobs, vec![mount(), suffix]).await;
        let warning = plan.rules().warnings.first().cloned().unwrap();
        let pending = submit(&Approvals::default(), plan, None);
        let view = lines(&pending);
        // Each line prints once: the plan reaches the profile, the
        // recipient and the warning once each, whatever its operations.
        let at = |text: &str| {
            let found: Vec<usize> = (0..view.len()).filter(|&n| view[n] == text).collect();
            assert_eq!(found.len(), 1, "{text:?} in {view:#?}");
            found[0]
        };
        let operations = at("Operations:");
        assert!(at("Affected profiles: household") < operations, "{view:#?}");
        assert!(
            at("Recipients: default:unknown-clients") < operations,
            "{view:#?}"
        );
        assert!(at(&format!("  {warning}")) > at("Warnings:"), "{view:#?}");
        assert!(at(&format!("  {warning}")) < operations, "{view:#?}");
    }

    #[tokio::test]
    async fn a_control_bidi_zero_width_or_tag_character_in_the_row_a_plan_takes_out_prints_escaped()
    {
        let dir = tempfile::tempdir().unwrap();
        let (daemon, _stop) = crate::mcp::tests::job_daemon(dir.path()).await;
        let jobs = daemon.operator_rule_jobs.clone().unwrap();
        let plan = mount_plan(&jobs, vec![mount()]).await;
        let was = vec![Some("||a\u{200b}b\u{E0041}^".to_owned())];
        let pending = freeze(&Approvals::default(), plan, None, was);
        let view = lines(&pending);
        assert!(
            view.iter()
                .any(|line| line.ends_with("; was ||a\\u{200b}b\\u{e0041}^")),
            "{view:#?}"
        );
        assert!(
            view.iter().all(|line| !line.chars().any(hidden)),
            "{view:#?}"
        );
    }

    #[tokio::test]
    async fn the_printed_recipients_follow_a_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let (daemon, _stop) = crate::mcp::tests::job_daemon(dir.path()).await;
        let jobs = daemon.operator_rule_jobs.clone().unwrap();
        let first = mount_plan(&jobs, vec![mount()]).await;
        let hash = first.rules().plan_hash.clone();
        let approvals = Approvals::default();
        let pending = submit(&approvals, first, None);
        let printed = |pending: &Pending| lines(pending).join("\n");
        assert!(printed(&pending).contains("\nRecipients: default:unknown-clients\n"));

        // A group on the profile changes only who the plan reaches.
        let config = dir.path().join("config.toml");
        let text = std::fs::read_to_string(&config).unwrap();
        let group =
            "\n[[groups]]\nid = \"study\"\ndisplay_name = \"Study\"\nprofile = \"household\"\n";
        std::fs::write(&config, format!("{text}{group}")).unwrap();
        let fresh = mount_plan(&jobs, vec![mount()]).await;
        assert_ne!(fresh.rules().plan_hash, hash);
        let claimed = approvals.claim("r1", &hash, Instant::now()).unwrap();
        approvals.refresh(&claimed, AgentPlan::Policy(fresh), None);
        let found = approvals
            .find("agentagent01", "r1", Instant::now())
            .unwrap();
        let after = printed(&found);
        assert!(
            after.contains("\nRecipients: default:unknown-clients, group:study\n"),
            "{after}"
        );
    }

    #[tokio::test]
    async fn a_plan_the_classifier_rates_on_clients_it_cannot_follow_prints_the_note() {
        let dir = tempfile::tempdir().unwrap();
        let (daemon, _stop) = crate::mcp::tests::job_daemon(dir.path()).await;
        add_clients(dir.path());
        let jobs = daemon.operator_rule_jobs.clone().unwrap();
        let subnet = PolicyOp::Subnet(SubnetOp::Add {
            id: "lan".into(),
            display_name: None,
            cidrs: vec!["192.0.2.0/24".into()],
            profile: "kids".into(),
            priority: None,
        });
        let schedule = PolicyOp::Schedule(ScheduleOp::Add {
            id: "night".into(),
            display_name: "Night".into(),
            target_type: "device".into(),
            target_id: "tablet".into(),
            profile: "kids".into(),
            days: vec!["mon".into()],
            hours: "21:00-07:00".into(),
            expires_at: None,
        });
        let unpin = PolicyOp::Device(DeviceOp::Update {
            name: "tablet".into(),
            patch: DevicePatch {
                mac: Some(None),
                ..DevicePatch::default()
            },
        });
        // A setting an operation names is rated by its own rule, so no plan
        // carries the "do not model" reason; a_rule_matches_clients_by_whole_word_only
        // covers that rule.
        for (case, op) in [
            ("a subnet", subnet),
            ("a schedule", schedule),
            ("a lost MAC pin", unpin),
        ] {
            let (classify, cell) = tiers::classifier();
            let plan = staged(&jobs, vec![op], classify).await;
            let verdict = cell.get().cloned().unwrap();
            assert!(!verdict.reasons.is_empty(), "{case}: {verdict:?}");
            let view = lines(&submit(&Approvals::default(), plan, Some(verdict)));
            assert!(view.contains(&NOT_MODELLED.to_owned()), "{case}: {view:#?}");
            assert!(
                !view.contains(&"Coverage changes: none.".to_owned()),
                "{case}: {view:#?}"
            );
        }
    }

    #[tokio::test]
    async fn the_note_follows_a_coverage_list_the_plan_leaves_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let (daemon, _stop) = crate::mcp::tests::job_daemon(dir.path()).await;
        add_clients(dir.path());
        let jobs = daemon.operator_rule_jobs.clone().unwrap();
        let unpin = PolicyOp::Device(DeviceOp::Update {
            name: "tablet".into(),
            patch: DevicePatch {
                mac: Some(None),
                ..DevicePatch::default()
            },
        });
        let (classify, cell) = tiers::classifier();
        let plan = staged(&jobs, vec![unpin], classify).await;
        let mut verdict = cell.get().cloned().unwrap();
        // The pass found one change; the MAC pin it cannot follow remains.
        verdict.coverage = vec![CoverageChange::DeviceMoved {
            device: "tablet".into(),
            from: "household".into(),
            to: "kids".into(),
        }];
        let view = lines(&submit(&Approvals::default(), plan, Some(verdict)));
        let at = |text: &str| view.iter().position(|line| line == text).unwrap();
        let list = at("  device tablet moves from profile household to profile kids");
        assert_eq!(view[list - 1], "Coverage changes:", "{view:#?}");
        assert_eq!(view[list + 1], NOT_MODELLED, "{view:#?}");
    }

    #[tokio::test]
    async fn a_plan_with_no_client_mapping_reason_prints_a_coverage_of_none() {
        let dir = tempfile::tempdir().unwrap();
        let (daemon, _stop) = crate::mcp::tests::job_daemon(dir.path()).await;
        let jobs = daemon.operator_rule_jobs.clone().unwrap();
        let (classify, cell) = tiers::classifier();
        let plan = staged(&jobs, vec![mount()], classify).await;
        let verdict = cell.get().cloned().unwrap();
        assert!(!maps_clients(&verdict), "{verdict:?}");
        let view = lines(&submit(&Approvals::default(), plan, Some(verdict)));
        assert!(
            view.contains(&"Coverage changes: none.".to_owned()),
            "{view:#?}"
        );
        assert!(!view.contains(&NOT_MODELLED.to_owned()), "{view:#?}");
    }

    #[test]
    fn a_rule_matches_clients_by_whole_word_only() {
        let with = |rule: &'static str| Verdict {
            tier: Tier::Two,
            reasons: vec![reason(rule)],
            coverage: Vec::new(),
        };
        assert!(maps_clients(&with("a subnet change")));
        assert!(maps_clients(&with(
            "a schedule moves clients to another profile for part of the day"
        )));
        assert!(maps_clients(&with("a device loses a MAC pin")));
        assert!(maps_clients(&with(
            "a change the tiers do not model needs the operator"
        )));
        // A word that only contains one of them is not a match.
        assert!(!maps_clients(&with(
            "an unscheduled device needs the operator"
        )));
        assert!(!maps_clients(&with(
            "a subnetwork or a MACHINE needs the operator"
        )));
        assert!(!maps_clients(&with("a list from an external URL")));
    }

    #[tokio::test]
    async fn a_device_name_that_reads_as_the_rest_of_the_line_prints_in_one_quoted_string() {
        let dir = tempfile::tempdir().unwrap();
        let (daemon, _stop) = crate::mcp::tests::job_daemon(dir.path()).await;
        let jobs = daemon.operator_rule_jobs.clone().unwrap();
        let name = format!("printer: add 192.0.2.9 on profile strict{}", " ".repeat(60));
        let add = PolicyOp::Device(DeviceOp::Add(ClientConfig {
            name: name.clone(),
            ip: std::net::Ipv4Addr::new(192, 0, 2, 9).into(),
            profile: "household".into(),
            ..ClientConfig::default()
        }));
        let plan = mount_plan(&jobs, vec![add]).await;
        let view = lines(&submit(&Approvals::default(), plan, None));
        let line = format!("  1. device \"{name}\": add 192.0.2.9 on profile household");
        assert!(view.contains(&line), "{view:#?}");
    }

    #[tokio::test]
    async fn a_restore_prints_the_profiles_it_reaches() {
        use crate::api::operator_rule_jobs::{agent_actor, RepeatedPlan, SubmitOutcome};
        use crate::policy_write::restore::{RestorePoint, RestoreRequest};

        let dir = tempfile::tempdir().unwrap();
        let (daemon, _stop) = crate::mcp::tests::job_daemon(dir.path()).await;
        let jobs = daemon.operator_rule_jobs.clone().unwrap();
        // The restore takes back a change an agent applied: a mount.
        let prepared = jobs
            .agent_plan(
                "agentagent01",
                PolicyRequest {
                    request_id: "r1".into(),
                    expected_config_revision: jobs.metadata().await.unwrap().config_revision,
                    operations: vec![mount()],
                },
                MCP_LIMITS,
                |_: &PlanView<'_>| Tier::One,
            )
            .await
            .unwrap();
        let rules = prepared.plan.rules();
        let applied = jobs
            .agent_apply(
                "agentagent01",
                Level::Automatic,
                prepared.plan_id.clone(),
                rules.plan_hash.clone(),
                "r1".into(),
                RepeatedPlan::of(&prepared.plan),
                |_| Ok(()),
            )
            .await
            .unwrap();
        let SubmitOutcome::Accepted { operation_id, .. } = applied else {
            panic!("{applied:?}")
        };
        let actor = agent_actor("agentagent01");
        jobs.wait_terminal(&actor, &operation_id).await.unwrap();

        let request = RestoreRequest {
            request_id: "restore-r1".into(),
            point: RestorePoint {
                actor: actor.identity.clone(),
                request_id: "r1".into(),
            },
        };
        let restore = jobs
            .agent_restore("agentagent01", request, |_: &PlanView<'_>| Tier::Two)
            .await
            .unwrap();
        let view = restore_lines(&restore.plan);
        assert_eq!(
            view[..2],
            [
                "Every file goes back to the bytes it had before the change.",
                "Affected profiles: household"
            ],
            "{view:#?}"
        );
        let at = |text: &str| view.iter().position(|line| line == text).unwrap();
        assert!(at("Warnings: none.") < at("Section diff:"), "{view:#?}");

        // Pending, the restore names its point where a plan counts its
        // operations, and its own lines print what it reaches once.
        let hash = restore.plan.rules().plan_hash.clone();
        let verdict = Verdict {
            tier: Tier::Two,
            reasons: vec![reason("a delete")],
            coverage: Vec::new(),
        };
        let take = move || Ok((AgentPlan::Restore(restore.plan), Some(verdict), Vec::new()));
        let approvals = Approvals::default();
        let request = ("restore-r1", hash.as_str());
        let (pending, _) = approvals
            .submit(&caller(), request, Instant::now(), take)
            .unwrap();
        let view = lines(&pending);
        let at = |text: &str| {
            let found: Vec<usize> = (0..view.len()).filter(|&n| view[n] == text).collect();
            assert_eq!(found.len(), 1, "{text:?} in {view:#?}");
            found[0]
        };
        let point = format!("Restore of restore point {} r1.", actor.identity);
        assert_eq!(at(&point), 0, "{view:#?}");
        assert_eq!(
            view[1],
            "Who it affects: the profile household, that is the unmapped clients."
        );
        assert_eq!(summary(&pending), (point, 0));
        let reasons = at("Why it needs your approval:");
        assert_eq!(at("  \u{2022} a delete: lan"), reasons + 1);
        let byte_exact = at("Every file goes back to the bytes it had before the change.");
        assert_eq!(byte_exact, reasons + 3, "{view:#?}");
        assert_eq!(at("Affected profiles: household"), byte_exact + 1);
        assert_eq!(at("Recipients: default:unknown-clients"), byte_exact + 2);
        assert_eq!(at("Warnings: none."), byte_exact + 3);
        assert!(!view.iter().any(|line| line == "Operations:"), "{view:#?}");
    }

    const REGEX: &str = r"/^tele[0-9]+\.example\.org$/";

    #[test]
    fn a_regex_rule_prints_its_backslashes_once() {
        let add = PolicyOp::CustomList(Operation::AddRawRule {
            id: "local".into(),
            rule: REGEX.into(),
        });
        assert_eq!(
            shown(&add),
            format!("custom list local: add rule \"{REGEX}\"")
        );
    }

    #[test]
    fn plain_quotes_give_way_to_json_where_they_would_mislead() {
        for (text, want) in [
            ("a\"b", r#""a\"b""#),
            ("ends\\", r#""ends\\""#),
            (r"\u{41}", r#""\\u{41}""#),
            (r"a\.b", r#""a\.b""#),
            ("a\tb", r#""a\u0009b""#),
            (r"a\tb", r#""a\tb""#),
            ("a\nb", r#""a\u000ab""#),
            ("a\u{1b}b", r#""a\u001bb""#),
            ("plain", r#""plain""#),
        ] {
            assert_eq!(quoted(text), want, "{text:?}");
        }
        // A real tab and the two characters of `\t` never print alike.
        assert_ne!(quoted("a\tb"), quoted(r"a\tb"));
    }

    #[test]
    fn a_space_that_is_not_ascii_prints_escaped() {
        for c in [
            '\u{a0}', '\u{1680}', '\u{2000}', '\u{2005}', '\u{200a}', '\u{202f}', '\u{205f}',
            '\u{3000}',
        ] {
            let want = format!("a\\u{{{:x}}}b", u32::from(c));
            assert_eq!(escaped(&format!("a{c}b")), want);
            assert_eq!(escaped(&quoted(&format!("a{c}b"))), format!("\"{want}\""));
        }
        assert_eq!(escaped("a b"), "a b");
    }

    #[tokio::test]
    async fn the_view_opens_with_the_summary_then_the_plan_bullets() {
        let dir = tempfile::tempdir().unwrap();
        let (daemon, _stop) = crate::mcp::tests::job_daemon(dir.path()).await;
        let jobs = daemon.operator_rule_jobs.clone().unwrap();
        let plan = mount_plan(&jobs, vec![mount()]).await;
        let pending = submit(&Approvals::default(), plan, None);
        let view = lines(&pending);
        assert_eq!(
            view[..8],
            [
                "Plan: mounts the custom list spare on the profile household.".to_owned(),
                "Who it affects: the profile household, that is the unmapped clients.".into(),
                String::new(),
                "  \u{2022} Plan id: r1".into(),
                format!("  \u{2022} Submitted: {} UTC", minute(pending.submitted)),
                "  \u{2022} From: agent helper (credential agentagent01)".into(),
                format!("  \u{2022} Expires: {} UTC", minute(pending.expires())),
                String::new(),
            ],
            "{view:#?}"
        );
    }

    #[tokio::test]
    async fn each_block_follows_one_blank_line() {
        let dir = tempfile::tempdir().unwrap();
        let (daemon, _stop) = crate::mcp::tests::job_daemon(dir.path()).await;
        let jobs = daemon.operator_rule_jobs.clone().unwrap();
        let suffix = PolicyOp::CustomList(Operation::AddRawRule {
            id: "spare".into(),
            rule: "||com^".into(),
        });
        let plan = mount_plan(&jobs, vec![mount(), suffix]).await;
        let verdict = Verdict {
            tier: Tier::Two,
            reasons: vec![reason("a subnet change")],
            coverage: Vec::new(),
        };
        let view = lines(&submit(&Approvals::default(), plan, Some(verdict)));
        let at = |text: &str| view.iter().position(|line| line == text).unwrap();
        for heading in [
            "  \u{2022} Plan id: r1",
            "Why it needs your approval:",
            "Affected profiles: household",
            "Operations:",
        ] {
            assert_eq!(view[at(heading) - 1], "", "{heading}: {view:#?}");
            assert_ne!(view[at(heading) - 2], "", "{heading}: {view:#?}");
        }
        assert_eq!(
            view[at("Why it needs your approval:") + 1],
            "  \u{2022} a subnet change: lan"
        );
        assert_ne!(view.first().unwrap(), "", "{view:#?}");
        assert_ne!(view.last().unwrap(), "", "{view:#?}");
        assert!(
            !view
                .windows(2)
                .any(|pair| pair[0].is_empty() && pair[1].is_empty()),
            "{view:#?}"
        );
    }

    /// The plan the summary was asked for: a regex added to a list two
    /// profiles mount, one of them the default.
    #[tokio::test]
    async fn the_example_plan_reads_line_for_line() {
        let dir = tempfile::tempdir().unwrap();
        let (daemon, _stop) = crate::mcp::tests::job_daemon(dir.path()).await;
        let jobs = daemon.operator_rule_jobs.clone().unwrap();
        let config = concat!(
            "schema_version = 5\n",
            "[upstream]\nservers = [\"192.0.2.1:53\"]\n",
            "[server]\ndefault_profile = \"default\"\n",
            "[profiles.default]\ndisplay_name = \"Default\"\nlists = {}\n",
            "custom_lists = [\"local\"]\n",
            "[profiles.kids]\ndisplay_name = \"Kids\"\nlists = {}\n",
            "custom_lists = [\"local\"]\n",
            "[[custom_lists]]\nid = \"spare\"\ndisplay_name = \"Spare\"\ndescription = \"\"\n",
            "[[custom_lists]]\nid = \"local\"\ndisplay_name = \"Local\"\ndescription = \"\"\n",
            "[[devices]]\nid = \"kid-tablet\"\ndisplay_name = \"Kid tablet\"\n",
            "ip = \"192.0.2.10\"\nprofile = \"kids\"\n",
            "[[groups]]\nid = \"kids\"\ndisplay_name = \"Kids\"\nprofile = \"kids\"\n",
        );
        std::fs::write(dir.path().join("config.toml"), config).unwrap();
        let packs = dir.path().join("packs");
        std::fs::write(packs.join("local.txt"), "||local.invalid^\n").unwrap();
        let add = PolicyOp::CustomList(Operation::AddRawRule {
            id: "local".into(),
            rule: REGEX.into(),
        });
        let verdict = Verdict {
            tier: Tier::Two,
            reasons: vec![Reason {
                op_index: Some(0),
                subject: add.short_line(),
                ..reason("a regex rule")
            }],
            coverage: Vec::new(),
        };
        let plan = mount_plan(&jobs, vec![add]).await;
        let pending = submit(&Approvals::default(), plan, Some(verdict));
        let want = [
            format!("Plan: adds \"{REGEX}\" as a block rule to the custom list local."),
            "Who it affects: the profiles default and kids, that is the unmapped clients, the \
             device kid-tablet and the group kids."
                .into(),
            String::new(),
            "  \u{2022} Plan id: r1".into(),
            format!("  \u{2022} Submitted: {} UTC", minute(pending.submitted)),
            "  \u{2022} From: agent helper (credential agentagent01)".into(),
            format!("  \u{2022} Expires: {} UTC", minute(pending.expires())),
            String::new(),
            "Coverage changes: none.".into(),
            String::new(),
            "Why it needs your approval:".into(),
            format!("  \u{2022} a regex rule: custom list local: add rule {REGEX}"),
            String::new(),
            "Affected profiles: default, kids".into(),
            "Recipients: default:unknown-clients, device:kid-tablet, group:kids".into(),
            "Warnings: none.".into(),
            String::new(),
            "Operations:".into(),
            format!("  1. custom list local: add rule \"{REGEX}\""),
        ];
        assert_eq!(lines(&pending), want);
    }

    fn listed(lines: &[&str]) -> PendingPlan {
        PendingPlan {
            id: "r1".into(),
            plan_hash: "hash".into(),
            credential_name: "helper".into(),
            credential_id: "agentagent01".into(),
            submitted: "2026-11-18T12:39:00Z".into(),
            expires: "2026-11-19T12:39:00Z".into(),
            lines: lines.iter().map(|line| (*line).to_owned()).collect(),
            summary: String::new(),
            more: 0,
        }
    }

    fn at(text: &str) -> OffsetDateTime {
        OffsetDateTime::parse(text, &Rfc3339).unwrap()
    }

    #[test]
    fn the_screen_adds_how_long_ago_the_plan_came_and_how_soon_it_expires() {
        let decoy = "  1. device \"  \u{2022} Submitted: 2026-11-18 12:39 UTC\": remove";
        let plan = listed(&[
            "  \u{2022} Submitted: 2026-11-18 12:39 UTC",
            "  \u{2022} Expires: 2026-11-19 12:39 UTC",
            decoy,
        ]);
        assert_eq!(
            timed(&plan, at("2026-11-18T12:44:00Z")),
            [
                "  \u{2022} Submitted: 2026-11-18 12:39 UTC (5m ago)",
                "  \u{2022} Expires: 2026-11-19 12:39 UTC (in 23h 55m)",
                decoy,
            ]
        );
        let soon = timed(&plan, at("2026-11-18T12:39:30Z"));
        assert_eq!(
            soon[0],
            "  \u{2022} Submitted: 2026-11-18 12:39 UTC (just now)"
        );
        let last = timed(&plan, at("2026-11-19T12:38:30Z"));
        assert_eq!(
            last[1],
            "  \u{2022} Expires: 2026-11-19 12:39 UTC (in under 1m)"
        );
        // A plan from a daemon that sends no times keeps its lines.
        let older = PendingPlan {
            submitted: String::new(),
            expires: String::new(),
            ..plan.clone()
        };
        assert_eq!(timed(&older, at("2026-11-18T12:44:00Z")), older.lines);
    }

    #[test]
    fn an_expiry_in_the_past_reads_expired() {
        let plan = listed(&["  \u{2022} Expires: 2026-11-19 12:39 UTC"]);
        for now in ["2026-11-19T12:39:00Z", "2026-11-20T08:00:00Z"] {
            assert_eq!(
                timed(&plan, at(now)),
                ["  \u{2022} Expires: 2026-11-19 12:39 UTC (expired)"],
                "{now}"
            );
        }
    }
}

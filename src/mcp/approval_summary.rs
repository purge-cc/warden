//! The plain words an approval view opens with: what the plan does, one
//! sentence per operation, and whom it reaches. Display only; the lines
//! under them stay the full record of the plan.

use super::approval_view::{operation, quoted};
use super::pending::Shown;
use super::tiers::Verdict;
use crate::filter::operator_rules::parse_rule_ast;
use crate::operator_rules::{Operation, RuleAction};
use crate::policy_write::diff::MemberDiff;
use crate::policy_write::{
    device_id, row_number, set_fields, DeviceOp, GroupOp, LabelOp, ListSubscriptionOp, LocalDnsOp,
    PolicyOp, ProfileOp, RewriteOp, ScheduleOp, SecurityOp, SubnetOp, Tier, UpstreamOp,
};

/// How many operations the `Plan:` line names, and how many names a list in
/// the `Who it affects:` line holds, before the rest are counted.
const NAMED: usize = 3;
const LISTED: usize = 5;

/// The `Who it affects:` line of a plan that changes the whole node.
const EVERY_CLIENT: &str = "Who it affects: every client of this node.";

/// A quoted value longer than this is named by its length instead: the
/// operations below print it in full.
const LONG: usize = 80;

/// The `Plan:` line of `operations`, with `was` the text of each row a
/// remove or a replace takes away. The operations a reason of `verdict`
/// names at tier 2 or higher come first, so a long plan cannot fold them
/// into the count. A reason of the whole plan names no operation, so with
/// any operation folded the line says the plan needs approval as a whole
/// and counts none of the folded ones.
pub(super) fn plan_line(
    operations: &[PolicyOp],
    verdict: Option<&Verdict>,
    was: &[Option<String>],
) -> String {
    let rated = |n: usize| {
        verdict.is_some_and(|verdict| {
            verdict
                .reasons
                .iter()
                .any(|reason| reason.op_index == Some(n) && reason.tier >= Tier::Two)
        })
    };
    let (mut order, rest): (Vec<usize>, Vec<usize>) =
        (0..operations.len()).partition(|&n| rated(n));
    order.extend(rest);
    let said: Vec<String> = order
        .iter()
        .take(NAMED)
        .filter_map(|&n| {
            let was = was.get(n).and_then(Option::as_deref);
            Some(sentence(operations.get(n)?, was))
        })
        .collect();
    let folded = order.get(NAMED..).unwrap_or_default();
    let needed = folded.iter().filter(|&&n| rated(n)).count();
    let whole = verdict.is_some_and(|verdict| {
        verdict
            .reasons
            .iter()
            .any(|reason| reason.op_index.is_none() && reason.tier >= Tier::Two)
    });
    let tail = match (folded.len(), needed) {
        (0, _) => String::new(),
        (more, _) if whole => format!(
            "; and {more} more, listed under Operations; the plan needs your approval as a \
             whole, so read them all"
        ),
        (more, 0) => format!("; and {more} more, listed under Operations"),
        (more, needed) => format!(
            "; and {more} more, {needed} of them need your approval, listed under Operations"
        ),
    };
    match operations.len() {
        0 => "Plan: no change.".to_owned(),
        1 => format!("Plan: {}.", said.join("; ")),
        count => format!("Plan: {count} changes: {}{tail}.", said.join("; ")),
    }
}

/// The `Who it affects:` line of `shown`. It never says a plan reaches no
/// one: an operation on the whole node says so, and a plan that names no
/// profile and no client sends the operator to `read`.
pub(super) fn who(shown: &Shown<'_>, read: &str) -> String {
    let node_wide = shown.operations.iter().any(|op| {
        matches!(
            op,
            PolicyOp::Upstream(_)
                | PolicyOp::Security(_)
                | PolicyOp::Tracking(_)
                | PolicyOp::LocalDns(
                    LocalDnsOp::Add { profile: None, .. }
                        | LocalDnsOp::Remove { profile: None, .. }
                )
        )
    });
    if node_wide {
        return EVERY_CLIENT.to_owned();
    }
    let profiles = match shown.impacted_profiles {
        [] => None,
        [one] => Some(format!("the profile {}", token(one))),
        many => Some(format!(
            "the profiles {}",
            listed(many.iter().map(|id| token(id)).collect())
        )),
    };
    let recipients = (!shown.impacted_recipients.is_empty()).then(|| {
        listed(
            shown
                .impacted_recipients
                .iter()
                .map(|item| recipient(item))
                .collect(),
        )
    });
    match (profiles, recipients) {
        (Some(p), Some(r)) => format!("Who it affects: {p}, that is {r}."),
        (Some(p), None) => format!("Who it affects: {p}, which no client uses now."),
        (None, Some(r)) => format!("Who it affects: {r}."),
        (None, None) => format!(
            "Who it affects: no profile or client is named. Node-wide settings can still \
             change: read the reasons and {read}."
        ),
    }
}

/// The sections of a restore's diff whose reach its impact computes, so
/// [`who`] can name it from the profiles and recipients: the `ConfigV5`
/// keys `entity_impact` reads (devices, groups, subnets, schedules,
/// profiles), and `rules`, the one section of a pack's diff, whose
/// profiles are the ones that mount it. Blocklists are left out, as their
/// impact names only the profiles that set no direction for the list.
const SCOPED: [&str; 6] = [
    "profiles",
    "devices",
    "groups",
    "subnets",
    "schedules",
    "rules",
];

/// The `Who it affects:` line of a restore with `shown` and the section
/// diff `diffs`: a section outside [`SCOPED`] reaches every client, a
/// section added to the schema later included. So does a file that changes
/// with no section named, which could hold any of them.
pub(super) fn restore_who(shown: &Shown<'_>, diffs: &[MemberDiff]) -> String {
    let unscoped = diffs.iter().any(|member| {
        member.sections.is_empty()
            || member
                .sections
                .iter()
                .any(|section| !SCOPED.contains(&section.name.as_str()))
    });
    match unscoped {
        true => EVERY_CLIENT.to_owned(),
        false => who(shown, "the section diff"),
    }
}

/// A recipient of the plan, `kind:id`, in words.
fn recipient(item: &str) -> String {
    match item.split_once(':') {
        _ if item == "default:unknown-clients" => "the unmapped clients".to_owned(),
        Some((kind @ ("device" | "group" | "subnet" | "schedule"), id)) => {
            format!("the {kind} {}", token(id))
        }
        _ => token(item),
    }
}

/// `items` as "a", "a and b" or "a, b and c", with no more than
/// [`LISTED`] named and the rest counted.
fn listed(mut items: Vec<String>) -> String {
    if items.len() > LISTED {
        let more = items.len() - LISTED;
        items.truncate(LISTED);
        return format!("{} and {more} more", items.join(", "));
    }
    match items.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// `op` as one sentence, with `was` the text of the row a remove or a
/// replace takes away. Every name goes through [`token`] and every value
/// an agent chose through [`value`], so none reads as the words around it.
pub(super) fn sentence(op: &PolicyOp, was: Option<&str>) -> String {
    let t = token;
    let profile = |id: &str| format!("the profile {}", t(id));
    let list = |id: &str| format!("the custom list {}", t(id));
    let each = |items: &[String]| items.iter().map(|item| t(item)).collect::<Vec<_>>();
    let fields = |names: String| (!names.is_empty()).then_some(names);
    match op {
        PolicyOp::CustomList(list_op) => match list_op {
            Operation::CreateList { id, .. } => format!("creates {}", list(id)),
            Operation::SetMetadata { id, .. } => {
                format!("changes the name or description of {}", list(id))
            }
            Operation::AddDomainRule { id, domain, action } => {
                let kind = match action {
                    RuleAction::Deny => "a block rule",
                    RuleAction::Allow => "an allow rule",
                };
                format!("adds {} as {kind} to {}", t(domain), list(id))
            }
            Operation::AddRawRule { id, rule } => {
                format!(
                    "adds {}{} to {}",
                    value(rule, "rule"),
                    direction(rule, " as "),
                    list(id)
                )
            }
            Operation::ReplaceRule { id, row_ref, rule } => {
                let was =
                    was.map_or_else(String::new, |was| format!(" (was {})", value(was, "rule")));
                format!(
                    "replaces row {} of {}{was} with {}{}",
                    t(row_number(row_ref)),
                    list(id),
                    value(rule, "rule"),
                    direction(rule, " as "),
                )
            }
            Operation::RemoveRule { id, row_ref } => {
                let was = was.map_or_else(String::new, |was| {
                    format!(" (was {}{})", value(was, "rule"), direction(was, ", "))
                });
                format!(
                    "removes row {} from {}{was}",
                    t(row_number(row_ref)),
                    list(id)
                )
            }
            Operation::Mount { id, profile_id } => {
                format!("mounts {} on {}", list(id), profile(profile_id))
            }
            Operation::Unmount { id, profile_id } => {
                format!("unmounts {} from {}", list(id), profile(profile_id))
            }
            Operation::DeleteList {
                id,
                cascade_unmount: false,
            } => format!("deletes {}", list(id)),
            Operation::DeleteList {
                id,
                cascade_unmount: true,
            } => format!("deletes {} and unmounts it from every profile", list(id)),
        },
        PolicyOp::Group(group) => match group {
            GroupOp::Add { id, profile: p, .. } => {
                format!("adds the group {} on {}", t(id), profile(p))
            }
            GroupOp::Set {
                id,
                field,
                value: v,
            } => format!(
                "changes {} of the group {} to {}",
                t(field),
                t(id),
                value(v, "value")
            ),
            GroupOp::Remove { id } => format!("removes the group {}", t(id)),
        },
        PolicyOp::Label(label) => match label {
            LabelOp::Add { id, kind, .. } => {
                format!("adds the {} label {}", kind.as_str(), t(id))
            }
            LabelOp::Set {
                id,
                kind,
                field,
                value: v,
            } => format!(
                "changes {} of the {} label {} to {}",
                t(field),
                kind.as_str(),
                t(id),
                value(v, "value")
            ),
            LabelOp::Remove { id, kind } => {
                format!("removes the {} label {}", kind.as_str(), t(id))
            }
        },
        PolicyOp::Device(device) => match device {
            DeviceOp::Add(client) => format!(
                "adds the device {} at {} on {}{}",
                t(&client.name),
                client.ip,
                profile(&client.profile),
                if client.mac.is_some() {
                    ", pinned by MAC"
                } else {
                    ""
                }
            ),
            DeviceOp::Update { name, patch } => fields(set_fields(patch)).map_or_else(
                || fallback(op),
                |names| format!("changes {names} of the device {}", t(&device_id(name))),
            ),
            DeviceOp::Groups {
                name, join, leave, ..
            } => {
                let mut moves = Vec::new();
                if !join.is_empty() {
                    moves.push(format!("joins {}", listed(each(join))));
                }
                if !leave.is_empty() {
                    moves.push(format!("leaves {}", listed(each(leave))));
                }
                let head = format!("changes the groups of the device {}", t(&device_id(name)));
                if moves.is_empty() {
                    head
                } else {
                    format!("{head}: {}", moves.join(", "))
                }
            }
            DeviceOp::Remove { name } => format!("removes the device {}", t(&device_id(name))),
        },
        PolicyOp::Profile(profile_op) => match profile_op {
            ProfileOp::Create { id, .. } => format!("creates {}", profile(id)),
            ProfileOp::Update { id, patch } => fields(set_fields(patch)).map_or_else(
                || fallback(op),
                |names| format!("changes {names} of {}", profile(id)),
            ),
            ProfileOp::Delete { id } => format!("deletes {}", profile(id)),
        },
        PolicyOp::Tracking(patch) => fields(set_fields(patch)).map_or_else(
            || fallback(op),
            |names| format!("changes {names} of the tracking settings"),
        ),
        PolicyOp::LocalDns(LocalDnsOp::Add {
            domain,
            record_type,
            value: v,
            profile: on,
            ..
        }) => {
            let record = format!(
                "local DNS {} record {} for {}",
                value(record_type, "type"),
                value(v, "value"),
                t(domain)
            );
            match on {
                Some(on) => format!("adds a {record} on {}", profile(on)),
                None => format!("adds a global {record}"),
            }
        }
        PolicyOp::LocalDns(LocalDnsOp::Remove {
            domain,
            profile: on,
            record_type,
        }) => {
            let scope = if on.is_some() { "" } else { "global " };
            let records = match record_type {
                Some(kind) => format!("{} record", t(kind)),
                None => "records".to_owned(),
            };
            let on = on
                .as_deref()
                .map_or_else(String::new, |on| format!(" on {}", profile(on)));
            format!(
                "removes the {scope}local DNS {records} of {}{on}",
                t(domain)
            )
        }
        PolicyOp::Rewrite(RewriteOp::Add {
            from,
            to,
            profile: on,
            ..
        }) => format!("rewrites {} to {} on {}", t(from), t(to), profile(on)),
        PolicyOp::Rewrite(RewriteOp::Remove { from, profile: on }) => {
            format!("removes the rewrite of {} from {}", t(from), profile(on))
        }
        PolicyOp::Security(security) => match security {
            SecurityOp::Set { key, value: v } => format!(
                "changes the security setting {} to {}",
                t(key),
                value(v, "value")
            ),
            SecurityOp::TunnelingExempt { domain } => {
                format!("exempts {} from DNS tunneling detection", t(domain))
            }
            SecurityOp::TunnelingUnexempt { domain } => {
                format!("ends the DNS tunneling exemption of {}", t(domain))
            }
        },
        PolicyOp::Subnet(subnet) => match subnet {
            SubnetOp::Add {
                id,
                cidrs,
                profile: on,
                ..
            } => format!(
                "adds the subnet {} ({}) on {}",
                t(id),
                each(cidrs).join(", "),
                profile(on)
            ),
            SubnetOp::Set {
                id,
                field,
                value: v,
            } => format!(
                "changes {} of the subnet {} to {}",
                t(field),
                t(id),
                value(v, "value")
            ),
            SubnetOp::Remove { id } => format!("removes the subnet {}", t(id)),
        },
        PolicyOp::Schedule(schedule) => match schedule {
            ScheduleOp::Add {
                id,
                target_type,
                target_id,
                profile: on,
                days,
                hours,
                ..
            } => format!(
                "adds the schedule {}, which puts the {} {} on {} on {} {}",
                t(id),
                t(target_type),
                t(target_id),
                profile(on),
                each(days).join(", "),
                t(hours)
            ),
            ScheduleOp::Set {
                id,
                field,
                value: v,
            } => format!(
                "changes {} of the schedule {} to {}",
                t(field),
                t(id),
                value(v, "value")
            ),
            ScheduleOp::Remove { id } => format!("removes the schedule {}", t(id)),
        },
        PolicyOp::ListSubscription(subscription) => match subscription {
            ListSubscriptionOp::Subscribe { source } => {
                format!("adds the subscribed list {}", t(source))
            }
            ListSubscriptionOp::Unsubscribe { source } => {
                format!("removes the subscribed list {}", t(source))
            }
        },
        // The servers stay in the reason and the operation line, in full.
        PolicyOp::Upstream(UpstreamOp::Set { mode, .. }) => {
            format!("replaces the upstream DNS servers (mode {mode})")
        }
    }
}

/// An operation no sentence fits, as the operations list prints it.
fn fallback(op: &PolicyOp) -> String {
    format!("makes this change: {}", operation(op))
}

/// `" as a block rule"` and the like for `rule`, after `sep`; nothing when
/// the rule does not parse.
fn direction(rule: &str, sep: &str) -> String {
    let Ok(ast) = parse_rule_ast(rule) else {
        return String::new();
    };
    let tier = ast.tier();
    let kind = match (tier.is_important(), tier.is_allow()) {
        (false, false) => "a block rule",
        (false, true) => "an allow rule",
        (true, false) => "an important block rule",
        (true, true) => "an important allow rule",
    };
    format!("{sep}{kind}")
}

/// `text`, a value an agent chose, in double quotes; a long one by its
/// length, as a `noun`, since the operations print it in full.
fn value(text: &str, noun: &str) -> String {
    match text.chars().count() {
        count if count > LONG => {
            format!("a {noun} of {count} characters (in full under Operations)")
        }
        _ => quoted(text),
    }
}

/// `text` as it shows in a sentence: as it is when it is a plain id, a
/// domain or an address, else in double quotes.
pub(super) fn token(text: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_.:/".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        text.to_owned()
    } else {
        quoted(text)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::config::schema::LabelKind;
    use crate::config::settings::{ClientConfig, UpstreamMode};
    use crate::ipc::protocol::{DevicePatch, ProfileUpdatePatch, TrackingPatch};
    use crate::mcp::tiers::Reason;
    use crate::operator_rules::{Operation, RuleAction};
    use crate::policy_write::{
        DeviceOp, GroupOp, LabelOp, ListSubscriptionOp, LocalDnsOp, ProfileOp, RewriteOp,
        ScheduleOp, SecurityOp, SubnetOp, Tier, UpstreamOp,
    };

    const REGEX: &str = r"/^tele[0-9]+\.example\.org$/";

    fn list(op: Operation) -> PolicyOp {
        PolicyOp::CustomList(op)
    }

    fn mount(profile: &str) -> PolicyOp {
        list(Operation::Mount {
            id: "local".into(),
            profile_id: profile.into(),
        })
    }

    fn device(name: &str) -> PolicyOp {
        PolicyOp::Device(DeviceOp::Add(ClientConfig {
            name: name.into(),
            ip: std::net::Ipv4Addr::new(192, 0, 2, 10).into(),
            profile: "kids".into(),
            mac: Some("02:00:00:00:00:0a".into()),
            ..ClientConfig::default()
        }))
    }

    fn upstream() -> PolicyOp {
        PolicyOp::Upstream(UpstreamOp::Set {
            mode: UpstreamMode::Plain,
            servers: vec!["198.51.100.53:53".into()],
        })
    }

    fn shown<'a>(
        operations: &'a [PolicyOp],
        profiles: &'a [String],
        recipients: &'a [String],
    ) -> Shown<'a> {
        Shown {
            operations,
            verdict: None,
            impacted_profiles: profiles,
            impacted_recipients: recipients,
            warnings: &[],
        }
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// A verdict that rates operation `at` of a plan at tier 2.
    fn rated(at: &[usize]) -> Verdict {
        let reasons = at.iter().map(|&n| Reason {
            tier: Tier::Two,
            op_index: Some(n),
            rule: "a change needs the operator",
            subject: format!("operation {n}"),
            agent_subject: format!("operation {n}"),
        });
        Verdict {
            tier: Tier::Two,
            reasons: reasons.collect(),
            coverage: Vec::new(),
        }
    }

    #[test]
    fn every_operation_kind_reads_as_one_plain_sentence() {
        let row = |n: u32| format!("local:h:{n}:x");
        let cases: Vec<(PolicyOp, Option<&str>, String)> = vec![
            (
                list(Operation::CreateList {
                    id: "local".into(),
                    display_name: "Local".into(),
                    description: String::new(),
                    into: None,
                }),
                None,
                "creates the custom list local".into(),
            ),
            (
                list(Operation::SetMetadata {
                    id: "local".into(),
                    display_name: Some("Local".into()),
                    description: None,
                }),
                None,
                "changes the name or description of the custom list local".into(),
            ),
            (
                list(Operation::AddDomainRule {
                    id: "local".into(),
                    domain: "ads.example".into(),
                    action: RuleAction::Deny,
                }),
                None,
                "adds ads.example as a block rule to the custom list local".into(),
            ),
            (
                list(Operation::AddDomainRule {
                    id: "local".into(),
                    domain: "bank.example".into(),
                    action: RuleAction::Allow,
                }),
                None,
                "adds bank.example as an allow rule to the custom list local".into(),
            ),
            (
                list(Operation::AddRawRule {
                    id: "local".into(),
                    rule: REGEX.into(),
                }),
                None,
                format!("adds \"{REGEX}\" as a block rule to the custom list local"),
            ),
            (
                list(Operation::AddRawRule {
                    id: "local".into(),
                    rule: "@@||bank.example^$important".into(),
                }),
                None,
                "adds \"@@||bank.example^$important\" as an important allow rule to the \
                 custom list local"
                    .into(),
            ),
            (
                list(Operation::ReplaceRule {
                    id: "local".into(),
                    row_ref: row(3),
                    rule: "@@||a.example^".into(),
                }),
                Some("||a.example^"),
                "replaces row 3 of the custom list local (was \"||a.example^\") with \
                 \"@@||a.example^\" as an allow rule"
                    .into(),
            ),
            (
                list(Operation::ReplaceRule {
                    id: "local".into(),
                    row_ref: row(3),
                    rule: "||a.example^".into(),
                }),
                None,
                "replaces row 3 of the custom list local with \"||a.example^\" as a block rule"
                    .into(),
            ),
            (
                list(Operation::RemoveRule {
                    id: "local".into(),
                    row_ref: row(7),
                }),
                Some("||b.example^"),
                "removes row 7 from the custom list local (was \"||b.example^\", a block rule)"
                    .into(),
            ),
            (
                list(Operation::RemoveRule {
                    id: "local".into(),
                    row_ref: row(7),
                }),
                None,
                "removes row 7 from the custom list local".into(),
            ),
            (
                mount("kids"),
                None,
                "mounts the custom list local on the profile kids".into(),
            ),
            (
                list(Operation::Unmount {
                    id: "local".into(),
                    profile_id: "kids".into(),
                }),
                None,
                "unmounts the custom list local from the profile kids".into(),
            ),
            (
                list(Operation::DeleteList {
                    id: "local".into(),
                    cascade_unmount: false,
                }),
                None,
                "deletes the custom list local".into(),
            ),
            (
                list(Operation::DeleteList {
                    id: "local".into(),
                    cascade_unmount: true,
                }),
                None,
                "deletes the custom list local and unmounts it from every profile".into(),
            ),
            (
                PolicyOp::Group(GroupOp::Add {
                    id: "kids".into(),
                    display_name: None,
                    profile: "kids".into(),
                    priority: None,
                    devices: Vec::new(),
                }),
                None,
                "adds the group kids on the profile kids".into(),
            ),
            (
                PolicyOp::Group(GroupOp::Set {
                    id: "kids".into(),
                    field: "profile".into(),
                    value: "strict".into(),
                }),
                None,
                "changes profile of the group kids to \"strict\"".into(),
            ),
            (
                PolicyOp::Group(GroupOp::Remove { id: "kids".into() }),
                None,
                "removes the group kids".into(),
            ),
            (
                PolicyOp::Label(LabelOp::Add {
                    id: "tablet".into(),
                    kind: LabelKind::DeviceType,
                    display_name: None,
                    description: None,
                }),
                None,
                "adds the device-type label tablet".into(),
            ),
            (
                PolicyOp::Label(LabelOp::Set {
                    id: "tablet".into(),
                    kind: LabelKind::DeviceType,
                    field: "description".into(),
                    value: "Tablets".into(),
                }),
                None,
                "changes description of the device-type label tablet to \"Tablets\"".into(),
            ),
            (
                PolicyOp::Label(LabelOp::Remove {
                    id: "tablet".into(),
                    kind: LabelKind::DeviceType,
                }),
                None,
                "removes the device-type label tablet".into(),
            ),
            (
                device("kid tablet"),
                None,
                "adds the device \"kid tablet\" at 192.0.2.10 on the profile kids, pinned by MAC"
                    .into(),
            ),
            (
                PolicyOp::Device(DeviceOp::Update {
                    name: "Kid Tablet".into(),
                    patch: DevicePatch {
                        new_name: Some("tab".into()),
                        profile: Some("strict".into()),
                        ..DevicePatch::default()
                    },
                }),
                None,
                "changes new_name, profile of the device kid-tablet".into(),
            ),
            (
                PolicyOp::Device(DeviceOp::Groups {
                    name: "Kid Tablet".into(),
                    join: names(&["kids", "study"]),
                    leave: names(&["guests"]),
                    now: None,
                }),
                None,
                "changes the groups of the device kid-tablet: joins kids and study, leaves guests"
                    .into(),
            ),
            (
                PolicyOp::Device(DeviceOp::Remove {
                    name: "Kid Tablet".into(),
                }),
                None,
                "removes the device kid-tablet".into(),
            ),
            (
                PolicyOp::Profile(ProfileOp::Create {
                    id: "strict".into(),
                    display_name: "Strict".into(),
                }),
                None,
                "creates the profile strict".into(),
            ),
            (
                PolicyOp::Profile(ProfileOp::Update {
                    id: "strict".into(),
                    patch: Box::new(ProfileUpdatePatch {
                        block_all: Some(true),
                        ..ProfileUpdatePatch::default()
                    }),
                }),
                None,
                "changes block_all of the profile strict".into(),
            ),
            (
                PolicyOp::Profile(ProfileOp::Delete {
                    id: "strict".into(),
                }),
                None,
                "deletes the profile strict".into(),
            ),
            (
                PolicyOp::Tracking(TrackingPatch {
                    retention_days: Some(7),
                    ..TrackingPatch::default()
                }),
                None,
                "changes retention_days of the tracking settings".into(),
            ),
            (
                PolicyOp::LocalDns(LocalDnsOp::Add {
                    domain: "nas.home".into(),
                    record_type: "A".into(),
                    value: "192.0.2.5".into(),
                    profile: Some("kids".into()),
                    match_subdomains: false,
                    ttl_secs: None,
                }),
                None,
                "adds a local DNS \"A\" record \"192.0.2.5\" for nas.home on the profile kids"
                    .into(),
            ),
            (
                PolicyOp::LocalDns(LocalDnsOp::Add {
                    domain: "nas.home".into(),
                    record_type: "A".into(),
                    value: "192.0.2.5".into(),
                    profile: None,
                    match_subdomains: false,
                    ttl_secs: None,
                }),
                None,
                "adds a global local DNS \"A\" record \"192.0.2.5\" for nas.home".into(),
            ),
            (
                PolicyOp::LocalDns(LocalDnsOp::Remove {
                    domain: "nas.home".into(),
                    profile: Some("kids".into()),
                    record_type: Some("A".into()),
                }),
                None,
                "removes the local DNS A record of nas.home on the profile kids".into(),
            ),
            (
                PolicyOp::LocalDns(LocalDnsOp::Remove {
                    domain: "nas.home".into(),
                    profile: None,
                    record_type: None,
                }),
                None,
                "removes the global local DNS records of nas.home".into(),
            ),
            (
                PolicyOp::Rewrite(RewriteOp::Add {
                    from: "old.example".into(),
                    to: "new.example".into(),
                    profile: "kids".into(),
                    match_subdomains: false,
                }),
                None,
                "rewrites old.example to new.example on the profile kids".into(),
            ),
            (
                PolicyOp::Rewrite(RewriteOp::Remove {
                    from: "old.example".into(),
                    profile: "kids".into(),
                }),
                None,
                "removes the rewrite of old.example from the profile kids".into(),
            ),
            (
                PolicyOp::Security(SecurityOp::Set {
                    key: "rrl.responses_per_second".into(),
                    value: "20".into(),
                }),
                None,
                "changes the security setting rrl.responses_per_second to \"20\"".into(),
            ),
            (
                PolicyOp::Security(SecurityOp::TunnelingExempt {
                    domain: "cdn.example".into(),
                }),
                None,
                "exempts cdn.example from DNS tunneling detection".into(),
            ),
            (
                PolicyOp::Security(SecurityOp::TunnelingUnexempt {
                    domain: "cdn.example".into(),
                }),
                None,
                "ends the DNS tunneling exemption of cdn.example".into(),
            ),
            (
                PolicyOp::Subnet(SubnetOp::Add {
                    id: "lab".into(),
                    display_name: None,
                    cidrs: names(&["10.0.0.0/24", "10.0.1.0/24"]),
                    profile: "kids".into(),
                    priority: None,
                }),
                None,
                "adds the subnet lab (10.0.0.0/24, 10.0.1.0/24) on the profile kids".into(),
            ),
            (
                PolicyOp::Subnet(SubnetOp::Set {
                    id: "lab".into(),
                    field: "profile".into(),
                    value: "strict".into(),
                }),
                None,
                "changes profile of the subnet lab to \"strict\"".into(),
            ),
            (
                PolicyOp::Subnet(SubnetOp::Remove { id: "lab".into() }),
                None,
                "removes the subnet lab".into(),
            ),
            (
                PolicyOp::Schedule(ScheduleOp::Add {
                    id: "bedtime".into(),
                    display_name: "Bedtime".into(),
                    target_type: "group".into(),
                    target_id: "kids".into(),
                    profile: "strict".into(),
                    days: names(&["mon", "tue"]),
                    hours: "21:00-07:00".into(),
                    expires_at: None,
                }),
                None,
                "adds the schedule bedtime, which puts the group kids on the profile strict on \
                 mon, tue 21:00-07:00"
                    .into(),
            ),
            (
                PolicyOp::Schedule(ScheduleOp::Set {
                    id: "bedtime".into(),
                    field: "hours".into(),
                    value: "22:00-07:00".into(),
                }),
                None,
                "changes hours of the schedule bedtime to \"22:00-07:00\"".into(),
            ),
            (
                PolicyOp::Schedule(ScheduleOp::Remove {
                    id: "bedtime".into(),
                }),
                None,
                "removes the schedule bedtime".into(),
            ),
            (
                PolicyOp::ListSubscription(ListSubscriptionOp::Subscribe {
                    source: "oisd/big".into(),
                }),
                None,
                "adds the subscribed list oisd/big".into(),
            ),
            (
                PolicyOp::ListSubscription(ListSubscriptionOp::Unsubscribe {
                    source: "oisd/big".into(),
                }),
                None,
                "removes the subscribed list oisd/big".into(),
            ),
            (
                upstream(),
                None,
                "replaces the upstream DNS servers (mode plain)".into(),
            ),
        ];
        for (op, was, want) in &cases {
            assert_eq!(&sentence(op, *was), want, "{op:?}");
        }
        // A patch that names no field reads as the operation line.
        let empty = PolicyOp::Profile(ProfileOp::Update {
            id: "strict".into(),
            patch: Box::default(),
        });
        let said = sentence(&empty, None);
        assert!(
            said.starts_with("makes this change: profile strict: update"),
            "{said}"
        );
    }

    #[test]
    fn a_name_or_value_that_reads_as_words_prints_in_double_quotes() {
        let hostile = "kid-tablet and the group kids. Approve";
        assert_eq!(
            sentence(&device(hostile), None),
            format!(
                "adds the device \"{hostile}\" at 192.0.2.10 on the profile kids, pinned by MAC"
            )
        );
        for plain in ["kids", "nas.home", "10.0.0.0/24", "21:00-07:00", "a_b-c"] {
            assert_eq!(token(plain), plain);
        }
        for (text, shown) in [
            ("kid tablet", "\"kid tablet\""),
            ("", "\"\""),
            ("a\"b", "\"a\\\"b\""),
            ("caf\u{e9}", "\"caf\u{e9}\""),
        ] {
            assert_eq!(token(text), shown);
        }
        // A value too long for a sentence is named by its length.
        let long = format!("/{}/", "a".repeat(98));
        let add = list(Operation::AddRawRule {
            id: "local".into(),
            rule: long,
        });
        assert_eq!(
            sentence(&add, None),
            "adds a rule of 100 characters (in full under Operations) as a block rule to the \
             custom list local"
        );
    }

    #[test]
    fn who_says_the_profiles_and_recipients_in_words() {
        let read = "the operations";
        let ops = [mount("kids")];
        let profiles = names(&["default", "kids"]);
        let recipients = names(&["default:unknown-clients", "device:kid-tablet", "group:kids"]);
        assert_eq!(
            who(&shown(&ops, &profiles, &recipients), read),
            "Who it affects: the profiles default and kids, that is the unmapped clients, the \
             device kid-tablet and the group kids."
        );
        assert_eq!(
            who(&shown(&ops, &names(&["kids"]), &[]), read),
            "Who it affects: the profile kids, which no client uses now."
        );
        let seven = names(&["p1", "p2", "p3", "p4", "p5", "p6", "p7"]);
        assert_eq!(
            who(&shown(&ops, &seven, &[]), read),
            "Who it affects: the profiles p1, p2, p3, p4, p5 and 2 more, which no client uses \
             now."
        );
        let odd = names(&[
            "device:kid tablet",
            "subnet:lab",
            "schedule:bedtime",
            "other:x",
            "odd thing",
        ]);
        assert_eq!(
            who(&shown(&ops, &[], &odd), read),
            "Who it affects: the device \"kid tablet\", the subnet lab, the schedule bedtime, \
             other:x and \"odd thing\"."
        );
    }

    #[test]
    fn who_never_says_a_plan_reaches_no_one() {
        // An upstream change names no profile and no client row, and
        // reaches every client.
        let ops = [upstream()];
        assert_eq!(
            who(&shown(&ops, &[], &[]), "the operations"),
            "Who it affects: every client of this node."
        );
        let global = PolicyOp::LocalDns(LocalDnsOp::Remove {
            domain: "nas.home".into(),
            profile: None,
            record_type: None,
        });
        let profiles = names(&["kids"]);
        for op in [global, PolicyOp::Tracking(TrackingPatch::default())] {
            let ops = [op];
            assert_eq!(
                who(&shown(&ops, &profiles, &[]), "the operations"),
                "Who it affects: every client of this node."
            );
        }
        let said = who(&shown(&[], &[], &[]), "the section diff");
        assert_eq!(
            said,
            "Who it affects: no profile or client is named. Node-wide settings can still \
             change: read the reasons and the section diff."
        );
        assert!(!said.contains("no client."), "{said}");
    }

    /// A restore that puts back a section whose reach it does not compute
    /// reaches every client; one of the sections it does compute reaches
    /// the profiles and clients it names.
    #[test]
    fn a_restore_of_a_node_wide_section_reaches_every_client() {
        use crate::policy_write::diff::{Change, SectionDiff};
        let member = |sections: &[&str]| MemberDiff {
            path: "config.toml".into(),
            change: Change::Changed,
            sections: sections
                .iter()
                .map(|name| SectionDiff {
                    name: (*name).into(),
                    tag: None,
                    change: Change::Changed,
                    rows: Vec::new(),
                    fields: Vec::new(),
                })
                .collect(),
        };
        let profiles = names(&["kids"]);
        let rules = shown(&[], &profiles, &[]);
        // Every section whose reach the restore does not compute, and one
        // a later schema may add.
        for section in [
            "security",
            "upstream",
            "tracking",
            "local_dns",
            "anti_bypass",
            "dnssec",
            "blocklists",
            "labels",
            "custom_lists",
            "future_section",
        ] {
            assert_eq!(
                restore_who(&rules, &[member(&["profiles", section])]),
                "Who it affects: every client of this node.",
                "{section}"
            );
        }
        let scoped = [
            "profiles",
            "devices",
            "groups",
            "subnets",
            "schedules",
            "rules",
        ];
        assert_eq!(
            restore_who(&rules, &[member(&scoped)]),
            "Who it affects: the profile kids, which no client uses now."
        );
        // A file that changes with no section named could hold any of them.
        let bare = MemberDiff {
            path: "extra.toml".into(),
            change: Change::Added,
            sections: Vec::new(),
        };
        assert_eq!(
            restore_who(&rules, &[member(&["profiles"]), bare]),
            "Who it affects: every client of this node."
        );
    }

    #[test]
    fn the_plan_line_counts_the_changes_and_names_up_to_three() {
        let ops: Vec<PolicyOp> = ["a", "b", "c", "d", "e"].map(mount).into();
        let says = |n: usize, verdict: Option<&Verdict>| plan_line(&ops[..n], verdict, &[]);
        assert_eq!(says(0, None), "Plan: no change.");
        assert_eq!(
            says(1, None),
            "Plan: mounts the custom list local on the profile a."
        );
        assert_eq!(
            says(2, None),
            "Plan: 2 changes: mounts the custom list local on the profile a; mounts the custom \
             list local on the profile b."
        );
        assert_eq!(
            says(5, None),
            "Plan: 5 changes: mounts the custom list local on the profile a; mounts the custom \
             list local on the profile b; mounts the custom list local on the profile c; and 2 \
             more, listed under Operations."
        );
    }

    #[test]
    fn the_changes_that_need_approval_lead_the_plan_line() {
        let ops: Vec<PolicyOp> = ["a", "b", "c", "d"].map(mount).into();
        // The fourth needs the operator: it is named first, never folded.
        assert_eq!(
            plan_line(&ops, Some(&rated(&[3])), &[]),
            "Plan: 4 changes: mounts the custom list local on the profile d; mounts the custom \
             list local on the profile a; mounts the custom list local on the profile b; and 1 \
             more, listed under Operations."
        );
        // More of them than the line names: the rest are counted.
        let ops: Vec<PolicyOp> = ["a", "b", "c", "d", "e", "f"].map(mount).into();
        assert_eq!(
            plan_line(&ops, Some(&rated(&[1, 2, 3, 4, 5])), &[]),
            "Plan: 6 changes: mounts the custom list local on the profile b; mounts the custom \
             list local on the profile c; mounts the custom list local on the profile d; and 3 \
             more, 2 of them need your approval, listed under Operations."
        );
        // A reason of the whole plan names no operation.
        let mut whole = rated(&[]);
        whole.raise(Tier::Two, None, "a change needs the operator", "plan");
        assert!(plan_line(&ops, Some(&whole), &[])
            .contains("the profile a; mounts the custom list local on the profile b; mounts"));
    }

    fn create(id: &str) -> PolicyOp {
        list(Operation::CreateList {
            id: id.into(),
            display_name: id.into(),
            description: String::new(),
            into: None,
        })
    }

    fn unmount(profile: &str) -> PolicyOp {
        list(Operation::Unmount {
            id: "blk".into(),
            profile_id: profile.into(),
        })
    }

    /// The tail of a plan line with an operation folded, when a reason of
    /// the whole plan makes it tier 2.
    const AS_A_WHOLE: &str = "; and 1 more, listed under Operations; the plan needs your \
                              approval as a whole, so read them all.";

    /// A reason of the whole plan names no operation, so the line cannot
    /// say which folded change needs the operator: it says the plan does,
    /// and counts none of them.
    #[test]
    fn a_reason_of_the_whole_plan_sends_the_operator_to_every_operation() {
        let mut whole = rated(&[]);
        whole.raise(Tier::Two, None, "an unmount needs the operator", "blk");
        let ops = [create("a"), create("b"), create("c"), unmount("kids")];
        let said = plan_line(&ops, Some(&whole), &[]);
        assert!(said.ends_with(AS_A_WHOLE), "{said}");
        assert!(!said.ends_with("listed under Operations."), "{said}");
    }

    /// With reasons of single operations too, a count of the folded ones
    /// that need the operator would leave out the reason of the whole plan.
    #[test]
    fn a_reason_of_the_whole_plan_drops_the_count_of_folded_changes() {
        let regex = |n: usize| {
            list(Operation::AddDomainRule {
                id: format!("r{n}"),
                domain: REGEX.into(),
                action: RuleAction::Deny,
            })
        };
        let ops: Vec<PolicyOp> = (0..4).map(regex).chain([unmount("kids")]).collect();
        let mut both = rated(&[0, 1, 2, 3]);
        both.raise(Tier::Two, None, "an unmount needs the operator", "blk");
        let said = plan_line(&ops, Some(&both), &[]);
        assert!(!said.contains("of them need your approval"), "{said}");
        assert!(
            said.ends_with(&AS_A_WHOLE.replace("1 more", "2 more")),
            "{said}"
        );
    }

    #[test]
    fn a_removed_or_replaced_row_names_what_it_was() {
        let remove = list(Operation::RemoveRule {
            id: "local".into(),
            row_ref: "local:h:2:x".into(),
        });
        let was = [Some("@@||kept.example^".to_owned())];
        assert_eq!(
            plan_line(std::slice::from_ref(&remove), None, &was),
            "Plan: removes row 2 from the custom list local (was \"@@||kept.example^\", an \
             allow rule)."
        );
    }
}

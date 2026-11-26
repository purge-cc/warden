//! The tier of a plan: how an agent may apply it. Each operation is rated
//! on its own here; what a plan takes away from filtering is judged on the
//! whole plan, the state before against the state after.
//!
//! Every match below names every variant and every field, with no `_` arm,
//! so a new operation or a new field fails to compile until it has a tier.

use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};

use super::{coverage, psl};
use crate::config::custom_list::compose_line;
use crate::config::loader::LoadedConfigV5;
use crate::config::schema::{Id, LabelKind};
use crate::config::settings::ClientConfig;
use crate::ipc::protocol::{DevicePatch, ProfileUpdatePatch, TrackingPatch};
use crate::lists::catalog::is_catalog_origin;
use crate::operator_rules::{Operation, RuleAction};
use crate::policy_write::restore;
use crate::policy_write::{
    DeviceOp, GroupOp, LabelOp, ListSubscriptionOp, LocalDnsOp, PlanView, PolicyOp, ProfileOp,
    RewriteOp, ScheduleOp, SecurityOp, SubnetOp, Tier, UpstreamOp,
};

/// The `[security]` sections an agent may change, with approval. Staging
/// refuses unknown keys too; this is the second line behind it.
const SECURITY_SECTIONS: &[&str] = &["rrl", "rate_limit", "tunneling"];

/// The reasons that wait for the operator at every level, Automatic too:
/// what the classifier cannot judge, and a restore it cannot trust.
pub(crate) const OPERATOR_ONLY: [&str; 4] = [
    coverage::UNMODELLED,
    psl::UNPARSEABLE,
    restore::MISSING_RECORD,
    restore::DISCARDS_LATER,
];

/// How a plan may be applied, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The strictest tier any rule gave the plan.
    pub tier: Tier,
    /// Every rule that raised the plan above tier 1, in the order found.
    pub reasons: Vec<Reason>,
    /// What the plan changes in filtering coverage, for the approver.
    pub coverage: Vec<CoverageChange>,
}

impl Default for Verdict {
    /// Tier 1 with no reason: what an empty plan gets.
    fn default() -> Self {
        Self {
            tier: Tier::One,
            reasons: Vec::new(),
            coverage: Vec::new(),
        }
    }
}

impl Verdict {
    /// Records that `rule` needs at least `tier` for `subject`. The subject
    /// quotes agent text (rules, ids, names), so it is made safe for a
    /// terminal here, before any operator screen or record shows it.
    pub fn raise(
        &mut self,
        tier: Tier,
        op_index: Option<usize>,
        rule: &'static str,
        subject: impl Into<String>,
    ) {
        let subject = subject.into();
        self.raise_split(tier, op_index, rule, subject.clone(), subject);
    }

    /// [`Self::raise`] with the subject an agent reads where it differs
    /// from the operator's, both made safe for a terminal.
    pub fn raise_split(
        &mut self,
        tier: Tier,
        op_index: Option<usize>,
        rule: &'static str,
        subject: String,
        agent_subject: String,
    ) {
        let safe = |text: &str| crate::tui::text::terminal_safe(text).into_owned();
        self.tier = self.tier.max(tier);
        self.reasons.push(Reason {
            tier,
            op_index,
            rule,
            subject: safe(&subject),
            agent_subject: safe(&agent_subject),
        });
    }

    /// The reasons with one line per rule and subject, for the operator:
    /// two operations that break the same rule on the same subject show
    /// once. The agent gets every reason, with its operation.
    pub fn distinct_reasons(&self) -> Vec<&Reason> {
        let mut seen = BTreeSet::new();
        self.reasons
            .iter()
            .filter(|reason| seen.insert((reason.rule, reason.subject.as_str())))
            .collect()
    }
}

/// Judges a staged plan: each operation on its own, then the whole plan.
pub fn classify(view: &PlanView<'_>) -> Verdict {
    judge(view.operations, view.before, view.after)
}

/// [`classify`] on the operations and the trees before and after them.
pub(crate) fn judge(
    operations: &[PolicyOp],
    before: &LoadedConfigV5,
    after: &LoadedConfigV5,
) -> Verdict {
    let mut verdict = Verdict::default();
    let default = before.config.server.default_profile.as_ref();
    rate_operations(operations, default.map(Id::as_str), &mut verdict);
    coverage::assess(operations, before, after, &mut verdict);
    verdict
}

/// A classify hook for one engine call and the cell it leaves its verdict
/// in. The engine takes the hook by value and the caller reads the cell
/// once the call returns, so each call builds a fresh pair. A hook asked a
/// second time answers tier 3: its cell already holds the verdict of
/// another staging.
pub fn classifier() -> (
    impl Fn(&PlanView<'_>) -> Tier + Send + Sync + 'static,
    Arc<OnceLock<Verdict>>,
) {
    let cell = Arc::new(OnceLock::new());
    let slot = Arc::clone(&cell);
    let hook = move |view: &PlanView<'_>| {
        let verdict = classify(view);
        let tier = verdict.tier;
        slot.set(verdict).map_or(Tier::Three, |()| tier)
    };
    (hook, cell)
}

/// One rule that raised the tier of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason {
    pub tier: Tier,
    /// The operation the rule found, `None` for a whole-plan rule.
    pub op_index: Option<usize>,
    /// The rule, in words for the agent and the operator.
    pub rule: &'static str,
    /// What the rule found: an operation, a profile, a device or a rule.
    pub subject: String,
    /// `subject` as an agent reads it: a `[[blocklists]]` id in it is the
    /// id `list_blocklists` shows, as the id of a URL list can hold a key.
    pub agent_subject: String,
}

/// A change in what a profile filters, found on the whole plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoverageChange {
    /// `profile` no longer denies `item`.
    DenyLost {
        profile: String,
        item: String,
        devices: usize,
    },
    /// `profile` now allows `item`.
    AllowGained {
        profile: String,
        item: String,
        devices: usize,
    },
    /// `device` resolves to `to` instead of `from` after the plan.
    DeviceMoved {
        device: String,
        from: String,
        to: String,
    },
}

/// Rates every operation on its own and records each one above tier 1.
/// The plan takes the strictest; an empty plan stays tier 1.
/// `default_profile` is the default profile's id before the plan.
pub fn rate_operations(
    operations: &[PolicyOp],
    default_profile: Option<&str>,
    verdict: &mut Verdict,
) {
    for (i, op) in operations.iter().enumerate() {
        let (tier, rule) = match op {
            // A delete and a create of the default id can leave every
            // setting as it was, so the whole-plan pass sees nothing.
            PolicyOp::Profile(
                ProfileOp::Create {
                    id,
                    display_name: _,
                }
                | ProfileOp::Delete { id },
            ) if Some(id.as_str()) == default_profile => (
                Tier::Three,
                "the default profile is never replaced through an agent",
            ),
            _ => op_tier(op),
        };
        if tier > Tier::One {
            verdict.raise(tier, Some(i), rule, op.short_line());
        }
    }
}

/// The tier an operation needs on its own, with the rule that sets it.
type Rating = (Tier, &'static str);

const ONE: Rating = (Tier::One, "allowed");
const DELETE: Rating = (Tier::Two, "a delete");
const OWNER_LABEL: Rating = (Tier::Three, "the owner label is never set through an agent");
const OWNER_OR_NOTES: Rating = (
    Tier::Three,
    "device owner and notes are never set through an agent",
);
/// The rule of a device network name, on an operation and in the
/// whole-plan pass.
pub(crate) const NETWORK_NAME_RULE: &str = "a device network name answers every client, like a \
     global local record; only the operator sets it";
/// The rule of a list from an external URL, as the operator reads it.
pub(crate) const EXTERNAL_LIST_RULE: &str = "a list from an external URL: \
     Warden trusts its host for the download, knows its size only after the download, and \
     connects to whatever address that host name resolves to at each refresh";
/// The rule of a tunneling exemption that names a public suffix, as the
/// operator reads it.
pub(crate) const EXEMPT_SUFFIX_RULE: &str = "an exemption that names no registrable domain turns \
     off tunneling detection for a whole namespace; only the operator sets it";
/// The rule of a record or rewrite for every name under a public suffix,
/// as the operator reads it.
pub(crate) const WILDCARD_SUFFIX_RULE: &str = "a record or rewrite for every name under a public \
     suffix answers a whole namespace; only the operator sets it";
const LOCAL_DNS: Rating = (
    Tier::Two,
    "a local DNS record answers a name for the profile's clients",
);
const REWRITE: Rating = (
    Tier::Two,
    "a rewrite changes the answer to a name for the profile's clients",
);
const UPSTREAM: Rating = (
    Tier::Two,
    "upstream servers receive every query this node does not answer itself, and on a cluster \
     primary every secondary takes them at its next sync",
);

/// `rating`, or tier 3 when the op answers every name under a public
/// suffix; a name the grammar refuses fails closed.
fn wildcard_tier(name: &str, match_subdomains: bool, rating: Rating) -> Rating {
    let line = compose_line(name, false).unwrap_or_default();
    if match_subdomains && psl::check_rule(&line).blocker().is_some() {
        (Tier::Three, WILDCARD_SUFFIX_RULE)
    } else {
        rating
    }
}

fn op_tier(op: &PolicyOp) -> Rating {
    match op {
        PolicyOp::CustomList(op) => custom_list_tier(op),
        PolicyOp::Group(op) => match op {
            // A group's profile and members move devices: the whole-plan
            // pass judges where to.
            GroupOp::Add {
                id: _,
                display_name: _,
                profile: _,
                priority: _,
                devices: _,
            } => ONE,
            GroupOp::Set {
                id: _,
                field,
                value: _,
            } => match field.as_str() {
                "display_name" | "profile" | "priority" | "devices" => ONE,
                _ => (Tier::Three, "unknown group field"),
            },
            GroupOp::Remove { id: _ } => DELETE,
        },
        PolicyOp::Label(op) => match op {
            LabelOp::Add {
                id: _,
                kind,
                display_name: _,
                description: _,
            } => label_kind_tier(*kind).unwrap_or(ONE),
            LabelOp::Set {
                id: _,
                kind,
                field,
                value: _,
            } => label_kind_tier(*kind).unwrap_or(match field.as_str() {
                "display_name" | "description" => ONE,
                // A kind move changes what the label means on every device.
                _ => (Tier::Three, "label kind or unknown label field"),
            }),
            LabelOp::Remove { id: _, kind } => label_kind_tier(*kind).unwrap_or(DELETE),
        },
        PolicyOp::Device(op) => match op {
            DeviceOp::Add(client) => client_tier(client),
            DeviceOp::Update { name: _, patch } => device_patch_tier(patch),
            // The groups a device ends in are judged on the whole plan.
            DeviceOp::Groups {
                name: _,
                join: _,
                leave: _,
                now: _,
            } => ONE,
            DeviceOp::Remove { name: _ } => DELETE,
        },
        PolicyOp::Profile(op) => match op {
            ProfileOp::Create {
                id: _,
                display_name: _,
            } => ONE,
            ProfileOp::Update { id: _, patch } => profile_patch_tier(patch),
            ProfileOp::Delete { id: _ } => DELETE,
        },
        PolicyOp::Tracking(TrackingPatch {
            query_log_enabled: _,
            retention_days: _,
            log_mode: _,
        }) => (
            Tier::Two,
            "a log or tracking setting changes what Warden records",
        ),
        PolicyOp::LocalDns(LocalDnsOp::Add {
            domain,
            record_type: _,
            value: _,
            profile: _,
            match_subdomains,
            ttl_secs: _,
        }) => wildcard_tier(domain, *match_subdomains, LOCAL_DNS),
        PolicyOp::LocalDns(LocalDnsOp::Remove {
            domain: _,
            profile: _,
            record_type: _,
        }) => LOCAL_DNS,
        PolicyOp::Rewrite(RewriteOp::Add {
            from,
            to: _,
            profile: _,
            match_subdomains,
        }) => wildcard_tier(from, *match_subdomains, REWRITE),
        PolicyOp::Rewrite(RewriteOp::Remove {
            from: _,
            profile: _,
        }) => REWRITE,
        PolicyOp::Security(op) => match op {
            SecurityOp::Set { key, value: _ } => {
                let section = key.split_once('.').map_or("", |(section, _)| section);
                // The engine's `find_knob` refuses every key outside its knob
                // list first, so this branch is defence in depth.
                if SECURITY_SECTIONS.contains(&section) {
                    (
                        Tier::Two,
                        "a security setting changes how Warden limits or refuses queries",
                    )
                } else {
                    (Tier::Three, "unknown security setting")
                }
            }
            // A public suffix as an exemption turns detection off for every
            // name under it.
            SecurityOp::TunnelingExempt { domain } => {
                let line = compose_line(domain, false).unwrap_or_default();
                match psl::check_rule(&line).blocker() {
                    Some(_) => (Tier::Three, EXEMPT_SUFFIX_RULE),
                    None => (
                        Tier::Two,
                        "a security setting changes how Warden limits or refuses queries",
                    ),
                }
            }
            SecurityOp::TunnelingUnexempt { domain: _ } => (
                Tier::Two,
                "a security setting changes how Warden limits or refuses queries",
            ),
        },
        PolicyOp::Subnet(op) => match op {
            SubnetOp::Add {
                id: _,
                display_name: _,
                cidrs: _,
                profile: _,
                priority: _,
            }
            | SubnetOp::Remove { id: _ } => (
                Tier::Two,
                "a subnet maps every client in its range to a profile",
            ),
            SubnetOp::Set {
                id: _,
                field,
                value: _,
            } => match field.as_str() {
                "display_name" | "profile" | "priority" | "cidrs" => (
                    Tier::Two,
                    "a subnet maps every client in its range to a profile",
                ),
                _ => (Tier::Three, "unknown subnet field"),
            },
        },
        PolicyOp::Schedule(op) => match op {
            ScheduleOp::Add {
                id: _,
                display_name: _,
                target_type: _,
                target_id: _,
                profile: _,
                days: _,
                hours: _,
                expires_at: _,
            }
            | ScheduleOp::Remove { id: _ } => (
                Tier::Two,
                "a schedule moves clients to another profile for part of the day",
            ),
            ScheduleOp::Set {
                id: _,
                field,
                value: _,
            } => match field.as_str() {
                "display_name" | "profile" | "days" | "hours" | "expires_at" => (
                    Tier::Two,
                    "a schedule moves clients to another profile for part of the day",
                ),
                _ => (Tier::Three, "unknown schedule field"),
            },
        },
        PolicyOp::ListSubscription(op) => match op {
            ListSubscriptionOp::Subscribe { source: _ } => {
                // Per URL: a catalog id whose entry names another host is
                // an external list too.
                if op.url().is_some_and(|url| is_catalog_origin(&url)) {
                    ONE
                } else {
                    (Tier::Two, EXTERNAL_LIST_RULE)
                }
            }
            ListSubscriptionOp::Unsubscribe { source: _ } => {
                (Tier::Two, "an unsubscribe from a list")
            }
        },
        PolicyOp::Upstream(UpstreamOp::Set {
            mode: _,
            servers: _,
        }) => UPSTREAM,
    }
}

fn custom_list_tier(op: &Operation) -> Rating {
    match op {
        Operation::CreateList {
            id: _,
            display_name: _,
            description: _,
            into: _,
        }
        | Operation::SetMetadata {
            id: _,
            display_name: _,
            description: _,
        } => ONE,
        // The rule an operation adds is tested here; what it, a removal,
        // a mount or an unmount does to coverage is judged on the whole
        // plan.
        Operation::AddDomainRule {
            id: _,
            domain,
            action,
        } => {
            // A domain the grammar refuses leaves an empty line, which the
            // test cannot read either.
            let line = compose_line(domain, *action == RuleAction::Allow).unwrap_or_default();
            rule_tier(&line)
        }
        Operation::AddRawRule { id: _, rule }
        | Operation::ReplaceRule {
            id: _,
            row_ref: _,
            rule,
        } => rule_tier(rule),
        Operation::RemoveRule { id: _, row_ref: _ }
        | Operation::Mount {
            id: _,
            profile_id: _,
        }
        | Operation::Unmount {
            id: _,
            profile_id: _,
        } => ONE,
        // A cascade unmounts from every profile in one step, with no
        // unmount for the plan to judge.
        Operation::DeleteList {
            id: _,
            cascade_unmount: true,
        } => (
            Tier::Three,
            "a list delete that unmounts is never applied through an agent",
        ),
        Operation::DeleteList {
            id: _,
            cascade_unmount: false,
        } => DELETE,
    }
}

fn rule_tier(rule: &str) -> Rating {
    psl::check_rule(rule)
        .blocker()
        .map_or(ONE, |blocker| (Tier::Two, blocker))
}

/// `Some` for a label kind an agent never touches.
fn label_kind_tier(kind: LabelKind) -> Option<Rating> {
    match kind {
        LabelKind::Owner => Some(OWNER_LABEL),
        LabelKind::DeviceType | LabelKind::Department => None,
    }
}

fn client_tier(client: &ClientConfig) -> Rating {
    // The profile and group are judged on the whole plan.
    let ClientConfig {
        name: _,
        ip: _,
        mac: _,
        mac_aliases: _,
        profile: _,
        owner,
        device_type: _,
        department: _,
        group: _,
        notes,
    } = client;
    if owner.is_some() || notes.is_some() {
        OWNER_OR_NOTES
    } else {
        ONE
    }
}

fn device_patch_tier(patch: &DevicePatch) -> Rating {
    // The profile and groups are judged on the whole plan.
    let DevicePatch {
        new_name: _,
        ip: _,
        profile: _,
        mac: _,
        network_name,
        network_name_wildcard,
        mac_aliases: _,
        owner,
        device_type: _,
        department: _,
        groups: _,
        notes,
        unfiltered,
        retired_tags,
    } = patch;
    if owner.is_some() || notes.is_some() {
        OWNER_OR_NOTES
    } else if retired_tags.is_some() {
        (Tier::Three, "device tags are never set through an agent")
    } else if network_name.is_some() || network_name_wildcard.is_some() {
        (Tier::Three, NETWORK_NAME_RULE)
    } else if unfiltered.is_some() {
        // On, it switches filtering off for the device; off is the
        // operator's call too.
        (
            Tier::Two,
            "a device's unfiltered opt-out switches the downloaded lists off or on for it",
        )
    } else {
        ONE
    }
}

fn profile_patch_tier(patch: &ProfileUpdatePatch) -> Rating {
    // `block_all` and list overrides are judged on the whole plan. The
    // block response and TTL change no coverage, but the tier-1 row does
    // not name them.
    let ProfileUpdatePatch {
        display_name: _,
        block_response,
        blocked_ttl_secs,
        block_all: _,
        admin_rules,
        ecs,
        retired_tags,
        lists: _,
        custom_lists,
    } = patch;
    if admin_rules.is_some() || retired_tags.is_some() || custom_lists.is_some() {
        // Mounts go through the custom list operations, which the whole
        // plan judges; the other two are retired.
        (
            Tier::Three,
            "this profile field is never set through an agent",
        )
    } else if ecs.is_some() {
        (
            Tier::Two,
            "a profile's ECS setting changes what Warden sends upstream about the client's network",
        )
    } else if block_response.is_some() {
        (
            Tier::Two,
            "a profile's block response changes the answer a blocked name gets",
        )
    } else if blocked_ttl_secs.is_some() {
        (
            Tier::Two,
            "a profile's blocked-answer TTL changes how long a device keeps a blocked answer",
        )
    } else {
        ONE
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
    use super::*;
    use crate::config::settings::UpstreamMode;
    use crate::ipc::protocol::{
        AdminRulesPatch, CustomListMountPatch, EcsPatch, ListPolicyPatch, TagsPatch,
    };

    fn tier_of(ops: &[PolicyOp]) -> Verdict {
        let mut verdict = Verdict::default();
        rate_operations(ops, None, &mut verdict);
        verdict
    }

    fn one(op: PolicyOp) -> Tier {
        tier_of(&[op]).tier
    }

    fn list(op: Operation) -> PolicyOp {
        PolicyOp::CustomList(op)
    }

    fn client(owner: Option<&str>, notes: Option<&str>) -> ClientConfig {
        ClientConfig {
            name: "tablet".into(),
            ip: "192.0.2.10".parse().unwrap(),
            mac: None,
            mac_aliases: Vec::new(),
            profile: "kids".into(),
            owner: owner.map(Into::into),
            device_type: None,
            department: None,
            group: None,
            notes: notes.map(Into::into),
        }
    }

    fn device(patch: DevicePatch) -> PolicyOp {
        PolicyOp::Device(DeviceOp::Update {
            name: "tablet".into(),
            patch,
        })
    }

    fn profile(patch: ProfileUpdatePatch) -> PolicyOp {
        PolicyOp::Profile(ProfileOp::Update {
            id: "kids".into(),
            patch: Box::new(patch),
        })
    }

    fn subscribe(source: &str) -> PolicyOp {
        PolicyOp::ListSubscription(ListSubscriptionOp::Subscribe {
            source: source.into(),
        })
    }

    fn upstream() -> PolicyOp {
        PolicyOp::Upstream(UpstreamOp::Set {
            mode: UpstreamMode::Plain,
            servers: vec!["192.0.2.1:53".into()],
        })
    }

    #[test]
    fn an_empty_plan_is_tier_one() {
        let verdict = tier_of(&[]);
        assert_eq!(verdict.tier, Tier::One);
        assert!(verdict.reasons.is_empty());
    }

    #[test]
    fn the_strictest_operation_decides_and_each_one_is_named() {
        let ops = [
            list(Operation::SetMetadata {
                id: "games".into(),
                display_name: Some("Games".into()),
                description: None,
            }),
            PolicyOp::Group(GroupOp::Remove { id: "iot".into() }),
            list(Operation::DeleteList {
                id: "games".into(),
                cascade_unmount: true,
            }),
        ];
        let verdict = tier_of(&ops);
        assert_eq!(verdict.tier, Tier::Three);
        let found: Vec<_> = verdict
            .reasons
            .iter()
            .map(|r| (r.op_index, r.tier))
            .collect();
        assert_eq!(found, [(Some(1), Tier::Two), (Some(2), Tier::Three)]);
        assert_eq!(verdict.reasons[1].subject, ops[2].short_line());
    }

    #[test]
    fn every_operation_has_its_row() {
        let rows: Vec<(PolicyOp, Tier)> = vec![
            (
                list(Operation::CreateList {
                    id: "games".into(),
                    display_name: String::new(),
                    description: String::new(),
                    into: None,
                }),
                Tier::One,
            ),
            (
                list(Operation::SetMetadata {
                    id: "games".into(),
                    display_name: None,
                    description: Some("why".into()),
                }),
                Tier::One,
            ),
            (
                list(Operation::AddDomainRule {
                    id: "games".into(),
                    domain: "example.com".into(),
                    action: RuleAction::Deny,
                }),
                Tier::One,
            ),
            (
                list(Operation::AddRawRule {
                    id: "games".into(),
                    rule: "||example.com^".into(),
                }),
                Tier::One,
            ),
            (
                list(Operation::ReplaceRule {
                    id: "games".into(),
                    row_ref: "r1".into(),
                    rule: "||example.com^".into(),
                }),
                Tier::One,
            ),
            (
                list(Operation::RemoveRule {
                    id: "games".into(),
                    row_ref: "r1".into(),
                }),
                Tier::One,
            ),
            (
                list(Operation::Mount {
                    id: "games".into(),
                    profile_id: "kids".into(),
                }),
                Tier::One,
            ),
            (
                list(Operation::Unmount {
                    id: "games".into(),
                    profile_id: "kids".into(),
                }),
                Tier::One,
            ),
            (
                list(Operation::DeleteList {
                    id: "games".into(),
                    cascade_unmount: false,
                }),
                Tier::Two,
            ),
            (
                list(Operation::DeleteList {
                    id: "games".into(),
                    cascade_unmount: true,
                }),
                Tier::Three,
            ),
            (
                PolicyOp::Group(GroupOp::Add {
                    id: "iot".into(),
                    display_name: None,
                    profile: "kids".into(),
                    priority: None,
                    devices: vec!["tablet".into()],
                }),
                Tier::One,
            ),
            (
                PolicyOp::Group(GroupOp::Remove { id: "iot".into() }),
                Tier::Two,
            ),
            (
                PolicyOp::Label(LabelOp::Add {
                    id: "printer".into(),
                    kind: LabelKind::DeviceType,
                    display_name: None,
                    description: None,
                }),
                Tier::One,
            ),
            (
                PolicyOp::Label(LabelOp::Add {
                    id: "alice".into(),
                    kind: LabelKind::Owner,
                    display_name: None,
                    description: None,
                }),
                Tier::Three,
            ),
            (
                PolicyOp::Label(LabelOp::Remove {
                    id: "sales".into(),
                    kind: LabelKind::Department,
                }),
                Tier::Two,
            ),
            (
                PolicyOp::Label(LabelOp::Remove {
                    id: "alice".into(),
                    kind: LabelKind::Owner,
                }),
                Tier::Three,
            ),
            (
                PolicyOp::Device(DeviceOp::Add(client(None, None))),
                Tier::One,
            ),
            (
                PolicyOp::Device(DeviceOp::Add(client(Some("alice"), None))),
                Tier::Three,
            ),
            (
                PolicyOp::Device(DeviceOp::Add(client(None, Some("desk")))),
                Tier::Three,
            ),
            (
                PolicyOp::Device(DeviceOp::Remove {
                    name: "tablet".into(),
                }),
                Tier::Two,
            ),
            (
                PolicyOp::Profile(ProfileOp::Create {
                    id: "kids".into(),
                    display_name: "Kids".into(),
                }),
                Tier::One,
            ),
            (
                PolicyOp::Profile(ProfileOp::Delete { id: "kids".into() }),
                Tier::Two,
            ),
            (
                PolicyOp::Tracking(TrackingPatch {
                    query_log_enabled: Some(false),
                    ..TrackingPatch::default()
                }),
                Tier::Two,
            ),
            (
                PolicyOp::LocalDns(LocalDnsOp::Add {
                    domain: "nas.lan".into(),
                    record_type: "A".into(),
                    value: "192.0.2.5".into(),
                    profile: None,
                    match_subdomains: false,
                    ttl_secs: None,
                }),
                Tier::Two,
            ),
            (
                PolicyOp::LocalDns(LocalDnsOp::Remove {
                    domain: "nas.lan".into(),
                    profile: None,
                    record_type: None,
                }),
                Tier::Two,
            ),
            (
                PolicyOp::Rewrite(RewriteOp::Add {
                    from: "a.example".into(),
                    to: "b.example".into(),
                    profile: "kids".into(),
                    match_subdomains: false,
                }),
                Tier::Two,
            ),
            (
                PolicyOp::Rewrite(RewriteOp::Remove {
                    from: "a.example".into(),
                    profile: "kids".into(),
                }),
                Tier::Two,
            ),
            (
                PolicyOp::Security(SecurityOp::Set {
                    key: "rrl.slip_rate".into(),
                    value: "2".into(),
                }),
                Tier::Two,
            ),
            (
                PolicyOp::Security(SecurityOp::TunnelingExempt {
                    domain: "example.com".into(),
                }),
                Tier::Two,
            ),
            (
                PolicyOp::Security(SecurityOp::TunnelingUnexempt {
                    domain: "example.com".into(),
                }),
                Tier::Two,
            ),
            // A public suffix, in any case, as an exemption.
            (
                PolicyOp::Security(SecurityOp::TunnelingExempt {
                    domain: "co.uk".into(),
                }),
                Tier::Three,
            ),
            (
                PolicyOp::Security(SecurityOp::TunnelingExempt {
                    domain: "Github.IO".into(),
                }),
                Tier::Three,
            ),
            (
                PolicyOp::Security(SecurityOp::TunnelingUnexempt {
                    domain: "co.uk".into(),
                }),
                Tier::Two,
            ),
            (
                PolicyOp::Subnet(SubnetOp::Add {
                    id: "guests".into(),
                    display_name: None,
                    cidrs: vec!["192.0.2.0/24".into()],
                    profile: "kids".into(),
                    priority: None,
                }),
                Tier::Two,
            ),
            (
                PolicyOp::Subnet(SubnetOp::Set {
                    id: "guests".into(),
                    field: "profile".into(),
                    value: "open".into(),
                }),
                Tier::Two,
            ),
            (
                PolicyOp::Subnet(SubnetOp::Remove {
                    id: "guests".into(),
                }),
                Tier::Two,
            ),
            (
                PolicyOp::Schedule(ScheduleOp::Add {
                    id: "night".into(),
                    display_name: "Night".into(),
                    target_type: "group".into(),
                    target_id: "kids".into(),
                    profile: "kids".into(),
                    days: vec!["all".into()],
                    hours: "21:00-07:00".into(),
                    expires_at: None,
                }),
                Tier::Two,
            ),
            (
                PolicyOp::Schedule(ScheduleOp::Set {
                    id: "night".into(),
                    field: "hours".into(),
                    value: "22:00-07:00".into(),
                }),
                Tier::Two,
            ),
            (
                PolicyOp::Schedule(ScheduleOp::Remove { id: "night".into() }),
                Tier::Two,
            ),
            (subscribe("https://lists.purge.cc/ads.txt"), Tier::One),
            (subscribe("privacy/ads"), Tier::One),
            (subscribe("https://example.com/list.txt"), Tier::Two),
            (
                PolicyOp::ListSubscription(ListSubscriptionOp::Unsubscribe {
                    source: "privacy/ads".into(),
                }),
                Tier::Two,
            ),
            (upstream(), Tier::Two),
        ];
        for (op, want) in rows {
            assert_eq!(one(op.clone()), want, "{op:?}");
        }
    }

    /// The operator reads these two rules as the plan's warning, so each
    /// names what the approval accepts.
    #[test]
    fn an_external_list_and_an_upstream_say_what_the_approval_accepts() {
        let verdict = tier_of(&[subscribe("https://example.com/list.txt"), upstream()]);
        let rules: Vec<_> = verdict.reasons.iter().map(|reason| reason.rule).collect();
        let [list, servers] = rules.as_slice() else {
            panic!("{rules:?}")
        };
        assert_eq!(*list, EXTERNAL_LIST_RULE);
        assert!(servers.starts_with("upstream servers receive every query"));
        assert!(servers.ends_with("every secondary takes them at its next sync"));
    }

    #[test]
    fn a_rule_that_reaches_a_namespace_needs_the_operator() {
        let raw = |rule: &str| {
            one(list(Operation::AddRawRule {
                id: "games".into(),
                rule: rule.into(),
            }))
        };
        let domain = |domain: &str, action: RuleAction| {
            one(list(Operation::AddDomainRule {
                id: "games".into(),
                domain: domain.into(),
                action,
            }))
        };
        let replace = |rule: &str| {
            one(list(Operation::ReplaceRule {
                id: "games".into(),
                row_ref: "r1".into(),
                rule: rule.into(),
            }))
        };
        assert_eq!(raw("/.*/"), Tier::Two);
        assert_eq!(raw("@@||co.za^"), Tier::Two);
        assert_eq!(raw("||example.com^$third-party"), Tier::Two);
        assert_eq!(raw("@@||example.co.za^"), Tier::One);
        assert_eq!(domain("co.za", RuleAction::Allow), Tier::Two);
        assert_eq!(domain("com", RuleAction::Deny), Tier::Two);
        assert_eq!(domain("not a domain", RuleAction::Deny), Tier::Two);
        assert_eq!(domain("Example.CO.ZA", RuleAction::Allow), Tier::One);
        assert_eq!(replace("||github.io^"), Tier::Two);
        assert_eq!(replace("*.example.com^"), Tier::One);
    }

    #[test]
    fn set_fields_are_an_allowlist() {
        let group = |field: &str| {
            one(PolicyOp::Group(GroupOp::Set {
                id: "iot".into(),
                field: field.into(),
                value: "x".into(),
            }))
        };
        for field in ["display_name", "profile", "priority", "devices"] {
            assert_eq!(group(field), Tier::One, "{field}");
        }
        for field in ["tags", "Profile", "", "profile "] {
            assert_eq!(group(field), Tier::Three, "{field:?}");
        }

        let label = |kind: LabelKind, field: &str| {
            one(PolicyOp::Label(LabelOp::Set {
                id: "printer".into(),
                kind,
                field: field.into(),
                value: "x".into(),
            }))
        };
        assert_eq!(label(LabelKind::DeviceType, "display_name"), Tier::One);
        assert_eq!(label(LabelKind::Department, "description"), Tier::One);
        assert_eq!(label(LabelKind::DeviceType, "kind"), Tier::Three);
        assert_eq!(label(LabelKind::DeviceType, "id"), Tier::Three);
        assert_eq!(label(LabelKind::Owner, "display_name"), Tier::Three);

        let subnet = |field: &str| {
            one(PolicyOp::Subnet(SubnetOp::Set {
                id: "guests".into(),
                field: field.into(),
                value: "x".into(),
            }))
        };
        for field in ["display_name", "profile", "priority", "cidrs"] {
            assert_eq!(subnet(field), Tier::Two, "{field}");
        }
        assert_eq!(subnet("unfiltered"), Tier::Three);

        let schedule = |field: &str| {
            one(PolicyOp::Schedule(ScheduleOp::Set {
                id: "night".into(),
                field: field.into(),
                value: "x".into(),
            }))
        };
        for field in ["display_name", "profile", "days", "hours", "expires_at"] {
            assert_eq!(schedule(field), Tier::Two, "{field}");
        }
        for field in ["target_type", "target_id", "id"] {
            assert_eq!(schedule(field), Tier::Three, "{field}");
        }

        let security = |key: &str| {
            one(PolicyOp::Security(SecurityOp::Set {
                key: key.into(),
                value: "1".into(),
            }))
        };
        assert_eq!(security("rate_limit.burst"), Tier::Two);
        assert_eq!(security("tunneling.window_secs"), Tier::Two);
        for key in ["api.mcp_enabled", "rrl", "", "cluster.token_hash"] {
            assert_eq!(security(key), Tier::Three, "{key:?}");
        }
    }

    #[test]
    fn device_patch_fields() {
        assert_eq!(one(device(DevicePatch::default())), Tier::One);
        let moves = DevicePatch {
            new_name: Some("tablet-2".into()),
            ip: Some("192.0.2.11".parse().unwrap()),
            profile: Some("open".into()),
            mac: Some(Some("AA:BB:CC:DD:EE:FF".into())),
            mac_aliases: Some(Vec::new()),
            device_type: Some(Some("printer".into())),
            department: Some(None),
            groups: Some(vec!["iot".into()]),
            ..DevicePatch::default()
        };
        assert_eq!(one(device(moves)), Tier::One);
        for patch in [
            DevicePatch {
                owner: Some(Some("alice".into())),
                ..DevicePatch::default()
            },
            DevicePatch {
                owner: Some(None),
                ..DevicePatch::default()
            },
            DevicePatch {
                notes: Some(Some("desk".into())),
                ..DevicePatch::default()
            },
            DevicePatch {
                retired_tags: Some(Vec::new()),
                ..DevicePatch::default()
            },
            DevicePatch {
                network_name: Some(Some("bank.example".into())),
                ..DevicePatch::default()
            },
            DevicePatch {
                network_name: Some(None),
                ..DevicePatch::default()
            },
            DevicePatch {
                network_name_wildcard: Some(false),
                ..DevicePatch::default()
            },
            // The tier-2 opt-out beside it does not lower the tier.
            DevicePatch {
                network_name_wildcard: Some(true),
                unfiltered: Some(true),
                ..DevicePatch::default()
            },
        ] {
            assert_eq!(one(device(patch.clone())), Tier::Three, "{patch:?}");
        }
        for patch in [
            DevicePatch {
                unfiltered: Some(true),
                ..DevicePatch::default()
            },
            DevicePatch {
                unfiltered: Some(false),
                ..DevicePatch::default()
            },
        ] {
            assert_eq!(one(device(patch.clone())), Tier::Two, "{patch:?}");
        }
    }

    #[test]
    fn profile_patch_fields() {
        let open = ProfileUpdatePatch {
            display_name: Some("Kids".into()),
            block_all: Some(false),
            lists: Some(ListPolicyPatch::default()),
            ..ProfileUpdatePatch::default()
        };
        assert_eq!(one(profile(open)), Tier::One);
        // The tier-1 row does not name them.
        for patch in [
            ProfileUpdatePatch {
                block_response: Some(None),
                ..ProfileUpdatePatch::default()
            },
            ProfileUpdatePatch {
                blocked_ttl_secs: Some(Some(60)),
                ..ProfileUpdatePatch::default()
            },
        ] {
            assert_eq!(one(profile(patch.clone())), Tier::Two, "{patch:?}");
        }
        assert_eq!(
            one(profile(ProfileUpdatePatch {
                ecs: Some(EcsPatch::default()),
                ..ProfileUpdatePatch::default()
            })),
            Tier::Two
        );
        for patch in [
            ProfileUpdatePatch {
                admin_rules: Some(AdminRulesPatch::default()),
                ..ProfileUpdatePatch::default()
            },
            ProfileUpdatePatch {
                custom_lists: Some(CustomListMountPatch::default()),
                ..ProfileUpdatePatch::default()
            },
            ProfileUpdatePatch {
                retired_tags: Some(TagsPatch::default()),
                ecs: Some(EcsPatch::default()),
                ..ProfileUpdatePatch::default()
            },
        ] {
            assert_eq!(one(profile(patch.clone())), Tier::Three, "{patch:?}");
        }
    }

    #[test]
    fn only_the_catalog_host_subscribes_without_the_operator() {
        for source in [
            "http://lists.purge.cc/ads.txt",
            "https://lists.purge.cc.example.com/ads.txt",
            "https://lists.purge.cc@example.com/ads.txt",
            "https://lists.purge.cc:8443/ads.txt",
            "https://lists.purge.cc.example.org/ads.txt",
            "https://user@lists.purge.cc/ads.txt",
            "https://lists.purge.cc",
            "HTTPS://LISTS.PURGE.CC/ads.txt",
            " https://lists.purge.cc/ads.txt",
            "no-such/catalog-id",
        ] {
            assert_eq!(one(subscribe(source)), Tier::Two, "{source}");
        }
        for source in ["privacy/ads", "https://lists.purge.cc/ads.txt"] {
            assert_eq!(one(subscribe(source)), Tier::One, "{source}");
        }
    }

    #[test]
    fn a_classifier_pair_keeps_the_verdict_of_one_staging() {
        use crate::mcp::limits::MCP_LIMITS;
        use crate::operator_rules::OperatorRulesService;
        use crate::policy_write::{PolicyPlan, PolicyRequest};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let config = concat!(
            "schema_version = 5\n",
            "[upstream]\nservers = [\"192.0.2.1:53\"]\n",
            "[server]\ndefault_profile = \"household\"\n",
            "[profiles.household]\nblock_all = true\nlists = {}\n",
            "[profiles.spare]\nblock_all = true\nlists = {}\n",
        );
        std::fs::write(&path, config).unwrap();
        let service = OperatorRulesService::new(path);
        let request = PolicyRequest {
            request_id: "plan".into(),
            expected_config_revision: service.config_revision().unwrap(),
            operations: vec![PolicyOp::Profile(ProfileOp::Delete { id: "spare".into() })],
        };
        let (hook, cell) = classifier();
        let plan = PolicyPlan::build(&service, &request, MCP_LIMITS, &hook).unwrap();
        let verdict = cell.get().unwrap().clone();
        assert_eq!((plan.tier(), verdict.tier), (Tier::Two, Tier::Two));
        assert_eq!(verdict.reasons[0].op_index, Some(0));
        assert_eq!(verdict.reasons[0].rule, DELETE.1);

        // A second staging on the same pair cannot pass for the first.
        let again = PolicyPlan::build(&service, &request, MCP_LIMITS, &hook).unwrap();
        assert_eq!(again.tier(), Tier::Three);
        assert_eq!(cell.get(), Some(&verdict));
    }

    #[test]
    fn subjects_are_terminal_safe_and_the_operator_sees_each_once() {
        let unsafe_subject = "list \u{1b}[2Jx\u{202e}: delete";
        let mut verdict = Verdict::default();
        verdict.raise(Tier::Two, Some(0), DELETE.1, unsafe_subject);
        verdict.raise(Tier::Two, Some(3), DELETE.1, unsafe_subject);
        verdict.raise(Tier::Two, None, DELETE.1, "another");
        let clean = "list \u{fffd}[2Jx\u{fffd}: delete";
        let all: Vec<_> = verdict
            .reasons
            .iter()
            .map(|r| (r.op_index, r.subject.as_str()))
            .collect();
        assert_eq!(all, [(Some(0), clean), (Some(3), clean), (None, "another")]);
        let shown: Vec<_> = verdict
            .distinct_reasons()
            .into_iter()
            .map(|r| (r.op_index, r.subject.as_str()))
            .collect();
        assert_eq!(shown, [(Some(0), clean), (None, "another")]);
    }
}

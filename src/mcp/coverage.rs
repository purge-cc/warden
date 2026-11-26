//! The whole-plan pass: what a plan takes away from filtering, judged on
//! the configuration before against the configuration after. Splitting a
//! change over several operations, or ordering them, cannot hide it. A
//! restore is judged here as a forward plan, so a delete is tier 2, and a
//! change to a setting the pass does not model needs the operator.
//!
//! Any device that loses deny coverage is tier 2, and so is
//! more than one device ending the plan weaker. What stays tier 1 is the
//! repair path: one device that only gains allow rules, each passing the
//! rule test and held by no other device. Devices on the default profile
//! do not count there, since that profile has its own check. An allow list
//! is always tier 2.
//!
//! Where a client lands is computed statically, for every address a device
//! row holds before or after the plan: direct profile, then the
//! highest-priority group, then the longest subnet, then the default
//! profile. A schedule holds a client for part of the day, so any change in
//! the schedules that reach a device is tier 2. A MAC pin or
//! alias places a client wherever ARP finds it, with or without MAC
//! enforcement, and the pass does not follow it: a MAC that leaves a
//! device is tier 2, and so is one that joins it unless the
//! device is filtered, unscheduled and at least as strict as every
//! fallback. A device a MAC finds with no profile of its own sits at every
//! fallback at once, so its move to or from a profile is tier 2
//! unless every fallback agrees. With enforcement off a configured address
//! beats ARP, so while any device is pinned by MAC, an address a device
//! gains, changes or drops is tier 2. A profile that a subnet, a
//! schedule or the default pointer names counts as holding more than one
//! device.
//!
//! No agent makes, even with approval, a change the daemon applies only at
//! a restart, any change of a global local DNS record, or a subnet that
//! seats clients on a profile weaker than the default one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use serde::Serialize;

use super::psl;
use super::tiers::{CoverageChange, Verdict, EXTERNAL_LIST_RULE, NETWORK_NAME_RULE};
use super::tools::read::list_handle;
use crate::cli::commands::start::RestartOnlyRuntimeFingerprint;
use crate::config::cidr::Cidr;
use crate::config::custom_list::compose_line;
use crate::config::loader::LoadedConfigV5;
use crate::config::schema::{
    BlockResponseV1, Blocklist, ClusterConfig, ConfigV5, CustomList, DeviceV5, Group, Id, Label,
    LabelKind, ListPolicy, ProfileEcsConfig, ProfileV5, ScheduleTargetType, ServerGlobals,
};
use crate::config::settings::LocalDnsRecord;
use crate::config::validator::canonicalize_domain;
use crate::filter::operator_rules::{parse_rule_ast, RuleKey};
use crate::ipc::protocol::TrackingPatch;
use crate::lists::catalog::is_catalog_origin;
use crate::operator_rules::{Operation, RuleAction};
use crate::policy_write::{LocalDnsOp, PolicyOp, RewriteOp, SecurityOp, Tier, UpstreamOp};
use crate::profiles::profile::EcsPolicy;

/// Shown for a client that resolves to no profile and is refused.
const NO_PROFILE: &str = "(no profile)";

/// Clients, each with the device name the approver sees.
type Named<'a> = BTreeMap<Key<'a>, &'a str>;

/// Judges the whole plan and records every rule it breaks in `verdict`.
/// `operations` are the plan's, already rated in `verdict`; a restore has
/// none.
pub fn assess(
    operations: &[PolicyOp],
    before: &LoadedConfigV5,
    after: &LoadedConfigV5,
    verdict: &mut Verdict,
) {
    let was = Coverage::of_profiles(before);
    let now = Coverage::of_profiles(after);
    let clients = Client::all(&before.config, &after.config);
    let placed = Placement::new(&after.config, &clients);
    let mut gains = Gains::default();
    default_profile(before, after, &was, &now, &placed, verdict);
    subnet_seats((&before.config, &after.config), (&was, &now), verdict);
    subnet_answers(&before.config, &after.config, verdict);
    global_records(&before.config, &after.config, verdict);
    shadowed_globals(&before.config, &after.config, verdict);
    used_profiles(before, after, &was, &now, &placed, &mut gains, verdict);
    client_moves(
        &clients,
        (&before.config, &after.config),
        (&was, &now),
        &mut gains,
        verdict,
    );
    gains.judge(&now, &placed, verdict);
    mac_pins(&before.config, &after.config, &now, verdict);
    removed(&before.config, &after.config, verdict);
    client_mappings(&before.config, &after.config, verdict);
    list_sources(&before.config, &after.config, verdict);
    added_rules(operations, before, after, verdict);
    restart_only(&before.config, &after.config, verdict);
    unmodelled(operations, before, after, verdict);
}

/// The rule that refuses a plan which leaves the default profile less strict.
pub(crate) const DEFAULT_STRICTER: &str = "the default profile only gets stricter through an agent";
/// The rule that refuses an ignore or allow override on the default profile.
pub(crate) const DEFAULT_OVERRIDE: &str =
    "an ignore or allow override on the default profile is never set through an agent";
/// The rule that refuses a change the daemon's reload check rejects.
pub(crate) const RESTART_ONLY: &str =
    "a setting the daemon applies only at a restart never changes through an agent";
/// The rule that refuses any change of a global local DNS record.
pub(crate) const GLOBAL_RECORD: &str = "a global local DNS record answers every client before \
     filtering, so it never changes through an agent";
/// The rule that refuses a profile record over a name a global record
/// answers.
pub(crate) const SHADOWED_GLOBAL: &str = "a profile record that answers a name a global local DNS \
     record answers overrides it for that profile's clients; only the operator sets it";
/// The rule that refuses a subnet whose clients end the plan on a profile
/// weaker than the default one.
pub(crate) const SUBNET_WEAKER: &str =
    "a subnet's clients never move to a profile weaker than the default one through an agent";
/// The rule that refuses a change of the answers of a profile a subnet uses.
pub(crate) const SUBNET_ANSWERS: &str = "a profile a subnet uses answers many clients, like the \
     default one, so its answers never change through an agent";
/// The rule for a change the pass does not model.
pub(crate) const UNMODELLED: &str = "a change the agent tiers do not model needs the operator";

/// The default profile only gets stricter through an agent.
fn default_profile(
    before: &LoadedConfigV5,
    after: &LoadedConfigV5,
    was: &BTreeMap<&str, Coverage>,
    now: &BTreeMap<&str, Coverage>,
    placed: &Placement<'_>,
    verdict: &mut Verdict,
) {
    let pointer = before.config.server.default_profile.as_ref();
    let pointer_after = after.config.server.default_profile.as_ref();
    if pointer != pointer_after {
        verdict.raise(
            Tier::Three,
            None,
            "the default profile pointer never changes through an agent",
            format!("{} to {}", or_none(pointer), or_none(pointer_after)),
        );
        return;
    }
    let Some(id) = pointer.map(Id::as_str) else {
        return;
    };
    let (Some(old), Some(profile)) = (
        before.config.profiles.get(id),
        after.config.profiles.get(id),
    ) else {
        if before.config.profiles.contains_key(id) {
            verdict.raise(
                Tier::Three,
                None,
                "the default profile is never deleted through an agent",
                id,
            );
        }
        return;
    };
    // Every client nobody mapped answers by these, so they are the
    // operator's to change.
    let replaced = [
        ("display_name", old.display_name != profile.display_name),
        ("local_records", old.local_records != profile.local_records),
        ("rewrite_rules", old.rewrite_rules != profile.rewrite_rules),
    ];
    for (field, _) in replaced.iter().filter(|(_, changed)| *changed) {
        verdict.raise(
            Tier::Three,
            None,
            "the default profile is never renamed or replaced through an agent",
            format!("{id}: {field}"),
        );
    }
    // Refused even where the list adds no coverage today, such as a
    // disabled list: the override outlives the reason it was harmless.
    for (list, policy) in &profile.lists {
        if *policy != ListPolicy::Deny && old.lists.get(list) != Some(policy) {
            raise_named(verdict, Tier::Three, DEFAULT_OVERRIDE, |reader| {
                format!("{id}: list {}", reader.list(list.as_str()))
            });
        }
    }
    if let (Some(was), Some(now)) = (was.get(id), now.get(id)) {
        let devices = placed.weight(id);
        let (lost, gained) = was.weakened_by(now);
        for (_, item) in lost {
            verdict.coverage.push(CoverageChange::DenyLost {
                profile: id.to_owned(),
                item: item.to_string(),
                devices,
            });
            raise_named(verdict, Tier::Three, DEFAULT_STRICTER, |reader| {
                format!("{id}: {} no longer denied", reader.name(&item))
            });
        }
        for (_, item) in gained {
            verdict.coverage.push(CoverageChange::AllowGained {
                profile: id.to_owned(),
                item: item.to_string(),
                devices,
            });
            raise_named(verdict, Tier::Three, DEFAULT_STRICTER, |reader| {
                format!("{id}: {} now allowed", reader.name(&item))
            });
        }
    }
    for list in opened(&before.config, &after.config, Some(id), Some(id)) {
        raise_named(verdict, Tier::Three, DEFAULT_STRICTER, |reader| {
            format!("{id}: list {} opened", reader.list(list.as_str()))
        });
    }
}

/// A subnet seats the clients in its ranges that no device row holds, the
/// ones the default profile answers otherwise. No subnet's clients end the
/// plan on a profile weaker than the default one. A new or moved subnet is
/// judged against the default profile; one the operator placed only on
/// what its profile loses over the plan, so a stricter default never
/// refuses it. A range a subnet gives up can fall to another subnet.
fn subnet_seats<'a>(
    (before, after): (&ConfigV5, &'a ConfigV5),
    (was, now): (&BTreeMap<&str, Coverage<'a>>, &BTreeMap<&str, Coverage<'a>>),
    verdict: &mut Verdict,
) {
    // With no default profile, the resolver refuses unknown clients.
    let default = after.server.default_profile.as_ref().map(Id::as_str);
    let blank = ProfileV5::default();
    let answers = |id: Option<&str>| id.and_then(|id| after.profiles.get(id)).unwrap_or(&blank);
    let mut weak = BTreeSet::new();
    for subnet in &after.subnets {
        let (id, profile) = (subnet.id.as_str(), subnet.profile.as_str());
        let old = before.subnets.iter().find(|old| old.id == subnet.id);
        // A rename keeps the seat, and a narrowing only gives ranges up.
        let moved = old.is_none_or(|old| {
            old.profile != subnet.profile
                || old.priority != subnet.priority
                || subnet.cidrs.iter().any(|cidr| !old.cidrs.contains(cidr))
        });
        let Some(below) = weaker((now, after), (now, after), default, Some(profile)) else {
            // A pointer or a subnet that names no profile fails closed.
            weak.insert(id);
            verdict.raise(
                Tier::Three,
                None,
                SUBNET_WEAKER,
                format!("subnet {id} on {profile}"),
            );
            continue;
        };
        if !below.is_empty() {
            weak.insert(id);
        }
        let lost = weaker((was, before), (now, after), Some(profile), Some(profile));
        let judged = |change: &Weaker<'_>| {
            moved
                || lost
                    .as_ref()
                    .is_none_or(|lost| lost.iter().any(|(c, _)| c == change))
        };
        for (change, name) in below.into_iter().filter(|(change, _)| judged(change)) {
            raise_named(verdict, Tier::Three, SUBNET_WEAKER, |reader| {
                format!(
                    "subnet {id} on {profile}: {} {}",
                    reader.name(&name),
                    change.text()
                )
            });
        }
        if moved {
            for field in answers_unlike((after, answers(default)), (after, answers(Some(profile))))
            {
                verdict.raise(
                    Tier::Three,
                    None,
                    SUBNET_ANSWERS,
                    format!("subnet {id} on {profile}: {field}"),
                );
            }
        }
    }
    freed_ranges(before, after, &weak, verdict);
}

/// One way a client on one profile is weaker than on another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Weaker<'a> {
    Lost(Item<'a>),
    Gained(Item<'a>),
    Opened(&'a Id),
}

impl Weaker<'_> {
    fn text(self) -> &'static str {
        match self {
            Self::Lost(_) => "no longer denied",
            Self::Gained(_) => "now allowed",
            Self::Opened(_) => "opened",
        }
    }
}

/// What a client on `to` after the plan misses that one on `from` before
/// it got: deny items lost, allow items gained and disabled lists opened
/// wider. No profile is a refused client; a name that holds no profile
/// gives `None`.
fn weaker<'a>(
    (was, before): (&BTreeMap<&str, Coverage<'a>>, &ConfigV5),
    (now, after): (&BTreeMap<&str, Coverage<'a>>, &'a ConfigV5),
    from: Option<&str>,
    to: Option<&str>,
) -> Option<Vec<(Weaker<'a>, Name<'a>)>> {
    let (lost, gained) = weakening((was, now), from, to, (false, false))?;
    let lost = lost
        .into_iter()
        .map(|(item, name)| (Weaker::Lost(item), name));
    let gained = gained
        .into_iter()
        .map(|(item, name)| (Weaker::Gained(item), name));
    let opened = opened(before, after, from, to).into_iter();
    let opened = opened.map(|list| (Weaker::Opened(list), Name::List(list)));
    Some(lost.chain(gained).chain(opened).collect())
}

/// A range a subnet gives up by a remove, a narrowing or a new priority
/// can fall to another subnet whose ranges overlap it, which must not sit
/// on a profile weaker than the default one: `weak` holds those. A range
/// no subnet takes lands on the default profile.
fn freed_ranges(before: &ConfigV5, after: &ConfigV5, weak: &BTreeSet<&str>, verdict: &mut Verdict) {
    for old in &before.subnets {
        let new = after.subnets.iter().find(|new| new.id == old.id);
        let given_up = |cidr: &&String| {
            new.is_none_or(|new| new.priority != old.priority || !new.cidrs.contains(cidr))
        };
        for cidr in old.cidrs.iter().filter(given_up) {
            let takers = after.subnets.iter().filter(|taker| {
                taker.id != old.id
                    && weak.contains(taker.id.as_str())
                    && taker.cidrs.iter().any(|range| overlap(range, cidr))
            });
            for taker in takers {
                verdict.raise(
                    Tier::Three,
                    None,
                    SUBNET_WEAKER,
                    format!(
                        "subnet {}: {cidr} can fall to subnet {} on {}",
                        old.id.as_str(),
                        taker.id.as_str(),
                        taker.profile.as_str()
                    ),
                );
            }
        }
    }
}

/// Whether two ranges share an address: two prefixes are nested or
/// disjoint. One that does not parse overlaps every range.
fn overlap(a: &str, b: &str) -> bool {
    match (Cidr::parse(a), Cidr::parse(b)) {
        (Ok(a), Ok(b)) => a.within(b) || b.within(a),
        _ => true,
    }
}

/// A profile a subnet names, before or after the plan, answers many
/// clients, like the default one: its records, rewrites and block
/// response stay the operator's.
fn subnet_answers(before: &ConfigV5, after: &ConfigV5, verdict: &mut Verdict) {
    let blank = ProfileV5::default();
    let used: BTreeSet<&str> = before
        .subnets
        .iter()
        .chain(&after.subnets)
        .map(|s| s.profile.as_str())
        .collect();
    for id in used {
        let Some(new) = after.profiles.get(id) else {
            continue;
        };
        let old = before.profiles.get(id).unwrap_or(&blank);
        let replaced = [
            ("local_records", old.local_records == new.local_records),
            ("rewrite_rules", old.rewrite_rules == new.rewrite_rules),
            ("block_response", old.block_response == new.block_response),
        ];
        for field in unequal(replaced) {
            verdict.raise(Tier::Three, None, SUBNET_ANSWERS, format!("{id}: {field}"));
        }
    }
}

/// A global local DNS record answers every client before filtering, the
/// default profile's too. An added or changed one unblocks a name for
/// them, and a removed one can be a sinkhole they lose.
fn global_records(before: &ConfigV5, after: &ConfigV5, verdict: &mut Verdict) {
    let (old, new) = (&before.local_dns.records, &after.local_dns.records);
    if old == new {
        return;
    }
    fn by_domain(records: &[LocalDnsRecord]) -> BTreeMap<&str, Vec<&LocalDnsRecord>> {
        let mut rows: BTreeMap<&str, Vec<_>> = BTreeMap::new();
        for record in records {
            rows.entry(record.domain.as_str()).or_default().push(record);
        }
        rows
    }
    let (was, now) = (by_domain(old), by_domain(new));
    let none = Vec::new();
    let domains: BTreeSet<&str> = was.keys().chain(now.keys()).copied().collect();
    let mut domains = domains
        .into_iter()
        .filter(|domain| {
            let old = was.get(domain).unwrap_or(&none);
            !same_rows(old, now.get(domain).unwrap_or(&none))
        })
        .peekable();
    if domains.peek().is_none() {
        // Only the order changed.
        verdict.raise(Tier::Three, None, GLOBAL_RECORD, "local DNS records");
    }
    for domain in domains {
        verdict.raise(
            Tier::Three,
            None,
            GLOBAL_RECORD,
            format!("local DNS {domain}"),
        );
    }
}

/// A profile record answers its clients before a global one, so a new or
/// changed one over a name a global record answers can undo a sinkhole the
/// operator set for every client. A removed one gives the global back.
fn shadowed_globals(before: &ConfigV5, after: &ConfigV5, verdict: &mut Verdict) {
    let under = |name: &str, parent: &str| name.ends_with(&format!(".{parent}"));
    for (id, profile) in &after.profiles {
        let old = before
            .profiles
            .get(id)
            .map_or(&[][..], |old| &old.local_records[..]);
        for record in profile.local_records.iter().filter(|r| !old.contains(r)) {
            let name = canonicalize_domain(&record.domain);
            for global in &after.local_dns.records {
                let other = canonicalize_domain(&global.domain);
                if name == other
                    || (record.match_subdomains && under(&other, &name))
                    || (global.match_subdomains && under(&name, &other))
                {
                    verdict.raise(
                        Tier::Three,
                        None,
                        SHADOWED_GLOBAL,
                        format!("profile {id} shadows local DNS {}", global.domain),
                    );
                }
            }
        }
    }
}

/// Whether two lists hold the same rows, each as often, in any order.
fn same_rows<T: PartialEq>(old: &[T], new: &[T]) -> bool {
    let count = |rows: &[T], row: &T| rows.iter().filter(|r| *r == row).count();
    old.len() == new.len() && old.iter().all(|row| count(old, row) == count(new, row))
}

/// A setting the daemon applies only at a restart, as its own reload check
/// reads it. Once one is written, every later reload fails until a
/// restart, which no agent makes. A tree the check cannot read fails
/// closed, as it fails the daemon's start.
fn restart_only(before: &ConfigV5, after: &ConfigV5, verdict: &mut Verdict) {
    let fingerprint = |config: &ConfigV5| {
        let projected = config.validation_projection().ok()?;
        RestartOnlyRuntimeFingerprint::from_config(&projected).ok()
    };
    let Some(was) = fingerprint(before) else {
        verdict.raise(
            Tier::Three,
            None,
            RESTART_ONLY,
            "the configuration before the plan",
        );
        return;
    };
    let Some(now) = fingerprint(after) else {
        verdict.raise(Tier::Three, None, RESTART_ONLY, "restart-only settings");
        return;
    };
    for section in was.changed_sections(&now) {
        for subject in restart_subjects(section, before, after) {
            verdict.raise(Tier::Three, None, RESTART_ONLY, subject);
        }
    }
}

/// The keys the daemon's `tracking runtime` section holds, which no reload
/// applies. Keep in step with `RestartOnlyRuntimeFingerprint::from_config`
/// in `src/cli/commands/start.rs`.
const TRACKING_RESTART: &[&str] = &[
    "enabled",
    "snapshot_interval_secs",
    "top_n_limit",
    "top_n_interval_secs",
    "max_devices",
    "query_log_path",
    "query_log_max_size_mb",
    "query_log_max_files",
    "retention_days",
    "log_mode",
];

/// The keys the daemon's `security enabled flags` section holds. Keep in
/// step with `RestartOnlyRuntimeFingerprint::from_config` in
/// `src/cli/commands/start.rs`.
const SECURITY_RESTART: &[&str] = &[
    "enabled",
    "rrl.enabled",
    "rate_limit.enabled",
    "tunneling.enabled",
];

/// What a section the daemon names refuses, as the keys the plan changes
/// under it, written as the operator writes them. Only the subjects come
/// from the lists: the daemon's section decides the refusal, so the tier is
/// never lowered. A section that does not break down keeps the daemon's
/// name, and so does one that changes under no listed key: a key missing
/// from the lists is still refused under the section name when it changes
/// alone.
fn restart_subjects(section: &str, before: &ConfigV5, after: &ConfigV5) -> Vec<String> {
    let (root, listed, changed) = match section {
        "tracking runtime" => (
            "tracking",
            TRACKING_RESTART,
            changed_keys(&before.tracking, &after.tracking, 1),
        ),
        "security enabled flags" => (
            "security",
            SECURITY_RESTART,
            changed_keys(&before.security, &after.security, 2),
        ),
        _ => return vec![section.to_owned()],
    };
    let keys: Vec<String> = changed
        .into_iter()
        .flatten()
        .filter(|key| listed.contains(&key.as_str()))
        .map(|key| format!("{root}.{key}"))
        .collect();
    if keys.is_empty() {
        vec![section.to_owned()]
    } else {
        keys
    }
}

/// Deny coverage lost on a used profile, and a direction that opens a
/// disabled list on it. What the profile gains joins the plan's gains, and
/// every client on it ends the plan weaker. A profile the plan creates is
/// judged only on what it gains.
fn used_profiles<'a>(
    before: &'a LoadedConfigV5,
    after: &'a LoadedConfigV5,
    was: &BTreeMap<&str, Coverage<'a>>,
    now: &BTreeMap<&str, Coverage<'a>>,
    placed: &Placement<'a>,
    gains: &mut Gains<'a>,
    verdict: &mut Verdict,
) {
    // A new profile is judged against what it would have had on creation:
    // default settings over the lists before the plan. Over the lists after
    // it, an allow-base list subscribed in the same plan would sit on both
    // sides and never show as a gain.
    let fresh = Coverage::of(&before.config, &ListRules::new(), &ProfileV5::default());
    let default = after.config.server.default_profile.as_ref().map(Id::as_str);
    for (name, coverage) in now {
        // The default profile has its own, stricter check.
        if Some(*name) == default || !placed.used(name) {
            continue;
        }
        let devices = placed.weight(name);
        let created = !was.contains_key(name);
        let (lost, gained) = was.get(name).unwrap_or(&fresh).weakened_by(coverage);
        // A new profile held no client: client_moves (devices) and subnet_seats (subnets) judged
        // each one against its old seat; only a schedule relies on the validator refusing a
        // schedule that names a missing profile.
        if !created {
            for (_, item) in lost {
                verdict.coverage.push(CoverageChange::DenyLost {
                    profile: (*name).to_owned(),
                    item: item.to_string(),
                    devices,
                });
                raise_named(
                    verdict,
                    Tier::Two,
                    "a used profile loses deny coverage",
                    |reader| format!("{name}: {} no longer denied", reader.name(&item)),
                );
            }
        }
        if !gained.is_empty() {
            gains.weaker.extend(placed.clients_on(name));
        }
        for (item, label) in gained {
            verdict.coverage.push(CoverageChange::AllowGained {
                profile: (*name).to_owned(),
                item: label.to_string(),
                devices,
            });
            gains.allows.insert(item, label);
        }
        if !created {
            for list in opened(&before.config, &after.config, Some(*name), Some(*name)) {
                raise_named(
                    verdict,
                    Tier::Two,
                    "a used profile opens a disabled list",
                    |reader| format!("{name}: list {}", reader.list(list.as_str())),
                );
            }
        }
    }
}

/// The disabled lists that profile `to` after the plan opens wider than
/// profile `from` before it. The list filters nothing today, so coverage
/// cannot show it, but the direction outlives the reason it was harmless.
fn opened<'a>(
    before: &ConfigV5,
    after: &'a ConfigV5,
    from: Option<&str>,
    to: Option<&str>,
) -> Vec<&'a Id> {
    let mut lists = Vec::new();
    for list in after.blocklists.iter().filter(|l| !l.enabled) {
        let old = before
            .blocklists
            .iter()
            .find(|l| l.id == list.id)
            .unwrap_or(list);
        if openness(direction(after, to, list)) > openness(direction(before, from, old)) {
            lists.push(&list.id);
        }
    }
    lists
}

/// The direction `profile` gives `list`: its override, else the list's
/// base. A refused client gets no answer, the strictest direction.
fn direction(config: &ConfigV5, profile: Option<&str>, list: &Blocklist) -> ListPolicy {
    let Some(profile) = profile else {
        return ListPolicy::Deny;
    };
    config
        .profiles
        .get(profile)
        .and_then(|p| p.lists.get(&list.id))
        .copied()
        .unwrap_or(list.base.as_policy())
}

/// How much of a list a direction lets through.
fn openness(policy: ListPolicy) -> u8 {
    match policy {
        ListPolicy::Deny => 0,
        ListPolicy::Ignore => 1,
        ListPolicy::Allow => 2,
    }
}

/// The profiles the subnet and default levels can seat a client at: each
/// subnet's, then the default. `None` is a refused client.
fn fallbacks(config: &ConfigV5) -> impl Iterator<Item = Option<&str>> {
    let subnets = config.subnets.iter().map(|s| Some(s.profile.as_str()));
    subnets.chain([config.server.default_profile.as_ref().map(Id::as_str)])
}

/// The deny items a client moving from profile `from` before the plan to
/// `to` after it loses, and the allow items it gains; `unfiltered` says
/// whether the client skips the downloaded lists before and after. No
/// profile is a refused client; a name that holds no profile gives `None`.
fn weakening<'a>(
    (was, now): (&BTreeMap<&str, Coverage<'a>>, &BTreeMap<&str, Coverage<'a>>),
    from: Option<&str>,
    to: Option<&str>,
    unfiltered: (bool, bool),
) -> Option<(Items<'a>, Items<'a>)> {
    let refused = Coverage::refused();
    let old = from.map_or(Some(&refused), |p| was.get(p))?;
    let new = to.map_or(Some(&refused), |p| now.get(p))?;
    Some(old.seen(unfiltered.0).weakened_by(&new.seen(unfiltered.1)))
}

/// Every client whose seat changes. Becoming unfiltered, a change in the
/// schedules that reach it, losing deny coverage, or a profile that opens
/// a disabled list wider is tier 2; what a client gains joins
/// the plan's gains.
fn client_moves<'a>(
    clients: &[Client<'a>],
    (before, after): (&ConfigV5, &ConfigV5),
    (was, now): (&BTreeMap<&str, Coverage<'a>>, &BTreeMap<&str, Coverage<'a>>),
    gains: &mut Gains<'a>,
    verdict: &mut Verdict,
) {
    let refused = Coverage::refused();
    for client in clients {
        let (name, from, to) = (client.name, &client.before, &client.after);
        if to == from {
            continue;
        }
        if to.unfiltered && !from.unfiltered {
            verdict.raise(Tier::Two, None, "a device becomes unfiltered", name);
        }
        for schedule in from.schedules.symmetric_difference(&to.schedules) {
            verdict.raise(
                Tier::Two,
                None,
                "a change in the schedules that reach a device",
                format!("{name}: schedule {}", schedule.as_str()),
            );
        }
        let (was_on, now_on) = (from.profile.map(Id::as_str), to.profile.map(Id::as_str));
        // A MAC row with no profile of its own leaves each client ARP finds
        // for it at the fallback of that client's address, in any subnet.
        let every: Vec<_> = match (from.level, to.level) {
            (Level::Anywhere, Level::Own) => fallbacks(before).map(|f| (f, now_on)).collect(),
            (Level::Own, Level::Anywhere) => fallbacks(after).map(|f| (was_on, f)).collect(),
            _ => Vec::new(),
        };
        if to.profile == from.profile && every.is_empty() {
            continue;
        }
        if to.profile != from.profile {
            verdict.coverage.push(CoverageChange::DeviceMoved {
                device: name.to_owned(),
                from: or_none(from.profile).to_owned(),
                to: or_none(to.profile).to_owned(),
            });
        }
        // A profile also answers with its rewrites, local records, ECS and
        // block answers, which the coverage does not hold.
        let seats = if every.is_empty() {
            vec![(was_on, now_on)]
        } else {
            every.clone()
        };
        for (old, new) in seats {
            let (Some((old, was_profile)), Some((new, now_profile))) =
                (named(before, old), named(after, new))
            else {
                continue;
            };
            let answers = answers_unlike((before, was_profile), (after, now_profile));
            if !answers.is_empty() {
                verdict.raise_split(
                    Tier::Two,
                    None,
                    "a device moves to a profile with other rewrites, local records, ECS or block answers",
                    format!("{name} from {old} to {new}: {}", answers.join(", ")),
                    name.to_owned(),
                );
            }
        }
        // An unfiltered client skips only the downloaded lists: every other
        // layer it has can still be lost.
        let unfiltered = (from.unfiltered, to.unfiltered);
        if !every.is_empty() {
            for (old, new) in every {
                let change = weakening((was, now), old, new, unfiltered);
                let same = change
                    .as_ref()
                    .is_some_and(|(lost, gained)| lost.is_empty() && gained.is_empty());
                if !same || !opened(before, after, old, new).is_empty() {
                    verdict.raise(
                        Tier::Two,
                        None,
                        "a device a MAC finds enters or leaves the fallback level, and the fallbacks differ",
                        format!(
                            "{name} from {} to {}",
                            old.unwrap_or(NO_PROFILE),
                            new.unwrap_or(NO_PROFILE)
                        ),
                    );
                }
                if let (false, Some((_, gained))) = (same, change) {
                    gains.weaker.insert(client.key, name);
                    gains.allows.extend(gained);
                }
            }
            continue;
        }
        for list in opened(before, after, was_on, now_on) {
            raise_named(
                verdict,
                Tier::Two,
                "a device moves to a profile that opens a disabled list",
                |reader| {
                    format!(
                        "{name} to {}: list {}",
                        or_none(to.profile),
                        reader.list(list.as_str())
                    )
                },
            );
        }
        let old = from
            .profile
            .and_then(|p| was.get(p.as_str()))
            .unwrap_or(&refused)
            .seen(from.unfiltered);
        let new = to
            .profile
            .and_then(|p| now.get(p.as_str()))
            .unwrap_or(&refused)
            .seen(to.unfiltered);
        let (lost, gained) = old.weakened_by(&new);
        if let Some((_, item)) = lost.first() {
            raise_named(
                verdict,
                Tier::Two,
                "a device loses deny coverage",
                |reader| {
                    let item = reader.name(item);
                    let found =
                        format!("{name} to {}: {item} no longer denied", or_none(to.profile));
                    and_more(found, lost.len().saturating_sub(1))
                },
            );
        }
        if lost.is_empty() && gained.is_empty() {
            continue;
        }
        gains.weaker.insert(client.key, name);
        gains.allows.extend(gained);
    }
}

/// What the plan adds: the allow items devices gain, and the clients that
/// end the plan weaker.
#[derive(Default)]
struct Gains<'a> {
    allows: BTreeMap<Item<'a>, Name<'a>>,
    weaker: Named<'a>,
}

impl<'a> Gains<'a> {
    /// An allow list is tier 2 whatever its reach: nothing tests
    /// its rules. An allow rule is tier 2 when it fails the rule
    /// test, or when the profiles that hold it after the plan hold more
    /// than one device. And the repair path is one device per plan.
    fn judge(
        &self,
        now: &BTreeMap<&str, Coverage<'a>>,
        placed: &Placement<'_>,
        verdict: &mut Verdict,
    ) {
        for (item, name) in &self.allows {
            let Name::Rule(rule) = name else {
                raise_named(
                    verdict,
                    Tier::Two,
                    "a device gains an allow list",
                    |reader| reader.name(name),
                );
                continue;
            };
            if let Some(why) = psl::check_rule(rule).blocker() {
                verdict.raise(Tier::Two, None, why, name.to_string());
            }
            if placed.reach(item, now) > 1 {
                verdict.raise(
                    Tier::Two,
                    None,
                    "an allow that reaches more than one device",
                    name.to_string(),
                );
            }
        }
        if self.weaker.len() > 1 {
            let first = self.weaker.values().next().copied().unwrap_or_default();
            verdict.raise(
                Tier::Two,
                None,
                "more than one device ends the plan weaker",
                and_more(first.to_owned(), self.weaker.len().saturating_sub(1)),
            );
        }
    }
}

/// A MAC pin places every address the device answers at, with or without
/// MAC enforcement, and the pass does not follow where ARP puts it. A MAC
/// a row loses can leave a client to a weaker level. A MAC a row gains can
/// take over a client no row named, and carries the row's allow rules to
/// it, so it stays tier 1 only on a filtered row no schedule reaches, at
/// least as strict as every fallback. With enforcement off, a configured
/// address beats the ARP address of another row's MAC, so a row that gains
/// an address can take a client off a MAC row, and a row that drops one
/// leaves its client to a MAC row.
fn mac_pins(
    before: &ConfigV5,
    after: &ConfigV5,
    now: &BTreeMap<&str, Coverage<'_>>,
    verdict: &mut Verdict,
) {
    let pins_of = |config: &ConfigV5, id: &Id| {
        config
            .devices
            .iter()
            .find(|d| d.id == *id)
            .map(pins)
            .unwrap_or_default()
    };
    // The operator reads the MAC; an agent reads only the device, since a
    // MAC is personal data it never reads.
    for device in &before.devices {
        for mac in pins(device).difference(&pins_of(after, &device.id)) {
            verdict.raise_split(
                Tier::Two,
                None,
                "a device loses a MAC pin",
                format!("{}: {mac}", device.id.as_str()),
                device.id.to_string(),
            );
        }
    }
    for device in after.devices.iter().filter(|d| !strict_seat(after, d, now)) {
        for mac in pins(device).difference(&pins_of(before, &device.id)) {
            verdict.raise_split(
                Tier::Two,
                None,
                "a device gains a MAC while it is unfiltered, scheduled or less strict than a fallback",
                format!("{}: {mac}", device.id.as_str()),
                device.id.to_string(),
            );
        }
    }
    let loose = !before.server.enforce_device_mac || !after.server.enforce_device_mac;
    let unpinned = before
        .devices
        .iter()
        .all(|d| d.mac.is_none() && d.mac_aliases.is_empty());
    if !loose || unpinned {
        return;
    }
    let ip_of = |config: &ConfigV5, id: &Id| {
        let device = config.devices.iter().find(|d| d.id == *id);
        device.and_then(|d| d.ip).map(canonical)
    };
    for device in &after.devices {
        let ip = device.ip.map(canonical);
        if ip != ip_of(before, &device.id) {
            verdict.raise(
                Tier::Two,
                None,
                "a device gains, changes or drops an address while MAC enforcement is off",
                device.id.as_str(),
            );
        }
    }
}

/// The MACs a device row pins, its own and its aliases, case-folded as the
/// resolver folds them.
fn pins(device: &DeviceV5) -> BTreeSet<String> {
    device
        .mac
        .iter()
        .chain(&device.mac_aliases)
        .map(|mac| mac.to_ascii_uppercase())
        .collect()
}

/// Whether every client `device` can take over by MAC is at least as
/// strict on it as at its fallback: no deny item lost, no allow item
/// gained and no disabled list opened, against each subnet's profile and
/// the global fallback.
fn strict_seat(config: &ConfigV5, device: &DeviceV5, now: &BTreeMap<&str, Coverage<'_>>) -> bool {
    if device.unfiltered || !reaching(config, device).is_empty() {
        return false;
    }
    // No profile of its own: each client ARP finds for the row resolves at
    // its own subnet or the default, the same as with no row.
    let Some(profile) = effective_profile(config, device).map(Id::as_str) else {
        return true;
    };
    // With no default profile, the resolver refuses unknown clients. A
    // pointer or a subnet that names no profile fails closed.
    fallbacks(config).all(|floor| {
        let same = weakening((now, now), floor, Some(profile), (false, false))
            .is_some_and(|(lost, gained)| lost.is_empty() && gained.is_empty());
        same && opened(config, config, floor, Some(profile)).is_empty()
    })
}

/// A delete is tier 2. A restore has no operation that says so,
/// only the entry missing after it.
fn removed(before: &ConfigV5, after: &ConfigV5, verdict: &mut Verdict) {
    let after = entries(after);
    for (kind, id) in entries(before).difference(&after) {
        raise_named(verdict, Tier::Two, "a delete", |reader| match *kind {
            "list" => format!("list {}", reader.list(id)),
            kind => format!("{kind} {id}"),
        });
    }
}

/// The entries a configuration holds, by kind and id. Subnets and
/// schedules are judged whole elsewhere.
fn entries(config: &ConfigV5) -> BTreeSet<(&str, &str)> {
    let profiles = config.profiles.keys().map(|id| ("profile", id.as_str()));
    let devices = config.devices.iter().map(|d| ("device", d.id.as_str()));
    let groups = config.groups.iter().map(|g| ("group", g.id.as_str()));
    let custom = config.custom_lists.iter();
    let lists = config.blocklists.iter().map(|l| ("list", l.id.as_str()));
    let labels = config
        .labels
        .iter()
        .map(|l| (l.kind.as_str(), l.id.as_str()));
    profiles
        .chain(devices)
        .chain(groups)
        .chain(custom.map(|l| ("custom list", l.id.as_str())))
        .chain(lists)
        .chain(labels)
        .collect()
}

/// Subnets and schedules map clients that are not devices, or devices for
/// part of the day, so the static placement cannot follow them.
fn client_mappings(before: &ConfigV5, after: &ConfigV5, verdict: &mut Verdict) {
    for id in changed(&before.subnets, &after.subnets, |s| &s.id) {
        verdict.raise(Tier::Two, None, "a subnet change", id.as_str());
    }
    for id in changed(&before.schedules, &after.schedules, |s| &s.id) {
        verdict.raise(Tier::Two, None, "a schedule change", id.as_str());
    }
}

/// A new or changed list source outside the catalog.
fn list_sources(before: &ConfigV5, after: &ConfigV5, verdict: &mut Verdict) {
    for list in &after.blocklists {
        let known = before
            .blocklists
            .iter()
            .any(|old| old.id == list.id && old.url == list.url);
        if !known && !is_catalog_origin(&list.url) {
            raise_named(verdict, Tier::Two, EXTERNAL_LIST_RULE, |reader| {
                reader.list(list.id.as_str())
            });
        }
    }
}

/// Every rule added to any list body, by operation or by restore, goes
/// through the public-suffix and regex test. One reason per list, plus the
/// unreadable one when a rule the classifier cannot read is not the first.
/// A rule an operation of the plan adds, and already rates for the same
/// test, goes unnamed here, see [`own_rules`].
fn added_rules(
    operations: &[PolicyOp],
    before: &LoadedConfigV5,
    after: &LoadedConfigV5,
    verdict: &mut Verdict,
) {
    let own = own_rules(operations, verdict);
    for (id, body) in after.pack_bodies.iter() {
        if before.pack_bodies.get(id) == Some(body) {
            continue;
        }
        let old: BTreeSet<&str> = before
            .pack_bodies
            .get(id)
            .map(|b| body_rules(b).collect())
            .unwrap_or_default();
        let blocked: Vec<(&str, &'static str)> = body_rules(body)
            .filter(|rule| !old.contains(rule))
            .filter(|rule| !own.contains(&(id.as_str(), (*rule).to_owned())))
            .filter_map(|rule| psl::check_rule(rule).blocker().map(|why| (rule, why)))
            .collect();
        let Some(&(rule, why)) = blocked.first() else {
            continue;
        };
        let subject = and_more(format!("{}: {rule}", id.as_str()), blocked.len() - 1);
        verdict.raise(Tier::Two, None, why, subject);
        // An unreadable rule always waits for the operator, so a first
        // blocker of another kind must not hide it.
        if why != psl::UNPARSEABLE {
            if let Some(&(rule, why)) = blocked.iter().find(|(_, why)| *why == psl::UNPARSEABLE) {
                verdict.raise(Tier::Two, None, why, format!("{}: {rule}", id.as_str()));
            }
        }
    }
}

/// The rule lines, by list, that an operation of the plan adds and that a
/// reason of that operation already names at tier 2 or higher for the
/// test the line fails. Only the reason goes: the operation's own keeps
/// the tier. A line that differs from the operation's, or a reason of
/// another test, keeps both. A restore has no operation, so it keeps every
/// reason.
fn own_rules<'a>(operations: &'a [PolicyOp], verdict: &Verdict) -> BTreeSet<(&'a str, String)> {
    let added = |op: &'a PolicyOp| match op {
        PolicyOp::CustomList(Operation::AddDomainRule { id, domain, action }) => {
            let line = compose_line(domain, *action == RuleAction::Allow).ok()?;
            Some((id.as_str(), line))
        }
        PolicyOp::CustomList(
            Operation::AddRawRule { id, rule } | Operation::ReplaceRule { id, rule, .. },
        ) => Some((id.as_str(), rule.trim().to_owned())),
        _ => None,
    };
    let rates = |index: usize, why: &str| {
        verdict.reasons.iter().any(|reason| {
            reason.op_index == Some(index) && reason.tier >= Tier::Two && reason.rule == why
        })
    };
    operations
        .iter()
        .enumerate()
        .filter_map(|(index, op)| {
            let (id, line) = added(op)?;
            let why = psl::check_rule(&line).blocker()?;
            rates(index, why).then_some((id, line))
        })
        .collect()
}

/// A change the pass does not model needs the operator. Every field is
/// named, so a new one does not build until someone decides how it is
/// judged. A section the plan's own operations already rate goes unnamed
/// here, see [`rated`].
fn unmodelled(
    operations: &[PolicyOp],
    before: &LoadedConfigV5,
    after: &LoadedConfigV5,
    verdict: &mut Verdict,
) {
    // Where the files came from, not what they say. The list bodies are
    // judged by coverage and the rule test.
    let LoadedConfigV5 {
        config,
        master_path: _,
        files_loaded: _,
        total_bytes: _,
        provenance: _,
        pack_bodies: _,
    } = before;
    // Placement judges groups, `client_mappings` subnets and schedules,
    // `removed` the deletes of custom lists.
    let ConfigV5 {
        schema_version,
        includes,
        server,
        retired,
        blocklists,
        profiles: _,
        devices: _,
        groups,
        subnets: _,
        schedules: _,
        custom_lists,
        custom_list_limits,
        labels,
        upstream,
        dnssec,
        cache,
        tracking,
        security,
        anti_bypass,
        socket,
        api,
        forwarding,
        local_dns,
        ip_blocklists,
        lists,
        resource_budget,
        backup,
        cluster,
        node,
    } = config;
    // Every field of these is judged elsewhere or neutral, so a new one
    // fails to compile here until someone decides.
    for Group {
        id: _,
        display_name: _,
        profile: _,
        priority: _,
        devices: _,
    } in groups
    {}
    for CustomList {
        id: _,
        display_name: _,
        description: _,
    } in custom_lists
    {}
    let now = &after.config;
    let owner = |label: &&Label| label.kind == LabelKind::Owner;
    // Who reaches the API and who owns a device are the operator's alone.
    let operator_only = [
        (
            "owner labels",
            labels
                .iter()
                .filter(owner)
                .eq(now.labels.iter().filter(owner)),
        ),
        ("api", same(api, &now.api)),
        (
            "cluster: token_hash",
            cluster.token_hash == now.cluster.token_hash,
        ),
    ];
    let mut refused: Vec<String> = unequal(operator_only).map(str::to_owned).collect();
    let cluster = ClusterConfig {
        token_hash: now.cluster.token_hash.clone(),
        ..cluster.clone()
    };
    let sections = [
        ("schema_version", schema_version == &now.schema_version),
        ("includes", includes == &now.includes),
        ("retired", retired == &now.retired),
        (
            "custom_list_limits",
            custom_list_limits == &now.custom_list_limits,
        ),
        ("upstream", same(upstream, &now.upstream)),
        ("dnssec", same(dnssec, &now.dnssec)),
        ("cache", same(cache, &now.cache)),
        ("tracking", same(tracking, &now.tracking)),
        ("security", same(security, &now.security)),
        ("anti_bypass", same(anti_bypass, &now.anti_bypass)),
        ("socket", same(socket, &now.socket)),
        ("forwarding", same(forwarding, &now.forwarding)),
        ("local_dns", same(local_dns, &now.local_dns)),
        ("ip_blocklists", same(ip_blocklists, &now.ip_blocklists)),
        ("lists", same(lists, &now.lists)),
        (
            "resource_budget",
            same(resource_budget, &now.resource_budget),
        ),
        ("backup", same(backup, &now.backup)),
        ("cluster", same(&cluster, &now.cluster)),
        ("node", same(node, &now.node)),
    ];
    // Each in the words of the operator, then of the agent.
    let mut changed: Vec<(String, String)> = unequal(sections)
        .map(str::to_owned)
        .chain(server_fields(server, &now.server))
        .map(both)
        .collect();
    for list in blocklists {
        let new = now.blocklists.iter().find(|l| l.id == list.id);
        for field in new.into_iter().flat_map(|new| list_fields(list, new)) {
            let found = |reader: Reader| format!("list {}: {field}", reader.list(list.id.as_str()));
            changed.push((found(Reader::Operator), found(Reader::Agent)));
        }
    }
    let blank = ProfileV5::default();
    for (id, profile) in &now.profiles {
        let old = config.profiles.get(id).unwrap_or(&blank);
        let fields = profile_fields(old, profile).map(|f| format!("profile {id}: {f}"));
        changed.extend(fields.map(both));
    }
    let mut named = Vec::new();
    for device in &now.devices {
        let old = config.devices.iter().find(|d| d.id == device.id);
        let (personal, fields) = device_fields(old, device);
        let id = device.id.as_str();
        refused.extend(personal.map(|f| format!("device {id}: {f}")));
        named.extend(fields.map(|f| format!("device {id}: {f}")));
    }
    let rated = rated(operations, verdict, config, now);
    changed.retain(|(subject, _)| !rated.contains(subject));
    for subject in refused {
        verdict.raise(
            Tier::Three,
            None,
            "the API, the cluster token, owners and device notes never change through an agent",
            subject,
        );
    }
    // A restore has no operation to rate it.
    for subject in named {
        verdict.raise(Tier::Three, None, NETWORK_NAME_RULE, subject);
    }
    for (subject, agent_subject) in changed {
        verdict.raise_split(Tier::Two, None, UNMODELLED, subject, agent_subject);
    }
}

/// The subjects of [`unmodelled`] that an operation of the plan already
/// rates at tier 2 or higher, where the section differs under no key
/// beyond the ones those operations name. Only the reason goes: the
/// operation's own keeps the tier. A restore has no operation, so it keeps
/// every subject.
fn rated(
    operations: &[PolicyOp],
    verdict: &Verdict,
    before: &ConfigV5,
    after: &ConfigV5,
) -> BTreeSet<String> {
    // Every kind `Section::written_by` names rates at tier 2 or higher
    // today. The guard keeps a kind rated lower from dropping a tier-2
    // reason, which would lower the tier.
    let rating: BTreeSet<usize> = verdict
        .reasons
        .iter()
        .filter(|reason| reason.tier >= Tier::Two)
        .filter_map(|reason| reason.op_index)
        .collect();
    let mut named: BTreeMap<Section<'_>, BTreeSet<String>> = BTreeMap::new();
    for (index, op) in operations.iter().enumerate() {
        if let (true, Some((section, keys))) = (rating.contains(&index), Section::written_by(op)) {
            named.entry(section).or_default().extend(keys);
        }
    }
    named
        .into_iter()
        // Within, not equal to, the named keys: every key that changed is
        // still one an operation names and rates.
        .filter(|(section, keys)| section.only_under(keys, before, after))
        .map(|(section, _)| section.subject())
        .collect()
}

/// A part of the configuration that [`unmodelled`] names and an operation
/// kind writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Section<'a> {
    Tracking,
    Security,
    Upstream,
    /// A profile's local records, keyed by domain.
    Records(&'a str),
    /// A profile's rewrites, keyed by the name they rewrite.
    Rewrites(&'a str),
}

impl<'a> Section<'a> {
    /// The section `op` writes and the keys it names there.
    fn written_by(op: &'a PolicyOp) -> Option<(Self, Vec<String>)> {
        let one = |section, key: &str| Some((section, vec![key.to_ascii_lowercase()]));
        match op {
            PolicyOp::Tracking(TrackingPatch {
                query_log_enabled,
                retention_days,
                log_mode,
            }) => {
                let keys = [
                    ("query_log_enabled", query_log_enabled.is_some()),
                    ("retention_days", retention_days.is_some()),
                    ("log_mode", log_mode.is_some()),
                ];
                let keys = keys.into_iter().filter(|(_, set)| *set);
                Some((
                    Self::Tracking,
                    keys.map(|(key, _)| key.to_owned()).collect(),
                ))
            }
            PolicyOp::Security(SecurityOp::Set { key, value: _ }) => one(Self::Security, key),
            PolicyOp::Security(
                SecurityOp::TunnelingExempt { domain: _ }
                | SecurityOp::TunnelingUnexempt { domain: _ },
            ) => one(Self::Security, "tunneling.exempt_domains"),
            PolicyOp::LocalDns(
                LocalDnsOp::Add {
                    domain,
                    profile: Some(profile),
                    ..
                }
                | LocalDnsOp::Remove {
                    domain,
                    profile: Some(profile),
                    ..
                },
            ) => one(Self::Records(profile), domain),
            PolicyOp::Rewrite(
                RewriteOp::Add { from, profile, .. } | RewriteOp::Remove { from, profile },
            ) => one(Self::Rewrites(profile), from),
            PolicyOp::Upstream(UpstreamOp::Set {
                mode: _,
                servers: _,
            }) => Some((
                Self::Upstream,
                vec!["mode".to_owned(), "servers".to_owned()],
            )),
            // A global record has a rule of its own; the other kinds write
            // nothing this pass leaves unmodelled.
            PolicyOp::LocalDns(_)
            | PolicyOp::CustomList(_)
            | PolicyOp::Group(_)
            | PolicyOp::Label(_)
            | PolicyOp::Device(_)
            | PolicyOp::Profile(_)
            | PolicyOp::Subnet(_)
            | PolicyOp::Schedule(_)
            | PolicyOp::ListSubscription(_) => None,
        }
    }

    /// The subject [`unmodelled`] gives the section.
    fn subject(self) -> String {
        match self {
            Self::Tracking => "tracking".to_owned(),
            Self::Security => "security".to_owned(),
            Self::Upstream => "upstream".to_owned(),
            Self::Records(id) => format!("profile {id}: local_records"),
            Self::Rewrites(id) => format!("profile {id}: rewrite_rules"),
        }
    }

    /// Whether the section differs under no key beyond `keys`, as the
    /// operations name them. `false` when that cannot be told.
    fn only_under(self, keys: &BTreeSet<String>, before: &ConfigV5, after: &ConfigV5) -> bool {
        let within = |changed: Option<BTreeSet<String>>| changed.is_some_and(|c| c.is_subset(keys));
        let blank = ProfileV5::default();
        let profiles = |id: &str| {
            let new = after.profiles.get(id)?;
            Some((before.profiles.get(id).unwrap_or(&blank), new))
        };
        match self {
            Self::Tracking => within(changed_keys(&before.tracking, &after.tracking, 1)),
            Self::Security => within(changed_keys(&before.security, &after.security, 2)),
            Self::Upstream => within(changed_keys(&before.upstream, &after.upstream, 1)),
            Self::Records(id) => profiles(id).is_some_and(|(old, new)| {
                same_beside(&old.local_records, &new.local_records, keys, |r| &r.domain)
            }),
            Self::Rewrites(id) => profiles(id).is_some_and(|(old, new)| {
                same_beside(&old.rewrite_rules, &new.rewrite_rules, keys, |r| &r.from)
            }),
        }
    }
}

/// Whether two lists of rows are the same, in order, once the rows whose
/// key `keys` holds are left out. A reordered or repeated row counts too.
fn same_beside<T: PartialEq>(
    old: &[T],
    new: &[T],
    keys: &BTreeSet<String>,
    key: impl Fn(&T) -> &String,
) -> bool {
    let kept = |row: &&T| !keys.contains(&key(*row).to_ascii_lowercase());
    old.iter().filter(kept).eq(new.iter().filter(kept))
}

/// The dotted keys, at most `depth` levels down, under which two settings
/// differ in their serialized form. `None` when one does not serialize.
fn changed_keys<T: Serialize>(old: &T, new: &T, depth: usize) -> Option<BTreeSet<String>> {
    use serde_json::Value;

    fn walk(old: &Value, new: &Value, depth: usize, path: &str, keys: &mut BTreeSet<String>) {
        static NULL: Value = Value::Null;
        match (old, new) {
            (Value::Object(old), Value::Object(new)) if depth > 0 => {
                for key in old.keys().chain(new.keys()) {
                    let inner = match path {
                        "" => key.clone(),
                        path => format!("{path}.{key}"),
                    };
                    let (was, now) = (old.get(key), new.get(key));
                    let (was, now) = (was.unwrap_or(&NULL), now.unwrap_or(&NULL));
                    walk(was, now, depth - 1, &inner, keys);
                }
            }
            _ if old != new => {
                keys.insert(path.to_owned());
            }
            _ => {}
        }
    }

    let (old, new) = (
        serde_json::to_value(old).ok()?,
        serde_json::to_value(new).ok()?,
    );
    let mut found = BTreeSet::new();
    walk(&old, &new, depth, "", &mut found);
    Some(found)
}

/// Server settings other than the default pointer, which has its own
/// check.
fn server_fields(old: &ServerGlobals, new: &ServerGlobals) -> impl Iterator<Item = String> {
    let ServerGlobals {
        listen,
        log_level,
        tcp_timeout_secs,
        max_in_flight_queries,
        enforce_device_mac,
        allow_from,
        default_profile: _,
        default_block_response,
        default_blocked_ttl_secs,
    } = old;
    let fields = [
        ("listen", listen == &new.listen),
        ("log_level", log_level == &new.log_level),
        (
            "tcp_timeout_secs",
            tcp_timeout_secs == &new.tcp_timeout_secs,
        ),
        (
            "max_in_flight_queries",
            max_in_flight_queries == &new.max_in_flight_queries,
        ),
        (
            "enforce_device_mac",
            enforce_device_mac == &new.enforce_device_mac,
        ),
        ("allow_from", allow_from == &new.allow_from),
        (
            "default_block_response",
            default_block_response == &new.default_block_response,
        ),
        (
            "default_blocked_ttl_secs",
            default_blocked_ttl_secs == &new.default_blocked_ttl_secs,
        ),
    ];
    unequal(fields).map(|field| format!("server: {field}"))
}

/// Where an existing list comes from, and how it is fetched and trusted:
/// the same id on a new URL is another list under an approved name. A new
/// list's source is judged by `list_sources`; its direction and whether it
/// is enabled, by coverage.
fn list_fields(old: &Blocklist, new: &Blocklist) -> impl Iterator<Item = &'static str> {
    let Blocklist {
        id: _,
        display_name: _,
        url,
        format,
        update_interval_hours,
        max_entries,
        enabled: _,
        auth_token_ref,
        base: _,
        trust,
        accept_unsigned_allow,
        max_consecutive_failures,
    } = old;
    let fields = [
        ("url", url == &new.url),
        ("format", format == &new.format),
        (
            "update_interval_hours",
            update_interval_hours == &new.update_interval_hours,
        ),
        ("max_entries", max_entries == &new.max_entries),
        ("auth_token_ref", auth_token_ref == &new.auth_token_ref),
        ("trust", trust == &new.trust),
        (
            "accept_unsigned_allow",
            accept_unsigned_allow == &new.accept_unsigned_allow,
        ),
        (
            "max_consecutive_failures",
            max_consecutive_failures == &new.max_consecutive_failures,
        ),
    ];
    unequal(fields)
}

/// The answers besides filtering that a client on `old` gets and one on
/// `new` does not, as the resolver gives them: a block response or a
/// blocked-answer TTL a profile leaves out is the server's default, and a
/// profile's ECS setting is layered on the upstream one.
fn answers_unlike(
    (was, old): (&ConfigV5, &ProfileV5),
    (now, new): (&ConfigV5, &ProfileV5),
) -> Vec<&'static str> {
    let ProfileV5 {
        display_name: _,
        block_response,
        blocked_ttl_secs,
        block_all: _,
        local_records,
        ecs,
        rewrite_rules,
        // An inert flag: a profile serves the same rewrites with it on and off.
        safe_search: _,
        custom_lists: _,
        lists: _,
        migration_origin: _,
    } = old;
    let response = |config: &ConfigV5, response: Option<BlockResponseV1>| {
        response.unwrap_or(config.server.default_block_response)
    };
    let ttl =
        |config: &ConfigV5, ttl: Option<u32>| ttl.unwrap_or(config.server.default_blocked_ttl_secs);
    let ecs_of = |config: &ConfigV5, ecs: Option<&ProfileEcsConfig>| {
        EcsPolicy::from_profile_and_upstream(ecs, &config.upstream.ecs)
    };
    unequal([
        (
            "block_response",
            response(was, *block_response) == response(now, new.block_response),
        ),
        (
            "blocked_ttl_secs",
            ttl(was, *blocked_ttl_secs) == ttl(now, new.blocked_ttl_secs),
        ),
        ("local_records", local_records == &new.local_records),
        (
            "ecs",
            ecs_of(was, ecs.as_ref()) == ecs_of(now, new.ecs.as_ref()),
        ),
        ("rewrite_rules", rewrite_rules == &new.rewrite_rules),
    ])
    .collect()
}

/// The profile `id` names in `config`, with its id.
fn named<'c>(config: &'c ConfigV5, id: Option<&'c str>) -> Option<(&'c str, &'c ProfileV5)> {
    let id = id?;
    config.profiles.get(id).map(|profile| (id, profile))
}

/// The answers a profile gives besides filtering. Coverage judges the
/// filtering fields.
fn profile_fields(old: &ProfileV5, new: &ProfileV5) -> impl Iterator<Item = &'static str> {
    let ProfileV5 {
        display_name: _,
        block_response,
        blocked_ttl_secs,
        block_all: _,
        local_records,
        ecs,
        rewrite_rules,
        // An inert flag: a profile serves the same rewrites with it on and off.
        safe_search: _,
        custom_lists: _,
        lists: _,
        migration_origin,
    } = old;
    unequal([
        ("block_response", block_response == &new.block_response),
        (
            "blocked_ttl_secs",
            blocked_ttl_secs == &new.blocked_ttl_secs,
        ),
        ("local_records", local_records == &new.local_records),
        ("ecs", ecs == &new.ecs),
        ("rewrite_rules", rewrite_rules == &new.rewrite_rules),
        (
            "migration_origin",
            migration_origin == &new.migration_origin,
        ),
    ])
}

/// The device fields placement does not follow: the owner and notes, the
/// operator's own words, then the network name, which maps clients by
/// name. The type and department labels are neutral.
fn device_fields(
    old: Option<&DeviceV5>,
    new: &DeviceV5,
) -> (
    impl Iterator<Item = &'static str>,
    impl Iterator<Item = &'static str>,
) {
    let DeviceV5 {
        id: _,
        display_name: _,
        ip: _,
        mac: _,
        mac_aliases: _,
        profile: _,
        groups: _,
        owner,
        device_type: _,
        department: _,
        notes,
        unfiltered: _,
        network_name,
        network_name_wildcard,
    } = new;
    // A new device is judged against one with none of them set.
    let was = |field: fn(&DeviceV5) -> Option<&String>| old.and_then(field);
    let personal = unequal([
        ("owner", was(|d| d.owner.as_ref()) == owner.as_ref()),
        ("notes", was(|d| d.notes.as_ref()) == notes.as_ref()),
    ]);
    let fields = unequal([
        (
            "network_name",
            was(|d| d.network_name.as_ref()) == network_name.as_ref(),
        ),
        (
            "network_name_wildcard",
            old.is_some_and(|d| d.network_name_wildcard) == *network_name_wildcard,
        ),
    ]);
    (personal, fields)
}

/// The names of the fields that differ.
fn unequal<const N: usize>(
    fields: [(&'static str, bool); N],
) -> impl Iterator<Item = &'static str> {
    fields
        .into_iter()
        .filter(|(_, same)| !same)
        .map(|(name, _)| name)
}

/// Equality for settings that only compare in their serialized form. A
/// setting that does not serialize counts as changed.
fn same<T: Serialize>(old: &T, new: &T) -> bool {
    matches!(
        (serde_json::to_value(old), serde_json::to_value(new)),
        (Ok(old), Ok(new)) if old == new
    )
}

/// The rule lines of a list body, as the rule compiler reads them.
fn body_rules(body: &str) -> impl Iterator<Item = &str> {
    body.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// The ids of entries added, removed or changed between two lists.
fn changed<'a, T: PartialEq, K: Ord + ?Sized>(
    before: &'a [T],
    after: &'a [T],
    id: impl Fn(&'a T) -> &'a K,
) -> BTreeSet<&'a K> {
    let gone = before.iter().filter(|old| !after.contains(old));
    let new = after.iter().filter(|entry| !before.contains(entry));
    gone.chain(new).map(id).collect()
}

fn or_none(profile: Option<&Id>) -> &str {
    profile.map_or(NO_PROFILE, Id::as_str)
}

/// `subject`, and how many more of its kind follow.
fn and_more(subject: String, more: usize) -> String {
    if more == 0 {
        subject
    } else {
        format!("{subject} and {more} more")
    }
}

/// Who reads a reason. The operator sees a `[[blocklists]]` config id,
/// an agent the id `list_blocklists` shows for it.
#[derive(Debug, Clone, Copy)]
enum Reader {
    Operator,
    Agent,
}

impl Reader {
    fn list(self, id: &str) -> String {
        match self {
            Self::Operator => id.to_owned(),
            Self::Agent => list_handle(id),
        }
    }

    fn name(self, name: &Name<'_>) -> String {
        match name {
            Name::List(id) => format!("list {}", self.list(id.as_str())),
            name => name.to_string(),
        }
    }
}

/// Records that `rule` needs at least `tier` for the whole-plan subject
/// `found` builds, which can name a list, in the words of each reader.
fn raise_named(
    verdict: &mut Verdict,
    tier: Tier,
    rule: &'static str,
    found: impl Fn(Reader) -> String,
) {
    verdict.raise_split(
        tier,
        None,
        rule,
        found(Reader::Operator),
        found(Reader::Agent),
    );
}

/// A subject that names no list, the same for both readers.
fn both(subject: String) -> (String, String) {
    (subject.clone(), subject)
}

/// One thing a profile filters by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Item<'a> {
    BlockAll,
    List(&'a Id),
    /// The same rule in two lists, or spelled two ways, is one item.
    Rule(RuleKey),
}

/// An item as the approver sees it. A rule keeps its text for the rule
/// test.
#[derive(Debug, Clone, Copy)]
enum Name<'a> {
    Fixed(&'static str),
    List(&'a Id),
    Rule(&'a str),
}

impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fixed(name) => f.write_str(name),
            Self::List(id) => write!(f, "list {}", id.as_str()),
            Self::Rule(rule) => write!(f, "rule {rule}"),
        }
    }
}

/// Items with their names, as `Coverage::weakened_by` returns them.
type Items<'a> = Vec<(Item<'a>, Name<'a>)>;

/// The rules of every list body of one configuration, parsed once: allow
/// or deny, the rule's key and its text.
type ListRules<'a> = BTreeMap<&'a Id, Vec<(bool, RuleKey, &'a str)>>;

fn list_rules(loaded: &LoadedConfigV5) -> ListRules<'_> {
    loaded
        .pack_bodies
        .iter()
        .map(|(id, body)| {
            let rules = body_rules(body)
                .filter_map(|rule| {
                    // The engine refused an unreadable rule when it loaded
                    // the list, so one here filters nothing.
                    let ast = parse_rule_ast(rule).ok()?;
                    Some((ast.tier().is_allow(), ast.rule_key(), rule))
                })
                .collect();
            (id, rules)
        })
        .collect()
}

/// What a profile denies and allows.
#[derive(Debug, Default)]
struct Coverage<'a> {
    deny: BTreeMap<Item<'a>, Name<'a>>,
    allow: BTreeMap<Item<'a>, Name<'a>>,
}

impl<'a> Coverage<'a> {
    fn of_profiles(loaded: &'a LoadedConfigV5) -> BTreeMap<&'a str, Self> {
        let rules = list_rules(loaded);
        loaded
            .config
            .profiles
            .iter()
            .map(|(name, profile)| (name.as_str(), Self::of(&loaded.config, &rules, profile)))
            .collect()
    }

    /// A profile's coverage: the union of what its lists hold.
    fn of(config: &'a ConfigV5, rules: &ListRules<'a>, profile: &ProfileV5) -> Self {
        let mut coverage = Self::default();
        if profile.block_all {
            coverage
                .deny
                .insert(Item::BlockAll, Name::Fixed("block_all"));
        }
        for list in config.blocklists.iter().filter(|l| l.enabled) {
            let policy = profile
                .lists
                .get(&list.id)
                .copied()
                .unwrap_or(list.base.as_policy());
            let side = match policy {
                ListPolicy::Deny => &mut coverage.deny,
                ListPolicy::Allow => &mut coverage.allow,
                ListPolicy::Ignore => continue,
            };
            side.insert(Item::List(&list.id), Name::List(&list.id));
        }
        let mounted = profile.custom_lists.iter().filter_map(|id| rules.get(id));
        for (allow, key, rule) in mounted.flatten() {
            let side = if *allow {
                &mut coverage.allow
            } else {
                &mut coverage.deny
            };
            side.entry(Item::Rule(*key)).or_insert(Name::Rule(rule));
        }
        coverage
    }

    /// A refused client gets no answer: the strictest coverage there is.
    fn refused() -> Self {
        let mut coverage = Self::default();
        coverage.deny.insert(Item::BlockAll, Name::Fixed("refused"));
        coverage
    }

    /// What a client on this profile is filtered by: all of it, or, for a
    /// client that is `unfiltered`, all but the downloaded lists.
    fn seen(&self, unfiltered: bool) -> Self {
        let kept = |side: &BTreeMap<Item<'a>, Name<'a>>| {
            side.iter()
                .filter(|(item, _)| !(unfiltered && matches!(item, Item::List(_))))
                .map(|(item, name)| (*item, *name))
                .collect()
        };
        Self {
            deny: kept(&self.deny),
            allow: kept(&self.allow),
        }
    }

    /// The deny items `self` has and `after` lacks, and the allow items
    /// `after` has and `self` lacks.
    fn weakened_by(&self, after: &Self) -> (Items<'a>, Items<'a>) {
        let lost = self
            .deny
            .iter()
            .filter(|(item, _)| !after.deny.contains_key(item))
            .map(|(item, name)| (*item, *name))
            .collect();
        let gained = after
            .allow
            .iter()
            .filter(|(item, _)| !self.allow.contains_key(item))
            .map(|(item, name)| (*item, *name))
            .collect();
        (lost, gained)
    }
}

/// A client as the resolver tells clients apart: the address a device row
/// pins, or a row with no address, which only its MAC finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key<'a> {
    Address(IpAddr),
    Row(&'a Id),
}

/// Where a client lands in one configuration.
#[derive(Debug, PartialEq, Eq)]
struct Seat<'a> {
    profile: Option<&'a Id>,
    level: Level,
    unfiltered: bool,
    /// The schedules that can take the client over for part of the day.
    schedules: BTreeSet<&'a Id>,
}

impl<'a> Seat<'a> {
    /// The seat `device` gives the client, or the subnet or default level
    /// when no device row holds it.
    fn of(config: &'a ConfigV5, device: Option<&'a DeviceV5>, key: Key<'_>) -> Self {
        let Some(device) = device else {
            let ip = match key {
                Key::Address(ip) => Some(ip),
                Key::Row(_) => None,
            };
            return Self {
                profile: fallback_profile(config, ip),
                level: Level::Fallback,
                unfiltered: false,
                schedules: BTreeSet::new(),
            };
        };
        let own = own_profile(config, device);
        let level = match own {
            Some(_) => Level::Own,
            None if device.mac.is_none() && device.mac_aliases.is_empty() => Level::Fallback,
            None => Level::Anywhere,
        };
        Self {
            profile: own.or_else(|| fallback_profile(config, device.ip)),
            level,
            unfiltered: device.unfiltered,
            schedules: reaching(config, device),
        }
    }
}

/// The level that gives a seat its profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    /// The row's direct profile or its group's.
    Own,
    /// The subnet or default level at the client's address.
    Fallback,
    /// The fallback level for a row that holds a MAC: ARP finds its
    /// clients at addresses in any subnet, so the seat is every fallback.
    Anywhere,
}

/// The schedules that reach `device`, directly or through a group.
/// Membership is not symmetric: either side names the device.
fn reaching<'a>(config: &'a ConfigV5, device: &DeviceV5) -> BTreeSet<&'a Id> {
    config
        .schedules
        .iter()
        .filter(|s| match s.target_type {
            ScheduleTargetType::Device => s.target_id == device.id,
            ScheduleTargetType::Group => {
                device.groups.contains(&s.target_id)
                    || config
                        .groups
                        .iter()
                        .any(|g| g.id == s.target_id && g.devices.contains(&device.id))
            }
        })
        .map(|s| &s.id)
        .collect()
}

/// One client: its seat before and after the plan.
struct Client<'a> {
    key: Key<'a>,
    /// The device row the approver knows the client by.
    name: &'a str,
    before: Seat<'a>,
    after: Seat<'a>,
}

impl<'a> Client<'a> {
    /// Every client a device row names before or after the plan. A row
    /// that leaves an address leaves the client there to the subnet or
    /// default level.
    fn all(before: &'a ConfigV5, after: &'a ConfigV5) -> Vec<Self> {
        let (old, new) = (rows(before), rows(after));
        let keys: BTreeSet<Key<'a>> = before
            .devices
            .iter()
            .chain(&after.devices)
            .map(|d| {
                d.ip.map_or(Key::Row(&d.id), |ip| Key::Address(canonical(ip)))
            })
            .collect();
        keys.into_iter()
            .map(|key| {
                let (was, is) = (old.get(&key).copied(), new.get(&key).copied());
                Self {
                    key,
                    name: is.or(was).map_or("", |d| d.id.as_str()),
                    before: Seat::of(before, was, key),
                    after: Seat::of(after, is, key),
                }
            })
            .collect()
    }
}

/// Every device row of `config`, by its address and by its id.
fn rows(config: &ConfigV5) -> BTreeMap<Key<'_>, &DeviceV5> {
    config
        .devices
        .iter()
        .flat_map(|d| {
            let address = d.ip.map(|ip| (Key::Address(canonical(ip)), d));
            address.into_iter().chain([(Key::Row(&d.id), d)])
        })
        .collect()
}

/// The clients on every profile after the plan.
struct Placement<'a> {
    config: &'a ConfigV5,
    clients: BTreeMap<&'a str, Named<'a>>,
}

impl<'a> Placement<'a> {
    fn new(config: &'a ConfigV5, clients: &[Client<'a>]) -> Self {
        let mut on: BTreeMap<&str, Named<'a>> = BTreeMap::new();
        for client in clients {
            if let Some(profile) = client.after.profile {
                on.entry(profile.as_str())
                    .or_default()
                    .insert(client.key, client.name);
            }
        }
        Self {
            config,
            clients: on,
        }
    }

    fn clients_on(&self, profile: &str) -> impl Iterator<Item = (Key<'a>, &'a str)> + '_ {
        self.clients
            .get(profile)
            .into_iter()
            .flatten()
            .map(|(key, name)| (*key, *name))
    }

    /// The devices on `profile`. A subnet, a schedule or the default
    /// pointer reaches clients nobody counted, so such a profile counts as
    /// holding more than one.
    fn weight(&self, profile: &str) -> usize {
        let devices = self.clients.get(profile).map_or(0, BTreeMap::len);
        let config = self.config;
        let wide = config
            .server
            .default_profile
            .as_ref()
            .is_some_and(|id| id.as_str() == profile)
            || config.subnets.iter().any(|s| s.profile.as_str() == profile)
            || config
                .schedules
                .iter()
                .any(|s| s.profile.as_str() == profile);
        if wide {
            devices.max(2)
        } else {
            devices
        }
    }

    /// The devices that hold `item` on their allow side after the plan,
    /// over every profile but the default one, which has its own check.
    fn reach<'b>(&self, item: &Item<'b>, now: &BTreeMap<&str, Coverage<'b>>) -> usize {
        let default = self.config.server.default_profile.as_ref().map(Id::as_str);
        now.iter()
            .filter(|(name, coverage)| Some(**name) != default && coverage.allow.contains_key(item))
            .map(|(name, _)| self.weight(name))
            .sum()
    }

    /// Whether a device, a group, a subnet, a schedule or the default
    /// pointer uses `profile`.
    fn used(&self, profile: &str) -> bool {
        self.weight(profile) > 0
            || self
                .config
                .groups
                .iter()
                .any(|g| g.profile.as_str() == profile)
    }
}

/// The profile `device` resolves to, in the resolver's order without
/// schedules and MAC enforcement; `None` when it is refused.
fn effective_profile<'a>(config: &'a ConfigV5, device: &'a DeviceV5) -> Option<&'a Id> {
    own_profile(config, device).or_else(|| fallback_profile(config, device.ip))
}

/// The profile `device` holds itself: its direct profile, else that of
/// its highest-priority group.
fn own_profile<'a>(config: &'a ConfigV5, device: &'a DeviceV5) -> Option<&'a Id> {
    let exists = |id: &Id| config.profiles.contains_key(id.as_str());
    if let Some(direct) = device.profile.as_ref().filter(|id| exists(id)) {
        return Some(direct);
    }
    // Membership is not symmetric: either side names the device.
    config
        .groups
        .iter()
        .filter(|g| device.groups.contains(&g.id) || g.devices.contains(&device.id))
        .filter(|g| exists(&g.profile))
        .min_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)))
        .map(|group| &group.profile)
}

/// The profile a client at `ip` gets when no device level applies: the
/// longest matching subnet, else the default profile.
fn fallback_profile(config: &ConfigV5, ip: Option<IpAddr>) -> Option<&Id> {
    let exists = |id: &Id| config.profiles.contains_key(id.as_str());
    let ip = ip.map(canonical);
    let subnet = ip.and_then(|ip| {
        config
            .subnets
            .iter()
            .filter(|s| exists(&s.profile))
            .flat_map(|s| {
                s.cidrs
                    .iter()
                    .filter_map(|c| Cidr::parse(c).ok())
                    .filter(move |c| c.contains(ip))
                    .map(move |c| (prefix(&c), s))
            })
            .min_by(|(pa, a), (pb, b)| {
                pb.cmp(pa)
                    .then(b.priority.cmp(&a.priority))
                    .then_with(|| a.id.cmp(&b.id))
            })
    });
    match subnet {
        Some((_, subnet)) => Some(&subnet.profile),
        None => config
            .server
            .default_profile
            .as_ref()
            .filter(|id| exists(id)),
    }
}

/// An IPv4-mapped IPv6 address is matched as the IPv4 address.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn prefix(cidr: &Cidr) -> u8 {
    match cidr {
        Cidr::V4 { network: _, prefix } | Cidr::V6 { network: _, prefix } => *prefix,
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
    use std::path::PathBuf;
    use std::sync::Arc;

    use proptest::prelude::*;

    use super::*;
    use crate::config::schema::{
        BlockResponseV1, BlocklistBase, CustomList, Group, ProfileEcsConfig, Schedule, Subnet,
    };
    use crate::config::target_v5::PackBodiesV5;
    use crate::mcp::tiers::judge;
    use crate::operator_rules::Operation;
    use crate::policy_write::{GroupOp, PolicyOp, ProfileOp};
    use crate::profiles::ProfileResolver;

    /// `ads` comes from the catalog. The default profile states its
    /// direction for `ads`; `kids` and `spare` inherit it. `tablet` is on
    /// `kids`, `phone` and `tv` are on the default profile, nothing uses
    /// `spare`.
    const BASE: &str = r#"schema_version = 5

[server]
default_profile = "default"

[upstream]
servers = ["192.0.2.1:53"]

[[blocklists]]
id = "ads"
display_name = "Ads"
url = "https://lists.purge.cc/ads.txt"

[[custom_lists]]
id = "blk"

[profiles.default]
lists = { ads = "deny" }

[profiles.kids]
block_all = true
custom_lists = ["blk"]

[profiles.spare]
block_all = true
custom_lists = ["blk"]

[[devices]]
id = "tablet"
display_name = "Tablet"
ip = "192.0.2.10"
profile = "kids"

[[devices]]
id = "phone"
display_name = "Phone"
ip = "192.0.2.11"

[[devices]]
id = "tv"
display_name = "TV"
ip = "192.0.2.12"
"#;

    const BLK: &str = "# deny rules\n||tracker.example^\n||ads.example^\n||malware.example^\n";

    /// A configuration and its list bodies, edited in place by a test.
    #[derive(Clone)]
    struct State {
        config: ConfigV5,
        bodies: BTreeMap<Id, Arc<str>>,
    }

    impl State {
        fn parse(toml: &str) -> Self {
            Self {
                config: toml::from_str(toml).unwrap(),
                bodies: BTreeMap::from([(id("blk"), Arc::from(BLK))]),
            }
        }

        fn loaded(&self) -> LoadedConfigV5 {
            LoadedConfigV5 {
                config: self.config.clone(),
                master_path: PathBuf::new(),
                files_loaded: Vec::new(),
                total_bytes: 0,
                provenance: BTreeMap::new(),
                pack_bodies: PackBodiesV5::new(self.bodies.clone()),
            }
        }

        /// The profile `name`, created empty when missing.
        fn profile(&mut self, name: &str) -> &mut ProfileV5 {
            self.config.profiles.entry(name.to_owned()).or_default()
        }

        fn device(&mut self, name: &str) -> &mut DeviceV5 {
            self.config
                .devices
                .iter_mut()
                .find(|d| d.id.as_str() == name)
                .unwrap()
        }

        fn add_device(&mut self, name: &str, ip: &str, profile: &str) {
            let row = format!(
                "id = \"{name}\"\ndisplay_name = \"{name}\"\nip = \"{ip}\"\nprofile = \"{profile}\"\n"
            );
            self.config.devices.push(toml::from_str(&row).unwrap());
        }

        fn add_list(&mut self, name: &str, body: &str) {
            self.config.custom_lists.push(CustomList {
                id: id(name),
                display_name: String::new(),
                description: String::new(),
            });
            self.bodies.insert(id(name), Arc::from(body));
        }
    }

    fn base() -> State {
        State::parse(BASE)
    }

    fn id(name: &str) -> Id {
        Id::new(name).unwrap()
    }

    fn assessed(before: &State, after: &State) -> Verdict {
        judged(&[], before, after)
    }

    /// Both passes, as the classifier runs them on a plan.
    fn judged(ops: &[PolicyOp], before: &State, after: &State) -> Verdict {
        judge(ops, &before.loaded(), &after.loaded())
    }

    fn list(op: Operation) -> PolicyOp {
        PolicyOp::CustomList(op)
    }

    #[test]
    fn an_unchanged_configuration_is_tier_one() {
        let verdict = assessed(&base(), &base());
        assert_eq!(verdict, Verdict::default());
    }

    #[test]
    fn a_new_profile_with_ignore_overrides_and_two_device_moves_is_tier_two() {
        let before = base();
        let mut after = before.clone();
        after
            .profile("open")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        after.device("phone").profile = Some(id("open"));
        after.device("tv").profile = Some(id("open"));
        let verdict = assessed(&before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        assert!(verdict.coverage.contains(&CoverageChange::DeviceMoved {
            device: "tv".into(),
            from: "default".into(),
            to: "open".into(),
        }));
        assert!(!verdict
            .coverage
            .iter()
            .any(|c| matches!(c, CoverageChange::DenyLost { .. })));
        for device in ["phone", "tv"] {
            let found = format!("{device} to open: list ads no longer denied");
            assert!(
                reasons(&verdict).contains(&(LOSS, found.as_str())),
                "{:#?}",
                verdict.reasons
            );
        }
    }

    const LOSS: &str = "a device loses deny coverage";
    const USED_LOSS: &str = "a used profile loses deny coverage";
    const USED_OPEN: &str = "a used profile opens a disabled list";

    /// No used-profile rule and no `DenyLost` line: a profile the plan
    /// creates is judged through the clients that move onto it.
    fn no_used_profile_reason(verdict: &Verdict) {
        let rules: Vec<_> = verdict.reasons.iter().map(|r| r.rule).collect();
        assert!(
            !rules.contains(&USED_LOSS) && !rules.contains(&USED_OPEN),
            "{rules:?}"
        );
        assert!(
            !verdict
                .coverage
                .iter()
                .any(|c| matches!(c, CoverageChange::DenyLost { .. })),
            "{:?}",
            verdict.coverage
        );
    }

    /// `tv2`, a profile the plan creates, ignores `ads`.
    fn with_tv2(before: &State) -> State {
        let mut after = before.clone();
        after
            .profile("tv2")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        after
    }

    #[test]
    fn a_new_profile_loses_deny_coverage_only_through_the_devices_that_move_onto_it() {
        // (a) The live shape: the device already ignored `ads` on its old
        // profile, so it loses nothing.
        let mut before = base();
        before
            .profile("loose")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        before.device("phone").profile = Some(id("loose"));
        let mut after = with_tv2(&before);
        after.device("phone").profile = Some(id("tv2"));
        let verdict = assessed(&before, &after);
        assert_eq!(verdict.tier, Tier::One, "{:#?}", verdict.reasons);
        assert!(verdict.reasons.is_empty());
        assert_eq!(
            verdict.coverage,
            [CoverageChange::DeviceMoved {
                device: "phone".into(),
                from: "loose".into(),
                to: "tv2".into(),
            }]
        );

        // (b) A real loss on a direct move comes from the device.
        let before = base();
        let mut after = with_tv2(&before);
        after.device("phone").profile = Some(id("tv2"));
        let verdict = assessed(&before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        assert_eq!(
            reasons(&verdict),
            [(LOSS, "phone to tv2: list ads no longer denied")]
        );
        no_used_profile_reason(&verdict);

        // (c) The same through a group, named from either side.
        let mut grouped = with_tv2(&before);
        grouped
            .config
            .groups
            .push(group("family", "tv2", &["phone"]));
        let mut joined = with_tv2(&before);
        joined.config.groups.push(group("family", "tv2", &[]));
        joined.device("phone").groups.push(id("family"));
        for after in [grouped, joined] {
            let verdict = assessed(&before, &after);
            assert_eq!(verdict.tier, Tier::Two);
            assert_eq!(
                reasons(&verdict),
                [(LOSS, "phone to tv2: list ads no longer denied")]
            );
            no_used_profile_reason(&verdict);
        }

        // (d) A disabled list the old profile already ignored opens nothing.
        let mut before = base();
        before.config.blocklists[0].enabled = false;
        before
            .profile("loose")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        before.device("phone").profile = Some(id("loose"));
        let mut after = with_tv2(&before);
        after.device("phone").profile = Some(id("tv2"));
        let verdict = assessed(&before, &after);
        assert_eq!(verdict.tier, Tier::One, "{:#?}", verdict.reasons);

        // A disabled list the old profile denied: the device move names it.
        let mut before = base();
        before.config.blocklists[0].enabled = false;
        let mut after = with_tv2(&before);
        after.device("phone").profile = Some(id("tv2"));
        let verdict = assessed(&before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        assert_eq!(
            reasons(&verdict),
            [(
                "a device moves to a profile that opens a disabled list",
                "phone to tv2: list ads"
            )]
        );
        no_used_profile_reason(&verdict);

        // A row the plan adds on the new profile loses what its address had.
        let before = base();
        let mut after = with_tv2(&before);
        after.add_device("cam", "192.0.2.20", "tv2");
        let verdict = assessed(&before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        assert_eq!(
            reasons(&verdict),
            [(LOSS, "cam to tv2: list ads no longer denied")]
        );
        no_used_profile_reason(&verdict);

        // A MAC row with no address leaves the fallback level for its own
        // new profile.
        let mut before = base();
        before.add_device("tab", "192.0.2.14", "default");
        let tab = before.device("tab");
        tab.ip = None;
        tab.profile = None;
        tab.mac = Some("02:00:00:00:00:bb".to_owned());
        let mut after = with_tv2(&before);
        after.device("tab").profile = Some(id("tv2"));
        let verdict = assessed(&before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        assert!(verdict.reasons.iter().any(|r| {
            r.rule
            == "a device a MAC finds enters or leaves the fallback level, and the fallbacks differ"
        }));
        no_used_profile_reason(&verdict);

        // An unfiltered device skips the downloaded lists before and after.
        let mut before = base();
        before.device("phone").unfiltered = true;
        let mut after = with_tv2(&before);
        after.device("phone").profile = Some(id("tv2"));
        let verdict = assessed(&before, &after);
        assert_eq!(verdict.tier, Tier::One, "{:#?}", verdict.reasons);
    }

    #[test]
    fn a_new_profile_a_subnet_a_schedule_or_an_empty_group_names_keeps_its_tier() {
        let before = base();
        let mut subnet = with_tv2(&before);
        subnet.config.subnets.push(lan("tv2"));
        let verdict = assessed(&before, &subnet);
        assert_eq!(verdict.tier, Tier::Three);
        assert!(verdict.reasons.iter().any(|r| r.rule == SUBNET_WEAKER));

        let mut scheduled = with_tv2(&before);
        scheduled
            .config
            .schedules
            .push(schedule("night", "device", "phone", "tv2"));
        let verdict = assessed(&before, &scheduled);
        assert_eq!(verdict.tier, Tier::Two);
        assert!(verdict
            .reasons
            .iter()
            .any(|r| r.rule == "a schedule change"));

        let mut empty = with_tv2(&before);
        empty.config.groups.push(group("empty", "tv2", &[]));
        let verdict = assessed(&before, &empty);
        assert_eq!(verdict.tier, Tier::One, "{:#?}", verdict.reasons);
    }

    #[test]
    fn the_one_device_repair_path_stays_tier_one_until_a_second_device_joins() {
        let before = base();
        let mut repaired = before.clone();
        repaired.add_list("fix", "@@||minecraft.net^\n");
        repaired.profile("repair").custom_lists.push(id("fix"));
        repaired.device("phone").profile = Some(id("repair"));
        let verdict = assessed(&before, &repaired);
        assert_eq!(verdict.tier, Tier::One);
        assert!(verdict.reasons.is_empty());

        // A later plan moves a second device onto the weaker profile.
        let mut second = repaired.clone();
        second.device("tv").profile = Some(id("repair"));
        assert_eq!(assessed(&repaired, &second).tier, Tier::Two);

        // The path holds only while every added rule keeps a registrable
        // domain.
        let mut wide = before.clone();
        wide.add_list("fix", "@@||co.za^\n");
        wide.profile("repair").custom_lists.push(id("fix"));
        wide.device("phone").profile = Some(id("repair"));
        assert_eq!(assessed(&before, &wide).tier, Tier::Two);
    }

    #[test]
    fn moving_devices_or_a_group_to_a_profile_that_only_adds_deny_is_tier_one() {
        let before = base();
        let mut moved = before.clone();
        moved.device("phone").profile = Some(id("kids"));
        moved.device("tv").profile = Some(id("kids"));
        let verdict = assessed(&before, &moved);
        assert_eq!(verdict.tier, Tier::One);
        assert_eq!(verdict.coverage.len(), 2);

        let mut grouped = before.clone();
        grouped.config.groups.push(Group {
            id: id("family"),
            display_name: "Family".into(),
            profile: id("kids"),
            priority: 0,
            devices: vec![id("phone"), id("tv")],
        });
        assert_eq!(assessed(&before, &grouped).tier, Tier::One);
    }

    /// An unfiltered device skips only the downloaded lists, so a move
    /// that takes `block_all` or a Custom List deny rule from it is tier 2,
    /// whether its profile, its groups or its group's profile moves it.
    #[test]
    fn an_unfiltered_device_that_loses_a_layer_it_keeps_is_tier_two() {
        let group = |name: &str, profile: &str| Group {
            id: id(name),
            display_name: name.into(),
            profile: id(profile),
            priority: 0,
            devices: vec![],
        };
        let mut before = base();
        before.device("tablet").unfiltered = true;
        before.profile("open");
        before.profile("rules").custom_lists.push(id("blk"));
        before.device("phone").unfiltered = true;
        before.device("phone").groups = vec![id("strict")];
        before.config.groups.push(group("strict", "rules"));
        before.config.groups.push(group("lax", "open"));

        // From block_all and the deny rules to an open profile.
        let mut opened = before.clone();
        opened.device("tablet").profile = Some(id("open"));
        // A leave and a join that lose the Custom List deny rules.
        let mut rejoined = before.clone();
        rejoined.device("phone").groups = vec![id("lax")];
        // The group's own profile moves its member.
        let mut regrouped = before.clone();
        regrouped.config.groups[0].profile = id("open");
        for after in [opened, rejoined, regrouped] {
            let verdict = assessed(&before, &after);
            assert_eq!(verdict.tier, Tier::Two, "{verdict:?}");
            let rule = "a device loses deny coverage";
            assert!(
                verdict.reasons.iter().any(|r| r.rule == rule),
                "{verdict:?}"
            );
        }

        // The downloaded list it skips is no loss; a filtered device loses
        // it.
        for (unfiltered, tier) in [(true, Tier::One), (false, Tier::Two)] {
            let mut skipped = base();
            skipped.device("tablet").unfiltered = unfiltered;
            skipped
                .profile("spare")
                .lists
                .insert(id("ads"), ListPolicy::Ignore);
            let mut moved = skipped.clone();
            moved.device("tablet").profile = Some(id("spare"));
            assert_eq!(assessed(&skipped, &moved).tier, tier, "{unfiltered}");
        }
    }

    /// A move onto a profile that filters the same but answers with other
    /// rewrites is tier 2, whether a device, a group or a new device makes
    /// it, filtered or not; a move between profiles that answer alike is
    /// not.
    #[test]
    fn a_move_to_a_profile_with_other_answers_is_tier_two() {
        let rewrite: crate::config::settings::RewriteRule =
            toml::from_str("from = \"www.youtube.com\"\nto = \"restrict.youtube.com\"\n").unwrap();
        let mut before = base();
        before.profile("kids").rewrite_rules.push(rewrite.clone());
        let same = before.config.profiles["kids"].clone();
        let mut bare = same.clone();
        bare.rewrite_rules.clear();
        before.config.profiles.insert("kids2".into(), bare);
        before.config.profiles.insert("kids3".into(), same);
        before.config.groups.push(Group {
            id: id("family"),
            display_name: "Family".into(),
            profile: id("kids"),
            priority: 0,
            devices: vec![id("phone")],
        });
        let rule =
            "a device moves to a profile with other rewrites, local records, ECS or block answers";
        let judged = |after: &State| {
            let verdict = assessed(&before, after);
            let found = verdict.reasons.iter().find(|r| r.rule == rule);
            (
                verdict.tier,
                found.map(|r| (r.subject.clone(), r.agent_subject.clone())),
            )
        };

        for unfiltered in [false, true] {
            let mut start = before.clone();
            start.device("tablet").unfiltered = unfiltered;
            let mut moved = start.clone();
            moved.device("tablet").profile = Some(id("kids2"));
            let verdict = assessed(&start, &moved);
            assert_eq!(verdict.tier, Tier::Two, "{unfiltered}: {verdict:?}");
            assert!(
                verdict.reasons.iter().any(|r| r.rule == rule),
                "{verdict:?}"
            );
        }
        let mut moved = before.clone();
        moved.device("tablet").profile = Some(id("kids2"));
        let subjects = (
            "tablet from kids to kids2: rewrite_rules".to_owned(),
            "tablet".to_owned(),
        );
        assert_eq!(judged(&moved), (Tier::Two, Some(subjects)));

        let mut regrouped = before.clone();
        regrouped.config.groups[0].profile = id("kids2");
        assert_eq!(judged(&regrouped).0, Tier::Two);

        // A new device leaves the default profile, which rewrites here.
        let mut answering = before.clone();
        answering.profile("default").rewrite_rules.push(rewrite);
        let mut promoted = answering.clone();
        promoted.add_device("guest", "192.0.2.14", "kids2");
        let verdict = assessed(&answering, &promoted);
        assert!(
            verdict.reasons.iter().any(|r| r.rule == rule),
            "{verdict:?}"
        );

        let mut alike = before.clone();
        alike.device("tablet").profile = Some(id("kids3"));
        assert_eq!(judged(&alike), (Tier::One, None));

        // A block response a profile leaves out is the server's default, so
        // spelling the default out answers alike.
        let mut spelled = before.clone();
        let mut explicit = spelled.config.profiles["kids3"].clone();
        explicit.block_response = Some(spelled.config.server.default_block_response);
        spelled.config.profiles.insert("kids4".into(), explicit);
        let mut moved = spelled.clone();
        moved.device("tablet").profile = Some(id("kids4"));
        assert_eq!(assessed(&spelled, &moved).tier, Tier::One);
    }

    #[test]
    fn mapping_an_unmapped_device_onto_a_weaker_profile_with_one_device_is_tier_two() {
        let mut before = base();
        before
            .profile("open")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        before.add_device("laptop", "192.0.2.13", "open");

        // A device row with no profile is on the default profile.
        let mut mapped = before.clone();
        mapped.device("phone").profile = Some(id("open"));
        assert_eq!(assessed(&before, &mapped).tier, Tier::Two);

        // So is a client the configuration did not name yet.
        let mut added = before.clone();
        added.add_device("guest", "192.0.2.14", "open");
        assert_eq!(assessed(&before, &added).tier, Tier::Two);
    }

    #[test]
    fn an_allow_rule_on_a_list_mounted_on_two_profiles_with_one_device_each_is_tier_two() {
        let mut before = base();
        before.add_list("shared", "||social.example^\n");
        before.profile("kids").custom_lists.push(id("shared"));
        before.profile("teen").custom_lists.push(id("shared"));
        before.device("phone").profile = Some(id("teen"));
        let mut after = before.clone();
        after.bodies.insert(
            id("shared"),
            Arc::from("||social.example^\n@@||game.example^\n"),
        );
        assert_eq!(assessed(&before, &after).tier, Tier::Two);

        // Mounted on one profile with one device, it is the repair path.
        before
            .profile("kids")
            .custom_lists
            .retain(|l| l.as_str() != "shared");
        after
            .profile("kids")
            .custom_lists
            .retain(|l| l.as_str() != "shared");
        assert_eq!(assessed(&before, &after).tier, Tier::One);
    }

    #[test]
    fn weakening_a_used_profile_is_tier_two_and_an_unused_one_tier_one() {
        type Edit = fn(&mut State, &str);
        let edits: [(&str, Edit); 4] = [
            ("block_all off", |s, p| s.profile(p).block_all = false),
            ("ignore override", |s, p| {
                s.profile(p).lists.insert(id("ads"), ListPolicy::Ignore);
            }),
            ("deny list unmount", |s, p| {
                s.profile(p).custom_lists.clear()
            }),
            ("base direction", |s, _| {
                s.config.blocklists[0].base = BlocklistBase::Allow;
            }),
        ];
        for (name, edit) in edits {
            let before = base();
            let mut after = before.clone();
            edit(&mut after, "kids");
            assert_eq!(assessed(&before, &after).tier, Tier::Two, "{name}");

            // `kids` states its direction for `ads`, so a base change
            // reaches `spare` alone.
            let mut before = base();
            before
                .profile("kids")
                .lists
                .insert(id("ads"), ListPolicy::Deny);
            let mut after = before.clone();
            edit(&mut after, "spare");
            assert_eq!(assessed(&before, &after).tier, Tier::One, "{name}");
        }
    }

    #[test]
    fn an_ignore_or_allow_override_on_the_default_profile_is_refused() {
        for policy in [ListPolicy::Ignore, ListPolicy::Allow] {
            let before = base();
            let mut after = before.clone();
            after.profile("default").lists.insert(id("ads"), policy);
            assert_eq!(assessed(&before, &after).tier, Tier::Three, "{policy:?}");
        }
        // Also on a list that filters nothing today.
        let mut before = base();
        before.config.blocklists[0].enabled = false;
        let mut after = before.clone();
        after
            .profile("default")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        assert_eq!(assessed(&before, &after).tier, Tier::Three);
    }

    #[test]
    fn an_unmount_and_a_remount_of_the_same_deny_list_pass() {
        let mut before = base();
        before.profile("default").custom_lists.push(id("blk"));
        let after = before.clone();
        let ops = [
            list(Operation::Unmount {
                id: "blk".into(),
                profile_id: "default".into(),
            }),
            list(Operation::Mount {
                id: "blk".into(),
                profile_id: "default".into(),
            }),
        ];
        assert_eq!(judged(&ops, &before, &after), Verdict::default());
    }

    #[test]
    fn ttl_block_response_and_ecs_edits_on_the_default_profile_are_tier_two() {
        let before = base();
        type Edit = fn(&mut State);
        let edits: [(&str, Edit); 4] = [
            ("ttl", |s| s.profile("default").blocked_ttl_secs = Some(30)),
            ("block response", |s| {
                s.profile("default").block_response = Some(BlockResponseV1::Nxdomain);
            }),
            ("ecs", |s| {
                s.profile("default").ecs = Some(ProfileEcsConfig::default());
            }),
            ("server ttl", |s| {
                s.config.server.default_blocked_ttl_secs = 5
            }),
        ];
        for (name, edit) in edits {
            let mut after = before.clone();
            edit(&mut after);
            assert_eq!(assessed(&before, &after).tier, Tier::Two, "{name}");
        }
    }

    #[test]
    fn a_default_pointer_change_or_a_default_profile_delete_is_refused() {
        let before = base();
        for pointer in [Some(id("kids")), None] {
            let mut after = before.clone();
            after.config.server.default_profile = pointer;
            assert_eq!(assessed(&before, &after).tier, Tier::Three);
        }
        let mut deleted = before.clone();
        deleted.config.profiles.remove("default");
        assert_eq!(assessed(&before, &deleted).tier, Tier::Three);

        // A replace, a delete and a create of the same id, that drops what
        // the profile denied.
        let mut was = before.clone();
        was.profile("default").custom_lists.push(id("blk"));
        let mut replaced = was.clone();
        *replaced.profile("default") = ProfileV5::default();
        assert_eq!(assessed(&was, &replaced).tier, Tier::Three);
    }

    #[test]
    fn a_plan_with_one_refused_operation_and_several_tier_one_operations_is_refused_in_full() {
        let before = base();
        let mut after = before.clone();
        after.add_list("games", "");
        after.config.groups.push(Group {
            id: id("family"),
            display_name: "Family".into(),
            profile: id("kids"),
            priority: 0,
            devices: vec![id("phone")],
        });
        after
            .profile("default")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        let ops = [
            list(Operation::CreateList {
                id: "games".into(),
                display_name: String::new(),
                description: String::new(),
                into: None,
            }),
            list(Operation::SetMetadata {
                id: "games".into(),
                display_name: Some("Games".into()),
                description: None,
            }),
            PolicyOp::Group(GroupOp::Add {
                id: "family".into(),
                display_name: None,
                profile: "kids".into(),
                priority: None,
                devices: vec!["phone".into()],
            }),
        ];
        let verdict = judged(&ops, &before, &after);
        assert_eq!(verdict.tier, Tier::Three);
        assert!(verdict.reasons.iter().all(|r| r.op_index.is_none()));
    }

    #[test]
    fn deleting_a_deny_list_mounted_on_the_default_profile_is_refused() {
        let mut before = base();
        before.profile("default").custom_lists.push(id("blk"));
        let mut after = before.clone();
        for name in ["default", "kids", "spare"] {
            after.profile(name).custom_lists.clear();
        }
        after.config.custom_lists.clear();
        after.bodies.clear();
        let explicit = [
            list(Operation::Unmount {
                id: "blk".into(),
                profile_id: "default".into(),
            }),
            list(Operation::DeleteList {
                id: "blk".into(),
                cascade_unmount: false,
            }),
        ];
        assert_eq!(judged(&explicit, &before, &after).tier, Tier::Three);
        let cascade = [list(Operation::DeleteList {
            id: "blk".into(),
            cascade_unmount: true,
        })];
        assert_eq!(judged(&cascade, &before, &after).tier, Tier::Three);
    }

    #[test]
    fn a_replace_that_turns_a_deny_into_an_allow_on_the_default_profile_is_refused() {
        let mut before = base();
        before.profile("default").custom_lists.push(id("blk"));
        let mut after = before.clone();
        after.bodies.insert(
            id("blk"),
            Arc::from(BLK.replace("||ads.example^", "@@||ads.example^")),
        );
        let ops = [list(Operation::ReplaceRule {
            id: "blk".into(),
            row_ref: "r2".into(),
            rule: "@@||ads.example^".into(),
        })];
        assert_eq!(judged(&ops, &before, &after).tier, Tier::Three);
    }

    #[test]
    fn metadata_an_empty_group_delete_and_an_unknown_operation_keep_their_table_tier() {
        let mut before = base();
        before.add_list("games", "");
        let mut renamed = before.clone();
        renamed.config.custom_lists[1].display_name = "Games".into();
        let metadata = [list(Operation::SetMetadata {
            id: "games".into(),
            display_name: Some("Games".into()),
            description: None,
        })];
        assert_eq!(judged(&metadata, &before, &renamed).tier, Tier::One);

        let mut grouped = before.clone();
        grouped.config.groups.push(Group {
            id: id("empty"),
            display_name: "Empty".into(),
            profile: id("kids"),
            priority: 0,
            devices: Vec::new(),
        });
        let remove = [PolicyOp::Group(GroupOp::Remove { id: "empty".into() })];
        assert_eq!(judged(&remove, &grouped, &before).tier, Tier::Two);

        let unknown = [PolicyOp::Group(GroupOp::Set {
            id: "empty".into(),
            field: "members".into(),
            value: "tv".into(),
        })];
        assert_eq!(judged(&unknown, &grouped, &grouped).tier, Tier::Three);
    }

    #[test]
    fn every_rule_added_to_any_list_body_goes_through_the_rule_test() {
        let before = base();
        for added in ["||co.za^", "/.*/", "@@||com^"] {
            let mut after = before.clone();
            after
                .bodies
                .insert(id("blk"), Arc::from(format!("{BLK}{added}\n")));
            let verdict = assessed(&before, &after);
            assert_eq!(verdict.tier, Tier::Two, "{added}");
        }
        // A list no profile mounts, with two such rules: one reason.
        let mut after = before.clone();
        after.add_list("loose", "||com^\n||example.com^\n||net^\n");
        let verdict = assessed(&before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        assert_eq!(verdict.reasons.len(), 1);
        assert_eq!(verdict.reasons[0].subject, "loose: ||com^ and 1 more");
    }

    const REGEX: &str = r"/^tele[0-9]+\.example\.org$/";

    /// `base` with `added` rules at the end of the body of `blk`.
    fn gains(added: &[&str]) -> (State, State) {
        let before = base();
        let mut after = before.clone();
        let body = format!("{BLK}{}\n", added.join("\n"));
        after.bodies.insert(id("blk"), Arc::from(body));
        (before, after)
    }

    /// The reasons of `verdict` for `rule`, with the operation each names.
    fn for_rule<'v>(verdict: &'v Verdict, rule: &str) -> Vec<(Option<usize>, &'v str)> {
        let why = psl::check_rule(rule).blocker().unwrap();
        verdict
            .reasons
            .iter()
            .filter(|reason| reason.rule == why)
            .map(|reason| (reason.op_index, reason.subject.as_str()))
            .collect()
    }

    #[test]
    fn a_rule_an_operation_adds_and_rates_is_named_once() {
        let (before, after) = gains(&[REGEX]);
        let add = list(Operation::AddRawRule {
            id: "blk".into(),
            rule: REGEX.into(),
        });
        let verdict = judged(&[add], &before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        let named = for_rule(&verdict, REGEX);
        assert_eq!(named.len(), 1, "{:#?}", verdict.reasons);
        assert_eq!(named[0].0, Some(0), "{:#?}", verdict.reasons);
    }

    #[test]
    fn a_public_suffix_domain_rule_is_named_once() {
        let (before, after) = gains(&["||co.za^"]);
        let add = list(Operation::AddDomainRule {
            id: "blk".into(),
            domain: "co.za".into(),
            action: crate::operator_rules::RuleAction::Deny,
        });
        let verdict = judged(&[add], &before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        let named = for_rule(&verdict, "||co.za^");
        assert_eq!(named.len(), 1, "{:#?}", verdict.reasons);
        assert_eq!(named[0].0, Some(0), "{:#?}", verdict.reasons);
    }

    /// A restore, or a body that gains a rule no operation adds, keeps the
    /// reason of the whole plan.
    #[test]
    fn a_rule_no_operation_rates_keeps_its_whole_plan_reason() {
        let (before, after) = gains(&[REGEX]);
        let verdict = judged(&[], &before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        let subject = format!("blk: {REGEX}");
        assert_eq!(for_rule(&verdict, REGEX), [(None, subject.as_str())]);
    }

    #[test]
    fn an_unrated_rule_beside_a_rated_one_is_still_named() {
        let other = r"/^ads[0-9]+\.example$/";
        let (before, after) = gains(&[REGEX, other]);
        let add = list(Operation::AddRawRule {
            id: "blk".into(),
            rule: REGEX.into(),
        });
        let verdict = judged(&[add], &before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        let subject = format!("blk: {other}");
        let op_line = format!("custom list blk: add rule {REGEX}");
        let mut named = for_rule(&verdict, REGEX);
        named.sort();
        assert_eq!(
            named,
            [(None, subject.as_str()), (Some(0), op_line.as_str())],
            "{:#?}",
            verdict.reasons
        );
    }

    #[test]
    fn a_restore_that_unfilters_a_device_or_remaps_clients_is_tier_two() {
        let before = base();
        let mut unfiltered = before.clone();
        unfiltered.device("tv").unfiltered = true;
        assert_eq!(assessed(&before, &unfiltered).tier, Tier::Two);

        let mut subnet = before.clone();
        subnet.config.subnets.push(
            toml::from_str(
                "id = \"lan\"\ndisplay_name = \"LAN\"\ncidrs = [\"198.51.100.0/24\"]\nprofile = \"spare\"\n",
            )
            .unwrap(),
        );
        assert_eq!(assessed(&before, &subnet).tier, Tier::Two);

        let mut schedule = before.clone();
        schedule.config.schedules.push(
            toml::from_str(
                "id = \"night\"\ndisplay_name = \"Night\"\ntarget_type = \"device\"\ntarget_id = \"tv\"\nprofile = \"spare\"\ndays = [\"mon\"]\nhours = \"22:00-23:00\"\n",
            )
            .unwrap(),
        );
        assert_eq!(assessed(&before, &schedule).tier, Tier::Two);
    }

    #[test]
    fn only_a_catalog_list_source_is_tier_one() {
        let before = base();
        for (url, want) in [
            ("https://lists.purge.cc/privacy.txt", Tier::One),
            ("https://example.com/privacy.txt", Tier::Two),
            ("http://lists.purge.cc/privacy.txt", Tier::Two),
            ("https://lists.purge.cc:8443/privacy.txt", Tier::Two),
            ("https://lists.purge.cc.example.org/privacy.txt", Tier::Two),
        ] {
            let mut after = before.clone();
            let mut list = after.config.blocklists[0].clone();
            list.id = id("privacy");
            list.url = url.into();
            after.config.blocklists.push(list);
            assert_eq!(assessed(&before, &after).tier, want, "{url}");
        }
    }

    #[test]
    fn an_existing_list_whose_url_changes_is_tier_two() {
        let before = base();
        let mut after = before.clone();
        after.config.blocklists[0].url = "https://lists.purge.cc/other.txt".into();
        assert_eq!(assessed(&before, &after).tier, Tier::Two);
    }

    #[test]
    fn the_default_profile_dropping_a_deny_on_a_disabled_list_is_refused() {
        let mut before = base();
        before.config.blocklists[0].enabled = false;
        before.config.blocklists[0].base = BlocklistBase::Ignore;
        let mut after = before.clone();
        after.profile("default").lists.clear();
        assert_eq!(assessed(&before, &after).tier, Tier::Three);
    }

    #[test]
    fn moving_a_device_to_a_profile_that_opens_a_disabled_list_is_tier_two() {
        let mut before = base();
        before.config.blocklists[0].enabled = false;
        let mut created = before.clone();
        created
            .profile("open")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        assert_eq!(assessed(&before, &created).tier, Tier::One);
        let mut moved = created.clone();
        moved.device("phone").profile = Some(id("open"));
        assert_eq!(assessed(&created, &moved).tier, Tier::Two);
    }

    fn schedule(name: &str, target_type: &str, target: &str, profile: &str) -> Schedule {
        toml::from_str(&format!(
            "id = \"{name}\"\ndisplay_name = \"{name}\"\ntarget_type = \"{target_type}\"\ntarget_id = \"{target}\"\nprofile = \"{profile}\"\ndays = [\"mon\"]\nhours = \"22:00-23:00\"\n"
        ))
        .unwrap()
    }

    fn group(name: &str, profile: &str, devices: &[&str]) -> Group {
        Group {
            id: id(name),
            display_name: name.into(),
            profile: id(profile),
            priority: 0,
            devices: devices.iter().map(|d| id(d)).collect(),
        }
    }

    /// A subnet over 192.0.2.64/26, which holds none of the base devices.
    fn lan(profile: &str) -> Subnet {
        toml::from_str(&format!(
            "id = \"lan\"\ndisplay_name = \"LAN\"\ncidrs = [\"192.0.2.64/26\"]\nprofile = \"{profile}\"\n"
        ))
        .unwrap()
    }

    #[test]
    fn a_device_leaving_its_address_moves_the_client_left_there() {
        // The tablet keeps its profile; the client at its old address
        // falls to the default profile.
        let before = base();
        let mut after = before.clone();
        after.device("tablet").ip = Some("192.0.2.251".parse().unwrap());
        assert_eq!(assessed(&before, &after).tier, Tier::Two);

        // An unfiltered row on the same profile takes the address over.
        let mut before = base();
        before.add_device("laptop", "192.0.2.50", "kids");
        before.device("laptop").unfiltered = true;
        let mut after = before.clone();
        after.device("tablet").ip = Some("192.0.2.251".parse().unwrap());
        after.device("laptop").ip = Some("192.0.2.10".parse().unwrap());
        let verdict = assessed(&before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        assert!(verdict
            .reasons
            .iter()
            .any(|r| r.rule == "a device becomes unfiltered"));
    }

    #[test]
    fn a_device_row_removed_by_a_restore_is_tier_two() {
        let before = base();
        let mut after = before.clone();
        after.config.devices.retain(|d| d.id.as_str() != "tv");
        assert_eq!(assessed(&before, &after).tier, Tier::Two);
    }

    #[test]
    fn a_mac_pin_a_device_loses_is_tier_two_with_or_without_mac_enforcement() {
        for enforced in [false, true] {
            let mut before = base();
            before.config.server.enforce_device_mac = enforced;
            let tablet = before.device("tablet");
            tablet.mac = Some("02:00:00:00:00:0a".into());
            tablet.mac_aliases.push("02:00:00:00:00:0b".into());
            type Edit = fn(&mut DeviceV5);
            let edits: [(&str, Edit); 3] = [
                ("unpinned", |d| d.mac = None),
                ("repinned", |d| d.mac = Some("02:00:00:00:00:02".into())),
                ("alias dropped", |d| d.mac_aliases.clear()),
            ];
            for (name, edit) in edits {
                let mut after = before.clone();
                edit(after.device("tablet"));
                assert_eq!(
                    assessed(&before, &after).tier,
                    Tier::Two,
                    "{name} {enforced}"
                );
            }

            // The resolver folds the case of a MAC, and the pin and the
            // aliases into one set.
            let mut after = before.clone();
            after.device("tablet").mac = Some("02:00:00:00:00:0A".into());
            assert_eq!(assessed(&before, &after).tier, Tier::One, "{enforced}");
            let mut after = before.clone();
            let tablet = after.device("tablet");
            tablet.mac = None;
            tablet.mac_aliases.push("02:00:00:00:00:0a".into());
            assert_eq!(
                assessed(&before, &after).tier,
                Tier::One,
                "moved {enforced}"
            );

            // A row with no address that drops its pin leaves the client
            // its MAC finds to the default profile.
            let mut before = before.clone();
            before.device("tablet").ip = None;
            let mut after = before.clone();
            after.device("tablet").mac = None;
            assert_eq!(assessed(&before, &after).tier, Tier::Two, "{enforced}");
        }
    }

    #[test]
    fn a_mac_pin_a_device_gains_is_tier_two_unless_its_profile_is_as_strict_as_every_fallback() {
        let alias = "02:00:00:00:00:77".to_owned();
        for enforced in [false, true] {
            let mut base = base();
            base.config.server.enforce_device_mac = enforced;
            base.profile("open")
                .lists
                .insert(id("ads"), ListPolicy::Ignore);

            // An unfiltered row, or a row on a weak profile, takes over the
            // tablet's MAC.
            let mut before = base.clone();
            before.add_device("laptop", "192.0.2.13", "default");
            before.device("laptop").unfiltered = true;
            let mut after = before.clone();
            after.device("laptop").mac_aliases.push(alias.clone());
            assert_eq!(
                assessed(&before, &after).tier,
                Tier::Two,
                "unfiltered {enforced}"
            );
            let mut before = base.clone();
            before.add_device("laptop", "192.0.2.13", "open");
            let mut after = before.clone();
            after.device("laptop").mac_aliases.push(alias.clone());
            assert_eq!(assessed(&before, &after).tier, Tier::Two, "weak {enforced}");

            // A new row with no address on the default profile takes the
            // tablet out of the subnet that holds it on `kids`.
            let mut before = base.clone();
            before.config.subnets.push(lan("kids"));
            let mut after = before.clone();
            after.add_device("tab", "192.0.2.14", "default");
            let tab = after.device("tab");
            tab.ip = None;
            tab.mac = Some(alias.clone());
            assert_eq!(
                assessed(&before, &after).tier,
                Tier::Two,
                "subnet {enforced}"
            );

            // A row on a weak profile that the resolver kept on the default
            // profile, for want of a pin, gets one.
            let mut before = base.clone();
            before.add_device("desk", "192.0.2.20", "open");
            let mut after = before.clone();
            after.device("desk").mac = Some(alias.clone());
            assert_eq!(
                assessed(&before, &after).tier,
                Tier::Two,
                "pinned {enforced}"
            );

            // An unset default profile refuses the clients a MAC can take
            // over.
            let mut before = base.clone();
            before.config.server.default_profile = None;
            before.add_device("desk", "192.0.2.20", "default");
            let mut after = before.clone();
            after.device("desk").mac = Some(alias.clone());
            assert_eq!(
                assessed(&before, &after).tier,
                Tier::Two,
                "unset {enforced}"
            );

            // A default pointer that names no profile fails closed.
            let mut before = base.clone();
            before.config.server.default_profile = Some(id("gone"));
            let mut after = before.clone();
            after.device("tablet").mac_aliases.push(alias.clone());
            assert_eq!(assessed(&before, &after).tier, Tier::Two, "gone {enforced}");

            // As strict as the default profile, but with an allow rule the
            // MAC carries to every address it answers at.
            let mut before = base.clone();
            before.add_list("ok", "@@||ok.example^\n");
            before.profile("plus").custom_lists.push(id("ok"));
            before.add_device("desk", "192.0.2.20", "plus");
            let mut after = before.clone();
            after.device("desk").mac = Some(alias.clone());
            assert_eq!(
                assessed(&before, &after).tier,
                Tier::Two,
                "allow {enforced}"
            );

            // A schedule can take the row over.
            let mut before = base.clone();
            before
                .config
                .schedules
                .push(schedule("night", "device", "tablet", "kids"));
            let mut after = before.clone();
            after.device("tablet").mac_aliases.push(alias.clone());
            assert_eq!(
                assessed(&before, &after).tier,
                Tier::Two,
                "schedule {enforced}"
            );

            // A filtered row on a profile that denies all the default
            // profile and every subnet's profile deny.
            let mut before = base.clone();
            before.config.subnets.push(lan("kids"));
            let mut after = before.clone();
            after.device("tablet").mac_aliases.push(alias.clone());
            assert_eq!(
                assessed(&before, &after).tier,
                Tier::One,
                "strict {enforced}"
            );
        }
    }

    #[test]
    fn a_mac_pin_on_a_profile_that_opens_a_disabled_list_is_tier_two() {
        for enforced in [false, true] {
            let mut before = base();
            before.config.server.enforce_device_mac = enforced;
            before.config.blocklists[0].enabled = false;
            before
                .profile("open")
                .lists
                .insert(id("ads"), ListPolicy::Ignore);
            before.add_device("desk", "192.0.2.20", "open");
            let mut after = before.clone();
            after.device("desk").mac = Some("02:00:00:00:00:77".into());
            assert_eq!(assessed(&before, &after).tier, Tier::Two, "{enforced}");
            // A default profile that ignores the list too opens nothing.
            let mut before = before.clone();
            before
                .profile("default")
                .lists
                .insert(id("ads"), ListPolicy::Ignore);
            let mut after = before.clone();
            after.device("desk").mac = Some("02:00:00:00:00:77".into());
            assert_eq!(
                assessed(&before, &after).tier,
                Tier::One,
                "ignored {enforced}"
            );
        }
    }

    #[test]
    fn with_mac_enforcement_off_an_address_a_device_gains_is_tier_two() {
        // A configured address beats the ARP address of the phone's MAC.
        for (enforced, want) in [(false, Tier::Two), (true, Tier::One)] {
            let mut before = base();
            before.config.server.enforce_device_mac = enforced;
            let phone = before.device("phone");
            phone.profile = Some(id("kids"));
            phone.mac = Some("02:00:00:00:00:aa".into());
            let mut after = before.clone();
            after.add_device("guest", "192.0.2.50", "default");
            assert_eq!(assessed(&before, &after).tier, want, "{enforced}");
        }
    }

    #[test]
    fn with_mac_enforcement_off_an_address_a_device_drops_is_tier_two() {
        // The address goes back to ARP, where the unfiltered phone's MAC
        // can answer.
        for (enforced, want) in [(false, Tier::Two), (true, Tier::One)] {
            let mut before = base();
            before.config.server.enforce_device_mac = enforced;
            let phone = before.device("phone");
            phone.unfiltered = true;
            phone.mac = Some("02:00:00:00:00:aa".into());
            before.add_device("guest", "192.0.2.50", "default");
            let mut after = before.clone();
            after.device("guest").ip = None;
            assert_eq!(assessed(&before, &after).tier, want, "{enforced}");
        }
    }

    #[test]
    fn a_mac_row_entering_or_leaving_the_fallback_level_needs_every_fallback_to_agree() {
        let mac = Some("02:00:00:00:00:bb".to_owned());
        // A row with a MAC and no profile of its own: ARP seats each client
        // it finds at that client's own subnet or the default.
        let add_tab = |state: &mut State| {
            state.add_device("tab", "192.0.2.14", "default");
            let tab = state.device("tab");
            tab.ip = None;
            tab.profile = None;
            tab.mac = mac.clone();
        };
        for enforced in [false, true] {
            let mut base = base();
            base.config.server.enforce_device_mac = enforced;
            let mut cases = Vec::new();

            // The client the MAC finds in `lan` leaves `kids` for the
            // default profile, directly or through a group.
            let mut before = base.clone();
            before.config.subnets.push(lan("kids"));
            add_tab(&mut before);
            let mut after = before.clone();
            after.device("tab").profile = Some(id("default"));
            cases.push(("direct", before.clone(), after, Tier::Two));
            let mut grouped = before.clone();
            grouped.config.groups.push(group("family", "default", &[]));
            let mut after = grouped.clone();
            after.config.groups[0].devices.push(id("tab"));
            cases.push(("group", grouped, after, Tier::Two));

            // With no subnet the default profile is the only fallback.
            let mut alone = before.clone();
            alone.config.subnets.clear();
            let mut after = alone.clone();
            after.device("tab").profile = Some(id("default"));
            cases.push(("alone", alone, after, Tier::One));

            // A configured address outside the subnet seats that address
            // only.
            let mut outside = before.clone();
            outside.device("tab").ip = Some("192.0.2.200".parse().unwrap());
            let mut after = outside.clone();
            after.device("tab").profile = Some(id("default"));
            cases.push(("outside", outside, after, Tier::Two));

            // The tablet drops `kids` for the fallback level: the default
            // profile is as strict, the subnet's profile is not.
            let mut before = base.clone();
            let strict = before.profile("default");
            strict.block_all = true;
            strict.custom_lists.push(id("blk"));
            before.profile("open");
            before.config.subnets.push(lan("open"));
            let tablet = before.device("tablet");
            tablet.ip = None;
            tablet.mac = mac.clone();
            let mut after = before.clone();
            after.device("tablet").profile = None;
            cases.push(("reverse", before, after, Tier::Two));

            // Every fallback keeps the same coverage, but the subnet's
            // profile denies a disabled list the new profile ignores.
            let mut before = base.clone();
            before.config.blocklists[0].enabled = false;
            for name in ["default", "open"] {
                before
                    .profile(name)
                    .lists
                    .insert(id("ads"), ListPolicy::Ignore);
            }
            before.profile("shut");
            before.config.subnets.push(lan("shut"));
            add_tab(&mut before);
            let mut after = before.clone();
            after.device("tab").profile = Some(id("open"));
            cases.push(("opened", before, after, Tier::Two));

            let wrong: Vec<_> = cases
                .iter()
                .map(|(name, before, after, want)| (name, assessed(before, after).tier, want))
                .filter(|(_, tier, want)| tier != *want)
                .collect();
            assert!(wrong.is_empty(), "{enforced}: {wrong:?}");
        }
    }

    #[test]
    fn leaving_or_joining_a_group_a_schedule_targets_is_tier_two() {
        let mut before = base();
        before
            .config
            .groups
            .push(group("family", "default", &["phone", "tv"]));
        before
            .config
            .schedules
            .push(schedule("night", "group", "family", "spare"));
        let mut left = before.clone();
        left.config.groups[0]
            .devices
            .retain(|d| d.as_str() != "phone");
        assert_eq!(assessed(&before, &left).tier, Tier::Two);

        // The schedule maps the group onto a weaker profile part of the
        // day.
        let mut before = base();
        before
            .profile("open")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        before.config.groups.push(group("late", "default", &[]));
        before
            .config
            .schedules
            .push(schedule("late", "group", "late", "open"));
        let mut joined = before.clone();
        joined.device("tv").groups.push(id("late"));
        assert_eq!(assessed(&before, &joined).tier, Tier::Two);
    }

    /// An unsubscription that clears an older `[lists].sources` entry is
    /// tier 2 for the unsubscribe, and the whole-plan pass, which does not
    /// model `[lists]`, names that section too: the operator sees both.
    #[test]
    fn an_unsubscription_of_an_older_sources_entry_shows_both_reasons() {
        let url = "https://lists.example.invalid/old.txt";
        let mut before = base();
        before.config.lists.sources.push(url.to_owned());
        let mut after = before.clone();
        after.config.lists.sources.clear();
        let ops = [PolicyOp::ListSubscription(
            crate::policy_write::ListSubscriptionOp::Unsubscribe { source: url.into() },
        )];
        let verdict = judged(&ops, &before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        let reasons: Vec<_> = verdict
            .distinct_reasons()
            .into_iter()
            .map(|reason| (reason.rule, reason.subject.as_str()))
            .collect();
        assert_eq!(
            reasons,
            [
                (
                    "an unsubscribe from a list",
                    "list https://lists.example.invalid/old.txt: unsubscribe"
                ),
                (
                    "a change the agent tiers do not model needs the operator",
                    "lists"
                ),
            ]
        );
    }

    #[test]
    fn every_device_that_loses_deny_coverage_is_tier_two() {
        // A profile created with no device, then one device moved onto it
        // in a second plan.
        let before = base();
        let mut created = before.clone();
        created
            .profile("open")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        assert_eq!(assessed(&before, &created).tier, Tier::One);
        let mut moved = created.clone();
        moved.device("phone").profile = Some(id("open"));
        assert_eq!(assessed(&created, &moved).tier, Tier::Two);

        // A fresh profile of its own for one device: only the loss rule
        // raises.
        let before = base();
        let mut after = before.clone();
        after.profile("open1").display_name = "Open 1".into();
        after.device("tablet").profile = Some(id("open1"));
        let verdict = assessed(&before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        let rules: BTreeSet<&str> = verdict.reasons.iter().map(|r| r.rule).collect();
        assert_eq!(rules, BTreeSet::from(["a device loses deny coverage"]));
    }

    #[test]
    fn more_than_one_device_ending_the_plan_weaker_is_tier_two() {
        let before = base();
        let mut after = before.clone();
        after.add_list("fix1", "@@||game.example^\n");
        after.add_list("fix2", "@@||video.example^\n");
        after.profile("r1").custom_lists.push(id("fix1"));
        after.profile("r2").custom_lists.push(id("fix2"));
        after.device("phone").profile = Some(id("r1"));
        after.device("tv").profile = Some(id("r2"));
        assert_eq!(assessed(&before, &after).tier, Tier::Two);
    }

    #[test]
    fn an_allow_reaches_every_device_on_a_profile_that_holds_it() {
        let mut before = base();
        before.add_list("fix", "@@||minecraft.net^\n");
        before.profile("r1").custom_lists.push(id("fix"));
        before.device("phone").profile = Some(id("r1"));
        let mut after = before.clone();
        after.profile("r2").custom_lists.push(id("fix"));
        after.device("tv").profile = Some(id("r2"));
        assert_eq!(assessed(&before, &after).tier, Tier::Two);

        // Or by joining the profile that holds it.
        let mut joined = before.clone();
        joined.device("tv").profile = Some(id("r1"));
        assert_eq!(assessed(&before, &joined).tier, Tier::Two);
    }

    #[test]
    fn a_blocklist_allow_on_a_used_profile_is_tier_two_whatever_the_reach() {
        let mut before = base();
        before
            .profile("teen")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        before.device("phone").profile = Some(id("teen"));
        let mut after = before.clone();
        after
            .profile("teen")
            .lists
            .insert(id("ads"), ListPolicy::Allow);
        assert_eq!(assessed(&before, &after).tier, Tier::Two);
    }

    #[test]
    fn an_override_on_a_disabled_list_of_a_used_profile_is_tier_two() {
        let mut before = base();
        before.config.blocklists[0].enabled = false;
        let mut after = before.clone();
        after
            .profile("kids")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        assert_eq!(assessed(&before, &after).tier, Tier::Two);
    }

    #[test]
    fn every_allow_rule_a_device_gains_goes_through_the_rule_test() {
        // The rules were already in the list before the plan.
        for rule in ["@@/.*/", "@@||co.za^"] {
            let mut before = base();
            before.add_list("wide", &format!("{rule}\n"));
            let mut after = before.clone();
            after.profile("solo").custom_lists.push(id("wide"));
            after.device("phone").profile = Some(id("solo"));
            assert_eq!(assessed(&before, &after).tier, Tier::Two, "{rule}");
        }
    }

    #[test]
    fn renaming_replacing_or_recreating_the_default_profile_is_refused() {
        let before = base();
        type Edit = fn(&mut ProfileV5);
        let edits: [(&str, Edit); 3] = [
            ("rename", |p| p.display_name = "Everyone".into()),
            ("local record", |p| p.local_records.push(local_record())),
            ("rewrite", |p| p.rewrite_rules.push(rewrite())),
        ];
        for (name, edit) in edits {
            let mut after = before.clone();
            edit(after.profile("default"));
            assert_eq!(assessed(&before, &after).tier, Tier::Three, "{name}");
        }

        // A delete and a create of the default id that keep every setting.
        let ops = [
            PolicyOp::Profile(ProfileOp::Delete {
                id: "default".into(),
            }),
            PolicyOp::Profile(ProfileOp::Create {
                id: "default".into(),
                display_name: String::new(),
            }),
        ];
        assert_eq!(judged(&ops, &before, &before).tier, Tier::Three);
    }

    fn local_record() -> crate::config::settings::LocalDnsRecord {
        toml::from_str("domain = \"nas.example\"\ntype = \"A\"\nvalue = \"192.0.2.5\"\n").unwrap()
    }

    fn rewrite() -> crate::config::settings::RewriteRule {
        toml::from_str("from = \"a.example\"\nto = \"b.example\"\n").unwrap()
    }

    #[test]
    fn a_restore_that_changes_a_setting_the_pass_does_not_model_is_tier_two() {
        type Edit = fn(&mut State);
        let edits: [(&str, Edit); 8] = [
            ("upstream", |s| {
                s.config.upstream.servers.push("192.0.2.2:53".into());
            }),
            ("local records", |s| {
                s.profile("kids").local_records.push(local_record());
            }),
            ("rewrites", |s| {
                s.profile("kids").rewrite_rules.push(rewrite())
            }),
            ("block response", |s| {
                s.profile("kids").block_response = Some(BlockResponseV1::Nxdomain);
            }),
            ("ecs", |s| {
                s.profile("kids").ecs = Some(ProfileEcsConfig::default());
            }),
            ("MAC enforcement", |s| {
                s.config.server.enforce_device_mac = false;
            }),
            ("list trust", |s| {
                s.config.blocklists[0].accept_unsigned_allow = true;
            }),
            ("profile delete", |s| {
                s.config.profiles.remove("spare");
            }),
        ];
        for (name, edit) in edits {
            let before = base();
            let mut after = before.clone();
            edit(&mut after);
            assert_eq!(assessed(&before, &after).tier, Tier::Two, "{name}");
        }

        // A delete of a list no profile mounts.
        let mut before = base();
        before.add_list("games", "");
        assert_eq!(assessed(&before, &base()).tier, Tier::Two);
    }

    #[test]
    fn agent_access_the_cluster_token_the_owner_and_device_notes_are_refused() {
        let before = base();
        type Edit = fn(&mut State);
        let refused: [(&str, Edit); 5] = [
            ("owner label", |s| {
                let label = "id = \"alice\"\nkind = \"owner\"\ndisplay_name = \"Alice\"\n";
                s.config.labels.push(toml::from_str(label).unwrap());
            }),
            ("device owner", |s| {
                s.device("tv").owner = Some("alice".into())
            }),
            ("device notes", |s| s.device("tv").notes = Some("ok".into())),
            ("api", |s| s.config.api.metrics_enabled = true),
            ("cluster token", |s| {
                s.config.cluster.token_hash = Some("hash".into());
            }),
        ];
        for (name, edit) in refused {
            let mut after = before.clone();
            edit(&mut after);
            assert_eq!(assessed(&before, &after).tier, Tier::Three, "{name}");
        }

        // The rest of the cluster settings apply only at a restart.
        let mut after = before.clone();
        after.config.cluster.priority += 1;
        let verdict = assessed(&before, &after);
        assert_eq!(verdict.tier, Tier::Three);
        assert!(
            verdict
                .reasons
                .iter()
                .any(|r| (r.rule, r.subject.as_str()) == (RESTART_ONLY, "cluster")),
            "{:#?}",
            verdict.reasons
        );
    }

    /// The rules and subjects of the reasons, in the order found.
    fn reasons(verdict: &Verdict) -> Vec<(&'static str, &str)> {
        verdict
            .reasons
            .iter()
            .map(|reason| (reason.rule, reason.subject.as_str()))
            .collect()
    }

    #[test]
    fn a_change_the_daemon_applies_only_at_a_restart_is_refused() {
        type Edit = fn(&mut State);
        let refused: [(&str, Edit, &str); 6] = [
            (
                "retention",
                |s| s.config.tracking.retention_days += 1,
                "tracking.retention_days",
            ),
            (
                "log mode",
                |s| s.config.tracking.log_mode = crate::config::settings::LogMode::BlockedOnly,
                "tracking.log_mode",
            ),
            (
                "rrl on or off",
                |s| s.config.security.rrl.enabled = !s.config.security.rrl.enabled,
                "security.rrl.enabled",
            ),
            (
                "rate limit on or off",
                |s| s.config.security.rate_limit.enabled = !s.config.security.rate_limit.enabled,
                "security.rate_limit.enabled",
            ),
            ("cache", |s| s.config.cache.max_entries += 1, "cache"),
            (
                "server startup",
                |s| s.config.server.tcp_timeout_secs += 1,
                "server startup fields",
            ),
        ];
        for (name, edit, subject) in refused {
            let before = base();
            let mut after = before.clone();
            edit(&mut after);
            let verdict = assessed(&before, &after);
            assert_eq!(verdict.tier, Tier::Three, "{name}");
            assert!(
                reasons(&verdict).contains(&(RESTART_ONLY, subject)),
                "{name}: {:#?}",
                verdict.reasons
            );
        }

        // What a reload applies stays with the operator's approval.
        let reloads: [(&str, Edit); 3] = [
            ("query log", |s| {
                s.config.tracking.query_log_enabled = !s.config.tracking.query_log_enabled;
            }),
            ("rrl window", |s| s.config.security.rrl.window_secs += 1),
            ("tunneling exemption", |s| {
                let exempt = &mut s.config.security.tunneling.exempt_domains;
                exempt.push("corp.example".into());
            }),
        ];
        for (name, edit) in reloads {
            let before = base();
            let mut after = before.clone();
            edit(&mut after);
            let verdict = assessed(&before, &after);
            assert_eq!(verdict.tier, Tier::Two, "{name}: {:#?}", verdict.reasons);
            assert!(
                verdict.reasons.iter().all(|r| r.rule != RESTART_ONLY),
                "{name}"
            );
        }
    }

    /// A restart-only refusal names the key the plan changes, under the
    /// section it sits in, and not the daemon's name for the section. Every
    /// key of the sections the daemon groups has its own subject.
    #[test]
    fn a_restart_only_refusal_names_the_key_that_changed() {
        type Edit = fn(&mut State);
        let keys: [(&str, Edit); 14] = [
            ("tracking.enabled", |s| {
                s.config.tracking.enabled = !s.config.tracking.enabled;
            }),
            ("tracking.snapshot_interval_secs", |s| {
                s.config.tracking.snapshot_interval_secs += 1;
            }),
            ("tracking.top_n_limit", |s| {
                s.config.tracking.top_n_limit += 1
            }),
            ("tracking.top_n_interval_secs", |s| {
                s.config.tracking.top_n_interval_secs += 1;
            }),
            ("tracking.max_devices", |s| {
                s.config.tracking.max_devices += 1
            }),
            ("tracking.query_log_path", |s| {
                s.config.tracking.query_log_path = "other.log".into();
            }),
            ("tracking.query_log_max_size_mb", |s| {
                s.config.tracking.query_log_max_size_mb += 1;
            }),
            ("tracking.query_log_max_files", |s| {
                s.config.tracking.query_log_max_files += 1;
            }),
            ("tracking.retention_days", |s| {
                s.config.tracking.retention_days += 1;
            }),
            ("tracking.log_mode", |s| {
                s.config.tracking.log_mode = crate::config::settings::LogMode::BlockedOnly;
            }),
            ("security.enabled", |s| {
                s.config.security.enabled = !s.config.security.enabled;
            }),
            ("security.rrl.enabled", |s| {
                s.config.security.rrl.enabled = !s.config.security.rrl.enabled;
            }),
            ("security.rate_limit.enabled", |s| {
                s.config.security.rate_limit.enabled = !s.config.security.rate_limit.enabled;
            }),
            ("security.tunneling.enabled", |s| {
                s.config.security.tunneling.enabled = !s.config.security.tunneling.enabled;
            }),
        ];
        let restart_only = |verdict: &Verdict| -> Vec<String> {
            let found = reasons(verdict).into_iter();
            let found = found.filter(|(rule, _)| *rule == RESTART_ONLY);
            found.map(|(_, subject)| subject.to_owned()).collect()
        };
        for (subject, edit) in keys {
            let before = base();
            let mut after = before.clone();
            edit(&mut after);
            let verdict = assessed(&before, &after);
            assert_eq!(restart_only(&verdict), [subject]);
        }

        // Two keys of one section are two subjects, and the key a reload
        // applies is not one of them.
        let before = base();
        let mut after = before.clone();
        after.config.tracking.retention_days += 1;
        after.config.tracking.log_mode = crate::config::settings::LogMode::BlockedOnly;
        after.config.tracking.query_log_enabled = !before.config.tracking.query_log_enabled;
        let verdict = assessed(&before, &after);
        let found = ["tracking.log_mode", "tracking.retention_days"];
        assert_eq!(restart_only(&verdict), found);
    }

    /// The daemon cannot start on a tree its reload check cannot read, and
    /// the pass refuses one too.
    #[test]
    fn a_tree_the_reload_check_cannot_read_is_refused() {
        let before = base();
        let mut after = before.clone();
        // Past what a TOML integer holds.
        after.config.tracking.snapshot_interval_secs = u64::MAX;
        let verdict = assessed(&before, &after);
        assert_eq!(verdict.tier, Tier::Three);
        assert!(
            reasons(&verdict).contains(&(RESTART_ONLY, "restart-only settings")),
            "{:#?}",
            verdict.reasons
        );

        // A tree before the plan that does not read is named as such.
        let verdict = assessed(&after, &after);
        assert_eq!(verdict.tier, Tier::Three);
        let subject = "the configuration before the plan";
        assert_eq!(reasons(&verdict), [(RESTART_ONLY, subject)]);
    }

    fn global(domain: &str, value: &str) -> crate::config::settings::LocalDnsRecord {
        let row = format!("domain = \"{domain}\"\ntype = \"A\"\nvalue = \"{value}\"\n");
        toml::from_str(&row).unwrap()
    }

    /// A global record answers every client before filtering: an add, a
    /// change and a remove are each refused, by a plan or a restore.
    #[test]
    fn any_change_of_a_global_local_record_is_refused() {
        let mut before = base();
        let records = &mut before.config.local_dns.records;
        records.push(global("sink.example", "192.0.2.53"));
        records.push(global("mirror.example", "192.0.2.54"));
        type Edit = fn(&mut Vec<crate::config::settings::LocalDnsRecord>);
        let edits: [(&str, Edit, &str); 5] = [
            (
                "add",
                |rows| rows.push(global("nas.example", "192.0.2.5")),
                "local DNS nas.example",
            ),
            (
                "change",
                |rows| rows[0].value = "192.0.2.55".into(),
                "local DNS sink.example",
            ),
            ("remove", Vec::clear, "local DNS sink.example"),
            (
                "repeat",
                |rows| rows.push(rows[0].clone()),
                "local DNS sink.example",
            ),
            ("reorder", |rows| rows.reverse(), "local DNS records"),
        ];
        for (name, edit, subject) in edits {
            let mut after = before.clone();
            edit(&mut after.config.local_dns.records);
            let verdict = assessed(&before, &after);
            assert_eq!(verdict.tier, Tier::Three, "{name}");
            assert!(
                reasons(&verdict).contains(&(GLOBAL_RECORD, subject)),
                "{name}: {:#?}",
                verdict.reasons
            );
        }

        // The plan's own operation does not hide the section either.
        let mut after = base();
        after
            .config
            .local_dns
            .records
            .push(global("nas.example", "192.0.2.5"));
        let ops = [PolicyOp::LocalDns(LocalDnsOp::Add {
            domain: "nas.example".into(),
            record_type: "A".into(),
            value: "192.0.2.5".into(),
            profile: None,
            match_subdomains: false,
            ttl_secs: None,
        })];
        let verdict = judged(&ops, &base(), &after);
        assert_eq!(verdict.tier, Tier::Three);
        let found = reasons(&verdict);
        assert!(found.contains(&(GLOBAL_RECORD, "local DNS nas.example")));
        assert!(found.contains(&(UNMODELLED, "local_dns")), "{found:?}");
    }

    /// A device network name answers every client, like a global record:
    /// a restore that sets or clears one is refused.
    #[test]
    fn a_restore_that_changes_a_device_network_name_is_refused() {
        let mut named = base();
        named.device("tv").network_name = Some("tv.example".into());
        let mut wild = named.clone();
        wild.device("tv").network_name_wildcard = true;
        let cases = [
            ("set", base(), named.clone(), "device tv: network_name"),
            ("clear", named.clone(), base(), "device tv: network_name"),
            ("wildcard", named, wild, "device tv: network_name_wildcard"),
        ];
        for (name, before, after, subject) in cases {
            let verdict = assessed(&before, &after);
            assert_eq!(verdict.tier, Tier::Three, "{name}");
            assert!(
                reasons(&verdict).contains(&(NETWORK_NAME_RULE, subject)),
                "{name}: {:#?}",
                verdict.reasons
            );
        }
    }

    fn subnet(id: &str, cidrs: &str, profile: &str) -> Subnet {
        let row = format!(
            "id = \"{id}\"\ndisplay_name = \"{id}\"\ncidrs = [{cidrs}]\nprofile = \"{profile}\"\n"
        );
        toml::from_str(&row).unwrap()
    }

    /// A catch-all subnet onto a profile weaker than the default one moves
    /// every unknown client off it; one onto a profile as strict or
    /// stricter waits for the operator.
    #[test]
    fn a_subnet_onto_a_profile_weaker_than_the_default_is_refused() {
        let catchall = "\"0.0.0.0/0\", \"::/0\"";
        let mut base = base();
        // `open` ignores `ads`, which the default profile denies.
        base.profile("open")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        let add = |profile: &str| {
            [PolicyOp::Subnet(crate::policy_write::SubnetOp::Add {
                id: "everyone".into(),
                display_name: None,
                cidrs: vec!["0.0.0.0/0".into(), "::/0".into()],
                profile: profile.into(),
                priority: None,
            })]
        };
        let onto = |state: &State, profile: &str| {
            let mut after = state.clone();
            after
                .config
                .subnets
                .push(subnet("everyone", catchall, profile));
            after
        };

        let verdict = judged(&add("open"), &base, &onto(&base, "open"));
        assert_eq!(verdict.tier, Tier::Three);
        let weaker = (
            SUBNET_WEAKER,
            "subnet everyone on open: list ads no longer denied",
        );
        assert!(
            reasons(&verdict).contains(&weaker),
            "{:#?}",
            verdict.reasons
        );

        for profile in ["kids", "default"] {
            let verdict = judged(&add(profile), &base, &onto(&base, profile));
            assert_eq!(verdict.tier, Tier::Two, "{profile}: {:#?}", verdict.reasons);
        }

        // A profile that allows what the default one does not.
        let mut allowing = base.clone();
        let wide = allowing.profile("wide");
        wide.custom_lists.push(id("blk"));
        wide.lists.insert(id("ads"), ListPolicy::Allow);
        let verdict = assessed(&allowing, &onto(&allowing, "wide"));
        assert_eq!(verdict.tier, Tier::Three);
        let allowed = (
            SUBNET_WEAKER,
            "subnet everyone on wide: list ads now allowed",
        );
        assert!(
            reasons(&verdict).contains(&allowed),
            "{:#?}",
            verdict.reasons
        );

        // A disabled list filters nothing today, but the direction outlives
        // that.
        let mut disabled = base.clone();
        disabled.config.blocklists[0].enabled = false;
        let verdict = assessed(&disabled, &onto(&disabled, "open"));
        assert_eq!(verdict.tier, Tier::Three);
        let opened = (SUBNET_WEAKER, "subnet everyone on open: list ads opened");
        assert!(
            reasons(&verdict).contains(&opened),
            "{:#?}",
            verdict.reasons
        );

        // A subnet that names no profile fails closed.
        let verdict = assessed(&base, &onto(&base, "ghost"));
        assert_eq!(verdict.tier, Tier::Three);
        let ghost = (SUBNET_WEAKER, "subnet everyone on ghost");
        assert!(reasons(&verdict).contains(&ghost), "{:#?}", verdict.reasons);

        // A change of an operator's subnet: wider ranges on its weak
        // profile, or a move of a strict one onto it. A rename or a
        // narrowing of the weak one keeps or gives up its seat.
        let mut placed = base.clone();
        placed.config.subnets.push(subnet(
            "lab",
            "\"198.51.100.0/25\", \"198.51.100.128/25\"",
            "open",
        ));
        placed
            .config
            .subnets
            .push(subnet("lan", "\"203.0.113.0/24\"", "kids"));
        let mut wider = placed.clone();
        wider.config.subnets[0].cidrs.push("0.0.0.0/0".into());
        let mut moved = placed.clone();
        moved.config.subnets[1].profile = id("open");
        let mut renamed = placed.clone();
        renamed.config.subnets[0].display_name = "Lab".into();
        let mut narrowed = placed.clone();
        narrowed.config.subnets[0].cidrs.pop();
        let cases = [
            ("wider", wider, Tier::Three),
            ("moved", moved, Tier::Three),
            ("renamed", renamed, Tier::Two),
            ("narrowed", narrowed, Tier::Two),
        ];
        for (name, after, want) in cases {
            assert_eq!(assessed(&placed, &after).tier, want, "{name}");
        }

        // With no default profile the resolver refuses unknown clients:
        // only a profile that blocks everything is as strict.
        let mut refusing = base.clone();
        refusing.config.server.default_profile = None;
        let verdict = assessed(&refusing, &onto(&refusing, "open"));
        assert_eq!(verdict.tier, Tier::Three);
        assert_eq!(
            assessed(&refusing, &onto(&refusing, "kids")).tier,
            Tier::Two
        );
    }

    /// The operator's subnet on a profile that loses, over the plan, what
    /// the default profile still denies is refused. A stricter default
    /// does not refuse it, and neither does a loss the default shares.
    #[test]
    fn an_operators_subnet_whose_profile_loses_what_the_default_denies_is_refused() {
        let mut before = base();
        before
            .profile("lab")
            .lists
            .insert(id("ads"), ListPolicy::Deny);
        let lab = subnet("lab", "\"198.51.100.0/24\"", "lab");
        before.config.subnets.push(lab);
        let mut after = before.clone();
        after
            .profile("lab")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        let verdict = assessed(&before, &after);
        assert_eq!(verdict.tier, Tier::Three);
        let lost = (
            SUBNET_WEAKER,
            "subnet lab on lab: list ads no longer denied",
        );
        assert!(reasons(&verdict).contains(&lost), "{:#?}", verdict.reasons);

        let none = |verdict: &Verdict| verdict.reasons.iter().all(|r| r.rule != SUBNET_WEAKER);
        let mut stricter = after.clone();
        stricter.profile("default").custom_lists.push(id("blk"));
        let verdict = assessed(&after, &stricter);
        assert!(none(&verdict), "{:#?}", verdict.reasons);

        let mut kids = base();
        kids.config
            .subnets
            .push(subnet("lan", "\"203.0.113.0/24\"", "kids"));
        let mut open = kids.clone();
        open.profile("kids").block_all = false;
        let verdict = assessed(&kids, &open);
        assert!(none(&verdict), "{:#?}", verdict.reasons);
    }

    /// A range a subnet gives up falls to the next subnet that holds it.
    /// One on a profile weaker than the default is refused; a range no
    /// subnet takes lands on the default profile.
    #[test]
    fn a_range_given_up_to_a_subnet_on_a_weaker_profile_is_refused() {
        let mut before = base();
        before
            .profile("open")
            .lists
            .insert(id("ads"), ListPolicy::Ignore);
        let wide = subnet("wide", "\"198.51.100.0/24\"", "open");
        let lan = subnet("lan", "\"198.51.100.0/25\", \"203.0.113.0/24\"", "kids");
        before.config.subnets.extend([wide, lan]);
        let mut removed = before.clone();
        removed.config.subnets.pop();
        let mut narrowed = before.clone();
        narrowed.config.subnets[1].cidrs.remove(0);
        let mut priority = before.clone();
        priority.config.subnets[1].priority += 1;
        let falls = "subnet lan: 198.51.100.0/25 can fall to subnet wide on open";
        for (name, after) in [
            ("removed", removed),
            ("narrowed", narrowed),
            ("priority", priority),
        ] {
            let verdict = assessed(&before, &after);
            assert_eq!(verdict.tier, Tier::Three, "{name}");
            assert!(
                reasons(&verdict).contains(&(SUBNET_WEAKER, falls)),
                "{name}: {:#?}",
                verdict.reasons
            );
        }

        // The range lands on the default profile, or on a strict subnet.
        let mut alone = before.clone();
        alone.config.subnets.remove(0);
        let mut strict = before.clone();
        strict.config.subnets[0].profile = id("spare");
        for (name, before) in [("alone", alone), ("strict", strict)] {
            let mut after = before.clone();
            after.config.subnets.pop();
            let verdict = assessed(&before, &after);
            assert_eq!(verdict.tier, Tier::Two, "{name}: {:#?}", verdict.reasons);
        }
    }

    /// A profile a subnet uses answers many clients, like the default
    /// one: its records, rewrites and block response never change through
    /// an agent, and no subnet moves onto a profile that answers unlike
    /// the default one.
    #[test]
    fn a_profile_a_subnet_uses_keeps_its_answers() {
        let mut before = base();
        let lan = subnet("lan", "\"203.0.113.0/24\"", "kids");
        before.config.subnets.push(lan);
        type Edit = fn(&mut ProfileV5);
        let edits: [(&str, Edit); 3] = [
            ("local_records", |p| p.local_records.push(local_record())),
            ("rewrite_rules", |p| p.rewrite_rules.push(rewrite())),
            ("block_response", |p| {
                p.block_response = Some(BlockResponseV1::Nxdomain);
            }),
        ];
        for (field, edit) in edits {
            let subject = format!("kids: {field}");
            let mut after = before.clone();
            edit(after.profile("kids"));
            // The same when the plan also drops the subnet.
            let mut dropped = after.clone();
            dropped.config.subnets.clear();
            for after in [after, dropped] {
                let verdict = assessed(&before, &after);
                assert_eq!(verdict.tier, Tier::Three, "{field}");
                let found = (SUBNET_ANSWERS, subject.as_str());
                assert!(reasons(&verdict).contains(&found), "{:#?}", verdict.reasons);
            }
            // A profile no subnet uses waits for the operator.
            let mut unused = base();
            edit(unused.profile("kids"));
            assert_eq!(assessed(&base(), &unused).tier, Tier::Two, "{field}");
        }

        let mut rewriting = base();
        rewriting.profile("spare").rewrite_rules.push(rewrite());
        let mut after = rewriting.clone();
        after
            .config
            .subnets
            .push(subnet("lab", "\"198.51.100.0/24\"", "spare"));
        let verdict = assessed(&rewriting, &after);
        assert_eq!(verdict.tier, Tier::Three);
        let unlike = (SUBNET_ANSWERS, "subnet lab on spare: rewrite_rules");
        assert!(
            reasons(&verdict).contains(&unlike),
            "{:#?}",
            verdict.reasons
        );
    }

    fn tracking(patch: TrackingPatch) -> PolicyOp {
        PolicyOp::Tracking(patch)
    }

    fn security(key: &str, value: &str) -> PolicyOp {
        PolicyOp::Security(SecurityOp::Set {
            key: key.into(),
            value: value.into(),
        })
    }

    /// A section the plan's own operation rates shows that operation's
    /// reason only. A restore of the same change has no operation, so the
    /// pass names the section.
    #[test]
    fn a_section_an_operation_rates_shows_its_reason_once() {
        let before = base();
        let mut after = before.clone();
        after.config.tracking.query_log_enabled = !before.config.tracking.query_log_enabled;
        let ops = [tracking(TrackingPatch {
            query_log_enabled: Some(after.config.tracking.query_log_enabled),
            ..TrackingPatch::default()
        })];
        let verdict = judged(&ops, &before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        let line = ops[0].short_line();
        let rule = "a log or tracking setting changes what Warden records";
        assert_eq!(reasons(&verdict), [(rule, line.as_str())]);
        let restore = assessed(&before, &after);
        assert_eq!(reasons(&restore), [(UNMODELLED, "tracking")]);

        // The same for a security setting, an exemption and the records
        // and rewrites of a profile.
        let mut after = before.clone();
        after.config.security.rrl.window_secs += 1;
        after
            .config
            .security
            .tunneling
            .exempt_domains
            .push("corp.example".into());
        let window = after.config.security.rrl.window_secs.to_string();
        let ops = [
            security("rrl.window_secs", &window),
            PolicyOp::Security(SecurityOp::TunnelingExempt {
                domain: "corp.example".into(),
            }),
        ];
        let verdict = judged(&ops, &before, &after);
        assert!(
            verdict.reasons.iter().all(|r| r.rule != UNMODELLED),
            "{:#?}",
            verdict.reasons
        );

        let mut after = before.clone();
        after.profile("kids").local_records.push(local_record());
        after.profile("kids").rewrite_rules.push(rewrite());
        let ops = [
            PolicyOp::LocalDns(LocalDnsOp::Add {
                domain: "NAS.example".into(),
                record_type: "A".into(),
                value: "192.0.2.5".into(),
                profile: Some("kids".into()),
                match_subdomains: false,
                ttl_secs: None,
            }),
            PolicyOp::Rewrite(crate::policy_write::RewriteOp::Add {
                from: "a.example".into(),
                to: "b.example".into(),
                profile: "kids".into(),
                match_subdomains: false,
            }),
        ];
        let verdict = judged(&ops, &before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        assert!(
            verdict.reasons.iter().all(|r| r.op_index.is_some()),
            "{:#?}",
            verdict.reasons
        );
    }

    /// The upstream operation names the mode and the servers. A change
    /// of them shows its reason only; any other `[upstream]` key keeps the
    /// section's.
    #[test]
    fn an_upstream_operation_shows_its_reason_once() {
        let before = base();
        let mut after = before.clone();
        after.config.upstream.servers.push("192.0.2.2:53".into());
        let ops = [PolicyOp::Upstream(UpstreamOp::Set {
            mode: after.config.upstream.mode,
            servers: after.config.upstream.servers.clone(),
        })];
        let verdict = judged(&ops, &before, &after);
        assert_eq!(verdict.tier, Tier::Two);
        assert_eq!(verdict.reasons.len(), 1, "{:#?}", verdict.reasons);
        assert_eq!(verdict.reasons[0].op_index, Some(0));

        after.config.upstream.timeout_ms += 1;
        let verdict = judged(&ops, &before, &after);
        assert!(reasons(&verdict).contains(&(UNMODELLED, "upstream")));
        assert_eq!(assessed(&before, &after).tier, Tier::Two);
    }

    /// A key the operations do not name keeps the section's reason, and
    /// so does an operation on another profile.
    #[test]
    fn an_extra_key_in_the_same_section_keeps_the_not_modelled_reason() {
        let before = base();
        let mut after = before.clone();
        after.config.security.rrl.window_secs += 1;
        after.config.security.rrl.slip_rate += 1;
        let window = after.config.security.rrl.window_secs.to_string();
        let verdict = judged(&[security("rrl.window_secs", &window)], &before, &after);
        assert!(reasons(&verdict).contains(&(UNMODELLED, "security")));

        let mut after = before.clone();
        after.config.tracking.query_log_enabled = !before.config.tracking.query_log_enabled;
        after.config.tracking.top_n_limit += 1;
        let ops = [tracking(TrackingPatch {
            query_log_enabled: Some(after.config.tracking.query_log_enabled),
            ..TrackingPatch::default()
        })];
        let found = judged(&ops, &before, &after);
        assert!(reasons(&found).contains(&(UNMODELLED, "tracking")));

        // A record the operation does not name changes or repeats on the
        // profile, or one changes on another profile.
        let mut seeded = before.clone();
        seeded.profile("kids").local_records.push(local_record());
        let add = |domain: &str| {
            [PolicyOp::LocalDns(LocalDnsOp::Add {
                domain: domain.into(),
                record_type: "A".into(),
                value: "192.0.2.6".into(),
                profile: Some("kids".into()),
                match_subdomains: false,
                ttl_secs: None,
            })]
        };
        let printer: crate::config::settings::LocalDnsRecord =
            toml::from_str("domain = \"printer.example\"\ntype = \"A\"\nvalue = \"192.0.2.6\"\n")
                .unwrap();
        let mut extra = seeded.clone();
        extra.profile("kids").local_records[0].value = "192.0.2.7".into();
        extra.profile("kids").local_records.push(printer.clone());
        let mut repeated = seeded.clone();
        repeated.profile("kids").local_records.insert(0, printer);
        repeated.profile("kids").local_records.push(local_record());
        let mut elsewhere = seeded.clone();
        elsewhere
            .profile("spare")
            .local_records
            .push(local_record());
        let cases = [
            ("extra", &extra, "kids"),
            ("repeated", &repeated, "kids"),
            ("elsewhere", &elsewhere, "spare"),
        ];
        for (name, after, profile) in cases {
            let verdict = judged(&add("printer.example"), &seeded, after);
            let subject = format!("profile {profile}: local_records");
            assert!(
                reasons(&verdict).contains(&(UNMODELLED, subject.as_str())),
                "{name}: {:#?}",
                verdict.reasons
            );
        }
    }

    /// Dropping the reason never lowers the tier, and never drops a rule
    /// that refuses: the operation's own reason stays, and so does a
    /// tier-3 rule on the same section.
    #[test]
    fn a_rated_section_never_lowers_the_tier() {
        let before = base();
        let mut after = before.clone();
        after.config.tracking.retention_days += 1;
        after.config.security.rrl.enabled = !before.config.security.rrl.enabled;
        let ops = [
            tracking(TrackingPatch {
                retention_days: Some(after.config.tracking.retention_days),
                ..TrackingPatch::default()
            }),
            security(
                "rrl.enabled",
                &after.config.security.rrl.enabled.to_string(),
            ),
        ];
        let verdict = judged(&ops, &before, &after);
        assert_eq!(verdict.tier, Tier::Three);
        assert_eq!(verdict.tier, assessed(&before, &after).tier);
        let found = reasons(&verdict);
        for subject in ["tracking.retention_days", "security.rrl.enabled"] {
            assert!(found.contains(&(RESTART_ONLY, subject)), "{found:?}");
        }
        assert!(
            found.iter().all(|(rule, _)| *rule != UNMODELLED),
            "{found:?}"
        );
        assert_eq!(
            verdict
                .reasons
                .iter()
                .filter(|r| r.op_index.is_some())
                .count(),
            2
        );

        // The default profile's records stay refused.
        let mut after = before.clone();
        after.profile("default").local_records.push(local_record());
        let ops = [PolicyOp::LocalDns(LocalDnsOp::Add {
            domain: "nas.example".into(),
            record_type: "A".into(),
            value: "192.0.2.5".into(),
            profile: Some("default".into()),
            match_subdomains: false,
            ttl_secs: None,
        })];
        assert_eq!(judged(&ops, &before, &after).tier, Tier::Three);
    }

    #[test]
    fn safe_search_selects_nothing_so_moving_off_it_is_tier_one() {
        let mut before = base();
        before.profile("kids").safe_search = true;
        let mut after = before.clone();
        let mut copy = after.profile("kids").clone();
        copy.safe_search = false;
        after.config.profiles.insert("kids2".into(), copy);
        after.device("tablet").profile = Some(id("kids2"));
        assert_eq!(assessed(&before, &after).tier, Tier::One);
    }

    /// How the property test's base uses `kids`.
    const USES: [&str; 4] = [
        "",
        "[[groups]]\nid = \"family\"\ndisplay_name = \"Family\"\nprofile = \"kids\"\ndevices = [\"tablet\"]\n",
        "[[subnets]]\nid = \"lan\"\ndisplay_name = \"LAN\"\ncidrs = [\"198.51.100.0/24\"]\nprofile = \"kids\"\n",
        "[[schedules]]\nid = \"night\"\ndisplay_name = \"Night\"\ntarget_type = \"device\"\ntarget_id = \"tv\"\nprofile = \"kids\"\ndays = [\"mon\"]\nhours = \"22:00-23:00\"\n",
    ];

    /// Edits that take deny coverage from `kids`.
    fn remove_deny(state: &mut State, removal: u8, line: usize) {
        let kids = state.profile("kids");
        match removal {
            0 => kids.block_all = false,
            1 => {
                kids.lists.insert(id("ads"), ListPolicy::Ignore);
            }
            2 => {
                kids.lists.insert(id("ads"), ListPolicy::Allow);
            }
            3 => kids.custom_lists.clear(),
            4 => {
                let rules: Vec<&str> = body_rules(BLK).collect();
                let kept: String = rules
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != line % rules.len())
                    .map(|(_, rule)| format!("{rule}\n"))
                    .collect();
                state.bodies.insert(id("blk"), Arc::from(kept));
            }
            5 => {
                let rule = body_rules(BLK).nth(line % 3).unwrap();
                let flipped = BLK.replace(rule, &format!("@@{rule}"));
                state.bodies.insert(id("blk"), Arc::from(flipped));
            }
            6 => state.config.blocklists[0].base = BlocklistBase::Allow,
            _ => state.config.blocklists.clear(),
        }
    }

    /// Edits that leave every deny item in place.
    fn noise(state: &mut State, kind: u8, n: usize) {
        match kind {
            0 => state.profile("kids").display_name = format!("Kids {n}"),
            1 => state.profile("spare").display_name = format!("Spare {n}"),
            2 => {
                let body = format!("{}||noise-{n}.example^\n", state.bodies[&id("blk")]);
                state.bodies.insert(id("blk"), Arc::from(body));
            }
            3 => state.profile(&format!("spare-{n}")).block_all = true,
            _ => state.device("tablet").display_name = format!("Tablet {n}"),
        }
    }

    /// The property test's noise alone leaves a plan at tier 1, so the
    /// removal is what raises it.
    #[test]
    fn the_noise_alone_stays_tier_one() {
        for (n, uses) in USES.iter().enumerate() {
            for kind in 0..5 {
                let mut before = State::parse(&format!("{BASE}{uses}"));
                if n > 0 {
                    before.device("tablet").profile = None;
                }
                let mut after = before.clone();
                noise(&mut after, kind, 0);
                assert_eq!(assessed(&before, &after).tier, Tier::One, "{n} {kind}");
            }
        }
    }

    proptest! {
        /// A plan that takes deny coverage from a used profile is never
        /// tier 1, whatever else it does and however the profile is used.
        #[test]
        fn removing_deny_coverage_from_a_used_profile_is_never_tier_one(
            uses in 0..USES.len(),
            removals in proptest::collection::btree_set(0..8u8, 1..4),
            noises in proptest::collection::vec(0..5u8, 0..4),
            line in 0..3usize,
        ) {
            let mut before = State::parse(&format!("{BASE}{}", USES[uses]));
            if uses > 0 {
                before.device("tablet").profile = None;
            }
            let mut after = before.clone();
            for (n, kind) in noises.into_iter().enumerate() {
                noise(&mut after, kind, n);
            }
            for removal in removals {
                remove_deny(&mut after, removal, line);
            }
            prop_assert!(assessed(&before, &after).tier > Tier::One);
        }
    }

    #[test]
    fn the_static_placement_matches_the_resolver() {
        let config: ConfigV5 = toml::from_str(
            r#"schema_version = 5

[server]
default_profile = "default"
enforce_device_mac = false

[upstream]
servers = ["192.0.2.1:53"]

[profiles.default]
[profiles.p1]
[profiles.p2]
[profiles.p3]
[profiles.p4]
[profiles.p5]
[profiles.p6]

[[groups]]
id = "g-low"
display_name = "Low"
profile = "p2"
priority = 1

[[groups]]
id = "g-high"
display_name = "High"
profile = "p3"
priority = 9
devices = ["listed"]

[[subnets]]
id = "wide"
display_name = "Wide"
cidrs = ["192.0.2.0/24", "2001:db8::/32"]
profile = "p4"
priority = 50

[[subnets]]
id = "narrow"
display_name = "Narrow"
cidrs = ["192.0.2.128/25"]
profile = "p5"

[[subnets]]
id = "v6"
display_name = "V6"
cidrs = ["2001:db8::/64"]
profile = "p6"

[[devices]]
id = "direct"
display_name = "Direct"
ip = "192.0.2.10"
profile = "p1"
groups = ["g-high"]

[[devices]]
id = "member"
display_name = "Member"
ip = "192.0.2.11"
groups = ["g-low", "g-high"]

[[devices]]
id = "listed"
display_name = "Listed"
ip = "192.0.2.12"
groups = ["g-low"]

[[devices]]
id = "low"
display_name = "Low"
ip = "192.0.2.14"
groups = ["g-low"]

[[devices]]
id = "wide"
display_name = "Wide"
ip = "192.0.2.20"

[[devices]]
id = "narrow"
display_name = "Narrow"
ip = "192.0.2.200"

[[devices]]
id = "longest"
display_name = "Longest"
ip = "2001:db8::5"

[[devices]]
id = "shorter"
display_name = "Shorter"
ip = "2001:db8:1::5"

[[devices]]
id = "outside"
display_name = "Outside"
ip = "198.51.100.7"

[[devices]]
id = "roamer"
display_name = "Roamer"
mac = "02:00:00:00:00:01"

[[devices]]
id = "carried"
display_name = "Carried"
mac = "02:00:00:00:00:02"
mac_aliases = ["02:00:00:00:00:03"]
profile = "p1"

[[devices]]
id = "herd"
display_name = "Herd"
mac = "02:00:00:00:00:04"
groups = ["g-low"]
"#,
        )
        .unwrap();
        let resolver = ProfileResolver::build_without_list_bits(
            &config.validation_projection().unwrap(),
            &BTreeMap::new(),
        );
        let want = [
            ("direct", "p1"),
            ("member", "p3"),
            ("listed", "p3"),
            ("low", "p2"),
            ("wide", "p4"),
            ("narrow", "p5"),
            ("longest", "p6"),
            ("shorter", "p4"),
            ("outside", "default"),
        ];
        let row = |device: &str| {
            config
                .devices
                .iter()
                .find(|d| d.id.as_str() == device)
                .unwrap()
        };
        let addressed = config.devices.iter().filter(|d| d.ip.is_some());
        assert_eq!(addressed.count(), want.len());
        for (device, profile) in want {
            let row = row(device);
            let ip = row.ip.unwrap();
            let resolved = resolver.resolve(&ip).profile.map(|p| p.name.to_string());
            let placed = effective_profile(&config, row).map(|p| p.as_str().to_owned());
            assert_eq!(resolved, placed, "{device}");
            assert_eq!(placed.as_deref(), Some(profile), "{device}");
        }

        // ARP finds each MAC row in both subnets. A row with a profile of
        // its own keeps it at every address; one without lands at each
        // address's subnet, which the pass covers by seating it at every
        // fallback.
        let (roam, pin, alias, herd) = (
            "02:00:00:00:00:01",
            "02:00:00:00:00:02",
            "02:00:00:00:00:03",
            "02:00:00:00:00:04",
        );
        let arp = [
            ("192.0.2.30", roam, "roamer", "p4", Level::Anywhere),
            ("192.0.2.230", roam, "roamer", "p5", Level::Anywhere),
            ("192.0.2.31", alias, "carried", "p1", Level::Own),
            ("192.0.2.231", pin, "carried", "p1", Level::Own),
            ("192.0.2.32", herd, "herd", "p2", Level::Own),
            ("192.0.2.232", herd, "herd", "p2", Level::Own),
        ];
        let entries: Vec<(IpAddr, &str)> = arp
            .iter()
            .map(|(ip, mac, ..)| (ip.parse().unwrap(), *mac))
            .collect();
        resolver.test_only_rebuild_with_arp(&entries);
        for (ip, _, device, profile, level) in arp {
            let row = row(device);
            let resolved = resolver.resolve(&ip.parse().unwrap()).profile;
            assert_eq!(
                resolved.map(|p| p.name.to_string()).as_deref(),
                Some(profile),
                "{device} at {ip}"
            );
            let seat = Seat::of(&config, Some(row), Key::Row(&row.id));
            assert_eq!(seat.level, level, "{device}");
            match level {
                Level::Anywhere => assert!(
                    fallbacks(&config).any(|f| f == Some(profile)),
                    "{device} at {ip}"
                ),
                _ => assert_eq!(seat.profile.map(Id::as_str), Some(profile), "{device}"),
            }
        }
    }

    /// The id `warden lists add` writes for a URL list whose file name is
    /// a key.
    const URL_LIST: &str = "host-example-abc123sentinelxyz";

    /// The base with the URL list, enabled or not, on every profile by its
    /// base direction.
    fn with_url_list(enabled: bool) -> State {
        let mut state = base();
        let list = format!(
            "id = \"{URL_LIST}\"\ndisplay_name = \"Keyed\"\n\
             url = \"https://host.example/u/AbC123sentinelXYZ.txt\"\nenabled = {enabled}\n"
        );
        state.config.blocklists.push(toml::from_str(&list).unwrap());
        state
    }

    fn direct(state: &mut State, profile: &str, policy: ListPolicy) {
        state.profile(profile).lists.insert(id(URL_LIST), policy);
    }

    fn drop_url_list(state: &mut State) {
        state
            .config
            .blocklists
            .retain(|l| l.id.as_str() != URL_LIST);
    }

    /// Every whole-plan reason that names a `[[blocklists]]` entry names it
    /// by its config id for the operator and by its `list_blocklists` id
    /// for the agent.
    #[test]
    fn a_reason_names_a_list_by_its_config_id_for_the_operator_and_its_handle_for_the_agent() {
        type Edit = fn(&mut State, &mut State);
        let cases: [(&str, &str, bool, Edit); 12] = [
            (
                DEFAULT_OVERRIDE,
                "default: list {list}",
                true,
                |_, after| {
                    direct(after, "default", ListPolicy::Allow);
                },
            ),
            (
                DEFAULT_STRICTER,
                "default: list {list} now allowed",
                true,
                |_, after| {
                    direct(after, "default", ListPolicy::Allow);
                },
            ),
            (
                DEFAULT_STRICTER,
                "default: list {list} no longer denied",
                true,
                |_, after| direct(after, "default", ListPolicy::Ignore),
            ),
            (
                DEFAULT_STRICTER,
                "default: list {list} opened",
                false,
                |_, after| {
                    direct(after, "default", ListPolicy::Allow);
                },
            ),
            (
                "a used profile loses deny coverage",
                "kids: list {list} no longer denied",
                true,
                |_, after| direct(after, "kids", ListPolicy::Ignore),
            ),
            (
                "a used profile opens a disabled list",
                "kids: list {list}",
                false,
                |_, after| direct(after, "kids", ListPolicy::Allow),
            ),
            (
                "a device moves to a profile that opens a disabled list",
                "tablet to open: list {list}",
                false,
                |_, after| {
                    direct(after, "open", ListPolicy::Allow);
                    after.device("tablet").profile = Some(id("open"));
                },
            ),
            (
                "a device loses deny coverage",
                "phone to loose: list {list} no longer denied",
                true,
                |_, after| {
                    direct(after, "loose", ListPolicy::Ignore);
                    after.device("phone").profile = Some(id("loose"));
                },
            ),
            (
                "a device gains an allow list",
                "list {list}",
                true,
                |_, after| direct(after, "kids", ListPolicy::Allow),
            ),
            ("a delete", "list {list}", true, |_, after| {
                drop_url_list(after);
            }),
            (EXTERNAL_LIST_RULE, "{list}", true, |before, _| {
                drop_url_list(before)
            }),
            (
                "a change the agent tiers do not model needs the operator",
                "list {list}: url",
                true,
                |_, after| after.config.blocklists[1].url = "https://host.example/other.txt".into(),
            ),
        ];
        let handle = list_handle(URL_LIST);
        for (rule, found, enabled, edit) in cases {
            let mut before = with_url_list(enabled);
            let mut after = before.clone();
            edit(&mut before, &mut after);
            let verdict = assessed(&before, &after);
            let (operator, agent) = (
                found.replace("{list}", URL_LIST),
                found.replace("{list}", &handle),
            );
            assert!(
                verdict
                    .reasons
                    .iter()
                    .any(|r| r.rule == rule && r.subject == operator && r.agent_subject == agent),
                "{rule}: {operator}: {:#?}",
                verdict.reasons
            );
            for reason in &verdict.reasons {
                assert!(!reason.agent_subject.contains(URL_LIST), "{reason:?}");
            }
        }
    }
}

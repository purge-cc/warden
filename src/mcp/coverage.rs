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
        device.and_then(|d| d.ip).map(|ip| ip.to_canonical())
    };
    for device in &after.devices {
        let ip = device.ip.map(|ip| ip.to_canonical());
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
                d.ip.map_or(Key::Row(&d.id), |ip| Key::Address(ip.to_canonical()))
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
            let address = d.ip.map(|ip| (Key::Address(ip.to_canonical()), d));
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
    let ip = ip.map(|ip| ip.to_canonical());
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
mod tests;

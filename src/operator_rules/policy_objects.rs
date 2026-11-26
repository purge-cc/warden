//! The profiles, groups, labels, subnets, schedules, local DNS records,
//! rewrites and the security and tracking settings of one loaded config, as
//! an agent may read them: no `[api]`, no owner label, no label description
//! and no query-log path, so none of them can reach a reader of this view.

use std::collections::BTreeMap;

use crate::config::schema::{ConfigV5, LabelKind, ListPolicy, Schedule, Subnet};
use crate::config::settings::{
    LocalDnsRecord, LogMode, RewriteRule, SecurityConfig, TrackingConfig,
};

/// Every profile, group and label of one config revision, each sorted by
/// id, and the areas an agent reads by kind. Not `Eq`: a threshold is a
/// float.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyObjects {
    pub config_revision: String,
    pub profiles: Vec<ProfileObject>,
    pub groups: Vec<GroupObject>,
    pub labels: Vec<LabelObject>,
    /// Sorted by id.
    pub subnets: Vec<Subnet>,
    /// Sorted by id.
    pub schedules: Vec<Schedule>,
    /// The global records first, then each profile's in profile id order,
    /// all in config order; the profile is None for a global record.
    pub local_records: Vec<(Option<String>, LocalDnsRecord)>,
    /// The profile and its rewrite, in profile id order, then config order.
    pub rewrites: Vec<(String, RewriteRule)>,
    pub security: SecuritySettings,
    pub tracking: TrackingSettings,
    /// Every `[[blocklists]]` config id, sorted. An agent never reads it:
    /// it maps the list handles an agent names, and hides the ids in the
    /// engine texts an agent reads.
    pub blocklists: Vec<String>,
}

/// The `[security]` values an agent reads: the fields named here only.
#[derive(Debug, Clone, PartialEq)]
pub struct SecuritySettings {
    pub enabled: bool,
    pub rrl_enabled: bool,
    pub rrl_responses_per_second: u32,
    pub rrl_window_secs: u64,
    pub rrl_slip_rate: u32,
    pub rate_limit_enabled: bool,
    pub rate_limit_queries_per_second: u32,
    pub rate_limit_burst: u32,
    pub tunneling_enabled: bool,
    pub tunneling_entropy_threshold: f64,
    pub tunneling_label_len_threshold: usize,
    pub tunneling_max_unbroken_run: usize,
    pub tunneling_entropy_min_len: usize,
    pub tunneling_subdomain_rate: u32,
    pub tunneling_window_secs: u64,
    /// In config order.
    pub tunneling_exempt_domains: Vec<String>,
}

impl From<&SecurityConfig> for SecuritySettings {
    fn from(security: &SecurityConfig) -> Self {
        let (rrl, rate_limit, tunneling) =
            (&security.rrl, &security.rate_limit, &security.tunneling);
        Self {
            enabled: security.enabled,
            rrl_enabled: rrl.enabled,
            rrl_responses_per_second: rrl.responses_per_second,
            rrl_window_secs: rrl.window_secs,
            rrl_slip_rate: rrl.slip_rate,
            rate_limit_enabled: rate_limit.enabled,
            rate_limit_queries_per_second: rate_limit.queries_per_second,
            rate_limit_burst: rate_limit.burst,
            tunneling_enabled: tunneling.enabled,
            tunneling_entropy_threshold: tunneling.entropy_threshold,
            tunneling_label_len_threshold: tunneling.label_len_threshold,
            tunneling_max_unbroken_run: tunneling.max_unbroken_run,
            tunneling_entropy_min_len: tunneling.entropy_min_len,
            tunneling_subdomain_rate: tunneling.subdomain_rate,
            tunneling_window_secs: tunneling.window_secs,
            tunneling_exempt_domains: tunneling.exempt_domains.clone(),
        }
    }
}

/// The `[tracking]` values an agent reads. It has no field for the
/// query-log path, so the path cannot reach the view.
#[derive(Debug, Clone, PartialEq)]
pub struct TrackingSettings {
    pub enabled: bool,
    pub query_log_enabled: bool,
    pub retention_days: u32,
    pub log_mode: LogMode,
}

impl From<&TrackingConfig> for TrackingSettings {
    fn from(tracking: &TrackingConfig) -> Self {
        Self {
            enabled: tracking.enabled,
            query_log_enabled: tracking.query_log_enabled,
            retention_days: tracking.retention_days,
            log_mode: tracking.log_mode.clone(),
        }
    }
}

/// A profile and the counts of the objects that name it directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileObject {
    pub id: String,
    pub display_name: String,
    /// Whether `server.default_profile` names it.
    pub default: bool,
    pub block_all: bool,
    /// The blocklist overrides by `[[blocklists]]` config id, in id order.
    pub lists: Vec<(String, ListPolicy)>,
    /// The mounted custom lists, in config order.
    pub custom_lists: Vec<String>,
    pub devices: usize,
    pub groups: usize,
    pub subnets: usize,
    pub schedules: usize,
}

/// A group and its members from both sides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupObject {
    pub id: String,
    pub display_name: String,
    pub profile: String,
    pub priority: i32,
    /// The group's own `devices`, the list a group set replaces, sorted.
    pub devices: Vec<String>,
    /// The devices whose `groups` name this group, sorted.
    pub joined_by_device: Vec<String>,
}

/// A device-type or department label: owner labels are never built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelObject {
    pub id: String,
    /// The device field the label supplies values for.
    pub field: &'static str,
    pub display_name: String,
}

pub(super) fn build(config: &ConfigV5, revision: &str) -> PolicyObjects {
    let default = config.server.default_profile.as_ref().map(|id| id.as_str());
    let profiles = config
        .profiles
        .iter()
        .map(|(id, profile)| ProfileObject {
            id: id.clone(),
            display_name: profile.display_name.clone(),
            default: default == Some(id.as_str()),
            block_all: profile.block_all,
            lists: profile
                .lists
                .iter()
                .map(|(list, policy)| (list.to_string(), *policy))
                .collect(),
            custom_lists: profile
                .custom_lists
                .iter()
                .map(ToString::to_string)
                .collect(),
            devices: config
                .devices
                .iter()
                .filter(|device| device.profile.as_ref().is_some_and(|p| p.as_str() == id))
                .count(),
            groups: config
                .groups
                .iter()
                .filter(|g| g.profile.as_str() == id)
                .count(),
            subnets: config
                .subnets
                .iter()
                .filter(|s| s.profile.as_str() == id)
                .count(),
            schedules: config
                .schedules
                .iter()
                .filter(|s| s.profile.as_str() == id)
                .count(),
        })
        .collect();
    let mut joined: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for device in &config.devices {
        for group in &device.groups {
            joined
                .entry(group.as_str())
                .or_default()
                .push(device.id.to_string());
        }
    }
    let mut groups: Vec<GroupObject> = config
        .groups
        .iter()
        .map(|group| {
            let mut devices: Vec<String> = group.devices.iter().map(ToString::to_string).collect();
            devices.sort_unstable();
            let mut joined_by_device = joined.remove(group.id.as_str()).unwrap_or_default();
            joined_by_device.sort_unstable();
            GroupObject {
                id: group.id.to_string(),
                display_name: group.display_name.clone(),
                profile: group.profile.to_string(),
                priority: group.priority,
                devices,
                joined_by_device,
            }
        })
        .collect();
    groups.sort_by(|a, b| a.id.cmp(&b.id));
    let mut labels: Vec<LabelObject> = config
        .labels
        .iter()
        // An allowlist: a new kind reaches an agent only after review.
        .filter(|label| matches!(label.kind, LabelKind::DeviceType | LabelKind::Department))
        .map(|label| LabelObject {
            id: label.id.to_string(),
            field: label.kind.device_field(),
            display_name: label.display_name.clone(),
        })
        .collect();
    labels.sort_by(|a, b| (&a.id, a.field).cmp(&(&b.id, b.field)));
    let mut blocklists: Vec<String> = config.blocklists.iter().map(|b| b.id.to_string()).collect();
    blocklists.sort_unstable();
    let mut subnets = config.subnets.clone();
    subnets.sort_by(|a, b| a.id.cmp(&b.id));
    let mut schedules = config.schedules.clone();
    schedules.sort_by(|a, b| a.id.cmp(&b.id));
    let local_records = config
        .local_dns
        .records
        .iter()
        .map(|record| (None, record.clone()))
        .chain(config.profiles.iter().flat_map(|(id, profile)| {
            let records = profile.local_records.iter();
            records.map(move |record| (Some(id.clone()), record.clone()))
        }))
        .collect();
    let rewrites = config
        .profiles
        .iter()
        .flat_map(|(id, profile)| {
            let rules = profile.rewrite_rules.iter();
            rules.map(move |rule| (id.clone(), rule.clone()))
        })
        .collect();
    PolicyObjects {
        config_revision: revision.to_owned(),
        profiles,
        groups,
        labels,
        subnets,
        schedules,
        local_records,
        rewrites,
        security: SecuritySettings::from(&config.security),
        tracking: TrackingSettings::from(&config.tracking),
        blocklists,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> ConfigV5 {
        toml::from_str(&format!("schema_version = 5\n{text}")).unwrap()
    }

    const PROFILES: &str = r#"
[server]
default_profile = "home"

[[blocklists]]
id = "zeta"
display_name = "Zeta"
url = "https://imported.local/zeta.txt"
trust = "local"

[[blocklists]]
id = "alpha"
display_name = "Alpha"
url = "https://imported.local/alpha.txt"
trust = "local"

[profiles.work]
display_name = "Work"
block_all = true
custom_lists = ["second", "first"]
lists = { zeta = "ignore", alpha = "allow" }

[profiles.home]
display_name = "Home"

[[devices]]
id = "laptop"
display_name = "Laptop"
profile = "work"

[[devices]]
id = "phone"
display_name = "Phone"
groups = ["staff"]

[[groups]]
id = "staff"
display_name = "Staff"
profile = "work"
priority = 7
devices = ["tv", "laptop"]

[[groups]]
id = "guests"
display_name = "Guests"
profile = "home"

[[subnets]]
id = "office"
display_name = "Office"
cidrs = ["10.0.0.0/8"]
profile = "work"

[[schedules]]
id = "night"
display_name = "Night"
target_type = "device"
target_id = "laptop"
profile = "work"
days = ["mon"]
hours = "22:00-06:00"
"#;

    #[test]
    fn profiles_come_sorted_with_their_overrides_mounts_and_direct_counts() {
        let objects = build(&config(PROFILES), "rev-1");
        assert_eq!(objects.config_revision, "rev-1");
        assert_eq!(objects.blocklists, ["alpha", "zeta"]);
        let ids: Vec<&str> = objects.profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["home", "work"]);
        let home = &objects.profiles[0];
        assert!(home.default && !home.block_all);
        assert_eq!(
            (home.devices, home.groups, home.subnets, home.schedules),
            (0, 1, 0, 0)
        );
        let work = &objects.profiles[1];
        assert_eq!(work.display_name, "Work");
        assert!(!work.default && work.block_all);
        assert_eq!(
            work.lists,
            [
                ("alpha".to_owned(), ListPolicy::Allow),
                ("zeta".to_owned(), ListPolicy::Ignore)
            ]
        );
        assert_eq!(work.custom_lists, ["second", "first"]);
        // The phone joins work only through its group: not a direct count.
        assert_eq!(
            (work.devices, work.groups, work.subnets, work.schedules),
            (1, 1, 1, 1)
        );
    }

    #[test]
    fn groups_show_their_profile_priority_and_members_from_both_sides() {
        let text = format!(
            "{PROFILES}\n[[devices]]\nid = \"tv\"\ndisplay_name = \"TV\"\n\
             groups = [\"staff\"]\n"
        );
        let objects = build(&config(&text), "rev-1");
        let ids: Vec<&str> = objects.groups.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["guests", "staff"]);
        let guests = &objects.groups[0];
        assert_eq!((guests.priority, guests.profile.as_str()), (0, "home"));
        assert!(guests.devices.is_empty() && guests.joined_by_device.is_empty());
        let staff = &objects.groups[1];
        assert_eq!(staff.display_name, "Staff");
        assert_eq!((staff.priority, staff.profile.as_str()), (7, "work"));
        assert_eq!(staff.devices, ["laptop", "tv"]);
        assert_eq!(staff.joined_by_device, ["phone", "tv"]);
    }

    const AREAS: &str = r#"
[[subnets]]
id = "alpha"
display_name = "Alpha"
cidrs = ["192.0.2.0/24", "198.51.100.0/24"]
profile = "home"
priority = 4

[[schedules]]
id = "dawn"
display_name = "Dawn"
target_type = "group"
target_id = "staff"
profile = "home"
days = ["all"]
hours = "05:00-06:00"
expires_at = "2030-01-01T00:00:00Z"

[[local_dns.records]]
domain = "nas.example"
type = "A"
value = "192.0.2.5"

[[local_dns.records]]
domain = "wide.example"
type = "AAAA"
value = "2001:db8::1"
match_subdomains = true

[[profiles.work.local_records]]
domain = "printer.example"
type = "CNAME"
value = "print.example"
ttl_secs = 60

[[profiles.work.local_records]]
domain = "scan.example"
type = "A"
value = "192.0.2.6"

[[profiles.home.local_records]]
domain = "tv.example"
type = "A"
value = "192.0.2.7"

[[profiles.work.rewrite_rules]]
from = "old.example"
to = "new.example"

[[profiles.home.rewrite_rules]]
from = "a.example"
to = "b.example"
match_subdomains = true

[security]
enabled = false

[security.rrl]
enabled = true
responses_per_second = 111
window_secs = 12
slip_rate = 3

[security.rate_limit]
enabled = false
queries_per_second = 122
burst = 233

[security.tunneling]
enabled = true
entropy_threshold = 2.5
label_len_threshold = 47
max_unbroken_run = 39
entropy_min_len = 65
subdomain_rate = 51
window_secs = 61
exempt_domains = ["b.example", "a.example"]

[tracking]
enabled = false
retention_days = 9
query_log_enabled = true
query_log_path = "/path-sentinel/query.log"
log_mode = { sampled = { allowed_rate = 0.25 } }
"#;

    #[test]
    fn areas_come_in_order_with_their_profile() {
        let objects = build(&config(&format!("{PROFILES}{AREAS}")), "rev-1");
        let ids: Vec<&str> = objects.subnets.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["alpha", "office"]);
        assert_eq!(
            objects.subnets[0].cidrs,
            ["192.0.2.0/24", "198.51.100.0/24"]
        );
        let ids: Vec<&str> = objects.schedules.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["dawn", "night"]);
        // Global records first, then each profile in id order, then config order.
        let records: Vec<(Option<&str>, &str)> = objects
            .local_records
            .iter()
            .map(|(profile, record)| (profile.as_deref(), record.domain.as_str()))
            .collect();
        assert_eq!(
            records,
            [
                (None, "nas.example"),
                (None, "wide.example"),
                (Some("home"), "tv.example"),
                (Some("work"), "printer.example"),
                (Some("work"), "scan.example"),
            ]
        );
        let rewrites: Vec<(&str, &str)> = objects
            .rewrites
            .iter()
            .map(|(profile, rule)| (profile.as_str(), rule.from.as_str()))
            .collect();
        assert_eq!(rewrites, [("home", "a.example"), ("work", "old.example")]);
        // The numbers all differ, so one read from the wrong field shows.
        let security = SecuritySettings {
            enabled: false,
            rrl_enabled: true,
            rrl_responses_per_second: 111,
            rrl_window_secs: 12,
            rrl_slip_rate: 3,
            rate_limit_enabled: false,
            rate_limit_queries_per_second: 122,
            rate_limit_burst: 233,
            tunneling_enabled: true,
            tunneling_entropy_threshold: 2.5,
            tunneling_label_len_threshold: 47,
            tunneling_max_unbroken_run: 39,
            tunneling_entropy_min_len: 65,
            tunneling_subdomain_rate: 51,
            tunneling_window_secs: 61,
            tunneling_exempt_domains: vec!["b.example".into(), "a.example".into()],
        };
        assert_eq!(objects.security, security);
        let tracking = TrackingSettings {
            enabled: false,
            query_log_enabled: true,
            retention_days: 9,
            log_mode: LogMode::Sampled { allowed_rate: 0.25 },
        };
        assert_eq!(objects.tracking, tracking);
        let shown = format!("{objects:?}");
        assert!(!shown.contains("path-sentinel"), "{shown}");
    }

    #[test]
    fn labels_hold_device_type_and_department_only() {
        let text = r#"
[[labels]]
id = "sales"
kind = "department"
display_name = "Sales"
description = "description-sentinel"

[[labels]]
id = "sentinel-owner"
kind = "owner"
display_name = "Owner Sentinel"

[[labels]]
id = "laptop"
kind = "device-type"
display_name = "Laptop"

[[labels]]
id = "laptop"
kind = "department"
display_name = "Laptop team"
"#;
        let objects = build(&config(text), "rev-1");
        let labels: Vec<(&str, &str, &str)> = objects
            .labels
            .iter()
            .map(|l| (l.id.as_str(), l.field, l.display_name.as_str()))
            .collect();
        assert_eq!(
            labels,
            [
                ("laptop", "department", "Laptop team"),
                ("laptop", "device_type", "Laptop"),
                ("sales", "department", "Sales"),
            ]
        );
        let shown = format!("{objects:?}");
        assert!(!shown.contains("entinel"), "{shown}");
    }
}

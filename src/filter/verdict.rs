//! Domain verdict for an optional client IP.
//!
//! One function for every probe that asks "would this domain be blocked?".
//! For a client it covers the ACL, profile resolution and the
//! operator-policy verdict for the queried name, through the functions the
//! DNS path calls for them (`source_allowed`, [`ProfileResolver::resolve`],
//! `FilterEngine::evaluate_active_operator_policy`) on the published
//! snapshots. Without a client it answers for the default profile, as the
//! probe always has, and applies no ACL.
//!
//! It does not cover the rest of the DNS path: the security pre-checks
//! (anti-bypass, rebinding, tunneling), the per-client rate limiter and RRL
//! (drop or slip), local records and device network names, the rewrite
//! CNAME hop, the CNAME chain and response-IP checks, answers that depend on
//! the query type (ANY, PTR; the verdict takes none), and the readiness
//! gate. Any of those can answer or refuse a real query that this verdict
//! calls allowed or blocked.
//!
//! A probe goes through `resolve_quiet`: the answer of `resolve`, but under
//! `enforce_device_mac` it writes no MAC-mismatch audit warning and does not
//! use that warning's throttle. The hot path does not call this module.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::config::cidr::Cidr;
use crate::config::schema::Id;
use crate::dns::handler::source_allowed;
use crate::filter::FilterEngine;
use crate::profiles::profile::ResolvedProfile;
use crate::profiles::ProfileResolver;
use crate::tui::text::terminal_safe;

/// Where the resolver chain placed one client.
///
/// Names are config ids, which are validated slugs, plus the display names
/// of the profile and of a matched device. Never an owner or a note: the
/// reply can reach an agent. A display name is operator free text, so it is
/// made terminal-safe and cut here, and a reader cleans it again for its own
/// surface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientResolution {
    /// The client as resolved: an IPv4-mapped IPv6 address is folded to IPv4.
    pub client_ip: String,
    /// Profile id; `None` when the client is refused.
    pub profile: Option<String>,
    /// Display name of that profile. Left out of the wire form when blank,
    /// so a reader built before it still parses the reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_name: Option<String>,
    /// Stable label of the matching level (`ResolveLevel::as_str`).
    pub level: Option<String>,
    /// Device the client was identified as, at any level.
    pub device: Option<String>,
    /// Display name of that device. Left out of the wire form when blank,
    /// so a reader built before it still parses the reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// Group that gave the profile.
    pub group: Option<String>,
    /// Subnet that gave the profile.
    pub subnet: Option<String>,
    /// Schedule that gave the profile.
    pub schedule: Option<String>,
    /// The device skips the downloaded blocklists, so a profile that blocks
    /// by list can still allow the domain.
    pub unfiltered: bool,
    /// Why the DNS path answers this client REFUSED; `None` when it does not.
    pub refused: Option<Refusal>,
}

/// Why a client gets REFUSED before any list or rule is consulted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// The client is outside `server.allow_from`.
    SourceNotAllowed,
    /// No resolver level gave a profile, or there is no resolver.
    NoProfile,
}

/// The verdict for one domain; `resolution` is set only when a client was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainVerdict {
    pub blocked: bool,
    pub blocked_by: Option<String>,
    pub resolution: Option<ClientResolution>,
}

/// Verdict for `domain` as `client` would get it, or under the default
/// profile when `client` is `None`.
///
/// `domain` must already be validated and lowercase, as the filter expects.
/// `allow_from` is the live `server.allow_from`. A client outside it, a
/// client no level places, or any client when there is no resolver, is
/// refused like the DNS path refuses it: blocked, with no cause claimed.
pub fn client_verdict(
    filter: &FilterEngine,
    profiles: Option<&ProfileResolver>,
    labels: &[Option<String>],
    allow_from: Option<&[Cidr]>,
    domain: &str,
    client: Option<IpAddr>,
) -> DomainVerdict {
    let Some(ip) = client else {
        let profile = profiles.and_then(ProfileResolver::default_profile);
        let (blocked, blocked_by) = verdict_for(filter, profile.as_deref(), labels, domain);
        return DomainVerdict {
            blocked,
            blocked_by,
            resolution: None,
        };
    };

    // `resolve` folds the address too; folding here keeps the echoed client
    // the one the chain matched.
    let ip = ip.to_canonical();
    // The DNS path refuses such a source before it resolves anything.
    if !source_allowed(ip, allow_from) {
        return DomainVerdict {
            blocked: true,
            blocked_by: None,
            resolution: Some(ClientResolution {
                client_ip: ip.to_string(),
                refused: Some(Refusal::SourceNotAllowed),
                ..ClientResolution::default()
            }),
        };
    }
    let resolved = profiles.map(|resolver| resolver.resolve_quiet(&ip));
    let resolved = resolved.as_ref();
    let profile = resolved.and_then(|r| r.profile.as_deref());
    let (blocked, blocked_by) = verdict_for(filter, profile, labels, domain);
    let owned = |id: Option<&Id>| id.map(|id| id.as_str().to_owned());
    DomainVerdict {
        blocked,
        blocked_by,
        resolution: Some(ClientResolution {
            client_ip: ip.to_string(),
            profile: profile.map(|p| p.name.to_string()),
            profile_name: profile
                .and_then(|p| profiles?.profile_display_name(&p.name))
                .as_deref()
                .and_then(shown_name),
            level: resolved
                .and_then(|r| r.level)
                .map(|level| level.as_str().to_owned()),
            device: owned(resolved.and_then(|r| r.device_id.as_ref())),
            device_name: resolved
                .and_then(|r| r.device_name.as_deref())
                .and_then(shown_name),
            group: owned(resolved.and_then(|r| r.matched_group.as_ref())),
            subnet: owned(resolved.and_then(|r| r.matched_subnet.as_ref())),
            schedule: owned(resolved.and_then(|r| r.matched_schedule.as_ref())),
            unfiltered: profile.is_some_and(|p| p.unfiltered),
            refused: profile.is_none().then_some(Refusal::NoProfile),
        }),
    }
}

/// Longest display name a reply carries, in characters. A valid config holds
/// at most 128 bytes, so only a name that skipped validation is cut.
const DISPLAY_NAME_CHARS: usize = 128;

/// An operator display name as a reply carries it: terminal-safe and cut,
/// or `None` when it is blank.
fn shown_name(name: &str) -> Option<String> {
    (!name.trim().is_empty()).then(|| {
        terminal_safe(name)
            .chars()
            .take(DISPLAY_NAME_CHARS)
            .collect()
    })
}

/// The verdict under one profile. No profile is blocked with no cause:
/// every query it stands for would be REFUSED, not matched by a list or rule.
fn verdict_for(
    filter: &FilterEngine,
    profile: Option<&ResolvedProfile>,
    labels: &[Option<String>],
    domain: &str,
) -> (bool, Option<String>) {
    match profile {
        Some(profile) => {
            let decision = filter.evaluate_active_operator_policy(domain, profile);
            (
                decision.blocked,
                decision.source.map(|s| s.describe(labels)),
            )
        }
        None => (true, None),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::config::schema::{
        ConfigV1, Device, Group, Profile, Schedule, ScheduleTargetType, Subnet,
    };
    use crate::filter::engine::parse_blocklist;
    use crate::filter::operator_rules::{
        CompileAdmission, CompiledOperatorRules, ProfileMounts, RuleCompileLimits,
    };

    const DOMAIN: &str = "example.com";

    fn mk_id(s: &str) -> Id {
        Id::new(s).unwrap()
    }

    fn device(id: &str, ip: &str, profile: Option<&str>, groups: &[&str]) -> Device {
        Device {
            id: mk_id(id),
            display_name: id.to_uppercase(),
            ip: Some(ip.parse().unwrap()),
            mac: None,
            mac_aliases: vec![],
            profile: profile.map(mk_id),
            groups: groups.iter().copied().map(mk_id).collect(),
            owner: None,
            device_type: None,
            department: None,
            notes: None,
            allow_rules: vec![],
            deny_rules: vec![],
            override_profile_deny: false,
            unfiltered: false,
            network_name: None,
            network_name_wildcard: false,
        }
    }

    /// `open` lets everything through and every other profile blocks
    /// everything, so each verdict shows which profile answered. The default
    /// is `open`: a level that took effect blocks where the default would not.
    fn config() -> ConfigV1 {
        let mut c = ConfigV1::test_scaffold();
        c.schema_version = crate::config::schema::TARGET_SCHEMA_VERSION_V5;
        c.profiles.clear();
        for (id, block_all) in [
            ("open", false),
            ("strict", true),
            ("kids", true),
            ("night", true),
        ] {
            c.profiles.insert(
                id.into(),
                Profile {
                    display_name: id.to_uppercase(),
                    block_all,
                    ..Default::default()
                },
            );
        }
        c.devices = vec![
            device("laptop", "192.0.2.10", Some("strict"), &[]),
            device("tablet", "192.0.2.20", None, &["iot"]),
            device("phone", "192.0.2.30", Some("open"), &[]),
        ];
        c.groups = vec![Group {
            id: mk_id("iot"),
            display_name: "IoT".into(),
            profile: mk_id("kids"),
            priority: 10,
            devices: vec![mk_id("tablet")],
        }];
        c.subnets = vec![Subnet {
            id: mk_id("lab"),
            display_name: "Lab".into(),
            cidrs: vec!["198.51.100.0/24".into()],
            profile: mk_id("strict"),
            priority: 0,
        }];
        c.schedules = vec![Schedule {
            id: mk_id("bedtime"),
            display_name: "Bedtime".into(),
            target_type: ScheduleTargetType::Device,
            target_id: mk_id("phone"),
            profile: mk_id("night"),
            days: vec!["all".into()],
            hours: "00:00-00:00".into(), // always active
            expires_at: None,
        }];
        c.server.default_profile = Some(mk_id("open"));
        // The devices are pinned by IP only; MAC enforcement would drop them
        // to the subnet and default levels.
        c.server.enforce_device_mac = false;
        c
    }

    fn resolver(config: &ConfigV1) -> ProfileResolver {
        let ids: Vec<(String, bool)> = config
            .profiles
            .iter()
            .map(|(id, p)| (id.to_string(), p.block_all))
            .collect();
        let mounts: Vec<ProfileMounts<'_>> = ids
            .iter()
            .map(|(id, block_all)| ProfileMounts {
                profile_id: id,
                custom_lists: &[],
                block_all: *block_all,
            })
            .collect();
        let limits = RuleCompileLimits::default();
        let admission = CompileAdmission::new(limits.max_compiled_bytes_total, 1).unwrap();
        let compiled = CompiledOperatorRules::compile(&[], &mounts, limits, &admission).unwrap();
        ProfileResolver::build_with_operator_rules(config, Arc::new(compiled))
    }

    fn labels() -> Vec<Option<String>> {
        vec![None; 64]
    }

    fn verdict(resolver: Option<&ProfileResolver>, client: Option<&str>) -> DomainVerdict {
        client_verdict(
            &FilterEngine::new(),
            resolver,
            &labels(),
            None,
            DOMAIN,
            client.map(|ip| ip.parse().unwrap()),
        )
    }

    fn resolution(v: &DomainVerdict) -> &ClientResolution {
        v.resolution.as_ref().expect("a client gets a resolution")
    }

    #[test]
    fn a_device_profile_answers_for_its_device() {
        let r = resolver(&config());
        let v = verdict(Some(&r), Some("192.0.2.10"));
        assert!(v.blocked, "the laptop's strict profile, not the default");
        assert_eq!(v.blocked_by.as_deref(), Some("admin_block"));
        assert_eq!(
            resolution(&v),
            &ClientResolution {
                client_ip: "192.0.2.10".into(),
                profile: Some("strict".into()),
                profile_name: Some("STRICT".into()),
                level: Some("device-direct".into()),
                device: Some("laptop".into()),
                device_name: Some("LAPTOP".into()),
                group: None,
                subnet: None,
                schedule: None,
                unfiltered: false,
                refused: None,
            }
        );
    }

    #[test]
    fn a_group_profile_answers_for_a_member() {
        let r = resolver(&config());
        let v = verdict(Some(&r), Some("192.0.2.20"));
        assert!(v.blocked);
        let res = resolution(&v);
        assert_eq!(res.level.as_deref(), Some("group"));
        assert_eq!(res.profile.as_deref(), Some("kids"));
        assert_eq!(res.device.as_deref(), Some("tablet"));
        assert_eq!(res.device_name.as_deref(), Some("TABLET"));
        assert_eq!(res.profile_name.as_deref(), Some("KIDS"));
        assert_eq!(res.group.as_deref(), Some("iot"));
    }

    #[test]
    fn a_subnet_profile_answers_for_an_unmapped_address_in_it() {
        let r = resolver(&config());
        let v = verdict(Some(&r), Some("198.51.100.7"));
        assert!(v.blocked);
        let res = resolution(&v);
        assert_eq!(res.level.as_deref(), Some("subnet"));
        assert_eq!(res.profile.as_deref(), Some("strict"));
        assert_eq!(res.subnet.as_deref(), Some("lab"));
        assert_eq!(res.device, None);
    }

    /// The schedule level is precomputed when the map is built, and
    /// `refresh_schedules` (the 60 s tick entry) rebuilds it. The schedule is
    /// always active, so this shows the probe reads the precomputed level,
    /// not that a tick notices a window opening.
    #[test]
    fn an_active_schedule_overrides_the_device_profile() {
        let r = resolver(&config());
        r.refresh_schedules();
        let v = verdict(Some(&r), Some("192.0.2.30"));
        assert!(
            v.blocked,
            "the phone's own profile is open; the schedule's is not"
        );
        let res = resolution(&v);
        assert_eq!(res.level.as_deref(), Some("schedule"));
        assert_eq!(res.profile.as_deref(), Some("night"));
        assert_eq!(res.schedule.as_deref(), Some("bedtime"));
        assert_eq!(res.device.as_deref(), Some("phone"));
    }

    #[test]
    fn an_address_that_matches_nothing_falls_to_the_global_default() {
        let r = resolver(&config());
        let v = verdict(Some(&r), Some("203.0.113.9"));
        assert!(!v.blocked);
        assert_eq!(v.blocked_by, None);
        assert_eq!(
            resolution(&v),
            &ClientResolution {
                client_ip: "203.0.113.9".into(),
                profile: Some("open".into()),
                profile_name: Some("OPEN".into()),
                level: Some("global-default".into()),
                device: None,
                device_name: None,
                group: None,
                subnet: None,
                schedule: None,
                unfiltered: false,
                refused: None,
            }
        );
    }

    /// An unfiltered device keeps its profile but skips the downloaded
    /// lists, so the same profile blocks by list for one client and not for
    /// the other; the flag is what explains the difference.
    #[test]
    fn an_unfiltered_device_at_the_default_level_skips_the_lists() {
        let mut c = config();
        let mut camera = device("cam", "203.0.113.50", None, &[]);
        camera.unfiltered = true;
        c.devices.push(camera);
        let r = resolver(&c);
        let filter = FilterEngine::with_domains(parse_blocklist("example.com\n"));
        filter.fixture_subscribe("open", 1);
        let mut labels = labels();
        labels[0] = Some("ads".into());
        let check =
            |ip: &str| client_verdict(&filter, Some(&r), &labels, None, DOMAIN, ip.parse().ok());

        let other = check("203.0.113.9");
        assert!(other.blocked);
        assert_eq!(other.blocked_by.as_deref(), Some("list:ads"));
        assert!(!resolution(&other).unfiltered);

        let cam = check("203.0.113.50");
        assert!(!cam.blocked, "the list is skipped for an unfiltered device");
        let res = resolution(&cam);
        assert_eq!(res.level.as_deref(), Some("global-default"));
        assert_eq!(res.profile.as_deref(), Some("open"));
        assert_eq!(res.device.as_deref(), Some("cam"));
        assert!(res.unfiltered);
    }

    #[test]
    fn a_source_outside_allow_from_is_refused_before_it_resolves() {
        let r = resolver(&config());
        let acl = [Cidr::parse("192.0.2.0/24").unwrap()];
        let filter = FilterEngine::new();
        let labels = labels();
        let check = |ip: Option<&str>| {
            client_verdict(
                &filter,
                Some(&r),
                &labels,
                Some(acl.as_slice()),
                DOMAIN,
                ip.map(|ip| ip.parse().unwrap()),
            )
        };
        for outside in ["203.0.113.9", "::ffff:203.0.113.9"] {
            assert_eq!(
                check(Some(outside)),
                DomainVerdict {
                    blocked: true,
                    blocked_by: None,
                    resolution: Some(ClientResolution {
                        client_ip: "203.0.113.9".into(),
                        refused: Some(Refusal::SourceNotAllowed),
                        ..ClientResolution::default()
                    }),
                },
                "{outside}"
            );
        }
        for inside in ["192.0.2.10", "::ffff:192.0.2.10"] {
            let answer = check(Some(inside));
            let res = resolution(&answer);
            assert_eq!(res.client_ip, "192.0.2.10", "{inside}");
            assert_eq!(res.device.as_deref(), Some("laptop"), "{inside}");
            assert_eq!(res.refused, None, "{inside}");
        }
        // Without a client there is no source to check.
        assert_eq!(check(None), verdict(Some(&r), None));
    }

    #[test]
    fn a_client_probe_writes_no_mac_warning() {
        let mut c = config();
        c.server.enforce_device_mac = true;
        let r = resolver(&c);
        r.test_only_set_arp_snapshot(&[]);
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let warns = || {
            crate::common::log_capture::take_log_capture()
                .into_iter()
                .filter(|(level, _)| *level == tracing::Level::WARN)
                .count()
        };

        crate::common::log_capture::arm_log_capture();
        let v = verdict(Some(&r), Some("192.0.2.10"));
        assert_eq!(resolution(&v).level.as_deref(), Some("global-default"));
        assert_eq!(warns(), 0, "the probe stays quiet");

        // The same address in a real query still logs, so the capture works
        // and the probe left the throttle alone.
        crate::common::log_capture::arm_log_capture();
        r.resolve(&ip);
        assert_eq!(warns(), 1);
    }

    #[test]
    fn no_default_profile_refuses_without_claiming_a_cause() {
        let mut c = config();
        c.server.default_profile = None;
        let r = resolver(&c);
        let refused = |v: DomainVerdict| {
            assert!(v.blocked);
            assert_eq!(v.blocked_by, None, "a refusal is not a list or rule match");
            let res = v.resolution.expect("a client gets a resolution");
            assert_eq!(res.refused, Some(Refusal::NoProfile));
            assert_eq!((res.profile, res.level), (None, None));
        };
        refused(verdict(Some(&r), Some("203.0.113.9")));
        // The DNS path refuses every query when there is no resolver.
        refused(verdict(None, Some("192.0.2.10")));
    }

    #[test]
    fn an_ipv4_mapped_client_resolves_as_its_ipv4_address() {
        let r = resolver(&config());
        let v = verdict(Some(&r), Some("::ffff:192.0.2.10"));
        let res = resolution(&v);
        assert_eq!(res.client_ip, "192.0.2.10");
        assert_eq!(res.device.as_deref(), Some("laptop"));
        assert_eq!(res.level.as_deref(), Some("device-direct"));
        assert_eq!(v, verdict(Some(&r), Some("192.0.2.10")));
    }

    /// Without a client the answer is the default profile's, computed the
    /// way the probe always computed it, and carries no resolution.
    #[test]
    fn no_client_answers_for_the_default_profile() {
        let filter = FilterEngine::new();
        let labels = labels();
        for default in [Some("open"), Some("strict"), None] {
            let mut c = config();
            c.server.default_profile = default.map(mk_id);
            let r = resolver(&c);
            let (blocked, blocked_by) = match r.default_profile() {
                Some(profile) => {
                    let decision = filter.evaluate_active_operator_policy(DOMAIN, &profile);
                    (
                        decision.blocked,
                        decision.source.map(|s| s.describe(&labels)),
                    )
                }
                None => (true, None),
            };
            assert_eq!(
                client_verdict(&filter, Some(&r), &labels, None, DOMAIN, None),
                DomainVerdict {
                    blocked,
                    blocked_by,
                    resolution: None,
                },
                "default profile {default:?}"
            );
        }
        assert_eq!(
            verdict(None, None),
            DomainVerdict {
                blocked: true,
                blocked_by: None,
                resolution: None,
            }
        );
    }

    /// The verdict names the policy for a domain the caller chose and
    /// nothing else: no field says whether or when the client asked for it.
    /// A new field here breaks this test, so adding one is a decision about
    /// what a caller without log access may learn.
    #[test]
    fn the_verdict_carries_no_query_history() {
        let r = resolver(&config());
        let v = verdict(Some(&r), Some("192.0.2.10"));
        let DomainVerdict {
            blocked: _,
            blocked_by: _,
            resolution,
        } = v;
        let resolution = resolution.unwrap();
        let ClientResolution {
            client_ip: _,
            profile: _,
            profile_name: _,
            level: _,
            device: _,
            device_name: _,
            group: _,
            subnet: _,
            schedule: _,
            unfiltered: _,
            refused: _,
        } = &resolution;
        let json = serde_json::to_value(&resolution).unwrap();
        let mut keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "client_ip",
                "device",
                "device_name",
                "group",
                "level",
                "profile",
                "profile_name",
                "refused",
                "schedule",
                "subnet",
                "unfiltered"
            ]
        );
    }

    /// A reader built before the display names parses a new reply, a new
    /// reader parses an old one, and a blank name is left out.
    #[test]
    fn the_display_names_keep_old_and_new_readers_compatible() {
        /// `ClientResolution` as it was before the display names.
        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        struct OldResolution {
            client_ip: String,
            profile: Option<String>,
            level: Option<String>,
            device: Option<String>,
            group: Option<String>,
            subnet: Option<String>,
            schedule: Option<String>,
            unfiltered: bool,
            refused: Option<Refusal>,
        }
        let r = resolver(&config());
        let named = resolution(&verdict(Some(&r), Some("192.0.2.10"))).clone();
        let json = serde_json::to_value(&named).unwrap();
        assert_eq!(json["profile_name"], "STRICT");
        assert_eq!(json["device_name"], "LAPTOP");
        let old: OldResolution = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(old.profile.as_deref(), Some("strict"));
        assert_eq!(old.device.as_deref(), Some("laptop"));

        let mut from_old_daemon = json;
        let fields = from_old_daemon.as_object_mut().unwrap();
        fields.remove("profile_name");
        fields.remove("device_name");
        let read: ClientResolution = serde_json::from_value(from_old_daemon).unwrap();
        let expected = ClientResolution {
            profile_name: None,
            device_name: None,
            ..named
        };
        assert_eq!(read, expected);

        // The lab subnet names no device, and its profile has a blank name.
        let mut c = config();
        c.profiles.get_mut("strict").unwrap().display_name = " \t ".into();
        let r = resolver(&c);
        let unnamed = verdict(Some(&r), Some("198.51.100.7"));
        let json = serde_json::to_value(resolution(&unnamed)).unwrap();
        assert_eq!(json["profile"], "strict", "{json}");
        assert_eq!(json.get("profile_name"), None, "{json}");
        assert_eq!(json.get("device_name"), None, "{json}");
    }

    /// Display names are operator text: the reply makes them terminal-safe
    /// and cuts one that is longer than a valid config can hold.
    #[test]
    fn display_names_come_out_terminal_safe_and_cut() {
        let mut c = config();
        c.profiles.get_mut("strict").unwrap().display_name = "\u{e9}".repeat(300);
        c.devices[0].display_name = "Lap\u{1b}[2Jtop".into();
        let r = resolver(&c);
        let v = verdict(Some(&r), Some("192.0.2.10"));
        let res = resolution(&v);
        let cut = "\u{e9}".repeat(DISPLAY_NAME_CHARS);
        assert_eq!(res.profile_name.as_deref(), Some(cut.as_str()));
        assert_eq!(res.device_name.as_deref(), Some("Lap\u{FFFD}[2Jtop"));
    }

    #[test]
    fn refusal_reasons_are_snake_case_on_the_wire() {
        assert_eq!(
            serde_json::to_value(Refusal::SourceNotAllowed).unwrap(),
            "source_not_allowed"
        );
        assert_eq!(
            serde_json::to_value(Refusal::NoProfile).unwrap(),
            "no_profile"
        );
    }
}

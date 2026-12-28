use super::*;
use crate::config::schema::Id;
use crate::filter::engine::DomainMasks;
use crate::filter::operator_rules::{
    CompileAdmission, CompiledOperatorRules, PackSource, ProfileMounts, RequestGrant,
    RuleCompileLimits,
};
use ahash::RandomState;
use hickory_proto::rr::rdata::{A, CNAME, TXT};
use hickory_proto::rr::Name;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::Arc;

// ── BlockSource::describe (on-demand query attribution) ──────────

#[test]
fn describe_list_resolves_label_name() {
    let labels = vec![Some("privacy/ads".to_string()), None];
    assert_eq!(BlockSource::List(0).describe(&labels), "list:privacy/ads");
}

#[test]
fn describe_list_unknown_bit_falls_back_to_index() {
    let labels: Vec<Option<String>> = vec![None; 64];
    assert_eq!(BlockSource::List(7).describe(&labels), "list:7");
}

#[test]
fn describe_rule_carries_pattern() {
    let src = BlockSource::Rule(CompactString::new("*.evil.com"));
    assert_eq!(src.describe(&[]), "rule:*.evil.com");
}

#[test]
fn describe_payloadless_variants_use_bare_label() {
    assert_eq!(BlockSource::AdminBlock.describe(&[]), "admin_block");
    assert_eq!(BlockSource::CnameLoop.describe(&[]), "cname_loop");
    assert_eq!(
        BlockSource::CnameDepthExceeded.describe(&[]),
        "cname_depth_exceeded"
    );
}

fn cname_record(alias: &str, target: &str) -> Record {
    Record::from_rdata(
        Name::from_str(alias).unwrap(),
        300,
        RData::CNAME(CNAME(Name::from_str(target).unwrap())),
    )
}

fn a_record(domain: &str) -> Record {
    Record::from_rdata(
        Name::from_str(domain).unwrap(),
        300,
        RData::A(A(Ipv4Addr::new(1, 2, 3, 4))),
    )
}

fn engine_blocking(domains: &[&str]) -> FilterEngine {
    let engine = FilterEngine::new();
    let set: HashSet<CompactString, RandomState> = domains
        .iter()
        .map(|d| {
            let mut cs = CompactString::new(*d);
            cs.make_ascii_lowercase();
            cs
        })
        .collect();
    engine.swap_blocklist(set);
    engine
}

/// [`ResolvedProfile::permissive_default`] with the `unfiltered`
/// opt-out cleared, and no subscription anywhere. The `unfiltered`
/// flag skips the list layer outright, so it must be cleared for a
/// filtered-profile fixture even when no list is subscribed.
fn permissive_filtered() -> ResolvedProfile {
    let mut p = ResolvedProfile::permissive_default();
    p.unfiltered = false;
    p
}

fn compiled_profile_with_default(content: &str, block_all: bool) -> ResolvedProfile {
    let limits = RuleCompileLimits::default();
    let admission = CompileAdmission::new(limits.max_compiled_bytes_total, 1).unwrap();
    let rules = Arc::new(
        CompiledOperatorRules::compile(
            &[PackSource {
                list_id: "rules",
                content,
            }],
            &[ProfileMounts {
                profile_id: "default",
                custom_lists: &["rules"],
                block_all,
            }],
            limits,
            &admission,
        )
        .unwrap(),
    );
    let mut profile = permissive_filtered();
    profile.bind_operator_rules(rules);
    profile
}

fn compiled_profile(content: &str) -> ResolvedProfile {
    compiled_profile_with_default(content, false)
}

#[test]
fn block_all_with_overlapping_external_directions_is_not_attributed_to_a_list() {
    let mut domains = HashMap::with_hasher(RandomState::new());
    domains.insert(
        CompactString::new("target.test"),
        DomainMasks {
            allow_mask: 1,
            block_mask: 2,
        },
    );
    let engine = FilterEngine::with_per_direction_domain_map(domains);
    engine.fixture_subscribe("default", 3);
    let profile = compiled_profile_with_default("", true);

    assert_eq!(
        evaluate_synthetic_cname_hop("target.test", &engine, &profile, None),
        Verdict::Block {
            offending: CompactString::new("target.test"),
            source: BlockSource::AdminBlock,
        }
    );
}

#[test]
fn walk_response_with_grant_follows_only_the_served_qname_branch_in_either_order() {
    let engine = FilterEngine::new();
    let profile = compiled_profile("blocked.test");
    let decoy = cname_record("decoy.test", "clean.test");
    let served = cname_record("query.test", "blocked.test");

    for records in [[decoy.clone(), served.clone()], [served, decoy]] {
        assert_eq!(
            walk_response_with_grant(&records, "query.test", &engine, &profile, None, 16),
            Verdict::Block {
                offending: CompactString::new("blocked.test"),
                source: BlockSource::CustomList(Id::new("rules").unwrap()),
            },
            "the served branch must be walked regardless of the decoy branch wire order"
        );
    }
}

#[test]
fn walk_response_with_grant_ignores_a_blocked_disjoint_decoy_in_either_order() {
    let engine = FilterEngine::new();
    let profile = compiled_profile("blocked.test");
    let decoy = cname_record("decoy.test", "blocked.test");
    let served = cname_record("query.test", "clean.test");

    for records in [[decoy.clone(), served.clone()], [served, decoy]] {
        assert_eq!(
            walk_response_with_grant(&records, "query.test", &engine, &profile, None, 16),
            Verdict::Allow,
            "a disconnected decoy branch must not affect the served name"
        );
    }
}

#[test]
fn walk_response_with_grant_keeps_loop_and_depth_guards_on_the_served_branch() {
    let engine = FilterEngine::new();
    let profile = compiled_profile("");

    let looped = [
        cname_record("query.test", "middle.test"),
        cname_record("middle.test", "query.test"),
    ];
    assert!(matches!(
        walk_response_with_grant(&looped, "query.test", &engine, &profile, None, 16),
        Verdict::Block {
            source: BlockSource::CnameLoop,
            ..
        }
    ));

    let deep = [
        cname_record("query.test", "middle.test"),
        cname_record("middle.test", "tail.test"),
    ];
    assert!(matches!(
        walk_response_with_grant(&deep, "query.test", &engine, &profile, None, 1),
        Verdict::Block {
            source: BlockSource::CnameDepthExceeded,
            ..
        }
    ));
}

#[test]
fn synthetic_edge_counts_toward_bounded_chain_depth() {
    let engine = FilterEngine::new();
    let profile = compiled_profile("");
    let records: Vec<_> = (0..16)
        .map(|i| cname_record(&format!("hop{i}.test"), &format!("hop{}.test", i + 1)))
        .collect();
    assert_eq!(
        walk_response_with_grant(&records[..1], "hop0.test", &engine, &profile, None, 1),
        Verdict::Allow,
        "the upstream-only walk fits one hop without the synthetic edge",
    );
    assert_eq!(
        walk_response_with_rewrite(
            &records[..1],
            "hop0.test",
            Some("original.test"),
            &engine,
            &profile,
            None,
            1
        ),
        Verdict::Block {
            offending: CompactString::new("hop1.test"),
            source: BlockSource::CnameDepthExceeded,
        },
        "the effective two-hop answer exceeds a one-hop budget",
    );
    assert_eq!(
        walk_response_with_rewrite(
            &records[..15],
            "hop0.test",
            Some("original.test"),
            &engine,
            &profile,
            None,
            16
        ),
        Verdict::Allow,
    );
    assert_eq!(
        walk_response_with_rewrite(
            &records,
            "hop0.test",
            Some("original.test"),
            &engine,
            &profile,
            None,
            16
        ),
        Verdict::Block {
            offending: CompactString::new("hop16.test"),
            source: BlockSource::CnameDepthExceeded,
        },
    );
    assert_eq!(
        walk_response_with_grant(&records, "hop0.test", &engine, &profile, None, 16),
        Verdict::Allow,
        "non-rewrite chain keeps its full sixteen-hop budget",
    );
}

#[test]
fn walk_response_with_rewrite_rejects_an_upstream_original_owner_cname() {
    let engine = FilterEngine::new();
    let profile = compiled_profile("");
    let walk = |records: &[Record]| {
        walk_response_with_rewrite(
            records,
            "target.test",
            Some("original.test"),
            &engine,
            &profile,
            None,
            16,
        )
    };
    let malformed = Verdict::Block {
        offending: CompactString::new("original.test"),
        source: BlockSource::CnameMalformed,
    };
    let conflict = [
        cname_record("original.test", "other.test"),
        cname_record("target.test", "clean.test"),
    ];
    let mixed = cname_record("OrIgInAl.TeSt", "other.test");
    let served = cname_record("target.test", "clean.test");
    for (label, records) in [
        ("conflict beside the bridge", conflict.to_vec()),
        (
            "self-loop at the original",
            vec![cname_record("original.test", "original.test")],
        ),
        ("mixed case, first", vec![mixed.clone(), served.clone()]),
        ("mixed case, last", vec![served.clone(), mixed]),
        (
            "identical copy of the bridge",
            vec![cname_record("original.test", "target.test")],
        ),
    ] {
        assert_eq!(walk(&records), malformed, "{label}");
    }

    assert_eq!(
        walk_response_with_grant(&conflict, "target.test", &engine, &profile, None, 16),
        Verdict::Allow,
        "without a rewrite there is no original name to protect"
    );
    assert_eq!(
        walk(&[cname_record("decoy.test", "original.test"), served]),
        Verdict::Allow,
        "a disjoint branch that only targets the original is not original-owned"
    );
}

#[test]
fn walk_response_with_grant_rejects_conflicting_qname_owner_in_either_order() {
    let engine = FilterEngine::new();
    let profile = compiled_profile("@@clean.test");
    let clean = cname_record("query.test", "clean.test");
    let blocked = cname_record("query.test", "blocked.test");

    for records in [[clean.clone(), blocked.clone()], [blocked, clean]] {
        assert_eq!(
            walk_response_with_grant(&records, "query.test", &engine, &profile, None, 16),
            Verdict::Block {
                offending: CompactString::new("query.test"),
                source: BlockSource::CnameMalformed,
            },
            "a conflicting owner is malformed regardless of wire order or grant"
        );
    }
}

#[test]
fn walk_response_with_grant_rejects_non_ascii_target() {
    let engine = FilterEngine::new();
    let profile = compiled_profile("");
    let non_ascii = Name::from_labels([&[0xff_u8][..], b"test".as_slice()]).unwrap();
    let records = [Record::from_rdata(
        Name::from_str("query.test").unwrap(),
        300,
        RData::CNAME(CNAME(non_ascii)),
    )];

    assert_eq!(
        walk_response_with_grant(&records, "query.test", &engine, &profile, None, 16),
        Verdict::Block {
            offending: CompactString::new("malformed-cname"),
            source: BlockSource::CnameMalformed,
        }
    );
}

/// [`compiled_profile`] subscribed to list bit 0, the list that
/// [`engine_blocking`] loads into `engine`.
fn compiled_profile_with_bit0(engine: &FilterEngine, content: &str) -> ResolvedProfile {
    let profile = compiled_profile(content);
    engine.fixture_subscribe(&profile.name, 1);
    profile
}

/// `h0.test → h1.test → …`, `hops` CNAME records in order.
fn hop_chain(hops: usize) -> Vec<Record> {
    (0..hops)
        .map(|i| cname_record(&format!("h{i}.test"), &format!("h{}.test", i + 1)))
        .collect()
}

/// The config check only warns about a depth above [`MAX_HOPS`], so both
/// walkers clamp it themselves. The serve walker keeps its hops in a fixed
/// array, and a prefetch walker with a larger limit would cache answers
/// that the serve path then refuses.
#[test]
fn serve_and_prefetch_stop_at_max_hops_for_a_larger_configured_depth() {
    let engine = FilterEngine::new();
    let profile = compiled_profile("");
    for configured in [MAX_HOPS, MAX_HOPS + 8] {
        let serve = |records: &[Record]| {
            walk_response_with_grant(records, "h0.test", &engine, &profile, None, configured)
        };
        let prefetch = |records: &[Record]| {
            crate::dns::handler::cname_chain_blocked(records, configured, |_| false)
        };

        let fits = hop_chain(MAX_HOPS);
        assert_eq!(serve(&fits), Verdict::Allow, "depth {configured}");
        assert_eq!(prefetch(&fits), None, "depth {configured}");

        // One hop too many, then more hops than the array has slots.
        for hops in [MAX_HOPS + 1, MAX_HOPS + 4] {
            let long = hop_chain(hops);
            let refused = CompactString::from(format!("h{}.test", MAX_HOPS + 1));
            assert_eq!(
                serve(&long),
                Verdict::Block {
                    offending: refused.clone(),
                    source: BlockSource::CnameDepthExceeded,
                },
                "depth {configured}, {hops} hops"
            );
            assert_eq!(
                prefetch(&long),
                Some(refused),
                "depth {configured}, {hops} hops"
            );
        }
    }
}

/// An answer section is a set, so the wire order of the links must change
/// neither a clean verdict nor a block at the tail.
#[test]
fn walk_response_with_grant_follows_three_hops_in_every_wire_order() {
    let links = [
        cname_record("query.test", "one.test"),
        cname_record("one.test", "two.test"),
        cname_record("two.test", "tail.test"),
    ];
    let clean = FilterEngine::new();
    let listed = engine_blocking(&["tail.test"]);
    let profile = compiled_profile_with_bit0(&listed, "");
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let records = order.map(|i: usize| links[i].clone());
        assert_eq!(
            walk_response_with_grant(&records, "query.test", &clean, &profile, None, 16),
            Verdict::Allow,
            "{order:?}"
        );
        assert_eq!(
            walk_response_with_grant(&records, "query.test", &listed, &profile, None, 16),
            Verdict::Block {
                offending: CompactString::new("tail.test"),
                source: BlockSource::List(0),
            },
            "{order:?}"
        );
    }
}

#[test]
fn walk_response_with_grant_blocks_a_list_hit_on_a_middle_hop() {
    let records = [
        cname_record("query.test", "evil.test"),
        cname_record("evil.test", "clean.test"),
    ];
    let engine = engine_blocking(&["evil.test"]);
    let profile = compiled_profile_with_bit0(&engine, "");
    assert_eq!(
        walk_response_with_grant(&records, "query.test", &engine, &profile, None, 16),
        Verdict::Block {
            offending: CompactString::new("evil.test"),
            source: BlockSource::List(0),
        }
    );
}

/// An allow rule that matches a target admits that target only. The walk
/// goes on, and a later target still needs a verdict of its own.
#[test]
fn walk_response_with_grant_allow_on_a_target_covers_only_that_target() {
    let records = [
        cname_record("query.test", "safe.test"),
        cname_record("safe.test", "evil.test"),
    ];
    let engine = engine_blocking(&["safe.test", "evil.test"]);
    let profile = compiled_profile_with_bit0(&engine, "@@safe.test");
    assert_eq!(
        walk_response_with_grant(&records[..1], "query.test", &engine, &profile, None, 16),
        Verdict::Allow,
        "control: the allow rule admits the listed target it names"
    );
    assert_eq!(
        walk_response_with_grant(&records, "query.test", &engine, &profile, None, 16),
        Verdict::Block {
            offending: CompactString::new("evil.test"),
            source: BlockSource::List(0),
        }
    );
}

#[test]
fn walk_response_with_grant_blocks_every_target_under_block_all() {
    let records = [cname_record("query.test", "anything.test")];
    let engine = FilterEngine::new();
    let profile = compiled_profile_with_default("", true);
    assert_eq!(
        walk_response_with_grant(&records, "query.test", &engine, &profile, None, 16),
        Verdict::Block {
            offending: CompactString::new("anything.test"),
            source: BlockSource::AdminBlock,
        }
    );
}

/// An upstream may answer in any letter case. The chain must still hold
/// together, the lookup must hit, and the name goes to the query log in
/// lowercase.
#[test]
fn walk_response_with_grant_normalises_upper_case_names() {
    // `Name::from_str` lowercases its input; `from_ascii` keeps the case.
    let upper = |alias: &str, target: &str| {
        Record::from_rdata(
            Name::from_ascii(alias).unwrap(),
            300,
            RData::CNAME(CNAME(Name::from_ascii(target).unwrap())),
        )
    };
    let records = [
        upper("QUERY.TEST", "MiDdLe.TeSt"),
        upper("mIdDlE.tEsT", "SUB.EVIL.TEST"),
    ];
    assert_eq!(records[0].name.to_ascii(), "QUERY.TEST", "fixture");
    let engine = engine_blocking(&["evil.test"]);
    let profile = compiled_profile_with_bit0(&engine, "");
    assert_eq!(
        walk_response_with_grant(&records, "query.test", &engine, &profile, None, 16),
        Verdict::Block {
            offending: CompactString::new("sub.evil.test"),
            source: BlockSource::List(0),
        }
    );
}

#[test]
fn walk_response_with_grant_skips_other_record_types_between_the_cnames() {
    let txt = Record::from_rdata(
        Name::from_str("middle.test").unwrap(),
        300,
        RData::TXT(TXT::try_new(std::iter::once(b"text".as_slice())).unwrap()),
    );
    let records = [
        a_record("query.test"),
        cname_record("query.test", "middle.test"),
        txt,
        a_record("middle.test"),
        cname_record("middle.test", "evil.test"),
        a_record("evil.test"),
    ];
    let engine = engine_blocking(&["evil.test"]);
    let profile = compiled_profile_with_bit0(&engine, "");
    let walk = |records: &[Record]| {
        walk_response_with_grant(records, "query.test", &engine, &profile, None, 16)
    };
    assert_eq!(
        walk(&records),
        Verdict::Block {
            offending: CompactString::new("evil.test"),
            source: BlockSource::List(0),
        }
    );
    assert_eq!(walk(&[]), Verdict::Allow, "empty answer");
    assert_eq!(
        walk(&[a_record("query.test")]),
        Verdict::Allow,
        "an answer without a CNAME has no chain to walk"
    );
}

/// The grant of the queried name beats a list hit on a target. The loop
/// and depth guards refuse a malformed answer, which no grant can admit.
#[test]
fn original_grant_passes_a_list_hit_but_not_the_loop_and_depth_guards() {
    let engine = engine_blocking(&["evil.test"]);
    let profile = compiled_profile_with_bit0(&engine, "@@h0.test");
    let grant = engine
        .evaluate_active_operator_policy("h0.test", &profile)
        .grant
        .expect("the allow rule on the queried name issues a grant");
    let walk = |records: &[Record], grant: Option<&RequestGrant<'_>>| {
        walk_response_with_grant(records, "h0.test", &engine, &profile, grant, 16)
    };

    let listed = [cname_record("h0.test", "evil.test")];
    assert_eq!(
        walk(&listed, None),
        Verdict::Block {
            offending: CompactString::new("evil.test"),
            source: BlockSource::List(0),
        },
        "control: without the grant the list hit blocks"
    );
    assert_eq!(walk(&listed, Some(&grant)), Verdict::Allow);

    let to_query = [
        cname_record("h0.test", "h1.test"),
        cname_record("h1.test", "h0.test"),
    ];
    let among_targets = [
        cname_record("h0.test", "h1.test"),
        cname_record("h1.test", "h2.test"),
        cname_record("h2.test", "h1.test"),
    ];
    for (records, offending, source) in [
        (&to_query[..], "h0.test", BlockSource::CnameLoop),
        (&among_targets[..], "h1.test", BlockSource::CnameLoop),
        (
            &hop_chain(MAX_HOPS + 1)[..],
            "h17.test",
            BlockSource::CnameDepthExceeded,
        ),
    ] {
        assert_eq!(
            walk(records, Some(&grant)),
            Verdict::Block {
                offending: CompactString::new(offending),
                source,
            }
        );
    }
}

/// `owner_matches` is the zero-alloc comparison the threading rests
/// on. It must be case-insensitive (DNS-0x20 randomises owner case) and
/// must not accept a prefix — `a` is not `a.b`.
#[test]
fn owner_matches_is_case_insensitive_and_not_a_prefix_match() {
    let owner = Name::from_str("A.ExAmPle.CoM.").unwrap();
    assert!(
        owner_matches(&owner, "a.example.com"),
        "DNS-0x20 case must not defeat the match"
    );
    assert!(
        !owner_matches(&owner, "a.example"),
        "a suffix-short domain must not match"
    );
    assert!(
        !owner_matches(&owner, "a.example.com.uk"),
        "a longer domain must not match"
    );
    assert!(
        !owner_matches(&owner, "b.example.com"),
        "a different label must not match"
    );
    assert!(
        !owner_matches(&owner, ""),
        "the empty domain must not match a 3-label owner"
    );
}

//! CNAME chain inspection.
//!
//! [`walk_response_with_grant`] follows the CNAME chain returned by upstream and
//! decides whether any hop in the chain matches the active profile's
//! filter (admin allow/deny, advanced rules, Tier 1 list bitmask). The
//! function is profile-aware and stack-only for loop detection up to a
//! 16-hop cap. The runtime walker normalises each target into a bounded DNS presentation
//! buffer and retains visited wire names by reference, so forwarded chains do
//! not allocate even when a target exceeds `CompactString`'s inline capacity.

use compact_str::CompactString;
use hickory_proto::rr::{Name, RData, Record, RecordType};

use super::engine::FilterEngine;
use crate::profiles::profile::ResolvedProfile;

/// Why a CNAME hop in the chain caused a block.
///
/// The dynamic variants ([`BlockSource::List`], [`BlockSource::Rule`])
/// carry their payload so no second filter probe is needed. The `List` bit
/// pins the per-list counter of a CNAME block. [`BlockSource::describe`]
/// renders the payload for `blocked_by` (`warden query`, `GET /api/query`),
/// whose probe `FilterEngine::evaluate_active_operator_policy` emits only
/// `List`, `CustomList` or `AdminBlock`. The
/// built-in variants ([`BlockSource::CnameLoop`],
/// [`BlockSource::CnameDepthExceeded`], [`BlockSource::CnameMalformed`]) are emitted by the walker
/// itself when the chain shape is the threat — neither hop sits in any
/// blocklist, but the chain is malformed (cycle) or unbounded
/// (depth cap exceeded).
///
/// Attribution is **authoritative**: the engine emits the `BlockSource`
/// in the same pass that decides the verdict, via
/// [`FilterEngine::evaluate_attributed`]. The walker passes the source
/// through unchanged — there is no second pass that re-walks the domain
/// to guess attribution after the fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockSource {
    /// Tier 1 blocklist (per-list bitmask) hit. The `u8` is the bit
    /// index of the list in the generation's bit assignment
    /// (`lists::source_key::SourceBitMap`).
    ///
    /// When a domain appears in more than one block-direction list, the
    /// engine reports **only the lowest set bit** of the matching mask
    /// (selected via `effective.trailing_zeros() as u8` inside
    /// [`super::engine::FilterEngine::evaluate_attributed`]). Other
    /// matching lists are dropped from attribution by design — the
    /// payload mirrors the Dashboard v2 `block_list_bit: Option<u8>`
    /// field shape, which carries a single bit. Future multi-list
    /// tracking would require a new variant that carries the full
    /// mask, NOT a wider payload on this variant.
    List(u8),
    /// A mounted V5 Custom List rule.  Unlike `List`, this is operator
    /// authored and carries its stable mount id rather than a corpus bit.
    CustomList(crate::config::schema::Id),
    /// Admin advanced rule (`||domain^`, `||*.suffix^`, `/regex/`,
    /// optionally `$important`) matched and chose to block. The string
    /// carries the rule pattern label (e.g. `"tracker.com"`,
    /// `"*.evil.com"`, `"/ad[0-9]+/"`).
    Rule(CompactString),
    /// Admin profile-level deny: either `block_all` engaged with no
    /// allow override, or a `||domain^`-form rule that landed in
    /// `deny_domains`.
    AdminBlock,
    /// CNAME chain contains a cycle (a target already visited in the
    /// same chain).
    CnameLoop,
    /// CNAME chain exceeded `max_depth` (typically
    /// `cache.cname_max_depth`, default 16).
    CnameDepthExceeded,
    /// CNAME chain cannot be represented safely, or has competing links for
    /// the same owner. These are malformed upstream data, not operator policy.
    CnameMalformed,
}

impl BlockSource {
    /// Stable string label for the CNAME-block debug trace and
    /// [`BlockSource::describe`].
    ///
    /// Only the static label is returned (no payload). Pinned in
    /// `tests/frozen_strings_s45_p1.rs` so a future variant rename
    /// cannot silently rewrite a downstream log schema.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            BlockSource::List(_) => "list",
            BlockSource::CustomList(_) => "custom_list",
            BlockSource::Rule(_) => "rule",
            BlockSource::AdminBlock => "admin_block",
            BlockSource::CnameLoop => "cname_loop",
            BlockSource::CnameDepthExceeded => "cname_depth_exceeded",
            BlockSource::CnameMalformed => "cname_malformed",
        }
    }

    /// Operator-facing attribution string for the on-demand query path
    /// (`warden query`, `GET /api/query`). Built on top of the
    /// schema-frozen [`BlockSource::label`]: the two payload-carrying
    /// variants append their detail (`list:<name>`, `rule:<pattern>`),
    /// the payload-less variants return the bare label (`admin_block`,
    /// `cname_loop`, `cname_depth_exceeded`). `labels` maps a Tier-1
    /// list bit to its catalog id; an unknown bit falls back to the
    /// bare index (`list:<bit>`). Off the hot path — allocates a
    /// `String`.
    #[must_use]
    pub fn describe(&self, labels: &[Option<String>]) -> String {
        match self {
            BlockSource::List(bit) => {
                let name = labels
                    .get(*bit as usize)
                    .and_then(|slot| slot.clone())
                    .unwrap_or_else(|| bit.to_string());
                format!("{}:{name}", self.label())
            }
            BlockSource::CustomList(id) => format!("{}:{}", self.label(), id.as_str()),
            BlockSource::Rule(pattern) => format!("{}:{pattern}", self.label()),
            BlockSource::AdminBlock
            | BlockSource::CnameLoop
            | BlockSource::CnameDepthExceeded
            | BlockSource::CnameMalformed => self.label().to_string(),
        }
    }
}

/// Outcome of a CNAME chain walk against a resolved profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Every CNAME hop forwarded; the upstream answer is safe to
    /// return to the client unchanged.
    Allow,
    /// One CNAME hop caused a block. `offending` is the case-normalised
    /// target name that triggered it (or, for
    /// [`BlockSource::CnameDepthExceeded`], the name of the hop that
    /// could not be followed). `source` records why.
    Block {
        offending: CompactString,
        source: BlockSource,
    },
}

/// Hard ceiling on the number of CNAME hops a chain walker will follow.
///
/// Callers may pass a smaller `max_depth`; every walker clamps to this
/// so the stack array stays bounded regardless of operator config
/// drift. RFC 1034 §5.2.2 recommends a much smaller chain limit
/// (typically 8); 16 is the project default in `cache.cname_max_depth`.
///
/// Crate-visible because the prefetch-path walker
/// ([`crate::dns::handler::cname_chain_blocked`]) must clamp to the
/// same number: the two paths disagreeing on the bound means the
/// prefetch path caches entries the serve path then refuses.
pub(crate) const MAX_HOPS: usize = 16;

/// Slots in the visited stack: one per hop target, at most [`MAX_HOPS`], and
/// one spare. The served name takes no slot: the walker compares each target
/// with it directly, which catches `A → B → A`.
const VISITED_CAPACITY: usize = MAX_HOPS + 1;

/// A record that is a usable CNAME link: CNAME by type **and** by rdata.
fn is_cname_link(rec: &Record) -> bool {
    rec.record_type() == RecordType::CNAME && matches!(rec.data, RData::CNAME(_))
}

/// Evaluate a synthetic CNAME target with the original-QNAME grant.
///
/// An operator rewrite is served as a `original CNAME target` bridge. Its
/// target is therefore subject to the same lattice as an upstream CNAME hop
/// before the cache or upstream can produce a plain A/AAAA response.
#[must_use]
pub(crate) fn evaluate_synthetic_cname_hop(
    target: &str,
    engine: &FilterEngine,
    profile: &ResolvedProfile,
    grant: Option<&crate::filter::operator_rules::RequestGrant<'_>>,
) -> Verdict {
    let Some(compiled) = profile.operator_rules.as_ref() else {
        return Verdict::Block {
            offending: CompactString::new("runtime-policy-missing"),
            source: BlockSource::AdminBlock,
        };
    };
    let (external, external_source) = engine.external_matches_attributed(target, profile);
    let decision = compiled
        .profile()
        .evaluate_target_with_grant(target, grant, external, true);
    if decision.verdict() == crate::filter::operator_rules::Verdict::Block {
        let source = decision
            .winning_rule()
            .map(|hit| BlockSource::CustomList(hit.origin().list_id().clone()))
            .or_else(|| {
                (external == crate::filter::operator_rules::ExternalMatches::Deny)
                    .then_some(external_source)
                    .flatten()
            })
            .unwrap_or(BlockSource::AdminBlock);
        return Verdict::Block {
            offending: CompactString::new(target),
            source,
        };
    }
    Verdict::Allow
}

/// Response walk using the original-QNAME grant captured before the
/// upstream request and is applied uniformly to every CNAME target. `qname`
/// is the normalised name actually served from this response (after a rewrite,
/// when one applies). It anchors the walk to that name's CNAME branch, so
/// unrelated CNAME records in the same answer cannot choose the branch being
/// inspected. Chain malformation is checked first and is never grantable.
#[must_use]
pub fn walk_response_with_grant(
    records: &[Record],
    qname: &str,
    engine: &FilterEngine,
    profile: &ResolvedProfile,
    grant: Option<&crate::filter::operator_rules::RequestGrant<'_>>,
    max_depth: usize,
) -> Verdict {
    walk_response_with_rewrite(records, qname, None, engine, profile, grant, max_depth)
}

/// Inspect the branch rooted at `qname` as served to `original` through a
/// synthetic rewrite edge. The edge consumes one hop and its original name
/// participates in cycle detection, independently of policy grants. Any
/// upstream CNAME owned by the original name is malformed, an identical copy
/// of the bridge included, and no grant applies.
#[must_use]
pub(crate) fn walk_response_with_rewrite(
    records: &[Record],
    qname: &str,
    original: Option<&str>,
    engine: &FilterEngine,
    profile: &ResolvedProfile,
    grant: Option<&crate::filter::operator_rules::RequestGrant<'_>>,
    max_depth: usize,
) -> Verdict {
    if profile.operator_rules.is_none() {
        return Verdict::Block {
            offending: CompactString::new("runtime-policy-missing"),
            source: BlockSource::AdminBlock,
        };
    }
    let cap = max_depth.min(MAX_HOPS);
    if original.is_some() && cap == 0 {
        return Verdict::Block {
            offending: CompactString::new(qname),
            source: BlockSource::CnameDepthExceeded,
        };
    }
    let cap = cap - usize::from(original.is_some());
    // References point into `records`, whose lifetime encloses this walk. This
    // avoids copying long targets to the heap only to detect a bounded cycle.
    let mut visited: [Option<&Name>; VISITED_CAPACITY] = std::array::from_fn(|_| None);
    let mut slots_used = 0usize;
    let mut hops = 0usize;
    // An answer section can contain unrelated CNAME branches. Only the branch
    // whose first owner is the name served for this request can affect its
    // verdict; choosing the answer-wide head would let a decoy branch hide it.
    let mut start = None;
    for record in records {
        if !is_cname_link(record) {
            continue;
        }
        // Upstream was asked for the target, so a CNAME at the original name
        // would sit beside the synthetic bridge: two CNAMEs at one owner.
        if let Some(o) = original.filter(|o| owner_matches(&record.name, o)) {
            return malformed_qname_verdict(o);
        }
        if !owner_matches(&record.name, qname) {
            continue;
        }
        if let Some(first) = start {
            if !cname_targets_match(first, record) {
                return malformed_qname_verdict(qname);
            }
        } else {
            start = Some(record);
        }
    }
    let Some(start) = start else {
        return Verdict::Allow;
    };
    let mut next_record = Some(start);
    while let Some(record) = next_record {
        let RData::CNAME(ref cname) = record.data else {
            break;
        };
        let target_name = &**cname;
        let mut target_buffer = [0_u8; MAX_NORMALIZED_NAME_LEN];
        let target = match normalize_target_name(target_name, &mut target_buffer) {
            Ok(target) => target,
            Err(()) => return malformed_name_verdict(target_name),
        };
        if hops >= cap {
            return Verdict::Block {
                offending: CompactString::new(target),
                source: BlockSource::CnameDepthExceeded,
            };
        }
        // Keep the served QNAME out of the visited stack: comparing it
        // directly catches `A → B → A`, while the wire-name references still
        // catch cycles wholly among response targets.
        if owner_matches(target_name, qname)
            || original.is_some_and(|name| owner_matches(target_name, name))
            || visited
                .iter()
                .take(slots_used)
                .flatten()
                .any(|seen| seen.eq_ignore_root(target_name))
        {
            return Verdict::Block {
                offending: CompactString::new(target),
                source: BlockSource::CnameLoop,
            };
        }

        // Reject a fork before the policy evaluator sees the target. A grant
        // can affect policy blocks, never malformed upstream data. Identical
        // CNAME RRs are harmless duplicates and use the first wire record.
        let mut following = None;
        for candidate in records {
            if !is_cname_link(candidate) || !candidate.name.eq_ignore_root(target_name) {
                continue;
            }
            if let Some(first) = following {
                if !cname_targets_match(first, candidate) {
                    return malformed_name_verdict(target_name);
                }
            } else {
                following = Some(candidate);
            }
        }

        if let Verdict::Block { offending, source } =
            evaluate_synthetic_cname_hop(target, engine, profile, grant)
        {
            return Verdict::Block { offending, source };
        }
        visited[slots_used] = Some(target_name);
        slots_used += 1;
        hops += 1;
        next_record = following;
    }
    Verdict::Allow
}

/// Largest absolute DNS name in presentation form, excluding the root dot.
/// Four maximal labels fit in 253 bytes once their three separators are added.
const MAX_NORMALIZED_NAME_LEN: usize = 253;

/// Convert a wire name to the lowercase dotted form accepted by the filter.
///
/// The output remains borrowed from `output`; callers must materialise it only
/// when returning a blocking verdict. DNS name labels are raw octets, whereas
/// the filter's domain interface is UTF-8 text, so non-ASCII, controls and an
/// embedded dot fail closed instead of being escaped into a different name.
fn normalize_target_name<'a>(
    name: &Name,
    output: &'a mut [u8; MAX_NORMALIZED_NAME_LEN],
) -> Result<&'a str, ()> {
    let mut length = 0usize;
    let mut labels = 0usize;
    for label in name.iter() {
        if label.is_empty() || label.len() > 63 {
            return Err(());
        }
        if labels != 0 {
            if length == output.len() {
                return Err(());
            }
            output[length] = b'.';
            length += 1;
        }
        for &byte in label {
            if !byte.is_ascii() || byte.is_ascii_control() || byte == b'.' {
                return Err(());
            }
            if length == output.len() {
                return Err(());
            }
            output[length] = byte.to_ascii_lowercase();
            length += 1;
        }
        labels += 1;
    }
    if labels == 0 {
        return Err(());
    }
    // Every accepted byte is ASCII, hence valid UTF-8; preserve the checked
    // conversion so this network-facing parser never relies on that invariant
    // being maintained by a future edit.
    std::str::from_utf8(&output[..length]).map_err(|_| ())
}

/// Compare two usable CNAME records' targets without presentation conversion.
fn cname_targets_match(left: &Record, right: &Record) -> bool {
    matches!(
        (&left.data, &right.data),
        (RData::CNAME(left), RData::CNAME(right)) if left.eq_ignore_root(right)
    )
}

/// Materialise a target only after the walker has decided to block.
fn malformed_name_verdict(name: &Name) -> Verdict {
    let mut output = [0_u8; MAX_NORMALIZED_NAME_LEN];
    let offending = normalize_target_name(name, &mut output)
        .map(CompactString::new)
        .unwrap_or_else(|()| CompactString::new("malformed-cname"));
    Verdict::Block {
        offending,
        source: BlockSource::CnameMalformed,
    }
}

/// The served QNAME is already normalised by the handler before this walker.
fn malformed_qname_verdict(qname: &str) -> Verdict {
    Verdict::Block {
        offending: CompactString::new(qname),
        source: BlockSource::CnameMalformed,
    }
}

/// Case-insensitive comparison of a record owner against an already-normalised
/// domain (lowercase, no trailing dot) — **without allocating**.
///
/// [`walk_response_with_grant`] runs on every cache hit, so materialising a `String` per
/// record per hop to compare owners would put an allocation on the hot path for
/// the sake of a comparison. Walking a [`Name`]'s label slices against the
/// string's dot-separated segments costs nothing.
fn owner_matches(name: &Name, domain: &str) -> bool {
    let mut rest = domain;
    for label in name.iter() {
        let (head, tail) = rest.split_once('.').unwrap_or((rest, ""));
        if head.len() != label.len() || !head.as_bytes().eq_ignore_ascii_case(label) {
            return false;
        }
        rest = tail;
    }
    // Every label consumed exactly one segment, and nothing is left over —
    // otherwise `a.b` would match the owner `a`.
    rest.is_empty()
}

#[cfg(test)]
mod tests;

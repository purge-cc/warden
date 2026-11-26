//! Restore a point as a new forward write: the images of the point merged
//! into the current tree, staged, journaled and applied like a plan, with
//! its own receipt. `[api]`, the cluster token hash, device owner and
//! notes, and owner labels keep their current values.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use sha2::{Digest, Sha256};
use toml::map::Map;
use toml::Value;

use super::diff::{member_diff, pack_diff, pack_line, pack_rules, MemberDiff, SectionTag};
use super::{
    entity_impact, ip_only_warnings, journal_error, setting_warnings, Approval, ApprovalGuard,
    Classify, DeviceOp, LocalDnsOp, PolicyOp, ScheduleOp, SecurityOp, SubnetOp, Tier, Workspace,
};
use crate::cli::commands::target::EntityClass;
use crate::config::audit::AuditWriter;
use crate::config::journal::{
    append_journal_intent, append_journal_refused, read_journal, JournalCursor, JournalIntent,
    JournalQuery, JournalReceipt,
};
use crate::config::loader::LoadedConfigV5;
use crate::config::policy_revision::{
    PolicyMemberKind as Kind, PolicyMemberState, PolicyRevisionInventory as Inventory,
    PolicyRevisionMember as Member, PolicyRevisionSnapshot,
};
use crate::config::policy_transaction::{
    self, BaseReceipt, MemberRole, Persistence, ReceiptStore, RestorePointState, UndoImage,
};
use crate::config::schema::{ClusterRole, ConfigV5, LabelKind, ScheduleTargetType};
use crate::config::write_lock::MigrationWriteLock;
use crate::ipc::protocol::{DevicePatch, TrackingPatch};
use crate::mcp::psl::suffix_warning;
use crate::operator_rules::{
    Actor, BatchRequest, ErrorCode, OperatorRulesError as Error, OperatorRulesService, Plan,
    Receipt, CONTRACT_VERSION,
};

/// A restore point: the actor and the request id of the write that left it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePoint {
    pub actor: String,
    pub request_id: String,
}

impl RestorePoint {
    /// The point as the journal and the refusals name it.
    pub fn line(&self) -> String {
        format!("restore point {} {}", self.actor, self.request_id)
    }
}

/// A restore request: the request id of the restore and its point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreRequest {
    pub request_id: String,
    pub point: RestorePoint,
}

/// A staged restore: its operator-rules plan, its tier, and what the
/// approval view shows of it.
#[derive(Debug, Clone, PartialEq)]
pub struct RestorePlan {
    point: RestorePoint,
    rules: Plan,
    tier: Tier,
    floor_reasons: Vec<&'static str>,
    pins: Pins,
    shown: Shown,
}

/// What an apply checks again: the digest of the point's images and of
/// the current `[api]` tables.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pins {
    images: String,
    api: String,
}

/// What the approval view shows of a restore.
#[derive(Debug, Clone, PartialEq)]
struct Shown {
    byte_exact: bool,
    diffs: Vec<MemberDiff>,
    conflicts: Vec<String>,
    omitted: Vec<String>,
}

/// The setting operations of a plan with the effect `before` to `after`,
/// for its `setting_warnings`: a local DNS add for each profile record the
/// restore puts in, then one operation of each setting kind it changes.
/// Each holds only what the warnings read: its kind, and the domain,
/// profile and subdomain match of a record.
fn setting_ops(before: &ConfigV5, after: &ConfigV5) -> Vec<PolicyOp> {
    // The settings types have no `PartialEq`.
    fn same<T: serde::Serialize>(a: &T, b: &T) -> bool {
        serde_json::to_value(a).ok() == serde_json::to_value(b).ok()
    }
    let mut ops = Vec::new();
    for (profile, row) in &after.profiles {
        let had = before.profiles.get(profile);
        let had = had.map_or(&[][..], |row| row.local_records.as_slice());
        for record in row
            .local_records
            .iter()
            .filter(|record| !had.contains(record))
        {
            ops.push(PolicyOp::LocalDns(LocalDnsOp::Add {
                domain: record.domain.clone(),
                record_type: String::new(),
                value: record.value.clone(),
                profile: Some(profile.clone()),
                match_subdomains: record.match_subdomains,
                ttl_secs: record.ttl_secs,
            }));
        }
    }
    if !same(&before.security, &after.security) {
        ops.push(PolicyOp::Security(SecurityOp::Set {
            key: String::new(),
            value: String::new(),
        }));
    }
    if !same(&before.tracking, &after.tracking) {
        ops.push(PolicyOp::Tracking(TrackingPatch::default()));
    }
    if before.subnets != after.subnets {
        ops.push(PolicyOp::Subnet(SubnetOp::Remove { id: String::new() }));
    }
    if before.schedules != after.schedules {
        ops.push(PolicyOp::Schedule(ScheduleOp::Remove { id: String::new() }));
    }
    ops
}

/// The `ip_only_warnings` of a plan with the effect `before` to `after`,
/// for each device the restore re-creates or gives another profile, groups
/// or opt-out.
fn device_warnings(before: &ConfigV5, after: &ConfigV5) -> Vec<String> {
    let moved = after.devices.iter().filter(|device| {
        let had = before.devices.iter().find(|had| had.id == device.id);
        had.is_none_or(|had| {
            (&had.profile, &had.groups, had.unfiltered)
                != (&device.profile, &device.groups, device.unfiltered)
        })
    });
    // ip_only_warnings reads only the name and that a profile is set; these
    // operations never leave this function, so none reaches a write.
    let update = |id: &str| DeviceOp::Update {
        name: id.to_owned(),
        patch: DevicePatch {
            profile: Some(String::new()),
            ..DevicePatch::default()
        },
    };
    let ops: Vec<PolicyOp> = moved
        .map(|device| PolicyOp::Device(update(device.id.as_str())))
        .collect();
    ip_only_warnings(&ops, after)
}

/// The warning of each rule the restore puts in a custom list that names
/// no registrable domain, as a plan that adds the rule gets it.
fn suffix_warnings(before: &LoadedConfigV5, after: &LoadedConfigV5) -> Vec<String> {
    let mut warnings = Vec::new();
    for (id, body) in after.pack_bodies.iter() {
        let had = before.pack_bodies.get(id);
        let had = had.map(|body| pack_rules(body)).unwrap_or_default();
        let added = pack_rules(body);
        let added = added.difference(&had);
        warnings.extend(added.filter_map(|rule| suffix_warning(id.as_str(), rule)));
    }
    warnings
}

/// One stage of a restore: the candidate inventory with its impacted
/// profiles and recipients, then the point's receipt, pins and view.
type Staged = (
    Inventory,
    BTreeSet<String>,
    BTreeSet<String>,
    BaseReceipt,
    Pins,
    Shown,
);

impl RestorePlan {
    /// Stages the restore of `request.point` on the current tree for
    /// `actor`, then composes its tier from the tier the journal recorded
    /// for the point and the tier `classify` gives its own diff.
    pub fn build(
        service: &OperatorRulesService,
        actor: &Actor,
        request: &RestoreRequest,
        classify: &Classify<'_>,
    ) -> Result<Self, Error> {
        Self::build_with(service, actor, request, classify, None)
    }

    /// [`Self::build`] that first runs `admit`, when given, on the tree
    /// the stage loads under the write lock, so an approval's guard refuses
    /// before the point is read.
    pub(crate) fn build_with(
        service: &OperatorRulesService,
        actor: &Actor,
        request: &RestoreRequest,
        classify: &Classify<'_>,
        admit: Option<&ApprovalGuard>,
    ) -> Result<Self, Error> {
        valid_text(&request.request_id, 128, "request_id")?;
        valid_text(&request.point.actor, 256, "point actor")?;
        valid_text(&request.point.request_id, 128, "point request_id")?;
        let mut staged = None;
        let batch = BatchRequest {
            contract_version: CONTRACT_VERSION,
            request_id: request.request_id.clone(),
            expected_config_revision: String::new(),
            operations: vec![],
            expected_plan_hash: None,
        };
        let (mut rules, (forward, warnings)) = service.plan_staged(
            &batch,
            |guard, receipts, snapshot, loaded| {
                if let Some(admit) = admit {
                    admit(loaded)?;
                }
                let (inventory, profiles, recipients, receipt, pins, shown) =
                    stage(guard, receipts, snapshot, loaded, &request.point, None)?;
                staged = Some((receipt, pins, shown));
                Ok((inventory, profiles, recipients))
            },
            |view| {
                let (before, after) = (&view.before.config, &view.after.config);
                // Without the cluster feature the section is inert.
                let primary = cfg!(feature = "cluster")
                    && before.cluster.enabled
                    && before.cluster.role == ClusterRole::Primary;
                // In the order a plan with the same effect gives them.
                let mut warnings = suffix_warnings(view.before, view.after);
                warnings.extend(device_warnings(before, after));
                warnings.extend(setting_warnings(&setting_ops(before, after), primary));
                (classify(view), warnings)
            },
        )?;
        // After the hash, as a plan's: the apply builds again without them.
        rules.warnings.extend(warnings);
        let (receipt, pins, shown) = staged.expect("a staged plan ran its stage");
        let security = shown
            .diffs
            .iter()
            .flat_map(|diff| &diff.sections)
            .any(|section| section.tag == Some(SectionTag::Security));
        let recorded = recorded_tier(service, &receipt);
        let conflict = !shown.conflicts.is_empty();
        let own = request.point.actor == actor.identity;
        let tier = restore_tier(recorded, forward, conflict, own).max(if security {
            Tier::Two
        } else {
            Tier::One
        });
        Ok(Self {
            point: request.point.clone(),
            rules,
            tier,
            floor_reasons: floor_reasons(recorded, conflict, own),
            pins,
            shown,
        })
    }

    pub fn point(&self) -> &RestorePoint {
        &self.point
    }

    /// The operator-rules plan: hash, touched members and impact.
    pub fn rules(&self) -> &Plan {
        &self.rules
    }

    pub fn tier(&self) -> Tier {
        self.tier
    }

    /// Why the restore needs the operator beyond what the classifier finds
    /// in its diff: a later change it discards, the tier recorded for the
    /// point, or a point of another actor.
    pub fn floor_reasons(&self) -> &[&'static str] {
        &self.floor_reasons
    }

    /// Whether every member goes back to the bytes of its image.
    pub fn byte_exact(&self) -> bool {
        self.shown.byte_exact
    }

    /// The section diff of every member the restore changes, from its
    /// current content.
    pub fn diffs(&self) -> &[MemberDiff] {
        &self.shown.diffs
    }

    /// The objects the point touched that changed after it: the restore
    /// discards those changes.
    pub fn conflicts(&self) -> &[String] {
        &self.shown.conflicts
    }

    /// The values the restore leaves out: the owner and notes of a device
    /// it re-creates.
    pub fn omitted(&self) -> &[String] {
        &self.shown.omitted
    }

    /// Whether `other`, a build of the same restore, shows what this one
    /// shows: point, tier and its floor reasons, diffs, conflicts,
    /// left-out values, impact and warnings. The plan hash, the pins and byte-exactness are left out:
    /// a later write outside what the restore touches changes them, not
    /// what the restore writes.
    pub fn shows_same(&self, other: &RestorePlan) -> bool {
        let (a, b) = (self, other);
        a.point == b.point
            && a.tier == b.tier
            && a.floor_reasons == b.floor_reasons
            && a.shown.diffs == b.shown.diffs
            && a.shown.conflicts == b.shown.conflicts
            && a.shown.omitted == b.shown.omitted
            && a.rules.impacted_profiles == b.rules.impacted_profiles
            && a.rules.impacted_recipients == b.rules.impacted_recipients
            && a.rules.warnings == b.rules.warnings
    }

    /// The transaction payload of an apply: the plan hash, the tier, the
    /// point and its images.
    fn binding(&self) -> Vec<u8> {
        let (hash, tier) = (&self.rules.plan_hash, self.tier as u8);
        let (actor, request_id) = (&self.point.actor, &self.point.request_id);
        let images = &self.pins.images;
        format!("warden/policy/restore/v1\0{hash}\0{tier}\0{actor}\0{request_id}\0{images}")
            .into_bytes()
    }
}

/// [`apply_with`] with no approval.
pub fn apply(
    service: &OperatorRulesService,
    actor: &Actor,
    plan: &RestorePlan,
    on_prepared: impl FnOnce(&Receipt),
) -> Result<Receipt, Error> {
    apply_with(service, actor, plan, None, on_prepared)
}

/// Apply `plan` for `actor` as a new forward write, journaled like a plan,
/// with the operator's `approval` when the restore has one. The point is
/// staged again under the write lock: an evicted point, other images,
/// another `[api]` or a newer tree refuse the apply. An approval's guard
/// reads the tree loaded there first, and the journal records the approver.
pub(crate) fn apply_with(
    service: &OperatorRulesService,
    actor: &Actor,
    plan: &RestorePlan,
    approval: Option<&Approval>,
    on_prepared: impl FnOnce(&Receipt),
) -> Result<Receipt, Error> {
    let mut request = plan.rules.request.clone();
    request.expected_plan_hash = Some(plan.rules.plan_hash.clone());
    let binding = plan.binding();
    let point = (plan.point.actor.as_str(), plan.point.request_id.as_str());
    let restage = |guard: &MigrationWriteLock,
                   receipts: &ReceiptStore,
                   snapshot: &PolicyRevisionSnapshot,
                   loaded: &LoadedConfigV5|
     -> Result<(Inventory, BTreeSet<String>, BTreeSet<String>), Error> {
        if let Some(approval) = approval {
            (approval.guard)(loaded)?;
        }
        let staged = stage(
            guard,
            receipts,
            snapshot,
            loaded,
            &plan.point,
            Some(&plan.pins),
        )?;
        Ok((staged.0, staged.1, staged.2))
    };
    // A replay journals nothing: its intent is already in the log.
    if service
        .operation_by_request(actor, &request.request_id)?
        .is_some()
    {
        return service.apply_staged(actor, &request, &binding, point, restage, on_prepared);
    }
    // With no approver, no stale check before the intent: the checks under
    // the lock name the point or `[api]` when they changed, and journal the
    // refusal. An approved restore already stale journals nothing, because
    // the approval builds it again.
    let approved = approval.is_some_and(|approval| approval.by.is_some());
    if approved && service.config_revision()? != request.expected_config_revision {
        return Err(Error::new(
            ErrorCode::RevisionConflict,
            "configuration changed; read and plan again",
        ));
    }
    let intent = JournalIntent {
        actor: actor.identity.clone(),
        request_id: request.request_id.clone(),
        credential_id: actor.identity.strip_prefix("mcp:").map(str::to_owned),
        tier: plan.tier as u8,
        approved_by: approval.and_then(|approval| approval.by.clone()),
        level: approval.map(|approval| approval.level.to_owned()),
        created_unix_seconds: unix_now(),
        operations: vec![plan.point.line()],
        inverse: Vec::new(),
        payload_hash: hex::encode(Sha256::digest(&binding)),
    };
    let audit = crate::cli::commands::audit::audit_log_path_for(&service.master);
    let writer = AuditWriter::open(audit)
        .and_then(|writer| append_journal_intent(&writer, &intent).map(|()| writer))
        .map_err(journal_error)?;
    let mut prepared = false;
    let result = service.apply_staged(actor, &request, &binding, point, restage, |receipt| {
        prepared = true;
        on_prepared(receipt);
    });
    if let Err(error) = &result {
        if !prepared {
            let reason = match error.code {
                ErrorCode::StorageUnavailable
                | ErrorCode::RecoveryRequired
                | ErrorCode::RecoveryConflict
                | ErrorCode::AdmissionRejected => error.code.as_str().to_owned(),
                code => format!("{}: {}", code.as_str(), error.message),
            };
            if let Err(journal) = append_journal_refused(&writer, &intent, &reason) {
                tracing::warn!(error = %journal, "could not journal a refused restore");
            }
        }
    }
    result
}

/// The tier of a restore: the stricter of the tier recorded for the point
/// and of its own diff scored as a forward plan, and tier 2 at least when a
/// later change touched what the point touched, when the recorded tier is
/// unknown, or when the point is another actor's.
pub(super) fn restore_tier(
    recorded: Option<Tier>,
    forward: Tier,
    conflict: bool,
    own: bool,
) -> Tier {
    let floor = if conflict || !own {
        Tier::Two
    } else {
        Tier::One
    };
    recorded.unwrap_or(Tier::Two).max(forward).max(floor)
}

/// The floor reason of a restore of another actor's point.
pub const ANOTHER_ACTOR: &str = "the point is another actor's change";
/// The floor reason of a restore whose point the journal does not hold
/// whole.
pub const MISSING_RECORD: &str = "the journal record of the point is missing or incomplete";
/// The floor reason of a restore that undoes later changes too.
pub const DISCARDS_LATER: &str = "the restore discards later changes";

/// Why [`restore_tier`] puts a restore at tier 2 or higher whatever its
/// own diff scores, one line per floor that holds.
fn floor_reasons(recorded: Option<Tier>, conflict: bool, own: bool) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    match recorded {
        None => reasons.push(MISSING_RECORD),
        Some(Tier::One) => {}
        Some(Tier::Two) => reasons.push("the point was recorded at tier 2"),
        Some(Tier::Three) => reasons.push("the point was recorded at tier 3"),
    }
    if conflict {
        reasons.push(DISCARDS_LATER);
    }
    if !own {
        reasons.push(ANOTHER_ACTOR);
    }
    reasons
}

/// The tier the journal recorded for the point of `receipt`; None when its
/// entry is missing or incomplete.
fn recorded_tier(service: &OperatorRulesService, receipt: &BaseReceipt) -> Option<Tier> {
    let log = crate::cli::commands::audit::audit_log_path_for(&service.master);
    // shortcut: one page from the receipt's second down holds the intent
    // unless 50 intents fall between it and its receipt; a miss only makes
    // the restore tier 2. Page further if the journal gets a key lookup.
    let query = JournalQuery {
        before: Some(JournalCursor {
            created_unix_seconds: receipt.created_unix_seconds.saturating_add(1),
            actor: String::new(),
            request_id: String::new(),
            payload_hash: String::new(),
        }),
        now_unix_seconds: unix_now(),
    };
    let live = [JournalReceipt {
        receipt: receipt.clone(),
        images_retained: true,
    }];
    let entry = read_journal(&log, &live, &query)
        .ok()?
        .entries
        .into_iter()
        .find(|entry| {
            entry.actor == receipt.actor
                && entry.request_id == receipt.request_id
                && entry.payload_hash == receipt.payload_hash
        })?;
    match (entry.complete, entry.tier) {
        (true, 1) => Some(Tier::One),
        (true, 2) => Some(Tier::Two),
        (true, 3) => Some(Tier::Three),
        _ => None,
    }
}

/// Stage the restore of `point` on `snapshot`. `pins`, at apply, are the
/// plan's: other images or another `[api]` refuse the stage.
fn stage(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    snapshot: &PolicyRevisionSnapshot,
    loaded: &LoadedConfigV5,
    point: &RestorePoint,
    pins: Option<&Pins>,
) -> Result<Staged, Error> {
    let name = point.line();
    let evicted = || {
        Error::new(
            ErrorCode::NotFound,
            format!("{name} was evicted: its images are gone, so it cannot be restored"),
        )
    };
    let state =
        policy_transaction::restore_point_state(guard, receipts, &point.actor, &point.request_id)
            .map_err(Error::storage)?;
    match state {
        RestorePointState::Retained => {}
        RestorePointState::Evicted => return Err(evicted()),
        RestorePointState::Gone => {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("{name} has no live receipt: it expired or never existed"),
            ))
        }
    }
    let undo = policy_transaction::undo_images(guard, receipts, &point.actor, &point.request_id)
        .map_err(Error::storage)?
        .ok_or_else(evicted)?;
    if undo.receipt.persistence != Persistence::Committed || undo.receipt.rollback_restored {
        return Err(Error::new(
            ErrorCode::ValidationFailed,
            format!("{name} committed no change, so there is nothing to restore"),
        ));
    }
    let (mut workspace, _) = Workspace::open(snapshot)?;
    let mut api = Sha256::new();
    for (path, (_, doc)) in workspace.before() {
        if let Some(table) = doc.get("api") {
            api.update(format!("{}\0{table}\0", path.display()));
        }
    }
    let current = Pins {
        images: images_digest(&undo.members),
        api: hex::encode(api.finalize()),
    };
    if let Some(pins) = pins {
        if pins.images != current.images {
            return Err(Error::new(
                ErrorCode::PlanConflict,
                format!("the images of {name} changed after the plan; plan the restore again"),
            ));
        }
        if pins.api != current.api {
            return Err(Error::new(
                ErrorCode::PlanConflict,
                "[api] changed after the plan; plan the restore again",
            ));
        }
    }

    let mut members: BTreeMap<PathBuf, Member> = snapshot
        .inventory()
        .members()
        .iter()
        .filter(|member| matches!(member.state(), PolicyMemberState::Present(_)))
        .map(|member| (member.path().to_path_buf(), member.clone()))
        .collect();
    let mut shown = Shown {
        byte_exact: true,
        diffs: vec![],
        conflicts: vec![],
        omitted: vec![],
    };
    let mut changed_packs = BTreeSet::new();
    let mut points = BTreeMap::new();
    for image in &undo.members {
        let path = PathBuf::from(&image.path);
        let now = members.get(&path).and_then(|member| match member.state() {
            PolicyMemberState::Present(bytes) => Some(bytes.as_slice()),
            PolicyMemberState::Absent => None,
        });
        let kind = members.get(&path).map_or(
            match image.role {
                MemberRole::Master => Kind::Master,
                MemberRole::Include => Kind::Include,
                MemberRole::Pack => Kind::Pack,
            },
            Member::kind,
        );
        let target = if kind == Kind::Pack {
            let (before, after) = (image.before.as_deref(), image.after.as_deref());
            let target = if now == after {
                image.before.clone()
            } else {
                shown.byte_exact = false;
                reverse_pack(&image.path, before, after, now, &mut shown.conflicts)?
            };
            if now != target.as_deref() {
                changed_packs.extend(path.file_stem().and_then(|s| s.to_str()).map(str::to_owned));
                let old = now.map(String::from_utf8_lossy);
                let new = target.as_deref().map(String::from_utf8_lossy);
                shown
                    .diffs
                    .extend(pack_diff(&image.path, old.as_deref(), new.as_deref()));
            }
            target
        } else {
            let target = reverse_member(image, now, &mut shown)?;
            let images = [&image.before, &image.after].map(|bytes| {
                let text = std::str::from_utf8(bytes.as_deref()?).ok()?;
                toml::from_str::<Value>(text).ok()
            });
            points.insert(path.clone(), images);
            match &target {
                Some((value, _)) => {
                    workspace.docs.insert(path.clone(), (kind, value.clone()));
                }
                None => {
                    workspace.docs.remove(&path);
                }
            }
            target.map(|(_, bytes)| bytes)
        };
        match target {
            Some(bytes) => {
                let member = Member::present(kind, path.clone(), bytes).map_err(Error::storage)?;
                members.insert(path, member);
            }
            None => {
                members.remove(&path);
            }
        }
    }
    let unseen = snapshot.revision().to_string() != undo.receipt.after_revision;
    membership_conflicts(&workspace, &points, unseen, &mut shown.conflicts);
    let inventory = Inventory::new(members.into_values().collect()).map_err(Error::storage)?;

    let (mut profiles, mut recipients) = entity_impact(&workspace);
    for (_, doc) in workspace.before().values().chain(workspace.docs.values()) {
        let all = doc.get("profiles").and_then(Value::as_table);
        for (id, profile) in all.into_iter().flatten() {
            let mounts = profile.get("custom_lists").and_then(Value::as_array);
            if mounts
                .into_iter()
                .flatten()
                .any(|mount| mount.as_str().is_some_and(|id| changed_packs.contains(id)))
            {
                profiles.insert(id.clone());
            }
        }
    }
    profile_recipients(&loaded.config, &profiles, &mut recipients);
    Ok((
        inventory,
        profiles,
        recipients,
        undo.receipt,
        current,
        shown,
    ))
}

/// A device id and a group id: a membership.
type Pair = (String, String);

/// The rows of section `class` of `doc`.
fn rows(doc: &Value, class: EntityClass) -> impl Iterator<Item = &Map<String, Value>> {
    let rows = doc.get(class.toml_key()).and_then(Value::as_array);
    rows.into_iter().flatten().filter_map(Value::as_table)
}

/// Whether `doc` holds row `id` of section `class`.
fn has_row(doc: &Value, class: EntityClass, id: &str) -> bool {
    rows(doc, class).any(|row| row.get("id").and_then(Value::as_str) == Some(id))
}

/// The memberships `docs` hold on either side: the `groups` of a device
/// row and the `devices` of a group row.
fn memberships<'a>(docs: impl IntoIterator<Item = &'a Value>) -> BTreeSet<Pair> {
    let mut pairs = BTreeSet::new();
    for doc in docs {
        for (class, field) in [
            (EntityClass::Devices, "groups"),
            (EntityClass::Groups, "devices"),
        ] {
            for row in rows(doc, class) {
                let Some(id) = row.get("id").and_then(Value::as_str) else {
                    continue;
                };
                let others = row
                    .get(field)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten();
                pairs.extend(others.filter_map(Value::as_str).map(|other| {
                    let (id, other) = (id.to_owned(), other.to_owned());
                    match class {
                        EntityClass::Devices => (id, other),
                        _ => (other, id),
                    }
                }));
            }
        }
    }
    pairs
}

/// Lists the group memberships the restore takes from the operator, each
/// a single fact whichever side holds it, as the profile lookup counts it:
/// a pair the point changed when it changed later, any other pair when the
/// restore changes whether the device is a member. `points` holds the
/// documents the point changed, before and after it; every other one
/// stands for itself at the point, unless the tree changed since
/// (`unseen`): then a pair with a row those documents did not hold at the
/// point, or one another document holds now, may have changed unseen, so
/// any change the restore makes to it is listed.
fn membership_conflicts(
    workspace: &Workspace,
    points: &BTreeMap<PathBuf, [Option<Value>; 2]>,
    unseen: bool,
    conflicts: &mut Vec<String>,
) {
    let current = workspace.before();
    let others = || {
        let others = current
            .iter()
            .filter(|(path, _)| !points.contains_key(*path));
        others.map(|(_, (_, doc))| doc)
    };
    let at = |side: usize| memberships(others().chain(points.values().flat_map(|doc| &doc[side])));
    let sets = [
        at(0),
        at(1),
        memberships(current.values().map(|(_, doc)| doc)),
        memberships(workspace.docs.values().map(|(_, doc)| doc)),
    ];
    let pairs: BTreeSet<&Pair> = sets.iter().flatten().collect();
    for pair in pairs {
        let (device, group) = pair;
        let [was, is, now, then] = sets.each_ref().map(|set| set.contains(pair));
        let known = |class: EntityClass, id: &str| {
            let mut images = points.values().flatten().flatten();
            images.any(|doc| has_row(doc, class, id))
                && !others().any(|doc| has_row(doc, class, id))
        };
        let unknown =
            unseen && !(known(EntityClass::Devices, device) && known(EntityClass::Groups, group));
        let later = if was != is { now != is } else { then != now };
        if later || (unknown && then != now) {
            let docs = workspace.docs.iter().chain(current);
            let mut holders = docs.filter(|(_, (_, doc))| has_row(doc, EntityClass::Groups, group));
            let path = holders
                .next()
                .map_or(workspace.master(), |(path, _)| path.as_path());
            conflicts.push(format!(
                "{}: groups {group} device {device}",
                path.display()
            ));
        }
    }
}

/// The digest of the images of a point, in journal order.
fn images_digest(members: &[UndoImage]) -> String {
    let mut digest = Sha256::new();
    for image in members {
        digest.update(format!(
            "{}\0{:?}\0{:?}\0",
            image.path, image.role, image.operation
        ));
        for bytes in [&image.before, &image.after] {
            match bytes {
                Some(bytes) => digest.update(Sha256::digest(bytes)),
                None => digest.update(b"absent"),
            }
        }
    }
    hex::encode(digest.finalize())
}

/// The target of one TOML member of the point, None to delete it, with its
/// document. Byte-exact when the member did not change after the point;
/// otherwise the field-level reverse. Records the diff and any conflict.
fn reverse_member(
    image: &UndoImage,
    now: Option<&[u8]>,
    shown: &mut Shown,
) -> Result<Option<(Value, Vec<u8>)>, Error> {
    let path = image.path.as_str();
    let parse = |bytes: Option<&[u8]>| -> Result<Map<String, Value>, Error> {
        let Some(bytes) = bytes else {
            return Ok(Map::new());
        };
        let text = std::str::from_utf8(bytes).ok();
        match text.map(toml::from_str::<Map<String, Value>>) {
            Some(Ok(doc)) => Ok(doc),
            _ => Err(Error::new(
                ErrorCode::ValidationFailed,
                format!("{path} does not parse as TOML, so the restore cannot merge it"),
            )),
        }
    };
    let before = parse(image.before.as_deref())?;
    let after = parse(image.after.as_deref())?;
    let current = parse(now)?;
    refuse_tier3(path, &before, &after)?;
    // A device the point deleted comes back without owner and notes.
    let devices = EntityClass::Devices.toml_key();
    let kept = keyed_rows(devices, after.get(devices)).unwrap_or_default();
    let deleted_with_owner = keyed_rows(devices, before.get(devices))
        .unwrap_or_default()
        .iter()
        .any(|(key, row)| {
            (row.contains_key("owner") || row.contains_key("notes"))
                && !kept.iter().any(|(other, _)| other == key)
        });
    let (target, bytes) = if now == image.after.as_deref() && !deleted_with_owner {
        (before, image.before.clone())
    } else {
        shown.byte_exact = false;
        let target = reverse(path, &before, &after, &current, shown)?;
        let bytes = if image.before.is_none() && target.is_empty() {
            None
        } else if now.is_some() && target == current {
            now.map(<[u8]>::to_vec)
        } else {
            let text = now.and_then(|bytes| std::str::from_utf8(bytes).ok());
            let value = Value::Table(target.clone());
            let rendered = crate::config::toml_write::render_preserving(text.unwrap_or(""), &value)
                .map_err(Error::storage)?;
            Some(rendered.into_bytes())
        };
        (target, bytes)
    };
    let old = now.is_some().then_some(Value::Table(current));
    let new = bytes.is_some().then_some(Value::Table(target));
    shown
        .diffs
        .extend(member_diff(path, old.as_ref(), new.as_ref()));
    Ok(new.zip(bytes))
}

/// Refuses a point whose own change touched `[api]`, the cluster token
/// hash, an owner label, or the owner or notes of a device it kept or
/// added, naming what it touched.
fn refuse_tier3(
    path: &str,
    before: &Map<String, Value>,
    after: &Map<String, Value>,
) -> Result<(), Error> {
    let refuse = |what: String| {
        Err(Error::new(
            ErrorCode::ValidationFailed,
            format!("the point changed {what} in {path}; a restore never writes it"),
        ))
    };
    if before.get("api") != after.get("api") {
        return refuse("[api]".into());
    }
    let token = |doc: &Map<String, Value>| {
        let cluster = doc.get("cluster");
        cluster
            .and_then(|cluster| cluster.get("token_hash"))
            .cloned()
    };
    if token(before) != token(after) {
        return refuse("[cluster] token_hash".into());
    }
    for class in [EntityClass::Devices, EntityClass::Labels] {
        let key = class.toml_key();
        if before.get(key) == after.get(key) {
            continue;
        }
        let (Some(old), Some(new)) = (
            keyed_rows(key, before.get(key)),
            keyed_rows(key, after.get(key)),
        ) else {
            return Err(Error::new(
                ErrorCode::ValidationFailed,
                format!("{path}: [[{key}]] rows lack a unique id, so a restore cannot keep their tier-3 fields"),
            ));
        };
        if class == EntityClass::Labels {
            if owners(&old) != owners(&new) {
                return refuse("an owner label".into());
            }
            continue;
        }
        // A device the point deleted is not checked: it comes back without
        // its owner and notes.
        for (key, row) in &new {
            let was = old.iter().find(|(other, _)| other == key);
            for field in ["owner", "notes"] {
                if was.and_then(|(_, was)| was.get(field)) != row.get(field) {
                    return refuse(format!("the {field} of device {}", key.1));
                }
            }
        }
    }
    Ok(())
}

/// The owner label rows of `rows`.
fn owners<'a>(rows: &[(RowKey, &'a Map<String, Value>)]) -> Vec<&'a Map<String, Value>> {
    let owner = Some(LabelKind::Owner.as_str());
    let rows = rows
        .iter()
        .filter(|((kind, _), _)| kind.as_deref() == owner);
    rows.map(|(_, row)| *row).collect()
}

/// The field-level reverse of one document: every top-level object the
/// point changed goes back to `before`, the rest keeps `current`, and
/// `[api]` always keeps `current`. An id-keyed array reverses row by row
/// and any other table key by key, each row and nested table field by
/// field. Records the objects changed after the point as conflicts, and
/// the devices re-created without owner and notes.
fn reverse(
    path: &str,
    before: &Map<String, Value>,
    after: &Map<String, Value>,
    current: &Map<String, Value>,
    shown: &mut Shown,
) -> Result<Map<String, Value>, Error> {
    let mut target = current.clone();
    let keys: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    for key in keys {
        let (old, new, now) = (before.get(key), after.get(key), current.get(key));
        if key == "api" || old == new {
            continue;
        }
        let merged = match (
            keyed_rows(key, old),
            keyed_rows(key, new),
            keyed_rows(key, now),
        ) {
            (Some(old), Some(new), Some(now)) => {
                let rows = reverse_rows(path, key, &old, &new, &now, shown)?;
                (!rows.is_empty() || before.contains_key(key)).then_some(Value::Array(rows))
            }
            _ => match (tables(old), tables(new), tables(now)) {
                (Some(old_map), Some(new_map), Some(now_map)) => {
                    let empty = Map::new();
                    let (old_map, new_map) = (old_map.unwrap_or(&empty), new_map.unwrap_or(&empty));
                    let mut table = now_map.cloned().unwrap_or_default();
                    for name in reverse_fields(old_map, new_map, &mut table) {
                        shown.conflicts.push(format!("{path}: {key}.{name}"));
                    }
                    (!table.is_empty() || old.is_some()).then_some(Value::Table(table))
                }
                _ => {
                    if now != new && now != old {
                        shown.conflicts.push(format!("{path}: {key}"));
                    }
                    old.cloned()
                }
            },
        };
        match merged {
            Some(value) => target.insert(key.clone(), value),
            None => target.remove(key),
        };
    }
    Ok(target)
}

/// A table value as its map, an absent value as an empty one; None for any
/// other value.
fn tables(value: Option<&Value>) -> Option<Option<&Map<String, Value>>> {
    match value {
        None => Some(None),
        Some(Value::Table(map)) => Some(Some(map)),
        Some(_) => None,
    }
}

/// The fields of `now` the point changed from `was` to `is` set back, a
/// nested table field by field, an array [`element_key`] keys element by
/// element and any other value whole; every other field keeps its current
/// value. Returns the changed fields that now hold a third value, the
/// later changes the reverse discards.
fn reverse_fields<'a>(
    was: &'a Map<String, Value>,
    is: &'a Map<String, Value>,
    now: &mut Map<String, Value>,
) -> Vec<&'a String> {
    let fields: BTreeSet<&String> = was.keys().chain(is.keys()).collect();
    let mut later = vec![];
    for field in fields {
        let (old, new) = (was.get(field), is.get(field));
        if old == new {
            continue;
        }
        if let (Some(Value::Table(old)), Some(Value::Table(new)), Some(Value::Table(cur))) =
            (old, new, now.get_mut(field))
        {
            if !reverse_fields(old, new, cur).is_empty() {
                later.push(field);
            }
            continue;
        }
        let cur = now.get(field);
        let by_element = element_key(field)
            .and_then(|key| reverse_elements(items(old)?, items(new)?, items(cur)?, key));
        if let Some((back, discards)) = by_element {
            if discards {
                later.push(field);
            }
            if items(cur) != Some(&back[..]) {
                if old.is_none() && back.is_empty() {
                    now.remove(field);
                } else {
                    now.insert(field.clone(), Value::Array(back));
                }
            }
            continue;
        }
        if cur != new && cur != old {
            later.push(field);
        }
        match old {
            Some(value) => now.insert(field.clone(), value.clone()),
            None => now.remove(field),
        };
    }
    later
}

/// The elements of an array value, none for an absent one; None for any
/// other value.
fn items(value: Option<&Value>) -> Option<&[Value]> {
    match value {
        None => Some(&[]),
        Some(Value::Array(items)) => Some(items),
        Some(_) => None,
    }
}

/// What finds an element of an array: an id, a record's name and type, or
/// a rewrite's source and subdomain flag.
type ElementKey = (String, String, bool);

/// The key of an element of the array field `field`, for the arrays a
/// restore reverses element by element: the ids of mounts and memberships,
/// whose order no lookup reads, a record by its canonical name and its
/// type, and a rewrite by its canonical source and its subdomain flag, the
/// keys the validator keeps unique. None for any other field: it goes back
/// whole.
fn element_key(field: &str) -> Option<fn(&Value) -> Option<ElementKey>> {
    fn name(row: &Map<String, Value>, field: &str) -> Option<String> {
        let name = row.get(field)?.as_str()?;
        Some(crate::config::validator::canonicalize_domain(name))
    }
    match field {
        "custom_lists" | "groups" | "devices" => {
            Some(|item| Some((item.as_str()?.into(), String::new(), false)))
        }
        "local_records" | "records" => Some(|item| {
            let row = item.as_table()?;
            let kind = row.get("type")?.as_str()?;
            Some((name(row, "domain")?, kind.into(), false))
        }),
        "rewrite_rules" => Some(|item| {
            let row = item.as_table()?;
            let flag = row.get("match_subdomains").and_then(Value::as_bool);
            Some((name(row, "from")?, String::new(), flag.unwrap_or_default()))
        }),
        _ => None,
    }
}

/// The elements of `now` with the ones the point added dropped and the
/// ones it removed or changed set back, each found by `key`; every other
/// element keeps its current value and place, and one put back goes at the
/// end. True when an element the point touched now holds a third value.
/// None when an element has no key or a key repeats.
fn reverse_elements(
    was: &[Value],
    is: &[Value],
    now: &[Value],
    key: fn(&Value) -> Option<ElementKey>,
) -> Option<(Vec<Value>, bool)> {
    fn keyed(
        items: &[Value],
        key: fn(&Value) -> Option<ElementKey>,
    ) -> Option<BTreeMap<ElementKey, &Value>> {
        let mut map = BTreeMap::new();
        for item in items {
            if map.insert(key(item)?, item).is_some() {
                return None;
            }
        }
        Some(map)
    }
    let (old, new, cur) = (keyed(was, key)?, keyed(is, key)?, keyed(now, key)?);
    let touched = |id: &ElementKey| old.get(id) != new.get(id);
    let (mut back, mut discards) = (vec![], false);
    for item in now {
        let id = key(item)?;
        if !touched(&id) {
            back.push(item.clone());
            continue;
        }
        discards |= new.get(&id) != Some(&item) && old.get(&id) != Some(&item);
        if let Some(before) = old.get(&id) {
            back.push((*before).clone());
        }
    }
    for item in was {
        let id = key(item)?;
        if touched(&id) && !cur.contains_key(&id) {
            discards |= new.contains_key(&id);
            back.push(item.clone());
        }
    }
    Some((back, discards))
}

/// The row-by-row reverse of the id-keyed array `section`: current rows in
/// their order, each one the point changed reversed field by field, each
/// one it added dropped and each one it deleted re-created from its before
/// value, then the touched rows only `before` holds, re-created. Refuses
/// to drop a device that holds an owner or notes.
fn reverse_rows(
    path: &str,
    section: &str,
    before: &[(RowKey, &Map<String, Value>)],
    after: &[(RowKey, &Map<String, Value>)],
    current: &[(RowKey, &Map<String, Value>)],
    shown: &mut Shown,
) -> Result<Vec<Value>, Error> {
    let devices = section == EntityClass::Devices.toml_key();
    let find = |rows: &[(RowKey, &Map<String, Value>)], key: &RowKey| {
        rows.iter()
            .find(|(other, _)| other == key)
            .map(|(_, row)| (*row).clone())
    };
    // A device's owner and notes stay current, so they never conflict.
    let policy = |row: Option<Map<String, Value>>| {
        row.map(|mut row| {
            if devices {
                row.remove("owner");
                row.remove("notes");
            }
            row
        })
    };
    let touched = |key: &RowKey| find(before, key) != find(after, key);
    let mut rows = vec![];
    for (key, row) in current {
        if !touched(key) {
            rows.push(Value::Table((*row).clone()));
            continue;
        }
        let (was, is) = (policy(find(before, key)), policy(find(after, key)));
        if let (Some(was), Some(is)) = (&was, &is) {
            // Owner and notes are not in `was` or `is`, so they stay current.
            let mut restored = (*row).clone();
            if !reverse_fields(was, is, &mut restored).is_empty() {
                shown.conflicts.push(format!("{path}: {section} {}", key.1));
            }
            rows.push(Value::Table(restored));
            continue;
        }
        // A row already back at its before value discards nothing, as in
        // every arm of `reverse`.
        let now = policy(Some((*row).clone()));
        if now != is && now != was {
            shown.conflicts.push(format!("{path}: {section} {}", key.1));
        }
        let Some(mut restored) = was else {
            // The point added the device: its owner and notes came later.
            let held = ["owner", "notes"]
                .into_iter()
                .find(|field| devices && row.contains_key(*field));
            if let Some(field) = held {
                return Err(Error::new(
                    ErrorCode::ValidationFailed,
                    format!(
                        "the restore would remove device {} and the {field} set after the point in {path}; a restore never writes it",
                        key.1
                    ),
                ));
            }
            continue;
        };
        for field in ["owner", "notes"].into_iter().filter(|_| devices) {
            if let Some(value) = row.get(field) {
                restored.insert(field.into(), value.clone());
            }
        }
        rows.push(Value::Table(restored));
    }
    for (key, row) in before {
        if !touched(key) || current.iter().any(|(other, _)| other == key) {
            continue;
        }
        if find(after, key).is_some() {
            shown.conflicts.push(format!("{path}: {section} {}", key.1));
        }
        let restored = policy(Some((*row).clone())).unwrap_or_default();
        if devices && restored.len() != row.len() {
            shown
                .omitted
                .push(format!("{path}: device {}: owner and notes", key.1));
        }
        rows.push(Value::Table(restored));
    }
    // A row the point added that a later change removed is back at its
    // before value: it stays removed, with no conflict.
    Ok(rows)
}

/// The rule-by-rule reverse of a pack, None to delete it: the lines the
/// point added go, the lines it removed come back at the end, and every
/// other current line stays. A pack the point created goes whole. A line
/// the point touched is now either as the point left it or back as it was
/// before, so it is never a conflict. Records as conflicts a pack deleted
/// after the point that the restore writes again, and for a pack it
/// created the lines added after it, or the pack when a later byte change
/// adds no line.
fn reverse_pack(
    path: &str,
    before: Option<&[u8]>,
    after: Option<&[u8]>,
    now: Option<&[u8]>,
    conflicts: &mut Vec<String>,
) -> Result<Option<Vec<u8>>, Error> {
    fn text<'a>(path: &str, bytes: Option<&'a [u8]>) -> Result<&'a str, Error> {
        std::str::from_utf8(bytes.unwrap_or_default()).map_err(|_| {
            Error::new(
                ErrorCode::ValidationFailed,
                format!("{path} is not UTF-8 text, so the restore cannot merge it"),
            )
        })
    }
    let (old, new, current) = (text(path, before)?, text(path, after)?, text(path, now)?);
    let (old_rules, new_rules, now_rules) = (pack_rules(old), pack_rules(new), pack_rules(current));
    let added: BTreeSet<&str> = new_rules.difference(&old_rules).copied().collect();
    let removed: BTreeSet<&str> = old_rules.difference(&new_rules).copied().collect();
    if before.is_none() {
        // The rule is agent text: quoted, it cannot pass for the words
        // around it.
        let quoted = |line: &&str| format!("{path}: rule {}", serde_json::json!(line));
        let listed = conflicts.len();
        conflicts.extend(now_rules.difference(&new_rules).map(quoted));
        // Any later byte goes with the pack, a blank line or a new order
        // too; an empty pack holds nothing to discard, as no pack before.
        let later = now.is_some_and(|bytes| !bytes.is_empty() && Some(bytes) != after);
        if later && conflicts.len() == listed {
            conflicts.push(path.into());
        }
        return Ok(None);
    }
    if now.is_none() {
        conflicts.push(format!("{path}: deleted"));
    }
    let kept = current.split_inclusive('\n');
    let mut target: String = kept.filter(|raw| !added.contains(pack_line(raw))).collect();
    if !target.is_empty() && !target.ends_with('\n') {
        target.push('\n');
    }
    let mut back = BTreeSet::new();
    for line in old.split_inclusive('\n').map(pack_line) {
        if removed.contains(line) && !now_rules.contains(line) && back.insert(line) {
            target.push_str(line);
            target.push('\n');
        }
    }
    Ok(Some(target.into_bytes()))
}

/// The key of a row: its label kind for `[[labels]]`, and its id.
type RowKey = (Option<String>, String);

/// The rows of an id-keyed array section in order, with their keys; no
/// rows for an absent section. None for any other value, a row without an
/// id, or an id that repeats.
fn keyed_rows<'a>(
    section: &str,
    value: Option<&'a Value>,
) -> Option<Vec<(RowKey, &'a Map<String, Value>)>> {
    let items = match value {
        None => return Some(vec![]),
        Some(Value::Array(items)) => items,
        Some(_) => return None,
    };
    let labels = section == EntityClass::Labels.toml_key();
    let mut seen = BTreeSet::new();
    items
        .iter()
        .map(|item| {
            let row = item.as_table()?;
            let id = row.get("id")?.as_str()?.to_string();
            let kind = if labels {
                Some(row.get("kind")?.as_str()?.to_string())
            } else {
                None
            };
            seen.insert((kind.clone(), id.clone()))
                .then_some(((kind, id), row))
        })
        .collect()
}

/// Adds the recipients of the impacted `profiles`, as an operator-rules
/// plan names them.
// shortcut: a copy of the recipient scan of plan::build; share one when
// plan.rs opens for edits.
fn profile_recipients(
    config: &ConfigV5,
    profiles: &BTreeSet<String>,
    recipients: &mut BTreeSet<String>,
) {
    let group_devices = |group: &str, recipients: &mut BTreeSet<String>| {
        for found in config
            .groups
            .iter()
            .filter(|found| found.id.as_str() == group)
        {
            recipients.extend(found.devices.iter().map(|id| format!("device:{id}")));
        }
        let members = config.devices.iter();
        let members = members.filter(|device| device.groups.iter().any(|id| id.as_str() == group));
        recipients.extend(members.map(|device| format!("device:{}", device.id)));
    };
    for device in &config.devices {
        if device
            .profile
            .as_ref()
            .is_some_and(|id| profiles.contains(id.as_str()))
        {
            recipients.insert(format!("device:{}", device.id));
        }
    }
    for group in &config.groups {
        if profiles.contains(group.profile.as_str()) {
            recipients.insert(format!("group:{}", group.id));
            group_devices(group.id.as_str(), recipients);
        }
    }
    for subnet in &config.subnets {
        if profiles.contains(subnet.profile.as_str()) {
            recipients.insert(format!("subnet:{}", subnet.id));
        }
    }
    for schedule in &config.schedules {
        if profiles.contains(schedule.profile.as_str()) {
            recipients.insert(format!("schedule:{}", schedule.id));
            match schedule.target_type {
                ScheduleTargetType::Device => {
                    recipients.insert(format!("device:{}", schedule.target_id));
                }
                ScheduleTargetType::Group => {
                    recipients.insert(format!("group:{}", schedule.target_id));
                    group_devices(schedule.target_id.as_str(), recipients);
                }
            }
        }
    }
    let default = config.server.default_profile.as_ref();
    if default.is_some_and(|id| profiles.contains(id.as_str())) {
        recipients.insert("default:unknown-clients".into());
    }
}

/// Refuses an empty, overlong or terminal-unsafe `value`.
fn valid_text(value: &str, max: usize, name: &str) -> Result<(), Error> {
    if value.is_empty() || value.len() > max || crate::tui::text::terminal_safe(value) != value {
        return Err(Error::new(
            ErrorCode::InvalidRequest,
            format!("{name} must contain 1–{max} non-control bytes"),
        ));
    }
    Ok(())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    use super::super::diff::Change;
    use super::*;

    /// A field name and the change made to it.
    type Edit = (&'static str, fn(&mut RestorePlan));

    fn plan() -> RestorePlan {
        let request = BatchRequest {
            contract_version: CONTRACT_VERSION,
            request_id: "undo".into(),
            expected_config_revision: "base".into(),
            operations: Vec::new(),
            expected_plan_hash: None,
        };
        RestorePlan {
            point: RestorePoint {
                actor: "mcp:cred-a".into(),
                request_id: "local".into(),
            },
            rules: Plan {
                contract_version: CONTRACT_VERSION,
                planner_version: 1,
                request,
                base_config_revision: "base".into(),
                candidate_config_revision: "candidate".into(),
                base_operator_policy_hash: "base-hash".into(),
                candidate_operator_policy_hash: "candidate-hash".into(),
                semantic_diff: Default::default(),
                plan_hash: "plan-hash".into(),
                changed: true,
                touched_members: vec!["config.toml".into()],
                impacted_profiles: vec!["kids".into()],
                impacted_recipients: vec!["profile:kids".into()],
                pack_bytes_after: 0,
                rules_after: 0,
                warnings: vec!["a warning".into()],
                required_capabilities: Vec::new(),
            },
            tier: Tier::Two,
            floor_reasons: vec!["a floor"],
            pins: Pins {
                images: "images".into(),
                api: "api".into(),
            },
            shown: Shown {
                byte_exact: true,
                diffs: vec![MemberDiff {
                    path: "config.toml".into(),
                    change: Change::Changed,
                    sections: Vec::new(),
                }],
                conflicts: vec!["a conflict".into()],
                omitted: vec!["an omitted value".into()],
            },
        }
    }

    #[test]
    fn shows_same_compares_what_the_approval_view_shows() {
        let built = plan();
        let changes: [Edit; 9] = [
            ("point", |p| p.point.request_id = "other".into()),
            ("tier", |p| p.tier = Tier::One),
            ("floor reasons", |p| p.floor_reasons.clear()),
            ("diffs", |p| p.shown.diffs[0].change = Change::Added),
            ("conflicts", |p| p.shown.conflicts.clear()),
            ("omitted", |p| p.shown.omitted.push("more".into())),
            ("profiles", |p| p.rules.impacted_profiles.clear()),
            ("recipients", |p| p.rules.impacted_recipients.clear()),
            ("warnings", |p| p.rules.warnings.clear()),
        ];
        for (field, change) in changes {
            let mut other = built.clone();
            change(&mut other);
            assert!(!built.shows_same(&other), "{field}");
        }
        let left_out: [Edit; 4] = [
            ("plan hash", |p| p.rules.plan_hash = "other-hash".into()),
            ("images", |p| p.pins.images = "other-images".into()),
            ("api", |p| p.pins.api = "other-api".into()),
            ("byte exact", |p| p.shown.byte_exact = false),
        ];
        for (field, change) in left_out {
            let mut other = built.clone();
            change(&mut other);
            assert!(built.shows_same(&other), "{field}");
        }
    }

    /// A restore warns of the settings it puts back as a plan with the same
    /// effect does, and after the hash: the restore still applies.
    #[test]
    fn a_restore_carries_the_setting_warnings_of_a_plan_with_its_effect() {
        use super::super::tests::applied;
        use super::super::{PolicyPlan, PolicyRequest};
        use crate::operator_rules::{PersistenceState, TransportLimits};

        const SETTINGS: &str = "schema_version = 5\n[upstream]\nservers = [\"192.0.2.1:53\"]\n\
                                [server]\ndefault_profile = \"household\"\n\
                                [profiles.household]\ndisplay_name = \"Household\"\nlists = {}\n\
                                [profiles.kids]\ndisplay_name = \"Kids\"\nlists = {}\n\
                                [security.rrl]\nresponses_per_second = 10\n\
                                [tracking]\nquery_log_enabled = true\n";
        let temp = tempfile::tempdir().unwrap();
        let master = temp.path().join("config.toml");
        std::fs::write(&master, SETTINGS).unwrap();
        let service = OperatorRulesService::new(master);
        let add = PolicyOp::LocalDns(LocalDnsOp::Add {
            domain: "nas.home".into(),
            record_type: "A".into(),
            value: "192.0.2.5".into(),
            profile: Some("kids".into()),
            match_subdomains: false,
            ttl_secs: None,
        });
        let settings = |rate: &str, log: bool| {
            [
                PolicyOp::Security(SecurityOp::Set {
                    key: "rrl.responses_per_second".into(),
                    value: rate.into(),
                }),
                PolicyOp::Tracking(TrackingPatch {
                    query_log_enabled: Some(log),
                    ..TrackingPatch::default()
                }),
            ]
        };
        applied(&service, "add", vec![add.clone()]);
        let remove = PolicyOp::LocalDns(LocalDnsOp::Remove {
            domain: "nas.home".into(),
            profile: Some("kids".into()),
            record_type: None,
        });
        let mut change = vec![remove];
        change.extend(settings("20", false));
        applied(&service, "change", change);

        let actor = Actor {
            identity: "mcp:cred-1".into(),
            origin: "mcp".into(),
        };
        let request = RestoreRequest {
            request_id: "undo".into(),
            point: RestorePoint {
                actor: actor.identity.clone(),
                request_id: "change".into(),
            },
        };
        let one = |_: &super::super::PlanView<'_>| Tier::One;
        let restore = RestorePlan::build(&service, &actor, &request, &one).unwrap();
        let mut same = vec![add];
        same.extend(settings("10", true));
        let request = PolicyRequest {
            request_id: "same".into(),
            expected_config_revision: service.config_revision().unwrap(),
            operations: same,
        };
        let plan = PolicyPlan::build(&service, &request, TransportLimits::REST, &one).unwrap();
        let warnings = &restore.rules().warnings;
        assert_eq!(warnings, &plan.rules().warnings);
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(warnings[0].contains("\"nas.home\""), "{warnings:?}");

        let receipt = apply(&service, &actor, &restore, |_| {}).unwrap();
        assert_eq!(receipt.persistence, PersistenceState::Committed);
        let config = std::fs::read_to_string(temp.path().join("config.toml")).unwrap();
        assert!(config.contains("nas.home"), "{config}");
    }

    /// A restore warns of the device with no MAC pin it moves back and of
    /// the rule with no registrable domain it puts back, as a plan with
    /// the same effect does.
    #[test]
    fn a_restore_carries_the_device_and_suffix_warnings_of_a_plan_with_its_effect() {
        use super::super::tests::applied;
        use super::super::{PolicyPlan, PolicyRequest};
        use crate::operator_rules::{Operation, TransportLimits};

        const DEVICES: &str = "schema_version = 5\n[upstream]\nservers = [\"192.0.2.1:53\"]\n\
                               [server]\ndefault_profile = \"household\"\n\
                               enforce_device_mac = true\n\
                               [profiles.household]\ndisplay_name = \"Household\"\nlists = {}\n\
                               [profiles.kids]\ndisplay_name = \"Kids\"\nlists = {}\n\
                               [[devices]]\nid = \"tv\"\ndisplay_name = \"TV\"\n\
                               ip = \"192.0.2.20\"\nprofile = \"household\"\n";
        let temp = tempfile::tempdir().unwrap();
        let master = temp.path().join("config.toml");
        std::fs::write(&master, DEVICES).unwrap();
        let service = OperatorRulesService::new(master);
        let create = || {
            PolicyOp::CustomList(Operation::CreateList {
                id: "local".into(),
                display_name: "Local".into(),
                description: String::new(),
                into: None,
            })
        };
        let rule = || {
            PolicyOp::CustomList(Operation::AddRawRule {
                id: "local".into(),
                rule: "||co.uk^".into(),
            })
        };
        let profile = |id: &str| {
            PolicyOp::Device(DeviceOp::Update {
                name: "tv".into(),
                patch: DevicePatch {
                    profile: Some(id.into()),
                    ..DevicePatch::default()
                },
            })
        };
        applied(&service, "seed", vec![create(), rule()]);
        let delete = PolicyOp::CustomList(Operation::DeleteList {
            id: "local".into(),
            cascade_unmount: false,
        });
        applied(&service, "change", vec![delete, profile("kids")]);

        let actor = Actor {
            identity: "mcp:cred-1".into(),
            origin: "mcp".into(),
        };
        let request = RestoreRequest {
            request_id: "undo".into(),
            point: RestorePoint {
                actor: actor.identity.clone(),
                request_id: "change".into(),
            },
        };
        let one = |_: &super::super::PlanView<'_>| Tier::One;
        let restore = RestorePlan::build(&service, &actor, &request, &one).unwrap();
        let request = PolicyRequest {
            request_id: "same".into(),
            expected_config_revision: service.config_revision().unwrap(),
            operations: vec![create(), rule(), profile("household")],
        };
        let plan = PolicyPlan::build(&service, &request, TransportLimits::REST, &one).unwrap();
        let warnings = &restore.rules().warnings;
        assert_eq!(warnings, &plan.rules().warnings);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings[0].contains("rule ||co.uk^ names co.uk"),
            "{warnings:?}"
        );
        assert!(
            warnings[1].contains("\"tv\" has no MAC pin"),
            "{warnings:?}"
        );
    }

    /// A profile the operator set back to its value before the point is no
    /// later change to discard: the restore of the point's other change
    /// has no conflict and no floor, so its tier is the classifier's.
    #[test]
    fn a_profile_the_operator_set_back_is_no_conflict() {
        use super::super::tests::applied;
        use super::super::ProfileOp;
        use crate::ipc::protocol::ProfileUpdatePatch;

        const PROFILES: &str = "schema_version = 5\n[upstream]\nservers = [\"192.0.2.1:53\"]\n\
                                [server]\ndefault_profile = \"household\"\n\
                                [profiles.household]\ndisplay_name = \"Household\"\nlists = {}\n\
                                [profiles.kids]\ndisplay_name = \"Kids\"\nlists = {}\n";
        let temp = tempfile::tempdir().unwrap();
        let master = temp.path().join("config.toml");
        std::fs::write(&master, PROFILES).unwrap();
        let service = OperatorRulesService::new(master.clone());
        let rename = PolicyOp::Profile(ProfileOp::Update {
            id: "kids".into(),
            patch: Box::new(ProfileUpdatePatch {
                display_name: Some("Children".into()),
                ..ProfileUpdatePatch::default()
            }),
        });
        let create = PolicyOp::Profile(ProfileOp::Create {
            id: "guest".into(),
            display_name: "Guest".into(),
        });
        applied(&service, "change", vec![rename, create]);
        let text = std::fs::read_to_string(&master).unwrap();
        let mut doc: Value = toml::from_str(&text).unwrap();
        doc["profiles"]["kids"]["display_name"] = "Kids".into();
        std::fs::write(&master, toml::to_string(&doc).unwrap()).unwrap();

        let actor = Actor {
            identity: "mcp:cred-1".into(),
            origin: "mcp".into(),
        };
        let request = RestoreRequest {
            request_id: "undo".into(),
            point: RestorePoint {
                actor: actor.identity.clone(),
                request_id: "change".into(),
            },
        };
        let one = |_: &super::super::PlanView<'_>| Tier::One;
        let restore = RestorePlan::build(&service, &actor, &request, &one).unwrap();
        assert!(restore.conflicts().is_empty(), "{:?}", restore.conflicts());
        assert!(restore.floor_reasons().is_empty());
        assert_eq!(restore.tier(), Tier::One);
        assert!(restore.rules().changed);
        let sections = restore.diffs().iter().flat_map(|diff| &diff.sections);
        let rows = sections.flat_map(|section| &section.rows);
        let ids: Vec<Option<&str>> = rows.map(|row| row.id.as_deref()).collect();
        assert_eq!(ids, [Some("guest")], "{:?}", restore.diffs());
    }

    const PHONE: &str = "schema_version = 5\n[upstream]\nservers = [\"192.0.2.1:53\"]\n\
                         [server]\ndefault_profile = \"household\"\n\
                         [profiles.household]\ndisplay_name = \"Household\"\nlists = {}\n\
                         [[devices]]\nid = \"phone\"\ndisplay_name = \"Phone\"\n\
                         ip = \"192.0.2.5\"\nprofile = \"household\"\n";

    /// Applies a point that moves the phone, then `edit` by the operator,
    /// then the restore of the point. Returns the restore plan and the
    /// config after it.
    fn restore_after(edit: fn(&mut Value)) -> (RestorePlan, Value) {
        let mv = PolicyOp::Device(DeviceOp::Update {
            name: "phone".into(),
            patch: DevicePatch {
                ip: Some("192.0.2.6".parse().unwrap()),
                ..DevicePatch::default()
            },
        });
        restore_over(PHONE, vec![], vec![mv], edit)
    }

    /// Applies `setup`, then the point `change`, on `config`, then `edit` by
    /// the operator, then the restore of the point when it changes
    /// anything. Returns the restore plan and the config after it.
    fn restore_over(
        config: &str,
        setup: Vec<PolicyOp>,
        change: Vec<PolicyOp>,
        edit: fn(&mut Value),
    ) -> (RestorePlan, Value) {
        let files = [("config.toml", config)];
        restore_in(&files, setup, change, &[("config.toml", edit)])
    }

    /// An operator's later edit of one parsed file.
    type LaterEdit = fn(&mut Value);

    /// [`restore_over`] on the tree of `files`, the master first, with each
    /// of the operator's `edits` on the file it names, or no later change at
    /// all. Returns the master after the restore.
    fn restore_in(
        files: &[(&str, &str)],
        setup: Vec<PolicyOp>,
        change: Vec<PolicyOp>,
        edits: &[(&str, LaterEdit)],
    ) -> (RestorePlan, Value) {
        use super::super::tests::applied;

        let temp = tempfile::tempdir().unwrap();
        for (name, text) in files {
            let path = temp.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let master = temp.path().join(files[0].0);
        let service = OperatorRulesService::new(master.clone());
        if !setup.is_empty() {
            applied(&service, "setup", setup);
        }
        applied(&service, "change", change);
        for (name, edit) in edits {
            let path = temp.path().join(name);
            let mut doc: Value = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            edit(&mut doc);
            std::fs::write(&path, toml::to_string(&doc).unwrap()).unwrap();
        }

        let actor = Actor {
            identity: "mcp:cred-1".into(),
            origin: "mcp".into(),
        };
        let request = RestoreRequest {
            request_id: "undo".into(),
            point: RestorePoint {
                actor: actor.identity.clone(),
                request_id: "change".into(),
            },
        };
        let one = |_: &super::super::PlanView<'_>| Tier::One;
        let restore = RestorePlan::build(&service, &actor, &request, &one).unwrap();
        if restore.rules().changed {
            apply(&service, &actor, &restore, |_| {}).unwrap();
        }
        let config = toml::from_str(&std::fs::read_to_string(&master).unwrap()).unwrap();
        (restore, config)
    }

    /// A later change to a field the point did not change is no conflict
    /// and stays: the restore sets back only the point's field, at the
    /// classifier's tier.
    #[test]
    fn a_later_change_to_another_field_of_the_row_stays_and_is_no_conflict() {
        let (restore, config) = restore_after(|doc| {
            doc["devices"][0]["display_name"] = "Hall phone".into();
        });
        assert!(restore.conflicts().is_empty(), "{:?}", restore.conflicts());
        assert!(restore.floor_reasons().is_empty());
        assert_eq!(restore.tier(), Tier::One);
        let phone = &config["devices"][0];
        assert_eq!(phone["ip"].as_str(), Some("192.0.2.5"), "{config}");
        assert_eq!(phone["display_name"].as_str(), Some("Hall phone"));
    }

    /// A later change to the point's own field is one conflict, and only
    /// that field goes back: the operator's other change stays.
    #[test]
    fn a_later_change_to_the_points_field_is_one_conflict_and_only_it_goes_back() {
        let (restore, config) = restore_after(|doc| {
            doc["devices"][0]["display_name"] = "Hall phone".into();
            doc["devices"][0]["ip"] = "192.0.2.7".into();
        });
        assert_eq!(restore.conflicts(), ["config.toml: devices phone"]);
        assert_eq!(
            restore.floor_reasons(),
            ["the restore discards later changes"]
        );
        assert_eq!(restore.tier(), Tier::Two);
        let phone = &config["devices"][0];
        assert_eq!(phone["ip"].as_str(), Some("192.0.2.5"), "{config}");
        assert_eq!(phone["display_name"].as_str(), Some("Hall phone"));
    }

    /// Lists `local` and `more`, and the point that mounts `local` on kids.
    fn mount_local() -> (String, Vec<PolicyOp>, Vec<PolicyOp>) {
        use crate::operator_rules::Operation;

        let config = format!("{PHONE}[profiles.kids]\ndisplay_name = \"Kids\"\nlists = {{}}\n");
        let create = |id: &str| {
            PolicyOp::CustomList(Operation::CreateList {
                id: id.into(),
                display_name: id.into(),
                description: String::new(),
                into: None,
            })
        };
        let mount = PolicyOp::CustomList(Operation::Mount {
            id: "local".into(),
            profile_id: "kids".into(),
        });
        (config, vec![create("local"), create("more")], vec![mount])
    }

    fn mounts(config: &Value) -> Vec<&str> {
        let mounts = config["profiles"]["kids"]["custom_lists"]
            .as_array()
            .unwrap();
        mounts.iter().filter_map(Value::as_str).collect()
    }

    /// A mount the operator added after the point stays: the restore
    /// unmounts only the point's own, with no conflict, at the classifier's
    /// tier.
    #[test]
    fn a_restore_unmounts_only_the_points_list() {
        let (config, setup, change) = mount_local();
        let (restore, config) = restore_over(&config, setup, change, |doc| {
            let mounts = doc["profiles"]["kids"]["custom_lists"]
                .as_array_mut()
                .unwrap();
            mounts.push("more".into());
        });
        assert!(restore.conflicts().is_empty(), "{:?}", restore.conflicts());
        assert!(restore.floor_reasons().is_empty());
        assert_eq!(restore.tier(), Tier::One);
        assert_eq!(mounts(&config), ["more"], "{config}");
    }

    /// The operator unmounted the point's list and mounted another: the
    /// point's mount is back as before, so the restore changes nothing.
    #[test]
    fn a_restore_of_a_mount_the_operator_undid_changes_nothing() {
        let (config, setup, change) = mount_local();
        let (restore, config) = restore_over(&config, setup, change, |doc| {
            doc["profiles"]["kids"]["custom_lists"] = Value::Array(vec!["more".into()]);
        });
        assert!(restore.conflicts().is_empty(), "{:?}", restore.conflicts());
        assert!(!restore.rules().changed);
        assert_eq!(mounts(&config), ["more"], "{config}");
    }

    /// A record the operator added after the point stays: the restore
    /// removes only the point's.
    #[test]
    fn a_restore_removes_only_the_points_local_record() {
        let add = PolicyOp::LocalDns(LocalDnsOp::Add {
            domain: "nas.example".into(),
            record_type: "A".into(),
            value: "192.0.2.20".into(),
            profile: None,
            match_subdomains: false,
            ttl_secs: None,
        });
        let (restore, config) = restore_over(PHONE, vec![], vec![add], |doc| {
            let printer = "domain = \"printer.example\"\ntype = \"A\"\nvalue = \"192.0.2.21\"\n";
            let records = doc["local_dns"]["records"].as_array_mut().unwrap();
            records.push(toml::from_str(printer).unwrap());
        });
        assert!(restore.conflicts().is_empty(), "{:?}", restore.conflicts());
        let records = config["local_dns"]["records"].as_array().unwrap();
        let domains: Vec<_> = records
            .iter()
            .map(|record| record["domain"].as_str())
            .collect();
        assert_eq!(domains, [Some("printer.example")], "{config}");
    }

    /// A device the operator put in the group after the point stays: the
    /// restore takes out only the point's.
    #[test]
    fn a_restore_takes_only_the_points_device_out_of_the_group() {
        let config = format!(
            "{PHONE}[[devices]]\nid = \"tablet\"\ndisplay_name = \"Tablet\"\n\
             ip = \"192.0.2.10\"\nprofile = \"household\"\n\
             [[groups]]\nid = \"family\"\ndisplay_name = \"Family\"\nprofile = \"household\"\n"
        );
        let join = PolicyOp::Group(super::super::GroupOp::Set {
            id: "family".into(),
            field: "devices".into(),
            value: "phone".into(),
        });
        let (restore, config) = restore_over(&config, vec![], vec![join], |doc| {
            let members = doc["groups"][0]["devices"].as_array_mut().unwrap();
            members.push("tablet".into());
        });
        assert!(restore.conflicts().is_empty(), "{:?}", restore.conflicts());
        let members = config["groups"][0]["devices"].as_array().unwrap();
        assert_eq!(members, &[Value::from("tablet")], "{config}");
    }

    /// A global A record for `domain` with `value`.
    fn record(domain: &str, value: &str) -> PolicyOp {
        PolicyOp::LocalDns(LocalDnsOp::Add {
            domain: domain.into(),
            record_type: "A".into(),
            value: value.into(),
            profile: None,
            match_subdomains: false,
            ttl_secs: None,
        })
    }

    /// The records nas and printer, and the point that removes nas.
    fn nas_and_printer() -> (Vec<PolicyOp>, Vec<PolicyOp>) {
        let setup = vec![
            record("nas.example", "192.0.2.20"),
            record("printer.example", "192.0.2.21"),
        ];
        let remove = PolicyOp::LocalDns(LocalDnsOp::Remove {
            domain: "nas.example".into(),
            profile: None,
            record_type: Some("A".into()),
        });
        (setup, vec![remove])
    }

    fn records(config: &Value) -> Vec<(&str, &str)> {
        let records = config["local_dns"]["records"].as_array().unwrap();
        records
            .iter()
            .map(
                |record| match (record["domain"].as_str(), record["value"].as_str()) {
                    (Some(domain), Some(value)) => (domain, value),
                    _ => panic!("{record}"),
                },
            )
            .collect()
    }

    /// A record the point removed comes back, at the classifier's tier,
    /// when the operator changed only something else.
    #[test]
    fn a_record_the_point_removed_comes_back_over_an_unrelated_change() {
        let (setup, change) = nas_and_printer();
        let (restore, config) = restore_over(PHONE, setup, change, |doc| {
            doc["devices"][0]["display_name"] = "Hall phone".into();
        });
        assert!(restore.conflicts().is_empty(), "{:?}", restore.conflicts());
        assert_eq!(restore.tier(), Tier::One);
        let back = [
            ("printer.example", "192.0.2.21"),
            ("nas.example", "192.0.2.20"),
        ];
        assert_eq!(records(&config), back, "{config}");
    }

    /// A later record whose name differs from the point's only in case and
    /// a trailing dot, or that differs only in its subdomain flag, is the
    /// record the point removed, as the validator keys it, now with a third
    /// value: one conflict, and the point's record goes back in its place,
    /// not next to it.
    #[test]
    fn a_record_differing_only_in_case_or_flag_is_the_points_record() {
        fn push(doc: &mut Value, record: &str) {
            let records = doc["local_dns"]["records"].as_array_mut().unwrap();
            records.push(toml::from_str(record).unwrap());
        }
        let edits: [fn(&mut Value); 2] = [
            |doc| {
                push(
                    doc,
                    "domain = \"NAS.example.\"\ntype = \"A\"\nvalue = \"192.0.2.30\"\n",
                )
            },
            |doc| {
                let record = "domain = \"nas.example\"\ntype = \"A\"\nvalue = \"192.0.2.30\"\n";
                push(doc, &format!("{record}match_subdomains = true\n"));
            },
        ];
        for edit in edits {
            let (setup, change) = nas_and_printer();
            let (restore, config) = restore_over(PHONE, setup, change, edit);
            assert_eq!(restore.conflicts(), ["config.toml: local_dns.records"]);
            assert_eq!(restore.tier(), Tier::Two);
            let back = [
                ("printer.example", "192.0.2.21"),
                ("nas.example", "192.0.2.20"),
            ];
            assert_eq!(records(&config), back, "{config}");
        }
    }

    /// A record the point changed that the operator deleted is one
    /// conflict, and it comes back as it was before the point.
    #[test]
    fn a_record_the_point_changed_and_the_operator_deleted_is_one_conflict() {
        let doc = |text: &str| toml::from_str::<Map<String, Value>>(text).unwrap();
        let records = |records: &str| doc(&format!("[local_dns]\nrecords = [{records}]\n"));
        let nas = |value: &str| {
            format!("{{ domain = \"nas.example\", type = \"A\", value = \"{value}\" }}")
        };
        let printer = "{ domain = \"printer.example\", type = \"A\", value = \"192.0.2.21\" }";
        let before = records(&format!("{}, {printer}", nas("192.0.2.20")));
        let after = records(&format!("{}, {printer}", nas("192.0.2.30")));
        let mut shown = Shown {
            byte_exact: false,
            diffs: vec![],
            conflicts: vec![],
            omitted: vec![],
        };
        let target = reverse(
            "config.toml",
            &before,
            &after,
            &records(printer),
            &mut shown,
        )
        .unwrap();
        assert_eq!(
            target,
            records(&format!("{printer}, {}", nas("192.0.2.20")))
        );
        assert_eq!(shown.conflicts, ["config.toml: local_dns.records"]);
    }

    /// The phone in group family on both sides, and the point that clears
    /// the group's side.
    fn family() -> (String, PolicyOp) {
        let config = format!(
            "{PHONE}groups = [\"family\"]\n[[groups]]\nid = \"family\"\n\
             display_name = \"Family\"\nprofile = \"household\"\ndevices = [\"phone\"]\n"
        );
        let clear = PolicyOp::Group(super::super::GroupOp::Set {
            id: "family".into(),
            field: "devices".into(),
            value: String::new(),
        });
        (config, clear)
    }

    /// The operator took the phone out of the group through the device
    /// after the point cleared the group's side: the restore makes the
    /// phone a member again, a membership the point did not change, so it
    /// lists the pair and waits at tier 2.
    #[test]
    fn a_restore_lists_a_membership_the_operator_left_through_the_other_side() {
        let (config, clear) = family();
        let (restore, config) = restore_over(&config, vec![], vec![clear], |doc| {
            doc["devices"][0].as_table_mut().unwrap().remove("groups");
        });
        let pair = ["config.toml: groups family device phone"];
        assert_eq!(restore.conflicts(), pair);
        assert_eq!(
            restore.floor_reasons(),
            ["the restore discards later changes"]
        );
        assert_eq!(restore.tier(), Tier::Two);
        let members = config["groups"][0]["devices"].as_array().unwrap();
        assert_eq!(members, &[Value::from("phone")], "{config}");
    }

    /// With no later change to the membership the restore puts the group's
    /// side back with no conflict, at the classifier's tier.
    #[test]
    fn a_restore_puts_a_cleared_membership_back_with_no_conflict() {
        let (config, clear) = family();
        let (restore, config) = restore_over(&config, vec![], vec![clear], |_| {});
        assert!(restore.conflicts().is_empty(), "{:?}", restore.conflicts());
        assert_eq!(restore.tier(), Tier::One);
        let members = config["groups"][0]["devices"].as_array().unwrap();
        assert_eq!(members, &[Value::from("phone")], "{config}");
    }

    /// The point took the phone out on both sides and the operator put it
    /// back through the device: a pair the point changed that changed
    /// later, so the restore lists it.
    #[test]
    fn a_restore_lists_a_membership_the_point_changed_that_changed_later() {
        let (config, clear) = family();
        let leave = PolicyOp::Device(DeviceOp::Groups {
            name: "phone".into(),
            join: vec![],
            leave: vec!["family".into()],
            now: None,
        });
        let (restore, _) = restore_over(&config, vec![], vec![clear, leave], |doc| {
            let phone = doc["devices"][0].as_table_mut().unwrap();
            phone.insert("groups".into(), Value::Array(vec!["family".into()]));
        });
        let pair = ["config.toml: groups family device phone"];
        assert_eq!(restore.conflicts(), pair);
        assert_eq!(restore.tier(), Tier::Two);
    }

    /// A membership whose device is in another member than the group: the
    /// point cleared the group's side. With no later change the restore is
    /// exact; once the tree changed it cannot see the device's side at the
    /// point, so the restore lists a membership it changes, here the one
    /// the operator left through the device.
    #[test]
    fn a_membership_held_in_another_member_is_listed_once_the_tree_changed() {
        let master = "schema_version = 5\nincludes = [\"conf.d/*.toml\"]\n\
                      [upstream]\nservers = [\"192.0.2.1:53\"]\n\
                      [server]\ndefault_profile = \"household\"\n\
                      [profiles.household]\ndisplay_name = \"Household\"\nlists = {}\n\
                      [[groups]]\nid = \"family\"\ndisplay_name = \"Family\"\n\
                      profile = \"household\"\ndevices = [\"phone\"]\n";
        let phone = "[[devices]]\nid = \"phone\"\ndisplay_name = \"Phone\"\n\
                     ip = \"192.0.2.5\"\nprofile = \"household\"\n";
        let (_, clear) = family();
        let files = [("config.toml", master), ("conf.d/phone.toml", phone)];
        let (restore, config) = restore_in(&files, vec![], vec![clear.clone()], &[]);
        assert!(restore.conflicts().is_empty(), "{:?}", restore.conflicts());
        let members = config["groups"][0]["devices"].as_array().unwrap();
        assert_eq!(members, &[Value::from("phone")], "{config}");

        let both = format!("{phone}groups = [\"family\"]\n");
        let files = [("config.toml", master), ("conf.d/phone.toml", &*both)];
        let leave = |doc: &mut Value| {
            doc["devices"][0].as_table_mut().unwrap().remove("groups");
        };
        let edits = [("conf.d/phone.toml", leave as LaterEdit)];
        let (restore, _) = restore_in(&files, vec![], vec![clear], &edits);
        let pair = ["config.toml: groups family device phone"];
        assert_eq!(restore.conflicts(), pair);
        assert_eq!(restore.tier(), Tier::Two);
    }

    /// The device row moved after the point into the member the point
    /// changed, out of the group: the restore cannot see where the row and
    /// its side were at the point, so the membership it gives back is
    /// listed.
    #[test]
    fn a_membership_left_by_moving_the_row_into_the_points_member_is_listed() {
        let master = "schema_version = 5\nincludes = [\"conf.d/*.toml\"]\n\
                      [upstream]\nservers = [\"192.0.2.1:53\"]\n\
                      [server]\ndefault_profile = \"household\"\n\
                      [profiles.household]\ndisplay_name = \"Household\"\nlists = {}\n\
                      [[groups]]\nid = \"family\"\ndisplay_name = \"Family\"\n\
                      profile = \"household\"\ndevices = [\"phone\"]\n";
        let phone = "[[devices]]\nid = \"phone\"\ndisplay_name = \"Phone\"\n\
                     ip = \"192.0.2.5\"\nprofile = \"household\"\ngroups = [\"family\"]\n";
        let (_, clear) = family();
        let files = [("config.toml", master), ("conf.d/phone.toml", phone)];
        let move_in = |doc: &mut Value| {
            let row = "id = \"phone\"\ndisplay_name = \"Phone\"\n\
                       ip = \"192.0.2.5\"\nprofile = \"household\"\n";
            let rows = Value::Array(vec![toml::from_str(row).unwrap()]);
            doc.as_table_mut().unwrap().insert("devices".into(), rows);
        };
        let move_out = |doc: &mut Value| {
            doc.as_table_mut().unwrap().remove("devices");
        };
        let edits = [
            ("config.toml", move_in as LaterEdit),
            ("conf.d/phone.toml", move_out as LaterEdit),
        ];
        let (restore, _) = restore_in(&files, vec![], vec![clear], &edits);
        let pair = ["config.toml: groups family device phone"];
        assert_eq!(restore.conflicts(), pair);
        assert_eq!(restore.tier(), Tier::Two);
    }

    /// An element the point changed that holds a third value is the
    /// conflict, and it goes back; the element the point added goes and
    /// the operator's stays. An element with no key sets the array back
    /// whole.
    #[test]
    fn an_array_reverses_by_element_and_one_without_a_key_whole() {
        let doc = |text: &str| toml::from_str::<Map<String, Value>>(text).unwrap();
        let rules = |rules: &str| doc(&format!("[profiles.kids]\nrewrite_rules = [{rules}]\n"));
        let rule = |from: &str, to: &str| format!("{{ from = \"{from}\", to = \"{to}\" }}");
        let (ab, ac, de, ax, fg) = (
            rule("a.example", "b.example"),
            rule("a.example", "c.example"),
            rule("d.example", "e.example"),
            rule("a.example", "x.example"),
            rule("f.example", "g.example"),
        );
        let before = rules(&ab);
        let after = rules(&format!("{ac}, {de}"));
        let mut shown = Shown {
            byte_exact: false,
            diffs: vec![],
            conflicts: vec![],
            omitted: vec![],
        };
        let now = rules(&format!("{ax}, {de}, {fg}"));
        let target = reverse("config.toml", &before, &after, &now, &mut shown).unwrap();
        assert_eq!(target, rules(&format!("{ab}, {fg}")));
        assert_eq!(shown.conflicts, ["config.toml: profiles.kids"]);

        shown.conflicts.clear();
        let now = rules(&format!("{ac}, {{ to = \"g.example\" }}"));
        let target = reverse("config.toml", &before, &after, &now, &mut shown).unwrap();
        assert_eq!(target, before);
        assert_eq!(shown.conflicts, ["config.toml: profiles.kids"]);
    }

    /// A nested table reverses field by field too: a later change to a
    /// field of a profile the point did not change stays, with no
    /// conflict; a third value in the point's field is a conflict.
    #[test]
    fn a_profile_reverses_field_by_field() {
        let doc = |text: &str| toml::from_str::<Map<String, Value>>(text).unwrap();
        let before = doc("[profiles.kids]\ndisplay_name = \"Kids\"\n");
        let after = doc("[profiles.kids]\ndisplay_name = \"Children\"\n");
        let mut shown = Shown {
            byte_exact: false,
            diffs: vec![],
            conflicts: vec![],
            omitted: vec![],
        };
        let now = doc("[profiles.kids]\ndisplay_name = \"Children\"\ndescription = \"Later\"\n");
        let target = reverse("config.toml", &before, &after, &now, &mut shown).unwrap();
        let kept = doc("[profiles.kids]\ndisplay_name = \"Kids\"\ndescription = \"Later\"\n");
        assert_eq!(target, kept);
        assert!(shown.conflicts.is_empty(), "{:?}", shown.conflicts);

        let now = doc("[profiles.kids]\ndisplay_name = \"Little ones\"\ndescription = \"Later\"\n");
        let target = reverse("config.toml", &before, &after, &now, &mut shown).unwrap();
        assert_eq!(target, kept);
        assert_eq!(shown.conflicts, ["config.toml: profiles.kids"]);
    }

    /// A value the operator set back to its value before the point is no
    /// conflict; a value changed to a third one is. The same holds for a
    /// value that is neither a table nor id-keyed rows.
    #[test]
    fn a_value_set_back_is_no_conflict_and_a_third_value_is() {
        let doc = |text: &str| toml::from_str::<Map<String, Value>>(text).unwrap();
        let before = doc("back = [\"a\"]\nother = [\"a\"]\n[tab]\nback = 1\nother = 1\n");
        let after = doc("back = [\"b\"]\nother = [\"b\"]\n[tab]\nback = 2\nother = 2\n");
        let now = doc("back = [\"a\"]\nother = [\"c\"]\n[tab]\nback = 1\nother = 3\n");
        let mut shown = Shown {
            byte_exact: false,
            diffs: vec![],
            conflicts: vec![],
            omitted: vec![],
        };
        let target = reverse("config.toml", &before, &after, &now, &mut shown).unwrap();
        assert_eq!(target, before);
        assert_eq!(
            shown.conflicts,
            ["config.toml: other", "config.toml: tab.other"]
        );
    }

    /// A rule the point added that is gone, or removed that is back, is
    /// back as it was before the point: no conflict, and no rule twice. A
    /// pack deleted after the point is a conflict, as the restore writes it
    /// again.
    #[test]
    fn a_pack_rule_back_as_before_is_no_conflict_and_a_deleted_pack_is() {
        let path = "packs/local.txt";
        let before: &[u8] = b"||a.example^\n||b.example^\n";
        let after: &[u8] = b"||a.example^\n||c.example^\n";
        let mut conflicts = vec![];
        let target = reverse_pack(
            path,
            Some(before),
            Some(after),
            Some(before),
            &mut conflicts,
        );
        assert_eq!(target.unwrap().as_deref(), Some(before));
        assert!(conflicts.is_empty(), "{conflicts:?}");

        let target = reverse_pack(path, Some(before), Some(after), None, &mut conflicts);
        assert_eq!(target.unwrap().as_deref(), Some(&b"||b.example^\n"[..]));
        assert_eq!(conflicts, ["packs/local.txt: deleted"]);
    }

    /// A pack the point created goes with every byte written after the
    /// point: a later line is listed by its text, any other later byte by
    /// the pack. An unchanged or emptied pack discards nothing.
    #[test]
    fn a_later_byte_in_a_pack_the_point_created_is_a_conflict() {
        let path = "packs/local.txt";
        let after: &[u8] = b"||a.example^\n";
        let later = |now: &[u8]| {
            let mut conflicts = vec![];
            let target = reverse_pack(path, None, Some(after), Some(now), &mut conflicts);
            assert_eq!(target.unwrap(), None);
            conflicts
        };
        assert!(later(after).is_empty());
        assert!(later(b"").is_empty());
        assert_eq!(
            later(b"||a.example^\n# kept by the operator\n"),
            ["packs/local.txt: rule \"# kept by the operator\""]
        );
        assert_eq!(later(b"||a.example^\n\n"), ["packs/local.txt"]);
        assert_eq!(later(b"||a.example^\r\n"), ["packs/local.txt"]);
    }
}

//! The policy write engine: every operation of a plan edits one in-memory
//! policy tree, and the tree commits once.

pub mod diff;
mod docs;
mod entities;
mod ops;
pub mod restore;
#[cfg(test)]
mod tests;
mod touched;
mod upstream;

pub(crate) use docs::Workspace;
pub(crate) use entities::{
    apply_device_patch, apply_profile_patch, check_references, entity_impact, ip_only_warnings,
    setting_warnings, with_groups_now, SOURCES_FORM_KEPT,
};
pub(crate) use ops::{
    device as device_id, fields as set_fields, find_id_entry_mut, row as row_number, row_matches,
    showable_text,
};
pub use ops::{
    DeviceOp, GroupOp, LabelOp, ListSubscriptionOp, LocalDnsOp, PolicyOp, ProfileOp, RewriteOp,
    ScheduleOp, SecurityOp, SubnetOp, UpstreamOp,
};

use sha2::{Digest, Sha256};

use crate::config::audit::AuditWriter;
use crate::config::journal::{
    append_journal_intent_with, append_journal_refused, JournalApproval, JournalEntities,
    JournalIntent,
};
use crate::config::loader::LoadedConfigV5;
use crate::config::schema::ClusterRole;
use crate::operator_rules::{
    Actor, BatchRequest, ErrorCode, OperatorRulesError as Error, OperatorRulesService, Plan,
    Receipt, TransportLimits, CONTRACT_VERSION,
};

/// The most operations one plan holds.
pub const MAX_OPERATIONS: usize = 256;

/// How an agent plan may be applied. The order runs from least to most
/// strict, so the tier of a plan is the maximum over its operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Applies directly for an autonomous credential.
    One = 1,
    /// Applies only after the operator approves it outside the agent channel.
    Two = 2,
    /// Never applies through an agent.
    Three = 3,
}

/// What the classify hook sees of a staged plan.
pub struct PlanView<'a> {
    /// Every operation, in request order.
    pub operations: &'a [PolicyOp],
    /// The staged plan, with its touched members and impact.
    pub rules: &'a Plan,
    /// The tree the plan stages on.
    pub before: &'a LoadedConfigV5,
    /// The tree with the plan staged.
    pub after: &'a LoadedConfigV5,
}

/// The classify hook: it decides the tier of a whole staged plan. The
/// engine calls it once per plan and carries its answer.
pub type Classify<'a> = dyn Fn(&PlanView<'_>) -> Tier + 'a;

/// A plan request.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyRequest {
    pub request_id: String,
    pub expected_config_revision: String,
    pub operations: Vec<PolicyOp>,
}

/// A staged plan: its operations, the operator-rules plan that holds its
/// hash and impact, the tier the classify hook gave it, and the digest of
/// the objects it writes.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyPlan {
    operations: Vec<PolicyOp>,
    rules: Plan,
    tier: Tier,
    touched: String,
}

impl PolicyPlan {
    /// Validates and stages `request`, then asks `classify` for its tier.
    /// The plan holds the request's operations, each change of a device's
    /// groups with the groups it leaves the device in, and warns of each
    /// device whose profile the resolver will ignore for want of a MAC and
    /// of each node-wide setting it changes.
    pub fn build(
        service: &OperatorRulesService,
        request: &PolicyRequest,
        limits: TransportLimits,
        classify: &Classify<'_>,
    ) -> Result<Self, Error> {
        let cap = MAX_OPERATIONS.min(limits.max_operations);
        if request.operations.len() > cap {
            return Err(Error::new(
                ErrorCode::TransportLimitExceeded,
                format!("a plan holds at most {cap} operations"),
            ));
        }
        let mut custom_list = vec![];
        for op in &request.operations {
            op.validate()?;
            if let PolicyOp::CustomList(operation) = op {
                custom_list.push(operation.clone());
            }
        }
        let (mut rules, (tier, touched, operations, ip_only, primary)) = service.plan_with(
            &BatchRequest {
                contract_version: CONTRACT_VERSION,
                request_id: request.request_id.clone(),
                expected_config_revision: request.expected_config_revision.clone(),
                operations: custom_list,
                expected_plan_hash: None,
            },
            Some(&request.operations),
            limits,
            |view| {
                (
                    classify(view),
                    touched::digest(view.before, view.after),
                    with_groups_now(view.operations, &view.after.config),
                    ip_only_warnings(view.operations, &view.after.config),
                    // Without the cluster feature the section is inert.
                    cfg!(feature = "cluster")
                        && view.before.config.cluster.enabled
                        && view.before.config.cluster.role == ClusterRole::Primary,
                )
            },
        )?;
        // After the hash, which the replan at an apply computes without them.
        rules.warnings.extend(ip_only);
        rules
            .warnings
            .extend(setting_warnings(&request.operations, primary));
        Ok(Self {
            operations,
            rules,
            tier,
            touched: touched?,
        })
    }

    pub fn operations(&self) -> &[PolicyOp] {
        &self.operations
    }

    /// The operator-rules plan: hash, touched members and impact.
    pub fn rules(&self) -> &Plan {
        &self.rules
    }

    pub fn tier(&self) -> Tier {
        self.tier
    }

    /// The digest of the state before the plan of every object it writes:
    /// each profile, device, group, label, list body and setting section,
    /// and always `[server].default_profile`. A replan at a later revision
    /// gives the same digest while those objects are unchanged.
    pub fn touched(&self) -> &str {
        &self.touched
    }

    /// The transaction payload of an apply: the plan hash and the tier.
    fn binding(&self) -> Vec<u8> {
        let (hash, tier) = (&self.rules.plan_hash, self.tier as u8);
        format!("warden/policy/plan/v1\0{hash}\0{tier}").into_bytes()
    }

    /// One line per impacted profile, then one per recipient that uses it;
    /// "no change" for a plan that leaves every member as it is.
    pub fn impact_lines(&self) -> Vec<String> {
        if !self.rules.changed {
            return vec!["no change".into()];
        }
        let profiles = self.rules.impacted_profiles.iter();
        profiles
            .map(|id| format!("profile:{id}"))
            .chain(self.rules.impacted_recipients.iter().cloned())
            .collect()
    }
}

/// Re-checks an approval on the tree read from disk under the config write
/// lock, just before the commit; an error refuses the commit.
pub type ApprovalGuard = dyn Fn(&LoadedConfigV5) -> Result<(), Error> + Send + Sync;

/// The approval of an agent plan: who approved it and the level of the
/// credential that made it, which the journal records, and the guard the
/// commit runs. With no approver, it is an Automatic credential's own
/// apply, which runs only the guard.
#[derive(Clone)]
pub struct Approval {
    pub by: Option<JournalApproval>,
    /// The level's config word.
    pub level: &'static str,
    pub guard: std::sync::Arc<ApprovalGuard>,
}

/// [`apply_with`] with no approval.
#[cfg(test)]
pub(crate) fn apply(
    service: &OperatorRulesService,
    actor: &Actor,
    plan: &PolicyPlan,
    limits: TransportLimits,
    on_prepared: impl FnOnce(&Receipt),
) -> Result<Receipt, Error> {
    apply_with(service, actor, plan, limits, None, on_prepared)
}

/// Apply `plan` for `actor`, with the operator's `approval` when the plan
/// has one. The receipt binds to the plan hash and the tier, so the same
/// request id with another plan is an idempotency conflict. A first apply
/// journals its intent to the audit log before it prepares, and a refusal
/// when it then stops before any file changes; an intent that cannot be
/// journaled refuses the apply.
pub(crate) fn apply_with(
    service: &OperatorRulesService,
    actor: &Actor,
    plan: &PolicyPlan,
    limits: TransportLimits,
    approval: Option<&Approval>,
    on_prepared: impl FnOnce(&Receipt),
) -> Result<Receipt, Error> {
    let guard = approval.map(|approval| &*approval.guard);
    let mut request = plan.rules.request.clone();
    request.expected_plan_hash = Some(plan.rules.plan_hash.clone());
    let binding = plan.binding();
    // A replay journals nothing: its intent is already in the log.
    if service
        .operation_by_request(actor, &request.request_id)?
        .is_some()
    {
        return service.apply_bound(
            actor,
            &request,
            Some(&plan.operations),
            Some(&binding),
            limits,
            guard,
            on_prepared,
        );
    }
    // A plan already stale journals nothing. A write that lands after this
    // check is refused after the intent, with a refused record.
    if service.config_revision()? != request.expected_config_revision {
        return Err(Error::new(
            ErrorCode::RevisionConflict,
            "configuration changed; read and plan again",
        ));
    }
    // The audit file lock blocks with no timeout, so the intent is appended
    // here, with the config write lock released.
    let intent = JournalIntent {
        actor: actor.identity.clone(),
        request_id: request.request_id.clone(),
        credential_id: actor.identity.strip_prefix("mcp:").map(str::to_owned),
        tier: plan.tier as u8,
        approved_by: approval.and_then(|approval| approval.by.clone()),
        level: approval.map(|approval| approval.level.to_owned()),
        created_unix_seconds: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs()),
        operations: plan.operations.iter().map(PolicyOp::short_line).collect(),
        inverse: Vec::new(),
        payload_hash: hex::encode(Sha256::digest(&binding)),
    };
    let entities = journal_entities(&plan.operations)?;
    let audit = crate::cli::commands::audit::audit_log_path_for(&service.master);
    let writer = AuditWriter::open(audit)
        .and_then(|writer| append_journal_intent_with(&writer, &intent, &entities).map(|()| writer))
        .map_err(journal_error)?;
    let mut prepared = false;
    let result = service.apply_bound(
        actor,
        &request,
        Some(&plan.operations),
        Some(&binding),
        limits,
        guard,
        |receipt| {
            prepared = true;
            on_prepared(receipt);
        },
    );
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
                tracing::warn!(error = %journal, "could not journal a refused plan");
            }
        }
    }
    result
}

/// The ids the device, group, label and profile operations of a plan name.
/// A device is named by the slug of its name, which a rename keeps.
fn journal_entities(operations: &[PolicyOp]) -> Result<JournalEntities, Error> {
    let mut entities = JournalEntities::default();
    for op in operations {
        match op {
            PolicyOp::Device(DeviceOp::Add(client)) => {
                entities.devices.push(entities::device_id(&client.name)?)
            }
            PolicyOp::Device(
                DeviceOp::Update { name, .. }
                | DeviceOp::Groups { name, .. }
                | DeviceOp::Remove { name },
            ) => entities.devices.push(entities::device_id(name)?),
            PolicyOp::Group(
                GroupOp::Add { id, .. } | GroupOp::Set { id, .. } | GroupOp::Remove { id },
            ) => entities.groups.push(id.clone()),
            PolicyOp::Label(
                LabelOp::Add { id, .. } | LabelOp::Set { id, .. } | LabelOp::Remove { id, .. },
            ) => entities.labels.push(id.clone()),
            PolicyOp::Profile(
                ProfileOp::Create { id, .. }
                | ProfileOp::Update { id, .. }
                | ProfileOp::Delete { id },
            ) => entities.profiles.push(id.clone()),
            _ => {}
        }
    }
    Ok(entities)
}

/// An intent the journal refuses as malformed or too large is an invalid
/// request; any other failure is storage, whose detail stays in the log.
fn journal_error(error: std::io::Error) -> Error {
    if error.kind() == std::io::ErrorKind::InvalidInput {
        return Error::new(ErrorCode::InvalidRequest, error.to_string());
    }
    let detail = error.to_string();
    tracing::warn!(error = %detail, "could not journal a plan intent");
    Error {
        detail: Some(detail),
        ..Error::new(
            ErrorCode::StorageUnavailable,
            "could not journal the plan intent; nothing was written",
        )
    }
}

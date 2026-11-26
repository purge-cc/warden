//! The IPC verbs of the operator's approval: `AgentPending`, `AgentApprove`
//! and `AgentReject`, which `warden agent pending|approve|reject` and the
//! TUI send over the local socket, and `AgentJournal`, the TUI's read of
//! what agents changed.
//!
//! An approval is built here only, from the socket peer the kernel names
//! (see [`IpcApprover`]); `/mcp` never reaches these verbs, so no agent
//! call, elicitation included, can approve a plan.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Instant;

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::approval_view;
use super::approval_wire::{AgentReply, NoticeLine, PendingPlan, Via};
use super::credential;
use super::dispatch::secondary_primary;
use super::hub::Hub;
use super::limits::MCP_LIMITS;
use super::notices::{Notice, NoticeKind};
use super::pending::{shown, Decision, NotTaken, Pending};
use super::tiers::{self, Verdict};
use super::tools::read::{is_agent_entry, AGENT_ACTOR_PREFIX};
use super::tools::write::{credentials_on_disk, expire_pending, write_audit};
use crate::api::operator_rule_jobs::{
    agent_actor, AgentPlan, ApprovedPlan, ApprovedRestore, OperatorRuleJobClient, SubmitOutcome,
};
use crate::config::audit::{AuditEvent, AuditRecord, AuditResult, AuditWriter, UorAuditOrigin};
use crate::config::journal::{
    JournalApproval, JournalApprover, JournalCursor, JournalEntry, JournalOutcome, JournalPage,
    JournalRestore,
};
use crate::ipc::protocol::{IpcCommand, IpcResponse};
use crate::ipc::socket_server::{DaemonState, PeerCred};
use crate::operator_rules::{ErrorCode, OperatorRulesError, PersistenceState};
use crate::policy_write::restore::RestorePlan;
use crate::policy_write::PolicyPlan;
use crate::tui::text::terminal_safe;

const NO_AGENT_ACCESS: &str = "agent access is not running on this daemon";
const NO_ENGINE: &str = "the daemon cannot apply policy changes now; read its log";
const NO_PEER: &str = "the daemon could not tell which process sent this request";
const CREDENTIAL_CHANGED: &str = "the credential that submitted this plan was revoked, expired, \
                                  replaced or changed its level since; nothing changed";
const EFFECT_CHANGED: &str = "the plan's effect changed since it was submitted, so nothing was \
                              applied; it keeps waiting with its new effect: run warden agent \
                              pending, read it again, and approve it again if you agree";
const EFFECT_CHANGED_IN_PLACE: &str = "the plan's effect changed with no change to the config, \
                                       so nothing was applied; plan the change again";
const RESTORE_CHANGED: &str = "the restore now changes something else than when it was \
                               submitted; plan the restore again";
const ROLE_CHANGE_PENDING: &str = "a node role change is pending on this node, so nothing was \
                                   applied; the plan keeps waiting: cancel an open preview with \
                                   warden cluster cancel --preview-id ID and approve again, or \
                                   restart Warden and plan the change again if the change is \
                                   already committed";
const NODE_SECONDARY: &str = "node_secondary";
const NO_JOURNAL: &str = "the daemon cannot read its journal now; read its log";
/// The engine pages a read may take past entries of other actors only, so
/// one request stays a few log reads long; the reply then carries no rows
/// and the cursor to read on from.
const JOURNAL_PAGES_PER_READ: usize = 5;

/// Whether `cmd` from `peer_uid` skips the admin token. The agent verbs
/// pass for the daemon uid, so an agent-only host, which has no admin
/// token, still has a way to approve. `Reload` passes too: this uid can
/// already send SIGHUP and read the token file, and `systemctl reload` must
/// work when the token is lost.
pub(crate) fn admitted_without_token(
    cmd: &IpcCommand,
    peer_uid: Option<u32>,
    state: &DaemonState,
) -> bool {
    peer_uid == Some(state.daemon_uid)
        && matches!(
            cmd,
            IpcCommand::AgentPending
                | IpcCommand::AgentApprove { .. }
                | IpcCommand::AgentReject { .. }
                | IpcCommand::AgentJournal { .. }
                | IpcCommand::Reload { .. }
        )
}

/// Who approves or rejects: the socket peer the kernel named, its login
/// uid, and this daemon's IPC request id for this one request. Only this
/// module builds one, so an approval comes only from a local socket peer.
pub(crate) struct IpcApprover {
    uid: u32,
    pid: u32,
    login_uid: Option<u32>,
    request_id: Option<String>,
}

impl IpcApprover {
    /// The approver `peer` names. The journal records the process that
    /// approved, so a peer without a pid is refused.
    fn of(peer: Option<PeerCred>, state: &DaemonState) -> Result<Self, &'static str> {
        let (uid, pid, login_uid) = peer
            .and_then(|peer| Some((peer.uid, peer.pid?, peer.login_uid)))
            .ok_or(NO_PEER)?;
        Ok(Self {
            uid,
            pid,
            login_uid,
            request_id: crate::ipc::socket_server::ipc_request_id_of(state),
        })
    }

    fn approval(&self) -> JournalApproval {
        JournalApproval {
            uid: self.uid,
            pid: Some(self.pid),
            login_uid: self.login_uid,
            request_id: self.request_id.clone(),
        }
    }

    /// The audit record of `action` on `pending`, under the agent's actor:
    /// the event is the agent's plan, and the approver is the IPC caller.
    fn record(
        &self,
        pending: &Pending,
        action: &str,
        via: Via,
        result: AuditResult,
    ) -> AuditRecord {
        let actor = agent_actor(&pending.credential_id).identity;
        AuditRecord::new(AuditEvent::AgentAccess, result)
            .with_caller(
                &actor,
                UorAuditOrigin::Ipc,
                self.request_id.as_deref(),
                Some(self.pid),
                self.login_uid,
            )
            .with_uid(Some(self.uid))
            .with_action(action)
            .with_scope(via.as_str())
            .with_target_id(pending.id.clone())
    }
}

/// The login uid the kernel keeps for `pid`, `None` when unset.
pub(crate) fn login_uid(pid: u32) -> Option<u32> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/loginuid")).ok()?;
    text.trim().parse().ok().filter(|uid| *uid != u32::MAX)
}

/// Every pending plan and the recent notices.
pub(crate) async fn pending(state: &DaemonState) -> IpcResponse {
    if let Some(refused) = secondary_refusal(state) {
        return refused;
    }
    let hub = match hub(state) {
        Ok(hub) => hub,
        Err(text) => return refusal(text),
    };
    let now = Instant::now();
    let config = state.config_path.as_deref();
    expire_pending(hub, config, audit(state), now).await;
    let plans = hub.approvals.list(now).iter().map(plan_view).collect();
    let notices = hub.notices.after(0).iter().map(notice_view).collect();
    IpcResponse::Agent {
        reply: AgentReply::Pending { plans, notices },
    }
}

/// Apply the pending plan `id` the operator approved, once its hash is the
/// `plan_hash` the operator was shown, and wait for its end.
pub(crate) async fn approve(
    state: &DaemonState,
    peer: Option<PeerCred>,
    id: String,
    plan_hash: String,
    via: Via,
) -> IpcResponse {
    if let Some(refused) = secondary_refusal(state) {
        return refused;
    }
    let hub = match hub(state) {
        Ok(hub) => Arc::clone(hub),
        Err(text) => return refusal(text),
    };
    let Some(jobs) = state.operator_rule_jobs.clone() else {
        return refusal(NO_ENGINE);
    };
    let approver = match IpcApprover::of(peer, state) {
        Ok(approver) => approver,
        Err(text) => return refusal(text),
    };
    let (now, audit) = (Instant::now(), audit(state));
    // The approval reads the credentials on disk itself, so a plan whose
    // credential changed gets its refusal and its reason there.
    expire_pending(&hub, None, audit.clone(), now).await;
    let pending = match hub.approvals.claim(&id, &plan_hash, now) {
        Ok(pending) => pending,
        Err(not) => return refusal(not_taken(not, via)),
    };
    let config = state.config_path.clone();
    // A task of its own, so a dropped request still ends the claim.
    let task = tokio::spawn(apply_claimed(
        hub, jobs, approver, pending, via, audit, config,
    ));
    task.await.unwrap_or_else(|_| refusal(NO_ENGINE))
}

async fn apply_claimed(
    hub: Arc<Hub>,
    jobs: OperatorRuleJobClient,
    approver: IpcApprover,
    pending: Pending,
    via: Via,
    audit: Option<AuditWriter>,
    config: Option<PathBuf>,
) -> IpcResponse {
    // The authority: the credentials of the tree the commit writes over,
    // read under the config write lock.
    let guard = credential::guard(
        pending.credential_id.clone(),
        pending.hash.clone(),
        pending.level,
        CREDENTIAL_CHANGED,
    );
    // The verdict cell of the staging that runs, which the check reads.
    let cell = Arc::new(Mutex::new(Arc::new(OnceLock::<Verdict>::new())));
    let classifier = {
        let cell = cell.clone();
        move || {
            let (hook, verdict) = tiers::classifier();
            *cell.lock().unwrap_or_else(PoisonError::into_inner) = verdict;
            hook
        }
    };
    let staged = move || {
        let staged = cell.lock().unwrap_or_else(PoisonError::into_inner).clone();
        staged.get().cloned()
    };
    let fresh = Arc::new(Mutex::new(None::<(AgentPlan, Option<Verdict>)>));
    // A new effect under a new hash refreshes the plan with the keep code;
    // under the same hash it cannot be shown again, so the plan ends.
    let refresh = {
        let (frozen, fresh) = (pending.clone(), fresh.clone());
        move |plan: AgentPlan, verdict: Option<Verdict>| -> Result<(), OperatorRulesError> {
            if plan.rules().plan_hash == frozen.plan.rules().plan_hash {
                return Err(OperatorRulesError::new(
                    ErrorCode::PlanConflict,
                    EFFECT_CHANGED_IN_PLACE,
                ));
            }
            *fresh.lock().unwrap_or_else(PoisonError::into_inner) = Some((plan, verdict));
            Err(OperatorRulesError::new(
                ErrorCode::TreeChanged,
                effect_changed(via),
            ))
        }
    };
    let outcome = match &pending.plan {
        AgentPlan::Policy(plan) => {
            let approved = ApprovedPlan {
                request_id: pending.id.clone(),
                operations: plan.operations().to_vec(),
                touched: plan.touched().to_owned(),
                limits: MCP_LIMITS,
                approved_by: approver.approval(),
                level: pending.level.as_str(),
            };
            let frozen = pending.clone();
            let check = move |plan: &PolicyPlan| {
                let verdict = staged();
                // A plan frozen with no verdict was never shown one.
                let seen = verdict.as_ref().filter(|_| frozen.verdict.is_some());
                if shown(plan.operations(), plan.rules(), seen) == frozen.shown() {
                    return Ok(());
                }
                refresh(AgentPlan::Policy(plan.clone()), verdict)
            };
            let id = &pending.credential_id;
            jobs.agent_apply_approved(id, approved, classifier, guard, check)
                .await
        }
        AgentPlan::Restore(restore) => {
            let approved = ApprovedRestore {
                request_id: pending.id.clone(),
                point: restore.point().clone(),
                approved_by: approver.approval(),
                level: pending.level.as_str(),
            };
            let (frozen, restore) = (pending.clone(), restore.clone());
            // What the restore writes must be what the operator read; its
            // byte-exactness and its verdict alone may move.
            let check = move |plan: &RestorePlan| {
                if !restore.shows_same(plan) {
                    return Err(OperatorRulesError::new(
                        ErrorCode::PlanConflict,
                        RESTORE_CHANGED,
                    ));
                }
                let verdict = staged();
                let seen = verdict.as_ref().filter(|_| frozen.verdict.is_some());
                if plan.byte_exact() == restore.byte_exact()
                    && shown(&[], plan.rules(), seen) == frozen.shown()
                {
                    return Ok(());
                }
                refresh(AgentPlan::Restore(plan.clone()), verdict)
            };
            let id = &pending.credential_id;
            jobs.agent_apply_approved_restore(id, approved, classifier, guard, check)
                .await
        }
    };
    // The guard runs only once a staging reaches it, and a keep code puts
    // the plan back to wait: after any refusal the credentials on disk
    // decide whether the plan still has its credential.
    let changed = match (&outcome, &config) {
        (Err(_), Some(config)) => {
            let now = OffsetDateTime::now_utc();
            let set = credentials_on_disk(config, now).await;
            set.and_then(|set| pending.credential_change(&set, credential::utc_date(now)))
        }
        _ => None,
    };
    // The engine refuses a node whose saved role is secondary with the code
    // of a node transition lock: the saved role tells them apart.
    let secondary = match (&outcome, changed) {
        (Err(error), None) if error.code == ErrorCode::PolicyOwnedByPrimary => {
            saved_secondary(config.as_deref()).await
        }
        _ => None,
    };
    let actor = agent_actor(&pending.credential_id);
    let (reply, decision) = match outcome {
        Ok(SubmitOutcome::Replay { receipt, .. })
            if receipt.persistence != PersistenceState::Prepared =>
        {
            let operation_id = receipt.operation_id.clone();
            let reply = AgentReply::Approved { receipt };
            (Ok(reply), Some(Decision::Approved { operation_id }))
        }
        Ok(
            SubmitOutcome::Accepted { operation_id, .. }
            | SubmitOutcome::Replay { operation_id, .. },
        ) => {
            let reply = match jobs.wait_terminal(&actor, &operation_id).await {
                Ok(receipt) => AgentReply::Approved { receipt },
                Err(error) => AgentReply::Unknown {
                    operation_id: operation_id.clone(),
                    message: terminal_safe(&error.message).into_owned(),
                },
            };
            (Ok(reply), Some(Decision::Approved { operation_id }))
        }
        Err(_) if changed.is_some() => {
            let error = OperatorRulesError::new(ErrorCode::PlanConflict, CREDENTIAL_CHANGED);
            (Err(error), Some(Decision::Rejected))
        }
        // A secondary will not take the plan; a transition lock on a node
        // that stays primary ends with the preview, so the plan waits.
        Err(error) if error.code == ErrorCode::PolicyOwnedByPrimary => {
            let text = match &secondary {
                Some(primary) => becoming_secondary(primary.as_deref()),
                None => ROLE_CHANGE_PENDING.to_owned(),
            };
            let decision = secondary.is_some().then_some(Decision::Rejected);
            (Err(OperatorRulesError::new(error.code, text)), decision)
        }
        Err(error) => {
            // A busy or briefly unavailable engine keeps the plan waiting;
            // any other refusal means it no longer applies as it stood.
            let keep = matches!(
                error.code,
                ErrorCode::AdmissionRejected
                    | ErrorCode::StorageUnavailable
                    | ErrorCode::RecoveryRequired
                    | ErrorCode::RevisionConflict
                    | ErrorCode::TreeChanged
            );
            (Err(error), (!keep).then_some(Decision::Stale))
        }
    };
    let ended = matches!(decision, Some(Decision::Stale | Decision::Rejected));
    let refreshed = fresh.lock().unwrap_or_else(PoisonError::into_inner).take();
    let refreshed = refreshed.filter(|_| changed.is_none());
    let new_hash = refreshed
        .as_ref()
        .map(|(plan, _)| plan.rules().plan_hash.clone());
    match refreshed {
        // The plan waits with its new effect, which the operator reads
        // before a new approval.
        Some((plan, verdict)) => hub.approvals.refresh(&pending, plan, verdict),
        None => hub.approvals.finish(&pending, decision),
    }
    if ended {
        let notices = &hub.notices;
        notices.push(
            &pending.credential_id,
            &pending.credential_name,
            NoticeKind::PendingRejected,
        );
    }
    let record = match (&reply, changed) {
        (Ok(_), _) => approver.record(&pending, "agent.approve", via, AuditResult::Ok),
        (Err(_), Some(why)) => approver
            .record(&pending, "agent.approve", via, AuditResult::Rejected)
            .with_errors([why.to_owned()]),
        (Err(error), None) => approver
            .record(&pending, "agent.approve", via, AuditResult::Rejected)
            .with_errors([error.code.as_str().to_owned()]),
    };
    // A refresh records the hash the operator approved and the one the
    // plan waits under now, both from the daemon's own plans.
    let record = match new_hash {
        Some(new_hash) => record
            .with_fields_before(pending.plan.rules().plan_hash.clone())
            .with_fields_after(new_hash),
        None => record,
    };
    write_audit(audit.clone(), record).await;
    if let Some(why) = changed.or(secondary.as_ref().map(|_| NODE_SECONDARY)) {
        let record = approver.record(&pending, "agent.reject", via, AuditResult::Rejected);
        write_audit(audit, record.with_errors([why.to_owned()])).await;
    }
    match reply {
        Ok(reply) => IpcResponse::Agent { reply },
        Err(error) => refusal(&error.message),
    }
}

/// `Some` with the primary's origin when the config on disk saves this node
/// as a secondary, which the running role does not show before a restart.
/// The test is the engine's own (`plan::primary_only`) on a shared read of
/// the config. `None` on any other role, on a config that does not load,
/// and without the cluster feature.
#[cfg(feature = "cluster")]
async fn saved_secondary(config: Option<&Path>) -> Option<Option<String>> {
    use crate::config::schema::ClusterRole;

    let config = config?.to_owned();
    let read = move || {
        let loaded =
            crate::config::loader::load_current_config(&config, OffsetDateTime::now_utc()).ok()?;
        let cluster = &loaded.config.cluster;
        (cluster.enabled && cluster.role == ClusterRole::Secondary).then(|| {
            cluster
                .peer
                .as_deref()
                .and_then(super::dispatch::peer_origin)
        })
    };
    // The load reads every file of the tree, so it runs off the async workers.
    tokio::task::spawn_blocking(read).await.ok().flatten()
}

#[cfg(not(feature = "cluster"))]
async fn saved_secondary(config: Option<&Path>) -> Option<Option<String>> {
    let _ = config;
    None
}

/// The refusal of an approval on a node that is becoming a secondary.
fn becoming_secondary(primary: Option<&str>) -> String {
    let primary = primary.map_or_else(String::new, |origin| format!(" at {origin}"));
    format!(
        "this node is becoming a cluster secondary, so Warden rejected the plan; approve \
         plans on the primary{primary}"
    )
}

/// Reject the pending plan `id`.
pub(crate) async fn reject(
    state: &DaemonState,
    peer: Option<PeerCred>,
    id: String,
    via: Via,
) -> IpcResponse {
    if let Some(refused) = secondary_refusal(state) {
        return refused;
    }
    let hub = match hub(state) {
        Ok(hub) => hub,
        Err(text) => return refusal(text),
    };
    let approver = match IpcApprover::of(peer, state) {
        Ok(approver) => approver,
        Err(text) => return refusal(text),
    };
    let (now, audit) = (Instant::now(), audit(state));
    let config = state.config_path.as_deref();
    expire_pending(hub, config, audit.clone(), now).await;
    let pending = match hub.approvals.reject(&id, now) {
        Ok(pending) => pending,
        Err(not) => return refusal(not_taken(not, via)),
    };
    let notices = &hub.notices;
    notices.push(
        &pending.credential_id,
        &pending.credential_name,
        NoticeKind::PendingRejected,
    );
    let record = approver.record(&pending, "agent.reject", via, AuditResult::Ok);
    write_audit(audit, record).await;
    IpcResponse::Agent {
        reply: AgentReply::Rejected {
            id: terminal_safe(&pending.id).into_owned(),
        },
    }
}

/// The agent entries of the journal older than `before`, newest first:
/// pages without one are read past, up to [`JOURNAL_PAGES_PER_READ`].
pub(crate) async fn journal(state: &DaemonState, before: Option<JournalCursor>) -> IpcResponse {
    if let Some(primary) = secondary_at(state) {
        return refusal(&format!(
            "this node is a cluster secondary; agents change policy only on the \
             primary{primary}, and its journal is there"
        ));
    }
    let Some(jobs) = state.operator_rule_jobs.as_ref() else {
        return refusal(NO_JOURNAL);
    };
    let mut before = before;
    for _ in 0..JOURNAL_PAGES_PER_READ {
        let mut page = match jobs.journal_page(before).await {
            Ok(page) => page,
            Err(error) => return refusal(&error.message),
        };
        page.entries.retain(is_agent_entry);
        if !page.entries.is_empty() || page.next_cursor.is_none() {
            return journal_view(page);
        }
        before = page.next_cursor;
    }
    journal_view(JournalPage {
        entries: Vec::new(),
        next_cursor: before,
    })
}

/// `page` with every text of every entry escaped; the cursor stays as the
/// engine gave it, since it goes back only as the next `before`.
fn journal_view(mut page: JournalPage) -> IpcResponse {
    let safe = |text: &mut String| *text = approval_view::escaped(text);
    for entry in &mut page.entries {
        // No `..`: a new field must be escaped or named here.
        let JournalEntry {
            actor,
            request_id,
            credential_id,
            tier: _,
            approved_by,
            level,
            created_unix_seconds: _,
            payload_hash,
            operations,
            complete: _,
            inverse_complete: _,
            outcome,
            audit_pending: _,
            restore,
        } = entry;
        // Read as get_journal reads it: the id is the agent actor's suffix.
        if credential_id.is_none() {
            *credential_id = actor.strip_prefix(AGENT_ACTOR_PREFIX).map(str::to_owned);
        }
        safe(actor);
        safe(request_id);
        credential_id.iter_mut().for_each(safe);
        if let Some(JournalApprover { uid: _, request_id }) = approved_by {
            request_id.iter_mut().for_each(safe);
        }
        level.iter_mut().for_each(safe);
        safe(payload_hash);
        operations.iter_mut().for_each(safe);
        match outcome {
            JournalOutcome::NotApplied { reason } => safe(reason),
            JournalOutcome::Applied | JournalOutcome::OutcomeUnknown => {}
        }
        match restore {
            JournalRestore::NotRestorable { reason } => safe(reason),
            JournalRestore::Restorable => {}
        }
    }
    IpcResponse::Agent {
        reply: AgentReply::Journal { page },
    }
}

/// Agents change policy only on the primary, so a secondary holds no plan
/// to list, approve or reject: each verb names the primary instead.
fn secondary_refusal(state: &DaemonState) -> Option<IpcResponse> {
    let primary = secondary_at(state)?;
    Some(refusal(&format!(
        "this node is a cluster secondary; approve plans on the primary{primary}"
    )))
}

/// On a secondary, " at ORIGIN" of its primary, or "" when it knows none.
fn secondary_at(state: &DaemonState) -> Option<String> {
    let primary = secondary_primary(state)?;
    Some(primary.map_or_else(String::new, |origin| format!(" at {origin}")))
}

fn hub(state: &DaemonState) -> Result<&Arc<Hub>, &'static str> {
    state.mcp.as_ref().ok_or(NO_AGENT_ACCESS)
}

/// The daemon's shared audit writer, which the agent server writes too.
fn audit(state: &DaemonState) -> Option<AuditWriter> {
    state.audit.clone()
}

/// Why a plan was not taken: the CLI is told the command to run. The TUI
/// runs no command, and its dialog is already where the plans are.
fn not_taken(not: NotTaken, via: Via) -> &'static str {
    match (not, via) {
        (NotTaken::Unknown, Via::Cli) => {
            "no pending plan has this id; it may have expired, been rejected or been approved: \
             run warden agent pending"
        }
        (NotTaken::Unknown, Via::Tui) => {
            "no pending plan has this id; it may have expired, been rejected or been approved"
        }
        (NotTaken::Changed, Via::Cli) => {
            "this is not the plan you were shown; run warden agent pending and read it again"
        }
        (NotTaken::Changed, Via::Tui) => "this is not the plan you were shown; read it again",
        (NotTaken::Busy, _) => "an approval of this plan is running already",
    }
}

/// Why an approval applied nothing as the plan's effect changed. The CLI
/// is told the command to run; the TUI shows the new plan from its top.
fn effect_changed(via: Via) -> &'static str {
    match via {
        Via::Cli => EFFECT_CHANGED,
        Via::Tui => {
            "the plan's effect changed since it was submitted, so nothing was applied; it keeps \
             waiting with its new effect: read it again, and approve it again if you agree"
        }
    }
}

fn refusal(message: &str) -> IpcResponse {
    IpcResponse::Error {
        message: terminal_safe(message).into_owned(),
    }
}

fn plan_view(pending: &Pending) -> PendingPlan {
    let safe = |text: &str| terminal_safe(text).into_owned();
    let (summary, more) = approval_view::summary(pending);
    PendingPlan {
        id: safe(&pending.id),
        plan_hash: safe(&pending.plan.rules().plan_hash),
        credential_name: safe(&pending.credential_name),
        credential_id: safe(&pending.credential_id),
        submitted: pending.submitted.format(&Rfc3339).unwrap_or_default(),
        expires: pending.expires().format(&Rfc3339).unwrap_or_default(),
        lines: approval_view::lines(pending),
        summary,
        more,
    }
}

fn notice_view(notice: &Notice) -> NoticeLine {
    NoticeLine {
        seq: notice.seq,
        at: notice.at.format(&Rfc3339).unwrap_or_default(),
        credential_name: terminal_safe(&notice.credential_name).into_owned(),
        text: notice.kind.text().to_owned(),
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
    use crate::config::journal::{append_journal_intent, append_journal_refused, JournalIntent};
    use crate::config::settings::ApiConfig;
    use crate::ipc::errors::{ipc_error, IpcError};
    use crate::mcp::access::Caller;
    use crate::mcp::catalog::ToolError;
    use crate::mcp::credential::{Level, SecretHash};
    use crate::mcp::dispatch::dispatch_for_mcp;
    use crate::mcp::tests::daemon_state;
    use crate::mcp::McpState;

    fn verbs() -> [IpcCommand; 4] {
        [
            IpcCommand::AgentPending,
            IpcCommand::AgentApprove {
                id: "p1".into(),
                plan_hash: "h".into(),
                via: Via::Cli,
            },
            IpcCommand::AgentReject {
                id: "p1".into(),
                via: Via::Tui,
            },
            IpcCommand::AgentJournal { before: None },
        ]
    }

    #[test]
    fn only_the_daemon_uid_skips_the_token() {
        let state = daemon_state();
        let uid = Some(state.daemon_uid);
        let other = Some(state.daemon_uid.wrapping_add(1));
        let verbs = verbs();
        let reload = IpcCommand::Reload { token: None };
        let shutdown = IpcCommand::Shutdown { token: None };
        for hash in [None, Some(String::new()), Some("hash".to_owned())] {
            state.api_token_hash.store(Arc::new(hash));
            for verb in &verbs {
                assert!(admitted_without_token(verb, uid, &state));
                assert!(!admitted_without_token(verb, other, &state));
                assert!(!admitted_without_token(verb, None, &state));
            }
            assert!(admitted_without_token(&reload, uid, &state));
            assert!(!admitted_without_token(&reload, other, &state));
            assert!(!admitted_without_token(&reload, None, &state));
            assert!(!admitted_without_token(&shutdown, uid, &state));
        }
    }

    /// The agent server refuses the agent verbs at its allowlist, and
    /// `dispatch_authorized`, its next step, refuses them too.
    #[tokio::test]
    async fn the_agent_server_path_refuses_every_approval_verb() {
        let dir = tempfile::tempdir().unwrap();
        let state = McpState {
            daemon: Arc::new(daemon_state()),
            api: crate::api::handlers::tests::test_state_with_stats(),
            hub: Hub::new(&ApiConfig::default(), dir.path().to_path_buf()),
        };
        let caller = Caller {
            credential_id: "abcdefghijkl".into(),
            name: "agent".into(),
            level: Level::AskForApproval,
            logs: true,
            applies_per_hour: Some(30),
            peer: std::net::IpAddr::from([127, 0, 0, 1]),
            hash: SecretHash::default(),
        };
        for verb in verbs() {
            let name = verb.action_name();
            let result = dispatch_for_mcp(&state, &caller, verb.clone()).await;
            assert_eq!(result, Err(ToolError::NotAllowed), "{name}");
            let peer = Some(state.daemon.daemon_uid);
            let reply =
                crate::ipc::socket_server::dispatch_authorized(verb, peer, None, &state.daemon)
                    .await;
            assert_eq!(reply, ipc_error(IpcError::InvalidCommand), "{name}");
        }
    }

    /// The list fields name the credential by id and the plan by its first
    /// operation, escaped as the view is.
    #[tokio::test]
    async fn a_pending_plan_carries_its_credential_id_and_an_escaped_summary() {
        use crate::mcp::pending::Approvals;
        use crate::operator_rules::Operation;
        use crate::policy_write::{PlanView, PolicyOp, PolicyRequest, Tier};

        let dir = tempfile::tempdir().unwrap();
        let (daemon, _stop) = crate::mcp::tests::job_daemon(dir.path()).await;
        let jobs = daemon.operator_rule_jobs.clone().unwrap();
        let list = PolicyOp::CustomList;
        let operations = vec![
            list(Operation::SetMetadata {
                id: "spare".into(),
                display_name: None,
                description: Some("a\u{200b}b\u{E0041}c".into()),
            }),
            list(Operation::Mount {
                id: "spare".into(),
                profile_id: "household".into(),
            }),
            list(Operation::AddRawRule {
                id: "spare".into(),
                rule: "||b.example^".into(),
            }),
        ];
        let request = PolicyRequest {
            request_id: "r1".into(),
            expected_config_revision: jobs.metadata().await.unwrap().config_revision,
            operations,
        };
        let two = |_: &PlanView<'_>| Tier::Two;
        let prepared = jobs.agent_plan("agentagent01", request, MCP_LIMITS, two);
        let plan = prepared.await.unwrap().plan;
        let hash = plan.rules().plan_hash.clone();
        let caller = Caller {
            credential_id: "agentagent01".into(),
            name: "helper".into(),
            level: Level::AskForApproval,
            logs: false,
            applies_per_hour: None,
            peer: std::net::IpAddr::from([127, 0, 0, 1]),
            hash: SecretHash::default(),
        };
        let take = move || Ok((AgentPlan::Policy(plan), None, Vec::new()));
        let (pending, _) = Approvals::default()
            .submit(&caller, ("r1", &hash), Instant::now(), take)
            .unwrap();

        let view = plan_view(&pending);
        assert_eq!(view.credential_id, "agentagent01");
        assert_eq!(view.credential_id, pending.credential_id);
        let submitted = OffsetDateTime::parse(&view.submitted, &Rfc3339).unwrap();
        assert_eq!(submitted, pending.submitted);
        assert_eq!(
            view.summary,
            "custom list spare: set metadata; description = \"a\\u{200b}b\\u{e0041}c\""
        );
        assert_eq!(view.more, 2);
    }

    /// Each approver takes a fresh IPC request id under this daemon's
    /// instance id.
    #[test]
    fn two_approvers_get_distinct_ids_under_the_daemon_instance_id() {
        let mut state = crate::mcp::tests::daemon_state();
        crate::mcp::tests::with_instance_id(&mut state, "feedface");
        let peer = Some(PeerCred {
            uid: 1000,
            pid: Some(std::process::id()),
            login_uid: None,
        });
        let first = IpcApprover::of(peer, &state).unwrap().request_id.unwrap();
        let second = IpcApprover::of(peer, &state).unwrap().request_id.unwrap();
        assert!(first.starts_with("feedface-"), "{first}");
        assert!(second.starts_with("feedface-"), "{second}");
        assert_ne!(first, second);
    }

    /// The journal names the process that approved, so a peer the kernel
    /// gave no pid for approves and rejects nothing.
    #[tokio::test]
    async fn a_peer_without_a_pid_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _shutdown) = crate::mcp::tests::job_daemon(dir.path()).await;
        state.mcp = Some(Hub::new(&ApiConfig::default(), dir.path().to_path_buf()));
        let peer = PeerCred {
            uid: state.daemon_uid,
            pid: None,
            login_uid: None,
        };
        let refused = IpcResponse::Error {
            message: NO_PEER.into(),
        };
        let approved = approve(&state, Some(peer), "p1".into(), "h".into(), Via::Cli).await;
        assert_eq!(approved, refused);
        assert_eq!(
            reject(&state, Some(peer), "p1".into(), Via::Cli).await,
            refused
        );
        assert_eq!(reject(&state, None, "p1".into(), Via::Cli).await, refused);
    }

    /// A plan that is gone or changed tells the CLI the command to run. The
    /// TUI runs no command, and its dialog is already where the plans are.
    #[tokio::test]
    async fn a_refused_plan_names_the_command_to_the_cli_only() {
        let dir = tempfile::tempdir().unwrap();
        let (mut state, _shutdown) = crate::mcp::tests::job_daemon(dir.path()).await;
        state.mcp = Some(Hub::new(&ApiConfig::default(), dir.path().to_path_buf()));
        let peer = Some(PeerCred {
            uid: state.daemon_uid,
            pid: Some(1),
            login_uid: None,
        });
        let message = |reply: IpcResponse| match reply {
            IpcResponse::Error { message } => message,
            other => panic!("{other:?}"),
        };
        let cli = message(approve(&state, peer, "p1".into(), "h".into(), Via::Cli).await);
        assert_eq!(
            cli,
            "no pending plan has this id; it may have expired, been rejected or been approved: \
             run warden agent pending"
        );
        let tui = [
            approve(&state, peer, "p1".into(), "h".into(), Via::Tui).await,
            reject(&state, peer, "p1".into(), Via::Tui).await,
        ];
        for tui in tui.map(message) {
            assert_eq!(
                tui,
                "no pending plan has this id; it may have expired, been rejected or been approved"
            );
        }
        assert_eq!(
            not_taken(NotTaken::Changed, Via::Tui),
            "this is not the plan you were shown; read it again"
        );
        assert_eq!(
            not_taken(NotTaken::Changed, Via::Cli),
            "this is not the plan you were shown; run warden agent pending and read it again"
        );
        assert_eq!(
            effect_changed(Via::Cli),
            "the plan's effect changed since it was submitted, so nothing was applied; it keeps \
             waiting with its new effect: run warden agent pending, read it again, and approve it \
             again if you agree"
        );
        let tui = effect_changed(Via::Tui);
        assert!(!tui.contains("warden"), "{tui}");
        assert_eq!(
            tui,
            "the plan's effect changed since it was submitted, so nothing was applied; it keeps \
             waiting with its new effect: read it again, and approve it again if you agree"
        );
    }

    /// Pending, approve, reject and the journal each refuse on a secondary,
    /// before the hub, the peer or the journal is read, and name its primary
    /// by origin; the journal says where agent changes are instead.
    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn a_secondary_refuses_an_approval_and_names_its_primary() {
        let mut state = daemon_state();
        let peer = "https://u:p@192.0.2.10:8080/x".to_owned();
        let observe = crate::cluster::ClusterObserve::new_secondary(None, peer, 45);
        state.cluster_observe = Some(Arc::new(observe));
        let peer = Some(PeerCred {
            uid: state.daemon_uid,
            pid: None,
            login_uid: None,
        });
        let refused = IpcResponse::Error {
            message: "this node is a cluster secondary; approve plans on the primary at \
                      https://192.0.2.10:8080"
                .into(),
        };
        let approved = approve(&state, peer, "p1".into(), "h".into(), Via::Cli).await;
        assert_eq!(approved, refused, "approve");
        assert_eq!(pending(&state).await, refused, "pending");
        let rejected = reject(&state, peer, "p1".into(), Via::Tui).await;
        assert_eq!(rejected, refused, "reject");
        let journal_refused = IpcResponse::Error {
            message: "this node is a cluster secondary; agents change policy only on the \
                      primary at https://192.0.2.10:8080, and its journal is there"
                .into(),
        };
        assert_eq!(journal(&state, None).await, journal_refused, "journal");
    }

    /// An intent of `actor` created at `created`, with no receipt behind it.
    fn intent(actor: &str, request_id: &str, created: u64) -> JournalIntent {
        JournalIntent {
            actor: actor.into(),
            request_id: request_id.into(),
            credential_id: actor.strip_prefix("mcp:").map(str::to_owned),
            tier: 1,
            approved_by: None,
            level: None,
            created_unix_seconds: created,
            operations: vec![format!("list.create {request_id}")],
            inverse: Vec::new(),
            payload_hash: "a".repeat(64),
        }
    }

    fn now() -> u64 {
        u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap()
    }

    fn page_of(reply: IpcResponse) -> JournalPage {
        match reply {
            IpcResponse::Agent {
                reply: AgentReply::Journal { page },
            } => page,
            other => panic!("not a journal page: {other:?}"),
        }
    }

    /// The journal refuses controls and bidi marks in its texts, so the
    /// zero-width space and a tag character stand for the hostile text.
    #[tokio::test]
    async fn the_journal_verb_lists_only_agent_entries_with_hostile_text_escaped() {
        assert_eq!(journal(&daemon_state(), None).await, refusal(NO_JOURNAL));
        let now = now();
        let mut approved = intent("mcp:agent\u{200b}01", "r\u{200b}1", now - 1);
        approved.tier = 2;
        approved.approved_by = Some(JournalApproval {
            uid: 1000,
            pid: Some(42),
            login_uid: Some(1000),
            request_id: Some("d\u{200b}7".into()),
        });
        approved.operations = vec!["list.create a\u{200b}b\u{E0041}c".into()];
        let refused = intent("mcp:agent\u{200b}01", "r2", now - 2);
        let dir = tempfile::tempdir().unwrap();
        let (daemon, _stop) = crate::mcp::tests::job_daemon(dir.path()).await;
        let writer = daemon.audit.as_ref().unwrap();
        let operator = intent("uid:0", "o1", now);
        for entry in [&operator, &approved, &refused] {
            append_journal_intent(writer, entry).unwrap();
        }
        append_journal_refused(writer, &refused, "stale\u{200b} revision").unwrap();

        let page = page_of(journal(&daemon, None).await);
        let [approved, refused] = page.entries.as_slice() else {
            panic!("the two agent entries: {page:?}");
        };
        assert_eq!(approved.actor, "mcp:agent\\u{200b}01");
        assert_eq!(approved.request_id, "r\\u{200b}1");
        assert_eq!(approved.credential_id.as_deref(), Some("agent\\u{200b}01"));
        let approver = approved.approved_by.as_ref().unwrap();
        assert_eq!(approver.request_id.as_deref(), Some("d\\u{200b}7"));
        assert_eq!(approved.operations, ["list.create a\\u{200b}b\\u{e0041}c"]);
        let reason = "stale\\u{200b} revision".to_owned();
        assert_eq!(refused.outcome, JournalOutcome::NotApplied { reason });
        assert_eq!(page.next_cursor, None);
    }

    /// Every text of an entry is escaped, the restore reason too; the
    /// cursor goes back as the engine gave it.
    #[test]
    fn the_journal_reply_escapes_every_text_but_the_cursor() {
        let page = |text: &str| JournalPage {
            entries: vec![entry(text)],
            next_cursor: Some(JournalCursor {
                created_unix_seconds: 1,
                actor: "mcp:a\u{200b}".into(),
                request_id: "r\u{200b}".into(),
                payload_hash: "a".repeat(64),
            }),
        };
        let hostile = "a\u{1b}[2J\u{202e}b\u{200b}c\u{E0041}d";
        let shown = "a\\u{1b}[2J\\u{202e}b\\u{200b}c\\u{e0041}d";
        let reply = journal_view(page(hostile));
        assert_eq!(page_of(reply), page(shown));
    }

    /// An entry with `text` in every text field.
    fn entry(text: &str) -> JournalEntry {
        JournalEntry {
            actor: text.into(),
            request_id: text.into(),
            credential_id: Some(text.into()),
            tier: 2,
            approved_by: Some(JournalApprover {
                uid: 1000,
                request_id: Some(text.into()),
            }),
            level: Some(text.into()),
            created_unix_seconds: 1,
            payload_hash: text.into(),
            operations: vec![text.into(); 2],
            complete: true,
            inverse_complete: true,
            outcome: JournalOutcome::NotApplied {
                reason: text.into(),
            },
            audit_pending: false,
            restore: JournalRestore::NotRestorable {
                reason: text.into(),
            },
        }
    }

    /// An agent entry without a credential id names it from its actor, as
    /// get_journal does, escaped; an operator entry still names none.
    #[test]
    fn an_entry_without_a_credential_id_takes_it_from_its_agent_actor() {
        let without = |actor: &str| JournalEntry {
            credential_id: None,
            ..entry(actor)
        };
        let page = JournalPage {
            entries: vec![
                without("mcp:abc"),
                without("mcp:a\u{200b}c"),
                without("uid:0"),
            ],
            next_cursor: None,
        };
        let page = page_of(journal_view(page));
        let ids: Vec<_> = page
            .entries
            .iter()
            .map(|entry| entry.credential_id.as_deref())
            .collect();
        assert_eq!(ids, [Some("abc"), Some("a\\u{200b}c"), None]);
    }

    /// Pages of other actors only are read past up to the cap, which
    /// answers no rows and the cursor; the next read goes on from it.
    #[tokio::test]
    async fn the_journal_verb_reads_past_pages_without_agent_entries() {
        use crate::config::journal::MAX_JOURNAL_PAGE_ENTRIES;

        let now = now();
        let capped = MAX_JOURNAL_PAGE_ENTRIES * JOURNAL_PAGES_PER_READ;
        let others = capped + MAX_JOURNAL_PAGE_ENTRIES + 10;
        let dir = tempfile::tempdir().unwrap();
        let (daemon, _stop) = crate::mcp::tests::job_daemon(dir.path()).await;
        let writer = daemon.audit.as_ref().unwrap();
        // Newest first, so the operator's entries come before the agent's.
        for i in 0..others {
            append_journal_intent(writer, &intent("uid:0", &format!("o{i:03}"), now)).unwrap();
        }
        append_journal_intent(writer, &intent("mcp:agent01", "r1", now - 1)).unwrap();

        let first = page_of(journal(&daemon, None).await);
        assert!(first.entries.is_empty(), "{first:?}");
        let cursor = first.next_cursor.unwrap();
        assert_eq!(cursor.request_id, format!("o{:03}", others - capped));
        let second = page_of(journal(&daemon, Some(cursor)).await);
        let [entry] = second.entries.as_slice() else {
            panic!("the agent entry: {second:?}");
        };
        assert_eq!(entry.request_id, "r1");
        assert_eq!(second.next_cursor, None);
    }
}

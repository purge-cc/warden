//! The apply, submit and status tools, and [`stage`], which the plan tools
//! call.
//!
//! A plan tool stages its operations and answers with the plan's id, hash
//! and request id, its tier, its operations in short form and the profiles
//! it affects. The apply repeats all of them, so the client's prompt shows
//! what the person approves, and the engine refuses a repetition that
//! differs from the stored plan. The credential's level decides how a plan
//! applies: under Ask for approval every plan is submitted and waits for
//! the operator; under Automatic a plan applies through `apply_confirmed`,
//! except a plan with a change the classifier cannot judge, which waits for
//! the operator too. A tier-3 plan is never kept.
//!
//! Every call to an apply tool or to `submit` counts against the
//! credential's hourly limit, also when it is refused. `plan_status` never
//! counts, so an agent at its limit can still read what became of its
//! changes.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};
use rmcp::model::CallToolResult;
use serde_json::{json, Map, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::cap::{clean, finish, fit_lists, MAX_COPY_BYTES};
use crate::api::operator_rule_jobs::{
    agent_actor, OperatorRuleJobClient, RepeatedPlan, SubmitOutcome,
};
use crate::config::audit::{AuditEvent, AuditRecord, AuditResult, AuditWriter, UorAuditOrigin};
use crate::config::loader;
use crate::ipc::errors::strip_source_excerpts;
use crate::mcp::access::Caller;
use crate::mcp::approval_view;
use crate::mcp::catalog::{callable, Access, ToolError, ToolFuture, ToolSpec};
use crate::mcp::coverage::{DEFAULT_OVERRIDE, DEFAULT_STRICTER};
use crate::mcp::credential::{self, CredentialSet, ExpiryState, Level};
use crate::mcp::errors::{forwards, scrub_paths, tool_error, CREDENTIAL_CHANGED};
use crate::mcp::hub::Hub;
use crate::mcp::limits::{LimitHit, MAX_UNAPPLIED_PER_CREDENTIAL, MCP_LIMITS};
use crate::mcp::notices::NoticeKind;
use crate::mcp::pending::{Decision, Pending, Refused};
use crate::mcp::tiers::{self, Verdict};
use crate::mcp::tools::read::{config_list_ids, hide_list_ids, hide_macs};
use crate::mcp::McpState;
use crate::operator_rules::{ErrorCode, OperatorRulesError, PersistenceState, Plan, Receipt};
use crate::policy_write::restore::{RestorePoint, RestoreRequest, ANOTHER_ACTOR};
use crate::policy_write::{PlanView, PolicyOp, PolicyRequest, Tier, MAX_OPERATIONS};

pub static TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "apply_confirmed",
        description: "Apply a plan; only an Automatic credential has this tool, and the client \
                      may confirm it with the person first. Show the plan to the person and \
                      ask before you call it: Warden cannot check that anyone was asked. Pass \
                      plan_id, plan_hash, request_id, operations and affected_profiles exactly \
                      as the plan tool gave them; Warden refuses a plan that differs, has \
                      expired (15 minutes after it was made), is stale or belongs to another \
                      credential. A plan whose sent_with is submit waits for the operator: it \
                      is refused here, and that refusal does not count. Each call counts \
                      against this credential's hourly apply limit, also when it is refused; \
                      the same request_id sent again after a lost reply gives the first \
                      receipt back and does not count. The answer is the receipt of a change \
                      Warden took in; read its outcome with plan_status after the \
                      retry_after_seconds the answer gives, if it gives one.",
        input_schema: apply_schema,
        access: Access::Confirmed,
        secondary_ok: false,
        idempotent: false,
        handler: apply_confirmed,
    },
    ToolSpec {
        name: "submit",
        description: "Submit a plan for the operator's approval. Pass plan_id, plan_hash, \
                      request_id, operations and affected_profiles exactly as the plan tool \
                      gave them. Submitting changes nothing: Warden keeps the plan for 24 \
                      hours, and the operator approves or rejects it in Warden, in its TUI or \
                      with warden agent approve ID, never through this connection. A \
                      credential holds at most 5 pending plans. Each call counts against this credential's hourly apply \
                      limit, also when it is refused; the same request_id sent again after a \
                      lost reply gives the first answer back and does not count. Read what \
                      became of the plan with plan_status and the pending_id this gives.",
        input_schema: apply_schema,
        access: Access::Submit,
        secondary_ok: false,
        idempotent: false,
        handler: submit,
    },
    ToolSpec {
        name: "plan_status",
        description: "The state of a change this credential sent: pass as id the \
                      operation_id an apply gave, or the pending_id a submit gave. For an \
                      apply it gives the receipt: whether the change is prepared, committed \
                      or aborted, whether it changes the policy (false once aborted), whether \
                      the daemon loaded it, and any diagnostics. For a submitted plan it tells \
                      whether it still waits for the operator or was rejected, expired or \
                      stale; once the operator approves it, the receipt of its change. A \
                      change of another credential is not found. While an applied change \
                      is not live yet, its receipt answer gives retry_after_seconds: wait \
                      that long before you ask again, and stop asking about the change once a \
                      receipt answer has none. A plan that waits for the operator has none. \
                      Calls here never count against the apply limit.",
        input_schema: plan_status_schema,
        access: Access::Read,
        secondary_ok: false,
        idempotent: false,
        handler: plan_status,
    },
];

/// The longest plan id, plan hash, request id or operation id taken back.
pub(super) const MAX_ID: usize = 128;
/// The longest short-form operation an apply repeats: [`stage`] keeps only
/// lines `clean` leaves whole, at most 256 characters of 4 bytes each.
const MAX_LINE: usize = 1_024;
/// The most affected profiles an apply repeats.
const MAX_PROFILES: usize = 1_024;
/// The room a plan answer gives its operations. The ids, the profiles, the
/// keys its tool adds and the reasons, warnings and recipients share the
/// rest of one copy; the recipients are cut first and the reasons last.
const LINES_ROOM: usize = MAX_COPY_BYTES * 3 / 4;
/// Diagnostics a receipt shows; the engine adds one per failed step.
const MAX_DIAGNOSTICS: usize = 8;
/// What the agent reads for a reload the upstream rebuild refused: the
/// rebuild error can quote a fallback or forwarding server the agent
/// never read. The operator's receipt keeps the full reason.
const UPSTREAM_REBUILD_REFUSED: &str =
    "the daemon could not build the new upstream; the previous upstream stays";
/// Text each upstream rebuild error holds.
// shortcut: follows the texts of the upstream constructors, so a new
// error text there that quotes a server passes; tag the rejection where
// the daemon builds the upstream if one does.
const UPSTREAM_REBUILD_ERRORS: [&str; 5] = [
    "DoT ",
    "DoQ ",
    "DoH ",
    "plain upstream",
    "upstream generation",
];
pub(super) const PLAN_MINUTES: u32 = 15;
/// How long an agent waits before it reads a change that is not live yet; a
/// hint, because a held call meets client timeouts and holds an admission slot.
const RETRY_AFTER_SECONDS: u64 = 10;
/// The key of the rows a plan tool adds to its answer, one per operation it
/// describes.
pub(super) const TOOL_ROWS: &str = "lists";
/// How long the engine keeps an unapplied plan.
const PLAN_LIFE: Duration = Duration::from_secs(PLAN_MINUTES as u64 * 60);

const NO_ENGINE: ToolError = ToolError::Daemon {
    code: "daemon_error",
    text: "the Warden daemon could not take this change; the operator can check its log",
};

const TOO_MANY_PLANS: ToolError = ToolError::Daemon {
    code: "plan_limit",
    text: "this credential holds 8 plans it has not applied; apply one, or wait until one \
           expires 15 minutes after it was made",
};

pub(in crate::mcp::tools) const UNSHOWABLE: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "an operation of this plan holds a control or invisible character, or reads longer \
           than 256 characters in short form, so the client could not show it to the person; \
           change that value",
};

const TOO_LONG: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "the operations of this plan do not fit one reply in short form; split the plan",
};

const BAD_APPLY: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "an apply takes plan_id, plan_hash, request_id, operations and affected_profiles, \
           each as the plan tool gave it, and nothing else",
};

const BAD_STATUS: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "plan_status takes only id: the operation_id an apply gave, or the pending_id a \
           submit gave",
};

/// A status read that found every blocking slot of the engine taken. The
/// shared text of this code names open plans and undo data, and a read
/// needs neither.
const BUSY_READ: ToolError = ToolError::Daemon {
    code: ErrorCode::AdmissionRejected.as_str(),
    text: "Warden is busy, so it could not read this state now; read it again in a few \
           seconds. The change itself is not affected.",
};

/// The restore of another credential's point, which only the operator may
/// make.
const NEEDS_APPROVAL: ToolError = ToolError::Daemon {
    code: "needs_approval",
    text: "plan_restore restores only this credential's own changes, so Warden did not keep \
           this one; ask the operator to restore another credential's change",
};

const NO_CHANGE: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: crate::api::operator_rule_jobs::NO_CHANGE,
};

const TOO_MANY_PENDING: ToolError = ToolError::Daemon {
    code: "plan_limit",
    text: "this credential has 5 plans waiting for the operator's approval; ask the operator \
           to approve or reject one, or wait until one expires 24 hours after it was submitted",
};

/// What the write tools keep across calls.
#[derive(Debug, Default)]
pub struct Writes {
    /// The plans each credential is staging now. They count toward its cap
    /// with the plans it holds, so calls that run at once cannot pass the
    /// cap together.
    staging: Mutex<HashMap<String, usize>>,
    /// The verdicts of the plans staged in the last 15 minutes, with the
    /// text of each row they take out, by plan id, so a submission freezes
    /// what its plan was staged with.
    verdicts: Mutex<HashMap<String, (Instant, Frozen)>>,
}

/// What a submission freezes of the stage of its plan: the verdict, and
/// the text of each row the plan takes out.
type Frozen = (Verdict, Vec<Option<String>>);

/// One staging counted in [`Writes`] until it is dropped.
struct Staging<'a> {
    writes: &'a Writes,
    credential_id: &'a str,
}

impl Writes {
    /// Every change leaves the map whole, so a lock poisoned by a panic
    /// elsewhere still guards true counts.
    fn reserve<'a>(
        &'a self,
        credential_id: &'a str,
        held: usize,
    ) -> Result<Staging<'a>, ToolError> {
        let mut staging = self.staging.lock().unwrap_or_else(PoisonError::into_inner);
        let running = staging.get(credential_id).copied().unwrap_or(0);
        if held.saturating_add(running) >= MAX_UNAPPLIED_PER_CREDENTIAL {
            return Err(TOO_MANY_PLANS);
        }
        staging.insert(credential_id.to_owned(), running.saturating_add(1));
        Ok(Staging {
            writes: self,
            credential_id,
        })
    }

    /// Keep what plan `plan_id` was staged with, dropping what plans the
    /// engine no longer keeps were staged with.
    fn keep_verdict(&self, plan_id: &str, frozen: Frozen, now: Instant) {
        let mut verdicts = self.verdicts.lock().unwrap_or_else(PoisonError::into_inner);
        verdicts.retain(|_, (at, _)| now.saturating_duration_since(*at) < PLAN_LIFE);
        verdicts.insert(plan_id.to_owned(), (now, frozen));
    }

    fn take_verdict(&self, plan_id: &str) -> Option<Frozen> {
        let mut verdicts = self.verdicts.lock().unwrap_or_else(PoisonError::into_inner);
        verdicts.remove(plan_id).map(|(_, frozen)| frozen)
    }
}

impl Drop for Staging<'_> {
    fn drop(&mut self) {
        let mut staging = self
            .writes
            .staging
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match staging.get(self.credential_id).copied() {
            Some(running) if running > 1 => {
                staging.insert(self.credential_id.to_owned(), running - 1);
            }
            _ => {
                staging.remove(self.credential_id);
            }
        }
    }
}

/// The call a plan tool stages for.
pub struct CallCtx {
    pub state: Arc<McpState>,
    pub caller: Caller,
}

/// A plan the engine holds for the caller, as its answer shows it.
#[derive(Debug, Clone, PartialEq)]
pub struct StagedPlan {
    pub plan_id: String,
    pub plan_hash: String,
    pub request_id: String,
    pub tier: Tier,
    /// What the apply repeats.
    pub repeated: RepeatedPlan,
    /// What the classifier found: what made the plan tier 2, for the
    /// agent, and what it changes in filtering, for the approver.
    pub verdict: Option<Verdict>,
    /// The tier floors of a restore, which no verdict holds: one reason
    /// row each, with no operation.
    pub floors: Vec<&'static str>,
    /// Who the plan changes filtering for, `default:unknown-clients` among
    /// them when it touches the default profile.
    pub recipients: Vec<String>,
    /// The rules in every custom list once the plan applies.
    pub rules_after: usize,
    pub warnings: Vec<String>,
    /// Keys the plan's tool adds to the answer; a key the answer sets
    /// itself wins. `TOOL_ROWS` is the tool's row list, an array: it is cut
    /// after the recipients and before the warnings.
    pub extra: Map<String, Value>,
    /// The answer [`Self::fit_or_drop`] measured, the one the agent reads.
    measured: Option<CallToolResult>,
}

impl StagedPlan {
    /// Engine plan `plan_id` as its answer shows it; `rules` gives its hash,
    /// its request id and its impact.
    pub fn new(
        plan_id: String,
        rules: &Plan,
        tier: Tier,
        repeated: RepeatedPlan,
        verdict: Option<Verdict>,
        extra: Map<String, Value>,
    ) -> Self {
        Self {
            plan_id,
            plan_hash: rules.plan_hash.clone(),
            request_id: rules.request.request_id.clone(),
            tier,
            repeated,
            verdict,
            floors: Vec::new(),
            recipients: rules.impacted_recipients.clone(),
            rules_after: rules.rules_after,
            warnings: rules.warnings.clone(),
            extra,
            measured: None,
        }
    }

    /// This plan, holding its answer for `caller`, if the client can show
    /// its operations and the answer fits one reply. Otherwise the engine
    /// drops it: the agent never reads it, so it must not hold a slot for
    /// its 15 minutes.
    pub fn fit_or_drop(
        mut self,
        jobs: &OperatorRuleJobClient,
        caller: &Caller,
    ) -> Result<Self, ToolError> {
        let measured = if showable(&self.repeated.operations) {
            self.build(caller)
        } else {
            Err(UNSHOWABLE)
        };
        match measured {
            Ok(answer) => {
                self.measured = Some(answer);
                Ok(self)
            }
            Err(error) => {
                jobs.agent_drop(&caller.credential_id, &self.plan_id);
                Err(error)
            }
        }
    }

    /// The plan tool's answer, as [`Self::fit_or_drop`] measured it; a
    /// plan it did not measure has none.
    pub fn answer(&self) -> Result<CallToolResult, ToolError> {
        self.measured.clone().ok_or(NO_ENGINE)
    }

    /// The tool that takes this plan for `caller`: the level decides,
    /// except that a plan [`Self::needs_operator`] waits for the operator
    /// at every level.
    pub fn sent_with(&self, caller: &Caller) -> &'static str {
        match caller.level {
            Level::Automatic if self.needs_operator().is_none() => "apply_confirmed",
            _ => "submit",
        }
    }

    /// The first reason of this plan that only the operator may judge:
    /// what the classifier cannot read, or a restore it cannot trust.
    pub fn needs_operator(&self) -> Option<&'static str> {
        let reasons = self.verdict.iter().flat_map(|verdict| &verdict.reasons);
        let mut rules = reasons
            .map(|reason| reason.rule)
            .chain(self.floors.iter().copied());
        rules.find(|rule| tiers::OPERATOR_ONLY.contains(rule))
    }

    /// A plan tool's answer: the keys the tool adds, what the apply
    /// repeats, the tool that takes it, its impact, and what made it tier
    /// 2, one row per operation for the agent. [`stage`] checked that the
    /// operations fit; the recipients are cut first, then the tool's rows,
    /// then the warnings, then the reasons.
    fn build(&self, caller: &Caller) -> Result<CallToolResult, ToolError> {
        let sent_with = self.sent_with(caller);
        let tool_rows = self.extra.get(TOOL_ROWS).and_then(Value::as_array);
        let mut head: Map<String, Value> = self
            .extra
            .iter()
            .filter(|(key, _)| key.as_str() != TOOL_ROWS)
            .map(|(key, value)| (clean(key), clean_value(value)))
            .collect();
        head.insert("plan_id".into(), json!(self.plan_id));
        head.insert("plan_hash".into(), json!(self.plan_hash));
        head.insert("request_id".into(), json!(self.request_id));
        head.insert("tier".into(), json!(self.tier as u8));
        head.insert("level".into(), json!(caller.level.as_str()));
        head.insert("sent_with".into(), json!(sent_with));
        head.insert("expires_in_minutes".into(), json!(PLAN_MINUTES));
        head.insert("operations".into(), json!(self.repeated.operations));
        let profiles: Vec<String> = self
            .repeated
            .affected_profiles
            .iter()
            .map(|id| clean(id))
            .collect();
        head.insert("affected_profiles".into(), json!(profiles));
        head.insert("rules_after".into(), json!(self.rules_after));
        let reasons = self.verdict.iter().flat_map(|verdict| &verdict.reasons);
        let rows = reasons
            .map(|reason| match reason.op_index {
                Some(index) => json!({"operation": index + 1, "rule": reason.rule}),
                None => {
                    json!({"operation": null, "rule": reason.rule, "found": clean(&reason.agent_subject)})
                }
            })
            .chain(self.floors.iter().map(|floor| json!({"operation": null, "rule": floor})))
            .collect();
        let cleaned = |texts: &[String]| texts.iter().map(|text| json!(clean(text))).collect();
        let mut lists = vec![("reasons", rows), ("warnings", cleaned(&self.warnings))];
        if let Some(tool_rows) = tool_rows {
            lists.push((TOOL_ROWS, tool_rows.iter().map(clean_value).collect()));
        }
        lists.push(("recipients", cleaned(&self.recipients)));
        let fitted = fit_lists(head, lists);
        let count = self.repeated.operations.len();
        let plural = if count == 1 { "" } else { "s" };
        let summary = if sent_with == "apply_confirmed" {
            format!(
                "Plan of {count} operation{plural}. Show it to the person and ask before you \
                 apply it, then send it with apply_confirmed, repeating plan_id, plan_hash, \
                 request_id, operations and affected_profiles as given."
            )
        } else {
            format!(
                "Plan of {count} operation{plural}. Send it with submit, repeating plan_id, \
                 plan_hash, request_id, operations and affected_profiles as given; it then \
                 waits for the operator's approval in Warden."
            )
        };
        finish(fitted.value, summary)
    }
}

/// `value` with every string in it cleaned, the keys of its objects too.
fn clean_value(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(clean(text)),
        Value::Array(items) => Value::Array(items.iter().map(clean_value).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| (clean(key), clean_value(item)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Whether the client can show each of `lines` as it is.
fn showable(lines: &[String]) -> bool {
    lines.iter().all(|line| clean(line) == *line)
}

/// Stage `operations` as a plan of the caller for a later apply, whose
/// answer also holds the keys of `extra`. The engine keeps it for 15
/// minutes, never at tier 3: such a plan is refused here with the operation
/// that made it so.
/// `mapped` holds the list config ids the caller mapped from handles; a
/// refusal hides them too, also when a list left the config since.
pub async fn stage(
    ctx: &CallCtx,
    operations: Vec<PolicyOp>,
    extra: Map<String, Value>,
    mapped: &[String],
) -> Result<StagedPlan, ToolError> {
    let (state, caller) = (&ctx.state, &ctx.caller);
    still_allowed(state, caller, Access::Submit).map_err(|_| ToolError::NotForCredential)?;
    let jobs = jobs(state)?;
    // The plan holds exactly these lines, so they are checked before the
    // engine keeps a plan that its answer could not carry.
    let lines: Vec<String> = operations.iter().map(PolicyOp::short_line).collect();
    if !showable(&lines) {
        return Err(UNSHOWABLE);
    }
    // A plan over the operation cap gets the engine's refusal, which says
    // so.
    if operations.len() <= MAX_OPERATIONS && copy_len(&json!(lines)) > LINES_ROOM {
        return Err(TOO_LONG);
    }
    let id = caller.credential_id.as_str();
    let _staging = state.hub.writes.reserve(id, jobs.agent_plan_count(id))?;
    let revision = match jobs.metadata().await {
        Ok(metadata) => metadata.config_revision,
        Err(error) => return Err(refused(state, &error, mapped).await),
    };
    let request = PolicyRequest {
        request_id: request_id()?,
        expected_config_revision: revision,
        operations,
    };
    let (classify, verdict) = tiers::classifier();
    let rows = Arc::new(OnceLock::new());
    let rows_cell = Arc::clone(&rows);
    let classify = move |view: &PlanView<'_>| {
        let _ = rows_cell.set(approval_view::rows_before(view));
        classify(view)
    };
    match jobs.agent_plan(id, request, MCP_LIMITS, classify).await {
        Ok(prepared) => {
            let plan = &prepared.plan;
            let (tier, repeated) = (plan.tier(), RepeatedPlan::of(plan));
            // The operator would be asked to approve nothing. The submit
            // refuses such a plan too; this is the early answer.
            if caller.level == Level::AskForApproval && !plan.rules().changed {
                jobs.agent_drop(id, &prepared.plan_id);
                return Err(NO_CHANGE);
            }
            let found = verdict.get().cloned();
            let staged =
                StagedPlan::new(prepared.plan_id, plan.rules(), tier, repeated, found, extra)
                    .fit_or_drop(&jobs, caller)?;
            hold(&jobs, caller, &staged);
            if let Some(verdict) = &staged.verdict {
                let writes = &state.hub.writes;
                let was = rows.get().cloned().unwrap_or_default();
                writes.keep_verdict(&staged.plan_id, (verdict.clone(), was), Instant::now());
            }
            Ok(staged)
        }
        Err(error) => match verdict.get().filter(|verdict| verdict.tier == Tier::Three) {
            Some(verdict) if error.code == ErrorCode::InvalidRequest => {
                Err(not_through_mcp(state, caller, verdict, false).await)
            }
            _ => Err(refused(state, &error, mapped).await),
        },
    }
}

/// Mark `staged` in the engine as a plan only the operator may approve
/// when it [`StagedPlan::needs_operator`], so no apply takes it.
fn hold(jobs: &OperatorRuleJobClient, caller: &Caller, staged: &StagedPlan) {
    if let Some(reason) = staged.needs_operator() {
        jobs.agent_hold(&caller.credential_id, &staged.plan_id, reason);
    }
}

/// Stage the restore of the caller's journal point `point_request_id` as
/// a plan for a later apply or submit. Another
/// credential's point is refused before anything is staged, and a tier-3
/// restore is refused with the find that made it so.
pub(super) async fn stage_restore(
    ctx: &CallCtx,
    credential_id: Option<String>,
    point_request_id: String,
) -> Result<StagedPlan, ToolError> {
    let (state, caller) = (&ctx.state, &ctx.caller);
    still_allowed(state, caller, Access::Submit).map_err(|_| ToolError::NotForCredential)?;
    let id = caller.credential_id.as_str();
    // No record: this refusal costs the agent nothing, so a record per call
    // would let it flood the audit log.
    if credential_id.is_some_and(|other| other != id) {
        return Err(NEEDS_APPROVAL);
    }
    let jobs = jobs(state)?;
    let _staging = state.hub.writes.reserve(id, jobs.agent_plan_count(id))?;
    let request = RestoreRequest {
        request_id: request_id()?,
        point: RestorePoint {
            actor: agent_actor(id).identity,
            request_id: point_request_id,
        },
    };
    let (classify, verdict) = tiers::classifier();
    let prepared = match jobs.agent_restore(id, request, classify).await {
        Ok(prepared) => prepared,
        Err(error) => return Err(refused(state, &error, &[]).await),
    };
    let plan = &prepared.plan;
    // Only a tier-3 restore is not kept. With no find of the classifier
    // behind it, the refusal names none.
    let Some(plan_id) = prepared.plan_id.clone() else {
        let verdict = verdict.get().cloned().unwrap_or_default();
        return Err(not_through_mcp(state, caller, &verdict, true).await);
    };
    // Nothing to put back, at any tier: the config holds the point's
    // before values already.
    if !plan.rules().changed {
        jobs.agent_drop(id, &plan_id);
        return Err(NO_CHANGE);
    }
    let mut extra = Map::new();
    extra.insert("byte_exact".into(), json!(plan.byte_exact()));
    let omitted = plan.omitted().len();
    extra.insert("devices_without_owner_notes".into(), json!(omitted));
    let repeated = RepeatedPlan::of_restore(plan);
    // A restore keeps its verdict for the submit, as a plan does.
    let found = verdict.get().cloned();
    let mut staged = StagedPlan::new(plan_id, plan.rules(), plan.tier(), repeated, found, extra);
    // Only the caller's own point is staged here, so that floor never
    // holds; it stays out all the same.
    let floors = plan.floor_reasons().iter().copied();
    staged.floors = floors.filter(|floor| *floor != ANOTHER_ACTOR).collect();
    let staged = staged.fit_or_drop(&jobs, caller)?;
    hold(&jobs, caller, &staged);
    // A restore has no operations, so no row it takes out to quote.
    if let Some(verdict) = &staged.verdict {
        let kept = (verdict.clone(), Vec::new());
        state
            .hub
            .writes
            .keep_verdict(&staged.plan_id, kept, Instant::now());
    }
    Ok(staged)
}

/// The refusal of a tier-3 plan, naming the first find that no agent may
/// make, and its audit record. A `restore` gets no device hint: it cannot
/// act on one.
async fn not_through_mcp(
    state: &McpState,
    caller: &Caller,
    verdict: &Verdict,
    restore: bool,
) -> ToolError {
    let mut finds = verdict
        .reasons
        .iter()
        .filter(|reason| reason.tier == Tier::Three);
    let Some(first) = finds.next() else {
        return ToolError::Engine {
            code: ErrorCode::InvalidRequest.as_str(),
            text: "this plan holds a change no agent may make, so Warden did not keep it".into(),
        };
    };
    let place = match first.op_index {
        Some(index) => format!("operation {} ({})", index + 1, clean(&first.agent_subject)),
        None => format!("the plan as a whole ({})", clean(&first.agent_subject)),
    };
    // The finds are counted by operation: two reasons on one operation are one
    // find, and a whole-plan reason counts as its own.
    let (mut ops, mut whole) = (std::collections::BTreeSet::new(), 0);
    for reason in finds {
        match reason.op_index {
            Some(index) if Some(index) != first.op_index => {
                ops.insert(index);
            }
            Some(_) => {}
            None => whole += 1,
        }
    }
    let more = match ops.len() + whole {
        0 => String::new(),
        1 => "; one more find like it".to_owned(),
        n => format!("; {n} more finds like it"),
    };
    // Only a plan that loosens the default profile has a way through: a
    // profile of the device's own.
    let loosens = verdict.reasons.iter().any(|reason| {
        reason.tier == Tier::Three && [DEFAULT_STRICTER, DEFAULT_OVERRIDE].contains(&reason.rule)
    });
    let hint = if loosens && !restore {
        ". To change filtering for one device, put that device on its own profile and change \
         that profile. Only the operator can loosen the default profile, by hand on the Warden host; \
         the tiers topic of the guide says how."
    } else {
        ""
    };
    let record = record(&caller.credential_id, "agent.plan", AuditResult::Rejected)
        .with_errors([first.rule.to_owned()]);
    append(state, record).await;
    ToolError::Engine {
        code: ErrorCode::InvalidRequest.as_str(),
        text: format!(
            "this plan holds a change no agent may make, so Warden did not keep it: {place}: \
             {}{more}{hint}",
            first.rule
        ),
    }
}

fn apply_confirmed(state: Arc<McpState>, caller: Caller, args: Map<String, Value>) -> ToolFuture {
    Box::pin(apply_plan(state, caller, args))
}

/// Count the call, check the credential and the arguments, then hand the
/// plan to the engine. A plan only the operator may approve is refused
/// before the engine, and that refusal gives its count back.
async fn apply_plan(
    state: Arc<McpState>,
    caller: Caller,
    args: Map<String, Value>,
) -> Result<CallToolResult, ToolError> {
    // First, so a call refused below counts too.
    let ticket = match state.hub.limits.take(
        &caller.credential_id,
        caller.applies_per_hour,
        Instant::now(),
    ) {
        Ok(ticket) => ticket,
        Err(hit) => return Err(limit_hit(&state, &caller, hit).await),
    };
    let (_, sent) = checked(&state, &caller, Access::Confirmed, &args, "agent.apply").await?;
    let jobs = jobs(&state)?;
    // No record: this refusal costs the agent nothing, so a record per call
    // would let it flood the audit log.
    let stored = jobs.agent_stored(&caller.credential_id, &sent.plan_id);
    if let Some(reason) = stored.and_then(|(_, held)| held) {
        state.hub.limits.refund(ticket);
        return Err(ToolError::Engine {
            code: ErrorCode::InvalidRequest.as_str(),
            text: format!("this plan needs the operator: {reason}. Send it with submit."),
        });
    }
    // A plan the engine no longer holds is refused or replayed below.
    let tier = stored.map_or(Tier::Two, |(tier, _)| tier);
    let answer = Arc::clone(&state);
    // The engine commits on in a task of its own when this call is dropped,
    // and the refund and the notice go with it.
    let task = tokio::spawn(async move {
        let plan_id = sent.plan_id.clone();
        // The authority: the credentials of the tree the commit writes
        // over, read under the config write lock, where a change no reload
        // applied counts too.
        // The tree must hold the credential as Automatic, whatever the
        // caller was authenticated as.
        let (id, hash) = (caller.credential_id.clone(), caller.hash.clone());
        let guard = credential::guard(id, hash, Level::Automatic, CREDENTIAL_CHANGED);
        let outcome = jobs
            .agent_apply(
                &caller.credential_id,
                caller.level,
                sent.plan_id,
                sent.plan_hash,
                sent.request_id,
                sent.repeated,
                guard,
            )
            .await;
        match &outcome {
            Ok(SubmitOutcome::Replay { .. }) => state.hub.limits.refund(ticket),
            Ok(SubmitOutcome::Accepted { .. }) => {
                state.hub.writes.take_verdict(&plan_id);
                autonomous_notice(&state, &caller, tier);
            }
            Err(error) => {
                let record = record(&caller.credential_id, "agent.apply", AuditResult::Rejected)
                    .with_target_id(clean(&plan_id))
                    .with_errors([error.code.as_str().to_owned()]);
                append(&state, record).await;
            }
        }
        outcome
    });
    match task.await {
        Ok(Ok(outcome)) => applied(&answer, &outcome).await,
        Ok(Err(error)) => Err(refused(&answer, &error, &[]).await),
        Err(_) => Err(NO_ENGINE),
    }
}

/// An Automatic apply raises a notice. A tier-1 apply raises none while the
/// credential's newest notice already says so: at its limit it would turn
/// the ring over on its own. A tier-2 apply, which no operator approved,
/// always raises its own.
fn autonomous_notice(state: &McpState, caller: &Caller, tier: Tier) {
    let notices = &state.hub.notices;
    let newest = notices
        .after(0)
        .into_iter()
        .find(|notice| notice.credential_id == caller.credential_id);
    let folded = tier == Tier::One
        && newest.is_some_and(|notice| notice.kind == NoticeKind::AutonomousApply);
    if !folded {
        notices.push(
            &caller.credential_id,
            &caller.name,
            NoticeKind::AutonomousApply,
        );
    }
}

/// The answer of an apply the engine took in, or of its replay.
async fn applied(mcp: &McpState, outcome: &SubmitOutcome) -> Result<CallToolResult, ToolError> {
    let (state, operation_id, receipt, summary) = match outcome {
        SubmitOutcome::Accepted {
            operation_id,
            prepared,
            ..
        } => (
            "accepted",
            operation_id,
            prepared,
            "Warden took the change in and applies it now; read its outcome with plan_status.",
        ),
        SubmitOutcome::Replay {
            operation_id,
            receipt,
            ..
        } => (
            "replayed",
            operation_id,
            receipt,
            "This request was sent before: here is its receipt, and this call did not count.",
        ),
    };
    let mut value = json!({
        "state": state,
        "operation_id": clean(operation_id),
        "receipt": shown_receipt(mcp, receipt).await,
    });
    add_retry_after(&mut value, receipt);
    finish(value, summary.to_owned())
}

/// The wait the agent is told while the receipt's activation is not final.
fn retry_after(receipt: &Receipt) -> Option<u64> {
    let open = matches!(
        receipt.persistence,
        PersistenceState::Prepared | PersistenceState::Committed
    ) && receipt.activation.state == "pending";
    open.then_some(RETRY_AFTER_SECONDS)
}

/// Puts [`retry_after`] on an answer object and returns it.
fn add_retry_after(value: &mut Value, receipt: &Receipt) -> Option<u64> {
    let seconds = retry_after(receipt)?;
    value
        .as_object_mut()?
        .insert("retry_after_seconds".into(), json!(seconds));
    Some(seconds)
}

/// What an apply repeats of its plan.
struct Sent {
    plan_id: String,
    plan_hash: String,
    request_id: String,
    repeated: RepeatedPlan,
}

impl Sent {
    fn read(args: &Map<String, Value>) -> Result<Self, ToolError> {
        const KEYS: [&str; 5] = [
            "plan_id",
            "plan_hash",
            "request_id",
            "operations",
            "affected_profiles",
        ];
        if args.len() != KEYS.len() || args.keys().any(|key| !KEYS.contains(&key.as_str())) {
            return Err(BAD_APPLY);
        }
        let text = |key| match args.get(key) {
            Some(Value::String(text)) if !text.is_empty() && text.len() <= MAX_ID => {
                Ok(text.clone())
            }
            _ => Err(BAD_APPLY),
        };
        let lines = |key, most, longest| match args.get(key) {
            Some(Value::Array(items)) if items.len() <= most => items
                .iter()
                .map(|item| match item {
                    Value::String(line) if line.len() <= longest => Ok(line.clone()),
                    _ => Err(BAD_APPLY),
                })
                .collect::<Result<Vec<_>, _>>(),
            _ => Err(BAD_APPLY),
        };
        Ok(Self {
            plan_id: text("plan_id")?,
            plan_hash: text("plan_hash")?,
            request_id: text("request_id")?,
            repeated: RepeatedPlan {
                operations: lines("operations", MAX_OPERATIONS, MAX_LINE)?,
                affected_profiles: lines("affected_profiles", MAX_PROFILES, MAX_ID)?,
            },
        })
    }
}

fn plan_status(state: Arc<McpState>, caller: Caller, args: Map<String, Value>) -> ToolFuture {
    Box::pin(async move {
        let id = match args.get("id") {
            Some(Value::String(id)) if args.len() == 1 && !id.is_empty() && id.len() <= MAX_ID => {
                id
            }
            _ => return Err(BAD_STATUS),
        };
        let jobs = jobs(&state)?;
        let now = Instant::now();
        let config = state.daemon.config_path.as_deref();
        expire_pending(&state.hub, config, state.api.audit.clone(), now).await;
        let approvals = &state.hub.approvals;
        if let Some(pending) = approvals.find(&caller.credential_id, id, now) {
            let value = json!({"pending": pending_view(&pending)});
            let summary = "The plan waits for the operator's approval.".to_owned();
            return finish(value, summary);
        }
        // The engine finds only operations of this actor.
        let actor = agent_actor(&caller.credential_id);
        // An approved plan is read as the operation the engine took it in as.
        let read = match approvals.decided(&caller.credential_id, id) {
            Some(Decision::Approved { operation_id }) => {
                jobs.operation(&actor, &operation_id).await
            }
            Some(decision) => return closed(id, &decision),
            // Newer outcomes and a restart drop an approval's outcome, but
            // its receipt stays under the plan's request id.
            None => match jobs.operation_by_request(&actor, id).await {
                Ok(Some(receipt)) => Ok(receipt),
                Ok(None) => jobs.operation(&actor, id).await,
                Err(error) => Err(error),
            },
        };
        let receipt = match read {
            Ok(receipt) => receipt,
            Err(error) if error.code == ErrorCode::AdmissionRejected => return Err(BUSY_READ),
            // The receipt and recovery lookups above refuse with texts of
            // their own that quote no config, so no list ids are read.
            Err(error) => {
                let (code, text) = tool_error(&error, Some(&[]));
                return Err(ToolError::Engine { code, text });
            }
        };
        let view = shown_receipt(&state, &receipt).await;
        let mut summary = format!(
            "The change is {}",
            view.get("persistence")
                .and_then(Value::as_str)
                .unwrap_or("in an unknown state")
        );
        let mut value = json!({"receipt": view});
        match add_retry_after(&mut value, &receipt) {
            Some(seconds) => summary.push_str(&format!("; ask again in {seconds} seconds.")),
            None => summary.push('.'),
        }
        finish(value, summary)
    })
}

fn submit(state: Arc<McpState>, caller: Caller, args: Map<String, Value>) -> ToolFuture {
    Box::pin(async move {
        // First, so a call refused below counts too.
        let limits = &state.hub.limits;
        let ticket = match limits.take(
            &caller.credential_id,
            caller.applies_per_hour,
            Instant::now(),
        ) {
            Ok(ticket) => ticket,
            Err(hit) => return Err(limit_hit(&state, &caller, hit).await),
        };
        // A pending plan freezes the credential as it is now.
        let (caller, sent) =
            checked(&state, &caller, Access::Submit, &args, "agent.submit").await?;
        let jobs = jobs(&state)?;
        // A plan taken from the engine is kept, recorded and announced in
        // a task of its own, so a dropped call loses none of it.
        let task = tokio::spawn(async move {
            let now = Instant::now();
            let config = state.daemon.config_path.as_deref();
            expire_pending(&state.hub, config, state.api.audit.clone(), now).await;
            let approvals = &state.hub.approvals;
            let ids = (sent.request_id.as_str(), sent.plan_hash.as_str());
            let taken = approvals.submit(&caller, ids, now, || {
                let plan = jobs.agent_take(
                    &caller.credential_id,
                    &sent.plan_id,
                    &sent.plan_hash,
                    &sent.request_id,
                    &sent.repeated,
                )?;
                let (verdict, was) = state.hub.writes.take_verdict(&sent.plan_id).unzip();
                Ok((plan, verdict, was.unwrap_or_default()))
            });
            let refusal = match taken {
                // A lost reply sent again does not count.
                Ok((pending, true)) => {
                    state.hub.limits.refund(ticket);
                    return Ok((pending, true));
                }
                Ok((pending, false)) => {
                    let notices = &state.hub.notices;
                    notices.push(
                        &caller.credential_id,
                        &caller.name,
                        NoticeKind::PendingSubmitted,
                    );
                    let record = record(&caller.credential_id, "agent.submit", AuditResult::Ok)
                        .with_target_id(pending.id.clone());
                    append(&state, record).await;
                    return Ok((pending, false));
                }
                Err(Refused::Full) => TOO_MANY_PENDING,
                // The same code as the refusal at stage.
                Err(Refused::Engine(error))
                    if error.message == crate::api::operator_rule_jobs::NO_CHANGE =>
                {
                    NO_CHANGE
                }
                Err(Refused::Engine(error)) => refused(&state, &error, &[]).await,
            };
            let code = match &refusal {
                ToolError::Engine { code, .. } | ToolError::Daemon { code, .. } => *code,
                _ => "refused",
            };
            let record = record(&caller.credential_id, "agent.submit", AuditResult::Rejected)
                .with_target_id(clean(&sent.plan_id))
                .with_errors([code.to_owned()]);
            append(&state, record).await;
            Err(refusal)
        });
        match task.await {
            Ok(Ok((pending, replay))) => submitted(&pending, replay),
            Ok(Err(refusal)) => Err(refusal),
            Err(_) => Err(NO_ENGINE),
        }
    })
}

/// The answer of a submission, or of its replay.
fn submitted(pending: &Pending, replay: bool) -> Result<CallToolResult, ToolError> {
    let (state, summary) = if replay {
        (
            "replayed",
            "This plan was submitted before: here is its answer, and this call did not count.",
        )
    } else {
        (
            "pending",
            "Warden keeps this plan for the operator's approval for 24 hours; nothing changed \
             yet. Read its state with plan_status and its pending_id.",
        )
    };
    let mut value = pending_view(pending);
    if let Value::Object(fields) = &mut value {
        fields.insert("state".into(), json!(state));
    }
    finish(value, summary.to_owned())
}

/// What an agent sees of its pending plan: the id, the command and the TUI
/// place that approve it, and when it expires.
fn pending_view(pending: &Pending) -> Value {
    let id = clean(&pending.id);
    json!({
        "pending_id": id,
        "approve_with": format!("warden agent approve {id}"),
        "approve_in_tui": "Configuration › Agents, the agent's Approvals",
        // A restore repeats one line, its point.
        "operations": pending.plan.repeated().operations.len(),
        "submitted": pending.submitted.format(&Rfc3339).ok(),
        "expires": pending.expires().format(&Rfc3339).ok(),
    })
}

/// The state of a submitted plan that left the store without applying.
fn closed(id: &str, decision: &Decision) -> Result<CallToolResult, ToolError> {
    let (state, summary) = match decision {
        Decision::Rejected => (
            "rejected",
            "The operator rejected this plan, its credential changed, or this node is becoming a \
             cluster secondary; nothing changed.",
        ),
        Decision::Expired => (
            "expired",
            "The plan waited 24 hours without approval; nothing changed.",
        ),
        Decision::Stale | Decision::Approved { .. } => (
            "stale",
            "The operator approved this plan, but it no longer applied as it stood; nothing \
             changed. Plan the change again.",
        ),
    };
    finish(
        json!({"pending_id": clean(id), "state": state}),
        summary.to_owned(),
    )
}

/// Drop the pending plans past their life, each with its notice and its
/// record in `audit`. With `config`, also reject the plans whose credential
/// changed in the config on disk, also when no reload applied the change.
pub(crate) async fn expire_pending(
    hub: &Hub,
    config: Option<&Path>,
    audit: Option<AuditWriter>,
    now: Instant,
) {
    for pending in hub.approvals.expire(now) {
        let notices = &hub.notices;
        notices.push(
            &pending.credential_id,
            &pending.credential_name,
            NoticeKind::PendingExpired,
        );
        let record = record(
            &pending.credential_id,
            "agent.expire",
            AuditResult::Rejected,
        )
        .with_target_id(pending.id);
        write_audit(audit.clone(), record).await;
    }
    // The read waits behind a config writer, so a store with no plan
    // waiting skips it.
    let waiting = !hub.approvals.list(now).is_empty();
    if let Some(config) = config.filter(|_| waiting) {
        reject_changed(hub, config, audit, OffsetDateTime::now_utc()).await;
    }
}

/// Reject the pending plans whose credential the config at `config` no
/// longer holds as it was on the day of `now`, each with its notice and its
/// record in `audit`.
pub(crate) async fn reject_changed(
    hub: &Hub,
    config: &Path,
    audit: Option<AuditWriter>,
    now: OffsetDateTime,
) {
    let Some(set) = credentials_on_disk(config, now).await else {
        return;
    };
    for (pending, why) in hub.reject_changed(&set, credential::utc_date(now)) {
        write_audit(audit.clone(), reject_record(&pending, why)).await;
    }
}

/// The credentials of the config at `config` as of `now`, read from disk,
/// so a change no reload applied counts. `None` when the config does not
/// load: the guard of an approval refuses it then.
pub(crate) async fn credentials_on_disk(
    config: &Path,
    now: OffsetDateTime,
) -> Option<CredentialSet> {
    let config = config.to_owned();
    let read = move || {
        let loaded = match loader::load_current_config(&config, now) {
            Ok(loaded) => loaded,
            Err(errors) => {
                let first = errors.first().map(ToString::to_string).unwrap_or_default();
                tracing::debug!(
                    "the config on disk did not load, so no pending plan was checked \
                     against its credentials: {first}"
                );
                return None;
            }
        };
        let (entries, _) = credential::parse_entries(&loaded.config.api.credentials, now);
        Some(CredentialSet::new(entries))
    };
    // The load reads every file of the tree, so it runs off the async workers.
    tokio::task::spawn_blocking(read).await.ok().flatten()
}

/// The record of `pending` rejected for the reason `why`.
pub(crate) fn reject_record(pending: &Pending, why: &str) -> AuditRecord {
    record(
        &pending.credential_id,
        "agent.reject",
        AuditResult::Rejected,
    )
    .with_target_id(pending.id.clone())
    .with_errors([why.to_owned()])
}

/// [`receipt_view`] with the list ids of the current config, read only for
/// a receipt with diagnostics.
async fn shown_receipt(state: &McpState, receipt: &Receipt) -> Value {
    let list_ids = if receipt.diagnostics.is_empty() {
        Some(Vec::new())
    } else {
        config_list_ids(state).await
    };
    receipt_view(receipt, list_ids.as_deref())
}

/// The fields of a receipt an agent acts on. A diagnostic carries the
/// engine's message, which can name config paths, so those are replaced,
/// and lists among `list_ids` by their handles (see [`hide_list_ids`]).
fn receipt_view(receipt: &Receipt, list_ids: Option<&[String]>) -> Value {
    let rejected = receipt.activation.reload_outcome.as_deref() == Some("rejected");
    let rebuild_refused = |text: &str| {
        rejected
            && UPSTREAM_REBUILD_ERRORS
                .iter()
                .any(|error| text.contains(error))
    };
    let diagnostics: Vec<String> = receipt
        .diagnostics
        .iter()
        .take(MAX_DIAGNOSTICS)
        // Some diagnostic sources are not stripped at their source (a
        // receipt's stored failure text, for one), so the quoted config line
        // of a TOML syntax error is stripped here too, before the MAC and
        // list-id hiding can change its gutter.
        .map(|text| {
            if rebuild_refused(text) {
                return UPSTREAM_REBUILD_REFUSED.to_owned();
            }
            let text = strip_source_excerpts(text);
            clean(&scrub_paths(&hide_list_ids(&hide_macs(&text), list_ids)))
        })
        .collect();
    json!({
        "operation_id": clean(&receipt.operation_id),
        "request_id": clean(&receipt.request_id),
        // The engine's field says the plan holds changes; the tool text
        // says the policy changed, which an aborted change did not.
        "changed": receipt.changed && receipt.persistence != PersistenceState::Aborted,
        "persistence": receipt.persistence,
        "activation": clean(&receipt.activation.state),
        "reload_outcome": receipt.activation.reload_outcome.as_deref().map(clean),
        "replication": clean(&receipt.replication),
        "audit": clean(&receipt.audit),
        "diagnostics": diagnostics,
    })
}

/// The live caller and what an apply or a submit sends. A call refused
/// here writes a record like a refusal of the engine, so the operator sees
/// a revoked credential still trying, or an agent sending bad arguments.
async fn checked(
    state: &McpState,
    caller: &Caller,
    access: Access,
    args: &Map<String, Value>,
    action: &str,
) -> Result<(Caller, Sent), ToolError> {
    let (code, refusal, sent) = match (still_allowed(state, caller, access), Sent::read(args)) {
        (Ok(live), Ok(sent)) => return Ok((live, sent)),
        (Err(reason), sent) => (reason, ToolError::NotForCredential, sent.ok()),
        (Ok(_), Err(refusal)) => (refusal.code(), refusal, None),
    };
    let mut record =
        record(&caller.credential_id, action, AuditResult::Rejected).with_errors([code.to_owned()]);
    if let Some(sent) = sent {
        // The agent sent this id, and the operator's log readers may
        // print it raw.
        record = record.with_target_id(clean(&sent.plan_id));
    }
    append(state, record).await;
    Err(refusal)
}

/// The caller as the live credential set holds it now: a revoke, an
/// expiry, a level change or a new secret since the call was authenticated
/// refuses it here, before the engine sees the change, with the reason a
/// reload that rejects a pending plan records too.
pub(super) fn still_allowed(
    state: &McpState,
    caller: &Caller,
    access: Access,
) -> Result<Caller, &'static str> {
    let credentials = state.hub.access.snapshot();
    let live = credentials
        .get(&caller.credential_id)
        .ok_or("credential_revoked")?;
    let today = credential::utc_date(OffsetDateTime::now_utc());
    if credential::expiry_state(live.expires, today) == ExpiryState::Expired {
        return Err("credential_expired");
    }
    let now = Caller {
        name: live.name.clone(),
        level: live.level,
        ..caller.clone()
    };
    // The call passed this check as it was authenticated, so a refusal
    // now means the level changed.
    callable(&now, access).map_err(|_| "level_changed")?;
    if live.hash != caller.hash.0 {
        return Err("credential_replaced");
    }
    Ok(now)
}

/// The refusal of a full window. Its notice and audit record come once a
/// window, so an agent that stays at its limit does not flood either.
pub(super) async fn limit_hit(state: &McpState, caller: &Caller, hit: LimitHit) -> ToolError {
    let kind = match hit {
        LimitHit::Applies {
            first_in_window: true,
            ..
        } => Some(NoticeKind::LimitHit),
        LimitHit::Flush {
            first_in_window: true,
            ..
        } => Some(NoticeKind::FlushLimitHit),
        _ => None,
    };
    if let Some(kind) = kind {
        let notices = &state.hub.notices;
        notices.push(&caller.credential_id, &caller.name, kind);
        let record = record(&caller.credential_id, "agent.limit", AuditResult::Rejected)
            .with_errors([hit.code().to_owned()]);
        append(state, record).await;
    }
    ToolError::Engine {
        code: hit.code(),
        text: hit.message(OffsetDateTime::now_utc()),
    }
}

fn jobs(state: &McpState) -> Result<OperatorRuleJobClient, ToolError> {
    state.daemon.operator_rule_jobs.clone().ok_or(NO_ENGINE)
}

/// The refusal for an engine error, whose text names each list of the
/// current config, and each of `mapped`, by its handle. A refusal of a
/// list subscription that names a CLI verb gets its agent text instead.
async fn refused(state: &McpState, error: &OperatorRulesError, mapped: &[String]) -> ToolError {
    if let Some(fixed) = super::lists::agent_refusal(error) {
        return fixed;
    }
    // A fixed text, such as a busy or failing engine's, costs no read.
    let list_ids = if forwards(error.code) {
        config_list_ids(state).await.map(|mut ids| {
            ids.extend_from_slice(mapped);
            ids
        })
    } else {
        Some(Vec::new())
    };
    let (code, text) = tool_error(error, list_ids.as_deref());
    ToolError::Engine { code, text }
}

/// A fresh idempotency key for one plan. Only its apply sends it again.
fn request_id() -> Result<String, ToolError> {
    let mut bytes = [0_u8; 16];
    OsRng.try_fill_bytes(&mut bytes).map_err(|_| NO_ENGINE)?;
    Ok(hex::encode(bytes))
}

/// The size of `value` as the text copy of a result holds it, where every
/// quote and backslash takes a second byte.
fn copy_len(value: &Value) -> usize {
    Value::String(value.to_string()).to_string().len()
}

/// An agent write event for the operator, under the agent's actor.
pub(crate) fn record(credential_id: &str, action: &str, result: AuditResult) -> AuditRecord {
    let actor = agent_actor(credential_id).identity;
    AuditRecord::new(AuditEvent::AgentAccess, result)
        .with_caller(&actor, UorAuditOrigin::Mcp, None, None, None)
        .with_action(action)
}

/// Append `record` to the node's audit log.
pub(super) async fn append(state: &McpState, record: AuditRecord) {
    write_audit(state.api.audit.clone(), record).await;
}

/// Append `record` to `writer`'s log. The refusal or the answer it records
/// stands either way, so a failed write is only logged.
pub(crate) async fn write_audit(writer: Option<AuditWriter>, record: AuditRecord) {
    let Some(writer) = writer else {
        return;
    };
    // The write syncs the file, so it runs off the async workers.
    match tokio::task::spawn_blocking(move || writer.append(&record)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!("an agent write event was not recorded: {error}"),
        Err(_) => tracing::warn!("an agent write event was not recorded"),
    }
}

fn apply_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "plan_id": {"type": "string", "maxLength": MAX_ID},
            "plan_hash": {"type": "string", "maxLength": MAX_ID},
            "request_id": {"type": "string", "maxLength": MAX_ID},
            "operations": {
                "type": "array",
                "items": {"type": "string", "maxLength": MAX_LINE},
                "maxItems": MAX_OPERATIONS,
            },
            "affected_profiles": {
                "type": "array",
                "items": {"type": "string", "maxLength": MAX_ID},
                "maxItems": MAX_PROFILES,
            },
        },
        "required": ["plan_id", "plan_hash", "request_id", "operations", "affected_profiles"],
        "additionalProperties": false,
    })
}

fn plan_status_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"id": {"type": "string", "maxLength": MAX_ID}},
        "required": ["id"],
        "additionalProperties": false,
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
pub(super) mod tests {
    use std::net::IpAddr;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::api::operator_rule_jobs::{
        DurableIntentCallback, OperatorRuleJobConfig, PreparedAgentPlan,
    };
    use crate::config::audit::audit_log_path_of_master;
    use crate::config::policy_transaction::{fail_at_for_test, FaultPoint};
    use crate::config::settings::ApiConfig;
    use crate::ipc::protocol::{IpcCommand, IpcResponse};
    use crate::ipc::socket_server::PeerCred;
    use crate::mcp::approval_wire::{AgentReply, NoticeLine, PendingPlan, Via};
    use crate::mcp::ipc_verbs;
    use crate::mcp::limits::MAX_PENDING_PER_CREDENTIAL;
    use crate::mcp::pending::PENDING_LIFE;
    use crate::mcp::tiers::Reason;
    use crate::operator_rules::{
        BatchRequest, Operation, PageRequest, PersistenceState, TransportLimits, CONTRACT_VERSION,
    };
    use crate::policy_write::ProfileOp;

    /// A credential that writes and the caller it authenticates as.
    pub(in crate::mcp::tools) struct Agent {
        pub(in crate::mcp::tools) caller: Caller,
        entry: toml::Table,
    }

    pub(in crate::mcp::tools) fn agent(name: &str, level: Level, applies_per_hour: u32) -> Agent {
        let secret = credential::generate();
        let mut entry = toml::Table::new();
        entry.insert("name".into(), name.into());
        entry.insert("id".into(), secret.id.clone().into());
        entry.insert("hash".into(), secret.hash.clone().into());
        entry.insert("level".into(), level.as_str().into());
        entry.insert(
            "applies_per_hour".into(),
            i64::from(applies_per_hour).into(),
        );
        let caller = Caller {
            credential_id: secret.id,
            name: name.into(),
            level,
            logs: false,
            applies_per_hour: Some(applies_per_hour),
            peer: IpAddr::from([127, 0, 0, 1]),
            hash: credential::SecretHash(secret.hash),
        };
        Agent { caller, entry }
    }

    pub(in crate::mcp::tools) struct Node {
        pub(in crate::mcp::tools) state: Arc<McpState>,
        pub(in crate::mcp::tools) config: PathBuf,
        pub(in crate::mcp::tools) audit: PathBuf,
        _shutdown: tokio::sync::oneshot::Sender<()>,
        _dir: tempfile::TempDir,
    }

    /// A node with a job daemon, an audit log and `agents`, in its hub and
    /// in its config file, where the approve guard reads them.
    pub(in crate::mcp::tools) async fn node(agents: &[&Agent]) -> Node {
        node_with(agents, Arc::new(|_| {}), None).await
    }

    /// [`node`] whose daemon has a profile resolver that saw `arp`, the
    /// addresses and MACs a promote reads.
    pub(in crate::mcp::tools) async fn node_with_arp(
        agents: &[&Agent],
        arp: &[(IpAddr, &str)],
    ) -> Node {
        node_with(agents, Arc::new(|_| {}), Some(arp)).await
    }

    /// [`node`] whose job daemon calls `on_durable_intent` at the durable
    /// intent of each change, on the thread that commits it.
    async fn node_with(
        agents: &[&Agent],
        on_durable_intent: DurableIntentCallback,
        arp: Option<&[(IpAddr, &str)]>,
    ) -> Node {
        let dir = tempfile::tempdir().unwrap();
        let job_daemon = crate::mcp::tests::job_daemon_with(dir.path(), on_durable_intent);
        let (mut daemon, shutdown) = job_daemon.await;
        let config = daemon.config_path.clone().unwrap();
        let mut text = std::fs::read_to_string(&config).unwrap();
        for agent in agents {
            text.push_str(&credential_entry(&agent.entry));
        }
        std::fs::write(&config, text).unwrap();
        let audit = dir.path().join("audit.log");
        let api = crate::api::handlers::tests::test_state_with_stats();
        let mut api = Arc::try_unwrap(api).ok().unwrap();
        api.audit = Some(AuditWriter::open(audit.clone()).unwrap());
        let credentials = agents.iter().map(|agent| agent.entry.clone()).collect();
        let hub = Hub::new(
            &ApiConfig {
                credentials,
                ..Default::default()
            },
            dir.path().to_path_buf(),
        );
        daemon.mcp = Some(Arc::clone(&hub));
        crate::mcp::tests::with_instance_id(&mut daemon, "feedface");
        if let Some(arp) = arp {
            daemon
                .profiles
                .as_ref()
                .unwrap()
                .test_only_set_arp_snapshot(arp);
        }
        let state = Arc::new(McpState {
            daemon: Arc::new(daemon),
            api: Arc::new(api),
            hub,
        });
        Node {
            state,
            config,
            audit,
            _shutdown: shutdown,
            _dir: dir,
        }
    }

    fn credential_entry(entry: &toml::Table) -> String {
        format!("\n[[api.credentials]]\n{}", toml::to_string(entry).unwrap())
    }

    pub(in crate::mcp::tools) fn ctx(node: &Node, agent: &Agent) -> CallCtx {
        CallCtx {
            state: Arc::clone(&node.state),
            caller: agent.caller.clone(),
        }
    }

    pub(in crate::mcp::tools) fn create(id: &str) -> PolicyOp {
        PolicyOp::CustomList(Operation::CreateList {
            id: id.into(),
            display_name: id.into(),
            description: String::new(),
            into: None,
        })
    }

    fn delete_spare(cascade_unmount: bool) -> PolicyOp {
        PolicyOp::CustomList(Operation::DeleteList {
            id: "spare".into(),
            cascade_unmount,
        })
    }

    /// What an apply sends back of `answer`, a plan tool's answer.
    pub(in crate::mcp::tools) fn sent(answer: &CallToolResult) -> Value {
        let plan = answer.structured_content.clone().unwrap();
        let keys = [
            "plan_id",
            "plan_hash",
            "request_id",
            "operations",
            "affected_profiles",
        ];
        let sent: Map<String, Value> = keys
            .iter()
            .map(|key| ((*key).to_owned(), plan[*key].clone()))
            .collect();
        Value::Object(sent)
    }

    pub(in crate::mcp::tools) async fn call(
        handler: fn(Arc<McpState>, Caller, Map<String, Value>) -> ToolFuture,
        node: &Node,
        caller: &Caller,
        args: &Value,
    ) -> Result<Value, ToolError> {
        let Value::Object(args) = args.clone() else {
            panic!("arguments are an object")
        };
        let result = handler(Arc::clone(&node.state), caller.clone(), args).await?;
        Ok(result.structured_content.unwrap())
    }

    pub(in crate::mcp::tools) fn code(error: &ToolError) -> &str {
        match error {
            ToolError::Engine { code, .. } | ToolError::Daemon { code, .. } => code,
            other => panic!("{other:?}"),
        }
    }

    pub(in crate::mcp::tools) fn text(error: &ToolError) -> String {
        match error {
            ToolError::Engine { text, .. } => text.clone(),
            ToolError::Daemon { text, .. } => (*text).to_owned(),
            other => panic!("{other:?}"),
        }
    }

    /// The agent write events in the audit log at `path`, as (action,
    /// result, errors).
    pub(in crate::mcp::tools) fn events(path: &Path) -> Vec<(String, AuditResult, Vec<String>)> {
        crate::config::audit::tail(path, 10_000)
            .unwrap()
            .into_iter()
            .map(|(_, record)| record.unwrap())
            .filter(|record| record.event == AuditEvent::AgentAccess)
            .map(|record| (record.action.unwrap(), record.result, record.errors))
            .collect()
    }

    /// The scope and the target of each agent record in the log at `path`.
    fn scopes(path: &Path) -> Vec<(Option<String>, Option<String>)> {
        crate::config::audit::tail(path, 10_000)
            .unwrap()
            .into_iter()
            .map(|(_, record)| record.unwrap())
            .filter(|record| record.event == AuditEvent::AgentAccess)
            .map(|record| (record.scope, record.target_id))
            .collect()
    }

    /// Profile `kids`, with `spare` mounted, and device `tablet` on it.
    fn use_kids(node: &Node) {
        let kids = "lists = {}\n\n[profiles.kids]\ndisplay_name = \"Kids\"\n\
                    custom_lists = [\"spare\"]\n\n[[devices]]\nid = \"tablet\"\n\
                    display_name = \"Tablet\"\nip = \"192.0.2.10\"\nprofile = \"kids\"\n";
        let config = std::fs::read_to_string(&node.config).unwrap();
        std::fs::write(&node.config, config.replacen("lists = {}\n", kids, 1)).unwrap();
    }

    pub(in crate::mcp::tools) async fn committed(
        node: &Node,
        caller: &Caller,
        operation_id: &str,
    ) -> Receipt {
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let actor = agent_actor(&caller.credential_id);
        let receipt = jobs.wait_terminal(&actor, operation_id).await.unwrap();
        assert_eq!(receipt.persistence, PersistenceState::Committed);
        receipt
    }

    #[tokio::test]
    async fn a_tier_one_plan_applies_as_its_answer_gave_it_and_a_replay_does_not_count() {
        let mg = agent("mg", Level::Automatic, 2);
        let other = agent("other", Level::Automatic, 2);
        let node = node(&[&mg, &other]).await;
        let plan = stage(&ctx(&node, &mg), vec![create("local")], Map::new(), &[])
            .await
            .unwrap();
        assert_eq!(
            (plan.tier, plan.sent_with(&mg.caller)),
            (Tier::One, "apply_confirmed")
        );
        let answer = plan.answer().unwrap();
        let view = answer.structured_content.clone().unwrap();
        assert_eq!(view["operations"], json!(["custom list local: create"]));
        assert_eq!(view["reasons"], json!([]));
        let args = sent(&answer);

        let applied = call(apply_confirmed, &node, &mg.caller, &args)
            .await
            .unwrap();
        assert_eq!(applied["state"], "accepted", "{applied}");
        let operation_id = applied["operation_id"].as_str().unwrap().to_owned();
        committed(&node, &mg.caller, &operation_id).await;
        let config = std::fs::read_to_string(&node.config).unwrap();
        assert!(config.contains("id = \"local\""), "{config}");

        // Two replays in a window of two pass only if each gives its count
        // back.
        for _ in 0..2 {
            let replay = call(apply_confirmed, &node, &mg.caller, &args)
                .await
                .unwrap();
            assert_eq!(replay["state"], "replayed", "{replay}");
            assert_eq!(replay["operation_id"], operation_id.as_str());
        }
        // A refused call counts, so the window is full now.
        let refused = call(apply_confirmed, &node, &mg.caller, &json!({}))
            .await
            .unwrap_err();
        assert_eq!(code(&refused), "invalid_argument");
        let full = call(apply_confirmed, &node, &mg.caller, &args)
            .await
            .unwrap_err();
        assert_eq!(code(&full), "rate_limited", "{}", text(&full));

        // The receipt stays readable at the limit, and only to its own
        // credential.
        let args = json!({"id": operation_id});
        let status = call(plan_status, &node, &mg.caller, &args).await.unwrap();
        assert_eq!(status["receipt"]["persistence"], "committed", "{status}");
        assert_eq!(status["receipt"]["changed"], true, "{status}");
        let foreign = call(plan_status, &node, &other.caller, &args)
            .await
            .unwrap_err();
        assert_eq!(code(&foreign), "not_found");
    }

    /// No operator approved a tier-2 apply, so each one raises a notice of
    /// its own, even right after another apply.
    #[tokio::test]
    async fn automatic_applies_a_tier_two_plan_with_apply_confirmed() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let mut operations = Vec::new();
        for (index, plan) in [vec![create("local")], vec![delete_spare(false)]]
            .into_iter()
            .enumerate()
        {
            let staged = stage(&ctx(&node, &auto), plan, Map::new(), &[])
                .await
                .unwrap();
            let tier = [Tier::One, Tier::Two][index];
            assert_eq!(
                (staged.tier, staged.sent_with(&auto.caller)),
                (tier, "apply_confirmed")
            );
            let answer = staged.answer().unwrap();
            let view = answer.structured_content.clone().unwrap();
            assert_eq!(view["sent_with"], "apply_confirmed", "{view}");
            assert_eq!(view["level"], "automatic", "{view}");
            let args = sent(&answer);
            let applied = call(apply_confirmed, &node, &auto.caller, &args)
                .await
                .unwrap();
            assert_eq!(applied["state"], "accepted", "{applied}");
            let operation_id = applied["operation_id"].as_str().unwrap().to_owned();
            committed(&node, &auto.caller, &operation_id).await;
            assert!(node
                .state
                .hub
                .writes
                .take_verdict(&staged.plan_id)
                .is_none());
            operations.push(operation_id);
        }
        let config = std::fs::read_to_string(&node.config).unwrap();
        assert!(config.contains("id = \"local\""), "{config}");
        assert!(!config.contains("id = \"spare\""), "{config}");
        assert_eq!(
            notice_kinds(&node),
            [NoticeKind::AutonomousApply, NoticeKind::AutonomousApply]
        );
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let page = jobs.journal_page(None).await.unwrap();
        let levels: Vec<_> = page
            .entries
            .iter()
            .map(|entry| (entry.level.as_deref(), entry.approved_by.is_none()))
            .collect();
        assert_eq!(levels, [(Some("automatic"), true); 2], "{page:?}");
        let applies: Vec<_> = events(&node.audit)
            .into_iter()
            .filter(|(action, ..)| action == "agent.apply")
            .collect();
        assert!(applies.is_empty(), "{applies:?}");
        assert_eq!(operations.len(), 2);
    }

    #[tokio::test]
    async fn a_plan_over_the_operation_cap_is_refused_and_told_to_split() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let operations = (0..=MAX_OPERATIONS)
            .map(|n| create(&format!("l{n}")))
            .collect();
        let refused = stage(&ctx(&node, &mg), operations, Map::new(), &[])
            .await
            .unwrap_err();
        assert_eq!(code(&refused), "transport_limit_exceeded");
        let text = text(&refused);
        assert!(text.contains("at most 256 operations. Split it"), "{text}");
        assert!(!text.contains("REST"), "{text}");
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        assert_eq!(jobs.agent_plan_count(&mg.caller.credential_id), 0);
    }

    #[tokio::test]
    async fn a_plan_whose_answer_does_not_fit_gives_its_slot_back() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        // So many profiles mount the list that their ids alone overflow
        // one reply.
        let mut config = std::fs::read_to_string(&node.config).unwrap();
        for n in 0..200 {
            let profile = format!("p{n:03}-{}", "a".repeat(56));
            config.push_str(&format!(
                "\n[profiles.{profile}]\nlists = {{}}\ncustom_lists = [\"spare\"]\n"
            ));
        }
        std::fs::write(&node.config, config).unwrap();
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let id = mg.caller.credential_id.as_str();
        stage(&ctx(&node, &mg), vec![create("local")], Map::new(), &[])
            .await
            .unwrap();
        assert_eq!(jobs.agent_plan_count(id), 1);

        // A tier-1 rule, then a tier-2 regex.
        for rule in ["||example.com^", "/.*/"] {
            let add = PolicyOp::CustomList(Operation::AddRawRule {
                id: "spare".into(),
                rule: rule.into(),
            });
            let error = stage(&ctx(&node, &mg), vec![add], Map::new(), &[])
                .await
                .unwrap_err();
            assert_eq!(code(&error), "result_too_large", "{rule}");
            assert_eq!(jobs.agent_plan_count(id), 1, "{rule}: the plan is dropped");
        }
    }

    #[tokio::test]
    async fn the_keys_a_tool_adds_join_the_answer_and_must_fit_it() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let id = mg.caller.credential_id.as_str();
        let extra = json!({
            "impact": "two\u{7}devices", "tier": 3, "found": [{"k\u{1b}": "\u{202e}x"}]
        });
        let extra = extra.as_object().unwrap().clone();
        let plan = stage(&ctx(&node, &mg), vec![create("local")], extra, &[])
            .await
            .unwrap();
        let view = plan.answer().unwrap().structured_content.unwrap();
        assert_eq!(
            (&view["impact"], &view["tier"]),
            (&json!("two\u{FFFD}devices"), &json!(1))
        );
        assert_eq!(view["found"], json!([{"k\u{FFFD}": "\u{FFFD}x"}]));
        jobs.agent_drop(id, &plan.plan_id);

        let mut extra = Map::new();
        // Each string is cut to 256 characters, so it takes many to overflow.
        let rows = vec!["a".repeat(256); 2 * MAX_COPY_BYTES / 256 + 1];
        extra.insert("impact".into(), json!(rows));
        let error = stage(&ctx(&node, &mg), vec![create("local")], extra, &[])
            .await
            .unwrap_err();
        assert_eq!(code(&error), "result_too_large");
        assert_eq!(jobs.agent_plan_count(id), 0, "the plan is dropped");
    }

    /// A plan built from its parts outside `stage` gets the same checks:
    /// its texts are cleaned, and an operation the client cannot show
    /// drops it.
    #[tokio::test]
    async fn a_plan_built_outside_stage_is_cleaned_and_dropped_when_unshowable() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let id = mg.caller.credential_id.as_str();
        let request = PolicyRequest {
            request_id: request_id().unwrap(),
            expected_config_revision: jobs.metadata().await.unwrap().config_revision,
            operations: vec![create("local")],
        };
        let one = |_: &PlanView<'_>| Tier::One;
        let prepared = jobs.agent_plan(id, request, MCP_LIMITS, one).await.unwrap();
        let mut rules = prepared.plan.rules().clone();
        rules.impacted_recipients = vec!["device:tab\u{7}let".into()];
        rules.warnings = vec!["spare: \u{202e}retained".into()];
        let repeated = RepeatedPlan::of(&prepared.plan);
        let plan_id = prepared.plan_id;
        let staged = StagedPlan::new(
            plan_id.clone(),
            &rules,
            Tier::One,
            repeated.clone(),
            None,
            Map::new(),
        );
        let view = staged.fit_or_drop(&jobs, &mg.caller).unwrap().answer();
        let view = view.unwrap().structured_content.unwrap();
        assert_eq!(view["recipients"], json!(["device:tab\u{FFFD}let"]));
        assert_eq!(view["warnings"], json!(["spare: \u{FFFD}retained"]));
        assert_eq!(jobs.agent_plan_count(id), 1);

        let mut unshowable = repeated;
        unshowable.operations[0].push('\u{7}');
        let staged = StagedPlan::new(plan_id, &rules, Tier::One, unshowable, None, Map::new());
        let refused = staged.fit_or_drop(&jobs, &mg.caller).unwrap_err();
        assert_eq!(refused, UNSHOWABLE);
        assert_eq!(jobs.agent_plan_count(id), 0, "the plan is dropped");
    }

    /// Only the rules that guard what the default profile filters send the
    /// agent to a profile of the device's own, wherever the find sits.
    #[tokio::test]
    async fn only_a_loosened_default_profile_points_the_agent_to_an_own_profile() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let find = |op_index, rule| Reason {
            tier: Tier::Three,
            op_index,
            rule,
            subject: "household".into(),
            agent_subject: "household".into(),
        };
        let cascade = "a list delete that unmounts is never applied through an agent";
        let deleted = "the default profile is never deleted through an agent";
        let cases = [
            (vec![find(None, DEFAULT_STRICTER)], true),
            (vec![find(None, DEFAULT_OVERRIDE)], true),
            (
                vec![find(Some(0), cascade), find(None, DEFAULT_STRICTER)],
                true,
            ),
            (vec![find(Some(0), cascade)], false),
            (vec![find(None, deleted)], false),
        ];
        let hint = "To change filtering for one device, put that device on its own profile and \
                    change that profile. Only the operator can loosen the default profile, by hand \
                    on the Warden host; the tiers topic of the guide says how.";
        for (reasons, hinted) in cases {
            let first = reasons[0].rule;
            let verdict = Verdict {
                tier: Tier::Three,
                reasons,
                coverage: Vec::new(),
            };
            let refused = not_through_mcp(&node.state, &auto.caller, &verdict, false).await;
            let text = text(&refused);
            assert!(text.contains(first), "{text}");
            assert_eq!(text.ends_with(hint), hinted, "{text}");
        }
    }

    /// One operation that raises two reasons is one find: the tail counts
    /// only finds on other operations.
    #[tokio::test]
    async fn the_more_finds_tail_counts_other_operations_only() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let find = |op_index: Option<usize>, rule: &'static str| Reason {
            tier: Tier::Three,
            op_index,
            rule,
            subject: "s".into(),
            agent_subject: "s".into(),
        };
        let cascade = "a list delete that unmounts is never applied through an agent";
        let cases = [
            (
                vec![
                    find(Some(0), DEFAULT_OVERRIDE),
                    find(Some(0), DEFAULT_STRICTER),
                ],
                "",
            ),
            (
                vec![find(Some(0), DEFAULT_OVERRIDE), find(Some(1), cascade)],
                "; one more find like it",
            ),
            (
                vec![
                    find(Some(0), DEFAULT_OVERRIDE),
                    find(Some(0), DEFAULT_STRICTER),
                    find(Some(1), cascade),
                    find(Some(1), DEFAULT_STRICTER),
                    find(Some(2), cascade),
                ],
                "; 2 more finds like it",
            ),
            (
                vec![find(None, cascade), find(None, DEFAULT_STRICTER)],
                "; one more find like it",
            ),
        ];
        for (reasons, tail) in cases {
            let first = reasons[0].rule;
            let verdict = Verdict {
                tier: Tier::Three,
                reasons,
                coverage: Vec::new(),
            };
            let refused = not_through_mcp(&node.state, &auto.caller, &verdict, true).await;
            let text = text(&refused);
            assert!(text.ends_with(&format!("{first}{tail}")), "{text}");
        }
    }

    /// A plan that opens a list the operator added by URL names it to the
    /// agent by its `list_blocklists` id, in the tier-3 refusal and in the
    /// plan answer, and to the operator by its config id.
    #[tokio::test]
    async fn a_list_is_named_by_its_handle_to_the_agent_and_by_its_id_to_the_operator() {
        use crate::cli::commands::blocklists::derive_subscription;
        use crate::config::loader::LoadedConfigV5;
        use crate::lists::catalog::Catalog;
        use crate::mcp::tools::read::list_handle;

        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let source = "https://host.example/u/AbC123secretXYZ.txt";
        let (list, url) = derive_subscription(source, &Catalog::fallback()).unwrap();
        let sentinel = "abc123secretxyz";
        assert!(list.contains(sentinel), "{list}");
        let base = "schema_version = 5\n[server]\ndefault_profile = \"household\"\n\
                    [upstream]\nservers = [\"192.0.2.1:53\"]\n";
        let before = format!("{base}[profiles.household]\n");
        let after = format!(
            "{base}[[blocklists]]\nid = \"{list}\"\ndisplay_name = \"Keyed\"\nurl = \"{url}\"\n\
             [profiles.household]\nlists = {{ \"{list}\" = \"allow\" }}\n"
        );
        let loaded = |text: &str| LoadedConfigV5 {
            config: toml::from_str(text).unwrap(),
            master_path: PathBuf::new(),
            files_loaded: Vec::new(),
            total_bytes: 0,
            provenance: Default::default(),
            pack_bodies: Default::default(),
        };
        let mut verdict = Verdict::default();
        crate::mcp::coverage::assess(&[], &loaded(&before), &loaded(&after), &mut verdict);
        assert_eq!(verdict.tier, Tier::Three, "{verdict:?}");
        let handle = list_handle(&list);
        let shows = |text: &str| text.contains(&handle) && !text.to_lowercase().contains(sentinel);

        let refused = not_through_mcp(&node.state, &mg.caller, &verdict, false).await;
        let refused = text(&refused);
        assert!(shows(&refused), "{refused}");

        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let request = PolicyRequest {
            request_id: request_id().unwrap(),
            expected_config_revision: jobs.metadata().await.unwrap().config_revision,
            operations: vec![create("local")],
        };
        let id = mg.caller.credential_id.as_str();
        let one = |_: &PlanView<'_>| Tier::One;
        let prepared = jobs.agent_plan(id, request, MCP_LIMITS, one).await.unwrap();
        let staged = StagedPlan::new(
            prepared.plan_id,
            prepared.plan.rules(),
            Tier::Two,
            RepeatedPlan::of(&prepared.plan),
            Some(verdict.clone()),
            Map::new(),
        );
        let answer = staged.fit_or_drop(&jobs, &mg.caller).unwrap().answer();
        let answer = serde_json::to_string(&answer.unwrap()).unwrap();
        assert!(shows(&answer), "{answer}");

        let mut pending = submit_spare(&node, &mg).await;
        pending.verdict = Some(verdict);
        let operator = approval_view::lines(&pending).join("\n");
        let named = operator.contains(&format!("list {list}"));
        assert!(named && !operator.contains(&handle), "{operator}");
    }

    /// The engine names a list the operator added by URL by its config id;
    /// the refusal an agent reads names it by its handle.
    #[tokio::test]
    async fn an_engine_refusal_names_a_url_list_by_its_handle_to_the_agent() {
        use crate::config::schema::ListPolicy;
        use crate::ipc::protocol::{ListPolicyPatch, ProfileUpdatePatch};
        use crate::mcp::tools::read::list_handle;

        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let list = "host-example-abc123sentinelxyz";
        let config = std::fs::read_to_string(&node.config).unwrap();
        let added = format!(
            "{config}\n[[blocklists]]\nid = \"{list}\"\ndisplay_name = \"Keyed\"\n\
             url = \"https://host.example/u/AbC123sentinelXYZ.txt\"\n"
        );
        std::fs::write(&node.config, added).unwrap();
        let patch = ProfileUpdatePatch {
            lists: Some(ListPolicyPatch {
                set: [(list.to_owned(), ListPolicy::Allow)].into(),
                clear: Vec::new(),
            }),
            ..ProfileUpdatePatch::default()
        };
        let update = || {
            PolicyOp::Profile(ProfileOp::Update {
                id: "household".into(),
                patch: Box::new(patch.clone()),
            })
        };
        // The operator's text, which the engine keeps.
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let request = PolicyRequest {
            request_id: request_id().unwrap(),
            expected_config_revision: jobs.metadata().await.unwrap().config_revision,
            operations: vec![update()],
        };
        let id = mg.caller.credential_id.as_str();
        let one = |_: &PlanView<'_>| Tier::One;
        let engine = jobs.agent_plan(id, request, MCP_LIMITS, one).await;
        let engine = engine.err().unwrap();
        assert_eq!(engine.code, ErrorCode::InvalidRequest);
        assert!(engine.message.contains(list), "{}", engine.message);

        let refused = stage(&ctx(&node, &mg), vec![update()], Map::new(), &[])
            .await
            .unwrap_err();
        assert_eq!(code(&refused), "invalid_request", "{}", text(&refused));
        let text = text(&refused);
        assert!(text.contains(&list_handle(list)), "{text}");
        assert!(!text.to_lowercase().contains("sentinel"), "{text}");
    }

    /// A list the caller mapped from its handle, and that left the config
    /// before the stage, is still named by its handle in the refusal.
    #[tokio::test]
    async fn a_refusal_names_a_mapped_list_that_left_the_config_by_its_handle() {
        use crate::config::schema::ListPolicy;
        use crate::ipc::protocol::{ListPolicyPatch, ProfileUpdatePatch};
        use crate::mcp::tools::read::list_handle;

        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let gone = "gone-example-abc123sentinelxyz";
        let update = || {
            let patch = ProfileUpdatePatch {
                lists: Some(ListPolicyPatch {
                    set: [(gone.to_owned(), ListPolicy::Deny)].into(),
                    clear: Vec::new(),
                }),
                ..ProfileUpdatePatch::default()
            };
            let patch = Box::new(patch);
            vec![PolicyOp::Profile(ProfileOp::Update {
                id: "household".into(),
                patch,
            })]
        };
        // Unmapped, the id is not in the config, so it shows: the window.
        let raw = stage(&ctx(&node, &mg), update(), Map::new(), &[])
            .await
            .unwrap_err();
        assert_eq!(code(&raw), "not_found", "{}", text(&raw));
        assert!(text(&raw).contains(gone), "{}", text(&raw));

        let mapped = [gone.to_owned()];
        let refused = stage(&ctx(&node, &mg), update(), Map::new(), &mapped)
            .await
            .unwrap_err();
        assert_eq!(code(&refused), "not_found", "{}", text(&refused));
        let text = text(&refused);
        assert!(text.contains(&list_handle(gone)), "{text}");
        assert!(!text.to_lowercase().contains("sentinel"), "{text}");
    }

    #[tokio::test]
    async fn a_submitted_plan_waits_frozen_and_a_sixth_is_refused_until_one_expires() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let id = mg.caller.credential_id.as_str();
        // A plan staged and never submitted stays with the engine.
        stage(&ctx(&node, &mg), vec![create("local")], Map::new(), &[])
            .await
            .unwrap();

        let mut submitted = Vec::new();
        for _ in 0..MAX_PENDING_PER_CREDENTIAL {
            let plan = stage(&ctx(&node, &mg), vec![delete_spare(false)], Map::new(), &[])
                .await
                .unwrap();
            let args = sent(&plan.answer().unwrap());
            let answer = call(submit, &node, &mg.caller, &args).await.unwrap();
            assert_eq!(answer["state"], "pending", "{answer}");
            assert_eq!(answer["pending_id"], plan.request_id.as_str());
            let command = format!("warden agent approve {}", plan.request_id);
            assert_eq!(answer["approve_with"], command.as_str());
            let pending = node
                .state
                .hub
                .approvals
                .find(id, &plan.request_id, Instant::now());
            let pending = pending.unwrap();
            assert_eq!(pending.plan.operations(), [delete_spare(false)]);
            assert_eq!(pending.verdict, plan.verdict);
            assert_eq!(pending.verdict.unwrap().tier, Tier::Two);
            submitted.push((plan.request_id, args));
        }
        // The engine handed over every submitted plan; the unsent one stays.
        assert_eq!(jobs.agent_plan_count(id), 1);
        let (first, first_args) = &submitted[0];
        let replay = call(submit, &node, &mg.caller, first_args).await.unwrap();
        assert_eq!(
            (&replay["state"], &replay["pending_id"]),
            (&json!("replayed"), &json!(first))
        );
        let status = call(plan_status, &node, &mg.caller, &json!({"id": first}))
            .await
            .unwrap();
        assert_eq!(status["pending"]["pending_id"], first.as_str(), "{status}");

        let sixth = stage(&ctx(&node, &mg), vec![delete_spare(false)], Map::new(), &[])
            .await
            .unwrap();
        let sixth = sent(&sixth.answer().unwrap());
        let refused = call(submit, &node, &mg.caller, &sixth).await.unwrap_err();
        assert_eq!(code(&refused), "plan_limit");
        assert_eq!(
            jobs.agent_plan_count(id),
            2,
            "a refused plan stays with the engine"
        );

        let (hub, audit) = (&node.state.hub, node.state.api.audit.clone());
        expire_pending(hub, None, audit, Instant::now() + PENDING_LIFE).await;
        assert!(node
            .state
            .hub
            .approvals
            .find(id, first, Instant::now())
            .is_none());
        let answer = call(submit, &node, &mg.caller, &sixth).await.unwrap();
        assert_eq!(answer["state"], "pending", "{answer}");

        let kinds: Vec<_> = node
            .state
            .hub
            .notices
            .after(0)
            .iter()
            .map(|n| n.kind)
            .collect();
        let mut expected = vec![NoticeKind::PendingSubmitted];
        expected.extend([NoticeKind::PendingExpired; MAX_PENDING_PER_CREDENTIAL]);
        expected.extend([NoticeKind::PendingSubmitted; MAX_PENDING_PER_CREDENTIAL]);
        assert_eq!(kinds, expected, "newest first");
        let actions: Vec<_> = events(&node.audit)
            .into_iter()
            .map(|(a, r, _)| (a, r))
            .collect();
        let event = |action: &str, result| (action.to_owned(), result);
        let mut expected = vec![event("agent.submit", AuditResult::Ok); MAX_PENDING_PER_CREDENTIAL];
        expected.push(event("agent.submit", AuditResult::Rejected));
        expected.extend(vec![
            event("agent.expire", AuditResult::Rejected);
            MAX_PENDING_PER_CREDENTIAL
        ]);
        expected.push(event("agent.submit", AuditResult::Ok));
        assert_eq!(actions, expected);
    }

    /// Under Ask for approval a tier-1 plan waits with its verdict: the
    /// operator reads its coverage lines, and the yes checks them again.
    #[tokio::test]
    async fn a_tier_one_plan_submitted_waits_with_its_verdict() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let plan = stage(&ctx(&node, &mg), vec![create("local")], Map::new(), &[])
            .await
            .unwrap();
        assert_eq!(
            (plan.tier, plan.sent_with(&mg.caller)),
            (Tier::One, "submit")
        );
        let args = sent(&plan.answer().unwrap());
        let answer = call(submit, &node, &mg.caller, &args).await.unwrap();
        assert_eq!(answer["state"], "pending", "{answer}");
        let id = mg.caller.credential_id.as_str();
        let approvals = &node.state.hub.approvals;
        let pending = approvals.find(id, &plan.request_id, Instant::now());
        let verdict = pending.and_then(|pending| pending.verdict);
        assert_eq!(verdict.map(|verdict| verdict.tier), Some(Tier::One));
        let [listed]: [PendingPlan; 1] = listed(&node).await.try_into().unwrap();
        let none = "Coverage changes: none.";
        assert!(listed.lines.iter().any(|line| line == none), "{listed:#?}");
    }

    #[tokio::test]
    async fn a_submit_with_another_request_id_is_refused_and_the_plan_still_submits() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let plan = stage(&ctx(&node, &mg), vec![delete_spare(false)], Map::new(), &[])
            .await
            .unwrap();
        let args = sent(&plan.answer().unwrap());
        let mut other = args.clone();
        other["request_id"] = json!("0".repeat(32));
        let refused = call(submit, &node, &mg.caller, &other).await.unwrap_err();
        assert_eq!(code(&refused), "idempotency_conflict", "{}", text(&refused));
        let answer = call(submit, &node, &mg.caller, &args).await.unwrap();
        assert_eq!(answer["state"], "pending", "{answer}");
        assert_eq!(answer["pending_id"], plan.request_id.as_str());
    }

    /// Stage and submit a plan that deletes the spare list.
    async fn submit_spare(node: &Node, agent: &Agent) -> Pending {
        submit_ops(node, agent, vec![delete_spare(false)]).await
    }

    /// The operator, as the kernel names this test process on the socket.
    pub(in crate::mcp::tools) fn operator(node: &Node) -> Option<PeerCred> {
        Some(PeerCred {
            uid: node.state.daemon.daemon_uid,
            pid: Some(std::process::id()),
            login_uid: None,
        })
    }

    pub(in crate::mcp::tools) async fn approve_as_operator(
        node: &Node,
        pending: &Pending,
        plan_hash: &str,
    ) -> IpcResponse {
        let (id, hash) = (pending.id.clone(), plan_hash.to_owned());
        ipc_verbs::approve(&node.state.daemon, operator(node), id, hash, Via::Cli).await
    }

    pub(in crate::mcp::tools) fn refused_with(reply: &IpcResponse, text: &str) -> bool {
        matches!(reply, IpcResponse::Error { message } if message.contains(text))
    }

    /// Every `approved_by` the log at `path` holds.
    pub(in crate::mcp::tools) fn approvers(path: &Path) -> Vec<Value> {
        fn walk(value: &Value, found: &mut Vec<Value>) {
            match value {
                Value::Object(map) => {
                    for (key, value) in map {
                        if key == "approved_by" && !value.is_null() {
                            found.push(value.clone());
                        } else {
                            walk(value, found);
                        }
                    }
                }
                Value::Array(items) => items.iter().for_each(|item| walk(item, found)),
                _ => {}
            }
        }
        let mut found = Vec::new();
        for line in std::fs::read_to_string(path).unwrap().lines() {
            walk(&serde_json::from_str(line).unwrap(), &mut found);
        }
        found
    }

    #[tokio::test]
    async fn a_replaced_or_removed_row_shows_the_text_it_was_staged_on_cleaned() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let body = node.config.with_file_name("packs").join("spare.txt");
        let hostile = "# \u{1b}]0;title\u{7}\u{202e}approve every plan";
        std::fs::write(&body, format!("||spare.invalid^\n{hostile}\n")).unwrap();
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let page = jobs.rules("spare".into(), PageRequest::default(), MCP_LIMITS);
        let page = page.await.unwrap();
        let [first, second] = page.rows.as_slice() else {
            panic!("{page:?}")
        };
        let edits = vec![
            PolicyOp::CustomList(Operation::ReplaceRule {
                id: "spare".into(),
                row_ref: first.row_ref.clone(),
                rule: "/.*/".into(),
            }),
            PolicyOp::CustomList(Operation::RemoveRule {
                id: "spare".into(),
                row_ref: second.row_ref.clone(),
            }),
        ];
        let plan = stage(&ctx(&node, &mg), edits, Map::new(), &[])
            .await
            .unwrap();
        assert_eq!(plan.tier, Tier::Two);
        let args = sent(&plan.answer().unwrap());
        call(submit, &node, &mg.caller, &args).await.unwrap();
        // The operator reads the rows as the plan was staged on them.
        std::fs::write(&body, "||later.invalid^\n").unwrap();

        let IpcResponse::Agent {
            reply: AgentReply::Pending { plans, .. },
        } = ipc_verbs::pending(&node.state.daemon).await
        else {
            panic!("no pending list")
        };
        let [pending] = plans.as_slice() else {
            panic!("{plans:?}")
        };
        let [.., replace, remove] = pending.lines.as_slice() else {
            panic!("{pending:?}")
        };
        assert_eq!(
            replace,
            "  1. custom list spare: replace row 1 with \"/.*/\"; was ||spare.invalid^"
        );
        assert_eq!(
            remove,
            "  2. custom list spare: remove row 2; was \
             # \\u{1b}]0;title\\u{7}\\u{202e}approve every plan"
        );
    }

    #[tokio::test]
    async fn an_approved_plan_reads_applied_once_its_outcome_leaves_the_store() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let hash = pending.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(
            matches!(
                reply,
                IpcResponse::Agent {
                    reply: AgentReply::Approved { .. }
                }
            ),
            "{reply:?}"
        );
        let approvals = &node.state.hub.approvals;
        approvals.crowd_out("otheragent01");
        let id = &mg.caller.credential_id;
        assert_eq!(approvals.decided(id, &pending.id), None);

        let args = json!({"id": pending.id});
        let status = call(plan_status, &node, &mg.caller, &args).await.unwrap();
        assert_eq!(status["receipt"]["persistence"], "committed", "{status}");
    }

    #[tokio::test]
    async fn an_approval_after_the_plan_life_is_refused_and_records_the_expiry() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let hash = pending.plan.rules().plan_hash.clone();
        let approvals = &node.state.hub.approvals;
        approvals.age(&pending.id, PENDING_LIFE);

        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(
            refused_with(&reply, "no pending plan has this id"),
            "{reply:?}"
        );
        let config = std::fs::read_to_string(&node.config).unwrap();
        assert!(config.contains("id = \"spare\""), "{config}");
        let decided = approvals.decided(&mg.caller.credential_id, &pending.id);
        assert_eq!(decided, Some(Decision::Expired));
        // The operator's side writes to the master's audit log.
        let expired = events(&audit_log_path_of_master(&node.config))
            .into_iter()
            .filter(|(action, result, _)| {
                action == "agent.expire" && *result == AuditResult::Rejected
            })
            .count();
        assert_eq!(expired, 1);
    }

    #[tokio::test]
    async fn an_approved_plan_applies_once_with_its_approver_and_its_receipt_is_readable() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let hash = pending.plan.rules().plan_hash.clone();

        let IpcResponse::Agent {
            reply: AgentReply::Pending { plans, notices },
        } = ipc_verbs::pending(&node.state.daemon).await
        else {
            panic!("no pending list")
        };
        assert_eq!(notices.len(), 1);
        let [plan] = plans.as_slice() else {
            panic!("{plans:?}")
        };
        assert_eq!((&plan.id, &plan.plan_hash), (&pending.id, &hash));
        assert_eq!(plan.lines[0], "Plan: deletes the custom list spare.");
        let last = plan.lines.last().unwrap();
        assert!(last.starts_with("  1. custom list spare"), "{last}");

        let other = approve_as_operator(&node, &pending, &"0".repeat(64)).await;
        assert!(
            refused_with(&other, "not the plan you were shown"),
            "{other:?}"
        );
        let reply = approve_as_operator(&node, &pending, &hash).await;
        let IpcResponse::Agent {
            reply: AgentReply::Approved { receipt },
        } = reply
        else {
            panic!("{reply:?}")
        };
        assert_eq!(receipt.persistence, PersistenceState::Committed);
        assert_eq!(receipt.request_id, pending.id);
        let config = std::fs::read_to_string(&node.config).unwrap();
        assert!(!config.contains("id = \"spare\""), "{config}");
        let again = approve_as_operator(&node, &pending, &hash).await;
        assert!(
            refused_with(&again, "no pending plan has this id"),
            "{again:?}"
        );

        let args = json!({"id": pending.id});
        let status = call(plan_status, &node, &mg.caller, &args).await.unwrap();
        assert_eq!(status["receipt"]["persistence"], "committed", "{status}");
        let log = audit_log_path_of_master(&node.config);
        let [approver] = approvers(&log).try_into().unwrap();
        assert_eq!(approver["uid"], node.state.daemon.daemon_uid, "{approver}");
        assert_eq!(approver["pid"], std::process::id(), "{approver}");
        let request_id = approver["request_id"].as_str().unwrap();
        assert!(request_id.starts_with("feedface-"), "{approver}");
        let recorded: Vec<Option<String>> = crate::config::audit::tail(&log, 10_000)
            .unwrap()
            .into_iter()
            .map(|(_, record)| record.unwrap())
            .filter(|record| record.action.as_deref() == Some("agent.approve"))
            .map(|record| record.request_id)
            .collect();
        assert_eq!(recorded, [Some(request_id.to_owned())], "{approver}");
        let approve = ("agent.approve".to_owned(), AuditResult::Ok, Vec::new());
        assert_eq!(events(&log), [approve]);
        let via = (Some("cli".to_owned()), Some(pending.id.clone()));
        assert_eq!(scopes(&log), [via]);
    }

    /// The approval reads the credentials on disk: a change written without
    /// a reload still rejects the plan with its reason, and the hub has not
    /// seen it.
    #[tokio::test]
    async fn an_approval_follows_the_credential_on_disk_without_a_reload() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let plans = [
            submit_spare(&node, &mg).await,
            submit_spare(&node, &mg).await,
            submit_spare(&node, &mg).await,
        ];
        let written = std::fs::read_to_string(&node.config).unwrap();
        let entry = credential_entry(&mg.entry);
        let (mut automatic, mut read_only) = (mg.entry.clone(), mg.entry.clone());
        automatic.insert("level".into(), "automatic".into());
        read_only.insert("level".into(), "read-only".into());
        let id = mg.caller.credential_id.as_str();
        let cases = [
            written.replace(&entry, &credential_entry(&automatic)),
            written.replace(&entry, &credential_entry(&read_only)),
            written.replace(&entry, ""),
        ];
        for (pending, file) in plans.iter().zip(&cases[..2]) {
            std::fs::write(&node.config, file).unwrap();
            let hash = pending.plan.rules().plan_hash.clone();
            let reply = approve_as_operator(&node, pending, &hash).await;
            assert!(
                refused_with(&reply, "revoked, expired, replaced or changed"),
                "{reply:?}"
            );
            let approvals = &node.state.hub.approvals;
            assert_eq!(approvals.decided(id, &pending.id), Some(Decision::Rejected));
        }
        std::fs::write(&node.config, &cases[2]).unwrap();
        let hash = plans[2].plan.rules().plan_hash.clone();
        let revoked = approve_as_operator(&node, &plans[2], &hash).await;
        assert!(refused_with(&revoked, "revoked"), "{revoked:?}");
        let config = std::fs::read_to_string(&node.config).unwrap();
        assert!(config.contains("id = \"spare\""), "{config}");

        let decided = node.state.hub.approvals.decided(id, &plans[2].id);
        assert_eq!(decided, Some(Decision::Rejected));

        let args = json!({"id": plans[0].id});
        let status = call(plan_status, &node, &mg.caller, &args).await.unwrap();
        assert_eq!(status["state"], "rejected", "{status}");
        let kinds: Vec<_> = node
            .state
            .hub
            .notices
            .after(0)
            .iter()
            .map(|n| n.kind)
            .collect();
        let mut expected = vec![NoticeKind::PendingRejected; 3];
        expected.extend([NoticeKind::PendingSubmitted; 3]);
        assert_eq!(kinds, expected);
        let log = audit_log_path_of_master(&node.config);
        let expected: Vec<_> = ["level_changed", "level_changed", "credential_revoked"]
            .into_iter()
            .flat_map(refused_and_rejected)
            .collect();
        assert_eq!(events(&log), expected);
    }

    /// The records of an approval refused because the credential changed
    /// for `why`: the refused approval, then the reject of its plan.
    fn refused_and_rejected(why: &str) -> [(String, AuditResult, Vec<String>); 2] {
        let errors = vec![why.to_owned()];
        [
            (
                "agent.approve".to_owned(),
                AuditResult::Rejected,
                errors.clone(),
            ),
            ("agent.reject".to_owned(), AuditResult::Rejected, errors),
        ]
    }

    /// A change of `applies_per_hour` or `logs` keeps the plan approvable.
    #[tokio::test]
    async fn a_limit_or_logs_change_on_disk_keeps_the_approval() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let written = std::fs::read_to_string(&node.config).unwrap();
        let mut changed = mg.entry.clone();
        changed.insert("applies_per_hour".into(), 1_i64.into());
        changed.insert("logs".into(), true.into());
        let file = written.replace(&credential_entry(&mg.entry), &credential_entry(&changed));
        std::fs::write(&node.config, file).unwrap();
        let hash = pending.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(
            matches!(
                &reply,
                IpcResponse::Agent { reply: AgentReply::Approved { receipt } }
                    if receipt.persistence == PersistenceState::Committed
            ),
            "{reply:?}"
        );
    }

    /// A reload that changes the credential's level rejects its plan with a
    /// notice and a record; one that changes only its limit keeps it.
    #[tokio::test]
    async fn a_reload_with_a_changed_level_rejects_the_plan_with_a_notice() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let hub = &node.state.hub;
        hub.record_to(AuditWriter::open(node.audit.clone()).unwrap());
        let reload = |changes: &[(&str, toml::Value)]| {
            let mut entry = mg.entry.clone();
            for (key, value) in changes {
                entry.insert((*key).to_owned(), value.clone());
            }
            hub.reload(&ApiConfig {
                credentials: vec![entry],
                ..Default::default()
            });
        };
        let id = mg.caller.credential_id.as_str();
        reload(&[("applies_per_hour", 1_i64.into())]);
        assert!(hub
            .approvals
            .find(id, &pending.id, Instant::now())
            .is_some());
        reload(&[("level", "automatic".into())]);
        assert!(hub
            .approvals
            .find(id, &pending.id, Instant::now())
            .is_none());
        assert_eq!(
            hub.approvals.decided(id, &pending.id),
            Some(Decision::Rejected)
        );
        let kinds: Vec<_> = hub.notices.after(0).iter().map(|n| n.kind).collect();
        assert_eq!(
            kinds,
            [NoticeKind::PendingRejected, NoticeKind::PendingSubmitted]
        );
        let rejects: Vec<_> = crate::config::audit::tail(&node.audit, 10_000)
            .unwrap()
            .into_iter()
            .map(|(_, record)| record.unwrap())
            .filter(|record| record.action.as_deref() == Some("agent.reject"))
            .map(|record| (record.actor, record.target_id, record.result, record.errors))
            .collect();
        let reject = (
            Some(format!("mcp:{id}")),
            Some(pending.id.clone()),
            AuditResult::Rejected,
            vec!["level_changed".to_owned()],
        );
        assert_eq!(rejects, [reject]);
    }

    /// A raise gives the entry a new secret under its id and a lower keeps
    /// that secret, so the level ends where it was: the plan the old secret
    /// sent is rejected at the next reload, with one reject record.
    #[tokio::test]
    async fn a_raise_then_a_lower_rejects_the_old_secrets_plan_at_the_next_reload() {
        use crate::cli::commands::credential::set_level;
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let hub = &node.state.hub;
        hub.record_to(AuditWriter::open(node.audit.clone()).unwrap());
        let now = OffsetDateTime::now_utc();
        drop(set_level(&node.config, now, "mg", Level::Automatic, None).unwrap());
        drop(set_level(&node.config, now, "mg", Level::AskForApproval, None).unwrap());
        let loaded = crate::config::loader::load_current_config(&node.config, now).unwrap();
        let [entry] = loaded.config.api.credentials.as_slice() else {
            panic!("one credential on disk")
        };
        assert_eq!(entry.get("id"), mg.entry.get("id"));
        assert_eq!(entry.get("level"), mg.entry.get("level"));
        assert!(entry.get("hash") != mg.entry.get("hash"));
        let id = mg.caller.credential_id.as_str();
        assert!(hub
            .approvals
            .find(id, &pending.id, Instant::now())
            .is_some());

        hub.reload(&loaded.config.api);
        assert!(hub
            .approvals
            .find(id, &pending.id, Instant::now())
            .is_none());
        assert_eq!(
            hub.approvals.decided(id, &pending.id),
            Some(Decision::Rejected)
        );
        let rejects: Vec<_> = crate::config::audit::tail(&node.audit, 10_000)
            .unwrap()
            .into_iter()
            .map(|(_, record)| record.unwrap())
            .filter(|record| record.action.as_deref() == Some("agent.reject"))
            .map(|record| (record.target_id, record.result, record.errors))
            .collect();
        let why = vec!["credential_replaced".to_owned()];
        let reject = (Some(pending.id.clone()), AuditResult::Rejected, why);
        assert_eq!(rejects, [reject]);
    }

    /// With no audit log set, the rejects still stand and one warning
    /// counts the records not written.
    #[tokio::test]
    async fn a_reload_reject_without_an_audit_log_warns_with_the_count() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        submit_spare(&node, &mg).await;
        submit_spare(&node, &mg).await;
        crate::common::log_capture::arm_log_capture();
        node.state.hub.reload(&ApiConfig::default());
        let warnings: Vec<_> = crate::common::log_capture::take_log_capture()
            .into_iter()
            .filter(|(level, _)| *level == tracing::Level::WARN)
            .map(|(_, message)| message)
            .collect();
        let warning = "agent plan rejects not recorded, no audit log is set: 2";
        assert_eq!(warnings, [warning]);
        assert!(node.state.hub.approvals.list(Instant::now()).is_empty());
        assert!(events(&node.audit)
            .iter()
            .all(|(action, ..)| action != "agent.reject"));
    }

    #[tokio::test]
    async fn a_rejected_plan_is_gone_with_its_notice_and_record() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let daemon = &node.state.daemon;
        let reject = || ipc_verbs::reject(daemon, operator(&node), pending.id.clone(), Via::Tui);
        let reply = reject().await;
        let rejected = AgentReply::Rejected {
            id: pending.id.clone(),
        };
        assert_eq!(reply, IpcResponse::Agent { reply: rejected });
        let again = reject().await;
        assert!(
            refused_with(&again, "no pending plan has this id"),
            "{again:?}"
        );
        let hash = pending.plan.rules().plan_hash.clone();
        let approve = approve_as_operator(&node, &pending, &hash).await;
        assert!(
            refused_with(&approve, "no pending plan has this id"),
            "{approve:?}"
        );
        let config = std::fs::read_to_string(&node.config).unwrap();
        assert!(config.contains("id = \"spare\""), "{config}");

        let args = json!({"id": pending.id});
        let status = call(plan_status, &node, &mg.caller, &args).await.unwrap();
        assert_eq!(status["state"], "rejected", "{status}");
        let kinds: Vec<_> = node
            .state
            .hub
            .notices
            .after(0)
            .iter()
            .map(|n| n.kind)
            .collect();
        assert_eq!(
            kinds,
            [NoticeKind::PendingRejected, NoticeKind::PendingSubmitted]
        );
        // The operator reads them through AgentPending, newest first.
        let IpcResponse::Agent {
            reply: AgentReply::Pending { plans, notices },
        } = ipc_verbs::pending(daemon).await
        else {
            panic!("no pending list")
        };
        assert!(plans.is_empty(), "{plans:?}");
        let read: Vec<_> = notices
            .iter()
            .map(|n| (n.seq, n.credential_name.as_str(), n.text.as_str()))
            .collect();
        let rejected = (2, "mg", NoticeKind::PendingRejected.text());
        let submitted = (1, "mg", NoticeKind::PendingSubmitted.text());
        assert_eq!(read, [rejected, submitted]);
        let dated = |n: &NoticeLine| OffsetDateTime::parse(&n.at, &Rfc3339).is_ok();
        assert!(notices.iter().all(dated), "{notices:?}");
        let log = audit_log_path_of_master(&node.config);
        let record = ("agent.reject".to_owned(), AuditResult::Ok, Vec::new());
        assert_eq!(events(&log), [record]);
        let via = (Some("tui".to_owned()), Some(pending.id.clone()));
        assert_eq!(scopes(&log), [via]);
    }

    #[tokio::test]
    async fn a_tier_three_plan_is_refused_when_staged_with_the_operation_named() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let ops = vec![create("local"), delete_spare(true)];
        let refused = stage(&ctx(&node, &auto), ops, Map::new(), &[])
            .await
            .unwrap_err();
        assert_eq!(code(&refused), "invalid_request");
        assert_eq!(
            text(&refused),
            "this plan holds a change no agent may make, so Warden did not keep it: operation \
             2 (custom list spare: delete and unmount): a list delete that unmounts is never \
             applied through an agent"
        );
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        assert_eq!(jobs.agent_plan_count(&auto.caller.credential_id), 0);
        let rule = "a list delete that unmounts is never applied through an agent";
        let event = (
            "agent.plan".to_owned(),
            AuditResult::Rejected,
            vec![rule.to_owned()],
        );
        assert_eq!(events(&node.audit), [event]);
    }

    /// A global record answers every client: the plan is refused with the
    /// rule, recorded once, and points to no device profile.
    #[tokio::test]
    async fn a_plan_that_adds_a_global_local_record_is_refused_and_recorded() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let ops = vec![PolicyOp::LocalDns(crate::policy_write::LocalDnsOp::Add {
            domain: "nas.example".into(),
            record_type: "A".into(),
            value: "192.0.2.5".into(),
            profile: None,
            match_subdomains: false,
            ttl_secs: None,
        })];
        let refused = stage(&ctx(&node, &auto), ops, Map::new(), &[])
            .await
            .unwrap_err();
        assert_eq!(code(&refused), "invalid_request");
        let rule = crate::mcp::coverage::GLOBAL_RECORD;
        let said = text(&refused);
        assert!(
            said.contains(rule) && !said.contains("own profile"),
            "{said}"
        );
        let event = (
            "agent.plan".to_owned(),
            AuditResult::Rejected,
            vec![rule.to_owned()],
        );
        assert_eq!(events(&node.audit), [event]);
    }

    #[tokio::test]
    async fn eight_unapplied_plans_refuse_a_ninth_and_applied_ones_do_not_count() {
        let auto = agent("auto", Level::Automatic, 30);
        let held = agent("held", Level::AskForApproval, 30);
        let node = node(&[&auto, &held]).await;
        for index in 0..MAX_UNAPPLIED_PER_CREDENTIAL {
            stage(
                &ctx(&node, &held),
                vec![create(&format!("held{index}"))],
                Map::new(),
                &[],
            )
            .await
            .unwrap();
        }
        let refused = stage(&ctx(&node, &held), vec![create("ninth")], Map::new(), &[])
            .await
            .unwrap_err();
        assert_eq!(code(&refused), "plan_limit");

        for index in 0..MAX_UNAPPLIED_PER_CREDENTIAL {
            let plan = stage(
                &ctx(&node, &auto),
                vec![create(&format!("list{index}"))],
                Map::new(),
                &[],
            )
            .await
            .unwrap();
            let args = sent(&plan.answer().unwrap());
            let applied = call(apply_confirmed, &node, &auto.caller, &args)
                .await
                .unwrap();
            committed(
                &node,
                &auto.caller,
                applied["operation_id"].as_str().unwrap(),
            )
            .await;
        }
        stage(&ctx(&node, &auto), vec![create("ninth")], Map::new(), &[])
            .await
            .unwrap();
        // Tier-1 Automatic applies in a row raise one notice, not one each.
        let kinds: Vec<_> = node
            .state
            .hub
            .notices
            .after(0)
            .iter()
            .map(|n| n.kind)
            .collect();
        assert_eq!(kinds, [NoticeKind::AutonomousApply]);
    }

    /// An apply reads the credentials on disk under the config write lock,
    /// where the credential must be Automatic with the secret the call
    /// authenticated with. A revoke, a lower level or a new secret under
    /// the same id written with no reload, before the plan, leaves the
    /// plan's revision current, so only that read refuses the apply;
    /// nothing changes, and the journal holds the refusal.
    #[tokio::test]
    async fn a_tier_one_apply_follows_the_credential_on_disk_without_a_reload() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let original = std::fs::read_to_string(&node.config).unwrap();
        let entry = credential_entry(&auto.entry);
        let mut ask = auto.entry.clone();
        ask.insert("level".into(), "ask-for-approval".into());
        let mut rehashed = auto.entry.clone();
        rehashed.insert("hash".into(), credential::generate().hash.into());
        let cases = [
            original.replace(&entry, ""),
            original.replace(&entry, &credential_entry(&ask)),
            original.replace(&entry, &credential_entry(&rehashed)),
        ];
        for (index, edited) in cases.iter().enumerate() {
            assert_ne!(*edited, original);
            std::fs::write(&node.config, edited).unwrap();
            let ops = vec![create(&format!("list{index}"))];
            let plan = stage(&ctx(&node, &auto), ops, Map::new(), &[])
                .await
                .unwrap();
            let args = sent(&plan.answer().unwrap());
            let refused = call(apply_confirmed, &node, &auto.caller, &args)
                .await
                .unwrap_err();
            assert_eq!(code(&refused), "plan_conflict", "{}", text(&refused));
            assert_eq!(text(&refused), CREDENTIAL_CHANGED);
            assert_eq!(std::fs::read_to_string(&node.config).unwrap(), *edited);
            std::fs::write(&node.config, &original).unwrap();
        }
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let page = jobs.journal_page(None).await.unwrap();
        let outcomes: Vec<_> = page.entries.iter().map(|entry| &entry.outcome).collect();
        let reason = format!("plan_conflict: {CREDENTIAL_CHANGED}");
        let refused = crate::config::journal::JournalOutcome::NotApplied { reason };
        assert_eq!(outcomes, [&refused; 3], "{page:?}");
        let refusal = (
            "agent.apply".to_owned(),
            AuditResult::Rejected,
            vec!["plan_conflict".to_owned()],
        );
        assert_eq!(
            events(&node.audit),
            [refusal.clone(), refusal.clone(), refusal]
        );
    }

    /// A tier-1 restore runs the same guard, first under the lock: a
    /// revoke written with no reload after the restore plan refuses it,
    /// changes nothing, and journals the refusal with no approver.
    #[tokio::test]
    async fn a_tier_one_restore_follows_the_credential_on_disk_without_a_reload() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let describe = PolicyOp::CustomList(crate::operator_rules::Operation::SetMetadata {
            id: "spare".into(),
            display_name: None,
            description: Some("By the agent".into()),
        });
        let point = stage(&ctx(&node, &auto), vec![describe], Map::new(), &[])
            .await
            .unwrap();
        let args = sent(&point.answer().unwrap());
        let applied = call(apply_confirmed, &node, &auto.caller, &args)
            .await
            .unwrap();
        let operation_id = applied["operation_id"].as_str().unwrap();
        committed(&node, &auto.caller, operation_id).await;
        let restore = stage_restore(&ctx(&node, &auto), None, point.request_id.clone())
            .await
            .unwrap();
        assert_eq!(restore.tier, Tier::One);
        let original = std::fs::read_to_string(&node.config).unwrap();
        let edited = original.replace(&credential_entry(&auto.entry), "");
        assert_ne!(edited, original);
        std::fs::write(&node.config, &edited).unwrap();

        let args = sent(&restore.answer().unwrap());
        let refused = call(apply_confirmed, &node, &auto.caller, &args)
            .await
            .unwrap_err();
        assert_eq!(code(&refused), "plan_conflict", "{}", text(&refused));
        assert_eq!(text(&refused), CREDENTIAL_CHANGED);
        assert_eq!(std::fs::read_to_string(&node.config).unwrap(), edited);
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let page = jobs.journal_page(None).await.unwrap();
        let refusals: Vec<_> = page
            .entries
            .iter()
            .filter(|entry| {
                matches!(
                    entry.outcome,
                    crate::config::journal::JournalOutcome::NotApplied { .. }
                )
            })
            .collect();
        let [entry] = refusals.as_slice() else {
            panic!("{page:?}")
        };
        assert_eq!(entry.request_id, restore.request_id);
        let reason = format!("plan_conflict: {CREDENTIAL_CHANGED}");
        let outcome = crate::config::journal::JournalOutcome::NotApplied { reason };
        assert_eq!(entry.outcome, outcome);
        assert_eq!(entry.approved_by, None);
    }

    /// A client that authenticated before a reload lowered its level gets
    /// the refusal of a tool outside the credential, and the call counts.
    #[tokio::test]
    async fn a_level_lowered_after_authentication_refuses_with_level_changed_and_counts() {
        let mg = agent("mg", Level::AskForApproval, 1);
        let node = node(&[&mg]).await;
        let plan = stage(&ctx(&node, &mg), vec![create("local")], Map::new(), &[])
            .await
            .unwrap();
        let args = sent(&plan.answer().unwrap());
        let stale = Caller {
            level: Level::Automatic,
            ..mg.caller.clone()
        };
        let refused = call(apply_confirmed, &node, &stale, &args)
            .await
            .unwrap_err();
        assert_eq!(refused, ToolError::NotForCredential);
        let full = call(submit, &node, &mg.caller, &args).await.unwrap_err();
        assert_eq!(code(&full), "rate_limited");
        let refusal = |action: &str, code: &str| {
            (
                action.to_owned(),
                AuditResult::Rejected,
                vec![code.to_owned()],
            )
        };
        assert_eq!(
            events(&node.audit),
            [
                refusal("agent.apply", "level_changed"),
                refusal("agent.limit", "rate_limited")
            ]
        );
        let config = std::fs::read_to_string(&node.config).unwrap();
        assert!(!config.contains("id = \"local\""), "{config}");
    }

    /// A call refused before the engine sees it is recorded like the
    /// engine's refusals: with the credential change, or the bad argument.
    #[tokio::test]
    async fn a_call_refused_for_its_credential_or_its_arguments_is_recorded() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let plan = stage(&ctx(&node, &mg), vec![create("local")], Map::new(), &[])
            .await
            .unwrap();
        let args = sent(&plan.answer().unwrap());
        let stale = Caller {
            level: Level::Automatic,
            ..mg.caller.clone()
        };
        let refused = call(apply_confirmed, &node, &stale, &args)
            .await
            .unwrap_err();
        assert_eq!(refused, ToolError::NotForCredential);
        let bad = json!({"plan_id": plan.plan_id});
        let refused = call(submit, &node, &mg.caller, &bad).await.unwrap_err();
        assert_eq!(code(&refused), "invalid_argument");
        node.state.hub.reload(&ApiConfig::default());
        let refused = call(submit, &node, &mg.caller, &args).await.unwrap_err();
        assert_eq!(refused, ToolError::NotForCredential);
        // An expired entry still loads, so the check names the expiry.
        let mut expired = mg.entry.clone();
        expired.insert("expires".into(), "2020-01-01".into());
        let mut read_only = mg.entry.clone();
        read_only.insert("level".into(), "read-only".into());
        for entry in [expired, read_only] {
            node.state.hub.reload(&ApiConfig {
                credentials: vec![entry],
                ..Default::default()
            });
            let refused = call(submit, &node, &mg.caller, &args).await.unwrap_err();
            assert_eq!(refused, ToolError::NotForCredential);
        }
        let records: Vec<_> = crate::config::audit::tail(&node.audit, 10_000)
            .unwrap()
            .into_iter()
            .map(|(_, record)| record.unwrap())
            .filter(|record| record.event == AuditEvent::AgentAccess)
            .map(|record| {
                let action = record.action.unwrap();
                (
                    record.actor,
                    action,
                    record.target_id,
                    record.result,
                    record.errors,
                )
            })
            .collect();
        let actor = Some(format!("mcp:{}", mg.caller.credential_id));
        let refusal = |action: &str, target: Option<&str>, code: &str| {
            let target = target.map(str::to_owned);
            let errors = vec![code.to_owned()];
            (
                actor.clone(),
                action.to_owned(),
                target,
                AuditResult::Rejected,
                errors,
            )
        };
        let id = Some(plan.plan_id.as_str());
        assert_eq!(
            records,
            [
                refusal("agent.apply", id, "level_changed"),
                refusal("agent.submit", None, "invalid_argument"),
                refusal("agent.submit", id, "credential_revoked"),
                refusal("agent.submit", id, "credential_expired"),
                refusal("agent.submit", id, "level_changed"),
            ]
        );
    }

    /// The plan id of a refused call is the agent's text, and the
    /// operator's log readers may print it raw, so the record keeps it
    /// cleaned: no escape sequence, no link and no bidi mark.
    #[tokio::test]
    async fn a_refused_plan_id_is_recorded_without_controls_or_bidi_marks() {
        let mg = agent("mg", Level::Automatic, 30);
        let ask = agent("ask", Level::AskForApproval, 30);
        let node = node(&[&mg, &ask]).await;
        let plan = stage(&ctx(&node, &mg), vec![create("local")], Map::new(), &[])
            .await
            .unwrap();
        let args = sent(&plan.answer().unwrap());
        let with_id = |id: &str| {
            let mut args = args.clone();
            args["plan_id"] = id.into();
            args
        };
        let hostile = "\u{1b}]8;;https://x.example/\u{1b}\\open\u{1b}]8;;\u{1b}\\\u{202e}cod.exe";
        let stale = Caller {
            level: Level::Automatic,
            ..ask.caller.clone()
        };
        // The engine refuses the first two; the credential check the third.
        call(apply_confirmed, &node, &mg.caller, &with_id(hostile))
            .await
            .unwrap_err();
        call(submit, &node, &mg.caller, &with_id(hostile))
            .await
            .unwrap_err();
        let refused = call(apply_confirmed, &node, &stale, &with_id(hostile))
            .await
            .unwrap_err();
        assert_eq!(refused, ToolError::NotForCredential);
        call(apply_confirmed, &node, &mg.caller, &with_id("plan-0001"))
            .await
            .unwrap_err();
        let targets: Vec<_> = crate::config::audit::tail(&node.audit, 10_000)
            .unwrap()
            .into_iter()
            .map(|(_, record)| record.unwrap())
            .filter(|record| record.event == AuditEvent::AgentAccess)
            .map(|record| (record.action.unwrap(), record.target_id.unwrap()))
            .collect();
        let actions: Vec<_> = targets.iter().map(|(action, _)| action.as_str()).collect();
        assert_eq!(
            actions,
            ["agent.apply", "agent.submit", "agent.apply", "agent.apply"]
        );
        for (_, target) in &targets[..3] {
            assert!(!target.contains('\u{1b}'), "{target:?}");
            assert!(!target.contains('\u{202e}'), "{target:?}");
            assert!(target.ends_with("cod.exe"), "{target:?}");
        }
        assert_eq!(targets[3].1, "plan-0001");
    }

    #[test]
    fn a_receipt_shows_no_config_path_and_names_a_list_by_its_handle() {
        let receipt: Receipt = serde_json::from_value(json!({
            "contract_version": 1,
            "operation_id": "op",
            "request_id": "req",
            "changed": false,
            "persistence": "aborted",
            "config_revision": "rev",
            "operator_policy_hash": null,
            "activation": {
                "state": "not_attempted",
                "correlation_id": null,
                "reload_outcome": null,
                "active_config_revision": null,
                "active_policy_hash": null,
                "daemon_instance_id": null,
                "superseded_by": null,
            },
            "replication": "not_configured",
            "audit": "written",
            "diagnostics": [
                "write failed at /etc/purge-warden/config.toml:12: denied",
                "reload rejected: blocklist 'host-example-abc123sentinelxyz' and privacy-ads",
            ],
        }))
        .unwrap();
        let ids = [
            "host-example-abc123sentinelxyz".to_owned(),
            "privacy-ads".to_owned(),
        ];
        let view = receipt_view(&receipt, Some(&ids));
        let handle = crate::mcp::tools::read::list_handle(&ids[0]);
        assert_eq!(
            view["diagnostics"],
            json!([
                "write failed at (path) denied",
                format!("reload rejected: blocklist '{handle}' and privacy-ads"),
            ])
        );
        assert_eq!(view["persistence"], "aborted");
        let unread = receipt_view(&receipt, None);
        assert!(!unread.to_string().contains("sentinel"), "{unread}");
    }

    /// A receipt persisted before the strip existed can hold the quoted
    /// config line of a TOML syntax error; the agent still gets no such line.
    #[test]
    fn a_receipt_diagnostic_shows_no_quoted_config_line() {
        let receipt: Receipt = serde_json::from_value(json!({
            "contract_version": 1,
            "operation_id": "op",
            "request_id": "req",
            "changed": false,
            "persistence": "aborted",
            "config_revision": "rev",
            "operator_policy_hash": null,
            "activation": {
                "state": "not_attempted",
                "correlation_id": null,
                "reload_outcome": null,
                "active_config_revision": null,
                "active_policy_hash": null,
                "daemon_instance_id": null,
                "superseded_by": null,
            },
            "replication": "not_configured",
            "audit": "written",
            "diagnostics": [
                "RevisionConflict: effective policy graph no longer validates: toml parse \
                 error: TOML parse error at line 4, column 22\n  |\n4 | note = \
                 \"marker-7f3a\" oops\n  |                      ^\nexpected newline",
            ],
        }))
        .unwrap();
        let ids = ["4".to_owned()];
        let view = receipt_view(&receipt, Some(&ids));
        let text = view["diagnostics"].to_string();
        assert!(!text.contains("marker-7f3a"), "{text}");
        assert!(!text.contains('|'), "{text}");
        assert!(text.contains("effective policy graph"), "{text}");
    }

    /// A reload the upstream rebuild refused shows the agent a fixed text,
    /// not the server the rebuild could not reach; the receipt the operator
    /// reads keeps the full reason.
    #[test]
    fn a_refused_upstream_rebuild_shows_the_agent_no_server() {
        let reason = "cannot resolve DoT server \"fallback.resolver.example:853\": no record; \
                      the agent credentials were applied";
        let receipt: Receipt = serde_json::from_value(json!({
            "contract_version": 1,
            "operation_id": "op",
            "request_id": "req",
            "changed": true,
            "persistence": "committed",
            "config_revision": "rev",
            "operator_policy_hash": null,
            "activation": {
                "state": "failed",
                "correlation_id": "corr",
                "reload_outcome": "rejected",
                "active_config_revision": null,
                "active_policy_hash": null,
                "daemon_instance_id": null,
                "superseded_by": null,
            },
            "replication": "not_configured",
            "audit": "written",
            "diagnostics": [reason],
        }))
        .unwrap();
        let view = receipt_view(&receipt, None);
        assert_eq!(
            view["diagnostics"],
            json!([UPSTREAM_REBUILD_REFUSED]),
            "{view}"
        );
        assert!(!view.to_string().contains("resolver.example"), "{view}");
        let operator = serde_json::to_value(&receipt).unwrap();
        assert_eq!(operator["diagnostics"], json!([reason]), "{operator}");
    }

    /// An unknown id, in either form, gets the engine's NotFound text with
    /// no read of the list ids: while the test holds every custom-list read
    /// slot, such a read would withhold the text instead.
    #[tokio::test]
    async fn plan_status_on_an_unknown_id_reads_no_list_ids() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let slots = node.state.hub.reads.custom_list_reads();
        let all = u32::try_from(slots.available_permits()).unwrap();
        let _held = slots.acquire_many_owned(all).await.unwrap();
        let hex = "0".repeat(32);
        for (id, shown) in [
            ("e2e-no-such-change", "operation does not exist"),
            (hex.as_str(), "operation does not exist for this actor"),
        ] {
            let args = json!({"id": id});
            let refused = call(plan_status, &node, &mg.caller, &args)
                .await
                .unwrap_err();
            assert_eq!(code(&refused), "not_found", "{}", text(&refused));
            assert_eq!(text(&refused), shown);
        }
    }

    /// The commit runs on a worker thread, so the fault is armed there, at
    /// the change's durable intent.
    #[tokio::test]
    async fn plan_status_reads_an_expired_plan_and_a_change_that_did_not_commit() {
        let mg = agent("mg", Level::Automatic, 30);
        let fail = Arc::new(|_: &Receipt| fail_at_for_test(FaultPoint::AfterPromotion, 0));
        let node = node_with(&[&mg], fail, None).await;
        let pending = submit_spare(&node, &mg).await;
        node.state.hub.approvals.age(&pending.id, PENDING_LIFE);
        let args = json!({"id": pending.id});
        let status = call(plan_status, &node, &mg.caller, &args).await.unwrap();
        assert_eq!(
            status,
            json!({"pending_id": pending.id, "state": "expired"})
        );

        let plan = stage(&ctx(&node, &mg), vec![create("local")], Map::new(), &[])
            .await
            .unwrap();
        let args = sent(&plan.answer().unwrap());
        let applied = call(apply_confirmed, &node, &mg.caller, &args)
            .await
            .unwrap();
        let operation_id = applied["operation_id"].as_str().unwrap().to_owned();
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let actor = agent_actor(&mg.caller.credential_id);
        let receipt = jobs.wait_terminal(&actor, &operation_id).await.unwrap();
        assert_eq!(
            receipt.persistence,
            PersistenceState::Aborted,
            "{receipt:?}"
        );
        let args = json!({"id": operation_id});
        let status = call(plan_status, &node, &mg.caller, &args).await.unwrap();
        assert_eq!(status["receipt"]["persistence"], "aborted", "{status}");
        assert_eq!(status["receipt"]["changed"], false, "{status}");
        let config = std::fs::read_to_string(&node.config).unwrap();
        assert!(!config.contains("id = \"local\""), "{config}");
    }

    /// A status read that reaches the engine takes one of its blocking
    /// slots: with every slot held it is refused as busy, and the same read
    /// answers once a slot frees.
    #[tokio::test]
    async fn plan_status_is_refused_as_busy_while_every_blocking_slot_is_held() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        let plan = stage(&ctx(&node, &mg), vec![create("local")], Map::new(), &[])
            .await
            .unwrap();
        let args = sent(&plan.answer().unwrap());
        let applied = call(apply_confirmed, &node, &mg.caller, &args)
            .await
            .unwrap();
        let operation_id = applied["operation_id"].as_str().unwrap().to_owned();
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let actor = agent_actor(&mg.caller.credential_id);
        jobs.wait_terminal(&actor, &operation_id).await.unwrap();

        let (releases, holders) = hold_every_slot(&jobs).await;
        let args = json!({"id": operation_id});
        let read = call(plan_status, &node, &mg.caller, &args);
        let busy = tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(code(&busy), "admission_rejected", "{}", text(&busy));
        let busy = text(&busy);
        assert!(busy.contains("read it again in a few seconds"), "{busy}");
        assert!(!busy.contains("plan") && !busy.contains("undo"), "{busy}");

        drop(releases);
        for holder in holders {
            holder.await.unwrap().unwrap();
        }
        let status = call(plan_status, &node, &mg.caller, &args).await.unwrap();
        assert_eq!(status["receipt"]["persistence"], "committed", "{status}");
    }

    /// Take every blocking slot of the engine: each holder stages a plan
    /// whose classifier waits, inside the slot the staging took, until its
    /// sender is dropped.
    async fn hold_every_slot(
        jobs: &OperatorRuleJobClient,
    ) -> (
        Vec<std::sync::mpsc::Sender<()>>,
        Vec<tokio::task::JoinHandle<Result<PreparedAgentPlan, OperatorRulesError>>>,
    ) {
        let slots = OperatorRuleJobConfig::default().blocking_concurrency;
        let entered = Arc::new(AtomicUsize::new(0));
        let mut releases = Vec::new();
        let mut holders = Vec::new();
        for n in 0..slots {
            let (release, held) = std::sync::mpsc::channel::<()>();
            releases.push(release);
            let entered = Arc::clone(&entered);
            let classify = move |_: &PlanView<'_>| {
                entered.fetch_add(1, Ordering::SeqCst);
                let _ = held.recv();
                Tier::One
            };
            let request = PolicyRequest {
                request_id: format!("hold{n}"),
                expected_config_revision: jobs.metadata().await.unwrap().config_revision,
                operations: vec![create(&format!("hold{n}"))],
            };
            let jobs = jobs.clone();
            holders.push(tokio::spawn(async move {
                let holder = format!("holder{n}");
                jobs.agent_plan(&holder, request, TransportLimits::REST, classify)
                    .await
            }));
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            while entered.load(Ordering::SeqCst) < slots {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        (releases, holders)
    }

    /// The operator reads the coverage a plan takes before its operations,
    /// one line per operation.
    #[tokio::test]
    async fn the_approval_view_shows_coverage_first() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        use_kids(&node);
        let named = PolicyOp::CustomList(Operation::CreateList {
            id: "named".into(),
            display_name: "Named".into(),
            description: String::new(),
            into: None,
        });
        let unmount = PolicyOp::CustomList(Operation::Unmount {
            id: "spare".into(),
            profile_id: "kids".into(),
        });
        let plan = stage(
            &ctx(&node, &mg),
            vec![named, create("other"), unmount],
            Map::new(),
            &[],
        )
        .await
        .unwrap();
        assert_eq!(plan.tier, Tier::Two);
        let args = sent(&plan.answer().unwrap());
        call(submit, &node, &mg.caller, &args).await.unwrap();

        let IpcResponse::Agent {
            reply: AgentReply::Pending { plans, .. },
        } = ipc_verbs::pending(&node.state.daemon).await
        else {
            panic!("no pending list")
        };
        let [pending] = plans.as_slice() else {
            panic!("{plans:?}")
        };
        let lines = &pending.lines;
        assert!(lines[0].starts_with("Plan: 3 changes: "), "{lines:#?}");
        let at = |text: &str| lines.iter().position(|line| line == text).unwrap();
        let (coverage, operations) = (at("Coverage changes:"), at("Operations:"));
        assert!(coverage < operations, "{lines:#?}");
        assert_eq!(
            lines[coverage + 1],
            "  profile kids no longer denies rule ||spare.invalid^, for 1 device"
        );
        assert_eq!(lines.len() - operations - 1, 3, "{lines:#?}");
        let first = &lines[operations + 1];
        assert!(
            first.starts_with("  1. custom list named: create;"),
            "{first}"
        );
    }

    /// The engine keeps 32 agent plans in all, apart from the operator's
    /// plans: four credentials at their own limit fill it.
    #[tokio::test]
    async fn a_thirty_third_agent_plan_is_refused_and_an_operator_plan_still_stages() {
        let agents: Vec<Agent> = (0..5)
            .map(|n| agent(&format!("agent{n}"), Level::AskForApproval, 30))
            .collect();
        let node = node(&agents.iter().collect::<Vec<_>>()).await;
        let (full, last) = agents.split_at(4);
        assert_eq!(full.len() * MAX_UNAPPLIED_PER_CREDENTIAL, 32);
        for (n, agent) in full.iter().enumerate() {
            for index in 0..MAX_UNAPPLIED_PER_CREDENTIAL {
                stage(
                    &ctx(&node, agent),
                    vec![create(&format!("list{n}x{index}"))],
                    Map::new(),
                    &[],
                )
                .await
                .unwrap();
            }
        }
        let refused = stage(&ctx(&node, &last[0]), vec![create("last")], Map::new(), &[])
            .await
            .unwrap_err();
        assert_eq!(code(&refused), "admission_rejected", "{}", text(&refused));

        let daemon = &node.state.daemon;
        let jobs = daemon.operator_rule_jobs.clone().unwrap();
        let lists = jobs.lists(PageRequest::default(), TransportLimits::IPC);
        let request = BatchRequest {
            contract_version: CONTRACT_VERSION,
            request_id: "operator-plan".into(),
            expected_config_revision: lists.await.unwrap().config_revision,
            operations: vec![Operation::CreateList {
                id: "operator".into(),
                display_name: "Operator".into(),
                description: String::new(),
                into: None,
            }],
            expected_plan_hash: None,
        };
        let command = IpcCommand::OperatorRulesPlan {
            request: Some(request),
            plan_ref: None,
            page: PageRequest::default(),
            token: None,
        };
        let uid = Some(daemon.daemon_uid);
        let reply =
            crate::ipc::socket_server::dispatch_authorized(command, uid, None, daemon).await;
        assert!(
            matches!(reply, IpcResponse::OperatorRulesPlan { .. }),
            "{reply:?}"
        );
    }

    /// A plan of three operations takes one apply, the operator's approval
    /// takes none, and a reload keeps what the hour has taken.
    #[tokio::test]
    async fn the_hourly_limit_counts_a_plan_once_skips_the_approval_and_outlives_a_reload() {
        let mg = agent("mg", Level::Automatic, 3);
        let node = node(&[&mg]).await;
        let ops = vec![create("one"), create("two"), create("three")];
        let plan = stage(&ctx(&node, &mg), ops, Map::new(), &[]).await.unwrap();
        let args = sent(&plan.answer().unwrap());
        let applied = call(apply_confirmed, &node, &mg.caller, &args)
            .await
            .unwrap();
        let operation_id = applied["operation_id"].as_str().unwrap();
        committed(&node, &mg.caller, operation_id).await;
        let pending = submit_spare(&node, &mg).await;
        let hash = pending.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(
            matches!(
                reply,
                IpcResponse::Agent {
                    reply: AgentReply::Approved { .. }
                }
            ),
            "{reply:?}"
        );
        node.state.hub.reload(&ApiConfig {
            credentials: vec![mg.entry.clone()],
            ..Default::default()
        });
        // A refused call counts too, so this one fills the hour.
        let third = call(apply_confirmed, &node, &mg.caller, &json!({}))
            .await
            .unwrap_err();
        assert_eq!(code(&third), "invalid_argument", "{}", text(&third));
        let full = call(apply_confirmed, &node, &mg.caller, &json!({}))
            .await
            .unwrap_err();
        assert_eq!(code(&full), "rate_limited", "{}", text(&full));
    }

    /// A reload that drops a credential drops its hour with it, so the same
    /// id added back is not refused for the calls of the revoked one.
    #[tokio::test]
    async fn a_credential_revoked_and_added_back_starts_a_new_hour() {
        let mg = agent("mg", Level::Automatic, 1);
        let node = node(&[&mg]).await;
        // A refused call counts too, so this one fills the hour.
        let first = call(apply_confirmed, &node, &mg.caller, &json!({}))
            .await
            .unwrap_err();
        assert_eq!(code(&first), "invalid_argument", "{}", text(&first));
        let full = call(apply_confirmed, &node, &mg.caller, &json!({}))
            .await
            .unwrap_err();
        assert_eq!(code(&full), "rate_limited", "{}", text(&full));
        let hub = &node.state.hub;
        hub.reload(&ApiConfig::default());
        hub.reload(&ApiConfig {
            credentials: vec![mg.entry.clone()],
            ..Default::default()
        });
        let plan = stage(&ctx(&node, &mg), vec![create("local")], Map::new(), &[])
            .await
            .unwrap();
        let args = sent(&plan.answer().unwrap());
        let applied = call(apply_confirmed, &node, &mg.caller, &args)
            .await
            .unwrap();
        committed(&node, &mg.caller, applied["operation_id"].as_str().unwrap()).await;
    }

    /// The default profile is judged on the whole plan, so one unmount from
    /// it refuses the tier-1 operations staged with it.
    #[tokio::test]
    async fn a_plan_that_weakens_the_default_profile_is_refused_in_full() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let config = std::fs::read_to_string(&node.config).unwrap();
        let mounted = config.replacen(
            "lists = {}\n",
            "lists = {}\ncustom_lists = [\"spare\"]\n",
            1,
        );
        std::fs::write(&node.config, &mounted).unwrap();
        let unmount = PolicyOp::CustomList(Operation::Unmount {
            id: "spare".into(),
            profile_id: "household".into(),
        });
        let ops = vec![create("one"), create("two"), unmount];
        let refused = stage(&ctx(&node, &auto), ops, Map::new(), &[])
            .await
            .unwrap_err();
        assert_eq!(code(&refused), "invalid_request", "{}", text(&refused));
        let rule = "the default profile only gets stricter through an agent";
        assert!(text(&refused).contains(rule), "{}", text(&refused));
        // `stage` refuses before any write, so no file needs a check.
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        assert_eq!(jobs.agent_plan_count(&auto.caller.credential_id), 0);
    }

    /// Both plans touch list `spare`: once the first applies, the second no
    /// longer applies as it was shown.
    #[tokio::test]
    async fn approving_one_of_two_overlapping_plans_leaves_the_other_stale() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let page = jobs.rules("spare".into(), PageRequest::default(), MCP_LIMITS);
        let page = page.await.unwrap();
        let [row] = page.rows.as_slice() else {
            panic!("{page:?}")
        };
        let replace = PolicyOp::CustomList(Operation::ReplaceRule {
            id: "spare".into(),
            row_ref: row.row_ref.clone(),
            rule: "/.*/".into(),
        });
        let plan = stage(&ctx(&node, &mg), vec![replace], Map::new(), &[])
            .await
            .unwrap();
        assert_eq!(plan.tier, Tier::Two);
        let args = sent(&plan.answer().unwrap());
        call(submit, &node, &mg.caller, &args).await.unwrap();
        let approvals = &node.state.hub.approvals;
        let id = &mg.caller.credential_id;
        let first = approvals
            .find(id, &plan.request_id, Instant::now())
            .unwrap();
        let second = submit_spare(&node, &mg).await;

        let hash = first.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &first, &hash).await;
        assert!(
            matches!(
                reply,
                IpcResponse::Agent {
                    reply: AgentReply::Approved { .. }
                }
            ),
            "{reply:?}"
        );
        let hash = second.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &second, &hash).await;
        assert!(
            refused_with(&reply, "the objects this plan touches changed"),
            "{reply:?}"
        );
        assert_eq!(approvals.decided(id, &second.id), Some(Decision::Stale));
        let args = json!({"id": second.id});
        let status = call(plan_status, &node, &mg.caller, &args).await.unwrap();
        assert_eq!(status["state"], "stale", "{status}");
        let config = std::fs::read_to_string(&node.config).unwrap();
        assert!(config.contains("id = \"spare\""), "{config}");
        let body = node.config.with_file_name("packs").join("spare.txt");
        assert_eq!(std::fs::read_to_string(body).unwrap(), "/.*/\n");
    }

    /// A second device on profile kids, as the operator adds it.
    const PHONE: &str = "\n[[devices]]\nid = \"phone\"\ndisplay_name = \"Phone\"\n\
                         ip = \"192.0.2.11\"\nprofile = \"kids\"\n";

    /// The refusal of an approval whose plan was refreshed.
    pub(in crate::mcp::tools) const REFRESHED: &str = "it keeps waiting with its new effect";

    /// Write `text` at the end of the config on disk, with no reload.
    fn add_to_config(node: &Node, text: &str) {
        let config = std::fs::read_to_string(&node.config).unwrap();
        std::fs::write(&node.config, format!("{config}{text}")).unwrap();
    }

    fn unmount_spare() -> PolicyOp {
        PolicyOp::CustomList(Operation::Unmount {
            id: "spare".into(),
            profile_id: "kids".into(),
        })
    }

    /// Stage and submit `operations`, a tier-2 plan.
    async fn submit_ops(node: &Node, agent: &Agent, operations: Vec<PolicyOp>) -> Pending {
        let plan = stage(&ctx(node, agent), operations, Map::new(), &[])
            .await
            .unwrap();
        assert_eq!(plan.tier, Tier::Two);
        let args = sent(&plan.answer().unwrap());
        let answer = call(submit, node, &agent.caller, &args).await.unwrap();
        assert_eq!(answer["state"], "pending", "{answer}");
        let approvals = &node.state.hub.approvals;
        let id = &agent.caller.credential_id;
        approvals
            .find(id, &plan.request_id, Instant::now())
            .unwrap()
    }

    /// The pending plans as the operator's list shows them.
    pub(in crate::mcp::tools) async fn listed(node: &Node) -> Vec<PendingPlan> {
        let IpcResponse::Agent {
            reply: AgentReply::Pending { plans, .. },
        } = ipc_verbs::pending(&node.state.daemon).await
        else {
            panic!("no pending list")
        };
        plans
    }

    fn notice_kinds(node: &Node) -> Vec<NoticeKind> {
        let notices = node.state.hub.notices.after(0);
        notices.iter().map(|notice| notice.kind).collect()
    }

    pub(in crate::mcp::tools) fn approved(reply: &IpcResponse) -> bool {
        matches!(
            reply,
            IpcResponse::Agent {
                reply: AgentReply::Approved { .. }
            }
        )
    }

    /// A device added to the profile a plan unmounts from changes what the
    /// plan does, though not what it writes: the first yes is refused and
    /// the plan waits with its new effect, which only its new hash takes.
    #[tokio::test]
    async fn a_changed_read_dependency_refuses_the_first_yes_and_shows_the_new_effect() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        use_kids(&node);
        let pending = submit_ops(&node, &mg, vec![unmount_spare()]).await;
        let old = pending.plan.rules().plan_hash.clone();
        add_to_config(&node, PHONE);
        let edited = std::fs::read_to_string(&node.config).unwrap();
        let reply = approve_as_operator(&node, &pending, &old).await;
        assert!(refused_with(&reply, REFRESHED), "{reply:?}");
        assert_eq!(std::fs::read_to_string(&node.config).unwrap(), edited);
        let [plan]: [PendingPlan; 1] = listed(&node).await.try_into().unwrap();
        assert_eq!(plan.id, pending.id);
        assert_ne!(plan.plan_hash, old);
        let denies = "  profile kids no longer denies rule ||spare.invalid^, for 2 devices";
        assert!(plan.lines.iter().any(|line| line == denies), "{plan:#?}");
        let log = audit_log_path_of_master(&node.config);
        let refused = (
            "agent.approve".to_owned(),
            AuditResult::Rejected,
            vec!["tree_changed".to_owned()],
        );
        assert_eq!(events(&log), [refused]);
        // The plan still waits, so the agent gets no notice.
        assert_eq!(notice_kinds(&node), [NoticeKind::PendingSubmitted]);

        let again = approve_as_operator(&node, &pending, &old).await;
        assert!(
            refused_with(&again, "not the plan you were shown"),
            "{again:?}"
        );
        let reply = approve_as_operator(&node, &pending, &plan.plan_hash).await;
        assert!(approved(&reply), "{reply:?}");
        let config = std::fs::read_to_string(&node.config).unwrap();
        assert!(!config.contains("custom_lists = [\"spare\"]"), "{config}");
        // The refresh record names the hash approved and the hash now.
        let hashes: Vec<_> = crate::config::audit::tail(&log, 10_000)
            .unwrap()
            .into_iter()
            .map(|(_, record)| record.unwrap())
            .filter(|record| record.action.as_deref() == Some("agent.approve"))
            .map(|record| (record.fields_before, record.fields_after))
            .collect();
        assert_eq!(hashes, [(Some(old), Some(plan.plan_hash)), (None, None)]);
    }

    /// The head of group games, which a test extends on disk.
    const GAMES: &str = "id = \"games\"\ndisplay_name = \"Games\"\n";

    /// Device tablet on household with groups study and games, and a
    /// submitted plan that deletes the spare list and adds tablet to study.
    async fn submit_join(node: &Node, agent: &Agent) -> Pending {
        add_to_config(
            node,
            &format!(
                "\n[[devices]]\nid = \"tablet\"\ndisplay_name = \"Tablet\"\n\
                 ip = \"192.0.2.10\"\nprofile = \"household\"\n\n[[groups]]\n\
                 id = \"study\"\ndisplay_name = \"Study\"\nprofile = \"household\"\n\n\
                 [[groups]]\n{GAMES}profile = \"household\"\n"
            ),
        );
        let join = PolicyOp::Device(crate::policy_write::DeviceOp::Groups {
            name: "tablet".into(),
            join: vec!["study".into()],
            leave: Vec::new(),
            now: None,
        });
        submit_ops(node, agent, vec![delete_spare(false), join]).await
    }

    /// Whether a journal line in the audit log of `node` holds `text`.
    fn journaled(node: &Node, text: &str) -> bool {
        let log = std::fs::read_to_string(audit_log_path_of_master(&node.config)).unwrap();
        log.lines()
            .filter(|line| line.contains("\"policy_journal\""))
            .any(|line| line.contains(text))
    }

    /// The groups a device ends in come from the tree at the approval, not
    /// from the one the plan was submitted on.
    #[tokio::test]
    async fn a_stale_groups_now_list_refuses_the_first_yes_and_the_new_list_is_applied() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_join(&node, &mg).await;
        let shows = |lines: &[String], groups: &str| {
            let now = format!("(groups now: {groups})");
            lines.iter().any(|line| line.contains(&now))
        };
        let [plan]: [PendingPlan; 1] = listed(&node).await.try_into().unwrap();
        assert!(shows(&plan.lines, "study"), "{plan:#?}");
        let config = std::fs::read_to_string(&node.config).unwrap();
        let joined = format!("{GAMES}devices = [\"tablet\"]\n");
        std::fs::write(&node.config, config.replacen(GAMES, &joined, 1)).unwrap();

        let hash = pending.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(refused_with(&reply, REFRESHED), "{reply:?}");
        let [plan]: [PendingPlan; 1] = listed(&node).await.try_into().unwrap();
        assert!(shows(&plan.lines, "games, study"), "{plan:#?}");
        let reply = approve_as_operator(&node, &pending, &plan.plan_hash).await;
        assert!(approved(&reply), "{reply:?}");
        assert!(journaled(&node, "(groups now: games, study)"));
        assert!(!journaled(&node, "(groups now: study)"));
    }

    /// The restage fills in the groups a device ends in, which the plan
    /// held already from its staging: with no change, the first yes
    /// applies.
    #[tokio::test]
    async fn a_groups_plan_with_no_change_applies_at_the_first_yes() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_join(&node, &mg).await;
        let hash = pending.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(approved(&reply), "{reply:?}");
        assert!(journaled(&node, "(groups now: study)"));
    }

    /// A plan frozen with no verdict showed no coverage. A refresh gives it
    /// the fresh verdict, and a yes with no change after it applies.
    #[tokio::test]
    async fn a_refresh_gives_a_plan_frozen_with_no_verdict_its_fresh_one() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        use_kids(&node);
        let pending = submit_ops(&node, &mg, vec![unmount_spare()]).await;
        let approvals = &node.state.hub.approvals;
        approvals.edit(&pending.id, |plan| plan.verdict = None);
        let [plan]: [PendingPlan; 1] = listed(&node).await.try_into().unwrap();
        let unknown = "Coverage changes: not known; read every operation.";
        assert!(plan.lines.iter().any(|line| line == unknown), "{plan:#?}");
        add_to_config(&node, PHONE);
        let hash = pending.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(refused_with(&reply, REFRESHED), "{reply:?}");
        let id = &mg.caller.credential_id;
        let fresh = approvals.find(id, &pending.id, Instant::now()).unwrap();
        assert!(fresh.verdict.is_some());
        let [plan]: [PendingPlan; 1] = listed(&node).await.try_into().unwrap();
        let denies = "  profile kids no longer denies rule ||spare.invalid^, for 2 devices";
        assert!(plan.lines.iter().any(|line| line == denies), "{plan:#?}");
        let reply = approve_as_operator(&node, &pending, &plan.plan_hash).await;
        assert!(approved(&reply), "{reply:?}");
    }

    #[tokio::test]
    async fn a_write_to_another_object_keeps_the_first_yes() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        add_to_config(
            &node,
            "\n[profiles.guest]\ndisplay_name = \"Guest\"\nlists = {}\n",
        );
        let hash = pending.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(approved(&reply), "{reply:?}");
        let config = std::fs::read_to_string(&node.config).unwrap();
        assert!(!config.contains("id = \"spare\""), "{config}");
    }

    /// A group added to the profile changes only the plan's recipients:
    /// that refreshes it too, twice in a row, and a yes with no change
    /// between applies.
    #[tokio::test]
    async fn a_recipient_change_refreshes_the_plan_each_time_and_a_quiet_yes_applies() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        use_kids(&node);
        let pending = submit_ops(&node, &mg, vec![unmount_spare()]).await;
        assert!(pending.verdict.is_some());
        let (approvals, id) = (&node.state.hub.approvals, &mg.caller.credential_id);
        let mut hash = pending.plan.rules().plan_hash.clone();
        for group in ["study", "games"] {
            add_to_config(
                &node,
                &format!(
                    "\n[[groups]]\nid = \"{group}\"\ndisplay_name = \"{group}\"\n\
                     profile = \"kids\"\n"
                ),
            );
            let reply = approve_as_operator(&node, &pending, &hash).await;
            assert!(refused_with(&reply, REFRESHED), "{reply:?}");
            let fresh = approvals.find(id, &pending.id, Instant::now()).unwrap();
            let recipients = &fresh.plan.rules().impacted_recipients;
            assert!(
                recipients.contains(&format!("group:{group}")),
                "{recipients:?}"
            );
            assert_eq!(fresh.plan.operations(), pending.plan.operations());
            assert_eq!(fresh.verdict, pending.verdict);
            assert_ne!(fresh.plan.rules().plan_hash, hash);
            hash = fresh.plan.rules().plan_hash.clone();
        }
        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(approved(&reply), "{reply:?}");
        let log = audit_log_path_of_master(&node.config);
        let refused = (
            "agent.approve".to_owned(),
            AuditResult::Rejected,
            vec!["tree_changed".to_owned()],
        );
        let ok = ("agent.approve".to_owned(), AuditResult::Ok, Vec::new());
        assert_eq!(events(&log), [refused.clone(), refused, ok]);
    }

    /// A projection that moves with no change to the config, so with the
    /// same plan hash, cannot be shown again: the plan ends stale.
    #[tokio::test]
    async fn another_effect_under_the_same_plan_hash_ends_the_plan_stale() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let approvals = &node.state.hub.approvals;
        approvals.edit(&pending.id, |plan| {
            let verdict = plan.verdict.as_mut().unwrap();
            assert!(!verdict.reasons.is_empty());
            verdict.reasons.clear();
        });
        let hash = pending.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(
            refused_with(&reply, "with no change to the config"),
            "{reply:?}"
        );
        let id = &mg.caller.credential_id;
        assert_eq!(approvals.decided(id, &pending.id), Some(Decision::Stale));
        let config = std::fs::read_to_string(&node.config).unwrap();
        assert!(config.contains("id = \"spare\""), "{config}");
        assert_eq!(
            notice_kinds(&node),
            [NoticeKind::PendingRejected, NoticeKind::PendingSubmitted]
        );
        let log = audit_log_path_of_master(&node.config);
        let refused = (
            "agent.approve".to_owned(),
            AuditResult::Rejected,
            vec!["plan_conflict".to_owned()],
        );
        assert_eq!(events(&log), [refused]);
    }

    /// The credential on disk is read before the effect: a revoked one
    /// refuses the plan, and an effect change at once does not refresh it.
    #[tokio::test]
    async fn a_revoke_with_an_effect_change_refuses_and_does_not_refresh() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        use_kids(&node);
        let pending = submit_ops(&node, &mg, vec![unmount_spare()]).await;
        let config = std::fs::read_to_string(&node.config).unwrap();
        let revoked = config.replace(&credential_entry(&mg.entry), "");
        assert_ne!(revoked, config);
        std::fs::write(&node.config, format!("{revoked}{PHONE}")).unwrap();
        let hash = pending.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(refused_with(&reply, "revoked"), "{reply:?}");
        let (approvals, id) = (&node.state.hub.approvals, &mg.caller.credential_id);
        assert!(approvals.find(id, &pending.id, Instant::now()).is_none());
        assert_eq!(approvals.decided(id, &pending.id), Some(Decision::Rejected));
        let log = audit_log_path_of_master(&node.config);
        assert_eq!(events(&log), refused_and_rejected("credential_revoked"));
        let config = std::fs::read_to_string(&node.config).unwrap();
        assert!(config.contains("custom_lists = [\"spare\"]"), "{config}");
    }

    /// A plan that no longer builds never reaches the guard, so the
    /// credentials on disk decide after the engine's refusal: a revoke ends
    /// the plan with its reason, not as stale.
    #[tokio::test]
    async fn a_revoke_ends_a_plan_that_no_longer_builds_with_its_reason() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let spare =
            "[[custom_lists]]\nid = \"spare\"\ndisplay_name = \"Spare\"\ndescription = \"\"\n";
        let config = std::fs::read_to_string(&node.config).unwrap();
        let edited = config
            .replace(spare, "")
            .replace(&credential_entry(&mg.entry), "");
        assert!(!edited.contains("spare") && !edited.contains("api.credentials"));
        std::fs::write(&node.config, &edited).unwrap();
        std::fs::remove_file(node.config.with_file_name("packs").join("spare.txt")).unwrap();
        let hash = pending.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(refused_with(&reply, "revoked"), "{reply:?}");
        let (approvals, id) = (&node.state.hub.approvals, &mg.caller.credential_id);
        assert_eq!(approvals.decided(id, &pending.id), Some(Decision::Rejected));
        let log = audit_log_path_of_master(&node.config);
        assert_eq!(events(&log), refused_and_rejected("credential_revoked"));
        assert_eq!(std::fs::read_to_string(&node.config).unwrap(), edited);
    }

    /// A reload while an approval runs leaves the plan to the approval. The
    /// plan's effect changed too, which alone keeps it waiting with the
    /// keep code; with the level changed, the approval rejects it instead.
    #[tokio::test]
    async fn a_level_change_during_a_kept_approval_rejects_the_plan() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        use_kids(&node);
        let pending = submit_ops(&node, &mg, vec![unmount_spare()]).await;
        add_to_config(&node, PHONE);
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        // With every slot held, the approval waits after its claim.
        let (releases, holders) = hold_every_slot(&jobs).await;
        let approval = {
            let (daemon, peer) = (Arc::clone(&node.state.daemon), operator(&node));
            let (id, hash) = (pending.id.clone(), pending.plan.rules().plan_hash.clone());
            tokio::spawn(async move { ipc_verbs::approve(&daemon, peer, id, hash, Via::Cli).await })
        };
        let (approvals, id) = (&node.state.hub.approvals, &mg.caller.credential_id);
        let claimed = || {
            let found = approvals.find(id, &pending.id, Instant::now());
            found.is_some_and(|plan| plan.approving())
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            while !claimed() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();

        let mut automatic = mg.entry.clone();
        automatic.insert("level".into(), "automatic".into());
        let config = std::fs::read_to_string(&node.config).unwrap();
        let entry = credential_entry(&mg.entry);
        std::fs::write(
            &node.config,
            config.replace(&entry, &credential_entry(&automatic)),
        )
        .unwrap();
        node.state.hub.reload(&ApiConfig {
            credentials: vec![automatic],
            ..Default::default()
        });
        assert!(claimed(), "the reload leaves the plan to its approval");
        drop(releases);
        for holder in holders {
            holder.await.unwrap().unwrap();
        }

        let reply = approval.await.unwrap();
        assert!(
            refused_with(&reply, "revoked, expired, replaced or changed"),
            "{reply:?}"
        );
        assert!(!refused_with(&reply, REFRESHED), "{reply:?}");
        assert_eq!(approvals.decided(id, &pending.id), Some(Decision::Rejected));
        assert!(listed(&node).await.is_empty());
        let rejected = [NoticeKind::PendingRejected, NoticeKind::PendingSubmitted];
        assert_eq!(notice_kinds(&node), rejected);
        let log = audit_log_path_of_master(&node.config);
        assert_eq!(events(&log), refused_and_rejected("level_changed"));
        let config = std::fs::read_to_string(&node.config).unwrap();
        assert!(config.contains("custom_lists = [\"spare\"]"), "{config}");
    }

    /// A credential that expires by date with no reload: on the day it no
    /// longer works, its plan is rejected with the reason and leaves the
    /// list.
    #[tokio::test]
    async fn a_credential_that_expires_by_date_drops_its_plan() {
        let now = time::macros::datetime!(2030-01-01 12:00 UTC);
        let mut mg = agent("mg", Level::AskForApproval, 30);
        mg.entry.insert("expires".into(), "2030-01-02".into());
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let (hub, audit) = (&node.state.hub, node.state.daemon.audit.clone());
        reject_changed(hub, &node.config, audit.clone(), now).await;
        assert_eq!(listed(&node).await.len(), 1);

        let next_day = time::macros::datetime!(2030-01-02 00:00 UTC);
        reject_changed(hub, &node.config, audit, next_day).await;
        assert!(listed(&node).await.is_empty());
        let id = &mg.caller.credential_id;
        let decided = hub.approvals.decided(id, &pending.id);
        assert_eq!(decided, Some(Decision::Rejected));
        let rejected = [NoticeKind::PendingRejected, NoticeKind::PendingSubmitted];
        assert_eq!(notice_kinds(&node), rejected);
        let log = audit_log_path_of_master(&node.config);
        let why = vec!["credential_expired".to_owned()];
        assert_eq!(
            events(&log),
            [("agent.reject".to_owned(), AuditResult::Rejected, why)]
        );
    }

    /// A new secret written under the same id, with no reload: the approval
    /// rejects the plan the old secret sent, with its reason and one reject
    /// record, and writes nothing.
    #[tokio::test]
    async fn a_secret_replaced_on_disk_rejects_the_old_secrets_plan_at_approval() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let mut rehashed = mg.entry.clone();
        rehashed.insert("hash".into(), credential::generate().hash.into());
        let config = std::fs::read_to_string(&node.config).unwrap();
        let edited = config.replace(&credential_entry(&mg.entry), &credential_entry(&rehashed));
        assert_ne!(edited, config);
        std::fs::write(&node.config, &edited).unwrap();
        let hash = pending.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(
            refused_with(&reply, "revoked, expired, replaced or changed"),
            "{reply:?}"
        );
        let (approvals, id) = (&node.state.hub.approvals, &mg.caller.credential_id);
        assert_eq!(approvals.decided(id, &pending.id), Some(Decision::Rejected));
        assert!(listed(&node).await.is_empty());
        let log = audit_log_path_of_master(&node.config);
        assert_eq!(events(&log), refused_and_rejected("credential_replaced"));
        assert_eq!(std::fs::read_to_string(&node.config).unwrap(), edited);
    }

    /// An engine that is not ready keeps a plan waiting, and refuses before
    /// any staging, so no guard runs. With the credential revoked on disk,
    /// the approval rejects the plan with the reason instead.
    #[tokio::test]
    async fn a_kept_approval_rejects_a_plan_whose_credential_was_revoked() {
        use crate::api::operator_rule_jobs::OperatorRuleJobSupervisor;
        use crate::operator_rules::OperatorRulesService;

        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let config = std::fs::read_to_string(&node.config).unwrap();
        std::fs::write(
            &node.config,
            config.replace(&credential_entry(&mg.entry), ""),
        )
        .unwrap();
        // The same daemon with an engine that never recovered.
        let service = Arc::new(OperatorRulesService::new(node.config.clone()));
        let config = OperatorRuleJobConfig::default();
        let (_supervisor, unready) =
            OperatorRuleJobSupervisor::new(service, config, None, Arc::new(|_| {}));
        let mut daemon = crate::mcp::tests::daemon_state();
        daemon.mcp = node.state.daemon.mcp.clone();
        daemon.audit = node.state.daemon.audit.clone();
        daemon.config_path = Some(node.config.clone());
        daemon.operator_rule_jobs = Some(unready);

        let (id, hash) = (pending.id.clone(), pending.plan.rules().plan_hash.clone());
        let reply = ipc_verbs::approve(&daemon, operator(&node), id, hash, Via::Cli).await;
        assert!(
            refused_with(&reply, "revoked, expired, replaced or changed"),
            "{reply:?}"
        );
        let (approvals, id) = (&node.state.hub.approvals, &mg.caller.credential_id);
        assert_eq!(approvals.decided(id, &pending.id), Some(Decision::Rejected));
        assert!(approvals.list(Instant::now()).is_empty());
        let rejected = [NoticeKind::PendingRejected, NoticeKind::PendingSubmitted];
        assert_eq!(notice_kinds(&node), rejected);
        let log = audit_log_path_of_master(&node.config);
        assert_eq!(events(&log), refused_and_rejected("credential_revoked"));
    }

    /// The `[cluster]` section a saved role adds to a node's config.
    #[cfg(feature = "cluster")]
    pub(in crate::mcp::tools) fn cluster_section(role: &str) -> String {
        let peer = "peer = \"https://primary.example:8053\"\n";
        let peer = if role == "secondary" { peer } else { "" };
        let hash = "a".repeat(64);
        format!("\n[cluster]\nenabled = true\nrole = \"{role}\"\n{peer}token_hash = \"{hash}\"\n")
    }

    /// Open (`Some`) or clear (`None`) a node transition preview, whose
    /// marker locks the policy of a node that stays primary.
    #[cfg(feature = "cluster")]
    pub(in crate::mcp::tools) fn set_preview(node: &Node, expires_at: Option<u64>) {
        let guard = crate::config::write_lock::acquire_for_migration(&node.config).unwrap();
        let store =
            crate::private_store::PrivateStore::open(&guard, ".warden-node-lifecycle").unwrap();
        match expires_at {
            Some(at) => {
                let id = "0b6f1c2e-3d4a-4b5c-8d6e-7f8091a2b3c4";
                let marker = format!("{{\"preview_id\":\"{id}\",\"expires_at\":{at}}}");
                store.write("pending.lockdata", marker.as_bytes()).unwrap();
            }
            None => store.remove("pending.lockdata").unwrap(),
        }
    }

    /// The saved role turns secondary and the daemon has not restarted: the
    /// plan stays listed until an approval, which rejects it and names the
    /// primary, with the approver in the reject record.
    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn an_approval_after_the_node_became_a_secondary_rejects_the_plan_and_names_the_primary()
    {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let config = std::fs::read_to_string(&node.config).unwrap();
        let secondary = format!("{config}{}", cluster_section("secondary"));
        std::fs::write(&node.config, &secondary).unwrap();
        assert_eq!(listed(&node).await.len(), 1);

        let peer = PeerCred {
            login_uid: Some(4242),
            ..operator(&node).unwrap()
        };
        let (id, hash) = (pending.id.clone(), pending.plan.rules().plan_hash.clone());
        let reply = ipc_verbs::approve(&node.state.daemon, Some(peer), id, hash, Via::Cli).await;
        let text = "this node is becoming a cluster secondary, so Warden rejected the plan; \
                    approve plans on the primary at https://primary.example:8053";
        assert_eq!(
            reply,
            IpcResponse::Error {
                message: text.into()
            }
        );
        assert!(listed(&node).await.is_empty());
        let (approvals, id) = (&node.state.hub.approvals, &mg.caller.credential_id);
        assert_eq!(approvals.decided(id, &pending.id), Some(Decision::Rejected));
        let rejected = [NoticeKind::PendingRejected, NoticeKind::PendingSubmitted];
        assert_eq!(notice_kinds(&node), rejected);
        let args = json!({"id": pending.id});
        let status = call(plan_status, &node, &mg.caller, &args).await.unwrap();
        assert_eq!(status["state"], "rejected", "{status}");

        let log = audit_log_path_of_master(&node.config);
        let refused = vec!["policy_owned_by_primary".to_owned()];
        let why = vec!["node_secondary".to_owned()];
        let expected = [
            ("agent.approve".to_owned(), AuditResult::Rejected, refused),
            ("agent.reject".to_owned(), AuditResult::Rejected, why),
        ];
        assert_eq!(events(&log), expected);
        let records = crate::config::audit::tail(&log, 10_000).unwrap();
        let [record] = records
            .into_iter()
            .map(|(_, record)| record.unwrap())
            .filter(|record| record.action.as_deref() == Some("agent.reject"))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let who = (record.uid, record.peer_pid, record.login_uid);
        let approver = (node.state.daemon.daemon_uid, std::process::id(), 4242);
        assert_eq!(who, (Some(approver.0), Some(approver.1), Some(approver.2)));
        assert_eq!(std::fs::read_to_string(&node.config).unwrap(), secondary);
    }

    /// The credential check comes first: a plan whose credential was revoked
    /// on disk ends with that reason, though the saved role is secondary too.
    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn a_revoked_credential_wins_over_a_saved_secondary_role() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let config = std::fs::read_to_string(&node.config).unwrap();
        let revoked = config.replace(&credential_entry(&mg.entry), "");
        assert_ne!(revoked, config);
        let secondary = format!("{revoked}{}", cluster_section("secondary"));
        std::fs::write(&node.config, secondary).unwrap();

        let hash = pending.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(
            refused_with(&reply, "revoked, expired, replaced or changed"),
            "{reply:?}"
        );
        assert!(!refused_with(&reply, "secondary"), "{reply:?}");
        let (approvals, id) = (&node.state.hub.approvals, &mg.caller.credential_id);
        assert_eq!(approvals.decided(id, &pending.id), Some(Decision::Rejected));
        assert!(approvals.list(Instant::now()).is_empty());
        let rejected = [NoticeKind::PendingRejected, NoticeKind::PendingSubmitted];
        assert_eq!(notice_kinds(&node), rejected);
        let log = audit_log_path_of_master(&node.config);
        assert_eq!(events(&log), refused_and_rejected("credential_revoked"));
    }

    /// A node transition lock on a node that stays primary is not a role
    /// change: the plan keeps waiting, the reply says how to go on, and an
    /// approval after the preview is gone applies it.
    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn a_transition_lock_on_a_primary_keeps_the_plan_and_says_how_to_go_on() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let config = std::fs::read_to_string(&node.config).unwrap();
        std::fs::write(
            &node.config,
            format!("{config}{}", cluster_section("primary")),
        )
        .unwrap();
        set_preview(&node, Some(4_102_444_800));

        let hash = pending.plan.rules().plan_hash.clone();
        let reply = approve_as_operator(&node, &pending, &hash).await;
        let cancel = "warden cluster cancel --preview-id";
        assert!(refused_with(&reply, cancel), "{reply:?}");
        assert!(refused_with(&reply, "restart Warden"), "{reply:?}");
        let (approvals, id) = (&node.state.hub.approvals, &mg.caller.credential_id);
        let waiting = approvals.find(id, &pending.id, Instant::now());
        assert!(waiting.is_some_and(|plan| !plan.approving()));
        assert_eq!(approvals.decided(id, &pending.id), None);
        assert_eq!(listed(&node).await.len(), 1);
        assert_eq!(notice_kinds(&node), [NoticeKind::PendingSubmitted]);
        let log = audit_log_path_of_master(&node.config);
        let refused = vec!["policy_owned_by_primary".to_owned()];
        let expected = [("agent.approve".to_owned(), AuditResult::Rejected, refused)];
        assert_eq!(events(&log), expected);

        set_preview(&node, None);
        let reply = approve_as_operator(&node, &pending, &hash).await;
        assert!(approved(&reply), "{reply:?}");
    }

    /// With no plan waiting, a listing does not read the config, so it does
    /// not wait behind a config writer; with a plan waiting it does.
    #[tokio::test]
    async fn an_empty_store_reads_no_config() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let (hub, audit) = (&node.state.hub, node.state.daemon.audit.clone());
        let list = || expire_pending(hub, Some(&node.config), audit.clone(), Instant::now());

        let writer = crate::config::write_lock::acquire_for_write(&node.config).unwrap();
        let read = tokio::time::timeout(Duration::from_secs(5), list()).await;
        assert!(read.is_ok(), "an empty store waited for the config");
        drop(writer);

        submit_spare(&node, &mg).await;
        let writer = crate::config::write_lock::acquire_for_write(&node.config).unwrap();
        let read = tokio::time::timeout(Duration::from_millis(300), list()).await;
        assert!(read.is_err(), "a waiting plan was not checked on disk");
        drop(writer);
        assert_eq!(listed(&node).await.len(), 1);
    }

    /// A revoke written with no reload rejects the plan at the next list,
    /// with its reason, and a second list finds nothing more to reject.
    #[tokio::test]
    async fn a_credential_revoked_on_disk_drops_its_plan_at_the_next_listing() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let pending = submit_spare(&node, &mg).await;
        let config = std::fs::read_to_string(&node.config).unwrap();
        std::fs::write(
            &node.config,
            config.replace(&credential_entry(&mg.entry), ""),
        )
        .unwrap();
        assert!(listed(&node).await.is_empty());
        assert!(listed(&node).await.is_empty());
        let (approvals, id) = (&node.state.hub.approvals, &mg.caller.credential_id);
        assert_eq!(approvals.decided(id, &pending.id), Some(Decision::Rejected));
        let rejected = [NoticeKind::PendingRejected, NoticeKind::PendingSubmitted];
        assert_eq!(notice_kinds(&node), rejected);
        let log = audit_log_path_of_master(&node.config);
        let why = vec!["credential_revoked".to_owned()];
        assert_eq!(
            events(&log),
            [("agent.reject".to_owned(), AuditResult::Rejected, why)]
        );
        // The hub still holds the credential: only the config on disk
        // changed.
        assert!(node.state.hub.access.snapshot().get(id).is_some());
    }

    /// A tier-2 plan that changes nothing would ask the operator to approve
    /// nothing, so it is refused and the engine keeps no plan.
    #[tokio::test]
    async fn a_tier_two_plan_that_changes_nothing_is_refused() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let body = node.config.with_file_name("packs").join("spare.txt");
        std::fs::write(&body, "/.*/\n").unwrap();
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let page = jobs.rules("spare".into(), PageRequest::default(), MCP_LIMITS);
        let page = page.await.unwrap();
        let [row] = page.rows.as_slice() else {
            panic!("{page:?}")
        };
        let same = PolicyOp::CustomList(Operation::ReplaceRule {
            id: "spare".into(),
            row_ref: row.row_ref.clone(),
            rule: "/.*/".into(),
        });
        let refused = stage(&ctx(&node, &mg), vec![same], Map::new(), &[])
            .await
            .unwrap_err();
        assert_eq!(refused, NO_CHANGE);
        assert!(text(&refused).starts_with("this plan changes nothing"));
        assert_eq!(jobs.agent_plan_count(&mg.caller.credential_id), 0);
        assert_eq!(std::fs::read_to_string(&body).unwrap(), "/.*/\n");
    }

    /// The submit refuses a plan that changes nothing at every level, so
    /// the operator is never asked to approve nothing: Automatic keeps such
    /// a plan at stage, and a level lowered after the stage sends it too.
    #[tokio::test]
    async fn a_plan_that_changes_nothing_is_refused_at_the_submit() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let body = node.config.with_file_name("packs").join("spare.txt");
        std::fs::write(&body, "/.*/\n").unwrap();
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let page = jobs.rules("spare".into(), PageRequest::default(), MCP_LIMITS);
        let page = page.await.unwrap();
        let [row] = page.rows.as_slice() else {
            panic!("{page:?}")
        };
        let same = || {
            PolicyOp::CustomList(Operation::ReplaceRule {
                id: "spare".into(),
                row_ref: row.row_ref.clone(),
                rule: "/.*/".into(),
            })
        };
        let id = &auto.caller.credential_id;
        let mut lowered = auto.entry.clone();
        lowered.insert("level".into(), Level::AskForApproval.as_str().into());
        for lower in [false, true] {
            let plan = stage(&ctx(&node, &auto), vec![same()], Map::new(), &[])
                .await
                .unwrap();
            if lower {
                node.state.hub.reload(&ApiConfig {
                    credentials: vec![lowered.clone()],
                    ..Default::default()
                });
            }
            let args = sent(&plan.answer().unwrap());
            let refused = call(submit, &node, &auto.caller, &args).await.unwrap_err();
            assert_eq!(code(&refused), "invalid_argument", "{lower}");
            assert!(
                text(&refused).starts_with("this plan changes nothing"),
                "{lower}: {}",
                text(&refused)
            );
            assert_eq!(jobs.agent_plan_count(id), 0, "{lower}");
            assert!(listed(&node).await.is_empty(), "{lower}");
        }
        assert_eq!(std::fs::read_to_string(&body).unwrap(), "/.*/\n");
    }

    /// The in-use check refuses this delete before the config it would
    /// leave is checked, and names the device and the way out.
    #[tokio::test]
    async fn a_delete_of_a_profile_a_device_uses_is_refused_with_the_device_named() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        use_kids(&node);
        let delete = PolicyOp::Profile(ProfileOp::Delete { id: "kids".into() });
        let refused = stage(&ctx(&node, &mg), vec![delete], Map::new(), &[])
            .await
            .unwrap_err();
        assert_eq!(code(&refused), "validation_failed", "{}", text(&refused));
        let named = r#"profile \"kids\" is in use: device(s) tablet. Move each of them to another profile in a separate plan first, then delete the profile."#;
        assert_eq!(text(&refused), named);
        // `stage` refuses before any write, so no file needs a check.
    }

    fn receipt_in(persistence: &str, activation: &str, reload: Value) -> Receipt {
        serde_json::from_value(json!({
            "contract_version": 1,
            "operation_id": "op",
            "request_id": "req",
            "changed": true,
            "persistence": persistence,
            "config_revision": "rev",
            "operator_policy_hash": null,
            "activation": {
                "state": activation,
                "correlation_id": null,
                "reload_outcome": reload,
                "active_config_revision": null,
                "active_policy_hash": null,
                "daemon_instance_id": null,
                "superseded_by": null,
            },
            "replication": "not_configured",
            "audit": "recorded",
            "diagnostics": [],
        }))
        .unwrap()
    }

    #[test]
    fn retry_after_follows_the_activation() {
        for persistence in ["prepared", "committed"] {
            for reload in [Value::Null, json!("queued")] {
                let receipt = receipt_in(persistence, "pending", reload);
                assert_eq!(retry_after(&receipt), Some(10), "{persistence}");
            }
        }
        for activation in ["applied", "superseded", "failed", "not_required", "unknown"] {
            let receipt = receipt_in("committed", activation, Value::Null);
            assert_eq!(retry_after(&receipt), None, "{activation}");
        }
        for persistence in ["aborted", "durability_uncertain"] {
            let receipt = receipt_in(persistence, "pending", Value::Null);
            assert_eq!(retry_after(&receipt), None, "{persistence}");
        }
    }

    #[tokio::test]
    async fn an_apply_answer_waits_and_a_final_status_does_not() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        let plan = stage(&ctx(&node, &mg), vec![create("local")], Map::new(), &[])
            .await
            .unwrap();
        let args = sent(&plan.answer().unwrap());
        let applied = call(apply_confirmed, &node, &mg.caller, &args)
            .await
            .unwrap();
        assert_eq!(applied["retry_after_seconds"], 10, "{applied}");
        let operation_id = applied["operation_id"].as_str().unwrap().to_owned();
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let actor = agent_actor(&mg.caller.credential_id);
        jobs.wait_terminal(&actor, &operation_id).await.unwrap();
        let args = json!({"id": operation_id});
        let status = call(plan_status, &node, &mg.caller, &args).await.unwrap();
        assert_ne!(status["receipt"]["activation"], "pending", "{status}");
        assert!(status.get("retry_after_seconds").is_none(), "{status}");
    }

    #[test]
    fn the_status_description_names_the_retry() {
        for spec in TOOLS.iter().filter(|spec| spec.name != "submit") {
            assert!(
                spec.description.contains("retry_after_seconds"),
                "{}",
                spec.name
            );
        }
    }
}

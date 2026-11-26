//! Plans and restores an agent submitted for the operator's approval.
//!
//! A submitted plan is frozen as the engine staged it: its operations, or
//! the point a restore puts back with its section diff, its hashes and the
//! digest of the objects it writes, the credential with its level, and the
//! verdict of the classifier. An approval that
//! finds a new effect refreshes the plan: its fresh staging and verdict
//! replace the frozen ones, under a new hash. A plan waits 24 hours, or
//! until the daemon restarts, since the store lives in memory. A
//! credential holds at most five: a sixth is refused, so a plan the
//! operator is reading never makes room for a newer one.
//!
//! What became of a plan that left the store is kept for its agent's
//! `plan_status`, the newest 64 only.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use time::{Date, OffsetDateTime};

use super::access::Caller;
use super::credential::{self, CredentialSet, Level, SecretHash};
use super::limits::MAX_PENDING_PER_CREDENTIAL;
use super::tiers::Verdict;
use crate::api::operator_rule_jobs::AgentPlan;
use crate::operator_rules::{OperatorRulesError, Plan};
use crate::policy_write::PolicyOp;

/// How long a submitted plan waits for the operator.
pub const PENDING_LIFE: Duration = Duration::from_secs(24 * 60 * 60);

/// Outcomes kept for `plan_status`; a newer one drops the oldest.
const DECIDED_KEPT: usize = 64;

/// A submitted plan, as frozen at submission or at its last refresh.
#[derive(Debug, Clone, PartialEq)]
pub struct Pending {
    /// The plan's request id, which the operator's approval names.
    pub id: String,
    pub credential_id: String,
    pub credential_name: String,
    pub level: Level,
    /// The secret the plan was submitted with.
    pub hash: SecretHash,
    /// The plan, or the restore of a point.
    pub plan: AgentPlan,
    /// What the classifier found, when the stage that made it is known.
    pub verdict: Option<Verdict>,
    /// By operation, the text of the row a replace or a remove takes out,
    /// as the plan was staged on; empty when the stage is not known.
    pub was: Vec<Option<String>>,
    pub submitted: OffsetDateTime,
    at: Instant,
    /// An approval of this plan runs: no second approval, no reject and
    /// no expiry or credential cleanup takes it until it ends.
    approving: bool,
}

/// What the operator's approval view shows of a plan, so what an approval
/// agrees to. A fresh staging that shows anything else is not the plan the
/// operator approved.
#[derive(Debug, PartialEq)]
pub struct Shown<'a> {
    pub operations: &'a [PolicyOp],
    pub verdict: Option<&'a Verdict>,
    pub impacted_profiles: &'a [String],
    pub impacted_recipients: &'a [String],
    pub warnings: &'a [String],
}

/// The [`Shown`] of a staging: its `operations`, none for a restore, the
/// engine's `rules` and the `verdict` that made it tier 2.
pub fn shown<'a>(
    operations: &'a [PolicyOp],
    rules: &'a Plan,
    verdict: Option<&'a Verdict>,
) -> Shown<'a> {
    Shown {
        operations,
        verdict,
        impacted_profiles: &rules.impacted_profiles,
        impacted_recipients: &rules.impacted_recipients,
        warnings: &rules.warnings,
    }
}

impl Pending {
    /// What the approval view shows of this plan. `was` is left out: the
    /// touched digest holds the rows it quotes, so a staging that passes
    /// the touched check quotes the same rows.
    pub fn shown(&self) -> Shown<'_> {
        shown(
            self.plan.operations(),
            self.plan.rules(),
            self.verdict.as_ref(),
        )
    }

    /// Whether an approval of this plan runs.
    #[cfg(test)]
    pub(crate) fn approving(&self) -> bool {
        self.approving
    }

    pub fn expires(&self) -> OffsetDateTime {
        self.submitted.saturating_add(time::Duration::seconds(
            PENDING_LIFE.as_secs().try_into().unwrap_or(i64::MAX),
        ))
    }

    /// Either clock ends the plan's life: the monotonic one stops while
    /// the host sleeps, and the wall clock is the one [`Self::expires`]
    /// shows the operator.
    fn live(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.at) < PENDING_LIFE
            && OffsetDateTime::now_utc() < self.expires()
    }

    /// The credential that submitted the plan still holds in `set` on
    /// `today`, with the level and the secret it had then. A change of its
    /// hourly limit, its `logs` scope or its expiry date keeps the plan.
    pub fn submitted_by(&self, set: &CredentialSet, today: Date) -> bool {
        self.credential_change(set, today).is_none()
    }

    /// Why [`Self::submitted_by`] no longer holds, as the code an audit
    /// record carries.
    pub fn credential_change(&self, set: &CredentialSet, today: Date) -> Option<&'static str> {
        credential::change(set, &self.credential_id, &self.hash, self.level, today)
    }
}

/// Why a submission was not kept.
#[derive(Debug)]
pub enum Refused {
    /// The credential holds five pending plans already.
    Full,
    /// The engine did not hand the plan over.
    Engine(OperatorRulesError),
}

/// Why the operator's approval or rejection did not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotTaken {
    /// No live pending plan has the id.
    Unknown,
    /// The plan differs from the one the operator was shown.
    Changed,
    /// Another approval of the plan runs.
    Busy,
}

/// What became of a plan that left the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The operator approved it, and the engine took it in as this
    /// operation of the agent's actor.
    Approved { operation_id: String },
    /// The operator rejected it, or its credential was revoked, expired,
    /// replaced or changed its level.
    Rejected,
    /// It waited 24 hours without an approval.
    Expired,
    /// The operator approved it, and the engine refused it as it stood.
    Stale,
}

#[derive(Debug)]
struct Decided {
    credential_id: String,
    id: String,
    decision: Decision,
}

#[derive(Debug, Default)]
struct Store {
    /// Oldest first.
    plans: Vec<Pending>,
    /// Oldest first.
    decided: VecDeque<Decided>,
}

impl Store {
    fn decide(&mut self, credential_id: &str, id: &str, decision: Decision) {
        if self.decided.len() >= DECIDED_KEPT {
            self.decided.pop_front();
        }
        self.decided.push_back(Decided {
            credential_id: credential_id.to_owned(),
            id: id.to_owned(),
            decision,
        });
    }

    /// Remove the plans `drop` names and record `decision` for each.
    fn drain(&mut self, drop: impl Fn(&Pending) -> bool, decision: &Decision) -> Vec<Pending> {
        let (dropped, kept): (Vec<_>, Vec<_>) = self.plans.drain(..).partition(drop);
        self.plans = kept;
        for pending in &dropped {
            self.decide(&pending.credential_id, &pending.id, decision.clone());
        }
        dropped
    }
}

/// The pending plans of every credential, and the outcomes of the plans
/// that left.
#[derive(Debug, Default)]
pub struct Approvals {
    store: Mutex<Store>,
}

impl Approvals {
    fn lock(&self) -> std::sync::MutexGuard<'_, Store> {
        // Every change leaves the store whole, so a lock poisoned by a
        // panic elsewhere still holds true plans.
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Freeze the plan `take` hands over for `caller`, or hand back with
    /// `true` the live plan `caller` submitted already under `sent`, its
    /// request id and plan hash: a reply that was lost and sent again. The
    /// lookup, the count and the insert hold one lock, so submissions that
    /// run at once cannot pass the cap together, a second submission of
    /// one plan finds the first, and the plan is taken from the engine only
    /// when it has room here.
    pub fn submit(
        &self,
        caller: &Caller,
        sent: (&str, &str),
        now: Instant,
        take: impl FnOnce() -> Result<
            (AgentPlan, Option<Verdict>, Vec<Option<String>>),
            OperatorRulesError,
        >,
    ) -> Result<(Pending, bool), Refused> {
        let mut store = self.lock();
        let held = |plan: &&Pending| plan.credential_id == caller.credential_id && plan.live(now);
        let (request_id, plan_hash) = sent;
        let kept = store
            .plans
            .iter()
            .filter(held)
            .find(|plan| plan.id == request_id && plan.plan.rules().plan_hash == plan_hash);
        if let Some(kept) = kept {
            return Ok((kept.clone(), true));
        }
        if store.plans.iter().filter(held).count() >= MAX_PENDING_PER_CREDENTIAL {
            return Err(Refused::Full);
        }
        let (plan, verdict, was) = take().map_err(Refused::Engine)?;
        let pending = Pending {
            id: plan.rules().request.request_id.clone(),
            credential_id: caller.credential_id.clone(),
            credential_name: caller.name.clone(),
            level: caller.level,
            hash: caller.hash.clone(),
            plan,
            verdict,
            was,
            submitted: OffsetDateTime::now_utc(),
            at: now,
            approving: false,
        };
        store.plans.push(pending.clone());
        Ok((pending, false))
    }

    /// The pending plan `id` of `credential_id`, if it is still live.
    pub fn find(&self, credential_id: &str, id: &str, now: Instant) -> Option<Pending> {
        self.lock()
            .plans
            .iter()
            .find(|plan| plan.credential_id == credential_id && plan.id == id && plan.live(now))
            .cloned()
    }

    /// What became of the plan `id` of `credential_id` once it left.
    pub fn decided(&self, credential_id: &str, id: &str) -> Option<Decision> {
        self.lock()
            .decided
            .iter()
            .rev()
            .find(|done| done.credential_id == credential_id && done.id == id)
            .map(|done| done.decision.clone())
    }

    /// Every live pending plan, oldest first.
    pub fn list(&self, now: Instant) -> Vec<Pending> {
        let store = self.lock();
        store
            .plans
            .iter()
            .filter(|plan| plan.live(now))
            .cloned()
            .collect()
    }

    /// Start the operator's approval of the live plan `id` whose hash is
    /// `plan_hash`, the plan the operator was shown. Until [`Self::finish`]
    /// or [`Self::refresh`] ends it, the plan stays listed and nothing else
    /// takes it.
    pub fn claim(&self, id: &str, plan_hash: &str, now: Instant) -> Result<Pending, NotTaken> {
        let mut store = self.lock();
        let pending = store
            .plans
            .iter_mut()
            .find(|plan| plan.id == id && plan.live(now))
            .ok_or(NotTaken::Unknown)?;
        if pending.plan.rules().plan_hash != plan_hash {
            return Err(NotTaken::Changed);
        }
        if pending.approving {
            return Err(NotTaken::Busy);
        }
        pending.approving = true;
        Ok(pending.clone())
    }

    /// End the approval [`Self::claim`] started: `None` puts the plan back
    /// to wait, a decision removes it.
    pub fn finish(&self, pending: &Pending, decision: Option<Decision>) {
        let mut store = self.lock();
        let same = |plan: &Pending| plan.id == pending.id && plan.approving;
        match decision {
            None => {
                if let Some(plan) = store.plans.iter_mut().find(|plan| same(plan)) {
                    plan.approving = false;
                }
            }
            Some(decision) => {
                store.drain(same, &decision);
            }
        }
    }

    /// End the approval [`Self::claim`] started when the plan's effect
    /// changed: it waits again as the fresh `plan` with its `verdict`, so
    /// only an approval of the new hash takes it. Its id, credential,
    /// submission time and life stay.
    pub fn refresh(&self, pending: &Pending, plan: AgentPlan, verdict: Option<Verdict>) {
        let mut store = self.lock();
        let same = |kept: &&mut Pending| kept.id == pending.id && kept.approving;
        if let Some(kept) = store.plans.iter_mut().find(same) {
            kept.plan = plan;
            kept.verdict = verdict;
            kept.approving = false;
        }
    }

    /// The operator rejects the live plan `id`.
    pub fn reject(&self, id: &str, now: Instant) -> Result<Pending, NotTaken> {
        let mut store = self.lock();
        let pending = store
            .plans
            .iter()
            .find(|plan| plan.id == id && plan.live(now))
            .ok_or(NotTaken::Unknown)?;
        if pending.approving {
            return Err(NotTaken::Busy);
        }
        let mut rejected = store.drain(|plan| plan.id == id, &Decision::Rejected);
        rejected.pop().ok_or(NotTaken::Unknown)
    }

    /// Reject the plans whose credential `set` no longer holds as it was
    /// on `today` (see [`Pending::submitted_by`]) and hand them back with
    /// the reason, for their notice and audit record. A plan being
    /// approved is left to the approval, whose guard reads the credentials
    /// on disk.
    pub fn on_credentials(&self, set: &CredentialSet, today: Date) -> Vec<(Pending, &'static str)> {
        let rejected = self.lock().drain(
            |plan| !plan.approving && !plan.submitted_by(set, today),
            &Decision::Rejected,
        );
        let with_reason = |plan: Pending| {
            let why = plan.credential_change(set, today)?;
            Some((plan, why))
        };
        rejected.into_iter().filter_map(with_reason).collect()
    }

    /// Remove the plans past their life and hand them back, oldest first,
    /// for their audit record and notice.
    // shortcut: a plan is found expired at the next store access, not at
    // its 24th hour; a timer task would record it on time.
    pub fn expire(&self, now: Instant) -> Vec<Pending> {
        self.lock().drain(
            |plan| !plan.approving && !plan.live(now),
            &Decision::Expired,
        )
    }

    /// Record as many rejected plans of `credential_id` as the store
    /// keeps outcomes, so every older outcome leaves.
    #[cfg(test)]
    pub(crate) fn crowd_out(&self, credential_id: &str) {
        let mut store = self.lock();
        for n in 0..DECIDED_KEPT {
            store.decide(credential_id, &format!("crowd{n}"), Decision::Rejected);
        }
    }

    /// Change the stored plan `id` in place.
    #[cfg(test)]
    pub(crate) fn edit(&self, id: &str, change: impl FnOnce(&mut Pending)) {
        if let Some(plan) = self.lock().plans.iter_mut().find(|plan| plan.id == id) {
            change(plan);
        }
    }

    /// Move the plan `id` back by `by` on the monotonic clock, as if it
    /// had waited that long.
    #[cfg(test)]
    pub(crate) fn age(&self, id: &str, by: Duration) {
        for plan in self.lock().plans.iter_mut().filter(|plan| plan.id == id) {
            plan.at = plan.at.checked_sub(by).unwrap_or(plan.at);
        }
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
    use crate::mcp::credential::Credential;
    use crate::mcp::limits::MCP_LIMITS;
    use crate::operator_rules::Operation;
    use crate::policy_write::{PolicyOp, PolicyPlan, PolicyRequest, Tier};

    fn credential(level: Level, expires: Option<Date>) -> Credential {
        Credential {
            id: "agentagent01".into(),
            name: "helper".into(),
            hash: String::new(),
            level,
            logs: false,
            expires,
            applies_per_hour: None,
        }
    }

    /// A tier-2 plan as the engine stages it.
    async fn plan() -> PolicyPlan {
        plan_creating("kids").await
    }

    /// A tier-2 plan that creates the list `id`.
    async fn plan_creating(id: &str) -> PolicyPlan {
        let dir = tempfile::tempdir().unwrap();
        let (daemon, _shutdown) = crate::mcp::tests::job_daemon(dir.path()).await;
        let jobs = daemon.operator_rule_jobs.unwrap();
        let request = PolicyRequest {
            request_id: "r1".into(),
            expected_config_revision: jobs.metadata().await.unwrap().config_revision,
            operations: vec![PolicyOp::CustomList(Operation::CreateList {
                id: id.into(),
                display_name: "Kids".into(),
                description: String::new(),
                into: None,
            })],
        };
        let prepared = jobs.agent_plan("agentagent01", request, MCP_LIMITS, |_| Tier::Two);
        prepared.await.unwrap().plan
    }

    /// An Ask for approval credential's pending plan `id`.
    fn pending(plan: &PolicyPlan, id: &str) -> Pending {
        Pending {
            id: id.into(),
            credential_id: "agentagent01".into(),
            credential_name: "helper".into(),
            level: Level::AskForApproval,
            hash: SecretHash::default(),
            plan: AgentPlan::Policy(plan.clone()),
            verdict: None,
            was: Vec::new(),
            submitted: OffsetDateTime::now_utc(),
            at: Instant::now(),
            approving: false,
        }
    }

    fn today() -> Date {
        credential::utc_date(OffsetDateTime::now_utc())
    }

    #[tokio::test]
    async fn a_revoke_an_expiry_a_level_change_or_a_new_secret_rejects_and_the_rest_keep() {
        let pending = pending(&plan().await, "r1");
        let change = |live: Option<Credential>| {
            let set = CredentialSet::new(live.into_iter().collect());
            let change = pending.credential_change(&set, today());
            assert_eq!(pending.submitted_by(&set, today()), change.is_none());
            change
        };
        let ask = |expires| credential(Level::AskForApproval, expires);
        assert_eq!(change(Some(ask(None))), None);
        // A later expiry date, a limit or a `logs` change keeps the plan.
        assert_eq!(change(Some(ask(today().next_day()))), None);
        let mut changed = ask(None);
        changed.applies_per_hour = Some(1);
        changed.logs = true;
        assert_eq!(change(Some(changed)), None);

        assert_eq!(change(None), Some("credential_revoked"));
        let expired = ask(Some(today()));
        assert_eq!(change(Some(expired)), Some("credential_expired"));
        for other in [Level::Automatic, Level::ReadOnly] {
            assert_eq!(change(Some(credential(other, None))), Some("level_changed"));
        }
        let mut replaced = ask(None);
        replaced.hash = "d".repeat(64);
        assert_eq!(change(Some(replaced)), Some("credential_replaced"));
    }

    #[tokio::test]
    async fn a_credential_change_rejects_its_plans_but_not_one_being_approved() {
        let plan = plan().await;
        let approvals = Approvals::default();
        let hash = plan.rules().plan_hash.clone();
        let plans = [pending(&plan, "r1"), pending(&plan, "r2")];
        approvals.lock().plans.extend(plans);
        let claimed = approvals.claim("r1", &hash, Instant::now()).unwrap();
        let rejected = approvals.on_credentials(&CredentialSet::new(Vec::new()), today());
        let ids: Vec<_> = rejected
            .iter()
            .map(|(plan, why)| (plan.id.as_str(), *why))
            .collect();
        assert_eq!(ids, [("r2", "credential_revoked")]);
        let decided = |id| approvals.decided("agentagent01", id);
        assert_eq!(decided("r2"), Some(Decision::Rejected));
        assert_eq!(approvals.list(Instant::now()).len(), 1);
        approvals.finish(&claimed, Some(Decision::Stale));
        assert!(approvals.list(Instant::now()).is_empty());
        assert_eq!(decided("r1"), Some(Decision::Stale));
    }

    #[tokio::test]
    async fn a_claimed_plan_takes_no_second_approval_and_no_reject() {
        let plan = plan().await;
        let approvals = Approvals::default();
        let hash = plan.rules().plan_hash.clone();
        approvals.lock().plans.push(pending(&plan, "r1"));
        let now = Instant::now();
        assert_eq!(approvals.claim("r1", "other", now), Err(NotTaken::Changed));
        assert_eq!(approvals.claim("r9", &hash, now), Err(NotTaken::Unknown));
        let claimed = approvals.claim("r1", &hash, now).unwrap();
        assert_eq!(approvals.claim("r1", &hash, now), Err(NotTaken::Busy));
        assert_eq!(approvals.reject("r1", now), Err(NotTaken::Busy));
        // An approval that runs past the plan's life still ends it itself.
        assert!(approvals.expire(now + PENDING_LIFE).is_empty());
        approvals.finish(&claimed, None);
        assert_eq!(approvals.reject("r1", now).unwrap().id, "r1");
        assert_eq!(approvals.reject("r1", now), Err(NotTaken::Unknown));
    }

    #[tokio::test]
    async fn a_refreshed_plan_waits_again_under_its_new_hash_only() {
        let (old, new) = (plan().await, plan_creating("games").await);
        let (old_hash, new_hash) = (&old.rules().plan_hash, &new.rules().plan_hash);
        assert_ne!(old_hash, new_hash);
        let approvals = Approvals::default();
        approvals.lock().plans.push(pending(&old, "r1"));
        let now = Instant::now();
        let claimed = approvals.claim("r1", old_hash, now).unwrap();
        let verdict = Verdict {
            tier: Tier::Two,
            reasons: Vec::new(),
            coverage: Vec::new(),
        };
        let new = AgentPlan::Policy(new.clone());
        approvals.refresh(&claimed, new.clone(), Some(verdict.clone()));
        let listed = approvals.list(now);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].plan, new);
        assert_eq!(listed[0].verdict, Some(verdict));
        assert_eq!(listed[0].submitted, claimed.submitted);
        assert_eq!(approvals.claim("r1", old_hash, now), Err(NotTaken::Changed));
        assert_eq!(approvals.claim("r1", new_hash, now).unwrap().plan, new);
        assert_eq!(approvals.decided("agentagent01", "r1"), None);
    }

    #[tokio::test]
    async fn a_warning_or_an_affected_profile_alone_changes_what_is_shown() {
        let plan = plan().await;
        let ops = plan.operations();
        let frozen = shown(ops, plan.rules(), None);
        assert_eq!(shown(ops, &plan.rules().clone(), None), frozen);
        let mut warned = plan.rules().clone();
        warned
            .warnings
            .push("kids: duplicate rule occurrences retained".into());
        assert_ne!(shown(ops, &warned, None), frozen);
        let mut wider = plan.rules().clone();
        wider.impacted_profiles.push("household".into());
        assert_ne!(shown(ops, &wider, None), frozen);
    }

    #[tokio::test]
    async fn a_plan_at_the_end_of_its_life_takes_no_approval_and_no_reject() {
        let plan = plan().await;
        let approvals = Approvals::default();
        let hash = plan.rules().plan_hash.clone();
        let pending = pending(&plan, "r1");
        let end = pending.at + PENDING_LIFE;
        approvals.lock().plans.push(pending);
        assert_eq!(approvals.claim("r1", &hash, end), Err(NotTaken::Unknown));
        assert_eq!(approvals.reject("r1", end), Err(NotTaken::Unknown));
        let just_before = end - Duration::from_millis(1);
        assert_eq!(approvals.reject("r1", just_before).unwrap().id, "r1");
    }

    #[tokio::test]
    async fn a_plan_past_its_expiry_on_the_wall_clock_is_gone() {
        let plan = plan().await;
        let approvals = Approvals::default();
        let hash = plan.rules().plan_hash.clone();
        let mut pending = pending(&plan, "r1");
        // The host slept: the monotonic clock saw no time pass.
        pending.submitted -= PENDING_LIFE;
        approvals.lock().plans.push(pending);
        let now = Instant::now();
        assert_eq!(approvals.claim("r1", &hash, now), Err(NotTaken::Unknown));
        assert_eq!(approvals.reject("r1", now), Err(NotTaken::Unknown));
        assert!(approvals.find("agentagent01", "r1", now).is_none());
        assert!(approvals.list(now).is_empty());
        assert_eq!(approvals.expire(now).len(), 1);
        let decided = approvals.decided("agentagent01", "r1");
        assert_eq!(decided, Some(Decision::Expired));
    }

    /// A second submission of a plan finds the first under the same lock,
    /// so it never asks the engine for a plan already taken.
    #[tokio::test]
    async fn a_plan_submitted_again_is_handed_back_without_a_second_take() {
        let plan = plan().await;
        let approvals = Approvals::default();
        let caller = Caller {
            credential_id: "agentagent01".into(),
            name: "helper".into(),
            level: Level::AskForApproval,
            logs: false,
            applies_per_hour: None,
            peer: std::net::Ipv4Addr::LOCALHOST.into(),
            hash: SecretHash::default(),
        };
        let hash = plan.rules().plan_hash.clone();
        let sent = ("r1", hash.as_str());
        let now = Instant::now();
        let first = approvals.submit(&caller, sent, now, || {
            Ok((AgentPlan::Policy(plan.clone()), None, Vec::new()))
        });
        assert!(!first.unwrap().1);
        let taken = || -> Result<_, OperatorRulesError> { panic!("taken twice") };
        let (again, replay) = approvals.submit(&caller, sent, now, taken).unwrap();
        assert!(replay);
        assert_eq!(again.id, "r1");
        assert_eq!(approvals.list(now).len(), 1);
    }

    #[tokio::test]
    async fn only_the_newest_outcomes_are_kept() {
        let plan = plan().await;
        let approvals = Approvals::default();
        for n in 0..=DECIDED_KEPT {
            let id = format!("r{n}");
            approvals.lock().plans.push(pending(&plan, &id));
            approvals.reject(&id, Instant::now()).unwrap();
        }
        assert_eq!(approvals.decided("agentagent01", "r0"), None);
        let newest = format!("r{DECIDED_KEPT}");
        let decided = approvals.decided("agentagent01", &newest);
        assert_eq!(decided, Some(Decision::Rejected));
    }
}

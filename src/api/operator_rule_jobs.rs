//! Bounded plan and mutation-job supervision shared by API adapters.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use crate::config::journal::{
    read_journal, JournalApproval, JournalCursor, JournalPage, JournalQuery,
};
use crate::config::loader::LoadedConfigV5;
use crate::config::policy_transaction::ReceiptCompletion;
use crate::config::{policy_transaction, state_dir, write_lock};
use crate::mcp::credential::Level;
#[cfg(test)]
use crate::operator_rules::activation::ActivePolicyIdentity;
use crate::operator_rules::activation::{new_correlation_id, ActivationRequest, ActivationResult};
use crate::operator_rules::{recover_before_service_access, ErrorCode};
use crate::operator_rules::{
    Actor, BatchRequest, Capabilities, ExportChunk, ExportRequest, ListDetail, ListPage, Metadata,
    OperatorRulesError, OperatorRulesService, OwnedExport, PageRequest, PersistenceState, Plan,
    PlanImpactPage, PlanSummary, PolicyObjects, Receipt, RulePage, TransportLimits,
};
use crate::policy_write::restore::{self, RestorePlan, RestorePoint, RestoreRequest};
use crate::policy_write::{self, PlanView, PolicyOp, PolicyPlan, PolicyRequest, Tier};
use crate::profiles::resolver::ProfileResolver;

/// Open agent plans, in a map and a budget apart from the operator's.
const MAX_AGENT_PLANS: usize = 32;
/// The identity prefix of an agent actor; no operator actor carries it.
const AGENT_IDENTITY_PREFIX: &str = "mcp:";
/// The refusal of an agent plan that changes nothing.
pub const NO_CHANGE: &str = "this plan changes nothing, so Warden did not keep it: the config \
                             already holds what it asks for";

pub type DurableIntentCallback = Arc<dyn Fn(&Receipt) + Send + Sync + 'static>;
type ResumptionWaiter = oneshot::Sender<Result<Receipt, OperatorRulesError>>;

#[derive(Debug, Clone)]
pub struct OperatorRuleJobConfig {
    pub max_plans: usize,
    pub max_jobs: usize,
    pub queue_capacity: usize,
    pub concurrency: usize,
    pub max_waiters_per_job: usize,
    pub blocking_concurrency: usize,
    pub plan_ttl: Duration,
    pub terminal_job_ttl: Duration,
    /// First delay before a failed recovery runs again; it doubles up to
    /// 60 s. `None` leaves recovery to a restart.
    pub recovery_retry: Option<Duration>,
}

impl Default for OperatorRuleJobConfig {
    fn default() -> Self {
        Self {
            max_plans: 128,
            max_jobs: 4096,
            queue_capacity: 32,
            concurrency: 2,
            max_waiters_per_job: 64,
            blocking_concurrency: 8,
            plan_ttl: Duration::from_secs(15 * 60),
            terminal_job_ttl: Duration::from_secs(24 * 60 * 60),
            recovery_retry: Some(Duration::from_secs(5)),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedPlan {
    pub plan_id: String,
    pub summary: PlanSummary,
    pub first_impacts: PlanImpactPage,
}

/// A staged agent plan and the id that applies it.
#[derive(Debug, Clone)]
pub struct PreparedAgentPlan {
    pub plan_id: String,
    pub plan: PolicyPlan,
}

/// A staged agent restore. A tier-3 restore is not kept, so it has no
/// plan id.
#[derive(Debug, Clone)]
pub struct PreparedAgentRestore {
    pub plan_id: Option<String>,
    pub plan: RestorePlan,
}

/// A plan the operator approved, as the pending store froze it.
#[derive(Debug, Clone)]
pub struct ApprovedPlan {
    /// The request id the plan was staged with, which is also its pending
    /// id. The commit takes it, so the agent reads the outcome by it.
    pub request_id: String,
    pub operations: Vec<PolicyOp>,
    /// [`PolicyPlan::touched`] when the plan was submitted.
    pub touched: String,
    pub limits: TransportLimits,
    pub approved_by: JournalApproval,
    /// The level the credential submitted the plan with, for the journal.
    pub level: &'static str,
}

/// A restore the operator approved: the point it restores, which builds
/// again at approval.
#[derive(Debug, Clone)]
pub struct ApprovedRestore {
    /// The request id the restore was staged with, which is also its
    /// pending id. The commit takes it, so the agent reads the outcome by it.
    pub request_id: String,
    pub point: RestorePoint,
    pub approved_by: JournalApproval,
    /// The level the credential submitted the restore with, for the
    /// journal.
    pub level: &'static str,
}

/// What an agent apply repeats of its plan, so the client's prompt shows
/// what is approved. An apply whose repetition differs is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepeatedPlan {
    /// The operations in short form, in plan order.
    pub operations: Vec<String>,
    /// The ids of the profiles the plan affects.
    pub affected_profiles: Vec<String>,
}

impl RepeatedPlan {
    pub fn of(plan: &PolicyPlan) -> Self {
        Self {
            operations: plan.operations().iter().map(PolicyOp::short_line).collect(),
            affected_profiles: plan.rules().impacted_profiles.clone(),
        }
    }

    /// A restore repeats the line that names its point.
    pub fn of_restore(plan: &RestorePlan) -> Self {
        Self {
            operations: vec![plan.point().line()],
            affected_profiles: plan.rules().impacted_profiles.clone(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SubmitOutcome {
    Accepted {
        operation_id: String,
        location: String,
        prepared: Receipt,
    },
    Replay {
        operation_id: String,
        location: String,
        receipt: Receipt,
    },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecoverySummary {
    pub state: String,
    pub operation_id: Option<String>,
    pub persistence: Option<PersistenceState>,
}

#[derive(Clone)]
pub struct OperatorRuleJobClient {
    inner: Arc<Inner>,
}

pub struct OperatorRuleJobSupervisor {
    inner: Arc<Inner>,
    receiver: mpsc::Receiver<JobRequest>,
}

struct Inner {
    service: Arc<OperatorRulesService>,
    config: OperatorRuleJobConfig,
    plans: Mutex<BTreeMap<String, StoredPlan>>,
    agent_plans: Mutex<BTreeMap<String, StoredPlan>>,
    jobs: Mutex<BTreeMap<JobKey, JobRecord>>,
    resumptions: Mutex<BTreeMap<JobKey, Vec<ResumptionWaiter>>>,
    recovery_backlog: Mutex<VecDeque<ResumeJobRequest>>,
    plan_slots: Arc<Semaphore>,
    agent_plan_slots: Arc<Semaphore>,
    blocking_slots: Arc<Semaphore>,
    sender: mpsc::Sender<JobRequest>,
    activation_tx: Option<mpsc::Sender<ActivationRequest>>,
    profile_resolver: Mutex<Option<Arc<ProfileResolver>>>,
    on_durable_intent: DurableIntentCallback,
    recovered: AtomicBool,
    /// The last recovery attempt failed. Not `!recovered`, which also holds
    /// during a normal boot, before the first attempt ends.
    recovery_failed: AtomicBool,
    last_recovery_error: Mutex<Option<String>>,
    recovery_in_flight: AtomicBool,
    accepting: AtomicBool,
}

/// A plan leaves the registry when its TTL ends or when its job reaches the
/// durable intent; a refusal before the intent keeps it for a retry. The jobs
/// lock is released before the plans lock is taken, never nested.
#[derive(Clone)]
struct StoredPlan {
    actor: String,
    plan: Plan,
    limits: TransportLimits,
    created: Instant,
    _reservation: Arc<OwnedSemaphorePermit>,
    /// An agent plan applies through the engine, bound to its plan hash and
    /// tier; `plan` is its operator-rules part.
    agent: Option<AgentPlan>,
    /// Why only the operator may approve this agent plan; no agent apply
    /// takes it then.
    held: Option<&'static str>,
}

/// What an agent plan applies: operations, or the restore of a point.
#[derive(Debug, Clone, PartialEq)]
pub enum AgentPlan {
    Policy(PolicyPlan),
    Restore(RestorePlan),
}

impl AgentPlan {
    pub fn tier(&self) -> Tier {
        match self {
            Self::Policy(plan) => plan.tier(),
            Self::Restore(plan) => plan.tier(),
        }
    }

    /// The operator-rules plan: hash, touched members and impact.
    pub fn rules(&self) -> &Plan {
        match self {
            Self::Policy(plan) => plan.rules(),
            Self::Restore(plan) => plan.rules(),
        }
    }

    /// The operations of a plan; a restore has none.
    pub fn operations(&self) -> &[PolicyOp] {
        match self {
            Self::Policy(plan) => plan.operations(),
            Self::Restore(_) => &[],
        }
    }

    /// What an apply repeats of the plan.
    pub fn repeated(&self) -> RepeatedPlan {
        match self {
            Self::Policy(plan) => RepeatedPlan::of(plan),
            Self::Restore(plan) => RepeatedPlan::of_restore(plan),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct JobKey {
    actor: String,
    request_id: String,
}

struct JobRecord {
    /// The stored plan this job applies, until the job passes its intent.
    plan_id: Option<String>,
    fingerprint: String,
    expected_config_revision: String,
    state: JobState,
    updated: Instant,
    prepared_waiters: Vec<oneshot::Sender<Result<SubmitOutcome, OperatorRulesError>>>,
    terminal_waiters: Vec<oneshot::Sender<Result<Receipt, OperatorRulesError>>>,
}

enum JobState {
    Queued,
    Prepared(Receipt),
    Finished(Receipt),
}

enum ExistingSubmission {
    Replay(Box<SubmitOutcome>),
    Wait(oneshot::Receiver<Result<SubmitOutcome, OperatorRulesError>>),
    ReconcileUncertain,
}

enum ResumptionAdmission {
    Start(oneshot::Receiver<Result<Receipt, OperatorRulesError>>),
    Wait(oneshot::Receiver<Result<Receipt, OperatorRulesError>>),
    Current(Box<Receipt>),
    Live,
}

enum ResumptionResult {
    Complete(Receipt),
    Live(Receipt),
}

impl ResumptionResult {
    fn into_receipt(self) -> Receipt {
        match self {
            Self::Complete(receipt) | Self::Live(receipt) => receipt,
        }
    }
}

struct ApplyJobRequest {
    key: JobKey,
    actor: Actor,
    request: BatchRequest,
    limits: TransportLimits,
    agent: Option<Box<AgentPlan>>,
    approval: Option<policy_write::Approval>,
}

struct ResumeJobRequest {
    key: JobKey,
    actor: Actor,
    receipt: Receipt,
}

struct JournalJobRequest {
    before: Option<JournalCursor>,
    reply: oneshot::Sender<Result<JournalPage, OperatorRulesError>>,
}

enum JobRequest {
    Apply(ApplyJobRequest),
    Resume(ResumeJobRequest),
    Journal(JournalJobRequest),
}

impl OperatorRuleJobSupervisor {
    pub(crate) fn new(
        service: Arc<OperatorRulesService>,
        mut config: OperatorRuleJobConfig,
        activation_tx: Option<mpsc::Sender<ActivationRequest>>,
        on_durable_intent: DurableIntentCallback,
    ) -> (Self, OperatorRuleJobClient) {
        config.queue_capacity = config.queue_capacity.max(1);
        config.concurrency = config.concurrency.max(1);
        config.max_waiters_per_job = config.max_waiters_per_job.max(1);
        config.max_plans = config.max_plans.max(1);
        config.blocking_concurrency = config.blocking_concurrency.max(1);
        let (sender, receiver) = mpsc::channel(config.queue_capacity);
        let plan_slots = Arc::new(Semaphore::new(config.max_plans));
        let blocking_slots = Arc::new(Semaphore::new(config.blocking_concurrency));
        let inner = Arc::new(Inner {
            service,
            config,
            plans: Mutex::new(BTreeMap::new()),
            agent_plans: Mutex::new(BTreeMap::new()),
            jobs: Mutex::new(BTreeMap::new()),
            resumptions: Mutex::new(BTreeMap::new()),
            recovery_backlog: Mutex::new(VecDeque::new()),
            plan_slots,
            agent_plan_slots: Arc::new(Semaphore::new(MAX_AGENT_PLANS)),
            blocking_slots,
            sender,
            activation_tx,
            profile_resolver: Mutex::new(None),
            on_durable_intent,
            recovered: AtomicBool::new(false),
            recovery_failed: AtomicBool::new(false),
            last_recovery_error: Mutex::new(None),
            recovery_in_flight: AtomicBool::new(false),
            accepting: AtomicBool::new(true),
        });
        (
            Self {
                inner: inner.clone(),
                receiver,
            },
            OperatorRuleJobClient { inner },
        )
    }

    pub async fn run(mut self, mut shutdown: oneshot::Receiver<()>) {
        let mut tasks = JoinSet::new();
        let concurrency = self.inner.config.concurrency;
        let mut stopping = false;
        let mut delay = self.inner.config.recovery_retry;
        let mut next_retry = tokio::time::Instant::now() + delay.unwrap_or_default();
        loop {
            if stopping {
                while let Ok(job) = self.receiver.try_recv() {
                    let error = unavailable("operator-rule supervisor is shutting down");
                    match job {
                        JobRequest::Apply(job) => self.inner.fail_before_intent(&job.key, error),
                        JobRequest::Resume(job) => self.inner.fail_resumption(&job.key, error),
                        JobRequest::Journal(job) => {
                            let _ = job.reply.send(Err(error));
                        }
                    }
                }
                let abandoned = {
                    let mut backlog = self
                        .inner
                        .recovery_backlog
                        .lock()
                        .expect("recovery backlog poisoned");
                    backlog.drain(..).collect::<Vec<_>>()
                };
                for job in abandoned {
                    self.inner.fail_resumption(
                        &job.key,
                        unavailable("operator-rule supervisor is shutting down"),
                    );
                }
                if tasks.is_empty() {
                    break;
                }
                let _ = tasks.join_next().await;
                continue;
            }

            if tasks.len() < concurrency {
                let recovery_job = self
                    .inner
                    .recovery_backlog
                    .lock()
                    .expect("recovery backlog poisoned")
                    .pop_front();
                if let Some(job) = recovery_job {
                    let inner = self.inner.clone();
                    tasks.spawn(async move { run_resumption(inner, job).await });
                    continue;
                }
            }

            tokio::select! {
                _ = &mut shutdown => {
                    stopping = true;
                    self.inner.accepting.store(false, Ordering::Release);
                    self.receiver.close();
                }
                Some(job) = self.receiver.recv(), if tasks.len() < concurrency => {
                    let inner = self.inner.clone();
                    tasks.spawn(async move {
                        match job {
                            JobRequest::Apply(job) => run_job(inner, job).await,
                            JobRequest::Resume(job) => run_resumption(inner, job).await,
                            JobRequest::Journal(job) => run_journal(inner, job).await,
                        }
                    });
                }
                result = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(error)) = result {
                        tracing::error!(error = %error, "operator-rule job task failed");
                    }
                }
                // The stop drain above waits for a retry in flight. It holds
                // at most the 30 s write-lock deadline, below the 90 s systemd
                // stop timeout. A success fills recovery_backlog, which the
                // loop top drains once join_next wakes it.
                _ = tokio::time::sleep_until(next_retry), if delay.is_some()
                    && !self.inner.recovered.load(Ordering::Acquire)
                    && !self.inner.recovery_in_flight.load(Ordering::Acquire) =>
                {
                    self.inner.recovery_in_flight.store(true, Ordering::Release);
                    let client = OperatorRuleJobClient { inner: self.inner.clone() };
                    let in_flight = RecoveryInFlight(self.inner.clone());
                    tasks.spawn(async move {
                        let _in_flight = in_flight;
                        let _ = client.recover().await;
                    });
                    delay = delay.map(|delay| (delay * 2).min(Duration::from_secs(60)));
                    next_retry = tokio::time::Instant::now() + delay.unwrap_or_default();
                }
                else => break,
            }
        }
        self.inner.accepting.store(false, Ordering::Release);
    }
}

/// Clears `recovery_in_flight` when the retry task ends, by a panic too, so
/// a later retry can start.
struct RecoveryInFlight(Arc<Inner>);

impl Drop for RecoveryInFlight {
    fn drop(&mut self) {
        self.0.recovery_in_flight.store(false, Ordering::Release);
    }
}

impl OperatorRuleJobClient {
    pub async fn recover(&self) -> Result<RecoverySummary, OperatorRulesError> {
        let result = self.recover_once().await;
        self.inner
            .recovery_failed
            .store(result.is_err(), Ordering::Release);
        let mut last = self
            .inner
            .last_recovery_error
            .lock()
            .expect("recovery error poisoned");
        // Boot and background retries log here; a repeated failure stays quiet.
        match &result {
            Ok(summary) => {
                tracing::info!(
                    state = %summary.state,
                    operation_id = ?summary.operation_id,
                    "operator-rule transaction recovery complete"
                );
                *last = None;
            }
            Err(error) if last.as_deref() != Some(error.message.as_str()) => {
                tracing::error!(
                    error = %error,
                    "operator-rule transaction recovery failed and mutations stay unavailable; {}",
                    self.recovery_next_step()
                );
                *last = Some(error.message.clone());
            }
            Err(_) => {}
        }
        result
    }

    pub fn recovery_failed(&self) -> bool {
        self.inner.recovery_failed.load(Ordering::Acquire)
    }

    fn recovery_next_step(&self) -> &'static str {
        if self.inner.config.recovery_retry.is_some() {
            "the daemon retries it in the background"
        } else {
            "restart the daemon once the cause is fixed"
        }
    }

    async fn recover_once(&self) -> Result<RecoverySummary, OperatorRulesError> {
        let service = self.inner.service.clone();
        let result = tokio::task::spawn_blocking(move || {
            let guard = write_lock::acquire_for_migration(&service.master)
                .map_err(OperatorRulesError::storage)?;
            let data =
                state_dir::open_for_migration(&guard).map_err(OperatorRulesError::storage)?;
            let receipts = policy_transaction::ReceiptStore::open(&data, &guard)
                .map_err(OperatorRulesError::storage)?;
            policy_transaction::recover_active(&guard, &receipts)
                .map_err(OperatorRulesError::storage)
        })
        .await
        .map_err(|error| unavailable(format!("recovery worker failed: {error}")))??;

        let summary = match result {
            policy_transaction::RecoveryOutcome::Absent => RecoverySummary {
                state: "clean".into(),
                operation_id: None,
                persistence: None,
            },
            policy_transaction::RecoveryOutcome::SetupRemoved => RecoverySummary {
                state: "incomplete_setup_removed".into(),
                operation_id: None,
                persistence: None,
            },
            policy_transaction::RecoveryOutcome::Recovered(receipt) => RecoverySummary {
                state: "recovered".into(),
                operation_id: Some(receipt.transaction_id.clone()),
                persistence: Some(map_persistence(receipt.persistence)),
            },
            policy_transaction::RecoveryOutcome::LegacyActive => {
                return Err(OperatorRulesError::new(
                    ErrorCode::RecoveryConflict,
                    "a legacy migration journal requires its own recovery path",
                ));
            }
        };
        let service = self.inner.service.clone();
        let pending = blocking_wait(self.inner.blocking_slots.clone(), move || {
            service.pending_completions()
        })
        .await?;
        if !pending.is_empty() {
            let mut resumptions = self
                .inner
                .resumptions
                .lock()
                .expect("resumption registry poisoned");
            let mut backlog = self
                .inner
                .recovery_backlog
                .lock()
                .expect("recovery backlog poisoned");
            for (actor, receipt) in pending {
                let key = JobKey {
                    actor: actor.identity.clone(),
                    request_id: receipt.request_id.clone(),
                };
                if !resumptions.contains_key(&key) {
                    // Keep the key live after the supervisor pops the backlog
                    // item, so a concurrent replay waits for this exact
                    // resumption instead of queueing a second activation.
                    resumptions.insert(key.clone(), Vec::new());
                    backlog.push_back(ResumeJobRequest {
                        key,
                        actor,
                        receipt,
                    });
                }
            }
        }
        self.inner.recovered.store(true, Ordering::Release);
        Ok(summary)
    }

    pub fn capabilities(&self, limits: TransportLimits) -> Capabilities {
        self.inner.service.capabilities(limits)
    }

    pub(crate) fn attach_profile_resolver(&self, profile_resolver: Option<Arc<ProfileResolver>>) {
        *self
            .inner
            .profile_resolver
            .lock()
            .expect("profile resolver attachment poisoned") = profile_resolver;
    }

    pub async fn metadata(&self) -> Result<Metadata, OperatorRulesError> {
        let service = self.inner.service.clone();
        let profile_resolver = self
            .inner
            .profile_resolver
            .lock()
            .expect("profile resolver attachment poisoned")
            .clone();
        blocking(self.inner.blocking_slots.clone(), move || {
            let mut metadata = service.metadata()?;
            let active_policy = profile_resolver
                .as_ref()
                .map(|resolver| resolver.active_policy_identity())
                .filter(|identity| identity.is_known());
            metadata.activation_in_sync = active_policy.as_ref().is_some_and(|identity| {
                identity.config_revision == metadata.config_revision
                    && identity.operator_policy_hash == metadata.desired_operator_policy_hash
            });
            metadata.active_policy = active_policy;
            Ok(metadata)
        })
        .await
    }

    pub async fn lists(
        &self,
        page: PageRequest,
        limits: TransportLimits,
    ) -> Result<ListPage, OperatorRulesError> {
        let service = self.inner.service.clone();
        blocking(self.inner.blocking_slots.clone(), move || {
            service.read(page, limits)
        })
        .await
    }

    pub async fn policy_objects(&self) -> Result<PolicyObjects, OperatorRulesError> {
        let service = self.inner.service.clone();
        blocking(self.inner.blocking_slots.clone(), move || {
            service.policy_objects()
        })
        .await
    }

    pub async fn list(&self, id: String) -> Result<ListDetail, OperatorRulesError> {
        let service = self.inner.service.clone();
        blocking(self.inner.blocking_slots.clone(), move || service.show(&id)).await
    }

    pub async fn rules(
        &self,
        id: String,
        page: PageRequest,
        limits: TransportLimits,
    ) -> Result<RulePage, OperatorRulesError> {
        let service = self.inner.service.clone();
        blocking(self.inner.blocking_slots.clone(), move || {
            service.rules(&id, page, limits)
        })
        .await
    }

    pub async fn export(
        &self,
        request: ExportRequest,
        limits: TransportLimits,
    ) -> Result<ExportChunk, OperatorRulesError> {
        let service = self.inner.service.clone();
        blocking(self.inner.blocking_slots.clone(), move || {
            service.export(&request, limits)
        })
        .await
    }

    pub async fn export_owned(&self, id: String) -> Result<OwnedExport, OperatorRulesError> {
        let service = self.inner.service.clone();
        // The loaded tree's `custom_list_limits.max_file_bytes` is the
        // authoritative local-pack bound. REST's 1 MiB transport ceiling is
        // for JSON, not this binary stream.
        blocking(self.inner.blocking_slots.clone(), move || {
            service.export_owned(&id, usize::MAX)
        })
        .await
    }

    /// One page of the policy journal, newest first, older than `before`.
    /// It runs in the job worker: a read that waits for the config write
    /// lock holds none of the blocking slots plans and reads take.
    pub async fn journal_page(
        &self,
        before: Option<JournalCursor>,
    ) -> Result<JournalPage, OperatorRulesError> {
        self.ensure_ready()?;
        let (reply, page) = oneshot::channel();
        let job = JobRequest::Journal(JournalJobRequest { before, reply });
        match self.inner.sender.try_send(job) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                return Err(OperatorRulesError::new(
                    ErrorCode::AdmissionRejected,
                    "job queue is full",
                ))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(unavailable("operator-rule supervisor is unavailable"))
            }
        }
        page.await
            .map_err(|_| unavailable("operator-rule journal channel closed"))?
    }

    pub async fn plan(
        &self,
        actor: Actor,
        request: BatchRequest,
        page: PageRequest,
        limits: TransportLimits,
    ) -> Result<PreparedPlan, OperatorRulesError> {
        self.ensure_ready()?;
        {
            let mut plans = self.inner.plans.lock().expect("plan registry poisoned");
            let now = Instant::now();
            plans.retain(|_, entry| {
                now.saturating_duration_since(entry.created) < self.inner.config.plan_ttl
            });
        }
        let reservation = self
            .inner
            .plan_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                OperatorRulesError::new(
                    ErrorCode::AdmissionRejected,
                    "plan registry capacity reached; retry after an existing plan expires",
                )
            })?;
        let service = self.inner.service.clone();
        let (plan, reservation) = blocking(self.inner.blocking_slots.clone(), move || {
            service
                .plan(&request, limits)
                .map(|plan| (plan, reservation))
        })
        .await?;
        let first_impacts = OperatorRulesService::plan_impact_page(&plan, page, limits)?;
        let summary = OperatorRulesService::plan_summary(&plan);
        let mut plans = self.inner.plans.lock().expect("plan registry poisoned");
        let now = Instant::now();
        plans.retain(|_, entry| {
            now.saturating_duration_since(entry.created) < self.inner.config.plan_ttl
        });
        let plan_id = unique_id(&plans)?;
        plans.insert(
            plan_id.clone(),
            StoredPlan {
                actor: actor.identity,
                plan,
                limits,
                created: now,
                _reservation: Arc::new(reservation),
                agent: None,
                held: None,
            },
        );
        Ok(PreparedPlan {
            plan_id,
            summary,
            first_impacts,
        })
    }

    pub async fn replay_request(
        &self,
        actor: Actor,
        request: BatchRequest,
        limits: TransportLimits,
    ) -> Result<Option<Receipt>, OperatorRulesError> {
        self.ensure_ready()?;
        let service = self.inner.service.clone();
        let key = JobKey {
            actor: actor.identity.clone(),
            request_id: request.request_id.clone(),
        };
        let lookup_actor = actor.clone();
        let receipt = blocking(self.inner.blocking_slots.clone(), move || {
            service.replay_request(&lookup_actor, &request, limits)
        })
        .await?;
        let Some(receipt) = receipt else {
            return Ok(None);
        };
        self.inner.reconcile_uncertain(&key, receipt.clone());
        self.resume_verified_replay(actor, key, receipt)
            .await
            .map(ResumptionResult::into_receipt)
            .map(Some)
    }

    async fn resume_verified_replay(
        &self,
        actor: Actor,
        key: JobKey,
        receipt: Receipt,
    ) -> Result<ResumptionResult, OperatorRulesError> {
        if !requires_post_commit_completion(&receipt) {
            return Ok(ResumptionResult::Complete(receipt));
        }
        if !self.inner.accepting.load(Ordering::Acquire) {
            return Err(unavailable("operator-rule supervisor is unavailable"));
        }
        match self.inner.admit_resumption(key.clone(), &receipt)? {
            ResumptionAdmission::Current(current) => Ok(ResumptionResult::Complete(*current)),
            ResumptionAdmission::Live => Ok(ResumptionResult::Live(receipt)),
            ResumptionAdmission::Wait(receiver) => receiver
                .await
                .map_err(|_| unavailable("operator-rule resumption channel closed"))?
                .map(ResumptionResult::Complete),
            ResumptionAdmission::Start(receiver) => {
                let job = ResumeJobRequest {
                    key: key.clone(),
                    actor,
                    receipt,
                };
                if let Err(error) = self.inner.sender.try_send(JobRequest::Resume(job)) {
                    let reason = match error {
                        mpsc::error::TrySendError::Full(_) => OperatorRulesError::new(
                            ErrorCode::AdmissionRejected,
                            "job queue is full",
                        ),
                        mpsc::error::TrySendError::Closed(_) => {
                            unavailable("operator-rule supervisor is unavailable")
                        }
                    };
                    self.inner.fail_resumption(&key, reason.clone());
                }
                receiver
                    .await
                    .map_err(|_| unavailable("operator-rule resumption channel closed"))?
                    .map(ResumptionResult::Complete)
            }
        }
    }

    pub fn plan_impacts(
        &self,
        actor: &Actor,
        plan_id: &str,
        page: PageRequest,
    ) -> Result<PlanImpactPage, OperatorRulesError> {
        self.ensure_ready()?;
        let stored = self.stored_plan(actor, plan_id)?;
        OperatorRulesService::plan_impact_page(&stored.plan, page, stored.limits)
    }

    pub fn stored_plan_summary(
        &self,
        actor: &Actor,
        plan_id: &str,
    ) -> Result<PlanSummary, OperatorRulesError> {
        self.ensure_ready()?;
        Ok(OperatorRulesService::plan_summary(
            &self.stored_plan(actor, plan_id)?.plan,
        ))
    }

    pub async fn submit(
        &self,
        actor: Actor,
        plan_id: String,
        plan_hash: String,
        request_id: String,
    ) -> Result<SubmitOutcome, OperatorRulesError> {
        self.submit_inner(actor, plan_id, plan_hash, request_id, None, None)
            .await
    }

    /// Submit with the transport's explicit configuration precondition.
    /// A missing or expired transient plan cannot reject the request until a
    /// durable replay lookup has been attempted.
    pub async fn submit_with_precondition(
        &self,
        actor: Actor,
        plan_id: String,
        plan_hash: String,
        request_id: String,
        expected_config_revision: String,
    ) -> Result<SubmitOutcome, OperatorRulesError> {
        self.submit_inner(
            actor,
            plan_id,
            plan_hash,
            request_id,
            Some(expected_config_revision),
            None,
        )
        .await
    }

    /// Stage an agent plan of `credential_id`. It applies once, through
    /// [`Self::agent_apply`] with the same credential, within the plan TTL;
    /// for another credential it is unknown.
    pub async fn agent_plan(
        &self,
        credential_id: &str,
        request: PolicyRequest,
        limits: TransportLimits,
        classify: impl Fn(&PlanView<'_>) -> Tier + Send + 'static,
    ) -> Result<PreparedAgentPlan, OperatorRulesError> {
        let reservation = self.agent_slot()?;
        let service = self.inner.service.clone();
        let (plan, reservation) = blocking(self.inner.blocking_slots.clone(), move || {
            PolicyPlan::build(&service, &request, limits, &classify).map(|plan| (plan, reservation))
        })
        .await?;
        // No path applies a tier-3 plan for an agent, so it is never stored
        // and its slot frees here.
        if plan.tier() == Tier::Three {
            return Err(OperatorRulesError::new(
                ErrorCode::InvalidRequest,
                "this plan holds an operation that is not available through MCP",
            ));
        }
        let agent = AgentPlan::Policy(plan.clone());
        let plan_id = self.keep_agent_plan(credential_id, agent, limits, reservation)?;
        Ok(PreparedAgentPlan { plan_id, plan })
    }

    /// Stage the restore of `request.point` for `credential_id`, as the
    /// agent plan an apply or a submit takes. A tier-1 or tier-2 restore is
    /// stored; for a tier-3 one the slot frees here. Another credential's
    /// point is refused first.
    pub async fn agent_restore(
        &self,
        credential_id: &str,
        request: RestoreRequest,
        classify: impl Fn(&PlanView<'_>) -> Tier + Send + 'static,
    ) -> Result<PreparedAgentRestore, OperatorRulesError> {
        let actor = agent_actor(credential_id);
        if request.point.actor != actor.identity {
            return Err(another_credentials_point());
        }
        let reservation = self.agent_slot()?;
        let service = self.inner.service.clone();
        let (plan, reservation) = blocking(self.inner.blocking_slots.clone(), move || {
            RestorePlan::build(&service, &actor, &request, &classify)
                .map(|plan| (plan, reservation))
        })
        .await?;
        if plan.tier() == Tier::Three {
            return Ok(PreparedAgentRestore {
                plan_id: None,
                plan,
            });
        }
        let agent = AgentPlan::Restore(plan.clone());
        // The restore apply takes no transport limits; the stored ones go
        // unread.
        let limits = TransportLimits::IPC;
        let plan_id = self.keep_agent_plan(credential_id, agent, limits, reservation)?;
        Ok(PreparedAgentRestore {
            plan_id: Some(plan_id),
            plan,
        })
    }

    /// Drop the expired agent plans, then take an agent plan slot.
    fn agent_slot(&self) -> Result<OwnedSemaphorePermit, OperatorRulesError> {
        self.ensure_ready()?;
        self.expire_agent_plans();
        self.inner
            .agent_plan_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                OperatorRulesError::new(
                    ErrorCode::AdmissionRejected,
                    "agent plan capacity reached; retry after an open plan expires",
                )
            })
    }

    /// Store `agent` for `credential_id` under a new plan id.
    fn keep_agent_plan(
        &self,
        credential_id: &str,
        agent: AgentPlan,
        limits: TransportLimits,
        reservation: OwnedSemaphorePermit,
    ) -> Result<String, OperatorRulesError> {
        self.expire_agent_plans();
        let mut plans = self
            .inner
            .agent_plans
            .lock()
            .expect("plan registry poisoned");
        let plan_id = unique_id(&plans)?;
        plans.insert(
            plan_id.clone(),
            StoredPlan {
                actor: agent_actor(credential_id).identity,
                plan: agent.rules().clone(),
                limits,
                created: Instant::now(),
                _reservation: Arc::new(reservation),
                agent: Some(agent),
                held: None,
            },
        );
        Ok(plan_id)
    }

    fn expire_agent_plans(&self) {
        let ttl = self.inner.config.plan_ttl;
        let now = Instant::now();
        self.inner
            .agent_plans
            .lock()
            .expect("plan registry poisoned")
            .retain(|_, entry| now.saturating_duration_since(entry.created) < ttl);
    }

    /// Stage `operations` for `credential_id` at the current revision
    /// without storing a plan: their tier and touched digest. It takes no
    /// plan slot.
    pub async fn agent_check(
        &self,
        credential_id: &str,
        operations: Vec<PolicyOp>,
        limits: TransportLimits,
        classify: impl Fn(&PlanView<'_>) -> Tier + Send + 'static,
    ) -> Result<(Tier, String), OperatorRulesError> {
        self.ensure_ready()?;
        let service = self.inner.service.clone();
        // A staging needs a request id; nothing keeps this one.
        let request_id = format!("check-{credential_id}");
        let plan = blocking(self.inner.blocking_slots.clone(), move || {
            let request = PolicyRequest {
                request_id,
                expected_config_revision: service.config_revision()?,
                operations,
            };
            PolicyPlan::build(&service, &request, limits, &classify)
        })
        .await?;
        Ok((plan.tier(), plan.touched().to_string()))
    }

    /// Apply a plan of `credential_id` that the operator approved.
    /// The frozen operations restage at the current revision, each staging
    /// with a fresh classifier from `classifier`. Each staging first runs
    /// `guard` on the tree it loaded from disk; then a tier-3 plan or a
    /// changed touched digest is refused, and `check` may refuse the
    /// restaged plan. Under the config write lock `guard` reads the tree
    /// loaded from disk again, and the commit records the approval. A
    /// revision that moves before the lock restages once.
    pub async fn agent_apply_approved<C>(
        &self,
        credential_id: &str,
        approved: ApprovedPlan,
        classifier: impl Fn() -> C + Send + Sync + 'static,
        guard: impl Fn(&LoadedConfigV5) -> Result<(), OperatorRulesError> + Send + Sync + 'static,
        check: impl Fn(&PolicyPlan) -> Result<(), OperatorRulesError> + Send + Sync + 'static,
    ) -> Result<SubmitOutcome, OperatorRulesError>
    where
        C: Fn(&PlanView<'_>) -> Tier + 'static,
    {
        self.ensure_ready()?;
        let actor = agent_actor(credential_id);
        let approval = policy_write::Approval {
            by: Some(approved.approved_by.clone()),
            level: approved.level,
            guard: Arc::new(guard),
        };
        let (approved, classifier) = (Arc::new(approved), Arc::new(classifier));
        let check = Arc::new(check);
        let mut restaged = false;
        loop {
            let (service, frozen) = (self.inner.service.clone(), approved.clone());
            let (classifier, guard, check) =
                (classifier.clone(), approval.guard.clone(), check.clone());
            let plan = blocking_wait(self.inner.blocking_slots.clone(), move || {
                let request = PolicyRequest {
                    request_id: frozen.request_id.clone(),
                    expected_config_revision: service.config_revision()?,
                    operations: frozen.operations.clone(),
                };
                let classify = (*classifier)();
                // A credential revoked on disk refuses the approval before
                // anything else about the plan is judged.
                let admitted = std::cell::OnceCell::new();
                let hook = |view: &PlanView<'_>| {
                    let _ = admitted.set((*guard)(view.before));
                    classify(view)
                };
                let built = PolicyPlan::build(&service, &request, frozen.limits, &hook);
                admitted.into_inner().unwrap_or(Ok(()))?;
                let plan = built?;
                if plan.tier() == Tier::Three {
                    return Err(OperatorRulesError::new(
                        ErrorCode::PlanConflict,
                        "the plan now holds an operation that is not available through MCP",
                    ));
                }
                if plan.touched() != frozen.touched {
                    return Err(OperatorRulesError::new(
                        ErrorCode::PlanConflict,
                        "the objects this plan touches changed since it was submitted; plan again",
                    ));
                }
                (*check)(&plan)?;
                Ok(plan)
            })
            .await?;
            match self
                .submit_approved(
                    actor.clone(),
                    AgentPlan::Policy(plan),
                    approved.limits,
                    approval.clone(),
                )
                .await
            {
                Err(error) if error.code == ErrorCode::RevisionConflict && !restaged => {
                    restaged = true;
                }
                outcome => return outcome,
            }
        }
    }

    /// Apply a restore of `credential_id` that the operator approved, as [`Self::agent_apply_approved`] does a plan. The restore
    /// of the approved point builds again on the current tree, each build
    /// with a fresh classifier from `classifier`. Each build first runs
    /// `guard` on the tree it loaded from disk; then a tier-3 restore is
    /// refused, and `check` may refuse the rebuilt restore. Under the config
    /// write lock `guard` reads the tree loaded from disk again, and the
    /// commit records the approval. A revision that moves before the lock
    /// builds again once. Another credential's point is refused first.
    pub async fn agent_apply_approved_restore<C>(
        &self,
        credential_id: &str,
        approved: ApprovedRestore,
        classifier: impl Fn() -> C + Send + Sync + 'static,
        guard: impl Fn(&LoadedConfigV5) -> Result<(), OperatorRulesError> + Send + Sync + 'static,
        check: impl Fn(&RestorePlan) -> Result<(), OperatorRulesError> + Send + Sync + 'static,
    ) -> Result<SubmitOutcome, OperatorRulesError>
    where
        C: Fn(&PlanView<'_>) -> Tier + 'static,
    {
        self.ensure_ready()?;
        let actor = agent_actor(credential_id);
        if approved.point.actor != actor.identity {
            return Err(another_credentials_point());
        }
        let approval = policy_write::Approval {
            by: Some(approved.approved_by),
            level: approved.level,
            guard: Arc::new(guard),
        };
        let request = Arc::new(RestoreRequest {
            request_id: approved.request_id,
            point: approved.point,
        });
        let (classifier, check) = (Arc::new(classifier), Arc::new(check));
        let mut rebuilt = false;
        loop {
            let (service, builder, request) =
                (self.inner.service.clone(), actor.clone(), request.clone());
            let (classifier, guard, check) =
                (classifier.clone(), approval.guard.clone(), check.clone());
            let plan = blocking_wait(self.inner.blocking_slots.clone(), move || {
                let classify = (*classifier)();
                let plan = RestorePlan::build_with(
                    &service,
                    &builder,
                    &request,
                    &classify,
                    Some(&*guard),
                )?;
                if plan.tier() == Tier::Three {
                    return Err(OperatorRulesError::new(
                        ErrorCode::PlanConflict,
                        "the restore now holds a change that is not available through MCP",
                    ));
                }
                (*check)(&plan)?;
                Ok(plan)
            })
            .await?;
            match self
                .submit_approved(
                    actor.clone(),
                    AgentPlan::Restore(plan),
                    TransportLimits::IPC,
                    approval.clone(),
                )
                .await
            {
                Err(error) if error.code == ErrorCode::RevisionConflict && !rebuilt => {
                    rebuilt = true;
                }
                outcome => return outcome,
            }
        }
    }

    /// Queue the commit of an approved plan or restore and wait for its
    /// durable intent.
    async fn submit_approved(
        &self,
        actor: Actor,
        plan: AgentPlan,
        limits: TransportLimits,
        approval: policy_write::Approval,
    ) -> Result<SubmitOutcome, OperatorRulesError> {
        if !self.inner.accepting.load(Ordering::Acquire) {
            return Err(unavailable("operator-rule supervisor is unavailable"));
        }
        let mut request = plan.rules().request.clone();
        request.expected_plan_hash = Some(plan.rules().plan_hash.clone());
        let key = JobKey {
            actor: actor.identity.clone(),
            request_id: request.request_id.clone(),
        };
        let (sender, receiver) = oneshot::channel();
        {
            let mut jobs = self.inner.jobs.lock().expect("job registry poisoned");
            cleanup_jobs(&mut jobs, &self.inner.config);
            if jobs.contains_key(&key) {
                return Err(OperatorRulesError::new(
                    ErrorCode::IdempotencyConflict,
                    "request_id was already submitted with a different plan or precondition",
                ));
            }
            if jobs.len() >= self.inner.config.max_jobs {
                return Err(OperatorRulesError::new(
                    ErrorCode::AdmissionRejected,
                    "job registry capacity reached",
                ));
            }
            jobs.insert(
                key.clone(),
                JobRecord {
                    plan_id: None,
                    fingerprint: plan.rules().plan_hash.clone(),
                    expected_config_revision: plan.rules().base_config_revision.clone(),
                    state: JobState::Queued,
                    updated: Instant::now(),
                    prepared_waiters: vec![sender],
                    terminal_waiters: Vec::new(),
                },
            );
        }
        if let Err(error) = self
            .inner
            .sender
            .try_send(JobRequest::Apply(ApplyJobRequest {
                key: key.clone(),
                actor,
                request,
                limits,
                agent: Some(Box::new(plan)),
                approval: Some(approval),
            }))
        {
            let reason = match error {
                mpsc::error::TrySendError::Full(_) => {
                    OperatorRulesError::new(ErrorCode::AdmissionRejected, "job queue is full")
                }
                mpsc::error::TrySendError::Closed(_) => {
                    unavailable("operator-rule supervisor is unavailable")
                }
            };
            self.inner.fail_before_intent(&key, reason);
        }
        receiver
            .await
            .map_err(|_| unavailable("operator-rule submission channel closed"))?
    }

    /// The stored plans of `credential_id` that wait for an apply or a
    /// submit. An applied or taken plan has left the registry; an expired
    /// one is dropped here.
    pub fn agent_plan_count(&self, credential_id: &str) -> usize {
        let actor = agent_actor(credential_id).identity;
        let ttl = self.inner.config.plan_ttl;
        let mut plans = self
            .inner
            .agent_plans
            .lock()
            .expect("plan registry poisoned");
        let now = Instant::now();
        plans.retain(|_, entry| now.saturating_duration_since(entry.created) < ttl);
        plans.values().filter(|entry| entry.actor == actor).count()
    }

    /// Take a stored plan of `credential_id` out of the registry to hold it
    /// for the operator's approval, with the checks of
    /// [`Self::agent_apply`]. Its slot frees at once; the taken plan never
    /// applies through [`Self::agent_apply`]. A plan that changes nothing
    /// is dropped, as the operator would be asked to approve nothing; any
    /// other refused take keeps the plan stored.
    pub fn agent_take(
        &self,
        credential_id: &str,
        plan_id: &str,
        plan_hash: &str,
        request_id: &str,
        repeated: &RepeatedPlan,
    ) -> Result<AgentPlan, OperatorRulesError> {
        let actor = agent_actor(credential_id).identity;
        let ttl = self.inner.config.plan_ttl;
        let mut plans = self
            .inner
            .agent_plans
            .lock()
            .expect("plan registry poisoned");
        let now = Instant::now();
        plans.retain(|_, entry| now.saturating_duration_since(entry.created) < ttl);
        let Some(plan) = plans
            .get(plan_id)
            .filter(|entry| entry.actor == actor)
            .and_then(|entry| entry.agent.as_ref())
        else {
            return Err(OperatorRulesError::new(
                ErrorCode::PlanConflict,
                "plan is unknown or expired",
            ));
        };
        if plan.rules().plan_hash != plan_hash {
            return Err(OperatorRulesError::new(
                ErrorCode::PlanConflict,
                "plan hash does not match the stored plan",
            ));
        }
        if plan.rules().request.request_id != request_id {
            return Err(OperatorRulesError::new(
                ErrorCode::IdempotencyConflict,
                "request_id does not match the stored plan",
            ));
        }
        if &plan.repeated() != repeated {
            return Err(OperatorRulesError::new(
                ErrorCode::PlanConflict,
                "the repeated operations or affected profiles do not match the stored plan",
            ));
        }
        // A plan or a restore: no tier-3 one is stored.
        let changed = plan.rules().changed;
        let plan = plan.clone();
        plans.remove(plan_id);
        if !changed {
            return Err(OperatorRulesError::new(
                ErrorCode::InvalidRequest,
                NO_CHANGE,
            ));
        }
        Ok(plan)
    }

    /// Mark the stored plan `plan_id` of `credential_id` as one only the
    /// operator may approve, for `reason`: no agent apply takes it, and a
    /// submit still does.
    pub fn agent_hold(&self, credential_id: &str, plan_id: &str, reason: &'static str) {
        let actor = agent_actor(credential_id).identity;
        let mut plans = self
            .inner
            .agent_plans
            .lock()
            .expect("plan registry poisoned");
        if let Some(entry) = plans.get_mut(plan_id).filter(|entry| entry.actor == actor) {
            entry.held = Some(reason);
        }
    }

    /// The tier of the stored plan `plan_id` of `credential_id`, and why
    /// only the operator may approve it, if so; `None` when no such plan is
    /// stored.
    pub fn agent_stored(
        &self,
        credential_id: &str,
        plan_id: &str,
    ) -> Option<(Tier, Option<&'static str>)> {
        let stored = self.transient_plan(&agent_actor(credential_id), plan_id)?;
        Some((stored.agent?.tier(), stored.held))
    }

    /// Drop a staged plan of `credential_id`, of any tier, so its slot
    /// frees at once instead of after the plan's life. A plan that is
    /// unknown or of another credential stays; the answer says whether a
    /// plan was dropped.
    pub fn agent_drop(&self, credential_id: &str, plan_id: &str) -> bool {
        let actor = agent_actor(credential_id).identity;
        let mut plans = self
            .inner
            .agent_plans
            .lock()
            .expect("plan registry poisoned");
        let own = plans
            .get(plan_id)
            .is_some_and(|entry| entry.actor == actor && entry.agent.is_some());
        own && plans.remove(plan_id).is_some()
    }

    /// Apply an agent plan of `credential_id`, which has `level`: only an
    /// Automatic credential applies a plan with no operator. `repeated`
    /// must equal what the stored plan repeats ([`RepeatedPlan::of`] or
    /// [`RepeatedPlan::of_restore`]). The same request id with the same
    /// plan replays the receipt; with another plan it is an idempotency
    /// conflict. Under the config write lock `guard` reads the tree loaded
    /// from disk, and an error refuses the commit.
    #[allow(clippy::too_many_arguments)]
    pub async fn agent_apply(
        &self,
        credential_id: &str,
        level: Level,
        plan_id: String,
        plan_hash: String,
        request_id: String,
        repeated: RepeatedPlan,
        guard: impl Fn(&LoadedConfigV5) -> Result<(), OperatorRulesError> + Send + Sync + 'static,
    ) -> Result<SubmitOutcome, OperatorRulesError> {
        if level != Level::Automatic {
            return Err(OperatorRulesError::new(
                ErrorCode::InvalidRequest,
                "only an Automatic credential applies a plan; submit it for the operator's \
                 approval",
            ));
        }
        let actor = agent_actor(credential_id);
        let approval = policy_write::Approval {
            by: None,
            level: level.as_str(),
            guard: Arc::new(guard),
        };
        let agent = Some((repeated, approval));
        self.submit_inner(actor, plan_id, plan_hash, request_id, None, agent)
            .await
    }

    async fn submit_inner(
        &self,
        actor: Actor,
        plan_id: String,
        plan_hash: String,
        request_id: String,
        expected_config_revision: Option<String>,
        agent: Option<(RepeatedPlan, policy_write::Approval)>,
    ) -> Result<SubmitOutcome, OperatorRulesError> {
        let (repeated, approval) = agent.unzip();
        self.ensure_ready()?;
        if !self.inner.accepting.load(Ordering::Acquire) {
            return Err(unavailable("operator-rule supervisor is unavailable"));
        }
        let key = JobKey {
            actor: actor.identity.clone(),
            request_id: request_id.clone(),
        };
        if let Some(existing) =
            self.existing_submission(&key, &plan_hash, expected_config_revision.as_deref())?
        {
            return match existing {
                ExistingSubmission::Replay(outcome) => match *outcome {
                    SubmitOutcome::Replay { receipt, .. } => {
                        self.resume_submit_receipt(actor, key, receipt).await
                    }
                    outcome => Ok(outcome),
                },
                ExistingSubmission::Wait(receiver) => receiver
                    .await
                    .map_err(|_| unavailable("operator-rule submission channel closed"))?,
                ExistingSubmission::ReconcileUncertain => {
                    let service = self.inner.service.clone();
                    let lookup_actor = actor.clone();
                    let lookup_request_id = request_id.clone();
                    let durable = blocking(self.inner.blocking_slots.clone(), move || {
                        service.operation_by_request(&lookup_actor, &lookup_request_id)
                    })
                    .await?;
                    let Some((receipt, before_revision, durable_plan_hash)) = durable else {
                        return Err(unavailable(
                            "uncertain operation is absent from durable receipt storage",
                        ));
                    };
                    if durable_plan_hash.as_deref() != Some(plan_hash.as_str())
                        || expected_config_revision
                            .as_ref()
                            .is_some_and(|expected| expected != &before_revision)
                    {
                        return Err(OperatorRulesError::new(
                            ErrorCode::IdempotencyConflict,
                            "request_id was already submitted with a different plan or precondition",
                        ));
                    }
                    self.inner.reconcile_uncertain(&key, receipt.clone());
                    self.resume_submit_receipt(actor, key, receipt).await
                }
            };
        }

        let stored = match self.transient_plan(&actor, &plan_id) {
            Some(stored) => stored,
            None => {
                let service = self.inner.service.clone();
                let lookup_actor = actor.clone();
                let lookup_request_id = request_id.clone();
                if let Some((receipt, before_revision, Some(durable_plan_hash))) =
                    blocking(self.inner.blocking_slots.clone(), move || {
                        service.operation_by_request(&lookup_actor, &lookup_request_id)
                    })
                    .await?
                {
                    if durable_plan_hash != plan_hash
                        || expected_config_revision
                            .as_ref()
                            .is_some_and(|expected| expected != &before_revision)
                    {
                        return Err(OperatorRulesError::new(
                            ErrorCode::IdempotencyConflict,
                            "request_id was already submitted with a different plan or precondition",
                        ));
                    }
                    return self.resume_submit_receipt(actor, key, receipt).await;
                }
                return Err(OperatorRulesError::new(
                    ErrorCode::PlanConflict,
                    "plan is unknown or expired",
                ));
            }
        };

        if stored.plan.plan_hash != plan_hash {
            return Err(OperatorRulesError::new(
                ErrorCode::PlanConflict,
                "plan hash does not match the stored plan",
            ));
        }
        if stored.plan.request.request_id != request_id {
            return Err(OperatorRulesError::new(
                ErrorCode::IdempotencyConflict,
                "request_id does not match the stored plan",
            ));
        }
        if expected_config_revision
            .as_ref()
            .is_some_and(|expected| expected != &stored.plan.base_config_revision)
        {
            return Err(OperatorRulesError::new(
                ErrorCode::RevisionConflict,
                "configuration precondition is stale for the stored plan",
            ));
        }
        if stored
            .agent
            .as_ref()
            .is_some_and(|plan| repeated.as_ref() != Some(&plan.repeated()))
        {
            return Err(OperatorRulesError::new(
                ErrorCode::PlanConflict,
                "the repeated operations or affected profiles do not match the stored plan",
            ));
        }
        // No tier-3 plan is stored; this is the line behind that.
        if stored
            .agent
            .as_ref()
            .is_some_and(|plan| plan.tier() == Tier::Three)
        {
            return Err(OperatorRulesError::new(
                ErrorCode::InvalidRequest,
                "this change is not available to agents",
            ));
        }
        if let Some(reason) = stored.held {
            return Err(OperatorRulesError::new(
                ErrorCode::InvalidRequest,
                format!("this plan needs the operator: {reason}. Send it with submit."),
            ));
        }
        let mut request = stored.plan.request.clone();
        request.expected_plan_hash = Some(stored.plan.plan_hash.clone());
        let (sender, receiver) = oneshot::channel();
        let mut enqueue = false;
        let mut immediate_replay = None;
        {
            let mut jobs = self.inner.jobs.lock().expect("job registry poisoned");
            cleanup_jobs(&mut jobs, &self.inner.config);
            if let Some(job) = jobs.get_mut(&key) {
                if job.fingerprint != plan_hash
                    || expected_config_revision
                        .as_deref()
                        .is_some_and(|expected| expected != job.expected_config_revision.as_str())
                {
                    return Err(OperatorRulesError::new(
                        ErrorCode::IdempotencyConflict,
                        "request_id was already submitted with a different plan or precondition",
                    ));
                }
                match &job.state {
                    JobState::Prepared(receipt) | JobState::Finished(receipt) => {
                        immediate_replay = Some(receipt.clone());
                    }
                    JobState::Queued => {
                        job.prepared_waiters.retain(|waiter| !waiter.is_closed());
                        if job.prepared_waiters.len() >= self.inner.config.max_waiters_per_job {
                            return Err(OperatorRulesError::new(
                                ErrorCode::AdmissionRejected,
                                "prepared waiter capacity reached for this job",
                            ));
                        }
                        job.prepared_waiters.push(sender);
                    }
                }
            } else {
                if jobs.len() >= self.inner.config.max_jobs {
                    return Err(OperatorRulesError::new(
                        ErrorCode::AdmissionRejected,
                        "job registry capacity reached",
                    ));
                }
                jobs.insert(
                    key.clone(),
                    JobRecord {
                        plan_id: Some(plan_id),
                        fingerprint: plan_hash,
                        expected_config_revision: stored.plan.base_config_revision.clone(),
                        state: JobState::Queued,
                        updated: Instant::now(),
                        prepared_waiters: vec![sender],
                        terminal_waiters: Vec::new(),
                    },
                );
                enqueue = true;
            }
        }
        if let Some(receipt) = immediate_replay {
            return self.resume_submit_receipt(actor, key, receipt).await;
        }
        if enqueue {
            if let Err(error) = self
                .inner
                .sender
                .try_send(JobRequest::Apply(ApplyJobRequest {
                    key: key.clone(),
                    actor,
                    request,
                    limits: stored.limits,
                    agent: stored.agent.map(Box::new),
                    approval,
                }))
            {
                let reason = match error {
                    mpsc::error::TrySendError::Full(_) => {
                        OperatorRulesError::new(ErrorCode::AdmissionRejected, "job queue is full")
                    }
                    mpsc::error::TrySendError::Closed(_) => {
                        unavailable("operator-rule supervisor is unavailable")
                    }
                };
                self.inner.fail_before_intent(&key, reason.clone());
            }
        }
        receiver
            .await
            .map_err(|_| unavailable("operator-rule submission channel closed"))?
    }

    async fn resume_submit_receipt(
        &self,
        actor: Actor,
        key: JobKey,
        receipt: Receipt,
    ) -> Result<SubmitOutcome, OperatorRulesError> {
        let receipt = self
            .resume_verified_replay(actor, key, receipt)
            .await?
            .into_receipt();
        Ok(replay(receipt))
    }

    pub async fn operation(
        &self,
        actor: &Actor,
        operation_id: &str,
    ) -> Result<Receipt, OperatorRulesError> {
        // The transaction may still retain the configuration lock after
        // publishing durable intent, so serve that intermediate receipt locally.
        if let Some(receipt) = self.inner.locked_prepared_operation(actor, operation_id) {
            return Ok(receipt);
        }
        let service = self.inner.service.clone();
        let actor = actor.clone();
        let operation_id = operation_id.to_string();
        let receipt = blocking(self.inner.blocking_slots.clone(), move || {
            service.operation(&actor, &operation_id)
        })
        .await?;
        self.inner.reconcile_operation(&receipt);
        Ok(receipt)
    }

    /// The receipt of the operation `actor` took in under `request_id`, if any.
    pub async fn operation_by_request(
        &self,
        actor: &Actor,
        request_id: &str,
    ) -> Result<Option<Receipt>, OperatorRulesError> {
        let service = self.inner.service.clone();
        let actor = actor.clone();
        let request_id = request_id.to_string();
        let receipt = blocking(self.inner.blocking_slots.clone(), move || {
            service
                .operation_by_request(&actor, &request_id)
                .map(|found| found.map(|(receipt, _, _)| receipt))
        })
        .await?;
        // As in `operation`, so both lookups give the same state.
        if let Some(receipt) = &receipt {
            self.inner.reconcile_operation(receipt);
        }
        Ok(receipt)
    }

    /// Wait until an accepted operation has reached a terminal persistence
    /// state. REST deliberately does not use this: its apply request resolves
    /// at durable intent, while IPC can preserve its synchronous exit-status
    /// contract without running a second mutation worker.
    pub async fn wait_terminal(
        &self,
        actor: &Actor,
        operation_id: &str,
    ) -> Result<Receipt, OperatorRulesError> {
        self.ensure_ready()?;
        loop {
            let receiver = {
                let mut jobs = self.inner.jobs.lock().expect("job registry poisoned");
                cleanup_jobs(&mut jobs, &self.inner.config);
                let job = jobs.iter_mut().find_map(|(key, job)| {
                    if key.actor != actor.identity {
                        return None;
                    }
                    match &job.state {
                        JobState::Prepared(receipt) | JobState::Finished(receipt)
                            if receipt.operation_id == operation_id =>
                        {
                            Some(job)
                        }
                        _ => None,
                    }
                });
                match job {
                    Some(JobRecord {
                        state: JobState::Finished(receipt),
                        ..
                    }) if receipt.persistence != PersistenceState::DurabilityUncertain => {
                        return Ok(receipt.clone())
                    }
                    Some(JobRecord {
                        state: JobState::Finished(_),
                        ..
                    }) => None,
                    Some(job) => {
                        job.terminal_waiters.retain(|waiter| !waiter.is_closed());
                        if job.terminal_waiters.len() >= self.inner.config.max_waiters_per_job {
                            return Err(OperatorRulesError::new(
                                ErrorCode::AdmissionRejected,
                                "terminal waiter capacity reached for this job",
                            ));
                        }
                        let (sender, receiver) = oneshot::channel();
                        job.terminal_waiters.push(sender);
                        Some(receiver)
                    }
                    None => None,
                }
            };
            if let Some(receiver) = receiver {
                return receiver
                    .await
                    .map_err(|_| unavailable("operator-rule terminal channel closed"))?;
            }

            // A restarted daemon has no in-memory job entry. Resume a durable
            // receipt that still needs completion through the same per-key
            // registry used by replays, so this caller waits for that exact
            // activation instead of returning its intermediate state.
            let receipt = self.operation(actor, operation_id).await?;
            if requires_post_commit_completion(&receipt) {
                let key = JobKey {
                    actor: actor.identity.clone(),
                    request_id: receipt.request_id.clone(),
                };
                match self
                    .resume_verified_replay(actor.clone(), key, receipt)
                    .await?
                {
                    ResumptionResult::Complete(completed) => return Ok(completed),
                    ResumptionResult::Live(_) => {}
                }
                // An in-process apply owns this receipt. Its terminal waiter
                // is registered on the next pass without polling the disk.
                tokio::task::yield_now().await;
                continue;
            }
            if receipt.persistence != PersistenceState::Prepared {
                return Ok(receipt);
            }
            tokio::task::yield_now().await;
        }
    }

    fn ensure_ready(&self) -> Result<(), OperatorRulesError> {
        if self.inner.recovered.load(Ordering::Acquire) {
            return Ok(());
        }
        let cause = self
            .inner
            .last_recovery_error
            .lock()
            .expect("recovery error poisoned")
            .as_ref()
            .map(|cause| format!(": {cause}"))
            .unwrap_or_default();
        Err(unavailable(format!(
            "operator-rule recovery has not completed successfully{cause}; {}. See \"{}\" in docs/UPGRADE_RECOVERY.md",
            self.recovery_next_step(),
            crate::config::migration_journal::POLICY_RECOVERY_SECTION
        )))
    }

    fn existing_submission(
        &self,
        key: &JobKey,
        plan_hash: &str,
        expected_config_revision: Option<&str>,
    ) -> Result<Option<ExistingSubmission>, OperatorRulesError> {
        let (sender, receiver) = oneshot::channel();
        let mut jobs = self.inner.jobs.lock().expect("job registry poisoned");
        cleanup_jobs(&mut jobs, &self.inner.config);
        let Some(job) = jobs.get_mut(key) else {
            return Ok(None);
        };
        if job.fingerprint != plan_hash
            || expected_config_revision
                .is_some_and(|expected| expected != job.expected_config_revision.as_str())
        {
            return Err(OperatorRulesError::new(
                ErrorCode::IdempotencyConflict,
                "request_id was already submitted with a different plan or precondition",
            ));
        }
        match &job.state {
            JobState::Prepared(receipt) => {
                let outcome = replay(receipt.clone());
                Ok(Some(ExistingSubmission::Replay(Box::new(outcome))))
            }
            JobState::Finished(receipt)
                if receipt.persistence == PersistenceState::DurabilityUncertain =>
            {
                Ok(Some(ExistingSubmission::ReconcileUncertain))
            }
            JobState::Finished(receipt) => {
                let outcome = replay(receipt.clone());
                Ok(Some(ExistingSubmission::Replay(Box::new(outcome))))
            }
            JobState::Queued => {
                job.prepared_waiters.retain(|waiter| !waiter.is_closed());
                if job.prepared_waiters.len() >= self.inner.config.max_waiters_per_job {
                    return Err(OperatorRulesError::new(
                        ErrorCode::AdmissionRejected,
                        "prepared waiter capacity reached for this job",
                    ));
                }
                job.prepared_waiters.push(sender);
                Ok(Some(ExistingSubmission::Wait(receiver)))
            }
        }
    }

    fn stored_plan(&self, actor: &Actor, plan_id: &str) -> Result<StoredPlan, OperatorRulesError> {
        self.transient_plan(actor, plan_id).ok_or_else(|| {
            OperatorRulesError::new(ErrorCode::PlanConflict, "plan is unknown or expired")
        })
    }

    fn transient_plan(&self, actor: &Actor, plan_id: &str) -> Option<StoredPlan> {
        let mut plans = self
            .inner
            .plan_map(&actor.identity)
            .lock()
            .expect("plan registry poisoned");
        let now = Instant::now();
        plans.retain(|_, entry| {
            now.saturating_duration_since(entry.created) < self.inner.config.plan_ttl
        });
        let entry = plans.get(plan_id)?;
        if entry.actor != actor.identity {
            return None;
        }
        Some(entry.clone())
    }
}

impl Inner {
    /// The plan map of `actor`: agent plans live apart from the operator's.
    fn plan_map(&self, actor: &str) -> &Mutex<BTreeMap<String, StoredPlan>> {
        if actor.starts_with(AGENT_IDENTITY_PREFIX) {
            &self.agent_plans
        } else {
            &self.plans
        }
    }

    fn locked_prepared_operation(&self, actor: &Actor, operation_id: &str) -> Option<Receipt> {
        let jobs = self.jobs.lock().expect("job registry poisoned");
        jobs.iter().find_map(|(key, job)| {
            (key.actor == actor.identity).then_some(())?;
            match &job.state {
                JobState::Prepared(receipt)
                    if receipt.operation_id == operation_id
                        && receipt.persistence == PersistenceState::Prepared =>
                {
                    Some(receipt.clone())
                }
                _ => None,
            }
        })
    }

    fn prepared(&self, key: &JobKey, receipt: Receipt) {
        self.release_plan(key);
        let mut jobs = self.jobs.lock().expect("job registry poisoned");
        let Some(job) = jobs.get_mut(key) else { return };
        job.updated = Instant::now();
        job.state = JobState::Prepared(receipt.clone());
        let outcome = accepted(receipt);
        for waiter in std::mem::take(&mut job.prepared_waiters) {
            let _ = waiter.send(Ok(outcome.clone()));
        }
    }

    fn update_in_progress(&self, key: &JobKey, receipt: Receipt) {
        let mut jobs = self.jobs.lock().expect("job registry poisoned");
        let Some(job) = jobs.get_mut(key) else { return };
        if matches!(job.state, JobState::Prepared(_)) {
            job.updated = Instant::now();
            job.state = JobState::Prepared(receipt);
        }
    }

    fn finished(&self, key: &JobKey, receipt: Receipt) {
        self.release_plan(key);
        let mut jobs = self.jobs.lock().expect("job registry poisoned");
        let Some(job) = jobs.get_mut(key) else { return };
        let was_queued = matches!(job.state, JobState::Queued);
        job.updated = Instant::now();
        job.state = JobState::Finished(receipt.clone());
        let terminal_receipt = receipt.clone();
        let outcome = if was_queued {
            accepted(receipt)
        } else {
            replay(receipt)
        };
        for waiter in std::mem::take(&mut job.prepared_waiters) {
            let _ = waiter.send(Ok(outcome.clone()));
        }
        for waiter in std::mem::take(&mut job.terminal_waiters) {
            let _ = waiter.send(Ok(terminal_receipt.clone()));
        }
    }

    /// Free the stored plan of `key`'s job: from its durable intent on, a
    /// resubmit replays the receipt and never reads the plan.
    fn release_plan(&self, key: &JobKey) {
        let plan_id = self
            .jobs
            .lock()
            .expect("job registry poisoned")
            .get_mut(key)
            .and_then(|job| job.plan_id.take());
        if let Some(plan_id) = plan_id {
            self.plan_map(&key.actor)
                .lock()
                .expect("plan registry poisoned")
                .remove(&plan_id);
        }
    }

    fn fail_before_intent(&self, key: &JobKey, error: OperatorRulesError) {
        let mut jobs = self.jobs.lock().expect("job registry poisoned");
        if let Some(job) = jobs.remove(key) {
            for waiter in job.prepared_waiters {
                let _ = waiter.send(Err(error.clone()));
            }
            for waiter in job.terminal_waiters {
                let _ = waiter.send(Err(error.clone()));
            }
        }
    }

    fn admit_resumption(
        &self,
        key: JobKey,
        receipt: &Receipt,
    ) -> Result<ResumptionAdmission, OperatorRulesError> {
        let (sender, receiver) = oneshot::channel();
        let mut jobs = self.jobs.lock().expect("job registry poisoned");
        cleanup_jobs(&mut jobs, &self.config);
        let live = matches!(jobs.get(&key).map(|job| &job.state), Some(JobState::Queued))
            || matches!(
                jobs.get(&key).map(|job| &job.state),
                Some(JobState::Prepared(active)) if active.operation_id == receipt.operation_id
            );
        if live {
            return Ok(ResumptionAdmission::Live);
        }
        if let Some(JobState::Finished(current)) = jobs.get(&key).map(|job| &job.state) {
            if current.operation_id == receipt.operation_id
                && !requires_post_commit_completion(current)
            {
                return Ok(ResumptionAdmission::Current(Box::new(current.clone())));
            }
        }

        let mut resumptions = self
            .resumptions
            .lock()
            .expect("resumption registry poisoned");
        if let Some(waiters) = resumptions.get_mut(&key) {
            waiters.retain(|waiter| !waiter.is_closed());
            if waiters.len() >= self.config.max_waiters_per_job {
                return Err(OperatorRulesError::new(
                    ErrorCode::AdmissionRejected,
                    "resumption waiter capacity reached for this job",
                ));
            }
            waiters.push(sender);
            return Ok(ResumptionAdmission::Wait(receiver));
        }
        if jobs.len().saturating_add(resumptions.len()) >= self.config.max_jobs {
            return Err(OperatorRulesError::new(
                ErrorCode::AdmissionRejected,
                "job registry capacity reached",
            ));
        }
        resumptions.insert(key, vec![sender]);
        Ok(ResumptionAdmission::Start(receiver))
    }

    fn finish_resumption(&self, key: &JobKey, receipt: Receipt) {
        self.reconcile_operation(&receipt);
        let waiters = self
            .resumptions
            .lock()
            .expect("resumption registry poisoned")
            .remove(key)
            .unwrap_or_default();
        for waiter in waiters {
            let _ = waiter.send(Ok(receipt.clone()));
        }
    }

    fn fail_resumption(&self, key: &JobKey, error: OperatorRulesError) {
        let waiters = self
            .resumptions
            .lock()
            .expect("resumption registry poisoned")
            .remove(key)
            .unwrap_or_default();
        for waiter in waiters {
            let _ = waiter.send(Err(error.clone()));
        }
    }

    fn reconcile_uncertain(&self, key: &JobKey, receipt: Receipt) {
        let mut jobs = self.jobs.lock().expect("job registry poisoned");
        let Some(job) = jobs.get_mut(key) else { return };
        if matches!(
            &job.state,
            JobState::Finished(cached)
                if cached.persistence == PersistenceState::DurabilityUncertain
        ) {
            job.updated = Instant::now();
            job.state = JobState::Finished(receipt);
        }
    }

    fn reconcile_operation(&self, receipt: &Receipt) {
        let mut jobs = self.jobs.lock().expect("job registry poisoned");
        for job in jobs.values_mut() {
            if matches!(
                &job.state,
                JobState::Finished(cached) if cached.operation_id == receipt.operation_id
            ) {
                job.updated = Instant::now();
                job.state = JobState::Finished(receipt.clone());
                break;
            }
        }
    }
}

async fn run_job(inner: Arc<Inner>, job: ApplyJobRequest) {
    let service = inner.service.clone();
    let limits = job.limits;
    let actor = job.actor;
    let request = job.request;
    let key = job.key;
    let apply_actor = actor.clone();
    let callback_inner = inner.clone();
    let callback_key = key.clone();
    let callback = inner.on_durable_intent.clone();
    let agent = job.agent;
    let approval = job.approval;
    let result = tokio::task::spawn_blocking(move || {
        let on_prepared = move |receipt: &Receipt| {
            let receipt = receipt.clone();
            callback_inner.prepared(&callback_key, receipt.clone());
            // The registry is the local hand-off for a durable intent. Publish
            // it before invoking an observer: an observer may be slow or its
            // original requester may disconnect, but neither may force a
            // terminal waiter back through the configuration lock this
            // transaction still holds.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| callback(&receipt)));
        };
        match agent.as_deref() {
            Some(AgentPlan::Policy(plan)) => policy_write::apply_with(
                &service,
                &apply_actor,
                plan,
                limits,
                approval.as_ref(),
                on_prepared,
            ),
            Some(AgentPlan::Restore(plan)) => {
                restore::apply_with(&service, &apply_actor, plan, approval.as_ref(), on_prepared)
            }
            // A guard runs only inside an agent plan's commit, so an
            // approval with no agent plan would commit unchecked.
            None if approval.is_some() => Err(OperatorRulesError::new(
                ErrorCode::PlanConflict,
                "an agent apply needs a stored agent plan",
            )),
            None => service.apply_with_prepared(&apply_actor, &request, limits, on_prepared),
        }
    })
    .await;

    let mut receipt = match result {
        Ok(Ok(receipt)) => receipt,
        Ok(Err(error)) => {
            inner.fail_before_intent(&key, error);
            return;
        }
        Err(error) => {
            inner.fail_before_intent(
                &key,
                unavailable(format!("operator-rule worker failed: {error}")),
            );
            return;
        }
    };

    inner.update_in_progress(&key, receipt.clone());
    receipt = complete_post_commit(inner.clone(), &actor, receipt).await;
    inner.finished(&key, receipt);
}

/// The live receipts are listed under the config write lock after
/// recovery; the lock is released before the audit log is read, so a long
/// log never holds up a write.
async fn run_journal(inner: Arc<Inner>, job: JournalJobRequest) {
    let service = inner.service.clone();
    let before = job.before;
    let page = tokio::task::spawn_blocking(move || {
        let live = {
            let guard = write_lock::acquire_for_migration(&service.master)
                .map_err(OperatorRulesError::storage)?;
            let data =
                state_dir::open_for_migration(&guard).map_err(OperatorRulesError::storage)?;
            let receipts = policy_transaction::ReceiptStore::open(&data, &guard)
                .map_err(OperatorRulesError::storage)?;
            recover_before_service_access(&guard, &receipts)?;
            policy_transaction::journal_receipts(&guard, &receipts)
                .map_err(OperatorRulesError::storage)?
        };
        let query = JournalQuery {
            before,
            now_unix_seconds: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs()),
        };
        let log = crate::cli::commands::audit::audit_log_path_for(&service.master);
        read_journal(&log, &live, &query).map_err(OperatorRulesError::storage)
    })
    .await
    .unwrap_or_else(|error| Err(unavailable(format!("operator-rule worker failed: {error}"))));
    let _ = job.reply.send(page);
}

async fn run_resumption(inner: Arc<Inner>, job: ResumeJobRequest) {
    let service = inner.service.clone();
    let lookup_actor = job.actor.clone();
    let operation_id = job.receipt.operation_id.clone();
    let current = blocking_wait(inner.blocking_slots.clone(), move || {
        service.operation(&lookup_actor, &operation_id)
    })
    .await;
    match current {
        Ok(receipt) => {
            let receipt = complete_post_commit(inner.clone(), &job.actor, receipt).await;
            inner.finish_resumption(&job.key, receipt);
        }
        Err(error) => inner.fail_resumption(&job.key, error),
    }
}

async fn complete_post_commit(inner: Arc<Inner>, actor: &Actor, mut receipt: Receipt) -> Receipt {
    if receipt.persistence == PersistenceState::Committed
        && receipt.changed
        && receipt.activation.state == "pending"
    {
        receipt = activate_committed(inner.clone(), actor, receipt).await;
    }
    if is_durable_terminal(&receipt) && receipt.audit != "recorded" {
        receipt = record_receipt_audit(inner, actor, receipt).await;
    }
    receipt
}

fn is_durable_terminal(receipt: &Receipt) -> bool {
    matches!(
        receipt.persistence,
        PersistenceState::Committed | PersistenceState::Aborted
    )
}

fn requires_post_commit_completion(receipt: &Receipt) -> bool {
    (receipt.persistence == PersistenceState::Committed
        && receipt.changed
        && receipt.activation.state == "pending")
        || (is_durable_terminal(receipt) && receipt.audit != "recorded")
}

/// Record an activation request before handing it to the daemon, then retain
/// the daemon's exact publication observation on the same durable receipt.
async fn activate_committed(inner: Arc<Inner>, actor: &Actor, receipt: Receipt) -> Receipt {
    let operation_id = receipt.operation_id.clone();
    let request_id = receipt.request_id.clone();
    let correlation_id = match new_correlation_id() {
        Ok(correlation_id) => correlation_id,
        Err(error) => {
            return complete_activation(
                inner,
                actor,
                &request_id,
                &operation_id,
                ReceiptCompletion::Unknown {
                    correlation_id: None,
                    reload_outcome: "correlation_failed".into(),
                    failure: Some(error.to_string()),
                },
                receipt,
            )
            .await;
        }
    };

    let service = inner.service.clone();
    let queued_actor = actor.clone();
    let queued_request_id = request_id.clone();
    let queued_operation_id = operation_id.clone();
    let queued_correlation_id = correlation_id.clone();
    let queued = blocking_wait(inner.blocking_slots.clone(), move || {
        service.record_activation_queued(
            &queued_actor,
            &queued_request_id,
            &queued_operation_id,
            queued_correlation_id,
        )
    })
    .await;
    let receipt = match queued {
        Ok(receipt) => receipt,
        Err(error) => {
            let mut cached = receipt;
            cached.diagnostics.push(format!(
                "policy persisted but activation queue state could not be recorded: {}",
                error.message
            ));
            return cached;
        }
    };

    let Some(sender) = inner.activation_tx.as_ref() else {
        return complete_activation(
            inner,
            actor,
            &request_id,
            &operation_id,
            ReceiptCompletion::Unknown {
                correlation_id: Some(correlation_id),
                reload_outcome: "not_configured".into(),
                failure: Some("activation delivery is not configured".into()),
            },
            receipt,
        )
        .await;
    };
    let Some(expected_policy_hash) = receipt.operator_policy_hash.clone() else {
        return complete_activation(
            inner,
            actor,
            &request_id,
            &operation_id,
            ReceiptCompletion::Unknown {
                correlation_id: Some(correlation_id),
                reload_outcome: "policy_hash_unavailable".into(),
                failure: Some("committed receipt has no operator policy hash".into()),
            },
            receipt,
        )
        .await;
    };

    let (completion, completion_rx) = oneshot::channel();
    let request = ActivationRequest {
        operation_id: operation_id.clone(),
        request_id: request_id.clone(),
        actor: actor.identity.clone(),
        correlation_id: correlation_id.clone(),
        expected_config_revision: receipt.config_revision.clone(),
        expected_policy_hash,
        completion,
    };
    match sender.try_send(request) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            return complete_activation(
                inner,
                actor,
                &request_id,
                &operation_id,
                ReceiptCompletion::Failed {
                    correlation_id,
                    reload_outcome: "queue_full".into(),
                    failure: "activation request queue is full".into(),
                },
                receipt,
            )
            .await;
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            return complete_activation(
                inner,
                actor,
                &request_id,
                &operation_id,
                ReceiptCompletion::Failed {
                    correlation_id,
                    reload_outcome: "channel_closed".into(),
                    failure: "activation request channel is unavailable".into(),
                },
                receipt,
            )
            .await;
        }
    }

    let completion = match completion_rx.await {
        Ok(ActivationResult::Applied(active)) => ReceiptCompletion::Applied {
            correlation_id,
            active_config_revision: active.config_revision,
            active_policy_hash: active.operator_policy_hash,
            daemon_instance_id: active.daemon_instance_id,
        },
        Ok(ActivationResult::Superseded {
            active,
            superseding_operation_id,
        }) => ReceiptCompletion::Superseded {
            correlation_id,
            active_config_revision: active.config_revision,
            active_policy_hash: active.operator_policy_hash,
            daemon_instance_id: active.daemon_instance_id,
            superseded_by: superseding_operation_id,
        },
        Ok(ActivationResult::Rejected { reason, .. }) => ReceiptCompletion::Failed {
            correlation_id,
            reload_outcome: "rejected".into(),
            failure: reason,
        },
        Ok(ActivationResult::Unknown { reason, .. }) => ReceiptCompletion::Unknown {
            correlation_id: Some(correlation_id),
            reload_outcome: "unknown".into(),
            failure: Some(reason),
        },
        Err(_) => ReceiptCompletion::Unknown {
            correlation_id: Some(correlation_id),
            reload_outcome: "response_dropped".into(),
            failure: Some("activation receiver dropped without a result".into()),
        },
    };
    complete_activation(
        inner,
        actor,
        &request_id,
        &operation_id,
        completion,
        receipt,
    )
    .await
}

async fn complete_activation(
    inner: Arc<Inner>,
    actor: &Actor,
    request_id: &str,
    operation_id: &str,
    completion: ReceiptCompletion,
    mut fallback: Receipt,
) -> Receipt {
    let service = inner.service.clone();
    let actor = actor.clone();
    let request_id = request_id.to_owned();
    let operation_id = operation_id.to_owned();
    match blocking_wait(inner.blocking_slots.clone(), move || {
        service.complete_activation(&actor, &request_id, &operation_id, completion)
    })
    .await
    {
        Ok(receipt) => receipt,
        Err(error) => {
            fallback.diagnostics.push(format!(
                "policy persisted but activation outcome could not be recorded: {}",
                error.message
            ));
            fallback
        }
    }
}

async fn record_receipt_audit(inner: Arc<Inner>, actor: &Actor, mut fallback: Receipt) -> Receipt {
    let service = inner.service.clone();
    let actor = actor.clone();
    let request_id = fallback.request_id.clone();
    let operation_id = fallback.operation_id.clone();
    match blocking_wait(inner.blocking_slots.clone(), move || {
        service.record_receipt_audit(&actor, &request_id, &operation_id)
    })
    .await
    {
        Ok(receipt) => receipt,
        Err(error) => {
            fallback.audit = "pending".into();
            fallback.diagnostics.push(format!(
                "policy persisted but semantic audit delivery could not be recorded: {}",
                error.message
            ));
            fallback
        }
    }
}

async fn blocking<T: Send + 'static>(
    slots: Arc<Semaphore>,
    operation: impl FnOnce() -> Result<T, OperatorRulesError> + Send + 'static,
) -> Result<T, OperatorRulesError> {
    let permit = slots.try_acquire_owned().map_err(|_| {
        OperatorRulesError::new(
            ErrorCode::AdmissionRejected,
            "operator-rule blocking-work capacity reached",
        )
    })?;
    run_with_permit(permit, operation).await
}

/// Wait for a blocking slot instead of rejecting. Steps that finish an
/// already durable commit use it, so busy reads delay them rather than leave
/// the commit inactive. The caller must not hold a slot.
async fn blocking_wait<T: Send + 'static>(
    slots: Arc<Semaphore>,
    operation: impl FnOnce() -> Result<T, OperatorRulesError> + Send + 'static,
) -> Result<T, OperatorRulesError> {
    let permit = slots
        .acquire_owned()
        .await
        .map_err(|_| unavailable("operator-rule blocking-work slots closed"))?;
    run_with_permit(permit, operation).await
}

async fn run_with_permit<T: Send + 'static>(
    permit: OwnedSemaphorePermit,
    operation: impl FnOnce() -> Result<T, OperatorRulesError> + Send + 'static,
) -> Result<T, OperatorRulesError> {
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        operation()
    })
    .await
    .map_err(|error| unavailable(format!("operator-rule worker failed: {error}")))?
}

fn cleanup_jobs(jobs: &mut BTreeMap<JobKey, JobRecord>, config: &OperatorRuleJobConfig) {
    let now = Instant::now();
    jobs.retain(|_, job| {
        !matches!(job.state, JobState::Finished(_))
            || now.saturating_duration_since(job.updated) < config.terminal_job_ttl
    });
}

fn unique_id(plans: &BTreeMap<String, StoredPlan>) -> Result<String, OperatorRulesError> {
    for _ in 0..8 {
        let mut bytes = [0_u8; 16];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|error| unavailable(format!("plan identity entropy failed: {error}")))?;
        let id = hex::encode(bytes);
        if !plans.contains_key(&id) {
            return Ok(id);
        }
    }
    Err(unavailable("could not allocate a unique plan identity"))
}

fn accepted(receipt: Receipt) -> SubmitOutcome {
    SubmitOutcome::Accepted {
        operation_id: receipt.operation_id.clone(),
        location: operation_location(&receipt.operation_id),
        prepared: receipt,
    }
}

fn replay(receipt: Receipt) -> SubmitOutcome {
    SubmitOutcome::Replay {
        operation_id: receipt.operation_id.clone(),
        location: operation_location(&receipt.operation_id),
        receipt,
    }
}

/// The actor of an agent credential: identity `mcp:` plus the credential
/// id, never its name, which can come back after a revoke; origin `mcp`.
pub fn agent_actor(credential_id: &str) -> Actor {
    Actor {
        identity: format!("{AGENT_IDENTITY_PREFIX}{credential_id}"),
        origin: "mcp".into(),
    }
}

/// The refusal of a restore of another credential's point, which no agent
/// may restore.
fn another_credentials_point() -> OperatorRulesError {
    OperatorRulesError::new(
        ErrorCode::InvalidRequest,
        "an agent restores only its own changes; this point is another credential's",
    )
}

pub fn operation_location(operation_id: &str) -> String {
    format!("/api/v1/operator-rules/operations/{operation_id}")
}

fn unavailable(message: impl Into<String>) -> OperatorRulesError {
    OperatorRulesError::new(ErrorCode::StorageUnavailable, message)
}

fn map_persistence(value: policy_transaction::Persistence) -> PersistenceState {
    match value {
        policy_transaction::Persistence::Prepared => PersistenceState::Prepared,
        policy_transaction::Persistence::Committed => PersistenceState::Committed,
        policy_transaction::Persistence::Aborted => PersistenceState::Aborted,
        policy_transaction::Persistence::DurabilityUncertain => {
            PersistenceState::DurabilityUncertain
        }
    }
}

#[cfg(test)]
mod tests;

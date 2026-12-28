use super::*;

const ASYNC_IO_WATCHDOG: Duration = Duration::from_secs(30);

const CONFIG: &str = r#"schema_version = 5
[upstream]
servers = ["192.0.2.1:53"]
[server]
default_profile = "household"
[profiles.household]
display_name = "Household"
lists = {}
"#;

fn actor() -> Actor {
    Actor {
        identity: "api-admin".into(),
        origin: "test".into(),
    }
}

async fn fixture(
    callback: DurableIntentCallback,
) -> (
    tempfile::TempDir,
    OperatorRuleJobClient,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let (supervisor, client) =
        OperatorRuleJobSupervisor::new(service, OperatorRuleJobConfig::default(), None, callback);
    client.recover().await.unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let handle = tokio::spawn(supervisor.run(shutdown_rx));
    (temp, client, shutdown_tx, handle)
}

async fn fixture_with_activation(
    callback: DurableIntentCallback,
) -> (
    tempfile::TempDir,
    OperatorRuleJobClient,
    mpsc::Receiver<ActivationRequest>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let (activation_tx, activation_rx) = mpsc::channel(1);
    let (supervisor, client) = OperatorRuleJobSupervisor::new(
        service,
        OperatorRuleJobConfig::default(),
        Some(activation_tx),
        callback,
    );
    client.recover().await.unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let handle = tokio::spawn(supervisor.run(shutdown_rx));
    (temp, client, activation_rx, shutdown_tx, handle)
}

async fn create_plan(client: &OperatorRuleJobClient, request_id: &str) -> PreparedPlan {
    list_plan(client, request_id, "local").await
}

async fn list_plan(client: &OperatorRuleJobClient, request_id: &str, id: &str) -> PreparedPlan {
    let revision = client
        .lists(PageRequest::default(), TransportLimits::REST)
        .await
        .unwrap()
        .config_revision;
    client
        .plan(
            actor(),
            BatchRequest {
                contract_version: 1,
                request_id: request_id.into(),
                expected_config_revision: revision,
                operations: vec![crate::operator_rules::Operation::CreateList {
                    id: id.into(),
                    display_name: "Local".into(),
                    description: String::new(),
                    into: None,
                }],
                expected_plan_hash: None,
            },
            PageRequest::default(),
            TransportLimits::REST,
        )
        .await
        .unwrap()
}

fn offline_committed_request(
    service: &OperatorRulesService,
    request_id: &str,
) -> (BatchRequest, Receipt) {
    let mut request = BatchRequest {
        contract_version: 1,
        request_id: request_id.into(),
        expected_config_revision: service.metadata().unwrap().config_revision,
        operations: vec![crate::operator_rules::Operation::CreateList {
            id: format!("offline-{request_id}"),
            display_name: "Offline local".into(),
            description: String::new(),
            into: None,
        }],
        expected_plan_hash: None,
    };
    let plan = service.plan(&request, TransportLimits::IPC).unwrap();
    request.expected_plan_hash = Some(plan.plan_hash);
    let receipt = service
        .apply_with_prepared(&actor(), &request, TransportLimits::IPC, |_| {})
        .unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    assert_eq!(receipt.activation.state, "pending");
    assert_eq!(receipt.audit, "pending");
    (request, receipt)
}

#[tokio::test]
async fn offline_replay_resumes_pending_activation_once_and_returns_applied_receipt() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let (activation_tx, mut activation_rx) = mpsc::channel(1);
    let (supervisor, client) = OperatorRuleJobSupervisor::new(
        service.clone(),
        OperatorRuleJobConfig::default(),
        Some(activation_tx),
        Arc::new(|_| {}),
    );
    client.recover().await.unwrap();
    let (shutdown, shutdown_rx) = oneshot::channel();
    let supervisor = tokio::spawn(supervisor.run(shutdown_rx));
    let (request, committed) = offline_committed_request(&service, "offline-replay");

    let first_client = client.clone();
    let first_request = request.clone();
    let first = tokio::spawn(async move {
        first_client
            .replay_request(actor(), first_request, TransportLimits::IPC)
            .await
    });
    let activation = tokio::time::timeout(ASYNC_IO_WATCHDOG, activation_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(activation.operation_id, committed.operation_id);
    assert_eq!(activation.request_id, committed.request_id);
    assert_eq!(activation.actor, actor().identity);

    let duplicate_client = client.clone();
    let duplicate_request = request.clone();
    let duplicate = tokio::spawn(async move {
        duplicate_client
            .replay_request(actor(), duplicate_request, TransportLimits::IPC)
            .await
    });
    let key = JobKey {
        actor: actor().identity,
        request_id: request.request_id.clone(),
    };
    tokio::time::timeout(ASYNC_IO_WATCHDOG, async {
        loop {
            if client
                .inner
                .resumptions
                .lock()
                .unwrap()
                .get(&key)
                .is_some_and(|waiters| waiters.len() == 2)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        activation_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    activation
        .completion
        .send(ActivationResult::Applied(ActivePolicyIdentity {
            daemon_instance_id: "d".repeat(32),
            config_revision: activation.expected_config_revision.clone(),
            operator_policy_hash: activation.expected_policy_hash.clone(),
            resolver_generation: 1,
        }))
        .unwrap();
    let replayed = first.await.unwrap().unwrap().unwrap();
    let duplicate = duplicate.await.unwrap().unwrap().unwrap();
    assert_eq!(duplicate, replayed);
    assert_eq!(replayed.activation.state, "applied");
    assert_eq!(replayed.audit, "recorded");

    let stale = client
        .resume_verified_replay(actor(), key, committed)
        .await
        .unwrap()
        .into_receipt();
    assert_eq!(stale, replayed);
    assert!(matches!(
        activation_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn startup_recovery_resumes_commit_left_before_activation_queueing() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let (request, committed) = offline_committed_request(&service, "restart-resume");

    let (activation_tx, mut activation_rx) = mpsc::channel(1);
    let (supervisor, client) = OperatorRuleJobSupervisor::new(
        service,
        OperatorRuleJobConfig::default(),
        Some(activation_tx),
        Arc::new(|_| {}),
    );
    client.recover().await.unwrap();
    let (shutdown, shutdown_rx) = oneshot::channel();
    let supervisor = tokio::spawn(supervisor.run(shutdown_rx));

    let activation = tokio::time::timeout(ASYNC_IO_WATCHDOG, activation_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(activation.operation_id, committed.operation_id);

    let actor = actor();
    let waiting_client = client.clone();
    let waiting_actor = actor.clone();
    let operation_id = committed.operation_id.clone();
    let waiting = tokio::spawn(async move {
        waiting_client
            .wait_terminal(&waiting_actor, &operation_id)
            .await
    });
    let replay_client = client.clone();
    let replay_actor = actor.clone();
    let replay = tokio::spawn(async move {
        replay_client
            .replay_request(replay_actor, request, TransportLimits::IPC)
            .await
    });
    let key = JobKey {
        actor: actor.identity.clone(),
        request_id: committed.request_id.clone(),
    };
    tokio::time::timeout(ASYNC_IO_WATCHDOG, async {
        loop {
            if client
                .inner
                .resumptions
                .lock()
                .unwrap()
                .get(&key)
                .is_some_and(|waiters| waiters.len() == 2)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        activation_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    activation
        .completion
        .send(ActivationResult::Applied(ActivePolicyIdentity {
            daemon_instance_id: "d".repeat(32),
            config_revision: activation.expected_config_revision.clone(),
            operator_policy_hash: activation.expected_policy_hash.clone(),
            resolver_generation: 1,
        }))
        .unwrap();

    let observed = waiting.await.unwrap().unwrap();
    let replayed = replay.await.unwrap().unwrap().unwrap();
    assert_eq!(observed.activation.state, "applied");
    assert_eq!(observed.audit, "recorded");
    assert_eq!(replayed, observed);
    assert_eq!(
        client
            .operation(&actor, &committed.operation_id)
            .await
            .unwrap(),
        observed,
        "startup completion must also be durable"
    );
    assert!(matches!(
        activation_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn restart_wait_returns_after_one_failed_audit_attempt() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let (_, committed) = offline_committed_request(&service, "audit-stays-pending");
    let pending = service
        .complete_activation(
            &actor(),
            &committed.request_id,
            &committed.operation_id,
            ReceiptCompletion::Failed {
                correlation_id: "audit-failure".into(),
                reload_outcome: "rejected".into(),
                failure: "test rejection".into(),
            },
        )
        .unwrap();
    assert_eq!(pending.activation.state, "failed");
    assert_eq!(pending.audit, "pending");
    std::fs::write(
        temp.path().join(crate::config::audit::AUDIT_DIR_NAME),
        b"blocks audit directory creation",
    )
    .unwrap();

    let (supervisor, client) = OperatorRuleJobSupervisor::new(
        service,
        OperatorRuleJobConfig::default(),
        None,
        Arc::new(|_| {}),
    );
    client.recover().await.unwrap();
    let (shutdown, shutdown_rx) = oneshot::channel();
    let supervisor = tokio::spawn(supervisor.run(shutdown_rx));

    let observed = tokio::time::timeout(
        ASYNC_IO_WATCHDOG,
        client.wait_terminal(&actor(), &committed.operation_id),
    )
    .await
    .expect("a failed recovery attempt must not spin forever")
    .unwrap();
    assert_eq!(observed.activation.state, "failed");
    assert_eq!(observed.audit, "pending");
    assert!(observed
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.contains("audit")));

    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn shutdown_rejects_waiters_for_unstarted_recovery_jobs() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let (_, first) = offline_committed_request(&service, "shutdown-first");
    let (_, second) = offline_committed_request(&service, "shutdown-second");
    let (activation_tx, mut activation_rx) = mpsc::channel(2);
    let config = OperatorRuleJobConfig {
        concurrency: 1,
        ..OperatorRuleJobConfig::default()
    };
    let (supervisor, client) =
        OperatorRuleJobSupervisor::new(service, config, Some(activation_tx), Arc::new(|_| {}));
    client.recover().await.unwrap();
    let (shutdown, shutdown_rx) = oneshot::channel();
    let supervisor = tokio::spawn(supervisor.run(shutdown_rx));
    let active = tokio::time::timeout(ASYNC_IO_WATCHDOG, activation_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let abandoned = if active.operation_id == first.operation_id {
        second
    } else {
        first
    };
    let abandoned_key = JobKey {
        actor: actor().identity,
        request_id: abandoned.request_id.clone(),
    };
    let waiting_client = client.clone();
    let operation_id = abandoned.operation_id.clone();
    let waiting =
        tokio::spawn(async move { waiting_client.wait_terminal(&actor(), &operation_id).await });
    tokio::time::timeout(ASYNC_IO_WATCHDOG, async {
        loop {
            if client
                .inner
                .resumptions
                .lock()
                .unwrap()
                .get(&abandoned_key)
                .is_some_and(|waiters| !waiters.is_empty())
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    shutdown.send(()).unwrap();
    let error = tokio::time::timeout(ASYNC_IO_WATCHDOG, waiting)
        .await
        .expect("shutdown must release recovery waiters")
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::StorageUnavailable);
    active
        .completion
        .send(ActivationResult::Unknown {
            active: None,
            reason: "test shutdown".into(),
        })
        .unwrap();
    supervisor.await.unwrap();
}

#[tokio::test]
async fn cancelled_waiters_do_not_consume_per_job_capacity() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let (_, receipt) = offline_committed_request(&service, "cancelled-waiters");
    let config = OperatorRuleJobConfig {
        max_waiters_per_job: 1,
        ..OperatorRuleJobConfig::default()
    };
    let (_supervisor, client) =
        OperatorRuleJobSupervisor::new(service, config, None, Arc::new(|_| {}));
    client.inner.recovered.store(true, Ordering::Release);
    let key = JobKey {
        actor: actor().identity,
        request_id: receipt.request_id.clone(),
    };

    let (closed_prepared, prepared_receiver) = oneshot::channel();
    drop(prepared_receiver);
    client.inner.jobs.lock().unwrap().insert(
        key.clone(),
        JobRecord {
            plan_id: None,
            fingerprint: "plan".into(),
            expected_config_revision: "revision".into(),
            state: JobState::Queued,
            updated: Instant::now(),
            prepared_waiters: vec![closed_prepared],
            terminal_waiters: Vec::new(),
        },
    );
    let prepared = client
        .existing_submission(&key, "plan", Some("revision"))
        .unwrap();
    assert!(matches!(prepared, Some(ExistingSubmission::Wait(_))));
    drop(prepared);

    let (closed_terminal, terminal_receiver) = oneshot::channel();
    drop(terminal_receiver);
    client.inner.jobs.lock().unwrap().insert(
        key.clone(),
        JobRecord {
            plan_id: None,
            fingerprint: "plan".into(),
            expected_config_revision: "revision".into(),
            state: JobState::Prepared(receipt.clone()),
            updated: Instant::now(),
            prepared_waiters: Vec::new(),
            terminal_waiters: vec![closed_terminal],
        },
    );
    let terminal_client = client.clone();
    let terminal_operation = receipt.operation_id.clone();
    let terminal = tokio::spawn(async move {
        terminal_client
            .wait_terminal(&actor(), &terminal_operation)
            .await
    });
    tokio::time::timeout(ASYNC_IO_WATCHDOG, async {
        loop {
            if client
                .inner
                .jobs
                .lock()
                .unwrap()
                .get(&key)
                .is_some_and(|job| {
                    job.terminal_waiters.len() == 1 && !job.terminal_waiters[0].is_closed()
                })
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    client.inner.finished(&key, receipt.clone());
    assert_eq!(terminal.await.unwrap().unwrap(), receipt);
    client.inner.jobs.lock().unwrap().clear();

    let resumption_key = JobKey {
        actor: actor().identity,
        request_id: "cancelled-resumption".into(),
    };
    let (closed_resumption, resumption_receiver) = oneshot::channel();
    drop(resumption_receiver);
    client
        .inner
        .resumptions
        .lock()
        .unwrap()
        .insert(resumption_key.clone(), vec![closed_resumption]);
    let admission = client
        .inner
        .admit_resumption(resumption_key, &receipt)
        .unwrap();
    assert!(matches!(admission, ResumptionAdmission::Wait(_)));
}

#[tokio::test]
async fn terminal_replay_retries_audit_without_reactivating() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let (activation_tx, mut activation_rx) = mpsc::channel(1);
    let (supervisor, client) = OperatorRuleJobSupervisor::new(
        service.clone(),
        OperatorRuleJobConfig::default(),
        Some(activation_tx),
        Arc::new(|_| {}),
    );
    client.recover().await.unwrap();
    let (shutdown, shutdown_rx) = oneshot::channel();
    let supervisor = tokio::spawn(supervisor.run(shutdown_rx));
    let (request, _) = offline_committed_request(&service, "terminal-replay");

    let first_client = client.clone();
    let first_request = request.clone();
    let first = tokio::spawn(async move {
        first_client
            .replay_request(actor(), first_request, TransportLimits::IPC)
            .await
    });
    let activation = tokio::time::timeout(ASYNC_IO_WATCHDOG, activation_rx.recv())
        .await
        .unwrap()
        .unwrap();
    activation
        .completion
        .send(ActivationResult::Rejected {
            active: None,
            reason: "reload rejected".into(),
        })
        .unwrap();
    let terminal = first.await.unwrap().unwrap().unwrap();
    assert_eq!(terminal.activation.state, "failed");
    assert_eq!(terminal.audit, "recorded");

    let replayed = client
        .replay_request(actor(), request, TransportLimits::IPC)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replayed, terminal);
    assert!(matches!(
        activation_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn rest_apply_replay_resumes_pending_audit_without_reactivation() {
    let (temp, client, mut activation_rx, shutdown, supervisor) =
        fixture_with_activation(Arc::new(|_| {})).await;
    let plan = create_plan(&client, "rest-audit-retry").await;
    let audit_dir = temp.path().join(crate::config::audit::AUDIT_DIR_NAME);
    std::fs::write(&audit_dir, b"blocks audit directory creation").unwrap();

    let accepted = client
        .submit(
            actor(),
            plan.plan_id.clone(),
            plan.summary.plan_hash.clone(),
            "rest-audit-retry".into(),
        )
        .await
        .unwrap();
    let operation_id = match accepted {
        SubmitOutcome::Accepted { operation_id, .. } => operation_id,
        SubmitOutcome::Replay { .. } => panic!("first submission must be accepted"),
    };
    let activation = tokio::time::timeout(ASYNC_IO_WATCHDOG, activation_rx.recv())
        .await
        .unwrap()
        .unwrap();
    activation
        .completion
        .send(ActivationResult::Applied(ActivePolicyIdentity {
            daemon_instance_id: "d".repeat(32),
            config_revision: activation.expected_config_revision.clone(),
            operator_policy_hash: activation.expected_policy_hash.clone(),
            resolver_generation: 1,
        }))
        .unwrap();
    let pending = client.wait_terminal(&actor(), &operation_id).await.unwrap();
    assert_eq!(pending.activation.state, "applied");
    assert_eq!(pending.audit, "pending");

    std::fs::remove_file(&audit_dir).unwrap();
    let replayed = client
        .submit(
            actor(),
            plan.plan_id,
            plan.summary.plan_hash,
            "rest-audit-retry".into(),
        )
        .await
        .unwrap();
    let receipt = match replayed {
        SubmitOutcome::Replay { receipt, .. } => receipt,
        SubmitOutcome::Accepted { .. } => panic!("retry must reuse the durable operation"),
    };
    assert_eq!(receipt.operation_id, operation_id);
    assert_eq!(receipt.activation.state, "applied");
    assert_eq!(receipt.audit, "recorded");
    assert!(matches!(
        activation_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn dropping_submit_after_intent_does_not_cancel_the_job() {
    let (intent_tx, intent_rx) = std::sync::mpsc::channel::<Receipt>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let callback: DurableIntentCallback = Arc::new(move |receipt| {
        intent_tx.send(receipt.clone()).unwrap();
        release_rx.lock().unwrap().recv().unwrap();
    });
    let (temp, client, shutdown, supervisor) = fixture(callback).await;
    let plan = create_plan(&client, "disconnect").await;
    let submit_client = client.clone();
    let plan_id = plan.plan_id.clone();
    let plan_hash = plan.summary.plan_hash.clone();
    let submit = tokio::spawn(async move {
        submit_client
            .submit(actor(), plan_id, plan_hash, "disconnect".into())
            .await
    });
    let prepared = tokio::task::spawn_blocking(move || intent_rx.recv().unwrap())
        .await
        .unwrap();
    {
        let jobs = client.inner.jobs.lock().unwrap();
        let job = jobs
            .get(&JobKey {
                actor: actor().identity,
                request_id: "disconnect".into(),
            })
            .expect("durable intent must remain in the local registry");
        assert!(matches!(
            &job.state,
            JobState::Prepared(receipt) if receipt.operation_id == prepared.operation_id
        ));
    }
    let observed = tokio::time::timeout(
        Duration::from_secs(2),
        client.operation(&actor(), &prepared.operation_id),
    )
    .await
    .expect("prepared operation lookup must not wait for the configuration lock")
    .unwrap();
    assert_eq!(observed, prepared);
    submit.abort();
    release_tx.send(()).unwrap();

    let receipt = client
        .wait_terminal(&actor(), &prepared.operation_id)
        .await
        .unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    assert!(receipt.operator_policy_hash.is_some());
    assert_eq!(receipt.activation.state, "unknown");
    assert!(temp.path().join("packs/local.txt").exists());
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn retry_reuses_location_and_restart_reads_durable_state() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let plan = create_plan(&client, "replay").await;
    let plan_id = plan.plan_id.clone();
    let plan_hash = plan.summary.plan_hash.clone();
    let base_revision = plan.summary.base_config_revision.clone();
    let first = client
        .submit(actor(), plan_id.clone(), plan_hash.clone(), "replay".into())
        .await
        .unwrap();
    let (operation_id, location) = match first {
        SubmitOutcome::Accepted {
            operation_id,
            location,
            ..
        } => (operation_id, location),
        other => panic!("unexpected first outcome: {other:?}"),
    };
    let terminal = client.wait_terminal(&actor(), &operation_id).await.unwrap();
    assert_eq!(terminal.persistence, PersistenceState::Committed);
    let second = client
        .submit(actor(), plan_id.clone(), plan_hash.clone(), "replay".into())
        .await
        .unwrap();
    match second {
        SubmitOutcome::Replay {
            operation_id: replay_id,
            location: replay_location,
            ..
        } => {
            assert_eq!(replay_id, operation_id);
            assert_eq!(replay_location, location);
        }
        other => panic!("unexpected replay outcome: {other:?}"),
    }
    let _ = shutdown.send(());
    supervisor.await.unwrap();

    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let (restarted, restarted_client) = OperatorRuleJobSupervisor::new(
        service,
        OperatorRuleJobConfig::default(),
        None,
        Arc::new(|_| {}),
    );
    let recovery = restarted_client.recover().await.unwrap();
    assert!(matches!(recovery.state.as_str(), "clean" | "recovered"));
    let durable = restarted_client
        .operation(&actor(), &operation_id)
        .await
        .unwrap();
    assert_eq!(durable.persistence, PersistenceState::Committed);
    assert!(durable.operator_policy_hash.is_some());
    assert_eq!(durable.activation.state, "unknown");
    let restarted_replay = restarted_client
        .submit_with_precondition(
            actor(),
            plan_id.clone(),
            plan_hash.clone(),
            "replay".into(),
            base_revision.clone(),
        )
        .await
        .unwrap();
    assert!(matches!(
        restarted_replay,
        SubmitOutcome::Replay {
            ref operation_id,
            ref location,
            ..
        } if operation_id == &durable.operation_id
            && location == &operation_location(&durable.operation_id)
    ));
    let changed_hash = restarted_client
        .submit_with_precondition(
            actor(),
            plan_id.clone(),
            "0".repeat(64),
            "replay".into(),
            base_revision.clone(),
        )
        .await
        .unwrap_err();
    assert_eq!(changed_hash.code, ErrorCode::IdempotencyConflict);
    let changed_precondition = restarted_client
        .submit_with_precondition(actor(), plan_id, plan_hash, "replay".into(), "0".repeat(64))
        .await
        .unwrap_err();
    assert_eq!(changed_precondition.code, ErrorCode::IdempotencyConflict);
    assert_eq!(
        restarted_client
            .wait_terminal(&actor(), &operation_id)
            .await
            .unwrap(),
        durable
    );
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let handle = tokio::spawn(restarted.run(shutdown_rx));
    let _ = shutdown_tx.send(());
    handle.await.unwrap();
}

#[tokio::test]
async fn plan_registry_is_actor_scoped_and_bounded() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let config = OperatorRuleJobConfig {
        max_plans: 1,
        ..OperatorRuleJobConfig::default()
    };
    let (_supervisor, client) =
        OperatorRuleJobSupervisor::new(service, config, None, Arc::new(|_| {}));
    client.recover().await.unwrap();
    let plan = create_plan(&client, "one").await;
    let other = Actor {
        identity: "other".into(),
        origin: "test".into(),
    };
    assert_eq!(
        client
            .plan_impacts(&other, &plan.plan_id, PageRequest::default())
            .unwrap_err()
            .code,
        ErrorCode::PlanConflict
    );
    let revision = client
        .lists(PageRequest::default(), TransportLimits::REST)
        .await
        .unwrap()
        .config_revision;
    std::fs::write(temp.path().join("config.toml"), "not valid TOML").unwrap();
    let error = client
        .plan(
            actor(),
            BatchRequest {
                contract_version: 1,
                request_id: "two".into(),
                expected_config_revision: revision,
                operations: vec![crate::operator_rules::Operation::CreateList {
                    id: "other".into(),
                    display_name: String::new(),
                    description: String::new(),
                    into: None,
                }],
                expected_plan_hash: None,
            },
            PageRequest::default(),
            TransportLimits::REST,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::AdmissionRejected);
}

async fn submit_plan(
    client: &OperatorRuleJobClient,
    plan: &PreparedPlan,
    request_id: &str,
) -> Result<SubmitOutcome, OperatorRulesError> {
    client
        .submit(
            actor(),
            plan.plan_id.clone(),
            plan.summary.plan_hash.clone(),
            request_id.into(),
        )
        .await
}

fn stored_plans(client: &OperatorRuleJobClient) -> usize {
    client.inner.plans.lock().unwrap().len()
}

#[tokio::test]
async fn applied_plans_free_registry_slots() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let config = OperatorRuleJobConfig {
        max_plans: 2,
        ..OperatorRuleJobConfig::default()
    };
    let (supervisor, client) =
        OperatorRuleJobSupervisor::new(service, config, None, Arc::new(|_| {}));
    client.recover().await.unwrap();
    let (shutdown, shutdown_rx) = oneshot::channel();
    let supervisor = tokio::spawn(supervisor.run(shutdown_rx));
    for cycle in 0..5 {
        let request_id = format!("cycle-{cycle}");
        let plan = list_plan(&client, &request_id, &format!("list-{cycle}")).await;
        let SubmitOutcome::Accepted { operation_id, .. } =
            submit_plan(&client, &plan, &request_id).await.unwrap()
        else {
            panic!("cycle {cycle} must be accepted");
        };
        // The slot is free at the durable intent, before the commit.
        assert_eq!(stored_plans(&client), 0, "cycle {cycle}");
        assert_eq!(client.inner.plan_slots.available_permits(), 2);
        let receipt = client.wait_terminal(&actor(), &operation_id).await.unwrap();
        assert_eq!(receipt.persistence, PersistenceState::Committed);
    }
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn refused_before_intent_keeps_plan() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let plan = create_plan(&client, "stale").await;
    let config = temp.path().join("config.toml");
    std::fs::write(&config, format!("# edited\n{CONFIG}")).unwrap();
    let error = submit_plan(&client, &plan, "stale").await.unwrap_err();
    assert_eq!(error.code, ErrorCode::RevisionConflict, "{error:?}");
    assert_eq!(stored_plans(&client), 1);
    assert!(client.inner.jobs.lock().unwrap().is_empty());
    std::fs::write(&config, CONFIG).unwrap();
    let outcome = submit_plan(&client, &plan, "stale").await.unwrap();
    assert!(
        matches!(outcome, SubmitOutcome::Accepted { .. }),
        "{outcome:?}"
    );
    assert_eq!(stored_plans(&client), 0);
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn resubmit_after_apply_replays_receipt() {
    let (_temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let plan = create_plan(&client, "again").await;
    let SubmitOutcome::Accepted { operation_id, .. } =
        submit_plan(&client, &plan, "again").await.unwrap()
    else {
        panic!("the first submit must be accepted");
    };
    client.wait_terminal(&actor(), &operation_id).await.unwrap();
    // Neither the plan nor the job remains: only the durable receipt.
    client.inner.jobs.lock().unwrap().clear();
    assert_eq!(stored_plans(&client), 0);
    let SubmitOutcome::Replay {
        operation_id: replayed,
        ..
    } = submit_plan(&client, &plan, "again").await.unwrap()
    else {
        panic!("a resubmit after the apply must replay");
    };
    assert_eq!(replayed, operation_id);
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn impacts_after_apply_is_plan_conflict() {
    let (_temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let plan = create_plan(&client, "impacts").await;
    client
        .plan_impacts(&actor(), &plan.plan_id, PageRequest::default())
        .unwrap();
    submit_plan(&client, &plan, "impacts").await.unwrap();
    let error = client
        .plan_impacts(&actor(), &plan.plan_id, PageRequest::default())
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict);
    let error = client
        .stored_plan_summary(&actor(), &plan.plan_id)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict);
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

fn agent_request(
    client: &OperatorRuleJobClient,
    request_id: &str,
    operations: Vec<crate::operator_rules::Operation>,
) -> PolicyRequest {
    PolicyRequest {
        request_id: request_id.into(),
        expected_config_revision: client.inner.service.metadata().unwrap().config_revision,
        operations: operations
            .into_iter()
            .map(crate::policy_write::PolicyOp::CustomList)
            .collect(),
    }
}

fn create_list(id: &str) -> crate::operator_rules::Operation {
    crate::operator_rules::Operation::CreateList {
        id: id.into(),
        display_name: "Local".into(),
        description: String::new(),
        into: None,
    }
}

async fn stage_agent_plan(
    client: &OperatorRuleJobClient,
    credential_id: &str,
    request: PolicyRequest,
) -> PreparedAgentPlan {
    client
        .agent_plan(
            credential_id,
            request,
            TransportLimits::REST,
            |_: &PlanView<'_>| Tier::One,
        )
        .await
        .unwrap()
}

async fn apply_agent_plan(
    client: &OperatorRuleJobClient,
    credential_id: &str,
    plan: &PreparedAgentPlan,
) -> Result<SubmitOutcome, OperatorRulesError> {
    let rules = plan.plan.rules();
    client
        .agent_apply(
            credential_id,
            Level::Automatic,
            plan.plan_id.clone(),
            rules.plan_hash.clone(),
            rules.request.request_id.clone(),
            RepeatedPlan::of(&plan.plan),
            |_| Ok(()),
        )
        .await
}

/// A new supervisor on `client`'s service, as after a daemon restart.
async fn restarted(
    client: &OperatorRuleJobClient,
) -> (
    OperatorRuleJobClient,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let (supervisor, client) = OperatorRuleJobSupervisor::new(
        client.inner.service.clone(),
        OperatorRuleJobConfig::default(),
        None,
        Arc::new(|_| {}),
    );
    client.recover().await.unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    (
        client,
        shutdown_tx,
        tokio::spawn(supervisor.run(shutdown_rx)),
    )
}

#[tokio::test]
async fn stale_revision() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let request = agent_request(&client, "stale", vec![create_list("local")]);
    let plan = stage_agent_plan(&client, "cred-a", request).await;
    let config = temp.path().join("config.toml");
    let edited = format!("# edited\n{CONFIG}");
    std::fs::write(&config, &edited).unwrap();
    let error = apply_agent_plan(&client, "cred-a", &plan)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::RevisionConflict, "{error:?}");
    assert_eq!(std::fs::read_to_string(&config).unwrap(), edited);
    assert!(client.inner.jobs.lock().unwrap().is_empty());
    // A stale plan journals no intent.
    let audit = crate::cli::commands::audit::audit_log_path_for(&config);
    let log = std::fs::read_to_string(audit).unwrap_or_default();
    assert!(!log.contains("\"policy_journal\""), "{log}");
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn expired_plan() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let config = OperatorRuleJobConfig {
        plan_ttl: Duration::ZERO,
        ..OperatorRuleJobConfig::default()
    };
    let (supervisor, client) =
        OperatorRuleJobSupervisor::new(service, config, None, Arc::new(|_| {}));
    client.recover().await.unwrap();
    let (shutdown, shutdown_rx) = oneshot::channel();
    let supervisor = tokio::spawn(supervisor.run(shutdown_rx));
    let request = agent_request(&client, "late", vec![create_list("local")]);
    let plan = stage_agent_plan(&client, "cred-a", request).await;
    assert_eq!(client.agent_plan_count("cred-a"), 0);
    let error = apply_agent_plan(&client, "cred-a", &plan)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict);
    assert_eq!(error.message, "plan is unknown or expired");
    // The expired plan gave its slot back.
    assert_eq!(
        client.inner.agent_plan_slots.available_permits(),
        MAX_AGENT_PLANS
    );
    assert_eq!(
        std::fs::read_to_string(temp.path().join("config.toml")).unwrap(),
        CONFIG
    );
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

/// A drop does not check the plan's age: a plan past its life that no
/// call has purged yet is still found, and its slot frees.
#[tokio::test]
async fn agent_drop_frees_an_expired_plan_no_call_has_purged() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let config = OperatorRuleJobConfig {
        plan_ttl: Duration::ZERO,
        ..OperatorRuleJobConfig::default()
    };
    let (supervisor, client) =
        OperatorRuleJobSupervisor::new(service, config, None, Arc::new(|_| {}));
    client.recover().await.unwrap();
    let (shutdown, shutdown_rx) = oneshot::channel();
    let supervisor = tokio::spawn(supervisor.run(shutdown_rx));
    let request = agent_request(&client, "late", vec![create_list("local")]);
    let plan = stage_agent_plan(&client, "cred-a", request).await;
    assert!(client
        .inner
        .agent_plans
        .lock()
        .unwrap()
        .contains_key(&plan.plan_id));
    assert!(client.agent_drop("cred-a", &plan.plan_id));
    assert_eq!(
        client.inner.agent_plan_slots.available_permits(),
        MAX_AGENT_PLANS
    );
    assert!(!client.agent_drop("cred-a", &plan.plan_id));
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn operation_by_request_finds_only_the_own_actor_receipt() {
    let (_temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let request = agent_request(&client, "once", vec![create_list("local")]);
    let plan = stage_agent_plan(&client, "cred-a", request).await;
    let SubmitOutcome::Accepted { operation_id, .. } =
        apply_agent_plan(&client, "cred-a", &plan).await.unwrap()
    else {
        panic!("the apply must be accepted");
    };
    let actor = agent_actor("cred-a");
    client.wait_terminal(&actor, &operation_id).await.unwrap();
    let found = client
        .operation_by_request(&actor, "once")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.operation_id, operation_id);
    assert_eq!(
        found,
        client.operation(&actor, &operation_id).await.unwrap()
    );
    let other = client
        .operation_by_request(&agent_actor("cred-b"), "once")
        .await
        .unwrap();
    assert_eq!(other, None);
    let unknown = client
        .operation_by_request(&actor, "unknown")
        .await
        .unwrap();
    assert_eq!(unknown, None);
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

/// A lookup by request id refreshes the job's cached receipt, as a
/// lookup by operation id does, so a later wait reads the same state.
#[tokio::test]
async fn operation_by_request_refreshes_the_cached_receipt() {
    let (_temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let request = agent_request(&client, "once", vec![create_list("local")]);
    let plan = stage_agent_plan(&client, "cred-a", request).await;
    let SubmitOutcome::Accepted { operation_id, .. } =
        apply_agent_plan(&client, "cred-a", &plan).await.unwrap()
    else {
        panic!("the apply must be accepted");
    };
    let actor = agent_actor("cred-a");
    let terminal = client.wait_terminal(&actor, &operation_id).await.unwrap();
    let key = JobKey {
        actor: actor.identity.clone(),
        request_id: "once".into(),
    };
    let mut stale = terminal.clone();
    stale.activation.state = "pending".into();
    stale.activation.reload_outcome = Some("queued".into());
    client
        .inner
        .jobs
        .lock()
        .unwrap()
        .get_mut(&key)
        .unwrap()
        .state = JobState::Finished(stale.clone());
    let found = client
        .operation_by_request(&actor, "once")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(found, stale);
    assert_eq!(
        client.wait_terminal(&actor, &operation_id).await.unwrap(),
        found
    );
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn same_key_same_plan_replays() {
    let (_temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let request = agent_request(&client, "once", vec![create_list("local")]);
    let plan = stage_agent_plan(&client, "cred-a", request).await;
    let SubmitOutcome::Accepted { operation_id, .. } =
        apply_agent_plan(&client, "cred-a", &plan).await.unwrap()
    else {
        panic!("the first apply must be accepted");
    };
    let actor = agent_actor("cred-a");
    let receipt = client.wait_terminal(&actor, &operation_id).await.unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    // The agent origin maps to an audit origin, so the receipt settles.
    assert_eq!(receipt.audit, "recorded");
    let service = client.inner.service.clone();
    let (_, _, durable_plan_hash) = service
        .operation_by_request(&actor, "once")
        .unwrap()
        .unwrap();
    assert_eq!(
        durable_plan_hash.as_ref(),
        Some(&plan.plan.rules().plan_hash)
    );

    let _ = shutdown.send(());
    supervisor.await.unwrap();
    let (client, shutdown, supervisor) = restarted(&client).await;
    let SubmitOutcome::Replay {
        operation_id: replayed,
        ..
    } = apply_agent_plan(&client, "cred-a", &plan).await.unwrap()
    else {
        panic!("the same key with the same plan must replay");
    };
    assert_eq!(replayed, operation_id);
    // The engine itself replays the bound receipt and prepares nothing.
    let direct = policy_write::apply(&service, &actor, &plan.plan, TransportLimits::REST, |_| {
        panic!("a replay prepares nothing")
    })
    .unwrap();
    assert_eq!(direct.operation_id, operation_id);
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn same_key_other_plan_is_idempotency_conflict() {
    let (_temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let service = client.inner.service.clone();
    let actor = agent_actor("cred-a");
    let request = agent_request(&client, "key", vec![create_list("local")]);
    // The same operations at another tier: same plan hash, other binding.
    let tier_two = PolicyPlan::build(
        &service,
        &request,
        TransportLimits::REST,
        &|_: &PlanView<'_>| Tier::Two,
    )
    .unwrap();
    let plan = stage_agent_plan(&client, "cred-a", request).await;
    assert_eq!(tier_two.rules().plan_hash, plan.plan.rules().plan_hash);
    let SubmitOutcome::Accepted { operation_id, .. } =
        apply_agent_plan(&client, "cred-a", &plan).await.unwrap()
    else {
        panic!("the first apply must be accepted");
    };
    client.wait_terminal(&actor, &operation_id).await.unwrap();
    let error = policy_write::apply(&service, &actor, &tier_two, TransportLimits::REST, |_| {
        panic!("a conflict prepares nothing")
    })
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::IdempotencyConflict, "{error:?}");

    let other = agent_request(&client, "key", vec![create_list("other")]);
    let other = stage_agent_plan(&client, "cred-a", other).await;
    let error = apply_agent_plan(&client, "cred-a", &other)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::IdempotencyConflict, "{error:?}");

    // After a restart only the durable receipt knows the key.
    let _ = shutdown.send(());
    supervisor.await.unwrap();
    let (client, shutdown, supervisor) = restarted(&client).await;
    let other = agent_request(&client, "key", vec![create_list("other")]);
    let other = stage_agent_plan(&client, "cred-a", other).await;
    let error = apply_agent_plan(&client, "cred-a", &other)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::IdempotencyConflict, "{error:?}");
    assert!(service.show("other").is_err());
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn other_credential_sees_unknown_or_expired() {
    let (_temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let request = agent_request(&client, "mine", vec![create_list("local")]);
    let plan = stage_agent_plan(&client, "cred-a", request).await;
    let unknown = |error: OperatorRulesError| {
        assert_eq!(error.code, ErrorCode::PlanConflict, "{error:?}");
        assert_eq!(error.message, "plan is unknown or expired");
    };
    unknown(
        apply_agent_plan(&client, "cred-b", &plan)
            .await
            .unwrap_err(),
    );
    let rules = plan.plan.rules();
    unknown(
        client
            .submit(
                actor(),
                plan.plan_id.clone(),
                rules.plan_hash.clone(),
                "mine".into(),
            )
            .await
            .unwrap_err(),
    );
    let SubmitOutcome::Accepted { operation_id, .. } =
        apply_agent_plan(&client, "cred-a", &plan).await.unwrap()
    else {
        panic!("the owner's apply must be accepted");
    };
    client
        .wait_terminal(&agent_actor("cred-a"), &operation_id)
        .await
        .unwrap();
    // Receipts are per credential too.
    unknown(
        apply_agent_plan(&client, "cred-b", &plan)
            .await
            .unwrap_err(),
    );
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn apply_refuses_a_repetition_that_differs_from_the_plan() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let mount = crate::operator_rules::Operation::Mount {
        id: "local".into(),
        profile_id: "household".into(),
    };
    let request = agent_request(&client, "shown", vec![create_list("local"), mount]);
    let plan = stage_agent_plan(&client, "cred-a", request).await;
    let repeated = RepeatedPlan::of(&plan.plan);
    assert_eq!(
        repeated,
        RepeatedPlan {
            operations: vec![
                "custom list local: create".into(),
                "custom list local: mount on profile household".into(),
            ],
            affected_profiles: vec!["household".into()],
        }
    );
    let rules = plan.plan.rules();
    let apply = |repeated: RepeatedPlan| {
        client.agent_apply(
            "cred-a",
            Level::Automatic,
            plan.plan_id.clone(),
            rules.plan_hash.clone(),
            "shown".into(),
            repeated,
            |_| Ok(()),
        )
    };
    let mut fewer = repeated.clone();
    fewer.operations.pop();
    let mut other = repeated.clone();
    other.affected_profiles = vec!["kids".into()];
    for differs in [fewer, other] {
        let error = apply(differs).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::PlanConflict, "{error:?}");
    }
    assert!(client.inner.jobs.lock().unwrap().is_empty());
    assert_eq!(
        std::fs::read_to_string(temp.path().join("config.toml")).unwrap(),
        CONFIG
    );
    let SubmitOutcome::Accepted { operation_id, .. } = apply(repeated).await.unwrap() else {
        panic!("the exact repetition must be accepted");
    };
    client
        .wait_terminal(&agent_actor("cred-a"), &operation_id)
        .await
        .unwrap();
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn agent_apply_takes_a_tier_two_plan_and_records_the_level() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let request = agent_request(&client, "tier-2", vec![create_list("local")]);
    let plan = client
        .agent_plan(
            "cred-a",
            request,
            TransportLimits::REST,
            |_: &PlanView<'_>| Tier::Two,
        )
        .await
        .unwrap();
    let SubmitOutcome::Accepted { operation_id, .. } =
        apply_agent_plan(&client, "cred-a", &plan).await.unwrap()
    else {
        panic!("an Automatic credential applies a tier-2 plan");
    };
    let receipt = client
        .wait_terminal(&agent_actor("cred-a"), &operation_id)
        .await
        .unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    let config = std::fs::read_to_string(temp.path().join("config.toml")).unwrap();
    assert!(config.contains("[[custom_lists]]"), "{config}");
    let page = client.journal_page(None).await.unwrap();
    let entry = page
        .entries
        .iter()
        .find(|entry| entry.request_id == "tier-2");
    let entry = entry.unwrap_or_else(|| panic!("no tier-2 in {page:?}"));
    assert_eq!(entry.level.as_deref(), Some("automatic"), "{entry:?}");
    assert_eq!(entry.approved_by, None, "{entry:?}");
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

/// The barrier sits in the engine, not only in the tool list.
#[tokio::test]
async fn agent_apply_refuses_a_level_that_is_not_automatic() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let request = agent_request(&client, "one", vec![create_list("one")]);
    let plan = stage_agent_plan(&client, "cred-a", request).await;
    let rules = plan.plan.rules();
    for level in [Level::ReadOnly, Level::AskForApproval] {
        let error = client
            .agent_apply(
                "cred-a",
                level,
                plan.plan_id.clone(),
                rules.plan_hash.clone(),
                rules.request.request_id.clone(),
                RepeatedPlan::of(&plan.plan),
                |_| Ok(()),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidRequest, "{level:?}");
        assert!(error.message.starts_with("only an Automatic credential"));
    }
    assert!(client.inner.jobs.lock().unwrap().is_empty());
    assert_eq!(client.agent_plan_count("cred-a"), 1);
    assert_eq!(
        std::fs::read_to_string(temp.path().join("config.toml")).unwrap(),
        CONFIG
    );
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

/// What the classifier cannot judge waits for the operator: the stage
/// marks the plan, the agent apply refuses it, and a submit takes it.
#[tokio::test]
async fn a_held_plan_is_refused_to_the_agent_apply_and_taken_by_a_submit() {
    const WHY: &str = "a change the tiers do not model needs the operator";
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let request = agent_request(&client, "one", vec![create_list("one")]);
    let plan = stage_agent_plan(&client, "cred-a", request).await;
    assert_eq!(
        client.agent_stored("cred-a", &plan.plan_id),
        Some((Tier::One, None))
    );
    client.agent_hold("cred-b", &plan.plan_id, WHY);
    assert_eq!(client.agent_stored("cred-b", &plan.plan_id), None);
    assert_eq!(
        client.agent_stored("cred-a", &plan.plan_id),
        Some((Tier::One, None))
    );
    client.agent_hold("cred-a", &plan.plan_id, WHY);
    assert_eq!(
        client.agent_stored("cred-a", &plan.plan_id),
        Some((Tier::One, Some(WHY)))
    );
    let error = apply_agent_plan(&client, "cred-a", &plan)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidRequest, "{error:?}");
    assert_eq!(
        error.message,
        format!("this plan needs the operator: {WHY}. Send it with submit.")
    );
    assert!(client.inner.jobs.lock().unwrap().is_empty());
    let rules = plan.plan.rules();
    let repeated = RepeatedPlan::of(&plan.plan);
    let taken = client
        .agent_take("cred-a", &plan.plan_id, &rules.plan_hash, "one", &repeated)
        .unwrap();
    assert_eq!(taken, AgentPlan::Policy(plan.plan.clone()));
    assert_eq!(
        std::fs::read_to_string(temp.path().join("config.toml")).unwrap(),
        CONFIG
    );
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn agent_plan_count_skips_other_credentials_and_applied_plans() {
    let (_temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let staged = [("cred-a", "one"), ("cred-a", "two"), ("cred-b", "three")];
    let mut plans = vec![];
    for (credential, list) in staged {
        let request = agent_request(&client, list, vec![create_list(list)]);
        plans.push(stage_agent_plan(&client, credential, request).await);
    }
    assert_eq!(client.agent_plan_count("cred-a"), 2);
    assert_eq!(client.agent_plan_count("cred-b"), 1);
    assert_eq!(client.agent_plan_count("cred-c"), 0);
    let SubmitOutcome::Accepted { operation_id, .. } =
        apply_agent_plan(&client, "cred-a", &plans[0])
            .await
            .unwrap()
    else {
        panic!("the apply must be accepted");
    };
    client
        .wait_terminal(&agent_actor("cred-a"), &operation_id)
        .await
        .unwrap();
    assert_eq!(client.agent_plan_count("cred-a"), 1);
    assert_eq!(client.agent_plan_count("cred-b"), 1);
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn agent_take_removes_a_tier_two_plan_and_frees_its_slot() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let tier_two = client
        .agent_plan(
            "cred-a",
            agent_request(&client, "two", vec![create_list("two")]),
            TransportLimits::REST,
            |_: &PlanView<'_>| Tier::Two,
        )
        .await
        .unwrap();
    let _tier_one = stage_agent_plan(
        &client,
        "cred-a",
        agent_request(&client, "one", vec![create_list("one")]),
    )
    .await;
    let take = |credential: &str, plan: &PreparedAgentPlan, hash: &str, repeated| {
        let request_id = &plan.plan.rules().request.request_id;
        client.agent_take(credential, &plan.plan_id, hash, request_id, &repeated)
    };
    let (hash, repeated) = (
        &tier_two.plan.rules().plan_hash,
        RepeatedPlan::of(&tier_two.plan),
    );
    let refusals = [
        take("cred-b", &tier_two, hash, repeated.clone()),
        take("cred-a", &tier_two, "0", repeated.clone()),
        take(
            "cred-a",
            &tier_two,
            hash,
            RepeatedPlan {
                operations: vec![],
                affected_profiles: vec![],
            },
        ),
    ];
    let codes = refusals.map(|refusal| refusal.unwrap_err().code);
    assert_eq!(codes, [ErrorCode::PlanConflict; 3]);
    let other_request = client
        .agent_take("cred-a", &tier_two.plan_id, hash, "one", &repeated)
        .unwrap_err();
    assert_eq!(other_request.code, ErrorCode::IdempotencyConflict);
    assert_eq!(client.agent_plan_count("cred-a"), 2);
    let taken = take("cred-a", &tier_two, hash, repeated.clone()).unwrap();
    assert_eq!(taken, AgentPlan::Policy(tier_two.plan.clone()));
    assert_eq!(client.agent_plan_count("cred-a"), 1);
    assert_eq!(
        client.inner.agent_plan_slots.available_permits(),
        MAX_AGENT_PLANS - 1
    );
    let again = take("cred-a", &tier_two, hash, repeated).unwrap_err();
    assert_eq!(again.message, "plan is unknown or expired");
    let apply = apply_agent_plan(&client, "cred-a", &tier_two)
        .await
        .unwrap_err();
    assert_eq!(apply.message, "plan is unknown or expired");
    assert_eq!(
        std::fs::read_to_string(temp.path().join("config.toml")).unwrap(),
        CONFIG
    );
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

/// Ask for approval submits every plan, a tier-1 one too.
#[tokio::test]
async fn agent_take_accepts_a_tier_one_plan() {
    let (_temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let request = agent_request(&client, "one", vec![create_list("one")]);
    let plan = stage_agent_plan(&client, "cred-a", request).await;
    let rules = plan.plan.rules();
    let repeated = RepeatedPlan::of(&plan.plan);
    let taken = client
        .agent_take("cred-a", &plan.plan_id, &rules.plan_hash, "one", &repeated)
        .unwrap();
    assert_eq!(taken, AgentPlan::Policy(plan.plan.clone()));
    assert_eq!(client.agent_plan_count("cred-a"), 0);
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn agent_drop_frees_the_slot_of_its_own_credential_only() {
    let (_temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let plan = stage_agent_plan(
        &client,
        "cred-a",
        agent_request(&client, "one", vec![create_list("one")]),
    )
    .await;
    assert!(!client.agent_drop("cred-b", &plan.plan_id));
    assert!(!client.agent_drop("cred-a", "unknown"));
    assert_eq!(client.agent_plan_count("cred-a"), 1);
    assert!(client.agent_drop("cred-a", &plan.plan_id));
    assert_eq!(client.agent_plan_count("cred-a"), 0);
    assert_eq!(
        client.inner.agent_plan_slots.available_permits(),
        MAX_AGENT_PLANS
    );
    assert!(!client.agent_drop("cred-a", &plan.plan_id));
    let apply = apply_agent_plan(&client, "cred-a", &plan)
        .await
        .unwrap_err();
    assert_eq!(apply.message, "plan is unknown or expired");
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn agent_check_stores_nothing_and_matches_the_plan() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let operations = agent_request(&client, "check", vec![create_list("local")]).operations;
    let (tier, touched) = client
        .agent_check(
            "cred-a",
            operations.clone(),
            TransportLimits::REST,
            |_: &PlanView<'_>| Tier::Two,
        )
        .await
        .unwrap();
    assert_eq!(tier, Tier::Two);
    assert!(client.inner.agent_plans.lock().unwrap().is_empty());
    assert_eq!(
        client.inner.agent_plan_slots.available_permits(),
        MAX_AGENT_PLANS
    );
    let request = agent_request(&client, "plan", vec![create_list("local")]);
    let plan = stage_agent_plan(&client, "cred-a", request).await;
    assert_eq!(plan.plan.touched(), touched);
    assert_eq!(
        std::fs::read_to_string(temp.path().join("config.toml")).unwrap(),
        CONFIG
    );
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

/// The approval's credential, as `[[api.credentials]]` holds it.
const CREDENTIAL: &str = "\n[[api.credentials]]\nid = \"cred-a\"\n";

fn approved(plan: &PolicyPlan) -> ApprovedPlan {
    ApprovedPlan {
        request_id: plan.rules().request.request_id.clone(),
        operations: plan.operations().to_vec(),
        touched: plan.touched().to_string(),
        limits: TransportLimits::REST,
        approved_by: JournalApproval {
            uid: 1000,
            pid: None,
            login_uid: None,
            request_id: None,
        },
        level: "ask-for-approval",
    }
}

/// Stands in for the pending store's guard: the credential must still
/// be in the tree on disk.
fn credential_on_disk(loaded: &LoadedConfigV5) -> Result<(), OperatorRulesError> {
    let id = |entry: &toml::Table| entry.get("id").and_then(toml::Value::as_str) == Some("cred-a");
    if loaded.config.api.credentials.iter().any(id) {
        return Ok(());
    }
    Err(OperatorRulesError::new(
        ErrorCode::PlanConflict,
        "the credential is revoked",
    ))
}

async fn take_tier_two(
    client: &OperatorRuleJobClient,
    operations: Vec<crate::operator_rules::Operation>,
) -> PolicyPlan {
    let request = agent_request(client, "pending", operations);
    let plan = client
        .agent_plan(
            "cred-a",
            request,
            TransportLimits::REST,
            |_: &PlanView<'_>| Tier::Two,
        )
        .await
        .unwrap();
    let (hash, repeated) = (&plan.plan.rules().plan_hash, RepeatedPlan::of(&plan.plan));
    let taken = client.agent_take("cred-a", &plan.plan_id, hash, "pending", &repeated);
    let AgentPlan::Policy(plan) = taken.unwrap() else {
        panic!("a plan is taken as a plan");
    };
    plan
}

#[tokio::test]
async fn approved_plan_restages_once_and_records_the_approval() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let config = temp.path().join("config.toml");
    std::fs::write(&config, format!("{CONFIG}{CREDENTIAL}")).unwrap();
    let plan = take_tier_two(&client, vec![create_list("local")]).await;
    // The first staging writes another object, so the revision moves
    // before the lock and the plan restages once.
    let stagings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (count, path) = (stagings.clone(), config.clone());
    let classifier = move || {
        let first = count.fetch_add(1, Ordering::SeqCst) == 0;
        let path = path.clone();
        move |_: &PlanView<'_>| {
            if first {
                let master = std::fs::read_to_string(&path).unwrap();
                let kids = "\n[profiles.kids]\ndisplay_name = \"Kids\"\nlists = {}\n";
                std::fs::write(&path, format!("{master}{kids}")).unwrap();
            }
            Tier::Two
        }
    };
    let SubmitOutcome::Accepted { operation_id, .. } = client
        .agent_apply_approved(
            "cred-a",
            approved(&plan),
            classifier,
            credential_on_disk,
            |_: &PolicyPlan| Ok(()),
        )
        .await
        .unwrap()
    else {
        panic!("the approval must be accepted");
    };
    let receipt = client
        .wait_terminal(&agent_actor("cred-a"), &operation_id)
        .await
        .unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    assert!(receipt.changed);
    assert_eq!(stagings.load(Ordering::SeqCst), 2);
    let audit = crate::cli::commands::audit::audit_log_path_for(&config);
    let log = std::fs::read_to_string(audit).unwrap();
    assert!(log.contains("\"approved_by\":{\"uid\":1000}"), "{log}");
    assert!(log.contains("\"level\":\"ask-for-approval\""), "{log}");
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn approval_is_refused_after_a_revoke_on_disk_with_no_reload() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let config = temp.path().join("config.toml");
    std::fs::write(&config, format!("{CONFIG}{CREDENTIAL}")).unwrap();
    let plan = take_tier_two(&client, vec![create_list("local")]).await;
    // The revoke reaches the master file only: no reload runs.
    std::fs::write(&config, CONFIG).unwrap();
    let error = client
        .agent_apply_approved(
            "cred-a",
            approved(&plan),
            || |_: &PlanView<'_>| Tier::Two,
            credential_on_disk,
            |_: &PolicyPlan| Ok(()),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict, "{error:?}");
    assert_eq!(error.message, "the credential is revoked");
    assert_eq!(std::fs::read_to_string(&config).unwrap(), CONFIG);
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn approval_is_refused_when_a_touched_object_changed_or_at_tier_three() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let config = temp.path().join("config.toml");
    std::fs::write(&config, format!("{CONFIG}{CREDENTIAL}")).unwrap();
    let mount = crate::operator_rules::Operation::Mount {
        id: "local".into(),
        profile_id: "household".into(),
    };
    let plan = take_tier_two(&client, vec![create_list("local"), mount]).await;
    let frozen = std::fs::read_to_string(&config).unwrap();
    let renamed = frozen.replace("display_name = \"Household\"", "display_name = \"Home\"");
    assert_ne!(renamed, frozen);
    std::fs::write(&config, &renamed).unwrap();
    let error = client
        .agent_apply_approved(
            "cred-a",
            approved(&plan),
            || |_: &PlanView<'_>| Tier::Two,
            credential_on_disk,
            |_: &PolicyPlan| Ok(()),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict, "{error:?}");
    assert_eq!(
        error.message,
        "the objects this plan touches changed since it was submitted; plan again"
    );
    std::fs::write(&config, &frozen).unwrap();
    let error = client
        .agent_apply_approved(
            "cred-a",
            approved(&plan),
            || |_: &PlanView<'_>| Tier::Three,
            credential_on_disk,
            |_: &PolicyPlan| Ok(()),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict, "{error:?}");
    assert_eq!(
        error.message,
        "the plan now holds an operation that is not available through MCP"
    );
    assert_eq!(std::fs::read_to_string(&config).unwrap(), frozen);
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn the_approval_check_sees_the_restaged_plan_after_the_credential() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let config = temp.path().join("config.toml");
    std::fs::write(&config, format!("{CONFIG}{CREDENTIAL}")).unwrap();
    let plan = take_tier_two(&client, vec![create_list("local")]).await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let check = |seen: Arc<Mutex<Vec<PolicyPlan>>>| {
        move |plan: &PolicyPlan| {
            seen.lock().unwrap().push(plan.clone());
            Err(OperatorRulesError::new(
                ErrorCode::PlanConflict,
                "the effect changed",
            ))
        }
    };
    // A revoked credential refuses before the check runs.
    std::fs::write(&config, CONFIG).unwrap();
    let error = client
        .agent_apply_approved(
            "cred-a",
            approved(&plan),
            || |_: &PlanView<'_>| Tier::Two,
            credential_on_disk,
            check(seen.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(error.message, "the credential is revoked");
    assert!(seen.lock().unwrap().is_empty());
    // A refusing check commits nothing and journals no intent.
    std::fs::write(&config, format!("{CONFIG}{CREDENTIAL}")).unwrap();
    let error = client
        .agent_apply_approved(
            "cred-a",
            approved(&plan),
            || |_: &PlanView<'_>| Tier::Two,
            credential_on_disk,
            check(seen.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict, "{error:?}");
    assert_eq!(error.message, "the effect changed");
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].operations(), plan.operations());
    assert_eq!(seen[0].touched(), plan.touched());
    assert_eq!(
        std::fs::read_to_string(&config).unwrap(),
        format!("{CONFIG}{CREDENTIAL}")
    );
    assert!(client.inner.jobs.lock().unwrap().is_empty());
    let audit = crate::cli::commands::audit::audit_log_path_for(&config);
    let log = std::fs::read_to_string(audit).unwrap_or_default();
    assert!(!log.contains("\"policy_journal\""), "{log}");
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

/// A revoke that lands after the staging is still caught by the guard
/// under the config write lock.
#[tokio::test]
async fn an_approval_is_refused_when_the_guard_under_the_lock_refuses() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let config = temp.path().join("config.toml");
    std::fs::write(&config, format!("{CONFIG}{CREDENTIAL}")).unwrap();
    let plan = take_tier_two(&client, vec![create_list("local")]).await;
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = calls.clone();
    let guard = move |loaded: &LoadedConfigV5| {
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            return credential_on_disk(loaded);
        }
        Err(OperatorRulesError::new(
            ErrorCode::PlanConflict,
            "the credential is revoked",
        ))
    };
    let error = client
        .agent_apply_approved(
            "cred-a",
            approved(&plan),
            || |_: &PlanView<'_>| Tier::Two,
            guard,
            |_: &PolicyPlan| Ok(()),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict, "{error:?}");
    assert_eq!(error.message, "the credential is revoked");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        std::fs::read_to_string(&config).unwrap(),
        format!("{CONFIG}{CREDENTIAL}")
    );
    // The commit journals its intent before the lock, so the refusal
    // follows it: the journal reads the change as not applied.
    let page = client.journal_page(None).await.unwrap();
    let [entry] = page.entries.as_slice() else {
        panic!("{page:?}")
    };
    assert_eq!(entry.request_id, plan.rules().request.request_id);
    let reason = "plan_conflict: the credential is revoked".to_owned();
    let outcome = crate::config::journal::JournalOutcome::NotApplied { reason };
    assert_eq!(entry.outcome, outcome, "{page:?}");
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

/// An agent apply of a plan stored with no agent part, which only this
/// test can make, is refused before the commit: it writes nothing.
#[tokio::test]
async fn an_agent_apply_of_a_plan_with_no_agent_part_is_refused() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let request = BatchRequest {
        contract_version: 1,
        request_id: "plain".into(),
        expected_config_revision: client.inner.service.metadata().unwrap().config_revision,
        operations: vec![create_list("local")],
        expected_plan_hash: None,
    };
    let actor = agent_actor("cred-a");
    let plan = client
        .plan(
            actor.clone(),
            request,
            PageRequest::default(),
            TransportLimits::REST,
        )
        .await
        .unwrap();
    // The operator path keeps the plan apart; move it to the agent plans.
    let stored = client.inner.plans.lock().unwrap().remove(&plan.plan_id);
    let stored = stored.unwrap();
    assert!(stored.agent.is_none());
    let agent_plans = &client.inner.agent_plans;
    agent_plans
        .lock()
        .unwrap()
        .insert(plan.plan_id.clone(), stored);
    let repeated = RepeatedPlan {
        operations: Vec::new(),
        affected_profiles: Vec::new(),
    };
    let error = client
        .agent_apply(
            "cred-a",
            Level::Automatic,
            plan.plan_id.clone(),
            plan.summary.plan_hash.clone(),
            "plain".into(),
            repeated,
            |_| Ok(()),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict, "{error:?}");
    assert_eq!(error.message, "an agent apply needs a stored agent plan");
    let config = std::fs::read_to_string(temp.path().join("config.toml")).unwrap();
    assert_eq!(config, CONFIG);
    let receipt = client.operation_by_request(&actor, "plain").await.unwrap();
    assert!(receipt.is_none(), "{receipt:?}");
    let page = client.journal_page(None).await.unwrap();
    assert!(page.entries.is_empty(), "{page:?}");
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

/// A tier-1 agent apply has no approver, and its guard still runs once
/// per apply, under the config write lock: a guard that passes commits
/// with no approver in the journal, and one that refuses refuses the
/// commit after the intent.
#[tokio::test]
async fn a_tier_one_apply_is_refused_when_the_guard_under_the_lock_refuses() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let config = temp.path().join("config.toml");
    std::fs::write(&config, format!("{CONFIG}{CREDENTIAL}")).unwrap();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let locked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let guard = || {
        let (calls, locked, config) = (calls.clone(), locked.clone(), config.clone());
        move |loaded: &LoadedConfigV5| {
            // While the config write lock is held, no reader gets in.
            if write_lock::acquire_for_read_with_timeout(&config, Duration::from_millis(20))
                .is_err()
            {
                locked.fetch_add(1, Ordering::SeqCst);
            }
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                return credential_on_disk(loaded);
            }
            Err(OperatorRulesError::new(
                ErrorCode::PlanConflict,
                "the credential is revoked",
            ))
        }
    };
    let apply = |plan: &PreparedAgentPlan| {
        let rules = plan.plan.rules();
        client.agent_apply(
            "cred-a",
            Level::Automatic,
            plan.plan_id.clone(),
            rules.plan_hash.clone(),
            rules.request.request_id.clone(),
            RepeatedPlan::of(&plan.plan),
            guard(),
        )
    };

    let request = agent_request(&client, "first", vec![create_list("local")]);
    let first = stage_agent_plan(&client, "cred-a", request).await;
    let SubmitOutcome::Accepted { operation_id, .. } = apply(&first).await.unwrap() else {
        panic!("the first apply must be accepted");
    };
    let receipt = client
        .wait_terminal(&agent_actor("cred-a"), &operation_id)
        .await
        .unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    let committed = std::fs::read_to_string(&config).unwrap();

    let request = agent_request(&client, "second", vec![create_list("other")]);
    let second = stage_agent_plan(&client, "cred-a", request).await;
    let error = apply(&second).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict, "{error:?}");
    assert_eq!(error.message, "the credential is revoked");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(locked.load(Ordering::SeqCst), 2);
    assert_eq!(std::fs::read_to_string(&config).unwrap(), committed);
    let page = client.journal_page(None).await.unwrap();
    let entry = |id: &str| {
        let entry = page.entries.iter().find(|entry| entry.request_id == id);
        entry
            .unwrap_or_else(|| panic!("no {id} in {page:?}"))
            .clone()
    };
    assert_eq!(entry("first").approved_by, None);
    assert_eq!(entry("first").level.as_deref(), Some("automatic"));
    let reason = "plan_conflict: the credential is revoked".to_owned();
    let outcome = crate::config::journal::JournalOutcome::NotApplied { reason };
    assert_eq!(entry("second").outcome, outcome, "{page:?}");
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn tier_three_plan_is_refused_before_it_is_stored() {
    let (_temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let request = agent_request(&client, "tier-3", vec![create_list("local")]);
    let error = client
        .agent_plan(
            "cred-a",
            request,
            TransportLimits::REST,
            |_: &PlanView<'_>| Tier::Three,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidRequest, "{error:?}");
    assert_eq!(
        error.message,
        "this plan holds an operation that is not available through MCP"
    );
    assert!(client.inner.agent_plans.lock().unwrap().is_empty());
    assert_eq!(
        client.inner.agent_plan_slots.available_permits(),
        MAX_AGENT_PLANS
    );
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn plan_of_256_ops_fits_the_payload_limit() {
    let (_temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let operations = std::iter::once(create_list("local"))
        .chain(
            (1..256).map(|n| crate::operator_rules::Operation::AddDomainRule {
                id: "local".into(),
                domain: format!("d{n}.example"),
                action: crate::operator_rules::RuleAction::Deny,
            }),
        )
        .collect();
    let request = agent_request(&client, "big", operations);
    let plan = stage_agent_plan(&client, "cred-a", request).await;
    assert_eq!(plan.plan.operations().len(), 256);
    let SubmitOutcome::Accepted { operation_id, .. } =
        apply_agent_plan(&client, "cred-a", &plan).await.unwrap()
    else {
        panic!("a 256-operation plan must be accepted");
    };
    let receipt = client
        .wait_terminal(&agent_actor("cred-a"), &operation_id)
        .await
        .unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    assert_eq!(receipt.audit, "recorded");
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocking_admission_survives_handler_cancellation() {
    let slots = Arc::new(Semaphore::new(1));
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let worker_slots = slots.clone();
    let worker = tokio::spawn(async move {
        blocking(worker_slots, move || {
            let _ = entered_tx.send(());
            release_rx.recv().unwrap();
            Ok(())
        })
        .await
    });
    entered_rx.await.unwrap();
    worker.abort();

    let error = blocking(slots.clone(), || Ok(())).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::AdmissionRejected);

    release_tx.send(()).unwrap();
    tokio::time::timeout(ASYNC_IO_WATCHDOG, async {
        while slots.available_permits() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    blocking(slots, || Ok(())).await.unwrap();
}

#[tokio::test]
async fn operation_and_replay_refresh_an_uncertain_cache() {
    let (_temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let plan = create_plan(&client, "reconcile").await;
    let first = client
        .submit(
            actor(),
            plan.plan_id.clone(),
            plan.summary.plan_hash.clone(),
            "reconcile".into(),
        )
        .await
        .unwrap();
    let operation_id = match first {
        SubmitOutcome::Accepted { operation_id, .. } => operation_id,
        other => panic!("unexpected first outcome: {other:?}"),
    };
    let committed = client.wait_terminal(&actor(), &operation_id).await.unwrap();
    assert_eq!(committed.persistence, PersistenceState::Committed);
    let key = JobKey {
        actor: actor().identity,
        request_id: "reconcile".into(),
    };
    let poison_cache = || {
        let mut jobs = client.inner.jobs.lock().unwrap();
        let job = jobs.get_mut(&key).unwrap();
        let mut uncertain = committed.clone();
        uncertain.persistence = PersistenceState::DurabilityUncertain;
        job.state = JobState::Finished(uncertain);
    };

    poison_cache();
    let observed = client.operation(&actor(), &operation_id).await.unwrap();
    assert_eq!(observed.persistence, PersistenceState::Committed);

    poison_cache();
    let replay = client
        .submit(
            actor(),
            plan.plan_id,
            plan.summary.plan_hash,
            "reconcile".into(),
        )
        .await
        .unwrap();
    let SubmitOutcome::Replay { receipt, .. } = replay else {
        panic!("uncertain cache must resolve as a replay")
    };
    assert_eq!(receipt.persistence, PersistenceState::Committed);

    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn activation_result_is_durable_and_operation_reconciles_cached_receipt() {
    let (_temp, client, mut activation_rx, shutdown, supervisor) =
        fixture_with_activation(Arc::new(|_| {})).await;
    let plan = create_plan(&client, "activation-ack").await;
    let submitted = client
        .submit(
            actor(),
            plan.plan_id,
            plan.summary.plan_hash,
            "activation-ack".into(),
        )
        .await
        .unwrap();
    let operation_id = match submitted {
        SubmitOutcome::Accepted { operation_id, .. } => operation_id,
        other => panic!("unexpected submission outcome: {other:?}"),
    };
    let activation = tokio::time::timeout(ASYNC_IO_WATCHDOG, activation_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(activation.operation_id, operation_id);
    assert_eq!(activation.request_id, "activation-ack");
    assert_eq!(activation.actor, actor().identity);
    assert_eq!(activation.expected_config_revision.len(), 64);
    assert_eq!(activation.expected_policy_hash.len(), 64);
    let queued = client.operation(&actor(), &operation_id).await.unwrap();
    assert_eq!(queued.activation.state, "pending");
    assert_eq!(queued.activation.reload_outcome.as_deref(), Some("queued"));
    assert_eq!(
        queued.activation.correlation_id.as_deref(),
        Some(activation.correlation_id.as_str())
    );
    activation
        .completion
        .send(ActivationResult::Unknown {
            active: None,
            reason: "daemon stopped before publication could be observed".into(),
        })
        .unwrap();

    let terminal = client.wait_terminal(&actor(), &operation_id).await.unwrap();
    let durable_after_completion = client.operation(&actor(), &operation_id).await.unwrap();
    assert_eq!(
        durable_after_completion.activation.state, "unknown",
        "activation diagnostics: {:?}; cached terminal: {:?}",
        durable_after_completion.diagnostics, terminal
    );
    assert_eq!(terminal, durable_after_completion);
    assert_eq!(
        terminal.activation.reload_outcome.as_deref(),
        Some("unknown")
    );
    assert_eq!(terminal.audit, "recorded");

    let key = JobKey {
        actor: actor().identity,
        request_id: "activation-ack".into(),
    };
    {
        let mut jobs = client.inner.jobs.lock().unwrap();
        let job = jobs.get_mut(&key).unwrap();
        let mut stale = terminal.clone();
        stale.activation.state = "pending".into();
        stale.activation.reload_outcome = Some("queued".into());
        job.state = JobState::Finished(stale);
    }
    let observed = client.operation(&actor(), &operation_id).await.unwrap();
    assert_eq!(observed, terminal);

    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn stored_plan_freezes_the_originating_transport_limits() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let (_supervisor, client) = OperatorRuleJobSupervisor::new(
        service,
        OperatorRuleJobConfig::default(),
        None,
        Arc::new(|_| {}),
    );
    client.recover().await.unwrap();
    let limits = TransportLimits {
        default_page_size: 1,
        max_page_size: 1,
        ..TransportLimits::IPC
    };
    let revision = client
        .lists(PageRequest::default(), limits)
        .await
        .unwrap()
        .config_revision;
    let plan = client
        .plan(
            actor(),
            BatchRequest {
                contract_version: 1,
                request_id: "ipc-limits".into(),
                expected_config_revision: revision,
                operations: vec![
                    crate::operator_rules::Operation::CreateList {
                        id: "local".into(),
                        display_name: String::new(),
                        description: String::new(),
                        into: None,
                    },
                    crate::operator_rules::Operation::Mount {
                        id: "local".into(),
                        profile_id: "household".into(),
                    },
                ],
                expected_plan_hash: None,
            },
            PageRequest::default(),
            limits,
        )
        .await
        .unwrap();
    let error = client
        .plan_impacts(
            &actor(),
            &plan.plan_id,
            PageRequest {
                cursor: None,
                limit: Some(2),
            },
        )
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::TransportLimitExceeded);
}

#[tokio::test]
async fn queue_and_per_job_waiters_reject_excess_work() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let (intent_tx, intent_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let callback: DurableIntentCallback = Arc::new(move |_| {
        intent_tx.send(()).unwrap();
        release_rx.lock().unwrap().recv().unwrap();
    });
    let config = OperatorRuleJobConfig {
        queue_capacity: 1,
        concurrency: 1,
        max_waiters_per_job: 1,
        ..OperatorRuleJobConfig::default()
    };
    let (supervisor, client) = OperatorRuleJobSupervisor::new(service, config, None, callback);
    client.recover().await.unwrap();
    let first = create_plan(&client, "first").await;
    let second = create_plan(&client, "second").await;
    let third = create_plan(&client, "third").await;
    let first_client = client.clone();
    let first_id = first.plan_id.clone();
    let first_hash = first.summary.plan_hash.clone();
    let first_submit = tokio::spawn(async move {
        first_client
            .submit(actor(), first_id, first_hash, "first".into())
            .await
    });
    while client.inner.sender.capacity() != 0 {
        tokio::task::yield_now().await;
    }

    let duplicate = client
        .submit(
            actor(),
            first.plan_id.clone(),
            first.summary.plan_hash.clone(),
            "first".into(),
        )
        .await
        .unwrap_err();
    assert_eq!(duplicate.code, ErrorCode::AdmissionRejected);

    let (shutdown, shutdown_rx) = oneshot::channel();
    let supervisor = tokio::spawn(supervisor.run(shutdown_rx));
    tokio::task::spawn_blocking(move || intent_rx.recv().unwrap())
        .await
        .unwrap();

    let prepared_replay = client
        .submit(
            actor(),
            first.plan_id,
            first.summary.plan_hash,
            "first".into(),
        )
        .await
        .unwrap();
    assert!(matches!(prepared_replay, SubmitOutcome::Replay { .. }));

    let second_client = client.clone();
    let second_submit = tokio::spawn(async move {
        second_client
            .submit(
                actor(),
                second.plan_id,
                second.summary.plan_hash,
                "second".into(),
            )
            .await
    });
    while client.inner.sender.capacity() != 0 {
        tokio::task::yield_now().await;
    }
    let overflow = client
        .submit(
            actor(),
            third.plan_id,
            third.summary.plan_hash,
            "third".into(),
        )
        .await
        .unwrap_err();
    assert_eq!(overflow.code, ErrorCode::AdmissionRejected);

    release_tx.send(()).unwrap();
    assert!(matches!(
        first_submit.await.unwrap().unwrap(),
        SubmitOutcome::Accepted { .. }
    ));
    assert_eq!(
        second_submit.await.unwrap().unwrap_err().code,
        ErrorCode::RevisionConflict
    );
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_commit_steps_wait_for_blocking_slots() {
    // Busy reads hold every blocking slot while the transaction commits.
    let slots: Arc<std::sync::OnceLock<Arc<Semaphore>>> = Arc::default();
    let held: Arc<Mutex<Option<OwnedSemaphorePermit>>> = Arc::default();
    let (callback_slots, callback_held) = (slots.clone(), held.clone());
    let callback: DurableIntentCallback = Arc::new(move |_| {
        let slots = callback_slots.get().expect("slots are set before submit");
        let permits = slots.clone().try_acquire_many_owned(8).unwrap();
        *callback_held.lock().unwrap() = Some(permits);
    });
    let (_temp, client, mut activation_rx, shutdown, supervisor) =
        fixture_with_activation(callback).await;
    slots.set(client.inner.blocking_slots.clone()).unwrap();
    let plan = create_plan(&client, "busy-slots").await;
    let submitted = client
        .submit(
            actor(),
            plan.plan_id,
            plan.summary.plan_hash,
            "busy-slots".into(),
        )
        .await
        .unwrap();
    let SubmitOutcome::Accepted { operation_id, .. } = submitted else {
        panic!("first submission must be accepted");
    };
    let key = JobKey {
        actor: actor().identity,
        request_id: "busy-slots".into(),
    };
    tokio::time::timeout(ASYNC_IO_WATCHDOG, async {
        loop {
            if matches!(
                client.inner.jobs.lock().unwrap().get(&key).map(|job| &job.state),
                Some(JobState::Prepared(receipt))
                    if receipt.persistence == PersistenceState::Committed
            ) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    // run_job swallows a callback panic, so prove the callback held the slots.
    let permits = held
        .lock()
        .unwrap()
        .take()
        .expect("the durable-intent callback holds every blocking slot");
    assert_eq!(slots.get().unwrap().available_permits(), 0);
    drop(permits);

    let activation = tokio::time::timeout(ASYNC_IO_WATCHDOG, activation_rx.recv())
        .await
        .expect("the committed change must still be activated")
        .unwrap();
    activation
        .completion
        .send(ActivationResult::Applied(ActivePolicyIdentity {
            daemon_instance_id: "d".repeat(32),
            config_revision: activation.expected_config_revision.clone(),
            operator_policy_hash: activation.expected_policy_hash.clone(),
            resolver_generation: 1,
        }))
        .unwrap();
    let terminal = tokio::time::timeout(
        ASYNC_IO_WATCHDOG,
        client.wait_terminal(&actor(), &operation_id),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(terminal.activation.state, "applied");
    assert_eq!(terminal.audit, "recorded");
    assert!(
        !terminal
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.contains("could not be recorded")),
        "{:?}",
        terminal.diagnostics
    );

    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

/// An empty 0700 fence is a legacy journal: recovery refuses it.
async fn blocked_recovery(
    retry: Option<Duration>,
) -> (
    tempfile::TempDir,
    OperatorRuleJobSupervisor,
    OperatorRuleJobClient,
) {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("config.toml"), CONFIG).unwrap();
    let fence = temp
        .path()
        .join(crate::config::migration_journal::TXN_DIR_NAME);
    std::fs::create_dir(&fence).unwrap();
    std::fs::set_permissions(&fence, std::fs::Permissions::from_mode(0o700)).unwrap();
    let service = Arc::new(OperatorRulesService::new(temp.path().join("config.toml")));
    let (supervisor, client) = OperatorRuleJobSupervisor::new(
        service,
        OperatorRuleJobConfig {
            recovery_retry: retry,
            ..OperatorRuleJobConfig::default()
        },
        None,
        Arc::new(|_| {}),
    );
    assert!(!client.recovery_failed(), "no attempt has ended yet");
    assert!(client.recover().await.is_err());
    assert!(client.recovery_failed());
    (temp, supervisor, client)
}

async fn plan_error(client: &OperatorRuleJobClient) -> OperatorRulesError {
    client
        .plan(
            actor(),
            BatchRequest {
                contract_version: 1,
                request_id: "blocked".into(),
                expected_config_revision: "unknown".into(),
                operations: Vec::new(),
                expected_plan_hash: None,
            },
            PageRequest::default(),
            TransportLimits::REST,
        )
        .await
        .unwrap_err()
}

#[tokio::test]
async fn failed_recovery_is_retried_and_mutations_resume() {
    let (temp, supervisor, client) = blocked_recovery(Some(Duration::from_millis(10))).await;
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let handle = tokio::spawn(supervisor.run(shutdown_rx));
    let reads_failed = || {
        crate::health::read_inputs(
            None,
            &crate::filter::FilterEngine::new(),
            None,
            Some(&client),
            #[cfg(feature = "cluster")]
            None,
        )
        .operator_recovery_failed
    };
    assert!(reads_failed());

    let error = plan_error(&client).await;
    assert_eq!(error.code, ErrorCode::StorageUnavailable);
    assert!(
        error
            .message
            .contains("a legacy migration journal requires its own recovery path"),
        "{}",
        error.message
    );
    assert!(
        error.message.contains("retries it in the background"),
        "{}",
        error.message
    );

    std::fs::remove_dir(
        temp.path()
            .join(crate::config::migration_journal::TXN_DIR_NAME),
    )
    .unwrap();
    tokio::time::timeout(ASYNC_IO_WATCHDOG, async {
        while !client.inner.recovered.load(Ordering::Acquire) || reads_failed() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a background retry must recover once the fence is gone");
    let plan = create_plan(&client, "after-retry").await;
    client
        .submit(
            actor(),
            plan.plan_id,
            plan.summary.plan_hash,
            "after-retry".into(),
        )
        .await
        .unwrap();
    shutdown_tx.send(()).unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn recovery_flag_guard_clears_on_panic() {
    let (_temp, _supervisor, client) = blocked_recovery(Some(Duration::from_millis(10))).await;
    client
        .inner
        .recovery_in_flight
        .store(true, Ordering::Release);
    let in_flight = RecoveryInFlight(client.inner.clone());
    let task = tokio::spawn(async move {
        let _in_flight = in_flight;
        panic!("recover task panics");
    });
    assert!(task.await.unwrap_err().is_panic());
    assert!(!client.inner.recovery_in_flight.load(Ordering::Acquire));
}

#[tokio::test]
async fn safe_mode_recovery_error_says_restart() {
    let (_temp, _supervisor, client) = blocked_recovery(None).await;

    let error = plan_error(&client).await;
    assert!(
        error
            .message
            .contains("restart the daemon once the cause is fixed"),
        "{}",
        error.message
    );
}

/// Append intents of `actor` with no receipt behind them to the journal
/// of the fixture in `dir`.
fn append_intents(dir: &std::path::Path, actor: &str, request_ids: &[String]) {
    use crate::config::journal::{append_journal_intent, JournalIntent};
    let log = crate::cli::commands::audit::audit_log_path_for(&dir.join("config.toml"));
    let writer = crate::config::audit::AuditWriter::open(log).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for request_id in request_ids {
        let intent = JournalIntent {
            actor: actor.into(),
            request_id: request_id.clone(),
            credential_id: actor.strip_prefix(AGENT_IDENTITY_PREFIX).map(str::to_owned),
            tier: 1,
            approved_by: None,
            level: None,
            created_unix_seconds: now,
            operations: vec![format!("list.create {request_id}")],
            inverse: Vec::new(),
            payload_hash: "a".repeat(64),
        };
        append_journal_intent(&writer, &intent).unwrap();
    }
}

/// Plan and apply `create_list(id)` as `cred-a` and wait for its end.
async fn agent_create(client: &OperatorRuleJobClient, id: &str) -> Receipt {
    let request = agent_request(client, id, vec![create_list(id)]);
    let plan = stage_agent_plan(client, "cred-a", request).await;
    let SubmitOutcome::Accepted { operation_id, .. } =
        apply_agent_plan(client, "cred-a", &plan).await.unwrap()
    else {
        panic!("the first apply must be accepted");
    };
    client
        .wait_terminal(&agent_actor("cred-a"), &operation_id)
        .await
        .unwrap()
}

#[tokio::test]
async fn journal_page_reads_an_applied_change_and_an_intent_with_no_receipt() {
    use crate::config::journal::{JournalOutcome, JournalRestore};
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let receipt = agent_create(&client, "local").await;
    assert_eq!(receipt.audit, "recorded");
    // An apply that died after its intent and before its receipt.
    append_intents(temp.path(), "mcp:cred-a", &["lost".into()]);

    let page = client.journal_page(None).await.unwrap();
    assert!(page.next_cursor.is_none(), "{page:?}");
    assert_eq!(page.entries.len(), 2, "{page:?}");
    let entry = |id: &str| {
        page.entries
            .iter()
            .find(|entry| entry.request_id == id)
            .unwrap()
    };
    let applied = entry("local");
    assert_eq!(applied.actor, "mcp:cred-a");
    assert_eq!(applied.outcome, JournalOutcome::Applied);
    assert_eq!(applied.restore, JournalRestore::Restorable);
    assert!(!applied.audit_pending);
    assert_eq!(entry("lost").outcome, JournalOutcome::OutcomeUnknown);
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

/// Stage the restore of `cred-a`'s point `point` under `request_id`,
/// with a classifier that answers `tier`.
async fn stage_restore(
    client: &OperatorRuleJobClient,
    request_id: &str,
    point: &str,
    tier: Tier,
) -> PreparedAgentRestore {
    let request = RestoreRequest {
        request_id: request_id.into(),
        point: restore::RestorePoint {
            actor: agent_actor("cred-a").identity,
            request_id: point.into(),
        },
    };
    client
        .agent_restore("cred-a", request, move |_: &PlanView<'_>| tier)
        .await
        .unwrap()
}

async fn apply_restore(
    client: &OperatorRuleJobClient,
    restore: &PreparedAgentRestore,
    repeated: RepeatedPlan,
) -> Result<SubmitOutcome, OperatorRulesError> {
    let rules = restore.plan.rules();
    client
        .agent_apply(
            "cred-a",
            Level::Automatic,
            restore.plan_id.clone().unwrap(),
            rules.plan_hash.clone(),
            rules.request.request_id.clone(),
            repeated,
            |_| Ok(()),
        )
        .await
}

#[tokio::test]
async fn a_tier_one_agent_restore_is_kept_applies_once_and_replays() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    agent_create(&client, "local").await;
    let restore = stage_restore(&client, "undo", "local", Tier::One).await;
    assert!(restore.plan_id.is_some());
    assert_eq!(client.agent_plan_count("cred-a"), 1);
    let repeated = RepeatedPlan::of_restore(&restore.plan);
    assert_eq!(repeated.operations, ["restore point mcp:cred-a local"]);
    let other = RepeatedPlan {
        operations: vec!["create_list local".into()],
        ..repeated.clone()
    };
    let other = apply_restore(&client, &restore, other).await.unwrap_err();
    assert_eq!(other.code, ErrorCode::PlanConflict, "{other:?}");
    assert_eq!(client.agent_plan_count("cred-a"), 1);

    let SubmitOutcome::Accepted { operation_id, .. } =
        apply_restore(&client, &restore, repeated.clone())
            .await
            .unwrap()
    else {
        panic!("the first apply must be accepted");
    };
    let receipt = client
        .wait_terminal(&agent_actor("cred-a"), &operation_id)
        .await
        .unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    let config = || std::fs::read_to_string(temp.path().join("config.toml")).unwrap();
    assert_eq!(config(), CONFIG);
    let page = client.journal_page(None).await.unwrap();
    let intent = page.entries.iter().find(|entry| entry.request_id == "undo");
    assert_eq!(
        intent.map(|entry| entry.operations.clone()),
        Some(vec!["restore point mcp:cred-a local".to_owned()])
    );
    assert_eq!(intent.and_then(|entry| entry.approved_by.clone()), None);
    assert_eq!(client.agent_plan_count("cred-a"), 0);

    // The plan left the store: the job and then, after a restart, the
    // durable receipt replay it.
    let replayed = |outcome| match outcome {
        SubmitOutcome::Replay { operation_id, .. } => operation_id,
        other => panic!("the same apply must replay: {other:?}"),
    };
    let again = apply_restore(&client, &restore, repeated.clone()).await;
    assert_eq!(replayed(again.unwrap()), operation_id);
    let _ = shutdown.send(());
    supervisor.await.unwrap();
    let (client, shutdown, supervisor) = restarted(&client).await;
    let again = apply_restore(&client, &restore, repeated).await;
    assert_eq!(replayed(again.unwrap()), operation_id);
    assert_eq!(config(), CONFIG);
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn a_tier_two_agent_restore_is_kept_for_a_submit_and_a_tier_three_one_is_not() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    agent_create(&client, "local").await;
    let free = client.inner.agent_plan_slots.available_permits();
    let restore = stage_restore(&client, "undo", "local", Tier::Two).await;
    let plan_id = restore.plan_id.clone().unwrap();
    assert_eq!(client.agent_plan_count("cred-a"), 1);
    let repeated = RepeatedPlan::of_restore(&restore.plan);
    let hash = &restore.plan.rules().plan_hash;
    let taken = client
        .agent_take("cred-a", &plan_id, hash, "undo", &repeated)
        .unwrap();
    assert_eq!(taken, AgentPlan::Restore(restore.plan.clone()));
    assert_eq!(client.agent_plan_count("cred-a"), 0);
    assert_eq!(client.inner.agent_plan_slots.available_permits(), free);

    let restore = stage_restore(&client, "undo", "local", Tier::Three).await;
    assert_eq!(restore.plan_id, None);
    assert_eq!(restore.plan.tier(), Tier::Three);
    assert_eq!(client.agent_plan_count("cred-a"), 0);
    assert_eq!(client.inner.agent_plan_slots.available_permits(), free);

    // Another credential's point is refused before it takes a slot:
    // with every slot held, the refusal is still that one.
    let slots = client.inner.agent_plan_slots.clone();
    let held = slots.try_acquire_many_owned(free as u32).unwrap();
    let request = RestoreRequest {
        request_id: "undo".into(),
        point: restore.plan.point().clone(),
    };
    let refused = client
        .agent_restore("cred-b", request, |_: &PlanView<'_>| Tier::One)
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::InvalidRequest, "{refused:?}");
    assert_eq!(
        refused.message,
        "an agent restores only its own changes; this point is another credential's"
    );
    drop(held);
    assert_eq!(client.inner.agent_plan_slots.available_permits(), free);
    assert!(std::fs::read_to_string(temp.path().join("config.toml"))
        .unwrap()
        .contains("[[custom_lists]]"));
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

/// A profile no restore of a list create touches.
const KIDS: &str = "\n[profiles.kids]\ndisplay_name = \"Kids\"\nlists = {}\n";

/// `cred-a` on disk, its point `local`, a list create, and the restore
/// `undo` of that point at tier 2, which is kept for a submit.
async fn tier_two_restore(client: &OperatorRuleJobClient, config: &std::path::Path) -> RestorePlan {
    std::fs::write(config, format!("{CONFIG}{CREDENTIAL}")).unwrap();
    agent_create(client, "local").await;
    let restore = stage_restore(client, "undo", "local", Tier::Two).await;
    assert!(restore.plan_id.is_some());
    restore.plan
}

fn approved_restore() -> ApprovedRestore {
    ApprovedRestore {
        request_id: "undo".into(),
        point: restore::RestorePoint {
            actor: agent_actor("cred-a").identity,
            request_id: "local".into(),
        },
        approved_by: JournalApproval {
            uid: 1000,
            pid: None,
            login_uid: None,
            request_id: None,
        },
        level: "ask-for-approval",
    }
}

/// The journal entries of the restore `undo`.
async fn undo_entries(client: &OperatorRuleJobClient) -> Vec<crate::config::journal::JournalEntry> {
    let page = client.journal_page(None).await.unwrap();
    let undo = page
        .entries
        .into_iter()
        .filter(|entry| entry.request_id == "undo");
    undo.collect()
}

#[tokio::test]
async fn a_tier_two_restore_shows_the_same_after_an_unrelated_write_only() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let config = temp.path().join("config.toml");
    let frozen = tier_two_restore(&client, &config).await;
    let agent = AgentPlan::Restore(frozen.clone());
    assert_eq!(agent.tier(), Tier::Two);
    assert_eq!(agent.rules(), frozen.rules());
    assert!(frozen.byte_exact());
    assert!(frozen.conflicts().is_empty());

    // An unrelated write moves the hash and byte-exactness only.
    let master = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, format!("{master}{KIDS}")).unwrap();
    let rebuilt = stage_restore(&client, "undo", "local", Tier::Two)
        .await
        .plan;
    assert_ne!(rebuilt.rules().plan_hash, frozen.rules().plan_hash);
    assert!(!rebuilt.byte_exact());
    assert!(frozen.shows_same(&rebuilt));
    assert!(rebuilt.shows_same(&frozen));

    let tier_three = stage_restore(&client, "undo", "local", Tier::Three)
        .await
        .plan;
    assert!(!frozen.shows_same(&tier_three));
    // A later change to the list the point created is a conflict.
    let master = std::fs::read_to_string(&config).unwrap();
    let renamed = master.replace("display_name = \"Local\"", "display_name = \"Mine\"");
    assert_ne!(renamed, master);
    std::fs::write(&config, renamed).unwrap();
    let conflict = stage_restore(&client, "undo", "local", Tier::Two)
        .await
        .plan;
    assert!(!conflict.conflicts().is_empty());
    assert!(!frozen.shows_same(&conflict));
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn an_approved_restore_builds_again_and_records_its_approver() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let config = temp.path().join("config.toml");
    tier_two_restore(&client, &config).await;
    // The first build writes an unrelated object, so the revision moves
    // before the lock and the restore builds again.
    let builds = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (count, path) = (builds.clone(), config.clone());
    let classifier = move || {
        let first = count.fetch_add(1, Ordering::SeqCst) == 0;
        let path = path.clone();
        move |_: &PlanView<'_>| {
            if first {
                let master = std::fs::read_to_string(&path).unwrap();
                std::fs::write(&path, format!("{master}{KIDS}")).unwrap();
            }
            Tier::Two
        }
    };
    let SubmitOutcome::Accepted { operation_id, .. } = client
        .agent_apply_approved_restore(
            "cred-a",
            approved_restore(),
            classifier,
            credential_on_disk,
            |_: &RestorePlan| Ok(()),
        )
        .await
        .unwrap()
    else {
        panic!("the approval must be accepted");
    };
    let receipt = client
        .wait_terminal(&agent_actor("cred-a"), &operation_id)
        .await
        .unwrap();
    assert_eq!(receipt.persistence, PersistenceState::Committed);
    assert!(receipt.changed);
    assert_eq!(builds.load(Ordering::SeqCst), 2);
    let master = std::fs::read_to_string(&config).unwrap();
    assert!(!master.contains("[[custom_lists]]"), "{master}");
    assert!(master.contains("[profiles.kids]"), "{master}");
    assert!(master.contains("id = \"cred-a\""), "{master}");
    // The stale first try journaled nothing: one entry, applied.
    let entries = undo_entries(&client).await;
    let [entry] = entries.as_slice() else {
        panic!("one entry: {entries:?}");
    };
    let applied = crate::config::journal::JournalOutcome::Applied;
    assert_eq!(entry.outcome, applied, "{entry:?}");
    let approver = entry.approved_by.as_ref().map(|approver| approver.uid);
    assert_eq!(approver, Some(1000), "{entry:?}");
    assert_eq!(
        entry.level.as_deref(),
        Some("ask-for-approval"),
        "{entry:?}"
    );
    let audit = crate::cli::commands::audit::audit_log_path_for(&config);
    let log = std::fs::read_to_string(audit).unwrap();
    assert!(log.contains("\"approved_by\":{\"uid\":1000}"), "{log}");
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn an_approved_restore_is_refused_after_a_revoke_on_disk() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let config = temp.path().join("config.toml");
    tier_two_restore(&client, &config).await;
    let held = std::fs::read_to_string(&config).unwrap();
    let revoked = held.replace("[[api.credentials]]\nid = \"cred-a\"\n", "");
    assert_ne!(revoked, held);
    // The revoke reaches the master file only: no reload runs. The
    // guard refuses before the check runs and before any intent.
    std::fs::write(&config, &revoked).unwrap();
    let checked = |_: &RestorePlan| -> Result<(), OperatorRulesError> {
        Err(OperatorRulesError::new(
            ErrorCode::PlanConflict,
            "the check ran",
        ))
    };
    let error = client
        .agent_apply_approved_restore(
            "cred-a",
            approved_restore(),
            || |_: &PlanView<'_>| Tier::Two,
            credential_on_disk,
            checked,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict, "{error:?}");
    assert_eq!(error.message, "the credential is revoked");
    assert_eq!(std::fs::read_to_string(&config).unwrap(), revoked);
    assert!(undo_entries(&client).await.is_empty());

    // A revoke after the build is caught by the guard under the write
    // lock, after the intent, which names the approver.
    std::fs::write(&config, &held).unwrap();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = calls.clone();
    let guard = move |loaded: &LoadedConfigV5| {
        if count.fetch_add(1, Ordering::SeqCst) == 0 {
            return credential_on_disk(loaded);
        }
        Err(OperatorRulesError::new(
            ErrorCode::PlanConflict,
            "the credential is revoked",
        ))
    };
    let error = client
        .agent_apply_approved_restore(
            "cred-a",
            approved_restore(),
            || |_: &PlanView<'_>| Tier::Two,
            guard,
            |_: &RestorePlan| Ok(()),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict, "{error:?}");
    assert_eq!(error.message, "the credential is revoked");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(std::fs::read_to_string(&config).unwrap(), held);
    let entries = undo_entries(&client).await;
    let [entry] = entries.as_slice() else {
        panic!("one entry: {entries:?}");
    };
    let reason = "plan_conflict: the credential is revoked".to_owned();
    let outcome = crate::config::journal::JournalOutcome::NotApplied { reason };
    assert_eq!(entry.outcome, outcome, "{entry:?}");
    let audit = crate::cli::commands::audit::audit_log_path_for(&config);
    let log = std::fs::read_to_string(audit).unwrap();
    assert!(log.contains("\"approved_by\":{\"uid\":1000}"), "{log}");
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn a_restore_check_refusal_commits_nothing() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let config = temp.path().join("config.toml");
    let frozen = tier_two_restore(&client, &config).await;
    let held = std::fs::read_to_string(&config).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    let check = move |plan: &RestorePlan| {
        record.lock().unwrap().push(plan.clone());
        Err(OperatorRulesError::new(
            ErrorCode::PlanConflict,
            "the restore changed",
        ))
    };
    let error = client
        .agent_apply_approved_restore(
            "cred-a",
            approved_restore(),
            || |_: &PlanView<'_>| Tier::Two,
            credential_on_disk,
            check,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict, "{error:?}");
    assert_eq!(error.message, "the restore changed");
    let seen = seen.lock().unwrap().clone();
    let [rebuilt] = seen.as_slice() else {
        panic!("the check runs once: {seen:?}");
    };
    assert!(rebuilt.shows_same(&frozen));
    assert_eq!(std::fs::read_to_string(&config).unwrap(), held);
    let jobs = client
        .inner
        .jobs
        .lock()
        .unwrap()
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    assert!(jobs.iter().all(|key| key.request_id != "undo"), "{jobs:?}");
    assert!(undo_entries(&client).await.is_empty());
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn an_approved_restore_of_another_credentials_point_is_refused() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let config = temp.path().join("config.toml");
    tier_two_restore(&client, &config).await;
    let held = std::fs::read_to_string(&config).unwrap();
    let mut approved = approved_restore();
    approved.point.actor = agent_actor("cred-b").identity;
    let error = client
        .agent_apply_approved_restore(
            "cred-a",
            approved,
            || |_: &PlanView<'_>| Tier::Two,
            credential_on_disk,
            |_: &RestorePlan| Ok(()),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidRequest, "{error:?}");
    assert_eq!(
        error.message,
        "an agent restores only its own changes; this point is another credential's"
    );
    assert_eq!(std::fs::read_to_string(&config).unwrap(), held);
    assert!(undo_entries(&client).await.is_empty());
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn an_approved_restore_that_is_now_tier_three_is_refused() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let config = temp.path().join("config.toml");
    tier_two_restore(&client, &config).await;
    let held = std::fs::read_to_string(&config).unwrap();
    let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = checks.clone();
    let check = move |_: &RestorePlan| {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let error = client
        .agent_apply_approved_restore(
            "cred-a",
            approved_restore(),
            || |_: &PlanView<'_>| Tier::Three,
            credential_on_disk,
            check,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PlanConflict, "{error:?}");
    assert_eq!(
        error.message,
        "the restore now holds a change that is not available through MCP"
    );
    assert_eq!(checks.load(Ordering::SeqCst), 0);
    assert_eq!(std::fs::read_to_string(&config).unwrap(), held);
    assert!(undo_entries(&client).await.is_empty());
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn journal_reads_waiting_for_the_lock_leave_the_blocking_slots_free() {
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    agent_create(&client, "local").await;
    // A reader holds the config: a journal read, which takes the write
    // lock, waits; a plan or a show, which reads, does not.
    let held = write_lock::acquire_for_read(&temp.path().join("config.toml")).unwrap();
    let slots = client.inner.config.blocking_concurrency;
    let reads: Vec<_> = (0..slots + 2)
        .map(|_| {
            let client = client.clone();
            tokio::spawn(async move { client.journal_page(None).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        reads.iter().all(|read| !read.is_finished()),
        "the reads wait"
    );
    assert_eq!(client.inner.blocking_slots.available_permits(), slots);
    list_plan(&client, "during-reads", "other").await;
    client.list("local".into()).await.unwrap();

    drop(held);
    for read in reads {
        tokio::time::timeout(ASYNC_IO_WATCHDOG, read)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn journal_page_pages_through_its_next_cursor() {
    use crate::config::journal::MAX_JOURNAL_PAGE_ENTRIES;
    let (temp, client, shutdown, supervisor) = fixture(Arc::new(|_| {})).await;
    let ids: Vec<String> = (0..MAX_JOURNAL_PAGE_ENTRIES + 10)
        .map(|i| format!("r{i:03}"))
        .collect();
    append_intents(temp.path(), "mcp:cred-a", &ids);

    let first = client.journal_page(None).await.unwrap();
    let cursor = first
        .next_cursor
        .clone()
        .expect("a full page names the next");
    let second = client.journal_page(Some(cursor)).await.unwrap();
    assert!(second.next_cursor.is_none(), "{second:?}");
    let mut seen: Vec<_> = first
        .entries
        .iter()
        .chain(&second.entries)
        .map(|entry| entry.request_id.clone())
        .collect();
    assert_eq!(seen.len(), ids.len());
    seen.sort();
    assert_eq!(seen, ids);
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

#[tokio::test]
async fn journal_page_shows_a_pending_audit_from_the_live_receipt() {
    use crate::config::journal::JournalOutcome;
    let audit_dir = Arc::new(std::sync::OnceLock::<std::path::PathBuf>::new());
    let blocked = audit_dir.clone();
    // The intent line is written by now, so only the receipt's line fails.
    let callback: DurableIntentCallback = Arc::new(move |_| {
        let dir = blocked.get().unwrap();
        std::fs::rename(dir, dir.with_extension("aside")).unwrap();
        std::fs::write(dir, b"blocks the audit line").unwrap();
    });
    let (temp, client, shutdown, supervisor) = fixture(callback).await;
    let dir = temp.path().join(crate::config::audit::AUDIT_DIR_NAME);
    audit_dir.set(dir.clone()).unwrap();
    let receipt = agent_create(&client, "local").await;
    assert_eq!(receipt.audit, "pending");
    std::fs::remove_file(&dir).unwrap();
    std::fs::rename(dir.with_extension("aside"), &dir).unwrap();

    let page = client.journal_page(None).await.unwrap();
    let [entry] = page.entries.as_slice() else {
        panic!("one entry: {page:?}");
    };
    assert!(entry.audit_pending);
    assert_eq!(entry.outcome, JournalOutcome::Applied);
    let _ = shutdown.send(());
    supervisor.await.unwrap();
}

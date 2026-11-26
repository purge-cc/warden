use std::path::Path;
use std::sync::Arc;

use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use super::*;
use crate::ipc::protocol::{AgentAccessStatus, AgentCredentialStatus};
use crate::mcp::notices::NoticeKind;
use crate::tui::app::{App, DaemonStatus};
use crate::tui::ipc_poller::IpcPoller;
use crate::tui::jobs::{ReadReason, ReadRequest, ReadResource, ReadScheduler, ReadValue};
use crate::tui::reads;

pub(crate) fn credential(name: &str) -> AgentCredentialStatus {
    AgentCredentialStatus {
        name: name.into(),
        id: "aaaaaaaaaaaa".into(),
        level: "read-only".into(),
        logs: false,
        expires: None,
        expired: false,
        expires_in_days: None,
        last_used: None,
        peer: None,
        client_name: None,
        client_version: None,
    }
}

/// RFC 3339 for `seconds` before `now`.
pub(crate) fn ago(now: OffsetDateTime, seconds: i64) -> String {
    (now - Duration::seconds(seconds)).format(&Rfc3339).unwrap()
}

pub(crate) fn notice(kind: NoticeKind, seq: u64, at: &str, name: &str) -> NoticeLine {
    NoticeLine {
        seq,
        at: at.into(),
        credential_name: name.into(),
        text: kind.text().into(),
    }
}

/// An app whose daemon reports `access` and whose last `AgentPending` read
/// returned these plans and notices.
pub(crate) fn app_with(
    access: AgentAccessStatus,
    plans: Vec<PendingPlan>,
    notices: Vec<NoticeLine>,
) -> App {
    let mut app = App::new();
    app.daemon_status = Some(status(Some(access)));
    app.agent.page = Some(AgentPendingPage { plans, notices });
    app
}

pub(crate) fn access_status() -> AgentAccessStatus {
    AgentAccessStatus {
        enabled: true,
        listen: "127.0.0.1:8443".into(),
        url: "https://127.0.0.1:8443/mcp".into(),
        tls: "generated".into(),
        fingerprint: None,
        cert_not_after_unix: None,
        cert_error: None,
        serving: Some(true),
        read_only: false,
        allow_from: Vec::new(),
        credentials: Vec::new(),
        disabled: Vec::new(),
        usage_as_of: None,
    }
}

pub(crate) fn plan(id: &str) -> PendingPlan {
    PendingPlan {
        id: id.into(),
        plan_hash: "h".repeat(8),
        credential_name: "helper".into(),
        credential_id: "cred-1".into(),
        submitted: "2026-11-13T11:00:00Z".into(),
        expires: "2026-11-13T12:00:00Z".into(),
        lines: vec!["Add a rule".into()],
        summary: "Add a rule".into(),
        more: 0,
    }
}

fn page(plans: Vec<PendingPlan>) -> AgentPendingPage {
    AgentPendingPage {
        plans,
        notices: Vec::new(),
    }
}

fn status(agent_access: Option<AgentAccessStatus>) -> DaemonStatus {
    DaemonStatus {
        agent_access,
        ..Default::default()
    }
}

fn app() -> App {
    let mut app = App::new();
    app.read_jobs = Some(ReadScheduler::new(Arc::new(IpcPoller::new(Path::new(
        "unused.sock",
    )))));
    app
}

/// Run one read to its end the way the event loop does.
fn finish(app: &mut App, request: ReadRequest, result: Result<ReadValue, String>) {
    let jobs = app.read_jobs.as_mut().unwrap();
    jobs.request(request, ReadReason::Explicit);
    let task = jobs
        .take_ready()
        .into_iter()
        .next()
        .expect("the request is ready");
    reads::apply(app, task.complete_for_test(result));
}

fn ready_resources(app: &mut App) -> Vec<ReadResource> {
    app.read_jobs
        .as_mut()
        .unwrap()
        .take_ready()
        .iter()
        .map(|task| task.resource())
        .collect()
}

#[test]
fn heartbeat_reads_pending_only_when_the_daemon_reports_agent_access() {
    let mut app = app();
    reads::request_heartbeat(&mut app, ReadReason::Automatic);
    assert!(!ready_resources(&mut app).contains(&ReadResource::AgentPending));

    let mut app = self::app();
    app.daemon_status = Some(status(None));
    reads::request_heartbeat(&mut app, ReadReason::Automatic);
    assert!(!ready_resources(&mut app).contains(&ReadResource::AgentPending));

    let mut app = self::app();
    app.daemon_status = Some(status(Some(access_status())));
    reads::request_heartbeat(&mut app, ReadReason::Automatic);
    assert!(ready_resources(&mut app).contains(&ReadResource::AgentPending));
}

#[test]
fn a_pending_reply_fills_the_agent_state_and_a_failure_clears_it() {
    let mut app = app();
    let reply = page(vec![plan("p1")]);
    finish(
        &mut app,
        ReadRequest::AgentPending,
        Ok(ReadValue::AgentPending(Box::new(reply.clone()))),
    );
    assert_eq!(app.agent.page, Some(reply));

    let refusal =
        "this node is a cluster secondary; approve plans on the primary at https://p:8443";
    finish(&mut app, ReadRequest::AgentPending, Err(refusal.into()));
    assert_eq!(app.agent.page, None);
    assert_eq!(
        app.read_jobs
            .as_ref()
            .unwrap()
            .error(ReadResource::AgentPending),
        Some(refusal)
    );
    assert!(app.last_status.is_none(), "a refusal raises no poll toast");
}

#[test]
fn a_status_without_agent_access_drops_the_agent_state() {
    let mut app = app();
    app.daemon_status = Some(status(Some(access_status())));
    app.agent.page = Some(page(vec![plan("p1")]));
    let jobs = app.read_jobs.as_mut().unwrap();
    jobs.request(ReadRequest::Status, ReadReason::Explicit);
    let status_task = jobs.take_ready().pop().unwrap();
    // A queued read must not run for a daemon that no longer reports the block.
    jobs.request(ReadRequest::AgentPending, ReadReason::Automatic);
    reads::apply(
        &mut app,
        status_task.complete_for_test(Ok(ReadValue::Status(Box::new(status(None))))),
    );
    assert_eq!(app.agent.page, None);
    assert!(!ready_resources(&mut app).contains(&ReadResource::AgentPending));
}

#[test]
fn first_status_with_agent_access_asks_for_pending_at_once() {
    let mut app = app();
    finish(
        &mut app,
        ReadRequest::Status,
        Ok(ReadValue::Status(Box::new(status(Some(access_status()))))),
    );
    let mut tasks = app.read_jobs.as_mut().unwrap().take_ready();
    assert_eq!(
        tasks.iter().map(|task| task.resource()).collect::<Vec<_>>(),
        [ReadResource::AgentPending]
    );
    reads::apply(
        &mut app,
        tasks
            .pop()
            .unwrap()
            .complete_for_test(Ok(ReadValue::AgentPending(Box::new(page(Vec::new()))))),
    );

    // Once the block is known, later statuses leave the cadence to the heartbeat.
    finish(
        &mut app,
        ReadRequest::Status,
        Ok(ReadValue::Status(Box::new(status(Some(access_status()))))),
    );
    assert!(ready_resources(&mut app).is_empty());
}

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn with_credentials(used: &[Option<String>]) -> AgentAccessStatus {
    let mut access = access_status();
    access.credentials = used
        .iter()
        .map(|last_used| AgentCredentialStatus {
            last_used: last_used.clone(),
            ..credential("helper")
        })
        .collect();
    access
}

#[test]
fn a_newer_credential_use_beats_an_older_notice_and_the_reverse() {
    let notices = vec![notice(
        NoticeKind::AutonomousApply,
        1,
        &ago(now(), 600),
        "helper",
    )];
    let app = app_with(
        with_credentials(&[Some(ago(now(), 60))]),
        Vec::new(),
        notices.clone(),
    );
    let last = last_action(&app).unwrap();
    assert_eq!(last.source, ActionSource::CredentialUse);
    assert_eq!(last.at, now() - Duration::seconds(60));

    let app = app_with(
        with_credentials(&[Some(ago(now(), 3600))]),
        Vec::new(),
        notices,
    );
    let last = last_action(&app).unwrap();
    assert_eq!(last.source, ActionSource::Notice);
    assert_eq!(last.at, now() - Duration::seconds(600));
}

#[test]
fn a_tie_goes_to_the_notice() {
    let at = ago(now(), 90);
    let app = app_with(
        with_credentials(&[Some(at.clone())]),
        Vec::new(),
        vec![notice(NoticeKind::PendingSubmitted, 1, &at, "helper")],
    );
    assert_eq!(last_action(&app).unwrap().source, ActionSource::Notice);
}

#[test]
fn expired_and_rejected_plans_and_bad_stamps_are_not_agent_actions() {
    let notices = vec![
        notice(NoticeKind::PendingExpired, 1, &ago(now(), 10), "helper"),
        notice(NoticeKind::PendingRejected, 2, &ago(now(), 10), "helper"),
        notice(NoticeKind::AutonomousApply, 3, "not a time", "helper"),
    ];
    let app = app_with(with_credentials(&[None]), Vec::new(), notices);
    assert_eq!(last_action(&app), None);
}

#[test]
fn repeated_notices_fold_by_credential_and_text_with_the_newest_group_first() {
    let at = ago(now(), 30);
    let notices = vec![
        notice(NoticeKind::AutonomousApply, 1, &at, "helper"),
        notice(NoticeKind::LimitHit, 2, &at, "helper"),
        notice(NoticeKind::AutonomousApply, 3, &at, "helper"),
        notice(NoticeKind::AutonomousApply, 4, &at, "helper"),
    ];
    let app = app_with(access_status(), Vec::new(), notices);
    assert_eq!(
        header_items(&app, now()),
        [
            "agent helper: Applied a change on its own (3 notices)",
            "agent helper: Reached its hourly apply limit",
        ]
    );
}

#[test]
fn the_header_names_two_groups_and_counts_the_rest() {
    let at = ago(now(), 30);
    let notices = vec![
        notice(NoticeKind::AutonomousApply, 1, &at, "a"),
        notice(NoticeKind::AutonomousApply, 2, &at, "b"),
        notice(NoticeKind::AutonomousApply, 3, &at, "c"),
        notice(NoticeKind::LimitHit, 4, &at, "c"),
        notice(NoticeKind::FlushLimitHit, 5, &at, "d"),
    ];
    let app = app_with(access_status(), Vec::new(), notices);
    let items = header_items(&app, now());
    assert_eq!(items.len(), 3, "{items:?}");
    assert!(items[0].starts_with("agent d: "));
    assert!(items[1].starts_with("agent c: Reached its hourly"));
    assert_eq!(items[2], "+3 more agent notices");
}

#[test]
fn old_notices_and_non_change_kinds_stay_out_and_a_bad_stamp_stays_in() {
    let notices = vec![
        notice(NoticeKind::AutonomousApply, 1, &ago(now(), 16 * 60), "old"),
        notice(NoticeKind::PendingSubmitted, 2, &ago(now(), 5), "helper"),
        notice(NoticeKind::PendingExpired, 3, &ago(now(), 5), "helper"),
        notice(NoticeKind::PendingRejected, 4, &ago(now(), 5), "helper"),
        notice(NoticeKind::LimitHit, 5, "", "odd"),
    ];
    let app = app_with(access_status(), Vec::new(), notices);
    assert_eq!(
        header_items(&app, now()),
        ["agent odd: Reached its hourly apply limit"]
    );
}

#[test]
fn waiting_plans_lead_the_header_and_point_to_the_activity_part() {
    let notices = vec![notice(
        NoticeKind::AutonomousApply,
        1,
        &ago(now(), 30),
        "helper",
    )];
    let mut app = app_with(access_status(), vec![plan("p1")], notices.clone());
    let items = header_items(&app, now());
    assert_eq!(items[0], "1 agent plan waits for approval: open Agents");
    assert_eq!(items.len(), 2);
    assert!(
        !WAITING_PLANS_HINT.contains("warden"),
        "the TUI answers it itself"
    );

    app.agent.page.as_mut().unwrap().plans.push(plan("p2"));
    assert!(header_items(&app, now())[0].starts_with("2 agent plans wait for approval"));

    // Off still lists them; a read-only node holds none, so it says nothing.
    app.daemon_status
        .as_mut()
        .unwrap()
        .agent_access
        .as_mut()
        .unwrap()
        .enabled = false;
    assert_eq!(header_items(&app, now()).len(), 2);
    app.daemon_status
        .as_mut()
        .unwrap()
        .agent_access
        .as_mut()
        .unwrap()
        .read_only = true;
    assert_eq!(header_items(&app, now()).len(), 1);
}

#[test]
fn the_header_is_empty_without_access_a_page_or_news() {
    let mut app = app_with(access_status(), Vec::new(), Vec::new());
    assert!(header_items(&app, now()).is_empty());
    app.agent.page = None;
    assert!(header_items(&app, now()).is_empty());
    app.daemon_status.as_mut().unwrap().agent_access = None;
    app.agent.page = Some(AgentPendingPage {
        plans: vec![plan("p1")],
        notices: Vec::new(),
    });
    assert!(header_items(&app, now()).is_empty());
}

#[test]
fn a_hostile_credential_name_is_scrubbed_in_the_header_items() {
    let notices = vec![notice(
        NoticeKind::AutonomousApply,
        1,
        &ago(now(), 30),
        "ev\u{1b}[31mil\u{202e}",
    )];
    let app = app_with(access_status(), Vec::new(), notices);
    let item = &header_items(&app, now())[0];
    assert!(
        !item.contains('\u{1b}') && !item.contains('\u{202e}'),
        "{item:?}"
    );
    assert!(item.contains('\u{FFFD}'));
}

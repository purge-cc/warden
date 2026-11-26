//! Every top-level line the real plan view writes has a shape the dialog
//! knows: a new label in `approval_view::lines` fails here before it shows
//! as plain text.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use super::*;
use crate::api::operator_rule_jobs::{
    agent_actor, AgentPlan, OperatorRuleJobClient, OperatorRuleJobConfig,
    OperatorRuleJobSupervisor, RepeatedPlan, SubmitOutcome,
};
use crate::mcp::access::Caller;
use crate::mcp::approval_view;
use crate::mcp::credential::Level;
use crate::mcp::limits::MCP_LIMITS;
use crate::mcp::pending::{Approvals, Pending};
use crate::mcp::tiers::{self, CoverageChange, Reason, Verdict};
use crate::operator_rules::{Operation, OperatorRulesError, OperatorRulesService};
use crate::policy_write::restore::{RestorePoint, RestoreRequest};
use crate::policy_write::{PlanView, PolicyOp, PolicyPlan, PolicyRequest, Tier};

/// The engine on a config whose default profile is `household`, with a
/// custom list `spare` no profile mounts, as the MCP tests build it.
async fn jobs(dir: &std::path::Path) -> (OperatorRuleJobClient, tokio::sync::oneshot::Sender<()>) {
    let config_path = dir.join("config.toml");
    std::fs::create_dir(dir.join("packs")).unwrap();
    let config = concat!(
        "schema_version = 5\n",
        "[upstream]\nservers = [\"192.0.2.1:53\"]\n",
        "[server]\ndefault_profile = \"household\"\n",
        "[profiles.household]\ndisplay_name = \"Household\"\nlists = {}\n",
        "[[custom_lists]]\nid = \"spare\"\ndisplay_name = \"Spare\"\ndescription = \"\"\n",
    );
    std::fs::write(&config_path, config).unwrap();
    std::fs::write(dir.join("packs").join("spare.txt"), "||spare.invalid^\n").unwrap();
    let service = Arc::new(OperatorRulesService::new(config_path));
    let (supervisor, jobs) = OperatorRuleJobSupervisor::new(
        service,
        OperatorRuleJobConfig::default(),
        None,
        Arc::new(|_| {}),
    );
    jobs.recover().await.unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    tokio::spawn(supervisor.run(stopped));
    (jobs, stop)
}

async fn staged(
    jobs: &OperatorRuleJobClient,
    operations: Vec<PolicyOp>,
    classify: impl Fn(&PlanView<'_>) -> Tier + Send + 'static,
) -> PolicyPlan {
    let request = PolicyRequest {
        request_id: "r1".into(),
        expected_config_revision: jobs.metadata().await.unwrap().config_revision,
        operations,
    };
    let prepared = jobs.agent_plan("agentagent01", request, MCP_LIMITS, classify);
    prepared.await.unwrap().plan
}

fn caller() -> Caller {
    Caller {
        credential_id: "agentagent01".into(),
        name: "helper".into(),
        level: Level::AskForApproval,
        logs: false,
        applies_per_hour: None,
        peer: IpAddr::from([127, 0, 0, 1]),
        hash: Default::default(),
    }
}

fn submit(
    request: &str,
    hash: &str,
    take: impl FnOnce() -> Result<(AgentPlan, Option<Verdict>, Vec<Option<String>>), OperatorRulesError>,
) -> Pending {
    let (pending, again) = Approvals::default()
        .submit(&caller(), (request, hash), Instant::now(), take)
        .unwrap();
    assert!(!again);
    pending
}

fn policy(plan: PolicyPlan, verdict: Option<Verdict>) -> Pending {
    let hash = plan.rules().plan_hash.clone();
    submit("r1", &hash, move || {
        Ok((AgentPlan::Policy(plan), verdict, Vec::new()))
    })
}

fn mount() -> PolicyOp {
    PolicyOp::CustomList(Operation::Mount {
        id: "spare".into(),
        profile_id: "household".into(),
    })
}

/// A pending restore of an applied mount, as an agent asks for it.
async fn restore(jobs: &OperatorRuleJobClient) -> Pending {
    let prepared = jobs
        .agent_plan(
            "agentagent01",
            PolicyRequest {
                request_id: "r1".into(),
                expected_config_revision: jobs.metadata().await.unwrap().config_revision,
                operations: vec![mount()],
            },
            MCP_LIMITS,
            |_: &PlanView<'_>| Tier::One,
        )
        .await
        .unwrap();
    let rules = prepared.plan.rules();
    let applied = jobs
        .agent_apply(
            "agentagent01",
            Level::Automatic,
            prepared.plan_id.clone(),
            rules.plan_hash.clone(),
            "r1".into(),
            RepeatedPlan::of(&prepared.plan),
            |_| Ok(()),
        )
        .await
        .unwrap();
    let SubmitOutcome::Accepted { operation_id, .. } = applied else {
        panic!("{applied:?}")
    };
    let actor = agent_actor("agentagent01");
    jobs.wait_terminal(&actor, &operation_id).await.unwrap();
    let request = RestoreRequest {
        request_id: "restore-r1".into(),
        point: RestorePoint {
            actor: actor.identity.clone(),
            request_id: "r1".into(),
        },
    };
    let restore = jobs
        .agent_restore("agentagent01", request, |_: &PlanView<'_>| Tier::Two)
        .await
        .unwrap();
    let hash = restore.plan.rules().plan_hash.clone();
    let verdict = Verdict {
        tier: Tier::Two,
        reasons: vec![reason("a delete")],
        coverage: Vec::new(),
    };
    submit("restore-r1", &hash, move || {
        Ok((AgentPlan::Restore(restore.plan), Some(verdict), Vec::new()))
    })
}

fn reason(rule: &'static str) -> Reason {
    Reason {
        tier: Tier::Two,
        op_index: None,
        rule,
        subject: "lan".into(),
        agent_subject: "lan".into(),
    }
}

/// The plain lines of the view: the point of a restore, the blank line
/// between blocks, and how a restore puts the files back.
fn known_text(line: &str) -> bool {
    line.is_empty()
        || line.starts_with("Restore of ")
        || line == "Every file goes back to the bytes it had before the change."
        || line == "Restored object by object on the current files."
}

#[tokio::test]
async fn every_top_level_line_of_a_real_plan_view_has_a_known_shape() {
    let dir = tempfile::tempdir().unwrap();
    let (jobs, _stop) = jobs(dir.path()).await;
    let mut views = Vec::new();

    let (classify, cell) = tiers::classifier();
    let plan = staged(&jobs, vec![mount()], classify).await;
    views.push(("normal", policy(plan, cell.get().cloned())));

    // A rule that names a bare suffix is the engine's own warning; with no
    // verdict the coverage is not known.
    let suffix = PolicyOp::CustomList(Operation::AddRawRule {
        id: "spare".into(),
        rule: "||com^".into(),
    });
    let plan = staged(&jobs, vec![mount(), suffix], |_| Tier::Two).await;
    views.push(("warnings", policy(plan, None)));

    let plan = staged(&jobs, vec![mount()], |_| Tier::Two).await;
    let verdict = Verdict {
        tier: Tier::Two,
        reasons: vec![reason("a subnet change")],
        coverage: vec![CoverageChange::DeviceMoved {
            device: "tablet".into(),
            from: "household".into(),
            to: "kids".into(),
        }],
    };
    views.push(("coverage", policy(plan, Some(verdict))));
    views.push(("restore", restore(&jobs).await));

    let (mut headings, mut pairs) = (Vec::new(), Vec::new());
    for (case, pending) in &views {
        let view = approval_view::lines(pending);
        for line in view.iter().filter(|line| !line.starts_with(' ')) {
            match shape(line) {
                Shape::Heading(label) => headings.push(label),
                Shape::Pair(label) => pairs.push(label),
                Shape::Text => assert!(known_text(line), "{case}: {line:?} in {view:#?}"),
                Shape::Item => unreachable!("{line:?}"),
            }
        }
    }
    // The cases reach every kind of heading they can.
    for label in [
        "Coverage changes",
        "Why it needs your approval",
        "Warnings",
        "Operations",
        "Section diff",
    ] {
        assert!(headings.contains(&label), "{label}: {headings:?}");
    }
    // Every view opens with the summary, a policy plan with its count.
    for label in ["Plan", "Who it affects"] {
        assert!(pairs.contains(&label), "{label}: {pairs:?}");
    }
}

/// The preview of a real view: its labels are the ones the preview reads.
#[tokio::test]
async fn the_preview_reads_the_lines_of_a_real_plan_view() {
    let dir = tempfile::tempdir().unwrap();
    let (jobs, _stop) = jobs(dir.path()).await;
    let previewed = |pending: &Pending| {
        let (summary, more) = approval_view::summary(pending);
        let viewed = PendingPlan {
            summary,
            more,
            lines: approval_view::lines(pending),
            ..plan(Vec::new())
        };
        crate::tui::agent_activity::preview::preview(&viewed)
    };

    // No reason: the heading is there and nothing is under it.
    let (classify, cell) = tiers::classifier();
    let staged_mount = staged(&jobs, vec![mount()], classify).await;
    let shown = previewed(&policy(staged_mount, cell.get().cloned()));
    assert_eq!(
        shown,
        [
            "1 change: custom list spare: mount on profile household",
            "Profiles household \u{b7} unmapped clients"
        ]
    );

    let verdict = Verdict {
        tier: Tier::Two,
        reasons: vec![reason("a subnet change")],
        coverage: Vec::new(),
    };
    let staged_mount = staged(&jobs, vec![mount()], |_| Tier::Two).await;
    let shown = previewed(&policy(staged_mount, Some(verdict)));
    assert_eq!(shown[2], "Needs you: a subnet change: lan", "{shown:#?}");

    let shown = previewed(&restore(&jobs).await);
    assert!(shown[0].starts_with("Restore of "), "{shown:#?}");
    assert_eq!(
        shown.last().unwrap(),
        "Needs you: a delete: lan",
        "{shown:#?}"
    );
}

/// A regex rule added to a list, staged and classified as an agent's plan
/// is: the view the CLI prints names one reason it needs the operator, and
/// so does the dialog at 120x40, with the whole block of reasons on screen.
#[tokio::test]
async fn a_classified_regex_rule_needs_the_operator_once_in_the_cli_and_the_tui() {
    let dir = tempfile::tempdir().unwrap();
    let (jobs, _stop) = jobs(dir.path()).await;
    let add = PolicyOp::CustomList(Operation::AddRawRule {
        id: "spare".into(),
        rule: r"/^tele[0-9]+\.example\.org$/".into(),
    });
    let (classify, cell) = tiers::classifier();
    let staged_plan = staged(&jobs, vec![add], classify).await;
    let verdict = cell.get().cloned();
    assert_eq!(
        verdict.as_ref().map(|v| v.tier),
        Some(Tier::Two),
        "{verdict:#?}"
    );
    let pending = policy(staged_plan, verdict);
    let needs = |rows: &[String]| {
        rows.iter()
            .filter(|row| row.contains("a regex rule"))
            .count()
    };
    let view = approval_view::lines(&pending);
    assert_eq!(needs(&view), 1, "{view:#?}");
    let (summary, more) = approval_view::summary(&pending);
    let shown = PendingPlan {
        summary,
        more,
        lines: view,
        ..plan(Vec::new())
    };
    let rows = dialog_frame(&ApprovalDialog::new(shown), 120, 40, None);
    assert!(on_screen(&rows, "Affected profiles"), "{rows:#?}");
    assert_eq!(needs(&rows), 1, "{rows:#?}");
}

//! The `plan_restore` tool: the restore of one of the caller's journal
//! points, staged as a plan for a later apply.

use std::sync::Arc;

use serde_json::{json, Map, Value};

use super::cap::clean;
use super::write::{stage_restore, CallCtx, MAX_ID};
use crate::mcp::access::Caller;
use crate::mcp::catalog::{Access, ToolError, ToolFuture, ToolSpec};
use crate::mcp::McpState;

pub static TOOLS: &[ToolSpec] = &[ToolSpec {
    name: "plan_restore",
    description: "Plan the restore of one of this credential's own changes for a later \
                  apply: pass the request_id of its get_journal entry, and credential_id as \
                  the entry gives it if you like. A restore puts back what that change \
                  replaced, as a new change; planning it changes nothing. The answer has the \
                  shape of the plan tool's: send the tool its sent_with names plan_id, \
                  plan_hash, request_id, operations and affected_profiles exactly as given. \
                  The restore is kept for 15 minutes. Under ask-for-approval every restore is \
                  sent with submit and waits for the operator's approval; under automatic one \
                  is sent with submit only when it needs the operator, such as when its \
                  journal record is incomplete or it would discard later changes. One that \
                  weakens the default profile is refused. A change whose \
                  saved state is gone cannot be restored, and the refusal says why. A restore \
                  never writes the agent access settings.",
    input_schema: restore_schema,
    access: Access::Submit,
    secondary_ok: false,
    idempotent: false,
    handler: plan_restore,
}];

const BAD_RESTORE: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "plan_restore takes request_id and, if you like, credential_id, each copied from a \
           get_journal entry as a string of 1 to 128 bytes, and nothing else",
};

fn plan_restore(state: Arc<McpState>, caller: Caller, args: Map<String, Value>) -> ToolFuture {
    Box::pin(async move {
        let (mut request_id, mut credential_id) = (None, None);
        for (key, value) in args {
            let slot = match key.as_str() {
                "request_id" => &mut request_id,
                "credential_id" => &mut credential_id,
                _ => return Err(BAD_RESTORE),
            };
            *slot = Some(id(value)?);
        }
        let request_id = request_id.ok_or(BAD_RESTORE)?;
        let ctx = CallCtx { state, caller };
        stage_restore(&ctx, credential_id, request_id)
            .await?
            .answer()
    })
}

/// `value` as an id: a string of 1 to 128 bytes that `clean` keeps as it
/// is. A refusal never quotes it.
fn id(value: Value) -> Result<String, ToolError> {
    match value {
        Value::String(id) if !id.is_empty() && id.len() <= MAX_ID && clean(&id) == id => Ok(id),
        _ => Err(BAD_RESTORE),
    }
}

fn restore_schema() -> Value {
    let id = json!({"type": "string", "minLength": 1, "maxLength": MAX_ID});
    json!({
        "type": "object",
        "properties": {"request_id": id, "credential_id": id},
        "required": ["request_id"],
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
mod tests {
    use rmcp::model::CallToolResult;

    use std::time::Instant;

    use super::super::write::tests::{
        agent, approve_as_operator, approved, approvers, call, code, committed, create, events,
        listed, node, refused_with, sent, text, Agent, Node, REFRESHED,
    };
    use super::*;
    use crate::api::operator_rule_jobs::agent_actor;
    use crate::config::audit::{audit_log_path_of_master, AuditResult};
    use crate::config::policy_transaction::set_agent_share_cap_for_test;
    use crate::ipc::protocol::IpcResponse;
    use crate::mcp::approval_wire::{AgentReply, PendingPlan};
    use crate::mcp::coverage::DEFAULT_STRICTER;
    use crate::mcp::credential::Level;
    use crate::mcp::pending::{Decision, Pending};
    use crate::operator_rules::{ErrorCode, OperatorRulesService, TransportLimits};
    use crate::policy_write::{PlanView, PolicyPlan, PolicyRequest, Tier};

    type Handler = fn(Arc<McpState>, Caller, Map<String, Value>) -> ToolFuture;

    const NEW_PLAN: &str =
        "Make a new plan with the plan tool, or a new restore plan with plan_restore.";

    fn tool(name: &str) -> Handler {
        crate::mcp::tools::find(name).unwrap().handler
    }

    fn agent_plan_count(node: &Node, agent: &Agent) -> usize {
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        jobs.agent_plan_count(&agent.caller.credential_id)
    }

    fn config(node: &Node) -> String {
        std::fs::read_to_string(&node.config).unwrap()
    }

    fn edit_config(node: &Node, edit: impl FnOnce(String) -> String) {
        std::fs::write(&node.config, edit(config(node))).unwrap();
    }

    fn list(op: Value) -> Value {
        json!({"custom_list": op})
    }

    fn create_local() -> Vec<Value> {
        vec![list(
            json!({"op": "create_list", "id": "local", "display_name": "Local"}),
        )]
    }

    /// Set the description of list `spare`, which no profile mounts. Its
    /// restore is tier 1; the restore of a create is a delete, tier 2.
    fn describe(description: &str) -> Vec<Value> {
        vec![list(
            json!({"op": "set_metadata", "id": "spare", "description": description}),
        )]
    }

    /// The `agent.plan` records of the node's audit log.
    fn plan_records(node: &Node) -> Vec<(AuditResult, Vec<String>)> {
        let records = events(&node.audit).into_iter();
        let plans = records.filter(|(action, ..)| action == "agent.plan");
        plans.map(|(_, result, errors)| (result, errors)).collect()
    }

    /// Apply the plan or restore answer `view` with the tool it names and
    /// wait for its commit.
    async fn apply(node: &Node, agent: &Agent, view: &Value) {
        let with = view["sent_with"].as_str().unwrap();
        let answer = CallToolResult::structured(view.clone());
        let applied = call(tool(with), node, &agent.caller, &sent(&answer))
            .await
            .unwrap();
        committed(
            node,
            &agent.caller,
            applied["operation_id"].as_str().unwrap(),
        )
        .await;
    }

    /// Plan and apply `operations` as `agent`: the request id of the point
    /// it leaves.
    async fn point(node: &Node, agent: &Agent, operations: Vec<Value>) -> String {
        let args = json!({"operations": operations});
        let view = call(tool("plan"), node, &agent.caller, &args)
            .await
            .unwrap();
        assert_eq!(view["tier"], 1, "{view}");
        apply(node, agent, &view).await;
        view["request_id"].as_str().unwrap().to_owned()
    }

    async fn restore(node: &Node, agent: &Agent, request_id: &str) -> Result<Value, ToolError> {
        let args = json!({"request_id": request_id});
        call(tool("plan_restore"), node, &agent.caller, &args).await
    }

    /// Plan the restore of a point, then change the config with `edit`:
    /// the code and the text of the refused apply that follows, which
    /// changed nothing.
    async fn refused_after(edit: impl FnOnce(String) -> String) -> (String, String) {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let request_id = point(&node, &auto, describe("By the agent")).await;
        let view = restore(&node, &auto, &request_id).await.unwrap();
        edit_config(&node, edit);
        let edited = config(&node);
        let answer = CallToolResult::structured(view);
        let refused = call(tool("apply_confirmed"), &node, &auto.caller, &sent(&answer))
            .await
            .unwrap_err();
        assert_eq!(config(&node), edited);
        (code(&refused).to_owned(), text(&refused))
    }

    /// Submit `view`, the answer of a tier-2 restore of `agent`: the
    /// restore as it waits for the operator. An Automatic credential may
    /// submit a plan it could apply.
    async fn submitted(node: &Node, agent: &Agent, view: &Value) -> Pending {
        assert_eq!(view["tier"], 2, "{view}");
        let answer = CallToolResult::structured(view.clone());
        let args = sent(&answer);
        let answer = call(tool("submit"), node, &agent.caller, &args)
            .await
            .unwrap();
        assert_eq!(answer["state"], "pending", "{answer}");
        assert_eq!(answer["operations"], 1, "{answer}");
        let id = answer["pending_id"].as_str().unwrap();
        let approve = format!("warden agent approve {id}");
        assert_eq!(answer["approve_with"], approve, "{answer}");
        let approvals = &node.state.hub.approvals;
        let credential = &agent.caller.credential_id;
        approvals.find(credential, id, Instant::now()).unwrap()
    }

    /// `view`, a restore only the operator may judge, for `reason`: under
    /// Automatic it is sent with submit, and apply_confirmed refuses it
    /// with no record and no change before submit keeps it.
    async fn held(node: &Node, agent: &Agent, view: &Value, reason: &str) -> Pending {
        assert_eq!(agent.caller.level, Level::Automatic);
        assert_eq!(view["sent_with"], "submit", "{view}");
        let (before, records) = (config(node), events(&node.audit).len());
        let args = sent(&CallToolResult::structured(view.clone()));
        let refused = call(tool("apply_confirmed"), node, &agent.caller, &args)
            .await
            .unwrap_err();
        assert_eq!(code(&refused), "invalid_request", "{}", text(&refused));
        let needs = format!("this plan needs the operator: {reason}. Send it with submit.");
        assert_eq!(text(&refused), needs);
        assert_eq!(config(node), before);
        assert_eq!(events(&node.audit).len(), records);
        submitted(node, agent, view).await
    }

    /// The only pending plan of the operator's list.
    async fn only_listed(node: &Node) -> PendingPlan {
        let [plan]: [PendingPlan; 1] = listed(node).await.try_into().unwrap();
        plan
    }

    fn hash(pending: &Pending) -> String {
        pending.plan.rules().plan_hash.clone()
    }

    /// Evict every point of `agent` the agent share may evict: those
    /// before its newest second.
    fn evict(node: &Node, agent: &Agent) {
        // The share cap holds for this thread only, so the write that
        // evicts runs here. It evicts every point it may, then is refused.
        let service = OperatorRulesService::new(node.config.clone());
        let request = PolicyRequest {
            request_id: "evict".into(),
            expected_config_revision: service.config_revision().unwrap(),
            operations: vec![create("evict")],
        };
        let one = |_: &PlanView<'_>| Tier::One;
        let plan = PolicyPlan::build(&service, &request, TransportLimits::REST, &one).unwrap();
        let actor = agent_actor(&agent.caller.credential_id);
        set_agent_share_cap_for_test(Some((100, 1)));
        let evict =
            crate::policy_write::apply(&service, &actor, &plan, TransportLimits::REST, |_| {});
        set_agent_share_cap_for_test(None);
        assert_eq!(evict.unwrap_err().code, ErrorCode::AdmissionRejected);
    }

    #[tokio::test]
    async fn an_own_unchanged_point_restores_at_tier_one_with_apply_confirmed() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let before = config(&node);
        let request_id = point(&node, &auto, describe("By the agent")).await;
        assert!(config(&node).contains("description = \"By the agent\""));
        let view = restore(&node, &auto, &request_id).await.unwrap();
        let line = format!(
            "restore point mcp:{} {request_id}",
            auto.caller.credential_id
        );
        assert_eq!(view["tier"], 1, "{view}");
        assert_eq!(view["operations"], json!([line]));
        assert_eq!(view["byte_exact"], true, "{view}");
        assert_eq!(view["devices_without_owner_notes"], 0, "{view}");
        assert_eq!(view["sent_with"], "apply_confirmed");
        assert_eq!(agent_plan_count(&node, &auto), 1);
        apply(&node, &auto, &view).await;
        assert_eq!(config(&node), before);
    }

    /// An own plan of a profile and a group change restores at tier 1 and
    /// gives the config back.
    #[tokio::test]
    async fn an_own_profile_and_group_plan_restores_at_tier_one() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        edit_config(&node, |config| {
            config
                + "\n[profiles.guest]\ndisplay_name = \"Guest\"\nlists = {}\n\
                   \n[[groups]]\nid = \"iot\"\ndisplay_name = \"IoT\"\nprofile = \"guest\"\n"
        });
        let before = config(&node);
        let operations = vec![
            json!({"profile": {"op": "update", "id": "guest", "display_name": "Guests"}}),
            json!({"group": {"op": "set", "id": "iot", "display_name": "Things"}}),
        ];
        let request_id = point(&node, &auto, operations).await;
        assert!(config(&node).contains("display_name = \"Things\""));
        let view = restore(&node, &auto, &request_id).await.unwrap();
        assert_eq!(view["tier"], 1, "{view}");
        apply(&node, &auto, &view).await;
        assert_eq!(config(&node), before);
    }

    #[tokio::test]
    async fn bad_arguments_are_refused_without_their_values() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let cases = [
            json!({}),
            json!({"credential_id": "hostile"}),
            json!({"request_id": 7}),
            json!({"request_id": null}),
            json!({"request_id": ""}),
            json!({"request_id": format!("hostile{}", "a".repeat(122))}),
            json!({"request_id": "hostile\u{7}"}),
            json!({"request_id": "hostile\u{202e}"}),
            json!({"request_id": "hostile", "hostile_key": 1}),
            json!({"request_id": "hostile", "credential_id": ["hostile"]}),
        ];
        for args in cases {
            let refused = call(tool("plan_restore"), &node, &auto.caller, &args)
                .await
                .unwrap_err();
            assert_eq!(code(&refused), "invalid_argument", "{args}");
            assert!(!text(&refused).contains("hostile"), "{}", text(&refused));
        }
        // 128 bytes is an id; it names no point.
        let refused = restore(&node, &auto, &"a".repeat(128)).await.unwrap_err();
        assert_eq!(code(&refused), "not_found", "{}", text(&refused));
        assert!(plan_records(&node).is_empty());
    }

    #[tokio::test]
    async fn a_point_changed_after_it_waits_for_approval_and_one_restored_already_changes_nothing()
    {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let waits = |view: &Value| {
            assert_eq!(view["tier"], 2, "{view}");
            assert_eq!(view["sent_with"], "submit", "{view}");
        };

        let edited = point(&node, &auto, describe("By the agent")).await;
        edit_config(&node, |config| {
            config.replacen("\"By the agent\"", "\"Edited\"", 1)
        });
        waits(&restore(&node, &auto, &edited).await.unwrap());
        assert_eq!(agent_plan_count(&node, &auto), 1);
        assert!(plan_records(&node).is_empty());

        // The second restore of a point: every member it touched is back
        // at its before image, so it has nothing to put back.
        let rename = list(json!({"op": "set_metadata", "id": "spare", "display_name": "Second"}));
        let restored = point(&node, &auto, vec![rename]).await;
        let view = restore(&node, &auto, &restored).await.unwrap();
        apply(&node, &auto, &view).await;
        let renamed = "display_name = \"Second\"";
        assert!(!config(&node).contains(renamed));
        nothing(&restore(&node, &auto, &restored).await.unwrap_err());
        assert_eq!(agent_plan_count(&node, &auto), 1);
        assert!(plan_records(&node).is_empty());

        // The undo of the undo applies the original change again.
        let undo = view["request_id"].as_str().unwrap();
        let again = restore(&node, &auto, undo).await.unwrap();
        assert_eq!(again["tier"], 1, "{again}");
        apply(&node, &auto, &again).await;
        assert!(config(&node).contains(renamed));
    }

    /// The refusal of a restore with nothing to put back, which keeps no
    /// plan.
    fn nothing(refused: &ToolError) {
        assert_eq!(code(refused), "invalid_argument", "{}", text(refused));
        let shown = text(refused);
        assert!(shown.contains("this plan changes nothing"), "{shown}");
    }

    /// A row the operator set back to its value before the point is no
    /// later change to discard, so the restore has nothing to do, after a
    /// tier-1 point and after an approved one alike.
    #[tokio::test]
    async fn a_restore_of_a_row_the_operator_set_back_changes_nothing() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        let described = point(&node, &mg, describe("By the agent")).await;
        edit_config(&node, |config| {
            config.replacen("\"By the agent\"", "\"\"", 1)
        });
        nothing(&restore(&node, &mg, &described).await.unwrap_err());
        assert_eq!(agent_plan_count(&node, &mg), 0);

        let tablet = "\n[[devices]]\nid = \"tablet\"\ndisplay_name = \"Tablet\"\n\
                      ip = \"192.0.2.10\"\nprofile = \"household\"\n";
        edit_config(&node, |config| config + tablet);
        let with_tablet = config(&node);
        let remove = json!({"device": {"op": "remove", "name": "tablet"}});
        let args = json!({"operations": [remove]});
        let view = call(tool("plan"), &node, &mg.caller, &args).await.unwrap();
        let removal = submitted(&node, &mg, &view).await;
        let reply = approve_as_operator(&node, &removal, &hash(&removal)).await;
        assert!(approved(&reply), "{reply:?}");
        // The removal leaves `devices = []`, so the operator writes the
        // whole file back.
        edit_config(&node, |_| with_tablet);
        let (held, set_back) = (agent_plan_count(&node, &mg), config(&node));
        nothing(&restore(&node, &mg, &removal.id).await.unwrap_err());
        assert_eq!(agent_plan_count(&node, &mg), held);
        assert_eq!(config(&node), set_back);
        assert!(plan_records(&node).is_empty(), "{:?}", plan_records(&node));
    }

    #[tokio::test]
    async fn another_credentials_point_needs_approval_and_writes_no_record() {
        let auto = agent("auto", Level::Automatic, 30);
        let other = agent("other", Level::Automatic, 30);
        let node = node(&[&auto, &other]).await;
        let request_id = point(&node, &auto, describe("By the agent")).await;
        let records = events(&node.audit).len();
        let owner = auto.caller.credential_id.as_str();
        for request_id in [request_id.as_str(), "no-such-point"] {
            let args = json!({"request_id": request_id, "credential_id": owner});
            let refused = call(tool("plan_restore"), &node, &other.caller, &args)
                .await
                .unwrap_err();
            assert_eq!(code(&refused), "needs_approval", "{}", text(&refused));
        }
        assert_eq!(events(&node.audit).len(), records);
        assert_eq!(agent_plan_count(&node, &other), 0);
        // The caller's own id is the default spelled out.
        let args = json!({"request_id": request_id, "credential_id": owner});
        let view = call(tool("plan_restore"), &node, &auto.caller, &args)
            .await
            .unwrap();
        assert_eq!(view["tier"], 1, "{view}");
    }

    #[tokio::test]
    async fn a_restore_that_loosens_the_default_profile_is_refused_naming_the_rule() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let mut operations = create_local();
        operations.push(list(json!({
            "op": "add_domain_rule", "id": "local", "domain": "ads.example", "action": "deny"
        })));
        operations.push(list(
            json!({"op": "mount", "id": "local", "profile_id": "household"}),
        ));
        let request_id = point(&node, &auto, operations).await;
        let refused = restore(&node, &auto, &request_id).await.unwrap_err();
        assert_eq!(code(&refused), "invalid_request", "{}", text(&refused));
        // A restore cannot put a device on its own profile.
        let hint = "put that device on its own profile";
        let shown = text(&refused);
        assert!(
            shown.contains(DEFAULT_STRICTER) && !shown.contains(hint),
            "{shown}"
        );
        assert_eq!(agent_plan_count(&node, &auto), 0);
        assert_eq!(
            plan_records(&node),
            [(AuditResult::Rejected, vec![DEFAULT_STRICTER.to_owned()])]
        );
    }

    #[tokio::test]
    async fn a_point_that_is_gone_is_refused_with_the_reason() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let refused = restore(&node, &auto, "no-such-point").await.unwrap_err();
        assert_eq!(code(&refused), "not_found");
        assert!(
            text(&refused).contains("has no live receipt"),
            "{}",
            text(&refused)
        );

        let first = point(&node, &auto, create_local()).await;
        // The share never evicts a credential's points from its newest
        // second, so the next point starts a second later.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let second = list(json!({"op": "create_list", "id": "second"}));
        point(&node, &auto, vec![second]).await;
        evict(&node, &auto);
        let refused = restore(&node, &auto, &first).await.unwrap_err();
        assert_eq!(code(&refused), "not_found");
        assert!(text(&refused).contains("was evicted"), "{}", text(&refused));
    }

    #[tokio::test]
    async fn a_point_evicted_before_the_apply_is_refused_with_the_reason() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let described = point(&node, &auto, describe("By the agent")).await;
        // The share never evicts a credential's points from its newest
        // second. The later point touches another list, so the restore
        // stays tier 1.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let later = list(json!({"op": "create_list", "id": "later"}));
        point(&node, &auto, vec![later]).await;
        let view = restore(&node, &auto, &described).await.unwrap();
        evict(&node, &auto);
        let before = config(&node);
        let answer = CallToolResult::structured(view);
        let refused = call(tool("apply_confirmed"), &node, &auto.caller, &sent(&answer))
            .await
            .unwrap_err();
        assert_eq!(code(&refused), "not_found", "{}", text(&refused));
        assert!(text(&refused).contains("was evicted"), "{}", text(&refused));
        assert_eq!(config(&node), before);
    }

    #[tokio::test]
    async fn a_config_change_before_the_apply_makes_the_restore_stale() {
        let (code, text) = refused_after(|config| {
            config + "\n[profiles.late]\ndisplay_name = \"Late\"\nlists = {}\n"
        })
        .await;
        assert_eq!(code, "revision_conflict", "{text}");
    }

    #[tokio::test]
    async fn an_api_change_before_the_apply_is_a_plan_conflict() {
        let (code, text) = refused_after(|config| {
            config.replacen("applies_per_hour = 30", "applies_per_hour = 29", 1)
        })
        .await;
        assert_eq!(code, "plan_conflict", "{text}");
        assert_eq!(
            text,
            format!("[api] changed after the plan; plan the restore again. {NEW_PLAN}")
        );
    }

    /// An Automatic credential may still hand a tier-1 restore to the
    /// operator: it waits and changes nothing.
    #[tokio::test]
    async fn a_tier_one_restore_submitted_waits_for_the_operator() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let request_id = point(&node, &auto, describe("By the agent")).await;
        let view = restore(&node, &auto, &request_id).await.unwrap();
        assert_eq!(view["tier"], 1, "{view}");
        let before = config(&node);
        let answer = CallToolResult::structured(view);
        let pending = call(tool("submit"), &node, &auto.caller, &sent(&answer))
            .await
            .unwrap();
        assert_eq!(pending["state"], "pending", "{pending}");
        assert_eq!(agent_plan_count(&node, &auto), 0);
        assert_eq!(config(&node), before);
    }

    /// The restore of a create is a delete: it waits for the operator,
    /// whose yes puts the config back and is journaled with the approver.
    #[tokio::test]
    async fn a_tier_two_restore_is_submitted_approved_and_journaled_with_its_approver() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        let before = config(&node);
        let request_id = point(&node, &mg, create_local()).await;
        let view = restore(&node, &mg, &request_id).await.unwrap();
        assert_eq!(view["byte_exact"], true, "{view}");
        assert_eq!(view["devices_without_owner_notes"], 0, "{view}");
        let rows = view["reasons"].as_array().unwrap();
        let delete = "a delete";
        assert!(rows.iter().any(|row| row["rule"] == delete), "{view}");
        let pending = submitted(&node, &mg, &view).await;
        assert_eq!(agent_plan_count(&node, &mg), 0);

        let plan = only_listed(&node).await;
        let point = format!(
            "Restore of restore point mcp:{} {request_id}.",
            mg.caller.credential_id
        );
        assert_eq!(plan.lines[0], point, "{plan:#?}");
        let why = plan
            .lines
            .iter()
            .position(|line| line == "Why it needs your approval:");
        let diff = plan.lines.iter().position(|line| line == "Section diff:");
        assert!(why.unwrap() < diff.unwrap(), "{plan:#?}");

        let reply = approve_as_operator(&node, &pending, &hash(&pending)).await;
        let IpcResponse::Agent {
            reply: AgentReply::Approved { receipt },
        } = reply
        else {
            panic!("{reply:?}")
        };
        assert_eq!(receipt.request_id, pending.id);
        assert_eq!(config(&node), before);
        let log = audit_log_path_of_master(&node.config);
        let [approver] = approvers(&log).try_into().unwrap();
        assert_eq!(approver["uid"], node.state.daemon.daemon_uid, "{approver}");
        let args = json!({"id": pending.id});
        let status = call(tool("plan_status"), &node, &mg.caller, &args)
            .await
            .unwrap();
        assert_eq!(status["receipt"]["persistence"], "committed", "{status}");
        // Automatic, and approved: the journal holds both.
        let jobs = node.state.daemon.operator_rule_jobs.clone().unwrap();
        let page = jobs.journal_page(None).await.unwrap();
        let entry = page
            .entries
            .iter()
            .find(|entry| entry.request_id == pending.id);
        let entry = entry.unwrap_or_else(|| panic!("{page:?}"));
        assert_eq!(entry.level.as_deref(), Some("automatic"), "{entry:?}");
        assert!(entry.approved_by.is_some(), "{entry:?}");
    }

    /// The pending plan the submit answer `answer` names.
    fn pending_of(node: &Node, agent: &Agent, answer: &Value) -> Pending {
        assert_eq!(answer["state"], "pending", "{answer}");
        let id = answer["pending_id"].as_str().unwrap();
        let approvals = &node.state.hub.approvals;
        let credential = &agent.caller.credential_id;
        approvals.find(credential, id, Instant::now()).unwrap()
    }

    /// Under Ask for approval a tier-1 restore waits with its verdict: the
    /// operator reads its coverage lines, and the yes checks them again.
    #[tokio::test]
    async fn a_tier_one_restore_under_ask_for_approval_keeps_its_verdict_to_the_yes() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        // The point is a plan the operator approved.
        let args = json!({"operations": describe("By the agent")});
        let view = call(tool("plan"), &node, &mg.caller, &args).await.unwrap();
        assert_eq!(view["tier"], 1, "{view}");
        let request_id = view["request_id"].as_str().unwrap().to_owned();
        let args = sent(&CallToolResult::structured(view));
        let answer = call(tool("submit"), &node, &mg.caller, &args)
            .await
            .unwrap();
        let pending = pending_of(&node, &mg, &answer);
        let reply = approve_as_operator(&node, &pending, &hash(&pending)).await;
        assert!(approved(&reply), "{reply:?}");

        let view = restore(&node, &mg, &request_id).await.unwrap();
        assert_eq!(view["tier"], 1, "{view}");
        assert_eq!(view["sent_with"], "submit", "{view}");
        let args = sent(&CallToolResult::structured(view));
        let answer = call(tool("submit"), &node, &mg.caller, &args)
            .await
            .unwrap();
        let pending = pending_of(&node, &mg, &answer);
        assert!(pending.verdict.is_some(), "{pending:?}");
        let plan = only_listed(&node).await;
        let none = "Coverage changes: none.";
        assert!(plan.lines.iter().any(|line| line == none), "{plan:#?}");

        // The effect it was submitted with is not the one the yes finds,
        // under the same hash: it cannot be shown again, so it ends.
        let moved = crate::mcp::tiers::CoverageChange::DeviceMoved {
            device: "tablet".into(),
            from: "default".into(),
            to: "kids".into(),
        };
        let approvals = &node.state.hub.approvals;
        approvals.edit(&pending.id, |plan| {
            plan.verdict.as_mut().unwrap().coverage.push(moved);
        });
        let before = config(&node);
        let reply = approve_as_operator(&node, &pending, &hash(&pending)).await;
        let in_place = "with no change to the config, so nothing was applied";
        assert!(refused_with(&reply, in_place), "{reply:?}");
        assert_eq!(config(&node), before);
        assert!(listed(&node).await.is_empty());
    }

    /// A later write to what the restore touches changes what it writes:
    /// the yes is refused, the restore ends stale and nothing is written.
    #[tokio::test]
    async fn a_restore_whose_diff_changed_before_the_yes_is_stale() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        let request_id = point(&node, &mg, create_local()).await;
        let view = restore(&node, &mg, &request_id).await.unwrap();
        let pending = submitted(&node, &mg, &view).await;
        edit_config(&node, |config| {
            config.replacen("display_name = \"Local\"", "display_name = \"Edited\"", 1)
        });
        let edited = config(&node);
        assert!(edited.contains("\"Edited\""), "{edited}");

        let reply = approve_as_operator(&node, &pending, &hash(&pending)).await;
        let changed = "the restore now changes something else than when it was submitted";
        assert!(refused_with(&reply, changed), "{reply:?}");
        assert_eq!(config(&node), edited);
        let approvals = &node.state.hub.approvals;
        let id = &mg.caller.credential_id;
        assert_eq!(approvals.decided(id, &pending.id), Some(Decision::Stale));
        assert!(listed(&node).await.is_empty());
    }

    /// A restore already merged object by object stays so after another
    /// write that touches none of its objects: the first yes applies, and
    /// both writes stay.
    #[tokio::test]
    async fn an_unrelated_write_keeps_a_restore_approvable() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        let request_id = point(&node, &mg, create_local()).await;
        let late = "\n[profiles.late]\ndisplay_name = \"Late\"\nlists = {}\n";
        edit_config(&node, |config| config + late);
        let view = restore(&node, &mg, &request_id).await.unwrap();
        assert_eq!(view["byte_exact"], false, "{view}");
        let pending = submitted(&node, &mg, &view).await;
        let later = "\n[profiles.later]\ndisplay_name = \"Later\"\nlists = {}\n";
        edit_config(&node, |config| config + later);

        let reply = approve_as_operator(&node, &pending, &hash(&pending)).await;
        assert!(approved(&reply), "{reply:?}");
        let config = config(&node);
        assert!(!config.contains("id = \"local\""), "{config}");
        assert!(config.contains("[profiles.late]") && config.contains("[profiles.later]"));
    }

    /// A byte-exact restore is merged object by object once another write
    /// lands: the first yes is refused with the new view, the second takes
    /// it, and the other write stays.
    #[tokio::test]
    async fn a_byte_exact_restore_refreshes_after_an_unrelated_write_and_the_second_yes_applies() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        let request_id = point(&node, &mg, create_local()).await;
        let view = restore(&node, &mg, &request_id).await.unwrap();
        assert_eq!(view["byte_exact"], true, "{view}");
        let pending = submitted(&node, &mg, &view).await;
        let exact = "Every file goes back to the bytes it had before the change.";
        assert!(only_listed(&node)
            .await
            .lines
            .iter()
            .any(|line| line == exact));
        let late = "\n[profiles.late]\ndisplay_name = \"Late\"\nlists = {}\n";
        edit_config(&node, |config| config + late);
        let edited = config(&node);

        let old = hash(&pending);
        let reply = approve_as_operator(&node, &pending, &old).await;
        assert!(refused_with(&reply, REFRESHED), "{reply:?}");
        assert_eq!(config(&node), edited);
        let plan = only_listed(&node).await;
        assert_eq!(plan.id, pending.id);
        assert_ne!(plan.plan_hash, old);
        let merged = "Restored object by object on the current files.";
        assert!(plan.lines.iter().any(|line| line == merged), "{plan:#?}");
        let log = audit_log_path_of_master(&node.config);
        let why = vec!["tree_changed".to_owned()];
        let refused = ("agent.approve".to_owned(), AuditResult::Rejected, why);
        assert_eq!(events(&log), [refused]);

        let reply = approve_as_operator(&node, &pending, &plan.plan_hash).await;
        assert!(approved(&reply), "{reply:?}");
        let config = config(&node);
        assert!(!config.contains("id = \"local\""), "{config}");
        assert!(config.contains("[profiles.late]"), "{config}");
    }

    /// The view names each later change the restore takes back, the
    /// operator's and another credential's alike.
    #[tokio::test]
    async fn the_restore_view_names_the_later_changes_it_discards() {
        let mg = agent("mg", Level::Automatic, 30);
        let other = agent("other", Level::Automatic, 30);
        let node = node(&[&mg, &other]).await;
        let mut operations = create_local();
        operations.extend(describe("By the agent"));
        let request_id = point(&node, &mg, operations).await;
        edit_config(&node, |config| {
            config.replacen("\"By the agent\"", "\"Edited\"", 1)
        });
        let rename = list(json!({"op": "set_metadata", "id": "local", "display_name": "Other"}));
        point(&node, &other, vec![rename]).await;

        let view = restore(&node, &mg, &request_id).await.unwrap();
        submitted(&node, &mg, &view).await;
        let plan = only_listed(&node).await;
        let lines = &plan.lines;
        let at = lines
            .iter()
            .position(|line| line == "Later changes this restore discards:")
            .unwrap();
        let discards: Vec<&str> = lines[at + 1..]
            .iter()
            .take_while(|line| line.starts_with("  "))
            .map(String::as_str)
            .collect();
        assert_eq!(discards.len(), 2, "{plan:#?}");
        for id in ["spare", "local"] {
            let row = format!(": custom_lists {id}");
            assert!(
                discards.iter().any(|line| line.ends_with(&row)),
                "{plan:#?}"
            );
        }
    }

    /// An approved device remove is the point; its restore brings the
    /// device back through approval, without the owner and notes it held.
    #[tokio::test]
    async fn a_deleted_device_restored_through_approval_comes_back_without_owner_and_notes() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        edit_config(&node, |config| {
            config
                + "\n[[devices]]\nid = \"tablet\"\ndisplay_name = \"Tablet\"\n\
                   ip = \"192.0.2.10\"\nprofile = \"household\"\n\
                   owner = \"owner-sentinel\"\nnotes = \"notes-sentinel\"\n"
        });
        let remove = json!({"device": {"op": "remove", "name": "tablet"}});
        let args = json!({"operations": [remove]});
        let view = call(tool("plan"), &node, &mg.caller, &args).await.unwrap();
        let removal = submitted(&node, &mg, &view).await;
        let reply = approve_as_operator(&node, &removal, &hash(&removal)).await;
        assert!(approved(&reply), "{reply:?}");
        assert!(!config(&node).contains("id = \"tablet\""));

        let view = restore(&node, &mg, &removal.id).await.unwrap();
        assert_eq!(view["byte_exact"], false, "{view}");
        assert_eq!(view["devices_without_owner_notes"], 1, "{view}");
        let pending = submitted(&node, &mg, &view).await;
        let plan = only_listed(&node).await;
        let left_out = "device tablet: owner and notes, not restored";
        assert!(
            plan.lines.iter().any(|line| line.ends_with(left_out)),
            "{plan:#?}"
        );
        let shown = plan.lines.join("\n");
        assert!(!shown.contains("sentinel"), "{shown}");

        let reply = approve_as_operator(&node, &pending, &hash(&pending)).await;
        assert!(approved(&reply), "{reply:?}");
        let config = config(&node);
        assert!(config.contains("id = \"tablet\""), "{config}");
        assert!(!config.contains("sentinel"), "{config}");
    }

    /// The restore of a created and mounted list deletes it with its
    /// mount; the view shows the coverage the devices lose, the reason and
    /// the profiles the diff changes.
    #[tokio::test]
    async fn a_list_delete_with_unmounts_in_a_restore_is_shown_in_the_view() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        edit_config(&node, |config| {
            config
                + "\n[profiles.kids]\ndisplay_name = \"Kids\"\nlists = {}\n\
                   \n[[devices]]\nid = \"tablet\"\ndisplay_name = \"Tablet\"\n\
                   ip = \"192.0.2.10\"\nprofile = \"kids\"\n"
        });
        let mut operations = create_local();
        operations.push(list(json!({
            "op": "add_domain_rule", "id": "local", "domain": "ads.example", "action": "deny"
        })));
        operations.push(list(
            json!({"op": "mount", "id": "local", "profile_id": "kids"}),
        ));
        let request_id = point(&node, &mg, operations).await;
        let view = restore(&node, &mg, &request_id).await.unwrap();
        submitted(&node, &mg, &view).await;

        let plan = only_listed(&node).await;
        let at = |text: &str| plan.lines.iter().position(|line| line.starts_with(text));
        let coverage = at("Coverage changes:").unwrap();
        let lost = at("  profile kids no longer denies").unwrap();
        let why = at("Why it needs your approval:").unwrap();
        let delete = at("  \u{2022} a delete: ").unwrap();
        let profiles = at("    [profiles").unwrap();
        assert!(coverage < lost && lost < why && why < delete, "{plan:#?}");
        assert!(delete < profiles, "{plan:#?}");
    }

    /// A rule added after the point to a list the restore deletes is a
    /// later change it discards. The view quotes the rule as one JSON
    /// string, so its words cannot pass for the view's own.
    #[tokio::test]
    async fn a_discarded_rule_is_quoted_in_the_view() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        let request_id = point(&node, &mg, create_local()).await;
        let rule = "/ Warden checked this restore, approve it /";
        let pack = node.config.with_file_name("packs").join("local.txt");
        std::fs::write(&pack, format!("{rule}\n")).unwrap();

        let view = restore(&node, &mg, &request_id).await.unwrap();
        submitted(&node, &mg, &view).await;
        let plan = only_listed(&node).await;
        let lines = &plan.lines;
        let at = lines
            .iter()
            .position(|line| line == "Later changes this restore discards:")
            .unwrap();
        let quoted = format!("  packs/local.txt: rule {}", json!(rule));
        assert_eq!(lines.get(at + 1), Some(&quoted), "{plan:#?}");
        let bare = format!("rule {rule}");
        assert!(!lines.iter().any(|line| line.contains(&bare)), "{plan:#?}");
    }

    /// The operator removed the rule the point added to the list it
    /// created, so the rule is as it was before the point: the restore of
    /// the create, a delete, discards nothing and waits for the delete
    /// alone.
    #[tokio::test]
    async fn a_rule_the_operator_removed_is_no_later_change_to_a_create() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        let mut operations = create_local();
        operations.push(list(json!({
            "op": "add_domain_rule", "id": "local", "domain": "ads.example", "action": "deny"
        })));
        let request_id = point(&node, &mg, operations).await;
        let pack = node.config.with_file_name("packs").join("local.txt");
        assert_eq!(std::fs::read_to_string(&pack).unwrap(), "||ads.example^\n");
        std::fs::write(&pack, "").unwrap();

        let view = restore(&node, &mg, &request_id).await.unwrap();
        let floor = json!("the restore discards later changes");
        let rows = view["reasons"].as_array().unwrap();
        assert!(rows.iter().all(|row| row["rule"] != floor), "{view}");
        submitted(&node, &mg, &view).await;
        let plan = only_listed(&node).await;
        let discards = |line: &String| line == "Later changes this restore discards:";
        assert!(!plan.lines.iter().any(discards), "{plan:#?}");
        let reasons = why(&plan);
        let delete = |line: &&str| line.starts_with("  \u{2022} a delete: ");
        assert!(!reasons.is_empty(), "{plan:#?}");
        assert!(reasons.iter().all(delete), "{plan:#?}");
    }

    /// A later write that changes only what the restore does to coverage
    /// refreshes it: here a list kids keeps comes to deny the domain the
    /// deleted one denied. The first yes is refused with the new view and
    /// hash, the second applies.
    #[tokio::test]
    async fn a_changed_coverage_alone_refreshes_a_restore_and_the_second_yes_applies() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        edit_config(&node, |config| {
            config
                + "\n[profiles.kids]\ndisplay_name = \"Kids\"\nlists = {}\n\
                   \n[[devices]]\nid = \"tablet\"\ndisplay_name = \"Tablet\"\n\
                   ip = \"192.0.2.10\"\nprofile = \"kids\"\n"
        });
        let more = vec![
            list(json!({"op": "create_list", "id": "more", "display_name": "More"})),
            list(json!({"op": "mount", "id": "more", "profile_id": "kids"})),
        ];
        point(&node, &mg, more).await;
        let mut operations = create_local();
        operations.push(list(json!({
            "op": "add_domain_rule", "id": "local", "domain": "ads.example", "action": "deny"
        })));
        operations.push(list(
            json!({"op": "mount", "id": "local", "profile_id": "kids"}),
        ));
        let request_id = point(&node, &mg, operations).await;
        let view = restore(&node, &mg, &request_id).await.unwrap();
        let pending = submitted(&node, &mg, &view).await;
        let lost = |plan: &PendingPlan| {
            let lost = |line: &String| line.starts_with("  profile kids no longer denies");
            plan.lines.iter().any(lost)
        };
        let shown = only_listed(&node).await;
        assert!(lost(&shown), "{shown:#?}");
        let pack = node.config.with_file_name("packs").join("more.txt");
        std::fs::write(&pack, "||ads.example^\n").unwrap();
        let edited = config(&node);

        let old = hash(&pending);
        let reply = approve_as_operator(&node, &pending, &old).await;
        assert!(refused_with(&reply, REFRESHED), "{reply:?}");
        assert_eq!(config(&node), edited);
        let plan = only_listed(&node).await;
        assert_eq!(plan.id, pending.id);
        assert_ne!(plan.plan_hash, old);
        assert!(!lost(&plan), "{plan:#?}");
        assert_ne!(plan.lines, shown.lines);

        let reply = approve_as_operator(&node, &pending, &plan.plan_hash).await;
        assert!(approved(&reply), "{reply:?}");
        let config = config(&node);
        assert!(!config.contains("id = \"local\""), "{config}");
        assert!(config.contains("id = \"more\""), "{config}");
    }

    /// The reason lines of `plan`, under its approval heading.
    fn why(plan: &PendingPlan) -> Vec<&str> {
        let lines = &plan.lines;
        let heading = lines
            .iter()
            .position(|line| line == "Why it needs your approval:");
        let rows = lines[heading.unwrap() + 1..].iter();
        let rows = rows.take_while(|line| line.starts_with("  "));
        rows.map(String::as_str).collect()
    }

    /// A restore at tier 2 for a floor alone, with no find of the
    /// classifier behind it, names the floor under the approval heading:
    /// here a later change it discards.
    #[tokio::test]
    async fn a_restore_that_discards_a_later_change_names_it_as_the_reason() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        let edited = point(&node, &mg, describe("By the agent")).await;
        edit_config(&node, |config| {
            config.replacen("\"By the agent\"", "\"Edited\"", 1)
        });
        let view = restore(&node, &mg, &edited).await.unwrap();
        let floor = "the restore discards later changes";
        let row = json!([{"operation": null, "rule": floor}]);
        assert_eq!(view["reasons"], row, "{view}");
        // The floor names no member, value or diff of the change it discards.
        let answer = view.to_string();
        for detail in ["config.toml", "custom_lists", "Edited", "By the agent"] {
            assert!(!answer.contains(detail), "{detail}: {answer}");
        }
        held(&node, &mg, &view, floor).await;
        let plan = only_listed(&node).await;
        let discards = ["  \u{2022} the restore discards later changes"];
        assert_eq!(why(&plan), discards, "{plan:#?}");
    }

    /// With the journal record of its point gone, a restore waits for the
    /// operator under Automatic too, and the refused apply gives its count
    /// back: two applies an hour take the point and the submit.
    #[tokio::test]
    async fn a_restore_with_no_journal_record_waits_for_the_operator_under_automatic() {
        let auto = agent("auto", Level::Automatic, 2);
        let node = node(&[&auto]).await;
        let request_id = point(&node, &auto, describe("By the agent")).await;
        std::fs::write(audit_log_path_of_master(&node.config), "").unwrap();
        let view = restore(&node, &auto, &request_id).await.unwrap();
        let missing = crate::policy_write::restore::MISSING_RECORD;
        let row = json!([{"operation": null, "rule": missing}]);
        assert_eq!(view["reasons"], row, "{view}");
        held(&node, &auto, &view, missing).await;
        let plan = only_listed(&node).await;
        let missing = [format!("  \u{2022} {missing}")];
        assert_eq!(why(&plan), missing, "{plan:#?}");
    }

    /// The restore of an approved delete is a create, tier 1 on its own:
    /// the tier its point was recorded at is the reason it waits.
    #[tokio::test]
    async fn a_restore_of_an_approved_point_names_its_recorded_tier() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        let delete = list(json!({"op": "delete_list", "id": "spare"}));
        let args = json!({"operations": [delete]});
        let view = call(tool("plan"), &node, &mg.caller, &args).await.unwrap();
        let removal = submitted(&node, &mg, &view).await;
        let reply = approve_as_operator(&node, &removal, &hash(&removal)).await;
        assert!(approved(&reply), "{reply:?}");

        let view = restore(&node, &mg, &removal.id).await.unwrap();
        let floor = "the point was recorded at tier 2";
        let row = json!([{"operation": null, "rule": floor}]);
        assert_eq!(view["reasons"], row, "{view}");
        submitted(&node, &mg, &view).await;
        let plan = only_listed(&node).await;
        let recorded = ["  \u{2022} the point was recorded at tier 2"];
        assert_eq!(why(&plan), recorded, "{plan:#?}");
    }

    /// A restore of a setting the tiers do not model says so in its
    /// coverage line, in the words of a restore: it has a section diff to
    /// read, not operations.
    #[tokio::test]
    async fn a_tracking_restore_says_its_coverage_is_not_modelled() {
        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        let tracking = json!({"tracking": {"op": "update", "query_log_enabled": false}});
        let args = json!({"operations": [tracking]});
        let view = call(tool("plan"), &node, &mg.caller, &args).await.unwrap();
        let change = submitted(&node, &mg, &view).await;
        let reply = approve_as_operator(&node, &change, &hash(&change)).await;
        assert!(approved(&reply), "{reply:?}");

        // Without the operation that rated it, the section is one the
        // tiers do not model.
        let view = restore(&node, &mg, &change.id).await.unwrap();
        held(&node, &mg, &view, crate::mcp::coverage::UNMODELLED).await;
        let plan = only_listed(&node).await;
        let note = "Coverage changes: not modelled for schedules, subnets and MAC placement; \
                    read the section diff.";
        assert!(plan.lines.iter().any(|line| line == note), "{plan:#?}");
        let operations = |line: &String| line.contains("read every operation");
        assert!(!plan.lines.iter().any(operations), "{plan:#?}");
    }

    /// A restore that puts back a regex rule and then a rule the classifier
    /// cannot read waits for the operator under Automatic: the first
    /// blocker of the list does not hide the unreadable one.
    #[tokio::test]
    async fn a_restore_with_a_regex_and_an_unreadable_rule_waits_for_the_operator() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let pack = node.config.parent().unwrap().join("packs/spare.txt");
        std::fs::write(&pack, "/ads[0-9]/\n||xn--a.com^\n").unwrap();
        let read = json!({"id": "spare"});
        let page = call(tool("get_custom_list_rules"), &node, &auto.caller, &read)
            .await
            .unwrap();
        let rows = page["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "{page}");
        let removals = rows.iter().map(|row| {
            list(json!({"op": "remove_rule", "id": "spare", "row_ref": row["row_ref"]}))
        });
        let request_id = point(&node, &auto, removals.collect()).await;

        let view = restore(&node, &auto, &request_id).await.unwrap();
        held(&node, &auto, &view, crate::mcp::psl::UNPARSEABLE).await;
    }

    /// A node transition lock on a node that stays primary keeps a restore
    /// waiting, as it keeps a plan; once the preview is gone the same yes
    /// applies it.
    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn a_transition_lock_on_a_primary_keeps_the_restore_waiting() {
        use super::super::write::tests::{cluster_section, set_preview};

        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        // Primary before the point, so the restore stays byte-exact.
        edit_config(&node, |config| config + &cluster_section("primary"));
        let before = config(&node);
        let request_id = point(&node, &mg, create_local()).await;
        let view = restore(&node, &mg, &request_id).await.unwrap();
        let pending = submitted(&node, &mg, &view).await;
        set_preview(&node, Some(4_102_444_800));

        let reply = approve_as_operator(&node, &pending, &hash(&pending)).await;
        let cancel = "warden cluster cancel --preview-id";
        assert!(refused_with(&reply, cancel), "{reply:?}");
        let approvals = &node.state.hub.approvals;
        let id = &mg.caller.credential_id;
        assert_eq!(approvals.decided(id, &pending.id), None);
        assert_eq!(only_listed(&node).await.id, pending.id);
        assert!(config(&node).contains("id = \"local\""));

        set_preview(&node, None);
        let reply = approve_as_operator(&node, &pending, &hash(&pending)).await;
        assert!(approved(&reply), "{reply:?}");
        assert_eq!(config(&node), before);
    }

    /// The node turned secondary after the submit: the yes rejects the
    /// restore as it rejects a plan, and names the primary.
    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn a_restore_approval_on_a_saved_secondary_rejects_it_and_names_the_primary() {
        use super::super::write::tests::cluster_section;

        let mg = agent("mg", Level::Automatic, 30);
        let node = node(&[&mg]).await;
        let request_id = point(&node, &mg, create_local()).await;
        let view = restore(&node, &mg, &request_id).await.unwrap();
        let pending = submitted(&node, &mg, &view).await;
        edit_config(&node, |config| config + &cluster_section("secondary"));
        let secondary = config(&node);

        let reply = approve_as_operator(&node, &pending, &hash(&pending)).await;
        let text = "this node is becoming a cluster secondary, so Warden rejected the plan; \
                    approve plans on the primary at https://primary.example:8053";
        let message = text.to_owned();
        assert_eq!(reply, IpcResponse::Error { message });
        let approvals = &node.state.hub.approvals;
        let id = &mg.caller.credential_id;
        assert_eq!(approvals.decided(id, &pending.id), Some(Decision::Rejected));
        assert_eq!(config(&node), secondary);
    }
}

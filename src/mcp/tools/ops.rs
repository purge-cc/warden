//! The cache flush and list refresh tools. Each is tier 1 with no plan: one
//! call is one step, as the tool says, with no engine in between.
//!
//! Both are flagged for the client to confirm with the person and go to
//! Automatic credentials only: Warden cannot queue them for the operator.
//! They act on the daemon in-process, not through the read allowlist, which
//! stays reads only, and write an `agent_access` record that names the
//! credential: the record is where an operator finds who flushed or
//! refreshed. A flush and a refresh each have a window of one call a minute
//! per credential (`Limits::take_flush`).

use std::sync::Arc;
use std::time::Instant;

use rmcp::model::CallToolResult;
use serde_json::{json, Map, Value};
use time::OffsetDateTime;

use super::cap::finish;
use super::read::{no_arguments, refuse_arguments};
use super::write::{append, credentials_on_disk, limit_hit, record, still_allowed};
use crate::config::audit::AuditResult;
use crate::ipc::errors::IpcError;
use crate::ipc::socket_server::start_force_list_refresh;
use crate::mcp::access::Caller;
use crate::mcp::catalog::{Access, ToolError, ToolFuture, ToolSpec};
use crate::mcp::credential::{self, utc_date, Level};
use crate::mcp::dispatch::full_domain;
use crate::mcp::limits::FlushKind;
use crate::mcp::McpState;

pub static TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "flush_cache_confirmed",
        description: "Flush Warden's DNS answer cache once the person confirms it; only an \
                      Automatic credential has this tool. Pass domain, a full domain name such \
                      as ads.example, to drop the cached answers for that name only, or \
                      nothing to drop every cached answer. The next query for a dropped name \
                      goes upstream again, so a flush changes no policy and is safe to repeat. \
                      A credential may flush once a minute; a list refresh has a minute of its \
                      own. The answer names what was flushed.",
        input_schema: flush_schema,
        access: Access::Confirmed,
        secondary_ok: false,
        idempotent: true,
        handler: flush_cache_confirmed,
    },
    ToolSpec {
        name: "refresh_lists_confirmed",
        description: "Refresh every blocklist this Warden node has configured now, instead of \
                      at each list's next due time, once the person confirms it; only an \
                      Automatic credential has this tool. It takes no argument, no URL and no \
                      list name, and it adds or changes no list. A refresh downloads the lists, \
                      which costs bandwidth and, on a large set of lists, memory, so a \
                      credential may refresh once a minute; a cache flush has a minute of its \
                      own. The answer comes when the list manager has taken the request, not \
                      when the lists are loaded: it gives refresh, one of started, \
                      joined_in_flight, queued or coalesced_queued. Read each list's outcome \
                      with list_blocklists. refresh_busy means the manager is serving other \
                      refresh requests; wait a minute and call again.",
        input_schema: no_arguments,
        access: Access::Confirmed,
        secondary_ok: false,
        idempotent: true,
        handler: refresh_lists_confirmed,
    },
];

/// The longest domain name, in octets.
const MAX_DOMAIN: usize = 253;

const BAD_FLUSH: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "a cache flush takes only domain, which is optional: a full domain name such as \
           ads.example drops that name, and no domain drops every cached answer",
};

const REFRESH_BUSY: ToolError = ToolError::Daemon {
    code: "refresh_busy",
    text: "Warden is serving other list refresh or forget requests and took no more; read \
           list_blocklists for their progress, and call again in a minute",
};

const REFRESH_UNAVAILABLE: ToolError = ToolError::Daemon {
    code: "unavailable",
    text: "the list manager did not take the refresh; call again in a minute, and if this \
           keeps happening, ask the operator to check the Warden log",
};

const FAILED: ToolError = ToolError::Daemon {
    code: "daemon_error",
    text: "the Warden daemon could not take this call; the operator can check its log",
};

fn flush_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"domain": {"type": "string", "maxLength": MAX_DOMAIN}},
        "additionalProperties": false,
    })
}

#[derive(Clone, Copy)]
enum Op {
    Flush,
    Refresh,
}

impl Op {
    fn action(self) -> &'static str {
        match self {
            Self::Flush => "agent.flush",
            Self::Refresh => "agent.refresh",
        }
    }

    fn kind(self) -> FlushKind {
        match self {
            Self::Flush => FlushKind::Cache,
            Self::Refresh => FlushKind::Lists,
        }
    }

    /// The domain a flush drops, `None` for the whole cache. A refresh
    /// takes nothing, so it is always `None`.
    fn target(self, args: &Map<String, Value>) -> Result<Option<String>, ToolError> {
        match (self, args.len(), args.get("domain")) {
            (Self::Refresh, _, _) => refuse_arguments(args).map(|()| None),
            (Self::Flush, 0, _) => Ok(None),
            (Self::Flush, 1, Some(Value::String(name))) => {
                full_domain(name).map(Some).ok_or(BAD_FLUSH)
            }
            (Self::Flush, _, _) => Err(BAD_FLUSH),
        }
    }
}

fn flush_cache_confirmed(
    state: Arc<McpState>,
    caller: Caller,
    args: Map<String, Value>,
) -> ToolFuture {
    Box::pin(run(state, caller, args, Op::Flush))
}

fn refresh_lists_confirmed(
    state: Arc<McpState>,
    caller: Caller,
    args: Map<String, Value>,
) -> ToolFuture {
    Box::pin(run(state, caller, args, Op::Refresh))
}

/// Check the credential and the arguments, take the minute, check the
/// credential in the config on disk, then act. A call refused for either
/// first check takes no minute and leaves a record, so the operator sees a
/// revoked credential still trying; the record comes once a minute for each
/// credential, kind and reason, so a loop of refused calls does not flood
/// the audit log.
async fn run(
    state: Arc<McpState>,
    caller: Caller,
    args: Map<String, Value>,
    op: Op,
) -> Result<CallToolResult, ToolError> {
    run_at(state, caller, args, op, Instant::now()).await
}

/// [`run`] at `now`, which the limit windows read.
async fn run_at(
    state: Arc<McpState>,
    caller: Caller,
    args: Map<String, Value>,
    op: Op,
    now: Instant,
) -> Result<CallToolResult, ToolError> {
    // The credential first, so a stale call gets the refusal that tells its
    // client to reconnect, whatever it sent.
    let caller = match still_allowed(&state, &caller, Access::Confirmed) {
        Ok(live) => live,
        Err(reason) => {
            reject(&state, &caller, op, reason, now).await;
            return Err(ToolError::NotForCredential);
        }
    };
    let target = match op.target(&args) {
        Ok(target) => target,
        Err(refusal) => {
            reject(&state, &caller, op, refusal.code(), now).await;
            return Err(refusal);
        }
    };
    let taken = state
        .hub
        .limits
        .take_flush(&caller.credential_id, op.kind(), now);
    if let Err(hit) = taken {
        return Err(limit_hit(&state, &caller, hit).await);
    }
    // As an apply's guard does under the config write lock: the config on
    // disk must say Automatic, also when no reload applied a change. After
    // the minute, so a loop of calls reads the tree once a minute at most.
    if let Some(reason) = not_automatic_on_disk(&state, &caller).await {
        reject(&state, &caller, op, reason, now).await;
        return Err(ToolError::NotForCredential);
    }
    // The action and its record finish in a task of their own, so a dropped
    // call (a timeout, a hang-up) never leaves an action unrecorded.
    let task = tokio::spawn(async move {
        match op {
            Op::Flush => flush(&state, &caller, target).await,
            Op::Refresh => refresh(&state, &caller).await,
        }
    });
    task.await.unwrap_or(Err(FAILED))
}

/// Why the config on disk no longer holds the caller as an Automatic
/// credential; `None` while it does, or with no config file to read.
async fn not_automatic_on_disk(state: &McpState, caller: &Caller) -> Option<&'static str> {
    let config = state.daemon.config_path.as_deref()?;
    let now = OffsetDateTime::now_utc();
    // A config that does not load refuses, as the apply's guard does.
    let Some(set) = credentials_on_disk(config, now).await else {
        return Some("config_unreadable");
    };
    let id = &caller.credential_id;
    credential::change(&set, id, &caller.hash, Level::Automatic, utc_date(now))
}

/// The record of a call refused before it acted, with the reason or the
/// code of the refusal; the limiter lets one through a minute.
async fn reject(state: &McpState, caller: &Caller, op: Op, code: &str, now: Instant) {
    if !state
        .hub
        .limits
        .note_reject(&caller.credential_id, op.kind(), code, now)
    {
        return;
    }
    let record = record(&caller.credential_id, op.action(), AuditResult::Rejected)
        .with_errors([code.to_owned()]);
    append(state, record).await;
}

async fn flush(
    state: &McpState,
    caller: &Caller,
    domain: Option<String>,
) -> Result<CallToolResult, ToolError> {
    let cache = &state.daemon.cache;
    match &domain {
        Some(name) => cache.invalidate_domain(name).await,
        None => cache.clear().await,
    }
    let target = domain.unwrap_or_else(|| "*".to_owned());
    let record = record(&caller.credential_id, Op::Flush.action(), AuditResult::Ok)
        .with_target_id(target.clone());
    append(state, record).await;
    let summary = if target == "*" {
        "Warden dropped every cached answer.".to_owned()
    } else {
        format!("Warden dropped the cached answers for {target}.")
    };
    finish(json!({"flushed": target}), summary)
}

async fn refresh(state: &McpState, caller: &Caller) -> Result<CallToolResult, ToolError> {
    let action = Op::Refresh.action();
    match start_force_list_refresh(&state.daemon).await {
        Ok(disposition) => {
            append(
                state,
                record(&caller.credential_id, action, AuditResult::Ok),
            )
            .await;
            let name = disposition.as_str();
            let summary = format!(
                "The list manager took the refresh ({name}) and runs it in the background. \
                 Read each list's outcome with list_blocklists."
            );
            finish(json!({"refresh": name}), summary)
        }
        Err(error) => {
            let refusal = match error {
                IpcError::ListRefreshBusy => REFRESH_BUSY,
                _ => REFRESH_UNAVAILABLE,
            };
            let record = record(&caller.credential_id, action, AuditResult::Rejected)
                .with_errors([refusal.code().to_owned()]);
            append(state, record).await;
            Err(refusal)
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
    use std::path::Path;
    use std::sync::Mutex;
    use std::time::Duration;

    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};

    use super::super::write::tests::{agent, call, code, events, node, text, Node};
    use super::*;
    use crate::config::audit::{AuditEvent, AuditRecord, UorAuditOrigin};
    use crate::ipc::socket_server::ListManagerEndpoint;
    use crate::lists::manager::{
        ForceRefreshCompletion, ListManagerCommand, ListManagerCommandDisposition,
    };
    use crate::lists::status::ListStatusRegistry;
    use crate::mcp::catalog::{visible, Access};
    use crate::mcp::notices::NoticeKind;

    const NAMES: [&str; 2] = ["flush_cache_confirmed", "refresh_lists_confirmed"];

    /// The agent write records in the audit log at `path`.
    fn records(path: &Path) -> Vec<AuditRecord> {
        crate::config::audit::tail(path, 10_000)
            .unwrap()
            .into_iter()
            .map(|(_, record)| record.unwrap())
            .filter(|record| record.event == AuditEvent::AgentAccess)
            .collect()
    }

    /// Cache `name` for type A, with a record of its own.
    async fn cached(node: &Node, name: &str) {
        let record = Record::from_rdata(
            Name::from_ascii(format!("{name}.")).unwrap(),
            300,
            RData::A(A([192, 0, 2, 1].into())),
        );
        let cache = &node.state.daemon.cache;
        let (class, code) = (DNSClass::IN, ResponseCode::NoError);
        let insert = cache.insert(name, RecordType::A, class, vec![record], code, None, None);
        insert.await;
    }

    async fn is_cached(node: &Node, name: &str) -> bool {
        let cache = &node.state.daemon.cache;
        let found = cache.lookup(name, RecordType::A, DNSClass::IN, None).await;
        found.fresh().is_some()
    }

    /// Free the minute of `node`'s credential, as a minute passing would.
    fn next_minute(node: &Node, id: &str) {
        node.state.hub.limits.forget(id);
    }

    /// A list manager that takes each refresh as `disposition` and never
    /// completes it: it keeps every completion sender open. The senders
    /// come back for the test to look at.
    fn accepting(
        node: &Node,
        disposition: ListManagerCommandDisposition,
    ) -> Arc<Mutex<Vec<tokio::sync::oneshot::Sender<ForceRefreshCompletion>>>> {
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let endpoint = ListManagerEndpoint::running(tx);
        node.state.daemon.list_cmd_tx.store(Arc::new(endpoint));
        let held = Arc::new(Mutex::new(Vec::new()));
        let keep = Arc::clone(&held);
        tokio::spawn(async move {
            while let Some(command) = rx.recv().await {
                let ListManagerCommand::ForceRefresh {
                    accepted,
                    completion,
                } = command
                else {
                    panic!("only a force refresh is sent");
                };
                accepted.send(disposition).unwrap();
                keep.lock().unwrap().push(completion);
            }
        });
        held
    }

    async fn call_within_a_few_seconds(
        handler: fn(Arc<McpState>, Caller, Map<String, Value>) -> ToolFuture,
        node: &Node,
        caller: &Caller,
        args: &Value,
    ) -> Result<Value, ToolError> {
        let pending = call(handler, node, caller, args);
        let answer = tokio::time::timeout(Duration::from_secs(3), pending).await;
        answer.expect("the tool answers without waiting for the refresh to end")
    }

    #[tokio::test]
    async fn flush_cache_drops_one_name_or_the_whole_cache_and_is_recorded() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let id = auto.caller.credential_id.as_str();
        cached(&node, "ads.example").await;
        cached(&node, "keep.example").await;

        // Mixed case and a trailing dot are the same name.
        let args = json!({"domain": "ADS.example."});
        let flushed = call(flush_cache_confirmed, &node, &auto.caller, &args)
            .await
            .unwrap();
        assert_eq!(flushed, json!({"flushed": "ads.example"}));
        assert!(!is_cached(&node, "ads.example").await);
        assert!(is_cached(&node, "keep.example").await);

        next_minute(&node, id);
        let args = json!({});
        let flushed = call(flush_cache_confirmed, &node, &auto.caller, &args)
            .await
            .unwrap();
        assert_eq!(flushed, json!({"flushed": "*"}));
        assert!(!is_cached(&node, "keep.example").await);

        let records = records(&node.audit);
        let seen: Vec<_> = records
            .iter()
            .map(|record| {
                (
                    record.action.as_deref(),
                    record.target_id.as_deref(),
                    record.actor.as_deref(),
                    record.origin,
                    record.result,
                )
            })
            .collect();
        let actor = format!("mcp:{id}");
        let ok = |target| {
            let origin = Some(UorAuditOrigin::Mcp);
            let result = AuditResult::Ok;
            (
                Some("agent.flush"),
                Some(target),
                Some(actor.as_str()),
                origin,
                result,
            )
        };
        assert_eq!(seen, [ok("ads.example"), ok("*")]);
    }

    #[tokio::test]
    async fn a_bad_argument_is_refused_takes_no_minute_and_is_recorded_once() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let held = accepting(&node, ListManagerCommandDisposition::Started);
        let bad = [
            json!({"domain": "com"}),
            json!({"domain": "has space.example"}),
            json!({"domain": ""}),
            json!({"domain": 5}),
            json!({"domain": null}),
            json!({"other": "ads.example"}),
            json!({"domain": "ads.example", "other": 1}),
        ];
        for args in &bad {
            let refused = call(flush_cache_confirmed, &node, &auto.caller, args)
                .await
                .unwrap_err();
            assert_eq!(code(&refused), "invalid_argument", "{args}");
        }
        for _ in 0..2 {
            let refused = call(
                refresh_lists_confirmed,
                &node,
                &auto.caller,
                &json!({"url": "https://x.example"}),
            )
            .await
            .unwrap_err();
            assert_eq!(code(&refused), "invalid_argument");
        }
        // No refusal took a minute: both kinds still pass.
        let args = json!({"domain": "ads.example"});
        let ok = call(flush_cache_confirmed, &node, &auto.caller, &args).await;
        assert_eq!(ok.unwrap(), json!({"flushed": "ads.example"}));
        let args = json!({});
        let ok = call_within_a_few_seconds(refresh_lists_confirmed, &node, &auto.caller, &args);
        assert_eq!(ok.await.unwrap(), json!({"refresh": "started"}));
        assert_eq!(
            held.lock().unwrap().len(),
            1,
            "only the valid call reached the manager"
        );

        let rejected: Vec<_> = records(&node.audit)
            .into_iter()
            .filter(|record| record.result == AuditResult::Rejected)
            .map(|record| (record.action.unwrap(), record.errors))
            .collect();
        let refusal = |action: &str| (action.to_owned(), vec!["invalid_argument".to_owned()]);
        // Seven bad flushes and two bad refreshes made one record of each.
        assert_eq!(rejected, [refusal("agent.flush"), refusal("agent.refresh")]);
    }

    #[tokio::test]
    async fn a_loop_of_refused_calls_writes_one_record_a_minute_and_the_refusal_stays() {
        let auto = agent("auto", Level::Automatic, 30);
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&auto, &mg]).await;
        let t0 = Instant::now();
        let minute = Duration::from_secs(60);
        let bad = json!({"domain": "com"});
        let args = |value: &Value| match value {
            Value::Object(map) => map.clone(),
            _ => panic!("arguments are an object"),
        };
        // Authenticated as Automatic before a reload lowered it.
        let stale = Caller {
            level: Level::Automatic,
            ..mg.caller.clone()
        };
        let attempt = |caller: &Caller, at| {
            let state = Arc::clone(&node.state);
            run_at(state, caller.clone(), args(&bad), Op::Flush, at)
        };

        for _ in 0..100 {
            let refused = attempt(&auto.caller, t0).await.unwrap_err();
            assert_eq!(code(&refused), "invalid_argument");
            let refused = attempt(&stale, t0).await.unwrap_err();
            assert_eq!(refused, ToolError::NotForCredential);
        }
        let rejected = |node: &Node| {
            events(&node.audit)
                .into_iter()
                .map(|(action, result, errors)| (action, result, errors.concat()))
                .collect::<Vec<_>>()
        };
        let refusal = |code: &str| {
            (
                "agent.flush".to_owned(),
                AuditResult::Rejected,
                code.to_owned(),
            )
        };
        // Each reason has its window; the refusals themselves are unchanged.
        let first = [refusal("invalid_argument"), refusal("level_changed")];
        assert_eq!(rejected(&node), first);

        // Still inside the minute: nothing more. A minute after the record,
        // the next refusal writes one more.
        attempt(&auto.caller, t0 + minute - Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(rejected(&node), first);
        for _ in 0..100 {
            attempt(&auto.caller, t0 + minute).await.unwrap_err();
        }
        let second = [first.to_vec(), vec![refusal("invalid_argument")]].concat();
        assert_eq!(rejected(&node), second);
        // No refusal took a minute of the limit.
        let ok = call(flush_cache_confirmed, &node, &auto.caller, &json!({})).await;
        assert_eq!(ok.unwrap(), json!({"flushed": "*"}));
    }

    #[tokio::test]
    async fn a_flush_and_a_refresh_count_apart_and_a_kind_at_its_limit_notes_once() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let id = auto.caller.credential_id.as_str();
        accepting(&node, ListManagerCommandDisposition::Started);
        let args = json!({});
        call(flush_cache_confirmed, &node, &auto.caller, &args)
            .await
            .unwrap();
        // The refresh has its own minute.
        let ok = call_within_a_few_seconds(refresh_lists_confirmed, &node, &auto.caller, &args);
        ok.await.unwrap();

        for _ in 0..3 {
            let hit = call(flush_cache_confirmed, &node, &auto.caller, &args)
                .await
                .unwrap_err();
            assert_eq!(code(&hit), "rate_limited");
            assert!(text(&hit).contains("free at "), "{}", text(&hit));
        }
        let hit = call(refresh_lists_confirmed, &node, &auto.caller, &args)
            .await
            .unwrap_err();
        assert_eq!(code(&hit), "rate_limited");

        // One notice and one record for each kind that stayed at its limit,
        // not one for every refused call.
        let limits: Vec<_> = events(&node.audit)
            .into_iter()
            .filter(|(action, ..)| action == "agent.limit")
            .collect();
        let hit = (
            "agent.limit".to_owned(),
            AuditResult::Rejected,
            vec!["rate_limited".to_owned()],
        );
        assert_eq!(limits, [hit.clone(), hit]);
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
            [NoticeKind::FlushLimitHit, NoticeKind::FlushLimitHit]
        );

        // A minute frees both windows.
        next_minute(&node, id);
        call(flush_cache_confirmed, &node, &auto.caller, &args)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_stale_level_is_refused_before_it_takes_a_minute_and_is_recorded() {
        let mg = agent("mg", Level::AskForApproval, 30);
        let node = node(&[&mg]).await;
        let id = mg.caller.credential_id.as_str();
        // Authenticated as Automatic, before a reload lowered it.
        let stale = Caller {
            level: Level::Automatic,
            ..mg.caller.clone()
        };
        let args = json!({});
        let refused = call(flush_cache_confirmed, &node, &stale, &args)
            .await
            .unwrap_err();
        assert_eq!(refused, ToolError::NotForCredential);
        // Bad arguments from a stale client still get the same refusal.
        let bad = json!({"domain": "com"});
        let refused = call(refresh_lists_confirmed, &node, &stale, &bad)
            .await
            .unwrap_err();
        assert_eq!(refused, ToolError::NotForCredential);
        // The refusals took no minute.
        for kind in [FlushKind::Cache, FlushKind::Lists] {
            let free = node.state.hub.limits.take_flush(id, kind, Instant::now());
            assert!(free.is_ok(), "{kind:?}");
        }

        let refusal = |action: &str| {
            (
                action.to_owned(),
                AuditResult::Rejected,
                vec!["level_changed".to_owned()],
            )
        };
        let expected = [refusal("agent.flush"), refusal("agent.refresh")];
        assert_eq!(events(&node.audit), expected);
    }

    /// The config on disk must say Automatic when the flush runs, also
    /// when no reload applied the change; the call took its minute.
    #[tokio::test]
    async fn a_level_lowered_on_disk_without_a_reload_refuses_a_flush() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        cached(&node, "keep.example").await;
        let config = std::fs::read_to_string(&node.config).unwrap();
        let lowered = config.replace("level = \"automatic\"", "level = \"ask-for-approval\"");
        assert_ne!(lowered, config);
        std::fs::write(&node.config, lowered).unwrap();
        let refused = call(flush_cache_confirmed, &node, &auto.caller, &json!({}))
            .await
            .unwrap_err();
        assert_eq!(refused, ToolError::NotForCredential);
        assert!(is_cached(&node, "keep.example").await);
        let id = auto.caller.credential_id.as_str();
        let taken = node
            .state
            .hub
            .limits
            .take_flush(id, FlushKind::Cache, Instant::now());
        assert!(taken.is_err(), "the refused flush took its minute");
        let refusal = (
            "agent.flush".to_owned(),
            AuditResult::Rejected,
            vec!["level_changed".to_owned()],
        );
        assert_eq!(events(&node.audit), [refusal]);
    }

    /// A new secret written under the same id with no reload refuses a
    /// flush the old secret authenticated.
    #[tokio::test]
    async fn a_secret_replaced_on_disk_without_a_reload_refuses_a_flush() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        cached(&node, "keep.example").await;
        let config = std::fs::read_to_string(&node.config).unwrap();
        let [old] = config
            .lines()
            .filter_map(|line| line.strip_prefix("hash = \"")?.strip_suffix('"'))
            .collect::<Vec<_>>()[..]
        else {
            panic!("{config}")
        };
        let replaced = config.replace(old, &credential::generate().hash);
        assert_ne!(replaced, config);
        std::fs::write(&node.config, replaced).unwrap();
        let refused = call(flush_cache_confirmed, &node, &auto.caller, &json!({}))
            .await
            .unwrap_err();
        assert_eq!(refused, ToolError::NotForCredential);
        assert!(is_cached(&node, "keep.example").await);
        let refusal = (
            "agent.flush".to_owned(),
            AuditResult::Rejected,
            vec!["credential_replaced".to_owned()],
        );
        assert_eq!(events(&node.audit), [refusal]);
    }

    #[tokio::test]
    async fn a_refresh_answers_at_acceptance_without_waiting_for_the_lists() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let id = auto.caller.credential_id.as_str();
        let args = json!({});
        for disposition in [
            ListManagerCommandDisposition::Started,
            ListManagerCommandDisposition::JoinedInFlight,
            ListManagerCommandDisposition::Queued,
            ListManagerCommandDisposition::CoalescedQueued,
        ] {
            let held = accepting(&node, disposition);
            let answer =
                call_within_a_few_seconds(refresh_lists_confirmed, &node, &auto.caller, &args);
            let answer = answer.await.unwrap();
            assert_eq!(answer, json!({"refresh": disposition.as_str()}));
            // The manager still holds the completion: nothing waited for it.
            assert_eq!(held.lock().unwrap().len(), 1);
            next_minute(&node, id);
        }
        let records = records(&node.audit);
        assert_eq!(records.len(), 4);
        for record in &records {
            assert_eq!(record.action.as_deref(), Some("agent.refresh"));
            assert_eq!(record.result, AuditResult::Ok);
            assert_eq!(record.actor.as_deref(), Some(format!("mcp:{id}").as_str()));
            assert_eq!(record.origin, Some(UorAuditOrigin::Mcp));
        }
    }

    #[tokio::test]
    async fn a_refresh_with_no_list_source_has_started() {
        let auto = agent("auto", Level::Automatic, 30);
        let mut node = node(&[&auto]).await;
        let state = Arc::get_mut(&mut node.state).unwrap();
        let daemon = Arc::get_mut(&mut state.daemon).unwrap();
        daemon.list_statuses = Some(Arc::new(ListStatusRegistry::new(&[])));
        let answer = call(refresh_lists_confirmed, &node, &auto.caller, &json!({})).await;
        assert_eq!(answer.unwrap(), json!({"refresh": "started"}));
    }

    #[tokio::test]
    async fn a_busy_or_missing_manager_is_a_fixed_refusal_that_still_costs_the_minute() {
        let auto = agent("auto", Level::Automatic, 30);
        let node = node(&[&auto]).await;
        let id = auto.caller.credential_id.as_str();
        let args = json!({});

        // No manager and no registry.
        let refused = call(refresh_lists_confirmed, &node, &auto.caller, &args)
            .await
            .unwrap_err();
        assert_eq!(refused, REFRESH_UNAVAILABLE);
        next_minute(&node, id);

        // Every waiter slot taken.
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let endpoint = ListManagerEndpoint::Running {
            sender: tx,
            waiters: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        node.state.daemon.list_cmd_tx.store(Arc::new(endpoint));
        let refused = call(refresh_lists_confirmed, &node, &auto.caller, &args)
            .await
            .unwrap_err();
        assert_eq!(refused, REFRESH_BUSY);
        let again = call(refresh_lists_confirmed, &node, &auto.caller, &args)
            .await
            .unwrap_err();
        assert_eq!(code(&again), "rate_limited");

        let refusals: Vec<_> = events(&node.audit)
            .into_iter()
            .filter(|(action, ..)| action == "agent.refresh")
            .collect();
        let refusal = |code: &str| {
            (
                "agent.refresh".to_owned(),
                AuditResult::Rejected,
                vec![code.to_owned()],
            )
        };
        assert_eq!(refusals, [refusal("unavailable"), refusal("refresh_busy")]);
    }

    #[test]
    fn the_two_tools_are_idempotent_not_destructive_and_flagged() {
        for name in NAMES {
            let spec = crate::mcp::tools::find(name).unwrap();
            assert!(!spec.secondary_ok, "{name}");
            let tool = serde_json::to_value(spec.tool()).unwrap();
            let hints = &tool["annotations"];
            assert_eq!(hints["readOnlyHint"], false, "{name}");
            assert_eq!(hints["idempotentHint"], true, "{name}");
            assert_eq!(hints["destructiveHint"], false, "{name}");
            let flagged = tool["_meta"]["anthropic/requiresUserInteraction"] == true;
            assert!(flagged, "{name}");
        }
        // A tool that is not idempotent sets no idempotent hint at all.
        let status = crate::mcp::tools::find("get_status").unwrap();
        let status = serde_json::to_value(status.tool()).unwrap();
        assert!(status["annotations"].get("idempotentHint").is_none());
    }

    /// Warden cannot queue a flush or a refresh for the operator, so Ask
    /// for approval has neither.
    #[test]
    fn only_an_automatic_credential_lists_the_two_tools() {
        let seen = |level| {
            let caller = agent("ag", level, 30).caller;
            NAMES.map(|name| {
                let spec = crate::mcp::tools::find(name).unwrap();
                visible(&caller, spec.access)
            })
        };
        assert_eq!(seen(Level::ReadOnly), [false; 2]);
        assert_eq!(seen(Level::AskForApproval), [false; 2]);
        assert_eq!(seen(Level::Automatic), [true; 2]);
        for name in NAMES {
            let access = crate::mcp::tools::find(name).unwrap().access;
            assert_eq!(access, Access::Confirmed, "{name}");
        }
    }
}

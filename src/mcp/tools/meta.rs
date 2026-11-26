//! Tools about the server and the credential itself.

use std::sync::Arc;

use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{json, Map, Value};

use super::read::refuse_arguments;
use crate::mcp::access::Caller;
use crate::mcp::catalog::{Access, ToolError, ToolFuture, ToolSpec};
use crate::mcp::credential::Level;
use crate::mcp::{guide, McpState};

/// The version of the tool contract (names, arguments, result shapes),
/// apart from the Warden version. It may change before 1.0.
pub const CONTRACT_VERSION: &str = "0.1";

pub static TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "get_capabilities",
        description: "What this credential may do on this Warden server: the Warden and tool \
                      contract versions, the level (read-only, ask-for-approval or automatic), \
                      what it changes and how, and query-log access. Call it before planning a \
                      change.",
        input_schema: no_arguments,
        access: Access::Read,
        secondary_ok: true,
        idempotent: false,
        handler: get_capabilities,
    },
    ToolSpec {
        name: "get_guide",
        description: "The Warden agent guide, one topic or workflow per call, as text. Call it \
                      with no topic first: the answer lists every name with its title and a \
                      one-line summary. Then call it with topic set to one name to read it.",
        input_schema: get_guide_schema,
        access: Access::Read,
        secondary_ok: true,
        idempotent: false,
        handler: get_guide,
    },
];

const BAD_GUIDE_ARGUMENTS: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "get_guide takes topic, one of the names a call with no arguments lists",
};

fn no_arguments() -> Value {
    json!({"type": "object", "properties": {}, "additionalProperties": false})
}

fn get_guide_schema() -> Value {
    let names: Vec<&str> = guide::all().map(|entry| entry.name).collect();
    json!({
        "type": "object",
        "properties": {"topic": {"type": "string", "enum": names}},
        "additionalProperties": false,
    })
}

fn get_guide(_: Arc<McpState>, _: Caller, args: Map<String, Value>) -> ToolFuture {
    Box::pin(std::future::ready(guide_answer(&args)))
}

/// Text only, never cleaned or cut: the guide is fixed text built into the
/// binary, not data from the network. A refusal never quotes the value.
fn guide_answer(args: &Map<String, Value>) -> Result<CallToolResult, ToolError> {
    let text = match args.get("topic") {
        None if args.is_empty() => guide::index(),
        Some(Value::String(name)) if args.len() == 1 => guide::find(name)
            .ok_or(BAD_GUIDE_ARGUMENTS)?
            .body
            .to_owned(),
        _ => return Err(BAD_GUIDE_ARGUMENTS),
    };
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

fn get_capabilities(_: Arc<McpState>, caller: Caller, args: Map<String, Value>) -> ToolFuture {
    let answer =
        refuse_arguments(&args).map(|()| CallToolResult::structured(capabilities(&caller)));
    Box::pin(std::future::ready(answer))
}

/// No id, hash or secret: the result goes to the model provider. The
/// `changes` line follows `catalog::visible`.
fn capabilities(caller: &Caller) -> Value {
    let changes = match caller.level {
        Level::ReadOnly => "none: this credential reads only",
        Level::AskForApproval => {
            "every plan is sent with submit and applies only after the operator approves it in \
             Warden; the changes no agent may make are refused"
        }
        Level::Automatic => {
            "plans apply with apply_confirmed, which the client may confirm with the person; \
             Warden cannot check that it asks, so show the plan and ask first; the changes no \
             agent may make are refused"
        }
    };
    json!({
        "warden_version": env!("CARGO_PKG_VERSION"),
        "contract_version": CONTRACT_VERSION,
        "level": caller.level.as_str(),
        "changes": changes,
        "query_logs": caller.logs,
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
    use std::path::Path;

    use super::*;
    use crate::mcp::tools::cap::MAX_RESULT_BYTES;

    fn call(args: Value) -> Result<Value, ToolError> {
        let Value::Object(args) = args else {
            panic!("arguments are not an object");
        };
        guide_answer(&args).map(|result| serde_json::to_value(result).unwrap())
    }

    fn text(answer: &Value) -> &str {
        answer["content"][0]["text"].as_str().unwrap()
    }

    #[test]
    fn get_guide_without_topic_lists_every_entry() {
        let answer = call(json!({})).unwrap();
        let listed = text(&answer);
        assert_eq!(listed, guide::index());
        for entry in guide::all() {
            for part in [entry.name, entry.title(), entry.summary()] {
                assert!(listed.contains(part), "{}: {part}", entry.name);
            }
        }
    }

    #[test]
    fn get_guide_returns_the_file_verbatim() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/agent");
        for (dir, table) in [("topics", guide::TOPICS), ("workflows", guide::WORKFLOWS)] {
            for entry in table {
                let file = root.join(dir).join(format!("{}.md", entry.name));
                let answer = call(json!({"topic": entry.name})).unwrap();
                assert_eq!(text(&answer), std::fs::read_to_string(file).unwrap());
                assert_eq!(answer["content"].as_array().unwrap().len(), 1);
                assert!(answer["structuredContent"].is_null(), "{answer}");
            }
        }
    }

    #[test]
    fn get_guide_refuses_an_unknown_topic_without_quoting_it() {
        const MARKER: &str = "planted-topic-7f3a";
        for args in [
            json!({"topic": MARKER}),
            json!({"topic": 7}),
            json!({"topic": null}),
            json!({"topic": "overview", "extra": MARKER}),
            json!({MARKER: "overview"}),
        ] {
            let refused = call(args.clone()).unwrap_err();
            assert_eq!(refused, BAD_GUIDE_ARGUMENTS, "{args}");
            assert!(!format!("{refused:?}").contains(MARKER), "{args}");
        }
    }

    #[test]
    fn get_guide_schema_enum_is_the_table() {
        let schema = get_guide_schema();
        let names: Vec<&str> = guide::TOPICS
            .iter()
            .chain(guide::WORKFLOWS)
            .map(|entry| entry.name)
            .collect();
        assert_eq!(schema["properties"]["topic"]["enum"], json!(names));
        assert_eq!(schema["additionalProperties"], false);
    }

    #[test]
    fn every_topic_and_the_index_fit_one_reply() {
        let mut calls = vec![json!({})];
        calls.extend(guide::all().map(|entry| json!({"topic": entry.name})));
        for args in calls {
            let bytes = serde_json::to_vec(&call(args.clone()).unwrap()).unwrap();
            assert!(
                bytes.len() <= MAX_RESULT_BYTES,
                "{args}: {} bytes",
                bytes.len()
            );
        }
    }

    #[test]
    fn capabilities_name_the_level_and_what_it_changes() {
        let caller = |level| Caller {
            credential_id: "abcdefghijkl".into(),
            name: "agent".into(),
            level,
            logs: true,
            applies_per_hour: None,
            peer: "192.0.2.5".parse().unwrap(),
            hash: Default::default(),
        };
        let cases = [
            (
                Level::ReadOnly,
                "read-only",
                "none: this credential reads only",
            ),
            (
                Level::AskForApproval,
                "ask-for-approval",
                "every plan is sent with submit and applies only after the operator approves \
                 it in Warden; the changes no agent may make are refused",
            ),
            (
                Level::Automatic,
                "automatic",
                "plans apply with apply_confirmed, which the client may confirm with the \
                 person; Warden cannot check that it asks, so show the plan and ask first; the \
                 changes no agent may make are refused",
            ),
        ];
        for (level, word, changes) in cases {
            let answer = capabilities(&caller(level));
            let keys: Vec<&str> = answer
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(
                keys,
                [
                    "changes",
                    "contract_version",
                    "level",
                    "query_logs",
                    "warden_version"
                ],
                "{word}"
            );
            assert_eq!(answer["level"], word);
            assert_eq!(answer["changes"], changes);
            assert_eq!(answer["query_logs"], true);
        }
    }
}

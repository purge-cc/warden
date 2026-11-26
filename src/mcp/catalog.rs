//! Who sees and who may call each tool. `tools/list` is not an access
//! control: a client can call a tool it was never shown, so `call_tool`
//! checks [`callable`] on every call.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use rmcp::model::{CallToolResult, ContentBlock, JsonObject, MetaObject, Tool, ToolAnnotations};
use rmcp::ErrorData;
use serde_json::{json, Map, Value};

use super::access::Caller;
use super::credential::Level;
use super::dispatch::secondary_primary;
use super::McpState;

/// The `_meta` key that makes Claude Code ask the person before each call.
/// Only the JSON boolean `true` counts.
pub const REQUIRES_USER_INTERACTION: &str = "anthropic/requiresUserInteraction";

/// One text for an unknown tool and for a tool outside the credential: a
/// client that kept an old tool list learns the fix, and a probe learns
/// nothing about which tools exist.
pub const NOT_AVAILABLE: &str =
    "not available to this credential; reconnect the MCP server to refresh the tool list";

/// Query-log access is fixed per credential: a grant is a new credential.
pub const LOGS_NOT_GRANTED: &str = "this credential lacks logs:read; on the Warden host the \
     operator can add a credential with it: warden credential add NAME --level LEVEL --logs yes";

/// What a tool needs from the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Every credential.
    Read,
    /// Listed for every credential, callable only with query-log access.
    Logs,
    /// A change that applies at once, flagged in `tools/list` for the
    /// client to confirm with the person: Automatic only.
    Confirmed,
    /// Plans, and hands a plan to the operator for approval: every level
    /// that writes.
    Submit,
}

/// A tool future may be dropped at any await, when its request times out
/// or the client hangs up; it stops only there. A `spawn_blocking` part
/// runs on to its end and a long synchronous stretch to its next await,
/// both past that cancel and outside the in-flight caps, so keep such parts
/// short. A tool that must not stop half-way (an apply) puts its commit in
/// a part that finishes on its own.
pub type ToolFuture = Pin<Box<dyn Future<Output = Result<CallToolResult, ToolError>> + Send>>;

pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: fn() -> Value,
    pub access: Access,
    /// Whether a cluster secondary serves it; [`served_here`] refuses it
    /// there otherwise.
    pub secondary_ok: bool,
    /// Whether a repeated call leaves the node as the first one did: the
    /// tool then carries the idempotent and not-destructive hints.
    pub idempotent: bool,
    pub handler: fn(Arc<McpState>, Caller, Map<String, Value>) -> ToolFuture,
}

impl ToolSpec {
    /// The `tools/list` entry. A read tool is marked read-only, an
    /// [`ToolSpec::idempotent`] tool idempotent and not destructive, and a
    /// [`Access::Confirmed`] tool carries the confirmation flag.
    pub fn tool(&self) -> Tool {
        let schema = match (self.input_schema)() {
            Value::Object(schema) => schema,
            _ => JsonObject::new(),
        };
        let read_only = matches!(self.access, Access::Read | Access::Logs);
        let mut annotations = ToolAnnotations::new().read_only(read_only);
        if self.idempotent {
            annotations = annotations.idempotent(true).destructive(false);
        }
        let tool =
            Tool::new(self.name, self.description, Arc::new(schema)).with_annotations(annotations);
        if self.access != Access::Confirmed {
            return tool;
        }
        let mut meta = JsonObject::new();
        meta.insert(REQUIRES_USER_INTERACTION.to_owned(), Value::Bool(true));
        tool.with_meta(MetaObject(meta))
    }
}

/// Whether `tools/list` shows a tool to `caller`. Read only lists no write
/// tool; Ask for approval lists the plan tools and submit; Automatic also
/// lists the confirmed tools.
pub fn visible(caller: &Caller, access: Access) -> bool {
    match access {
        Access::Read | Access::Logs => true,
        Access::Submit => caller.level.writes(),
        Access::Confirmed => caller.level == Level::Automatic,
    }
}

pub fn callable(caller: &Caller, access: Access) -> Result<(), ToolError> {
    if access == Access::Logs && !caller.logs {
        return Err(ToolError::LogsNotGranted);
    }
    if visible(caller, access) {
        Ok(())
    } else {
        Err(ToolError::NotForCredential)
    }
}

/// A tool a cluster secondary does not serve is refused there before its
/// handler runs, with the primary named, so no handler repeats the check.
pub fn served_here(spec: &ToolSpec, state: &McpState) -> Result<(), ToolError> {
    if spec.secondary_ok {
        return Ok(());
    }
    match secondary_primary(&state.daemon) {
        Some(primary) => Err(ToolError::SecondaryReadOnly { primary }),
        None => Ok(()),
    }
}

/// Why a tool call was refused or failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolError {
    NotForCredential,
    LogsNotGranted,
    SecondaryReadOnly {
        primary: Option<String>,
    },
    NotAllowed,
    Daemon {
        code: &'static str,
        text: &'static str,
    },
    Engine {
        code: &'static str,
        text: String,
    },
}

impl ToolError {
    /// A fixed code for the request log: the code in the answer, or the
    /// JSON-RPC code of a refused call.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotForCredential | Self::NotAllowed => "-32602",
            Self::LogsNotGranted => "logs_not_granted",
            Self::SecondaryReadOnly { .. } => "secondary_read_only",
            Self::Daemon { code, .. } | Self::Engine { code, .. } => code,
        }
    }

    /// The answer to the client. A call the credential may not make is a
    /// protocol error (-32602); any other failure is a tool result the
    /// model reads.
    pub fn into_answer(self) -> Result<CallToolResult, ErrorData> {
        let code = self.code();
        let text = match self {
            Self::NotForCredential | Self::NotAllowed => {
                return Err(ErrorData::invalid_params(NOT_AVAILABLE, None));
            }
            Self::LogsNotGranted => {
                return Ok(CallToolResult::error(vec![ContentBlock::text(
                    LOGS_NOT_GRANTED,
                )]));
            }
            Self::SecondaryReadOnly { primary } => match primary {
                Some(primary) => format!(
                    "this Warden node is a cluster secondary and serves reads only; \
                     connect to the primary at {primary} for changes"
                ),
                None => "this Warden node is a cluster secondary and serves reads only; \
                         connect to the primary for changes"
                    .to_owned(),
            },
            Self::Daemon { text, .. } => text.to_owned(),
            Self::Engine { text, .. } => text,
        };
        Ok(CallToolResult::structured_error(
            json!({"code": code, "message": text}),
        ))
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

    fn caller(level: Level, logs: bool) -> Caller {
        Caller {
            credential_id: "abcdefghijkl".into(),
            name: "agent".into(),
            level,
            logs,
            applies_per_hour: None,
            peer: "192.0.2.5".parse().unwrap(),
            hash: Default::default(),
        }
    }

    #[test]
    fn the_level_table() {
        use Access::*;
        let table = [
            (Level::ReadOnly, [true, true, false, false]),
            (Level::AskForApproval, [true, true, false, true]),
            (Level::Automatic, [true, true, true, true]),
        ];
        for (level, expected) in table {
            let caller = caller(level, false);
            let seen = [Read, Logs, Confirmed, Submit].map(|access| visible(&caller, access));
            assert_eq!(seen, expected, "{level:?}");
        }
    }

    #[test]
    fn logs_are_listed_for_all_and_callable_only_when_granted() {
        let without = caller(Level::ReadOnly, false);
        let with = caller(Level::ReadOnly, true);
        assert!(visible(&without, Access::Logs));
        assert_eq!(
            callable(&without, Access::Logs),
            Err(ToolError::LogsNotGranted)
        );
        assert_eq!(callable(&with, Access::Logs), Ok(()));
        assert_eq!(
            callable(&with, Access::Confirmed),
            Err(ToolError::NotForCredential)
        );
    }

    #[test]
    fn only_a_confirmed_tool_carries_the_flag_as_a_json_boolean() {
        fn schema() -> Value {
            json!({"type": "object"})
        }
        fn handler(_: Arc<McpState>, _: Caller, _: Map<String, Value>) -> ToolFuture {
            Box::pin(async { Ok(CallToolResult::success(Vec::new())) })
        }
        let spec = |access| ToolSpec {
            name: "t",
            description: "d",
            input_schema: schema,
            access,
            secondary_ok: true,
            idempotent: false,
            handler,
        };
        let flagged = serde_json::to_value(spec(Access::Confirmed).tool()).unwrap();
        assert_eq!(
            flagged["_meta"][REQUIRES_USER_INTERACTION],
            Value::Bool(true)
        );
        for access in [Access::Read, Access::Logs, Access::Submit] {
            let tool = serde_json::to_value(spec(access).tool()).unwrap();
            assert!(tool.get("_meta").is_none(), "{access:?}");
        }
    }

    #[test]
    fn a_refused_call_is_one_minus_32602_text() {
        for error in [ToolError::NotForCredential, ToolError::NotAllowed] {
            let code = error.code();
            let refusal = error.into_answer().unwrap_err();
            assert_eq!(refusal.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(code, refusal.code.0.to_string());
            assert_eq!(refusal.message, NOT_AVAILABLE);
        }
    }
}

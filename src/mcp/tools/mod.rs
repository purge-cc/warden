//! The tool catalog: meta tools, then reads, then writes, then the cache
//! flush and list refresh, and the result budget and string cleaning the
//! tools share.

pub mod cap;
mod lists;
pub mod log_cursor;
pub mod meta;
mod ops;
mod plan;
mod plan_restore;
pub mod read;
pub mod write;

use super::catalog::ToolSpec;

/// Every tool the server knows, in `tools/list` order.
pub(crate) fn all() -> impl Iterator<Item = &'static ToolSpec> {
    let tools = meta::TOOLS
        .iter()
        .chain(read::TOOLS)
        .chain(lists::TOOLS)
        .chain(write::TOOLS)
        .chain(plan::TOOLS)
        .chain(plan_restore::TOOLS)
        .chain(ops::TOOLS);
    #[cfg(test)]
    let tools = tools.chain(testing::TOOLS);
    tools
}

pub(crate) fn find(name: &str) -> Option<&'static ToolSpec> {
    all().find(|spec| spec.name == name)
}

/// One tool of each access, and a slow one for the timeout and the
/// in-flight caps, until the real tools exist. Test builds only.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
pub(crate) mod testing {
    use std::collections::HashMap;
    use std::sync::{Arc, LazyLock, Mutex};

    use rmcp::model::{CallToolResult, ContentBlock};
    use serde_json::{json, Map, Value};

    use crate::mcp::access::Caller;
    use crate::mcp::catalog::{Access, ToolFuture, ToolSpec};
    use crate::mcp::layers::REQUEST_TIMEOUT;
    use crate::mcp::McpState;

    type Handler = fn(Arc<McpState>, Caller, Map<String, Value>) -> ToolFuture;

    pub static TOOLS: &[ToolSpec] = &[
        tool("test_slow", Access::Read, slow),
        tool("test_logs", Access::Logs, done),
        tool("test_confirmed", Access::Confirmed, done),
        tool("test_submit", Access::Submit, done),
    ];

    const fn tool(name: &'static str, access: Access, handler: Handler) -> ToolSpec {
        ToolSpec {
            name,
            description: "test tool",
            input_schema: schema,
            access,
            secondary_ok: matches!(access, Access::Read | Access::Logs),
            idempotent: false,
            handler,
        }
    }

    fn schema() -> Value {
        json!({"type": "object"})
    }

    fn done(_: Arc<McpState>, _: Caller, _: Map<String, Value>) -> ToolFuture {
        Box::pin(std::future::ready(Ok(CallToolResult::success(vec![
            ContentBlock::text("done"),
        ]))))
    }

    /// Live `test_slow` futures per credential id, so tests that run at
    /// once do not see each other's calls.
    static LIVE: LazyLock<Mutex<HashMap<String, usize>>> = LazyLock::new(Default::default);

    pub fn live(credential_id: &str) -> usize {
        LIVE.lock()
            .unwrap()
            .get(credential_id)
            .copied()
            .unwrap_or(0)
    }

    /// Counts one live future from its creation to its drop.
    struct Live(String);

    impl Live {
        fn new(credential_id: String) -> Self {
            *LIVE
                .lock()
                .unwrap()
                .entry(credential_id.clone())
                .or_default() += 1;
            Self(credential_id)
        }
    }

    impl Drop for Live {
        fn drop(&mut self) {
            *LIVE.lock().unwrap().get_mut(&self.0).unwrap() -= 1;
        }
    }

    /// Outlasts the request timeout.
    fn slow(_: Arc<McpState>, caller: Caller, _: Map<String, Value>) -> ToolFuture {
        let live = Live::new(caller.credential_id);
        Box::pin(async move {
            let _live = live;
            tokio::time::sleep(REQUEST_TIMEOUT * 2).await;
            Ok(CallToolResult::success(Vec::new()))
        })
    }
}

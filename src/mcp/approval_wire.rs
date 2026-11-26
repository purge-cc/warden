//! What the IPC verbs of the operator's approval carry: `AgentPending`,
//! `AgentApprove`, `AgentReject` and `AgentJournal`, answered with
//! `IpcResponse::Agent`. Every text in a reply is safe for a terminal before
//! it leaves the daemon, except the journal cursor, which goes back unread.

use serde::{Deserialize, Serialize};

use crate::config::journal::JournalPage;
use crate::operator_rules::Receipt;

/// The screen an approval or a rejection came from, kept in its audit
/// record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    Cli,
    Tui,
}

impl Via {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Tui => "tui",
        }
    }
}

/// A pending plan as the operator's screens show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPlan {
    /// The id `AgentApprove` and `AgentReject` take.
    pub id: String,
    /// The hash `AgentApprove` sends back, so that it approves the plan
    /// the operator was shown.
    pub plan_hash: String,
    pub credential_name: String,
    /// The credential that submitted the plan, for display only: a name
    /// can come back after a revoke, an id cannot. Empty from an older
    /// daemon.
    #[serde(default)]
    pub credential_id: String,
    /// RFC 3339: the last submit or refresh of the plan, since a refresh
    /// starts it again. Display only; empty from an older daemon.
    #[serde(default)]
    pub submitted: String,
    /// RFC 3339.
    pub expires: String,
    /// The plan in the operator's words (`approval_view::lines`).
    pub lines: Vec<String>,
    /// One line for a list of plans (`approval_view::summary`): the first
    /// operation, or the point a restore puts back. Display only; empty
    /// from an older daemon.
    #[serde(default)]
    pub summary: String,
    /// How many operations follow the one in `summary`, so a list that
    /// cuts `summary` still says there are more. Display only.
    #[serde(default)]
    pub more: u32,
}

/// A recent agent event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoticeLine {
    pub seq: u64,
    /// RFC 3339.
    pub at: String,
    pub credential_name: String,
    pub text: String,
}

/// One reply per request, never kept, so the receipt is not boxed.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentReply {
    /// Every pending plan, oldest first, and the recent notices, newest
    /// first.
    Pending {
        plans: Vec<PendingPlan>,
        notices: Vec<NoticeLine>,
    },
    /// The engine took the approved plan in, and this is where it ended.
    Approved {
        receipt: Receipt,
    },
    /// The engine took the approved plan in as `operation_id`, and the
    /// daemon could not learn where it ended.
    Unknown {
        operation_id: String,
        message: String,
    },
    Rejected {
        id: String,
    },
    /// The agent entries of the journal, newest first; `next_cursor` is the
    /// engine's key as it is, the `before` of the next read.
    Journal {
        page: JournalPage,
    },
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A daemon from before the list fields still answers a CLI or TUI
    /// built after them.
    #[test]
    fn a_pending_reply_without_the_list_fields_still_reads() {
        let old = serde_json::json!({
            "kind": "pending",
            "plans": [{
                "id": "p1",
                "plan_hash": "h1",
                "credential_name": "bot",
                "expires": "2026-11-05T00:00:00Z",
                "lines": ["1 operation."]
            }],
            "notices": []
        });
        let reply: AgentReply = serde_json::from_value(old).unwrap();
        let plan = PendingPlan {
            id: "p1".into(),
            plan_hash: "h1".into(),
            credential_name: "bot".into(),
            credential_id: String::new(),
            submitted: String::new(),
            expires: "2026-11-05T00:00:00Z".into(),
            lines: vec!["1 operation.".into()],
            summary: String::new(),
            more: 0,
        };
        let want = AgentReply::Pending {
            plans: vec![plan],
            notices: Vec::new(),
        };
        assert_eq!(reply, want);
    }
}

//! Agent access over MCP: agent credentials, the `/mcp` server, the tool
//! tiers and the reads it serves.
//!
//! Request data reaches this module from the network, and a release build
//! aborts on panic, so code here never unwraps, indexes or panics on it.
//! Test modules opt out with their own `#[allow]`.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

pub mod access;
pub mod allowlist;
mod approval_summary;
pub mod approval_view;
pub mod approval_wire;
pub mod catalog;
pub mod coverage;
pub mod credential;
pub mod dispatch;
pub mod errors;
pub mod guide;
mod guide_checks;
pub mod hub;
pub mod instructions;
pub(crate) mod ipc_verbs;
pub mod layers;
pub mod limits;
pub mod notices;
pub mod pending;
pub mod prompts;
pub mod psl;
pub mod server;
pub mod status;
pub mod tiers;
pub mod tools;
pub mod usage;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests;

use std::sync::Arc;

use crate::api::state::ApiState;
use crate::ipc::socket_server::DaemonState;

/// Keeps rmcp's own log lines out of the daemon log, at every level. Its
/// debug and trace lines print whole requests and answers, its error lines
/// carry error values that may quote them, and at info it writes three
/// lines per request; the server logs its own line per call on
/// `warden::mcp`.
pub const RMCP_LOG_DIRECTIVE: &str = "rmcp=off";

/// What the `/mcp` route and its tools reach. Built once at daemon start.
pub struct McpState {
    pub daemon: Arc<DaemonState>,
    pub api: Arc<ApiState>,
    pub hub: Arc<hub::Hub>,
}

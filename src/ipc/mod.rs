// IPC: Unix socket CLI↔daemon communication
pub mod auth_token;
pub mod errors;
pub mod protocol;
pub mod reload_coalescer;
pub mod socket_client;
pub mod socket_server;

pub use errors::{ipc_error, IpcError};
pub use reload_coalescer::{
    await_reply, format_rule_reload_batched, ReloadBatch, ReloadCoalescer, ReloadReply,
    DEFAULT_WINDOW as RELOAD_COALESCE_WINDOW, RELOAD_OUTCOME_TIMEOUT, RULE_RELOAD_BATCHED,
};

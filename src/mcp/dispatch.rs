//! The one way a read tool reaches the daemon: the node role, the read
//! allowlist, then the IPC handlers past their token gate.

use crate::ipc::errors::{
    IPC_ERROR_INVALID_ARGUMENT, IPC_ERROR_INVALID_COMMAND, IPC_ERROR_TRACKING_NOT_ENABLED,
};
use crate::ipc::protocol::{IpcCommand, IpcResponse};
use crate::ipc::socket_server::{dispatch_authorized, DaemonState};

use super::access::Caller;
use super::allowlist::{allowed, Allowed};
use super::tools::log_cursor;
use super::McpState;

pub use super::catalog::ToolError;

/// The most query-log rows one agent read returns.
const QUERY_LOG_ROWS: usize = 50;
/// The longest window, in seconds, of a query-log read with no device or
/// domain filter.
const QUERY_LOG_WINDOW_SECS: u64 = 900;
/// The longest window, in seconds, of a query-log read filtered to one
/// device address or one full domain name.
const QUERY_LOG_FILTERED_WINDOW_SECS: u64 = 86_400;

/// Send a read for `caller` to the daemon. Callers pass a typed command,
/// never one built from a client's verb; write tools do not come here.
/// A cluster secondary refuses anything off the allowlist and names its
/// primary; any node refuses a command off the allowlist, and query logs
/// without query-log access. Error replies map to fixed texts. An `Ok`
/// reply is the raw IPC DTO, except that a cluster status names its
/// primary by origin and drops the poll error, and a query-log page keeps
/// only the rows of the domain that opened its window. It still carries
/// operator text (list URLs, owner fields, client names): the tool layer
/// picks the fields it returns.
pub(crate) async fn dispatch_for_mcp(
    state: &McpState,
    caller: &Caller,
    mut cmd: IpcCommand,
) -> Result<IpcResponse, ToolError> {
    let allowed = allowed(&cmd);
    if allowed == Allowed::No {
        return Err(match secondary_primary(&state.daemon) {
            Some(primary) => ToolError::SecondaryReadOnly { primary },
            None => ToolError::NotAllowed,
        });
    }
    if allowed == Allowed::Logs && !caller.logs {
        return Err(ToolError::LogsNotGranted);
    }
    // The daemon refuses the same names, but warns on each and quotes it.
    if matches!(&cmd, IpcCommand::Query { domain, .. } if checked_domain(domain).is_none()) {
        return Err(daemon_error(IPC_ERROR_INVALID_ARGUMENT));
    }
    let anchored = bound_query_logs(&mut cmd);
    // No allowlisted handler reads the peer uid, so `None` changes nothing.
    match dispatch_authorized(cmd, None, None, &state.daemon).await {
        IpcResponse::Error { message } => Err(daemon_error(&message)),
        IpcResponse::OperatorRulesError { error } => Err(ToolError::Daemon {
            code: error.code.as_str(),
            text: "the daemon refused this custom-list read",
        }),
        // The config URL may carry userinfo, a path or a query, and the poll
        // error may quote it with TLS detail; `last_poll_ok` keeps the flag.
        #[cfg(feature = "cluster")]
        IpcResponse::ClusterStatus { mut status } => {
            status.peer = status.peer.as_deref().and_then(peer_origin);
            status.last_error = None;
            Ok(IpcResponse::ClusterStatus { status })
        }
        mut response => {
            // The daemon matches `domain` as a substring, so a window the
            // domain opened keeps only that name and its subdomains. The
            // cursor stays, so a page may hold fewer rows and paging goes on.
            if let (Some(name), IpcResponse::QueryLogs { entries, .. }) = (&anchored, &mut response)
            {
                entries.retain(|row| in_domain(&row.domain, name));
            }
            Ok(response)
        }
    }
}

/// Second bounds behind the tool's own, so a tool that forgets them still
/// sends the agent one page of the log, not the daemon's 1000 rows, and
/// the daemon does not walk every retained file for it: that walk runs on
/// the blocking pool and outlives a dropped request. Only one device
/// address or one full domain name opens the day window: every device
/// address at once would be the whole network, and a client name is a
/// substring. When the domain opened the window, the daemon gets it
/// normalized and so does the caller, for the reply filter. A page asked
/// with a cursor gets one cursor life more: it reads back to the start of
/// its first page, which that much time can separate from now.
pub(crate) fn bound_query_logs(cmd: &mut IpcCommand) -> Option<String> {
    let IpcCommand::QueryLogs {
        limit,
        client_ips,
        domain,
        since_secs,
        cursor,
        ..
    } = cmd
    else {
        return None;
    };
    *limit = (*limit).min(QUERY_LOG_ROWS);
    let anchored = match domain {
        Some(name) if client_ips.len() <= 1 => full_domain(name),
        _ => None,
    };
    // Logged rows carry no trailing dot, so the raw text could match none
    // of them and walk the whole day for an empty page.
    if let Some(name) = &anchored {
        *domain = Some(name.clone());
    }
    let ceiling = if client_ips.len() == 1 || anchored.is_some() {
        QUERY_LOG_FILTERED_WINDOW_SECS
    } else {
        QUERY_LOG_WINDOW_SECS
    };
    let ceiling = match cursor {
        Some(_) => ceiling + log_cursor::LIFETIME.as_secs(),
        None => ceiling,
    };
    *since_secs = Some(since_secs.map_or(ceiling, |secs| secs.min(ceiling)));
    anchored
}

/// `name` lowercased and without one trailing dot, when the daemon's query
/// handler would take it: the same dot strip, then the same validator.
fn checked_domain(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    crate::config::schema::admin_rule::validate_domain(name).ok()
}

/// `name` lowercased and without a trailing dot, when it is a valid domain
/// name of two labels or more; a bare suffix such as `com` would match
/// most of the log. The validator requires a dot today; the check stays on
/// purpose as a backstop, because the validator lives in another module.
pub(crate) fn full_domain(name: &str) -> Option<String> {
    checked_domain(name).filter(|name| name.contains('.'))
}

/// Whether a logged domain is `name` or one of its subdomains. `name` is
/// non-empty, lowercase and has no trailing dot, as `full_domain` returns
/// it; an empty one would keep rows the filter must drop.
fn in_domain(domain: &str, name: &str) -> bool {
    let domain = domain.to_ascii_lowercase();
    let domain = domain.strip_suffix('.').unwrap_or(&domain);
    domain == name
        || domain
            .strip_suffix(name)
            .is_some_and(|head| head.ends_with('.'))
}

/// On a cluster secondary, `Some` with the primary's address when the
/// config names one.
#[cfg(feature = "cluster")]
pub(super) fn secondary_primary(daemon: &DaemonState) -> Option<Option<String>> {
    let observe = daemon.cluster_observe.as_ref()?;
    (observe.role == crate::config::schema::ClusterRole::Secondary)
        .then(|| observe.peer.as_deref().and_then(peer_origin))
}

/// `scheme://host[:port]` of a peer URL, for an agent to read. The config
/// value is operator text and may carry userinfo, a path or a query.
#[cfg(feature = "cluster")]
pub(crate) fn peer_origin(url: &str) -> Option<String> {
    let origin = reqwest::Url::parse(url).ok()?.origin();
    origin
        .is_tuple()
        .then(|| crate::tui::text::terminal_safe(&origin.ascii_serialization()).into_owned())
}

#[cfg(not(feature = "cluster"))]
pub(super) fn secondary_primary(_: &DaemonState) -> Option<Option<String>> {
    None
}

/// A daemon failure the agent cannot act on, or a reply of another kind
/// than the command asks for.
pub(crate) const DAEMON_FAILED: ToolError = ToolError::Daemon {
    code: "daemon_error",
    text: "the Warden daemon could not answer this read; the operator can check its log",
};

/// A fixed text for a daemon refusal: the daemon writes its own for the
/// operator, and it may name paths or config detail.
fn daemon_error(message: &str) -> ToolError {
    let (code, text) = match message {
        IPC_ERROR_TRACKING_NOT_ENABLED => (
            "tracking_disabled",
            "query tracking is off on this Warden node",
        ),
        IPC_ERROR_INVALID_ARGUMENT | IPC_ERROR_INVALID_COMMAND => (
            "invalid_argument",
            "the daemon did not accept a value in this request",
        ),
        _ => return DAEMON_FAILED,
    };
    ToolError::Daemon { code, text }
}

//! The rmcp service on `/mcp` and the route that carries it.
//!
//! rmcp runs stateless: no sessions, JSON answers, every `Origin` refused,
//! and the body cap of the layers in front of it. The layers decide; rmcp's
//! own checks are set to agree with them or, for `Host`, turned off, so its
//! defaults never decide.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::routing::post_service;
use axum::{middleware, Router};
use rmcp::model::{
    CacheScope, CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock,
    DiscoverResult, GetPromptRequestParams, GetPromptResponse, Implementation,
    InitializeRequestParams, InitializeResult, JsonObject, ListPromptsResult, ListToolsResult,
    PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData, RoleServer, ServerHandler};
use tower_http::timeout::TimeoutLayer;

use super::access::Caller;
use super::catalog::{self, ToolError, ToolSpec};
use super::credential;
use super::instructions::INSTRUCTIONS;
use super::layers::{self, CallLimits, HostRule, MAX_BODY_BYTES, REQUEST_TIMEOUT};
use super::{prompts, tools, McpState};

/// The DNS SANs of the served certificate. The listener stores them at
/// each commit, so a certificate reload reaches the Host rule without a new
/// router. The listener defines the same alias.
pub type ServedNames = Arc<arc_swap::ArcSwap<Vec<String>>>;

/// The protocol revisions `/mcp` serves.
pub(super) const SUPPORTED_VERSIONS: &[ProtocolVersion] =
    &[ProtocolVersion::V_2025_11_25, ProtocolVersion::V_2026_07_28];

impl McpState {
    /// The `/mcp` route with its layers. No fallback: the listener merges it
    /// next to its own routes, behind its source gate, and gives it
    /// `ConnectInfo<SocketAddr>`. The call limits live with the router, so
    /// build it once per listener, not per request.
    pub fn router(
        self: &Arc<Self>,
        listen: SocketAddr,
        names: ServedNames,
    ) -> anyhow::Result<Router> {
        let hosts = Arc::new(HostRule::new(listen, names));
        let state = Arc::clone(self);
        let service = StreamableHttpService::new(
            move || {
                Ok(McpServer {
                    state: Arc::clone(&state),
                })
            },
            Arc::new(NeverSessionManager::default()),
            rmcp_config(),
        );
        // Outermost last: timeout, Host, Origin, bearer, call limits. They
        // run before the method router, so its 405 for GET and DELETE is
        // seen only by an authenticated client. The message check runs on
        // POST only, inside the method router.
        Ok(Router::new()
            .route(
                "/mcp",
                post_service(service).route_layer(middleware::from_fn(layers::check_message)),
            )
            // The counters live with the router: a rebind starts new ones
            // while requests on the old router finish on the old ones.
            .route_layer(middleware::from_fn_with_state(
                Arc::new(CallLimits::default()),
                layers::limit_calls,
            ))
            .route_layer(middleware::from_fn_with_state(
                Arc::clone(self),
                layers::authenticate,
            ))
            .route_layer(middleware::from_fn(layers::refuse_origin))
            .route_layer(middleware::from_fn_with_state(hosts, layers::check_host))
            .route_layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                REQUEST_TIMEOUT,
            )))
    }
}

fn rmcp_config() -> StreamableHttpServerConfig {
    StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        // The header layer checks the version instead (2025-11-25 clients
        // send no protocol `_meta` after `initialize`).
        .with_stateless_protocol_metadata_required(false)
        .with_allowed_origins(Vec::<String>::new())
        .enforce_origin_validation()
        .with_max_request_body_bytes(MAX_BODY_BYTES)
        .with_json_response(true)
        // The Host layer is the only decider: rmcp compares text and would
        // refuse spellings of the listen address the layer accepts.
        .disable_allowed_hosts()
}

/// The first Claude Code release that asks the person before a call to a
/// flagged tool; earlier releases call it without asking.
const CONFIRM_HONOURED_FROM: [u64; 3] = [2, 1, 199];

/// The MCP handler for one request.
#[derive(Clone)]
pub(crate) struct McpServer {
    state: Arc<McpState>,
}

impl McpServer {
    fn note_client(&self, context: &RequestContext<RoleServer>, client: &Implementation) {
        let Some(caller) = caller_of(context) else {
            return;
        };
        self.state
            .hub
            .usage
            .note_client(&caller.credential_id, &client.name, &client.version);
        warn_if_confirm_skipped(caller, client);
    }

    /// One call of a known tool, with the outcome code for the request log.
    async fn run_tool(
        &self,
        caller: &Caller,
        spec: &ToolSpec,
        arguments: Option<JsonObject>,
        context: &RequestContext<RoleServer>,
    ) -> (&'static str, Result<CallToolResponse, ErrorData>) {
        // The credential first: a tool outside it gets the one answer of an
        // unknown tool, on a secondary too.
        if let Err(refusal) = catalog::callable(caller, spec.access)
            .and_then(|()| catalog::served_here(spec, &self.state))
        {
            return answer(Err(refusal));
        }
        let call = (spec.handler)(
            Arc::clone(&self.state),
            caller.clone(),
            arguments.unwrap_or_default(),
        );
        // rmcp runs this handler in a task of its own. When the request
        // ends early (timeout or hang-up) the call limits get their permits
        // back and rmcp only cancels the token, so the tool is dropped here
        // to keep the limits a bound on running tools. Nobody reads the
        // answer.
        tokio::select! {
            result = call => answer(result),
            () = context.ct.cancelled() => (
                "cancelled",
                Ok(CallToolResult::error(vec![ContentBlock::text(
                    "the request ended before the tool finished",
                )])
                .into()),
            ),
        }
    }
}

/// The answer to the client, and the outcome code the request log records.
fn answer(
    result: Result<CallToolResult, ToolError>,
) -> (&'static str, Result<CallToolResponse, ErrorData>) {
    match result {
        Ok(result) => ("ok", Ok(result.into())),
        Err(error) => (error.code(), error.into_answer().map(Into::into)),
    }
}

/// The caller the bearer layer put on the HTTP request.
fn caller_of(context: &RequestContext<RoleServer>) -> Option<&Caller> {
    context
        .extensions
        .get::<Parts>()?
        .extensions
        .get::<Caller>()
}

/// An Automatic credential on a client that skips the confirmation applies
/// with no one asked. `clientInfo` is self-reported, so this tells an
/// honest operator and never refuses anything.
fn warn_if_confirm_skipped(caller: &Caller, client: &Implementation) {
    if client.name != "claude-code" || caller.level != credential::Level::Automatic {
        return;
    }
    match release(&client.version) {
        Some(found) if found < CONFIRM_HONOURED_FROM => {
            let [major, minor, patch] = found;
            tracing::warn!(
                "agent credential {} ({}) is Automatic but connected with claude-code \
                 {major}.{minor}.{patch}, which applies changes without asking; releases from \
                 2.1.199 ask",
                caller.name,
                caller.credential_id
            );
        }
        Some(_) => {}
        // The raw version is not logged: it is client text. `note_client`
        // keeps a cleaned copy for the credential list.
        None => tracing::info!(
            "agent credential {} ({}) connected with claude-code and a version that is not \
             a release number; the client check for Automatic was skipped",
            caller.name,
            caller.credential_id
        ),
    }
}

/// `MAJOR.MINOR.PATCH`, with any pre-release or build suffix dropped.
fn release(version: &str) -> Option<[u64; 3]> {
    let core = version.split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|part| part.parse::<u64>().ok());
    let found = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(found)
}

impl ServerHandler for McpServer {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_prompts()
            .build();
        ServerConfig::new(capabilities)
            .with_server_info(Implementation::new(
                "purge-warden",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(INSTRUCTIONS)
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(SUPPORTED_VERSIONS)
    }

    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, ErrorData> {
        self.note_client(&context, &request.client_info);
        context.peer.set_peer_info(request.clone());
        self.negotiate_initialize(&request)
    }

    async fn discover(
        &self,
        context: RequestContext<RoleServer>,
    ) -> Result<DiscoverResult, ErrorData> {
        if let Some(client) = context.meta.client_info() {
            self.note_client(&context, &client);
        }
        Ok(DiscoverResult::from_server_info(
            self.supported_protocol_versions().into_owned(),
            self.get_info(),
        ))
    }

    /// Only the caller's tools, and never cached for another user: the
    /// list differs per credential.
    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let listed = match caller_of(&context) {
            Some(caller) => tools::all()
                .filter(|spec| catalog::visible(caller, spec.access))
                .map(ToolSpec::tool)
                .collect(),
            None => Vec::new(),
        };
        Ok(ListToolsResult::with_all_items(listed)
            .with_cache_scope(CacheScope::Private)
            .with_ttl_ms(0))
    }

    /// The workflows, the same for every credential, and never cached for
    /// another user, like the tool list.
    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, ErrorData> {
        let listed = match caller_of(&context) {
            Some(_) => prompts::list(),
            None => Vec::new(),
        };
        Ok(ListPromptsResult::with_all_items(listed)
            .with_cache_scope(CacheScope::Private)
            .with_ttl_ms(0))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, ErrorData> {
        let caller = caller_of(&context);
        let known = prompts::find(&request.name);
        let result = match caller {
            Some(_) => prompts::get(&request.name, request.arguments.as_ref()),
            None => Err(ErrorData::invalid_params(prompts::BAD_PROMPT_REQUEST, None)),
        };
        // Fixed values only: the name, when it is not a workflow, and the
        // arguments are client data.
        tracing::debug!(
            target: "warden::mcp",
            prompt = known.map_or("unknown", |entry| entry.name),
            credential = caller.map_or("none", |caller| caller.credential_id.as_str()),
            outcome = if result.is_ok() { "ok" } else { "refused" },
            "prompt get"
        );
        result.map(Into::into)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let started = Instant::now();
        let caller = caller_of(&context);
        let spec = tools::find(&request.name);
        let (outcome, response) = match (caller, spec) {
            (Some(caller), Some(spec)) => {
                self.run_tool(caller, spec, request.arguments, &context)
                    .await
            }
            // An unknown tool gets the same answer as one outside the
            // credential.
            _ => answer(Err(ToolError::NotForCredential)),
        };
        // Fixed values only: the arguments, the answer and a requested name
        // that is not in the catalog are client data, and a credential's
        // name is operator text.
        tracing::debug!(
            target: "warden::mcp",
            tool = spec.map_or("unknown", |spec| spec.name),
            credential = caller.map_or("none", |caller| caller.credential_id.as_str()),
            peer = %caller.map_or_else(String::new, |caller| caller.peer.to_string()),
            duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            outcome,
            "tool call"
        );
        response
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
    use tracing::Level;

    use super::*;
    use crate::common::log_capture::{arm_log_capture, take_log_capture};
    use crate::mcp::credential;

    fn caller(level: credential::Level) -> Caller {
        Caller {
            credential_id: "abcdefghijkl".into(),
            name: "mg".into(),
            level,
            logs: false,
            applies_per_hour: None,
            peer: "192.0.2.5".parse().unwrap(),
            hash: Default::default(),
        }
    }

    const AUTOMATIC: credential::Level = credential::Level::Automatic;

    fn logged(level: credential::Level, name: &str, version: &str) -> Vec<(Level, String)> {
        arm_log_capture();
        warn_if_confirm_skipped(&caller(level), &Implementation::new(name, version));
        take_log_capture()
    }

    #[test]
    fn claude_code_before_2_1_199_on_automatic_warns() {
        let lines = logged(AUTOMATIC, "claude-code", "2.1.198");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].0, Level::WARN);
        assert!(lines[0].1.contains("mg (abcdefghijkl)"), "{}", lines[0].1);
        assert!(lines[0].1.contains("claude-code 2.1.198"), "{}", lines[0].1);
        assert!(lines[0].1.contains("is Automatic"), "{}", lines[0].1);
        assert_eq!(logged(AUTOMATIC, "claude-code", "1.9.999").len(), 1);
    }

    #[test]
    fn claude_code_from_2_1_199_does_not_warn() {
        for version in ["2.1.199", "2.1.246", "2.2.0", "3.0.0"] {
            assert!(
                logged(AUTOMATIC, "claude-code", version).is_empty(),
                "{version}"
            );
        }
    }

    #[test]
    fn an_unparsable_version_is_logged_once_and_does_not_warn() {
        for version in [
            "",
            "2.1",
            "2.1.198.1",
            "v2.1.198",
            "2.1.x",
            "2.1.198\u{1b}[2K",
        ] {
            let lines = logged(AUTOMATIC, "claude-code", version);
            assert_eq!(lines.len(), 1, "{version:?}: {lines:?}");
            assert_eq!(lines[0].0, Level::INFO, "{version:?}");
            assert!(!lines[0].1.contains('\u{1b}'), "{version:?}");
        }
    }

    #[test]
    fn another_client_or_level_does_not_warn() {
        assert!(logged(AUTOMATIC, "other-client", "2.1.198").is_empty());
        assert!(logged(AUTOMATIC, "Claude-Code", "2.1.198").is_empty());
        for level in [
            credential::Level::ReadOnly,
            credential::Level::AskForApproval,
        ] {
            assert!(
                logged(level, "claude-code", "2.1.198").is_empty(),
                "{level:?}"
            );
        }
    }
}

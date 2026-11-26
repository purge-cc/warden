//! The route layers in front of the rmcp service on `/mcp`.
//!
//! Each layer answers its refusal itself, before rmcp sees the request, so
//! a refusal never depends on an rmcp default.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::{Body, HttpBody};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use rmcp::model::{
    CallToolRequestParams, ClientJsonRpcMessage, ErrorCode, GetPromptRequestParams, ProtocolVersion,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use super::access::{AuthRefusal, Caller, Now};
use super::server::{ServedNames, SUPPORTED_VERSIONS};
use super::McpState;

/// Body cap for one `/mcp` request.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Wall-clock cap for one `/mcp` request, as on the REST API.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Calls one credential may make per window.
pub const CALLS_PER_WINDOW: u32 = 600;
const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Requests running at once, over all credentials and per credential.
pub const MAX_IN_FLIGHT: usize = 32;
pub const MAX_IN_FLIGHT_PER_CREDENTIAL: usize = 8;

const PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";
const METHOD_HEADER: &str = "mcp-method";
const NAME_HEADER: &str = "mcp-name";
/// Wraps a routing-header value that is not plain visible ASCII.
const BASE64_PREFIX: &str = "=?base64?";
const BASE64_SUFFIX: &str = "?=";

/// Clients leave the scheme's default port out of `Host`.
const DEFAULT_TLS_PORT: u16 = 443;

/// The `Host` values `/mcp` answers. DNS rebinding reaches a server through
/// a name, never through an IP literal, so a wildcard listen accepts any IP
/// literal on its port and a name only when it is a certificate SAN.
pub struct HostRule {
    port: u16,
    /// `None` on a wildcard listen: any IP literal.
    ip: Option<IpAddr>,
    /// Read per request: they count only on a wildcard listen, since a
    /// specific listen answers its own authority.
    names: ServedNames,
}

impl HostRule {
    pub fn new(listen: SocketAddr, names: ServedNames) -> Self {
        let ip = listen.ip().to_canonical();
        let wildcard = ip.is_unspecified();
        Self {
            port: listen.port(),
            ip: (!wildcard).then_some(ip),
            names,
        }
    }

    /// Whether a request for `host` (as `Host` or the URI authority gives
    /// it, brackets allowed) and `port` is answered.
    pub fn allows(&self, host: &str, port: Option<u16>) -> bool {
        if port.unwrap_or(DEFAULT_TLS_PORT) != self.port {
            return false;
        }
        let host = host.trim_start_matches('[').trim_end_matches(']');
        match host.parse::<IpAddr>() {
            Ok(ip) => self.ip.is_none_or(|listen| listen == ip.to_canonical()),
            Err(_) if self.ip.is_some() => false,
            Err(_) => {
                let host = normalize_name(host);
                self.names
                    .load()
                    .iter()
                    .any(|name| normalize_name(name) == host)
            }
        }
    }
}

fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// `Host`, or the URI authority when it is absent (HTTP/2 carries the host
/// in `:authority`). `None` when neither is present or `Host` is malformed.
fn request_authority(uri: &Uri, headers: &HeaderMap) -> Option<(String, Option<u16>)> {
    let authority = match headers.get(header::HOST) {
        Some(value) => value
            .to_str()
            .ok()?
            .parse::<axum::http::uri::Authority>()
            .ok()?,
        None => uri.authority()?.clone(),
    };
    Some((authority.host().to_owned(), authority.port_u16()))
}

/// 400 when no host is given, 403 when it is not one this listener answers.
pub async fn check_host(
    State(rule): State<Arc<HostRule>>,
    request: Request,
    next: Next,
) -> Response {
    match request_authority(request.uri(), request.headers()) {
        Some((host, port)) if rule.allows(&host, port) => next.run(request).await,
        Some(_) => {
            tracing::debug!("mcp request refused: Host not answered here");
            StatusCode::FORBIDDEN.into_response()
        }
        None => StatusCode::BAD_REQUEST.into_response(),
    }
}

/// 403 for any request that carries `Origin`: agents are not browsers, and
/// a browser page must never reach `/mcp`, whatever its credentials.
pub async fn refuse_origin(request: Request, next: Next) -> Response {
    if request.headers().contains_key(header::ORIGIN) {
        tracing::debug!("mcp request refused: Origin present");
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(request).await
}

/// Lockout and bearer. The refusal carries no body: a client learns only
/// that the bearer failed, or for how long it is locked out. The
/// authenticated [`Caller`] goes into the request extensions.
pub async fn authenticate(
    State(state): State<Arc<McpState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut request: Request,
    next: Next,
) -> Response {
    let bearer = bearer_of(request.headers());
    let verdict =
        state
            .hub
            .access
            .authenticate(bearer, peer.ip(), Now::read(), &state.api.rate_limiter);
    match verdict {
        Ok(caller) => {
            request.extensions_mut().insert(caller);
            next.run(request).await
        }
        Err(refusal) => auth_refusal(refusal),
    }
}

/// The token of a bearer `Authorization` header; the scheme is
/// case-insensitive. A header that is not text, whatever its scheme, and a
/// bearer with no token give `Some("")`: a malformed token, counted on the
/// IP limiter. No header or another scheme gives `None`, not counted, as on
/// REST: it offers no guess, and one misconfigured client must not lock a
/// shared address.
fn bearer_of(headers: &HeaderMap) -> Option<&str> {
    let Ok(text) = headers.get(header::AUTHORIZATION)?.to_str() else {
        return Some("");
    };
    let (scheme, token) = text.split_once(' ').unwrap_or((text, ""));
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim_matches(' '))
}

fn auth_refusal(refusal: AuthRefusal) -> Response {
    let challenge = match refusal {
        AuthRefusal::Locked { retry_after } => {
            return too_many_requests(retry_after);
        }
        AuthRefusal::Expired { name } => HeaderValue::try_from(format!(
            "Bearer error=\"invalid_token\", error_description=\"credential expired; \
             on the Warden host run: warden credential replace {name}\""
        ))
        .unwrap_or(HeaderValue::from_static("Bearer")),
        AuthRefusal::Missing
        | AuthRefusal::Malformed
        | AuthRefusal::Unknown
        | AuthRefusal::Wrong => HeaderValue::from_static("Bearer"),
    };
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, challenge)],
    )
        .into_response()
}

fn too_many_requests(retry_after: Duration) -> Response {
    let seconds = crate::auth::middleware::retry_after_seconds(retry_after);
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, seconds.to_string())],
    )
        .into_response()
}

/// The call rate and in-flight caps, after the bearer. One per router.
pub struct CallLimits {
    total: Arc<Semaphore>,
    /// Holds only credentials that authenticated, so it is bounded by the
    /// configured credentials; a revoked one keeps its small entry.
    credentials: Mutex<HashMap<String, CredentialCalls>>,
}

struct CredentialCalls {
    // shortcut: a fixed window lets up to twice the rate through across a
    // window edge; a sliding log if that ever matters.
    window_start: Instant,
    calls: u32,
    in_flight: Arc<Semaphore>,
}

/// Held for the whole request; dropping it frees both in-flight slots.
pub struct CallPermit {
    _total: OwnedSemaphorePermit,
    _credential: OwnedSemaphorePermit,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CallRefusal {
    Rate { retry_after: Duration },
    Busy,
}

impl Default for CallLimits {
    fn default() -> Self {
        Self {
            total: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            credentials: Mutex::new(HashMap::new()),
        }
    }
}

impl CallLimits {
    /// Count one call for `credential_id` and take its in-flight slots. A
    /// call refused for rate does not count; one refused as busy does.
    pub fn admit(&self, credential_id: &str, now: Instant) -> Result<CallPermit, CallRefusal> {
        let in_flight = {
            let mut credentials = self
                .credentials
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let calls = credentials
                .entry(credential_id.to_owned())
                .or_insert_with(|| CredentialCalls {
                    window_start: now,
                    calls: 0,
                    in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT_PER_CREDENTIAL)),
                });
            let elapsed = now.saturating_duration_since(calls.window_start);
            if elapsed >= RATE_WINDOW {
                calls.window_start = now;
                calls.calls = 0;
            } else if calls.calls >= CALLS_PER_WINDOW {
                return Err(CallRefusal::Rate {
                    retry_after: RATE_WINDOW.saturating_sub(elapsed),
                });
            }
            calls.calls = calls.calls.saturating_add(1);
            Arc::clone(&calls.in_flight)
        };
        let total = Arc::clone(&self.total)
            .try_acquire_owned()
            .map_err(|_| CallRefusal::Busy)?;
        let credential = in_flight
            .try_acquire_owned()
            .map_err(|_| CallRefusal::Busy)?;
        Ok(CallPermit {
            _total: total,
            _credential: credential,
        })
    }
}

/// 429 above the call rate, 503 above an in-flight cap.
pub async fn limit_calls(
    State(limits): State<Arc<CallLimits>>,
    request: Request,
    next: Next,
) -> Response {
    // The bearer layer runs first; without its caller, refuse as it would.
    let Some(credential_id) = request
        .extensions()
        .get::<Caller>()
        .map(|caller| caller.credential_id.clone())
    else {
        return auth_refusal(AuthRefusal::Missing);
    };
    match limits.admit(&credential_id, Instant::now()) {
        Ok(permit) => {
            let response = next.run(request).await;
            drop(permit);
            response
        }
        Err(CallRefusal::Rate { retry_after }) => {
            tracing::debug!(%credential_id, "mcp request refused: call rate");
            too_many_requests(retry_after)
        }
        Err(CallRefusal::Busy) => {
            tracing::debug!(%credential_id, "mcp request refused: too many in flight");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "1")],
            )
                .into_response()
        }
    }
}

/// Body cap, JSON parse, the message shape and the protocol headers, on
/// POST only, after the bearer. A refusal is a JSON-RPC error with HTTP 400
/// (200 for bad tool-call params, as rmcp answers them), or a bare 413 for
/// the cap; each logs a warn line.
pub async fn check_message(request: Request, next: Next) -> Response {
    let (mut parts, body) = request.into_parts();
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if declared.is_some_and(|length| length > MAX_BODY_BYTES) {
        warn_refused(&parts, "body over 1 MiB");
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let bytes = match read_capped(body).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            warn_refused(&parts, "body over 1 MiB");
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        }
        Err(error) => {
            tracing::debug!(%error, "mcp request body unreadable");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    // serde_json stops at 128 levels of nesting with an error.
    let message = match serde_json::from_slice::<Value>(&bytes) {
        // What rmcp cannot read as a message it answers with a bare 415.
        Ok(Value::Object(message)) if ClientJsonRpcMessage::deserialize(&message).is_ok() => {
            message
        }
        Ok(_) => {
            return rpc_refusal(
                &parts,
                Value::Null,
                ErrorCode::INVALID_REQUEST,
                "the body must be one JSON-RPC message object",
            )
        }
        Err(_) => {
            return rpc_refusal(
                &parts,
                Value::Null,
                ErrorCode::PARSE_ERROR,
                "the body is not valid JSON",
            )
        }
    };
    let id = message
        .get("id")
        .filter(|id| id.is_string() || id.is_number())
        .cloned()
        .unwrap_or(Value::Null);
    if let Err(reason) = check_headers(&parts.headers, &message) {
        return rpc_refusal(&parts, id, ErrorCode::HEADER_MISMATCH, reason);
    }
    // rmcp reads a tools/call with params it cannot parse as an unknown
    // method. A notification gets no answer.
    if message.get("method").and_then(Value::as_str) == Some("tools/call")
        && message.contains_key("id")
        && !message
            .get("params")
            .is_some_and(|params| CallToolRequestParams::deserialize(params).is_ok())
    {
        return rpc_refusal(
            &parts,
            id,
            ErrorCode::INVALID_PARAMS,
            "tools/call params must be an object with a string name and, if present, object arguments",
        );
    }
    // The same for a prompts/get, which rmcp would answer -32601.
    if message.get("method").and_then(Value::as_str) == Some("prompts/get")
        && message.contains_key("id")
        && !message
            .get("params")
            .is_some_and(|params| GetPromptRequestParams::deserialize(params).is_ok())
    {
        return rpc_refusal(
            &parts,
            id,
            ErrorCode::INVALID_PARAMS,
            super::prompts::BAD_PROMPT_REQUEST,
        );
    }
    // rmcp compares `Mcp-Method` without decoding it: hand it the plain form.
    if parts.headers.contains_key(METHOD_HEADER) {
        if let Some(method) = message
            .get("method")
            .and_then(Value::as_str)
            .and_then(|method| HeaderValue::from_str(method).ok())
        {
            parts
                .headers
                .insert(HeaderName::from_static(METHOD_HEADER), method);
        }
    }
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

/// The body, or `None` once it would pass [`MAX_BODY_BYTES`].
async fn read_capped(mut body: Body) -> Result<Option<Vec<u8>>, axum::Error> {
    let mut bytes = Vec::new();
    while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let Ok(data) = frame?.into_data() else {
            continue;
        };
        if data.len() > MAX_BODY_BYTES.saturating_sub(bytes.len()) {
            return Ok(None);
        }
        bytes.extend_from_slice(&data);
    }
    Ok(Some(bytes))
}

fn warn_refused(parts: &Parts, reason: &str) {
    match parts.extensions.get::<Caller>() {
        Some(caller) => tracing::warn!(
            "mcp request refused: {reason}; credential {} from {}",
            caller.credential_id,
            caller.peer
        ),
        None => tracing::warn!("mcp request refused: {reason}"),
    }
}

fn rpc_refusal(parts: &Parts, id: Value, code: ErrorCode, reason: &'static str) -> Response {
    warn_refused(parts, reason);
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code.0, "message": reason},
    });
    // -32602 goes back in-band with 200, as rmcp's jsonrpc_http_status does.
    let status = if code == ErrorCode::INVALID_PARAMS {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    (status, Json(body)).into_response()
}

/// The version and routing-header rules for one message. Only a
/// 2025-11-25 `initialize` may omit the version: its client learns the
/// version from the answer. `Mcp-Method`, and `Mcp-Name` for a method that
/// names its target, are compared with the body when sent and required
/// from 2026-07-28. `Mcp-Name` on any other method is ignored.
fn check_headers(headers: &HeaderMap, message: &Map<String, Value>) -> Result<(), &'static str> {
    let method = message.get("method").and_then(Value::as_str);
    let requires_headers = match single_header(headers, PROTOCOL_VERSION_HEADER)? {
        Some(version) if SUPPORTED_VERSIONS.iter().any(|v| v.as_str() == version) => {
            version >= ProtocolVersion::STANDARD_HEADERS.as_str()
        }
        Some(_) => return Err("unsupported MCP-Protocol-Version"),
        None if method == Some("initialize")
            && message
                .get("params")
                .and_then(|params| params.get("protocolVersion"))
                .and_then(Value::as_str)
                == Some(ProtocolVersion::V_2025_11_25.as_str()) =>
        {
            false
        }
        None => return Err("missing MCP-Protocol-Version header"),
    };
    // A response to the server carries no method and no routing headers.
    let Some(method) = method else {
        return Ok(());
    };
    match single_header(headers, METHOD_HEADER)? {
        Some(value) if decode_header_value(value).as_deref() != Some(method) => {
            return Err("Mcp-Method header does not match the body")
        }
        Some(_) => {}
        None if requires_headers => return Err("missing Mcp-Method header"),
        None => {}
    }
    let Some(target) = named_target(method, message.get("params")) else {
        return Ok(());
    };
    match single_header(headers, NAME_HEADER)? {
        Some(value) if decode_header_value(value).as_deref() != Some(target) => {
            Err("Mcp-Name header does not match the body")
        }
        Some(_) => Ok(()),
        None if requires_headers => Err("missing Mcp-Name header"),
        None => Ok(()),
    }
}

/// The one value of `name`. Two values, or one that is not visible ASCII,
/// are refused: a hop could route on a value this request never runs.
fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, &'static str> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err("duplicate MCP header");
    }
    value
        .to_str()
        .map(Some)
        .map_err(|_| "MCP header is not visible ASCII")
}

/// The body value `Mcp-Name` carries, for a method that names a target.
fn named_target<'a>(method: &str, params: Option<&'a Value>) -> Option<&'a str> {
    let key = match method {
        "tools/call" | "prompts/get" => "name",
        "resources/read" | "resources/subscribe" | "resources/unsubscribe" => "uri",
        "tasks/get" | "tasks/update" | "tasks/cancel" => "taskId",
        _ => return None,
    };
    params?.get(key)?.as_str()
}

/// `None` when the wrapped part is not Base64 of UTF-8.
fn decode_header_value(value: &str) -> Option<Cow<'_, str>> {
    match value
        .strip_prefix(BASE64_PREFIX)
        .and_then(|inner| inner.strip_suffix(BASE64_SUFFIX))
    {
        Some(inner) => base64::engine::general_purpose::STANDARD
            .decode(inner)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .map(Cow::Owned),
        None => Some(Cow::Borrowed(value)),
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

    fn served(names: &[&str]) -> ServedNames {
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        Arc::new(arc_swap::ArcSwap::from_pointee(names))
    }

    fn rule(listen: &str, names: &[&str]) -> HostRule {
        HostRule::new(listen.parse().unwrap(), served(names))
    }

    fn allows(rule: &HostRule, host: &str) -> bool {
        let authority: axum::http::uri::Authority = host.parse().unwrap();
        rule.allows(authority.host(), authority.port_u16())
    }

    #[test]
    fn wildcard_listen_accepts_ip_literals_on_its_port() {
        for listen in ["0.0.0.0:8053", "[::]:8053"] {
            let rule = rule(listen, &[]);
            assert!(allows(&rule, "192.168.1.10:8053"), "{listen}");
            assert!(allows(&rule, "[fd00::1]:8053"), "{listen}");
            assert!(!allows(&rule, "192.168.1.10:8054"), "{listen}");
            assert!(!allows(&rule, "192.168.1.10"), "{listen}");
            assert!(!allows(&rule, "evil.example:8053"), "{listen}");
        }
    }

    #[test]
    fn wildcard_listen_accepts_only_certificate_names() {
        let rule = rule("0.0.0.0:8053", &["warden.lan", "Box.Home.Arpa."]);
        assert!(allows(&rule, "warden.lan:8053"));
        assert!(allows(&rule, "WARDEN.LAN:8053"));
        assert!(allows(&rule, "box.home.arpa:8053"));
        assert!(!allows(&rule, "warden.lan:8054"));
        assert!(!allows(&rule, "evil.example:8053"));
        assert!(!allows(&rule, "lan:8053"));
    }

    #[test]
    fn a_certificate_reload_reaches_the_rule() {
        let names = served(&["old.lan"]);
        let rule = HostRule::new("0.0.0.0:8053".parse().unwrap(), Arc::clone(&names));
        assert!(allows(&rule, "old.lan:8053"));
        names.store(Arc::new(vec!["new.lan".to_owned()]));
        assert!(allows(&rule, "new.lan:8053"));
        assert!(!allows(&rule, "old.lan:8053"));
    }

    #[test]
    fn specific_listen_answers_only_its_authority() {
        let v4 = rule("192.168.1.10:8053", &["warden.lan"]);
        assert!(allows(&v4, "192.168.1.10:8053"));
        assert!(!allows(&v4, "192.168.1.11:8053"));
        assert!(!allows(&v4, "127.0.0.1:8053"));
        assert!(!allows(&v4, "warden.lan:8053"));
        assert!(!allows(&v4, "192.168.1.10"));

        let v6 = rule("[fd00::1]:8053", &[]);
        assert!(allows(&v6, "[fd00::1]:8053"));
        assert!(allows(&v6, "[FD00:0::1]:8053"));
        assert!(!allows(&v6, "[fd00::2]:8053"));
    }

    #[test]
    fn port_443_also_answers_the_portless_form() {
        let specific = rule("192.168.1.10:443", &[]);
        assert!(allows(&specific, "192.168.1.10"));
        assert!(allows(&specific, "192.168.1.10:443"));
        assert!(!allows(&specific, "192.168.1.10:8443"));
        let wildcard = rule("0.0.0.0:443", &["warden.lan"]);
        assert!(allows(&wildcard, "warden.lan"));
        assert!(allows(&wildcard, "[fd00::1]"));
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        map
    }

    fn message(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    fn wrapped(value: &str) -> String {
        format!(
            "{BASE64_PREFIX}{}{BASE64_SUFFIX}",
            base64::engine::general_purpose::STANDARD.encode(value)
        )
    }

    #[test]
    fn routing_headers_are_compared_after_base64_decode() {
        let version = ("mcp-protocol-version", "2025-11-25");
        let call = message(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "dns status"}
        }));
        let check = |pairs: &[(&str, &str)]| check_headers(&headers(pairs), &call);

        assert_eq!(check(&[version]), Ok(()));
        assert_eq!(check(&[version, ("mcp-name", "dns status")]), Ok(()));
        assert_eq!(
            check(&[version, ("mcp-name", &wrapped("dns status"))]),
            Ok(())
        );
        assert_eq!(
            check(&[version, ("mcp-method", &wrapped("tools/call"))]),
            Ok(())
        );
        assert!(check(&[version, ("mcp-name", &wrapped("other"))]).is_err());
        assert!(check(&[version, ("mcp-name", "=?base64?!!?=")]).is_err());
        assert!(check(&[version, ("mcp-method", &wrapped("tools/list"))]).is_err());
        assert!(check(&[
            version,
            ("mcp-name", "dns status"),
            ("mcp-name", "dns status")
        ])
        .is_err());
    }

    #[test]
    fn mcp_name_on_a_method_without_a_target_is_ignored() {
        let list = message(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}));
        let pairs = [
            ("mcp-protocol-version", "2026-07-28"),
            ("mcp-method", "tools/list"),
            ("mcp-name", "anything"),
        ];
        assert_eq!(check_headers(&headers(&pairs), &list), Ok(()));
    }

    #[test]
    fn a_response_needs_only_the_version() {
        let reply = message(json!({"jsonrpc": "2.0", "id": 1, "result": {}}));
        let pairs = [("mcp-protocol-version", "2026-07-28")];
        assert_eq!(check_headers(&headers(&pairs), &reply), Ok(()));
        assert!(check_headers(&HeaderMap::new(), &reply).is_err());
    }

    #[test]
    fn the_call_rate_is_per_credential_and_resets_with_the_window() {
        let limits = CallLimits::default();
        let start = Instant::now();
        for _ in 0..CALLS_PER_WINDOW {
            assert!(limits.admit("a", start).is_ok());
        }
        let later = start + Duration::from_secs(20);
        assert_eq!(
            limits.admit("a", later).err(),
            Some(CallRefusal::Rate {
                retry_after: Duration::from_secs(40)
            })
        );
        assert!(limits.admit("b", later).is_ok());
        assert!(limits.admit("a", start + RATE_WINDOW).is_ok());
    }

    #[test]
    fn in_flight_caps_hold_until_the_permit_drops() {
        let limits = CallLimits::default();
        let now = Instant::now();
        let held: Vec<CallPermit> = (0..MAX_IN_FLIGHT_PER_CREDENTIAL)
            .map(|_| limits.admit("a", now).unwrap())
            .collect();
        assert_eq!(limits.admit("a", now).err(), Some(CallRefusal::Busy));
        drop(held);
        assert!(limits.admit("a", now).is_ok());

        let held: Vec<CallPermit> = (0..MAX_IN_FLIGHT)
            .map(|n| limits.admit(&format!("c{}", n % 4), now).unwrap())
            .collect();
        assert_eq!(limits.admit("d", now).err(), Some(CallRefusal::Busy));
        drop(held);
        assert!(limits.admit("d", now).is_ok());
    }
}

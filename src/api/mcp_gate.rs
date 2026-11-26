//! The two checks in front of `/mcp`: is agent access on, and may this
//! source reach it.
//!
//! Both run before the MCP router, so a refused peer costs no token work
//! and never touches the shared failure lockout: a LAN host outside
//! `allow_from` cannot lock out a real client by sending bad tokens.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::Router;

use crate::api::listener::canonical;
use crate::config::cidr::{any_contains, Cidr};

/// Live values of `[api] mcp_enabled` and `allow_from`. A reload swaps them
/// in place, so turning agent access off needs no rebind.
pub struct McpGate {
    /// Both in one value: a request that read them apart could pair `on`
    /// from before a close with the list of the close, and the empty list
    /// that closes it admits loopback.
    state: ArcSwap<GateState>,
}

struct GateState {
    on: bool,
    allow_from: Arc<Vec<Cidr>>,
}

/// The blocks `allow_from` admits. An empty list admits the host itself
/// only, so turning agent access on does not open it to the LAN by accident.
pub(crate) fn admitted(allow_from: &[Cidr]) -> &[Cidr] {
    const LOOPBACK: [Cidr; 2] = [
        Cidr::V4 {
            network: 0x7f00_0000,
            prefix: 8,
        },
        Cidr::V6 {
            network: 1,
            prefix: 128,
        },
    ];
    if allow_from.is_empty() {
        &LOOPBACK
    } else {
        allow_from
    }
}

impl McpGate {
    pub fn new(on: bool, allow_from: Vec<Cidr>) -> Arc<Self> {
        Arc::new(Self {
            state: ArcSwap::from_pointee(GateState {
                on,
                allow_from: Arc::new(allow_from),
            }),
        })
    }

    pub fn set(&self, on: bool, allow_from: Vec<Cidr>) {
        self.state.store(Arc::new(GateState {
            on,
            allow_from: Arc::new(allow_from),
        }));
    }

    pub fn is_on(&self) -> bool {
        self.state.load().on
    }

    /// `on` and the ranges admitted now, from one read, so the pair never
    /// spans a `set`. Empty ranges admit loopback only.
    pub fn snapshot(&self) -> (bool, Arc<Vec<Cidr>>) {
        let state = self.state.load();
        (state.on, Arc::clone(&state.allow_from))
    }

    /// `None` when `peer` may reach the router now. One read of the state
    /// decides both checks.
    fn refusal(&self, peer: SocketAddr) -> Option<StatusCode> {
        let state = self.state.load();
        if !state.on {
            // Off looks like a server without agent access, not a refusal.
            Some(StatusCode::NOT_FOUND)
        } else if !any_contains(admitted(&state.allow_from), canonical(peer).ip()) {
            Some(StatusCode::FORBIDDEN)
        } else {
            None
        }
    }
}

/// Wrap the MCP router in the gate. Only `router`'s routes are gated; a REST
/// router merged next to it is not.
pub fn gated_mcp(router: Router, gate: Arc<McpGate>) -> Router {
    router.layer(middleware::from_fn_with_state(gate, mcp_gate))
}

async fn mcp_gate(
    State(gate): State<Arc<McpGate>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    if let Some(status) = gate.refusal(peer) {
        return status.into_response();
    }
    next.run(request).await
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
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use axum::body::Body;
    use axum::extract::connect_info::MockConnectInfo;
    use axum::routing::{get, post};
    use tower::ServiceExt;

    use crate::api::handlers::tests::test_state_with_stats;
    use crate::api::listener::{bind, serve, ListenerLimits};
    use crate::api::state::ApiState;

    /// Stands in for the MCP router: like its auth layer, it answers a
    /// locked-out peer with 429 and counts every other call as a failed
    /// token in the shared lockout.
    fn stub_mcp(state: Arc<ApiState>) -> Router {
        async fn stub(
            State(state): State<Arc<ApiState>>,
            ConnectInfo(peer): ConnectInfo<SocketAddr>,
        ) -> StatusCode {
            let ip = peer.ip();
            if state.rate_limiter.is_locked_out(&ip) {
                return StatusCode::TOO_MANY_REQUESTS;
            }
            state.rate_limiter.record_failure(&ip);
            StatusCode::UNAUTHORIZED
        }
        Router::new().route("/mcp", post(stub)).with_state(state)
    }

    fn cidrs(list: &[&str]) -> Vec<Cidr> {
        list.iter().map(|text| Cidr::parse(text).unwrap()).collect()
    }

    async fn call(router: &Router, method: &str, path: &str, peer: &str) -> (StatusCode, usize) {
        let peer = SocketAddr::new(peer.parse().unwrap(), 40000);
        let request = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap();
        let response = router
            .clone()
            .layer(MockConnectInfo(peer))
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        (status, body.len())
    }

    #[tokio::test]
    async fn off_answers_404() {
        let gate = McpGate::new(false, Vec::new());
        let router = gated_mcp(stub_mcp(test_state_with_stats()), gate);
        let (status, _) = call(&router, "POST", "/mcp", "127.0.0.1").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn allow_from_admits_listed_ipv4_and_ipv6_peers_only() {
        let gate = McpGate::new(true, cidrs(&["192.168.1.0/24", "fd00::/64"]));
        let router = gated_mcp(stub_mcp(test_state_with_stats()), gate);
        for peer in ["192.168.1.5", "::ffff:192.168.1.5", "fd00::5"] {
            let (status, _) = call(&router, "POST", "/mcp", peer).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{peer} reaches the router"
            );
        }
        for peer in ["10.0.0.1", "2001:db8::1", "127.0.0.1", "::ffff:10.0.0.1"] {
            let (status, body) = call(&router, "POST", "/mcp", peer).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{peer}");
            assert_eq!(body, 0, "{peer}: a refusal carries no body");
        }
    }

    #[tokio::test]
    async fn an_empty_list_admits_only_loopback() {
        let gate = McpGate::new(true, Vec::new());
        let router = gated_mcp(stub_mcp(test_state_with_stats()), gate);
        for peer in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let (status, _) = call(&router, "POST", "/mcp", peer).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{peer} reaches the router"
            );
        }
        for peer in ["192.168.1.5", "fd00::5"] {
            let (status, _) = call(&router, "POST", "/mcp", peer).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{peer}");
        }
    }

    #[tokio::test]
    async fn a_refused_peer_records_no_auth_failure() {
        let state = test_state_with_stats();
        let gate = McpGate::new(true, cidrs(&["192.168.1.0/24"]));
        let router = gated_mcp(stub_mcp(Arc::clone(&state)), gate);
        for _ in 0..10 {
            let (status, _) = call(&router, "POST", "/mcp", "10.0.0.1").await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
        // Ten counted refusals would have locked the peer already; the
        // lockout trips on the tenth failure only if none was counted.
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(!state.rate_limiter.is_locked_out(&ip));
        for _ in 0..9 {
            assert!(!state.rate_limiter.record_failure(&ip));
        }
        assert!(state.rate_limiter.record_failure(&ip));
    }

    #[tokio::test]
    async fn routes_merged_beside_the_gate_are_not_gated() {
        let gate = McpGate::new(false, Vec::new());
        let router = Router::new()
            .route("/api/x", get(|| async { "rest" }))
            .merge(gated_mcp(stub_mcp(test_state_with_stats()), gate));
        let (status, _) = call(&router, "GET", "/api/x", "192.168.1.5").await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(&router, "POST", "/mcp", "192.168.1.5").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn set_changes_a_live_gate() {
        let gate = McpGate::new(false, Vec::new());
        let router = gated_mcp(stub_mcp(test_state_with_stats()), Arc::clone(&gate));
        gate.set(true, cidrs(&["192.168.1.0/24"]));
        let (status, _) = call(&router, "POST", "/mcp", "192.168.1.5").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        gate.set(true, Vec::new());
        let (status, _) = call(&router, "POST", "/mcp", "192.168.1.5").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        gate.set(false, Vec::new());
        let (status, _) = call(&router, "POST", "/mcp", "127.0.0.1").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// A request reads `on` and the list as one value: while the gate
    /// switches between a LAN list and closed, loopback is refused or meets
    /// a closed gate, never the closing empty list with `on` still true.
    #[test]
    fn a_switching_gate_never_admits_loopback() {
        let open = cidrs(&["192.168.1.0/24"]);
        let gate = McpGate::new(true, open.clone());
        let writer = {
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || {
                for _ in 0..100_000 {
                    gate.set(true, open.clone());
                    gate.set(false, Vec::new());
                }
            })
        };
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        loop {
            assert!(gate.refusal(peer).is_some(), "loopback admitted");
            if writer.is_finished() {
                break;
            }
        }
        writer.join().unwrap();
    }

    /// Through a real dual-stack socket, where IPv4 peers arrive as
    /// `::ffff:a.b.c.d`: REST and `/mcp` must key the shared lockout on the
    /// same address, or a peer locked out on one could keep guessing on the
    /// other.
    #[tokio::test]
    async fn rest_and_mcp_share_one_lockout_per_peer() {
        let listener = bind("[::]:0".parse().unwrap(), false)
            .expect("a dual-stack socket: this test needs IPv6");
        let port = listener.local_addr().unwrap().port();
        let state = test_state_with_stats();
        let router = crate::api::routes::build_router(Arc::clone(&state), false).merge(gated_mcp(
            stub_mcp(Arc::clone(&state)),
            McpGate::new(true, Vec::new()),
        ));
        let control = serve(listener, None, router, ListenerLimits::AGENT, "test");
        let client = |source: [u8; 4]| {
            reqwest::Client::builder()
                .local_address(IpAddr::from(source))
                .build()
                .unwrap()
        };
        let rest = format!("http://127.0.0.1:{port}/api/status");
        let mcp = format!("http://127.0.0.1:{port}/mcp");

        let locked_by_rest = client([127, 0, 0, 2]);
        for _ in 0..10 {
            let status = locked_by_rest
                .get(&rest)
                .bearer_auth("wrong")
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(status.as_u16(), 401);
        }
        assert!(state
            .rate_limiter
            .is_locked_out(&IpAddr::from(Ipv4Addr::new(127, 0, 0, 2))));
        let status = locked_by_rest.post(&mcp).send().await.unwrap().status();
        assert_eq!(status.as_u16(), 429, "/mcp sees the REST lockout");

        let locked_by_mcp = client([127, 0, 0, 3]);
        for _ in 0..10 {
            let status = locked_by_mcp.post(&mcp).send().await.unwrap().status();
            assert_eq!(status.as_u16(), 401);
        }
        let status = locked_by_mcp
            .get(&rest)
            .bearer_auth("wrong")
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status.as_u16(), 429, "REST sees the /mcp lockout");
        control.stopped(Duration::ZERO).await;
    }
}

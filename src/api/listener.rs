//! The API listener: REST, `/mcp`, or both, on `api.listen`.
//!
//! [`ApiListener`] runs while the REST API or agent access is on. A reload
//! goes through [`ApiListener::prepare`], which does every step that can
//! fail, and [`PreparedListener::commit`], so a rejected reload leaves the
//! running listener as it was. Commit fails only on the cluster transport,
//! when a Nodes listener came after prepare, and then does not apply the
//! change.
//!
//! Every connection passes [`ListenerLimits`] before the TLS handshake, and
//! every layer above sees the peer in [`canonical`] form.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod limits;

pub use limits::{canonical, ListenerLimits};

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::Context;
use axum::routing::get;
use axum::Router;
use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use axum_server::{Handle, Server};
use hyper_util::rt::TokioTimer;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::task::JoinHandle;
use tower::ServiceExt;

use crate::api::mcp_gate::{admitted, gated_mcp, McpGate};
#[cfg(feature = "cluster")]
use crate::api::node_transport::{
    api_listener::{ApiGate, ApiTls},
    NodeTransport,
};
use crate::api::state::ApiState;
use crate::api::tls_pair::{self, TlsPair};
use crate::api::{handlers, routes};
use crate::config::cidr::Cidr;
use crate::config::settings::ApiConfig;
use limits::{ConnectionCounter, LimitAcceptor, PeerSwitch};

/// The way to take Nodes peers off the API socket, in the same words in every
/// refusal that names it.
pub const MOVE_NODES_PORT: &str =
    "move the Nodes port first (on the primary: Nodes tab, Edit this node, new port), \
     then run the command again";

/// True when binds at `a` and `b` want one socket. On one port, a wildcard
/// on either side takes every address. A mapped address binds as the IPv4
/// address it maps.
pub fn same_socket(a: SocketAddr, b: SocketAddr) -> bool {
    let (a_ip, b_ip) = (a.ip().to_canonical(), b.ip().to_canonical());
    a.port() == b.port() && (a_ip == b_ip || a_ip.is_unspecified() || b_ip.is_unspecified())
}

/// Bind a non-blocking listener with `SO_REUSEADDR`, as the std and tokio
/// binds do. `free_bind` adds `IP_FREEBIND` or `IPV6_FREEBIND` on Linux,
/// like systemd's `FreeBind=`: the bind succeeds for an address the host
/// does not hold yet.
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
pub fn bind(endpoint: SocketAddr, free_bind: bool) -> std::io::Result<tokio::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(
        Domain::for_address(endpoint),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    // `[::]` takes IPv4 clients too, whatever `net.ipv6.bindv6only` says.
    if endpoint.is_ipv6() && endpoint.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    #[cfg(target_os = "linux")]
    if free_bind {
        let set = if endpoint.is_ipv4() {
            socket.set_freebind_v4(true)
        } else {
            socket.set_freebind_v6(true)
        };
        // Best effort, as `FreeBind=` (`IPV6_FREEBIND` needs Linux 4.15):
        // without it the bind is strict, as before.
        if let Err(error) = set {
            tracing::warn!(
                %endpoint,
                %error,
                "free bind unavailable; the address must be assigned before the bind"
            );
        }
    }
    socket.bind(&endpoint.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(socket.into())
}

/// Parse `pair` into a server config, as `RustlsConfig::from_pem` does but
/// from the borrowed PEM, so the key is not copied for it. Apart from
/// [`serve`] so a bad pair is found before a live listener is touched.
pub fn tls_config(pair: &TlsPair) -> anyhow::Result<RustlsConfig> {
    tls_config_pem(&pair.cert_pem, &pair.key_pem)
}

/// [`tls_config`] for a certificate and key PEM held elsewhere.
pub(crate) fn tls_config_pem(cert_pem: &[u8], key_pem: &[u8]) -> anyhow::Result<RustlsConfig> {
    fn failed(error: impl std::fmt::Display) -> anyhow::Error {
        anyhow::anyhow!("failed to load TLS config: {error}")
    }
    crate::upstream::install_ring_crypto_provider_once();
    let chain = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(failed)?;
    // rustls takes the key DER by value and drops it unwiped once loaded.
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(failed)?;
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(failed)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(RustlsConfig::from_config(Arc::new(config)))
}

/// A listener being served. Dropping it leaves the listener running.
pub struct ServeControl {
    handle: Handle<SocketAddr>,
    task: JoinHandle<()>,
    tls: Option<RustlsConfig>,
    label: &'static str,
}

impl ServeControl {
    /// New handshakes get `config`; open connections keep their certificate.
    /// A plain listener stays plain.
    pub fn reload_tls(&self, config: &RustlsConfig) {
        if let Some(live) = &self.tls {
            live.reload_from_config(config.get_inner());
        }
    }

    /// Close the socket at once, give requests in flight `grace`, then close
    /// every connection. Idle keep-alive connections close at once.
    pub fn stop(&self, grace: Duration) {
        self.handle.graceful_shutdown(Some(grace));
    }

    /// [`Self::stop`], then wait until the socket and every connection are
    /// closed.
    pub async fn stopped(self, grace: Duration) {
        self.stop(grace);
        if let Err(error) = self.task.await {
            tracing::error!(service = self.label, %error, "listener task failed");
        }
    }
}

/// Serve `router` on a bound socket. Cannot fail, so a caller can bind and
/// load everything first and switch over with nothing left to go wrong.
pub fn serve(
    listener: tokio::net::TcpListener,
    tls: Option<RustlsConfig>,
    router: Router,
    limits: ListenerLimits,
    label: &'static str,
) -> ServeControl {
    serve_switched(listener, tls, router, limits, None, label)
}

/// [`serve`], with the caps and idle of `peers` for each connection
/// accepted while it says the listener serves Nodes peers.
fn serve_switched(
    listener: tokio::net::TcpListener,
    tls: Option<RustlsConfig>,
    router: Router,
    limits: ListenerLimits,
    peers: Option<PeerSwitch>,
    label: &'static str,
) -> ServeControl {
    let handle = Handle::new();
    let acceptor = LimitAcceptor::new(ConnectionCounter::new(limits, peers, label));
    let make_service = router
        .into_make_service_with_connect_info::<SocketAddr>()
        .map_request(canonical);
    let mut server = Server::from_listener(listener).handle(handle.clone());
    server
        .http_builder()
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read);
    server
        .http_builder()
        .http2()
        .max_concurrent_streams(limits.h2_streams);
    let task = match tls.clone() {
        Some(config) => {
            let tls_acceptor = RustlsAcceptor::new(config)
                .handshake_timeout(limits.tls_handshake)
                .acceptor(acceptor);
            let server = server.acceptor(tls_acceptor);
            tokio::spawn(async move {
                if let Err(error) = server.serve(make_service).await {
                    tracing::error!(service = label, %error, "listener failed");
                }
            })
        }
        None => {
            let server = server.acceptor(acceptor);
            tokio::spawn(async move {
                if let Err(error) = server.serve(make_service).await {
                    tracing::error!(service = label, %error, "listener failed");
                }
            })
        }
    };
    ServeControl {
        handle,
        task,
        tls,
        label,
    }
}

/// How long requests in flight get when the listener stops or moves.
pub(crate) const STOP_GRACE: Duration = Duration::from_secs(5);

const LABEL: &str = "API";

/// The DNS names of the served certificate, empty when serving plain HTTP
/// or nothing. A certificate-only reload replaces them without rebuilding
/// the router.
pub type ServedNames = Arc<arc_swap::ArcSwap<Vec<String>>>;

/// Builds the `/mcp` router for a listen address and the served names,
/// which its `Host` check follows. A factory keeps the MCP types out of
/// this module.
pub type McpRouterFactory =
    Arc<dyn Fn(SocketAddr, ServedNames) -> anyhow::Result<Router> + Send + Sync>;

pub struct ApiListenerParts {
    pub api_state: Arc<ApiState>,
    /// `[api] enabled` at the start. The REST routes change only with a
    /// restart; agent access turns on and off with a reload.
    pub rest_enabled: bool,
    pub metrics_enabled: bool,
    /// The Nodes runtime runs; the cluster build shares the API endpoint
    /// with its transport.
    pub runtime_enabled: bool,
    /// `None` leaves `/mcp` unmounted.
    pub mcp: Option<McpRouterFactory>,
    #[cfg(feature = "cluster")]
    pub transport: Arc<NodeTransport>,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct ListenerStatus {
    pub endpoint: Option<SocketAddr>,
    pub tls: bool,
    pub rest: bool,
    pub mcp: bool,
    pub tls_sha256: Option<String>,
    pub tls_not_after_unix: Option<i64>,
    /// The `tls_cert` file of the served pair.
    pub tls_cert: Option<std::path::PathBuf>,
    /// The ranges `/mcp` admits now, from the gate.
    pub allow_from: Vec<String>,
    pub serves_nodes: bool,
}

#[derive(Clone)]
struct LiveTls {
    config: RustlsConfig,
    sha256: String,
    not_after_unix: i64,
    dns_names: Vec<String>,
    cert: Option<std::path::PathBuf>,
}

impl LiveTls {
    fn load(pair: &TlsPair, cert: Option<std::path::PathBuf>) -> anyhow::Result<Self> {
        Ok(Self {
            config: tls_config(pair)?,
            sha256: pair.sha256_hex.clone(),
            not_after_unix: pair.not_after_unix,
            dns_names: pair.dns_names.clone(),
            cert,
        })
    }

    fn warn_if_expiring(&self) {
        let now = time::OffsetDateTime::now_utc();
        // The same boundary as `warden agent cert show`.
        if !super::agent_tls::expires_soon(self.not_after_unix, now) {
            return;
        }
        let seconds = self.not_after_unix - now.unix_timestamp();
        // Before dividing: the division rounds toward zero, so a certificate
        // expired less than a day ago would read as 0 days left.
        if seconds < 0 {
            tracing::warn!(sha256 = %self.sha256, "the API certificate has expired");
            return;
        }
        let days = seconds / 86_400;
        tracing::warn!(sha256 = %self.sha256, days, "the API certificate expires soon");
    }
}

/// What a running listener needs to be served again on its socket.
struct Served {
    endpoint: SocketAddr,
    router: Router,
    tls: Option<LiveTls>,
    /// The limits while no Nodes listener shares the socket.
    limits: ListenerLimits,
    /// The gate of the Nodes routes in `router`, on the cluster transport.
    #[cfg(feature = "cluster")]
    nodes: Option<ApiGate>,
}

impl Served {
    fn serve(self, listener: tokio::net::TcpListener) -> Live {
        let config = self.tls.as_ref().map(|tls| tls.config.clone());
        #[cfg(feature = "cluster")]
        let peers = self.nodes.clone().map(|gate| -> PeerSwitch {
            (ListenerLimits::NODES, Arc::new(move || gate.serves_nodes()))
        });
        #[cfg(not(feature = "cluster"))]
        let peers = None;
        let control = serve_switched(
            listener,
            config,
            self.router.clone(),
            self.limits,
            peers,
            LABEL,
        );
        Live {
            served: self,
            control,
        }
    }

    /// Bind and serve again after a move that could not complete. A failure
    /// is logged here as well, for the drop path that has no caller left.
    fn restore(self, slot: &Mutex<Option<Live>>) -> std::io::Result<()> {
        let endpoint = self.endpoint;
        match bind(endpoint, true) {
            Ok(listener) => {
                *lock(slot) = Some(self.serve(listener));
                tracing::info!(%endpoint, "API listener restored");
                Ok(())
            }
            Err(error) => {
                tracing::error!(%endpoint, %error, "API listener could not be restored");
                Err(error)
            }
        }
    }
}

struct Live {
    served: Served,
    control: ServeControl,
}

/// Whether the running socket can be what refuses a bind of `new`: on its
/// port, a wildcard on either side or the same address (TLS turned on or
/// off). Two specific addresses never conflict, so a busy one is foreign.
/// A mapped address binds as the IPv4 address it maps.
fn own_socket_conflicts(old: SocketAddr, new: SocketAddr) -> bool {
    let (old_ip, new_ip) = (old.ip().to_canonical(), new.ip().to_canonical());
    old.port() == new.port()
        && (old_ip.is_unspecified() || new_ip.is_unspecified() || old_ip == new_ip)
}

fn lock(slot: &Mutex<Option<Live>>) -> std::sync::MutexGuard<'_, Option<Live>> {
    slot.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `None` when an entry does not parse.
fn parse_allow_from(entries: &[String]) -> Option<Vec<Cidr>> {
    entries
        .iter()
        .map(|entry| Cidr::parse(entry).ok())
        .collect()
}

/// The parsed `allow_from` of `api` when it keeps agent access on and
/// admits strictly less than `old`. An entry that does not parse narrows
/// nothing: the prepare refuses it with its own error.
fn list_if_narrower(old: &[Cidr], api: &ApiConfig) -> Option<Vec<Cidr>> {
    if !api.mcp_enabled {
        return None;
    }
    let new = parse_allow_from(&api.allow_from)?;
    admits_less(old, &new).then_some(new)
}

/// True when `new` admits strictly less than `old`, read as the gate reads
/// them.
fn admits_less(old: &[Cidr], new: &[Cidr]) -> bool {
    // shortcut: each block must lie in one block of the other list, so a
    // block covered only by several neighbours counts as outside. That errs
    // toward waiting for the commit, or toward applying an equal set early;
    // neither admits a new peer. Merge neighbours first if that ever matters.
    let covers = |outer: &[Cidr], inner: &[Cidr]| {
        inner
            .iter()
            .all(|block| outer.iter().any(|&wide| block.within(wide)))
    };
    let (old, new) = (admitted(old), admitted(new));
    covers(old, new) && !covers(new, old)
}

/// The REST API and `/mcp` on `api.listen`, in both builds.
pub struct ApiListener {
    parts: ApiListenerParts,
    gate: Arc<McpGate>,
    slot: Arc<Mutex<Option<Live>>>,
    /// The last committed `[api] mcp_enabled`, which the gate does not hold
    /// when there is no `/mcp` to turn on.
    mcp_requested: Arc<AtomicBool>,
    names: ServedNames,
    /// What [`Self::retry_start`] starts from.
    accepted: Mutex<Option<ApiConfig>>,
}

impl ApiListener {
    pub fn new(parts: ApiListenerParts) -> Arc<Self> {
        Arc::new(Self {
            parts,
            gate: McpGate::new(false, Vec::new()),
            slot: Arc::default(),
            mcp_requested: Arc::default(),
            names: Arc::default(),
            accepted: Mutex::default(),
        })
    }

    pub async fn start(&self, api: &ApiConfig) -> anyhow::Result<()> {
        self.prepare(api).await?.commit().await
    }

    /// Keep the `[api]` section of a config the daemon accepted. Not done in
    /// [`Self::prepare`]: a reload rejected after its prepare must not leave
    /// its candidate for the retry.
    pub fn remember_accepted(&self, api: &ApiConfig) {
        *self.accepted.lock().unwrap_or_else(PoisonError::into_inner) = Some(api.clone());
    }

    /// [`Self::start`] on the last accepted config. The caller serialises it
    /// with reloads, as for [`Self::prepare`].
    pub async fn retry_start(&self) -> anyhow::Result<()> {
        let accepted = self
            .accepted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match accepted {
            Some(api) => self.start(&api).await,
            None => anyhow::bail!("no accepted [api] config to start from"),
        }
    }

    /// Turn `/mcp` off now, ahead of the commit: a reload that turns agent
    /// access off must not wait for checks that can still reject it.
    /// Turning it on waits for [`PreparedListener::commit`]; a narrower
    /// `allow_from` goes through [`Self::narrow_allow_from`].
    pub fn turn_agent_access_off(&self) {
        let was_on = self.gate.is_on();
        self.gate.set(false, Vec::new());
        // A rejected reload remembers nothing, and the retry must not reopen it.
        if let Some(accepted) = self
            .accepted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            accepted.mcp_enabled = false;
        }
        if was_on {
            tracing::info!("agent access turned off by the new config");
        }
    }

    /// True when `api` keeps agent access on and its `allow_from` admits
    /// strictly less than the open gate: [`Self::narrow_allow_from`] then
    /// applies it now.
    pub fn narrows_allow_from(&self, api: &ApiConfig) -> bool {
        self.list_if_narrower_than_gate(api).is_some()
    }

    /// Put a narrower `allow_from` into the open gate now, ahead of the
    /// commit: it only refuses more peers, so it must not wait for checks
    /// that can still reject the reload. Agent access turned on, and a list
    /// that admits anything new, wait for [`PreparedListener::commit`].
    pub fn narrow_allow_from(&self, api: &ApiConfig) {
        if let Some(allow_from) = self.list_if_narrower_than_gate(api) {
            self.gate.set(self.gate.is_on(), allow_from);
            tracing::info!("agent access narrowed to the new [api] allow_from");
        }
        // A rejected reload remembers nothing, and the retry must not reopen
        // the old range, also while the listener is down and the gate closed.
        let mut accepted = self.accepted.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(last) = accepted.as_mut().filter(|last| {
            parse_allow_from(&last.allow_from)
                .is_some_and(|old| list_if_narrower(&old, api).is_some())
        }) {
            last.allow_from = api.allow_from.clone();
        }
    }

    /// The new list when it narrows the open gate.
    fn list_if_narrower_than_gate(&self, api: &ApiConfig) -> Option<Vec<Cidr>> {
        let (on, allow_from) = self.gate.snapshot();
        if !on {
            return None;
        }
        list_if_narrower(&allow_from, api)
    }

    /// Read the pair, bind a new socket when one is needed and build the
    /// router. The running listener keeps serving, except when its own
    /// socket refuses the new bind: a move between a wildcard and a
    /// specific address on its port, or TLS turned on or off on one
    /// endpoint. Then the old socket stops first and is bound again if the
    /// new bind fails, so the API socket is closed from this call until
    /// [`PreparedListener::commit`] or its drop. DNS is not affected.
    ///
    /// The caller keeps that window short and serialises reloads. This
    /// future is not cancel-safe at the stop step: dropped while the old
    /// listener drains, it leaves no listener and nothing to restore one.
    pub async fn prepare(&self, api: &ApiConfig) -> anyhow::Result<PreparedListener> {
        let allow_from = api
            .allow_from
            .iter()
            .map(|entry| {
                Cidr::parse(entry)
                    .map_err(|error| anyhow::anyhow!("[api] allow_from entry {entry:?}: {error}"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let mut prepared = PreparedListener {
            api_state: Arc::clone(&self.parts.api_state),
            slot: Arc::clone(&self.slot),
            gate: Arc::clone(&self.gate),
            mcp_on: api.mcp_enabled && self.parts.mcp.is_some(),
            mcp_requested: (Arc::clone(&self.mcp_requested), api.mcp_enabled),
            names: Arc::clone(&self.names),
            allow_from,
            action: Action::Keep,
            restore: None,
            #[cfg(feature = "cluster")]
            registration: self.registration(api.listen, None),
        };
        if !self.parts.rest_enabled && !prepared.mcp_on {
            prepared.action = Action::Stop;
            return Ok(prepared);
        }
        let pair = tls_pair::load_configured(api)?;
        let tls = pair
            .as_ref()
            .map(|pair| LiveTls::load(pair, api.tls_cert.clone()))
            .transpose()?;
        let current = lock(&self.slot).as_ref().map(|live| {
            let sha256 = live.served.tls.as_ref().map(|tls| tls.sha256.clone());
            (live.served.endpoint, sha256)
        });
        if let Some((endpoint, sha256)) = &current {
            if *endpoint == api.listen && sha256.is_some() == tls.is_some() {
                prepared.action = match tls {
                    Some(tls) if sha256.as_ref() != Some(&tls.sha256) => Action::Reload(tls),
                    _ => Action::Keep,
                };
                #[cfg(feature = "cluster")]
                if matches!(prepared.action, Action::Reload(_)) {
                    prepared.registration = self.registration(api.listen, pair.as_ref());
                    prepared.check_registration().await?;
                }
                return Ok(prepared);
            }
        }
        #[cfg(feature = "cluster")]
        {
            prepared.registration = self.registration(api.listen, pair.as_ref());
            prepared.check_registration().await?;
        }
        let router = self.router(api.listen)?;
        #[cfg(feature = "cluster")]
        let (router, nodes) = match &prepared.registration {
            Some(registration) => {
                let (nodes, gate) = registration.transport.api_nodes()?;
                (router.merge(nodes), Some(gate))
            }
            None => (router, None),
        };
        let served = Served {
            endpoint: api.listen,
            router,
            tls,
            limits: self.limits(),
            #[cfg(feature = "cluster")]
            nodes,
        };
        let listener = match bind(api.listen, true) {
            Ok(listener) => listener,
            Err(error)
                if error.kind() == std::io::ErrorKind::AddrInUse
                    && current.as_ref().is_some_and(|(endpoint, _)| {
                        own_socket_conflicts(*endpoint, api.listen)
                    }) =>
            {
                let Some(old) = lock(&self.slot).take() else {
                    return Err(error)
                        .with_context(|| format!("failed to bind API listener {}", api.listen));
                };
                old.control.stopped(STOP_GRACE).await;
                match bind(api.listen, true) {
                    Ok(listener) => {
                        prepared.restore = Some(old.served);
                        listener
                    }
                    Err(error) => {
                        let old_endpoint = old.served.endpoint;
                        let context = match old.served.restore(&self.slot) {
                            Ok(()) => format!("failed to bind API listener {}", api.listen),
                            Err(restore) => format!(
                                "failed to bind API listener {}, and the old listener {old_endpoint} is down too: binding it again failed ({restore})",
                                api.listen
                            ),
                        };
                        return Err(error).context(context);
                    }
                }
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to bind API listener {}", api.listen));
            }
        };
        if !crate::cli::commands::init::upstream::is_local_address(api.listen.ip()) {
            tracing::warn!(
                endpoint = %api.listen,
                "api.listen address is not assigned to this host yet; the API will accept connections once it is"
            );
        }
        prepared.action = Action::Serve(listener, served);
        Ok(prepared)
    }

    /// Agent-only serves `/healthz` and `/mcp` and nothing else: no REST
    /// route, no `/metrics`.
    fn router(&self, listen: SocketAddr) -> anyhow::Result<Router> {
        let state = Arc::clone(&self.parts.api_state);
        let base = if self.parts.rest_enabled {
            routes::build_router(state, self.parts.metrics_enabled)
        } else {
            Router::new()
                .route("/healthz", get(handlers::healthz))
                .with_state(state)
        };
        // `/mcp` is mounted whenever a factory exists, so a reload can turn
        // agent access on with no rebind; a factory error therefore fails
        // the whole listener start, REST included.
        Ok(match &self.parts.mcp {
            Some(factory) => base.merge(gated_mcp(
                factory(listen, Arc::clone(&self.names))?,
                Arc::clone(&self.gate),
            )),
            None => base,
        })
    }

    /// NODES where the cluster routes are mounted, as in `routes::build_router`.
    fn limits(&self) -> ListenerLimits {
        #[cfg(feature = "cluster")]
        if self.parts.rest_enabled && self.parts.api_state.cluster.is_some() {
            return ListenerLimits::NODES;
        }
        ListenerLimits::AGENT
    }

    pub async fn shutdown(&self) {
        self.gate.set(false, Vec::new());
        #[cfg(feature = "cluster")]
        if self.parts.runtime_enabled {
            self.parts.transport.remove_api().await;
        }
        let live = lock(&self.slot).take();
        if let Some(live) = live {
            live.control.stopped(STOP_GRACE).await;
        }
    }

    pub fn status(&self) -> ListenerStatus {
        let slot = lock(&self.slot);
        let Some(live) = slot.as_ref() else {
            return ListenerStatus::default();
        };
        let tls = live.served.tls.as_ref();
        #[cfg(feature = "cluster")]
        let serves_nodes = live
            .served
            .nodes
            .as_ref()
            .is_some_and(ApiGate::serves_nodes);
        #[cfg(not(feature = "cluster"))]
        let serves_nodes = false;
        let (mcp, allow_from) = self.gate.snapshot();
        ListenerStatus {
            endpoint: Some(live.served.endpoint),
            tls: tls.is_some(),
            rest: self.parts.rest_enabled,
            mcp,
            tls_sha256: tls.map(|tls| tls.sha256.clone()),
            tls_not_after_unix: tls.map(|tls| tls.not_after_unix),
            tls_cert: tls.and_then(|tls| tls.cert.clone()),
            allow_from: allow_from.iter().map(Cidr::to_string).collect(),
            serves_nodes,
        }
    }
}

/// The cluster transport's record of the API socket, which lets a Nodes
/// listener on `api.listen` share it.
#[cfg(feature = "cluster")]
struct Registration {
    transport: Arc<NodeTransport>,
    endpoint: SocketAddr,
    /// What a Nodes listener there may reuse: the REST API's pair, never an
    /// agent-only one.
    tls: Option<ApiTls>,
}

#[cfg(feature = "cluster")]
impl ApiListener {
    /// `None` off the cluster transport.
    fn registration(&self, endpoint: SocketAddr, pair: Option<&TlsPair>) -> Option<Registration> {
        self.parts.runtime_enabled.then(|| Registration {
            transport: Arc::clone(&self.parts.transport),
            endpoint,
            tls: pair
                .filter(|_| self.parts.rest_enabled)
                .map(ApiTls::from_pair),
        })
    }
}

enum Action {
    /// Neither REST nor agent access is on. Stop does not wait for the old
    /// task, so its socket may still hold the port just after commit: a
    /// reload that turns the listener on again must come through the same
    /// serialised path.
    Stop,
    /// Same socket and certificate: only the gate values change.
    Keep,
    /// Same socket, new certificate for new handshakes.
    Reload(LiveTls),
    /// A new socket, bound and not yet served.
    Serve(tokio::net::TcpListener, Served),
}

/// A listener change with every fallible step done. Dropping it releases
/// the new socket and, after a same-port move, serves the old one again.
#[must_use]
pub struct PreparedListener {
    api_state: Arc<ApiState>,
    slot: Arc<Mutex<Option<Live>>>,
    gate: Arc<McpGate>,
    mcp_on: bool,
    /// The listener's last committed `mcp_enabled`, and this one.
    mcp_requested: (Arc<AtomicBool>, bool),
    names: ServedNames,
    allow_from: Vec<Cidr>,
    action: Action,
    restore: Option<Served>,
    #[cfg(feature = "cluster")]
    registration: Option<Registration>,
}

impl PreparedListener {
    /// Fails only on the cluster transport, where the change is recorded
    /// first: when a Nodes listener came after prepare, the move or
    /// certificate swap is not applied, the old socket and certificate keep
    /// serving, and the error is the refusal prepare would give now. When a
    /// socket stopped for a same-port move cannot bind again, the error adds
    /// that. The gate values apply either way. See
    /// [`Self::commit_registration`].
    pub async fn commit(mut self) -> anyhow::Result<()> {
        #[cfg(feature = "cluster")]
        let outcome = self.commit_registration().await;
        #[cfg(not(feature = "cluster"))]
        let outcome = Ok(());
        self.restore = None;
        let was_on = self.gate.is_on();
        // Before the first request on a new socket.
        self.gate
            .set(self.mcp_on, std::mem::take(&mut self.allow_from));
        let mut slot = lock(&self.slot);
        match std::mem::replace(&mut self.action, Action::Keep) {
            Action::Stop => {
                self.names.store(Arc::default());
                if let Some(old) = slot.take() {
                    old.control.stop(STOP_GRACE);
                    tracing::info!(endpoint = %old.served.endpoint, "API listener stopped");
                }
            }
            Action::Keep => {}
            Action::Reload(tls) => {
                if let Some(live) = slot.as_mut() {
                    self.names.store(Arc::new(tls.dns_names.clone()));
                    live.control.reload_tls(&tls.config);
                    tracing::info!(endpoint = %live.served.endpoint, sha256 = %tls.sha256, "API certificate replaced");
                    tls.warn_if_expiring();
                    live.served.tls = Some(tls);
                }
            }
            Action::Serve(listener, served) => {
                let names = served.tls.as_ref().map(|tls| tls.dns_names.clone());
                self.names.store(Arc::new(names.unwrap_or_default()));
                if let Some(tls) = &served.tls {
                    tls.warn_if_expiring();
                }
                let live = served.serve(listener);
                tracing::info!(
                    endpoint = %live.served.endpoint,
                    tls = live.served.tls.is_some(),
                    "API listener ready"
                );
                if let Some(old) = slot.replace(live) {
                    old.control.stop(STOP_GRACE);
                }
            }
        }
        if self.mcp_on && !was_on {
            if let Some(live) = slot.as_ref() {
                let scheme = if live.served.tls.is_some() {
                    "https"
                } else {
                    "http"
                };
                tracing::warn!(
                    url = %format!("{scheme}://{}/mcp", live.served.endpoint),
                    "agent access is on. Data leaves this host: tool results go to the model provider, and the client may keep them"
                );
            }
        }
        let (last, requested) = &self.mcp_requested;
        let was_requested = last.swap(*requested, Ordering::AcqRel);
        if *requested && !was_requested && !self.mcp_on {
            tracing::warn!(
                "agent access is on ([api] mcp_enabled), but this daemon serves no /mcp"
            );
        }
        outcome
    }
}

#[cfg(feature = "cluster")]
impl PreparedListener {
    async fn check_registration(&self) -> anyhow::Result<()> {
        match &self.registration {
            Some(registration) => {
                registration
                    .transport
                    .check_api(registration.endpoint)
                    .await
            }
            None => Ok(()),
        }
    }

    /// Record the new socket or certificate before it serves. When the
    /// transport refuses it now, the change becomes [`Action::Keep`] and a
    /// socket stopped for a same-port move is served again, or the error
    /// says it could not be.
    async fn commit_registration(&mut self) -> anyhow::Result<()> {
        let Some(Registration {
            transport,
            endpoint,
            tls,
        }) = self.registration.take()
        else {
            return Ok(());
        };
        let outcome = match &self.action {
            Action::Stop => {
                transport.remove_api().await;
                Ok(())
            }
            Action::Keep => Ok(()),
            Action::Reload(_) => transport.commit_api(endpoint, tls, None).await,
            Action::Serve(_, served) => {
                let gate = served.nodes.clone();
                transport.commit_api(endpoint, tls, gate).await
            }
        };
        let Err(error) = outcome else {
            return Ok(());
        };
        self.action = Action::Keep;
        if let Some(served) = self.restore.take() {
            let old_endpoint = served.endpoint;
            if let Err(restore) = served.restore(&self.slot) {
                return Err(anyhow::anyhow!(
                    "{error:#}, and the old listener {old_endpoint} is down too: binding it again failed ({restore})"
                ));
            }
        }
        Err(error)
    }
}

impl Drop for PreparedListener {
    fn drop(&mut self) {
        // The new socket goes first: the old one may need its port.
        self.action = Action::Keep;
        if let Some(served) = self.restore.take() {
            // Logged inside: a drop has no caller to return it to.
            if served.restore(&self.slot).is_err() {
                if let Some(statuses) = &self.api_state.list_statuses {
                    let failed = &statuses.health().api_listener_failed;
                    failed.store(true, Ordering::Relaxed);
                }
            }
        }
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
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::time::Instant;

    use axum::extract::ConnectInfo;
    use axum::routing::get;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::TcpStream;
    use zeroize::Zeroizing;

    const SLOW: Duration = Duration::from_millis(600);

    fn router() -> Router {
        Router::new()
            .route("/ok", get(|| async { "ok" }))
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(SLOW).await;
                    "slow"
                }),
            )
            .route(
                "/peer",
                get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.to_string() }),
            )
            .route(
                "/echo",
                axum::routing::post(|body: String| async move { body }),
            )
    }

    fn limits(per_ip: usize, total: usize) -> ListenerLimits {
        ListenerLimits {
            per_ip,
            total,
            ..ListenerLimits::AGENT
        }
    }

    fn start(
        endpoint: &str,
        tls: Option<RustlsConfig>,
        limits: ListenerLimits,
    ) -> (SocketAddr, ServeControl) {
        let listener = bind(endpoint.parse().unwrap(), false).unwrap();
        let address = listener.local_addr().unwrap();
        (address, serve(listener, tls, router(), limits, "test"))
    }

    async fn test_tls() -> (rcgen::CertifiedKey, RustlsConfig) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let pair = TlsPair {
            cert_pem: certified.cert.pem().into_bytes(),
            key_pem: Zeroizing::new(certified.key_pair.serialize_pem().into_bytes()),
            sha256_hex: String::new(),
            not_after_unix: 0,
            dns_names: Vec::new(),
        };
        let config = tls_config(&pair).unwrap();
        (certified, config)
    }

    async fn tls_connect(
        address: SocketAddr,
        trusted: &rcgen::CertifiedKey,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        tls_over(TcpStream::connect(address).await?, trusted).await
    }

    /// The TLS handshake over a connected `stream`, trusting `trusted`.
    async fn tls_over(
        stream: TcpStream,
        trusted: &rcgen::CertifiedKey,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        crate::upstream::install_ring_crypto_provider_once();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(trusted.cert.der().clone()).unwrap();
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        connector.connect(name, stream).await
    }

    async fn connect_from(source: Ipv4Addr, to: SocketAddr) -> TcpStream {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(SocketAddr::new(source.into(), 0)).unwrap();
        socket.connect(to).await.unwrap()
    }

    /// Send one request and return the status code, or `None` when the
    /// server closes the connection instead.
    async fn request<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        method: &str,
        path: &str,
    ) -> Option<u16> {
        let request =
            format!("{method} {path} HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n");
        if stream.write_all(request.as_bytes()).await.is_err() {
            return None;
        }
        let mut buf = [0u8; 4096];
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
            Ok(Ok(read)) if read > 0 => std::str::from_utf8(&buf[..read])
                .ok()?
                .strip_prefix("HTTP/1.1 ")?
                .get(..3)?
                .parse()
                .ok(),
            Ok(_) => None,
            Err(_) => panic!("{path}: neither an answer nor a close within 5 s"),
        }
    }

    /// Send one request: true when the server answers 200, false when it
    /// closes the connection instead.
    async fn answers(stream: &mut TcpStream, path: &str) -> bool {
        request(stream, "GET", path).await == Some(200)
    }

    /// Read until the server closes; return how long that took.
    async fn closed_after<S: AsyncRead + Unpin>(stream: &mut S) -> Duration {
        let started = Instant::now();
        let mut buf = [0u8; 1024];
        loop {
            match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
                Ok(Ok(0) | Err(_)) => return started.elapsed(),
                Ok(Ok(_)) => {}
                Err(_) => panic!("the server did not close the connection within 5 s"),
            }
        }
    }

    #[tokio::test]
    async fn the_17th_connection_from_one_source_is_refused_while_another_source_connects() {
        let (address, control) = start("127.0.0.1:0", None, ListenerLimits::AGENT);
        let mut held = Vec::new();
        for _ in 0..16 {
            let mut stream = connect_from(Ipv4Addr::new(127, 0, 0, 1), address).await;
            assert!(answers(&mut stream, "/ok").await);
            held.push(stream);
        }
        let mut seventeenth = connect_from(Ipv4Addr::new(127, 0, 0, 1), address).await;
        assert!(!answers(&mut seventeenth, "/ok").await);
        let mut other = connect_from(Ipv4Addr::new(127, 0, 0, 2), address).await;
        assert!(answers(&mut other, "/ok").await);
        control.stopped(Duration::ZERO).await;
    }

    #[tokio::test]
    async fn the_129th_connection_overall_is_refused() {
        let (address, control) = start("127.0.0.1:0", None, ListenerLimits::AGENT);
        let mut held = Vec::new();
        for source in 1..=8 {
            for _ in 0..16 {
                let mut stream = connect_from(Ipv4Addr::new(127, 0, 0, source), address).await;
                assert!(answers(&mut stream, "/ok").await);
                held.push(stream);
            }
        }
        let mut overflow = connect_from(Ipv4Addr::new(127, 0, 0, 9), address).await;
        assert!(!answers(&mut overflow, "/ok").await);
        control.stopped(Duration::ZERO).await;
    }

    #[tokio::test]
    async fn the_tls_config_offers_http2_and_http1() {
        let (_certified, config) = test_tls().await;
        assert_eq!(
            config.get_inner().alpn_protocols,
            [b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[tokio::test]
    async fn a_refused_connection_is_closed_before_the_tls_handshake() {
        let (certified, config) = test_tls().await;
        let (address, control) = start("127.0.0.1:0", Some(config), limits(1, 128));
        let _holder = tls_connect(address, &certified).await.unwrap();
        // The handshake limit is 10 s: a close well before it is the cap.
        let mut refused = TcpStream::connect(address).await.unwrap();
        assert!(closed_after(&mut refused).await < Duration::from_secs(2));
        control.stopped(Duration::ZERO).await;
    }

    #[tokio::test]
    async fn partial_headers_are_cut() {
        let short = ListenerLimits {
            header_read: Duration::from_millis(300),
            ..ListenerLimits::AGENT
        };
        let (address, control) = start("127.0.0.1:0", None, short);
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"GET /ok HTTP/1.1\r\nHost: te")
            .await
            .unwrap();
        let elapsed = closed_after(&mut stream).await;
        assert!(elapsed >= Duration::from_millis(250), "{elapsed:?}");
        control.stopped(Duration::ZERO).await;
    }

    #[tokio::test]
    async fn a_stalled_handshake_is_cut() {
        let (_certified, config) = test_tls().await;
        let short = ListenerLimits {
            tls_handshake: Duration::from_millis(300),
            ..ListenerLimits::AGENT
        };
        let (address, control) = start("127.0.0.1:0", Some(config), short);
        let mut stream = TcpStream::connect(address).await.unwrap();
        let elapsed = closed_after(&mut stream).await;
        assert!(elapsed >= Duration::from_millis(250), "{elapsed:?}");
        control.stopped(Duration::ZERO).await;
    }

    #[tokio::test]
    async fn idle_connections_are_closed() {
        let short = ListenerLimits {
            idle: Duration::from_millis(300),
            ..ListenerLimits::AGENT
        };
        let (address, control) = start("127.0.0.1:0", None, short);

        let mut keep_alive = TcpStream::connect(address).await.unwrap();
        assert!(answers(&mut keep_alive, "/ok").await);
        let elapsed = closed_after(&mut keep_alive).await;
        assert!(elapsed >= Duration::from_millis(250), "{elapsed:?}");

        let mut silent = TcpStream::connect(address).await.unwrap();
        let elapsed = closed_after(&mut silent).await;
        assert!(elapsed >= Duration::from_millis(250), "{elapsed:?}");
        control.stopped(Duration::ZERO).await;
    }

    #[tokio::test]
    async fn an_http1_keep_alive_connection_closes_at_the_header_read_limit() {
        let short = ListenerLimits {
            header_read: Duration::from_millis(300),
            idle: Duration::from_secs(2),
            ..ListenerLimits::AGENT
        };
        let (address, control) = start("127.0.0.1:0", None, short);
        let mut keep_alive = TcpStream::connect(address).await.unwrap();
        assert!(answers(&mut keep_alive, "/ok").await);
        let elapsed = closed_after(&mut keep_alive).await;
        assert!(elapsed >= Duration::from_millis(250), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
        control.stopped(Duration::ZERO).await;
    }

    #[tokio::test]
    async fn a_request_in_flight_outlasts_the_idle_limit() {
        let short = ListenerLimits {
            idle: Duration::from_millis(200),
            ..ListenerLimits::AGENT
        };
        assert!(SLOW > short.idle * 2);
        let (address, control) = start("127.0.0.1:0", None, short);
        let mut stream = TcpStream::connect(address).await.unwrap();
        assert!(answers(&mut stream, "/slow").await);
        control.stopped(Duration::ZERO).await;
    }

    #[tokio::test]
    async fn an_http2_connection_that_only_pings_is_closed_at_idle() {
        let short = ListenerLimits {
            idle: Duration::from_secs(1),
            ..ListenerLimits::AGENT
        };
        let (address, control) = start("127.0.0.1:0", None, short);
        let mut stream = TcpStream::connect(address).await.unwrap();
        // The HTTP/2 client preface and an empty SETTINGS frame; then only
        // PING frames, which the server answers, so bytes flow both ways.
        stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
            .await
            .unwrap();
        let ping = b"\0\0\x08\x06\0\0\0\0\0pingping";
        let started = Instant::now();
        let mut buf = [0u8; 1024];
        loop {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "pings kept the connection open"
            );
            tokio::select! {
                read = stream.read(&mut buf) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                },
                () = tokio::time::sleep(Duration::from_millis(300)) => {
                    if stream.write_all(ping).await.is_err() {
                        break;
                    }
                }
            }
        }
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(900), "{elapsed:?}");
        control.stopped(Duration::ZERO).await;
    }

    #[tokio::test]
    async fn a_request_body_slower_than_the_idle_limit_is_not_cut() {
        let short = ListenerLimits {
            idle: Duration::from_millis(300),
            ..ListenerLimits::AGENT
        };
        let (address, control) = start("127.0.0.1:0", None, short);
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"POST /echo HTTP/1.1\r\nHost: test\r\nContent-Length: 3\r\n\r\n")
            .await
            .unwrap();
        for byte in [b"a", b"b", b"c"] {
            tokio::time::sleep(short.idle + Duration::from_millis(200)).await;
            stream.write_all(byte).await.unwrap();
        }
        let mut buf = [0u8; 1024];
        let read = stream.read(&mut buf).await.unwrap();
        let answer = String::from_utf8_lossy(&buf[..read]).into_owned();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.ends_with("\r\n\r\nabc"), "{answer}");
        control.stopped(Duration::ZERO).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn free_bind_accepts_an_address_the_host_does_not_hold() {
        let endpoints: [SocketAddr; 2] = [
            ([192, 0, 2, 1], 0).into(),
            "[2001:db8::1]:0".parse().unwrap(),
        ];
        for endpoint in endpoints {
            let error = bind(endpoint, false).unwrap_err();
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::AddrNotAvailable,
                "{endpoint}"
            );
            bind(endpoint, true).unwrap_or_else(|error| panic!("{endpoint}: {error}"));
        }
    }

    #[tokio::test]
    async fn a_wildcard_ipv6_listen_takes_ipv4_clients_too() {
        let Ok(listener) = bind("[::]:0".parse().unwrap(), false) else {
            eprintln!("IPv6 is not available: wildcard IPv6 case skipped");
            return;
        };
        assert!(!socket2::SockRef::from(&listener).only_v6().unwrap());
    }

    #[tokio::test]
    async fn mapped_peers_on_a_dual_stack_socket_count_and_show_as_ipv4() {
        // One slot per /64: as ::ffff:127.0.0.x both peers would share the
        // /64 ceiling and the second would be refused.
        let one_per_prefix = ListenerLimits {
            per_prefix: 1,
            ..limits(1, 128)
        };
        let (address, control) = start("[::]:0", None, one_per_prefix);
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, address.port()));
        let mut first = connect_from(Ipv4Addr::new(127, 0, 0, 1), target).await;
        assert!(answers(&mut first, "/ok").await);
        let mut second = connect_from(Ipv4Addr::new(127, 0, 0, 2), target).await;
        let request = b"GET /peer HTTP/1.1\r\nHost: test\r\n\r\n";
        second.write_all(request).await.unwrap();
        let mut buf = [0u8; 1024];
        let read = second.read(&mut buf).await.unwrap();
        let answer = String::from_utf8_lossy(&buf[..read]).into_owned();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.contains("\r\n\r\n127.0.0.2:"), "{answer}");
        control.stopped(Duration::ZERO).await;
    }

    fn stub_mcp() -> McpRouterFactory {
        Arc::new(|_listen, _names| {
            Ok(Router::new()
                .route("/mcp", axum::routing::post(|| async { "stub" }))
                .route(
                    "/mcp/slow",
                    axum::routing::post(|| async {
                        tokio::time::sleep(SLOW).await;
                        "slow"
                    }),
                ))
        })
    }

    fn parts(rest_enabled: bool) -> ApiListenerParts {
        ApiListenerParts {
            api_state: crate::api::handlers::tests::test_state_with_stats(),
            rest_enabled,
            // On, so the agent-only tests show that mode never mounts it.
            metrics_enabled: true,
            runtime_enabled: false,
            mcp: Some(stub_mcp()),
            #[cfg(feature = "cluster")]
            transport: NodeTransport::new(),
        }
    }

    fn api_listener(rest_enabled: bool) -> Arc<ApiListener> {
        ApiListener::new(parts(rest_enabled))
    }

    /// A reload rejected after its prepare must not leave its candidate for
    /// the retry, and a retry with nothing accepted starts nothing.
    #[tokio::test]
    async fn a_retry_starts_the_accepted_config_and_not_a_prepared_candidate() {
        let listener = api_listener(true);
        let accepted = free_endpoint();
        let candidate = free_endpoint();
        assert!(listener.retry_start().await.is_err());

        listener.remember_accepted(&api(accepted, false));
        drop(listener.prepare(&api(candidate, false)).await.unwrap());
        listener.retry_start().await.unwrap();
        assert_eq!(listener.status().endpoint, Some(accepted));
        listener.shutdown().await;
    }

    /// The rejected reload that turned agent access off said so, so a retry
    /// from the config before it must not open `/mcp` again.
    #[tokio::test]
    async fn a_retry_keeps_agent_access_off() {
        let listener = api_listener(true);
        let endpoint = free_endpoint();
        listener.remember_accepted(&api(endpoint, true));

        listener.turn_agent_access_off();
        listener.retry_start().await.unwrap();
        assert_eq!(listener.status().endpoint, Some(endpoint));
        assert!(!listener.status().mcp);
        assert_eq!(status_at(endpoint, "POST", "/mcp").await, Some(404));
        listener.shutdown().await;
    }

    fn api(listen: SocketAddr, mcp_enabled: bool) -> ApiConfig {
        ApiConfig {
            listen,
            mcp_enabled,
            ..ApiConfig::default()
        }
    }

    fn tls_api(listen: SocketAddr, mcp_enabled: bool, files: &(PathBuf, PathBuf)) -> ApiConfig {
        ApiConfig {
            tls_cert: Some(files.0.clone()),
            tls_key: Some(files.1.clone()),
            ..api(listen, mcp_enabled)
        }
    }

    /// Write `certified` as the configured pair, the key owner-only as agent
    /// access requires.
    fn write_pair(dir: &std::path::Path, certified: &rcgen::CertifiedKey) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let cert = dir.join("api.crt");
        let key = dir.join("api.key");
        std::fs::write(&cert, certified.cert.pem()).unwrap();
        std::fs::write(&key, certified.key_pair.serialize_pem()).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        (cert, key)
    }

    fn certificate() -> rcgen::CertifiedKey {
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap()
    }

    fn free_endpoint() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    /// A port on 127.0.0.1 that nothing holds on any address, for a test
    /// that binds it on a second address too. A probe of 127.0.0.1 alone
    /// can draw a port another test's client holds on 127.0.0.2, open or
    /// in TIME_WAIT, which then refuses the wildcard or second bind.
    ///
    /// The socket returned with it keeps the port for the test. Bound with
    /// `SO_REUSEADDR` and never listening, it lets the test's own binds
    /// through, but no other test's port-0 bind or client draws the port
    /// while a same-port move has no socket on it.
    fn free_on_every_address() -> (SocketAddr, socket2::Socket) {
        let held =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        held.set_reuse_address(true).unwrap();
        held.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into())
            .unwrap();
        let port = held.local_addr().unwrap().as_socket().unwrap().port();
        (SocketAddr::from(([127, 0, 0, 1], port)), held)
    }

    async fn status_at(endpoint: SocketAddr, method: &str, path: &str) -> Option<u16> {
        let mut stream = TcpStream::connect(endpoint).await.unwrap();
        request(&mut stream, method, path).await
    }

    async fn refuses_connections(endpoint: SocketAddr) -> bool {
        for _ in 0..100 {
            if TcpStream::connect(endpoint).await.is_err() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    #[tokio::test]
    async fn a_start_on_a_busy_port_reaches_the_caller_plain_or_tls() {
        let dir = tempfile::tempdir().unwrap();
        let files = write_pair(dir.path(), &certificate());
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = busy.local_addr().unwrap();
        for api in [api(endpoint, false), tls_api(endpoint, false, &files)] {
            let listener = api_listener(true);
            let error = listener.start(&api).await.unwrap_err();
            assert_eq!(
                error
                    .downcast_ref::<std::io::Error>()
                    .map(std::io::Error::kind),
                Some(std::io::ErrorKind::AddrInUse),
                "{error:#}"
            );
            assert_eq!(listener.status().endpoint, None);
        }
    }

    #[tokio::test]
    async fn agent_only_serves_healthz_and_mcp_and_nothing_else() {
        // The daemon awaits these on its reload path, which needs Send.
        fn require_send<T: Send>(future: T) -> T {
            future
        }
        let listener = api_listener(false);
        let endpoint = free_endpoint();
        require_send(listener.start(&api(endpoint, true)))
            .await
            .unwrap();
        for path in ["/api/v1/status", "/api/status", "/api/x", "/metrics"] {
            assert_eq!(status_at(endpoint, "GET", path).await, Some(404), "{path}");
        }
        // 503: the test state has no filter loaded; the route is there.
        assert_eq!(status_at(endpoint, "GET", "/healthz").await, Some(503));
        assert_eq!(status_at(endpoint, "POST", "/mcp").await, Some(200));
        let status = listener.status();
        assert_eq!(status.endpoint, Some(endpoint));
        assert!(status.mcp && !status.rest && !status.tls);
        listener.shutdown().await;
        assert_eq!(listener.status().endpoint, None);
    }

    #[tokio::test]
    async fn rest_mode_serves_rest_and_mcp() {
        let listener = api_listener(true);
        let endpoint = free_endpoint();
        listener.start(&api(endpoint, true)).await.unwrap();
        assert_eq!(status_at(endpoint, "GET", "/api/status").await, Some(401));
        assert_eq!(status_at(endpoint, "GET", "/metrics").await, Some(200));
        assert_eq!(status_at(endpoint, "POST", "/mcp").await, Some(200));
        assert!(listener.status().rest);
        listener.shutdown().await;
    }

    #[tokio::test]
    async fn mcp_off_with_rest_on_answers_404_and_rest_stays_up() {
        let listener = api_listener(true);
        let endpoint = free_endpoint();
        listener.start(&api(endpoint, true)).await.unwrap();
        let prepared = listener.prepare(&api(endpoint, false)).await.unwrap();
        assert!(matches!(prepared.action, Action::Keep));
        prepared.commit().await.unwrap();
        assert_eq!(status_at(endpoint, "POST", "/mcp").await, Some(404));
        assert_eq!(status_at(endpoint, "GET", "/api/status").await, Some(401));
        assert!(!listener.status().mcp);
        listener.shutdown().await;
    }

    #[tokio::test]
    async fn mcp_off_with_rest_off_stops_the_listener_and_ends_open_connections() {
        let listener = api_listener(false);
        let endpoint = free_endpoint();
        listener.start(&api(endpoint, true)).await.unwrap();
        let mut open = TcpStream::connect(endpoint).await.unwrap();
        assert_eq!(request(&mut open, "POST", "/mcp").await, Some(200));
        let prepared = listener.prepare(&api(endpoint, false)).await.unwrap();
        assert!(matches!(prepared.action, Action::Stop));
        prepared.commit().await.unwrap();
        assert!(closed_after(&mut open).await < Duration::from_secs(2));
        assert!(refuses_connections(endpoint).await);
        assert_eq!(listener.status().endpoint, None);
    }

    /// An agent-only install that turns agent access on later: no socket
    /// runs, so the reload binds one and serves `/mcp` with no restart.
    /// Twice, so the second switch-on starts from a listener that stopped.
    #[tokio::test]
    async fn agent_access_turned_on_by_reload_binds_an_agent_only_listener() {
        let listener = api_listener(false);
        let (endpoint, _held) = free_on_every_address();
        listener.start(&api(endpoint, false)).await.unwrap();
        assert_eq!(listener.status().endpoint, None);
        assert!(refuses_connections(endpoint).await);
        for _ in 0..2 {
            let prepared = listener.prepare(&api(endpoint, true)).await.unwrap();
            assert!(matches!(prepared.action, Action::Serve(..)));
            prepared.commit().await.unwrap();
            assert_eq!(status_at(endpoint, "POST", "/mcp").await, Some(200));
            assert_eq!(status_at(endpoint, "GET", "/api/status").await, Some(404));
            assert_eq!(listener.status().endpoint, Some(endpoint));
            let prepared = listener.prepare(&api(endpoint, false)).await.unwrap();
            prepared.commit().await.unwrap();
            assert!(refuses_connections(endpoint).await);
            assert_eq!(listener.status().endpoint, None);
        }
    }

    /// A reload that turns agent access off closes `/mcp` before it
    /// commits, and a reload rejected after that never commits.
    #[tokio::test]
    async fn agent_access_turns_off_before_the_commit() {
        let listener = api_listener(true);
        let endpoint = free_endpoint();
        listener.start(&api(endpoint, true)).await.unwrap();
        assert_eq!(status_at(endpoint, "POST", "/mcp").await, Some(200));

        crate::common::log_capture::arm_log_capture();
        listener.turn_agent_access_off();
        assert!(!listener.status().mcp);
        assert_eq!(status_at(endpoint, "POST", "/mcp").await, Some(404));
        // Already off: a second call says nothing.
        listener.turn_agent_access_off();
        let lines: Vec<_> = crate::common::log_capture::take_log_capture()
            .into_iter()
            .filter(|(_, message)| message.contains("agent access turned off"))
            .collect();
        assert_eq!(
            lines,
            [(
                tracing::Level::INFO,
                "agent access turned off by the new config".to_string()
            )]
        );
        drop(listener.prepare(&api(endpoint, false)).await.unwrap());
        assert_eq!(status_at(endpoint, "POST", "/mcp").await, Some(404));
        assert_eq!(listener.status().endpoint, Some(endpoint));
        listener.shutdown().await;
    }

    /// Agent access on, with `allow_from` set to `entries`.
    fn gated(listen: SocketAddr, entries: &[&str]) -> ApiConfig {
        ApiConfig {
            allow_from: entries.iter().map(|entry| entry.to_string()).collect(),
            ..api(listen, true)
        }
    }

    async fn mcp_from(source: [u8; 4], endpoint: SocketAddr) -> Option<u16> {
        let mut stream = connect_from(source.into(), endpoint).await;
        request(&mut stream, "POST", "/mcp").await
    }

    fn accepted_allow_from(listener: &ApiListener) -> Vec<String> {
        let accepted = listener.accepted.lock().unwrap();
        accepted.as_ref().unwrap().allow_from.clone()
    }

    #[test]
    fn admits_less_compares_what_the_lists_admit() {
        let cases: &[(&[&str], &[&str], bool)] = &[
            (&["10.0.0.0/8"], &["10.1.0.0/16"], true),
            (&["10.0.0.0/8", "192.168.0.0/16"], &["192.168.1.0/24"], true),
            (&["10.0.0.0/8"], &["10.0.0.0/8", "10.0.0.0/8"], false),
            (
                &["10.0.0.0/24", "10.0.1.0/24"],
                &["10.0.1.0/24", "10.0.0.0/24"],
                false,
            ),
            (&["10.0.0.0/24"], &["10.0.0.0/16"], false),
            (&["10.0.0.0/24"], &["10.0.1.0/24"], false),
            (&["10.0.0.0/8"], &["10.1.0.0/16", "192.168.0.0/24"], false),
            (&["10.0.0.0/8"], &["fd00::/8"], false),
            // Empty admits loopback only.
            (&[], &["127.0.0.2/32"], true),
            (&[], &["::1/128"], true),
            (&[], &["127.0.0.0/8", "::1/128"], false),
            (&["127.0.0.0/8", "::1/128"], &[], false),
            (&["127.0.0.0/8", "::1/128", "10.0.0.0/8"], &[], true),
            (&["127.0.0.2/32"], &[], false),
            (&["10.0.0.0/8"], &[], false),
        ];
        let parse = |entries: &[&str]| {
            let entries: Vec<String> = entries.iter().map(|entry| entry.to_string()).collect();
            parse_allow_from(&entries).unwrap()
        };
        for (old, new, less) in cases {
            assert_eq!(
                admits_less(&parse(old), &parse(new)),
                *less,
                "{old:?} then {new:?}"
            );
        }
    }

    /// A reload that narrows `allow_from` refuses the old range before it
    /// commits, keeps agent access on, and leaves the narrower list for the
    /// retry.
    #[tokio::test]
    async fn a_narrowed_allow_from_refuses_the_old_range_before_the_commit() {
        let listener = api_listener(true);
        let endpoint = free_endpoint();
        let wide = gated(endpoint, &["127.0.0.0/8"]);
        listener.start(&wide).await.unwrap();
        listener.remember_accepted(&wide);
        assert_eq!(mcp_from([127, 0, 0, 3], endpoint).await, Some(200));
        // An entry that does not parse narrows nothing: the prepare refuses it.
        assert!(!listener.narrows_allow_from(&gated(endpoint, &["127.0.0.2/32", "x"])));

        let narrow = gated(endpoint, &["127.0.0.2/32"]);
        assert!(listener.narrows_allow_from(&narrow));
        crate::common::log_capture::arm_log_capture();
        listener.narrow_allow_from(&narrow);
        let lines: Vec<_> = crate::common::log_capture::take_log_capture()
            .into_iter()
            .filter(|(_, message)| message.contains("narrowed"))
            .collect();
        assert_eq!(
            lines,
            [(
                tracing::Level::INFO,
                "agent access narrowed to the new [api] allow_from".to_string()
            )]
        );
        assert_eq!(mcp_from([127, 0, 0, 3], endpoint).await, Some(403));
        assert_eq!(mcp_from([127, 0, 0, 2], endpoint).await, Some(200));
        let status = listener.status();
        assert!(status.mcp);
        assert_eq!(status.allow_from, ["127.0.0.2/32"]);
        assert_eq!(accepted_allow_from(&listener), ["127.0.0.2/32"]);
        assert!(!listener.narrows_allow_from(&narrow), "already applied");
        listener.shutdown().await;
    }

    /// A list that admits anything the gate does not, or the same set in
    /// another order, changes nothing before the commit.
    #[tokio::test]
    async fn a_widened_or_moved_allow_from_waits_for_the_commit() {
        let listener = api_listener(true);
        let endpoint = free_endpoint();
        let narrow = gated(endpoint, &["127.0.0.2/32"]);
        listener.start(&narrow).await.unwrap();
        listener.remember_accepted(&narrow);
        let widened = gated(endpoint, &["127.0.0.0/8"]);
        let moved = gated(endpoint, &["127.0.0.3/32"]);
        // Empty admits all of loopback, so more than one address.
        let loopback = gated(endpoint, &[]);
        for candidate in [&widened, &moved, &loopback] {
            let entries = &candidate.allow_from;
            assert!(!listener.narrows_allow_from(candidate), "{entries:?}");
            listener.narrow_allow_from(candidate);
            assert_eq!(
                mcp_from([127, 0, 0, 3], endpoint).await,
                Some(403),
                "{entries:?}"
            );
            assert_eq!(listener.status().allow_from, ["127.0.0.2/32"]);
            assert_eq!(accepted_allow_from(&listener), ["127.0.0.2/32"]);
        }
        listener
            .prepare(&widened)
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        assert_eq!(mcp_from([127, 0, 0, 3], endpoint).await, Some(200));

        let pair = gated(endpoint, &["127.0.0.2/32", "127.0.0.3/32"]);
        listener
            .prepare(&pair)
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        let reordered = gated(endpoint, &["127.0.0.3/32", "127.0.0.2/32"]);
        assert!(!listener.narrows_allow_from(&reordered));
        listener.shutdown().await;
    }

    /// Narrowing never opens `/mcp`: agent access turned on waits for the
    /// commit.
    #[tokio::test]
    async fn a_narrowed_allow_from_never_turns_agent_access_on() {
        let listener = api_listener(true);
        let endpoint = free_endpoint();
        let off = ApiConfig {
            mcp_enabled: false,
            ..gated(endpoint, &["127.0.0.0/8"])
        };
        listener.start(&off).await.unwrap();
        let on = gated(endpoint, &["127.0.0.2/32"]);
        assert!(!listener.narrows_allow_from(&on));
        listener.narrow_allow_from(&on);
        assert_eq!(mcp_from([127, 0, 0, 2], endpoint).await, Some(404));
        assert!(!listener.status().mcp);
        listener.shutdown().await;
    }

    /// While the listener is down the gate is closed and nothing narrows
    /// live, but the retry must not open the range the reload dropped.
    #[tokio::test]
    async fn a_narrowed_allow_from_holds_for_the_retry_of_a_listener_that_is_down() {
        let listener = api_listener(true);
        let endpoint = free_endpoint();
        listener.remember_accepted(&gated(endpoint, &["127.0.0.0/8"]));
        listener.narrow_allow_from(&gated(endpoint, &[]));
        assert_eq!(accepted_allow_from(&listener), ["127.0.0.0/8"], "wider");

        let narrow = gated(endpoint, &["127.0.0.2/32"]);
        assert!(!listener.narrows_allow_from(&narrow), "nothing is live");
        listener.narrow_allow_from(&narrow);
        listener.retry_start().await.unwrap();
        assert_eq!(mcp_from([127, 0, 0, 3], endpoint).await, Some(403));
        assert_eq!(mcp_from([127, 0, 0, 2], endpoint).await, Some(200));
        listener.shutdown().await;
    }

    /// The retry source and the gate can differ, as after a refused commit
    /// that kept the old socket. Each narrows against its own list, so the
    /// retry source never takes a list wider than its own, and narrows also
    /// when the gate does not.
    #[tokio::test]
    async fn the_retry_source_narrows_against_its_own_list_not_the_gate() {
        type Entries = &'static [&'static str];
        // (gate, retry source, new list, retry source after)
        let cases: [(Entries, Entries, Entries, Entries); 3] = [
            (
                &["127.0.0.0/16"],
                &["127.0.0.0/8"],
                &["127.0.0.2/32"],
                &["127.0.0.2/32"],
            ),
            (
                &["127.0.0.0/8"],
                &["127.0.0.2/32"],
                &["127.0.0.0/24"],
                &["127.0.0.2/32"],
            ),
            (
                &["127.0.0.2/32"],
                &["127.0.0.0/8"],
                &["127.0.0.2/32"],
                &["127.0.0.2/32"],
            ),
        ];
        for (gate, source, new, after) in cases {
            let listener = api_listener(true);
            let endpoint = free_endpoint();
            listener.start(&gated(endpoint, gate)).await.unwrap();
            listener.remember_accepted(&gated(endpoint, source));
            let next = gated(endpoint, new);
            assert_eq!(listener.narrows_allow_from(&next), gate != new, "{gate:?}");
            listener.narrow_allow_from(&next);
            assert_eq!(
                listener.status().allow_from,
                new,
                "the gate admits the new list"
            );
            assert_eq!(accepted_allow_from(&listener), after, "{source:?}");
            listener.shutdown().await;
        }
    }

    #[tokio::test]
    async fn agent_access_with_no_mcp_router_warns_once_per_switch_on() {
        let listener = ApiListener::new(ApiListenerParts {
            mcp: None,
            ..parts(true)
        });
        let endpoint = free_endpoint();
        crate::common::log_capture::arm_log_capture();
        for mcp_enabled in [true, true, false, true] {
            listener
                .prepare(&api(endpoint, mcp_enabled))
                .await
                .unwrap()
                .commit()
                .await
                .unwrap();
        }
        let warnings = crate::common::log_capture::take_log_capture()
            .into_iter()
            .filter(|(level, message)| {
                *level == tracing::Level::WARN && message.contains("serves no /mcp")
            })
            .count();
        assert_eq!(warnings, 2);
        assert_eq!(status_at(endpoint, "POST", "/mcp").await, Some(404));
        listener.shutdown().await;
    }

    /// With REST off and no `/mcp` router, as in safe mode, a socket would
    /// serve `/healthz` alone, maybe on a public address, so none binds.
    #[tokio::test]
    async fn agent_access_with_no_mcp_router_and_rest_off_binds_no_socket() {
        let listener = ApiListener::new(ApiListenerParts {
            mcp: None,
            ..parts(false)
        });
        let (endpoint, _held) = free_on_every_address();
        crate::common::log_capture::arm_log_capture();
        listener.start(&api(endpoint, true)).await.unwrap();
        assert_eq!(listener.status().endpoint, None);
        assert!(std::net::TcpListener::bind(endpoint).is_ok());
        let warnings = crate::common::log_capture::take_log_capture()
            .into_iter()
            .filter(|(level, message)| {
                *level == tracing::Level::WARN && message.contains("serves no /mcp")
            })
            .count();
        assert_eq!(warnings, 1);
    }

    #[tokio::test]
    async fn the_same_endpoint_and_certificate_is_a_no_op() {
        let dir = tempfile::tempdir().unwrap();
        let certified = certificate();
        let files = write_pair(dir.path(), &certified);
        let listener = api_listener(false);
        let endpoint = free_endpoint();
        listener
            .start(&tls_api(endpoint, true, &files))
            .await
            .unwrap();
        let mut open = tls_connect(endpoint, &certified).await.unwrap();
        assert_eq!(request(&mut open, "POST", "/mcp").await, Some(200));
        let before = listener.status();

        let prepared = listener
            .prepare(&tls_api(endpoint, true, &files))
            .await
            .unwrap();
        assert!(matches!(prepared.action, Action::Keep));
        prepared.commit().await.unwrap();
        assert_eq!(request(&mut open, "POST", "/mcp").await, Some(200));
        assert_eq!(listener.status().tls_sha256, before.tls_sha256);
        listener.shutdown().await;
    }

    #[tokio::test]
    async fn a_certificate_change_serves_the_new_certificate_without_a_rebind() {
        let dir = tempfile::tempdir().unwrap();
        let first = certificate();
        let files = write_pair(dir.path(), &first);
        let listener = api_listener(false);
        let endpoint = free_endpoint();
        listener
            .start(&tls_api(endpoint, true, &files))
            .await
            .unwrap();
        let mut open = tls_connect(endpoint, &first).await.unwrap();
        assert_eq!(request(&mut open, "POST", "/mcp").await, Some(200));

        let second = certificate();
        write_pair(dir.path(), &second);
        let prepared = listener
            .prepare(&tls_api(endpoint, true, &files))
            .await
            .unwrap();
        assert!(matches!(prepared.action, Action::Reload(_)));
        prepared.commit().await.unwrap();

        // The socket was not rebound: the connection from before still works.
        assert_eq!(request(&mut open, "POST", "/mcp").await, Some(200));
        let mut fresh = tls_connect(endpoint, &second).await.unwrap();
        assert_eq!(request(&mut fresh, "POST", "/mcp").await, Some(200));
        assert!(tls_connect(endpoint, &first).await.is_err());
        let expected = tls_pair::fingerprint_pem(second.cert.pem().as_bytes()).unwrap();
        assert_eq!(listener.status().tls_sha256, Some(expected));
        listener.shutdown().await;
    }

    #[tokio::test]
    async fn a_certificate_only_reload_hands_the_router_the_new_names() {
        let built: Arc<Mutex<Option<ServedNames>>> = Arc::default();
        let factory: McpRouterFactory = {
            let built = Arc::clone(&built);
            let stub = stub_mcp();
            Arc::new(move |listen, names: ServedNames| {
                *built.lock().unwrap() = Some(Arc::clone(&names));
                stub(listen, names)
            })
        };
        let listener = ApiListener::new(ApiListenerParts {
            mcp: Some(factory),
            ..parts(false)
        });
        let dir = tempfile::tempdir().unwrap();
        let first = rcgen::generate_simple_self_signed(["first.example"].map(String::from));
        let files = write_pair(dir.path(), &first.unwrap());
        let endpoint = free_endpoint();
        listener
            .start(&tls_api(endpoint, true, &files))
            .await
            .unwrap();
        let names = built.lock().unwrap().take().unwrap();
        assert_eq!(**names.load(), ["first.example"]);

        let second = rcgen::generate_simple_self_signed(
            ["second.example", "Other.Example"].map(String::from),
        );
        write_pair(dir.path(), &second.unwrap());
        let prepared = listener
            .prepare(&tls_api(endpoint, true, &files))
            .await
            .unwrap();
        assert!(matches!(prepared.action, Action::Reload(_)));
        prepared.commit().await.unwrap();
        assert!(built.lock().unwrap().is_none(), "the router was rebuilt");
        assert_eq!(**names.load(), ["second.example", "other.example"]);

        // Stopped, it serves no certificate.
        listener.start(&api(endpoint, false)).await.unwrap();
        assert!(names.load().is_empty());

        // A move to plain HTTP builds a router with the same handle, empty.
        listener
            .start(&tls_api(free_endpoint(), true, &files))
            .await
            .unwrap();
        assert_eq!(**names.load(), ["second.example", "other.example"]);
        listener.start(&api(free_endpoint(), true)).await.unwrap();
        let rebuilt = built.lock().unwrap().take().unwrap();
        assert!(Arc::ptr_eq(&rebuilt, &names));
        assert!(names.load().is_empty());
        listener.shutdown().await;
    }

    #[tokio::test]
    async fn a_port_change_binds_the_new_socket_before_the_old_one_stops() {
        let listener = api_listener(false);
        let old = free_endpoint();
        let new = free_endpoint();
        listener.start(&api(old, true)).await.unwrap();

        let prepared = listener.prepare(&api(new, true)).await.unwrap();
        assert!(matches!(prepared.action, Action::Serve(..)));
        TcpStream::connect(new).await.unwrap();
        assert_eq!(status_at(old, "POST", "/mcp").await, Some(200));
        prepared.commit().await.unwrap();

        assert_eq!(status_at(new, "POST", "/mcp").await, Some(200));
        assert!(refuses_connections(old).await);
        assert_eq!(listener.status().endpoint, Some(new));
        listener.shutdown().await;
    }

    #[tokio::test]
    async fn a_dropped_preparation_releases_its_socket() {
        let listener = api_listener(false);
        let old = free_endpoint();
        let new = free_endpoint();
        listener.start(&api(old, true)).await.unwrap();
        drop(listener.prepare(&api(new, true)).await.unwrap());
        std::net::TcpListener::bind(new).unwrap();
        assert_eq!(status_at(old, "POST", "/mcp").await, Some(200));
        listener.shutdown().await;
    }

    #[tokio::test]
    async fn a_failed_bind_or_certificate_load_keeps_the_old_listener_serving() {
        let dir = tempfile::tempdir().unwrap();
        let certified = certificate();
        let files = write_pair(dir.path(), &certified);
        let listener = api_listener(false);
        let endpoint = free_endpoint();
        listener
            .start(&tls_api(endpoint, true, &files))
            .await
            .unwrap();

        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = occupied.local_addr().unwrap();
        let error = listener
            .prepare(&tls_api(taken, true, &files))
            .await
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains("failed to bind"), "{error:#}");
        let mut fresh = tls_connect(endpoint, &certified).await.unwrap();
        assert_eq!(request(&mut fresh, "POST", "/mcp").await, Some(200));

        std::fs::write(&files.0, "not a certificate").unwrap();
        assert!(listener
            .prepare(&tls_api(endpoint, true, &files))
            .await
            .is_err());
        let mut fresh = tls_connect(endpoint, &certified).await.unwrap();
        assert_eq!(request(&mut fresh, "POST", "/mcp").await, Some(200));
        assert_eq!(listener.status().endpoint, Some(endpoint));
        listener.shutdown().await;
    }

    #[tokio::test]
    async fn a_certificate_expired_an_hour_ago_is_reported_as_expired() {
        let (_certified, config) = test_tls().await;
        let tls = LiveTls {
            config,
            sha256: String::new(),
            not_after_unix: time::OffsetDateTime::now_utc().unix_timestamp() - 3600,
            dns_names: Vec::new(),
            cert: None,
        };
        crate::common::log_capture::arm_log_capture();
        tls.warn_if_expiring();
        let messages: Vec<_> = crate::common::log_capture::take_log_capture()
            .into_iter()
            .map(|(_, message)| message)
            .collect();
        assert_eq!(messages, ["the API certificate has expired"]);
    }

    #[tokio::test]
    async fn a_key_of_another_pair_is_refused_and_the_old_certificate_stays() {
        let dir = tempfile::tempdir().unwrap();
        let served = certificate();
        let files = write_pair(dir.path(), &served);
        let listener = api_listener(false);
        let endpoint = free_endpoint();
        listener
            .start(&tls_api(endpoint, true, &files))
            .await
            .unwrap();

        let (pair_a, pair_b) = (certificate(), certificate());
        std::fs::write(&files.0, pair_a.cert.pem()).unwrap();
        std::fs::write(&files.1, pair_b.key_pair.serialize_pem()).unwrap();
        let error = listener
            .prepare(&tls_api(endpoint, true, &files))
            .await
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains("KeyMismatch"), "{error:#}");
        let mut fresh = tls_connect(endpoint, &served).await.unwrap();
        assert_eq!(request(&mut fresh, "POST", "/mcp").await, Some(200));
        listener.shutdown().await;
    }

    /// A mapped address binds as the IPv4 address it maps, so it conflicts
    /// as that address does.
    #[test]
    fn a_mapped_address_conflicts_as_its_ipv4_address() {
        let at = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 8053);
        assert!(own_socket_conflicts(
            at("127.0.0.1"),
            at("::ffff:127.0.0.1")
        ));
        assert!(own_socket_conflicts(at("::ffff:0.0.0.0"), at("10.0.0.5")));
        assert!(own_socket_conflicts(at("10.0.0.5"), at("::ffff:0.0.0.0")));
        assert!(!own_socket_conflicts(
            at("::ffff:127.0.0.1"),
            at("127.0.0.2")
        ));
    }

    #[tokio::test]
    async fn a_move_to_the_wildcard_on_the_same_port_stops_the_old_socket_first() {
        let listener = api_listener(false);
        let (specific, _held) = free_on_every_address();
        let wildcard = SocketAddr::from(([0, 0, 0, 0], specific.port()));
        listener.start(&api(specific, true)).await.unwrap();

        let prepared = listener.prepare(&api(wildcard, true)).await.unwrap();
        prepared.commit().await.unwrap();
        assert_eq!(listener.status().endpoint, Some(wildcard));
        assert_eq!(status_at(specific, "POST", "/mcp").await, Some(200));

        let prepared = listener.prepare(&api(specific, true)).await.unwrap();
        prepared.commit().await.unwrap();
        assert_eq!(listener.status().endpoint, Some(specific));
        assert_eq!(status_at(specific, "POST", "/mcp").await, Some(200));
        listener.shutdown().await;
    }

    #[tokio::test]
    async fn a_failed_or_dropped_same_port_move_serves_the_old_socket_again() {
        let listener = api_listener(false);
        let (specific, _held) = free_on_every_address();
        let wildcard = SocketAddr::from(([0, 0, 0, 0], specific.port()));
        listener.start(&api(specific, true)).await.unwrap();

        // Another socket on the port keeps the wildcard bind failing after
        // the old socket stopped.
        let foreign =
            std::net::TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), specific.port())).unwrap();
        let error = listener.prepare(&api(wildcard, true)).await.err().unwrap();
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(std::io::ErrorKind::AddrInUse),
            "{error:#}"
        );
        assert_eq!(listener.status().endpoint, Some(specific));
        assert_eq!(status_at(specific, "POST", "/mcp").await, Some(200));

        drop(foreign);
        drop(listener.prepare(&api(wildcard, true)).await.unwrap());
        assert_eq!(listener.status().endpoint, Some(specific));
        assert_eq!(status_at(specific, "POST", "/mcp").await, Some(200));
        listener.shutdown().await;
    }

    /// A reload rejected after its prepare drops the move. A drop has no
    /// caller to answer, so it tells the health model itself when the old
    /// socket stays closed, and the retry serves the old config again.
    #[tokio::test]
    async fn a_dropped_move_that_cannot_restore_sets_the_health_flag() {
        let mut state = crate::api::handlers::tests::test_state_with_stats();
        let statuses = Arc::new(crate::lists::status::ListStatusRegistry::new(&[]));
        Arc::get_mut(&mut state).unwrap().list_statuses = Some(Arc::clone(&statuses));
        let failed = &statuses.health().api_listener_failed;
        let listener = ApiListener::new(ApiListenerParts {
            api_state: state,
            ..parts(false)
        });
        let (specific, _held) = free_on_every_address();
        let wildcard = SocketAddr::from(([0, 0, 0, 0], specific.port()));
        let old = api(wildcard, true);
        listener.start(&old).await.unwrap();
        listener.remember_accepted(&old);

        drop(listener.prepare(&api(specific, true)).await.unwrap());
        assert_eq!(listener.status().endpoint, Some(wildcard));
        assert!(!failed.load(Ordering::Relaxed));

        let prepared = listener.prepare(&api(specific, true)).await.unwrap();
        assert!(prepared.restore.is_some());
        // Another address on the port keeps the wildcard from binding again.
        let foreign =
            std::net::TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), specific.port())).unwrap();
        drop(prepared);
        assert_eq!(listener.status().endpoint, None);
        assert!(failed.load(Ordering::Relaxed));

        drop(foreign);
        listener.retry_start().await.unwrap();
        assert_eq!(listener.status().endpoint, Some(wildcard));
        listener.shutdown().await;
    }

    #[tokio::test]
    async fn a_same_port_move_to_another_address_never_stops_the_old_socket() {
        let listener = api_listener(false);
        let (old, _held) = free_on_every_address();
        let new = SocketAddr::from(([127, 0, 0, 2], old.port()));
        // A foreign socket holds the new address, taken first so no client
        // draws the port there meanwhile: our own socket is not in the way,
        // so stopping it would not help.
        let _foreign = std::net::TcpListener::bind(new).unwrap();
        listener.start(&api(old, true)).await.unwrap();
        let mut open = TcpStream::connect(old).await.unwrap();
        assert_eq!(request(&mut open, "POST", "/mcp").await, Some(200));

        let error = listener.prepare(&api(new, true)).await.err().unwrap();
        assert!(format!("{error:#}").contains("failed to bind"), "{error:#}");
        assert_eq!(request(&mut open, "POST", "/mcp").await, Some(200));
        listener.shutdown().await;
    }

    #[tokio::test]
    async fn a_same_port_move_that_cannot_restore_says_both_endpoints_are_down() {
        let listener = api_listener(false);
        let (specific, _held) = free_on_every_address();
        let wildcard = SocketAddr::from(([0, 0, 0, 0], specific.port()));
        listener.start(&api(specific, true)).await.unwrap();
        // A request in flight keeps the old listener in its stop grace after
        // its socket closed; the test takes the port in that window.
        let mut busy = TcpStream::connect(specific).await.unwrap();
        busy.write_all(b"POST /mcp/slow HTTP/1.1\r\nHost: test\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let take_port = async {
            loop {
                if let Ok(foreign) = std::net::TcpListener::bind(specific) {
                    return foreign;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let moved = api(wildcard, true);
        let (prepared, _foreign) = tokio::join!(listener.prepare(&moved), take_port);
        let error = format!("{:#}", prepared.err().unwrap());
        assert!(error.contains(&format!("{wildcard}")), "{error}");
        assert!(error.contains(&format!("{specific}")), "{error}");
        assert!(error.contains("down"), "{error}");
        assert_eq!(listener.status().endpoint, None);
    }

    /// A primary with REST on serves its cluster routes on the API socket,
    /// so one source gets the Nodes cap there; without them it keeps 16.
    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn a_primary_with_rest_on_gives_one_source_the_nodes_cap() {
        use crate::cluster::ClusterState;
        use crate::config::schema::ClusterRole;
        for primary in [true, false] {
            let state =
                Arc::into_inner(crate::api::handlers::tests::test_state_with_stats()).unwrap();
            let cluster = primary.then(|| {
                Arc::new(ClusterState::new(
                    ClusterRole::Primary,
                    1,
                    String::new(),
                    Vec::new(),
                ))
            });
            let listener = ApiListener::new(ApiListenerParts {
                api_state: Arc::new(ApiState { cluster, ..state }),
                ..parts(true)
            });
            let (endpoint, _held) = free_on_every_address();
            listener.start(&api(endpoint, false)).await.unwrap();
            let mut held = Vec::new();
            for n in 1..=16 {
                let mut stream = connect_from(Ipv4Addr::LOCALHOST, endpoint).await;
                let answer = request(&mut stream, "GET", "/healthz").await;
                assert!(answer.is_some(), "primary {primary}: connection {n}");
                held.push(stream);
            }
            let mut seventeenth = connect_from(Ipv4Addr::LOCALHOST, endpoint).await;
            let served = request(&mut seventeenth, "GET", "/healthz").await.is_some();
            assert_eq!(served, primary, "primary {primary}: connection 17");
            listener.shutdown().await;
        }
    }

    /// The cluster build serves the Nodes routes on the API socket. These
    /// tests stand in for a Nodes peer with requests to `/nodes`.
    #[cfg(feature = "cluster")]
    mod shared_with_nodes {
        use super::*;
        use crate::cluster::membership::SecretString;
        use crate::cluster::node_control::{ListenerScope, NodeListenerControl, NodeListenerSpec};

        fn transport() -> Arc<NodeTransport> {
            let transport = NodeTransport::new();
            transport
                .install_node_router(Router::new().route("/nodes", get(|| async { "nodes" })))
                .unwrap();
            transport
        }

        fn shared_listener(rest_enabled: bool, transport: &Arc<NodeTransport>) -> Arc<ApiListener> {
            ApiListener::new(ApiListenerParts {
                runtime_enabled: true,
                transport: Arc::clone(transport),
                ..parts(rest_enabled)
            })
        }

        /// A Nodes listener with a pair of its own.
        fn node_spec(endpoint: SocketAddr) -> NodeListenerSpec {
            let certified = certificate();
            NodeListenerSpec {
                endpoint,
                certificate_pem: certified.cert.pem(),
                private_key_pem: SecretString(certified.key_pair.serialize_pem()),
                scope: ListenerScope::Management,
            }
        }

        struct SharedEndpoint {
            transport: Arc<NodeTransport>,
            listener: Arc<ApiListener>,
            endpoint: SocketAddr,
            files: (PathBuf, PathBuf),
            certified: rcgen::CertifiedKey,
            /// A Nodes peer's connection, kept open across reloads.
            peer: tokio_rustls::client::TlsStream<TcpStream>,
            _dir: tempfile::TempDir,
        }

        /// A REST listener whose endpoint a Nodes listener shares, as the
        /// Nodes runtime does it: with the pair `existing_material` lends.
        async fn shared_endpoint() -> SharedEndpoint {
            let transport = transport();
            let listener = shared_listener(true, &transport);
            let dir = tempfile::tempdir().unwrap();
            let certified = certificate();
            let files = write_pair(dir.path(), &certified);
            let endpoint = free_endpoint();
            listener
                .start(&tls_api(endpoint, false, &files))
                .await
                .unwrap();
            let lent = transport
                .existing_material(endpoint)
                .await
                .unwrap()
                .expect("the REST API lends its pair");
            transport.prepare(lent).await.unwrap();
            let mut peer = tls_connect(endpoint, &certified).await.unwrap();
            assert_eq!(request(&mut peer, "GET", "/nodes").await, Some(200));
            assert!(listener.status().serves_nodes);
            SharedEndpoint {
                transport,
                listener,
                endpoint,
                files,
                certified,
                peer,
                _dir: dir,
            }
        }

        /// Runs well inside the 10 s header read, which closes a kept-alive
        /// HTTP/1 connection and frees its slot.
        #[tokio::test]
        async fn one_source_gets_the_nodes_cap_while_the_gate_is_open() {
            let shared = shared_endpoint().await;
            // The helper's peer is the first connection from 127.0.0.1.
            let mut held = vec![shared.peer];
            for n in 2..=17 {
                let stream = connect_from(Ipv4Addr::LOCALHOST, shared.endpoint).await;
                let mut peer = tls_over(stream, &shared.certified)
                    .await
                    .unwrap_or_else(|error| panic!("connection {n}: {error}"));
                let answer = request(&mut peer, "GET", "/nodes").await;
                assert_eq!(answer, Some(200), "connection {n}");
                held.push(peer);
            }
            shared.transport.retire(shared.endpoint).await.unwrap();
            let next = connect_from(Ipv4Addr::LOCALHOST, shared.endpoint).await;
            assert!(
                tls_over(next, &shared.certified).await.is_err(),
                "gate closed, 17 held: a new connection"
            );
            shared.listener.shutdown().await;
            shared.transport.shutdown().await;
        }

        #[tokio::test]
        async fn agent_access_on_and_off_keeps_the_nodes_peer_and_its_gate() {
            let mut shared = shared_endpoint().await;
            for (mcp_enabled, mcp) in [(true, 200), (false, 404)] {
                shared
                    .listener
                    .prepare(&tls_api(shared.endpoint, mcp_enabled, &shared.files))
                    .await
                    .unwrap()
                    .commit()
                    .await
                    .unwrap();
                let mut fresh = tls_connect(shared.endpoint, &shared.certified)
                    .await
                    .unwrap();
                assert_eq!(request(&mut fresh, "POST", "/mcp").await, Some(mcp));
                assert_eq!(request(&mut shared.peer, "GET", "/nodes").await, Some(200));
                assert!(shared.listener.status().serves_nodes);
            }
            shared.listener.shutdown().await;
            shared.transport.shutdown().await;
        }

        #[tokio::test]
        async fn a_port_or_certificate_change_is_refused_while_nodes_peers_share_the_socket() {
            let mut shared = shared_endpoint().await;
            let other = free_endpoint();
            let other_dir = tempfile::tempdir().unwrap();
            let other_files = write_pair(other_dir.path(), &certificate());
            for api in [
                tls_api(other, false, &shared.files),
                tls_api(shared.endpoint, false, &other_files),
            ] {
                let error = shared.listener.prepare(&api).await.err().unwrap();
                let error = format!("{error:#}");
                assert!(error.contains("also serve the Nodes peers"), "{error}");
                assert!(error.contains(MOVE_NODES_PORT), "{error}");
                assert!(
                    error.contains("Nodes tab, Edit this node, new port"),
                    "{error}"
                );
                assert_eq!(request(&mut shared.peer, "GET", "/nodes").await, Some(200));
            }
            assert!(refuses_connections(other).await);

            // Once the Nodes listener has gone, the API may move.
            shared.transport.retire(shared.endpoint).await.unwrap();
            shared
                .listener
                .prepare(&tls_api(other, false, &shared.files))
                .await
                .unwrap()
                .commit()
                .await
                .unwrap();
            assert_eq!(shared.listener.status().endpoint, Some(other));
            shared.listener.shutdown().await;
            shared.transport.shutdown().await;
        }

        #[tokio::test]
        async fn a_wildcard_on_the_port_of_a_nodes_listener_is_refused_without_a_stop() {
            let transport = transport();
            let listener = shared_listener(true, &transport);
            let dir = tempfile::tempdir().unwrap();
            let certified = certificate();
            let files = write_pair(dir.path(), &certified);
            let (specific, _held) = free_on_every_address();
            let nodes = SocketAddr::from(([127, 0, 0, 2], specific.port()));
            let wildcard = SocketAddr::from(([0, 0, 0, 0], specific.port()));
            listener
                .start(&tls_api(specific, true, &files))
                .await
                .unwrap();
            transport.prepare(node_spec(nodes)).await.unwrap();
            let mut open = tls_connect(specific, &certified).await.unwrap();
            assert_eq!(request(&mut open, "POST", "/mcp").await, Some(200));

            let mapped =
                SocketAddr::from((Ipv4Addr::UNSPECIFIED.to_ipv6_mapped(), specific.port()));
            for wildcard in [wildcard, mapped] {
                let error = listener
                    .prepare(&tls_api(wildcard, true, &files))
                    .await
                    .err()
                    .unwrap();
                let error = format!("{error:#}");
                assert!(
                    error.contains("held by a Nodes listener"),
                    "{wildcard}: {error}"
                );
                assert_eq!(request(&mut open, "POST", "/mcp").await, Some(200));
                assert_eq!(listener.status().endpoint, Some(specific));
            }
            listener.shutdown().await;
            transport.shutdown().await;
        }

        #[tokio::test]
        async fn an_agent_only_listener_and_a_nodes_listener_never_share_an_endpoint() {
            let transport = transport();
            let listener = shared_listener(false, &transport);
            let dir = tempfile::tempdir().unwrap();
            let files = write_pair(dir.path(), &certificate());

            let held = free_endpoint();
            transport.prepare(node_spec(held)).await.unwrap();
            let error = listener
                .prepare(&tls_api(held, true, &files))
                .await
                .err()
                .unwrap();
            assert!(
                format!("{error:#}").contains("held by a Nodes listener"),
                "{error:#}"
            );

            let endpoint = free_endpoint();
            listener
                .start(&tls_api(endpoint, true, &files))
                .await
                .unwrap();
            let error = transport.prepare(node_spec(endpoint)).await.unwrap_err();
            assert!(
                error.to_string().contains("different TLS material"),
                "{error:#}"
            );
            assert!(!listener.status().serves_nodes);
            listener.shutdown().await;
            transport.shutdown().await;
        }

        #[tokio::test]
        async fn a_move_or_certificate_swap_a_nodes_listener_overtakes_is_not_applied() {
            let other_dir = tempfile::tempdir().unwrap();
            let other_files = write_pair(other_dir.path(), &certificate());
            for moved in [true, false] {
                let transport = transport();
                let listener = shared_listener(true, &transport);
                let dir = tempfile::tempdir().unwrap();
                let certified = certificate();
                let files = write_pair(dir.path(), &certified);
                let endpoint = free_endpoint();
                listener
                    .start(&tls_api(endpoint, false, &files))
                    .await
                    .unwrap();
                let before = listener.status();
                let other = free_endpoint();
                let change = match moved {
                    true => tls_api(other, false, &files),
                    false => tls_api(endpoint, false, &other_files),
                };
                let prepared = listener.prepare(&change).await.unwrap();
                let lent = transport.existing_material(endpoint).await.unwrap();
                transport.prepare(lent.unwrap()).await.unwrap();

                let refused = format!("{:#}", listener.prepare(&change).await.err().unwrap());
                let error = format!("{:#}", prepared.commit().await.unwrap_err());
                assert_eq!(error, refused);
                assert!(error.contains("also serve the Nodes peers"), "{error}");
                let after = listener.status();
                assert_eq!(after.endpoint, before.endpoint);
                assert_eq!(after.tls_sha256, before.tls_sha256);
                let mut peer = tls_connect(endpoint, &certified).await.unwrap();
                assert_eq!(request(&mut peer, "GET", "/nodes").await, Some(200));
                assert!(refuses_connections(other).await);
                listener.shutdown().await;
                transport.shutdown().await;
            }
        }

        struct OvertakenMove {
            transport: Arc<NodeTransport>,
            listener: Arc<ApiListener>,
            prepared: PreparedListener,
            specific: SocketAddr,
            wildcard: SocketAddr,
            certified: rcgen::CertifiedKey,
            _dir: tempfile::TempDir,
            _held: socket2::Socket,
        }

        /// A wildcard REST listener prepared to move to 127.0.0.1 on its
        /// port, which stops the old socket first, and then a Nodes listener
        /// that shares the old endpoint, so commit refuses the move.
        async fn overtaken_same_port_move() -> OvertakenMove {
            let transport = transport();
            let listener = shared_listener(true, &transport);
            let dir = tempfile::tempdir().unwrap();
            let certified = certificate();
            let files = write_pair(dir.path(), &certified);
            let (specific, held) = free_on_every_address();
            let wildcard = SocketAddr::from(([0, 0, 0, 0], specific.port()));
            listener
                .start(&tls_api(wildcard, false, &files))
                .await
                .unwrap();
            let prepared = listener
                .prepare(&tls_api(specific, false, &files))
                .await
                .unwrap();
            assert!(prepared.restore.is_some());
            let lent = transport.existing_material(wildcard).await.unwrap();
            transport.prepare(lent.unwrap()).await.unwrap();
            OvertakenMove {
                transport,
                listener,
                prepared,
                specific,
                wildcard,
                certified,
                _dir: dir,
                _held: held,
            }
        }

        #[tokio::test]
        async fn a_same_port_move_refused_in_commit_serves_the_old_socket_again() {
            let moved = overtaken_same_port_move().await;
            let error = format!("{:#}", moved.prepared.commit().await.unwrap_err());
            assert!(error.contains("also serve the Nodes peers"), "{error}");
            assert_eq!(moved.listener.status().endpoint, Some(moved.wildcard));
            let mut peer = tls_connect(moved.specific, &moved.certified).await.unwrap();
            assert_eq!(request(&mut peer, "GET", "/nodes").await, Some(200));
            moved.listener.shutdown().await;
            moved.transport.shutdown().await;
        }

        #[tokio::test]
        async fn a_same_port_move_refused_in_commit_that_cannot_restore_says_both_are_down() {
            let moved = overtaken_same_port_move().await;
            // Another address on the port keeps the wildcard from binding again.
            let _foreign =
                std::net::TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), moved.specific.port()))
                    .unwrap();
            let error = format!("{:#}", moved.prepared.commit().await.unwrap_err());
            assert!(error.contains("also serve the Nodes peers"), "{error}");
            let down = format!("the old listener {} is down too", moved.wildcard);
            assert!(error.contains(&down), "{error}");
            assert_eq!(moved.listener.status().endpoint, None);
            moved.transport.shutdown().await;
        }

        #[tokio::test]
        async fn a_certificate_swap_with_the_gate_off_lends_the_new_pair() {
            let transport = transport();
            let listener = shared_listener(true, &transport);
            let dir = tempfile::tempdir().unwrap();
            let files = write_pair(dir.path(), &certificate());
            let endpoint = free_endpoint();
            listener
                .start(&tls_api(endpoint, false, &files))
                .await
                .unwrap();
            let swapped_dir = tempfile::tempdir().unwrap();
            let swapped = certificate();
            let swapped_files = write_pair(swapped_dir.path(), &swapped);
            listener
                .prepare(&tls_api(endpoint, false, &swapped_files))
                .await
                .unwrap()
                .commit()
                .await
                .unwrap();

            let lent = transport.existing_material(endpoint).await.unwrap();
            let lent = lent.expect("the REST API lends its pair");
            assert_eq!(lent.certificate_pem, swapped.cert.pem());
            transport.prepare(lent).await.unwrap();
            let mut peer = tls_connect(endpoint, &swapped).await.unwrap();
            assert_eq!(request(&mut peer, "GET", "/nodes").await, Some(200));
            listener.shutdown().await;
            transport.shutdown().await;
        }

        #[tokio::test]
        async fn an_agent_only_listener_lends_its_pair_to_no_nodes_listener() {
            let transport = transport();
            let listener = shared_listener(false, &transport);
            let dir = tempfile::tempdir().unwrap();
            let files = write_pair(dir.path(), &certificate());
            let endpoint = free_endpoint();
            listener
                .start(&tls_api(endpoint, true, &files))
                .await
                .unwrap();
            assert!(transport
                .existing_material(endpoint)
                .await
                .unwrap()
                .is_none());
            listener.shutdown().await;
        }
    }

    /// A Nodes listener on a port of its own, through the transport's
    /// `prepare`. These tests stand in for a Nodes peer with requests to
    /// `/nodes`.
    #[cfg(feature = "cluster")]
    mod dedicated_nodes {
        use super::*;
        use std::net::{IpAddr, Ipv6Addr};

        use crate::cluster::membership::SecretString;
        use crate::cluster::node_control::{ListenerScope, NodeListenerControl, NodeListenerSpec};

        struct Dedicated {
            transport: Arc<NodeTransport>,
            /// The endpoint as the transport keys it.
            endpoint: SocketAddr,
            /// 127.0.0.1 on the endpoint's port.
            target: SocketAddr,
            certified: rcgen::CertifiedKey,
            _held: socket2::Socket,
        }

        /// A Nodes listener on `ip` with `limits`, on a port nothing else
        /// holds.
        async fn dedicated(ip: IpAddr, limits: ListenerLimits) -> Dedicated {
            let mut transport = NodeTransport::new();
            Arc::get_mut(&mut transport)
                .unwrap()
                .set_test_limits(limits);
            let peer =
                get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.to_string() });
            transport
                .install_node_router(
                    Router::new()
                        .route("/nodes", get(|| async { "nodes" }))
                        .route("/peer", peer),
                )
                .unwrap();
            let (target, held) = free_on_every_address();
            let endpoint = SocketAddr::new(ip, target.port());
            let certified = certificate();
            transport
                .prepare(NodeListenerSpec {
                    endpoint,
                    certificate_pem: certified.cert.pem(),
                    private_key_pem: SecretString(certified.key_pair.serialize_pem()),
                    scope: ListenerScope::Management,
                })
                .await
                .unwrap();
            Dedicated {
                transport,
                endpoint,
                target,
                certified,
                _held: held,
            }
        }

        async fn on_loopback(limits: ListenerLimits) -> Dedicated {
            dedicated(Ipv4Addr::LOCALHOST.into(), limits).await
        }

        #[tokio::test]
        async fn a_nodes_connection_over_the_source_cap_is_refused_before_tls_while_another_source_connects(
        ) {
            let nodes = on_loopback(ListenerLimits {
                per_ip: 2,
                ..ListenerLimits::NODES
            })
            .await;
            let mut held = Vec::new();
            for _ in 0..2 {
                let stream = connect_from(Ipv4Addr::new(127, 0, 0, 1), nodes.target).await;
                let mut peer = tls_over(stream, &nodes.certified).await.unwrap();
                assert_eq!(request(&mut peer, "GET", "/nodes").await, Some(200));
                held.push(peer);
            }
            // The handshake limit is 10 s: a failure well before it is the cap.
            let started = Instant::now();
            let third = connect_from(Ipv4Addr::new(127, 0, 0, 1), nodes.target).await;
            assert!(tls_over(third, &nodes.certified).await.is_err());
            let elapsed = started.elapsed();
            assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
            let other = connect_from(Ipv4Addr::new(127, 0, 0, 2), nodes.target).await;
            let mut other = tls_over(other, &nodes.certified).await.unwrap();
            assert_eq!(request(&mut other, "GET", "/nodes").await, Some(200));
            nodes.transport.shutdown().await;
        }

        #[tokio::test]
        async fn partial_headers_on_the_nodes_port_are_cut() {
            let nodes = on_loopback(ListenerLimits {
                header_read: Duration::from_millis(300),
                ..ListenerLimits::NODES
            })
            .await;
            let mut peer = tls_connect(nodes.target, &nodes.certified).await.unwrap();
            peer.write_all(b"GET /nodes HTTP/1.1\r\nHost")
                .await
                .unwrap();
            let elapsed = closed_after(&mut peer).await;
            assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
            nodes.transport.shutdown().await;
        }

        #[tokio::test]
        async fn a_silent_nodes_connection_after_the_handshake_is_cut() {
            let nodes = on_loopback(ListenerLimits {
                idle: Duration::from_millis(300),
                ..ListenerLimits::NODES
            })
            .await;
            let mut peer = tls_connect(nodes.target, &nodes.certified).await.unwrap();
            let elapsed = closed_after(&mut peer).await;
            assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
            nodes.transport.shutdown().await;
        }

        #[tokio::test]
        async fn an_idle_nodes_keep_alive_connection_is_closed() {
            let nodes = on_loopback(ListenerLimits {
                header_read: Duration::from_millis(300),
                idle: Duration::from_secs(2),
                ..ListenerLimits::NODES
            })
            .await;
            let mut peer = tls_connect(nodes.target, &nodes.certified).await.unwrap();
            assert_eq!(request(&mut peer, "GET", "/nodes").await, Some(200));
            let elapsed = closed_after(&mut peer).await;
            assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
            nodes.transport.shutdown().await;
        }

        #[tokio::test]
        async fn retiring_a_nodes_listener_closes_its_open_connections() {
            let nodes = on_loopback(ListenerLimits::NODES).await;
            let mut peer = tls_connect(nodes.target, &nodes.certified).await.unwrap();
            assert_eq!(request(&mut peer, "GET", "/nodes").await, Some(200));
            nodes.transport.retire(nodes.endpoint).await.unwrap();
            // Closed, or 404 from the closed gate: never a Nodes answer.
            assert_ne!(request(&mut peer, "GET", "/nodes").await, Some(200));
            let elapsed = closed_after(&mut peer).await;
            assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
            assert!(refuses_connections(nodes.target).await);
        }

        #[tokio::test]
        async fn an_ipv4_peer_on_a_dual_stack_nodes_listener_is_canonical() {
            if bind("[::]:0".parse().unwrap(), false).is_err() {
                eprintln!("IPv6 is not available: dual-stack Nodes case skipped");
                return;
            }
            let nodes = dedicated(Ipv6Addr::UNSPECIFIED.into(), ListenerLimits::NODES).await;
            let mut peer = tls_connect(nodes.target, &nodes.certified).await.unwrap();
            peer.write_all(b"GET /peer HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut answer = Vec::new();
            let read = peer.read_to_end(&mut answer);
            let _ = tokio::time::timeout(Duration::from_secs(5), read).await;
            let answer = String::from_utf8_lossy(&answer);
            assert!(answer.contains("\r\n\r\n127.0.0.1:"), "{answer}");
            nodes.transport.shutdown().await;
        }
    }
}

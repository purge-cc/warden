//! Dynamic HTTPS listeners for the Nodes control plane.

pub(crate) mod api_listener;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use anyhow::{ensure, Context};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::{extract::State, Router};
use zeroize::Zeroizing;

use crate::api::listener::{ListenerLimits, ServeControl, STOP_GRACE};
use crate::cluster::node_control::{ListenerScope, NodeListenerControl, NodeListenerSpec};

#[derive(Clone, PartialEq, Eq)]
struct TlsMaterial {
    certificate: Arc<[u8]>,
    /// Wiped when the last holder drops it. No `Debug`: it would print it.
    private_key: Arc<Zeroizing<Vec<u8>>>,
}

impl TlsMaterial {
    fn from_node(spec: &NodeListenerSpec) -> Self {
        Self {
            certificate: Arc::from(spec.certificate_pem.as_bytes()),
            private_key: Arc::new(Zeroizing::new(spec.private_key_pem.0.as_bytes().to_vec())),
        }
    }
}

struct ApiBinding {
    endpoint: SocketAddr,
    tls: Option<TlsMaterial>,
}

#[derive(Default)]
struct NodeGate {
    scope: RwLock<Option<ListenerScope>>,
}

impl NodeGate {
    fn set(&self, scope: Option<ListenerScope>) {
        *self
            .scope
            .write()
            .unwrap_or_else(|error| error.into_inner()) = scope;
    }

    fn enabled(&self) -> bool {
        self.scope
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .is_some()
    }
}

struct Listener {
    tls: Option<TlsMaterial>,
    api: bool,
    node_gate: Arc<NodeGate>,
    /// `None` on the API socket, which the API listener serves and stops.
    control: Option<ServeControl>,
}

/// Owns API and Nodes listeners so compatible logical endpoints share a socket.
pub struct NodeTransport {
    api: RwLock<Option<ApiBinding>>,
    node_router: OnceLock<Router>,
    replication_router: OnceLock<Router>,
    listeners: tokio::sync::Mutex<BTreeMap<SocketAddr, Listener>>,
    /// For the Nodes listeners on ports of their own.
    limits: ListenerLimits,
}

impl NodeTransport {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            api: RwLock::new(None),
            node_router: OnceLock::new(),
            replication_router: OnceLock::new(),
            listeners: tokio::sync::Mutex::new(BTreeMap::new()),
            limits: ListenerLimits::NODES,
        })
    }

    #[cfg(test)]
    pub(crate) fn set_test_limits(&mut self, limits: ListenerLimits) {
        self.limits = limits;
    }

    pub fn install_node_router(&self, router: Router) -> anyhow::Result<()> {
        self.node_router
            .set(router)
            .map_err(|_| anyhow::anyhow!("Nodes router is already installed"))
    }

    pub fn install_replication_router(&self, router: Router) -> anyhow::Result<()> {
        self.replication_router
            .set(router)
            .map_err(|_| anyhow::anyhow!("replication router is already installed"))
    }

    /// Stop every listener after request-producing controllers have retired.
    pub async fn shutdown(&self) {
        let mut guard = self.listeners.lock().await;
        let listeners = std::mem::take(&mut *guard);
        drop(guard);
        let controls: Vec<ServeControl> = listeners
            .into_values()
            .filter_map(|listener| listener.control)
            .collect();
        // Stop them all first, so their waits overlap.
        for control in &controls {
            control.stop(Duration::ZERO);
        }
        for control in controls {
            control.stopped(Duration::ZERO).await;
        }
    }

    #[cfg(test)]
    async fn listener_view(&self, endpoint: SocketAddr) -> Option<(bool, bool)> {
        self.listeners
            .lock()
            .await
            .get(&endpoint)
            .map(|listener| (listener.api, listener.node_gate.enabled()))
    }
}

#[async_trait]
impl NodeListenerControl for NodeTransport {
    async fn existing_material(
        &self,
        endpoint: SocketAddr,
    ) -> anyhow::Result<Option<NodeListenerSpec>> {
        let api = self.api.read().unwrap_or_else(|error| error.into_inner());
        let Some(api) = api.as_ref().filter(|api| api.endpoint == endpoint) else {
            return Ok(None);
        };
        let Some(tls) = &api.tls else {
            return Ok(None);
        };
        let certificate_pem = std::str::from_utf8(&tls.certificate)
            .context("configured API certificate is not UTF-8 PEM")?
            .to_owned();
        let private_key_pem = std::str::from_utf8(tls.private_key.as_slice())
            .context("configured API private key is not UTF-8 PEM")?
            .to_owned();
        Ok(Some(NodeListenerSpec {
            endpoint,
            certificate_pem,
            private_key_pem: crate::cluster::membership::SecretString(private_key_pem),
            scope: ListenerScope::Management,
        }))
    }

    /// Strict bind for a new socket: a Nodes operation that names an address
    /// this host does not hold must fail, not hand out an endpoint nobody
    /// reaches. An endpoint already served by the API or by a restored
    /// listener is reused as is.
    async fn prepare(&self, spec: NodeListenerSpec) -> anyhow::Result<()> {
        self.listen(spec, false).await
    }

    /// Free bind, as the API listener: a stored listener on an address the
    /// host gets after the start accepts once the address is assigned.
    async fn restore(&self, spec: NodeListenerSpec) -> anyhow::Result<()> {
        self.listen(spec, true).await
    }

    async fn retire(&self, endpoint: SocketAddr) -> anyhow::Result<()> {
        let mut listeners = self.listeners.lock().await;
        if listeners
            .get(&endpoint)
            .is_some_and(|listener| listener.api)
        {
            if let Some(listener) = listeners.get(&endpoint) {
                listener.node_gate.set(None);
            }
            return Ok(());
        }
        let listener = listeners.remove(&endpoint);
        drop(listeners);
        if let Some(listener) = listener {
            listener.node_gate.set(None);
            if let Some(control) = listener.control {
                // Not awaited: retire runs in request handlers and operator
                // calls, and a request in flight may be on this listener.
                control.stop(STOP_GRACE);
            }
        }
        Ok(())
    }
}

const LABEL: &str = "Nodes HTTPS";

impl NodeTransport {
    async fn listen(&self, spec: NodeListenerSpec, free_bind: bool) -> anyhow::Result<()> {
        let tls = Some(TlsMaterial::from_node(&spec));
        let mut listeners = self.listeners.lock().await;
        if let Some(listener) = listeners.get(&spec.endpoint) {
            ensure!(
                listener.tls == tls,
                "Nodes endpoint {} conflicts with a listener using different TLS material",
                spec.endpoint
            );
            listener.node_gate.set(Some(spec.scope));
            return Ok(());
        }

        let mut node_router = self
            .node_router
            .get()
            .context("Nodes router is not installed")?
            .clone();
        if let Some(replication) = self.replication_router.get() {
            node_router = node_router.merge(replication.clone());
        }
        let gate = Arc::new(NodeGate::default());
        gate.set(Some(spec.scope));
        let config = crate::api::listener::tls_config_pem(
            spec.certificate_pem.as_bytes(),
            spec.private_key_pem.0.as_bytes(),
        )?;
        let socket = crate::api::listener::bind(spec.endpoint, free_bind)?;
        tracing::info!(
            endpoint = %spec.endpoint,
            tls = true,
            service = LABEL,
            "HTTPS listener ready"
        );
        let control = crate::api::listener::serve(
            socket,
            Some(config),
            gated_nodes(node_router, Arc::clone(&gate)),
            self.limits,
            LABEL,
        );
        listeners.insert(
            spec.endpoint,
            Listener {
                tls,
                api: false,
                node_gate: gate,
                control: Some(control),
            },
        );
        Ok(())
    }
}

fn gated_nodes(router: Router, gate: Arc<NodeGate>) -> Router {
    router.layer(middleware::from_fn_with_state(gate, node_gate))
}

async fn node_gate(
    State(gate): State<Arc<NodeGate>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if gate.enabled() {
        next.run(request).await
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::listener::{ApiListener, ApiListenerParts};
    use crate::config::settings::ApiConfig;
    use axum::routing::get;

    fn node_spec(endpoint: SocketAddr, tag: &str) -> NodeListenerSpec {
        let certificate =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("certificate");
        NodeListenerSpec {
            endpoint,
            certificate_pem: certificate.cert.pem(),
            private_key_pem: crate::cluster::membership::SecretString(
                certificate.key_pair.serialize_pem(),
            ),
            scope: if tag == "bootstrap" {
                ListenerScope::Bootstrap
            } else {
                ListenerScope::Management
            },
        }
    }

    fn free_endpoint() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        drop(listener);
        endpoint
    }

    /// The REST API on `api.listen`, registered in `transport` as the
    /// daemon starts it.
    async fn start_api(
        transport: &Arc<NodeTransport>,
        api: &ApiConfig,
    ) -> anyhow::Result<Arc<ApiListener>> {
        let listener = ApiListener::new(ApiListenerParts {
            api_state: crate::api::handlers::tests::test_state_with_stats(),
            rest_enabled: true,
            metrics_enabled: false,
            runtime_enabled: true,
            mcp: None,
            transport: Arc::clone(transport),
        });
        listener.start(api).await?;
        Ok(listener)
    }

    #[tokio::test]
    async fn node_only_listener_can_be_prepared_and_retired() {
        let endpoint = free_endpoint();
        let transport = NodeTransport::new();
        transport
            .install_node_router(Router::new().route("/nodes", get(|| async {})))
            .unwrap();
        transport
            .prepare(node_spec(endpoint, "bootstrap"))
            .await
            .unwrap();
        assert_eq!(transport.listener_view(endpoint).await, Some((false, true)));
        transport.retire(endpoint).await.unwrap();
        assert_eq!(transport.listener_view(endpoint).await, None);
    }

    #[tokio::test]
    async fn dual_nodes_listeners_remain_independently_retirable() {
        let old_endpoint = free_endpoint();
        let new_endpoint = free_endpoint();
        let transport = NodeTransport::new();
        transport
            .install_node_router(Router::new().route("/nodes", get(|| async {})))
            .unwrap();
        transport
            .prepare(node_spec(old_endpoint, "management"))
            .await
            .unwrap();
        transport
            .prepare(node_spec(new_endpoint, "management"))
            .await
            .unwrap();

        transport.retire(old_endpoint).await.unwrap();
        assert_eq!(transport.listener_view(old_endpoint).await, None);
        assert_eq!(
            transport.listener_view(new_endpoint).await,
            Some((false, true))
        );
        tokio::net::TcpStream::connect(new_endpoint)
            .await
            .expect("new Nodes socket must remain bound");
        transport.shutdown().await;
    }

    #[tokio::test]
    async fn occupied_endpoint_is_an_explicit_error() {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = occupied.local_addr().unwrap();
        let transport = NodeTransport::new();
        transport
            .install_node_router(Router::new().route("/nodes", get(|| async {})))
            .unwrap();
        let error = transport
            .prepare(node_spec(endpoint, "bootstrap"))
            .await
            .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(std::io::ErrorKind::AddrInUse)
        );
        assert_eq!(transport.listener_view(endpoint).await, None);
    }

    #[tokio::test]
    async fn same_endpoint_with_different_tls_is_refused() {
        let endpoint = free_endpoint();
        let transport = NodeTransport::new();
        transport
            .install_node_router(Router::new().route("/nodes", get(|| async {})))
            .unwrap();
        transport
            .prepare(node_spec(endpoint, "bootstrap"))
            .await
            .unwrap();
        let error = transport
            .prepare(node_spec(endpoint, "management"))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("different TLS material"));
        assert_eq!(transport.listener_view(endpoint).await, Some((false, true)));
        transport.shutdown().await;
    }

    #[tokio::test]
    async fn incompatible_nodes_tls_does_not_mutate_shared_api() {
        let endpoint = free_endpoint();
        let certificate =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let certificate_path = directory.path().join("api.crt");
        let private_key_path = directory.path().join("api.key");
        std::fs::write(&certificate_path, certificate.cert.pem()).unwrap();
        std::fs::write(&private_key_path, certificate.key_pair.serialize_pem()).unwrap();
        let api = ApiConfig {
            enabled: true,
            listen: endpoint,
            tls_cert: Some(certificate_path),
            tls_key: Some(private_key_path),
            ..Default::default()
        };
        let transport = NodeTransport::new();
        transport
            .install_node_router(Router::new().route("/nodes", get(|| async {})))
            .unwrap();
        let listener = start_api(&transport, &api).await.unwrap();

        let error = transport
            .prepare(node_spec(endpoint, "management"))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("different TLS material"));
        assert_eq!(transport.listener_view(endpoint).await, Some((true, false)));
        tokio::net::TcpStream::connect(endpoint)
            .await
            .expect("API socket must remain bound");
        listener.shutdown().await;
        transport.shutdown().await;
    }

    #[tokio::test]
    async fn retiring_shared_nodes_routes_preserves_api_listener() {
        let endpoint = free_endpoint();
        let certificate =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("certificate");
        let directory = tempfile::tempdir().unwrap();
        let certificate_path = directory.path().join("api.crt");
        let private_key_path = directory.path().join("api.key");
        let certificate_pem = certificate.cert.pem();
        let private_key_pem = certificate.key_pair.serialize_pem();
        std::fs::write(&certificate_path, &certificate_pem).unwrap();
        std::fs::write(&private_key_path, &private_key_pem).unwrap();
        let api = ApiConfig {
            enabled: true,
            listen: endpoint,
            tls_cert: Some(certificate_path),
            tls_key: Some(private_key_path),
            ..Default::default()
        };
        let transport = NodeTransport::new();
        transport
            .install_node_router(Router::new().route("/nodes", get(|| async {})))
            .unwrap();
        let listener = start_api(&transport, &api).await.unwrap();
        assert_eq!(transport.listener_view(endpoint).await, Some((true, false)));

        transport
            .prepare(NodeListenerSpec {
                endpoint,
                certificate_pem,
                private_key_pem: crate::cluster::membership::SecretString(private_key_pem),
                scope: ListenerScope::Management,
            })
            .await
            .unwrap();
        assert_eq!(transport.listener_view(endpoint).await, Some((true, true)));
        transport.retire(endpoint).await.unwrap();
        assert_eq!(transport.listener_view(endpoint).await, Some((true, false)));
        tokio::net::TcpStream::connect(endpoint)
            .await
            .expect("API socket must remain bound");
        listener.shutdown().await;
        transport.shutdown().await;
    }

    #[test]
    fn tls_material_keeps_the_key_in_a_wiping_buffer() {
        let spec = node_spec(free_endpoint(), "management");
        let material = TlsMaterial::from_node(&spec);
        let key: &Zeroizing<Vec<u8>> = &material.private_key;
        assert_eq!(key.as_slice(), spec.private_key_pem.0.as_bytes());
    }

    #[tokio::test]
    async fn configured_api_material_is_reused_only_at_its_endpoint() {
        let endpoint = free_endpoint();
        let other_endpoint = free_endpoint();
        let certificate =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("certificate");
        let directory = tempfile::tempdir().unwrap();
        let certificate_path = directory.path().join("api.crt");
        let private_key_path = directory.path().join("api.key");
        let certificate_pem = certificate.cert.pem();
        let private_key_pem = certificate.key_pair.serialize_pem();
        std::fs::write(&certificate_path, &certificate_pem).unwrap();
        std::fs::write(&private_key_path, &private_key_pem).unwrap();
        let api = ApiConfig {
            enabled: true,
            listen: endpoint,
            tls_cert: Some(certificate_path),
            tls_key: Some(private_key_path),
            ..Default::default()
        };
        let transport = NodeTransport::new();
        transport
            .install_node_router(Router::new().route("/nodes", get(|| async {})))
            .unwrap();
        let listener = start_api(&transport, &api).await.unwrap();

        let material = transport
            .existing_material(endpoint)
            .await
            .unwrap()
            .expect("matching API material");
        assert_eq!(material.endpoint, endpoint);
        assert_eq!(material.certificate_pem, certificate_pem);
        assert_eq!(material.private_key_pem.0, private_key_pem);
        assert!(transport
            .existing_material(other_endpoint)
            .await
            .unwrap()
            .is_none());
        listener.shutdown().await;
        transport.shutdown().await;
    }

    /// `api.listen` or a stored Nodes listener may name an address the host
    /// gets after the start (a late DHCP lease): the API bind and the
    /// restore succeed. A Nodes operation that names such an address still
    /// fails.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn api_and_restore_bind_an_address_assigned_after_start_but_operations_refuse_it() {
        let mut endpoints = vec![SocketAddr::from(([192, 0, 2, 1], 0))];
        if std::net::TcpListener::bind("[::1]:0").is_ok() {
            endpoints.push("[2001:db8::1]:0".parse().unwrap());
        } else {
            eprintln!("IPv6 is not available: IPv6 case skipped");
        }
        for endpoint in endpoints {
            let certificate =
                rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
            let directory = tempfile::tempdir().unwrap();
            let certificate_path = directory.path().join("api.crt");
            let private_key_path = directory.path().join("api.key");
            std::fs::write(&certificate_path, certificate.cert.pem()).unwrap();
            std::fs::write(&private_key_path, certificate.key_pair.serialize_pem()).unwrap();
            let api = ApiConfig {
                enabled: true,
                listen: endpoint,
                tls_cert: Some(certificate_path),
                tls_key: Some(private_key_path),
                ..Default::default()
            };
            let transport = NodeTransport::new();
            transport
                .install_node_router(Router::new().route("/nodes", get(|| async {})))
                .unwrap();
            let listener = start_api(&transport, &api)
                .await
                .unwrap_or_else(|error| panic!("{endpoint}: {error:#}"));
            assert_eq!(transport.listener_view(endpoint).await, Some((true, false)));
            listener.shutdown().await;
            transport.shutdown().await;

            let nodes = NodeTransport::new();
            nodes
                .install_node_router(Router::new().route("/nodes", get(|| async {})))
                .unwrap();
            let error = nodes
                .prepare(node_spec(endpoint, "management"))
                .await
                .unwrap_err();
            assert_eq!(
                error
                    .downcast_ref::<std::io::Error>()
                    .map(std::io::Error::kind),
                Some(std::io::ErrorKind::AddrNotAvailable),
                "{endpoint}: {error:#}"
            );
            nodes
                .restore(node_spec(endpoint, "management"))
                .await
                .unwrap_or_else(|error| panic!("{endpoint}: {error:#}"));
            assert_eq!(nodes.listener_view(endpoint).await, Some((false, true)));
            nodes.shutdown().await;
        }
    }
}

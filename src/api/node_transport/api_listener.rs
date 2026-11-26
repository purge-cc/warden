//! The API endpoint in the transport's socket map, so a Nodes listener on
//! `api.listen` shares the API socket and its certificate.
//!
//! [`ApiListener`](crate::api::listener::ApiListener) binds and serves the
//! socket and registers it here. The Nodes peers that share it are served
//! with its address and certificate, so neither changes while they do.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{bail, Context};
use axum::Router;

use super::{gated_nodes, ApiBinding, Listener, NodeGate, NodeTransport, TlsMaterial};
use crate::api::listener::{same_socket, MOVE_NODES_PORT};
use crate::api::tls_pair::TlsPair;

/// The gate in front of the Nodes routes on an API socket, open while a
/// Nodes listener shares the endpoint.
#[derive(Clone)]
pub(crate) struct ApiGate(Arc<NodeGate>);

impl ApiGate {
    pub(crate) fn serves_nodes(&self) -> bool {
        self.0.enabled()
    }
}

/// The REST API's pair, which a Nodes listener on its endpoint may reuse.
pub(crate) struct ApiTls(TlsMaterial);

impl ApiTls {
    pub(crate) fn from_pair(pair: &TlsPair) -> Self {
        Self(TlsMaterial {
            certificate: Arc::from(pair.cert_pem.as_slice()),
            private_key: Arc::new(pair.key_pem.clone()),
        })
    }
}

impl NodeTransport {
    /// The Nodes routes for a new API socket, behind a gate that a Nodes
    /// listener on the same endpoint opens.
    pub(crate) fn api_nodes(&self) -> anyhow::Result<(Router, ApiGate)> {
        let node_router = self
            .node_router
            .get()
            .context("Nodes router is not installed")?
            .clone();
        let gate = Arc::new(NodeGate::default());
        Ok((gated_nodes(node_router, Arc::clone(&gate)), ApiGate(gate)))
    }

    /// Refuse a new API socket or certificate at `endpoint`, as [`check`].
    pub(crate) async fn check_api(&self, endpoint: SocketAddr) -> anyhow::Result<()> {
        check(&*self.listeners.lock().await, endpoint)
    }

    /// Record the API socket at `endpoint`: a new one with its `gate`, or
    /// the running one with a new certificate when `gate` is `None`. `tls`
    /// is what `existing_material` lends there: the REST API's pair, never
    /// an agent-only one, which the map does not hold either, so a Nodes
    /// listener there is a conflict. Fails and changes nothing when
    /// [`check`] refuses now: a Nodes listener came after
    /// [`Self::check_api`].
    pub(crate) async fn commit_api(
        &self,
        endpoint: SocketAddr,
        tls: Option<ApiTls>,
        gate: Option<ApiGate>,
    ) -> anyhow::Result<()> {
        let mut listeners = self.listeners.lock().await;
        check(&listeners, endpoint)?;
        let tls = tls.map(|tls| tls.0);
        match gate {
            Some(ApiGate(node_gate)) => {
                take_api(&mut listeners);
                listeners.insert(
                    endpoint,
                    Listener {
                        tls: tls.clone(),
                        api: true,
                        node_gate,
                        // The API listener serves and stops the socket.
                        control: None,
                    },
                );
            }
            None => {
                if let Some(listener) = listeners.get_mut(&endpoint) {
                    listener.tls = tls.clone();
                }
            }
        }
        *self.api.write().unwrap_or_else(|error| error.into_inner()) = tls.map(|tls| ApiBinding {
            endpoint,
            tls: Some(tls),
        });
        Ok(())
    }

    /// Forget the API socket: the API listener stopped it.
    pub(crate) async fn remove_api(&self) {
        let mut listeners = self.listeners.lock().await;
        take_api(&mut listeners);
        *self.api.write().unwrap_or_else(|error| error.into_inner()) = None;
    }
}

/// Refuse an API socket at `endpoint` that a Nodes listener's socket keeps
/// from binding, and any new API socket or certificate while Nodes peers
/// share the API socket. Found here, the API listener never stops its own
/// socket for a bind that would fail anyway.
fn check(listeners: &BTreeMap<SocketAddr, Listener>, endpoint: SocketAddr) -> anyhow::Result<()> {
    for (at, listener) in listeners {
        if listener.api && listener.node_gate.enabled() {
            bail!(
                "the API listener {at} and its certificate also serve the Nodes peers; keep [api] listen, tls_cert and tls_key as they are, or {MOVE_NODES_PORT}"
            );
        }
        if !listener.api && same_socket(*at, endpoint) {
            bail!("[api] listen {endpoint} is held by a Nodes listener on {at}; give the API another address or port");
        }
    }
    Ok(())
}

fn take_api(listeners: &mut BTreeMap<SocketAddr, Listener>) {
    let endpoint = listeners
        .iter()
        .find_map(|(endpoint, listener)| listener.api.then_some(*endpoint));
    if let Some(endpoint) = endpoint {
        listeners.remove(&endpoint);
    }
}

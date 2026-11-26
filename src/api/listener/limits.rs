//! Connection caps and timeouts of the API listener and of a Nodes listener
//! on a port of its own.
//!
//! Agent access can put the listener on a LAN, so one runaway or hostile
//! client must not hold every socket of the daemon. The caps are checked at
//! accept, before the TLS handshake, so a refused connection costs no crypto
//! and no HTTP parsing.
//!
//! The same limits apply when the listener serves REST only, so REST
//! clients get 16 connections per address too, except as below. Clients
//! behind NAT64 (64:ff9b::/96) all reach it from one /64 and share its
//! ceiling of 64.
//!
//! A Nodes listener on its own port gets [`ListenerLimits::NODES`]. While
//! the API socket serves peers, it uses the Nodes caps and idle too, for
//! every client on it, unauthenticated ones included: the choice is made at
//! accept, before TLS and auth. A primary with REST on serves its cluster
//! routes there, so it keeps the Nodes limits for its lifetime.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::future::{Future, Ready};
use std::hash::Hash;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum_server::accept::Accept;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Sleep;

/// A refused connection logs at most one warning per interval, so a flood
/// cannot flood the journal too.
const REFUSAL_WARNING_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenerLimits {
    /// Open connections per source address, IPv4 and IPv6 alike.
    pub per_ip: usize,
    /// Open connections per native IPv6 /64, over all its addresses.
    pub per_prefix: usize,
    pub total: usize,
    /// HTTP/1: from when the connection waits for a request head to its
    /// end, so it also closes a keep-alive connection silent that long.
    pub header_read: Duration,
    pub tls_handshake: Duration,
    /// From accept or the last request start or end, while no request is
    /// being handled. Bytes do not count. On HTTP/1 a kept-alive connection
    /// meets the shorter `header_read` first, so `idle` applies to HTTP/2
    /// and to a connection with no request yet.
    pub idle: Duration,
    pub h2_streams: u32,
}

impl ListenerLimits {
    /// A Claude Code client uses 1 to 4 connections; these numbers bound one
    /// runaway client without getting in the way of a few real ones. On
    /// HTTP/1 the 10 s header read also closes a keep-alive connection silent
    /// for 10 s; the 60 s idle applies to HTTP/2 and to a connection with no
    /// request yet.
    pub const AGENT: Self = Self {
        per_ip: 16,
        per_prefix: 64,
        total: 128,
        header_read: Duration::from_secs(10),
        tls_handshake: Duration::from_secs(10),
        idle: Duration::from_secs(60),
        h2_streams: 32,
    };

    /// A Nodes listener on a port of its own. Every node of a full cluster
    /// (64 nodes) can hold 2 connections from behind one NAT address or one
    /// SLAAC /64. The idle limit is no shorter than the 300 s a peer waits
    /// for a corpus object, so the server never cuts a transfer the peer
    /// still accepts. 32 streams match the requests the Nodes port handles
    /// at once. On HTTP/1 the 10 s header read also closes a keep-alive
    /// connection silent for 10 s.
    pub const NODES: Self = Self {
        per_ip: 128,
        per_prefix: 128,
        total: 256,
        header_read: Duration::from_secs(10),
        tls_handshake: Duration::from_secs(10),
        idle: Duration::from_secs(300),
        h2_streams: 32,
    };
}

// The header read, TLS handshake and HTTP/2 stream limits are set once when
// a listener starts, so a listener that switches between these two must
// find them equal.
const _: () = assert!(
    ListenerLimits::AGENT.header_read.as_nanos() == ListenerLimits::NODES.header_read.as_nanos()
        && ListenerLimits::AGENT.tls_handshake.as_nanos()
            == ListenerLimits::NODES.tls_handshake.as_nanos()
        && ListenerLimits::AGENT.h2_streams == ListenerLimits::NODES.h2_streams
);

/// The limits a listener uses while it serves Nodes peers, and whether it
/// serves them now.
pub(crate) type PeerSwitch = (ListenerLimits, Arc<dyn Fn() -> bool + Send + Sync>);

/// The peer as every layer above the socket sees it. A dual-stack `[::]`
/// socket reports an IPv4 client as `::ffff:a.b.c.d`; without this the same
/// client would get two lockout entries, miss IPv4 `allow_from` ranges and
/// share one /64 connection ceiling with every other IPv4 client.
pub fn canonical(peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(peer, |ip| SocketAddr::new(IpAddr::V4(ip), v6.port())),
        SocketAddr::V4(_) => peer,
    }
}

/// The /64 of a native IPv6 peer. Every SLAAC client of a LAN shares one
/// /64, so peers count by address; but one host can also take a fresh
/// address of its /64 per connection, so the /64 gets a ceiling of its own.
fn slash_64(ip: IpAddr) -> Option<Ipv6Addr> {
    match ip {
        IpAddr::V4(_) => None,
        IpAddr::V6(v6) => Some(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
    }
}

fn held<K: Hash + Eq>(map: &HashMap<K, usize>, key: &K) -> usize {
    map.get(key).copied().unwrap_or(0)
}

fn release_one<K: Hash + Eq>(map: &mut HashMap<K, usize>, key: K) {
    if let Entry::Occupied(mut held) = map.entry(key) {
        if *held.get() <= 1 {
            held.remove();
        } else {
            *held.get_mut() -= 1;
        }
    }
}

#[derive(Default)]
struct Counts {
    total: usize,
    by_address: HashMap<IpAddr, usize>,
    /// Native IPv6 peers only.
    by_prefix: HashMap<Ipv6Addr, usize>,
    refused_since_warning: u64,
    last_warning: Option<Instant>,
}

pub(crate) struct ConnectionCounter {
    limits: ListenerLimits,
    peers: Option<PeerSwitch>,
    label: &'static str,
    counts: Mutex<Counts>,
}

impl ConnectionCounter {
    pub(crate) fn new(
        limits: ListenerLimits,
        peers: Option<PeerSwitch>,
        label: &'static str,
    ) -> Arc<Self> {
        Arc::new(Self {
            limits,
            peers,
            label,
            counts: Mutex::default(),
        })
    }

    /// `peer` must already be [`canonical`]. The caps checked and the idle
    /// of the permit come from one read of the switch.
    fn admit(self: &Arc<Self>, peer: IpAddr) -> Option<Permit> {
        let limits = match &self.peers {
            Some((peers, serves_peers)) if serves_peers() => *peers,
            _ => self.limits,
        };
        let prefix = slash_64(peer);
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let limit = if counts.total >= limits.total {
            "total"
        } else if held(&counts.by_address, &peer) >= limits.per_ip {
            "per address"
        } else if prefix.is_some_and(|prefix| held(&counts.by_prefix, &prefix) >= limits.per_prefix)
        {
            "per /64"
        } else {
            counts.total += 1;
            *counts.by_address.entry(peer).or_insert(0) += 1;
            if let Some(prefix) = prefix {
                *counts.by_prefix.entry(prefix).or_insert(0) += 1;
            }
            return Some(Permit {
                counter: Arc::clone(self),
                address: peer,
                prefix,
                idle: limits.idle,
            });
        };
        counts.refused_since_warning += 1;
        let now = Instant::now();
        if counts
            .last_warning
            .is_none_or(|at| now.duration_since(at) >= REFUSAL_WARNING_INTERVAL)
        {
            tracing::warn!(
                %peer,
                limit,
                per_address = limits.per_ip,
                per_prefix = limits.per_prefix,
                total = limits.total,
                refused = counts.refused_since_warning,
                service = self.label,
                "connection limit reached: refusing new connections"
            );
            counts.refused_since_warning = 0;
            counts.last_warning = Some(now);
        }
        None
    }

    fn release(&self, address: IpAddr, prefix: Option<Ipv6Addr>) {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        counts.total = counts.total.saturating_sub(1);
        release_one(&mut counts.by_address, address);
        if let Some(prefix) = prefix {
            release_one(&mut counts.by_prefix, prefix);
        }
    }
}

/// One counted connection; dropping it frees its slots.
struct Permit {
    counter: Arc<ConnectionCounter>,
    address: IpAddr,
    prefix: Option<Ipv6Addr>,
    /// The idle limit of the connection, for its whole life.
    idle: Duration,
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.counter.release(self.address, self.prefix);
    }
}

/// Runs before the TLS handshake (as the inner acceptor of
/// `RustlsAcceptor`) or alone on a plain listener.
#[derive(Clone)]
pub(crate) struct LimitAcceptor {
    counter: Arc<ConnectionCounter>,
}

impl LimitAcceptor {
    pub(crate) fn new(counter: Arc<ConnectionCounter>) -> Self {
        Self { counter }
    }

    fn admit<S>(&self, stream: TcpStream, service: S) -> io::Result<(Guarded, InFlight<S>)> {
        let peer = canonical(stream.peer_addr()?).ip();
        let permit = self.counter.admit(peer).ok_or_else(|| {
            io::Error::new(io::ErrorKind::ConnectionRefused, "connection limit reached")
        })?;
        let activity = Arc::new(Activity::default());
        let stream = Guarded {
            inner: stream,
            deadline: Box::pin(tokio::time::sleep(permit.idle)),
            activity: Arc::clone(&activity),
            seen: 0,
            permit,
        };
        Ok((
            stream,
            InFlight {
                inner: service,
                activity,
            },
        ))
    }
}

impl<S> Accept<TcpStream, S> for LimitAcceptor {
    type Stream = Guarded;
    type Service = InFlight<S>;
    type Future = Ready<io::Result<(Self::Stream, Self::Service)>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        // An error drops the stream, which closes the connection.
        std::future::ready(self.admit(stream, service))
    }
}

/// The accepted socket with its connection slot and idle deadline.
///
/// hyper bounds a slow HTTP/1 request head, but not a connection that sends
/// nothing, goes silent after the TLS handshake, or idles on HTTP/2. This
/// deadline covers them: it restarts at accept and when a request starts or
/// ends, never on bytes, so an HTTP/2 header drip, pings or a slow preface
/// end at `idle` too. It fires only while no request is being handled, so a
/// long operator apply that writes nothing until it is done is not cut.
pub(crate) struct Guarded {
    inner: TcpStream,
    deadline: Pin<Box<Sleep>>,
    activity: Arc<Activity>,
    /// `activity.changes` when the deadline last restarted.
    seen: u64,
    permit: Permit,
}

impl Guarded {
    fn restart(&mut self) {
        let next = tokio::time::Instant::now() + self.permit.idle;
        self.deadline.as_mut().reset(next);
    }

    /// Called when the socket would block. Polling the deadline registers
    /// the task's waker, so a silent connection is woken and closed.
    fn idle_expired(&mut self, cx: &mut Context<'_>) -> bool {
        let changes = self.activity.changes.load(Ordering::Acquire);
        if changes != self.seen {
            self.seen = changes;
            self.restart();
        }
        if self.deadline.as_mut().poll(cx).is_pending() {
            return false;
        }
        if self.activity.busy.load(Ordering::Acquire) == 0 {
            return true;
        }
        // A request is being handled; its end restarts the deadline.
        self.restart();
        let _ = self.deadline.as_mut().poll(cx);
        false
    }

    fn idle_error() -> io::Error {
        io::Error::new(io::ErrorKind::TimedOut, "connection idle")
    }
}

impl AsyncRead for Guarded {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Pending if this.idle_expired(cx) => Poll::Ready(Err(Self::idle_error())),
            other => other,
        }
    }
}

impl AsyncWrite for Guarded {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            // A client that stops reading the answer holds the slot too.
            Poll::Pending if this.idle_expired(cx) => Poll::Ready(Err(Self::idle_error())),
            other => other,
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write_vectored(cx, bufs) {
            Poll::Pending if this.idle_expired(cx) => Poll::Ready(Err(Self::idle_error())),
            other => other,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The requests of one connection, shared by [`Guarded`] and [`InFlight`].
#[derive(Default)]
struct Activity {
    /// Requests being handled.
    busy: AtomicUsize,
    /// Bumped when a request starts or ends, to restart the idle deadline.
    changes: AtomicU64,
}

/// Counts the requests of one connection that are being handled, for the
/// idle deadline of [`Guarded`].
///
/// shortcut: the count ends when the handler returns its response, so a
/// body still being written `idle` after that is cut at its next stalled
/// write. A peer's streamed object is safe because the Nodes idle (300 s)
/// is no shorter than the peer's whole-request timeout for one object (the
/// 300 s in `src/cluster/poll.rs`): the cut comes no earlier than the peer's
/// own deadline. A stream that must outlast that (SSE) needs a body wrapper
/// that holds the count until the body ends, add it first.
#[derive(Clone)]
pub(crate) struct InFlight<S> {
    inner: S,
    activity: Arc<Activity>,
}

struct Busy(Arc<Activity>);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.busy.fetch_sub(1, Ordering::AcqRel);
        self.0.changes.fetch_add(1, Ordering::AcqRel);
    }
}

impl<S, R> tower::Service<R> for InFlight<S>
where
    S: tower::Service<R>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: R) -> Self::Future {
        self.activity.busy.fetch_add(1, Ordering::AcqRel);
        self.activity.changes.fetch_add(1, Ordering::AcqRel);
        let busy = Busy(Arc::clone(&self.activity));
        let response = self.inner.call(request);
        Box::pin(async move {
            let _busy = busy;
            response.await
        })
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
    use std::sync::atomic::AtomicBool;

    use tokio::io::AsyncReadExt;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn mapped(text: &str) -> IpAddr {
        canonical(SocketAddr::new(ip(text), 1)).ip()
    }

    #[test]
    fn canonical_unmaps_only_mapped_peers() {
        assert_eq!(mapped("::ffff:192.168.1.5"), ip("192.168.1.5"));
        assert_eq!(mapped("192.168.1.5"), ip("192.168.1.5"));
        assert_eq!(mapped("2001:db8::1"), ip("2001:db8::1"));
        assert_eq!(mapped("::1"), ip("::1"));
        let peer: SocketAddr = "[::ffff:10.0.0.1]:4242".parse().unwrap();
        assert_eq!(canonical(peer), "10.0.0.1:4242".parse().unwrap());
    }

    fn admit_all(counter: &Arc<ConnectionCounter>, peer: &str, count: usize) -> Vec<Permit> {
        (0..count)
            .map(|n| {
                counter
                    .admit(ip(peer))
                    .unwrap_or_else(|| panic!("{peer}: connection {} refused", n + 1))
            })
            .collect()
    }

    #[test]
    fn one_ipv6_address_gets_16_connections() {
        let counter = ConnectionCounter::new(ListenerLimits::AGENT, None, "test");
        let _held = admit_all(&counter, "2001:db8:1:2::1", 16);
        assert!(counter.admit(ip("2001:db8:1:2::1")).is_none());
    }

    #[test]
    fn one_ipv6_slash_64_gets_64_connections_across_its_addresses() {
        let counter = ConnectionCounter::new(ListenerLimits::AGENT, None, "test");
        let mut held = Vec::new();
        for host in 1..=4 {
            held.extend(admit_all(&counter, &format!("2001:db8:1:2::{host}"), 16));
        }
        assert!(counter.admit(ip("2001:db8:1:2::5")).is_none(), "per /64");
        let other = counter.admit(ip("2001:db8:1:3::1"));
        assert!(other.is_some(), "another /64");
        drop(held);
        assert!(counter.admit(ip("2001:db8:1:2::5")).is_some(), "released");
    }

    #[test]
    fn ipv4_addresses_share_no_ceiling_below_the_total() {
        let counter = ConnectionCounter::new(ListenerLimits::AGENT, None, "test");
        let mut held = Vec::new();
        for host in 1..=5 {
            held.extend(admit_all(&counter, &format!("10.0.0.{host}"), 16));
        }
        assert_eq!(held.len(), 80);
    }

    /// Through the acceptor on a real dual-stack socket, where IPv4 peers
    /// arrive as `::ffff:a.b.c.d`, which all fall in one /64: 16 connections
    /// from each of 6 addresses pass only if each counts as IPv4.
    #[tokio::test]
    async fn mapped_peers_get_one_bucket_per_ipv4_address() {
        let listener = crate::api::listener::bind("[::]:0".parse().unwrap(), false)
            .expect("a dual-stack socket: this test needs IPv6");
        let target = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
        let counter = ConnectionCounter::new(ListenerLimits::AGENT, None, "test");
        let acceptor = LimitAcceptor::new(Arc::clone(&counter));
        let mut held = Vec::new();
        for host in 1..=6 {
            for n in 1..=17 {
                let socket = tokio::net::TcpSocket::new_v4().unwrap();
                socket
                    .bind(SocketAddr::from(([127, 0, 0, host], 0)))
                    .unwrap();
                let client = socket.connect(target).await.unwrap();
                let (stream, peer) = listener.accept().await.unwrap();
                assert!(peer.is_ipv6(), "{peer}");
                match acceptor.admit(stream, ()) {
                    Ok(admitted) => held.push((client, admitted)),
                    Err(_) if n == 17 => {}
                    Err(error) => panic!("127.0.0.{host}: connection {n}: {error}"),
                }
            }
        }
        assert_eq!(held.len(), 6 * 16);
        let counts = counter.counts.lock().unwrap();
        assert!(counts.by_address.keys().all(IpAddr::is_ipv4));
        assert!(counts.by_prefix.is_empty());
    }

    #[test]
    fn a_dropped_permit_frees_its_slot() {
        let limits = ListenerLimits {
            per_ip: 1,
            total: 2,
            ..ListenerLimits::AGENT
        };
        let counter = ConnectionCounter::new(limits, None, "test");
        let first = counter.admit(ip("10.0.0.1"));
        assert!(first.is_some());
        assert!(counter.admit(ip("10.0.0.1")).is_none());
        drop(first);
        let again = counter.admit(ip("10.0.0.1"));
        assert!(again.is_some());
        let other = counter.admit(ip("2001:db8::1"));
        assert!(other.is_some());
        assert!(counter.admit(ip("10.0.0.3")).is_none(), "total cap");
        drop((again, other));
        let counts = counter.counts.lock().unwrap();
        assert_eq!(counts.total, 0);
        assert!(counts.by_address.is_empty());
        assert!(counts.by_prefix.is_empty());
    }

    #[test]
    fn two_refusals_inside_the_interval_log_one_warning() {
        let limits = ListenerLimits {
            per_ip: 1,
            ..ListenerLimits::NODES
        };
        let counter = ConnectionCounter::new(limits, None, "test");
        let _held = counter.admit(ip("10.0.0.1"));
        assert!(counter.admit(ip("10.0.0.1")).is_none());
        let warned = counter.counts.lock().unwrap().last_warning;
        assert!(warned.is_some(), "the first refusal warns");
        assert!(counter.admit(ip("10.0.0.1")).is_none());
        let counts = counter.counts.lock().unwrap();
        assert_eq!(counts.last_warning, warned, "the second refusal does not");
        assert_eq!(counts.refused_since_warning, 1);
    }

    /// A counter with `base` limits that uses `peers` while the returned
    /// switch is on.
    fn switched(
        base: ListenerLimits,
        peers: ListenerLimits,
    ) -> (Arc<ConnectionCounter>, Arc<AtomicBool>) {
        let on = Arc::new(AtomicBool::new(false));
        let read = Arc::clone(&on);
        let switch: PeerSwitch = (peers, Arc::new(move || read.load(Ordering::Relaxed)));
        (ConnectionCounter::new(base, Some(switch), "test"), on)
    }

    #[test]
    fn the_switch_picks_the_caps_at_each_accept() {
        let (counter, on) = switched(
            ListenerLimits {
                per_ip: 1,
                ..ListenerLimits::AGENT
            },
            ListenerLimits {
                per_ip: 2,
                ..ListenerLimits::NODES
            },
        );
        let first = counter.admit(ip("10.0.0.1")).expect("the first connection");
        assert_eq!(first.idle, ListenerLimits::AGENT.idle);
        assert!(counter.admit(ip("10.0.0.1")).is_none(), "switch off");
        on.store(true, Ordering::Relaxed);
        let second = counter.admit(ip("10.0.0.1")).expect("switch on");
        assert_eq!(second.idle, ListenerLimits::NODES.idle);
        assert!(counter.admit(ip("10.0.0.1")).is_none(), "switch on, 2 held");
        on.store(false, Ordering::Relaxed);
        assert!(
            counter.admit(ip("10.0.0.1")).is_none(),
            "switch off, 2 held"
        );
    }

    /// How long a silent connection stays open when the switch is
    /// `at_accept` when it is accepted and `after` from then on.
    async fn a_silent_connection_closes_after(at_accept: bool, after: bool) -> Duration {
        let listener = crate::api::listener::bind("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let (counter, on) = switched(ListenerLimits::AGENT, ListenerLimits::NODES);
        let acceptor = LimitAcceptor::new(counter);
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        on.store(at_accept, Ordering::Relaxed);
        let started = tokio::time::Instant::now();
        let (mut stream, _service) = acceptor.admit(stream, ()).unwrap();
        on.store(after, Ordering::Relaxed);
        let error = stream.read(&mut [0u8; 16]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        started.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn the_idle_follows_the_switch_at_accept_and_then_stays() {
        let (agent, nodes) = (ListenerLimits::AGENT.idle, ListenerLimits::NODES.idle);
        for (at_accept, after, idle) in [
            (true, true, nodes),
            (false, false, agent),
            (true, false, nodes),
            (false, true, agent),
        ] {
            let elapsed = a_silent_connection_closes_after(at_accept, after).await;
            assert!(
                elapsed >= idle && elapsed < idle + Duration::from_secs(1),
                "switch {at_accept} at accept, then {after}: closed after {elapsed:?}"
            );
        }
    }

    #[test]
    fn nodes_limits_fit_a_full_cluster_behind_one_address() {
        let nodes = ListenerLimits::NODES;
        // A cluster has at most 64 nodes, each with up to 2 connections.
        assert!(
            nodes.per_ip >= 2 * 64,
            "a full cluster behind one NAT address"
        );
        assert!(
            nodes.per_prefix >= 2 * 64,
            "a full cluster on one SLAAC /64"
        );
        assert!(nodes.total >= nodes.per_ip, "one address can reach its cap");
        assert!(
            nodes.idle >= Duration::from_secs(300),
            "no shorter than a peer's corpus object timeout"
        );
        assert_eq!(
            nodes.h2_streams, 32,
            "the requests the Nodes port handles at once"
        );
    }
}

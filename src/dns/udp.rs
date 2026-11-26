//! Warden's own UDP receive loop on the one socket. hickory's `Server` spawns
//! a task per datagram with no hook before the spawn, so it keeps only TCP.
//! hickory's `UdpStream` holds the socket: one poll sends the queued answers,
//! then reads one datagram.
//!
//! Each task holds a slot until its answer is queued. With no free slot the
//! loop stops reading, so the backlog waits in the socket buffer and the
//! kernel drops what does not fit; the slots and the counters live in
//! [`QueryLoad`]. The answers waiting to be sent stay bounded with the tasks:
//! the loop reads only after the queue is drained, spawns only after a read,
//! and stops reading while the socket cannot send. An answer is queued before
//! its slot drops and each drop wakes `wait_for_slot`, so a queued answer
//! never waits behind a full bound.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::pin::pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures_util::{FutureExt, StreamExt};
use hickory_net::runtime::{TokioRuntimeProvider, TokioTime};
use hickory_net::udp::UdpStream;
use hickory_net::xfer::Protocol;
use hickory_net::BufDnsStreamHandle;
use hickory_proto::op::{Header, MessageType, ResponseCode, SerialMessage};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
use hickory_server::server::{Request, RequestHandler, ResponseHandle, ResponseHandler};
use hickory_server::zone_handler::{MessageResponseBuilder, Queries};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

use crate::config::schema::default_max_in_flight_queries;

/// How long the loop waits after shutdown for the queries in progress, whose
/// tasks keep the handler and its query-log writer alive.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(2);
const SHUTDOWN_DRAIN_POLL: Duration = Duration::from_millis(10);
/// Reads between two checks of `shutdown` while the socket stays readable.
const SHUTDOWN_CHECK_READS: u32 = 64;

/// A count of work in progress with a hard limit. An atomic rather than a
/// tokio semaphore, whose acquire takes a lock.
pub struct Slots {
    held: AtomicUsize,
    limit: usize,
    /// Wakes the receive loop when the bound was full. With no waiter
    /// `notify_one` is one atomic operation and takes no lock.
    freed: Notify,
}

impl Slots {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            held: AtomicUsize::new(0),
            limit,
            freed: Notify::new(),
        })
    }

    /// A slot, or `None` when all of them are held.
    pub fn try_take(self: &Arc<Self>) -> Option<Slot> {
        self.held
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                (held < self.limit).then_some(held + 1)
            })
            .ok()?;
        Some(Slot(Arc::clone(self)))
    }

    pub fn held(&self) -> usize {
        self.held.load(Ordering::Relaxed)
    }
}

/// One held slot, given back on drop, so a cancelled task frees it too.
pub struct Slot(Arc<Slots>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.held.fetch_sub(1, Ordering::Relaxed);
        self.0.freed.notify_one();
    }
}

/// The queries in progress and what was turned away. Lives outside the stats
/// engine, which does not exist with tracking off.
pub struct QueryLoad {
    /// UDP queries received whose answer is not queued yet.
    pub in_flight: Arc<Slots>,
    /// Queries waiting on the upstream, over UDP or TCP.
    pub upstream: Arc<Slots>,
    /// Datagrams dropped because their source cannot be answered.
    pub dropped_bad_source: AtomicU64,
    /// Queries over the upstream cap answered from a stale cache entry.
    pub upstream_capped_stale: AtomicU64,
    /// Queries over the upstream cap answered SERVFAIL.
    pub upstream_capped_servfail: AtomicU64,
    /// A dup of the UDP socket, which `UdpStream` takes, for its drop count.
    /// Only the status surfaces and the start and end of the server lock it.
    socket: Mutex<Option<OwnedFd>>,
}

impl QueryLoad {
    /// `max_in_flight` bounds the UDP queries. Half of it caps the upstream
    /// queries, which leaves room for the names answered without one when
    /// the upstream is slow or gone.
    pub fn new(max_in_flight: u32) -> Self {
        let limit = max_in_flight as usize;
        Self {
            in_flight: Slots::new(limit),
            upstream: Slots::new((limit / 2).max(1)),
            dropped_bad_source: AtomicU64::new(0),
            upstream_capped_stale: AtomicU64::new(0),
            upstream_capped_servfail: AtomicU64::new(0),
            socket: Mutex::new(None),
        }
    }

    /// Keep a dup of `socket` so [`Self::snapshot`] can read its drop count.
    /// With no dup the count is simply not reported.
    pub fn watch_socket(&self, socket: BorrowedFd<'_>) {
        *self.dup() = socket.try_clone_to_owned().ok();
    }

    /// Close the dup when the UDP loop ends. It would keep the port open, and
    /// queries would wait in a buffer nobody reads instead of failing over.
    pub fn release_socket(&self) {
        *self.dup() = None;
    }

    fn dup(&self) -> MutexGuard<'_, Option<OwnedFd>> {
        self.socket.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn snapshot(&self) -> QueryLoadSnapshot {
        QueryLoadSnapshot {
            in_flight: self.in_flight.held() as u64,
            in_flight_limit: self.in_flight.limit as u64,
            upstream_in_flight: self.upstream.held() as u64,
            upstream_limit: self.upstream.limit as u64,
            dropped_at_socket: self.dup().as_ref().and_then(|fd| socket_drops(fd.as_fd())),
            dropped_bad_source: self.dropped_bad_source.load(Ordering::Relaxed),
            upstream_capped_stale: self.upstream_capped_stale.load(Ordering::Relaxed),
            upstream_capped_servfail: self.upstream_capped_servfail.load(Ordering::Relaxed),
        }
    }
}

impl Default for QueryLoad {
    fn default() -> Self {
        Self::new(default_max_in_flight_queries())
    }
}

/// The datagrams the kernel dropped at `socket`, or `None` if it will not say.
#[cfg(target_os = "linux")]
fn socket_drops(socket: BorrowedFd<'_>) -> Option<u64> {
    const DROPS: usize = libc::SK_MEMINFO_DROPS as usize;
    let mut meminfo = [0u32; DROPS + 1];
    let full = std::mem::size_of_val(&meminfo) as libc::socklen_t;
    let mut len = full;
    // SAFETY: `socket` is open for the whole call, because the borrow outlives
    // it. `meminfo` is a writable array of `len` bytes on the stack, so the
    // kernel writes at most that much, and it keeps no pointer after it
    // returns.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MEMINFO,
            meminfo.as_mut_ptr().cast::<libc::c_void>(),
            std::ptr::from_mut(&mut len),
        )
    };
    (rc == 0 && len == full).then(|| u64::from(meminfo[DROPS]))
}

#[cfg(not(target_os = "linux"))]
fn socket_drops(_socket: BorrowedFd<'_>) -> Option<u64> {
    None
}

/// What the status surfaces report of a [`QueryLoad`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryLoadSnapshot {
    pub in_flight: u64,
    pub in_flight_limit: u64,
    pub upstream_in_flight: u64,
    pub upstream_limit: u64,
    /// Datagrams the kernel dropped at the socket's buffer, whether or not
    /// the bound was full. The kernel counts in 32 bits, so this wraps.
    /// `None` when the count cannot be read.
    pub dropped_at_socket: Option<u64>,
    pub dropped_bad_source: u64,
    pub upstream_capped_stale: u64,
    pub upstream_capped_servfail: u64,
}

/// Read `socket` until `shutdown` resolves, spawning one task per datagram.
///
/// `shutdown` is polled when a read is Pending and once per
/// `SHUTDOWN_CHECK_READS` reads, so a flood cannot hold the loop past it.
/// Polling it before every read would take locks per datagram on the query
/// path. It stays pinned, so no waiter is registered per datagram.
pub async fn serve<H: RequestHandler>(
    socket: UdpSocket,
    handler: Arc<H>,
    load: Arc<QueryLoad>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let (mut stream, stream_handle) =
        UdpStream::<TokioRuntimeProvider>::with_bound(socket, ([127, 255, 255, 254], 0).into());
    let mut shutdown = pin!(shutdown);
    let mut reads = 0u32;
    loop {
        let received = tokio::select! {
            biased;
            received = stream.next() => match received {
                Some(received) => received,
                None => break,
            },
            () = &mut shutdown => break,
        };
        reads = reads.wrapping_add(1);
        // `now_or_never` leaves a no-op waker behind. Each wait below polls
        // `shutdown` again with the real one, so no stop is lost.
        if reads.is_multiple_of(SHUTDOWN_CHECK_READS) && shutdown.as_mut().now_or_never().is_some()
        {
            break;
        }
        let message = match received {
            Ok(message) => message,
            Err(error) => {
                tracing::warn!(%error, "error receiving a datagram on the UDP socket");
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotConnected | io::ErrorKind::ConnectionAborted
                ) {
                    return Err(error);
                }
                continue;
            }
        };
        let src = message.addr();
        if !can_answer(src) {
            load.dropped_bad_source.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let slot = tokio::select! {
            biased;
            slot = wait_for_slot(&load) => slot,
            () = &mut shutdown => break,
        };
        tokio::spawn(answer(
            Arc::clone(&handler),
            stream_handle.with_remote_addr(src),
            message,
            slot,
        ));
    }

    let drained = tokio::time::timeout(SHUTDOWN_DRAIN, async {
        while load.in_flight.held() > 0 {
            tokio::time::sleep(SHUTDOWN_DRAIN_POLL).await;
            let _ = tokio::task::unconstrained(stream.next()).now_or_never();
        }
    })
    .await;
    if drained.is_err() {
        tracing::warn!(
            in_flight = load.in_flight.held(),
            "stopping with UDP queries still in progress"
        );
    }
    // The last answers: each poll sends what is queued. tokio's budget would
    // cut one short past 128 sends. A datagram a poll reads goes unanswered.
    let _ = tokio::task::unconstrained(stream.next()).now_or_never();
    Ok(())
}

/// `notified` comes before the check, so a slot freed between the two still
/// wakes the wait.
async fn wait_for_slot(load: &QueryLoad) -> Slot {
    loop {
        let freed = load.in_flight.freed.notified();
        if let Some(slot) = load.in_flight.try_take() {
            return slot;
        }
        freed.await;
    }
}

/// Whether an answer to `src` could reach anyone.
fn can_answer(src: SocketAddr) -> bool {
    src.port() != 0 && !src.ip().is_unspecified() && src.ip() != IpAddr::V4(Ipv4Addr::BROADCAST)
}

/// Answer one datagram and give the slot back once the answer is queued. A
/// datagram too short for a header and a response message get no answer.
async fn answer<H: RequestHandler>(
    handler: Arc<H>,
    stream: BufDnsStreamHandle,
    message: SerialMessage,
    _slot: Slot,
) {
    let (datagram, src) = message.into_parts();
    let Ok(header) = Header::read(&mut BinDecoder::new(&datagram)) else {
        return;
    };
    let response_handle = ResponseHandle::new(src, stream, Protocol::Udp);
    match Request::from_bytes(datagram, src, Protocol::Udp) {
        Ok(request) if request.metadata.message_type == MessageType::Response => {}
        Ok(request) => {
            handler
                .handle_request::<_, TokioTime>(&request, response_handle)
                .await;
        }
        Err(error) => {
            tracing::debug!(%error, %src, "cannot parse a UDP query");
            send_formerr(&header, response_handle).await;
        }
    }
}

/// hickory's answer to a body that does not parse: the header alone.
async fn send_formerr(header: &Header, mut response_handle: ResponseHandle) {
    let Ok(no_queries) = Queries::read(&mut BinDecoder::new(&[]), 0) else {
        return;
    };
    let response = MessageResponseBuilder::new(&no_queries, None)
        .error_msg(&header.metadata, ResponseCode::FormErr);
    if let Err(error) = response_handle.send_response(response).await {
        tracing::debug!(%error, "cannot queue a FORMERR");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_net::runtime::Time;
    use hickory_proto::op::Metadata;
    use hickory_server::server::ResponseInfo;
    use tokio::sync::{oneshot, Notify};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    const WAIT: Duration = Duration::from_secs(5);
    /// How long a test watches for an answer that must not come.
    const QUIET: Duration = Duration::from_millis(100);

    /// A query for `a.` of type A.
    fn query(id: u16) -> Vec<u8> {
        let [high, low] = id.to_be_bytes();
        vec![
            high, low, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1,
        ]
    }

    fn id_of(reply: &[u8]) -> u16 {
        u16::from_be_bytes([reply[0], reply[1]])
    }

    /// Answers NOERROR once `gate` lets it. `None` answers at once.
    struct Answers {
        gate: Option<Arc<Notify>>,
        /// How many queries reached the handler.
        entered: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl RequestHandler for Answers {
        async fn handle_request<R: ResponseHandler, T: Time>(
            &self,
            request: &Request,
            mut response_handle: R,
        ) -> ResponseInfo {
            self.entered.fetch_add(1, Ordering::Relaxed);
            if let Some(gate) = &self.gate {
                gate.notified().await;
            }
            let builder = MessageResponseBuilder::from_message_request(request);
            let metadata = Metadata::response_from_request(&request.metadata);
            let response = builder.build(metadata, &[], &[], &[], &[]);
            response_handle.send_response(response).await.unwrap()
        }
    }

    fn answers() -> Answers {
        Answers {
            gate: None,
            entered: Arc::default(),
        }
    }

    fn gated(gate: &Arc<Notify>) -> Answers {
        Answers {
            gate: Some(Arc::clone(gate)),
            entered: Arc::default(),
        }
    }

    struct Running {
        client: UdpSocket,
        load: Arc<QueryLoad>,
        stop: oneshot::Sender<()>,
        task: JoinHandle<io::Result<()>>,
    }

    async fn run_loop(handler: Answers, limit: u32) -> Running {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(socket.local_addr().unwrap()).await.unwrap();
        let load = Arc::new(QueryLoad::new(limit));
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(serve(
            socket,
            Arc::new(handler),
            Arc::clone(&load),
            async move {
                let _ = stopped.await;
            },
        ));
        Running {
            client,
            load,
            stop,
            task,
        }
    }

    async fn reply(client: &UdpSocket) -> Vec<u8> {
        let mut buf = vec![0; 512];
        let len = timeout(WAIT, client.recv(&mut buf))
            .await
            .expect("no answer")
            .unwrap();
        buf.truncate(len);
        buf
    }

    impl Running {
        /// The next answer has `id`, and no other follows it.
        async fn assert_only_reply_is(&self, id: u16) {
            assert_eq!(id_of(&reply(&self.client).await), id);
            let mut buf = [0; 512];
            let extra = timeout(QUIET, self.client.recv(&mut buf)).await;
            assert!(extra.is_err(), "unexpected answer: {extra:?}");
        }

        async fn until_held(&self, held: usize) {
            timeout(WAIT, async {
                while self.load.in_flight.held() != held {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("slot count never reached the expected value");
        }
    }

    #[tokio::test]
    async fn a_query_is_answered_and_its_slot_comes_back() {
        let running = run_loop(answers(), 4).await;
        running.client.send(&query(7)).await.unwrap();
        let answer = reply(&running.client).await;
        assert_eq!(id_of(&answer), 7);
        assert_ne!(answer[2] & 0x80, 0, "the QR bit marks a response");
        running.until_held(0).await;
    }

    #[tokio::test]
    async fn a_short_datagram_gets_no_answer() {
        let running = run_loop(answers(), 4).await;
        running.client.send(&query(7)[..11]).await.unwrap();
        running.client.send(&query(8)).await.unwrap();
        running.assert_only_reply_is(8).await;
    }

    #[tokio::test]
    async fn a_response_message_gets_no_answer() {
        let running = run_loop(answers(), 4).await;
        let mut response = query(7);
        response[2] |= 0x80;
        running.client.send(&response).await.unwrap();
        running.client.send(&query(8)).await.unwrap();
        running.assert_only_reply_is(8).await;
    }

    #[tokio::test]
    async fn a_body_that_does_not_parse_gets_a_bare_formerr() {
        let running = run_loop(answers(), 4).await;
        running.client.send(&query(7)[..13]).await.unwrap();
        assert_eq!(
            reply(&running.client).await,
            [0, 7, 0x81, 0x01, 0, 0, 0, 0, 0, 0, 0, 0],
            "id, QR and RD set, rcode 1, no counts"
        );
        running.until_held(0).await;
    }

    #[tokio::test]
    async fn a_query_over_the_bound_waits_for_a_free_slot() {
        let gate = Arc::new(Notify::new());
        let handler = gated(&gate);
        let entered = Arc::clone(&handler.entered);
        let running = run_loop(handler, 1).await;
        running.client.send(&query(7)).await.unwrap();
        running.until_held(1).await;
        running.client.send(&query(8)).await.unwrap();
        tokio::time::sleep(QUIET).await;
        assert_eq!(
            entered.load(Ordering::Relaxed),
            1,
            "the query over the bound must wait for a slot"
        );

        gate.notify_one();
        assert_eq!(id_of(&reply(&running.client).await), 7);
        gate.notify_one();
        assert_eq!(id_of(&reply(&running.client).await), 8);
    }

    #[tokio::test]
    async fn a_full_bound_does_not_hold_the_loop_past_shutdown() {
        let gate = Arc::new(Notify::new());
        let running = run_loop(gated(&gate), 1).await;
        running.client.send(&query(7)).await.unwrap();
        running.until_held(1).await;
        running.client.send(&query(8)).await.unwrap();
        tokio::time::sleep(QUIET).await;

        running.stop.send(()).unwrap();
        timeout(WAIT, running.task)
            .await
            .expect("waiting for a slot held the loop past shutdown")
            .unwrap()
            .unwrap();
    }

    #[test]
    fn sources_no_answer_can_reach_are_refused() {
        for src in [
            "192.0.2.1:0",
            "0.0.0.0:53000",
            "255.255.255.255:53000",
            "[::]:53000",
        ] {
            assert!(!can_answer(src.parse().unwrap()), "{src}");
        }
        assert!(can_answer("192.0.2.1:53000".parse().unwrap()));
        assert!(can_answer("[2001:db8::1]:53000".parse().unwrap()));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_stops_the_loop_under_a_flood() {
        let running = run_loop(answers(), 4).await;
        let flood = tokio::spawn(async move {
            loop {
                let _ = running.client.send(&query(7)).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        running.stop.send(()).unwrap();
        timeout(WAIT, running.task)
            .await
            .expect("the loop kept reading after shutdown")
            .unwrap()
            .unwrap();
        flood.abort();
    }

    #[tokio::test]
    async fn a_readable_socket_does_not_hold_the_loop_past_shutdown() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let backlog = socket.try_clone().unwrap();
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for id in 0..3 * SHUTDOWN_CHECK_READS {
            client
                .send_to(&query(id as u16), socket.local_addr().unwrap())
                .unwrap();
        }

        // Without this wait the reactor has not seen the socket as readable,
        // so the first read would be Pending and reach `shutdown` that way.
        let socket = UdpSocket::from_std(socket).unwrap();
        socket.readable().await.unwrap();
        serve(
            socket,
            Arc::new(answers()),
            Arc::new(QueryLoad::default()),
            std::future::ready(()),
        )
        .await
        .unwrap();

        let mut buf = [0; 512];
        backlog
            .recv(&mut buf)
            .expect("the loop read the whole backlog after shutdown");
    }

    #[tokio::test]
    async fn a_stop_right_after_the_read_count_check_is_not_lost() {
        let running = run_loop(answers(), 4).await;
        for id in 0..SHUTDOWN_CHECK_READS {
            running.client.send(&query(id as u16)).await.unwrap();
            reply(&running.client).await;
        }

        running.stop.send(()).unwrap();
        timeout(WAIT, running.task)
            .await
            .expect("the check left a waker that never fires")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn shutdown_waits_for_a_query_in_progress() {
        let gate = Arc::new(Notify::new());
        let running = run_loop(gated(&gate), 4).await;
        running.client.send(&query(7)).await.unwrap();
        running.until_held(1).await;

        running.stop.send(()).unwrap();
        tokio::time::sleep(QUIET).await;
        assert!(!running.task.is_finished(), "stopped with a query running");

        gate.notify_one();
        assert_eq!(id_of(&reply(&running.client).await), 7);
        timeout(WAIT, running.task).await.unwrap().unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_finished_query_is_answered_while_another_holds_the_drain() {
        let gate = Arc::new(Notify::new());
        let running = run_loop(gated(&gate), 4).await;
        running.client.send(&query(7)).await.unwrap();
        running.client.send(&query(8)).await.unwrap();
        running.until_held(2).await;

        running.stop.send(()).unwrap();
        tokio::time::sleep(QUIET).await;
        gate.notify_one();
        let mut buf = [0; 512];
        timeout(SHUTDOWN_DRAIN / 2, running.client.recv(&mut buf))
            .await
            .expect("the answer waited for the whole drain")
            .unwrap();
        assert_eq!(running.load.in_flight.held(), 1);

        gate.notify_one();
        timeout(WAIT, running.task).await.unwrap().unwrap().unwrap();
    }

    #[tokio::test]
    async fn the_last_poll_sends_more_answers_than_the_budget_allows() {
        const QUERIES: usize = 200;
        let gate = Arc::new(Notify::new());
        let running = run_loop(gated(&gate), QUERIES as u32).await;
        for id in 0..QUERIES {
            running.client.send(&query(id as u16)).await.unwrap();
        }
        running.until_held(QUERIES).await;
        tokio::time::sleep(QUIET).await;

        running.stop.send(()).unwrap();
        gate.notify_waiters();
        for _ in 0..QUERIES {
            reply(&running.client).await;
        }
        timeout(WAIT, running.task).await.unwrap().unwrap().unwrap();
    }

    #[tokio::test]
    async fn shutdown_gives_up_on_a_query_that_never_ends() {
        let running = run_loop(gated(&Arc::new(Notify::new())), 4).await;
        running.client.send(&query(7)).await.unwrap();
        running.until_held(1).await;

        running.stop.send(()).unwrap();
        timeout(WAIT, running.task)
            .await
            .expect("a stuck query held the loop past the drain limit")
            .unwrap()
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slot_freed_while_the_loop_goes_to_wait_is_not_lost() {
        let load = Arc::new(QueryLoad::new(1));
        for _ in 0..10_000 {
            let held = load.in_flight.try_take().unwrap();
            let free = tokio::spawn(async move { drop(held) });
            timeout(WAIT, wait_for_slot(&load))
                .await
                .expect("the freed slot never woke the wait");
            free.await.unwrap();
        }
    }

    #[test]
    fn slots_stop_at_the_limit_and_come_back_on_drop() {
        let slots = Slots::new(2);
        let first = slots.try_take().unwrap();
        let second = slots.try_take().unwrap();
        assert_eq!(slots.held(), 2);
        assert!(slots.try_take().is_none());
        assert_eq!(slots.held(), 2, "a refused take holds nothing");

        drop(first);
        assert_eq!(slots.held(), 1);
        let third = slots.try_take().expect("a dropped slot is free again");
        drop((second, third));
        assert_eq!(slots.held(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_drop_count_rises_when_the_socket_buffer_fills() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket2::SockRef::from(&socket)
            .set_recv_buffer_size(1)
            .unwrap();
        let load = QueryLoad::default();
        load.watch_socket(socket.as_fd());
        assert_eq!(load.snapshot().dropped_at_socket, Some(0));

        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for _ in 0..100 {
            sender
                .send_to(&[0; 512], socket.local_addr().unwrap())
                .unwrap();
        }
        assert!(load.snapshot().dropped_at_socket.unwrap() > 0);
    }

    #[test]
    fn no_drop_count_is_reported_when_it_cannot_be_read() {
        let load = QueryLoad::default();
        assert_eq!(load.snapshot().dropped_at_socket, None, "no socket");

        let not_a_socket = std::fs::File::open("/dev/null").unwrap();
        load.watch_socket(not_a_socket.as_fd());
        assert_eq!(load.snapshot().dropped_at_socket, None, "not a socket");
    }

    #[test]
    fn upstream_cap_is_half_the_bound_and_never_zero() {
        assert_eq!(QueryLoad::default().snapshot().upstream_limit, 128);
        assert_eq!(QueryLoad::new(1).snapshot().upstream_limit, 1);
        assert_eq!(QueryLoad::default().snapshot().in_flight_limit, 256);
    }
}

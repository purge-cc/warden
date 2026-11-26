//! 250 ms debounce window for IPC-triggered reloads.
//!
//! Background: every CLI write (`warden profile blocklists default add …`,
//! `warden rule add …`, etc.) ends with `IpcCommand::Reload`. A script
//! that fires 100 such commands in quick succession used to schedule
//! 100 actual rebuild passes — 100 `ResolverMap` rebuilds, 100
//! audit-log lines, 100 reload-loop trips. As the per-device overlay
//! grows the rebuild cost, a coalescing window keeps this bounded:
//! notifications received within 250 ms of the **first** wake collapse
//! into a single rebuild request.
//!
//! 100 sequential `IpcCommand::Reload` complete in ≤ 2 × 250 ms
//! (≤ 8 actual rebuilds).
//!
//! ## Wire-shape
//!
//! - The IPC handler (`socket_server::handle_reload`) calls
//!   [`ReloadCoalescer::request`] with the peer uid (from `SO_PEERCRED`).
//!   This adds an answer channel to the open batch, stashes the latest
//!   peer uid, and wakes the worker via `tokio::sync::Notify`. The
//!   handler then waits on the channel for at most
//!   [`RELOAD_OUTCOME_TIMEOUT`].
//! - The worker task spawned by [`ReloadCoalescer::spawn_worker`]:
//!   1. `notify.notified().await` — sleeps until the first request
//!      comes in.
//!   2. `tokio::time::sleep(window).await` — opens the 250 ms window;
//!      every additional request inside it just joins the open batch
//!      without re-arming the sleep.
//!   3. Takes the batch. Sends it as ONE [`ReloadBatch`] to the signal
//!      loop, carrying the LAST peer uid observed in the window and
//!      every request's answer channel. The signal loop answers them
//!      all with the outcome of the reload it ran.
//!   4. Emits `RULE_RELOAD_BATCHED` (a frozen string) at
//!      `tracing::info!` with the batched count.
//!
//! ## SIGHUP path stays direct
//!
//! Signal-driven reloads bypass the coalescer entirely (the start.rs
//! signal_loop runs them itself and answers nobody). The coalescer only
//! debounces IPC-triggered reloads — operator-driven external signals
//! preserve their immediate-rebuild semantics, and the coalescer's
//! single-batch-at-a-time worker can't lock out a fresh signal.
//!
//! ## Threading guarantees
//!
//! - The open batch lives behind one `std::sync::Mutex`, contended
//!   only on request submission and worker drain; no section under it
//!   awaits. The uid and the answer channels change together under it,
//!   so a request lands wholly in one batch.
//! - The worker's liveness is read and cleared under the same lock, and
//!   the worker's exit answers the open batch with `Undelivered`. A
//!   request is therefore either refused or answered, never left waiting
//!   in a batch no worker will drain.
//! - The `Notify` is bounded — multiple notifications before a
//!   `notified()` await coalesce into one. That's the property we
//!   want: 100 in-flight requests all signal the same "wake up"
//!   pattern; the worker sees one wake, sleeps 250 ms, then drains.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, Notify};

/// Operator-facing reload-batch summary, byte-for-byte pinned by
/// `tests/frozen_strings_s43.rs`.
pub const RULE_RELOAD_BATCHED: &str = "{n} rule changes batched in this reload window.";

/// Substitute `{n}` into [`RULE_RELOAD_BATCHED`].
pub fn format_rule_reload_batched(n: u64) -> String {
    RULE_RELOAD_BATCHED.replace("{n}", &n.to_string())
}

/// Default debounce window — small enough to feel instant to the
/// operator, big enough to swallow a script firing rapid-fire CLI
/// writes.
pub const DEFAULT_WINDOW: Duration = Duration::from_millis(250);

/// Longest wait for the outcome of a reload a caller asked for. A reload
/// that downloads lists can run for minutes; past this bound the caller
/// is told it is still running. Kept under systemd's 45 s start timeout
/// with the CLI's connect, write and read margins added.
pub const RELOAD_OUTCOME_TIMEOUT: Duration = Duration::from_secs(25);

/// The outcome one reload gives every request it served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReloadReply {
    /// The new config is live.
    Applied,
    /// The new config is live, and the API listener still serves nothing,
    /// so no old listener config stayed behind; the retry takes the new one.
    /// Or the new config is live and a restart is still due: the note that
    /// Nodes stays off until a restart travels here too.
    /// The text is the one in the audit record.
    AppliedWithoutApi(String),
    /// The reload refused the config, or applied it without a listener
    /// change; the text is the one in the audit record.
    Rejected(String),
    /// The reload never ran: the signal loop is gone.
    Undelivered,
}

/// The requests one reload serves: the uid for its audit record and the
/// answer channel of every caller that waits for the outcome.
#[derive(Debug, Default)]
pub struct ReloadBatch {
    pub peer_uid: Option<u32>,
    replies: Vec<oneshot::Sender<ReloadReply>>,
}

impl ReloadBatch {
    /// A reload nobody waits for.
    pub fn unanswered(peer_uid: Option<u32>) -> Self {
        Self {
            peer_uid,
            replies: Vec::new(),
        }
    }

    /// A reload one caller waits for, and the channel its answer comes on.
    pub fn single(peer_uid: Option<u32>) -> (Self, oneshot::Receiver<ReloadReply>) {
        let (reply_tx, reply_rx) = oneshot::channel();
        let batch = Self {
            peer_uid,
            replies: vec![reply_tx],
        };
        (batch, reply_rx)
    }

    /// Give `reply` to every waiting caller. One that stopped waiting is
    /// skipped.
    pub fn answer(self, reply: ReloadReply) {
        for waiter in self.replies {
            let _ = waiter.send(reply.clone());
        }
    }
}

/// Wait for the answer to one reload request. `None` means the outcome is
/// unknown: the wait ran out, or the reload ended without an answer.
pub async fn await_reply(reply: oneshot::Receiver<ReloadReply>) -> Option<ReloadReply> {
    tokio::time::timeout(RELOAD_OUTCOME_TIMEOUT, reply)
        .await
        .ok()?
        .ok()
}

/// Coalesces IPC-triggered reload requests within a debounce window.
/// See module docs for the wire-shape and acceptance.
pub struct ReloadCoalescer {
    /// The batch the next drain sends: one answer channel per `request()`
    /// since the last drain, and the last peer uid passed to it. `None`
    /// as uid means SIGHUP-equivalent (no audit-trail uid).
    open: std::sync::Mutex<ReloadBatch>,
    /// Wakes the worker. Multiple `notify_one()` calls before the
    /// first `notified()` await collapse — that's by design.
    notify: Notify,
    /// Underlying mpsc into the start.rs reload loop. The coalescer
    /// is the only writer of answered IPC reloads; SIGHUP never goes
    /// through it.
    reload_tx: mpsc::Sender<ReloadBatch>,
    /// Debounce window. Defaults to [`DEFAULT_WINDOW`]; tests inject
    /// shorter values via [`Self::with_window`].
    window: Duration,
    /// Cleared when the worker loop leaves, however it leaves.
    /// [`Self::request`] refuses once this is false: a reload queued
    /// into a worker that will never service it must reach the operator
    /// as an error, not as the success they would otherwise believe.
    ///
    /// Read and cleared only under the `open` lock, so no request joins
    /// the batch after the exit drained it.
    ///
    /// Set on exit only — never on "the worker looks slow". `reload_tx`
    /// has capacity 1, so the worker legitimately blocks in `send` for
    /// the length of a rebuild, and a liveness signal that fired on that
    /// would refuse valid reloads on every busy daemon.
    worker_alive: AtomicBool,
}

impl ReloadCoalescer {
    /// Build a coalescer wrapping `reload_tx`. The worker task is
    /// spawned separately via [`Self::spawn_worker`] so callers can
    /// arrange `tokio::spawn` ordering with the rest of daemon boot.
    pub fn new(reload_tx: mpsc::Sender<ReloadBatch>) -> Self {
        Self::with_window(reload_tx, DEFAULT_WINDOW)
    }

    /// Test-friendly constructor — accepts a custom debounce window.
    pub fn with_window(reload_tx: mpsc::Sender<ReloadBatch>, window: Duration) -> Self {
        Self {
            open: std::sync::Mutex::new(ReloadBatch::default()),
            notify: Notify::new(),
            reload_tx,
            window,
            worker_alive: AtomicBool::new(true),
        }
    }

    /// Submit a reload request to the coalescer. Returns the channel
    /// that carries the outcome of the reload serving this request;
    /// read it through [`await_reply`].
    ///
    /// `None` means the worker has exited and nothing will service the
    /// request. The caller must surface that as a failure — queueing
    /// into a dead worker is indistinguishable, from the operator's
    /// side, from a reload that worked.
    pub async fn request(&self, peer_uid: Option<u32>) -> Option<oneshot::Receiver<ReloadReply>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        {
            let mut open = self.lock_open();
            if !self.worker_alive.load(Ordering::Acquire) {
                return None;
            }
            open.peer_uid = peer_uid;
            open.replies.push(reply_tx);
        }
        self.notify.notify_one();
        Some(reply_rx)
    }

    /// The open batch. No section under the lock can panic midway, so a
    /// poisoned lock still holds a whole batch.
    fn lock_open(&self) -> std::sync::MutexGuard<'_, ReloadBatch> {
        self.open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Spawn the worker task that drives the debounce window.
    ///
    /// The returned `JoinHandle` is not retained by the daemon: the
    /// worker exits on its own when the underlying mpsc closes at
    /// shutdown, and liveness is reported through [`Self::request`]
    /// rather than by joining the task. Dropping the handle does not
    /// abort the task.
    pub fn spawn_worker(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let _alive = WorkerAliveGuard(self.clone());
            self.run_worker_loop().await;
        })
    }

    /// Worker loop body. Public for tests that drive the window
    /// directly without `tokio::spawn`.
    pub async fn run_worker_loop(&self) {
        loop {
            // Sleep until the first request lands.
            self.notify.notified().await;

            // Open the debounce window. Every additional request
            // arriving inside this sleep just joins the open batch —
            // no re-arm needed.
            tokio::time::sleep(self.window).await;

            // Drain.
            let batch = std::mem::take(&mut *self.lock_open());
            let count = batch.replies.len() as u64;
            if count == 0 {
                // A request that landed after the previous drain took
                // its batch still woke the worker. Loop back to wait
                // for a fresh request.
                continue;
            }

            tracing::info!(
                target: "audit",
                count,
                "{}",
                format_rule_reload_batched(count)
            );

            // Forward to the shared reload mpsc. If the channel is
            // closed (daemon shutting down), the batch comes back and its
            // callers learn that no reload will run.
            if let Err(mpsc::error::SendError(batch)) = self.reload_tx.send(batch).await {
                batch.answer(ReloadReply::Undelivered);
                tracing::warn!(
                    "reload coalescer: underlying reload channel closed, worker exiting"
                );
                return;
            }
        }
    }
}

/// Clears the alive flag however the worker loop leaves — a clean
/// `return` or a panic unwind. A flag cleared only on the `return` path
/// would leave a panicked worker advertising itself as live, which is
/// the case nobody observes: the task's `JoinHandle` is dropped, so the
/// panic reaches no one. It also answers the requests that joined after
/// the last drain: no reload will run for them.
struct WorkerAliveGuard(Arc<ReloadCoalescer>);

impl Drop for WorkerAliveGuard {
    fn drop(&mut self) {
        let stranded = {
            let mut open = self.0.lock_open();
            self.0.worker_alive.store(false, Ordering::Release);
            std::mem::take(&mut *open)
        };
        stranded.answer(ReloadReply::Undelivered);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 100 sequential requests fired as fast as they can be issued
    /// must complete within `≤ 2 × window`, with the underlying
    /// reload channel receiving ≤ 8 batched messages. We pick a small
    /// window (50 ms here, instead of the 250 ms prod default) to
    /// keep test runtime tight; the coalescing math is proportional
    /// to window size.
    #[tokio::test]
    async fn one_hundred_requests_coalesce_into_at_most_eight_rebuilds() {
        let (tx, mut rx) = mpsc::channel::<ReloadBatch>(16);
        let window = Duration::from_millis(50);
        let coalescer = Arc::new(ReloadCoalescer::with_window(tx, window));

        // Spawn the worker.
        let _handle = coalescer.clone().spawn_worker();

        let start = std::time::Instant::now();
        for _ in 0..100 {
            let _ = coalescer.request(Some(1000)).await;
        }
        let submit_elapsed = start.elapsed();
        assert!(
            submit_elapsed < window,
            "request submission must be near-instant (<{window:?}), got {submit_elapsed:?}"
        );

        // Wait long enough that any in-flight batch has flushed.
        tokio::time::sleep(window * 4).await;

        // Drain everything the channel has received so far.
        let mut received = 0usize;
        while let Ok(_msg) = rx.try_recv() {
            received += 1;
        }
        assert!(
            received >= 1,
            "at least one reload must fire after 100 requests"
        );
        assert!(
            received <= 8,
            "100 requests must coalesce into ≤ 8 rebuilds (got {received})"
        );
    }

    #[tokio::test]
    async fn single_request_fires_one_reload_after_window() {
        let (tx, mut rx) = mpsc::channel::<ReloadBatch>(4);
        let window = Duration::from_millis(40);
        let coalescer = Arc::new(ReloadCoalescer::with_window(tx, window));
        let _handle = coalescer.clone().spawn_worker();

        let _ = coalescer.request(Some(1234)).await;

        // Within the window: nothing yet.
        tokio::time::sleep(window / 2).await;
        assert!(
            rx.try_recv().is_err(),
            "reload must NOT fire before the window closes"
        );

        // After the window: exactly one reload, with the submitted uid.
        tokio::time::sleep(window).await;
        let received = rx.try_recv().expect("one reload should have landed by now");
        assert_eq!(received.peer_uid, Some(1234));

        assert!(
            rx.try_recv().is_err(),
            "no extra reload should fire from a single request"
        );
    }

    #[tokio::test]
    async fn coalescer_carries_last_peer_uid_across_batch() {
        let (tx, mut rx) = mpsc::channel::<ReloadBatch>(4);
        let window = Duration::from_millis(40);
        let coalescer = Arc::new(ReloadCoalescer::with_window(tx, window));
        let _handle = coalescer.clone().spawn_worker();

        let _ = coalescer.request(Some(100)).await;
        let _ = coalescer.request(Some(200)).await;
        let _ = coalescer.request(Some(999)).await;

        tokio::time::sleep(window * 3).await;
        let received = rx.try_recv().unwrap();
        assert_eq!(
            received.peer_uid,
            Some(999),
            "last peer_uid in the batch must be forwarded"
        );
    }

    #[test]
    fn rule_reload_batched_const_is_pinned() {
        // Pinned here so unintentional rewording surfaces during review.
        assert_eq!(
            RULE_RELOAD_BATCHED,
            "{n} rule changes batched in this reload window."
        );
    }

    #[test]
    fn rule_reload_batched_format_helper_substitutes() {
        assert_eq!(
            format_rule_reload_batched(7),
            "7 rule changes batched in this reload window."
        );
    }

    /// Every caller in a batch reads the outcome of the one reload that
    /// served it, not a success of its own.
    #[tokio::test]
    async fn every_request_in_a_batch_reads_the_batch_outcome() {
        let (tx, mut rx) = mpsc::channel::<ReloadBatch>(4);
        let window = Duration::from_millis(40);
        let coalescer = Arc::new(ReloadCoalescer::with_window(tx, window));
        let _handle = coalescer.clone().spawn_worker();

        let mut replies = Vec::new();
        for uid in 0..5 {
            replies.push(coalescer.request(Some(uid)).await.unwrap());
        }
        let batch = rx.recv().await.expect("one batch for the window");
        assert_eq!(batch.replies.len(), 5);
        assert_eq!(batch.peer_uid, Some(4));
        batch.answer(ReloadReply::Rejected("restart required".into()));
        for reply in replies {
            assert_eq!(
                await_reply(reply).await,
                Some(ReloadReply::Rejected("restart required".into()))
            );
        }
        assert!(rx.try_recv().is_err(), "five requests, one reload");
    }

    /// A worker that has exited must refuse further requests, and the
    /// request that found it dying must hear that no reload ran. Without
    /// this the operator is told the reload worked against a daemon that
    /// will never reload again, and has no way to notice.
    #[tokio::test]
    async fn a_dead_worker_answers_undelivered_then_refuses() {
        let (tx, rx) = mpsc::channel::<ReloadBatch>(1);
        let window = Duration::from_millis(20);
        let coalescer = Arc::new(ReloadCoalescer::with_window(tx, window));
        let _handle = coalescer.clone().spawn_worker();

        // Dropping the receiver is the only thing that makes the
        // worker's send fail, which is the one route out of its loop.
        drop(rx);

        // The flag is still set until the worker wakes, sleeps the
        // window and fails its send, so this first request is accepted
        // and answered by that failed send.
        let reply = coalescer
            .request(Some(1))
            .await
            .expect("a live worker must still accept the request that kills it");
        assert_eq!(await_reply(reply).await, Some(ReloadReply::Undelivered));

        assert!(
            coalescer.request(Some(1)).await.is_none(),
            "a request into an exited worker must be refused, not queued"
        );
    }

    /// A request that joins after the last drain, while the worker is
    /// blocked in its send, reads `Undelivered` at once when the worker
    /// exits, not unknown after the full wait.
    #[tokio::test(start_paused = true)]
    async fn a_request_left_when_the_worker_exits_reads_undelivered() {
        let (tx, rx) = mpsc::channel::<ReloadBatch>(1);
        let window = Duration::from_millis(20);
        let coalescer = Arc::new(ReloadCoalescer::with_window(tx, window));
        let handle = coalescer.clone().spawn_worker();

        // The first batch fills the channel; the second blocks the worker
        // in its send.
        let _first = coalescer.request(None).await.expect("live worker");
        tokio::time::sleep(window * 2).await;
        let blocked = coalescer.request(None).await.expect("live worker");
        tokio::time::sleep(window * 2).await;
        let stranded = coalescer.request(None).await.expect("live worker");

        drop(rx);
        handle.await.expect("the worker leaves without a panic");

        assert_eq!(await_reply(blocked).await, Some(ReloadReply::Undelivered));
        assert_eq!(await_reply(stranded).await, Some(ReloadReply::Undelivered));
        assert!(coalescer.request(None).await.is_none());
    }

    /// An unanswered request reads as unknown once the wait runs out, and
    /// so does one whose reload ended without an answer.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_request_reads_as_unknown() {
        let (held, reply) = oneshot::channel::<ReloadReply>();
        assert_eq!(await_reply(reply).await, None);
        drop(held);
        let (dropped, reply) = oneshot::channel::<ReloadReply>();
        drop(dropped);
        assert_eq!(await_reply(reply).await, None);
    }
}

//! What one agent credential may send: plan sizes, plan counts, applies per
//! hour, and cache flushes and list refreshes per minute.
//!
//! The windows live in daemon memory. A reload that keeps a credential keeps
//! its windows; a reload that removes it drops them, so the same id added
//! back starts a new hour. A restart clears them all. Each call takes the
//! current `Instant` from its caller, so the tests move time without
//! sleeping.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::operator_rules::TransportLimits;

/// Plans as large as REST takes; pages as small as IPC's, because a model
/// reads every tool result.
pub const MCP_LIMITS: TransportLimits = TransportLimits {
    max_operations: 256,
    // Fits the read tools' per-copy cap; the assert below pins it.
    max_response_bytes: 8 * 1024,
    // Base64 grows a chunk by a third, and the chunk must still fit the
    // response above.
    max_export_bytes: 5 * 1024,
    ..TransportLimits::IPC
};
const _: () = assert!(MCP_LIMITS.max_response_bytes < crate::mcp::tools::cap::MAX_COPY_BYTES);
/// Plans one credential may hold before it applies one.
pub const MAX_UNAPPLIED_PER_CREDENTIAL: usize = 8;
/// Tier-2 plans one credential may have waiting for the operator.
pub const MAX_PENDING_PER_CREDENTIAL: usize = 5;
/// Applies per hour for a credential that sets no `applies_per_hour`.
pub const DEFAULT_APPLIES_PER_HOUR: u32 = 30;
/// The top of `applies_per_hour`. The credential loader skips an entry
/// outside 1-600; the clamp here is the second line behind it.
const MAX_APPLIES_PER_HOUR: u32 = 600;

const HOUR: Duration = Duration::from_secs(60 * 60);
const MINUTE: Duration = Duration::from_secs(60);

/// The slot a counted call took, given back if the engine finds the call
/// was a replay.
#[derive(Debug)]
pub struct Ticket {
    credential_id: String,
    at: Instant,
}

/// Why a limited call was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitHit {
    /// The last hour holds `limit` counted calls or more; a slot frees
    /// after `wait`. `first_in_window` is true only for a refusal at least
    /// an hour after the last one it was true for, so an agent that stays
    /// at its limit raises one notice an hour instead of flushing the other
    /// notices out.
    Applies {
        limit: u32,
        wait: Duration,
        first_in_window: bool,
    },
    /// A cache flush or list refresh came within a minute of the last one of
    /// its kind. `first_in_window` is true only for a refusal at least an
    /// hour after the last one it was true for, like the apply limit's.
    Flush {
        wait: Duration,
        first_in_window: bool,
    },
    /// A panic elsewhere poisoned the counters. Refusing keeps the limit;
    /// letting the call through would lift it.
    Unavailable,
}

impl LimitHit {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Applies { .. } | Self::Flush { .. } => "rate_limited",
            Self::Unavailable => "limits_unavailable",
        }
    }

    /// The text for the agent, with `now` the wall clock at the refusal.
    pub fn message(self, now: OffsetDateTime) -> String {
        match self {
            // A resent change is refused here before the engine can see
            // it is a replay, so the agent is sent to the receipt instead.
            Self::Applies { limit, wait, .. } => format!(
                "This credential has used its {limit} {} for the last hour; a submission counts \
                 as one. The next one is free at {}, and calls before then are refused. To check \
                 a change you already sent, read its receipt with plan_status instead of sending \
                 it again.",
                if limit == 1 { "apply" } else { "applies" },
                free_at(now, wait)
            ),
            Self::Flush { wait, .. } => format!(
                "Cache flushes and list refreshes are each allowed once a minute. The next one of \
                 this kind is free at {}.",
                free_at(now, wait)
            ),
            Self::Unavailable => "Warden could not check this credential's limits, so it refused \
                                  the call. Try again later, and if this keeps happening, ask the \
                                  operator to check the Warden log."
                .to_owned(),
        }
    }
}

/// `now` plus `wait`, rounded up to the second so an agent that waits
/// until then finds the slot free.
fn free_at(now: OffsetDateTime, wait: Duration) -> String {
    let at = now.saturating_add(time::Duration::try_from(wait).unwrap_or(time::Duration::HOUR));
    let at = match at.nanosecond() {
        0 => at,
        nanos => at
            .saturating_sub(time::Duration::nanoseconds(i64::from(nanos)))
            .saturating_add(time::Duration::SECOND),
    };
    at.format(&Rfc3339)
        .unwrap_or_else(|_| "within the hour".to_owned())
}

/// The two actions that have a minute window. A tool and its confirmed twin
/// share the window of their kind, and the kinds count apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlushKind {
    Cache,
    Lists,
}

/// The windows of every credential that called recently.
#[derive(Debug, Default)]
pub struct Limits {
    applies: Mutex<HashMap<String, Window>>,
    flushes: Mutex<HashMap<(String, FlushKind), Flushed>>,
    /// When a refused flush or refresh last got its record, by credential,
    /// kind and refusal code.
    rejects: Mutex<HashMap<(String, FlushKind, String), Instant>>,
}

/// One credential's last flush or refresh of one kind.
#[derive(Debug)]
struct Flushed {
    at: Instant,
    /// When a refusal last reported `first_in_window`.
    notified_at: Option<Instant>,
}

/// One credential's counted calls in the last hour, oldest first.
#[derive(Debug, Default)]
struct Window {
    calls: VecDeque<Instant>,
    /// When a refusal last reported `first_in_window`.
    notified_at: Option<Instant>,
}

impl Limits {
    /// Counts one call to `apply`, `apply_confirmed` or `submit` against the
    /// credential's last hour, or refuses it when the hour is full.
    /// `applies_per_hour` is the credential's own limit. A call the tool
    /// refuses afterwards (mode, tier, plan budget) keeps its count, so a
    /// loop of refused calls reaches the limit too. An operator approval
    /// never comes here: it is the operator's act, not the agent's.
    pub fn take(
        &self,
        credential_id: &str,
        applies_per_hour: Option<u32>,
        now: Instant,
    ) -> Result<Ticket, LimitHit> {
        let limit = applies_per_hour
            .unwrap_or(DEFAULT_APPLIES_PER_HOUR)
            .clamp(1, MAX_APPLIES_PER_HOUR);
        let cap = limit as usize;
        let mut windows = self.applies.lock().map_err(|_| LimitHit::Unavailable)?;
        // Every call sweeps every window, so a quiet credential holds no
        // memory once its hour has passed.
        windows.retain(|_, window| {
            while window
                .calls
                .front()
                .is_some_and(|oldest| now.saturating_duration_since(*oldest) >= HOUR)
            {
                window.calls.pop_front();
            }
            // A notice under an hour old keeps its window, so the next
            // refusal does not raise a second one within the hour.
            !window.calls.is_empty()
                || window
                    .notified_at
                    .is_some_and(|at| now.saturating_duration_since(at) < HOUR)
        });
        let window = windows.entry(credential_id.to_owned()).or_default();
        // The cap-th newest call decides when a slot frees. After a reload
        // lowers the limit the window keeps every call, so raising it again
        // within the hour gives back no slot; a call is only stored below
        // the cap, so a window never holds more than the top limit.
        if let Some(binding) = window.calls.iter().rev().nth(cap.saturating_sub(1)) {
            // A refusal for a full hour is not stored: the window could only
            // hold it by dropping its oldest call, which would move the free
            // time this refusal names.
            let wait = HOUR.saturating_sub(now.saturating_duration_since(*binding));
            let first_in_window = window
                .notified_at
                .is_none_or(|at| now.saturating_duration_since(at) >= HOUR);
            if first_in_window {
                window.notified_at = Some(now);
            }
            return Err(LimitHit::Applies {
                limit,
                wait,
                first_in_window,
            });
        }
        window.calls.push_back(now);
        Ok(Ticket {
            credential_id: credential_id.to_owned(),
            at: now,
        })
    }

    /// Gives back the slot of a call the engine confirmed as a replay: the
    /// first send counted already.
    pub fn refund(&self, ticket: Ticket) {
        // A poisoned lock keeps the count: one refusal too many is the safe
        // side.
        let Ok(mut windows) = self.applies.lock() else {
            return;
        };
        // An emptied window stays for the next sweep, which keeps it while
        // its notice is under an hour old.
        if let Some(window) = windows.get_mut(&ticket.credential_id) {
            if let Some(index) = window.calls.iter().rposition(|taken| *taken == ticket.at) {
                window.calls.remove(index);
            }
        }
    }

    /// Allows one call of `kind` per minute per credential: a cache flush or
    /// a list refresh, by either tool of its pair. A refused call is not
    /// stored, so the free time its error names stays true.
    pub fn take_flush(
        &self,
        credential_id: &str,
        kind: FlushKind,
        now: Instant,
    ) -> Result<(), LimitHit> {
        let mut flushes = self.flushes.lock().map_err(|_| LimitHit::Unavailable)?;
        // A call that is over a minute old and raised no notice in the last
        // hour holds nothing.
        flushes.retain(|_, last| {
            now.saturating_duration_since(last.at) < MINUTE
                || last
                    .notified_at
                    .is_some_and(|at| now.saturating_duration_since(at) < HOUR)
        });
        match flushes.get_mut(&(credential_id.to_owned(), kind)) {
            Some(last) if now.saturating_duration_since(last.at) < MINUTE => {
                let first_in_window = last
                    .notified_at
                    .is_none_or(|at| now.saturating_duration_since(at) >= HOUR);
                if first_in_window {
                    last.notified_at = Some(now);
                }
                Err(LimitHit::Flush {
                    wait: MINUTE.saturating_sub(now.saturating_duration_since(last.at)),
                    first_in_window,
                })
            }
            Some(last) => {
                last.at = now;
                Ok(())
            }
            None => {
                let last = Flushed {
                    at: now,
                    notified_at: None,
                };
                flushes.insert((credential_id.to_owned(), kind), last);
                Ok(())
            }
        }
    }

    /// Whether the record of a refused flush or refresh is written: the
    /// first refusal with this code for this credential and kind in each
    /// minute gets one, so a loop of refused calls does not flood the audit
    /// log. The window starts at that record and a later refusal does not
    /// move it. The refusal itself is the caller's, whatever this says.
    pub fn note_reject(
        &self,
        credential_id: &str,
        kind: FlushKind,
        code: &str,
        now: Instant,
    ) -> bool {
        // Every change leaves the map whole, so a lock poisoned by a panic
        // elsewhere still guards a usable one.
        let mut rejects = self.rejects.lock().unwrap_or_else(PoisonError::into_inner);
        rejects.retain(|_, at| now.saturating_duration_since(*at) < MINUTE);
        match rejects.entry((credential_id.to_owned(), kind, code.to_owned())) {
            Entry::Occupied(_) => false,
            Entry::Vacant(slot) => {
                slot.insert(now);
                true
            }
        }
    }

    /// Drops the windows of a revoked credential.
    pub fn forget(&self, credential_id: &str) {
        if let Ok(mut windows) = self.applies.lock() {
            windows.remove(credential_id);
        }
        if let Ok(mut flushes) = self.flushes.lock() {
            flushes.retain(|(id, _), _| id != credential_id);
        }
        if let Ok(mut rejects) = self.rejects.lock() {
            rejects.retain(|(id, ..), _| id != credential_id);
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
    use time::macros::datetime;

    const AGENT: &str = "agentagent01";
    const OTHER: &str = "agentagent02";

    fn apply(limits: &Limits, id: &str, at: Instant) -> Result<Ticket, LimitHit> {
        limits.take(id, None, at)
    }

    fn held(limits: &Limits, id: &str) -> usize {
        limits
            .applies
            .lock()
            .unwrap()
            .get(id)
            .map_or(0, |window| window.calls.len())
    }

    #[test]
    fn refused_calls_fill_the_window() {
        let limits = Limits::default();
        let t0 = Instant::now();
        for _ in 0..30 {
            // The tool refuses each call for its mode or tier and keeps the
            // count.
            let _refused = apply(&limits, AGENT, t0).unwrap();
        }
        assert_eq!(held(&limits, AGENT), 30);
        assert!(matches!(
            apply(&limits, AGENT, t0),
            Err(LimitHit::Applies { limit: 30, .. })
        ));
    }

    #[test]
    fn a_confirmed_replay_leaves_the_count_unchanged() {
        let limits = Limits::default();
        let t0 = Instant::now();
        for _ in 0..29 {
            apply(&limits, AGENT, t0).unwrap();
        }
        let replay = apply(&limits, AGENT, t0).unwrap();
        limits.refund(replay);
        assert_eq!(held(&limits, AGENT), 29);
        apply(&limits, AGENT, t0).unwrap();
        assert!(apply(&limits, AGENT, t0).is_err());
    }

    #[test]
    fn the_31st_call_names_the_next_free_slot() {
        let limits = Limits::default();
        let t0 = Instant::now();
        for minute in 0..30 {
            apply(&limits, AGENT, t0 + MINUTE * minute).unwrap();
        }
        let hit = apply(&limits, AGENT, t0 + MINUTE * 30).unwrap_err();
        assert_eq!(
            hit,
            LimitHit::Applies {
                limit: 30,
                wait: MINUTE * 30,
                first_in_window: true,
            }
        );
        assert_eq!(hit.code(), "rate_limited");
        let text = hit.message(datetime!(2026-10-28 12:00:00 UTC));
        assert!(text.contains("free at 2026-10-28T12:30:00Z"), "{text}");
        assert!(text.contains("plan_status"), "{text}");
        assert_eq!(
            held(&limits, AGENT),
            30,
            "a refusal for a full hour is not stored"
        );
    }

    #[test]
    fn limit_texts_are_sentences() {
        let now = datetime!(2026-10-28 12:00:00 UTC);
        let one = LimitHit::Applies {
            limit: 1,
            wait: MINUTE,
            first_in_window: true,
        }
        .message(now);
        assert!(
            one.starts_with("This credential has used its 1 apply for the last hour"),
            "{one}"
        );
        for hit in [
            LimitHit::Applies {
                limit: 30,
                wait: MINUTE,
                first_in_window: false,
            },
            LimitHit::Flush {
                wait: MINUTE,
                first_in_window: true,
            },
            LimitHit::Unavailable,
        ] {
            let text = hit.message(now);
            assert!(text.starts_with(char::is_uppercase), "{text}");
            assert!(text.ends_with('.'), "{text}");
        }
    }

    #[test]
    fn the_free_time_rounds_up_to_the_second() {
        let hit = LimitHit::Applies {
            limit: 30,
            wait: Duration::from_millis(1_500),
            first_in_window: true,
        };
        let text = hit.message(datetime!(2026-10-28 12:00:00.7 UTC));
        assert!(text.contains("free at 2026-10-28T12:00:03Z"), "{text}");
    }

    #[test]
    fn a_slot_frees_one_hour_after_the_oldest_call() {
        let limits = Limits::default();
        let t0 = Instant::now();
        apply(&limits, AGENT, t0).unwrap();
        for _ in 1..30 {
            apply(&limits, AGENT, t0 + MINUTE).unwrap();
        }
        let just_before = t0 + HOUR - Duration::from_nanos(1);
        assert_eq!(
            apply(&limits, AGENT, just_before).unwrap_err(),
            LimitHit::Applies {
                limit: 30,
                wait: Duration::from_nanos(1),
                first_in_window: true,
            }
        );
        apply(&limits, AGENT, t0 + HOUR).unwrap();
        assert!(apply(&limits, AGENT, t0 + HOUR).is_err());
    }

    #[test]
    fn the_credential_override_sets_the_limit() {
        let limits = Limits::default();
        let t0 = Instant::now();
        limits.take(AGENT, Some(1), t0).unwrap();
        assert!(matches!(
            limits.take(AGENT, Some(1), t0),
            Err(LimitHit::Applies { limit: 1, .. })
        ));
        for _ in 0..600 {
            limits.take(OTHER, Some(600), t0).unwrap();
        }
        assert!(matches!(
            limits.take(OTHER, Some(600), t0),
            Err(LimitHit::Applies { limit: 600, .. })
        ));
        // Out of range is clamped: 0 to 1 and 601 to 600.
        assert!(matches!(
            limits.take(AGENT, Some(0), t0),
            Err(LimitHit::Applies { limit: 1, .. })
        ));
        assert!(matches!(
            limits.take(OTHER, Some(601), t0),
            Err(LimitHit::Applies { limit: 600, .. })
        ));
    }

    #[test]
    fn a_full_export_chunk_fits_one_response() {
        use base64::Engine as _;
        // The largest chunk `export` builds (operator_rules/service.rs:338-357):
        // a 64-byte list id, a hex SHA-256 revision, `max_export_bytes` of data.
        let chunk = crate::operator_rules::ExportChunk {
            contract_version: 1,
            id: "a".repeat(64),
            pack_revision: "f".repeat(64),
            offset: usize::MAX,
            total_bytes: usize::MAX,
            data_base64: base64::engine::general_purpose::STANDARD
                .encode(vec![0u8; MCP_LIMITS.max_export_bytes]),
            eof: false,
        };
        // `fits` (service.rs:2041) holds back 1 KiB of the response.
        let room = MCP_LIMITS.max_response_bytes - 1024;
        let size = serde_json::to_vec(&chunk).unwrap().len();
        assert!(size <= room, "{size} > {room}");
    }

    #[test]
    fn a_refund_after_forget_or_the_sweep_does_nothing() {
        let limits = Limits::default();
        let t0 = Instant::now();
        let forgotten = apply(&limits, AGENT, t0).unwrap();
        limits.forget(AGENT);
        limits.refund(forgotten);
        assert_eq!(held(&limits, AGENT), 0);
        let swept = apply(&limits, AGENT, t0).unwrap();
        apply(&limits, AGENT, t0 + MINUTE * 30).unwrap();
        // This call sweeps the one at t0 out of the hour.
        apply(&limits, AGENT, t0 + HOUR).unwrap();
        limits.refund(swept);
        assert_eq!(held(&limits, AGENT), 2);
    }

    #[test]
    fn a_refund_does_not_reset_the_hourly_notice() {
        let limits = Limits::default();
        let t0 = Instant::now();
        let second = Duration::from_secs(1);
        let first = |at| match limits.take(AGENT, Some(1), at) {
            Err(LimitHit::Applies {
                first_in_window, ..
            }) => first_in_window,
            other => panic!("{other:?}"),
        };
        limits.take(AGENT, Some(1), t0).unwrap();
        assert!(first(t0 + MINUTE * 59));
        // The refund empties the window, which still holds the notice.
        let replay = limits.take(AGENT, Some(1), t0 + HOUR + second).unwrap();
        limits.refund(replay);
        limits.take(AGENT, Some(1), t0 + HOUR + second * 2).unwrap();
        assert!(!first(t0 + HOUR + second * 3));
    }

    #[test]
    fn a_lowered_limit_keeps_every_count() {
        let limits = Limits::default();
        let t0 = Instant::now();
        for _ in 0..599 {
            limits.take(AGENT, Some(600), t0).unwrap();
        }
        limits.take(AGENT, Some(600), t0 + MINUTE * 10).unwrap();
        // With a limit of 1 the slot frees an hour after the newest call.
        assert_eq!(
            limits.take(AGENT, Some(1), t0 + MINUTE * 20).unwrap_err(),
            LimitHit::Applies {
                limit: 1,
                wait: MINUTE * 50,
                first_in_window: true,
            }
        );
        // Back at 600 within the hour, the earlier calls still count.
        assert_eq!(
            limits.take(AGENT, Some(600), t0 + MINUTE * 20).unwrap_err(),
            LimitHit::Applies {
                limit: 600,
                wait: MINUTE * 40,
                first_in_window: false,
            }
        );
        assert_eq!(held(&limits, AGENT), 600);
    }

    #[test]
    fn a_full_window_reports_first_once_an_hour() {
        let limits = Limits::default();
        let t0 = Instant::now();
        limits.take(AGENT, Some(2), t0).unwrap();
        limits.take(AGENT, Some(2), t0 + MINUTE).unwrap();
        let first = |at| match limits.take(AGENT, Some(2), at) {
            Err(LimitHit::Applies {
                first_in_window, ..
            }) => first_in_window,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            [
                first(t0 + MINUTE * 2),
                first(t0 + MINUTE * 3),
                first(t0 + MINUTE * 4)
            ],
            [true, false, false]
        );
        // The oldest call leaves the hour and the slot fills again, still
        // within the hour of the first notice.
        limits.take(AGENT, Some(2), t0 + HOUR).unwrap();
        assert!(!first(t0 + HOUR));
        // One hour after the first notice the next refusal is first again.
        limits.take(AGENT, Some(2), t0 + HOUR + MINUTE * 2).unwrap();
        assert!(first(t0 + HOUR + MINUTE * 2));
        assert!(!first(t0 + HOUR + MINUTE * 2));
    }

    #[test]
    fn an_emptied_window_keeps_its_notice_for_the_hour() {
        let limits = Limits::default();
        let t0 = Instant::now();
        let second = Duration::from_secs(1);
        let first = |at| match limits.take(AGENT, Some(1), at) {
            Err(LimitHit::Applies {
                first_in_window, ..
            }) => first_in_window,
            other => panic!("{other:?}"),
        };
        limits.take(AGENT, Some(1), t0).unwrap();
        assert!(first(t0 + MINUTE * 59));
        // The call at t0 leaves the hour and empties the window.
        limits.take(AGENT, Some(1), t0 + HOUR + second).unwrap();
        assert!(!first(t0 + HOUR + second * 2));
        // An hour after the notice, once the last call leaves, it is first again.
        limits.take(AGENT, Some(1), t0 + HOUR * 2 + second).unwrap();
        assert!(first(t0 + HOUR * 2 + second * 2));
    }

    #[test]
    fn two_credentials_do_not_share_a_window() {
        let limits = Limits::default();
        let t0 = Instant::now();
        for _ in 0..30 {
            apply(&limits, AGENT, t0).unwrap();
        }
        assert!(apply(&limits, AGENT, t0).is_err());
        apply(&limits, OTHER, t0).unwrap();
        assert_eq!(held(&limits, OTHER), 1);
    }

    #[test]
    fn a_quiet_or_revoked_credential_holds_no_window() {
        let limits = Limits::default();
        let t0 = Instant::now();
        apply(&limits, AGENT, t0).unwrap();
        apply(&limits, OTHER, t0).unwrap();
        limits.take_flush(OTHER, FlushKind::Cache, t0).unwrap();
        limits.take_flush(OTHER, FlushKind::Lists, t0).unwrap();
        limits.forget(OTHER);
        assert_eq!(held(&limits, OTHER), 0);
        limits.take_flush(OTHER, FlushKind::Cache, t0).unwrap();
        limits.take_flush(OTHER, FlushKind::Lists, t0).unwrap();
        apply(&limits, OTHER, t0 + HOUR).unwrap();
        let windows = limits.applies.lock().unwrap();
        assert!(!windows.contains_key(AGENT), "an empty window is dropped");
    }

    #[test]
    fn the_flush_limiter_allows_one_call_a_minute_per_kind() {
        let limits = Limits::default();
        let t0 = Instant::now();
        let at = |seconds| t0 + Duration::from_secs(seconds);
        limits.take_flush(AGENT, FlushKind::Cache, t0).unwrap();
        let hit = limits
            .take_flush(AGENT, FlushKind::Cache, at(59))
            .unwrap_err();
        assert_eq!(
            hit,
            LimitHit::Flush {
                wait: Duration::from_secs(1),
                first_in_window: true,
            }
        );
        assert_eq!(hit.code(), "rate_limited");
        assert!(hit
            .message(datetime!(2026-10-28 12:00:00 UTC))
            .contains("free at 2026-10-28T12:00:01Z"));
        // A refusal is not stored: the call at 60 s is free, and 59 s after
        // it is not.
        limits.take_flush(AGENT, FlushKind::Cache, at(60)).unwrap();
        assert!(limits.take_flush(AGENT, FlushKind::Cache, at(119)).is_err());
        // The other kind, and another credential, count apart.
        limits.take_flush(AGENT, FlushKind::Lists, at(61)).unwrap();
        assert!(limits.take_flush(AGENT, FlushKind::Lists, at(62)).is_err());
        limits.take_flush(OTHER, FlushKind::Cache, t0).unwrap();
        // The flush limiter and the apply window count apart.
        assert_eq!(held(&limits, AGENT), 0);
    }

    #[test]
    fn a_flush_hit_reports_first_once_an_hour() {
        let limits = Limits::default();
        let t0 = Instant::now();
        let first = |at| match limits.take_flush(AGENT, FlushKind::Lists, at) {
            Err(LimitHit::Flush {
                first_in_window, ..
            }) => first_in_window,
            other => panic!("{other:?}"),
        };
        limits.take_flush(AGENT, FlushKind::Lists, t0).unwrap();
        let second = Duration::from_secs(1);
        assert_eq!([first(t0 + second), first(t0 + second * 2)], [true, false]);
        // A new minute window within the hour of the notice stays quiet.
        for minute in 1..59 {
            let at = t0 + MINUTE * minute;
            limits.take_flush(AGENT, FlushKind::Lists, at).unwrap();
            assert!(!first(at + second), "minute {minute}");
        }
        // An hour after the notice the next refusal reports again.
        let at = t0 + HOUR + second * 2;
        limits.take_flush(AGENT, FlushKind::Lists, at).unwrap();
        assert!(first(at + second));
    }

    #[test]
    fn a_quiet_flush_window_holds_no_memory() {
        let limits = Limits::default();
        let t0 = Instant::now();
        limits.take_flush(AGENT, FlushKind::Cache, t0).unwrap();
        // A call after the minute sweeps the entry of the credential that
        // went quiet.
        limits
            .take_flush(OTHER, FlushKind::Cache, t0 + MINUTE)
            .unwrap();
        let flushes = limits.flushes.lock().unwrap();
        assert_eq!(flushes.len(), 1, "{flushes:?}");
    }

    #[test]
    fn a_refusal_gets_one_record_a_minute_per_credential_kind_and_code() {
        let limits = Limits::default();
        let t0 = Instant::now();
        let note = |id, kind, code, at| limits.note_reject(id, kind, code, at);
        let bad = "invalid_argument";
        assert!(note(AGENT, FlushKind::Cache, bad, t0));
        // The window starts at the record: later refusals do not move it.
        for second in 1..60 {
            let at = t0 + Duration::from_secs(second);
            assert!(!note(AGENT, FlushKind::Cache, bad, at), "{second} s");
        }
        // Another code, kind or credential has a window of its own.
        assert!(note(AGENT, FlushKind::Cache, "level_changed", t0));
        assert!(note(AGENT, FlushKind::Lists, bad, t0));
        assert!(note(OTHER, FlushKind::Cache, bad, t0));
        // A minute after the record the next refusal gets one again.
        assert!(note(AGENT, FlushKind::Cache, bad, t0 + MINUTE));
        assert!(!note(AGENT, FlushKind::Cache, bad, t0 + MINUTE));
        // A quiet window holds nothing, and forget drops a credential's.
        assert!(note(AGENT, FlushKind::Lists, bad, t0 + MINUTE * 3));
        assert_eq!(limits.rejects.lock().unwrap().len(), 1);
        limits.forget(AGENT);
        assert!(note(AGENT, FlushKind::Lists, bad, t0 + MINUTE * 3));
    }
}

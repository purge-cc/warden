//! Recent agent events for the operator, read by the TUI and the CLI.
//!
//! A notice carries fixed text only. Domain, device and list names come
//! from the network and may hold instructions aimed at whoever reads them,
//! so none of them goes into a notice.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use time::OffsetDateTime;

/// Notices kept; a push past it drops the oldest.
const CAPACITY: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    LimitHit,
    FlushLimitHit,
    AutonomousApply,
    PendingSubmitted,
    PendingExpired,
    PendingRejected,
}

impl NoticeKind {
    /// The notice's text. It is fixed per kind, so no name read from the
    /// network can reach it.
    pub const fn text(self) -> &'static str {
        match self {
            Self::LimitHit => "Reached its hourly apply limit.",
            Self::FlushLimitHit => {
                "Reached its limit of one cache flush or one list refresh a minute."
            }
            Self::AutonomousApply => "Applied a change on its own.",
            Self::PendingSubmitted => "Submitted a plan for approval.",
            Self::PendingExpired => "A pending plan expired without approval.",
            Self::PendingRejected => "A pending plan was rejected.",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// Counts up from 1 for the life of the daemon, so a reader can ask
    /// for what came after the last notice it saw.
    pub seq: u64,
    pub at: OffsetDateTime,
    pub credential_id: String,
    pub credential_name: String,
    pub kind: NoticeKind,
}

/// The last 64 notices.
#[derive(Debug, Default)]
pub struct Notices {
    ring: Mutex<Ring>,
}

#[derive(Debug, Default)]
struct Ring {
    notices: VecDeque<Notice>,
    last_seq: u64,
}

impl Notices {
    pub fn push(&self, credential_id: &str, credential_name: &str, kind: NoticeKind) {
        // Every push leaves the ring whole, so a lock poisoned by a panic
        // elsewhere still guards a usable one.
        let mut ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        ring.last_seq += 1;
        let seq = ring.last_seq;
        if ring.notices.len() >= CAPACITY {
            ring.notices.pop_front();
        }
        ring.notices.push_back(Notice {
            seq,
            at: OffsetDateTime::now_utc(),
            credential_id: credential_id.to_owned(),
            credential_name: credential_name.to_owned(),
            kind,
        });
    }

    /// The notices after `seq`, newest first; `after(0)` returns them all.
    pub fn after(&self, seq: u64) -> Vec<Notice> {
        let ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        ring.notices
            .iter()
            .rev()
            .take_while(|notice| notice.seq > seq)
            .cloned()
            .collect()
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

    fn push(notices: &Notices, count: usize) {
        for _ in 0..count {
            notices.push("agentagent01", "helper", NoticeKind::AutonomousApply);
        }
    }

    fn seqs(notices: &[Notice]) -> Vec<u64> {
        notices.iter().map(|notice| notice.seq).collect()
    }

    #[test]
    fn the_65th_push_drops_the_first() {
        let notices = Notices::default();
        push(&notices, 64);
        assert_eq!(notices.after(0).len(), 64);
        push(&notices, 1);
        let kept = notices.after(0);
        assert_eq!(kept.len(), 64);
        assert_eq!(kept.first().unwrap().seq, 65);
        assert_eq!(kept.last().unwrap().seq, 2);
    }

    #[test]
    fn a_read_returns_newest_first() {
        let notices = Notices::default();
        notices.push("agentagent01", "helper", NoticeKind::LimitHit);
        notices.push("agentagent02", "planner", NoticeKind::PendingSubmitted);
        notices.push("agentagent02", "planner", NoticeKind::PendingRejected);
        let read = notices.after(0);
        assert_eq!(seqs(&read), [3, 2, 1]);
        let kinds: Vec<_> = read.iter().map(|notice| notice.kind).collect();
        assert_eq!(
            kinds,
            [
                NoticeKind::PendingRejected,
                NoticeKind::PendingSubmitted,
                NoticeKind::LimitHit
            ]
        );
        assert_eq!(read[2].credential_name, "helper");
        assert_eq!(read[2].kind.text(), "Reached its hourly apply limit.");
    }

    #[test]
    fn a_reader_misses_nothing_between_two_reads() {
        let notices = Notices::default();
        push(&notices, 5);
        let seen = notices.after(0).first().unwrap().seq;
        assert!(notices.after(seen).is_empty());
        push(&notices, 3);
        assert_eq!(seqs(&notices.after(seen)), [8, 7, 6]);
        // The ring turns over in between, and still drops nothing the
        // reader has not seen.
        push(&notices, 57);
        let next = notices.after(seen);
        assert_eq!(next.len(), 60);
        assert_eq!(seqs(&next), (6..=65).rev().collect::<Vec<_>>());
    }
}

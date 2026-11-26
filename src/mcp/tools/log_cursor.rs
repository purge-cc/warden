//! Cursors for the read tools whose resume point the agent must not see:
//! the query log's holds an absolute file path, the journal's the actor and
//! payload hash of an entry. The agent gets a random id that stands for the
//! resume point, bound to the credential it was issued to; the query log
//! binds its window and filter too.

use std::collections::VecDeque;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use rand_core::RngCore;

use crate::tracking::query_log::QueryLogCursor;

/// A cursor is valid while its age is under this.
pub const LIFETIME: Duration = Duration::from_secs(10 * 60);
/// Cursors one credential holds at once; one more evicts its oldest.
const PER_CREDENTIAL: usize = 16;
/// Cursors held in total; one more evicts the oldest overall.
const TOTAL: usize = 256;
/// 16 random bytes, sent as lowercase hex.
pub const ID_LEN: usize = 32;

/// The query-log filter a cursor was issued for. The tool validates the
/// domain before it reaches here.
#[derive(Debug, Clone, PartialEq)]
pub struct LogFilter {
    /// The window the first page asked for, so a later page that names
    /// another can be refused.
    pub minutes: u32,
    pub client_ip: Option<IpAddr>,
    pub domain: Option<String>,
    pub blocked_only: bool,
}

/// Why a cursor was refused. Another credential's cursor is `Unknown`, so a
/// caller cannot tell it from an id that was never issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorError {
    /// Never issued, already taken, evicted, malformed, held by another
    /// credential, or pruned after it expired.
    Unknown,
    /// Taken by its owner at 10 minutes or later, before a prune removed it.
    Expired,
}

impl fmt::Display for CursorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "unknown cursor: start a new search",
            Self::Expired => "the cursor has expired: start a new search",
        })
    }
}

#[derive(Clone)]
struct Entry<T> {
    id: String,
    credential_id: String,
    issued: Instant,
    value: T,
}

impl<T> Entry<T> {
    fn live(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.issued) < LIFETIME
    }
}

/// The cursors of every credential, oldest first. No method awaits, so the
/// lock is never held across an await.
pub struct Cursors<T> {
    held: Mutex<VecDeque<Entry<T>>>,
}

/// The query-log cursors: the start of the first page's window, its filter
/// and the daemon's cursor.
pub type LogCursors = Cursors<(i64, LogFilter, QueryLogCursor)>;

impl<T> Default for Cursors<T> {
    fn default() -> Self {
        Self {
            held: Mutex::default(),
        }
    }
}

impl<T: Clone> Cursors<T> {
    /// Keep `value` for the next page and return the id that stands for it.
    pub fn issue(&self, credential_id: &str, value: T, now: Instant) -> String {
        let mut buf = [0u8; ID_LEN / 2];
        rand_core::OsRng.fill_bytes(&mut buf);
        let id = hex::encode(buf);
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.retain(|entry| entry.live(now));
        let own = held
            .iter()
            .filter(|entry| entry.credential_id == credential_id)
            .count();
        if own >= PER_CREDENTIAL {
            if let Some(oldest) = held
                .iter()
                .position(|entry| entry.credential_id == credential_id)
            {
                held.remove(oldest);
            }
        } else if held.len() >= TOTAL {
            held.pop_front();
        }
        held.push_back(Entry {
            id: id.clone(),
            credential_id: credential_id.to_owned(),
            issued: now,
            value,
        });
        id
    }

    /// The cursor bound to `id`. A cursor is used once: the tool calls
    /// [`Taken::consume`] when it replies, and issues a new cursor for the
    /// next page. Another credential's cursor stays in place for its owner.
    pub fn take(
        &self,
        credential_id: &str,
        id: &str,
        now: Instant,
    ) -> Result<Taken<'_, T>, CursorError> {
        let well_formed =
            id.len() == ID_LEN && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !well_formed {
            return Err(CursorError::Unknown);
        }
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        // Looked up before the prune, so an expired cursor its owner brings
        // back says so instead of looking unknown.
        let entry = held
            .iter()
            .position(|entry| entry.id == id && entry.credential_id == credential_id)
            .and_then(|at| held.remove(at));
        held.retain(|entry| entry.live(now));
        let entry = entry.ok_or(CursorError::Unknown)?;
        if !entry.live(now) {
            return Err(CursorError::Expired);
        }
        Ok(Taken {
            store: self,
            entry,
            replied: false,
        })
    }

    /// Give a taken cursor back at the place its issue time gives, so the
    /// queue stays oldest first. A full credential or a full store drops it,
    /// as an expired cursor would be; its age is checked by the next take.
    fn put_back(&self, entry: Entry<T>) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let own = held
            .iter()
            .filter(|other| other.credential_id == entry.credential_id)
            .count();
        if own >= PER_CREDENTIAL || held.len() >= TOTAL {
            return;
        }
        let at = held.partition_point(|other| other.issued <= entry.issued);
        held.insert(at, entry);
    }
}

/// A cursor held by one call. A call that replies ends it with
/// [`Taken::consume`]; one that is cut before its reply (a timeout or a
/// hang-up drops the tool future) puts the cursor back under its id, with its
/// issue time, so the agent keeps its place.
pub struct Taken<'a, T: Clone> {
    store: &'a Cursors<T>,
    entry: Entry<T>,
    replied: bool,
}

impl<T: Clone> Taken<'_, T> {
    pub fn value(&self) -> &T {
        &self.entry.value
    }

    /// The call has its reply, so the cursor stays used. Returns the value
    /// for a call that gives it again under a new id.
    pub fn consume(mut self) -> T {
        self.replied = true;
        self.entry.value.clone()
    }
}

impl<T: Clone> Drop for Taken<'_, T> {
    fn drop(&mut self) {
        if !self.replied {
            self.store.put_back(self.entry.clone());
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

    const IPC_FILE: &str = "/var/lib/warden/logs/query.log";

    fn filter() -> LogFilter {
        LogFilter {
            minutes: 1_440,
            client_ip: Some("192.0.2.10".parse().unwrap()),
            domain: Some("example.com".into()),
            blocked_only: true,
        }
    }

    fn ipc(offset: u64) -> QueryLogCursor {
        QueryLogCursor {
            file: IPC_FILE.into(),
            offset,
            inode: 42,
        }
    }

    fn issue(cursors: &LogCursors, credential_id: &str, now: Instant) -> String {
        cursors.issue(credential_id, (1_730_000_000, filter(), ipc(7)), now)
    }

    fn held(cursors: &LogCursors) -> usize {
        cursors.held.lock().unwrap().len()
    }

    type Payload = (i64, LogFilter, QueryLogCursor);

    /// A take that ends with its reply, so the cursor stays used.
    fn take(
        cursors: &LogCursors,
        credential_id: &str,
        id: &str,
        now: Instant,
    ) -> Result<Payload, CursorError> {
        cursors.take(credential_id, id, now).map(Taken::consume)
    }

    #[test]
    fn a_cursor_returns_what_it_was_issued_with_once() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let id = cursors.issue("alpha", (1_730_000_000, filter(), ipc(4096)), now);
        assert_eq!(
            take(&cursors, "alpha", &id, now),
            Ok((1_730_000_000, filter(), ipc(4096)))
        );
        assert_eq!(take(&cursors, "alpha", &id, now), Err(CursorError::Unknown));
    }

    #[test]
    fn another_credential_cannot_tell_or_burn_a_cursor() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let id = issue(&cursors, "alpha", now);
        assert_eq!(take(&cursors, "beta", &id, now), Err(CursorError::Unknown));
        assert!(take(&cursors, "alpha", &id, now).is_ok());

        // Expired or not, another credential's cursor looks unknown.
        let stale = issue(&cursors, "alpha", now);
        assert_eq!(
            take(&cursors, "beta", &stale, now + Duration::from_secs(600)),
            Err(CursorError::Unknown)
        );
    }

    #[test]
    fn a_cursor_lives_under_ten_minutes() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let fresh = issue(&cursors, "alpha", now);
        let stale = issue(&cursors, "alpha", now);
        assert!(take(&cursors, "alpha", &fresh, now + Duration::from_secs(599)).is_ok());
        assert_eq!(
            take(&cursors, "alpha", &stale, now + Duration::from_secs(600)),
            Err(CursorError::Expired)
        );

        // Expired cursors are pruned on the next call of any credential.
        issue(&cursors, "alpha", now);
        issue(&cursors, "beta", now + Duration::from_secs(600));
        assert_eq!(held(&cursors), 1);
    }

    #[test]
    fn a_take_of_any_credential_prunes_expired_cursors() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        issue(&cursors, "alpha", now);
        let unknown = "0".repeat(ID_LEN);
        assert_eq!(
            take(&cursors, "beta", &unknown, now + Duration::from_secs(600)),
            Err(CursorError::Unknown)
        );
        assert_eq!(held(&cursors), 0);
    }

    #[test]
    fn a_malformed_id_is_refused_before_the_lookup() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        issue(&cursors, "alpha", now);
        assert_eq!(
            take(
                &cursors,
                "alpha",
                "not-a-cursor",
                now + Duration::from_secs(600)
            ),
            Err(CursorError::Unknown)
        );
        assert_eq!(held(&cursors), 1, "no lookup and no prune ran");
    }

    #[test]
    fn the_17th_cursor_of_a_credential_evicts_its_own_oldest() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let other = issue(&cursors, "beta", now);
        let ids: Vec<String> = (0..=PER_CREDENTIAL)
            .map(|_| issue(&cursors, "alpha", now))
            .collect();
        assert_eq!(
            take(&cursors, "alpha", &ids[0], now),
            Err(CursorError::Unknown)
        );
        for id in &ids[1..] {
            assert!(take(&cursors, "alpha", id, now).is_ok());
        }
        assert!(take(&cursors, "beta", &other, now).is_ok());
    }

    #[test]
    fn the_257th_cursor_evicts_the_oldest_overall() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let credentials: Vec<String> = (0..TOTAL / PER_CREDENTIAL)
            .map(|i| format!("cred{i:02}"))
            .collect();
        let mut ids = Vec::new();
        for credential in &credentials {
            for _ in 0..PER_CREDENTIAL {
                ids.push((credential.as_str(), issue(&cursors, credential, now)));
            }
        }
        assert_eq!(held(&cursors), TOTAL);
        let newest = issue(&cursors, "fresh", now);
        assert_eq!(held(&cursors), TOTAL);

        let (owner, oldest) = &ids[0];
        assert_eq!(
            take(&cursors, owner, oldest, now),
            Err(CursorError::Unknown)
        );
        for (owner, id) in &ids[1..] {
            assert!(take(&cursors, owner, id, now).is_ok());
        }
        assert!(take(&cursors, "fresh", &newest, now).is_ok());
    }

    #[test]
    fn a_malformed_id_is_refused_and_burns_nothing() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let id = issue(&cursors, "alpha", now);
        for bad in [
            id[..ID_LEN - 1].to_owned(),
            format!("{id}0"),
            id.to_uppercase(),
            format!("{}g", &id[..ID_LEN - 1]),
            String::new(),
        ] {
            assert_eq!(
                take(&cursors, "alpha", &bad, now),
                Err(CursorError::Unknown),
                "{bad}"
            );
        }
        assert!(take(&cursors, "alpha", &id, now).is_ok());
    }

    #[test]
    fn the_id_is_random_hex_and_carries_nothing_of_the_ipc_cursor() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let id = issue(&cursors, "alpha", now);
        assert_eq!(id.len(), ID_LEN);
        assert!(id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        for part in IPC_FILE.split('/').filter(|part| !part.is_empty()) {
            assert!(!id.contains(part), "{part}");
        }
        assert_ne!(issue(&cursors, "alpha", now), id);
    }

    #[test]
    fn errors_name_no_path_or_credential() {
        assert_eq!(
            CursorError::Unknown.to_string(),
            "unknown cursor: start a new search"
        );
        assert_eq!(
            CursorError::Expired.to_string(),
            "the cursor has expired: start a new search"
        );
    }

    fn ids(cursors: &LogCursors) -> Vec<String> {
        let held = cursors.held.lock().unwrap();
        held.iter().map(|entry| entry.id.clone()).collect()
    }

    #[test]
    fn a_dropped_take_puts_the_cursor_back_once() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let id = issue(&cursors, "alpha", now);
        let taken = cursors.take("alpha", &id, now).unwrap();
        assert_eq!(held(&cursors), 0, "a taken cursor is out of the store");
        assert_eq!(taken.value(), &(1_730_000_000, filter(), ipc(7)));
        drop(taken);
        assert_eq!(held(&cursors), 1, "one entry, not two");
        assert_eq!(
            take(&cursors, "alpha", &id, now),
            Ok((1_730_000_000, filter(), ipc(7)))
        );
        assert_eq!(take(&cursors, "alpha", &id, now), Err(CursorError::Unknown));
        assert_eq!(held(&cursors), 0);
    }

    #[test]
    fn a_consumed_take_is_not_put_back() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let id = issue(&cursors, "alpha", now);
        let taken = cursors.take("alpha", &id, now).unwrap();
        assert_eq!(taken.consume(), (1_730_000_000, filter(), ipc(7)));
        assert_eq!(held(&cursors), 0);
        assert_eq!(take(&cursors, "alpha", &id, now), Err(CursorError::Unknown));
    }

    #[test]
    fn a_failed_take_leaves_nothing_to_put_back() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let id = issue(&cursors, "alpha", now);
        let stale = now + LIFETIME;
        assert!(matches!(
            cursors.take("alpha", &id, stale),
            Err(CursorError::Expired)
        ));
        assert_eq!(held(&cursors), 0);
    }

    #[test]
    fn a_put_back_cursor_keeps_its_age() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let id = issue(&cursors, "alpha", now);
        let taken = cursors
            .take("alpha", &id, now + Duration::from_secs(300))
            .unwrap();
        drop(taken);
        // The put-back is no new issue: the cursor is as old as it was.
        assert_eq!(
            take(&cursors, "alpha", &id, now + LIFETIME),
            Err(CursorError::Expired)
        );

        let id = issue(&cursors, "alpha", now);
        drop(cursors.take("alpha", &id, now).unwrap());
        assert!(take(
            &cursors,
            "alpha",
            &id,
            now + LIFETIME - Duration::from_secs(1)
        )
        .is_ok());
    }

    #[test]
    fn a_put_back_cursor_stays_with_its_credential() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let id = issue(&cursors, "alpha", now);
        drop(cursors.take("alpha", &id, now).unwrap());
        assert_eq!(take(&cursors, "beta", &id, now), Err(CursorError::Unknown));
        assert!(take(&cursors, "alpha", &id, now).is_ok());
    }

    #[test]
    fn a_put_back_cursor_keeps_its_place_in_the_queue() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let first = issue(&cursors, "alpha", now);
        let second = issue(&cursors, "alpha", now + Duration::from_secs(10));
        let taken = cursors.take("alpha", &first, now).unwrap();
        let third = issue(&cursors, "alpha", now + Duration::from_secs(20));
        drop(taken);
        assert_eq!(ids(&cursors), [first, second, third]);
    }

    #[test]
    fn a_full_store_drops_the_put_back() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let id = issue(&cursors, "alpha", now);
        let taken = cursors.take("alpha", &id, now).unwrap();
        let more: Vec<String> = (0..PER_CREDENTIAL)
            .map(|_| issue(&cursors, "alpha", now))
            .collect();
        drop(taken);
        assert_eq!(held(&cursors), PER_CREDENTIAL);
        assert_eq!(take(&cursors, "alpha", &id, now), Err(CursorError::Unknown));
        for id in &more {
            assert!(take(&cursors, "alpha", id, now).is_ok());
        }
    }

    #[test]
    fn a_store_full_of_other_credentials_drops_the_put_back() {
        let cursors = LogCursors::default();
        let now = Instant::now();
        let id = issue(&cursors, "alpha", now);
        let taken = cursors.take("alpha", &id, now).unwrap();
        for credential in 0..TOTAL / PER_CREDENTIAL {
            for _ in 0..PER_CREDENTIAL {
                issue(&cursors, &format!("cred{credential:02}"), now);
            }
        }
        assert_eq!(held(&cursors), TOTAL);
        drop(taken);
        assert_eq!(held(&cursors), TOTAL);
        assert_eq!(take(&cursors, "alpha", &id, now), Err(CursorError::Unknown));
    }
}

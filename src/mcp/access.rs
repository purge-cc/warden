//! The bearer check for agent credentials on `/mcp`.
//!
//! Failures count on two locks: the per-IP [`AuthRateLimiter`] that REST and
//! the cluster routes share, and a lock per (credential id, peer address)
//! kept here. The pair key means a LAN host that knows a public id can lock
//! that credential only for its own address. A correct secret never calls
//! `record_success` on the shared limiter, so an agent cannot reset the REST
//! failure count of its address.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use time::OffsetDateTime;

use super::credential::{self, CredentialSet, ExpiryState, Level, SecretHash};
use super::usage::{PeerLock, UsageStore};
use crate::auth::middleware::AuthRateLimiter;
use crate::auth::token::verify_token;

/// Same numbers as the shared limiter: 10 failures, then 300 s.
const MAX_FAILURES: u32 = 10;
const LOCKOUT: Duration = Duration::from_secs(300);

/// Failure counts are kept this long after the last failure, as in the
/// shared limiter, so a paced guesser still reaches the lock.
const STALENESS: Duration = Duration::from_secs(300 * 4);

/// Hard cap on tracked pairs, as `MAX_TRACKED_IPS` caps the shared limiter:
/// every source address can mint a new pair.
const MAX_TRACKED_PAIRS: usize = 100_000;
const EVICTION_SAMPLE: usize = 8;
const EVICTION_SCAN_LIMIT: usize = EVICTION_SAMPLE * 4;

/// Both clocks, read once per request or tick. Locks, failure staleness
/// and the save interval run on the monotonic one, so a wall-clock step
/// can neither stretch nor drop them; expiry, last use and the `until` in
/// the state file use the wall one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now {
    pub wall: OffsetDateTime,
    pub mono: Instant,
}

impl Now {
    pub fn read() -> Self {
        Self {
            wall: OffsetDateTime::now_utc(),
            mono: Instant::now(),
        }
    }
}

/// An authenticated agent request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub credential_id: String,
    pub name: String,
    pub level: Level,
    pub logs: bool,
    pub applies_per_hour: Option<u32>,
    /// Canonical: an IPv4-mapped IPv6 peer is shown as IPv4.
    pub peer: IpAddr,
    /// The secret this call authenticated with.
    pub hash: SecretHash,
}

/// Why a bearer was refused. Only `Expired` and `Locked` change the answer
/// a client sees; the others are all a bare 401.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthRefusal {
    Missing,
    Malformed,
    Unknown,
    Wrong,
    /// Told only after the secret verified.
    Expired {
        name: String,
    },
    Locked {
        retry_after: Duration,
    },
}

/// The live credential set and the pair locks. Each authenticated request
/// and each new lock is reported to the usage store.
pub struct AgentAccess {
    credentials: ArcSwap<CredentialSet>,
    pairs: PairLocks,
    usage: Arc<UsageStore>,
}

impl AgentAccess {
    pub fn new(credentials: CredentialSet, usage: Arc<UsageStore>) -> Self {
        Self {
            credentials: ArcSwap::from_pointee(credentials),
            pairs: PairLocks::with_cap(MAX_TRACKED_PAIRS),
            usage,
        }
    }

    /// The credentials the next request is checked against.
    pub fn snapshot(&self) -> Arc<CredentialSet> {
        self.credentials.load_full()
    }

    /// Swap in the credentials of a new config load and return the old
    /// ones. A revoked id is refused from its next request on.
    pub fn replace(&self, credentials: CredentialSet) -> Arc<CredentialSet> {
        self.credentials.swap(Arc::new(credentials))
    }

    /// Check a bearer. Order: the shared IP lock, the grammar, the pair
    /// lock, the lookup by id, one hash and constant-time compare, then the
    /// expiry. A grammar failure or an unknown id counts on the IP limiter
    /// only, since no pair exists for it; a wrong secret counts on both. A
    /// right secret on an expired credential counts on the pair only: a
    /// leaked old token then stops at a lock, and cannot lock its address
    /// out of REST.
    pub fn authenticate(
        &self,
        bearer: Option<&str>,
        peer: IpAddr,
        now: Now,
        ip_limiter: &AuthRateLimiter,
    ) -> Result<Caller, AuthRefusal> {
        let peer = peer.to_canonical();
        if let Some(retry_after) = ip_limiter.lockout_remaining(&peer) {
            return Err(AuthRefusal::Locked { retry_after });
        }
        let bearer = bearer.ok_or(AuthRefusal::Missing)?;
        let Some((id, secret)) = credential::split_token(bearer) else {
            let locked_out = ip_limiter.record_failure(&peer);
            tracing::warn!(
                target: "audit",
                client_ip = %peer,
                locked_out,
                "malformed agent token"
            );
            return Err(AuthRefusal::Malformed);
        };
        let pair = (id.to_owned(), peer);
        if let Some(retry_after) = self.pairs.locked(&pair, now.mono) {
            return Err(AuthRefusal::Locked { retry_after });
        }
        let credentials = self.credentials.load();
        let Some(found) = credentials.get(id) else {
            let locked_out = ip_limiter.record_failure(&peer);
            tracing::warn!(
                target: "audit",
                credential_id = %id,
                client_ip = %peer,
                locked_out,
                "unknown agent credential"
            );
            return Err(AuthRefusal::Unknown);
        };
        if !verify_token(secret, &found.hash) {
            let pair_locked = self.pairs.record_failure(pair, now.mono);
            if pair_locked {
                self.usage.note_lock();
            }
            let ip_locked = ip_limiter.record_failure(&peer);
            tracing::warn!(
                target: "audit",
                credential_id = %id,
                client_ip = %peer,
                locked_out = pair_locked || ip_locked,
                "invalid agent secret"
            );
            return Err(AuthRefusal::Wrong);
        }
        if credential::expiry_state(found.expires, credential::utc_date(now.wall))
            == ExpiryState::Expired
        {
            let pair_locked = self.pairs.record_failure(pair, now.mono);
            if pair_locked {
                self.usage.note_lock();
            }
            tracing::warn!(
                target: "audit",
                credential_id = %id,
                client_ip = %peer,
                locked_out = pair_locked,
                "expired agent credential; run `warden credential replace {}`",
                found.name
            );
            return Err(AuthRefusal::Expired {
                name: found.name.clone(),
            });
        }
        self.pairs.clear(&pair);
        self.usage.record_use(&found.id, peer, now.wall);
        Ok(Caller {
            credential_id: found.id.clone(),
            name: found.name.clone(),
            level: found.level,
            logs: found.logs,
            applies_per_hour: found.applies_per_hour,
            peer,
            hash: SecretHash(found.hash.clone()),
        })
    }

    /// Drop pair entries that hold neither a lock nor a fresh failure.
    pub fn cleanup(&self, now: Now) {
        self.pairs.cleanup(now.mono);
    }

    /// The pairs locked at `now`, by credential id, for the state file.
    pub fn locks(&self, now: Now) -> Vec<(String, PeerLock)> {
        self.pairs.active(now)
    }
}

type PairKey = (String, IpAddr);

struct PairEntry {
    count: u32,
    last_failure: Instant,
    lockout_until: Option<Instant>,
}

impl PairEntry {
    fn is_locked(&self, now: Instant) -> bool {
        self.lockout_until.is_some_and(|until| now < until)
    }
}

/// Failure counts per (credential id, peer). Times come from the caller's
/// clock, so tests can step past a lock.
struct PairLocks {
    map: DashMap<PairKey, PairEntry>,
    cap: usize,
}

impl PairLocks {
    fn with_cap(cap: usize) -> Self {
        Self {
            map: DashMap::new(),
            cap,
        }
    }

    /// Time left on the pair's lock. An expired lock is cleared here, so
    /// the next failure starts a new count.
    fn locked(&self, key: &PairKey, now: Instant) -> Option<Duration> {
        let until = self.map.get(key)?.lockout_until?;
        if now < until {
            return Some(until.duration_since(now));
        }
        self.map.remove(key);
        None
    }

    /// Count one failure. Returns `true` when this failure locks the pair.
    fn record_failure(&self, key: PairKey, now: Instant) -> bool {
        // Only a new pair can push the map past its cap; see the same
        // check in `AuthRateLimiter::record_failure`.
        if !self.map.contains_key(&key) && self.map.len() >= self.cap {
            self.evict_one(now);
        }
        let mut entry = self.map.entry(key).or_insert(PairEntry {
            count: 0,
            last_failure: now,
            lockout_until: None,
        });
        entry.count = entry.count.saturating_add(1);
        entry.last_failure = now;
        if entry.count < MAX_FAILURES || entry.is_locked(now) {
            return false;
        }
        entry.lockout_until = Some(now + LOCKOUT);
        let (id, peer) = entry.key();
        tracing::warn!(
            target: "audit",
            credential_id = %id,
            client_ip = %peer,
            "agent credential locked for this address: {MAX_FAILURES} failed attempts"
        );
        true
    }

    fn clear(&self, key: &PairKey) {
        self.map.remove(key);
    }

    /// Evict an approximately-oldest entry, preferring one that holds no
    /// lock: evicting a lock would sell the guesser a reset.
    fn evict_one(&self, now: Instant) {
        // The iterator holds shard read locks, so the victim is chosen in a
        // scope that ends before the removal.
        let victim = {
            let mut oldest_unlocked: Option<(PairKey, Instant)> = None;
            let mut oldest_any: Option<(PairKey, Instant)> = None;
            let mut unlocked_seen = 0usize;
            for (visited, entry) in self.map.iter().enumerate() {
                let age = entry.last_failure;
                if !entry.is_locked(now) {
                    unlocked_seen += 1;
                    if oldest_unlocked.as_ref().is_none_or(|(_, cur)| age < *cur) {
                        oldest_unlocked = Some((entry.key().clone(), age));
                    }
                }
                if oldest_any.as_ref().is_none_or(|(_, cur)| age < *cur) {
                    oldest_any = Some((entry.key().clone(), age));
                }
                if unlocked_seen >= EVICTION_SAMPLE || visited + 1 >= EVICTION_SCAN_LIMIT {
                    break;
                }
            }
            oldest_unlocked.or(oldest_any)
        };
        if let Some((key, _)) = victim {
            self.map.remove(&key);
        }
    }

    /// The wall-clock `until` is the time left on the monotonic clock
    /// added to `now.wall`.
    fn active(&self, now: Now) -> Vec<(String, PeerLock)> {
        self.map
            .iter()
            .filter_map(|entry| {
                let until = entry.lockout_until.filter(|&until| now.mono < until)?;
                let left = time::Duration::try_from(until.duration_since(now.mono)).ok()?;
                let (id, peer) = entry.key();
                Some((
                    id.clone(),
                    PeerLock {
                        peer: *peer,
                        until: now.wall.saturating_add(left),
                    },
                ))
            })
            .collect()
    }

    fn cleanup(&self, now: Instant) {
        self.map.retain(|_, entry| {
            entry.is_locked(now) || now.duration_since(entry.last_failure) < STALENESS
        });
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
    use std::sync::LazyLock;

    use super::*;
    use crate::auth::token::hash_token;
    use crate::mcp::credential::Credential;
    use time::macros::{date, datetime};

    const T0: OffsetDateTime = datetime!(2026-11-02 12:00 UTC);
    const ID: &str = "a1b2c3d4e5f6";
    const SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn credential(id: &str, secret: &str) -> Credential {
        Credential {
            id: id.into(),
            name: "laptop".into(),
            hash: hash_token(secret),
            level: Level::AskForApproval,
            logs: false,
            expires: None,
            applies_per_hour: Some(12),
        }
    }

    fn with_credentials(credentials: Vec<Credential>) -> AgentAccess {
        let set = CredentialSet::new(credentials);
        let usage = UsageStore::load(std::path::Path::new("/nonexistent"), &set);
        AgentAccess::new(set, Arc::new(usage))
    }

    fn access() -> AgentAccess {
        with_credentials(vec![credential(ID, SECRET)])
    }

    fn bearer(secret: &str) -> String {
        format!("wmc1_{ID}_{secret}")
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// The monotonic reading that goes with `T0`.
    static BASE: LazyLock<Instant> = LazyLock::new(Instant::now);

    /// `seconds` after `T0` on both clocks.
    fn at(seconds: u64) -> Now {
        let step = Duration::from_secs(seconds);
        Now {
            wall: T0 + step,
            mono: *BASE + step,
        }
    }

    #[test]
    fn right_secret_gives_the_caller() {
        let limiter = AuthRateLimiter::new();
        let caller = access()
            .authenticate(Some(&bearer(SECRET)), ip("192.0.2.5"), at(0), &limiter)
            .unwrap();
        assert_eq!(
            caller,
            Caller {
                credential_id: ID.into(),
                name: "laptop".into(),
                level: Level::AskForApproval,
                logs: false,
                applies_per_hour: Some(12),
                peer: ip("192.0.2.5"),
                hash: SecretHash(hash_token(SECRET)),
            }
        );
    }

    #[test]
    fn missing_malformed_unknown_and_wrong_are_refused() {
        let access = access();
        let limiter = AuthRateLimiter::new();
        let peer = ip("192.0.2.5");
        let check = |bearer: Option<&str>| access.authenticate(bearer, peer, at(0), &limiter);
        assert_eq!(check(None), Err(AuthRefusal::Missing));
        assert_eq!(check(Some("")), Err(AuthRefusal::Malformed));
        assert_eq!(
            check(Some(&format!("ps_{SECRET}"))),
            Err(AuthRefusal::Malformed)
        );
        assert_eq!(
            check(Some(&format!("wmc1_zzzzzzzzzzzz_{SECRET}"))),
            Err(AuthRefusal::Unknown)
        );
        assert_eq!(check(Some(&bearer(OTHER))), Err(AuthRefusal::Wrong));
    }

    #[test]
    fn a_missing_bearer_is_not_counted() {
        let access = access();
        let limiter = AuthRateLimiter::new();
        let peer = ip("192.0.2.5");
        for _ in 0..20 {
            assert_eq!(
                access.authenticate(None, peer, at(0), &limiter),
                Err(AuthRefusal::Missing)
            );
        }
        assert!(!limiter.is_locked_out(&peer));
    }

    #[test]
    fn ten_wrong_secrets_lock_the_pair_not_the_credential() {
        let access = access();
        let limiter = AuthRateLimiter::new();
        let (a, b) = (ip("192.0.2.5"), ip("192.0.2.6"));
        for _ in 0..10 {
            assert_eq!(
                access.authenticate(Some(&bearer(OTHER)), a, at(0), &limiter),
                Err(AuthRefusal::Wrong)
            );
        }
        // The shared limiter answers first for A ...
        assert!(limiter.is_locked_out(&a));
        assert!(matches!(
            access.authenticate(Some(&bearer(SECRET)), a, at(1), &limiter),
            Err(AuthRefusal::Locked { retry_after })
                if retry_after > Duration::from_secs(290)
                    && retry_after <= Duration::from_secs(300)
        ));
        // ... and the pair lock holds on its own, with the time left.
        let fresh = AuthRateLimiter::new();
        assert_eq!(
            access.authenticate(Some(&bearer(SECRET)), a, at(1), &fresh),
            Err(AuthRefusal::Locked {
                retry_after: Duration::from_secs(299)
            })
        );
        // The right secret from B still authenticates.
        assert!(access
            .authenticate(Some(&bearer(SECRET)), b, at(1), &limiter)
            .is_ok());
        // After 300 s the pair is free again.
        assert!(access
            .authenticate(Some(&bearer(SECRET)), a, at(300), &fresh)
            .is_ok());
    }

    #[test]
    fn grammar_and_unknown_id_count_on_the_ip_limiter_only() {
        let access = access();
        let limiter = AuthRateLimiter::new();
        let peer = ip("192.0.2.5");
        for i in 0..10 {
            let bearer = if i % 2 == 0 {
                "garbage".to_string()
            } else {
                format!("wmc1_zzzzzzzzzzzz_{SECRET}")
            };
            access
                .authenticate(Some(&bearer), peer, at(0), &limiter)
                .unwrap_err();
        }
        assert!(limiter.is_locked_out(&peer));
        assert_eq!(access.pairs.map.len(), 0);
    }

    #[test]
    fn success_never_resets_the_shared_limiter() {
        let access = access();
        let limiter = AuthRateLimiter::new();
        let peer = ip("192.0.2.5");
        for _ in 0..9 {
            access
                .authenticate(Some(&bearer(OTHER)), peer, at(0), &limiter)
                .unwrap_err();
        }
        assert!(access
            .authenticate(Some(&bearer(SECRET)), peer, at(0), &limiter)
            .is_ok());
        // The success cleared the pair count, not the IP count.
        assert_eq!(access.pairs.map.len(), 0);
        access
            .authenticate(Some(&bearer(OTHER)), peer, at(0), &limiter)
            .unwrap_err();
        assert!(limiter.is_locked_out(&peer));
    }

    #[test]
    fn an_ipv4_mapped_peer_is_one_address_with_its_ipv4_form() {
        let access = access();
        let limiter = AuthRateLimiter::new();
        let caller = access
            .authenticate(
                Some(&bearer(SECRET)),
                ip("::ffff:192.0.2.5"),
                at(0),
                &limiter,
            )
            .unwrap();
        assert_eq!(caller.peer, ip("192.0.2.5"));
        for _ in 0..10 {
            access
                .authenticate(
                    Some(&bearer(OTHER)),
                    ip("::ffff:192.0.2.7"),
                    at(0),
                    &limiter,
                )
                .unwrap_err();
        }
        assert!(limiter.is_locked_out(&ip("192.0.2.7")));
    }

    #[test]
    fn a_revoked_id_fails_after_replace() {
        let access = access();
        let limiter = AuthRateLimiter::new();
        let peer = ip("192.0.2.5");
        assert!(access
            .authenticate(Some(&bearer(SECRET)), peer, at(0), &limiter)
            .is_ok());
        access.replace(CredentialSet::default());
        assert_eq!(
            access.authenticate(Some(&bearer(SECRET)), peer, at(0), &limiter),
            Err(AuthRefusal::Unknown)
        );
    }

    #[test]
    fn expiry_is_told_only_after_the_secret_verifies() {
        let mut expired = credential(ID, SECRET);
        expired.expires = Some(date!(2026 - 11 - 02));
        let access = with_credentials(vec![expired]);
        let limiter = AuthRateLimiter::new();
        let peer = ip("192.0.2.5");
        assert_eq!(
            access.authenticate(Some(&bearer(OTHER)), peer, at(0), &limiter),
            Err(AuthRefusal::Wrong)
        );
        assert_eq!(
            access.authenticate(Some(&bearer(SECRET)), peer, at(0), &limiter),
            Err(AuthRefusal::Expired {
                name: "laptop".into()
            })
        );
        // The day before, the same credential still works.
        let day_before = Now {
            wall: T0 - time::Duration::days(1),
            ..at(0)
        };
        assert!(access
            .authenticate(Some(&bearer(SECRET)), peer, day_before, &limiter)
            .is_ok());
    }

    #[test]
    fn use_and_locks_reach_the_usage_store() {
        let dir = tempfile::tempdir().unwrap();
        let set = CredentialSet::new(vec![credential(ID, SECRET)]);
        let usage = Arc::new(UsageStore::load(dir.path(), &set));
        let access = AgentAccess::new(set, Arc::clone(&usage));
        let limiter = AuthRateLimiter::new();
        access
            .authenticate(Some(&bearer(SECRET)), ip("192.0.2.5"), at(0), &limiter)
            .unwrap();
        usage.save(|| access.snapshot(), || access.locks(at(0)), at(0));
        assert!(!usage.due(at(1)));
        for _ in 0..MAX_FAILURES {
            access
                .authenticate(Some(&bearer(OTHER)), ip("192.0.2.9"), at(1), &limiter)
                .unwrap_err();
        }
        assert!(usage.due(at(2)), "a new lock is saved at the next tick");
        let lock = PeerLock {
            peer: ip("192.0.2.9"),
            until: at(301).wall,
        };
        assert_eq!(access.locks(at(2)), vec![(ID.to_string(), lock.clone())]);
        assert!(access.locks(at(301)).is_empty());

        usage.save(|| access.snapshot(), || access.locks(at(2)), at(2));
        let saved = &crate::mcp::usage::read_snapshot(dir.path())
            .unwrap()
            .credentials[ID];
        assert_eq!(saved.last_used, Some(T0));
        assert_eq!(saved.peer, Some(ip("192.0.2.5")));
        assert_eq!(saved.locks, vec![lock]);
    }

    #[test]
    fn the_pair_map_stays_under_its_cap_and_keeps_locks() {
        let pairs = PairLocks::with_cap(8);
        let locked = (ID.to_string(), ip("192.0.2.1"));
        for _ in 0..MAX_FAILURES {
            pairs.record_failure(locked.clone(), at(0).mono);
        }
        for n in 0..100u8 {
            pairs.record_failure((ID.into(), IpAddr::from([198, 51, 100, n])), at(1).mono);
            assert!(pairs.map.len() <= 8);
        }
        assert!(pairs.locked(&locked, at(2).mono).is_some());
    }

    #[test]
    fn cleanup_keeps_locks_and_fresh_counts_only() {
        let pairs = PairLocks::with_cap(MAX_TRACKED_PAIRS);
        let locked = (ID.to_string(), ip("192.0.2.1"));
        let fresh = (ID.to_string(), ip("192.0.2.2"));
        let stale = (ID.to_string(), ip("192.0.2.3"));
        for _ in 0..MAX_FAILURES {
            pairs.record_failure(locked.clone(), at(1000).mono);
        }
        pairs.record_failure(fresh.clone(), at(1000).mono);
        pairs.record_failure(stale.clone(), at(0).mono);
        pairs.cleanup(at(1200).mono);
        assert!(pairs.map.contains_key(&locked));
        assert!(pairs.map.contains_key(&fresh));
        assert!(!pairs.map.contains_key(&stale));
    }

    #[test]
    fn a_wall_clock_step_neither_stretches_nor_drops_a_lock() {
        let access = access();
        let peer = ip("192.0.2.5");
        let limiter = AuthRateLimiter::new();
        for _ in 0..MAX_FAILURES {
            access
                .authenticate(Some(&bearer(OTHER)), peer, at(0), &limiter)
                .unwrap_err();
        }
        let fresh = AuthRateLimiter::new();
        let back = Now {
            wall: T0 - time::Duration::hours(1),
            ..at(1)
        };
        assert_eq!(
            access.authenticate(Some(&bearer(SECRET)), peer, back, &fresh),
            Err(AuthRefusal::Locked {
                retry_after: Duration::from_secs(299)
            })
        );
        let saved = access.locks(back);
        assert_eq!(saved[0].1.until, back.wall + Duration::from_secs(299));

        let forward = Now {
            wall: T0 + time::Duration::hours(2),
            ..at(2)
        };
        access.cleanup(forward);
        assert_eq!(
            access.authenticate(Some(&bearer(SECRET)), peer, forward, &fresh),
            Err(AuthRefusal::Locked {
                retry_after: Duration::from_secs(298)
            })
        );
    }

    #[test]
    fn expired_attempts_lock_the_pair_only_and_record_no_use() {
        let mut expired = credential(ID, SECRET);
        expired.expires = Some(date!(2026 - 11 - 02));
        let dir = tempfile::tempdir().unwrap();
        let set = CredentialSet::new(vec![expired]);
        let usage = Arc::new(UsageStore::load(dir.path(), &set));
        let access = AgentAccess::new(set, Arc::clone(&usage));
        let limiter = AuthRateLimiter::new();
        let peer = ip("192.0.2.5");
        let expired = Err(AuthRefusal::Expired {
            name: "laptop".into(),
        });
        assert_eq!(
            access.authenticate(Some(&bearer(SECRET)), peer, at(0), &limiter),
            expired
        );
        assert!(!usage.has_changes(), "an expired attempt is no use");
        for _ in 1..MAX_FAILURES {
            assert_eq!(
                access.authenticate(Some(&bearer(SECRET)), peer, at(0), &limiter),
                expired
            );
        }
        assert!(usage.has_changes(), "the lock is saved");
        crate::common::log_capture::arm_log_capture();
        assert_eq!(
            access.authenticate(Some(&bearer(SECRET)), peer, at(1), &limiter),
            Err(AuthRefusal::Locked {
                retry_after: Duration::from_secs(299)
            })
        );
        assert!(crate::common::log_capture::take_log_capture().is_empty());
        assert!(!limiter.is_locked_out(&peer));
    }

    #[test]
    fn a_failure_after_a_stale_lock_locks_again() {
        let pairs = PairLocks::with_cap(MAX_TRACKED_PAIRS);
        let pair = (ID.to_string(), ip("192.0.2.5"));
        for _ in 0..MAX_FAILURES {
            pairs.record_failure(pair.clone(), at(0).mono);
        }
        assert!(
            !pairs.record_failure(pair.clone(), at(1).mono),
            "still locked"
        );
        assert!(pairs.record_failure(pair.clone(), at(301).mono));
        assert_eq!(
            pairs.locked(&pair, at(301).mono),
            Some(Duration::from_secs(300))
        );
    }

    #[test]
    fn a_pair_lock_refusal_does_not_count_on_the_ip_limiter() {
        let access = access();
        let peer = ip("192.0.2.5");
        for _ in 0..MAX_FAILURES {
            access
                .authenticate(Some(&bearer(OTHER)), peer, at(0), &AuthRateLimiter::new())
                .unwrap_err();
        }
        let fresh = AuthRateLimiter::new();
        for _ in 0..MAX_FAILURES * 2 {
            assert!(matches!(
                access.authenticate(Some(&bearer(OTHER)), peer, at(1), &fresh),
                Err(AuthRefusal::Locked { .. })
            ));
        }
        assert!(!fresh.is_locked_out(&peer));
    }
}

//! Last use of each agent credential: kept in daemon memory and saved to
//! `STATE/.warden-agent-state/credentials_state.json`, which `warden credential list` and
//! `warden status` read. The file holds no secret and no hash.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::Context;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::access::Now;
use super::credential::CredentialSet;
use crate::config::atomic_write::{hardened_atomic_write, AtomicWriteOpts};

/// The state file, below the node-local state directory. In a self-contained
/// tree that is the config root, so the directory sits under the reserved
/// agent prefix and a backup never archives it.
pub(crate) const STATE_FILE: &str = ".warden-agent-state/credentials_state.json";
const FORMAT_VERSION: u32 = 1;
const FILE_MODE: u32 = 0o640;

/// Without a lock event, the file is written at most this often.
const SAVE_INTERVAL: Duration = Duration::from_secs(60);

/// `clientInfo` strings come from the agent, so they are cut to this many
/// characters before they are kept.
pub const CLIENT_FIELD_MAX: usize = 64;

/// Locks saved per credential, the latest-ending first. Every source
/// address can earn one, so the file needs its own bound.
const LOCKS_PER_CREDENTIAL: usize = 32;

/// The saved state, as `read_snapshot` returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageSnapshot {
    pub version: u32,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub saved_at: Option<OffsetDateTime>,
    /// By credential id.
    #[serde(default)]
    pub credentials: BTreeMap<String, CredentialUsage>,
}

impl Default for UsageSnapshot {
    fn default() -> Self {
        Self {
            version: FORMAT_VERSION,
            saved_at: None,
            credentials: BTreeMap::new(),
        }
    }
}

/// What the daemon knows about one credential's use.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialUsage {
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_used: Option<OffsetDateTime>,
    /// Peer of the last authenticated request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<IpAddr>,
    /// Cut to 64 characters and terminal-safe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// Cut to 64 characters and terminal-safe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
    /// Source addresses locked out of this credential when the file was
    /// saved. A reader drops those whose `until` has passed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locks: Vec<PeerLock>,
}

/// One locked (credential, source address) pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerLock {
    pub peer: IpAddr,
    #[serde(with = "time::serde::rfc3339")]
    pub until: OffsetDateTime,
}

fn state_path(state_dir: &Path) -> PathBuf {
    state_dir.join(STATE_FILE)
}

/// Read the state file below `state_dir`. A missing file is an empty
/// snapshot; an unreadable one, or one of another version, is an error.
pub fn read_snapshot(state_dir: &Path) -> anyhow::Result<UsageSnapshot> {
    let path = state_path(state_dir);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(UsageSnapshot::default())
        }
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", path.display()));
        }
    };
    let snapshot: UsageSnapshot =
        serde_json::from_str(&text).with_context(|| format!("cannot parse {}", path.display()))?;
    anyhow::ensure!(
        snapshot.version == FORMAT_VERSION,
        "{} has version {}, this build reads version {FORMAT_VERSION}",
        path.display(),
        snapshot.version
    );
    Ok(snapshot)
}

/// Cut first, so a 10 kB name is not scanned twice; `terminal_safe` swaps
/// characters one for one, so the cut holds.
pub fn clean_client_field(value: &str) -> String {
    let cut: String = value.chars().take(CLIENT_FIELD_MAX).collect();
    crate::tui::text::terminal_safe(&cut).into_owned()
}

/// The in-memory store. Locks are not kept here: the pair map in
/// `AgentAccess` owns them and hands them over when the file is saved.
pub struct UsageStore {
    path: PathBuf,
    records: DashMap<String, CredentialUsage>,
    changed: AtomicBool,
    lock_event: AtomicBool,
    /// Also serialises saves, so the shutdown flush and the background
    /// tick never write at the same time.
    last_save: Mutex<Option<Instant>>,
}

impl UsageStore {
    /// Load the saved state below `state_dir`, keeping only the ids in
    /// `credentials`. An unreadable file starts empty, with a warning.
    pub fn load(state_dir: &Path, credentials: &CredentialSet) -> Self {
        let snapshot = read_snapshot(state_dir).unwrap_or_else(|error| {
            tracing::warn!("agent credential state ignored; starting empty: {error:#}");
            UsageSnapshot::default()
        });
        // Pair locks end with the process that held them, so saved locks
        // are dropped, and a file that still lists some, or an id revoked
        // while the daemon was down, is rewritten soon.
        let had_locks = snapshot.credentials.values().any(|u| !u.locks.is_empty());
        let saved_ids = snapshot.credentials.len();
        let records: DashMap<String, CredentialUsage> = snapshot
            .credentials
            .into_iter()
            .filter(|(id, _)| credentials.get(id).is_some())
            .map(|(id, usage)| {
                let usage = CredentialUsage {
                    locks: Vec::new(),
                    ..usage
                };
                (id, usage)
            })
            .collect();
        let changed = had_locks || records.len() < saved_ids;
        Self {
            path: state_path(state_dir),
            records,
            changed: AtomicBool::new(changed),
            lock_event: AtomicBool::new(false),
            last_save: Mutex::new(None),
        }
    }

    /// [`Self::load`] again, for credentials newer than the first ones.
    /// Call it before any use is recorded: what this store held is dropped.
    pub fn reread(&self, state_dir: &Path, credentials: &CredentialSet) {
        let saved = Self::load(state_dir, credentials);
        self.records.clear();
        for (id, usage) in saved.records {
            self.records.insert(id, usage);
        }
        self.changed
            .store(saved.changed.into_inner(), Ordering::Relaxed);
    }

    /// A request of `credential_id` from `peer` authenticated at `now`.
    pub fn record_use(&self, credential_id: &str, peer: IpAddr, now: OffsetDateTime) {
        let mut usage = self.records.entry(credential_id.to_owned()).or_default();
        usage.last_used = Some(now);
        usage.peer = Some(peer);
        self.changed.store(true, Ordering::Relaxed);
    }

    /// The `clientInfo` an authenticated agent sent. Both strings are cut
    /// to 64 characters and made terminal-safe here, so only the cleaned
    /// form is kept, saved and shown.
    pub fn note_client(&self, credential_id: &str, name: &str, version: &str) {
        let mut usage = self.records.entry(credential_id.to_owned()).or_default();
        usage.client_name = Some(clean_client_field(name));
        usage.client_version = Some(clean_client_field(version));
        self.changed.store(true, Ordering::Relaxed);
    }

    /// Drop the usage of ids no longer in `credentials`, and flag a save
    /// when an id of `previous` left: the file may hold it, with a record
    /// or with only a lock, and it must leave even if nothing else changes
    /// before shutdown.
    pub fn retain(&self, previous: &CredentialSet, credentials: &CredentialSet) {
        self.records.retain(|id, _| credentials.get(id).is_some());
        if previous
            .iter()
            .any(|credential| credentials.get(&credential.id).is_none())
        {
            self.changed.store(true, Ordering::Relaxed);
        }
    }

    /// A pair lock started: the next tick saves, whatever the interval.
    pub fn note_lock(&self) {
        self.lock_event.store(true, Ordering::Relaxed);
        self.changed.store(true, Ordering::Relaxed);
    }

    /// Whether anything changed since the last save.
    pub fn has_changes(&self) -> bool {
        self.changed.load(Ordering::Relaxed)
    }

    /// Whether the background tick should save at `now`: after a lock
    /// event, or once a minute while something changed.
    pub fn due(&self, now: Now) -> bool {
        if self.lock_event.load(Ordering::Relaxed) {
            return true;
        }
        let last_save = *self
            .last_save
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.has_changes()
            && last_save.is_none_or(|at| now.mono.duration_since(at) >= SAVE_INTERVAL)
    }

    /// Write the file with the usage of the ids in `credentials` and their
    /// active `locks`. A failed write is a warning; the changes stay
    /// pending and the next try waits for the interval. `credentials` and
    /// `locks` run after the change flags are cleared, so a reload or a lock
    /// during the save is either in this file or flags the next one.
    pub fn save<C: Deref<Target = CredentialSet>>(
        &self,
        credentials: impl FnOnce() -> C,
        locks: impl FnOnce() -> Vec<(String, PeerLock)>,
        now: Now,
    ) {
        let mut last_save = self
            .last_save
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.lock_event.store(false, Ordering::Relaxed);
        self.changed.store(false, Ordering::Relaxed);
        let snapshot = self.snapshot(&credentials(), locks(), now.wall);
        let written = serde_json::to_vec_pretty(&snapshot)
            .map_err(anyhow::Error::from)
            .and_then(|bytes| {
                hardened_atomic_write(
                    &self.path,
                    &bytes,
                    AtomicWriteOpts {
                        mode: Some(FILE_MODE),
                        ..Default::default()
                    },
                )
                .map_err(anyhow::Error::from)
            });
        if let Err(error) = written {
            self.changed.store(true, Ordering::Relaxed);
            tracing::warn!(
                path = %self.path.display(),
                "cannot save agent credential state: {error:#}"
            );
        }
        *last_save = Some(now.mono);
    }

    pub(super) fn snapshot(
        &self,
        credentials: &CredentialSet,
        locks: Vec<(String, PeerLock)>,
        now: OffsetDateTime,
    ) -> UsageSnapshot {
        let mut saved: BTreeMap<String, CredentialUsage> = self
            .records
            .iter()
            .filter(|record| credentials.get(record.key()).is_some())
            .map(|record| (record.key().clone(), record.value().clone()))
            .collect();
        for (id, lock) in locks {
            if credentials.get(&id).is_some() {
                saved.entry(id).or_default().locks.push(lock);
            }
        }
        for usage in saved.values_mut() {
            usage
                .locks
                .sort_by_key(|lock| std::cmp::Reverse(lock.until));
            usage.locks.truncate(LOCKS_PER_CREDENTIAL);
        }
        UsageSnapshot {
            version: FORMAT_VERSION,
            saved_at: Some(now),
            credentials: saved,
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
    use crate::auth::token::hash_token;
    use crate::mcp::credential::{Credential, Level};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::LazyLock;
    use time::macros::datetime;

    const T0: OffsetDateTime = datetime!(2026-11-02 12:00 UTC);
    const SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn set(ids: &[&str]) -> CredentialSet {
        CredentialSet::new(
            ids.iter()
                .map(|id| Credential {
                    id: (*id).into(),
                    name: format!("n-{id}"),
                    hash: hash_token(SECRET),
                    level: Level::ReadOnly,
                    logs: false,
                    expires: None,
                    applies_per_hour: None,
                })
                .collect(),
        )
    }

    fn at(seconds: i64) -> OffsetDateTime {
        T0 + time::Duration::seconds(seconds)
    }

    static BASE: LazyLock<Instant> = LazyLock::new(Instant::now);

    /// `seconds` after `T0` on both clocks.
    fn now(seconds: u64) -> Now {
        let step = Duration::from_secs(seconds);
        Now {
            wall: T0 + step,
            mono: *BASE + step,
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn saved_state_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let credentials = set(&["aaaaaaaaaaaa"]);
        let store = UsageStore::load(dir.path(), &credentials);
        store.record_use("aaaaaaaaaaaa", ip("192.0.2.5"), T0);
        store.note_client("aaaaaaaaaaaa", "claude-code", "2.1.246");
        let lock = PeerLock {
            peer: ip("192.0.2.9"),
            until: at(300),
        };
        store.save(
            || &credentials,
            || vec![("aaaaaaaaaaaa".into(), lock.clone())],
            now(1),
        );

        let snapshot = read_snapshot(dir.path()).unwrap();
        assert_eq!(snapshot.version, 1);
        assert_eq!(snapshot.saved_at, Some(at(1)));
        assert_eq!(
            snapshot.credentials["aaaaaaaaaaaa"],
            CredentialUsage {
                last_used: Some(T0),
                peer: Some(ip("192.0.2.5")),
                client_name: Some("claude-code".into()),
                client_version: Some("2.1.246".into()),
                locks: vec![lock],
            }
        );
        let mode = std::fs::metadata(dir.path().join(STATE_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640);
    }

    #[test]
    fn a_save_writes_only_configured_ids() {
        let dir = tempfile::tempdir().unwrap();
        let one = set(&["aaaaaaaaaaaa"]);
        let store = UsageStore::load(dir.path(), &one);
        store.record_use("aaaaaaaaaaaa", ip("192.0.2.5"), T0);
        store.record_use("bbbbbbbbbbbb", ip("192.0.2.6"), T0);
        let lock = PeerLock {
            peer: ip("192.0.2.9"),
            until: at(300),
        };
        store.save(|| &one, || vec![("cccccccccccc".into(), lock)], now(0));
        assert_eq!(
            read_snapshot(dir.path())
                .unwrap()
                .credentials
                .keys()
                .collect::<Vec<_>>(),
            ["aaaaaaaaaaaa"]
        );
    }

    #[test]
    fn unknown_ids_and_saved_locks_are_dropped_at_load() {
        let dir = tempfile::tempdir().unwrap();
        let both = set(&["aaaaaaaaaaaa", "bbbbbbbbbbbb"]);
        let store = UsageStore::load(dir.path(), &both);
        store.record_use("aaaaaaaaaaaa", ip("192.0.2.5"), T0);
        store.record_use("bbbbbbbbbbbb", ip("192.0.2.6"), T0);
        let lock = PeerLock {
            peer: ip("192.0.2.9"),
            until: at(300),
        };
        store.save(|| &both, || vec![("aaaaaaaaaaaa".into(), lock)], now(0));

        let one = set(&["aaaaaaaaaaaa"]);
        let reloaded = UsageStore::load(dir.path(), &one);
        assert!(reloaded.has_changes(), "a file with locks is rewritten");
        reloaded.save(|| &one, Vec::new, now(1));
        let snapshot = read_snapshot(dir.path()).unwrap();
        assert_eq!(
            snapshot.credentials.keys().collect::<Vec<_>>(),
            ["aaaaaaaaaaaa"]
        );
        assert_eq!(snapshot.credentials["aaaaaaaaaaaa"].locks, vec![]);
        assert_eq!(snapshot.credentials["aaaaaaaaaaaa"].last_used, Some(T0));
    }

    #[test]
    fn an_id_revoked_while_stopped_is_rewritten_out() {
        let dir = tempfile::tempdir().unwrap();
        let both = set(&["aaaaaaaaaaaa", "bbbbbbbbbbbb"]);
        let store = UsageStore::load(dir.path(), &both);
        store.record_use("aaaaaaaaaaaa", ip("192.0.2.5"), T0);
        store.record_use("bbbbbbbbbbbb", ip("192.0.2.6"), T0);
        store.save(|| &both, Vec::new, now(0));

        assert!(!UsageStore::load(dir.path(), &both).has_changes());
        let one = set(&["aaaaaaaaaaaa"]);
        let reloaded = UsageStore::load(dir.path(), &one);
        assert!(reloaded.has_changes(), "a dropped id is a change");
        reloaded.save(|| &one, Vec::new, now(1));
        assert_eq!(
            read_snapshot(dir.path())
                .unwrap()
                .credentials
                .keys()
                .collect::<Vec<_>>(),
            ["aaaaaaaaaaaa"]
        );
    }

    #[test]
    fn a_corrupt_or_foreign_file_loads_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(STATE_FILE);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let credentials = set(&["aaaaaaaaaaaa"]);
        for text in ["{not json", r#"{"version":2,"credentials":{}}"#] {
            std::fs::write(&path, text).unwrap();
            assert!(read_snapshot(dir.path()).is_err(), "{text}");
            let store = UsageStore::load(dir.path(), &credentials);
            assert!(store.records.is_empty());
            assert!(!store.has_changes());
        }
        assert_eq!(
            read_snapshot(&dir.path().join("missing")).unwrap(),
            UsageSnapshot::default()
        );
    }

    #[test]
    fn the_file_holds_no_secret_and_no_hash() {
        let dir = tempfile::tempdir().unwrap();
        let credentials = set(&["aaaaaaaaaaaa"]);
        let store = UsageStore::load(dir.path(), &credentials);
        store.record_use("aaaaaaaaaaaa", ip("192.0.2.5"), T0);
        store.note_client("aaaaaaaaaaaa", "agent", "1");
        store.save(|| &credentials, Vec::new, now(0));
        let text = std::fs::read_to_string(dir.path().join(STATE_FILE)).unwrap();
        assert!(!text.contains(&hash_token(SECRET)));
        assert!(!text.contains(SECRET));
        assert!(!text.contains("wmc1_"));
        assert!(!text.contains("hash"));
    }

    #[test]
    fn client_info_is_cut_and_cleaned_when_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let credentials = set(&["aaaaaaaaaaaa"]);
        let store = UsageStore::load(dir.path(), &credentials);
        let hostile = format!("\u{1b}[2K\u{202E}{}", "x".repeat(10_000));
        store.note_client("aaaaaaaaaaaa", &hostile, &hostile);
        let usage = store.records.get("aaaaaaaaaaaa").unwrap().clone();
        for field in [usage.client_name.unwrap(), usage.client_version.unwrap()] {
            assert_eq!(field.chars().count(), 64);
            assert!(field.starts_with("\u{FFFD}[2K\u{FFFD}x"));
            assert!(!field.contains('\u{1b}'));
            assert!(!field.contains('\u{202E}'));
        }
    }

    #[test]
    fn saves_at_most_once_a_minute_unless_a_lock_starts() {
        let dir = tempfile::tempdir().unwrap();
        let credentials = set(&["aaaaaaaaaaaa"]);
        let store = UsageStore::load(dir.path(), &credentials);
        assert!(!store.due(now(0)), "nothing changed");
        store.record_use("aaaaaaaaaaaa", ip("192.0.2.5"), T0);
        assert!(store.due(now(0)), "first change, no save yet");
        store.save(|| &credentials, Vec::new, now(0));
        assert!(!store.due(now(1)));
        store.record_use("aaaaaaaaaaaa", ip("192.0.2.5"), at(1));
        assert!(!store.due(now(59)));
        assert!(store.due(now(60)));
        store.save(|| &credentials, Vec::new, now(60));
        store.note_lock();
        assert!(store.due(now(61)), "a lock event does not wait");
    }

    #[test]
    fn a_failed_save_keeps_the_changes_for_the_next_interval() {
        let dir = tempfile::tempdir().unwrap();
        // A file where the state directory should be makes the write fail.
        let state_dir = dir.path().join("state");
        std::fs::write(&state_dir, "").unwrap();
        let credentials = set(&["aaaaaaaaaaaa"]);
        let store = UsageStore::load(&state_dir, &credentials);
        store.record_use("aaaaaaaaaaaa", ip("192.0.2.5"), T0);
        store.save(|| &credentials, Vec::new, now(0));
        assert!(store.has_changes());
        assert!(!store.due(now(10)));
        assert!(store.due(now(60)));
    }

    #[test]
    fn saved_locks_are_bounded_per_credential() {
        let dir = tempfile::tempdir().unwrap();
        let credentials = set(&["aaaaaaaaaaaa"]);
        let store = UsageStore::load(dir.path(), &credentials);
        let locks = (0..100u8)
            .map(|n| {
                (
                    "aaaaaaaaaaaa".to_string(),
                    PeerLock {
                        peer: IpAddr::from([198, 51, 100, n]),
                        until: at(i64::from(n)),
                    },
                )
            })
            .collect();
        let snapshot = store.snapshot(&credentials, locks, T0);
        let saved = &snapshot.credentials["aaaaaaaaaaaa"].locks;
        assert_eq!(saved.len(), LOCKS_PER_CREDENTIAL);
        assert_eq!(saved[0].until, at(99));
    }

    #[test]
    fn a_wall_clock_step_back_does_not_pause_saves() {
        let dir = tempfile::tempdir().unwrap();
        let credentials = set(&["aaaaaaaaaaaa"]);
        let store = UsageStore::load(dir.path(), &credentials);
        store.record_use("aaaaaaaaaaaa", ip("192.0.2.5"), T0);
        store.save(|| &credentials, Vec::new, now(0));
        store.record_use("aaaaaaaaaaaa", ip("192.0.2.5"), T0);
        let back = Now {
            wall: T0 - time::Duration::hours(1),
            ..now(60)
        };
        assert!(store.due(back));
    }

    #[test]
    fn a_lock_during_a_save_flags_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        let credentials = set(&["aaaaaaaaaaaa"]);
        let store = UsageStore::load(dir.path(), &credentials);
        store.record_use("aaaaaaaaaaaa", ip("192.0.2.5"), T0);
        store.save(
            || &credentials,
            || {
                store.note_lock();
                Vec::new()
            },
            now(0),
        );
        assert!(store.has_changes());
        assert!(store.due(now(1)));
    }

    #[test]
    fn a_reload_during_a_save_flags_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        let both = set(&["aaaaaaaaaaaa", "bbbbbbbbbbbb"]);
        let one = set(&["aaaaaaaaaaaa"]);
        let store = UsageStore::load(dir.path(), &both);
        let lock = PeerLock {
            peer: ip("192.0.2.9"),
            until: at(300),
        };
        store.save(
            || {
                // A reload revokes an id just as the save reads the old set.
                store.retain(&both, &one);
                &both
            },
            || vec![("bbbbbbbbbbbb".into(), lock)],
            now(0),
        );
        let saved = read_snapshot(dir.path()).unwrap();
        assert!(saved.credentials.contains_key("bbbbbbbbbbbb"));
        assert!(
            store.has_changes(),
            "the next save must drop the revoked id"
        );
    }
}

//! The credentials in a store, kept to refuse a bad bearer with no lock.

use std::path::Path;
use std::sync::{PoisonError, RwLock};
use std::time::Duration;

use crate::auth::token::verify_token;
use crate::config::write_lock::{acquire_for_migration_within, MigrationWriteLock};
use crate::private_store::FileStamp;

/// The store stays the only authority that accepts a credential: this set only
/// refuses early. It must never refuse a credential the store would accept.
#[derive(Default)]
pub(crate) struct CredentialSet {
    known: RwLock<Option<Known>>,
}

struct Known {
    stamp: FileStamp,
    hashes: Vec<String>,
}

impl Known {
    fn holds(&self, credential: &str) -> bool {
        // Compare every row.
        self.hashes
            .iter()
            .filter(|hash| verify_token(credential, hash))
            .count()
            > 0
    }
}

impl CredentialSet {
    /// Whether `credential` goes on to the store. `false` is proved against
    /// the file as it stands, so the caller refuses and counts it. An error
    /// means that could not be proved with no wait: answer 503, uncounted.
    ///
    /// A match needs no proof, because the store decides next. Taking it first
    /// also spares a good peer the 503 it would get whenever `touch_peer` has
    /// moved the stamp under a held lock.
    pub(crate) fn admits(
        &self,
        master: &Path,
        credential: &str,
        load: impl FnOnce(&MigrationWriteLock) -> anyhow::Result<(FileStamp, Vec<String>)>,
    ) -> anyhow::Result<bool> {
        if let Some(known) = self
            .known
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            if known.holds(credential) {
                return Ok(true);
            }
            if known.stamp.is_current() {
                return Ok(false);
            }
        }
        let guard = acquire_for_migration_within(master, Duration::ZERO)?;
        let (stamp, hashes) = load(&guard)?;
        let fresh = Known { stamp, hashes };
        let admitted = fresh.holds(credential);
        *self.known.write().unwrap_or_else(PoisonError::into_inner) = Some(fresh);
        Ok(admitted)
    }

    /// Take the store as a writer left it, under the guard it wrote with, so a
    /// credential it added is a match before the lock goes. A read that fails
    /// leaves the set cold: the next miss looks again.
    pub(crate) fn refresh(
        &self,
        _guard: &MigrationWriteLock,
        read: anyhow::Result<(FileStamp, Vec<String>)>,
    ) {
        *self.known.write().unwrap_or_else(PoisonError::into_inner) =
            read.ok().map(|(stamp, hashes)| Known { stamp, hashes });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::token::hash_token;
    use crate::config::write_lock::acquire_for_migration;
    use crate::private_store::PrivateStore;
    use std::time::{Instant, SystemTime};

    const STORE: &str = ".warden-credential-set-test";
    const FILE: &str = "hashes.json";

    fn save(master: &Path, hashes: &[String]) {
        let guard = acquire_for_migration(master).unwrap();
        PrivateStore::open(&guard, STORE)
            .unwrap()
            .write(FILE, &serde_json::to_vec(hashes).unwrap())
            .unwrap();
    }

    fn load(guard: &MigrationWriteLock) -> anyhow::Result<(FileStamp, Vec<String>)> {
        let files = PrivateStore::open(guard, STORE)?;
        let hashes = match files.read(FILE, 4096)? {
            Some(bytes) => serde_json::from_slice(&bytes)?,
            None => Vec::new(),
        };
        Ok((files.stamp(FILE)?, hashes))
    }

    fn path(guard: &MigrationWriteLock) -> std::path::PathBuf {
        crate::config::state_dir::for_config_parent(&guard.identity().root)
            .join(STORE)
            .join(crate::private_store::plain_namespace(
                guard.canonical_master(),
            ))
            .join(FILE)
    }

    fn fixture() -> (tempfile::TempDir, std::path::PathBuf, CredentialSet) {
        let directory = tempfile::tempdir().unwrap();
        let master = directory.path().join("config.toml");
        (directory, master, CredentialSet::default())
    }

    #[test]
    fn a_proved_miss_is_false_with_the_lock_held_and_no_wait() {
        let (_directory, master, set) = fixture();
        save(&master, &[hash_token("good")]);
        assert!(set.admits(&master, "good", load).unwrap());
        let _holder = acquire_for_migration(&master).unwrap();
        let started = Instant::now();
        assert!(!set.admits(&master, "wrong", load).unwrap());
        assert!(set.admits(&master, "good", load).unwrap());
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_credential_saved_by_any_writer_is_never_refused() {
        let (_directory, master, set) = fixture();
        save(&master, &[hash_token("old")]);
        assert!(!set.admits(&master, "new", load).unwrap());
        save(&master, &[hash_token("old"), hash_token("new")]);
        assert!(set.admits(&master, "new", load).unwrap());
    }

    #[test]
    fn a_stale_set_with_the_lock_busy_is_an_error_at_once() {
        let (_directory, master, set) = fixture();
        save(&master, &[hash_token("old")]);
        assert!(set.admits(&master, "old", load).unwrap());
        save(&master, &[hash_token("old"), hash_token("new")]);
        let _holder = acquire_for_migration(&master).unwrap();
        let started = Instant::now();
        let error = set.admits(&master, "new", load).unwrap_err();
        assert!(crate::config::write_lock::client_text(&error).is_some());
        assert!(started.elapsed() < Duration::from_secs(1));
        // A match of any vintage still goes on to the store.
        assert!(set.admits(&master, "old", load).unwrap());
    }

    #[test]
    fn a_refresh_under_the_writer_guard_admits_with_the_lock_still_held() {
        let (_directory, master, set) = fixture();
        save(&master, &[hash_token("old")]);
        assert!(set.admits(&master, "old", load).unwrap());
        let guard = acquire_for_migration(&master).unwrap();
        PrivateStore::open(&guard, STORE)
            .unwrap()
            .write(FILE, &serde_json::to_vec(&[hash_token("new")]).unwrap())
            .unwrap();
        set.refresh(&guard, load(&guard));
        assert!(set.admits(&master, "new", load).unwrap());
        assert!(!set.admits(&master, "wrong", load).unwrap());
        // A failed read leaves nothing to refuse from.
        set.refresh(&guard, Err(anyhow::anyhow!("unreadable")));
        assert!(set.admits(&master, "wrong", load).is_err());
    }

    #[test]
    fn an_empty_cold_set_with_the_lock_busy_is_an_error() {
        let (_directory, master, set) = fixture();
        let _holder = acquire_for_migration(&master).unwrap();
        assert!(set.admits(&master, "any", load).is_err());
    }

    #[test]
    fn a_file_that_appears_or_goes_moves_the_stamp() {
        let (_directory, master, set) = fixture();
        assert!(!set.admits(&master, "new", load).unwrap());
        {
            let _holder = acquire_for_migration(&master).unwrap();
            assert!(!set.admits(&master, "new", load).unwrap());
        }
        save(&master, &[hash_token("new")]);
        assert!(set.admits(&master, "new", load).unwrap());

        let guard = acquire_for_migration(&master).unwrap();
        let files = PrivateStore::open(&guard, STORE).unwrap();
        files.remove(FILE).unwrap();
        drop(files);
        // Gone from the file, so the next miss has to look again.
        assert!(set.admits(&master, "wrong", load).is_err());
        drop(guard);
        assert!(!set.admits(&master, "wrong", load).unwrap());
    }

    #[test]
    fn an_edit_in_place_moves_the_stamp() {
        let (_directory, master, set) = fixture();
        save(&master, &[hash_token("first")]);
        assert!(!set.admits(&master, "second", load).unwrap());
        let guard = acquire_for_migration(&master).unwrap();
        let bytes = serde_json::to_vec(&[hash_token("second")]).unwrap();
        std::fs::write(path(&guard), bytes).unwrap();
        drop(guard);
        assert!(set.admits(&master, "second", load).unwrap());
    }

    /// A rename allocates the stage while the old file lives, so an inode
    /// number can come back after two saves. One tick and one length hide
    /// nothing while the set pins what it read. This only bites where the
    /// filesystem reuses inode numbers at once, as ext4 does: on tmpfs and
    /// btrfs it passes with the pin removed.
    #[test]
    fn two_saves_in_one_tick_with_one_length_still_move_the_stamp() {
        let (_directory, master, set) = fixture();
        let tick = SystemTime::now();
        let set_tick = || {
            let guard = acquire_for_migration(&master).unwrap();
            std::fs::File::open(path(&guard))
                .unwrap()
                .set_modified(tick)
                .unwrap();
        };
        save(&master, &[hash_token("first")]);
        set_tick();
        assert!(!set.admits(&master, "second", load).unwrap());
        save(&master, &[hash_token("other")]);
        set_tick();
        save(&master, &[hash_token("second")]);
        set_tick();
        assert!(set.admits(&master, "second", load).unwrap());
    }
}

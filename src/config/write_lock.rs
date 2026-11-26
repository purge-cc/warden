//! Directory flock lets readers synchronize without creating filesystem metadata.
//! Writers also keep a stable side lock across config-file renames.
//! Every participant must lock the directory first; older side-only lockers cannot
//! synchronize these readers. Unsupported directory flock fails closed.

use std::cell::RefCell;
use std::ffi::{CString, OsStr};
use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{ensure, Context};

use super::{migration_journal, relocate_receipt};

pub(crate) const WRITE_LOCK_FILE: &str = ".warden-config.lock";
pub(crate) const WRITE_STAGE_PREFIX: &str = ".warden-write-";
pub(crate) const POLICY_TRANSACTION_STORE_DIR: &str = ".warden-policy-transactions";
pub(crate) const POLICY_RECEIPT_STORE_DIR: &str = ".warden-policy-receipts";
/// Every name under this prefix belongs to agent access and is never config:
/// the pair directory below, the usage state directory, the restore marker,
/// and any `.warden-agent-env-*` file kept beside them. Backup skips these
/// names in every layout. Relocate leaves them in place going forward, and
/// going back it refuses one it finds in the `/etc` root.
pub(crate) const AGENT_PREFIX: &str = ".warden-agent-";
/// What a `--env-file` inside the config or state directory must start with.
pub(crate) const AGENT_ENV_PREFIX: &str = ".warden-agent-env-";
/// The generated agent certificate and key, in the node-local state
/// directory. In a self-contained tree that is the config root.
pub(crate) const AGENT_TLS_DIR: &str = ".warden-agent-tls";
pub(crate) const LOCK_DEADLINE: Duration = Duration::from_secs(30);
const LOCK_POLL: Duration = Duration::from_millis(10);

pub(crate) fn reserved_component(name: &OsStr) -> bool {
    reserved_name(name)
        || staged_target(name).is_some_and(|target| reserved_name(OsStr::new(target)))
}

/// The name `hardened_atomic_write` staged `.NAME.tmp-PID-SEQ` from. A crash
/// leaves the staged file, and a backup must not archive what its target's
/// name keeps out. Strict: both stamps are digits, and the strip happens once.
fn staged_target(name: &OsStr) -> Option<&str> {
    let (target, stamp) = name.to_str()?.strip_prefix('.')?.rsplit_once(".tmp-")?;
    let (pid, seq) = stamp.split_once('-')?;
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    (digits(pid) && digits(seq)).then_some(target)
}

fn reserved_name(name: &OsStr) -> bool {
    // Relocate receipts are staged as `<name>.next` before their rename.
    let receipt = name
        .as_bytes()
        .strip_suffix(b".next")
        .unwrap_or(name.as_bytes());
    name == WRITE_LOCK_FILE
        || name.as_bytes().starts_with(WRITE_STAGE_PREFIX.as_bytes())
        || name == OsStr::new(POLICY_TRANSACTION_STORE_DIR)
        || name == OsStr::new(POLICY_RECEIPT_STORE_DIR)
        || name == OsStr::new(".warden-cluster-publications")
        || name == OsStr::new(".warden-cluster-ownership")
        || name == OsStr::new(".warden-cluster-peers")
        || name == OsStr::new(".warden-node-membership")
        || name == OsStr::new(".warden-node-lifecycle")
        || name == OsStr::new(".warden-node-corpus")
        || name == OsStr::new(".warden-node-control")
        // The TUI's private store: node-local state, never config.
        || name == OsStr::new(".warden-tui-uor")
        || name.as_bytes().starts_with(AGENT_PREFIX.as_bytes())
        || name == migration_journal::TXN_DIR_NAME
        || name
            .as_bytes()
            .starts_with(migration_journal::CLEANUP_DIR_PREFIX.as_bytes())
        || name
            .as_bytes()
            .starts_with(migration_journal::FINALIZED_DIR_PREFIX.as_bytes())
        || receipt == relocate_receipt::ACTIVE.as_bytes()
        || receipt == relocate_receipt::DONE.as_bytes()
}

#[derive(Debug, thiserror::Error)]
#[error("config path is not a regular file: {0}")]
pub(crate) struct NonRegularMaster(pub(crate) PathBuf);

/// A config lock that could not be taken. The Display is the full detail for
/// the daemon log and the CLI; [`client_text`] is what a remote client gets.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ConfigLockError {
    #[error(
        "lock {what} {}: another warden process holds the config tree lock (waited {wait:?}); {holder}; Nothing was written",
        .path.display()
    )]
    Busy {
        what: &'static str,
        path: PathBuf,
        wait: Duration,
        holder: String,
    },
    #[error("{0}")]
    Refused(String),
    /// The config directory or the path to its master cannot be reached,
    /// opened or created.
    #[error("{0}")]
    Unavailable(String),
}

/// The fixed text for a REST or MCP client: no path, uid or holder.
/// `None` when `error` is not a config lock error.
pub(crate) fn client_text(error: &anyhow::Error) -> Option<String> {
    let lock = error
        .downcast_ref::<ConfigLockError>()
        .or_else(|| error.chain().find_map(|cause| cause.downcast_ref()))?;
    Some(match lock {
        ConfigLockError::Busy { wait, .. } => format!(
            "another warden process holds the config tree lock (waited {}s); nothing was written",
            wait.as_secs()
        ),
        ConfigLockError::Refused(_) => {
            "the config lock failed its safety check; see the daemon log; nothing was written"
                .into()
        }
        ConfigLockError::Unavailable(_) => {
            "the config directory cannot be opened; see the daemon log; nothing was written".into()
        }
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfigTreeIdentity {
    pub(crate) canonical_master: PathBuf,
    pub(crate) root: PathBuf,
    pub(crate) lock_path: PathBuf,
    pub(crate) txn_dir: PathBuf,
    // The existing ancestor pins identity even before a new root is created.
    anchor: PathBuf,
    anchor_inode: (u64, u64),
}

impl ConfigTreeIdentity {
    #[allow(dead_code, reason = "standalone identity inspection API")]
    pub(crate) fn resolve(requested_master: &Path) -> anyhow::Result<Self> {
        let cwd =
            std::env::current_dir().map_err(|e| failed("read the current directory".into(), e))?;
        Self::resolve_from(requested_master, &cwd)
    }

    fn resolve_from(requested_master: &Path, cwd: &Path) -> anyhow::Result<Self> {
        Ok(Self::resolve_with_master_from(requested_master, cwd)?.0)
    }

    fn resolve_with_master_from(
        requested_master: &Path,
        cwd: &Path,
    ) -> anyhow::Result<(Self, Option<File>)> {
        ensure!(
            !requested_master.as_os_str().is_empty() && requested_master.file_name().is_some(),
            "master config path must name a file: {}",
            requested_master.display()
        );
        let (canonical_master, master) =
            super::tree_io::resolve_global_entry_from(requested_master, cwd)?;
        ensure!(
            !matches!(
                requested_master
                    .as_os_str()
                    .as_bytes()
                    .rsplit(|b| *b == b'/')
                    .next(),
                Some(b"" | b"." | b"..")
            ),
            "master config path must name a file: {}",
            requested_master.display()
        );
        ensure!(
            !canonical_master
                .components()
                .any(|part| reserved_component(part.as_os_str())),
            "reserved config namespace cannot contain a master: {}",
            canonical_master.display()
        );
        if let Some(file) = &master {
            let meta = file.metadata().map_err(|e| {
                failed(
                    format!("inspect config master {}", canonical_master.display()),
                    e,
                )
            })?;
            ensure!(meta.is_file(), NonRegularMaster(canonical_master.clone()));
        }
        let root = canonical_master
            .parent()
            .context("master config path has no parent")?
            .to_path_buf();
        let mut anchor = root.clone();
        let meta = loop {
            match std::fs::symlink_metadata(&anchor) {
                Ok(meta) => break meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    ensure!(anchor.pop(), "config root has no existing ancestor");
                }
                Err(e) => return Err(e.into()),
            }
        };
        ensure!(
            meta.is_dir(),
            "config root ancestor is not a directory: {}",
            anchor.display()
        );
        Ok((
            Self {
                lock_path: root.join(WRITE_LOCK_FILE),
                txn_dir: root.join(migration_journal::TXN_DIR_NAME),
                canonical_master,
                root,
                anchor,
                anchor_inode: inode(&meta),
            },
            master,
        ))
    }

    fn verify_master_from(&self, master: &Path, cwd: &Path) -> anyhow::Result<Option<File>> {
        self.open_root(false).map_err(root_unavailable)?;
        let (requested, file) = Self::resolve_with_master_from(master, cwd)
            .map_err(|err| unresolved(&cwd.join(master), err))?;
        ensure!(
            &requested == self,
            ConfigLockError::Refused(format!(
                "config guard belongs to {}, not {}",
                self.canonical_master.display(),
                master.display()
            ))
        );
        Ok(file)
    }

    /// Check that another spelling of the master names this tree.
    fn verify_spelling(&self, master: &Path, cwd: &Path) -> anyhow::Result<()> {
        let resolved = Self::resolve_from(master, cwd).map_err(|err| {
            if err.downcast_ref::<io::Error>().is_none() {
                return err;
            }
            // The loader reads the OS error number, so the io error stays below.
            let step = format!(
                "resolve config master {}: {}",
                cwd.join(master).display(),
                err.root_cause()
            );
            err.context(ConfigLockError::Unavailable(step))
        })?;
        ensure!(
            resolved == *self,
            ConfigLockError::Refused(format!(
                "config guard belongs to {}, not {}",
                self.canonical_master.display(),
                master.display()
            ))
        );
        Ok(())
    }

    pub(crate) fn open_root(&self, create: bool) -> anyhow::Result<File> {
        // O_PATH preserves traversal through searchable but unreadable ancestors.
        let access = if self.root == Path::new("/") {
            libc::O_RDONLY
        } else {
            libc::O_PATH
        };
        let mut dir = OpenOptions::new()
            .read(true)
            .custom_flags(access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open("/")
            .map_err(|e| {
                failed(
                    "open config directory / without following symlinks".into(),
                    e,
                )
            })?;
        let mut path = PathBuf::from("/");
        self.check_anchor(&path, &dir)?;
        for component in self.root.components() {
            let Component::Normal(name) = component else {
                continue;
            };
            path.push(name);
            let access = if path == self.root {
                libc::O_RDONLY
            } else {
                libc::O_PATH
            };
            let next = match open_at(&dir, name, access | libc::O_DIRECTORY, 0) {
                Ok(next) => next,
                Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
                    let parent_path = path.parent().unwrap_or(Path::new("/"));
                    let at = |step: &str, dir: &Path| {
                        format!("{step} config directory {}", dir.display())
                    };
                    let parent =
                        open_at(&dir, OsStr::new("."), libc::O_RDONLY | libc::O_DIRECTORY, 0)
                            .map_err(|e| failed(at("open", parent_path), e))?;
                    let name_c = CString::new(name.as_bytes())
                        .map_err(|e| failed(at("create", &path), e))?;
                    #[cfg(test)]
                    test_event(TestEvent::BeforeMkdir);
                    let rc = unsafe { libc::mkdirat(dir.as_raw_fd(), name_c.as_ptr(), 0o750) };
                    let created = rc == 0;
                    if !created {
                        let error = io::Error::last_os_error();
                        if error.kind() != io::ErrorKind::AlreadyExists {
                            return Err(failed(at("create", &path), error));
                        }
                    }
                    let next = open_at(&dir, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)
                        .map_err(|e| failed(at("open", &path), e))?;
                    if created {
                        let owner = dir
                            .metadata()
                            .map_err(|e| failed(at("inspect", parent_path), e))?;
                        preserve_owner(&next, &owner)
                            .map_err(|e| failed(at("preserve the owner of", &path), e))?;
                        next.set_permissions(std::fs::Permissions::from_mode(0o750))
                            .map_err(|e| failed(at("set the mode of", &path), e))?;
                        next.sync_all().map_err(|e| failed(at("sync", &path), e))?;
                        parent
                            .sync_all()
                            .map_err(|e| failed(at("sync", parent_path), e))?;
                    }
                    next
                }
                Err(e) => {
                    return Err(failed(
                        format!(
                            "open config directory {} without following symlinks",
                            path.display()
                        ),
                        e,
                    ))
                }
            };
            self.check_anchor(&path, &next)?;
            dir = next;
        }
        Ok(dir)
    }

    fn check_anchor(&self, path: &Path, file: &File) -> anyhow::Result<()> {
        if path == self.anchor {
            let meta = file
                .metadata()
                .map_err(|e| failed(format!("inspect config directory {}", path.display()), e))?;
            ensure!(
                inode(&meta) == self.anchor_inode,
                "config root changed while acquiring its lock: {}",
                path.display()
            );
        }
        Ok(())
    }

    pub(crate) fn owner_metadata(&self, root: &File) -> anyhow::Result<Metadata> {
        let path = &self.canonical_master;
        let inspect = || format!("inspect canonical master ownership {}", path.display());
        match open_at(
            root,
            path.file_name()
                .with_context(|| format!("master filename of {}", path.display()))?,
            libc::O_PATH,
            0,
        ) {
            Ok(master) => {
                let meta = master.metadata().map_err(|e| failed(inspect(), e))?;
                ensure!(
                    meta.is_file(),
                    "master config must be a regular file: {}",
                    path.display()
                );
                Ok(meta)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => root.metadata().map_err(|e| {
                failed(
                    format!("inspect config directory ownership {}", self.root.display()),
                    e,
                )
            }),
            Err(e) => Err(failed(inspect(), e)),
        }
    }
}

pub(crate) fn resolve_path(requested: &Path) -> anyhow::Result<PathBuf> {
    // An absolute path needs no cwd, so a deleted cwd cannot fail it.
    let cwd = if requested.is_absolute() {
        PathBuf::from("/")
    } else {
        std::env::current_dir().map_err(|e| failed("read the current directory".into(), e))?
    };
    super::tree_io::resolve_global_from(requested, &cwd)
}

pub(crate) fn open_at(dir: &File, name: &OsStr, flags: i32, mode: u32) -> io::Result<File> {
    let name = CString::new(name.as_bytes())?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::mode_t,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

pub(crate) fn preserve_owner(file: &File, owner: &Metadata) -> anyhow::Result<()> {
    if unsafe { libc::geteuid() } == 0 {
        let rc = unsafe { libc::fchown(file.as_raw_fd(), owner.uid(), owner.gid()) };
        if rc != 0 {
            return Err(io::Error::last_os_error()).context("preserve config ownership");
        }
    }
    Ok(())
}

/// A file whose `flock` is released by `LOCK_UN` on drop, not by close.
///
/// A child forked by another thread shares the open file description until
/// close-on-exec runs, so closing our descriptor alone can leave the lock
/// held. `LOCK_UN` releases it for every descriptor sharing the description.
#[derive(Debug)]
pub struct Flocked(pub(crate) File);

impl std::ops::Deref for Flocked {
    type Target = File;
    fn deref(&self) -> &File {
        &self.0
    }
}

impl std::ops::DerefMut for Flocked {
    fn deref_mut(&mut self) -> &mut File {
        &mut self.0
    }
}

impl Drop for Flocked {
    fn drop(&mut self) {
        // SAFETY: the descriptor stays open until the field drops after this.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn inode(meta: &Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

#[must_use = "dropping the guard releases the config tree lock"]
#[derive(Debug)]
pub struct ConfigWriteLock {
    _side_file: Flocked,
    side_lock_owner: (u32, u32),
    _root: Flocked,
    identity: ConfigTreeIdentity,
    cwd: PathBuf,
    requested: PathBuf,
    root_alias: Option<PathBuf>,
    master: RefCell<Option<File>>,
}

#[must_use = "dropping the guard releases the config tree lock"]
#[derive(Debug)]
pub(crate) struct ConfigReadLock {
    _root: Flocked,
    identity: ConfigTreeIdentity,
    cwd: PathBuf,
    requested: PathBuf,
    root_alias: Option<PathBuf>,
    master: RefCell<Option<File>>,
}

#[must_use = "dropping the guard releases the config tree lock"]
#[derive(Debug)]
pub(crate) struct MigrationWriteLock(ConfigWriteLock);

macro_rules! identity_accessors {
    () => {
        pub(crate) fn tree_io(&self) -> super::tree_io::TreeIo<'_> {
            super::tree_io::TreeIo {
                identity: &self.identity,
                root: &self._root,
                cwd: &self.cwd,
                requested: &self.requested,
                root_alias: self.root_alias.as_deref(),
                master: &self.master,
            }
        }
        pub(crate) fn verify_master(&self, master: &Path) -> anyhow::Result<()> {
            if self.cwd.join(master).as_os_str() == self.requested.as_os_str()
                || master.as_os_str() == self.canonical_master().as_os_str()
            {
                return Ok(());
            }
            self.identity.verify_spelling(master, &self.cwd)
        }
        pub(crate) fn identity(&self) -> &ConfigTreeIdentity {
            &self.identity
        }
        pub(crate) fn canonical_master(&self) -> &Path {
            &self.identity.canonical_master
        }
        #[allow(dead_code, reason = "guarded mutation API")]
        pub(crate) fn resolve_member(&self, path: &Path) -> anyhow::Result<PathBuf> {
            Ok(self.tree_io().plan_target(path)?.display().to_path_buf())
        }
    };
}

impl ConfigWriteLock {
    identity_accessors!();

    pub(crate) fn admitted_side_lock_owner(&self) -> anyhow::Result<(u32, u32)> {
        let meta = self
            ._side_file
            .metadata()
            .map_err(|err| lock_refused("inspect config lock", &self.identity.lock_path, err))?;
        ensure!(
            meta.is_file()
                && meta.nlink() == 1
                && meta.mode() & 0o7777 == 0o600
                && (meta.uid(), meta.gid()) == self.side_lock_owner,
            "config side lock changed after admission: {}",
            self.identity.lock_path.display()
        );
        Ok(self.side_lock_owner)
    }

    pub fn path(&self) -> &Path {
        &self.identity.lock_path
    }
}

impl ConfigReadLock {
    pub(crate) fn tree_io(&self) -> super::tree_io::TreeIo<'_> {
        super::tree_io::TreeIo {
            identity: &self.identity,
            root: &self._root,
            cwd: &self.cwd,
            requested: &self.requested,
            root_alias: self.root_alias.as_deref(),
            master: &self.master,
        }
    }

    #[allow(dead_code, reason = "guarded backup seam")]
    pub(crate) fn verify_master(&self, master: &Path) -> anyhow::Result<()> {
        if self.cwd.join(master).as_os_str() == self.requested.as_os_str()
            || master.as_os_str() == self.canonical_master().as_os_str()
        {
            return Ok(());
        }
        self.identity.verify_spelling(master, &self.cwd)
    }

    #[allow(dead_code, reason = "guarded backup seam")]
    pub(crate) fn canonical_master(&self) -> &Path {
        &self.identity.canonical_master
    }

    #[cfg(test)]
    pub(crate) fn identity(&self) -> &ConfigTreeIdentity {
        &self.identity
    }
}

impl MigrationWriteLock {
    pub(crate) fn tree_io(&self) -> super::tree_io::TreeIo<'_> {
        self.0.tree_io()
    }
    pub(crate) fn verify_master(&self, master: &Path) -> anyhow::Result<()> {
        self.0.verify_master(master)
    }
    pub(crate) fn identity(&self) -> &ConfigTreeIdentity {
        self.0.identity()
    }
    pub(crate) fn canonical_master(&self) -> &Path {
        self.0.canonical_master()
    }

    /// Refuse mutations when the canonical root no longer names the locked directory.
    pub(crate) fn verify_root_linked(&self) -> anyhow::Result<()> {
        let root = &self.identity().root;
        let linked = self.identity().open_root(false).map_err(|e| {
            failed(
                "locked config root is no longer linked at its canonical path".into(),
                e,
            )
        })?;
        let inspect = |e| failed(format!("inspect config directory {}", root.display()), e);
        ensure!(
            inode(&linked.metadata().map_err(inspect)?)
                == inode(&self.0._root.metadata().map_err(inspect)?),
            "locked config root was replaced: {}",
            root.display()
        );
        Ok(())
    }
    #[allow(dead_code, reason = "guarded mutation API")]
    pub(crate) fn write_guard(&self) -> &ConfigWriteLock {
        &self.0
    }
}

pub fn acquire_for_write(master: &Path) -> anyhow::Result<ConfigWriteLock> {
    acquire_for_write_within(master, LOCK_DEADLINE)
}

/// [`acquire_for_write`] on the lock a private store asks for, for a writer
/// that reads one and keeps this lock for the whole run. Unlike
/// [`acquire_for_migration`], it keeps the normal-write refusal.
pub(crate) fn acquire_for_write_with_store(master: &Path) -> anyhow::Result<MigrationWriteLock> {
    Ok(MigrationWriteLock(acquire_for_write(master)?))
}

/// [`acquire_for_write`] with a shorter wait for a caller that must answer
/// before its own deadline.
pub(crate) fn acquire_for_write_within(
    master: &Path,
    wait: Duration,
) -> anyhow::Result<ConfigWriteLock> {
    let guard = acquire_write_with_deadline(master, wait)?;
    migration_journal::refuse_normal_write(guard.tree_io())?;
    #[cfg(test)]
    test_event(TestEvent::WriteRootLocked);
    Ok(guard)
}

pub(crate) fn acquire_for_read(master: &Path) -> anyhow::Result<ConfigReadLock> {
    acquire_read_with_deadline(master, LOCK_DEADLINE)
}

#[cfg(test)]
pub(crate) fn acquire_for_read_with_timeout(
    master: &Path,
    wait: Duration,
) -> anyhow::Result<ConfigReadLock> {
    acquire_read_with_deadline(master, wait)
}

#[cfg(test)]
pub(crate) fn acquire_for_write_with_timeout(
    master: &Path,
    wait: Duration,
) -> anyhow::Result<ConfigWriteLock> {
    acquire_write_with_deadline(master, wait)
}

fn acquire_read_with_deadline(master: &Path, wait: Duration) -> anyhow::Result<ConfigReadLock> {
    let cwd = lock_cwd(master)?;
    let (identity, root, captured) = lock_root(master, &cwd, false, wait)?;
    let guard = ConfigReadLock {
        master: RefCell::new(captured),
        _root: root,
        root_alias: admitted_parent_alias(master, &cwd, &identity)?,
        identity,
        requested: cwd.join(master),
        cwd,
    };
    refuse_relocate_fence(&guard.identity)?;
    migration_journal::refuse_normal_access(guard.tree_io())?;
    #[cfg(test)]
    test_event(TestEvent::RootLocked);
    Ok(guard)
}

pub(crate) fn acquire_for_migration(master: &Path) -> anyhow::Result<MigrationWriteLock> {
    acquire_for_migration_within(master, LOCK_DEADLINE)
}

/// [`acquire_for_migration`] with a shorter wait for a caller that must answer
/// before its own deadline. A zero wait tries once.
pub(crate) fn acquire_for_migration_within(
    master: &Path,
    wait: Duration,
) -> anyhow::Result<MigrationWriteLock> {
    Ok(MigrationWriteLock(acquire_write_with_deadline(
        master, wait,
    )?))
}

/// Take the write lock of a tree that an active relocate receipt fences.
/// Only `config relocate` may pass the fence.
pub(crate) fn acquire_for_relocate(master: &Path) -> anyhow::Result<MigrationWriteLock> {
    Ok(MigrationWriteLock(acquire_write(
        master,
        LOCK_DEADLINE,
        false,
    )?))
}

/// Flocks that `config relocate` holds on an existing target root before it
/// may create anything there.
#[must_use = "dropping the probe releases the target root"]
#[derive(Debug)]
pub(crate) struct RelocateProbe {
    _root: Flocked,
    _lock: Option<Flocked>,
}

/// Hold the root flock and, when present, the side lock of the tree of
/// `master` without creating either. `None` means the root is absent.
pub(crate) fn probe_for_relocate(master: &Path) -> anyhow::Result<Option<RelocateProbe>> {
    let identity = ConfigTreeIdentity::resolve(master).map_err(|err| unresolved(master, err))?;
    match std::fs::symlink_metadata(&identity.root) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ConfigLockError::Unavailable(format!(
                "inspect config directory {}: {error}",
                identity.root.display()
            ))
            .into())
        }
        Ok(_) => {}
    }
    let root = identity.open_root(false).map_err(root_unavailable)?;
    let held = |file: &File, what: &Path| -> anyhow::Result<()> {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            anyhow::bail!(
                "NodeNotOffline: another warden process holds {}; stop it first",
                what.display()
            );
        }
        Err(lock_refused("lock", what, error).into())
    };
    held(&root, &identity.root)?;
    let root = Flocked(root);
    let lock = match super::tree_io::inspect_at(&root, OsStr::new(WRITE_LOCK_FILE))
        .map_err(|err| lock_refused("inspect config lock", &identity.lock_path, err))?
    {
        Some(file) => {
            let meta = file
                .metadata()
                .map_err(|err| lock_refused("inspect config lock", &identity.lock_path, err))?;
            validate_lock(&meta, &identity.owner_metadata(&root)?, &identity)?;
            let file = reopen_inspected(&file, libc::O_RDONLY)
                .map_err(|err| lock_open_error(err, &meta, &identity.lock_path))?;
            held(&file, &identity.lock_path)?;
            Some(Flocked(file))
        }
        None => None,
    };
    Ok(Some(RelocateProbe {
        _root: root,
        _lock: lock,
    }))
}

fn refuse_relocate_fence(identity: &ConfigTreeIdentity) -> anyhow::Result<()> {
    super::relocate_receipt::refuse_if_active(&super::state_dir::for_config_parent(&identity.root))
}

fn admitted_parent_alias(
    master: &Path,
    cwd: &Path,
    identity: &ConfigTreeIdentity,
) -> anyhow::Result<Option<PathBuf>> {
    let absolute = cwd.join(master);
    let parent = absolute
        .parent()
        .with_context(|| format!("master config path has no parent: {}", absolute.display()))?;
    let resolved = super::tree_io::resolve_global_from(parent, cwd)
        .map_err(|err| unresolved(&absolute, err))?;
    Ok((resolved == identity.root).then(|| parent.to_path_buf()))
}

fn lock_root(
    master: &Path,
    cwd: &Path,
    exclusive: bool,
    wait: Duration,
) -> anyhow::Result<(ConfigTreeIdentity, Flocked, Option<File>)> {
    let requested = cwd.join(master);
    let initial =
        ConfigTreeIdentity::resolve_from(master, cwd).map_err(|err| unresolved(&requested, err))?;
    if std::fs::metadata(&initial.canonical_master).is_ok() {
        std::fs::metadata(&requested)
            .map_err(|err| lock_refused("traverse requested master spelling", &requested, err))?;
    }
    let root = initial.open_root(exclusive).map_err(root_unavailable)?;
    let identity =
        ConfigTreeIdentity::resolve_from(master, cwd).map_err(|err| unresolved(&requested, err))?;
    ensure!(
        initial.root == identity.root && initial.canonical_master == identity.canonical_master,
        lock_refused(
            "lock config directory",
            &identity.root,
            "config identity changed while creating its root"
        )
    );
    let opened = root
        .metadata()
        .map_err(|err| lock_refused("inspect config directory", &identity.root, err))?;
    ensure!(
        inode(&opened) == identity.anchor_inode && identity.anchor == identity.root,
        lock_refused(
            "lock config directory",
            &identity.root,
            "config root changed while opening its lock"
        )
    );
    wait_for_flock(&root, exclusive, wait)
        .map_err(|err| lock_wait_error(err, "config directory", &identity.root, &root, wait))?;
    let root = Flocked(root);
    let verified = identity.verify_master_from(master, cwd)?;
    let captured = capture_master(&identity, &root, verified.as_ref())?;
    Ok((identity, root, captured))
}

fn acquire_write_with_deadline(master: &Path, wait: Duration) -> anyhow::Result<ConfigWriteLock> {
    acquire_write(master, wait, true)
}

fn acquire_write(master: &Path, wait: Duration, fenced: bool) -> anyhow::Result<ConfigWriteLock> {
    let started = Instant::now();
    // Directory-first ordering lets readers synchronize without side-file access.
    let cwd = lock_cwd(master)?;
    let (identity, root, captured) = lock_root(master, &cwd, true, wait)?;
    // Refuse before the side lock is created, so a fenced writer leaves no lock file.
    if fenced {
        refuse_relocate_fence(&identity)?;
    }
    let (owner, owner_path) = match captured.as_ref() {
        Some(master) => (master.metadata(), &identity.canonical_master),
        None => (root.metadata(), &identity.root),
    };
    let owner = owner.map_err(|err| lock_refused("inspect the owner of", owner_path, err))?;
    let name = OsStr::new(WRITE_LOCK_FILE);
    let flags = libc::O_RDWR | libc::O_NONBLOCK;
    let (file, created) = match open_at(&root, name, flags | libc::O_CREAT | libc::O_EXCL, 0o600) {
        Ok(file) => (file, true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (
            open_at(&root, name, libc::O_PATH, 0)
                .map_err(|err| lock_refused("open safe config lock", &identity.lock_path, err))?,
            false,
        ),
        Err(e) => return Err(lock_refused("create config lock", &identity.lock_path, e).into()),
    };
    if created {
        preserve_owner(&file, &owner).map_err(|err| {
            lock_refused(
                "preserve the owner of config lock",
                &identity.lock_path,
                err.root_cause(),
            )
        })?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|err| lock_refused("set the mode of config lock", &identity.lock_path, err))?;
    }
    let meta = file
        .metadata()
        .map_err(|err| lock_refused("inspect config lock", &identity.lock_path, err))?;
    validate_lock(&meta, &owner, &identity)?;
    let file = if created {
        file
    } else {
        reopen_inspected(&file, flags)
            .map_err(|err| lock_open_error(err, &meta, &identity.lock_path))?
    };
    if created {
        file.sync_all()
            .map_err(|err| lock_refused("sync config lock", &identity.lock_path, err))?;
        root.sync_all()
            .map_err(|err| lock_refused("sync config directory", &identity.root, err))?;
    }
    wait_for_flock(&file, true, wait.saturating_sub(started.elapsed()))
        .map_err(|err| lock_wait_error(err, "config tree via", &identity.lock_path, &file, wait))?;
    let file = Flocked(file);
    let verified = identity.verify_master_from(master, &cwd)?;
    let unchanged = super::tree_io::same_optional_inode(captured.as_ref(), verified.as_ref())
        .map_err(|err| lock_refused("inspect config master", &identity.canonical_master, err))?;
    ensure!(
        unchanged,
        lock_refused(
            "lock config master",
            &identity.canonical_master,
            "canonical master changed while acquiring the side lock"
        )
    );
    let inspect = |err: io::Error| lock_refused("inspect config lock", &identity.lock_path, err);
    let current = open_at(&root, name, libc::O_PATH, 0)
        .and_then(|current| current.metadata())
        .map_err(inspect)?;
    validate_lock(&current, &owner, &identity)?;
    ensure!(
        inode(&file.metadata().map_err(inspect)?) == inode(&current),
        lock_refused(
            "acquire config lock",
            &identity.lock_path,
            "its inode changed during acquisition"
        )
    );
    Ok(ConfigWriteLock {
        master: RefCell::new(capture_master(&identity, &root, verified.as_ref())?),
        _side_file: file,
        side_lock_owner: (owner.uid(), owner.gid()),
        _root: root,
        root_alias: admitted_parent_alias(master, &cwd, &identity)?,
        identity,
        requested: cwd.join(master),
        cwd,
    })
}

fn capture_master(
    identity: &ConfigTreeIdentity,
    root: &File,
    verified: Option<&File>,
) -> anyhow::Result<Option<File>> {
    #[cfg(test)]
    test_event(TestEvent::BeforeMasterCapture);
    let inspect =
        |err: io::Error| lock_refused("inspect config master", &identity.canonical_master, err);
    let name = identity.canonical_master.file_name().ok_or_else(|| {
        lock_refused(
            "capture config master",
            &identity.canonical_master,
            "it has no file name",
        )
    })?;
    let file = super::tree_io::inspect_at(root, name).map_err(inspect)?;
    ensure!(
        super::tree_io::same_optional_inode(verified, file.as_ref()).map_err(inspect)?,
        lock_refused(
            "capture config master",
            &identity.canonical_master,
            "canonical master changed between identity verification and capture"
        )
    );
    Ok(file)
}

fn validate_lock(
    meta: &Metadata,
    owner: &Metadata,
    identity: &ConfigTreeIdentity,
) -> anyhow::Result<()> {
    ensure!(
        meta.is_file() && meta.nlink() == 1 && meta.mode() & 0o7777 == 0o600,
        ConfigLockError::Refused(format!(
            "unsafe config lock (expected regular, single-link, mode 0600, owner {}:{}): {}. Stop all warden daemons and commands before maintenance; inspect this exact entry without following symlinks. After confirming it is an obsolete lock, move it aside and let warden recreate it. Do not remove or replace a lock while any old or new process may hold it",
            owner.uid(),
            owner.gid(),
            identity.lock_path.display()
        ))
    );
    let lock = (meta.uid(), meta.gid());
    let expected = (owner.uid(), owner.gid());
    // The owner comes from the master, or from the config directory when there is no master.
    let owner_path = if owner.is_dir() {
        &identity.root
    } else {
        &identity.canonical_master
    };
    ensure!(
        lock == expected,
        ConfigLockError::Refused(owner_mismatch(
            lock,
            expected,
            owner_path,
            &identity.lock_path
        ))
    );
    Ok(())
}

fn owner_mismatch(
    lock: (u32, u32),
    owner: (u32, u32),
    owner_path: &Path,
    lock_path: &Path,
) -> String {
    let (lock_uid, lock_gid) = lock;
    let (owner_uid, owner_gid) = owner;
    format!(
        "config lock {lock} is owned by {lock_uid}:{lock_gid}, but {owner} is owned by {owner_uid}:{owner_gid}; the two must match; Nothing was written. To restore the owner the lock was made for: chown {lock_uid}:{lock_gid} {owner}. If the service user changed on purpose, stop the daemon, then run: chown {owner_uid}:{owner_gid} {lock}",
        lock = lock_path.display(),
        owner = owner_path.display(),
    )
}

fn lock_open_error(err: io::Error, lock: &Metadata, path: &Path) -> anyhow::Error {
    ConfigLockError::Refused(format!(
        "open config lock {} (owner {}:{}) as euid {}: {err}",
        path.display(),
        lock.uid(),
        lock.gid(),
        unsafe { libc::geteuid() }
    ))
    .into()
}

/// A config lock step that failed, with the path and the reason in its own
/// Display.
fn lock_refused(step: &str, path: &Path, reason: impl std::fmt::Display) -> ConfigLockError {
    ConfigLockError::Refused(format!("{step} {}: {reason}", path.display()))
}

/// The lock cannot open or create the config directory. An identity check
/// that fails inside the open stays a safety refusal.
fn root_unavailable(error: anyhow::Error) -> ConfigLockError {
    if error.downcast_ref::<io::Error>().is_some() {
        ConfigLockError::Unavailable(error.to_string())
    } else {
        ConfigLockError::Refused(error.to_string())
    }
}

/// An OS failure while resolving the master gains the requested path and its
/// reason. The other resolve errors name their path and keep their type.
fn unresolved(requested: &Path, error: anyhow::Error) -> anyhow::Error {
    if error.downcast_ref::<io::Error>().is_none() {
        return error;
    }
    ConfigLockError::Unavailable(format!(
        "resolve config master {}: {error:#}",
        requested.display()
    ))
    .into()
}

/// The working directory the guard keeps for relative paths. It is read for
/// every master, absolute or not.
fn lock_cwd(master: &Path) -> Result<PathBuf, ConfigLockError> {
    std::env::current_dir().map_err(|err| {
        ConfigLockError::Unavailable(format!(
            "read the current directory to resolve config master {}: {err}",
            master.display()
        ))
    })
}

/// `what: reason` as the error's own Display, so a `%e` log line keeps the
/// path and the reason, and `{:#}` does not repeat the reason. An io error
/// keeps its kind for callers that match it, but not its OS error number.
fn failed(what: String, error: impl Into<anyhow::Error>) -> anyhow::Error {
    let error = error.into();
    let message = format!("{what}: {}", error.root_cause());
    match error.downcast_ref::<io::Error>() {
        Some(io) => io::Error::new(io.kind(), message).into(),
        None => anyhow::Error::msg(message),
    }
}

fn lock_wait_error(
    err: io::Error,
    what: &'static str,
    path: &Path,
    file: &File,
    wait: Duration,
) -> anyhow::Error {
    if err.kind() != io::ErrorKind::TimedOut {
        return ConfigLockError::Refused(format!(
            "lock {what} {}: {err}; Nothing was written",
            path.display()
        ))
        .into();
    }
    ConfigLockError::Busy {
        what,
        path: path.to_path_buf(),
        wait,
        holder: holder_note(file.metadata().map_or(0, |meta| meta.ino())),
    }
    .into()
}

fn holder_note(inode: u64) -> String {
    let holders = File::open("/proc/locks")
        .map(|locks| lock_holders(&first_page(locks), inode))
        .unwrap_or_default();
    if holders.is_empty() {
        return "no holder found; an open `warden config edit` holds the lock until its editor exits"
            .into();
    }
    let named: Vec<String> = holders
        .iter()
        .map(|pid| match command_line(*pid) {
            Some(command) => format!("PID {pid} ({command})"),
            None => format!("PID {pid}"),
        })
        .collect();
    format!("held by {}", named.join(", "))
}

/// The holder's command line, scrubbed for a terminal and cut to 80 characters.
/// `None` when it cannot be read (another user's process, or it exited).
fn command_line(pid: u32) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let line = String::from_utf8_lossy(&raw).replace('\0', " ");
    let line = crate::tui::text::terminal_safe(line.trim());
    let mut cut: String = line.chars().take(80).collect();
    if line.chars().nth(80).is_some() {
        cut.push('…');
    }
    (!cut.is_empty()).then_some(cut)
}

/// One `read` only: the kernel resumes a later read of /proc/locks by record number, so a lock released between reads hides a later holder.
// shortcut: one read gets only the kernel's first page of records (about 80 locks); loop to end of file and retry once when hosts hold more locks
fn first_page(mut locks: impl io::Read) -> String {
    let mut buf = vec![0; 64 * 1024];
    let n = locks.read(&mut buf).unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

// shortcut: inode-only match, a same-inode flock on another filesystem can be named; match the device too if that ever misleads
fn lock_holders(proc_locks: &str, inode: u64) -> Vec<u32> {
    let mut pids = Vec::new();
    for line in proc_locks.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Waiter lines have `->` in the second field and do not match.
        let [_, "FLOCK", _, "READ" | "WRITE", pid, device, ..] = fields.as_slice() else {
            continue;
        };
        if device.rsplit(':').next().and_then(|ino| ino.parse().ok()) != Some(inode) {
            continue;
        }
        match pid.parse::<u32>() {
            Ok(pid) if pid != 0 && !pids.contains(&pid) => pids.push(pid),
            _ => {}
        }
    }
    pids
}

fn flock_until(file: &File, exclusive: bool, wait: Duration) -> io::Result<()> {
    let deadline = Instant::now() + wait;
    let kind = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), kind | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if err.raw_os_error() != Some(libc::EWOULDBLOCK) {
            return Err(err);
        }
        #[cfg(test)]
        test_event(TestEvent::Contended);
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            // `lock_wait_error` turns this into the `Busy` text.
            return Err(io::ErrorKind::TimedOut.into());
        };
        std::thread::sleep(LOCK_POLL.min(remaining));
    }
}

pub(crate) fn reopen_inspected(file: &File, flags: i32) -> io::Result<File> {
    let meta = file.metadata()?;
    if !meta.is_file() && !meta.is_dir() {
        return Err(io::Error::other(
            "refusing data access to a non-regular, non-directory inode",
        ));
    }
    #[cfg(test)]
    test_event(TestEvent::BeforeDataOpen);
    // procfs names the inspected inode, so replacement devices are never opened.
    let reopened = OpenOptions::new()
        .read(true)
        .write(flags & libc::O_RDWR != 0)
        .custom_flags(flags | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    if inode(&meta) != inode(&reopened.metadata()?) {
        return Err(io::Error::other("inspected inode changed during reopen"));
    }
    Ok(reopened)
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TestEvent {
    Contended,
    BeforeMkdir,
    BeforeDataOpen,
    BeforeExternalSourceParentPin,
    RootLocked,
    WriteRootLocked,
    BeforePromotion,
    IncludeDirectoryPinned,
    BeforeOverlay,
    OverlayResolved,
    BeforeMasterCapture,
    BeforeGuardedValidation,
    AfterGuardedValidation,
    AfterArchivePinned,
}

#[cfg(test)]
type TestHook = Box<dyn FnMut(TestEvent)>;
#[cfg(test)]
thread_local! { static TEST_HOOK: std::cell::RefCell<Option<TestHook>> = const { std::cell::RefCell::new(None) }; }

#[cfg(test)]
pub(crate) fn test_event(event: TestEvent) {
    TEST_HOOK.with(|slot| {
        let Some(mut hook) = slot.borrow_mut().take() else {
            return;
        };
        hook(event);
        *slot.borrow_mut() = Some(hook);
    });
}

#[cfg(test)]
pub(crate) fn with_test_hook<T>(
    hook: impl FnMut(TestEvent) + 'static,
    body: impl FnOnce() -> T,
) -> T {
    struct Reset(Option<TestHook>);
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_HOOK.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let _reset = Reset(TEST_HOOK.with(|slot| slot.replace(Some(Box::new(hook)))));
    body()
}

fn wait_for_flock(file: &File, exclusive: bool, wait: Duration) -> io::Result<()> {
    use tokio::runtime::{Handle, RuntimeFlavor};
    // Contention must not park a daemon worker; current-thread runtimes cannot use block_in_place.
    match Handle::try_current() {
        Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| flock_until(file, exclusive, wait))
        }
        _ => flock_until(file, exclusive, wait),
    }
}

#[cfg(test)]
#[path = "write_lock/tests.rs"]
mod tests;

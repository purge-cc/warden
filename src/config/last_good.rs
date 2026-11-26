//! The last-known-good copy of the activated config.
//!
//! `last-good/` in the state directory holds one generation: the master, the
//! includes and the declared packs an activation captured, with a manifest
//! that records a digest per member. `secrets.toml`, undeclared pack names, TLS
//! files and backups are not policy members, so they never reach it.
//!
//! A rename cannot replace a non-empty directory, so a refresh takes two:
//! `current` to `old`, then the staged `new` to `current`. Between them only
//! `old` is complete, and [`read_copy`] falls back to it. The next refresh
//! restores `old` before it discards anything, so a crash at any step leaves
//! one complete copy, never zero and never a mix.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{File, Permissions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::Context;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::custom_list::{MAX_PACK_BYTES, MAX_PACK_MEMBERS};
use super::loader::{LoadedConfigV5, MAX_INCLUDE_FILES, MAX_TOTAL_BYTES};
use super::policy_revision::{
    admit_copy_members, validate_relative_path, PolicyMemberKind, PolicyMemberState,
    PolicyRevision, PolicyRevisionInventory, PolicyRevisionMember, PolicyRevisionSnapshot,
};
use super::secrets::SECRETS_FILENAME;
use super::state_dir;
use super::tree_io::{inspect_at, mkdir_open, rename_at};
use super::write_lock::{acquire_for_read, open_at, resolve_path, ConfigReadLock};
use crate::lists::status::ListStatusRegistry;

pub(crate) const DIR_NAME: &str = "last-good";
const CURRENT: &str = "current";
const STAGED: &str = "new";
const RETIRED: &str = "old";
const MANIFEST: &str = "manifest.json";
const MEMBERS: &str = "members";
const FORMAT: u32 = 1;
const MAX_MANIFEST_BYTES: u64 = 8 << 20;
const MAX_MEMBERS: usize = MAX_INCLUDE_FILES + MAX_PACK_MEMBERS + 1;
const MAX_COPY_BYTES: u64 = MAX_TOTAL_BYTES + MAX_PACK_BYTES;
const MAX_DIRECTORIES: usize = 1 << 16;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u32,
    revision: String,
    refreshed_at: i64,
    members: Vec<ManifestMember>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestMember {
    path: String,
    kind: PolicyMemberKind,
    sha256: String,
}

/// A copy whose members all match the manifest.
#[derive(Debug)]
pub(crate) struct VerifiedCopy {
    pub(crate) inventory: PolicyRevisionInventory,
    pub(crate) revision: PolicyRevision,
    /// Unix seconds of the refresh that wrote this revision.
    pub(crate) refreshed_at: i64,
    /// The members directory these members were read from, pinned.
    members: File,
}

/// A verified copy that passed normal admission, under the real config path.
#[derive(Debug)]
pub(crate) struct AdmittedCopy {
    /// The live config root: what the copy's relative names hang under.
    pub(crate) root: PathBuf,
    pub(crate) loaded: LoadedConfigV5,
    pub(crate) snapshot: PolicyRevisionSnapshot,
    /// Unix seconds of the refresh that wrote this revision.
    pub(crate) refreshed_at: i64,
}

/// Why a copy on disk cannot be used. A missing copy is not one of these.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CopyRefused {
    #[error("the state directory cannot be opened: {detail}")]
    StateDirectory { detail: String },
    #[error("{} is a symlink or not a directory", path.display())]
    NotADirectory { path: PathBuf },
    #[error("{} has mode {mode:o}; the copy needs 0700", path.display())]
    UnsafeMode { path: PathBuf, mode: u32 },
    #[error("the copy manifest cannot be used: {detail}")]
    Manifest { detail: String },
    #[error("the copy manifest names an unsafe member: {name}")]
    UnsafeName { name: String },
    #[error("copy member {member} is missing")]
    MissingMember { member: String },
    #[error("copy member {member} is not a regular file")]
    NotRegular { member: String },
    #[error("the copy holds a file its manifest does not list: {name}")]
    ExtraFile { name: String },
    #[error("copy member {member} does not match its digest")]
    DigestMismatch { member: String },
    #[error("the copy revision does not match its members")]
    RevisionMismatch,
    #[error("the copy cannot be read: {0}")]
    Io(#[from] io::Error),
    #[error("the copy does not pass admission: {detail}")]
    Admission { detail: String },
}

/// Bring the copy up to the capture an activation just made live.
///
/// The disk work runs on the blocking pool, so a runtime worker never waits for
/// it. The caller does, which makes the copy durable before a cluster publish.
/// A failure keeps the activation and the previous copy, and raises
/// `copy_refresh_failed`. No capture means nothing certifies the disk, so
/// nothing changes.
pub(crate) async fn refresh(
    config_path: &Path,
    snapshot: Option<PolicyRevisionSnapshot>,
    registry: Option<&Arc<ListStatusRegistry>>,
) {
    let Some(snapshot) = snapshot else {
        return;
    };
    let master = config_path.to_path_buf();
    let outcome = tokio::task::spawn_blocking(move || {
        replace_copy(&master, snapshot.inventory(), |_| Ok(()))
    })
    .await
    .unwrap_or_else(|error| Err(error.into()));
    if let Err(error) = &outcome {
        tracing::error!(
            error = %format_args!("{error:#}"),
            "config copy refresh failed; the previous copy stays in use"
        );
    }
    if let Some(registry) = registry {
        registry
            .health()
            .copy_refresh_failed
            .store(outcome.is_err(), Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SwapStep {
    Staged,
    Retired,
    Promoted,
}

/// Replace the copy. An error at any point leaves what a crash there would.
fn replace_copy(
    config_path: &Path,
    inventory: &PolicyRevisionInventory,
    mut reached: impl FnMut(SwapStep) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    // A restart must not pay for a rewrite of what the copy already holds.
    match copy_holds(config_path, inventory) {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(error) => tracing::warn!("replacing a refused config copy: {error}"),
    }
    let state = state_path(config_path)?;
    let path = state.join(DIR_NAME);
    let root = mkdir_open(&state_dir::open_directory(&state)?, OsStr::new(DIR_NAME))
        .with_context(|| format!("{} is not a usable directory", path.display()))?;
    root.set_permissions(Permissions::from_mode(0o700))?;
    let swap = |from: &str, to: &str| -> io::Result<()> {
        rename_at(&root, OsStr::new(from), &root, OsStr::new(to))?;
        root.sync_all()
    };

    if inspect_at(&root, OsStr::new(CURRENT))?.is_none()
        && inspect_at(&root, OsStr::new(RETIRED))?.is_some()
    {
        swap(RETIRED, CURRENT)?;
    }
    discard(&path.join(STAGED))?;
    discard(&path.join(RETIRED))?;

    stage(&root, inventory)?;
    reached(SwapStep::Staged)?;
    if inspect_at(&root, OsStr::new(CURRENT))?.is_some() {
        swap(CURRENT, RETIRED)?;
    }
    reached(SwapStep::Retired)?;
    swap(STAGED, CURRENT)?;
    reached(SwapStep::Promoted)?;
    discard(&path.join(RETIRED))?;
    root.sync_all()?;
    Ok(())
}

fn discard(path: &Path) -> io::Result<()> {
    match std::fs::remove_dir_all(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        outcome => outcome,
    }
}

fn stage(root: &File, inventory: &PolicyRevisionInventory) -> anyhow::Result<()> {
    let staged = mkdir_open(root, OsStr::new(STAGED))?;
    let mut directories =
        BTreeMap::from([(PathBuf::new(), mkdir_open(&staged, OsStr::new(MEMBERS))?)]);
    let mut members = Vec::with_capacity(inventory.members().len());
    let mut total = 0_u64;
    for member in inventory.members() {
        let path = member.path();
        anyhow::ensure!(
            path != Path::new(SECRETS_FILENAME),
            "the policy includes {SECRETS_FILENAME}, which stays out of the copy"
        );
        let PolicyMemberState::Present(bytes) = member.state() else {
            anyhow::bail!("captured policy member is absent: {}", path.display());
        };
        total += bytes.len() as u64;
        let parent = path.parent().context("member path has no parent")?;
        let name = path.file_name().context("member path has no name")?;
        write_file(directory_for(&mut directories, parent)?, name, bytes)?;
        members.push(ManifestMember {
            path: path
                .to_str()
                .with_context(|| format!("member path is not UTF-8: {}", path.display()))?
                .to_owned(),
            kind: member.kind(),
            sha256: hex::encode(Sha256::digest(bytes)),
        });
    }
    anyhow::ensure!(
        members.len() <= MAX_MEMBERS && total <= MAX_COPY_BYTES,
        "the policy exceeds the copy limits: {} members, {total} bytes",
        members.len()
    );
    for directory in directories.values() {
        directory.sync_all()?;
    }
    let manifest = serde_json::to_vec(&Manifest {
        format: FORMAT,
        revision: inventory.revision().to_string(),
        refreshed_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        members,
    })?;
    anyhow::ensure!(
        manifest.len() as u64 <= MAX_MANIFEST_BYTES,
        "the copy manifest exceeds its limit: {} bytes",
        manifest.len()
    );
    write_file(&staged, OsStr::new(MANIFEST), &manifest)?;
    staged.sync_all()?;
    Ok(())
}

fn directory_for<'a>(
    directories: &'a mut BTreeMap<PathBuf, File>,
    path: &Path,
) -> anyhow::Result<&'a File> {
    if !directories.contains_key(path) {
        let parent = path.parent().context("member path has no parent")?;
        let name = path.file_name().context("member path has no name")?;
        let made = mkdir_open(directory_for(directories, parent)?, name)?;
        directories.insert(path.to_path_buf(), made);
    }
    Ok(&directories[path])
}

fn write_file(directory: &File, name: &OsStr, bytes: &[u8]) -> anyhow::Result<()> {
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
    let mut file = open_at(directory, name, flags, 0o600)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn state_path(config_path: &Path) -> anyhow::Result<PathBuf> {
    let master = resolve_path(config_path)?;
    let root = master.parent().context("the master has no parent")?;
    resolve_path(&state_dir::for_config_parent(root))
}

/// Remove the copy, for a rollback that is about to restore an older tree.
///
/// The copy is newer than what that rollback leaves, so a later boot that
/// cannot load the tree would undo the rollback. A crash after this call leaves
/// the tree that served, and its boot takes a new copy. A removal cut short
/// leaves a copy that [`read_copy`] refuses.
///
/// Crash recovery needs no such step. It rolls back only a transaction that
/// never finished, and a copy comes from a capture under the read guard, which
/// that transaction's fence refuses, so the copy cannot hold what it undoes.
pub(crate) fn discard_copy(canonical_master: &Path) -> anyhow::Result<()> {
    let root = canonical_master
        .parent()
        .context("the master has no parent")?;
    let path = state_dir::for_config_parent(root).join(DIR_NAME);
    discard(&path).with_context(|| format!("cannot remove {}", path.display()))
}

/// Read and verify the copy for `config_path`.
///
/// `Ok(None)` means no copy exists; `Err` means one exists and is refused.
/// Everything on disk is untrusted here: the manifest is bounded, its names are
/// checked before any open, every open refuses symlinks, the files must equal
/// the manifest, and the revision must match the members it was computed from.
pub(crate) fn read_copy(config_path: &Path) -> Result<Option<VerifiedCopy>, CopyRefused> {
    let Some((generation, path)) = open_generation(config_path)? else {
        return Ok(None);
    };
    let (manifest, members) = checked_manifest(&generation, &path)?;
    let mut budget = MAX_COPY_BYTES;
    let mut verified = Vec::with_capacity(manifest.members.len());
    for member in manifest.members {
        let file = open_member(&members, &member)?;
        let bytes = read_bounded(&file, budget)?
            .ok_or_else(|| unusable_manifest("the members exceed the size limit"))?;
        budget -= bytes.len() as u64;
        check_digest(&member, Sha256::digest(&bytes))?;
        verified.push(
            PolicyRevisionMember::present(member.kind, member.path.into(), bytes)
                .map_err(unusable_manifest)?,
        );
    }
    let inventory = PolicyRevisionInventory::new(verified).map_err(unusable_manifest)?;
    let revision = inventory.revision();
    if revision.to_string() != manifest.revision {
        return Err(CopyRefused::RevisionMismatch);
    }
    Ok(Some(VerifiedCopy {
        inventory,
        revision,
        refreshed_at: manifest.refreshed_at,
        members,
    }))
}

/// Verify the copy for `config_path`, then run it through normal admission.
///
/// `Ok(None)` means no copy exists. The live tree's lock comes first, so a
/// relocate or a migration fence refuses here exactly as it refuses a load.
pub(crate) fn admit_copy(
    config_path: &Path,
    now: time::OffsetDateTime,
) -> Result<Option<AdmittedCopy>, CopyRefused> {
    let guard = acquire_for_read(config_path).map_err(unadmitted)?;
    read_copy(config_path)?
        .map(|copy| admit_verified(&guard, copy, now))
        .transpose()
}

fn admit_verified(
    guard: &ConfigReadLock,
    copy: VerifiedCopy,
    now: time::OffsetDateTime,
) -> Result<AdmittedCopy, CopyRefused> {
    let (snapshot, loaded) =
        admit_copy_members(guard, &copy.members, copy.inventory, now).map_err(unadmitted)?;
    // The admitted tree is exactly the copy, or it is not served.
    if snapshot.revision() != copy.revision {
        return Err(CopyRefused::RevisionMismatch);
    }
    Ok(AdmittedCopy {
        root: guard.tree_io().identity.root.clone(),
        loaded,
        snapshot,
        refreshed_at: copy.refreshed_at,
    })
}

fn unadmitted(detail: impl std::fmt::Display) -> CopyRefused {
    CopyRefused::Admission {
        detail: format!("{detail:#}"),
    }
}

/// Whether the copy already holds `inventory`. Files are hashed as a stream, so
/// the policy is never in memory twice.
fn copy_holds(
    config_path: &Path,
    inventory: &PolicyRevisionInventory,
) -> Result<bool, CopyRefused> {
    let Some((generation, path)) = open_generation(config_path)? else {
        return Ok(false);
    };
    let (manifest, members) = checked_manifest(&generation, &path)?;
    let mut budget = MAX_COPY_BYTES;
    for member in &manifest.members {
        let limited = open_member(&members, member)?.take(budget);
        let mut reader = BufReader::with_capacity(64 << 10, limited);
        let mut hasher = Sha256::new();
        loop {
            let chunk = reader.fill_buf()?;
            let length = chunk.len();
            if length == 0 {
                break;
            }
            hasher.update(chunk);
            reader.consume(length);
            budget -= length as u64;
        }
        check_digest(member, hasher.finalize())?;
    }
    let listed = manifest
        .members
        .iter()
        .map(|member| (Path::new(&member.path), member.kind, member.sha256.clone()));
    let held = inventory.members().iter().map(|member| {
        let digest = match member.state() {
            PolicyMemberState::Present(bytes) => hex::encode(Sha256::digest(bytes)),
            PolicyMemberState::Absent => String::new(),
        };
        (member.path(), member.kind(), digest)
    });
    Ok(manifest.revision == inventory.revision().to_string() && listed.eq(held))
}

fn open_generation(config_path: &Path) -> Result<Option<(File, PathBuf)>, CopyRefused> {
    let unavailable = |error: anyhow::Error| CopyRefused::StateDirectory {
        detail: format!("{error:#}"),
    };
    let state = state_path(config_path).map_err(unavailable)?;
    let directory = match state_dir::open_directory(&state) {
        Ok(directory) => directory,
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(unavailable(error)),
    };
    let path = state.join(DIR_NAME);
    let Some(root) = open_directory_at(&directory, DIR_NAME, &path)? else {
        return Ok(None);
    };
    let mode = root.metadata()?.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(CopyRefused::UnsafeMode { path, mode });
    }
    for name in [CURRENT, RETIRED] {
        let generation_path = path.join(name);
        if let Some(generation) = open_directory_at(&root, name, &generation_path)? {
            return Ok(Some((generation, generation_path)));
        }
    }
    Ok(None)
}

fn open_directory_at(parent: &File, name: &str, path: &Path) -> Result<Option<File>, CopyRefused> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY;
    match open_at(parent, OsStr::new(name), flags, 0) {
        Ok(directory) => Ok(Some(directory)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) if matches!(error.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
            Err(CopyRefused::NotADirectory {
                path: path.to_path_buf(),
            })
        }
        Err(error) => Err(error.into()),
    }
}

fn unusable_manifest(detail: impl ToString) -> CopyRefused {
    CopyRefused::Manifest {
        detail: detail.to_string(),
    }
}

/// The manifest, once its names are safe and the files equal it, with the
/// pinned members directory.
fn checked_manifest(generation: &File, path: &Path) -> Result<(Manifest, File), CopyRefused> {
    let manifest = read_manifest(generation)?;
    let mut expected = BTreeSet::from([PathBuf::from(MANIFEST)]);
    for member in &manifest.members {
        validate_relative_path(Path::new(&member.path)).map_err(|_| CopyRefused::UnsafeName {
            name: member.path.clone(),
        })?;
        if !expected.insert(Path::new(MEMBERS).join(&member.path)) {
            return Err(unusable_manifest(format!(
                "{} is listed twice",
                member.path
            )));
        }
    }
    check_file_set(path, expected)?;
    let members = open_directory_at(generation, MEMBERS, &path.join(MEMBERS))?
        .ok_or_else(|| unusable_manifest("the members directory is missing"))?;
    Ok((manifest, members))
}

fn read_manifest(generation: &File) -> Result<Manifest, CopyRefused> {
    let file = open_regular(generation, OsStr::new(MANIFEST)).map_err(unusable_manifest)?;
    let bytes = read_bounded(&file, MAX_MANIFEST_BYTES)?
        .ok_or_else(|| unusable_manifest("it exceeds the size limit"))?;
    let manifest: Manifest = serde_json::from_slice(&bytes).map_err(unusable_manifest)?;
    if manifest.format != FORMAT {
        return Err(unusable_manifest(format!(
            "unknown format {}",
            manifest.format
        )));
    }
    if manifest.members.len() > MAX_MEMBERS {
        return Err(unusable_manifest("it lists too many members"));
    }
    Ok(manifest)
}

/// Compare the regular files below `generation` with `expected`.
///
/// `DirEntry::file_type` does not follow symlinks, so a symlink is refused
/// here and never entered.
// ponytail: the walk goes by path, so a refresh beside it can cause a false
// refusal. A client after the socket path is such a reader, and it only falls
// back to the default socket. Walk pinned descriptors if a boot can overlap one.
fn check_file_set(generation: &Path, mut expected: BTreeSet<PathBuf>) -> Result<(), CopyRefused> {
    let mut pending = vec![PathBuf::new()];
    let mut directories = 0;
    while let Some(relative) = pending.pop() {
        directories += 1;
        if directories > MAX_DIRECTORIES {
            return Err(unusable_manifest("the copy holds too many directories"));
        }
        for entry in std::fs::read_dir(generation.join(&relative))? {
            let entry = entry?;
            let path = relative.join(entry.file_name());
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push(path);
            } else if !kind.is_file() {
                return Err(CopyRefused::NotRegular {
                    member: path.display().to_string(),
                });
            } else if !expected.remove(&path) {
                return Err(CopyRefused::ExtraFile {
                    name: path.display().to_string(),
                });
            }
        }
    }
    match expected.pop_first() {
        Some(path) => Err(CopyRefused::MissingMember {
            member: path
                .strip_prefix(MEMBERS)
                .unwrap_or(&path)
                .display()
                .to_string(),
        }),
        None => Ok(()),
    }
}

fn open_member(members: &File, member: &ManifestMember) -> Result<File, CopyRefused> {
    let refused = |error: io::Error| {
        let member = member.path.clone();
        match error.kind() {
            io::ErrorKind::NotFound => CopyRefused::MissingMember { member },
            _ => CopyRefused::NotRegular { member },
        }
    };
    let path = Path::new(&member.path);
    let mut directory = members.try_clone()?;
    for component in path.parent().into_iter().flat_map(Path::components) {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY;
        directory = open_at(&directory, component.as_os_str(), flags, 0).map_err(refused)?;
    }
    open_regular(&directory, path.file_name().unwrap_or_default()).map_err(refused)
}

fn check_digest(member: &ManifestMember, digest: impl AsRef<[u8]>) -> Result<(), CopyRefused> {
    if hex::encode(digest) == member.sha256 {
        Ok(())
    } else {
        Err(CopyRefused::DigestMismatch {
            member: member.path.clone(),
        })
    }
}

fn open_regular(directory: &File, name: &OsStr) -> io::Result<File> {
    let file = open_at(directory, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(io::Error::other("not a regular file"))
    }
}

fn read_bounded(file: &File, limit: u64) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= limit).then_some(bytes))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::config::policy_revision::PolicyMemberKind::{Include, Master, Pack};

    fn inventory(text: &str) -> PolicyRevisionInventory {
        let member = |kind, path: &str, bytes: &str| {
            PolicyRevisionMember::present(kind, path.into(), bytes.into()).unwrap()
        };
        PolicyRevisionInventory::new(vec![
            member(Master, "config.toml", text),
            member(Include, "conf.d/nested/a.toml", text),
            member(Pack, "packs/a.txt", text),
        ])
        .unwrap()
    }

    struct Fixture {
        root: tempfile::TempDir,
        master: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let master = root.path().join("config.toml");
            std::fs::write(&master, "").unwrap();
            Self { root, master }
        }

        fn committed(text: &str) -> (Self, PolicyRevisionInventory) {
            let fixture = Self::new();
            let inventory = inventory(text);
            replace_copy(&fixture.master, &inventory, |_| Ok(())).unwrap();
            (fixture, inventory)
        }

        fn copy(&self) -> PathBuf {
            self.root.path().join(DIR_NAME)
        }

        fn current(&self, relative: &str) -> PathBuf {
            self.copy().join(CURRENT).join(relative)
        }

        fn read(&self) -> VerifiedCopy {
            read_copy(&self.master).unwrap().unwrap()
        }

        fn refused(&self) -> CopyRefused {
            read_copy(&self.master).unwrap_err()
        }

        fn generations(&self) -> Vec<String> {
            let mut names: Vec<_> = std::fs::read_dir(self.copy())
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }

        fn edit_manifest(&self, edit: impl FnOnce(&mut serde_json::Value)) {
            let path = self.current(MANIFEST);
            let mut manifest = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            edit(&mut manifest);
            std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        }
    }

    #[test]
    fn refresh_replaces_the_copy() {
        let (fixture, _) = Fixture::committed("before");
        let after = inventory("after");
        replace_copy(&fixture.master, &after, |_| Ok(())).unwrap();

        let read = fixture.read();
        assert_eq!(read.inventory, after);
        assert_eq!(read.revision, after.revision());
        assert!(read.refreshed_at > 0);
        assert_eq!(fixture.generations(), [CURRENT]);
        let mode = std::fs::metadata(fixture.copy()).unwrap().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn an_unchanged_revision_keeps_a_verified_copy_and_repairs_a_damaged_one() {
        let (fixture, inventory) = Fixture::committed("same");
        let inode = std::fs::metadata(fixture.current(MANIFEST)).unwrap().ino();
        replace_copy(&fixture.master, &inventory, |_| Ok(())).unwrap();
        assert_eq!(
            std::fs::metadata(fixture.current(MANIFEST)).unwrap().ino(),
            inode
        );

        std::fs::write(fixture.current("members/packs/a.txt"), "damaged").unwrap();
        crate::common::log_capture::arm_log_capture();
        replace_copy(&fixture.master, &inventory, |_| Ok(())).unwrap();
        assert_eq!(fixture.read().inventory, inventory);
        let logged = crate::common::log_capture::take_log_capture();
        assert!(
            logged.iter().any(|(level, message)| {
                *level == tracing::Level::WARN
                    && message.contains("copy member packs/a.txt does not match its digest")
            }),
            "{logged:?}"
        );
    }

    #[test]
    fn only_the_written_inventory_counts_as_held() {
        let (fixture, before) = Fixture::committed("before");
        assert!(copy_holds(&fixture.master, &before).unwrap());
        assert!(!copy_holds(&fixture.master, &inventory("after")).unwrap());
    }

    #[test]
    fn a_policy_that_includes_the_secrets_file_is_not_copied() {
        let (fixture, before) = Fixture::committed("before");
        let member = |kind, path: &str| {
            PolicyRevisionMember::present(kind, path.into(), "text".into()).unwrap()
        };
        let with_secrets = PolicyRevisionInventory::new(vec![
            member(Master, "config.toml"),
            member(Include, SECRETS_FILENAME),
        ])
        .unwrap();

        let refused = replace_copy(&fixture.master, &with_secrets, |_| Ok(())).unwrap_err();
        assert!(format!("{refused:#}").contains(SECRETS_FILENAME));
        assert_eq!(fixture.read().inventory, before);
        let staged = fixture.copy().join(STAGED).join(MEMBERS);
        assert!(!staged.join(SECRETS_FILENAME).exists());
    }

    #[test]
    fn a_crash_at_any_step_leaves_one_complete_copy() {
        for (step, survivor) in [
            (SwapStep::Staged, "before"),
            (SwapStep::Retired, "before"),
            (SwapStep::Promoted, "after"),
        ] {
            let (fixture, _) = Fixture::committed("before");
            let after = inventory("after");
            let crash = replace_copy(&fixture.master, &after, |reached| {
                anyhow::ensure!(reached != step, "crash");
                Ok(())
            });
            assert!(crash.is_err(), "{step:?}");
            assert_eq!(fixture.read().inventory, inventory(survivor), "{step:?}");

            // A refresh that dies while staging must not spend the only copy.
            let interrupted = replace_copy(&fixture.master, &inventory("second"), |reached| {
                anyhow::ensure!(reached != SwapStep::Staged, "crash");
                Ok(())
            });
            assert!(interrupted.is_err(), "{step:?}");
            assert_eq!(fixture.read().inventory, inventory(survivor), "{step:?}");

            let third = inventory("third");
            replace_copy(&fixture.master, &third, |_| Ok(())).unwrap();
            assert_eq!(fixture.read().inventory, third, "{step:?}");
            assert_eq!(fixture.generations(), [CURRENT], "{step:?}");
        }
    }

    #[test]
    fn a_crash_while_staging_keeps_the_old_copy() {
        let (fixture, before) = Fixture::committed("before");
        let partial = fixture.copy().join(STAGED).join(MEMBERS);
        std::fs::create_dir_all(&partial).unwrap();
        std::fs::write(partial.join("config.toml"), "partial").unwrap();
        assert_eq!(fixture.read().inventory, before);

        let after = inventory("after");
        replace_copy(&fixture.master, &after, |_| Ok(())).unwrap();
        assert_eq!(fixture.read().inventory, after);
    }

    #[test]
    fn a_first_refresh_that_crashes_leaves_no_copy() {
        let fixture = Fixture::new();
        let crash = replace_copy(&fixture.master, &inventory("first"), |reached| {
            anyhow::ensure!(reached != SwapStep::Staged, "crash");
            Ok(())
        });
        assert!(crash.is_err());
        assert!(read_copy(&fixture.master).unwrap().is_none());
    }

    #[test]
    fn no_copy_is_not_a_refused_copy() {
        let fixture = Fixture::new();
        assert!(read_copy(&fixture.master).unwrap().is_none());

        let base = tempfile::tempdir().unwrap();
        let etc = base.path().join("etc");
        std::fs::create_dir(&etc).unwrap();
        std::fs::write(etc.join("config.toml"), "").unwrap();
        let _mapping = state_dir::map_for_test(&etc, &base.path().join("missing"));
        assert!(read_copy(&etc.join("config.toml")).unwrap().is_none());
    }

    #[test]
    fn the_copy_lives_in_the_state_directory_of_a_separate_config_root() {
        let base = tempfile::tempdir().unwrap();
        let etc = base.path().join("etc");
        let state = base.path().join("var");
        std::fs::create_dir(&etc).unwrap();
        std::fs::create_dir(&state).unwrap();
        std::fs::write(etc.join("config.toml"), "").unwrap();
        let _mapping = state_dir::map_for_test(&etc, &state);

        let master = etc.join("config.toml");
        replace_copy(&master, &inventory("mapped"), |_| Ok(())).unwrap();
        assert!(state.join(DIR_NAME).join(CURRENT).join(MANIFEST).is_file());
        assert!(!etc.join(DIR_NAME).exists());
    }

    #[test]
    fn a_digest_mismatch_names_the_member() {
        let (fixture, _) = Fixture::committed("text");
        std::fs::write(fixture.current("members/packs/a.txt"), "changed").unwrap();
        assert!(matches!(
            fixture.refused(),
            CopyRefused::DigestMismatch { member } if member == "packs/a.txt"
        ));
    }

    #[test]
    fn an_unsafe_member_name_is_refused_before_any_open() {
        for name in ["../outside", "/etc/passwd", "packs/../../outside", "", "."] {
            let (fixture, _) = Fixture::committed("text");
            fixture.edit_manifest(|manifest| manifest["members"][0]["path"] = name.into());
            assert!(
                matches!(fixture.refused(), CopyRefused::UnsafeName { name: found } if found == name),
                "{name}"
            );
        }
    }

    #[test]
    fn the_file_set_must_equal_the_manifest() {
        for extra in ["members/packs/extra.txt", "stray"] {
            let (fixture, _) = Fixture::committed("text");
            std::fs::write(fixture.current(extra), "").unwrap();
            assert!(
                matches!(fixture.refused(), CopyRefused::ExtraFile { name } if name == extra),
                "{extra}"
            );
        }

        let (fixture, _) = Fixture::committed("text");
        std::fs::remove_file(fixture.current("members/packs/a.txt")).unwrap();
        assert!(matches!(
            fixture.refused(),
            CopyRefused::MissingMember { member } if member == "packs/a.txt"
        ));

        let (fixture, _) = Fixture::committed("text");
        fixture.edit_manifest(|manifest| {
            let first = manifest["members"][0].clone();
            manifest["members"].as_array_mut().unwrap().push(first);
        });
        assert!(matches!(fixture.refused(), CopyRefused::Manifest { .. }));
    }

    #[test]
    fn a_symlink_member_or_directory_is_refused() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("a.txt"), "text").unwrap();
        for (link, target) in [
            ("members/packs/a.txt", outside.path().join("a.txt")),
            ("members/packs", outside.path().to_path_buf()),
        ] {
            let (fixture, _) = Fixture::committed("text");
            let path = fixture.current(link);
            if path.is_dir() {
                std::fs::remove_dir_all(&path).unwrap();
            } else {
                std::fs::remove_file(&path).unwrap();
            }
            symlink(target, &path).unwrap();
            assert!(
                matches!(fixture.refused(), CopyRefused::NotRegular { member } if member == link),
                "{link}"
            );
        }
    }

    #[test]
    fn a_manifest_that_cannot_be_trusted_is_refused() {
        let (fixture, _) = Fixture::committed("text");
        fixture.edit_manifest(|manifest| manifest["format"] = (FORMAT + 1).into());
        assert!(matches!(fixture.refused(), CopyRefused::Manifest { .. }));

        let (fixture, _) = Fixture::committed("text");
        fixture.edit_manifest(|manifest| manifest["extra"] = true.into());
        assert!(matches!(fixture.refused(), CopyRefused::Manifest { .. }));

        let (fixture, _) = Fixture::committed("text");
        let oversized = vec![b' '; MAX_MANIFEST_BYTES as usize + 1];
        std::fs::write(fixture.current(MANIFEST), oversized).unwrap();
        assert!(matches!(fixture.refused(), CopyRefused::Manifest { .. }));

        let (fixture, _) = Fixture::committed("text");
        fixture.edit_manifest(|manifest| manifest["revision"] = "00".into());
        assert!(matches!(fixture.refused(), CopyRefused::RevisionMismatch));
    }

    #[test]
    fn a_symlink_or_file_at_the_copy_path_is_refused_by_both_sides() {
        let outside = tempfile::tempdir().unwrap();
        for plant in [
            |path: &Path, target: &Path| symlink(target, path).unwrap(),
            |path: &Path, _: &Path| std::fs::write(path, "").unwrap(),
        ] {
            let fixture = Fixture::new();
            plant(&fixture.copy(), outside.path());
            assert!(matches!(
                fixture.refused(),
                CopyRefused::NotADirectory { .. }
            ));
            assert!(replace_copy(&fixture.master, &inventory("text"), |_| Ok(())).is_err());
            assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn a_wrong_mode_is_refused_on_read_and_tightened_by_a_refresh() {
        let (fixture, inventory) = Fixture::committed("text");
        std::fs::set_permissions(fixture.copy(), Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(
            fixture.refused(),
            CopyRefused::UnsafeMode { mode: 0o750, .. }
        ));

        replace_copy(&fixture.master, &inventory, |_| Ok(())).unwrap();
        assert_eq!(fixture.read().inventory, inventory);
    }

    /// A real schema-5 tree with one include and one pack, and its copy.
    struct Policy {
        root: tempfile::TempDir,
        master: PathBuf,
        include: PathBuf,
        pack: PathBuf,
        revision: PolicyRevision,
    }

    impl Policy {
        fn with_extra(extra: &str) -> Self {
            use crate::config::schema::{ConfigV5, CustomList, Id, ProfileV5};

            let root = tempfile::tempdir().unwrap();
            let id = Id::new("local").unwrap();
            let mut config = ConfigV5::default();
            config.upstream.servers = vec!["192.0.2.1:53".into()];
            config.includes = vec!["conf.d/*.toml".into()];
            config.custom_lists.push(CustomList {
                id: id.clone(),
                display_name: String::new(),
                description: String::new(),
            });
            config.server.default_profile = Some(Id::new("default").unwrap());
            config.profiles.insert(
                "default".into(),
                ProfileV5 {
                    custom_lists: vec![id.clone()],
                    ..ProfileV5::default()
                },
            );
            let master = root.path().join("config.toml");
            let include = root.path().join("conf.d/extra.toml");
            let pack = crate::config::custom_list::pack_path(root.path(), &id);
            std::fs::create_dir_all(include.parent().unwrap()).unwrap();
            std::fs::create_dir_all(pack.parent().unwrap()).unwrap();
            let text = toml::to_string(&config).unwrap();
            std::fs::write(&master, text.replace("blocklists = []\n", "") + extra).unwrap();
            std::fs::write(&include, "# part of the policy\n").unwrap();
            std::fs::write(&pack, "||blocked.example.test^\n").unwrap();
            let mut policy = Self {
                root,
                master,
                include,
                pack,
                revision: inventory("placeholder").revision(),
            };
            policy.revision = policy.take_copy().revision();
            policy
        }

        fn take_copy(&self) -> PolicyRevisionInventory {
            let guard = acquire_for_read(&self.master).unwrap();
            let now = time::OffsetDateTime::now_utc();
            let loaded = super::super::loader::load_config_v5(&self.master, now).unwrap();
            let (snapshot, _) =
                super::super::policy_revision::capture_coherent_loaded_v5_under_read_guard(
                    &guard, &loaded, now,
                )
                .unwrap();
            replace_copy(&self.master, snapshot.inventory(), |_| Ok(())).unwrap();
            snapshot.inventory().clone()
        }

        fn admit(&self) -> Result<Option<AdmittedCopy>, CopyRefused> {
            admit_copy(&self.master, time::OffsetDateTime::now_utc())
        }

        fn tree_loads(&self) -> bool {
            let now = time::OffsetDateTime::now_utc();
            super::super::loader::load_config_v5(&self.master, now).is_ok()
        }

        fn member(&self, relative: &str) -> PathBuf {
            self.root
                .path()
                .join(DIR_NAME)
                .join(CURRENT)
                .join(MEMBERS)
                .join(relative)
        }
    }

    #[test]
    fn every_broken_tree_admits_exactly_the_copy() {
        type Damage = fn(&Policy);
        let damages: [(&str, Damage); 5] = [
            ("a missing pack", |policy| {
                std::fs::remove_file(&policy.pack).unwrap();
            }),
            ("a TOML syntax error", |policy| {
                std::fs::write(&policy.master, "schema_version = [").unwrap();
            }),
            ("an unreadable pack", |policy| {
                std::fs::remove_file(&policy.pack).unwrap();
                std::fs::create_dir(&policy.pack).unwrap();
            }),
            ("a deleted master", |policy| {
                std::fs::remove_file(&policy.master).unwrap();
            }),
            ("a stray include beside a broken file", |policy| {
                std::fs::write(policy.include.with_file_name("stray.toml"), "= broken").unwrap();
            }),
        ];
        for (name, damage) in damages {
            let policy = Policy::with_extra("");
            damage(&policy);
            assert!(!policy.tree_loads(), "{name} must fail the live tree");

            let admitted = policy.admit().unwrap().unwrap();

            assert_eq!(admitted.snapshot.revision(), policy.revision, "{name}");
            assert_eq!(admitted.loaded.master_path, policy.master, "{name}");
            assert_eq!(
                admitted.loaded.files_loaded,
                [policy.master.clone(), policy.include.clone()],
                "{name}"
            );
            let bodies: Vec<_> = admitted.loaded.pack_bodies.iter().collect();
            assert_eq!(bodies.len(), 1, "{name}");
            assert_eq!(bodies[0].1.as_ref(), "||blocked.example.test^\n", "{name}");
        }
    }

    #[test]
    fn a_valid_stray_file_on_disk_does_not_enter_the_admitted_tree() {
        let policy = Policy::with_extra("");
        std::fs::remove_file(&policy.pack).unwrap();
        std::fs::write(
            policy.include.with_file_name("stray.toml"),
            "[server]\nlog_level = \"debug\"\n",
        )
        .unwrap();
        std::fs::write(policy.pack.with_file_name("stray.txt"), "||x.test^\n").unwrap();

        let admitted = policy.admit().unwrap().unwrap();

        assert_eq!(admitted.snapshot.revision(), policy.revision);
        assert_eq!(admitted.loaded.files_loaded.len(), 2);
        assert!(admitted.snapshot.orphan_packs().is_empty());
        assert_ne!(admitted.loaded.config.server.log_level, "debug");
    }

    #[test]
    fn a_member_changed_after_verification_is_not_admitted() {
        let policy = Policy::with_extra("");
        let copy = read_copy(&policy.master).unwrap().unwrap();
        std::fs::write(policy.member("packs/local.txt"), "||changed.test^\n").unwrap();

        let guard = acquire_for_read(&policy.master).unwrap();
        let refused = admit_verified(&guard, copy, time::OffsetDateTime::now_utc()).unwrap_err();

        assert!(
            matches!(refused, CopyRefused::RevisionMismatch),
            "{refused}"
        );
    }

    #[test]
    fn a_copy_member_the_graph_does_not_reach_is_refused() {
        let policy = Policy::with_extra("");
        let mut members = policy.take_copy().members().to_vec();
        members.push(
            PolicyRevisionMember::present(Include, "unreached/a.toml".into(), b"# x\n".to_vec())
                .unwrap(),
        );
        let inventory = PolicyRevisionInventory::new(members).unwrap();
        replace_copy(&policy.master, &inventory, |_| Ok(())).unwrap();

        let refused = policy.admit().unwrap_err();

        assert!(
            matches!(refused, CopyRefused::Admission { .. }),
            "{refused}"
        );
    }

    #[test]
    fn a_digest_mismatch_or_no_copy_gives_no_admission() {
        let policy = Policy::with_extra("");
        std::fs::write(policy.member("packs/local.txt"), "||changed.test^\n").unwrap();
        assert!(matches!(
            policy.admit().unwrap_err(),
            CopyRefused::DigestMismatch { .. }
        ));

        std::fs::remove_dir_all(policy.root.path().join(DIR_NAME)).unwrap();
        assert!(policy.admit().unwrap().is_none());
    }

    #[test]
    fn a_migration_fence_refuses_the_copy_as_it_refuses_a_load() {
        let policy = Policy::with_extra("");
        let fence = super::super::migration_journal::TXN_DIR_NAME;
        std::fs::create_dir(policy.root.path().join(fence)).unwrap();

        assert!(!policy.tree_loads());
        assert!(matches!(
            policy.admit().unwrap_err(),
            CopyRefused::Admission { .. }
        ));
    }

    #[test]
    fn a_secret_reference_is_checked_against_the_live_root() {
        const LIST: &str = "\n[[blocklists]]\nid = \"paid\"\ndisplay_name = \"Paid\"\n\
            format = \"domains\"\nurl = \"https://lists.example.invalid/a.txt\"\n\
            auth_token_ref = \"list_token\"\n";
        let policy = Policy::with_extra(LIST);
        let secrets = policy.root.path().join(SECRETS_FILENAME);
        std::fs::write(&secrets, "other = \"x\"\n").unwrap();
        std::fs::set_permissions(&secrets, Permissions::from_mode(0o600)).unwrap();
        std::fs::remove_file(&policy.pack).unwrap();

        assert!(matches!(
            policy.admit().unwrap_err(),
            CopyRefused::Admission { .. }
        ));

        std::fs::write(&secrets, "list_token = \"x\"\n").unwrap();
        assert!(policy.admit().unwrap().is_some());
    }

    #[tokio::test]
    async fn no_capture_means_no_refresh_and_no_reason() {
        let fixture = Fixture::new();
        let registry = Arc::new(ListStatusRegistry::new(&[]));
        refresh(&fixture.master, None, Some(&registry)).await;
        assert!(!fixture.copy().exists());
        assert!(!registry
            .health()
            .copy_refresh_failed
            .load(Ordering::Relaxed));
    }
}

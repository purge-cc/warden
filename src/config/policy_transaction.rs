//! Recoverable transactions over the complete set of policy files: the master
//! config, its include files and the rule packs.
//!
//! **Entry points:** [`prepare_with_hook`], then [`PreparedTransaction::commit`];
//! [`apply`] does both. [`apply_repair`] rewrites only the files it is given.
//! [`recover_active`] settles a transaction that a crash left open, and
//! [`prepare_with_hook`] calls it first. `tests/uor8_writer_census.rs` names the
//! routes that may write.
//!
//! **Belongs here:** the journal, the receipts, the undo data and their limits.
//! The caller builds the candidate from complete effective inventories, and its
//! callback validates the whole candidate before this transaction is published.
//!
//! **Must hold:** the journal and the images of the files it covers are durable
//! before the first policy file changes. A successful recovery leaves the
//! complete old or the complete new policy. If a file changed after the crash,
//! recovery refuses to overwrite it, and the fixed migration directory keeps
//! fencing readers. Receipts and undo data of finished transactions never do.
//!
//! **Tests:** `cargo test --lib -- config::policy_transaction policy_write`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{File, Metadata, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, ensure, Context};
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::atomic_write::{
    hardened_atomic_create_only_at_with_transaction_boundaries,
    hardened_atomic_write_at_with_transaction_boundaries,
    stage_journaled_anonymous_at_with_transaction_boundaries, AnonymousStageOpts,
    AtomicCreateOnlyAtOpts, AtomicStaging, AtomicWriteAtOpts, AtomicWriteBoundary,
};
use super::migration_journal::{self, JOURNAL_NAME, TXN_DIR_NAME};
use super::policy_revision::{
    PolicyMemberKind, PolicyMemberState, PolicyRevision, PolicyRevisionInventory,
    PolicyRevisionMember,
};
use super::tree_io::{
    inspect_at, rename_at, rename_noreplace_at, same_inode, unlink_at, CappedRead, PinnedTarget,
    TargetPlan, TreeIo,
};
use super::write_lock::{
    open_at, preserve_owner, reopen_inspected, MigrationWriteLock, POLICY_RECEIPT_STORE_DIR,
    POLICY_TRANSACTION_STORE_DIR, WRITE_STAGE_PREFIX,
};
use crate::common::hash::is_lower_sha256_hex as is_hash;

pub(crate) const STORE_DIR_NAME: &str = POLICY_TRANSACTION_STORE_DIR;
pub(crate) const FORMAT_VERSION: u64 = 2;
pub(crate) const MAX_RECEIPTS: usize = 4096;
/// Live agent receipts per master namespace, apart from the operator's
/// [`MAX_RECEIPTS`].
const AGENT_MAX_RECEIPTS: usize = 2048;
/// Entries one listing of a receipt or undo namespace reads: per receipt of
/// either share, its record and write stage, or its undo directory and
/// retired form.
const STORE_LISTING_CAP: usize = (MAX_RECEIPTS + AGENT_MAX_RECEIPTS) * 2;
pub(crate) const MIN_RETENTION_SECONDS: u64 = 24 * 60 * 60;
/// Life of an agent receipt; an operator receipt keeps
/// [`MIN_RETENTION_SECONDS`].
const AGENT_RETENTION_SECONDS: u64 = 7 * 24 * 60 * 60;
/// Extra life of a terminal receipt whose activation alone is still Pending.
const ACTIVATION_GRACE_SECONDS: u64 = 24 * 60 * 60;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const MAX_POLICY_BYTES: u64 = 256 * 1024 * 1024;
/// Retained undo data per master namespace; operator writes refuse above it.
pub(crate) const MAX_UNDO_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Retained agent undo data per master namespace, apart from the operator's
/// [`MAX_UNDO_BYTES`]; agent writes evict older agent data to stay below it.
const AGENT_MAX_UNDO_BYTES: u64 = 512 * 1024 * 1024;
const MAX_BLOB_BYTES: u64 = MAX_POLICY_BYTES;
const MAX_MEMBERS: usize = 4096;
pub(crate) const SETUP_MARKER: &str = "format2.setup";
const JOURNAL_NEXT: &str = "journal.next";
const SETUP_STAGE: &str = ".warden-write-policy-setup";
pub(crate) const RECEIPT_DIR: &str = POLICY_RECEIPT_STORE_DIR;

/// A refusal raised before the transaction intent exists: nothing was
/// written, so there is nothing to recover. Each text keeps the message
/// callers and logs already match.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PreIntentRefusal {
    #[error("IdempotencyStoreFull: {0}")]
    ReceiptCapacity(String),
    #[error("UndoStoreFull: {0}")]
    UndoCapacity(String),
    #[error(
        "insufficient transaction space (ENOSPC) on the {filesystem} filesystem at {}: {shortfall}",
        .path.display()
    )]
    Space {
        filesystem: SpaceTarget,
        path: PathBuf,
        shortfall: Shortfall,
    },
    #[error("RevisionConflict: {0}")]
    Revision(String),
    #[error("AgentShareFull: {0}")]
    AgentShareFull(String),
}

/// Node-local receipt storage below the caller's pinned effective data directory.
/// Offline and daemon callers must supply the same directory and canonical master.
/// Each master owns a separate namespace even when roots share a data directory.
pub(crate) struct ReceiptStore {
    parent: File,
    base: File,
    namespace: String,
    directory: File,
    owner: Metadata,
    /// Where `directory` was linked when opened; for messages only.
    path: PathBuf,
}

impl ReceiptStore {
    pub(crate) fn open(data_directory: &File, guard: &MigrationWriteLock) -> anyhow::Result<Self> {
        guard.verify_root_linked()?;
        let owner = data_directory.metadata()?;
        ensure!(owner.is_dir(), "receipt data directory is not a directory");
        let base = private_dir(data_directory, RECEIPT_DIR, &owner, true)?;
        let namespace = master_namespace(guard.canonical_master());
        let directory = private_dir(&base, &namespace, &owner, true)?;
        let path = receipt_display_path(&directory, &namespace);
        let store = Self {
            parent: data_directory.try_clone()?,
            base,
            namespace,
            directory,
            owner,
            path,
        };
        store.check()?;
        Ok(store)
    }

    /// Open this master's receipt namespace only when it already exists.
    pub(crate) fn open_existing(
        data_directory: &File,
        guard: &MigrationWriteLock,
    ) -> anyhow::Result<Option<Self>> {
        guard.verify_root_linked()?;
        let owner = data_directory.metadata()?;
        ensure!(owner.is_dir(), "receipt data directory is not a directory");
        if inspect_at(data_directory, OsStr::new(RECEIPT_DIR))?.is_none() {
            return Ok(None);
        }
        let base = private_dir(data_directory, RECEIPT_DIR, &owner, false)?;
        let namespace = master_namespace(guard.canonical_master());
        if inspect_at(&base, OsStr::new(&namespace))?.is_none() {
            return Ok(None);
        }
        let directory = private_dir(&base, &namespace, &owner, false)?;
        let path = receipt_display_path(&directory, &namespace);
        let store = Self {
            parent: data_directory.try_clone()?,
            base,
            namespace,
            directory,
            owner,
            path,
        };
        store.check()?;
        Ok(Some(store))
    }

    fn duplicate(&self) -> anyhow::Result<Self> {
        self.check()?;
        Ok(Self {
            parent: self.parent.try_clone()?,
            base: self.base.try_clone()?,
            namespace: self.namespace.clone(),
            directory: self.directory.try_clone()?,
            owner: self.owner.clone(),
            path: self.path.clone(),
        })
    }

    fn check(&self) -> anyhow::Result<()> {
        ensure!(is_hash(&self.namespace), "invalid receipt master namespace");
        for (parent, name, directory) in [
            (&self.parent, RECEIPT_DIR, &self.base),
            (&self.base, self.namespace.as_str(), &self.directory),
        ] {
            let meta = directory.metadata()?;
            let linked =
                inspect_at(parent, OsStr::new(name))?.context("receipt store disappeared")?;
            ensure!(
                same_inode(&meta, &linked.metadata()?),
                "receipt store directory was replaced"
            );
            ensure!(
                meta.is_dir()
                    && meta.mode() & 0o7777 == 0o700
                    && meta.uid() == self.owner.uid()
                    && meta.gid() == self.owner.gid(),
                "receipt store owner or mode changed"
            );
        }
        self.directory.sync_all()?;
        Ok(())
    }

    fn check_for_tree(&self, tree: TreeIo<'_>) -> anyhow::Result<()> {
        ensure!(
            self.namespace == master_namespace(&tree.identity.canonical_master),
            "ReceiptStoreMismatch: receipt namespace belongs to another canonical master"
        );
        self.check()
    }

    fn read(&self, key: &str, tree: TreeIo<'_>) -> anyhow::Result<Option<StoredReceipt>> {
        self.check_for_tree(tree)?;
        self.read_unchecked(key, tree).with_context(|| {
            format!(
                "policy receipt {}",
                self.path.join(format!("{key}.json")).display()
            )
        })
    }

    /// [`Self::read`] without the store check, for a scan that made it once.
    fn read_unchecked(&self, key: &str, tree: TreeIo<'_>) -> anyhow::Result<Option<StoredReceipt>> {
        let Some(bytes) = read_optional_private(
            &self.directory,
            &format!("{key}.json"),
            &self.owner,
            MAX_MANIFEST_BYTES,
        )?
        else {
            return Ok(None);
        };
        let stored: StoredReceipt =
            serde_json::from_slice(&bytes).context("invalid receipt record")?;
        ensure!(
            stored.format_version == 1
                && stored.tree == Inode::of(&tree.root.metadata()?)
                && request_key(&stored.receipt.actor, &stored.receipt.request_id) == key,
            "receipt identity mismatch"
        );
        ensure!(
            stored
                .receipt
                .operator_plan_hash
                .as_deref()
                .is_none_or(is_hash),
            "invalid operator plan hash"
        );
        validate_operation_manifest(stored.receipt.operation_manifest.as_ref())?;
        ensure!(
            stored.retain_until
                >= stored
                    .receipt
                    .created_unix_seconds
                    .saturating_add(MIN_RETENTION_SECONDS),
            "invalid receipt retention promise"
        );
        Ok(Some(stored))
    }

    fn write(&self, journal: &Journal, tree: TreeIo<'_>) -> anyhow::Result<()> {
        fault(FaultPoint::ReceiptWrite)?;
        self.check_for_tree(tree)?;
        ensure!(
            journal.receipt_store == Inode::of(&self.directory.metadata()?),
            "ReceiptStoreMismatch: transaction belongs to another receipt store"
        );
        let key = request_key(&journal.receipt.actor, &journal.receipt.request_id);
        let now = unix_seconds()?;
        let retained = self
            .read(&key, tree)?
            .map_or(0, |record| record.retain_until);
        let retention = match actor_class(&journal.receipt.origin, &journal.receipt.actor) {
            ActorClass::Operator => MIN_RETENTION_SECONDS,
            ActorClass::Agent => AGENT_RETENTION_SECONDS,
        };
        let record = StoredReceipt {
            format_version: 1,
            tree: journal.root.clone(),
            fingerprint: journal.request_fingerprint.clone(),
            retain_until: retained.max(now.saturating_add(retention)),
            receipt: journal.receipt.clone(),
        };
        self.write_record(&key, &record)
    }

    fn write_record(&self, key: &str, record: &StoredReceipt) -> anyhow::Result<()> {
        ensure!(is_hash(key), "invalid receipt key");
        let bytes = serde_json::to_vec(record)?;
        ensure!(
            bytes.len() as u64 <= MAX_MANIFEST_BYTES,
            "receipt size budget exceeded"
        );
        let stage = format!("{key}.next");
        self.discard_stage(key)?;
        write_new(&self.directory, &stage, &bytes, &self.owner)?;
        rename_at(
            &self.directory,
            OsStr::new(&stage),
            &self.directory,
            OsStr::new(&format!("{key}.json")),
        )?;
        self.directory.sync_all()?;
        Ok(())
    }

    /// Remove the stage an interrupted receipt write of `key` left behind.
    fn discard_stage(&self, key: &str) -> anyhow::Result<()> {
        let stage = format!("{key}.next");
        if inspect_at(&self.directory, OsStr::new(&stage))?.is_some() {
            checked_private_file(&self.directory, &stage, &self.owner, MAX_MANIFEST_BYTES)?;
            unlink_at(&self.directory, OsStr::new(&stage))?;
        }
        Ok(())
    }

    fn update(
        &self,
        tree: TreeIo<'_>,
        actor: &str,
        request_id: &str,
        operation_id: &str,
        update: impl FnOnce(&mut BaseReceipt) -> anyhow::Result<()>,
    ) -> anyhow::Result<BaseReceipt> {
        self.check_for_tree(tree)?;
        let key = request_key(actor, request_id);
        let mut record = self
            .read(&key, tree)?
            .context("operator-rule receipt does not exist")?;
        ensure!(
            record.receipt.transaction_id == operation_id,
            "operator-rule receipt identity mismatch"
        );
        update(&mut record.receipt)?;
        self.write_record(&key, &record)?;
        Ok(record.receipt)
    }

    /// Read the receipts of this namespace lazily, in name order.
    fn scan<'a>(&'a self, tree: TreeIo<'a>) -> anyhow::Result<ReceiptScan<'a>> {
        self.check_for_tree(tree)?;
        Ok(ReceiptScan {
            store: self,
            tree,
            names: directory_entries(&self.directory, STORE_LISTING_CAP)?.into_iter(),
            stages: Vec::new(),
            skipped: Vec::new(),
        })
    }

    /// Classify one member: a receipt, a receipt write stage (`None`), or an error.
    fn member(
        &self,
        name: &str,
        tree: TreeIo<'_>,
    ) -> anyhow::Result<Option<(String, StoredReceipt)>> {
        if let Some(key) = name.strip_suffix(".next") {
            ensure!(is_hash(key), "unexpected receipt staging file");
            checked_private_file(&self.directory, name, &self.owner, MAX_MANIFEST_BYTES)?;
            return Ok(None);
        }
        let key = name
            .strip_suffix(".json")
            .context("unexpected receipt store member")?;
        ensure!(is_hash(key), "invalid receipt store key");
        let record = self
            .read_unchecked(key, tree)?
            .context("receipt disappeared")?;
        Ok(Some((key.to_owned(), record)))
    }

    /// Expire settled receipts past retention and remove write stages, then
    /// refuse an operator write when `limit` operator receipts stay live. A
    /// receipt whose activation alone is still Pending expires
    /// [`ACTIVATION_GRACE_SECONDS`] after retention; a pending audit never
    /// expires by time. A skipped member counts as a live operator receipt,
    /// so the cap still bounds the store. Returns the usage of the receipts
    /// and undo directories that remain; an agent write checks its share in
    /// [`Self::fit_agent_share`].
    fn admit(
        &self,
        tree: TreeIo<'_>,
        undo_store: &File,
        now: u64,
        writer: ActorClass,
        limit: usize,
    ) -> anyhow::Result<StoreUsage> {
        let owner = tree.identity.owner_metadata(tree.root)?;
        let mut scan = self.scan(tree)?;
        let mut usage = StoreUsage {
            now,
            ..StoreUsage::default()
        };
        let mut kept = Vec::new();
        let (mut unsettled, mut audit_pending, mut activation_pending) = (0, 0, 0);
        let mut oldest_unsettled: Option<(u64, String)> = None;
        for (key, record) in scan.by_ref() {
            let receipt = &record.receipt;
            let class = actor_class(&receipt.origin, &receipt.actor);
            let terminal = matches!(
                receipt.persistence,
                Persistence::Committed | Persistence::Aborted
            );
            let settled = receipt_completion_settled(receipt);
            let grace_over = !receipt.audit_pending
                && now >= record.retain_until.saturating_add(ACTIVATION_GRACE_SECONDS);
            if terminal && now >= record.retain_until && (settled || grace_over) {
                match expire_undo(undo_store, &key, &owner, tree) {
                    Ok(()) => {
                        let name = format!("{key}.json");
                        unlink_at(&self.directory, OsStr::new(&name))?;
                        if !settled {
                            tracing::warn!(
                                path = %self.path.join(&name).display(),
                                transaction_id = %receipt.transaction_id,
                                actor = %receipt.actor,
                                operation = %receipt.operation,
                                "expired a policy receipt whose activation stayed pending 24 h past its retention"
                            );
                        }
                    }
                    Err(error) => {
                        let path = undo_path(tree, &key);
                        tracing::warn!(
                            path = %path.display(),
                            error = %format!("{error:#}"),
                            "policy undo data could not expire; its receipt stays live"
                        );
                        kept.push(path);
                        usage.add_receipt(key, receipt);
                    }
                }
                continue;
            }
            usage.add_receipt(key.clone(), receipt);
            if class == ActorClass::Operator && terminal && !settled {
                unsettled += 1;
                audit_pending += usize::from(receipt.audit_pending);
                activation_pending +=
                    usize::from(receipt.activation.state == ReceiptActivationState::Pending);
                if oldest_unsettled
                    .as_ref()
                    .is_none_or(|(created, _)| receipt.created_unix_seconds < *created)
                {
                    oldest_unsettled = Some((receipt.created_unix_seconds, key));
                }
            }
        }
        for stage in &scan.stages {
            unlink_at(&self.directory, OsStr::new(stage))?;
        }
        self.directory.sync_all()?;
        usage.skipped = scan.skipped;
        usage.operator.receipts += usage.skipped.len();
        if writer == ActorClass::Operator && usage.operator.receipts >= limit {
            let mut message = String::from("receipt admission capacity reached");
            if let Some((_, key)) = oldest_unsettled {
                message.push_str(&format!(
                    "; {unsettled} receipts await completion ({audit_pending} audit pending, \
                     {activation_pending} activation pending), oldest {}; they settle while \
                     the daemon runs and can write audit.log",
                    self.path.join(format!("{key}.json")).display()
                ));
            }
            return Err(PreIntentRefusal::ReceiptCapacity(message).into());
        }
        usage.skipped.extend(kept);
        scan_undo_usage(tree, undo_store, &owner, &mut usage)?;
        Ok(usage)
    }

    /// Make room in the agent share for one more receipt and `incoming` undo
    /// bytes. First the oldest agent undo directories go, receipts kept, but
    /// never a credential's newest restore point younger than 24 h; then the
    /// oldest agent receipts older than 24 h. Eviction takes only settled
    /// receipts, never `pinned` and never operator data.
    fn fit_agent_share(
        &self,
        tree: TreeIo<'_>,
        undo_store: &File,
        usage: &mut StoreUsage,
        incoming: u64,
        pinned: Option<&str>,
    ) -> anyhow::Result<()> {
        let cap = agent_share_cap();
        let owner = tree.identity.owner_metadata(tree.root)?;
        let now = usage.now;
        let fits = |share: &ShareUsage| {
            share
                .undo_bytes
                .checked_add(incoming)
                .is_some_and(|total| total <= cap.undo_bytes)
        };
        let mut oldest_first: Vec<_> = usage.agent_points.keys().cloned().collect();
        oldest_first.sort_by_key(|key| (usage.agent_points[key].created, key.clone()));
        // Creation times have one-second resolution: every image from a
        // credential's newest second counts as its newest.
        let mut newest = BTreeMap::new();
        for point in usage
            .agent_points
            .values()
            .filter(|point| point.restorable && point.undo_bytes > 0)
        {
            let created = newest.entry(point.actor.clone()).or_insert(point.created);
            *created = point.created.max(*created);
        }
        let young = |created: u64| now < created.saturating_add(MIN_RETENTION_SECONDS);
        let protected = |point: &AgentPoint| {
            young(point.created) && newest.get(&point.actor) == Some(&point.created)
        };
        let evictable =
            |key: &String, point: &AgentPoint| point.settled && pinned != Some(key.as_str());
        for key in &oldest_first {
            if fits(&usage.agent) {
                break;
            }
            let Some(point) = usage.agent_points.get_mut(key) else {
                continue;
            };
            if point.undo_bytes == 0 || protected(point) || !evictable(key, point) {
                continue;
            }
            match expire_undo(undo_store, key, &owner, tree) {
                Ok(()) => {
                    usage.agent.undo_bytes -= point.undo_bytes;
                    point.undo_bytes = 0;
                }
                Err(error) => tracing::warn!(
                    path = %undo_path(tree, key).display(),
                    error = %format!("{error:#}"),
                    "agent undo data could not be evicted"
                ),
            }
        }
        for key in &oldest_first {
            if usage.agent.receipts < cap.receipts {
                break;
            }
            let Some(point) = usage.agent_points.get(key) else {
                continue;
            };
            if young(point.created) || !evictable(key, point) {
                continue;
            }
            let bytes = point.undo_bytes;
            if let Err(error) = expire_undo(undo_store, key, &owner, tree) {
                tracing::warn!(
                    path = %undo_path(tree, key).display(),
                    error = %format!("{error:#}"),
                    "agent undo data could not be evicted; its receipt stays live"
                );
                continue;
            }
            unlink_at(&self.directory, OsStr::new(&format!("{key}.json")))?;
            usage.agent.receipts -= 1;
            usage.agent.undo_bytes -= bytes;
            usage.agent_points.remove(key);
        }
        self.directory.sync_all()?;
        if usage.agent.receipts < cap.receipts && fits(&usage.agent) {
            return Ok(());
        }
        let frees = usage
            .agent_points
            .iter()
            .filter(|(key, point)| evictable(key, point) && young(point.created))
            .map(|(_, point)| point.created.saturating_add(MIN_RETENTION_SECONDS) - now)
            .min()
            .map_or_else(
                || "it frees as pending agent receipts settle".to_owned(),
                |seconds| format!("the next agent point becomes evictable in {seconds} s"),
            );
        Err(PreIntentRefusal::AgentShareFull(format!(
            "agent share holds {} of {} receipts and {} B of {} B undo data, this write needs {incoming} B; {frees}",
            usage.agent.receipts, cap.receipts, usage.agent.undo_bytes, cap.undo_bytes
        ))
        .into())
    }
}

/// Which share a write and its retained undo data count against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActorClass {
    Operator,
    Agent,
}

/// An agent writes through origin `mcp` under an `mcp:` actor; every other
/// write is the operator's.
pub(crate) fn actor_class(origin: &str, actor: &str) -> ActorClass {
    if origin == "mcp" && actor.starts_with("mcp:") {
        ActorClass::Agent
    } else {
        ActorClass::Operator
    }
}

/// Live receipts and retained undo bytes of one share, or its cap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ShareUsage {
    receipts: usize,
    undo_bytes: u64,
}

/// A live agent receipt, as eviction sees it.
#[derive(Debug)]
struct AgentPoint {
    actor: String,
    created: u64,
    /// Committed or Aborted, with its audit and activation settled.
    settled: bool,
    /// Committed, not rolled back, with a changed member: a restore point.
    restorable: bool,
    /// Its retained undo data; 0 once evicted.
    undo_bytes: u64,
}

/// One scan of a namespace's receipts and undo directories, per share. An
/// entry with no readable receipt counts against the operator share.
#[derive(Debug, Default)]
struct StoreUsage {
    /// The time admission expired receipts against.
    now: u64,
    operator: ShareUsage,
    agent: ShareUsage,
    /// The agent receipts, by key.
    agent_points: BTreeMap<String, AgentPoint>,
    /// Malformed receipts and undo directories, and undo data that could not
    /// expire.
    skipped: Vec<PathBuf>,
}

impl StoreUsage {
    fn add_receipt(&mut self, key: String, receipt: &BaseReceipt) {
        match actor_class(&receipt.origin, &receipt.actor) {
            ActorClass::Operator => self.operator.receipts += 1,
            ActorClass::Agent => {
                self.agent.receipts += 1;
                let point = AgentPoint {
                    actor: receipt.actor.clone(),
                    created: receipt.created_unix_seconds,
                    settled: matches!(
                        receipt.persistence,
                        Persistence::Committed | Persistence::Aborted
                    ) && receipt_completion_settled(receipt),
                    restorable: receipt.persistence == Persistence::Committed
                        && !receipt.rollback_restored
                        && receipt.changed_members > 0,
                    undo_bytes: 0,
                };
                self.agent_points.insert(key, point);
            }
        }
    }
}

/// The receipts of one namespace in name order. A member that is not a
/// well-formed receipt of this tree is skipped with a warning that names its
/// path; [`ReceiptStore::read`] of that one key still refuses.
struct ReceiptScan<'a> {
    store: &'a ReceiptStore,
    tree: TreeIo<'a>,
    names: std::vec::IntoIter<OsString>,
    /// Stages left by an interrupted receipt write.
    stages: Vec<OsString>,
    skipped: Vec<PathBuf>,
}

impl Iterator for ReceiptScan<'_> {
    type Item = (String, StoredReceipt);

    fn next(&mut self) -> Option<Self::Item> {
        for name in self.names.by_ref() {
            let member = name
                .to_str()
                .context("non-UTF8 receipt store member name")
                .and_then(|text| self.store.member(text, self.tree));
            match member {
                Ok(Some(entry)) => return Some(entry),
                Ok(None) => self.stages.push(name),
                Err(error) => {
                    let path = self.store.path.join(&name);
                    // Debug escapes control characters a planted name can carry.
                    tracing::warn!(
                        path = ?path,
                        error = %format!("{error:#}"),
                        "skipped a malformed policy receipt store member"
                    );
                    self.skipped.push(path);
                }
            }
        }
        None
    }
}

/// The linked path of a receipt namespace, for messages only; every access
/// stays relative to the descriptor.
fn receipt_display_path(directory: &File, namespace: &str) -> PathBuf {
    std::fs::read_link(format!("/proc/self/fd/{}", directory.as_raw_fd()))
        .unwrap_or_else(|_| Path::new(RECEIPT_DIR).join(namespace))
}

/// `ROOT/.warden-policy-transactions/NS/NAME`, for messages only.
fn undo_path(tree: TreeIo<'_>, name: &str) -> PathBuf {
    tree.identity
        .root
        .join(STORE_DIR_NAME)
        .join(master_namespace(&tree.identity.canonical_master))
        .join(name)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredReceipt {
    format_version: u64,
    tree: Inode,
    fingerprint: String,
    retain_until: u64,
    receipt: BaseReceipt,
}

#[derive(Debug, Clone)]
pub(crate) struct TransactionRequest {
    pub(crate) request_id: String,
    pub(crate) actor: String,
    pub(crate) origin: String,
    pub(crate) operation: String,
    pub(crate) payload: Vec<u8>,
    pub(crate) expected_revision: PolicyRevision,
    pub(crate) source_schema: u64,
    pub(crate) target_schema: u64,
}

/// The interpretation of receipt digests is explicit, including on recovery.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RevisionScope {
    #[default]
    PolicyTreeV1,
    RepairDestinationSetV1,
}

/// A digest of named repair destinations, never a global configuration revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RepairDestinationRevision(String);

#[derive(Debug, Clone)]
pub(crate) struct RepairRequest {
    pub(crate) request_id: String,
    pub(crate) actor: String,
    pub(crate) origin: String,
    pub(crate) operation: String,
    pub(crate) payload: Vec<u8>,
    pub(crate) expected_destinations: RepairDestinationRevision,
    pub(crate) source_schema: u64,
    pub(crate) target_schema: u64,
}

/// Raw before images pinned under the exclusive guard for a deletion-free repair.
pub(crate) struct RepairDestinationSet<'g> {
    guard: &'g MigrationWriteLock,
    before_revision: RepairDestinationRevision,
    after_revision: RepairDestinationRevision,
    planned: PlannedMembers<'g>,
}

impl<'g> RepairDestinationSet<'g> {
    pub(crate) fn capture(
        guard: &'g MigrationWriteLock,
        desired: &PolicyRevisionInventory,
    ) -> anyhow::Result<Self> {
        Self::capture_with_blob_budget(guard, desired, MAX_BLOB_BYTES)
    }

    fn capture_with_blob_budget(
        guard: &'g MigrationWriteLock,
        desired: &PolicyRevisionInventory,
        blob_budget: u64,
    ) -> anyhow::Result<Self> {
        guard.verify_root_linked()?;
        let tree = guard.tree_io();
        migration_journal::refuse_normal_write(tree)?;
        validate_inventory(desired, tree)?;
        validate_flat_packs(tree)?;
        let owner = tree.identity.owner_metadata(tree.root)?;
        let planned = plan_members_with_blob_budget(tree, None, desired, &owner, blob_budget)?;
        verify_repair_before(tree, &planned.0)?;
        Ok(Self {
            guard,
            before_revision: RepairDestinationRevision(repair_digest(&planned.0, true)),
            after_revision: RepairDestinationRevision(repair_digest(&planned.0, false)),
            planned,
        })
    }

    pub(crate) fn revision(&self) -> RepairDestinationRevision {
        self.before_revision.clone()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Persistence {
    Prepared,
    Committed,
    Aborted,
    DurabilityUncertain,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReceiptActivationState {
    NotRequired,
    Pending,
    Applied,
    Superseded,
    Failed,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReceiptActivation {
    pub(crate) state: ReceiptActivationState,
    pub(crate) correlation_id: Option<String>,
    pub(crate) reload_outcome: Option<String>,
    pub(crate) active_config_revision: Option<String>,
    pub(crate) active_policy_hash: Option<String>,
    pub(crate) daemon_instance_id: Option<String>,
    pub(crate) superseded_by: Option<String>,
    pub(crate) failure: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ReceiptSemanticContext {
    pub(crate) before_policy_hash: Option<String>,
    pub(crate) after_policy_hash: Option<String>,
    pub(crate) audit: ReceiptAuditContext,
}

#[derive(Debug, Default)]
pub(crate) struct ReceiptPreparationContext<'a> {
    pub(crate) operator_plan_hash: Option<&'a str>,
    pub(crate) semantic: ReceiptSemanticContext,
    pub(crate) operation_manifest: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReceiptAuditContext {
    pub(crate) list_ids: Vec<String>,
    pub(crate) profile_ids: Vec<String>,
    pub(crate) operations: u32,
    pub(crate) rules_added: u32,
    pub(crate) rules_removed: u32,
    pub(crate) rules_replaced: u32,
    pub(crate) mounts_added: u32,
    pub(crate) mounts_removed: u32,
    pub(crate) affected_profiles: u32,
    pub(crate) affected_destinations: u32,
    pub(crate) potential_destinations: u32,
    pub(crate) truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReceiptCompletion {
    Queued {
        correlation_id: String,
    },
    Applied {
        correlation_id: String,
        active_config_revision: String,
        active_policy_hash: String,
        daemon_instance_id: String,
    },
    Superseded {
        correlation_id: String,
        active_config_revision: String,
        active_policy_hash: String,
        daemon_instance_id: String,
        superseded_by: Option<String>,
    },
    Failed {
        correlation_id: String,
        reload_outcome: String,
        failure: String,
    },
    Unknown {
        correlation_id: Option<String>,
        reload_outcome: String,
        failure: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BaseReceipt {
    #[serde(default)]
    pub(crate) revision_scope: RevisionScope,
    pub(crate) transaction_id: String,
    pub(crate) request_id: String,
    pub(crate) actor: String,
    pub(crate) origin: String,
    pub(crate) operation: String,
    pub(crate) payload_hash: String,
    pub(crate) plan_hash: String,
    #[serde(default)]
    pub(crate) operator_plan_hash: Option<String>,
    #[serde(default)]
    pub(crate) before_policy_hash: Option<String>,
    #[serde(default)]
    pub(crate) after_policy_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) operation_manifest: Option<serde_json::Value>,
    pub(crate) before_revision: String,
    pub(crate) after_revision: String,
    pub(crate) created_unix_seconds: u64,
    pub(crate) persistence: Persistence,
    pub(crate) changed_members: usize,
    pub(crate) rollback_restored: bool,
    pub(crate) audit_pending: bool,
    #[serde(default)]
    pub(crate) audit_context: ReceiptAuditContext,
    #[serde(default)]
    pub(crate) audit_activation: Option<ReceiptActivationState>,
    #[serde(default)]
    pub(crate) activation: ReceiptActivation,
    pub(crate) failure: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MemberRole {
    Master,
    Include,
    Pack,
}

impl From<PolicyMemberKind> for MemberRole {
    fn from(kind: PolicyMemberKind) -> Self {
        match kind {
            PolicyMemberKind::Master => Self::Master,
            PolicyMemberKind::Include => Self::Include,
            PolicyMemberKind::Pack => Self::Pack,
        }
    }
}

impl From<MemberRole> for PolicyMemberKind {
    fn from(role: MemberRole) -> Self {
        match role {
            MemberRole::Master => Self::Master,
            MemberRole::Include => Self::Include,
            MemberRole::Pack => Self::Pack,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MemberOperation {
    Create,
    Replace,
    Delete,
}

/// Journal-backed evidence for one member in a terminal operation's full inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "shared receipt evidence API consumed by feature-gated publishers"
)]
pub(crate) struct ReceiptMemberEvidence {
    pub(crate) path: String,
    pub(crate) role: MemberRole,
    pub(crate) operation: Option<MemberOperation>,
    pub(crate) before_digest: Option<String>,
    pub(crate) before_length: Option<u64>,
    pub(crate) before_uid: Option<u32>,
    pub(crate) before_gid: Option<u32>,
    pub(crate) before_mode: Option<u32>,
    pub(crate) before_device: Option<u64>,
    pub(crate) before_inode: Option<u64>,
    pub(crate) after_digest: Option<String>,
    pub(crate) after_length: Option<u64>,
    pub(crate) after_uid: Option<u32>,
    pub(crate) after_gid: Option<u32>,
    pub(crate) after_mode: Option<u32>,
    pub(crate) promoted_device: Option<u64>,
    pub(crate) promoted_inode: Option<u64>,
    pub(crate) restored_digest: Option<String>,
    pub(crate) restored_length: Option<u64>,
    pub(crate) restored_uid: Option<u32>,
    pub(crate) restored_gid: Option<u32>,
    pub(crate) restored_mode: Option<u32>,
    pub(crate) restored_device: Option<u64>,
    pub(crate) restored_inode: Option<u64>,
}

/// Identity of a persisted root, store directory or member. Equality compares
/// the inode alone: `st_dev` is not stable across boots (btrfs anonymous
/// devices, device-mapper minors, ZFS, NFS and overlayfs renumber it), so a
/// record binds to its object by path, through the master namespace and the
/// descriptor-relative walk from the guard root, plus inode. `device` stays in
/// the record format and writers keep filling it.
///
/// Accepted ceiling: another filesystem of the same type mounted on the root
/// or store whose root has the same inode passes, and so does a btrfs
/// snapshot of the config subvolume swapped in place. The transaction
/// immutables and the member digest, owner, mode and link checks still apply.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inode {
    device: u64,
    inode: u64,
}

// ponytail: inode-only identity; a persisted random tree id closes the ceiling above.
impl PartialEq for Inode {
    fn eq(&self, other: &Self) -> bool {
        self.inode == other.inode
    }
}

impl Inode {
    fn of(meta: &Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileState {
    length: u64,
    digest: String,
    uid: u32,
    gid: u32,
    mode: u32,
    blob: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkedStagingReceipt {
    parent: Inode,
    name: String,
    payload: Inode,
    payload_uid: u32,
    payload_gid: u32,
    payload_mode: u32,
    payload_length: u64,
    payload_digest: String,
}

/// A rollback copy is named in the member's own parent before publication.
/// `linked` is false while publication is still pending or after cleanup has
/// been durably announced; recovery must then tolerate either name state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RollbackStagingReceipt {
    parent: Inode,
    name: String,
    payload: Inode,
    payload_uid: u32,
    payload_gid: u32,
    payload_mode: u32,
    payload_length: u64,
    payload_digest: String,
    linked: bool,
}

impl FileState {
    fn new(bytes: &[u8], metadata: &Metadata, blob: String) -> Self {
        Self {
            length: bytes.len() as u64,
            digest: hash(bytes),
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode() & 0o7777,
            blob,
        }
    }

    fn matches(&self, bytes: &[u8], metadata: &Metadata) -> bool {
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.len() == self.length
            && metadata.uid() == self.uid
            && metadata.gid() == self.gid
            && metadata.mode() & 0o7777 == self.mode
            && bytes.len() as u64 == self.length
            && hash(bytes) == self.digest
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    path: String,
    role: MemberRole,
    operation: Option<MemberOperation>,
    before: Option<FileState>,
    after: Option<FileState>,
    before_inode: Option<Inode>,
    promoted_inode: Option<Inode>,
    restored_inode: Option<Inode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    linked_staging: Option<LinkedStagingReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rollback_staging: Option<RollbackStagingReceipt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Setup,
    Prepared,
    /// The before inventory is restored; rollback copies await cleanup.
    AbortCleanup,
    /// The commit decision is durable, but rollback copies still await cleanup.
    Committing,
    Committed,
    RollingBack,
    /// An explicit undo is restored; rollback copies await cleanup.
    RollbackCleanup,
    Aborted,
    RolledBack,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    format_version: u64,
    #[serde(default)]
    revision_scope: RevisionScope,
    master: String,
    root: Inode,
    receipt_store: Inode,
    source_schema: u64,
    target_schema: u64,
    request_fingerprint: String,
    receipt: BaseReceipt,
    phase: Phase,
    #[serde(default)]
    rollback_ready: bool,
    members: Vec<Member>,
}

pub(crate) enum PrepareOutcome<'g> {
    Replay(Box<BaseReceipt>),
    Prepared(Box<PreparedTransaction<'g>>),
}

pub(crate) struct PreparedTransaction<'g> {
    guard: &'g MigrationWriteLock,
    fence: File,
    store: File,
    owner: Metadata,
    receipts: ReceiptStore,
    journal: RefCell<Journal>,
    targets: Vec<PinnedTarget<'g>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RecoveryOutcome {
    Absent,
    LegacyActive,
    SetupRemoved,
    Recovered(Box<BaseReceipt>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "terminal undo result retained by the transaction API"
)]
pub(crate) enum RollbackOutcome {
    NoReceipt,
    RollbackNotApplicable,
    Restored(Box<BaseReceipt>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FinalizeOutcome {
    NoReceipt,
    AlreadyFinalized(Box<BaseReceipt>),
    Finalized(Box<BaseReceipt>),
}

pub(crate) struct PolicyRevisionTransition<'a> {
    before: &'a PolicyRevisionInventory,
    after: &'a PolicyRevisionInventory,
    verified_candidate: Option<&'a crate::operator_rules::VerifiedPolicyCandidate>,
    /// The key of the restore point this write restores.
    restores: Option<String>,
}

impl<'a> PolicyRevisionTransition<'a> {
    pub(crate) fn new(
        before: &'a PolicyRevisionInventory,
        after: &'a PolicyRevisionInventory,
    ) -> Self {
        Self {
            before,
            after,
            verified_candidate: None,
            restores: None,
        }
    }

    /// Mark this write as the restore of the point `actor` wrote as
    /// `request_id`: agent eviction never takes that point.
    pub(crate) fn restoring(mut self, actor: &str, request_id: &str) -> Self {
        self.restores = Some(request_key(actor, request_id));
        self
    }

    pub(crate) fn with_verified_candidate(
        mut self,
        candidate: Option<&'a crate::operator_rules::VerifiedPolicyCandidate>,
    ) -> Self {
        self.verified_candidate = candidate;
        self
    }
}

/// Prepare an already validated, complete policy candidate under one exclusive lock.
///
/// The callback validates the entire candidate graph and pack overlay. It must not
/// acquire another config lock or request reload. Both inventories contain present
/// files only; deleting a member means omitting it from the candidate inventory.
pub(crate) fn prepare<'g>(
    guard: &'g MigrationWriteLock,
    receipts: &ReceiptStore,
    request: &TransactionRequest,
    before: &PolicyRevisionInventory,
    after: &PolicyRevisionInventory,
    validate: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<PrepareOutcome<'g>> {
    prepare_with_hook(
        guard,
        receipts,
        request,
        PolicyRevisionTransition::new(before, after),
        ReceiptPreparationContext::default(),
        validate,
        |_| {},
    )
}

/// Notify the supervisor after intent and its base receipt are durable.
pub(crate) fn prepare_with_hook<'g>(
    guard: &'g MigrationWriteLock,
    receipts: &ReceiptStore,
    request: &TransactionRequest,
    transition: PolicyRevisionTransition<'_>,
    context: ReceiptPreparationContext<'_>,
    validate: impl FnOnce() -> anyhow::Result<()>,
    on_prepared: impl FnOnce(&BaseReceipt),
) -> anyhow::Result<PrepareOutcome<'g>> {
    prepare_with_hook_impl(
        guard,
        receipts,
        request,
        transition,
        context,
        validate,
        on_prepared,
        true,
    )
}

pub(crate) fn prepare_with_hook_after_recovery<'g>(
    guard: &'g MigrationWriteLock,
    receipts: &ReceiptStore,
    request: &TransactionRequest,
    transition: PolicyRevisionTransition<'_>,
    context: ReceiptPreparationContext<'_>,
    validate: impl FnOnce() -> anyhow::Result<()>,
    on_prepared: impl FnOnce(&BaseReceipt),
) -> anyhow::Result<PrepareOutcome<'g>> {
    prepare_with_hook_impl(
        guard,
        receipts,
        request,
        transition,
        context,
        validate,
        on_prepared,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_with_hook_impl<'g>(
    guard: &'g MigrationWriteLock,
    receipts: &ReceiptStore,
    request: &TransactionRequest,
    transition: PolicyRevisionTransition<'_>,
    context: ReceiptPreparationContext<'_>,
    validate: impl FnOnce() -> anyhow::Result<()>,
    on_prepared: impl FnOnce(&BaseReceipt),
    recover: bool,
) -> anyhow::Result<PrepareOutcome<'g>> {
    let PolicyRevisionTransition {
        before,
        after,
        verified_candidate,
        restores,
    } = transition;
    let ReceiptPreparationContext {
        operator_plan_hash,
        semantic,
        operation_manifest,
    } = context;
    validate_request(request)?;
    let class = actor_class(&request.origin, &request.actor);
    // Only a receipt with an operator plan tracks its audit delivery, which
    // agent eviction waits for.
    ensure!(
        class == ActorClass::Operator || operator_plan_hash.is_some(),
        "invalid transaction identity: an agent write needs an operator plan hash"
    );
    ensure!(
        operator_plan_hash.is_none_or(is_hash),
        "invalid operator plan hash"
    );
    validate_operation_manifest(operation_manifest.as_ref())?;
    ensure!(
        semantic.before_policy_hash.as_deref().is_none_or(is_hash)
            && semantic.after_policy_hash.as_deref().is_none_or(is_hash),
        "invalid operator policy hash"
    );
    if recover
        && matches!(
            recover_active(guard, receipts)?,
            RecoveryOutcome::LegacyActive
        )
    {
        bail!("legacy migration requires its own recovery");
    }
    migration_journal::refuse_normal_write(guard.tree_io())?;
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root)?;
    let fingerprint = request_fingerprint(request, before, after)?;
    let store = open_store(tree, &owner, true)?.context("receipt store missing")?;
    let key = request_key(&request.actor, &request.request_id);
    if let Some(receipt) = lookup_in(&store, &owner, tree, receipts, &key, Some(&fingerprint))? {
        return Ok(PrepareOutcome::Replay(Box::new(receipt)));
    }
    let mut usage = receipts.admit(tree, &store, unix_seconds()?, class, receipt_cap())?;
    ensure!(
        before.revision() == request.expected_revision,
        PreIntentRefusal::Revision("stale base revision".into())
    );
    if let Some(candidate) = verified_candidate {
        ensure!(
            request.target_schema == super::schema::TARGET_SCHEMA_VERSION_V5 as u64
                && candidate.revision() == after.revision().to_string()
                && semantic.after_policy_hash.as_deref() == Some(candidate.policy_hash()),
            PreIntentRefusal::Revision(
                "compiled candidate does not match transaction inventory".into()
            )
        );
    }
    validate_inventory(before, tree)?;
    validate_inventory(after, tree)?;
    validate_flat_packs(tree)?;
    let (members, plans, blobs) = plan_members(tree, Some(before), after, &owner)?;
    validate()?;
    let blob_total = blobs.values().try_fold(0_u64, |total, bytes| {
        total
            .checked_add(bytes.len() as u64)
            .context("blob budget overflow")
    })?;
    ensure!(
        blob_total <= MAX_BLOB_BYTES,
        "policy transaction blob budget exceeded"
    );
    match class {
        ActorClass::Agent => {
            receipts.fit_agent_share(tree, &store, &mut usage, blob_total, restores.as_deref())?
        }
        ActorClass::Operator if !undo_budget_exempt(&request.origin) => {
            ensure_undo_budget(&usage, blob_total, undo_cap())?;
        }
        ActorClass::Operator => {}
    }
    preflight_space(tree, receipts, blob_total, blobs.len(), &members)?;
    let mut random = [0_u8; 16];
    rand_core::OsRng
        .try_fill_bytes(&mut random)
        .map_err(|error| anyhow::anyhow!("transaction identity entropy: {error}"))?;
    let receipt = BaseReceipt {
        revision_scope: RevisionScope::PolicyTreeV1,
        transaction_id: hex(&random),
        request_id: request.request_id.clone(),
        actor: request.actor.clone(),
        origin: request.origin.clone(),
        operation: request.operation.clone(),
        payload_hash: hash(&request.payload),
        plan_hash: fingerprint.clone(),
        operator_plan_hash: operator_plan_hash.map(str::to_owned),
        before_policy_hash: semantic.before_policy_hash,
        after_policy_hash: semantic.after_policy_hash,
        operation_manifest,
        before_revision: before.revision().to_string(),
        after_revision: after.revision().to_string(),
        created_unix_seconds: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        persistence: Persistence::Prepared,
        changed_members: members
            .iter()
            .filter(|member| member.operation.is_some())
            .count(),
        rollback_restored: false,
        audit_pending: true,
        audit_context: semantic.audit,
        audit_activation: None,
        activation: ReceiptActivation {
            state: if operator_plan_hash.is_some()
                && members.iter().any(|member| member.operation.is_some())
            {
                ReceiptActivationState::Pending
            } else {
                ReceiptActivationState::NotRequired
            },
            ..ReceiptActivation::default()
        },
        failure: None,
    };
    let journal = Journal {
        format_version: FORMAT_VERSION,
        revision_scope: RevisionScope::PolicyTreeV1,
        master: master_name(tree)?,
        root: Inode::of(&tree.root.metadata()?),
        receipt_store: Inode::of(&receipts.directory.metadata()?),
        source_schema: request.source_schema,
        target_schema: request.target_schema,
        request_fingerprint: fingerprint,
        receipt,
        phase: Phase::Setup,
        rollback_ready: false,
        members,
    };
    publish_prepared(
        guard,
        receipts,
        store,
        owner,
        journal,
        (plans, blobs),
        on_prepared,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "one publication boundary for both typed transaction scopes"
)]
fn publish_prepared<'g>(
    guard: &'g MigrationWriteLock,
    receipts: &ReceiptStore,
    store: File,
    owner: Metadata,
    mut journal: Journal,
    files: (Vec<TargetPlan<'g>>, BTreeMap<String, Vec<u8>>),
    on_prepared: impl FnOnce(&BaseReceipt),
) -> anyhow::Result<PrepareOutcome<'g>> {
    let (plans, blobs) = files;
    let tree = guard.tree_io();
    encode(&journal)?;
    guard.verify_root_linked()?;
    receipts.check_for_tree(tree)?;
    let fence = publish_fence(tree, &owner)?;
    write_journal(&fence, &owner, &journal)?;
    for (name, bytes) in blobs {
        write_declared_blob(&fence, &name, &bytes, &owner)?;
    }
    fence.sync_all()?;
    journal.phase = Phase::Prepared;
    write_journal(&fence, &owner, &journal)?;
    tree.root.sync_all()?;
    receipts.write(&journal, tree)?;
    on_prepared(&journal.receipt);
    fault(FaultPoint::AfterPreparedReceiptHook)?;
    let targets = plans
        .into_iter()
        .map(TargetPlan::materialize)
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(PrepareOutcome::Prepared(Box::new(PreparedTransaction {
        guard,
        fence,
        store,
        owner,
        receipts: receipts.duplicate()?,
        journal: RefCell::new(journal),
        targets,
    })))
}

/// Repair only the captured destinations. Candidate validation runs before intent.
pub(crate) fn apply_repair(
    receipts: &ReceiptStore,
    request: &RepairRequest,
    destinations: RepairDestinationSet<'_>,
    validate: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<BaseReceipt> {
    match prepare_repair(receipts, request, destinations, validate)? {
        PrepareOutcome::Replay(receipt) => Ok(*receipt),
        PrepareOutcome::Prepared(transaction) => transaction.commit(),
    }
}

fn prepare_repair<'g>(
    receipts: &ReceiptStore,
    request: &RepairRequest,
    destinations: RepairDestinationSet<'g>,
    validate: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<PrepareOutcome<'g>> {
    validate_request_fields(
        [
            &request.actor,
            &request.request_id,
            &request.origin,
            &request.operation,
        ],
        &request.payload,
        request.source_schema,
        request.target_schema,
    )?;
    // A repair carries no operator plan, so an agent never runs one.
    ensure!(
        actor_class(&request.origin, &request.actor) == ActorClass::Operator,
        "invalid transaction identity: an agent write needs an operator plan hash"
    );
    let guard = destinations.guard;
    match recover_active(guard, receipts)? {
        RecoveryOutcome::LegacyActive => bail!("legacy migration requires its own recovery"),
        _ => migration_journal::refuse_normal_write(guard.tree_io())?,
    }
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root)?;
    let fingerprint = repair_request_fingerprint(request, &destinations.after_revision);
    let store = open_store(tree, &owner, true)?.context("receipt store missing")?;
    let key = request_key(&request.actor, &request.request_id);
    if let Some(receipt) = lookup_in(&store, &owner, tree, receipts, &key, Some(&fingerprint))? {
        return Ok(PrepareOutcome::Replay(Box::new(receipt)));
    }
    let usage = receipts.admit(
        tree,
        &store,
        unix_seconds()?,
        ActorClass::Operator,
        receipt_cap(),
    )?;
    ensure!(
        request.expected_destinations == destinations.before_revision,
        PreIntentRefusal::Revision("stale repair destinations".into())
    );
    let (members, plans, blobs) = destinations.planned;
    verify_repair_before(tree, &members)?;
    validate()?;
    verify_repair_before(tree, &members)?;
    let blob_total = blobs.values().try_fold(0_u64, |total, bytes| {
        total
            .checked_add(bytes.len() as u64)
            .context("blob budget overflow")
    })?;
    ensure!(
        blob_total <= MAX_BLOB_BYTES,
        "repair transaction blob budget exceeded"
    );
    if !undo_budget_exempt(&request.origin) {
        ensure_undo_budget(&usage, blob_total, undo_cap())?;
    }
    preflight_space(tree, receipts, blob_total, blobs.len(), &members)?;
    let mut random = [0_u8; 16];
    rand_core::OsRng
        .try_fill_bytes(&mut random)
        .map_err(|error| anyhow::anyhow!("transaction identity entropy: {error}"))?;
    let receipt = BaseReceipt {
        revision_scope: RevisionScope::RepairDestinationSetV1,
        transaction_id: hex(&random),
        request_id: request.request_id.clone(),
        actor: request.actor.clone(),
        origin: request.origin.clone(),
        operation: request.operation.clone(),
        payload_hash: hash(&request.payload),
        plan_hash: fingerprint.clone(),
        operator_plan_hash: None,
        before_policy_hash: None,
        after_policy_hash: None,
        operation_manifest: None,
        before_revision: destinations.before_revision.0,
        after_revision: destinations.after_revision.0,
        created_unix_seconds: unix_seconds()?,
        persistence: Persistence::Prepared,
        changed_members: members
            .iter()
            .filter(|member| member.operation.is_some())
            .count(),
        rollback_restored: false,
        audit_pending: true,
        audit_context: ReceiptAuditContext::default(),
        audit_activation: None,
        activation: ReceiptActivation::default(),
        failure: None,
    };
    let journal = Journal {
        format_version: FORMAT_VERSION,
        revision_scope: RevisionScope::RepairDestinationSetV1,
        master: master_name(tree)?,
        root: Inode::of(&tree.root.metadata()?),
        receipt_store: Inode::of(&receipts.directory.metadata()?),
        source_schema: request.source_schema,
        target_schema: request.target_schema,
        request_fingerprint: fingerprint,
        receipt,
        phase: Phase::Setup,
        rollback_ready: false,
        members,
    };
    publish_prepared(
        guard,
        receipts,
        store,
        owner,
        journal,
        (plans, blobs),
        |_| {},
    )
}

pub(crate) fn apply(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    request: &TransactionRequest,
    before: &PolicyRevisionInventory,
    after: &PolicyRevisionInventory,
    validate: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<BaseReceipt> {
    match prepare(guard, receipts, request, before, after, validate)? {
        PrepareOutcome::Replay(receipt) => Ok(*receipt),
        PrepareOutcome::Prepared(transaction) => transaction.commit(),
    }
}

impl PreparedTransaction<'_> {
    pub(crate) fn receipt(&self) -> BaseReceipt {
        self.journal.borrow().receipt.clone()
    }

    /// Commit returns an uncertain receipt when a publication or durability barrier
    /// fails after intent. The active fence remains recoverable in that case.
    pub(crate) fn commit(self) -> anyhow::Result<BaseReceipt> {
        let result = self.promote_and_commit();
        match result {
            Ok(receipt) => Ok(receipt),
            Err(error) => {
                let cleanup_error = cleanup_staging_receipts(
                    self.guard.tree_io(),
                    &self.fence,
                    &self.owner,
                    &self.journal,
                )
                .err();
                let mut journal = self.journal.borrow_mut();
                journal.receipt.persistence = Persistence::DurabilityUncertain;
                let failure = cleanup_error.map_or_else(
                    || format!("{error:#}"),
                    |cleanup| format!("{error:#}; staging cleanup: {cleanup:#}"),
                );
                journal.receipt.failure = Some(failure.chars().take(1024).collect());
                // The persisted phase controls recovery; an uncertain response never
                // changes whether the commit decision reached the journal. After the
                // terminal rename this descriptor is the retained undo journal: its
                // receipt must stay terminal, or member evidence never matches the
                // reconciled receipt again.
                let active = inspect_at(self.guard.tree_io().root, OsStr::new(TXN_DIR_NAME))
                    .ok()
                    .flatten()
                    .and_then(|current| {
                        Some((current.metadata().ok()?, self.fence.metadata().ok()?))
                    })
                    .is_some_and(|(current, fence)| same_inode(&current, &fence));
                if active {
                    let _ = write_journal(&self.fence, &self.owner, &journal);
                }
                let _ = self.receipts.write(&journal, self.guard.tree_io());
                Ok(journal.receipt.clone())
            }
        }
    }

    fn promote_and_commit(&self) -> anyhow::Result<BaseReceipt> {
        self.guard.verify_root_linked()?;
        self.receipts.check_for_tree(self.guard.tree_io())?;
        // Every destructive member gets a durable, same-parent before image
        // before a target entry can change.  A failed stage therefore leaves
        // the complete policy inventory untouched.
        stage_rollback_members(
            self.guard,
            &self.fence,
            &self.owner,
            &self.journal,
            &self.targets,
        )?;
        let members = self.journal.borrow().members.clone();
        for (index, (member, target)) in members.iter().zip(&self.targets).enumerate() {
            self.guard.verify_root_linked()?;
            verify_target(target, member.before.as_ref(), member.before_inode.as_ref())?;
            match member.operation {
                None => {}
                Some(MemberOperation::Delete) => {
                    fault(FaultPoint::BeforePromotion)?;
                    target.unlink()?;
                    fault(FaultPoint::AfterPromotion)?;
                }
                Some(MemberOperation::Create | MemberOperation::Replace) => {
                    self.write_member(
                        index,
                        target,
                        member.after.as_ref().context("after image")?,
                        false,
                    )?;
                }
            }
        }
        self.guard.verify_root_linked()?;
        verify_inventory(
            self.guard,
            &self.fence,
            &self.owner,
            &self.journal.borrow(),
            false,
        )?;
        {
            let mut journal = self.journal.borrow_mut();
            // Keep rollback copies through the durable decision.  The
            // nonterminal phase lets recovery clean them after proving after.
            journal.phase = Phase::Committing;
            journal.receipt.persistence = Persistence::Committed;
            journal.receipt.failure = None;
            write_journal(&self.fence, &self.owner, &journal)?;
        }
        cleanup_rollback_staging(
            self.guard.tree_io(),
            &self.fence,
            &self.owner,
            &self.journal,
        )?;
        {
            let mut journal = self.journal.borrow_mut();
            journal.phase = Phase::Committed;
            write_journal(&self.fence, &self.owner, &journal)?;
        }
        terminalize(
            self.guard.tree_io(),
            &self.store,
            &self.fence,
            &self.journal.borrow(),
        )?;
        self.receipts
            .write(&self.journal.borrow(), self.guard.tree_io())?;
        Ok(self.receipt())
    }

    fn write_member(
        &self,
        index: usize,
        target: &PinnedTarget<'_>,
        state: &FileState,
        restoring: bool,
    ) -> anyhow::Result<()> {
        promote_blob(
            &self.fence,
            &self.owner,
            &self.journal,
            index,
            target,
            state,
            restoring,
        )
    }
}

#[allow(
    dead_code,
    reason = "durable idempotency lookup retained by the transaction API"
)]
pub(crate) fn lookup_receipt(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    request_id: &str,
) -> anyhow::Result<Option<BaseReceipt>> {
    if let RecoveryOutcome::LegacyActive = recover_active(guard, receipts)? {
        bail!("legacy migration requires its own recovery");
    }
    lookup_receipt_after_recovery(guard, receipts, actor, request_id)
}

pub(crate) fn lookup_receipt_after_recovery(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    request_id: &str,
) -> anyhow::Result<Option<BaseReceipt>> {
    migration_journal::refuse_normal_write(guard.tree_io())?;
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root)?;
    let Some(store) = open_store(tree, &owner, false)? else {
        return Ok(None);
    };
    lookup_in(
        &store,
        &owner,
        tree,
        receipts,
        &request_key(actor, request_id),
        None,
    )
}

/// What remains of the restore point a write left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestorePointState {
    /// The receipt and the images of its changed members.
    Retained,
    /// The receipt only: eviction or finalize removed its images.
    Evicted,
    /// No live receipt.
    Gone,
}

/// The state of the restore point `actor` wrote as `request_id`. The caller
/// holds the write lock and has run recovery.
pub(crate) fn restore_point_state(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    request_id: &str,
) -> anyhow::Result<RestorePointState> {
    if lookup_receipt_after_recovery(guard, receipts, actor, request_id)?.is_none() {
        return Ok(RestorePointState::Gone);
    }
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root)?;
    let store = open_store(tree, &owner, false)?.context("receipt store missing")?;
    Ok(
        if inspect_at(&store, OsStr::new(&request_key(actor, request_id)))?.is_some() {
            RestorePointState::Retained
        } else {
            RestorePointState::Evicted
        },
    )
}

/// One changed member of a restore point, with its images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UndoImage {
    pub(crate) path: String,
    pub(crate) role: MemberRole,
    pub(crate) operation: MemberOperation,
    /// The member before the write; None when the write created it.
    pub(crate) before: Option<Vec<u8>>,
    /// The member after the write; None when the write deleted it.
    pub(crate) after: Option<Vec<u8>>,
}

/// A retained restore point: its receipt and the images of its changed
/// members, in journal order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UndoImages {
    pub(crate) receipt: BaseReceipt,
    pub(crate) members: Vec<UndoImage>,
}

/// The images of the restore point `actor` wrote as `request_id`, or None
/// when it is not [`RestorePointState::Retained`]. Every image is checked
/// against its journal digest. The caller holds the write lock and has run
/// recovery.
pub(crate) fn undo_images(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    request_id: &str,
) -> anyhow::Result<Option<UndoImages>> {
    migration_journal::refuse_normal_write(guard.tree_io())?;
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root)?;
    let Some(store) = open_store(tree, &owner, false)? else {
        return Ok(None);
    };
    let key = request_key(actor, request_id);
    if inspect_at(&store, OsStr::new(&key))?.is_none() {
        return Ok(None);
    }
    // lookup_in checks the journal against its receipt and its store.
    let Some(receipt) = lookup_in(&store, &owner, tree, receipts, &key, None)? else {
        return Ok(None);
    };
    let undo = private_dir(&store, &key, &owner, false)?;
    let journal = read_journal(&undo, &owner, tree)?;
    validate_fence_inventory(&undo, &owner, &journal)?;
    let image = |state: Option<&FileState>| {
        state
            .map(|state| read_blob(&undo, &owner, state))
            .transpose()
    };
    let members = journal
        .members
        .iter()
        .filter_map(|member| Some((member, member.operation?)))
        .map(|(member, operation)| {
            Ok(UndoImage {
                path: member.path.clone(),
                role: member.role,
                operation,
                before: image(member.before.as_ref())?,
                after: image(member.after.as_ref())?,
            })
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(Some(UndoImages { receipt, members }))
}

/// The live receipts of this master as [`super::journal::read_journal`]
/// takes them, in one pass over the receipt store with no undo journal read
/// and no sync. A receipt past its retention is left out, as a lookup leaves
/// it out; a malformed receipt is skipped with a warning, as admission skips
/// it. A receipt keeps its images while its undo directory exists
/// ([`RestorePointState::Retained`]); a restore checks them. The caller holds
/// the write lock, which the receipt store needs, has run recovery, and
/// releases the lock before it reads the journal with them.
pub(crate) fn journal_receipts(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
) -> anyhow::Result<Vec<super::journal::JournalReceipt>> {
    migration_journal::refuse_normal_write(guard.tree_io())?;
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root)?;
    let store = open_store(tree, &owner, false)?;
    let now = unix_seconds().ok();
    // ponytail: a receipt whose ledger write a crash cut short, such as a
    // rollback that died after its terminal rename, reads as stored until a
    // lookup of its key replays its undo journal; read that journal here if
    // such an entry shows.
    let mut listed = Vec::new();
    for (key, record) in receipts.scan(tree)? {
        // The expiry rule of lookup_in.
        if matches!(
            record.receipt.persistence,
            Persistence::Committed | Persistence::Aborted
        ) && receipt_completion_settled(&record.receipt)
            && now.is_some_and(|now| now >= record.retain_until)
        {
            continue;
        }
        let images_retained = match &store {
            Some(store) => inspect_at(store, OsStr::new(&key))?.is_some(),
            None => false,
        };
        listed.push(super::journal::JournalReceipt {
            receipt: record.receipt,
            images_retained,
        });
    }
    Ok(listed)
}

/// The agent share of one master namespace, as a diagnostic reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code, reason = "share diagnostic consumed by the journal reader")]
pub(crate) struct AgentShareDiagnostic {
    pub(crate) receipts: usize,
    pub(crate) max_receipts: usize,
    pub(crate) undo_bytes: u64,
    pub(crate) max_undo_bytes: u64,
    /// Committed agent applies, not rolled back, whose images a restore can
    /// still read.
    pub(crate) restore_depth: usize,
    /// Agent receipts that eviction cannot take yet: not terminal, or their
    /// audit or activation still pending.
    pub(crate) unsettled: usize,
}

/// Read the agent share without expiring or evicting anything. The caller
/// holds the write lock.
#[allow(dead_code, reason = "share diagnostic consumed by the journal reader")]
pub(crate) fn agent_share_diagnostic(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
) -> anyhow::Result<AgentShareDiagnostic> {
    migration_journal::refuse_normal_write(guard.tree_io())?;
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root)?;
    let mut usage = StoreUsage::default();
    for (key, record) in receipts.scan(tree)? {
        usage.add_receipt(key, &record.receipt);
    }
    let mut restore_depth = 0;
    if let Some(store) = open_store(tree, &owner, false)? {
        scan_undo_usage(tree, &store, &owner, &mut usage)?;
        for (key, point) in &usage.agent_points {
            if point.restorable {
                restore_depth += usize::from(inspect_at(&store, OsStr::new(key))?.is_some());
            }
        }
    }
    let cap = agent_share_cap();
    Ok(AgentShareDiagnostic {
        receipts: usage.agent.receipts,
        max_receipts: cap.receipts,
        undo_bytes: usage.agent.undo_bytes,
        max_undo_bytes: cap.undo_bytes,
        restore_depth,
        unsettled: usage
            .agent_points
            .values()
            .filter(|point| !point.settled)
            .count(),
    })
}

/// Find a durable operation owned by the authenticated actor with bounded scanning.
pub(crate) fn lookup_operation_receipt(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    operation_id: &str,
) -> anyhow::Result<Option<BaseReceipt>> {
    if let RecoveryOutcome::LegacyActive = recover_active(guard, receipts)? {
        bail!("legacy migration requires its own recovery");
    }
    lookup_operation_receipt_after_recovery(guard, receipts, actor, operation_id)
}

pub(crate) fn lookup_operation_receipt_after_recovery(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    operation_id: &str,
) -> anyhow::Result<Option<BaseReceipt>> {
    migration_journal::refuse_normal_write(guard.tree_io())?;
    let mut scan = receipts.scan(guard.tree_io())?;
    if let Some((_, stored)) = scan.find(|(_, stored)| {
        stored.receipt.actor == actor && stored.receipt.transaction_id == operation_id
    }) {
        return Ok(Some(stored.receipt));
    }
    // A skipped receipt may be the one asked for, so absence is not known.
    let unreadable: Vec<_> = scan
        .skipped
        .iter()
        .filter(|path| {
            path.file_name()
                .and_then(OsStr::to_str)
                .and_then(|name| name.strip_suffix(".json"))
                .is_some_and(is_hash)
        })
        .map(|path| path.display().to_string())
        .collect();
    ensure!(
        unreadable.is_empty(),
        "operation {operation_id} may be in an unreadable receipt: {}",
        unreadable.join(", ")
    );
    Ok(None)
}

/// Return evidence from the retained journal of a terminal operation.
///
/// A committed receipt exposes the planned before/after states and the inode
/// actually promoted for each non-delete after state; restoration fields are
/// absent. An aborted or rolled-back receipt retains the same evidence and
/// additionally exposes a restored state only where rollback promoted a
/// before image. Restoring absence has no digest or inode. No field is
/// reconstructed from the live path. Unchanged members have `operation: None`,
/// identical before/after states and no promoted/restored inode; their recorded
/// before inode attests the unchanged after identity.
#[allow(
    dead_code,
    reason = "shared receipt evidence API consumed by feature-gated publishers"
)]
pub(crate) fn lookup_operation_member_evidence(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    operation_id: &str,
) -> anyhow::Result<Option<(BaseReceipt, Vec<ReceiptMemberEvidence>)>> {
    let Some(receipt) = lookup_operation_receipt(guard, receipts, actor, operation_id)? else {
        return Ok(None);
    };
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root)?;
    let store = open_store(tree, &owner, false)?
        .context("terminal receipt exists but its retained member evidence is unavailable")?;
    let key = request_key(&receipt.actor, &receipt.request_id);
    let undo = private_dir(&store, &key, &owner, false)
        .context("terminal receipt exists but its retained member evidence is unavailable")?;
    let journal = read_journal(&undo, &owner, tree)?;
    receipts.check_for_tree(tree)?;
    ensure!(
        journal.receipt_store == Inode::of(&receipts.directory.metadata()?),
        "ReceiptStoreMismatch: transaction belongs to another receipt store"
    );
    ensure!(
        matches!(
            journal.phase,
            Phase::Committed | Phase::Aborted | Phase::RolledBack
        ) && journal.receipt == receipt,
        "member evidence does not belong to the terminal receipt"
    );
    validate_fence_inventory(&undo, &owner, &journal)?;
    validate_all_blobs(&undo, &owner, &journal)?;

    let evidence = journal
        .members
        .iter()
        .map(|member| {
            let restored = member.restored_inode.as_ref().and(member.before.as_ref());
            ReceiptMemberEvidence {
                path: member.path.clone(),
                role: member.role,
                operation: member.operation,
                before_digest: member.before.as_ref().map(|state| state.digest.clone()),
                before_length: member.before.as_ref().map(|state| state.length),
                before_uid: member.before.as_ref().map(|state| state.uid),
                before_gid: member.before.as_ref().map(|state| state.gid),
                before_mode: member.before.as_ref().map(|state| state.mode),
                before_device: member.before_inode.as_ref().map(|inode| inode.device),
                before_inode: member.before_inode.as_ref().map(|inode| inode.inode),
                after_digest: member.after.as_ref().map(|state| state.digest.clone()),
                after_length: member.after.as_ref().map(|state| state.length),
                after_uid: member.after.as_ref().map(|state| state.uid),
                after_gid: member.after.as_ref().map(|state| state.gid),
                after_mode: member.after.as_ref().map(|state| state.mode),
                promoted_device: member.promoted_inode.as_ref().map(|inode| inode.device),
                promoted_inode: member.promoted_inode.as_ref().map(|inode| inode.inode),
                restored_digest: restored.map(|state| state.digest.clone()),
                restored_length: restored.map(|state| state.length),
                restored_uid: restored.map(|state| state.uid),
                restored_gid: restored.map(|state| state.gid),
                restored_mode: restored.map(|state| state.mode),
                restored_device: member.restored_inode.as_ref().map(|inode| inode.device),
                restored_inode: member.restored_inode.as_ref().map(|inode| inode.inode),
            }
        })
        .collect::<Vec<_>>();
    ensure!(
        evidence
            .iter()
            .filter(|member| member.operation.is_some())
            .count()
            == receipt.changed_members,
        "terminal receipt has incomplete member evidence"
    );
    Ok(Some((receipt, evidence)))
}

/// Enumerate durable transaction decisions whose audit delivery or exact
/// activation completion still needs work after restart.
pub(crate) fn pending_completion_receipts(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
) -> anyhow::Result<Vec<BaseReceipt>> {
    if let RecoveryOutcome::LegacyActive = recover_active(guard, receipts)? {
        bail!("legacy migration requires its own recovery");
    }
    let mut pending = Vec::new();
    for (_, stored) in receipts.scan(guard.tree_io())? {
        let receipt = stored.receipt;
        if receipt.operator_plan_hash.is_some()
            && matches!(
                receipt.persistence,
                Persistence::Committed | Persistence::Aborted
            )
            && !receipt_completion_settled(&receipt)
        {
            pending.push(receipt);
        }
    }
    pending.sort_by(|left, right| {
        (left.created_unix_seconds, &left.transaction_id)
            .cmp(&(right.created_unix_seconds, &right.transaction_id))
    });
    Ok(pending)
}

/// Refuse when a stored receipt of this master would still need recovery,
/// audit delivery or activation completion at the next daemon start.
/// Reads only; never recovers.
pub(crate) fn relocate_receipts_settled(
    guard: &MigrationWriteLock,
    data_directory: &File,
) -> anyhow::Result<()> {
    let Some(receipts) = ReceiptStore::open_existing(data_directory, guard)? else {
        return Ok(());
    };
    let tree = guard.tree_io();
    for name in directory_names(&receipts.directory, STORE_LISTING_CAP)? {
        let Some(key) = name.strip_suffix(".json") else {
            continue;
        };
        ensure!(is_hash(key), "invalid receipt store key");
        let record = receipts.read(key, tree)?.context("receipt disappeared")?;
        ensure!(
            matches!(
                record.receipt.persistence,
                Persistence::Committed | Persistence::Aborted
            ),
            "receipt {} ({}) is {:?}",
            record.receipt.request_id,
            record.receipt.transaction_id,
            record.receipt.persistence
        );
        ensure!(
            receipt_completion_settled(&record.receipt),
            "receipt {} ({}) still awaits audit delivery or activation completion",
            record.receipt.request_id,
            record.receipt.transaction_id
        );
    }
    Ok(())
}

/// Refuse when a retained transaction of this tree is not terminal or still
/// records staging files. Reads only; never recovers.
pub(crate) fn relocate_transactions_settled(guard: &MigrationWriteLock) -> anyhow::Result<()> {
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root)?;
    let Some(store) = open_store(tree, &owner, false)? else {
        return Ok(());
    };
    for name in directory_names(&store, STORE_LISTING_CAP)? {
        if retired_key(&name) {
            continue;
        }
        ensure!(is_hash(&name), "unexpected transaction store member {name}");
        let journal = read_journal(&private_dir(&store, &name, &owner, false)?, &owner, tree)?;
        ensure!(
            matches!(
                journal.phase,
                Phase::Committed | Phase::Aborted | Phase::RolledBack
            ),
            "transaction {} is {:?}",
            journal.receipt.transaction_id,
            journal.phase
        );
        ensure!(
            journal
                .members
                .iter()
                .all(|member| member.linked_staging.is_none() && member.rollback_staging.is_none()),
            "transaction {} still records staging files",
            journal.receipt.transaction_id
        );
    }
    Ok(())
}

/// Rewrite the root pin of every stored receipt and retained transaction of
/// the master `guard` holds, from the root `from` to the root `to`. Values
/// already equal to `to` stay; any other value refuses. Rerunning after a
/// crash is therefore safe. The receipt and transaction namespaces must
/// already carry the names of `guard`'s master.
pub(crate) fn rebind_root(
    guard: &MigrationWriteLock,
    data_directory: &File,
    from: (u64, u64),
    to: (u64, u64),
) -> anyhow::Result<usize> {
    let (from, to) = (
        Inode {
            device: from.0,
            inode: from.1,
        },
        Inode {
            device: to.0,
            inode: to.1,
        },
    );
    let mut rewritten = 0;
    if let Some(receipts) = ReceiptStore::open_existing(data_directory, guard)? {
        for name in directory_names(&receipts.directory, STORE_LISTING_CAP)? {
            let Some(key) = name.strip_suffix(".json") else {
                continue;
            };
            ensure!(is_hash(key), "invalid receipt store key");
            let bytes = read_optional_private(
                &receipts.directory,
                &name,
                &receipts.owner,
                MAX_MANIFEST_BYTES,
            )?
            .context("receipt disappeared")?;
            let mut stored: StoredReceipt =
                serde_json::from_slice(&bytes).context("invalid receipt record")?;
            if stored.tree == to {
                continue;
            }
            ensure!(
                stored.tree == from,
                "receipt {key} pins another configuration root"
            );
            stored.tree = to.clone();
            receipts.write_record(key, &stored)?;
            rewritten += 1;
        }
    }
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root)?;
    if let Some(store) = open_store(tree, &owner, false)? {
        for name in directory_names(&store, STORE_LISTING_CAP)? {
            if retired_key(&name) {
                continue;
            }
            ensure!(is_hash(&name), "unexpected transaction store member {name}");
            let dir = private_dir(&store, &name, &owner, false)?;
            let bytes = read_optional_private(&dir, JOURNAL_NAME, &owner, MAX_MANIFEST_BYTES)?
                .context("missing transaction journal")?;
            let mut journal: Journal =
                serde_json::from_slice(&bytes).context("invalid strict format2 manifest")?;
            if journal.root == to {
                continue;
            }
            ensure!(
                journal.root == from,
                "transaction {name} pins another configuration root"
            );
            journal.root = to.clone();
            write_journal(&dir, &owner, &journal)?;
            rewritten += 1;
        }
    }
    Ok(rewritten)
}

/// Undo data whose expiry was interrupted; only its deletion remains.
fn retired_key(name: &str) -> bool {
    name.strip_prefix("retired-").is_some_and(is_hash)
}

fn receipt_completion_settled(receipt: &BaseReceipt) -> bool {
    receipt.operator_plan_hash.is_none()
        || (!receipt.audit_pending && receipt.activation.state != ReceiptActivationState::Pending)
}

/// Persist a post-commit activation observation on the existing durable receipt.
///
/// Callers acquire the tree's exclusive lock before entering this function, but
/// must not retain it while waiting for the daemon reload.  The receipt update is
/// node-local operational state; it never changes the committed policy revision.
pub(crate) fn complete_receipt_activation(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    request_id: &str,
    operation_id: &str,
    completion: ReceiptCompletion,
) -> anyhow::Result<BaseReceipt> {
    if let RecoveryOutcome::LegacyActive = recover_active(guard, receipts)? {
        bail!("legacy migration requires its own recovery");
    }
    receipts.update(
        guard.tree_io(),
        actor,
        request_id,
        operation_id,
        |receipt| {
            ensure!(
                receipt.persistence == Persistence::Committed,
                "activation cannot complete before policy commit"
            );
            apply_completion(&mut receipt.activation, completion)
        },
    )
}

/// Mark delivery to the deduplicating semantic audit sink as complete.
pub(crate) fn mark_receipt_audit_recorded(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    request_id: &str,
    operation_id: &str,
) -> anyhow::Result<BaseReceipt> {
    if let RecoveryOutcome::LegacyActive = recover_active(guard, receipts)? {
        bail!("legacy migration requires its own recovery");
    }
    receipts.update(
        guard.tree_io(),
        actor,
        request_id,
        operation_id,
        |receipt| {
            receipt.audit_pending = false;
            Ok(())
        },
    )
}

/// Freeze the activation outcome represented by the operation's one logical
/// audit event before attempting delivery. Retries then reproduce the same
/// payload even if a later explicit activation retry changes the live status.
pub(crate) fn freeze_receipt_audit(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    request_id: &str,
    operation_id: &str,
) -> anyhow::Result<BaseReceipt> {
    if let RecoveryOutcome::LegacyActive = recover_active(guard, receipts)? {
        bail!("legacy migration requires its own recovery");
    }
    receipts.update(
        guard.tree_io(),
        actor,
        request_id,
        operation_id,
        |receipt| {
            ensure!(
                matches!(
                    receipt.persistence,
                    Persistence::Committed | Persistence::Aborted
                ),
                "audit cannot be delivered before a transaction decision"
            );
            receipt
                .audit_activation
                .get_or_insert(receipt.activation.state);
            Ok(())
        },
    )
}

fn apply_completion(
    activation: &mut ReceiptActivation,
    completion: ReceiptCompletion,
) -> anyhow::Result<()> {
    let valid_text = |value: &str, max: usize| {
        !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
    };
    match completion {
        ReceiptCompletion::Queued { correlation_id } => {
            ensure!(
                valid_text(&correlation_id, 128),
                "invalid reload correlation id"
            );
            activation.state = ReceiptActivationState::Pending;
            activation.correlation_id = Some(correlation_id);
            activation.reload_outcome = Some("queued".into());
            activation.failure = None;
        }
        ReceiptCompletion::Applied {
            correlation_id,
            active_config_revision,
            active_policy_hash,
            daemon_instance_id,
        } => {
            ensure!(
                valid_text(&correlation_id, 128),
                "invalid reload correlation id"
            );
            ensure!(
                is_hash(&active_config_revision),
                "invalid active config revision"
            );
            ensure!(is_hash(&active_policy_hash), "invalid active policy hash");
            ensure!(
                valid_text(&daemon_instance_id, 128),
                "invalid daemon instance id"
            );
            activation.state = ReceiptActivationState::Applied;
            activation.correlation_id = Some(correlation_id);
            activation.reload_outcome = Some("reloaded".into());
            activation.active_config_revision = Some(active_config_revision);
            activation.active_policy_hash = Some(active_policy_hash);
            activation.daemon_instance_id = Some(daemon_instance_id);
            activation.superseded_by = None;
            activation.failure = None;
        }
        ReceiptCompletion::Superseded {
            correlation_id,
            active_config_revision,
            active_policy_hash,
            daemon_instance_id,
            superseded_by,
        } => {
            ensure!(
                valid_text(&correlation_id, 128),
                "invalid reload correlation id"
            );
            ensure!(
                is_hash(&active_config_revision),
                "invalid active config revision"
            );
            ensure!(is_hash(&active_policy_hash), "invalid active policy hash");
            ensure!(
                valid_text(&daemon_instance_id, 128),
                "invalid daemon instance id"
            );
            ensure!(
                superseded_by
                    .as_deref()
                    .is_none_or(|value| valid_text(value, 128)),
                "invalid superseding operation id"
            );
            activation.state = ReceiptActivationState::Superseded;
            activation.correlation_id = Some(correlation_id);
            activation.reload_outcome = Some("superseded".into());
            activation.active_config_revision = Some(active_config_revision);
            activation.active_policy_hash = Some(active_policy_hash);
            activation.daemon_instance_id = Some(daemon_instance_id);
            activation.superseded_by = superseded_by;
            activation.failure = None;
        }
        ReceiptCompletion::Failed {
            correlation_id,
            reload_outcome,
            failure,
        } => {
            ensure!(
                valid_text(&correlation_id, 128),
                "invalid reload correlation id"
            );
            ensure!(valid_text(&reload_outcome, 64), "invalid reload outcome");
            activation.state = ReceiptActivationState::Failed;
            activation.correlation_id = Some(correlation_id);
            activation.reload_outcome = Some(reload_outcome);
            activation.failure = Some(failure.chars().take(4096).collect());
        }
        ReceiptCompletion::Unknown {
            correlation_id,
            reload_outcome,
            failure,
        } => {
            ensure!(
                correlation_id
                    .as_deref()
                    .is_none_or(|value| valid_text(value, 128)),
                "invalid reload correlation id"
            );
            ensure!(valid_text(&reload_outcome, 64), "invalid reload outcome");
            activation.state = ReceiptActivationState::Unknown;
            activation.correlation_id = correlation_id;
            activation.reload_outcome = Some(reload_outcome);
            activation.failure = failure.map(|value| value.chars().take(4096).collect());
        }
    }
    Ok(())
}

/// Validate the live flat pack tree before restore recovery can change it.
///
/// An active format-2 transaction may own same-directory rollback links. Only
/// links named by its strict journal and still matching their descriptor,
/// inode, ownership, mode, length and digest receipts are excluded. Every
/// other write-stage name, and any `packs/<id>.txt` that is not a single-link
/// regular file, remains a hard error; entries without a pack name are ignored.
pub(crate) fn preflight_restore_pack_tree(guard: &MigrationWriteLock) -> anyhow::Result<()> {
    guard.verify_root_linked()?;
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root)?;
    let mut overlay = super::custom_list::PackOverlay::default();

    if inspect_at(tree.root, OsStr::new(TXN_DIR_NAME))?.is_some() {
        let fence = private_dir(tree.root, TXN_DIR_NAME, &owner, false)?;
        if let Some(bytes) =
            read_optional_private(&fence, JOURNAL_NAME, &owner, MAX_MANIFEST_BYTES)?
        {
            #[derive(Deserialize)]
            struct Format {
                format_version: u64,
            }
            let format: Format =
                serde_json::from_slice(&bytes).context("invalid migration format discriminator")?;
            if format.format_version == FORMAT_VERSION {
                let journal = decode(&bytes, tree)?;
                validate_fence_inventory(&fence, &owner, &journal)?;
                for member in &journal.members {
                    if member.role != MemberRole::Pack {
                        continue;
                    }
                    let Some(receipt) = &member.rollback_staging else {
                        continue;
                    };
                    let state = member
                        .before
                        .as_ref()
                        .context("pack rollback receipt lacks before image")?;
                    let target = tree
                        .plan_root_file_no_follow(Path::new(&member.path))?
                        .materialize()?;
                    if verify_rollback_staging(&target, state, receipt)?.is_some() {
                        overlay
                            .ignore_verified_stage(PathBuf::from("packs").join(&receipt.name))?;
                    }
                }
            }
        }
    }

    super::custom_list::validate_flat_pack_tree_under_tree_with_overlay(tree, Some(&overlay))
        .context("refusing restore with an unsupported live packs/ tree")?;
    Ok(())
}

/// Recover only a verified schema-4 to schema-5 intent approved by the caller.
pub(crate) fn recover_bootstrap_migration(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    authorize: impl FnOnce(&BaseReceipt) -> anyhow::Result<()>,
) -> anyhow::Result<RecoveryOutcome> {
    recover_active_impl(guard, receipts, true, |_, _, journal| {
        authorize(&journal.receipt)
    })
}

fn validate_migration_journal_revisions(
    fence: &File,
    owner: &Metadata,
    journal: &Journal,
) -> anyhow::Result<()> {
    ensure!(
        journal.source_schema == 4
            && journal.target_schema == 5
            && journal.revision_scope == RevisionScope::PolicyTreeV1,
        "BootstrapRecoveryMismatch: journal is not a schema-4 to schema-5 policy migration"
    );
    for (before, expected) in [
        (true, &journal.receipt.before_revision),
        (false, &journal.receipt.after_revision),
    ] {
        let mut members = Vec::new();
        for member in &journal.members {
            if let Some(state) = if before {
                member.before.as_ref()
            } else {
                member.after.as_ref()
            } {
                members.push(PolicyRevisionMember::present(
                    member.role.into(),
                    PathBuf::from(&member.path),
                    read_blob(fence, owner, state)?,
                )?);
            }
        }
        ensure!(
            PolicyRevisionInventory::new(members)?
                .revision()
                .to_string()
                == *expected,
            "BootstrapRecoveryMismatch: verified blobs differ from the approved revision"
        );
    }
    Ok(())
}

/// Recover format2 only. Format1 remains owned by its existing decoder and state machine.
pub(crate) fn recover_active(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
) -> anyhow::Result<RecoveryOutcome> {
    recover_active_impl(guard, receipts, false, |_, _, _| Ok(()))
}

fn recover_active_impl(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    bootstrap: bool,
    authorize: impl FnOnce(&File, &Metadata, &Journal) -> anyhow::Result<()>,
) -> anyhow::Result<RecoveryOutcome> {
    guard.verify_root_linked()?;
    let tree = guard.tree_io();
    receipts.check_for_tree(tree)?;
    let owner = tree.identity.owner_metadata(tree.root)?;
    if inspect_at(tree.root, OsStr::new(TXN_DIR_NAME))?.is_none() {
        if cleanup_setup_stage(tree, &owner)? {
            return Ok(RecoveryOutcome::SetupRemoved);
        }
        reconcile_terminal_receipts(tree, receipts, &owner)?;
        return Ok(RecoveryOutcome::Absent);
    }
    let owner = tree.identity.owner_metadata(tree.root)?;
    let fence = private_dir(tree.root, TXN_DIR_NAME, &owner, false)?;
    let Some(bytes) = read_optional_private(&fence, JOURNAL_NAME, &owner, MAX_MANIFEST_BYTES)?
    else {
        if let Some(marker) = read_optional_private(&fence, SETUP_MARKER, &owner, 2)? {
            ensure!(marker == b"2\n", "invalid format2 setup marker");
            remove_setup(tree.root, &fence, &owner)?;
            return Ok(RecoveryOutcome::SetupRemoved);
        }
        ensure!(
            !bootstrap,
            "BootstrapRecoveryMismatch: active migration has no format2 authorization"
        );
        return Ok(RecoveryOutcome::LegacyActive);
    };
    #[derive(Deserialize)]
    struct Format {
        format_version: u64,
    }
    let format: Format =
        serde_json::from_slice(&bytes).context("invalid migration format discriminator")?;
    if format.format_version == 1 {
        ensure!(
            !bootstrap,
            "BootstrapRecoveryMismatch: legacy journal cannot authorize bootstrap recovery"
        );
        return Ok(RecoveryOutcome::LegacyActive);
    }
    ensure!(
        format.format_version == FORMAT_VERSION,
        "unknown migration journal format"
    );
    let journal = RefCell::new(decode(&bytes, tree)?);
    receipts.check()?;
    ensure!(
        journal.borrow().receipt_store == Inode::of(&receipts.directory.metadata()?),
        "ReceiptStoreMismatch: transaction belongs to another receipt store"
    );
    validate_fence_inventory(&fence, &owner, &journal.borrow())?;
    let key = request_key(
        &journal.borrow().receipt.actor,
        &journal.borrow().receipt.request_id,
    );
    let stored = receipts.read(&key, tree)?;
    validate_journal_receipt(&journal.borrow(), stored.as_ref())?;
    let unpublished = stored.is_none();
    if bootstrap || is_schema_migration(&journal.borrow()) {
        if unpublished {
            ensure!(
                journal.borrow().source_schema == 4 && journal.borrow().target_schema == 5,
                "BootstrapRecoveryMismatch: setup is not a schema-4 to schema-5 migration"
            );
            let now = time::OffsetDateTime::now_utc();
            let loaded = super::loader::load_config_for_schema_under_migration_guard(
                guard,
                guard.canonical_master(),
                4,
                now,
            )
            .map_err(graph_validation_error)?;
            let (snapshot, _) =
                super::policy_revision::capture_coherent_loaded_under_migration_guard(
                    guard, &loaded, 4, now,
                )?;
            ensure!(
                snapshot.revision().to_string() == journal.borrow().receipt.before_revision,
                "BootstrapRecoveryMismatch: setup source inventory changed"
            );
        } else {
            validate_migration_journal_revisions(&fence, &owner, &journal.borrow())?;
        }
    }
    authorize(&fence, &owner, &journal.borrow())?;
    if unpublished {
        remove_unpublished_setup(tree.root, &fence, &owner, &journal.borrow())?;
        // The receipt write of this setup never published; admission would
        // otherwise remove its stage at the next write.
        if let Err(error) = receipts.discard_stage(&key) {
            tracing::warn!(
                path = %receipts.path.join(format!("{key}.next")).display(),
                error = %format!("{error:#}"),
                "kept the receipt stage of a removed policy setup"
            );
        }
        return Ok(RecoveryOutcome::SetupRemoved);
    }
    cleanup_staging_receipts(tree, &fence, &owner, &journal)?;
    let store = open_store(tree, &owner, true)?.context("receipt store missing")?;
    let phase = journal.borrow().phase;
    match phase {
        Phase::Setup => unreachable!("unpublished setup was removed before recovery"),
        Phase::Prepared => {
            if !journal.borrow().rollback_ready {
                verify_inventory(guard, &fence, &owner, &journal.borrow(), true)?;
                cleanup_rollback_staging(tree, &fence, &owner, &journal)?;
                let mut record = journal.borrow_mut();
                record.phase = Phase::Aborted;
                record.receipt.persistence = Persistence::Aborted;
                record.receipt.failure = None;
                write_journal(&fence, &owner, &record)?;
            } else {
                validate_all_blobs(&fence, &owner, &journal.borrow())?;
                restore_members(guard, &fence, &owner, &journal)?;
            }
        }
        Phase::AbortCleanup => {
            verify_inventory(guard, &fence, &owner, &journal.borrow(), true)?;
            cleanup_rollback_staging(tree, &fence, &owner, &journal)?;
            let mut record = journal.borrow_mut();
            record.phase = Phase::Aborted;
            record.receipt.persistence = Persistence::Aborted;
            record.receipt.failure = None;
            write_journal(&fence, &owner, &record)?;
        }
        Phase::RollingBack => {
            if !journal.borrow().rollback_ready {
                // Explicit rollback has moved a committed undo into the
                // active fence, but no reverse mutation can have started.
                verify_inventory(guard, &fence, &owner, &journal.borrow(), false)?;
                cleanup_rollback_staging(tree, &fence, &owner, &journal)?;
                let mut record = journal.borrow_mut();
                record.phase = Phase::Committed;
                record.receipt.persistence = Persistence::Committed;
                record.receipt.failure = None;
                write_journal(&fence, &owner, &record)?;
            } else {
                validate_all_blobs(&fence, &owner, &journal.borrow())?;
                restore_members(guard, &fence, &owner, &journal)?;
            }
        }
        Phase::RollbackCleanup => {
            verify_inventory(guard, &fence, &owner, &journal.borrow(), true)?;
            cleanup_rollback_staging(tree, &fence, &owner, &journal)?;
            let mut record = journal.borrow_mut();
            record.phase = Phase::RolledBack;
            record.receipt.persistence = Persistence::Committed;
            record.receipt.rollback_restored = true;
            record.receipt.failure = None;
            write_journal(&fence, &owner, &record)?;
        }
        Phase::Committing => {
            validate_all_blobs(&fence, &owner, &journal.borrow())?;
            verify_inventory(guard, &fence, &owner, &journal.borrow(), false)?;
            cleanup_rollback_staging(tree, &fence, &owner, &journal)?;
            let mut record = journal.borrow_mut();
            record.phase = Phase::Committed;
            record.receipt.persistence = Persistence::Committed;
            record.receipt.failure = None;
            write_journal(&fence, &owner, &record)?;
        }
        Phase::Committed => {
            validate_all_blobs(&fence, &owner, &journal.borrow())?;
            verify_inventory(guard, &fence, &owner, &journal.borrow(), false)?;
            let mut record = journal.borrow_mut();
            record.receipt.persistence = Persistence::Committed;
            record.receipt.failure = None;
            write_journal(&fence, &owner, &record)?;
        }
        Phase::Aborted | Phase::RolledBack => {
            verify_inventory(guard, &fence, &owner, &journal.borrow(), true)?;
        }
    }
    if journal.borrow().phase == Phase::Aborted {
        journal.borrow_mut().receipt.activation = ReceiptActivation {
            state: ReceiptActivationState::NotRequired,
            ..ReceiptActivation::default()
        };
    }
    if let Some(stored) = &stored {
        preserve_post_decision_observations(&mut journal.borrow_mut().receipt, &stored.receipt);
    }
    terminalize(tree, &store, &fence, &journal.borrow())?;
    receipts.write(&journal.borrow(), tree)?;
    Ok(RecoveryOutcome::Recovered(Box::new(
        journal.into_inner().receipt,
    )))
}

/// What a member of an active transaction holds now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemberState {
    MatchesBefore,
    MatchesAfter,
    Foreign,
    Missing,
}

impl MemberState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::MatchesBefore => "matches before",
            Self::MatchesAfter => "matches after",
            Self::Foreign => "foreign",
            Self::Missing => "missing",
        }
    }
}

/// One member of an active transaction as [`inspect_active`] found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveMember {
    pub(crate) path: String,
    pub(crate) state: MemberState,
    pub(crate) before_digest: Option<String>,
    pub(crate) after_digest: Option<String>,
    pub(crate) found_digest: Option<String>,
    at_before: bool,
    at_after: bool,
}

/// The active transaction that recovery refused, as `warden config recover` shows it.
#[derive(Debug, Clone)]
pub(crate) struct ActiveReport {
    pub(crate) phase: String,
    pub(crate) receipt: BaseReceipt,
    pub(crate) members: Vec<ActiveMember>,
    /// The terminal phase an abandon records; `None` when the setup never
    /// published, because recovery removes it.
    pub(crate) abandon: Option<String>,
    /// Members that do not hold the image of that terminal phase.
    pub(crate) drift: Vec<String>,
}

/// The fence, its journal and its durable receipt, checked as recovery checks them.
struct ActiveFence {
    fence: File,
    owner: Metadata,
    journal: RefCell<Journal>,
    stored: Option<StoredReceipt>,
}

/// Open the active format2 fence with the read and validate steps of
/// [`recover_active_impl`], and write nothing.
fn open_active(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
) -> anyhow::Result<Option<ActiveFence>> {
    guard.verify_root_linked()?;
    let tree = guard.tree_io();
    receipts.check_for_tree(tree)?;
    let owner = tree.identity.owner_metadata(tree.root)?;
    if inspect_at(tree.root, OsStr::new(TXN_DIR_NAME))?.is_none() {
        return Ok(None);
    }
    let fence = private_dir(tree.root, TXN_DIR_NAME, &owner, false)?;
    let legacy = "an interrupted v3-to-v4 migration requires `warden migrate v3-to-v4` recovery";
    let Some(bytes) = read_optional_private(&fence, JOURNAL_NAME, &owner, MAX_MANIFEST_BYTES)?
    else {
        ensure!(
            read_optional_private(&fence, SETUP_MARKER, &owner, 2)?.is_none(),
            "the transaction setup never published; normal recovery removes it"
        );
        bail!(legacy);
    };
    #[derive(Deserialize)]
    struct Format {
        format_version: u64,
    }
    let format: Format =
        serde_json::from_slice(&bytes).context("invalid migration format discriminator")?;
    ensure!(format.format_version != 1, legacy);
    ensure!(
        format.format_version == FORMAT_VERSION,
        "unknown migration journal format"
    );
    let journal = decode(&bytes, tree)?;
    receipts.check()?;
    ensure!(
        journal.receipt_store == Inode::of(&receipts.directory.metadata()?),
        "ReceiptStoreMismatch: transaction belongs to another receipt store"
    );
    validate_fence_inventory(&fence, &owner, &journal)?;
    let key = request_key(&journal.receipt.actor, &journal.receipt.request_id);
    let stored = receipts.read(&key, tree)?;
    validate_journal_receipt(&journal, stored.as_ref())?;
    if stored.is_some() && is_schema_migration(&journal) {
        validate_migration_journal_revisions(&fence, &owner, &journal)?;
    }
    Ok(Some(ActiveFence {
        fence,
        owner,
        journal: RefCell::new(journal),
        stored,
    }))
}

/// Match each member against its before and after image with the inode rules
/// of [`restore_members`].
fn classify_members(tree: TreeIo<'_>, journal: &Journal) -> anyhow::Result<Vec<ActiveMember>> {
    let mut members = Vec::with_capacity(journal.members.len());
    for member in &journal.members {
        let plan = tree.plan_root_file_no_follow(Path::new(&member.path))?;
        let at_before = plan_matches(
            &plan,
            member.before.as_ref(),
            member
                .restored_inode
                .as_ref()
                .or(member.before_inode.as_ref()),
        )?;
        let at_after = plan_matches(
            &plan,
            member.after.as_ref(),
            if member.operation.is_none() {
                member.before_inode.as_ref()
            } else {
                member.promoted_inode.as_ref()
            },
        )?;
        let found = plan.read_original_capped(MAX_BLOB_BYTES)?;
        let state = match (at_before, at_after, &found) {
            (true, _, _) => MemberState::MatchesBefore,
            (false, true, _) => MemberState::MatchesAfter,
            (false, false, CappedRead::Missing) => MemberState::Missing,
            (false, false, _) => MemberState::Foreign,
        };
        members.push(ActiveMember {
            path: member.path.clone(),
            state,
            before_digest: member.before.as_ref().map(|state| state.digest.clone()),
            after_digest: member.after.as_ref().map(|state| state.digest.clone()),
            found_digest: match found {
                CappedRead::Contents(bytes) => Some(hash(&bytes)),
                CappedRead::Missing | CappedRead::LimitExceeded { .. } => None,
            },
            at_before,
            at_after,
        });
    }
    Ok(members)
}

/// The terminal phase an abandon records, and the members that do not hold its image.
fn abandon_decision(
    phase: Phase,
    stored: Persistence,
    members: &[ActiveMember],
) -> (Phase, Vec<String>) {
    let all_before = members.iter().all(|member| member.at_before);
    let all_after = members.iter().all(|member| member.at_after);
    let decision = match phase {
        // A receipt that already says Committed never regresses to Aborted.
        Phase::Committing | Phase::Committed if all_after || stored == Persistence::Committed => {
            Phase::Committed
        }
        // The receipt store already holds the commit; only a finished restore
        // turns it into a rollback, and Aborted would regress it.
        Phase::RollingBack if !all_before => Phase::Committed,
        Phase::RollingBack | Phase::RollbackCleanup | Phase::RolledBack => Phase::RolledBack,
        _ => Phase::Aborted,
    };
    let drift = members
        .iter()
        .filter(|member| {
            if decision == Phase::Committed {
                !member.at_after
            } else {
                !member.at_before
            }
        })
        .map(|member| member.path.clone())
        .collect();
    (decision, drift)
}

/// Show the active transaction and what an abandon would record. Writes nothing.
pub(crate) fn inspect_active(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
) -> anyhow::Result<Option<ActiveReport>> {
    let Some(active) = open_active(guard, receipts)? else {
        return Ok(None);
    };
    let journal = active.journal.into_inner();
    let members = classify_members(guard.tree_io(), &journal)?;
    let (abandon, drift) = if let Some(stored) = &active.stored {
        let (phase, drift) = abandon_decision(journal.phase, stored.receipt.persistence, &members);
        (Some(format!("{phase:?}")), drift)
    } else {
        (None, Vec::new())
    };
    Ok(Some(ActiveReport {
        phase: format!("{:?}", journal.phase),
        receipt: journal.receipt,
        members,
        abandon,
        drift,
    }))
}

/// Settle a published active transaction that recovery refuses, keeping every
/// member file as it is. Writes the terminal journal before the fence moves.
pub(crate) fn abandon_active(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
) -> anyhow::Result<Option<BaseReceipt>> {
    let Some(ActiveFence {
        fence,
        owner,
        journal,
        stored,
    }) = open_active(guard, receipts)?
    else {
        return Ok(None);
    };
    let stored =
        stored.context("the transaction setup never published; normal recovery removes it")?;
    let tree = guard.tree_io();
    cleanup_staging_receipts(tree, &fence, &owner, &journal)?;
    let store = open_store(tree, &owner, true)?.context("receipt store missing")?;
    let members = classify_members(tree, &journal.borrow())?;
    let (phase, drift) =
        abandon_decision(journal.borrow().phase, stored.receipt.persistence, &members);
    forget_consumed_rollback_stages(tree, &fence, &owner, &journal)?;
    cleanup_rollback_staging(tree, &fence, &owner, &journal)?;
    {
        let mut record = journal.borrow_mut();
        record.phase = phase;
        record.receipt.persistence = if phase == Phase::Aborted {
            Persistence::Aborted
        } else {
            Persistence::Committed
        };
        record.receipt.rollback_restored = phase == Phase::RolledBack;
        record.receipt.failure = (!drift.is_empty()).then(|| {
            format!("abandoned: member drift at {}", drift.join(", "))
                .chars()
                .take(1024)
                .collect()
        });
        if phase == Phase::Aborted {
            record.receipt.activation = ReceiptActivation {
                state: ReceiptActivationState::NotRequired,
                ..ReceiptActivation::default()
            };
        }
        preserve_post_decision_observations(&mut record.receipt, &stored.receipt);
        // Lookup and replay must be able to read the terminal journal later.
        decode(&encode(&record)?, tree)?;
        validate_journal_receipt(&record, Some(&stored))?;
        write_journal(&fence, &owner, &record)?;
    }
    terminalize(tree, &store, &fence, &journal.borrow())?;
    receipts.write(&journal.borrow(), tree)?;
    Ok(Some(journal.into_inner().receipt))
}

/// Drop the records of rollback stages that their restore rename consumed.
/// Recovery would prove the member still holds the restored inode; an abandon
/// keeps whatever the member holds now, so there is nothing left to remove.
fn forget_consumed_rollback_stages(
    tree: TreeIo<'_>,
    fence: &File,
    owner: &Metadata,
    journal: &RefCell<Journal>,
) -> anyhow::Result<()> {
    let members = journal.borrow().members.clone();
    for (index, member) in members.iter().enumerate() {
        let (Some(receipt), Some(state)) = (&member.rollback_staging, &member.before) else {
            continue;
        };
        if member.restored_inode.as_ref() != Some(&receipt.payload) {
            continue;
        }
        let target = tree
            .plan_root_file_no_follow(Path::new(&member.path))?
            .materialize()?;
        if verify_rollback_staging(&target, state, receipt)?.is_none() {
            let mut record = journal.borrow_mut();
            record.members[index].rollback_staging = None;
            write_journal(fence, owner, &record)?;
        }
    }
    Ok(())
}

/// Restore a committed undo only while its complete after inventory still matches.
#[allow(
    dead_code,
    reason = "terminal undo operation retained by the transaction API"
)]
pub(crate) fn rollback(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    request_id: &str,
) -> anyhow::Result<RollbackOutcome> {
    match recover_active(guard, receipts)? {
        RecoveryOutcome::LegacyActive => bail!("legacy migration requires its own recovery"),
        _ => migration_journal::refuse_normal_write(guard.tree_io())?,
    }
    rollback_after_recovery(guard, receipts, actor, request_id)
}

pub(crate) fn rollback_after_recovery(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    request_id: &str,
) -> anyhow::Result<RollbackOutcome> {
    rollback_after_recovery_impl(guard, receipts, actor, request_id, |_, _, _| Ok(()))
}

pub(crate) fn rollback_migration_after_recovery(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    request_id: &str,
    authorize: impl FnOnce(&BaseReceipt) -> anyhow::Result<()>,
) -> anyhow::Result<RollbackOutcome> {
    rollback_after_recovery_impl(
        guard,
        receipts,
        actor,
        request_id,
        |undo, owner, journal| {
            validate_migration_journal_revisions(undo, owner, journal)?;
            authorize(&journal.receipt)
        },
    )
}

fn rollback_after_recovery_impl(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    request_id: &str,
    authorize: impl FnOnce(&File, &Metadata, &Journal) -> anyhow::Result<()>,
) -> anyhow::Result<RollbackOutcome> {
    migration_journal::refuse_normal_write(guard.tree_io())?;
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root)?;
    let Some(store) = open_store(tree, &owner, false)? else {
        return Ok(RollbackOutcome::NoReceipt);
    };
    let key = request_key(actor, request_id);
    if inspect_at(&store, OsStr::new(&key))?.is_none() {
        return Ok(RollbackOutcome::NoReceipt);
    }
    let undo = private_dir(&store, &key, &owner, false)?;
    let journal = RefCell::new(read_journal(&undo, &owner, tree)?);
    receipts.check()?;
    ensure!(
        journal.borrow().receipt_store == Inode::of(&receipts.directory.metadata()?),
        "ReceiptStoreMismatch: transaction belongs to another receipt store"
    );
    let stored = receipts.read(&key, tree)?;
    validate_journal_receipt(&journal.borrow(), stored.as_ref())?;
    authorize(&undo, &owner, &journal.borrow())?;
    if journal.borrow().phase == Phase::RolledBack {
        return Ok(RollbackOutcome::Restored(Box::new(
            journal.borrow().receipt.clone(),
        )));
    }
    if journal.borrow().phase != Phase::Committed
        || verify_inventory(guard, &undo, &owner, &journal.borrow(), false).is_err()
    {
        return Ok(RollbackOutcome::RollbackNotApplicable);
    }
    validate_fence_inventory(&undo, &owner, &journal.borrow())?;
    validate_all_blobs(&undo, &owner, &journal.borrow())?;
    // The last check that can refuse is behind us: from here the tree goes back.
    super::last_good::discard_copy(&tree.identity.canonical_master)?;
    rename_noreplace_at(
        &store,
        OsStr::new(&key),
        tree.root,
        OsStr::new(TXN_DIR_NAME),
    )?;
    store.sync_all()?;
    tree.root.sync_all()?;
    {
        let mut record = journal.borrow_mut();
        record.phase = Phase::RollingBack;
        record.rollback_ready = false;
        write_journal(&undo, &owner, &record)?;
    }
    let members = journal.borrow().members.clone();
    let targets = members
        .iter()
        .map(|member| {
            tree.plan_root_file_no_follow(Path::new(&member.path))?
                .materialize()
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    stage_rollback_members(guard, &undo, &owner, &journal, &targets)?;
    restore_members(guard, &undo, &owner, &journal)?;
    if let Some(stored) = &stored {
        preserve_post_decision_observations(&mut journal.borrow_mut().receipt, &stored.receipt);
    }
    terminalize(tree, &store, &undo, &journal.borrow())?;
    receipts.write(&journal.borrow(), tree)?;
    Ok(RollbackOutcome::Restored(Box::new(
        journal.into_inner().receipt,
    )))
}

/// Remove only terminal undo, refusing an active recovery fence.
pub(crate) fn finalize_after_recovery(
    guard: &MigrationWriteLock,
    receipts: &ReceiptStore,
    actor: &str,
    operation_id: &str,
) -> anyhow::Result<FinalizeOutcome> {
    let Some(receipt) =
        lookup_operation_receipt_after_recovery(guard, receipts, actor, operation_id)?
    else {
        return Ok(FinalizeOutcome::NoReceipt);
    };
    ensure!(
        matches!(
            receipt.persistence,
            Persistence::Committed | Persistence::Aborted
        ),
        "cannot finalize a nonterminal transaction"
    );
    let tree = guard.tree_io();
    let owner = tree.identity.owner_metadata(tree.root)?;
    let Some(store) = open_store(tree, &owner, false)? else {
        return Ok(FinalizeOutcome::AlreadyFinalized(Box::new(receipt)));
    };
    let key = request_key(&receipt.actor, &receipt.request_id);
    if inspect_at(&store, OsStr::new(&key))?.is_none()
        && inspect_at(&store, OsStr::new(&format!("retired-{key}")))?.is_none()
    {
        return Ok(FinalizeOutcome::AlreadyFinalized(Box::new(receipt)));
    }
    expire_undo(&store, &key, &owner, tree)?;
    store.sync_all()?;
    Ok(FinalizeOutcome::Finalized(Box::new(receipt)))
}

type PlannedMembers<'g> = (Vec<Member>, Vec<TargetPlan<'g>>, BTreeMap<String, Vec<u8>>);

fn verify_repair_before(tree: TreeIo<'_>, members: &[Member]) -> anyhow::Result<()> {
    for member in members {
        let plan = tree.plan_root_file_no_follow(Path::new(&member.path))?;
        ensure!(
            plan_matches(&plan, member.before.as_ref(), member.before_inode.as_ref())?,
            PreIntentRefusal::Revision(format!("repair destination changed: {}", member.path))
        );
    }
    Ok(())
}

fn plan_members<'g>(
    tree: TreeIo<'g>,
    before: Option<&PolicyRevisionInventory>,
    after: &PolicyRevisionInventory,
    owner: &Metadata,
) -> anyhow::Result<PlannedMembers<'g>> {
    plan_members_with_blob_budget(tree, before, after, owner, MAX_BLOB_BYTES)
}

fn plan_members_with_blob_budget<'g>(
    tree: TreeIo<'g>,
    before: Option<&PolicyRevisionInventory>,
    after: &PolicyRevisionInventory,
    owner: &Metadata,
    blob_budget: u64,
) -> anyhow::Result<PlannedMembers<'g>> {
    let old: BTreeMap<_, _> = before
        .into_iter()
        .flat_map(PolicyRevisionInventory::members)
        .map(|member| (member.path(), member))
        .collect();
    let new: BTreeMap<_, _> = after
        .members()
        .iter()
        .map(|member| (member.path(), member))
        .collect();
    let mut paths: Vec<_> = old
        .keys()
        .chain(new.keys())
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    paths.sort_by(|left, right| {
        let master = Path::new(tree.identity.canonical_master.file_name().unwrap());
        (*left == master)
            .cmp(&(*right == master))
            .then_with(|| left.cmp(right))
    });
    ensure!(
        paths.len() <= MAX_MEMBERS,
        "policy transaction member budget exceeded"
    );
    let mut members = Vec::new();
    let mut plans = Vec::new();
    let mut blobs = BTreeMap::new();
    let mut blob_total = 0_u64;
    for (index, path) in paths.into_iter().enumerate() {
        let plan = tree.plan_root_file_no_follow(path)?;
        let old_member = old.get(path).copied();
        let new_member = new.get(path).copied();
        if let (Some(old), Some(new)) = (old_member, new_member) {
            ensure!(old.kind() == new.kind(), "member role cannot change");
        }
        let new_bytes = new_member.map(member_bytes).transpose()?;
        let recorded_old_bytes = old_member.map(member_bytes).transpose()?;
        let metadata = plan.original_metadata();
        if before.is_some() {
            ensure!(
                metadata.is_some() == recorded_old_bytes.is_some(),
                PreIntentRefusal::Revision(format!("member presence changed: {}", path.display()))
            );
            if let (Some(metadata), Some(bytes)) = (metadata, recorded_old_bytes) {
                ensure!(
                    metadata.len() == bytes.len() as u64,
                    PreIntentRefusal::Revision(format!("member changed: {}", path.display()))
                );
            }
        }
        let before_len = if before.is_some() {
            recorded_old_bytes.map_or(0, |bytes| bytes.len() as u64)
        } else {
            metadata.map_or(0, Metadata::len)
        };
        let after_len = new_bytes.map_or(0, |bytes| bytes.len() as u64);
        let estimated_member_blob_bytes = before_len
            .checked_add(after_len)
            .context("blob budget overflow")?;
        let remaining = blob_budget
            .checked_sub(blob_total)
            .context("policy transaction blob budget exceeded")?;
        ensure!(
            estimated_member_blob_bytes <= remaining,
            "policy transaction blob budget exceeded"
        );

        // The aggregate admission precedes both the descriptor read and the
        // retained before/after copies. Reserve the candidate bytes before
        // reading the live inode so concurrent growth cannot consume their
        // share of the transaction budget.
        let before_read_cap = remaining
            .checked_sub(after_len)
            .context("policy transaction blob budget exceeded")?;
        let live = read_plan(&plan, before_read_cap)?;
        let old_bytes = if before.is_some() {
            recorded_old_bytes
        } else {
            live.as_deref()
        };
        ensure!(
            live.as_deref() == old_bytes,
            PreIntentRefusal::Revision(format!("member changed: {}", path.display()))
        );
        ensure!(
            metadata.is_some() == old_bytes.is_some(),
            PreIntentRefusal::Revision(format!("member presence changed: {}", path.display()))
        );
        let member_blob_bytes = old_bytes
            .map_or(0, |bytes| bytes.len() as u64)
            .checked_add(after_len)
            .context("blob budget overflow")?;
        ensure!(
            member_blob_bytes <= remaining,
            "policy transaction blob budget exceeded"
        );
        let before_state = old_bytes.map(|bytes| {
            let name = blob_name(index, true);
            blobs.insert(name.clone(), bytes.to_vec());
            FileState::new(bytes, metadata.unwrap(), name)
        });
        let after_state = new_bytes.map(|bytes| {
            let name = blob_name(index, false);
            blobs.insert(name.clone(), bytes.to_vec());
            let mut state = FileState::new(bytes, metadata.unwrap_or(owner), name);
            if metadata.is_none() {
                state.mode = 0o640;
            }
            state
        });
        let operation = match (old_bytes, new_bytes) {
            (None, Some(_)) => Some(MemberOperation::Create),
            (Some(_), None) => Some(MemberOperation::Delete),
            (Some(old), Some(new)) if old != new => Some(MemberOperation::Replace),
            _ => None,
        };
        members.push(Member {
            path: path
                .to_str()
                .context("policy member path must be UTF-8")?
                .to_owned(),
            role: old_member.or(new_member).unwrap().kind().into(),
            operation,
            before: before_state,
            after: after_state,
            before_inode: metadata.map(Inode::of),
            promoted_inode: None,
            restored_inode: None,
            linked_staging: None,
            rollback_staging: None,
        });
        plans.push(plan);
        blob_total = blob_total
            .checked_add(member_blob_bytes)
            .context("blob budget overflow")?;
    }
    debug_assert_eq!(
        blob_total,
        blobs.values().map(|bytes| bytes.len() as u64).sum::<u64>()
    );
    Ok((members, plans, blobs))
}

fn promote_blob(
    fence: &File,
    owner: &Metadata,
    journal: &RefCell<Journal>,
    index: usize,
    target: &PinnedTarget<'_>,
    state: &FileState,
    restoring: bool,
) -> anyhow::Result<()> {
    let bytes = read_blob(fence, owner, state)?;
    let current = journal.borrow().members[index].clone();
    let expected = if restoring {
        current.after.as_ref()
    } else {
        current.before.as_ref()
    };
    let expected_inode = if restoring {
        current.promoted_inode.as_ref()
    } else {
        current.before_inode.as_ref()
    };
    let before_link = |parent: &File, file: &File, name: &OsStr| -> Result<(), String> {
        (|| -> anyhow::Result<()> {
            verify_target(target, expected, expected_inode)?;
            let staging = pin_linked_staging(target, state, parent, file, name)?;
            let mut record = journal.borrow_mut();
            let inode = Some(Inode::of(&file.metadata()?));
            if restoring {
                record.members[index].restored_inode = inode;
            } else {
                record.members[index].promoted_inode = inode;
            }
            record.members[index].linked_staging = Some(staging);
            write_journal(fence, owner, &record)?;
            fault(FaultPoint::BeforePromotion)?;
            Ok(())
        })()
        .map_err(|error| format!("{error:#}"))
    };
    if target.original.is_none() {
        let mut source = checked_private_file(fence, &state.blob, owner, state.length)?;
        hardened_atomic_create_only_at_with_transaction_boundaries(
            target,
            &mut source,
            state.length,
            AtomicCreateOnlyAtOpts {
                mode: Some(state.mode),
                owner: Some((state.uid, state.gid)),
                validator: None,
                staging: AtomicStaging::JournaledAnonymous {
                    before_link: &before_link,
                    after_link: None,
                },
                #[cfg(test)]
                test_failure: None,
            },
            &atomic_write_boundary,
        )?;
    } else {
        hardened_atomic_write_at_with_transaction_boundaries(
            target,
            &bytes,
            AtomicWriteAtOpts {
                validator: None,
                mode: Some(state.mode),
                owner: Some((state.uid, state.gid)),
                staging: AtomicStaging::JournaledAnonymous {
                    before_link: &before_link,
                    after_link: None,
                },
                ..Default::default()
            },
            &atomic_write_boundary,
        )?;
    }
    cleanup_linked_staging_member(fence, owner, journal, index, target)?;
    fault(FaultPoint::AfterPromotion)?;
    Ok(())
}

fn pin_linked_staging(
    target: &PinnedTarget<'_>,
    state: &FileState,
    parent: &File,
    payload: &File,
    name: &OsStr,
) -> anyhow::Result<LinkedStagingReceipt> {
    let name = name.to_str().context("invalid atomic-write staging name")?;
    ensure!(
        is_write_stage_name(name),
        "invalid atomic-write staging name"
    );
    let parent_meta = parent.metadata()?;
    ensure!(
        same_inode(&parent_meta, &target.parent.metadata()?),
        "atomic-write staging parent changed"
    );
    let payload_meta = payload.metadata()?;
    ensure!(
        payload_meta.is_file()
            && payload_meta.nlink() == 0
            && payload_meta.len() == state.length
            && payload_meta.uid() == state.uid
            && payload_meta.gid() == state.gid
            && payload_meta.mode() & 0o7777 == state.mode,
        "unsafe anonymous atomic-write staging payload"
    );
    ensure!(
        hash(&read_fd(payload, state.length)?) == state.digest,
        "anonymous atomic-write staging content mismatch"
    );
    Ok(LinkedStagingReceipt {
        parent: Inode::of(&parent_meta),
        name: name.to_owned(),
        payload: Inode::of(&payload_meta),
        payload_uid: payload_meta.uid(),
        payload_gid: payload_meta.gid(),
        payload_mode: payload_meta.mode() & 0o7777,
        payload_length: payload_meta.len(),
        payload_digest: state.digest.clone(),
    })
}

fn cleanup_linked_staging_member(
    fence: &File,
    owner: &Metadata,
    journal: &RefCell<Journal>,
    index: usize,
    target: &PinnedTarget<'_>,
) -> anyhow::Result<()> {
    let Some(receipt) = journal.borrow().members[index].linked_staging.clone() else {
        return Ok(());
    };
    ensure!(
        receipt.parent == Inode::of(&target.parent.metadata()?),
        "RecoveryConflict: linked staging parent was replaced"
    );
    if let Some(inspected) = inspect_at(&target.parent, OsStr::new(&receipt.name))? {
        let metadata = inspected.metadata()?;
        let payload = reopen_inspected(&inspected, libc::O_RDONLY)
            .context("RecoveryConflict: linked staging payload is not a plain file")?;
        let bytes = read_fd(&payload, receipt.payload_length)
            .context("RecoveryConflict: cannot verify linked staging payload")?;
        ensure!(
            Inode::of(&metadata) == receipt.payload
                && metadata.is_file()
                && metadata.nlink() == 1
                && metadata.len() == receipt.payload_length
                && metadata.uid() == receipt.payload_uid
                && metadata.gid() == receipt.payload_gid
                && metadata.mode() & 0o7777 == receipt.payload_mode
                && hash(&bytes) == receipt.payload_digest,
            "RecoveryConflict: linked staging payload was replaced"
        );
        let current = inspect_at(&target.parent, OsStr::new(&receipt.name))?
            .context("RecoveryConflict: linked staging payload disappeared")?;
        ensure!(
            same_inode(&current.metadata()?, &metadata),
            "RecoveryConflict: linked staging payload was replaced"
        );
        unlink_at(&target.parent, OsStr::new(&receipt.name))?;
        target.parent.sync_all()?;
    } else {
        target.parent.sync_all()?;
    }
    let mut record = journal.borrow_mut();
    record.members[index].linked_staging = None;
    write_journal(fence, owner, &record)?;
    Ok(())
}

fn cleanup_staging_receipts(
    tree: TreeIo<'_>,
    fence: &File,
    owner: &Metadata,
    journal: &RefCell<Journal>,
) -> anyhow::Result<()> {
    let members = journal.borrow().members.clone();
    for (index, member) in members.iter().enumerate() {
        if member.linked_staging.is_none() {
            continue;
        }
        let target = tree
            .plan_root_file_no_follow(Path::new(&member.path))?
            .materialize()?;
        cleanup_linked_staging_member(fence, owner, journal, index, &target)?;
    }
    Ok(())
}

/// Stage each existing before image beneath precisely the parent that will be
/// mutated.  Forward publication staging is intentionally not involved here:
/// these names are retained rollback assets, not write temporaries.
fn stage_rollback_members(
    guard: &MigrationWriteLock,
    fence: &File,
    owner: &Metadata,
    journal: &RefCell<Journal>,
    targets: &[PinnedTarget<'_>],
) -> anyhow::Result<()> {
    ensure!(
        !journal.borrow().rollback_ready,
        "rollback staging is already ready"
    );
    let members = journal.borrow().members.clone();
    let explicit_rollback = journal.borrow().phase == Phase::RollingBack;
    for (index, (member, target)) in members.iter().zip(targets).enumerate() {
        guard.verify_root_linked()?;
        if !matches!(
            member.operation,
            Some(MemberOperation::Replace | MemberOperation::Delete)
        ) {
            continue;
        }
        if member.rollback_staging.is_some() {
            continue;
        }
        let state = member.before.as_ref().context("rollback before image")?;
        let (expected, expected_inode) = if explicit_rollback {
            (member.after.as_ref(), member.promoted_inode.as_ref())
        } else {
            (Some(state), member.before_inode.as_ref())
        };
        verify_target(target, expected, expected_inode)?;
        let bytes = read_blob(fence, owner, state)?;
        let before_link = |parent: &File, payload: &File, name: &OsStr| -> Result<(), String> {
            (|| -> anyhow::Result<()> {
                verify_target(target, expected, expected_inode)?;
                let receipt = pin_rollback_staging(target, state, parent, payload, name, false)?;
                let mut record = journal.borrow_mut();
                ensure!(
                    record.members[index].rollback_staging.is_none(),
                    "duplicate rollback stage"
                );
                record.members[index].rollback_staging = Some(receipt);
                write_journal(fence, owner, &record)?;
                fault(FaultPoint::BeforeRollbackStageLink)?;
                Ok(())
            })()
            .map_err(|error| format!("{error:#}"))
        };
        let after_link = |parent: &File, payload: &File, name: &OsStr| -> Result<(), String> {
            (|| -> anyhow::Result<()> {
                let receipt = pin_rollback_staging(target, state, parent, payload, name, true)?;
                let mut record = journal.borrow_mut();
                let prior = record.members[index]
                    .rollback_staging
                    .as_ref()
                    .context("rollback pre-link receipt disappeared")?;
                ensure!(
                    prior.parent == receipt.parent
                        && prior.name == receipt.name
                        && prior.payload == receipt.payload,
                    "rollback stage changed between callbacks"
                );
                record.members[index].rollback_staging = Some(receipt);
                write_journal(fence, owner, &record)?;
                fault(FaultPoint::AfterRollbackStageLink)?;
                Ok(())
            })()
            .map_err(|error| format!("{error:#}"))
        };
        let staged = stage_journaled_anonymous_at_with_transaction_boundaries(
            target,
            &bytes,
            AnonymousStageOpts {
                validator: None,
                mode: state.mode,
                owner: (state.uid, state.gid),
                before_link: &before_link,
                after_link: Some(&after_link),
            },
            &atomic_write_boundary,
        )?;
        let receipt = journal.borrow().members[index]
            .rollback_staging
            .clone()
            .context("rollback staging receipt disappeared")?;
        ensure!(
            receipt.linked
                && staged.basename == OsStr::new(&receipt.name)
                && Inode::of(&staged.payload.metadata()?) == receipt.payload,
            "rollback staging result differs from its durable receipt"
        );
        // The durable name, not the returned descriptor, remains the authority.
        drop(staged);
    }
    let mut record = journal.borrow_mut();
    ensure!(
        record.members.iter().all(|member| !matches!(
            member.operation,
            Some(MemberOperation::Replace | MemberOperation::Delete)
        ) || member
            .rollback_staging
            .as_ref()
            .is_some_and(|receipt| receipt.linked)),
        "rollback staging did not complete"
    );
    record.rollback_ready = true;
    write_journal(fence, owner, &record)?;
    fault(FaultPoint::RollbackReady)?;
    Ok(())
}

fn pin_rollback_staging(
    target: &PinnedTarget<'_>,
    state: &FileState,
    parent: &File,
    payload: &File,
    name: &OsStr,
    linked: bool,
) -> anyhow::Result<RollbackStagingReceipt> {
    let name = name.to_str().context("invalid rollback staging name")?;
    ensure!(is_write_stage_name(name), "invalid rollback staging name");
    let parent_meta = parent.metadata()?;
    ensure!(
        same_inode(&parent_meta, &target.parent.metadata()?),
        "rollback staging parent changed"
    );
    let payload_meta = payload.metadata()?;
    ensure!(
        payload_meta.is_file()
            && payload_meta.nlink() == if linked { 1 } else { 0 }
            && payload_meta.len() == state.length
            && payload_meta.uid() == state.uid
            && payload_meta.gid() == state.gid
            && payload_meta.mode() & 0o7777 == state.mode
            && hash(&read_fd(payload, state.length)?) == state.digest,
        "unsafe rollback staging payload"
    );
    Ok(RollbackStagingReceipt {
        parent: Inode::of(&parent_meta),
        name: name.to_owned(),
        payload: Inode::of(&payload_meta),
        payload_uid: payload_meta.uid(),
        payload_gid: payload_meta.gid(),
        payload_mode: payload_meta.mode() & 0o7777,
        payload_length: payload_meta.len(),
        payload_digest: state.digest.clone(),
        linked,
    })
}

fn verify_rollback_staging(
    target: &PinnedTarget<'_>,
    state: &FileState,
    receipt: &RollbackStagingReceipt,
) -> anyhow::Result<Option<File>> {
    ensure!(
        receipt.parent == Inode::of(&target.parent.metadata()?),
        "RecoveryConflict: rollback parent was replaced"
    );
    let Some(inspected) = inspect_at(&target.parent, OsStr::new(&receipt.name))? else {
        return Ok(None);
    };
    let payload = reopen_inspected(&inspected, libc::O_RDONLY)
        .context("RecoveryConflict: rollback stage is not a plain file")?;
    let metadata = payload.metadata()?;
    let bytes = read_fd(&payload, receipt.payload_length)?;
    ensure!(
        metadata.is_file()
            && metadata.nlink() == 1
            && Inode::of(&metadata) == receipt.payload
            && metadata.uid() == receipt.payload_uid
            && metadata.gid() == receipt.payload_gid
            && metadata.mode() & 0o7777 == receipt.payload_mode
            && metadata.len() == receipt.payload_length
            && metadata.len() == state.length
            && hash(&bytes) == receipt.payload_digest
            && receipt.payload_digest == state.digest,
        "RecoveryConflict: rollback stage was replaced"
    );
    Ok(Some(payload))
}

fn cleanup_rollback_staging_member(
    fence: &File,
    owner: &Metadata,
    journal: &RefCell<Journal>,
    index: usize,
    target: &PinnedTarget<'_>,
) -> anyhow::Result<()> {
    let Some(receipt) = journal.borrow().members[index].rollback_staging.clone() else {
        return Ok(());
    };
    let state = journal.borrow().members[index]
        .before
        .clone()
        .context("rollback receipt lacks before image")?;
    if verify_rollback_staging(target, &state, &receipt)?.is_some() {
        if receipt.linked {
            let mut record = journal.borrow_mut();
            record.members[index]
                .rollback_staging
                .as_mut()
                .context("rollback receipt disappeared during cleanup")?
                .linked = false;
            write_journal(fence, owner, &record)?;
        }
        fault(FaultPoint::BeforeRollbackStageUnlink)?;
        unlink_at(&target.parent, OsStr::new(&receipt.name))?;
        target.parent.sync_all()?;
        fault(FaultPoint::AfterRollbackStageUnlink)?;
    } else if receipt.linked {
        let member = journal.borrow().members[index].clone();
        ensure!(
            member.restored_inode.as_ref() == Some(&receipt.payload),
            "RecoveryConflict: durable rollback stage disappeared"
        );
        verify_target(target, Some(&state), member.restored_inode.as_ref())?;
    }
    target.parent.sync_all()?;
    let mut record = journal.borrow_mut();
    record.members[index].rollback_staging = None;
    write_journal(fence, owner, &record)
}

fn cleanup_rollback_staging(
    tree: TreeIo<'_>,
    fence: &File,
    owner: &Metadata,
    journal: &RefCell<Journal>,
) -> anyhow::Result<()> {
    let members = journal.borrow().members.clone();
    for (index, member) in members.iter().enumerate() {
        if member.rollback_staging.is_none() {
            continue;
        }
        let target = tree
            .plan_root_file_no_follow(Path::new(&member.path))?
            .materialize()?;
        cleanup_rollback_staging_member(fence, owner, journal, index, &target)?;
    }
    let mut record = journal.borrow_mut();
    record.rollback_ready = false;
    write_journal(fence, owner, &record)
}

fn is_write_stage_name(name: &str) -> bool {
    name.strip_prefix(WRITE_STAGE_PREFIX).is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn restore_members(
    guard: &MigrationWriteLock,
    fence: &File,
    owner: &Metadata,
    journal: &RefCell<Journal>,
) -> anyhow::Result<()> {
    let tree = guard.tree_io();
    let members = journal.borrow().members.clone();
    let mut plans = Vec::with_capacity(members.len());
    for member in &members {
        let plan = tree.plan_root_file_no_follow(Path::new(&member.path))?;
        let before = plan_matches(
            &plan,
            member.before.as_ref(),
            member
                .restored_inode
                .as_ref()
                .or(member.before_inode.as_ref()),
        )?;
        let after = plan_matches(
            &plan,
            member.after.as_ref(),
            if member.operation.is_none() {
                member.before_inode.as_ref()
            } else {
                member.promoted_inode.as_ref()
            },
        )?;
        ensure!(
            before || after,
            "RecoveryConflict: foreign member {}",
            member.path
        );
        plans.push((plan, before));
    }
    // Every member is checked before restoring any member. Each atomic writer
    // checks the retained inode and bytes again immediately before its rename.
    for (index, ((plan, before), member)) in plans.into_iter().zip(&members).enumerate() {
        if before {
            continue;
        }
        let target = plan.materialize()?;
        if let Some(state) = &member.before {
            restore_rollback_stage(fence, owner, journal, index, &target, state)?;
        } else {
            verify_target(
                &target,
                member.after.as_ref(),
                member.promoted_inode.as_ref(),
            )?;
            fault(FaultPoint::BeforePromotion)?;
            target.unlink()?;
            fault(FaultPoint::AfterPromotion)?;
        }
    }
    verify_inventory(guard, fence, owner, &journal.borrow(), true)?;
    let mut record = journal.borrow_mut();
    let explicit = record.phase == Phase::RollingBack;
    record.phase = if explicit {
        Phase::RollbackCleanup
    } else {
        Phase::AbortCleanup
    };
    record.receipt.persistence = if explicit {
        Persistence::Committed
    } else {
        Persistence::Aborted
    };
    record.receipt.rollback_restored = explicit;
    record.receipt.failure = None;
    record.rollback_ready = false;
    write_journal(fence, owner, &record)?;
    drop(record);
    cleanup_rollback_staging(tree, fence, owner, journal)?;
    let mut record = journal.borrow_mut();
    record.phase = if explicit {
        Phase::RolledBack
    } else {
        Phase::Aborted
    };
    write_journal(fence, owner, &record)?;
    Ok(())
}

/// Restore only from the durable rollback copy.  No anonymous write is opened
/// on this path: recovery either consumes the exact staged inode or observes
/// the already-restored inode recorded before its rename.
fn restore_rollback_stage(
    fence: &File,
    owner: &Metadata,
    journal: &RefCell<Journal>,
    index: usize,
    target: &PinnedTarget<'_>,
    state: &FileState,
) -> anyhow::Result<()> {
    let member = journal.borrow().members[index].clone();
    let receipt = member
        .rollback_staging
        .as_ref()
        .context("RecoveryConflict: rollback stage is missing")?;
    let Some(payload) = verify_rollback_staging(target, state, receipt)? else {
        ensure!(
            member.restored_inode.is_some(),
            "RecoveryConflict: rollback stage disappeared before restore"
        );
        verify_target(target, Some(state), member.restored_inode.as_ref())?;
        let mut record = journal.borrow_mut();
        record.members[index].rollback_staging = None;
        write_journal(fence, owner, &record)?;
        return Ok(());
    };
    verify_target(
        target,
        member.after.as_ref(),
        member.promoted_inode.as_ref(),
    )?;
    let restored = Inode::of(&payload.metadata()?);
    {
        let mut record = journal.borrow_mut();
        // This receipt is the redo marker for a death after the rename.  It
        // deliberately precedes the rename and never reuses a pre-stage inode.
        record.members[index].restored_inode = Some(restored);
        write_journal(fence, owner, &record)?;
    }
    fault(FaultPoint::BeforeRollbackRestoreRename)?;
    let master = target.master.map(|_| payload.try_clone()).transpose()?;
    rename_at(
        &target.parent,
        OsStr::new(&receipt.name),
        &target.parent,
        &target.name,
    )?;
    target.record_promotion(payload, master);
    fault(FaultPoint::AfterRollbackRestoreRename)?;
    fault(FaultPoint::BeforeRollbackRestoreParentFsync)?;
    target.parent.sync_all()?;
    fault(FaultPoint::AfterRollbackRestoreParentFsync)?;
    let mut record = journal.borrow_mut();
    record.members[index].rollback_staging = None;
    write_journal(fence, owner, &record)
}

fn verify_inventory(
    guard: &MigrationWriteLock,
    fence: &File,
    owner: &Metadata,
    journal: &Journal,
    before: bool,
) -> anyhow::Result<()> {
    let tree = guard.tree_io();
    let mut inventory = Vec::new();
    for member in &journal.members {
        let plan = tree.plan_root_file_no_follow(Path::new(&member.path))?;
        let state = if before {
            member.before.as_ref()
        } else {
            member.after.as_ref()
        };
        let inode = if before {
            member
                .restored_inode
                .as_ref()
                .or(member.before_inode.as_ref())
        } else if member.operation.is_none() {
            member.before_inode.as_ref()
        } else {
            member.promoted_inode.as_ref()
        };
        ensure!(
            plan_matches(&plan, state, inode)?,
            "RecoveryConflict: member drift: {}",
            member.path
        );
        if journal.revision_scope == RevisionScope::PolicyTreeV1 {
            if let Some(bytes) = read_plan(&plan, MAX_BLOB_BYTES)? {
                inventory.push(PolicyRevisionMember::present(
                    member.role.into(),
                    PathBuf::from(&member.path),
                    bytes,
                )?);
            }
        }
    }
    let observed = match journal.revision_scope {
        RevisionScope::PolicyTreeV1 => {
            verify_effective_policy_graph(guard, fence, owner, journal, before)?;
            PolicyRevisionInventory::new(inventory)?
                .revision()
                .to_string()
        }
        RevisionScope::RepairDestinationSetV1 => repair_digest(&journal.members, before),
    };
    let expected = if before {
        &journal.receipt.before_revision
    } else {
        &journal.receipt.after_revision
    };
    ensure!(
        observed == *expected,
        "RevisionConflict: transaction inventory changed"
    );
    Ok(())
}

fn verify_effective_policy_graph(
    guard: &MigrationWriteLock,
    fence: &File,
    owner: &Metadata,
    journal: &Journal,
    before: bool,
) -> anyhow::Result<()> {
    let tree = guard.tree_io();
    let mut toml_overlay = super::loader::LoaderOverlay::default();
    let mut pack_overlay = super::custom_list::PackOverlay::default();
    let mut expected_toml = BTreeSet::new();
    let mut expected_packs = BTreeSet::new();

    for member in &journal.members {
        let state = if before {
            member.before.as_ref()
        } else {
            member.after.as_ref()
        };
        match member.role {
            MemberRole::Master | MemberRole::Include => {
                let plan = tree.plan_root_file_no_follow(Path::new(&member.path))?;
                if let Some(state) = state {
                    let bytes = read_member_image(tree, fence, owner, member, state)?;
                    let text = String::from_utf8(bytes)
                        .with_context(|| format!("policy TOML is not UTF-8: {}", member.path))?;
                    toml_overlay.stage_plan_reachable_only(&plan, text)?;
                    expected_toml.insert(tree.identity.root.join(&member.path));
                } else if !plan.is_new() {
                    toml_overlay.omit_plan(&plan)?;
                }
            }
            MemberRole::Pack => {
                if let Some(receipt) = &member.rollback_staging {
                    let target = tree
                        .plan_root_file_no_follow(Path::new(&member.path))?
                        .materialize()?;
                    let rollback = member
                        .before
                        .as_ref()
                        .context("pack rollback receipt lacks before image")?;
                    if verify_rollback_staging(&target, rollback, receipt)?.is_some() {
                        pack_overlay
                            .ignore_verified_stage(PathBuf::from("packs").join(&receipt.name))?;
                    }
                }
                let id = pack_id_for_member(&member.path)?;
                if let Some(state) = state {
                    pack_overlay.stage(
                        id.clone(),
                        read_member_image(tree, fence, owner, member, state)?,
                    );
                    expected_packs.insert(id);
                } else {
                    pack_overlay.omit(id);
                }
            }
        }
    }

    let schema = u32::try_from(if before {
        journal.source_schema
    } else {
        journal.target_schema
    })
    .context("policy schema does not fit u32")?;
    let now = time::OffsetDateTime::now_utc();
    let (actual_toml, actual_packs): (BTreeSet<_>, BTreeSet<_>) = match schema {
        3 | 4 => {
            let loaded = super::loader::load_config_with_policy_overlays_under_migration_guard(
                guard,
                guard.canonical_master(),
                schema,
                now,
                Some(&toml_overlay),
                Some(&pack_overlay),
            )
            .map_err(graph_validation_error)?;
            (
                loaded.files_loaded.into_iter().collect(),
                loaded
                    .config
                    .custom_lists
                    .into_iter()
                    .map(|list| list.id)
                    .collect(),
            )
        }
        super::schema::TARGET_SCHEMA_VERSION_V5 => {
            let loaded = super::loader::load_merged_v5_with_policy_overlays_under_migration_guard(
                guard,
                guard.canonical_master(),
                now,
                Some(&toml_overlay),
                Some(&pack_overlay),
            )
            .map_err(graph_validation_error)?;
            // Quiet: boot and reload own the warnings, and log them when
            // they load this graph.
            let mut warnings = super::schema::validator::AuditWarnings::silent();
            let secrets = super::secrets::load_secrets_under_tree(tree).ok();
            super::target_v5::validate_v5_collect_with_bodies(
                &loaded.config,
                &loaded.pack_bodies,
                now,
                &mut warnings,
                secrets.as_ref(),
            )
            .context("RevisionConflict: effective schema-5 policy graph no longer validates")?;
            // Compilation is admitted by the caller before prepare and bound
            // to this inventory by PolicyRevisionTransition. Recovery repeats
            // graph validation here; the daemon's next capture compiles with
            // its shared admission before any recovered policy is activated.
            (
                loaded.files_loaded.into_iter().collect(),
                loaded
                    .config
                    .custom_lists
                    .into_iter()
                    .map(|list| list.id)
                    .collect(),
            )
        }
        _ => bail!("unsupported policy schema"),
    };
    ensure!(
        actual_toml == expected_toml && actual_packs == expected_packs,
        "RevisionConflict: effective policy membership changed"
    );
    Ok(())
}

/// The receipt keeps this text, so a TOML syntax error's quoted config line
/// is left out of it.
fn graph_validation_error(errors: Vec<super::error::ConfigError>) -> anyhow::Error {
    let joined = errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ");
    anyhow::anyhow!(
        "RevisionConflict: effective policy graph no longer validates: {}",
        crate::ipc::errors::strip_source_excerpts(&joined)
    )
}

fn pack_id_for_member(path: &str) -> anyhow::Result<super::schema::Id> {
    let path = Path::new(path);
    let mut components = path.components();
    ensure!(
        components.next() == Some(Component::Normal(OsStr::new("packs")))
            && components.next().is_some()
            && components.next().is_none(),
        "invalid pack member path"
    );
    let id = path
        .file_stem()
        .and_then(OsStr::to_str)
        .context("pack member ID is not UTF-8")?;
    super::schema::Id::new(id).map_err(Into::into)
}

fn plan_matches(
    plan: &TargetPlan<'_>,
    state: Option<&FileState>,
    inode: Option<&Inode>,
) -> anyhow::Result<bool> {
    let bytes = match plan
        .read_original_capped(state.map_or(MAX_BLOB_BYTES, |state| state.length))
        .with_context(|| {
            format!(
                "RecoveryConflict: cannot snapshot {}",
                plan.display().display()
            )
        })? {
        CappedRead::Missing => None,
        CappedRead::Contents(bytes) => Some(bytes),
        // Recovery compares both images; a longer live image can match the other one.
        CappedRead::LimitExceeded { .. } => return Ok(false),
    };
    Ok(match (state, plan.original_metadata(), bytes) {
        (None, None, None) => true,
        (Some(state), Some(metadata), Some(bytes)) => {
            state.matches(&bytes, metadata)
                && inode.is_some_and(|inode| *inode == Inode::of(metadata))
        }
        _ => false,
    })
}

fn verify_target(
    target: &PinnedTarget<'_>,
    state: Option<&FileState>,
    inode: Option<&Inode>,
) -> anyhow::Result<()> {
    target.check_original()?;
    match (state, target.original.as_ref()) {
        (None, None) => Ok(()),
        (Some(state), Some(file)) => {
            let metadata = file.metadata()?;
            let bytes = read_fd(file, state.length)
                .context("RecoveryConflict: retained member changed size")?;
            ensure!(
                state.matches(&bytes, &metadata)
                    && inode.is_some_and(|inode| *inode == Inode::of(&metadata)),
                "RecoveryConflict: retained target drift: {}",
                target.display().display()
            );
            Ok(())
        }
        _ => bail!("RecoveryConflict: target presence changed"),
    }
}

fn lookup_in(
    store: &File,
    owner: &Metadata,
    tree: TreeIo<'_>,
    receipts: &ReceiptStore,
    key: &str,
    fingerprint: Option<&str>,
) -> anyhow::Result<Option<BaseReceipt>> {
    let stored = receipts.read(key, tree)?;
    if stored.as_ref().is_some_and(|record| {
        matches!(
            record.receipt.persistence,
            Persistence::Committed | Persistence::Aborted
        ) && receipt_completion_settled(&record.receipt)
            && unix_seconds().is_ok_and(|now| now >= record.retain_until)
    }) {
        if fingerprint.is_some() {
            bail!("IdempotencyExpired: read/plan again and use a new request ID");
        }
        return Ok(None);
    }
    if let (Some(record), Some(fingerprint)) = (&stored, fingerprint) {
        ensure!(
            record.fingerprint == fingerprint,
            "IdempotencyConflict: request identity reused with different payload or preconditions"
        );
    }
    if inspect_at(store, OsStr::new(key))?.is_none() {
        ensure!(
            stored.as_ref().is_none_or(|record| matches!(
                record.receipt.persistence,
                Persistence::Committed | Persistence::Aborted
            )),
            "RecoveryConflict: pending receipt has no transaction intent"
        );
        return Ok(stored.map(|record| record.receipt));
    }
    let dir = private_dir(store, key, owner, false)?;
    let mut journal = read_journal(&dir, owner, tree)?;
    ensure!(
        journal.receipt_store == Inode::of(&receipts.directory.metadata()?),
        "ReceiptStoreMismatch: transaction belongs to another receipt store"
    );
    ensure!(
        request_key(&journal.receipt.actor, &journal.receipt.request_id) == key,
        "receipt key mismatch"
    );
    if let Some(fingerprint) = fingerprint {
        ensure!(
            journal.request_fingerprint == fingerprint,
            "IdempotencyConflict: request identity reused with different payload or preconditions"
        );
    }
    ensure!(
        matches!(
            journal.phase,
            Phase::Committed | Phase::Aborted | Phase::RolledBack
        ),
        "receipt is not terminal"
    );
    validate_terminal_receipt(&dir, owner, &journal, stored.as_ref())?;
    // Re-establish the move's durability after a process died between rename and
    // either directory fsync. This never rewrites the live policy.
    dir.sync_all()?;
    store.sync_all()?;
    tree.root.sync_all()?;
    journal.receipt.persistence = if journal.phase == Phase::Aborted {
        Persistence::Aborted
    } else {
        Persistence::Committed
    };
    if journal.phase == Phase::Aborted {
        journal.receipt.activation = ReceiptActivation {
            state: ReceiptActivationState::NotRequired,
            ..ReceiptActivation::default()
        };
    }
    // An abandon names the drifted members in the receipt; keep that text.
    journal.receipt.failure = journal
        .receipt
        .failure
        .take()
        .filter(|failure| failure.starts_with("abandoned: "));
    // The terminal journal is authoritative for the transaction decision,
    // while the receipt ledger owns observations made after that decision.
    // Replaying an undo journal must not erase a queued or completed
    // activation, nor make an already delivered audit event pending again.
    if let Some(stored) = &stored {
        preserve_post_decision_observations(&mut journal.receipt, &stored.receipt);
    }
    if stored
        .as_ref()
        .is_none_or(|stored| stored.receipt != journal.receipt)
    {
        receipts.write(&journal, tree)?;
    }
    Ok(Some(journal.receipt))
}

fn validate_terminal_receipt(
    dir: &File,
    owner: &Metadata,
    journal: &Journal,
    stored: Option<&StoredReceipt>,
) -> anyhow::Result<()> {
    validate_journal_receipt(journal, stored)?;
    if is_schema_migration(journal) {
        ensure!(
            stored.is_some(),
            "BootstrapRecoveryMismatch: terminal migration lacks a durable receipt"
        );
        validate_migration_journal_revisions(dir, owner, journal)?;
    }
    Ok(())
}

fn is_schema_migration(journal: &Journal) -> bool {
    journal
        .receipt
        .operation_manifest
        .as_ref()
        .is_some_and(|manifest| {
            manifest.get("kind").and_then(serde_json::Value::as_str) == Some("v4_to_v5_migration")
        })
}

fn validate_journal_receipt(
    journal: &Journal,
    stored: Option<&StoredReceipt>,
) -> anyhow::Result<()> {
    if let Some(stored) = stored {
        // Only decision/observation fields may advance after the prepared
        // receipt is durable. A retained journal cannot approve a new intent.
        let mut immutable = journal.receipt.clone();
        immutable.persistence = stored.receipt.persistence;
        immutable.rollback_restored = stored.receipt.rollback_restored;
        immutable.audit_pending = stored.receipt.audit_pending;
        immutable.audit_activation = stored.receipt.audit_activation;
        immutable.activation.clone_from(&stored.receipt.activation);
        immutable.failure.clone_from(&stored.receipt.failure);
        ensure!(
            immutable == stored.receipt && journal.request_fingerprint == stored.fingerprint,
            "BootstrapRecoveryMismatch: journal intent differs from its durable receipt"
        );
        let decision_advances = match stored.receipt.persistence {
            Persistence::Prepared | Persistence::DurabilityUncertain => {
                journal.phase != Phase::Setup
            }
            Persistence::Committed => matches!(
                journal.phase,
                Phase::Committing
                    | Phase::Committed
                    | Phase::RollingBack
                    | Phase::RollbackCleanup
                    | Phase::RolledBack
            ),
            Persistence::Aborted => journal.phase == Phase::Aborted,
        };
        ensure!(
            decision_advances
                && (!stored.receipt.rollback_restored
                    || (journal.phase == Phase::RolledBack && journal.receipt.rollback_restored)),
            "BootstrapRecoveryMismatch: journal regresses the durable transaction decision"
        );
    } else {
        ensure!(
            matches!(journal.phase, Phase::Setup | Phase::Prepared)
                && journal.receipt.persistence == Persistence::Prepared
                && !journal.rollback_ready
                && journal
                    .members
                    .iter()
                    .all(|member| member.promoted_inode.is_none()
                        && member.restored_inode.is_none()
                        && member.linked_staging.is_none()
                        && member.rollback_staging.is_none()),
            "BootstrapRecoveryMismatch: published intent lacks a durable receipt"
        );
    }
    Ok(())
}

fn preserve_post_decision_observations(recovered: &mut BaseReceipt, stored: &BaseReceipt) {
    // The journal owns the persistence decision, never newer activation or
    // audit observations. Abort alone makes activation unnecessary.
    if recovered.persistence == Persistence::Committed {
        recovered.activation.clone_from(&stored.activation);
    }
    recovered.audit_pending = stored.audit_pending;
    recovered.audit_activation = stored.audit_activation;
}

fn reconcile_terminal_receipts(
    tree: TreeIo<'_>,
    receipts: &ReceiptStore,
    owner: &Metadata,
) -> anyhow::Result<()> {
    let scan = receipts.scan(tree)?;
    let undo = open_store(tree, owner, false)?;
    for (key, record) in scan {
        if matches!(
            record.receipt.persistence,
            Persistence::Prepared | Persistence::DurabilityUncertain
        ) {
            let undo = undo
                .as_ref()
                .context("RecoveryConflict: pending receipt has no undo store")?;
            ensure!(
                inspect_at(undo, OsStr::new(&key))?.is_some(),
                "RecoveryConflict: pending receipt has no transaction intent"
            );
            // The decision is durable in the same-filesystem terminal undo. A
            // death before its data-directory ledger write is reconciled here.
            lookup_in(undo, owner, tree, receipts, &key, None)?;
        }
    }
    Ok(())
}

fn terminalize(
    tree: TreeIo<'_>,
    store: &File,
    fence: &File,
    journal: &Journal,
) -> anyhow::Result<()> {
    let linked_store = open_store(tree, &store.metadata()?, false)?
        .context("terminal undo namespace disappeared")?;
    ensure!(
        same_inode(&linked_store.metadata()?, &store.metadata()?),
        "terminal undo namespace was replaced"
    );
    fence.sync_all()?;
    let current =
        inspect_at(tree.root, OsStr::new(TXN_DIR_NAME))?.context("active fence disappeared")?;
    ensure!(
        same_inode(&current.metadata()?, &fence.metadata()?),
        "active fence identity changed"
    );
    let key = request_key(&journal.receipt.actor, &journal.receipt.request_id);
    fault(FaultPoint::BeforeTerminalRename)?;
    rename_noreplace_at(tree.root, OsStr::new(TXN_DIR_NAME), store, OsStr::new(&key))?;
    fault(FaultPoint::AfterTerminalRename)?;
    store.sync_all()?;
    fault(FaultPoint::RootFsync)?;
    tree.root.sync_all()?;
    // The decision is durable; a failure here only keeps bytes until expiry.
    if let Err(error) = thin_terminal_undo(fence, journal) {
        tracing::warn!(
            path = %undo_path(tree, &key).display(),
            error = %format!("{error:#}"),
            "kept the images of unchanged policy members; they free when the undo expires"
        );
    }
    Ok(())
}

fn validate_request(request: &TransactionRequest) -> anyhow::Result<()> {
    validate_request_fields(
        [
            &request.actor,
            &request.request_id,
            &request.origin,
            &request.operation,
        ],
        &request.payload,
        request.source_schema,
        request.target_schema,
    )
}

fn validate_request_fields(
    identity: [&str; 4],
    payload: &[u8],
    source_schema: u64,
    target_schema: u64,
) -> anyhow::Result<()> {
    for value in identity {
        // Control characters and bidi marks: the audit refuses both in a
        // new identity, so such a receipt would stay audit-pending.
        ensure!(
            !value.is_empty()
                && value.len() <= 256
                && crate::tui::text::terminal_safe(value) == value,
            "invalid transaction identity"
        );
    }
    let [actor, _, origin, _] = identity;
    ensure!(
        (origin == "mcp") == actor.starts_with("mcp:"),
        "invalid transaction identity: origin mcp and an mcp: actor go together"
    );
    ensure!(
        payload.len() <= 64 * 1024,
        "request payload budget exceeded"
    );
    ensure!(
        (3..=5).contains(&source_schema) && (3..=5).contains(&target_schema),
        "unsupported policy schema"
    );
    Ok(())
}

fn validate_inventory(inventory: &PolicyRevisionInventory, tree: TreeIo<'_>) -> anyhow::Result<()> {
    ensure!(
        !inventory.members().is_empty() && inventory.members().len() <= MAX_MEMBERS,
        "invalid inventory size"
    );
    let mut masters = 0;
    let mut total = 0_u64;
    let mut toml_total = 0_u64;
    for member in inventory.members() {
        validate_member_path(member.path(), member.kind().into(), &master_name(tree)?)?;
        if member.kind() == PolicyMemberKind::Master {
            masters += 1;
        }
        let len = member_bytes(member)?.len() as u64;
        total = total
            .checked_add(len)
            .context("inventory byte budget overflow")?;
        if member.kind() != PolicyMemberKind::Pack {
            toml_total += len;
        }
    }
    ensure!(masters == 1, "inventory requires exactly one master");
    ensure!(
        total <= MAX_BLOB_BYTES && toml_total <= super::loader::MAX_TOTAL_BYTES,
        "inventory byte budget exceeded"
    );
    Ok(())
}

fn validate_member_path(path: &Path, role: MemberRole, master: &str) -> anyhow::Result<()> {
    let text = path.to_str().context("policy member path must be UTF-8")?;
    ensure!(
        !text.is_empty() && text.len() <= 4096 && !text.contains('\0'),
        "invalid policy member path"
    );
    ensure!(
        path.components()
            .all(|part| matches!(part, Component::Normal(_)))
            && !text
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == ".."),
        "unsafe policy member path"
    );
    ensure!(
        !path.components().any(
            |part| super::write_lock::reserved_component(part.as_os_str())
                || part.as_os_str() == STORE_DIR_NAME
                || part.as_os_str() == RECEIPT_DIR
        ),
        "reserved policy member path"
    );
    match role {
        MemberRole::Master => ensure!(text == master, "master path mismatch"),
        MemberRole::Include => ensure!(
            text != master && !text.starts_with("packs/"),
            "invalid include path"
        ),
        MemberRole::Pack => {
            let id = text
                .strip_prefix("packs/")
                .and_then(|name| name.strip_suffix(".txt"))
                .context("pack must be packs/<id>.txt")?;
            ensure!(!id.contains('/'), "pack directory must be flat");
            super::schema::Id::new(id).context("invalid pack ID")?;
        }
    }
    Ok(())
}

fn validate_flat_packs(tree: TreeIo<'_>) -> anyhow::Result<()> {
    tree.plan_root_file_no_follow(Path::new("packs/.transaction-probe"))?;
    if let Some(directory) = tree.directory_from(&tree.master_key(), Path::new("packs"))? {
        let mut count = 0;
        super::tree_io::for_each_dir_name(&directory, |name| {
            if super::custom_list::is_ignored_pack_name(name) {
                return Ok(());
            }
            count += 1;
            ensure!(count <= MAX_MEMBERS, "pack inventory budget exceeded");
            let path = Path::new("packs").join(name);
            validate_member_path(&path, MemberRole::Pack, &master_name(tree)?)?;
            ensure!(
                !tree.plan_root_file_no_follow(&path)?.is_new(),
                "pack disappeared during inventory"
            );
            Ok(())
        })?;
    }
    Ok(())
}

fn member_bytes(member: &PolicyRevisionMember) -> anyhow::Result<&[u8]> {
    match member.state() {
        PolicyMemberState::Present(bytes) => Ok(bytes),
        PolicyMemberState::Absent => {
            bail!("live and candidate inventories contain present files only")
        }
    }
}

fn request_fingerprint(
    request: &TransactionRequest,
    before: &PolicyRevisionInventory,
    after: &PolicyRevisionInventory,
) -> anyhow::Result<String> {
    let mut digest = Sha256::new();
    digest.update(b"purge-warden.policy-plan\0\x01");
    let before_revision = before.revision();
    let after_revision = after.revision();
    for bytes in [
        request.actor.as_bytes(),
        request.request_id.as_bytes(),
        request.origin.as_bytes(),
        request.operation.as_bytes(),
        &request.payload,
        request.expected_revision.as_bytes(),
        before_revision.as_bytes(),
        after_revision.as_bytes(),
    ] {
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
    }
    digest.update(request.source_schema.to_be_bytes());
    digest.update(request.target_schema.to_be_bytes());
    Ok(hex(&digest.finalize()))
}

fn repair_digest(members: &[Member], before: bool) -> String {
    let mut digest = Sha256::new();
    digest.update(b"purge-warden.repair-destinations\0\x01");
    digest.update((members.len() as u64).to_be_bytes());
    let mut ordered: Vec<_> = members.iter().collect();
    ordered.sort_by(|left, right| left.path.cmp(&right.path));
    for member in ordered {
        digest.update([match member.role {
            MemberRole::Master => 1,
            MemberRole::Include => 2,
            MemberRole::Pack => 3,
        }]);
        digest.update((member.path.len() as u64).to_be_bytes());
        digest.update(member.path.as_bytes());
        if let Some(state) = if before {
            &member.before
        } else {
            &member.after
        } {
            digest.update([1]);
            digest.update(state.length.to_be_bytes());
            digest.update(state.digest.as_bytes());
        } else {
            digest.update([0]);
        }
    }
    hex(&digest.finalize())
}

fn repair_request_fingerprint(
    request: &RepairRequest,
    after: &RepairDestinationRevision,
) -> String {
    let mut digest = Sha256::new();
    digest.update(b"purge-warden.repair-plan\0\x01");
    for bytes in [
        request.actor.as_bytes(),
        request.request_id.as_bytes(),
        request.origin.as_bytes(),
        request.operation.as_bytes(),
        &request.payload,
        request.expected_destinations.0.as_bytes(),
        after.0.as_bytes(),
    ] {
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
    }
    digest.update(request.source_schema.to_be_bytes());
    digest.update(request.target_schema.to_be_bytes());
    hex(&digest.finalize())
}

fn request_key(actor: &str, request_id: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"purge-warden.policy-request\0\x01");
    for value in [actor, request_id] {
        digest.update((value.len() as u64).to_be_bytes());
        digest.update(value.as_bytes());
    }
    hex(&digest.finalize())
}

/// Receipt and transaction namespace name of one canonical master.
pub(crate) fn master_namespace(canonical_master: &Path) -> String {
    let mut digest = Sha256::new();
    digest.update(b"purge-warden.policy-master\0\x01");
    let bytes = canonical_master.as_os_str().as_bytes();
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
    hex(&digest.finalize())
}

fn master_name(tree: TreeIo<'_>) -> anyhow::Result<String> {
    Ok(tree
        .identity
        .canonical_master
        .file_name()
        .and_then(OsStr::to_str)
        .context("invalid master filename")?
        .to_owned())
}

fn blob_name(index: usize, before: bool) -> String {
    format!("{}{:04}.blob", if before { 'b' } else { 'a' }, index)
}
fn hash(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn validate_operation_manifest(manifest: Option<&serde_json::Value>) -> anyhow::Result<()> {
    let Some(manifest) = manifest else {
        return Ok(());
    };
    let object = manifest
        .as_object()
        .context("operation_manifest must be a JSON object")?;
    ensure!(
        object
            .get("manifest_version")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|version| version != 0),
        "operation_manifest requires a positive integer manifest_version"
    );
    ensure!(
        serde_json::to_vec(manifest)?.len() as u64 <= MAX_MANIFEST_BYTES,
        "operation_manifest byte budget exceeded"
    );
    Ok(())
}

fn read_plan(plan: &TargetPlan<'_>, cap: u64) -> anyhow::Result<Option<Vec<u8>>> {
    match plan.read_original_capped(cap)? {
        CappedRead::Missing => Ok(None),
        CappedRead::Contents(bytes) => Ok(Some(bytes)),
        CappedRead::LimitExceeded { .. } => bail!("policy member exceeds byte budget"),
    }
}

fn read_fd(file: &File, cap: u64) -> anyhow::Result<Vec<u8>> {
    ensure!(file.metadata()?.len() <= cap, "file exceeds byte budget");
    let mut bytes = Vec::new();
    reopen_inspected(file, libc::O_RDONLY)?
        .take(cap.saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= cap, "file exceeds byte budget");
    Ok(bytes)
}

fn open_store(tree: TreeIo<'_>, owner: &Metadata, create: bool) -> anyhow::Result<Option<File>> {
    if !create && inspect_at(tree.root, OsStr::new(STORE_DIR_NAME))?.is_none() {
        return Ok(None);
    }
    let base = private_dir(tree.root, STORE_DIR_NAME, owner, create)?;
    let namespace = master_namespace(&tree.identity.canonical_master);
    if !create && inspect_at(&base, OsStr::new(&namespace))?.is_none() {
        return Ok(None);
    }
    private_dir(&base, &namespace, owner, create).map(Some)
}

fn private_dir(parent: &File, name: &str, owner: &Metadata, create: bool) -> anyhow::Result<File> {
    if create {
        let name_c = CString::new(name)?;
        // SAFETY: parent is an open directory and name_c is a NUL-terminated basename.
        let result = unsafe { libc::mkdirat(parent.as_raw_fd(), name_c.as_ptr(), 0o700) };
        if result == 0 {
            let file = open_at(
                parent,
                OsStr::new(name),
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
            )?;
            preserve_owner(&file, owner)?;
            file.set_permissions(Permissions::from_mode(0o700))?;
            file.sync_all()?;
            parent.sync_all()?;
        } else if io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists {
            return Err(io::Error::last_os_error().into());
        }
    }
    let dir = open_at(
        parent,
        OsStr::new(name),
        libc::O_RDONLY | libc::O_DIRECTORY,
        0,
    )?;
    let meta = dir.metadata()?;
    ensure!(
        meta.is_dir()
            && meta.mode() & 0o7777 == 0o700
            && meta.uid() == owner.uid()
            && meta.gid() == owner.gid(),
        "unsafe transaction directory ownership or permissions"
    );
    Ok(dir)
}

fn checked_private_file(
    parent: &File,
    name: &str,
    owner: &Metadata,
    cap: u64,
) -> anyhow::Result<File> {
    let file = open_at(parent, OsStr::new(name), libc::O_PATH, 0)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.nlink() == 1
            && meta.mode() & 0o7777 == 0o600
            && meta.uid() == owner.uid()
            && meta.gid() == owner.gid()
            && meta.len() <= cap,
        "unsafe transaction file type, owner, mode or size"
    );
    Ok(reopen_inspected(&file, libc::O_RDONLY)?)
}

fn read_optional_private(
    parent: &File,
    name: &str,
    owner: &Metadata,
    cap: u64,
) -> anyhow::Result<Option<Vec<u8>>> {
    if inspect_at(parent, OsStr::new(name))?.is_none() {
        return Ok(None);
    }
    read_fd(&checked_private_file(parent, name, owner, cap)?, cap).map(Some)
}

fn write_new(parent: &File, name: &str, bytes: &[u8], owner: &Metadata) -> anyhow::Result<()> {
    write_new_inner(parent, name, bytes, owner, false)
}

fn write_declared_blob(
    parent: &File,
    name: &str,
    bytes: &[u8],
    owner: &Metadata,
) -> anyhow::Result<()> {
    write_new_inner(parent, name, bytes, owner, true)
}

fn write_new_inner(
    parent: &File,
    name: &str,
    bytes: &[u8],
    owner: &Metadata,
    declared_blob: bool,
) -> anyhow::Result<()> {
    fault(FaultPoint::WriteBlob)?;
    let mut file = open_at(
        parent,
        OsStr::new(name),
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?;
    preserve_owner(&file, owner)?;
    let meta = file.metadata()?;
    ensure!(
        meta.mode() & 0o7777 == 0o600 && meta.uid() == owner.uid() && meta.gid() == owner.gid(),
        "transaction file ownership mismatch"
    );
    file.write_all(bytes)?;
    if declared_blob {
        fault(FaultPoint::BeforeBlobFsync)?;
    }
    file.sync_all()?;
    if declared_blob {
        fault(FaultPoint::AfterBlobFsync)?;
    }
    Ok(())
}

fn write_journal(fence: &File, owner: &Metadata, journal: &Journal) -> anyhow::Result<()> {
    let bytes = encode(journal)?;
    if let Some(file) = inspect_at(fence, OsStr::new(JOURNAL_NEXT))? {
        let checked = checked_private_file(fence, JOURNAL_NEXT, owner, MAX_MANIFEST_BYTES)?;
        ensure!(
            same_inode(&file.metadata()?, &checked.metadata()?),
            "journal stage replaced"
        );
        unlink_at(fence, OsStr::new(JOURNAL_NEXT))?;
    }
    write_new(fence, JOURNAL_NEXT, &bytes, owner)?;
    fault(FaultPoint::JournalRename)?;
    rename_at(
        fence,
        OsStr::new(JOURNAL_NEXT),
        fence,
        OsStr::new(JOURNAL_NAME),
    )?;
    fault(FaultPoint::JournalFsync)?;
    fence.sync_all()?;
    Ok(())
}

fn encode(journal: &Journal) -> anyhow::Result<Vec<u8>> {
    validate_scope(journal)?;
    struct Bounded(Vec<u8>);
    impl Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.0.len().saturating_add(bytes.len()) > MAX_MANIFEST_BYTES as usize {
                return Err(io::Error::other("manifest byte budget exceeded"));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut out = Bounded(Vec::new());
    serde_json::to_writer(&mut out, journal)?;
    Ok(out.0)
}

fn decode(bytes: &[u8], tree: TreeIo<'_>) -> anyhow::Result<Journal> {
    ensure!(
        bytes.len() as u64 <= MAX_MANIFEST_BYTES,
        "manifest byte budget exceeded"
    );
    let journal: Journal =
        serde_json::from_slice(bytes).context("invalid strict format2 manifest")?;
    validate_scope(&journal)?;
    ensure!(
        journal.format_version == FORMAT_VERSION,
        "unsupported journal format"
    );
    ensure!(
        journal.master == master_name(tree)? && journal.root == Inode::of(&tree.root.metadata()?),
        "transaction tree identity mismatch"
    );
    ensure!(
        (3..=5).contains(&journal.source_schema) && (3..=5).contains(&journal.target_schema),
        "unsupported schema version"
    );
    ensure!(
        !journal.members.is_empty() && journal.members.len() <= MAX_MEMBERS,
        "invalid journal member count"
    );
    let receipt = &journal.receipt;
    for value in [
        &receipt.actor,
        &receipt.request_id,
        &receipt.origin,
        &receipt.operation,
    ] {
        ensure!(
            !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control),
            "invalid receipt identity"
        );
    }
    ensure!(
        receipt.transaction_id.len() == 32
            && receipt
                .transaction_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit()),
        "invalid transaction ID"
    );
    for value in [
        &receipt.payload_hash,
        &receipt.plan_hash,
        &receipt.before_revision,
        &receipt.after_revision,
        &journal.request_fingerprint,
    ] {
        ensure!(is_hash(value), "invalid journal digest");
    }
    ensure!(
        receipt.operator_plan_hash.as_deref().is_none_or(is_hash),
        "invalid operator plan hash"
    );
    validate_operation_manifest(receipt.operation_manifest.as_ref())?;
    ensure!(
        receipt.plan_hash == journal.request_fingerprint
            && receipt
                .failure
                .as_ref()
                .is_none_or(|failure| failure.len() <= 4096),
        "invalid receipt plan or failure"
    );
    let mut paths = BTreeSet::new();
    let mut total = 0_u64;
    let mut masters = 0;
    for (index, member) in journal.members.iter().enumerate() {
        validate_member_path(Path::new(&member.path), member.role, &journal.master)?;
        ensure!(paths.insert(&member.path), "duplicate transaction member");
        if member.role == MemberRole::Master {
            masters += 1;
            ensure!(
                member.after.is_some()
                    && (member.before.is_some()
                        || journal.revision_scope == RevisionScope::RepairDestinationSetV1),
                "policy master cannot be created or deleted"
            );
        }
        ensure!(
            member.before.is_some() == member.before_inode.is_some(),
            "invalid before inode receipt"
        );
        let valid = match member.operation {
            Some(MemberOperation::Create) => member.before.is_none() && member.after.is_some(),
            Some(MemberOperation::Delete) => {
                member.before.is_some() && member.after.is_none() && member.promoted_inode.is_none()
            }
            Some(MemberOperation::Replace) => member.before.is_some() && member.after.is_some(),
            None => match (&member.before, &member.after) {
                (Some(before), Some(after)) => {
                    before.length == after.length
                        && before.digest == after.digest
                        && before.uid == after.uid
                        && before.gid == after.gid
                        && before.mode == after.mode
                        && member.promoted_inode.is_none()
                        && member.restored_inode.is_none()
                }
                _ => false,
            },
        };
        ensure!(valid, "invalid member operation states");
        if let Some(staging) = &member.rollback_staging {
            let state = member
                .before
                .as_ref()
                .context("rollback receipt lacks before image")?;
            ensure!(
                matches!(
                    member.operation,
                    Some(MemberOperation::Replace | MemberOperation::Delete)
                ) && is_write_stage_name(&staging.name)
                    && staging.payload_uid == state.uid
                    && staging.payload_gid == state.gid
                    && staging.payload_mode == state.mode
                    && staging.payload_length == state.length
                    && staging.payload_digest == state.digest
                    && is_hash(&staging.payload_digest),
                "invalid rollback staging receipt"
            );
        }
        if let Some(staging) = &member.linked_staging {
            let operation_can_stage = matches!(
                member.operation,
                Some(MemberOperation::Create | MemberOperation::Replace)
            ) || (member.operation == Some(MemberOperation::Delete)
                && member.restored_inode.is_some());
            ensure!(
                operation_can_stage
                    && is_write_stage_name(&staging.name)
                    && staging.payload_mode <= 0o7777
                    && is_hash(&staging.payload_digest),
                "invalid linked staging receipt shape"
            );
            let (state, inode) = if let Some(restored) = &member.restored_inode {
                (member.before.as_ref(), restored)
            } else {
                (
                    member.after.as_ref(),
                    member
                        .promoted_inode
                        .as_ref()
                        .context("linked staging receipt lacks a promotion inode")?,
                )
            };
            let state = state.context("linked staging receipt lacks payload state")?;
            ensure!(
                &staging.payload == inode
                    && staging.payload_uid == state.uid
                    && staging.payload_gid == state.gid
                    && staging.payload_mode == state.mode
                    && staging.payload_length == state.length
                    && staging.payload_digest == state.digest,
                "linked staging receipt does not match member state"
            );
        }
        for (before, state) in [(true, &member.before), (false, &member.after)] {
            if let Some(state) = state {
                ensure!(
                    state.blob == blob_name(index, before)
                        && is_hash(&state.digest)
                        && state.mode <= 0o7777,
                    "invalid blob receipt"
                );
                total = total
                    .checked_add(state.length)
                    .context("blob budget overflow")?;
            }
        }
    }
    ensure!(
        masters == 1
            && total <= MAX_BLOB_BYTES
            && receipt.changed_members
                == journal
                    .members
                    .iter()
                    .filter(|member| member.operation.is_some())
                    .count(),
        "invalid manifest inventory or budget"
    );
    let persistence_valid = match journal.phase {
        Phase::Setup => receipt.persistence == Persistence::Prepared,
        Phase::Prepared => matches!(
            receipt.persistence,
            Persistence::Prepared | Persistence::DurabilityUncertain
        ),
        Phase::Committing
        | Phase::Committed
        | Phase::RollingBack
        | Phase::RollbackCleanup
        | Phase::RolledBack => matches!(
            receipt.persistence,
            Persistence::Committed | Persistence::DurabilityUncertain
        ),
        Phase::AbortCleanup | Phase::Aborted => matches!(
            receipt.persistence,
            Persistence::Aborted | Persistence::DurabilityUncertain
        ),
    };
    ensure!(
        persistence_valid
            && receipt.rollback_restored
                == matches!(journal.phase, Phase::RollbackCleanup | Phase::RolledBack),
        "invalid journal persistence state"
    );
    if matches!(journal.phase, Phase::Setup) {
        ensure!(
            journal
                .members
                .iter()
                .all(|member| member.promoted_inode.is_none()
                    && member.restored_inode.is_none()
                    && member.linked_staging.is_none()
                    && member.rollback_staging.is_none())
                && !journal.rollback_ready,
            "setup cannot contain promotion receipts"
        );
    }
    if matches!(
        journal.phase,
        Phase::Committing
            | Phase::Committed
            | Phase::RollingBack
            | Phase::RollbackCleanup
            | Phase::RolledBack
    ) {
        ensure!(
            journal.members.iter().all(|member| !matches!(
                member.operation,
                Some(MemberOperation::Create | MemberOperation::Replace)
            ) || member.promoted_inode.is_some()),
            "committed member lacks a promotion receipt"
        );
    }
    if matches!(
        journal.phase,
        Phase::Committed | Phase::Aborted | Phase::RolledBack
    ) {
        ensure!(
            journal.members.iter().all(|member| {
                member.linked_staging.is_none() && member.rollback_staging.is_none()
            }) && !journal.rollback_ready,
            "terminal transaction contains a staging receipt"
        );
    }
    if journal.rollback_ready {
        ensure!(
            matches!(
                journal.phase,
                Phase::Prepared | Phase::RollingBack | Phase::Committing
            ),
            "invalid rollback readiness marker"
        );
        if matches!(journal.phase, Phase::Prepared | Phase::RollingBack) {
            ensure!(
                journal.members.iter().all(|member| {
                    !matches!(
                        member.operation,
                        Some(MemberOperation::Replace | MemberOperation::Delete)
                    ) || member
                        .rollback_staging
                        .as_ref()
                        .is_some_and(|receipt| receipt.linked)
                        || member.restored_inode.is_some()
                }),
                "invalid rollback readiness marker"
            );
        }
    }
    Ok(journal)
}

fn validate_scope(journal: &Journal) -> anyhow::Result<()> {
    ensure!(
        journal.revision_scope == journal.receipt.revision_scope,
        "journal and receipt revision scope differ"
    );
    if journal.revision_scope == RevisionScope::RepairDestinationSetV1 {
        ensure!(
            journal.members.iter().all(|member| member.after.is_some()
                && member.operation != Some(MemberOperation::Delete)),
            "repair destinations cannot contain deletions"
        );
        ensure!(
            repair_digest(&journal.members, true) == journal.receipt.before_revision
                && repair_digest(&journal.members, false) == journal.receipt.after_revision,
            "repair destination digest mismatch"
        );
    }
    Ok(())
}

fn read_journal(dir: &File, owner: &Metadata, tree: TreeIo<'_>) -> anyhow::Result<Journal> {
    decode(
        &read_optional_private(dir, JOURNAL_NAME, owner, MAX_MANIFEST_BYTES)?
            .context("missing transaction journal")?,
        tree,
    )
}

fn read_blob(dir: &File, owner: &Metadata, state: &FileState) -> anyhow::Result<Vec<u8>> {
    let bytes = read_fd(
        &checked_private_file(dir, &state.blob, owner, state.length)?,
        state.length,
    )?;
    ensure!(
        bytes.len() as u64 == state.length && hash(&bytes) == state.digest,
        "transaction blob digest mismatch"
    );
    Ok(bytes)
}

fn validate_all_blobs(dir: &File, owner: &Metadata, journal: &Journal) -> anyhow::Result<()> {
    for member in &journal.members {
        for state in [member.before.as_ref(), member.after.as_ref()]
            .into_iter()
            .flatten()
        {
            if !image_dropped(dir, member, state)? {
                read_blob(dir, owner, state)?;
            }
        }
    }
    Ok(())
}

/// Whether terminalize dropped this image of a member with no operation.
fn image_dropped(dir: &File, member: &Member, state: &FileState) -> anyhow::Result<bool> {
    Ok(member.operation.is_none() && inspect_at(dir, OsStr::new(&state.blob))?.is_none())
}

/// The bytes of `state`: its blob, or for a dropped image the live member
/// when it still matches `state`.
fn read_member_image(
    tree: TreeIo<'_>,
    dir: &File,
    owner: &Metadata,
    member: &Member,
    state: &FileState,
) -> anyhow::Result<Vec<u8>> {
    if !image_dropped(dir, member, state)? {
        return read_blob(dir, owner, state);
    }
    let plan = tree.plan_root_file_no_follow(Path::new(&member.path))?;
    match (
        plan.read_original_capped(state.length)?,
        plan.original_metadata(),
    ) {
        (CappedRead::Contents(bytes), Some(metadata)) if state.matches(&bytes, metadata) => {
            Ok(bytes)
        }
        _ => bail!("RecoveryConflict: member drift: {}", member.path),
    }
}

/// Unlink both images of every member with no operation, which no undo
/// restores. A schema migration keeps them: its revision proof reads every
/// image.
fn thin_terminal_undo(undo: &File, journal: &Journal) -> anyhow::Result<()> {
    if is_schema_migration(journal) {
        return Ok(());
    }
    for member in journal
        .members
        .iter()
        .filter(|member| member.operation.is_none())
    {
        for state in [member.before.as_ref(), member.after.as_ref()]
            .into_iter()
            .flatten()
        {
            if inspect_at(undo, OsStr::new(&state.blob))?.is_some() {
                unlink_at(undo, OsStr::new(&state.blob))?;
            }
        }
    }
    undo.sync_all()?;
    Ok(())
}

fn validate_fence_inventory(dir: &File, owner: &Metadata, journal: &Journal) -> anyhow::Result<()> {
    let mut allowed: BTreeSet<_> = [JOURNAL_NAME, JOURNAL_NEXT, SETUP_MARKER]
        .into_iter()
        .map(str::to_owned)
        .collect();
    for member in &journal.members {
        for state in [member.before.as_ref(), member.after.as_ref()]
            .into_iter()
            .flatten()
        {
            allowed.insert(state.blob.clone());
        }
    }
    for name in directory_names(dir, MAX_MEMBERS * 2 + 3)? {
        ensure!(allowed.contains(&name), "unexpected transaction artifact");
        checked_private_file(dir, &name, owner, MAX_BLOB_BYTES)?;
    }
    Ok(())
}

fn expire_undo(store: &File, key: &str, owner: &Metadata, tree: TreeIo<'_>) -> anyhow::Result<()> {
    let retired_name = format!("retired-{key}");
    if inspect_at(store, OsStr::new(key))?.is_some() {
        let undo = private_dir(store, key, owner, false)?;
        let journal = read_journal(&undo, owner, tree)?;
        ensure!(
            matches!(
                journal.phase,
                Phase::Committed | Phase::Aborted | Phase::RolledBack
            ),
            "cannot expire active undo"
        );
        validate_fence_inventory(&undo, owner, &journal)?;
        rename_noreplace_at(store, OsStr::new(key), store, OsStr::new(&retired_name))?;
        store.sync_all()?;
    }
    if inspect_at(store, OsStr::new(&retired_name))?.is_none() {
        return Ok(());
    }
    let retired = private_dir(store, &retired_name, owner, false)?;
    let names = directory_names(&retired, MAX_MEMBERS * 2 + 3)?;
    for name in &names {
        let blob = name.strip_suffix(".blob").is_some_and(|base| {
            base.len() == 5
                && matches!(base.as_bytes()[0], b'a' | b'b')
                && base.as_bytes()[1..].iter().all(u8::is_ascii_digit)
        });
        ensure!(
            blob || name == JOURNAL_NAME || name == JOURNAL_NEXT || name == SETUP_MARKER,
            "unexpected retired transaction member"
        );
        checked_private_file(&retired, name, owner, MAX_BLOB_BYTES)?;
    }
    for name in names {
        unlink_at(&retired, OsStr::new(&name))?;
    }
    retired.sync_all()?;
    remove_empty_dir(store, &retired_name, &retired)?;
    Ok(())
}

fn publish_fence(tree: TreeIo<'_>, owner: &Metadata) -> anyhow::Result<File> {
    ensure!(
        inspect_at(tree.root, OsStr::new(SETUP_STAGE))?.is_none(),
        "unfinished format2 setup stage"
    );
    let stage = private_dir(tree.root, SETUP_STAGE, owner, true)?;
    write_new(&stage, SETUP_MARKER, b"2\n", owner)?;
    stage.sync_all()?;
    tree.root.sync_all()?;
    fault(FaultPoint::SetupReady)?;
    rename_noreplace_at(
        tree.root,
        OsStr::new(SETUP_STAGE),
        tree.root,
        OsStr::new(TXN_DIR_NAME),
    )?;
    fault(FaultPoint::FencePublished)?;
    tree.root.sync_all()?;
    Ok(stage)
}

fn cleanup_setup_stage(tree: TreeIo<'_>, owner: &Metadata) -> anyhow::Result<bool> {
    if inspect_at(tree.root, OsStr::new(SETUP_STAGE))?.is_none() {
        return Ok(false);
    }
    ensure!(
        inspect_at(tree.root, OsStr::new(TXN_DIR_NAME))?.is_none(),
        "both active fence and setup stage exist"
    );
    let stage = private_dir(tree.root, SETUP_STAGE, owner, false)?;
    let names = directory_names(&stage, 2)?;
    for name in names {
        match name.as_str() {
            SETUP_MARKER => {
                let marker = read_optional_private(&stage, SETUP_MARKER, owner, 2)?
                    .context("setup stage marker disappeared")?;
                ensure!(b"2\n".starts_with(&marker), "invalid format2 setup marker");
            }
            JOURNAL_NEXT => {
                checked_private_file(&stage, &name, owner, MAX_MANIFEST_BYTES)?;
            }
            _ => bail!("unexpected setup stage member"),
        }
        unlink_at(&stage, OsStr::new(&name))?;
    }
    stage.sync_all()?;
    remove_empty_dir(tree.root, SETUP_STAGE, &stage)?;
    Ok(true)
}

fn remove_empty_dir(parent: &File, name: &str, directory: &File) -> anyhow::Result<()> {
    let current = inspect_at(parent, OsStr::new(name))?.context("owned directory disappeared")?;
    ensure!(
        same_inode(&current.metadata()?, &directory.metadata()?),
        "owned directory replaced"
    );
    let name = CString::new(name)?;
    // SAFETY: parent is an open directory and name is a NUL-terminated basename.
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    parent.sync_all()?;
    Ok(())
}

fn unix_seconds() -> anyhow::Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn directory_names(dir: &File, cap: usize) -> anyhow::Result<Vec<String>> {
    directory_entries(dir, cap)?
        .into_iter()
        .map(|name| {
            name.into_string()
                .ok()
                .context("non-UTF8 transaction artifact")
        })
        .collect()
}

/// The member names of `dir` as raw bytes, sorted, for a scan that skips a
/// name [`directory_names`] would refuse.
fn directory_entries(dir: &File, cap: usize) -> anyhow::Result<Vec<OsString>> {
    let file = reopen_inspected(dir, libc::O_RDONLY | libc::O_DIRECTORY)?;
    // SAFETY: file holds a valid descriptor; fcntl duplicates it without borrowing memory.
    let raw_fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    ensure!(raw_fd >= 0, "cannot duplicate transaction directory fd");
    // SAFETY: raw_fd is a fresh, owned directory descriptor transferred to DIR on success.
    let raw = unsafe { libc::fdopendir(raw_fd) };
    if raw.is_null() {
        // SAFETY: fdopendir failed, so ownership of the valid duplicate remains here.
        drop(unsafe { File::from_raw_fd(raw_fd) });
        return Err(io::Error::last_os_error().into());
    }
    struct Stream(*mut libc::DIR);
    impl Drop for Stream {
        fn drop(&mut self) {
            // SAFETY: Stream exclusively owns the non-null DIR pointer from fdopendir.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let stream = Stream(raw);
    let mut names = Vec::new();
    loop {
        // SAFETY: errno is thread-local; clearing it distinguishes EOF from readdir failure.
        unsafe {
            *libc::__errno_location() = 0;
        }
        // SAFETY: stream owns a live DIR and this loop is its only accessor.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            if io::Error::last_os_error().raw_os_error() != Some(0) {
                return Err(io::Error::last_os_error().into());
            }
            break;
        }
        // SAFETY: a non-null readdir entry contains a NUL-terminated d_name valid until
        // the next readdir call; the bytes are consumed before that call.
        let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        ensure!(
            names.len() < cap,
            "transaction directory inventory budget exceeded"
        );
        names.push(OsStr::from_bytes(bytes).to_owned());
    }
    names.sort();
    Ok(names)
}

fn remove_setup(root: &File, fence: &File, owner: &Metadata) -> anyhow::Result<()> {
    let names = directory_names(fence, 2)?;
    for name in &names {
        ensure!(
            name == SETUP_MARKER || name == JOURNAL_NEXT,
            "unexpected incomplete transaction artifact"
        );
        checked_private_file(fence, name, owner, MAX_MANIFEST_BYTES)?;
    }
    let current = inspect_at(root, OsStr::new(TXN_DIR_NAME))?.context("setup fence disappeared")?;
    ensure!(
        same_inode(&current.metadata()?, &fence.metadata()?),
        "setup fence replaced"
    );
    ensure!(
        inspect_at(root, OsStr::new(SETUP_STAGE))?.is_none(),
        "setup cleanup stage already exists"
    );
    rename_noreplace_at(
        root,
        OsStr::new(TXN_DIR_NAME),
        root,
        OsStr::new(SETUP_STAGE),
    )?;
    fault(FaultPoint::SetupCleanupPublished)?;
    root.sync_all()?;
    for name in names {
        unlink_at(fence, OsStr::new(&name))?;
    }
    fault(FaultPoint::SetupCleanupMemberUnlinked)?;
    fence.sync_all()?;
    remove_empty_dir(root, SETUP_STAGE, fence)?;
    Ok(())
}

fn remove_unpublished_setup(
    root: &File,
    fence: &File,
    owner: &Metadata,
    journal: &Journal,
) -> anyhow::Result<()> {
    // validate_journal_receipt proved no member was promoted, so the members
    // were never touched and their inodes need no check: an editor save after
    // the crash is not drift. Retain the decoded Setup intent until every
    // partial blob is durably gone, so a death during cleanup repeats the proof.
    for member in &journal.members {
        for state in [member.before.as_ref(), member.after.as_ref()]
            .into_iter()
            .flatten()
        {
            if inspect_at(fence, OsStr::new(&state.blob))?.is_some() {
                checked_private_file(fence, &state.blob, owner, state.length)?;
                unlink_at(fence, OsStr::new(&state.blob))?;
            }
        }
    }
    fence.sync_all()?;
    if inspect_at(fence, OsStr::new(JOURNAL_NEXT))?.is_some() {
        unlink_at(fence, OsStr::new(JOURNAL_NEXT))?;
    }
    unlink_at(fence, OsStr::new(JOURNAL_NAME))?;
    fence.sync_all()?;
    remove_setup(root, fence, owner)
}

/// Migration and cluster replica writes must not fail on the operator cap.
fn undo_budget_exempt(origin: &str) -> bool {
    matches!(origin, "migration" | "cluster")
}

/// Add the bytes of every undo directory in this namespace to the agent
/// point of its key in `usage`; a directory with no agent receipt counts as
/// the operator's. A malformed undo directory counts 0 bytes and is skipped
/// with a warning.
fn scan_undo_usage(
    tree: TreeIo<'_>,
    store: &File,
    owner: &Metadata,
    usage: &mut StoreUsage,
) -> anyhow::Result<()> {
    // ponytail: full scan, up to (MAX_RECEIPTS + AGENT_MAX_RECEIPTS) x (2 x MAX_MEMBERS + 3) stats (~50 M) per write for this namespace; keep a running total in the store if writes get slow.
    for entry in directory_entries(store, STORE_LISTING_CAP)? {
        let name = match entry.into_string() {
            Ok(name) => name,
            Err(entry) => {
                let path = undo_path(tree, &entry.to_string_lossy());
                // Debug escapes control characters a planted name can carry.
                tracing::warn!(
                    path = ?path,
                    "skipped a policy undo store entry whose name is not UTF-8; it counts 0 bytes"
                );
                usage.skipped.push(path);
                continue;
            }
        };
        let key = name.strip_prefix("retired-").unwrap_or(&name);
        if !is_hash(key) {
            continue;
        }
        match undo_directory_bytes(store, &name, owner) {
            Ok(bytes) => {
                let share = match usage.agent_points.get_mut(key) {
                    Some(point) => {
                        point.undo_bytes += bytes;
                        &mut usage.agent
                    }
                    None => &mut usage.operator,
                };
                share.undo_bytes = share
                    .undo_bytes
                    .checked_add(bytes)
                    .context("undo budget overflow")?;
            }
            Err(error) => {
                let path = undo_path(tree, &name);
                tracing::warn!(
                    path = ?path,
                    error = %format!("{error:#}"),
                    "skipped a malformed policy undo store entry; it counts 0 bytes"
                );
                usage.skipped.push(path);
            }
        }
    }
    Ok(())
}

/// Refuse an operator write whose undo data would push the operator share
/// past `cap`. Agent data never counts here.
fn ensure_undo_budget(usage: &StoreUsage, incoming: u64, cap: u64) -> anyhow::Result<()> {
    let used = usage.operator.undo_bytes;
    ensure!(
        used.checked_add(incoming).is_some_and(|total| total <= cap),
        PreIntentRefusal::UndoCapacity(format!(
            "retained undo data {used} B + {incoming} B exceeds {cap} B; it frees as receipts expire 24 h after each write"
        ))
    );
    Ok(())
}

fn undo_directory_bytes(store: &File, name: &str, owner: &Metadata) -> anyhow::Result<u64> {
    let dir = private_dir(store, name, owner, false)?;
    let mut used = 0_u64;
    for member in directory_names(&dir, MAX_MEMBERS * 2 + 3)? {
        // O_PATH without following symlinks: fstat sees the entry itself.
        let meta = open_at(&dir, OsStr::new(&member), libc::O_PATH, 0)?.metadata()?;
        if meta.is_file() {
            used = used
                .checked_add(meta.len())
                .context("undo budget overflow")?;
        }
    }
    Ok(used)
}

#[cfg(not(test))]
fn undo_cap() -> u64 {
    MAX_UNDO_BYTES
}

#[cfg(test)]
thread_local! {
    static TEST_UNDO_CAP: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    static TEST_RECEIPT_CAP: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static TEST_AGENT_SHARE_CAP: std::cell::Cell<Option<(usize, u64)>> = const { std::cell::Cell::new(None) };
    static TEST_SPACE: std::cell::Cell<[Option<SpaceStat>; 2]> = const { std::cell::Cell::new([None; 2]) };
}

#[cfg(test)]
fn undo_cap() -> u64 {
    TEST_UNDO_CAP
        .with(std::cell::Cell::get)
        .unwrap_or(MAX_UNDO_BYTES)
}

#[cfg(test)]
pub(crate) fn set_undo_cap_for_test(cap: Option<u64>) {
    TEST_UNDO_CAP.with(|cell| cell.set(cap));
}

#[cfg(not(test))]
fn receipt_cap() -> usize {
    MAX_RECEIPTS
}

#[cfg(test)]
fn receipt_cap() -> usize {
    TEST_RECEIPT_CAP
        .with(std::cell::Cell::get)
        .unwrap_or(MAX_RECEIPTS)
}

#[cfg(test)]
pub(crate) fn set_receipt_cap_for_test(cap: Option<usize>) {
    TEST_RECEIPT_CAP.with(|cell| cell.set(cap));
}

/// The receipts and undo bytes the agent share holds.
#[cfg(not(test))]
fn agent_share_cap() -> ShareUsage {
    ShareUsage {
        receipts: AGENT_MAX_RECEIPTS,
        undo_bytes: AGENT_MAX_UNDO_BYTES,
    }
}

#[cfg(test)]
fn agent_share_cap() -> ShareUsage {
    let (receipts, undo_bytes) = TEST_AGENT_SHARE_CAP
        .with(std::cell::Cell::get)
        .unwrap_or((AGENT_MAX_RECEIPTS, AGENT_MAX_UNDO_BYTES));
    ShareUsage {
        receipts,
        undo_bytes,
    }
}

/// Override the agent share's (receipts, undo bytes) cap on this thread.
#[cfg(test)]
pub(crate) fn set_agent_share_cap_for_test(cap: Option<(usize, u64)>) {
    TEST_AGENT_SHARE_CAP.with(|cell| cell.set(cap));
}

/// A filesystem a transaction writes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpaceTarget {
    /// The config tree: the fence, its blobs, staging and the undo store.
    Tree,
    /// The receipt store, below the node-local state directory.
    Receipts,
}

impl std::fmt::Display for SpaceTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Tree => "config tree",
            Self::Receipts => "receipt store",
        })
    }
}

/// The device and the free and total space of one filesystem.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SpaceStat {
    pub(crate) device: u64,
    pub(crate) free_bytes: u64,
    pub(crate) total_bytes: u64,
    pub(crate) free_inodes: u64,
    pub(crate) total_inodes: u64,
}

/// What a transaction would leave short on one filesystem.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Shortfall {
    pub(crate) free_bytes: u64,
    pub(crate) need_bytes: u64,
    pub(crate) reserve_bytes: u64,
    pub(crate) free_inodes: u64,
    pub(crate) need_inodes: u64,
    /// 0 when the filesystem reports no inode count; inodes are then unchecked.
    pub(crate) reserve_inodes: u64,
}

impl std::fmt::Display for Shortfall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} B free, {} B needed plus a {} B reserve",
            self.free_bytes, self.need_bytes, self.reserve_bytes
        )?;
        if self.reserve_inodes != 0 {
            write!(
                f,
                "; {} inodes free, {} needed plus a {} reserve",
                self.free_inodes, self.need_inodes, self.reserve_inodes
            )?;
        }
        Ok(())
    }
}

/// Admit a need only when the reserve stays free: max(64 MiB, min(1 %,
/// 1 GiB)) bytes and max(1024, 1 %) inodes. Inodes are unchecked when the
/// filesystem reports none, as btrfs does.
fn space_verdict(stat: SpaceStat, need_bytes: u64, need_inodes: u64) -> Result<(), Shortfall> {
    let reserve_bytes = (stat.total_bytes / 100).clamp(64 << 20, 1 << 30);
    let reserve_inodes = match stat.total_inodes {
        0 => 0,
        total => (total / 100).max(1024),
    };
    let bytes_ok = stat.free_bytes >= need_bytes.saturating_add(reserve_bytes);
    let inodes_ok =
        reserve_inodes == 0 || stat.free_inodes >= need_inodes.saturating_add(reserve_inodes);
    if bytes_ok && inodes_ok {
        return Ok(());
    }
    Err(Shortfall {
        free_bytes: stat.free_bytes,
        need_bytes,
        reserve_bytes,
        free_inodes: stat.free_inodes,
        need_inodes,
        reserve_inodes,
    })
}

fn space_stat(target: SpaceTarget, directory: &File) -> anyhow::Result<SpaceStat> {
    #[cfg(test)]
    if let Some(stat) = TEST_SPACE.with(std::cell::Cell::get)[target as usize] {
        return Ok(stat);
    }
    let _ = target;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: directory is a valid descriptor and stat points to writable statvfs storage.
    if unsafe { libc::fstatvfs(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful fstatvfs initialized the complete output structure.
    let stat = unsafe { stat.assume_init() };
    Ok(SpaceStat {
        device: directory.metadata()?.dev(),
        free_bytes: stat.f_bavail.saturating_mul(stat.f_frsize),
        total_bytes: stat.f_blocks.saturating_mul(stat.f_frsize),
        free_inodes: stat.f_favail,
        total_inodes: stat.f_files,
    })
}

/// Report `stat` for `target` instead of the filesystem's own; `None` asks
/// the filesystem again.
#[cfg(test)]
pub(crate) fn set_space_for_test(target: SpaceTarget, stat: Option<SpaceStat>) {
    TEST_SPACE.with(|space| {
        let mut stats = space.get();
        stats[target as usize] = stat;
        space.set(stats);
    });
}

/// Refuse before the fence when the config tree or the receipt store would
/// drop below its reserve. The tree needs the blob bytes twice plus one
/// journal, and a file per blob, three per changed member and 16 more; the
/// receipt store needs two receipt writes. A filesystem that holds both is
/// checked once, for the sum.
fn preflight_space(
    tree: TreeIo<'_>,
    receipts: &ReceiptStore,
    blob_bytes: u64,
    blob_files: usize,
    members: &[Member],
) -> anyhow::Result<()> {
    let changed = members
        .iter()
        .filter(|member| member.operation.is_some())
        .count();
    let tree_need = (
        blob_bytes
            .saturating_mul(2)
            .saturating_add(MAX_MANIFEST_BYTES),
        (blob_files + 3 * changed + 16) as u64,
    );
    let receipt_need = (2 * MAX_MANIFEST_BYTES, 2);
    let tree_stat = space_stat(SpaceTarget::Tree, tree.root)?;
    let receipt_stat = space_stat(SpaceTarget::Receipts, &receipts.directory)?;
    let check = |filesystem: SpaceTarget, stat: SpaceStat, (bytes, inodes): (u64, u64)| {
        space_verdict(stat, bytes, inodes).map_err(|shortfall| PreIntentRefusal::Space {
            filesystem,
            path: match filesystem {
                SpaceTarget::Tree => tree.identity.root.clone(),
                SpaceTarget::Receipts => receipts.path.clone(),
            },
            shortfall,
        })
    };
    if tree_stat.device == receipt_stat.device {
        let sum = (
            tree_need.0.saturating_add(receipt_need.0),
            tree_need.1 + receipt_need.1,
        );
        check(SpaceTarget::Tree, tree_stat, sum)?;
    } else {
        check(SpaceTarget::Tree, tree_stat, tree_need)?;
        check(SpaceTarget::Receipts, receipt_stat, receipt_need)?;
    }
    Ok(())
}

/// Declare `FaultPoint` and, for tests, `FaultPoint::ALL` from one list, so
/// the list cannot miss a point.
macro_rules! fault_points {
    ($($(#[$doc:meta])* $point:ident,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum FaultPoint {
            $($(#[$doc])* $point,)*
        }

        #[cfg(test)]
        impl FaultPoint {
            pub(crate) const ALL: &[FaultPoint] = &[$(FaultPoint::$point,)*];
        }
    };
}

fault_points! {
    AfterPreparedReceiptHook,
    SetupReady,
    FencePublished,
    SetupCleanupPublished,
    SetupCleanupMemberUnlinked,
    WriteBlob,
    BeforeBlobFsync,
    AfterBlobFsync,
    JournalRename,
    JournalFsync,
    BeforePromotion,
    AfterStagingLink,
    AfterPromotion,
    BeforeAnonymousInodeFsync,
    AfterAnonymousInodeFsync,
    BeforeStagingLink,
    BeforeStagingLinkParentFsync,
    AfterStagingLinkParentFsync,
    BeforePromotionRename,
    AfterPromotionRename,
    BeforePostRenameParentFsync,
    AfterPostRenameParentFsync,
    BeforeRollbackStageLink,
    AfterRollbackStageLink,
    BeforeRollbackStageUnlink,
    AfterRollbackStageUnlink,
    RollbackReady,
    BeforeRollbackRestoreRename,
    AfterRollbackRestoreRename,
    BeforeRollbackRestoreParentFsync,
    AfterRollbackRestoreParentFsync,
    BeforeTerminalRename,
    AfterTerminalRename,
    RootFsync,
    /// Any receipt write, the prepared receipt after the fence first.
    ReceiptWrite,
}

#[cfg(test)]
impl FaultPoint {
    /// The point whose `Debug` name is `name`.
    pub(crate) fn named(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|point| format!("{point:?}") == name)
    }
}

fn atomic_write_boundary(boundary: AtomicWriteBoundary) -> Result<(), String> {
    let point = match boundary {
        AtomicWriteBoundary::BeforeAnonymousInodeFsync => FaultPoint::BeforeAnonymousInodeFsync,
        AtomicWriteBoundary::AfterAnonymousInodeFsync => FaultPoint::AfterAnonymousInodeFsync,
        AtomicWriteBoundary::BeforeStagingLink => FaultPoint::BeforeStagingLink,
        AtomicWriteBoundary::AfterStagingLink => FaultPoint::AfterStagingLink,
        AtomicWriteBoundary::BeforeStagingLinkParentFsync => {
            FaultPoint::BeforeStagingLinkParentFsync
        }
        AtomicWriteBoundary::AfterStagingLinkParentFsync => FaultPoint::AfterStagingLinkParentFsync,
        AtomicWriteBoundary::BeforePromotionRename => FaultPoint::BeforePromotionRename,
        AtomicWriteBoundary::AfterPromotionRename => FaultPoint::AfterPromotionRename,
        AtomicWriteBoundary::BeforePostRenameParentFsync => FaultPoint::BeforePostRenameParentFsync,
        AtomicWriteBoundary::AfterPostRenameParentFsync => FaultPoint::AfterPostRenameParentFsync,
    };
    fault(point).map_err(|error| format!("{error:#}"))
}

fn fault(point: FaultPoint) -> anyhow::Result<()> {
    #[cfg(test)]
    TEST_KILL.with(|kill| {
        let mut configured = kill.borrow_mut();
        if let Some((expected, remaining)) = configured.as_mut() {
            if *expected == point {
                if *remaining == 0 {
                    // SAFETY: getpid returns this process and kill accepts SIGKILL for it.
                    unsafe {
                        libc::kill(libc::getpid(), libc::SIGKILL);
                    }
                }
                *remaining = remaining.saturating_sub(1);
            }
        }
    });
    #[cfg(test)]
    TEST_FAULT.with(|fault| -> anyhow::Result<()> {
        let mut configured = fault.borrow_mut();
        if let Some((expected, remaining)) = configured.as_mut() {
            if *expected == point {
                if *remaining == 0 {
                    *configured = None;
                    return Err(io::Error::from_raw_os_error(libc::ENOSPC).into());
                }
                *remaining -= 1;
            }
        }
        Ok(())
    })?;
    let _ = point;
    Ok(())
}

#[cfg(test)]
thread_local! { static TEST_FAULT: RefCell<Option<(FaultPoint, usize)>> = const { RefCell::new(None) }; }

/// Fail `point` with ENOSPC on its `skip + 1`th pass on this thread, once.
#[cfg(test)]
pub(crate) fn fail_at_for_test(point: FaultPoint, skip: usize) {
    TEST_FAULT.with(|fault| *fault.borrow_mut() = Some((point, skip)));
}

/// SIGKILL this process at `point` on its `skip + 1`th pass on this thread.
#[cfg(test)]
pub(crate) fn kill_at_for_test(point: FaultPoint, skip: usize) {
    TEST_KILL.with(|kill| *kill.borrow_mut() = Some((point, skip)));
}

#[cfg(test)]
pub(crate) fn fail_after_prepared_for_test() {
    TEST_FAULT.with(|fault| *fault.borrow_mut() = Some((FaultPoint::AfterPreparedReceiptHook, 0)));
}

#[cfg(test)]
pub(crate) fn fail_at_promotion_for_test() {
    TEST_FAULT.with(|fault| *fault.borrow_mut() = Some((FaultPoint::AfterPromotion, 0)));
}

#[cfg(test)]
pub(crate) fn fail_at_root_fsync_for_test() {
    TEST_FAULT.with(|fault| *fault.borrow_mut() = Some((FaultPoint::RootFsync, 0)));
}

#[cfg(test)]
pub(crate) fn kill_after_terminal_rename_for_test() {
    TEST_KILL.with(|kill| *kill.borrow_mut() = Some((FaultPoint::AfterTerminalRename, 0)));
}

#[cfg(test)]
pub(crate) fn kill_before_first_blob_fsync_for_test() {
    TEST_KILL.with(|kill| *kill.borrow_mut() = Some((FaultPoint::BeforeBlobFsync, 0)));
}

#[cfg(test)]
pub(crate) fn kill_before_prepared_receipt_for_test() {
    TEST_KILL.with(|kill| *kill.borrow_mut() = Some((FaultPoint::JournalFsync, 1)));
}

#[cfg(test)]
pub(crate) fn fail_after_rollback_intent_for_test() {
    TEST_FAULT.with(|fault| *fault.borrow_mut() = Some((FaultPoint::JournalFsync, 0)));
}

#[cfg(test)]
thread_local! { static TEST_KILL: RefCell<Option<(FaultPoint, usize)>> = const { RefCell::new(None) }; }

/// Add one to every `device` and `*_device` number in the JSON records at or
/// below `path`, as a reboot that renumbers devices does. Files are rewritten
/// in place, so they keep their inode, owner, mode and link count. Returns the
/// number of files changed.
#[cfg(test)]
pub(crate) fn shift_devices_for_test(path: &Path) -> usize {
    fn shift(value: &mut serde_json::Value) -> bool {
        let mut changed = false;
        match value {
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    match value.as_u64() {
                        Some(device) if key == "device" || key.ends_with("_device") => {
                            *value = device.wrapping_add(1).into();
                            changed = true;
                        }
                        _ => changed |= shift(value),
                    }
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    changed |= shift(item);
                }
            }
            _ => {}
        }
        changed
    }
    let meta = std::fs::symlink_metadata(path).unwrap();
    if meta.is_dir() {
        return std::fs::read_dir(path)
            .unwrap()
            .map(|entry| shift_devices_for_test(&entry.unwrap().path()))
            .sum();
    }
    if !meta.is_file() || path.extension() != Some(OsStr::new("json")) {
        return 0;
    }
    let Ok(mut json) = serde_json::from_slice(&std::fs::read(path).unwrap()) else {
        return 0;
    };
    if !shift(&mut json) {
        return 0;
    }
    std::fs::write(path, serde_json::to_vec(&json).unwrap()).unwrap();
    1
}

#[cfg(test)]
mod tests;

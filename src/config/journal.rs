//! The policy journal. The policy write engine appends one
//! intent to `audit.log` before it prepares an apply, and a refused record
//! when that apply then stops before any file changes. Both are
//! `policy_journal` audit records; the operator-rules recovery scan skips
//! them.
//!
//! Call these functions with the config write lock released: the audit file
//! lock they take blocks with no timeout.
//!
//! [`read_journal`] is the read side: it joins the intents with the
//! operator-rules lines of the same log and with the live receipts.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Error, ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::audit::{
    audit_files, cut_audit_text, verify_uor_event, AuditEvent, AuditRecord, AuditResult,
    AuditWriter, UorAuditPersistence, UorOperationAuditEvent, MAX_AUDIT_LINE_BYTES,
};
use super::policy_transaction::{BaseReceipt, Persistence};
use crate::tui::text::terminal_safe;

/// Max bytes of one journal line in `audit.log`, newline included. An intent
/// past it is cut into parts.
pub const MAX_JOURNAL_LINE_BYTES: usize = 60 * 1024;
/// Max bytes of all the lines of one intent, newlines included. An inverse
/// operation past it is left out; operations past it refuse the intent.
pub const MAX_JOURNAL_INTENT_BYTES: usize = 256 * 1024;

/// Max entries of one [`read_journal`] page.
pub const MAX_JOURNAL_PAGE_ENTRIES: usize = 50;
/// Max bytes of the JSON array of the entries of one [`read_journal`] page.
pub const MAX_JOURNAL_PAGE_BYTES: usize = 32 * 1024;
/// The journal holds the intents created this long before the read.
pub const JOURNAL_RETENTION_SECONDS: u64 = 7 * 24 * 60 * 60;

/// Max ids [`JournalEntities`] lists over all its classes.
pub const MAX_JOURNAL_ENTITY_IDS: usize = 64;

/// Max bytes of the actor, the request id and the credential id.
const MAX_JOURNAL_ID_BYTES: usize = 256;
/// Max bytes kept of one operation in short form.
const MAX_JOURNAL_OPERATION_BYTES: usize = 512;
/// Max bytes kept of a refusal reason.
const MAX_JOURNAL_REASON_BYTES: usize = 1024;
/// Object keys an inverse operation must never carry: secrets and the
/// operator's personal data stay out of the append-only log.
const FORBIDDEN_INVERSE_KEYS: [&str; 5] =
    ["token", "token_hash", "credential_hash", "owner", "notes"];

/// What the engine records before it prepares an apply. The receipt binds to
/// it by the key (`actor`, `request_id`) and `payload_hash`.
#[derive(Debug, Clone)]
pub struct JournalIntent {
    pub actor: String,
    pub request_id: String,
    pub credential_id: Option<String>,
    pub tier: u8,
    /// The operator who approved the plan.
    pub approved_by: Option<JournalApproval>,
    /// The level of the agent credential that made the plan; `None` for an
    /// operator's apply.
    pub level: Option<String>,
    pub created_unix_seconds: u64,
    /// The operations in short form, one line of text each.
    pub operations: Vec<String>,
    /// The typed operations that undo the apply. Empty when the apply
    /// recorded none; the entry then reads as inverse incomplete.
    pub inverse: Vec<Value>,
    /// Lowercase hex SHA-256 of the transaction payload.
    pub payload_hash: String,
}

/// The ids the entity operations of an intent name, by class: a reader
/// learns what changed without parsing the operations. Each list is sorted,
/// without duplicates; past [`MAX_JOURNAL_ENTITY_IDS`] in all, the rest are
/// left out and `truncated` is set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntities {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// The IPC peer that approved a tier-2 plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalApproval {
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// One `policy_journal` line, in [`AuditRecord::policy_journal`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JournalLine {
    Intent(JournalIntentPart),
    Refused(JournalRefusal),
}

/// One line of an intent. Every part repeats the header, so a reader joins
/// the parts by key, `payload_hash` and `part`. Parts may span a rotation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalIntentPart {
    pub actor: String,
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    pub tier: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<JournalApproval>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    pub created_unix_seconds: u64,
    pub payload_hash: String,
    /// The number of this line, from 1, and the line count of the intent.
    pub part: u32,
    pub parts: u32,
    /// False when the intent recorded no inverse, or an inverse operation
    /// too large for a line or for [`MAX_JOURNAL_INTENT_BYTES`] was left
    /// out: the entry cannot drive a reverse plan.
    pub inverse_complete: bool,
    pub operations: Vec<String>,
    pub inverse: Vec<Value>,
    /// On part 1 only, and only when an operation names an entity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entities: Option<Box<JournalEntities>>,
}

/// "Refused, nothing written": the apply of the intent with this key and
/// `payload_hash` stopped before any file changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalRefusal {
    pub actor: String,
    pub request_id: String,
    pub payload_hash: String,
    pub reason: String,
}

/// Append `intent` to the audit log, cut into lines of at most
/// [`MAX_JOURNAL_LINE_BYTES`], each synced to disk, and at most
/// [`MAX_JOURNAL_INTENT_BYTES`] in all. Text is stored with its
/// terminal-unsafe characters replaced, and each operation cut to 512 bytes.
/// Fails with `InvalidInput`, writing nothing, when the key or
/// `payload_hash` is malformed, an inverse operation carries a forbidden
/// key, or the operations alone pass [`MAX_JOURNAL_INTENT_BYTES`]. If a
/// later part fails to append, the earlier parts stay and the entry reads
/// as incomplete.
pub fn append_journal_intent(writer: &AuditWriter, intent: &JournalIntent) -> std::io::Result<()> {
    append_journal_intent_with(writer, intent, &JournalEntities::default())
}

/// [`append_journal_intent`] with the ids its operations name on part 1,
/// scrubbed like the operations.
pub fn append_journal_intent_with(
    writer: &AuditWriter,
    intent: &JournalIntent,
    entities: &JournalEntities,
) -> std::io::Result<()> {
    check_binding(&intent.actor, &intent.request_id, &intent.payload_hash)?;
    if let Some(credential_id) = &intent.credential_id {
        check_id(credential_id, "credential id")?;
    }
    let mut inverse = intent.inverse.clone();
    for value in &mut inverse {
        scrub_value(value)?;
    }
    let mut header = JournalIntentPart {
        actor: intent.actor.clone(),
        request_id: intent.request_id.clone(),
        credential_id: intent.credential_id.clone(),
        tier: intent.tier,
        approved_by: intent.approved_by.clone().map(|mut approval| {
            approval.request_id = approval
                .request_id
                .map(|id| scrub_text(&id, MAX_JOURNAL_ID_BYTES));
            approval
        }),
        level: intent.level.clone(),
        created_unix_seconds: intent.created_unix_seconds,
        payload_hash: intent.payload_hash.clone(),
        part: u32::MAX,
        parts: u32::MAX,
        inverse_complete: false,
        operations: Vec::new(),
        inverse: Vec::new(),
        entities: None,
    };
    let entities = journal_entities(entities).map(Box::new);
    let template = AuditRecord::new(AuditEvent::PolicyJournal, AuditResult::Ok);
    let encode = |line: JournalLine| {
        let mut record = template.clone();
        record.policy_journal = Some(line);
        let bytes = serde_json::to_string(&record).map_err(Error::other)?.len() + 1;
        Ok::<_, Error>((record, bytes))
    };
    // Each item adds its JSON and at most one comma to the empty header line.
    let header_bytes = encode(JournalLine::Intent(header.clone()))?.1;
    let room = MAX_JOURNAL_LINE_BYTES.saturating_sub(header_bytes);
    let mut parts = vec![(Vec::new(), Vec::new())];
    // Part 1 starts with the entities in it.
    let extra = encode(JournalLine::Intent(JournalIntentPart {
        entities: entities.clone(),
        ..header.clone()
    }))?
    .1 - header_bytes;
    let (mut used, mut total) = (extra, header_bytes + extra);
    // The part an item of `cost` bytes goes into, or None when it would take
    // the intent past MAX_JOURNAL_INTENT_BYTES.
    let mut take = |cost: usize, parts: &mut Vec<(Vec<String>, Vec<Value>)>| {
        let opens = used > 0 && used + cost > room;
        let added = cost + if opens { header_bytes } else { 0 };
        if total + added > MAX_JOURNAL_INTENT_BYTES {
            return None;
        }
        if opens {
            parts.push((Vec::new(), Vec::new()));
            used = 0;
        }
        used += cost;
        total += added;
        Some(parts.len() - 1)
    };
    for operation in &intent.operations {
        let operation = scrub_text(operation, MAX_JOURNAL_OPERATION_BYTES);
        let part = take(json_len(&operation)? + 1, &mut parts)
            .ok_or_else(|| invalid("journal intent operations exceed the journal intent limit"))?;
        parts[part].0.push(operation);
    }
    header.inverse_complete = !inverse.is_empty() || intent.operations.is_empty();
    for value in inverse {
        let cost = json_len(&value)? + 1;
        let part = if cost > room {
            None
        } else {
            take(cost, &mut parts)
        };
        match part {
            Some(part) => parts[part].1.push(value),
            None => header.inverse_complete = false,
        }
    }

    let count =
        u32::try_from(parts.len()).map_err(|_| invalid("journal intent has too many parts"))?;
    let mut records = Vec::with_capacity(parts.len());
    for (number, (operations, inverse)) in (1..).zip(parts) {
        let (record, bytes) = encode(JournalLine::Intent(JournalIntentPart {
            part: number,
            parts: count,
            operations,
            inverse,
            entities: if number == 1 { entities.clone() } else { None },
            ..header.clone()
        }))?;
        if bytes > MAX_JOURNAL_LINE_BYTES {
            return Err(invalid(
                "journal intent line exceeds the journal line limit",
            ));
        }
        records.push(record);
    }
    for record in &records {
        writer.append(record)?;
    }
    Ok(())
}

/// `entities` scrubbed, sorted, without duplicates and cut to
/// [`MAX_JOURNAL_ENTITY_IDS`] in all, or `None` when it lists no id.
fn journal_entities(entities: &JournalEntities) -> Option<JournalEntities> {
    let mut out = entities.clone();
    let mut room = MAX_JOURNAL_ENTITY_IDS;
    for ids in [
        &mut out.devices,
        &mut out.groups,
        &mut out.labels,
        &mut out.profiles,
    ] {
        for id in ids.iter_mut() {
            *id = scrub_text(id, MAX_JOURNAL_ID_BYTES);
        }
        ids.sort();
        ids.dedup();
        if ids.len() > room {
            ids.truncate(room);
            out.truncated = true;
        }
        room -= ids.len();
    }
    (out != JournalEntities::default()).then_some(out)
}

/// Append "refused, nothing written" for `intent`: its apply stopped before
/// any file changed. `reason` is stored scrubbed and cut to 1 KiB. The
/// journal read path returns it to REST and MCP clients, so pass the
/// client-facing message of the refusal, never the storage error chain with
/// its paths, uids, PIDs or command lines.
pub fn append_journal_refused(
    writer: &AuditWriter,
    intent: &JournalIntent,
    reason: &str,
) -> std::io::Result<()> {
    check_binding(&intent.actor, &intent.request_id, &intent.payload_hash)?;
    let mut record = AuditRecord::new(AuditEvent::PolicyJournal, AuditResult::Rejected);
    record.policy_journal = Some(JournalLine::Refused(JournalRefusal {
        actor: intent.actor.clone(),
        request_id: intent.request_id.clone(),
        payload_hash: intent.payload_hash.clone(),
        reason: scrub_text(reason, MAX_JOURNAL_REASON_BYTES),
    }));
    writer.append(&record)
}

/// The key and `payload_hash` bind the receipt to the intent, so they are
/// refused, never rewritten, when malformed.
fn check_binding(actor: &str, request_id: &str, payload_hash: &str) -> std::io::Result<()> {
    check_id(actor, "actor")?;
    check_id(request_id, "request id")?;
    if payload_hash.len() != 64
        || !payload_hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(invalid(
            "journal payload hash is not a lowercase hex SHA-256",
        ));
    }
    Ok(())
}

fn check_id(value: &str, field: &str) -> std::io::Result<()> {
    if value.is_empty() || value.len() > MAX_JOURNAL_ID_BYTES || terminal_safe(value) != value {
        return Err(invalid(&format!(
            "journal {field} is empty, too long or holds terminal-unsafe characters"
        )));
    }
    Ok(())
}

fn scrub_text(value: &str, max: usize) -> String {
    let mut text = terminal_safe(value).into_owned();
    cut_audit_text(&mut text, max);
    text
}

fn scrub_value(value: &mut Value) -> std::io::Result<()> {
    match value {
        Value::String(text) => *text = terminal_safe(text).into_owned(),
        Value::Array(items) => {
            for item in items {
                scrub_value(item)?;
            }
        }
        Value::Object(map) => {
            for (key, mut item) in std::mem::take(map) {
                if FORBIDDEN_INVERSE_KEYS.contains(&key.as_str()) {
                    return Err(invalid(&format!(
                        "journal inverse operation carries the forbidden key {key}"
                    )));
                }
                scrub_value(&mut item)?;
                map.insert(terminal_safe(&key).into_owned(), item);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

fn json_len(value: &impl Serialize) -> std::io::Result<usize> {
    Ok(serde_json::to_vec(value).map_err(Error::other)?.len())
}

fn invalid(message: &str) -> Error {
    Error::new(ErrorKind::InvalidInput, message.to_owned())
}

/// A page request of [`read_journal`].
#[derive(Debug, Clone)]
pub struct JournalQuery {
    /// The `next_cursor` of the previous page; `None` for the newest page.
    pub before: Option<JournalCursor>,
    /// Entries are aged against this time.
    pub now_unix_seconds: u64,
}

/// The sort key of an entry; pages run from the largest key down.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct JournalCursor {
    pub created_unix_seconds: u64,
    pub actor: String,
    pub request_id: String,
    pub payload_hash: String,
}

/// One page of the journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalPage {
    /// Newest first.
    pub entries: Vec<JournalEntry>,
    /// Set when older entries remain: the `before` of the next page.
    pub next_cursor: Option<JournalCursor>,
}

/// One intent, with what became of its apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub actor: String,
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    pub tier: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<JournalApprover>,
    /// The level of the agent credential that made the plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    pub created_unix_seconds: u64,
    pub payload_hash: String,
    /// The operations in short form, in order.
    pub operations: Vec<String>,
    /// False when a part of the intent is missing from the log, or the page
    /// cut operations to fit.
    pub complete: bool,
    /// False when a part is missing or the intent left out an inverse
    /// operation: the entry cannot drive a reverse plan.
    pub inverse_complete: bool,
    pub outcome: JournalOutcome,
    /// The live receipt still waits for its operator-rules audit line.
    pub audit_pending: bool,
    pub restore: JournalRestore,
}

/// The approver of a tier-2 plan as [`read_journal`] returns it: the pid and
/// the login uid stay in the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalApprover {
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// Whether the apply of an intent changed policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum JournalOutcome {
    /// A live committed receipt or a committed operator-rules line, also
    /// when a later rollback restored the bytes. Only the live receipt
    /// carries the rollback, in [`JournalRestore`].
    Applied,
    /// A refused record, or an aborted transaction.
    NotApplied { reason: String },
    /// Neither: the apply may or may not have changed policy.
    OutcomeUnknown,
}

/// Whether a restore of the apply can use its undo images.
///
/// A rolled-back apply reads "rolled back" only while its receipt lives; no
/// audit line records a rollback, so after the receipt expires it reads
/// "restore point expired".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum JournalRestore {
    /// The receipt and the undo images of the apply are kept.
    Restorable,
    NotRestorable {
        reason: String,
    },
}

/// Why [`read_journal`] gave no page.
#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error("cannot read the audit log: {0}")]
    Read(#[from] std::io::Error),
    #[error("cannot encode a journal entry: {0}")]
    Encode(#[from] serde_json::Error),
}

/// A live receipt, listed by the caller under the config write lock.
#[derive(Debug, Clone)]
pub struct JournalReceipt {
    pub(crate) receipt: BaseReceipt,
    /// The undo images of its changed members are kept.
    pub(crate) images_retained: bool,
}

/// An intent's key and `payload_hash`.
type Identity = (String, String, String);

/// What [`read_journal`] keeps of every intent line: the operations and the
/// inverse are skipped.
#[derive(Deserialize)]
struct IntentHeader {
    actor: String,
    request_id: String,
    #[serde(default)]
    credential_id: Option<String>,
    tier: u8,
    #[serde(default)]
    approved_by: Option<JournalApprover>,
    #[serde(default)]
    level: Option<String>,
    created_unix_seconds: u64,
    payload_hash: String,
    part: u32,
    parts: u32,
    inverse_complete: bool,
}

/// A [`JournalLine`] without the operations and the inverse.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum HeaderLine {
    Intent(IntentHeader),
    Refused(JournalRefusal),
}

/// The fields of an audit line the journal reads first.
#[derive(Deserialize)]
struct LineProbe {
    #[serde(default)]
    event: Option<String>,
    #[serde(default)]
    ts: Option<String>,
    #[serde(default)]
    policy_journal: Option<HeaderLine>,
    #[serde(default)]
    uor_operation: Option<UorOperationAuditEvent>,
    #[serde(default)]
    uor_event_hash: Option<String>,
    #[serde(default)]
    uor_index_time_floor_unix_seconds: Option<u64>,
}

/// The operations of an intent line, read for the entries of one page. A
/// refused line has no part and does not parse.
#[derive(Deserialize)]
struct OperationsProbe {
    #[serde(default)]
    event: Option<String>,
    policy_journal: IntentOperations,
}

#[derive(Deserialize)]
struct IntentOperations {
    actor: String,
    request_id: String,
    payload_hash: String,
    part: u32,
    operations: Vec<String>,
}

/// One page of the policy journal of the audit log at `audit_log`, newest
/// first: at most [`MAX_JOURNAL_PAGE_ENTRIES`] entries in at most
/// [`MAX_JOURNAL_PAGE_BYTES`]. An entry larger than a page alone loses its
/// last operations and reads incomplete. The entries are the intents of the
/// last [`JOURNAL_RETENTION_SECONDS`], read across the rotated files, their
/// lines joined by key, `payload_hash` and part.
///
/// `receipts` are the live receipts; the caller lists them with
/// [`journal_receipts`](super::policy_transaction::journal_receipts) under
/// the config write lock and releases it first. A receipt bound by key and
/// `payload_hash` decides the outcome, the audit state and the restore
/// point. Without one, a committed operator-rules line means applied and a
/// refused record not applied, unless a later intent line of the same key and
/// `payload_hash` follows it; an intent with neither reads outcome unknown.
/// An operator-rules line counts only when its `uor_event_hash` verifies, as
/// in the recovery scan. A rollback shows only while its receipt lives.
/// Strings are returned as stored: render them through `terminal_safe`.
pub fn read_journal(
    audit_log: &Path,
    receipts: &[JournalReceipt],
    query: &JournalQuery,
) -> Result<JournalPage, JournalError> {
    let now = query.now_unix_seconds;
    // ponytail: the whole log is read twice per page, holding the header of
    // every intent of the window and the operations of at most one page of
    // intents (12.5 MiB at the intent cap); index the log by time, and cut the
    // operations held per intent at the page size, if reads get slow or run
    // in parallel.
    let mut intents: BTreeMap<Identity, BTreeMap<u32, IntentHeader>> = BTreeMap::new();
    let mut refusals: HashMap<Identity, String> = HashMap::new();
    let mut lines: HashMap<String, (String, String, u64, UorAuditPersistence)> = HashMap::new();
    scan_audit_log(audit_log, |probe: LineProbe| {
        match (
            probe.event.as_deref(),
            probe.policy_journal,
            probe.uor_operation,
        ) {
            (Some("policy_journal"), Some(HeaderLine::Intent(part)), _) => {
                let identity = (
                    part.actor.clone(),
                    part.request_id.clone(),
                    part.payload_hash.clone(),
                );
                // A new attempt of a refused intent: its outcome is open again.
                refusals.remove(&identity);
                if now.saturating_sub(part.created_unix_seconds) <= JOURNAL_RETENTION_SECONDS {
                    let parts = intents.entry(identity).or_default();
                    parts.entry(part.part).or_insert(part);
                }
            }
            (Some("policy_journal"), Some(HeaderLine::Refused(refusal)), _) => {
                let identity = (refusal.actor, refusal.request_id, refusal.payload_hash);
                refusals.insert(identity, refusal.reason);
            }
            (Some("operator_rules_operation"), _, Some(event)) => {
                // A line the recovery scan rejects is no line here either.
                let Ok((event, _)) = verify_uor_event(&event, probe.uor_event_hash.as_deref())
                else {
                    return;
                };
                let floor = probe.uor_index_time_floor_unix_seconds.or_else(|| {
                    let ts = time::OffsetDateTime::parse(
                        probe.ts.as_deref()?,
                        &time::format_description::well_known::Rfc3339,
                    );
                    u64::try_from(ts.ok()?.unix_timestamp()).ok()
                });
                if let Some(floor) = floor {
                    let identity = event.identity;
                    let line = (
                        identity.actor,
                        identity.request_id,
                        floor,
                        event.outcome.persistence,
                    );
                    lines.insert(identity.operation_id, line);
                }
            }
            _ => {}
        }
    })?;

    let live: HashMap<(&str, &str, &str), &JournalReceipt> = receipts
        .iter()
        .map(|live| {
            let receipt = &live.receipt;
            let key = (
                receipt.actor.as_str(),
                receipt.request_id.as_str(),
                receipt.payload_hash.as_str(),
            );
            (key, live)
        })
        .collect();
    let live_of = |(actor, request_id, payload_hash): &Identity| {
        live.get(&(actor.as_str(), request_id.as_str(), payload_hash.as_str()))
            .copied()
    };
    // A live receipt also binds the line of its own transaction.
    let transactions: HashSet<&str> = receipts
        .iter()
        .map(|live| live.receipt.transaction_id.as_str())
        .collect();
    let mut lines: Vec<_> = lines
        .into_iter()
        .filter(|(operation, _)| !transactions.contains(operation.as_str()))
        .map(|(_, line)| line)
        .collect();
    lines.sort_by_key(|(_, _, floor, _)| *floor);
    // An operator-rules line has no payload hash. It binds to the one intent
    // of its key created by its time, not refused and not bound yet; with two
    // candidates it binds none, so no entry reads a false "applied".
    let mut bound: HashMap<&Identity, UorAuditPersistence> = HashMap::new();
    for (actor, request_id, floor, persistence) in &lines {
        let start = (actor.clone(), request_id.clone(), String::new());
        let candidates: Vec<&Identity> = intents
            .range(start..)
            .take_while(|((other_actor, other_request, _), _)| {
                other_actor == actor && other_request == request_id
            })
            .filter(|(identity, parts)| {
                parts
                    .values()
                    .next()
                    .is_some_and(|first| first.created_unix_seconds <= *floor)
                    && live_of(identity).is_none()
                    && !refusals.contains_key(identity)
                    && !bound.contains_key(identity)
            })
            .map(|(identity, _)| identity)
            .take(2)
            .collect();
        if let [identity] = candidates[..] {
            bound.insert(identity, *persistence);
        }
    }

    let mut order: Vec<(JournalCursor, &Identity, &BTreeMap<u32, IntentHeader>)> = intents
        .iter()
        .filter_map(|(identity, parts)| {
            let cursor = JournalCursor {
                created_unix_seconds: parts.values().next()?.created_unix_seconds,
                actor: identity.0.clone(),
                request_id: identity.1.clone(),
                payload_hash: identity.2.clone(),
            };
            let after = query.before.as_ref().is_none_or(|before| cursor < *before);
            after.then_some((cursor, identity, parts))
        })
        .collect();
    order.sort_by(|left, right| right.0.cmp(&left.0));

    // Only the intents that can fit on the page need their operations.
    let wanted: HashSet<&Identity> = order
        .iter()
        .take(MAX_JOURNAL_PAGE_ENTRIES)
        .map(|(_, identity, _)| *identity)
        .collect();
    let mut operations: HashMap<&Identity, BTreeMap<u32, Vec<String>>> = HashMap::new();
    scan_audit_log(audit_log, |probe: OperationsProbe| {
        if probe.event.as_deref() != Some("policy_journal") {
            return;
        }
        let part = probe.policy_journal;
        let identity = (part.actor, part.request_id, part.payload_hash);
        if let Some(identity) = wanted.get(&identity) {
            let parts = operations.entry(*identity).or_default();
            parts.entry(part.part).or_insert(part.operations);
        }
    })?;

    let mut page = JournalPage {
        entries: Vec::new(),
        next_cursor: None,
    };
    // The brackets of the entries array, less the comma its first entry
    // does not need.
    let mut used = 1;
    let mut last = None;
    for (cursor, identity, parts) in order {
        if page.entries.len() == MAX_JOURNAL_PAGE_ENTRIES {
            page.next_cursor = last;
            break;
        }
        let mut entry = journal_entry(
            parts,
            operations.get(identity),
            refusals.get(identity),
            live_of(identity),
            bound.get(identity).copied(),
        );
        let mut bytes = serde_json::to_vec(&entry)?.len() + 1;
        if used + bytes > MAX_JOURNAL_PAGE_BYTES {
            if !page.entries.is_empty() {
                page.next_cursor = last;
                break;
            }
            entry.complete = false;
            bytes = serde_json::to_vec(&entry)?.len() + 1;
            while used + bytes > MAX_JOURNAL_PAGE_BYTES {
                let Some(operation) = entry.operations.pop() else {
                    break;
                };
                bytes -= serde_json::to_vec(&operation)?.len()
                    + usize::from(!entry.operations.is_empty());
            }
        }
        used += bytes;
        page.entries.push(entry);
        last = Some(cursor);
    }
    Ok(page)
}

/// The entry of the intent with these `parts` and the `operations` of each
/// part, never empty.
fn journal_entry(
    parts: &BTreeMap<u32, IntentHeader>,
    operations: Option<&BTreeMap<u32, Vec<String>>>,
    refusal: Option<&String>,
    live: Option<&JournalReceipt>,
    line: Option<UorAuditPersistence>,
) -> JournalEntry {
    let first = parts.values().next().expect("an intent has a part");
    let not_applied = |reason: &str| JournalOutcome::NotApplied {
        reason: reason.to_owned(),
    };
    let outcome = match (live, line) {
        (Some(live), _) => match live.receipt.persistence {
            Persistence::Committed => JournalOutcome::Applied,
            Persistence::Aborted => not_applied("aborted"),
            Persistence::Prepared | Persistence::DurabilityUncertain => {
                JournalOutcome::OutcomeUnknown
            }
        },
        (None, Some(UorAuditPersistence::Committed)) => JournalOutcome::Applied,
        (None, Some(UorAuditPersistence::Aborted)) => not_applied("aborted"),
        (None, _) => refusal.map_or(JournalOutcome::OutcomeUnknown, |reason| not_applied(reason)),
    };
    let not_restorable = |reason: &str| JournalRestore::NotRestorable {
        reason: reason.to_owned(),
    };
    let restore = match (&outcome, live) {
        (JournalOutcome::Applied, Some(live)) if live.receipt.rollback_restored => {
            not_restorable("rolled back")
        }
        (JournalOutcome::Applied, Some(live)) if live.images_retained => JournalRestore::Restorable,
        (JournalOutcome::Applied, Some(_)) => not_restorable("restore point evicted"),
        (JournalOutcome::Applied, None) => not_restorable("restore point expired"),
        (JournalOutcome::NotApplied { .. }, _) => not_restorable("not applied"),
        (JournalOutcome::OutcomeUnknown, _) => not_restorable("outcome unknown"),
    };
    // A part whose operations the second read did not find reads missing.
    let held = |part: &u32| operations.and_then(|operations| operations.get(part));
    let complete =
        parts.keys().copied().eq(1..=first.parts) && parts.keys().all(|part| held(part).is_some());
    JournalEntry {
        actor: first.actor.clone(),
        request_id: first.request_id.clone(),
        credential_id: first.credential_id.clone(),
        tier: first.tier,
        approved_by: first.approved_by.clone(),
        level: first.level.clone(),
        created_unix_seconds: first.created_unix_seconds,
        payload_hash: first.payload_hash.clone(),
        operations: parts.keys().filter_map(held).flatten().cloned().collect(),
        complete,
        inverse_complete: complete && first.inverse_complete,
        outcome,
        audit_pending: live.is_some_and(|live| live.receipt.audit_pending),
        restore,
    }
}

/// Visit the lines of the audit log at `path` across its rotated files,
/// oldest first. Reads take no lock: a line still being appended fails to
/// parse and is skipped, and the active file is opened before the rotated
/// files are listed, so a rotation in between leaves it in the list, where
/// it is skipped and read once through that handle.
fn scan_audit_log<T: DeserializeOwned>(
    path: &Path,
    mut visit: impl FnMut(T),
) -> std::io::Result<()> {
    let open = |path: &Path| match File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    };
    let active = open(path)?;
    let active_id = match &active {
        Some(file) => {
            let metadata = file.metadata()?;
            Some((metadata.dev(), metadata.ino()))
        }
        None => None,
    };
    for rotated in audit_files(path)? {
        if rotated == path {
            continue;
        }
        // Pruned since it was listed.
        let Some(file) = open(&rotated)? else {
            continue;
        };
        let metadata = file.metadata()?;
        if Some((metadata.dev(), metadata.ino())) != active_id {
            scan_audit_file(&file, &mut visit)?;
        }
    }
    match active {
        Some(file) => scan_audit_file(&file, &mut visit),
        None => Ok(()),
    }
}

/// Visit the lines of `file` up to its length on entry. A line longer than
/// any the writer appends is skipped.
fn scan_audit_file<T: DeserializeOwned>(
    file: &File,
    visit: &mut impl FnMut(T),
) -> std::io::Result<()> {
    let mut reader = BufReader::new(file.take(file.metadata()?.len()));
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = reader
            .by_ref()
            .take(MAX_AUDIT_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if read == 0 {
            return Ok(());
        }
        if read > MAX_AUDIT_LINE_BYTES {
            if line.last() != Some(&b'\n') {
                reader.skip_until(b'\n')?;
            }
            continue;
        }
        if let Ok(probe) = serde_json::from_slice::<T>(&line) {
            visit(probe);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::audit::tail;
    use serde_json::json;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tmp_path(tag: &str) -> PathBuf {
        static CTR: AtomicU64 = AtomicU64::new(0);
        let n = CTR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("purge-journal-{}-{n}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("audit.log")
    }

    fn intent() -> JournalIntent {
        JournalIntent {
            actor: "mcp:cred-1".into(),
            request_id: "req-1".into(),
            credential_id: Some("cred-1".into()),
            tier: 2,
            approved_by: Some(JournalApproval {
                uid: 1000,
                pid: Some(42),
                login_uid: Some(1000),
                request_id: Some("d-7".into()),
            }),
            level: None,
            created_unix_seconds: 1_800_000_000,
            operations: vec!["device.add pc".into()],
            inverse: vec![json!({"op": "device.remove", "id": "pc"})],
            payload_hash: "a".repeat(64),
        }
    }

    /// Every line of the log at `path`, raw and as its journal line.
    fn journal_lines(path: &Path) -> Vec<(String, AuditResult, JournalLine)> {
        tail(path, usize::MAX)
            .unwrap()
            .into_iter()
            .map(|(raw, parsed)| {
                let record = parsed.unwrap();
                assert_eq!(record.event, AuditEvent::PolicyJournal);
                (raw, record.result, record.policy_journal.unwrap())
            })
            .collect()
    }

    fn intent_parts(path: &Path) -> Vec<JournalIntentPart> {
        journal_lines(path)
            .into_iter()
            .map(|(raw, result, line)| {
                assert!(raw.len() < MAX_JOURNAL_LINE_BYTES, "{}", raw.len());
                assert_eq!(result, AuditResult::Ok);
                match line {
                    JournalLine::Intent(part) => part,
                    other => panic!("not an intent: {other:?}"),
                }
            })
            .collect()
    }

    #[test]
    fn intent_without_inverse_reads_incomplete() {
        let path = tmp_path("no-inverse");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let mut bare = intent();
        bare.inverse.clear();
        append_journal_intent(&writer, &bare).unwrap();
        let parts = intent_parts(&path);
        assert_eq!(parts.len(), 1);
        assert!(!parts[0].inverse_complete);
        assert_eq!(parts[0].operations, ["device.add pc"]);
    }

    #[test]
    fn large_intent_splits_into_parts_under_the_line_limit() {
        let path = tmp_path("split");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let mut large = intent();
        large.operations = (0..256)
            .map(|i| format!("list.add l{i} {}", "d".repeat(400)))
            .collect();
        large.inverse = (0..256)
            .map(
                |i| json!({"op": "list.remove", "id": format!("l{i}"), "rules": ["x".repeat(300)]}),
            )
            .collect();
        append_journal_intent(&writer, &large).unwrap();

        let parts = intent_parts(&path);
        assert!(parts.len() >= 3, "{}", parts.len());
        let (mut operations, mut inverse) = (Vec::new(), Vec::new());
        for (number, part) in (1..).zip(&parts) {
            assert_eq!((part.part, part.parts), (number, parts.len() as u32));
            assert_eq!(part.actor, large.actor);
            assert_eq!(part.request_id, large.request_id);
            assert_eq!(part.payload_hash, large.payload_hash);
            assert_eq!(part.credential_id, large.credential_id);
            assert_eq!(part.approved_by, large.approved_by);
            assert_eq!((part.tier, part.created_unix_seconds), (2, 1_800_000_000));
            assert!(part.inverse_complete);
            operations.extend(part.operations.clone());
            inverse.extend(part.inverse.clone());
        }
        assert_eq!(operations, large.operations);
        assert_eq!(inverse, large.inverse);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn inverse_too_large_for_a_line_is_left_out_and_flagged() {
        let path = tmp_path("inverse-cut");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let mut cut = intent();
        let small = json!({"op": "device.remove", "id": "pc"});
        cut.inverse = vec![
            small.clone(),
            json!({"op": "list.set", "rules": ["x".repeat(70 * 1024)]}),
            small.clone(),
        ];
        append_journal_intent(&writer, &cut).unwrap();

        let parts = intent_parts(&path);
        assert!(parts.iter().all(|part| !part.inverse_complete));
        let inverse: Vec<Value> = parts.into_iter().flat_map(|part| part.inverse).collect();
        assert_eq!(inverse, [small.clone(), small]);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn intent_stays_under_the_intent_byte_cap() {
        let path = tmp_path("intent-cap");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let mut huge = intent();
        huge.operations = (0..256)
            .map(|i| format!("list.set l{i} {}", "d".repeat(8 * 1024)))
            .collect();
        let rules = "x".repeat(50 * 1024);
        huge.inverse = (0..256)
            .map(|i| json!({"op": "list.set", "id": format!("l{i}"), "rules": [rules]}))
            .collect();
        append_journal_intent(&writer, &huge).unwrap();

        let size = std::fs::metadata(&path).unwrap().len();
        assert!(size <= MAX_JOURNAL_INTENT_BYTES as u64, "{size}");
        let parts = intent_parts(&path);
        assert!(parts.iter().all(|part| !part.inverse_complete));
        let operations: Vec<&String> = parts.iter().flat_map(|part| &part.operations).collect();
        assert_eq!(operations.len(), 256);
        for operation in &operations {
            assert!(
                operation.len() < 600 && operation.contains("truncated"),
                "{operation}"
            );
        }
        let kept = parts.iter().map(|part| part.inverse.len()).sum::<usize>();
        assert!((1..256).contains(&kept), "{kept}");

        // Operations alone past the cap refuse the intent.
        huge.operations = vec!["x".repeat(512); 1024];
        let error = append_journal_intent(&writer, &huge).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), size);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn intent_text_is_scrubbed_of_terminal_unsafe_characters() {
        let path = tmp_path("scrub");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let mut unsafe_text = intent();
        unsafe_text.operations = vec!["device.add pc\x1b[2K\u{202E}".into()];
        unsafe_text.inverse =
            vec![json!({"name\u{2066}": "pc\x1b]8;;x\x07", "ids": ["a\u{200F}"]})];
        unsafe_text.approved_by.as_mut().unwrap().request_id = Some("d\x1b-7".into());
        append_journal_intent(&writer, &unsafe_text).unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        for bad in ["\\u001b", "\\u0007", "\u{202E}", "\u{2066}", "\u{200F}"] {
            assert!(!raw.contains(bad), "{bad:?} in {raw}");
        }
        let parts = intent_parts(&path);
        assert_eq!(parts[0].operations, ["device.add pc\u{FFFD}[2K\u{FFFD}"]);
        assert_eq!(
            parts[0].inverse,
            [json!({"name\u{FFFD}": "pc\u{FFFD}]8;;x\u{FFFD}", "ids": ["a\u{FFFD}"]})]
        );
        assert_eq!(
            parts[0].approved_by.as_ref().unwrap().request_id.as_deref(),
            Some("d\u{FFFD}-7")
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn malformed_binding_or_forbidden_key_is_refused_and_writes_nothing() {
        let path = tmp_path("refuse");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let cases: [fn(&mut JournalIntent); 8] = [
            |intent| intent.actor = "mcp:cred\u{202E}1".into(),
            |intent| intent.request_id = String::new(),
            |intent| intent.request_id = "r".repeat(MAX_JOURNAL_ID_BYTES + 1),
            |intent| intent.payload_hash = "A".repeat(64),
            |intent| intent.payload_hash = "a".repeat(63),
            |intent| intent.credential_id = Some("cred\n1".into()),
            |intent| {
                intent.inverse = vec![json!({"op": "device.add", "device": {"owner": "Alice"}})]
            },
            |intent| intent.inverse = vec![json!([{"token_hash": "x"}])],
        ];
        for (case, change) in cases.iter().enumerate() {
            let mut bad = intent();
            change(&mut bad);
            let error = append_journal_intent(&writer, &bad).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "case {case}");
        }
        let mut bad = intent();
        bad.actor = "mcp:\x1b[2K".into();
        let error = append_journal_refused(&writer, &bad, "stale revision").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(tail(&path, usize::MAX).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn refused_record_says_nothing_written() {
        let path = tmp_path("refused");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let reason = format!("stale revision\x1b[2K {}", "r".repeat(2000));
        append_journal_refused(&writer, &intent(), &reason).unwrap();

        let lines = journal_lines(&path);
        assert_eq!(lines.len(), 1);
        let (_, result, line) = &lines[0];
        assert_eq!(*result, AuditResult::Rejected);
        let JournalLine::Refused(refusal) = line else {
            panic!("not a refusal: {line:?}");
        };
        assert_eq!(
            (refusal.actor.as_str(), refusal.request_id.as_str()),
            ("mcp:cred-1", "req-1")
        );
        assert_eq!(refusal.payload_hash, "a".repeat(64));
        assert!(refusal.reason.starts_with("stale revision\u{FFFD}[2K "));
        assert!(refusal.reason.contains("truncated"), "{}", refusal.reason);
        assert!(refusal.reason.len() < 1200);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// The created time of [`intent`].
    const T: u64 = 1_800_000_000;
    const NOW: u64 = T + 60;

    fn intent_at(request_id: &str, created_unix_seconds: u64) -> JournalIntent {
        JournalIntent {
            request_id: request_id.into(),
            created_unix_seconds,
            ..intent()
        }
    }

    /// An intent of two lines: two inverse operations do not fit in one.
    fn two_part_intent(request_id: &str, created_unix_seconds: u64) -> JournalIntent {
        let mut split = intent_at(request_id, created_unix_seconds);
        split.inverse = vec![json!({"op": "list.set", "rules": ["x".repeat(40 * 1024)]}); 2];
        split
    }

    fn receipt(intent: &JournalIntent, persistence: Persistence) -> BaseReceipt {
        BaseReceipt {
            revision_scope: Default::default(),
            transaction_id: format!("tx-{}", intent.request_id),
            request_id: intent.request_id.clone(),
            actor: intent.actor.clone(),
            origin: "mcp".into(),
            operation: "apply".into(),
            payload_hash: intent.payload_hash.clone(),
            plan_hash: "plan".into(),
            operator_plan_hash: None,
            before_policy_hash: None,
            after_policy_hash: None,
            operation_manifest: None,
            before_revision: "before".into(),
            after_revision: "after".into(),
            created_unix_seconds: intent.created_unix_seconds + 1,
            persistence,
            changed_members: 1,
            rollback_restored: false,
            audit_pending: false,
            audit_context: Default::default(),
            audit_activation: None,
            activation: Default::default(),
            failure: None,
        }
    }

    fn live(receipt: BaseReceipt) -> JournalReceipt {
        JournalReceipt {
            receipt,
            images_retained: true,
        }
    }

    /// Append the operator-rules line of `operation_id`, the transaction of
    /// `intent`, as its audit delivery writes it.
    fn append_uor_line(
        writer: &AuditWriter,
        intent: &JournalIntent,
        operation_id: &str,
        persistence: UorAuditPersistence,
    ) {
        use crate::config::audit::{
            normalize_uor_event, uor_event_hash, UorAuditActivation, UorAuditIdentity,
            UorAuditOrigin, UorAuditOutcome, UorAuditReplication, UorAuditRevisions,
        };
        let mut record = AuditRecord::new(AuditEvent::OperatorRulesOperation, AuditResult::Ok);
        let event = normalize_uor_event(UorOperationAuditEvent {
            identity: UorAuditIdentity {
                operation_id: operation_id.into(),
                request_id: intent.request_id.clone(),
                actor: intent.actor.clone(),
                origin: UorAuditOrigin::Mcp,
                operation: "apply".into(),
            },
            revisions: UorAuditRevisions {
                before_config_revision: "1".repeat(64),
                after_config_revision: "2".repeat(64),
                before_operator_policy_hash: None,
                after_operator_policy_hash: None,
            },
            entities: Default::default(),
            counts: Default::default(),
            impact: Default::default(),
            outcome: UorAuditOutcome {
                persistence,
                activation: UorAuditActivation::Active,
                replication: UorAuditReplication::NotConfigured,
            },
            changed: true,
        })
        .unwrap();
        record.uor_event_hash = Some(uor_event_hash(&serde_json::to_vec(&event).unwrap()));
        record.uor_operation = Some(event);
        record.uor_index_time_floor_unix_seconds = Some(intent.created_unix_seconds + 1);
        writer.append(&record).unwrap();
    }

    fn read(path: &Path, receipts: &[JournalReceipt]) -> JournalPage {
        let query = JournalQuery {
            before: None,
            now_unix_seconds: NOW,
        };
        read_journal(path, receipts, &query).unwrap()
    }

    /// Every page, oldest page last.
    fn read_all(path: &Path) -> Vec<JournalPage> {
        let mut pages = Vec::new();
        let mut before = None;
        loop {
            let query = JournalQuery {
                before,
                now_unix_seconds: NOW,
            };
            let page = read_journal(path, &[], &query).unwrap();
            before = page.next_cursor.clone();
            pages.push(page);
            if before.is_none() {
                return pages;
            }
        }
    }

    fn request_ids(page: &JournalPage) -> Vec<&str> {
        page.entries
            .iter()
            .map(|entry| entry.request_id.as_str())
            .collect()
    }

    fn not_restorable(reason: &str) -> JournalRestore {
        JournalRestore::NotRestorable {
            reason: reason.into(),
        }
    }

    #[test]
    fn journal_newest_first_across_rotation() {
        let path = tmp_path("read-rotation");
        let writer = AuditWriter::open(path.clone()).unwrap();
        append_journal_intent(&writer, &intent_at("r1", T)).unwrap();
        append_journal_intent(&writer, &intent_at("r2", T + 10)).unwrap();
        append_journal_intent(&writer, &two_part_intent("r4", T + 30)).unwrap();
        // The first part of r4 is rotated away; its second part stays active.
        let raw = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 4);
        let rotated = path.with_file_name("audit.log.1800000040");
        std::fs::write(&rotated, lines[..3].join("\n") + "\n").unwrap();
        std::fs::write(&path, lines[3].to_owned() + "\n").unwrap();
        append_journal_intent(&writer, &intent_at("r3", T + 20)).unwrap();
        append_journal_intent(&writer, &intent_at("r0", T - 10)).unwrap();

        let page = read(&path, &[]);
        assert_eq!(request_ids(&page), ["r4", "r3", "r2", "r1", "r0"]);
        assert!(page.entries[0].complete && page.entries[0].inverse_complete);
        assert_eq!(page.entries[0].operations, ["device.add pc"]);
        assert_eq!(page.next_cursor, None);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn journal_includes_audit_pending_receipt() {
        let path = tmp_path("read-pending");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let applied = intent();
        append_journal_intent(&writer, &applied).unwrap();
        let mut pending = receipt(&applied, Persistence::Committed);
        pending.audit_pending = true;

        let page = read(&path, &[live(pending)]);
        assert_eq!(request_ids(&page), ["req-1"]);
        let entry = &page.entries[0];
        assert!(entry.audit_pending);
        assert_eq!(entry.outcome, JournalOutcome::Applied);
        assert_eq!(entry.restore, JournalRestore::Restorable);
        // The approver's pid and login uid stay in the log.
        let approver = JournalApprover {
            uid: 1000,
            request_id: Some("d-7".into()),
        };
        assert_eq!(entry.approved_by, Some(approver));
        let encoded = serde_json::to_string(&page).unwrap();
        assert!(!encoded.contains("pid"), "{encoded}");
        assert!(!encoded.contains("login_uid"), "{encoded}");
        let log = std::fs::read_to_string(&path).unwrap();
        assert!(log.contains(r#""pid":42"#), "{log}");

        // Without its receipt and its line, the entry reads outcome unknown.
        let entry = &read(&path, &[]).entries[0];
        assert!(!entry.audit_pending);
        assert_eq!(entry.outcome, JournalOutcome::OutcomeUnknown);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn journal_cursor_pages_without_gaps_or_duplicates() {
        let path = tmp_path("read-cursor");
        let writer = AuditWriter::open(path.clone()).unwrap();
        // Three intents a second, so the request id breaks the ties.
        for i in 0..120u64 {
            let created = T - 100 + i / 3;
            append_journal_intent(&writer, &intent_at(&format!("r{i:03}"), created)).unwrap();
        }

        let mut seen = Vec::new();
        let mut before = None;
        let mut pages = 0;
        loop {
            let query = JournalQuery {
                before,
                now_unix_seconds: NOW,
            };
            let page = read_journal(&path, &[], &query).unwrap();
            assert!(page.entries.len() <= MAX_JOURNAL_PAGE_ENTRIES);
            seen.extend(page.entries.iter().map(|entry| entry.request_id.clone()));
            pages += 1;
            if pages == 1 {
                assert_eq!(page.entries.len(), MAX_JOURNAL_PAGE_ENTRIES);
                // A newer intent lands above the cursor, not in a later page.
                append_journal_intent(&writer, &intent_at("late", T + 10)).unwrap();
            }
            match page.next_cursor {
                Some(cursor) => before = Some(cursor),
                None => break,
            }
        }
        let expected: Vec<String> = (0..120).rev().map(|i| format!("r{i:03}")).collect();
        assert_eq!(seen, expected);
        assert_eq!(pages, 3);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn journal_respects_byte_cap() {
        let path = tmp_path("read-bytes");
        let writer = AuditWriter::open(path.clone()).unwrap();
        for i in 0..20u64 {
            let mut wide = intent_at(&format!("w{i:02}"), T - 100 + i);
            wide.operations = (0..20)
                .map(|n| format!("list.add l{n} {}", "d".repeat(200)))
                .collect();
            append_journal_intent(&writer, &wide).unwrap();
        }
        let mut huge = intent_at("huge", T);
        huge.operations = (0..100)
            .map(|n| format!("list.add l{n} {}", "d".repeat(480)))
            .collect();
        append_journal_intent(&writer, &huge).unwrap();

        let pages = read_all(&path);
        let mut seen = Vec::new();
        for page in &pages {
            let bytes = serde_json::to_vec(&page.entries).unwrap().len();
            assert!(bytes <= MAX_JOURNAL_PAGE_BYTES, "{bytes}");
            assert!(page.entries.len() < MAX_JOURNAL_PAGE_ENTRIES);
            seen.extend(request_ids(page));
        }
        assert_eq!(seen.len(), 21);
        // An entry larger than a page comes alone, cut to fit and incomplete.
        let first = &pages[0];
        assert_eq!(request_ids(first), ["huge"]);
        let entry = &first.entries[0];
        assert!(!entry.complete);
        let kept = entry.operations.len();
        assert!((1..100).contains(&kept), "{kept}");
        assert_eq!(entry.operations[..], huge.operations[..kept]);
        let bytes = serde_json::to_vec(&first.entries).unwrap().len();
        assert!(bytes > MAX_JOURNAL_PAGE_BYTES - 600, "{bytes}");
        for entry in pages[1..].iter().flat_map(|page| &page.entries) {
            assert!(entry.complete);
            assert_eq!(entry.operations.len(), 20);
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn journal_dedupes_redelivered_lines() {
        let path = tmp_path("read-dedupe");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let applied = intent();
        let split = two_part_intent("split", T + 1);
        for _ in 0..2 {
            append_journal_intent(&writer, &applied).unwrap();
            append_journal_intent(&writer, &split).unwrap();
            append_uor_line(&writer, &applied, "op-1", UorAuditPersistence::Committed);
        }

        let page = read(&path, &[]);
        assert_eq!(request_ids(&page), ["split", "req-1"]);
        for entry in &page.entries {
            assert_eq!(entry.operations, ["device.add pc"]);
            assert!(entry.complete && entry.inverse_complete);
        }
        assert_eq!(page.entries[1].outcome, JournalOutcome::Applied);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn journal_entry_survives_receipt_expiry() {
        let path = tmp_path("read-expiry");
        let writer = AuditWriter::open(path.clone()).unwrap();
        // One key used twice, by two different payloads.
        let first = intent_at("reused", T - 7200);
        let mut second = intent_at("reused", T);
        second.payload_hash = "b".repeat(64);
        append_journal_intent(&writer, &first).unwrap();
        append_uor_line(&writer, &first, "op-1", UorAuditPersistence::Committed);
        append_journal_intent(&writer, &second).unwrap();
        append_uor_line(&writer, &second, "op-2", UorAuditPersistence::Committed);

        let mut second_receipt = receipt(&second, Persistence::Committed);
        second_receipt.transaction_id = "op-2".into();
        let page = read(&path, &[live(second_receipt)]);
        let restore: Vec<_> = page.entries.iter().map(|entry| &entry.restore).collect();
        assert_eq!(
            restore,
            [
                &JournalRestore::Restorable,
                &not_restorable("restore point expired")
            ]
        );

        // Both receipts expired: each line still binds its own intent.
        let page = read(&path, &[]);
        assert_eq!(page.entries.len(), 2);
        for (entry, hash) in page.entries.iter().zip(["b", "a"]) {
            assert_eq!(entry.payload_hash, hash.repeat(64));
            assert_eq!(entry.outcome, JournalOutcome::Applied);
            assert_eq!(entry.restore, not_restorable("restore point expired"));
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn journal_drops_entries_older_than_7_days() {
        let path = tmp_path("read-age");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let old = intent_at("old", NOW - JOURNAL_RETENTION_SECONDS - 1);
        append_journal_intent(&writer, &old).unwrap();
        let edge = intent_at("edge", NOW - JOURNAL_RETENTION_SECONDS);
        append_journal_intent(&writer, &edge).unwrap();

        assert_eq!(
            request_ids(&read(&path, &[live(receipt(&old, Persistence::Committed))])),
            ["edge"]
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn journal_marks_incomplete_short_form() {
        let path = tmp_path("read-incomplete");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let mut split = two_part_intent("split", T);
        split.inverse.push(split.inverse[0].clone());
        append_journal_intent(&writer, &split).unwrap();
        // Part 2 of 3 is lost.
        let raw = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 3);
        std::fs::write(&path, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        let mut cut = intent_at("cut", T + 1);
        cut.inverse = vec![json!({"op": "list.set", "rules": ["x".repeat(70 * 1024)]})];
        append_journal_intent(&writer, &cut).unwrap();

        let page = read(&path, &[]);
        assert_eq!(request_ids(&page), ["cut", "split"]);
        let (cut, split) = (&page.entries[0], &page.entries[1]);
        assert!(cut.complete && !cut.inverse_complete);
        assert!(!split.complete && !split.inverse_complete);
        assert_eq!(split.operations, ["device.add pc"]);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn journal_returns_hostile_strings_as_data() {
        let path = tmp_path("read-hostile");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let mut hostile = intent_at(r#"req"},{"state":"applied"}"#, T);
        hostile.actor = r#"mcp:cred"1\"#.into();
        hostile.operations = vec![
            r#"device.add "},"outcome":{"state":"applied"}"#.into(),
            "$(reboot) `id`; rm -rf /".into(),
            "%s%n{} {{0}} <script>alert(1)</script>".into(),
            r"\u001b[2K is text".into(),
        ];
        append_journal_intent(&writer, &hostile).unwrap();
        let reason = r#"{"state":"applied"} \n </td>"#;
        append_journal_refused(&writer, &hostile, reason).unwrap();
        // Journal lines quoted in the text of another record are no entry.
        let mut forged = AuditRecord::new(AuditEvent::CliMutation, AuditResult::Ok);
        forged.record_value = Some(std::fs::read_to_string(&path).unwrap());
        writer.append(&forged).unwrap();

        let page = read(&path, &[]);
        assert_eq!(page.entries.len(), 1);
        let entry = &page.entries[0];
        assert_eq!(entry.actor, hostile.actor);
        assert_eq!(entry.request_id, hostile.request_id);
        assert_eq!(entry.operations, hostile.operations);
        assert_eq!(
            entry.outcome,
            JournalOutcome::NotApplied {
                reason: reason.into()
            }
        );
        let encoded = serde_json::to_string(&page).unwrap();
        assert_eq!(serde_json::from_str::<JournalPage>(&encoded).unwrap(), page);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn intent_without_commit_reads_outcome_unknown() {
        let path = tmp_path("read-unknown");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let mut receipts = Vec::new();
        for (step, name) in ["bare", "prepared", "uncertain", "refused", "aborted"]
            .into_iter()
            .enumerate()
        {
            let entry = intent_at(name, T + step as u64);
            append_journal_intent(&writer, &entry).unwrap();
            let stored = match name {
                "prepared" => receipt(&entry, Persistence::Prepared),
                "uncertain" => receipt(&entry, Persistence::DurabilityUncertain),
                "aborted" => receipt(&entry, Persistence::Aborted),
                "refused" => {
                    append_journal_refused(&writer, &entry, "stale revision").unwrap();
                    continue;
                }
                _ => continue,
            };
            receipts.push(live(stored));
        }
        // One key, two payloads, and one committed line created after both:
        // the line binds neither.
        let one = intent_at("twice", T + 10);
        let mut other = intent_at("twice", T + 11);
        other.payload_hash = "b".repeat(64);
        append_journal_intent(&writer, &one).unwrap();
        append_journal_intent(&writer, &other).unwrap();
        append_uor_line(&writer, &other, "op-twice", UorAuditPersistence::Committed);

        let page = read(&path, &receipts);
        let outcomes: Vec<(&str, &JournalOutcome)> = page
            .entries
            .iter()
            .map(|entry| (entry.request_id.as_str(), &entry.outcome))
            .collect();
        let unknown = &JournalOutcome::OutcomeUnknown;
        let not_applied = |reason: &str| JournalOutcome::NotApplied {
            reason: reason.into(),
        };
        assert_eq!(
            outcomes,
            [
                ("twice", unknown),
                ("twice", unknown),
                ("aborted", &not_applied("aborted")),
                ("refused", &not_applied("stale revision")),
                ("uncertain", unknown),
                ("prepared", unknown),
                ("bare", unknown),
            ]
        );
        for entry in &page.entries {
            assert_ne!(entry.restore, JournalRestore::Restorable);
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn journal_marks_evicted_point_not_restorable() {
        let path = tmp_path("read-evicted");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let retained = intent_at("retained", T);
        let evicted = intent_at("evicted", T + 1);
        let gone = intent_at("gone", T + 2);
        for entry in [&retained, &evicted, &gone] {
            append_journal_intent(&writer, entry).unwrap();
        }
        append_uor_line(&writer, &gone, "op-gone", UorAuditPersistence::Committed);
        let receipts = [
            live(receipt(&retained, Persistence::Committed)),
            JournalReceipt {
                receipt: receipt(&evicted, Persistence::Committed),
                images_retained: false,
            },
        ];

        let page = read(&path, &receipts);
        let states: Vec<(&str, &JournalOutcome, &JournalRestore)> = page
            .entries
            .iter()
            .map(|entry| (entry.request_id.as_str(), &entry.outcome, &entry.restore))
            .collect();
        let applied = &JournalOutcome::Applied;
        assert_eq!(
            states,
            [
                ("gone", applied, &not_restorable("restore point expired")),
                ("evicted", applied, &not_restorable("restore point evicted")),
                ("retained", applied, &JournalRestore::Restorable),
            ]
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn refused_intent_never_binds_a_line() {
        let path = tmp_path("read-refused-bind");
        let writer = AuditWriter::open(path.clone()).unwrap();
        // One key: a refused payload, then another payload that committed.
        let refused = intent_at("reused", T);
        let mut applied = intent_at("reused", T + 5);
        applied.payload_hash = "b".repeat(64);
        append_journal_intent(&writer, &refused).unwrap();
        append_journal_refused(&writer, &refused, "stale revision").unwrap();
        append_journal_intent(&writer, &applied).unwrap();
        append_uor_line(&writer, &applied, "op-1", UorAuditPersistence::Committed);
        // A refused intent tried again with the same payload, which committed.
        let retried = intent_at("retried", T + 10);
        append_journal_intent(&writer, &retried).unwrap();
        append_journal_refused(&writer, &retried, "stale revision").unwrap();
        append_journal_intent(&writer, &retried).unwrap();
        append_uor_line(&writer, &retried, "op-2", UorAuditPersistence::Committed);
        // Tried again, and no line.
        let lost = intent_at("lost", T + 20);
        append_journal_intent(&writer, &lost).unwrap();
        append_journal_refused(&writer, &lost, "stale revision").unwrap();
        append_journal_intent(&writer, &lost).unwrap();

        let page = read(&path, &[]);
        let outcomes: Vec<(&str, &str, &JournalOutcome)> = page
            .entries
            .iter()
            .map(|entry| {
                let hash = &entry.payload_hash[..1];
                (entry.request_id.as_str(), hash, &entry.outcome)
            })
            .collect();
        let refusal = JournalOutcome::NotApplied {
            reason: "stale revision".into(),
        };
        assert_eq!(
            outcomes,
            [
                ("lost", "a", &JournalOutcome::OutcomeUnknown),
                ("retried", "a", &JournalOutcome::Applied),
                ("reused", "b", &JournalOutcome::Applied),
                ("reused", "a", &refusal),
            ]
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn rolled_back_outcome_matches_and_the_restore_mark_lives_with_the_receipt() {
        let path = tmp_path("read-rolled");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let rolled = intent_at("rolled", T);
        append_journal_intent(&writer, &rolled).unwrap();
        append_uor_line(&writer, &rolled, "op", UorAuditPersistence::Committed);
        let mut stored = receipt(&rolled, Persistence::Committed);
        stored.transaction_id = "op".into();
        stored.rollback_restored = true;

        let with = &read(&path, &[live(stored)]).entries[0];
        let without = &read(&path, &[]).entries[0];
        assert_eq!(with.outcome, JournalOutcome::Applied);
        assert_eq!(without.outcome, with.outcome);
        assert_eq!(with.restore, not_restorable("rolled back"));
        assert_eq!(without.restore, not_restorable("restore point expired"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn journal_reads_headers_without_the_inverse() {
        let path = tmp_path("read-headers");
        let writer = AuditWriter::open(path.clone()).unwrap();
        for i in 0..55u64 {
            let large = two_part_intent(&format!("r{i:02}"), T - 100 + i);
            append_journal_intent(&writer, &large).unwrap();
        }
        // The inverse of the newest intent is no list of operations: the
        // read never decodes it.
        append_journal_intent(&writer, &intent_at("odd", T)).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let (kept, last) = raw.trim_end().rsplit_once('\n').unwrap();
        let mut odd: Value = serde_json::from_str(last).unwrap();
        odd["policy_journal"]["inverse"] = json!("x".repeat(1024));
        std::fs::write(&path, format!("{kept}\n{odd}\n")).unwrap();

        let pages = read_all(&path);
        assert_eq!(pages.len(), 2);
        assert_eq!(pages[0].entries.len(), MAX_JOURNAL_PAGE_ENTRIES);
        assert_eq!(pages[1].entries.len(), 6);
        assert_eq!(request_ids(&pages[0])[..2], ["odd", "r54"]);
        for entry in pages.iter().flat_map(|page| &page.entries) {
            assert!(entry.complete && entry.inverse_complete);
            assert_eq!(entry.operations, ["device.add pc"]);
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// The top-level keys of the `policy_journal` object of each line.
    fn journal_keys(path: &Path) -> Vec<Vec<String>> {
        journal_lines(path)
            .into_iter()
            .map(|(raw, _, _)| {
                let line: Value = serde_json::from_str(&raw).unwrap();
                let keys = line["policy_journal"].as_object().unwrap().keys();
                keys.cloned().collect()
            })
            .collect()
    }

    /// An agent apply records the level its credential had; an intent
    /// without one (an operator's) writes no `level` key.
    #[test]
    fn an_intent_with_a_level_writes_the_key_and_its_entry_reads_it() {
        let path = tmp_path("level");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let mut agent = intent();
        agent.request_id = "req-2".into();
        agent.level = Some("ask-for-approval".into());
        append_journal_intent(&writer, &intent()).unwrap();
        append_journal_intent(&writer, &agent).unwrap();
        let keys = journal_keys(&path);
        assert!(!keys[0].iter().any(|key| key == "level"), "{:?}", keys[0]);
        assert!(keys[1].iter().any(|key| key == "level"), "{:?}", keys[1]);
        let page = read(&path, &[]);
        assert_eq!(request_ids(&page), ["req-2", "req-1"]);
        assert_eq!(page.entries[0].level.as_deref(), Some("ask-for-approval"));
        assert_eq!(page.entries[1].level, None);
        let encoded = serde_json::to_value(&page.entries[1]).unwrap();
        assert!(encoded.get("level").is_none(), "{encoded}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn an_intent_without_entities_has_no_entities_key() {
        let path = tmp_path("no-entities");
        let writer = AuditWriter::open(path.clone()).unwrap();
        append_journal_intent(&writer, &intent()).unwrap();
        append_journal_intent_with(&writer, &intent(), &JournalEntities::default()).unwrap();
        let keys = [
            "actor",
            "approved_by",
            "created_unix_seconds",
            "credential_id",
            "inverse",
            "inverse_complete",
            "kind",
            "operations",
            "part",
            "parts",
            "payload_hash",
            "request_id",
            "tier",
        ];
        let mut lines = journal_keys(&path);
        for line in &mut lines {
            line.sort();
            assert_eq!(*line, keys);
        }
        assert_eq!(lines.len(), 2);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn entities_are_capped_sorted_and_on_part_one_only() {
        let path = tmp_path("entities");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let mut large = intent();
        large.operations = (0..256)
            .map(|i| format!("device.add d{i} {}", "d".repeat(400)))
            .collect();
        let long = "x".repeat(200);
        let entities = JournalEntities {
            devices: (0..100).rev().map(|i| format!("d{i:03}-{long}")).collect(),
            groups: vec!["family".into(), "family".into()],
            ..JournalEntities::default()
        };
        append_journal_intent_with(&writer, &large, &entities).unwrap();

        // intent_parts checks every line is under MAX_JOURNAL_LINE_BYTES.
        let parts = intent_parts(&path);
        assert!(parts.len() >= 2, "{}", parts.len());
        let first = parts[0].entities.as_ref().unwrap();
        let expected: Vec<String> = (0..64).map(|i| format!("d{i:03}-{long}")).collect();
        assert_eq!(first.devices, expected);
        assert!(first.groups.is_empty() && first.truncated);
        assert!(parts[1..].iter().all(|part| part.entities.is_none()));
        let operations: Vec<&String> = parts.iter().flat_map(|part| &part.operations).collect();
        assert_eq!(operations.len(), 256);

        // Under the cap, every class is kept, deduped.
        append_journal_intent_with(&writer, &intent(), &entities_of(&["pc", "pc"], &["family"]))
            .unwrap();
        let parts = intent_parts(&path);
        let last = parts.last().unwrap().entities.clone().unwrap();
        assert_eq!(*last, entities_of(&["pc"], &["family"]));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    fn entities_of(devices: &[&str], groups: &[&str]) -> JournalEntities {
        JournalEntities {
            devices: devices.iter().map(|id| id.to_string()).collect(),
            groups: groups.iter().map(|id| id.to_string()).collect(),
            ..JournalEntities::default()
        }
    }

    #[test]
    fn journal_skips_operator_rules_line_whose_hash_fails() {
        let path = tmp_path("read-forged");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let forged = intent_at("forged", T);
        append_journal_intent(&writer, &forged).unwrap();
        append_uor_line(&writer, &forged, "op-forged", UorAuditPersistence::Aborted);
        let kept = intent_at("kept", T + 10);
        append_journal_intent(&writer, &kept).unwrap();
        append_uor_line(&writer, &kept, "op-kept", UorAuditPersistence::Committed);
        let aborted = JournalOutcome::NotApplied {
            reason: "aborted".into(),
        };
        let outcomes = |page: &JournalPage| -> Vec<(String, JournalOutcome)> {
            page.entries
                .iter()
                .map(|entry| (entry.request_id.clone(), entry.outcome.clone()))
                .collect()
        };
        assert_eq!(
            outcomes(&read(&path, &[])),
            [
                ("kept".to_owned(), JournalOutcome::Applied),
                ("forged".to_owned(), aborted)
            ]
        );

        // Edited to committed, still valid JSON, its hash kept.
        let raw = std::fs::read_to_string(&path).unwrap();
        let edited = raw.replace(r#""persistence":"aborted""#, r#""persistence":"committed""#);
        assert_ne!(edited, raw);
        std::fs::write(&path, edited).unwrap();
        assert_eq!(
            outcomes(&read(&path, &[])),
            [
                ("kept".to_owned(), JournalOutcome::Applied),
                ("forged".to_owned(), JournalOutcome::OutcomeUnknown)
            ]
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn journal_skips_operator_rules_line_without_hash() {
        let path = tmp_path("read-unhashed");
        let writer = AuditWriter::open(path.clone()).unwrap();
        let applied = intent_at("unhashed", T);
        append_journal_intent(&writer, &applied).unwrap();
        append_uor_line(&writer, &applied, "op", UorAuditPersistence::Committed);
        assert_eq!(read(&path, &[]).entries[0].outcome, JournalOutcome::Applied);

        let raw = std::fs::read_to_string(&path).unwrap();
        let mut removed = 0;
        let lines: Vec<String> = raw
            .lines()
            .map(|line| {
                let mut value: Value = serde_json::from_str(line).unwrap();
                if value["event"] != "operator_rules_operation" {
                    return line.to_owned();
                }
                removed += 1;
                value.as_object_mut().unwrap().remove("uor_event_hash");
                value.to_string()
            })
            .collect();
        assert_eq!(removed, 1);
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        assert_eq!(
            read(&path, &[]).entries[0].outcome,
            JournalOutcome::OutcomeUnknown
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}

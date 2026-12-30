//! Read tools: the node's status, its traffic figures, the devices it
//! knows, its profiles, groups and labels, and by kind its subnets,
//! schedules, local DNS records, rewrites and security and tracking
//! settings, its query log, a domain verdict, its lists, the journal of
//! agent changes and its cluster view. Each reads through
//! [`dispatch_for_mcp`], except the policy objects and the journal, which
//! the operator-rule job client reads; each keeps only the fields named
//! here and cleans every string it passes on.

use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use rmcp::model::CallToolResult;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Semaphore};

use super::cap::{
    clean, finish, fit_lists, fit_rows, Fitted, MAX_COPY_BYTES, NARROWER_FILTER_HINT,
    RANKINGS_CUT_HINT, ROWS_CHANGED_HINT,
};
use super::log_cursor::{CursorError, Cursors, LogCursors, LogFilter, ID_LEN, LIFETIME};
use crate::cli::commands::blocklists::derive_subscription;
use crate::cli::commands::credential::timestamp;
use crate::config::audit::{AuditEvent, AuditRecord, AuditResult, UorAuditOrigin};
use crate::config::journal::{JournalCursor, JournalEntry, JournalOutcome, JournalRestore};
use crate::config::schema::{Schedule, ScheduleTargetType, Subnet};
use crate::config::settings::{LocalDnsRecord, LocalDnsRecordType, LogMode, RewriteRule};
use crate::filter::verdict::{ClientResolution, Refusal};
use crate::ipc::protocol::{
    CustomListsReadRequest, CustomListsReadResponse, DeviceStatEntry, DeviceViewDto, DomainCount,
    IpcCommand, IpcResponse, ListBlockCount, MappedDeviceDto, QueryLogDto, QueryLogFileState,
    TimeBucketDto, UnmappedDeviceDto,
};
use crate::ipc::socket_server::DaemonState;
use crate::lists::catalog::{Catalog, CatalogEntry};
use crate::lists::status::BlocklistStatusDto;
use crate::mcp::access::Caller;
use crate::mcp::catalog::{Access, ToolError, ToolFuture, ToolSpec};
use crate::mcp::dispatch::{dispatch_for_mcp, full_domain, DAEMON_FAILED};
use crate::mcp::McpState;
use crate::operator_rules::{
    ErrorCode, GroupObject, LabelObject, ListDetail, ListPage, OperatorRulesError, PageRequest,
    PolicyObjects, ProfileObject, RulePage, RuleRow, SecuritySettings, TrackingSettings,
    TransportLimits,
};
use crate::tracking::query_log::{parse_timestamp_epoch, QueryLogCursor};
use crate::tracking::time_series::{hour_in_24h_window, MAX_DAILY};

pub static TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "get_status",
        description: "Health of this Warden node: version, uptime, DNS listen address, \
                      upstream mode and server count, domain and cache figures, blocklist \
                      counts and the problems it reports, plus this credential's name, \
                      its level, query-log access and expiry date. lists.loaded counts loaded \
                      sources. lists.origin gives direct refreshes and local retry history. \
                      On a replica, lists.replication gives activation and primary sync.",
        input_schema: no_arguments,
        access: Access::Read,
        secondary_ok: true,
        idempotent: false,
        handler: get_status,
    },
    ToolSpec {
        name: "get_stats",
        description: "Traffic figures this node holds in memory: totals and 24-hour figures \
                      (blocked_pct leaves security refusals out of both sides), the most \
                      queried and most blocked domains and the lists that blocked \
                      most (24 hours and since start; only the 24-hour rows carry \
                      count_24h), the hourly buckets of the last 24 hours, the daily \
                      buckets (daily_buckets counts them; days with no traffic have no \
                      bucket), and query counts for the 50 busiest devices. Lists that do \
                      not fit one reply are cut from the end and counted in omitted, and hint \
                      then says so; it is null when nothing is cut. The figures are \
                      refreshed at most every 30 seconds.",
        input_schema: no_arguments,
        access: Access::Read,
        secondary_ok: true,
        idempotent: false,
        handler: get_stats,
    },
    ToolSpec {
        name: "list_devices",
        description: "Devices this node knows. A mapped device is in the config and gives \
                      its id, name, IP, profile, groups, device type, department and whether \
                      it skips the blocklists. When enforce_device_mac drops it at its \
                      pinned address, it also gives mac_drop: the reason (no_mac, other_mac \
                      or unknown), that address and the profile its queries get there; \
                      profile stays the device's own. An unmapped device was only seen in \
                      traffic and gives its IP, MAC and vendor. kind picks mapped, \
                      unmapped or all (the default). A cut page gives next_cursor, and any \
                      other page null: pass it as cursor, with the same kind, for the next \
                      page. truncated \
                      means rows were left out to fit one reply, and omitted counts them; \
                      the cursor steps over a row too large for a reply. The list is \
                      refreshed at most every 30 seconds, so a page read after a refresh can \
                      repeat or skip a row.",
        input_schema: list_devices_schema,
        access: Access::Read,
        secondary_ok: true,
        idempotent: false,
        handler: list_devices,
    },
    ToolSpec {
        name: "list_policy_objects",
        description: "The profiles, groups and labels in this node's config, and by kind its \
                      subnets, schedules, local DNS records, rewrites and security and \
                      tracking settings. A profile row gives its id, name, whether it is the \
                      default profile, block_all, its blocklist overrides (list, the id \
                      list_blocklists gives, and policy: deny, allow or ignore), its mounted \
                      custom lists, and used_by: the counts of devices, groups, subnets and \
                      schedules that name it directly. A group row gives its id, name, \
                      profile, priority, devices (the group's own member list, the list a \
                      group set replaces) and joined_by_device (the devices that name the \
                      group themselves). A label row gives the id, field (device_type or \
                      department) and name of a device-type or department label. Owner \
                      labels, label descriptions, device owners and notes are never shown. A \
                      subnet row gives its id, name, cidrs, profile and priority. A schedule \
                      row gives its id, name, target_type (device or group), target_id, \
                      profile, days, hours and expires_at (null when it has none). A \
                      local_dns row gives its profile (null for a global record), domain, \
                      record_type (A, AAAA or CNAME), value, match_subdomains and ttl_secs \
                      (null for the node default). A rewrite row gives its profile, from, to \
                      and match_subdomains. security gives one row of settings (enabled, rrl, \
                      rate_limit and tunneling values, where exempt_domains_count is a \
                      count), then one tunneling_exemption row per exempt domain: a set of \
                      exempt_domains replaces the whole list, so read every \
                      tunneling_exemption page first. tracking gives one row: enabled, \
                      query_log_enabled, retention_days, log_mode (all, blocked_only or \
                      sampled) and allowed_rate (a number for sampled, else null); it never \
                      gives the query-log path. tracking describes the answering node; the \
                      other kinds are the cluster's config. Each id, CIDR or day list keeps \
                      its first 32 entries, and more maps each cut list to the count left \
                      out, so a group row with more.devices or a subnet row with more.cidrs \
                      is not a full base for a set. kind picks profile, group, label or all \
                      (the default: profiles, groups and labels only), or one of subnet, \
                      schedule, local_dns, rewrite, security and tracking, which come only \
                      when named. A cut page gives next_cursor, and any other page null: \
                      pass it as cursor, with the same kind, for the next page. truncated \
                      means rows were left out to fit one reply, and omitted counts them; \
                      the cursor steps over a row too large for a reply. Each call reads the \
                      current config, named by config_revision, so a change between pages \
                      can repeat or skip a row.",
        input_schema: list_policy_objects_schema,
        access: Access::Read,
        secondary_ok: true,
        idempotent: false,
        handler: list_policy_objects,
    },
    ToolSpec {
        name: "search_query_log",
        description: "Rows of this node's query log, newest first: time, client IP, domain, \
                      query type and result, never the client name. Needs query-log access \
                      (logs:read). minutes is how far back from now the search goes: at most \
                      15, or at most 1440 with client_ip (one address) or domain; a longer \
                      window is refused, and without minutes the search takes the longest. \
                      domain keeps that exact name, not its subdomains; a non-ASCII domain \
                      is matched in its xn-- form. blocked_only keeps blocked queries and \
                      security refusals only. A \
                      page holds at most 50 rows. A page with more gives next_cursor, good \
                      once and for 10 minutes: pass it as cursor, alone or with the same \
                      arguments, for the next page. Every page reads back to where the first \
                      page's window starts; a cursor is refused once the longest window and \
                      10 more minutes have passed since that start. A page can hold no rows and \
                      still give a cursor. truncated means rows were left out to fit one \
                      reply, and omitted counts them; the cursor steps over a row too large \
                      for a reply, and is null when a page still does not fit after two more \
                      reads; hint then says to narrow the search, and is null otherwise. \
                      oldest_kept is the time of the oldest row still kept, null when none \
                      is: older rows are gone, so few or no rows do not prove a quiet network. \
                      rows_cut_before is set when the size limit deleted part of a day: rows \
                      before it may be missing, also after oldest_kept. The summary of the \
                      first page says so when the window starts before either time. \
                      Each call that reads the log is recorded in the node's audit log.",
        input_schema: search_query_log_schema,
        access: Access::Logs,
        secondary_ok: true,
        idempotent: false,
        handler: search_query_log,
    },
    ToolSpec {
        name: "check_domain",
        description: "Whether this node would block a domain, for the client at client_ip or, \
                      without one, under the default profile; without client_ip the source \
                      list is skipped and resolution is null. It applies only the source list \
                      (server.allow_from), the profile the client resolves to and the operator \
                      policy. It does not apply the security pre-checks, local records, the \
                      CNAME chain, response-IP checks or the readiness gate, and any of those \
                      can answer a real query differently. A client outside the source list, \
                      or with no profile, is refused, not blocked. blocked_by names a \
                      blocklist by its catalog id, or as list. domains takes 1 to 20 names \
                      for one client_ip in one call, instead of domain: one row per name in \
                      the order given, resolution once; one bad name refuses the whole call, \
                      and rows past the reply cap are cut from the end and counted in \
                      omitted. A check writes no MAC-mismatch audit warning. A non-ASCII \
                      domain is checked in its xn-- form.",
        input_schema: check_domain_schema,
        access: Access::Read,
        secondary_ok: true,
        idempotent: false,
        handler: check_domain,
    },
    ToolSpec {
        name: "list_blocklists",
        description: "The blocklists this node loads: id, source (the catalog name, the \
                      origin of an http or https URL, file for a local file, or other for \
                      any other URL scheme), domain count, outcome of the last refresh (ok, \
                      failed or never) and when the last good refresh was. id is the \
                      catalog list id, such as privacy-ads, or list- and 8 hex digits for \
                      any other list. A cut page gives \
                      next_cursor, and any other page null: pass it as cursor for the next \
                      page. truncated means rows were left out to fit one reply, and omitted \
                      counts them; the cursor steps over a row too large for a reply. A \
                      reload between pages can shift the rows, so a page can repeat or skip \
                      one.",
        input_schema: offset_cursor_schema,
        access: Access::Read,
        secondary_ok: true,
        idempotent: false,
        handler: list_blocklists,
    },
    ToolSpec {
        name: "list_custom_lists",
        description: "The operator's custom lists: id, name, description, rule and invalid \
                      row counts, size and the profiles that use each. A page with more gives \
                      next_cursor: pass it as cursor for the next page. truncated means rows \
                      were left out to fit one reply, and omitted counts them; the cursor \
                      steps over a row too large for a reply, and is null when a page still \
                      does not fit after two reads; hint then says to call again with the \
                      same cursor, and is null otherwise. The first page, read with no \
                      cursor, is shared for 30 seconds, so it may be up to 30 seconds old.",
        input_schema: list_custom_lists_schema,
        access: Access::Read,
        secondary_ok: true,
        idempotent: false,
        handler: list_custom_lists,
    },
    ToolSpec {
        name: "get_custom_list_rules",
        description: "The rule rows of one custom list, by its id: line number, text, row \
                      reference, rule key, action, and whether the row is valid or a \
                      duplicate. A page with more gives next_cursor: pass it as cursor for \
                      the next page. truncated means rows were left out to fit one reply, \
                      and omitted counts them; the cursor steps over a row too large for a \
                      reply, and is null when a page still does not fit after two reads; hint \
                      then says to call again with the same cursor, and is null otherwise.",
        input_schema: custom_list_rules_schema,
        access: Access::Read,
        secondary_ok: true,
        idempotent: false,
        handler: get_custom_list_rules,
    },
    ToolSpec {
        name: "get_journal",
        description: "The changes agents made through MCP on this node in the last 7 days, \
                      newest first by the second each one started in; entries of one second \
                      come in no set order, so find a change by the request_id its plan and \
                      apply answers give. The operator's own changes are not listed. Each entry \
                      gives the credential id, the request id, the tier, whether an operator \
                      approved it, when it was made, its operations in short form, whether \
                      the entry is complete and its undo operations are, the outcome \
                      (applied, not_applied with a reason, or outcome_unknown when no record \
                      says), whether its audit line is still pending, and whether it can be \
                      restored (restorable, or not_restorable with a reason); \
                      plan_restore takes a restorable entry of this credential. A restore \
                      entry lists no undo operations, so its inverse_complete is false, yet it \
                      can be restored when it reads restorable. A page with \
                      more gives next_cursor, good once and for 10 minutes: pass it as cursor \
                      for the next page. A page can hold no entries and still give a cursor. \
                      truncated means entries were left out to fit one reply, and omitted \
                      counts them; the cursor goes on after the last entry shown. An entry \
                      too large for a reply alone loses its last operations and reads \
                      incomplete. A cluster secondary refuses this read: agents change \
                      policy on the primary, and its journal is there.",
        input_schema: get_journal_schema,
        access: Access::Read,
        // The journal holds the changes made on this node. Agents change
        // policy only on the primary, so a secondary's would read as none.
        secondary_ok: false,
        idempotent: false,
        handler: get_journal,
    },
    #[cfg(feature = "cluster")]
    ToolSpec {
        name: "get_cluster_status",
        description: "This node's live cluster view: role, whether the nodes agree, the \
                      primary it polls as peer (scheme://host[:port] only), whether the last \
                      poll of the primary worked and seconds since the last sync (these three \
                      apply to a secondary only, and are null elsewhere), policy generation, \
                      and the roster with each node's address, load and whether it is \
                      online, this node first. On a primary with a membership roster, the \
                      head adds policy_epoch and roster_age_secs (the age of the roster \
                      read), and the other rows are the enrolled members by name, revoked ones \
                      included, with state, sync and last_confirmation_secs, and the load \
                      fields are null. state is the membership state: pending means enrolled, \
                      not yet active. sync is the policy state: current runs the primary's \
                      current policy, pending not yet, stale has not confirmed lately, \
                      revoked is revoked, null means no confirmation since the primary \
                      started. online is true only for sync current or pending. On a primary \
                      with a membership roster this node's row has state, sync, \
                      last_confirmation_secs and the load fields null and address \"local\". A primary \
                      with no member reads converged false once that read is older than \
                      the stale window (45 s by default). A cut page gives next_cursor, and any other \
                      page null: pass it as cursor for the next page. truncated means rows \
                      were left out to fit one reply, and omitted counts them; the cursor \
                      steps over a row too large for a reply. A node that joins or leaves \
                      between pages can shift the rows, so a page can repeat or skip one.",
        input_schema: offset_cursor_schema,
        access: Access::Read,
        secondary_ok: true,
        idempotent: false,
        handler: get_cluster_status,
    },
];

/// How long one daemon read serves every credential. `GetAllDevices`
/// re-reads the ARP table on each call, so agents polling it add at most
/// one ARP read per window, however many credentials they use.
const SHARED_FOR: Duration = Duration::from_secs(30);

/// `get_stats` sends the busiest devices only.
const STATS_DEVICES: usize = 50;

/// One daemon read shared by every credential for [`SHARED_FOR`]. The read
/// runs in its own task, which holds the lock across it and keeps the
/// answer: a caller that arrives during it waits for that answer instead
/// of sending its own, and a caller that goes away does not stop it, so
/// the work done still serves the window. A failed read is not kept.
/// Only Read-tier allowlisted commands may be kept here: a caller served
/// from it passed `catalog::callable` but not the daemon dispatch.
struct Shared<T>(Arc<Mutex<Kept<T>>>);

/// A kept answer and when its read started.
type Kept<T> = Option<(Instant, Arc<T>)>;

impl<T> Default for Shared<T> {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(None)))
    }
}

impl<T: Send + Sync + 'static> Shared<T> {
    async fn get(
        &self,
        now: Instant,
        read: impl Future<Output = Result<T, ToolError>> + Send + 'static,
    ) -> Result<Arc<T>, ToolError> {
        let slot = Arc::clone(&self.0);
        let fill = tokio::spawn(async move {
            let mut held = slot.lock().await;
            if let Some((at, value)) = held.as_ref() {
                if now.saturating_duration_since(*at) < SHARED_FOR {
                    return Ok(Arc::clone(value));
                }
            }
            let value = Arc::new(read.await?);
            *held = Some((now, Arc::clone(&value)));
            Ok(value)
        });
        fill.await.unwrap_or(Err(DAEMON_FAILED))
    }
}

/// Agent custom-list and policy-object reads the daemon runs at once. Each
/// takes the config lock and loads the config twice, and runs on when its
/// caller goes away.
const CUSTOM_LIST_READS: usize = 2;

/// How long a custom-list or policy-object read waits for a free slot
/// before it is busy.
const CUSTOM_LIST_WAIT: Duration = Duration::from_secs(2);

/// Agent journal reads queued or running at once. Each is a job in the
/// operator-rule queue and waits there while the config is locked, so more
/// of them could fill the queue and refuse a change.
const JOURNAL_READS: usize = 2;

/// The reads the hub shares across credentials.
pub struct Reads {
    devices: Shared<DeviceViewDto>,
    stats: Shared<(IpcResponse, Vec<DeviceStatEntry>)>,
    /// The first page of `list_custom_lists`, the call with no cursor.
    custom_lists: Shared<Value>,
    custom_list_reads: Arc<Semaphore>,
    journal_reads: Arc<Semaphore>,
    logs: LogCursors,
    journal: Cursors<JournalCursor>,
}

impl Default for Reads {
    fn default() -> Self {
        Self {
            devices: Shared::default(),
            stats: Shared::default(),
            custom_lists: Shared::default(),
            custom_list_reads: Arc::new(Semaphore::new(CUSTOM_LIST_READS)),
            journal_reads: Arc::new(Semaphore::new(JOURNAL_READS)),
            logs: LogCursors::default(),
            journal: Cursors::default(),
        }
    }
}

#[cfg(test)]
impl Reads {
    /// The custom-list read slots, which a test holds to show that a call
    /// reads no list ids.
    pub(crate) fn custom_list_reads(&self) -> Arc<Semaphore> {
        Arc::clone(&self.custom_list_reads)
    }
}

pub(super) fn no_arguments() -> Value {
    json!({"type": "object", "properties": {}, "additionalProperties": false})
}

/// The check behind `no_arguments`: a tool that takes none refuses any key.
pub(super) fn refuse_arguments(args: &Map<String, Value>) -> Result<(), ToolError> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(NO_ARGUMENTS)
    }
}

fn list_devices_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "kind": {"type": "string", "enum": ["mapped", "unmapped", "all"]},
            "cursor": {"type": "integer", "minimum": 0},
        },
        "additionalProperties": false,
    })
}

fn list_policy_objects_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "kind": {"type": "string", "enum": [
                "profile", "group", "label", "subnet", "schedule", "local_dns", "rewrite",
                "security", "tracking", "all",
            ]},
            "cursor": {"type": "integer", "minimum": 0},
        },
        "additionalProperties": false,
    })
}

/// The schema of a tool whose one argument is the offset cursor.
fn offset_cursor_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"cursor": {"type": "integer", "minimum": 0}},
        "additionalProperties": false,
    })
}

fn search_query_log_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "minutes": {"type": "integer", "minimum": 1, "maximum": FILTERED_LOG_MINUTES},
            "client_ip": {"type": "string", "maxLength": MAX_SHORT_ARGUMENT},
            "domain": {"type": "string", "maxLength": MAX_DOMAIN_INPUT},
            "blocked_only": {"type": "boolean"},
            "cursor": {"type": "string", "maxLength": ID_LEN},
        },
        "additionalProperties": false,
    })
}

fn get_journal_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"cursor": {"type": "string", "maxLength": ID_LEN}},
        "additionalProperties": false,
    })
}

fn check_domain_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "domain": {"type": "string", "maxLength": MAX_DOMAIN_INPUT},
            "domains": {
                "type": "array",
                "minItems": 1,
                "maxItems": MAX_DOMAINS,
                "items": {"type": "string", "maxLength": MAX_DOMAIN_INPUT},
            },
            "client_ip": {"type": "string", "maxLength": MAX_SHORT_ARGUMENT},
        },
        "additionalProperties": false,
    })
}

fn list_custom_lists_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"cursor": {"type": "string", "maxLength": MAX_CURSOR}},
        "additionalProperties": false,
    })
}

fn custom_list_rules_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "id": {"type": "string", "maxLength": MAX_SHORT_ARGUMENT},
            "cursor": {"type": "string", "maxLength": MAX_CURSOR},
        },
        "required": ["id"],
        "additionalProperties": false,
    })
}

/// Which node answered, so an agent talking to a cluster can tell.
#[cfg(feature = "cluster")]
pub(super) fn answered_by(daemon: &DaemonState) -> Value {
    use crate::config::schema::ClusterRole;
    match daemon.cluster_observe.as_deref() {
        Some(observe) => json!({
            "node": observe.node_name.as_deref().map(clean),
            "role": match observe.role {
                ClusterRole::Primary => "primary",
                ClusterRole::Secondary => "secondary",
            },
        }),
        None => json!({"node": null, "role": "standalone"}),
    }
}

#[cfg(not(feature = "cluster"))]
pub(super) fn answered_by(_: &DaemonState) -> Value {
    json!({"node": null, "role": "standalone"})
}

fn get_status(state: Arc<McpState>, caller: Caller, args: Map<String, Value>) -> ToolFuture {
    Box::pin(async move {
        refuse_arguments(&args)?;
        let status = dispatch_for_mcp(&state, &caller, IpcCommand::Status).await?;
        let expires = state
            .hub
            .access
            .snapshot()
            .get(&caller.credential_id)
            .and_then(|credential| credential.expires);
        let (mut value, summary) = status_view(&status)?;
        value.insert("answered_by".to_owned(), answered_by(&state.daemon));
        value.insert(
            "credential".to_owned(),
            json!({
                "name": clean(&caller.name),
                "level": caller.level.as_str(),
                "query_logs": caller.logs,
                "expires": expires.map(|date| date.to_string()),
            }),
        );
        finish(Value::Object(value), summary)
    })
}

/// The status fields an agent may read, and the summary. Never the pid, a
/// path or another credential; the problem fields become fixed codes.
fn status_view(status: &IpcResponse) -> Result<(Map<String, Value>, String), ToolError> {
    use crate::lists::status::CycleOutcome;

    let IpcResponse::Status {
        listen,
        upstream_mode,
        upstream_count,
        domain_count,
        cache_entries,
        list_count,
        uptime_secs,
        query_log_drops,
        version,
        cache_cap,
        cache_weighted_size,
        lists_active,
        lists_total,
        lists_loaded,
        lists_replication,
        lists_truncated,
        lists_corpus_refusal,
        lists_cycle,
        lists_corpus_freeze,
        lc2_list_diagnostics: diagnostics,
        ..
    } = status
    else {
        return Err(DAEMON_FAILED);
    };
    let cycle = lists_cycle.as_ref();
    let problems: Vec<&str> = [
        (lists_corpus_refusal.is_some(), "list_corpus_over_limit"),
        (lists_corpus_freeze.is_some(), "list_corpus_frozen"),
        (
            cycle.is_some_and(|c| {
                c.generation_degraded || c.outcome == Some(CycleOutcome::SpillRollbackFailed)
            }),
            "list_generation_degraded",
        ),
        (
            cycle.is_some_and(|c| c.source_coverage_incomplete),
            "list_sources_incomplete",
        ),
        (
            cycle.is_some_and(|c| c.outcome == Some(CycleOutcome::ClearedNoSources)),
            "blocklists_cleared",
        ),
        (
            cycle.is_some_and(|c| c.outcome == Some(CycleOutcome::ConfigRejected)),
            "config_rejected",
        ),
        (*lists_truncated > 0, "lists_truncated"),
        // A replica keeps retry history from when it fetched its own lists.
        (
            lists_replication.is_none() && diagnostics.failed > 0,
            "lists_failed",
        ),
        (
            lists_replication.is_none() && diagnostics.stale_over_7d > 0,
            "lists_stale",
        ),
        (
            lists_replication
                .as_ref()
                .is_some_and(|r| r.active_corpus.is_none()),
            "list_replication_activation_unconfirmed",
        ),
        (
            lists_replication
                .as_ref()
                .is_some_and(|r| !r.last_poll_ok || r.last_sync_secs.is_none()),
            "list_replication_sync_unconfirmed",
        ),
        (
            query_log_drops.as_ref().is_some_and(|drops| {
                drops.channel_full > 0
                    || drops.flush_open_errors > 0
                    || drops.flush_write_errors > 0
            }),
            "query_log_drops",
        ),
    ]
    .into_iter()
    .filter_map(|(found, code)| found.then_some(code))
    .collect();
    let summary = format!("{} problems reported; up {uptime_secs} s", problems.len());
    let value = json!({
        "version": clean(version),
        "uptime_secs": uptime_secs,
        "listen": clean(listen),
        "upstream": {"mode": clean(upstream_mode), "servers": upstream_count},
        "domains": domain_count,
        "cache": {
            "entries": cache_entries,
            "weighted_size": cache_weighted_size,
            "capacity": cache_cap,
        },
        "lists": {
            "configured": list_count,
            "total": lists_total,
            "active": lists_active,
            "loaded": lists_loaded.max(lists_active),
            "origin": {
                "last_refresh_ok": lists_active,
                "retry_history": diagnostics,
            },
            "replication": lists_replication.as_ref().map(|replica| json!({
                "corpus_active": replica.active_corpus.is_some(),
                "last_sync_secs": replica.last_sync_secs,
                "last_poll_ok": replica.last_poll_ok,
            })),
            "truncated": lists_truncated,
            "failed": diagnostics.failed,
            "pending": diagnostics.pending,
            "stale_over_7d": diagnostics.stale_over_7d,
        },
        "problems": problems,
    });
    match value {
        Value::Object(map) => Ok((map, summary)),
        _ => Err(DAEMON_FAILED),
    }
}

fn get_stats(state: Arc<McpState>, caller: Caller, args: Map<String, Value>) -> ToolFuture {
    Box::pin(async move {
        refuse_arguments(&args)?;
        let read = {
            let (state, caller) = (Arc::clone(&state), caller.clone());
            async move {
                let totals = IpcCommand::TrackingStats { token: None };
                let totals = dispatch_for_mcp(&state, &caller, totals).await?;
                let devices = IpcCommand::DeviceStats { token: None };
                let devices = dispatch_for_mcp(&state, &caller, devices).await?;
                stats_reply(totals, devices)
            }
        };
        let stats = state.hub.reads.stats.get(Instant::now(), read).await?;
        let (totals, devices) = stats.as_ref();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let now = u64::try_from(now).unwrap_or(0);
        let (value, summary) = stats_view(totals, devices, answered_by(&state.daemon), now)?;
        finish(value, summary)
    })
}

/// The two replies `get_stats` keeps, checked before they are kept, so a
/// reply of another kind is never served for 30 seconds.
fn stats_reply(
    totals: IpcResponse,
    devices: IpcResponse,
) -> Result<(IpcResponse, Vec<DeviceStatEntry>), ToolError> {
    match (totals, devices) {
        (totals @ IpcResponse::TrackingStats { .. }, IpcResponse::DeviceList { clients }) => {
            Ok((totals, clients))
        }
        _ => Err(DAEMON_FAILED),
    }
}

/// Totals first; then the lists, the 24-hour ones first, so they are the
/// last to lose rows to the budget. Only the 24-hour lists carry
/// `count_24h`; the since-start rows leave it out. Device rows carry counts,
/// never a domain. `now` is the Unix time the hourly window ends at.
fn stats_view(
    totals: &IpcResponse,
    devices: &[DeviceStatEntry],
    answered_by: Value,
    now: u64,
) -> Result<(Value, String), ToolError> {
    let IpcResponse::TrackingStats {
        queries_total,
        blocked_total,
        blocked_pct,
        cache_hit_rate,
        cache_negative_hits,
        refused_security_total,
        uptime_secs,
        top_blocked,
        top_queried,
        hourly,
        daily,
        cache_hit_rate_24h,
        blocked_pct_24h,
        cache_hit_rate_delta_1h,
        blocked_pct_delta_1h,
        top_blocked_lists,
        top_blocked_24h,
        top_queried_24h,
        top_blocked_lists_24h,
        ..
    } = totals
    else {
        return Err(DAEMON_FAILED);
    };
    let counted = |key: &str, name: String, count: u64, count_24h: Option<u64>| {
        let mut row = Map::new();
        row.insert(key.to_owned(), json!(name));
        row.insert("count".to_owned(), json!(count));
        if let Some(count_24h) = count_24h {
            row.insert("count_24h".to_owned(), json!(count_24h));
        }
        Value::Object(row)
    };
    let domains = |rows: &[DomainCount], last_day: bool| -> Vec<Value> {
        let row = |row: &DomainCount| {
            let count_24h = last_day.then_some(row.count_24h);
            counted("domain", clean(&row.domain), row.count, count_24h)
        };
        rows.iter().map(row).collect()
    };
    let lists = |rows: &[ListBlockCount], last_day: bool| -> Vec<Value> {
        let row = |row: &ListBlockCount| {
            let count_24h = last_day.then_some(row.count_24h);
            counted("list", list_label(&row.label), row.count, count_24h)
        };
        rows.iter().map(row).collect()
    };
    let buckets = |rows: &[TimeBucketDto]| -> Vec<Value> {
        let row = |bucket: &TimeBucketDto| {
            json!({
                "start": bucket.timestamp,
                "queries": bucket.queries,
                "blocked": bucket.blocked,
                "cache_hits": bucket.cache_hits,
                "refused": bucket.refused,
            })
        };
        rows.iter().map(row).collect()
    };
    let mut busiest: Vec<&DeviceStatEntry> = devices.iter().collect();
    busiest.sort_by_key(|device| std::cmp::Reverse(device.queries));
    let device_rows: Vec<Value> = busiest
        .iter()
        .take(STATS_DEVICES)
        .map(|d| {
            json!({
                "name": clean(&d.name),
                "ip": clean(&d.ip),
                "queries": d.queries,
                "blocked": d.blocked,
                "cache_hits": d.cache_hits,
            })
        })
        .collect();
    let recent_hours: Vec<TimeBucketDto> = hourly
        .iter()
        .filter(|bucket| hour_in_24h_window(bucket.timestamp, now))
        .cloned()
        .collect();

    let mut head = Map::new();
    head.insert("answered_by".to_owned(), answered_by);
    head.insert("queries_total".to_owned(), json!(queries_total));
    head.insert("blocked_total".to_owned(), json!(blocked_total));
    head.insert(
        "refused_security_total".to_owned(),
        json!(refused_security_total),
    );
    head.insert("blocked_pct".to_owned(), json!(blocked_pct));
    head.insert("cache_hit_rate".to_owned(), json!(cache_hit_rate));
    head.insert("cache_negative_hits".to_owned(), json!(cache_negative_hits));
    head.insert("uptime_secs".to_owned(), json!(uptime_secs));
    head.insert(
        "last_24h".to_owned(),
        json!({
            "blocked_pct": blocked_pct_24h,
            "cache_hit_rate": cache_hit_rate_24h,
            "blocked_pct_change_1h": blocked_pct_delta_1h,
            "cache_hit_rate_change_1h": cache_hit_rate_delta_1h,
        }),
    );
    head.insert("hourly".to_owned(), json!(buckets(&recent_hours)));
    head.insert("daily".to_owned(), json!(buckets(daily)));
    head.insert("daily_buckets".to_owned(), json!(daily.len()));
    head.insert("retention_days".to_owned(), json!(MAX_DAILY));
    head.insert("devices_total".to_owned(), json!(devices.len()));
    // The hint at its length, so the fit counts it.
    head.insert("hint".to_owned(), json!(RANKINGS_CUT_HINT));
    let mut fitted = fit_lists(
        head,
        vec![
            ("top_blocked_24h", domains(top_blocked_24h, true)),
            ("top_queried_24h", domains(top_queried_24h, true)),
            ("top_blocked_lists_24h", lists(top_blocked_lists_24h, true)),
            ("devices", device_rows),
            ("top_blocked", domains(top_blocked, false)),
            ("top_queried", domains(top_queried, false)),
            ("top_blocked_lists", lists(top_blocked_lists, false)),
        ],
    );
    let hint = fitted.truncated.then_some(RANKINGS_CUT_HINT);
    if let Value::Object(map) = &mut fitted.value {
        map.insert("hint".to_owned(), json!(hint));
    }
    let shown = fitted
        .value
        .get("devices")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let summary = format!(
        "{queries_total} queries, {blocked_total} blocked; {shown} of {} devices shown; \
         {} rows omitted",
        devices.len(),
        fitted.omitted,
    );
    Ok((fitted.value, summary))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Mapped,
    Unmapped,
    All,
}

const NO_ARGUMENTS: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "this tool takes no arguments",
};

const BAD_DEVICE_ARGUMENTS: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "list_devices takes kind (mapped, unmapped or all) and cursor (the next_cursor \
           number of the previous page)",
};

const BAD_OFFSET_ARGUMENTS: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "this tool takes only cursor (the next_cursor number of the previous page)",
};

fn device_arguments(args: &Map<String, Value>) -> Result<(Kind, usize), ToolError> {
    if args.keys().any(|key| key != "kind" && key != "cursor") {
        return Err(BAD_DEVICE_ARGUMENTS);
    }
    let kind = match args.get("kind").map(Value::as_str) {
        None | Some(Some("all")) => Kind::All,
        Some(Some("mapped")) => Kind::Mapped,
        Some(Some("unmapped")) => Kind::Unmapped,
        Some(_) => return Err(BAD_DEVICE_ARGUMENTS),
    };
    let offset = offset_argument(args, BAD_DEVICE_ARGUMENTS)?;
    Ok((kind, offset))
}

/// The offset of a tool whose one argument is the cursor.
fn cursor_only(args: &Map<String, Value>) -> Result<usize, ToolError> {
    if args.keys().any(|key| key != "cursor") {
        return Err(BAD_OFFSET_ARGUMENTS);
    }
    offset_argument(args, BAD_OFFSET_ARGUMENTS)
}

/// The `cursor` of a tool that pages by offset, the `next_cursor` number
/// of the previous page, or 0 when absent; any other value gets `refusal`.
fn offset_argument(args: &Map<String, Value>, refusal: ToolError) -> Result<usize, ToolError> {
    match args.get("cursor") {
        None => Ok(0),
        Some(cursor) => cursor
            .as_u64()
            .and_then(|offset| usize::try_from(offset).ok())
            .ok_or(refusal),
    }
}

/// `head` plus as many leading `rows`, the rows from `offset` on, as fit
/// under `key`, and the rows kept. A cut page gives the offset of its
/// first left-out row as `next_cursor`, any other page null; a row too
/// large alone is stepped over, so paging always moves on.
fn offset_page(
    mut head: Map<String, Value>,
    key: &str,
    rows: Vec<Value>,
    offset: usize,
) -> (Value, usize) {
    let sent = rows.len();
    // The widest value the cursor takes, so the fit counts it.
    head.insert("next_cursor".to_owned(), json!(usize::MAX));
    let mut fitted = fit_rows(head, key, rows);
    let kept = sent - fitted.omitted;
    let next = fitted.truncated.then(|| offset.saturating_add(kept.max(1)));
    if let Value::Object(map) = &mut fitted.value {
        map.insert("next_cursor".to_owned(), json!(next));
    }
    (fitted.value, kept)
}

fn list_devices(state: Arc<McpState>, caller: Caller, args: Map<String, Value>) -> ToolFuture {
    Box::pin(async move {
        let (kind, offset) = device_arguments(&args)?;
        let read = {
            let (state, caller) = (Arc::clone(&state), caller.clone());
            async move {
                match dispatch_for_mcp(&state, &caller, IpcCommand::GetAllDevices).await? {
                    IpcResponse::DeviceView(view) => Ok(view),
                    _ => Err(DAEMON_FAILED),
                }
            }
        };
        let view = state.hub.reads.devices.get(Instant::now(), read).await?;
        let (value, summary) = devices_view(&view, kind, offset, answered_by(&state.daemon));
        finish(value, summary)
    })
}

/// Mapped devices first, then unmapped ones, from `offset`, paged by
/// [`offset_page`]. Only the rows from `offset` on are built.
fn devices_view(
    view: &DeviceViewDto,
    kind: Kind,
    offset: usize,
    answered_by: Value,
) -> (Value, String) {
    let mapped: &[MappedDeviceDto] = if kind == Kind::Unmapped {
        &[]
    } else {
        &view.mapped
    };
    let unmapped: &[UnmappedDeviceDto] = if kind == Kind::Mapped {
        &[]
    } else {
        &view.unmapped
    };
    let total = mapped.len() + unmapped.len();
    let unmapped_offset = offset.saturating_sub(mapped.len());
    let page: Vec<Value> = mapped
        .iter()
        .skip(offset)
        .map(mapped_row)
        .chain(unmapped.iter().skip(unmapped_offset).map(unmapped_row))
        .collect();
    let mut head = Map::new();
    head.insert("answered_by".to_owned(), answered_by);
    head.insert("total".to_owned(), json!(total));
    let (value, kept) = offset_page(head, "devices", page, offset);
    let summary = format!("{kept} of {total} devices, from position {offset}");
    (value, summary)
}

/// Name, address, profile and groups, plus the fields that explain a
/// verdict, among them `mac_drop` when `enforce_device_mac` drops the device
/// at its pinned address. Never the owner, notes, MAC addresses, vendor,
/// network name, last-seen time or hourly series.
fn mapped_row(device: &MappedDeviceDto) -> Value {
    let mut row = json!({
        "kind": "mapped",
        "id": device.id.as_deref().map(clean),
        "name": clean(&device.name),
        "ip": clean(&device.ip),
        "profile": clean(&device.profile),
        "groups": device.groups.iter().map(|group| clean(group)).collect::<Vec<_>>(),
        "device_type": device.device_type.as_deref().map(clean),
        "department": device.department.as_deref().map(clean),
        "unfiltered": device.unfiltered,
    });
    if let (Some(marker), Value::Object(fields)) = (&device.mac_drop, &mut row) {
        let marker = json!({
            "reason": marker.reason,
            "ip": clean(&marker.ip),
            "profile": clean(&marker.profile),
        });
        fields.insert("mac_drop".to_owned(), marker);
    }
    row
}

/// What the network shows about a device the config does not name.
fn unmapped_row(device: &UnmappedDeviceDto) -> Value {
    json!({
        "kind": "unmapped",
        "ip": clean(&device.ip),
        "mac": device.mac.as_deref().map(clean),
        "vendor": device.vendor.as_deref().map(clean),
    })
}

const BAD_POLICY_OBJECT_ARGUMENTS: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "list_policy_objects takes kind (profile, group, label, subnet, schedule, \
           local_dns, rewrite, security, tracking or all) and cursor (the next_cursor number \
           of the previous page)",
};

const POLICY_OBJECTS_FAILED: &str = "the Warden daemon could not read its profiles and \
                                     groups; try again, or the operator can check its log";

/// The most entries a policy-object row shows of one id list, so that
/// every row fits a page alone.
const MAX_ROW_IDS: usize = 32;

/// The `kind` rows a `list_policy_objects` call keeps, None for all, and
/// its offset.
fn policy_object_arguments(
    args: &Map<String, Value>,
) -> Result<(Option<&'static str>, usize), ToolError> {
    if args.keys().any(|key| key != "kind" && key != "cursor") {
        return Err(BAD_POLICY_OBJECT_ARGUMENTS);
    }
    let kind = match args.get("kind").map(Value::as_str) {
        None | Some(Some("all")) => None,
        Some(Some("profile")) => Some("profile"),
        Some(Some("group")) => Some("group"),
        Some(Some("label")) => Some("label"),
        Some(Some("subnet")) => Some("subnet"),
        Some(Some("schedule")) => Some("schedule"),
        Some(Some("local_dns")) => Some("local_dns"),
        Some(Some("rewrite")) => Some("rewrite"),
        Some(Some("security")) => Some("security"),
        Some(Some("tracking")) => Some("tracking"),
        Some(_) => return Err(BAD_POLICY_OBJECT_ARGUMENTS),
    };
    let offset = offset_argument(args, BAD_POLICY_OBJECT_ARGUMENTS)?;
    Ok((kind, offset))
}

fn list_policy_objects(state: Arc<McpState>, _: Caller, args: Map<String, Value>) -> ToolFuture {
    Box::pin(async move {
        let (kind, offset) = policy_object_arguments(&args)?;
        let jobs = state.daemon.operator_rule_jobs.clone();
        let jobs = jobs.ok_or(DAEMON_FAILED)?;
        let slots = Arc::clone(&state.hub.reads.custom_list_reads);
        // The task owns its slot: a caller that goes away does not free it
        // while the config load still runs.
        let read = tokio::spawn(async move {
            let _slot = tokio::time::timeout(CUSTOM_LIST_WAIT, slots.acquire_owned())
                .await
                .map_err(|_| BUSY)?
                .map_err(|_| DAEMON_FAILED)?;
            // The engine's message can name paths: its code goes out alone.
            jobs.policy_objects().await.map_err(|error| {
                tracing::warn!("agent policy-object read failed: {error}");
                ToolError::Daemon {
                    code: error.code.as_str(),
                    text: POLICY_OBJECTS_FAILED,
                }
            })
        });
        let objects = read.await.unwrap_or(Err(DAEMON_FAILED))?;
        let by = answered_by(&state.daemon);
        let (value, summary) = policy_objects_view(&objects, kind, offset, by);
        finish(value, summary)
    })
}

/// The rows `kind` names from `offset`, paged by [`offset_page`]: profiles,
/// then groups, then labels for None, "all" and those three kinds, and the
/// rows of one area for any other kind. Only the rows from `offset` on are
/// built, and at most [`MAX_AREA_ROWS`] of an area.
fn policy_objects_view(
    objects: &PolicyObjects,
    kind: Option<&str>,
    offset: usize,
    answered_by: Value,
) -> (Value, String) {
    let (total, page) = match kind {
        Some("subnet") => area_rows(&objects.subnets, offset, subnet_row),
        Some("schedule") => area_rows(&objects.schedules, offset, schedule_row),
        Some("local_dns") => area_rows(&objects.local_records, offset, |(profile, record)| {
            local_dns_row(profile.as_deref(), record)
        }),
        Some("rewrite") => area_rows(&objects.rewrites, offset, |(profile, rule)| {
            rewrite_row(profile, rule)
        }),
        Some("security") => security_rows(&objects.security, offset),
        Some("tracking") => area_rows(
            std::slice::from_ref(&objects.tracking),
            offset,
            tracking_row,
        ),
        _ => profile_group_label_rows(objects, kind, offset),
    };
    let mut head = Map::new();
    head.insert("answered_by".to_owned(), answered_by);
    head.insert(
        "config_revision".to_owned(),
        json!(clean(&objects.config_revision)),
    );
    head.insert("total".to_owned(), json!(total));
    let (value, kept) = offset_page(head, "objects", page, offset);
    let summary = format!("{kept} of {total} policy objects, from position {offset}");
    (value, summary)
}

/// The most rows of one area a call builds. The smallest row, a tunneling
/// exemption, is over 40 bytes and a page holds under 10 kB, so 512 rows
/// never fit one page and a cut page always gives its cursor.
const MAX_AREA_ROWS: usize = 512;

// An exemption row with an empty domain is 42 bytes. A lower cap could let
// a page hold every built row, and the rows past the cap would be dropped
// with no cursor.
const _: () = assert!(MAX_AREA_ROWS * 42 > MAX_COPY_BYTES);

/// The count of `items` and the rows of those from `offset` on, at most
/// [`MAX_AREA_ROWS`]. The skip comes before `row`, so skipped items are not
/// built.
fn area_rows<T>(items: &[T], offset: usize, row: impl Fn(&T) -> Value) -> (usize, Vec<Value>) {
    let page = items.iter().skip(offset).take(MAX_AREA_ROWS).map(row);
    (items.len(), page.collect())
}

/// The settings row, then one row per exempt domain, from `offset`.
fn security_rows(security: &SecuritySettings, offset: usize) -> (usize, Vec<Value>) {
    let exempt = &security.tunneling_exempt_domains;
    let page = std::iter::once(None)
        .chain(exempt.iter().map(Some))
        .skip(offset)
        .take(MAX_AREA_ROWS)
        .map(|domain| domain.map_or_else(|| security_row(security), |d| exemption_row(d)));
    (1 + exempt.len(), page.collect())
}

/// Profiles, then groups, then labels, those `kind` names (None for all),
/// from `offset`: the total and the rows.
fn profile_group_label_rows(
    objects: &PolicyObjects,
    kind: Option<&str>,
    offset: usize,
) -> (usize, Vec<Value>) {
    let keeps = |name: &str| kind.is_none_or(|kind| kind == name);
    let profiles: &[ProfileObject] = if keeps("profile") {
        &objects.profiles
    } else {
        &[]
    };
    let groups: &[GroupObject] = if keeps("group") { &objects.groups } else { &[] };
    let labels: &[LabelObject] = if keeps("label") { &objects.labels } else { &[] };
    let total = profiles.len() + groups.len() + labels.len();
    let group_offset = offset.saturating_sub(profiles.len());
    let label_offset = group_offset.saturating_sub(groups.len());
    let page: Vec<Value> = profiles
        .iter()
        .skip(offset)
        .map(profile_row)
        .chain(groups.iter().skip(group_offset).map(group_row))
        .chain(labels.iter().skip(label_offset).map(label_row))
        .collect();
    (total, page)
}

/// The first [`MAX_ROW_IDS`] of `items`; the count of the rest goes in
/// `more` under `key`.
fn first_ids(
    items: impl ExactSizeIterator<Item = Value>,
    key: &str,
    more: &mut Map<String, Value>,
) -> Vec<Value> {
    let rest = items.len().saturating_sub(MAX_ROW_IDS);
    if rest > 0 {
        more.insert(key.to_owned(), json!(rest));
    }
    items.take(MAX_ROW_IDS).collect()
}

/// Each of `ids`, cleaned.
fn cleaned(ids: &[String]) -> impl ExactSizeIterator<Item = Value> + '_ {
    ids.iter().map(|id| json!(clean(id)))
}

/// A profile, its overrides by the list id `list_blocklists` gives, its
/// mounts and the counts of what names it directly.
fn profile_row(profile: &ProfileObject) -> Value {
    let mut more = Map::new();
    let lists = profile
        .lists
        .iter()
        .map(|(id, policy)| json!({"list": clean(&list_handle(id)), "policy": policy.wire_str()}));
    let lists = first_ids(lists, "lists", &mut more);
    let custom_lists = first_ids(cleaned(&profile.custom_lists), "custom_lists", &mut more);
    json!({
        "kind": "profile",
        "id": clean(&profile.id),
        "name": clean(&profile.display_name),
        "default": profile.default,
        "block_all": profile.block_all,
        "lists": lists,
        "custom_lists": custom_lists,
        "used_by": {
            "devices": profile.devices,
            "groups": profile.groups,
            "subnets": profile.subnets,
            "schedules": profile.schedules,
        },
        "more": more,
    })
}

/// A group and its members from both sides: `devices` is its own list.
fn group_row(group: &GroupObject) -> Value {
    let mut more = Map::new();
    let devices = first_ids(cleaned(&group.devices), "devices", &mut more);
    let joined = first_ids(
        cleaned(&group.joined_by_device),
        "joined_by_device",
        &mut more,
    );
    json!({
        "kind": "group",
        "id": clean(&group.id),
        "name": clean(&group.display_name),
        "profile": clean(&group.profile),
        "priority": group.priority,
        "devices": devices,
        "joined_by_device": joined,
        "more": more,
    })
}

fn label_row(label: &LabelObject) -> Value {
    json!({
        "kind": "label",
        "id": clean(&label.id),
        "field": label.field,
        "name": clean(&label.display_name),
    })
}

/// A subnet and its CIDRs.
fn subnet_row(subnet: &Subnet) -> Value {
    let mut more = Map::new();
    let cidrs = first_ids(cleaned(&subnet.cidrs), "cidrs", &mut more);
    json!({
        "kind": "subnet",
        "id": clean(subnet.id.as_str()),
        "name": clean(&subnet.display_name),
        "cidrs": cidrs,
        "profile": clean(subnet.profile.as_str()),
        "priority": subnet.priority,
        "more": more,
    })
}

/// A schedule: the target it overrides, the profile it applies and when.
fn schedule_row(schedule: &Schedule) -> Value {
    let mut more = Map::new();
    let days = first_ids(cleaned(&schedule.days), "days", &mut more);
    let target_type = match schedule.target_type {
        ScheduleTargetType::Device => "device",
        ScheduleTargetType::Group => "group",
    };
    let expires_at = schedule.expires_at.and_then(|at| {
        at.format(&time::format_description::well_known::Rfc3339)
            .ok()
    });
    json!({
        "kind": "schedule",
        "id": clean(schedule.id.as_str()),
        "name": clean(&schedule.display_name),
        "target_type": target_type,
        "target_id": clean(schedule.target_id.as_str()),
        "profile": clean(schedule.profile.as_str()),
        "days": days,
        "hours": clean(&schedule.hours),
        "expires_at": expires_at,
        "more": more,
    })
}

/// A local DNS record; `profile` is None for a global one.
fn local_dns_row(profile: Option<&str>, record: &LocalDnsRecord) -> Value {
    let record_type = match record.record_type {
        LocalDnsRecordType::A => "A",
        LocalDnsRecordType::AAAA => "AAAA",
        LocalDnsRecordType::CNAME => "CNAME",
    };
    json!({
        "kind": "local_dns",
        "profile": profile.map(clean),
        "domain": clean(&record.domain),
        "record_type": record_type,
        "value": clean(&record.value),
        "match_subdomains": record.match_subdomains,
        "ttl_secs": record.ttl_secs,
    })
}

fn rewrite_row(profile: &str, rule: &RewriteRule) -> Value {
    json!({
        "kind": "rewrite",
        "profile": clean(profile),
        "from": clean(&rule.from),
        "to": clean(&rule.to),
        "match_subdomains": rule.match_subdomains,
    })
}

/// The security values under the keys of `security set`; the exempt domains
/// come as rows of their own, here only their count.
fn security_row(security: &SecuritySettings) -> Value {
    json!({
        "kind": "security",
        "enabled": security.enabled,
        "rrl": {
            "enabled": security.rrl_enabled,
            "responses_per_second": security.rrl_responses_per_second,
            "window_secs": security.rrl_window_secs,
            "slip_rate": security.rrl_slip_rate,
        },
        "rate_limit": {
            "enabled": security.rate_limit_enabled,
            "queries_per_second": security.rate_limit_queries_per_second,
            "burst": security.rate_limit_burst,
        },
        "tunneling": {
            "enabled": security.tunneling_enabled,
            // A float that is not finite gives null.
            "entropy_threshold": security.tunneling_entropy_threshold,
            "label_len_threshold": security.tunneling_label_len_threshold,
            "max_unbroken_run": security.tunneling_max_unbroken_run,
            "entropy_min_len": security.tunneling_entropy_min_len,
            "subdomain_rate": security.tunneling_subdomain_rate,
            "window_secs": security.tunneling_window_secs,
            "exempt_domains_count": security.tunneling_exempt_domains.len(),
        },
    })
}

fn exemption_row(domain: &str) -> Value {
    json!({"kind": "tunneling_exemption", "domain": clean(domain)})
}

/// The tracking values: never the query-log path, which the settings do
/// not hold.
fn tracking_row(tracking: &TrackingSettings) -> Value {
    let (log_mode, allowed_rate) = match tracking.log_mode {
        LogMode::All => ("all", None),
        LogMode::BlockedOnly => ("blocked_only", None),
        LogMode::Sampled { allowed_rate } => ("sampled", Some(allowed_rate)),
    };
    // The f32 through its shortest decimal form: widened, 0.1 would read
    // 0.10000000149011612. A float that is not finite gives null.
    let allowed_rate = allowed_rate.and_then(|rate| rate.to_string().parse::<f64>().ok());
    json!({
        "kind": "tracking",
        "enabled": tracking.enabled,
        "query_log_enabled": tracking.query_log_enabled,
        "retention_days": tracking.retention_days,
        "log_mode": log_mode,
        "allowed_rate": allowed_rate,
    })
}

/// Longest domain `check_domain` takes, in bytes, before its `xn--` form.
const MAX_DOMAIN_INPUT: usize = 1024;

/// Longest custom-list cursor; the daemon refuses longer ones too.
const MAX_CURSOR: usize = 1024;

/// Longest client address or custom-list id a tool takes.
const MAX_SHORT_ARGUMENT: usize = 64;

/// Most names one `check_domain` call takes.
const MAX_DOMAINS: usize = 20;

const BAD_DOMAIN_ARGUMENTS: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "check_domain takes domain (a domain name) or domains (1 to 20 domain names), and client_ip (an IP address)",
};

/// The names to check, whether they came as `domains`, and the client.
type DomainArguments = (Vec<String>, bool, Option<String>);

fn domain_arguments(args: &Map<String, Value>) -> Result<DomainArguments, ToolError> {
    if args
        .keys()
        .any(|key| !matches!(key.as_str(), "domain" | "domains" | "client_ip"))
    {
        return Err(BAD_DOMAIN_ARGUMENTS);
    }
    let name = |value: &Value| match value {
        Value::String(domain) if domain.len() <= MAX_DOMAIN_INPUT => wire_form(domain),
        _ => Err(BAD_DOMAIN_ARGUMENTS),
    };
    let (names, batch) = match (args.get("domain"), args.get("domains")) {
        (Some(domain), None) => (vec![name(domain)?], false),
        (None, Some(Value::Array(items))) if (1..=MAX_DOMAINS).contains(&items.len()) => {
            (items.iter().map(name).collect::<Result<_, _>>()?, true)
        }
        _ => return Err(BAD_DOMAIN_ARGUMENTS),
    };
    let client_ip = match args.get("client_ip") {
        None => None,
        Some(Value::String(ip)) if ip.len() <= MAX_SHORT_ARGUMENT => Some(ip.clone()),
        Some(_) => return Err(BAD_DOMAIN_ARGUMENTS),
    };
    Ok((names, batch, client_ip))
}

/// The name a DNS query for `domain` carries: a non-ASCII name in its
/// `xn--` form, as a client's resolver sends it. The DNS path filters on
/// that form, so the check answers for the same name.
fn wire_form(domain: &str) -> Result<String, ToolError> {
    if domain.is_ascii() {
        return Ok(domain.to_owned());
    }
    let name = hickory_proto::rr::Name::from_utf8(domain).map_err(|_| BAD_DOMAIN_ARGUMENTS)?;
    let ascii = name.to_ascii();
    Ok(ascii.strip_suffix('.').unwrap_or(&ascii).to_owned())
}

fn check_domain(state: Arc<McpState>, caller: Caller, args: Map<String, Value>) -> ToolFuture {
    Box::pin(async move {
        let (names, batch, client_ip) = domain_arguments(&args)?;
        let mut replies = Vec::with_capacity(names.len());
        for domain in names {
            let query = IpcCommand::Query {
                domain,
                client_ip: client_ip.clone(),
            };
            replies.push(dispatch_for_mcp(&state, &caller, query).await?);
        }
        let answered_by = answered_by(&state.daemon);
        let (value, summary) = if batch {
            domains_view(&replies, answered_by)?
        } else {
            domain_view(replies.first().ok_or(DAEMON_FAILED)?, answered_by)?
        };
        finish(value, summary)
    })
}

/// The fixed hint a cut `check_domain` batch gives.
const DOMAINS_CUT_HINT: &str =
    "rows are cut from the end to fit one reply; check the omitted names in a new call";

/// One row per reply in input order, `resolution` once from the first
/// reply (every name is asked for the same client), cut by [`fit_rows`].
fn domains_view(replies: &[IpcResponse], answered_by: Value) -> Result<(Value, String), ToolError> {
    let mut rows = Vec::with_capacity(replies.len());
    for reply in replies {
        rows.push(Value::Object(domain_row(reply)?.0));
    }
    let blocked = rows
        .iter()
        .filter(|row| row.get("verdict") == Some(&json!("blocked")))
        .count();
    let resolution = match replies.first() {
        Some(IpcResponse::QueryResult { resolution, .. }) => {
            resolution.as_ref().map(resolution_view)
        }
        _ => None,
    };
    let mut head = Map::new();
    head.insert("answered_by".to_owned(), answered_by);
    head.insert("resolution".to_owned(), json!(resolution));
    // The hint at its length, so the fit counts it.
    head.insert("hint".to_owned(), json!(DOMAINS_CUT_HINT));
    let mut fitted = fit_rows(head, "results", rows);
    if let Value::Object(map) = &mut fitted.value {
        if !fitted.truncated {
            map.remove("hint");
        }
    }
    let summary = format!(
        "{} verdicts: {blocked} blocked, {} omitted",
        replies.len(),
        fitted.omitted
    );
    Ok((fitted.value, summary))
}

/// The verdict and what explains it, from the daemon's `QueryResult`.
fn domain_view(reply: &IpcResponse, answered_by: Value) -> Result<(Value, String), ToolError> {
    let (mut row, resolution) = domain_row(reply)?;
    let verdict = row
        .get("verdict")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    row.insert("answered_by".to_owned(), answered_by);
    row.insert(
        "resolution".to_owned(),
        json!(resolution.map(resolution_view)),
    );
    Ok((Value::Object(row), format!("verdict: {verdict}")))
}

/// `domain`, `verdict` and `blocked_by` of one `QueryResult`, with its resolution.
fn domain_row(
    reply: &IpcResponse,
) -> Result<(Map<String, Value>, Option<&ClientResolution>), ToolError> {
    let IpcResponse::QueryResult {
        domain,
        blocked,
        blocked_by,
        resolution,
    } = reply
    else {
        return Err(DAEMON_FAILED);
    };
    let verdict = verdict(*blocked, blocked_by.as_deref(), resolution.as_ref());
    let named = *blocked && resolution.as_ref().and_then(|r| r.refused).is_none();
    let row = json!({
        "domain": clean(domain),
        "verdict": verdict,
        "blocked_by": blocked_by.as_deref().filter(|_| named).map(blocked_by_view),
    });
    let Value::Object(row) = row else {
        unreachable!("json! object")
    };
    Ok((row, resolution.as_ref()))
}

/// The DNS path refuses a client outside the source list or with no
/// profile before any list is read, so neither is called blocked. Without
/// a client the daemon gives no resolution: a missing default profile then
/// shows only as a block with no cause.
fn verdict(
    blocked: bool,
    blocked_by: Option<&str>,
    resolution: Option<&ClientResolution>,
) -> &'static str {
    match resolution.and_then(|resolution| resolution.refused) {
        Some(Refusal::SourceNotAllowed) => "refused by the source list",
        Some(Refusal::NoProfile) => "refused: no profile for this client",
        None if !blocked => "allowed",
        None if blocked_by.is_none() => "refused: no profile for this client",
        None => "blocked",
    }
}

/// What blocked the domain, in the daemon's words, with a list label
/// passed through [`list_label`]; cleaned whole, so the prefix counts
/// toward the cut.
fn blocked_by_view(blocked_by: &str) -> String {
    match blocked_by.strip_prefix("list:") {
        Some(label) => clean(&format!("list:{}", list_label(label))),
        None => clean(blocked_by),
    }
}

/// The Purge catalog ids this build embeds. The live catalog publishes no
/// other while the network test `fallback_entries_track_the_live_catalog`
/// passes.
// shortcut: an id the live catalog adds after this build shows as `list`
// until the build embeds it; keep the daemon's loaded catalog if that bites.
static CATALOG_IDS: LazyLock<Vec<String>> = LazyLock::new(|| {
    Catalog::fallback()
        .entries()
        .iter()
        .map(CatalogEntry::id)
        .collect()
});

/// The config ids `warden lists add` writes for the embedded catalog
/// entries, such as `privacy-ads` for `privacy/ads`.
static CATALOG_LIST_IDS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let catalog = Catalog::fallback();
    CATALOG_IDS
        .iter()
        .filter_map(|id| derive_subscription(id, &catalog).ok())
        .map(|(id, _)| id)
        .collect()
});

/// A `[[blocklists]]` config id as an agent sees it: an id `warden lists
/// add` writes for an embedded catalog entry stays, any other reads `list-`
/// and the first 8 hex digits of its SHA-256. The CLI builds a URL list's
/// id from the URL's file name, which can be a key.
pub(crate) fn list_handle(config_id: &str) -> String {
    if CATALOG_LIST_IDS.iter().any(|id| id == config_id) {
        return config_id.to_owned();
    }
    let mut digest = hex::encode(Sha256::digest(config_id.as_bytes()));
    digest.truncate(8);
    format!("list-{digest}")
}

/// What an agent reads in place of an engine text when the list ids to hide
/// in it could not be read.
pub(crate) const LIST_IDS_UNREAD: &str =
    "the reason is not shown: Warden could not read its policy to hide the list ids in it";

/// `text` with every token that is one of the `[[blocklists]]` config ids
/// `config_ids` given as [`list_handle`] gives it, so an engine text an
/// agent reads never names a list by an id the agent does not see. A token
/// is a longest run of the characters of a config id: an id inside a longer
/// token stays. With no ids, because they could not be read, the whole
/// text is withheld.
// shortcut: only the ids of the current config are hidden, so a journal
// reason or a receipt diagnostic written before its list left the config
// keeps that id; upgrade when journal entries and receipts record the list
// ids of their own operations.
pub(crate) fn hide_list_ids(text: &str, config_ids: Option<&[String]>) -> String {
    let Some(config_ids) = config_ids else {
        return LIST_IDS_UNREAD.to_owned();
    };
    let in_id = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    let mut hidden = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(in_id) {
        let (before, from) = rest.split_at(start);
        let (token, after) = from.split_at(from.find(|c| !in_id(c)).unwrap_or(from.len()));
        hidden.push_str(before);
        if config_ids.iter().any(|id| id == token) {
            hidden.push_str(&list_handle(token));
        } else {
            hidden.push_str(token);
        }
        rest = after;
    }
    hidden.push_str(rest);
    hidden
}

/// `text` with each MAC address in it replaced by `(MAC)`: an engine text
/// can quote a device's MAC, which an agent never reads. First the value
/// the validator quotes after `.mac` or `.mac_aliases[N]`, valid or not, up
/// to its closing quote or the end of a cut text. Then each run of six
/// hex pairs joined by one `:` or `-`, or of three groups of four joined by
/// `.`, standing alone: a word around it, as in `eth0` or `MAC:`, may touch
/// it, but a longer run of hex groups with the same join, such as an IPv6
/// address, stays.
pub(crate) fn hide_macs(text: &str) -> String {
    hide_mac_runs(&hide_quoted_macs(text))
}

/// The value the validator quotes after `.mac "` or `.mac_aliases[N] "`.
fn hide_quoted_macs(text: &str) -> String {
    let mut hidden = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(".mac") {
        let (before, from) = rest.split_at(at);
        let after_field = from.strip_prefix(".mac").and_then(|tail| {
            let tail = match tail.strip_prefix("_aliases[") {
                Some(index) => index
                    .trim_start_matches(|c: char| c.is_ascii_digit())
                    .strip_prefix(']')?,
                None => tail,
            };
            tail.strip_prefix(" \"")
        });
        hidden.push_str(before);
        let Some(value) = after_field else {
            hidden.push_str(".mac");
            rest = from.strip_prefix(".mac").unwrap_or_default();
            continue;
        };
        // The field name and the opening quote, as the text has them.
        let (head, _) = from.split_at(from.len() - value.len());
        hidden.push_str(head);
        hidden.push_str("(MAC)");
        rest = value.find('"').map_or("", |close| value.split_at(close).1);
    }
    hidden.push_str(rest);
    hidden
}

/// Each standalone run of MAC-shaped hex groups.
fn hide_mac_runs(text: &str) -> String {
    const JOINS: [char; 3] = [':', '-', '.'];
    // Words of ASCII letters and digits, single joins, and anything else.
    let mut pieces: Vec<&str> = Vec::new();
    let mut rest = text;
    while let Some(first) = rest.chars().next() {
        let len = if first.is_ascii_alphanumeric() {
            rest.find(|c: char| !c.is_ascii_alphanumeric())
                .unwrap_or(rest.len())
        } else if JOINS.contains(&first) {
            first.len_utf8()
        } else {
            rest.find(|c: char| c.is_ascii_alphanumeric() || JOINS.contains(&c))
                .unwrap_or(rest.len())
        };
        let (piece, tail) = rest.split_at(len);
        pieces.push(piece);
        rest = tail;
    }
    let hex = |at: usize, width: Option<usize>| {
        pieces.get(at).is_some_and(|piece| {
            piece.bytes().all(|b| b.is_ascii_hexdigit())
                && !piece.is_empty()
                && width.is_none_or(|width| piece.len() == width)
        })
    };
    let join = |at: usize, join: char| {
        pieces
            .get(at)
            .is_some_and(|piece| piece.len() == 1 && piece.starts_with(join))
    };
    let mut hidden = String::with_capacity(text.len());
    let mut at = 0;
    while let Some(piece) = pieces.get(at) {
        let mac = [(':', 6, 2), ('-', 6, 2), ('.', 3, 4)]
            .into_iter()
            .find_map(|(sep, groups, width)| {
                let span = 2 * groups - 1;
                let whole = (0..span).all(|k| {
                    if k % 2 == 0 {
                        hex(at + k, Some(width))
                    } else {
                        join(at + k, sep)
                    }
                });
                let longer_before = at >= 2 && join(at - 1, sep) && hex(at - 2, None);
                let longer_after = join(at + span, sep) && hex(at + span + 1, None);
                (whole && !longer_before && !longer_after).then_some(span)
            });
        match mac {
            Some(span) => {
                hidden.push_str("(MAC)");
                at += span;
            }
            None => {
                hidden.push_str(piece);
                at += 1;
            }
        }
    }
    hidden
}

/// The `[[blocklists]]` config ids of the current config, read in a
/// custom-list read slot, or None when the read failed or found no slot.
pub(crate) async fn config_list_ids(state: &McpState) -> Option<Vec<String>> {
    let jobs = state.daemon.operator_rule_jobs.clone()?;
    let slots = Arc::clone(&state.hub.reads.custom_list_reads);
    // As in list_policy_objects, the task owns its slot.
    let read = tokio::spawn(async move {
        let _slot = tokio::time::timeout(CUSTOM_LIST_WAIT, slots.acquire_owned())
            .await
            .ok()?
            .ok()?;
        jobs.policy_objects()
            .await
            .ok()
            .map(|objects| objects.blocklists)
    });
    read.await.ok().flatten()
}

/// The config id of the one list among `config_ids` that an agent names
/// by `reference`, the id [`list_handle`] gives it.
pub(crate) fn config_list_id<'a>(
    reference: &str,
    config_ids: impl IntoIterator<Item = &'a str>,
) -> Result<String, ToolError> {
    let mut found = config_ids
        .into_iter()
        .filter(|id| list_handle(id) == reference);
    match (found.next(), found.next()) {
        (Some(id), None) => Ok(id.to_owned()),
        (None, _) => Err(ToolError::Daemon {
            code: "not_found",
            text: "no list has this id; read list_blocklists again",
        }),
        (Some(_), Some(_)) => Err(ToolError::Daemon {
            code: "invalid_argument",
            text: "this list id matches more than one list; ask the operator to rename one",
        }),
    }
}

/// A blocklist label an agent may see: a Purge catalog id such as
/// `privacy/ads` passes, anything else is `list`. A list with no catalog
/// entry is labelled from its URL file name, which can be a key, even one
/// of letters and digits only. The shape check stays as a second guard.
fn list_label(label: &str) -> String {
    let part = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    let catalog_id = match label.split_once('/') {
        Some((group, name)) => part(group) && part(name),
        None => part(label),
    };
    if catalog_id && CATALOG_IDS.iter().any(|id| id == label) {
        clean(label)
    } else {
        "list".to_owned()
    }
}

/// Where the resolver placed the client: config ids, and the display names
/// of the profile and of a matched device, all cleaned.
fn resolution_view(resolution: &ClientResolution) -> Value {
    let id = |id: &Option<String>| id.as_deref().map(clean);
    json!({
        "client_ip": clean(&resolution.client_ip),
        "profile": id(&resolution.profile),
        "profile_name": id(&resolution.profile_name),
        "level": id(&resolution.level),
        "device": id(&resolution.device),
        "device_name": id(&resolution.device_name),
        "group": id(&resolution.group),
        "subnet": id(&resolution.subnet),
        "schedule": id(&resolution.schedule),
        "unfiltered": resolution.unfiltered,
    })
}

fn list_blocklists(state: Arc<McpState>, caller: Caller, args: Map<String, Value>) -> ToolFuture {
    Box::pin(async move {
        let offset = cursor_only(&args)?;
        let command = IpcCommand::BlocklistStats { source_id: None };
        let IpcResponse::BlocklistStatsList { stats } =
            dispatch_for_mcp(&state, &caller, command).await?
        else {
            return Err(DAEMON_FAILED);
        };
        let (value, summary) = blocklists_view(&stats, offset, answered_by(&state.daemon));
        finish(value, summary)
    })
}

/// The blocklists from `offset`, paged by [`offset_page`]. The daemon
/// sends them in hash-map order, so they are sorted by source first: an
/// offset then holds from one call to the next until a reload.
fn blocklists_view(
    stats: &[BlocklistStatusDto],
    offset: usize,
    answered_by: Value,
) -> (Value, String) {
    let mut lists: Vec<&BlocklistStatusDto> = stats.iter().collect();
    lists.sort_by(|a, b| a.source.cmp(&b.source));
    let rows = lists.into_iter().skip(offset).map(blocklist_row).collect();
    let mut head = Map::new();
    head.insert("answered_by".to_owned(), answered_by);
    head.insert("total".to_owned(), json!(stats.len()));
    let (value, kept) = offset_page(head, "blocklists", rows, offset);
    let total = stats.len();
    let summary = format!("{kept} of {total} blocklists, from position {offset}");
    (value, summary)
}

/// No skipped-line samples and no failure text: both come from the list
/// or the daemon and can quote a path or the URL.
fn blocklist_row(list: &BlocklistStatusDto) -> Value {
    let source = blocklist_source(&list.source);
    let last_outcome = match list.last_outcome.as_str() {
        "ok" => "ok",
        "never_fetched" => "never",
        _ => "failed",
    };
    json!({
        "id": list.id.as_deref().map(list_handle),
        "source": clean(&source),
        "domains": list.entries,
        "last_outcome": last_outcome,
        "serving_cache": list.cache_loaded,
        "truncated": list.parsed_truncated > 0,
        "last_good_refresh": list.last_refresh_at.as_deref().map(clean),
    })
}

/// Where a blocklist comes from, without what can hold a key: an http or
/// https URL gives only its origin, as its path can hold a key and the
/// `id` field already names the list; a file URL is `file`; any other
/// scheme is `other`. Text that is no URL passes only when it is a Purge
/// catalog id such as `privacy/ads`; anything else, such as a local path or
/// a slug the catalog does not name, is `file`.
pub(super) fn blocklist_source(source: &str) -> String {
    match reqwest::Url::parse(source) {
        Ok(url) if matches!(url.scheme(), "http" | "https") && url.has_host() => {
            url.origin().ascii_serialization()
        }
        Ok(url) if url.scheme() == "file" => "file".to_owned(),
        Ok(_) => "other".to_owned(),
        Err(_) if catalog_name(source) => source.to_owned(),
        Err(_) => "file".to_owned(),
    }
}

/// A catalog name such as `privacy/ads`: two id-shaped halves that the
/// catalog names. A relative path of the same shape can be a key.
fn catalog_name(source: &str) -> bool {
    let id = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    };
    source
        .split_once('/')
        .is_some_and(|(group, name)| id(group) && id(name))
        && CATALOG_IDS.iter().any(|known| known == source)
}

/// A page of daemon rows fitted to the budget. The daemon's cursor points
/// past every row it sent, so when the fit cuts rows the same page is read
/// again asking for only the rows that fit, at most twice; a page still
/// cut after that goes out without a cursor and with [`ROWS_CHANGED_HINT`],
/// and any other page with a null hint. A page of one row too large alone
/// keeps the daemon's cursor, so paging steps over that row. `read`
/// takes the page size, first the IPC default, and gives the head, with
/// the daemon's `next_cursor` in it, and the rows.
async fn daemon_page<F, Fut>(key: &str, mut read: F) -> Result<Fitted, ToolError>
where
    F: FnMut(usize) -> Fut,
    Fut: Future<Output = Result<(Map<String, Value>, Vec<Value>), ToolError>>,
{
    let limit = TransportLimits::IPC.default_page_size;
    let page = paged(key, limit, ROWS_CHANGED_HINT, |limit| {
        let next = read(limit);
        async move { next.await.map(|(head, rows)| (head, rows, ())) }
    });
    Ok(page.await?.0)
}

/// [`daemon_page`] for a read that asks for `limit` rows first and gives
/// `hint` on a page still cut after its last read. `read` also gives a
/// value of its own, returned with the page from the read it came from.
async fn paged<T, F, Fut>(
    key: &str,
    mut limit: usize,
    hint: &'static str,
    mut read: F,
) -> Result<(Fitted, T), ToolError>
where
    F: FnMut(usize) -> Fut,
    Fut: Future<Output = Result<(Map<String, Value>, Vec<Value>, T), ToolError>>,
{
    let mut reads = 0;
    loop {
        let (mut head, rows, own) = read(limit).await?;
        reads += 1;
        // The hint text only on the last read, the one it can go out on, so
        // the fit counts it.
        head.insert("hint".to_owned(), json!((reads == 3).then_some(hint)));
        let sent = rows.len();
        let mut fitted = fit_rows(head, key, rows);
        let kept = sent - fitted.omitted;
        if !fitted.truncated || (sent == 1 && kept == 0) {
            if let Value::Object(map) = &mut fitted.value {
                map.insert("hint".to_owned(), Value::Null);
            }
            return Ok((fitted, own));
        }
        if reads == 3 {
            if let Value::Object(map) = &mut fitted.value {
                map.insert("next_cursor".to_owned(), Value::Null);
            }
            return Ok((fitted, own));
        }
        limit = kept.max(1);
    }
}

/// Whether `cursor` is the URL-safe base64, without padding, the daemon
/// writes, and no longer than it takes.
fn is_cursor(cursor: &str) -> bool {
    !cursor.is_empty()
        && cursor.len() <= MAX_CURSOR
        && cursor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The daemon's cursor, if it has the shape the daemon writes.
fn daemon_cursor(cursor: Option<String>) -> Value {
    json!(cursor.filter(|cursor| is_cursor(cursor)))
}

/// The `cursor` argument, if present, checked for the daemon's shape
/// before it reaches the daemon.
fn cursor_argument(args: &Map<String, Value>) -> Result<Option<String>, ToolError> {
    match text_argument(args, "cursor", MAX_CURSOR, false)? {
        Some(cursor) if !is_cursor(&cursor) => Err(BAD_CURSOR),
        cursor => Ok(cursor),
    }
}

const BUSY: ToolError = ToolError::Daemon {
    code: "busy",
    text: "other list and policy reads are running on this Warden node; try again in a few seconds",
};

const BAD_CURSOR: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "cursor takes the next_cursor text of the previous page, and id a custom list id",
};

/// The string `key` of `args` of at most `max` bytes, if present;
/// `required` refuses its absence.
fn text_argument(
    args: &Map<String, Value>,
    key: &str,
    max: usize,
    required: bool,
) -> Result<Option<String>, ToolError> {
    match args.get(key) {
        None if !required => Ok(None),
        Some(Value::String(text)) if text.len() <= max => Ok(Some(text.clone())),
        _ => Err(BAD_CURSOR),
    }
}

/// One custom-list read, in a task that takes a slot of
/// [`CUSTOM_LIST_READS`] and holds it until the daemon answers, so a
/// caller that goes away never frees a slot while its read still runs.
async fn custom_lists_read(
    state: &Arc<McpState>,
    caller: &Caller,
    request: CustomListsReadRequest,
) -> Result<CustomListsReadResponse, ToolError> {
    let command = IpcCommand::CustomListsRead {
        request,
        token: None,
    };
    let (state, caller) = (Arc::clone(state), caller.clone());
    let read = tokio::spawn(async move {
        let slots = Arc::clone(&state.hub.reads.custom_list_reads);
        let _slot = tokio::time::timeout(CUSTOM_LIST_WAIT, slots.acquire_owned())
            .await
            .map_err(|_| BUSY)?
            .map_err(|_| DAEMON_FAILED)?;
        dispatch_for_mcp(&state, &caller, command).await
    });
    match read.await.unwrap_or(Err(DAEMON_FAILED))? {
        IpcResponse::CustomListsRead { response } => Ok(response),
        _ => Err(DAEMON_FAILED),
    }
}

fn list_custom_lists(state: Arc<McpState>, caller: Caller, args: Map<String, Value>) -> ToolFuture {
    Box::pin(async move {
        if args.keys().any(|key| key != "cursor") {
            return Err(BAD_CURSOR);
        }
        let cursor = cursor_argument(&args)?;
        let first = cursor.is_none();
        let page = custom_lists_page(Arc::clone(&state), caller, cursor);
        let first_page = &state.hub.reads.custom_lists;
        let value = if first {
            first_page.get(Instant::now(), page).await?
        } else {
            Arc::new(page.await?)
        };
        let shown = value
            .get("lists")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let summary = format!("{shown} custom lists on this page");
        finish(Value::clone(&value), summary)
    })
}

/// One page of custom lists from `cursor`, fitted.
async fn custom_lists_page(
    state: Arc<McpState>,
    caller: Caller,
    cursor: Option<String>,
) -> Result<Value, ToolError> {
    let by = answered_by(&state.daemon);
    let fitted = daemon_page("lists", |limit| {
        let page = PageRequest {
            cursor: cursor.clone(),
            limit: Some(limit),
        };
        let read = custom_lists_read(&state, &caller, CustomListsReadRequest::List { page });
        let by = by.clone();
        async move {
            let CustomListsReadResponse::List(page) = read.await? else {
                return Err(DAEMON_FAILED);
            };
            Ok(custom_lists_parts(page, by))
        }
    })
    .await?;
    Ok(fitted.value)
}

/// The head and rows of one daemon page of custom lists.
fn custom_lists_parts(page: ListPage, answered_by: Value) -> (Map<String, Value>, Vec<Value>) {
    let mut head = Map::new();
    head.insert("answered_by".to_owned(), answered_by);
    head.insert(
        "config_revision".to_owned(),
        json!(clean(&page.config_revision)),
    );
    head.insert("orphan_packs".to_owned(), json!(page.orphan_packs.len()));
    head.insert("next_cursor".to_owned(), daemon_cursor(page.next_cursor));
    (head, page.lists.iter().map(custom_list_row).collect())
}

fn custom_list_row(list: &ListDetail) -> Value {
    json!({
        "id": clean(&list.id),
        "display_name": clean(&list.display_name),
        "description": clean(&list.description),
        "rule_count": list.rule_count,
        "invalid_rows": list.invalid_rows,
        "bytes": list.bytes,
        "profiles": list.profiles.iter().map(|id| clean(id)).collect::<Vec<_>>(),
        "pack_revision": clean(&list.pack_revision),
    })
}

fn get_custom_list_rules(
    state: Arc<McpState>,
    caller: Caller,
    args: Map<String, Value>,
) -> ToolFuture {
    Box::pin(async move {
        if args.keys().any(|key| key != "id" && key != "cursor") {
            return Err(BAD_CURSOR);
        }
        let id = text_argument(&args, "id", MAX_SHORT_ARGUMENT, true)?.unwrap_or_default();
        let cursor = cursor_argument(&args)?;
        let by = answered_by(&state.daemon);
        let fitted = daemon_page("rows", |limit| {
            let page = PageRequest {
                cursor: cursor.clone(),
                limit: Some(limit),
            };
            let request = CustomListsReadRequest::Rules {
                id: id.clone(),
                page,
            };
            let read = custom_lists_read(&state, &caller, request);
            let by = by.clone();
            async move {
                let CustomListsReadResponse::Rules(page) = read.await? else {
                    return Err(DAEMON_FAILED);
                };
                Ok(rule_parts(page, by))
            }
        })
        .await?;
        let value = fitted.value;
        let shown = value
            .get("rows")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        finish(value, format!("{shown} rule rows on this page"))
    })
}

/// The head and rows of one daemon page of a custom list's rules.
fn rule_parts(page: RulePage, answered_by: Value) -> (Map<String, Value>, Vec<Value>) {
    let mut head = Map::new();
    head.insert("answered_by".to_owned(), answered_by);
    head.insert("id".to_owned(), json!(clean(&page.id)));
    head.insert(
        "config_revision".to_owned(),
        json!(clean(&page.config_revision)),
    );
    head.insert(
        "pack_revision".to_owned(),
        json!(clean(&page.pack_revision)),
    );
    head.insert("next_cursor".to_owned(), daemon_cursor(page.next_cursor));
    (head, page.rows.iter().map(rule_row).collect())
}

fn rule_row(row: &RuleRow) -> Value {
    json!({
        "line": row.line,
        "raw": clean(&row.raw),
        "row_ref": clean(&row.row_ref),
        "rule_key": row.rule_key.as_deref().map(clean),
        "action": row.action,
        "valid": row.valid,
        "duplicate": row.duplicate,
    })
}

/// The longest window, in minutes, of a query-log search with no client
/// or domain filter.
const LOG_MINUTES: u32 = 15;

/// The longest window, in minutes, of a query-log search filtered to one
/// client address or one domain.
const FILTERED_LOG_MINUTES: u32 = 1_440;

/// The rows one query-log read asks the daemon for.
const LOG_ROWS: usize = 50;

const BAD_LOG_ARGUMENTS: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "search_query_log takes minutes (1 to 15, or 1 to 1440 with client_ip or domain), \
           client_ip (one IP address), domain (a domain name of two labels or more), \
           blocked_only (true or false) and cursor (the next_cursor of the previous page)",
};

const STALE_LOG_CURSOR: ToolError = ToolError::Daemon {
    code: "cursor_stale",
    text: "the query log was rotated since the previous page: start a new search",
};

const LATE_LOG_CURSOR: ToolError = ToolError::Daemon {
    code: "cursor_stale",
    text: "the first page of this search started too long ago for the rest of its window: \
           start a new search",
};

const NOT_AUDITED: ToolError = ToolError::Daemon {
    code: "audit_failed",
    text: "this read could not be recorded in the audit log, so no rows were sent; the \
           operator can check the daemon log",
};

/// The refusal of a cursor sent with other arguments than its first page.
const OTHER_ARGUMENTS: &str = "a call with cursor takes no other argument, or the ones of \
                               the first page";

/// The arguments of one `search_query_log` call besides the cursor,
/// checked; `None` where the call left one out.
struct LogArguments {
    minutes: Option<u32>,
    client_ip: Option<IpAddr>,
    domain: Option<String>,
    blocked_only: Option<bool>,
}

impl LogArguments {
    /// The filter of a first page. A window over its cap is refused, and a
    /// window left out is the longest allowed.
    fn first_page(self) -> Result<LogFilter, ToolError> {
        let cap = log_cap(self.client_ip.is_some() || self.domain.is_some());
        let minutes = self.minutes.unwrap_or(cap);
        if minutes > cap {
            return Err(BAD_LOG_ARGUMENTS);
        }
        Ok(LogFilter {
            minutes,
            client_ip: self.client_ip,
            domain: self.domain,
            blocked_only: self.blocked_only.unwrap_or(false),
        })
    }

    /// Whether each argument sent with a cursor is absent or the one its
    /// first page was read with.
    fn agree(&self, bound: &LogFilter) -> bool {
        self.minutes.is_none_or(|minutes| minutes == bound.minutes)
            && self.client_ip.is_none_or(|ip| bound.client_ip == Some(ip))
            && self
                .domain
                .as_ref()
                .is_none_or(|name| bound.domain.as_ref() == Some(name))
            && self
                .blocked_only
                .is_none_or(|blocked| blocked == bound.blocked_only)
    }
}

/// The longest window, in minutes, of a search filtered or not.
fn log_cap(filtered: bool) -> u32 {
    if filtered {
        FILTERED_LOG_MINUTES
    } else {
        LOG_MINUTES
    }
}

/// Whether a page of `filter` asked `elapsed` seconds after its first
/// page's start is past what the dispatch reads for a page with a cursor:
/// the longest window and one cursor life. Read anyway, it would miss the
/// oldest rows without a word.
fn too_late(filter: &LogFilter, elapsed: i64) -> bool {
    let cap = log_cap(filter.client_ip.is_some() || filter.domain.is_some());
    u64::try_from(elapsed).unwrap_or(0) > u64::from(cap) * 60 + LIFETIME.as_secs()
}

fn log_arguments(args: &Map<String, Value>) -> Result<(LogArguments, Option<String>), ToolError> {
    const KEYS: [&str; 5] = ["minutes", "client_ip", "domain", "blocked_only", "cursor"];
    if args.keys().any(|key| !KEYS.contains(&key.as_str())) {
        return Err(BAD_LOG_ARGUMENTS);
    }
    let text = |key, max| text_argument(args, key, max, false).map_err(|_| BAD_LOG_ARGUMENTS);
    let minutes = args
        .get("minutes")
        .map(|minutes| {
            minutes
                .as_u64()
                .and_then(|minutes| u32::try_from(minutes).ok())
                .filter(|minutes| *minutes > 0)
                .ok_or(BAD_LOG_ARGUMENTS)
        })
        .transpose()?;
    let client_ip = text("client_ip", MAX_SHORT_ARGUMENT)?
        .map(|ip| ip.parse::<IpAddr>().map_err(|_| BAD_LOG_ARGUMENTS))
        .transpose()?;
    let domain = text("domain", MAX_DOMAIN_INPUT)?
        .map(|name| log_domain(&name))
        .transpose()?;
    let blocked_only = args
        .get("blocked_only")
        .map(|blocked| blocked.as_bool().ok_or(BAD_LOG_ARGUMENTS))
        .transpose()?;
    let arguments = LogArguments {
        minutes,
        client_ip,
        domain,
        blocked_only,
    };
    Ok((arguments, text("cursor", ID_LEN)?))
}

/// `name` as the log holds it, in its `xn--` form, lowercase and without
/// one trailing dot, when the domain validator takes it and it has two
/// labels or more: a bare suffix such as `com` would open the day window
/// over most of the log. The dispatch keeps the rows of that name and its
/// subdomains; the tool keeps only the rows of the name itself.
fn log_domain(name: &str) -> Result<String, ToolError> {
    let name = wire_form(name).map_err(|_| BAD_LOG_ARGUMENTS)?;
    full_domain(&name).ok_or(BAD_LOG_ARGUMENTS)
}

fn search_query_log(state: Arc<McpState>, caller: Caller, args: Map<String, Value>) -> ToolFuture {
    Box::pin(async move {
        // Each page is a call of its own, checked before its cursor is taken.
        if !caller.logs {
            return Err(ToolError::LogsNotGranted);
        }
        let (arguments, cursor) = log_arguments(&args)?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let Some(id) = cursor else {
            let filter = arguments.first_page()?;
            let start = now - i64::from(filter.minutes) * 60;
            return log_page(&state, &caller, now, start, filter, None).await;
        };
        let cursors = &state.hub.reads.logs;
        let taken = cursors
            .take(&caller.credential_id, &id, Instant::now())
            .map_err(|error| ToolError::Engine {
                code: "invalid_argument",
                text: error.to_string(),
            })?;
        let (start, filter, from) = taken.value().clone();
        if too_late(&filter, now - start) {
            taken.consume();
            return Err(LATE_LOG_CURSOR);
        }
        let again = |filter, from| {
            let credential = &caller.credential_id;
            cursors.issue(credential, (start, filter, from), Instant::now())
        };
        // The cursor was taken, so a call that does not read its page gives
        // it again under a new id.
        if !arguments.agree(&filter) {
            taken.consume();
            let id = again(filter, from);
            return Err(ToolError::Engine {
                code: "invalid_argument",
                text: format!("{OTHER_ARGUMENTS}; call again with cursor {id}"),
            });
        }
        // Held across the read: a call cut before its reply puts the cursor
        // back under its own id.
        let page = log_page(&state, &caller, now, start, filter, Some(from)).await;
        let (_, filter, from) = taken.consume();
        match page {
            Err(error) if error != STALE_LOG_CURSOR => {
                Err(with_cursor(error, &again(filter, from)))
            }
            page => page,
        }
    })
}

/// `error` naming `id`, the cursor given again for the page it could not
/// read, so a failed read does not lose the agent's place in the log.
fn with_cursor(error: ToolError, id: &str) -> ToolError {
    let code = error.code();
    let text = match error {
        ToolError::Daemon { text, .. } => text.to_owned(),
        ToolError::Engine { text, .. } => text,
        other => return other,
    };
    ToolError::Engine {
        code,
        text: format!("{text}; call again with cursor {id} for the same page"),
    }
}

/// One page of the query log back to `start`, from `from`, the daemon
/// cursor of the previous page: read, recorded in the audit log, then
/// given the id of its own cursor.
async fn log_page(
    state: &Arc<McpState>,
    caller: &Caller,
    now: i64,
    start: i64,
    filter: LogFilter,
    from: Option<QueryLogCursor>,
) -> Result<CallToolResult, ToolError> {
    // A start ahead of the clock, after a step back, is an empty window.
    let since = Some(u64::try_from(now - start).unwrap_or(0));
    let client_ips: Vec<String> = filter.client_ip.iter().map(IpAddr::to_string).collect();
    let by = answered_by(&state.daemon);
    let (mut fitted, next) = paged("rows", LOG_ROWS, NARROWER_FILTER_HINT, |limit| {
        let command = IpcCommand::QueryLogs {
            limit,
            client: None,
            client_ips: client_ips.clone(),
            blocked_only: filter.blocked_only,
            domain: filter.domain.clone(),
            since_secs: since,
            cursor: from.clone(),
            advanced: None,
            token: None,
        };
        let read = dispatch_for_mcp(state, caller, command);
        let (by, by_client) = (by.clone(), filter.client_ip.is_some());
        let domain = filter.domain.clone();
        async move { log_parts(read.await?, by_client, domain.as_deref(), by) }
    })
    .await?;
    let rows = fitted
        .value
        .get("rows")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    audit_log_read(state, caller, &filter, rows).await?;
    // Issued only once the read is recorded, so a read that is not leaves
    // no cursor behind.
    let next = match (fitted.value.get("next_cursor"), next) {
        (Some(Value::String(_)), Some(ipc)) => {
            let logs = &state.hub.reads.logs;
            json!(logs.issue(&caller.credential_id, (start, filter, ipc), Instant::now()))
        }
        _ => Value::Null,
    };
    if let Value::Object(map) = &mut fitted.value {
        map.insert("next_cursor".to_owned(), next);
    }
    // Rows before the kept log or a size cut are gone, so an empty window
    // that starts earlier must not read as a quiet network. The first page
    // says so once, for the whole window.
    let inside_window = |key: &'static str| {
        let at = fitted.value.get(key).and_then(Value::as_str)?;
        (from.is_none() && parse_timestamp_epoch(at).is_some_and(|at| at > start)).then_some(at)
    };
    let summary = match (
        inside_window("rows_cut_before"),
        inside_window("oldest_kept"),
    ) {
        (Some(cut), _) => format!(
            "{rows} query-log rows on this page; the size limit deleted part of the log before \
             {cut}, so earlier rows may be missing"
        ),
        (None, Some(oldest)) => {
            format!(
                "{rows} query-log rows on this page; the log covers only the time since {oldest}"
            )
        }
        (None, None) => format!("{rows} query-log rows on this page"),
    };
    finish(fitted.value, summary)
}

/// The head, rows and daemon cursor of one query-log read.
type LogRead = (Map<String, Value>, Vec<Value>, Option<QueryLogCursor>);

/// One query-log read as [`LogRead`], with only the rows of `domain`
/// itself when it is set. A row gives its time, client address, domain,
/// type and result, never the client name.
fn log_parts(
    reply: IpcResponse,
    by_client: bool,
    domain: Option<&str>,
    answered_by: Value,
) -> Result<LogRead, ToolError> {
    let IpcResponse::QueryLogs {
        entries,
        client_ips_applied,
        logging_enabled,
        file_state,
        next_cursor,
        cursor_stale,
        oldest_kept,
        rows_cut_before,
    } = reply
    else {
        return Err(DAEMON_FAILED);
    };
    // A daemon that did not apply the address filter sent every client.
    if by_client && !client_ips_applied {
        return Err(DAEMON_FAILED);
    }
    // The daemon serves a stale cursor from the live tail, so its rows do
    // not follow the previous page.
    if cursor_stale {
        return Err(STALE_LOG_CURSOR);
    }
    // No rows and no cursor, which must not read as the end of the log.
    if file_state == QueryLogFileState::Unreadable {
        return Err(DAEMON_FAILED);
    }
    let mut head = Map::new();
    head.insert("answered_by".to_owned(), answered_by);
    head.insert("logging_enabled".to_owned(), json!(logging_enabled));
    head.insert(
        "oldest_kept".to_owned(),
        json!(oldest_kept.as_deref().map(clean)),
    );
    head.insert(
        "rows_cut_before".to_owned(),
        json!(rows_cut_before.as_deref().map(clean)),
    );
    // An id of full length, so the fit counts the one issued after it. Also
    // on the last page: the daemon gives a cursor once a read fills its
    // limit, so a read again for fewer rows can need one.
    head.insert("next_cursor".to_owned(), json!("0".repeat(ID_LEN)));
    // The daemon cursor points past every row read, the dropped ones too,
    // so a page may hold fewer rows, or none, and paging still goes on.
    let rows = entries
        .iter()
        .filter(|entry| domain.is_none_or(|name| is_domain(&entry.domain, name)))
        .map(log_row)
        .collect();
    Ok((head, rows, next_cursor))
}

/// Whether a logged domain is `name`, read the way [`log_domain`] gives
/// `name`: lowercase and without one trailing dot.
fn is_domain(logged: &str, name: &str) -> bool {
    logged
        .strip_suffix('.')
        .unwrap_or(logged)
        .eq_ignore_ascii_case(name)
}

fn log_row(entry: &QueryLogDto) -> Value {
    json!({
        "timestamp": clean(&entry.timestamp),
        "client_ip": clean(&entry.client_ip),
        "domain": clean(&entry.domain),
        "query_type": clean(&entry.query_type),
        "result": clean(&entry.result),
    })
}

/// Record a query-log read before its rows go out. A read that cannot be
/// recorded, or a node with no audit log, sends none.
async fn audit_log_read(
    state: &McpState,
    caller: &Caller,
    filter: &LogFilter,
    rows: usize,
) -> Result<(), ToolError> {
    let writer = state.api.audit.clone().ok_or(NOT_AUDITED)?;
    let actor = format!("mcp:{}", caller.credential_id);
    let mut record = AuditRecord::new(AuditEvent::AgentAccess, AuditResult::Ok)
        .with_caller(&actor, UorAuditOrigin::Mcp, None, None, None)
        .with_action("agent.log_read")
        .with_rows(u32::try_from(rows).unwrap_or(u32::MAX));
    if let Some(ip) = filter.client_ip {
        record = record.with_scope("client").with_target_id(ip.to_string());
    }
    if let Some(name) = &filter.domain {
        record = record.with_domain(name.as_str());
    }
    // The write syncs the file, so it runs off the async workers.
    match tokio::task::spawn_blocking(move || writer.append(&record)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => {
            tracing::warn!("agent query-log read refused: the audit write failed: {error}");
            Err(NOT_AUDITED)
        }
        Err(_) => Err(NOT_AUDITED),
    }
}

const JOURNAL_BUSY: ToolError = ToolError::Daemon {
    code: ErrorCode::AdmissionRejected.as_str(),
    text: "other journal reads are running on this Warden node; try again in a few seconds",
};

const BAD_JOURNAL_ARGUMENTS: ToolError = ToolError::Daemon {
    code: "invalid_argument",
    text: "get_journal takes only cursor (the next_cursor of the previous page)",
};

/// The prefix of every agent actor: the policy transaction refuses it on
/// any other origin, so an entry with it is an agent's change.
pub(crate) const AGENT_ACTOR_PREFIX: &str = "mcp:";

/// Whether `entry` is an agent's change.
pub(crate) fn is_agent_entry(entry: &JournalEntry) -> bool {
    entry.actor.starts_with(AGENT_ACTOR_PREFIX)
}

fn get_journal(state: Arc<McpState>, caller: Caller, args: Map<String, Value>) -> ToolFuture {
    Box::pin(async move {
        if args.keys().any(|key| key != "cursor") {
            return Err(BAD_JOURNAL_ARGUMENTS);
        }
        let id =
            text_argument(&args, "cursor", ID_LEN, false).map_err(|_| BAD_JOURNAL_ARGUMENTS)?;
        let jobs = state
            .daemon
            .operator_rule_jobs
            .as_ref()
            .ok_or(DAEMON_FAILED)?;
        // Refused before the cursor is taken, so it stays good for a retry.
        let slot = Arc::clone(&state.hub.reads.journal_reads)
            .try_acquire_owned()
            .map_err(|_| JOURNAL_BUSY)?;
        let cursors = &state.hub.reads.journal;
        let credential = &caller.credential_id;
        // Held until the reply is built: a call cut before that, also while
        // the read still runs, puts the cursor back under its own id.
        let before = id
            .map(|id| cursors.take(credential, &id, Instant::now()))
            .transpose()
            .map_err(journal_cursor_refused)?;
        // The slot goes with the job: a caller that goes away leaves it queued.
        let (jobs, cursor) = (
            jobs.clone(),
            before.as_ref().map(|taken| taken.value().clone()),
        );
        let read = tokio::spawn(async move {
            let _slot = slot;
            jobs.journal_page(cursor).await
        });
        let page = read.await.unwrap_or_else(|_| {
            let code = ErrorCode::StorageUnavailable;
            Err(OperatorRulesError::new(code, "the journal read stopped"))
        });
        let page = match page {
            Ok(page) => page,
            // The engine's message can name paths: its code goes out alone.
            Err(error) => {
                tracing::warn!("agent journal read failed: {error}");
                let failed = ToolError::Daemon {
                    code: error.code.as_str(),
                    text: "the Warden daemon could not read its journal; try again, or the \
                           operator can check its log",
                };
                // The cursor was taken, so it is given again for the same page.
                return Err(match before {
                    Some(taken) => with_cursor(
                        failed,
                        &cursors.issue(credential, taken.consume(), Instant::now()),
                    ),
                    None => failed,
                });
            }
        };
        let agents: Vec<&JournalEntry> = page
            .entries
            .iter()
            .filter(|entry| is_agent_entry(entry))
            .collect();
        let mut head = Map::new();
        head.insert("answered_by".to_owned(), answered_by(&state.daemon));
        // An id of full length, so the fit counts the one issued after it.
        head.insert("next_cursor".to_owned(), json!("0".repeat(ID_LEN)));
        // Only a reason can name a list, so the ids are read only for one.
        let reasons = agents.iter().any(|entry| {
            matches!(entry.outcome, JournalOutcome::NotApplied { .. })
                || matches!(entry.restore, JournalRestore::NotRestorable { .. })
        });
        let list_ids = if reasons {
            config_list_ids(&state).await
        } else {
            Some(Vec::new())
        };
        let list_ids = list_ids.as_deref();
        let mut rows: Vec<Value> = agents
            .iter()
            .map(|entry| journal_row(entry, None, list_ids))
            .collect();
        let mut fitted = fit_rows(head.clone(), "entries", rows.clone());
        // An entry too large for a reply alone loses its last operations, as
        // the journal cuts an entry too large for its page.
        if let (Some(first), Some(row)) = (agents.first(), rows.first_mut()) {
            if fitted.omitted == agents.len() {
                let kept = operations_that_fit(&head, first, list_ids);
                *row = journal_row(first, Some(kept), list_ids);
                fitted = fit_rows(head, "entries", rows);
            }
        }
        let shown = agents.len() - fitted.omitted;
        // Past the last entry shown, or past the first when even its cut row
        // did not fit; the end of the page goes on where the journal does.
        let next = if shown < agents.len() {
            agents
                .get(shown.saturating_sub(1))
                .map(|entry| cursor_of(entry))
        } else {
            page.next_cursor
        };
        if let Some(taken) = before {
            taken.consume();
        }
        let id = next.map(|next| cursors.issue(credential, next, Instant::now()));
        if let Value::Object(map) = &mut fitted.value {
            map.insert("next_cursor".to_owned(), json!(id));
        }
        finish(
            fitted.value,
            format!("{shown} journal entries on this page"),
        )
    })
}

fn journal_cursor_refused(error: CursorError) -> ToolError {
    ToolError::Daemon {
        code: "invalid_argument",
        text: match error {
            CursorError::Unknown => "unknown cursor: read the journal again from its first page",
            CursorError::Expired => {
                "the cursor has expired: read the journal again from its first page"
            }
        },
    }
}

/// The resume point after `entry`.
fn cursor_of(entry: &JournalEntry) -> JournalCursor {
    JournalCursor {
        created_unix_seconds: entry.created_unix_seconds,
        actor: entry.actor.clone(),
        request_id: entry.request_id.clone(),
        payload_hash: entry.payload_hash.clone(),
    }
}

/// How many leading operations of `entry` fit a reply with it alone under
/// `head`. None always fit: every other string of a row is cut.
fn operations_that_fit(
    head: &Map<String, Value>,
    entry: &JournalEntry,
    list_ids: Option<&[String]>,
) -> usize {
    let fits = |kept| {
        !fit_rows(
            head.clone(),
            "entries",
            vec![journal_row(entry, Some(kept), list_ids)],
        )
        .truncated
    };
    let (mut low, mut high) = (0, entry.operations.len());
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        if fits(mid) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    low
}

/// One journal entry with its first `kept` operations, all when `None`; a
/// cut entry reads incomplete. Never the payload hash or the approver. A
/// reason names each list among `list_ids` by its handle.
fn journal_row(entry: &JournalEntry, kept: Option<usize>, list_ids: Option<&[String]>) -> Value {
    let kept = kept.unwrap_or(entry.operations.len());
    let operations: Vec<String> = entry
        .operations
        .iter()
        .take(kept)
        .map(|op| clean(op))
        .collect();
    let state = |state: &str, reason: Option<&String>| {
        let reason = reason.map(|reason| clean(&hide_list_ids(&hide_macs(reason), list_ids)));
        json!({"state": state, "reason": reason})
    };
    let outcome = match &entry.outcome {
        JournalOutcome::Applied => state("applied", None),
        JournalOutcome::NotApplied { reason } => state("not_applied", Some(reason)),
        JournalOutcome::OutcomeUnknown => state("outcome_unknown", None),
    };
    let restore = match &entry.restore {
        JournalRestore::Restorable => state("restorable", None),
        JournalRestore::NotRestorable { reason } => state("not_restorable", Some(reason)),
    };
    let created = i64::try_from(entry.created_unix_seconds)
        .ok()
        .and_then(|at| time::OffsetDateTime::from_unix_timestamp(at).ok())
        .map(timestamp);
    let credential = entry.actor.strip_prefix(AGENT_ACTOR_PREFIX);
    json!({
        "credential_id": credential.map(clean),
        "request_id": clean(&entry.request_id),
        "tier": entry.tier,
        "approved": entry.approved_by.is_some(),
        "level": entry.level.as_deref().map(clean),
        "created": created,
        "operations": operations,
        "complete": entry.complete && kept >= entry.operations.len(),
        "inverse_complete": entry.inverse_complete,
        "outcome": outcome,
        "audit_pending": entry.audit_pending,
        "restore": restore,
    })
}

#[cfg(feature = "cluster")]
fn get_cluster_status(
    state: Arc<McpState>,
    caller: Caller,
    args: Map<String, Value>,
) -> ToolFuture {
    Box::pin(async move {
        let offset = cursor_only(&args)?;
        // From memory only: the membership read takes the config write lock.
        let IpcResponse::ClusterStatus { status } =
            dispatch_for_mcp(&state, &caller, IpcCommand::ClusterStatus).await?
        else {
            return Err(DAEMON_FAILED);
        };
        let (value, summary) = cluster_view(&status, offset, answered_by(&state.daemon));
        finish(value, summary)
    })
}

/// The node's role and, on a primary, the roster from `offset`, paged by
/// [`offset_page`]: this node first, then the peers by address. The daemon
/// sends the peers in hash-map order, so sorting lets an offset hold from
/// one call to the next until a node joins or leaves.
#[cfg(feature = "cluster")]
fn cluster_view(
    status: &crate::ipc::protocol::ClusterStatusDto,
    offset: usize,
    answered_by: Value,
) -> (Value, String) {
    let role = match (status.enabled, status.role.as_str()) {
        (true, "primary") => "primary",
        (true, "secondary") => "secondary",
        _ => "standalone",
    };
    // The poll fields are a secondary's; elsewhere they hold defaults.
    let secondary = role == "secondary";
    if status.membership {
        return membership_view(status, role, offset, answered_by);
    }
    let mut nodes: Vec<_> = status.roster.iter().collect();
    nodes.sort_by(|a, b| (!a.is_self, &a.addr).cmp(&(!b.is_self, &b.addr)));
    let roster: Vec<Value> = nodes
        .into_iter()
        .skip(offset)
        .map(|node| {
            json!({
                "name": clean(&node.name),
                "address": clean(&node.addr),
                "this_node": node.is_self,
                "online": node.online,
                "queries_per_second": node.qps,
                "share_pct": node.share_pct,
                "blocked_pct": node.blocked_pct,
                "total_queries": node.total_queries,
            })
        })
        .collect();
    // Dispatch has already cut the peer to its origin and dropped
    // last_error, the poll failure's own text.
    let mut head = Map::new();
    head.insert("answered_by".to_owned(), answered_by);
    head.insert("enabled".to_owned(), json!(status.enabled));
    head.insert("role".to_owned(), json!(role));
    head.insert("converged".to_owned(), json!(status.converged));
    let peer = status.peer.as_deref().filter(|_| secondary).map(clean);
    head.insert("peer".to_owned(), json!(peer));
    head.insert(
        "last_poll_ok".to_owned(),
        json!(secondary.then_some(status.last_poll_ok)),
    );
    head.insert(
        "last_sync_secs".to_owned(),
        json!(status.last_sync_secs.filter(|_| secondary)),
    );
    head.insert(
        "config_generation".to_owned(),
        json!(status.config_generation),
    );
    let (value, kept) = offset_page(head, "roster", roster, offset);
    let total = status.roster.len();
    let summary = format!("role {role}; {kept} of {total} roster rows, from position {offset}");
    (value, summary)
}

/// A membership primary's view: this node first, then every enrolled member
/// by name. The daemon keeps no load per member, so those fields are null.
#[cfg(feature = "cluster")]
fn membership_view(
    status: &crate::ipc::protocol::ClusterStatusDto,
    role: &str,
    offset: usize,
    answered_by: Value,
) -> (Value, String) {
    let mut members: Vec<_> = status.members.iter().collect();
    members.sort_by(|a, b| a.name.cmp(&b.name));
    let this_node = json!({
        "name": answered_by.get("node").and_then(Value::as_str).unwrap_or("this node"),
        "address": "local",
        "this_node": true,
        "online": true,
        "state": null,
        "sync": null,
        "last_confirmation_secs": null,
        "queries_per_second": null,
        "share_pct": null,
        "blocked_pct": null,
        "total_queries": null,
    });
    let rows: Vec<Value> = std::iter::once(this_node)
        .chain(members.into_iter().map(|member| {
            json!({
                "name": clean(&member.name),
                "address": member.endpoint.as_deref().map(clean),
                "this_node": false,
                "online": matches!(member.sync.as_deref(), Some("current" | "pending")),
                "state": member.state,
                "sync": member.sync,
                "last_confirmation_secs": member.last_confirmation_secs,
                "queries_per_second": null,
                "share_pct": null,
                "blocked_pct": null,
                "total_queries": null,
            })
        }))
        .skip(offset)
        .collect();
    let mut head = Map::new();
    head.insert("answered_by".to_owned(), answered_by);
    head.insert("enabled".to_owned(), json!(status.enabled));
    head.insert("role".to_owned(), json!(role));
    head.insert("converged".to_owned(), json!(status.converged));
    head.insert("peer".to_owned(), Value::Null);
    head.insert("last_poll_ok".to_owned(), Value::Null);
    head.insert("last_sync_secs".to_owned(), Value::Null);
    head.insert(
        "config_generation".to_owned(),
        json!(status.config_generation),
    );
    head.insert("policy_epoch".to_owned(), json!(status.policy_epoch));
    head.insert("roster_age_secs".to_owned(), json!(status.roster_age_secs));
    let (value, kept) = offset_page(head, "roster", rows, offset);
    let total = status.members.len() + 1;
    let summary = format!("role {role}; {kept} of {total} roster rows, from position {offset}");
    (value, summary)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests;

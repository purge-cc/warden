//! Frozen IPC error envelope.
//!
//! Every operator-facing error path the daemon writes onto the IPC
//! socket flows through [`IpcError`]. The on-wire shape is
//! `IpcResponse::Error { message: String }` — a JSON string field —
//! but daemon-side code must not pass arbitrary `format!()` payloads
//! into that field. Per-site detail (file paths, validator dumps,
//! internal type names) lives on the daemon log via
//! `tracing::warn!(target: "ipc.error", ...)`; the wire-side
//! `message` is one of a small set of frozen operator strings indexed
//! by [`IpcError`] variant.
//!
//! Why this exists:
//!
//! 1. **The IPC socket's permissions gate who can connect, not what a
//!    connected peer can read on the wire.** Putting
//!    `config_path.display()` or similar detail into an error payload
//!    would disclose the daemon's filesystem layout to any process
//!    that can open the socket. Keeping paths off the wire is a
//!    second line of defense independent of the socket's mode bits.
//! 2. **Frozen strings let operator tooling depend on exact text.**
//!    Other modules pin operator-facing strings via byte-for-byte
//!    test gates so a refactor cannot silently re-word a message that
//!    scripts grep on. This module brings the IPC error path under
//!    the same invariant.
//!
//! How to use:
//!
//! ```ignore
//! use crate::ipc::errors::{ipc_error, IpcError};
//!
//! // Path-leaking:
//! return IpcResponse::Error {
//!     message: format!("couldn't write {}: {e}.", config_path.display()),
//! };
//!
//! // Instead:
//! tracing::warn!(
//!     target: "ipc.error",
//!     path = %config_path.display(),
//!     error = %e,
//!     "config write failed",
//! );
//! return ipc_error(IpcError::ConfigWriteFailed);
//! ```
//!
//! The companion test `tests/frozen_strings_ipc_errors.rs` pins each
//! variant's `operator_message()` output byte-for-byte and grep-checks
//! that no `IpcResponse::Error { message: format!` literal slips back
//! into `src/ipc/socket_server.rs` on a future commit.

use std::borrow::Cow;

use super::protocol::IpcResponse;

// ─────────────────────────────────────────────────────────────────────
// Frozen operator strings.
//
// Each `pub const` IS the canonical wire-side text for its IpcError
// variant. Tests pin every literal byte-for-byte. A reword here is a
// breaking change to operators who grep `journalctl` / CLI output —
// only edit alongside the matching frozen-string test update.
// ─────────────────────────────────────────────────────────────────────

pub const IPC_ERROR_COMMAND_TOO_LARGE: &str = "command too large";
pub const IPC_ERROR_INVALID_COMMAND: &str = "invalid command; see daemon log";

pub const IPC_ERROR_TOKEN_REQUIRED: &str =
    "this command needs an admin token but none was attached. \
     Use the `warden` CLI (not a raw socket client) — it will \
     auto-discover the token from /var/lib/purge-warden/token.";
pub const IPC_ERROR_TOKEN_MISMATCH: &str = "the provided token does not match the daemon's. \
     This usually means the token was regenerated on one side but \
     not the other. Run `warden token regenerate` to create a new \
     matching pair, or copy the token file from the host where the \
     daemon runs.";

pub const IPC_ERROR_LIST_MANAGER_NOT_RUNNING: &str =
    "list manager is not running (no `[lists].sources` configured)";
pub const IPC_ERROR_LIST_MANAGER_UNAVAILABLE: &str =
    "list manager is unavailable although list sources are configured; it may have stopped or be reloading";
pub const IPC_ERROR_LIST_REFRESH_BUSY: &str =
    "too many list refresh requests are already waiting; retry after one completes";
pub const IPC_ERROR_LIST_MANAGER_CHANNEL_CLOSED: &str =
    "list manager command channel is closed (manager may have crashed; \
     try `warden reload`)";
pub const IPC_ERROR_LIST_MANAGER_NO_ACK: &str =
    "list manager dropped the forget ack channel without responding";
pub const IPC_ERROR_LIST_REFRESH_ENQUEUE_TIMEOUT: &str =
    "list refresh could not be queued within 1 second; it was not accepted";
pub const IPC_ERROR_LIST_REFRESH_ACCEPTANCE_TIMEOUT: &str =
    "list refresh was queued but the manager did not acknowledge it within 5 seconds; work may still complete. Do not retry automatically.";
pub const IPC_ERROR_LIST_REFRESH_COMPLETION_TIMEOUT: &str =
    "list refresh is still running after 15 minutes; work may still complete. Do not retry automatically.";
pub const IPC_ERROR_LIST_REFRESH_ACCEPTANCE_DROPPED: &str =
    "list manager dropped the refresh acceptance channel without responding; work may still complete. Do not retry automatically.";
pub const IPC_ERROR_LIST_REFRESH_COMPLETION_DROPPED: &str =
    "list manager dropped the refresh completion channel without responding; work may still complete. Do not retry automatically.";
pub const IPC_ERROR_LIST_FORGET_BUSY: &str =
    "too many list refresh or forget requests are already waiting; retry after one completes";
pub const IPC_ERROR_LIST_FORGET_ENQUEUE_TIMEOUT: &str =
    "list forget could not be queued within 1 second; it was not accepted";
pub const IPC_ERROR_LIST_FORGET_ACCEPTANCE_TIMEOUT: &str =
    "list forget was queued but the manager did not acknowledge it within 5 seconds; work may still complete. Do not retry automatically.";
pub const IPC_ERROR_LIST_FORGET_COMPLETION_TIMEOUT: &str =
    "list forget is still running after 15 minutes; work may still complete. Do not retry automatically.";

pub const IPC_ERROR_RELOAD_CHANNEL_CLOSED: &str = "reload channel closed";
pub const IPC_ERROR_RELOAD_NOT_AVAILABLE: &str = "reload not available";
pub const IPC_ERROR_RELOAD_OUTCOME_PENDING: &str =
    "reload is still running after 25 seconds; it may still apply. Check `warden status` or `warden audit tail`. Do not retry automatically.";
/// Opens the text of a refused reload; the daemon's reason follows it.
pub const IPC_ERROR_RELOAD_REJECTED_PREFIX: &str = "reload rejected: ";
/// Opens the reason of a reload refused for a restart-only change.
pub const RELOAD_NEEDS_RESTART: &str = "reload requires daemon restart";
/// The reason a stop gives for the reload it cancelled.
pub const RELOAD_CANCELLED: &str =
    "reload cancelled: the daemon is stopping, and its next start loads the config on disk";
/// Ends the reason of a reload refused after the agent credentials were
/// applied: the credential change is live though the reload was refused.
pub const RELOAD_CREDENTIALS_APPLIED: &str = "; the agent credentials were applied";
/// Follows [`RELOAD_CREDENTIALS_APPLIED`] when that refused reload also
/// changed the API token, which goes live with the credentials.
pub const RELOAD_TOKEN_LIVE: &str = "; the API token change is live";
/// Opens the reason of a reload that applied while the API listener serves
/// nothing, and of the success message that carries it.
pub const RELOAD_API_NOT_STARTED: &str = "API listener not started";
/// Opens the note of the reload that ended a boot on the last good copy,
/// and of the success message that carries it.
pub const RELOAD_NODES_RESTART: &str = "Nodes stay off until a restart";
/// Opens the second half of a listener refusal: everything but the
/// listener applied, the agent credentials included.
pub const RELOAD_REST_APPLIED: &str = "The rest of the reload applied";
pub const IPC_ERROR_SHUTDOWN_CHANNEL_CLOSED: &str = "shutdown channel closed";
pub const IPC_ERROR_SHUTDOWN_NOT_AVAILABLE: &str = "shutdown not available";

pub const IPC_ERROR_TRACKING_NOT_ENABLED: &str = "tracking not enabled";
pub const IPC_ERROR_NO_PROFILE_RESOLVER: &str =
    "profile resolver not available — daemon started without [[clients]] \
     wired, so this verb is disabled";
pub const IPC_ERROR_NO_PROFILES_RESOLVER_PROMOTE: &str =
    "no profile resolver wired into this daemon — promote needs \
     access to the live ARP table to pin a MAC, and that lives on \
     the resolver. Restart the daemon via `warden --config <path> start`.";
pub const IPC_ERROR_NO_CONFIG_PATH: &str =
    "this daemon was started without a config path bound to its IPC \
     interface; mutating verbs are disabled. Restart the daemon via \
     `warden --config <path> start`.";
pub const IPC_ERROR_CUSTOM_LISTS_MIXED_PROFILE_PATCH: &str =
    "custom_lists cannot be mixed with legacy profile fields; submit a separate atomic mount/unmount request";
pub const IPC_ERROR_LEGACY_PROFILE_RULES_RETIRED: &str =
    crate::cli::commands::rules::LEGACY_RULES_RETIRED;
pub const IPC_ERROR_OPERATOR_RULES_UNAVAILABLE: &str = "operator-rules service is unavailable";
pub const IPC_ERROR_CUSTOM_LIST_MOUNT_UPDATE_FAILED: &str = "custom-list mount update failed";

pub const IPC_ERROR_POLICY_OWNED_BY_PRIMARY: &str =
    "policy is managed by the primary; edit it on that node";
pub const IPC_ERROR_NODE_DEPARTURE_UNCONFIRMED: &str =
    "node departure requires a verified active policy and list corpus; wait for activation";
pub const IPC_ERROR_NODE_PREVIEW_FAILED: &str =
    "could not prepare the node change; check Nodes status and the daemon log before retrying or cancelling a pending preview";
pub const IPC_ERROR_NODE_APPLY_FAILED: &str =
    "node change could not be confirmed; check Nodes status and the daemon log before retrying. Saved changes may require recovery or restart";
pub const IPC_ERROR_NODE_CANCEL_FAILED: &str =
    "node cancellation could not be confirmed; check Nodes status and the daemon log before trying again";
pub const IPC_ERROR_NODE_STATUS_UNAVAILABLE: &str =
    "node observation is unavailable or stale; see the daemon log for details";
pub const IPC_ERROR_NODE_CONTROL_INVALID: &str =
    "the Nodes request is not valid for the current node, address, or membership state; review the fields and current status";
pub const IPC_ERROR_NODE_CONTROL_LISTEN_REQUIRED: &str =
    "choose this node's reachable LAN address with warden node token --listen IP:8053";
pub const IPC_ERROR_NODE_CONTROL_UPGRADE_REQUIRED: &str =
    "this peer needs a Warden upgrade before guided Nodes management is available; its existing policy sync is preserved";
pub const IPC_ERROR_NODE_CONTROL_EXPIRED: &str =
    "the association or review expired; issue a new token and review it again";
pub const IPC_ERROR_NODE_CONTROL_CONFLICT: &str =
    "configuration or reviewed artifacts changed; prepare and review the operation again";
pub const IPC_ERROR_NODE_CONTROL_UNREACHABLE: &str =
    "the managed node could not be reached through its pinned HTTPS endpoint; check its address and retry or resume";
pub const IPC_ERROR_NODE_CONTROL_SUPERVISOR: &str =
    "managed restart is unavailable; run Warden as the supported systemd service with exit 75 configured, then resume the operation";
pub const IPC_ERROR_NODE_CONTROL_RECOVERY: &str =
    "the operation remains durable and needs recovery; refresh Nodes and use Resume";
pub const IPC_ERROR_NODE_CONTROL_FAILED: &str =
    "the Nodes operation could not be completed; its durable status is still available";

pub const IPC_ERROR_RETENTION_OUT_OF_RANGE: &str = "retention_days must be between 1 and 365.";
pub const IPC_ERROR_LOG_MODE_RATE_OUT_OF_RANGE: &str =
    "log_mode sampled allowed_rate must be between 0.0 and 1.0.";

pub const IPC_ERROR_CONFIG_READ_FAILED: &str =
    "could not read the config file; see daemon log for path + details. \
     The change was NOT saved — the original file is unchanged.";
pub const IPC_ERROR_CONFIG_WRITE_FAILED: &str =
    "could not write the config file; see daemon log for path + details. \
     The change was NOT saved — the original file is unchanged.";
pub const IPC_ERROR_TARGET_READ_FAILED: &str =
    "could not read the target include file; see daemon log for path + details. \
     The change was NOT saved.";
pub const IPC_ERROR_TARGET_WRITE_FAILED: &str =
    "could not write the target include file; see daemon log for path + details. \
     The change was NOT saved.";
pub const IPC_ERROR_VALIDATOR_REJECTED: &str =
    "the change would leave the configuration invalid; see daemon log for the validator's full report. \
     The change was NOT saved — the original file is unchanged.";
pub const IPC_ERROR_VALIDATION_FAILED: &str =
    "the change does not pass validation; see daemon log. \
     The change was NOT saved.";
pub const IPC_ERROR_STAGE_FAILED: &str = "could not stage the change; see daemon log. \
     The change was NOT saved.";
pub const IPC_ERROR_INVALID_ARGUMENT: &str = "invalid argument; see daemon log for details.";
pub const IPC_ERROR_CONCURRENT_EDIT: &str =
    "the target include file changed unexpectedly underneath the daemon (likely a \
     concurrent edit). The change was NOT saved — retry the verb.";
pub const IPC_ERROR_TARGET_SCAN_FAILED: &str =
    "could not scan the config or its includes for the target file; see daemon log. \
     The change was NOT saved.";
/// What a writer answers when the config write lock was refused for a reason
/// other than a lock error, such as a migration fence. REST answers the same.
pub const IPC_ERROR_CONFIG_UNWRITABLE: &str =
    "the config tree cannot be written now; see the daemon log; nothing was written";

pub const IPC_ERROR_INTERNAL: &str = "internal error; see daemon log";

// Payload-bearing variants substitute one or more `{...}` placeholders
// into a fixed template. Templates are pinned byte-for-byte by the
// frozen-strings test; the formatting helpers below substitute the
// per-call user-supplied value (a device name, profile id, IP, etc. —
// never an internal filesystem path).
pub const IPC_ERROR_DUPLICATE_DEVICE_NAME: &str =
    "a device named \"{name}\" already exists. Pick a different name, or update the existing \
     device.";
pub const IPC_ERROR_DUPLICATE_DEVICE_IP: &str =
    "IP {ip} is already assigned to another client. Each client must have a unique IP.";
pub const IPC_ERROR_DEVICE_NOT_FOUND: &str =
    "no device named \"{name}\" is configured; list the devices to see which are.";
pub const IPC_ERROR_PROFILE_NOT_FOUND: &str =
    "no profile with id \"{id}\" is configured; list the profiles to see which are.";
pub const IPC_ERROR_DUPLICATE_PROFILE_ID: &str =
    "a profile with id \"{id}\" already exists. Pick a different id, or update the existing \
     profile.";
pub const IPC_ERROR_INVALID_PROFILE_ID: &str =
    "invalid profile id \"{id}\"; see daemon log for the validator's exact reason.";
pub const IPC_ERROR_CONFIG_SAVED_RELOAD_CLOSED: &str =
    "the change was saved to disk but the daemon's reload channel is closed. \
     Restart the daemon to pick up the change.";
pub const IPC_ERROR_NO_ARP_MAC_FOR_IP: &str =
    "no MAC address for {ip} in the ARP table. The device must be active on the \
     local network so the daemon can resolve its MAC before promotion. Wait a \
     few seconds (try `ping {ip}` from this host to refresh ARP), then retry. \
     Identification by IP alone is not allowed because DHCP can reassign the \
     IP to a different physical device.";
pub const IPC_ERROR_LIST_POLICY_UNKNOWN_LIST: &str =
    "profile \"{id}\" names blocklist \"{list}\" in its list policy, but no \
     [[blocklists]] entry with that id is configured. Run `warden blocklist list` \
     to see what is.";
pub const IPC_ERROR_OVERRIDE_ALLOW_NEEDS_CONSENT: &str =
    "profile \"{id}\" cannot override blocklist \"{list}\" to \"allow\": that list \
     is remote and unsigned, and its [[blocklists]] entry does not carry \
     accept_unsigned_allow = true. Whoever controls that URL would decide which \
     domains stop being blocked, at every refresh. Declare it on the list first \
     with `warden blocklist set-trust {list} remote-unsigned --accept-unsigned-allow`; \
     a profile override cannot declare it on the list's behalf, because the \
     declaration belongs to the list and reaches every profile that allows it.";
pub const IPC_ERROR_CUSTOM_LIST_MOUNT_NOT_COMMITTED: &str =
    "custom-list mount update did not commit (operation_id={operation_id}, persistence={persistence})";

// ─────────────────────────────────────────────────────────────────────
// IpcError enum.
//
// One variant per error class the daemon can land on. Payload-free
// variants carry no fields and resolve to a `pub const` literal.
// Payload-bearing variants carry user-supplied identifiers (device
// name, profile id, IP) that substitute into a frozen template — the
// template stays pinned, only the operator-typed value travels through.
// Filesystem paths and internal type names never appear in the
// payload; those move to `tracing::warn!(target: "ipc.error", ...)`
// at the call site.
// ─────────────────────────────────────────────────────────────────────

/// Frozen classification of every operator-facing IPC error.
///
/// Per-site detail that is NOT operator-typed (paths, validator
/// dumps, internal type names) is written to the daemon log via
/// `tracing::warn!(target: "ipc.error", ...)` at the call site;
/// only the variant + any operator-supplied identifiers travel over
/// the wire, surfacing as the frozen string returned by
/// [`IpcError::operator_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    CommandTooLarge,
    InvalidCommand,

    TokenRequired,
    TokenMismatch,
    NoTokenConfigured,

    ListManagerNotRunning,
    ListManagerUnavailable,
    ListRefreshBusy,
    ListManagerChannelClosed,
    ListManagerNoAck,
    ListRefreshEnqueueTimeout,
    ListRefreshAcceptanceTimeout,
    ListRefreshCompletionTimeout,
    ListRefreshAcceptanceDropped,
    ListRefreshCompletionDropped,
    ListForgetBusy,
    ListForgetEnqueueTimeout,
    ListForgetAcceptanceTimeout,
    ListForgetCompletionTimeout,

    ReloadChannelClosed,
    ReloadNotAvailable,
    ReloadOutcomePending,
    /// The daemon refused the reload. The reason is the audit record's
    /// text, cleaned on the way out by [`reload_rejected_message`].
    ReloadRejected {
        reason: String,
    },
    ShutdownChannelClosed,
    ShutdownNotAvailable,

    TrackingNotEnabled,
    NoProfileResolver,
    NoProfilesResolverPromote,
    NoConfigPath,
    CustomListsMixedProfilePatch,
    LegacyProfileRulesRetired,
    OperatorRulesUnavailable,
    CustomListMountUpdateFailed,
    PolicyOwnedByPrimary,
    NodeDepartureUnconfirmed,
    NodePreviewFailed,
    NodeApplyFailed,
    NodeCancelFailed,
    NodeStatusUnavailable,
    #[cfg(feature = "cluster")]
    NodeControl(crate::cluster::node_control::NodeControlErrorCode),

    RetentionDaysOutOfRange,
    LogModeRateOutOfRange,

    ConfigReadFailed,
    ConfigWriteFailed,
    TargetReadFailed,
    TargetWriteFailed,
    ValidatorRejected,
    ValidationFailed,
    StageFailed,
    InvalidArgument,
    ConcurrentEdit,
    TargetScanFailed,
    ConfigSavedReloadClosed,
    /// The config write lock was held or refused. The text is the lock
    /// error's fixed client text, or [`IPC_ERROR_CONFIG_UNWRITABLE`]; it
    /// never names a path.
    ConfigLocked {
        text: String,
    },

    /// Operator-typed value echoes back in the message (never a path
    /// or internal type name). Templates pinned in this module's
    /// `pub const IPC_ERROR_*` block.
    DuplicateDeviceName {
        name: String,
    },
    DuplicateDeviceIp {
        ip: String,
    },
    DeviceNotFound {
        name: String,
    },
    ProfileNotFound {
        id: String,
    },
    DuplicateProfileId {
        id: String,
    },
    InvalidProfileId {
        id: String,
    },
    NoArpMacForPromote {
        ip: String,
    },

    /// A `ListPolicyPatch.set` key that no `[[blocklists]]` entry
    /// declares. Refused in the handler rather than left to the
    /// post-write validator's `CrossRefMiss`: that rejects the WHOLE
    /// file, so the other fields of the same patch are lost along with
    /// the typo.
    ListPolicyUnknownList {
        id: String,
        list: String,
    },

    /// A per-profile `allow` override on a `trust = remote-unsigned`
    /// list whose row does not already carry
    /// `accept_unsigned_allow = true`. An override cannot declare that
    /// consent: at the daemon there is no operator to ask, and
    /// rewriting the list's row would widen the declaration to every
    /// other profile overriding it.
    OverrideAllowNeedsConsent {
        id: String,
        list: String,
    },
    CustomListMountNotCommitted {
        operation_id: String,
        persistence: String,
    },

    Internal,
}

impl IpcError {
    /// Operator-facing message. Tests pin the byte-for-byte output of
    /// this method (with known-input fixtures for payload-bearing
    /// variants).
    pub fn operator_message(&self) -> String {
        match self {
            Self::CommandTooLarge => IPC_ERROR_COMMAND_TOO_LARGE.to_string(),
            Self::InvalidCommand => IPC_ERROR_INVALID_COMMAND.to_string(),
            Self::TokenRequired => IPC_ERROR_TOKEN_REQUIRED.to_string(),
            Self::TokenMismatch => IPC_ERROR_TOKEN_MISMATCH.to_string(),
            Self::NoTokenConfigured => super::auth_token::NO_TOKEN_CONFIGURED_MSG.to_string(),
            Self::ListManagerNotRunning => IPC_ERROR_LIST_MANAGER_NOT_RUNNING.to_string(),
            Self::ListManagerUnavailable => IPC_ERROR_LIST_MANAGER_UNAVAILABLE.to_string(),
            Self::ListRefreshBusy => IPC_ERROR_LIST_REFRESH_BUSY.to_string(),
            Self::ListManagerChannelClosed => IPC_ERROR_LIST_MANAGER_CHANNEL_CLOSED.to_string(),
            Self::ListManagerNoAck => IPC_ERROR_LIST_MANAGER_NO_ACK.to_string(),
            Self::ListRefreshEnqueueTimeout => IPC_ERROR_LIST_REFRESH_ENQUEUE_TIMEOUT.to_string(),
            Self::ListRefreshAcceptanceTimeout => {
                IPC_ERROR_LIST_REFRESH_ACCEPTANCE_TIMEOUT.to_string()
            }
            Self::ListRefreshCompletionTimeout => {
                IPC_ERROR_LIST_REFRESH_COMPLETION_TIMEOUT.to_string()
            }
            Self::ListRefreshAcceptanceDropped => {
                IPC_ERROR_LIST_REFRESH_ACCEPTANCE_DROPPED.to_string()
            }
            Self::ListRefreshCompletionDropped => {
                IPC_ERROR_LIST_REFRESH_COMPLETION_DROPPED.to_string()
            }
            Self::ListForgetBusy => IPC_ERROR_LIST_FORGET_BUSY.to_string(),
            Self::ListForgetEnqueueTimeout => IPC_ERROR_LIST_FORGET_ENQUEUE_TIMEOUT.to_string(),
            Self::ListForgetAcceptanceTimeout => {
                IPC_ERROR_LIST_FORGET_ACCEPTANCE_TIMEOUT.to_string()
            }
            Self::ListForgetCompletionTimeout => {
                IPC_ERROR_LIST_FORGET_COMPLETION_TIMEOUT.to_string()
            }
            Self::ReloadChannelClosed => IPC_ERROR_RELOAD_CHANNEL_CLOSED.to_string(),
            Self::ReloadNotAvailable => IPC_ERROR_RELOAD_NOT_AVAILABLE.to_string(),
            Self::ReloadOutcomePending => IPC_ERROR_RELOAD_OUTCOME_PENDING.to_string(),
            Self::ReloadRejected { reason } => reload_rejected_message(reason),
            Self::ShutdownChannelClosed => IPC_ERROR_SHUTDOWN_CHANNEL_CLOSED.to_string(),
            Self::ShutdownNotAvailable => IPC_ERROR_SHUTDOWN_NOT_AVAILABLE.to_string(),
            Self::TrackingNotEnabled => IPC_ERROR_TRACKING_NOT_ENABLED.to_string(),
            Self::NoProfileResolver => IPC_ERROR_NO_PROFILE_RESOLVER.to_string(),
            Self::NoProfilesResolverPromote => IPC_ERROR_NO_PROFILES_RESOLVER_PROMOTE.to_string(),
            Self::NoConfigPath => IPC_ERROR_NO_CONFIG_PATH.to_string(),
            Self::CustomListsMixedProfilePatch => {
                IPC_ERROR_CUSTOM_LISTS_MIXED_PROFILE_PATCH.to_string()
            }
            Self::LegacyProfileRulesRetired => IPC_ERROR_LEGACY_PROFILE_RULES_RETIRED.to_string(),
            Self::OperatorRulesUnavailable => IPC_ERROR_OPERATOR_RULES_UNAVAILABLE.to_string(),
            Self::CustomListMountUpdateFailed => {
                IPC_ERROR_CUSTOM_LIST_MOUNT_UPDATE_FAILED.to_string()
            }
            Self::PolicyOwnedByPrimary => IPC_ERROR_POLICY_OWNED_BY_PRIMARY.to_string(),
            Self::NodeDepartureUnconfirmed => IPC_ERROR_NODE_DEPARTURE_UNCONFIRMED.to_string(),
            Self::NodePreviewFailed => IPC_ERROR_NODE_PREVIEW_FAILED.to_string(),
            Self::NodeApplyFailed => IPC_ERROR_NODE_APPLY_FAILED.to_string(),
            Self::NodeCancelFailed => IPC_ERROR_NODE_CANCEL_FAILED.to_string(),
            Self::NodeStatusUnavailable => IPC_ERROR_NODE_STATUS_UNAVAILABLE.to_string(),
            #[cfg(feature = "cluster")]
            Self::NodeControl(code) => {
                use crate::cluster::node_control::NodeControlErrorCode as Code;
                match code {
                    Code::InvalidInput => IPC_ERROR_NODE_CONTROL_INVALID,
                    Code::ListenRequired => IPC_ERROR_NODE_CONTROL_LISTEN_REQUIRED,
                    Code::CapabilityUpgradeRequired => IPC_ERROR_NODE_CONTROL_UPGRADE_REQUIRED,
                    Code::AuthorizationExpired => IPC_ERROR_NODE_CONTROL_EXPIRED,
                    Code::Conflict => IPC_ERROR_NODE_CONTROL_CONFLICT,
                    Code::PeerUnavailable => IPC_ERROR_NODE_CONTROL_UNREACHABLE,
                    Code::SupervisorUnsupported => IPC_ERROR_NODE_CONTROL_SUPERVISOR,
                    Code::RecoveryRequired => IPC_ERROR_NODE_CONTROL_RECOVERY,
                    Code::Internal => IPC_ERROR_NODE_CONTROL_FAILED,
                }
                .to_string()
            }
            Self::RetentionDaysOutOfRange => IPC_ERROR_RETENTION_OUT_OF_RANGE.to_string(),
            Self::LogModeRateOutOfRange => IPC_ERROR_LOG_MODE_RATE_OUT_OF_RANGE.to_string(),
            Self::ConfigReadFailed => IPC_ERROR_CONFIG_READ_FAILED.to_string(),
            Self::ConfigWriteFailed => IPC_ERROR_CONFIG_WRITE_FAILED.to_string(),
            Self::TargetReadFailed => IPC_ERROR_TARGET_READ_FAILED.to_string(),
            Self::TargetWriteFailed => IPC_ERROR_TARGET_WRITE_FAILED.to_string(),
            Self::ValidatorRejected => IPC_ERROR_VALIDATOR_REJECTED.to_string(),
            Self::ValidationFailed => IPC_ERROR_VALIDATION_FAILED.to_string(),
            Self::StageFailed => IPC_ERROR_STAGE_FAILED.to_string(),
            Self::InvalidArgument => IPC_ERROR_INVALID_ARGUMENT.to_string(),
            Self::ConcurrentEdit => IPC_ERROR_CONCURRENT_EDIT.to_string(),
            Self::TargetScanFailed => IPC_ERROR_TARGET_SCAN_FAILED.to_string(),
            Self::ConfigSavedReloadClosed => IPC_ERROR_CONFIG_SAVED_RELOAD_CLOSED.to_string(),
            Self::ConfigLocked { text } => text.clone(),
            Self::DuplicateDeviceName { name } => {
                IPC_ERROR_DUPLICATE_DEVICE_NAME.replace("{name}", name)
            }
            Self::DuplicateDeviceIp { ip } => IPC_ERROR_DUPLICATE_DEVICE_IP.replace("{ip}", ip),
            Self::DeviceNotFound { name } => IPC_ERROR_DEVICE_NOT_FOUND.replace("{name}", name),
            Self::ProfileNotFound { id } => IPC_ERROR_PROFILE_NOT_FOUND.replace("{id}", id),
            Self::DuplicateProfileId { id } => IPC_ERROR_DUPLICATE_PROFILE_ID.replace("{id}", id),
            Self::InvalidProfileId { id } => IPC_ERROR_INVALID_PROFILE_ID.replace("{id}", id),
            Self::NoArpMacForPromote { ip } => IPC_ERROR_NO_ARP_MAC_FOR_IP.replace("{ip}", ip),
            Self::ListPolicyUnknownList { id, list } => IPC_ERROR_LIST_POLICY_UNKNOWN_LIST
                .replace("{id}", id)
                .replace("{list}", list),
            Self::OverrideAllowNeedsConsent { id, list } => IPC_ERROR_OVERRIDE_ALLOW_NEEDS_CONSENT
                .replace("{id}", id)
                .replace("{list}", list),
            Self::CustomListMountNotCommitted {
                operation_id,
                persistence,
            } => IPC_ERROR_CUSTOM_LIST_MOUNT_NOT_COMMITTED
                .replace("{operation_id}", operation_id)
                .replace("{persistence}", persistence),
            Self::Internal => IPC_ERROR_INTERNAL.to_string(),
        }
    }
}

/// Longest reason a refused reload carries on the wire, in characters.
const RELOAD_REASON_MAX_CHARS: usize = 512;

/// The wire text of a refused reload: the frozen prefix, then
/// [`reload_wire_reason`].
pub fn reload_rejected_message(reason: &str) -> String {
    format!(
        "{IPC_ERROR_RELOAD_REJECTED_PREFIX}{}",
        reload_wire_reason(reason)
    )
}

/// `reason` without the source lines a TOML parser quotes (its gutter, the
/// numbered line and the caret line), which can hold a secret the operator
/// typed. The header and the message stay, so the reader still gets the
/// line and column. A reason with no such line comes back unchanged.
pub(crate) fn strip_source_excerpts(reason: &str) -> Cow<'_, str> {
    // A gutter is spaces or a line number, a space, then `|`.
    fn is_excerpt_line(line: &str) -> bool {
        line.split_once('|').is_some_and(|(gutter, _)| {
            gutter.ends_with(' ') && gutter.bytes().all(|b| b == b' ' || b.is_ascii_digit())
        })
    }
    if !reason.split('\n').any(is_excerpt_line) {
        return Cow::Borrowed(reason);
    }
    Cow::Owned(
        reason
            .split('\n')
            .filter(|line| !is_excerpt_line(line))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// `reason` for the wire: without its paths or the source lines a TOML
/// parser quotes, with terminal-unsafe characters replaced, cut to
/// `RELOAD_REASON_MAX_CHARS`. The audit record and the journal keep the
/// full text.
pub fn reload_wire_reason(reason: &str) -> String {
    let stripped = strip_source_excerpts(reason);
    let scrubbed = crate::mcp::errors::scrub_paths(&stripped);
    let reason = crate::tui::text::terminal_safe(&scrubbed);
    // The cut falls before a marker of what already applied: the CLI's
    // advice reads it.
    let marker = [RELOAD_CREDENTIALS_APPLIED, RELOAD_REST_APPLIED]
        .into_iter()
        .filter_map(|marker| reason.find(marker))
        .min()
        .unwrap_or(reason.len());
    let (body, tail) = reason.split_at(marker);
    let room = RELOAD_REASON_MAX_CHARS.saturating_sub(tail.chars().count());
    body.chars()
        .take(room)
        .chain(tail.chars())
        .take(RELOAD_REASON_MAX_CHARS)
        .collect()
}

/// Build an [`IpcResponse::Error`] from a frozen [`IpcError`] variant.
///
/// This is the only sanctioned constructor for `IpcResponse::Error` in
/// `socket_server.rs`. The trip-wire test
/// `tests/frozen_strings_ipc_errors.rs` greps `socket_server.rs` for
/// any direct `IpcResponse::Error { message: format!` and fails CI if
/// one slips back in.
pub fn ipc_error(kind: IpcError) -> IpcResponse {
    IpcResponse::Error {
        message: kind.operator_message(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reason of a refused reload loses its paths and terminal escapes
    /// and is cut before it reaches the wire.
    #[test]
    fn reload_rejected_message_cleans_and_cuts_the_reason() {
        assert_eq!(
            reload_rejected_message("cannot read /etc/purge-warden/x.toml: denied\x1b[2J"),
            "reload rejected: cannot read (path) denied\u{FFFD}[2J"
        );
        let long = reload_rejected_message(&"é".repeat(RELOAD_REASON_MAX_CHARS + 10));
        assert_eq!(
            long.chars().count(),
            IPC_ERROR_RELOAD_REJECTED_PREFIX.chars().count() + RELOAD_REASON_MAX_CHARS
        );
    }

    /// A long reason keeps the marker of what already applied; the text
    /// before the marker is cut instead.
    #[test]
    fn reload_rejected_message_keeps_the_applied_marker() {
        let long = "x".repeat(1000);
        let credentials = format!("{long}{RELOAD_CREDENTIALS_APPLIED}");
        let listener = format!(
            "API listener not started: {long}. {RELOAD_REST_APPLIED}, the agent credentials included"
        );
        for (reason, marker) in [
            (credentials, RELOAD_CREDENTIALS_APPLIED),
            (listener, RELOAD_REST_APPLIED),
        ] {
            let wire = reload_rejected_message(&reason);
            let body = wire.strip_prefix(IPC_ERROR_RELOAD_REJECTED_PREFIX).unwrap();
            assert_eq!(body.chars().count(), RELOAD_REASON_MAX_CHARS, "{wire}");
            assert!(body.contains(marker), "{wire}");
            assert!(reason.ends_with(&body[body.len() - 30..]), "{wire}");
        }
    }

    /// A TOML syntax error on a line that holds a value reaches the wire
    /// with its line number but not its text. The full text stays in the
    /// reason the audit record and the journal get. The test also pins the
    /// gutter shape of the toml crate: it fails if an upgrade changes it.
    #[test]
    fn a_toml_syntax_error_reaches_the_wire_with_its_line_but_not_its_text() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "schema_version = 5\n\n[server]\nnote = \"marker-7f3a\" oops\n",
        )
        .unwrap();
        let errors =
            crate::config::loader::load_current_config(&path, time::OffsetDateTime::now_utc())
                .expect_err("a syntax error must fail the load");
        let reason = crate::cli::commands::start::format_config_errors(&errors);
        assert!(reason.contains("marker-7f3a"), "{reason}");
        for wire in [
            reload_rejected_message(&reason),
            reload_wire_reason(&reason),
        ] {
            assert!(!wire.contains("marker-7f3a"), "{wire}");
            assert!(!wire.contains('|'), "{wire}");
            assert!(wire.contains("line 4"), "{wire}");
        }
    }

    #[test]
    fn strip_source_excerpts_drops_only_the_quoted_lines() {
        let reason = "toml parse error: TOML parse error at line 12, column 8\n   |\n\
                      12 | pipe = \"a | b\" oops\n   |        ^^^\nexpected newline\n \
                      at /x/config.toml:12";
        assert_eq!(
            strip_source_excerpts(reason),
            "toml parse error: TOML parse error at line 12, column 8\nexpected newline\n \
             at /x/config.toml:12"
        );
        // A bar in prose stays, and a reason with no excerpt is not copied.
        let prose = "unknown value a | b in profile \"kids\"; 3 errors\n";
        assert!(matches!(strip_source_excerpts(prose), Cow::Borrowed(_)));
        assert_eq!(strip_source_excerpts(prose), prose);
    }

    #[test]
    fn ipc_error_helper_constructs_response_with_frozen_message() {
        match ipc_error(IpcError::CommandTooLarge) {
            IpcResponse::Error { message } => {
                assert_eq!(message, IPC_ERROR_COMMAND_TOO_LARGE);
            }
            other => panic!("expected IpcResponse::Error, got {other:?}"),
        }
    }

    #[test]
    fn a_config_lock_error_answers_its_text() {
        let text = "another warden process holds the config tree lock (waited 30s); \
                    nothing was written";
        let kind = IpcError::ConfigLocked { text: text.into() };
        assert_eq!(kind.operator_message(), text);
    }

    #[test]
    fn operator_message_is_idempotent() {
        // Calling twice must return the same byte sequence — defensive
        // against a future refactor that swaps the impl to a lazy
        // String allocation that builds a different value each call.
        assert_eq!(
            IpcError::ConfigWriteFailed.operator_message(),
            IpcError::ConfigWriteFailed.operator_message()
        );
    }
}

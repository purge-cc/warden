use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    UnsupportedContract,
    InvalidRequest,
    InvalidId,
    InvalidRule,
    SchemaUpgradeRequired,
    PolicyOwnedByPrimary,
    NotFound,
    AlreadyExists,
    ListMounted,
    RevisionConflict,
    RowConflict,
    PlanConflict,
    IdempotencyConflict,
    StaleCursor,
    TransportLimitExceeded,
    BudgetExceeded,
    UnsafePath,
    TreeChanged,
    StorageUnavailable,
    RecoveryRequired,
    RecoveryConflict,
    AdmissionRejected,
    ValidationFailed,
    /// The reply to an apply was lost; the change may have committed. A
    /// client sets it; the daemon never sends it.
    OutcomeUnknown,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedContract => "unsupported_contract",
            Self::InvalidRequest => "invalid_request",
            Self::InvalidId => "invalid_id",
            Self::InvalidRule => "invalid_rule",
            Self::SchemaUpgradeRequired => "schema_upgrade_required",
            Self::PolicyOwnedByPrimary => "policy_owned_by_primary",
            Self::NotFound => "not_found",
            Self::AlreadyExists => "already_exists",
            Self::ListMounted => "list_mounted",
            Self::RevisionConflict => "revision_conflict",
            Self::RowConflict => "row_conflict",
            Self::PlanConflict => "plan_conflict",
            Self::IdempotencyConflict => "idempotency_conflict",
            Self::StaleCursor => "stale_cursor",
            Self::TransportLimitExceeded => "transport_limit_exceeded",
            Self::BudgetExceeded => "budget_exceeded",
            Self::UnsafePath => "unsafe_path",
            Self::TreeChanged => "tree_changed",
            Self::StorageUnavailable => "storage_unavailable",
            Self::RecoveryRequired => "recovery_required",
            Self::RecoveryConflict => "recovery_conflict",
            Self::AdmissionRejected => "admission_rejected",
            Self::ValidationFailed => "validation_failed",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, thiserror::Error, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[error("{code:?}: {message}")]
pub struct OperatorRulesError {
    pub code: ErrorCode,
    pub message: String,
    /// The full config lock error for a caller in this process (the offline
    /// CLI). Never serialized, so no IPC, REST or MCP client gets it.
    #[serde(skip)]
    pub detail: Option<String>,
}
impl OperatorRulesError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
        }
    }
    /// A config lock error reaches the client as its fixed text; the detail,
    /// with paths, uids and the holder, goes to the log and to `detail` only.
    pub(crate) fn storage(error: impl std::fmt::Display + 'static) -> Self {
        let lock = (&error as &dyn std::any::Any)
            .downcast_ref::<anyhow::Error>()
            .and_then(crate::config::write_lock::client_text);
        if let Some(text) = lock {
            let detail = format!("{error:#}");
            tracing::warn!(error = %detail, "config lock unavailable");
            return Self {
                detail: Some(detail),
                ..Self::new(ErrorCode::StorageUnavailable, text)
            };
        }
        Self::new(ErrorCode::StorageUnavailable, format!("{error:#}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::write_lock;
    use std::time::Duration;

    #[test]
    fn storage_gives_clients_the_fixed_lock_texts_only() {
        let dir = tempfile::tempdir().unwrap();
        let master = dir.path().join("config.toml");
        let held = write_lock::acquire_for_write(&master).unwrap();
        let busy = write_lock::acquire_for_read_with_timeout(&master, Duration::from_millis(20))
            .unwrap_err();
        assert!(format!("{busy}").contains("held by PID"), "{busy}");
        let error = OperatorRulesError::storage(busy);
        assert_eq!(error.code, ErrorCode::StorageUnavailable);
        assert_eq!(
            error.message,
            "another warden process holds the config tree lock (waited 0s); nothing was written"
        );
        let detail = error.detail.as_deref().unwrap();
        assert!(detail.contains("held by PID"), "{detail}");
        let root = dir.path().canonicalize().unwrap();
        assert!(
            detail.contains(&format!("lock config directory {}", root.display())),
            "{detail}"
        );
        let wire = serde_json::to_string(&error).unwrap();
        assert!(!wire.contains("held by PID"), "{wire}");
        drop(held);

        let unsafe_lock = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(
            "/dev/null",
            unsafe_lock.path().join(write_lock::WRITE_LOCK_FILE),
        )
        .unwrap();
        let refused =
            write_lock::acquire_for_write(&unsafe_lock.path().join("config.toml")).unwrap_err();
        assert_eq!(
            OperatorRulesError::storage(refused).message,
            "the config lock failed its safety check; see the daemon log; nothing was written"
        );

        let missing = tempfile::tempdir().unwrap();
        let unavailable =
            write_lock::acquire_for_read(&missing.path().join("missing/config.toml")).unwrap_err();
        let full = format!("{unavailable:#}");
        let root = missing.path().canonicalize().unwrap().join("missing");
        assert!(
            full.contains(&root.display().to_string()) && full.contains("(os error 2)"),
            "{full}"
        );
        let error = OperatorRulesError::storage(unavailable);
        assert_eq!(
            error.message,
            "the config directory cannot be opened; see the daemon log; nothing was written"
        );
        assert_eq!(error.detail.as_deref(), Some(full.as_str()));

        let other = anyhow::anyhow!("disk full").context("write receipt");
        let other = OperatorRulesError::storage(other);
        assert_eq!(other.message, "write receipt: disk full");
        assert_eq!(other.detail, None);
    }
}

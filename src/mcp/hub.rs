//! Agent-access state built once at daemon start and kept across reloads,
//! so locks, last use and the counters other parts add survive a reload.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use time::{Date, OffsetDateTime};

use super::access::{AgentAccess, Now};
use super::credential::{self, CredentialSet};
use super::limits::Limits;
use super::notices::{NoticeKind, Notices};
use super::pending::{Approvals, Pending};
use super::status::DaemonView;
use super::usage::UsageStore;
use crate::config::audit::AuditWriter;
use crate::config::settings::ApiConfig;

/// Cadence of the background task: a new lock reaches the state file
/// within one tick, and the pair map is cleaned at the same pace.
const TICK: Duration = Duration::from_secs(10);

pub struct Hub {
    pub access: Arc<AgentAccess>,
    pub usage: Arc<UsageStore>,
    pub reads: super::tools::read::Reads,
    /// The apply windows: a reload keeps those of the credentials it keeps
    /// and drops the others; a restart clears them.
    pub limits: Limits,
    pub notices: Notices,
    pub writes: super::tools::write::Writes,
    /// Tier-2 plans waiting for the operator; a restart drops them.
    pub approvals: Approvals,
    /// What `warden status` shows of `[api]` and the listener.
    pub(super) view: DaemonView,
    /// The node's audit log, where a reload records the plans it rejects.
    audit: OnceLock<AuditWriter>,
    /// See [`Self::hold_saves`].
    saves_held: AtomicBool,
    state_dir: PathBuf,
}

impl Hub {
    /// `api` is the `[api]` block with its raw `[[api.credentials]]`
    /// entries; `state_dir` is the node-local state directory.
    pub fn new(api: &ApiConfig, state_dir: PathBuf) -> Arc<Self> {
        let set = credential_set(&api.credentials);
        let usage = Arc::new(UsageStore::load(&state_dir, &set));
        let access = Arc::new(AgentAccess::new(set, Arc::clone(&usage)));
        Arc::new(Self {
            access,
            usage,
            reads: Default::default(),
            limits: Limits::default(),
            notices: Notices::default(),
            writes: Default::default(),
            approvals: Approvals::default(),
            view: DaemonView::new(api, state_dir.clone()),
            audit: OnceLock::new(),
            saves_held: AtomicBool::new(false),
            state_dir,
        })
    }

    /// Leave the state file alone until [`Self::release_saves`]. The credentials
    /// of a boot on the last good copy can be old, and a save would drop the
    /// records of the others.
    pub fn hold_saves(&self) {
        self.saves_held.store(true, Ordering::Relaxed);
    }

    /// Read the state file with today's credentials and start saving. Does
    /// nothing unless saves are held. Call it inside the Tokio runtime.
    pub fn release_saves(self: &Arc<Self>) {
        if self.saves_held.swap(false, Ordering::Relaxed) {
            self.usage.reread(&self.state_dir, &self.access.snapshot());
            self.spawn_background();
        }
    }

    /// Record in `writer` the plans a reload rejects. A daemon has one
    /// audit log, so a second call keeps the first writer.
    pub fn record_to(&self, writer: AuditWriter) {
        let _ = self.audit.set(writer);
    }

    /// Apply the credentials of a reloaded config. Infallible: a bad entry
    /// is skipped with a warning, and a revoked id is refused from its next
    /// request on.
    pub fn reload(&self, api: &ApiConfig) {
        let previous = self.access.replace(credential_set(&api.credentials));
        self.view.store(api);
        let current = self.access.snapshot();
        self.usage.retain(&previous, &current);
        // A revoked credential's windows go with it, so an id that comes
        // back starts with a full hour.
        for gone in previous.iter().filter(|old| current.get(&old.id).is_none()) {
            self.limits.forget(&gone.id);
        }
        let today = credential::utc_date(OffsetDateTime::now_utc());
        let rejected = self.reject_changed(&current, today);
        self.record_rejects(&rejected);
        if !rejected.is_empty() {
            tracing::info!(
                "agent plans rejected after a credential change: {}",
                rejected.len()
            );
        }
        // The CLI and the TUI give a raise a new secret; a hand edit keeps
        // the old one, which an agent may still hold.
        let raised = current
            .iter()
            .filter(|now| {
                previous
                    .get(&now.id)
                    .is_some_and(|old| old.hash == now.hash && old.level < now.level)
            })
            .count();
        if raised > 0 {
            tracing::warn!(
                "agent credentials raised to a higher level with the same secret: {raised}; \
                 warden credential level gives a raise a new secret"
            );
        }
        // A later check can still reject the rest of the reload, so this
        // line says the credentials applied. A count only: the log keeps
        // no id or name.
        if !previous.iter().eq(current.iter()) {
            tracing::info!(
                "agent credentials applied: {} valid",
                current.iter().count()
            );
        }
    }

    /// Reject the plans whose credential `set` no longer holds as it was
    /// on `today`, each with its notice, and hand them back with the reason
    /// for their audit record.
    pub fn reject_changed(&self, set: &CredentialSet, today: Date) -> Vec<(Pending, &'static str)> {
        let rejected = self.approvals.on_credentials(set, today);
        for (pending, _) in &rejected {
            let kind = NoticeKind::PendingRejected;
            self.notices
                .push(&pending.credential_id, &pending.credential_name, kind);
        }
        rejected
    }

    /// One `agent.reject` record per plan a reload rejects, with the
    /// reason. The rejects stand either way, so a failed write is only
    /// logged; the reload around this call writes its own records in line
    /// too.
    fn record_rejects(&self, rejected: &[(Pending, &'static str)]) {
        let Some(writer) = self.audit.get() else {
            if !rejected.is_empty() {
                tracing::warn!(
                    "agent plan rejects not recorded, no audit log is set: {}",
                    rejected.len()
                );
            }
            return;
        };
        for (pending, why) in rejected {
            let record = super::tools::write::reject_record(pending, why);
            if let Err(error) = writer.append(&record) {
                tracing::warn!("an agent plan reject was not recorded: {error}");
            }
        }
    }

    /// The listener whose live state `warden status` shows.
    pub fn attach_listener(&self, listener: &Arc<crate::api::listener::ApiListener>) {
        self.view.attach_listener(listener);
    }

    /// Start the task that cleans the pair map and saves the state file:
    /// within one tick of a new lock, otherwise at most once a minute.
    /// Call it inside the Tokio runtime.
    pub fn spawn_background(self: &Arc<Self>) {
        let hub = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(TICK);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let now = Now::read();
                hub.access.cleanup(now);
                if hub.usage.due(now) {
                    let hub = Arc::clone(&hub);
                    if let Err(error) = tokio::task::spawn_blocking(move || hub.save(now)).await {
                        tracing::warn!("agent credential state save did not finish: {error}");
                    }
                }
            }
        });
    }

    /// Save the state file now if anything changed. For shutdown.
    pub fn flush_blocking(&self) {
        if !self.saves_held.load(Ordering::Relaxed) && self.usage.has_changes() {
            self.save(Now::read());
        }
    }

    fn save(&self, now: Now) {
        self.usage
            .save(|| self.access.snapshot(), || self.access.locks(now), now);
    }
}

fn credential_set(raw: &[toml::Table]) -> CredentialSet {
    let (credentials, issues) = credential::parse_entries(raw, OffsetDateTime::now_utc());
    for issue in &issues {
        tracing::warn!("{issue}");
    }
    CredentialSet::new(credentials)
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
    use crate::auth::middleware::AuthRateLimiter;
    use crate::mcp::access::AuthRefusal;
    use crate::mcp::credential::{generate, NewSecret};
    use crate::mcp::usage::read_snapshot;

    fn entry(name: &str, secret: &NewSecret) -> toml::Table {
        let mut table = toml::Table::new();
        table.insert("name".into(), name.into());
        table.insert("id".into(), secret.id.clone().into());
        table.insert("hash".into(), secret.hash.clone().into());
        table.insert("level".into(), "read-only".into());
        table
    }

    fn api(credentials: &[toml::Table]) -> ApiConfig {
        ApiConfig {
            credentials: credentials.to_vec(),
            ..Default::default()
        }
    }

    fn login(hub: &Hub, secret: &NewSecret) -> Result<(), AuthRefusal> {
        hub.access
            .authenticate(
                Some(&secret.token),
                "192.0.2.5".parse().unwrap(),
                Now::read(),
                &AuthRateLimiter::new(),
            )
            .map(drop)
    }

    #[test]
    fn bad_entries_are_skipped_and_reload_revokes() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (generate(), generate());
        let mut bad = entry("bad", &b);
        bad.insert("level".into(), "nonsense".into());
        let hub = Hub::new(&api(&[entry("a", &a), bad]), dir.path().to_path_buf());
        assert_eq!(hub.access.snapshot().iter().count(), 1);
        assert_eq!(login(&hub, &a), Ok(()));
        assert_eq!(login(&hub, &b), Err(AuthRefusal::Unknown));

        hub.reload(&api(&[entry("b", &b)]));
        assert_eq!(login(&hub, &a), Err(AuthRefusal::Unknown));
        assert_eq!(login(&hub, &b), Ok(()));
    }

    /// A later check can reject the rest of a reload, so this line is what
    /// says the credentials applied. It names a count, never an id, a
    /// secret, a hash or a name.
    #[test]
    fn a_reload_that_changes_the_credentials_logs_one_line_without_ids() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (generate(), generate());
        let hub = Hub::new(
            &api(&[entry("name-marker-a", &a)]),
            dir.path().to_path_buf(),
        );
        crate::common::log_capture::arm_log_capture();
        hub.reload(&api(&[entry("name-marker-a", &a)]));
        hub.reload(&api(&[
            entry("name-marker-a", &a),
            entry("name-marker-b", &b),
        ]));
        let lines: Vec<_> = crate::common::log_capture::take_log_capture()
            .into_iter()
            .filter(|(level, _)| *level == tracing::Level::INFO)
            .map(|(_, message)| message)
            .collect();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("2 valid"), "{lines:?}");
        for secret in [&a, &b] {
            for value in [&secret.id, &secret.token, &secret.hash] {
                assert!(!lines[0].contains(value.as_str()));
            }
        }
        assert!(!lines[0].contains("name-marker"));
    }

    /// The CLI and the TUI give a raised credential a new secret; a hand
    /// edit that raises one keeps the old secret, which an agent may hold.
    #[test]
    fn a_reload_that_raises_a_level_on_the_same_secret_warns_once() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (generate(), generate());
        let at = |name: &str, secret: &NewSecret, level: &str| {
            let mut table = entry(name, secret);
            table.insert("level".into(), level.into());
            table
        };
        let hub = Hub::new(
            &api(&[at("a", &a, "read-only"), at("b", &b, "automatic")]),
            dir.path().to_path_buf(),
        );
        crate::common::log_capture::arm_log_capture();
        hub.reload(&api(&[
            at("a", &a, "ask-for-approval"),
            at("b", &b, "read-only"),
        ]));
        hub.reload(&api(&[at("a", &a, "automatic"), at("b", &b, "read-only")]));
        let lines: Vec<_> = crate::common::log_capture::take_log_capture()
            .into_iter()
            .filter(|(level, _)| *level == tracing::Level::WARN)
            .map(|(_, message)| message)
            .collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains(": 1;"), "{lines:?}");
        for secret in [&a, &b] {
            for value in [&secret.id, &secret.token, &secret.hash] {
                assert!(!lines.concat().contains(value.as_str()));
            }
        }

        // A new secret with the raise: no warning.
        let c = generate();
        let raised = NewSecret {
            id: a.id.clone(),
            ..c
        };
        crate::common::log_capture::arm_log_capture();
        hub.reload(&api(&[at("a", &a, "read-only")]));
        hub.reload(&api(&[at("a", &raised, "automatic")]));
        let warned = crate::common::log_capture::take_log_capture()
            .into_iter()
            .any(|(level, _)| level == tracing::Level::WARN);
        assert!(!warned);
    }

    #[test]
    fn flush_saves_changes_only_and_drops_revoked_ids() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join(".warden-agent-state/credentials_state.json");
        let (a, b) = (generate(), generate());
        let hub = Hub::new(
            &api(&[entry("a", &a), entry("b", &b)]),
            dir.path().to_path_buf(),
        );

        hub.flush_blocking();
        assert!(!path.exists(), "nothing to save");

        login(&hub, &a).unwrap();
        login(&hub, &b).unwrap();
        hub.flush_blocking();
        let saved = read_snapshot(dir.path()).unwrap();
        assert_eq!(saved.credentials.len(), 2);
        let text = std::fs::read_to_string(&path).unwrap();
        for secret in [&a, &b] {
            assert!(!text.contains(&secret.hash));
            assert!(!text.contains(&secret.token));
        }

        // A revoke alone is a change: a quiet shutdown still drops the id.
        hub.reload(&api(&[entry("a", &a)]));
        hub.flush_blocking();
        let saved = read_snapshot(dir.path()).unwrap();
        assert_eq!(saved.credentials.keys().collect::<Vec<_>>(), [&a.id]);
    }

    /// The boot on the copy knows `a` only, so a save would drop `b`, whose
    /// record it dropped from memory. The release must bring it back.
    #[tokio::test]
    async fn held_saves_keep_the_file_and_the_release_reads_it_again() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (generate(), generate());
        let full = api(&[entry("a", &a), entry("b", &b)]);
        let hub = Hub::new(&full, dir.path().to_path_buf());
        login(&hub, &a).unwrap();
        login(&hub, &b).unwrap();
        hub.flush_blocking();

        let on_copy = Hub::new(&api(&[entry("a", &a)]), dir.path().to_path_buf());
        on_copy.hold_saves();
        on_copy.flush_blocking();
        assert_eq!(read_snapshot(dir.path()).unwrap().credentials.len(), 2);

        on_copy.reload(&full);
        on_copy.flush_blocking();
        assert_eq!(read_snapshot(dir.path()).unwrap().credentials.len(), 2);

        on_copy.release_saves();
        login(&on_copy, &a).unwrap();
        on_copy.flush_blocking();
        assert_eq!(read_snapshot(dir.path()).unwrap().credentials.len(), 2);
    }

    #[test]
    fn a_revoke_drops_an_id_that_only_held_a_lock() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (generate(), generate());
        let hub = Hub::new(
            &api(&[entry("a", &a), entry("b", &b)]),
            dir.path().to_path_buf(),
        );
        let wrong = format!("{}{}", &b.token[..b.token.len() - 64], "0".repeat(64));
        for _ in 0..10 {
            hub.access
                .authenticate(
                    Some(&wrong),
                    "192.0.2.9".parse().unwrap(),
                    Now::read(),
                    &AuthRateLimiter::new(),
                )
                .unwrap_err();
        }
        hub.flush_blocking();
        let saved = read_snapshot(dir.path()).unwrap();
        assert!(saved.credentials.contains_key(&b.id), "the lock is saved");

        hub.reload(&api(&[entry("a", &a)]));
        hub.flush_blocking();
        let saved = read_snapshot(dir.path()).unwrap();
        assert!(!saved.credentials.contains_key(&b.id));
    }

    #[tokio::test]
    async fn the_background_task_saves_soon_after_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join(".warden-agent-state/credentials_state.json");
        let a = generate();
        let hub = Hub::new(&api(&[entry("a", &a)]), dir.path().to_path_buf());
        login(&hub, &a).unwrap();
        hub.spawn_background();
        // The first tick fires at once, and the first change has no
        // earlier save to wait for.
        for _ in 0..100 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(read_snapshot(dir.path())
            .unwrap()
            .credentials
            .contains_key(&a.id));
    }
}

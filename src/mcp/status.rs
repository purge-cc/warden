//! The agent-access block of `warden status`. The daemon builds it from its
//! live state, and the CLI from the config and the state file when no daemon
//! answers, through the same function. It holds no secret and no hash.
//!
//! Each value comes from what enforces it: on, the listen address, the URL,
//! the TLS mode, the certificate and `allow_from` from the listener and its
//! gate; the credentials from the hub's set; read-only from the cluster
//! role, which the tool call path checks too. A reload applies `[api]` at
//! the listener commit, so one rejected before that keeps the old values,
//! except the credentials, agent access turned off and a narrower
//! `allow_from`, which apply early.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, Weak};

use anyhow::Context;
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use time::{Date, OffsetDateTime};

use super::credential::{self, Credential, CredentialSet, EntryIssue, ExpiryState};
use super::usage::{clean_client_field, CredentialUsage, UsageSnapshot};
use crate::api::listener::{ApiListener, ListenerStatus};
use crate::cli::commands::credential::{day, timestamp};
use crate::config::atomic_write::{hardened_atomic_write, AtomicWriteOpts};
use crate::config::cidr::Cidr;
use crate::config::settings::ApiConfig;
use crate::ipc::protocol::{AgentAccessStatus, AgentCredentialStatus};
use crate::ipc::socket_server::DaemonState;

/// The restore marker, at the top of the state directory: root may run the
/// restore, and a root-owned `.warden-agent-state/` would stop the daemon
/// saving there.
pub(crate) const RESTORE_MARKER: &str = ".warden-agent-restore.json";
/// World-readable: it holds a time and public ids, which status shows
/// anyway, and a non-root operator must read it after a root restore.
const RESTORE_MARKER_MODE: u32 = 0o644;
/// The largest marker read. One that `note_restore` writes holds a time and
/// the ids of one config, far below it; the file is world-readable, so its
/// size is not trusted.
const MAX_RESTORE_MARKER_BYTES: usize = 64 * 1024;

/// Blocks no internet host sends from: loopback, RFC 1918 and link-local
/// IPv4; loopback, unique-local and link-local IPv6. `is_public_bind` in
/// `warden start` treats the same set as local.
const LOCAL_BLOCKS: [&str; 8] = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

/// What one block is built from.
pub struct Inputs<'a> {
    pub api: &'a ApiConfig,
    /// The node-local state directory, where the generated pair lives.
    pub state_dir: &'a Path,
    pub credentials: &'a CredentialSet,
    /// Last use by credential id. A live daemon passes its memory, with no
    /// `saved_at`.
    pub usage: &'a UsageSnapshot,
    /// The listener as it serves now; `None` when no daemon answered. With
    /// a socket, it gives every `[api]` value the block shows, and `api`
    /// only the credentials' context.
    pub served: Option<&'a ListenerStatus>,
    /// The node is a cluster secondary.
    pub read_only: bool,
    /// From [`disabled_names`].
    pub disabled: &'a [String],
}

pub fn build(inputs: Inputs<'_>, now: OffsetDateTime) -> AgentAccessStatus {
    let api = inputs.api;
    let today = credential::utc_date(now);
    let live = inputs
        .served
        .and_then(|served| served.endpoint.map(|endpoint| (served, endpoint)));
    let (enabled, listen, https, tls, allow_from) = match live {
        Some((served, endpoint)) => (
            served.mcp,
            endpoint,
            served.tls,
            served_tls_mode(served, inputs.state_dir),
            served.allow_from.clone(),
        ),
        None => (
            api.mcp_enabled,
            api.listen,
            api.tls_cert.is_some() || !api.listen.ip().is_loopback(),
            tls_mode(api, inputs.state_dir),
            api.allow_from.clone(),
        ),
    };
    let (fingerprint, cert_not_after_unix, cert_error) = match live {
        Some((served, _)) => (served.tls_sha256.clone(), served.tls_not_after_unix, None),
        None => certificate(api, now),
    };
    AgentAccessStatus {
        enabled,
        listen: listen.to_string(),
        url: mcp_url(listen, https),
        tls: tls.into(),
        fingerprint,
        cert_not_after_unix,
        cert_error,
        serving: inputs.served.map(|served| served.mcp),
        read_only: inputs.read_only,
        allow_from,
        credentials: inputs
            .credentials
            .iter()
            .map(|credential| {
                row(
                    credential,
                    inputs.usage.credentials.get(&credential.id),
                    today,
                )
            })
            .collect(),
        disabled: inputs.disabled.to_vec(),
        usage_as_of: inputs.usage.saved_at.map(timestamp),
    }
}

/// The entries `parse_entries` left out, by name, each once.
pub fn disabled_names(issues: &[EntryIssue]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for issue in issues.iter().filter(|issue| issue.skipped()) {
        let name = issue
            .name
            .clone()
            .unwrap_or_else(|| format!("api.credentials[{}]", issue.index));
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// What the daemon keeps for the block across reloads: the `[api]` settings
/// it started with, without the credential entries, which the hub's
/// credential set holds; the entries that set left out; and the listener.
/// The settings show only while the listener has no socket. The handle is
/// weak: the listener's `/mcp` router holds the hub this sits in.
pub struct DaemonView {
    settings: ArcSwap<Settings>,
    state_dir: PathBuf,
    listener: OnceLock<Weak<ApiListener>>,
}

impl DaemonView {
    pub fn new(api: &ApiConfig, state_dir: PathBuf) -> Self {
        Self {
            settings: ArcSwap::from_pointee(Settings::of(api)),
            state_dir,
            listener: OnceLock::new(),
        }
    }

    /// The entries left out follow the credential set, which a reload
    /// applies at once. The other settings stay, as a later check can still
    /// reject this reload, except that a reload with agent access off turns
    /// it off here for good: the daemon closes `/mcp` before those checks,
    /// and a reload accepted with it on binds a socket, which then gives
    /// every value.
    pub fn store(&self, api: &ApiConfig) {
        let start = self.settings.load();
        self.settings.store(Arc::new(Settings {
            api: ApiConfig {
                mcp_enabled: start.api.mcp_enabled && api.mcp_enabled,
                ..start.api.clone()
            },
            disabled: Settings::of(api).disabled,
        }));
    }

    /// The daemon builds one listener; a second call keeps the first.
    pub fn attach_listener(&self, listener: &Arc<ApiListener>) {
        let _ = self.listener.set(Arc::downgrade(listener));
    }
}

struct Settings {
    api: ApiConfig,
    disabled: Vec<String>,
}

impl Settings {
    fn of(api: &ApiConfig) -> Self {
        let (_, issues) = credential::parse_entries(&api.credentials, OffsetDateTime::now_utc());
        Self {
            api: ApiConfig {
                credentials: Vec::new(),
                ..api.clone()
            },
            disabled: disabled_names(&issues),
        }
    }
}

/// The block of a running daemon: the credentials it holds, last use from
/// memory and the listener as it serves now. `None` in safe mode, which
/// keeps no agent state. Nothing here waits; the listener status takes a
/// short sync lock.
pub fn for_daemon(daemon: &DaemonState, now: OffsetDateTime) -> Option<AgentAccessStatus> {
    let hub = daemon.mcp.as_ref()?;
    let view = &hub.view;
    let settings = view.settings.load();
    // Dropped at shutdown: reads as a listener that did not answer.
    let served = view
        .listener
        .get()
        .and_then(Weak::upgrade)
        .map(|listener| listener.status());
    let credentials = hub.access.snapshot();
    let usage = UsageSnapshot {
        saved_at: None,
        ..hub.usage.snapshot(&credentials, Vec::new(), now)
    };
    Some(build(
        Inputs {
            api: &settings.api,
            state_dir: &view.state_dir,
            credentials: &credentials,
            usage: &usage,
            served: served.as_ref(),
            read_only: super::dispatch::secondary_primary(daemon).is_some(),
            disabled: &settings.disabled,
        },
        now,
    ))
}

/// The URL an agent dials, as the `.env` block of `warden credential add`
/// writes it.
fn mcp_url(listen: std::net::SocketAddr, https: bool) -> String {
    format!(
        "{}://{}/mcp",
        if https { "https" } else { "http" },
        crate::cli::commands::credential::dial_address(listen)
    )
}

/// The listener checked the key against the certificate, so the file of
/// the served certificate alone says whose pair it is.
fn served_tls_mode(served: &ListenerStatus, state_dir: &Path) -> &'static str {
    let (generated, _) = crate::api::agent_tls::pair_paths(state_dir);
    if !served.tls {
        "plain"
    } else if served.tls_cert.as_ref() == Some(&generated) {
        "generated"
    } else {
        "operator"
    }
}

/// The generated pair is the one `warden agent cert` writes to the state
/// directory; any other configured pair is the operator's.
fn tls_mode(api: &ApiConfig, state_dir: &Path) -> &'static str {
    // `pair_paths` maps a config root to its state directory, and a state
    // directory to itself.
    let (cert, key) = crate::api::agent_tls::pair_paths(state_dir);
    match (&api.tls_cert, &api.tls_key) {
        (None, _) => "plain",
        (Some(configured_cert), Some(configured_key))
            if *configured_cert == cert && *configured_key == key =>
        {
            "generated"
        }
        _ => "operator",
    }
}

/// The leaf the config names, for a listener with no socket. Off, nothing
/// is read: the TUI asks for status every few seconds.
fn certificate(
    api: &ApiConfig,
    now: OffsetDateTime,
) -> (Option<String>, Option<i64>, Option<String>) {
    if !api.mcp_enabled {
        return (None, None, None);
    }
    match crate::api::agent_tls::describe(api, now) {
        Ok(Some(leaf)) => (Some(leaf.sha256_hex), Some(leaf.not_after_unix), None),
        Ok(None) => (None, None, None),
        Err(error) => (
            None,
            None,
            Some(crate::tui::text::terminal_safe(&format!("{error:#}")).into_owned()),
        ),
    }
}

fn row(
    credential: &Credential,
    used: Option<&CredentialUsage>,
    today: Date,
) -> AgentCredentialStatus {
    let state = credential::expiry_state(credential.expires, today);
    AgentCredentialStatus {
        name: credential.name.clone(),
        id: credential.id.clone(),
        level: credential.level.as_str().into(),
        logs: credential.logs,
        expires: credential.expires.map(day),
        expired: state == ExpiryState::Expired,
        expires_in_days: match state {
            ExpiryState::Soon { days } => Some(days),
            _ => None,
        },
        last_used: used.and_then(|used| used.last_used).map(timestamp),
        peer: used.and_then(|used| used.peer).map(|peer| peer.to_string()),
        // The state file holds the cleaned form already; clean again on
        // read, since any process that can write the file can put anything
        // in it.
        client_name: used
            .and_then(|used| used.client_name.as_deref())
            .map(clean_client_field),
        client_version: used
            .and_then(|used| used.client_version.as_deref())
            .map(clean_client_field),
    }
}

/// True when an `[api] allow_from` entry reaches past the local blocks, so
/// hosts on the internet, or on a VPN or carrier range, can reach `/mcp`.
/// An entry that does not parse is the validator's to refuse.
pub fn public_range(entry: &str) -> bool {
    let Ok(block) = Cidr::parse(entry) else {
        return false;
    };
    !LOCAL_BLOCKS
        .iter()
        .filter_map(|local| Cidr::parse(local).ok())
        .any(|local| block.within(local))
}

/// What `warden config restore` leaves when the archive held credentials: a
/// restore onto another host turns agent access on there with the same
/// secrets, until each is replaced. Public ids only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreMarker {
    #[serde(with = "time::serde::rfc3339")]
    pub restored_at: OffsetDateTime,
    pub ids: Vec<String>,
}

fn marker_path(config_parent: &Path) -> PathBuf {
    crate::config::state_dir::for_config_parent(config_parent).join(RESTORE_MARKER)
}

/// Record the valid credentials of a restored config. A config without one
/// leaves any earlier marker alone: its ids are gone from the config, so it
/// no longer warns.
pub fn note_restore(
    config_parent: &Path,
    credentials: &[toml::Table],
    now: OffsetDateTime,
) -> anyhow::Result<()> {
    let (valid, _) = credential::parse_entries(credentials, now);
    if valid.is_empty() {
        return Ok(());
    }
    let marker = RestoreMarker {
        restored_at: now,
        ids: valid.into_iter().map(|credential| credential.id).collect(),
    };
    let path = marker_path(config_parent);
    let bytes = serde_json::to_vec_pretty(&marker)?;
    hardened_atomic_write(
        &path,
        &bytes,
        AtomicWriteOpts {
            mode: Some(RESTORE_MARKER_MODE),
            ..Default::default()
        },
    )
    .with_context(|| format!("cannot write {}", path.display()))
}

/// The marker below the state directory of `config_parent`; `None` when
/// there is none. A marker that does not read or parse, or is larger than
/// [`MAX_RESTORE_MARKER_BYTES`], is an error, so its warning cannot vanish
/// behind a permission.
pub fn read_restore(config_parent: &Path) -> anyhow::Result<Option<RestoreMarker>> {
    use std::io::Read;

    let path = marker_path(config_parent);
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", path.display()));
        }
    };
    let mut text = String::new();
    file.take(MAX_RESTORE_MARKER_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .with_context(|| format!("cannot read {}", path.display()))?;
    if text.len() > MAX_RESTORE_MARKER_BYTES {
        anyhow::bail!(
            "cannot parse {}: larger than {MAX_RESTORE_MARKER_BYTES} bytes",
            path.display()
        );
    }
    serde_json::from_str(&text)
        .map(Some)
        .with_context(|| format!("cannot parse {}", path.display()))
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
    use time::macros::datetime;

    const HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    const NOW: OffsetDateTime = datetime!(2026-11-02 12:00 UTC);

    fn entries(doc: &str) -> Vec<toml::Table> {
        let table: toml::Table = toml::from_str(doc).unwrap();
        table["c"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry.as_table().unwrap().clone())
            .collect()
    }

    fn entry(name: &str, id: &str, rest: &str) -> String {
        format!("[[c]]\nname = \"{name}\"\nid = \"{id}\"\nhash = \"{HASH}\"\n{rest}\n")
    }

    fn set(doc: &str) -> CredentialSet {
        CredentialSet::new(credential::parse_entries(&entries(doc), NOW).0)
    }

    fn api(listen: &str) -> ApiConfig {
        ApiConfig {
            mcp_enabled: true,
            listen: listen.parse().unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn the_block_carries_each_credential_and_its_last_use() {
        let credentials = set(&[
            entry("laptop", "aaaaaaaaaaaa", "level = \"read-only\""),
            entry(
                "ci",
                "bbbbbbbbbbbb",
                "level = \"ask-for-approval\"\nlogs = true\nexpires = 2026-11-10",
            ),
            entry(
                "old",
                "cccccccccccc",
                "level = \"read-only\"\nexpires = 2026-11-01",
            ),
        ]
        .concat());
        let mut usage = UsageSnapshot {
            saved_at: Some(NOW),
            ..Default::default()
        };
        usage.credentials.insert(
            "bbbbbbbbbbbb".into(),
            CredentialUsage {
                last_used: Some(datetime!(2026-11-02 11:00 UTC)),
                peer: Some("192.0.2.7".parse().unwrap()),
                client_name: Some("claude-code".into()),
                client_version: Some("2.1.246".into()),
                locks: Vec::new(),
            },
        );
        // A record of an id no longer configured stays out.
        usage
            .credentials
            .insert("dddddddddddd".into(), CredentialUsage::default());
        let dir = tempfile::tempdir().unwrap();
        let block = build(
            Inputs {
                api: &api("127.0.0.1:8053"),
                state_dir: dir.path(),
                credentials: &credentials,
                usage: &usage,
                served: None,
                read_only: false,
                disabled: &[],
            },
            NOW,
        );
        assert!(block.enabled);
        assert_eq!(block.listen, "127.0.0.1:8053");
        assert_eq!(block.url, "http://127.0.0.1:8053/mcp");
        assert_eq!(block.tls, "plain");
        assert_eq!(block.fingerprint, None);
        assert_eq!(block.cert_error, None);
        assert_eq!(block.serving, None);
        assert_eq!(block.usage_as_of.as_deref(), Some("2026-11-02T12:00:00Z"));
        let rows: Vec<_> = block
            .credentials
            .iter()
            .map(|row| row.id.as_str())
            .collect();
        assert_eq!(rows, ["aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc"]);
        let laptop = &block.credentials[0];
        assert_eq!((laptop.level.as_str(), laptop.logs), ("read-only", false));
        assert_eq!((laptop.expires.as_deref(), laptop.expired), (None, false));
        assert_eq!(
            (laptop.last_used.as_deref(), laptop.peer.as_deref()),
            (None, None)
        );
        let ci = &block.credentials[1];
        assert_eq!((ci.level.as_str(), ci.logs), ("ask-for-approval", true));
        assert_eq!(ci.expires.as_deref(), Some("2026-11-10"));
        assert_eq!((ci.expired, ci.expires_in_days), (false, Some(8)));
        assert_eq!(ci.last_used.as_deref(), Some("2026-11-02T11:00:00Z"));
        assert_eq!(ci.peer.as_deref(), Some("192.0.2.7"));
        assert_eq!(ci.client_name.as_deref(), Some("claude-code"));
        assert_eq!(ci.client_version.as_deref(), Some("2.1.246"));
        let old = &block.credentials[2];
        assert_eq!((old.expired, old.expires_in_days), (true, None));
    }

    #[test]
    fn a_live_listener_gives_the_served_leaf_and_whether_mcp_is_on() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = crate::api::agent_tls::pair_paths(dir.path());
        // The config names another pair: the served one decides.
        let api = ApiConfig {
            tls_cert: Some(dir.path().join("own.pem")),
            tls_key: Some(key),
            ..api("[::]:8053")
        };
        let served = ListenerStatus {
            endpoint: Some("[::]:8053".parse().unwrap()),
            tls: true,
            mcp: true,
            tls_sha256: Some("ab".repeat(32)),
            tls_not_after_unix: Some(1_900_000_000),
            tls_cert: Some(cert),
            ..Default::default()
        };
        let block = build(
            Inputs {
                api: &api,
                state_dir: dir.path(),
                credentials: &CredentialSet::default(),
                usage: &UsageSnapshot::default(),
                served: Some(&served),
                read_only: true,
                disabled: &[],
            },
            NOW,
        );
        assert_eq!(block.url, "https://HOST:8053/mcp");
        assert_eq!(block.tls, "generated");
        assert_eq!(block.fingerprint, Some("ab".repeat(32)));
        assert_eq!(block.cert_not_after_unix, Some(1_900_000_000));
        assert_eq!((block.serving, block.read_only), (Some(true), true));
        assert_eq!(block.usage_as_of, None);
        assert!(block.credentials.is_empty());
    }

    #[test]
    fn a_pair_that_does_not_load_is_named_and_another_pair_is_the_operators() {
        let dir = tempfile::tempdir().unwrap();
        let api = ApiConfig {
            tls_cert: Some(dir.path().join("own.pem")),
            tls_key: Some(dir.path().join("own.key")),
            ..api("192.0.2.5:8053")
        };
        let (credentials, usage) = (CredentialSet::default(), UsageSnapshot::default());
        let block_of = |api: &ApiConfig| {
            build(
                Inputs {
                    api,
                    state_dir: dir.path(),
                    credentials: &credentials,
                    usage: &usage,
                    served: None,
                    read_only: false,
                    disabled: &[],
                },
                NOW,
            )
        };
        let block = block_of(&api);
        assert_eq!(block.tls, "operator");
        assert_eq!(block.fingerprint, None);
        assert!(block.cert_error.unwrap().contains("own.pem"));
        // Off, the certificate is not read.
        let off = ApiConfig {
            mcp_enabled: false,
            ..api.clone()
        };
        let block = block_of(&off);
        assert_eq!((block.enabled, block.cert_error), (false, None));
    }

    #[test]
    fn a_running_daemon_sends_its_credentials_memory_and_listener() {
        let dir = tempfile::tempdir().unwrap();
        let secret = credential::generate();
        let raw = entries(&entry("laptop", &secret.id, "level = \"read-only\""));
        let api = ApiConfig {
            credentials: raw,
            ..api("127.0.0.1:8053")
        };
        let hub = crate::mcp::hub::Hub::new(&api, dir.path().to_path_buf());
        hub.usage
            .record_use(&secret.id, "192.0.2.7".parse().unwrap(), NOW);
        let mut daemon = crate::mcp::tests::daemon_state();
        // Safe mode keeps no hub, so it sends no block.
        assert_eq!(for_daemon(&daemon, NOW), None);
        daemon.mcp = Some(Arc::clone(&hub));

        let block = for_daemon(&daemon, NOW).unwrap();
        assert!(block.enabled && !block.read_only);
        assert_eq!(block.url, "http://127.0.0.1:8053/mcp");
        // Last use comes from memory, not from a file.
        assert_eq!((block.serving, block.usage_as_of.as_deref()), (None, None));
        let laptop = &block.credentials[0];
        assert_eq!(laptop.last_used.as_deref(), Some("2026-11-02T12:00:00Z"));
        assert_eq!(laptop.peer.as_deref(), Some("192.0.2.7"));

        let listener = ApiListener::new(crate::api::listener::ApiListenerParts {
            api_state: crate::api::handlers::tests::test_state_with_stats(),
            rest_enabled: false,
            metrics_enabled: false,
            runtime_enabled: false,
            mcp: None,
            #[cfg(feature = "cluster")]
            transport: crate::api::node_transport::NodeTransport::new(),
        });
        hub.attach_listener(&listener);
        // Built and not started: it serves no /mcp.
        assert_eq!(for_daemon(&daemon, NOW).unwrap().serving, Some(false));
        drop(listener);
        assert_eq!(for_daemon(&daemon, NOW).unwrap().serving, None);

        // With no socket, a reload that keeps agent access on keeps the
        // settings of start: nothing of its own is served.
        let moved = ApiConfig {
            listen: "127.0.0.1:9053".parse().unwrap(),
            ..api.clone()
        };
        hub.reload(&moved);
        let block = for_daemon(&daemon, NOW).unwrap();
        assert!(block.enabled);
        assert_eq!(block.listen, "127.0.0.1:8053");

        let mut off = ApiConfig {
            mcp_enabled: false,
            ..api.clone()
        };
        off.credentials.extend(entries(&entry(
            "broken",
            "bbbbbbbbbbbb",
            "level = \"nonsense\"",
        )));
        hub.reload(&off);
        let block = for_daemon(&daemon, NOW).unwrap();
        assert!(!block.enabled);
        assert_eq!(block.disabled, ["broken"]);
        // Turned off, it stays off until a socket serves it again.
        hub.reload(&api);
        assert!(!for_daemon(&daemon, NOW).unwrap().enabled);

        #[cfg(feature = "cluster")]
        {
            daemon.cluster_observe = Some(Arc::new(crate::cluster::ClusterObserve::new_secondary(
                None,
                "https://192.0.2.10:8080".into(),
                45,
            )));
            assert!(for_daemon(&daemon, NOW).unwrap().read_only);
        }
    }

    /// A reload rejected after the hub took its credentials shows what the
    /// listener enforces: the old listen and URL, and the narrower
    /// `allow_from` it applied early.
    #[tokio::test]
    async fn a_rejected_reload_leaves_the_block_at_what_the_listener_serves() {
        let dir = tempfile::tempdir().unwrap();
        // Both bound at once, so the two ports differ.
        let [first, second] = [(); 2].map(|()| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let (served, moved) = (first.local_addr().unwrap(), second.local_addr().unwrap());
        drop((first, second));
        let live = ApiConfig {
            allow_from: vec!["0.0.0.0/0".into()],
            ..api(&served.to_string())
        };
        let hub = crate::mcp::hub::Hub::new(&live, dir.path().to_path_buf());
        let mut daemon = crate::mcp::tests::daemon_state();
        daemon.mcp = Some(Arc::clone(&hub));
        let listener = ApiListener::new(crate::api::listener::ApiListenerParts {
            api_state: crate::api::handlers::tests::test_state_with_stats(),
            rest_enabled: false,
            metrics_enabled: false,
            runtime_enabled: false,
            mcp: Some(Arc::new(|_, _| Ok(axum::Router::new()))),
            #[cfg(feature = "cluster")]
            transport: crate::api::node_transport::NodeTransport::new(),
        });
        hub.attach_listener(&listener);
        listener.start(&live).await.unwrap();

        let narrowed = ApiConfig {
            allow_from: vec!["10.0.0.0/8".into()],
            ..api(&moved.to_string())
        };
        // A reload's steps up to a rejection: the hub takes the credentials,
        // the narrower list applies, and the listener change is prepared,
        // then dropped.
        assert!(public_range(
            &for_daemon(&daemon, NOW).unwrap().allow_from[0]
        ));
        hub.reload(&narrowed);
        listener.narrow_allow_from(&narrowed);
        drop(listener.prepare(&narrowed).await.unwrap());
        let block = for_daemon(&daemon, NOW).unwrap();
        assert_eq!((block.enabled, block.serving), (true, Some(true)));
        assert_eq!(block.listen, served.to_string());
        assert_eq!(block.url, format!("http://{served}/mcp"));
        assert_eq!(block.allow_from, ["10.0.0.0/8"]);
        assert!(!public_range(&block.allow_from[0]), "the warning goes");

        // Committed, the new values show.
        let prepared = listener.prepare(&narrowed).await.unwrap();
        prepared.commit().await.unwrap();
        let block = for_daemon(&daemon, NOW).unwrap();
        assert_eq!(block.listen, moved.to_string());
        assert_eq!(block.allow_from, ["10.0.0.0/8"]);
        listener.shutdown().await;
    }

    #[test]
    fn entries_that_do_not_load_are_named_once() {
        let raw = entries(
            &[
                entry("ok", "aaaaaaaaaaaa", "level = \"read-only\""),
                entry("broken", "bbbbbbbbbbbb", "level = \"nonsense\""),
                entry("twin", "cccccccccccc", "level = \"read-only\""),
                entry("twin", "dddddddddddd", "level = \"read-only\""),
                entry("Not A Name", "eeeeeeeeeeee", "level = \"read-only\""),
                // Expired still loads: its row says so.
                entry(
                    "old",
                    "ffffffffffff",
                    "level = \"read-only\"\nexpires = 2026-11-01",
                ),
            ]
            .concat(),
        );
        let (_, issues) = credential::parse_entries(&raw, NOW);
        assert_eq!(
            disabled_names(&issues),
            ["broken", "twin", "api.credentials[4]"]
        );
    }

    #[test]
    fn a_range_is_public_unless_it_lies_inside_one_local_block() {
        for (entry, public) in [
            ("192.168.1.0/24", false),
            ("192.168.1.5", false),
            ("10.0.0.0/8", false),
            ("172.16.0.0/12", false),
            ("169.254.0.0/16", false),
            ("127.0.0.1/32", false),
            ("fd00:1::/64", false),
            ("fd00::/8", false),
            ("::1/128", false),
            ("fe80::/10", false),
            ("::1", false),
            ("10.0.0.0/7", true),
            ("172.0.0.0/11", true),
            ("100.64.0.0/10", true),
            ("0.0.0.0/1", true),
            ("198.51.100.0/24", true),
            ("fc00::/6", true),
            ("2001:db8::/32", true),
            ("not a range", false),
        ] {
            assert_eq!(public_range(entry), public, "{entry}");
        }
    }

    #[test]
    fn a_restore_marker_keeps_the_valid_ids_and_no_hash() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_restore(dir.path()).unwrap(), None);
        // Without a valid credential nothing is written.
        note_restore(dir.path(), &[], NOW).unwrap();
        assert_eq!(read_restore(dir.path()).unwrap(), None);

        let raw = entries(
            &[
                entry("laptop", "aaaaaaaaaaaa", "level = \"read-only\""),
                entry("broken", "bbbbbbbbbbbb", "level = \"nonsense\""),
            ]
            .concat(),
        );
        note_restore(dir.path(), &raw, NOW).unwrap();
        let marker = read_restore(dir.path()).unwrap().unwrap();
        assert_eq!(marker.restored_at, NOW);
        assert_eq!(marker.ids, ["aaaaaaaaaaaa"]);
        let text = std::fs::read_to_string(dir.path().join(RESTORE_MARKER)).unwrap();
        assert!(!text.contains(HASH));
    }

    #[test]
    fn a_restore_marker_over_the_cap_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(RESTORE_MARKER);
        // Valid JSON with the padding inside, so only the size refuses it.
        let marker = |pad: usize| {
            let ids = format!("[\"{}\"]", "a".repeat(pad));
            format!("{{\"restored_at\":\"2026-01-01T00:00:00Z\",\"ids\":{ids}}}")
        };
        let at_cap = marker(MAX_RESTORE_MARKER_BYTES - marker(0).len());
        assert_eq!(at_cap.len(), MAX_RESTORE_MARKER_BYTES);
        std::fs::write(&path, &at_cap).unwrap();
        assert!(read_restore(dir.path()).unwrap().is_some());
        std::fs::write(&path, at_cap + " ").unwrap();
        let error = read_restore(dir.path()).unwrap_err().to_string();
        assert!(error.starts_with("cannot parse"), "{error}");
    }

    #[test]
    fn a_restore_marker_is_readable_by_every_user() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let raw = entries(&entry("laptop", "aaaaaaaaaaaa", "level = \"read-only\""));
        let path = dir.path().join(RESTORE_MARKER);
        // A marker from an older write keeps no narrower mode.
        std::fs::write(&path, "{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        note_restore(dir.path(), &raw, NOW).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
    }
}

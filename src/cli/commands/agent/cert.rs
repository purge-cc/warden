//! `warden agent cert`: the certificate agents pin on the API listener.
//!
//! `show` prints the leaf `[api]` makes the listener serve. `regenerate`
//! mints the generated pair (see [`agent_tls`]); the first run also points
//! `[api] tls_cert` and `tls_key` at it the way `warden credential` writes:
//! claim the config tree, change two keys of the format-preserving master,
//! validate, promote, record, then reload. It never replaces a certificate
//! the operator configured, nor the one cluster nodes pin.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::Context;
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::api::agent_tls::{self, Leaf};
use crate::api::listener::{same_socket, MOVE_NODES_PORT};
use crate::api::tls_pair::EXPIRY_WARN_DAYS;
use crate::cli::commands::audit_emit::{current_uid, persist_cli_mutation_audit};
use crate::cli::commands::credential::{self, code, dial_address, exit_for, reload, report};
use crate::cli::commands::target::{
    commit_prevalidated_single_write, prepare_raw_validated_single_locked,
};
use crate::cli::commands::toml_write::table_mut;
use crate::cli::exit_codes::{CONFIG, FAILURE, SUCCESS};
use crate::cli::AgentCertAction;
#[cfg(feature = "cluster")]
use crate::cluster::node_control::{relocate_settled, served_endpoints, unmanaged_member};
use crate::common::domain::is_valid_domain;
use crate::config::audit::{AuditEvent, AuditRecord, AuditResult};
use crate::config::error::ConfigError;
use crate::config::loader;
use crate::config::schema::validator::API_NONLOOPBACK_REQUIRES_TLS;
use crate::config::schema::{ClusterRole, ConfigV1};
use crate::config::settings::ApiConfig;
use crate::config::write_lock::{
    acquire_for_write_with_store, ConfigWriteLock, MigrationWriteLock,
};
use crate::tui::text::terminal_safe;

/// Why `regenerate` leaves a certificate the operator configured alone.
const OPERATOR_CERTIFICATE: &str = "Warden does not replace a certificate you configured; \
                                    remove `tls_cert` and `tls_key` to let it generate one";

/// Why `regenerate` leaves the certificate cluster nodes pin alone. The way
/// out, [`MOVE_NODES_PORT`], follows it.
const CLUSTER_NODES: &str = "cluster nodes reach this host through the API listener and pin \
                             its certificate, so a new one would cut them off";

/// [`CLUSTER_NODES`] where no move helps: a primary with no Nodes endpoint,
/// or a member that enrolled through the API. It comes before the
/// operator-certificate check, whose advice would cut these nodes off.
const API_PINNED: &str = "cluster nodes reach this host through the API listener and pin its \
                          certificate, so a new one would cut them off; Warden does not \
                          replace it";

/// Why `regenerate` stops when it cannot tell who shares the API listener.
const NODES_STATE_UNREADABLE: &str = "cannot read the Nodes state, so Warden cannot tell whether \
                                      cluster nodes pin this certificate; nothing written";

/// Why `regenerate` waits: a Nodes operation can still change who reaches
/// this host on which socket.
const NODES_OPERATION: &str = "let the Nodes operation finish and run the command again; nothing \
                               written";

/// The way to a LAN listen: the validator refuses one without TLS, so the
/// certificate comes first.
const LAN_LISTEN_ORDER: &str = "a LAN listen needs its certificate first: set [api] listen \
                                back to a loopback address, run `warden agent cert regenerate \
                                --san ADDR`, then set listen to ADDR:PORT";

/// What stays in force until the reload of `regenerate` succeeds.
pub(crate) const REGENERATE_UNTIL: &str =
    "the listener serves the old certificate until a reload succeeds";

/// Run one `warden agent cert` verb and return its exit code.
pub async fn run(
    config_path: &Path,
    pid_file: &Path,
    action: AgentCertAction,
) -> anyhow::Result<i32> {
    let now = OffsetDateTime::now_utc();
    match action {
        AgentCertAction::Show => show(config_path, now),
        AgentCertAction::Regenerate { san } => {
            let regenerated = match regenerate(config_path, now, &san) {
                Ok(regenerated) => regenerated,
                Err(error) => return exit_for(error),
            };
            print!("{}", summary(&regenerated));
            println!();
            Ok(code(report(
                reload(config_path, pid_file, now).await,
                REGENERATE_UNTIL,
            )))
        }
    }
}

fn show(config_path: &Path, now: OffsetDateTime) -> anyhow::Result<i32> {
    let loaded = match loader::load_current_config(config_path, now) {
        Ok(loaded) => loaded,
        Err(errs) => {
            eprintln!("{}", cannot_load(config_path, errs, ""));
            return Ok(CONFIG);
        }
    };
    match certificate_text(&loaded.config.api, now) {
        Ok(text) => {
            print!("{text}");
            Ok(SUCCESS)
        }
        Err(text) => {
            eprintln!("{text}");
            Ok(FAILURE)
        }
    }
}

/// What `show` prints for `api`: the leaf, or why there is none. A pair
/// that does not load comes back as the error line.
fn certificate_text(api: &ApiConfig, now: OffsetDateTime) -> Result<String, String> {
    let leaf = agent_tls::describe(api, now)
        .map_err(|error| terminal_safe(&format!("error: {error:#}")).into_owned())?;
    // The listener runs for the REST API or for agent access.
    let Some(leaf) = leaf else {
        return Ok(if api.enabled || api.mcp_enabled {
            format!(
                "No certificate: the API listener serves plain HTTP on {}, and agents need no \
                 WARDEN_TLS_SHA256.\n",
                api.listen
            )
        } else {
            "No certificate: no TLS configured, and the API listener is off.\n".to_string()
        });
    };
    let mut out = String::new();
    if let Some(cert) = &api.tls_cert {
        out.push_str(&format!("Certificate: {}\n", shown(cert)));
    }
    out.push_str(&render(&leaf));
    Ok(out)
}

/// Why the config did not load, then `outcome`, and the way out when the
/// only reason is a LAN listen without a certificate.
fn cannot_load(config_path: &Path, errs: Vec<ConfigError>, outcome: &str) -> String {
    let lan_listen = !errs.is_empty()
        && errs
            .iter()
            .all(|err| err.context().reason == API_NONLOOPBACK_REQUIRES_TLS);
    let mut out = format!("{}{outcome}", credential::cannot_load(config_path, errs));
    if lan_listen {
        out.push_str(&format!("\n{LAN_LISTEN_ORDER}"));
    }
    out
}

/// What `regenerate` wrote.
#[derive(Debug)]
pub(crate) struct Regenerated {
    leaf: Leaf,
    cert: PathBuf,
    /// The master, when this run pointed `[api]` at the pair.
    configured_in: Option<PathBuf>,
    /// True when the listener served plain HTTP before this run.
    was_plain: bool,
    /// `[api] listen`, which decides the names `/mcp` answers.
    listen: SocketAddr,
}

/// What `regenerate` prints before the reload.
pub(crate) fn summary(regenerated: &Regenerated) -> String {
    let mut out = format!(
        "Wrote a new agent certificate to {}.\n",
        shown(&regenerated.cert)
    );
    if let Some(master) = &regenerated.configured_in {
        out.push_str(&format!(
            "Set [api] tls_cert and tls_key to it in {}.\n",
            shown(master)
        ));
    }
    out.push_str(&render(&regenerated.leaf));
    // A specific listen answers only its own address, so the names are
    // there for a later wildcard listen at most.
    let ip = regenerated.listen.ip().to_canonical();
    if !ip.is_unspecified() && !regenerated.leaf.dns_names.is_empty() {
        out.push_str(&format!(
            "warning: agents must connect to {ip}; /mcp refuses a host name on a specific \
             listen address\n"
        ));
    }
    out.push_str(
        "Every agent .env needs this new WARDEN_TLS_SHA256: once the daemon reloads, a client \
         that pins the old one refuses to connect.\n",
    );
    if regenerated.was_plain {
        out.push_str(&format!(
            "Once the daemon reloads, the listener serves HTTPS, not plain HTTP. Every agent \
             .env needs this new WARDEN_URL:\n\
             WARDEN_URL=https://{}/mcp\n",
            dial_address(regenerated.listen)
        ));
        if ip.is_unspecified() {
            out.push_str("Replace HOST with an address of this host the agent can reach.\n");
        }
        out.push_str(
            "Scrapes of /metrics and curl calls to this listener must switch to https:// too.\n",
        );
    }
    out
}

/// Mint a new pair for `sans`. The first run also writes `[api] tls_cert`
/// and `tls_key`, validated before the pair is minted; a later run writes
/// only the pair. Every refusal comes before any write, and every run that
/// writes leaves an audit record with the old and new fingerprints.
///
/// A config that does not load, `[api]` in an include file, or a result the
/// validator refuses comes back as
/// [`CandidateInvalid`](crate::cli::commands::target::CandidateInvalid), so the
/// verb exits 2.
pub(crate) fn regenerate(
    config_path: &Path,
    now: OffsetDateTime,
    sans: &[String],
) -> anyhow::Result<Regenerated> {
    // This build cannot finish any run, so it says so before reading the
    // config.
    if !cfg!(feature = "cluster") {
        anyhow::bail!(agent_tls::NO_GENERATOR);
    }
    // One lock for the run, so no Nodes operation moves an endpoint between
    // the check and the write.
    let lock = acquire_for_write_with_store(config_path)?;
    let guard = lock.write_guard();
    let loaded = credential::load_for_edit(guard, config_path, now, |errs| {
        cannot_load(config_path, errs, " — nothing written")
    })?;
    // Before the operator-certificate check: a node's own pair would read
    // as one, and the advice to remove it would cut the nodes off.
    refuse_cluster_nodes(&lock, &loaded.config)?;
    let api = &loaded.config.api;
    let (cert, key) = agent_tls::pair_paths(&guard.identity().root);
    let first = match (&api.tls_cert, &api.tls_key) {
        (None, None) => true,
        (Some(configured_cert), Some(configured_key))
            if *configured_cert == cert && *configured_key == key =>
        {
            false
        }
        // Past the refusals nothing pins the pair cluster setup wrote.
        (Some(configured_cert), Some(configured_key))
            if node_pair(&guard.identity().root, configured_cert, configured_key) =>
        {
            true
        }
        _ => anyhow::bail!(OPERATOR_CERTIFICATE),
    };
    let sans = sans_for(sans, api.listen)?;
    if !first {
        let (leaf, replaced) = agent_tls::generate(guard, &sans, now)
            .inspect_err(|error| record_renamed_pair(guard, &cert, error))?;
        let master = guard.canonical_master().to_path_buf();
        drop(lock);
        persist_cli_mutation_audit(&master, || {
            audit_record(AuditResult::Ok)
                .with_target_id("agent-tls")
                .with_files([&cert])
                .with_pre_hash(replaced)
                .with_post_hash(Some(leaf.sha256_hex.clone()))
        });
        return Ok(Regenerated {
            leaf,
            cert,
            configured_in: None,
            was_plain: false,
            listen: api.listen,
        });
    }

    let (raw, mut doc) =
        credential::master_doc(guard, config_path, &loaded, "`warden agent cert` edits")?;
    let section = table_mut(&mut doc, "api")?;
    for (name, path) in [("tls_cert", &cert), ("tls_key", &key)] {
        let value = path
            .to_str()
            .with_context(|| format!("{} is not UTF-8, so TOML cannot hold it", shown(path)))?;
        section.insert(name, toml_edit::value(value));
    }
    let content = doc.to_string();
    let (pre_hash, post_hash) = (
        hex::encode(Sha256::digest(&raw)),
        hex::encode(Sha256::digest(&content)),
    );
    let prepared = prepare_raw_validated_single_locked(guard, config_path, config_path, content)?;
    let (leaf, replaced) = agent_tls::generate(guard, &sans, now)
        .inspect_err(|error| record_renamed_pair(guard, &cert, error))?;
    let committed = commit_prevalidated_single_write(prepared).map_err(anyhow::Error::from);
    let master = guard.canonical_master().to_path_buf();
    drop(lock);
    // The new pair is on disk either way, so a failed write records its
    // fingerprint too, without a config hash after.
    persist_cli_mutation_audit(&master, || {
        let record = match &committed {
            Ok(()) => audit_record(AuditResult::Ok).with_post_hash(Some(post_hash)),
            Err(error) => audit_record(AuditResult::Rejected).with_errors([format!("{error:#}")]),
        }
        .with_target_id("tls_cert,tls_key")
        .with_files([&master])
        .with_pre_hash(Some(pre_hash))
        .with_fields_after(leaf.sha256_hex.clone());
        match replaced {
            Some(replaced) => record.with_fields_before(replaced),
            None => record,
        }
    });
    committed?;
    Ok(Regenerated {
        leaf,
        cert,
        configured_in: Some(master),
        was_plain: loaded.config.api.tls_cert.is_none(),
        listen: loaded.config.api.listen,
    })
}

/// The fields every `regenerate` record shares.
fn audit_record(result: AuditResult) -> AuditRecord {
    AuditRecord::new(AuditEvent::CliMutation, result)
        .with_uid(current_uid())
        .with_action("agent.cert.regenerate")
        .with_scope("api")
}

/// Record a run that failed after it renamed the new key over the old one:
/// the certificate rename failed, so the pair on disk no longer matches, or
/// the directory sync after both renames failed. The record names the
/// certificate, never the key.
pub(super) fn record_renamed_pair(guard: &ConfigWriteLock, cert: &Path, error: &anyhow::Error) {
    let renamed = [agent_tls::PAIR_SPLIT, agent_tls::PAIR_NOT_SYNCED];
    if error
        .downcast_ref::<&str>()
        .is_some_and(|reason| renamed.contains(reason))
    {
        persist_cli_mutation_audit(guard.canonical_master(), || {
            audit_record(AuditResult::Rejected)
                .with_target_id("agent-tls")
                .with_files([cert])
                .with_errors([format!("{error:#}")])
        });
    }
}

/// Refuse while cluster nodes reach this host through the API listener and
/// so pin its certificate, or while a Nodes operation can still change that.
/// The listener runs only with the administrative API on, but a member that
/// enrolled through it keeps its pin with the API off. A state that does not
/// read refuses too.
pub(super) fn refuse_cluster_nodes(
    lock: &MigrationWriteLock,
    config: &ConfigV1,
) -> anyhow::Result<()> {
    if config.api.enabled {
        anyhow::ensure!(!primary_without_nodes_endpoint(config), API_PINNED);
        let served = served_endpoints(lock).context(NODES_STATE_UNREADABLE)?;
        anyhow::ensure!(
            !serves_cluster_nodes(config, &served),
            "{CLUSTER_NODES}; {MOVE_NODES_PORT}"
        );
        relocate_settled(lock).context(NODES_OPERATION)?;
    }
    if is_primary(config) {
        let unmanaged = unmanaged_member(lock).context(NODES_STATE_UNREADABLE)?;
        anyhow::ensure!(!unmanaged, API_PINNED);
    }
    Ok(())
}

/// This build has no Nodes listeners, and [`regenerate`] stops before it
/// asks.
#[cfg(not(feature = "cluster"))]
fn served_endpoints(_lock: &MigrationWriteLock) -> anyhow::Result<Vec<SocketAddr>> {
    Ok(Vec::new())
}

/// This build has no Nodes operations, and [`regenerate`] stops before it
/// asks.
#[cfg(not(feature = "cluster"))]
fn relocate_settled(_lock: &MigrationWriteLock) -> anyhow::Result<()> {
    Ok(())
}

/// This build has no roster, and [`regenerate`] stops before it asks.
#[cfg(not(feature = "cluster"))]
fn unmanaged_member(_lock: &MigrationWriteLock) -> anyhow::Result<bool> {
    Ok(false)
}

fn is_primary(config: &ConfigV1) -> bool {
    config.cluster.enabled && config.cluster.role == ClusterRole::Primary
}

/// True on a primary whose members can reach it only through the API
/// listener and pin that certificate: one without membership has no Edit,
/// and with no `[node] control_listen` the host never had a Nodes endpoint
/// to move to.
fn primary_without_nodes_endpoint(config: &ConfigV1) -> bool {
    is_primary(config)
        && (config.cluster.membership_version != Some(1) || config.node.control_listen.is_none())
}

/// True for the pair cluster setup writes: `nodes-<id>.crt` and `.key` of
/// one stem in the config root.
fn node_pair(root: &Path, cert: &Path, key: &Path) -> bool {
    cert.parent() == Some(root)
        && cert.extension().is_some_and(|extension| extension == "crt")
        && cert.with_extension("key") == key
        && cert
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("nodes-"))
}

/// True when a Nodes endpoint shares the API socket and its pair: the saved
/// `[node] control_listen`, or one of `served`, what the Nodes listeners
/// serve now, an old endpoint included while a move runs.
fn serves_cluster_nodes(config: &ConfigV1, served: &[SocketAddr]) -> bool {
    config
        .node
        .control_listen
        .iter()
        .chain(served)
        .any(|endpoint| same_socket(*endpoint, config.api.listen))
}

/// The names the certificate carries: the address a specific `listen`
/// binds, then each `--san` as an IP address or an exact DNS name,
/// lowercase, each once.
pub(super) fn sans_for(values: &[String], listen: SocketAddr) -> anyhow::Result<Vec<String>> {
    let mut sans = Vec::new();
    let ip = listen.ip().to_canonical();
    if ip.is_unspecified() {
        anyhow::ensure!(
            !values.is_empty(),
            "`[api] listen` is {listen}, which names no address for the certificate; pass \
             --san with each name or IP address agents connect to"
        );
    } else {
        sans.push(ip.to_string());
    }
    for value in values {
        let san = san_for(value)?;
        if !sans.contains(&san) {
            sans.push(san);
        }
    }
    Ok(sans)
}

/// One `--san`. A wildcard is refused because the listener checks Host
/// against exact names only, an address no agent can connect to because
/// nothing would match it, and a name of digits and dots because a client
/// reads it as an address.
fn san_for(value: &str) -> anyhow::Result<String> {
    if let Ok(ip) = value.parse::<IpAddr>() {
        let canonical = ip.to_canonical();
        anyhow::ensure!(
            !(canonical.is_unspecified()
                || canonical.is_multicast()
                || canonical == IpAddr::V4(Ipv4Addr::BROADCAST)),
            "--san {value:?} is not an address agents can connect to"
        );
        return Ok(canonical.to_string());
    }
    anyhow::ensure!(
        !value.contains('*'),
        "--san {value:?}: a wildcard is refused, because agents are checked against exact names"
    );
    anyhow::ensure!(
        is_valid_domain(value)
            && !value.contains('_')
            && !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.'),
        "--san {value:?} is neither an IP address nor a DNS name"
    );
    Ok(value.to_ascii_lowercase())
}

/// The fingerprint, expiry and names of `leaf`, one per line.
fn render(leaf: &Leaf) -> String {
    let until = OffsetDateTime::from_unix_timestamp(leaf.not_after_unix)
        .ok()
        .and_then(|at| at.format(&Rfc3339).ok())
        .unwrap_or_else(|| leaf.not_after_unix.to_string());
    let names: Vec<String> = leaf
        .dns_names
        .iter()
        .map(|name| terminal_safe(name).into_owned())
        .chain(leaf.ip_addresses.iter().map(IpAddr::to_string))
        .collect();
    let mut out = format!("WARDEN_TLS_SHA256={}\n", leaf.sha256_hex);
    out.push_str(&format!("Valid until: {until}\n"));
    out.push_str(&format!(
        "Names: {}\n",
        if names.is_empty() {
            "none".to_string()
        } else {
            names.join(", ")
        }
    ));
    if leaf.expires_soon {
        out.push_str(&format!(
            "warning: the certificate expires within {EXPIRY_WARN_DAYS} days or has expired; \
             renew it, then give every agent the new WARDEN_TLS_SHA256\n"
        ));
    }
    out
}

pub(super) fn shown(path: &Path) -> String {
    terminal_safe(&path.display().to_string()).into_owned()
}

// The TUI tests use these fixtures too, so it shows the same refusals.
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::cli::commands::audit::audit_log_path_for;
    use crate::config::state_dir;
    use crate::config::write_lock::AGENT_TLS_DIR;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-11-02 12:00 UTC);

    /// A master with a comment and another `[api]` key that a write must
    /// keep.
    #[cfg(feature = "cluster")]
    const MASTER: &str = r#"schema_version = 5

[server]
listen = "127.0.0.1:15353"
default_profile = "default"

# Agents connect here.
[api]
listen = "127.0.0.1:8053"
rate_limit_per_minute = 120

[profiles.default]
display_name = "Default"

[upstream]
servers = ["192.0.2.1:53"]
"#;

    #[cfg(feature = "cluster")]
    const TOKEN_HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// A config tree whose state directory lives apart from it, as on an
    /// installed host. `{STATE}` in the master body names that directory, and
    /// `{ROOT}` the config root.
    pub(crate) struct Tree {
        _base: tempfile::TempDir,
        pub(crate) master: PathBuf,
        pub(crate) state: PathBuf,
        _mapping: state_dir::TestMapping,
    }

    pub(crate) fn tree(body: &str) -> Tree {
        let base = tempfile::tempdir().unwrap();
        let etc = base.path().join("etc/purge-warden");
        let state = base.path().join("var/lib/purge-warden");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        let master = etc.join("config.toml");
        let body = body
            .replace("{STATE}", state.to_str().unwrap())
            .replace("{ROOT}", etc.to_str().unwrap());
        std::fs::write(&master, body).unwrap();
        let mapping = state_dir::map_for_test(&etc, &state);
        Tree {
            _base: base,
            master,
            state,
            _mapping: mapping,
        }
    }

    /// `MASTER` with `lines` added to `[api]`.
    #[cfg(feature = "cluster")]
    pub(crate) fn with_api(lines: &str) -> String {
        MASTER.replace(
            "rate_limit_per_minute = 120\n",
            &format!("rate_limit_per_minute = 120\n{lines}"),
        )
    }

    #[cfg(feature = "cluster")]
    const AT_THE_PAIR: &str = "tls_cert = \"{STATE}/.warden-agent-tls/agent.crt\"\n\
                               tls_key = \"{STATE}/.warden-agent-tls/agent.key\"\n";

    pub(crate) fn read(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    fn sans(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn sans_start_with_a_specific_listen_address_and_hold_each_name_once() {
        let specific: SocketAddr = "192.0.2.7:8053".parse().unwrap();
        assert_eq!(sans_for(&[], specific).unwrap(), ["192.0.2.7"]);
        assert_eq!(
            sans_for(
                &sans(&[
                    "Warden.Example",
                    "2001:db8::1",
                    "warden.example",
                    "192.0.2.7"
                ]),
                specific
            )
            .unwrap(),
            ["192.0.2.7", "warden.example", "2001:db8::1"]
        );
        // A mapped address is written as the IPv4 address agents dial.
        assert_eq!(
            sans_for(&sans(&["::ffff:192.0.2.7", "::ffff:192.0.2.8"]), specific).unwrap(),
            ["192.0.2.7", "192.0.2.8"]
        );
        let mapped: SocketAddr = "[::ffff:192.0.2.7]:8053".parse().unwrap();
        assert_eq!(
            sans_for(&sans(&["192.0.2.7"]), mapped).unwrap(),
            ["192.0.2.7"]
        );
        for wildcard in ["0.0.0.0:8053", "[::]:8053", "[::ffff:0.0.0.0]:8053"] {
            let wildcard: SocketAddr = wildcard.parse().unwrap();
            let error = sans_for(&[], wildcard).unwrap_err();
            assert!(error.to_string().contains("pass --san"), "{error}");
            assert_eq!(
                sans_for(&sans(&["warden.example"]), wildcard).unwrap(),
                ["warden.example"]
            );
        }
        let error = sans_for(&sans(&["*.example"]), specific).unwrap_err();
        assert!(error.to_string().contains("wildcard"), "{error}");
        for address in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "::ffff:0.0.0.0",
        ] {
            let error = sans_for(&sans(&[address]), specific).unwrap_err();
            assert!(
                error.to_string().contains("not an address"),
                "{address}: {error}"
            );
        }
        for bad in [
            "bad name",
            "warden.example.",
            "",
            "-x.example",
            "under_score.example",
            "010.0.0.1",
            "1.2",
        ] {
            let error = sans_for(&sans(&[bad]), specific).unwrap_err();
            assert!(error.to_string().contains("neither"), "{bad:?}: {error}");
        }
    }

    /// A later run that minted a leaf with `dns_names` for `listen`.
    fn regenerated(dns_names: &[&str], listen: &str) -> Regenerated {
        Regenerated {
            leaf: Leaf {
                sha256_hex: "ab".repeat(32),
                not_after_unix: NOW.unix_timestamp() + 400 * 86_400,
                dns_names: dns_names.iter().map(|name| name.to_string()).collect(),
                ip_addresses: vec!["192.0.2.7".parse().unwrap()],
                expires_soon: false,
            },
            cert: "/var/lib/purge-warden/.warden-agent-tls/agent.crt".into(),
            configured_in: None,
            was_plain: false,
            listen: listen.parse().unwrap(),
        }
    }

    #[test]
    fn a_host_name_on_a_specific_listen_gets_a_warning() {
        let warning = "warning: agents must connect to 192.0.2.7; /mcp refuses a host name";
        let text = summary(&regenerated(&["warden.example"], "192.0.2.7:8053"));
        assert!(text.contains(warning), "{text}");
        for (names, listen) in [
            (&[][..], "192.0.2.7:8053"),
            (&["warden.example"][..], "0.0.0.0:8053"),
        ] {
            let text = summary(&regenerated(names, listen));
            assert!(!text.contains("warning:"), "{text}");
        }
    }

    #[test]
    fn a_first_run_says_agents_and_scrapers_switch_to_https() {
        let later = summary(&regenerated(&[], "127.0.0.1:8053"));
        assert!(!later.contains("https://"), "{later}");
        let first = summary(&Regenerated {
            configured_in: Some("/etc/purge-warden/config.toml".into()),
            was_plain: true,
            ..regenerated(&[], "127.0.0.1:8053")
        });
        assert!(
            first.contains("Set [api] tls_cert and tls_key to it in /etc/purge-warden/config.toml"),
            "{first}"
        );
        assert!(
            first.contains("\nWARDEN_URL=https://127.0.0.1:8053/mcp\n"),
            "{first}"
        );
        assert!(!first.contains("HOST"), "{first}");
        assert!(first.contains("/metrics and curl calls"), "{first}");
        let mapped = summary(&Regenerated {
            configured_in: Some("/etc/purge-warden/config.toml".into()),
            was_plain: true,
            ..regenerated(&[], "[::ffff:192.0.2.7]:8053")
        });
        assert!(
            mapped.contains("\nWARDEN_URL=https://192.0.2.7:8053/mcp\n"),
            "{mapped}"
        );
        for wildcard in ["0.0.0.0:8053", "[::]:8053", "[::ffff:0.0.0.0]:8053"] {
            let first = summary(&Regenerated {
                configured_in: Some("/etc/purge-warden/config.toml".into()),
                was_plain: true,
                ..regenerated(&[], wildcard)
            });
            assert!(
                first.contains("\nWARDEN_URL=https://HOST:8053/mcp\nReplace HOST with "),
                "{first}"
            );
        }
    }

    #[test]
    fn show_says_when_the_listener_is_off_and_prints_paths_cleaned() {
        let off = ApiConfig::default();
        assert!(!off.enabled && !off.mcp_enabled);
        let text = certificate_text(&off, NOW).unwrap();
        assert!(
            text.contains("no TLS configured, and the API listener is off"),
            "{text}"
        );
        let agents_only = ApiConfig {
            mcp_enabled: true,
            ..ApiConfig::default()
        };
        let on = ApiConfig {
            enabled: true,
            ..ApiConfig::default()
        };
        for api in [&agents_only, &on] {
            let text = certificate_text(api, NOW).unwrap();
            assert!(text.contains("plain HTTP on 127.0.0.1:8053"), "{text}");
        }

        let dir = tempfile::tempdir().unwrap();
        let missing = ApiConfig {
            tls_cert: Some(dir.path().join("own\u{1b}[2J.crt")),
            tls_key: Some(dir.path().join("own.key")),
            ..on
        };
        let error = certificate_text(&missing, NOW).unwrap_err();
        assert!(error.contains("own\u{fffd}[2J.crt"), "{error}");
        assert!(!error.contains('\u{1b}'), "{error:?}");
    }

    #[test]
    fn a_config_that_does_not_load_is_named_cleaned_line_by_line() {
        use crate::config::error::ErrorContext;

        let errs = vec![ConfigError::Parse(
            ErrorContext::new("expected `=`\n  |\n3 | listen\n  |       ^")
                .with_file("own\u{1b}[2J.toml"),
        )];
        let text = cannot_load(Path::new("/etc/purge-warden/config.toml"), errs, "");
        assert!(text.contains("own\u{fffd}[2J.toml"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert_eq!(text.lines().count(), 4, "{text}");
    }

    /// The validator refuses a LAN listen without TLS, so the way to one is
    /// spelled out.
    #[cfg(feature = "cluster")]
    #[test]
    fn a_lan_listen_without_a_certificate_names_the_way_out() {
        // The validator checks `[api]` only with a listener on.
        let lan = tree(
            &with_api("mcp_enabled = true\n")
                .replace("listen = \"127.0.0.1:8053\"", "listen = \"192.0.2.7:8053\""),
        );
        let before = read(&lan.master);
        let error = regenerate(&lan.master, NOW, &[]).unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains("nothing written\na LAN listen needs its certificate first"),
            "{text}"
        );
        assert!(
            text.contains("run `warden agent cert regenerate --san ADDR`"),
            "{text}"
        );
        assert_eq!(exit_code(error), CONFIG);
        assert_nothing_written(&lan.master, &before, &lan.state, "a LAN listen");

        let broken = tree("schema_version = [");
        let error = regenerate(&broken.master, NOW, &[]).unwrap_err();
        assert!(!format!("{error:#}").contains("LAN listen"), "{error:#}");
    }

    #[test]
    fn the_api_listener_serves_cluster_nodes_without_a_nodes_endpoint_or_on_a_shared_one() {
        let mut config = ConfigV1::default();
        config.api.enabled = true;
        config.api.listen = "192.0.2.7:8053".parse().unwrap();
        assert!(!primary_without_nodes_endpoint(&config));
        assert!(!serves_cluster_nodes(&config, &[]));

        config.cluster.enabled = true;
        config.cluster.role = ClusterRole::Primary;
        assert!(primary_without_nodes_endpoint(&config), "legacy");
        config.cluster.membership_version = Some(1);
        assert!(primary_without_nodes_endpoint(&config), "never moved");
        let moved = "192.0.2.7:8054".parse().unwrap();
        config.node.control_listen = Some(moved);
        assert!(!primary_without_nodes_endpoint(&config));
        assert!(!serves_cluster_nodes(&config, &[]));
        config.cluster.membership_version = None;
        assert!(primary_without_nodes_endpoint(&config), "legacy, no Edit");

        config.node.control_listen = None;
        config.cluster.role = ClusterRole::Secondary;
        assert!(!primary_without_nodes_endpoint(&config));
        config.node.control_listen = Some(moved);
        assert!(!serves_cluster_nodes(&config, &[]));
        config.node.control_listen = Some(config.api.listen);
        assert!(serves_cluster_nodes(&config, &[]));

        config.node.control_listen = None;
        for (endpoint, shared) in [
            ("192.0.2.7:8053", true),
            ("[::ffff:192.0.2.7]:8053", true),
            ("0.0.0.0:8053", true),
            ("[::]:8053", true),
            ("192.0.2.8:8053", false),
            ("192.0.2.7:8054", false),
        ] {
            let served: SocketAddr = endpoint.parse().unwrap();
            let other = "192.0.2.9:8443".parse().unwrap();
            assert_eq!(
                serves_cluster_nodes(&config, &[other, served]),
                shared,
                "{endpoint}"
            );
        }
        // A wildcard API takes every address on its port.
        config.api.listen = "0.0.0.0:8053".parse().unwrap();
        let served = ["192.0.2.7:8053".parse().unwrap()];
        assert!(serves_cluster_nodes(&config, &served));
    }

    #[test]
    fn a_hostile_name_prints_cleaned_and_the_warning_names_the_fix() {
        let leaf = Leaf {
            sha256_hex: "ab".repeat(32),
            not_after_unix: NOW.unix_timestamp(),
            dns_names: vec!["warden\u{1b}[2J.example".into()],
            ip_addresses: vec!["192.0.2.7".parse().unwrap()],
            expires_soon: true,
        };
        let text = render(&leaf);
        assert!(text.contains(&format!("WARDEN_TLS_SHA256={}\n", "ab".repeat(32))));
        assert!(
            text.contains("Valid until: 2026-11-02T12:00:00Z\n"),
            "{text}"
        );
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(text.contains("192.0.2.7"), "{text}");
        assert!(text.contains("warning: the certificate expires"), "{text}");
    }

    /// The exit code `main` ends with for a `regenerate` error.
    pub(in crate::cli::commands::agent) fn exit_code(error: anyhow::Error) -> i32 {
        exit_for(error).unwrap_or(FAILURE)
    }

    /// Nothing of a refused run is left: the master as it was, no pair and
    /// no audit record.
    pub(crate) fn assert_nothing_written(master: &Path, before: &str, state: &Path, case: &str) {
        assert_eq!(read(master), before, "{case}");
        assert!(!state.join(AGENT_TLS_DIR).exists(), "{case}");
        assert!(!audit_log_path_for(master).exists(), "{case}");
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn each_refusal_writes_nothing_and_has_its_exit_code() {
        let api_on = format!("enabled = true\ntoken_hash = \"{TOKEN_HASH}\"\n");
        let primary = format!(
            "{}\n[cluster]\nenabled = true\nrole = \"primary\"\ntoken_hash = \"{TOKEN_HASH}\"\n",
            with_api(&format!("{api_on}{AT_THE_PAIR}"))
        );
        let nodes_pair = nodes_pair();
        let nodes_host = format!(
            "{}\n[node]\ncontrol_listen = \"127.0.0.1:8053\"\n",
            with_api(&nodes_pair)
        );
        let wildcard_listen = with_api(AT_THE_PAIR)
            .replace("listen = \"127.0.0.1:8053\"", "listen = \"0.0.0.0:8053\"");
        let move_first = format!("{CLUSTER_NODES}; {MOVE_NODES_PORT}");
        let cases: [(&str, String, &[&str], &str, i32); 8] = [
            (
                "an operator certificate",
                with_api("tls_cert = \"/etc/ssl/own.crt\"\ntls_key = \"/etc/ssl/own.key\"\n"),
                &[],
                OPERATOR_CERTIFICATE,
                FAILURE,
            ),
            ("a legacy primary", primary, &[], API_PINNED, FAILURE),
            (
                "a primary that never moved",
                v1_primary(&nodes_pair, None),
                &[],
                API_PINNED,
                FAILURE,
            ),
            ("a Nodes host", nodes_host, &[], &move_first, FAILURE),
            (
                "a wildcard listen",
                wildcard_listen,
                &[],
                "pass --san",
                FAILURE,
            ),
            (
                "a wildcard --san",
                MASTER.into(),
                &["*.example"],
                "wildcard",
                FAILURE,
            ),
            (
                "a --san that is no name",
                MASTER.into(),
                &["bad name"],
                "neither",
                FAILURE,
            ),
            (
                "a config that does not load",
                "schema_version = [".into(),
                &[],
                "nothing written",
                CONFIG,
            ),
        ];
        for (case, body, values, expected, code) in cases {
            let tree = tree(&body);
            let before = read(&tree.master);
            let error = regenerate(&tree.master, NOW, &sans(values)).unwrap_err();
            assert!(format!("{error:#}").contains(expected), "{case}: {error:#}");
            assert_eq!(exit_code(error), code, "{case}");
            assert_nothing_written(&tree.master, &before, &tree.state, case);
        }

        // `[api]` in an include file: only the master is edited.
        let tree = tree(
            &MASTER
                .replace(
                    "schema_version = 5\n",
                    "schema_version = 5\nincludes = [\"api\\u0007.toml\"]\n",
                )
                .replace(
                    "# Agents connect here.\n[api]\nlisten = \"127.0.0.1:8053\"\n\
                     rate_limit_per_minute = 120\n",
                    "",
                ),
        );
        let api = "[api]\nlisten = \"127.0.0.1:8053\"\n";
        let include = tree.master.with_file_name("api\u{7}.toml");
        std::fs::write(&include, api).unwrap();
        let before = read(&tree.master);
        assert!(!before.contains("[api]"), "{before}");
        let error = regenerate(&tree.master, NOW, &[]).unwrap_err();
        assert!(
            format!("{error:#}")
                .contains("api\u{fffd}.toml; `warden agent cert` edits only the master"),
            "{error:#}"
        );
        assert_eq!(exit_code(error), CONFIG);
        assert_nothing_written(&tree.master, &before, &tree.state, "an include");
        assert_eq!(read(&include), api);
    }

    /// `[api]` lines of a host whose REST API is on and serves the pair
    /// cluster setup wrote: setup points `tls_cert` at the node's own pair.
    #[cfg(feature = "cluster")]
    pub(crate) fn nodes_pair() -> String {
        format!(
            "enabled = true\ntoken_hash = \"{TOKEN_HASH}\"\n\
             tls_cert = \"/etc/purge-warden/nodes-1.crt\"\n\
             tls_key = \"/etc/purge-warden/nodes-1.key\"\n"
        )
    }

    /// A primary that never moved its nodes off the API listener: they pin
    /// its certificate, so `regenerate` refuses with [`API_PINNED`] itself.
    #[cfg(feature = "cluster")]
    #[test]
    fn regenerate_itself_refuses_the_shared_primary_that_never_moved() {
        let tree = tree(&v1_primary(&nodes_pair(), None));
        let before = read(&tree.master);
        let error = regenerate(&tree.master, NOW, &[]).unwrap_err();
        assert_eq!(format!("{error:#}"), API_PINNED);
        assert_eq!(exit_code(error), FAILURE);
        assert_nothing_written(&tree.master, &before, &tree.state, "never moved");
    }

    /// `MASTER` as a primary with membership, `api` added to `[api]`, and
    /// the Nodes endpoint an Edit saves.
    #[cfg(feature = "cluster")]
    pub(crate) fn v1_primary(api: &str, control_listen: Option<&str>) -> String {
        let node = "00000000-0000-4000-8000-000000000001";
        let listen = control_listen
            .map(|listen| format!("control_listen = \"{listen}\"\n"))
            .unwrap_or_default();
        format!(
            "{}\n[node]\nid = \"{node}\"\n{listen}\n[cluster]\nenabled = true\n\
             role = \"primary\"\nmembership_version = 1\n\
             cluster_id = \"00000000-0000-4000-8000-000000000002\"\n\
             primary_node_id = \"{node}\"\nprimary_cert_fingerprint = \"{}\"\n",
            with_api(api),
            "ab".repeat(32)
        )
    }

    /// `tree` with Nodes listeners on `endpoint` and `previous`.
    #[cfg(feature = "cluster")]
    fn seed_nodes(tree: &Tree, endpoint: &str, previous: Option<&str>) {
        let guard = crate::config::write_lock::acquire_for_migration(&tree.master).unwrap();
        crate::cluster::node_control::seed_served_endpoints(
            &guard,
            endpoint.parse().unwrap(),
            previous.map(|endpoint| endpoint.parse().unwrap()),
        )
        .unwrap();
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn a_primary_gets_a_new_certificate_once_its_nodes_left_the_api_socket() {
        const MOVED: &str = "127.0.0.1:8443";
        let api_on = format!("enabled = true\n{AT_THE_PAIR}");
        let moved = tree(&v1_primary(&api_on, Some(MOVED)));
        seed_nodes(&moved, MOVED, None);
        let done = regenerate(&moved.master, NOW, &[]).unwrap();
        assert_eq!(done.cert, moved.state.join(AGENT_TLS_DIR).join("agent.crt"));

        // No Nodes state and no roster: nothing shares the socket, nobody
        // pins the certificate, and nothing is made.
        let no_state = tree(&v1_primary(&api_on, Some(MOVED)));
        regenerate(&no_state.master, NOW, &[]).unwrap();
        assert!(!no_state.state.join(".warden-node-control").exists());
        assert!(!no_state.state.join(".warden-node-membership").exists());

        // No listener, no nodes: the endpoint has no socket to share.
        let api_off = tree(&v1_primary(AT_THE_PAIR, Some("127.0.0.1:8053")));
        seed_nodes(&api_off, "127.0.0.1:8053", None);
        regenerate(&api_off.master, NOW, &[]).unwrap();

        // Peers still reach an old or current endpoint on the API socket.
        for (case, endpoint, previous) in [
            ("a move", MOVED, Some("127.0.0.1:8053")),
            ("a wildcard", MOVED, Some("0.0.0.0:8053")),
            ("a saved move not served yet", "127.0.0.1:8053", None),
        ] {
            let shared = tree(&v1_primary(&api_on, Some(MOVED)));
            seed_nodes(&shared, endpoint, previous);
            let before = read(&shared.master);
            let error = regenerate(&shared.master, NOW, &[]).unwrap_err();
            let text = format!("{error:#}");
            assert!(text.contains(CLUSTER_NODES), "{case}: {text}");
            assert!(
                text.contains("Nodes tab, Edit this node, new port"),
                "{case}: {text}"
            );
            assert!(text.contains("run the command again"), "{case}: {text}");
            assert_eq!(exit_code(error), FAILURE, "{case}");
            assert_nothing_written(&shared.master, &before, &shared.state, case);
        }
    }

    /// Who pins the certificate is unknown, so nothing moves.
    #[cfg(feature = "cluster")]
    #[test]
    fn a_nodes_state_that_does_not_read_refuses_and_writes_nothing() {
        let api_on = format!("enabled = true\n{AT_THE_PAIR}");
        for (store, file) in [
            (".warden-node-control", "state.json"),
            (".warden-node-membership", "roster.json"),
        ] {
            let tree = tree(&v1_primary(&api_on, Some("127.0.0.1:8443")));
            {
                let guard = crate::config::write_lock::acquire_for_migration(&tree.master).unwrap();
                crate::cluster::store::PrivateStore::open(&guard, store)
                    .unwrap()
                    .write(file, b"{")
                    .unwrap();
            }
            let before = read(&tree.master);
            let error = regenerate(&tree.master, NOW, &[]).unwrap_err();
            assert!(
                format!("{error:#}").contains(NODES_STATE_UNREADABLE),
                "{store}: {error:#}"
            );
            assert_eq!(exit_code(error), FAILURE, "{store}");
            assert_nothing_written(&tree.master, &before, &tree.state, store);
        }
    }

    /// `tree` with a member enrolled at `when` through the API, which no
    /// Nodes operation added. Returns its node id.
    #[cfg(feature = "cluster")]
    fn enroll_member(tree: &Tree, when: u64) -> String {
        use crate::cluster::membership::{random_id, MembershipStore, SecretString};

        let guard = crate::config::write_lock::acquire_for_migration(&tree.master).unwrap();
        let mut roster = MembershipStore::initialize(
            &guard,
            "00000000-0000-4000-8000-000000000002",
            "00000000-0000-4000-8000-000000000001",
            &"ab".repeat(32),
        )
        .unwrap();
        let invite = roster.invite(when).unwrap();
        let id = random_id();
        let credential = SecretString(crate::auth::token::generate_token().0);
        roster
            .enroll(&invite.secret, &id, "Office", &credential, when)
            .unwrap();
        id
    }

    /// A member invited after a move pins the API certificate until it is a
    /// Nodes peer, and whether or not the API is on now.
    #[cfg(feature = "cluster")]
    #[test]
    fn a_member_outside_the_nodes_peers_refuses_and_writes_nothing() {
        use crate::cluster::membership::{now, PENDING_TTL};
        use crate::cluster::node_control::{seed_peer, NodePeerState};

        const MOVED: &str = "127.0.0.1:8443";
        let api_on = format!("enabled = true\n{AT_THE_PAIR}");
        let today = now().unwrap();
        for (case, api, peer) in [
            ("an invited member", api_on.as_str(), None),
            ("the API off", AT_THE_PAIR, None),
            (
                "a detached peer",
                api_on.as_str(),
                Some(NodePeerState::Detached),
            ),
        ] {
            let tree = tree(&v1_primary(api, Some(MOVED)));
            let id = enroll_member(&tree, today);
            if let Some(state) = peer {
                let guard = crate::config::write_lock::acquire_for_migration(&tree.master).unwrap();
                seed_peer(&guard, &id, state).unwrap();
            }
            let before = read(&tree.master);
            let error = regenerate(&tree.master, NOW, &[]).unwrap_err();
            assert!(
                format!("{error:#}").contains(API_PINNED),
                "{case}: {error:#}"
            );
            assert_eq!(exit_code(error), FAILURE, "{case}");
            assert_nothing_written(&tree.master, &before, &tree.state, case);
        }

        let managed = tree(&v1_primary(&api_on, Some(MOVED)));
        let id = enroll_member(&managed, today);
        {
            let guard = crate::config::write_lock::acquire_for_migration(&managed.master).unwrap();
            seed_peer(&guard, &id, NodePeerState::Active).unwrap();
        }
        regenerate(&managed.master, NOW, &[]).unwrap();

        // An admission that expired never finished, so nothing pins.
        let expired = tree(&v1_primary(&api_on, Some(MOVED)));
        enroll_member(&expired, today - PENDING_TTL - 1);
        regenerate(&expired.master, NOW, &[]).unwrap();
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn a_nodes_operation_in_flight_refuses_and_writes_nothing() {
        const MOVED: &str = "127.0.0.1:8443";
        let tree = tree(&v1_primary(
            &format!("enabled = true\n{AT_THE_PAIR}"),
            Some(MOVED),
        ));
        seed_nodes(&tree, MOVED, None);
        {
            let guard = crate::config::write_lock::acquire_for_migration(&tree.master).unwrap();
            crate::cluster::node_control::seed_prepared_operation(&guard).unwrap();
        }
        let before = read(&tree.master);
        let error = regenerate(&tree.master, NOW, &[]).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains(NODES_OPERATION), "{text}");
        assert!(text.contains("NodeOperationPending"), "{text}");
        assert_eq!(exit_code(error), FAILURE);
        assert_nothing_written(&tree.master, &before, &tree.state, "an operation");
    }

    /// Cluster setup pointed `[api]` at its own pair and Edit kept it. Past
    /// the refusals nothing pins that pair, so a run replaces it as a first
    /// run does, on a listener that already serves HTTPS.
    #[cfg(feature = "cluster")]
    #[test]
    fn a_moved_primary_replaces_the_node_pair_and_keeps_its_files() {
        const MOVED: &str = "127.0.0.1:8443";
        let pair = |cert: &str, key: &str| {
            format!("enabled = true\ntls_cert = \"{cert}\"\ntls_key = \"{key}\"\n")
        };
        let moved_primary = |api: &str| {
            let tree = tree(&v1_primary(api, Some(MOVED)));
            seed_nodes(&tree, MOVED, None);
            tree
        };
        let moved = moved_primary(&pair("{ROOT}/nodes-1.crt", "{ROOT}/nodes-1.key"));
        let old = moved.master.with_file_name("nodes-1.crt");
        std::fs::write(&old, "old certificate").unwrap();
        let done = regenerate(&moved.master, NOW, &[]).unwrap();
        assert_eq!(done.cert, moved.state.join(AGENT_TLS_DIR).join("agent.crt"));
        assert!(!read(&moved.master).contains("nodes-1"));
        assert_eq!(read(&old), "old certificate");
        let text = summary(&done);
        assert!(text.contains("Set [api] tls_cert and tls_key"), "{text}");
        assert!(text.contains("WARDEN_TLS_SHA256"), "{text}");
        assert!(!text.contains("WARDEN_URL"), "{text}");
        assert!(!text.contains("plain HTTP"), "{text}");

        for (case, api) in [
            (
                "two stems",
                pair("{ROOT}/nodes-1.crt", "{ROOT}/nodes-2.key"),
            ),
            ("another name", pair("{ROOT}/own.crt", "{ROOT}/own.key")),
            (
                "outside the root",
                pair("{ROOT}/own/nodes-1.crt", "{ROOT}/own/nodes-1.key"),
            ),
        ] {
            let operator = moved_primary(&api);
            let before = read(&operator.master);
            let error = regenerate(&operator.master, NOW, &[]).unwrap_err();
            assert!(
                format!("{error:#}").contains(OPERATOR_CERTIFICATE),
                "{case}: {error:#}"
            );
            assert_nothing_written(&operator.master, &before, &operator.state, case);
        }
    }

    /// The result is checked again just before it is written; a refusal
    /// there writes nothing either.
    #[cfg(feature = "cluster")]
    #[test]
    fn a_first_run_the_validator_refuses_exits_2_and_writes_nothing() {
        use crate::config::write_lock::{with_test_hook, TestEvent};

        let tree = tree(&MASTER.replace(
            "schema_version = 5\n",
            "schema_version = 5\nincludes = [\"extra.toml\"]\n",
        ));
        let extra = tree.master.with_file_name("extra.toml");
        std::fs::write(&extra, "").unwrap();
        let before = read(&tree.master);
        // The include breaks between the load and the check, as an edit by
        // hand would.
        let broken = extra.clone();
        let error = with_test_hook(
            move |event| {
                if event == TestEvent::BeforeOverlay {
                    std::fs::write(&broken, "not = [toml").unwrap();
                }
            },
            || regenerate(&tree.master, NOW, &[]),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("nothing written"),
            "{error:#}"
        );
        assert_eq!(exit_code(error), CONFIG);
        assert_nothing_written(&tree.master, &before, &tree.state, "a validator refusal");
    }

    #[cfg(not(feature = "cluster"))]
    #[test]
    fn this_build_refuses_before_it_reads_the_config() {
        let tree = tree("schema_version = [");
        let error = regenerate(&tree.master, NOW, &[]).unwrap_err();
        assert_eq!(error.to_string(), agent_tls::NO_GENERATOR);
        assert_eq!(exit_code(error), crate::cli::exit_codes::FAILURE);
        assert_nothing_written(
            &tree.master,
            "schema_version = [",
            &tree.state,
            "this build",
        );
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn the_first_run_writes_the_two_keys_and_a_later_one_only_the_pair() {
        let tree = tree(MASTER);
        let first = regenerate(&tree.master, NOW, &[]).unwrap();
        let (cert, key) = (
            tree.state.join(AGENT_TLS_DIR).join("agent.crt"),
            tree.state.join(AGENT_TLS_DIR).join("agent.key"),
        );
        assert_eq!(first.cert, cert);
        assert_eq!(
            first.configured_in,
            Some(std::fs::canonicalize(&tree.master).unwrap())
        );
        assert!(first.was_plain);
        assert_eq!(
            first.leaf.ip_addresses,
            ["127.0.0.1".parse::<IpAddr>().unwrap()]
        );

        let text = read(&tree.master);
        for line in MASTER.lines() {
            assert!(text.contains(line), "lost {line:?} in:\n{text}");
        }
        let mut written: toml::Table = toml::from_str(&text).unwrap();
        let api = written["api"].as_table_mut().unwrap();
        let path = |path: &Path| Some(toml::Value::String(path.to_str().unwrap().into()));
        assert_eq!(api.remove("tls_cert"), path(&cert));
        assert_eq!(api.remove("tls_key"), path(&key));
        assert_eq!(written, toml::from_str::<toml::Table>(MASTER).unwrap());

        let loaded = loader::load_current_config(&tree.master, NOW).unwrap();
        assert_eq!(
            agent_tls::describe(&loaded.config.api, NOW).unwrap(),
            Some(first.leaf.clone())
        );
        let record = crate::cli::commands::audit_emit::last_record(&tree.master);
        assert_eq!(record.action.as_deref(), Some("agent.cert.regenerate"));
        assert_eq!(record.scope.as_deref(), Some("api"));
        assert_eq!(record.target_id.as_deref(), Some("tls_cert,tls_key"));
        assert_eq!(
            record.files,
            [tree.master.canonicalize().unwrap().display().to_string()]
        );
        assert_eq!(record.fields_before, None);
        assert_eq!(record.fields_after.as_ref(), Some(&first.leaf.sha256_hex));

        // A later run writes only the pair, and records both fingerprints.
        let again = regenerate(&tree.master, NOW, &sans(&["Warden.Example"])).unwrap();
        assert_eq!(again.configured_in, None);
        assert_ne!(again.leaf.sha256_hex, first.leaf.sha256_hex);
        assert_eq!(again.leaf.dns_names, ["warden.example"]);
        assert_eq!(read(&tree.master), text);
        let record = crate::cli::commands::audit_emit::last_record(&tree.master);
        assert_eq!(record.action.as_deref(), Some("agent.cert.regenerate"));
        assert_eq!(record.target_id.as_deref(), Some("agent-tls"));
        assert_eq!(record.files, [cert.display().to_string()]);
        assert_eq!(record.pre_hash.as_ref(), Some(&first.leaf.sha256_hex));
        assert_eq!(record.post_hash.as_ref(), Some(&again.leaf.sha256_hex));
        let log = read(&audit_log_path_for(&tree.master));
        assert!(!log.contains("PRIVATE KEY"), "{log}");
    }

    /// The records in the audit log at `log` of runs that failed.
    #[cfg(feature = "cluster")]
    fn failed_runs(log: &Path) -> Vec<AuditRecord> {
        crate::config::audit::tail(log, 100)
            .unwrap()
            .into_iter()
            .map(|(line, record)| record.unwrap_or_else(|e| panic!("{line}: {e}")))
            .filter(|record| record.result == AuditResult::Rejected)
            .collect()
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn a_run_that_fails_after_it_changed_disk_leaves_one_error_record() {
        // A later run renames the new key, then cannot rename the certificate.
        let later = tree(MASTER);
        let log = audit_log_path_for(&later.master);
        regenerate(&later.master, NOW, &[]).unwrap();
        let staged = later.state.join(AGENT_TLS_DIR).join(".agent.crt.new");
        agent_tls::BETWEEN_RENAMES.set(Some(Box::new(move || {
            std::fs::remove_file(&staged).unwrap()
        })));
        let error = regenerate(&later.master, NOW, &[]).unwrap_err();
        assert!(error.to_string().contains("no longer match"), "{error:#}");
        let failed = failed_runs(&log);
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!(failed[0].action.as_deref(), Some("agent.cert.regenerate"));
        assert_eq!(failed[0].target_id.as_deref(), Some("agent-tls"));
        let cert = later.state.join(AGENT_TLS_DIR).join("agent.crt");
        assert_eq!(failed[0].files, [cert.display().to_string()]);
        assert_eq!(failed[0].errors, [format!("{error:#}")]);
        let text = read(&log);
        assert!(
            !text.contains("agent.key") && !text.contains("PRIVATE KEY"),
            "{text}"
        );

        // A run renames both, then cannot sync the directory. No hook can
        // make that fsync fail, so the error `promote` returns is made here.
        let unsynced = tree(MASTER);
        let log = audit_log_path_for(&unsynced.master);
        let cert = unsynced.state.join(AGENT_TLS_DIR).join("agent.crt");
        let error = anyhow::Error::from(std::io::Error::other("fsync failed"))
            .context(agent_tls::PAIR_NOT_SYNCED);
        let guard = crate::config::write_lock::acquire_for_write(&unsynced.master).unwrap();
        record_renamed_pair(&guard, &cert, &error);
        drop(guard);
        let failed = failed_runs(&log);
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!(failed[0].target_id.as_deref(), Some("agent-tls"));
        assert_eq!(failed[0].files, [cert.display().to_string()]);
        assert_eq!(failed[0].errors, [format!("{error:#}")]);

        // A first run writes the pair, then cannot write the config.
        let first = tree(MASTER);
        let log = audit_log_path_for(&first.master);
        let master = first.master.clone();
        let replacement = master.with_file_name("replacement.toml");
        let error = crate::config::write_lock::with_test_hook(
            move |event| {
                if event == crate::config::write_lock::TestEvent::BeforePromotion {
                    std::fs::write(&replacement, MASTER).unwrap();
                    std::fs::rename(&replacement, &master).unwrap();
                }
            },
            || regenerate(&first.master, NOW, &[]).unwrap_err(),
        );
        let failed = failed_runs(&log);
        assert_eq!(failed.len(), 1, "{error:#}: {failed:?}");
        let written = std::fs::read(first.state.join(AGENT_TLS_DIR).join("agent.crt")).unwrap();
        assert_eq!(
            failed[0].fields_after,
            Some(crate::api::tls_pair::fingerprint_pem(&written).unwrap())
        );
        assert_eq!(failed[0].fields_before, None);
        assert_eq!(failed[0].target_id.as_deref(), Some("tls_cert,tls_key"));
        assert_eq!(failed[0].post_hash, None);
        assert_eq!(failed[0].errors, [format!("{error:#}")]);
        let text = read(&log);
        assert!(
            !text.contains("agent.key") && !text.contains("PRIVATE KEY"),
            "{text}"
        );
    }

    /// The archive's member names.
    #[cfg(feature = "cluster")]
    fn archive_listing(archive: &Path) -> String {
        let output = std::process::Command::new("tar")
            .arg("-tzf")
            .arg(archive)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn a_backup_never_carries_the_key() {
        use crate::cli::commands::config::backup::create_backup;

        // Installed layout: the pair lives in the state directory, outside
        // the tree a backup archives.
        let tree = tree(MASTER);
        regenerate(&tree.master, NOW, &[]).unwrap();
        let out = tempfile::tempdir().unwrap();
        let listing = archive_listing(
            &create_backup(&tree.master, Some(out.path()))
                .unwrap()
                .archive,
        );
        assert!(listing.contains("config.toml"), "{listing}");
        assert!(!listing.contains("agent"), "{listing}");

        // Self-contained layout, which a legacy install with its config in
        // /var/lib/purge-warden shares: the pair sits in the config root,
        // beside the unattended token file the installer writes. Both names
        // are reserved, so neither is a member.
        let root = tempfile::tempdir().unwrap();
        let master = root.path().join("config.toml");
        std::fs::write(&master, MASTER).unwrap();
        regenerate(&master, NOW, &[]).unwrap();
        let env_file = root.path().join(".warden-agent-env-STAMP");
        std::fs::write(&env_file, "not a real token\n").unwrap();
        assert!(root.path().join(AGENT_TLS_DIR).join("agent.key").is_file());
        let out = tempfile::tempdir().unwrap();
        let listing = archive_listing(&create_backup(&master, Some(out.path())).unwrap().archive);
        assert!(listing.contains("config.toml"), "{listing}");
        assert!(!listing.contains("agent"), "{listing}");

        // A state directory inside the config root, reached through the
        // path an installed host uses: the walk of that subdirectory skips
        // the pair too.
        let base = tempfile::tempdir().unwrap();
        let etc = base.path().join("etc/purge-warden");
        let inside = etc.join("state");
        let state = base.path().join("var/lib/purge-warden");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(base.path().join("var/lib")).unwrap();
        std::os::unix::fs::symlink(&inside, &state).unwrap();
        let _mapping = state_dir::map_for_test(&etc, &state);
        let master = etc.join("config.toml");
        std::fs::write(&master, MASTER).unwrap();
        regenerate(&master, NOW, &[]).unwrap();
        assert!(inside.join(AGENT_TLS_DIR).join("agent.key").is_file());
        let out = tempfile::tempdir().unwrap();
        let listing = archive_listing(&create_backup(&master, Some(out.path())).unwrap().archive);
        assert!(listing.contains("config.toml"), "{listing}");
        assert!(!listing.contains("agent"), "{listing}");
    }

    /// The bytes and mode of every entry of the pair directory.
    #[cfg(feature = "cluster")]
    fn pair_snapshot(directory: &Path) -> Vec<(PathBuf, Vec<u8>, u32)> {
        use std::os::unix::fs::PermissionsExt;

        let mut paths = vec![directory.to_path_buf()];
        paths.extend(["agent.crt", "agent.key"].map(|name| directory.join(name)));
        paths
            .into_iter()
            .map(|path| {
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
                let bytes = if path.is_file() {
                    std::fs::read(&path).unwrap()
                } else {
                    Vec::new()
                };
                (path, bytes, mode)
            })
            .collect()
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn a_restore_leaves_the_agent_pair_in_place() {
        use crate::cli::commands::config::backup::create_backup;
        use crate::cli::commands::config::{restore_archive, RestoreOutcome};

        let root = tempfile::tempdir().unwrap();
        let master = root.path().join("config.toml");
        std::fs::write(&master, MASTER).unwrap();
        regenerate(&master, NOW, &[]).unwrap();
        let env_file = root.path().join(".warden-agent-env-STAMP");
        std::fs::write(&env_file, "not a real token\n").unwrap();
        let out = tempfile::tempdir().unwrap();
        let archive = create_backup(&master, Some(out.path())).unwrap().archive;
        // A later pair than the archive's: the restore must not touch it.
        regenerate(&master, NOW, &[]).unwrap();
        let before = pair_snapshot(&root.path().join(AGENT_TLS_DIR));

        // The live config drifted since the backup, so the restore has work.
        let archived = read(&master);
        assert!(
            archived.contains("rate_limit_per_minute = 120"),
            "{archived}"
        );
        std::fs::write(
            &master,
            archived.replace("rate_limit_per_minute = 120", "rate_limit_per_minute = 60"),
        )
        .unwrap();
        let outcome = restore_archive(&master, &archive).unwrap();
        assert!(
            matches!(outcome, RestoreOutcome::Restored { changed: true, .. }),
            "{outcome:?}"
        );
        assert_eq!(read(&master), archived);
        assert_eq!(pair_snapshot(&root.path().join(AGENT_TLS_DIR)), before);
        assert_eq!(read(&env_file), "not a real token\n");
    }
}

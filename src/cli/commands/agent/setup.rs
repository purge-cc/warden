//! `warden agent enable` and `warden agent disable`.
//!
//! `enable` turns agent access on in one write of the master's `[api]`, the
//! way `warden credential` writes: claim the config tree, load it, refuse
//! anything the run cannot finish, then set `mcp_enabled`, `listen`,
//! `allow_from`, the generated pair when one is needed, and one new
//! credential; validate, promote, record. It never touches `api.enabled`.
//! `disable` sets `mcp_enabled = false` and keeps the credentials and the
//! pair. Neither prints: the CLI and the TUI show what they return, then
//! reload.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::Context;
use sha2::{Digest, Sha256};
use time::{Date, OffsetDateTime};
use toml_edit::{DocumentMut, Item};

use super::cert::{record_renamed_pair, refuse_cluster_nodes, sans_for, shown};
use super::firewall;
use crate::api::agent_tls::{self, Leaf};
use crate::api::listener::same_socket;
use crate::cli::commands::audit_emit::{current_uid, persist_cli_mutation_audit};
use crate::cli::commands::credential::{
    self, credentials_mut, dial_address, env_block, load_for_edit, master_doc, push_entry, raw_str,
    Applied, Pushed, DATA_LEAVES,
};
use crate::cli::commands::pid::{pid_file_state, PidFileState};
use crate::cli::commands::target::{
    commit_prevalidated_single_write, prepare_raw_validated_single_locked, ConfigCommitDisposition,
    ConfigCommitFailure, PreparedValidatedSingleWrite,
};
use crate::cli::commands::toml_write::table_mut;
use crate::config::audit::{AuditEvent, AuditRecord, AuditResult};
use crate::config::cidr::Cidr;
use crate::config::loader::{self, LoadedConfig};
use crate::config::schema::{ClusterRole, ConfigV1};
use crate::config::settings::ApiConfig;
use crate::config::state_dir;
use crate::config::write_lock::{
    self, acquire_for_write_with_store, ConfigWriteLock, AGENT_ENV_PREFIX,
};
use crate::mcp::credential::{Credential, Level};
use crate::mcp::status::public_range;
use crate::tui::text::terminal_safe;

/// The npm package of the bridge agents run.
pub(crate) const MCP_PACKAGE: &str = "@purgecc/warden-mcp";

/// The bridge release the setup output pins: an exact version, so `npx`
/// runs the package this Warden was released with, never a newer one.
pub(crate) const MCP_PACKAGE_VERSION: &str = "0.1.0";

/// The first line of the client part of the setup output.
pub(crate) const CLIENT_HEAD: &str =
    "Add Warden to Claude Code on the client machine (Node.js 22 or later):";

/// Under [`CLIENT_HEAD`] when the URL is plain HTTP on loopback.
pub(crate) const LOOPBACK_ONLY: [&str; 2] = [
    "Plain HTTP on loopback: only a Claude Code on this host reaches it.",
    "Run it as a user with no sudo here.",
];

/// The first client route: the Claude Code plugin, in a shell or a session.
pub(crate) const PLUGIN_STEPS: [&str; 6] = [
    "1. With the Claude Code plugin, in a shell:",
    "  claude plugin marketplace add purge-cc/warden-mcp",
    "  claude plugin install warden-mcp@purgecc",
    "   or in a Claude Code session:",
    "  /plugin marketplace add purge-cc/warden-mcp",
    "  /plugin install warden-mcp@purgecc",
];

/// How the plugin gets the three values of the block, never on a command
/// line.
pub(crate) const PLUGIN_VALUES: [&str; 6] = [
    "In a session, the install asks for the three values of the .env block and masks the token.",
    "After a shell install, enter them in a session with /plugin, or in the shell: run",
    "  cat | claude plugin configure warden-mcp@purgecc --values-stdin",
    "then paste one JSON object whose keys warden_url, warden_token and warden_tls_sha256 hold the values of WARDEN_URL, WARDEN_TOKEN and WARDEN_TLS_SHA256, and press Enter and Ctrl-D. With an http URL the block has no WARDEN_TLS_SHA256: leave the fingerprint empty.",
    "Never pass the token with --config, even when the install suggests it:",
    "a command line stays in the shell history.",
];

/// The second client route: `npx` and the `.env` file.
pub(crate) const NPX_HEAD: &str = "2. Or with npx and the .env file:";

/// How to save a printed block on the client machine; the TUI shows the
/// same steps.
pub(crate) const SAVE_STEPS: [&str; 6] = [
    "Save this block on the client machine as ~/.config/warden-mcp/.env, readable by you only: run",
    "  install -d -m 700 ~/.config/warden-mcp",
    "  (umask 077; cat > ~/.config/warden-mcp/.env)",
    "then paste the block, press Enter and Ctrl-D, and run",
    "  chmod 600 ~/.config/warden-mcp/.env",
    "since a file that existed keeps its mode.",
];

/// In place of [`SAVE_STEPS`] when this run printed no block.
pub(crate) const NPX_SAVED: &str = "Put the .env block on the client machine as ~/.config/warden-mcp/.env, readable by you only (chmod 600).";

/// Over the install line.
pub(crate) const NPX_THEN: &str = "Then add the bridge to Claude Code:";

/// The last client paragraph: how the operator sees the bridge connect.
pub(crate) const CHECK: [&str; 2] = [
    "To check, run claude mcp list: it shows warden, or plugin:warden-mcp:warden",
    "with the plugin, as Connected.",
];

const RTF_UP: u32 = 0x1;
const RTF_GATEWAY: u32 = 0x2;
pub(super) const RTF_REJECT: u32 = 0x200;

/// What `warden agent enable` asks for.
pub(crate) struct EnableRequest {
    pub(crate) listen: SocketAddr,
    /// Names for a generated certificate, beside a specific listen address.
    pub(crate) sans: Vec<String>,
    /// `None` keeps the configured list, or detects one.
    pub(crate) allow_from: Option<Vec<String>>,
    /// The operator confirmed a loopback listen.
    pub(crate) loopback: bool,
    pub(crate) name: String,
    /// `None`: read-only for a new credential. A credential of this name
    /// that exists is kept, and a level given must match it.
    pub(crate) level: Option<Level>,
    /// `None`: no query-log rows for a new credential.
    pub(crate) logs: Option<bool>,
    /// `None` applies the level's default expiry, `Some(None)` means never.
    pub(crate) expires: Option<Option<Date>>,
    /// Where the `.env` block goes instead of the output.
    pub(crate) env_file: Option<PathBuf>,
    /// The daemon's PID file: a daemon that holds its lock serves
    /// `[api] listen`.
    pub(crate) pid_file: PathBuf,
}

/// What `enable` did. It can hold a secret, so it has no Debug and no Clone.
pub(crate) struct Enabled {
    /// False when the config said all of it already: nothing was written,
    /// and no reload is needed.
    pub(crate) changed: bool,
    /// `[api]` as the run left it.
    api: ApiConfig,
    /// The fingerprint agents pin; `None` on plain HTTP.
    pin: Option<String>,
    grant: Grant,
    /// For stderr: [`render`] leaves them out.
    pub(crate) warnings: Vec<String>,
    /// The firewall part [`render`] prints, a line each.
    pub(crate) firewall: Vec<String>,
}

impl Enabled {
    /// The `.env` block of a new credential that [`render`] prints, the
    /// secret in it: not set when the block went to a file or the credential
    /// was kept.
    pub(crate) fn secret_block(&self) -> Option<&str> {
        match &self.grant {
            Grant::New { block, .. } => block.as_deref(),
            Grant::Kept(_) => None,
        }
    }

    /// The level of the credential this run created, if it created one.
    pub(crate) fn new_level(&self) -> Option<Level> {
        match &self.grant {
            Grant::New { credential, .. } => Some(credential.level),
            Grant::Kept(_) => None,
        }
    }
}

enum Grant {
    /// A new credential, with its `.env` block, or the file that holds it.
    New {
        credential: Credential,
        block: Option<String>,
        env_file: Option<PathBuf>,
    },
    /// The credential of this name existed: no secret was issued.
    Kept(Credential),
}

/// A config commit that may have landed with a new credential: `warning`
/// says how to tell whether its secret is live, and the `.env` file, when
/// there is one, stays. It names no secret.
#[derive(Debug)]
pub(crate) struct UncertainCommit {
    pub(crate) warning: String,
    failure: ConfigCommitFailure,
}

impl std::fmt::Display for UncertainCommit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.failure, f)
    }
}

impl std::error::Error for UncertainCommit {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.failure)
    }
}

/// Turn agent access on for `request`. Every refusal comes before any
/// write. A config that does not load, `[api]` in an include file, or a
/// result the validator refuses comes back as
/// [`CandidateInvalid`](crate::cli::commands::target::CandidateInvalid), so
/// the verb exits 2. A commit that may have landed with a new credential
/// comes back as [`UncertainCommit`].
pub(crate) fn enable(
    config_path: &Path,
    request: &EnableRequest,
    now: OffsetDateTime,
) -> anyhow::Result<Enabled> {
    let (mut enabled, shared) = enable_locked(config_path, request, now)?;
    // Read once the lock is gone: a slow firewall-cmd holds up no other write.
    enabled.firewall = firewall::enable_lines(
        firewall::host(),
        enabled.api.listen,
        &enabled.api.allow_from,
        shared,
        &request.name,
    );
    Ok(enabled)
}

/// [`enable`] under the config lock, and what else the agent listener
/// serves.
fn enable_locked(
    config_path: &Path,
    request: &EnableRequest,
    now: OffsetDateTime,
) -> anyhow::Result<(Enabled, firewall::Shared)> {
    // One lock for the run, so nothing moves an endpoint or a credential
    // between the checks and the write.
    let lock = acquire_for_write_with_store(config_path)?;
    let guard = lock.write_guard();
    let (loaded, raw, mut doc) = load(guard, config_path, now)?;
    let config = &loaded.config;
    let api = &config.api;
    let listen = request.listen;
    let shared = firewall::Shared::of(config, listen);
    refuse(config, request)?;
    let kept_credential = existing_credential(api, request, now)?;
    let root = &guard.identity().root;
    probe(config, listen, &request.pid_file, root)?;
    // A kept credential gets no secret, so its run writes no file.
    let env_dir = match (&request.env_file, &kept_credential) {
        (Some(path), None) => Some(EnvDir::open(path, root)?),
        _ => None,
    };
    let mut warnings = Vec::new();
    if let (Some(kept), Some(expires)) = (&kept_credential, request.expires) {
        let day = expires.map_or_else(|| "never".to_owned(), credential::day);
        warnings.push(format!(
            "--expires applies only to a new credential; `warden credential replace {name} \
             --expires {day}` gives {name} a new secret with that expiry",
            name = kept.name
        ));
    }
    if let (Some(_), Some(path)) = (&kept_credential, &request.env_file) {
        warnings.push(format!(
            "--env-file applies only to a new credential; nothing was written to {}",
            shown(path)
        ));
    }
    let allow_from = match &request.allow_from {
        Some(list) => {
            warnings.extend(
                list.iter()
                    .filter(|entry| public_range(entry))
                    .map(|entry| {
                        format!(
                    "--allow-from entry {entry} is a public range: hosts outside the local \
                     network can reach /mcp"
                )
                    }),
            );
            list.clone()
        }
        None if !api.allow_from.is_empty() => api.allow_from.clone(),
        None if is_loopback(listen) => Vec::new(),
        None => vec![detected_subnet(listen)?],
    };
    let mut candidate = ApiConfig {
        mcp_enabled: true,
        listen,
        allow_from,
        ..api.clone()
    };
    // Agent access refuses a key others can read, which the REST API alone
    // allowed, so a kept pair is read the way the reload will read it.
    let kept = agent_tls::describe(&candidate, now).map_err(|error| {
        anyhow::anyhow!(
            "{}",
            terminal_safe(&format!(
                "the configured certificate cannot serve agent access: {error:#}; nothing written"
            ))
        )
    })?;
    let (cert, key) = agent_tls::pair_paths(root);
    let sans = if kept.is_none() && !is_loopback(listen) {
        if !cfg!(feature = "cluster") {
            anyhow::bail!(agent_tls::NO_GENERATOR);
        }
        refuse_cluster_nodes(&lock, config)?;
        let sans = sans_for(&request.sans, listen)?;
        candidate.tls_cert = Some(cert.clone());
        candidate.tls_key = Some(key.clone());
        Some(sans)
    } else {
        None
    };
    warnings.extend(
        kept.as_ref()
            .and_then(|leaf| unnamed_listen(leaf, &candidate, &cert)),
    );
    let changed = !api.mcp_enabled
        || api.listen != listen
        || api.allow_from != candidate.allow_from
        || sans.is_some()
        || kept_credential.is_none();
    let kept_credential = match (changed, kept_credential) {
        (false, Some(credential)) => {
            return Ok((
                Enabled {
                    changed,
                    pin: kept.map(|leaf| leaf.sha256_hex),
                    api: candidate,
                    grant: Grant::Kept(credential),
                    warnings,
                    firewall: Vec::new(),
                },
                shared,
            ))
        }
        (_, kept_credential) => kept_credential,
    };

    let (mut before, mut after) = (Vec::new(), Vec::new());
    let section = table_mut(&mut doc, "api")?;
    if !api.mcp_enabled {
        set(section, "mcp_enabled", true.into());
        before.push("mcp_enabled=false".to_owned());
        after.push("mcp_enabled=true".to_owned());
    }
    if api.listen != listen {
        set(section, "listen", listen.to_string().into());
        before.push(format!("listen={}", api.listen));
        after.push(format!("listen={listen}"));
    }
    if api.allow_from != candidate.allow_from {
        let list = toml_edit::Array::from_iter(candidate.allow_from.iter());
        set(section, "allow_from", list.into());
        before.push(format!("allow_from={:?}", api.allow_from));
        after.push(format!("allow_from={:?}", candidate.allow_from));
    }
    if sans.is_some() {
        for (name, path) in [("tls_cert", &cert), ("tls_key", &key)] {
            let value = path
                .to_str()
                .with_context(|| format!("{} is not UTF-8, so TOML cannot hold it", shown(path)))?;
            set(section, name, value.into());
            after.push(format!("{name}={value}"));
        }
    }
    let pushed = match &kept_credential {
        Some(_) => None,
        None => {
            let pushed = push_entry(
                api,
                credentials_mut(&mut doc)?,
                now,
                &request.name,
                request.level.unwrap_or(Level::ReadOnly),
                request.logs.unwrap_or(false),
                request.expires,
            )?;
            after.push(pushed.summary.clone());
            Some(pushed)
        }
    };
    let target = pushed.as_ref().map_or_else(
        || "mcp_enabled".to_owned(),
        |pushed| pushed.secret.id.clone(),
    );
    let content = doc.to_string();
    let (pre_hash, post_hash) = (
        hex::encode(Sha256::digest(&raw)),
        hex::encode(Sha256::digest(&content)),
    );
    let prepared = prepare_raw_validated_single_locked(guard, config_path, config_path, content)?;

    // The first write, after the validator: from here every early return
    // drops the file, which removes it.
    let mut env_file = match (env_dir, &pushed) {
        (Some(dir), Some(_)) => Some(EnvFile::create(dir)?),
        _ => None,
    };
    let generated = match &sans {
        Some(sans) => Some(
            agent_tls::generate(guard, sans, now)
                .inspect_err(|error| record_renamed_pair(guard, &cert, error))?
                .0,
        ),
        None => None,
    };
    let pin = generated
        .as_ref()
        .or(kept.as_ref())
        .map(|leaf| leaf.sha256_hex.clone());
    let block = pushed
        .as_ref()
        .map(|pushed| env_block(&candidate, &pushed.secret.token, pin.as_deref()));
    let written = match (env_file.as_mut(), &block) {
        (Some(file), Some(block)) => file.write(block),
        _ => Ok(()),
    };
    let mut uncertain = false;
    let committed = written.and_then(|()| {
        commit(prepared).map_err(|failure| -> anyhow::Error {
            uncertain = failure.disposition() == ConfigCommitDisposition::Uncertain;
            match (uncertain, env_file.take(), &pushed) {
                // The secret may be live: the file is the only copy.
                (true, Some(file), Some(pushed)) => {
                    let (name, id, path) = (&request.name, &pushed.secret.id, shown(&file.keep()));
                    UncertainCommit {
                        warning: format!(
                            "the config write is uncertain; the .env block for credential {name} \
                             (id {id}) stays in {path}. Run `warden credential list`: if {name} \
                             with id {id} is absent, delete {path}; if present, the file is the \
                             agent's .env."
                        ),
                        failure,
                    }
                    .into()
                }
                // The block is never printed on an error, so replace is the
                // way to a secret that may be live.
                (true, None, Some(_)) => UncertainCommit {
                    warning: format!(
                        "the config write is uncertain; if `warden credential list` shows {0}, \
                         run `warden credential replace {0}` to get its secret",
                        request.name
                    ),
                    failure,
                }
                .into(),
                _ => failure.into(),
            }
        })
    });
    let master = guard.canonical_master().to_path_buf();
    drop(lock);
    if let Some(leaf) = &generated {
        after.push(format!("tls_sha256={}", leaf.sha256_hex));
    }
    // A failed write is recorded only when something may be on disk anyway:
    // the new pair, or a config the commit cannot vouch for.
    if committed.is_ok() || generated.is_some() || uncertain {
        persist_cli_mutation_audit(&master, || {
            let record = match &committed {
                Ok(()) => {
                    audit_record("agent.enable", AuditResult::Ok).with_post_hash(Some(post_hash))
                }
                Err(error) => audit_record("agent.enable", AuditResult::Rejected)
                    .with_errors([format!("{error:#}")]),
            }
            .with_target_id(target)
            .with_files([&master])
            .with_pre_hash(Some(pre_hash))
            .with_fields_after(after.join(" "));
            if before.is_empty() {
                record
            } else {
                record.with_fields_before(before.join(" "))
            }
        });
    }
    committed?;
    let grant = match (pushed, kept_credential) {
        (Some(Pushed { credential, .. }), _) => {
            let env_file = env_file.map(EnvFile::keep);
            Grant::New {
                credential,
                block: if env_file.is_some() { None } else { block },
                env_file,
            }
        }
        (None, kept) => Grant::Kept(kept.context("no credential was issued or kept")?),
    };
    Ok((
        Enabled {
            changed,
            api: candidate,
            pin,
            grant,
            warnings,
            firewall: Vec::new(),
        },
        shared,
    ))
}

/// Turn agent access off, keeping the credentials and the pair. False when
/// it is off already, and nothing is written.
pub(crate) fn disable(config_path: &Path, now: OffsetDateTime) -> anyhow::Result<bool> {
    let lock = acquire_for_write_with_store(config_path)?;
    let guard = lock.write_guard();
    let (loaded, raw, mut doc) = load(guard, config_path, now)?;
    if !loaded.config.api.mcp_enabled {
        return Ok(false);
    }
    set(table_mut(&mut doc, "api")?, "mcp_enabled", false.into());
    let content = doc.to_string();
    let (pre_hash, post_hash) = (
        hex::encode(Sha256::digest(&raw)),
        hex::encode(Sha256::digest(&content)),
    );
    let prepared = prepare_raw_validated_single_locked(guard, config_path, config_path, content)?;
    commit_prevalidated_single_write(prepared)?;
    let master = guard.canonical_master().to_path_buf();
    drop(lock);
    persist_cli_mutation_audit(&master, || {
        audit_record("agent.disable", AuditResult::Ok)
            .with_target_id("mcp_enabled")
            .with_files([&master])
            .with_pre_hash(Some(pre_hash))
            .with_post_hash(Some(post_hash))
            .with_fields_before("mcp_enabled=true")
            .with_fields_after("mcp_enabled=false")
    });
    Ok(true)
}

/// What `warden agent enable` prints before the reload.
pub(crate) fn render(enabled: &Enabled) -> String {
    let api = &enabled.api;
    // The scheme rule of the `.env` block.
    let https = api.tls_cert.is_some() || !is_loopback(api.listen);
    let url = format!(
        "{}://{}/mcp",
        if https { "https" } else { "http" },
        dial_address(api.listen)
    );
    let mut out = if enabled.changed {
        format!("Agent access: {url}\n")
    } else {
        format!("Agent access is already set up at {url}; nothing written.\n")
    };
    if let Some(pin) = &enabled.pin {
        out.push_str(&format!("Certificate fingerprint agents pin: {pin}\n"));
    }
    if api.allow_from.is_empty() {
        out.push_str("Only loopback sources reach /mcp: [api] allow_from is empty.\n");
    } else {
        out.push_str(&format!(
            "Only these sources reach /mcp: {}.\n",
            api.allow_from.join(", ")
        ));
        if !admits_loopback(&api.allow_from) {
            out.push_str(
                "Loopback is not among them; add 127.0.0.1/32 to [api] allow_from to admit an \
                 agent on this host.\n",
            );
        }
    }
    match &enabled.grant {
        Grant::Kept(kept) => out.push_str(&format!(
            "Kept credential {}. No new secret was issued: use the .env block saved when it was \
             created, or run `warden credential replace {}` for a new one.\n",
            credential::describe(kept),
            kept.name
        )),
        Grant::New {
            credential,
            block,
            env_file,
        } => {
            out.push_str(&format!(
                "Created credential {}.\n",
                credential::describe(credential)
            ));
            if let Some(path) = env_file {
                out.push_str(&format!(
                    "Wrote the .env block to {} (mode 0600)\n",
                    shown(path)
                ));
            } else if let Some(block) = block {
                out.push_str(
                    "\nThe secret is shown only now: a lost secret is replaced, never shown \
                     again.\n\n",
                );
                out.push_str(block);
            }
        }
    }
    let mut head = vec![CLIENT_HEAD.to_owned()];
    if !https {
        head.extend(LOOPBACK_ONLY.map(String::from));
    }
    push_block(&mut out, &head);
    push_block(&mut out, &PLUGIN_STEPS.map(String::from));
    push_block(&mut out, &PLUGIN_VALUES.map(String::from));
    // The save steps follow a printed block; else the block is elsewhere.
    let saved: &[&str] = if enabled.secret_block().is_some() {
        &SAVE_STEPS
    } else {
        &[NPX_SAVED]
    };
    let mut npx: Vec<String> = [NPX_HEAD]
        .iter()
        .chain(saved)
        .chain([&NPX_THEN])
        .map(|line| (*line).to_owned())
        .collect();
    npx.push(format!("  {}", install_line()));
    push_block(&mut out, &npx);
    push_block(&mut out, &CHECK.map(String::from));
    push_block(&mut out, &enabled.firewall);
    push_block(&mut out, &[DATA_LEAVES.to_owned()]);
    out
}

/// `lines` after exactly one blank line, whatever the text before them ends
/// with; nothing when there are none.
fn push_block(out: &mut String, lines: &[String]) {
    if lines.is_empty() {
        return;
    }
    out.truncate(out.trim_end_matches('\n').len());
    out.push_str("\n\n");
    for line in lines {
        out.push_str(line);
        out.push('\n');
    }
}

/// The warning after a reload that is not known to serve `/mcp` (part of
/// the daemon left off, no daemon, or a refusal), when this run issued a
/// secret that agents send over plain HTTP: until `/mcp` is served, a
/// program that takes the port would receive it. With TLS the agent pins
/// the certificate, so no other listener gets the token.
pub(crate) fn unserved_warning(enabled: &Enabled, applied: &Applied) -> Option<String> {
    unserved_after(unserved_risk(enabled), applied)
}

/// The warning [`unserved_warning`] gives, worked out before the reload, so
/// a caller can drop [`Enabled`] and its secret first: set when this run
/// issued a secret that agents send over plain HTTP.
pub(crate) fn unserved_risk(enabled: &Enabled) -> Option<String> {
    let Grant::New { credential, .. } = &enabled.grant else {
        return None;
    };
    let plain = enabled.api.tls_cert.is_none() && is_loopback(enabled.api.listen);
    plain.then(|| {
        format!(
            "agent access is not served yet; give the secret to an agent only once `warden \
             status` shows it served, else run `warden credential replace {}`",
            credential.name
        )
    })
}

/// [`unserved_risk`] once the reload is known: a reload that serves `/mcp`
/// clears it.
pub(crate) fn unserved_after(risk: Option<String>, applied: &Applied) -> Option<String> {
    risk.filter(|_| !matches!(applied, Applied::Sent(None)))
}

/// The firewall part of `disable`, read from the config as it is now:
/// nothing when it does not load. `written`: this run turned agent access
/// off, so a reload follows; else it was off already.
pub(crate) fn firewall_close(
    config_path: &Path,
    now: OffsetDateTime,
    written: bool,
) -> Vec<String> {
    loader::load_current_config(config_path, now)
        .map(|loaded| {
            let api = &loaded.config.api;
            let shared = firewall::Shared::of(&loaded.config, api.listen);
            firewall::disable_lines(
                firewall::host(),
                api.listen,
                &api.allow_from,
                shared,
                written,
            )
        })
        .unwrap_or_default()
}

/// Whether the config holds a credential `name`, read without the lock, so
/// the CLI asks about `--logs` only when a run may issue one. `enable`
/// checks again under the lock.
pub(crate) fn has_credential(config_path: &Path, name: &str, now: OffsetDateTime) -> bool {
    loader::load_current_config(config_path, now).is_ok_and(|loaded| {
        loaded
            .config
            .api
            .credentials
            .iter()
            .any(|entry| raw_str(entry, "name") == Some(name))
    })
}

/// `--allow-from`: comma-separated, each entry trimmed, none empty. The
/// validator checks each one at the write.
pub(crate) fn split_allow_from(value: &str) -> anyhow::Result<Vec<String>> {
    value
        .split(',')
        .map(|entry| {
            let entry = entry.trim();
            anyhow::ensure!(
                !entry.is_empty(),
                "--allow-from {value:?} has an empty entry"
            );
            Ok(entry.to_owned())
        })
        .collect()
}

/// The pinned client line.
pub(crate) fn install_line() -> String {
    format!("claude mcp add --scope user warden -- npx -y {MCP_PACKAGE}@{MCP_PACKAGE_VERSION}")
}

/// Load the tree under the lock, with `[api]` in the master, the only file
/// these verbs edit, and the master's text and document.
fn load(
    guard: &ConfigWriteLock,
    config_path: &Path,
    now: OffsetDateTime,
) -> anyhow::Result<(LoadedConfig, String, DocumentMut)> {
    let loaded = load_for_edit(guard, config_path, now, |errs| {
        format!(
            "{} — nothing written",
            credential::cannot_load(config_path, errs)
        )
    })?;
    let (raw, doc) = master_doc(guard, config_path, &loaded, "`warden agent` edits")?;
    Ok((loaded, raw, doc))
}

/// Set `key`, keeping the comment beside an old value.
fn set(table: &mut toml_edit::Table, key: &str, value: toml_edit::Value) {
    match table.get_mut(key).and_then(Item::as_value_mut) {
        Some(old) => {
            let decor = old.decor().clone();
            *old = value;
            *old.decor_mut() = decor;
        }
        None => {
            table.insert(key, Item::Value(value));
        }
    }
}

fn audit_record(action: &'static str, result: AuditResult) -> AuditRecord {
    AuditRecord::new(AuditEvent::CliMutation, result)
        .with_uid(current_uid())
        .with_action(action)
        .with_scope("api")
}

fn is_loopback(listen: SocketAddr) -> bool {
    listen.ip().to_canonical().is_loopback()
}

/// The refusals that need no probe of the host.
fn refuse(config: &ConfigV1, request: &EnableRequest) -> anyhow::Result<()> {
    let listen = request.listen;
    let port = listen.port();
    anyhow::ensure!(
        port != 0 && port != 53,
        "--listen {listen}: port {port} is refused; pick a port from 1024 to 65535, such as 8053"
    );
    anyhow::ensure!(
        port != config.server.listen.port(),
        "--listen {listen}: port {port} is the DNS port of [server] listen; pick another, such \
         as 8053"
    );
    // With the REST API on, --listen must be its listener (below), which enable
    // never moves: a Nodes endpoint on that port is not in the way.
    if let Some(control) = config.node.control_listen.filter(|_| !config.api.enabled) {
        anyhow::ensure!(
            port != control.port(),
            "--listen {listen}: port {port} is the port of [node] control_listen; pick another \
             port"
        );
    }
    anyhow::ensure!(
        request.loopback || !is_loopback(listen),
        "--listen {listen} is a loopback address, which only this host reaches; pass --loopback \
         for an agent on this host, or give an address of this host on the LAN"
    );
    let api = &config.api;
    // The REST API and the cluster transport share the listener: moving it
    // would move them too.
    anyhow::ensure!(
        !api.enabled || api.listen == listen,
        "the REST API listens on {0}, and agent access shares its listener; pass --listen {0}",
        api.listen
    );
    if request.level.is_some_and(Level::writes)
        && config.cluster.enabled
        && config.cluster.role == ClusterRole::Secondary
    {
        let primary = config
            .cluster
            .peer
            .as_deref()
            .map_or_else(String::new, |peer| format!(" at {}", terminal_safe(peer)));
        anyhow::bail!(
            "this node is a cluster secondary, where agent access is read-only: pass --level \
             read-only, or create the credential on the primary{primary}"
        );
    }
    Ok(())
}

/// The credential named in `request`, if one exists. Enable keeps it as it
/// is, so an access flag given that differs from it is refused.
fn existing_credential(
    api: &ApiConfig,
    request: &EnableRequest,
    now: OffsetDateTime,
) -> anyhow::Result<Option<Credential>> {
    let name = request.name.as_str();
    if !api
        .credentials
        .iter()
        .any(|entry| raw_str(entry, "name") == Some(name))
    {
        return Ok(None);
    }
    let (credentials, issues) = crate::mcp::credential::parse_entries(&api.credentials, now);
    let Some(kept) = credentials.into_iter().find(|kept| kept.name == name) else {
        let issue = issues
            .iter()
            .find(|issue| issue.name.as_deref() == Some(name))
            .map_or_else(String::new, |issue| format!(": {issue}"));
        anyhow::bail!("credential {name} exists but cannot be used{issue}");
    };
    let mut differs = Vec::new();
    let level = request.level.filter(|level| *level != kept.level);
    if let Some(level) = level {
        differs.push(format!("--level {}", level.as_str()));
    }
    if let Some(logs) = request.logs.filter(|logs| *logs != kept.logs) {
        differs.push(format!("--logs {}", if logs { "yes" } else { "no" }));
    }
    if differs.is_empty() {
        return Ok(Some(kept));
    }
    let level_only = match level {
        Some(level) if differs.len() == 1 => {
            format!(
                "; `warden credential level {name} {}` changes its level",
                level.as_str()
            )
        }
        _ => String::new(),
    };
    anyhow::bail!(
        "credential {} exists, and enable keeps it as it is, so {} cannot apply: pass --name \
         OTHER for a new credential, or run `warden credential revoke {name}` and then this \
         command again{level_only}",
        credential::describe(&kept),
        differs.join(" and ")
    )
}

/// Bind `listen` once, so an address that cannot serve is refused before
/// any write. A running daemon holds the configured listener: that socket
/// is not probed once the daemon is seen to own it, and one that overlaps
/// it is probed only for its address. `root` is the config tree's root.
fn probe(
    config: &ConfigV1,
    listen: SocketAddr,
    pid_file: &Path,
    root: &Path,
) -> anyhow::Result<()> {
    let api = &config.api;
    // The PID file, not the control socket: a connection from another user
    // leaves a refusal in the daemon's audit log.
    let state = pid_file_state(pid_file);
    let daemons = (api.enabled || api.mcp_enabled) && same_socket(api.listen, listen);
    let held = daemons && state == PidFileState::Locked;
    let canonical = |address: SocketAddr| (address.ip().to_canonical(), address.port());
    let probe = if !held {
        listen
    } else if canonical(api.listen) == canonical(listen) {
        // A lock alone is no proof: another user may have taken the port
        // while the daemon restarted, and an agent would send it the token.
        if trusted_uids(root).is_some_and(|trusted| daemon_listens(listen, &trusted)) {
            return Ok(());
        }
        listen
    } else {
        SocketAddr::new(listen.ip(), 0)
    };
    std::net::TcpListener::bind(probe)
        .map(drop)
        .map_err(|error| {
            let refusal = bind_refusal(listen, &error);
            // A PID file that is there but cannot be probed hides the daemon.
            let hidden = daemons
                && state == PidFileState::Unknown
                && !matches!(pid_file.try_exists(), Ok(false));
            if error.kind() == ErrorKind::AddrInUse && hidden {
                anyhow::anyhow!(
                "{refusal}. The PID file {} cannot be read as this user, so a daemon that holds \
                 the port looks like another program; run the command as root or as the \
                 daemon's user",
                shown(pid_file)
            )
            } else {
                refusal
            }
        })
}

/// The uids a daemon's listener may have: root, and the owner of the
/// config's state directory, which the daemon writes. The PID in the PID
/// file proves nothing: its writer may hold the lock. `None` when the
/// directory cannot be read.
fn trusted_uids(root: &Path) -> Option<Vec<u32>> {
    #[cfg(test)]
    if let Some(uid) = tests::TRUSTED_UID.take() {
        return Some(vec![uid]);
    }
    let owner = std::fs::metadata(state_dir::for_config_parent(root))
        .ok()?
        .uid();
    Some(vec![0, owner])
}

/// True when a trusted uid owns every socket that listens at exactly
/// `listen`, and there is one. False when a table cannot be read.
fn daemon_listens(listen: SocketAddr, trusted: &[u32]) -> bool {
    let mut tables = String::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        match std::fs::read_to_string(path) {
            Ok(table) => tables.extend([table.as_str(), "\n"]),
            // A kernel without IPv6 has no table, and no IPv6 socket.
            Err(error) if error.kind() == ErrorKind::NotFound && path.ends_with('6') => {}
            Err(_) => return false,
        }
    }
    served_by(&tables, listen, trusted)
}

/// Whether lines of `/proc/net/tcp` or `tcp6` list a socket that listens
/// at `listen` (an IPv4-mapped address counts as IPv4), each owned by a
/// `trusted` uid.
fn served_by(table: &str, listen: SocketAddr, trusted: &[u32]) -> bool {
    let listen = SocketAddr::new(listen.ip().to_canonical(), listen.port());
    let mut owners = table
        .lines()
        .filter_map(listener)
        .filter(|(address, _)| *address == listen)
        .map(|(_, owner)| owner)
        .peekable();
    owners.peek().is_some() && owners.all(|owner| trusted.contains(&owner))
}

/// A LISTEN (`0A`) line of `/proc/net/tcp` or `tcp6`: its address and the
/// uid that owns it. The address is [`proc_word`]s; the port is plain hex.
fn listener(line: &str) -> Option<(SocketAddr, u32)> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    (*fields.get(3)? == "0A").then_some(())?;
    let (address, port) = fields.get(1)?.split_once(':')?;
    let word = |index: usize| proc_word(address.get(index * 8..index * 8 + 8)?);
    let ip = match address.len() {
        8 => IpAddr::from(word(0)?),
        32 => {
            let mut octets = [0; 16];
            for (index, chunk) in octets.chunks_exact_mut(4).enumerate() {
                chunk.copy_from_slice(&word(index)?);
            }
            IpAddr::from(octets)
        }
        _ => return None,
    };
    let port = u16::from_str_radix(port, 16).ok()?;
    Some((
        SocketAddr::new(ip.to_canonical(), port),
        fields.get(7)?.parse().ok()?,
    ))
}

/// Four address bytes from a `/proc/net` hex word: the kernel prints the
/// word as a number in its own byte order, so the native bytes are the
/// address bytes in network order.
fn proc_word(hex: &str) -> Option<[u8; 4]> {
    Some(u32::from_str_radix(hex, 16).ok()?.to_ne_bytes())
}

fn bind_refusal(listen: SocketAddr, error: &std::io::Error) -> anyhow::Error {
    match error.kind() {
        ErrorKind::AddrInUse => {
            anyhow::anyhow!("{listen} is in use by another program; pick another port")
        }
        ErrorKind::AddrNotAvailable => {
            anyhow::anyhow!("{} is not an address of this host", listen.ip())
        }
        // The daemon may hold the privilege; the user running this does not.
        ErrorKind::PermissionDenied => anyhow::anyhow!(
            "port {} needs a privilege this user lacks; pick a port from 1024 to 65535",
            listen.port()
        ),
        _ => anyhow::anyhow!("cannot listen on {listen}: {error}"),
    }
}

/// The directory of an `--env-file`, opened once: the location rule reads
/// its real path, and the file is created in this same directory later,
/// whatever the path names by then.
struct EnvDir {
    dir: File,
    name: OsString,
    path: PathBuf,
}

impl EnvDir {
    /// Refuse a file in the config tree or the state directory unless its
    /// name is reserved for agent access: backups carry every other file
    /// there, and this one holds a secret.
    fn open(path: &Path, root: &Path) -> anyhow::Result<Self> {
        let cannot = |error: std::io::Error| {
            anyhow::anyhow!("cannot create --env-file {}: {error}", shown(path))
        };
        let name = path
            .file_name()
            .ok_or_else(|| cannot(ErrorKind::InvalidInput.into()))?
            .to_os_string();
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(parent)
            .map_err(cannot)?;
        let real =
            std::fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd())).map_err(cannot)?;
        let inside = [root.to_path_buf(), state_dir::for_config_parent(root)]
            .iter()
            .filter_map(|directory| std::fs::canonicalize(directory).ok())
            .any(|directory| real.starts_with(directory));
        // shortcut: a path-prefix check, so a bind mount of the config or
        // state directory reads as outside; compare st_dev and st_ino along
        // the parents when that layout must be caught.
        let reserved = name.as_bytes().starts_with(AGENT_ENV_PREFIX.as_bytes());
        anyhow::ensure!(
            !inside || reserved,
            "--env-file {}: in the config or state directory the file needs a name that starts \
             with {AGENT_ENV_PREFIX}, which backups skip",
            shown(path)
        );
        Ok(Self {
            dir,
            name,
            path: path.to_path_buf(),
        })
    }
}

/// The `--env-file` of a run that issues a secret: new and private, written
/// before the config commit, and removed unless that commit succeeds or
/// may have.
struct EnvFile {
    dir: EnvDir,
    file: File,
    kept: bool,
}

impl EnvFile {
    fn create(dir: EnvDir) -> anyhow::Result<Self> {
        // O_EXCL with O_NOFOLLOW: no existing file is written, nor one a
        // symlink names.
        let file = write_lock::open_at(
            &dir.dir,
            &dir.name,
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
            0o600,
        )
        .map_err(|error| match error.kind() {
            ErrorKind::AlreadyExists => anyhow::anyhow!(
                "--env-file {} exists; give a new path, since the file receives a secret",
                shown(&dir.path)
            ),
            _ => anyhow::anyhow!("cannot create --env-file {}: {error}", shown(&dir.path)),
        })?;
        let created = Self {
            dir,
            file,
            kept: false,
        };
        // The exact mode, whatever the umask.
        created
            .file
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("cannot create --env-file {}", shown(&created.dir.path)))?;
        Ok(created)
    }

    fn write(&mut self, block: &str) -> anyhow::Result<()> {
        self.file
            .write_all(block.as_bytes())
            .and_then(|()| self.file.sync_all())
            .and_then(|()| self.dir.dir.sync_all())
            .with_context(|| format!("cannot write --env-file {}", shown(&self.dir.path)))
    }

    fn keep(mut self) -> PathBuf {
        self.kept = true;
        self.dir.path.clone()
    }
}

impl Drop for EnvFile {
    fn drop(&mut self) {
        if !self.kept {
            let _ = crate::config::tree_io::unlink_at(&self.dir.dir, &self.dir.name);
        }
    }
}

/// The one config commit of `enable`.
fn commit(prepared: PreparedValidatedSingleWrite<'_>) -> Result<(), ConfigCommitFailure> {
    #[cfg(test)]
    let prepared = match tests::COMMIT_FAULT.take() {
        Some(fault) => return tests::faulty_commit(prepared, fault),
        None => prepared,
    };
    commit_prevalidated_single_write(prepared)
}

/// A warning when the kept certificate does not name the specific address
/// agents now connect to.
fn unnamed_listen(leaf: &Leaf, api: &ApiConfig, generated: &Path) -> Option<String> {
    let ip = api.listen.ip().to_canonical();
    if ip.is_unspecified() || leaf.ip_addresses.contains(&ip) {
        return None;
    }
    Some(if api.tls_cert.as_deref() == Some(generated) {
        format!(
            "the agent certificate does not name {ip}; once the daemon reloads, `warden agent \
             cert regenerate` makes one that does, and every agent then needs its new \
             WARDEN_TLS_SHA256"
        )
    } else {
        format!("your certificate does not name {ip}; replace it with one that does")
    })
}

fn admits_loopback(allow_from: &[String]) -> bool {
    allow_from
        .iter()
        .filter_map(|entry| Cidr::parse(entry).ok())
        .any(|cidr| {
            cidr.contains(IpAddr::V4(Ipv4Addr::LOCALHOST))
                || cidr.contains(IpAddr::V6(Ipv6Addr::LOCALHOST))
        })
}

/// [`local_subnet`] of this host, or the refusal that asks for the list.
fn detected_subnet(listen: SocketAddr) -> anyhow::Result<String> {
    std::fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|table| local_subnet(&table, listen.ip()))
        .with_context(|| {
            format!(
                "found no local subnet for --listen {listen}; pass --allow-from with the ranges \
                 agents connect from"
            )
        })
}

/// One usable IPv4 route: on an interface, not a reject route. The kernel
/// sets `RTF_UP` on every route it lists, so that check is a cheap guard
/// only. Addresses in host order.
pub(super) struct Route<'a> {
    pub(super) iface: &'a str,
    pub(super) destination: u32,
    gateway: u32,
    flags: u32,
    pub(super) metric: u32,
    pub(super) mask: u32,
}

/// A line of `/proc/net/route`: hex fields in the kernel's byte order,
/// metric in decimal.
pub(super) fn route(line: &str) -> Option<Route<'_>> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let hex = |index: usize| Some(u32::from(Ipv4Addr::from(proc_word(fields.get(index)?)?)));
    let iface = *fields.first()?;
    let flags = u32::from_str_radix(fields.get(3)?, 16).ok()?;
    // A blackhole route has no interface: the kernel names it `*`.
    (iface != "*" && flags & RTF_UP != 0 && flags & RTF_REJECT == 0).then_some(())?;
    Some(Route {
        iface,
        destination: hex(1)?,
        gateway: hex(2)?,
        flags,
        metric: fields.get(6)?.parse().ok()?,
        mask: hex(7)?,
    })
}

/// The subnet of `listen` in a `/proc/net/route` table, as a CIDR inside
/// the local blocks. A specific IPv4 address gets the longest link route
/// that holds it; `0.0.0.0` gets the link route of the default route's
/// interface that holds its gateway. A range past the local blocks is no
/// answer: a VPN or internet route must never become the sources `/mcp`
/// admits.
fn local_subnet(table: &str, listen: IpAddr) -> Option<String> {
    // shortcut: IPv4 link routes only, and the longest one on any interface,
    // so a broader link route on another interface can win when the
    // address's own interface has none; read /proc/net/ipv6_route and the
    // interface addresses when detection must be exact.
    let IpAddr::V4(listen) = listen.to_canonical() else {
        return None;
    };
    let routes: Vec<Route> = table.lines().filter_map(route).collect();
    let (iface, address) = if listen.is_unspecified() {
        let default = routes
            .iter()
            .filter(|route| route.destination == 0 && route.mask == 0 && route.gateway != 0)
            .min_by_key(|route| route.metric)?;
        (Some(default.iface), default.gateway)
    } else {
        (None, u32::from(listen))
    };
    let (destination, prefix) = routes
        .iter()
        .filter(|route| route.gateway == 0 && route.flags & RTF_GATEWAY == 0)
        .filter(|route| iface.is_none() || iface == Some(route.iface))
        .filter_map(|route| {
            let prefix = route.mask.leading_ones();
            (prefix > 0
                && route.mask.count_ones() == prefix
                && route.destination & route.mask == route.destination
                && address & route.mask == route.destination)
                .then_some((route.destination, prefix))
        })
        .max_by_key(|(_, prefix)| *prefix)?;
    let cidr = format!("{}/{prefix}", Ipv4Addr::from(destination));
    (!public_range(&cidr)).then_some(cidr)
}

#[cfg(test)]
mod tests {
    use super::super::cert::tests::{assert_nothing_written, exit_code, read, tree, Tree};
    use super::*;
    use crate::cli::commands::audit::audit_log_path_for;
    use crate::cli::exit_codes::{CONFIG, FAILURE};
    use crate::config::write_lock::AGENT_TLS_DIR;
    use std::os::unix::fs::PermissionsExt;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-11-02 12:00 UTC);

    /// A master with comments that every write must keep.
    const MASTER: &str = r#"schema_version = 5

[server]
listen = "127.0.0.1:15353"
default_profile = "default"

# Agents connect here.
[api]
listen = "127.0.0.1:8053" # moved by enable
rate_limit_per_minute = 120

[profiles.default]
display_name = "Default"

[upstream]
servers = ["192.0.2.1:53"]
"#;

    /// `MASTER` with `lines` added to `[api]`.
    fn with_api(lines: &str) -> String {
        MASTER.replace(
            "rate_limit_per_minute = 120\n",
            &format!("rate_limit_per_minute = 120\n{lines}"),
        )
    }

    const TOKEN_HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// A port nothing listens on at `ip` just now.
    fn free(ip: &str) -> SocketAddr {
        std::net::TcpListener::bind((ip.parse::<IpAddr>().unwrap(), 0))
            .unwrap()
            .local_addr()
            .unwrap()
    }

    fn request(listen: SocketAddr) -> EnableRequest {
        EnableRequest {
            listen,
            sans: Vec::new(),
            allow_from: None,
            loopback: false,
            name: "agent".into(),
            level: None,
            logs: None,
            expires: None,
            env_file: None,
            pid_file: PathBuf::from("/nonexistent/warden.pid"),
        }
    }

    /// A confirmed loopback listen on a free port.
    fn on_loopback() -> EnableRequest {
        EnableRequest {
            loopback: true,
            ..request(free("127.0.0.1"))
        }
    }

    /// The error of a refused run, which must have written nothing, and the
    /// exit code `main` ends with.
    fn refused(tree: &Tree, request: &EnableRequest) -> (String, i32) {
        let before = read(&tree.master);
        let error = enable(&tree.master, request, NOW)
            .err()
            .expect("the run is refused");
        let text = format!("{error:#}");
        let code = exit_code(error);
        assert_nothing_written(&tree.master, &before, &tree.state, &text);
        (text, code)
    }

    /// The token of a run that printed its block.
    fn issued_token(enabled: &Enabled) -> String {
        let Grant::New {
            block: Some(block), ..
        } = &enabled.grant
        else {
            panic!("no block was issued");
        };
        block
            .lines()
            .find_map(|line| line.strip_prefix("WARDEN_TOKEN="))
            .expect("the block holds the token")
            .to_owned()
    }

    /// `text` with `token` and its secret part replaced, for a message.
    fn redacted(text: &str, token: &str) -> String {
        text.replace(token, "wmc1_[token]")
            .replace(&token[token.len() - 64..], "[secret]")
    }

    fn assert_no_secret(text: &str, token: &str, case: &str) {
        assert!(!text.contains(token), "{case} holds the token");
        assert!(
            !text.contains(&token[token.len() - 64..]),
            "{case} holds the secret"
        );
    }

    fn written(master: &Path) -> toml::Table {
        toml::from_str(&read(master)).unwrap()
    }

    fn credentials(master: &Path) -> Vec<Credential> {
        let loaded = loader::load_current_config(master, NOW).unwrap();
        crate::mcp::credential::parse_entries(&loaded.config.api.credentials, NOW).0
    }

    fn audit_lines(master: &Path) -> usize {
        std::fs::read_to_string(audit_log_path_for(master)).map_or(0, |log| log.lines().count())
    }

    /// An operator's self-signed pair for 127.0.0.1 in `dir`, its key at
    /// `key_mode`, and the `[api]` lines that point at it.
    fn own_pair(dir: &Path, key_mode: u32) -> String {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(Ipv4Addr::LOCALHOST.into()));
        let pair = rcgen::KeyPair::generate().unwrap();
        let certified = params.self_signed(&pair).unwrap();
        let (cert, key) = (dir.join("own.crt"), dir.join("own.key"));
        std::fs::write(&cert, certified.pem()).unwrap();
        std::fs::write(&key, pair.serialize_pem()).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(key_mode)).unwrap();
        format!(
            "tls_cert = \"{}\"\ntls_key = \"{}\"\n",
            cert.display(),
            key.display()
        )
    }

    #[test]
    fn enable_writes_one_api_change_and_never_api_enabled() {
        let tree = tree(MASTER);
        let request = on_loopback();
        let enabled = enable(&tree.master, &request, NOW).unwrap();
        assert!(enabled.changed);
        let text = read(&tree.master);
        for line in MASTER
            .lines()
            .filter(|line| !line.starts_with("listen = \"127.0.0.1:8053"))
        {
            assert!(text.contains(line), "lost {line:?}");
        }
        assert!(
            text.contains(&format!(
                "listen = \"{}\" # moved by enable",
                request.listen
            )),
            "the listen comment is lost"
        );
        let mut written = written(&tree.master);
        let api = written["api"].as_table_mut().unwrap();
        assert_eq!(api.remove("mcp_enabled"), Some(true.into()));
        assert_eq!(
            api.remove("listen"),
            Some(request.listen.to_string().into())
        );
        let entries = api.remove("credentials").unwrap();
        assert_eq!(entries.as_array().unwrap().len(), 1);
        assert!(!api.contains_key("enabled") && !api.contains_key("allow_from"));
        let mut expected: toml::Table = toml::from_str(MASTER).unwrap();
        expected["api"].as_table_mut().unwrap().remove("listen");
        assert_eq!(written, expected);
        let loaded = credentials(&tree.master);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].level, Level::ReadOnly);
        assert!(!loaded[0].logs);
        assert_eq!(loaded[0].expires, None);

        assert_eq!(audit_lines(&tree.master), 1);
        let record = crate::cli::commands::audit_emit::last_record(&tree.master);
        assert_eq!(record.action.as_deref(), Some("agent.enable"));
        assert_eq!(record.scope.as_deref(), Some("api"));
        assert_eq!(record.target_id.as_deref(), Some(loaded[0].id.as_str()));
        assert!(!tree.state.join(AGENT_TLS_DIR).exists());
    }

    #[test]
    fn enable_gives_a_writing_level_and_logs_read_the_default_expiry() {
        let tree = tree(MASTER);
        let request = EnableRequest {
            level: Some(Level::AskForApproval),
            logs: Some(true),
            ..on_loopback()
        };
        let enabled = enable(&tree.master, &request, NOW).unwrap();
        assert_eq!(enabled.new_level(), Some(Level::AskForApproval));
        let loaded = credentials(&tree.master);
        assert_eq!(loaded[0].level, Level::AskForApproval);
        assert!(loaded[0].logs);
        assert_eq!(
            loaded[0].expires,
            crate::mcp::credential::default_expiry(Level::AskForApproval, true, NOW.date())
        );
        assert!(loaded[0].expires.is_some());
    }

    #[test]
    fn enable_prints_the_allow_from_it_wrote() {
        let (both, lan) = (tree(MASTER), tree(MASTER));
        let request = EnableRequest {
            allow_from: Some(vec!["127.0.0.1/32".into(), "10.9.0.0/16".into()]),
            ..on_loopback()
        };
        let enabled = enable(&both.master, &request, NOW).unwrap();
        assert_eq!(
            written(&both.master)["api"]["allow_from"],
            toml::Value::from(vec!["127.0.0.1/32", "10.9.0.0/16"])
        );
        let token = issued_token(&enabled);
        let text = render(&enabled);
        assert!(
            text.contains("Only these sources reach /mcp: 127.0.0.1/32, 10.9.0.0/16.\n"),
            "{}",
            redacted(&text, &token)
        );
        assert!(!text.contains("Loopback is not among them"));

        // Without a loopback entry the output says so, and how to add one.
        let request = EnableRequest {
            allow_from: Some(vec!["10.9.0.0/16".into()]),
            ..on_loopback()
        };
        let enabled = enable(&lan.master, &request, NOW).unwrap();
        let text = render(&enabled);
        assert!(
            text.contains("Loopback is not among them; add 127.0.0.1/32 to [api] allow_from"),
            "{}",
            redacted(&text, &issued_token(&enabled))
        );
    }

    #[test]
    fn render_gives_the_block_once_then_both_client_routes_and_the_notice_last() {
        let tree = tree(MASTER);
        let enabled = enable(&tree.master, &on_loopback(), NOW).unwrap();
        let token = issued_token(&enabled);
        let text = render(&enabled);
        let shown = redacted(&text, &token);
        assert_eq!(text.matches(&token).count(), 1, "{shown}");
        assert_eq!(text.matches("WARDEN_URL=").count(), 1, "{shown}");
        let install = format!(
            "  claude mcp add --scope user warden -- npx -y @purgecc/warden-mcp@{MCP_PACKAGE_VERSION}"
        );
        // The commands as literals: a wrong constant cannot pass with itself.
        let commands = [
            "  claude plugin marketplace add purge-cc/warden-mcp",
            "  claude plugin install warden-mcp@purgecc",
            "  /plugin marketplace add purge-cc/warden-mcp",
            "  /plugin install warden-mcp@purgecc",
            "  cat | claude plugin configure warden-mcp@purgecc --values-stdin",
            install.as_str(),
        ];
        let lines = [CLIENT_HEAD]
            .iter()
            .chain(&LOOPBACK_ONLY)
            .chain(&PLUGIN_STEPS)
            .chain(&PLUGIN_VALUES)
            .chain([&NPX_HEAD])
            .chain(&SAVE_STEPS)
            .chain([&NPX_THEN])
            .chain(&CHECK)
            .copied()
            .chain(commands);
        for line in lines {
            let count = text.matches(&format!("\n{line}\n")).count();
            assert_eq!(count, 1, "{line:?}: {shown}");
        }
        assert!(text.contains(&format!("\n\n{CLIENT_HEAD}\n")), "{shown}");
        assert!(text.ends_with(&format!("\n\n{DATA_LEAVES}\n")), "{shown}");
        assert!(!text.contains("\n\n\n"), "{shown}");
        // The block, then the plugin route, then npx, the check, the notice.
        let at = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("{needle:?}: {shown}"))
        };
        let order = [
            "WARDEN_TOKEN=",
            CLIENT_HEAD,
            "  claude plugin install warden-mcp@purgecc",
            "  chmod 600 ~/.config/warden-mcp/.env",
            install.as_str(),
            "To check, run claude mcp list",
            DATA_LEAVES,
        ];
        for pair in order.windows(2) {
            assert!(at(pair[0]) < at(pair[1]), "{pair:?}: {shown}");
        }
        // No token on a command line, no ref, no local marketplace; a
        // loopback listen needs no firewall line.
        for absent in [
            "--config warden",
            "purge-cc/warden-mcp#",
            "--marketplace",
            "out/marketplace",
            "firewall",
        ] {
            assert!(!text.contains(absent), "{absent:?}: {shown}");
        }
        assert!(!text.to_lowercase().contains("safer"), "{shown}");
    }

    #[test]
    fn render_without_a_printed_block_gives_both_routes_and_the_short_save_line() {
        let tree = tree(MASTER);
        let out = tempfile::tempdir().unwrap();
        let request = on_loopback();
        let listen = request.listen;
        let to_file = enable(
            &tree.master,
            &EnableRequest {
                env_file: Some(out.path().join("agent.env")),
                ..request
            },
            NOW,
        )
        .unwrap();
        let again = enable(
            &tree.master,
            &EnableRequest {
                listen,
                ..on_loopback()
            },
            NOW,
        )
        .unwrap();
        assert!(!again.changed);
        let kept = Enabled {
            changed: true,
            api: ApiConfig {
                listen: "127.0.0.1:18053".parse().unwrap(),
                ..ApiConfig::default()
            },
            pin: None,
            grant: Grant::Kept(credentials(&tree.master)[0].clone()),
            warnings: Vec::new(),
            firewall: Vec::new(),
        };
        let npx = format!(
            "\n\n{NPX_HEAD}\n{NPX_SAVED}\n{NPX_THEN}\n  {}\n\n",
            install_line()
        );
        for (case, text) in [
            ("env file", render(&to_file)),
            ("no change", render(&again)),
            ("kept", render(&kept)),
        ] {
            assert!(!text.contains("WARDEN_TOKEN="), "{case}: {text}");
            assert_eq!(
                text.matches(&format!("\n\n{CLIENT_HEAD}\n")).count(),
                1,
                "{case}: {text}"
            );
            for line in PLUGIN_STEPS.iter().chain(&PLUGIN_VALUES).chain(&CHECK) {
                let count = text.matches(&format!("\n{line}\n")).count();
                assert_eq!(count, 1, "{case}, {line:?}: {text}");
            }
            assert_eq!(text.matches(&npx).count(), 1, "{case}: {text}");
            assert!(!text.contains(SAVE_STEPS[1]), "{case}: {text}");
            assert!(!text.contains("\n\n\n"), "{case}: {text}");
            assert!(
                text.ends_with(&format!("\n\n{DATA_LEAVES}\n")),
                "{case}: {text}"
            );
        }
    }

    #[test]
    fn the_install_line_pins_an_exact_package_version() {
        let parts: Vec<&str> = MCP_PACKAGE_VERSION.split('.').collect();
        assert_eq!(parts.len(), 3, "{MCP_PACKAGE_VERSION}");
        assert!(parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())));
        assert!(install_line().ends_with(&format!(" npx -y {MCP_PACKAGE}@{MCP_PACKAGE_VERSION}")));
    }

    #[test]
    fn disable_turns_agent_access_off_and_keeps_credentials_and_certificate() {
        let pair = tempfile::tempdir().unwrap();
        let tree = tree(&with_api(&own_pair(pair.path(), 0o600)));
        let pair_files =
            || ["own.crt", "own.key"].map(|name| std::fs::read(pair.path().join(name)).unwrap());
        let files = pair_files();
        enable(&tree.master, &on_loopback(), NOW).unwrap();
        let on = read(&tree.master);
        assert!(disable(&tree.master, NOW).unwrap());
        let off = read(&tree.master);
        assert_eq!(off, on.replace("mcp_enabled = true", "mcp_enabled = false"));
        assert_eq!(credentials(&tree.master).len(), 1);
        assert_eq!(pair_files(), files);
        let record = crate::cli::commands::audit_emit::last_record(&tree.master);
        assert_eq!(record.action.as_deref(), Some("agent.disable"));
        assert_eq!(record.target_id.as_deref(), Some("mcp_enabled"));
        assert_eq!(record.fields_after.as_deref(), Some("mcp_enabled=false"));
    }

    #[test]
    fn a_second_disable_writes_nothing() {
        let (on, off) = (tree(&with_api("mcp_enabled = true\n")), tree(MASTER));
        assert!(disable(&on.master, NOW).unwrap());
        let (text, lines) = (read(&on.master), audit_lines(&on.master));
        assert!(!disable(&on.master, NOW).unwrap());
        assert_eq!(read(&on.master), text);
        assert_eq!(audit_lines(&on.master), lines);
        // Off from the start: nothing at all.
        assert!(!disable(&off.master, NOW).unwrap());
        assert_nothing_written(&off.master, MASTER, &off.state, "already off");
    }

    #[test]
    fn enable_and_disable_each_write_one_cli_mutation_record_without_the_secret() {
        let tree = tree(MASTER);
        let enabled = enable(&tree.master, &on_loopback(), NOW).unwrap();
        let token = issued_token(&enabled);
        assert_eq!(audit_lines(&tree.master), 1);
        assert!(disable(&tree.master, NOW).unwrap());
        assert_eq!(audit_lines(&tree.master), 2);
        let log = read(&audit_log_path_for(&tree.master));
        assert_no_secret(&log, &token, "the audit log");
        let hash = &credentials(&tree.master)[0].hash;
        assert!(!log.contains(hash.as_str()), "the audit log holds the hash");
    }

    #[test]
    fn a_second_enable_changes_nothing_and_says_so() {
        let tree = tree(MASTER);
        let request = on_loopback();
        let token = issued_token(&enable(&tree.master, &request, NOW).unwrap());
        let (text, lines) = (read(&tree.master), audit_lines(&tree.master));
        let again = enable(&tree.master, &request, NOW).unwrap();
        assert!(!again.changed);
        assert_eq!(read(&tree.master), text);
        assert_eq!(audit_lines(&tree.master), lines);
        let output = render(&again);
        assert_no_secret(&output, &token, "the repeat output");
        assert!(!output.contains("WARDEN_TOKEN=") && !output.contains("wmc1_"));
        assert!(output.contains("nothing written"), "{output}");
        let id = &credentials(&tree.master)[0].id;
        assert!(
            output.contains(&format!(
                "Kept credential agent (id {id}): read-only, query-log rows no, expires never. No \
                 new secret was issued: use the .env block saved when it was created, or run \
                 `warden credential replace agent` for a new one.\n"
            )),
            "{}",
            redacted(&output, &token)
        );
    }

    #[test]
    fn a_second_enable_with_a_new_name_adds_only_the_credential() {
        let tree = tree(MASTER);
        let request = on_loopback();
        let first = enable(&tree.master, &request, NOW).unwrap();
        let before = written(&tree.master);
        let second = enable(
            &tree.master,
            &EnableRequest {
                name: "second".into(),
                ..request
            },
            NOW,
        )
        .unwrap();
        assert!(second.changed);
        assert_ne!(issued_token(&first), issued_token(&second));
        let mut after = written(&tree.master);
        let entries = after["api"]["credentials"].as_array().unwrap().clone();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1]["name"].as_str(), Some("second"));
        after["api"].as_table_mut().unwrap()["credentials"] =
            toml::Value::Array(entries[..1].to_vec());
        assert_eq!(after, before);
        let record = crate::cli::commands::audit_emit::last_record(&tree.master);
        assert_eq!(record.fields_before, None);
    }

    #[test]
    fn env_file_is_new_and_0600_and_stdout_has_no_token() {
        let tree = tree(MASTER);
        let out = tempfile::tempdir().unwrap();
        let path = out.path().join("agent.env");
        let enabled = enable(
            &tree.master,
            &EnableRequest {
                env_file: Some(path.clone()),
                ..on_loopback()
            },
            NOW,
        )
        .unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let block = read(&path);
        let token = block
            .lines()
            .find_map(|line| line.strip_prefix("WARDEN_TOKEN="))
            .expect("the file holds the token")
            .to_owned();
        let id = &credentials(&tree.master)[0].id;
        assert!(token.starts_with(&format!("wmc1_{id}_")));
        assert!(block.starts_with("# ~/.config/warden-mcp/.env, mode 0600\nWARDEN_URL=http://"));
        let text = render(&enabled);
        assert_no_secret(&text, &token, "the output");
        assert!(
            !text.contains("WARDEN_TOKEN="),
            "{}",
            redacted(&text, &token)
        );
        assert!(
            text.contains(&format!(
                "Wrote the .env block to {} (mode 0600)\n",
                path.display()
            )),
            "{}",
            redacted(&text, &token)
        );
        assert_no_secret(
            &read(&audit_log_path_for(&tree.master)),
            &token,
            "the audit log",
        );
    }

    #[test]
    fn a_repeat_enable_creates_no_env_file() {
        let tree = tree(MASTER);
        let out = tempfile::tempdir().unwrap();
        let request = EnableRequest {
            env_file: Some(out.path().join("first.env")),
            ..on_loopback()
        };
        enable(&tree.master, &request, NOW).unwrap();
        let second = out.path().join("second.env");
        let again = enable(
            &tree.master,
            &EnableRequest {
                env_file: Some(second.clone()),
                ..request
            },
            NOW,
        )
        .unwrap();
        assert!(!again.changed);
        assert!(!second.exists());
    }

    /// A kept name gets no secret, so its run checks no `--env-file`
    /// location and creates no file.
    #[test]
    fn a_kept_name_writes_no_env_file_wherever_it_points() {
        let tree = tree(MASTER);
        let request = on_loopback();
        enable(&tree.master, &request, NOW).unwrap();
        let before = read(&tree.master);
        for path in [
            PathBuf::from("/nonexistent/dir/agent.env"),
            tree.master.with_file_name("agent.env"),
        ] {
            let again = enable(
                &tree.master,
                &EnableRequest {
                    env_file: Some(path.clone()),
                    listen: request.listen,
                    ..on_loopback()
                },
                NOW,
            )
            .unwrap();
            assert!(!again.changed);
            assert_eq!(
                again.warnings,
                [format!(
                    "--env-file applies only to a new credential; nothing was written to {}",
                    path.display()
                )]
            );
            assert!(!path.exists());
            assert_eq!(read(&tree.master), before);
        }
    }

    /// Only a new secret on plain HTTP waits for a reload that served it.
    #[test]
    fn a_partial_reload_warns_before_a_plain_secret_is_given_out() {
        let tree = tree(MASTER);
        let enabled = enable(&tree.master, &on_loopback(), NOW).unwrap();
        let partial = || Applied::Sent(Some("warning: daemon reloaded. Nodes stay off.".into()));
        for applied in [
            partial(),
            Applied::NotRunning,
            Applied::Failed("refused".into()),
        ] {
            assert_eq!(
                unserved_warning(&enabled, &applied).as_deref(),
                Some(
                    "agent access is not served yet; give the secret to an agent only once \
                     `warden status` shows it served, else run `warden credential replace agent`"
                ),
                "{applied:?}"
            );
        }
        assert!(
            unserved_warning(&enabled, &Applied::Sent(None)).is_none(),
            "served"
        );
        let kept = enable(
            &tree.master,
            &EnableRequest {
                listen: enabled.api.listen,
                ..on_loopback()
            },
            NOW,
        )
        .unwrap();
        assert!(unserved_warning(&kept, &partial()).is_none(), "kept");
        let pinned = Enabled {
            api: ApiConfig {
                tls_cert: Some(PathBuf::from("/etc/purge-warden/agent.pem")),
                ..enabled.api.clone()
            },
            ..enabled
        };
        assert!(unserved_warning(&pinned, &partial()).is_none(), "TLS");
    }

    /// `--expires` for a kept name changes nothing, and the warning says
    /// how to get that expiry.
    #[test]
    fn an_expiry_for_a_kept_name_gets_a_warning() {
        let tree = tree(MASTER);
        let request = on_loopback();
        enable(&tree.master, &request, NOW).unwrap();
        for (expires, day) in [
            (Some(time::macros::date!(2027 - 01 - 31)), "2027-01-31"),
            (None, "never"),
        ] {
            let again = enable(
                &tree.master,
                &EnableRequest {
                    expires: Some(expires),
                    listen: request.listen,
                    ..on_loopback()
                },
                NOW,
            )
            .unwrap();
            assert!(!again.changed);
            assert_eq!(
                again.warnings,
                [format!(
                    "--expires applies only to a new credential; `warden credential replace \
                     agent --expires {day}` gives agent a new secret with that expiry"
                )]
            );
        }
        assert!(enable(
            &tree.master,
            &EnableRequest {
                name: "second".into(),
                expires: Some(None),
                listen: request.listen,
                ..on_loopback()
            },
            NOW,
        )
        .unwrap()
        .warnings
        .is_empty());
    }

    /// A config commit fault for the next `enable` on this thread.
    #[derive(Clone, Copy)]
    pub(super) enum Fault {
        /// The write fails before the rename.
        Untouched,
        /// The rename lands, the directory fsync fails, and the rollback
        /// restores the master.
        Restored,
        /// The rename lands, the directory fsync fails, and so does the
        /// rollback.
        Uncertain,
    }

    thread_local! {
        pub(super) static COMMIT_FAULT: std::cell::Cell<Option<Fault>> =
            const { std::cell::Cell::new(None) };
        /// The only uid the next probe trusts, in place of root and the
        /// state directory's owner.
        pub(super) static TRUSTED_UID: std::cell::Cell<Option<u32>> =
            const { std::cell::Cell::new(None) };
    }

    pub(super) fn faulty_commit(
        prepared: PreparedValidatedSingleWrite<'_>,
        fault: Fault,
    ) -> Result<(), ConfigCommitFailure> {
        use crate::cli::commands::target::commit_prevalidated_single_write_with_ops;
        use crate::config::atomic_write::{
            hardened_atomic_write_at, AtomicWriteAtOpts, AtomicWriteError, AtomicWriteTestFailure,
        };
        commit_prevalidated_single_write_with_ops(
            prepared,
            |target, content| match fault {
                Fault::Untouched => Err(AtomicWriteError::Fsync {
                    path: target.display().to_path_buf(),
                    source: std::io::Error::other("injected failure before the rename"),
                }),
                Fault::Restored | Fault::Uncertain => hardened_atomic_write_at(
                    target,
                    content.as_bytes(),
                    AtomicWriteAtOpts {
                        test_failure: Some(AtomicWriteTestFailure::ParentFsync),
                        ..Default::default()
                    },
                ),
            },
            |target, before| match fault {
                Fault::Restored => hardened_atomic_write_at(
                    &target.rollback_target()?,
                    before.unwrap_or_default().as_bytes(),
                    AtomicWriteAtOpts::default(),
                )
                .map_err(Into::into),
                _ => Err(anyhow::anyhow!("injected rollback failure")),
            },
        )
    }

    /// `enable` with `fault` on its config commit, and the `--env-file`.
    fn enable_with_fault(tree: &Tree, fault: Fault) -> (anyhow::Error, PathBuf, tempfile::TempDir) {
        let out = tempfile::tempdir().unwrap();
        let path = out.path().join("agent.env");
        let request = EnableRequest {
            env_file: Some(path.clone()),
            ..on_loopback()
        };
        COMMIT_FAULT.set(Some(fault));
        let error = enable(&tree.master, &request, NOW)
            .err()
            .expect("the commit fails");
        (error, path, out)
    }

    /// The config is untouched: the file goes, since its secret is in no
    /// config.
    #[test]
    fn an_env_file_is_removed_when_the_config_commit_fails() {
        let tree = tree(MASTER);
        let (error, path, _out) = enable_with_fault(&tree, Fault::Untouched);
        let text = format!("{error:#}");
        assert!(text.contains("config is untouched"), "{text}");
        assert!(error.downcast_ref::<UncertainCommit>().is_none(), "{text}");
        assert!(!path.exists(), "{text}");
        assert_nothing_written(&tree.master, MASTER, &tree.state, &text);
        assert_eq!(exit_code(error), FAILURE);
    }

    /// The rename landed and the rollback restored the master: the secret
    /// is in no config, so the file goes.
    #[test]
    fn an_env_file_is_removed_when_the_config_is_restored() {
        let tree = tree(MASTER);
        let (error, path, _out) = enable_with_fault(&tree, Fault::Restored);
        let text = format!("{error:#}");
        assert!(text.contains("restored the prior config"), "{text}");
        assert!(error.downcast_ref::<UncertainCommit>().is_none(), "{text}");
        assert!(!path.exists(), "{text}");
        assert_nothing_written(&tree.master, MASTER, &tree.state, &text);
        assert_eq!(exit_code(error), FAILURE);
    }

    /// The config may hold the new credential: the file is its only copy,
    /// so it stays, and the warning says how to tell.
    #[test]
    fn an_env_file_is_kept_when_the_config_commit_is_uncertain() {
        let tree = tree(MASTER);
        let (error, path, _out) = enable_with_fault(&tree, Fault::Uncertain);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let token = read(&path)
            .lines()
            .find_map(|line| line.strip_prefix("WARDEN_TOKEN="))
            .expect("the file holds the token")
            .to_owned();
        let text = format!("{error:#}");
        assert_no_secret(&text, &token, "the error");
        assert!(text.contains("config state is uncertain"), "{text}");
        let uncertain = error
            .downcast_ref::<UncertainCommit>()
            .expect("an uncertain commit");
        let warning = &uncertain.warning;
        assert_no_secret(warning, &token, "the warning");
        let id = &credentials(&tree.master)[0].id;
        assert!(token.starts_with(&format!("wmc1_{id}_")));
        assert_eq!(
            *warning,
            format!(
                "the config write is uncertain; the .env block for credential agent (id {id}) \
                 stays in {0}. Run `warden credential list`: if agent with id {id} is absent, \
                 delete {0}; if present, the file is the agent's .env.",
                path.display()
            )
        );
        let record = crate::cli::commands::audit_emit::last_record(&tree.master);
        assert_eq!(record.result, AuditResult::Rejected);
        assert!(
            record
                .errors
                .iter()
                .any(|error| error.contains("uncertain")),
            "{:?}",
            record.errors
        );
        assert_no_secret(
            &read(&audit_log_path_for(&tree.master)),
            &token,
            "the audit log",
        );
        assert_eq!(exit_code(error), FAILURE);
    }

    /// With no `--env-file` the block is not printed on the error, and the
    /// warning names the way to a secret that may be live.
    #[test]
    fn an_uncertain_commit_without_an_env_file_points_to_replace() {
        let tree = tree(MASTER);
        COMMIT_FAULT.set(Some(Fault::Uncertain));
        let error = enable(&tree.master, &on_loopback(), NOW)
            .err()
            .expect("the commit fails");
        let warning = &error
            .downcast_ref::<UncertainCommit>()
            .expect("an uncertain commit")
            .warning;
        assert_eq!(
            *warning,
            "the config write is uncertain; if `warden credential list` shows agent, run \
             `warden credential replace agent` to get its secret"
        );
        let text = format!("{error:#}");
        for shown in [warning.as_str(), &text] {
            assert!(!shown.contains("wmc1_"), "{shown}");
            assert!(
                !shown
                    .split(|c: char| !c.is_ascii_hexdigit())
                    .any(|run| run.len() >= 64),
                "{shown}"
            );
        }
        assert_eq!(exit_code(error), FAILURE);
    }

    #[test]
    fn enable_refuses_port_53() {
        let tree = tree(MASTER);
        for listen in ["127.0.0.1:53", "127.0.0.1:0"] {
            let (text, code) = refused(
                &tree,
                &EnableRequest {
                    loopback: true,
                    ..request(listen.parse().unwrap())
                },
            );
            let port = listen.rsplit(':').next().unwrap();
            assert!(text.contains(&format!("port {port} is refused")), "{text}");
            assert_eq!(code, FAILURE);
        }
    }

    #[test]
    fn enable_refuses_the_dns_port() {
        let tree = tree(MASTER);
        let (text, code) = refused(
            &tree,
            &EnableRequest {
                loopback: true,
                ..request("127.0.0.2:15353".parse().unwrap())
            },
        );
        assert!(text.contains("port 15353 is the DNS port"), "{text}");
        assert_eq!(code, FAILURE);
    }

    #[test]
    fn enable_refuses_a_busy_port() {
        let tree = tree(MASTER);
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (text, code) = refused(
            &tree,
            &EnableRequest {
                loopback: true,
                ..request(taken.local_addr().unwrap())
            },
        );
        assert!(text.contains("in use by another program"), "{text}");
        assert_eq!(code, FAILURE);
    }

    #[test]
    fn enable_refuses_an_address_this_host_does_not_hold() {
        let tree = tree(MASTER);
        let (text, code) = refused(
            &tree,
            &EnableRequest {
                allow_from: Some(vec!["192.0.2.0/24".into()]),
                ..request("192.0.2.1:18053".parse().unwrap())
            },
        );
        assert!(
            text.contains("192.0.2.1 is not an address of this host"),
            "{text}"
        );
        assert_eq!(code, FAILURE);
    }

    #[test]
    fn a_port_the_user_may_not_bind_is_refused_with_the_range() {
        let error = bind_refusal(
            "0.0.0.0:80".parse().unwrap(),
            &std::io::Error::from(ErrorKind::PermissionDenied),
        );
        let text = error.to_string();
        assert!(text.contains("port 80 needs a privilege"), "{text}");
        assert!(text.contains("1024 to 65535"), "{text}");
        assert_eq!(exit_code(error), FAILURE);
    }

    #[test]
    fn enable_refuses_loopback_without_the_flag() {
        let tree = tree(MASTER);
        for listen in [
            free("127.0.0.1"),
            "[::ffff:127.0.0.1]:18053".parse().unwrap(),
        ] {
            let (text, code) = refused(&tree, &request(listen));
            assert!(text.contains("pass --loopback"), "{text}");
            assert_eq!(code, FAILURE);
        }
    }

    #[test]
    fn enable_refuses_a_listen_the_rest_api_uses_elsewhere() {
        let tree = tree(&with_api(&format!(
            "enabled = true\ntoken_hash = \"{TOKEN_HASH}\"\n"
        )));
        let (text, code) = refused(&tree, &on_loopback());
        assert!(
            text.contains("the REST API listens on 127.0.0.1:8053")
                && text.contains("pass --listen 127.0.0.1:8053"),
            "{text}"
        );
        assert_eq!(code, FAILURE);
    }

    #[test]
    fn an_existing_env_file_refuses_before_any_write() {
        let tree = tree(MASTER);
        let out = tempfile::tempdir().unwrap();
        let path = out.path().join("agent.env");
        std::fs::write(&path, "kept\n").unwrap();
        let link = out.path().join("link.env");
        std::os::unix::fs::symlink(out.path().join("absent.env"), &link).unwrap();
        for env_file in [&path, &link] {
            let (text, code) = refused(
                &tree,
                &EnableRequest {
                    env_file: Some(env_file.clone()),
                    ..on_loopback()
                },
            );
            assert!(text.contains("exists; give a new path"), "{text}");
            assert_eq!(code, FAILURE);
        }
        assert_eq!(read(&path), "kept\n");
        assert!(!out.path().join("absent.env").exists());
    }

    #[test]
    fn an_env_file_in_the_config_directory_needs_the_reserved_prefix() {
        let tree = tree(MASTER);
        for path in [
            tree.master.with_file_name("agent.env"),
            tree.state.join("agent.env"),
            // Reserved names, but not env files: one would take the place of
            // the pair directory, the usage directory or the restore marker.
            tree.state.join(AGENT_TLS_DIR),
            tree.state.join(".warden-agent-state"),
            tree.state.join(".warden-agent-restore.json"),
        ] {
            let (text, code) = refused(
                &tree,
                &EnableRequest {
                    env_file: Some(path.clone()),
                    ..on_loopback()
                },
            );
            assert!(text.contains("starts with .warden-agent-env-"), "{text}");
            assert_eq!(code, FAILURE);
            assert!(!path.exists());
        }
        let reserved = tree.state.join(".warden-agent-env-test");
        assert!(crate::config::write_lock::reserved_component(
            reserved.file_name().unwrap()
        ));
        enable(
            &tree.master,
            &EnableRequest {
                env_file: Some(reserved.clone()),
                ..on_loopback()
            },
            NOW,
        )
        .unwrap();
        assert!(reserved.exists());
    }

    /// A secondary whose policy comes from its primary.
    fn secondary() -> Tree {
        let tree = tree(&format!(
            "schema_version = 5\nincludes = [\"cluster.d/*.toml\"]\n\n[server]\n\
             listen = \"127.0.0.1:15353\"\ndefault_profile = \"default\"\n\n[api]\n\
             token_hash = \"\"\n\n[cluster]\nenabled = true\nrole = \"secondary\"\n\
             peer = \"https://192.0.2.10:8053\"\ntoken_hash = \"{TOKEN_HASH}\"\n"
        ));
        let dropin = tree.master.with_file_name("cluster.d");
        std::fs::create_dir_all(&dropin).unwrap();
        std::fs::write(
            dropin.join("00-cluster-policy.toml"),
            "[profiles.default]\ndisplay_name = \"Default\"\n\n[upstream]\n\
             servers = [\"192.0.2.1:53\"]\n",
        )
        .unwrap();
        tree
    }

    #[test]
    fn enable_on_a_secondary_refuses_a_writing_level_and_names_the_primary() {
        let tree = secondary();
        for level in [Level::AskForApproval, Level::Automatic] {
            let (text, code) = refused(
                &tree,
                &EnableRequest {
                    level: Some(level),
                    ..on_loopback()
                },
            );
            assert!(
                text.contains(
                    "this node is a cluster secondary, where agent access is read-only: pass \
                     --level read-only, or create the credential on the primary at \
                     https://192.0.2.10:8053"
                ),
                "{text}"
            );
            assert_eq!(code, FAILURE);
        }
    }

    #[test]
    fn enable_on_a_secondary_creates_a_read_only_credential() {
        let tree = secondary();
        enable(&tree.master, &on_loopback(), NOW).unwrap();
        let loaded = credentials(&tree.master);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].level, Level::ReadOnly);
    }

    #[test]
    fn enable_refuses_api_in_an_include_with_exit_2() {
        let tree = tree(
            &MASTER
                .replace(
                    "schema_version = 5\n",
                    "schema_version = 5\nincludes = [\"api.toml\"]\n",
                )
                .replace(
                    "# Agents connect here.\n[api]\nlisten = \"127.0.0.1:8053\" # moved by \
                     enable\nrate_limit_per_minute = 120\n",
                    "",
                ),
        );
        let include = tree.master.with_file_name("api.toml");
        std::fs::write(&include, "[api]\nlisten = \"127.0.0.1:8053\"\n").unwrap();
        let (text, code) = refused(&tree, &on_loopback());
        assert!(
            text.contains("api.toml; `warden agent` edits only the master"),
            "{text}"
        );
        assert_eq!(code, CONFIG);
        let error = disable(&tree.master, NOW).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("edits only the master"), "{text}");
        let code = exit_code(error);
        assert_eq!(code, CONFIG);
    }

    #[test]
    fn an_allow_from_with_host_bits_is_refused_with_exit_2() {
        let tree = tree(MASTER);
        let out = tempfile::tempdir().unwrap();
        let path = out.path().join("agent.env");
        let (_, code) = refused(
            &tree,
            &EnableRequest {
                allow_from: Some(vec!["127.0.0.1/8".into()]),
                env_file: Some(path.clone()),
                ..on_loopback()
            },
        );
        assert_eq!(code, CONFIG);
        assert!(!path.exists());
    }

    #[test]
    fn enable_refuses_a_kept_pair_whose_key_group_can_read() {
        let pair = tempfile::tempdir().unwrap();
        let tree = tree(&with_api(&own_pair(pair.path(), 0o640)));
        let (text, code) = refused(&tree, &on_loopback());
        assert!(text.contains("chmod 600"), "{text}");
        assert_eq!(code, FAILURE);
    }

    #[test]
    fn enable_keeps_a_configured_pair() {
        let pair = tempfile::tempdir().unwrap();
        let lines = own_pair(pair.path(), 0o600);
        let tree = tree(&with_api(&lines));
        let enabled = enable(&tree.master, &on_loopback(), NOW).unwrap();
        let loaded = loader::load_current_config(&tree.master, NOW).unwrap();
        let leaf = agent_tls::describe(&loaded.config.api, NOW)
            .unwrap()
            .unwrap();
        assert_eq!(enabled.pin.as_deref(), Some(leaf.sha256_hex.as_str()));
        assert!(read(&tree.master).contains(&lines));
        assert!(!tree.state.join(AGENT_TLS_DIR).exists());
        let token = issued_token(&enabled);
        let text = render(&enabled);
        assert!(
            text.contains(&format!("WARDEN_TLS_SHA256={}\n", leaf.sha256_hex))
                && text.contains("WARDEN_URL=https://127.0.0.1:"),
            "{}",
            redacted(&text, &token)
        );
        // TLS on loopback: an agent elsewhere may reach it, so no loopback lines.
        for line in LOOPBACK_ONLY {
            assert!(!text.contains(line), "{}", redacted(&text, &token));
        }
        assert!(enabled.warnings.is_empty());

        // A listen the certificate does not name gets a warning.
        let moved = enable(
            &tree.master,
            &EnableRequest {
                loopback: true,
                ..request(free("127.0.0.2"))
            },
            NOW,
        )
        .unwrap();
        assert_eq!(moved.warnings.len(), 1);
        assert!(
            moved.warnings[0].contains("your certificate does not name 127.0.0.2"),
            "{}",
            moved.warnings[0]
        );
        // They go to stderr, so the output leaves them out.
        assert!(!render(&moved).contains("does not name"));
    }

    #[test]
    fn allow_from_splits_on_commas_and_refuses_an_empty_entry() {
        assert_eq!(
            split_allow_from(" 192.168.1.0/24 ,10.0.0.0/8").unwrap(),
            ["192.168.1.0/24", "10.0.0.0/8"]
        );
        for bad in ["", "192.168.1.0/24,", ",10.0.0.0/8", "a,,b"] {
            assert!(split_allow_from(bad).is_err(), "{bad:?}");
        }
    }

    /// A run after an earlier write that must change nothing: the error,
    /// with the config and the audit log as they were.
    fn refused_again(tree: &Tree, request: &EnableRequest) -> (String, i32) {
        let (before, lines) = (read(&tree.master), audit_lines(&tree.master));
        let error = enable(&tree.master, request, NOW)
            .err()
            .expect("the run is refused");
        let text = format!("{error:#}");
        assert_eq!(read(&tree.master), before, "{text}");
        assert_eq!(audit_lines(&tree.master), lines, "{text}");
        (text, exit_code(error))
    }

    #[test]
    fn an_existing_name_refuses_differing_access_and_takes_the_same_flags() {
        let tree = tree(MASTER);
        let listen = free("127.0.0.1");
        let run = |level, logs| EnableRequest {
            loopback: true,
            level,
            logs,
            ..request(listen)
        };
        enable(
            &tree.master,
            &run(Some(Level::AskForApproval), Some(true)),
            NOW,
        )
        .unwrap();
        let kept = credential::describe(&credentials(&tree.master)[0]);
        let out = tempfile::tempdir().unwrap();
        let path = out.path().join("agent.env");
        let (text, code) = refused_again(
            &tree,
            &EnableRequest {
                env_file: Some(path.clone()),
                ..run(Some(Level::ReadOnly), Some(true))
            },
        );
        assert_eq!(
            text,
            format!(
                "credential {kept} exists, and enable keeps it as it is, so --level read-only \
                 cannot apply: pass --name OTHER for a new credential, or run `warden credential \
                 revoke agent` and then this command again; `warden credential level agent \
                 read-only` changes its level"
            )
        );
        assert_eq!(code, FAILURE);
        assert!(!path.exists());
        let (text, _) = refused_again(&tree, &run(Some(Level::Automatic), Some(false)));
        assert!(
            text.contains("--level automatic and --logs no cannot apply")
                && !text.contains("credential level"),
            "{text}"
        );
        let (text, _) = refused_again(&tree, &run(Some(Level::Automatic), None));
        assert!(
            text.ends_with("; `warden credential level agent automatic` changes its level"),
            "{text}"
        );

        // The kept values, or none given, pass; `--expires` is not compared.
        for request in [
            run(Some(Level::AskForApproval), Some(true)),
            EnableRequest {
                expires: Some(None),
                ..run(None, None)
            },
        ] {
            let again = enable(&tree.master, &request, NOW).unwrap();
            assert!(!again.changed);
            assert!(render(&again).contains(&format!("Kept credential {kept}.")));
        }
    }

    #[test]
    fn a_changed_run_that_keeps_the_name_creates_no_env_file() {
        let tree = tree(MASTER);
        let request = on_loopback();
        enable(&tree.master, &request, NOW).unwrap();
        let out = tempfile::tempdir().unwrap();
        let path = out.path().join("agent.env");
        let again = enable(
            &tree.master,
            &EnableRequest {
                allow_from: Some(vec!["127.0.0.1/32".into()]),
                env_file: Some(path.clone()),
                ..request
            },
            NOW,
        )
        .unwrap();
        assert!(again.changed);
        assert!(matches!(again.grant, Grant::Kept(_)));
        assert!(!path.exists());
        assert_eq!(credentials(&tree.master).len(), 1);
    }

    /// A stand-in for a running daemon: the lock of a PID file that names
    /// `pid`.
    fn running_daemon(dir: &Path, pid: u32) -> (PathBuf, crate::config::write_lock::Flocked) {
        let path = dir.join("warden.pid");
        let lock = crate::cli::commands::pid::acquire_pid_lock(&path).unwrap();
        std::fs::write(&path, pid.to_string()).unwrap();
        (path, lock)
    }

    #[test]
    fn a_served_wildcard_still_refuses_a_specific_address_this_host_lacks() {
        let pair = tempfile::tempdir().unwrap();
        let (pid_file, _daemon) = running_daemon(pair.path(), std::process::id());
        let port = free("0.0.0.0").port();
        let tree = tree(
            &with_api(&format!(
                "mcp_enabled = true\nallow_from = [\"10.9.0.0/16\"]\n{}",
                own_pair(pair.path(), 0o600)
            ))
            .replace("127.0.0.1:8053", &format!("0.0.0.0:{port}")),
        );
        let (text, code) = refused(
            &tree,
            &EnableRequest {
                allow_from: Some(vec!["192.0.2.0/24".into()]),
                pid_file,
                ..request(SocketAddr::from(([192, 0, 2, 1], port)))
            },
        );
        assert!(
            text.contains("192.0.2.1 is not an address of this host"),
            "{text}"
        );
        assert_eq!(code, FAILURE);
    }

    /// The real `/proc/net/tcp` is read for a listener at a non-zero
    /// loopback address, so the byte order counts.
    #[test]
    fn the_configured_port_is_probed_unless_the_daemon_runs() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = held.local_addr().unwrap();
        let tree =
            tree(&with_api("mcp_enabled = true\n").replace("127.0.0.1:8053", &listen.to_string()));
        let asked = |pid_file: PathBuf| EnableRequest {
            loopback: true,
            pid_file,
            ..request(listen)
        };
        // No daemon: the port is another program's.
        let (text, code) = refused(&tree, &asked(PathBuf::from("/nonexistent/warden.pid")));
        assert_eq!(
            text,
            format!("{listen} is in use by another program; pick another port")
        );
        assert_eq!(code, FAILURE);
        // A running daemon: the listener's owner, this user, owns the state
        // directory. The PID in the file does not matter.
        let dir = tempfile::tempdir().unwrap();
        let (pid_file, _daemon) = running_daemon(dir.path(), i32::MAX.unsigned_abs());
        enable(&tree.master, &asked(pid_file), NOW).unwrap();
        assert_eq!(credentials(&tree.master).len(), 1);
    }

    /// A listener whose owner is not trusted is no proof of the daemon:
    /// the port is probed, so a taken one is refused and a free one passes.
    #[test]
    fn an_untrusted_listener_is_probed_and_a_free_port_passes() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = held.local_addr().unwrap();
        let tree =
            tree(&with_api("mcp_enabled = true\n").replace("127.0.0.1:8053", &listen.to_string()));
        let dir = tempfile::tempdir().unwrap();
        let (pid_file, _daemon) = running_daemon(dir.path(), std::process::id());
        let asked = || EnableRequest {
            loopback: true,
            pid_file: pid_file.clone(),
            ..request(listen)
        };
        let this_user = current_uid().expect("this user's uid");
        TRUSTED_UID.set(Some(this_user.wrapping_add(1)));
        let (text, code) = refused(&tree, &asked());
        assert_eq!(
            text,
            format!("{listen} is in use by another program; pick another port")
        );
        assert_eq!(code, FAILURE);
        drop(held);
        enable(&tree.master, &asked(), NOW).unwrap();
        assert_eq!(credentials(&tree.master).len(), 1);
    }

    /// A state directory that cannot be read names no trusted owner, so
    /// the port is probed even with this user's listener on it.
    #[test]
    fn a_missing_state_directory_gets_the_port_probed() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = held.local_addr().unwrap();
        let tree =
            tree(&with_api("mcp_enabled = true\n").replace("127.0.0.1:8053", &listen.to_string()));
        std::fs::remove_dir(&tree.state).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (pid_file, _daemon) = running_daemon(dir.path(), std::process::id());
        let (text, code) = refused(
            &tree,
            &EnableRequest {
                loopback: true,
                pid_file,
                ..request(listen)
            },
        );
        assert_eq!(
            text,
            format!("{listen} is in use by another program; pick another port")
        );
        assert_eq!(code, FAILURE);
    }

    /// A PID file this user cannot probe hides a daemon on `[api] listen`,
    /// and the refusal says so. A path through a regular file cannot be
    /// opened even as root.
    #[test]
    fn a_taken_port_with_an_unreadable_pid_file_names_the_file() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = held.local_addr().unwrap();
        let tree =
            tree(&with_api("mcp_enabled = true\n").replace("127.0.0.1:8053", &listen.to_string()));
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file"), "").unwrap();
        let pid_file = dir.path().join("file/warden.pid");
        assert_eq!(pid_file_state(&pid_file), PidFileState::Unknown);
        let (text, code) = refused(
            &tree,
            &EnableRequest {
                loopback: true,
                pid_file: pid_file.clone(),
                ..request(listen)
            },
        );
        assert_eq!(
            text,
            format!(
                "{listen} is in use by another program; pick another port. The PID file {} \
                 cannot be read as this user, so a daemon that holds the port looks like \
                 another program; run the command as root or as the daemon's user",
                pid_file.display()
            )
        );
        assert_eq!(code, FAILURE);
        // Another port is no daemon's, so the PID file is not named.
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = other.local_addr().unwrap();
        let (text, code) = refused(
            &tree,
            &EnableRequest {
                loopback: true,
                pid_file,
                ..request(taken)
            },
        );
        assert_eq!(
            text,
            format!("{taken} is in use by another program; pick another port")
        );
        assert_eq!(code, FAILURE);
    }

    /// One `/proc/net/tcp` or `tcp6` line, the address in the kernel's
    /// byte order.
    fn tcp_line(address: IpAddr, port: u16, state: &str, uid: u32) -> String {
        let words: Vec<[u8; 4]> = match address {
            IpAddr::V4(ip) => vec![ip.octets()],
            IpAddr::V6(ip) => ip
                .octets()
                .chunks_exact(4)
                .map(|chunk| chunk.try_into().unwrap())
                .collect(),
        };
        let hex: String = words
            .into_iter()
            .map(|word| format!("{:08X}", u32::from_ne_bytes(word)))
            .collect();
        let remote = "0".repeat(hex.len());
        format!(
            "   0: {hex}:{port:04X} {remote}:0000 {state} 00000000:00000000 00:00000000 \
             00000000 {uid:>5}        0 4711 1 0000000000000000 100 0 0 10 0\n"
        )
    }

    #[test]
    fn served_by_reads_listeners_their_owner_and_mapped_addresses() {
        let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when \
                      retrnsmt   uid  timeout inode\n";
        let table = [
            header.to_owned(),
            tcp_line(ip("127.0.0.1"), 8053, "0A", 990),
            tcp_line(ip("fd00::5"), 8053, "0A", 990),
            tcp_line(ip("::ffff:192.168.1.10"), 9443, "0A", 990),
            // Connected, not listening.
            tcp_line(ip("10.0.0.1"), 8053, "01", 990),
            tcp_line(ip("0.0.0.0"), 7000, "0A", 1000),
        ]
        .concat();
        let at = |text: &str| text.parse::<SocketAddr>().unwrap();
        let (owner, foreign) = (&[0, 990][..], &[0, 1000][..]);
        assert!(served_by(&table, at("127.0.0.1:8053"), owner));
        assert!(
            !served_by(&table, at("127.0.0.1:8053"), foreign),
            "foreign uid"
        );
        assert!(served_by(&table, at("[fd00::5]:8053"), owner));
        assert!(served_by(&table, at("192.168.1.10:9443"), owner), "mapped");
        assert!(
            served_by(&table, at("[::ffff:192.168.1.10]:9443"), owner),
            "mapped listen"
        );
        assert!(
            !served_by(&table, at("10.0.0.1:8053"), owner),
            "wrong state"
        );
        assert!(!served_by(&table, at("127.0.0.1:8054"), owner), "no entry");
        assert!(!served_by(&table, at("0.0.0.0:7000"), owner), "other owner");
        // Root is trusted.
        let rooted = format!("{table}{}", tcp_line(ip("127.0.0.1"), 8443, "0A", 0));
        assert!(served_by(&rooted, at("127.0.0.1:8443"), owner), "root");
        // Two sockets there, one of them another user's.
        let shared = format!("{table}{}", tcp_line(ip("127.0.0.1"), 8053, "0A", 1000));
        assert!(!served_by(&shared, at("127.0.0.1:8053"), owner));
    }

    #[test]
    fn enable_refuses_the_control_listen_port() {
        let tree = tree(&format!(
            "{MASTER}\n[node]\ncontrol_listen = \"127.0.0.1:18443\"\n"
        ));
        let (text, code) = refused(
            &tree,
            &EnableRequest {
                loopback: true,
                ..request("127.0.0.2:18443".parse().unwrap())
            },
        );
        assert!(
            text.contains("port 18443 is the port of [node] control_listen"),
            "{text}"
        );
        assert_eq!(code, FAILURE);
    }

    #[test]
    fn a_public_allow_from_entry_gets_a_warning() {
        let tree = tree(MASTER);
        let enabled = enable(
            &tree.master,
            &EnableRequest {
                allow_from: Some(vec!["10.9.0.0/16".into(), "8.8.8.0/24".into()]),
                ..on_loopback()
            },
            NOW,
        )
        .unwrap();
        assert_eq!(
            enabled.warnings,
            [
                "--allow-from entry 8.8.8.0/24 is a public range: hosts outside the local network \
              can reach /mcp"
            ]
        );
        assert!(!render(&enabled).contains("public range"));
    }

    #[test]
    fn render_gives_no_firewall_line_for_an_empty_list() {
        let tree = tree(MASTER);
        enable(&tree.master, &on_loopback(), NOW).unwrap();
        let enabled = Enabled {
            changed: true,
            api: ApiConfig {
                listen: "0.0.0.0:18053".parse().unwrap(),
                allow_from: Vec::new(),
                ..ApiConfig::default()
            },
            pin: None,
            grant: Grant::Kept(credentials(&tree.master)[0].clone()),
            warnings: Vec::new(),
            firewall: Vec::new(),
        };
        let text = render(&enabled);
        assert!(!text.contains("firewall"), "{text}");
        assert!(text.contains("Only loopback sources reach /mcp"), "{text}");
    }

    #[test]
    fn render_prints_the_firewall_block_after_a_blank_line_right_before_the_notice() {
        let tree = tree(MASTER);
        enable(&tree.master, &on_loopback(), NOW).unwrap();
        let enabled = Enabled {
            changed: true,
            api: ApiConfig {
                listen: "10.10.1.5:8053".parse().unwrap(),
                allow_from: vec!["10.77.4.0/24".into()],
                ..ApiConfig::default()
            },
            pin: None,
            grant: Grant::Kept(credentials(&tree.master)[0].clone()),
            warnings: Vec::new(),
            firewall: vec!["Firewall: one.".into(), "  two".into(), String::new()],
        };
        let text = render(&enabled);
        let block = format!("\n\nFirewall: one.\n  two\n\n{DATA_LEAVES}\n");
        assert!(text.ends_with(&block), "{text}");
        // The client part, its check last, comes before the firewall block.
        let at = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("{needle:?}: {text}"))
        };
        assert!(
            at(CLIENT_HEAD) < at(CHECK[1]) && at(CHECK[1]) < at("Firewall:"),
            "{text}"
        );
        assert_eq!(text.matches("Firewall:").count(), 1, "{text}");
        for before in ["x", "x\n", "x\n\n", "x\n\n\n"] {
            let mut out = before.to_string();
            push_block(&mut out, &enabled.firewall);
            assert_eq!(out, "x\n\nFirewall: one.\n  two\n\n", "{before:?}");
        }
        let mut out = "x\n".to_string();
        push_block(&mut out, &[]);
        assert_eq!(out, "x\n");
    }

    #[test]
    fn has_credential_reads_the_name_without_the_lock() {
        let tree = tree(MASTER);
        assert!(!has_credential(&tree.master, "agent", NOW));
        enable(&tree.master, &on_loopback(), NOW).unwrap();
        assert!(has_credential(&tree.master, "agent", NOW));
        assert!(!has_credential(&tree.master, "other", NOW));
        assert!(!has_credential(
            &tree.master.with_file_name("absent.toml"),
            "agent",
            NOW
        ));
    }

    /// One `/proc/net/route` line, addresses as written.
    fn line(
        iface: &str,
        destination: [u8; 4],
        gateway: [u8; 4],
        flags: u32,
        mask: [u8; 4],
    ) -> String {
        format!(
            "{iface}\t{:08X}\t{:08X}\t{flags:04X}\t0\t0\t100\t{:08X}\t0\t0\t0\n",
            u32::from_ne_bytes(destination),
            u32::from_ne_bytes(gateway),
            u32::from_ne_bytes(mask)
        )
    }

    const HEADER: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";

    fn table(lines: &[String]) -> String {
        format!("{HEADER}{}", lines.concat())
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn local_subnet_picks_the_link_route_of_the_listen_address() {
        let routes = table(&[
            line("eth0", [0, 0, 0, 0], [192, 168, 1, 1], 0x3, [0, 0, 0, 0]),
            line(
                "eth0",
                [192, 168, 0, 0],
                [0, 0, 0, 0],
                0x1,
                [255, 255, 0, 0],
            ),
            line(
                "eth0",
                [192, 168, 1, 0],
                [0, 0, 0, 0],
                0x1,
                [255, 255, 255, 0],
            ),
            line("eth1", [10, 1, 0, 0], [0, 0, 0, 0], 0x1, [255, 255, 0, 0]),
            // A route through a gateway is no link route.
            line(
                "eth0",
                [172, 16, 0, 0],
                [192, 168, 1, 1],
                0x3,
                [255, 240, 0, 0],
            ),
        ]);
        assert_eq!(
            local_subnet(&routes, ip("192.168.1.20")).as_deref(),
            Some("192.168.1.0/24")
        );
        assert_eq!(
            local_subnet(&routes, ip("::ffff:10.1.2.3")).as_deref(),
            Some("10.1.0.0/16")
        );
        assert_eq!(local_subnet(&routes, ip("172.16.0.5")), None);
    }

    #[test]
    fn local_subnet_follows_the_default_route_for_a_wildcard_listen() {
        let routes = table(&[
            line("eth1", [10, 1, 0, 0], [0, 0, 0, 0], 0x1, [255, 255, 0, 0]),
            line("eth0", [0, 0, 0, 0], [192, 168, 1, 1], 0x3, [0, 0, 0, 0]),
            line(
                "eth0",
                [192, 168, 1, 0],
                [0, 0, 0, 0],
                0x1,
                [255, 255, 255, 0],
            ),
            // Another range on the same link does not hold the gateway.
            line(
                "eth0",
                [192, 168, 50, 0],
                [0, 0, 0, 0],
                0x1,
                [255, 255, 255, 0],
            ),
        ]);
        assert_eq!(
            local_subnet(&routes, ip("0.0.0.0")).as_deref(),
            Some("192.168.1.0/24")
        );
    }

    #[test]
    fn local_subnet_is_none_for_ipv6_or_no_route() {
        let routes = table(&[
            line("eth0", [0, 0, 0, 0], [192, 168, 1, 1], 0x3, [0, 0, 0, 0]),
            line(
                "eth0",
                [192, 168, 1, 0],
                [0, 0, 0, 0],
                0x1,
                [255, 255, 255, 0],
            ),
        ]);
        assert_eq!(local_subnet(&routes, ip("::")), None);
        assert_eq!(local_subnet(&routes, ip("fd00::1")), None);
        assert_eq!(local_subnet(&routes, ip("10.0.0.1")), None);
        assert_eq!(local_subnet(HEADER, ip("0.0.0.0")), None);
        assert_eq!(local_subnet("", ip("192.168.1.2")), None);
        // A default route without a gateway names no link.
        let bare = table(&[
            line("ppp0", [0, 0, 0, 0], [0, 0, 0, 0], 0x1, [0, 0, 0, 0]),
            line(
                "ppp0",
                [192, 168, 1, 0],
                [0, 0, 0, 0],
                0x1,
                [255, 255, 255, 0],
            ),
        ]);
        assert_eq!(local_subnet(&bare, ip("0.0.0.0")), None);
    }

    #[test]
    fn local_subnet_refuses_a_public_or_half_internet_route() {
        let routes = table(&[
            // A VPN that takes half the internet.
            line("wg0", [0, 0, 0, 0], [0, 0, 0, 0], 0x1, [128, 0, 0, 0]),
            line("eth0", [0, 0, 0, 0], [203, 0, 112, 1], 0x3, [0, 0, 0, 0]),
            line(
                "eth0",
                [203, 0, 112, 0],
                [0, 0, 0, 0],
                0x1,
                [255, 255, 240, 0],
            ),
            // Down, and a reject route: neither counts.
            line("eth2", [10, 7, 0, 0], [0, 0, 0, 0], 0x0, [255, 255, 0, 0]),
            line("lo", [10, 8, 0, 0], [0, 0, 0, 0], 0x201, [255, 255, 0, 0]),
            // A blackhole route, which names no interface.
            line("*", [10, 9, 0, 0], [0, 0, 0, 0], 0x1, [255, 255, 0, 0]),
        ]);
        assert_eq!(local_subnet(&routes, ip("10.6.0.5")), None);
        assert_eq!(local_subnet(&routes, ip("203.0.113.5")), None);
        assert_eq!(local_subnet(&routes, ip("0.0.0.0")), None);
        assert_eq!(local_subnet(&routes, ip("10.7.1.1")), None);
        assert_eq!(local_subnet(&routes, ip("10.8.1.1")), None);
        assert_eq!(local_subnet(&routes, ip("10.9.1.1")), None);
    }

    #[cfg(not(feature = "cluster"))]
    #[test]
    fn enable_without_a_generator_refuses_before_any_write() {
        let tree = tree(MASTER);
        let (text, code) = refused(
            &tree,
            &EnableRequest {
                sans: vec!["warden.example".into()],
                allow_from: Some(vec!["192.0.2.0/24".into()]),
                ..request(free("0.0.0.0"))
            },
        );
        assert_eq!(text, agent_tls::NO_GENERATOR);
        assert_eq!(code, FAILURE);
    }

    /// The check command the firewall block prints, run on the config the
    /// run wrote, changes nothing, issues no secret and warns of nothing:
    /// on a wildcard listen and, when this host has one, on its LAN address.
    #[cfg(feature = "cluster")]
    #[test]
    fn the_printed_check_command_changes_nothing() {
        use crate::cli::{AgentAction, Cli, Commands};
        use clap::Parser;

        let mut listens = vec![(free("0.0.0.0"), vec!["warden.example".to_owned()])];
        // The address this host sends from, when it has a route.
        let lan = std::net::UdpSocket::bind("0.0.0.0:0")
            .and_then(|socket| {
                socket.connect("192.0.2.1:9")?;
                socket.local_addr()
            })
            .map(|address| address.ip())
            .ok()
            .filter(|ip| !ip.is_loopback() && !ip.is_unspecified());
        if let Some(ip) = lan {
            listens.push((free(&ip.to_string()), Vec::new()));
        }
        for (listen, sans) in listens {
            let tree = tree(MASTER);
            let first = EnableRequest {
                sans,
                ..request(listen)
            };
            let enabled = enable(&tree.master, &first, NOW).unwrap();
            assert!(enabled.changed, "{listen}");
            let command = firewall::enable_command(enabled.api.listen, &first.name);
            let argv = command
                .split_whitespace()
                .map(|word| word.trim_matches('\''));
            let parsed =
                Cli::try_parse_from(argv).unwrap_or_else(|error| panic!("{command}: {error}"));
            let Some(Commands::Agent {
                action:
                    AgentAction::Enable {
                        listen,
                        san,
                        allow_from,
                        loopback,
                        name,
                        ..
                    },
            }) = parsed.command
            else {
                panic!("{command} is not warden agent enable");
            };
            assert_eq!(allow_from, None, "{command}");
            let again = enable(
                &tree.master,
                &EnableRequest {
                    sans: san,
                    loopback,
                    name,
                    ..request(listen)
                },
                NOW,
            )
            .unwrap_or_else(|error| panic!("{command}: {error:#}"));
            assert!(!again.changed, "{command}");
            assert!(matches!(again.grant, Grant::Kept(_)), "{command}");
            assert_eq!(again.warnings, Vec::<String>::new(), "{command}");
        }
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn enable_generates_the_pair_when_none_is_configured_off_loopback() {
        let tree = tree(MASTER);
        let request = EnableRequest {
            sans: vec!["warden.example".into()],
            allow_from: Some(vec!["192.0.2.0/24".into()]),
            ..request(free("0.0.0.0"))
        };
        let enabled = enable(&tree.master, &request, NOW).unwrap();
        let directory = tree.state.join(AGENT_TLS_DIR);
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&directory), 0o700);
        assert_eq!(mode(&directory.join("agent.key")), 0o600);
        assert_eq!(mode(&directory.join("agent.crt")), 0o644);
        let loaded = loader::load_current_config(&tree.master, NOW).unwrap();
        let api = &loaded.config.api;
        assert_eq!(
            api.tls_cert.as_deref(),
            Some(directory.join("agent.crt").as_path())
        );
        assert_eq!(api.allow_from, ["192.0.2.0/24"]);
        assert!(api.mcp_enabled && !api.enabled);
        let leaf = agent_tls::describe(api, NOW).unwrap().unwrap();
        assert_eq!(leaf.dns_names, ["warden.example"]);
        assert_eq!(enabled.pin.as_deref(), Some(leaf.sha256_hex.as_str()));
        let token = issued_token(&enabled);
        let text = render(&enabled);
        let shown = redacted(&text, &token);
        assert!(
            text.contains(&format!("WARDEN_TLS_SHA256={}\n", leaf.sha256_hex)),
            "{shown}"
        );
        assert!(text.contains("WARDEN_URL=https://HOST:"), "{shown}");
        // The unit-test host has no firewall-cmd.
        let port = request.listen.port();
        let block = format!(
            "\n\nFirewall: Warden found no firewall-cmd on this Warden host.\n\
             Warden changes no firewall rule. If another firewall runs on this\n\
             Warden host, allow TCP {port} in it from these sources only:\n\
             Source: 192.0.2.0/24\n\
             Do this as root on this Warden host. The firewall guide has the\n\
             commands for ufw and nftables. With no firewall, nothing is needed.\n\
             Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-stopped\n\n{DATA_LEAVES}\n"
        );
        assert!(text.contains(&block), "{shown}");
        let record = crate::cli::commands::audit_emit::last_record(&tree.master);
        assert!(record
            .fields_after
            .as_deref()
            .is_some_and(|after| after.contains(&format!("tls_sha256={}", leaf.sha256_hex))));

        // Off again: the pair and the keys stay.
        let files = std::fs::read(directory.join("agent.crt")).unwrap();
        assert!(disable(&tree.master, NOW).unwrap());
        // The firewall part of disable, the same on the rerun: this host has
        // no firewall-cmd.
        let close = [
            "Firewall: Warden found no firewall-cmd on this Warden host.".to_owned(),
            format!("Warden changes no firewall rule. Any rule for TCP {port} stays in the"),
            "firewall that holds it. To close the port, remove that rule as root".to_owned(),
            "on this Warden host. The firewall guide has the commands for ufw".to_owned(),
            "and nftables.".to_owned(),
            "Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-stopped".to_owned(),
            String::new(),
        ];
        assert_eq!(firewall_close(&tree.master, NOW, true), close);
        assert!(!disable(&tree.master, NOW).unwrap());
        assert_eq!(firewall_close(&tree.master, NOW, false), close);
        let loaded = loader::load_current_config(&tree.master, NOW).unwrap();
        assert_eq!(loaded.config.api.tls_cert, api.tls_cert);
        assert_eq!(credentials(&tree.master).len(), 1);
        assert_eq!(std::fs::read(directory.join("agent.crt")).unwrap(), files);
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn enable_on_a_cluster_primary_keeps_api_enabled_true() {
        let pair = tempfile::tempdir().unwrap();
        let listen = free("127.0.0.1");
        let tree = tree(
            &format!(
                "{}\n[cluster]\nenabled = true\nrole = \"primary\"\ntoken_hash = \"{TOKEN_HASH}\"\n",
                with_api(&format!(
                    "enabled = true\ntoken_hash = \"{TOKEN_HASH}\"\n{}",
                    own_pair(pair.path(), 0o600)
                ))
            )
            .replace("127.0.0.1:8053", &listen.to_string()),
        );
        let request = EnableRequest {
            loopback: true,
            ..request(listen)
        };
        enable(&tree.master, &request, NOW).unwrap();
        let loaded = loader::load_current_config(&tree.master, NOW).unwrap();
        assert!(loaded.config.api.enabled && loaded.config.api.mcp_enabled);
        assert_eq!(credentials(&tree.master).len(), 1);
    }

    /// A primary that added its first node from the Nodes tab has its Nodes
    /// endpoint on `[api] listen`. Enable must turn agent access on there
    /// and leave the listener and the pair the other nodes pin as they are.
    #[cfg(feature = "cluster")]
    #[test]
    fn enable_on_a_primary_whose_nodes_endpoint_shares_the_api_listener() {
        let pair = tempfile::tempdir().unwrap();
        let listen = free("127.0.0.1");
        let own = own_pair(pair.path(), 0o600);
        // The fixture puts `[api] listen` and `control_listen` on one address.
        let tree = tree(
            &super::super::cert::tests::v1_primary(
                &format!("enabled = true\n{own}"),
                Some("127.0.0.1:8053"),
            )
            .replace("127.0.0.1:8053", &listen.to_string()),
        );
        let before = loader::load_current_config(&tree.master, NOW).unwrap();
        assert_eq!(before.config.node.control_listen, Some(listen));
        assert_eq!(before.config.api.listen, listen);

        let request = EnableRequest {
            loopback: true,
            ..request(listen)
        };
        let enabled = enable(&tree.master, &request, NOW).unwrap();
        assert!(enabled.changed);
        let loaded = loader::load_current_config(&tree.master, NOW).unwrap();
        let api = &loaded.config.api;
        assert!(api.enabled && api.mcp_enabled);
        assert_eq!(api.listen, listen);
        assert_eq!(api.tls_cert, before.config.api.tls_cert);
        assert_eq!(api.tls_key, before.config.api.tls_key);
        assert_eq!(loaded.config.node.control_listen, Some(listen));

        // The members pin the pair they already hold.
        let own_pin = crate::api::tls_pair::fingerprint_pem(
            &std::fs::read(pair.path().join("own.crt")).unwrap(),
        )
        .unwrap();
        let leaf = agent_tls::describe(api, NOW).unwrap().unwrap();
        assert_eq!(leaf.sha256_hex, own_pin);
        assert_eq!(enabled.pin.as_deref(), Some(own_pin.as_str()));
        assert!(!tree.state.join(AGENT_TLS_DIR).exists());
        assert_eq!(credentials(&tree.master).len(), 1);
    }

    /// With the REST API on, `--listen` is held to `[api] listen` whatever
    /// `[node] control_listen` says, so a Nodes endpoint on that port is not
    /// in the way. With it off, the Nodes port is refused. Every advice
    /// given ends in a pass, never in another refusal.
    #[test]
    fn refuse_with_a_nodes_endpoint_follows_the_rest_listener() {
        const CONTROL: &str = "is the port of [node] control_listen";
        // (case, REST API on, [api] listen, [node] control_listen, --listen,
        // the error text, none when it passes)
        let table = [
            (
                "1 off, no endpoint",
                false,
                "192.0.2.7:8053",
                None,
                "192.0.2.7:9443",
                None,
            ),
            (
                "2 off, Nodes port",
                false,
                "192.0.2.7:8053",
                Some("192.0.2.7:8053"),
                "192.0.2.8:8053",
                Some(CONTROL),
            ),
            (
                "3 off, other port",
                false,
                "192.0.2.7:8053",
                Some("192.0.2.7:8053"),
                "192.0.2.7:9443",
                None,
            ),
            (
                "4 on, no endpoint",
                true,
                "192.0.2.7:8053",
                None,
                "192.0.2.7:8053",
                None,
            ),
            (
                "5 on, no endpoint, other",
                true,
                "192.0.2.7:8053",
                None,
                "192.0.2.7:9443",
                Some("pass --listen 192.0.2.7:8053"),
            ),
            (
                "6 on, shared",
                true,
                "192.0.2.7:8053",
                Some("192.0.2.7:8053"),
                "192.0.2.7:8053",
                None,
            ),
            (
                "7 on, shared, other address",
                true,
                "192.0.2.7:8053",
                Some("192.0.2.7:8053"),
                "192.0.2.8:8053",
                Some("pass --listen 192.0.2.7:8053"),
            ),
            (
                "7 on, shared, mapped form",
                true,
                "192.0.2.7:8053",
                Some("192.0.2.7:8053"),
                "[::ffff:192.0.2.7]:8053",
                Some("pass --listen 192.0.2.7:8053"),
            ),
            (
                "8 on, moved, the Nodes port",
                true,
                "192.0.2.7:8053",
                Some("192.0.2.7:8443"),
                "192.0.2.7:8443",
                Some("pass --listen 192.0.2.7:8053"),
            ),
            (
                "9 on, moved, the API listen",
                true,
                "192.0.2.7:8053",
                Some("192.0.2.7:8443"),
                "192.0.2.7:8053",
                None,
            ),
            (
                "10 on, Nodes on the API port elsewhere",
                true,
                "192.0.2.7:8053",
                Some("192.0.2.8:8053"),
                "192.0.2.7:8053",
                None,
            ),
            (
                "11 on, wildcard",
                true,
                "0.0.0.0:8053",
                Some("192.0.2.7:8053"),
                "0.0.0.0:8053",
                None,
            ),
            (
                "12 on, wildcard, specific",
                true,
                "0.0.0.0:8053",
                Some("192.0.2.7:8053"),
                "192.0.2.7:8053",
                Some("pass --listen 0.0.0.0:8053"),
            ),
        ];
        for (case, on, api, control, listen, expect) in table {
            let mut config = ConfigV1::default();
            config.api.enabled = on;
            config.api.listen = api.parse().unwrap();
            config.node.control_listen = control.map(|control| control.parse().unwrap());
            let listen: SocketAddr = listen.parse().unwrap();
            let result = refuse(&config, &request(listen)).map_err(|error| format!("{error:#}"));
            match (&result, expect) {
                (Ok(()), None) => continue,
                (Err(text), Some(needle)) => assert!(text.contains(needle), "{case}: {text}"),
                _ => panic!("{case}: {result:?}"),
            }
            let text = result.unwrap_err();
            if let Some(advice) = text.split("pass --listen ").nth(1) {
                let address: SocketAddr = advice.trim().parse().unwrap();
                refuse(&config, &request(address)).expect(case);
            } else {
                // Off: the advice is another port.
                refuse(&config, &request(SocketAddr::new(listen.ip(), 9443))).expect(case);
            }
        }

        // 13: a secondary with the REST API on. A writing level is refused for
        // good, and the advice (read-only) passes.
        let mut config = ConfigV1::default();
        config.api.enabled = true;
        config.api.listen = "192.0.2.7:8053".parse().unwrap();
        config.node.control_listen = Some(config.api.listen);
        config.cluster.enabled = true;
        config.cluster.role = ClusterRole::Secondary;
        let writing = EnableRequest {
            level: Some(Level::Automatic),
            ..request(config.api.listen)
        };
        let text = format!("{:#}", refuse(&config, &writing).unwrap_err());
        assert!(text.contains("cluster secondary"), "{text}");
        assert!(text.contains("pass --level read-only"), "{text}");
        let read_only = EnableRequest {
            level: Some(Level::ReadOnly),
            ..request(config.api.listen)
        };
        refuse(&config, &read_only).unwrap();
        // No --level is read-only: the shape the credential add line prints.
        refuse(&config, &request(config.api.listen)).unwrap();
    }
}

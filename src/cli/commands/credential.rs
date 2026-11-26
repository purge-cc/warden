//! `warden credential`: the agent credentials in `[[api.credentials]]`.
//!
//! Writes take the path of `warden token`: claim the config tree, load it
//! through the guard, change only the credentials array of the
//! format-preserving master, validate and promote it, record the write, then
//! ask the daemon to reload. They do not run on the policy transaction:
//! credentials are node-local and no agent can reach them.
//!
//! `add` and `replace` print the secret once. The config keeps only its
//! SHA-256, and the audit record names the credential, never the secret or
//! the hash.

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::Path;

use anyhow::Context;
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::{Date, OffsetDateTime};
use toml_edit::{ArrayOfTables, DocumentMut, Item};

use crate::cli::exit_codes::{CONFIG, FAILURE, SUCCESS};
use crate::cli::CredentialAction;
use crate::config::audit::{AuditEvent, AuditRecord, AuditResult};
use crate::config::error::ConfigError;
use crate::config::loader::{self, LoadedConfig};
use crate::config::schema::TARGET_SCHEMA_VERSION_V5;
use crate::config::settings::ApiConfig;
use crate::config::write_lock::{acquire_for_write, ConfigWriteLock};
use crate::mcp::credential::{
    self, Credential, EntryIssue, EntryProblem, ExpiryState, Level, NewSecret,
};
use crate::mcp::usage::{self, clean_client_field, CredentialUsage, UsageSnapshot};
use crate::tui::text::terminal_safe;

use super::audit_emit::{current_uid, persist_cli_mutation_audit};
use super::ipc_reload::{
    attempt_reload, looks_like_auth_mismatch, partial_reload_warning, ReloadOutcome,
};
use super::pid::{pid_file_state, send_signal, PidFileState};
use super::target::{
    commit_prevalidated_single_write, prepare_raw_validated_single_locked, read_or_empty_locked,
    CandidateInvalid,
};
use super::token::format_errs_flat;
use super::toml_write::{table_mut, value_to_item};

/// Keys an audit record shows, in this order: never `hash`, and never an
/// unknown key, which could hold anything.
const SHOWN_KEYS: [&str; 6] = ["name", "id", "level", "logs", "expires", "applies_per_hour"];

/// The first Claude Code version that shows the confirm prompt.
const CONFIRM_PROMPT_SINCE: (u32, u32, u32) = (2, 1, 199);

pub(crate) const DATA_LEAVES: &str =
    "Data leaves this host: the agent's tool results go to its model \
                           provider, and the client machine may keep them.";

/// What stays in force until the reload after `add` succeeds.
pub(crate) const ADD_UNTIL: &str = "the new credential works once a reload succeeds";
/// What stays in force until the reload after `revoke` or `replace` succeeds.
pub(crate) const OLD_SECRET_UNTIL: &str =
    "the old secret can change nothing from now on, and it can still read until a reload succeeds";
/// What holds until the reload after `level` succeeds: the commit guard
/// and the pending-plan check read the credentials on disk, and neither
/// level passes them.
pub(crate) const LEVEL_UNTIL: &str = "the agent can change nothing until a reload succeeds";

/// What the CLI puts on stderr, after "Warning: ", and the TUI shows when a
/// credential becomes Automatic.
pub(crate) const AUTOMATIC_WARNING: &str =
    "With Automatic, the agent applies changes itself. Its client may ask you first, but \
     Warden cannot check it: anyone holding this token can change the filter, except the \
     changes no agent may make. Text the agent reads, such as domain names in the query log, \
     can also steer it.";

/// What a raise says: in the CLI before the new secret, in the TUI in the
/// confirm before it.
pub(crate) const RAISED_SECRET: &str =
    "A raise gives a new token: the old one can change nothing from now on and is refused once \
     the daemon reloads, so the agent's client needs the new one.";

/// What `add` says before the secret.
pub(crate) fn created_line(credential: &Credential) -> String {
    format!("Created credential {}.", describe(credential))
}

/// What `revoke` says after it wrote.
pub(crate) fn revoked_line(name: &str) -> String {
    format!("Revoked credential {name}: its secret is refused once the daemon reloads.")
}

/// What `replace` says before the secret.
pub(crate) fn replaced_line(credential: &Credential) -> String {
    format!("Gave credential {} a new secret.", describe(credential))
}

/// What `level` says: `changed` is whether it wrote.
pub(crate) fn level_line(name: &str, level: Level, changed: bool) -> String {
    if changed {
        format!("Credential {name} now has level {}.", level.as_str())
    } else {
        format!("{name} is already {}", level.as_str())
    }
}

/// The Automatic warning on stderr, for a credential that now has `level`.
pub(super) fn warn_automatic(level: Level) {
    if level == Level::Automatic {
        eprintln!("Warning: {AUTOMATIC_WARNING}");
    }
}

/// Run one `warden credential` verb and return its exit code.
pub async fn run(
    config_path: &Path,
    pid_file: &Path,
    action: CredentialAction,
) -> anyhow::Result<i32> {
    let now = OffsetDateTime::now_utc();
    match action {
        CredentialAction::Add {
            name,
            level,
            logs,
            expires,
        } => {
            let level = parse_level(&level)?;
            let expires = expires
                .map(|value| parse_expires(&value, credential::utc_date(now)))
                .transpose()?;
            // The name is checked before `--logs` is asked.
            check_new(&name, level, now)?;
            let logs = logs_choice(logs, std::io::stdin().is_terminal(), ask_logs)?;
            let added = match add(config_path, now, &name, level, logs, expires) {
                Ok(added) => added,
                Err(error) => return exit_for(error),
            };
            println!("{}", created_line(&added.credential));
            warn_automatic(level);
            print_secret(&added);
            if let Some(line) = access_off_line(&added.api, &added.credential.name) {
                println!("{line}");
            }
            println!("{DATA_LEAVES}");
            println!();
            report(reload(config_path, pid_file, now).await, ADD_UNTIL);
            Ok(SUCCESS)
        }
        CredentialAction::List { json } => list(config_path, json, now),
        CredentialAction::Revoke { name } => {
            if let Err(error) = revoke(config_path, now, &name) {
                return exit_for(error);
            }
            println!("{}", revoked_line(&name));
            Ok(code(report(
                reload(config_path, pid_file, now).await,
                OLD_SECRET_UNTIL,
            )))
        }
        CredentialAction::Replace { name, expires } => {
            let expires = expires
                .map(|value| parse_expires(&value, credential::utc_date(now)))
                .transpose()?;
            let replaced = match replace(config_path, now, &name, expires) {
                Ok(replaced) => replaced,
                Err(error) => return exit_for(error),
            };
            println!("{}", replaced_line(&replaced.credential));
            print_secret(&replaced);
            Ok(code(report(
                reload(config_path, pid_file, now).await,
                OLD_SECRET_UNTIL,
            )))
        }
        CredentialAction::Level {
            name,
            level,
            expires,
        } => {
            let level = parse_level(&level)?;
            let expires = expires
                .map(|value| parse_expires(&value, credential::utc_date(now)))
                .transpose()?;
            let change = match set_level(config_path, now, &name, level, expires) {
                Ok(change) => change,
                Err(error) => return exit_for(error),
            };
            let changed = !matches!(change, LevelChange::Same);
            println!("{}", level_line(&name, level, changed));
            match change {
                LevelChange::Same => return Ok(SUCCESS),
                LevelChange::Lowered => {}
                LevelChange::Raised(issued) => {
                    warn_automatic(level);
                    println!("{RAISED_SECRET}");
                    print_secret(&issued);
                }
            }
            Ok(code(report(
                reload(config_path, pid_file, now).await,
                LEVEL_UNTIL,
            )))
        }
    }
}

/// The lines [`secret_text`] puts before the `.env` block.
pub(crate) const SECRET_HEAD: &str =
    "\nThe secret is shown only now: a lost secret is replaced, never shown \
                           again.\nSave this block on the client machine:\n\n";

/// The secret and the `.env` block, printed once.
fn print_secret(issued: &Issued) {
    let (text, warning) = secret_text(issued);
    // The block's fallback line points at the warning "above" it.
    let (head, block) = text.split_at(SECRET_HEAD.len());
    print!("{head}");
    if let Some(warning) = warning {
        eprintln!("{warning}");
    }
    print!("{block}");
}

/// What [`print_secret`] prints of `issued`, and the warning it puts on
/// stderr when the certificate does not load. It prints nothing.
pub(crate) fn secret_text(issued: &Issued) -> (String, Option<String>) {
    let (fingerprint, warning) = match pin(&issued.api) {
        Ok(fingerprint) => (fingerprint, None),
        Err(warning) => (None, Some(warning)),
    };
    let block = env_block(&issued.api, &issued.secret.token, fingerprint.as_deref());
    (format!("{SECRET_HEAD}{block}\n"), warning)
}

/// A secret `add`, `replace` or a raise wrote, with what its output needs.
pub(crate) struct Issued {
    secret: NewSecret,
    pub(crate) credential: Credential,
    api: ApiConfig,
}

/// Write a new entry. `expires`: `None` applies the default rule,
/// `Some(None)` means never.
pub(crate) fn add(
    config_path: &Path,
    now: OffsetDateTime,
    name: &str,
    level: Level,
    logs: bool,
    expires: Option<Option<Date>>,
) -> anyhow::Result<Issued> {
    write_credentials(config_path, now, |api, array| {
        let pushed = push_entry(api, array, now, name, level, logs, expires)?;
        let change = Change {
            action: "credential.add",
            target: pushed.secret.id.clone(),
            before: None,
            after: Some(pushed.summary),
        };
        Ok((
            Some(change),
            Issued {
                secret: pushed.secret,
                credential: pushed.credential,
                api: api.clone(),
            },
        ))
    })
}

/// A credential [`push_entry`] added, with its audit text.
pub(super) struct Pushed {
    pub(super) secret: NewSecret,
    pub(super) credential: Credential,
    /// [`summary`] of the entry: no hash, no secret.
    pub(super) summary: String,
}

/// Add a new credential `name` with a new secret to `array`, the master's
/// `[[api.credentials]]`, beside the loaded `api`. `expires`: `None`
/// applies the default rule, `Some(None)` means never. An existing name is
/// refused, never replaced.
pub(super) fn push_entry(
    api: &ApiConfig,
    array: &mut ArrayOfTables,
    now: OffsetDateTime,
    name: &str,
    level: Level,
    logs: bool,
    expires: Option<Option<Date>>,
) -> anyhow::Result<Pushed> {
    let today = credential::utc_date(now);
    let secret = credential::generate();
    let expires = expires.unwrap_or_else(|| credential::default_expiry(level, logs, today));
    let fields = new_entry(name, &secret, level, logs, expires)?;
    let entry = as_table(&fields);
    let credential = check_entry(&entry, now)?;
    if api
        .credentials
        .iter()
        .any(|entry| raw_str(entry, "name") == Some(name))
    {
        anyhow::bail!(
            "a credential named {name} exists; `warden credential replace {name}` gives it \
             a new secret"
        );
    }
    if api
        .credentials
        .iter()
        .any(|entry| raw_str(entry, "id") == Some(secret.id.as_str()))
    {
        anyhow::bail!("the generated id is taken; run the command again");
    }
    let mut table = toml_edit::Table::new();
    for (key, value) in &fields {
        table.insert(key, edit_item(value)?);
    }
    array.push(table);
    Ok(Pushed {
        secret,
        credential,
        summary: summary(&entry),
    })
}

/// Delete every entry named `name`; return how many there were.
pub(crate) fn revoke(config_path: &Path, now: OffsetDateTime, name: &str) -> anyhow::Result<usize> {
    write_credentials(config_path, now, |api, array| {
        let removed: Vec<&toml::Table> = api
            .credentials
            .iter()
            .filter(|entry| raw_str(entry, "name") == Some(name))
            .collect();
        if removed.is_empty() {
            return Err(not_found(name));
        }
        array.retain(|table| table.get("name").and_then(Item::as_str) != Some(name));
        let ids: Vec<&str> = removed
            .iter()
            .filter_map(|entry| raw_str(entry, "id"))
            .filter(|id| credential::is_id(id))
            .collect();
        let change = Change {
            action: "credential.revoke",
            target: if ids.is_empty() {
                clean_client_field(name)
            } else {
                ids.join(",")
            },
            before: Some(
                removed
                    .iter()
                    .map(|entry| summary(entry))
                    .collect::<Vec<_>>()
                    .join("; "),
            ),
            after: None,
        };
        Ok((Some(change), removed.len()))
    })
}

/// Give the credential `name` a new id and secret in one write, keeping its
/// name, level and logs. `expires`: `None` applies the default rule,
/// `Some(None)` means never.
pub(crate) fn replace(
    config_path: &Path,
    now: OffsetDateTime,
    name: &str,
    expires: Option<Option<Date>>,
) -> anyhow::Result<Issued> {
    let secret = credential::generate();
    write_credentials(config_path, now, |api, array| {
        let (index, old) = one_entry(api, name)?;
        let mut entries = api.credentials.clone();
        let entry = entries.get_mut(index).context("the entry went missing")?;
        entry.insert("id".into(), secret.id.clone().into());
        entry.insert("hash".into(), secret.hash.clone().into());
        entry.remove("expires");
        let kept = check_at(&entries, index, now)?;
        let expires = expires.unwrap_or_else(|| {
            credential::default_expiry(kept.level, kept.logs, credential::utc_date(now))
        });
        let entry = entries.get_mut(index).context("the entry went missing")?;
        if let Some(date) = expires {
            entry.insert("expires".into(), toml_date(date)?);
        }
        let credential = check_at(&entries, index, now)?;
        let entry = entries.get(index).context("the entry went missing")?;
        copy_keys(doc_entry(array, name)?, entry, &["id", "hash", "expires"])?;
        let change = Change {
            action: "credential.replace",
            target: secret.id.clone(),
            before: Some(summary(old)),
            after: Some(summary(entry)),
        };
        Ok((Some(change), (credential, api.clone())))
    })
    .map(|(credential, api)| Issued {
        secret,
        credential,
        api,
    })
}

/// What [`set_level`] did.
pub(crate) enum LevelChange {
    /// The credential has that level: nothing written.
    Same,
    /// A lower level, written in place: the secret stays.
    Lowered,
    /// A higher level, with a new secret under the same id.
    Raised(Box<Issued>),
}

/// Set the level of the credential `name`. A raise gives it a new secret
/// under the same id, so a token handed out for the lower level stops
/// working, and keeps its name, logs and expiry; one that never expires,
/// or whose date has passed, gets the default for the new level, and
/// `expires` sets the date. A lower level is written in place. An entry
/// without a valid `level`, or with the replaced `preset` or `mode` key
/// beside one, counts as raised, and those keys go.
pub(crate) fn set_level(
    config_path: &Path,
    now: OffsetDateTime,
    name: &str,
    level: Level,
    expires: Option<Option<Date>>,
) -> anyhow::Result<LevelChange> {
    write_credentials(config_path, now, |api, array| {
        let (index, old) = one_entry(api, name)?;
        let current = current_level(old);
        let raised = current.is_none_or(|current| level > current);
        anyhow::ensure!(
            raised || expires.is_none(),
            "--expires applies only to a raise, which gives a new secret; `warden credential \
             replace {name} --expires DATE` sets it"
        );
        if current == Some(level) {
            return Ok((None, LevelChange::Same));
        }
        let mut entries = api.credentials.clone();
        let entry = entries.get_mut(index).context("the entry went missing")?;
        entry.remove("preset");
        entry.remove("mode");
        entry.insert("level".into(), level.as_str().into());
        let mut keys = vec!["level", "preset", "mode"];
        let secret = raised.then(
            || match raw_str(old, "id").filter(|id| credential::is_id(id)) {
                Some(id) => credential::secret_for(id.to_owned()),
                None => credential::generate(),
            },
        );
        if let Some(secret) = &secret {
            entry.insert("id".into(), secret.id.clone().into());
            entry.insert("hash".into(), secret.hash.clone().into());
            keys.extend(["id", "hash"]);
            // A kept expiry stays as written: the loaded entry holds it as a
            // string, so only a new date is copied back. A kept date that has
            // passed counts as none, or the new token would start expired.
            let kept = entry.get("expires").and_then(credential::parse_date);
            let today = credential::utc_date(now);
            let passed = credential::expiry_state(kept, today) == ExpiryState::Expired;
            if expires.is_some() || !entry.contains_key("expires") || passed {
                let logs = entry.get("logs").and_then(toml::Value::as_bool) == Some(true);
                let date = expires.unwrap_or_else(|| {
                    credential::default_expiry(level, logs, credential::utc_date(now))
                });
                entry.remove("expires");
                if let Some(date) = date {
                    entry.insert("expires".into(), toml_date(date)?);
                }
                keys.push("expires");
            }
        }
        let credential = check_at(&entries, index, now)?;
        let entry = entries.get(index).context("the entry went missing")?;
        copy_keys(doc_entry(array, name)?, entry, &keys)?;
        let change = Change {
            action: "credential.level",
            target: credential.id.clone(),
            before: Some(summary(old)),
            after: Some(summary(entry)),
        };
        let done = match secret {
            Some(secret) => LevelChange::Raised(Box::new(Issued {
                secret,
                credential,
                api: api.clone(),
            })),
            None => LevelChange::Lowered,
        };
        Ok((Some(change), done))
    })
}

/// The level [`set_level`] compares with: `None` for an entry without a
/// valid `level` or with a replaced key beside it, which the loader
/// disables, so any level raises it.
fn current_level(entry: &toml::Table) -> Option<Level> {
    let old = credential::OLD_KEYS
        .iter()
        .any(|key| entry.contains_key(*key));
    raw_str(entry, "level")
        .and_then(Level::parse)
        .filter(|_| !old)
}

/// The level of the entry `name` on disk as [`set_level`] compares it,
/// read without the lock, so a confirm says what the write will do: `None`
/// when the config does not load, no entry has that name or its level does
/// not count. `set_level` reads it again under the lock.
pub(crate) fn level_on_disk(config_path: &Path, name: &str, now: OffsetDateTime) -> Option<Level> {
    let loaded = loader::load_current_config(config_path, now).ok()?;
    let credentials = &loaded.config.api.credentials;
    let entry = credentials
        .iter()
        .find(|entry| raw_str(entry, "name") == Some(name))?;
    current_level(entry)
}

/// The one entry named `name`, with its index.
fn one_entry<'a>(api: &'a ApiConfig, name: &str) -> anyhow::Result<(usize, &'a toml::Table)> {
    let named: Vec<(usize, &toml::Table)> = api
        .credentials
        .iter()
        .enumerate()
        .filter(|(_, entry)| raw_str(entry, "name") == Some(name))
        .collect();
    match named.as_slice() {
        [] => Err(not_found(name)),
        [one] => Ok(*one),
        more => anyhow::bail!(
            "{} entries are named {name}, so all of them are disabled; `warden credential \
             revoke {name}` deletes them",
            more.len()
        ),
    }
}

fn not_found(name: &str) -> anyhow::Error {
    anyhow::anyhow!("no credential named {name:?}; `warden credential list` shows them")
}

/// The master's table for the credential `name`.
fn doc_entry<'a>(
    array: &'a mut ArrayOfTables,
    name: &str,
) -> anyhow::Result<&'a mut toml_edit::Table> {
    array
        .iter_mut()
        .find(|table| table.get("name").and_then(Item::as_str) == Some(name))
        .with_context(|| format!("credential {name} is not in the master config file"))
}

/// Copy `keys` of `entry` into the master's table, removing those `entry`
/// lacks. Other keys and their comments stay as they are.
fn copy_keys(
    table: &mut toml_edit::Table,
    entry: &toml::Table,
    keys: &[&str],
) -> anyhow::Result<()> {
    for key in keys {
        match entry.get(*key) {
            Some(value) => {
                table.insert(key, edit_item(value)?);
            }
            None => {
                table.remove(key);
            }
        }
    }
    Ok(())
}

/// One credential write, for its audit record.
struct Change {
    action: &'static str,
    /// The credential id, or the ids joined with commas.
    target: String,
    before: Option<String>,
    after: Option<String>,
}

/// Load the tree under the write lock for an `[api]` edit. A tree that does
/// not load is [`CandidateInvalid`], with the text `refusal` gives.
pub(super) fn load_for_edit(
    guard: &ConfigWriteLock,
    config_path: &Path,
    now: OffsetDateTime,
    refusal: impl FnOnce(Vec<ConfigError>) -> String,
) -> anyhow::Result<LoadedConfig> {
    loader::load_config_for_schema_under_guard(guard, config_path, TARGET_SCHEMA_VERSION_V5, now)
        .map_err(|errs| CandidateInvalid(refusal(errs)).into())
}

/// The master's text and its format-preserving document. `edits` names
/// the verbs, which edit only the master: `[api]` in an include file is
/// [`CandidateInvalid`].
pub(super) fn master_doc(
    guard: &ConfigWriteLock,
    config_path: &Path,
    loaded: &LoadedConfig,
    edits: &str,
) -> anyhow::Result<(String, DocumentMut)> {
    if let Some((file, _)) = loaded
        .provenance
        .get("api")
        .filter(|(file, _)| *file != loaded.master_path)
    {
        return Err(CandidateInvalid(format!(
            "[api] is in {}; {edits} only the master config, move [api] there",
            terminal_safe(&file.display().to_string())
        ))
        .into());
    }
    let shown = |path: &Path| terminal_safe(&path.display().to_string()).into_owned();
    let (_, raw) = read_or_empty_locked(guard, config_path, config_path)?;
    let raw = raw.ok_or_else(|| anyhow::anyhow!("cannot read {}", shown(config_path)))?;
    let doc = raw
        .parse::<DocumentMut>()
        .with_context(|| format!("cannot parse {} as TOML", shown(config_path)))?;
    Ok((raw, doc))
}

/// Claim the config tree, load it, let `edit` change `[[api.credentials]]`
/// in the master's format-preserving document, then validate, promote and
/// record the write. `edit` reads the loaded `[api]` and returns no change
/// when there is nothing to write.
///
/// A config that does not load, `[api]` in an include file, or a result the
/// validator refuses comes back as [`CandidateInvalid`], so the verb exits 2.
fn write_credentials<T>(
    config_path: &Path,
    now: OffsetDateTime,
    edit: impl FnOnce(&ApiConfig, &mut ArrayOfTables) -> anyhow::Result<(Option<Change>, T)>,
) -> anyhow::Result<T> {
    let guard = acquire_for_write(config_path)?;
    let loaded = load_for_edit(&guard, config_path, now, |errs| {
        format!("{} — nothing written", cannot_load(config_path, errs))
    })?;
    let (raw, mut doc) = master_doc(&guard, config_path, &loaded, "credential verbs edit")?;
    let (change, value) = edit(&loaded.config.api, credentials_mut(&mut doc)?)?;
    let Some(change) = change else {
        return Ok(value);
    };
    let content = doc.to_string();
    let (pre_hash, post_hash) = (
        hex::encode(Sha256::digest(&raw)),
        hex::encode(Sha256::digest(&content)),
    );
    let prepared = prepare_raw_validated_single_locked(&guard, config_path, config_path, content)?;
    commit_prevalidated_single_write(prepared)?;
    let master = guard.canonical_master().to_path_buf();
    drop(guard);
    persist_cli_mutation_audit(&master, || {
        let mut record = AuditRecord::new(AuditEvent::CliMutation, AuditResult::Ok)
            .with_uid(current_uid())
            .with_action(change.action)
            .with_scope("api")
            .with_target_id(change.target)
            .with_files([&master])
            .with_pre_hash(Some(pre_hash))
            .with_post_hash(Some(post_hash));
        if let Some(before) = change.before {
            record = record.with_fields_before(before);
        }
        if let Some(after) = change.after {
            record = record.with_fields_after(after);
        }
        record
    });
    Ok(value)
}

pub(super) fn credentials_mut(doc: &mut DocumentMut) -> anyhow::Result<&mut ArrayOfTables> {
    table_mut(doc, "api")?
        .entry("credentials")
        .or_insert(Item::ArrayOfTables(ArrayOfTables::new()))
        .as_array_of_tables_mut()
        .context("`api.credentials` must be written as [[api.credentials]] tables")
}

/// Exit 2 with the message for a config that does not load or a write the
/// validator refuses; any other error stays an error.
pub(super) fn exit_for(error: anyhow::Error) -> anyhow::Result<i32> {
    match error.downcast_ref::<CandidateInvalid>() {
        Some(_) => {
            eprintln!("{}", failure_text(&error));
            Ok(CONFIG)
        }
        None => Err(error),
    }
}

/// What a failed write says: the refusal [`exit_for`] prints for a config
/// that does not load or a write the validator refuses, else the error and
/// its causes on one line.
pub(crate) fn failure_text(error: &anyhow::Error) -> String {
    match error.downcast_ref::<CandidateInvalid>() {
        Some(invalid) => invalid.to_string(),
        None => format!("{error:#}"),
    }
}

/// Refuse a name or access no new entry can have.
pub(crate) fn check_new(name: &str, level: Level, now: OffsetDateTime) -> anyhow::Result<()> {
    let entry = new_entry(name, &credential::generate(), level, false, None)?;
    check_entry(&as_table(&entry), now).map(drop)
}

/// A new entry's keys, in the order they are written.
fn new_entry(
    name: &str,
    secret: &NewSecret,
    level: Level,
    logs: bool,
    expires: Option<Date>,
) -> anyhow::Result<Vec<(&'static str, toml::Value)>> {
    let mut fields = vec![
        ("name", name.into()),
        ("id", secret.id.clone().into()),
        ("hash", secret.hash.clone().into()),
        ("level", level.as_str().into()),
        ("logs", logs.into()),
    ];
    if let Some(date) = expires {
        fields.push(("expires", toml_date(date)?));
    }
    Ok(fields)
}

fn as_table(fields: &[(&str, toml::Value)]) -> toml::Table {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), value.clone()))
        .collect()
}

/// A TOML local date, the form `expires` is written in.
fn toml_date(date: Date) -> anyhow::Result<toml::Value> {
    Ok(toml::Value::Datetime(toml::value::Datetime {
        date: Some(toml::value::Date {
            year: u16::try_from(date.year()).context("expiry year out of range")?,
            month: u8::from(date.month()),
            day: date.day(),
        }),
        time: None,
        offset: None,
    }))
}

/// Type an entry with the daemon's parser, so the CLI never writes one the
/// daemon would disable.
fn check_entry(entry: &toml::Table, now: OffsetDateTime) -> anyhow::Result<Credential> {
    check_at(std::slice::from_ref(entry), 0, now)
}

/// [`check_entry`] for `entries[index]`, beside the other entries.
fn check_at(
    entries: &[toml::Table],
    index: usize,
    now: OffsetDateTime,
) -> anyhow::Result<Credential> {
    let (valid, issues) = credential::parse_entries(entries, now);
    if let Some(issue) = issues
        .into_iter()
        .find(|issue| issue.index == index && issue.skipped())
    {
        match &issue.problem {
            EntryProblem::BadName => {
                anyhow::bail!("NAME must be 1-32 characters of a-z, 0-9 and -")
            }
            _ => anyhow::bail!("the entry would be disabled: {issue}"),
        }
    }
    let id = entries.get(index).and_then(|entry| raw_str(entry, "id"));
    valid
        .into_iter()
        .find(|credential| Some(credential.id.as_str()) == id)
        .context("the entry did not load")
}

/// [`value_to_item`], except for a date, which that helper writes as a string.
fn edit_item(value: &toml::Value) -> anyhow::Result<Item> {
    match value {
        toml::Value::Datetime(date) => Ok(toml_edit::value(*date)),
        other => value_to_item(other),
    }
}

pub(super) fn raw_str<'a>(entry: &'a toml::Table, key: &str) -> Option<&'a str> {
    entry.get(key).and_then(toml::Value::as_str)
}

/// The audit text of an entry: its known keys except `hash`. A hand-written
/// entry can hold anything, so each value is cut and scrubbed.
fn summary(entry: &toml::Table) -> String {
    SHOWN_KEYS
        .iter()
        .filter_map(|key| {
            entry.get(*key).map(|value| match value {
                toml::Value::String(text) => {
                    format!("{key}={}", toml::Value::from(clean_client_field(text)))
                }
                other => format!("{key}={}", clean_client_field(&other.to_string())),
            })
        })
        .collect::<Vec<_>>()
        .join(" ")
}

// shortcut: the level is checked here, not by clap, so the exit-code fence
// can build its arguments; use a clap value enum once it maps them.
pub(super) fn parse_level(value: &str) -> anyhow::Result<Level> {
    Level::parse(value).ok_or_else(|| {
        anyhow::anyhow!("--level must be read-only, ask-for-approval or automatic, not {value:?}")
    })
}

/// `--expires`: a date after today (UTC), or `never` (`None`).
pub(super) fn parse_expires(value: &str, today: Date) -> anyhow::Result<Option<Date>> {
    if value == "never" {
        return Ok(None);
    }
    let date = Date::parse(
        value,
        time::macros::format_description!("[year]-[month]-[day]"),
    )
    .map_err(|_| {
        anyhow::anyhow!("--expires must be a date (YYYY-MM-DD) or never, not {value:?}")
    })?;
    anyhow::ensure!(
        date > today,
        "--expires {} is not after today ({} UTC): the credential would never work",
        day(date),
        day(today)
    );
    Ok(Some(date))
}

/// `--logs`: the flag wins; without it a terminal is asked and anything
/// else answers no, so a script never grants query-log rows by accident.
fn logs_choice(
    given: Option<bool>,
    terminal: bool,
    ask: impl FnOnce() -> anyhow::Result<bool>,
) -> anyhow::Result<bool> {
    match given {
        Some(logs) => Ok(logs),
        None if terminal => ask(),
        None => Ok(false),
    }
}

pub(super) fn ask_logs() -> anyhow::Result<bool> {
    use std::io::{BufRead, Write};
    eprint!("Let this credential read query-log rows (logs:read)? [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("reading the answer from stdin")?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// The SHA-256 of the leaf the listener serves, the operator's own
/// certificate or the generated one. `None` on plain HTTP; the warning when
/// the pair cannot be read here.
fn pin(api: &ApiConfig) -> Result<Option<String>, String> {
    crate::api::agent_tls::describe(api, OffsetDateTime::now_utc())
        .map(|leaf| leaf.map(|leaf| leaf.sha256_hex))
        .map_err(|error| unread_pin(api, &error))
}

/// The warning for a pair that does not load: the certificate file and
/// why, since `warden agent cert show` would fail the same way.
fn unread_pin(api: &ApiConfig, error: &anyhow::Error) -> String {
    let cert = api.tls_cert.as_deref().map_or_else(
        || "[api] tls_cert".to_string(),
        |cert| cert.display().to_string(),
    );
    terminal_safe(&format!(
        "warning: no WARDEN_TLS_SHA256 below: the certificate {cert} does not load: {error:#}"
    ))
    .into_owned()
}

/// Why the config at `config_path` did not load. An error can quote a file
/// name or a line from any file of the tree, so the path and each line are
/// made safe for the terminal; line by line, so a parse error keeps the line
/// breaks of its snippet.
pub(super) fn cannot_load(config_path: &Path, errs: Vec<ConfigError>) -> String {
    format!(
        "cannot load {}: {}",
        terminal_safe(&config_path.display().to_string()),
        format_errs_flat(errs)
    )
}

/// `listen` as a client dials it: a wildcard listen has no address to
/// dial, so it reads `HOST:port` for the reader to replace. A mapped
/// address reads as the IPv4 address the certificate names.
pub(crate) fn dial_address(listen: SocketAddr) -> String {
    let ip = listen.ip().to_canonical();
    if ip.is_unspecified() {
        format!("HOST:{}", listen.port())
    } else {
        SocketAddr::new(ip, listen.port()).to_string()
    }
}

/// The `.env` block the warden-mcp package reads. `fingerprint` is the
/// SHA-256 of the agent certificate; without it the block points at the
/// warning `pin` printed.
pub(super) fn env_block(api: &ApiConfig, token: &str, fingerprint: Option<&str>) -> String {
    let https = api.tls_cert.is_some() || !api.listen.ip().to_canonical().is_loopback();
    let scheme = if https { "https" } else { "http" };
    let mut out = String::from("# ~/.config/warden-mcp/.env, mode 0600\n");
    if api.listen.ip().to_canonical().is_unspecified() {
        out.push_str("# replace HOST with an address of this host the client can reach\n");
    }
    out.push_str(&format!(
        "WARDEN_URL={scheme}://{}/mcp\n",
        dial_address(api.listen)
    ));
    out.push_str(&format!("WARDEN_TOKEN={token}\n"));
    if https {
        match fingerprint {
            Some(fingerprint) => out.push_str(&format!("WARDEN_TLS_SHA256={fingerprint}\n")),
            None => out.push_str(
                "# WARDEN_TLS_SHA256: the certificate does not load, see the warning above\n",
            ),
        }
    }
    out
}

/// What `add` says after the block while `[api] mcp_enabled` is off: the
/// `warden agent enable` that turns agent access on and keeps credential
/// `name`. It has no `--level`, `--logs` or `--allow-from`, so enable keeps
/// the credential and the sources already configured. With the REST API on,
/// enable must take its `[api] listen`. Without it the listen is the
/// operator's choice, so the URL and the pin in the block can change. An IPv6
/// listen is single-quoted: a shell would read its `[...]` as a pattern.
fn access_off_line(api: &ApiConfig, name: &str) -> Option<String> {
    if api.mcp_enabled {
        return None;
    }
    let lead = "Agent access is off: agents cannot connect until you run `warden agent enable";
    if !api.enabled {
        return Some(format!(
            "{lead} --listen ADDR:PORT --name {name}`. Then set WARDEN_URL and \
             WARDEN_TLS_SHA256 in the block to the URL and the fingerprint it prints."
        ));
    }
    let loopback = if api.listen.ip().to_canonical().is_loopback() {
        " --loopback"
    } else {
        ""
    };
    let listen = match api.listen {
        SocketAddr::V6(listen) => format!("'{listen}'"),
        SocketAddr::V4(listen) => listen.to_string(),
    };
    Some(format!(
        "{lead} --listen {listen}{loopback} --name {name}`."
    ))
}

fn list(config_path: &Path, json: bool, now: OffsetDateTime) -> anyhow::Result<i32> {
    let loaded = match loader::load_current_config(config_path, now) {
        Ok(loaded) => loaded,
        Err(errs) => {
            eprintln!("{}", cannot_load(config_path, errs));
            return Ok(CONFIG);
        }
    };
    let state_dir = crate::config::state_dir::for_config_parent(
        loaded.master_path.parent().unwrap_or(Path::new(".")),
    );
    let usage = usage::read_snapshot(&state_dir).unwrap_or_else(|error| {
        eprintln!("warning: last use and locks are not shown: {error:#}");
        UsageSnapshot::default()
    });
    let (credentials, issues) = credential::parse_entries(&loaded.config.api.credentials, now);
    let disabled: Vec<&EntryIssue> = issues.iter().filter(|issue| issue.skipped()).collect();
    if json {
        let value = list_json(&credentials, &disabled, &usage, now);
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        print!("{}", render_list(&credentials, &disabled, &usage, now));
    }
    Ok(SUCCESS)
}

fn render_list(
    credentials: &[Credential],
    disabled: &[&EntryIssue],
    usage: &UsageSnapshot,
    now: OffsetDateTime,
) -> String {
    if credentials.is_empty() && disabled.is_empty() {
        return "No agent credentials. Add one with \
                `warden credential add NAME --level read-only`.\n"
            .into();
    }
    let today = credential::utc_date(now);
    let mut out = String::new();
    for credential in credentials {
        let used = usage.credentials.get(&credential.id);
        out.push_str(&format!("{}\n", describe(credential)));
        out.push_str(&format!(
            "  last use: {}\n",
            used.map_or_else(|| "never".into(), last_use)
        ));
        for warning in warnings(credential, used, today) {
            out.push_str(&format!("  warning: {warning}\n"));
        }
        for lock in live_locks(used, now) {
            out.push_str(&format!(
                "  locked: {} until {}\n",
                lock.peer,
                timestamp(lock.until)
            ));
        }
    }
    for issue in disabled {
        out.push_str(&format!("warning: {issue}\n"));
    }
    out.push_str(&match usage.saved_at {
        Some(at) => format!("Last use and locks as of {}.\n", timestamp(at)),
        None => "No use recorded yet.\n".into(),
    });
    out
}

fn list_json(
    credentials: &[Credential],
    disabled: &[&EntryIssue],
    usage: &UsageSnapshot,
    now: OffsetDateTime,
) -> serde_json::Value {
    let today = credential::utc_date(now);
    let rows: Vec<serde_json::Value> = credentials
        .iter()
        .map(|credential| {
            let used = usage.credentials.get(&credential.id);
            let state = credential::expiry_state(credential.expires, today);
            serde_json::json!({
                "name": credential.name,
                "id": credential.id,
                "level": credential.level.as_str(),
                "logs": credential.logs,
                "expires": credential.expires.map(day),
                "expired": state == ExpiryState::Expired,
                "expires_in_days": match state {
                    ExpiryState::Soon { days } => Some(days),
                    _ => None,
                },
                "applies_per_hour": credential.applies_per_hour,
                "last_used": used.and_then(|used| used.last_used).map(timestamp),
                "peer": used.and_then(|used| used.peer).map(|peer| peer.to_string()),
                "client_name": used.and_then(|used| used.client_name.as_deref()).map(clean_client_field),
                "client_version": used.and_then(|used| used.client_version.as_deref()).map(clean_client_field),
                "skips_confirm": used.is_some_and(|used| skips_confirm(credential, used)),
                "locks": live_locks(used, now)
                    .map(|lock| serde_json::json!({
                        "peer": lock.peer.to_string(),
                        "until": timestamp(lock.until),
                    }))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    serde_json::json!({
        "credentials": rows,
        "disabled": disabled.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "as_of": usage.saved_at.map(timestamp),
    })
}

pub(crate) fn describe(credential: &Credential) -> String {
    format!(
        "{} (id {}): {}, query-log rows {}, expires {}",
        credential.name,
        credential.id,
        credential.level.as_str(),
        if credential.logs { "yes" } else { "no" },
        credential.expires.map_or_else(|| "never".into(), day)
    )
}

fn last_use(used: &CredentialUsage) -> String {
    let Some(at) = used.last_used else {
        return "never".into();
    };
    let mut text = timestamp(at);
    if let Some(peer) = used.peer {
        text.push_str(&format!(" from {peer}"));
    }
    // The state file holds the cleaned form already; clean again on read,
    // since any process that can write the file can put anything in it.
    if let Some(name) = &used.client_name {
        text.push_str(&format!(" by {}", clean_client_field(name)));
        if let Some(version) = &used.client_version {
            text.push_str(&format!(" {}", clean_client_field(version)));
        }
    }
    text
}

fn warnings(credential: &Credential, used: Option<&CredentialUsage>, today: Date) -> Vec<String> {
    let mut out = Vec::new();
    match credential::expiry_state(credential.expires, today) {
        ExpiryState::Soon { days } => out.push(format!(
            "expires in {days} day{}; run `warden credential replace {}`",
            if days == 1 { "" } else { "s" },
            credential.name
        )),
        ExpiryState::Expired => out.push(format!(
            "expired, its secret is refused; run `warden credential replace {}`",
            credential.name
        )),
        ExpiryState::None => {}
    }
    if used.is_some_and(|used| skips_confirm(credential, used)) {
        let (major, minor, patch) = CONFIRM_PROMPT_SINCE;
        out.push(format!(
            "this Claude Code skips the confirm prompt; update it to {major}.{minor}.{patch} or \
             newer"
        ));
    }
    out
}

/// An Automatic credential last used by a Claude Code that does not show
/// the confirm prompt.
fn skips_confirm(credential: &Credential, used: &CredentialUsage) -> bool {
    // shortcut: the server applies the same rule on connect with its own copy;
    // call one shared function once the server has it.
    credential.level == Level::Automatic
        && used.client_name.as_deref() == Some("claude-code")
        && used
            .client_version
            .as_deref()
            .and_then(version)
            .is_some_and(|version| version < CONFIRM_PROMPT_SINCE)
}

/// `major.minor.patch`, each part read up to its first non-digit, so
/// `2.1.150-beta` is `(2, 1, 150)`. Anything else is unknown.
fn version(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.splitn(3, '.').map(|part| {
        part.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse::<u32>()
            .ok()
    });
    Some((parts.next()??, parts.next()??, parts.next()??))
}

fn live_locks(
    used: Option<&CredentialUsage>,
    now: OffsetDateTime,
) -> impl Iterator<Item = &usage::PeerLock> {
    used.into_iter()
        .flat_map(|used| &used.locks)
        .filter(move |lock| lock.until > now)
}

/// `YYYY-MM-DD`, the form `[[api.credentials]] expires` takes.
pub(crate) fn day(date: Date) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

pub(crate) fn timestamp(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_else(|_| at.to_string())
}

/// What became of the reload request after a write.
#[derive(Debug)]
pub(crate) enum Applied {
    /// The daemon took the request, which does not say the reload succeeded.
    /// The note is the daemon's warning when the reload left part of it off.
    Sent(Option<String>),
    /// No daemon runs: the change applies when it starts.
    NotRunning,
    Failed(String),
}

/// Ask the daemon to reload over IPC, or with SIGHUP when this host has no
/// admin token (an agent-only host), the daemon refused it, or no daemon
/// answered but one may still run. The socket comes from the config just
/// written, so a broken config never sends the request to a fallback socket.
pub(crate) async fn reload(config_path: &Path, pid_file: &Path, now: OffsetDateTime) -> Applied {
    let socket_path = match loader::load_current_config(config_path, now) {
        Ok(loaded) => loaded.config.socket.path,
        Err(errs) => return Applied::Failed(cannot_load(config_path, errs)),
    };
    settle(
        attempt_reload(&socket_path).await,
        || pid_file_state(pid_file),
        || present(pid_file) || present(&socket_path),
        || send_signal(pid_file, "HUP"),
    )
}

/// A path that cannot be probed counts as there: an unsearchable directory
/// may hide a running daemon.
fn present(path: &Path) -> bool {
    path.try_exists().unwrap_or(true)
}

/// What a reload outcome comes to, with `hup` sending SIGHUP. No daemon runs
/// only when the pid file is unlocked or neither it nor the socket is there
/// (see [`present`]): a pid file that cannot be probed proves nothing, and a
/// busy daemon that times out is unreachable too.
fn settle(
    outcome: ReloadOutcome,
    pid_state: impl Fn() -> PidFileState,
    files_exist: impl Fn() -> bool,
    hup: impl FnOnce() -> anyhow::Result<i32>,
) -> Applied {
    let gone = || pid_state() == PidFileState::Unlocked || !files_exist();
    // The daemon refused the admin token: it was regenerated on one side
    // only, or the daemon has none. SIGHUP needs no token.
    let refused_token = looks_like_auth_mismatch(&outcome);
    let note = partial_reload_warning(&outcome);
    let refused = match outcome {
        // Still running, or the reply was lost: the daemon has the request,
        // so a SIGHUP would only start a second reload.
        ReloadOutcome::Reloaded
        | ReloadOutcome::ReloadedWithoutApi(_)
        | ReloadOutcome::ReloadedNeedsRestart(_)
        | ReloadOutcome::Pending => return Applied::Sent(note),
        ReloadOutcome::ReloadFailed(reason) if !refused_token => return Applied::Failed(reason),
        ReloadOutcome::DaemonUnreachable if gone() => return Applied::NotRunning,
        ReloadOutcome::ReloadFailed(reason) => Some(reason),
        ReloadOutcome::DaemonUnreachable | ReloadOutcome::NoToken { .. } => None,
    };
    match (hup(), refused) {
        (Ok(_), _) => Applied::Sent(None),
        // The daemon answered, so it runs whatever the files say.
        (Err(error), Some(reason)) => Applied::Failed(format!(
            "{}; SIGHUP failed too: {error:#}",
            reason.trim_end_matches('.')
        )),
        (Err(_), None) if gone() => Applied::NotRunning,
        (Err(error), None) => Applied::Failed(format!("{error:#}")),
    }
}

/// Tell the operator what the reload request did: [`reload_lines`] on
/// stdout and stderr. False when the reload failed.
pub(super) fn report(applied: Applied, until: &str) -> bool {
    let (out, err, reloaded) = reload_lines(&applied, until);
    for line in out {
        println!("{line}");
    }
    for line in err {
        eprintln!("{line}");
    }
    reloaded
}

/// What the reload request did, as stdout and stderr lines, and false when
/// the reload failed. `until` names what stays in force until a reload
/// succeeds. It prints nothing.
pub(crate) fn reload_lines(applied: &Applied, until: &str) -> (Vec<String>, Vec<String>, bool) {
    match applied {
        Applied::Sent(note) => (
            vec![format!(
                "reload sent; run warden status and read the daemon log to confirm it \
                 applied; {until}"
            )],
            note.iter().cloned().collect(),
            true,
        ),
        Applied::NotRunning => (
            vec!["the daemon is not running; the change applies when it starts".into()],
            Vec::new(),
            true,
        ),
        Applied::Failed(reason) => (
            Vec::new(),
            vec![
                format!("reload failed: {reason}"),
                after_failure(reason, until),
            ],
            false,
        ),
    }
}

/// The advice after a failed reload. The daemon applies the agent
/// credentials before the checks that can still refuse the reload, and
/// its reason says so; `until` is then no longer true.
fn after_failure(reason: &str, until: &str) -> String {
    use crate::ipc::errors::{RELOAD_CREDENTIALS_APPLIED, RELOAD_REST_APPLIED};
    if reason.contains(RELOAD_CREDENTIALS_APPLIED) || reason.contains(RELOAD_REST_APPLIED) {
        "the credential change is live, but the daemon refused part of the reload; \
         fix the reason above, then run `warden reload`"
            .into()
    } else {
        format!("{until}; fix the reason above, then run `warden reload`")
    }
}

pub(super) fn code(reloaded: bool) -> i32 {
    if reloaded {
        SUCCESS
    } else {
        FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::auth_token::NO_TOKEN_CONFIGURED_MSG;
    use crate::ipc::errors::{IPC_ERROR_RELOAD_CHANNEL_CLOSED, IPC_ERROR_TOKEN_MISMATCH};
    use crate::mcp::usage::CLIENT_FIELD_MAX;
    use std::path::PathBuf;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-11-02 12:00 UTC);

    /// A master with comments and other `[api]` keys that every write must
    /// keep.
    const MASTER: &str = r#"schema_version = 5

[server]
listen = "127.0.0.1:15353"
default_profile = "default"

# The REST API stays on loopback.
[api]
listen = "127.0.0.1:8053" # agents connect here
rate_limit_per_minute = 120

[[blocklists]]
id = "privacy-ads"
display_name = "Privacy: ads"
url = "https://lists.purge.cc/privacy/ads.txt"

[profiles.default]
display_name = "Default"

[upstream]
servers = ["192.0.2.1:53"]
"#;

    fn master(dir: &tempfile::TempDir, body: &str) -> PathBuf {
        let path = dir.path().join("config.toml");
        std::fs::write(&path, body).unwrap();
        path
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    fn read_only(path: &Path, name: &str) -> anyhow::Result<Issued> {
        add(path, NOW, name, Level::ReadOnly, false, None)
    }

    fn loaded_credentials(path: &Path) -> Vec<Credential> {
        let loaded = loader::load_current_config(path, NOW).unwrap();
        credential::parse_entries(&loaded.config.api.credentials, NOW).0
    }

    fn api(listen: &str, tls: bool) -> ApiConfig {
        ApiConfig {
            listen: listen.parse().unwrap(),
            tls_cert: tls.then(|| PathBuf::from("/etc/purge-warden/agent.pem")),
            ..Default::default()
        }
    }

    fn typed(name: &str, level: Level, expires: Option<Date>) -> Credential {
        Credential {
            id: "abcdefgh2345".into(),
            name: name.into(),
            hash: "c".repeat(64),
            level,
            logs: false,
            expires,
            applies_per_hour: None,
        }
    }

    fn used_by(name: &str, version: &str) -> CredentialUsage {
        CredentialUsage {
            last_used: Some(NOW),
            peer: Some("192.0.2.5".parse().unwrap()),
            client_name: Some(name.into()),
            client_version: Some(version.into()),
            locks: Vec::new(),
        }
    }

    #[test]
    fn add_keeps_other_api_keys_and_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        let added = read_only(&path, "laptop").unwrap();

        let text = read(&path);
        for line in MASTER.lines() {
            assert!(text.contains(line), "lost {line:?} in:\n{text}");
        }
        assert!(text.contains("[[api.credentials]]"), "{text}");
        assert_eq!(loaded_credentials(&path), [added.credential]);
    }

    #[test]
    fn the_secret_is_in_neither_the_config_nor_the_audit_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        let added = read_only(&path, "laptop").unwrap();
        let secret = added.secret.token.rsplit('_').next().unwrap();

        let config = read(&path);
        assert!(!config.contains(secret), "the secret leaked: {config}");
        assert!(config.contains(&added.secret.hash));

        let record = super::super::audit_emit::last_record(&path);
        assert_eq!(record.action.as_deref(), Some("credential.add"));
        assert_eq!(record.scope.as_deref(), Some("api"));
        assert_eq!(record.target_id.as_deref(), Some(added.secret.id.as_str()));
        let after = record.fields_after.unwrap();
        assert!(after.contains("name=\"laptop\""), "{after}");
        assert!(after.contains("level=\"read-only\""), "{after}");
        let log = read(&super::super::audit::audit_log_path_for(&path));
        assert!(!log.contains(secret), "the secret leaked: {log}");
        assert!(!log.contains(&added.secret.hash), "the hash leaked: {log}");
    }

    #[test]
    fn add_writes_the_level_and_the_default_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        let today = credential::utc_date(NOW);
        let in_90_days = today + time::Duration::days(90);

        let ask = add(&path, NOW, "mg", Level::AskForApproval, false, None).unwrap();
        assert_eq!(ask.credential.level, Level::AskForApproval);
        assert_eq!(ask.credential.expires, Some(in_90_days));
        let auto = add(&path, NOW, "auto", Level::Automatic, false, None).unwrap();
        assert_eq!(auto.credential.expires, Some(in_90_days));
        let logs = add(&path, NOW, "ro-logs", Level::ReadOnly, true, None).unwrap();
        assert_eq!(logs.credential.expires, Some(in_90_days));
        let plain = read_only(&path, "ro").unwrap();
        assert_eq!(plain.credential.expires, None);
        let never = add(&path, NOW, "never", Level::Automatic, false, Some(None)).unwrap();
        assert_eq!(never.credential.expires, None);

        let text = read(&path);
        assert!(text.contains("level = \"ask-for-approval\""), "{text}");
        assert!(text.contains("level = \"automatic\""), "{text}");
        assert!(
            !text.contains("preset") && !text.contains("mode ="),
            "{text}"
        );
        assert!(
            text.contains(&format!("expires = {}\n", day(in_90_days))),
            "{text}"
        );
        assert_eq!(loaded_credentials(&path).len(), 5);
    }

    #[test]
    fn add_refuses_a_taken_name_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        read_only(&path, "laptop").unwrap();
        let before = read(&path);

        let error = read_only(&path, "laptop").err().unwrap();
        assert!(error.to_string().contains("exists"), "{error}");
        assert!(read_only(&path, "Laptop").is_err(), "a bad name is refused");
        assert_eq!(read(&path), before);
    }

    #[test]
    fn flags_are_checked_before_anything_is_written() {
        let today = credential::utc_date(NOW);
        assert_eq!(parse_expires("never", today).unwrap(), None);
        assert_eq!(
            parse_expires("2027-01-26", today).unwrap(),
            Some(time::macros::date!(2027 - 01 - 26))
        );
        assert!(parse_expires(&day(today), today).is_err(), "today");
        assert!(parse_expires("2027-1-26", today).is_err());
        assert!(parse_expires("tomorrow", today).is_err());
        for level in Level::ALL {
            assert_eq!(parse_level(level.as_str()).unwrap(), level);
        }
        assert_eq!(
            parse_level("manage").unwrap_err().to_string(),
            "--level must be read-only, ask-for-approval or automatic, not \"manage\""
        );
    }

    #[test]
    fn a_broken_config_exits_2_and_is_not_written() {
        let dir = tempfile::tempdir().unwrap();
        let broken = MASTER.replace(
            "default_profile = \"default\"",
            "default_profile = \"none\"",
        );
        let path = master(&dir, &broken);

        let error = read_only(&path, "laptop").err().unwrap();
        assert_eq!(exit_for(error).unwrap(), CONFIG);
        let error = revoke(&path, NOW, "laptop").err().unwrap();
        assert_eq!(exit_for(error).unwrap(), CONFIG);
        let error = replace(&path, NOW, "laptop", None).err().unwrap();
        assert_eq!(exit_for(error).unwrap(), CONFIG);
        let error = set_level(&path, NOW, "laptop", Level::Automatic, None)
            .err()
            .unwrap();
        assert_eq!(exit_for(error).unwrap(), CONFIG);
        assert_eq!(list(&path, true, NOW).unwrap(), CONFIG);
        assert_eq!(read(&path), broken);
    }

    #[test]
    fn revoke_deletes_every_entry_of_the_name_and_records_the_ids() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        let laptop = read_only(&path, "laptop").unwrap();
        let other = read_only(&path, "other").unwrap();

        assert_eq!(revoke(&path, NOW, "laptop").unwrap(), 1);
        let text = read(&path);
        assert!(!text.contains(&laptop.secret.id), "{text}");
        assert_eq!(loaded_credentials(&path), [other.credential]);
        let record = super::super::audit_emit::last_record(&path);
        assert_eq!(record.action.as_deref(), Some("credential.revoke"));
        assert_eq!(record.target_id.as_deref(), Some(laptop.secret.id.as_str()));
        let before = record.fields_before.unwrap();
        assert!(before.contains("name=\"laptop\""), "{before}");
        assert!(!before.contains(&laptop.secret.hash), "{before}");

        revoke(&path, NOW, "other").unwrap();
        let text = read(&path);
        assert!(!text.contains("[[api.credentials]]"), "{text}");
        for line in MASTER.lines() {
            assert!(text.contains(line), "lost {line:?} in:\n{text}");
        }
    }

    #[test]
    fn revoke_of_an_unknown_name_fails_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        let error = revoke(&path, NOW, "nobody").err().unwrap();
        assert!(error.downcast_ref::<CandidateInvalid>().is_none());
        assert!(error.to_string().contains("no credential named"), "{error}");
        assert_eq!(read(&path), MASTER);
    }

    #[test]
    fn list_json_has_no_hash() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        let added = read_only(&path, "laptop").unwrap();
        let credentials = loaded_credentials(&path);

        let value = list_json(&credentials, &[], &UsageSnapshot::default(), NOW);
        let text = value.to_string();
        assert!(!text.contains(&added.secret.hash), "{text}");
        assert!(!text.contains("\"hash\""), "{text}");
        assert_eq!(value["credentials"][0]["id"], added.secret.id.as_str());
        assert_eq!(value["credentials"][0]["level"], "read-only");
        assert!(value["credentials"][0].get("preset").is_none(), "{value}");
        assert!(value["credentials"][0].get("mode").is_none(), "{value}");
        let rendered = render_list(&credentials, &[], &UsageSnapshot::default(), NOW);
        assert!(!rendered.contains(&added.secret.hash), "{rendered}");
    }

    #[test]
    fn list_shows_disabled_entries_as_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        let added = read_only(&path, "laptop").unwrap();
        let text = read(&path).replace("logs = false", "logs = false\nexpire = 2027-01-26");
        std::fs::write(&path, text).unwrap();

        let loaded = loader::load_current_config(&path, NOW).unwrap();
        let (credentials, issues) = credential::parse_entries(&loaded.config.api.credentials, NOW);
        let disabled: Vec<&EntryIssue> = issues.iter().filter(|i| i.skipped()).collect();
        let rendered = render_list(&credentials, &disabled, &UsageSnapshot::default(), NOW);
        assert!(rendered.contains("unknown key `expire`"), "{rendered}");
        assert!(!rendered.contains(&added.secret.id), "{rendered}");
    }

    #[test]
    fn a_hostile_client_name_prints_cleaned_and_cut() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        let added = read_only(&path, "laptop").unwrap();
        let hostile = format!("\u{1b}[2K\u{202E}{}", "x".repeat(10 * 1024));
        let state = serde_json::json!({
            "version": 1,
            "saved_at": "2026-11-02T11:59:00Z",
            "credentials": { added.secret.id.clone(): {
                "last_used": "2026-11-02T11:58:00Z",
                "peer": "192.0.2.5",
                "client_name": hostile,
                "client_version": hostile,
            }},
        });
        std::fs::create_dir_all(dir.path().join(".warden-agent-state")).unwrap();
        std::fs::write(
            dir.path()
                .join(".warden-agent-state/credentials_state.json"),
            state.to_string(),
        )
        .unwrap();

        let usage = usage::read_snapshot(dir.path()).unwrap();
        let credentials = loaded_credentials(&path);
        let rendered = render_list(&credentials, &[], &usage, NOW);
        let json = list_json(&credentials, &[], &usage, NOW);
        for text in [rendered.clone(), json.to_string()] {
            assert!(!text.contains('\u{1b}'), "{text}");
            assert!(!text.contains('\u{202E}'), "{text}");
        }
        let name = json["credentials"][0]["client_name"].as_str().unwrap();
        assert_eq!(name.chars().count(), CLIENT_FIELD_MAX);
        let line = rendered.lines().nth(1).unwrap();
        assert!(line.contains("from 192.0.2.5 by"), "{line}");
        assert!(line.chars().count() < 3 * CLIENT_FIELD_MAX, "{line}");
    }

    #[test]
    fn the_expiry_warning_starts_14_days_out() {
        let today = credential::utc_date(NOW);
        let warns = |days: i64| {
            let expires = Some(today + time::Duration::days(days));
            let credential = typed("laptop", Level::ReadOnly, expires);
            warnings(&credential, None, today)
        };
        assert!(warns(15).is_empty());
        assert_eq!(
            warns(14),
            ["expires in 14 days; run `warden credential replace laptop`"]
        );
        assert_eq!(
            warns(1),
            ["expires in 1 day; run `warden credential replace laptop`"]
        );
        assert!(warns(0)[0].starts_with("expired"), "{:?}", warns(0));
        let never = typed("laptop", Level::ReadOnly, None);
        assert!(warnings(&never, None, today).is_empty());

        let soon = typed(
            "laptop",
            Level::ReadOnly,
            Some(today + time::Duration::days(3)),
        );
        let rendered = render_list(&[soon], &[], &UsageSnapshot::default(), NOW);
        assert!(
            rendered.contains("  warning: expires in 3 days"),
            "{rendered}"
        );
    }

    #[test]
    fn an_old_claude_code_on_an_automatic_credential_warns() {
        let automatic = typed("auto", Level::Automatic, None);
        let ask = typed("mg", Level::AskForApproval, None);
        let read_only = typed("ro", Level::ReadOnly, None);
        let old = used_by("claude-code", "2.1.198");

        assert!(skips_confirm(&automatic, &old));
        assert!(skips_confirm(
            &automatic,
            &used_by("claude-code", "2.0.300-beta")
        ));
        assert!(!skips_confirm(
            &automatic,
            &used_by("claude-code", "2.1.199")
        ));
        assert!(!skips_confirm(&ask, &old));
        assert!(!skips_confirm(&read_only, &old));
        assert!(!skips_confirm(
            &automatic,
            &used_by("other-client", "1.0.0")
        ));
        assert!(!skips_confirm(
            &automatic,
            &used_by("claude-code", "unknown")
        ));

        let today = credential::utc_date(NOW);
        assert_eq!(
            warnings(&automatic, Some(&old), today),
            ["this Claude Code skips the confirm prompt; update it to 2.1.199 or newer"]
        );
    }

    #[test]
    fn locks_show_until_they_end() {
        let mut used = used_by("claude-code", "2.1.246");
        used.locks = vec![
            usage::PeerLock {
                peer: "192.0.2.9".parse().unwrap(),
                until: NOW + time::Duration::minutes(3),
            },
            usage::PeerLock {
                peer: "192.0.2.10".parse().unwrap(),
                until: NOW - time::Duration::minutes(1),
            },
        ];
        let credential = typed("laptop", Level::ReadOnly, None);
        let usage = UsageSnapshot {
            credentials: [(credential.id.clone(), used)].into(),
            ..Default::default()
        };
        let rendered = render_list(&[credential], &[], &usage, NOW);
        assert!(
            rendered.contains("  locked: 192.0.2.9 until 2026-11-02T12:03:00Z"),
            "{rendered}"
        );
        assert!(!rendered.contains("192.0.2.10"), "{rendered}");
    }

    #[test]
    fn the_logs_choice_answers_no_off_a_terminal() {
        let never = || -> anyhow::Result<bool> { panic!("asked off a terminal") };
        assert!(!logs_choice(None, false, never).unwrap());
        assert!(logs_choice(Some(true), false, never).unwrap());
        assert!(!logs_choice(Some(false), true, never).unwrap());
        assert!(logs_choice(None, true, || Ok(true)).unwrap());
    }

    /// The REST API is on, so enable must take its listen.
    fn rest_on(listen: &str, tls: bool) -> ApiConfig {
        ApiConfig {
            enabled: true,
            ..api(listen, tls)
        }
    }

    #[test]
    fn access_off_line_names_enable_with_the_rest_listen_and_the_name() {
        let lan = access_off_line(&rest_on("10.10.1.13:8053", true), "dev-purge");
        assert_eq!(
            lan.as_deref(),
            Some(
                "Agent access is off: agents cannot connect until you run `warden agent enable \
                 --listen 10.10.1.13:8053 --name dev-purge`."
            )
        );
        // A wildcard listen is printed as configured, which is what refuse compares.
        let wildcard = access_off_line(&rest_on("0.0.0.0:8053", true), "dev-purge");
        assert_eq!(
            wildcard.as_deref(),
            Some(
                "Agent access is off: agents cannot connect until you run `warden agent enable \
                 --listen 0.0.0.0:8053 --name dev-purge`."
            )
        );
        for line in [lan, wildcard] {
            assert!(!line.unwrap().contains("--loopback"));
        }
    }

    #[test]
    fn access_off_line_adds_loopback_for_a_loopback_rest_listen() {
        // An IPv6 listen is quoted, so that no shell reads its brackets as a pattern.
        for (listen, shown) in [
            ("127.0.0.1:8053", "127.0.0.1:8053"),
            ("[::1]:8053", "'[::1]:8053'"),
            ("[::ffff:127.0.0.1]:8053", "'[::ffff:127.0.0.1]:8053'"),
        ] {
            let line = access_off_line(&rest_on(listen, false), "laptop").unwrap();
            let command =
                format!("`warden agent enable --listen {shown} --loopback --name laptop`.");
            assert!(line.ends_with(&command), "{line}");
        }
    }

    #[test]
    fn access_off_line_without_rest_asks_for_an_address_and_the_new_url() {
        for api in [api("127.0.0.1:8053", false), api("192.0.2.10:8053", true)] {
            let line = access_off_line(&api, "laptop").unwrap();
            assert_eq!(
                line,
                "Agent access is off: agents cannot connect until you run `warden agent enable \
                 --listen ADDR:PORT --name laptop`. Then set WARDEN_URL and WARDEN_TLS_SHA256 \
                 in the block to the URL and the fingerprint it prints."
            );
        }
    }

    #[test]
    fn no_access_off_line_while_agent_access_is_on() {
        for api in [
            ApiConfig {
                mcp_enabled: true,
                ..api("127.0.0.1:8053", false)
            },
            ApiConfig {
                mcp_enabled: true,
                ..rest_on("10.10.1.13:8053", true)
            },
        ] {
            assert_eq!(access_off_line(&api, "laptop"), None);
        }
    }

    /// With no `allow_from` on an IPv6 listen, enable asks for `--allow-from`
    /// (it finds no IPv4 subnet). The line stays the same: enable names what
    /// it needs, and the listen and the name already match. The listen is
    /// quoted, so that no shell reads its brackets as a pattern.
    #[test]
    fn access_off_line_for_an_ipv6_listen_with_no_allow_from() {
        let api = rest_on("[fd00::1]:8053", true);
        assert!(api.allow_from.is_empty());
        assert_eq!(
            access_off_line(&api, "laptop").as_deref(),
            Some(
                "Agent access is off: agents cannot connect until you run `warden agent enable \
                 --listen '[fd00::1]:8053' --name laptop`."
            )
        );
    }

    /// The printed command is a real `warden agent enable` that keeps the
    /// credential: the listen and the name as printed, no `--level`, no
    /// `--logs`, no `--allow-from`.
    #[test]
    fn the_off_line_command_parses_as_agent_enable() {
        use crate::cli::{AgentAction, Cli, Commands};
        use clap::Parser;

        let cases = [
            (rest_on("10.10.1.13:8053", true), "10.10.1.13:8053", false),
            (rest_on("0.0.0.0:8053", true), "0.0.0.0:8053", false),
            (rest_on("[fd00::1]:8053", true), "[fd00::1]:8053", false),
            (rest_on("127.0.0.1:8053", false), "127.0.0.1:8053", true),
            (rest_on("[::1]:8053", false), "[::1]:8053", true),
            // Without the REST API the listen is a placeholder the operator fills in.
            (api("127.0.0.1:8053", false), "192.0.2.10:8053", false),
        ];
        for (api, want_listen, want_loopback) in cases {
            let line = access_off_line(&api, "dev-purge").unwrap();
            let command = line
                .split('`')
                .nth(1)
                .unwrap()
                .replace("ADDR:PORT", want_listen)
                .replace('\'', "");
            let parsed = Cli::try_parse_from(command.split_whitespace())
                .unwrap_or_else(|error| panic!("{command}: {error}"));
            let Some(Commands::Agent {
                action:
                    AgentAction::Enable {
                        listen,
                        name,
                        loopback,
                        allow_from,
                        level,
                        logs,
                        ..
                    },
            }) = parsed.command
            else {
                panic!("{command} is not warden agent enable");
            };
            assert_eq!(listen, want_listen.parse().unwrap(), "{command}");
            assert_eq!(name, "dev-purge", "{command}");
            assert_eq!(loopback, want_loopback, "{command}");
            assert_eq!((allow_from, level, logs), (None, None, None), "{command}");
        }
    }

    #[test]
    fn add_reads_agent_access_from_the_config_it_wrote() {
        let off = tempfile::tempdir().unwrap();
        let added = read_only(&master(&off, MASTER), "laptop").unwrap();
        assert!(!added.api.mcp_enabled);
        let line = access_off_line(&added.api, &added.credential.name).unwrap();
        assert!(line.contains("--name laptop"), "{line}");

        let on = tempfile::tempdir().unwrap();
        let body = MASTER.replace("[api]\n", "[api]\nmcp_enabled = true\n");
        assert_ne!(body, MASTER);
        let added = read_only(&master(&on, &body), "laptop").unwrap();
        assert!(added.api.mcp_enabled);
        assert_eq!(access_off_line(&added.api, &added.credential.name), None);
    }

    #[test]
    fn the_env_block_with_and_without_a_fingerprint() {
        let token = "wmc1_abcdefgh2345_0123";
        let fingerprint = "ab".repeat(32);
        let lan = api("192.168.1.2:8053", true);

        assert_eq!(
            env_block(&lan, token, Some(&fingerprint)),
            format!(
                "# ~/.config/warden-mcp/.env, mode 0600\n\
                 WARDEN_URL=https://192.168.1.2:8053/mcp\n\
                 WARDEN_TOKEN={token}\n\
                 WARDEN_TLS_SHA256={fingerprint}\n"
            )
        );
        assert_eq!(
            env_block(&lan, token, None),
            format!(
                "# ~/.config/warden-mcp/.env, mode 0600\n\
                 WARDEN_URL=https://192.168.1.2:8053/mcp\n\
                 WARDEN_TOKEN={token}\n\
                 # WARDEN_TLS_SHA256: the certificate does not load, see the warning above\n"
            )
        );

        let local = env_block(&api("127.0.0.1:8053", false), token, None);
        assert!(
            local.contains("WARDEN_URL=http://127.0.0.1:8053/mcp\n"),
            "{local}"
        );
        assert!(!local.contains("WARDEN_TLS_SHA256"), "{local}");
        // A mapped loopback listen is loopback: plain HTTP, no pin.
        let mapped_local = env_block(&api("[::ffff:127.0.0.1]:8053", false), token, None);
        assert!(
            mapped_local.contains("WARDEN_URL=http://127.0.0.1:8053/mcp\n"),
            "{mapped_local}"
        );
        assert!(
            !mapped_local.contains("WARDEN_TLS_SHA256"),
            "{mapped_local}"
        );
        for wildcard in ["[::]:8053", "[::ffff:0.0.0.0]:8053"] {
            let wildcard = env_block(&api(wildcard, true), token, None);
            assert!(
                wildcard.contains("WARDEN_URL=https://HOST:8053/mcp\n"),
                "{wildcard}"
            );
            assert!(wildcard.contains("# replace HOST"), "{wildcard}");
        }
        // The certificate names a mapped listen by its IPv4 address.
        let mapped = env_block(&api("[::ffff:192.168.1.2]:8053", true), token, None);
        assert!(
            mapped.contains("WARDEN_URL=https://192.168.1.2:8053/mcp\n"),
            "{mapped}"
        );
    }

    #[test]
    fn the_block_pins_the_leaf_the_listener_serves() {
        let dir = tempfile::tempdir().unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["warden.example".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let (cert_path, key_path) = (dir.path().join("own.crt"), dir.path().join("own.key"));
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        let own = ApiConfig {
            tls_key: Some(key_path.clone()),
            tls_cert: Some(cert_path),
            ..api("192.168.1.2:8053", true)
        };
        let fingerprint = crate::api::tls_pair::fingerprint_pem(cert.pem().as_bytes()).unwrap();
        assert_eq!(pin(&own), Ok(Some(fingerprint.clone())));
        assert!(env_block(&own, "t", pin(&own).unwrap().as_deref())
            .ends_with(&format!("WARDEN_TLS_SHA256={fingerprint}\n")));

        // A pair the listener refuses gives no pin; the warning names the
        // certificate and why.
        std::fs::write(
            &key_path,
            rcgen::KeyPair::generate().unwrap().serialize_pem(),
        )
        .unwrap();
        let refused = crate::api::agent_tls::describe(&own, OffsetDateTime::now_utc()).unwrap_err();
        assert_eq!(pin(&own), Err(unread_pin(&own, &refused)));
        let hostile = ApiConfig {
            tls_cert: Some(dir.path().join("own\u{1b}[2J.crt")),
            ..own.clone()
        };
        let error =
            crate::api::agent_tls::describe(&hostile, OffsetDateTime::now_utc()).unwrap_err();
        let warning = unread_pin(&hostile, &error);
        assert!(warning.contains("the certificate "), "{warning}");
        assert!(
            warning.contains("own\u{fffd}[2J.crt does not load: "),
            "{warning}"
        );
        assert!(warning.contains("No such file"), "{warning}");
        assert!(!warning.contains('\u{1b}'), "{warning:?}");

        assert_eq!(pin(&api("127.0.0.1:8053", false)), Ok(None));
    }

    /// MASTER with hand-written entries before `[[blocklists]]`.
    fn with_entries(entries: &str) -> String {
        MASTER.replace("\n[[blocklists]]", &format!("\n{entries}\n[[blocklists]]"))
    }

    fn entry(name: &str, id: &str, extra: &str) -> String {
        format!(
            "[[api.credentials]]\nname = \"{name}\"\nid = \"{id}\"\nhash = \"{}\"\n{extra}",
            "c".repeat(64)
        )
    }

    #[test]
    fn replace_refuses_the_old_secret_after_a_reload() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        let raw = |path: &Path| loader::load_current_config(path, NOW).unwrap().config.api;
        let old = add(&path, NOW, "laptop", Level::AskForApproval, true, None).unwrap();
        let hub = crate::mcp::hub::Hub::new(&raw(&path), dir.path().join("state"));
        let limiter = crate::auth::middleware::AuthRateLimiter::new();
        let peer: std::net::IpAddr = "192.0.2.5".parse().unwrap();
        let now = crate::mcp::access::Now {
            wall: NOW,
            mono: std::time::Instant::now(),
        };
        let refusal = |token: &str| {
            hub.access
                .authenticate(Some(token), peer, now, &limiter)
                .err()
        };
        assert_eq!(refusal(&old.secret.token), None);

        let new = replace(&path, NOW, "laptop", None).unwrap();
        hub.reload(&raw(&path));
        assert_eq!(
            refusal(&old.secret.token),
            Some(crate::mcp::access::AuthRefusal::Unknown)
        );
        assert_eq!(refusal(&new.secret.token), None);
        assert_ne!(new.secret.id, old.secret.id);
        assert_eq!(new.credential.level, Level::AskForApproval);
        assert!(new.credential.logs);
    }

    #[test]
    fn replace_renews_an_expired_entry_and_records_both_ids() {
        let dir = tempfile::tempdir().unwrap();
        let body = with_entries(&entry(
            "tablet",
            "abcdefgh2345",
            "# the kitchen tablet\nlevel = \"automatic\"\n\
             applies_per_hour = 12\nexpires = 2026-10-01\n",
        ));
        let path = master(&dir, &body);
        let in_90_days = credential::utc_date(NOW) + time::Duration::days(90);

        let new = replace(&path, NOW, "tablet", None).unwrap();
        assert_eq!(new.credential.level, Level::Automatic);
        assert_eq!(new.credential.applies_per_hour, Some(12));
        assert_eq!(new.credential.expires, Some(in_90_days));
        let text = read(&path);
        assert!(text.contains("# the kitchen tablet"), "{text}");
        assert!(!text.contains("abcdefgh2345"), "{text}");
        assert!(!text.contains(&"c".repeat(64)), "{text}");
        assert_eq!(loaded_credentials(&path), [new.credential]);

        let record = super::super::audit_emit::last_record(&path);
        assert_eq!(record.action.as_deref(), Some("credential.replace"));
        assert_eq!(record.target_id.as_deref(), Some(new.secret.id.as_str()));
        let before = record.fields_before.unwrap();
        let after = record.fields_after.unwrap();
        assert!(before.contains("id=\"abcdefgh2345\""), "{before}");
        assert!(
            after.contains(&format!("id=\"{}\"", new.secret.id)),
            "{after}"
        );
        assert!(!before.contains(&"c".repeat(64)), "{before}");
        assert!(!after.contains(&new.secret.hash), "{after}");
    }

    #[test]
    fn replace_takes_the_flag_expiry_and_never_removes_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        add(&path, NOW, "mg", Level::AskForApproval, false, None).unwrap();

        let never = replace(&path, NOW, "mg", Some(None)).unwrap();
        assert_eq!(never.credential.expires, None);
        assert!(!read(&path).contains("expires"), "{}", read(&path));
        let date = time::macros::date!(2027 - 03 - 01);
        let dated = replace(&path, NOW, "mg", Some(Some(date))).unwrap();
        assert_eq!(dated.credential.expires, Some(date));
        assert!(read(&path).contains("expires = 2027-03-01\n"));
        assert_eq!(loaded_credentials(&path), [dated.credential]);
    }

    #[test]
    fn replace_and_level_refuse_an_unknown_or_shared_name() {
        let dir = tempfile::tempdir().unwrap();
        let twins = format!(
            "{}{}",
            entry("twin", "abcdefgh2345", "level = \"ask-for-approval\"\n"),
            entry("twin", "bcdefgh23456", "level = \"ask-for-approval\"\n")
        );
        let body = with_entries(&twins);
        let path = master(&dir, &body);

        for error in [
            replace(&path, NOW, "twin", None).err().unwrap(),
            set_level(&path, NOW, "twin", Level::Automatic, None)
                .err()
                .unwrap(),
        ] {
            assert!(
                error.to_string().contains("2 entries are named twin"),
                "{error}"
            );
        }
        for error in [
            replace(&path, NOW, "laptop", None).err().unwrap(),
            set_level(&path, NOW, "laptop", Level::Automatic, None)
                .err()
                .unwrap(),
        ] {
            assert!(error.to_string().contains("no credential named"), "{error}");
        }
        assert_eq!(read(&path), body);
    }

    /// A lower level is written in place: the secret, the id and the
    /// expiry stay, and the write is audited. The same level writes and
    /// records nothing, and `--expires` is refused without a raise.
    #[test]
    fn a_lower_level_keeps_the_secret_and_is_audited() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        let added = add(&path, NOW, "auto", Level::Automatic, false, None).unwrap();

        assert!(matches!(
            set_level(&path, NOW, "auto", Level::AskForApproval, None).unwrap(),
            LevelChange::Lowered
        ));
        let lowered = loaded_credentials(&path);
        assert_eq!(lowered[0].level, Level::AskForApproval);
        assert_eq!(
            (&lowered[0].id, &lowered[0].hash, lowered[0].expires),
            (
                &added.credential.id,
                &added.credential.hash,
                added.credential.expires
            )
        );
        let record = super::super::audit_emit::last_record(&path);
        assert_eq!(record.action.as_deref(), Some("credential.level"));
        assert_eq!(record.target_id.as_deref(), Some(added.secret.id.as_str()));
        let before = record.fields_before.unwrap();
        let after = record.fields_after.unwrap();
        assert!(before.contains("level=\"automatic\""), "{before}");
        assert!(after.contains("level=\"ask-for-approval\""), "{after}");

        let config = read(&path);
        let log = read(&super::super::audit::audit_log_path_for(&path));
        assert!(matches!(
            set_level(&path, NOW, "auto", Level::AskForApproval, None).unwrap(),
            LevelChange::Same
        ));
        let error = set_level(&path, NOW, "auto", Level::ReadOnly, Some(None))
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .starts_with("--expires applies only to a raise"),
            "{error}"
        );
        assert_eq!(read(&path), config, "a no-op writes nothing");
        assert_eq!(
            read(&super::super::audit::audit_log_path_for(&path)),
            log,
            "a no-op records nothing"
        );
        assert_eq!(
            level_line("auto", Level::AskForApproval, false),
            "auto is already ask-for-approval"
        );
        assert_eq!(
            level_line("auto", Level::ReadOnly, true),
            "Credential auto now has level read-only."
        );
    }

    /// A raise gives a new secret under the same id: after the reload the
    /// old token is refused and the new one works. The name and the logs
    /// stay; an entry that never expired gets the default for its new
    /// level, a dated one keeps its date, and `--expires` wins.
    #[test]
    fn a_raise_gives_a_new_secret_under_the_same_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        let raw = |path: &Path| loader::load_current_config(path, NOW).unwrap().config.api;
        let old = read_only(&path, "ro").unwrap();
        let hub = crate::mcp::hub::Hub::new(&raw(&path), dir.path().join("state"));
        let limiter = crate::auth::middleware::AuthRateLimiter::new();
        let peer: std::net::IpAddr = "192.0.2.5".parse().unwrap();
        let now = crate::mcp::access::Now {
            wall: NOW,
            mono: std::time::Instant::now(),
        };
        let refusal = |token: &str| {
            hub.access
                .authenticate(Some(token), peer, now, &limiter)
                .err()
        };
        assert_eq!(refusal(&old.secret.token), None);

        let LevelChange::Raised(new) =
            set_level(&path, NOW, "ro", Level::AskForApproval, None).unwrap()
        else {
            panic!("not a raise");
        };
        hub.reload(&raw(&path));
        assert_eq!(
            refusal(&old.secret.token),
            Some(crate::mcp::access::AuthRefusal::Wrong)
        );
        assert_eq!(refusal(&new.secret.token), None);
        assert_eq!(new.secret.id, old.secret.id);
        assert_ne!(new.secret.hash, old.secret.hash);
        let in_90_days = credential::utc_date(NOW) + time::Duration::days(90);
        assert_eq!(new.credential.level, Level::AskForApproval);
        assert_eq!(new.credential.expires, Some(in_90_days));
        assert_eq!(
            (new.credential.name.as_str(), new.credential.logs),
            ("ro", false)
        );
        assert_eq!(
            loaded_credentials(&path),
            std::slice::from_ref(&new.credential)
        );
        let record = super::super::audit_emit::last_record(&path);
        assert_eq!(record.action.as_deref(), Some("credential.level"));
        assert!(!record.fields_after.unwrap().contains(&new.secret.hash));
        let config = read(&path);
        assert!(!config.contains(new.secret.token.rsplit('_').next().unwrap()));

        let date = time::macros::date!(2027 - 03 - 01);
        add(
            &path,
            NOW,
            "dated",
            Level::AskForApproval,
            true,
            Some(Some(date)),
        )
        .unwrap();
        let LevelChange::Raised(kept) =
            set_level(&path, NOW, "dated", Level::Automatic, None).unwrap()
        else {
            panic!("not a raise");
        };
        assert_eq!(kept.credential.expires, Some(date));
        assert!(kept.credential.logs);
        let LevelChange::Raised(given) =
            set_level(&path, NOW, "ro", Level::Automatic, Some(None)).unwrap()
        else {
            panic!("not a raise");
        };
        assert_eq!(given.credential.expires, None);
        assert_eq!(given.secret.id, old.secret.id);
    }

    /// A second raise keeps the expiry the first one wrote as a TOML date,
    /// not as the string the loaded entry holds.
    #[test]
    fn a_second_raise_keeps_the_expiry_date_as_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        read_only(&path, "ro").unwrap();
        let in_90_days = credential::utc_date(NOW) + time::Duration::days(90);
        let line = format!("expires = {}", day(in_90_days));
        for level in [Level::AskForApproval, Level::Automatic] {
            let LevelChange::Raised(raised) = set_level(&path, NOW, "ro", level, None).unwrap()
            else {
                panic!("{level:?}: not a raise");
            };
            assert_eq!(raised.credential.expires, Some(in_90_days), "{level:?}");
            let config = read(&path);
            assert!(
                config.lines().any(|row| row.trim() == line),
                "{level:?}: {line} in\n{config}"
            );
            assert!(!config.contains("expires = \""), "{level:?}:\n{config}");
        }
    }

    /// A raise from an entry whose expiry has passed gives the new level
    /// its default, as an entry with no expiry gets, so the new token is
    /// not born dead.
    #[test]
    fn a_raise_from_an_expired_entry_gets_the_default_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let yesterday = credential::utc_date(NOW).previous_day().unwrap();
        let rest = format!("level = \"read-only\"\nexpires = {}\n", day(yesterday));
        let path = master(&dir, &with_entries(&entry("old", "abcdefgh2345", &rest)));
        let LevelChange::Raised(raised) =
            set_level(&path, NOW, "old", Level::AskForApproval, None).unwrap()
        else {
            panic!("not a raise");
        };
        let in_90_days = credential::utc_date(NOW) + time::Duration::days(90);
        assert_eq!(raised.credential.expires, Some(in_90_days));
        let config = read(&path);
        let line = format!("expires = {}", day(in_90_days));
        assert!(
            config.lines().any(|row| row.trim() == line),
            "{line} in\n{config}"
        );
        assert_eq!(loaded_credentials(&path), [raised.credential]);
    }

    /// An entry that holds a valid level beside a replaced key is disabled,
    /// so giving it that same level is a raise: a new secret, and the key
    /// goes.
    #[test]
    fn an_entry_with_a_level_and_a_replaced_key_is_raised_to_that_level() {
        let dir = tempfile::tempdir().unwrap();
        let body = with_entries(&entry(
            "old",
            "abcdefgh2345",
            "level = \"ask-for-approval\"\npreset = \"manage\"\n",
        ));
        let path = master(&dir, &body);
        assert!(loaded_credentials(&path).is_empty());

        let LevelChange::Raised(new) =
            set_level(&path, NOW, "old", Level::AskForApproval, None).unwrap()
        else {
            panic!("not a raise");
        };
        assert_eq!(new.secret.id, "abcdefgh2345");
        let text = read(&path);
        assert!(!text.contains("preset"), "{text}");
        assert!(!text.contains(&"c".repeat(64)), "{text}");
        assert_eq!(loaded_credentials(&path), [new.credential]);
    }

    /// An entry with the replaced keys is disabled; giving it a level drops
    /// them and counts as a raise, so it gets a new secret.
    #[test]
    fn an_entry_with_the_replaced_keys_gets_a_level_and_a_new_secret() {
        let dir = tempfile::tempdir().unwrap();
        let body = with_entries(&entry(
            "old",
            "abcdefgh2345",
            "preset = \"manage\"\nmode = \"confirm\"\nlogs = false\n",
        ));
        let path = master(&dir, &body);
        assert!(loaded_credentials(&path).is_empty());

        let LevelChange::Raised(new) =
            set_level(&path, NOW, "old", Level::AskForApproval, None).unwrap()
        else {
            panic!("not a raise");
        };
        assert_eq!(new.secret.id, "abcdefgh2345");
        let text = read(&path);
        assert!(
            !text.contains("preset") && !text.contains("mode ="),
            "{text}"
        );
        assert!(!text.contains(&"c".repeat(64)), "{text}");
        assert_eq!(loaded_credentials(&path), [new.credential]);
    }

    fn hup_fails() -> anyhow::Result<i32> {
        anyhow::bail!("cannot read the pid file")
    }

    fn no_hup() -> anyhow::Result<i32> {
        panic!("signalled a daemon that is gone")
    }

    /// An unprobed pid file proves nothing, and a busy daemon times out too:
    /// only an unlocked pid file, or neither file, says no daemon runs.
    #[test]
    fn an_unreachable_daemon_is_not_running_only_on_proof() {
        let unreachable = || ReloadOutcome::DaemonUnreachable;
        let unknown = || PidFileState::Unknown;
        let applied = settle(unreachable(), unknown, || true, hup_fails);
        assert!(matches!(applied, Applied::Failed(_)), "{applied:?}");
        let applied = settle(unreachable(), unknown, || true, || Ok(7));
        assert!(matches!(applied, Applied::Sent(None)), "{applied:?}");
        let applied = settle(unreachable(), || PidFileState::Locked, || true, || Ok(7));
        assert!(matches!(applied, Applied::Sent(None)), "{applied:?}");

        let applied = settle(unreachable(), || PidFileState::Unlocked, || true, no_hup);
        assert!(matches!(applied, Applied::NotRunning), "{applied:?}");
        let applied = settle(unreachable(), unknown, || false, no_hup);
        assert!(matches!(applied, Applied::NotRunning), "{applied:?}");
    }

    /// A stale or wrong admin token takes the SIGHUP path too, so a revoke
    /// does not wait for the operator. A daemon answered, so a failed SIGHUP
    /// is a failure whatever the files say, and both reasons are told.
    #[test]
    fn a_refused_admin_token_falls_back_to_sighup() {
        for message in [IPC_ERROR_TOKEN_MISMATCH, NO_TOKEN_CONFIGURED_MSG] {
            for reason in [message.to_owned(), format!("reload failed: {message}")] {
                let refused = || ReloadOutcome::ReloadFailed(reason.clone());
                let applied = settle(refused(), || PidFileState::Locked, || true, || Ok(7));
                assert!(matches!(applied, Applied::Sent(None)), "{applied:?}");
                match settle(refused(), || PidFileState::Unlocked, || false, hup_fails) {
                    Applied::Failed(text) => {
                        assert!(text.contains(reason.trim_end_matches('.')), "{text}");
                        assert!(!text.contains(".;"), "{text}");
                        assert!(text.contains("cannot read the pid file"), "{text}");
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
        for refusal in [
            "reload requires daemon restart",
            "reload rejected: the admin token file is not valid",
            IPC_ERROR_RELOAD_CHANNEL_CLOSED,
        ] {
            let applied = settle(
                ReloadOutcome::ReloadFailed(refusal.into()),
                || PidFileState::Locked,
                || true,
                no_hup,
            );
            assert!(
                matches!(&applied, Applied::Failed(text) if text == refusal),
                "{applied:?}"
            );
        }
    }

    /// A reload the daemon refused reads as no token and goes by SIGHUP.
    #[test]
    fn no_token_falls_back_to_sighup() {
        let sent = std::cell::Cell::new(false);
        let applied = settle(
            ReloadOutcome::NoToken { io_error: None },
            || PidFileState::Locked,
            || true,
            || {
                sent.set(true);
                Ok(7)
            },
        );
        assert!(matches!(applied, Applied::Sent(None)), "{applied:?}");
        assert!(sent.get());
    }

    /// A reload refused after the credentials applied leaves them live, so
    /// the advice drops what was to stay in force until a reload.
    #[test]
    fn a_rejection_after_the_credentials_applied_says_they_are_live() {
        use crate::ipc::errors::{RELOAD_CREDENTIALS_APPLIED, RELOAD_REST_APPLIED};
        let until = OLD_SECRET_UNTIL;
        for reason in [
            format!("reload rejected: reload requires daemon restart for runtime sections: cache{RELOAD_CREDENTIALS_APPLIED}"),
            format!("reload rejected: reload requires daemon restart for runtime sections: cache{RELOAD_CREDENTIALS_APPLIED} and agent access is off"),
            format!("reload rejected: API listener change not applied: port in use. {RELOAD_REST_APPLIED}, [api] mcp_enabled, allow_from and the agent credentials included"),
        ] {
            let text = after_failure(&reason, until);
            assert!(text.contains("the credential change is live"), "{text}");
            assert!(!text.contains(until), "{text}");
        }
        let text = after_failure("reload rejected: corpus isolation failed", until);
        assert!(text.starts_with(until), "{text}");
    }

    /// A reload still running already has the request: a SIGHUP would only
    /// start a second reload.
    #[test]
    fn a_pending_reload_counts_as_sent_without_sighup() {
        let applied = settle(
            ReloadOutcome::Pending,
            || PidFileState::Locked,
            || true,
            no_hup,
        );
        assert!(matches!(applied, Applied::Sent(None)), "{applied:?}");
    }

    /// A reload that left the API or the Nodes off still counts as sent,
    /// with the daemon's note in the words `warden` prints after other
    /// writes; a full reload carries none.
    #[test]
    fn a_partial_reload_keeps_the_daemons_note() {
        let sent = |outcome| settle(outcome, || PidFileState::Locked, || true, no_hup);
        match sent(ReloadOutcome::ReloadedWithoutApi("port in use".into())) {
            Applied::Sent(Some(note)) => assert_eq!(
                note,
                "warning: daemon reloaded, but the API is down and retrying (port in use)."
            ),
            other => panic!("{other:?}"),
        }
        match sent(ReloadOutcome::ReloadedNeedsRestart(
            "Nodes stay off.".into(),
        )) {
            Applied::Sent(Some(note)) => {
                assert_eq!(note, "warning: daemon reloaded. Nodes stay off.")
            }
            other => panic!("{other:?}"),
        }
        let applied = sent(ReloadOutcome::Reloaded);
        assert!(matches!(applied, Applied::Sent(None)), "{applied:?}");
    }

    /// A pid file in a directory this user cannot search may belong to a
    /// running daemon. Root searches it anyway and finds the file.
    #[test]
    fn a_path_that_cannot_be_probed_counts_as_present() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("run");
        std::fs::create_dir(&run).unwrap();
        let pid_file = run.join("warden.pid");
        std::fs::write(&pid_file, "1\n").unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o000)).unwrap();
        let hidden = present(&pid_file);
        // Restore before asserting so a failure still leaves a removable dir.
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(hidden);
        assert!(!present(&run.join("other.pid")));
    }

    #[test]
    fn only_a_failed_reload_fails_the_verb() {
        assert_eq!(code(report(Applied::Sent(None), "until")), SUCCESS);
        assert_eq!(
            code(report(Applied::Sent(Some("warning: x".into())), "until")),
            SUCCESS
        );
        assert_eq!(code(report(Applied::NotRunning, "until")), SUCCESS);
        assert_eq!(
            code(report(Applied::Failed("refused".into()), "until")),
            FAILURE
        );
    }

    /// The lines `report` prints for each outcome, on stdout then stderr,
    /// and the result it returns.
    #[test]
    fn reload_lines_cover_every_outcome() {
        let sent = "reload sent; run warden status and read the daemon log to confirm it \
                    applied; until";
        assert_eq!(
            reload_lines(&Applied::Sent(None), "until"),
            (vec![sent.to_owned()], vec![], true)
        );
        assert_eq!(
            reload_lines(&Applied::Sent(Some("warning: x".into())), "until"),
            (vec![sent.to_owned()], vec!["warning: x".to_owned()], true)
        );
        assert_eq!(
            reload_lines(&Applied::NotRunning, "until"),
            (
                vec!["the daemon is not running; the change applies when it starts".to_owned()],
                vec![],
                true
            )
        );
        assert_eq!(
            reload_lines(&Applied::Failed("refused".into()), "until"),
            (
                vec![],
                vec![
                    "reload failed: refused".to_owned(),
                    "until; fix the reason above, then run `warden reload`".to_owned()
                ],
                false
            )
        );
    }

    /// The block comes back as text, and a pair that does not load gives
    /// its warning as a value, with the block still whole.
    #[test]
    fn secret_text_returns_the_block_and_the_pin_warning_without_printing() {
        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        let mut issued = read_only(&path, "laptop").unwrap();
        let (text, warning) = secret_text(&issued);
        assert_eq!(warning, None);
        assert_eq!(
            text,
            format!(
                "\nThe secret is shown only now: a lost secret is replaced, never shown again.\n\
                 Save this block on the client machine:\n\n{}\n",
                env_block(&issued.api, &issued.secret.token, None)
            )
        );

        issued.api.tls_cert = Some(dir.path().join("gone.crt"));
        issued.api.tls_key = Some(dir.path().join("gone.key"));
        let (text, warning) = secret_text(&issued);
        let warning = warning.unwrap();
        assert!(warning.contains("gone.crt does not load: "), "{warning}");
        assert!(
            text.contains(&format!("WARDEN_TOKEN={}\n", issued.secret.token)),
            "{text}"
        );
        assert!(
            text.contains("# WARDEN_TLS_SHA256: the certificate does not load, see the warning"),
            "{text}"
        );
        assert!(!text.contains(&warning), "{text}");
    }

    /// The TUI shows the refusal `exit_for` prints, and any other error with
    /// its causes.
    #[test]
    fn failure_text_names_the_invalid_candidate() {
        let dir = tempfile::tempdir().unwrap();
        let broken = MASTER.replace(
            "default_profile = \"default\"",
            "default_profile = \"none\"",
        );
        let path = master(&dir, &broken);
        let error = read_only(&path, "laptop").err().unwrap();
        let text = failure_text(&error);
        assert!(text.starts_with("cannot load "), "{text}");
        assert!(text.ends_with(" — nothing written"), "{text}");
        assert_eq!(text, error.downcast_ref::<CandidateInvalid>().unwrap().0);

        let wrapped = anyhow::Error::from(CandidateInvalid("refused".into())).context("outer");
        assert_eq!(failure_text(&wrapped), "refused");
        assert_eq!(exit_for(wrapped).unwrap(), CONFIG);
        let other = anyhow::anyhow!("inner").context("outer");
        assert_eq!(failure_text(&other), "outer: inner");
        assert!(exit_for(other).is_err());
    }

    /// A word that is no level is refused by both verbs before any write.
    #[tokio::test]
    async fn an_unknown_level_is_refused_by_both_verbs_before_any_write() {
        const REFUSAL: &str =
            "--level must be read-only, ask-for-approval or automatic, not \"manage\"";
        for level in Level::ALL {
            check_new("laptop", level, NOW).unwrap();
        }
        assert!(check_new("Bad Name", Level::ReadOnly, NOW).is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = master(&dir, MASTER);
        let pid_file = dir.path().join("warden.pid");
        let add = CredentialAction::Add {
            name: "laptop".into(),
            level: "manage".into(),
            logs: Some(false),
            expires: None,
        };
        let error = run(&path, &pid_file, add).await.unwrap_err();
        assert_eq!(error.to_string(), REFUSAL);
        let enable = crate::cli::AgentAction::Enable {
            listen: "127.0.0.1:8053".parse().unwrap(),
            san: Vec::new(),
            allow_from: None,
            loopback: true,
            name: "laptop".into(),
            level: Some("manage".into()),
            logs: Some(false),
            expires: None,
            env_file: None,
        };
        let error = super::super::agent::run(&path, &pid_file, enable)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), REFUSAL);
        assert_eq!(read(&path), MASTER);
        assert!(!super::super::audit::audit_log_path_for(&path).exists());
    }

    /// A reload that fails for real: the socket is a plain file, so no
    /// daemon answers, and the pid file is missing, so nothing gets a
    /// signal. `add` still exits 0, since its new credential takes nothing
    /// away; revoke exits 1, since the old secret still works.
    #[tokio::test]
    async fn add_exits_0_and_revoke_1_after_a_failed_reload() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("control.sock");
        std::fs::write(&socket, "").unwrap();
        let body = MASTER.replace(
            "\n[api]\n",
            &format!("\n[socket]\npath = \"{}\"\n\n[api]\n", socket.display()),
        );
        let path = master(&dir, &body);
        let pid_file = dir.path().join("warden.pid");

        let add = CredentialAction::Add {
            name: "laptop".into(),
            level: "read-only".into(),
            logs: Some(false),
            expires: None,
        };
        assert_eq!(run(&path, &pid_file, add).await.unwrap(), SUCCESS);
        assert_eq!(loaded_credentials(&path).len(), 1);
        let revoke = CredentialAction::Revoke {
            name: "laptop".into(),
        };
        assert_eq!(run(&path, &pid_file, revoke).await.unwrap(), FAILURE);
        assert!(loaded_credentials(&path).is_empty());
        assert!(!pid_file.exists());
    }

    #[test]
    fn revoke_of_a_shared_name_deletes_both_entries() {
        let dir = tempfile::tempdir().unwrap();
        let twins = format!(
            "{}{}",
            entry("twin", "abcdefgh2345", "level = \"ask-for-approval\"\n"),
            entry("twin", "bcdefgh23456", "level = \"ask-for-approval\"\n")
        );
        let path = master(&dir, &with_entries(&twins));

        assert_eq!(revoke(&path, NOW, "twin").unwrap(), 2);
        let text = read(&path);
        assert!(!text.contains("twin"), "{text}");
        assert!(!text.contains("[[api.credentials]]"), "{text}");
        let record = super::super::audit_emit::last_record(&path);
        assert_eq!(
            record.target_id.as_deref(),
            Some("abcdefgh2345,bcdefgh23456")
        );
    }

    /// With no valid id the audit target is the name, which a hand-written
    /// entry can fill with anything: it is cut and scrubbed too.
    #[test]
    fn a_revoke_target_without_ids_is_cut_and_scrubbed() {
        let dir = tempfile::tempdir().unwrap();
        let name = format!("\u{1b}[2K{}", "n".repeat(200));
        let written = entry(
            &name.replace('\u{1b}', "\\u001b"),
            "not an id",
            "level = \"read-only\"\n",
        );
        let path = master(&dir, &with_entries(&written));

        assert_eq!(revoke(&path, NOW, &name).unwrap(), 1);
        let record = super::super::audit_emit::last_record(&path);
        let target = record.target_id.unwrap();
        assert!(!target.contains('\u{1b}'), "{target:?}");
        assert!(!target.contains(&"n".repeat(CLIENT_FIELD_MAX)), "{target}");
    }

    /// A load error quotes file names from the whole tree, and the verbs
    /// print it to the terminal.
    #[tokio::test]
    async fn a_config_that_does_not_load_is_named_cleaned() {
        let dir = tempfile::tempdir().unwrap();
        let include = "inc\u{1b}c.toml";
        let body = MASTER.replace(
            "schema_version = 5\n",
            &format!(
                "schema_version = 5\nincludes = [\"{}\"]\n",
                include.replace('\u{1b}', "\\u001b")
            ),
        );
        let path = master(&dir, &body);
        std::fs::write(dir.path().join(include), "[api\n").unwrap();

        let written = read_only(&path, "tablet").err().unwrap().to_string();
        let reload = match reload(&path, &dir.path().join("warden.pid"), NOW).await {
            Applied::Failed(text) => text,
            other => panic!("{other:?}"),
        };
        for text in [written, reload] {
            assert!(text.contains("inc\u{fffd}c.toml"), "{text}");
            assert!(!text.contains('\u{1b}'), "{text:?}");
        }
    }

    /// `[api]` in an include file: the verbs edit only the master, so they
    /// refuse before writing instead of adding a second `[api]` there.
    #[test]
    fn api_in_an_include_file_is_refused_with_exit_2() {
        let dir = tempfile::tempdir().unwrap();
        let body = MASTER
            .replace(
                "schema_version = 5\n",
                "schema_version = 5\nincludes = [\"api\\u0007.toml\"]\n",
            )
            .replace(
                "# The REST API stays on loopback.\n[api]\n\
                 listen = \"127.0.0.1:8053\" # agents connect here\n\
                 rate_limit_per_minute = 120\n",
                "",
            );
        assert!(!body.contains("[api]"), "{body}");
        let path = master(&dir, &body);
        let api = format!(
            "[api]\nlisten = \"127.0.0.1:8053\"\n\n{}",
            entry("laptop", "abcdefgh2345", "level = \"read-only\"\n")
        );
        std::fs::write(dir.path().join("api\u{7}.toml"), &api).unwrap();
        assert_eq!(loaded_credentials(&path).len(), 1);

        for error in [
            read_only(&path, "tablet").err().unwrap(),
            replace(&path, NOW, "laptop", None).err().unwrap(),
        ] {
            assert!(
                error.to_string().contains(
                    "api\u{fffd}.toml; credential verbs edit only the master config, move [api] there"
                ),
                "{error}"
            );
            assert_eq!(exit_for(error).unwrap(), CONFIG);
        }
        assert_eq!(read(&path), body);
        assert_eq!(read(&dir.path().join("api\u{7}.toml")), api);
    }

    /// A hand-written entry can hold anything: the audit record gets each
    /// value cut and scrubbed, never a blob or a terminal control.
    #[test]
    fn an_audit_summary_cuts_and_scrubs_each_value() {
        let mut entry = toml::Table::new();
        entry.insert("name".into(), "\u{202E}evil\u{1b}[2K".into());
        entry.insert("id".into(), "a".repeat(10 * 1024).into());
        entry.insert("hash".into(), "c".repeat(64).into());
        entry.insert(
            "applies_per_hour".into(),
            toml::Value::Array(vec!["x".repeat(10 * 1024).into()]),
        );

        let text = summary(&entry);
        assert!(text.len() < 400, "{} bytes: {text}", text.len());
        assert!(
            text.contains(&format!("id=\"{}\"", "a".repeat(64))),
            "{text}"
        );
        assert!(!text.contains('\u{202E}'), "{text:?}");
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(!text.contains(&"c".repeat(64)), "{text}");
    }
}

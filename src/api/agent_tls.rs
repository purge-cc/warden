//! The certificate agent access serves when the operator brings none.
//!
//! `warden agent cert regenerate` mints a self-signed pair with the cluster
//! certificate's profile into `.warden-agent-tls/` in the node-local state
//! directory: `/var/lib/purge-warden` on an installed host, the config root
//! itself in a self-contained tree. The name is reserved, so a config backup
//! never carries the key and a restore never touches it, in any layout.
//! Agents pin the SHA-256 of the leaf rather than trust a CA, so the validity
//! is long: a new certificate only means a new `WARDEN_TLS_SHA256` on every
//! client.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::Context;
use time::OffsetDateTime;

use super::tls_pair;
use crate::config::settings::ApiConfig;
use crate::config::state_dir;
use crate::config::write_lock::ConfigWriteLock;

pub const COMMON_NAME: &str = "purge-warden agent access";
pub const VALIDITY_DAYS: u32 = 3650;
const DIRECTORY: &str = crate::config::write_lock::AGENT_TLS_DIR;
const CERT_FILE: &str = "agent.crt";
const KEY_FILE: &str = "agent.key";

/// Why a build without the `cluster` feature cannot generate a pair.
pub const NO_GENERATOR: &str =
    "this build has no certificate generator: set `[api] tls_cert` and `tls_key` to your own pair";

/// The leaf the API listener serves, as an agent sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaf {
    /// Lowercase hex SHA-256 over the DER: the `WARDEN_TLS_SHA256` value.
    pub sha256_hex: String,
    pub not_after_unix: i64,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
    /// notAfter is [`tls_pair::EXPIRY_WARN_DAYS`] days away or less.
    pub expires_soon: bool,
}

/// Where the generated pair lives for the config tree rooted at
/// `config_parent`: the certificate, then the key.
pub fn pair_paths(config_parent: &Path) -> (PathBuf, PathBuf) {
    let directory = state_dir::for_config_parent(config_parent).join(DIRECTORY);
    (directory.join(CERT_FILE), directory.join(KEY_FILE))
}

/// The leaf `[api]` makes the listener serve: the pair `tls_cert` and
/// `tls_key` name, the operator's own or the generated one. `None` on plain
/// HTTP. A key that does not match the certificate is an error, because the
/// listener refuses that pair.
pub fn describe(api: &ApiConfig, now: OffsetDateTime) -> anyhow::Result<Option<Leaf>> {
    let Some(pair) = tls_pair::load_configured(api)? else {
        return Ok(None);
    };
    super::listener::tls_config(&pair)
        .context("the API listener refuses `[api] tls_cert` with `tls_key`")?;
    Ok(Some(Leaf {
        ip_addresses: tls_pair::ip_addresses_pem(&pair.cert_pem)?,
        expires_soon: expires_soon(pair.not_after_unix, now),
        sha256_hex: pair.sha256_hex,
        not_after_unix: pair.not_after_unix,
        dns_names: pair.dns_names,
    }))
}

/// True when `not_after_unix` is [`tls_pair::EXPIRY_WARN_DAYS`] days or less
/// after `now`, or already past.
pub fn expires_soon(not_after_unix: i64, now: OffsetDateTime) -> bool {
    not_after_unix.saturating_sub(now.unix_timestamp()) <= tls_pair::EXPIRY_WARN_DAYS * 86_400
}

/// Mint a pair for `sans` (IP literals or DNS names) and write it to
/// `.warden-agent-tls/` in the state directory of the locked tree. Returns
/// the new leaf and the fingerprint of the certificate it replaced, if one
/// parsed.
///
/// `.warden-agent-tls/` belongs to the daemon user, who can change it while
/// root writes, so every step goes through the directory's descriptor and
/// never follows a name: both files are staged under temporary names, given
/// their owner and mode, synced, then renamed over the pair, the key first.
#[cfg(feature = "cluster")]
pub fn generate(
    guard: &ConfigWriteLock,
    sans: &[String],
    now: OffsetDateTime,
) -> anyhow::Result<(Leaf, Option<String>)> {
    use crate::cluster::certgen;
    use zeroize::Zeroizing;

    let config_parent = &guard.identity().root;
    let classified = sans
        .iter()
        .map(|san| certgen::classify_san(san).map_err(anyhow::Error::msg))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let minted = certgen::generate_self_signed_named(&classified, VALIDITY_DAYS, now, COMMON_NAME)?;
    let key_pem = Zeroizing::new(minted.key_pem);

    let (cert_path, key_path) = pair_paths(config_parent);
    let state = state_dir::open_for_root(config_parent, guard.tree_io().root)?;
    let owner = state.metadata()?;
    let directory = private_directory(&state, &owner).with_context(|| {
        let shown = key_path.parent().unwrap_or(&key_path);
        format!("cannot use {} as a private directory", shown.display())
    })?;
    let replaced = replaced_fingerprint(&directory);
    let key = stage(&directory, &owner, KEY_TEMP, key_pem.as_bytes(), 0o600)
        .with_context(|| format!("cannot write {}", key_path.display()))?;
    let cert = stage(
        &directory,
        &owner,
        CERT_TEMP,
        minted.cert_pem.as_bytes(),
        0o644,
    )
    .inspect_err(|_| {
        // Best effort: a staged key is of no use without its certificate.
        let _ = crate::config::tree_io::unlink_at(&directory, KEY_TEMP.as_ref());
    })
    .with_context(|| format!("cannot write {}", cert_path.display()))?;
    promote(&directory, &key, &cert)?;

    let (mut dns_names, mut ip_addresses) = (Vec::new(), Vec::new());
    for san in classified {
        match san {
            certgen::San::Ip(ip) => ip_addresses.push(ip),
            certgen::San::Dns(name) => dns_names.push(name),
        }
    }
    let not_after_unix = minted.not_after.unix_timestamp();
    let leaf = Leaf {
        sha256_hex: minted.fingerprint_sha256,
        not_after_unix,
        dns_names,
        ip_addresses,
        expires_soon: expires_soon(not_after_unix, now),
    };
    Ok((leaf, replaced))
}

#[cfg(not(feature = "cluster"))]
pub fn generate(
    guard: &ConfigWriteLock,
    sans: &[String],
    now: OffsetDateTime,
) -> anyhow::Result<(Leaf, Option<String>)> {
    let _ = (guard, sans, now);
    anyhow::bail!(NO_GENERATOR)
}

/// Where each file is staged before its rename.
#[cfg(feature = "cluster")]
const KEY_TEMP: &str = ".agent.key.new";
#[cfg(feature = "cluster")]
const CERT_TEMP: &str = ".agent.crt.new";

/// Why a run stops when an entry it made is no longer the one it made.
#[cfg(feature = "cluster")]
const CHANGED: &str = ".warden-agent-tls changed while it was written";

/// Why a run that renamed the key but not the certificate stops.
pub const PAIR_SPLIT: &str =
    "the key and certificate no longer match; run `warden agent cert regenerate` again";

/// Why a run that renamed both stops when the directory sync after them
/// fails: neither rename is durable yet.
pub const PAIR_NOT_SYNCED: &str =
    "a crash could still split the new key and certificate; run `warden agent cert regenerate` again";

/// Open `.warden-agent-tls` in `state`, made if missing, as a 0700 directory
/// of `owner`. A symlink in its place is refused, not followed, and so is
/// anything but a regular file at either name of the pair, before the mode
/// or owner of an existing directory is touched.
#[cfg(feature = "cluster")]
fn private_directory(
    state: &std::fs::File,
    owner: &std::fs::Metadata,
) -> anyhow::Result<std::fs::File> {
    use std::os::unix::fs::PermissionsExt;

    let directory = crate::config::tree_io::mkdir_open(state, DIRECTORY.as_ref())?;
    for name in [KEY_FILE, CERT_FILE] {
        if let Some(entry) = crate::config::tree_io::inspect_at(&directory, name.as_ref())? {
            anyhow::ensure!(
                entry.metadata()?.is_file(),
                "{name} is not a regular file; Warden does not write through it"
            );
        }
    }
    crate::config::write_lock::preserve_owner(&directory, owner)?;
    directory.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    Ok(directory)
}

/// The fingerprint of the certificate a new pair replaces; `None` when
/// there is none or it is not a certificate.
#[cfg(feature = "cluster")]
fn replaced_fingerprint(directory: &std::fs::File) -> Option<String> {
    use std::io::Read;

    // Non-blocking, so a FIFO swapped in after the check cannot hang the open.
    let file = crate::config::write_lock::open_at(
        directory,
        CERT_FILE.as_ref(),
        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY,
        0,
    )
    .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut pem = Vec::new();
    file.take(MAX_CERT_BYTES).read_to_end(&mut pem).ok()?;
    tls_pair::fingerprint_pem(&pem).ok()
}

/// Larger than any certificate this module writes.
#[cfg(feature = "cluster")]
const MAX_CERT_BYTES: u64 = 64 * 1024;

/// Create `temp` in `directory` as a new file of `owner` at `mode` holding
/// `content`, synced. An entry left at `temp` by an earlier run, a symlink
/// included, is unlinked without being followed, once.
#[cfg(feature = "cluster")]
fn stage(
    directory: &std::fs::File,
    owner: &std::fs::Metadata,
    temp: &str,
    content: &[u8],
    mode: u32,
) -> anyhow::Result<std::fs::File> {
    use std::io::{ErrorKind, Write};
    use std::os::unix::fs::PermissionsExt;

    let create = || {
        crate::config::write_lock::open_at(
            directory,
            temp.as_ref(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            mode,
        )
    };
    let mut file = match create() {
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            crate::config::tree_io::unlink_at(directory, temp.as_ref())?;
            match create() {
                Err(error) if error.kind() == ErrorKind::AlreadyExists => anyhow::bail!(CHANGED),
                created => created?,
            }
        }
        created => created?,
    };
    crate::config::write_lock::preserve_owner(&file, owner)?;
    file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    file.write_all(content)?;
    file.sync_all()?;
    Ok(file)
}

/// Rename the staged key, then the staged certificate, over the pair, and
/// check that each name now holds the staged file.
#[cfg(feature = "cluster")]
fn promote(
    directory: &std::fs::File,
    key: &std::fs::File,
    cert: &std::fs::File,
) -> anyhow::Result<()> {
    rename_staged(directory, KEY_TEMP, KEY_FILE, key)?;
    #[cfg(test)]
    if let Some(hook) = BETWEEN_RENAMES.take() {
        hook();
    }
    rename_staged(directory, CERT_TEMP, CERT_FILE, cert).context(PAIR_SPLIT)?;
    directory.sync_all().context(PAIR_NOT_SYNCED)?;
    Ok(())
}

#[cfg(all(test, feature = "cluster"))]
thread_local! {
    /// Runs once between the two renames of the next [`promote`] on this
    /// thread, so a test can make the second one fail.
    pub(crate) static BETWEEN_RENAMES: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(feature = "cluster")]
fn rename_staged(
    directory: &std::fs::File,
    temp: &str,
    name: &str,
    staged: &std::fs::File,
) -> anyhow::Result<()> {
    use crate::config::tree_io::{inspect_at, rename_at, same_inode};

    rename_at(directory, temp.as_ref(), directory, name.as_ref())?;
    let linked = inspect_at(directory, name.as_ref())?.context(CHANGED)?;
    anyhow::ensure!(
        same_inode(&staged.metadata()?, &linked.metadata()?),
        CHANGED
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-11-02 12:00 UTC);

    fn rcgen_pair(not_after: OffsetDateTime) -> (String, String) {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress("192.0.2.9".parse().unwrap()));
        params.not_after = not_after;
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn write_file(dir: &Path, name: &str, body: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn api_with(cert: &Path, key: &Path) -> ApiConfig {
        ApiConfig {
            tls_cert: Some(cert.to_path_buf()),
            tls_key: Some(key.to_path_buf()),
            ..Default::default()
        }
    }

    #[test]
    fn describe_reports_the_configured_leaf_and_nothing_on_plain_http() {
        assert_eq!(describe(&ApiConfig::default(), NOW).unwrap(), None);

        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = rcgen_pair(NOW + time::Duration::days(400));
        let cert_path = write_file(dir.path(), "own.crt", &cert, 0o644);
        let key_path = write_file(dir.path(), "own.key", &key, 0o600);
        let leaf = describe(&api_with(&cert_path, &key_path), NOW)
            .unwrap()
            .expect("a configured pair is served");
        assert_eq!(
            leaf.sha256_hex,
            tls_pair::fingerprint_pem(cert.as_bytes()).unwrap()
        );
        assert_eq!(
            leaf.not_after_unix,
            (NOW + time::Duration::days(400)).unix_timestamp()
        );
        assert_eq!(leaf.dns_names, ["localhost"]);
        assert_eq!(leaf.ip_addresses, ["192.0.2.9".parse::<IpAddr>().unwrap()]);
        assert!(!leaf.expires_soon);
    }

    #[test]
    fn describe_refuses_a_key_that_does_not_match_the_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, _) = rcgen_pair(NOW + time::Duration::days(400));
        let (_, other_key) = rcgen_pair(NOW + time::Duration::days(400));
        let cert_path = write_file(dir.path(), "own.crt", &cert, 0o644);
        let key_path = write_file(dir.path(), "own.key", &other_key, 0o600);
        let error = describe(&api_with(&cert_path, &key_path), NOW).unwrap_err();
        assert!(format!("{error:#}").contains("KeyMismatch"), "{error:#}");
    }

    #[test]
    fn the_expiry_warning_starts_30_days_out() {
        let day = 86_400;
        let now = NOW.unix_timestamp();
        assert!(expires_soon(now + 30 * day, NOW));
        assert!(!expires_soon(now + 30 * day + 1, NOW));
        assert!(expires_soon(now - 1, NOW));
    }

    /// A temporary `/etc`-style tree whose state directory lives apart from
    /// it, as on an installed host.
    #[cfg(feature = "cluster")]
    struct Tree {
        _base: tempfile::TempDir,
        etc: PathBuf,
        state: PathBuf,
        _mapping: state_dir::TestMapping,
    }

    #[cfg(feature = "cluster")]
    fn tree() -> Tree {
        let base = tempfile::tempdir().unwrap();
        let etc = base.path().join("etc/purge-warden");
        let state = base.path().join("var/lib/purge-warden");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        let mapping = state_dir::map_for_test(&etc, &state);
        Tree {
            _base: base,
            etc,
            state,
            _mapping: mapping,
        }
    }

    #[cfg(feature = "cluster")]
    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    #[cfg(feature = "cluster")]
    fn entries(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[cfg(feature = "cluster")]
    fn generate_in(etc: &Path, sans: &[&str]) -> anyhow::Result<(Leaf, Option<String>)> {
        let guard = crate::config::write_lock::acquire_for_write(&etc.join("config.toml"))?;
        let sans: Vec<String> = sans.iter().map(|san| san.to_string()).collect();
        generate(&guard, &sans, NOW)
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn generate_writes_the_pair_in_the_state_directory_with_its_modes() {
        let tree = tree();
        // A directory left with a wider mode is narrowed.
        std::fs::create_dir(tree.state.join(DIRECTORY)).unwrap();
        std::fs::set_permissions(
            tree.state.join(DIRECTORY),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        let (leaf, replaced) = generate_in(&tree.etc, &["192.0.2.7", "Warden.Invalid"]).unwrap();
        assert_eq!(replaced, None);
        let (cert, key) = pair_paths(&tree.etc);
        assert_eq!(cert, tree.state.join(DIRECTORY).join(CERT_FILE));
        assert_eq!(key, tree.state.join(DIRECTORY).join(KEY_FILE));
        assert_eq!(mode(&tree.state.join(DIRECTORY)), 0o700);
        assert_eq!(mode(&key), 0o600);
        assert_eq!(mode(&cert), 0o644);
        assert!(!tree.etc.join(DIRECTORY).exists());

        assert_eq!(leaf.ip_addresses, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
        assert_eq!(leaf.dns_names, ["warden.invalid"]);
        assert_eq!(
            leaf.not_after_unix,
            (NOW + time::Duration::days(3650)).unix_timestamp()
        );
        let served = describe(&api_with(&cert, &key), NOW).unwrap().unwrap();
        assert_eq!(served, leaf);

        // A later run replaces both files and keeps their modes.
        let (again, replaced) = generate_in(&tree.etc, &["192.0.2.7"]).unwrap();
        assert_eq!(replaced.as_deref(), Some(leaf.sha256_hex.as_str()));
        assert_ne!(again.sha256_hex, leaf.sha256_hex);
        assert_eq!(
            describe(&api_with(&cert, &key), NOW).unwrap().unwrap(),
            again
        );
        assert_eq!((mode(&key), mode(&cert)), (0o600, 0o644));
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn a_symlink_in_place_of_the_directory_or_a_file_is_refused() {
        use std::os::unix::fs::symlink;

        let tree = tree();
        let elsewhere = tempfile::tempdir().unwrap();
        symlink(elsewhere.path(), tree.state.join(DIRECTORY)).unwrap();
        assert!(generate_in(&tree.etc, &["192.0.2.7"]).is_err());
        assert!(std::fs::read_dir(elsewhere.path())
            .unwrap()
            .next()
            .is_none());

        std::fs::remove_file(tree.state.join(DIRECTORY)).unwrap();
        std::fs::create_dir(tree.state.join(DIRECTORY)).unwrap();
        let target = write_file(elsewhere.path(), "target", "kept", 0o600);
        for name in [KEY_FILE, CERT_FILE] {
            let entry = tree.state.join(DIRECTORY).join(name);
            symlink(&target, &entry).unwrap();
            let error = generate_in(&tree.etc, &["192.0.2.7"]).unwrap_err();
            assert!(
                format!("{error:#}").contains("not a regular file"),
                "{error:#}"
            );
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept");
            assert_eq!(entries(&tree.state.join(DIRECTORY)), [name]);
            std::fs::remove_file(&entry).unwrap();
        }
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn a_directory_in_place_of_a_file_is_refused() {
        let tree = tree();
        for name in [KEY_FILE, CERT_FILE] {
            let entry = tree.state.join(DIRECTORY).join(name);
            std::fs::create_dir_all(&entry).unwrap();
            let error = generate_in(&tree.etc, &["192.0.2.7"]).unwrap_err();
            assert!(
                format!("{error:#}").contains("not a regular file"),
                "{error:#}"
            );
            assert_eq!(entries(&tree.state.join(DIRECTORY)), [name]);
            std::fs::remove_dir(&entry).unwrap();
        }
    }

    /// Only root can give a file to another user, so the check runs as root
    /// only, like the other ownership tests.
    #[cfg(feature = "cluster")]
    #[test]
    fn the_pair_gets_the_owner_of_the_state_directory() {
        use std::os::unix::fs::MetadataExt;

        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let tree = tree();
        std::os::unix::fs::chown(&tree.state, Some(65534), Some(65534)).unwrap();
        generate_in(&tree.etc, &["192.0.2.7"]).unwrap();
        let (cert, key) = pair_paths(&tree.etc);
        for path in [tree.state.join(DIRECTORY), key, cert] {
            let meta = std::fs::symlink_metadata(&path).unwrap();
            assert_eq!(
                (meta.uid(), meta.gid()),
                (65534, 65534),
                "{}",
                path.display()
            );
        }
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn an_entry_left_at_a_temporary_name_is_replaced_and_never_followed() {
        use std::os::unix::fs::symlink;

        let tree = tree();
        let directory = tree.state.join(DIRECTORY);
        std::fs::create_dir(&directory).unwrap();
        write_file(&directory, KEY_TEMP, "stale", 0o600);
        let elsewhere = tempfile::tempdir().unwrap();
        let target = write_file(elsewhere.path(), "target", "kept", 0o640);
        symlink(&target, directory.join(CERT_TEMP)).unwrap();

        let (leaf, _) = generate_in(&tree.etc, &["192.0.2.7"]).unwrap();
        assert_eq!(entries(&directory), [CERT_FILE, KEY_FILE]);
        let (cert, key) = pair_paths(&tree.etc);
        assert_eq!(describe(&api_with(&cert, &key), NOW).unwrap(), Some(leaf));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept");
        assert_eq!(mode(&target), 0o640);
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn a_certificate_that_is_not_renamed_leaves_a_split_pair_named() {
        let tree = tree();
        generate_in(&tree.etc, &["192.0.2.7"]).unwrap();
        let directory = std::fs::File::open(tree.state.join(DIRECTORY)).unwrap();
        let owner = std::fs::metadata(&tree.state).unwrap();
        let key = stage(&directory, &owner, KEY_TEMP, b"key", 0o600).unwrap();
        let cert = stage(&directory, &owner, CERT_TEMP, b"cert", 0o644).unwrap();
        crate::config::tree_io::unlink_at(&directory, CERT_TEMP.as_ref()).unwrap();

        let error = promote(&directory, &key, &cert).unwrap_err();
        assert!(
            error.to_string().contains("no longer match")
                && error.to_string().contains("warden agent cert regenerate"),
            "{error:#}"
        );
        let (_, key_path) = pair_paths(&tree.etc);
        assert_eq!(std::fs::read(key_path).unwrap(), b"key");
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn a_certificate_that_cannot_be_staged_leaves_no_staged_key() {
        let tree = tree();
        let directory = tree.state.join(DIRECTORY);
        // A directory that is not empty cannot be unlinked to make room.
        std::fs::create_dir_all(directory.join(CERT_TEMP).join("kept")).unwrap();
        let error = generate_in(&tree.etc, &["192.0.2.7"]).unwrap_err();
        assert!(format!("{error:#}").contains("agent.crt"), "{error:#}");
        assert_eq!(entries(&directory), [CERT_TEMP]);
    }

    /// Agents pin the served certificate, so a regenerate that fails before
    /// its renames must leave that pair as it was.
    #[cfg(feature = "cluster")]
    #[test]
    fn a_regenerate_that_fails_before_the_renames_keeps_the_old_pair() {
        let tree = tree();
        let (leaf, _) = generate_in(&tree.etc, &["192.0.2.7"]).unwrap();
        let (cert, key) = pair_paths(&tree.etc);
        let read = || (std::fs::read(&cert).unwrap(), std::fs::read(&key).unwrap());
        let before = read();
        let directory = tree.state.join(DIRECTORY);
        // A directory that is not empty cannot be unlinked to make room.
        std::fs::create_dir_all(directory.join(CERT_TEMP).join("kept")).unwrap();

        assert!(generate_in(&tree.etc, &["192.0.2.8"]).is_err());
        assert_eq!(read(), before);
        assert_eq!(describe(&api_with(&cert, &key), NOW).unwrap(), Some(leaf));
        assert_eq!(entries(&directory), [CERT_TEMP, CERT_FILE, KEY_FILE]);
    }

    /// The pair `generate_in` wrote under `state`, with its three modes.
    #[cfg(feature = "cluster")]
    fn assert_pair_in(state: &Path) {
        let directory = state.join(DIRECTORY);
        assert_eq!(mode(&directory), 0o700);
        assert_eq!(mode(&directory.join(KEY_FILE)), 0o600);
        assert_eq!(mode(&directory.join(CERT_FILE)), 0o644);
        assert_eq!(entries(&directory), [CERT_FILE, KEY_FILE]);
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn a_state_directory_inside_the_config_tree_gets_the_pair_there() {
        // As a root-made /var/lib/purge-warden -> /etc/purge-warden/state.
        let base = tempfile::tempdir().unwrap();
        let etc = base.path().join("etc/purge-warden");
        let inside = etc.join("state");
        let state = base.path().join("var/lib/purge-warden");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(base.path().join("var/lib")).unwrap();
        std::os::unix::fs::symlink(&inside, &state).unwrap();
        let _mapping = state_dir::map_for_test(&etc, &state);

        let (leaf, _) = generate_in(&etc, &["192.0.2.7"]).unwrap();
        assert_pair_in(&inside);
        assert!(!etc.join(DIRECTORY).exists());
        let (cert, key) = pair_paths(&etc);
        assert_eq!(cert, state.join(DIRECTORY).join(CERT_FILE));
        assert_eq!(describe(&api_with(&cert, &key), NOW).unwrap(), Some(leaf));
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn a_self_contained_tree_gets_its_pair_in_the_reserved_directory() {
        // A self-contained tree keeps its state beside config.toml, and so
        // does a legacy install with its config in /var/lib/purge-warden.
        let legacy = Path::new("/var/lib/purge-warden");
        assert_eq!(state_dir::for_config_parent(legacy), legacy);
        let root = tempfile::tempdir().unwrap();
        let (leaf, _) = generate_in(root.path(), &["192.0.2.7"]).unwrap();
        assert_pair_in(root.path());
        assert_eq!(DIRECTORY, ".warden-agent-tls");
        let (cert, key) = pair_paths(root.path());
        assert_eq!(cert, root.path().join(".warden-agent-tls/agent.crt"));
        assert_eq!(describe(&api_with(&cert, &key), NOW).unwrap(), Some(leaf));
    }

    #[cfg(not(feature = "cluster"))]
    #[test]
    fn this_build_has_no_generator() {
        let root = tempfile::tempdir().unwrap();
        let guard =
            crate::config::write_lock::acquire_for_write(&root.path().join("config.toml")).unwrap();
        let error = generate(&guard, &["192.0.2.7".to_string()], NOW).unwrap_err();
        assert_eq!(error.to_string(), NO_GENERATOR);
        assert!(!root.path().join(DIRECTORY).exists());
    }
}

use super::*;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::symlink;
use std::os::unix::fs::MetadataExt;

#[test]
fn reserved_names_are_rejected_for_masters_and_members_after_alias_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let guard = acquire_for_write(&dir.path().join("config.toml")).unwrap();
    for (index, name) in [
        ".warden-config.lock",
        ".warden-migration",
        ".warden-migration.cleanup-",
        ".warden-migration.cleanup-deadbeef",
        ".warden-policy-transactions",
        ".warden-policy-receipts",
        ".warden-node-control",
        ".warden-agent-tls",
        ".warden-agent-env-STAMP",
        ".warden-write-",
        ".warden-write-stale",
    ]
    .iter()
    .enumerate()
    {
        let reserved = dir.path().join(name);
        assert!(ConfigTreeIdentity::resolve(&reserved).is_err());
        assert!(guard.resolve_member(&reserved).is_err());
        assert!(ConfigTreeIdentity::resolve(&reserved.join("config.toml")).is_err());
        assert!(guard.resolve_member(&reserved.join("member.toml")).is_err());
        let alias = dir.path().join(format!("alias-{index}"));
        symlink(&reserved, &alias).unwrap();
        assert!(ConfigTreeIdentity::resolve(&alias).is_err());
        assert!(guard.resolve_member(&alias).is_err());
    }
    for name in [
        ".warden-migration.old",
        ".warden-migration-cleanup",
        "migration.toml",
    ] {
        assert!(ConfigTreeIdentity::resolve(&dir.path().join(name)).is_ok());
        assert!(guard.resolve_member(&dir.path().join(name)).is_ok());
    }
}

#[test]
fn the_agent_pair_directory_is_reserved() {
    assert!(AGENT_TLS_DIR.starts_with(AGENT_PREFIX));
    for name in [AGENT_TLS_DIR, ".warden-agent-env-STAMP"] {
        assert!(reserved_component(OsStr::new(name)), "{name}");
    }
    // The prefix ends in a hyphen: a sibling name that merely starts like it
    // is still the operator's.
    for name in [".warden-agent", "warden-agent-tls", "agent-tls"] {
        assert!(!reserved_component(OsStr::new(name)), "{name}");
    }
}

#[test]
fn a_staged_file_of_a_reserved_name_is_reserved() {
    assert!(AGENT_ENV_PREFIX.starts_with(AGENT_PREFIX));
    for name in [
        "..warden-agent-restore.json.tmp-1-2",
        "..warden-tui-uor.tmp-1-2",
    ] {
        assert!(reserved_component(OsStr::new(name)), "{name}");
    }
    // The operator's own staged files, an unfinished or non-numeric stamp, and
    // a second strip are not reserved.
    for name in [
        "..config.toml.tmp-1-2",
        "..warden-agent-x.tmp-",
        "..warden-agent-x.tmp-1",
        "..warden-agent-x.tmp-1-x",
        "..warden-agent-x.tmp--2",
        "...warden-agent-x.tmp-1-2.tmp-3-4",
    ] {
        assert!(!reserved_component(OsStr::new(name)), "{name}");
    }
}

#[test]
fn the_agent_state_names_and_the_tui_store_are_reserved() {
    let state_directory = crate::mcp::usage::STATE_FILE.split('/').next().unwrap();
    for name in [
        state_directory,
        crate::mcp::status::RESTORE_MARKER,
        ".warden-tui-uor",
    ] {
        assert!(reserved_component(OsStr::new(name)), "{name}");
    }
}

#[test]
fn an_unsafe_lock_is_rejected_before_data_open_and_names_offline_remediation() {
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("config.toml");
    symlink("/dev/null", dir.path().join(WRITE_LOCK_FILE)).unwrap();
    let err = with_test_hook(
        |event| {
            assert!(
                event != TestEvent::BeforeDataOpen,
                "unsafe inode reached data open"
            );
        },
        || acquire_for_write(&master).unwrap_err(),
    );
    let message = format!("{err:#}");
    assert!(message.contains("Stop all warden daemons and commands"));
    assert!(message.contains(WRITE_LOCK_FILE));
    assert!(message.contains("Do not remove or replace a lock"));
}

#[test]
fn a_device_inspection_descriptor_cannot_be_reopened_for_data_access() {
    let device = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open("/dev/null")
        .unwrap();
    with_test_hook(
        |event| assert!(event != TestEvent::BeforeDataOpen),
        || {
            assert!(reopen_inspected(&device, libc::O_RDWR).is_err());
        },
    );
}

#[test]
fn a_competing_directory_creator_is_opened_and_locked_normally() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("new-root");
    let master = root.join("config.toml");
    let winner = root.clone();
    let guard = with_test_hook(
        move |event| {
            if event == TestEvent::BeforeMkdir {
                std::fs::create_dir(&winner).unwrap();
            }
        },
        || acquire_for_write(&master).unwrap(),
    );
    assert_eq!(guard.canonical_master(), master);
    assert!(acquire_write_with_deadline(&master, Duration::ZERO).is_err());
}

#[test]
fn symlink_then_parent_matches_kernel_path_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let real = dir.path().join("elsewhere");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir_all(real.join("nested")).unwrap();
    std::fs::write(root.join("config.toml"), "wrong tree").unwrap();
    std::fs::write(real.join("config.toml"), "intended tree").unwrap();
    symlink("../elsewhere/nested", root.join("link")).unwrap();
    let requested = root.join("link/../config.toml");
    let expected = requested.canonicalize().unwrap();
    assert_eq!(
        ConfigTreeIdentity::resolve(&requested)
            .unwrap()
            .canonical_master,
        expected
    );
    assert_eq!(
        std::fs::read_to_string(&requested).unwrap(),
        "intended tree"
    );
    assert_eq!(
        ConfigTreeIdentity::resolve(&root.join("link/../missing/deep/config.toml"))
            .unwrap()
            .canonical_master,
        real.join("missing/deep/config.toml")
    );
    symlink("../elsewhere", root.join("existing-link")).unwrap();
    assert_eq!(
        resolve_path(&root.join("missing/../existing-link/config.toml")).unwrap(),
        real.join("config.toml")
    );
    assert!(acquire_for_read(&root.join("missing/../existing-link/config.toml")).is_err());
}

fn aliases(base: &Path, present: bool) -> Vec<PathBuf> {
    let root = base.join("real");
    std::fs::create_dir_all(root.join("nested")).unwrap();
    let master = root.join("config.toml");
    if present {
        std::fs::write(&master, "").unwrap();
    }
    symlink("real", base.join("parent-alias")).unwrap();
    symlink("real/config.toml", base.join("master-alias")).unwrap();
    symlink(&master, base.join("absolute-master-alias")).unwrap();
    let cwd = std::env::current_dir().unwrap();
    let mut relative = PathBuf::new();
    for _ in cwd.components().skip(1) {
        relative.push("..");
    }
    relative.push(master.strip_prefix("/").unwrap());
    vec![
        master,
        relative,
        root.join("nested/.././config.toml"),
        base.join("parent-alias/config.toml"),
        base.join("master-alias"),
        base.join("absolute-master-alias"),
    ]
}

#[test]
fn existing_and_missing_master_aliases_converge_and_contend() {
    for present in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let paths = aliases(dir.path(), present);
        let held = acquire_for_migration(&paths[0]).unwrap();
        let lock_inode = inode(&held.0._side_file.metadata().unwrap());
        for path in &paths {
            assert_eq!(ConfigTreeIdentity::resolve(path).unwrap(), *held.identity());
            assert!(
                acquire_write_with_deadline(path, Duration::ZERO).is_err(),
                "{}",
                path.display()
            );
            assert!(
                acquire_read_with_deadline(path, Duration::ZERO).is_err(),
                "{}",
                path.display()
            );
        }
        let probe = OpenOptions::new()
            .read(true)
            .open(&held.identity().lock_path)
            .unwrap();
        assert!(flock_until(&probe, true, Duration::ZERO).is_err());
        drop(held);
        flock_until(&probe, true, Duration::ZERO).unwrap();
        drop(probe);
        for path in paths {
            let guard = acquire_for_write(&path).unwrap();
            assert_eq!(inode(&guard._side_file.metadata().unwrap()), lock_inode);
        }
    }
}

#[test]
fn missing_suffix_and_dangling_target_follow_existing_parent_aliases() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("real")).unwrap();
    symlink("real", dir.path().join("alias")).unwrap();
    symlink("alias/new/deep/config.toml", dir.path().join("master-link")).unwrap();
    let expected =
        ConfigTreeIdentity::resolve(&dir.path().join("real/new/deep/config.toml")).unwrap();
    assert_eq!(
        ConfigTreeIdentity::resolve(&dir.path().join("master-link")).unwrap(),
        expected
    );
    let guard = acquire_for_write(&dir.path().join("master-link")).unwrap();
    assert_eq!(guard.canonical_master(), expected.canonical_master);
    for rel in ["real/new", "real/new/deep"] {
        assert_eq!(
            std::fs::metadata(dir.path().join(rel)).unwrap().mode() & 0o7777,
            0o750
        );
    }
    assert!(std::fs::symlink_metadata(dir.path().join("master-link"))
        .unwrap()
        .file_type()
        .is_symlink());
}

#[test]
fn shared_readers_block_writes_and_writers_block_reads_until_drop() {
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("config.toml");
    let first = acquire_for_read(&master).unwrap();
    let second = acquire_for_read(&master).unwrap();
    assert!(!first.identity().lock_path.exists());
    assert!(acquire_write_with_deadline(&master, Duration::ZERO).is_err());
    drop(first);
    assert!(acquire_write_with_deadline(&master, Duration::ZERO).is_err());
    drop(second);
    let writer = acquire_for_write(&master).unwrap();
    assert!(acquire_read_with_deadline(&master, Duration::ZERO).is_err());
    drop(writer);
    drop(acquire_for_read(&master).unwrap());
}

#[test]
fn contended_acquisition_waits_for_its_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("config.toml");
    let _held = acquire_for_write(&master).unwrap();
    let wait = Duration::from_millis(25);
    let start = Instant::now();
    let err = acquire_read_with_deadline(&master, wait).unwrap_err();
    assert!(start.elapsed() >= wait);
    assert!(format!("{err:#}").contains("another warden process"));
}

#[test]
fn fence_is_checked_after_locking_and_both_normal_guards_refuse() {
    for malformed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let master = dir.path().join("config.toml");
        let held = acquire_for_migration(&master).unwrap();
        migration_journal::create_fence(&held).unwrap();
        if malformed {
            let journal = held
                .identity()
                .txn_dir
                .join(migration_journal::JOURNAL_NAME);
            std::fs::write(&journal, "{").unwrap();
            std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let waiting = acquire_read_with_deadline(&master, Duration::ZERO).unwrap_err();
        assert!(!format!("{waiting:#}").contains("unfinished v3-to-v4"));
        assert!(format!("{waiting:#}").contains("holds the config tree lock"));
        drop(held);
        for err in [
            acquire_for_read(&master).unwrap_err(),
            acquire_for_write(&master).unwrap_err(),
        ] {
            let message = format!("{err:#}");
            assert!(message.contains("unfinished v3-to-v4 migration"));
            assert!(message.contains(".warden-migration/journal.json"));
            assert!(message.contains("warden migrate v3-to-v4 --from-config"));
        }
        drop(acquire_for_migration(&master).unwrap());
    }
}

#[test]
fn unsafe_side_lock_types_links_and_modes_are_refused_without_repair() {
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("config.toml");
    let path = ConfigTreeIdentity::resolve(&master).unwrap().lock_path;
    let target = dir.path().join("target");
    std::fs::write(&target, "untouched").unwrap();
    symlink(&target, &path).unwrap();
    assert!(acquire_for_write(&master).is_err());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
    std::fs::remove_file(&path).unwrap();
    std::fs::hard_link(&target, &path).unwrap();
    assert!(acquire_for_write(&master).is_err());
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(acquire_for_write(&master).is_err());
    std::fs::remove_dir(&path).unwrap();
    let name = CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert!(acquire_for_write(&master).is_err());
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, "").unwrap();
    for mode in [
        0o000, 0o400, 0o200, 0o700, 0o640, 0o666, 0o1600, 0o2600, 0o4600,
    ] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(acquire_for_write(&master).is_err(), "mode {mode:o}");
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o7777, mode);
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let guard = acquire_for_write(&master).unwrap();
    for file in [&guard._side_file, &guard._root] {
        assert_ne!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
    }
}

#[test]
fn member_resolution_rejects_escapes_hard_links_and_non_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    std::fs::create_dir(&root).unwrap();
    let guard = acquire_for_write(&root.join("config.toml")).unwrap();
    let member = root.join("slice.toml");
    std::fs::write(&member, "").unwrap();
    symlink("slice.toml", root.join("alias")).unwrap();
    assert_eq!(guard.resolve_member(&root.join("alias")).unwrap(), member);
    assert!(guard
        .resolve_member(&root.join("missing/deep/slice.toml"))
        .is_ok());
    assert!(guard.resolve_member(&root).is_err());
    assert!(guard.resolve_member(&guard.identity().lock_path).is_err());
    assert!(guard
        .resolve_member(&guard.identity().txn_dir.join("journal.json"))
        .is_err());
    assert!(guard
        .resolve_member(&dir.path().join("outside.toml"))
        .is_err());
    symlink(dir.path(), root.join("escape")).unwrap();
    assert!(guard
        .resolve_member(&root.join("escape/missing.toml"))
        .is_err());
    std::fs::hard_link(&member, root.join("hard-link")).unwrap();
    assert!(guard.resolve_member(&member).is_err());
}

#[test]
fn invalid_master_spellings_cycles_and_substituted_roots_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    for path in [
        Path::new(""),
        Path::new("/"),
        Path::new("/../../config.toml"),
        dir.path(),
    ] {
        assert!(
            ConfigTreeIdentity::resolve(path).is_err(),
            "{}",
            path.display()
        );
    }
    assert!(ConfigTreeIdentity::resolve(&dir.path().join("missing/.")).is_err());
    symlink("b", dir.path().join("a")).unwrap();
    symlink("a", dir.path().join("b")).unwrap();
    assert!(ConfigTreeIdentity::resolve(&dir.path().join("a")).is_err());
    let root = dir.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let identity = ConfigTreeIdentity::resolve(&root.join("config.toml")).unwrap();
    std::fs::rename(&root, dir.path().join("old-root")).unwrap();
    std::fs::create_dir(&root).unwrap();
    assert!(identity.open_root(false).is_err());
    std::fs::remove_dir(&root).unwrap();
    symlink("old-root", &root).unwrap();
    assert!(identity.open_root(false).is_err());
}

#[test]
fn root_created_lock_inherits_master_owner_and_rejects_existing_wrong_owner() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("config.toml");
    let file = File::create(&master).unwrap();
    assert_eq!(unsafe { libc::fchown(file.as_raw_fd(), 65534, 65534) }, 0);
    let guard = acquire_for_write(&master).unwrap();
    let meta = guard._side_file.metadata().unwrap();
    assert_eq!(
        (meta.uid(), meta.gid(), meta.mode() & 0o7777),
        (65534, 65534, 0o600)
    );
    assert_eq!(
        unsafe { libc::fchown(guard._side_file.as_raw_fd(), 0, 0) },
        0
    );
    drop(guard);
    let err = acquire_for_write(&master).unwrap_err();
    let message = format!("{err}");
    assert!(
        message.contains(&format!("chown 0:0 {}", master.display())),
        "{message}"
    );
    assert!(message.contains("65534:65534"), "{message}");
    assert!(!message.contains("move it aside"), "{message}");
    assert_eq!(
        client_text(&err).as_deref(),
        Some("the config lock failed its safety check; see the daemon log; nothing was written")
    );
}

#[test]
fn owner_mismatch_names_both_owners_and_the_chown_that_fixes_it() {
    let text = owner_mismatch(
        (990, 991),
        (0, 0),
        Path::new("/etc/purge-warden/config.toml"),
        Path::new("/etc/purge-warden/.warden-config.lock"),
    );
    assert!(
        text.contains("/etc/purge-warden/.warden-config.lock is owned by 990:991"),
        "{text}"
    );
    assert!(
        text.contains("/etc/purge-warden/config.toml is owned by 0:0"),
        "{text}"
    );
    assert!(
        text.contains("chown 990:991 /etc/purge-warden/config.toml"),
        "{text}"
    );
    assert!(
        text.contains("stop the daemon, then run: chown 0:0 /etc/purge-warden/.warden-config.lock"),
        "{text}"
    );
    assert!(!text.contains("move it aside"), "{text}");
}

#[test]
fn lock_holders_reads_flock_owners_of_one_inode() {
    let locks = "\
1: FLOCK  ADVISORY  WRITE 4242 fd:01:1234 0 EOF
1: -> FLOCK  ADVISORY  WRITE 5555 fd:01:1234 0 EOF
2: FLOCK  ADVISORY  READ  4343 00:2a:1234 0 EOF
3: FLOCK  ADVISORY  READ  4343 00:2a:1234 0 EOF
4: POSIX  ADVISORY  WRITE 6666 fd:01:1234 0 EOF
5: FLOCK  ADVISORY  WRITE 0 fd:01:1234 0 EOF
6: FLOCK  ADVISORY  WRITE 7777 fd:01:12345 0 EOF
7: OFDLCK ADVISORY  READ  -1 fd:01:1234 0 EOF
";
    assert_eq!(lock_holders(locks, 1234), vec![4242, 4343]);
    assert!(lock_holders(locks, 99).is_empty());
    assert!(lock_holders("", 1234).is_empty());
}

#[test]
fn proc_locks_is_read_in_one_call() {
    struct OneLinePerRead {
        lines: Vec<&'static str>,
        calls: usize,
    }
    impl io::Read for OneLinePerRead {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.lines.is_empty() {
                return Ok(0);
            }
            let line = self.lines.remove(0).as_bytes();
            buf[..line.len()].copy_from_slice(line);
            Ok(line.len())
        }
    }
    let mut reader = OneLinePerRead {
        lines: vec![
            "1: FLOCK  ADVISORY  WRITE 4242 fd:01:1234 0 EOF\n",
            "2: FLOCK  ADVISORY  WRITE 4343 fd:01:1234 0 EOF\n",
        ],
        calls: 0,
    };
    assert_eq!(lock_holders(&first_page(&mut reader), 1234), vec![4242]);
    assert_eq!(reader.calls, 1);
}

#[test]
fn a_lock_timeout_names_the_lock_path_and_its_holder() {
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("config.toml");
    let identity = ConfigTreeIdentity::resolve(&master).unwrap();
    let wait = Duration::from_millis(20);
    let own_pid = format!("held by PID {} (", std::process::id());

    let held = acquire_for_write(&master).unwrap();
    let err = acquire_read_with_deadline(&master, wait).unwrap_err();
    let message = format!("{err}");
    assert!(
        message.contains(&format!(
            "lock config directory {}",
            identity.root.display()
        )),
        "{message}"
    );
    assert!(message.contains("holds the config tree lock"), "{message}");
    assert!(message.contains(&own_pid), "{message}");
    drop(held);

    // A side-lock-only holder, as an older binary takes it.
    let side = OpenOptions::new()
        .read(true)
        .open(&identity.lock_path)
        .unwrap();
    flock_until(&side, true, Duration::ZERO).unwrap();
    let err = acquire_write_with_deadline(&master, wait).unwrap_err();
    let message = format!("{err}");
    assert!(
        message.contains(&format!(
            "lock config tree via {}",
            identity.lock_path.display()
        )),
        "{message}"
    );
    assert!(message.contains(&own_pid), "{message}");
    assert_eq!(
        client_text(&err).as_deref(),
        Some("another warden process holds the config tree lock (waited 0s); nothing was written")
    );
}

#[test]
fn a_lock_failure_other_than_a_timeout_names_its_reason() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(WRITE_LOCK_FILE);
    let file = File::create(&path).unwrap();
    let reason = io::Error::from_raw_os_error(libc::ENOLCK).to_string();
    let err = lock_wait_error(
        io::Error::from_raw_os_error(libc::ENOLCK),
        "config tree via",
        &path,
        &file,
        Duration::ZERO,
    );
    let message = format!("{err}");
    assert_eq!(
        message,
        format!(
            "lock config tree via {}: {reason}; Nothing was written",
            path.display()
        )
    );
    assert_eq!(
        client_text(&err).as_deref(),
        Some("the config lock failed its safety check; see the daemon log; nothing was written")
    );
}

#[test]
fn migration_guard_refuses_replacement_of_existing_or_new_roots_and_their_parents() {
    for existing in [false, true] {
        for replace_parent in [false, true] {
            let base = tempfile::tempdir().unwrap();
            let parent = base.path().join("parent");
            fs::create_dir(&parent).unwrap();
            let root = parent.join("root");
            if existing {
                fs::create_dir(&root).unwrap();
            }
            let guard = acquire_for_migration(&root.join("config.toml")).unwrap();
            guard.verify_root_linked().unwrap();
            fs::rename(
                if replace_parent { &parent } else { &root },
                base.path().join("detached"),
            )
            .unwrap();
            fs::create_dir_all(&root).unwrap();

            assert!(guard.verify_root_linked().is_err());
            assert_ne!(
                inode(&guard.tree_io().root.metadata().unwrap()),
                inode(&fs::metadata(&root).unwrap())
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_thread_runtime_can_acquire() {
    let dir = tempfile::tempdir().unwrap();
    drop(acquire_for_write(&dir.path().join("config.toml")).unwrap());
}

#[tokio::test(flavor = "current_thread")]
async fn current_thread_runtime_can_acquire() {
    let dir = tempfile::tempdir().unwrap();
    drop(acquire_for_read(&dir.path().join("config.toml")).unwrap());
}

#[test]
fn reserved_alias_spellings_cannot_bypass_the_namespace_policy() {
    for name in [
        ".warden-config.lock",
        ".warden-migration",
        ".warden-migration.cleanup-obsolete",
        ".warden-policy-transactions",
        ".warden-policy-receipts",
        ".warden-write-obsolete",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let master = dir.path().join("config.toml");
        std::fs::write(&master, "schema_version = 3\n").unwrap();
        let guard = acquire_for_migration(&master).unwrap();
        let reserved = dir.path().join(name);
        if name == ".warden-config.lock" {
            drop(guard);
            std::fs::remove_file(&reserved).unwrap();
            symlink("config.toml", &reserved).unwrap();
            assert!(ConfigTreeIdentity::resolve(&reserved).is_err());
        } else {
            symlink("config.toml", &reserved).unwrap();
            assert!(ConfigTreeIdentity::resolve(&reserved).is_err());
            assert!(guard.tree_io().plan_target(&reserved).is_err());
        }
    }
}

#[test]
fn master_capture_rejects_regular_replacement_and_unexpected_creation() {
    for present in [false, true] {
        for write in [false, true] {
            // Writers verify again after acquiring the compatibility side lock.
            for capture_number in 1..=if write { 2 } else { 1 } {
                let dir = tempfile::tempdir().unwrap();
                let master = dir.path().join("config.toml");
                if present {
                    std::fs::write(&master, "original").unwrap();
                }
                let leaf = master.clone();
                let replacement = dir.path().join("replacement");
                std::fs::write(&replacement, "replacement sentinel").unwrap();
                let mut captures = 0;
                let error = with_test_hook(
                    move |event| {
                        if event == TestEvent::BeforeMasterCapture {
                            captures += 1;
                            if captures == capture_number {
                                std::fs::rename(&replacement, &leaf).unwrap();
                            }
                        }
                    },
                    || {
                        if write {
                            acquire_for_write(&master).unwrap_err()
                        } else {
                            acquire_for_read(&master).unwrap_err()
                        }
                    },
                );
                assert!(
                    format!("{error:#}").contains("between identity verification and capture"),
                    "{error:#}"
                );
                assert_eq!(
                    std::fs::read_to_string(&master).unwrap(),
                    "replacement sentinel"
                );
            }
        }
    }
}

#[test]
fn relocate_fence_refuses_normal_access_and_passes_relocate_locks() {
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("config.toml");
    fs::write(&master, "").unwrap();
    let active = dir.path().join(crate::config::relocate_receipt::ACTIVE);
    fs::write(&active, b"").unwrap();
    let lock = dir.path().join(WRITE_LOCK_FILE);
    for error in [
        acquire_for_write(&master).err().unwrap(),
        acquire_for_migration(&master).err().unwrap(),
        acquire_for_read(&master).err().unwrap(),
    ] {
        assert!(
            error.to_string().contains("RelocateInProgress"),
            "{error:#}"
        );
    }
    // A fenced writer leaves no side lock behind.
    assert!(!lock.exists());

    assert!(probe_for_relocate(&master).unwrap().is_some());
    let guard = acquire_for_relocate(&master).unwrap();
    assert!(lock.exists());
    drop(guard);
    fs::remove_file(&active).unwrap();
    drop(acquire_for_write(&master).unwrap());
    drop(acquire_for_read(&master).unwrap());
}

#[test]
fn relocate_probe_holds_existing_locks_and_creates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("absent").join("config.toml");
    assert!(probe_for_relocate(&missing).unwrap().is_none());
    assert!(!dir.path().join("absent").exists());

    let master = dir.path().join("config.toml");
    let probe = probe_for_relocate(&master).unwrap().unwrap();
    assert!(!dir.path().join(WRITE_LOCK_FILE).exists());
    assert!(acquire_write_with_deadline(&master, Duration::ZERO).is_err());
    drop(probe);

    let guard = acquire_for_write(&master).unwrap();
    let error = probe_for_relocate(&master).err().unwrap().to_string();
    assert!(error.contains("NodeNotOffline"), "{error}");
    drop(guard);
    let probe = probe_for_relocate(&master).unwrap().unwrap();
    assert!(acquire_write_with_deadline(&master, Duration::ZERO).is_err());
    drop(probe);
}

#[test]
fn lock_step_failures_name_the_lock_path_and_the_reason() {
    let refused =
        "the config lock failed its safety check; see the daemon log; nothing was written";
    let enoent = io::Error::from_raw_os_error(libc::ENOENT).to_string();

    // The config directory vanishes after its flock, before the side lock is created.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let master = root.join("config.toml");
    let identity = ConfigTreeIdentity::resolve(&master).unwrap();
    let err = with_test_hook(
        move |event| {
            if event == TestEvent::BeforeMasterCapture && root.exists() {
                fs::remove_dir(&root).unwrap();
            }
        },
        || acquire_for_write(&master).unwrap_err(),
    );
    assert_eq!(
        format!("{err}"),
        format!(
            "create config lock {}: {enoent}",
            identity.lock_path.display()
        )
    );
    assert_eq!(client_text(&err).as_deref(), Some(refused));

    // The side lock is moved aside after its inspection, then is missing at
    // the final check, or is replaced by a new file.
    for replace in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let master = dir.path().join("config.toml");
        let identity = ConfigTreeIdentity::resolve(&master).unwrap();
        drop(acquire_for_write(&master).unwrap());
        let (lock, aside) = (identity.lock_path.clone(), dir.path().join("aside"));
        let mut moved = false;
        let err = with_test_hook(
            move |event| {
                if event == TestEvent::BeforeDataOpen && !moved {
                    moved = true;
                    fs::rename(&lock, &aside).unwrap();
                    if replace {
                        fs::write(&lock, b"").unwrap();
                        fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
                    }
                }
            },
            || acquire_for_write(&master).unwrap_err(),
        );
        let expected = if replace {
            format!(
                "acquire config lock {}: its inode changed during acquisition",
                identity.lock_path.display()
            )
        } else {
            format!(
                "inspect config lock {}: {enoent}",
                identity.lock_path.display()
            )
        };
        assert_eq!(format!("{err}"), expected);
        assert_eq!(client_text(&err).as_deref(), Some(refused));
    }

    // The steps no fault reaches without root or a race share this text.
    let eperm = io::Error::from_raw_os_error(libc::EPERM);
    let err: anyhow::Error = lock_refused(
        "set the mode of config lock",
        Path::new("/etc/purge-warden/.warden-config.lock"),
        &eperm,
    )
    .into();
    assert_eq!(
        format!("{err}"),
        format!("set the mode of config lock /etc/purge-warden/.warden-config.lock: {eperm}")
    );
    assert_eq!(client_text(&err).as_deref(), Some(refused));

    // The master appears while it is captured, or while the writer opens
    // its side lock.
    for (event, step, race) in [
        (
            TestEvent::BeforeMasterCapture,
            "capture config master",
            "between identity verification and capture",
        ),
        (
            TestEvent::BeforeDataOpen,
            "lock config master",
            "while acquiring the side lock",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let master = dir.path().join("config.toml");
        let identity = ConfigTreeIdentity::resolve(&master).unwrap();
        drop(acquire_for_write(&master).unwrap());
        let created = master.clone();
        let err = with_test_hook(
            move |seen| {
                if seen == event && !created.exists() {
                    fs::write(&created, "").unwrap();
                }
            },
            || acquire_for_write(&master).unwrap_err(),
        );
        assert_eq!(
            format!("{err}"),
            format!(
                "{step} {}: canonical master changed {race}",
                identity.canonical_master.display()
            )
        );
        assert_eq!(client_text(&err).as_deref(), Some(refused));
    }
}

#[test]
fn a_config_directory_the_lock_cannot_open_names_its_path_and_reason() {
    let unavailable =
        "the config directory cannot be opened; see the daemon log; nothing was written";

    // A reader does not create a missing config directory.
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("missing/config.toml");
    let identity = ConfigTreeIdentity::resolve(&master).unwrap();
    let expected = format!(
        "open config directory {} without following symlinks: {}",
        identity.root.display(),
        io::Error::from_raw_os_error(libc::ENOENT)
    );
    let err = acquire_for_read(&master).unwrap_err();
    assert_eq!(format!("{err}"), expected);
    assert_eq!(client_text(&err).as_deref(), Some(unavailable));
    // The helper's other callers get the same text, once, and keep the io kind.
    let err = identity.open_root(false).unwrap_err();
    assert_eq!(format!("{err}"), expected);
    assert_eq!(format!("{err:#}"), expected);
    assert_eq!(
        err.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(io::ErrorKind::NotFound)
    );

    // A writer must create the directory, but its parent is not writable.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("root/config.toml");
    let identity = ConfigTreeIdentity::resolve(&master).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
    let err = acquire_for_write(&master).unwrap_err();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        format!("{err}"),
        format!(
            "create config directory {}: {}",
            identity.root.display(),
            io::Error::from_raw_os_error(libc::EACCES)
        )
    );
    assert_eq!(client_text(&err).as_deref(), Some(unavailable));
}

#[test]
fn a_master_the_lock_cannot_resolve_names_the_step_and_its_path() {
    let unavailable =
        "the config directory cannot be opened; see the daemon log; nothing was written";

    // A parent of the master is a regular file.
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("file"), "").unwrap();
    let master = dir.path().join("file/config.toml");
    let err = acquire_for_read(&master).unwrap_err();
    let shown = format!("{err}");
    assert!(
        shown.starts_with(&format!("resolve config master {}: ", master.display()))
            && shown.ends_with(&io::Error::from_raw_os_error(libc::ENOTDIR).to_string()),
        "{shown}"
    );
    assert_eq!(client_text(&err).as_deref(), Some(unavailable));

    // The working directory is gone. The thread gets its own, so the other
    // tests keep theirs.
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("config.toml");
    let joined = std::thread::spawn(move || {
        if unsafe { libc::unshare(libc::CLONE_FS) } != 0 {
            // A seccomp filter, as in a container, may refuse it.
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            return None;
        }
        let gone = tempfile::tempdir().unwrap();
        std::env::set_current_dir(gone.path()).unwrap();
        drop(gone);
        let relative = Path::new("config.toml");
        let locks = [
            acquire_for_read(&master).unwrap_err(),
            acquire_for_write(&master).unwrap_err(),
        ]
        .map(|err| (format!("{err}"), client_text(&err)));
        let shared = [
            ConfigTreeIdentity::resolve(relative).unwrap_err(),
            resolve_path(relative).unwrap_err(),
        ]
        .map(|err| {
            (
                format!("{err:#}"),
                err.downcast_ref::<io::Error>().map(io::Error::kind),
            )
        });
        Some((locks, shared))
    })
    .join()
    .unwrap();
    let Some((locks, shared)) = joined else {
        return;
    };
    let master = dir.path().join("config.toml");
    let enoent = io::Error::from_raw_os_error(libc::ENOENT);
    for (shown, client) in locks {
        assert_eq!(
            shown,
            format!(
                "read the current directory to resolve config master {}: {enoent}",
                master.display()
            )
        );
        assert_eq!(client.as_deref(), Some(unavailable));
    }
    // The shared resolvers gain the step and keep the io kind.
    for (shown, kind) in shared {
        assert_eq!(shown, format!("read the current directory: {enoent}"));
        assert_eq!(kind, Some(io::ErrorKind::NotFound));
    }
}

#[test]
fn a_guard_check_of_another_master_spelling_names_its_step_and_path() {
    let refused =
        "the config lock failed its safety check; see the daemon log; nothing was written";
    let unavailable =
        "the config directory cannot be opened; see the daemon log; nothing was written";
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("config.toml");
    fs::write(dir.path().join("file"), "").unwrap();
    let unresolvable = dir.path().join("file/config.toml");
    let elsewhere = tempfile::tempdir().unwrap();
    let other = elsewhere.path().join("config.toml");

    let write = acquire_for_write(&master).unwrap();
    let canonical = write.canonical_master().to_path_buf();
    let mut errors = vec![(
        write.verify_master(&other).unwrap_err(),
        write.verify_master(&unresolvable).unwrap_err(),
    )];
    drop(write);
    let read = acquire_for_read(&master).unwrap();
    errors.push((
        read.verify_master(&other).unwrap_err(),
        read.verify_master(&unresolvable).unwrap_err(),
    ));
    for (foreign, unresolved) in errors {
        assert_eq!(
            format!("{foreign}"),
            format!(
                "config guard belongs to {}, not {}",
                canonical.display(),
                other.display()
            )
        );
        assert_eq!(client_text(&foreign).as_deref(), Some(refused));
        assert_eq!(
            format!("{unresolved}"),
            format!(
                "resolve config master {}: {}",
                unresolvable.display(),
                io::Error::from_raw_os_error(libc::ENOTDIR)
            )
        );
        assert_eq!(client_text(&unresolved).as_deref(), Some(unavailable));
        // The loader still reads the OS error number.
        assert_eq!(
            unresolved
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(libc::ENOTDIR)
        );
    }
}

#[test]
fn a_config_root_swapped_before_its_open_is_a_safety_refusal() {
    // The root is replaced while the writer waits for its flock, so the
    // writer's reopen of the root finds another directory.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let master = root.join("config.toml");
    let anchor = ConfigTreeIdentity::resolve(&master).unwrap().anchor;
    let mut holder = Some(acquire_for_read(&master).unwrap());
    let aside = dir.path().join("old");
    let err = with_test_hook(
        move |event| {
            if event == TestEvent::Contended {
                if let Some(holder) = holder.take() {
                    fs::rename(&root, &aside).unwrap();
                    fs::create_dir(&root).unwrap();
                    drop(holder);
                }
            }
        },
        || acquire_for_write(&master).unwrap_err(),
    );
    assert_eq!(
        format!("{err}"),
        format!(
            "config root changed while acquiring its lock: {}",
            anchor.display()
        )
    );
    assert_eq!(
        client_text(&err).as_deref(),
        Some("the config lock failed its safety check; see the daemon log; nothing was written")
    );
}

#[test]
fn a_short_migration_wait_answers_with_a_lock_error_at_its_bound() {
    let dir = tempfile::tempdir().unwrap();
    let master = dir.path().join("config.toml");
    let holder = acquire_for_write(&master).unwrap();
    let started = Instant::now();
    let error = acquire_for_migration_within(&master, Duration::ZERO).unwrap_err();
    assert!(client_text(&error).is_some(), "{error:#}");
    let waited = acquire_for_migration_within(&master, Duration::from_millis(200)).unwrap_err();
    assert!(client_text(&waited).is_some(), "{waited:#}");
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(200), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    drop(holder);
    assert!(acquire_for_migration_within(&master, Duration::ZERO).is_ok());
}

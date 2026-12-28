use super::*;
use crate::config::atomic_write::{hardened_atomic_write, AtomicWriteOpts};
use crate::config::schema::{ConfigV5, CustomList, Id, ProfileV5};

fn candidate_runtime() -> Arc<crate::operator_rules::PolicyCandidateRuntime> {
    Arc::new(crate::operator_rules::PolicyCandidateRuntime::new(
        crate::filter::operator_rules::CompileAdmission::new(
            RuleCompileLimits::HARD_CEILINGS.max_compiled_bytes_total * 2,
            1,
        )
        .unwrap(),
    ))
}

fn identity(revision: &str, hash: &str) -> ActivePolicyIdentity {
    ActivePolicyIdentity {
        daemon_instance_id: "daemon-test".into(),
        config_revision: revision.into(),
        operator_policy_hash: hash.into(),
        resolver_generation: 7,
    }
}

fn request() -> ActivationRequest {
    ActivationRequest {
        operation_id: "operation-test".into(),
        request_id: "request-test".into(),
        actor: "test".into(),
        correlation_id: "correlation-test".into(),
        expected_config_revision: "revision-a".into(),
        expected_policy_hash: "hash-a".into(),
        completion: tokio::sync::oneshot::channel().0,
    }
}

#[test]
fn activation_requires_exact_published_revision_and_hash() {
    let request = request();
    let expected = identity("revision-a", "hash-a");
    assert_eq!(
        classify_activation(&request, Some(expected.clone()), Ok(None)),
        ActivationResult::Applied(expected.clone())
    );
    let newer = identity("revision-b", "hash-a");
    assert_eq!(
        classify_activation(&request, Some(newer.clone()), Ok(None)),
        ActivationResult::Superseded {
            active: newer,
            superseding_operation_id: None,
        }
    );
    for active in [
        None,
        Some(ActivePolicyIdentity::default()),
        Some(identity("revision-a", "different-hash")),
    ] {
        assert!(matches!(
            classify_activation(&request, active, Ok(None)),
            ActivationResult::Unknown { .. }
        ));
    }
    assert_eq!(
        classify_activation(
            &request,
            Some(expected.clone()),
            Ok(Some("cannot read /etc/purge-warden/x.toml: denied\x1b[2J")),
        ),
        ActivationResult::Rejected {
            active: Some(expected.clone()),
            reason: "cannot read (path) denied\u{FFFD}[2J".into(),
        }
    );
    assert!(matches!(
        classify_activation(&request, Some(expected), Err("worker failed".into())),
        ActivationResult::Unknown { .. }
    ));
}

/// A refused activation carries the reload's own reason, cut and
/// without paths, as the IPC reply does; so does an unknown outcome.
#[test]
fn a_refused_activation_carries_the_cut_reload_reason() {
    let request = request();
    let long = "x".repeat(600);
    let ActivationResult::Rejected { reason, .. } =
        classify_activation(&request, None, Ok(Some(long.as_str())))
    else {
        panic!("a refused reload must be Rejected");
    };
    assert_eq!(reason.chars().count(), 512);
    assert_eq!(
        classify_activation(
            &request,
            None,
            Err("worker failed at /var/lib/purge-warden/x: denied".into()),
        ),
        ActivationResult::Unknown {
            active: None,
            reason: "worker failed at (path) denied".into(),
        }
    );
}

#[tokio::test]
async fn shutdown_completes_queued_activations_without_certifying_a_swap() {
    let (sender, mut receiver) = mpsc::channel(1);
    let mut request = request();
    let (completion, completed) = tokio::sync::oneshot::channel();
    request.completion = completion;
    sender.try_send(request).ok().unwrap();
    retire_activation_queue(&mut receiver, Some(identity("revision-a", "hash-a")));
    assert!(sender.is_closed());
    assert!(matches!(
        completed.await.unwrap(),
        ActivationResult::Unknown { .. }
    ));
}

fn disk_policy(root: &Path) -> (PathBuf, PathBuf) {
    let id = Id::new("local").unwrap();
    let mut config = ConfigV5::default();
    config.upstream.servers = vec!["192.0.2.1:53".into()];
    // Keeps a known audit warning for audit_warnings_emit_once_per_lifecycle_owner.
    config.anti_bypass.enabled = true;
    config.custom_lists.push(CustomList {
        id: id.clone(),
        display_name: String::new(),
        description: String::new(),
    });
    config.server.default_profile = Some(Id::new("default").unwrap());
    config.profiles.insert(
        "default".into(),
        ProfileV5 {
            custom_lists: vec![id.clone()],
            ..ProfileV5::default()
        },
    );
    let master = root.join("config.toml");
    let pack = crate::config::custom_list::pack_path(root, &id);
    hardened_atomic_write(
        &master,
        toml::to_string(&config).unwrap().as_bytes(),
        AtomicWriteOpts::default(),
    )
    .unwrap();
    hardened_atomic_write(
        &pack,
        b"||blocked.example.test^\n",
        AtomicWriteOpts::default(),
    )
    .unwrap();
    (master, pack)
}

#[test]
fn audit_warnings_emit_once_per_lifecycle_owner() {
    let root = tempfile::tempdir().unwrap();
    let (master, _) = disk_policy(root.path());
    crate::common::log_capture::arm_log_capture();
    crate::config::loader::load_current_config(&master, time::OffsetDateTime::now_utc()).unwrap();
    crate::config::loader::load_current_config(&master, time::OffsetDateTime::now_utc()).unwrap();
    collect_loaded_files(&master);
    capture_operator_policy(
        &master,
        "daemon-test",
        &candidate_runtime(),
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    capture_operator_policy(
        &master,
        "daemon-test",
        &candidate_runtime(),
        AuditWarningEmission::Emit,
    )
    .unwrap();
    let count = crate::common::log_capture::take_log_capture()
        .iter()
        .filter(|(_, message)| message.contains("has no domains to block"))
        .count();
    assert_eq!(
        count, 2,
        "boot emits once, its quiet capture does not duplicate it, and reload emits once"
    );
}

/// A tree that serves, and a copy taken from it.
async fn policy_with_copy(root: &Path) -> (PathBuf, PathBuf) {
    let (master, pack) = disk_policy(root);
    let mut captured = capture_operator_policy(
        &master,
        "daemon-test",
        &candidate_runtime(),
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    last_good::refresh(&master, captured.policy_snapshot.take(), None).await;
    (master, pack)
}

fn now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

#[tokio::test]
async fn a_tree_that_does_not_load_boots_on_the_copy() {
    for damage in [
        "missing pack",
        "syntax error",
        "unreadable pack",
        "no master",
    ] {
        let root = tempfile::tempdir().unwrap();
        let (master, pack) = policy_with_copy(root.path()).await;
        let revision = last_good::read_copy(&master).unwrap().unwrap().revision;
        match damage {
            "missing pack" => std::fs::remove_file(&pack).unwrap(),
            "syntax error" => std::fs::write(&master, "[server\n").unwrap(),
            "unreadable pack" => {
                std::fs::remove_file(&pack).unwrap();
                std::fs::create_dir(&pack).unwrap();
            }
            _ => std::fs::remove_file(&master).unwrap(),
        }
        let (loaded, boot) = load_boot_config(&master, now()).expect(damage);
        let boot = boot.expect(damage);
        assert_eq!(boot.revision, revision.to_string(), "{damage}");
        assert!(!boot.first_error.is_empty(), "{damage}");
        assert!(!loaded.pack_bodies.is_empty(), "{damage}");
    }
}

#[tokio::test]
async fn a_tree_that_loads_never_reads_the_copy() {
    let root = tempfile::tempdir().unwrap();
    let (master, _pack) = policy_with_copy(root.path()).await;
    // A copy that would refuse the boot if anything read it.
    let members = last_good::read_copy(&master).unwrap().unwrap();
    let state = crate::config::state_dir::for_config_parent(root.path());
    std::fs::write(state.join("last-good/current/manifest.json"), "not json").unwrap();
    drop(members);
    let (_, boot) = load_boot_config(&master, now()).unwrap();
    assert!(boot.is_none());
}

#[tokio::test]
async fn a_copy_that_fails_its_digest_keeps_the_refusal() {
    let root = tempfile::tempdir().unwrap();
    let (master, pack) = policy_with_copy(root.path()).await;
    let state = crate::config::state_dir::for_config_parent(root.path());
    let relative = pack.strip_prefix(root.path()).unwrap();
    std::fs::write(
        state.join("last-good/current/members").join(relative),
        "||tampered.example.test^\n",
    )
    .unwrap();
    std::fs::remove_file(&pack).unwrap();
    let message = format!("{:#}", load_boot_config(&master, now()).unwrap_err());
    assert!(
        message.contains("the daemon does not start until the config loads"),
        "{message}"
    );
    assert!(
        message.contains("no last good copy was usable: "),
        "{message}"
    );
    assert!(!message.contains("no copy exists"), "{message}");
    assert!(message.contains("`warden config lint`"), "{message}");
}

#[test]
fn with_no_copy_the_refusal_says_so() {
    let root = tempfile::tempdir().unwrap();
    let (master, pack) = disk_policy(root.path());
    std::fs::remove_file(&pack).unwrap();
    let message = format!("{:#}", load_boot_config(&master, now()).unwrap_err());
    assert!(
        message.contains("no last good copy was usable: no copy exists"),
        "{message}"
    );
    assert!(message.contains("serves no DNS"), "{message}");
}

#[tokio::test]
async fn the_capture_of_a_copy_boot_cannot_refresh_or_publish() {
    let root = tempfile::tempdir().unwrap();
    let (master, pack) = policy_with_copy(root.path()).await;
    let revision = last_good::read_copy(&master).unwrap().unwrap().revision;
    std::fs::remove_file(&pack).unwrap();
    let captured = capture_copy_policy(&master, "daemon-test", &candidate_runtime()).unwrap();
    assert!(captured.policy_snapshot.is_none());
    #[cfg(feature = "cluster")]
    assert!(captured.cluster_snapshot.is_none());
    assert_eq!(captured.identity.config_revision, revision.to_string());
    assert!(captured.audit_hash.is_some());
}

#[tokio::test]
async fn the_admission_of_a_copy_boot_keeps_the_overrides_and_nothing_else() {
    let root = tempfile::tempdir().unwrap();
    let (master, pack) = policy_with_copy(root.path()).await;
    std::fs::remove_file(&pack).unwrap();
    let (loaded, boot) = load_boot_config(&master, now()).unwrap();
    let boot = boot.unwrap();
    let attestation = RuntimeCapabilityAttestation::LastKnownGoodCopy(&boot);
    let capture = || capture_copy_policy(&master, "daemon-test", &candidate_runtime()).unwrap();

    let mut config = loaded.config.validation_projection().unwrap();
    config.server.listen = "127.0.0.1:15399".parse().unwrap();
    assert!(admit_boot_capture(Some(capture()), &config, attestation)
        .unwrap()
        .is_some());

    config.server.tcp_timeout_secs += 1;
    assert!(admit_boot_capture(Some(capture()), &config, attestation).is_err());
    assert!(admit_boot_capture(None, &config, attestation).is_err());
}

#[test]
fn the_writer_of_the_degraded_state_says_what_the_surfaces_show() {
    let boot = LastGoodBoot {
        first_error: "parse error:\n  | [server\x1b]0;x\x07\n".into(),
        revision: "abc".into(),
        refreshed_at: 1_700_000_000,
    };
    let registry = ListStatusRegistry::new(&[]);
    boot.announce(registry.health());

    let inputs = crate::health::read_inputs(
        Some(&registry),
        &FilterEngine::new(),
        None,
        None,
        #[cfg(feature = "cluster")]
        None,
    );
    assert!(inputs.serving_last_known_good);
    let health = crate::health::evaluate(inputs).naming_the_copy(Some(&registry));
    assert_eq!(
        health.last_known_good().unwrap(),
        format!(
            "degraded: the config on disk does not load (parse error: | [server{}); \
             serving the last good revision abc from 2023-11-14T22:13:20Z",
            crate::tui::text::terminal_safe("\x1b]0;x\x07")
        )
    );
}

#[tokio::test]
async fn the_degraded_line_keeps_the_position_of_a_syntax_error_and_not_the_quoted_line() {
    let root = tempfile::tempdir().unwrap();
    let (master, _pack) = policy_with_copy(root.path()).await;
    std::fs::write(
        &master,
        "schema_version = 5\nnote = \"marker-value\" oops\n",
    )
    .unwrap();
    let (_, boot) = load_boot_config(&master, now()).unwrap();
    let boot = boot.unwrap();

    // The audit Boot record and the journal take this line as it is.
    let line = boot.degraded_line();
    assert!(line.contains("at line 2, column"), "{line}");
    assert!(!line.contains("marker-value"), "{line}");

    let registry = ListStatusRegistry::new(&[]);
    boot.announce(registry.health());
    let inputs = crate::health::read_inputs(
        Some(&registry),
        &FilterEngine::new(),
        None,
        None,
        #[cfg(feature = "cluster")]
        None,
    );
    let health = crate::health::evaluate(inputs).naming_the_copy(Some(&registry));
    assert_eq!(health.last_known_good().unwrap(), line);
}

#[cfg(feature = "cluster")]
const PRIMARY_NODE: &str = "22222222-2222-4222-8222-222222222222";
#[cfg(feature = "cluster")]
const LEGACY_PRIMARY: &str = "enabled = true\ntoken_hash = \"fixture-token-hash\"\n";

#[cfg(feature = "cluster")]
fn modern_cluster(role_lines: &str) -> String {
    format!(
        "enabled = true\n{role_lines}membership_version = 1\n\
         cluster_id = \"11111111-1111-4111-8111-111111111111\"\n\
         primary_node_id = \"{PRIMARY_NODE}\"\n\
         primary_cert_fingerprint = \"{}\"\n",
        "a".repeat(64)
    )
}

/// A tree with this `[cluster]` section and a copy of it, whose pack is
/// then deleted so that only the copy admits. Returns the copy's revision.
#[cfg(feature = "cluster")]
async fn clustered_tree(root: &Path, node: &str, cluster: &str) -> (PathBuf, String) {
    let (master, pack) = disk_policy(root);
    let mut tree: toml::Table = std::fs::read_to_string(&master).unwrap().parse().unwrap();
    tree.insert(
        "node".into(),
        format!("id = \"{node}\"")
            .parse::<toml::Table>()
            .unwrap()
            .into(),
    );
    tree.insert(
        "cluster".into(),
        cluster.parse::<toml::Table>().unwrap().into(),
    );
    std::fs::write(&master, toml::to_string(&tree).unwrap()).unwrap();
    let mut captured = capture_operator_policy(
        &master,
        "daemon-test",
        &candidate_runtime(),
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    last_good::refresh(&master, captured.policy_snapshot.take(), None).await;
    let revision = last_good::read_copy(&master).unwrap().unwrap().revision;
    std::fs::remove_file(&pack).unwrap();
    (master, revision.to_string())
}

#[cfg(feature = "cluster")]
fn roster_with_peer(master: &Path, revoked: bool) {
    use crate::cluster::membership::{self, MembershipStore, SecretString};

    let guard = crate::config::write_lock::acquire_for_migration(master).unwrap();
    let mut roster = MembershipStore::initialize(
        &guard,
        &membership::random_id(),
        PRIMARY_NODE,
        &"a".repeat(64),
    )
    .unwrap();
    let now = membership::now().unwrap();
    let invite = roster.invite(now).unwrap();
    let peer = membership::random_id();
    let credential = SecretString(crate::auth::token::generate_token().0);
    roster
        .enroll(&invite.secret, &peer, "peer", &credential, now)
        .unwrap();
    if revoked {
        roster.revoke(&peer).unwrap();
    }
}

#[cfg(feature = "cluster")]
fn publish(master: &Path, revision: &str) {
    use crate::cluster::publication::{PublicationCandidate, PublicationStore};
    use sha2::{Digest, Sha256};

    let guard = crate::config::write_lock::acquire_for_migration(master).unwrap();
    let mut store = PublicationStore::open(&guard).unwrap();
    let manifest = revision.as_bytes().to_vec();
    let reservation = store
        .reserve(|_, _| {
            Ok(PublicationCandidate {
                artifact_hash: hex::encode(Sha256::digest(&manifest)),
                config_revision: revision.to_owned(),
                manifest: manifest.clone(),
                objects: BTreeMap::from([(
                    hex::encode(Sha256::digest(b"object")),
                    Arc::from(&b"object"[..]),
                )]),
            })
        })
        .unwrap();
    store.commit(&reservation, "receipt").unwrap();
}

#[cfg(feature = "cluster")]
fn boots_on_the_copy(master: &Path) -> Result<(), String> {
    load_boot_config(master, now())
        .map(|(_, boot)| assert!(boot.is_some()))
        .map_err(|error| format!("{error:#}"))
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_secondary_never_boots_on_the_copy() {
    let root = tempfile::tempdir().unwrap();
    let cluster = modern_cluster("role = \"secondary\"\npeer = \"https://192.0.2.1\"\n");
    let node = "33333333-3333-4333-8333-333333333333";
    let (master, revision) = clustered_tree(root.path(), node, &cluster).await;
    publish(&master, &revision);
    let refusal = boots_on_the_copy(&master).unwrap_err();
    assert!(
        refusal.contains("no last good copy was usable: a secondary never boots on a copy"),
        "{refusal}"
    );
    assert!(refusal.contains("serves no DNS"), "{refusal}");
}

/// A copy older than the join shows no secondary, so the marks a join
/// leaves on disk decide.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_node_that_joined_after_the_copy_never_boots_on_it() {
    use crate::cluster::{membership, secret};

    const STANDALONE: &str = "enabled = false\n";
    let primary = modern_cluster("");
    for (cluster, shared_token) in [
        (STANDALONE, false),
        (STANDALONE, true),
        (primary.as_str(), false),
    ] {
        let root = tempfile::tempdir().unwrap();
        let (master, revision) = clustered_tree(root.path(), PRIMARY_NODE, cluster).await;
        if shared_token {
            secret::save_cluster_token(&master, "shared-token").unwrap();
        } else {
            let guard = crate::config::write_lock::acquire_for_migration(&master).unwrap();
            crate::private_store::PrivateStore::open(&guard, membership::STORE)
                .unwrap()
                .write("secondary.json", b"{}")
                .unwrap();
        }
        publish(&master, &revision);
        let refusal = boots_on_the_copy(&master).unwrap_err();
        assert!(
            refusal.contains("a secondary never boots on a copy"),
            "{cluster}: {refusal}"
        );
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_primary_that_holds_the_shared_token_still_boots_on_the_copy() {
    let root = tempfile::tempdir().unwrap();
    let (master, revision) = clustered_tree(root.path(), PRIMARY_NODE, &modern_cluster("")).await;
    crate::cluster::secret::save_cluster_token(&master, "shared-token").unwrap();
    roster_with_peer(&master, false);
    publish(&master, &revision);
    boots_on_the_copy(&master).unwrap();
}

/// A copy older than `cluster create` shows no cluster, and the roster on
/// disk makes this node a primary all the same.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_standalone_copy_takes_the_primary_rule_when_a_roster_exists() {
    for revoked in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let (master, _) = clustered_tree(root.path(), PRIMARY_NODE, "enabled = false\n").await;
        roster_with_peer(&master, revoked);
        match boots_on_the_copy(&master) {
            Ok(()) => assert!(revoked, "a peer stands behind this roster"),
            Err(refusal) => {
                assert!(!revoked, "{refusal}");
                assert!(refusal.contains("no published revision"), "{refusal}");
            }
        }
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_primary_without_peers_boots_with_nothing_published() {
    for (revoked, why) in [(false, "empty roster"), (true, "revoked peer")] {
        let root = tempfile::tempdir().unwrap();
        let (master, _) = clustered_tree(root.path(), PRIMARY_NODE, &modern_cluster("")).await;
        if revoked {
            roster_with_peer(&master, true);
        } else {
            let guard = crate::config::write_lock::acquire_for_migration(&master).unwrap();
            crate::cluster::membership::MembershipStore::initialize(
                &guard,
                &crate::cluster::membership::random_id(),
                PRIMARY_NODE,
                &"a".repeat(64),
            )
            .unwrap();
        }
        boots_on_the_copy(&master).expect(why);
    }
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_primary_with_peers_boots_only_on_the_last_published_revision() {
    let root = tempfile::tempdir().unwrap();
    let (master, revision) = clustered_tree(root.path(), PRIMARY_NODE, &modern_cluster("")).await;
    roster_with_peer(&master, false);

    let refusal = boots_on_the_copy(&master).unwrap_err();
    assert!(refusal.contains("no published revision"), "{refusal}");

    publish(&master, &"b".repeat(64));
    let refusal = boots_on_the_copy(&master).unwrap_err();
    assert!(
        refusal.contains("is not the last published revision"),
        "{refusal}"
    );

    publish(&master, &revision);
    boots_on_the_copy(&master).unwrap();
}

#[cfg(feature = "cluster")]
#[tokio::test]
async fn a_primary_that_cannot_show_a_roster_counts_as_one_with_peers() {
    for cluster in [modern_cluster(""), LEGACY_PRIMARY.to_owned()] {
        let root = tempfile::tempdir().unwrap();
        let (master, revision) = clustered_tree(root.path(), PRIMARY_NODE, &cluster).await;
        let refusal = boots_on_the_copy(&master).unwrap_err();
        assert!(refusal.contains("no published revision"), "{refusal}");
        publish(&master, &revision);
        boots_on_the_copy(&master).unwrap();
    }
}

/// The cluster rule compares the copy's revision with a published
/// `config_revision`: the two must be one value for one tree.
#[cfg(feature = "cluster")]
#[tokio::test]
async fn the_copy_revision_is_the_revision_a_publication_records() {
    let root = tempfile::tempdir().unwrap();
    let (master, _pack) = disk_policy(root.path());
    let mut captured = capture_operator_policy(
        &master,
        "daemon-test",
        &candidate_runtime(),
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    let published = captured.cluster_snapshot.take().unwrap();
    last_good::refresh(&master, captured.policy_snapshot.take(), None).await;
    let copy = last_good::read_copy(&master).unwrap().unwrap();
    assert_eq!(copy.revision.to_string(), published.config_revision());
}

#[tokio::test]
async fn the_copy_holds_the_captured_members_and_nothing_else() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let (master, pack) = disk_policy(root.path());
    let secrets = root.path().join("secrets.toml");
    std::fs::write(&secrets, "").unwrap();
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o600)).unwrap();
    let packs = pack.parent().unwrap();
    std::fs::write(packs.join("orphan.txt"), "||orphan.example.test^\n").unwrap();
    std::fs::write(packs.join("notes.bak"), "ignored name").unwrap();

    let mut captured = capture_operator_policy(
        &master,
        "daemon-test",
        &candidate_runtime(),
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    let captured_pack = std::fs::read(&pack).unwrap();
    std::fs::write(&pack, "||later.example.test^\n").unwrap();
    last_good::refresh(&master, captured.policy_snapshot.take(), None).await;

    let copy = last_good::read_copy(&master).unwrap().unwrap();
    let members: BTreeMap<_, _> = copy
        .inventory
        .members()
        .iter()
        .map(|member| (member.path().to_path_buf(), member.state().clone()))
        .collect();
    assert_eq!(
        members.keys().collect::<Vec<_>>(),
        [
            Path::new("config.toml"),
            pack.strip_prefix(root.path()).unwrap()
        ]
    );
    assert_eq!(
        members[pack.strip_prefix(root.path()).unwrap()],
        crate::config::policy_revision::PolicyMemberState::Present(captured_pack)
    );
}

#[tokio::test]
async fn a_policy_that_includes_the_secrets_file_never_reaches_the_copy() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    for include in [secrets::SECRETS_FILENAME, "conf.d/linked.toml"] {
        let root = tempfile::tempdir().unwrap();
        let (master, _) = disk_policy(root.path());
        let secrets_path = root.path().join(secrets::SECRETS_FILENAME);
        std::fs::write(&secrets_path, "").unwrap();
        std::fs::set_permissions(&secrets_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::create_dir(root.path().join("conf.d")).unwrap();
        symlink("../secrets.toml", root.path().join("conf.d/linked.toml")).unwrap();
        let mut config: toml::Table = std::fs::read_to_string(&master).unwrap().parse().unwrap();
        config.insert("includes".into(), vec![include.to_owned()].into());
        hardened_atomic_write(
            &master,
            config.to_string().as_bytes(),
            AtomicWriteOpts::default(),
        )
        .unwrap();

        let mut captured = capture_operator_policy(
            &master,
            "daemon-test",
            &candidate_runtime(),
            AuditWarningEmission::Quiet,
        )
        .unwrap();
        let snapshot = captured.policy_snapshot.take().unwrap();
        let members: Vec<_> = snapshot
            .inventory()
            .members()
            .iter()
            .map(|member| member.path().to_path_buf())
            .collect();
        assert!(
            members.contains(&PathBuf::from(secrets::SECRETS_FILENAME)),
            "{include}: {members:?}"
        );

        let registry = Arc::new(ListStatusRegistry::new(&[]));
        last_good::refresh(&master, Some(snapshot), Some(&registry)).await;
        assert!(
            registry
                .health()
                .copy_refresh_failed
                .load(std::sync::atomic::Ordering::Relaxed),
            "{include}"
        );
        assert!(
            last_good::read_copy(&master).unwrap().is_none(),
            "{include}"
        );
    }
}

#[test]
fn captured_revision_hash_and_compiled_pack_do_not_follow_later_disk_edits() {
    let root = tempfile::tempdir().unwrap();
    let (master, pack) = disk_policy(root.path());
    let runtime = candidate_runtime();
    let captured = capture_operator_policy(
        &master,
        "daemon-test",
        &runtime,
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    let captured_identity = captured.identity.clone();
    hardened_atomic_write(
        &pack,
        b"||changed.example.test^\n",
        AtomicWriteOpts::default(),
    )
    .unwrap();
    let later = capture_operator_policy(
        &master,
        "daemon-test",
        &runtime,
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    assert_ne!(
        captured.identity.config_revision,
        later.identity.config_revision
    );
    assert_ne!(
        captured.identity.operator_policy_hash,
        later.identity.operator_policy_hash
    );
    let resolver = Arc::new(
        ProfileResolver::build_with_operator_rules_and_policy_identity(
            &captured.projected,
            Arc::clone(&captured.compiled),
            captured.identity,
        ),
    );
    assert_eq!(resolver.active_policy_identity(), captured_identity);
    assert!(captured
        .compiled
        .profile(&Id::new("default").unwrap())
        .is_some());
    let bytes_before_tick = std::fs::read(&pack).unwrap();
    handle_schedule_tick(Some(&resolver));
    assert_eq!(std::fs::read(&pack).unwrap(), bytes_before_tick);
    let refreshed = resolver.active_policy_identity();
    assert_eq!(refreshed.config_revision, captured_identity.config_revision);
    assert_eq!(
        refreshed.operator_policy_hash,
        captured_identity.operator_policy_hash
    );
}

#[test]
fn exact_committed_candidate_is_reused_without_recompiling_on_reload() {
    let root = tempfile::tempdir().unwrap();
    let (master, _) = disk_policy(root.path());
    let runtime = candidate_runtime();
    let first = capture_operator_policy(
        &master,
        "daemon-test",
        &runtime,
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    let cached = runtime
        .matching(
            &first.identity.config_revision,
            &first.identity.operator_policy_hash,
        )
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(&first.compiled, &cached.compiled()));

    let second = capture_operator_policy(
        &master,
        "daemon-test",
        &runtime,
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    assert!(Arc::ptr_eq(&first.compiled, &second.compiled));
}

#[test]
fn policy_affecting_boot_drift_is_rejected_instead_of_using_legacy_rules() {
    let root = tempfile::tempdir().unwrap();
    let (master, _) = disk_policy(root.path());
    let captured = capture_operator_policy(
        &master,
        "daemon-test",
        &candidate_runtime(),
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    let mut runtime_config = captured.projected.clone();
    runtime_config
        .profiles
        .get_mut("default")
        .unwrap()
        .custom_lists
        .clear();

    let error = admit_boot_capture(
        Some(captured),
        &runtime_config,
        RuntimeCapabilityAttestation::AuthoritativeSchema5Tree,
    )
    .err()
    .expect("policy drift must abort boot");
    assert!(error.to_string().contains("retry startup"));
}

#[test]
fn startup_only_overrides_keep_the_admitted_schema5_policy() {
    let root = tempfile::tempdir().unwrap();
    let (master, _) = disk_policy(root.path());
    let captured = capture_operator_policy(
        &master,
        "daemon-test",
        &candidate_runtime(),
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    let compiled = Arc::clone(&captured.compiled);
    let mut runtime_config = captured.projected.clone();
    runtime_config.server.listen = "127.0.0.1:15354".parse().unwrap();
    runtime_config.upstream.servers = vec!["192.0.2.54:53".into()];
    runtime_config.lists.update_interval_secs = 900;

    let admitted = admit_boot_capture(
        Some(captured),
        &runtime_config,
        RuntimeCapabilityAttestation::AuthoritativeSchema5Tree,
    )
    .expect("startup-only overrides remain coherent")
    .expect("authoritative boot must retain its capture");
    assert!(Arc::ptr_eq(&compiled, &admitted.compiled));
}

#[cfg(feature = "cluster")]
#[test]
fn cluster_reload_carries_the_same_complete_capture_as_the_resolver() {
    let root = tempfile::tempdir().unwrap();
    let (master, pack) = disk_policy(root.path());
    let mut config: ConfigV5 = toml::from_str(&std::fs::read_to_string(&master).unwrap()).unwrap();
    config.cluster.enabled = true;
    config.cluster.token_hash = Some("a".repeat(64));
    std::fs::write(&master, toml::to_string(&config).unwrap()).unwrap();
    let captured = capture_operator_policy(
        &master,
        "daemon-test",
        &candidate_runtime(),
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    let snapshot = captured.cluster_snapshot.as_ref().unwrap();
    assert_eq!(
        snapshot.config_revision(),
        captured.identity.config_revision
    );
    assert_eq!(
        snapshot.operator_policy_hash(),
        captured.identity.operator_policy_hash
    );
    let captured_body = Arc::clone(&snapshot.packs()[&Id::new("local").unwrap()].bytes);
    std::fs::write(&pack, b"||later.example.test^\n").unwrap();
    let state = crate::cluster::ClusterState::new(
        crate::config::schema::ClusterRole::Primary,
        1,
        "a".repeat(64),
        Vec::new(),
    );
    let guard = crate::config::write_lock::acquire_for_migration(&master).unwrap();
    state.update_policy(&guard, Arc::clone(snapshot)).unwrap();
    assert!(Arc::ptr_eq(
        snapshot,
        state.policy().snapshot.as_ref().unwrap()
    ));
    assert_eq!(captured_body.as_ref(), b"||blocked.example.test^\n");
    assert_eq!(
        state
            .policy()
            .manifest
            .as_ref()
            .unwrap()
            .operator_policy_hash,
        captured.identity.operator_policy_hash
    );
}

#[test]
fn cosmetic_pack_edit_changes_revision_but_not_semantic_hash() {
    let root = tempfile::tempdir().unwrap();
    let (master, pack) = disk_policy(root.path());
    let runtime = candidate_runtime();
    let before = capture_operator_policy(
        &master,
        "daemon-test",
        &runtime,
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    hardened_atomic_write(
        &pack,
        b"# operator comment\n||blocked.example.test^\n",
        AtomicWriteOpts::default(),
    )
    .unwrap();
    let after = capture_operator_policy(
        &master,
        "daemon-test",
        &runtime,
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    assert_ne!(
        before.identity.config_revision,
        after.identity.config_revision
    );
    assert_eq!(
        before.identity.operator_policy_hash,
        after.identity.operator_policy_hash
    );
    assert_eq!(before.audit_hash, after.audit_hash);

    hardened_atomic_write(
        &pack,
        b"||blocked.example.test^\n# inactive note\n",
        AtomicWriteOpts::default(),
    )
    .unwrap();
    let skipped = capture_operator_policy(
        &master,
        "daemon-test",
        &runtime,
        AuditWarningEmission::Quiet,
    )
    .unwrap();
    assert_ne!(
        after.identity.config_revision,
        skipped.identity.config_revision
    );
    assert_eq!(
        after.identity.operator_policy_hash,
        skipped.identity.operator_policy_hash
    );
}

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response, StatusCode};
use axum::Router;
use tokio::sync::mpsc;

use crate::cluster::corpus::{CorpusManifest, CorpusStore};
use crate::cluster::dto::{
    ActiveArtifactAck, ArtifactIdentity, HeartbeatV2Response, ManifestResponse,
};
use crate::cluster::manifest::{Manifest, ObjectRef, Requirements, RuleRequirements};
use crate::cluster::node_control::{
    ActivePairProvider, ActivePolicyCorpus, NodeController, NodeListenerControl, NodeListenerSpec,
};
use crate::cluster::observe::ClusterObserve;
use crate::config::atomic_write::{hardened_atomic_write, AtomicWriteOpts};

const HEARTBEAT: &str = "/api/cluster/v2/heartbeat";
const MASTER: &str = r#"schema_version = 5
includes = ["cluster.d/*.toml"]
[server]
listen = "127.0.0.1:15354"
[upstream]
servers = ["192.0.2.1:53"]
[cluster]
enabled = true
role = "secondary"
peer = "https://192.0.2.2"
token_hash = "fixture-token-hash"
"#;
const POLICY: &[u8] = b"schema_version = 5\n[server]\ndefault_profile = \"default\"\n[profiles.default]\ndisplay_name = \"Default\"\n[upstream]\nservers = [\"192.0.2.1:53\"]\n";

#[derive(Clone)]
struct Replies {
    heartbeat_status: StatusCode,
    heartbeat: Vec<u8>,
    manifest: Vec<u8>,
    object: Vec<u8>,
    stall_objects: bool,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Replies {
    fn for_manifest(manifest: &Manifest) -> Self {
        Self {
            heartbeat_status: StatusCode::OK,
            heartbeat: serde_json::to_vec(&HeartbeatV2Response {
                desired: ArtifactIdentity::from(manifest),
                active_acknowledged: false,
                desired_corpus: None,
                corpus_acknowledged: false,
            })
            .unwrap(),
            manifest: manifest_delivery(manifest),
            object: POLICY.to_vec(),
            stall_objects: false,
            requests: Arc::default(),
        }
    }
}

async fn respond(State(replies): State<Replies>, request: Request<Body>) -> Response<Body> {
    let path = request.uri().path();
    replies
        .requests
        .lock()
        .unwrap()
        .push(format!("{} {path}", request.method()));
    let (status, body) = if path == HEARTBEAT {
        (replies.heartbeat_status, replies.heartbeat)
    } else if path.ends_with("/manifest") {
        (StatusCode::OK, replies.manifest)
    } else if path.contains("/objects/") {
        if replies.stall_objects {
            std::future::pending::<()>().await;
        }
        (StatusCode::OK, replies.object)
    } else {
        (StatusCode::NOT_FOUND, Vec::new())
    };
    Response::builder()
        .status(status)
        .body(Body::from(body))
        .unwrap()
}

struct Peer {
    url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Peer {
    async fn start(replies: Replies) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let router = Router::new().fallback(respond).with_state(replies);
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self { url, task }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn manifest() -> Manifest {
    let mut manifest = Manifest {
        artifact_format: 2,
        schema_version: 5,
        operator_rule_grammar: "1".into(),
        compiled_cost_version: crate::filter::operator_rules::CompiledCostV1::VERSION,
        primary_lineage: "1".repeat(64),
        policy_epoch: 1,
        config_revision: "2".repeat(64),
        operator_policy_hash: "3".repeat(64),
        policy_toml: ObjectRef::of(POLICY),
        packs: Vec::new(),
        mounts: BTreeMap::from([("default".into(), Vec::new())]),
        requirements: Requirements {
            version: 1,
            compiler_version: 1,
            pack_bytes: 0,
            store: RuleRequirements::default(),
            profiles: BTreeMap::from([("default".into(), RuleRequirements::default())]),
            packs: BTreeMap::new(),
        },
        artifact_hash: String::new(),
    };
    manifest.artifact_hash = manifest.canonical_hash().unwrap();
    manifest.validate().unwrap();
    manifest
}

fn manifest_delivery(manifest: &Manifest) -> Vec<u8> {
    serde_json::to_vec(&ManifestResponse {
        manifest: manifest.clone(),
        available_until: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600,
    })
    .unwrap()
}

fn applicable_artifact() -> (Manifest, BTreeMap<String, Arc<[u8]>>) {
    let config: crate::config::schema::ConfigV5 =
        toml::from_str(std::str::from_utf8(POLICY).unwrap()).unwrap();
    let snapshot = crate::cluster::artifact::PolicySnapshot::from_target_v5(
        &config,
        &crate::config::target_v5::PackBodiesV5::new(BTreeMap::new()),
        "2".repeat(64),
    )
    .unwrap();
    let publication = snapshot.publication(&"1".repeat(64), 1).unwrap();
    (
        Manifest::decode(&publication.manifest).unwrap(),
        publication.objects,
    )
}

fn receiver() -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let master = root.path().join("config.toml");
    hardened_atomic_write(&master, MASTER.as_bytes(), AtomicWriteOpts::default()).unwrap();
    (root, master)
}

fn candidate_runtime() -> Arc<crate::operator_rules::PolicyCandidateRuntime> {
    let limits = crate::filter::operator_rules::RuleCompileLimits::default();
    Arc::new(crate::operator_rules::PolicyCandidateRuntime::new(
        crate::filter::operator_rules::CompileAdmission::new(limits.max_compiled_bytes_total, 1)
            .unwrap(),
    ))
}

/// A legacy secondary's own file: `upstream` belongs to the replicated policy.
fn receiver_local_config() -> String {
    MASTER.replace("[upstream]\nservers = [\"192.0.2.1:53\"]\n", "")
}

struct NoListeners;

#[async_trait]
impl NodeListenerControl for NoListeners {
    async fn prepare(&self, _spec: NodeListenerSpec) -> anyhow::Result<()> {
        Ok(())
    }

    async fn retire(&self, _endpoint: std::net::SocketAddr) -> anyhow::Result<()> {
        Ok(())
    }
}

struct NoPair;

#[async_trait]
impl ActivePairProvider for NoPair {
    fn active_pair(&self) -> Option<ActivePolicyCorpus> {
        None
    }

    async fn enrollment_pair(&self) -> anyhow::Result<ActivePolicyCorpus> {
        anyhow::bail!("this fixture has no published pair")
    }

    async fn verified_pair(&self) -> anyhow::Result<Option<ActivePolicyCorpus>> {
        Ok(None)
    }
}

const SETUP_ERROR: &str = "node replication credential or pinned TLS setup unavailable";

/// Run the real poll loop for a secondary whose master cannot be read yet.
fn spawn_unreadable_secondary(
    master: PathBuf,
    peer: String,
    observe: Arc<ClusterObserve>,
    reload_tx: mpsc::Sender<Option<u32>>,
) -> tokio::task::JoinHandle<()> {
    hardened_atomic_write(&master, b"schema_version =", AtomicWriteOpts::default()).unwrap();
    let (restart, _receiver) = crate::cluster::managed_restart::channel(1);
    let controller = NodeController::new(
        master.clone(),
        Arc::new(NoListeners),
        restart,
        Arc::new(NoPair),
    );
    tokio::spawn(super::run(
        master,
        reload_tx,
        peer,
        "fixture-token".into(),
        Duration::from_millis(20),
        None,
        observe,
        None,
        None,
        candidate_runtime(),
        controller,
    ))
}

async fn wait_for(what: &str, condition: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

/// A master that cannot be read makes `modern_membership` answer `true`, so a
/// legacy node starts on the credential branch. The later ticks must read the
/// membership again and sync on the legacy branch, with no restart.
#[tokio::test]
async fn failed_transport_setup_syncs_on_a_later_tick_without_a_restart() {
    let (policy, objects) = applicable_artifact();
    let mut replies = Replies::for_manifest(&policy);
    replies.object = objects[&policy.policy_toml.sha256].to_vec();
    let requests = Arc::clone(&replies.requests);
    let peer = Peer::start(replies).await;
    let (_root, master) = receiver();
    let observe = Arc::new(ClusterObserve::new_secondary(None, peer.url.clone(), 45));
    let (reload_tx, mut reload_rx) = mpsc::channel(1);
    let poll = spawn_unreadable_secondary(
        master.clone(),
        peer.url.clone(),
        Arc::clone(&observe),
        reload_tx,
    );

    wait_for("the setup failure", || {
        observe.load_sync().last_error.as_deref() == Some(SETUP_ERROR)
    })
    .await;
    assert!(requests.lock().unwrap().is_empty());
    assert!(!poll.is_finished());

    hardened_atomic_write(
        &master,
        receiver_local_config().as_bytes(),
        AtomicWriteOpts::default(),
    )
    .unwrap();
    let reload = tokio::time::timeout(Duration::from_secs(30), reload_rx.recv())
        .await
        .expect("the later tick requests a reload");
    assert_eq!(reload, Some(None));
    let ledger = crate::cluster::apply::load_persisted(&master)
        .unwrap()
        .expect("the later tick persists the artifact");
    assert_eq!(ledger.manifest.artifact_hash, policy.artifact_hash);
    assert!(requests
        .lock()
        .unwrap()
        .contains(&format!("POST {HEARTBEAT}")));
    wait_for("an error past setup", || {
        observe
            .load_sync()
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("ArtifactActivationPending"))
    })
    .await;

    drop(reload_rx);
    tokio::time::timeout(Duration::from_secs(30), poll)
        .await
        .expect("a closed reload channel stops the poll loop")
        .unwrap();
}

#[tokio::test]
async fn failed_transport_setup_stops_when_the_reload_channel_closes() {
    let (_root, master) = receiver();
    let observe = Arc::new(ClusterObserve::new_secondary(
        None,
        "http://127.0.0.1:9".into(),
        45,
    ));
    let (reload_tx, reload_rx) = mpsc::channel(1);
    let poll = spawn_unreadable_secondary(
        master,
        "http://127.0.0.1:9".into(),
        Arc::clone(&observe),
        reload_tx,
    );
    wait_for("the setup failure", || {
        observe.load_sync().last_error.as_deref() == Some(SETUP_ERROR)
    })
    .await;

    drop(reload_rx);
    tokio::time::timeout(Duration::from_secs(30), poll)
        .await
        .expect("a closed reload channel stops the setup retry")
        .unwrap();
}

async fn rejected_without_policy_change(replies: Replies, expected_error: &str) -> Vec<String> {
    let requests = Arc::clone(&replies.requests);
    let peer = Peer::start(replies).await;
    let (root, master) = receiver();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let (reload_tx, mut reload_rx) = mpsc::channel(1);
    let previous_hash = Some("4".repeat(64));
    let mut last_config_hash = previous_hash.clone();
    let runtime = candidate_runtime();
    let error = super::poll_once_v2(
        &client,
        &peer.url,
        "fixture-token",
        &master,
        &reload_tx,
        &mut last_config_hash,
        None,
        Some("secondary.test"),
        None,
        &runtime,
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains(expected_error),
        "expected {expected_error:?}, got {error:#}"
    );
    assert_eq!(last_config_hash, previous_hash);
    assert_eq!(std::fs::read(&master).unwrap(), MASTER.as_bytes());
    assert!(!root
        .path()
        .join(crate::cluster::transaction::BUNDLE_PATH)
        .exists());
    assert!(!root.path().join("packs").exists());
    assert!(crate::cluster::apply::load_persisted(&master)
        .unwrap()
        .is_none());
    assert!(matches!(
        reload_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let recorded = requests.lock().unwrap().clone();
    recorded
}

#[tokio::test]
async fn capability_rejection_does_not_fall_back_to_legacy_or_change_policy() {
    let mut replies = Replies::for_manifest(&manifest());
    replies.heartbeat_status = StatusCode::UPGRADE_REQUIRED;
    replies.heartbeat = b"ArtifactCapabilityMismatch".to_vec();
    let requests = rejected_without_policy_change(replies, "artifact heartbeat HTTP 426").await;
    assert_eq!(requests, [format!("POST {HEARTBEAT}")]);
}

async fn heartbeat_failure_text(body: Vec<u8>) -> String {
    let mut replies = Replies::for_manifest(&manifest());
    replies.heartbeat_status = StatusCode::SERVICE_UNAVAILABLE;
    replies.heartbeat = body;
    let peer = Peer::start(replies).await;
    let (_root, master) = receiver();
    let (reload_tx, _reload_rx) = mpsc::channel(1);
    super::poll_once_v2(
        &reqwest::Client::builder().no_proxy().build().unwrap(),
        &peer.url,
        "fixture-token",
        &master,
        &reload_tx,
        &mut None,
        None,
        None,
        None,
        &candidate_runtime(),
    )
    .await
    .unwrap_err()
    .to_string()
}

#[tokio::test]
async fn heartbeat_failure_keeps_the_reason_the_primary_sent() {
    assert_eq!(
        heartbeat_failure_text(b"ArtifactPublicationPending".to_vec()).await,
        "artifact heartbeat HTTP 503 Service Unavailable: ArtifactPublicationPending"
    );
}

#[tokio::test]
async fn heartbeat_failure_reason_reaches_the_error_without_control_characters() {
    assert_eq!(
        heartbeat_failure_text(b" Pending\x1b[31m\tretry\x07\n".to_vec()).await,
        "artifact heartbeat HTTP 503 Service Unavailable: Pending\u{FFFD}[31m\u{FFFD}retry\u{FFFD}"
    );
}

#[tokio::test]
async fn heartbeat_failure_without_a_usable_reason_keeps_the_bare_status() {
    for body in [Vec::new(), b" \r\n".to_vec(), vec![b'x'; 1025]] {
        assert_eq!(
            heartbeat_failure_text(body).await,
            "artifact heartbeat HTTP 503 Service Unavailable"
        );
    }
}

#[tokio::test]
async fn oversized_heartbeat_stops_before_manifest_and_policy_writes() {
    let mut replies = Replies::for_manifest(&manifest());
    replies.heartbeat.resize(16 * 1024 + 1, b' ');
    let requests =
        rejected_without_policy_change(replies, "heartbeat response exceeds the 16384-byte cap")
            .await;
    assert_eq!(requests, [format!("POST {HEARTBEAT}")]);
}

#[tokio::test]
async fn heartbeat_manifest_disagreement_stops_before_object_downloads() {
    let desired = manifest();
    let mut replies = Replies::for_manifest(&desired);
    let mut different = desired.clone();
    different.policy_epoch += 1;
    different.artifact_hash = different.canonical_hash().unwrap();
    different.validate().unwrap();
    replies.manifest = manifest_delivery(&different);
    let requests =
        rejected_without_policy_change(replies, "ArtifactIdentityMismatch: heartbeat and manifest")
            .await;
    assert_eq!(
        requests,
        [
            format!("POST {HEARTBEAT}"),
            format!(
                "GET /api/cluster/v2/artifacts/{}/manifest",
                desired.artifact_hash
            ),
        ]
    );
}

#[tokio::test]
async fn object_size_and_digest_failures_leave_policy_unmodified() {
    let desired = manifest();
    let mut oversized = POLICY.to_vec();
    oversized.push(b'\n');
    let mut wrong_digest = POLICY.to_vec();
    wrong_digest[0] = b'#';
    let cases = [
        (
            oversized,
            format!(
                "artifact object response exceeds the {}-byte cap",
                POLICY.len()
            ),
        ),
        (
            wrong_digest,
            "ArtifactObjectMismatch: size or digest".into(),
        ),
    ];
    for (object, error) in cases {
        let mut replies = Replies::for_manifest(&desired);
        replies.object = object;
        let requests = rejected_without_policy_change(replies, &error).await;
        assert_eq!(
            requests,
            [
                format!("POST {HEARTBEAT}"),
                format!(
                    "GET /api/cluster/v2/artifacts/{}/manifest",
                    desired.artifact_hash
                ),
                format!(
                    "GET /api/cluster/v2/artifacts/{}/objects/{}",
                    desired.artifact_hash, desired.policy_toml.sha256
                ),
            ]
        );
    }
}

const CORPUS_BODY: &[u8] = b"blocked.example\n";

/// A modern secondary at rest: policy applied, corpus installed and active, and
/// the live proof of that pair recorded.
struct SettledNode {
    _root: tempfile::TempDir,
    master: PathBuf,
    store: CorpusStore,
    corpus: CorpusManifest,
    observe: ClusterObserve,
}

async fn settled_node() -> SettledNode {
    let (root, master) = receiver();
    let local = receiver_local_config();
    hardened_atomic_write(&master, local.as_bytes(), AtomicWriteOpts::default()).unwrap();
    let (policy, objects) = applicable_artifact();
    let (reload_tx, _reload_rx) = mpsc::channel(1);
    crate::cluster::apply::apply_artifact(
        &master,
        policy.clone(),
        objects,
        &reload_tx,
        candidate_runtime(),
    )
    .await
    .unwrap();
    hardened_atomic_write(
        &master,
        modern_config(&local).as_bytes(),
        AtomicWriteOpts::default(),
    )
    .unwrap();

    let artifact = ArtifactIdentity::from(&policy);
    let corpus = corpus_of(&artifact, CORPUS_BODY, 1_800_000_000);
    let store = CorpusStore::open(&master).unwrap();
    let mut stage = store.stage(&corpus.sources[0].body).unwrap();
    stage.write_chunk(CORPUS_BODY).unwrap();
    stage.finish(&store).unwrap();
    store.install_manifest(&corpus).unwrap();
    store.mark_active(&corpus.generation, &artifact).unwrap();
    let observe = ClusterObserve::new_secondary(None, "https://primary.example.test".into(), 45);
    observe.record_active_pair(artifact, corpus.generation.clone());
    SettledNode {
        _root: root,
        master,
        store,
        corpus,
        observe,
    }
}

fn modern_config(local: &str) -> String {
    format!(
        "{local}membership_version = 1\ncluster_id = \"11111111-1111-4111-8111-111111111111\"\nprimary_node_id = \"22222222-2222-4222-8222-222222222222\"\nprimary_cert_fingerprint = \"{}\"\n[node]\nid = \"33333333-3333-4333-8333-333333333333\"\n",
        "a".repeat(64)
    )
}

fn corpus_of(artifact: &ArtifactIdentity, body: &[u8], fetched_at: i64) -> CorpusManifest {
    let source = super::corpus_transport_tests::manifest(body, fetched_at)
        .sources
        .remove(0);
    CorpusManifest::new(artifact.clone(), vec![source], Vec::new()).unwrap()
}

/// A primary that offers `corpus` and answers an object GET with [`CORPUS_BODY`].
fn offering(corpus: &CorpusManifest) -> Replies {
    let mut replies = Replies::for_manifest(&manifest());
    replies.heartbeat = serde_json::to_vec(&HeartbeatV2Response {
        desired: corpus.artifact.clone(),
        active_acknowledged: false,
        desired_corpus: Some(corpus.generation.clone()),
        corpus_acknowledged: false,
    })
    .unwrap();
    replies.manifest = serde_json::to_vec(corpus).unwrap();
    replies.object = CORPUS_BODY.to_vec();
    replies
}

/// One poll of a modern node. Without a resolver no poll converges, so each one
/// ends in an error past the corpus step.
async fn poll_modern(
    node: &SettledNode,
    peer: &Peer,
    observe: Option<&ClusterObserve>,
) -> anyhow::Error {
    let (reload_tx, _reload_rx) = mpsc::channel(1);
    poll_with_wait(node, peer, observe, &reload_tx, &mut None, None, &mut None)
        .await
        .unwrap_err()
}

async fn poll_with_wait(
    node: &SettledNode,
    peer: &Peer,
    observe: Option<&ClusterObserve>,
    reload_tx: &mpsc::Sender<Option<u32>>,
    wait: &mut Option<super::ActivationWait>,
    profiles: Option<&crate::profiles::ProfileResolver>,
    last_hash: &mut Option<String>,
) -> anyhow::Result<()> {
    super::poll_once_v2_observed(
        &reqwest::Client::builder().no_proxy().build().unwrap(),
        &peer.url,
        "fixture-token",
        &node.master,
        reload_tx,
        last_hash,
        None,
        None,
        profiles,
        &candidate_runtime(),
        observe,
        wait,
    )
    .await
}

fn corpus_requests(requests: &Mutex<Vec<String>>) -> Vec<String> {
    let requests = requests.lock().unwrap();
    requests
        .iter()
        .filter(|request| request.contains("/corpus/"))
        .cloned()
        .collect()
}

fn corpus_object_request(corpus: &CorpusManifest) -> String {
    format!(
        "GET /api/cluster/v2/corpus/objects/{}",
        corpus.sources[0].body.sha256
    )
}

const CORPUS_MANIFEST_REQUEST: &str = "GET /api/cluster/v2/corpus/manifest";

/// The fetch runs while `desired` is stale, because a skip there would leave it
/// stale for good and the node would never acknowledge. The identical next poll
/// then finds the pair settled: with its object gone, a poll that opened it
/// would ask the primary for it or fail on the verification.
#[tokio::test]
async fn poll_stops_touching_the_corpus_once_the_pair_is_settled() {
    let node = settled_node().await;
    let replaced = corpus_of(&node.corpus.artifact, CORPUS_BODY, 1_800_000_060);
    drop(node.store.record_desired(&replaced).unwrap());
    let replies = offering(&node.corpus);
    let requests = Arc::clone(&replies.requests);
    let peer = Peer::start(replies).await;

    let error = poll_modern(&node, &peer, Some(&node.observe)).await;
    assert!(
        error.to_string().contains("ArtifactActivationPending"),
        "the fetched corpus must commit before the convergence check: {error:#}"
    );
    assert_eq!(corpus_requests(&requests), [CORPUS_MANIFEST_REQUEST]);
    let generation = Some(node.corpus.generation.clone());
    assert_eq!(node.store.pair_state().unwrap().desired, generation);

    let object = node
        .store
        .object_path(&node.corpus.sources[0].body.sha256)
        .unwrap();
    std::fs::remove_file(object).unwrap();
    let error = poll_modern(&node, &peer, Some(&node.observe)).await;
    assert_eq!(corpus_requests(&requests), [CORPUS_MANIFEST_REQUEST]);
    assert!(
        error.to_string().contains("ArtifactActivationPending"),
        "the convergence check must still run: {error:#}"
    );
    assert_eq!(
        *requests.lock().unwrap(),
        [
            format!("POST {HEARTBEAT}"),
            CORPUS_MANIFEST_REQUEST.to_owned(),
            format!("POST {HEARTBEAT}"),
        ]
    );
}

/// `pair.json` survives a restart and the live proof does not, so a boot poll
/// keeps the full path and repairs a damaged object.
#[tokio::test]
async fn poll_without_a_live_proof_keeps_the_full_path_on_a_settled_pair() {
    let node = settled_node().await;
    let replies = offering(&node.corpus);
    let requests = Arc::clone(&replies.requests);
    let peer = Peer::start(replies).await;
    let body = &node.corpus.sources[0].body;
    std::fs::remove_file(node.store.object_path(&body.sha256).unwrap()).unwrap();

    poll_modern(&node, &peer, None).await;
    assert_eq!(
        corpus_requests(&requests),
        [
            CORPUS_MANIFEST_REQUEST.to_owned(),
            corpus_object_request(&node.corpus)
        ]
    );
    assert!(node.store.has_object(body));
}

#[tokio::test]
async fn poll_installs_a_new_generation() {
    let node = settled_node().await;
    let next = CorpusManifest::new(node.corpus.artifact.clone(), Vec::new(), Vec::new()).unwrap();
    let replies = offering(&next);
    let requests = Arc::clone(&replies.requests);
    let peer = Peer::start(replies).await;

    let error = poll_modern(&node, &peer, Some(&node.observe)).await;
    assert!(
        error.to_string().contains("CorpusActivationPending"),
        "unexpected error: {error:#}"
    );
    assert_eq!(corpus_requests(&requests), [CORPUS_MANIFEST_REQUEST]);
    let pair = node.store.pair_state().unwrap();
    assert_eq!(pair.persisted, Some(next.generation));
    assert_eq!(pair.active, Some(node.corpus.generation.clone()));
}

#[tokio::test(start_paused = true)]
async fn overrun_waits_a_full_interval_and_short_polls_keep_their_cadence() {
    let interval = Duration::from_secs(15);
    let start = tokio::time::Instant::now();
    let first = super::next_poll(None, interval).await;
    assert_eq!(first, start);
    tokio::time::advance(Duration::from_secs(3)).await;
    let second = super::next_poll(Some(first), interval).await;
    assert_eq!(second, first + interval);
    tokio::time::advance(Duration::from_secs(73)).await;
    let completed = tokio::time::Instant::now();
    let third = super::next_poll(Some(second), interval).await;
    assert_eq!(third, completed + interval);
}

#[tokio::test]
async fn pending_generation_keeps_heartbeats_and_retries_only_after_the_deadline() {
    use super::ActivationNotice;
    use std::os::unix::fs::MetadataExt;

    let node = settled_node().await;
    let next = CorpusManifest::new(node.corpus.artifact.clone(), Vec::new(), Vec::new()).unwrap();
    let replies = offering(&next);
    let requests = Arc::clone(&replies.requests);
    let peer = Peer::start(replies).await;
    let (tx, mut rx) = mpsc::channel(1);
    let mut wait = None;
    let mut last_hash = Some("last-confirmed".to_owned());
    let observe = Some(&node.observe);

    let error = poll_with_wait(&node, &peer, observe, &tx, &mut wait, None, &mut last_hash)
        .await
        .unwrap_err();
    assert!(error.is::<super::ActivationPending>());
    assert_eq!(
        wait.as_mut().unwrap().take_notice(),
        ActivationNotice::Started
    );
    // The consumer has dequeued the request but activation is still in flight.
    assert_eq!(rx.try_recv().unwrap(), None);
    let object = node
        .store
        .object_path(&node.corpus.sources[0].body.sha256)
        .unwrap();
    let pair_path = object.parent().unwrap().parent().unwrap().join("pair.json");
    let pair = std::fs::File::open(&pair_path).unwrap();
    for _ in 0..5 {
        let error = poll_with_wait(&node, &peer, observe, &tx, &mut wait, None, &mut last_hash)
            .await
            .unwrap_err();
        assert!(error.is::<super::ActivationPending>());
        assert_eq!(
            wait.as_mut().unwrap().take_notice(),
            ActivationNotice::Waiting
        );
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }
    assert_eq!(
        std::fs::metadata(pair_path).unwrap().ino(),
        pair.metadata().unwrap().ino()
    );
    assert_eq!(corpus_requests(&requests), [CORPUS_MANIFEST_REQUEST]);
    assert_eq!(requests.lock().unwrap().len(), 7);
    assert_eq!(last_hash.as_deref(), Some("last-confirmed"));

    let pending = wait.as_mut().unwrap();
    pending.requested_at -= super::ACTIVATION_RETRY;
    pending.started_at -= super::ACTIVATION_RETRY;
    let error = poll_with_wait(&node, &peer, observe, &tx, &mut wait, None, &mut last_hash)
        .await
        .unwrap_err();
    assert!(error.is::<super::ActivationPending>());
    assert_eq!(
        wait.as_mut().unwrap().take_notice(),
        ActivationNotice::Overdue
    );
    assert_eq!(
        wait.as_mut().unwrap().take_notice(),
        ActivationNotice::Waiting
    );
    assert_eq!(rx.try_recv().unwrap(), None);

    let ledger = crate::cluster::apply::load_persisted(&node.master)
        .unwrap()
        .unwrap();
    let resolver = crate::profiles::ProfileResolver::build_with_policy_identity(
        &crate::config::schema::ConfigV1::test_scaffold(),
        &crate::config::custom_list::CustomListStore::new(),
        crate::operator_rules::activation::ActivePolicyIdentity {
            daemon_instance_id: "secondary-instance".into(),
            config_revision: ledger.config_revision,
            operator_policy_hash: ledger.manifest.operator_policy_hash,
            resolver_generation: 1,
        },
    );
    node.store
        .mark_active(&next.generation, &next.artifact)
        .unwrap();
    node.observe
        .record_active_pair(next.artifact.clone(), next.generation.clone());
    let mut acknowledged = offering(&next);
    acknowledged.heartbeat = serde_json::to_vec(&HeartbeatV2Response {
        desired: next.artifact.clone(),
        active_acknowledged: true,
        desired_corpus: Some(next.generation.clone()),
        corpus_acknowledged: true,
    })
    .unwrap();
    let peer = Peer::start(acknowledged).await;
    poll_with_wait(
        &node,
        &peer,
        observe,
        &tx,
        &mut wait,
        Some(&resolver),
        &mut last_hash,
    )
    .await
    .unwrap();
    assert_eq!(last_hash, Some(next.artifact.artifact_hash));
    assert!(wait.is_none());
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn pending_activation_preserves_failures_and_never_delays_a_changed_target() {
    let node = settled_node().await;
    let next = CorpusManifest::new(node.corpus.artifact.clone(), Vec::new(), Vec::new()).unwrap();
    let peer = Peer::start(offering(&next)).await;
    let (tx, mut rx) = mpsc::channel(1);
    let mut wait = None;
    let observe = Some(&node.observe);
    let error = poll_with_wait(&node, &peer, observe, &tx, &mut wait, None, &mut None)
        .await
        .unwrap_err();
    assert!(error.is::<super::ActivationPending>());
    assert_eq!(rx.try_recv().unwrap(), None);

    let mut failed = offering(&next);
    failed.heartbeat_status = StatusCode::SERVICE_UNAVAILABLE;
    failed.heartbeat = b"CorpusActivationPending".to_vec();
    let peer = Peer::start(failed).await;
    let error = poll_with_wait(&node, &peer, observe, &tx, &mut wait, None, &mut None)
        .await
        .unwrap_err();
    assert!(!error.is::<super::ActivationPending>());
    assert!(error.to_string().contains("503"));
    assert!(wait.is_some());

    let changed = corpus_of(&node.corpus.artifact, CORPUS_BODY, 1_800_000_060);
    let peer = Peer::start(offering(&changed)).await;
    let error = poll_with_wait(&node, &peer, observe, &tx, &mut wait, None, &mut None)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("CorpusSourcePlanMismatch"),
        "{error:#}"
    );
    assert!(wait.is_none());
    let pair = node.store.pair_state().unwrap();
    assert_eq!(pair.desired, Some(changed.generation));
    assert_eq!(pair.persisted, Some(next.generation));
    assert_eq!(pair.active, Some(node.corpus.generation));
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

/// The list-only path: the policy is the same, so the store's pointer still
/// names the active generation, which passes. The new generation lists a
/// source the local config does not have, and must not install.
#[tokio::test]
async fn poll_refuses_a_new_generation_the_local_config_cannot_take() {
    let node = settled_node().await;
    let admitted =
        CorpusManifest::new(node.corpus.artifact.clone(), Vec::new(), Vec::new()).unwrap();
    node.store.install_manifest(&admitted).unwrap();
    node.store
        .mark_active(&admitted.generation, &admitted.artifact)
        .unwrap();
    let next = corpus_of(&node.corpus.artifact, CORPUS_BODY, 1_800_000_060);
    let peer = Peer::start(offering(&next)).await;

    let error = poll_modern(&node, &peer, Some(&node.observe)).await;
    assert!(
        error.to_string().contains("CorpusSourcePlanMismatch"),
        "unexpected error: {error:#}"
    );
    let pair = node.store.pair_state().unwrap();
    assert_eq!(pair.persisted, Some(admitted.generation.clone()));
    assert_eq!(pair.active, Some(admitted.generation.clone()));
    assert_eq!(pair.desired, Some(next.generation));
    let pointed = node
        .store
        .manifest_for_artifact(&admitted.artifact.artifact_hash)
        .unwrap();
    assert_eq!(pointed, admitted);
}

/// The preflight reads the manifest in hand, so the identity check stands
/// at the fetch: a manifest for the same hash and another policy epoch.
#[tokio::test]
async fn poll_refuses_a_generation_of_another_policy_identity() {
    let node = settled_node().await;
    let mut other = node.corpus.artifact.clone();
    other.policy_epoch += 1;
    let next = corpus_of(&other, CORPUS_BODY, 1_800_000_060);
    let mut replies = offering(&next);
    replies.heartbeat = serde_json::to_vec(&HeartbeatV2Response {
        desired: node.corpus.artifact.clone(),
        active_acknowledged: false,
        desired_corpus: Some(next.generation.clone()),
        corpus_acknowledged: false,
    })
    .unwrap();
    let peer = Peer::start(replies).await;

    let error = poll_modern(&node, &peer, Some(&node.observe)).await;
    assert!(
        error.to_string().contains("CorpusArtifactIdentityMismatch"),
        "unexpected error: {error:#}"
    );
    let pair = node.store.pair_state().unwrap();
    assert_eq!(pair.persisted, Some(node.corpus.generation.clone()));
}

/// A new artifact has no pointer until its corpus is prepared, and the apply
/// path of a modern node finds its manifest through that first pointer.
#[tokio::test]
async fn apply_finds_the_prepared_manifest_of_a_new_artifact() {
    let (_root, master) = receiver();
    hardened_atomic_write(
        &master,
        modern_config(&receiver_local_config()).as_bytes(),
        AtomicWriteOpts::default(),
    )
    .unwrap();
    let (policy, objects) = applicable_artifact();
    let artifact = ArtifactIdentity::from(&policy);
    let store = CorpusStore::open(&master).unwrap();
    let corpus = CorpusManifest::new(artifact, Vec::new(), Vec::new()).unwrap();
    store.prepare_manifest(&corpus).unwrap();

    let (reload_tx, _reload_rx) = mpsc::channel(1);
    crate::cluster::apply::apply_artifact(
        &master,
        policy,
        objects,
        &reload_tx,
        candidate_runtime(),
    )
    .await
    .unwrap();
    assert_eq!(
        store.pair_state().unwrap().persisted,
        Some(corpus.generation)
    );
}

#[tokio::test]
async fn poll_still_refuses_a_primary_without_a_corpus() {
    let node = settled_node().await;
    let mut replies = offering(&node.corpus);
    replies.heartbeat = serde_json::to_vec(&HeartbeatV2Response {
        desired: node.corpus.artifact.clone(),
        active_acknowledged: false,
        desired_corpus: None,
        corpus_acknowledged: false,
    })
    .unwrap();
    let peer = Peer::start(replies).await;

    let error = poll_modern(&node, &peer, Some(&node.observe)).await;
    assert!(
        error.to_string().starts_with(
            "CorpusPrimaryUnavailable: the primary has no list corpus for its current policy"
        ),
        "unexpected error: {error:#}"
    );
}

/// The body of `corpus` never arrives, so this runs until it is dropped.
async fn stalled_fetch(master: &Path, peer: &Peer, corpus: &CorpusManifest) -> anyhow::Result<()> {
    super::fetch_corpus(
        &reqwest::Client::builder().no_proxy().build().unwrap(),
        &peer.url,
        "fixture-token",
        master,
        &corpus.artifact,
        &corpus.generation,
    )
    .await
    .map(|_| ())
}

async fn stalling_primary(corpus: &CorpusManifest) -> (Peer, Arc<Mutex<Vec<String>>>) {
    let mut replies = offering(corpus);
    replies.stall_objects = true;
    let requests = Arc::clone(&replies.requests);
    (Peer::start(replies).await, requests)
}

/// Dropping the stalled attempt leaves no partial object and no held lease: the
/// abandoned candidate goes as soon as `desired` moves off it.
#[tokio::test]
async fn bootstrap_serves_the_local_pair_when_the_primary_stalls() {
    let node = settled_node().await;
    let next = corpus_of(&node.corpus.artifact, b"new.example\n", 1_800_000_060);
    let (peer, requests) = stalling_primary(&next).await;

    let served = tokio::time::timeout(
        Duration::from_secs(30),
        super::bootstrap_within(
            &node.master,
            stalled_fetch(&node.master, &peer, &next),
            Duration::from_secs(2),
        ),
    )
    .await
    .expect("the deadline bounds a stalling primary")
    .unwrap();
    assert_eq!(served.generation, node.corpus.generation);
    assert!(corpus_requests(&requests).contains(&corpus_object_request(&next)));

    let pair = node.store.pair_state().unwrap();
    assert_eq!(pair.persisted, Some(node.corpus.generation.clone()));
    assert_eq!(pair.desired, Some(next.generation.clone()));
    let object = node
        .store
        .object_path(&next.sources[0].body.sha256)
        .unwrap();
    let objects = object.parent().unwrap();
    let staged = std::fs::read_dir(objects)
        .unwrap()
        .filter(|entry| {
            let name = entry.as_ref().unwrap().file_name();
            name.to_string_lossy().starts_with(".stage-")
        })
        .count();
    assert_eq!(staged, 0);
    let candidate = objects
        .parent()
        .unwrap()
        .join("candidates")
        .join(&next.generation);
    assert!(candidate.exists());
    drop(node.store.record_desired(&node.corpus).unwrap());
    assert!(!candidate.exists());
}

#[tokio::test]
async fn bootstrap_without_a_local_pair_waits_for_a_stalling_primary() {
    let (_root, master) = receiver();
    let (policy, _objects) = applicable_artifact();
    let next = corpus_of(&ArtifactIdentity::from(&policy), CORPUS_BODY, 1_800_000_000);
    let (peer, _requests) = stalling_primary(&next).await;

    assert!(
        tokio::time::timeout(
            Duration::from_secs(1),
            super::bootstrap_within(
                &master,
                stalled_fetch(&master, &peer, &next),
                Duration::from_millis(200),
            ),
        )
        .await
        .is_err(),
        "boot neither returns nor fails while the attempt runs"
    );
}

#[tokio::test]
async fn bootstrap_returns_the_local_pair_after_a_failed_attempt() {
    let node = settled_node().await;
    let served = super::bootstrap_within(
        &node.master,
        async { Err(anyhow::anyhow!("primary refused")) },
        Duration::from_secs(30),
    )
    .await
    .unwrap();
    assert_eq!(served.generation, node.corpus.generation);
}

/// The same error whether the attempt fails before the deadline or after it.
#[tokio::test]
async fn bootstrap_without_a_local_pair_reports_both_causes() {
    for delay in [Duration::ZERO, Duration::from_millis(300)] {
        let (_root, master) = receiver();
        let error = super::bootstrap_within(
            &master,
            async move {
                tokio::time::sleep(delay).await;
                Err(anyhow::anyhow!("primary refused"))
            },
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains("primary corpus acquisition failed: primary refused")
                && text.contains("CorpusBootstrapPending"),
            "{text}"
        );
    }
}

#[test]
fn persisted_artifact_retries_activation_after_a_rejected_reload_without_reapplying() {
    let desired = ArtifactIdentity::from(&manifest());
    let (reload_tx, mut reload_rx) = mpsc::channel(1);

    // First cycle: the durable artifact already matches, but the resolver has
    // no fresh acknowledgement. The reload handler consumes and rejects this
    // request; no artifact endpoint is involved in either activation retry.
    let first = super::ensure_active_convergence(Some(&desired), None, &desired, false, &reload_tx)
        .unwrap_err();
    assert!(first.to_string().contains("ArtifactActivationPending"));
    assert_eq!(reload_rx.try_recv().unwrap(), None);

    // A later poll must retry after that rejection, rather than treating the
    // persisted ledger as convergence or attempting a second artifact apply.
    let second =
        super::ensure_active_convergence(Some(&desired), None, &desired, false, &reload_tx)
            .unwrap_err();
    assert!(second.to_string().contains("ArtifactActivationPending"));
    assert_eq!(reload_rx.try_recv().unwrap(), None);
    assert!(matches!(
        reload_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    // Even a local matching identity cannot converge until the primary has
    // observed and acknowledged that exact active resolver generation.
    let active = ActiveArtifactAck {
        artifact: desired.clone(),
        local_config_revision: desired.config_revision.clone(),
        daemon_instance_id: "secondary-instance".into(),
        resolver_generation: 17,
    };
    assert!(super::ensure_active_convergence(
        Some(&desired),
        Some(&active),
        &desired,
        false,
        &reload_tx,
    )
    .is_err());
    assert!(matches!(
        reload_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert!(super::ensure_active_convergence(
        Some(&desired),
        Some(&active),
        &desired,
        true,
        &reload_tx,
    )
    .is_ok());
}

#[test]
fn active_ack_keeps_source_and_receiver_revisions_distinct_and_requires_corpus_proof() {
    let (_root, master) = receiver();
    let mut receiver_local: toml::Table = toml::from_str(MASTER).unwrap();
    receiver_local.remove("upstream").unwrap();
    hardened_atomic_write(
        &master,
        toml::to_string(&receiver_local).unwrap().as_bytes(),
        AtomicWriteOpts::default(),
    )
    .unwrap();
    let (manifest, objects) = applicable_artifact();
    let ledger = crate::cluster::artifact_apply::apply_with_resolver(
        &master,
        &manifest,
        &objects,
        &crate::cluster::transaction::ExistingReceiptAdapter,
    )
    .unwrap();
    let active = crate::operator_rules::activation::ActivePolicyIdentity {
        daemon_instance_id: "receiver-instance".into(),
        config_revision: "9".repeat(64),
        operator_policy_hash: manifest.operator_policy_hash.clone(),
        resolver_generation: 17,
    };

    let ack = super::active_artifact_ack(Some(&ledger), Some(&active), true, true).unwrap();
    assert_eq!(ack.artifact, ArtifactIdentity::from(&manifest));
    assert_eq!(ack.local_config_revision, active.config_revision);
    assert_ne!(ack.local_config_revision, manifest.config_revision);
    assert!(super::active_artifact_ack(Some(&ledger), Some(&active), true, false).is_none());
    assert!(super::active_artifact_ack(Some(&ledger), Some(&active), false, true).is_none());
}

#[test]
fn pinned_primary_origin_accepts_only_literal_ip_https_origins() {
    assert_eq!(
        super::pinned_primary_endpoint("https://127.0.0.1:8443").unwrap(),
        "127.0.0.1:8443".parse().unwrap()
    );
    assert_eq!(
        super::pinned_primary_endpoint("https://[::1]:9443/").unwrap(),
        "[::1]:9443".parse().unwrap()
    );
    for invalid in [
        "http://127.0.0.1:8443",
        "https://primary.local:8443",
        "https://user@127.0.0.1:8443",
        "https://127.0.0.1:8443/path",
        "https://127.0.0.1:8443/?query=1",
    ] {
        assert!(
            super::pinned_primary_endpoint(invalid).is_err(),
            "{invalid}"
        );
    }
}

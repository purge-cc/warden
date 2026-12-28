//! Admission on every cluster route set: the cap, the early refusal and the
//! bounded lock waits.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use axum::{Json, Router};
use tower::ServiceExt;

use super::{
    cluster_router, replication_router, ApiState, ENROLL_BODY_TIMEOUT, ENROLL_PERMITS,
    PEER_LOCK_WAIT,
};
use crate::auth::token::{generate_token, hash_token};
use crate::cluster::dto::{ClusterStats, HeartbeatV2Request, ManagementCapabilityRequest};
use crate::cluster::membership::{self, AuthenticatedNode, MembershipStore, SecretString};
use crate::cluster::node_control::{
    node_router, ActivePairProvider, ActivePolicyCorpus, ManagementOffer, NodeController,
    NodeListenerControl, NodeListenerSpec, REQUEST_PERMITS,
};
use crate::cluster::state::ClusterState;
use crate::cluster::store::PrivateStore;
use crate::config::schema::ClusterRole;
use crate::config::write_lock::{acquire_for_migration, MigrationWriteLock};

const STATUS: &str = "/api/cluster/status";
const ENROLL: &str = "/api/cluster/v2/enroll";
const STAGED: &str = "/api/nodes/v2/staging/artifacts/artifact/manifest";
const CLIENT: &str = "192.0.2.7:40000";
const WARM: &str = "192.0.2.200:40000";
const AT_ONCE: Duration = Duration::from_secs(1);
const NODE_STORE: &str = ".warden-node-control";
const NODE_STATE: &str = "state.json";

struct NoListener;

#[async_trait::async_trait]
impl NodeListenerControl for NoListener {
    async fn prepare(&self, _spec: NodeListenerSpec) -> anyhow::Result<()> {
        Ok(())
    }

    async fn retire(&self, _endpoint: SocketAddr) -> anyhow::Result<()> {
        Ok(())
    }
}

struct NoPair;

#[async_trait::async_trait]
impl ActivePairProvider for NoPair {
    fn active_pair(&self) -> Option<ActivePolicyCorpus> {
        None
    }

    async fn enrollment_pair(&self) -> anyhow::Result<ActivePolicyCorpus> {
        anyhow::bail!("unused test provider")
    }

    async fn verified_pair(&self) -> anyhow::Result<Option<ActivePolicyCorpus>> {
        Ok(None)
    }
}

/// The three ways a peer reaches the two middlewares.
#[derive(Clone, Copy, Debug)]
enum Set {
    Api,
    Replication,
    Nodes,
}
const SETS: [Set; 3] = [Set::Api, Set::Replication, Set::Nodes];

struct Primary {
    _directory: tempfile::TempDir,
    master: PathBuf,
    state: Arc<ApiState>,
    controller: Arc<NodeController>,
    credential: SecretString,
    member: String,
    peer: String,
}

impl Primary {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let master = directory.path().join("config.toml");
        let cluster_id = membership::random_id();
        let primary_id = membership::random_id();
        let member = membership::random_id();
        let peer = membership::random_id();
        let credential = SecretString(generate_token().0);
        let (restart, _requests) = crate::cluster::managed_restart::channel(1);
        let controller = NodeController::new(
            master.clone(),
            Arc::new(NoListener),
            restart,
            Arc::new(NoPair),
        );
        let mut cluster = ClusterState::new(ClusterRole::Primary, 1, String::new(), Vec::new());
        {
            let guard = acquire_for_migration(&master).unwrap();
            MembershipStore::initialize(&guard, &cluster_id, &primary_id, &"a".repeat(64)).unwrap();
            admit(&guard, &member, &credential);
            write_control(&guard, &control_state(&peer, &credential));
        }
        cluster
            .configure_membership(master.clone(), cluster_id, primary_id)
            .unwrap();
        let state = Arc::into_inner(crate::api::handlers::tests::test_state_with_stats()).unwrap();
        Self {
            _directory: directory,
            master: master.clone(),
            state: Arc::new(ApiState {
                cluster: Some(Arc::new(cluster)),
                node_controller: Some(controller.clone()),
                config_path: master,
                ..state
            }),
            controller,
            credential,
            member,
            peer,
        }
    }

    fn cluster(&self) -> &ClusterState {
        self.state.cluster.as_deref().unwrap()
    }

    fn router(&self, set: Set, client: &str) -> Router {
        let router = match set {
            Set::Api => cluster_router(self.state.clone()).with_state(self.state.clone()),
            Set::Replication => {
                replication_router(self.state.clone()).with_state(self.state.clone())
            }
            Set::Nodes => node_router(self.controller.clone()),
        };
        router.layer(MockConnectInfo(client.parse::<SocketAddr>().unwrap()))
    }

    fn permits(&self, set: Set) -> usize {
        match set {
            Set::Nodes => self.controller.request_permits.available_permits(),
            _ => self.cluster().request_permits.available_permits(),
        }
    }

    async fn send(&self, set: Set, client: &str, bearer: &str) -> StatusCode {
        self.router(set, client)
            .oneshot(request(set, bearer))
            .await
            .unwrap()
            .status()
    }

    /// A new credential's first call, made while another writer holds the lock
    /// for a moment.
    async fn first_call(&self, set: Set, credential: &SecretString) -> StatusCode {
        let holder = acquire_for_migration(&self.master).unwrap();
        let first = tokio::spawn(
            self.router(set, CLIENT)
                .oneshot(request(set, &credential.0)),
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(holder);
        first.await.unwrap().unwrap().status()
    }

    /// Load the set, from an address no test counts against.
    async fn warm(&self, set: Set) {
        assert_eq!(
            self.send(set, WARM, "wrong").await,
            StatusCode::UNAUTHORIZED
        );
    }

    /// Run every permit into a request that waits for the held lock.
    async fn fill_permits(
        &self,
        set: Set,
    ) -> tokio::task::JoinSet<Result<Response, std::convert::Infallible>> {
        let mut running = tokio::task::JoinSet::new();
        for _ in 0..REQUEST_PERMITS {
            let request = request(set, &self.credential.0);
            running.spawn(self.router(set, CLIENT).oneshot(request));
        }
        let started = Instant::now();
        while self.permits(set) > 0 {
            assert!(started.elapsed() < AT_ONCE, "{set:?} takes no permit");
            tokio::task::yield_now().await;
        }
        running
    }

    /// Save a credential the way a second process does, past every daemon path.
    fn save_credential(&self, set: Set, credential: &SecretString) {
        let guard = acquire_for_migration(&self.master).unwrap();
        match set {
            Set::Nodes => rewrite_control(&guard, |state| {
                state["peers"][&self.peer]["incoming_credential_hash"] =
                    hash_token(&credential.0).into();
            }),
            _ => admit(&guard, &membership::random_id(), credential),
        }
    }

    /// Take the fixture's credential out the same way. Its hash stays cached.
    fn revoke(&self, set: Set) {
        let guard = acquire_for_migration(&self.master).unwrap();
        match set {
            Set::Nodes => rewrite_control(&guard, |state| {
                state["peers"] = serde_json::json!({});
            }),
            _ => MembershipStore::open(&guard)
                .unwrap()
                .revoke(&self.member)
                .unwrap(),
        }
    }
}

fn admit(guard: &MigrationWriteLock, node_id: &str, credential: &SecretString) {
    let now = membership::now().unwrap();
    let mut members = MembershipStore::open(guard).unwrap();
    members
        .admit_prepared(
            &membership::random_id(),
            node_id,
            &format!("Secondary {}", &node_id[..8]),
            "192.0.2.20:8053".parse().unwrap(),
            credential,
            now,
        )
        .unwrap();
    let principal = members.authenticate(&credential.0, now).unwrap();
    members.activate(&principal, now).unwrap();
}

fn control_state(peer: &str, credential: &SecretString) -> serde_json::Value {
    serde_json::json!({
        "format": 1,
        "control_endpoint": null,
        "certificate_pem": null,
        "private_key_pem": null,
        "certificate_fingerprint": null,
        "previous_listener": null,
        "pending_primary_transition": null,
        "bootstrap": null,
        "peers": {
            peer: {
                "view": {
                    "node_id": peer,
                    "name": "Secondary",
                    "endpoint": "192.0.2.20:8053",
                    "role": "secondary",
                    "state": "active",
                    "capabilities": {
                        "protocol_version": 2,
                        "persistent_management": true,
                        "endpoint_transition": true,
                        "durable_detach": true
                    },
                    "last_seen_at": null,
                    "last_error": null
                },
                "outgoing_credential": "",
                "incoming_credential_hash": hash_token(&credential.0),
                "issued_incoming_credential": null,
                "source_fingerprint": "b".repeat(64)
            }
        },
        "legacy_upgrade_required": [],
        "detach_receipts": {},
        "released_corpus_pins": [],
        "operations": {},
        "runtime_online": true,
        "last_shutdown_at": null
    })
}

fn write_control(guard: &MigrationWriteLock, state: &serde_json::Value) {
    PrivateStore::open(guard, NODE_STORE)
        .unwrap()
        .write(NODE_STATE, &serde_json::to_vec(state).unwrap())
        .unwrap();
}

fn rewrite_control(guard: &MigrationWriteLock, change: impl FnOnce(&mut serde_json::Value)) {
    let bytes = PrivateStore::open(guard, NODE_STORE)
        .unwrap()
        .read(NODE_STATE, 1 << 20)
        .unwrap()
        .unwrap();
    let mut state = serde_json::from_slice(&bytes).unwrap();
    change(&mut state);
    write_control(guard, &state);
}

fn request(set: Set, bearer: &str) -> Request<Body> {
    let path = match set {
        Set::Nodes => STAGED,
        _ => STATUS,
    };
    Request::builder()
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::empty())
        .unwrap()
}

/// What a good credential gets once the store has accepted it. The staged read
/// goes on to refuse: the fixture stages nothing for the peer.
fn accepted(set: Set) -> StatusCode {
    match set {
        Set::Nodes => StatusCode::FORBIDDEN,
        _ => StatusCode::OK,
    }
}

#[tokio::test]
async fn a_request_over_the_cap_gets_503_at_once_and_counts_nothing() {
    for set in SETS {
        let primary = Primary::new();
        primary.warm(set).await;
        let holder = acquire_for_migration(&primary.master).unwrap();
        let mut running = primary.fill_permits(set).await;
        let started = Instant::now();
        // More than a lockout's worth, so a counted refusal would show as 429.
        for _ in 0..11 {
            assert_eq!(
                primary.send(set, CLIENT, "wrong").await,
                StatusCode::SERVICE_UNAVAILABLE,
                "{set:?}"
            );
        }
        assert!(started.elapsed() < AT_ONCE, "{set:?}");
        drop(holder);
        while let Some(finished) = running.join_next().await {
            assert_eq!(
                finished.unwrap().unwrap().status(),
                accepted(set),
                "{set:?}"
            );
        }
    }
}

#[tokio::test]
async fn enroll_has_its_own_cap() {
    let primary = Primary::new();
    let enroll = || primary.router(Set::Api, CLIENT).oneshot(enroll_request());
    let shared = primary
        .cluster()
        .request_permits
        .clone()
        .try_acquire_many_owned(REQUEST_PERMITS as u32)
        .unwrap();
    assert_eq!(enroll().await.unwrap().status(), StatusCode::FORBIDDEN);
    drop(shared);
    let _enrolling = primary
        .cluster()
        .enroll_permits
        .clone()
        .try_acquire_many_owned(ENROLL_PERMITS as u32)
        .unwrap();
    assert_eq!(
        enroll().await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        primary.send(Set::Api, CLIENT, &primary.credential.0).await,
        StatusCode::OK
    );
}

/// An enrollment whose body never ends while the writer stays open and silent.
fn stalled_enrollment() -> (tokio::io::DuplexStream, Request<Body>) {
    let (writer, reader) = tokio::io::duplex(64);
    let request = Request::builder()
        .method("POST")
        .uri(ENROLL)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(tokio_util::io::ReaderStream::new(reader)))
        .unwrap();
    (writer, request)
}

#[tokio::test(start_paused = true)]
async fn a_stalled_enrollment_holds_only_its_own_permit_and_counts_when_its_client_goes() {
    let primary = Primary::new();
    let enrolling = || primary.cluster().enroll_permits.available_permits();
    let (_writer, request) = stalled_enrollment();
    let gone = tokio::spawn(primary.router(Set::Api, CLIENT).oneshot(request));
    while enrolling() == ENROLL_PERMITS {
        tokio::task::yield_now().await;
    }
    assert_eq!(primary.permits(Set::Api), REQUEST_PERMITS);
    gone.abort();
    assert!(gone.await.unwrap_err().is_cancelled());
    assert_eq!(
        enrolling(),
        ENROLL_PERMITS - 1,
        "a gone client freed its permit"
    );

    // Nine more stalls make ten with the gone one.
    for attempt in 1..=9 {
        let (_writer, request) = stalled_enrollment();
        let stalled = primary.router(Set::Api, CLIENT).oneshot(request);
        let response = tokio::time::timeout(2 * ENROLL_BODY_TIMEOUT, stalled)
            .await
            .expect("a stalled body is never cut off")
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::REQUEST_TIMEOUT,
            "attempt {attempt}"
        );
    }
    assert_eq!(enrolling(), ENROLL_PERMITS);
    let locked = primary
        .router(Set::Api, CLIENT)
        .oneshot(enroll_request())
        .await
        .unwrap();
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
}

/// The enrollment refreshes the roster set it adds to, so the new node's first
/// call matches while the lock is busy and waits for it instead of a 503.
#[tokio::test]
async fn a_node_enrolled_before_a_busy_lock_gets_its_first_call_through() {
    let primary = Primary::new();
    primary.warm(Set::Replication).await;
    let invitation = MembershipStore::open(&acquire_for_migration(&primary.master).unwrap())
        .unwrap()
        .invite(membership::now().unwrap())
        .unwrap();
    let credential = SecretString(generate_token().0);
    let body = serde_json::json!({
        "invitation": invitation.secret.0,
        "cluster_id": invitation.cluster_id,
        "primary_node_id": invitation.primary_node_id,
        "node_id": membership::random_id(),
        "name": "Secondary",
        "credential": credential.0,
    });
    let enroll = Request::builder()
        .method("POST")
        .uri(ENROLL)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let enrolled = primary
        .router(Set::Api, CLIENT)
        .oneshot(enroll)
        .await
        .unwrap();
    assert_eq!(enrolled.status(), StatusCode::OK);
    assert_eq!(
        primary.first_call(Set::Replication, &credential).await,
        StatusCode::OK
    );
}

/// A Nodes Add admits members under its own guard and refreshes the
/// controller's roster set, so the replication routes must read that set.
#[tokio::test]
async fn the_routes_read_the_roster_set_a_nodes_add_refreshes() {
    let primary = Primary::new();
    primary.warm(Set::Replication).await;
    let added = SecretString(generate_token().0);
    {
        let guard = acquire_for_migration(&primary.master).unwrap();
        admit(&guard, &membership::random_id(), &added);
        let members = MembershipStore::open(&guard).unwrap();
        primary
            .controller
            .roster_credentials
            .refresh(&guard, members.credential_set());
    }
    assert_eq!(
        primary.first_call(Set::Replication, &added).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_bad_bearer_gets_401_with_the_lock_held_and_no_wait() {
    for set in SETS {
        let primary = Primary::new();
        primary.warm(set).await;
        let _holder = acquire_for_migration(&primary.master).unwrap();
        let started = Instant::now();
        assert_eq!(
            primary.send(set, CLIENT, "wrong").await,
            StatusCode::UNAUTHORIZED,
            "{set:?}"
        );
        assert!(started.elapsed() < AT_ONCE, "{set:?}");
    }
}

#[tokio::test]
async fn ten_refusals_with_the_lock_held_lock_the_address_out() {
    for set in SETS {
        let primary = Primary::new();
        primary.warm(set).await;
        let _holder = acquire_for_migration(&primary.master).unwrap();
        for attempt in 1..=10 {
            assert_eq!(
                primary.send(set, CLIENT, "wrong").await,
                StatusCode::UNAUTHORIZED,
                "{set:?} attempt {attempt}"
            );
        }
        assert_eq!(
            primary.send(set, CLIENT, "wrong").await,
            StatusCode::TOO_MANY_REQUESTS,
            "{set:?}"
        );
        assert_eq!(
            primary.send(set, "192.0.2.8:40000", "wrong").await,
            StatusCode::UNAUTHORIZED,
            "{set:?}"
        );
    }
}

/// Time a run of config writes, each under its own lock.
fn timed_writes(master: &std::path::Path) -> Duration {
    let started = Instant::now();
    for write in 0..20 {
        let guard = acquire_for_migration(master).unwrap();
        rewrite_control(&guard, |state| state["last_shutdown_at"] = write.into());
    }
    started.elapsed()
}

/// The flood never queues for the lock: a write takes it in its normal time, and
/// every set goes on answering while the write holds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_config_write_takes_its_normal_time_through_a_flood_of_bad_bearers() {
    const HELD: Duration = Duration::from_millis(300);
    // A Nodes refusal after each write takes the lock once to reload its set,
    // and a write that finds it taken polls again 10 ms later.
    const SLACK: Duration = Duration::from_millis(200);
    const FLOOD: u32 = 12;
    let primary = Arc::new(Primary::new());
    for set in SETS {
        primary.warm(set).await;
    }
    let master = primary.master.clone();
    let quiet = tokio::task::spawn_blocking(move || timed_writes(&master))
        .await
        .unwrap();
    for set in SETS {
        primary.warm(set).await;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let refused = Arc::new(SETS.map(|_| AtomicU32::new(0)));
    let mut flood = tokio::task::JoinSet::new();
    for (index, set) in SETS.into_iter().enumerate() {
        for host in 1..=FLOOD {
            let (primary, stop, refused) = (primary.clone(), stop.clone(), refused.clone());
            flood.spawn(async move {
                let mut sent = 0_u32;
                while !stop.load(Ordering::Relaxed) {
                    // A new address each time, so no lockout ends the flood.
                    let client = format!("10.{host}.{}.{}:40000", (sent >> 8) & 255, sent & 255);
                    let status = primary.send(set, &client, "wrong").await;
                    assert_ne!(status, StatusCode::TOO_MANY_REQUESTS);
                    if status == StatusCode::UNAUTHORIZED {
                        refused[index].fetch_add(1, Ordering::Relaxed);
                    }
                    sent += 1;
                }
            });
        }
    }
    let master = primary.master.clone();
    let counted = refused.clone();
    let (elapsed, before, during) = tokio::task::spawn_blocking(move || {
        let counts = || {
            counted
                .each_ref()
                .map(|count| count.load(Ordering::Relaxed))
        };
        let started = Instant::now();
        let elapsed = timed_writes(&master);
        // More refusals than requests in flight: every set has seen the last write.
        let written = counts();
        while counts()
            .iter()
            .zip(&written)
            .any(|(now, then)| *now <= then + FLOOD)
        {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "{:?}",
                counts()
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let guard = acquire_for_migration(&master).unwrap();
        let before = counts();
        std::thread::sleep(HELD);
        let during = counts();
        drop(guard);
        (elapsed, before, during)
    })
    .await
    .unwrap();
    stop.store(true, Ordering::Relaxed);
    while let Some(finished) = flood.join_next().await {
        finished.unwrap();
    }
    assert!(elapsed < 2 * quiet + SLACK, "{quiet:?} then {elapsed:?}");
    for (index, set) in SETS.into_iter().enumerate() {
        // Requests in flight when the lock was taken may finish during the hold.
        assert!(
            during[index] > before[index] + FLOOD,
            "{set:?} stopped answering: {before:?} {during:?}"
        );
    }
}

#[tokio::test]
async fn a_revoked_credential_still_in_the_set_is_refused_by_the_store() {
    for set in SETS {
        let primary = Primary::new();
        primary.warm(set).await;
        primary.revoke(set);
        assert_eq!(
            primary.send(set, CLIENT, &primary.credential.0).await,
            StatusCode::UNAUTHORIZED,
            "{set:?}"
        );
    }
}

#[tokio::test]
async fn a_credential_saved_by_a_second_writer_is_never_refused() {
    for set in SETS {
        let primary = Primary::new();
        primary.warm(set).await;
        let saved = SecretString(generate_token().0);
        primary.save_credential(set, &saved);
        {
            let _holder = acquire_for_migration(&primary.master).unwrap();
            let started = Instant::now();
            for _ in 0..11 {
                assert_eq!(
                    primary.send(set, CLIENT, &saved.0).await,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{set:?}"
                );
            }
            assert!(started.elapsed() < AT_ONCE, "{set:?}");
        }
        assert_eq!(
            primary.send(set, CLIENT, &saved.0).await,
            accepted(set),
            "{set:?}"
        );
    }
}

#[tokio::test]
async fn a_stale_set_with_the_lock_busy_gets_503_uncounted_and_no_wait() {
    for set in SETS {
        let primary = Primary::new();
        primary.warm(set).await;
        primary.save_credential(set, &SecretString(generate_token().0));
        let holder = acquire_for_migration(&primary.master).unwrap();
        let started = Instant::now();
        for _ in 0..11 {
            assert_eq!(
                primary.send(set, CLIENT, "wrong").await,
                StatusCode::SERVICE_UNAVAILABLE,
                "{set:?}"
            );
        }
        assert!(started.elapsed() < AT_ONCE, "{set:?}");
        drop(holder);
        assert_eq!(
            primary.send(set, CLIENT, "wrong").await,
            StatusCode::UNAUTHORIZED,
            "{set:?}"
        );
    }
}

#[tokio::test]
async fn a_cold_set_with_the_lock_busy_gets_503() {
    for set in SETS {
        let primary = Primary::new();
        let _holder = acquire_for_migration(&primary.master).unwrap();
        assert_eq!(
            primary.send(set, CLIENT, "wrong").await,
            StatusCode::SERVICE_UNAVAILABLE,
            "{set:?}"
        );
    }
}

/// A primary with no membership: the middleware takes no lock, so these
/// requests reach the lock sites in the handlers.
fn token_primary(directory: &tempfile::TempDir) -> (PathBuf, Router) {
    let master = directory.path().join("config.toml");
    std::fs::write(
        &master,
        "schema_version=5\n[server]\ndefault_profile='home'\n[profiles.home]\ndisplay_name='Home'\n[upstream]\nservers=['192.0.2.1:53']\n",
    )
    .unwrap();
    let cluster = ClusterState::new(ClusterRole::Primary, 1, hash_token("token"), Vec::new());
    let snapshot = crate::cluster::state::tests::snapshot(&master);
    cluster
        .update_policy(&acquire_for_migration(&master).unwrap(), snapshot)
        .unwrap();
    let state = Arc::into_inner(crate::api::handlers::tests::test_state_with_stats()).unwrap();
    let state = Arc::new(ApiState {
        cluster: Some(Arc::new(cluster)),
        config_path: master.clone(),
        ..state
    });
    let router = cluster_router(state.clone())
        .with_state(state)
        .layer(MockConnectInfo(CLIENT.parse::<SocketAddr>().unwrap()));
    (master, router)
}

fn token_request(method: &str, path: &str, body: Body) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, "Bearer token")
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
        .unwrap()
}

fn enroll_request() -> Request<Body> {
    let wrong = "wrong";
    let body = serde_json::json!({
        "invitation": wrong,
        "cluster_id": wrong,
        "primary_node_id": wrong,
        "node_id": wrong,
        "name": wrong,
        "credential": wrong,
    });
    Request::builder()
        .method("POST")
        .uri(ENROLL)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn timed(response: impl std::future::Future<Output = Response>) -> (StatusCode, Duration) {
    let started = Instant::now();
    let status = response.await.status();
    (status, started.elapsed())
}

/// A response comes back only when its blocking task ends, so the time also
/// shows that no task outlives the request by more than the bound.
#[tokio::test]
async fn a_failed_lock_wait_answers_503_within_the_bound_and_counts_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let (token_master, token_router) = token_primary(&directory);
    let hash = "a".repeat(64);
    let heartbeat = serde_json::to_vec(&HeartbeatV2Request {
        artifact_format: 0,
        schema_version: 0,
        operator_rule_grammar: String::new(),
        compiled_cost_version: 0,
        node_name: None,
        stats: ClusterStats::default(),
        persisted: None,
        active: None,
        persisted_corpus: None,
        active_corpus: None,
    })
    .unwrap();
    let primary = Primary::new();
    primary.warm(Set::Replication).await;
    let principal = || {
        Some(Extension(AuthenticatedNode {
            node_id: membership::random_id(),
        }))
    };
    let offer = ManagementOffer {
        endpoint: "192.0.2.7:8053".parse().unwrap(),
        fingerprint: "b".repeat(64),
        incoming_credential: SecretString("wrong".into()),
    };
    let send = |router: &Router, request| {
        let router = router.clone();
        async move { router.oneshot(request).await.unwrap() }
    };
    let token_holder = acquire_for_migration(&token_master).unwrap();
    let holder = acquire_for_migration(&primary.master).unwrap();

    // More than a lockout's worth, so a counted wait would show as 429 below.
    let mut enrolling = tokio::task::JoinSet::new();
    for _ in 0..11 {
        let router = primary.router(Set::Api, CLIENT);
        enrolling.spawn(timed(async move {
            router.oneshot(enroll_request()).await.unwrap()
        }));
    }
    let (heartbeat, manifest, object, status, capability, transition, middleware) = tokio::join!(
        timed(send(
            &token_router,
            token_request("POST", "/api/cluster/v2/heartbeat", Body::from(heartbeat)),
        )),
        timed(send(
            &token_router,
            token_request(
                "GET",
                &format!("/api/cluster/v2/artifacts/{hash}/manifest"),
                Body::empty(),
            ),
        )),
        timed(send(
            &token_router,
            token_request(
                "GET",
                &format!("/api/cluster/v2/artifacts/{hash}/objects/{hash}"),
                Body::empty(),
            ),
        )),
        timed(async { super::status_v2(State(primary.state.clone())).await }),
        timed(async {
            super::management_capability(
                State(primary.state.clone()),
                ConnectInfo(CLIENT.parse().unwrap()),
                principal(),
                Json(ManagementCapabilityRequest { offer }),
            )
            .await
        }),
        timed(async {
            super::membership_transition(primary.state.clone(), principal(), false).await
        }),
        timed(send(
            &primary.router(Set::Replication, CLIENT),
            request(Set::Replication, &primary.credential.0),
        )),
    );
    let mut enrolled = Vec::new();
    while let Some(finished) = enrolling.join_next().await {
        enrolled.push(finished.unwrap());
    }
    // Past the enrollment cap the rest get 503 at once, uncounted too.
    let (enrolled, capped): (Vec<_>, Vec<_>) = enrolled
        .into_iter()
        .partition(|(_, waited)| *waited >= AT_ONCE);
    assert_eq!(enrolled.len(), ENROLL_PERMITS, "{enrolled:?} {capped:?}");
    assert!(
        capped
            .iter()
            .all(|(status, _)| *status == StatusCode::SERVICE_UNAVAILABLE),
        "{capped:?}"
    );
    let bound = PEER_LOCK_WAIT..PEER_LOCK_WAIT + Duration::from_secs(3);
    let wrong: Vec<_> = [
        ("heartbeat", heartbeat),
        ("manifest", manifest),
        ("object", object),
        ("status", status),
        ("capability", capability),
        ("transition", transition),
        ("middleware", middleware),
    ]
    .into_iter()
    .chain(enrolled.into_iter().map(|enroll| ("enroll", enroll)))
    .filter(|(_, (status, waited))| {
        *status != StatusCode::SERVICE_UNAVAILABLE || !bound.contains(waited)
    })
    .collect();
    assert!(wrong.is_empty(), "{wrong:?}");
    drop((holder, token_holder));

    for attempt in 1..=10 {
        let refused = primary
            .router(Set::Api, CLIENT)
            .oneshot(enroll_request())
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "attempt {attempt}");
    }
    let locked = primary
        .router(Set::Api, CLIENT)
        .oneshot(enroll_request())
        .await
        .unwrap();
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
}

/// Each accepted heartbeat refreshes the membership roster in memory, so
/// cluster status and `converged` need no Nodes status call to stay fresh.
#[tokio::test]
async fn a_heartbeat_to_a_membership_primary_refreshes_the_membership_roster() {
    let primary = Primary::new();
    std::fs::write(
        &primary.master,
        "schema_version=5\n[server]\ndefault_profile='home'\n[profiles.home]\ndisplay_name='Home'\n[upstream]\nservers=['192.0.2.1:53']\n",
    )
    .unwrap();
    let snapshot = crate::cluster::state::tests::snapshot(&primary.master);
    primary
        .cluster()
        .update_policy(&acquire_for_migration(&primary.master).unwrap(), snapshot)
        .unwrap();
    let policy = primary.cluster().policy();
    let manifest = policy.manifest.as_deref().unwrap();
    // A roster under the old name, so only the heartbeat's refresh can rename it.
    primary
        .cluster()
        .record_membership_roster(vec![crate::cluster::state::tests::member(
            &primary.member,
            "Old",
            membership::MemberState::Active,
        )]);
    let beat = HeartbeatV2Request {
        artifact_format: manifest.artifact_format,
        schema_version: manifest.schema_version,
        operator_rule_grammar: manifest.operator_rule_grammar.clone(),
        compiled_cost_version: manifest.compiled_cost_version,
        node_name: Some("Renamed".into()),
        stats: ClusterStats::default(),
        persisted: Some(crate::cluster::dto::ArtifactIdentity::from(manifest)),
        active: None,
        persisted_corpus: None,
        active_corpus: None,
    };
    let response = primary
        .router(Set::Replication, CLIENT)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/cluster/v2/heartbeat")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", primary.credential.0),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&beat).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let (roster, age) = primary
        .cluster()
        .membership_view(Instant::now(), Duration::from_secs(45))
        .unwrap();
    let member = roster
        .iter()
        .find(|member| member.node_id == primary.member)
        .expect("the heartbeat records the roster");
    assert_eq!(member.name, "Renamed");
    assert_eq!(member.sync.as_deref(), Some("pending"));
    assert_eq!(member.endpoint.as_deref(), Some("192.0.2.7"));
    assert!(age.is_some_and(|age| age <= 1), "{age:?}");
}

/// A primary whose policy has no published corpus still records the
/// heartbeat, offers no corpus, and names the stall in Nodes status. A corpus
/// store it cannot read keeps a 503 of its own. Only an Active member's
/// heartbeat answered 200 with a corpus gives Nodes a heartbeat time.
#[tokio::test]
async fn a_heartbeat_without_a_published_corpus_is_acknowledged_and_named() {
    let primary = Primary::new();
    std::fs::write(
        &primary.master,
        "schema_version=5\n[server]\ndefault_profile='home'\n[profiles.home]\ndisplay_name='Home'\n[upstream]\nservers=['192.0.2.1:53']\n",
    )
    .unwrap();
    let snapshot = crate::cluster::state::tests::snapshot(&primary.master);
    primary
        .cluster()
        .update_policy(&acquire_for_migration(&primary.master).unwrap(), snapshot)
        .unwrap();
    let policy = primary.cluster().policy();
    let manifest = policy.manifest.as_deref().unwrap();
    let desired = crate::cluster::dto::ArtifactIdentity::from(manifest);
    let beat = HeartbeatV2Request {
        artifact_format: manifest.artifact_format,
        schema_version: manifest.schema_version,
        operator_rule_grammar: manifest.operator_rule_grammar.clone(),
        compiled_cost_version: manifest.compiled_cost_version,
        node_name: None,
        stats: ClusterStats::default(),
        persisted: Some(desired.clone()),
        active: None,
        persisted_corpus: None,
        active_corpus: None,
    };
    let body = serde_json::to_vec(&beat).unwrap();
    // An enrolled peer that is not Active yet.
    let pending = SecretString(generate_token().0);
    let pending_id = membership::random_id();
    {
        let guard = acquire_for_migration(&primary.master).unwrap();
        MembershipStore::open(&guard)
            .unwrap()
            .admit_prepared(
                &membership::random_id(),
                &pending_id,
                "Pending",
                "192.0.2.21:8053".parse().unwrap(),
                &pending,
                membership::now().unwrap(),
            )
            .unwrap();
    }
    let (primary, body) = (&primary, &body);
    let send = move |bearer: String, body: Vec<u8>| async move {
        let response = primary
            .router(Set::Replication, CLIENT)
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/cluster/v2/heartbeat")
                    .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    };
    let heartbeat = move || send(primary.credential.0.clone(), body.clone());
    let problems = move || async move {
        primary
            .controller
            .handle(crate::cluster::node_control::NodeControlCommand::Status)
            .await
            .unwrap()
            .status
            .runtime_problems
    };
    let heard = |node_id: &str| {
        primary
            .controller
            .heartbeats
            .lock()
            .unwrap()
            .get(node_id)
            .copied()
    };

    let (status, text) = heartbeat().await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(heard(&primary.member), None, "no corpus offered");
    let reply: crate::cluster::dto::HeartbeatV2Response = serde_json::from_str(&text).unwrap();
    assert_eq!(reply.desired, desired);
    assert_eq!(reply.desired_corpus, None);
    assert!(!reply.corpus_acknowledged);
    let guard = acquire_for_migration(&primary.master).unwrap();
    let mut roster = MembershipStore::open(&guard)
        .unwrap()
        .views(membership::now().unwrap());
    drop(guard);
    let context = primary.cluster().membership_context().unwrap();
    context.acknowledgements.lock().unwrap().enrich(
        &mut roster,
        Some(&desired),
        None,
        Instant::now(),
        Duration::from_secs(60),
    );
    let member = roster.iter().find(|m| m.node_id == primary.member).unwrap();
    assert_eq!(
        member.sync.as_deref(),
        Some("pending"),
        "no acknowledgement"
    );
    let named = problems().await;
    assert!(
        named.len() == 1 && named[0].starts_with("no list corpus is published"),
        "{named:?}"
    );

    let store = primary.cluster().corpus_store().unwrap();
    let corpus =
        crate::cluster::corpus::CorpusManifest::new(desired.clone(), vec![], vec![]).unwrap();
    store.install_manifest(&corpus).unwrap();
    // A Pending peer is refused and leaves the line as it was.
    assert_eq!(
        send(pending.0.clone(), body.clone()).await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "ArtifactAcknowledgementUnavailable".to_owned()
        )
    );
    assert_eq!(problems().await, named);
    assert_eq!(heard(&pending_id), None);
    let (status, text) = heartbeat().await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let reply: crate::cluster::dto::HeartbeatV2Response = serde_json::from_str(&text).unwrap();
    assert_eq!(reply.desired_corpus, Some(corpus.generation));
    assert_eq!(problems().await, Vec::<String>::new());
    let last = heard(&primary.member);
    assert!(last.is_some(), "a corpus offered");
    // A heartbeat the reply refuses gives no time.
    for (refused, status) in [
        (
            HeartbeatV2Request {
                artifact_format: beat.artifact_format + 1,
                ..beat.clone()
            },
            StatusCode::UPGRADE_REQUIRED,
        ),
        (
            HeartbeatV2Request {
                node_name: Some(String::new()),
                ..beat.clone()
            },
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let body = serde_json::to_vec(&refused).unwrap();
        let (answer, text) = send(primary.credential.0.clone(), body).await;
        assert_eq!(answer, status, "{text}");
        assert_eq!(heard(&primary.member), last, "{status}");
    }

    let pointer = primary
        .master
        .parent()
        .unwrap()
        .join(".warden-node-corpus")
        .join(format!("policy-{}", desired.artifact_hash));
    // A pointer to a missing manifest is damage, not "not published".
    std::fs::write(&pointer, format!("\"{}\"", "9".repeat(64))).unwrap();
    assert_eq!(
        heartbeat().await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "policy corpus store unreadable".to_owned()
        )
    );
    let named = problems().await;
    assert!(
        named.len() == 1 && named[0].contains("CorpusDanglingPolicyPointer"),
        "{named:?}"
    );
    assert_eq!(heard(&primary.member), last, "an unreadable store");
    std::fs::write(&pointer, b"not json").unwrap();
    assert_eq!(
        heartbeat().await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "policy corpus store unreadable".to_owned()
        )
    );
    let named = problems().await;
    assert!(
        named.len() == 1 && named[0].starts_with("policy corpus store unreadable: "),
        "{named:?}"
    );
}

/// The offered endpoint must carry the peer's own address, compared in the
/// folded form. A dual-stack listener shows an IPv4 peer as
/// `::ffff:a.b.c.d`; the old IPv4-compatible `::a.b.c.d` is another address.
/// An accepted address goes on to the membership lookup, which refuses this
/// unknown node with 503, so 400 is the refusal at the address check alone.
#[tokio::test]
async fn a_management_offer_is_compared_with_the_peer_address_folded() {
    let primary = Primary::new();
    let answer = |peer: &str, endpoint: &str| {
        let state = primary.state.clone();
        let offer = ManagementOffer {
            endpoint: endpoint.parse().unwrap(),
            fingerprint: "b".repeat(64),
            incoming_credential: SecretString("wrong".into()),
        };
        let peer: SocketAddr = peer.parse().unwrap();
        async move {
            super::management_capability(
                State(state),
                ConnectInfo(peer),
                Some(Extension(AuthenticatedNode {
                    node_id: membership::random_id(),
                })),
                Json(ManagementCapabilityRequest { offer }),
            )
            .await
            .status()
        }
    };
    assert_eq!(
        answer("[::ffff:192.0.2.7]:40000", "192.0.2.7:8053").await,
        StatusCode::SERVICE_UNAVAILABLE,
        "a mapped peer is the IPv4 address it carries"
    );
    assert_eq!(
        answer("[2001:db8::7]:40000", "[2001:db8::7]:8053").await,
        StatusCode::SERVICE_UNAVAILABLE,
        "a plain IPv6 peer is compared as written"
    );
    assert_eq!(
        answer("[::192.0.2.7]:40000", "192.0.2.7:8053").await,
        StatusCode::BAD_REQUEST,
        "an IPv4-compatible peer is not the IPv4 address"
    );
    assert_eq!(
        answer("192.0.2.7:40000", "192.0.2.8:8053").await,
        StatusCode::BAD_REQUEST,
        "another address is refused"
    );
}

/// A primary with no membership keeps each peer under its own address, and a
/// dual-stack listener shows an IPv4 peer as `::ffff:a.b.c.d`. The peer is
/// stored as the IPv4 address, or it appears under a second address once it
/// connects over IPv4.
#[tokio::test]
async fn a_heartbeat_without_a_node_identity_is_recorded_under_the_folded_address() {
    let directory = tempfile::tempdir().unwrap();
    let master = directory.path().join("config.toml");
    std::fs::write(
        &master,
        "schema_version=5\n[server]\ndefault_profile='home'\n[profiles.home]\ndisplay_name='Home'\n[upstream]\nservers=['192.0.2.1:53']\n",
    )
    .unwrap();
    let cluster = ClusterState::new(ClusterRole::Primary, 1, String::new(), Vec::new());
    let snapshot = crate::cluster::state::tests::snapshot(&master);
    cluster
        .update_policy(&acquire_for_migration(&master).unwrap(), snapshot)
        .unwrap();
    let policy = cluster.policy();
    let manifest = policy.manifest.as_deref().unwrap();
    let beat = HeartbeatV2Request {
        artifact_format: manifest.artifact_format,
        schema_version: manifest.schema_version,
        operator_rule_grammar: manifest.operator_rule_grammar.clone(),
        compiled_cost_version: manifest.compiled_cost_version,
        node_name: None,
        stats: ClusterStats::default(),
        persisted: Some(crate::cluster::dto::ArtifactIdentity::from(manifest)),
        active: None,
        persisted_corpus: None,
        active_corpus: None,
    };
    let state = Arc::into_inner(crate::api::handlers::tests::test_state_with_stats()).unwrap();
    let state = Arc::new(ApiState {
        cluster: Some(Arc::new(cluster)),
        config_path: master,
        ..state
    });

    let response = super::heartbeat_v2(
        State(state.clone()),
        ConnectInfo("[::ffff:192.0.2.7]:40000".parse().unwrap()),
        None,
        Json(beat),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let peers = state
        .cluster
        .as_deref()
        .unwrap()
        .peer_acknowledgements(Instant::now(), Duration::from_secs(45));
    let recorded: Vec<std::net::IpAddr> = peers.iter().map(|peer| peer.ip).collect();
    assert_eq!(recorded, ["192.0.2.7".parse::<std::net::IpAddr>().unwrap()]);
}

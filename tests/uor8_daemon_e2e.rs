use std::fs::OpenOptions;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, PTR};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use purge_warden::config::schema::{ConfigV5, CustomList, DeviceV5, Id, ProfileV5};
use purge_warden::operator_rules::{
    BatchRequest, Operation, PageRequest, RuleAction, TransportLimits, CONTRACT_VERSION,
};
use reqwest::StatusCode;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const TOKEN: &str = "ps_uor8_real_process_test_token";
const CLI_DOMAIN: &str = "cli-policy.example";
const REST_DOMAIN: &str = "rest-policy.example";
const UPSTREAM_A: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 71);
const UPSTREAM_AAAA: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 71);
const QUERY_BOUND: u32 = 64;

struct Daemon {
    child: Option<Child>,
    log_path: PathBuf,
}

impl Daemon {
    fn spawn(fixture: &Fixture) -> Self {
        // A proxy that hangs up at once fails every HTTPS fetch fast, the
        // reload's catalog fetch among them, so no test needs the internet.
        let proxy = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let addr = proxy.local_addr().unwrap();
        std::thread::spawn(move || proxy.incoming().for_each(drop));
        Self::spawn_with_proxy(fixture, Some(addr))
    }

    /// `proxy` carries the daemon's HTTPS fetches, the list catalog among
    /// them.
    fn spawn_with_proxy(fixture: &Fixture, proxy: Option<SocketAddr>) -> Self {
        let log_path = fixture.root.path().join("daemon.log");
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .expect("open daemon log");
        let stderr = log.try_clone().expect("clone daemon log");
        let mut command = Command::new(env!("CARGO_BIN_EXE_warden"));
        if let Some(proxy) = proxy {
            command
                .env("HTTPS_PROXY", format!("http://{proxy}"))
                .env_remove("NO_PROXY")
                .env_remove("no_proxy");
        }
        let child = command
            .arg("--config")
            .arg(&fixture.config)
            .arg("--pid-file")
            .arg(&fixture.pid_file)
            .arg("start")
            .current_dir(fixture.root.path())
            .env("XDG_CONFIG_HOME", &fixture.xdg)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("spawn foreground daemon");
        Self {
            child: Some(child),
            log_path,
        }
    }

    async fn wait_ready(&mut self, fixture: &Fixture) {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(250))
            .build()
            .unwrap();
        let health = format!("http://{}/healthz", fixture.api_addr);
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            if let Some(status) = self
                .child
                .as_mut()
                .expect("daemon child")
                .try_wait()
                .expect("poll daemon")
            {
                panic!(
                    "daemon exited before readiness ({status}); log:\n{}",
                    self.log()
                );
            }
            // `/healthz` remains 503 until the empty-list readiness latch is
            // opened; any HTTP response proves the real listener is bound.
            if fixture.socket.exists() && client.get(&health).send().await.is_ok() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "daemon did not become ready; log:\n{}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn stop(&mut self) {
        let Some(child) = self.child.as_mut() else {
            return;
        };
        if child.try_wait().expect("poll daemon before stop").is_none() {
            // The process is ours and SIGTERM is the daemon's normal foreground
            // shutdown path, so this also exercises socket and PID cleanup.
            let result = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
            assert_eq!(
                result,
                0,
                "send SIGTERM to daemon: {}",
                io::Error::last_os_error()
            );
        }
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if child.try_wait().expect("wait for daemon").is_some() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("daemon did not stop after SIGTERM; log:\n{}", self.log());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.child = None;
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

struct Fixture {
    root: TempDir,
    config: PathBuf,
    pid_file: PathBuf,
    socket: PathBuf,
    xdg: PathBuf,
    dns_addr: SocketAddr,
    api_addr: SocketAddr,
}

impl Fixture {
    fn new(upstream_addr: SocketAddr) -> Self {
        let root = tempfile::tempdir().expect("create fixture root");
        let config = root.path().join("config.toml");
        let pid_file = root.path().join("warden.pid");
        let socket = root.path().join("control.sock");
        let xdg = root.path().join("xdg");
        let dns_addr = free_dns_addr();
        let api_addr = free_tcp_addr();

        let token_path = xdg.join("purge-warden/token");
        std::fs::create_dir_all(token_path.parent().unwrap()).expect("create token directory");
        purge_warden::ipc::auth_token::save_token_at(&token_path, TOKEN).expect("write CLI token");

        let mut target = ConfigV5::default();
        let household = Id::new("household").unwrap();
        target.server.listen = dns_addr;
        target.server.log_level = "warn".into();
        target.server.default_profile = Some(household.clone());
        target.server.enforce_device_mac = false;
        target.server.max_in_flight_queries = QUERY_BOUND;
        target.upstream.servers = vec![upstream_addr.to_string()];
        target.upstream.timeout_ms = 1_000;
        target.socket.path = socket.clone();
        target.api.enabled = true;
        target.api.listen = api_addr;
        target.api.token_hash = Some(purge_warden::auth::token::hash_token(TOKEN));
        target.api.rate_limit_per_minute = 0;
        target.tracking.enabled = false;
        target.tracking.query_log_enabled = false;
        target.profiles.insert(
            household.to_string(),
            ProfileV5 {
                display_name: "Household".into(),
                ..ProfileV5::default()
            },
        );
        std::fs::write(&config, toml::to_string_pretty(&target).unwrap())
            .expect("write schema-5 config");

        Self {
            root,
            config,
            pid_file,
            socket,
            xdg,
            dns_addr,
            api_addr,
        }
    }

    fn cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_warden"))
            .arg("--config")
            .arg(&self.config)
            .args(args)
            .current_dir(self.root.path())
            .env("XDG_CONFIG_HOME", &self.xdg)
            .output()
            .expect("run warden CLI")
    }

    fn revision(&self) -> String {
        purge_warden::operator_rules::OperatorRulesService::new(&self.config)
            .read(PageRequest::default(), TransportLimits::IPC)
            .expect("read current revision")
            .config_revision
    }
}

fn free_tcp_addr() -> SocketAddr {
    pick_port(false)
}

// Test ports sit below the ephemeral range: a port inside it can be taken by any
// socket bound to port 0 between this check and the daemon's own bind. DNS and API
// ports share one counter, so one binary never hands out a port twice.
fn pick_port(udp_too: bool) -> SocketAddr {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    const LOW: u32 = 20_000;
    // shortcut: a range that starts at or below LOW falls back to LOW..32768, which
    // overlaps it; choose another span if a test host ever has such a range.
    let high = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|range| range.split_whitespace().next()?.parse::<u32>().ok())
        .filter(|start| *start > LOW)
        .unwrap_or(32_768);
    let span = high - LOW;
    for _ in 0..span {
        // Spread by pid so binaries that run at the same time start apart.
        let slot = std::process::id()
            .wrapping_mul(101)
            .wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed));
        let addr = SocketAddr::from(([127, 0, 0, 1], (LOW + slot % span) as u16));
        if let Ok(tcp) = TcpListener::bind(addr) {
            if !udp_too || std::net::UdpSocket::bind(addr).is_ok() {
                drop(tcp);
                return addr;
            }
        }
    }
    panic!("no free test port")
}

fn free_dns_addr() -> SocketAddr {
    pick_port(true)
}

fn assert_cli_receipt(output: &Output) -> Value {
    assert_eq!(
        output.status.code(),
        Some(0),
        "CLI mutation failed; stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let receipt: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "CLI stdout is not a receipt ({error}); stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert_eq!(receipt["persistence"], "committed");
    assert_eq!(receipt["activation"]["state"], "applied");
    assert_eq!(receipt["activation"]["reload_outcome"], "reloaded");
    assert!(receipt["activation"]["active_config_revision"].is_string());
    receipt
}

async fn spawn_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream");
    let addr = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        loop {
            let Ok((length, peer)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let request = Message::from_vec(&buf[..length]).expect("parse daemon query");
            let mut response =
                Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            response.metadata.response_code = ResponseCode::NoError;
            response.metadata.recursion_available = true;
            if let Some(query) = request.queries.first() {
                response.add_query(query.clone());
                let data = match query.query_type() {
                    RecordType::A => RData::A(A(UPSTREAM_A)),
                    RecordType::AAAA => RData::AAAA(AAAA(UPSTREAM_AAAA)),
                    _ => continue,
                };
                response.add_answer(Record::from_rdata(query.name().clone(), 300, data));
            }
            let bytes = response.to_vec().expect("encode upstream response");
            socket.send_to(&bytes, peer).await.expect("reply to daemon");
        }
    });
    (addr, task)
}

fn dns_request(domain: &str, record_type: RecordType) -> Vec<u8> {
    let mut request = Message::new(0x8a17, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    request.add_query(hickory_proto::op::Query::query(
        Name::from_ascii(domain).unwrap(),
        record_type,
    ));
    request.to_vec().unwrap()
}

async fn dns_query(addr: SocketAddr, domain: &str, record_type: RecordType) -> Message {
    let socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind DNS client");
    socket
        .send_to(&dns_request(domain, record_type), addr)
        .await
        .expect("send DNS query");
    let mut buf = [0_u8; 4096];
    let (length, _) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
        .await
        .expect("DNS response timeout")
        .expect("receive DNS response");
    Message::from_vec(&buf[..length]).expect("parse DNS response")
}

/// One DNS message over TCP: a two-byte length, then the message.
async fn dns_query_over_tcp(addr: SocketAddr, domain: &str, record_type: RecordType) -> Message {
    let exchange = async {
        let mut stream = TcpStream::connect(addr).await.expect("connect over TCP");
        let request = dns_request(domain, record_type);
        let length = u16::try_from(request.len()).unwrap().to_be_bytes();
        stream.write_all(&length).await.expect("send length");
        stream.write_all(&request).await.expect("send DNS query");

        let mut length = [0_u8; 2];
        stream.read_exact(&mut length).await.expect("read length");
        let mut reply = vec![0_u8; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut reply).await.expect("read answer");
        reply
    };
    let reply = tokio::time::timeout(Duration::from_secs(2), exchange)
        .await
        .expect("DNS response timeout");
    Message::from_vec(&reply).expect("parse DNS response")
}

fn assert_answer(message: &Message, expected: RData) {
    assert_eq!(message.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        message.answers.len(),
        1,
        "unexpected DNS answers: {:?}",
        message.answers
    );
    assert_eq!(message.answers[0].data, expected);
}

async fn assert_allowed(fixture: &Fixture, domain: &str, record_type: RecordType) {
    let expected = match record_type {
        RecordType::A => RData::A(A(UPSTREAM_A)),
        RecordType::AAAA => RData::AAAA(AAAA(UPSTREAM_AAAA)),
        _ => unreachable!(),
    };
    assert_answer(
        &dns_query(fixture.dns_addr, domain, record_type).await,
        expected,
    );
}

async fn assert_blocked(fixture: &Fixture, domain: &str, record_type: RecordType) {
    let expected = match record_type {
        RecordType::A => RData::A(A(Ipv4Addr::UNSPECIFIED)),
        RecordType::AAAA => RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
        _ => unreachable!(),
    };
    assert_answer(
        &dns_query(fixture.dns_addr, domain, record_type).await,
        expected,
    );
}

async fn wait_for_active(client: &reqwest::Client, base: &str, location: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let response = client
            .get(format!("{base}{location}"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .expect("poll REST operation");
        assert_eq!(response.status(), StatusCode::OK);
        let receipt: Value = response.json().await.expect("operation receipt JSON");
        match receipt["activation"]["state"].as_str() {
            Some("applied") => return receipt,
            Some("failed" | "unknown" | "superseded") => {
                panic!("operation did not activate: {receipt}")
            }
            _ => {}
        }
        assert!(
            Instant::now() < deadline,
            "operation stayed pending: {receipt}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_list_daemon_answers_healthz_200_once_ready() {
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let mut daemon = Daemon::spawn(&fixture);
    daemon.wait_ready(&fixture).await;

    let response = reqwest::get(format!("http://{}/healthz", fixture.api_addr))
        .await
        .expect("query /healthz");
    assert_eq!(
        response.status(),
        reqwest::StatusCode::OK,
        "log:\n{}",
        daemon.log()
    );

    daemon.stop().await;
    upstream_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_query_over_tcp_is_answered_through_the_daemon() {
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let mut daemon = Daemon::spawn(&fixture);
    daemon.wait_ready(&fixture).await;

    let reply = dns_query_over_tcp(fixture.dns_addr, "tcp-path.example", RecordType::A).await;
    assert_answer(&reply, RData::A(A(UPSTREAM_A)));

    daemon.stop().await;
    upstream_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_configured_query_bound_reaches_the_running_daemon() {
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let mut daemon = Daemon::spawn(&fixture);
    daemon.wait_ready(&fixture).await;

    let output = fixture.cli(&["status", "--json"]);
    let status: Value = serde_json::from_slice(&output.stdout).expect("parse status JSON");
    assert_eq!(status["dns_load"]["in_flight_limit"], QUERY_BOUND);
    assert_eq!(status["dns_load"]["upstream_limit"], QUERY_BOUND / 2);
    assert_eq!(status["dns_load"]["dropped_at_socket"], 0);

    daemon.stop().await;
    upstream_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_daemon_cli_rest_reload_dns_and_restart_round_trip() {
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let mut daemon = Daemon::spawn(&fixture);
    daemon.wait_ready(&fixture).await;

    for record_type in [RecordType::A, RecordType::AAAA] {
        assert_allowed(&fixture, CLI_DOMAIN, record_type).await;
    }
    assert_allowed(&fixture, REST_DOMAIN, RecordType::A).await;

    assert_cli_receipt(&fixture.cli(&[
        "custom-list",
        "create",
        "e2e-policy",
        "--display-name",
        "E2E policy",
        "--request-id",
        "uor8-cli-create",
        "--json",
    ]));
    assert_cli_receipt(&fixture.cli(&[
        "custom-list",
        "add",
        "e2e-policy",
        CLI_DOMAIN,
        "--deny",
        "--request-id",
        "uor8-cli-add",
        "--json",
    ]));

    let mount_revision = fixture.revision();
    let mount_args = [
        "profile",
        "mount",
        "household",
        "--custom-list",
        "e2e-policy",
        "--expect-revision",
        &mount_revision,
        "--request-id",
        "uor8-cli-mount",
        "--json",
    ];
    let first_mount = assert_cli_receipt(&fixture.cli(&mount_args));
    for record_type in [RecordType::A, RecordType::AAAA] {
        assert_blocked(&fixture, CLI_DOMAIN, record_type).await;
    }

    let config_after_mount = std::fs::read(&fixture.config).unwrap();
    let pack_after_mount = std::fs::read(fixture.root.path().join("packs/e2e-policy.txt")).unwrap();
    let revision_after_mount = fixture.revision();
    let retry_mount = assert_cli_receipt(&fixture.cli(&mount_args));
    assert_eq!(retry_mount["operation_id"], first_mount["operation_id"]);
    assert_eq!(std::fs::read(&fixture.config).unwrap(), config_after_mount);
    assert_eq!(
        std::fs::read(fixture.root.path().join("packs/e2e-policy.txt")).unwrap(),
        pack_after_mount
    );
    assert_eq!(fixture.revision(), revision_after_mount);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let base = format!("http://{}", fixture.api_addr);
    let retired_before = std::fs::read(&fixture.config).unwrap();
    let retired = client
        .get(format!("{base}/api/whitelist"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .expect("call retired client route");
    assert_eq!(retired.status(), StatusCode::GONE);
    assert_eq!(std::fs::read(&fixture.config).unwrap(), retired_before);

    let rest_revision = fixture.revision();
    let batch = BatchRequest {
        contract_version: CONTRACT_VERSION,
        request_id: "uor8-rest-add".into(),
        expected_config_revision: rest_revision.clone(),
        operations: vec![Operation::AddDomainRule {
            id: "e2e-policy".into(),
            domain: REST_DOMAIN.into(),
            action: RuleAction::Deny,
        }],
        expected_plan_hash: None,
    };
    let plan_response = client
        .post(format!("{base}/api/v1/operator-rules/plans"))
        .bearer_auth(TOKEN)
        .json(&batch)
        .send()
        .await
        .expect("create REST plan");
    assert_eq!(plan_response.status(), StatusCode::OK);
    let plan: Value = plan_response.json().await.expect("REST plan JSON");
    let plan_id = plan["plan_id"].as_str().unwrap();
    let plan_hash = plan["plan"]["plan_hash"].as_str().unwrap();
    let apply_response = client
        .post(format!("{base}/api/v1/operator-rules/apply"))
        .bearer_auth(TOKEN)
        .header("if-match", format!("\"config:{rest_revision}\""))
        .header("idempotency-key", "uor8-rest-add")
        .json(&json!({
            "contract_version": CONTRACT_VERSION,
            "plan_id": plan_id,
            "plan_hash": plan_hash,
            "expected_config_revision": rest_revision,
            "request_id": "uor8-rest-add"
        }))
        .send()
        .await
        .expect("apply REST plan");
    assert_eq!(apply_response.status(), StatusCode::ACCEPTED);
    let location = apply_response
        .headers()
        .get("location")
        .expect("202 Location header")
        .to_str()
        .unwrap()
        .to_string();
    let accepted: Value = apply_response.json().await.expect("REST apply JSON");
    assert_eq!(accepted["state"], "accepted");
    let active = wait_for_active(&client, &base, &location).await;
    assert_eq!(active["persistence"], "committed");
    assert_blocked(&fixture, REST_DOMAIN, RecordType::A).await;

    daemon.stop().await;
    let mut restarted = Daemon::spawn(&fixture);
    restarted.wait_ready(&fixture).await;
    for record_type in [RecordType::A, RecordType::AAAA] {
        assert_blocked(&fixture, CLI_DOMAIN, record_type).await;
    }
    assert_blocked(&fixture, REST_DOMAIN, RecordType::A).await;
    restarted.stop().await;
    upstream_task.abort();
}

/// `warden reload` reports the daemon's verdict: a change the running
/// daemon refuses fails with the daemon's reason, and the next reload of
/// the boot config succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_reports_a_refused_config_and_the_next_reload_applies() {
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let mut daemon = Daemon::spawn(&fixture);
    daemon.wait_ready(&fixture).await;

    let boot = std::fs::read(&fixture.config).unwrap();
    let mut config: ConfigV5 = toml::from_str(std::str::from_utf8(&boot).unwrap()).unwrap();
    config.cache.max_entries += 1;
    std::fs::write(&fixture.config, toml::to_string_pretty(&config).unwrap()).unwrap();
    let refused = fixture.cli(&["reload"]);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "stderr={stderr}");
    assert!(
        stderr.contains("reload requires daemon restart for runtime sections: cache"),
        "stderr={stderr}"
    );

    std::fs::write(&fixture.config, &boot).unwrap();
    assert_cli_ok(&fixture.cli(&["reload"]));

    daemon.stop().await;
    upstream_task.abort();
}

fn import_local_while_stopped(fixture: &Fixture, id: &str, domain: &str) {
    let source = fixture.root.path().join(format!("{id}.source.txt"));
    std::fs::write(&source, format!("{domain}\n")).unwrap();
    let output = fixture.cli(&[
        "blocklist",
        "import-local",
        source.to_str().unwrap(),
        "--id",
        id,
        "--kind",
        "deny",
    ]);
    assert!(
        output.status.success(),
        "import-local {id} failed; stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn wait_blocked(fixture: &Fixture, domain: &str, daemon: &Daemon) {
    let blocked = RData::A(A(Ipv4Addr::UNSPECIFIED));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let message = dns_query(fixture.dns_addr, domain, RecordType::A).await;
        if message.answers.first().map(|answer| &answer.data) == Some(&blocked) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{domain} was not blocked: {:?}; log:\n{}",
            message.answers,
            daemon.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A list added while stopped has no cached body, so the next boot
/// serves `Partial` from the cached list. It must bind and complete on the
/// first cycle instead of failing the node corpus check and exiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopped_import_local_boots_partial_then_completes_on_first_cycle() {
    const FIRST: &str = "one.e2e-blocklist.test";
    const SECOND: &str = "two.e2e-blocklist.test";
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    // Boot reads the catalog from disk before it fetches; seed it to stay offline.
    purge_warden::lists::catalog::Catalog::fallback()
        .save_to_disk(&fixture.root.path().join("lists"))
        .unwrap();

    import_local_while_stopped(&fixture, "e2e-one", FIRST);
    let mut daemon = Daemon::spawn(&fixture);
    daemon.wait_ready(&fixture).await;
    assert_blocked(&fixture, FIRST, RecordType::A).await;
    daemon.stop().await;

    import_local_while_stopped(&fixture, "e2e-two", SECOND);
    let mut restarted = Daemon::spawn(&fixture);
    restarted.wait_ready(&fixture).await;
    assert_blocked(&fixture, FIRST, RecordType::A).await;
    wait_blocked(&fixture, SECOND, &restarted).await;
    assert!(
        !restarted.log().contains("CorpusPreparationFailed"),
        "log:\n{}",
        restarted.log()
    );
    // Only the cluster build keeps a node corpus to warn about.
    assert_eq!(
        restarted
            .log()
            .contains("partial list corpus serving locally"),
        cfg!(feature = "cluster"),
        "log:\n{}",
        restarted.log()
    );
    restarted.stop().await;
    upstream_task.abort();
}

/// `warden token regenerate` reloads the daemon over IPC; REST must accept
/// the new token and refuse the old one without a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_regenerate_rotates_rest_auth_without_restart() {
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let mut daemon = Daemon::spawn(&fixture);
    daemon.wait_ready(&fixture).await;
    let client = reqwest::Client::new();
    let status_url = format!("http://{}/api/status", fixture.api_addr);
    let status = |token: String| {
        let request = client.get(&status_url).bearer_auth(token);
        async move { request.send().await.expect("GET /api/status").status() }
    };
    assert_eq!(status(TOKEN.into()).await, StatusCode::OK);

    // Explicit paths only: the default token path may resolve to the
    // host's global token file.
    let token_path = fixture.xdg.join("purge-warden/token");
    purge_warden::cli::commands::token::run_regenerate(
        &fixture.config,
        &fixture.socket,
        &token_path,
    )
    .await
    .unwrap();
    let new_token = purge_warden::ipc::auth_token::load_token_at(&token_path)
        .unwrap()
        .unwrap();
    assert_ne!(new_token, TOKEN);

    // The CLI returns once the daemon answers the reload, and the new hash
    // is live before that answer.
    assert_eq!(
        status(TOKEN.into()).await,
        StatusCode::UNAUTHORIZED,
        "REST still accepts the old token after regenerate; log:\n{}",
        daemon.log()
    );
    assert_eq!(status(new_token).await, StatusCode::OK);

    daemon.stop().await;
    upstream_task.abort();
}

/// Rewrites the fixture's config with a new API token and returns it.
fn rotate_token_in_config(fixture: &Fixture, change: impl FnOnce(&mut ConfigV5)) -> String {
    let token = purge_warden::auth::token::generate_token().0;
    let mut config: ConfigV5 =
        toml::from_str(&std::fs::read_to_string(&fixture.config).unwrap()).unwrap();
    config.api.token_hash = Some(purge_warden::auth::token::hash_token(&token));
    change(&mut config);
    std::fs::write(&fixture.config, toml::to_string_pretty(&config).unwrap()).unwrap();
    token
}

async fn status_with(fixture: &Fixture, token: &str) -> StatusCode {
    reqwest::Client::new()
        .get(format!("http://{}/api/status", fixture.api_addr))
        .bearer_auth(token)
        .timeout(Duration::from_secs(1))
        .send()
        .await
        .expect("GET /api/status")
        .status()
}

/// A rotated token goes live before the catalog fetch, which here never
/// answers, so the reload is still running while both tokens are probed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rotated_token_is_live_while_the_catalog_fetch_holds_the_reload() {
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut daemon = Daemon::spawn_with_proxy(&fixture, Some(proxy.local_addr().unwrap()));
    daemon.wait_ready(&fixture).await;
    assert_eq!(status_with(&fixture, TOKEN).await, StatusCode::OK);

    // No source at boot means no fetch before this one.
    let token = rotate_token_in_config(&fixture, |config| {
        config.blocklists.push(
            toml::from_str(
                "id=\"held\"\ndisplay_name=\"Held\"\nurl=\"https://imported.local/held.txt\"\ntrust=\"local\"\n",
            )
            .unwrap(),
        );
    });
    let pid = daemon.child.as_ref().unwrap().id() as libc::pid_t;
    assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0);
    let (held, _) = tokio::time::timeout(Duration::from_secs(10), proxy.accept())
        .await
        .unwrap_or_else(|_| panic!("no catalog fetch; log:\n{}", daemon.log()))
        .unwrap();

    let probed = Instant::now();
    assert_eq!(status_with(&fixture, TOKEN).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status_with(&fixture, &token).await, StatusCode::OK);
    assert!(probed.elapsed() < Duration::from_secs(1));

    drop((held, proxy));
    daemon.stop().await;
    upstream_task.abort();
}

/// A reload refused for a restart-only change keeps the rotated token, says
/// so, and leaves the refused section alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_refused_after_a_token_change_keeps_the_new_token_and_says_so() {
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let mut daemon = Daemon::spawn(&fixture);
    daemon.wait_ready(&fixture).await;

    let token = rotate_token_in_config(&fixture, |config| {
        config.server.log_level = "error".into();
    });
    let refused = fixture.cli(&["reload"]);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains(purge_warden::ipc::errors::RELOAD_NEEDS_RESTART),
        "{stderr}"
    );
    assert!(
        stderr.contains(purge_warden::ipc::errors::RELOAD_TOKEN_LIVE),
        "{stderr}"
    );
    assert_eq!(status_with(&fixture, TOKEN).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status_with(&fixture, &token).await, StatusCode::OK);

    // Nothing moves this time, so the next refusal does not claim it.
    purge_warden::ipc::auth_token::save_token_at(&fixture.xdg.join("purge-warden/token"), &token)
        .unwrap();
    let refused = fixture.cli(&["reload"]);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains(purge_warden::ipc::errors::RELOAD_NEEDS_RESTART),
        "{stderr}"
    );
    assert!(
        !stderr.contains(purge_warden::ipc::errors::RELOAD_TOKEN_LIVE),
        "{stderr}"
    );

    daemon.stop().await;
    upstream_task.abort();
}

async fn wait_socket(fixture: &Fixture, daemon: &Daemon) {
    let deadline = Instant::now() + Duration::from_secs(12);
    while !fixture.socket.exists() {
        assert!(Instant::now() < deadline, "no socket:\n{}", daemon.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// With no reload in between, the retry starts from the config of the boot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_retry_starts_the_api_from_the_config_of_the_boot() {
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let held = TcpListener::bind(fixture.api_addr).unwrap();
    let mut daemon = Daemon::spawn(&fixture);
    // The socket comes up before the API, so wait for the failure itself.
    let deadline = Instant::now() + Duration::from_secs(12);
    while !daemon.log().contains("failed to start the API listener") {
        assert!(Instant::now() < deadline, "no failure:\n{}", daemon.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    drop(held);
    let deadline = Instant::now() + Duration::from_secs(35);
    while std::net::TcpStream::connect(fixture.api_addr).is_err() {
        assert!(Instant::now() < deadline, "no API:\n{}", daemon.log());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    daemon.stop().await;
    upstream_task.abort();
}

/// Mounts one custom list on the default profile and returns its pack. The
/// socket moves off `./control.sock`, the path of a client with no config.
fn mount_pack(fixture: &mut Fixture, domain: &str) -> PathBuf {
    let id = Id::new("local").unwrap();
    let mut config: ConfigV5 =
        toml::from_str(&std::fs::read_to_string(&fixture.config).unwrap()).unwrap();
    config.custom_lists.push(CustomList {
        id: id.clone(),
        display_name: String::new(),
        description: String::new(),
    });
    let profile = config.profiles.get_mut("household").unwrap();
    profile.custom_lists.push(id.clone());
    config.api.mcp_enabled = true;
    fixture.socket = fixture.root.path().join("run/control.sock");
    std::fs::create_dir_all(fixture.socket.parent().unwrap()).unwrap();
    config.socket.path = fixture.socket.clone();
    std::fs::write(&fixture.config, toml::to_string_pretty(&config).unwrap()).unwrap();
    let pack = purge_warden::config::custom_list::pack_path(fixture.root.path(), &id);
    std::fs::create_dir_all(pack.parent().unwrap()).unwrap();
    std::fs::write(&pack, format!("||{domain}^\n")).unwrap();
    pack
}

async fn wait_port(addr: SocketAddr, daemon: &Daemon) {
    let deadline = Instant::now() + Duration::from_secs(12);
    while std::net::TcpStream::connect(addr).is_err() {
        assert!(Instant::now() < deadline, "no {addr}:\n{}", daemon.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Every file below `dir`, with its length.
fn files_below(dir: &std::path::Path) -> Vec<(PathBuf, u64)> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.map(Result::unwrap) {
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                pending.push(entry.path());
            } else {
                files.push((entry.path(), meta.len()));
            }
        }
    }
    files.sort();
    files
}

async fn boot_on_copy(fixture: &Fixture, domain: &str) -> Daemon {
    let daemon = Daemon::spawn(fixture);
    wait_port(fixture.dns_addr, &daemon).await;
    wait_socket(fixture, &daemon).await;
    wait_blocked(fixture, domain, &daemon).await;
    daemon
}

fn assert_serving_the_copy(fixture: &Fixture) {
    const LINE: &str = "degraded: the config on disk does not load (";
    let status = fixture.cli(&["status"]);
    let stdout = String::from_utf8_lossy(&status.stdout);
    assert_eq!(status.status.code(), Some(7), "stdout={stdout}");
    assert!(
        stdout.contains(&format!("serving_last_known_good: {LINE}"))
            && stdout.contains("serving the last good revision "),
        "stdout={stdout}"
    );
    if cfg!(feature = "cluster") {
        let cluster = fixture.cli(&["cluster", "status"]);
        let stderr = String::from_utf8_lossy(&cluster.stderr);
        assert_eq!(cluster.status.code(), Some(7), "stderr={stderr}");
        assert!(stderr.contains(LINE), "stderr={stderr}");
        let state: Value = serde_json::from_slice(&cluster.stdout).expect("one JSON document");
        assert_eq!(state["state"], "serving_last_known_good");
        assert!(state["detail"].as_str().unwrap().contains(LINE));
    }
    assert!(
        std::net::TcpStream::connect(fixture.api_addr).is_err(),
        "the API must stay closed on the copy"
    );
}

/// The config applied, and this process still owes a restart.
fn assert_restart_due(fixture: &Fixture) {
    let status = fixture.cli(&["status"]);
    let stdout = String::from_utf8_lossy(&status.stdout);
    assert_eq!(status.status.code(), Some(7), "stdout={stdout}");
    assert!(
        stdout.contains("restart_due: ") && stdout.contains("systemctl restart purge-warden"),
        "stdout={stdout}"
    );
    assert!(
        !stdout.contains("serving_last_known_good"),
        "stdout={stdout}"
    );
}

/// One wrong file must not take DNS down at the next boot. The daemon serves
/// the last good copy, loudly, with its port closed to a token revoked after
/// the copy was taken. Rejected reloads leave that as it is, and the reload
/// of the fixed tree ends it without a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_boot_on_the_copy_serves_dns_only_until_a_reload_of_the_fix_applies() {
    const DOMAIN: &str = "pack-policy.example";
    const LIST_DOMAIN: &str = "list-policy.example";
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let mut fixture = Fixture::new(upstream_addr);
    let pack = mount_pack(&mut fixture, DOMAIN);
    // A list too, so the reload that ends this state has a list manager.
    purge_warden::lists::catalog::Catalog::fallback()
        .save_to_disk(&fixture.root.path().join("lists"))
        .unwrap();
    import_local_while_stopped(&fixture, "e2e-list", LIST_DOMAIN);
    let mut daemon = Daemon::spawn(&fixture);
    daemon.wait_ready(&fixture).await;
    wait_blocked(&fixture, LIST_DOMAIN, &daemon).await;
    assert_blocked(&fixture, DOMAIN, RecordType::A).await;
    daemon.stop().await;

    let new_token = rotate_token_in_config(&fixture, |_| {});
    let pack_text = std::fs::read(&pack).unwrap();
    std::fs::remove_file(&pack).unwrap();
    // The record of a credential the copy does not know survives that boot.
    let agent_state = fixture
        .root
        .path()
        .join(".warden-agent-state/credentials_state.json");
    std::fs::create_dir_all(agent_state.parent().unwrap()).unwrap();
    let saved = r#"{"version":1,"credentials":{"aaaaaaaaaaaa":{}}}"#;
    std::fs::write(&agent_state, saved).unwrap();

    let mut daemon = boot_on_copy(&fixture, DOMAIN).await;
    wait_blocked(&fixture, LIST_DOMAIN, &daemon).await;
    assert_serving_the_copy(&fixture);
    assert!(daemon.log().contains("degraded: the config on disk"));
    let audit = std::fs::read_to_string(fixture.root.path().join("audit/audit.log")).unwrap();
    let boot = audit.lines().last().unwrap();
    assert!(boot.contains("degraded: the config on disk"), "{boot}");
    daemon.stop().await;
    assert_eq!(std::fs::read_to_string(&agent_state).unwrap(), saved);

    // A syntax error quotes its line. The boot says where it is, not what it
    // holds: the quoted value can be one the operator never meant to log.
    let good = std::fs::read(&fixture.config).unwrap();
    let mut broken = b"note = \"quoted-marker\" oops\n".to_vec();
    broken.extend_from_slice(&good);
    std::fs::write(&fixture.config, broken).unwrap();
    let mut daemon = boot_on_copy(&fixture, DOMAIN).await;
    let status = fixture.cli(&["status"]);
    let stdout = String::from_utf8_lossy(&status.stdout);
    assert!(stdout.contains("at line 1, column"), "stdout={stdout}");
    assert!(!stdout.contains("quoted-marker"), "stdout={stdout}");
    assert!(!daemon.log().contains("quoted-marker"));
    let audit = std::fs::read_to_string(fixture.root.path().join("audit/audit.log")).unwrap();
    let boot = audit.lines().last().unwrap();
    assert!(boot.contains("at line 1, column"), "{boot}");
    assert!(!audit.contains("quoted-marker"));
    daemon.stop().await;
    std::fs::write(&fixture.config, good).unwrap();

    let mut daemon = boot_on_copy(&fixture, DOMAIN).await;

    // The tree still does not load, so nothing reaches the daemon.
    assert_ne!(fixture.cli(&["reload"]).status.code(), Some(0));
    assert_serving_the_copy(&fixture);

    // The daemon takes this one and rejects it. Its token stays, as any
    // reload rejected at this check keeps a rotated token.
    std::fs::write(&pack, &pack_text).unwrap();
    let repaired = std::fs::read(&fixture.config).unwrap();
    let mut config: ConfigV5 = toml::from_str(std::str::from_utf8(&repaired).unwrap()).unwrap();
    config.cache.max_entries += 1;
    std::fs::write(&fixture.config, toml::to_string_pretty(&config).unwrap()).unwrap();
    let refused = fixture.cli(&["reload"]);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "stderr={stderr}");
    assert!(
        stderr.contains("restart for runtime sections: cache"),
        "{stderr}"
    );
    assert_serving_the_copy(&fixture);

    // Nodes stays off for this process, so its reload writes no corpus.
    let corpus = fixture.root.path().join(".warden-node-corpus");
    let corpus_files = files_below(&corpus);
    std::fs::write(&fixture.config, &repaired).unwrap();
    let applied = fixture.cli(&["reload"]);
    let stderr = String::from_utf8_lossy(&applied.stderr);
    assert_eq!(applied.status.code(), Some(0), "stderr={stderr}");
    assert_eq!(
        stderr.contains("Nodes stay off until a restart"),
        cfg!(feature = "cluster"),
        "stderr={stderr}"
    );

    let status = fixture.cli(&["status"]);
    let stdout = String::from_utf8_lossy(&status.stdout);
    assert_eq!(status.status.code(), Some(0), "stdout={stdout}");
    assert!(
        !stdout.contains("serving_last_known_good"),
        "stdout={stdout}"
    );
    assert_eq!(status_with(&fixture, &new_token).await, StatusCode::OK);
    assert_eq!(status_with(&fixture, TOKEN).await, StatusCode::UNAUTHORIZED);
    let agent = reqwest::Client::new()
        .post(format!("http://{}/mcp", fixture.api_addr))
        .timeout(Duration::from_secs(1))
        .send()
        .await
        .expect("POST /mcp");
    assert_eq!(agent.status(), StatusCode::UNAUTHORIZED);
    assert_blocked(&fixture, DOMAIN, RecordType::A).await;
    wait_blocked(&fixture, LIST_DOMAIN, &daemon).await;
    assert_eq!(files_below(&corpus), corpus_files);

    // Saves run again, on the credentials of the config that applied.
    daemon.stop().await;
    assert_ne!(std::fs::read_to_string(&agent_state).unwrap(), saved);
    let mut restarted = Daemon::spawn(&fixture);
    restarted.wait_ready(&fixture).await;
    assert_eq!(fixture.cli(&["status"]).status.code(), Some(0));
    restarted.stop().await;
    upstream_task.abort();
}

/// The copy of a primary with no peers serves, with no cluster state built
/// from it: such a boot has no policy snapshot to build one from.
#[cfg(feature = "cluster")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_primary_without_peers_boots_on_the_copy_with_no_cluster_state() {
    const DOMAIN: &str = "pack-policy.example";
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let mut fixture = Fixture::new(upstream_addr);
    let pack = mount_pack(&mut fixture, DOMAIN);
    let listen = fixture.api_addr.to_string();
    let args = [
        "cluster",
        "create",
        "--san",
        "127.0.0.1",
        "--api-listen",
        &listen,
    ];
    let created = fixture.cli(&args);
    assert_cli_ok(&created);
    // The preview comes first; a line with the next step follows it.
    let mut stdout = serde_json::Deserializer::from_slice(&created.stdout).into_iter::<Value>();
    let preview = stdout.next().unwrap().unwrap();
    let preview = preview["id"].as_str().unwrap();
    assert_cli_ok(&fixture.cli(&["cluster", "apply", "--preview-id", preview]));

    let mut daemon = Daemon::spawn(&fixture);
    wait_port(fixture.api_addr, &daemon).await;
    daemon.stop().await;

    let pack_text = std::fs::read(&pack).unwrap();
    std::fs::remove_file(&pack).unwrap();
    let mut daemon = boot_on_copy(&fixture, DOMAIN).await;
    assert_serving_the_copy(&fixture);

    // A SIGHUP has no client to tell. This primary publishes nothing until a
    // restart, whatever applied the fix and however many reloads follow.
    std::fs::write(&pack, &pack_text).unwrap();
    let pid = daemon.child.as_ref().unwrap().id() as libc::pid_t;
    assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0);
    let deadline = Instant::now() + Duration::from_secs(12);
    while String::from_utf8_lossy(&fixture.cli(&["status"]).stdout)
        .contains("serving_last_known_good")
    {
        assert!(Instant::now() < deadline, "no reload:\n{}", daemon.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_restart_due(&fixture);
    assert!(daemon
        .log()
        .contains("Run `systemctl restart purge-warden`"));
    assert_cli_ok(&fixture.cli(&["reload"]));
    assert_restart_due(&fixture);
    daemon.stop().await;

    let mut restarted = Daemon::spawn(&fixture);
    wait_port(fixture.api_addr, &restarted).await;
    assert_eq!(fixture.cli(&["status"]).status.code(), Some(0));
    restarted.stop().await;
    upstream_task.abort();
}

/// IP lists do not refresh until a boot on the tree, so a standalone host with
/// them owes a restart too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_with_ip_lists_owes_a_restart_after_the_copy() {
    const DOMAIN: &str = "pack-policy.example";
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let mut fixture = Fixture::new(upstream_addr);
    let pack = mount_pack(&mut fixture, DOMAIN);
    let text = std::fs::read_to_string(&fixture.config).unwrap();
    let mut config: ConfigV5 = toml::from_str(&text).unwrap();
    config.ip_blocklists.enabled = true;
    std::fs::write(&fixture.config, toml::to_string_pretty(&config).unwrap()).unwrap();
    let mut daemon = Daemon::spawn(&fixture);
    daemon.wait_ready(&fixture).await;
    daemon.stop().await;

    let pack_text = std::fs::read(&pack).unwrap();
    std::fs::remove_file(&pack).unwrap();
    let mut daemon = boot_on_copy(&fixture, DOMAIN).await;
    std::fs::write(&pack, &pack_text).unwrap();
    assert_cli_ok(&fixture.cli(&["reload"]));
    assert_restart_due(&fixture);
    daemon.stop().await;
    upstream_task.abort();
}

async fn api_not_started(fixture: &Fixture) -> bool {
    let status = purge_warden::ipc::socket_client::send_command(
        &fixture.socket,
        &purge_warden::ipc::protocol::IpcCommand::Status,
    )
    .await
    .unwrap();
    match status {
        purge_warden::ipc::protocol::IpcResponse::Status { health, .. } => health
            .unwrap()
            .reasons
            .iter()
            .any(|reason| reason.code == "api_listener_not_started"),
        other => panic!("unexpected status: {other:?}"),
    }
}

/// A plain/TLS switch on one endpoint stops the old socket before it binds
/// the new one. With another process on the port by then, neither comes up:
/// the reload is rejected, the health model says so, and the retry serves the
/// config of the boot. The request in flight keeps the old listener in its
/// stop grace after its socket closed; the test takes the port in that window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_reload_that_lost_the_socket_says_so_and_the_retry_restores_the_api() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let mut daemon = Daemon::spawn(&fixture);
    daemon.wait_ready(&fixture).await;

    let mut busy = tokio::net::TcpStream::connect(fixture.api_addr)
        .await
        .unwrap();
    let request = format!(
        "POST /api/lists/add HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {TOKEN}\r\n\
         Content-Type: application/json\r\nContent-Length: 64\r\n\r\n",
        fixture.api_addr
    );
    busy.write_all(request.as_bytes()).await.unwrap();
    let mut answer = [0; 64];
    let waited = Duration::from_millis(200);
    let answered = tokio::time::timeout(waited, busy.read(&mut answer)).await;
    assert!(answered.is_err(), "the body never came, so no answer yet");

    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = fixture.root.path().join("api.crt");
    let key = fixture.root.path().join("api.key");
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    std::fs::write(&key, certified.key_pair.serialize_pem()).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut config: ConfigV5 =
        toml::from_str(&std::fs::read_to_string(&fixture.config).unwrap()).unwrap();
    config.api.tls_cert = Some(cert);
    config.api.tls_key = Some(key);
    std::fs::write(&fixture.config, toml::to_string_pretty(&config).unwrap()).unwrap();

    let pid = daemon.child.as_ref().unwrap().id() as libc::pid_t;
    assert_eq!(unsafe { libc::kill(pid, libc::SIGHUP) }, 0);
    let deadline = Instant::now() + Duration::from_secs(12);
    let foreign = loop {
        if let Ok(foreign) = TcpListener::bind(fixture.api_addr) {
            break foreign;
        }
        assert!(Instant::now() < deadline, "no stop:\n{}", daemon.log());
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let deadline = Instant::now() + Duration::from_secs(12);
    while !api_not_started(&fixture).await {
        assert!(Instant::now() < deadline, "no flag:\n{}", daemon.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    drop(foreign);
    let deadline = Instant::now() + Duration::from_secs(35);
    while api_not_started(&fixture).await {
        assert!(Instant::now() < deadline, "no retry:\n{}", daemon.log());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // Plain HTTP: the old config, not the one the reload was refused.
    assert_eq!(status_with(&fixture, TOKEN).await, StatusCode::OK);

    daemon.stop().await;
    upstream_task.abort();
}

/// A reload while the API cannot start applied: `warden reload` exits 0 and
/// says the API is down.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_with_the_api_port_held_succeeds_and_says_so() {
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let _held = TcpListener::bind(fixture.api_addr).unwrap();
    let mut daemon = Daemon::spawn(&fixture);
    wait_socket(&fixture, &daemon).await;

    let reloaded = fixture.cli(&["reload"]);
    assert_cli_ok(&reloaded);
    let stderr = String::from_utf8_lossy(&reloaded.stderr);
    assert!(
        stderr.contains(purge_warden::ipc::errors::RELOAD_API_NOT_STARTED),
        "{stderr}"
    );

    daemon.stop().await;
    upstream_task.abort();
}

/// A node-corpus bookkeeping error (here `pair.json` is a directory)
/// withholds the node pair but must not stop a host that can serve its
/// installed lists.
#[cfg(feature = "cluster")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn primary_bookkeeping_failure_still_serves_dns() {
    use std::os::unix::fs::DirBuilderExt;
    const DOMAIN: &str = "bookkeeping.e2e-blocklist.test";
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    // Boot reads the catalog from disk before it fetches; seed it to stay offline.
    purge_warden::lists::catalog::Catalog::fallback()
        .save_to_disk(&fixture.root.path().join("lists"))
        .unwrap();
    import_local_while_stopped(&fixture, "e2e-bookkeeping", DOMAIN);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(fixture.root.path().join(".warden-node-corpus/pair.json"))
        .unwrap();

    let mut daemon = Daemon::spawn(&fixture);
    daemon.wait_ready(&fixture).await;
    assert_blocked(&fixture, DOMAIN, RecordType::A).await;
    let log = daemon.log();
    assert!(
        log.contains("node corpus activation proof unavailable")
            && log.contains("CorpusNotRegularFile"),
        "log:\n{log}"
    );
    assert!(!log.contains("CorpusUnprotectedDirectory"), "log:\n{log}");
    daemon.stop().await;
    upstream_task.abort();
}

/// Boot a daemon that blocks `domain` from a local list, with `plant`
/// (name, contents) written into the node corpus directory first.
#[cfg(feature = "cluster")]
async fn boot_with_corpus_entry(
    fixture: &Fixture,
    domain: &str,
    plant: Option<(&str, &[u8])>,
) -> Daemon {
    use std::os::unix::fs::DirBuilderExt;
    // Boot reads the catalog from disk before it fetches; seed it to stay offline.
    purge_warden::lists::catalog::Catalog::fallback()
        .save_to_disk(&fixture.root.path().join("lists"))
        .unwrap();
    import_local_while_stopped(fixture, "e2e-corpus-entry", domain);
    if let Some((name, contents)) = plant {
        let corpus = fixture.root.path().join(".warden-node-corpus");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&corpus)
            .unwrap();
        std::fs::write(corpus.join(name), contents).unwrap();
    }
    let mut daemon = Daemon::spawn(fixture);
    daemon.wait_ready(fixture).await;
    assert_blocked(fixture, domain, RecordType::A).await;
    daemon
}

/// A corpus cache cleanup that cannot retire an entry is garbage
/// collection: it must not stop the start or a later reload.
#[cfg(feature = "cluster")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stray_corpus_cache_entry_still_serves_dns() {
    const DOMAIN: &str = "stray.e2e-blocklist.test";
    const NAME: &str = "stray-nas.example";
    let record = RData::A(A(Ipv4Addr::new(192, 0, 2, 51)));
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let mut daemon =
        boot_with_corpus_entry(&fixture, DOMAIN, Some(("cache-owner-stray", b""))).await;
    let log = daemon.log();
    assert!(log.contains("CorpusUnknownCacheOwner"), "log:\n{log}");

    assert_cli_ok(&fixture.cli(&["local-dns", "add", NAME, "A", "192.0.2.51"]));
    wait_answer(&fixture, &daemon, NAME, RecordType::A, |m| {
        m.answers.first().map(|a| &a.data) == Some(&record)
    })
    .await;
    assert_blocked(&fixture, DOMAIN, RecordType::A).await;
    let log = daemon.log();
    assert!(!log.contains("reload rejected"), "log:\n{log}");
    daemon.stop().await;
    upstream_task.abort();
}

/// A recorded cache that is not JSON withholds the recorded cache, not DNS.
/// A later reload is still refused on such a host, so none is asserted.
#[cfg(feature = "cluster")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_primary_cache_record_still_serves_dns() {
    const DOMAIN: &str = "corrupt-record.e2e-blocklist.test";
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let mut daemon =
        boot_with_corpus_entry(&fixture, DOMAIN, Some(("primary-cache.json", b"not json"))).await;
    let log = daemon.log();
    assert!(
        log.contains("recorded node list cache unusable"),
        "log:\n{log}"
    );
    daemon.stop().await;
    upstream_task.abort();
}

/// On a host without a cluster, a corpus store that breaks while the
/// daemon runs must not reject the next reload.
#[cfg(feature = "cluster")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corpus_store_broken_after_boot_still_reloads() {
    use std::os::unix::fs::PermissionsExt;
    const DOMAIN: &str = "broken-store.e2e-blocklist.test";
    const NAME: &str = "broken-nas.example";
    let record = RData::A(A(Ipv4Addr::new(192, 0, 2, 52)));
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let mut daemon = boot_with_corpus_entry(&fixture, DOMAIN, None).await;
    std::fs::set_permissions(
        fixture.root.path().join(".warden-node-corpus"),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();

    assert_cli_ok(&fixture.cli(&["local-dns", "add", NAME, "A", "192.0.2.52"]));
    wait_answer(&fixture, &daemon, NAME, RecordType::A, |m| {
        m.answers.first().map(|a| &a.data) == Some(&record)
    })
    .await;
    assert_blocked(&fixture, DOMAIN, RecordType::A).await;
    let log = daemon.log();
    assert!(
        log.contains("node corpus store unusable")
            && log.contains("CorpusUnprotectedDirectory")
            && !log.contains("reload rejected"),
        "log:\n{log}"
    );
    daemon.stop().await;
    upstream_task.abort();
}

/// Poll `domain` until `want` accepts the answer. A CLI edit only queues
/// its reload, so the CLI exit does not mean the change is live yet.
async fn wait_answer(
    fixture: &Fixture,
    daemon: &Daemon,
    domain: &str,
    record_type: RecordType,
    want: impl Fn(&Message) -> bool,
) -> Message {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let message = dns_query(fixture.dns_addr, domain, record_type).await;
        if want(&message) {
            return message;
        }
        assert!(
            Instant::now() < deadline,
            "{domain} {record_type}: unexpected answer {message:?}; log:\n{}",
            daemon.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn assert_cli_ok(output: &Output) {
    assert!(
        output.status.success(),
        "CLI failed; stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A global `warden local-dns add` applies on reload, with no
/// restart, and the reloads after it still apply. The daemon used to treat
/// `[local_dns]` as restart-only: the record was not served and every later
/// reload was refused until a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn global_local_dns_applies_on_reload_and_later_reloads_still_apply() {
    const NAME: &str = "nas.example";
    const DEVICE_NAME: &str = "printer.example";
    let record = RData::A(A(Ipv4Addr::new(192, 0, 2, 50)));
    let (upstream_addr, upstream_task) = spawn_upstream().await;
    let fixture = Fixture::new(upstream_addr);
    let mut daemon = Daemon::spawn(&fixture);
    daemon.wait_ready(&fixture).await;
    assert_allowed(&fixture, NAME, RecordType::A).await;

    assert_cli_ok(&fixture.cli(&["local-dns", "add", NAME, "A", "192.0.2.50"]));
    wait_answer(&fixture, &daemon, NAME, RecordType::A, |m| {
        m.answers.first().map(|a| &a.data) == Some(&record)
    })
    .await;
    let ptr = dns_query(fixture.dns_addr, "50.2.0.192.in-addr.arpa", RecordType::PTR).await;
    assert_answer(
        &ptr,
        RData::PTR(PTR(Name::from_ascii("nas.example.").unwrap())),
    );
    // NODATA for a type the name does not hold, instead of the upstream AAAA.
    let aaaa = dns_query(fixture.dns_addr, NAME, RecordType::AAAA).await;
    assert_eq!(aaaa.metadata.response_code, ResponseCode::NoError);
    assert!(aaaa.answers.is_empty(), "{:?}", aaaa.answers);

    // A later reload applies: the rest of `[local_dns]` and a device
    // network name, from one hand edit and `warden reload`.
    let mut config: ConfigV5 =
        toml::from_str(&std::fs::read_to_string(&fixture.config).unwrap()).unwrap();
    config.local_dns.nodata_for_missing_types = false;
    config.local_dns.dynamic_ttl_secs = 77;
    config.devices.push(DeviceV5 {
        id: Id::new("printer").unwrap(),
        display_name: "Printer".into(),
        ip: Some("192.0.2.60".parse().unwrap()),
        mac: None,
        mac_aliases: vec![],
        profile: None,
        groups: vec![],
        owner: None,
        device_type: None,
        department: None,
        notes: None,
        unfiltered: false,
        network_name: Some(DEVICE_NAME.into()),
        network_name_wildcard: false,
    });
    std::fs::write(&fixture.config, toml::to_string_pretty(&config).unwrap()).unwrap();
    assert_cli_ok(&fixture.cli(&["reload"]));
    let device_a = RData::A(A(Ipv4Addr::new(192, 0, 2, 60)));
    let device = wait_answer(&fixture, &daemon, DEVICE_NAME, RecordType::A, |m| {
        m.answers.first().map(|a| &a.data) == Some(&device_a)
    })
    .await;
    assert_eq!(device.answers[0].ttl, 77, "dynamic_ttl_secs must apply");
    // With the flag off, both the static name and the device name forward
    // a type they do not hold.
    assert_allowed(&fixture, NAME, RecordType::AAAA).await;
    assert_allowed(&fixture, DEVICE_NAME, RecordType::AAAA).await;

    assert_cli_ok(&fixture.cli(&["local-dns", "remove", NAME]));
    wait_answer(&fixture, &daemon, NAME, RecordType::A, |m| {
        m.answers.first().map(|a| &a.data) == Some(&RData::A(A(UPSTREAM_A)))
    })
    .await;
    assert!(
        !daemon.log().contains("config reload rejected"),
        "log:\n{}",
        daemon.log()
    );
    daemon.stop().await;
    upstream_task.abort();
}

//! The `[upstream]` operation: the mode and the servers, set together.

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};

use reqwest::Url;
use toml::Value;

use super::entities::doc_mut;
use super::ops::{invalid, text};
use super::{UpstreamOp, Workspace};
use crate::cli::commands::init::upstream::is_local_address;
use crate::config::schema::node::hostname_suggestion;
use crate::config::schema::ConfigV5;
use crate::config::settings::UpstreamMode;
use crate::lists::http_client::url_host_ip;
use crate::operator_rules::{ErrorCode, OperatorRulesError as Error};
use crate::upstream::shape::validate_server_shape;

impl UpstreamOp {
    /// Checks what the operation says on its own: at least one server, each
    /// in the shape of the mode, with a host the operator reads as it is,
    /// and named once. The texts never quote a server. The load validator
    /// then refuses a mode this build cannot run.
    pub(crate) fn validate(&self) -> Result<(), Error> {
        let Self::Set { mode, servers } = self;
        let mode = *mode;
        if servers.is_empty() {
            return Err(invalid("an upstream set needs at least one server"));
        }
        for (index, server) in servers.iter().enumerate() {
            let n = index + 1;
            text(&format!("upstream server {n}"), server)?;
            // A look-alike letter would show the operator another host. A
            // DoH URL is shown in its parsed form, which has an ASCII host.
            if mode != UpstreamMode::Doh && !server.is_ascii() {
                return Err(invalid(format!(
                    "upstream server {n} has a name that is not ASCII; write the name in its \
                     xn-- form"
                )));
            }
            let target = validate_server_shape(mode, server)
                .ok()
                .and_then(|()| endpoint(mode, server));
            let Some(target) = target else {
                return Err(invalid(format!(
                    "upstream server {n} is not a valid {mode} server; a {mode} server is {}",
                    shape(mode)
                )));
            };
            // The host after a user name is the one the queries reach.
            let userinfo = |url: Url| !url.username().is_empty() || url.password().is_some();
            if mode == UpstreamMode::Doh && Url::parse(server).is_ok_and(userinfo) {
                return Err(invalid(format!(
                    "upstream server {n}: a DoH server URL holds no user name or password"
                )));
            }
            if target.is_link_local() {
                return Err(invalid(format!(
                    "upstream server {n} is link-local: a link-local upstream needs the operator"
                )));
            }
            let same = |earlier: &String| written(mode, earlier) == written(mode, server);
            if servers[..index].iter().any(same) {
                return Err(invalid(format!(
                    "upstream server {n} repeats an earlier one"
                )));
            }
        }
        Ok(())
    }

    /// One line with the action, for the plan, the apply prompt and the
    /// journal. It shows each server as the config will hold it.
    pub(crate) fn short_line(&self) -> String {
        let Self::Set { mode, servers } = self;
        let servers: Vec<Cow<'_, str>> = servers.iter().map(|s| written(*mode, s)).collect();
        format!("upstream: set mode {mode}, servers {}", servers.join(", "))
    }

    /// Writes the mode and the servers to the document that holds
    /// `[upstream]`, and keeps every other key. Only an agent plan sends
    /// this operation, and it may not point the node at itself: queries
    /// sent to this node's own DNS listener or to a loopback address come
    /// back to Warden.
    pub(crate) fn stage_in(&self, workspace: &mut Workspace) -> Result<(), Error> {
        let Self::Set { mode, servers } = self;
        let listeners = listeners(workspace);
        let hostname = hostname_suggestion();
        // shortcut: the bind probe counts every IPv4 address as local under
        // net.ipv4.ip_nonlocal_bind=1, so a 0.0.0.0 listener then refuses
        // every IPv4 upstream on its port; read the interface addresses if
        // a node needs that setting.
        let this_node =
            |target: Endpoint| target.is_this_node(&listeners, &hostname, is_local_address);
        for (index, server) in servers.iter().enumerate() {
            if endpoint(*mode, server).is_some_and(&this_node) {
                return Err(invalid(format!(
                    "upstream server {} is this node's own DNS listener or a loopback address, \
                     so its queries would come back to Warden",
                    index + 1
                )));
            }
        }
        // The loader refuses `[upstream]` in two files, so one holds it.
        let path = workspace
            .docs
            .iter()
            .find(|(_, (_, doc))| doc.get("upstream").is_some())
            .map_or_else(
                || workspace.master().to_path_buf(),
                |(path, _)| path.clone(),
            );
        let upstream = doc_mut(workspace, &path)
            .as_table_mut()
            .map(|doc| {
                doc.entry("upstream")
                    .or_insert(Value::Table(toml::Table::new()))
            })
            .and_then(Value::as_table_mut)
            .ok_or_else(|| Error::new(ErrorCode::ValidationFailed, "[upstream] is not a table"))?;
        // A key at its value stays as written, absent included, so the same
        // mode and servers again change nothing.
        let servers = servers
            .iter()
            .map(|server| Value::String(written(*mode, server).into_owned()))
            .collect();
        let servers = Value::Array(servers);
        let mode = mode.to_string();
        let mode_now = upstream
            .get("mode")
            .and_then(Value::as_str)
            .map_or_else(|| UpstreamMode::default().to_string(), str::to_owned);
        if mode_now != mode {
            upstream.insert("mode".into(), Value::String(mode));
        }
        if upstream.get("servers") != Some(&servers) {
            upstream.insert("servers".into(), servers);
        }
        Ok(())
    }

    /// The mode and the servers `before` holds, as the operator reads them
    /// next to the change. Never part of an agent's answer.
    pub(crate) fn was(before: &ConfigV5) -> Option<String> {
        let upstream = &before.upstream;
        Some(format!(
            "mode {}, servers {}",
            upstream.mode,
            upstream.servers.join(", ")
        ))
    }
}

/// `server` as the config holds it and the operator reads it: a DoH URL in
/// its parsed form, with an ASCII (`xn--`) host and a percent-encoded path
/// and query.
fn written(mode: UpstreamMode, server: &str) -> Cow<'_, str> {
    match Url::parse(server) {
        Ok(url) if mode == UpstreamMode::Doh => Cow::Owned(url.into()),
        _ => Cow::Borrowed(server),
    }
}

/// What a server of `mode` is, for a refusal.
fn shape(mode: UpstreamMode) -> &'static str {
    match mode {
        UpstreamMode::Plain => "an IP address and a port",
        UpstreamMode::Doh => "an https:// URL with a host",
        UpstreamMode::Dot | UpstreamMode::Doq => "a host name or an IP address, and a port",
    }
}

/// Where a server sends its queries.
enum Endpoint {
    Address(IpAddr, u16),
    /// A host name in lowercase.
    Name(String),
}

/// The endpoint of `server`, a server in the shape of `mode`, or None when
/// it names none Warden can judge.
fn endpoint(mode: UpstreamMode, server: &str) -> Option<Endpoint> {
    if mode == UpstreamMode::Doh {
        let url = Url::parse(server).ok()?;
        let port = url.port_or_known_default()?;
        return match url_host_ip(&url) {
            Some(ip) => Some(Endpoint::Address(ip, port)),
            None => url.domain().map(|name| Endpoint::Name(name.to_owned())),
        };
    }
    if let Ok(address) = server.parse::<SocketAddr>() {
        return Some(Endpoint::Address(address.ip(), address.port()));
    }
    let (host, port) = server.rsplit_once(':')?;
    let port = port.parse().ok()?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(Endpoint::Address(ip, port));
    }
    let name = host.to_ascii_lowercase();
    // The system resolver reads a name such as `127.1` or `0x7f000001` as
    // an IPv4 address, and no top-level domain is a number.
    let top = name.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    let (digits, radix) = top.strip_prefix("0x").map_or((top, 10), |hex| (hex, 16));
    if !top.is_empty() && digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    Some(Endpoint::Name(name))
}

impl Endpoint {
    /// Whether queries sent here reach this node: a loopback or unspecified
    /// address, a name the system may resolve to this node, or an address
    /// and port a listener of `listeners` answers on. `local` says whether
    /// this node holds an address.
    fn is_this_node(
        &self,
        listeners: &[SocketAddr],
        hostname: &str,
        local: fn(IpAddr) -> bool,
    ) -> bool {
        match self {
            Self::Address(ip, port) => {
                let ip = ip.to_canonical();
                ip.is_loopback()
                    || ip.is_unspecified()
                    || listeners.iter().any(|listener| {
                        let bound = listener.ip().to_canonical();
                        // `0.0.0.0` takes IPv4 only; `[::]` takes both families.
                        let wildcard = bound.is_unspecified() && (bound.is_ipv6() || ip.is_ipv4());
                        listener.port() == *port && (bound == ip || (wildcard && local(ip)))
                    })
            }
            Self::Name(name) => {
                let name = name.trim_end_matches('.');
                // `/etc/hosts` maps `localhost`, `ip6-localhost` and the
                // like, all single labels, and the names under these
                // domains to loopback, and the node's own name to itself.
                !name.contains('.')
                    || [
                        ".localhost",
                        ".localdomain",
                        ".localdomain4",
                        ".localdomain6",
                    ]
                    .iter()
                    .any(|domain| name.ends_with(domain))
                    || name.eq_ignore_ascii_case(hostname.trim_end_matches('.'))
            }
        }
    }

    /// A link-local or site-local IPv6 address names a host only together
    /// with an interface, which the self check cannot follow.
    fn is_link_local(&self) -> bool {
        let Self::Address(IpAddr::V6(ip), _) = self else {
            return false;
        };
        let [first, ..] = ip.segments();
        matches!(first & 0xffc0, 0xfe80 | 0xfec0)
    }
}

/// The `[server].listen` addresses of the tree. With none, the node listens
/// on loopback, which [`Endpoint::is_this_node`] refuses anyway.
fn listeners(workspace: &Workspace) -> Vec<SocketAddr> {
    // shortcut: reads only the files, so a `warden start --listen` override
    // is not seen; the shipped unit passes no --listen, so read the running
    // daemon's listener if one ever does.
    let listen = |doc: &Value| doc.get("server")?.get("listen")?.as_str()?.parse().ok();
    workspace
        .docs
        .values()
        .filter_map(|(_, doc)| listen(doc))
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::settings::UpstreamConfig;
    use crate::operator_rules::{
        Actor, OperatorRulesService, PageRequest, PersistenceState, TransportLimits,
    };
    use crate::policy_write::entities::setting_warnings;
    use crate::policy_write::{restore, PlanView, PolicyOp, PolicyPlan, PolicyRequest, Tier};

    const CONFIG: &str = "schema_version = 5\n\
                          [upstream]\nservers = [\"192.0.2.1:53\"]\ntimeout_ms = 1500\n\
                          [upstream.fallback]\nmode = \"plain\"\nservers = [\"198.51.100.1:53\"]\n\
                          [upstream.dot]\npool_size = 3\n\
                          [upstream.ecs]\nenabled = true\n\
                          [server]\ndefault_profile = \"household\"\n\
                          [profiles.household]\ndisplay_name = \"Household\"\nlists = {}\n";

    fn fixture(config: &str) -> (tempfile::TempDir, OperatorRulesService) {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("config.toml"), config).unwrap();
        let service = OperatorRulesService::new(temp.path().join("config.toml"));
        (temp, service)
    }

    fn set(mode: UpstreamMode, servers: &[&str]) -> PolicyOp {
        PolicyOp::Upstream(UpstreamOp::Set {
            mode,
            servers: servers.iter().map(|server| (*server).to_owned()).collect(),
        })
    }

    fn tier_one(_: &PlanView<'_>) -> Tier {
        Tier::One
    }

    fn build(service: &OperatorRulesService, op: PolicyOp) -> Result<PolicyPlan, Error> {
        let revision = service
            .read(PageRequest::default(), TransportLimits::REST)
            .unwrap()
            .config_revision;
        let request = PolicyRequest {
            request_id: "plan".into(),
            expected_config_revision: revision,
            operations: vec![op],
        };
        PolicyPlan::build(service, &request, TransportLimits::REST, &tier_one)
    }

    fn agent() -> Actor {
        Actor {
            identity: "mcp:cred-1".into(),
            origin: "mcp".into(),
        }
    }

    fn apply(service: &OperatorRulesService, op: PolicyOp) {
        let plan = build(service, op).unwrap();
        let receipt =
            crate::policy_write::apply(service, &agent(), &plan, TransportLimits::REST, |_| {})
                .unwrap();
        assert_eq!(receipt.persistence, PersistenceState::Committed);
    }

    /// The `[upstream]` table of the file at `path`.
    fn upstream_of(path: &Path) -> UpstreamConfig {
        let doc: toml::Table = std::fs::read_to_string(path).unwrap().parse().unwrap();
        doc["upstream"].clone().try_into().unwrap()
    }

    #[test]
    fn stage_sets_mode_and_servers_and_keeps_every_other_upstream_key() {
        let (temp, service) = fixture(CONFIG);
        let master = temp.path().join("config.toml");
        let before = upstream_of(&master);
        let servers = ["resolver.example:853", "198.51.100.53:853"];
        apply(&service, set(UpstreamMode::Dot, &servers));
        let after = upstream_of(&master);
        assert_eq!(after.mode, UpstreamMode::Dot);
        assert_eq!(after.servers, servers);
        assert_eq!(after.timeout_ms, 1500);
        assert_eq!(after.fallback, before.fallback);
        assert_eq!(after.dot.pool_size, 3);
        assert_eq!(after.ecs, before.ecs);
        assert!(after.ecs.enabled);

        let again = build(&service, set(UpstreamMode::Dot, &servers)).unwrap();
        assert!(!again.rules().changed);
        // Plain is the mode of a table with none, so it is not written.
        let (_temp, service) = fixture(CONFIG);
        let same = build(&service, set(UpstreamMode::Plain, &["192.0.2.1:53"])).unwrap();
        assert!(!same.rules().changed);
    }

    /// The engine restore of the point puts the mode and the servers back,
    /// with every byte of the file.
    #[test]
    fn a_restore_of_a_set_puts_the_mode_and_servers_back() {
        let (temp, service) = fixture(CONFIG);
        let master = temp.path().join("config.toml");
        let bytes = std::fs::read(&master).unwrap();
        apply(
            &service,
            set(UpstreamMode::Doh, &["https://resolver.example/dns-query"]),
        );
        assert_eq!(upstream_of(&master).mode, UpstreamMode::Doh);
        let request = restore::RestoreRequest {
            request_id: "restore-plan".into(),
            point: restore::RestorePoint {
                actor: agent().identity,
                request_id: "plan".into(),
            },
        };
        let plan = restore::RestorePlan::build(&service, &agent(), &request, &tier_one).unwrap();
        assert!(plan.byte_exact());
        restore::apply(&service, &agent(), &plan, |_| {}).unwrap();
        let upstream = upstream_of(&master);
        assert_eq!(upstream.mode, UpstreamMode::Plain);
        assert_eq!(upstream.servers, ["192.0.2.1:53"]);
        assert_eq!(std::fs::read(&master).unwrap(), bytes);
    }

    #[test]
    fn stage_writes_the_file_that_holds_upstream() {
        let (temp, service) = fixture(
            "schema_version = 5\nincludes = [\"conf.d/*.toml\"]\n\
             [server]\ndefault_profile = \"household\"\n\
             [profiles.household]\ndisplay_name = \"Household\"\nlists = {}\n",
        );
        let include = temp.path().join("conf.d/upstream.toml");
        std::fs::create_dir_all(include.parent().unwrap()).unwrap();
        std::fs::write(&include, "[upstream]\nservers = [\"192.0.2.1:53\"]\n").unwrap();
        let master = temp.path().join("config.toml");
        let master_bytes = std::fs::read(&master).unwrap();
        apply(&service, set(UpstreamMode::Plain, &["198.51.100.53:53"]));
        assert_eq!(upstream_of(&include).servers, ["198.51.100.53:53"]);
        assert_eq!(std::fs::read(&master).unwrap(), master_bytes);
    }

    const DOH_USERINFO: &str = "server 1: a DoH server URL holds no user name or password";
    const LINK_LOCAL: &str = "server 1 is link-local: a link-local upstream needs the operator";
    const THIS_NODE: &str = "upstream server 2 is this node's own DNS listener";

    /// The listener and the reach of `CONFIG` with `[server] listen` set.
    fn listening_on(listen: &str) -> String {
        CONFIG.replace(
            "[server]\n",
            &format!("[server]\nlisten = \"{listen}\"\nallow_from = [\"192.0.2.0/24\"]\n"),
        )
    }

    #[test]
    fn validate_refuses_an_empty_list_a_bad_shape_a_duplicate_and_terminal_text() {
        use UpstreamMode::{Doh, Doq, Dot, Plain};
        let cases: &[(UpstreamMode, &[&str], &str)] = &[
            (Plain, &[], "at least one server"),
            (
                Plain,
                &["resolver.example:53"],
                "server 1 is not a valid plain server",
            ),
            (
                Plain,
                &["192.0.2.1"],
                "server 1 is not a valid plain server",
            ),
            (
                Doh,
                &["http://resolver.example/dns-query"],
                "not a valid doh server",
            ),
            (Doh, &["https://"], "not a valid doh server"),
            (
                Dot,
                &["192.0.2.1:853", "resolver.example"],
                "server 2 is not a valid dot",
            ),
            (Dot, &["127.1:853"], "not a valid dot server"),
            (Doq, &["0x7f000001:853"], "not a valid doq server"),
            (
                Plain,
                &["192.0.2.1:53", "192.0.2.1:53"],
                "server 2 repeats an earlier one",
            ),
            (
                Doh,
                &[
                    "https://RESOLVER.example/dns-query",
                    "https://resolver.example/dns-query",
                ],
                "server 2 repeats an earlier one",
            ),
            (
                Plain,
                &["192.0.2.1:53\u{1b}[2J"],
                "server 1 must be non-empty text",
            ),
            (
                Dot,
                &["r\u{435}solver.example:853"],
                "server 1 has a name that is not ASCII",
            ),
            (
                Doq,
                &["r\u{435}solver.example:853"],
                "write the name in its xn-- form",
            ),
            (
                Doh,
                &["https://resolver.example@other.example/dns-query"],
                DOH_USERINFO,
            ),
            (
                Doh,
                &["https://agent:secret@resolver.example/dns-query"],
                DOH_USERINFO,
            ),
            (
                Doh,
                &["https://:secret@resolver.example/dns-query"],
                DOH_USERINFO,
            ),
            (Plain, &["[fe80::1%1]:53"], LINK_LOCAL),
            (Plain, &["[fec0::53]:53"], LINK_LOCAL),
            (Dot, &["[febf::53]:853"], LINK_LOCAL),
            (Doh, &["https://[fe80::1]/dns-query"], LINK_LOCAL),
        ];
        for &(mode, servers, want) in cases {
            let PolicyOp::Upstream(op) = set(mode, servers) else {
                unreachable!()
            };
            let error = op.validate().unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidRequest, "{servers:?}");
            assert!(error.message.contains(want), "{servers:?}: {error:?}");
            assert!(!error.message.contains("warden init"), "{error:?}");
            // The doh hint itself names `https://`.
            for server in servers.iter().filter(|server| server.len() > 8) {
                assert!(!error.message.contains(server), "{error:?}");
            }
        }
        let valid: [(UpstreamMode, &[&str]); 5] = [
            (Plain, &["192.0.2.1:53", "[2001:db8::1]:53"]),
            (Plain, &["[2001:db8::53]:53", "[fe00::53]:53"]),
            (Doh, &["https://resolver.example/dns-query"]),
            (Dot, &["resolver.example:853", "2001:db8::1:853"]),
            (Doq, &["resolver.example:853"]),
        ];
        for (mode, servers) in valid {
            let PolicyOp::Upstream(op) = set(mode, servers) else {
                unreachable!()
            };
            assert!(op.validate().is_ok(), "{servers:?}");
        }
    }

    /// A DoH URL is written and shown in its parsed form: a look-alike
    /// letter becomes its `xn--` label, and a space its escape.
    #[test]
    fn a_doh_url_is_written_and_shown_with_an_ascii_host() {
        let (temp, service) = fixture(CONFIG);
        let master = temp.path().join("config.toml");
        let raw = "https://r\u{435}solver.example/dns query";
        let parsed = "https://xn--rsolver-7gg.example/dns%20query";
        let op = set(UpstreamMode::Doh, &[raw]);
        assert_eq!(
            op.short_line(),
            format!("upstream: set mode doh, servers {parsed}")
        );
        apply(&service, op);
        assert_eq!(upstream_of(&master).servers, [parsed]);
        let again = build(&service, set(UpstreamMode::Doh, &[raw])).unwrap();
        assert!(!again.rules().changed);
    }

    /// A loopback or unspecified address, a name the system may resolve to
    /// this node and this node's own listener are refused in every mode;
    /// the listener's address at another port, and an address the node does
    /// not hold, are not.
    #[test]
    fn a_server_that_is_this_node_or_loopback_is_refused() {
        use UpstreamMode::{Doh, Dot, Plain};
        let (_temp, service) = fixture(&listening_on("192.0.2.53:53"));
        let host = hostname_suggestion();
        let mut cases: Vec<(UpstreamMode, String)> = [
            (Plain, "127.0.0.1:53"),
            (Plain, "127.0.0.2:5353"),
            (Plain, "[::1]:53"),
            (Plain, "[::ffff:127.0.0.1]:53"),
            (Plain, "0.0.0.0:53"),
            (Plain, "[::]:53"),
            (Plain, "192.0.2.53:53"),
            (Dot, "localhost:853"),
            (Dot, "Resolver.LOCALHOST:853"),
            (Dot, "ip6-localhost:853"),
            (Dot, "ip6-loopback:853"),
            (Dot, "localhost4:853"),
            (Dot, "localhost6:853"),
            (Dot, "localhost.localdomain:853"),
            (Dot, "localhost6.localdomain6:853"),
            (Dot, "resolver:853"),
            (Dot, "::1:853"),
            (Dot, "192.0.2.53:53"),
            (Doh, "https://localhost/dns-query"),
            (Doh, "https://ip6-localhost/dns-query"),
            (Doh, "https://localhost.localdomain/dns-query"),
            (Doh, "https://resolver/dns-query"),
            (Doh, "https://127.0.0.1:8443/dns-query"),
            (Doh, "https://[::1]/dns-query"),
            (Doh, "https://0x7f.1/dns-query"),
            (Doh, "https://LOCALHOST./dns-query"),
        ]
        .map(|(mode, server)| (mode, server.to_owned()))
        .into();
        cases.push((Dot, format!("{host}:853")));
        cases.push((Doh, format!("https://{host}/dns-query")));
        for (mode, server) in cases {
            let first = match mode {
                Doh => "https://resolver.example/dns-query",
                _ => "198.51.100.53:853",
            };
            let error = build(&service, set(mode, &[first, server.as_str()])).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidRequest, "{server}");
            assert!(error.message.contains(THIS_NODE), "{server}: {error:?}");
        }
        for server in ["192.0.2.53:5353", "192.0.2.1:53"] {
            assert!(build(&service, set(Plain, &[server])).is_ok(), "{server}");
        }
        assert!(build(&service, set(Dot, &["resolver.example:853"])).is_ok());
        let (_temp, service) = fixture(&listening_on("0.0.0.0:53"));
        assert!(build(&service, set(Plain, &["192.0.2.1:53"])).is_ok());
    }

    /// A fully qualified hostname of this node is refused like a single
    /// label; another name under its domain is not.
    #[test]
    fn the_nodes_own_hostname_is_this_node() {
        let local: fn(IpAddr) -> bool = |_| false;
        let name = |name: &str| Endpoint::Name(name.into());
        assert!(name("node.example").is_this_node(&[], "Node.Example.", local));
        assert!(!name("other.example").is_this_node(&[], "node.example", local));
    }

    /// `0.0.0.0` answers IPv4 only, so a local IPv6 address on its port is
    /// another host's; `[::]` answers both families.
    #[test]
    fn a_wildcard_listener_matches_only_its_own_families() {
        let local: fn(IpAddr) -> bool = |_| true;
        let address = |text: &str| Endpoint::Address(text.parse().unwrap(), 53);
        let (v4, v6) = (address("192.0.2.53"), address("2001:db8::53"));
        let any_v4: [SocketAddr; 1] = ["0.0.0.0:53".parse().unwrap()];
        let any: [SocketAddr; 1] = ["[::]:53".parse().unwrap()];
        assert!(v4.is_this_node(&any_v4, "", local));
        assert!(!v6.is_this_node(&any_v4, "", local));
        assert!(v4.is_this_node(&any, "", local));
        assert!(v6.is_this_node(&any, "", local));
        let other_port = Endpoint::Address("2001:db8::53".parse().unwrap(), 5353);
        assert!(!other_port.is_this_node(&any, "", local));
        let not_local: fn(IpAddr) -> bool = |_| false;
        assert!(!v6.is_this_node(&any, "", not_local));
    }

    /// On a dual-stack listener, the self check cannot tell this node's
    /// link-local address from another host's, so every one is refused.
    #[test]
    fn a_link_local_server_is_refused_on_a_dual_stack_listener() {
        let (temp, service) = fixture(&listening_on("[::]:53"));
        let master = temp.path().join("config.toml");
        let bytes = std::fs::read(&master).unwrap();
        for server in ["[fe80::1%1]:53", "[fec0::53]:53"] {
            let error = build(&service, set(UpstreamMode::Plain, &[server])).unwrap_err();
            assert!(error.message.contains(LINK_LOCAL), "{server}: {error:?}");
        }
        assert_eq!(std::fs::read(&master).unwrap(), bytes);
        let servers = ["[2001:db8::53]:53"];
        assert!(build(&service, set(UpstreamMode::Plain, &servers)).is_ok());
    }

    /// The warning for the secondaries needs no doq build to be said.
    #[test]
    fn a_doq_set_warns_for_the_secondaries_only_on_a_primary() {
        let warned = |mode: UpstreamMode, primary: bool| {
            let ops = [set(mode, &["resolver.example:853"])];
            let warnings = setting_warnings(&ops, primary);
            let doq = "every secondary must be built with DNS-over-QUIC";
            warnings.iter().filter(|line| line.contains(doq)).count()
        };
        assert_eq!(warned(UpstreamMode::Doq, true), 1);
        assert_eq!(warned(UpstreamMode::Doq, false), 0);
        assert_eq!(warned(UpstreamMode::Dot, true), 0);
    }

    #[test]
    fn was_names_the_mode_and_servers_before() {
        let mut before = ConfigV5::default();
        before.upstream.servers = vec!["192.0.2.1:53".into(), "198.51.100.1:53".into()];
        assert_eq!(
            UpstreamOp::was(&before).as_deref(),
            Some("mode plain, servers 192.0.2.1:53, 198.51.100.1:53")
        );
    }

    /// The load validator refuses doq on a build without DNS-over-QUIC, so
    /// the plan is refused before anything is kept.
    #[cfg(not(feature = "doq"))]
    #[test]
    fn doq_is_refused_on_a_build_without_the_feature() {
        let (_temp, service) = fixture(CONFIG);
        let error = build(&service, set(UpstreamMode::Doq, &["resolver.example:853"])).unwrap_err();
        assert_eq!(error.code, ErrorCode::ValidationFailed, "{error:?}");
        let refusal = crate::config::schema::validator::UPSTREAM_DOQ_NOT_BUILT;
        assert!(error.message.contains(refusal), "{error:?}");
    }

    /// On a cluster primary, a doq set warns that every secondary needs
    /// DNS-over-QUIC; another mode, or a standalone node, does not.
    #[cfg(all(feature = "doq", feature = "cluster"))]
    #[test]
    fn a_doq_set_on_a_cluster_primary_warns_for_the_secondaries() {
        const LINE: &str = "every secondary must be built with DNS-over-QUIC";
        let primary = format!(
            "{CONFIG}[cluster]\nenabled = true\nrole = \"primary\"\n\
             token_hash = \"fixture-token\"\npeer = \"https://192.0.2.1\"\n"
        );
        let warned = |config: &str, mode: UpstreamMode| {
            let (_temp, service) = fixture(config);
            let plan = build(&service, set(mode, &["resolver.example:853"])).unwrap();
            let warnings = &plan.rules().warnings;
            warnings.iter().filter(|line| line.contains(LINE)).count()
        };
        assert_eq!(warned(&primary, UpstreamMode::Doq), 1);
        assert_eq!(warned(&primary, UpstreamMode::Dot), 0);
        assert_eq!(warned(CONFIG, UpstreamMode::Doq), 0);
    }
}

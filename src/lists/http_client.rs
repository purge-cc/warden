//! Hardened HTTP client for blocklist and catalog downloads.
//!
//! This module builds the `reqwest::Client` used to fetch external lists and
//! the catalog. It enforces a strict SSRF policy:
//!
//! - Only `https://` URLs are permitted. `http://`, `file://`, and every other
//!   scheme is refused both for the initial request and any redirect target.
//! - Literal IP addresses in the URL host (or redirect target) are rejected
//!   if they fall in loopback, private (RFC1918), CGNAT, link-local, ULA
//!   (`fc00::/7`), IPv6 link-local (`fe80::/10`), multicast, or unspecified
//!   ranges — any class an attacker could use to pivot a redirect into the
//!   local network.
//!   IPv6 forms that carry an IPv4 address (mapped, compatible, translated,
//!   NAT64, 6to4) are judged by that address. A redirect target is also
//!   refused in a reserved range that a DNS answer may still hold, such as
//!   198.18.0.0/15 (`is_reserved_literal`). An operator's own URL may name
//!   one.
//! - A fetch follows at most 2 redirects, so it makes at most 3 requests.
//! - A hostname a redirect names is checked after resolution, against the
//!   same ranges, by a resolver the client connects through.
//!
//! # What is trusted
//!
//! The name the operator configured is trusted: a redirect to that same host
//! is followed, and the DNS answer for it is not filtered. A list mirror on
//! the LAN is a normal setup, and its name resolves to a private address. The
//! operator chose that name, while a redirect target is chosen by the remote
//! server, so only the target is filtered.
//!
//! One client serves every source and `reqwest`'s resolver sees only a name,
//! not the hop it serves. So the redirect policy marks each target that is not
//! the first host, and the resolver filters marked names only. Its answer is
//! the list the connector dials, with no second lookup, so nothing can change
//! between the check and the connect. A pooled connection would carry a hop
//! past the resolver, so list clients keep none.
//!
//! **The limit is a proxy.** `reqwest` honours `ALL_PROXY` and `HTTPS_PROXY`.
//! The proxy then resolves the target and this resolver sees only the proxy's
//! own name, so a proxied fetch keeps the checks on URLs and redirects but has
//! no filter after resolution. Refusing cross-host redirects there would break
//! every list behind a redirect on a host whose only way out is that proxy.
//!
//! Body-size enforcement lives in `manager::read_bounded_body`, not here.
//!
//! # Timeouts: three limits, three different properties
//!
//! `reqwest`'s `ClientBuilder::timeout` is a deadline on the **whole
//! request, response body included** — not an idle timeout. Used alone on a
//! streaming download it silently becomes a size limit that scales with the
//! link: `max_downloadable = timeout × bandwidth`. A single 30s value here
//! meant a 31 MB ceiling on a 1 MB/s link, which is how four 100-180 MB
//! lists came to fail every refresh for days while the small ones passed.
//!
//! So a bulk download sets three, each expressing the property it can
//! actually express:
//!
//! | limit | property | constant |
//! |---|---|---|
//! | `connect_timeout` | the host is reachable | [`BULK_CONNECT_TIMEOUT`] |
//! | `read_timeout` | the peer is making progress | [`BULK_READ_TIMEOUT`] |
//! | `timeout` | an absolute wall-clock backstop | [`BULK_TOTAL_TIMEOUT`] |
//!
//! `read_timeout` is the one that matters: `reqwest` **resets it on every
//! body frame** (`async_impl::body::ReadTimeoutBody`), so a 180 MB transfer
//! that takes three minutes but keeps delivering never trips it, while a
//! peer that goes silent trips it in seconds.
//!
//! The total timeout stays anyway, and removing it is a security
//! regression: a peer that dribbles one byte just before each read window
//! expires resets the idle timer forever. `max_body_bytes` bounds bytes;
//! nothing else bounds wall-clock.

use std::collections::HashMap;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::{Action, Attempt, Policy};
use reqwest::Url;

/// Errors from pre-flight URL validation.
#[derive(Debug, thiserror::Error)]
pub enum UrlGuardError {
    #[error("URL scheme must be https://, got: {0}")]
    InvalidScheme(String),
    #[error("URL host is missing")]
    MissingHost,
    #[error("URL host {0} is a disallowed address (loopback/private/link-local/ULA)")]
    DisallowedHost(String),
    /// The URL carries embedded credentials
    /// (`user:pass@host`). Refused so the password never reaches a stored
    /// failure reason or log. `{0}` is the **redacted** URL (userinfo
    /// stripped) so the operator can still identify which source to fix.
    #[error("URL must not embed credentials (use auth_token_ref for authenticated lists): {0}")]
    ContainsUserinfo(String),
    #[error("URL parse error: {0}")]
    ParseError(String),
}

/// Return `url_str` with any userinfo
/// (`user:pass@`) stripped, so a credential embedded in a list URL never
/// reaches an operator-facing error string, status reason, or log.
///
/// Parses and clears the username/password when possible; falls back to a
/// best-effort manual strip of the `userinfo@` span in the authority for
/// a URL that does not parse. A URL with no userinfo is returned
/// unchanged (allocating only when a strip actually happens is not worth
/// the branch complexity here — this is an error/diagnostic path).
pub fn redact_userinfo(url_str: &str) -> String {
    if let Ok(mut url) = Url::parse(url_str) {
        if url.username().is_empty() && url.password().is_none() {
            return url_str.to_string();
        }
        // set_username / set_password only error for cannot-be-a-base URLs,
        // which never reach here (https is always a base). Ignore the Result.
        let _ = url.set_username("");
        let _ = url.set_password(None);
        return url.to_string();
    }
    // Unparseable: strip any `userinfo@` from the authority span manually.
    if let Some(scheme_end) = url_str.find("://") {
        let rest = &url_str[scheme_end + 3..];
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if let Some(at) = rest[..authority_end].rfind('@') {
            return format!(
                "{}://{}{}",
                &url_str[..scheme_end],
                &rest[at + 1..authority_end],
                &rest[authority_end..]
            );
        }
    }
    url_str.to_string()
}

/// Build a hardened `reqwest::Client` for blocklist and catalog downloads.
///
/// Use this for every HTTP call that fetches external blocklist data. For DoH
/// upstreams — where the operator deliberately configures the endpoint and may
/// legitimately point at a private resolver — use a separate, permissive
/// `reqwest::Client` built directly in `start.rs`.
pub fn build_list_client(timeout: Duration) -> anyhow::Result<reqwest::Client> {
    let client = base_builder().timeout(timeout).build()?;
    Ok(client)
}

/// The user agent, SSRF redirect policy and resolver every list-fetching
/// client must carry, in one place.
///
/// Both constructors go through this so the redirect policy cannot be
/// forgotten in one of them, and so the two cannot drift apart when a
/// future hardening step is added.
/// # Why there is no `.gzip(true)` here
///
/// There is deliberately nothing to add. `reqwest`'s decompression is a
/// **compile-time feature, not a runtime switch**: with the `gzip` feature
/// off, `ClientBuilder::gzip` does not even exist and no `Accept-Encoding`
/// is ever sent; with it on, `ClientConfig::accepts.gzip` defaults to `true`
/// (`reqwest-0.12` `async_impl/client.rs:127`). Enabling the feature in
/// `Cargo.toml` is the entire change — a `.gzip(true)` call here would be a
/// no-op that reads like the load-bearing line, sending the next person
/// looking for the switch to the wrong file.
///
/// The inverse is NOT a no-op and is worth knowing: `.no_gzip()` exists
/// regardless of the feature, so a client that must not advertise
/// compression has to say so explicitly.
fn base_builder() -> reqwest::ClientBuilder {
    let marks = Arc::new(RedirectMarks::default());
    reqwest::Client::builder()
        .user_agent("purge-warden/0.1")
        .redirect(list_redirect_policy(Arc::clone(&marks)))
        .dns_resolver(Arc::new(ListResolver { marks }))
        // An idle connection to a marked host would serve the hop unresolved.
        .pool_max_idle_per_host(0)
}

/// Absolute wall-clock ceiling on one bulk list download.
///
/// **Not a tuning knob** — it exists only to bound the slow-drip peer that
/// [`BULK_READ_TIMEOUT`] cannot catch (one byte emitted just before every
/// read window expires resets the idle timer forever). Set generously so it
/// never fires on an honest transfer.
///
/// 600s covers ~600 MB at 1 MB/s. The largest list on the public catalog is
/// ~180 MB **decompressed**, but the wire is what this constant bounds and
/// the client now negotiates gzip (`Cargo.toml`), which the origin already
/// served: ~3.3× measured across the published corpus, so ~55 MB and ~55s on
/// that link — an ~11× margin where the pre-compression arithmetic gave 3.4×.
///
/// The margin therefore GREW, and that is the whole reason this number did
/// not move: compression only ever removes wire bytes, so a ceiling that was
/// generous before is more generous now. A source that legitimately needs
/// more than ten minutes has outgrown this constant, and the fix is to raise
/// it here (or expose a config key at that point), not to widen it
/// pre-emptively.
///
/// Note which axis this bounds. Wall-clock and wire bytes are what shrank;
/// the **decompressed** size is unchanged, and that is the one
/// `max_body_bytes` guards — see `manager::read_bounded_body_bytes`.
pub const BULK_TOTAL_TIMEOUT: Duration = Duration::from_secs(600);

/// How long a bulk download may go without receiving a body frame.
///
/// `reqwest` resets this on every frame, so it measures **silence**, not
/// duration: a slow-but-progressing transfer of any size survives, a peer
/// that stops talking is dropped. This is the limit that actually protects
/// the refresh loop; the total timeout is the backstop behind it.
///
/// It also bounds the connect+headers phase as a single deadline (reqwest
/// checks it in `PendingRequest::poll` before the body exists), which is why
/// [`BULK_CONNECT_TIMEOUT`] is set as well — to fail a dead host faster, and
/// under the `is_connect()` label that carries the better diagnostics.
pub const BULK_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// TCP+TLS connect budget for a bulk list download.
pub const BULK_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Build the hardened client used to download whole blocklist bodies.
///
/// Use this for every fetch whose response is a full list (the daemon's
/// refresh loop and `warden lists refresh`). For small probes — catalog
/// JSON, URL validation, TUI previews — use [`build_list_client`] with a
/// tight timeout instead: those want to fail fast, and a body big enough to
/// need an idle timeout is not what they are fetching.
pub fn build_bulk_list_client() -> anyhow::Result<reqwest::Client> {
    build_bulk_list_client_with(BULK_TOTAL_TIMEOUT, BULK_READ_TIMEOUT, BULK_CONNECT_TIMEOUT)
}

/// [`build_bulk_list_client`] with the three limits supplied explicitly.
///
/// Exists so tests can exercise the real constructor at millisecond scale
/// instead of asserting against a hand-rolled client that would not prove
/// anything about the one production uses.
pub fn build_bulk_list_client_with(
    total: Duration,
    read: Duration,
    connect: Duration,
) -> anyhow::Result<reqwest::Client> {
    let client = base_builder()
        .timeout(total)
        .read_timeout(read)
        .connect_timeout(connect)
        .build()?;
    Ok(client)
}

/// The redirects a list download follows; the next one is refused.
const MAX_REDIRECTS: usize = 2;

/// Redirect policy for list downloads.
///
/// Rejects any redirect that would send the request to a non-HTTPS URL or to
/// a literal private/loopback/link-local/ULA IP, and marks every other host
/// but the first for [`ListResolver`]. `previous()` already holds the first
/// URL at the first check, so the cap below allows 2 redirects: 3 requests.
fn list_redirect_policy(marks: Arc<RedirectMarks>) -> Policy {
    Policy::custom(move |attempt: Attempt| -> Action {
        if attempt.previous().len() > MAX_REDIRECTS {
            let host = redirect_host(attempt.url());
            return attempt.error(RedirectRefused::TooMany { host });
        }
        if attempt.url().scheme() != "https" {
            let host = redirect_host(attempt.url());
            return attempt.error(RedirectRefused::NotHttps { host });
        }
        let first = attempt.previous().first().and_then(Url::host_str);
        match check_redirect_target(attempt.url(), first, &marks, Instant::now()) {
            Ok(()) => attempt.follow(),
            Err(refused) => attempt.error(refused),
        }
    })
}

/// The host a refusal names: the server chose the URL, so never the rest.
fn redirect_host(url: &Url) -> String {
    url.host_str().unwrap_or("a URL with no host").to_string()
}

/// Refuse a target that is a disallowed literal IP. Mark any other target
/// unless it is `first`, the host of the URL the operator configured.
///
/// `Url` lowercases a host, so another case is the same name. A trailing dot
/// is not, so it gets a mark of its own and the safe side.
fn check_redirect_target(
    target: &Url,
    first: Option<&str>,
    marks: &RedirectMarks,
    now: Instant,
) -> Result<(), RedirectRefused> {
    let host = target.host_str().unwrap_or_default();
    if url_host_ip(target).is_some_and(|ip| is_disallowed_ip(ip) || is_reserved_literal(ip)) {
        return Err(RedirectRefused::Local {
            host: host.to_string(),
        });
    }
    if first != Some(host) {
        marks.mark(host, now);
    }
    Ok(())
}

/// A redirect the guard refused.
///
/// The remote server chooses this text and it reaches the stored failure
/// reason and the journal, so it holds the host alone, never a URL. A name
/// that sinkholes to `0.0.0.0` lands in `Local` too, hence "local".
#[derive(Debug, thiserror::Error)]
pub(crate) enum RedirectRefused {
    #[error("redirect refused: {host} resolves only to private or local addresses")]
    Local { host: String },
    #[error("redirect refused: the redirect to {host} is not HTTPS")]
    NotHttps { host: String },
    #[error(
        "redirect refused: the redirect to {host} is over the limit of {}",
        MAX_REDIRECTS
    )]
    TooMany { host: String },
}

/// How long a host a redirect named stays filtered.
///
/// Well over the 30 s the bulk client allows for connect and headers. A mark
/// is not consumed, because a concurrent fetch of that name could use it up
/// first. So while it lives, a configured fetch of that name is filtered too:
/// a list server can fail every refresh of a LAN mirror while the redirecting
/// list stays configured, and the last good copy stays.
const REDIRECT_MARK_TTL: Duration = Duration::from_secs(120);

/// The hosts redirects named, each with the moment its mark lapses.
#[derive(Default)]
struct RedirectMarks(Mutex<HashMap<String, Instant>>);

impl RedirectMarks {
    fn mark(&self, host: &str, now: Instant) {
        let mut marks = self.0.lock().unwrap_or_else(|e| e.into_inner());
        marks.retain(|_, lapses| *lapses > now);
        marks.insert(host.to_string(), now + REDIRECT_MARK_TTL);
    }

    fn is_marked(&self, host: &str, now: Instant) -> bool {
        let marks = self.0.lock().unwrap_or_else(|e| e.into_inner());
        marks.get(host).is_some_and(|lapses| *lapses > now)
    }
}

/// The system resolver, less the disallowed addresses for a marked name.
struct ListResolver {
    marks: Arc<RedirectMarks>,
}

impl ListResolver {
    /// The host to filter `name` under, or `None` if it is not filtered.
    ///
    /// A mark holds the host as `Url` parsed it, but the connector gets the
    /// target as the server wrote it: `LOCALHOST` or `%6Cocalhost` for a mark
    /// on `localhost`. So `name` goes through `Url` before the lookup.
    fn filtered_host(&self, name: &str, now: Instant) -> Option<String> {
        let parsed = Url::parse(&format!("https://{name}/")).ok();
        match parsed.as_ref().and_then(Url::host_str) {
            Some(host) if self.marks.is_marked(host, now) => Some(host.to_string()),
            Some(_) => None,
            // No check could have marked this form, so nothing vouches for it.
            None => Some(name.to_string()),
        }
    }
}

impl Resolve for ListResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let filtered = self.filtered_host(name.as_str(), Instant::now());
        Box::pin(lookup(name, filtered))
    }
}

async fn lookup(
    name: Name,
    filtered: Option<String>,
) -> Result<Addrs, Box<dyn Error + Send + Sync>> {
    let answer = tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
    let addrs = match filtered {
        Some(host) => allowed_addrs(&host, answer)?,
        None => answer,
    };
    Ok(Box::new(addrs.into_iter()))
}

/// Drop the disallowed addresses from an answer. Nothing left is a refusal.
fn allowed_addrs(
    host: &str,
    mut addrs: Vec<SocketAddr>,
) -> Result<Vec<SocketAddr>, RedirectRefused> {
    addrs.retain(|addr| !is_disallowed_ip(addr.ip()));
    if addrs.is_empty() {
        return Err(RedirectRefused::Local {
            host: host.to_string(),
        });
    }
    Ok(addrs)
}

/// Validate a URL before an initial fetch.
///
/// The redirect policy handles downstream hops; this function handles the
/// first hop (which `reqwest` does not run through the redirect policy).
pub fn validate_list_url(url_str: &str) -> Result<(), UrlGuardError> {
    let url = Url::parse(url_str).map_err(|e| UrlGuardError::ParseError(e.to_string()))?;

    if url.scheme() != "https" {
        return Err(UrlGuardError::InvalidScheme(url.scheme().to_string()));
    }

    if url.host().is_none() {
        return Err(UrlGuardError::MissingHost);
    }

    // Refuse embedded credentials. The supported
    // path for an authenticated list is `auth_token_ref` (Bearer token from
    // secrets.toml), not a password baked into the URL where it would land
    // in stored failure reasons, IPC status, and logs.
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UrlGuardError::ContainsUserinfo(redact_userinfo(url_str)));
    }

    if let Some(ip) = url_host_ip(&url) {
        if is_disallowed_ip(ip) {
            // `host_str()` returns a bracketed form for IPv6, which is fine
            // for error messages — users see exactly what they typed.
            return Err(UrlGuardError::DisallowedHost(
                url.host_str().unwrap_or("?").to_string(),
            ));
        }
    }

    Ok(())
}

/// Extract a literal IP from the URL's host, if the host is an IP literal.
///
/// `Url::host_str()` returns IPv6 literals bracketed (`[::1]`), which
/// `IpAddr::from_str` refuses. Strip brackets first, then parse. Domain
/// hosts produce `None` because the parse fails on dots/letters.
pub(crate) fn url_host_ip(url: &Url) -> Option<IpAddr> {
    let raw = url.host_str()?;
    let trimmed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    trimmed.parse::<IpAddr>().ok()
}

/// True if the IP is in a range we refuse to connect to for list downloads.
fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    }
}

fn is_disallowed_ipv4(v4: Ipv4Addr) -> bool {
    if v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_unspecified()
    {
        return true;
    }
    let [a, b, _, _] = v4.octets();
    // CGNAT: 100.64.0.0/10 — 100.64.0.0 through 100.127.255.255
    if a == 100 && (64..=127).contains(&b) {
        return true;
    }
    // "this network": 0.0.0.0/8
    if a == 0 {
        return true;
    }
    false
}

fn is_disallowed_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() {
        return true;
    }
    let segs = v6.segments();
    // ULA: fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local: fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    embedded_ipv4(v6).is_some_and(is_disallowed_ipv4)
}

/// The IPv4 address an IPv6 form carries, judged in its place, so that
/// ::ffff:127.0.0.1 is refused just like 127.0.0.1.
fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    // IPv4-mapped IPv6 (::ffff:0:0/96) and IPv4-compatible (::/96).
    if let Some(v4) = v6.to_ipv4() {
        return Some(v4);
    }
    let segs = v6.segments();
    let o = v6.octets();
    // IPv4-translated (::ffff:0:0:0/96): the IPv4 address is the last 32 bits.
    if segs[..6] == [0, 0, 0, 0, 0xffff, 0] {
        return Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    // NAT64 (64:ff9b::/96): the IPv4 address is the last 32 bits.
    if segs[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    // 6to4 (2002::/16): the IPv4 address follows the prefix.
    if segs[0] == 0x2002 {
        return Some(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
    }
    None
}

/// True if the IP is in a reserved range refused in a literal host that the
/// operator did not write, a redirect target or a URL an agent names:
/// 192.0.0.0/24, 198.18.0.0/15 and 240.0.0.0/4, also in an IPv6 form, and
/// local-use NAT64 64:ff9b:1::/48, Teredo 2001::/32 and the deprecated
/// site-local fec0::/10. A DNS answer may hold one (some resolvers map names
/// into 198.18.0.0/15), so the filter on resolved hops keeps them.
pub(crate) fn is_reserved_literal(ip: IpAddr) -> bool {
    let reserved_v4 = |v4: Ipv4Addr| {
        let [a, b, c, _] = v4.octets();
        (a, b, c) == (192, 0, 0) || (a == 198 && (b & 0xfe) == 18) || a >= 240
    };
    match ip {
        IpAddr::V4(v4) => reserved_v4(v4),
        IpAddr::V6(v6) => {
            let [a, b, c, ..] = v6.segments();
            (a, b, c) == (0x64, 0xff9b, 1)
                || (a, b) == (0x2001, 0)
                || (a & 0xffc0) == 0xfec0
                || embedded_ipv4(v6).is_some_and(reserved_v4)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- is_disallowed_ip: IPv4 ---

    #[test]
    fn loopback_ipv4_rejected() {
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(
            127, 255, 255, 254
        ))));
    }

    #[test]
    fn rfc1918_rejected() {
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(
            172, 31, 255, 254
        ))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    }

    #[test]
    fn ipv4_link_local_rejected() {
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 1))));
    }

    #[test]
    fn ipv4_broadcast_and_multicast_rejected() {
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(
            255, 255, 255, 255
        ))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))));
    }

    #[test]
    fn ipv4_unspecified_rejected() {
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(0, 255, 1, 2))));
    }

    #[test]
    fn cgnat_rejected() {
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(
            100, 127, 255, 254
        ))));
    }

    #[test]
    fn cgnat_boundary_just_outside_allowed() {
        // 100.63.x.x and 100.128.x.x are not CGNAT — they're public.
        assert!(!is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(100, 63, 0, 1))));
        assert!(!is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1))));
    }

    #[test]
    fn public_ipv4_allowed() {
        assert!(!is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(!is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(
            185, 199, 108, 153
        ))));
    }

    // --- is_disallowed_ip: IPv6 ---

    #[test]
    fn loopback_ipv6_rejected() {
        assert!(is_disallowed_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn unspecified_ipv6_rejected() {
        assert!(is_disallowed_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    }

    #[test]
    fn link_local_ipv6_rejected() {
        assert!(is_disallowed_ip(IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0, 0, 0, 1
        ))));
        assert!(is_disallowed_ip(IpAddr::V6(Ipv6Addr::new(
            0xfebf, 0, 0, 0, 0, 0, 0, 1
        ))));
    }

    #[test]
    fn ula_rejected() {
        assert!(is_disallowed_ip(IpAddr::V6(Ipv6Addr::new(
            0xfc00, 0, 0, 0, 0, 0, 0, 1
        ))));
        assert!(is_disallowed_ip(IpAddr::V6(Ipv6Addr::new(
            0xfd00, 0, 0, 0, 0, 0, 0, 1
        ))));
    }

    #[test]
    fn multicast_ipv6_rejected() {
        assert!(is_disallowed_ip(IpAddr::V6(Ipv6Addr::new(
            0xff02, 0, 0, 0, 0, 0, 0, 1
        ))));
    }

    #[test]
    fn ipv4_mapped_loopback_rejected() {
        // ::ffff:127.0.0.1 must be rejected the same as 127.0.0.1.
        let ip = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001));
        assert!(is_disallowed_ip(ip));
    }

    #[test]
    fn ipv4_mapped_rfc1918_rejected() {
        // ::ffff:10.0.0.1
        let ip = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001));
        assert!(is_disallowed_ip(ip));
    }

    #[test]
    fn public_ipv6_allowed() {
        // Google public DNS over IPv6
        assert!(!is_disallowed_ip(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888
        ))));
    }

    // --- validate_list_url ---

    #[test]
    fn validates_https_public_url() {
        assert!(validate_list_url("https://lists.purge.cc/base_ads.txt").is_ok());
    }

    #[test]
    fn validates_https_public_ip_literal() {
        assert!(validate_list_url("https://1.1.1.1/list.txt").is_ok());
    }

    #[test]
    fn rejects_http_url() {
        assert!(matches!(
            validate_list_url("http://lists.purge.cc/base_ads.txt"),
            Err(UrlGuardError::InvalidScheme(_))
        ));
    }

    #[test]
    fn rejects_file_url() {
        assert!(matches!(
            validate_list_url("file:///etc/passwd"),
            Err(UrlGuardError::InvalidScheme(_))
        ));
    }

    #[test]
    fn rejects_ftp_url() {
        assert!(matches!(
            validate_list_url("ftp://lists.purge.cc/base_ads.txt"),
            Err(UrlGuardError::InvalidScheme(_))
        ));
    }

    #[test]
    fn rejects_loopback_literal_ipv4() {
        assert!(matches!(
            validate_list_url("https://127.0.0.1/list.txt"),
            Err(UrlGuardError::DisallowedHost(_))
        ));
    }

    #[test]
    fn rejects_rfc1918_literal() {
        assert!(matches!(
            validate_list_url("https://10.0.0.1/list.txt"),
            Err(UrlGuardError::DisallowedHost(_))
        ));
        assert!(matches!(
            validate_list_url("https://192.168.1.1/list.txt"),
            Err(UrlGuardError::DisallowedHost(_))
        ));
    }

    #[test]
    fn rejects_link_local_literal() {
        assert!(matches!(
            validate_list_url("https://169.254.254.1/list.txt"),
            Err(UrlGuardError::DisallowedHost(_))
        ));
    }

    #[test]
    fn rejects_ipv6_loopback_literal() {
        assert!(matches!(
            validate_list_url("https://[::1]/list.txt"),
            Err(UrlGuardError::DisallowedHost(_))
        ));
    }

    #[test]
    fn rejects_ula_literal() {
        assert!(matches!(
            validate_list_url("https://[fd00::1]/list.txt"),
            Err(UrlGuardError::DisallowedHost(_))
        ));
    }

    #[test]
    fn rejects_ipv6_link_local_literal() {
        assert!(matches!(
            validate_list_url("https://[fe80::1]/list.txt"),
            Err(UrlGuardError::DisallowedHost(_))
        ));
    }

    #[test]
    fn rejects_unparseable_url() {
        assert!(matches!(
            validate_list_url("not a url at all"),
            Err(UrlGuardError::ParseError(_))
        ));
    }

    #[test]
    fn build_list_client_succeeds() {
        let client = build_list_client(Duration::from_secs(10));
        assert!(client.is_ok());
    }

    /// The catalog URL is a constant, so no test can watch these two clients
    /// meet a redirect. This pin is what keeps them on the policy above.
    #[test]
    fn the_tui_fetches_its_catalog_through_the_hardened_client() {
        for source in [
            include_str!("../tui/mod.rs"),
            include_str!("../tui/tabs/lists.rs"),
        ] {
            assert!(!source.contains("reqwest::Client::builder()"));
            assert!(source.contains("http_client::build_list_client("));
        }
    }

    // ── IPv4 carried inside IPv6 ──────────────────────────────────────

    #[test]
    fn ipv6_forms_of_a_private_ipv4_are_refused() {
        for literal in [
            // IPv4-compatible
            "::7f00:1",
            "::a00:1",
            "::a9fe:a9fe",
            // NAT64
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "64:ff9b::c0a8:101",
            // 6to4
            "2002:7f00:1::",
            "2002:a00:1::",
            "2002:c0a8:101:1::1",
        ] {
            let parsed: Ipv6Addr = literal.parse().unwrap();
            assert!(is_disallowed_ipv6(parsed), "{literal}");
            let url = format!("https://[{literal}]/list.txt");
            assert!(
                matches!(
                    validate_list_url(&url),
                    Err(UrlGuardError::DisallowedHost(_))
                ),
                "{literal}"
            );
        }
    }

    #[test]
    fn ipv6_forms_of_a_public_ipv4_pass() {
        for literal in ["::c000:201", "64:ff9b::c000:201", "2002:c000:201::1"] {
            let parsed: Ipv6Addr = literal.parse().unwrap();
            assert!(!is_disallowed_ipv6(parsed), "{literal}");
        }
    }

    // ── redirect marks ────────────────────────────────────────────────

    /// Run one hop against fresh marks, as the redirect policy would.
    fn hop(first: &str, target: &str) -> (RedirectMarks, Result<(), RedirectRefused>) {
        let marks = RedirectMarks::default();
        let first = Url::parse(first).unwrap();
        let target = Url::parse(target).unwrap();
        let result = check_redirect_target(&target, first.host_str(), &marks, Instant::now());
        (marks, result)
    }

    fn marked(marks: &RedirectMarks) -> Vec<String> {
        let map = marks.0.lock().unwrap();
        let mut hosts: Vec<String> = map.keys().cloned().collect();
        hosts.sort();
        hosts
    }

    #[test]
    fn a_hop_to_the_first_host_leaves_no_mark() {
        let (marks, result) = hop("https://mirror.example/a", "https://mirror.example:8443/b");
        assert!(result.is_ok());
        assert!(marked(&marks).is_empty());
    }

    #[test]
    fn a_hop_to_another_host_is_marked() {
        let (marks, result) = hop("https://lists.example/a", "https://cdn.example/b?c=d");
        assert!(result.is_ok());
        assert_eq!(marked(&marks), ["cdn.example"]);
    }

    #[test]
    fn a_host_in_another_case_is_the_same_name() {
        let (marks, result) = hop("https://Mirror.Example/a", "https://MIRROR.example/b");
        assert!(result.is_ok());
        assert!(marked(&marks).is_empty());
    }

    #[test]
    fn a_host_with_a_trailing_dot_is_marked_under_that_name() {
        let (marks, result) = hop("https://mirror.example/a", "https://mirror.example./b");
        assert!(result.is_ok());
        assert_eq!(marked(&marks), ["mirror.example."]);

        let (marks, result) = hop("https://mirror.example./a", "https://mirror.example/b");
        assert!(result.is_ok());
        assert_eq!(marked(&marks), ["mirror.example"]);
    }

    #[test]
    fn a_literal_private_target_is_refused_even_as_the_first_host() {
        let (marks, result) = hop("https://[fd00::1]/a", "https://[fd00::1]/b");
        assert_eq!(
            result.unwrap_err().to_string(),
            "redirect refused: [fd00::1] resolves only to private or local addresses"
        );
        assert!(marked(&marks).is_empty());
    }

    #[test]
    fn a_mark_lapses_at_its_ttl_and_goes_at_the_next_insert() {
        let marks = RedirectMarks::default();
        let start = Instant::now();
        let lapse = start + REDIRECT_MARK_TTL;
        marks.mark("cdn.example", start);
        assert!(marks.is_marked("cdn.example", lapse - Duration::from_secs(1)));
        assert!(!marks.is_marked("cdn.example", lapse));
        assert!(!marks.is_marked("other.example", start));

        marks.mark("other.example", lapse);
        assert_eq!(marked(&marks), ["other.example"]);
    }

    #[test]
    fn a_mark_covers_every_form_the_connector_can_pass() {
        let marks = Arc::new(RedirectMarks::default());
        let now = Instant::now();
        marks.mark("localhost", now);
        let resolver = ListResolver { marks };
        for name in ["localhost", "LOCALHOST", "LocalHost", "%6Cocalhost"] {
            let host = resolver.filtered_host(name, now);
            assert_eq!(host.as_deref(), Some("localhost"), "{name}");
        }
        assert_eq!(resolver.filtered_host("other.example", now), None);
        // `Url` refuses it, so no check saw it, and it is filtered as it stands.
        let host = resolver.filtered_host("a%00b", now);
        assert_eq!(host.as_deref(), Some("a%00b"));
    }

    // ── filtered answers ──────────────────────────────────────────────

    #[test]
    fn a_mixed_answer_keeps_only_the_allowed_addresses() {
        let answer: Vec<SocketAddr> = ["192.0.2.1:0", "10.0.0.1:0", "[::1]:0", "[2001:db8::1]:0"]
            .iter()
            .map(|addr| addr.parse().unwrap())
            .collect();
        let kept = allowed_addrs("cdn.example", answer).unwrap();
        assert_eq!(
            kept,
            [
                "192.0.2.1:0".parse::<SocketAddr>().unwrap(),
                "[2001:db8::1]:0".parse().unwrap()
            ]
        );
    }

    #[test]
    fn an_answer_with_nothing_allowed_is_refused_by_host() {
        for addr in ["10.0.0.1:0", "0.0.0.0:0", "[64:ff9b::7f00:1]:0"] {
            let refused = allowed_addrs("cdn.example", vec![addr.parse().unwrap()]).unwrap_err();
            assert_eq!(
                refused.to_string(),
                "redirect refused: cdn.example resolves only to private or local addresses"
            );
        }
    }

    // ── reserved ranges, refused in a redirect literal only ───────────

    /// `host`, as a URL writes it, is refused as a redirect target, while an
    /// operator's URL and an answer that hold `addr` keep it.
    fn refused_as_a_redirect_literal_only(host: &str, addr: &str) {
        let url = format!("https://{host}/list.txt");
        assert!(validate_list_url(&url).is_ok(), "{host}");
        let (marks, result) = hop("https://lists.example/a", &url);
        assert!(
            matches!(result, Err(RedirectRefused::Local { .. })),
            "{host}"
        );
        assert!(marked(&marks).is_empty(), "{host}");
        let answer: Vec<SocketAddr> = vec![addr.parse().unwrap()];
        assert!(is_reserved_literal(answer[0].ip()), "{host}");
        assert_eq!(
            allowed_addrs("cdn.example", answer.clone()).unwrap(),
            answer
        );
    }

    fn reserved(ip: &str) -> bool {
        is_reserved_literal(ip.parse().unwrap())
    }

    #[test]
    fn local_use_nat64_is_refused_as_a_redirect_literal() {
        refused_as_a_redirect_literal_only("[64:ff9b:1::a00:1]", "[64:ff9b:1::a00:1]:0");
    }

    #[test]
    fn teredo_is_refused_as_a_redirect_literal() {
        refused_as_a_redirect_literal_only("[2001::5ef5:79fd]", "[2001::5ef5:79fd]:0");
        assert!(!reserved("2001:db8::1"));
    }

    #[test]
    fn site_local_is_refused_as_a_redirect_literal() {
        refused_as_a_redirect_literal_only("[fec0::1]", "[fec0::1]:0");
        refused_as_a_redirect_literal_only("[feff::1]", "[feff::1]:0");
    }

    #[test]
    fn benchmarking_is_refused_as_a_redirect_literal() {
        refused_as_a_redirect_literal_only("198.18.0.1", "198.18.0.1:0");
        refused_as_a_redirect_literal_only("198.19.255.254", "198.19.255.254:0");
        refused_as_a_redirect_literal_only("[::ffff:198.18.0.1]", "[::ffff:198.18.0.1]:0");
        refused_as_a_redirect_literal_only("[::ffff:0:c612:1]", "[::ffff:0:c612:1]:0");
        assert!(!reserved("198.20.0.1"));
        assert!(!reserved("198.17.255.254"));
    }

    #[test]
    fn reserved_class_e_is_refused_as_a_redirect_literal() {
        refused_as_a_redirect_literal_only("240.0.0.1", "240.0.0.1:0");
        refused_as_a_redirect_literal_only("[64:ff9b::f000:1]", "[64:ff9b::f000:1]:0");
    }

    #[test]
    fn ietf_protocol_assignments_are_refused_as_a_redirect_literal() {
        refused_as_a_redirect_literal_only("192.0.0.1", "192.0.0.1:0");
        assert!(!reserved("192.0.1.1"));
    }

    /// An operator's existing `[ip_blocklists]` source or `[[blocklists]]`
    /// row at a reserved literal keeps loading.
    #[test]
    fn an_operator_url_at_a_reserved_literal_still_passes_the_guard() {
        for url in ["https://198.18.0.10/ips.txt", "https://[fec0::10]/ips.txt"] {
            assert!(validate_list_url(url).is_ok(), "{url}");
        }
    }

    #[test]
    fn an_ipv4_translated_address_is_judged_by_its_ipv4_address() {
        assert!(matches!(
            validate_list_url("https://[::ffff:0:7f00:1]/a.txt"),
            Err(UrlGuardError::DisallowedHost(_))
        ));
        assert!(validate_list_url("https://[::ffff:0:c000:20a]/a.txt").is_ok());
    }

    // ── redirects through the real client ─────────────────────────────
    //
    // The policy refuses a hop that is not HTTPS, so these need TLS. The
    // client is `base_builder()` with the mock's root. `lists.test` plays a
    // configured public host: its override skips the filter on purpose.

    /// Serve TLS on loopback for `lists.test` and `localhost`. `GET /go?TO`
    /// answers 302 to `TO`, anything else 200 `ok`. A connection stays open
    /// between requests, so a client that pools can reuse it.
    async fn spawn_tls_origin() -> (SocketAddr, reqwest::Certificate) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let names = vec!["lists.test".to_string(), "localhost".to_string()];
        let cert = rcgen::generate_simple_self_signed(names).unwrap();
        let root = reqwest::Certificate::from_pem(cert.cert.pem().as_bytes()).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut tls = BufReader::new(tls);
                    loop {
                        let mut request = String::new();
                        let mut line = String::from("start");
                        while line != "\r\n" {
                            line.clear();
                            match tls.read_line(&mut line).await {
                                Ok(n) if n > 0 => request.push_str(&line),
                                _ => return,
                            }
                        }
                        let path = request.split_whitespace().nth(1).unwrap_or("/");
                        let response = match path.split_once('?') {
                            Some((_, to)) => format!(
                                "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n"
                            ),
                            None => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string(),
                        };
                        if tls.get_mut().write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, root)
    }

    fn origin_client(addr: SocketAddr, root: &reqwest::Certificate) -> reqwest::Client {
        base_builder()
            .no_proxy()
            .add_root_certificate(root.clone())
            .resolve("lists.test", addr)
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap()
    }

    /// The body, or the reason the manager would store for the failure.
    async fn fetch(client: &reqwest::Client, url: &str) -> String {
        match client.get(url).send().await {
            Ok(response) => response.text().await.unwrap(),
            Err(e) => crate::lists::manager::classify_fetch_error(&e),
        }
    }

    const LOCALHOST_REFUSED: &str =
        "redirect refused: localhost resolves only to private or local addresses";

    #[tokio::test]
    async fn a_configured_name_on_a_private_address_keeps_working() {
        let (addr, root) = spawn_tls_origin().await;
        let client = origin_client(addr, &root);
        let port = addr.port();
        let url = format!("https://localhost:{port}/list.txt");
        assert_eq!(fetch(&client, &url).await, "ok");
    }

    #[tokio::test]
    async fn a_same_host_redirect_on_a_private_address_keeps_working() {
        let (addr, root) = spawn_tls_origin().await;
        let client = origin_client(addr, &root);
        let port = addr.port();
        for target in [
            format!("https://localhost:{port}/go?https://localhost:{port}/list.txt"),
            format!("https://localhost:{port}/go?https://LOCALHOST:{port}/list.txt"),
        ] {
            assert_eq!(fetch(&client, &target).await, "ok");
        }
    }

    #[tokio::test]
    async fn a_redirect_to_a_private_name_is_refused_by_host_alone() {
        let (addr, root) = spawn_tls_origin().await;
        let client = origin_client(addr, &root);
        let port = addr.port();
        let url = format!("https://lists.test:{port}/go?https://localhost:{port}/a/b?token=c");
        assert_eq!(fetch(&client, &url).await, LOCALHOST_REFUSED);

        // Fail closed: the same name is filtered for a direct fetch too,
        // for as long as the mark lives.
        let direct = format!("https://localhost:{port}/list.txt");
        assert_eq!(fetch(&client, &direct).await, LOCALHOST_REFUSED);
    }

    #[tokio::test]
    async fn the_mark_finds_the_name_the_resolver_sees() {
        let (addr, root) = spawn_tls_origin().await;
        let port = addr.port();
        let upper = format!("https://lists.test:{port}/go?https://LOCALHOST:{port}/list.txt");
        let client = origin_client(addr, &root);
        assert_eq!(fetch(&client, &upper).await, LOCALHOST_REFUSED);

        // A resolver may fail `localhost.` outright, so the pin is only that
        // the hop never arrives.
        for first in ["lists.test", "localhost"] {
            let dotted = format!("https://{first}:{port}/go?https://localhost.:{port}/list.txt");
            let client = origin_client(addr, &root);
            assert_ne!(fetch(&client, &dotted).await, "ok");
        }
    }

    #[tokio::test]
    async fn a_redirect_to_a_private_literal_names_the_host_alone() {
        let (addr, root) = spawn_tls_origin().await;
        let client = origin_client(addr, &root);
        let port = addr.port();
        let url = format!("https://lists.test:{port}/go?https://127.0.0.1:{port}/a?token=c");
        assert_eq!(
            fetch(&client, &url).await,
            "redirect refused: 127.0.0.1 resolves only to private or local addresses"
        );
    }

    #[tokio::test]
    async fn an_idle_connection_cannot_carry_a_marked_hop() {
        let (addr, root) = spawn_tls_origin().await;
        let client = origin_client(addr, &root);
        let port = addr.port();
        let direct = format!("https://localhost:{port}/list.txt");
        assert_eq!(fetch(&client, &direct).await, "ok");

        let url = format!("https://lists.test:{port}/go?{direct}");
        assert_eq!(fetch(&client, &url).await, LOCALHOST_REFUSED);
    }

    #[tokio::test]
    async fn a_fetch_follows_two_redirects_and_refuses_a_third() {
        let (addr, root) = spawn_tls_origin().await;
        let client = origin_client(addr, &root);
        let port = addr.port();
        let hop = format!("https://lists.test:{port}/go?");
        let end = format!("https://lists.test:{port}/list.txt");
        assert_eq!(fetch(&client, &format!("{hop}{hop}{end}")).await, "ok");
        let reason = fetch(&client, &format!("{hop}{hop}{hop}{end}")).await;
        assert_eq!(
            reason,
            "redirect refused: the redirect to lists.test is over the limit of 2"
        );
    }

    #[tokio::test]
    async fn a_redirect_to_plain_http_is_refused_by_host_alone() {
        let (addr, root) = spawn_tls_origin().await;
        let client = origin_client(addr, &root);
        let port = addr.port();
        let url = format!("https://lists.test:{port}/go?http://lists.test:{port}/a?token=c");
        assert_eq!(
            fetch(&client, &url).await,
            "redirect refused: the redirect to lists.test is not HTTPS"
        );
    }

    // ── bulk-download timeouts ────────────────────────────────────────
    //
    // These three pin the split documented at the top of this module. They
    // exist because the property under test is not observable on the client
    // — `reqwest` exposes no getter for its configured timeouts — so the
    // only honest assertion is behavioural, against a real socket.
    //
    // Verified by mutation, because a green test that cannot go red is
    // decoration:
    //
    // | removed from the builder | caught by |
    // |---|---|
    // | `.timeout(total)` | `total_timeout_still_bounds_a_peer_that_drips_forever` — hangs, killed at 120s |
    // | `.read_timeout(read)` | `bulk_client_aborts_when_the_stream_goes_idle` — fails at 30.0s with "the 30s total fired" |
    //
    // Note what that table also says: the completion test below survived
    // BOTH mutations. It pins the regression's shape, not the presence of
    // the read window — see its own doc comment.

    /// Serve a body in `chunk`-sized frames with `delay` before each one, to
    /// every connection. `chunks: None` dribbles forever with no
    /// `Content-Length`, which is the slow-drip peer the total timeout
    /// exists for.
    async fn spawn_dribbling_server(
        chunk: &'static str,
        chunks: Option<usize>,
        delay: Duration,
    ) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(p) => p,
                    Err(_) => return,
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let header = match chunks {
                        Some(n) => format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                            chunk.len() * n
                        ),
                        None => "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string(),
                    };
                    if stream.write_all(header.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut sent = 0usize;
                    while chunks.is_none_or(|n| sent < n) {
                        tokio::time::sleep(delay).await;
                        if stream.write_all(chunk.as_bytes()).await.is_err() {
                            return;
                        }
                        sent += 1;
                    }
                });
            }
        });
        addr
    }

    async fn fetch_all(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, reqwest::Error> {
        let resp = client.get(url).send().await?;
        Ok(resp.bytes().await?.to_vec())
    }

    /// The regression itself, as an A/B against the old semantics.
    ///
    /// One body, streamed steadily for ~2s in 200ms frames. A single total
    /// deadline the size of the read window (500ms) kills it — that is the
    /// bug: the deadline was acting as a size limit. The bulk client, whose
    /// 500ms budget is per-frame instead, completes it.
    ///
    /// **What this does NOT prove:** that `read_timeout` is set. The bulk
    /// half passes on a client with no read timeout at all, because its 20s
    /// total alone covers a 2s transfer — and it cannot be made to
    /// discriminate, since a total smaller than the transfer would fail
    /// every configuration. The read window's presence is pinned by
    /// [`bulk_client_aborts_when_the_stream_goes_idle`]; the two are only
    /// complete together.
    #[tokio::test]
    async fn bulk_client_completes_a_transfer_longer_than_its_read_window() {
        let addr = spawn_dribbling_server("0123456789", Some(10), Duration::from_millis(200)).await;
        let url = format!("http://{addr}/list.txt");

        let total_deadline = build_list_client(Duration::from_millis(500)).unwrap();
        let err = fetch_all(&total_deadline, &url)
            .await
            .expect_err("a 500ms TOTAL deadline must not survive a 2s transfer");
        assert!(err.is_timeout(), "expected a timeout, got: {err}");

        let bulk = build_bulk_list_client_with(
            Duration::from_secs(20),
            Duration::from_millis(500),
            Duration::from_secs(5),
        )
        .unwrap();
        let body = fetch_all(&bulk, &url)
            .await
            .expect("steady 200ms frames must survive a 500ms read window");
        assert_eq!(body.len(), 100, "short read: {} bytes", body.len());
    }

    /// The liveness half: silence longer than the read window aborts, and
    /// aborts on the read timeout rather than sitting on the total.
    #[tokio::test]
    async fn bulk_client_aborts_when_the_stream_goes_idle() {
        let addr = spawn_dribbling_server("x", Some(10), Duration::from_secs(3)).await;
        let url = format!("http://{addr}/list.txt");

        let bulk = build_bulk_list_client_with(
            Duration::from_secs(30),
            Duration::from_millis(200),
            Duration::from_secs(5),
        )
        .unwrap();
        let start = std::time::Instant::now();
        let err = fetch_all(&bulk, &url)
            .await
            .expect_err("a 3s gap must not survive a 200ms read window");
        let elapsed = start.elapsed();

        assert!(err.is_timeout(), "expected a timeout, got: {err}");
        assert!(
            elapsed < Duration::from_secs(3),
            "took {elapsed:?} — the 30s total fired, not the read timeout"
        );
    }

    /// The backstop, and the reason `.timeout()` must not be dropped in
    /// favour of `read_timeout` alone: a peer dripping inside every read
    /// window resets the idle timer forever. Delete the `.timeout()` line in
    /// `build_bulk_list_client_with` and this test hangs.
    #[tokio::test]
    async fn total_timeout_still_bounds_a_peer_that_drips_forever() {
        let addr = spawn_dribbling_server("x", None, Duration::from_millis(100)).await;
        let url = format!("http://{addr}/list.txt");

        let bulk = build_bulk_list_client_with(
            Duration::from_secs(1),
            Duration::from_secs(60),
            Duration::from_secs(5),
        )
        .unwrap();
        let start = std::time::Instant::now();
        // The outer timeout is the point: libtest has no per-test deadline,
        // so without it a regression that removes `.timeout(total)` would
        // WEDGE the suite instead of failing it — a hung CI job reads as
        // infrastructure trouble, not as a broken invariant.
        let err = tokio::time::timeout(Duration::from_secs(10), fetch_all(&bulk, &url))
            .await
            .expect("the total ceiling did not fire — `.timeout()` is gone from the builder")
            .expect_err("an endless drip must be cut by the total ceiling");
        let elapsed = start.elapsed();

        assert!(err.is_timeout(), "expected a timeout, got: {err}");
        assert!(
            elapsed < Duration::from_secs(10),
            "took {elapsed:?} — nothing bounded the drip"
        );
    }

    // ── userinfo refusal + redaction ──────────────────────────────

    #[test]
    fn rejects_url_with_embedded_credentials() {
        // Assembled from parts so the tree never contains a contiguous
        // `https://user:pass@host` that secret scanners treat as live.
        let user = "alice";
        let pass = "s3cr3t";
        let secret = format!("https://{user}:{pass}@lists.example.com/list.txt");
        let err = validate_list_url(&secret).unwrap_err();
        match &err {
            UrlGuardError::ContainsUserinfo(redacted) => {
                assert!(!redacted.contains(pass), "password must not appear");
                assert!(!redacted.contains(user), "username must not appear");
                assert!(redacted.contains("lists.example.com"));
            }
            other => panic!("expected ContainsUserinfo, got {other:?}"),
        }
        // The Display string (what gets stored/logged) is also clean.
        let shown = err.to_string();
        assert!(
            !shown.contains(pass),
            "Display leaked the password: {shown}"
        );
    }

    #[test]
    fn rejects_url_with_username_only() {
        assert!(matches!(
            validate_list_url("https://bob@lists.example.com/list.txt"),
            Err(UrlGuardError::ContainsUserinfo(_))
        ));
    }

    #[test]
    fn accepts_plain_https_url_without_userinfo() {
        assert!(validate_list_url("https://lists.purge.cc/ads.txt").is_ok());
    }

    #[test]
    fn redact_userinfo_strips_credentials() {
        let user = "alice";
        let pass = "s3cr3t";
        assert_eq!(
            redact_userinfo(&format!("https://{user}:{pass}@host.example/p?q=1")),
            "https://host.example/p?q=1"
        );
        // No userinfo → unchanged.
        assert_eq!(
            redact_userinfo("https://host.example/p"),
            "https://host.example/p"
        );
        // Unparseable but with an authority userinfo span → best-effort strip.
        let mangled = redact_userinfo("https://u:p@ho st.example/x");
        assert!(!mangled.contains("u:p@"), "got: {mangled}");
    }
}

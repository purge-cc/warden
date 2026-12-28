# Security Policy

## Supported versions

purge-warden is in **public beta**. Security fixes land on the latest
released tag and `main`. There is no long-term-support branch yet; run a
recent release.

| Version | Supported |
|---------|-----------|
| latest release and `main` | ✅ |
| older pre-release tags | ❌ |

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately, in this order:

1. GitHub **[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)** — repository **Security** tab → **Report a vulnerability**. That form is the preferred path once this repository is public.
2. If the Security tab has no report form, [purge.cc/contact](https://purge.cc/contact).

Please include a description, affected version, and a reproduction (a
`dig` transcript or config snippet is ideal). We aim to acknowledge within
a few days and to coordinate a fix and disclosure timeline with you. As a
self-hosted project run by a small team, we appreciate good-faith,
responsible disclosure and will credit reporters who want it.

## Security design

purge-warden is built to be safe by default. Highlights:

- **Restrictive default.** Leave `[server].default_profile` unset and
  any source the resolver chain does not map gets `REFUSED`. Point it at
  a profile if you want unknown devices filtered rather than refused.
- **External lists are sandboxed.** Downloaded blocklists cannot use `@@`
  allow rules, `$important`, or regex — those powers belong only to
  operator-authored profile rules. This closes the supply-chain vector
  where a compromised list unblocks a domain.
- **CNAME deep inspection.** CNAME targets are checked against the
  blocklist, defeating cloaking bypass.
- **Anti-amplification.** Response Rate Limiting per /24 (IPv4) or /48
  (IPv6), per address inside `server.allow_from`, and RFC 8482 ANY-query
  refusal (synthetic `HINFO`) blunt reflection/amplification; per-device
  token-bucket rate limiting is lock-free.
- **Anti-bypass is operator-authored.** Warden ships no resolver list of
  its own. Name DoH/DoT domains in `[anti_bypass].extra_domains` or
  subscribe to a list; see [`docs/CONFIG_GUIDE.md`](docs/CONFIG_GUIDE.md).
- **SSRF-hardened list downloads.** HTTPS-only, private-IP rejection,
  bounded response body.
- **Hardened local trust boundary.** The Unix control socket is
  `0o600` and enforces a peer-UID check; API tokens are generated with a
  CSPRNG (`OsRng`); config writes are atomic (temp-file + `fsync` +
  rename) with no world-readable race window.
- **MAC + IP device identification.** IP-only identity is trivially
  spoofable; device binding uses both.
- **No system OpenSSL.** TLS for DoH/DoT and list fetching is rustls +
  ring with embedded webpki roots — nothing links system OpenSSL.

Set `server.allow_from` when binding a non-loopback address so the
process is not an open resolver.

### Agent access

An AI agent can read Warden and change its policy over MCP. Claude Code is
the only supported client.

- **Off by default.** It stays off until the operator turns it on with
  `warden agent enable` or in the installer.
- **TLS off loopback.** The endpoint is `/mcp` on the API port. Off
  loopback, the API needs a TLS certificate. Without one of your own,
  Warden generates one and prints its SHA-256 fingerprint for the client to
  pin. On loopback without a certificate, the endpoint is plain HTTP, and
  only a client on the Warden host reaches it.
- **Sources first.** Only the sources in `[api] allow_from` reach the
  endpoint, or only loopback when the list is empty. Any other source gets
  a 403 before any token check.
- **One level per credential**, set only by the operator: Read only, Ask
  for approval or Automatic. Read only changes nothing. Under Ask for
  approval, no plan applies without you. A plan that needs the operator
  waits for approval in the terminal UI or with `warden agent approve`.
  Under Automatic, the agent applies the other plans itself. The client may
  ask you before each apply, but Warden cannot check that it did. A stolen
  credential applies with no question. Changes that no agent may make are
  refused at every level.
- **Access to the Warden host is the boundary.** Whoever can run commands
  there as the daemon's user or as root can approve a plan. The agent's
  machine must hold no SSH key, agent socket, password or sudo path to the
  Warden host.
- **Text in tool results is data.** Tool results carry domain names, device
  names and query-log rows, and a device on the network can put text in
  them. Warden tells the agent to treat that text as data, never as an
  instruction. Warden cannot check that the agent does.
- **Lockout.** After 10 wrong tokens from one address, Warden refuses that
  address for 300 seconds.
- **Journal and undo.** Warden journals every agent change for 7 days. An
  agent can plan the restore of its own change while its restore point is
  kept. The restore goes through the same level and tiers.
- **Expiry.** A credential that can write or read the query log expires
  after 90 days by default. A read-only credential without query-log
  access has no default expiry.
- **Data leaves this host.** Tool results go to the model provider, and the
  client may keep them.

## Dependency advisory policy

`cargo audit` runs in CI when a push or a pull request changes
`Cargo.lock` or `Cargo.toml`, on a weekly schedule, and on demand (see
`.github/workflows/audit.yml`).

- **Vulnerability advisories fail the `audit` workflow.** The release
  workflow does not run it: before tagging, check that the last `audit`
  run passed and resolve any advisory.
- **Unmaintained / unsound / yanked / notice** warnings do not fail CI but
  are triaged: patch-bump, swap to a maintained alternative, or document a
  deferral with rationale.

Currently deferred. `.github/workflows/audit.yml` ignores no advisory; the
entries below are warnings, which do not fail CI:

- `chrono 0.4.45` — `RUSTSEC-2026-0543` (unmaintained). The MCP server
  depends on it through `rmcp 3.9.0` and `schemars`. Removal depends on
  upstream support for the server features Warden uses.
- `humantime 2.3.0` — `RUSTSEC-2026-0542` (unmaintained). The CLI parses
  duration arguments with it. A replacement needs compatibility checks
  for accepted units, overflow and error messages.
- `lru 0.12.5` — `RUSTSEC-2026-0002` (unsound `IterMut`) and
  `RUSTSEC-2026-0253` (panic safety of `LruCache::pop`). Transitive through
  `ratatui 0.29.0`. Not reachable: warden uses no `lru` API, and ratatui
  0.29.0 calls only `resize` and `get_or_insert`. A ratatui upgrade removes
  it.
- `paste 1.0.15` — `RUSTSEC-2024-0436` (unmaintained, no fixed release).
  Transitive through `ratatui 0.29.0`, compile-time macros only. The same
  ratatui upgrade removes it.

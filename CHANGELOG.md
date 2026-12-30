# Changelog

The installable release is whatever [get.purge.cc](https://get.purge.cc)
prints at `/stable`. This tree's crate version is in `Cargo.toml`.

## [Unreleased]

- No user-visible changes recorded yet.

## [0.45.4](docs/releases/0.45.4.md)

- Reuse verified inputs on secondary nodes when only some lists change.
- Show replica coverage, contact and local fetch history separately in
  status output. Use the configured polling interval for peer freshness.

## [0.45.3](docs/releases/0.45.3.md)

- Reuse verified list data during mixed updates and share file blocks for
  replica objects on supported filesystems.
- Reduce writes for stable secondary peer state and expose per-component
  logical write counters in `warden status --json`.

## [0.45.2](docs/releases/0.45.2.md)

- Warden asks the allocator to release free memory after large filter
  list replacements and clears.
- The dashboard handles terminal control characters consistently.
  Updated terminal dependencies resolve the lru advisories.

## [0.45.1](docs/releases/0.45.1.md)

- A reload no longer sends local names upstream when they move between
  device names, profiles and global records.
- Warden resumes scheduled refreshes after a complete cached start, skips
  redundant disk writes and avoids repeated list builds on secondaries.
- `warden status` separates loaded sources from successful refreshes and
  counts retry history only for configured sources.
- Repeated upstream outage reports are grouped. Query counters still count
  every outcome.
- MCP refusals and the agent guide explain how to allow a domain for
  selected devices while keeping the default profile protected.
- Updated DNS, MCP, JSON, URL and UDP dependencies to address security
  advisories and refreshed the Public Suffix List used for agent plans.

## [0.45.0](docs/releases/0.45.0.md)

- Agent access: an AI agent manages Warden through MCP over HTTPS, within
  one level per credential (Read only, Ask for approval, Automatic) that
  only the operator sets. `warden agent enable` and an optional installer
  step turn it on; plans that wait are approved in the terminal UI or with
  `warden agent approve`. Claude Code connects with the `warden-mcp@purgecc`
  plugin or with `npx @purgecc/warden-mcp@0.1.0`; `warden agent enable`
  prints the firewalld commands for the agent port.
- Health: `warden status`, `/healthz` and a new metric give one level (ok,
  degraded, failing); `warden status` exits 7 when degraded.
- Start-up: Warden starts on the last config that worked when the config
  stops loading, and a primary keeps serving DNS when its API cannot start.
- DNS: a bound on queries in flight (`max_in_flight_queries`), bounded
  memory under an uncached flood, and failed lookups logged as `FAILED`.
- Policy writes: `warden config recover` for a refused interrupted change,
  a free-space reserve, and one damaged receipt no longer blocks writes.
- Audit log: more config writers recorded, rotation at 16 MiB, record
  size cap and terminal-safe text.
- Nodes: secondaries keep their last policy while the primary is not
  ready, start after about 15 seconds on a complete local copy, and stop
  re-reading their lists when idle; connection limits on the Nodes port.
- Installer: host checks before the bundle swap, checks on the
  `[server].listen` address, the IEEE vendor table, and exit 1 for a
  declined prompt.
- `warden config restore` lists what it changes and asks first.
- Terminal UI: Configuration › Agents, faster Custom Lists rules, and a
  device Save that sends only the changed fields.

## [0.44.5](docs/releases/0.44.5.md)

- Installer: makes its refusals before it turns off the systemd-resolved
  stub, adopts a configuration kept by `uninstall.sh`, waits up to 600
  seconds for the first list download and exits 3 instead of 5 when the
  download is still running.
- Uninstaller: `--restore-resolved` also points `/etc/resolv.conf` back
  at the stub, only once the stub listens again; `--purge` removes the
  daemon home, and a dry run reports nothing it did not do.
- The service unit sets `LimitNOFILE=65536`; the daemon asks for a 2 MiB
  UDP receive buffer; stop and restart finish within seconds during an
  upstream outage.
- A standalone host keeps serving DNS when the node corpus store cannot
  open; global `[local_dns]` changes apply on reload.
- Devices identified by MAC keep their profile at an address another
  device pins, and `mac_aliases` pass `enforce_device_mac`.
- Nodes: a primary whose API address arrives after the start no longer
  exits at boot; a list cache entry written before 0.41 is carried into
  the node workspace.
- Backup and restore find the configured `[backup] dir` when the
  configuration does not load; the scheduled backup skips such a
  configuration. The files of a dropped list stay on disk for 7 days.
- Terminal UI fixes in forms, footers and cards.
- rustls 0.23.46 for RUSTSEC-2026-0346 to RUSTSEC-2026-0349;
  rustls-webpki 0.103.16, webpki-roots 1.0.11 and tokio 1.51.6 for
  RUSTSEC-2026-0381, RUSTSEC-2026-0382 and RUSTSEC-2026-0386.

## [0.44.0](docs/releases/0.44.0.md)

- A fix for 0.42.0 and 0.43.0 hosts on btrfs and similar filesystems that
  stopped after a reboot, release bundles for x86_64 only, an upgrade that
  accepts 0.41 migration findings, upgrades a failed 0.42.0 or 0.43.0
  daemon and gives the steps for 0.41 cluster secondaries, start-up and
  reload that keep DNS serving through list, Nodes and certificate
  problems, restores that never change cluster membership, IDN names in
  `xn--` form, Nodes hardening, and fixes to the terminal UI and the CLI.

## [0.43.0](docs/releases/0.43.0.md)

- Query Log rules held and applied as one batch, fresh installs with the
  configuration under `/etc/purge-warden` and `warden config relocate` for
  existing hosts, an upgrade from 0.41.0 that migrates the configuration
  inside `install.sh --upgrade`, changes to rewrite and negative answers
  and to Nodes policy reloads, and fixes to backups and the TUI.

## [0.42.0](docs/releases/0.42.0.md)

- Warden Nodes policy and list synchronization (beta), a reworked
  Dashboard and Query Log, transactional operator rules with automatic
  configuration migration, and a round of TUI fixes.

## [0.41.0](docs/releases/0.41.0.md)

- Safer list refreshes, cache publication, recovery, and bounded-memory
  streaming.

## [0.40.1](docs/releases/0.40.1.md)

Current public source.

- The corpus ceiling now sits above the catalog it has to hold. A default
  install was landing at roughly 88% of its own limit and growing; crossing it
  froze the blocklists — they stopped updating — with nothing said. `warden
  status`, the API and the metrics now report a frozen corpus, and a source
  that outgrows its per-source cap freezes at its last good copy instead of
  disappearing from the corpus entirely
- An upgrade that takes its time is no longer reported as a failure. The
  installer waited 30s for the DNS listener, but the daemon binds only after
  loading the whole corpus, which is minutes on a large one. It now waits
  (`PURGE_LISTENER_TIMEOUT`, default 300s), tells you it is still starting, and
  fails fast if the service actually dies
- A failed lookup is no longer read as a successful one. The verification step
  merged `dig`'s stderr into its answer, so a connection timeout sat where an
  address belongs and passed a non-empty check
- The rollback copy taken before a config migration is visible again.
  `warden config restore --list` skipped it by name and could not read it
  either, so it reported no backups over a directory that held one. It is now
  listed, and a backup that cannot be read says so instead of being reported
  as absent

## [0.38.0] Single binary, one TOML config, systemd unit, TUI.
No Docker.

- Per-device profiles, schedules, and per-device exceptions
- Multi-format lists (domain-only, AdGuard `||domain^`, hosts)
- Encrypted upstreams: DNS-over-HTTPS and DNS-over-TLS. DNS-over-QUIC and
  DNSSEC validation are optional compile features (`--features doq`,
  `--features dnssec`) and are off in a default build
- CNAME inspection, response rate limiting, RFC 8482 ANY refusal,
  operator-authored anti-bypass, SSRF-hardened list downloads
- `warden dashboard` TUI, CLI, Unix-socket IPC, optional REST API
- Config is the source of truth; CLI mutations write TOML and reload

## [0.23.0-beta] — 2026-07-18

First GitHub beta of an earlier snapshot.

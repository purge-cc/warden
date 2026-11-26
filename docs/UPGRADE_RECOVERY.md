# Upgrade recovery

This reference covers `install.sh --upgrade`: how the upgrade transaction runs,
what its exit statuses mean, and how to recover by hand when it ends with
`RECOVERY REQUIRED` or is killed. Some installer and gate messages name the
section to read; after any other `RECOVERY REQUIRED`, start at
[End states after exit 75](#end-states-after-exit-75). To go back to a
release below 0.45.0, read [Going back below 0.45.0](#going-back-below-0450).

The file ships in the release bundle as `docs/UPGRADE_RECOVERY.md`, beside the
`scripts/` directory that holds `install.sh`. A bundle installed with `get.sh`
is unpacked to `/usr/local/lib/purge-warden` by default. A source checkout has
the file at the same relative path. Below, `<bundle>` is the directory that
holds the unpacked bundle, `<candidate-elf>` is the `warden` executable in it,
and `<master>` is the installed master configuration file.

## How the upgrade runs

The supported upgrade is `sudo ./scripts/install.sh --upgrade`, which hands the
cutover to
`scripts/upgrade_config_gate.sh --binary <candidate-elf> --config <master>`. The
candidate reads the installed tree and decides its schema before anything changes.
An unknown or unreadable schema is refused with nothing changed. The gate then
quiesces the daemon and backup service/timer, refuses while any process still
executes the old ELF, and preserves that ELF, its unit and the publication
store (see [Publication store snapshot](#publication-store-snapshot)). Next it runs the
forward steps for that schema and lints. It then installs one candidate
generation, starts it, proves listener/allow/block health, and only then
finalizes. Do not restart any old or new reader between migration phases.

The commands in this reference run `install.sh --upgrade` from a source tree
after `cargo build --release`. From an unpacked release bundle, add
`--binary ./warden`. `get.sh --upgrade` adds it for you.

| Installed schema | Forward steps | Finalize |
|------------------|---------------|----------|
| 3 | `migrate v3-to-v4` | `migrate v3-to-v4 --finalize` with the candidate running |
| 4 | `migrate v4-to-v5 --check` before quiescing, then `--plan`, then `--apply-plan` | stop the healthy candidate, `migrate v4-to-v5 --finalize`, start it again |
| 5 | none | none; health alone commits the swap |

For schema 4, the gate refuses before quiescing when `--check` fails or reports
`apply blocked: true`. [Migration findings](#migration-findings) shows how to
review those findings, accept the ones that allow it, and run the upgrade
again. The plan and the apply receipt are written to a new
root-only directory, `/var/tmp/purge-warden-v4-to-v5.XXXXXX`, whose path the gate
prints. `/var/tmp` survives a reboot, so the receipt is still there for a manual
rollback. `WARDEN_UPGRADE_WORK_ROOT` replaces `/var/tmp`; `TMPDIR` is ignored. Before
any change, the gate refuses a root that is not an absolute path of real directories,
each owned by root and, if group or others can write it, sticky. The directory is
removed only after a completed transaction. The
v4-to-v5 apply, rollback and finalize take the daemon's offline PID lease, so
the daemon is always stopped while they run.

The default health contract requires all three proofs against the daemon's
own listener: a responding listener, a positive IPv4 answer for `google.com`,
and a zero-address block answer for `doubleclick.net`. Sites using different probe
names, or a non-zero response with the default names, must set
`WARDEN_UPGRADE_BLOCK_RESPONSE` explicitly to `zero`, `nxdomain`, `refused`, or
`soa_nodata`; the gate does not infer policy from the installed configuration.
A fully restrictive profile may set
`WARDEN_UPGRADE_HEALTH_CONTRACT=block_all`. That explicit contract skips only
the positive allow proof and still requires both the listener and the exact
configured block response. Empty probe names and unknown contracts are refused
before maintenance begins.

Before maintenance begins, the gate asks the installed binary for
`[server].listen` (`warden --config CONFIG config show --section server`) and
prints the address and port it will probe. A wildcard address, `0.0.0.0` or
`[::]`, is probed at `127.0.0.1` on the listen port. If the value cannot be
read, the gate warns and probes `127.0.0.1` port 53. `WARDEN_UPGRADE_DNS_SERVER`
replaces the address only. The port comes from `listen`, or is 53 when `listen`
cannot be read. For example,
`sudo WARDEN_UPGRADE_DNS_SERVER=192.0.2.10 ./scripts/install.sh --upgrade`
probes `192.0.2.10` on the listen port. The fresh install's checks read
`listen` the same way; the variable does not apply to them.

Forward work, post-health finalization and, in a rollback, the copy of the
publication store back each have a finite 300-second window by default
(`WARDEN_UPGRADE_FORWARD_TIMEOUT_SECS`). Health has its own
300-second window (`WARDEN_UPGRADE_HEALTH_TIMEOUT_SECS`). Each recovery phase is
bounded independently by `WARDEN_UPGRADE_RECOVERY_TIMEOUT_SECS`, 15 seconds by
default, so a hung rollback cannot consume the opportunity to restore the exact
old ELF and unit from inode-verified backups. These values may be raised for a
known slow host, but must remain positive integers. A daemon that fails at boot
reads active for a moment after each start, and a daemon binds its DNS listener
only once its lists are loaded. So recovery reports the old daemon restored only
once it answers the listener probe and is still active, within the health
window (at least the recovery window).

## Refusals after the get.sh bundle swap

Before `get.sh` replaces the installed bundle in `/usr/local/lib/purge-warden`,
it runs the downloaded installer's host checks: the distro, DNS, `--upstream`,
disk space and an existing install, and on a fresh install the LAN, port 53 and
a kept config. A refusal there keeps the installed bundle. These refusals
still come after the swap:

- An answer that does not start with `y` at an installer prompt. The check
  never asks, because `get.sh` shows its output only when it refuses.
- Gate exit 2. The gate checks `dig`, its `WARDEN_UPGRADE_*` variables and its
  work root only once the upgrade runs. The check of an existing install finds
  `.s6-old` evidence at the default paths before the swap. The gate finds it
  after the swap only beside a path that `WARDEN_UPGRADE_BINARY_DEST` or
  `WARDEN_UPGRADE_UNIT_DEST` sets.
- Gate exit 3. The candidate cannot read the installed config, or
  `migrate v4-to-v5 --check` blocks apply (see
  [Migration findings](#migration-findings)).
- Gate exit 1 for an old daemon in a state the gate does not accept (see
  [Upgrading a failed daemon](#upgrading-a-failed-daemon)).

After each, the new bundle is on disk, and an installed daemon keeps running
the old version. Nothing else has changed, except on an upgrade of a host
without `dig`: before the gate, the installer installs `ca-certificates` and
`dnsutils` (Debian, Ubuntu) or `bind-utils` (Fedora, RHEL). Fix the cause, then
run the same one-liner again:

- fresh install: `curl -fsSL https://get.purge.cc | sudo sh`
- upgrade: `curl -fsSL https://get.purge.cc | sudo sh -s -- --upgrade`

## Migration findings

Schema 5 reads some schema-4 rules differently, for example wildcard, regex or
`$important` rules. The candidate reports each such case as a finding, and the
upgrade stops with nothing changed while any finding blocks apply. Run every
command below as root. `--check` takes the configuration read lock and changes
nothing.

1. List the findings:

   ```bash
   <candidate-elf> --config <master> migrate v4-to-v5 --check --json
   ```

   For each entry in `findings`, read `code`, `scope` (where it applies, for
   example `profile:default:admin:<rule id>`), `cause` and `allowed_remedies`,
   plus `witness`, `before` and `after` when present.
2. Accept only the findings whose `allowed_remedies` include
   `accept_v5_semantics`. A finding that allows only `defer`, such as
   `cluster_local_policy_conflict` or `target_budget_exceeded`, cannot be
   accepted and keeps the upgrade refused. For `cluster_local_policy_conflict`,
   see [Cluster secondaries](#cluster-secondaries).
3. Write a choices file with the `source_config_revision` of the same output and
   one entry for each accepted finding:

   ```json
   {"choices_version": 1, "planner_version": 1,
    "source_config_revision": "<source_config_revision from --check --json>",
    "finding_decisions": [{"finding_id": "<finding_id>", "decision": "accept_v5_semantics"}]}
   ```

   Store it owned by root and not group or world writable, for example
   `/root/choices.json`. Its directory and each parent must be a real directory
   owned by root and, if group or others can write it, sticky. The gate refuses
   any other file with nothing changed.
4. Run the upgrade again with the file:

   ```bash
   sudo WARDEN_UPGRADE_MIGRATION_CHOICES=/root/choices.json ./scripts/install.sh --upgrade
   ```

   With `get.sh`, put the same variable after `sudo`. Write it as
   `sudo VAR=value command`: `VAR=value sudo command` loses the variable.

`<candidate-elf> --config <master> migrate v4-to-v5 --check --choices /root/choices.json`
shows the result without upgrading: it prints `apply blocked: false` when the
file accepts every blocking finding. Any configuration change after the check
makes the file stale, and the check then fails with `StaleChoices`: list the
findings and write the file again.

## Cluster secondaries

A schema-4 (v0.41) cluster secondary cannot be upgraded in place: its check
reports `cluster_local_policy_conflict`, which allows only `defer`. Take it out
of the cluster first, upgrade both nodes, then join it again with an
invitation:

1. On the secondary, still on v0.41, run `warden cluster leave`. If it asks for
   a resolver, run `warden cluster leave --upstream <addr:port>`.
2. Upgrade the secondary as a standalone node.
3. Upgrade the primary.
4. On the primary, run
   `warden cluster create --migrate-legacy --san <primary address>`, then
   `warden cluster apply --preview-id <id>`, then restart it with
   `systemctl restart purge-warden`. `--san` is the address the secondary uses
   to reach the primary; without it the create is refused. The create turns
   the API on and keeps its listen address (`127.0.0.1:8053` unless
   `[api] listen` sets another). If the API is off or listens on loopback, add
   `--api-listen <addr:port>` with an address the secondary can reach;
   otherwise it is optional.
5. On the primary, run `warden cluster invite`.
6. On the secondary, run
   `warden cluster join --peer <primary https origin> --invitation-file <file>`,
   then `warden cluster apply --preview-id <id>`, then restart it with
   `systemctl restart purge-warden`.

`warden config restore` never changes cluster membership. It refuses an archive
taken with another membership than the node has now: as standalone, primary or
secondary when the node is something else now, or, for a member, with another
cluster ID, node ID, primary node ID, membership version, primary certificate
fingerprint or (on a secondary) primary address. On a secondary it also
refuses to replace the files the primary replicates. When the live master
does not parse, restore cannot read the node's membership: if the node's
cluster state shows it is a member, restore refuses every archive (run
`warden config lint` to see the error, fix it by hand, then restore); a
standalone node still restores a standalone archive. Every refusal leaves the
live configuration unchanged.

`warden cluster create`, `warden cluster join`, a primary recovery
(`warden node recover-primary`) and a secondary that follows its primary to a
new address or certificate each change the role or one of these fields, so
every archive taken before the change is refused afterwards: run
`warden config backup` once the change is applied. For example, after
`warden cluster create --migrate-legacy` the newest archive may be one taken
before the create or one taken after it. Pick the archive by its time:
`--latest` is refused when the newest archive predates the create.

To restore a backup on a secondary, take the node out of the cluster, restore
an archive taken while it was standalone (after it left, or before it joined),
and join again:

1. On the secondary, run `warden cluster leave`, then
   `warden cluster apply --preview-id <id>`, then restart it with
   `systemctl restart purge-warden`.
2. Restore an archive taken while the node was standalone:
   `warden config restore <archive>`. An archive taken while it was a member is
   refused.
3. On the primary, run `warden cluster revoke <node-id>`, then
   `warden cluster invite`. The primary still lists the node after it leaves
   and refuses its new join until it is revoked. `warden cluster status` shows
   the node ID: on the secondary as `node_id`, on the primary in `roster`.
4. On the secondary, run
   `warden cluster join --peer <primary https origin> --invitation-file <file>`,
   then `warden cluster apply --preview-id <id>`, then restart it.

## Upgrading a failed daemon

The gate needs the old daemon active, with one exception: for a schema-5 master
it also accepts a `purge-warden.service` that systemd reports as `failed`. This
recovers a host whose installed version no longer starts, such as a 0.42.0 or
0.43.0 host that refuses to start with `receipt identity mismatch` after a
reboot. The schema-5 swap changes no configuration, so the upgrade runs as
usual and the candidate's health proof decides the result. Schemas 3 and 4
still require an active daemon. If an earlier upgrade ended with
`RECOVERY REQUIRED`, follow [End states after exit 75](#end-states-after-exit-75)
first: a v4-to-v5 upgrade that exits 75 can leave a schema-5 master with the
schema-4 ELF, which fails after a reboot, and upgrading that host would leave
the v4-to-v5 receipt unfinalized.

If the upgrade fails after it stops the daemon, the gate restores the exact old
ELF and unit and the publication store, starts the old daemon once without
waiting for it, restarts the
backup timer if it was active, and exits non-zero with
`the exact old ELF and unit were restored`. An old version that cannot start
fails again within about 30 seconds, as it did before the upgrade, and DNS
stays down; after a transient failure it may run again instead. Nothing is
left to undo: the gate output and `journalctl -u purge-warden.service` show
why the upgrade failed.

Any other state is refused with nothing changed, and the message names the
state. `activating` means systemd is still retrying the start: wait until
`systemctl is-active purge-warden.service` prints `active` or `failed`, then run
the upgrade again. `inactive` means the daemon was stopped: start it, then run
the upgrade again; if it fails to start, the upgrade accepts it.

While the daemon is down, a host that resolves names through its own Warden
resolves nothing, so the bundle download and the installer's network check
fail. Give the host another resolver for the upgrade, for example a temporary
`nameserver` line in `/etc/resolv.conf`, and restore it afterwards.

## Going back below 0.45.0

To return to the release before 0.45.0, for example 0.44.5, clean up the
configuration first, then run the older installer in upgrade mode. Run every
command as root. Keep the 0.45.0 daemon up while you prepare. Below,
`<older warden>` is the `warden` executable of the release you go back to,
and `<master>` is the active configuration file, for example
`/etc/purge-warden/config.toml`.

1. If agent access is on, turn it off first with `warden agent disable`. It
   keeps the credentials and the certificate; step 3 removes the files. Before
   you go on, check that `warden status` shows agent access off. If the agent
   port is not shared with another listener, `ss -ltn` also shows that it no
   longer listens; a port shared with the REST API keeps listening.
2. Take a backup with `warden config backup` while 0.45.0 is still
   installed. It leaves out every name that starts with `.warden-agent-`.
   An older release does not know these names: with the configuration in
   `/var/lib/purge-warden` or in a directory of its own, its backup would
   archive them, the agent's private key included. Step 3 removes them before
   the older release runs.
3. Remove every name that starts with `.warden-agent-` from the configuration
   directory: `.warden-agent-tls/`, `.warden-agent-env-*`,
   `.warden-agent-state/` and `.warden-agent-restore.json`. Some may not
   exist. Before you remove them, look at the `tls_cert` and `tls_key` lines
   of `[api]`. When they point into `.warden-agent-tls/`, delete both lines.
   Exception: if the REST API stays on with a listen address that is not
   loopback, 0.44.5 needs both lines and refuses the configuration without
   them. Then copy `agent.crt` and `agent.key` out of `.warden-agent-tls/` to
   a directory of your own, keep the key readable only by the daemon user,
   and point the two lines at the copies. With the configuration in
   `/etc/purge-warden`, the `.warden-agent-` files are in
   `/var/lib/purge-warden` instead:

   ```bash
   rm -rf /var/lib/purge-warden/.warden-agent-*
   ```
4. Remove `[server] max_in_flight_queries` if it is set. 0.44.5 refuses a key
   it does not know in `[server]`: its `config lint` exits 2 and names the
   unknown field. The installer then stops at the upgrade gate with exit 3,
   nothing is changed, and the host keeps running 0.45.0. The gate's refusal
   suggests a schema 3 or 4 check; that does not apply here. Look at the
   `config lint` line above it, which names the key.
5. The other `[api]` keys that 0.45.0 adds (`mcp_enabled`, `allow_from` and
   `[[api.credentials]]`) are ignored by 0.44.5, and agents are refused.
   Removing them is optional tidiness; the rollback does not need it.
6. Check the configuration with the older binary, before you run the
   installer. Run it as the daemon user, which can read the configuration:

   ```bash
   sudo -u purge-warden <older warden> --config <master> config lint
   ```

   It must print `config is valid`. The installed binary is still 0.45.0, so
   use the `warden` executable of an unpacked bundle of the older release, in
   a directory the daemon user can read (not under `/root`).
7. Run the older installer in upgrade mode, with the pinned one-liner:

   ```bash
   curl -fsSL https://get.purge.cc | sudo PURGE_VERSION=v0.44.5 sh -s -- --upgrade
   ```

   or, from an unpacked 0.44.5 bundle:

   ```bash
   sudo ./scripts/install.sh --upgrade --binary ./warden
   ```

   Afterwards the service is active, DNS answers and blocks, and
   `warden --version` reports the older release.

The one-liner replaces the bundle in `/usr/local/lib/purge-warden`. For the
refusals that still leave the new bundle on disk, see
[Refusals after the get.sh bundle swap](#refusals-after-the-getsh-bundle-swap).

## Schema 3

The schema-3 migration CLI phases are below. The gate runs `--check` before it
quiesces anything, as the read-only probe that decides the schema; the migration
and the lint run with every old participant quiesced:

```bash
<candidate-elf> migrate v3-to-v4 --from-config <master> --check
<candidate-elf> migrate v3-to-v4 --from-config <master>
<candidate-elf> --config <master> config lint
```

The normal migration retains a journaled schema-3 rollback snapshot. Before
finalization, a failed candidate is recovered under the same quiescence boundary
with:

```bash
<candidate-elf> migrate v3-to-v4 --from-config <master> --rollback
```

After that succeeds, restore the preserved old unit and ELF before restarting the
old daemon. If candidate health succeeds, commit the new side and discard the
migration rollback snapshot with:

```bash
<candidate-elf> migrate v3-to-v4 --from-config <master> --finalize
```

Finalization is the rollback cliff: after it, the migration CLI has no retained
schema-3 snapshot to restore. A finalize failure after health is not permission to
start the old daemon; keep the healthy candidate running, inspect the retained
evidence, and retry `--finalize`. Once it succeeds, delete the
`publication store snapshot: <dir>` directory, if the upgrade printed one.
Never delete `.warden-migration` or `.warden-migration.cleanup-*` by hand.
Directory flock and directory fsync require supported local Linux filesystem
semantics; network filesystem behavior is not certified.

## Schema 4 and exit 75

For schema 4, a failure or signal at any point before a confirmed finalize rolls
back with the apply receipt. If apply never returned a receipt, the gate accepts
the tree only when `--check` still reports the source revision it recorded
before any change: the one it read again after stopping the daemon or, if that
read failed, the one it read before. Any other state is left for the operator.
Do not change the configuration while `install.sh --upgrade` runs: the
migration can roll back only a tree that is unchanged since apply.

After a confirmed v4-to-v5 finalize there is no rollback: if the candidate then
fails to restart, the gate exits 75 and leaves the backup timer and `.s6-old`
evidence in place. From the start of finalize the gate ignores HUP, INT and
TERM, so a signal cannot cut the transaction short. If finalize itself fails,
the gate asks for a rollback with the receipt. The answer `"not_found"` means
finalize did commit; `"not_applicable"` means the schema-5 tree changed after
apply. Either way there is nothing to roll back and the old binary cannot read
schema 5, so the gate exits 75 without restoring the old ELF and unit. The
candidate ELF and unit stay installed, the old ones stay as `.s6-old`, and
recovery is end state b in [End states after exit 75](#end-states-after-exit-75).

If rollback fails or times out, the gate may still restore the exact old ELF and
unit when their recorded identities prove the result. It deliberately does not
start that binary until config rollback has also been confirmed. It then exits 75
with `RECOVERY REQUIRED` and keeps the service and backup timer stopped for
operator recovery; retained migration evidence must not be discarded.

## Manual schema-4 recovery

Use these commands only to recover from exit 75 or from a killed upgrade, never
as a replacement for `install.sh --upgrade`. To accept findings, pass the
choices file to `install.sh --upgrade` as
[Migration findings](#migration-findings) shows. A host where `uninstall.sh`
kept only the configuration has its own route: see
[Schema-4 config kept by uninstall.sh](#schema-4-config-kept-by-uninstallsh).
Run these commands as root,
with the daemon, the backup service and the backup timer stopped. Use the unpacked candidate ELF
from the release bundle, not `/usr/local/bin/warden`, and give the installed
master with `--config`:

```bash
<candidate-elf> --config <master> migrate v4-to-v5 --check [--choices <file>]
<candidate-elf> --config <master> migrate v4-to-v5 --plan <new-file> [--choices <file>]
<candidate-elf> --config <master> migrate v4-to-v5 --apply-plan <plan> --expect-plan-hash <hash>
<candidate-elf> --config <master> migrate v4-to-v5 --rollback <receipt_id> --expect-revision <candidate_config_revision>
<candidate-elf> --config <master> migrate v4-to-v5 --finalize <receipt_id>
```

`receipt_id` and `candidate_config_revision` are in `receipt.json` in the
directory the gate printed. If that file is missing or empty, first check, as
the gate does without a receipt, whether apply changed anything: if `--check`
prints `source revision:` followed by the `source_config_revision` field of the
retained `plan.json` from that directory, the configuration is still the one
the plan was made from, so there is nothing to roll back; continue as after a
confirmed `--rollback` below. Otherwise run the same `--apply-plan` again with
that `plan.json`, giving its `plan_hash` field as `<hash>`. After a committed
apply, the replay returns the existing receipt and changes nothing. If the apply
did not commit, the replay applies the plan now, if the master still matches
it, and returns its new receipt. Either way, run `--rollback` with the receipt
it returns.

`--rollback` is confirmed only when it answers `"restored"` or
`"already_restored"`. After `"not_found"` (finalize had committed) or
`"not_applicable"` (the configuration changed after apply), follow end state b
in [End states after exit 75](#end-states-after-exit-75) instead. After a
confirmed `--rollback`, if the upgrade printed
`publication store snapshot: <dir>`, put the store back as in
[Publication store snapshot](#publication-store-snapshot). Then move each of
`/usr/local/libexec/purge-warden/warden.s6-old` and
`/etc/systemd/system/purge-warden.service.s6-old` that exists back over the
installed binary or unit, run `systemctl daemon-reload` and
`systemctl reset-failed purge-warden.service`, then start
`purge-warden.service` and, if it is enabled, `purge-warden-backup.timer`.

## Schema-4 config kept by uninstall.sh

`uninstall.sh` without `--purge` keeps the configuration. When the kept
configuration is schema 4, a later install of this release refuses it: the
installer prints `This kept config has schema 4` and exits 6 before any service
action. `install.sh --upgrade` cannot run on that host, because nothing else of
purge-warden is installed. The steps below migrate the kept configuration to
schema 5 with the candidate ELF, so that the next install adopts it.

[Manual schema-4 recovery](#manual-schema-4-recovery) forbids these commands as
a replacement for `install.sh --upgrade`. That rule is for an installed host,
where the upgrade transaction also swaps the binary and the unit and proves the
new daemon healthy. Here no binary, unit or daemon exists, the host serves no
DNS, and the commands change only the configuration. A schema-3 configuration
has no documented route: remove it with `uninstall.sh --purge` and install
again.

Open one root shell (`sudo -i`) and run every step in it: the steps share the
`work` variable. `<master>` is the path the installer printed after `Config:`:
`/etc/purge-warden/config.toml`, or `/var/lib/purge-warden/config.toml` for a
configuration kept by an older release. `<candidate-elf>` is the `warden`
executable of the unpacked bundle: `/usr/local/lib/purge-warden/warden` after
`get.sh` with the default install directory.

1. Back up both trees. The archive holds the admin token and the device
   inventory, so it is created readable by root only:

   ```bash
   (umask 077 && cd / && tar -czf /root/purge-warden-kept.tar.gz $(ls -d etc/purge-warden var/lib/purge-warden 2>/dev/null))
   ```

   After the finalize in step 5, this archive is the only way back to
   schema 4. To use it, remove both trees, so that no file of the migration
   stays, then unpack it:

   ```bash
   rm -rf /etc/purge-warden /var/lib/purge-warden
   tar -xzpf /root/purge-warden-kept.tar.gz -C /
   restorecon -R $(ls -d /etc/purge-warden /var/lib/purge-warden 2>/dev/null)   # SELinux hosts only
   ```

2. Create a work directory and check the migration:

   ```bash
   work=$(mktemp -d /var/tmp/purge-warden-kept-v4-to-v5.XXXXXX)
   <candidate-elf> --config <master> migrate v4-to-v5 --check
   ```

   The output must end with `apply blocked: false`. If it reports
   `apply blocked: true`, review the findings as
   [Migration findings](#migration-findings) shows, and pass the same
   `--choices <file>` to `--check` and `--plan`. A blocking finding that
   allows only `defer` ends this route: remove the configuration with
   `uninstall.sh --purge` and install again.

3. Write the plan, then apply it with the hash that `--plan` prints in
   parentheses:

   ```bash
   <candidate-elf> --config <master> migrate v4-to-v5 --plan "$work/plan.json"
   <candidate-elf> --config <master> migrate v4-to-v5 --apply-plan "$work/plan.json" --expect-plan-hash <hash> >"$work/receipt.json"
   ```

   `receipt.json` must contain `"persistence": "committed"`.

4. Lint the migrated configuration:

   ```bash
   <candidate-elf> --config <master> config lint
   ```

   If the lint fails, do not finalize. Roll back with the `--rollback` command
   of [Manual schema-4 recovery](#manual-schema-4-recovery), using the
   `receipt_id` and `candidate_config_revision` fields of `receipt.json`. It
   must answer `"restored"`: the configuration is then schema 4 again, as
   before step 3. The rest of that section does not apply here.

5. Finalize with the `receipt_id` of `receipt.json`. It must answer
   `"finalized"`:

   ```bash
   <candidate-elf> --config <master> migrate v4-to-v5 --finalize <receipt_id>
   ```

6. Run the same install command again. It adopts the schema-5 configuration
   and verifies the service. After it passes, delete the work directory:
   `rm -rf -- "$work"`.

## End states after exit 75

Before it exits 75, the gate prints one of the messages below. Earlier lines of
its output, also kept in the install log, give the schema it found as
`candidate reports config schema <N>` and, for schema 4 once it has created it,
the plan and receipt directory, a new `/var/tmp/purge-warden-v4-to-v5.*`
directory, as `v4-to-v5 plan and receipt: <dir>`. The gate stops the backup
timer before it changes anything, so `systemctl is-active` no longer shows
whether the timer ran before the upgrade. "If it is enabled" below means
`systemctl is-enabled purge-warden-backup.timer` prints `enabled`. The old ELF,
`<old-elf>` below, is `/usr/local/libexec/purge-warden/warden.s6-old` if that
file exists, and otherwise the installed `/usr/local/libexec/purge-warden/warden`.

- `is finalized and has no rollback` or `finalized candidate remains running`,
  any schema: the upgrade is committed and cannot be rolled back, and the
  candidate ELF and unit are installed. If `purge-warden.service` is not
  running, or it runs but `dig` gets no answer (it restarts in a loop), read
  its journal first: it shows why. Then run `systemctl daemon-reload` and
  `systemctl reset-failed purge-warden.service`, and start it. Once it runs
  and answers, start the backup timer if it is enabled and delete the
  `.s6-old` files that remain, then the `publication store snapshot: <dir>`
  directory if the upgrade printed one.
  `install.sh` skipped its post-upgrade steps; run the same
  `install.sh --upgrade` again to finish them.
- `v4-to-v5 cannot roll back`: end state b.
- `newer cluster policy epoch`: end state c.
- `old daemon recovered but backup timer could not be restored`: the old
  version runs on the configuration it had before the upgrade. Start the backup
  timer if it is enabled.
- `exact old ELF and unit were restored, but backup timer could not be
  restored`: the old version is installed, as in
  [Upgrading a failed daemon](#upgrading-a-failed-daemon). Start the backup
  timer if it is enabled.
- Any other message, any schema: end state a. These messages can follow a
  failure at any point of the upgrade, so its checks find the state instead of
  the message. A `.s6-old` refusal whose lint fails also leads here.

a. Restore the old version:
   1. Stop `purge-warden-backup.timer`, `purge-warden-backup.service` and
      `purge-warden.service`, and check that `systemctl is-active` reports none
      of them active.
   2. Make sure the old version reads the configuration. If `warden.s6-old`
      does not exist and
      `cmp <candidate-elf> /usr/local/libexec/purge-warden/warden` prints
      nothing, the candidate is installed and the upgrade was committed: follow
      the first entry above instead. Otherwise take the first case that applies:
      - The plan and receipt directory of the failed upgrade holds a non-empty
        `receipt.json`: run `--rollback` with it as in
        [Manual schema-4 recovery](#manual-schema-4-recovery). Go on once it
        answers `"restored"` or `"already_restored"`. After `"not_found"` or
        `"not_applicable"`, follow b instead. If it fails, fix the cause its
        error names and run it again.
      - The failed upgrade found schema 3: run
        `<candidate-elf> migrate v3-to-v4 --from-config <master> --rollback`
        (see [Schema 3](#schema-3)), and go on only once it prints
        `schema-3 config restored and valid` or
        `schema-3 config is already valid; no rollback snapshot found`.
      - The directory holds a `plan.json`: follow
        [Manual schema-4 recovery](#manual-schema-4-recovery) for a missing or
        empty `receipt.json`.
      - `<old-elf> --config <master> config lint` passes: the old version reads
        the configuration as it is. Go on.
      - Otherwise start neither version: keep every file as it is and find out
        why the old ELF fails lint.
   3. If the failed upgrade printed `publication store snapshot: <dir>`, put
      the store back as in
      [Publication store snapshot](#publication-store-snapshot), after its
      cluster epoch check. Move each
      `.s6-old` file that remains back over the installed binary or
      unit, run `systemctl daemon-reload` even if no file moved (the gate may
      have loaded the candidate unit) and
      `systemctl reset-failed purge-warden.service`, and start
      `purge-warden.service`.
   4. Start the backup timer if it is enabled. Then delete the snapshot
      directory, if the upgrade printed one.

b. Keep the candidate: the configuration is schema 5, which the old binary
   cannot read, and `--rollback` answered `"not_found"` (finalize had committed)
   or `"not_applicable"` (the configuration changed after apply). To go back
   instead after `"not_applicable"`, undo the configuration change made during
   the upgrade so that `--rollback` answers `"restored"`, then finish as in a.
   Otherwise, with the daemon, the backup service and the backup timer stopped:
   1. Check that `<candidate-elf> --config <master> config lint` passes: the
      candidate reads only schema 5. If it fails while
      `<old-elf> --config <master> config lint` passes, continue with step 3 of
      a instead. If both fail, start neither version and keep every file as it
      is.
   2. If `warden.s6-old` does not exist, rename the installed
      `/usr/local/libexec/purge-warden/warden` to it; do the same for
      `purge-warden.service.s6-old` and the installed unit. The old files stay
      as `.s6-old`.
   3. Install the candidate:
      `install -m 0755 <candidate-elf> /usr/local/libexec/purge-warden/warden`,
      `install -m 0644 <bundle>/systemd/purge-warden.service /etc/systemd/system/`,
      `restorecon -F` on both paths where SELinux is enabled, then
      `systemctl daemon-reload`.
   4. Run `systemctl reset-failed purge-warden.service`, start
      `purge-warden.service`, and check that `systemctl is-active` reports it
      active and that it answers the health probes described in
      [How the upgrade runs](#how-the-upgrade-runs). Do not finalize a
      candidate that fails them; read its journal. After `"not_applicable"`,
      stop it: you can then fix the cause and repeat this step, or go back as
      described above, which needs it stopped. After `"not_found"`, finalize
      has committed and stopping it only leaves the resolver down: keep it
      running while you find the cause.
   5. Stop `purge-warden.service`, check that `systemctl is-active` no longer
      reports it active, and run
      `<candidate-elf> --config <master> migrate v4-to-v5 --finalize <receipt_id>`,
      with the `receipt_id` you gave `--rollback`: the one in `receipt.json`
      in the plan and receipt directory, or the one the replayed `--apply-plan`
      returned. It answers `"finalized"`, `"already_finalized"` if finalize
      had committed, or `"not_found"` if the receipt has expired together with
      its undo data; go on after any of these. If it fails, run
      `systemctl reset-failed purge-warden.service`, start the candidate again,
      fix the cause its error names and repeat this step. Then run
      `systemctl reset-failed purge-warden.service`, start the daemon again and
      check that `systemctl is-active` reports it active.
   6. Start the backup timer if it is enabled, delete the two `.s6-old` files,
      and run the same `install.sh --upgrade` again to finish the post-upgrade
      steps. Then delete the `publication store snapshot: <dir>` directory, if
      the upgrade printed one.

c. Keep the candidate on a cluster primary: it published a newer cluster policy
   epoch than the publication store saved before the upgrade, and a secondary
   that fetched that epoch refuses a lower one. Nothing was rolled back: the
   candidate ELF, unit and configuration are installed, the old ELF and unit
   remain as `.s6-old`, and the message names the snapshot directory.
   1. Run `systemctl reset-failed purge-warden.service`, start
      `purge-warden.service`, and find in its journal why it failed the health
      probes described in [How the upgrade runs](#how-the-upgrade-runs).
   2. Once it passes them, finish the upgrade. Schema 4: follow steps 5 and 6
      of b, with the `receipt_id` in `receipt.json` in the plan and receipt
      directory. Schema 3: first run
      `<candidate-elf> migrate v3-to-v4 --from-config <master> --finalize`.
      Schema 3 and 5: start the backup timer if it is enabled, delete the two
      `.s6-old` files, and run the same `install.sh --upgrade` again to finish
      the post-upgrade steps. Then delete the snapshot directory.
   3. Go back instead only on a node that no secondary polls, for example one
      whose `warden node status` lists no other node: stop the candidate and
      follow a, which puts the saved store back.

## Signals

Ctrl-C, a `kill` of the process group, or a terminal hangup reaches
`install.sh`, its log `tee` and the gate together when `install.sh` runs from
an interactive shell, directly or under `sudo`, or under `sudo` with `use_pty`,
the default from sudo 1.9.14. Before the transaction is committed, the gate
then restores the old version as for any other failure. Once recovery has
started it ignores further HUP, INT and TERM; each recovery phase is bounded.
Once the transaction is committed it ignores them as well and completes: for
schema 3 and 5 from the moment the health gate passes, for schema 4 from the
start of the v4-to-v5 finalize. The log `tee` ignores these signals too. The
gate ignores SIGPIPE, and a report it cannot write neither stops its recovery
nor changes its exit status, so the recovery report still reaches the install
log and, if it is still open, the terminal.

Ctrl-\ (QUIT) does not stop the gate: the transaction runs to its end, and
`install.sh` then stops with one of the statuses below, 4 if the transaction
completed.

A signal sent to the `install.sh` PID alone reaches only `install.sh`. So does
a hangup when `install.sh` itself leads the terminal session (for example
`ssh -tt root@host bash install.sh --upgrade`), or when `sudo` without
`use_pty`, the sudoers default before sudo 1.9.14, leads it (for example
`ssh -t admin@host sudo bash install.sh --upgrade`). The gate is not signalled
and runs to its end. `install.sh` then
stops with one of the statuses below, 4 if the transaction completed.

If the log `tee` itself is killed, later reports reach neither the install log
nor the terminal. A failed gate still sets the exit status of `install.sh`.
After a completed transaction, `install.sh` then exits 1 before its
post-upgrade steps; rerun `install.sh --upgrade` to finish them.

`install.sh --upgrade` exits with one of these statuses after a signal:

- 130: interrupted. Without a gate message, the signal came before the
  transaction started and nothing was changed. Otherwise follow the gate
  message above it. It says that the old version was restored, or, when a
  schema-3 finalize failed after the health gate, that the candidate remains
  running and needs `--finalize`. If `install.sh` says instead that the state
  of the upgrade is unknown, run the checks it names.
- 75: `RECOVERY REQUIRED`. Use [End states after exit 75](#end-states-after-exit-75).
- 4: the upgrade transaction completed before the signal stopped the installer:
  `install.sh` found the candidate ELF installed and no `.s6-old` file. The new
  version is installed and running, but the post-upgrade steps were skipped.
  Run the same `install.sh --upgrade` command again to finish them.

## Killed or crashed upgrades

Only SIGKILL, a power loss or a crash can leave a host outside these statuses.
It can stop the gate at any point. The old ELF and unit can then remain only as
`.s6-old`, and the installed ELF or unit can be missing. The gate and
`install.sh --upgrade` refuse to start while a `.s6-old` file exists, and their
refusals give the manual recovery steps: with a v4-to-v5 receipt from that
upgrade, use [Manual schema-4 recovery](#manual-schema-4-recovery); otherwise
move the old files back and put the publication store back if the old ELF still
lints the master. If the gate was
killed after the health gate passed for schema 3 or 5, the candidate is already
running and can be kept instead: for schema 3 first run
`<candidate-elf> migrate v3-to-v4 --from-config <master> --finalize`; then start
the backup timer if it is enabled, delete the two `.s6-old` files and run the
same `install.sh --upgrade` again to finish the post-upgrade steps.

## Publication store snapshot

A candidate that starts commits its own records to the publication store,
`.warden-cluster-publications` in the node state directory
(`/var/lib/purge-warden` on a standard install). An older version may not start
on them: 0.43.0 restart-loops with
`enrollment policy snapshot changed during publication`. Before the candidate
runs, the gate copies the whole store, with owners and modes, to a new
root-only directory, `/var/tmp/purge-warden-store.XXXXXX` (under
`WARDEN_UPGRADE_WORK_ROOT` if set), and prints it as
`publication store snapshot: <dir>`. The copy is named
`<dir>/.warden-cluster-publications` only once it is complete and on disk. A
rollback replaces the store with that copy before it puts back the old ELF and
unit, which also removes every file the candidate added: it copies the snapshot
to a new root-only directory beside the store and renames that into place. If
the host had no store before the upgrade, the gate prints no snapshot, and a
rollback removes the store the candidate created. The gate
deletes the snapshot after a completed transaction, and once it has started the
old daemon on the restored store, also when the backup timer then does not
start. After any other `RECOVERY REQUIRED` or a killed upgrade it stays until
you delete it.

Before you put the store back on a node where
`warden config show --section cluster` shows `enabled = true`, compare the
policy epochs of the live store and the snapshot:

```sh
grep -o '"high_water":[0-9]*' /var/lib/purge-warden/.warden-cluster-publications/*/state.json <dir>/.warden-cluster-publications/*/state.json
```

If a namespace has a higher value in the live store than in the snapshot (a
namespace missing from the snapshot counts as 0), the candidate published a
newer epoch that a secondary may have fetched. Then put the store back only on
a node that no secondary polls (step 3 of end state c); otherwise follow end
state c in [End states after exit 75](#end-states-after-exit-75).

To put the store back by hand, stop `purge-warden.service` and run as root,
with the snapshot the failed upgrade printed or, if its output is lost, the
newest `/var/tmp/purge-warden-store.*` directory created by that upgrade. Any
user can create directories in `/var/tmp`: use one only if `ls -ld <dir>` shows
`drwx------` owned by `root root`. The copy goes to `/var/lib` first, where only
root can write, and is renamed into the state directory:

```sh
rm -rf /var/lib/.purge-warden-store-restore
cp -aT <dir>/.warden-cluster-publications /var/lib/.purge-warden-store-restore
rm -rf /var/lib/purge-warden/.warden-cluster-publications
mv -T /var/lib/.purge-warden-store-restore /var/lib/purge-warden/.warden-cluster-publications
```

`mv -T` is a rename only within one filesystem. If `/var/lib/purge-warden` is
a symlink or a separate mount, use `<parent>/.purge-warden-store-restore` in
place of `/var/lib/.purge-warden-store-restore`, where `<parent>` is the parent
of `realpath /var/lib/purge-warden` if `stat -c %d` prints the same number for
both, and otherwise `realpath /var/lib/purge-warden` itself.

If the upgrade printed no snapshot, or `<dir>` holds no
`.warden-cluster-publications` because the copy did not finish, the candidate
did not run on the store the host had: put nothing back. If the old daemon then
fails with `enrollment policy snapshot changed during publication`, the host
had no store before the upgrade: stop the daemon and run only
`rm -rf /var/lib/purge-warden/.warden-cluster-publications`.

A rollback that failed while it swapped the store can leave
`.warden-cluster-publications.XXXXXX` and `.warden-cluster-publications.XXXXXX.old`
directories in the state directory. Delete them once the store is back.

## Interrupted policy transactions

`.warden-migration` in the config directory is the fence of an interrupted
policy write or v4-to-v5 migration. Config commands refuse while it exists.

- The daemon finishes or removes the fence at every start, so restart it with
  `systemctl restart purge-warden`. Until then config commands may refuse.
- For a v4-to-v5 fence, follow
  [Manual schema-4 recovery](#manual-schema-4-recovery).
- Never delete `.warden-migration`.

If recovery fails at start, the daemon stops with "policy-transaction recovery
failed before start", and systemd marks the unit failed after repeated
restarts. To recover:

1. Read the cause with `journalctl -u purge-warden -b`.
2. Fix the cause. Common causes:
   - a config file that the transaction writes changed after the crash; an
     editor save replaces the file even when the bytes are identical;
   - unsafe ownership or modes: the fence must be 0700 and its files 0600;
   - `ReceiptStoreMismatch`: the receipts belong to another config tree.
3. Run `systemctl reset-failed purge-warden`, then start the service.
4. If recovery still refuses, stop the daemon with
   `systemctl stop purge-warden` and run `warden config recover`. It changes
   nothing. It prints the phase, the receipt, the actor, the request ID, the
   operation, and each member file with its state (matches before, matches
   after, foreign or missing) and its expected and found digests.
5. Read the member list. A foreign or missing member changed after the
   transaction started. Put the version you want in place now: the next step
   keeps every member file as it is.
6. Run `warden config recover --abandon`. It runs normal recovery first and
   abandons nothing if that succeeds. Otherwise it records the transaction as
   finished. A commit whose members all hold the new version, or whose
   receipt already says Committed, records Committed. A rollback that has not
   restored every member records Committed. A rollback that restored every
   member, or had already finished, records RolledBack. Anything else records
   Aborted. The receipt names the members that do not hold the recorded
   version, and the audit log gets a `config.recover.abandon` line.
7. Run `warden config lint`, then step 3.

`warden config recover` exits 0 when there is nothing to do, recovery
succeeded, or the abandon finished, and 1 when it refuses or fails. It refuses
while the daemon runs. It never overrides a refusal about ownership or modes,
the receipt store, or an unreadable journal: fix that cause first.

Safe mode does not serve DNS. To keep name resolution while you fix the cause,
point clients at another resolver. If `warden config recover --abandon` also
refuses, keep `.warden-migration` and the receipts and report the problem.
Never delete them.

If recovery fails while the daemon runs, operator-rule plans and changes
through the daemon return 503 `storage_unavailable` with the cause. Reads keep
working unless the cause is a `.warden-migration` fence, which also blocks
reads. The daemon retries recovery in the background, first after 5 seconds,
then at doubling intervals up to 1 minute. Fix the cause and the next retry
makes changes available again. In safe mode the daemon does not retry: restart
it once the cause is fixed.

Each policy write keeps a receipt in `.warden-policy-receipts` in the state
directory and its undo data in `.warden-policy-transactions` in the config
directory.

- A receipt or undo entry that cannot be read is skipped with a warning that
  names its path, and it is never deleted. Such a receipt still counts toward
  the receipt limit; such an undo entry counts as 0 bytes toward the undo
  limit. A request that reuses the request ID of such a receipt still fails,
  and the error names the file.
- A receipt whose daemon activation stayed pending expires 24 hours after its
  retention ends, with a warning that names its path, transaction, actor and
  operation. A receipt whose audit line is still pending never expires by
  time.
- When the store is full, writes fail with `IdempotencyStoreFull`. The message
  gives how many receipts await completion and the path of the oldest one.
  They settle while the daemon runs and can write `audit.log`.

## Interrupted relocate

`.warden-relocate.json` in `/var/lib/purge-warden` records a
`config relocate` run that stopped part way. While it exists the node stays
fenced: the daemon, safe mode included, refuses to start with
`RelocateInProgress`, and systemd marks the unit failed after repeated
restarts. Do not delete the file: the rollback reads it to move each entry
back.

To recover:

1. As root, run `<binary> config relocate --dry-run`, where `<binary>` is the
   path the refusal names, not the `warden` wrapper. It changes nothing and
   names the command that ends the run:
   - after an interrupted move to `/etc/purge-warden`, it exits 1 and its last
     line is
     `An incomplete run keeps this node fenced. Roll it back first: <binary> config relocate --reverse`;
   - after an interrupted `--reverse` run, it lists the steps the rollback
     would undo, then `run it with: <binary> config relocate`;
   - when the run stopped while it committed, it prints
     `The forward run moved everything and stopped while it committed. The next real run in either direction only finishes the commit.`
     (or `reverse`); then run `<binary> config relocate` to finish it.
   If its first line ends with `the fence stays up`, the receipt failed its
   file check: follow the lines it prints instead.
2. Run that command as root.
3. Run `systemctl reset-failed purge-warden`, then
   `systemctl start purge-warden`.

## Evidence kept after a rollback

A v4-to-v5 rollback keeps evidence for later inspection:

- `.warden-policy-receipts/<namespace>/<key>.json` is the receipt of the rolled
  back transaction. It is in the node state directory, `/var/lib/purge-warden`
  on a standard install.
- `.warden-policy-transactions/<namespace>/<key>` is its finished journal and
  undo data. It is in the config directory, `/etc/purge-warden` on a standard
  install, or `/var/lib/purge-warden` on a host installed before the `/etc`
  split that has not run `warden config relocate`.
- `/var/tmp/purge-warden-v4-to-v5.*` holds the plan and the apply receipt.

The receipt and its journal are kept for at least 24 hours. A later policy
transaction then removes them. Retained undo data is capped at 2 GiB per
config: an operator policy write that would pass the cap refuses with
`UndoStoreFull`, and the space frees as receipts expire 24 hours after each
write. The gate removes the `/var/tmp` directory only after a completed
transaction; after a rollback, remove it by hand once you no longer need it.

A candidate that refuses to start, for example on a schema-4 master, first runs
its startup recovery. That creates lock files and private state directories such
as `.warden-node-lifecycle` and `.warden-policy-receipts` in the node state
directory, with an empty lifecycle index. They hold no policy or configuration.
The old version starts with them in place, and the next upgrade reuses them, so
leave them.

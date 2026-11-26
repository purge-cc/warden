#!/usr/bin/env bash
#
# install.sh — purge-warden installer for Debian/Ubuntu and Fedora/RHEL
#
# Takes a fresh machine to a running, LAN-filtering DNS server in one step.
# Run as root from the unpacked release bundle (or a source checkout, for
# development).
#
# Quick start:
#   sudo ./scripts/install.sh                      # auto-detect everything
#   sudo ./scripts/install.sh --yes                # no prompts
#   sudo ./scripts/install.sh --build-from-source  # build here instead of --binary
#   sudo ./scripts/install.sh --dry-run            # preview without changes
#   sudo ./scripts/install.sh --upgrade            # update an existing install

set -Eeuo pipefail

# ── Constants ─────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
UNIT_SRC="$REPO_ROOT/systemd/purge-warden.service"
UNIT_DEST="/etc/systemd/system/purge-warden.service"
# an earlier release — auto-backup oneshot + timer (v0.20.0-auto-backup-cli).
BACKUP_UNIT_SRC="$REPO_ROOT/systemd/purge-warden-backup.service"
BACKUP_UNIT_DEST="/etc/systemd/system/purge-warden-backup.service"
BACKUP_TIMER_SRC="$REPO_ROOT/systemd/purge-warden-backup.timer"
BACKUP_TIMER_DEST="/etc/systemd/system/purge-warden-backup.timer"
# The operator types `warden`; the daemon execs a different file. That split
# is the whole point of §4.40-exec:
#
#   WRAPPER_DEST  /usr/local/bin/warden — on PATH, an executable POSIX sh
#                 script that routes the caller to the daemon user.
#   BINARY_DEST   the real ELF, deliberately NOT on PATH so nothing reaches it
#                 by accident. /usr/local/libexec is the FHS home for programs
#                 that are executed by other programs rather than by users.
#
# Everything that must run the REAL binary — `warden init`, `token generate`,
# `--version`, both systemd units — names BINARY_DEST. Routing the installer
# or the daemon through the wrapper would make them re-enter the routing
# logic they exist to set up.
LIBEXEC_DIR="/usr/local/libexec/purge-warden"
BINARY_DEST="$LIBEXEC_DIR/warden"
# The daemon looks for the OUI vendor table beside its binary.
OUI_DEST_DIR="$LIBEXEC_DIR/assets/oui"
WRAPPER_DEST="/usr/local/bin/warden"
# The shell FUNCTION this wrapper replaces. Removed on fresh install and on
# upgrade: left behind it is sourced into every login shell and shadows the
# executable, so the operator keeps running the old routing while believing
# they run the new one.
LEGACY_PROFILED_WRAPPER="/etc/profile.d/purge-warden-wrapper.sh"
CONFIG_PATH="/etc/purge-warden/config.toml"
LEGACY_CONFIG_PATH="/var/lib/purge-warden/config.toml"
RESOLVED_DROPIN="/etc/systemd/resolved.conf.d/purge-warden-no-stub.conf"
# Appended to the drop-in when repoint_resolv_conf_off_stub relinks
# /etc/resolv.conf. uninstall.sh --restore-resolved relinks the stub only
# when it finds this line: the same absolute link can be the operator's.
RESOLVED_RELINK_MARKER="# install.sh relinked /etc/resolv.conf to the uplink file"
# systemd-resolved publishes two resolv.conf files. `stub-resolv.conf`
# names only the 127.0.0.53 stub; `resolv.conf` names the real uplink
# servers. Silencing the stub makes the first one a dead end — see
# repoint_resolv_conf_off_stub.
RESOLVED_STUB_RESOLV="/run/systemd/resolve/stub-resolv.conf"
RESOLVED_UPLINK_RESOLV="/run/systemd/resolve/resolv.conf"
# Overridable so repoint_resolv_conf_off_stub can be exercised against a
# scratch tree instead of the live host's resolver. A function that can
# only be tested by breaking the machine it runs on does not get tested.
SYSTEM_RESOLV_CONF="${SYSTEM_RESOLV_CONF:-/etc/resolv.conf}"

# Set by preflight, read by every phase that touches packages or the
# host's security surface. Declared here so a phase invoked out of order
# fails on an empty value rather than on an unbound variable under set -u.
DISTRO_FAMILY=""
PKG_MGR=""

# Recorded by preflight, read by Phase 7.5, and it MUST be sampled before
# Phase 4 creates the libexec binary. It is the only thing that tells a
# MIGRATION from a CLOBBER:
#
#   migration  this host predates the wrapper split, so /usr/local/bin holds
#              the old binary because that is where it always lived. Nobody
#              copied anything. True of every host that exists today.
#   clobber    libexec was already populated, so the ELF at the wrapper path
#              got there by someone streaming a binary over the wrapper.
#
# After install_binary the two look identical, and treating them the same
# means accusing the operator of a mistake they did not make on 100% of
# upgrades — advice that cannot fix the box it is given for, which is the
# exact defect the half-install branch of this file exists to remove.
LIBEXEC_BINARY_PREEXISTED=""

DEFAULT_LISTEN="0.0.0.0:53"
DEFAULT_LISTS="security/malicious,privacy/ads,privacy/tracking"
# Phase 8 bound for the first blocklist download + ingest (the default
# trio is ~hundreds of MB). Override for slow links:
#   BLOCK_VERIFY_TIMEOUT_SECS=1200 ./scripts/install.sh …
BLOCK_VERIFY_TIMEOUT_SECS="${BLOCK_VERIFY_TIMEOUT_SECS:-600}"

# ── Terminal detection (runs at script load, before any redirect) ─────
# IS_TTY gates progress animations that use \r to overwrite the same line —
# those only work on a real terminal. The color table is NO_COLOR-aware and
# independent (you can have a color-capable terminal with NO_COLOR=1 set).
if [[ -t 1 ]]; then
	IS_TTY=true
else
	IS_TTY=false
fi

if [[ $IS_TTY == "true" && -z "${NO_COLOR:-}" ]]; then
	C_R=$'\033[0m'
	C_B=$'\033[1;34m'
	C_G=$'\033[1;32m'
	C_Y=$'\033[1;33m'
	C_E=$'\033[1;31m'
	C_D=$'\033[2m'
else
	C_R='' C_B='' C_G='' C_Y='' C_E='' C_D=''
fi

log() { printf '%s▸%s %s\n' "$C_B" "$C_R" "$*"; }
ok() { printf '%s✓%s %s\n' "$C_G" "$C_R" "$*"; }
# For an ok line that reports what a preceding run() did. A dry run did
# nothing, and its [dry] line already said what would happen.
ok_after_run() { [[ $DRY_RUN == "true" ]] || ok "$*"; }
warn() { printf '%s⚠%s %s\n' "$C_Y" "$C_R" "$*" >&2; }
err() { printf '%s✗%s %s\n' "$C_E" "$C_R" "$*" >&2; }
step() { printf '\n%s── %s ──%s\n' "$C_B" "$*" "$C_R"; }
die() {
	err "$*"
	exit 1
}

# The EXIT trap once the log tee runs. Closing fd 1/2 sends the tee EOF, and
# the wait lets it write the last lines before the installer is gone. Every
# exit needs it, not only the end of main: a refusal's message is its last
# lines. It also removes the agent step's capture, which a signal or an error
# may leave.
drain_log_tee() {
	# A capture of `warden agent enable` stdout that a signal or an error left.
	[[ -z ${AGENT_OUT_DIR:-} ]] || rm -rf -- "$AGENT_OUT_DIR" || :
	AGENT_OUT_DIR=""
	[[ -n $LOG_TEE_PID ]] || return 0
	exec 1>&- 2>&-
	wait "$LOG_TEE_PID" 2>/dev/null || true
	LOG_TEE_PID=""
}

# Guard the space-separated form of a value-taking flag.
#
# `FOO="$2"` with nothing in $2 dies under `set -u` with bash's own
# "$2: unbound variable" — which names a positional parameter, not the
# flag, and is not an installer message at all. Measured 2026-08-16 on
# the lab host: `install.sh --upgrade --binary` reached a real upgrade
# with the path missing, sudo's session opened and closed in the same
# second, and the operator had nothing on screen to act on. They
# reasonably concluded the install had run.
#
# The `*)` arm in main() already refuses an UNKNOWN flag in our own
# voice. This is the same refusal for a KNOWN flag with a missing value —
# the arm that was missing.
#
# Also rejects a value that is itself a `--flag`. Checked against
# print_help rather than assumed: --lan-cidr takes a CIDR, --listen an
# addr:port, --lists a name CSV, --binary a path, and --upstream is
# documented there as addr:port CSV and explicitly NOT a URL (DoH/DoT are
# configured post-install via [upstream].mode). None can begin with `--`,
# so a `--`-leading value is always a dropped argument, never a real one.
#
# Call as `require_value "$1" "$@"` from inside the case arm.
require_value() {
	local flag=$1
	shift
	# Under get.sh, $0 can be a staged copy deleted on exit: name the kept bundle's.
	if [[ $# -lt 2 ]]; then
		err "$flag requires a value"
		printf '\n  Either: %s%s <value>%s\n  or:     %s%s=<value>%s\n\n  Run: %s%s --help\n\n' \
			"$C_B" "$flag" "$C_R" "$C_B" "$flag" "$C_R" "${PURGE_BUNDLE_DIR:-$0}" "${PURGE_BUNDLE_DIR:+/scripts/install.sh}"
		exit 2
	fi
	if [[ $2 == --* ]]; then
		err "$flag requires a value, but the next argument is another flag: $2"
		printf '\n  Its value was dropped. Use %s%s=<value>%s to keep flag and\n  value in one argument.\n\n  Run: %s%s --help\n\n' \
			"$C_B" "$flag" "$C_R" "${PURGE_BUNDLE_DIR:-$0}" "${PURGE_BUNDLE_DIR:+/scripts/install.sh}"
		exit 2
	fi
}

# ── Runtime flags ─────────────────────────────────────────────────────
LAN_CIDR=""
LISTEN="$DEFAULT_LISTEN"
# neutrality-09: no default. Empty means "let warden detect it" — the
# binary reads this machine's own resolver, which its network chose and
# we did not. --upstream still overrides.
UPSTREAM=""
LISTS="$DEFAULT_LISTS"
MODE=""
BINARY_PATH=""
# dns_listen's answer, kept by verify so the summary does not ask (and warn) twice.
DNS_TARGET=""
UPGRADE="false"
DRY_RUN="false"
PREFLIGHT_ONLY="false"
YES="false"
# Agent access (agent_access_step). Empty means not given: the defaults
# apply where the step uses them.
AGENT_ACCESS="false"
AGENT_LISTEN=""
AGENT_ALLOW_FROM=""
AGENT_LEVEL=""
AGENT_LOGS=""
AGENT_EXPIRES=""
AGENT_PORT_DEFAULT=8053
# Where the unattended step has the binary write the agent's .env block.
# The daemon user can create files here, and `warden config backup` skips
# names that start with .warden-agent-, so no backup holds the token.
AGENT_ENV_DIR="/var/lib/purge-warden"
# The unattended step shows part of the binary's stdout: from the line
# CLIENT_HEAD (src/cli/commands/agent/setup.rs) to the line DATA_LEAVES
# (src/cli/commands/credential.rs), without the firewall block between
# them: this step opens the port itself. check_install_agent_access.sh pins
# both texts to the Rust source.
AGENT_CLIENT_HEAD='Add Warden to Claude Code on the client machine (Node.js 22 or later):'
AGENT_DATA_LEAVES="Data leaves this host: the agent's tool results go to its model provider, and the client machine may keep them."
# Where that stdout waits for its one read: a root-only directory on /run,
# used only when /run is a tmpfs (agent_run_dir_tmpfs), so a broken binary's
# token never reaches a disk. Otherwise the stdout is dropped.
AGENT_RUN_DIR="/run"
AGENT_OUT_DIR=""
# Decided in preflight, acted on after every refusal (see decide_port_53).
DISABLE_STUB="false"
# A fresh install over a config uninstall.sh kept (see check_existing_install).
ADOPT_CONFIG="false"
# Saved once during upgrade preflight; later upgrade phases must not resolve
# the master again after the transaction boundary.
UPGRADE_CONFIG=""
UPGRADE_TRANSACTION_FINALIZED="false"
UPGRADE_GATE_RUNNING="false"

LOG_FILE=""
LOG_TEE_PID=""

# ── Traps ─────────────────────────────────────────────────────────────
# ERR: surface the failing line + what command ran. Its reports are
# non-fatal: with the log tee gone (see PIPE below), a failed write must not
# replace the failing status, such as the gate's 75.
# HUP/INT/QUIT/TERM: clean Ctrl-C without a bash stack trace. Bash acts on a
# signal only after the foreground command returns, so when the upgrade gate
# was running, $? is the gate's status: 75 keeps its RECOVERY REQUIRED meaning,
# and 0 means the transaction completed before the signal was acted on. A
# signal just before the gate started also leaves $? at 0, so 0 counts only
# with evidence: the candidate ELF installed and no .s6-old file left.
trap 'rc=$?; set +e; err "installer failed at line ${BASH_LINENO[0]} (exit $rc)"; if [[ $UPGRADE_TRANSACTION_FINALIZED == "true" ]]; then printf "  The S6 candidate transaction already finalized; the candidate remains installed/running. Do not attempt config rollback or an old-daemon restart; repair this post-commit failure directly.\n" >&2; fi; printf "\n  Last command: %s\n" "${BASH_COMMAND}" >&2; [[ -n $LOG_FILE ]] && printf "  Full log: %s\n" "$LOG_FILE" >&2; printf "  Share the output of:\n    journalctl -u purge-warden -n 50 --no-pager\n\n" >&2; exit $rc' ERR
on_signal() {
	local rc=$?
	if [[ $UPGRADE_GATE_RUNNING == "true" && $UPGRADE_TRANSACTION_FINALIZED != "true" ]]; then
		case $rc in
		0)
			if cmp -s "$BINARY_PATH" "$BINARY_DEST" && [[ ! -e $BINARY_DEST.s6-old && ! -L $BINARY_DEST.s6-old && ! -e $UNIT_DEST.s6-old && ! -L $UNIT_DEST.s6-old ]]; then
				UPGRADE_TRANSACTION_FINALIZED="true"
			else
				err "interrupted by user (signal); the state of the upgrade is unknown. Check it with: cmp $BINARY_PATH $BINARY_DEST (no output: the new version is installed), ls -l $BINARY_DEST.s6-old $UNIT_DEST.s6-old (any file: follow the --upgrade refusal), systemctl is-active purge-warden.service. Then run the same install.sh --upgrade command again." || :
				exit 130
			fi ;;
		75) err "interrupted by user (signal); the upgrade needs manual recovery: follow the gate message above" || :; exit 75 ;;
		esac
	fi
	if [[ $UPGRADE_TRANSACTION_FINALIZED == "true" ]]; then
		err "upgrade transaction completed, then a signal stopped the installer: the new version is installed and running, but the post-upgrade steps were skipped. Run the same install.sh --upgrade command again to finish them." || :
		exit 4
	fi
	err "interrupted by user (signal)" || :
	exit 130
}
trap on_signal HUP INT QUIT TERM
# A dead log reader (see the tee below) turns a write into a failed command,
# not a SIGPIPE death, and on_signal's reports are non-fatal: its exit status
# still tells the caller what the upgrade gate left.
trap '' PIPE

# ── Helpers ───────────────────────────────────────────────────────────

print_help() {
	cat <<EOF
Usage: sudo $0 [OPTIONS]

Install purge-warden on Debian 12+ / Ubuntu 22.04+ / Fedora 40+ / RHEL 9+.
Run as root from the unpacked release bundle (or a source checkout, for
development).

OPTIONS:
  --lan-cidr <cidr[,cidr...]>
                          Subnet(s) allowed to query this resolver.
                          Example: --lan-cidr 10.10.1.0/24
                          Dual-homed (LAN + VPN), comma-separated:
                            --lan-cidr 10.10.1.0/24,100.64.0.0/10
                          Auto-detected from the default route if omitted.

  --listen <addr:port>    Address purge-warden binds to.
                          Default: $DEFAULT_LISTEN

  --upstream <csv>        Comma-separated upstream resolvers, as plain-DNS
                          addr:port — e.g. 192.0.2.53:53,192.0.2.54:53
                          NOT a URL: DoH/DoT are configured after the
                          install via [upstream].mode + .servers.
                          Default: detected from this machine — warden
                          reads the resolver your network already uses
                          and never picks a provider for you.

  --lists <csv>           Comma-separated blocklist names to subscribe to.
                          Default: $DEFAULT_LISTS

  --build-from-source     Install build toolchain + rustup and run
                          'cargo build --release' on this machine.
                          Requires a source checkout (a release bundle
                          refuses it), ~2 GB disk and internet.

  --binary <path>         Use a pre-built binary from this path.
                          If neither flag is given, ./target/release/warden
                          is auto-detected when running from a repo clone.

  --upgrade               Update an existing install through the upgrade
                          check: it stops the service, migrates an
                          older-schema config in one transaction, replaces
                          the binary and units, then restarts, or refuses
                          before changing anything. Leaves your edits to
                          config.toml alone.

  --dry-run               Show all actions without making changes.

  --agent-access          Fresh install: at the end, turn on agent access
                          (an AI agent manages this Warden over MCP) with
                          no prompt, through warden agent enable. Its .env
                          block goes to a new mode-0600 file in
                          /var/lib/purge-warden, whose path is printed.
                          The agent's allow list defaults to the LAN range
                          (--lan-cidr or the detected subnet) when every
                          entry is private; else pass --agent-allow-from
                          (exit 2 without it, before any change). An
                          explicit --lan-cidr that is not all private is
                          exit 2 even on a host that keeps its config.
                          Firewalld gets a rule for that list only.
                          Not available with --upgrade (exit 2). On a kept
                          config it prints the command and exits 7.
  --agent-listen <addr:port>
                          With --agent-access: the agent's IPv4 address
                          and port (1024-65535). Default: this host's LAN
                          address, port $AGENT_PORT_DEFAULT.
  --agent-allow-from <cidr[,cidr...]>
                          With --agent-access: the addresses the agent may
                          connect from, kept apart from the DNS clients of
                          --lan-cidr. No /0 entry, no leading zero in an
                          octet and no host bits (192.168.1.0/24, not
                          192.168.1.5/24). Default: the LAN range, when
                          every entry is private (RFC 1918 or link-local).
  --agent-level <read-only|ask-for-approval>
                          With --agent-access. Default: read-only.
  --agent-logs <yes|no>   With --agent-access: may the agent read the
                          query log. Default: no.
  --agent-expires <YYYY-MM-DD|never>
                          With --agent-access. Default: 90 days for
                          --agent-level ask-for-approval or --agent-logs
                          yes, else never.

  --yes, -y               Non-interactive: answer yes to every prompt. That
                          accepts the terms and, when systemd-resolved holds
                          port 53, disables its stub listener. Without a
                          terminal, a host where systemd-resolved holds
                          port 53 needs --yes. It never turns on agent
                          access: that needs --agent-access.

  --help, -h              Show this help and exit.

EXIT STATUS:
  0   Success.
  1   Refused or failed; the message says which. Answering anything
      that does not start with y at a prompt (the terms, or the
      systemd-resolved stub) exits 1 and installs nothing.
  2   Invalid arguments, such as an --agent-allow-from entry with /0,
      a leading zero in an octet or host bits.
      --agent-access without --agent-allow-from: the LAN range
      (--lan-cidr or the detected subnet) is not all private, or has
      a leading zero or host bits; nothing was changed.
      --upgrade: a prerequisite of the upgrade check is missing or
      wrong, such as the dig tool or a setting; nothing was changed,
      the message says which.
  3   Fresh install: installed, but the service was still loading its
      blocklists when the wait ended, so DNS was not verified. Nothing
      failed: watch it with journalctl -u purge-warden -f. With
      --agent-access, agent access was left off: the message gives
      the command to run once DNS works.
      --upgrade: the upgrade check refused the new version before
      anything was changed; the message says why.
  4   --upgrade: the upgrade finished, then a signal stopped the
      installer before the post-upgrade steps. Run the same command
      again to finish them.
  5   Installed, but the service stopped while starting, or a DNS
      check failed: a name that must resolve did not, or a name that
      must be blocked was not. With --agent-access, agent access was
      left off: the message gives the command to run once DNS works.
  6   Fresh install: a config already on this host does not load with
      the new binary. Nothing was installed. With --build-from-source,
      the packages and build tools were installed and the build ran
      first.
  7   Fresh install: agent access was asked for (--agent-access, or a
      yes at the prompt) and is not done. Everything else is installed
      and DNS was verified. One of four cases: agent access is off,
      and the firewall was not changed; the config was written, but
      the reload failed; the config write is uncertain, and warden
      credential list tells; agent access is set up, but the firewall
      rule was not added. The message says which and what to run.
      A LAN range that is not all private is exit 2, before any change.
  75  --upgrade: RECOVERY REQUIRED. The upgrade could neither finish
      nor roll back. Follow the message and "End states after exit 75"
      in docs/UPGRADE_RECOVERY.md before you run the installer again.
  130 A signal stopped the installer. Read the message above the
      status, then run the same command again.
  Any other non-zero status: a command failed; the message names it.

EXAMPLES:
  # Simplest: auto-detect LAN + use pre-built binary at target/release/warden
  sudo $0 --yes

  # Build from source on the target, explicit LAN CIDR
  sudo $0 --build-from-source --lan-cidr 192.168.1.0/24 --yes

  # Upgrade an existing install from the unpacked release bundle
  sudo $0 --upgrade --binary ./warden

  # ... or from a source checkout, after git pull + cargo build --release
  sudo $0 --upgrade

  # Preview without touching anything
  sudo $0 --dry-run
EOF
}

# Returns 1 for BOTH "the operator declined" and "the read failed". Callers
# cannot tell those apart, so every caller must establish that /dev/tty is
# openable before getting here — see have_tty().
confirm() {
	local prompt="$1" ans
	printf '%s [y/N] ' "$prompt"
	read -r ans </dev/tty || return 1
	[[ $ans =~ ^[Yy] ]]
}

# Can confirm() read an answer? An actual OPEN of /dev/tty, not `-r` and not
# `-t 0`: see the terms prompt in main() for why.
have_tty() { (: </dev/tty) 2>/dev/null; }

run() {
	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s %s\n' "$C_Y" "$C_R" "$*"
	else
		"$@"
	fi
}

detect_distro() {
	[[ -f /etc/os-release ]] || {
		echo unknown
		return
	}
	# shellcheck disable=SC1091
	. /etc/os-release
	echo "${ID:-unknown}"
}

detect_distro_version() {
	[[ -f /etc/os-release ]] || {
		echo 0
		return
	}
	# shellcheck disable=SC1091
	. /etc/os-release
	echo "${VERSION_ID:-0}"
}

# Which package-manager dialect this host speaks. Everything downstream
# branches on the FAMILY, never on the distro id, so adding a derivative
# (Linux Mint, AlmaLinux, …) is one entry in the case below rather than a
# new branch in every phase.
#
# ID_LIKE is consulted second: derivatives set ID to their own name and
# ID_LIKE to the parent, so `ubuntu` is matched by name while a downstream
# respin nobody enumerated still lands in the right family.
detect_distro_family() {
	local id like
	[[ -f /etc/os-release ]] || {
		echo unknown
		return
	}
	# shellcheck disable=SC1091
	. /etc/os-release
	id="${ID:-unknown}"
	like="${ID_LIKE:-}"
	case "$id" in
		debian | ubuntu | raspbian | linuxmint | pop)
			echo debian
			return
			;;
		fedora | rhel | centos | rocky | almalinux)
			echo rhel
			return
			;;
	esac
	case " $like " in
		*" debian "* | *" ubuntu "*)
			echo debian
			return
			;;
		*" rhel "* | *" fedora "* | *" centos "*)
			echo rhel
			return
			;;
	esac
	echo unknown
}

# awk may exit early in the ip pipelines: their few lines fit in the pipe buffer.
detect_lan_iface() {
	ip -4 route show default 2>/dev/null | awk '{print $5; exit}'
}

detect_lan_cidr() {
	# The "proto kernel scope link" route is the network CIDR for
	# the interface carrying the default route — no bitwise math needed.
	local iface
	iface=$(detect_lan_iface) || return 1
	[[ -n $iface ]] || return 1
	ip -4 route show dev "$iface" 2>/dev/null |
		awk '/proto kernel.*scope link/ {print $1; exit}'
}

detect_lan_ip() {
	local iface
	iface=$(detect_lan_iface) || return 1
	[[ -n $iface ]] || return 1
	ip -4 addr show dev "$iface" 2>/dev/null |
		awk '/inet /{print $2; exit}' |
		cut -d/ -f1
}

port_53_holder() {
	# Returns the ss line for whatever is listening on :53, or empty.
	# Read all of ss and keep the first match: an early exit closes the pipe on ss.
	ss -tulnp 2>/dev/null | awk '$5 ~ /:53$/ && !n++'
}

# The ss line for a :53 listener that is not a systemd-resolved stub
# address, or empty. Turning the stub off frees only 127.0.0.53 and .54, in
# the scoped and unscoped forms resolved_stub_active matches.
port_53_other_holder() {
	ss -tulnp 2>/dev/null | awk '$5 ~ /:53$/ && $5 !~ /^127\.0\.0\.5[34](%[^:]+)?:53$/ && !n++'
}

# The needle must tolerate the INTERFACE SCOPE. `ss` renders a loopback
# listener as `127.0.0.53%lo:53`, not `127.0.0.53:53` — measured on
# the lab host (Fedora 44, systemd 259, iproute2 6.17.0), where the
# literal form matched zero lines while resolved was demonstrably active and
# holding the port. The installer then fell through to the generic
# "port 53 is already in use" refusal and told the operator to stop
# dnsmasq/bind9/pihole, none of which was the holder. A hard install blocker
# on stock Fedora, which is a supported target.
#
# It had never fired, and the comment below already predicted why: the
# Debian CT has no systemd-resolved at all. the lab host looked like a
# working precedent and was not — its stub was disabled by a HAND-written
# /etc/systemd/resolved.conf.d/99-no-stub.conf, so this function returned
# false for the right reason and the broken branch stayed unvisited.
#
# 127.0.0.54 is matched too: `DNSStubListener=` governs the proxy stub on
# .54 as well as the stub on .53, so either address being bound means the
# same setting is the thing holding port 53.
resolved_stub_active() {
	systemctl is-active --quiet systemd-resolved.service 2>/dev/null || return 1
	ss -tulnp 2>/dev/null | grep -E '127\.0\.0\.5[34](%[^:[:space:]]+)?:53' >/dev/null
}

# Silencing the stub listener frees port 53, but it also kills the only
# nameserver `/etc/resolv.conf` knows about when that file is the symlink
# systemd-resolved installs by default:
#
#     /etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf
#     nameserver 127.0.0.53          <- nothing listens here any more
#
# Whether that breaks the host depends entirely on nsswitch, which is why
# it has stayed invisible:
#
#     Fedora 44        hosts: files myhostname resolve [!UNAVAIL=return] dns
#                      `resolve` = nss-resolve, which reaches resolved over
#                      D-Bus and never reads resolv.conf. Nothing breaks.
#     Debian / Ubuntu  hosts: files dns
#                      glibc reads resolv.conf and queries a dead address.
#                      DNS is gone for the whole host.
#
# Measured 2026-08-08: `ubuntu:24.04` ships `files dns`, and Ubuntu runs
# systemd-resolved by default — so on a target this installer claims to
# support, Phase 1 could leave the machine with no resolver and Phase 2's
# `apt-get update` would be the first thing to trip over it. (The Debian CT
# in the lab never hit this: it has no systemd-resolved at all, so
# `resolved_stub_active` returns false and this path never runs. Latent on
# Debian, live on Ubuntu.)
#
# The repoint is deliberately narrow. It fires only when resolv.conf is a
# symlink to the stub file — a hand-authored `/etc/resolv.conf` is the
# operator's, and we do not touch it — and only when the uplink file
# actually names a server, because swapping one empty resolver for another
# is the same dead end by a different path.
repoint_resolv_conf_off_stub() {
	local target
	target=$(readlink -f "$SYSTEM_RESOLV_CONF" 2>/dev/null || true)
	# Not the stub symlink → operator-managed, or already pointed elsewhere.
	[[ $target == "$RESOLVED_STUB_RESOLV" ]] || return 0

	if ! grep -qE '^[[:space:]]*nameserver[[:space:]]+[^[:space:]]' \
		"$RESOLVED_UPLINK_RESOLV" 2>/dev/null; then
		warn "$SYSTEM_RESOLV_CONF points at the stub we just silenced, and"
		warn "$RESOLVED_UPLINK_RESOLV names no server — leaving it alone."
		warn "This host may have no DNS until purge-warden is listening."
		return 0
	fi

	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s after the restart: relink %s → %s, only if it still resolves to %s\n' \
			"$C_Y" "$C_R" "$SYSTEM_RESOLV_CONF" "$RESOLVED_UPLINK_RESOLV" "$RESOLVED_STUB_RESOLV"
		return 0
	fi
	# The record first: a stop between the two lines leaves the stub link,
	# which uninstall.sh leaves alone, never an unrecorded uplink link.
	printf '%s\n' "$RESOLVED_RELINK_MARKER" >>"$RESOLVED_DROPIN"
	ln -sf "$RESOLVED_UPLINK_RESOLV" "$SYSTEM_RESOLV_CONF"
	ok "repointed $SYSTEM_RESOLV_CONF at the uplink servers (was the silenced stub)"
}

disable_resolved_stub() {
	step "Phase 3.8: Disable the systemd-resolved stub listener"
	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s write %s (DNSStubListener=no)\n' "$C_Y" "$C_R" "$RESOLVED_DROPIN"
		printf '  %s[dry]%s systemctl restart systemd-resolved\n' "$C_Y" "$C_R"
		repoint_resolv_conf_off_stub
		return
	fi
	install -m 0755 -d "$(dirname "$RESOLVED_DROPIN")"
	cat >"$RESOLVED_DROPIN" <<-EOF
		# Installed by purge-warden install.sh
		# Disables the 127.0.0.53:53 stub listener so purge-warden can bind port 53.
		[Resolve]
		DNSStubListener=no
	EOF
	systemctl restart systemd-resolved.service
	# Order matters: resolved must have reloaded before we trust the uplink
	# file, and the symlink must be correct before Phase 5: warden init reads
	# the upstream from /etc/resolv.conf.
	repoint_resolv_conf_off_stub
	ok "disabled systemd-resolved stub listener"
}

# On an SELinux host a file's security context is derived from policy for
# its PATH, and `install` copying out of a build tree does not apply it —
# the copy inherits the context of wherever it came from. systemd refuses
# to execute a unit file whose context it does not recognise, so a unit
# dropped in with the wrong label fails to start with a message that says
# nothing about SELinux.
#
# restorecon just asks the policy what the label should be and sets it. It
# is a no-op on a host where SELinux is disabled, so there is no need to
# check enforcement state — only that the tool exists (policycoreutils is
# not guaranteed on a minimal image).
restore_selinux_context() {
	[[ $DISTRO_FAMILY == "rhel" ]] || return 0
	command -v restorecon >/dev/null 2>&1 || return 0
	local p
	for p in "$@"; do
		[[ -e $p ]] || continue
		run restorecon -F "$p"
	done
}

# Debian ships no firewall enabled by default; Fedora and RHEL ship
# firewalld active, and its default zone does NOT permit DNS. Without this
# the daemon comes up healthy, answers itself, and is unreachable from the
# LAN it was installed to serve — a failure that looks like a warden bug
# and is not.
#
# --add-service=dns covers 53/tcp and 53/udp together, so it stays correct
# if the listen port ever gains a transport.
open_dns_in_firewall() {
	[[ $DISTRO_FAMILY == "rhel" ]] || return 0
	command -v firewall-cmd >/dev/null 2>&1 || return 0
	systemctl is-active --quiet firewalld 2>/dev/null || {
		log "firewalld installed but not running — nothing to open"
		return 0
	}
	if firewall-cmd --quiet --query-service=dns 2>/dev/null; then
		ok "firewalld already permits DNS"
		return 0
	fi
	run firewall-cmd --permanent --add-service=dns
	run firewall-cmd --reload
	ok_after_run "firewalld: opened 53/tcp + 53/udp in the default zone"
}

# ── Agent access ──────────────────────────────────────────────────────
#
# The binary does the work (`warden agent enable`); the installer asks,
# calls it as the daemon user and opens the firewall. It never writes the
# config, never restarts the daemon, and never lets the .env block into
# the install log, which the tee in main() copies every byte of stdout and
# stderr into.

# An IPv4 octet, as the agent checks below read one: no leading zero.
AGENT_OCTET='(0|[1-9][0-9]{0,2})'

# An agent listen the installer offers: IPv4 address and port, not a
# wildcard, not loopback (a same-host agent runs warden agent enable with
# --loopback itself), not multicast or reserved (224.0.0.0 and up). The
# port is 1024-65535 because the binary's bind check runs as purge-warden,
# which cannot bind below 1024.
agent_listen_ok() {
	local o=$AGENT_OCTET
	[[ $1 =~ ^$o\.$o\.$o\.$o:([1-9][0-9]{0,4})$ ]] || return 1
	((BASH_REMATCH[1] < 224 && BASH_REMATCH[2] <= 255 && BASH_REMATCH[3] <= 255 && BASH_REMATCH[4] <= 255)) &&
		((BASH_REMATCH[1] != 0 && BASH_REMATCH[1] != 127)) &&
		((BASH_REMATCH[5] >= 1024 && BASH_REMATCH[5] <= 65535))
}

# The agent's allow list, as the binary's validator takes it: IPv4
# a.b.c.d/prefix entries, comma-separated, octets without a leading zero, a
# prefix from 1 to 32 (no /0, which would admit every address), and no
# host bits below the prefix. The prefix may have a leading zero (/08):
# the binary reads it as a number too, so the two agree.
agent_cidr_list_ok() {
	local o=$AGENT_OCTET list="$1," part ip mask
	while [[ -n $list ]]; do
		part=${list%%,*} list=${list#*,}
		[[ $part =~ ^$o\.$o\.$o\.$o/([0-9]{1,2})$ ]] || return 1
		((BASH_REMATCH[1] <= 255 && BASH_REMATCH[2] <= 255 && BASH_REMATCH[3] <= 255 && BASH_REMATCH[4] <= 255)) || return 1
		((10#${BASH_REMATCH[5]} >= 1 && 10#${BASH_REMATCH[5]} <= 32)) || return 1
		ip=$(((BASH_REMATCH[1] << 24) | (BASH_REMATCH[2] << 16) | (BASH_REMATCH[3] << 8) | BASH_REMATCH[4]))
		mask=$(((0xFFFFFFFF << (32 - 10#${BASH_REMATCH[5]})) & 0xFFFFFFFF))
		(((ip & ~mask) == 0)) || return 1
	done
}

# Is the list a valid agent allow list with every entry inside RFC 1918 or
# link-local space? A subnet read off the default route can be a
# provider's public range, shared with other tenants: it is no trust
# boundary to write unasked.
private_cidr_list() {
	local list="$1," part a b c d p
	agent_cidr_list_ok "$1" || return 1
	while [[ -n $list ]]; do
		part=${list%%,*} list=${list#*,}
		IFS=./ read -r a b c d p <<<"$part"
		a=$((10#$a)) b=$((10#$b)) c=$((10#$c)) d=$((10#$d)) p=$((10#$p))
		((a == 10 && p >= 8)) || ((a == 172 && b >= 16 && b <= 31 && p >= 12)) ||
			((a == 192 && b == 168 && p >= 16)) || ((a == 169 && b == 254 && p >= 16)) || return 1
	done
}

# The command that turns agent access on, for an operator to run later.
# $1: IP:PORT (empty: this host's LAN address, default port); $2: the
# allow list, or empty to leave it out: the binary then keeps a list the
# config already has, so the advice never widens it.
agent_command() {
	local listen=${1:-} ip
	if [[ -z $listen ]]; then
		ip=$(detect_lan_ip || true)
		listen="${ip:-ADDR}:$AGENT_PORT_DEFAULT"
	fi
	printf 'warden agent enable --listen %s' "$listen"
	[[ -z ${2:-} ]] || printf ' --allow-from %s' "$2"
	[[ ${AGENT_LEVEL:-read-only} == read-only ]] || printf ' --level %s' "$AGENT_LEVEL"
	[[ ${AGENT_LOGS:-no} == no ]] || printf ' --logs yes'
	[[ -z $AGENT_EXPIRES ]] || printf ' --expires %s' "$AGENT_EXPIRES"
	printf '\n'
}

# Is the config one this run did not write: kept, upgraded, or the legacy
# layout, whose directory is also where the .env block would go?
agent_config_kept() {
	[[ $UPGRADE == "true" || $ADOPT_CONFIG == "true" ]] ||
		[[ $(resolve_installed_config || true) == "$LEGACY_CONFIG_PATH" ]]
}

# The agent's allow list, only on a config this run wrote: --agent-allow-from
# as given, else the DNS clients' list (--lan-cidr or the detected subnet)
# when every entry is private. That list may be wide, as a VPN's
# 100.64.0.0/10, or a provider's public range: no admin allow list to write
# unasked. Empty otherwise.
agent_advice_cidr() {
	! agent_config_kept || return 0
	if [[ -n $AGENT_ALLOW_FROM ]]; then
		printf '%s' "$AGENT_ALLOW_FROM"
	elif private_cidr_list "$LAN_CIDR"; then
		printf '%s' "$LAN_CIDR"
	fi
}

# --agent-access takes the DNS clients' list as the agent's allow list only
# when every entry is private: exit 2, before any host change, otherwise.
# $1: where the list came from.
agent_lan_refuse() {
	[[ $AGENT_ACCESS == "true" && -z $AGENT_ALLOW_FROM ]] || return 0
	! private_cidr_list "$LAN_CIDR" || return 0
	err "--agent-access: the LAN range $LAN_CIDR ($1) is not a private allow list (each entry RFC 1918 or link-local, no /0, no leading zero in an octet, no host bits), so it is not written as the agent's allow list unasked; pass --agent-allow-from"
	exit 2
}

# With --agent-access, an exit before the agent step (3 or 5) leaves agent
# access off: the command for later.
agent_left_off() {
	[[ $AGENT_ACCESS == "true" ]] || return 0
	printf '  Agent access was left off. Once DNS works, run: %s%s%s\n\n' "$C_B" "$(agent_command "$AGENT_LISTEN" "$(agent_advice_cidr)")" "$C_R"
}

# One line, read from no terminal. An installed config with agent access on
# gets the off command: the on command would move a listener set elsewhere.
# Only the [api] table counts, up to the first other header such as
# [[api.credentials]]. The dump stays in this function; only the address
# leaves it.
agent_hint_line() {
	local cfg out line on=no n=0 at="" re='^listen = "((\[[0-9A-Fa-f:.]+\]|[0-9.]+):[0-9]{1,5})"$'
	if cfg=$(resolve_installed_config); then
		out=$(timeout 15 "$BINARY_DEST" --config "$cfg" config show --section api 2>/dev/null) || out=""
		while IFS= read -r line; do
			if [[ $line == "["* && $line != "[api]" ]]; then
				break
			elif [[ $line == "mcp_enabled = true" ]]; then
				on=yes
			elif [[ $line == "listen = "* ]]; then
				n=$((n + 1))
				if [[ $line =~ $re ]]; then at=${BASH_REMATCH[1]}; fi
			fi
		done <<<"$out"
	fi
	if [[ $on == yes && $n == 1 && -n $at ]]; then
		printf 'Agent access is on at %s; `warden agent disable` turns it off.\n' "$at"
		return 0
	fi
	printf 'Agent access: `%s` turns it on, `warden agent disable` turns it off.\n' \
		"$(agent_command "$AGENT_LISTEN" "$(agent_advice_cidr)")"
}

# The step was asked for and cannot be done: the reason, the command, exit 7.
# A preview reports the same and goes on. $1: reason; $2: listen; $3: list.
agent_refuse() {
	warn "$1"
	printf '  Agent access is off. To turn it on, run: %s%s%s\n' "$C_B" "$(agent_command "${2:-}" "${3:-}")" "$C_R"
	[[ $DRY_RUN == "true" ]] || exit 7
}

# $1: where the .env block was to be. The binary creates it with O_EXCL,
# so anything else there was put there by someone else.
agent_env_swapped() {
	warn "$1 is not a regular file; do not copy it. Rotate the agent credential: warden credential replace agent"
}

# $1: the .env block the binary wrote.
agent_env_copy() {
	printf "  Copy it to the agent's host, then delete it: %ssudo rm %s%s\n" "$C_D" "$1" "$C_R"
}

# Whether the capture directory's file system is memory-backed.
agent_run_dir_tmpfs() {
	[[ $(stat -f -c %T -- "$AGENT_RUN_DIR" 2>/dev/null) == tmpfs ]]
}

# The client lines of `warden agent enable` stdout, read on stdin, as the
# step shows them: from AGENT_CLIENT_HEAD up to the first line of the
# firewall block, then AGENT_DATA_LEAVES, each non-empty line indented two
# spaces and stripped of control characters (the binary's text is data here). Nothing
# unless both lines are there. Every firewall block starts with "Firewall: "
# (firewall.rs) and ends right before DATA_LEAVES (render in setup.rs).
# shortcut: awk -v reads backslash escapes; the check keeps both texts free of them.
agent_client_lines() {
	awk -v head="$AGENT_CLIENT_HEAD" -v leaves="$AGENT_DATA_LEAVES" '
		$0 == head { on = 1 }
		!on { next }
		$0 == leaves { found = 1; exit }
		/^Firewall: / { fw = 1 }
		!fw { line = $0; gsub(/[[:cntrl:]]/, "", line); buf = buf (line == "" ? "" : "  " line) "\n" }
		END { if (found) { sub(/\n+$/, "\n", buf); printf "%s\n  %s\n", buf, leaves } }'
}

# ask VAR PROMPT DEFAULT: one answer from /dev/tty into VAR; an empty
# answer takes DEFAULT. Returns 1 at end of input. Callers check have_tty
# first, as for confirm.
ask() {
	local ans
	if [[ -n $3 ]]; then printf '%s [%s] ' "$2" "$3"; else printf '%s: ' "$2"; fi
	read -r ans </dev/tty || return 1
	printf -v "$1" '%s' "${ans:-$3}"
}

# The firewalld zone that holds an address: the zone of the interface that
# has it, else the default zone. Empty when firewalld names neither.
firewalld_zone_of() {
	local iface zone=""
	iface=$(ip -o -4 addr show to "$1" 2>/dev/null | awk 'NR == 1 {sub(/@.*/, "", $2); print $2}') || iface=""
	[[ -z $iface ]] || zone=$(firewall-cmd --get-zone-of-interface="$iface" 2>/dev/null) || zone=""
	[[ $zone =~ ^[[:alnum:]_.+-]+$ ]] || zone=$(firewall-cmd --get-default-zone 2>/dev/null) || zone=""
	[[ $zone =~ ^[[:alnum:]_.+-]+$ ]] || zone=""
	printf '%s' "$zone"
}

# Open the agent port in firewalld for the allow list only. Each source's
# rule goes to the zone that binds that source, since firewalld sends its
# packets there, else to the zone of the listen address. $1: IP:PORT; $2:
# the comma-separated list. The runtime and the permanent set are each
# asked and added to on their own, with no reload, which would drop the
# operator's runtime-only rules. Returns 1 when a rule was not added, once
# it printed the commands.
# On ufw or an nftables input chain it opens nothing and prints the
# command: a rule in a table of our own cannot accept what another table
# drops, and the operator's ruleset is theirs to edit.
open_agent_port_in_firewall() {
	local port=${1##*:} cidrs=$2 c rule perm ifzone zone zones="" nozone=false out chain
	local -a list added=() missing=()
	IFS=, read -ra list <<<"$cidrs"
	if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
		ifzone=$(firewalld_zone_of "${1%:*}")
		for c in "${list[@]}"; do
			rule="rule family=\"ipv4\" source address=\"$c\" port port=\"$port\" protocol=\"tcp\" accept"
			# shortcut: --get-zone-of-source finds an exact binding only, so a
			# source inside a wider binding of another zone gets its rule in
			# the interface zone, where it does not apply (fails closed);
			# upgrade if operators report it.
			zone=$(firewall-cmd --get-zone-of-source="$c" 2>/dev/null) || zone=""
			[[ $zone =~ ^[[:alnum:]_.+-]+$ ]] || zone=$ifzone
			[[ -n $zone ]] || nozone=true
			[[ -z $zone || ", $zones, " == *", $zone, "* ]] || zones+=${zones:+, }$zone
			for perm in "" --permanent; do
				[[ -n $zone ]] && firewall-cmd ${perm:+"$perm"} --zone="$zone" --quiet --query-rich-rule="$rule" 2>/dev/null && continue
				if [[ -n $zone ]] && run firewall-cmd ${perm:+"$perm"} --zone="$zone" --add-rich-rule="$rule"; then
					added+=("firewall-cmd ${perm:+$perm }--zone=$zone --remove-rich-rule='$rule'")
				else
					missing+=("firewall-cmd ${perm:+$perm }--zone=${zone:-ZONE} --add-rich-rule='$rule'")
				fi
			done
		done
		if ((${#missing[@]})); then
			[[ $nozone == "false" ]] || warn "firewalld names no zone for ${1%:*}; put the zone of its interface for ZONE"
			warn "agent access is set up, but the firewalld rule was not added. To add it, run:"
			for c in "${missing[@]}"; do printf '    %s%s%s\n' "$C_B" "$c" "$C_R"; done
		elif ((${#added[@]})); then
			ok_after_run "firewalld: opened TCP $port to $cidrs only (zone $zones)"
		else
			ok "firewalld already allows TCP $port from $cidrs (zone $zones)"
		fi
		if [[ $DRY_RUN != "true" ]]; then
			for c in "${added[@]}"; do printf '  To close it: %s%s%s\n' "$C_D" "$c" "$C_R"; done
		fi
		return $((${#missing[@]} > 0))
	fi
	out=$(ufw status 2>/dev/null || true)
	if [[ $out == "Status: active"* ]]; then
		warn "ufw is active; the installer opened nothing for TCP $port. To allow the agent:"
		for c in "${list[@]}"; do
			printf '    %sufw allow proto tcp from %s to any port %s%s\n' "$C_B" "$c" "$port" "$C_R"
		done
		return 0
	fi
	# The first filter chain on the input hook of an ip or inet table; "-"
	# when only another family hooks input.
	out=$(nft list chains 2>/dev/null || true)
	chain=$(awk '$1 == "table" {t = $2 " " $3} $1 == "chain" {c = $2}
		/type filter hook input/ {if (t ~ /^(ip|inet) /) {print t " " c; found = 1; exit} other = 1}
		END {if (!found && other) print "-"}' <<<"$out")
	if [[ $chain == "-" ]]; then
		warn "nftables hooks input; the installer opened nothing for TCP $port. Allow TCP $port from $cidrs in your input chain."
		return 0
	fi
	if [[ -n $chain ]]; then
		warn "nftables has an input chain ($chain); the installer opened nothing for TCP $port. If it drops the agent's traffic, allow it:"
		for c in "${list[@]}"; do
			printf '    %snft insert rule %s ip saddr %s tcp dport %s accept%s\n' "$C_B" "$chain" "$c" "$port" "$C_R"
		done
		return 0
	fi
	log "no firewalld, ufw or nftables input chain on this host: nothing to open"
}

# The prompt's questions, for agent_access_step: they set its listen and
# cidr, and AGENT_LEVEL and AGENT_LOGS. cidr comes in as the default allow
# list; empty means it offers none, and then no default address either. An
# invalid answer asks again; end of input returns 1, which counts as No.
agent_questions() {
	local def="" addr port allow level
	[[ -z $cidr ]] || def=$(detect_lan_ip || true)
	while :; do
		ask addr "Address" "$def" || return 1
		agent_listen_ok "$addr:$AGENT_PORT_DEFAULT" && break
		warn "not an IPv4 address the agent can use (not 0.0.0.0, 127.x, or 224.0.0.0 and up): $addr"
	done
	while :; do
		ask port "Port" "$AGENT_PORT_DEFAULT" || return 1
		agent_listen_ok "$addr:$port" && break
		warn "the port must be from 1024 to 65535: $port"
	done
	listen="$addr:$port"
	while :; do
		ask allow "Allow from" "$cidr" || return 1
		agent_cidr_list_ok "$allow" && break
		warn "expected a.b.c.d/prefix, or several comma-separated: no /0 entry, no leading zero in an octet, no host bits below the prefix (192.168.1.0/24, not 192.168.1.5/24): $allow"
	done
	cidr=$allow
	while :; do
		ask level "Level, read-only or ask-for-approval" "read-only" || return 1
		[[ $level == read-only || $level == ask-for-approval ]] && break
		warn "expected read-only or ask-for-approval: $level"
	done
	AGENT_LEVEL=$level
	if confirm "May the agent read the query log?"; then AGENT_LOGS=yes; else AGENT_LOGS=no; fi
}

# The last step of a fresh install, after the DNS check. It asks only with
# a terminal, without --yes and without --agent-access; the default is No.
agent_access_step() {
	step "Agent access"
	local cidr listen=$AGENT_LISTEN addr interactive=false cfg envf="" cmd out outf=/dev/null slice="" rc=0 reload_failed=false uncertain=false withheld=false mode
	local -a args
	# A kept config is the operator's: its [api] may hold an allow list or a
	# REST listen that this step would override.
	if agent_config_kept; then
		[[ $AGENT_ACCESS == "true" ]] || {
			agent_hint_line
			return 0
		}
		agent_refuse "--agent-access: this install kept the config it found, and the installer turns agent access on only in a config it wrote. The config was not changed."
		return 0
	fi
	cidr=$(agent_advice_cidr)
	if [[ $AGENT_ACCESS != "true" ]]; then
		if [[ $DRY_RUN == "true" ]]; then
			printf '  %s[dry]%s with a terminal and without --yes, would ask: Allow an AI agent to manage this Warden? [y/N] (default No)\n' "$C_Y" "$C_R"
			return 0
		fi
		if [[ $YES == "true" ]] || ! have_tty || ! confirm "Allow an AI agent to manage this Warden?" || ! agent_questions; then
			log "agent access: off"
			agent_hint_line
			return 0
		fi
		interactive=true
	else
		# cidr is not empty here: agent_lan_refuse, in validate_agent_flags
		# and in preflight, exits 2 on a LAN range that is not all private.
		if [[ -z $listen ]]; then
			addr=$(detect_lan_ip || true)
			listen=${addr:+$addr:$AGENT_PORT_DEFAULT}
		fi
		if ! agent_listen_ok "$listen"; then
			agent_refuse "--agent-access: no usable LAN address for the agent (${listen:-none found}); pass --agent-listen" "" "$cidr"
			return 0
		fi
	fi

	if ! cfg=$(resolve_installed_config); then
		if [[ $DRY_RUN != "true" ]]; then
			agent_refuse "no config found for agent access" "$listen" "$cidr"
			return 0
		fi
		cfg="$CONFIG_PATH"
	fi
	local level=${AGENT_LEVEL:-read-only} logs=${AGENT_LOGS:-no}
	args=(agent enable --listen "$listen" --allow-from "$cidr" --level "$level" --logs "$logs")
	[[ -z $AGENT_EXPIRES ]] || args+=(--expires "$AGENT_EXPIRES")
	if [[ $interactive == "false" ]]; then
		# Defense in depth behind agent_config_kept, which already skips the
		# legacy layout: a config root is archived by `warden config backup`,
		# so the token file must never sit in one.
		if [[ $(dirname "$cfg") -ef $AGENT_ENV_DIR ]]; then
			agent_refuse "--agent-access: the config $cfg is in $AGENT_ENV_DIR, where the agent's .env block would be written" "$listen" "$cidr"
			return 0
		fi
		envf="$AGENT_ENV_DIR/.warden-agent-env-$(date +%Y%m%d-%H%M%S)"
		args+=(--env-file "$envf")
	fi
	cmd="$BINARY_DEST --config $(printf '%q' "$cfg")$(printf ' %q' "${args[@]}")"

	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s su -s /bin/bash purge-warden -c "%s" < /dev/null (the .env block to that new mode-0600 file, never to this log)\n' \
			"$C_Y" "$C_R" "$cmd"
		open_agent_port_in_firewall "$listen" "$cidr" || true
		return 0
	fi

	log "running warden agent enable as purge-warden"
	# stdout carries the .env block and stderr never does. The redirects
	# run left to right: stderr joins the capture, then stdout goes to the
	# terminal or a root-only file on tmpfs, so the block never reaches the
	# install log.
	if [[ $interactive == "true" ]]; then
		out=$(su -s /bin/bash purge-warden -c "$cmd" < /dev/null 2>&1 >/dev/tty) || rc=$?
	else
		if agent_run_dir_tmpfs && AGENT_OUT_DIR=$(mktemp -d "$AGENT_RUN_DIR/purge-warden-install.XXXXXXXX" 2>/dev/null); then
			outf=$AGENT_OUT_DIR/stdout
		else
			AGENT_OUT_DIR=""
		fi
		out=$(su -s /bin/bash purge-warden -c "$cmd" < /dev/null 2>&1 >"$outf") || rc=$?
		if [[ -n $AGENT_OUT_DIR ]]; then
			slice=$(agent_client_lines < "$outf") || slice=""
			rm -rf -- "$AGENT_OUT_DIR" || :
			AGENT_OUT_DIR=""
		fi
	fi
	# The contract's sign that the write committed and the reload failed:
	# exit 1 with `warden reload` in the message (exit 2 wrote nothing).
	# The sign that the commit may or may not have landed: exit 1 with
	# "config state is uncertain". Both read before the guard below can
	# replace the message.
	if ((rc == 1)) && [[ $out == *"warden reload"* ]]; then reload_failed=true; fi
	if ((rc == 1)) && [[ $out == *"config state is uncertain"* ]]; then uncertain=true; fi
	# Should a token ever reach stderr, it still stays out of the log.
	if [[ $out == *wmc1_* || $out =~ [0-9a-fA-F]{64} ]]; then
		out='(output withheld: it held a credential)'
		withheld=true
	fi
	[[ -z $out ]] || printf '  %s\n' "${out//$'\n'/$'\n'  }"
	# The client lines get the same guard, on their own.
	if [[ $slice == *wmc1_* || $slice =~ [0-9a-fA-F]{64} ]]; then
		slice='  (the client lines are withheld: they held a credential)'
	fi

	# The binary's stdout reached the terminal (interactive) or a file read
	# once (unattended): only the unattended lines say what it said there.
	if ((rc == 0)); then
		if [[ $interactive == "true" ]]; then
			ok "agent access set up; the lines above say how an agent connects"
		else
			ok "agent access set up at $listen, allow_from $cidr, level $level, query log $logs"
			printf '  To confirm agent access is live: warden status, and the daemon log.\n'
		fi
		if [[ -n $envf && -f $envf && ! -L $envf ]]; then
			mode=$(stat -c '0%a, owner %U' -- "$envf" 2>/dev/null) || mode="unknown"
			printf '  The .env block for the agent is in %s%s%s (mode %s).\n' "$C_B" "$envf" "$C_R" "$mode"
			[[ $mode == "0600, owner purge-warden" ]] ||
				warn "$envf should be mode 0600 and owned by purge-warden; check who can read it before you copy it"
			agent_env_copy "$envf"
		elif [[ -n $envf && (-e $envf || -L $envf) ]]; then
			agent_env_swapped "$envf"
		elif [[ -n $envf ]]; then
			printf '  No new secret was issued (the binary wrote no .env block): the credential agent exists. To give it a new one: warden credential replace agent\n'
		fi
		[[ -z $slice ]] || printf '\n%s\n' "$slice"
		# Last, so a firewall failure leaves the lines above in place.
		open_agent_port_in_firewall "$listen" "$cidr" || exit 7
		return 0
	fi
	# No restart: it would stop answering DNS until the blocklists load.
	if [[ $uncertain == "true" ]]; then
		if [[ -n $envf && -f $envf && ! -L $envf ]]; then
			warn "the config write is uncertain: run warden credential list; if credential agent is listed, the .env block in $envf is its secret, else delete $envf"
		else
			warn "the config write is uncertain: run warden credential list; if credential agent is listed, warden credential replace agent gives it a new secret"
			[[ -z $envf || ! (-e $envf || -L $envf) ]] || agent_env_swapped "$envf"
		fi
		printf '  The firewall was not changed.\n'
		exit 7
	fi
	if [[ $reload_failed == "true" ]] || [[ -n $envf && -f $envf && ! -L $envf ]]; then
		# A kept file with no reason to read (withheld, or another exit):
		# the commit landed, or its state is uncertain.
		if [[ $reload_failed == "true" && ! ($withheld == "true" && -f $envf && ! -L $envf) ]]; then
			warn "agent access is written to the config, but the reload failed (warden exit $rc)"
		else
			warn "the config was written, or its state is uncertain (warden exit $rc): run warden credential list; if credential agent is listed, the .env block in $envf is its secret, else delete $envf"
		fi
		if [[ $interactive == "true" ]]; then
			printf '  If a token is shown above, keep it: it is not shown again.\n'
		elif [[ -f $envf && ! -L $envf ]]; then
			# Only after the reload-failed line: the other one names the file.
			if [[ $reload_failed == "true" && $withheld == "false" ]]; then
				printf '  The .env block is in %s.\n' "$envf"
				agent_env_copy "$envf"
			fi
		elif [[ -e $envf || -L $envf ]]; then
			agent_env_swapped "$envf"
		else
			printf '  No new secret was issued (the binary wrote no .env block).\n'
		fi
		# A failed reload's own lines name the reason and `warden reload`.
		[[ $out == *"warden reload"* ]] || printf '  Once the cause is fixed, run: %swarden reload%s\n' "$C_B" "$C_R"
		printf '  The firewall was not changed.\n'
		exit 7
	fi
	agent_refuse "agent access is not on (warden exit $rc); the message above says why. The firewall was not changed." "$listen" "$cidr"
}

# The agent flags, refused before any host change: get.sh's --preflight-only
# runs this too. Exit 2, as for every bad argument.
validate_agent_flags() {
	if [[ $AGENT_ACCESS != "true" ]]; then
		[[ -n $AGENT_LISTEN$AGENT_ALLOW_FROM$AGENT_LEVEL$AGENT_LOGS$AGENT_EXPIRES ]] || return 0
		err "--agent-listen, --agent-allow-from, --agent-level, --agent-logs and --agent-expires need --agent-access"
		exit 2
	fi
	if [[ $UPGRADE == "true" ]]; then
		err "--agent-access is for a fresh install; --upgrade keeps the config as it is"
		printf '  %s\n' "$(agent_hint_line)"
		exit 2
	fi
	if [[ -n $AGENT_LISTEN ]] && ! agent_listen_ok "$AGENT_LISTEN"; then
		err "--agent-listen $AGENT_LISTEN: expected IPV4:PORT with a port from 1024 to 65535, not 0.0.0.0, not 127.x, not 224.0.0.0 and up (an agent on this host: warden agent enable --loopback)"
		exit 2
	fi
	# A public range is allowed: it is given, not derived, and the binary
	# warns about it.
	if [[ -n $AGENT_ALLOW_FROM ]] && ! agent_cidr_list_ok "$AGENT_ALLOW_FROM"; then
		err "--agent-allow-from $AGENT_ALLOW_FROM: expected a.b.c.d/prefix, or several comma-separated: no /0 entry, no leading zero in an octet, no host bits below the prefix (192.168.1.0/24, not 192.168.1.5/24)"
		exit 2
	fi
	[[ -z $LAN_CIDR ]] || agent_lan_refuse "from --lan-cidr"
	if [[ ! ${AGENT_LEVEL:-read-only} =~ ^(read-only|ask-for-approval)$ ]]; then
		err "--agent-level $AGENT_LEVEL: expected read-only or ask-for-approval"
		exit 2
	fi
	if [[ ! ${AGENT_LOGS:-no} =~ ^(yes|no)$ ]]; then
		err "--agent-logs $AGENT_LOGS: expected yes or no"
		exit 2
	fi
	if [[ -n $AGENT_EXPIRES && ! $AGENT_EXPIRES =~ ^(never|[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01]))$ ]]; then
		err "--agent-expires $AGENT_EXPIRES: expected YYYY-MM-DD or never"
		exit 2
	fi
}

# First line of a dig answer that is an ADDRESS rather than dig's prose.
#
# Both callers merge stderr into the answer (`2>&1`), so a failed lookup puts
# ";; connection timed out …" exactly where an address would be — non-empty,
# and not 0.0.0.0. A caller testing only for emptiness reports a dead
# resolver as a healthy one.
#
# It scans instead of taking line 1 because warnings (";; Truncated, retrying
# in TCP mode.") and CNAMEs precede the A record. Pinning position would turn
# a working install into a reported failure, which is the same defect facing
# the other way.
first_ipv4() {
	local line
	while IFS= read -r line; do
		if [[ $line =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
			printf '%s' "$line"
			return 0
		fi
	done <<<"$1"
	return 1
}

validate_cidr() {
	# Loose check: octets.octets.octets.octets/prefix, not a full validator.
	[[ $1 =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/[0-9]{1,2}$ ]]
}

# A comma-separated list of them, for --lan-cidr.
#
# Kept SEPARATE from validate_cidr rather than teaching that function to
# accept lists: its name promises one CIDR, and a predicate that quietly
# starts accepting more is how a validator stops validating.
#
# The list form exists because a dual-homed host is the normal case, not the
# exotic one — the lab host answers on 10.10.1.5/24 (LAN) and
# 100.64.0.7/32 (tailnet), and with only the LAN range every query arriving
# over the VPN is REFUSED. `warden init --allow-from` has always taken a
# comma-separated list; it was only this flag that could not express one.
#
# An empty element fails rather than being skipped: "10.0.0.0/8," is a typo,
# and accepting it would install a narrower policy than the operator wrote
# while reporting success.
#
# Split by hand, NOT with `local IFS=,` + `for part in $1`. That was the
# first version and it passed the trailing-comma case: word splitting drops
# trailing empty fields, so "10.0.0.0/8," is one valid element and the
# paragraph above was describing behaviour the code did not have. The gate
# arm caught it, which is the whole argument for writing the arm before
# trusting the comment.
validate_cidr_list() {
	local list="$1" part
	[[ -n $list ]] || return 1
	while [[ $list == *,* ]]; do
		part="${list%%,*}"
		list="${list#*,}"
		validate_cidr "$part" || return 1
	done
	validate_cidr "$list"
}

# Returns free space in MB on the filesystem holding $1, or 0 if the path
# doesn't exist (in which case we fall back to the parent directory).
avail_mb() {
	local path="$1"
	while [[ -n $path && ! -e $path ]]; do
		path=$(dirname "$path")
	done
	df -BM --output=avail "$path" 2>/dev/null | awk 'NR==2 {gsub("M",""); print $1}'
}

check_disk_space() {
	# Minimums are conservative: a release binary is ~10 MB, and cargo's
	# target/ for a clean release build hits ~1.8 GB. The three default lists
	# measured 567,550,866 bytes of bodies. A full refresh holds old bodies,
	# new bodies and the shard spill at once: about 3 x bodies, 1.6 GiB. A
	# host with small custom lists needs much less, so the state dir only warns.
	local need_install_mb=50 need_state_mb=2000 need_build_mb=2000
	local avail state_warned=false

	avail=$(avail_mb "$BINARY_DEST")
	[[ -z $avail ]] && avail=0
	if ((avail < need_install_mb)); then
		die "need ${need_install_mb}M free for $BINARY_DEST, have ${avail}M"
	fi

	avail=$(avail_mb /var/lib/purge-warden)
	[[ -z $avail ]] && avail=0
	if ((avail < need_state_mb)); then
		warn "only ${avail}M free for /var/lib/purge-warden; the default lists need about ${need_state_mb}M during a full refresh"
		state_warned=true
	fi

	if [[ $MODE == "build" ]]; then
		avail=$(avail_mb "$REPO_ROOT/target")
		[[ -z $avail ]] && avail=0
		if ((avail < need_build_mb)); then
			die "need ${need_build_mb}M free in $REPO_ROOT for cargo build, have ${avail}M"
		fi
	fi

	[[ $state_warned == "true" ]] || ok "disk space sufficient"
}

# ── Phase 1: Preflight ────────────────────────────────────────────────

# A release bundle has no source tree to build: name the binary it ships.
bundle_binary_hint() {
	local args=" ${ORIG_ARGS:-} "
	while [[ $args == *" --build-from-source "* ]]; do args=${args// --build-from-source / }; done
	args=${args# }
	args=${args% }
	printf '\n  Pass the binary with --binary PATH. In this release bundle:\n'
	printf '    %ssudo %s %s--binary %s/warden%s\n\n' "$C_B" "$0" "${args:+$args }" "$REPO_ROOT" "$C_R"
}

preflight() {
	step "Phase 1: Preflight"

	if [[ $EUID -eq 0 ]]; then
		ok "running as root (uid 0)"
	else
		# Only reachable in --dry-run (non-dry runs are escalated in main).
		warn "running as uid $EUID — a real install would need root"
	fi

	# systemd is required — we install a .service unit and use systemctl.
	if ! command -v systemctl >/dev/null 2>&1; then
		err "systemctl not found"
		printf '\n  purge-warden is shipped as a systemd unit. Your system appears to use\n'
		printf '  a different init (OpenRC, runit, sysvinit, s6…).\n'
		printf '  Supported: systemd (default on Debian 12+, Ubuntu 16+, modern RHEL/Fedora).\n\n'
		exit 1
	fi
	ok "systemd detected"

	local distro ver
	distro=$(detect_distro)
	ver=$(detect_distro_version)
	DISTRO_FAMILY=$(detect_distro_family)
	case "$DISTRO_FAMILY" in
		debian)
			PKG_MGR="apt-get"
			ok "distro: $distro $ver (debian family)"
			;;
		rhel)
			PKG_MGR="dnf"
			command -v dnf >/dev/null 2>&1 || die "dnf not found on a $distro host"
			ok "distro: $distro $ver (rhel family)"
			;;
		*)
			err "unsupported distro: $distro $ver"
			printf '\n  Supported: Debian 12+, Ubuntu 22.04+, Raspberry Pi OS,\n'
			printf '             Fedora 40+, RHEL 9+ and rebuilds (Rocky, Alma)\n'
			printf '  For anything else (Arch, NixOS, …), install manually — see BUILDING.md.\n\n'
			exit 1
			;;
	esac

	# Network reachability — catches air-gapped hosts and broken DNS before
	# the package manager wastes 30 seconds on a doomed download. getent uses
	# the system resolver (pre-installed everywhere) so we don't depend on
	# curl/dig yet. The host is the one every install needs on any distro:
	# the first start downloads the blocklists from it, so a host that cannot
	# resolve it cannot filter. A per-distro mirror table went stale (Alma and
	# RHEL do not fetch from Fedora's mirrors).
	local connectivity_host="lists.purge.cc"
	if [[ $UPGRADE == "true" && $DRY_RUN == "true" ]]; then
		log "upgrade preview: skipping DNS/network probe (the transaction preview is order-only)"
	fi
	if [[ $UPGRADE != "true" || $DRY_RUN != "true" ]] && ! timeout 5 getent hosts "$connectivity_host" >/dev/null 2>&1; then
		err "cannot resolve $connectivity_host"
		printf '\n  The installer needs internet: %s fetches packages, and the first start\n' "$PKG_MGR"
		printf '  downloads the blocklists from %s.\n' "$connectivity_host"
		printf '  Check your network: %sip -4 route show%s, %sip -4 addr show%s\n' "$C_D" "$C_R" "$C_D" "$C_R"
		printf '  Check DNS:          %scat /etc/resolv.conf%s\n\n' "$C_D" "$C_R"
		exit 1
	fi
	if [[ $UPGRADE != "true" || $DRY_RUN != "true" ]]; then
		ok "DNS and network reachable ($connectivity_host)"
	fi

	# `warden init --upstream` takes plain-DNS addr:port and nothing else; DoH
	# and DoT are configured afterwards, by setting [upstream].mode and
	# rewriting [upstream].servers. An operator mirroring a working config
	# from another box copies THAT form — the URLs — and the installer used to
	# forward them verbatim, install the binary, and only then die inside
	# Phase 5 with the binary already replaced.
	#
	# Refused here, before anything is written, for the same reason the config
	# resolution moved: fail before you mutate, not after.
	#
	# The needle is `://` rather than a full addr:port validator. The binary
	# already does the real validation and does it better; the job here is to
	# catch the ONE mistake that is both common and silent until Phase 5,
	# without inventing a second parser that would reject valid IPv6 forms
	# like [2001:db8::1]:53.
	if [[ $UPSTREAM == *"://"* ]]; then
		err "--upstream takes plain DNS addr:port, not a URL"
		printf '\n  Got:      %s\n' "$UPSTREAM"
		printf '  Expected: %s192.0.2.53:53,192.0.2.54:53%s (addr:port)\n\n' "$C_B" "$C_R"
		printf '  DoH and DoT are configured AFTER the install, by setting\n'
		printf '  %s[upstream].mode%s and rewriting %s[upstream].servers%s in the config.\n' \
			"$C_D" "$C_R" "$C_D" "$C_R"
		printf '  `warden init` only ever writes plain-DNS upstreams.\n\n'
		exit 1
	fi

	# Resolve binary source
	if [[ -z $MODE ]]; then
		local default_bin="$REPO_ROOT/target/release/warden"
		if [[ -x $default_bin ]]; then
			MODE="binary"
			BINARY_PATH="$default_bin"
			ok "found pre-built binary: $BINARY_PATH"
		else
			err "no binary available"
			if [[ -f $REPO_ROOT/Cargo.toml ]]; then
				printf '\n  Either pass --build-from-source to build here,\n'
				printf '  or build first with: %scd %s && cargo build --release%s\n\n' "$C_D" "$REPO_ROOT" "$C_R"
			else
				bundle_binary_hint
			fi
			exit 1
		fi
	elif [[ $MODE == "binary" ]]; then
		[[ -x $BINARY_PATH ]] || die "binary not found or not executable: $BINARY_PATH"
		ok "binary: $BINARY_PATH"
	elif [[ $MODE == "build" ]]; then
		# Refuse here, before get.sh swaps the bundle and before any package.
		if [[ ! -f $REPO_ROOT/Cargo.toml ]]; then
			err "--build-from-source needs a source checkout, and this release bundle has none"
			# Under get.sh, $0 and its bundle are a staging copy that is gone when get.sh exits.
			if [[ -n ${PURGE_BUNDLE_DIR:-} ]]; then
				printf '\n  The one-liner brings its own binary. Run it again without --build-from-source.\n\n'
			else
				bundle_binary_hint
			fi
			exit 1
		fi
		ok "will build from source"
	fi
	if [[ $UPGRADE == "true" && $DRY_RUN == "true" && $MODE == "build" ]]; then
		die "--upgrade --dry-run with --build-from-source cannot invent a candidate; pass an already executable --binary"
	fi

	[[ -f $UNIT_SRC ]] || die "systemd unit not found at $UNIT_SRC. Run from a purge-warden git checkout."
	ok "unit file template: $UNIT_SRC"

	check_disk_space

	# Sampled here because preflight is the last phase that runs before
	# install_binary populates $LIBEXEC_DIR. See the declaration for what
	# depends on it.
	if [[ -f $BINARY_DEST ]]; then
		LIBEXEC_BINARY_PREEXISTED=true
	else
		LIBEXEC_BINARY_PREEXISTED=false
	fi

	check_existing_install
	# The LAN CIDR only feeds `warden init --allow-from`. An upgrade and an
	# adopted config both keep their config, so neither needs it; hence after
	# check_existing_install, which decides adoption.
	if [[ $UPGRADE != "true" && $ADOPT_CONFIG != "true" ]]; then
		if [[ -z $LAN_CIDR ]]; then
			local detected
			detected=$(detect_lan_cidr || true)
			if [[ -n $detected ]]; then
				LAN_CIDR="$detected"
				ok "LAN CIDR auto-detected from default route: $LAN_CIDR"
				agent_lan_refuse detected
			else
				err "could not auto-detect LAN CIDR"
				printf '\n  Pass --lan-cidr <cidr>, e.g. --lan-cidr 10.0.0.0/24\n'
				printf '  You can find your LAN with: ip -4 route show\n\n'
				exit 1
			fi
		fi
		validate_cidr_list "$LAN_CIDR" ||
			die "invalid CIDR: $LAN_CIDR (expected a.b.c.d/prefix, or several comma-separated)"
	fi
	[[ $UPGRADE == "true" ]] || decide_port_53
}

# Who holds port 53, and may the installer free it? Fresh installs only: an
# upgrade replaces the daemon that already holds it.
#
# This only DECIDES. main() disables the stub after every refusal (the
# existing-install check, the terms, the config lint), so a refused install
# leaves systemd-resolved as the operator left it. Hence it runs last in
# preflight.
decide_port_53() {
	local p53
	p53=$(port_53_holder)
	if [[ -n $p53 ]]; then
		if resolved_stub_active; then
			# Before any question: with the stub off, another holder keeps
			# the port, and the daemon fails only after the host changed.
			local other
			other=$(port_53_other_holder)
			if [[ -n $other ]]; then
				err "port 53 is already in use:"
				printf '\n  %s\n\n' "$other"
				printf '  Turning off the systemd-resolved stub listener would not free it.\n'
				printf '  Stop the other service before running this installer.\n'
				printf '  Common offenders: dnsmasq, bind9, named, pihole, unbound.\n\n'
				exit 1
			fi
			warn "systemd-resolved is holding 127.0.0.53:53 (stub listener)"
			if [[ $YES == "true" ]]; then
				DISABLE_STUB=true
			elif [[ $DRY_RUN == "true" ]]; then
				printf '  %s[dry]%s would ask to disable the systemd-resolved stub listener (a run without a terminal needs --yes)\n' "$C_Y" "$C_R"
				DISABLE_STUB=true
			elif ! have_tty; then
				# confirm() would fail its read and report a "no"; say what
				# is missing instead.
				err "no terminal to ask whether to disable the systemd-resolved stub listener — nothing was changed"
				printf '\n  purge-warden needs port 53, and systemd-resolved holds it with its stub\n'
				printf '  listener (127.0.0.53:53). Re-run with %s--yes%s to let the installer disable it:\n' "$C_B" "$C_R"
				printf '    quick start:  %scurl -fsSL https://get.purge.cc | sudo sh -s -- --yes%s\n' "$C_B" "$C_R"
				# Under get.sh, $0 is a staging copy that is gone when get.sh exits.
				[[ -n ${PURGE_BUNDLE_DIR:-} ]] ||
					printf '    this script:  %ssudo %s %s--yes%s\n' "$C_B" "$0" "${ORIG_ARGS:+$ORIG_ARGS }" "$C_R"
				printf '  To undo it later, uninstall purge-warden with\n'
				printf '    %ssudo %s/scripts/uninstall.sh --restore-resolved%s\n\n' "$C_B" "${PURGE_BUNDLE_DIR:-$REPO_ROOT}" "$C_R"
				exit 1
			elif [[ $PREFLIGHT_ONLY == "true" ]]; then
				# get.sh captures the preflight output, so a question would be
				# invisible. The real run asks.
				return 0
			elif confirm "Disable the stub listener so purge-warden can bind port 53?"; then
				DISABLE_STUB=true
			else
				err "systemd-resolved still holds port 53 — nothing was changed"
				printf '\n  purge-warden needs port 53. Run the install again and answer y, or\n'
				printf '  pass %s--yes%s, to let the installer disable the systemd-resolved stub\n' "$C_B" "$C_R"
				printf '  listener. To undo it later, uninstall purge-warden with\n'
				printf '    %ssudo %s/scripts/uninstall.sh --restore-resolved%s\n\n' "$C_B" "$REPO_ROOT" "$C_R"
				exit 1
			fi
		else
			err "port 53 is already in use:"
			printf '\n  %s\n\n' "$p53"
			printf '  Stop the other service before running this installer.\n'
			printf '  Common offenders: dnsmasq, bind9, named, pihole, unbound.\n'
			# systemd-resolved belongs on this list even though the branch
			# above is supposed to catch it: it is the DEFAULT holder on
			# Fedora, RHEL and Ubuntu, and the one time this message was
			# actually read by an operator, resolved was the holder and the
			# detector had missed it. A message that omits the most likely
			# culprit sends the reader hunting for daemons that are not
			# installed.
			if systemctl is-active --quiet systemd-resolved.service 2>/dev/null; then
				printf '  systemd-resolved is ACTIVE here and is the likely holder —\n'
				printf '  check with: %sss -tulnp | grep :53%s\n' "$C_D" "$C_R"
			fi
			printf '\n'
			exit 1
		fi
	else
		ok "port 53 is free"
	fi
}

# Is there an install here, and is it a WHOLE one? Echoes one of
# none | user-only | half | config-only | full.
#
# `-x $BINARY_DEST || -x $WRAPPER_DEST` because the binary has lived at both:
# pre-§4.40-exec hosts hold the raw ELF at $WRAPPER_DEST, and a detector that
# only looks in libexec calls such a box empty and walks into it silently.
#
# HALF is the binary and nothing else — no unit, no config at either path.
# That is precisely what an installer that died after Phase 4 leaves behind,
# and a fresh install is the repair. CONFIG-ONLY is what uninstall.sh leaves
# without --purge, and a fresh install adopts it. Every other combination
# with a unit or a config is a real install and keeps the refusal: a fresh
# run would overwrite it.
classify_existing_install() {
	local binary=false unit=false config=false user=false

	[[ -x $BINARY_DEST || -x $WRAPPER_DEST ]] && binary=true
	[[ -f $UNIT_DEST ]] && unit=true
	# Through resolve_installed_config, never a second candidate loop: two
	# copies of the precedence drift, and install.sh carried exactly that bug
	# until it was found announcing /var/lib while /etc had been linted.
	resolve_installed_config >/dev/null && config=true
	# A CONDITION, not `x=$(getent …)`. getent exits 2 on a missing key, and
	# under `set -euo pipefail` an assignment carrying that status kills the
	# script — the bug that made every --dry-run die at Phase 5.4.
	getent passwd purge-warden >/dev/null 2>&1 && user=true

	# `user` is deliberately NOT in the first condition. A system account on
	# its own is not an install: `apt-get purge` leaves purge-warden behind
	# (normal for a sysusers.d account, since files owned by that uid can
	# outlive the package), so a box that merely tried the .deb once was
	# classified `full` and refused with a message listing binary, unit and
	# config as missing — and sent to --upgrade, which creates none of them.
	#
	# It also made `half` unreachable in almost every case it was written for:
	# `warden init` creates the account in Phase 5, so any run dying after
	# that point set user=true and never reached the branch that repairs it.
	#
	# A kept config is adopted only with its account: warden init creates
	# the account, and a fresh install skips init when a config exists.
	if [[ $unit == "true" ]]; then
		printf 'full'
	elif [[ $config == "true" && $binary == "false" && $user == "true" ]]; then
		printf 'config-only'
	elif [[ $config == "true" ]]; then
		printf 'full'
	elif [[ $binary == "true" ]]; then
		printf 'half'
	elif [[ $user == "true" ]]; then
		printf 'user-only'
	else
		printf 'none'
	fi
}

# uninstall.sh --purge from 0.44.0 or older left the daemon home behind. The
# account warden init creates next may get the old owner uid, and with it the
# files. Only warns: the directory may hold something the operator wants.
warn_orphan_daemon_home() {
	getent passwd purge-warden >/dev/null 2>&1 && return 0
	resolve_installed_config >/dev/null && return 0
	local dir uid owner
	for dir in /home/purge-warden /home/purge-shield; do
		[[ -d $dir && ! -L $dir ]] || continue
		uid=$(stat -c %u -- "$dir") || continue
		if owner=$(getent passwd "$uid" 2>/dev/null); then
			warn "$dir belongs to the account ${owner%%:*}"
			printf '\n  Check its files before you remove anything there.\n\n'
		else
			warn "$dir is owned by uid $uid, which no account has"
			printf '\n  The account this install creates may get uid %s, and with it\n' "$uid"
			printf '  these files. Keep them if you want them; otherwise remove them:\n'
			printf '    %ssudo rm -rf --one-file-system %s%s\n' "$C_B" "$dir" "$C_R"
			if [[ $dir == "/home/purge-warden" ]]; then
				# The account's own home: under another uid it cannot write there.
				printf '  If you keep them and the account gets another uid, it cannot write\n'
				printf '  this home. Then, after the install, run\n'
				printf '    %ssudo chown -R purge-warden:purge-warden %s%s\n' "$C_B" "$dir" "$C_R"
			fi
			printf '\n'
		fi
	done
}

# Decide whether this run may proceed. Split out of preflight so it can be
# exercised: preflight also detects the distro, resolves a binary source and
# measures disk, none of which a gate can stand up.
#
# The hints name ${PURGE_BUNDLE_DIR:-$REPO_ROOT}: get.sh sets it to the bundle
# that outlives its run. It is text in a hint, never a path read or run.
#
# Read-only, with no prompt: --preflight-only runs it before get.sh swaps
# the bundle, and a refusal there must leave the host as it was.
check_existing_install() {
	if [[ $UPGRADE == "true" ]]; then
		check_upgrade_prerequisites
		return 0
	fi

	# A config path that holds no config (a dangling link, a directory)
	# resolves to nothing, and Phase 5 would refuse to seed over it after
	# the stub change. Refuse here, before anything is changed.
	if ! resolve_installed_config >/dev/null; then
		local path
		for path in "$CONFIG_PATH" "$LEGACY_CONFIG_PATH"; do
			[[ ! -e $path && ! -L $path ]] || die "refusing to seed while a config path exists at $path; inspect or repair it first"
		done
	fi
	warn_orphan_daemon_home

	local state
	state=$(classify_existing_install)

	case $state in
	none)
		return 0
		;;
	user-only)
		# Only the system account exists — a leftover, not an install. Say so
		# and continue: a fresh install adopts the account it finds.
		warn "the purge-warden system account exists, but nothing is installed"
		printf '\n  A previous package or install left the account behind.\n'
		printf '  Continuing as a FRESH install — the account is reused, not recreated.\n\n'
		return 0
		;;
	half)
		# NOT an error. Measured on the lab host 2026-08-14: a run that
		# died after Phase 4 left only the binary, and the next run refused
		# with "an existing install was detected" and sent the operator to
		# --upgrade — which replaces a binary and never creates the config
		# that was missing. The advice could not fix the box it was given
		# for. Say what is actually here and repair it.
		warn "half-installed box: the binary is present, but nothing else is"
		printf '\n  Binary:  %s\n' "$(installed_binary_path)"
		printf '  Unit:    (missing)\n'
		printf '  Config:  (missing at %s and %s)\n' "$CONFIG_PATH" "$LEGACY_CONFIG_PATH"
		printf '  User:    (missing)\n'
		printf '\n  A previous install almost certainly died partway through.\n'
		printf '  Continuing as a FRESH install — that is what repairs this state.\n'
		printf '  (%s--upgrade%s would not: it replaces the binary and creates no config.)\n\n' \
			"$C_B" "$C_R"
		return 0
		;;
	config-only)
		ADOPT_CONFIG=true
		warn "a kept purge-warden config was found, and nothing else is installed"
		printf '\n  Config:  %s\n' "$(resolve_installed_config)"
		printf '  Binary:  (missing)\n  Unit:    (missing)\n'
		printf '\n  This is what uninstall.sh leaves without --purge.\n'
		printf '  Continuing as a FRESH install that KEEPS this config: it is checked\n'
		printf '  against the new binary first, and --lan-cidr, --listen, --upstream\n'
		printf '  and --lists do not change it. The admin token and the list cache\n'
		if [[ $YES != "true" ]] && have_tty; then
			printf '  are kept too. To start from scratch instead, answer n at the\n'
			printf '  prompt and run\n'
		else
			printf '  are kept too. To start from scratch instead, run this afterwards\n'
			printf '  and install again:\n'
		fi
		printf '    %s%s/scripts/uninstall.sh --purge%s\n\n' "$C_B" "${PURGE_BUNDLE_DIR:-$REPO_ROOT}" "$C_R"
		return 0
		;;
	esac

	err "an existing purge-warden install was detected"
	printf '\n  Binary:  %s\n' "$(installed_binary_path)"
	printf '  Unit:    %s\n' "$([[ -f $UNIT_DEST ]] && echo "$UNIT_DEST" || echo "(missing)")"
	printf '  Config:  %s\n' "$(resolve_installed_config || echo "(missing)")"
	if [[ ! -f $UNIT_DEST && ! -x $BINARY_DEST && ! -x $WRAPPER_DEST ]]; then
		# Only a config: config-only but for the missing account, which a
		# fresh install would never create (see classify_existing_install).
		# Recreate it with the uid that owns the config, so the daemon can
		# read it. Not uid 0, and not a uid another account holds.
		local cfg_uid uid_arg=""
		cfg_uid=$(stat -c %u -- "$(resolve_installed_config)" 2>/dev/null) || cfg_uid=""
		if [[ $cfg_uid =~ ^[1-9][0-9]*$ ]] && ! getent passwd "$cfg_uid" >/dev/null 2>&1; then
			uid_arg="--uid $cfg_uid "
		fi
		printf '\n  The purge-warden account is missing, so this kept config cannot be\n'
		printf '  adopted. Recreate the account and run the install again:\n'
		printf '    %suseradd --system --no-create-home --shell /usr/sbin/nologin %spurge-warden%s\n' \
			"$C_B" "$uid_arg" "$C_R"
		printf '  or start from scratch with\n'
		printf '    %s%s/scripts/uninstall.sh --purge%s\n\n' "$C_B" "${PURGE_BUNDLE_DIR:-$REPO_ROOT}" "$C_R"
		exit 1
	fi
	if ! resolve_installed_config >/dev/null && ! config_may_be_hidden; then
		# --upgrade refuses a host without a config, and there is none to keep.
		# A preview that cannot read the config directory is not that host.
		printf '\n  No config is installed, so --upgrade cannot update it. To reinstall,\n'
		printf '  run %s%s/scripts/uninstall.sh%s, then this installer again.\n' "$C_B" "${PURGE_BUNDLE_DIR:-$REPO_ROOT}" "$C_R"
	elif upgrade_layout_complete; then
		printf '\n  To update it, re-run with --upgrade:\n'
		# --upgrade needs a binary: get.sh's one-liner brings its own, and a
		# bundle has no target/release/warden for the default to find.
		if [[ -n ${PURGE_BUNDLE_DIR:-} ]]; then
			printf '    %scurl -fsSL https://get.purge.cc | sudo sh -s -- --upgrade%s\n\n' "$C_B" "$C_R"
		elif [[ -x $REPO_ROOT/warden && ! -f $REPO_ROOT/Cargo.toml ]]; then
			printf '    %ssudo %s --upgrade --binary %s/warden%s\n\n' "$C_B" "$0" "$REPO_ROOT" "$C_R"
		else
			printf '    %ssudo %s --upgrade%s\n\n' "$C_B" "$0" "$C_R"
		fi
		printf '  To reinstall and keep the config, run %s%s/scripts/uninstall.sh%s first.\n' "$C_B" "${PURGE_BUNDLE_DIR:-$REPO_ROOT}" "$C_R"
	else
		# --upgrade would refuse this layout; uninstall.sh without --purge
		# leaves the config and the account, which a fresh install adopts.
		printf '\n  This install is incomplete; --upgrade cannot repair it. To reinstall\n'
		printf '  and keep the config, run %s%s/scripts/uninstall.sh%s (without --purge),\n' "$C_B" "${PURGE_BUNDLE_DIR:-$REPO_ROOT}" "$C_R"
		printf '  then this installer again.\n'
	fi
	printf '  To start from scratch, run it with %s--purge%s.\n\n' "$C_B" "$C_R"
	exit 1
}

# Where the binary actually is — the two paths it has lived at, in the order
# a current install uses them.
installed_binary_path() {
	if [[ -x $BINARY_DEST ]]; then
		printf '%s' "$BINARY_DEST"
	elif is_elf_binary "$WRAPPER_DEST"; then
		printf '%s (raw binary — the pre-libexec layout)' "$WRAPPER_DEST"
	elif [[ -x $WRAPPER_DEST ]]; then
		printf '%s (wrapper only — no binary in %s)' "$WRAPPER_DEST" "$LIBEXEC_DIR"
	else
		printf '(missing)'
	fi
}

# Terms the operator must see before anything is changed on the host.
# Printed unconditionally — including under --yes and on a headless run —
# so the acceptance is always in the install log. The interactive gate
# that follows in main() is what turns it from a notice into consent.
show_disclaimer() {
	step "Before you continue"
	cat <<EOF
  purge-warden is free and open-source software, released under the GNU
  Affero General Public License, version 3 or later.

  It is provided "as is", WITHOUT WARRANTY OF ANY KIND, either express or
  implied. Sections 15 and 16 of that licence set out the full disclaimer
  of warranty and limitation of liability, and they apply to this
  installation.

  purge-warden becomes the DNS resolver for every device you point at it.
  You alone are responsible for how you configure it: which blocklists you
  load, which upstream resolvers you trust, and which clients you permit.
  A mistake in that configuration can block legitimate traffic, or leave
  your network unable to resolve names at all.

  The authors and contributors accept no liability for any loss, damage,
  or disruption arising from the use or misuse of this software. If you do
  not accept these terms, do not install it.
EOF
	printf '\n'
}

show_plan() {
	local distro ver
	distro=$(detect_distro)
	ver=$(detect_distro_version)

	step "Install plan"
	printf '  Host:        %s %s (%s)\n' "$distro" "$ver" "$(uname -m)"
	printf '  Mode:        %s\n' "$([[ $UPGRADE == "true" ]] && echo upgrade || echo fresh-install)"
	printf '  Binary src:  %s\n' "$([[ $MODE == "build" ]] && echo "build here via cargo --release" || echo "$BINARY_PATH")"
	printf '  Binary dst:  %s\n' "$BINARY_DEST"
	printf '  OUI table:   %s\n' "$OUI_DEST_DIR"
	printf '  Unit file:   %s → %s\n' "$UNIT_SRC" "$UNIT_DEST"
	# Resolve, do not assume. This line used to print $CONFIG_PATH
	# unconditionally, on the argument that show_plan runs BEFORE
	# migrate_existing_install and a resolution here could disagree with the
	# later one.
	#
	# Measured in an /etc-master container 2026-08-14, that argument was
	# backwards: the plan announced /var/lib while Phase 3.5 in the SAME run
	# linted /etc. The disagreement it was meant to avoid was already
	# happening, in the common upgrade case, and it is the very defect the
	# rest of this work removes — telling the operator about a file the
	# installer did not look at.
	#
	# Resolving here is right for the /etc-master upgrade and falls back to
	# $CONFIG_PATH when no config exists yet, which on a fresh install is
	# exactly where `warden init` will write one. The shield-era window —
	# after show_plan, before the migrate relocates the config — is the only
	# case left where the two can differ, and there NOTHING is at either
	# warden path yet, so no resolution could have been better informed.
	local plan_cfg
	if [[ $UPGRADE == "true" ]]; then
		plan_cfg="$UPGRADE_CONFIG"
	else
		plan_cfg=$(resolve_installed_config) || plan_cfg="$CONFIG_PATH"
	fi
	printf '  Config file: %s\n' "$plan_cfg"
	# The rest only feeds `warden init`; an upgrade keeps the existing config.
	if [[ $UPGRADE == "true" ]]; then
		printf '\n'
		return 0
	fi
	# An adopted config skips `warden init` too.
	if [[ $ADOPT_CONFIG == "true" ]]; then
		printf '               (kept from a previous install: --lan-cidr, --listen,\n'
		printf '               --upstream and --lists are not applied to it)\n'
	fi
	if [[ $DISABLE_STUB == "true" ]]; then
		printf '  Port 53:     disable the systemd-resolved stub listener (%s)\n' "$RESOLVED_DROPIN"
	fi
	if [[ $ADOPT_CONFIG == "true" ]]; then
		printf '  Run user:    purge-warden (existing account, reused)\n\n'
		return 0
	fi
	printf '  LAN CIDR:    %s (→ server.allow_from)\n' "$LAN_CIDR"
	printf '  Listen on:   %s\n' "$LISTEN"
	# An empty field here reads as "none", and the truth is the opposite: with
	# no --upstream, `warden init` adopts the resolver this machine already
	# uses. The plan is printed BEFORE the consent prompt, so a blank line let
	# the operator accept an install without being told where their whole DNS
	# stream would go. Say what will happen instead of detecting it here --
	# a second detection implementation in shell is exactly the drift the
	# comment on the init call warns about.
	if [[ -n $UPSTREAM ]]; then
		printf '  Upstream:    %s\n' "$UPSTREAM"
	else
		printf '  Upstream:    not specified — warden will adopt this machine'"'"'s\n'
		printf '               current resolver and print the choice it makes\n'
	fi
	printf '  Lists:       %s\n' "$LISTS"
	printf '  Run user:    purge-warden (system user, created by warden init)\n'
	printf '\n'
}

# ── Phase 2: System dependencies ──────────────────────────────────────

install_runtime_deps() {
	step "Phase 2: Install runtime dependencies"
	# No libssl on either family: the TLS stack is rustls + ring end-to-end
	# (DoH/DoT and the list fetcher), roots from embedded webpki-roots.
	# ca-certificates is for curl/rustup in the build path; dig comes from
	# dnsutils on Debian and bind-utils on RHEL — same binary, and the
	# verify phase is the only thing that needs it.
	if [[ $DISTRO_FAMILY == "rhel" ]]; then
		run dnf install -y ca-certificates bind-utils
	else
		export DEBIAN_FRONTEND=noninteractive
		run apt-get update
		run apt-get install -y ca-certificates dnsutils
	fi
	ok_after_run "runtime dependencies installed"
}

install_build_deps() {
	step "Phase 2b: Install build toolchain"
	# No libssl-dev on either family: nothing in the dependency tree links
	# system OpenSSL (reqwest is built with rustls-tls).
	#
	# RHEL has no build-essential, so its bundle is spelled out. Measured in
	# a clean fedora:44 container 2026-08-08: `gcc gcc-c++ make git curl
	# pkgconf-pkg-config` alone builds warden --release in 3m18s. cmake is
	# NOT required for x86_64 and an earlier version of this comment claiming
	# otherwise was wrong.
	#
	# cmake is installed anyway, as insurance rather than a dependency:
	# aws-lc-sys picks cc_builder when the target has pregenerated bindings
	# and falls back to its cmake builder otherwise — and that fallback ends
	# in `check_dependencies().unwrap()`, i.e. a panic mid-build, not a
	# readable error. x86_64-linux has the bindings; the aarch64-musl cross
	# target is not covered by that measurement. One package is a cheaper
	# hedge than a panic on a target nobody tested.
	#
	# perl is deliberately NOT listed. ring's build.rs only shells out to it
	# when `.git` is present, which is the crate-packaging path, never a
	# crates.io consumer — and Fedora pulls perl in as a dependency of other
	# base packages regardless, which is why its absence was never tested.
	if [[ $DISTRO_FAMILY == "rhel" ]]; then
		run dnf install -y gcc gcc-c++ make cmake git curl pkgconf-pkg-config
	else
		export DEBIAN_FRONTEND=noninteractive
		run apt-get install -y build-essential pkg-config git curl cmake
	fi
	if command -v cargo >/dev/null 2>&1; then
		ok "cargo already available ($(cargo --version))"
	elif [[ -x "$HOME/.cargo/bin/cargo" ]]; then
		export PATH="$HOME/.cargo/bin:$PATH"
		ok "cargo found at $HOME/.cargo/bin"
	else
		log "installing rustup (stable toolchain)"
		if [[ $DRY_RUN == "true" ]]; then
			printf '  %s[dry]%s curl sh.rustup.rs | sh -s -- -y --default-toolchain stable\n' "$C_Y" "$C_R"
		else
			curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
				sh -s -- -y --default-toolchain stable --profile default >&2
			export PATH="$HOME/.cargo/bin:$PATH"
		fi
		ok_after_run "rustup installed"
	fi
}

# ── Phase 3: Build (optional) ─────────────────────────────────────────

build_binary() {
	step "Phase 3: Build release binary"
	log "running cargo build --release (3-5 min on typical hardware)"
	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s cd %s && cargo build --release\n' "$C_Y" "$C_R" "$REPO_ROOT"
		BINARY_PATH="$REPO_ROOT/target/release/warden"
		return
	fi
	(cd "$REPO_ROOT" && cargo build --release)
	BINARY_PATH="$REPO_ROOT/target/release/warden"
	[[ -x $BINARY_PATH ]] || die "build succeeded but binary missing at $BINARY_PATH"
	ok "built $BINARY_PATH ($(du -h "$BINARY_PATH" | awk '{print $1}'))"
}

# ── Phase 4: Install binary ───────────────────────────────────────────

install_binary() {
	step "Phase 4: Install binary to $BINARY_DEST"
	if systemctl is-active --quiet purge-warden.service 2>/dev/null; then
		log "stopping running purge-warden before replacing binary"
		run systemctl stop purge-warden.service
	fi
	# -D creates $LIBEXEC_DIR: unlike /usr/local/bin it does not exist on a
	# stock Debian or Fedora, so a plain `install` would fail on every fresh
	# machine. install(1) makes the parents 0755, which is what we want — the
	# binary is world-executable, only the config it reads is not.
	run install -D -m 0755 "$BINARY_PATH" "$BINARY_DEST"
	restore_selinux_context "$LIBEXEC_DIR" "$BINARY_DEST"
	if [[ $DRY_RUN != "true" ]]; then
		ok "installed: $("$BINARY_DEST" --version)"
	fi
}

# The device vendor names come from this table. Without it the daemon runs
# and shows no vendor names, so a missing source or a failed copy only warns.
# install(1) unlinks before it writes: a running daemon keeps the table it
# has mapped.
install_oui_table() {
	local f
	for f in "$REPO_ROOT/assets/oui/oui.bin" "$REPO_ROOT/assets/oui/oui.strings"; do
		[[ -f $f ]] || {
			warn "$f not found: the OUI vendor table is not installed, so devices show no vendor names"
			return 0
		}
	done
	run install -d -o root -g root -m 0755 "$LIBEXEC_DIR/assets" "$OUI_DEST_DIR" &&
		run install -o root -g root -m 0644 "$REPO_ROOT/assets/oui/oui.bin" "$OUI_DEST_DIR/oui.bin" &&
		run install -o root -g root -m 0644 "$REPO_ROOT/assets/oui/oui.strings" "$OUI_DEST_DIR/oui.strings" || {
		# One file alone pairs a new table with old names: drop both.
		rm -f -- "$OUI_DEST_DIR/oui.bin" "$OUI_DEST_DIR/oui.strings" || :
		warn "copy to $OUI_DEST_DIR failed: the OUI vendor table is not installed, so devices show no vendor names"
		return 0
	}
	# One path per call: a call in an || list hides all but its last failure.
	local relabeled=true
	for f in "$LIBEXEC_DIR/assets" "$OUI_DEST_DIR" "$OUI_DEST_DIR/oui.bin" "$OUI_DEST_DIR/oui.strings"; do
		restore_selinux_context "$f" || relabeled=false
	done
	[[ $relabeled == true ]] || warn "restorecon failed under $OUI_DEST_DIR: SELinux may keep the daemon from reading the OUI vendor table"
	ok_after_run "OUI vendor table installed to $OUI_DEST_DIR"
}

# ── Phase 3.5: Validate a pre-existing fresh-install config ───────────

# S6 migration is only for a complete running warden install.  Fresh setup
# validates its selected master directly, before install_binary can mutate.
lint_existing_config() {
	local cfg
	if ! cfg=$(resolve_installed_config); then
		# Neither path holds a config: fresh install. warden init writes a
		# complete one in Phase 5 — there is nothing to validate yet.
		return 0
	fi
	step "Phase 3.5: Validate existing config against the new binary"
	if [[ $DRY_RUN == "true" ]]; then
		log "[dry] would lint existing config: $cfg"
		return
	fi
	if "$BINARY_PATH" --config "$cfg" config lint; then
		ok "existing config loads under the new binary: $cfg"
	else
		err "existing config at $cfg is not loadable by the new binary"
		if [[ $ADOPT_CONFIG == "true" ]]; then
			# The upgrade gate's read-only schema probe. The lint error above
			# may suggest --upgrade, which needs the binary and units that
			# uninstall.sh removed.
			local probe schema="an unknown schema"
			if probe=$("$BINARY_PATH" migrate v3-to-v4 --from-config "$cfg" --check 2>/dev/null); then
				case $probe in
				'config is already schema 4 and valid') schema="schema 4" ;;
				'schema-3 config is ready for v3-to-v4 migration ('*) schema="schema 3" ;;
				esac
			else
				# Read-only rerun, as the gate does: v3-to-v4 refuses schema 5 with
				# this prefix, which a test in src/cli/commands/migrate/v3_to_v4.rs pins.
				probe=$("$BINARY_PATH" migrate v3-to-v4 --from-config "$cfg" --check 2>&1 >/dev/null) || :
				[[ $probe != *'cannot check schema_version = 5;'* ]] || schema="schema 5"
			fi
			if [[ $schema == "schema 5" ]]; then
				printf '\n  No installer service action has run. This kept config has schema 5,\n'
				printf '  the schema this install adopts. The lint error above names what to\n'
				printf '  repair: fix it, then re-run this installer. --upgrade cannot run\n'
				printf '  here: nothing else of purge-warden is installed.\n'
			else
				printf '\n  No installer service action has run. This kept config has %s,\n' "$schema"
				printf '  and this install adopts only a schema-5 config. --upgrade cannot run\n'
				printf '  here: nothing else of purge-warden is installed.\n'
				[[ $schema != "an unknown schema" ]] ||
					printf '  The lint error above may name what to repair: if it does, fix it,\n  then re-run this installer.\n'
				if [[ $schema == "schema 4" ]]; then
					local recovery_doc="${PURGE_BUNDLE_DIR:-$REPO_ROOT}/docs/UPGRADE_RECOVERY.md"
					printf '  To keep it, migrate it to schema 5 first, then install again: follow\n  %s\n' \
						"\"Schema-4 config kept by uninstall.sh\" in $recovery_doc."
				fi
			fi
			printf '  To start from scratch instead, run\n'
			printf '    %s%s/scripts/uninstall.sh --purge%s\n' "$C_B" "${PURGE_BUNDLE_DIR:-$REPO_ROOT}" "$C_R"
			printf '  and install again. It deletes /etc/purge-warden and /var/lib/purge-warden:\n'
			printf '  the config with its device inventory, the admin token, the list cache,\n'
			printf '  the statistics and any backups kept in those trees. It also removes the\n'
			printf '  purge-warden user and its home.\n\n'
			exit 6
		fi
		printf '\n  No installer service action has run. Repair or migrate this config\n'
		printf '  with its separately reviewed procedure, then re-run this installer.\n\n'
		exit 6
	fi
}

# ── Phase 5: warden init (user + dirs + default config) ───────────────

run_warden_init() {
	step "Phase 5: Create system user, directories, default config"
	# Both paths, not just $CONFIG_PATH. The daemon's discovery prefers
	# /etc/purge-warden/config.toml on migrated/FHS hosts and only falls
	# back to /var/lib (see systemd/purge-warden.service and
	# src/cli/config_discovery.rs) — so a migrated host has a live config
	# that this guard could not see. It then ran `warden init` during an
	# --upgrade, AFTER the service was stopped. While the installer always
	# forwarded a hardcoded --upstream that was merely pointless; now that
	# init can legitimately refuse (no resolver detectable on this host),
	# it is a path that leaves the household with no DNS.
	#
	# This used to carry its OWN candidate loop, and it listed $CONFIG_PATH
	# BEFORE /etc — the opposite precedence to the daemon's. It saw a config
	# on both layouts, so the no-DNS path above stayed closed, but on a host
	# holding both files it named /var/lib while Phase 3.5 had linted /etc:
	# the line below claims "validated in Phase 3.5" about a different file
	# than the one that was validated. One resolver, one precedence.
	local existing=""
	existing=$(resolve_installed_config) || existing=""
	if [[ -n $existing ]]; then
		# Existing config (upgrade / re-run): linted in Phase 3.5, keep
		# it untouched. init would bail on it (and a --force overwrite
		# is exactly what an upgrade must never do).
		#
		# The dry-run takes this branch TOO, and that is the fix rather
		# than an oversight. The guard used to read
		# `[[ -n $existing && $DRY_RUN != "true" ]]`, so a preview on a
		# host that already had a config skipped it and printed the
		# `init` line below — an action the real run would never take.
		# Measured on the lab host 2026-08-15: the preview announced
		# `init --lists security/malicious,privacy/ads,privacy/tracking`
		# on a box carrying FOURTEEN lists, reading as "your config is
		# about to be rebuilt with three". A preview exists to decide
		# whether to proceed; one that overstates the damage stops a safe
		# upgrade just as effectively as one that hides real damage.
		if [[ $DRY_RUN == "true" ]]; then
			printf '  %s[dry]%s keep existing config %s (no init)\n' \
				"$C_Y" "$C_R" "$existing"
		else
			ok "config already present at $existing — keeping it (validated in Phase 3.5)"
		fi
		return
	fi

	# No config VISIBLE — which is not the same as no config. Say which,
	# rather than previewing an init the real run would never perform.
	if [[ $DRY_RUN == "true" ]] && config_may_be_hidden; then
		printf '  %s[dry]%s cannot read config directories for %s and %s as uid %s\n' \
			"$C_Y" "$C_R" "$CONFIG_PATH" "$LEGACY_CONFIG_PATH" "$EUID"
		printf '        A config may be present that this preview cannot see. The real run is root and\n'
		printf '        WOULD keep it. Re-run with sudo for a preview that can tell.\n'
		return
	fi
	# Unsupported path entries must not be overwritten or shadowed by a seed.
	local path
	for path in "$CONFIG_PATH" "$LEGACY_CONFIG_PATH"; do
		[[ ! -e $path && ! -L $path ]] || die "refusing to seed while a config path exists at $path; inspect or repair it first"
	done
	# Fresh install: init runs fully specified — the installer already
	# collected every answer (flags or defaults), so init never prompts
	# regardless of TTY (an internal review install-01/install-02). allow_from =
	# detected/passed LAN CIDR + loopback.
	# neutrality-09: --upstream is passed ONLY when the operator gave
	# one. With it omitted, `init --yes` adopts the resolver this
	# machine already uses and prints what it chose. The installer no
	# longer carries a provider, and there is no second detection
	# implementation in shell to drift from the binary's.
	local upstream_arg=()
	if [[ -n $UPSTREAM ]]; then
		upstream_arg=(--upstream "$UPSTREAM")
	fi
	# Unflagged init selects /etc and repeats the legacy-master guard at
	# publication; passing --config would turn this into an explicit override.
	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s %s init --yes --listen %s %s--lists %s --allow-from %s,127.0.0.0/8\n' \
			"$C_Y" "$C_R" "$BINARY_DEST" "$LISTEN" \
			"${UPSTREAM:+--upstream $UPSTREAM }" "$LISTS" "$LAN_CIDR"
		return
	fi
	"$BINARY_DEST" init --yes \
		--listen "$LISTEN" \
		"${upstream_arg[@]}" \
		--lists "$LISTS" \
		--allow-from "${LAN_CIDR},127.0.0.0/8"
}

# ── Phase 5.5: §4.40 admin-token XDG→FHS migration ────────────────────

# Move a legacy admin token from `$HOME/.config/purge-warden/token` (XDG
# spec, pre-§4.40 default) to `/var/lib/purge-warden/token` (FHS canonical,
# post-§4.40 default). Must run from install.sh — the daemon process is
# hardened with systemd `ProtectHome=yes`, so a boot-time migration
# inside the daemon never sees `/home/purge-warden/`. Root running
# install.sh has full filesystem visibility.
#
# Idempotent — re-runs are no-ops:
#   - FHS file already exists → skip (do NOT overwrite a fresh token).
#   - XDG file missing → skip.
#   - Otherwise → copy + chown + chmod + unlink legacy.
migrate_admin_token_to_fhs() {
	step "Phase 5.5: Migrate admin token to FHS canonical path (§4.40)"

	local XDG_TOKEN=/home/purge-warden/.config/purge-warden/token
	local FHS_TOKEN=/var/lib/purge-warden/token

	if [[ -f $FHS_TOKEN ]]; then
		ok "FHS token already present at $FHS_TOKEN — skipping"
		return
	fi
	if [[ ! -f $XDG_TOKEN ]]; then
		ok "no legacy XDG token at $XDG_TOKEN — fresh install, nothing to migrate"
		return
	fi

	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s as purge-warden: copy %s → %s via a temporary name (umask 077), chmod 0600, unlink legacy\n' \
			"$C_Y" "$C_R" "$XDG_TOKEN" "$FHS_TOKEN"
		return
	fi

	# Both paths sit in directories purge-warden owns, where a planted
	# symlink would steer a root cp/chown/chmod/rm anywhere. Run as that user.
	# Copy to a temporary name and rename, so a failed copy never leaves a
	# partial token that the "already present" test above would keep.
	local src dst tmp
	src=$(printf '%q' "$XDG_TOKEN") dst=$(printf '%q' "$FHS_TOKEN") tmp=$(printf '%q' "$FHS_TOKEN.tmp")
	if ! su -s /bin/bash purge-warden -c "umask 077 && cp -T $src $tmp && chmod 0600 $tmp && mv -T $tmp $dst"; then
		warn "could not migrate $XDG_TOKEN as purge-warden — legacy token left in place"
		return 0
	fi
	if ! su -s /bin/bash purge-warden -c "rm -f $src"; then
		warn "admin token migrated to $FHS_TOKEN, but the legacy copy $XDG_TOKEN could not be removed"
		return 0
	fi
	ok "migrated admin token: $XDG_TOKEN → $FHS_TOKEN (mode 0600, owner purge-warden)"
}

# ── Phase 5.4: Daemon-user home directory ─────────────────────────────

# `warden init` creates purge-warden as a system user, and `useradd
# --system` does NOT create a home directory — but /etc/passwd still names
# one (/home/purge-warden). Anything the CLI or TUI writes under $HOME
# therefore fails: the directory is absent and /home is root-owned, so
# create_dir_all cannot make it.
#
# §4.40 already paid for this once — the admin token lived under $HOME,
# resolved nowhere, and Admin-tier IPC verbs auth-failed into an empty TUI.
# The token moved to FHS, but the CLASS of bug did not go away: the welcome
# banner's `seen_versions` still lives under $HOME, so on a fresh install
# the banner reappears at every single launch, its dismissal silently
# swallowed (welcome_banner::dismiss is best-effort by design).
#
# Creating the directory is cheaper than auditing every future $HOME writer.
# The daemon itself never sees it (the unit sets ProtectHome=yes) — this is
# for the CLI and TUI, which run outside that sandbox.
# The home path comes from /etc/passwd, NOT from a literal: it is whatever
# $HOME will actually expand to for that user at runtime, which is the only
# thing that matters here. On hosts migrated from the purge-shield era the
# field still reads /home/purge-shield — creating that is correct, however
# odd it looks, because that is where the CLI will try to write. (Phase 5.5
# hardcodes /home/purge-warden for its legacy-token probe and is therefore
# blind on those same hosts; pre-§4.40 only, left alone here.)
ensure_daemon_home() {
	step "Phase 5.4: Daemon-user home directory"

	# `|| home=""` is load-bearing, not defensive noise. `getent` exits 2 when
	# the key is absent, and under `set -euo pipefail` that becomes the exit
	# status of the assignment and kills the script — so the `warn` below was
	# UNREACHABLE code guarding a case that aborted the installer instead.
	#
	# A real install never showed it: Phase 5 creates the user, so by the time
	# this runs `getent` succeeds. Under --dry-run Phase 5 only prints, so the
	# user never exists and every preview on a clean machine died right here,
	# at Phase 5.4, with no message.
	local home=""
	home=$(getent passwd purge-warden | cut -d: -f6) || home=""
	if [[ -z $home ]]; then
		# In a preview warden init only printed, so its account is missing.
		if [[ $DRY_RUN == "true" ]]; then
			printf '  %s[dry]%s after warden init creates purge-warden: create its home (install -d -o purge-warden -g purge-warden -m 0700)\n' \
				"$C_Y" "$C_R"
			return 0
		fi
		warn "user purge-warden not found — skipping (warden init should have created it)"
		return 0
	fi

	# Existence is checked BEFORE the dry-run branch, not after: a dry run
	# that announces an action it would not actually take is misinformation,
	# and the whole point of --dry-run is to be believed.
	if [[ -d $home ]]; then
		ok "daemon home already present: $home"
		return
	fi

	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s install -d -o purge-warden -g purge-warden -m 0700 %s\n' \
			"$C_Y" "$C_R" "$home"
		return
	fi

	install -d -o purge-warden -g purge-warden -m 0700 "$home"
	ok "daemon home created: $home (owner purge-warden, mode 0700)"
}

# ── Phase 5.7: Admin token ────────────────────────────────────────────

# Resolve the config in daemon discovery order: canonical /etc, then legacy
# /var/lib. Fresh installs write only the canonical path.
resolve_installed_config() {
	local candidate
	for candidate in "$CONFIG_PATH" "$LEGACY_CONFIG_PATH"; do
		if [[ -f $candidate ]]; then
			printf '%s' "$candidate"
			return 0
		fi
	done
	return 1
}

# Upgrade must not silently select a lower-precedence installation when the
# higher master exists but has an unsupported type.  Fresh classification keeps
# its historical `-f` behavior above so it can still identify repairable state.
resolve_upgrade_config() {
	local dir candidate
	for candidate in "$CONFIG_PATH" "$LEGACY_CONFIG_PATH"; do
		dir=$(dirname "$candidate")
		if [[ $EUID -ne 0 && $DRY_RUN == "true" && -d $dir && ! -x $dir ]]; then
			return 3
		fi
		if [[ -e $candidate || -L $candidate ]]; then
			[[ -f $candidate && ! -L $candidate ]] || return 2
			printf '%s' "$candidate"
			return 0
		fi
	done
	return 1
}

# S6 accepts only a complete installed libexec layout.  Fresh-install
# classification remains deliberately broader because it may repair a true
# half-install; --upgrade must never create any missing prerequisite.
legacy_purge_shield_present() {
	local path root file
	for path in \
		/etc/systemd/system/purge-shield.service \
		/etc/systemd/system/purge-shield-backup.service \
		/etc/systemd/system/purge-shield-backup.timer \
		/usr/local/bin/shield \
		/etc/profile.d/purge-shield-wrapper.sh \
		/etc/systemd/resolved.conf.d/purge-shield-no-stub.conf \
		/etc/purge-shield /var/lib/purge-shield /run/purge-shield; do
		[[ -e $path || -L $path ]] && return 0
	done
	id purge-shield >/dev/null 2>&1 && return 0
	# Match the migrator's stale-path class across the active config trees, not
	# merely the chosen master: included TOML can still point at the old tree.
	for root in /etc/purge-warden /var/lib/purge-warden; do
		[[ -d $root ]] || continue
		while IFS= read -r -d '' file; do
			grep -qE '/(etc|var/lib|run)/purge-shield([/"[:space:]]|$)' "$file" 2>/dev/null && return 0
		done < <(find "$root" \( -path "$root/backups" -o -path "$root/lists" -o -path "$root/data" \) -prune -o -type f -name '*.toml' -print0)
	done
	return 1
}

# The layout check_upgrade_prerequisites accepts before it looks at the
# config: a regular executable libexec ELF and the three regular unit files.
upgrade_layout_complete() {
	[[ -f $BINARY_DEST && ! -L $BINARY_DEST && -x $BINARY_DEST ]] && is_elf_binary "$BINARY_DEST" || return 1
	local unit
	for unit in "$UNIT_DEST" "$BACKUP_UNIT_DEST" "$BACKUP_TIMER_DEST"; do
		[[ -f $unit && ! -L $unit ]] || return 1
	done
}

check_upgrade_prerequisites() {
	# An interrupted upgrade transaction keeps the old ELF and unit as .s6-old.
	local hint=""
	if [[ -e $BINARY_DEST.s6-old || -L $BINARY_DEST.s6-old || -e $UNIT_DEST.s6-old || -L $UNIT_DEST.s6-old ]]; then
		local recovery_doc="${PURGE_BUNDLE_DIR:-$REPO_ROOT}/docs/UPGRADE_RECOVERY.md"
		hint=". A .s6-old file remains from an upgrade that was killed (SIGKILL, power loss or crash) or failed. First look for a non-empty receipt.json in the newest /var/tmp/purge-warden-v4-to-v5.* directory, created by that upgrade: if one exists, follow \"Manual schema-4 recovery\" in $recovery_doc. Otherwise, if $BINARY_DEST.s6-old --config <master> config lint passes, stop purge-warden-backup.timer, purge-warden-backup.service and purge-warden.service, move $BINARY_DEST.s6-old back to $BINARY_DEST and $UNIT_DEST.s6-old back to $UNIT_DEST (each that exists), put the publication store back from the newest /var/tmp/purge-warden-store.* directory created by that upgrade, only if ls -ld shows it as drwx------ root root and it holds .warden-cluster-publications (see \"Publication store snapshot\" in $recovery_doc), run systemctl daemon-reload, start purge-warden.service and, if systemctl is-enabled reports it enabled, purge-warden-backup.timer, then rerun --upgrade. If lint fails, follow \"End states after exit 75\" in $recovery_doc"
	fi
	# Without that evidence, uninstall.sh without --purge keeps the config and
	# the account, and a fresh install adopts them.
	local route=""
	[[ -n $hint ]] || route=". To reinstall and keep the config, run ${PURGE_BUNDLE_DIR:-$REPO_ROOT}/scripts/uninstall.sh (without --purge), then this installer without --upgrade"
	if [[ ! -f $BINARY_DEST || -L $BINARY_DEST || ! -x $BINARY_DEST ]] || ! is_elf_binary "$BINARY_DEST"; then
		if [[ -f $WRAPPER_DEST && ! -L $WRAPPER_DEST ]] && is_elf_binary "$WRAPPER_DEST"; then
			die "--upgrade refuses the pre-libexec raw-ELF layout at $WRAPPER_DEST; perform the separately reviewed legacy layout conversion first"
		fi
		die "--upgrade requires the current executable libexec ELF at $BINARY_DEST; this is a binary-only or partial installation requiring inspection (a fresh install repairs only a lone binary, or adopts a config kept by uninstall.sh)$hint$route"
	fi
	local required
	for required in "$UNIT_DEST" "$BACKUP_UNIT_DEST" "$BACKUP_TIMER_DEST"; do
		[[ -f $required && ! -L $required ]] || die "--upgrade requires the installed regular unit $required; this partial installation requires inspection$hint$route"
	done
	[[ -z $hint ]] || die "--upgrade refuses pre-existing .s6-old recovery evidence; nothing was changed$hint"
	local resolve_rc=0
	UPGRADE_CONFIG=$(resolve_upgrade_config) || resolve_rc=$?
	if [[ $resolve_rc -eq 3 ]]; then
		die "cannot determine the installed master; rerun the preview with sudo"
	elif [[ $resolve_rc -eq 2 ]]; then
		die "--upgrade refuses an unsupported higher-priority master; inspect or repair it before this transaction"
	elif [[ $resolve_rc -ne 0 ]]; then
		if [[ $DRY_RUN == "true" ]] && config_may_be_hidden; then
			die "cannot determine the installed master; rerun the preview with sudo"
		fi
		# Nothing at either path, so no config is lost by starting over.
		die "--upgrade requires one installed regular master config at $CONFIG_PATH or $LEGACY_CONFIG_PATH; this partial installation requires inspection. To reinstall, run ${PURGE_BUNDLE_DIR:-$REPO_ROOT}/scripts/uninstall.sh, then this installer without --upgrade"
	fi
	if legacy_purge_shield_present; then
		die "--upgrade refuses purge-shield artifacts or stale paths; complete the separately reviewed legacy product/layout conversion first"
	fi
	ok "upgrade mode: complete S6 layout detected; master: $UPGRADE_CONFIG"
}

# Could a config be there that this process simply cannot SEE?
#
# `[[ -f x ]]` is false for "no such file" AND for "permission denied on the
# path", and warden's state directory is `0750 purge-warden:purge-warden` —
# so every candidate reads absent to any user that is not root or the daemon.
# The real install runs as root and is unaffected. `--dry-run` deliberately
# does NOT escalate ("a preview doesn't need real privileges"), so the
# preview is exactly where this bites.
#
# Measured on the lab host 2026-08-15: `bash install.sh --dry-run --upgrade`
# as an ordinary user announced `init --lists security/malicious,privacy/ads,
# privacy/tracking` on a box carrying FOURTEEN lists and a healthy config —
# it had concluded "fresh install" from a permission error. Same shape as
# `Path::exists()` hiding EACCES in the daemon's own discovery: an absence
# and a refusal are different facts, and code that cannot tell them apart
# reports the wrong one with total confidence.
#
# True only when a state directory EXISTS but its contents are unreadable —
# i.e. there is something there we are being kept out of. On a genuinely
# clean machine the directories are absent and this is false, so a fresh
# install still previews as a fresh install.
config_may_be_hidden() {
	[[ $EUID -eq 0 ]] && return 1
	local dir
	for dir in "$(dirname "$CONFIG_PATH")" "$(dirname "$LEGACY_CONFIG_PATH")"; do
		[[ -d $dir && ! -x $dir ]] && return 0
	done
	return 1
}

# Generate the admin token when the install does not have one.
#
# Without it the box installs, filters, and answers DNS perfectly — and
# every mutating action refuses with "run `warden token generate`". The
# installer used to MIGRATE a legacy token (Phase 5.5) but never create
# one, so a clean install shipped a dashboard whose every write failed.
#
# Runs as purge-warden so the config mutation and the 0600 token file land
# with the right ownership. The plaintext is deliberately NOT echoed: the
# installer tees its whole output to $LOG_FILE, and a credential in an
# install log is a credential leak. It is saved to /var/lib/purge-warden/
# token, where every `warden` command on this host finds it automatically.
#
# No restart. If the daemon is already up (upgrade path) the new hash needs
# a config reload, and `ExecReload=` (`warden reload` as the daemon user,
# which needs no token) reaches `api_token_hash.store(...)` in handle_reload.
# A restart would stop answering DNS until the blocklists finish loading —
# minutes on a large corpus.
ensure_admin_token() {
	step "Phase 5.7: Admin token"

	local cfg="${1:-}"
	if [[ -z $cfg ]] && ! cfg=$(resolve_installed_config); then
		# As in prepare_backup_dir: a fresh preview has not created the
		# config that warden init writes at $CONFIG_PATH.
		if [[ $DRY_RUN == "true" ]]; then
			cfg="$CONFIG_PATH"
		else
			warn "no config found — skipping token generation"
			return 0
		fi
	fi

	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s warden --config %s token generate (as purge-warden, output suppressed)\n' \
			"$C_Y" "$C_R" "$cfg"
		return
	fi

	local out rc=0
	# `--config` goes BEFORE the subcommand. It is a GLOBAL flag on the
	# warden CLI; `token generate` itself takes no options but -h, so the
	# trailing form is rejected by clap:
	#
	#     unexpected argument '--config' found
	#     Usage: warden token generate
	#
	# Measured on the lab host: a fresh install completed with NO admin
	# token, and every mutating command would have refused. The failure was
	# non-fatal by design — the branch below warns and continues — so it
	# scrolled past in a wall of successful phases and the box looked
	# installed.
	out=$(su -s /bin/bash purge-warden -c \
		"$BINARY_DEST --config $(printf '%q' "$cfg") token generate" 2>&1) || rc=$?

	if [[ $rc -eq 0 ]]; then
		ok "admin token generated (saved to /var/lib/purge-warden/token, mode 0600)"
	elif [[ $out == *"token already exists"* ]]; then
		ok "admin token already configured — left untouched"
		return 0
	else
		warn "could not generate the admin token — mutating commands will refuse"
		printf '  %s\n' "$out"
		printf '  Generate it later with: %swarden token generate%s\n' "$C_D" "$C_R"
		return 0
	fi

	# Only reached when a token was just created. A daemon that is already
	# running holds no hash in memory yet; a reload loads it without downtime.
	# The reload reports the daemon's answer, which can be a refusal the
	# install has no part in, so it warns and the install goes on. Its 0 can
	# also mean still running, so the text does not call the token active.
	if systemctl is-active --quiet purge-warden.service 2>/dev/null; then
		if run systemctl reload purge-warden.service; then
			ok "daemon took the reload — the token applies when it ends, DNS never stopped answering"
		else
			warn "the daemon did not reload, so the new token is not active yet"
			printf '  Check %sjournalctl -u purge-warden%s, then run %ssystemctl reload purge-warden%s\n' \
				"$C_D" "$C_R" "$C_D" "$C_R"
		fi
	fi
}

# ── Phase 6: Prepare backup directory ─────────────────────────────────

# an internal review install-03/install-05: the config-patching half of the old
# Phase 6 is gone. warden init now writes a complete config (allow_from
# included) on fresh installs, and pre-existing configs are lint-gated
# in Phase 3.5 instead of sed-patched — no more silent no-op anchors,
# no more v0 `lists =` shape the v2 loader rejects.
prepare_backup_dir() {
	step "Phase 6: Prepare backup directory"

	# Resolve before the dry-run branch: no master after init is a real
	# failure, but a fresh preview has not created one yet.
	local cfg="${1:-}"
	if [[ -z $cfg ]] && ! cfg=$(resolve_installed_config); then
		if [[ $DRY_RUN == "true" ]]; then
			cfg="$CONFIG_PATH"
		else
			die "config.toml not found at $CONFIG_PATH or $LEGACY_CONFIG_PATH (warden init should have created it)"
		fi
	fi

	# Configs under /etc may have an explicit archive destination. Do not
	# parse TOML in shell or reown an operator's archive tree on upgrades.
	# Fresh scaffolds point at /var/lib; the backup engine creates that
	# directory as the daemon user on first use.
	if [[ $cfg == "$CONFIG_PATH" ]]; then
		if [[ $DRY_RUN == "true" ]]; then
			printf '  %s[dry]%s leave backup directories unchanged (fresh default: %s/backups)\n' \
				"$C_Y" "$C_R" "$(dirname "$LEGACY_CONFIG_PATH")"
		else
			ok "backup directory left unchanged — configured path is managed by the backup engine or operator"
		fi
		return
	fi

	# purge-warden owns this parent and can swap `backups` for a
	# symlink at any moment. Root therefore never touches the path: the work
	# below runs AS purge-warden, so following a link reaches only what that
	# user could already change, and a swap after this -L test gains nothing.
	# The test exists for the operator, not for safety.
	local BACKUP_DIR
	BACKUP_DIR="$(dirname "$cfg")/backups"
	if [[ -L $BACKUP_DIR ]]; then
		warn "$BACKUP_DIR is a symlink — refused, left unchanged (the installer never follows it)"
		return 0
	fi
	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s mkdir -p %s (as purge-warden, mode 0750)\n' \
			"$C_Y" "$C_R" "$BACKUP_DIR"
		return
	fi

	# Archives contain private config and device inventory, so never widen
	# the engine's 0750 directory mode to world-readable. A failure is not
	# fatal: this runs after the upgrade commit, and only archives depend on it.
	local q
	q=$(printf '%q' "$BACKUP_DIR")
	if ! su -s /bin/bash purge-warden -c "umask 027 && mkdir -p $q && chmod 0750 $q"; then
		warn "could not prepare $BACKUP_DIR as purge-warden (not a directory, or not owned by purge-warden) — scheduled backups fail until fixed"
		return 0
	fi
	ok "backup dir prepared: $BACKUP_DIR (owner purge-warden, mode 0750)"
}

# ── Phase 7: Install systemd unit + enable + start ────────────────────

install_unit() {
	step "Phase 7: Install systemd unit and start service"

	# an earlier release lesson: a unit-file edit (ProcSubset=pid hiding
	# /proc/net/) silently broke ARP for a whole session because a
	# manual deploy replaced the binary but not the unit. Surface
	# every unit mutation explicitly in upgrade mode so the operator
	# sees what's changing — even if nothing visibly breaks, the diff
	# tells them what to look for in journalctl afterwards.
	if [[ $UPGRADE == "true" && -f $UNIT_DEST && -f $UNIT_SRC ]]; then
		if cmp -s "$UNIT_SRC" "$UNIT_DEST"; then
			ok "unit file unchanged — no update needed"
		else
			warn "unit file differs from repo copy — will replace"
			if command -v diff >/dev/null 2>&1; then
				printf '\n  %s── unit diff (installed → repo) ──%s\n' "$C_D" "$C_R"
				diff -u "$UNIT_DEST" "$UNIT_SRC" | head -40 | sed 's/^/  /' || true
				printf '\n'
			fi
		fi
	fi

	run install -m 0644 "$UNIT_SRC" "$UNIT_DEST"
	restore_selinux_context "$UNIT_DEST"
	# Before the service starts, not after: a daemon that binds :53 and is
	# then unreachable reads as a warden failure, and the operator debugs
	# the wrong layer.
	open_dns_in_firewall
	run systemctl daemon-reload
	if [[ $DRY_RUN != "true" ]]; then
		systemctl reset-failed purge-warden.service 2>/dev/null || true
	fi

	# Upgrade path: the service was stopped in install_binary before
	# the replacement, so `enable --now` restarts it. But if
	# install_binary decided the service wasn't running, we'd leave
	# it stopped after a unit change — surface that explicitly.
	if [[ $UPGRADE == "true" && $DRY_RUN != "true" ]]; then
		run systemctl restart purge-warden.service
	else
		run systemctl enable --now purge-warden.service
	fi
	ok_after_run "purge-warden.service enabled and started"

	# ── Auto-backup oneshot + timer (an earlier release, v0.20.0) ─────────────
	# The .timer fires every hour; the .service runs `warden config
	# backup --auto`, which honours `[backup] auto_interval` and exits
	# 0 cleanly when not due / disabled / unset. Editing the TOML
	# takes effect on the next hourly tick — no daemon-reload needed.
	install_backup_unit_files
	run systemctl daemon-reload
	run systemctl enable --now purge-warden-backup.timer
	ok_after_run "purge-warden-backup.timer enabled (hourly wakeup, gated by [backup] auto_interval)"
}

# File-copy half shared by fresh orchestration and the post-finalize upgrade
# refresh. It controls no unit state.
install_backup_unit_files() {
	run install -m 0644 "$BACKUP_UNIT_SRC" "$BACKUP_UNIT_DEST"
	restore_selinux_context "$BACKUP_UNIT_DEST"
	run install -m 0644 "$BACKUP_TIMER_SRC" "$BACKUP_TIMER_DEST"
	restore_selinux_context "$BACKUP_TIMER_DEST"
}

refresh_backup_units_after_upgrade() {
	step "Post-commit: refresh backup unit files"
	local source dest
	for source in "$BACKUP_UNIT_SRC" "$BACKUP_TIMER_SRC"; do
		if [[ $source == "$BACKUP_UNIT_SRC" ]]; then dest=$BACKUP_UNIT_DEST; else dest=$BACKUP_TIMER_DEST; fi
		if cmp -s "$source" "$dest"; then
			ok "backup unit unchanged: $dest"
		else
			warn "backup unit differs from repo copy — updating after finalized transaction: $dest"
		fi
	done
	install_backup_unit_files
	run systemctl daemon-reload
}

# ── Phase 7.5: Install the operator wrapper (§4.40) ───────────────────

# Write /usr/local/bin/warden as an EXECUTABLE that routes to the daemon
# user (purge-warden). After §4.32 the IPC socket is peer-uid-gated 0600 —
# only the daemon user can talk to it — and /var/lib/purge-warden/ is 0750,
# so the config is unreadable too.
#
# 2026-08-08: the wrapper used to route ONLY uid 0, sending every other
# user down the `else` branch to a direct exec. That branch is the broken
# one: a non-root admin gets "no config file found", a fallback to
# ./control.sock, and a dashboard whose System panel sits on STARTING
# forever. A sudoer is already root-equivalent, so routing them grants no
# capability they could not take — it only removes the incantation.
#
# 2026-08-14: it stopped being a shell function. As a function in
# /etc/profile.d it existed only inside a LOGIN shell, and `warden` on PATH
# still resolved to the raw binary for everyone else — measured on
# the lab host:
#
#     env -i /bin/sh -c 'command -v warden'   ->   /usr/local/bin/warden
#
# From cron, from `ssh host warden status`, from any non-shell caller, that
# binary RAN, could not read the config, and reported what looks like a
# broken install. Worse than "not found", and unreachable by any amount of
# work on the function. The real binary moved to $BINARY_DEST (off PATH) and
# this path became the executable, so there is no longer an unrouted `warden`
# for a non-shell caller to find.
# True when $1 starts with the four-byte ELF magic (7f 45 4c 46).
#
# `file` is not installed on a minimal Debian or Fedora, so read the magic
# directly — od is coreutils and always there. Deliberately NOT a check for
# "is it a script": a truncated wrapper, or a wrapper from a future version,
# must not be reported as a stray binary.
is_elf_binary() {
	[[ -f $1 ]] || return 1
	local magic
	magic=$(od -An -tx1 -N4 -- "$1" 2>/dev/null | tr -d ' \n')
	[[ $magic == "7f454c46" ]]
}

install_operator_wrapper() {
	step "Phase 7.5: Install operator wrapper at $WRAPPER_DEST"

	# The operator's standing habit is to stream a fresh binary straight onto
	# /usr/local/bin/warden. Before §4.40-exec that WAS the binary and the copy
	# was the update; now it is the wrapper, so the same muscle memory silently
	# destroys the routing — and the copied binary is not even what the daemon
	# runs, because both units ExecStart $BINARY_DEST. Nothing breaks loudly:
	# `warden` still executes, just unrouted, and reports the config as missing
	# days later.
	#
	# Detect it and say so. The wrapper is rewritten below either way, so this
	# branch owns the REPORT, and the report is the point: an operator who is
	# told nothing repeats the copy.
	#
	# But an ELF here is NOT evidence of a copy on its own. On every host that
	# predates this split it is simply the old binary, sitting where the old
	# installer put it — and that is the common case, not the rare one. The
	# two are told apart by whether libexec was already populated when this
	# run started; see $LIBEXEC_BINARY_PREEXISTED.
	local clobbered=false migrated=false
	if [[ $DRY_RUN != "true" ]] && is_elf_binary "$WRAPPER_DEST"; then
		if [[ $LIBEXEC_BINARY_PREEXISTED == "true" ]]; then
			clobbered=true
		else
			migrated=true
		fi
	fi

	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s write %s (chmod 0755)\n' "$C_Y" "$C_R" "$WRAPPER_DEST"
		printf '  %s[dry]%s remove superseded %s\n' "$C_Y" "$C_R" "$LEGACY_PROFILED_WRAPPER"
		return
	fi

	# Written beside the target and moved into place, never `cat >` onto the
	# target itself. Two reasons, one of them measured:
	#
	#   - The file being replaced may be UNWRITABLE. A binary copied from a
	#     read-only store lands 0555, and `cat >` on it fails. Root normally
	#     bypasses that, but the failure mode is silent and total: the ELF
	#     survives, the `chmod 0755` below still runs, and the install reports
	#     an installed wrapper that was never written. Caught by the gate,
	#     which does not run as root.
	#   - A truncated write leaves every `warden` on the box broken. Replacing
	#     by rename means the path holds the old file or the new one, never
	#     half of either.
	#
	# The heredoc body is single-quoted so the install-time shell does NOT
	# expand $* / $@ — those expand when the operator runs the wrapper.
	local staged="$WRAPPER_DEST.new-$$"
	cat >"$staged" <<'WRAPEOF'
#!/bin/sh
# purge-warden operator wrapper (installed by scripts/install.sh §4.40).
#
# Why this exists: the IPC socket is peer-uid-gated 0600 owned
# purge-warden:purge-warden (§4.32) and /var/lib/purge-warden/ is 0750, so
# a shell that is not the daemon user can neither read the config nor talk
# to the daemon. It silently falls back to ./config.toml and ./control.sock
# and reports "no config file found" with a System panel stuck on STARTING.
#
# Why an EXECUTABLE and not a shell function: a function in /etc/profile.d is
# defined only inside a LOGIN shell. Everywhere else — cron, `ssh host warden
# status`, any non-shell caller — `warden` on PATH resolved to the raw binary,
# which ran, could not read the config, and reported a working install as
# broken. A file on PATH is visible to every caller a function is invisible to.
#
# Routing rules, in order:
#   1. An explicit --config, or a ./config.toml in the CWD, means the caller
#      is driving their own install (the dev workflow). Never route those —
#      routing would run a dev command against the system config.
#   2. The daemon user itself: nothing to route.
#   3. root: must DROP to the daemon user, because the peer-uid gate rejects
#      uid 0 outright (Connection reset by peer).
#   4. Any other user, when sudo is available: route through it. Someone who
#      can sudo is already root-equivalent, so this grants no capability they
#      could not take anyway — it only removes the incantation.
#   5. No sudo: run directly and let the binary report its own error.
#
# Known limit of routing: the CWD is NOT changed, so a relative path argument
# is resolved by the daemon user, who may not be able to read the caller's
# directory. That surfaces as a plain permission error, which is honest.
#
# `exec` IS correct here, and that inverts the old note. As a sourced FUNCTION
# `exec` would have replaced the operator's login shell with the warden process
# and killed the session when the command exited (an internal review wrapper-01). This is
# a separate PROCESS, so `exec` replaces only the wrapper: one less process in
# the chain, signals and exit status pass straight through, and nothing is left
# waiting to mangle them.
#
# POSIX sh, not bash: this runs from cron and from whatever /bin/sh the host
# ships (dash on Debian). `local` outside a function and `printf '%q'` are both
# bash extensions that PARSE fine and fail at runtime — the two bugs a syntax
# check cannot see, which is why the gate executes this file instead.

BIN=/usr/local/libexec/purge-warden/warden

if [ ! -x "$BIN" ]; then
	echo "warden: $BIN not found or not executable" >&2
	exit 127
fi

# Quote one argument for re-parsing by an inner shell: wrap it in single
# quotes, writing each embedded quote as '\''. This replaces `printf '%q '`,
# which is a bash builtin extension. Pure parameter expansion — no fork, and
# unlike a $(… | sed …) round-trip it cannot eat an argument's trailing
# newlines.
sq() {
	sq_rest=$1
	sq_out=''
	while :; do
		case $sq_rest in
		*"'"*)
			sq_out="$sq_out${sq_rest%%\'*}'\\''"
			sq_rest=${sq_rest#*\'}
			;;
		*)
			printf "'%s'" "$sq_out$sq_rest"
			return
			;;
		esac
	done
}

# 1 — the caller drives their own install.
for a in "$@"; do
	case "$a" in
	--config | --config=*)
		exec "$BIN" "$@"
		;;
	esac
done
# -e, NOT -r. The two differ on exactly one input: a ./config.toml that
# EXISTS but the caller cannot read. Under -r that fails the guard, so
# the wrapper routes to purge-warden — which does not change directory
# (see the note above), and whose non-root discovery ranks ./config.toml
# FIRST, ahead of /etc. The file the caller could not read then silently
# outranks the system master. The readability test and the identity that
# ends up reading are two different subjects.
#
# Rule 1 is about a dev config being PRESENT here, not about who can
# read it. Under -e that case runs unrouted and reports a plain
# permission error, which is honest — the same trade the CWD note above
# already makes.
if [ -e ./config.toml ]; then
	exec "$BIN" "$@"
fi

# 2 — already the daemon user.
if [ "$(id -un)" = purge-warden ]; then
	exec "$BIN" "$@"
fi

# 3 — root drops to the daemon user.
if [ "$(id -u)" -eq 0 ]; then
	# The `exec` inside the -c string replaces su's child shell, so the
	# chain is wrapper → su → warden with nothing idling in between.
	cmd=$(sq "$BIN")
	for a in "$@"; do
		cmd="$cmd $(sq "$a")"
	done
	exec su -s /bin/sh purge-warden -c "exec $cmd"
fi

# 4 — non-root admin routes through sudo.
if command -v sudo >/dev/null 2>&1; then
	exec sudo -u purge-warden "$BIN" "$@"
fi

# 5 — nothing to route with.
exec "$BIN" "$@"
WRAPEOF
	chmod 0755 "$staged"
	mv -f "$staged" "$WRAPPER_DEST"
	restore_selinux_context "$WRAPPER_DEST"
	ok "installed $WRAPPER_DEST"

	if [[ $migrated == "true" ]]; then
		# Not a warning. Nothing went wrong: this is what upgrading a
		# pre-split host looks like, and the operator only needs to know
		# that the two paths now mean different things.
		ok "migrated: $WRAPPER_DEST held the binary and is now the wrapper"
		printf '  The daemon runs %s%s%s from here on.\n' "$C_D" "$BINARY_DEST" "$C_R"
		printf '  Do not copy a binary onto %s%s%s again — that is the wrapper\n' \
			"$C_D" "$WRAPPER_DEST" "$C_R"
		printf '  now, and overwriting it breaks `warden` for every caller.\n'
	elif [[ $clobbered == "true" ]]; then
		warn "a raw binary had been copied over $WRAPPER_DEST — wrapper restored"
		printf '  That file is the routing wrapper, not the daemon binary. The daemon\n'
		printf '  runs %s%s%s, which this installer just replaced.\n' "$C_D" "$BINARY_DEST" "$C_R"
		printf '  To update warden, re-run this installer with %s--upgrade%s\n' "$C_B" "$C_R"
		printf '  instead of copying a binary onto %s%s%s.\n' "$C_D" "$WRAPPER_DEST" "$C_R"
	fi

	# The function is superseded, not merely redundant: /etc/profile.d is
	# sourced AFTER PATH is set, so a surviving `warden()` shadows the
	# executable in exactly the shell the operator uses interactively. They
	# would then be testing the old routing while reading the new install's
	# output.
	if [[ -f $LEGACY_PROFILED_WRAPPER ]]; then
		rm -f "$LEGACY_PROFILED_WRAPPER"
		ok "removed superseded shell function $LEGACY_PROFILED_WRAPPER"
	fi
}

# ── Phase 8: Verify ───────────────────────────────────────────────────

# The address and port of [server].listen as the installed binary reads it,
# printed as `ADDR PORT SCOPE`. A wildcard (0.0.0.0 or [::]) is asked at
# 127.0.0.1, since ::1 is not in the default allow_from, and its SCOPE is
# `wild`; any other address is `exact`. A value it cannot read warns and gives
# 127.0.0.1 port 53 as the default wildcard, so nothing from the value reaches
# dig unchecked. A preview with no config reads the --listen it would seed.
# Twin of listen_target in upgrade_config_gate.sh; change both together.
dns_listen() {
	local out lines addr port scope=exact re='^listen = "(\[[0-9A-Fa-f:.]+\]|[0-9.]+):([0-9]{1,5})"$'
	if [[ $DRY_RUN == "true" ]] && ! resolve_installed_config >/dev/null; then
		out="listen = \"$LISTEN\""
	else
		out=$(timeout 15 "$BINARY_DEST" --config "$(resolve_installed_config)" config show --section server 2>/dev/null) || out=""
	fi
	lines=$(grep '^listen = ' <<<"$out") || lines=""
	if [[ $lines != *$'\n'* && $lines =~ $re ]]; then
		addr=${BASH_REMATCH[1]#\[} port=${BASH_REMATCH[2]}
		addr=${addr%\]}
		if [[ $addr == 0.0.0.0 || $addr == :: ]]; then
			addr=127.0.0.1 scope=wild
		fi
		printf '%s %s %s' "$addr" "$port" "$scope"
	else
		warn "cannot read [server].listen from the installed config; the DNS checks ask 127.0.0.1 port 53"
		printf '127.0.0.1 53 wild'
	fi
}

verify() {
	step "Phase 8: Verify DNS resolution and filtering"

	local addr port at
	DNS_TARGET=$(dns_listen)
	read -r addr port _ <<<"$DNS_TARGET"
	# The form the hints print: dig's default port needs no -p.
	at="@$addr"
	[[ $port == 53 ]] || at="$at -p $port"

	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s dig %s google.com (expect A record)\n' "$C_Y" "$C_R" "$at"
		printf '  %s[dry]%s dig %s doubleclick.net (expect 0.0.0.0)\n' "$C_Y" "$C_R" "$at"
		return
	fi

	# Poll the actual DNS listener until it responds. Probing dig directly
	# is more reliable than grep'ing journalctl for a "DNS server listening"
	# log line, which can match a stale entry from a previous run within
	# the journal time window. We don't care about the answer — only that
	# something replied (dig returns 9 = "no reply from server" until then).
	# warden binds AFTER the initial blocklist load, so on a first run the
	# listener is genuinely absent until the whole corpus has been downloaded
	# and built. Measured on a datacentre link: 38.6s between "downloading
	# before the listener binds" and "DNS server listening", and a household
	# connection is slower. The old 30s ceiling therefore reported failure on
	# every fresh install it had just performed correctly — and a fresh
	# install is the only kind `curl … | sh` ever does.
	#
	# Bounded by the unit's health, not by patience alone: once the service
	# stops being active there is nothing left to arrive, so stop waiting
	# instead of spending the rest of the window on a dead daemon.
	#
	# Real seconds, not loop passes: a pass is a dig of up to 1s plus the
	# sleep, so counting passes waited up to twice the ceiling.
	local ceiling=${PURGE_LISTENER_TIMEOUT:-600}
	log "waiting for the DNS listener on $addr port $port to accept queries (up to ${ceiling}s;"
	log "a first run downloads and builds the blocklists before it binds)"
	local start=$SECONDS elapsed=0 listening=false died=false
	while ((elapsed < ceiling)); do
		if dig "@$addr" -p "$port" +time=1 +tries=1 +norec localhost >/dev/null 2>&1; then
			listening=true
			break
		fi
		if ! systemctl is-active --quiet purge-warden; then
			died=true
			break
		fi
		if [[ $IS_TTY == "true" ]]; then
			printf '\r  %swaiting…%s %ds' "$C_D" "$C_R" "$elapsed"
		fi
		sleep 1
		elapsed=$((SECONDS - start))
	done
	elapsed=$((SECONDS - start))
	if [[ $IS_TTY == "true" ]]; then printf '\r\033[K'; fi
	# Neither failure may fall through to the checks below: they would probe
	# a closed port and blame upstream.
	if [[ $listening == "true" ]]; then
		ok "DNS listener ready (after ${elapsed}s)"
	elif [[ $died == "true" ]]; then
		err "purge-warden stopped while starting up — it is not listening on $addr port $port"
		printf '\n  Find out why: %sjournalctl -u purge-warden -n 50%s\n\n' "$C_D" "$C_R"
		agent_left_off
		exit 5
	else
		# Still running, so still loading. A status of its own (3, see
		# --help): nothing failed, and the operator can watch it finish.
		warn "DNS listener on $addr port $port not ready after ${elapsed}s, and purge-warden is still running"
		printf '\n  The first start downloads and builds the blocklists before it answers\n'
		printf '  DNS; on a slow link that takes longer than this wait. This is not an\n'
		printf '  upstream failure.\n'
		printf '    Watch it finish:          %sjournalctl -u purge-warden -f%s\n' "$C_D" "$C_R"
		printf '    Ready when this answers:  %sdig %s example.com%s\n' "$C_D" "$at" "$C_R"
		printf '    Then check filtering:     %sdig %s doubleclick.net%s (expect 0.0.0.0)\n' "$C_D" "$at" "$C_R"
		printf '    Wait longer next time:    %sPURGE_LISTENER_TIMEOUT=<seconds>%s (this run waited %ss)\n' "$C_D" "$C_R" "$elapsed"
		if [[ -n ${LOG_FILE:-} ]]; then
			printf '    Full install log:         %s\n' "$LOG_FILE"
		fi
		printf '\n'
		agent_left_off
		printf '  Everything is installed; the DNS checks and the final summary were\n'
		printf '  skipped. Exit status 3.\n\n'
		exit 3
	fi

	# EVERY capture below is protected, and that is the contract of this
	# function rather than a style choice. dig exits 9 when nothing answers,
	# `head` does not mask it under pipefail, and a bare assignment carrying
	# that status meets errexit and kills the installer on the line ABOVE the
	# diagnostic written for exactly this case — the operator gets status 9
	# and no explanation, on an install that may be seconds from working. A
	# CONDITION or an `|| true`, never a bare assignment, as the getent probe
	# in classify_existing_install also records.
	local allow_raw="" allow_ip=""
	allow_raw=$(dig "@$addr" -p "$port" google.com +short +time=3 2>&1) || true
	allow_ip=$(first_ipv4 "$allow_raw") || true
	if [[ -z $allow_ip || $allow_ip == "0.0.0.0" ]]; then
		err "google.com did NOT resolve to a real IP on $addr port $port (got: '${allow_raw:-<empty>}')"
		printf '\n  Upstream resolution is broken. Check:\n'
		printf '    - Upstream reachability: %sdig @<the address in upstream.servers> example.com%s\n' "$C_D" "$C_R"
		printf '    - See it with:           %swarden config show%s\n' "$C_D" "$C_R"
		printf '    - Recent errors:         %sjournalctl -u purge-warden -n 30%s\n\n' "$C_D" "$C_R"
		agent_left_off
		exit 5
	fi
	ok "google.com → $allow_ip (resolved via upstream)"

	# an internal review: the blocked-domain check must POLL, not one-shot. On a
	# fresh install the first blocklist download (~hundreds of MB for the
	# default trio) takes minutes; an immediate dig forwards the real IP
	# and a one-shot check false-fails a perfectly correct install. The
	# bound stays a HARD failure — a daemon that still forwards a
	# known-listed domain after the window is a non-filtering install,
	# which is exactly what this phase exists to catch.
	log "waiting for first blocklist download + ingest (up to ${BLOCK_VERIFY_TIMEOUT_SECS}s)"
	local block_raw="" block_ip="" block_start=$SECONDS block_waited=0 blocked=false
	while ((block_waited < BLOCK_VERIFY_TIMEOUT_SECS)); do
		block_raw=$(dig "@$addr" -p "$port" doubleclick.net +short +time=3 2>&1) || true
		block_ip=$(first_ipv4 "$block_raw") || true
		if [[ $block_ip == "0.0.0.0" ]]; then
			blocked=true
			break
		fi
		if [[ $IS_TTY == "true" ]]; then
			printf '\r  %slists downloading…%s %ds (doubleclick.net → %s)' \
				"$C_D" "$C_R" "$block_waited" "${block_ip:-<no answer>}"
		fi
		sleep 5
		block_waited=$((SECONDS - block_start))
	done
	if [[ $IS_TTY == "true" ]]; then printf '\r\033[K'; fi
	if [[ $blocked != "true" ]]; then
		err "doubleclick.net was NOT blocked on $addr port $port after ${BLOCK_VERIFY_TIMEOUT_SECS}s (got: '${block_raw:-<no answer>}')"
		printf '\n  The daemon is up but filtering nothing — this install is NOT protecting you.\n'
		printf '  Diagnose:\n'
		printf '    - List download progress: %sjournalctl -u purge-warden -n 50 | grep -i list%s\n' "$C_D" "$C_R"
		printf '    - Re-check later:         %sdig %s doubleclick.net%s\n' "$C_D" "$at" "$C_R"
		# Name the config the daemon actually loaded, not $CONFIG_PATH: on an
		# /etc-master host the latter does not exist and the operator greps a
		# missing file while diagnosing a live failure. Falls back to
		# $CONFIG_PATH only if nothing resolves, which cannot happen here
		# (Phase 5 ran) but keeps the printf total.
		local cfg_hint
		cfg_hint=$(resolve_installed_config) || cfg_hint="$CONFIG_PATH"
		printf '    - Subscriptions:          %sgrep -A3 blocklists %s%s\n\n' "$C_D" "$cfg_hint" "$C_R"
		agent_left_off
		exit 5
	fi
	ok "doubleclick.net → 0.0.0.0 (blocked, after ${block_waited}s)"
}

# ── Phase 8.5: Operator path ──────────────────────────────────────────

# Verify the human can actually drive the thing we just installed.
#
# This phase exists because Phase 8 is careful about the wrong half. It
# polls upstream resolution, then polls for a blocked domain with a
# minutes-long budget — genuinely thorough about whether the PRODUCT works.
# It then hands off to print_next_steps, which tells the operator to run
# `warden dashboard`: the one command nothing in this script has ever run.
#
# On 2026-08-08 that gap cost an evening. Every metric the installer
# measures was green — daemon active, 3/3 lists, 11.9M domains, blocking
# correct — and `warden dashboard` as a normal user reported "no config
# file found (os error 2)" with a System panel frozen on STARTING. The
# installer verified the product and printed an instruction it had never
# verified.
#
# WARN, never exit: DNS filtering works with or without the operator path,
# and failing the install here would mark a filtering box as failed. The
# hard failures stay with the DNS checks that already own them.
verify_operator_path() {
	step "Phase 8.5: Verify the operator path"

	local target="${SUDO_USER:-}"
	if [[ -z $target || $target == "root" ]]; then
		warn "no non-root invoker to test (SUDO_USER unset — direct root login?)"
		printf '  Log in as your normal user and run %swarden status%s to confirm.\n' \
			"$C_D" "$C_R"
		return 0
	fi

	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s su - %s -c '"'"'warden status'"'"'\n' "$C_Y" "$C_R" "$target"
		return
	fi

	# ── 8.5a — PATH resolution, as $target, WITHOUT sudo ──────────────
	#
	# `command -v` resolves a name; it does not run the wrapper, so it never
	# reaches the wrapper's `sudo -u purge-warden` branch and never prompts.
	# That makes this measurable on every host, including the password-sudo
	# majority the phase used to skip entirely.
	#
	# Two distinct failures, and the message has to tell them apart:
	#   - resolves to nothing: $WRAPPER_DEST is not on $target's PATH.
	#   - resolves to the bare word `warden`: something is shadowing the file
	#     with a shell FUNCTION. That was warden's own pre-§4.40 layout, so a
	#     stale /etc/profile.d file surviving the upgrade lands here — and the
	#     function is invisible to cron, which is the bug the executable fixed.
	local path_out path_rc=0
	path_out=$(su - "$target" -c 'command -v warden' 2>&1) || path_rc=$?
	if [[ $path_rc -eq 0 && $path_out == "$WRAPPER_DEST" ]]; then
		ok "wrapper resolves on '$target' PATH: $WRAPPER_DEST"
	else
		warn "'$target' does not resolve \`warden\` to $WRAPPER_DEST"
		printf '\n  What their shell resolved: %s\n' "${path_out:-<nothing>}"
		if [[ $path_out == "warden" ]]; then
			printf '  That is a shell FUNCTION shadowing the file — cron and ssh\n'
			printf '  will not see it. Look for a stray %s/etc/profile.d/*warden*%s\n' \
				"$C_D" "$C_R"
		fi
		printf '\n'
	fi

	# The wrapper must be the script, not the raw ELF. Phase 7.5 guarantees
	# it; this asserts the guarantee held rather than assuming it. A host
	# still carrying the pre-libexec layout runs the binary unrouted, which
	# starts and then fails to read the config — worse than absent, because
	# it looks like a product fault.
	if is_elf_binary "$WRAPPER_DEST"; then
		warn "$WRAPPER_DEST is a raw binary, not the wrapper"
		printf '\n  Phase 7.5 should have replaced it. Routing will not happen.\n\n'
	fi

	# ── 8.5b — the product itself, as the daemon user, WITHOUT sudo ────
	#
	# THE check the 2026-08-08 incident called for: `os error 2` was config
	# discovery failing for purge-warden, and that is measurable here with no
	# password at all — root switches user without one. Everything below this
	# point needs $target's sudo; this does not, so it runs first and always.
	#
	# Through $WRAPPER_DEST rather than $BINARY_DEST: as purge-warden the
	# wrapper takes branch 2 ("the daemon user itself: nothing to route") and
	# execs the same binary, so one extra link is verified at zero cost.
	#
	# `su -s /bin/bash`, NOT `su -`. The dash form resets $HOME, and config
	# discovery is the property under test — verify the invocation the
	# wrapper's own root branch makes, not a neighbouring one.
	local svc_out svc_rc=0
	svc_out=$(su -s /bin/bash purge-warden -c "exec $WRAPPER_DEST status" 2>&1) || svc_rc=$?
	if [[ $svc_rc -eq 0 && $svc_out == *"is running"* ]]; then
		ok "the daemon user can read its own config and reach the socket"
	else
		warn "purge-warden cannot drive warden — the operator path cannot work"
		printf '\n  This is the half that does NOT depend on your sudo rules, so a\n'
		printf '  failure here is the product, not the plumbing.\n'
		printf '  What warden said:\n'
		printf '    %s\n' "${svc_out:-<no output>}" | head -5
		printf '\n'
	fi

	# ── 8.5c — the sudo hop, only where measuring it is free ───────────
	#
	# The wrapper's non-root branch is `sudo -u purge-warden`, so the checks
	# below run sudo AS $target. On a host where sudo asks for a password —
	# the Fedora and Debian default; measured on the lab host — that
	# surfaces as a bare `[sudo] password for <user>:` in the middle of an
	# install, with nothing on screen explaining who wants it. Worse in a
	# non-interactive run: sudo fails, and this reports that the operator
	# path is broken when it is merely password-protected.
	#
	# Needing a password is CORRECT behaviour, not a fault, so probe for it
	# first and report it as its own outcome. `-n` never prompts.
	#
	# Probed through `su -` rather than directly, because $target's sudo
	# rules can differ from root's view of them (NOPASSWD is per-user), and
	# because it is the same shell shape the real check uses.
	#
	# Deliberately NOT `ok`, and deliberately NOT `warn`. `sudo -n` fails
	# for two different reasons — a password is required, or $target may not
	# run sudo at all — and nothing short of parsing sudo's error text tells
	# them apart. That text is LOCALISED (the probe host answers in Italian:
	# "è necessaria una password"), so matching it is a detector a language
	# setting defeats. `ok` would be a false all-clear on the non-sudoer;
	# `warn` would be a false alarm on the password host, which is the very
	# noise this branch exists to remove. So: state what was not measured,
	# and claim neither outcome.
	#
	# What this branch may NO LONGER say is "operator path NOT exercised".
	# It said exactly that until 2026-08-15, and it was the whole defect:
	# password-sudo is the default on both target distros, so the phase
	# built after the 2026-08-08 incident skipped on nearly every host and
	# printed an instruction it had never run — the very thing it existed to
	# stop. 8.5a and 8.5b above are measured unconditionally, so the honest
	# claim is narrow: one hop of three is unmeasured.
	if ! su - "$target" -c 'sudo -n true' >/dev/null 2>&1; then
		printf '%s·%s the sudo hop was not measured: sudo needs a password for '"'"'%s'"'"'\n' \
			"$C_B" "$C_R" "$target"
		printf '  Testing it would prompt for a password mid-install. PATH resolution\n'
		printf '  and the daemon user'"'"'s own access ARE verified above.\n'
		printf '  Confirm the last hop after logging in: %swarden status%s\n' "$C_D" "$C_R"
		printf '  If that fails, %s'"'"'%s'"'"' may not be a sudoer%s — check with %ssudo -l%s\n' \
			"$C_D" "$target" "$C_R" "$C_D" "$C_R"
		return 0
	fi

	# A LOGIN shell (`su -`). That used to be the ONLY shape worth testing,
	# because the wrapper was a function in /etc/profile.d and nothing else
	# sourced it. It is now an executable on PATH, so this measures PATH
	# resolution plus routing, and the login shell is merely the shape an
	# operator most often uses.
	#
	# Do not reword this invocation lightly: arm J of
	# check_install_config_resolution.sh pins the literal string, because the
	# property it guards is that the `sudo -n` probe above runs BEFORE the
	# call that can prompt.
	local out rc=0
	out=$(su - "$target" -c 'warden status' 2>&1) || rc=$?

	# The needle is POSITIVE — real daemon data in the output — and not a
	# list of error phrasings to reject. Both would pass today (measured on
	# home-warden: working rc=0 with "is running"; broken rc=2 without it),
	# but they rot in opposite directions. A negative match fails OPEN: the
	# day someone rewords the discovery warning, this reports a working
	# operator path that is broken. A positive match fails CLOSED: the same
	# rewording produces a spurious warning, which is noisy and harmless.
	# For a warn-only check, pick the needle whose failure mode is a false
	# alarm rather than a false all-clear.
	#
	# Safe here because Phase 8 already hard-failed unless the daemon was
	# answering, so "not running" at this point cannot mean a legitimately
	# stopped daemon.
	# Exit 7 is a degraded daemon: it answered, so the operator path works.
	if [[ ($rc -eq 0 || $rc -eq 7) && $out == *"is running"* ]]; then
		ok "operator path works: '$target' can run \`warden status\`"
	else
		warn "'$target' cannot drive warden from a login shell"
		printf '\n  The daemon is fine — this is the operator path only.\n'
		printf '  What warden said:\n'
		printf '    %s\n' "${out:-<no output>}" | head -5
		printf '\n  Check the wrapper is present and executable:\n'
		printf '    %sls -l %s%s\n' "$C_D" "$WRAPPER_DEST" "$C_R"
		printf '    %ssu - %s -c '"'"'command -v warden'"'"'%s\n' "$C_D" "$target" "$C_R"
		printf '  Meanwhile this always works:\n'
		printf '    %ssudo -u purge-warden warden status%s\n\n' "$C_D" "$C_R"
		return 0
	fi

	# The NON-login half, and the reason this phase grew a second test.
	# print_next_steps now tells the operator that cron, ssh and scripts all
	# reach warden. That claim was false for the entire life of the shell
	# function, and printing an unverified instruction is precisely the defect
	# this phase was created to stop — it verified the product and printed a
	# command it had never run.
	#
	# Absolute path, not `warden`: PATH containing /usr/local/bin is a distro
	# guarantee, not a property of ours, and testing it here would fail on
	# someone's stripped PATH for a reason that is not our bug. What IS ours is
	# that the file works with no profile sourced at all — the cron shape.
	#
	# `cd /` first, and it is load-bearing. A non-login `su` does NOT change
	# directory, so the child inherits the CWD this installer was invoked
	# from — a git checkout, which in the documented dev layout holds a
	# ./config.toml. That trips wrapper rule 1, the call runs unrouted, and
	# this reports a broken non-login path on a host where it is fine. The
	# login check above is immune only because `su -` chdirs to $HOME.
	local nl_out nl_rc=0
	nl_out=$(su -s /bin/sh "$target" -c "cd / && $WRAPPER_DEST status" 2>&1) || nl_rc=$?
	if [[ $nl_rc -eq 0 && $nl_out == *"is running"* ]]; then
		ok "non-login path works: cron/ssh/scripts reach $WRAPPER_DEST"
		return 0
	fi

	warn "the non-login path is broken — cron and \`ssh host warden …\` will fail"
	printf '\n  A login shell works, so the wrapper is installed and routes.\n'
	printf '  What %s said without a login shell:\n' "$WRAPPER_DEST"
	printf '    %s\n' "${nl_out:-<no output>}" | head -5
	printf '\n'
}

# ── Phase 9: Next steps ───────────────────────────────────────────────

print_next_steps() {
	step "Install complete"
	local ip port scope at hostport
	# An upgrade runs no verify, so it has not asked yet.
	[[ -n $DNS_TARGET ]] || DNS_TARGET=$(dns_listen)
	read -r ip port scope <<<"$DNS_TARGET"
	# A wildcard is asked at 127.0.0.1, which a LAN host cannot use: show the
	# LAN address. Any other address is the only one the daemon answers on.
	[[ $scope != wild ]] || ip=$(detect_lan_ip || echo "<this-host>")
	at=$ip hostport="$ip:$port"
	[[ $port == 53 ]] || at="$ip -p $port"
	[[ $ip != *:* ]] || hostport="[$ip]:$port"

	printf '\n'
	printf '%s✓%s purge-warden is running on %s%s%s\n\n' "$C_G" "$C_R" "$C_B" "$hostport" "$C_R"
	printf '%sNext steps:%s\n' "$C_B" "$C_R"
	printf '  1. Point your router'"'"'s DHCP at %s%s%s as primary DNS\n' "$C_B" "$ip" "$C_R"
	printf '     (or configure individual LAN devices directly)\n'
	printf '  2. Watch live logs: %sjournalctl -fu purge-warden%s\n' "$C_D" "$C_R"
	printf '  3. Top blocked / queried domains: %swarden stats%s\n' "$C_D" "$C_R"
	printf '  4. Per-device profiles: %swarden device add <id> --mac <mac> --profile <profile>%s\n' "$C_D" "$C_R"
	printf '  5. Interactive dashboard: %swarden dashboard%s\n' "$C_D" "$C_R"
	printf '\n%sAbout running `warden` as yourself:%s\n' "$C_B" "$C_R"
	printf '  The daemon owns its config and its control socket, so `warden` has to run\n'
	printf '  as the %spurge-warden%s user. %s%s%s does that for you — it is an\n' \
		"$C_B" "$C_R" "$C_B" "$WRAPPER_DEST" "$C_R"
	printf '  executable on your PATH, so every caller finds it: an interactive shell,\n'
	printf '  %sssh host warden status%s, cron, a script, a systemd unit.\n' "$C_D" "$C_R"
	printf '  The daemon itself runs %s%s%s,\n' "$C_D" "$BINARY_DEST" "$C_R"
	printf '  which is deliberately NOT on PATH.\n'
	printf '  Always works too: %ssudo -u purge-warden warden status%s\n' "$C_D" "$C_R"
	# The shell function is removed by Phase 7.5, but a shell that was ALREADY
	# open when this ran still carries it in memory, where it shadows the
	# executable. Harmless — the old function calls this same path, which now
	# routes — but the extra hop is invisible and confusing to debug.
	printf '  Upgrading from a %s/etc/profile.d%s wrapper? Shells already open still hold\n' "$C_D" "$C_R"
	printf '  the old function: run %sunset -f warden%s in them, or just log in again.\n' "$C_D" "$C_R"
	printf '\n%sTest from another LAN host:%s\n' "$C_B" "$C_R"
	printf '  %sdig @%s doubleclick.net    # expect 0.0.0.0 (blocked)%s\n' "$C_D" "$at" "$C_R"
	printf '  %sdig @%s google.com         # expect a real IP%s\n' "$C_D" "$at" "$C_R"
	printf '\n%sTo uninstall:%s\n' "$C_B" "$C_R"
	printf '  %ssudo %s/scripts/uninstall.sh%s\n' "$C_D" "$REPO_ROOT" "$C_R"

	if [[ -n $LOG_FILE ]]; then
		printf '\n%sFull install log:%s %s\n' "$C_B" "$C_R" "$LOG_FILE"
	fi
	printf '\n'
}

# ── Pre-step: migrate an existing purge-shield install ────────────────

# Detect a legacy purge-shield install and convert it to purge-warden
# BEFORE the normal install steps run (v0.21.0 rename, Decision A).
# Delegates to scripts/migrate-shield-to-warden.sh, which is idempotent
# and a clean no-op on a fresh machine. Runs ahead of install_binary /
# run_warden_init / install_unit so the rest of the flow operates on the
# already-renamed user + directories; install.sh then recreates the
# wrapper, resolved drop-in, units, and starts the daemon (warden-named).
migrate_existing_install() {
	local migrate_script="$SCRIPT_DIR/migrate-shield-to-warden.sh"
	[[ -f $migrate_script ]] || return 0
	# Detection is the migrate script's own job — duplicating it here made
	# this hook blind to the host it matters most on: one an earlier version
	# of the script already migrated has no old unit, user or directory, yet
	# can still carry paths into the dead tree in its config. The script is
	# idempotent and exits 0 with "nothing to migrate" on a fresh machine.
	step "Pre-step: migrate an existing purge-shield install → purge-warden"
	if [[ $DRY_RUN == "true" ]]; then
		bash "$migrate_script" --dry-run
	else
		bash "$migrate_script"
	fi
}

run_upgrade_transaction() {
	local args=(--binary "$BINARY_PATH" --config "$UPGRADE_CONFIG")
	[[ $DRY_RUN == "true" ]] && args+=(--dry-run)
	# on_signal reads the status of a real transaction, never of a preview.
	[[ $DRY_RUN == "true" ]] || UPGRADE_GATE_RUNNING="true"
	"$SCRIPT_DIR/upgrade_config_gate.sh" "${args[@]}"
}

refuse_unsafe_fresh_legacy_conversion() {
	if [[ $DRY_RUN != "true" ]] && legacy_purge_shield_present; then
		die "fresh install refuses while purge-shield artifacts or stale paths remain; complete the separately reviewed purge-shield conversion first, then install warden"
	fi
}

prepare_fresh_install() {
	refuse_unsafe_fresh_legacy_conversion
	migrate_existing_install
}

# get.sh runs this before it swaps the bundle: the host refusals of the real
# run, in its order, with no sudo, no log tee and no prompt. A source build
# has no binary to lint a kept config with until it is built.
preflight_only() {
	[[ $UPGRADE == "true" ]] || refuse_unsafe_fresh_legacy_conversion
	preflight
	if [[ $UPGRADE != "true" && $MODE != "build" ]]; then
		lint_existing_config
	fi
	exit 0
}

# ── Main ──────────────────────────────────────────────────────────────

main() {
	ORIG_ARGS="$*"
	ORIG_ARGV=("$@")

	while [[ $# -gt 0 ]]; do
		case $1 in
			--lan-cidr)
				require_value "$1" "$@"
				LAN_CIDR="$2"
				shift 2
				;;
			--lan-cidr=*)
				LAN_CIDR="${1#*=}"
				shift
				;;
			--listen)
				require_value "$1" "$@"
				LISTEN="$2"
				shift 2
				;;
			--listen=*)
				LISTEN="${1#*=}"
				shift
				;;
			--upstream)
				require_value "$1" "$@"
				UPSTREAM="$2"
				shift 2
				;;
			--upstream=*)
				UPSTREAM="${1#*=}"
				shift
				;;
			--lists)
				require_value "$1" "$@"
				LISTS="$2"
				shift 2
				;;
			--lists=*)
				LISTS="${1#*=}"
				shift
				;;
			--build-from-source)
				MODE="build"
				shift
				;;
			--binary)
				require_value "$1" "$@"
				MODE="binary"
				BINARY_PATH="$2"
				shift 2
				;;
			--binary=*)
				MODE="binary"
				BINARY_PATH="${1#*=}"
				shift
				;;
			--upgrade)
				UPGRADE="true"
				shift
				;;
			--dry-run)
				DRY_RUN="true"
				shift
				;;
			--agent-access)
				AGENT_ACCESS="true"
				shift
				;;
			# An empty =value is refused like a missing one: it would read as
			# the default.
			--agent-listen)
				require_value "$1" "$@"
				AGENT_LISTEN="$2"
				shift 2
				;;
			--agent-listen=*)
				AGENT_LISTEN="${1#*=}"
				[[ -n $AGENT_LISTEN ]] || require_value --agent-listen
				shift
				;;
			--agent-allow-from)
				require_value "$1" "$@"
				AGENT_ALLOW_FROM="$2"
				shift 2
				;;
			--agent-allow-from=*)
				AGENT_ALLOW_FROM="${1#*=}"
				[[ -n $AGENT_ALLOW_FROM ]] || require_value --agent-allow-from
				shift
				;;
			--agent-level)
				require_value "$1" "$@"
				AGENT_LEVEL="$2"
				shift 2
				;;
			--agent-level=*)
				AGENT_LEVEL="${1#*=}"
				[[ -n $AGENT_LEVEL ]] || require_value --agent-level
				shift
				;;
			--agent-logs)
				require_value "$1" "$@"
				AGENT_LOGS="$2"
				shift 2
				;;
			--agent-logs=*)
				AGENT_LOGS="${1#*=}"
				[[ -n $AGENT_LOGS ]] || require_value --agent-logs
				shift
				;;
			--agent-expires)
				require_value "$1" "$@"
				AGENT_EXPIRES="$2"
				shift 2
				;;
			--agent-expires=*)
				AGENT_EXPIRES="${1#*=}"
				[[ -n $AGENT_EXPIRES ]] || require_value --agent-expires
				shift
				;;
			# Not in --help: get.sh runs it before it replaces the active bundle.
			--preflight-only)
				PREFLIGHT_ONLY="true"
				shift
				;;
			--yes | -y)
				YES="true"
				shift
				;;
			--help | -h)
				print_help
				exit 0
				;;
			*)
				err "unknown argument: $1"
				# As in require_value: under get.sh, name the kept bundle's installer.
				printf '\nRun: %s%s --help\n\n' "${PURGE_BUNDLE_DIR:-$0}" "${PURGE_BUNDLE_DIR:+/scripts/install.sh}"
				exit 2
				;;
		esac
	done
	validate_agent_flags

	# The refusal checks alone, before sudo and the log tee: no host change.
	if [[ $PREFLIGHT_ONLY == "true" ]]; then
		preflight_only
	fi

	# Auto-escalate to root via sudo (smoother than "re-run with sudo").
	# Re-exec with the ORIGINAL argv so the second pass parses the same flags.
	# NO_COLOR is preserved via sudo -E so output stays consistent.
	# Skipped in --dry-run: a preview doesn't need real privileges, and
	# making the user type a sudo password just to see what WOULD happen
	# defeats the purpose of the flag.
	if [[ $EUID -ne 0 && $DRY_RUN != "true" ]]; then
		if command -v sudo >/dev/null 2>&1; then
			printf '%s▸%s not running as root — re-executing via sudo\n' "$C_B" "$C_R"
			exec sudo -E bash "$0" "${ORIG_ARGV[@]}"
		fi
		err "this installer must run as root, and sudo is not available"
		printf '\n  Re-run from a root shell: %sbash %s %s%s\n\n' "$C_B" "$0" "$ORIG_ARGS" "$C_R"
		exit 1
	fi

	# Tee stdout+stderr to a log file for real runs. Color escapes are already
	# baked into the format strings (evaluated at script-load while stdout was
	# still a TTY), so the terminal still shows color and the log captures
	# everything — ANSI and all. Users can strip with `sed 's/\x1b\[[0-9;]*m//g'`.
	if [[ $DRY_RUN != "true" ]]; then
		LOG_FILE="/var/log/purge-warden-install-$(date +%Y%m%d-%H%M%S).log"
		install -m 0755 -d /var/log 2>/dev/null || true
		# Tee stdout+stderr to a log file. $! captures the tee PID so we
		# can wait on it at exit — otherwise the parent's exit races the
		# tee subprocess and the last ~20 lines get lost before the FIFO
		# flushes.
		#
		# tee ignores SIGTTIN/SIGTTOU because it shares this script's
		# process group, and `curl … | sudo sh` can leave that group in the
		# BACKGROUND of the terminal: the first `read </dev/tty` then makes
		# the kernel group-stop every member, and sudo resumes only the
		# command it monitors. A stopped tee never drains the pipe again,
		# so the install runs to completion with every byte after the first
		# prompt invisible — on screen AND in this log. tee never reads the
		# terminal, so ignoring both signals costs it nothing.
		#
		# tee also ignores HUP, TERM and PIPE. A terminal signal reaches the
		# whole group while the upgrade gate may still have to restore the old
		# version and report it. A dead tee would lose that report, on screen
		# and in this log. tee exits at end of input. INT and QUIT are not
		# listed: bash already ignores them for this asynchronous command, and
		# naming them in the trap would undo that at exec. Measured.
		exec > >(trap '' TTIN TTOU HUP TERM PIPE; exec tee -a "$LOG_FILE") 2>&1
		LOG_TEE_PID=$!
		trap drain_log_tee EXIT
		log "logging to $LOG_FILE"
	else
		warn "DRY RUN — no changes will be made"
	fi

	# Refuse before preflight can reconfigure systemd-resolved. Dry-run keeps
	# the converter's read-only preview available.
	if [[ $UPGRADE != "true" ]]; then
		refuse_unsafe_fresh_legacy_conversion
	fi
	preflight
	show_plan
	show_disclaimer

	# Ask for confirmation unless --yes, --dry-run, or no TTY at all.
	# /dev/tty lets the prompt work even when stdin is piped (curl | bash).
	#
	# The reachability test is an actual OPEN, not `[[ -r /dev/tty ]]`. That
	# stats the device node, which is mode 0666 even where the process has no
	# controlling terminal, so it answers true, this branch is skipped, and
	# `confirm` then fails its read with ENXIO. confirm() cannot distinguish a
	# failed read from a declined prompt — both are `return 1` — so a piped
	# install on a headless host would stop as declined and install nothing,
	# instead of going on with the defaults. Measured, not theorised.
	if [[ $YES != "true" && $DRY_RUN != "true" ]]; then
		if ! have_tty; then
			warn "no TTY detected — proceeding with defaults (use --yes to silence)"
		elif ! confirm "Accept these terms and proceed with the install?"; then
			err "terms not accepted — nothing was installed"
			exit 1
		fi
	fi

	if [[ $UPGRADE == "true" ]]; then
		if [[ $DRY_RUN == "true" ]]; then
			step "S6 upgrade preview"
			log "previewing transaction order only; no schema, health, or finalization claim is made"
			run_upgrade_transaction
			log "[dry] after a successful transaction, would repair daemon home/token/backup directory, install the OUI vendor table, refresh backup unit files, and refresh the operator wrapper"
			install_oui_table
		else
			# The gate needs only dig, and a ready binary needs no package.
			if [[ $MODE == "build" ]] || ! command -v dig >/dev/null 2>&1; then
				install_runtime_deps
			fi
			if [[ $MODE == "build" ]]; then
				install_build_deps
				build_binary
			fi
			run_upgrade_transaction
			UPGRADE_TRANSACTION_FINALIZED="true"
			ensure_daemon_home
			migrate_admin_token_to_fhs
			ensure_admin_token "$UPGRADE_CONFIG"
			prepare_backup_dir "$UPGRADE_CONFIG"
			install_oui_table
			refresh_backup_units_after_upgrade
			install_operator_wrapper
			verify_operator_path
			print_next_steps
			agent_hint_line
		fi
	else
		prepare_fresh_install
		# Refuse a kept config before any package; a source build has no
		# candidate to lint until it is built.
		if [[ $MODE != "build" ]]; then
			lint_existing_config
		fi
		install_runtime_deps
		if [[ $MODE == "build" ]]; then
			install_build_deps
			build_binary
			lint_existing_config
		fi
		if [[ $DISABLE_STUB == "true" ]]; then
			disable_resolved_stub
		fi
		install_binary
		install_oui_table
		run_warden_init
		ensure_daemon_home
		migrate_admin_token_to_fhs
		ensure_admin_token
		prepare_backup_dir
		install_unit
		install_operator_wrapper
		verify
		verify_operator_path
		if [[ $DRY_RUN == "true" ]]; then
			agent_access_step
			step "Dry run complete"
			printf '\n  Nothing on this host was changed. Run the same command without\n  --dry-run to install.\n\n'
		else
			print_next_steps
			agent_access_step
		fi
	fi
}

main "$@"

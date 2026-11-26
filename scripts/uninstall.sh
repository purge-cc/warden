#!/usr/bin/env bash
#
# uninstall.sh — remove purge-warden from a Debian/Ubuntu or Fedora/RHEL host.
#
# By default, keeps /etc/purge-warden/, /var/lib/purge-warden/ (config,
# token, lists cache, stats) and the purge-warden user, and install.sh
# adopts that kept config on the next install. Pass --purge to remove them.
#
# Safe to run on partial installs — each step checks before acting.

set -euo pipefail

# Mirrors install.sh: the real binary lives off PATH in libexec, and
# /usr/local/bin/warden is the operator wrapper that routes to it. Both go.
# WRAPPER_DEST is also where PRE-§4.40-exec installs put the raw binary, so
# removing it covers the old layout without a version check.
LIBEXEC_DIR="/usr/local/libexec/purge-warden"
BINARY_DEST="$LIBEXEC_DIR/warden"
OUI_DEST_DIR="$LIBEXEC_DIR/assets/oui"
WRAPPER_DEST="/usr/local/bin/warden"
LEGACY_PROFILED_WRAPPER="/etc/profile.d/purge-warden-wrapper.sh"
UNIT_DEST="/etc/systemd/system/purge-warden.service"
BACKUP_UNIT_DEST="/etc/systemd/system/purge-warden-backup.service"
BACKUP_TIMER_DEST="/etc/systemd/system/purge-warden-backup.timer"
STATE_DIR="/var/lib/purge-warden"
ETC_DIR="/etc/purge-warden"
RUN_DIR="/run/purge-warden"
RESOLVED_DROPIN="/etc/systemd/resolved.conf.d/purge-warden-no-stub.conf"
RESOLVED_RELINK_MARKER="# install.sh relinked /etc/resolv.conf to the uplink file"
RESOLVED_STUB_RESOLV="/run/systemd/resolve/stub-resolv.conf"
RESOLVED_UPLINK_RESOLV="/run/systemd/resolve/resolv.conf"
SYSTEM_RESOLV_CONF="${SYSTEM_RESOLV_CONF:-/etc/resolv.conf}"
SERVICE_USER="purge-warden"
# The bundle this script runs from. get.sh unpacks it to
# /usr/local/lib/purge-warden; a source checkout is somewhere else.
BUNDLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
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

PURGE="false"
YES="false"
DRY_RUN="false"
RESTORE_RESOLVED="false"
# The agent listen port, read before Phase 5 can delete the config.
AGENT_PORT=""

print_help() {
	cat <<EOF
Usage: sudo $0 [OPTIONS]

Remove purge-warden from this host.

OPTIONS:
  --purge              Also delete /var/lib/purge-warden/ (config, lists,
                       stats, IPC and cluster tokens), /etc/purge-warden/
                       (master config + token hashes, secrets.toml),
                       the purge-warden user, and its home if install.sh
                       created it. Without this, all of them are kept,
                       and install.sh adopts the kept config on the next
                       install.

  --restore-resolved   Undo what install.sh did to systemd-resolved: remove
                       the drop-in that disabled the 127.0.0.53:53 stub
                       listener, restart systemd-resolved, and point
                       /etc/resolv.conf back at stub-resolv.conf if
                       install.sh had relinked it to the uplink file.
                       Only needed if install.sh disabled the stub.

  --dry-run            Show actions without making changes.

  --yes, -y            Non-interactive; accept prompts.

  --help, -h           Show this help.
EOF
}

# Returns 1 for BOTH "the operator declined" and "the read failed". Callers
# cannot tell those apart, so every caller must establish that /dev/tty is
# openable before getting here.
confirm() {
	local prompt="$1" ans
	printf '%s [y/N] ' "$prompt"
	read -r ans </dev/tty || return 1
	[[ $ans =~ ^[Yy] ]]
}

run() {
	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s %s\n' "$C_Y" "$C_R" "$*"
	else
		"$@"
	fi
}

# install.sh's repoint appends RESOLVED_RELINK_MARKER to its drop-in. Read it
# before the drop-in is removed.
dropin_records_relink() {
	grep -qxF -- "$RESOLVED_RELINK_MARKER" "$RESOLVED_DROPIN" 2>/dev/null
}

# install.sh's repoint writes an ABSOLUTE link to the uplink file; distros
# write relative links, operators write regular files or the same absolute
# link, so the drop-in's record decides. Only ours goes back, and only once
# the stub listens again: another drop-in can keep it off, and a link to a
# stub that nothing serves leaves the host without DNS.
restore_resolv_conf_to_stub() { # $1: true when dropin_records_relink held
	if [[ $1 != "true" ]]; then
		ok "$SYSTEM_RESOLV_CONF left as it is (the drop-in records no relink by install.sh)"
	elif [[ ! -L $SYSTEM_RESOLV_CONF || $(readlink "$SYSTEM_RESOLV_CONF") != "$RESOLVED_UPLINK_RESOLV" ]]; then
		ok "$SYSTEM_RESOLV_CONF left as it is (not the link install.sh wrote)"
	elif [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s relink %s → %s, if the stub listens again after the restart\n' \
			"$C_Y" "$C_R" "$SYSTEM_RESOLV_CONF" "$RESOLVED_STUB_RESOLV"
	elif ! ss -tuln 2>/dev/null | grep -E '127\.0\.0\.5[34](%[^:[:space:]]+)?:53' >/dev/null; then
		warn "the systemd-resolved stub is still off (another drop-in?), so
    $SYSTEM_RESOLV_CONF stays linked to $RESOLVED_UPLINK_RESOLV"
	else
		ln -sfn "$RESOLVED_STUB_RESOLV" "$SYSTEM_RESOLV_CONF"
		ok "$SYSTEM_RESOLV_CONF points at the stub again ($RESOLVED_STUB_RESOLV)"
	fi
}

# Phase 7 (--restore-resolved): undo install.sh's disable_resolved_stub.
restore_resolved_stub() {
	step "Phase 7: Restore systemd-resolved"
	if [[ -f $RESOLVED_DROPIN ]]; then
		local relinked=false
		dropin_records_relink && relinked=true
		run rm -f "$RESOLVED_DROPIN"
		run systemctl restart systemd-resolved.service
		ok_after_run "removed $RESOLVED_DROPIN and restarted systemd-resolved"
		restore_resolv_conf_to_stub "$relinked"
	else
		ok "no drop-in found at $RESOLVED_DROPIN"
	fi
}

print_uninstall_plan() {
	step "Uninstall plan"
	printf '  Stop + disable service:   %s\n' "$UNIT_DEST"
	printf '  Stop + remove backup timer: %s + .service\n' "$BACKUP_TIMER_DEST"
	printf '  Remove binary:            %s\n' "$BINARY_DEST"
	printf '  Remove OUI vendor table:  %s\n' "$OUI_DEST_DIR"
	printf '  Remove unit file:         %s\n' "$UNIT_DEST"
	local leftover
	for leftover in "$UNIT_DEST.s6-old" "$BINARY_DEST.s6-old"; do
		[[ -e $leftover || -L $leftover ]] || continue
		printf '  Remove upgrade leftover:  %s (left by an interrupted upgrade; that upgrade can no longer be recovered)\n' "$leftover"
	done
	printf '  Remove operator wrapper:  %s\n' "$WRAPPER_DEST"
	printf '  Remove legacy shell function: %s\n' "$LEGACY_PROFILED_WRAPPER"
	if [[ $PURGE == "true" ]]; then
		printf '  Remove system user:       %s (and its home if install.sh created it)\n' "$SERVICE_USER"
	else
		printf '  Keep system user:         %s (pass --purge to remove)\n' "$SERVICE_USER"
	fi
	printf '  Remove runtime dir:       %s\n' "$RUN_DIR"
	printf '  Keep state dir:           %s (%s)\n' "$STATE_DIR" \
		"$([[ $PURGE == "true" ]] && echo 'NO — --purge set, will be deleted' || echo 'yes — preserves config + list cache + tokens')"
	printf '  Keep config dir:          %s (%s)\n' "$ETC_DIR" \
		"$([[ $PURGE == "true" ]] && echo 'NO — --purge set, will be deleted' || echo 'yes — preserves master config + token hashes + secrets.toml')"
	printf '  Restore systemd-resolved: %s\n' \
		"$([[ $RESTORE_RESOLVED == "true" ]] && echo 'yes — re-enable stub listener, relink /etc/resolv.conf if install.sh changed it' || echo 'no')"
	printf '\n'
}

# Without --purge the config stays for the next install to adopt. A fence
# left by an unfinished migration, policy transaction or relocation makes
# that install refuse it, and the binary and unit that can clear the fence
# are what this script removes: refuse while they are still here. With
# --purge the fence goes with the config.
refuse_unfinished_config_transaction() {
	[[ $PURGE != "true" ]] || return 0
	local fence
	for fence in "$ETC_DIR/.warden-migration" "$STATE_DIR/.warden-migration"; do
		[[ -e $fence || -L $fence ]] || continue
		die "$fence exists: a config migration or policy transaction is
    unfinished. Uninstall would keep this config, and the next install would
    refuse it. Nothing has been removed.

    Run: sudo warden config lint
    It prints the step that finishes it. Then uninstall again, or add
    --purge to delete the config too."
	done
	fence="$STATE_DIR/.warden-relocate.json"
	[[ -e $fence || -L $fence ]] || return 0
	die "$fence exists: a config relocate run is unfinished. Uninstall
    would keep this config, and the next install would refuse it. Nothing
    has been removed.

    Run: sudo $BINARY_DEST config relocate --dry-run
    It prints the rollback command. Then uninstall again, or add --purge
    to delete the config too."
}

# A killed or failed upgrade leaves these copies of the binary and the unit.
# Nothing reads them once the originals are gone, the libexec rmdir fails
# while one is there, and a later --upgrade refuses on them.
remove_s6_old() {
	[[ -e $1 || -L $1 ]] || return 0
	run rm -f -- "$1"
	ok_after_run "$1 removed (left by an interrupted upgrade; that upgrade can no longer be recovered)"
}

# rmdir, not rm -rf: an empty-check failure means something else put a file
# there, and a recursive delete would take it with us.
# Its own dry branch rather than `run`: the status of rmdir decides what
# is reported, and `run` swallows it in dry mode — which would delete the
# directory during a preview.
remove_empty_dir() {
	[[ -d $1 ]] || return 0
	if [[ $DRY_RUN == "true" ]]; then
		printf '  %s[dry]%s rmdir %s\n' "$C_Y" "$C_R" "$1"
	elif rmdir "$1" 2>/dev/null; then
		ok "$1 removed"
	else
		warn "$1 not empty — left in place"
	fi
}

# The OUI vendor table install.sh puts beside the binary.
remove_oui_table() {
	local f
	for f in "$OUI_DEST_DIR/oui.bin" "$OUI_DEST_DIR/oui.strings"; do
		[[ -e $f || -L $f ]] || continue
		run rm -f -- "$f"
	done
	remove_empty_dir "$OUI_DEST_DIR"
	remove_empty_dir "$LIBEXEC_DIR/assets"
}

# install.sh creates the home that /etc/passwd names for the daemon user
# (useradd --system makes none). Remove only that directory: one of the
# two names install.sh has used, a real directory owned by the user, and
# no other account's home. Anything else may hold someone else's files.
remove_daemon_home() {
	local home uid owner
	home=$(getent passwd "$SERVICE_USER" | cut -d: -f6) || home=""
	uid=$(id -u "$SERVICE_USER" 2>/dev/null) || uid=""
	if [[ -z $home ]] || [[ ! -e $home && ! -L $home ]]; then
		ok "daemon home ${home:-of $SERVICE_USER} already absent"
		return 0
	fi
	case $home in
		/home/purge-warden | /home/purge-shield) ;;
		*)
			warn "$home is outside /home/purge-{warden,shield}: left in place; remove it by hand if it was the daemon's"
			return 0
			;;
	esac
	if [[ -L $home ]]; then
		warn "$home is a symlink — left in place"
		return 0
	fi
	owner=$(stat -c %u -- "$home" 2>/dev/null) || owner=""
	if [[ -z $uid || $owner != "$uid" ]]; then
		warn "$home is not owned by $SERVICE_USER — left in place"
		return 0
	fi
	if [[ -n $(getent passwd | awk -F: -v h="$home" -v u="$SERVICE_USER" '$6 == h && $1 != u') ]]; then
		warn "$home is also the home of another account — left in place"
		return 0
	fi
	run rm -rf --one-file-system -- "$home"
	ok_after_run "daemon home $home removed (--purge)"
}

# install.sh opens DNS in firewalld and records nothing, so its rule and the
# operator's own look the same, and another DNS service may still need it.
# Report only, in a dry run too: every call here only queries.
report_firewall_dns() {
	command -v firewall-cmd >/dev/null 2>&1 || return 0
	systemctl is-active --quiet firewalld 2>/dev/null || return 0
	step "Phase 8: Check firewalld"
	if firewall-cmd --quiet --query-service=dns 2>/dev/null ||
		firewall-cmd --quiet --permanent --query-service=dns 2>/dev/null; then
		warn "firewalld still allows DNS (53/tcp, 53/udp) in the default zone.
    install.sh opens it on Fedora and RHEL; this script leaves the firewall
    as it is. If nothing else on this host serves DNS, close it:
      sudo firewall-cmd --permanent --remove-service=dns && sudo firewall-cmd --reload"
	else
		ok "firewalld does not allow DNS in the default zone"
	fi
}

# The port of [api] listen in the kept config, or nothing.
agent_listen_port() {
	local f
	for f in "$ETC_DIR/config.toml" "$STATE_DIR/config.toml"; do
		[[ -r $f ]] || continue
		awk '/^[[:space:]]*\[/ {api = ($0 ~ /^[[:space:]]*\[api\][[:space:]]*(#.*)?$/)}
			api && /^[[:space:]]*listen[[:space:]]*=/ && match($0, /:[0-9]+"/) {print substr($0, RSTART + 1, RLENGTH - 2); exit}' "$f"
		return 0
	done
}

# install.sh opens the agent port in firewalld for the allow list when it
# turns agent access on: in the zone bound to each source, else the
# interface zone, in the runtime and the permanent set. Reported like the
# DNS rule, never changed: only the rules of the form install.sh writes,
# for the port the config names, in every zone and both sets.
report_firewall_agent() {
	local zone perm rule pat
	local -a zones cmds=()
	[[ -n $AGENT_PORT ]] || return 0
	command -v firewall-cmd >/dev/null 2>&1 || return 0
	systemctl is-active --quiet firewalld 2>/dev/null || return 0
	pat="rule family=\"ipv4\" source address=\"[0-9./]+\" port port=\"$AGENT_PORT\" protocol=\"tcp\" accept"
	# A zone may exist in one set only: each pass lists that set's zones.
	for perm in "" --permanent; do
		read -ra zones <<<"$(firewall-cmd ${perm:+"$perm"} --get-zones 2>/dev/null || true)"
		for zone in "${zones[@]}"; do
			while IFS= read -r rule; do
				cmds+=("sudo firewall-cmd ${perm:+$perm }--zone=$zone --remove-rich-rule='$rule'")
			done < <(firewall-cmd ${perm:+"$perm"} --zone="$zone" --list-rich-rules 2>/dev/null | grep -xE "$pat" || true)
		done
	done
	if ((${#cmds[@]} == 0)); then
		ok "firewalld has no agent rule for $AGENT_PORT/tcp"
		return 0
	fi
	warn "firewalld still allows the agent port $AGENT_PORT/tcp from the LAN.
    install.sh opens it when it turns agent access on; this script leaves
    the firewall as it is. If nothing else on this host uses the port,
    close it:"
	printf '      %s\n' "${cmds[@]}" >&2
}

# install.sh leaves the agent's .env block in the state directory for the
# operator to copy. A kept state directory keeps it, and a reinstall adopts
# the kept config, whose credential the token matches.
report_agent_env_files() {
	local f
	while IFS= read -r f; do
		warn "$f holds a live agent token. Once the agent has it, delete it:"
		printf '      sudo rm %s\n' "$f" >&2
	done < <(compgen -G "$STATE_DIR/.warden-agent-env-*" || true)
}

main() {
	while [[ $# -gt 0 ]]; do
		case $1 in
			--purge)
				PURGE="true"
				shift
				;;
			--restore-resolved)
				RESTORE_RESOLVED="true"
				shift
				;;
			--dry-run)
				DRY_RUN="true"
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
				exit 2
				;;
		esac
	done

	[[ $EUID -eq 0 ]] || die "must run as root. Try: sudo $0 $*"
	[[ $DRY_RUN == "true" ]] && warn "DRY RUN — no changes will be made"

	print_uninstall_plan
	refuse_unfinished_config_transaction
	AGENT_PORT=$(agent_listen_port)

	if [[ $YES != "true" && $DRY_RUN != "true" ]]; then
		# confirm() reads /dev/tty, which exists as a mode-0666 node even where
		# the process has no controlling terminal — so `[[ -r /dev/tty ]]`
		# would answer true and the read would then fail with ENXIO. Attempt
		# the open instead, and refuse rather than proceed: this removes a
		# resolver, and consent that could not be given must not be assumed.
		#
		# Both refusals exit non-zero, not 0: no terminal, or a declined
		# prompt. An uninstall that removed nothing and reported success is
		# indistinguishable from one that worked, and a script driving this
		# would carry on as though the box were clean.
		if ! (: </dev/tty) 2>/dev/null; then
			err "no terminal available to confirm the uninstall, and --yes was
    not given. Nothing has been removed.

    Re-run non-interactively:
      sudo $0 --yes"
			exit 1
		fi
		confirm "Proceed with uninstall?" || {
			err "uninstall not confirmed. Nothing has been removed."
			exit 1
		}
	fi

	step "Phase 1: Stop and disable service"
	if systemctl is-active --quiet purge-warden.service 2>/dev/null; then
		run systemctl stop purge-warden.service
		ok_after_run "service stopped"
	else
		ok "service was not running"
	fi
	if systemctl is-enabled --quiet purge-warden.service 2>/dev/null; then
		run systemctl disable purge-warden.service
		ok_after_run "service disabled"
	else
		ok "service was not enabled"
	fi

	# install.sh enables purge-warden-backup.timer (hourly). Left behind,
	# it fires `warden config backup --auto` against a deleted binary
	# forever — a permanently failing unit and journal spam. Own block,
	# deliberately NOT nested in the main-unit removal: a partial
	# install (backup units present, main unit already gone) must still
	# be cleaned up.
	step "Phase 1.5: Stop and remove auto-backup timer"
	if systemctl is-active --quiet purge-warden-backup.timer 2>/dev/null; then
		run systemctl stop purge-warden-backup.timer
		ok_after_run "backup timer stopped"
	else
		ok "backup timer was not running"
	fi
	if systemctl is-enabled --quiet purge-warden-backup.timer 2>/dev/null; then
		run systemctl disable purge-warden-backup.timer
		ok_after_run "backup timer disabled"
	else
		ok "backup timer was not enabled"
	fi
	if [[ -f $BACKUP_TIMER_DEST || -f $BACKUP_UNIT_DEST ]]; then
		run rm -f "$BACKUP_TIMER_DEST" "$BACKUP_UNIT_DEST"
		run systemctl daemon-reload
		run systemctl reset-failed purge-warden-backup.service 2>/dev/null || true
		ok_after_run "backup units removed"
	else
		ok "backup units already absent"
	fi

	step "Phase 2: Remove unit file"
	if [[ -f $UNIT_DEST ]]; then
		run rm -f "$UNIT_DEST"
		run systemctl daemon-reload
		run systemctl reset-failed purge-warden.service 2>/dev/null || true
		ok_after_run "unit file removed"
	else
		ok "unit file already absent"
	fi
	remove_s6_old "$UNIT_DEST.s6-old"

	step "Phase 3: Remove binary"
	if [[ -e $BINARY_DEST ]]; then
		run rm -f "$BINARY_DEST"
		ok_after_run "binary removed from $BINARY_DEST"
	else
		ok "binary already absent"
	fi
	remove_s6_old "$BINARY_DEST.s6-old"
	remove_oui_table
	# The directory is ours and holds only the files removed above.
	remove_empty_dir "$LIBEXEC_DIR"

	# §4.40 DISC-5: mirror the install-time wrapper drop. The wrapper
	# routes `warden` invocations through the daemon user; leaving it
	# behind after the binary is gone means every `warden` on the box
	# reports "not found or not executable" from a file that still exists
	# — a worse error than the shell's own.
	step "Phase 3.5: Remove the operator wrapper"
	if [[ -e $WRAPPER_DEST ]]; then
		run rm -f "$WRAPPER_DEST"
		ok_after_run "operator wrapper removed from $WRAPPER_DEST"
	else
		ok "operator wrapper already absent"
	fi
	# Pre-§4.40-exec hosts carry the shell FUNCTION this replaced. It is
	# sourced by every login shell, so leaving it behind after uninstall
	# gives the operator a `warden` that still exists and does nothing.
	if [[ -f $LEGACY_PROFILED_WRAPPER ]]; then
		run rm -f "$LEGACY_PROFILED_WRAPPER"
		ok_after_run "legacy shell function removed from $LEGACY_PROFILED_WRAPPER"
	else
		ok "legacy shell function already absent"
	fi

	step "Phase 4: Remove runtime directory"
	if [[ -d $RUN_DIR ]]; then
		run rm -rf "$RUN_DIR"
		ok_after_run "$RUN_DIR removed"
	else
		ok "$RUN_DIR already absent"
	fi

	step "Phase 5: State + config directories"
	if [[ $PURGE == "true" ]]; then
		if [[ -d $STATE_DIR ]]; then
			run rm -rf "$STATE_DIR"
			ok_after_run "$STATE_DIR removed (--purge)"
		else
			ok "$STATE_DIR already absent"
		fi
	else
		if [[ -d $STATE_DIR ]]; then
			ok "$STATE_DIR preserved (pass --purge to delete)"
			report_agent_env_files
		else
			ok "$STATE_DIR already absent"
		fi
	fi
	# an internal review uninstall-02: on FHS/migrated layouts the master config
	# tree lives under /etc/purge-warden — api.token_hash, the device
	# MAC/IP/owner inventory, possibly backups/ archives. "Remove
	# everything" must not leave the most sensitive tree behind.
	if [[ $PURGE == "true" ]]; then
		if [[ -d $ETC_DIR ]]; then
			run rm -rf "$ETC_DIR"
			ok_after_run "$ETC_DIR removed (--purge)"
		else
			ok "$ETC_DIR already absent"
		fi
	else
		if [[ -d $ETC_DIR ]]; then
			ok "$ETC_DIR preserved (pass --purge to delete)"
		else
			ok "$ETC_DIR already absent"
		fi
	fi

	step "Phase 6: Remove system user"
	if id "$SERVICE_USER" &>/dev/null; then
		if [[ $PURGE == "true" ]]; then
			remove_daemon_home
			run userdel "$SERVICE_USER"
			ok_after_run "user $SERVICE_USER removed"
		else
			ok "user $SERVICE_USER kept (pass --purge to remove)"
		fi
	else
		ok "user $SERVICE_USER already absent"
	fi

	if [[ $RESTORE_RESOLVED == "true" ]]; then
		restore_resolved_stub
	fi

	report_firewall_dns
	report_firewall_agent

	if [[ $DRY_RUN == "true" ]]; then
		step "Dry run complete"
		printf '\n  Nothing on this host was changed. Run the same command without\n  --dry-run to uninstall.\n'
	else
		step "Uninstall complete"
	fi
	printf '\n'
	if [[ $PURGE != "true" ]]; then
		local kept=()
		[[ -d $STATE_DIR ]] && kept+=("$STATE_DIR")
		[[ -d $ETC_DIR ]] && kept+=("$ETC_DIR")
		if ((${#kept[@]} > 0)); then
			printf '%s%s%s preserved. Running install.sh again adopts the kept config and list cache.\n' \
				"$C_B" "${kept[*]}" "$C_R"
			printf 'To delete them later: %ssudo %s --purge%s\n' "$C_D" "$0" "$C_R"
		fi
	fi
	# The script cannot delete the bundle it runs from; say where it is.
	if [[ $PURGE == "true" && $BUNDLE_DIR == "/usr/local/lib/purge-warden" ]]; then
		printf 'The installer bundle remains at %s%s%s (this script runs from it).\n' "$C_B" "$BUNDLE_DIR" "$C_R"
		printf 'Remove it with: %ssudo rm -rf %s%s\n' "$C_D" "$BUNDLE_DIR" "$C_R"
	fi
	printf '\n'
}

main "$@"

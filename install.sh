#!/usr/bin/env bash
#
# qzop installer
#
#   curl -fsSL https://raw.githubusercontent.com/alipersianmizban-cloud/qzop/main/install.sh | sudo bash
#
# Options (when piping, pass them after `bash -s --`):
#   --ref REF        git branch / tag / commit to install        (default: main)
#   --local DIR      install from a local checkout instead of downloading
#   --no-deps        do not install missing diagnostic packages
#   --uninstall      remove /opt/qzop, the qzop command and its timers; tuning
#                    stays in effect (backups are kept)
#   --purge          with --uninstall: first `qzop --rollback baseline --yes`,
#                    i.e. undo every change qzop made, then remove it
#
# Environment: QZOP_REPO (owner/name), QZOP_REF, QZOP_PREFIX (default /opt/qzop),
#              QZOP_BIN (default /usr/local/bin/qzop)
#
# Later updates: `qzop --update` (atomic swap, keeps snapshots and config).
#
# The whole script is wrapped in main() and only invoked on the last line, so
# a truncated download can never execute a partial installer.
#
set -euo pipefail

QZOP_REPO=${QZOP_REPO:-alipersianmizban-cloud/qzop}
QZOP_REF=${QZOP_REF:-main}
QZOP_PREFIX=${QZOP_PREFIX:-/opt/qzop}
QZOP_BIN=${QZOP_BIN:-/usr/local/bin/qzop}
REQUIRED_FILES=(qzop lib/common.sh lib/metrics.sh lib/profiler.sh lib/backup.sh lib/status.sh lib/modules.sh lib/update.sh lib/compare.sh lib/apply.sh)
SRC_COMMIT=""
SRC_KIND=""

_c() {
	if [[ -t 2 && -z "${NO_COLOR:-}" ]]; then printf '\e[%sm' "$1"; fi
}
info() { printf '%s==>%s %s\n' "$(_c 34)" "$(_c 0)" "$*" >&2; }
ok() { printf '%s ok%s %s\n' "$(_c 32)" "$(_c 0)" "$*" >&2; }
warn() { printf '%swarn%s %s\n' "$(_c 33)" "$(_c 0)" "$*" >&2; }
fail() {
	printf '%sfail%s %s\n' "$(_c 31)" "$(_c 0)" "$*" >&2
	exit 1
}
have() { command -v "$1" >/dev/null 2>&1; }

TMP=""
cleanup() {
	[[ -n "$TMP" && -d "$TMP" ]] && rm -rf -- "$TMP"
	return 0
}

# ---------------------------------------------------------------------------
# Dependencies (lightweight, diagnostic only). Failure is non-fatal: qzop
# degrades gracefully and `qzop --doctor` reports what is missing.
# ---------------------------------------------------------------------------
apt_pkg_available() { apt-cache show "$1" >/dev/null 2>&1; }

install_deps() {
	if ! have apt-get; then
		warn "apt-get not found: skipping dependency installation (Debian/Ubuntu expected)"
		return 0
	fi
	local -a pkgs=()
	have ss || pkgs+=(iproute2)
	have ip || pkgs+=(iproute2)
	if ! have dig; then
		if apt_pkg_available bind9-dnsutils; then pkgs+=(bind9-dnsutils); else pkgs+=(dnsutils); fi
	fi
	have jq || pkgs+=(jq)
	have ping || pkgs+=(iputils-ping)
	have ethtool || pkgs+=(ethtool)
	have vmstat || pkgs+=(procps)
	have sysctl || pkgs+=(procps)
	have flock || pkgs+=(util-linux)
	have timeout || pkgs+=(coreutils)
	# python3 is only a fallback (jq covers JSON); never pulled in just for qzop.

	# de-duplicate
	local -A seen=()
	local -a uniq=()
	local p
	for p in "${pkgs[@]}"; do
		[[ -n "${seen[$p]:-}" ]] && continue
		seen[$p]=1
		uniq+=("$p")
	done
	if ((${#uniq[@]} == 0)); then
		ok "all diagnostic dependencies present"
		return 0
	fi
	info "installing missing packages: ${uniq[*]}"
	local -a apt=(env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get -y -q --no-install-recommends -o DPkg::Lock::Timeout=120)
	if ! "${apt[@]}" install "${uniq[@]}" >/dev/null 2>&1; then
		info "refreshing package lists and retrying"
		"${apt[@]}" update >/dev/null 2>&1 || warn "apt-get update failed"
		"${apt[@]}" install "${uniq[@]}" >/dev/null 2>&1 ||
			warn "could not install: ${uniq[*]} (qzop will run with reduced checks)"
	fi
	for p in ss ip dig jq ping ethtool; do
		have "$p" || warn "$p still missing"
	done
	return 0
}

# ---------------------------------------------------------------------------
# Source acquisition
# ---------------------------------------------------------------------------
fetch_source() {
	local dest=$1 url="https://codeload.github.com/${QZOP_REPO}/tar.gz/${QZOP_REF}"
	info "downloading ${QZOP_REPO}@${QZOP_REF}"
	if have curl; then
		curl -fsSL --retry 3 --connect-timeout 15 "$url" -o "$TMP/src.tar.gz" || fail "download failed: $url"
	elif have wget; then
		wget -q -O "$TMP/src.tar.gz" "$url" || fail "download failed: $url"
	else
		fail "need curl or wget"
	fi
	gzip -t "$TMP/src.tar.gz" 2>/dev/null || fail "download is truncated or corrupt: $url"
	# git-archive tarballs (GitHub's included) record the commit in a pax header
	SRC_COMMIT=$(gzip -dc "$TMP/src.tar.gz" 2>/dev/null | head -c 4096 | tr -d '\000' |
		grep -ao 'comment=[0-9a-f]\{40\}' | head -n1 | cut -d= -f2 || true)
	mkdir -p "$dest"
	tar -xzf "$TMP/src.tar.gz" -C "$dest" --strip-components=1 --no-same-owner || fail "corrupt archive"
}

validate_source() {
	local src=$1 f
	for f in "${REQUIRED_FILES[@]}"; do
		[[ -f "$src/$f" ]] || fail "source is missing $f"
		bash -n "$src/$f" || fail "syntax error in $f"
	done
	# files newer versions added: required only when this version loads them,
	# so that --ref with an older release keeps working
	# shellcheck disable=SC2016  # the literal text of qzop's source lines
	while IFS= read -r f; do
		[[ -f "$src/$f" ]] || fail "source is missing $f"
		bash -n "$src/$f" || fail "syntax error in $f"
	done < <(sed -n 's#^source "$QZOP_HOME/\(lib/[a-z]*\.sh\)"$#\1#p' "$src/qzop")
	for f in "$src"/modules/*.sh; do
		[[ -f "$f" ]] || continue
		bash -n "$f" || fail "syntax error in ${f#"$src"/}"
	done
	ok "source validated (bash -n on every file)"
}

# Stage next to the target and swap with renames (same filesystem).
install_tree() {
	local src=$1 parent stage old
	parent=$(dirname -- "$QZOP_PREFIX")
	mkdir -p -- "$parent"
	stage="$parent/.qzop.new.$$"
	old="$parent/.qzop.old.$$"
	rm -rf -- "$stage"
	mkdir -p -- "$stage/lib" "$stage/modules"
	install -m 0755 "$src/qzop" "$stage/qzop"
	install -m 0644 "$src"/lib/*.sh "$stage/lib/"
	if compgen -G "$src/modules/*.sh" >/dev/null; then install -m 0644 "$src"/modules/*.sh "$stage/modules/"; fi
	local f
	for f in README.md LICENSE install.sh; do
		[[ -f "$src/$f" ]] && install -m 0644 "$src/$f" "$stage/$f"
	done
	chmod 0755 "$stage/install.sh" 2>/dev/null || true
	# operator add-ons in <prefix>/local survive re-installs
	[[ -d "$QZOP_PREFIX/local" ]] && cp -a -- "$QZOP_PREFIX/local" "$stage/local"
	local ver
	ver=$(sed -n 's/^QZOP_VERSION="\(.*\)"$/\1/p' "$src/lib/common.sh" | head -n1)
	{
		printf 'repo=%s\nref=%s\ncommit=%s\nversion=%s\ninstalled_at=%s\nsource=%s\n' \
			"$QZOP_REPO" "$QZOP_REF" "${SRC_COMMIT:-unknown}" "${ver:-unknown}" "$(date -Is)" "${SRC_KIND:-download}"
	} >"$stage/INSTALL_INFO"

	if [[ -e "$QZOP_PREFIX" ]]; then
		mv -T -- "$QZOP_PREFIX" "$old"
	fi
	if ! mv -T -- "$stage" "$QZOP_PREFIX"; then
		[[ -e "$old" ]] && mv -T -- "$old" "$QZOP_PREFIX"
		fail "could not install into $QZOP_PREFIX (previous version restored)"
	fi
	rm -rf -- "$old"
	mkdir -p -- "$(dirname -- "$QZOP_BIN")"
	ln -sfn -- "$QZOP_PREFIX/qzop" "$QZOP_BIN"
	ok "installed to $QZOP_PREFIX, command: $QZOP_BIN"
}

QZOP_LOCK_FILE=${QZOP_LOCK_FILE:-/run/qzop.lock}

# Wait (bounded) for a running qzop, e.g. a qzop-guardian tick mid-remediation:
# stopping it half way would leave a transaction without its verify/rollback.
take_lock() {
	have flock || return 0
	# (braces: a bare `exec ... 2>/dev/null` would silence stderr for good)
	{ exec 9<>"$QZOP_LOCK_FILE"; } 2>/dev/null || return 0
	if ! flock -n 9; then
		info "waiting for the running qzop (pid $(head -n1 "$QZOP_LOCK_FILE" 2>/dev/null || echo ?)) to finish ..."
		flock -w 300 9 || fail "qzop is still running after 5 minutes (lock $QZOP_LOCK_FILE): try again later"
	fi
}

# Does 127.0.0.1 answer DNS? (bash /dev/udp cannot read replies portably)
local_dns_ok() {
	if have dig; then
		dig +time=2 +tries=1 +short @127.0.0.1 cloudflare.com A 2>/dev/null | grep -qE '^[0-9.]+$'
	elif have getent; then
		timeout 5 getent ahostsv4 cloudflare.com >/dev/null 2>&1
	else
		return 0
	fi
}

# What calls the qzop command from a tunnel's unit, and the opt-in extras.
# Unit files only, picked up by the caller's daemon-reload: no tunnel and no
# dnsmasq is restarted or stopped.
remove_hooks() {
	local d=/etc/systemd/system f n=0
	if have systemctl; then systemctl stop 'qzop-reassert@*.service' >/dev/null 2>&1 || true; fi
	[[ -f "$d/qzop-reassert@.service" ]] && rm -f -- "$d/qzop-reassert@.service" && n=1
	for f in "$d"/*.service.d/99-qzop.conf; do
		grep -qs '^ExecStartPost=.*qzop-reassert@' "$f" || continue
		# the open-file limit in the same file is tuning: it stays
		sed -i '/^ExecStartPost=.*qzop-reassert@/d' "$f"
		n=1
	done
	((n)) && ok "tunnel start hook (qzop-reassert@) removed, no tunnel restarted"
	n=0
	for f in "$d"/*.service.d/99-qzop-lock.conf; do
		[[ -f "$f" ]] || continue
		rm -f -- "$f"
		rmdir -- "${f%/*}" 2>/dev/null || true
		n=1
	done
	((n)) && ok "opt-in kernel-settings lock removed (each tunnel drops it at its next restart)"
	if [[ -f "$d/qzop-dnsmasq-boot.service" ]]; then
		if have systemctl; then systemctl disable qzop-dnsmasq-boot.service >/dev/null 2>&1 || true; fi
		rm -f -- "$d/qzop-dnsmasq-boot.service"
		ok "opt-in dnsmasq fast boot removed (dnsmasq keeps running; next boot is the distribution's own)"
	fi
	return 0
}

uninstall() {
	local purge=$1
	if ((purge)); then
		if [[ -x "$QZOP_BIN" ]]; then
			info "purge: undoing every qzop change (qzop --rollback baseline --yes)"
			if ! "$QZOP_BIN" --rollback baseline --yes; then
				fail "purge: the rollback to the baseline failed: nothing was removed (fix it, or run --uninstall without --purge)"
			fi
		else
			warn "purge: no qzop command at $QZOP_BIN: nothing to roll back with"
		fi
	fi
	take_lock
	# The timers run the qzop command: they go with it. Tuning files stay
	# (undo them with --purge, or `qzop --rollback baseline` beforehand).
	local u removed=0
	for u in qzop-guardian.timer qzop-guardian.service qzop-logrotate.timer qzop-logrotate.service; do
		[[ -f "/etc/systemd/system/$u" ]] || continue
		if have systemctl; then systemctl disable --now "$u" >/dev/null 2>&1 || true; fi
		rm -f -- "/etc/systemd/system/$u"
		removed=1
	done
	((removed)) && ok "qzop-guardian / qzop-logrotate timers removed"
	rm -f -- /run/qzop/status.json /run/qzop/dns-stale.tsv
	remove_hooks
	if have systemctl && [[ -d /run/systemd/system ]]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
	[[ -L "$QZOP_BIN" ]] && rm -f -- "$QZOP_BIN"
	[[ -d "$QZOP_PREFIX" ]] && rm -rf -- "$QZOP_PREFIX"
	[[ -d "$QZOP_PREFIX.prev" ]] && rm -rf -- "$QZOP_PREFIX.prev"
	# Never leave the host without DNS: the dnsmasq cache qzop set up keeps
	# running on its own, but say so if resolv.conf points at a dead 127.0.0.1.
	local ns
	ns=$(awk '$1 == "nameserver" { print $2; exit }' /etc/resolv.conf 2>/dev/null || true)
	if [[ "$ns" == 127.0.0.1 ]] && ! local_dns_ok; then
		warn "/etc/resolv.conf points at 127.0.0.1 but nothing answers there: restore it from a snapshot"
		warn "  (ls /var/backups/qzop; the files are under <id>/files/etc/resolv.conf) or start dnsmasq"
	fi
	ok "qzop removed. Snapshots kept in /var/backups/qzop, logs in /var/log/qzop (delete manually if unwanted)."
	((purge)) || info "tuning (sysctl, dnsmasq, drop-ins) stays in effect; --uninstall --purge undoes it first"
}

main() {
	local local_dir="" deps=1 action=install purge=0
	while (($#)); do
		case "$1" in
		--ref)
			shift
			QZOP_REF=${1:?--ref needs a value}
			;;
		--local)
			shift
			local_dir=${1:?--local needs a directory}
			;;
		--no-deps) deps=0 ;;
		--uninstall) action=uninstall ;;
		--purge) purge=1 ;;
		-h | --help)
			sed -n '2,20p' "${BASH_SOURCE[0]:-/dev/null}" 2>/dev/null || true
			return 0
			;;
		*) fail "unknown option: $1" ;;
		esac
		shift
	done

	[[ "${EUID:-$(id -u)}" -eq 0 ]] || fail "run as root (e.g. curl ... | sudo bash)"
	if ((BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 4))); then
		fail "bash >= 4.4 required"
	fi
	if [[ "$action" == uninstall ]]; then
		uninstall "$purge"
		return 0
	fi
	((purge)) && fail "--purge goes with --uninstall"
	if [[ -r /etc/os-release ]]; then
		# shellcheck disable=SC1091
		. /etc/os-release
		case "${ID:-}:${ID_LIKE:-}" in
		ubuntu:* | debian:* | *:*debian*) ok "OS: ${PRETTY_NAME:-$ID}" ;;
		*) warn "untested OS '${PRETTY_NAME:-unknown}': continuing (Ubuntu/Debian supported)" ;;
		esac
	fi

	TMP=$(mktemp -d)
	trap cleanup EXIT

	# Running from a checkout (./install.sh) installs that checkout.
	if [[ -z "$local_dir" && -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
		local here
		here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
		[[ -f "$here/qzop" && -f "$here/lib/common.sh" ]] && local_dir=$here
	fi
	local src
	if [[ -n "$local_dir" ]]; then
		src=$(cd -- "$local_dir" && pwd)
		info "installing from local checkout $src"
		SRC_KIND="local $src"
		if have git && git -C "$src" rev-parse --verify -q HEAD >/dev/null 2>&1; then
			SRC_COMMIT=$(git -C "$src" rev-parse HEAD)
			git -C "$src" diff --quiet HEAD 2>/dev/null || SRC_COMMIT="${SRC_COMMIT}-dirty"
			local br
			br=$(git -C "$src" rev-parse --abbrev-ref HEAD 2>/dev/null || true)
			[[ -n "$br" && "$br" != HEAD ]] && QZOP_REF=$br
		fi
	else
		src="$TMP/src"
		fetch_source "$src"
	fi
	validate_source "$src"
	((deps)) && install_deps
	install_tree "$src"

	local v
	v=$("$QZOP_BIN" --version 2>&1) || fail "post-install check failed: $v"
	ok "verified: $v"
	cat >&2 <<EOF

  Next steps:
    sudo qzop --doctor           # dependency / environment check
    sudo qzop --audit            # read-only deep audit + health score
    sudo qzop --apply --dry-run  # every module's evidence-based plan, nothing written
    sudo qzop --apply            # baseline + kernel/dns/backhaul/disk/guardian, verified
    sudo qzop --status           # one-screen dashboard (--watch to keep refreshing)
    sudo qzop                    # interactive menu

EOF
}

main "$@"

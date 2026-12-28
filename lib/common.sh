#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2034  # globals defined here are consumed by other modules
#
# qzop :: lib/common.sh
# ---------------------------------------------------------------------------
# Shared primitives used by every qzop module:
#   * version / path constants
#   * colour handling (honours NO_COLOR, QZOP_NO_COLOR, non-TTY, TERM=dumb)
#   * structured logging (stderr + optional log file for state-changing runs)
#   * safe command wrappers (timeouts, command detection, float math via awk)
#   * root / bash-version / OS detection
#   * exit-hook registry and exclusive lockfile handling (/run/qzop.lock)
#
# This file is *sourced*; it never changes shell options itself. The entry
# point (qzop) is responsible for `set -euo pipefail`.
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_COMMON_LOADED:-}" ]] && return 0
_QZOP_COMMON_LOADED=1

# ---------------------------------------------------------------------------
# Constants & tunables (all overridable through the environment)
# ---------------------------------------------------------------------------
QZOP_VERSION="2.4.1"
QZOP_PHASE="5"
: "${QZOP_CONFIG:=/etc/qzop/qzop.conf}"
: "${QZOP_HOME:=/opt/qzop}"
: "${QZOP_BACKUP_ROOT:=/var/backups/qzop}"
: "${QZOP_LOCK_FILE:=/run/qzop.lock}"
: "${QZOP_LOG_DIR:=/var/log/qzop}"
: "${QZOP_DEBUG:=0}"
: "${QZOP_ASSUME_YES:=0}"

# Log file is only enabled by state-changing commands (backup / rollback) so
# that `qzop --audit` stays strictly read-only.
QZOP_LOG_FILE=""
# 1 => suppress INFO/OK chatter on stderr (used by --json mode).
QZOP_QUIET=0

# ---------------------------------------------------------------------------
# Colours
# ---------------------------------------------------------------------------
# Report colours (stdout) and log colours (stderr) are decided separately, so
# `qzop --audit | less` gets plain text while warnings on the terminal stay
# coloured.
C_RESET="" C_BOLD="" C_DIM="" C_RED="" C_GREEN="" C_YELLOW="" C_BLUE="" C_CYAN="" C_MAGENTA=""
L_RESET="" L_RED="" L_GREEN="" L_YELLOW="" L_BLUE="" L_DIM=""

qz_colors_allowed() {
	# $1 = file descriptor to test
	[[ -z "${NO_COLOR:-}" ]] || return 1
	[[ "${QZOP_NO_COLOR:-0}" != "1" ]] || return 1
	[[ "${TERM:-dumb}" != "dumb" ]] || return 1
	[[ -t "$1" ]] || return 1
	return 0
}

qz_init_colors() {
	C_RESET="" C_BOLD="" C_DIM="" C_RED="" C_GREEN="" C_YELLOW="" C_BLUE="" C_CYAN="" C_MAGENTA=""
	L_RESET="" L_RED="" L_GREEN="" L_YELLOW="" L_BLUE="" L_DIM=""
	if qz_colors_allowed 1; then
		C_RESET=$'\e[0m' C_BOLD=$'\e[1m' C_DIM=$'\e[2m'
		C_RED=$'\e[31m' C_GREEN=$'\e[32m' C_YELLOW=$'\e[33m'
		C_BLUE=$'\e[34m' C_MAGENTA=$'\e[35m' C_CYAN=$'\e[36m'
	fi
	if qz_colors_allowed 2; then
		L_RESET=$'\e[0m' L_RED=$'\e[31m' L_GREEN=$'\e[32m'
		L_YELLOW=$'\e[33m' L_BLUE=$'\e[34m' L_DIM=$'\e[2m'
	fi
	return 0
}

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
_qz_log() {
	local level=$1 color=$2
	shift 2
	local msg="$*" ts
	printf -v ts '%(%Y-%m-%dT%H:%M:%S%z)T' -1
	case "$level" in
	ERROR | WARN) : ;;
	DEBUG) [[ "$QZOP_DEBUG" == "1" ]] || return 0 ;;
	*) [[ "$QZOP_QUIET" == "1" ]] && color="__skip__" ;;
	esac
	if [[ "$color" != "__skip__" ]]; then
		printf '%s%-5s%s %s\n' "$color" "$level" "$L_RESET" "$msg" >&2
	fi
	if [[ -n "$QZOP_LOG_FILE" ]]; then
		printf '%s %-5s [%s] %s\n' "$ts" "$level" "$$" "$msg" >>"$QZOP_LOG_FILE" 2>/dev/null || true
	fi
	return 0
}
log_info() { _qz_log INFO "$L_BLUE" "$@"; }
log_ok() { _qz_log OK "$L_GREEN" "$@"; }
log_warn() { _qz_log WARN "$L_YELLOW" "$@"; }
log_error() { _qz_log ERROR "$L_RED" "$@"; }
log_debug() { _qz_log DEBUG "$L_DIM" "$@"; }

# die "message" [exit-code]
die() {
	log_error "$1"
	exit "${2:-1}"
}

# Enable persistent logging (only for state-changing commands).
qz_enable_file_log() {
	if mkdir -p "$QZOP_LOG_DIR" 2>/dev/null; then
		chmod 0750 "$QZOP_LOG_DIR" 2>/dev/null || true
		QZOP_LOG_FILE="$QZOP_LOG_DIR/qzop.log"
		touch "$QZOP_LOG_FILE" 2>/dev/null || QZOP_LOG_FILE=""
	fi
	return 0
}

# ---------------------------------------------------------------------------
# Persistent configuration (/etc/qzop/qzop.conf)
# ---------------------------------------------------------------------------
# Never `source`d: only KEY=VALUE lines for whitelisted keys are accepted, and
# a variable already set in the environment always wins over the file.
_QZ_CONFIG_KEYS=" QZOP_ROLE QZOP_BACKUP_KEEP QZOP_BASELINE_KEEP QZOP_GUARD_KEEP QZOP_REASSERT_HOOK QZOP_REASSERT_SECS QZOP_GUARD_FAST QZOP_GUARD_OVERWRITE QZOP_DNS_TEST_DOMAIN QZOP_DNS_STALE QZOP_FQ_NICS QZOP_LIVE_BPS QZOP_IDLE_BURN_CPU QZOP_REPO QZOP_UPDATE_REF QZOP_TXQUEUELEN QZOP_GUARD_INTERVAL QZOP_GUARD_RATE QZOP_GUARD_BREAKER QZOP_GUARD_BACKOFF QZOP_GUARD_BACKOFF_MAX QZOP_GUARD_FREEZE QZOP_GUARD_DISK_PCT QZOP_GUARD_DISK_CLEAR QZOP_GUARD_DNS_BENCH QZOP_GUARD_DNS_VERIFY QZOP_GUARD_PMTU QZOP_GUARD_CONFIRM QZOP_GUARD_CHECKS QZOP_LOCK_WAIT QZOP_SYSLOG_CAP QZOP_CONVERGE_SKIP QZOP_FLOOD_ALLOW QZOP_FLOOD_SOCKETS QZOP_FLOOD_SYNRECV "

# keys used in shell arithmetic: anything but digits is refused (`1.5` would
# abort a run under set -e, a name would silently evaluate to 0)
_QZ_CONFIG_INTS=" QZOP_BACKUP_KEEP QZOP_BASELINE_KEEP QZOP_GUARD_KEEP QZOP_REASSERT_HOOK QZOP_REASSERT_SECS QZOP_GUARD_FAST QZOP_GUARD_OVERWRITE QZOP_LIVE_BPS QZOP_TXQUEUELEN QZOP_GUARD_INTERVAL QZOP_GUARD_RATE QZOP_GUARD_BREAKER QZOP_GUARD_BACKOFF QZOP_GUARD_BACKOFF_MAX QZOP_GUARD_FREEZE QZOP_GUARD_DISK_PCT QZOP_GUARD_DISK_CLEAR QZOP_GUARD_DNS_BENCH QZOP_GUARD_DNS_VERIFY QZOP_GUARD_PMTU QZOP_GUARD_CONFIRM QZOP_LOCK_WAIT QZOP_SYSLOG_CAP QZOP_DNS_STALE QZOP_FLOOD_SOCKETS QZOP_FLOOD_SYNRECV "

qz_load_config() {
	local f=${1:-$QZOP_CONFIG} line key val
	[[ -r "$f" ]] || return 0
	while IFS= read -r line || [[ -n "$line" ]]; do
		[[ "$line" =~ ^[[:space:]]*([A-Z_]+)[[:space:]]*=[[:space:]]*(.*)$ ]] || continue
		key=${BASH_REMATCH[1]}
		val=${BASH_REMATCH[2]}
		val=${val%%[[:space:]]#*}
		val=$(trim "$val")
		val=${val#\"}
		val=${val%\"}
		val=${val#\'}
		val=${val%\'}
		[[ "$_QZ_CONFIG_KEYS" == *" $key "* ]] || {
			log_warn "$f: ignoring unknown key $key"
			continue
		}
		[[ "$val" =~ ^[A-Za-z0-9._/:,-]*$ ]] || {
			log_warn "$f: ignoring $key (unsafe characters)"
			continue
		}
		if [[ "$_QZ_CONFIG_INTS" == *" $key "* ]] && ! [[ "$val" =~ ^[0-9]+$ ]]; then
			log_warn "$f: ignoring $key='$val' (a whole number is expected)"
			continue
		fi
		[[ -n "${!key+x}" ]] && continue
		printf -v "$key" '%s' "$val"
	done <"$f"
	return 0
}

# ---------------------------------------------------------------------------
# Atomic file write: content from stdin -> temp file in the same directory ->
# fsync -> rename over the target. Readers never see a half-written file.
# qz_write_file PATH [MODE=0644]
# ---------------------------------------------------------------------------
qz_write_file() {
	local path=$1 mode=${2:-0644} dir tmp
	[[ "$path" == */* ]] || path=./$path
	dir=${path%/*}
	dir=${dir:-/}
	[[ -d "$dir" ]] || mkdir -p -- "$dir"
	tmp=$(mktemp "$dir/.qzop-tmp.XXXXXX") || return 1
	# conv=fsync: this file, not the whole file system ("sync -f" waits until
	# everything other programs wrote is on the disk, too: the guardian writes
	# four small files per tick beside the logs of a busy relay)
	if ! dd of="$tmp" bs=64k conv=fsync status=none; then
		rm -f -- "$tmp"
		return 1
	fi
	chmod "$mode" -- "$tmp"
	mv -fT -- "$tmp" "$path"
}

# qz_replace_content FILE NEW: put NEW's content into FILE, keeping its mode
# and owner: rename(2) in the same directory, or in place for a bind-mounted
# file (/etc/hosts and /etc/resolv.conf in containers).
qz_replace_content() {
	local f=$1 src=$2 tmp
	if qz_is_mountpoint "$f"; then
		cat -- "$src" >"$f"
		return
	fi
	tmp="${f%/*}/.${f##*/}.qzop-tmp.$$"
	cp -p -- "$f" "$tmp" || return 1
	if ! cat -- "$src" >"$tmp"; then
		rm -f -- "$tmp"
		return 1
	fi
	sync -f "$tmp" 2>/dev/null || true
	mv -fT -- "$tmp" "$f"
}
# marks the one line qzop may add to /etc/hosts
QZ_HOSTS_MARK="# added by qzop"

# ---------------------------------------------------------------------------
# Exit-hook registry
# ---------------------------------------------------------------------------
# Hooks are plain function names executed in reverse registration order.
declare -a _QZ_EXIT_HOOKS=()

qz_on_exit() { _QZ_EXIT_HOOKS+=("$1"); }

QZ_EXIT_RC=0
_qz_run_exit_hooks() {
	local rc=$? i
	QZ_EXIT_RC=$rc
	for ((i = ${#_QZ_EXIT_HOOKS[@]} - 1; i >= 0; i--)); do
		"${_QZ_EXIT_HOOKS[i]}" || true
	done
	return "$rc"
}

qz_install_traps() {
	trap _qz_run_exit_hooks EXIT
	trap 'exit 130' INT
	trap 'exit 143' TERM
	trap _qz_on_hup HUP
}

# SIGHUP = the terminal went away (SSH dropped). A read-only command just
# ends. A state-changing run (it holds the lock) must never stop half way:
# a transaction cut between apply and verify would skip its rollback. It
# moves its output to the log, answers any later question with "no" (stdin
# is /dev/null, so an unconfirmed module aborts cleanly) and carries on.
_QZ_DETACHED=0 _QZ_HUP_LOG=""
_qz_on_hup() {
	if [[ -z "$QZOP_LOCK_FD" && -z "$_QZOP_LOCK_DIR" ]]; then
		exit 129
	fi
	((_QZ_DETACHED)) && return 0
	_QZ_DETACHED=1
	local f=${QZOP_LOG_FILE:-}
	if [[ -z "$f" ]]; then
		mkdir -p "$QZOP_LOG_DIR" 2>/dev/null || true
		f="$QZOP_LOG_DIR/qzop.log"
	fi
	# a bare exec: inside `{ ...; } 2>/dev/null` bash would restore the old
	# (dead terminal) stderr when the group ends
	if : 2>/dev/null >>"$f"; then
		exec </dev/null >>"$f" 2>&1
	else
		exec </dev/null >/dev/null 2>&1
	fi
	qz_init_colors
	# stderr IS the log now: _qz_log must not write each line twice
	_QZ_HUP_LOG=$f QZOP_LOG_FILE=""
	printf '%s WARN  [%s] terminal hung up (SSH dropped?): continuing unattended, the run finishes and verifies or rolls back; output continues here\n' \
		"$(date -Is)" "$$"
	return 0
}

# First thing in a `( ... )` that runs a module while the parent holds the
# lock: the subshell gets its own exit hooks (temp files, snapshot staging)
# but not the parent's, whose lock release would unlock the shared flock fd.
qz_subshell_init() {
	_QZ_EXIT_HOOKS=()
	qz_install_traps
}

# ---------------------------------------------------------------------------
# Safe command wrappers
# ---------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }

# run_to SECONDS cmd [args...]  -> run with a hard timeout when available.
run_to() {
	local secs=$1
	shift
	# a measurement with a deadline cannot wait longer than this for one command
	((${QZ_RUN_MAX:-0} == 0 || secs <= QZ_RUN_MAX)) || secs=$QZ_RUN_MAX
	if have timeout; then
		# QZ_RUN_FG=1 keeps the command in our process group, so that one signal
		# to the group ends a whole measurement (lib/telemetry.sh)
		if ((${QZ_RUN_FG:-0})); then timeout --foreground -k 2 "$secs" "$@"; else timeout -k 2 "$secs" "$@"; fi
	else
		"$@"
	fi
}

# Read the first line of a file; empty output + rc 1 when unreadable.
read_first_line() {
	local f=$1 line=""
	[[ -r "$f" ]] || return 1
	# /proc/<pid>/* of a process that exits right now: no stderr noise
	{ IFS= read -r line <"$f"; } 2>/dev/null || [[ -n "$line" ]] || return 1
	printf '%s\n' "$line"
}

# sysctl_get net.ipv4.tcp_congestion_control -> value (tabs collapsed).
# Reads /proc/sys directly: no fork of sysctl, no stderr noise, works in LXC.
sysctl_get() {
	local key=$1 path val
	path="/proc/sys/${key//.//}"
	val=$(read_first_line "$path" 2>/dev/null) || return 1
	val=${val//$'\t'/ }
	printf '%s\n' "$val"
}

# ---------------------------------------------------------------------------
# qz_sysctl_reassert WHO: put qzop's kernel settings back after WHO started.
# Backhaul_Premium with auto_tuning = true applies its own profile at every
# start ("Applying kernel tuning profile: BALANCED": rmem/wmem_max 256 MiB,
# congestion control cubic) over the measured values of 99-qzop-net.conf.
# The file is re-applied as a whole (sysctl -p, same values = no-op for the
# kernel); the keys that had been overwritten are logged as the evidence.
# rc 0 always: locked keys (LXC) are noted, never fatal.
# ---------------------------------------------------------------------------
: "${QZOP_PROC_SYS:=/proc/sys}"
qz_sysctl_file() { printf '%s/etc/sysctl.d/99-qzop-net.conf\n' "${QZOP_KZ_ROOT:-}"; }

# The kernel sizes the conntrack hash in whole pages of bucket heads
# (nf_ct_alloc_hashtable: roundup(size, PAGE_SIZE / sizeof(void *))), so a
# written nf_conntrack_buckets / hashsize can read back larger: 130304 ->
# 130560 on 4 KiB pages. qz_ct_hash_quantum -> that step (512 on x86_64).
qz_ct_hash_quantum() {
	local pg=${QZOP_PAGESIZE:-}
	[[ "$pg" =~ ^[0-9]+$ ]] || pg=$(getconf PAGESIZE 2>/dev/null || echo 4096)
	[[ "$pg" =~ ^[0-9]+$ ]] && ((pg >= 4096)) || pg=4096
	echo $((pg / 8))
}
# qz_ct_hash_round N -> N rounded up to the kernel's hash step
qz_ct_hash_round() {
	local n=${1:-0} q
	[[ "$n" =~ ^[0-9]+$ ]] || n=0
	q=$(qz_ct_hash_quantum)
	echo $(((n + q - 1) / q * q))
}
# qz_sysctl_meets KEY LIVE WANT -> rc 0 when LIVE is what writing WANT gives:
# equal (whitespace-normalised), or for the conntrack hash size the kernel's
# own round-up (LIVE >= WANT, at most max(4096, one hash step) above it)
qz_sysctl_meets() {
	local k=$1 live want tol q
	local -a _qz_m=()
	read -r -a _qz_m <<<"$2"
	live="${_qz_m[*]}"
	read -r -a _qz_m <<<"$3"
	want="${_qz_m[*]}"
	[[ "$live" == "$want" ]] && return 0
	case "$k" in
	net.netfilter.nf_conntrack_buckets | nf_conntrack.hashsize)
		[[ "$live" =~ ^[0-9]+$ && "$want" =~ ^[0-9]+$ ]] || return 1
		q=$(qz_ct_hash_quantum)
		tol=4096
		((q > tol)) && tol=$q
		((live >= want && live - want <= tol))
		;;
	*) return 1 ;;
	esac
}

# qz_sysctl_reassert WHO: after WHO (re)started, write back exactly the keys it
# changed (lib/reassert.sh), nothing else: a `sysctl -p` of the whole file
# would also cut ip_local_reserved_ports back to qzop's own list and drop the
# reservations another program made since.
qz_sysctl_reassert() {
	local who=$1 f
	# shellcheck disable=SC2034  # read by ra_load
	local QZOP_RA_ROOT=${QZOP_KZ_ROOT:-}
	f=$(qz_sysctl_file)
	[[ -f "$f" ]] || return 0
	ra_load || return 0
	RA_FIXED=() RA_LEFT=() RA_BAD=() RA_DRY=0 RA_RESERVED=1
	ra_pass_sysctl
	RA_RESERVED=0
	if ((${#RA_FIXED[@]})); then
		log_warn "$who changed kernel settings qzop measured: ${RA_FIXED[*]}"
		log_ok "put back and read back: ${#RA_FIXED[@]} key(s), nothing else rewritten"
	fi
	((${#RA_LEFT[@]} == 0)) || log_warn "$who changed settings the kernel does not let us put back (read-only/LXC): ${RA_LEFT[*]}"
	return 0
}

# qz_xray_dns_judge SERVERS FREEDOM CACHE_IN_PATH -> "STATE<TAB>detail"
# How xray resolves, from its config.json: SERVERS = dns.servers (comma
# list, "none"/"-" = no dns block), FREEDOM = the freedom domainStrategy
# set, CACHE_IN_PATH = 1 when resolv.conf points at 127.0.0.1 and dnsmasq
# runs. freedom AsIs without a dns block dials through the OS resolver -
# with the local cache that is the healthy setup (live: 98.6% of xray's
# lookups answered by dnsmasq). A dns block or freedom UseIP/UseIPv4 makes
# xray use its own DNS client ("features/dns: empty response", rcode 3 and
# failed client Real Delay probes on busy exits).
qz_xray_dns_judge() {
	local srv=${1:-none} fr=${2:--} cache=${3:-0}
	[[ "$srv" == - || -z "$srv" ]] && srv=none
	if [[ ",$srv," == *",127.0.0.1,"* ]]; then
		printf 'OK\txray dns -> 127.0.0.1 (--force-xui-dns): its own DNS client, via the cache\n'
	elif [[ "$srv" != none ]]; then
		if ((cache)); then
			printf 'WARN\txray dns block (%s) bypasses the local cache with its own DNS client: remove it, freedom AsIs uses the cache\n' "$srv"
		else
			printf 'INFO\txray resolves with its own dns block (%s)\n' "$srv"
		fi
	elif [[ ",$fr," == *",UseIP,"* || ",$fr," == *",UseIPv4,"* ]]; then
		printf 'WARN\tfreedom %s: xray resolves with its own DNS client (empty response / rcode 3 seen live): AsIs uses the OS resolver\n' "$fr"
	elif ((cache)); then
		printf 'OK\tusing OS dnsmasq cache (AsIs)\n'
	else
		printf 'INFO\tusing the OS resolver (AsIs); no local cache (qzop --tune-dns)\n'
	fi
	return 0
}

is_uint() { [[ "${1:-}" =~ ^[0-9]+$ ]]; }
is_num() { [[ "${1:-}" =~ ^-?[0-9]+([.][0-9]+)?$ ]]; }

# Floating point helpers (POSIX awk only: works with mawk and busybox awk).
# fcalc PRECISION a OP b    e.g. fcalc 2 "$load" / "$cores"
fcalc() {
	r_calc "$@"
	printf '%s\n' "$REPLY"
}
# r_*: the same helpers, with the result in REPLY. x=$(helper) starts a shell
# each time; an audit asks a few hundred times, and on a server without idle
# CPU every new process has to queue.
r_calc() { _qz_calc "$@" || REPLY=$(_qz_calc_awk "$@"); }
r_pct() { # A B: A in percent of B
	_qz_calc 6 "${1:-0}" / "${2:-0}" && _qz_calc 1 "$REPLY" "*" 100 ||
		REPLY=$(_qz_calc_awk 1 "$(_qz_calc_awk 6 "${1:-0}" / "${2:-0}")" "*" 100)
}
r_round() {
	_qz_calc 0 "${1:-0}" + 0 || REPLY=$(awk -v a="${1:-0}" 'BEGIN { printf "%d\n", (a < 0 ? a - 0.5 : a + 0.5) }')
	[[ "$REPLY" != -0 ]] || REPLY=0
}
r_line() { # FILE [DEFAULT]: the first line
	REPLY=""
	{ IFS= read -r REPLY <"$1"; } 2>/dev/null || [[ -n "$REPLY" ]] || REPLY=${2-}
}
r_meta() { # FILE NAME: what stands behind the first "# qzop-NAME:" in FILE, "" = nothing
	local l
	REPLY=""
	{
		while IFS= read -r l || [[ -n "$l" ]]; do
			[[ "$l" == "# qzop-$2:"* ]] || continue
			l=${l#*:}
			REPLY=${l#"${l%%[! ]*}"}
			break
		done <"$1"
	} 2>/dev/null || true
}
r_sysctl() { # KEY [DEFAULT]
	r_line "/proc/sys/${1//.//}" "${2-}"
	REPLY=${REPLY//$'\t'/ }
}
r_trim() {
	REPLY=${1#"${1%%[![:space:]]*}"}
	REPLY=${REPLY%"${REPLY##*[![:space:]]}"}
}
# The same without a process per number (an audit needs hundreds, and on a busy
# server each one waits for the CPU): fixed point in the shell, awk only for
# what does not fit in 64 bits or is not a plain decimal number.
_qz_dec() { # VALUE -> _DI digits without the point, _DD decimals, _DS sign; rc 1 = not plain
	[[ "${1:-0}" =~ ^(-?)([0-9]+)(\.([0-9]*))?$ ]] || return 1
	_DS=${BASH_REMATCH[1]} _DI=${BASH_REMATCH[2]}${BASH_REMATCH[4]} _DD=${#BASH_REMATCH[4]}
	((${#_DI} <= 17))
}
_qz_calc() { # PRECISION A OP B -> REPLY; rc 1 = leave it to awk
	local p=$1 op=$3 a b da db d n q sg="" pow=1000000000000000000
	_qz_dec "$2" || return 1
	a=$((10#$_DI)) da=$_DD
	[[ -z "$_DS" ]] || a=$((-a))
	_qz_dec "$4" || return 1
	b=$((10#$_DI)) db=$_DD
	[[ -z "$_DS" ]] || b=$((-b))
	if [[ "$op" == "*" ]]; then
		q=${a#-} n=${b#-}
		((${#q} + ${#n} <= 17)) || return 1
		n=$((a * b)) d=$((da + db))
	else # the same number of decimals on both sides
		d=$((da > db ? da : db))
		q=${a#-} n=${b#-}
		((${#q} + d - da <= 17 && ${#n} + d - db <= 17)) || return 1
		a=$((a * ${pow:0:d - da + 1})) b=$((b * ${pow:0:d - db + 1}))
		case "$op" in
		+) n=$((a + b)) ;;
		-) n=$((a - b)) ;;
		/)
			if ((b == 0)); then
				n=0 d=0
			else
				((b > 0)) || a=$((-a)) b=$((-b))
				q=${a#-}
				((${#q} + p + 1 <= 18 && ${#b} <= 17)) || return 1
				((a >= 0)) || sg=- a=$((-a))
				n=$(((2 * a * ${pow:0:p + 1} + b) / (2 * b))) d=$p
			fi
			;;
		*) return 1 ;;
		esac
	fi
	((n >= 0)) || sg=- n=$((-n))
	((d <= 18 && p <= 9)) || return 1
	if ((d > p)); then
		q=${pow:0:d - p + 1}
		n=$(((n + q / 2) / q))
	elif ((d < p)); then
		((${#n} + p - d <= 18)) || return 1
		n=$((n * ${pow:0:p - d + 1}))
	fi
	if ((p > 0)); then
		while ((${#n} <= p)); do n=0$n; done
		n=${n:0:${#n}-p}.${n:${#n}-p}
	fi
	REPLY=$sg$n
}
_qz_calc_awk() {
	awk -v a="$2" -v b="$4" -v op="$3" -v p="$1" 'BEGIN {
		if (op == "/") { r = (b + 0 == 0) ? 0 : a / b }
		else if (op == "*") { r = a * b }
		else if (op == "+") { r = a + b }
		else if (op == "-") { r = a - b }
		else { r = 0 }
		printf "%." p "f\n", r
	}'
}
fpct() {
	r_pct "$@"
	printf '%s\n' "$REPLY"
}
# fcmp a OP b -> exit 0 when the comparison holds. OP in: > >= < <= ==
fcmp() {
	local a b da d pow=1000000000000000000
	if _qz_dec "${1:-0}"; then
		a=$_DS$((10#$_DI)) da=$_DD
		if _qz_dec "${3:-0}"; then
			b=$_DS$((10#$_DI)) d=$((da > _DD ? da : _DD))
			if ((${#a} + d - da <= 18 && ${#b} + d - _DD <= 18)); then
				a=$((a * ${pow:0:d - da + 1})) b=$((b * ${pow:0:d - _DD + 1}))
				case "$2" in
				">") ((a > b)) ;;
				">=") ((a >= b)) ;;
				"<") ((a < b)) ;;
				"<=") ((a <= b)) ;;
				"==") ((a == b)) ;;
				*) return 1 ;;
				esac
				return
			fi
		fi
	fi
	awk -v a="${1:-0}" -v b="${3:-0}" -v op="$2" 'BEGIN {
		a += 0; b += 0
		if (op == ">") exit !(a > b)
		if (op == ">=") exit !(a >= b)
		if (op == "<") exit !(a < b)
		if (op == "<=") exit !(a <= b)
		if (op == "==") exit !(a == b)
		exit 1
	}'
}
fround() {
	r_round "$@"
	printf '%s\n' "$REPLY"
}

# human_bytes 123456 -> "120.6 KiB"
human_bytes() {
	local b=${1:-0} i=0 t d=1
	local -a iec=(B KiB MiB GiB TiB PiB)
	if [[ "$b" =~ ^[0-9]{1,16}$ ]]; then
		b=$((10#$b))
		while ((b / d >= 1024 && i < 5)); do d=$((d * 1024)) i=$((i + 1)); done
		if ((i == 0)); then
			printf '%d B\n' "$b"
		else
			# half to even, like printf: 5.25 -> 5.2
			t=$(((b * 20 + d) / (2 * d)))
			(((b * 20 + d) % (2 * d) != 0 || t % 2 == 0)) || t=$((t - 1))
			printf '%d.%d %s\n' $((t / 10)) $((t % 10)) "${iec[i]}"
		fi
		return 0
	fi
	awk -v b="$b" 'BEGIN {
		split("B KiB MiB GiB TiB PiB", u, " ")
		i = 1; b += 0
		while (b >= 1024 && i < 6) { b /= 1024; i++ }
		if (i == 1) printf "%d %s\n", b, u[i]; else printf "%.1f %s\n", b, u[i]
	}'
}
human_rate() { printf '%s/s\n' "$(human_bytes "${1:-0}")"; }

# Trim leading/trailing whitespace.
trim() {
	local s=$1
	s="${s#"${s%%[![:space:]]*}"}"
	s="${s%"${s##*[![:space:]]}"}"
	printf '%s' "$s"
}

# JSON string escaping in pure bash (no jq required).
json_escape() {
	local s=$1
	s=${s//\\/\\\\}
	s=${s//\"/\\\"}
	s=${s//$'\n'/\\n}
	s=${s//$'\r'/\\r}
	s=${s//$'\t'/\\t}
	# Strip remaining control characters rather than emitting invalid JSON.
	s=$(printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037')
	printf '"%s"' "$s"
}

# ---------------------------------------------------------------------------
# Preconditions
# ---------------------------------------------------------------------------
require_bash() {
	if ((BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 4))); then
		printf 'qzop requires bash >= 4.4 (found %s)\n' "$BASH_VERSION" >&2
		exit 1
	fi
}

# The qzop command that unit files call
qz_bin() {
	local b
	b=$(command -v qzop 2>/dev/null || true)
	# a PATH without /usr/local/bin (cron) must not change what the units say
	[[ -n "$b" || ! -x "${QZOP_BIN_LINK:-/usr/local/bin/qzop}" ]] || b=${QZOP_BIN_LINK:-/usr/local/bin/qzop}
	[[ -n "$b" ]] || b="$QZOP_HOME/qzop"
	printf '%s\n' "$b"
}

# Which commit is installed: QZOP_COMMIT / QZOP_REF from INSTALL_INFO, which
# the installer and --update write ("unknown" in a checkout). No processes.
QZOP_COMMIT=unknown QZOP_REF=unknown
qz_load_install_info() {
	local k v f="$QZOP_HOME/INSTALL_INFO"
	QZOP_COMMIT=unknown QZOP_REF=unknown
	[[ -r "$f" ]] || return 0
	while IFS='=' read -r k v; do
		case "$k" in
		commit) QZOP_COMMIT=${v:-unknown} ;;
		ref) QZOP_REF=${v:-unknown} ;;
		esac
	done <"$f"
	return 0
}

# One line, "qzop VERSION (...)": --update of every release reads the first two
# words of it from a tree it is about to install.
qz_version_line() {
	qz_load_install_info
	printf 'qzop %s (commit %s, ref %s)\n' "$QZOP_VERSION" "$QZOP_COMMIT" "$QZOP_REF"
}

is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }

require_root() {
	is_root || die "this action requires root privileges (try: sudo qzop ${*:-})" 1
}

# ---------------------------------------------------------------------------
# OS detection
# ---------------------------------------------------------------------------
QZOP_OS_ID="unknown" QZOP_OS_LIKE="" QZOP_OS_VERSION_ID="" QZOP_OS_PRETTY="unknown" QZOP_OS_CODENAME=""

detect_os() {
	local f=/etc/os-release line key val
	[[ -r "$f" ]] || f=/usr/lib/os-release
	if [[ -r "$f" ]]; then
		while IFS= read -r line || [[ -n "$line" ]]; do
			[[ "$line" =~ ^([A-Z_]+)=(.*)$ ]] || continue
			key=${BASH_REMATCH[1]}
			val=${BASH_REMATCH[2]}
			val=${val#\"}
			val=${val%\"}
			val=${val#\'}
			val=${val%\'}
			case "$key" in
			ID) QZOP_OS_ID=$val ;;
			ID_LIKE) QZOP_OS_LIKE=$val ;;
			VERSION_ID) QZOP_OS_VERSION_ID=$val ;;
			PRETTY_NAME) QZOP_OS_PRETTY=$val ;;
			VERSION_CODENAME) QZOP_OS_CODENAME=$val ;;
			esac
		done <"$f"
	fi
	return 0
}

os_is_supported() {
	case "$QZOP_OS_ID" in ubuntu | debian) return 0 ;; esac
	[[ " $QZOP_OS_LIKE " == *" debian "* || " $QZOP_OS_LIKE " == *" ubuntu "* ]]
}

has_systemd() {
	[[ -d /run/systemd/system ]] && have systemctl
}

# A bind-mounted single file (Docker/LXC mount /etc/resolv.conf, /etc/hosts):
# rename(2) onto it fails with EBUSY, so it can only be rewritten in place.
qz_is_mountpoint() {
	awk -v p="$1" '$5 == p { f = 1 } END { exit !f }' /proc/self/mountinfo 2>/dev/null
}

# Full unit name: "dnsmasq" -> dnsmasq.service; timers/sockets/... kept.
qz_unit() {
	case "$1" in
	*.service | *.timer | *.socket | *.path | *.target | *.mount) printf '%s\n' "$1" ;;
	*) printf '%s.service\n' "$1" ;;
	esac
}

# Service control that also works without systemd (LXC/OpenVZ guests and
# containers ship sysvinit/OpenRC scripts): start|stop|restart|enable|disable.
# enable/disable are boot-time settings and a no-op without systemd.
#
# start/restart wait for systemd's job itself, up to QZOP_SVC_WAIT seconds:
# Ubuntu 26.04's dnsmasq.service requires network-online.target, and
# systemd-networkd-wait-online gives up only after 120 s, so its start job can
# be queued (not failed) for more than two minutes. Killing `systemctl start`
# does not cancel the job: callers that give up use qz_svc_halt.
: "${QZOP_SVC_WAIT:=150}"
qz_svc() {
	local act=$1 name=${2%.service} unit
	unit=$(qz_unit "$2")
	if has_systemd; then
		case "$act" in
		enable | disable) run_to 60 systemctl "$act" --quiet "$unit" 2>/dev/null ;;
		start | restart) run_to "$QZOP_SVC_WAIT" systemctl "$act" "$unit" ;;
		*) run_to 90 systemctl "$act" "$unit" ;;
		esac
		return
	fi
	[[ "$unit" == *.service ]] || return 1
	case "$act" in enable | disable) return 0 ;; esac
	local rc=0
	# an init script forks the daemon from us: it must not inherit (and keep
	# holding) the qzop lock fd after this run ends
	if have service; then
		qz_nolock run_to 90 service "$name" "$act" >/dev/null 2>&1 || rc=$?
	elif [[ -x "/etc/init.d/$name" ]]; then
		qz_nolock run_to 90 "/etc/init.d/$name" "$act" >/dev/null 2>&1 || rc=$?
	else
		return 1
	fi
	# Containers without a reaping init: the stopped daemon lingers as a
	# zombie and start-stop-daemon reports failure. Judge by the result.
	if ((rc != 0)) && [[ "$act" == stop ]] && ! qz_svc_active "$name"; then rc=0; fi
	return "$rc"
}

# qz_svc_active NAME: systemd is-active, else "a process with that name runs"
qz_svc_active() {
	local name=${1%.service}
	if has_systemd; then
		run_to 10 systemctl is-active --quiet "$(qz_unit "$1")" 2>/dev/null
		return
	fi
	# a live process with that name; zombies (state Z) do not count
	local p st
	have pgrep || return 1
	for p in $(pgrep -x "$name" 2>/dev/null || true); do
		st=$(sed 's/^.*) //' "/proc/$p/stat" 2>/dev/null | cut -d' ' -f1 || true)
		[[ -n "$st" && "$st" != Z && "$st" != X ]] && return 0
	done
	return 1
}

# qz_svc_pending UNIT -> rc 0 when a job is queued for it or it is starting:
# `is-active` says "inactive" for a unit whose start job still waits for
# another unit, yet that job will start it later.
qz_svc_pending() {
	has_systemd || return 1
	local k v
	while IFS='=' read -r k v; do
		case "$k" in
		Job) is_uint "$v" && ((v > 0)) && return 0 ;;
		ActiveState) [[ "$v" == activating || "$v" == reloading ]] && return 0 ;;
		esac
	done < <(run_to 10 systemctl show -p Job -p ActiveState "$(qz_unit "$1")" 2>/dev/null || true)
	return 1
}

# qz_svc_halt UNIT: stopped for certain - no process and no queued start job
# (`systemctl stop` replaces a waiting start job). rc 1 when it is not.
qz_svc_halt() {
	qz_svc stop "$1" >/dev/null 2>&1 || true
	if has_systemd; then run_to 10 systemctl reset-failed "$(qz_unit "$1")" >/dev/null 2>&1 || true; fi
	! qz_svc_active "$1" && ! qz_svc_pending "$1"
}

qz_svc_enabled() {
	has_systemd && [[ "$(run_to 10 systemctl is-enabled "$(qz_unit "$1")" 2>/dev/null || true)" == enabled ]]
}

# ---------------------------------------------------------------------------
# Interaction
# ---------------------------------------------------------------------------
# qz_drop_typed: forget what was typed on the terminal (stdin) so far. Keys hit
# while qzop was waiting or measuring are no answer to a question nobody had
# seen yet: an early "y" would turn the real one into "yy" (= no), an early
# "y" + Enter would agree to changes not shown yet. "read -n" takes the
# terminal out of line mode, so that a line without its Enter goes as well.
qz_drop_typed() {
	local _typed
	[[ -t 0 ]] || return 0
	while IFS= read -r -s -d '' -n 1024 -t 0.05 _typed; do :; done
	return 0
}

# qz_confirm "Question?" -> 0 on yes. Honours QZOP_ASSUME_YES=1 (--yes).
qz_confirm() {
	local q=$1 ans=""
	[[ "$QZOP_ASSUME_YES" == "1" ]] && return 0
	if [[ ! -t 0 ]]; then
		log_warn "non-interactive session: refusing to continue without --yes"
		return 1
	fi
	qz_drop_typed
	read -r -p "$q [y/N] " ans || return 1
	[[ "$ans" =~ ^([yY]|[yY][eE][sS])$ ]]
}

# ---------------------------------------------------------------------------
# Exclusive lock (/run/qzop.lock)
# ---------------------------------------------------------------------------
QZOP_LOCK_FD=""
_QZOP_LOCK_DIR=""

# A manual run (--apply, --rollback, a module) that finds the lock held waits
# up to QZOP_LOCK_WAIT seconds (default 120: a qzop-guardian tick is usually
# over in well under a minute) before giving up with rc 75. The guardian
# itself never waits (qz_lock_try): it skips its tick instead, so the two can
# never deadlock, and a crashed holder never blocks anyone (flock is released
# by the kernel when its process dies; the mkdir fallback checks the PID).
: "${QZOP_LOCK_WAIT:=120}"
qz_lock_acquire() {
	qz_lock_try && return 0
	local w=$QZOP_LOCK_WAIT i
	is_uint "$w" || w=0
	if ((w > 0)); then
		log_info "waiting up to ${w}s for $(qz_lock_holder_desc) to finish ..."
		for ((i = 0; i < w; i++)); do
			sleep 1
			qz_lock_try && return 0
		done
	fi
	die "another qzop instance is running (lock: $QZOP_LOCK_FILE, $(qz_lock_holder_desc))" 75
}

# "pid N (its command line)" for the current lock holder, from QZOP_LOCK_HOLDER
qz_lock_holder_desc() {
	local p=${QZOP_LOCK_HOLDER:-} cmd=""
	if ! is_uint "$p"; then
		echo "pid ?"
		return 0
	fi
	[[ -r /proc/$p/cmdline ]] && cmd=$(tr '\0' ' ' </proc/"$p"/cmdline 2>/dev/null | cut -c1-80 || true)
	echo "pid $p${cmd:+ (${cmd% })}"
}

# Process start time (clock ticks since boot): a PID plus its start time
# names one process even after the PID number is reused.
_qz_pid_start() {
	local st
	st=$(sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null || true)
	[[ -n "$st" ]] || return 1
	# fields after "comm)": state is 1st, starttime is the 20th
	awk '{ print $20 }' <<<"$st"
}

# qz_lock_try: like qz_lock_acquire, but rc 1 (holder pid in QZOP_LOCK_HOLDER)
# instead of exiting when another instance holds the lock (qzop-guardian
# skips a tick rather than queueing behind an admin's run).
#
# Hand-over: --update starts the qzop it just installed while it holds the
# lock itself, with QZOP_LOCK_INHERIT naming the open lock (a file descriptor
# both share, or "dir"). It is checked, not believed, and never released by
# the child: the lock stays with the process that took it.
QZOP_LOCK_HOLDER=""
_QZOP_LOCK_BORROWED=0
_qz_lock_inherit() {
	local h=${QZOP_LOCK_INHERIT:-} p="" a
	unset QZOP_LOCK_INHERIT
	[[ -n "$h" ]] || return 1
	if is_uint "$h"; then
		[[ "$(readlink -f "/proc/$$/fd/$h" 2>/dev/null)" == "$(readlink -f "$QZOP_LOCK_FILE" 2>/dev/null)" ]] || return 1
		flock -n "$h" 2>/dev/null || return 1
		QZOP_LOCK_FD=$h
	elif [[ "$h" == dir && -r "$QZOP_LOCK_FILE.d/pid" ]]; then
		read -r p _ <"$QZOP_LOCK_FILE.d/pid" || true
		# held by an ancestor (not always the parent: the menu's subshells)
		a=$PPID
		while [[ -n "$p" && "$a" != "$p" ]]; do
			a=$(sed 's/^.*) [^ ]* \([0-9]*\) .*$/\1/' "/proc/$a/stat" 2>/dev/null) || return 1
			is_uint "$a" && ((a > 1)) || return 1
		done
		[[ -n "$p" ]] || return 1
		_QZOP_LOCK_DIR="$QZOP_LOCK_FILE.d"
	else
		return 1
	fi
	_QZOP_LOCK_BORROWED=1
	return 0
}

# What a child started by the lock holder gets as QZOP_LOCK_INHERIT
qz_lock_handle() {
	if [[ -n "$QZOP_LOCK_FD" ]]; then echo "$QZOP_LOCK_FD"; elif [[ -n "$_QZOP_LOCK_DIR" ]]; then echo dir; fi
}

qz_lock_try() {
	local lock=$QZOP_LOCK_FILE
	# Re-entrant: a nested call (e.g. auto-rollback inside a module run) keeps
	# the lock this process already holds.
	[[ -n "$QZOP_LOCK_FD" || -n "$_QZOP_LOCK_DIR" ]] && return 0
	_qz_lock_inherit && return 0
	if have flock; then
		# Open read-write without truncating, so a waiting process never
		# wipes the PID written by the current holder.
		exec {QZOP_LOCK_FD}<>"$lock" || die "cannot open lock file $lock"
		if ! flock -n "$QZOP_LOCK_FD"; then
			QZOP_LOCK_HOLDER=$(read_first_line "$lock" 2>/dev/null || true)
			{ exec {QZOP_LOCK_FD}>&-; } 2>/dev/null || true
			QZOP_LOCK_FD=""
			return 1
		fi
		printf '%s\n' "$$" >"$lock" 2>/dev/null || true
	else
		# Fallback: atomic mkdir lock with stale-PID detection.
		# A holder is stale when its PID is gone, or the PID now belongs to
		# another process (different start time: the number was reused).
		local dir="${lock}.d" holder="" hstart="" now=""
		if ! mkdir "$dir" 2>/dev/null; then
			read -r holder hstart <"$dir/pid" 2>/dev/null || true
			is_uint "$holder" && now=$(_qz_pid_start "$holder" || true)
			if [[ -z "$holder" && -d "$dir" ]]; then
				# just created by a racing process that has not written its
				# pid yet: treat as held (a crash in that window leaves a
				# dir older than a minute, which is reclaimed below)
				if [[ -n "$(find "$dir" -maxdepth 0 -mmin +1 2>/dev/null)" ]]; then
					log_warn "removing a stale, empty lock $dir"
					rm -rf -- "$dir"
					mkdir "$dir" 2>/dev/null || return 1
				else
					return 1
				fi
			elif [[ -z "$now" || (-n "$hstart" && "$now" != "$hstart") ]]; then
				log_warn "removing stale lock left by pid $holder (no longer running)"
				rm -rf -- "$dir"
				mkdir "$dir" 2>/dev/null || return 1
			else
				QZOP_LOCK_HOLDER=$holder
				return 1
			fi
		fi
		_QZOP_LOCK_DIR=$dir
		printf '%s %s\n' "$$" "$(_qz_pid_start "$$" || true)" >"$_QZOP_LOCK_DIR/pid"
	fi
	qz_on_exit qz_lock_release
	log_debug "lock acquired ($lock)"
	return 0
}

# ---------------------------------------------------------------------------
# Package installation that survives an SSH drop and never leaves dpkg half
# done: apt/dpkg run in their own session (no SIGHUP from the terminal),
# unattended, with conffiles kept, needrestart suspended (it would restart
# x-ui/backhaul units on Ubuntu 22.04+), and an interrupted dpkg finished
# first. Output goes to the qzop log.
# ---------------------------------------------------------------------------
: "${QZOP_DPKG_DIR:=/var/lib/dpkg}"
qz_dpkg_interrupted() { compgen -G "$QZOP_DPKG_DIR/updates/[0-9]*" >/dev/null 2>&1; }

# qz_detached_run SECS CMD...: in a new session, stdin /dev/null, output to
# the log; rc of CMD (setsid --wait), lock fd closed
qz_detached_run() {
	local secs=$1 log=${QZOP_LOG_FILE:-${_QZ_HUP_LOG:-/dev/null}}
	shift
	if have setsid && setsid --help 2>&1 | grep -q -- '--wait'; then
		qz_nolock run_to "$secs" setsid --wait "$@" </dev/null >>"$log" 2>&1
	else
		qz_nolock run_to "$secs" "$@" </dev/null >>"$log" 2>&1
	fi
}

qz_apt_install() { # PKG...
	local -a env=(env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 NEEDRESTART_MODE=l APT_LISTCHANGES_FRONTEND=none)
	local -a apt=(apt-get -y -q -o DPkg::Lock::Timeout=180 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
	if qz_dpkg_interrupted; then
		log_warn "dpkg was interrupted earlier (half-installed packages): running dpkg --configure -a first"
		qz_detached_run 1800 "${env[@]}" dpkg --force-confdef --force-confold --configure -a ||
			log_warn "dpkg --configure -a did not finish (lock held by another apt?): apt-get will retry"
	fi
	qz_detached_run 1800 "${env[@]}" "${apt[@]}" install "$@" && return 0
	qz_detached_run 600 "${env[@]}" "${apt[@]}" update || true
	qz_detached_run 1800 "${env[@]}" "${apt[@]}" install "$@"
}

# ---------------------------------------------------------------------------
# Kernel-state lock (/run/qzop-kstate.lock): "99-qzop-net.conf and the live
# sysctls are being changed together". Held for that moment by --tune-kernel
# and by a rollback, and tried by the re-assert hook, which does not take
# qzop's main lock (a tunnel can restart in the middle of any long run) but
# must not write a value back that such a run is just replacing.
# ---------------------------------------------------------------------------
: "${QZOP_KSTATE_LOCK:=/run/qzop-kstate.lock}"
QZOP_KSTATE_FD=""
# qz_kstate_lock SECS -> rc 1 when still held elsewhere after SECS (0: try).
# Re-entrant; released by the kernel if this process dies.
qz_kstate_lock() {
	[[ -n "$QZOP_KSTATE_FD" ]] && return 0
	have flock || return 0
	{ exec {QZOP_KSTATE_FD}<>"$QZOP_KSTATE_LOCK"; } 2>/dev/null || {
		QZOP_KSTATE_FD=""
		return 0
	}
	flock -w "$1" "$QZOP_KSTATE_FD" && return 0
	{ exec {QZOP_KSTATE_FD}>&-; } 2>/dev/null || true
	QZOP_KSTATE_FD=""
	return 1
}
qz_kstate_unlock() {
	[[ -n "$QZOP_KSTATE_FD" ]] || return 0
	{ exec {QZOP_KSTATE_FD}>&-; } 2>/dev/null || true
	QZOP_KSTATE_FD=""
	return 0
}

# qz_nolock CMD...: run CMD without the lock fds, for anything that may leave
# a long-lived process behind (a daemon would otherwise hold the lock forever)
qz_nolock() {
	if [[ -n "$QZOP_LOCK_FD" || -n "$QZOP_KSTATE_FD" ]]; then
		(
			[[ -n "$QZOP_LOCK_FD" ]] && exec {QZOP_LOCK_FD}>&-
			[[ -n "$QZOP_KSTATE_FD" ]] && exec {QZOP_KSTATE_FD}>&-
			"$@"
		)
	else
		"$@"
	fi
}

qz_lock_release() {
	((_QZOP_LOCK_BORROWED)) && return 0
	if [[ -n "$QZOP_LOCK_FD" ]]; then
		flock -u "$QZOP_LOCK_FD" 2>/dev/null || true
		{ exec {QZOP_LOCK_FD}>&-; } 2>/dev/null || true
		QZOP_LOCK_FD=""
	fi
	if [[ -n "$_QZOP_LOCK_DIR" && -d "$_QZOP_LOCK_DIR" ]]; then
		rm -rf -- "$_QZOP_LOCK_DIR"
		_QZOP_LOCK_DIR=""
	fi
	return 0
}

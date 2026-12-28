#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2153  # BH, BH_IDS, M ... come from lib/profiler.sh
# shellcheck disable=SC2034  # runner/profiler globals set here are read by lib/*.sh
# shellcheck disable=SC2030,SC2031  # module runs are isolated in subshells on purpose
#
# qzop :: modules/50-guardian.sh  -  PHASE 5
# qzop-guardian: closed-loop autonomous self-healing (no passive alerts)
# ---------------------------------------------------------------------------
# `qzop --guardian` installs (and verifies) two timers:
#   qzop-guardian.timer   every QZOP_GUARD_INTERVAL minutes (default 3):
#                         `qzop --guardian-tick`, one closed-loop pass
#   qzop-logrotate.timer  hourly: logrotate for /etc/logrotate.d/qzop and the
#                         size caps in /etc/qzop/99-qzop-syslog.logrotate ONLY
#                         (its own state file; the distro's daily run is left
#                         alone)
#
# One tick = lock (skipped, never queued, when an admin's qzop run holds
# /run/qzop.lock) -> 2 s live evidence -> for every resource qzop manages:
#
#   DETECT -> GUARDS -> SNAPSHOT -> ACT -> VERIFY LIVE -> SSH DEAD-MAN ->
#   CONFIRM (or automatic ROLLBACK)
#
#   resource        detect                              act
#   kernel          `--tune-kernel --verify` drift      kernel module re-apply
#                   (bbr, fq, slow-start, txqueuelen,   (sysctls/txqueuelen/udev;
#                   conntrack ...)                      never restarts a tunnel)
#   dns.svc         dnsmasq dead / 127.0.0.1 silent     restart dnsmasq; if it
#                                                       cannot recover: EMERGENCY
#                                                       resolv.conf -> fastest
#                                                       healthy upstream
#   dns             `--tune-dns --verify` drift         dns module, --keep-upstreams
#                   (resolv.conf, x-ui.db, cache hit
#                   <= 3 ms, config.json)
#   dns.bench       upstream re-benchmark every 6 h     switch only when the SAME
#                                                       new set wins 2 of the last
#                                                       3 benchmarks (cache flushed)
#   tunnel:<unit>   STALLED (2 ticks in a row), FAILED, reset-failed + restart,
#                   restart loop (NRestarts delta)      exponential backoff
#   pmtu:<unit>     PMTU re-probe every 30 min          mtu change only after the
#                                                       same target 2 of 3 probes
#   disk.pressure   root fs >= 85 % (clears < 80 %)     journald vacuum to its cap +
#                                                       force-rotate qzop logs
#   disk            `--tune-disk --verify` drift        disk module (--no-swap)
#
# Guards, per resource key (state: /var/lib/qzop/guardian/state.tsv):
#   * hysteresis   act on persistent evidence (2 ticks for a stall, 85/80 %
#                  disk band, 2-of-3 for PMTU and upstream switches)
#   * rate limit   QZOP_GUARD_RATE remediations per hour (default 3)
#   * backoff      QZOP_GUARD_BACKOFF s x 2^(failures-1), max QZOP_GUARD_BACKOFF_MAX
#   * breaker      QZOP_GUARD_BREAKER consecutive failures (default 3) -> frozen
#                  for QZOP_GUARD_FREEZE s (6 h), then ONE trial (half-open);
#                  a drift the module cannot change freezes at once ("needs an
#                  admin"). `qzop --guardian-unfreeze KEY|all` clears it
#   * SSH dead-man every remediation is followed by "are the SSH ports that
#                  listened before still listening?"; if not: the change is
#                  rolled back at once (module transactions), sshd is STARTED
#                  if it is down (never restarted/reloaded), and the guardian
#                  freezes ALL actions until an admin unfreezes it
#
# Audit trail: every detection, action, verification, rollback and freeze is
# one JSON line in /var/log/qzop/guardian.jsonl (rotated by /etc/logrotate.d/qzop).
#
# Files (all named qzop, all rolled back by `qzop --rollback`):
#   /etc/systemd/system/qzop-guardian.service, qzop-guardian.timer
#   /etc/systemd/system/qzop-logrotate.service, qzop-logrotate.timer
# Runtime memory (never rolled back: the breaker must survive a rollback):
#   /var/lib/qzop/guardian/{state.tsv,last.tsv}, /var/log/qzop/guardian.{jsonl,log}
# ---------------------------------------------------------------------------
qz_module_register guardian 5 --guardian ready "qzop-guardian: closed-loop self-healing timer (kernel, DNS, tunnels, disk)"

# Test hooks: fake root for unit files; state/log locations; ss replacement.
: "${QZOP_GD_ROOT:=}"
: "${QZOP_GD_STATE_DIR:=/var/lib/qzop/guardian}"
: "${QZOP_GD_SS:=ss}"

: "${QZOP_GUARD_INTERVAL:=3}"        # minutes between ticks (2..10)
: "${QZOP_GUARD_RATE:=3}"            # remediations per resource per hour
: "${QZOP_GUARD_BREAKER:=3}"         # consecutive failures -> frozen
: "${QZOP_GUARD_BACKOFF:=120}"       # s after the first failure, doubled each time
: "${QZOP_GUARD_BACKOFF_MAX:=3600}"  # s, backoff ceiling
: "${QZOP_GUARD_FREEZE:=21600}"      # s frozen before one half-open trial
: "${QZOP_GUARD_DISK_PCT:=85}"       # root fs use that triggers log cleanup
: "${QZOP_GUARD_DISK_CLEAR:=80}"     # ... and clears the pressure state
: "${QZOP_GUARD_DNS_BENCH:=21600}"   # s between upstream re-benchmarks
: "${QZOP_GUARD_DNS_VERIFY:=1800}"  # s between full DNS verifies (light check every tick)
: "${QZOP_GUARD_PMTU:=1800}"         # s between PMTU re-probes
: "${QZOP_GUARD_CONFIRM:=2}"         # consecutive ticks a soft symptom must last
: "${QZOP_GUARD_FAST:=1}"            # 0 = no fast path: every kernel drift takes the full transaction
: "${QZOP_GUARD_OVERWRITE:=3}"       # fast-path repairs per hour before it is called a fight
: "${QZOP_GUARD_DNS_PROBES:=1.1.1.1 8.8.8.8 9.9.9.9}" # is any resolver reachable?
: "${QZOP_GUARD_CHECKS:=kernel,dns,tunnels,disk}"

GD_UNIT_DIR=/etc/systemd/system
GD_SVC=qzop-guardian.service
GD_TIMER=qzop-guardian.timer
GD_LR_SVC=qzop-logrotate.service
GD_LR_TIMER=qzop-logrotate.timer
GD_LR_CONF=/etc/logrotate.d/qzop
GD_LR_STATE=/var/lib/qzop/logrotate.status
GD_JOURNAL_CONF=/etc/systemd/journald.conf.d/99-qzop-journal.conf

gd_path() { printf '%s%s\n' "$QZOP_GD_ROOT" "$1"; }
gd_state_file() { printf '%s/state.tsv\n' "$QZOP_GD_STATE_DIR"; }
gd_last_file() { if ((${GD_DRY:-0})); then printf '%s/last-dry.tsv\n' "$QZOP_GD_STATE_DIR"; else printf '%s/last.tsv\n' "$QZOP_GD_STATE_DIR"; fi; }
gd_log_file() { printf '%s/guardian.jsonl\n' "$QZOP_LOG_DIR"; }
gd_runlog_file() { printf '%s/guardian.log\n' "$QZOP_LOG_DIR"; }

# ===========================================================================
# Pure policy functions (tests/unit_guardian.sh)
# ===========================================================================

# gd_backoff FAILS -> seconds to wait before the next attempt
gd_backoff() {
	local f=${1:-0} b=$QZOP_GUARD_BACKOFF i
	((f <= 0)) && {
		echo 0
		return 0
	}
	for ((i = 1; i < f && b < QZOP_GUARD_BACKOFF_MAX; i++)); do b=$((b * 2)); done
	((b > QZOP_GUARD_BACKOFF_MAX)) && b=$QZOP_GUARD_BACKOFF_MAX
	echo "$b"
}

# gd_recent CSV NOW [WINDOW=3600] -> the epochs of CSV inside the window (csv)
gd_recent() {
	r_gd_recent "$@"
	printf '%s\n' "$REPLY"
}
r_gd_recent() { # the same -> REPLY
	local csv=${1:-} now=$2 win=${3:-3600} e out=""
	local -a a=()
	IFS=, read -r -a a <<<"$csv"
	for e in "${a[@]}"; do
		is_uint "$e" && ((now - e < win)) && out+="${out:+,}$e"
	done
	REPLY=$out
}

# gd_count CSV -> number of entries
gd_count() {
	local -a a=()
	[[ -n "${1:-}" ]] || {
		echo 0
		return 0
	}
	IFS=, read -r -a a <<<"$1"
	echo "${#a[@]}"
}

# gd_gate FAILS NEXT_OK FROZEN_UNTIL ACTIONS_CSV NOW
#   -> ok | halfopen | frozen | backoff | rate
gd_gate() {
	local fails=${1:-0} next=${2:-0} frozen=${3:-0} acts=${4:-} now=$5
	if ((frozen > now)); then
		echo frozen
	elif ((frozen > 0)); then
		echo halfopen
	elif ((next > now)); then
		echo backoff
	elif (($(gd_count "$(gd_recent "$acts" "$now")") >= QZOP_GUARD_RATE)); then
		echo rate
	else
		: "$fails"
		echo ok
	fi
}

# gd_breaker FAILS GATE -> rc 0 when the resource must be frozen now
gd_breaker() { (($1 >= QZOP_GUARD_BREAKER)) || [[ "${2:-}" == halfopen ]]; }

# gd_hist_push CSV VALUE -> the last three values, newest last
gd_hist_push() {
	local csv=${1:-} v=$2
	local -a a=()
	[[ -n "$csv" ]] && IFS=, read -r -a a <<<"$csv"
	a+=("$v")
	while ((${#a[@]} > 3)); do a=("${a[@]:1}"); done
	(
		IFS=,
		printf '%s\n' "${a[*]}"
	)
}

# gd_2of3 CSV VALUE -> rc 0 when VALUE is at least 2 of the last 3 entries
gd_2of3() {
	local csv=${1:-} v=$2 e n=0
	local -a a=()
	[[ -n "$csv" ]] && IFS=, read -r -a a <<<"$csv"
	for e in "${a[@]: -3}"; do [[ "$e" == "$v" ]] && n=$((n + 1)); done
	((n >= 2))
}

# gd_disk_state PCT ACTIVE(0/1) -> act | hold | clear | idle
#   act at >= QZOP_GUARD_DISK_PCT; once active it stays (hold) until the use
#   drops below QZOP_GUARD_DISK_CLEAR (hysteresis band, no flapping at 85 %)
gd_disk_state() {
	local pct=${1:-0} active=${2:-0}
	is_uint "$pct" || {
		echo idle
		return 0
	}
	if ((pct >= QZOP_GUARD_DISK_PCT)); then
		echo act
	elif ((active && pct >= QZOP_GUARD_DISK_CLEAR)); then
		echo hold
	elif ((active)); then
		echo clear
	else
		echo idle
	fi
}

# gd_tunnel_bad VERDICT ACTIVE SUB NRESTARTS_DELTA -> reason, or nothing
#   (the profiler's "CRASH-LOOP" also fires on NRestarts >= 5 since boot; a
#   tunnel that is running fine now is judged by the delta between ticks)
gd_tunnel_bad() {
	local v=${1:-} act=${2:-} sub=${3:-} d=${4:-0}
	if [[ "$act" == failed || "$v" == FAILED ]]; then
		echo failed
	elif [[ "$sub" == auto-restart || "$act" == activating ]]; then
		echo restart-loop
	elif is_uint "$d" && ((d >= 3)); then
		echo "restart-loop"
	elif [[ "$v" == STALLED ]]; then
		echo stalled
	fi
	return 0
}

# gd_ssh_parse CFG_PORTS <<< "ss -Htlnp" -> sorted ports SSH listens on:
# owned by sshd/dropbear, or a configured SSH port held by systemd
# (socket-activated ssh.socket on Ubuntu >= 22.10)
gd_ssh_parse() {
	CFG=" ${1:-22} " awk '
		{
			a = $4; sub(/.*:/, "", a)
			if ($0 ~ /users:\(\("(sshd|dropbear|sshd-session)"/) { p[a] = 1; next }
			if (index(ENVIRON["CFG"], " " a " ") && ($0 ~ /users:\(\("systemd"/ || $0 !~ /users:/)) p[a] = 1
		}
		END {
			for (k in p) { for (i = n++; i > 0 && s[i - 1] + 0 > k + 0; i--) s[i] = s[i - 1]; s[i] = k }
			for (i = 0; i < n; i++) printf "%s%s", (i ? " " : ""), s[i]
		}'
}

# gd_ssh_ok BEFORE AFTER -> rc 0 when every SSH port of BEFORE still listens
gd_ssh_ok() {
	local p
	for p in $1; do [[ " $2 " == *" $p "* ]] || return 1; done
	return 0
}

# gd_json KEY VALUE ... -> one JSON object (string values; numbers stay strings)
gd_json() {
	local first=1
	printf '{'
	while (($# >= 2)); do
		((first)) || printf ','
		first=0
		printf '%s:%s' "$(json_escape "$1")" "$(json_escape "$2")"
		shift 2
	done
	printf '}\n'
}

# ===========================================================================
# State: key -> fails next_ok frozen_until reason actions streak hist extra
# ===========================================================================
declare -gA GD_FAILS=() GD_NEXT=() GD_FROZEN=() GD_REASON=() GD_ACTS=() GD_STREAK=() GD_HIST=() GD_EXTRA=()
declare -ga GD_KEYS=() GD_LAST=()
GD_NOW=0 GD_DRY=0 GD_TICK="" GD_SSH0="" GD_DEADMAN=0

_gd_key_add() { [[ " ${GD_KEYS[*]} " == *" $1 "* ]] || GD_KEYS+=("$1"); }

gd_state_load() {
	local f k fa nx fr re ac st hi ex
	GD_FAILS=() GD_NEXT=() GD_FROZEN=() GD_REASON=() GD_ACTS=() GD_STREAK=() GD_HIST=() GD_EXTRA=() GD_KEYS=()
	f=$(gd_state_file)
	[[ -r "$f" ]] || return 0
	while IFS=$'\t' read -r k fa nx fr re ac st hi ex; do
		[[ -n "$k" && "$k" != \#* ]] || continue
		_gd_key_add "$k"
		GD_FAILS[$k]=${fa:-0} GD_NEXT[$k]=${nx:-0} GD_FROZEN[$k]=${fr:-0}
		GD_REASON[$k]=${re#-} GD_ACTS[$k]=${ac#-} GD_STREAK[$k]=${st:-0} GD_HIST[$k]=${hi#-} GD_EXTRA[$k]=${ex#-}
	done <"$f"
	return 0
}

gd_state_save() {
	local k f
	f=$(gd_state_file)
	{
		printf '# qzop-guardian state (%s). key fails next_ok frozen_until reason actions streak hist extra\n' "$QZOP_VERSION"
		for k in "${GD_KEYS[@]}"; do
			r_gd_recent "${GD_ACTS[$k]:-}" "$GD_NOW" 86400
			printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$k" "${GD_FAILS[$k]:-0}" "${GD_NEXT[$k]:-0}" \
				"${GD_FROZEN[$k]:-0}" "${GD_REASON[$k]:--}" "${REPLY:--}" \
				"${GD_STREAK[$k]:-0}" "${GD_HIST[$k]:--}" "${GD_EXTRA[$k]:--}"
		done
	} | qz_write_file "$f" 0600
}

# extra fields: "name=value;name=value"
gd_x_get() { # KEY NAME
	r_gd_x "$1" "$2"
	[[ -z "$REPLY" ]] || printf '%s\n' "$REPLY"
}
r_gd_x() { # the same -> REPLY; a tick asks dozens of times
	local kv=";${GD_EXTRA[$1]:-};"
	REPLY=""
	[[ "$kv" == *";$2="* ]] || return 0
	kv=${kv#*";$2="}
	REPLY=${kv%%;*}
}
gd_x_set() { # KEY NAME VALUE
	local kv out=""
	local -a a=()
	_gd_key_add "$1"
	IFS=';' read -r -a a <<<"${GD_EXTRA[$1]:-}"
	for kv in "${a[@]}"; do [[ -n "$kv" && "$kv" != "$2="* ]] && out+="${out:+;}$kv"; done
	[[ -n "$3" ]] && out+="${out:+;}$2=$3"
	GD_EXTRA[$1]=$out
}

# Audit trail: one JSON line per event (+ a log line for humans)
gd_event() { # RESOURCE EVENT RESULT DETAIL [SNAPSHOT]
	local f line
	f=$(gd_log_file)
	line=$(gd_json ts "$(date +%Y-%m-%dT%H:%M:%S%z)" tick "$GD_TICK" host "$(hostname 2>/dev/null || echo '?')" \
		res "$1" event "$2" result "$3" detail "${4:-}" snapshot "${5:--}" dry "$GD_DRY")
	mkdir -p -- "${f%/*}" 2>/dev/null || true
	printf '%s\n' "$line" >>"$f" 2>/dev/null || true
	case "$3" in
	fail | frozen | rolledback | deadman | orphan | observe) log_warn "guardian: $1 $2 -> $3: ${4:-}" ;;
	*) log_info "guardian: $1 $2 -> $3${4:+: $4}" ;;
	esac
	return 0
}

# Remember what the last tick saw, per check (read by `qzop --status`)
gd_last() { GD_LAST+=("$1"$'\t'"$2"$'\t'"$3"); }

# Gate one resource: the decision goes to GD_G (not stdout: a $( ) subshell
# would lose the de-duplication state). A skip is logged only when its reason
# changes (a frozen resource is not re-announced every 3 minutes).
GD_G=""
_gd_gate() { # KEY -> GD_G = ok | halfopen | frozen | backoff | rate | dry | global
	local k=$1 g
	_gd_key_add "$k"
	if [[ -n "$(gd_x_get global deadman)" ]]; then
		g=global
	elif ((GD_DRY)); then
		g=dry
	else
		g=$(gd_gate "${GD_FAILS[$k]:-0}" "${GD_NEXT[$k]:-0}" "${GD_FROZEN[$k]:-0}" "${GD_ACTS[$k]:-}" "$GD_NOW")
	fi
	case "$g" in
	ok | halfopen) gd_x_set "$k" skip "" ;;
	*)
		if [[ "$(gd_x_get "$k" skip)" != "$g" ]]; then
			gd_x_set "$k" skip "$g"
			local why=""
			case "$g" in
			frozen) why="circuit open until $(date -d "@${GD_FROZEN[$k]}" '+%F %T' 2>/dev/null || echo "${GD_FROZEN[$k]}"): ${GD_REASON[$k]:-}" ;;
			backoff) why="backoff until $(date -d "@${GD_NEXT[$k]}" '+%T' 2>/dev/null || echo "${GD_NEXT[$k]}") after ${GD_FAILS[$k]:-0} failure(s)" ;;
			rate) why="$QZOP_GUARD_RATE remediations in the last hour" ;;
			global) why="all actions frozen by the SSH dead-man switch (qzop --guardian-unfreeze all)" ;;
			dry) why="--dry-run: detection only" ;;
			esac
			gd_event "$k" skip "$g" "$why"
		fi
		;;
	esac
	GD_G=$g
}

_gd_success() { # KEY DETAIL [SNAP]
	local k=$1
	GD_FAILS[$k]=0 GD_NEXT[$k]=0 GD_FROZEN[$k]=0 GD_REASON[$k]=""
	GD_ACTS[$k]="${GD_ACTS[$k]:+${GD_ACTS[$k]},}$GD_NOW"
	gd_event "$k" verify ok "$2" "${3:-}"
}

_gd_failure() { # KEY GATE REASON [SNAP]
	local k=$1 gate=$2 why=$3
	GD_FAILS[$k]=$((${GD_FAILS[$k]:-0} + 1))
	GD_ACTS[$k]="${GD_ACTS[$k]:+${GD_ACTS[$k]},}$GD_NOW"
	GD_NEXT[$k]=$((GD_NOW + $(gd_backoff "${GD_FAILS[$k]}")))
	gd_event "$k" verify fail "$why (failure ${GD_FAILS[$k]}/$QZOP_GUARD_BREAKER)" "${4:-}"
	if gd_breaker "${GD_FAILS[$k]}" "$gate"; then
		_gd_freeze "$k" "$why"
	fi
}

# Look again later without counting a failure: 120 s, 240 s, ... 1 h
_gd_hold() { # KEY WHY
	local k=$1 n
	n=$(gd_x_get "$k" hold)
	n=$((${n:-0} + 1))
	gd_x_set "$k" hold "$n"
	GD_NEXT[$k]=$((GD_NOW + $(gd_backoff "$n")))
	gd_event "$k" hold observe "$2"
}

# The check found KEY healthy: whatever was counted against it is history
_gd_healthy() { # KEY
	local k=$1
	r_gd_x "$k" hold
	[[ -z "$REPLY" ]] || gd_x_set "$k" hold ""
	((${GD_FAILS[$k]:-0} || ${GD_NEXT[$k]:-0} || ${GD_FROZEN[$k]:-0})) || return 0
	GD_FAILS[$k]=0 GD_NEXT[$k]=0 GD_FROZEN[$k]=0 GD_REASON[$k]=""
	gd_x_set "$k" skip ""
	gd_event "$k" verify recovered "healthy again without an action: breaker reset"
}

_gd_freeze() { # KEY REASON
	GD_FROZEN[$1]=$((GD_NOW + QZOP_GUARD_FREEZE))
	GD_REASON[$1]=$2
	gd_x_set "$1" skip ""
	gd_event "$1" breaker frozen "$2 (one trial again after ${QZOP_GUARD_FREEZE}s, or: qzop --guardian-unfreeze $1)"
}

# ===========================================================================
# SSH dead-man switch
# ===========================================================================
# gd_sshd_cfg_parse <<< "sshd -T output" or concatenated sshd_config files
#   -> configured SSH ports ("Port N" lines, and "ListenAddress host:N" /
#      "[v6]:N"); 22 only when nothing sets a port
gd_sshd_cfg_parse() {
	awk '
		{ sub(/#.*/, "") }
		tolower($1) == "port" && $2 ~ /^[0-9]+$/ { p[$2] = 1; n++ }
		tolower($1) == "listenaddress" {
			a = $2
			if (a ~ /^\[.*\]:[0-9]+$/ || a ~ /^[^:]+:[0-9]+$/) { sub(/.*:/, "", a); p[a] = 1; n++ }
		}
		END {
			if (!n) p[22] = 1
			n = 0
			for (k in p) { for (i = n++; i > 0 && s[i - 1] + 0 > k + 0; i--) s[i] = s[i - 1]; s[i] = k }
			for (i = 0; i < n; i++) printf "%s%s", (i ? " " : ""), s[i]
		}'
}

# Effective SSH ports: `sshd -T` (the daemon's own view: drop-ins in
# sshd_config.d, Include order, ListenAddress) and, when that is not
# available, the config files themselves. Never a blind "22".
: "${QZOP_GD_SSHD:=sshd}"
: "${QZOP_GD_SSH_DIR:=/etc/ssh}"
_gd_sshd_cfg_ports() {
	local bin out=""
	bin=$(command -v "$QZOP_GD_SSHD" 2>/dev/null || true)
	[[ -z "$bin" && -x /usr/sbin/sshd && "$QZOP_GD_SSHD" == sshd ]] && bin=/usr/sbin/sshd
	if [[ -n "$bin" ]]; then
		out=$(run_to 5 "$bin" -T 2>/dev/null || true)
	fi
	if [[ "$out" == *port* ]]; then
		gd_sshd_cfg_parse <<<"$out"
	else
		cat -- "$QZOP_GD_SSH_DIR/sshd_config" "$QZOP_GD_SSH_DIR"/sshd_config.d/*.conf 2>/dev/null | gd_sshd_cfg_parse
	fi
}
gd_ssh_ports() {
	have "$QZOP_GD_SS" || return 0
	run_to 10 "$QZOP_GD_SS" -Htlnp 2>/dev/null | gd_ssh_parse "$(_gd_sshd_cfg_ports)" || true
}

# Post-verify hook for module transactions (QZ_POST_VERIFY_HOOK): runs in the
# runner's subshell; a failure there is a rollback, and the marker tells the
# tick to freeze everything.
_gd_deadman_hook() {
	local after
	[[ -n "$GD_SSH0" ]] || return 0
	after=$(gd_ssh_ports)
	if gd_ssh_ok "$GD_SSH0" "$after"; then
		return 0
	fi
	log_error "SSH dead-man: ports '$GD_SSH0' listened before, '${after:-none}' now"
	: >"$QZOP_GD_STATE_DIR/deadman" 2>/dev/null || true
	return 1
}

# After a remediation without a snapshot (service restarts) or after a
# rolled-back transaction: SSH must listen, else start (never restart) sshd
# and freeze every further action.
_gd_deadman_check() { # RESOURCE [TXN_RESULT]
	local after u="" undone="nothing to roll back"
	[[ -n "$GD_SSH0" ]] || return 0
	after=$(gd_ssh_ports)
	if gd_ssh_ok "$GD_SSH0" "$after" && [[ ! -e "$QZOP_GD_STATE_DIR/deadman" ]]; then
		return 0
	fi
	rm -f -- "$QZOP_GD_STATE_DIR/deadman"
	GD_DEADMAN=1
	case "${2:-}" in
	rolledback) undone="change rolled back" ;;
	rollback-failed) undone="the rollback did NOT complete" ;;
	applied | partial) undone="change still in place" ;;
	esac
	gd_x_set global deadman "$GD_NOW"
	gd_event "$1" deadman deadman "SSH ports before '$GD_SSH0', after '${after:-none}': $undone, all guardian actions frozen"
	while IFS= read -r u; do
		[[ -z "$u" ]] || gd_event "$1" deadman started "$u was down: started (not restarted)"
	done < <(gd_ssh_rescue)
	return 1
}

# Still not back after the rollback: start what is down of it -> the names
gd_ssh_rescue() {
	local u
	has_systemd || return 0
	! gd_ssh_ok "$GD_SSH0" "$(gd_ssh_ports)" || return 0
	for u in ssh.socket ssh.service sshd.service; do
		# only what the admin enabled, and only if it is down: never a restart
		if qz_svc_enabled "$u" && ! qz_svc_active "$u"; then
			run_to 30 systemctl start "$u" >/dev/null 2>&1 && echo "$u"
		fi
	done
	return 0
}

# ===========================================================================
# Transactions (module runner: snapshot -> apply -> verify -> SSH hook ->
# auto-rollback incl. x-ui.db)
# ===========================================================================
# A subshell's own exit hooks (temp files, snapshot staging) without the
# parent's: the parent's lock release must not run there (same flock fd).
_gd_subshell() { qz_subshell_init; }

# _gd_txn KEY GATE MODULE_ID ARGS... -> rc 0 healed
_gd_txn() {
	local k=$1 gate=$2 id=$3 rf res snap rc=0
	shift 3
	rf=$(mktemp)
	gd_event "$k" act start "qzop ${QZ_MOD_FLAG[$id]} --yes $*"
	(
		_gd_subshell
		QZOP_RUN_RESULT_FILE=$rf
		QZ_POST_VERIFY_HOOK=_gd_deadman_hook
		QZOP_ASSUME_YES=1
		QZOP_BK_ORIGIN=guardian # its own retention pool (lib/backup.sh)
		qz_module_run "$id" --yes "$@"
	) >>"$(gd_runlog_file)" 2>&1 || rc=$?
	read -r res snap <"$rf" 2>/dev/null || res=failed
	rm -f -- "$rf"
	if ! _gd_deadman_check "$k" "$res"; then
		_gd_failure "$k" "$gate" "SSH dead-man switch tripped after $id" "${snap:-}"
		return 1
	fi
	case "$res" in
	applied)
		gd_x_set "$k" hold ""
		_gd_success "$k" "$id applied and verified live" "$snap"
		return 0
		;;
	noop)
		# The module measured again and sees nothing to change: a transient
		# reading, or something only an admin can fix. Nothing failed and
		# nothing was changed, so the breaker stays closed (a freeze would
		# leave a real outage in the next 6 h unattended); only the next look
		# is put off, longer each time, until a healthy check clears it.
		_gd_hold "$k" "$id has nothing to change automatically (transient, or qzop ${QZ_MOD_FLAG[$id]} --verify shows what an admin must do)"
		return 1
		;;
	rolledback)
		_gd_failure "$k" "$gate" "$id verify failed: rolled back to $snap" "$snap"
		return 1
		;;
	partial)
		_gd_failure "$k" "$gate" "$id applied in part, the failing part was put back (see $(gd_runlog_file))" "$snap"
		return 1
		;;
	rollback-failed)
		# unknown state: no further automatic change on top of it
		GD_FAILS[$k]=$((${GD_FAILS[$k]:-0} + 1))
		gd_event "$k" verify fail "$id failed and its rollback to $snap did NOT complete" "$snap"
		_gd_freeze "$k" "the rollback to $snap did not complete: needs an admin (qzop --rollback $snap, see $(gd_runlog_file))"
		return 1
		;;
	*)
		_gd_failure "$k" "$gate" "$id run failed (rc=$rc, see $(gd_runlog_file))"
		return 1
		;;
	esac
}

# Detect drift with a module's own closed-loop verify (in a subshell: its
# globals and a `die` stay there). rc: 0 ok, 1 drift, 2 not managed/other.
_gd_verify() { # MODULE_ID [ARGS...] -> prints the first failing rows
	local id=$1 out rc=0
	shift
	out=$( (
		_gd_subshell
		QZ_MOD_MODE=verify QZ_VERIFY_QUIET=1
		"${id}_verify" "$@"
	) 2>&1) || rc=$?
	[[ "$out" != *FAIL* ]] || grep -E '[[:space:]]FAIL([[:space:]]|$)' <<<"$out" | sed -E 's/\x1b\[[0-9;]*m//g; s/[[:space:]]+/ /g; s/^ //' | head -n 3 | tr '\n' ';' || true
	return "$rc"
}

# ===========================================================================
# Checks
# ===========================================================================
# Fast path (v1.1.0): the first thing a tick does, before its ~3 s audit. A
# saved value that something overwrote is simply written back and read back:
# no measurement, no module run, no snapshot (the saved file is the reference,
# and it does not change). Everything else - a refused write, another file's
# conflicting line, a missing rule or drop-in - is still found by
# _gd_check_kernel afterwards and goes through the full transaction.
GD_FAST=""
_gd_kernel_fast() {
	GD_FAST=""
	[[ "$QZOP_GUARD_FAST" == 1 ]] || return 0
	[[ -f "$(kz_path "$KZ_F_SYSCTL")" ]] || return 0
	# an open breaker or a tripped dead-man switch means: hands off
	r_gd_x global deadman
	if [[ -n "$REPLY" ]] || ((${GD_FROZEN[kernel]:-0} > 0)); then return 0; fi
	local t0=${EPOCHREALTIME/[.,]/} ms i d
	ra_load || return 0
	RA_FIXED=() RA_LEFT=() RA_BAD=() RA_DRY=$GD_DRY
	qz_kstate_lock 2 || return 0
	ra_pass_sysctl
	for i in "${!RA_TXQ[@]}"; do ra_pass_txq "$i"; done
	if is_uint "$RA_TXQ_ANY"; then
		for d in "$QZOP_RA_SYSNET"/{tun,gre,backhaul}*; do
			i=${d##*/}
			[[ -e "$d" && -z "${RA_TXQ[$i]+x}" ]] && ra_pass_txq "$i" "$RA_TXQ_ANY"
		done
	fi
	for i in "${RA_QDISC[@]}"; do ra_pass_qdisc "$i"; done
	for i in "${!RA_FQ[@]}"; do ra_pass_fq "$i"; done
	ra_pass_rpstun_all
	qz_kstate_unlock
	RA_DRY=0
	((${#RA_FIXED[@]})) || return 0
	ms=$(((${EPOCHREALTIME/[.,]/} - t0) / 1000))
	if ((GD_DRY)); then
		gd_event kernel fastpath drift "would put back ${RA_FIXED[*]}"
		return 0
	fi
	GD_FAST="${RA_FIXED[*]}"
	_gd_key_add kernel.fast
	GD_ACTS[kernel.fast]="${GD_ACTS[kernel.fast]:+${GD_ACTS[kernel.fast]},}$GD_NOW"
	gd_event kernel fastpath healed "put back ${RA_FIXED[*]} in ${ms} ms, read back, no snapshot needed$( ((${#RA_LEFT[@]})) && echo "; refused: ${RA_LEFT[*]}")"
	return 0
}

# After the audit: say so when the same thing keeps happening. Repairing it
# every tick works, but the cause is a program somebody should configure.
_gd_overwrites() { # -> "overwritten Nx in the last hour ..." or nothing
	local n id who=""
	n=$(gd_count "$(gd_recent "${GD_ACTS[kernel.fast]:-}" "$GD_NOW")")
	((n >= QZOP_GUARD_OVERWRITE)) || return 0
	for id in "${BH_IDS[@]}"; do
		[[ -r "${BH[$id/config]:-}" ]] && grep -Eq '^[[:space:]]*auto_tuning[[:space:]]*=[[:space:]]*true' "${BH[$id/config]}" && who+=" ${BH[$id/unit]:-$id}"
	done
	printf 'REPEATED OVERWRITE: %sx in the last hour, something keeps changing the saved kernel settings%s' "$n" \
		"${who:+ (auto_tuning = true in:$who; set it to false there)}"
}

_gd_check_kernel() {
	if [[ ! -f "$(kz_path "$KZ_F_SYSCTL")" ]]; then
		gd_last kernel - "not managed by qzop"
		return 0
	fi
	local rc=0 why g over
	over=$(_gd_overwrites)
	if [[ -z "$over" ]]; then
		gd_x_set kernel.fast told ""
	elif ((!GD_DRY)) && [[ -z "$(gd_x_get kernel.fast told)" ]]; then
		gd_x_set kernel.fast told 1
		gd_event kernel overwrite observe "$over"
	fi
	why=$(_gd_verify kernel) || rc=$?
	case "$rc" in
	0)
		GD_STREAK[kernel]=0
		_gd_healthy kernel
		if [[ -n "$over" ]]; then
			gd_last kernel drift "$over${GD_FAST:+; put back now: $GD_FAST}"
		elif [[ -n "$GD_FAST" ]]; then
			gd_last kernel healed "fast path put back $GD_FAST"
		else
			gd_last kernel ok "kernel targets in effect"
		fi
		return 0
		;;
	1) ;;
	*)
		gd_last kernel - "verify rc $rc"
		return 0
		;;
	esac
	_gd_key_add kernel
	((${GD_STREAK[kernel]:-0} == 0)) && gd_event kernel detect drift "$why"
	GD_STREAK[kernel]=$((${GD_STREAK[kernel]:-0} + 1))
	_gd_gate kernel
	g=$GD_G
	case "$g" in ok | halfopen) ;; *)
		gd_last kernel drift "$g: $why"
		return 0
		;;
	esac
	if _gd_txn kernel "$g" kernel; then
		GD_STREAK[kernel]=0
		gd_last kernel healed "re-applied: $why"
	else
		gd_last kernel fail "$why"
	fi
}

# rc 0 when the dnsmasq process on 127.0.0.1 replies. Asked from its own
# memory (dz_alive): an upstream or uplink outage is not a dead cache, and
# restarting dnsmasq would only empty the cache that still helps.
_gd_dns_answers() { dz_alive 127.0.0.1; }

# After a restart: replies within ~4 s
_gd_dns_wait() {
	local i
	for i in 1 2 3 4 5 6 7 8; do
		_gd_dns_answers && return 0
		sleep 0.5
		: "$i"
	done
	return 1
}

# rc 0 when at least one resolver (our upstreams, then the public candidates)
# answers from this host at all
_gd_dns_reachable() {
	local s r
	for s in $(_dz_our_upstreams) $QZOP_GUARD_DNS_PROBES; do
		r=$(dz_query "${s%%#*}" "$QZOP_DNS_TEST_DOMAIN" 2 2>/dev/null || true)
		[[ "$r" == "0 "* ]] && return 0
	done
	return 1
}

# Emergency fail-safe: dnsmasq is dead and could not be brought back -> point
# resolv.conf at the fastest upstream that answers right now (snapshot first;
# the next healthy tick puts 127.0.0.1 back through the dns module).
_gd_dns_emergency() {
	local -a cand=()
	local s r ms best="" bms="" second="" p tmp
	read -r -a cand <<<"$(_dz_our_upstreams)"
	while read -r s; do
		[[ -n "$s" ]] && ! _dz_unloop "$s" && cand+=("$s")
	done < <(awk '$1 == "nameserver" { print $2 }' /etc/resolv.conf 2>/dev/null || true)
	for s in "${cand[@]}"; do
		s=${s%%#*}
		r=$(dz_query "$s" "$QZOP_DNS_TEST_DOMAIN" 2 2>/dev/null || true)
		[[ "$r" == "0 "* ]] || continue
		read -r _ ms _ <<<"$r"
		if [[ -z "$best" ]] || fcmp "$ms" "<" "$bms"; then
			second=$best best=$s bms=$ms
		elif [[ -z "$second" && "$s" != "$best" ]]; then
			second=$s
		fi
	done
	if [[ -z "$best" ]]; then
		gd_event dns.svc emergency fail "dnsmasq down and no upstream answers: resolv.conf left as is"
		return 1
	fi
	# snapshot first, in a subshell (a `die` there must not end the tick);
	# no metrics: the dead resolver would only add timeouts
	# scope: this one file (no sysctl, no unit) is all a rollback may touch
	local snap scope
	tmp=$(mktemp)
	scope=$(mktemp)
	printf 'auto\t/etc/resolv.conf\t-\n' >"$tmp"
	printf 'root\tauto\t/etc/resolv.conf\t-\n' >"$scope"
	snap=$( (
		qz_subshell_init
		QZ_AUDIT_DONE=0
		backup_create "phase5:guardian-dns-emergency" "$tmp" "$scope" >/dev/null 2>&1 && printf '%s' "$QZOP_LAST_SNAPSHOT"
	) || true)
	rm -f -- "$tmp" "$scope"
	if [[ -z "$snap" ]]; then
		gd_event dns.svc emergency fail "snapshot of resolv.conf failed: resolv.conf left as is"
		return 1
	fi
	p=/etc/resolv.conf
	{
		printf '# Written by qzop-guardian %s: EMERGENCY fail-safe, dnsmasq (127.0.0.1) is down.\n' "$QZOP_VERSION"
		printf '# The local cache is restored automatically once it answers again.\n'
		printf 'nameserver %s\n' "$best"
		[[ -n "$second" && "$second" != "$best" ]] && printf 'nameserver %s\n' "$second"
		printf 'options timeout:2 attempts:2\n'
	} >"$p.qzop-new"
	if qz_is_mountpoint "$p"; then
		cat "$p.qzop-new" >"$p"
		rm -f -- "$p.qzop-new"
	else
		mv -fT -- "$p.qzop-new" "$p"
	fi
	if run_to 10 getent ahostsv4 "$QZOP_DNS_TEST_DOMAIN" >/dev/null 2>&1; then
		gd_x_set dns.svc emergency "$best"
		gd_event dns.svc emergency ok "resolv.conf -> $best${second:+,$second} (${bms} ms) while dnsmasq is down" "$snap"
		return 0
	fi
	if (
		qz_subshell_init
		QZOP_ASSUME_YES=1 rollback_main "$snap"
	) >>"$(gd_runlog_file)" 2>&1; then
		gd_event dns.svc emergency rolledback "system resolution failed through $best: resolv.conf restored" "$snap"
	else
		gd_event dns.svc emergency fail "system resolution failed through $best and restoring resolv.conf did NOT complete (qzop --rollback $snap)" "$snap"
	fi
	return 1
}

# Journal-silent DNS sanity for every tick (the cache already answered in
# step 1): the system resolver must still point at it first.
_gd_dns_light() { # -> rc 1 + the reason on stdout
	local first
	first=$(dz_first_ns "$QZOP_DZ_ROOT$DZ_RESOLV")
	if [[ "$first" != 127.0.0.1 ]]; then
		echo "resolv.conf first ns ${first:-none}"
		return 1
	fi
	return 0
}

_gd_check_dns() {
	if [[ ! -f "$(dz_path "$DZ_F_CONF")" ]]; then
		gd_last dns - "not managed by qzop"
		return 0
	fi
	local g emerg why rc=0 seen up=1
	r_gd_x dns.svc emergency
	emerg=$REPLY
	# 1) the cache itself
	qz_svc_active dnsmasq || up=0
	if ((!up)) && qz_svc_pending dnsmasq; then
		# at boot its start job waits for network-online.target (up to 120 s on
		# Ubuntu 26.04): systemd is on it
		gd_last dns drift "dnsmasq is being started by systemd (job queued)"
		return 0
	fi
	if ((!up)) || ! _gd_dns_answers; then
		_gd_key_add dns.svc
		seen=$((${GD_STREAK[dns.svc]:-0} + 1))
		GD_STREAK[dns.svc]=$seen
		if qz_svc_active dnsmasq; then
			((seen == 1)) && gd_event dns.svc detect silent "dnsmasq active but 127.0.0.1 gives no reply"
			# a probe can be lost on a starved vCPU: a running process is
			# restarted only when the next tick finds it silent, too. (One that
			# is not running at all is a fact, not a probe: restarted now.)
			if ((seen < QZOP_GUARD_CONFIRM)); then
				gd_last dns drift "confirming ($seen/$QZOP_GUARD_CONFIRM): 127.0.0.1 gives no reply"
				return 0
			fi
		else
			gd_event dns.svc detect down "dnsmasq not running"
		fi
		_gd_gate dns.svc
		g=$GD_G
		if [[ "$g" == ok || "$g" == halfopen ]]; then
			gd_event dns.svc act start "restart dnsmasq"
			qz_svc restart dnsmasq >>"$(gd_runlog_file)" 2>&1 || true
			if _gd_dns_wait && _gd_deadman_check dns.svc; then
				_gd_success dns.svc "dnsmasq restarted, 127.0.0.1 answers"
			else
				_gd_failure dns.svc "$g" "dnsmasq did not come back"
			fi
		fi
		if ! _gd_dns_answers; then
			if [[ -z "$emerg" && "$g" != dry && "$g" != global ]]; then
				_gd_dns_emergency || true
			fi
			gd_last dns fail "dnsmasq down or silent$([[ -n "$(gd_x_get dns.svc emergency)" ]] && echo "; EMERGENCY resolv.conf -> $(gd_x_get dns.svc emergency)")"
			return 0
		fi
	fi
	GD_STREAK[dns.svc]=0
	_gd_healthy dns.svc
	# 2) back from an emergency: put the cache first again (dns module)
	if [[ -n "$emerg" ]]; then
		_gd_gate dns
		g=$GD_G
		if [[ "$g" == ok || "$g" == halfopen ]] && _gd_txn dns "$g" dns --keep-upstreams; then
			gd_x_set dns.svc emergency ""
			gd_event dns.svc emergency cleared "dnsmasq answers again: resolv.conf -> 127.0.0.1"
			gd_last dns healed "cache restored after an emergency"
		else
			gd_last dns fail "dnsmasq answers, resolv.conf still on the emergency upstream ($g)"
		fi
		return 0
	fi
	# 3) drift of what Phase 3 set up. The full closed-loop verify forwards
	# queries and takes seconds, so a tick runs it only every
	# QZOP_GUARD_DNS_VERIFY s, while a drift is being confirmed, or when the
	# light check sees a problem.
	local vat light="" okmsg="cache answers, resolv.conf/x-ui in sync"
	r_gd_x dns.verify at
	vat=$REPLY
	# a half-open breaker is waiting for exactly this answer: look now, not
	# up to half an hour later
	local half=0
	((${GD_FROZEN[dns]:-0} > 0 && ${GD_FROZEN[dns]:-0} <= GD_NOW)) && half=1
	if ((!half && ${GD_STREAK[dns]:-0} == 0 && GD_NOW - ${vat:-0} < QZOP_GUARD_DNS_VERIFY)) && light=$(_gd_dns_light); then
		okmsg="cache answers, resolv.conf -> 127.0.0.1 (full verify every $((QZOP_GUARD_DNS_VERIFY / 60)) min)"
	else
		[[ -n "$light" ]] && log_debug "guardian: dns light check: $light"
		gd_x_set dns.verify at "$GD_NOW"
		why=$(_gd_verify dns) || rc=$?
	fi
	if ((rc == 1)); then
		_gd_key_add dns
		((${GD_STREAK[dns]:-0} == 0)) && gd_event dns detect drift "$why"
		GD_STREAK[dns]=$((${GD_STREAK[dns]:-0} + 1))
		# latency/probe rows can be transient (one slow packet, a steal
		# spike): DNS drift must be seen on consecutive ticks before acting
		if ((GD_STREAK[dns] < QZOP_GUARD_CONFIRM)); then
			gd_last dns drift "confirming (${GD_STREAK[dns]}/$QZOP_GUARD_CONFIRM): $why"
			return 0
		fi
		_gd_gate dns
		g=$GD_G
		if [[ "$g" == ok || "$g" == halfopen ]] && ! _gd_dns_reachable; then
			# the network is down, not the configuration: re-tuning would
			# benchmark dead paths and burn the breaker's attempts
			[[ "$(gd_x_get dns uplink)" == down ]] || gd_event dns skip observe "no DNS resolver reachable from this host (uplink outage?): dnsmasq is left alone"
			gd_x_set dns uplink down
			gd_last dns fail "no upstream resolver reachable (uplink?): $why"
			return 0
		fi
		gd_x_set dns uplink ""
		if [[ "$g" == ok || "$g" == halfopen ]]; then
			if _gd_txn dns "$g" dns --keep-upstreams; then
				GD_STREAK[dns]=0
				gd_last dns healed "$why"
			else
				gd_last dns fail "$why"
			fi
		else
			gd_last dns drift "$g: $why"
		fi
		return 0
	fi
	GD_STREAK[dns]=0
	# only the full verify proves health (the light check sees two facts)
	r_gd_x dns.verify at
	if [[ "$REPLY" == "$GD_NOW" ]] && ((rc == 0)); then
		gd_x_set dns uplink ""
		_gd_healthy dns
	fi
	# 4) periodic upstream re-benchmark, 2-of-3 before a switch
	local last now_set cur_set val
	r_gd_x dns.bench at
	last=$REPLY
	if ((!GD_DRY && GD_NOW - ${last:-0} >= QZOP_GUARD_DNS_BENCH)); then
		gd_x_set dns.bench at "$GD_NOW"
		read -r now_set cur_set <<<"$( (
			_gd_subshell
			QZ_MOD_MODE=dry-run
			dns_plan >/dev/null 2>&1 || true
			printf '%s %s\n' "$(
				IFS=+
				echo "${DZ_PICKS[*]:-none}"
			)" "$(_dz_our_upstreams | tr ' ' '+')"
		) 2>/dev/null)"
		val=keep
		[[ -n "$now_set" && "$now_set" != none && "$now_set" != "$cur_set" ]] && val=$now_set
		GD_HIST[dns.bench]=$(gd_hist_push "${GD_HIST[dns.bench]:-}" "$val")
		gd_event dns.bench probe "$val" "benchmark picks ${now_set:-?} (current ${cur_set:-?}); last 3: ${GD_HIST[dns.bench]}"
		if [[ "$val" != keep ]] && gd_2of3 "${GD_HIST[dns.bench]}" "$val"; then
			_gd_gate dns.bench
			g=$GD_G
			if [[ "$g" == ok || "$g" == halfopen ]] && _gd_txn dns.bench "$g" dns; then
				GD_HIST[dns.bench]=""
				gd_last dns healed "upstreams switched to ${val//+/,} (2 of 3 benchmarks agreed; cache flushed)"
				return 0
			fi
		fi
	fi
	gd_last dns ok "$okmsg"
}

# One tunnel: reset-failed + restart, then prove it: active, a stable pid,
# and (if it was stalled) the kernel no longer drops what it queues for it.
_gd_tunnel_restart() { # UNIT IFACE -> rc 0 healthy
	local u=$1 ifc=$2 i pid p2 d0 d1 b0 b1
	run_to 10 systemctl reset-failed "$u" >/dev/null 2>&1 || true
	qz_svc restart "$u" >>"$(gd_runlog_file)" 2>&1 || return 1
	for ((i = 0; i < 30; i++)); do
		[[ "$(run_to 5 systemctl show -p SubState --value "$u" 2>/dev/null)" == running ]] && break
		sleep 1
	done
	# Backhaul_Premium auto_tuning rewrites the kernel sysctls at every start
	qz_sysctl_reassert "$u" >>"$(gd_runlog_file)" 2>&1
	pid=$(run_to 5 systemctl show -p MainPID --value "$u" 2>/dev/null || echo 0)
	[[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
	if [[ -n "$ifc" && -e "/sys/class/net/$ifc" ]]; then
		d0=$(read_first_line "/sys/class/net/$ifc/statistics/tx_dropped" 2>/dev/null || echo 0)
		b0=$(read_first_line "/sys/class/net/$ifc/statistics/tx_bytes" 2>/dev/null || echo 0)
	fi
	sleep 3
	p2=$(run_to 5 systemctl show -p MainPID --value "$u" 2>/dev/null || echo 0)
	qz_sysctl_reassert "$u" >>"$(gd_runlog_file)" 2>&1
	[[ "$p2" == "$pid" ]] && qz_svc_active "$u" || return 1
	if [[ -n "$ifc" && -e "/sys/class/net/$ifc" ]]; then
		d1=$(read_first_line "/sys/class/net/$ifc/statistics/tx_dropped" 2>/dev/null || echo 0)
		b1=$(read_first_line "/sys/class/net/$ifc/statistics/tx_bytes" 2>/dev/null || echo 0)
		((d1 > d0 && b1 == b0)) && return 1
	fi
	return 0
}

_gd_check_tunnels() {
	if ! has_systemd; then
		gd_last tunnels - "systemd not running"
		return 0
	fi
	local id u v act sub rst prev d why k g ifc n=0 bad=0 healed=0 orphans=0 onote=""
	for id in "${BH_IDS[@]}"; do
		u=${BH[$id/unit]:-}
		[[ "$u" == *.service ]] || continue
		n=$((n + 1))
		# a unit the admin disabled or masked is theirs to start, not ours
		case "${BH[$id/enabled]:-}" in disabled | masked*) continue ;; esac
		k="tunnel:$u"
		v=$(m_get "backhaul/$id/verdict")
		act=${BH[$id/active]:-}
		sub=${BH[$id/sub]:-}
		rst=${BH[$id/restarts]:-0}
		r_gd_x "$k" nrst
		prev=$REPLY
		d=0
		is_uint "$rst" && is_uint "$prev" && ((rst >= prev)) && d=$((rst - prev))
		[[ -n "$prev" || "$rst" != 0 ]] && gd_x_set "$k" nrst "$rst"
		why=$(gd_tunnel_bad "$v" "$act" "$sub" "$d")
		if [[ -z "$why" ]]; then
			[[ -n "${GD_STREAK[$k]+x}" ]] && GD_STREAK[$k]=0
			r_gd_x "$k" collides
			[[ -z "$REPLY" ]] || gd_x_set "$k" collides ""
			continue
		fi
		# A leftover unit whose interface (or config file) a running tunnel
		# holds: starting it would fight that tunnel for the device, address
		# and sessions of live users. Reported once, never restarted.
		ifc=${BH[$id/collides]:-}
		if [[ -n "$ifc" ]]; then
			orphans=$((orphans + 1))
			_gd_key_add "$k"
			if [[ "$(gd_x_get "$k" collides)" != "${ifc// /,}" ]]; then
				gd_x_set "$k" collides "${ifc// /,}"
				gd_event "$k" skip orphan "$u is $why, but its ${ifc%% *} belongs to the running ${ifc##* }: not restarted (if it is a leftover: systemctl disable $u)"
			fi
			continue
		fi
		bad=$((bad + 1))
		_gd_key_add "$k"
		((${GD_STREAK[$k]:-0} == 0)) && gd_event "$k" detect "$why" "verdict $v, $act/$sub, NRestarts +$d"
		GD_STREAK[$k]=$((${GD_STREAK[$k]:-0} + 1))
		# a stall must persist (hysteresis); failed/looping units act at once
		[[ "$why" == stalled ]] && ((GD_STREAK[$k] < QZOP_GUARD_CONFIRM)) && continue
		_gd_gate "$k"
		g=$GD_G
		[[ "$g" == ok || "$g" == halfopen ]] || continue
		ifc=${BH[$id/ifaces]:-}
		ifc=${ifc%% *}
		gd_event "$k" act start "reset-failed + restart ($why)"
		if _gd_tunnel_restart "$u" "$ifc" && _gd_deadman_check "$k"; then
			GD_STREAK[$k]=0
			healed=$((healed + 1))
			_gd_success "$k" "$u active with a stable pid$([[ $why == stalled ]] && echo ", queue drains")"
		else
			_gd_failure "$k" "$g" "$u still $why after a restart"
		fi
	done
	_gd_check_pmtu
	((orphans)) && onote="; $orphans leftover unit(s) left alone (name collides with a running tunnel)"
	# the same count --status shows (bh_tally); it was measured before any
	# repair of this tick
	local tally
	bh_tally
	tally=$(bh_tally_text)
	if ((n == 0)); then
		gd_last tunnels - "no backhaul units"
	elif ((bad == 0)); then
		gd_last tunnels ok "$tally$onote"
	else
		gd_last tunnels "$([[ $healed == "$bad" ]] && echo healed || echo fail)" "$tally; $bad needed attention, $healed healed$onote"
	fi
}

# PMTU re-probe (every QZOP_GUARD_PMTU s): a tunnel's mtu changes only when
# the same target came out of 2 of the last 3 probes.
_gd_check_pmtu() {
	local last line u act new val k g
	r_gd_x pmtu at
	last=$REPLY
	((!GD_DRY && GD_NOW - ${last:-0} >= QZOP_GUARD_PMTU)) || return 0
	gd_x_set pmtu at "$GD_NOW"
	while IFS=$'\t' read -r u act new; do
		[[ "$u" == *.service ]] || continue
		k="pmtu:$u"
		val=keep
		[[ "$act" == lower || "$act" == raise ]] && val="$act:$new"
		[[ "$act" == skip ]] && val=skip
		GD_HIST[$k]=$(gd_hist_push "${GD_HIST[$k]:-}" "$val")
		_gd_key_add "$k"
		[[ "$val" == keep || "$val" == skip ]] && continue
		gd_event "$k" probe "$val" "last 3: ${GD_HIST[$k]}"
		gd_2of3 "${GD_HIST[$k]}" "$val" || continue
		_gd_gate "$k"
		g=$GD_G
		[[ "$g" == ok || "$g" == halfopen ]] || continue
		if _gd_txn "$k" "$g" backhaul --only "$u" --no-idle-check; then
			GD_HIST[$k]=""
		fi
	done < <( (
		_gd_subshell
		QZ_MOD_MODE=dry-run
		backhaul_plan --no-idle-check >/dev/null 2>&1 || true
		for line in "${BT_LIST[@]}"; do
			printf '%s\t%s\t%s\n' "${BH[$line/unit]:-}" "${BT_ACT[$line]:-}" "${BT_NEW[$line]:-}"
		done
	) 2>/dev/null)
	return 0
}

_gd_journal_cap() {
	local v
	v=$(sed -n 's/^SystemMaxUse=//p' "$GD_JOURNAL_CONF" 2>/dev/null | tail -n1)
	printf '%s\n' "${v:-50M}"
}

_gd_check_disk() {
	local pct st active g before after cap ok=1 freed
	pct=$(m_get disk/root_used_pct)
	r_gd_x disk.pressure active
	active=$REPLY
	st=$(gd_disk_state "$pct" "${active:-0}")
	case "$st" in
	act)
		_gd_key_add disk.pressure
		[[ -n "$active" ]] || gd_event disk.pressure detect "${pct}%" "root filesystem at ${pct}% (>= ${QZOP_GUARD_DISK_PCT}%)"
		gd_x_set disk.pressure active 1
		_gd_gate disk.pressure
		g=$GD_G
		if [[ "$g" == ok || "$g" == halfopen ]]; then
			cap=$(_gd_journal_cap)
			before=$(df -P / 2>/dev/null | awk 'NR == 2 { print $4 * 1024 }')
			gd_event disk.pressure act start "journald vacuum to $cap + force-rotate $GD_LR_CONF"
			if have journalctl; then
				run_to 60 journalctl --rotate >/dev/null 2>&1 || true
				run_to 120 journalctl --vacuum-size="$cap" >>"$(gd_runlog_file)" 2>&1 || ok=0
			fi
			if have logrotate && [[ -f "$GD_LR_CONF" ]]; then
				mkdir -p -- "${GD_LR_STATE%/*}"
				run_to 300 logrotate -f -s "$GD_LR_STATE" "$GD_LR_CONF" >>"$(gd_runlog_file)" 2>&1 || ok=0
			fi
			# btmp/syslog: only what is over its cap; forcing them would throw
			# away history without freeing anything
			if have logrotate && [[ -f "$DK_F_SYSLOG" ]]; then
				run_to 300 logrotate -s "$GD_LR_STATE.syslog" "$DK_F_SYSLOG" >>"$(gd_runlog_file)" 2>&1 || ok=0
			fi
			after=$(df -P / 2>/dev/null | awk 'NR == 2 { print $4 * 1024 }')
			freed=$((${after:-0} - ${before:-0}))
			pct=$(df -P / 2>/dev/null | awk 'NR == 2 { sub(/%/, "", $5); print $5 }')
			if ((ok)) && _gd_deadman_check disk.pressure && is_uint "$pct" && ((pct < QZOP_GUARD_DISK_PCT)); then
				_gd_success disk.pressure "freed $(human_bytes "$((freed > 0 ? freed : 0))"), root now ${pct}%"
			else
				# logs were not what filled the disk: back off, then freeze
				_gd_failure disk.pressure "$g" "root still ${pct}% after cleanup (freed $(human_bytes "$((freed > 0 ? freed : 0))")): not log-driven, needs an admin"
			fi
		fi
		if is_uint "$pct" && ((pct < QZOP_GUARD_DISK_PCT)); then
			gd_last disk healed "root ${pct}% after log cleanup"
		else
			gd_last disk fail "root ${pct:-?}% (>= ${QZOP_GUARD_DISK_PCT}%)"
		fi
		;;
	hold) gd_last disk drift "root ${pct}% (pressure band, clears below ${QZOP_GUARD_DISK_CLEAR}%)" ;;
	clear)
		gd_x_set disk.pressure active ""
		gd_event disk.pressure clear ok "root ${pct}%"
		gd_last disk ok "root ${pct}%"
		;;
	*) gd_last disk ok "root ${pct:-?}%" ;;
	esac
	# drift of what Phase 4 set up (journald cap, logrotate file)
	if [[ -f "$(dk_path "$DK_F_STATE")" ]]; then
		local why rc=0
		why=$(_gd_verify disk) || rc=$?
		if ((rc == 1)); then
			_gd_key_add disk
			((${GD_STREAK[disk]:-0} == 0)) && gd_event disk detect drift "$why"
			GD_STREAK[disk]=$((${GD_STREAK[disk]:-0} + 1))
			_gd_gate disk
			g=$GD_G
			if [[ "$g" == ok || "$g" == halfopen ]] && _gd_txn disk "$g" disk --no-swap --no-apt-clean; then
				GD_STREAK[disk]=0
			fi
		else
			GD_STREAK[disk]=0
		fi
	fi
	return 0
}

# ===========================================================================
# `qzop --guardian-tick`
# ===========================================================================
guardian_tick_usage() {
	cat <<EOF
qzop --guardian-tick [--dry-run] [--only kernel,dns,tunnels,disk]

One closed-loop pass of qzop-guardian (what qzop-guardian.timer runs).
  --dry-run   detect and log only; change nothing
  --only L    run only these checks (default: QZOP_GUARD_CHECKS=$QZOP_GUARD_CHECKS)
EOF
}

# Where a tick spends its time, for the run log: the measurement is 2 s by
# design, and a wall time far above the CPU time means the host kept it waiting
# (a busy CPU, a slow disk), not that qzop worked.
GD_LAPS="" GD_LAP_AT=0
gd_lap() { # NAME: the time since the previous call was spent on NAME
	local now=${EPOCHREALTIME/[.,]/}
	GD_LAPS+=" $1=$(((now - GD_LAP_AT) / 1000))"
	GD_LAP_AT=$now
}
r_gd_timing() { # -> REPLY
	local l
	local -a f=()
	r_line /proc/$$/stat
	l=${REPLY##*) }
	read -r -a f <<<"$l"
	# utime stime cutime cstime: this shell and every process it waited for
	printf -v REPLY 'tick timing: %d ms, %d ms of them on the CPU;%s' $(((GD_LAP_AT - GD_T0) / 1000)) \
		$(((f[11] + f[12] + f[13] + f[14]) * 1000 / QZ_CLK_TCK)) "$GD_LAPS"
}

guardian_tick_main() {
	local only=$QZOP_GUARD_CHECKS c
	GD_DRY=0
	while (($#)); do
		case "$1" in
		--dry-run) GD_DRY=1 ;;
		--only)
			shift
			[[ "${1:-}" =~ ^[a-z,]+$ ]] || die "--only needs a list like kernel,dns" 2
			only=$1
			;;
		-h | --help)
			guardian_tick_usage
			return 0
			;;
		*) die "--guardian-tick: unknown option $1" 2 ;;
		esac
		shift
	done
	require_root --guardian-tick
	GD_T0=${EPOCHREALTIME/[.,]/} # how long a tick takes goes into the JSON document
	GD_LAP_AT=$GD_T0 GD_LAPS=""
	qz_enable_file_log
	mkdir -p -- "$QZOP_GD_STATE_DIR" && chmod 0700 -- "$QZOP_GD_STATE_DIR"
	GD_NOW=$EPOCHSECONDS
	GD_TICK="$GD_NOW-$$"
	GD_LAST=() GD_DEADMAN=0
	if ! qz_lock_try; then
		log_info "guardian: another qzop run holds the lock (pid ${QZOP_LOCK_HOLDER:-?}): tick skipped"
		# keep the last real results (for --status and the journal de-dup)
		{
			printf 'tick\tbusy\t%s\tskipped: lock held by pid %s\n' "$GD_NOW" "${QZOP_LOCK_HOLDER:-?}"
			grep -v '^tick'$'\t' "$(gd_last_file)" 2>/dev/null || true
		} | qz_write_file "$(gd_last_file)" 0644
		return 0
	fi
	[[ ! -e "$QZOP_GD_STATE_DIR/deadman" ]] || rm -f -- "$QZOP_GD_STATE_DIR/deadman"
	gd_state_load
	# a --tune-dns killed mid-install (kill -9, power loss) can leave its
	# temporary policy-rc.d behind, which blocks every package's service
	# start: we hold the lock, so no install of ours is running right now
	if [[ -f "$DZ_POLICY_RC" ]] && grep -qxF "$DZ_POLICY_MARK" "$DZ_POLICY_RC" 2>/dev/null; then
		((GD_DRY)) || dz_policy_guard_cleanup
		gd_event dns.svc heal policy-rc.d "removed a stale $DZ_POLICY_RC left by an interrupted --tune-dns"
	fi
	GD_SSH0=$(gd_ssh_ports)
	gd_lap ssh
	if [[ ",$only," == *,kernel,* ]]; then
		_gd_kernel_fast
		((GD_DRY)) || kz_softnet_record
		((GD_DRY)) || kz_net_record
		((GD_DRY)) || nq_record
	fi
	gd_lap samples
	AUDIT_SILENT=1
	((GD_DRY)) || tm_guardian_begin
	audit_collect 2 >/dev/null 2>&1
	((GD_DRY)) || ti_save
	gd_lap measure
	((GD_DRY)) || tm_guardian_measured
	gd_lap records
	printf '\n=== tick %s (%(%Y-%m-%dT%H:%M:%S%z)T) ===\n' "$GD_TICK" -1 >>"$(gd_runlog_file)" 2>/dev/null || true
	for c in ${only//,/ }; do
		case "$c" in
		kernel) _gd_check_kernel ;;
		dns) _gd_check_dns ;;
		tunnels) _gd_check_tunnels ;;
		disk) _gd_check_disk ;;
		*) log_warn "guardian: unknown check '$c'" ;;
		esac
		gd_lap "$c"
	done
	# a detection-only pass leaves the guardian's memory (streaks, timers,
	# breakers) exactly as it was
	((GD_DRY)) || gd_state_save
	local s ck st det
	# The journal hears about a check only when its state changed since the
	# previous tick or is not healthy: an all-quiet tick every 3 minutes adds
	# nothing there (last.tsv, guardian.jsonl and --status keep the detail).
	local -A gd_prev=()
	local lastf
	lastf=$(gd_last_file)
	if [[ -r "$lastf" ]]; then
		while IFS=$'\t' read -r ck st _; do
			[[ -n "$ck" ]] && gd_prev[$ck]=$st
		done <"$lastf"
	fi
	{
		printf 'tick\t%s\t%s\tSSH ports: %s%s\n' "$( ((GD_DEADMAN)) && echo deadman || echo ok)" "$GD_NOW" \
			"${GD_SSH0:-none}" "$( ((GD_DRY)) && echo ' (dry-run)')"
		for s in "${GD_LAST[@]}"; do
			IFS=$'\t' read -r ck st det <<<"$s"
			printf '%s\t%s\t%s\t%s\n' "$ck" "$st" "$GD_NOW" "$det"
		done
	} | qz_write_file "$(gd_last_file)" 0644
	for s in "${GD_LAST[@]}"; do
		IFS=$'\t' read -r ck st _ <<<"$s"
		case "$st" in
		ok | -) [[ "${gd_prev[$ck]:-}" == "$st" ]] && continue ;;
		esac
		log_info "guardian: ${s//$'\t'/ | }"
	done
	gd_lap save
	((GD_DRY)) || tm_guardian_write
	gd_lap document
	r_gd_timing
	printf '%s\n' "$REPLY" >>"$(gd_runlog_file)" 2>/dev/null || true
	return 0
}

# `qzop --guardian-unfreeze KEY|all`
guardian_unfreeze_main() {
	local what=${1:-} k n=0
	[[ -n "$what" ]] || die "usage: qzop --guardian-unfreeze <key|all>  (keys: qzop --status)" 2
	require_root --guardian-unfreeze
	qz_lock_acquire
	GD_NOW=$(date +%s)
	GD_TICK="unfreeze-$$"
	gd_state_load
	for k in "${GD_KEYS[@]}"; do
		if [[ "$what" == all || "$what" == "$k" ]]; then
			if ((${GD_FROZEN[$k]:-0} > 0 || ${GD_FAILS[$k]:-0} > 0)) || [[ "$k" == global || -n "${GD_ACTS[$k]:-}" ]]; then
				# an admin's unfreeze also lifts the hourly rate limit: one try now
				GD_FROZEN[$k]=0 GD_FAILS[$k]=0 GD_NEXT[$k]=0 GD_REASON[$k]="" GD_ACTS[$k]=""
				gd_x_set "$k" skip ""
				[[ "$k" == global ]] && gd_x_set global deadman ""
				gd_event "$k" breaker unfrozen "by an admin"
				n=$((n + 1))
			fi
		fi
	done
	gd_state_save
	log_ok "guardian: $n resource(s) unfrozen"
}

# Frozen/backing-off resources: "key<TAB>until<TAB>reason" (for --status)
gd_frozen_list() {
	local k now
	now=$(date +%s)
	for k in "${GD_KEYS[@]}"; do
		if ((${GD_FROZEN[$k]:-0} > now)); then
			printf '%s\tfrozen until %s\t%s\n' "$k" "$(date -d "@${GD_FROZEN[$k]}" '+%F %H:%M' 2>/dev/null || echo "${GD_FROZEN[$k]}")" "${GD_REASON[$k]:-}"
		elif ((${GD_FROZEN[$k]:-0} > 0)); then
			printf '%s\thalf-open\t%s\n' "$k" "${GD_REASON[$k]:-}"
		elif ((${GD_NEXT[$k]:-0} > now)); then
			printf '%s\tbackoff until %s\t%s failure(s)\n' "$k" "$(date -d "@${GD_NEXT[$k]}" '+%H:%M' 2>/dev/null || echo "${GD_NEXT[$k]}")" "${GD_FAILS[$k]}"
		fi
	done
	[[ -n "$(gd_x_get global deadman)" ]] && printf 'global\tfrozen\tSSH dead-man switch tripped: qzop --guardian-unfreeze all\n'
	return 0
}

# ===========================================================================
# `qzop --guardian`: install / verify / remove the timers (module contract)
# ===========================================================================
GD_REMOVE=0 GD_INTERVAL=$QZOP_GUARD_INTERVAL
declare -gA GD_FILE=()
declare -ga GD_FILE_ORDER=() GD_ACTIONS_L=() GD_NOTES=()

guardian_usage() {
	cat <<EOF
qzop --guardian [--dry-run | --verify] [--yes] [--interval MIN] [--remove]

Installs qzop-guardian.timer (a closed-loop pass every MIN minutes, default
$QZOP_GUARD_INTERVAL) and qzop-logrotate.timer (hourly, /etc/logrotate.d/qzop only).
  --interval MIN   2..10 minutes between ticks
  --remove         stop, disable and delete both timers (state/logs are kept)
Related:
  qzop --guardian-tick [--dry-run] [--only kernel,dns,tunnels,disk]
  qzop --guardian-unfreeze <key|all>
  qzop --status    (guardian state, recent actions, frozen resources)
Tunables (/etc/qzop/qzop.conf): QZOP_GUARD_RATE=$QZOP_GUARD_RATE QZOP_GUARD_BREAKER=$QZOP_GUARD_BREAKER
  QZOP_GUARD_BACKOFF=$QZOP_GUARD_BACKOFF QZOP_GUARD_FREEZE=$QZOP_GUARD_FREEZE QZOP_GUARD_DISK_PCT=$QZOP_GUARD_DISK_PCT
  QZOP_GUARD_DNS_BENCH=$QZOP_GUARD_DNS_BENCH QZOP_GUARD_DNS_VERIFY=$QZOP_GUARD_DNS_VERIFY QZOP_GUARD_PMTU=$QZOP_GUARD_PMTU QZOP_GUARD_CHECKS=$QZOP_GUARD_CHECKS
EOF
}

_gd_args() {
	while (($#)); do
		case "$1" in
		--interval)
			shift
			{ is_uint "${1:-}" && (($1 >= 2 && $1 <= 10)); } || die "--interval needs 2..10 (minutes)" 2
			GD_INTERVAL=$1
			;;
		--remove) GD_REMOVE=1 ;;
		-h | --help)
			guardian_usage
			exit 0
			;;
		*) die "--guardian: unknown option $1 (see qzop --guardian --help)" 2 ;;
		esac
		shift
	done
	return 0
}

_gd_render_units() {
	local bin lr
	bin=$(qz_bin)
	lr=$(command -v logrotate 2>/dev/null || echo /usr/sbin/logrotate)
	GD_FILE=() GD_FILE_ORDER=()
	GD_FILE[$GD_UNIT_DIR/$GD_SVC]="# Generated by qzop $QZOP_VERSION (Phase 5). Undo: qzop --rollback / qzop --guardian --remove
[Unit]
Description=qzop-guardian closed-loop self-healing pass (kernel, DNS, tunnels, disk)
Documentation=https://github.com/alipersianmizban-cloud/qzop
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$bin --guardian-tick
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
TimeoutStartSec=900
# remediation restarts units and writes /etc: no sandboxing here on purpose"
	GD_FILE[$GD_UNIT_DIR/$GD_TIMER]="# Generated by qzop $QZOP_VERSION (Phase 5)
[Unit]
Description=qzop-guardian every $GD_INTERVAL minutes

[Timer]
OnBootSec=3min
OnUnitInactiveSec=${GD_INTERVAL}min
AccuracySec=20s
RandomizedDelaySec=15s

[Install]
WantedBy=timers.target"
	GD_FILE[$GD_UNIT_DIR/$GD_LR_SVC]="# Generated by qzop $QZOP_VERSION (Phase 5): qzop's own logrotate files only
[Unit]
Description=qzop hourly logrotate (/etc/logrotate.d/qzop)
ConditionPathExists=|$GD_LR_CONF
ConditionPathExists=|$DK_F_SYSLOG

[Service]
Type=oneshot
ExecStartPre=/bin/mkdir -p ${GD_LR_STATE%/*}
ExecStart=/bin/sh -c 'r=0; [ ! -f $GD_LR_CONF ] || $lr -s $GD_LR_STATE $GD_LR_CONF || r=1; [ ! -f $DK_F_SYSLOG ] || $lr -s $GD_LR_STATE.syslog $DK_F_SYSLOG || r=1; exit \$\$r'
Nice=19
IOSchedulingClass=idle"
	GD_FILE[$GD_UNIT_DIR/$GD_LR_TIMER]="# Generated by qzop $QZOP_VERSION (Phase 5)
[Unit]
Description=qzop hourly logrotate (maxsize is honoured within the hour)

[Timer]
OnCalendar=hourly
RandomizedDelaySec=300
Persistent=true

[Install]
WantedBy=timers.target"
	GD_FILE_ORDER=("$GD_UNIT_DIR/$GD_SVC" "$GD_UNIT_DIR/$GD_TIMER" "$GD_UNIT_DIR/$GD_LR_SVC" "$GD_UNIT_DIR/$GD_LR_TIMER")
}

# rc 0 when FILE on disk says something else than TEXT. Comments do not count:
# the first line names the version that wrote it, and a new version alone is no
# reason to touch a unit.
_gd_unit_differs() { # FILE TEXT
	[[ -f "$1" ]] || return 0
	[[ "$(grep -v '^[[:space:]]*\(#\|$\)' "$1" || true)" != "$(grep -v '^[[:space:]]*\(#\|$\)' <<<"$2" || true)" ]]
}

guardian_backup_roots() {
	local f
	for f in "$GD_UNIT_DIR/$GD_SVC" "$GD_UNIT_DIR/$GD_TIMER" "$GD_UNIT_DIR/$GD_LR_SVC" "$GD_UNIT_DIR/$GD_LR_TIMER"; do
		printf 'auto\t%s\t-\n' "$f"
	done
	printf 'unit\t%s\t-\n' "$GD_TIMER" "$GD_LR_TIMER"
}

guardian_plan() {
	_gd_args "$@"
	GD_ACTIONS_L=() GD_NOTES=()
	printf '\n%s%s qzop %s - Phase 5 qzop-guardian (%s)%s\n' "$C_BOLD" "${QZ_HR:-==}" "$QZOP_VERSION" "$QZ_MOD_MODE" "$C_RESET"
	if ! has_systemd; then
		printf '  systemd is not running here: the guardian needs systemd timers.\n'
		printf '  %sRun "qzop --guardian-tick" from cron instead if you want it.%s\n' "$C_DIM" "$C_RESET"
		return 10
	fi
	# converge keeps the interval somebody chose with --interval
	if ((QZ_CONVERGE)); then
		local iv
		iv=$(sed -n 's/^OnUnitInactiveSec=\([0-9]*\)min$/\1/p' "$(gd_path "$GD_UNIT_DIR/$GD_TIMER")" 2>/dev/null | tail -n1)
		if is_uint "$iv" && ((iv >= 2 && iv <= 10)); then GD_INTERVAL=$iv; fi
	fi
	_gd_render_units
	local f t
	if ((GD_REMOVE)); then
		for t in "$GD_TIMER" "$GD_LR_TIMER"; do
			if qz_svc_active "$t" || qz_svc_enabled "$t"; then GD_ACTIONS_L+=("stop + disable $t"); fi
		done
		for f in "${GD_FILE_ORDER[@]}"; do
			[[ -e "$(gd_path "$f")" ]] && GD_ACTIONS_L+=("remove $f")
		done
	else
		for f in "${GD_FILE_ORDER[@]}"; do
			if _gd_unit_differs "$(gd_path "$f")" "${GD_FILE[$f]}"; then
				GD_ACTIONS_L+=("write $f")
			fi
		done
		for t in "$GD_TIMER" "$GD_LR_TIMER"; do
			{ qz_svc_enabled "$t" && qz_svc_active "$t"; } || GD_ACTIONS_L+=("enable --now $t")
		done
		have logrotate || GD_NOTES+=("logrotate is not installed: $GD_LR_TIMER will do nothing (qzop --tune-disk installs it)")
		[[ -f "$GD_LR_CONF" ]] || GD_NOTES+=("$GD_LR_CONF does not exist yet: run qzop --tune-disk (the hourly timer waits for it)")
		[[ -f "$(kz_path "$KZ_F_SYSCTL")" ]] || GD_NOTES+=("kernel: not tuned by qzop yet, the guardian leaves it alone (qzop --tune-kernel)")
		[[ -f "$(dz_path "$DZ_F_CONF")" ]] || GD_NOTES+=("dns: no qzop DNS cache yet, the guardian leaves DNS alone (qzop --tune-dns)")
	fi
	printf '  interval        every %s min (+ hourly qzop logrotate)\n' "$GD_INTERVAL"
	printf '  guards          %s actions/h per resource, backoff %ss x2 (max %ss), breaker after %s failures (frozen %ss, then one trial)\n' \
		"$QZOP_GUARD_RATE" "$QZOP_GUARD_BACKOFF" "$QZOP_GUARD_BACKOFF_MAX" "$QZOP_GUARD_BREAKER" "$QZOP_GUARD_FREEZE"
	printf '  SSH dead-man    ports now: %s\n' "$(gd_ssh_ports | sed 's/^$/none found (switch idle)/')"
	printf '  audit trail     %s\n' "$(gd_log_file)"
	printf '\n  %sActions%s\n' "$C_BOLD" "$C_RESET"
	if ((${#GD_ACTIONS_L[@]})); then
		for t in "${GD_ACTIONS_L[@]}"; do printf '  %s~%s %s\n' "$C_YELLOW" "$C_RESET" "$t"; done
	else
		printf '  %s= nothing: the guardian is installed and running%s\n' "$C_DIM" "$C_RESET"
	fi
	for t in "${GD_NOTES[@]}"; do printf '  %s! %s%s\n' "$C_DIM" "$t" "$C_RESET"; done
	((${#GD_ACTIONS_L[@]})) && return 0
	return 10
}

guardian_apply() {
	local f t
	if ((GD_REMOVE)); then
		for t in "$GD_TIMER" "$GD_LR_TIMER"; do
			run_to 60 systemctl disable --now "$t" >/dev/null 2>&1 || true
		done
		for f in "${GD_FILE_ORDER[@]}"; do rm -f -- "$(gd_path "$f")"; done
		tm_guardian_forget
		run_to 60 systemctl daemon-reload || true
		log_ok "qzop-guardian removed (state and audit trail kept in $QZOP_GD_STATE_DIR, $(gd_log_file))"
		log_info "qzop --update installs it again, unless $QZOP_CONFIG says QZOP_CONVERGE_SKIP=guardian"
		return 0
	fi
	for f in "${GD_FILE_ORDER[@]}"; do
		_gd_unit_differs "$(gd_path "$f")" "${GD_FILE[$f]}" || continue
		printf '%s\n' "${GD_FILE[$f]}" | qz_write_file "$(gd_path "$f")" 0644 || return 1
	done
	if have systemd-analyze && ! run_to 30 systemd-analyze verify "$(gd_path "$GD_UNIT_DIR/$GD_TIMER")" >/dev/null 2>&1; then
		log_warn "systemd-analyze verify reported issues for $GD_TIMER (continuing; verify checks the live timer)"
	fi
	run_to 60 systemctl daemon-reload || return 1
	for t in "$GD_TIMER" "$GD_LR_TIMER"; do
		run_to 60 systemctl enable --now "$t" >/dev/null 2>&1 || {
			log_error "could not enable $t"
			return 1
		}
	done
	mkdir -p -- "$QZOP_GD_STATE_DIR" && chmod 0700 -- "$QZOP_GD_STATE_DIR"
	GD_NOW=$(date +%s) GD_TICK="install-$$"
	gd_event guardian install ok "every ${GD_INTERVAL} min; checks $QZOP_GUARD_CHECKS"
	log_ok "qzop-guardian enabled: every $GD_INTERVAL min ($GD_TIMER), hourly qzop logrotate ($GD_LR_TIMER)"
	return 0
}

_gd_vrow() { # CHECK VALUE STATUS [detail]
	local c=$C_GREEN
	case "$3" in
	FAIL) c=$C_RED GD_V_FAIL=$((GD_V_FAIL + 1)) ;;
	WARN) c=$C_YELLOW ;;
	SKIP | INFO) c=$C_DIM ;;
	esac
	printf '  %-28s %-34s %s%-4s%s %s\n' "${1:0:28}" "${2:0:34}" "$c" "$3" "$C_RESET" "${4:-}"
}
GD_V_FAIL=0

guardian_verify() {
	[[ "$QZ_MOD_MODE" == verify ]] && _gd_args "$@"
	GD_V_FAIL=0
	printf '\n%s%s qzop %s - Phase 5 guardian verify%s\n' "$C_BOLD" "${QZ_HR:-==}" "$QZOP_VERSION" "$C_RESET"
	if ! has_systemd; then
		_gd_vrow "systemd" "not running" SKIP
		return 0
	fi
	_gd_render_units
	local f t nx
	if ((GD_REMOVE)); then
		for t in "$GD_TIMER" "$GD_LR_TIMER"; do
			if qz_svc_active "$t" || qz_svc_enabled "$t"; then _gd_vrow "$t" "still active/enabled" FAIL; else _gd_vrow "$t" "removed" OK; fi
		done
		((GD_V_FAIL == 0))
		return
	fi
	if [[ ! -f "$(gd_path "$GD_UNIT_DIR/$GD_TIMER")" ]]; then
		log_info "qzop-guardian is not installed (qzop --guardian --dry-run)"
		return 2
	fi
	for f in "${GD_FILE_ORDER[@]}"; do
		if [[ -f "$(gd_path "$f")" ]]; then _gd_vrow "${f##*/}" "present" OK; else _gd_vrow "${f##*/}" "missing" FAIL; fi
	done
	for t in "$GD_TIMER" "$GD_LR_TIMER"; do
		if qz_svc_active "$t" && qz_svc_enabled "$t"; then
			nx=$(run_to 5 systemctl show -p NextElapseUSecRealtime --value "$t" 2>/dev/null || true)
			_gd_vrow "$t" "active, enabled${nx:+, next ${nx}}" OK
		else
			_gd_vrow "$t" "$(qz_svc_active "$t" && echo active || echo inactive), $(qz_svc_enabled "$t" && echo enabled || echo disabled)" FAIL
		fi
	done
	if [[ -f "$GD_LR_CONF" ]] && have logrotate; then
		if run_to 60 logrotate -d -s "$(mktemp -u)" "$GD_LR_CONF" >/dev/null 2>&1; then
			_gd_vrow "logrotate $GD_LR_CONF" "valid (logrotate -d)" OK
		else
			_gd_vrow "logrotate $GD_LR_CONF" "logrotate -d failed" FAIL
		fi
	fi
	# the live loop works: one detection-only pass end to end
	local rc=0 out lf=$QZOP_GD_STATE_DIR/last-dry.tsv
	rm -f -- "$lf"
	out=$( (guardian_tick_main --dry-run) 2>&1) || rc=$?
	if ((rc == 0)) && [[ -s "$lf" ]]; then
		_gd_vrow "dry tick (detection only)" "$(awk -F'\t' '$1 != "tick" { printf "%s:%s ", $1, $2 }' "$lf")" OK
	else
		_gd_vrow "dry tick (detection only)" "rc $rc" FAIL "$(tail -n1 <<<"$out")"
	fi
	_gd_vrow "SSH dead-man ports" "$(gd_ssh_ports | sed 's/^$/none (idle)/')" INFO
	printf '\n'
	if ((GD_V_FAIL)); then
		log_error "guardian verify: $GD_V_FAIL check(s) failed"
		return 1
	fi
	log_ok "guardian verify: timers active, a detection pass ran end to end"
	return 0
}

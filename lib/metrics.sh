#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2034  # globals defined here are consumed by other modules
#
# qzop :: lib/metrics.sh
# ---------------------------------------------------------------------------
# Read-only measurement primitives shared by the profiler (--audit) and the
# live view (--status). Everything here reads /proc and /sys directly:
#
#   * no external tools needed for the core numbers (works on minimal LXC)
#   * one *measurement window* (default 2 s) samples, at the same instant:
#       - /proc/stat           -> CPU us/sy/wa/hi/si/st percentages
#       - /proc/net/dev        -> per-interface byte/packet/drop deltas
#       - /proc/<pid>/stat,io  -> per-process CPU % and socket/TUN I/O rate
#       - /proc/net/snmp       -> TCP retransmission rate in the window
#       - /proc/net/netstat    -> accept-queue overflows in the window
#       - /proc/softirqs       -> NET_RX distribution across CPUs
#     Window deltas describe *now*, unlike since-boot counters.
#
# Nothing in this file writes anywhere.
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_METRICS_LOADED:-}" ]] && return 0
_QZOP_METRICS_LOADED=1

QZ_CLK_TCK=$(getconf CLK_TCK 2>/dev/null || echo 100)
is_uint "$QZ_CLK_TCK" || QZ_CLK_TCK=100

# ---------------------------------------------------------------------------
# CPU topology
# ---------------------------------------------------------------------------
mx_cpu_count() {
	local n=""
	if have nproc; then n=$(nproc 2>/dev/null || true); fi
	if ! is_uint "$n" || ((n < 1)); then
		n=$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 1)
	fi
	is_uint "$n" && ((n >= 1)) || n=1
	printf '%s\n' "$n"
}

# Effective CPU quota from cgroups (LXC/containers): prints a float such as
# "1.50", or nothing when unlimited / unknown.
mx_cpu_quota() {
	local quota="" period="" line=""
	if [[ -r /sys/fs/cgroup/cpu.max ]]; then
		r_line /sys/fs/cgroup/cpu.max
		line=$REPLY
		quota=${line%% *}
		period=${line##* }
	elif [[ -r /sys/fs/cgroup/cpu/cpu.cfs_quota_us ]]; then
		r_line /sys/fs/cgroup/cpu/cpu.cfs_quota_us
		quota=$REPLY
		r_line /sys/fs/cgroup/cpu/cpu.cfs_period_us
		period=$REPLY
	fi
	if is_uint "$quota" && is_uint "$period" && ((period > 0 && quota > 0)); then
		fcalc 2 "$quota" / "$period"
	fi
	return 0
}

mx_uptime() {
	r_uptime
	printf '%s\n' "$REPLY"
}
r_uptime() { read -r REPLY _ </proc/uptime; }

# ---------------------------------------------------------------------------
# Process helpers
# ---------------------------------------------------------------------------
# Space-joined command line of a pid ("" when gone / kernel thread).
mx_pid_cmdline() {
	local pid=$1 out=""
	[[ -r "/proc/$pid/cmdline" ]] || return 1
	out=$(tr '\0' ' ' 2>/dev/null <"/proc/$pid/cmdline" || true)
	printf '%s\n' "${out% }"
}

mx_pid_comm() { read_first_line "/proc/$1/comm" 2>/dev/null || true; }

# Basename of argv[0] (falls back to comm, which is truncated to 15 chars).
mx_pid_name() {
	local pid=$1 argv0=""
	if [[ -r "/proc/$pid/cmdline" ]]; then
		IFS= read -r -d '' argv0 2>/dev/null <"/proc/$pid/cmdline" || true
	fi
	if [[ -n "$argv0" ]]; then
		printf '%s\n' "${argv0##*/}"
	else
		mx_pid_comm "$pid"
	fi
}

# utime+stime in clock ticks (whole thread group).
mx_pid_ticks() {
	r_ticks "$1"
	echo "$REPLY"
}
r_ticks() { # PID -> REPLY
	local stat
	local -a f=()
	r_line "/proc/$1/stat"
	stat=$REPLY REPLY=0
	[[ -n "$stat" ]] || return 0
	# Field 2 (comm) may contain spaces: drop everything up to the last ')'.
	# The rest starts at field 3 (state); utime=field 14 -> index 11, stime -> 12.
	read -r -a f <<<"${stat##*) }"
	REPLY=$((${f[11]:-0} + ${f[12]:-0}))
}

# rchar+wchar: every read()/write() including sockets and /dev/net/tun.
mx_pid_io() {
	r_io "$1"
	echo "$REPLY"
}
r_io() { # PID -> REPLY
	local k v
	REPLY=0
	[[ -r "/proc/$1/io" ]] || return 0
	while read -r k v; do
		case "$k" in rchar: | wchar:) REPLY=$((REPLY + v)) ;; esac
	done 2>/dev/null <"/proc/$1/io" || true
}

mx_pid_rss_kb() {
	r_rss "$1"
	echo "$REPLY"
}
r_rss() { # PID -> REPLY
	local k v _
	REPLY=0
	while read -r k v _; do
		[[ "$k" == "VmRSS:" ]] && REPLY=$v && break
	done 2>/dev/null <"/proc/$1/status" || true
}

# "open_fds soft_limit"
mx_pid_fd_usage() {
	local open=0 limit="" line
	# since Linux 6.2 the size of the directory is the number of descriptors;
	# counting tens of thousands of entries takes a while
	open=$(stat -c %s "/proc/$1/fd" 2>/dev/null || echo 0)
	((open > 0)) || open=$(find "/proc/$1/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)
	while IFS= read -r line; do
		[[ "$line" == "Max open files"* ]] || continue
		read -r _ _ _ limit _ <<<"$line"
		break
	done 2>/dev/null <"/proc/$1/limits" || true
	printf '%s %s\n' "$open" "${limit:-unknown}"
}

# TUN/TAP interfaces owned by a pid (from /proc/<pid>/fdinfo "iff:" lines).
# This maps a tunnel process to its exact kernel interface, no guessing.
mx_pid_tun_ifaces() {
	local pid=$1 fd line
	local -a out=()
	local -A seen=()
	[[ -d "/proc/$pid/fd" ]] || return 0
	# one find for all fds: a busy tunnel holds thousands of sockets, and a
	# readlink per fd would fork thousands of processes per audit/tick.
	# A multi-queue TUN is open once per queue: each name is listed once.
	while IFS= read -r fd; do
		[[ "$fd" =~ ^[0-9]+$ ]] || continue
		while IFS= read -r line; do
			if [[ "$line" =~ ^iff:[[:space:]]*(.+)$ && -z "${seen[${BASH_REMATCH[1]}]:-}" ]]; then
				seen[${BASH_REMATCH[1]}]=1
				out+=("${BASH_REMATCH[1]}")
			fi
		done 2>/dev/null <"/proc/$pid/fdinfo/$fd" || true
	done < <(find "/proc/$pid/fd" -mindepth 1 -maxdepth 1 -lname /dev/net/tun -printf '%f\n' 2>/dev/null || true)
	((${#out[@]})) && printf '%s\n' "${out[@]}"
	return 0
}

# systemd unit owning a pid (from its cgroup path), or empty.
mx_pid_unit() {
	local pid=$1 line unit=""
	while IFS= read -r line; do
		if [[ "$line" =~ /([^/]+\.service)(/|$) ]]; then
			unit=${BASH_REMATCH[1]}
		fi
	done 2>/dev/null <"/proc/$pid/cgroup" || true
	printf '%s\n' "$unit"
}

# Single pass over /proc building PROC_NAME[pid] = argv0 basename (or comm for
# kernel threads). Uses only builtins (no fork per process), so it stays cheap
# even on hosts with thousands of tasks.
declare -ga PROC_NAME=() # indexed by pid, so its keys come out sorted
mx_proc_scan() {
	local d pid argv0 comm
	PROC_NAME=()
	for d in /proc/[0-9]*; do
		pid=${d#/proc/}
		argv0=""
		{ IFS= read -r -d '' argv0 <"$d/cmdline"; } 2>/dev/null || true
		if [[ -n "$argv0" ]]; then
			PROC_NAME[pid]=${argv0##*/}
		else
			comm=""
			{ IFS= read -r comm <"$d/comm"; } 2>/dev/null || true
			[[ -n "$comm" ]] && PROC_NAME[pid]=$comm
		fi
	done
	return 0
}

# mx_find_pids 'ERE' -> pids (sorted) whose name matches. Requires mx_proc_scan.
mx_find_pids() {
	local re=$1 pid
	((${#PROC_NAME[@]})) || mx_proc_scan
	for pid in "${!PROC_NAME[@]}"; do
		[[ "${PROC_NAME[$pid]}" =~ $re ]] && printf '%s\n' "$pid"
	done
	return 0
}

# ---------------------------------------------------------------------------
# /proc/net helpers
# ---------------------------------------------------------------------------
# mx_snmp_get /proc/net/snmp Tcp RetransSegs
mx_snmp_get() {
	r_snmp "$@"
	echo "$REPLY"
}
r_snmp() { # FILE PROTO FIELD -> REPLY
	local i
	local -a h=() v=()
	REPLY=0
	{
		while read -r -a h; do
			read -r -a v || break # the line of names, then the line of values
			[[ "${h[0]}" == "$2:" ]] || continue
			for i in "${!h[@]}"; do [[ "${h[i]}" == "$3" ]] && REPLY=${v[i]:-0} && break; done
			break
		done <"$1"
	} 2>/dev/null || true
}

# /proc/net/softnet_stat summed over CPUs: "dropped time_squeeze".
#   dropped      = packets lost because the per-CPU backlog (netdev_max_backlog) was full
#   time_squeeze = NAPI ran out of budget (netdev_budget / budget_usecs) with work left
mx_softnet_snapshot() {
	r_softnet
	echo "$REPLY"
}
r_softnet() { # -> REPLY
	local drop=0 squeeze=0
	local -a f
	while read -r -a f; do
		drop=$((drop + 16#${f[1]:-0}))
		squeeze=$((squeeze + 16#${f[2]:-0}))
	done 2>/dev/null </proc/net/softnet_stat || true
	REPLY="$drop $squeeze"
}

# ---------------------------------------------------------------------------
# Measurement window
# ---------------------------------------------------------------------------
# mx_window_sample SECONDS [pid ...]
# Populates the W_* globals below. Pids may be any process or kernel thread.
declare -gA W_RX_BPS=() W_TX_BPS=() W_RX_PPS=() W_TX_PPS=() W_RX_DROP=() W_TX_DROP=() W_RX_ERR=() W_TX_ERR=()
declare -gA W_PID_CPU=() W_PID_IO_BPS=()
MX_WINDOW_HOOK="" # called with 0 / 1 right after the window opened / closed
MX_WINDOW_WORK="" # runs inside the window: its time is not added to the wait
declare -gA MX_T0=() MX_IO0=() MX_UP0=() # pid -> CPU ticks, bytes, uptime where it was first read
W_ELAPSED=0
W_CPU_US=0 W_CPU_SY=0 W_CPU_WA=0 W_CPU_HI=0 W_CPU_SI=0 W_CPU_ST=0 W_CPU_ID=0 W_CPU_SELF=0
W_TCP_OUTSEGS=0 W_TCP_RETRANS=0 W_TCP_RETRANS_PCT=0
W_LISTEN_OVF=0 W_LISTEN_DROPS=0
W_NETRX_TOTAL=0 W_NETRX_MAXSHARE=0 W_NETRX_MAXCPU=""
W_SOFTNET_DROP=0 W_SOFTNET_SQUEEZE=0

# One more process to measure, found by MX_WINDOW_WORK while the window is open.
mx_window_add() { # PID...
	local pid up
	r_uptime
	up=$REPLY
	for pid; do
		[[ -z "${MX_T0[$pid]:-}" ]] || continue
		r_ticks "$pid"
		MX_T0[$pid]=$REPLY
		r_io "$pid"
		MX_IO0[$pid]=$REPLY
		MX_UP0[$pid]=$up
	done
}
# CPU ticks of this shell and of its finished children -> REPLY "USER SYSTEM"
_mx_own_ticks() {
	local l
	local -a f=()
	REPLY="0 0"
	{ IFS= read -r l <"/proc/$BASHPID/stat"; } 2>/dev/null || return 0
	read -r -a f <<<"${l##*) }"
	REPLY="$((${f[11]:-0} + ${f[13]:-0})) $((${f[12]:-0} + ${f[14]:-0}))"
}
# One reading of every counter the window compares, as text; nothing is parsed
# before the window has closed. The commands come first and the files last: a
# command hands its numbers over when it ends, the files are read with builtins
# within a millisecond or two, and the clock is read right beside them. So one
# length is true for all of them, however long a process takes to get a CPU
# (until v2.3.0 the first files were read up to 0.3 s before the last ones).
MX_FILES="stat softirqs net/softnet_stat net/snmp net/netstat net/dev"
: "${QZOP_MX_PROC:=/proc}" # tests only
MX_WINDOW_TC=0 # 1 = the queue counters (tc), too: lib/telemetry.sh
declare -ga MX_RAW=("" "") MX_TC=("" "") MX_UP=(0 0) MX_OWN=("" "")
mx_raw() { # 0 = opens, 1 = closes
	local n=$1 f t all=""
	local -a l=()
	MX_TC[n]=""
	if ((MX_WINDOW_TC)); then
		MX_TC[n]=$(_timed 3 tc -s qdisc show 2>/dev/null || true)
		[[ "${MX_TC[n]}" != *'!cut'* ]] || _cut tc
	fi
	! declare -F nq_read >/dev/null || nq_read "$n"
	r_uptime
	MX_UP[n]=$REPLY
	for f in $MX_FILES; do
		l=()
		{ mapfile l <"$QZOP_MX_PROC/$f"; } 2>/dev/null || true
		printf -v t '%s' "${l[@]}"
		[[ "$f" != stat || -z "${NQ_DEV:-}" ]] || NQ_STAT[n]=$t
		all+="@${f##*/} $n"$'\n'"$t"
	done
	MX_RAW[n]=$all
	_mx_own_ticks
	MX_OWN[n]=$REPLY
}

# mx_window_calc SECONDS "OWN USER SYS TICKS" "OWN ..." < both readings ->
#   cpu USER SYSTEM IOWAIT IRQ SOFTIRQ STEAL IDLE SELF   % of all CPUs together
#   if NAME RX_BPS RX_PPS RX_ERR RX_DROP TX_BPS TX_PPS TX_ERR TX_DROP
#   tcp SEGS_OUT RETRANS RETRANS_PCT LISTEN_OVERFLOWS LISTEN_DROPS
#   netrx SOFTIRQS BUSIEST_SHARE_PCT cpuN|-
#   softnet DROPPED SQUEEZED                             summed over the CPUs
# softnet: packets lost because the backlog of a CPU (netdev_max_backlog) was
# full; how often NAPI ran out of budget with work left.
# What qzop itself used in the window counts as idle: the numbers describe the
# server, not the measurement. SELF is that part, so IDLE - SELF is what
# /proc/stat's own per-CPU lines show on average.
mx_window_calc() {
	awk -v win="$1" -v o0="${2:-0 0}" -v o1="${3:-0 0}" '
	function hex(s,   i, v) {
		v = 0; s = tolower(s)
		for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1
		return v
	}
	function d(k) { return V[1, k] - V[0, k] }
	BEGIN { if (win + 0 <= 0) win = 1 }
	/^@/ { sec = substr($1, 2); s = $2 + 0; last = ""; next }
	sec == "stat" { if ($1 == "cpu") for (i = 2; i <= 9; i++) C[s, i] = $i; next }
	sec == "softirqs" { if ($1 == "NET_RX:") for (i = 2; i <= NF; i++) { R[s, i] = $i; nr = NF }; next }
	sec == "softnet_stat" { V[s, "drop"] += hex($2); V[s, "squeeze"] += hex($3); next }
	sec == "snmp" || sec == "netstat" {
		if ($1 != last) { last = $1; split("", H); for (i = 2; i <= NF; i++) H[i] = $i; next }
		for (i = 2; i <= NF; i++) V[s, $1 H[i]] = $i
		last = ""; next
	}
	sec == "dev" && (p = index($0, ":")) {
		k = substr($0, 1, p - 1); sub(/^[ \t]+/, "", k)
		split(substr($0, p + 1), f, " ")
		if (s == 1 && (0, k) in N) name[++nn] = k
		N[s, k] = 1
		for (i = 1; i <= 12; i++) D[s, k, i] = f[i]
	}
	END {
		split(o0, p0, " "); split(o1, p1, " ")
		u = p1[1] - p0[1]; y = p1[2] - p0[2]
		if (u > C[1, 2] - C[0, 2]) u = C[1, 2] - C[0, 2]
		if (y > C[1, 4] - C[0, 4]) y = C[1, 4] - C[0, 4]
		if (u > 0) { C[1, 2] -= u; C[1, 5] += u; own += u }
		if (y > 0) { C[1, 4] -= y; C[1, 5] += y; own += y }
		for (i = 2; i <= 9; i++) { c[i] = C[1, i] - C[0, i]; if (c[i] < 0) c[i] = 0; t += c[i] }
		if (t <= 0) t = 1
		printf "cpu %.1f %.1f %.1f %.1f %.1f %.1f %.1f %.1f\n",
			(c[2] + c[3]) * 100 / t, c[4] * 100 / t, c[6] * 100 / t,
			c[7] * 100 / t, c[8] * 100 / t, c[9] * 100 / t, c[5] * 100 / t, own * 100 / t
		for (i = 1; i <= nn; i++) {
			k = name[i]
			for (j = 1; j <= 12; j++) x[j] = D[1, k, j] - D[0, k, j]
			printf "if %s %.0f %.0f %.0f %.0f %.0f %.0f %.0f %.0f\n", k, x[1] / win, x[2] / win, x[3], x[4], x[9] / win, x[10] / win, x[11], x[12]
		}
		o = d("Tcp:OutSegs"); r = d("Tcp:RetransSegs")
		printf "tcp %.0f %.0f %.1f %.0f %.0f\n", o, r, (o > 0 ? r * 100 / o : 0), d("TcpExt:ListenOverflows"), d("TcpExt:ListenDrops")
		max = 0; m = -1; t = 0
		for (i = 2; i <= nr; i++) { x[1] = R[1, i] - R[0, i]; if (x[1] < 0) x[1] = 0; t += x[1]; if (x[1] > max) { max = x[1]; m = i - 2 } }
		printf "netrx %.0f %.1f %s\n", t, (t > 0 ? max * 100 / t : 0), (m >= 0 ? "cpu" m : "-")
		printf "softnet %.0f %.0f\n", d("drop"), d("squeeze")
	}'
}

mx_window_sample() {
	local secs=${1:-2}
	shift || true
	local pid k name rb rp re rd tb tp te td left

	# per RX queue of a vmxnet3 uplink (lib/nicq.sh)
	! declare -F nq_open >/dev/null || nq_open

	mx_raw 0
	MX_T0=() MX_IO0=() MX_UP0=()
	mx_window_add "$@"
	[[ -z "$MX_WINDOW_HOOK" ]] || "$MX_WINDOW_HOOK" 0
	[[ -z "$MX_WINDOW_WORK" ]] || "$MX_WINDOW_WORK"
	r_uptime
	r_calc 2 "$REPLY" - "${MX_UP[0]}"
	r_calc 2 "$secs" - "$REPLY"
	left=$REPLY
	if fcmp "$left" ">" 0; then sleep "$left"; fi
	mx_raw 1
	r_calc 2 "${MX_UP[1]}" - "${MX_UP[0]}"
	W_ELAPSED=$REPLY
	fcmp "$W_ELAPSED" ">" 0 || W_ELAPSED=$secs
	[[ -z "$MX_WINDOW_HOOK" ]] || "$MX_WINDOW_HOOK" 1

	# --- Processes ----------------------------------------------------------
	# a clock for each: they are read one by one
	W_PID_CPU=() W_PID_IO_BPS=()
	local t1 i1 el
	for pid in "${!MX_T0[@]}"; do
		[[ -d "/proc/$pid" ]] || continue
		r_uptime
		el=$REPLY
		r_ticks "$pid"
		t1=$REPLY
		r_io "$pid"
		i1=$REPLY
		# percent of ONE core: ticks / CLK_TCK / elapsed * 100
		t1=$((t1 - MX_T0[$pid]))
		((t1 >= 0)) || t1=0
		r_calc 3 "$el" - "${MX_UP0[$pid]}"
		el=$REPLY
		fcmp "$el" ">" 0 || el=$secs
		r_calc 3 "$el" "*" "$QZ_CLK_TCK"
		r_calc 1 "$((t1 * 100))" / "$REPLY"
		W_PID_CPU[$pid]=$REPLY
		r_calc 0 "$((i1 - ${MX_IO0[$pid]:-0}))" / "$el"
		W_PID_IO_BPS[$pid]=$REPLY
	done
	# --- Everything else --------------------------------------------------------
	W_RX_BPS=() W_TX_BPS=() W_RX_PPS=() W_TX_PPS=() W_RX_DROP=() W_TX_DROP=() W_RX_ERR=() W_TX_ERR=()
	while read -r k name rb rp re rd tb tp te td; do
		case "$k" in
		cpu) W_CPU_US=$name W_CPU_SY=$rb W_CPU_WA=$rp W_CPU_HI=$re W_CPU_SI=$rd W_CPU_ST=$tb W_CPU_ID=$tp W_CPU_SELF=$te ;;
		if)
			W_RX_BPS[$name]=$rb W_RX_PPS[$name]=$rp W_RX_ERR[$name]=$re W_RX_DROP[$name]=$rd
			W_TX_BPS[$name]=$tb W_TX_PPS[$name]=$tp W_TX_ERR[$name]=$te W_TX_DROP[$name]=$td
			;;
		tcp) W_TCP_OUTSEGS=$name W_TCP_RETRANS=$rb W_TCP_RETRANS_PCT=$rp W_LISTEN_OVF=$re W_LISTEN_DROPS=$rd ;;
		netrx) W_NETRX_TOTAL=$name W_NETRX_MAXSHARE=$rb W_NETRX_MAXCPU=$rp ;;
		softnet) W_SOFTNET_DROP=$name W_SOFTNET_SQUEEZE=$rb ;;
		esac
	done < <(mx_window_calc "$W_ELAPSED" "${MX_OWN[0]}" "${MX_OWN[1]}" <<<"${MX_RAW[0]}${MX_RAW[1]}")
	! declare -F nq_result >/dev/null || nq_result "$W_ELAPSED"
}

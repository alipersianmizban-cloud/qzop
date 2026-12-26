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

# Normalised /proc/net/dev: "iface rxB rxP rxErr rxDrop txB txP txErr txDrop"
mx_netdev_snapshot() {
	awk 'NR > 2 {
		sub(/^[ \t]+/, "")
		n = index($0, ":")
		name = substr($0, 1, n - 1)
		rest = substr($0, n + 1)
		split(rest, f, " ")
		print name, f[1], f[2], f[3], f[4], f[9], f[10], f[11], f[12]
	}' /proc/net/dev 2>/dev/null || true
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

# Per-CPU NET_RX softirq counters (space-separated).
mx_softirq_netrx() {
	local k v
	while read -r k v; do
		[[ "$k" == NET_RX: ]] && printf '%s\n' "$v" && break
	done 2>/dev/null </proc/softirqs || true
}

# ---------------------------------------------------------------------------
# Measurement window
# ---------------------------------------------------------------------------
# mx_window_sample SECONDS [pid ...]
# Populates the W_* globals below. Pids may be any process or kernel thread.
declare -gA W_RX_BPS=() W_TX_BPS=() W_RX_PPS=() W_TX_PPS=() W_RX_DROP=() W_TX_DROP=() W_RX_ERR=() W_TX_ERR=()
declare -gA W_PID_CPU=() W_PID_IO_BPS=()
MX_WINDOW_HOOK="" # called with 0 / 1 where the window opens / closes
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
# mx_cpu_pct "CPU LINE" "CPU LINE" "OWN USER SYS TICKS" "OWN ..." (before, after)
#   -> "user system iowait irq softirq steal idle self", % of all CPUs together
# What qzop itself used in the window counts as idle: the numbers describe the
# server, not the measurement. "self" is that part, so idle - self is what
# /proc/stat's own per-CPU lines show on average.
mx_cpu_pct() {
	awk -v a="$1" -v b="$2" -v o0="$3" -v o1="$4" 'BEGIN {
		na = split(a, x, " "); split(b, y, " ")
		split(o0, p, " "); split(o1, q, " ")
		u = q[1] - p[1]; s = q[2] - p[2]
		if (u > y[2] - x[2]) u = y[2] - x[2]
		if (s > y[4] - x[4]) s = y[4] - x[4]
		if (u > 0) { y[2] -= u; y[5] += u; own += u }
		if (s > 0) { y[4] -= s; y[5] += s; own += s }
		for (i = 2; i <= 9; i++) { d[i] = (y[i] - x[i]); if (d[i] < 0) d[i] = 0; t += d[i] }
		if (t <= 0) t = 1
		printf "%.1f %.1f %.1f %.1f %.1f %.1f %.1f %.1f\n",
			(d[2] + d[3]) * 100 / t, d[4] * 100 / t, d[6] * 100 / t,
			d[7] * 100 / t, d[8] * 100 / t, d[9] * 100 / t, d[5] * 100 / t, own * 100 / t
	}'
}

mx_window_sample() {
	local secs=${1:-2}
	shift || true
	local -a pids=("$@")
	local pid up0 up1 cpu0 cpu1 net0 net1 sirq0 sirq1
	local out0 ret0 out1 ret1 ovf0 ovf1 drp0 drp1
	local own0 own1 left

	# per RX queue of a vmxnet3 uplink (lib/nicq.sh); it has a clock of its own
	! declare -F nq_window >/dev/null || nq_window 0

	# --- T0 ---------------------------------------------------------------
	r_uptime
	up0=$REPLY
	r_line /proc/stat
	cpu0=$REPLY
	net0=$(mx_netdev_snapshot)
	sirq0=$(mx_softirq_netrx)
	local sn0 sn1
	r_softnet
	sn0=$REPLY
	r_snmp /proc/net/snmp Tcp OutSegs
	out0=$REPLY
	r_snmp /proc/net/snmp Tcp RetransSegs
	ret0=$REPLY
	r_snmp /proc/net/netstat TcpExt ListenOverflows
	ovf0=$REPLY
	r_snmp /proc/net/netstat TcpExt ListenDrops
	drp0=$REPLY
	MX_T0=() MX_IO0=() MX_UP0=()
	mx_window_add "${pids[@]}"
	_mx_own_ticks
	own0=$REPLY

	[[ -z "$MX_WINDOW_HOOK" ]] || "$MX_WINDOW_HOOK" 0
	[[ -z "$MX_WINDOW_WORK" ]] || "$MX_WINDOW_WORK"
	r_uptime
	r_calc 2 "$REPLY" - "$up0"
	r_calc 2 "$secs" - "$REPLY"
	left=$REPLY
	if fcmp "$left" ">" 0; then sleep "$left"; fi
	[[ -z "$MX_WINDOW_HOOK" ]] || "$MX_WINDOW_HOOK" 1

	# --- T1 ---------------------------------------------------------------
	r_uptime
	up1=$REPLY
	r_line /proc/stat
	cpu1=$REPLY
	_mx_own_ticks
	own1=$REPLY
	net1=$(mx_netdev_snapshot)
	sirq1=$(mx_softirq_netrx)
	r_softnet
	sn1=$REPLY
	r_snmp /proc/net/snmp Tcp OutSegs
	out1=$REPLY
	r_snmp /proc/net/snmp Tcp RetransSegs
	ret1=$REPLY
	r_snmp /proc/net/netstat TcpExt ListenOverflows
	ovf1=$REPLY
	r_snmp /proc/net/netstat TcpExt ListenDrops
	drp1=$REPLY

	! declare -F nq_window >/dev/null || nq_window 1

	r_calc 3 "$up1" - "$up0"
	W_ELAPSED=$REPLY
	fcmp "$W_ELAPSED" ">" 0 || W_ELAPSED=$secs

	# --- CPU breakdown ----------------------------------------------------
	# /proc/stat: user nice system idle iowait irq softirq steal [guest..]
	read -r W_CPU_US W_CPU_SY W_CPU_WA W_CPU_HI W_CPU_SI W_CPU_ST W_CPU_ID W_CPU_SELF <<<"$(mx_cpu_pct "$cpu0" "$cpu1" "$own0" "$own1")"

	# --- Interfaces ---------------------------------------------------------
	W_RX_BPS=() W_TX_BPS=() W_RX_PPS=() W_TX_PPS=() W_RX_DROP=() W_TX_DROP=() W_RX_ERR=() W_TX_ERR=()
	local name rb rp re rd tb tp te td
	local -A n0=()
	while read -r name rb rp re rd tb tp te td; do
		[[ -n "$name" ]] && n0[$name]="$rb $rp $re $rd $tb $tp $te $td"
	done <<<"$net0"
	while read -r name rb rp re rd tb tp te td; do
		[[ -n "$name" && -n "${n0[$name]:-}" ]] || continue
		local -a o
		read -r -a o <<<"${n0[$name]}"
		r_calc 0 "$((rb - o[0]))" / "$W_ELAPSED"
		W_RX_BPS[$name]=$REPLY
		r_calc 0 "$((rp - o[1]))" / "$W_ELAPSED"
		W_RX_PPS[$name]=$REPLY
		W_RX_ERR[$name]=$((re - o[2]))
		W_RX_DROP[$name]=$((rd - o[3]))
		r_calc 0 "$((tb - o[4]))" / "$W_ELAPSED"
		W_TX_BPS[$name]=$REPLY
		r_calc 0 "$((tp - o[5]))" / "$W_ELAPSED"
		W_TX_PPS[$name]=$REPLY
		W_TX_ERR[$name]=$((te - o[6]))
		W_TX_DROP[$name]=$((td - o[7]))
	done <<<"$net1"

	# --- Processes ----------------------------------------------------------
	W_PID_CPU=() W_PID_IO_BPS=()
	local t1 i1 el
	for pid in "${!MX_T0[@]}"; do
		[[ -d "/proc/$pid" ]] || continue
		r_ticks "$pid"
		t1=$REPLY
		r_io "$pid"
		i1=$REPLY
		# percent of ONE core: ticks / CLK_TCK / elapsed * 100
		t1=$((t1 - MX_T0[$pid]))
		((t1 >= 0)) || t1=0
		r_calc 3 "$up1" - "${MX_UP0[$pid]}"
		el=$REPLY
		fcmp "$el" ">" 0 || el=$W_ELAPSED
		r_calc 3 "$el" "*" "$QZ_CLK_TCK"
		r_calc 1 "$((t1 * 100))" / "$REPLY"
		W_PID_CPU[$pid]=$REPLY
		r_calc 0 "$((i1 - ${MX_IO0[$pid]:-0}))" / "$el"
		W_PID_IO_BPS[$pid]=$REPLY
	done

	# --- TCP ----------------------------------------------------------------
	W_TCP_OUTSEGS=$((out1 - out0))
	W_TCP_RETRANS=$((ret1 - ret0))
	r_pct "$W_TCP_RETRANS" "$W_TCP_OUTSEGS"
	W_TCP_RETRANS_PCT=$REPLY
	W_LISTEN_OVF=$((ovf1 - ovf0))
	W_LISTEN_DROPS=$((drp1 - drp0))

	# --- NET_RX softirq distribution ----------------------------------------
	local dist
	dist=$(awk -v a="$sirq0" -v b="$sirq1" 'BEGIN {
		n = split(a, x, " "); split(b, y, " ")
		max = 0; maxi = -1; t = 0
		for (i = 1; i <= n; i++) { d = y[i] - x[i]; if (d < 0) d = 0; t += d; if (d > max) { max = d; maxi = i - 1 } }
		share = (t > 0) ? max * 100 / t : 0
		printf "%d %.1f %s\n", t, share, (maxi >= 0 ? "cpu" maxi : "-")
	}')
	read -r W_NETRX_TOTAL W_NETRX_MAXSHARE W_NETRX_MAXCPU <<<"$dist"

	# --- softnet backlog drops / budget squeezes ----------------------------
	local d0 s0 d1 s1
	read -r d0 s0 <<<"$sn0"
	read -r d1 s1 <<<"$sn1"
	W_SOFTNET_DROP=$((d1 - d0))
	W_SOFTNET_SQUEEZE=$((s1 - s0))
}

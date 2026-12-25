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
		line=$(read_first_line /sys/fs/cgroup/cpu.max || true)
		quota=${line%% *}
		period=${line##* }
	elif [[ -r /sys/fs/cgroup/cpu/cpu.cfs_quota_us ]]; then
		quota=$(read_first_line /sys/fs/cgroup/cpu/cpu.cfs_quota_us || true)
		period=$(read_first_line /sys/fs/cgroup/cpu/cpu.cfs_period_us || true)
	fi
	if is_uint "$quota" && is_uint "$period" && ((period > 0 && quota > 0)); then
		fcalc 2 "$quota" / "$period"
	fi
	return 0
}

mx_uptime() {
	local up _
	read -r up _ </proc/uptime
	printf '%s\n' "$up"
}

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
	local pid=$1 stat rest
	stat=$(read_first_line "/proc/$pid/stat" 2>/dev/null) || {
		echo 0
		return 0
	}
	# Field 2 (comm) may contain spaces: drop everything up to the last ')'.
	rest=${stat##*) }
	# rest starts at field 3 (state); utime=field 14 -> index 11, stime -> 12.
	local -a f
	read -r -a f <<<"$rest"
	echo $((${f[11]:-0} + ${f[12]:-0}))
}

# rchar+wchar: every read()/write() including sockets and /dev/net/tun.
mx_pid_io() {
	local pid=$1 k v total=0
	[[ -r "/proc/$pid/io" ]] || {
		echo 0
		return 0
	}
	while read -r k v; do
		case "$k" in rchar: | wchar:) total=$((total + v)) ;; esac
	done 2>/dev/null <"/proc/$pid/io" || true
	echo "$total"
}

mx_pid_rss_kb() {
	local k v _
	while read -r k v _; do
		[[ "$k" == "VmRSS:" ]] && {
			echo "$v"
			return 0
		}
	done 2>/dev/null <"/proc/$1/status" || true
	echo 0
}

# "open_fds soft_limit"
mx_pid_fd_usage() {
	local pid=$1 open=0 limit="" line
	if [[ -d "/proc/$pid/fd" ]]; then
		open=$(find "/proc/$pid/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)
	fi
	while IFS= read -r line; do
		if [[ "$line" == "Max open files"* ]]; then
			limit=$(awk '{print $4}' <<<"$line")
			break
		fi
	done 2>/dev/null <"/proc/$pid/limits" || true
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
declare -gA PROC_NAME=()
mx_proc_scan() {
	local d pid argv0 comm
	PROC_NAME=()
	for d in /proc/[0-9]*; do
		pid=${d#/proc/}
		argv0=""
		{ IFS= read -r -d '' argv0 <"$d/cmdline"; } 2>/dev/null || true
		if [[ -n "$argv0" ]]; then
			PROC_NAME[$pid]=${argv0##*/}
		else
			comm=""
			{ IFS= read -r comm <"$d/comm"; } 2>/dev/null || true
			[[ -n "$comm" ]] && PROC_NAME[$pid]=$comm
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
	done | sort -n
	return 0
}

# ---------------------------------------------------------------------------
# /proc/net helpers
# ---------------------------------------------------------------------------
# mx_snmp_get /proc/net/snmp Tcp RetransSegs
mx_snmp_get() {
	local file=$1 proto=$2 field=$3
	[[ -r "$file" ]] || {
		echo 0
		return 0
	}
	awk -v p="$proto:" -v f="$field" '
		$1 == p && !hdr { for (i = 2; i <= NF; i++) idx[$i] = i; hdr = 1; next }
		$1 == p && hdr  { if (f in idx) { print $(idx[f]); found = 1 }; exit }
		END { if (!found) print 0 }' "$file"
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
	local line drop=0 squeeze=0
	local -a f
	while read -r line; do
		read -r -a f <<<"$line"
		drop=$((drop + 16#${f[1]:-0}))
		squeeze=$((squeeze + 16#${f[2]:-0}))
	done 2>/dev/null </proc/net/softnet_stat || true
	printf '%s %s\n' "$drop" "$squeeze"
}

# Per-CPU NET_RX softirq counters (space-separated).
mx_softirq_netrx() {
	awk '$1 == "NET_RX:" { $1 = ""; sub(/^ /, ""); print; exit }' /proc/softirqs 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Measurement window
# ---------------------------------------------------------------------------
# mx_window_sample SECONDS [pid ...]
# Populates the W_* globals below. Pids may be any process or kernel thread.
declare -gA W_RX_BPS=() W_TX_BPS=() W_RX_PPS=() W_TX_PPS=() W_RX_DROP=() W_TX_DROP=() W_RX_ERR=() W_TX_ERR=()
declare -gA W_PID_CPU=() W_PID_IO_BPS=()
MX_WINDOW_HOOK="" # called with 0 / 1 where the window opens / closes
W_ELAPSED=0
W_CPU_US=0 W_CPU_SY=0 W_CPU_WA=0 W_CPU_HI=0 W_CPU_SI=0 W_CPU_ST=0 W_CPU_ID=0
W_TCP_OUTSEGS=0 W_TCP_RETRANS=0 W_TCP_RETRANS_PCT=0
W_LISTEN_OVF=0 W_LISTEN_DROPS=0
W_NETRX_TOTAL=0 W_NETRX_MAXSHARE=0 W_NETRX_MAXCPU=""
W_SOFTNET_DROP=0 W_SOFTNET_SQUEEZE=0

mx_window_sample() {
	local secs=${1:-2}
	shift || true
	local -a pids=("$@")
	local pid up0 up1 cpu0 cpu1 net0 net1 sirq0 sirq1
	local out0 ret0 out1 ret1 ovf0 ovf1 drp0 drp1
	local -A t0=() io0=()

	# --- T0 ---------------------------------------------------------------
	up0=$(mx_uptime)
	cpu0=$(read_first_line /proc/stat)
	net0=$(mx_netdev_snapshot)
	sirq0=$(mx_softirq_netrx)
	local sn0 sn1
	sn0=$(mx_softnet_snapshot)
	out0=$(mx_snmp_get /proc/net/snmp Tcp OutSegs)
	ret0=$(mx_snmp_get /proc/net/snmp Tcp RetransSegs)
	ovf0=$(mx_snmp_get /proc/net/netstat TcpExt ListenOverflows)
	drp0=$(mx_snmp_get /proc/net/netstat TcpExt ListenDrops)
	for pid in "${pids[@]}"; do
		t0[$pid]=$(mx_pid_ticks "$pid")
		io0[$pid]=$(mx_pid_io "$pid")
	done

	[[ -z "$MX_WINDOW_HOOK" ]] || "$MX_WINDOW_HOOK" 0
	sleep "$secs"
	[[ -z "$MX_WINDOW_HOOK" ]] || "$MX_WINDOW_HOOK" 1

	# --- T1 ---------------------------------------------------------------
	up1=$(mx_uptime)
	cpu1=$(read_first_line /proc/stat)
	net1=$(mx_netdev_snapshot)
	sirq1=$(mx_softirq_netrx)
	sn1=$(mx_softnet_snapshot)
	out1=$(mx_snmp_get /proc/net/snmp Tcp OutSegs)
	ret1=$(mx_snmp_get /proc/net/snmp Tcp RetransSegs)
	ovf1=$(mx_snmp_get /proc/net/netstat TcpExt ListenOverflows)
	drp1=$(mx_snmp_get /proc/net/netstat TcpExt ListenDrops)

	W_ELAPSED=$(fcalc 3 "$up1" - "$up0")
	fcmp "$W_ELAPSED" ">" 0 || W_ELAPSED=$secs

	# --- CPU breakdown ----------------------------------------------------
	# /proc/stat: user nice system idle iowait irq softirq steal [guest..]
	local cpu_line
	cpu_line=$(awk -v a="$cpu0" -v b="$cpu1" 'BEGIN {
		na = split(a, x, " "); split(b, y, " ")
		for (i = 2; i <= 9; i++) { d[i] = (y[i] - x[i]); if (d[i] < 0) d[i] = 0; t += d[i] }
		if (t <= 0) t = 1
		printf "%.1f %.1f %.1f %.1f %.1f %.1f %.1f\n",
			(d[2] + d[3]) * 100 / t, d[4] * 100 / t, d[6] * 100 / t,
			d[7] * 100 / t, d[8] * 100 / t, d[9] * 100 / t, d[5] * 100 / t
	}')
	read -r W_CPU_US W_CPU_SY W_CPU_WA W_CPU_HI W_CPU_SI W_CPU_ST W_CPU_ID <<<"$cpu_line"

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
		W_RX_BPS[$name]=$(fcalc 0 "$((rb - o[0]))" / "$W_ELAPSED")
		W_RX_PPS[$name]=$(fcalc 0 "$((rp - o[1]))" / "$W_ELAPSED")
		W_RX_ERR[$name]=$((re - o[2]))
		W_RX_DROP[$name]=$((rd - o[3]))
		W_TX_BPS[$name]=$(fcalc 0 "$((tb - o[4]))" / "$W_ELAPSED")
		W_TX_PPS[$name]=$(fcalc 0 "$((tp - o[5]))" / "$W_ELAPSED")
		W_TX_ERR[$name]=$((te - o[6]))
		W_TX_DROP[$name]=$((td - o[7]))
	done <<<"$net1"

	# --- Processes ----------------------------------------------------------
	W_PID_CPU=() W_PID_IO_BPS=()
	local t1 i1
	for pid in "${pids[@]}"; do
		[[ -d "/proc/$pid" ]] || continue
		t1=$(mx_pid_ticks "$pid")
		i1=$(mx_pid_io "$pid")
		# percent of ONE core: ticks / CLK_TCK / elapsed * 100
		W_PID_CPU[$pid]=$(awk -v d="$((t1 - ${t0[$pid]:-0}))" -v hz="$QZ_CLK_TCK" -v e="$W_ELAPSED" \
			'BEGIN { if (d < 0) d = 0; printf "%.1f\n", d / hz / e * 100 }')
		W_PID_IO_BPS[$pid]=$(fcalc 0 "$((i1 - ${io0[$pid]:-0}))" / "$W_ELAPSED")
	done

	# --- TCP ----------------------------------------------------------------
	W_TCP_OUTSEGS=$((out1 - out0))
	W_TCP_RETRANS=$((ret1 - ret0))
	W_TCP_RETRANS_PCT=$(fpct "$W_TCP_RETRANS" "$W_TCP_OUTSEGS")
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

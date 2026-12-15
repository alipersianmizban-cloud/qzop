#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2153  # BH_IDS, BH, TUN_IFACES, DEFAULT_NIC ... come from lib/profiler.sh
#
# qzop :: modules/20-kernel.sh  -  PHASE 2
# Adaptive Kernel, Socket, Conntrack, Limits & Persistent NIC/TUN Tuner
# ---------------------------------------------------------------------------
# Every target below is computed from live evidence gathered by the Phase 1
# profiler (audit_collect), never from a static template:
#
#   evidence                                   -> decision
#   mem/total_kb (RAM tier)                    -> buffer caps, tcp_mem, backlog,
#                                                 conntrack budget
#   kernel/rtt_p90_ms x link rate (BDP)        -> rmem/wmem max, tcp_rmem/tcp_wmem
#   tcp_available_congestion_control, modules  -> bbr + fq (or keep current)
#   softnet drops / time_squeeze in the window -> netdev_max_backlog, netdev_budget
#   conntrack fill %, drops                    -> nf_conntrack_max, buckets, timeout
#   NET_RX softirq share, ksoftirqd CPU, queues-> RPS/RFS (never on 1 vCPU)
#   per-interface TX drops, tunnel verdict     -> txqueuelen (never on STALLED)
#   /proc/sys writability (LXC/OpenVZ)         -> host-locked keys are skipped
#
# Rules this module keeps:
#   * never lowers a value that is already larger (except RAM-tier safety caps)
#   * never restarts x-ui / xray / backhaul (limits are raised live via prlimit)
#   * only creates files whose name contains "qzop" (surgical rollback)
#   * verify() reads the live kernel back; it does not trust what it wrote
#
# Files (all optional, written only when the evidence calls for them):
#   /etc/sysctl.d/99-qzop-net.conf               sysctl targets + verify metadata
#   /etc/modules-load.d/99-qzop-bbr.conf         tcp_bbr when it is a module
#   /etc/modprobe.d/99-qzop-conntrack.conf       nf_conntrack hashsize at load time
#   /etc/udev/rules.d/99-qzop-conntrack.rules    re-apply sysctls when nf_conntrack loads
#   /etc/udev/rules.d/99-qzop-txq.rules          txqueuelen on (re)created NIC/TUN/GRE
#   /etc/udev/rules.d/99-qzop-rps.rules          RPS/RFS masks on the default NIC
#   /etc/security/limits.d/99-qzop-nofile.conf   PAM sessions
#   /etc/systemd/system.conf.d/99-qzop-nofile.conf  DefaultLimitNOFILE
#   /etc/systemd/system/<unit>.service.d/99-qzop.conf  LimitNOFILE (x-ui, backhaul*)
# ---------------------------------------------------------------------------
qz_module_register kernel 2 --tune-kernel ready "Adaptive kernel / socket / conntrack / limits / NIC+TUN tuner"

KZ_NOFILE=1048576

# Test hooks: a fake root for every file path, and a fake /proc/sys tree.
: "${QZOP_KZ_ROOT:=}"
: "${QZOP_PROC_SYS:=/proc/sys}"
# Directories in the order systemd-sysctl / `sysctl --system` give precedence
# (a basename in an earlier directory shadows the same basename later).
: "${QZOP_SYSCTL_DIRS:=/etc/sysctl.d /run/sysctl.d /usr/local/lib/sysctl.d /usr/lib/sysctl.d /lib/sysctl.d}"

KZ_F_SYSCTL=/etc/sysctl.d/99-qzop-net.conf
KZ_F_BBR=/etc/modules-load.d/99-qzop-bbr.conf
KZ_F_CTMOD=/etc/modprobe.d/99-qzop-conntrack.conf
KZ_F_CTUDEV=/etc/udev/rules.d/99-qzop-conntrack.rules
KZ_F_TXQ=/etc/udev/rules.d/99-qzop-txq.rules
KZ_F_RPS=/etc/udev/rules.d/99-qzop-rps.rules
KZ_F_LIMITS=/etc/security/limits.d/99-qzop-nofile.conf
KZ_F_SYSTEMD=/etc/systemd/system.conf.d/99-qzop-nofile.conf
KZ_UNIT_DIR=/etc/systemd/system
KZ_DROPIN=99-qzop.conf
KZ_DISABLED_MARK="# qzop-disabled (now in 99-qzop-net.conf): "

# RAM tiers: 1 = <=1 GiB, 2 = 1-2 GiB, 3 = 2-4 GiB, 4 = >4 GiB  (index 0 unused)
KZ_TIER_LABEL=(- "<=1GiB" "1-2GiB" "2-4GiB" ">4GiB")
KZ_CAP=(0 8388608 16777216 33554432 67108864) # per-socket buffer ceiling
KZ_TIER_RATE=(0 200 500 1000 1000)            # assumed Mbit/s when the NIC hides it
KZ_DEF=(0 212992 262144 524288 524288)        # rmem/wmem_default floor
KZ_BACKLOG=(0 4096 8192 16384 16384)          # netdev_max_backlog floor
KZ_MEMPCT=(0 8 10 12 15)                      # tcp_mem max, % of RAM

kz_path() { printf '%s%s\n' "$QZOP_KZ_ROOT" "$1"; }

# ===========================================================================
# Pure functions (no side effects; covered by tests/unit_kernel.sh)
# ===========================================================================
kz_ram_tier() {
	local kb=${1:-0}
	if ((kb <= 1048576)); then
		echo 1
	elif ((kb <= 2097152)); then
		echo 2
	elif ((kb <= 4194304)); then
		echo 3
	else
		echo 4
	fi
}

# kz_bdp_bytes RATE_MBIT RTT_MS -> bytes in flight at that rate and RTT
kz_bdp_bytes() {
	awk -v r="$1" -v t="$2" 'BEGIN { printf "%d\n", r * 125000 * t / 1000 }'
}

# kz_buf_target TIER RTT_MS RATE_MBIT -> per-socket buffer max:
# 2 x BDP rounded up to a power of two, at least 4 MiB, at most the tier cap.
# The global tcp_mem limit (below) is what keeps 3000+ sockets OOM-safe: the
# per-socket max is a ceiling for autotuning, not an allocation.
kz_buf_target() {
	local tier=$1 bdp want b=4194304 cap
	cap=${KZ_CAP[tier]}
	bdp=$(kz_bdp_bytes "$3" "$2")
	want=$((bdp * 2))
	while ((b < want && b < cap)); do b=$((b * 2)); done
	((b > cap)) && b=$cap
	echo "$b"
}

# kz_cap_or_keep CURRENT TARGET CAP -> never lower, but never above CAP
kz_cap_or_keep() {
	local cur=${1:-0} t=$2 cap=$3
	is_uint "$cur" || cur=0
	if ((cur > cap)); then
		echo "$cap"
	elif ((cur > t)); then
		echo "$cur"
	else
		echo "$t"
	fi
}

kz_max() {
	local a=${1:-0} b=${2:-0}
	is_uint "$a" || a=0
	is_uint "$b" || b=0
	if ((a > b)); then echo "$a"; else echo "$b"; fi
}

# kz_tcp_mem MEM_KB TIER [PAGE] -> "low pressure max" in pages
kz_tcp_mem() {
	local kb=$1 tier=$2 page=${3:-4096} max
	max=$((kb * 1024 * KZ_MEMPCT[tier] / 100 / page))
	echo "$((max / 2)) $((max * 2 / 3)) $max"
}

# kz_vec_max "a b c" "x y z" -> element-wise max
kz_vec_max() {
	local -a a b
	read -r -a a <<<"$1"
	read -r -a b <<<"$2"
	local i out=""
	for ((i = 0; i < ${#b[@]}; i++)); do
		out+="$(kz_max "${a[i]:-0}" "${b[i]}") "
	done
	echo "${out% }"
}

# kz_conntrack_target MEM_KB COUNT CURRENT_MAX -> nf_conntrack_max
# ~5% of RAM at ~384 B/entry, at least 2x the live count (within 10% of RAM),
# clamped to [65536, 2097152], rounded to 1024, never below the current max.
kz_conntrack_target() {
	local kb=$1 cnt=${2:-0} cur=${3:-0} r5 r10 t
	is_uint "$cnt" || cnt=0
	r5=$((kb * 1024 * 5 / 100 / 384))
	r10=$((r5 * 2))
	t=$r5
	if ((cnt * 2 > t)); then
		t=$((cnt * 2))
		((t > r10)) && t=$r10
		((t < r5)) && t=$r5
	fi
	((t < 65536)) && t=65536
	((t > 2097152)) && t=2097152
	t=$(((t + 1023) / 1024 * 1024))
	kz_max "$cur" "$t"
}

# kz_cpu_mask N -> RPS bitmap for CPUs 0..N-1 in sysfs format
kz_cpu_mask() {
	local n=$1 rem full out="" i
	((n >= 1)) || n=1
	rem=$((n % 32))
	full=$((n / 32))
	if ((rem)); then
		out=$(printf '%x' $(((1 << rem) - 1)))
	fi
	for ((i = 0; i < full; i++)); do
		out+="${out:+,}ffffffff"
	done
	echo "$out"
}

# kz_mask_norm MASK -> canonical form for comparisons ("00000000,0000000f" -> "f")
kz_mask_norm() {
	local m=${1,,}
	m=${m//,/}
	while [[ "$m" == 0* ]]; do m=${m#0}; done
	echo "${m:-0}"
}

# kz_rps_decision CPUS RXQ NETRX_SHARE NETRX_TOTAL KSOFTIRQD_PCT FORCE(-1|0|1)
# -> "on|why" or "off|why"
kz_rps_decision() {
	local cpus=$1 rxq=$2 share=${3:-0} total=${4:-0} ksi=${5:-0} force=${6:-0}
	if ((force < 0)); then
		echo "off|disabled with --no-rps"
		return 0
	fi
	if ((cpus < 2)); then
		echo "off|1 vCPU: nothing to spread to (RPS would only add IPIs)"
		return 0
	fi
	if ((rxq >= cpus)); then
		echo "off|NIC has $rxq RX queues for $cpus CPUs (hardware already spreads)"
		return 0
	fi
	if ((force > 0)); then
		echo "on|forced with --force-rps"
		return 0
	fi
	if fcmp "$share" ">=" 80 && ((total >= 2000)); then
		echo "on|NET_RX softirq ${share}% on one CPU (${total} softirqs in window)"
		return 0
	fi
	if fcmp "$ksi" ">=" 40; then
		echo "on|ksoftirqd at ${ksi}% of a core"
		return 0
	fi
	echo "off|no single-core softirq bottleneck (busiest CPU ${share}% of NET_RX, ksoftirqd ${ksi}%)"
}

# kz_txq_target CURRENT BASE DROPS VERDICT -> target ("" = leave alone)
kz_txq_target() {
	local cur=$1 base=$2 drops=${3:-0} verdict=${4:-} t
	is_uint "$cur" && ((cur > 0)) || return 0 # noqueue / unknown device
	[[ "$verdict" == STALLED ]] && return 0  # a bigger queue only hides a dead reader
	t=$base
	((drops > 0)) && t=$((base * 2))
	kz_max "$cur" "$t"
}

kz_norm() {
	local v=${1//$'\t'/ }
	tr -s ' ' <<<"$v" | sed 's/^ //; s/ $//'
}

# ===========================================================================
# sysctl boot-order simulation and conflict detection
# ===========================================================================
# _kz_parse_sysctl FILE -> "file<TAB>lineno<TAB>key<TAB>value" per assignment
_kz_parse_sysctl() {
	awk -v F="$1" '
	{
		line = $0
		sub(/^[ \t]+/, "", line)
		if (line == "" || line ~ /^[#;]/) next
		if (substr(line, 1, 1) == "-") line = substr(line, 2)
		i = index(line, "=")
		if (i == 0) next
		k = substr(line, 1, i - 1); v = substr(line, i + 1)
		gsub(/^[ \t]+|[ \t]+$/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", v)
		gsub(/[ \t]+/, " ", v)
		if (index(k, "/") > 0) {
			out = ""
			for (j = 1; j <= length(k); j++) {
				c = substr(k, j, 1)
				if (c == "/") c = "."; else if (c == ".") c = "/"
				out = out c
			}
			k = out
		}
		printf "%s\t%d\t%s\t%s\n", F, NR, k, v
	}' "$1" 2>/dev/null || true
}

# kz_sysctl_files [VIRTUAL_OURS] -> files in application order. When given,
# VIRTUAL_OURS stands in for our own (not yet written) 99-qzop-net.conf.
kz_sysctl_files() {
	local virt=${1:-} d f b ours
	ours=${KZ_F_SYSCTL##*/}
	local -A seen=()
	local -a list=()
	local -a dirs
	read -r -a dirs <<<"$QZOP_SYSCTL_DIRS"
	for d in "${dirs[@]}"; do
		for f in "$QZOP_KZ_ROOT$d"/*.conf; do
			[[ -e "$f" ]] || continue
			b=${f##*/}
			[[ -n "${seen[$b]:-}" ]] && continue
			seen[$b]=1
			if [[ "$b" == "$ours" && -n "$virt" ]]; then
				list+=("$b"$'\t'"$virt")
			else
				list+=("$b"$'\t'"$f")
			fi
		done
	done
	[[ -n "$virt" && -z "${seen[$ours]:-}" ]] && list+=("$ours"$'\t'"$virt")
	if ((${#list[@]})); then
		printf '%s\n' "${list[@]}" | LC_ALL=C sort -t $'\t' -k1,1 | cut -f2
	fi
	# procps `sysctl --system` reads /etc/sysctl.conf last (Debian also links
	# it as 99-sysctl.conf, which sorts after 99-qzop-net.conf): it always wins.
	[[ -f "$QZOP_KZ_ROOT/etc/sysctl.conf" ]] && printf '%s\n' "$QZOP_KZ_ROOT/etc/sysctl.conf"
	return 0
}

# kz_boot_assignments [VIRTUAL_OURS] -> every assignment, in boot order
kz_boot_assignments() {
	local f
	while IFS= read -r f; do
		_kz_parse_sysctl "$f"
	done < <(kz_sysctl_files "${1:-}")
	return 0
}

# KZ_BOOT_VAL[key] / KZ_BOOT_SRC[key]: the value that wins at boot
declare -gA KZ_BOOT_VAL=() KZ_BOOT_SRC=()
kz_boot_simulate() {
	local f n k v
	KZ_BOOT_VAL=() KZ_BOOT_SRC=()
	while IFS=$'\t' read -r f n k v; do
		KZ_BOOT_VAL[$k]=$v
		KZ_BOOT_SRC[$k]="$f:$n"
	done < <(kz_boot_assignments "${1:-}")
	return 0
}

# kz_find_conflicts OURS_FILE -> "file<TAB>lineno<TAB>key<TAB>value<TAB>ours"
# for every assignment applied AFTER our file that sets one of our keys to a
# different value (it would silently undo the tuning at the next boot).
kz_find_conflicts() {
	local ours=$1 f n k v past=0 real
	local -A want=()
	while IFS=$'\t' read -r f n k v; do
		want[$k]=$v
	done < <(_kz_parse_sysctl "$ours")
	while IFS=$'\t' read -r f n k v; do
		if [[ "$f" == "$ours" ]]; then
			past=1
			continue
		fi
		((past)) || continue
		[[ -n "${want[$k]+x}" ]] || continue
		[[ "${want[$k]}" == "$v" ]] && continue
		real=$(readlink -f -- "$f" 2>/dev/null || echo "$f")
		printf '%s\t%s\t%s\t%s\t%s\n' "$real" "$n" "$k" "$v" "${want[$k]}"
	done < <(kz_boot_assignments "$ours") | sort -u -t $'\t' -k1,1 -k2,2n
	return 0
}

# Files we may edit to neutralise a conflict: admin-owned, under /etc.
kz_conflict_editable() {
	[[ "$1" == "$QZOP_KZ_ROOT"/etc/* && -f "$1" && ! -L "$1" ]]
}

# kz_disable_lines FILE "n1 n2 ..." -> rewrite FILE with those lines commented
kz_disable_lines() {
	local file=$1 lines=$2 mode
	mode=$(stat -c %a -- "$file" 2>/dev/null || echo 644)
	awk -v L=" $lines " -v M="$KZ_DISABLED_MARK" '
		index(L, " " NR " ") > 0 { print M $0; next } { print }' "$file" |
		qz_write_file "$file" "$mode"
}

# ===========================================================================
# Live-state helpers
# ===========================================================================
kz_sys_path() { printf '%s/%s\n' "$QZOP_PROC_SYS" "${1//.//}"; }

kz_live() {
	local v
	v=$(read_first_line "$(kz_sys_path "$1")" 2>/dev/null) || return 1
	kz_norm "$v"
}

kz_writable() { [[ -w "$(kz_sys_path "$1")" ]]; }

# kz_sysctl_write KEY VALUE -> 0 ok, 3 locked (EROFS/EPERM/EACCES), 1 error
kz_sysctl_write() {
	local p err
	p=$(kz_sys_path "$1")
	[[ -e "$p" ]] || return 1
	if err=$({ printf '%s\n' "$2" >"$p"; } 2>&1); then
		return 0
	fi
	[[ -w "$p" ]] || return 3
	[[ "$err" =~ (Read-only|Permission denied|not permitted) ]] && return 3
	KZ_LAST_ERR=${err##*: }
	return 1
}

kz_pid_nofile() { # PID -> "soft hard"
	awk '/^Max open files/ { print $4, $5 }' "/proc/$1/limits" 2>/dev/null || true
}

kz_nofile_ok() { # VALUE -> true when >= KZ_NOFILE (or unlimited)
	[[ "$1" == unlimited || "$1" == infinity ]] && return 0
	is_uint "$1" && (($1 >= KZ_NOFILE))
}

kz_module_state() { # NAME -> builtin | loaded | available | missing | unknown
	local m=$1 kver
	kver=$(uname -r)
	if [[ -d /sys/module/$m ]]; then
		[[ -e /sys/module/$m/initstate ]] && {
			echo loaded
			return 0
		}
		echo builtin
		return 0
	fi
	if [[ ! -d /lib/modules/$kver ]]; then
		echo unknown # container / custom kernel without a module tree
	elif grep -qs "/$m.ko" "/lib/modules/$kver/modules.builtin" 2>/dev/null; then
		echo builtin
	elif find "/lib/modules/$kver" -name "$m.ko*" -print -quit 2>/dev/null | grep -q .; then
		echo available
	else
		echo missing
	fi
}

kz_udev_running() { [[ -S /run/udev/control || -d /run/udev/data ]] && have udevadm; }

kz_sysctl_bin() {
	local b
	b=$(command -v sysctl 2>/dev/null || true)
	[[ -n "$b" ]] && readlink -f -- "$b" 2>/dev/null || echo /sbin/sysctl
}

# ===========================================================================
# Plan state
# ===========================================================================
declare -ga KZ_KEYS=()
declare -gA KZ_T=() KZ_WHY=() KZ_BEFORE=() KZ_STATE=() KZ_PREFIX=()
declare -gA KZ_TXQ=() KZ_TXQ_BEFORE=() KZ_TXQ_WHY=() KZ_QD_BEFORE=()
declare -ga KZ_QDISC_IFACES=() KZ_QDISC_SKIP=()
declare -gA KZ_FILE=()       # path -> rendered content ("" = not managed)
declare -ga KZ_FILE_ORDER=()
declare -ga KZ_CONFLICTS=()  # "file<TAB>line<TAB>key<TAB>value<TAB>ours"
declare -ga KZ_NOTES=()
declare -ga KZ_UNITS=() KZ_PIDS=()
declare -gA KZ_UNIT_BEFORE=() KZ_PID_BEFORE=() KZ_PID_NAME=() KZ_RPS_BEFORE=()
KZ_PLANNED=0 KZ_WINDOW=3 KZ_RATE_OPT="" KZ_RPS_FORCE=0
KZ_TIER=1 KZ_MEM_KB=0 KZ_RTT=100 KZ_RTT_SRC="" KZ_RATE=0 KZ_RATE_SRC="" KZ_CPUS=1
KZ_CONTAINER=0 KZ_VIRT="" KZ_BBR="" KZ_BBR_MOD="" KZ_FQ=""
KZ_RPS="off" KZ_RPS_WHY="" KZ_RPS_DEV="" KZ_RPS_MASK="" KZ_RPS_FLOW=0
KZ_CT=0 KZ_CT_HASH="" KZ_CT_MODULE=0 KZ_ACTIONS=0 KZ_TXQ_BASE=2000 KZ_UNSUPPORTED="" KZ_LAST_ERR=""

_kz_reset() {
	KZ_KEYS=() KZ_T=() KZ_WHY=() KZ_BEFORE=() KZ_STATE=() KZ_PREFIX=()
	KZ_TXQ=() KZ_TXQ_BEFORE=() KZ_TXQ_WHY=() KZ_QD_BEFORE=() KZ_QDISC_IFACES=() KZ_QDISC_SKIP=()
	KZ_FILE=() KZ_FILE_ORDER=() KZ_CONFLICTS=() KZ_NOTES=()
	KZ_UNITS=() KZ_PIDS=() KZ_UNIT_BEFORE=() KZ_PID_BEFORE=() KZ_PID_NAME=() KZ_RPS_BEFORE=()
	KZ_RPS="off" KZ_RPS_WHY="" KZ_RPS_DEV="" KZ_RPS_MASK="" KZ_RPS_FLOW=0
	KZ_CT=0 KZ_CT_HASH="" KZ_CT_MODULE=0 KZ_ACTIONS=0 KZ_BBR="" KZ_BBR_MOD="" KZ_FQ="" KZ_UNSUPPORTED="" KZ_LAST_ERR=""
	return 0
}

# _kz_want KEY TARGET "why" [prefix]
# Registers a sysctl target and classifies it: ok | change | locked | absent
_kz_want() {
	local k=$1 t v
	t=$(kz_norm "$2")
	[[ -n "${KZ_T[$k]+x}" ]] || KZ_KEYS+=("$k")
	KZ_T[$k]=$t
	KZ_WHY[$k]=$3
	KZ_PREFIX[$k]=${4:-}
	if ! v=$(kz_live "$k"); then
		KZ_BEFORE[$k]="-"
		KZ_STATE[$k]=absent
	else
		KZ_BEFORE[$k]=$v
		if [[ "$v" == "$t" ]]; then
			# already right; persist only what this system may write at boot
			if kz_writable "$k"; then KZ_STATE[$k]=ok; else KZ_STATE[$k]=ok-locked; fi
		elif kz_writable "$k"; then
			KZ_STATE[$k]=change
		else
			KZ_STATE[$k]=locked
		fi
	fi
	return 0
}

_kz_note() { KZ_NOTES+=("$*"); }

# Keys this kernel rejected on an earlier run (same kernel release): we do not
# retry them on every run, which keeps re-runs idempotent.
_kz_known_unsupported() {
	local f line
	f=$(kz_path "$KZ_F_SYSCTL")
	[[ -f "$f" ]] || return 1
	line=$(sed -n 's/^# qzop-unsupported: *//p' "$f" | head -n1)
	[[ -n "$line" && "${line%% *}" == "$(uname -r)" && " ${line#* } " == *" $1 "* ]]
}

# kz_has_cap BIT -> effective capability check (12 = NET_ADMIN, 24 = SYS_RESOURCE)
kz_has_cap() {
	local cap
	cap=$(awk '/^CapEff:/ { print $2 }' /proc/self/status 2>/dev/null)
	[[ "$cap" =~ ^[0-9a-fA-F]+$ ]] || return 1
	(((16#$cap >> $1) & 1))
}

# CAP_SYS_RESOURCE is needed to raise another process's hard limit.
kz_can_prlimit() { have prlimit && kz_has_cap 24; }

# _kz_num METRIC -> integer metric from the audit, 0 when missing
_kz_num() {
	local v
	v=$(m_get "$1")
	is_uint "$v" && echo "$v" || echo 0
}

kernel_usage() {
	cat <<EOF
qzop --tune-kernel [--dry-run | --verify] [--yes] [options]

  --dry-run        show the evidence and the plan; change nothing
  --verify         closed-loop check: persisted qzop settings vs live kernel
  --yes            do not ask for confirmation
  --window N       measurement window in seconds (default $KZ_WINDOW)
  --rate MBIT      link rate for BDP sizing (default: NIC speed or RAM-tier guess)
  --no-rps         never enable RPS/RFS
  --force-rps      enable RPS/RFS on >=2 vCPU even without a softirq bottleneck

Apply = lock -> evidence -> plan -> confirm -> snapshot -> apply -> verify,
with automatic rollback when verify fails. No service is restarted.
EOF
}

_kz_args() {
	while (($#)); do
		case "$1" in
		--window)
			shift
			{ is_uint "${1:-}" && (($1 >= 1 && $1 <= 30)); } || die "--window needs 1..30"
			KZ_WINDOW=$1
			;;
		--rate)
			shift
			{ is_uint "${1:-}" && (($1 >= 1 && $1 <= 400000)); } || die "--rate needs Mbit/s (1..400000)"
			KZ_RATE_OPT=$1
			;;
		--no-rps) KZ_RPS_FORCE=-1 ;;
		--force-rps) KZ_RPS_FORCE=1 ;;
		-h | --help)
			kernel_usage
			exit 0
			;;
		*) die "--tune-kernel: unknown option $1 (see qzop --tune-kernel --help)" 2 ;;
		esac
		shift
	done
	return 0
}

# ===========================================================================
# Planning steps (read-only)
# ===========================================================================
_kz_evidence() {
	KZ_MEM_KB=$(m_get mem/total_kb)
	is_uint "$KZ_MEM_KB" || KZ_MEM_KB=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
	KZ_TIER=$(kz_ram_tier "$KZ_MEM_KB")
	KZ_CPUS=$(m_get cpu/vcpus)
	is_uint "$KZ_CPUS" || KZ_CPUS=$(mx_cpu_count)

	local p90 n
	p90=$(m_get kernel/rtt_p90_ms)
	n=$(m_get kernel/rtt_samples)
	if is_num "$p90" && is_uint "$n" && ((n >= 20)); then
		KZ_RTT=$(fround "$p90")
		KZ_RTT_SRC="p90 of $n live sockets"
		if ((KZ_RTT < 20)); then
			KZ_RTT=20
			KZ_RTT_SRC+=" (${p90} ms, floored to 20 ms)"
		elif ((KZ_RTT > 400)); then
			KZ_RTT=400
			KZ_RTT_SRC+=" (${p90} ms, capped at 400 ms)"
		fi
	else
		KZ_RTT=100
		KZ_RTT_SRC="assumed: only ${n:-0} live sockets to sample"
	fi

	local speed
	speed=$(m_get nic/speed_mbit)
	speed=${speed%% *}
	if [[ -n "$KZ_RATE_OPT" ]]; then
		KZ_RATE=$KZ_RATE_OPT KZ_RATE_SRC="from --rate"
	elif is_uint "$speed" && ((speed > 0 && speed < 400000)); then
		KZ_RATE=$speed KZ_RATE_SRC="NIC link speed"
		((KZ_RATE > 10000)) && KZ_RATE=10000
	else
		KZ_RATE=${KZ_TIER_RATE[KZ_TIER]} KZ_RATE_SRC="RAM-tier guess, NIC hides its speed; override with --rate"
	fi

	KZ_VIRT=$(m_get system/virtualization)
	local ct
	ct=$(m_get system/container)
	KZ_CONTAINER=0
	if [[ "$KZ_VIRT" =~ ^(lxc|lxc-libvirt|openvz|docker|podman|systemd-nspawn)$ ]] ||
		[[ -n "$ct" && "$ct" != none ]]; then
		KZ_CONTAINER=1
	fi
	return 0
}

_kz_plan_cc() {
	local avail cur
	avail=" $(kz_live net.ipv4.tcp_available_congestion_control || true) "
	cur=$(kz_live net.ipv4.tcp_congestion_control || echo "?")
	KZ_BBR_MOD=$(kz_module_state tcp_bbr)
	if [[ "$avail" == *" bbr "* ]]; then
		KZ_BBR=ready
	elif [[ "$KZ_BBR_MOD" == available ]] && have modprobe && ((!KZ_CONTAINER)); then
		KZ_BBR=load
	else
		KZ_BBR=none
	fi
	if [[ "$KZ_BBR" != none ]] && _kz_known_unsupported net.ipv4.tcp_congestion_control; then
		KZ_BBR=none
		KZ_UNSUPPORTED+=" net.ipv4.tcp_congestion_control"
		_kz_note "this kernel ($(uname -r)) rejected bbr on an earlier run: keeping '$cur'"
	elif [[ "$KZ_BBR" != none ]]; then
		_kz_want net.ipv4.tcp_congestion_control bbr \
			"BBR: model-based, holds throughput under loss on long Iran<->Kharej paths$([[ $KZ_BBR == load ]] && echo ' (tcp_bbr will be loaded)')"
	else
		_kz_note "BBR unavailable (not registered, module ${KZ_BBR_MOD}$( ((KZ_CONTAINER)) && echo ', container')): keeping '$cur'"
	fi

	local fqmod curq
	fqmod=$(kz_module_state sch_fq)
	curq=$(kz_live net.core.default_qdisc || echo "?")
	if [[ "$curq" != fq ]] && _kz_known_unsupported net.core.default_qdisc; then
		KZ_FQ=no
		KZ_UNSUPPORTED+=" net.core.default_qdisc"
		_kz_note "this kernel ($(uname -r)) rejected default_qdisc=fq on an earlier run (no sch_fq): keeping '$curq'"
	elif [[ "$curq" == fq || "$fqmod" != missing ]]; then
		KZ_FQ=yes
		_kz_want net.core.default_qdisc fq "fq: per-flow pacing for BBR, fair queueing for thousands of flows$([[ $fqmod == unknown ]] && echo ' (sch_fq availability probed at apply)')"
	else
		KZ_FQ=no
		_kz_note "sch_fq not available in this kernel: default_qdisc stays '$curq'"
	fi
	return 0
}

_kz_plan_tcp() {
	local v
	_kz_want net.ipv4.tcp_slow_start_after_idle 0 "keep cwnd across idle gaps (bursty proxied flows)"
	v=$(kz_live net.ipv4.tcp_mtu_probing || echo 0)
	is_uint "$v" && ((v >= 1)) || v=1
	_kz_want net.ipv4.tcp_mtu_probing "$v" "recover from PMTU black holes on encapsulated paths"
	v=$(kz_live net.ipv4.tcp_fastopen || echo 0)
	is_uint "$v" || v=0
	_kz_want net.ipv4.tcp_fastopen "$((v | 3))" "TFO client+server (bitmask, existing bits kept)"
	_kz_want net.ipv4.tcp_tw_reuse 1 "reuse TIME_WAIT for outbound (relay/exit) connections; tw=$(m_get sockets/tcp_timewait)"
	v=$(kz_live net.ipv4.tcp_fin_timeout || echo 60)
	is_uint "$v" && ((v <= 15)) || v=15
	_kz_want net.ipv4.tcp_fin_timeout "$v" "free FIN_WAIT2 sockets faster"
	v=$(kz_live net.core.somaxconn || echo 0)
	_kz_want net.core.somaxconn "$(kz_max "$v" 65535)" "accept-queue headroom; listen overflows (window/boot): $(m_get sockets/listen_overflows_window)/$(m_get sockets/listen_overflows_boot)"
	v=$(kz_live net.ipv4.tcp_max_syn_backlog || echo 0)
	_kz_want net.ipv4.tcp_max_syn_backlog "$(kz_max "$v" "$( ((KZ_TIER == 1)) && echo 8192 || echo 65535)")" "SYN queue for connection bursts (RAM tier ${KZ_TIER_LABEL[KZ_TIER]})"
	return 0
}

_kz_plan_buffers() {
	local cap buf bdp why v cur
	cap=${KZ_CAP[KZ_TIER]}
	buf=$(kz_buf_target "$KZ_TIER" "$KZ_RTT" "$KZ_RATE")
	bdp=$(kz_bdp_bytes "$KZ_RATE" "$KZ_RTT")
	why="2 x BDP(${KZ_RATE} Mbit/s x ${KZ_RTT} ms = $(human_bytes "$bdp")) -> $(human_bytes "$buf"), cap $(human_bytes "$cap") for RAM ${KZ_TIER_LABEL[KZ_TIER]}"

	local k
	for k in net.core.rmem_max net.core.wmem_max; do
		cur=$(kz_live "$k" || echo 0)
		_kz_want "$k" "$(kz_cap_or_keep "$cur" "$buf" "$cap")" "$why"
	done
	local -a r
	for k in net.ipv4.tcp_rmem net.ipv4.tcp_wmem; do
		cur=$(kz_live "$k" || echo "4096 131072 6291456")
		read -r -a r <<<"$cur"
		local dflt=131072
		[[ "$k" == *wmem ]] && dflt=16384
		local mx
		mx=$(kz_cap_or_keep "${r[2]:-0}" "$buf" "$cap")
		dflt=$(kz_max "${r[1]:-0}" "$dflt")
		((dflt > mx)) && dflt=$mx
		_kz_want "$k" "$(kz_max "${r[0]:-0}" 4096) $dflt $mx" "TCP autotuning ceiling = core.*mem_max"
	done
	for k in net.core.rmem_default net.core.wmem_default; do
		cur=$(kz_live "$k" || echo 0)
		_kz_want "$k" "$(kz_max "$cur" "${KZ_DEF[KZ_TIER]}")" "UDP/raw socket default for tier ${KZ_TIER_LABEL[KZ_TIER]}"
	done

	# Global TCP memory: the real OOM guard for 3000+ sockets.
	local page want curmem maxp
	page=$(getconf PAGESIZE 2>/dev/null || echo 4096)
	want=$(kz_tcp_mem "$KZ_MEM_KB" "$KZ_TIER" "$page")
	curmem=$(kz_live net.ipv4.tcp_mem || echo "0 0 0")
	maxp=$((KZ_MEM_KB * 1024 / page / 4)) # 25% of RAM: anything above is an OOM risk
	read -r -a r <<<"$curmem"
	if is_uint "${r[2]:-}" && ((r[2] > maxp)); then
		v=$want
		why="current max $(human_bytes "$((r[2] * page))") is >25% of RAM: capped to ${KZ_MEMPCT[KZ_TIER]}%"
	else
		v=$(kz_vec_max "$curmem" "$want")
		why="${KZ_MEMPCT[KZ_TIER]}% of RAM = $(human_bytes "$(($(awk '{print $3}' <<<"$want") * page))") for all sockets; in use now: $(m_get sockets/tcp_mem_pages) pages"
	fi
	_kz_want net.ipv4.tcp_mem "$v" "$why"
	return 0
}

_kz_plan_queues() {
	local cur t drops sq
	drops=$(m_get kernel/softnet_drop_window)
	sq=$(m_get kernel/softnet_squeeze_window)
	is_uint "$drops" || drops=0
	is_uint "$sq" || sq=0
	cur=$(kz_live net.core.netdev_max_backlog || echo 1000)
	t=$(kz_max "$cur" "${KZ_BACKLOG[KZ_TIER]}")
	if ((drops > 0)); then
		local d=$((t * 2))
		((d > 32768)) && d=32768
		t=$(kz_max "$t" "$d")
	fi
	_kz_want net.core.netdev_max_backlog "$t" "per-CPU ingress backlog; window drops=$drops (RAM tier ${KZ_TIER_LABEL[KZ_TIER]}, $KZ_CPUS vCPU)"
	if ((sq > 0)); then
		cur=$(kz_live net.core.netdev_budget || echo 300)
		_kz_want net.core.netdev_budget "$(kz_max "$cur" 600)" "softirq ran out of budget $sq time(s) in the window"
		cur=$(kz_live net.core.netdev_budget_usecs || echo 2000)
		_kz_want net.core.netdev_budget_usecs "$(kz_max "$cur" 8000)" "same evidence (time_squeeze)"
	fi
	return 0
}

_kz_plan_conntrack() {
	local cur cnt pct t hb drops
	cur=$(kz_live net.netfilter.nf_conntrack_max) || {
		_kz_note "conntrack not loaded: nf_conntrack_* untouched (nothing tracks connections)"
		return 0
	}
	KZ_CT=1
	cnt=$(m_get kernel/conntrack_count)
	pct=$(m_get kernel/conntrack_pct)
	t=$(kz_conntrack_target "$KZ_MEM_KB" "$cnt" "$cur")
	_kz_want net.netfilter.nf_conntrack_max "$t" "~5% of RAM at 384 B/entry, >=2x live count ($cnt, ${pct:-0}% full)" -
	if [[ "${KZ_STATE[net.netfilter.nf_conntrack_max]}" == locked ]]; then
		_kz_note "conntrack is host-managed here: hash size and load-time options left alone"
		return 0
	fi
	[[ -e /sys/module/nf_conntrack/initstate ]] && KZ_CT_MODULE=1
	local buckets
	buckets=$(kz_live net.netfilter.nf_conntrack_buckets || read_first_line /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || echo 0)
	hb=$(kz_max "$buckets" "$((t / 4))")
	if kz_writable net.netfilter.nf_conntrack_buckets; then
		_kz_want net.netfilter.nf_conntrack_buckets "$hb" "hash buckets = max/4 (short chains under load)" -
	elif ((hb > buckets)) && [[ -w /sys/module/nf_conntrack/parameters/hashsize ]]; then
		KZ_CT_HASH=$hb
	fi
	((KZ_CT_MODULE)) && KZ_CT_HASH=${KZ_CT_HASH:-$hb}
	drops=$(($(_kz_num kernel/conntrack_drop) + $(_kz_num kernel/conntrack_early_drop)))
	cur=$(kz_live net.netfilter.nf_conntrack_tcp_timeout_established || echo 0)
	if is_uint "$cur" && ((cur > 7200)) && { fcmp "${pct:-0}" ">=" 50 || ((drops > 0)); }; then
		_kz_want net.netfilter.nf_conntrack_tcp_timeout_established 7200 "table ${pct}% full / $drops drops: expire dead flows after 2h, not 5 days" -
	fi
	return 0
}

_kz_plan_fs() {
	local cur
	cur=$(kz_live fs.file-max || echo 0)
	_kz_want fs.file-max "$(kz_max "$cur" 2097152)" "system-wide fd ceiling above $KZ_NOFILE per process"
	cur=$(kz_live fs.nr_open || echo 0)
	_kz_want fs.nr_open "$(kz_max "$cur" "$KZ_NOFILE")" "LimitNOFILE=$KZ_NOFILE must not exceed nr_open"
	return 0
}

_kz_plan_rps() {
	local nic rxq dec q m
	nic=$DEFAULT_NIC
	[[ -n "$nic" && -d /sys/class/net/$nic/queues ]] || return 0
	if ! kz_has_cap 12 || [[ ! -w /sys/class/net/$nic/queues/rx-0/rps_cpus ]]; then
		KZ_RPS=off KZ_RPS_WHY="sysfs/CAP_NET_ADMIN not available here (container)"
		return 0
	fi
	rxq=$(find "/sys/class/net/$nic/queues" -maxdepth 1 -name 'rx-*' 2>/dev/null | wc -l)
	dec=$(kz_rps_decision "$KZ_CPUS" "$rxq" "$(m_get cpu/netrx_max_share_pct)" \
		"$(m_get cpu/netrx_softirqs_window)" "$(m_get cpu/ksoftirqd_max_pct)" "$KZ_RPS_FORCE")
	KZ_RPS=${dec%%|*}
	KZ_RPS_WHY=${dec#*|}
	# Sticky: once qzop enabled RPS the imbalance disappears from the evidence;
	# keep it unless the operator explicitly says --no-rps.
	if [[ "$KZ_RPS" == off && -f "$(kz_path "$KZ_F_RPS")" ]] && ((KZ_RPS_FORCE >= 0 && KZ_CPUS >= 2)); then
		KZ_RPS=on
		KZ_RPS_WHY="kept: enabled by an earlier qzop run ($KZ_RPS_WHY now)"
	fi
	[[ "$KZ_RPS" == on ]] || return 0
	KZ_RPS_DEV=$nic
	KZ_RPS_MASK=$(kz_cpu_mask "$KZ_CPUS")
	KZ_RPS_FLOW=$((32768 / (rxq > 0 ? rxq : 1)))
	for q in /sys/class/net/"$nic"/queues/rx-*; do
		m=$(read_first_line "$q/rps_cpus" 2>/dev/null || echo 0)
		KZ_RPS_BEFORE[${q##*/}]="$m/$(read_first_line "$q/rps_flow_cnt" 2>/dev/null || echo 0)"
	done
	local cur
	cur=$(kz_live net.core.rps_sock_flow_entries || echo 0)
	_kz_want net.core.rps_sock_flow_entries "$(kz_max "$cur" 32768)" "RFS: steer flows to the CPU of their reader (RPS on: $KZ_RPS_WHY)"
	return 0
}

# Verdict of the backhaul tunnel that owns IFACE (from the audit).
_kz_iface_verdict() {
	local id
	for id in "${BH_IDS[@]}"; do
		[[ " $(m_get "backhaul/$id/ifaces") " == *" $1 "* ]] && {
			m_get "backhaul/$id/verdict"
			return 0
		}
	done
	return 0
}

_kz_plan_netdev() {
	local base=${QZOP_TXQUEUELEN:-2000} i cur drops verdict t qd
	is_uint "$base" && ((base >= 500 && base <= 100000)) || base=2000
	KZ_TXQ_BASE=$base
	local -a ifs=()
	[[ -n "$DEFAULT_NIC" ]] && ifs+=("$DEFAULT_NIC")
	ifs+=("${TUN_IFACES[@]}")
	if ! kz_has_cap 12; then
		_kz_note "no CAP_NET_ADMIN here (container): txqueuelen/qdisc/RPS belong to the host and are skipped"
		KZ_RPS=off
		return 0
	fi
	for i in "${ifs[@]}"; do
		iface_exists "$i" || continue
		if [[ ! -w /sys/class/net/$i/tx_queue_len ]]; then
			KZ_QDISC_SKIP+=("$i: sysfs is read-only here (container) - left alone")
			continue
		fi
		cur=$(read_first_line "/sys/class/net/$i/tx_queue_len" 2>/dev/null || echo 0)
		qd=$(bk_root_qdisc "$i")
		KZ_QD_BEFORE[$i]=$qd
		drops=${W_TX_DROP[$i]:-0}
		verdict=$(_kz_iface_verdict "$i")
		if [[ "$qd" == noqueue || "$qd" == "-" ]]; then
			KZ_QDISC_SKIP+=("$i: no queue (qdisc $qd) - txqueuelen/qdisc meaningless")
			continue
		fi
		t=$(kz_txq_target "$cur" "$base" "$drops" "$verdict")
		if [[ -z "$t" ]]; then
			[[ "$verdict" == STALLED ]] && KZ_QDISC_SKIP+=("$i: tunnel STALLED - a longer queue would only hide the dead reader")
		else
			KZ_TXQ[$i]=$t
			KZ_TXQ_BEFORE[$i]=$cur
			if ((drops > 0)); then
				KZ_TXQ_WHY[$i]="$drops TX drop(s) in window -> 2x base"
			else
				KZ_TXQ_WHY[$i]="base $base for thousands of flows"
			fi
		fi
		# qdisc: only replace kernel defaults, never an admin's shaping setup.
		if have tc && [[ "$KZ_FQ" == yes && "${KZ_STATE[net.core.default_qdisc]:-}" != locked ]]; then
			case "$qd" in
			fq | mq:fq) KZ_QDISC_IFACES+=("$i") ;;
			pfifo_fast | fq_codel | pfifo | mq:pfifo_fast | mq:fq_codel | mq:pfifo | mq:-) KZ_QDISC_IFACES+=("$i") ;;
			*) KZ_QDISC_SKIP+=("$i: qdisc '$qd' looks admin-managed - left alone") ;;
			esac
		fi
	done
	return 0
}

# Units whose open-file limit matters: x-ui (xray inherits it) and backhaul*.
_kz_units() {
	local -A seen=()
	local u id f
	local -a out=()
	for f in "$QZOP_KZ_ROOT$KZ_UNIT_DIR"/x-ui.service /lib/systemd/system/x-ui.service /usr/lib/systemd/system/x-ui.service; do
		[[ -f "$f" ]] && {
			out+=(x-ui.service)
			break
		}
	done
	for id in "${BH_IDS[@]}"; do
		u=${BH[$id/unit]:-}
		[[ "$u" == *.service ]] && out+=("$u")
	done
	for f in "$QZOP_KZ_ROOT$KZ_UNIT_DIR"/backhaul*.service; do
		[[ -f "$f" ]] && out+=("${f##*/}")
	done
	for u in "${out[@]}"; do
		[[ -n "${seen[$u]:-}" ]] && continue
		seen[$u]=1
		printf '%s\n' "$u"
	done
	return 0
}

# Effective LimitNOFILE of a unit (systemd if running, else unit files).
_kz_unit_nofile() {
	local u=$1 v="" x f
	if has_systemd && [[ -z "$QZOP_KZ_ROOT" ]]; then
		v=$(run_to 5 systemctl show "$u" -p LimitNOFILE --value 2>/dev/null || true)
		[[ -n "$v" ]] && {
			echo "$v"
			return 0
		}
	fi
	for f in "$QZOP_KZ_ROOT$KZ_UNIT_DIR/$u" "$QZOP_KZ_ROOT$KZ_UNIT_DIR/$u.d"/*.conf; do
		[[ -f "$f" && "$f" != */"$KZ_DROPIN" ]] || continue
		# last assignment wins; LimitNOFILE=soft:hard -> the soft part
		x=$(awk -F= '/^[[:space:]]*LimitNOFILE[[:space:]]*=/ { x = $2; gsub(/[[:space:]]/, "", x); sub(/:.*/, "", x); v = x }
			END { print v }' "$f" 2>/dev/null || true)
		[[ -n "$x" ]] && v=$x
	done
	echo "${v:-unset}"
}

_kz_plan_limits() {
	local u v pid nf soft hard
	while IFS= read -r u; do
		v=$(_kz_unit_nofile "$u")
		KZ_UNIT_BEFORE[$u]=$v
		if [[ -f "$(kz_path "$KZ_UNIT_DIR/$u.d/$KZ_DROPIN")" ]] || ! kz_nofile_ok "$v"; then
			KZ_UNITS+=("$u")
		fi
	done < <(_kz_units)
	local -a pids=("${XUI_PIDS[@]}" "${XRAY_PIDS[@]}")
	local id
	for id in "${BH_IDS[@]}"; do
		[[ -n "${BH[$id/pid]:-}" ]] && pids+=("${BH[$id/pid]}")
	done
	local -A seen=()
	for pid in "${pids[@]}"; do
		[[ -n "${seen[$pid]:-}" ]] && continue
		seen[$pid]=1
		nf=$(kz_pid_nofile "$pid")
		[[ -n "$nf" ]] || continue
		read -r soft hard <<<"$nf"
		KZ_PID_BEFORE[$pid]="$soft/$hard"
		KZ_PID_NAME[$pid]=$(mx_pid_comm "$pid")
		if ! kz_nofile_ok "$soft" || ! kz_nofile_ok "$hard"; then
			KZ_PIDS+=("$pid")
		fi
	done
	if ((${#KZ_PIDS[@]})) && ! kz_can_prlimit; then
		_kz_note "cannot raise live fd limits here (no prlimit / CAP_SYS_RESOURCE): ${#KZ_PIDS[@]} running tunnel process(es) keep their limit until their next restart"
		KZ_PIDS=()
	fi
	return 0
}

# ===========================================================================
# Rendering (files are pure functions of the plan; comments hold evidence)
# ===========================================================================
_kz_set_file() {
	local p=$1
	[[ -n "${KZ_FILE[$p]+x}" ]] || KZ_FILE_ORDER+=("$p")
	KZ_FILE[$p]=$2
}

_kz_hdr() {
	printf '# Generated by qzop %s (Phase 2: adaptive kernel tuning). Do not edit:\n' "$QZOP_VERSION"
	printf '# re-run "qzop --tune-kernel" instead. Undo: "qzop --rollback <snapshot>".\n'
	printf '# %s\n' "$@"
}

_kz_render_sysctl() {
	local k s locked="" qd=""
	{
		_kz_hdr "Evidence: RAM $(human_bytes "$((KZ_MEM_KB * 1024))") (tier ${KZ_TIER_LABEL[KZ_TIER]}), $KZ_CPUS vCPU, virt=${KZ_VIRT:-?}," \
			"RTT ${KZ_RTT} ms ($KZ_RTT_SRC), rate $KZ_RATE Mbit/s ($KZ_RATE_SRC)."
		for k in "${KZ_KEYS[@]}"; do
			[[ "${KZ_STATE[$k]}" == locked ]] && locked+=" $k"
		done
		((${#KZ_QDISC_IFACES[@]})) && qd=" ${KZ_QDISC_IFACES[*]}"
		printf '# qzop-qdisc:%s\n' "$qd"
		printf '# qzop-locked:%s\n' "$locked"
		printf '# qzop-unsupported: %s%s\n' "$(uname -r)" "$KZ_UNSUPPORTED"
		for k in "${KZ_KEYS[@]}"; do
			s=${KZ_STATE[$k]}
			printf '\n# %s\n' "${KZ_WHY[$k]}"
			case "$s" in
			locked) printf '# skipped, read-only here (host-locked%s): %s = %s\n' "$( ((KZ_CONTAINER)) && echo ', container')" "$k" "${KZ_T[$k]}" ;;
			absent) printf '# skipped, not present in this kernel: %s = %s\n' "$k" "${KZ_T[$k]}" ;;
			ok-locked) printf '# already at target, read-only here (not persisted): %s = %s\n' "$k" "${KZ_T[$k]}" ;;
			*) printf '%s%s = %s\n' "${KZ_PREFIX[$k]}" "$k" "${KZ_T[$k]}" ;;
			esac
		done
	} | sed 's/^# $/#/'
}

_kz_udev_match() { # IFACE -> stable udev match for it
	local i=$1 addr dp
	dp=$(readlink -f "/sys/class/net/$i" 2>/dev/null || true)
	addr=$(read_first_line "/sys/class/net/$i/address" 2>/dev/null || true)
	if [[ "$dp" != */virtual/* && "$addr" =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ && "$addr" != 00:00:00:00:00:00 ]]; then
		printf 'ATTR{address}=="%s"' "$addr"
	else
		printf 'KERNEL=="%s"' "$i"
	fi
}

# Exact-name entries from an existing txq rules file (tunnels that are down
# right now keep their rule).
_kz_txq_existing() {
	local f
	f=$(kz_path "$KZ_F_TXQ")
	[[ -f "$f" ]] || return 0
	sed -n 's/^# qzop-txq: *//p' "$f" | tr ' ' '\n' | grep '=' | grep -v '^\*=' || true
}

_kz_render_txq() {
	local i meta="*=$KZ_TXQ_BASE" body=""
	local -A seen=()
	for i in "${!KZ_TXQ[@]}"; do
		meta+=" $i=${KZ_TXQ[$i]}"
		body+="ACTION==\"add\", SUBSYSTEM==\"net\", $(_kz_udev_match "$i"), ATTR{tx_queue_len}=\"${KZ_TXQ[$i]}\""
		body+=$'\n'
		seen[$i]=1
	done
	local e n v
	while IFS= read -r e; do
		n=${e%%=*} v=${e#*=}
		[[ -n "${seen[$n]:-}" ]] && continue
		iface_exists "$n" && continue
		is_uint "$v" || continue
		meta+=" $n=$v"
		body+="ACTION==\"add\", SUBSYSTEM==\"net\", KERNEL==\"$n\", ATTR{tx_queue_len}=\"$v\""
		body+=$'\n'
	done < <(_kz_txq_existing)
	_kz_hdr "Persistent txqueuelen: applied whenever the NIC or a tunnel interface (re)appears," \
		"e.g. when backhaul recreates its TUN. Exact-interface rules come after the glob and win."
	printf '# qzop-txq: %s\n' "$meta"
	printf 'ACTION=="add", SUBSYSTEM=="net", KERNEL=="tun*|gre*|backhaul*", ATTR{tx_queue_len}="%s"\n' "$KZ_TXQ_BASE"
	printf '%s' "$body" | LC_ALL=C sort
}

_kz_render_rps() {
	local dp match
	dp=$(readlink -f "/sys/class/net/$KZ_RPS_DEV" 2>/dev/null || true)
	dp=${dp#/sys}
	if [[ -n "$dp" && "$dp" != */virtual/* ]]; then
		match="DEVPATH==\"${dp%/*}/*/queues/rx-*\""
	else
		match="DEVPATH==\"*/net/$KZ_RPS_DEV/queues/rx-*\""
	fi
	_kz_hdr "RPS/RFS: spread receive processing of $KZ_RPS_DEV across $KZ_CPUS vCPU." "Why: $KZ_RPS_WHY"
	printf '# qzop-rps: dev=%s mask=%s flow=%s\n' "$KZ_RPS_DEV" "$KZ_RPS_MASK" "$KZ_RPS_FLOW"
	printf 'ACTION=="add", SUBSYSTEM=="queues", KERNEL=="rx-*", %s, ATTR{rps_cpus}="%s", ATTR{rps_flow_cnt}="%s"\n' \
		"$match" "$KZ_RPS_MASK" "$KZ_RPS_FLOW"
}

_kz_render() {
	local u
	_kz_set_file "$KZ_F_SYSCTL" "$(_kz_render_sysctl)"
	if [[ "$KZ_BBR_MOD" == available || "$KZ_BBR_MOD" == loaded ]] && [[ "$KZ_BBR" != none ]]; then
		_kz_set_file "$KZ_F_BBR" "$(_kz_hdr "tcp_bbr is a module on this kernel: load it at boot before sysctl runs.")
tcp_bbr"
	fi
	if ((KZ_CT)); then
		if ((KZ_CT_MODULE)) && [[ -n "$KZ_CT_HASH" ]]; then
			_kz_set_file "$KZ_F_CTMOD" "$(_kz_hdr "conntrack hash buckets at module load (= nf_conntrack_max / 4).")
options nf_conntrack hashsize=$KZ_CT_HASH"
		fi
		if ((KZ_CT_MODULE)); then
			_kz_set_file "$KZ_F_CTUDEV" "$(_kz_hdr "nf_conntrack is loaded after systemd-sysctl at boot: re-apply qzop's sysctls when it appears.")
ACTION==\"add\", SUBSYSTEM==\"module\", KERNEL==\"nf_conntrack\", RUN+=\"$(kz_sysctl_bin) -q -e -p $KZ_F_SYSCTL\""
		fi
	fi
	if ((${#KZ_TXQ[@]})); then
		_kz_set_file "$KZ_F_TXQ" "$(_kz_render_txq)"
	fi
	[[ "$KZ_RPS" == on ]] && _kz_set_file "$KZ_F_RPS" "$(_kz_render_rps)"
	_kz_set_file "$KZ_F_LIMITS" "$(_kz_hdr "Open-file limits for PAM sessions (shells, cron, su)." "Services use systemd limits, see /etc/systemd/system.conf.d/99-qzop-nofile.conf.")
*    soft nofile $KZ_NOFILE
*    hard nofile $KZ_NOFILE
root soft nofile $KZ_NOFILE
root hard nofile $KZ_NOFILE"
	_kz_set_file "$KZ_F_SYSTEMD" "$(_kz_hdr "Default open-file limit for systemd services (applies to units started later).")
[Manager]
DefaultLimitNOFILE=$KZ_NOFILE"
	for u in "${KZ_UNITS[@]}"; do
		_kz_set_file "$KZ_UNIT_DIR/$u.d/$KZ_DROPIN" "$(_kz_hdr "Open-file limit for $u (was: ${KZ_UNIT_BEFORE[$u]:-unset})." \
			"Takes effect at the unit's next (re)start; qzop raised the running processes live with prlimit.")
[Service]
LimitNOFILE=$KZ_NOFILE"
	done
	return 0
}

# Significant content = non-comment lines + qzop metadata comments.
_kz_significant() { grep -v '^[[:space:]]*$' | grep -v '^#' || true; }
_kz_sig_meta() { grep -E '^[^#]|^# qzop-(qdisc|locked|txq|rps|unsupported):' | grep -v '^[[:space:]]*$' || true; }

_kz_file_differs() { # PATH CONTENT
	local f
	f=$(kz_path "$1")
	[[ -f "$f" ]] || return 0
	[[ "$(_kz_sig_meta <"$f")" != "$(_kz_sig_meta <<<"$2")" ]]
}

# ===========================================================================
# Plan
# ===========================================================================
kernel_backup_roots() {
	local p u
	for p in "$KZ_F_SYSCTL" "$KZ_F_BBR" "$KZ_F_CTMOD" "$KZ_F_CTUDEV" "$KZ_F_TXQ" "$KZ_F_RPS" \
		"$KZ_F_LIMITS" "$KZ_F_SYSTEMD"; do
		printf 'auto\t%s\t-\n' "$p"
	done
	for u in "${KZ_UNITS[@]}"; do
		printf 'auto\t%s\t-\n' "$KZ_UNIT_DIR/$u.d"
	done
	# files that hold conflicting sysctl lines we are about to comment out
	local c
	for c in "${KZ_CONFLICTS[@]}"; do
		printf 'auto\t%s\t-\n' "${c%%$'\t'*}"
	done
	return 0
}

kernel_plan() {
	_kz_args "$@"
	audit_collect "$KZ_WINDOW"
	_kz_reset
	_kz_evidence
	_kz_plan_cc
	_kz_plan_tcp
	_kz_plan_buffers
	_kz_plan_queues
	_kz_plan_conntrack
	_kz_plan_fs
	_kz_plan_rps
	_kz_plan_netdev
	_kz_plan_limits
	_kz_render

	# Conflicts: simulate boot with the rendered file in place.
	local tmp c
	tmp=$(mktemp)
	printf '%s\n' "${KZ_FILE[$KZ_F_SYSCTL]}" >"$tmp"
	KZ_CONFLICTS=()
	while IFS= read -r c; do
		[[ -n "$c" ]] && KZ_CONFLICTS+=("$c")
	done < <(kz_find_conflicts "$tmp")
	rm -f -- "$tmp"

	KZ_PLANNED=1
	_kz_print_plan
	((KZ_ACTIONS > 0)) && return 0
	return 10
}

_kz_dk() { # display key: drop the "net." prefix
	local k=${1#net.}
	printf '%s' "$k"
}

_kz_print_plan() {
	local k s i n=0 p
	KZ_ACTIONS=0
	printf '\n%s%s qzop %s - Phase 2 kernel plan (%s)%s\n' "$C_BOLD" "$QZ_HR" "$QZOP_VERSION" "$QZ_MOD_MODE" "$C_RESET"
	printf '  %sEvidence%s RAM %s (tier %s), %s vCPU, virt %s%s\n' "$C_BOLD" "$C_RESET" \
		"$(human_bytes "$((KZ_MEM_KB * 1024))")" "${KZ_TIER_LABEL[KZ_TIER]}" "$KZ_CPUS" "${KZ_VIRT:-?}" \
		"$( ((KZ_CONTAINER)) && echo " ${C_YELLOW}(container: host-locked keys are skipped)${C_RESET}")"
	printf '           RTT %s ms (%s), rate %s Mbit/s (%s)\n' "$KZ_RTT" "$KZ_RTT_SRC" "$KZ_RATE" "$KZ_RATE_SRC"
	printf '           softnet drops/squeezes in window: %s/%s, conntrack %s, BBR %s, role %s\n' \
		"$(m_get kernel/softnet_drop_window)" "$(m_get kernel/softnet_squeeze_window)" \
		"$( ((KZ_CT)) && echo "$(m_get kernel/conntrack_pct)% full" || echo off)" "$KZ_BBR" "$(m_get role/detected)"

	printf '\n  %sSysctl%s (live now -> target)\n' "$C_BOLD" "$C_RESET"
	for k in "${KZ_KEYS[@]}"; do
		s=${KZ_STATE[$k]}
		case "$s" in
		change)
			n=$((n + 1))
			printf '  %s~%s %-34s %s %s %s%s%s\n' "$C_YELLOW" "$C_RESET" "$(_kz_dk "$k")" "${KZ_BEFORE[$k]}" "$QZ_ARROW" "$C_BOLD" "${KZ_T[$k]}" "$C_RESET"
			printf '      %s%s%s\n' "$C_DIM" "${KZ_WHY[$k]}" "$C_RESET"
			;;
		ok) printf '  %s= %-34s %s (already)%s\n' "$C_DIM" "$(_kz_dk "$k")" "${KZ_T[$k]}" "$C_RESET" ;;
		ok-locked) printf '  %s= %-34s %s (already; host-locked, not persisted)%s\n' "$C_DIM" "$(_kz_dk "$k")" "${KZ_T[$k]}" "$C_RESET" ;;
		locked) printf '  %s- %-34s %s  [SKIP host-locked, would be %s]%s\n' "$C_DIM" "$(_kz_dk "$k")" "${KZ_BEFORE[$k]}" "${KZ_T[$k]}" "$C_RESET" ;;
		absent) printf '  %s- %-34s [SKIP not in this kernel]%s\n' "$C_DIM" "$(_kz_dk "$k")" "$C_RESET" ;;
		esac
	done
	KZ_ACTIONS=$((KZ_ACTIONS + n))

	printf '\n  %sLive actions%s (no service restarts)\n' "$C_BOLD" "$C_RESET"
	local any=0
	if [[ "$KZ_BBR" == load ]]; then
		printf '  ~ modprobe tcp_bbr\n'
		any=1 KZ_ACTIONS=$((KZ_ACTIONS + 1))
	fi
	for i in "${!KZ_TXQ[@]}"; do
		if [[ "${KZ_TXQ[$i]}" != "${KZ_TXQ_BEFORE[$i]}" ]]; then
			printf '  ~ txqueuelen %-10s %s %s %s  %s(%s)%s\n' "$i" "${KZ_TXQ_BEFORE[$i]}" "$QZ_ARROW" "${KZ_TXQ[$i]}" "$C_DIM" "${KZ_TXQ_WHY[$i]}" "$C_RESET"
			any=1 KZ_ACTIONS=$((KZ_ACTIONS + 1))
		fi
	done
	for i in "${KZ_QDISC_IFACES[@]}"; do
		case "${KZ_QD_BEFORE[$i]}" in fq | mq:fq) continue ;; esac
		printf '  ~ qdisc      %-10s %s %s %s\n' "$i" "${KZ_QD_BEFORE[$i]}" "$QZ_ARROW" "$([[ ${KZ_QD_BEFORE[$i]} == mq:* ]] && echo mq:fq || echo fq)"
		any=1 KZ_ACTIONS=$((KZ_ACTIONS + 1))
	done
	if [[ "$KZ_RPS" == on ]]; then
		local q need=0
		for q in "${!KZ_RPS_BEFORE[@]}"; do
			[[ "$(kz_mask_norm "${KZ_RPS_BEFORE[$q]%%/*}")" != "$(kz_mask_norm "$KZ_RPS_MASK")" || "${KZ_RPS_BEFORE[$q]#*/}" != "$KZ_RPS_FLOW" ]] && need=1
		done
		if ((need)); then
			printf '  ~ RPS/RFS    %-10s rps_cpus=%s rps_flow_cnt=%s  %s(%s)%s\n' "$KZ_RPS_DEV" "$KZ_RPS_MASK" "$KZ_RPS_FLOW" "$C_DIM" "$KZ_RPS_WHY" "$C_RESET"
			any=1 KZ_ACTIONS=$((KZ_ACTIONS + 1))
		fi
	else
		printf '  %s= RPS off: %s%s\n' "$C_DIM" "$KZ_RPS_WHY" "$C_RESET"
	fi
	if [[ -n "$KZ_CT_HASH" ]] && ! kz_writable net.netfilter.nf_conntrack_buckets; then
		local hcur
		hcur=$(read_first_line /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || echo 0)
		if is_uint "$hcur" && ((hcur < KZ_CT_HASH)); then
			printf '  ~ conntrack hashsize %s %s %s\n' "$hcur" "$QZ_ARROW" "$KZ_CT_HASH"
			any=1 KZ_ACTIONS=$((KZ_ACTIONS + 1))
		fi
	fi
	for p in "${KZ_PIDS[@]}"; do
		printf '  ~ prlimit    %-10s pid %s nofile %s %s %s:%s\n' "${KZ_PID_NAME[$p]}" "$p" "${KZ_PID_BEFORE[$p]}" "$QZ_ARROW" "$KZ_NOFILE" "$KZ_NOFILE"
		any=1 KZ_ACTIONS=$((KZ_ACTIONS + 1))
	done
	((any)) || printf '  %s= none needed%s\n' "$C_DIM" "$C_RESET"
	for s in "${KZ_QDISC_SKIP[@]}"; do
		printf '  %s- %s%s\n' "$C_DIM" "$s" "$C_RESET"
	done

	printf '\n  %sPersistent files%s\n' "$C_BOLD" "$C_RESET"
	for p in "${KZ_FILE_ORDER[@]}"; do
		if [[ ! -f "$(kz_path "$p")" ]]; then
			printf '  + %s\n' "$p"
			KZ_ACTIONS=$((KZ_ACTIONS + 1))
		elif _kz_file_differs "$p" "${KZ_FILE[$p]}"; then
			printf '  ~ %s\n' "$p"
			KZ_ACTIONS=$((KZ_ACTIONS + 1))
		else
			printf '  %s= %s (up to date)%s\n' "$C_DIM" "$p" "$C_RESET"
		fi
	done
	for k in "${!KZ_UNIT_BEFORE[@]}"; do
		[[ " ${KZ_UNITS[*]} " == *" $k "* ]] && continue
		printf '  %s= %s LimitNOFILE already %s%s\n' "$C_DIM" "$k" "${KZ_UNIT_BEFORE[$k]}" "$C_RESET"
	done

	if ((${#KZ_CONFLICTS[@]})); then
		printf '\n  %sBoot-order conflicts%s (applied after 99-qzop-net.conf, would undo it at boot)\n' "$C_BOLD" "$C_RESET"
		local f ln ck cv
		for c in "${KZ_CONFLICTS[@]}"; do
			IFS=$'\t' read -r f ln ck cv _ <<<"$c"
			if kz_conflict_editable "$f"; then
				printf '  ~ %s:%s  %s = %s  %s(will be commented out, rollback restores it)%s\n' "$f" "$ln" "$ck" "$cv" "$C_DIM" "$C_RESET"
				KZ_ACTIONS=$((KZ_ACTIONS + 1))
			else
				printf '  %s! %s:%s  %s = %s  (package-owned: cannot neutralise; verify will warn)%s\n' "$C_YELLOW" "$f" "$ln" "$ck" "$cv" "$C_RESET"
			fi
		done
	fi
	for s in "${KZ_NOTES[@]}"; do
		printf '  %sNOTE%s %s\n' "$C_CYAN" "$C_RESET" "$s"
	done
	printf '\n'
	return 0
}

# ===========================================================================
# Apply (snapshot already taken by the runner)
# ===========================================================================
_kz_apply_cc() {
	[[ "$KZ_BBR" == load ]] || return 0
	if run_to 15 modprobe tcp_bbr 2>/dev/null && [[ " $(kz_live net.ipv4.tcp_available_congestion_control) " == *" bbr "* ]]; then
		log_ok "tcp_bbr loaded"
	else
		log_warn "modprobe tcp_bbr failed: keeping the current congestion control"
		KZ_STATE[net.ipv4.tcp_congestion_control]=absent
		KZ_UNSUPPORTED+=" net.ipv4.tcp_congestion_control"
		unset 'KZ_FILE[$KZ_F_BBR]'
		_kz_set_file "$KZ_F_SYSCTL" "$(_kz_render_sysctl)"
	fi
	return 0
}

_kz_apply_conflicts() {
	local c f ln
	local -A byfile=()
	for c in "${KZ_CONFLICTS[@]}"; do
		IFS=$'\t' read -r f ln _ <<<"$c"
		kz_conflict_editable "$f" || continue
		byfile[$f]+="$ln "
	done
	for f in "${!byfile[@]}"; do
		if kz_disable_lines "$f" "${byfile[$f]}"; then
			log_ok "neutralised conflicting line(s) ${byfile[$f]}in $f"
		else
			log_error "could not edit $f"
			return 1
		fi
	done
	return 0
}

_kz_apply_files() {
	local p f mode=0644
	for p in "${KZ_FILE_ORDER[@]}"; do
		[[ -n "${KZ_FILE[$p]+x}" ]] || continue
		f=$(kz_path "$p")
		if [[ -f "$f" ]] && ! _kz_file_differs "$p" "${KZ_FILE[$p]}"; then
			# only evidence comments differ: keep the file (and its mtime) as is
			continue
		fi
		if printf '%s\n' "${KZ_FILE[$p]}" | qz_write_file "$f" "$mode"; then
			log_ok "wrote $p"
		else
			log_error "could not write $p"
			return 1
		fi
	done
	return 0
}

_kz_apply_sysctl() {
	local k rc locked=0 errors=0
	for k in "${KZ_KEYS[@]}"; do
		[[ "${KZ_STATE[$k]}" == change ]] || continue
		rc=0
		kz_sysctl_write "$k" "${KZ_T[$k]}" || rc=$?
		case "$rc" in
		0) log_debug "sysctl $k = ${KZ_T[$k]}" ;;
		3)
			KZ_STATE[$k]=locked
			locked=$((locked + 1))
			log_warn "sysctl $k is read-only here (host-locked): skipped"
			;;
		*)
			case "$k" in
			net.ipv4.tcp_congestion_control | net.core.default_qdisc)
				# unsupported by this kernel: keep the current algorithm
				KZ_STATE[$k]=absent
				KZ_UNSUPPORTED+=" $k"
				locked=$((locked + 1))
				[[ "$k" == net.core.default_qdisc ]] && KZ_QDISC_IFACES=()
				log_warn "kernel rejected $k = ${KZ_T[$k]} ($KZ_LAST_ERR): keeping '$(kz_live "$k" || echo '?')'"
				;;
			*)
				log_error "sysctl $k = ${KZ_T[$k]}: $KZ_LAST_ERR"
				errors=$((errors + 1))
				;;
			esac
			;;
		esac
	done
	if ((locked)); then
		# keep the persisted file free of keys that would fail at boot
		_kz_set_file "$KZ_F_SYSCTL" "$(_kz_render_sysctl)"
		printf '%s\n' "${KZ_FILE[$KZ_F_SYSCTL]}" | qz_write_file "$(kz_path "$KZ_F_SYSCTL")" 0644
	fi
	((errors == 0))
}

_kz_apply_netdev() {
	local i errors=0 out rerender=0
	local -a keep=()
	if [[ -n "$KZ_CT_HASH" ]] && ! kz_writable net.netfilter.nf_conntrack_buckets && [[ -w /sys/module/nf_conntrack/parameters/hashsize ]]; then
		local hcur
		hcur=$(read_first_line /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || echo 0)
		if ((hcur < KZ_CT_HASH)); then
			if printf '%s\n' "$KZ_CT_HASH" >/sys/module/nf_conntrack/parameters/hashsize 2>/dev/null; then
				log_ok "conntrack hashsize $hcur -> $KZ_CT_HASH"
			else
				log_warn "could not resize the conntrack hash"
			fi
		fi
	fi
	for i in "${!KZ_TXQ[@]}"; do
		[[ "${KZ_TXQ[$i]}" == "${KZ_TXQ_BEFORE[$i]}" ]] && continue
		if printf '%s\n' "${KZ_TXQ[$i]}" >"/sys/class/net/$i/tx_queue_len" 2>/dev/null ||
			run_to 10 ip link set dev "$i" txqueuelen "${KZ_TXQ[$i]}" 2>/dev/null; then
			log_ok "txqueuelen $i ${KZ_TXQ_BEFORE[$i]} -> ${KZ_TXQ[$i]}"
		else
			# not fatal: keep the persisted rules consistent with what is live
			log_warn "kernel refused txqueuelen on $i: left at ${KZ_TXQ_BEFORE[$i]}"
			unset 'KZ_TXQ[$i]'
			rerender=1
		fi
	done
	if have tc && [[ "$(kz_live net.core.default_qdisc || true)" == fq ]]; then
		for i in "${KZ_QDISC_IFACES[@]}"; do
			case "${KZ_QD_BEFORE[$i]}" in
			fq | mq:fq)
				keep+=("$i")
				continue
				;;
			esac
			if [[ "${KZ_QD_BEFORE[$i]}" == mq:* ]]; then
				# a fresh mq root creates one default_qdisc (fq) child per TX queue
				out=$(run_to 10 tc qdisc replace dev "$i" root handle 1: mq 2>&1) || true
			else
				out=$(run_to 10 tc qdisc replace dev "$i" root fq 2>&1) || true
			fi
			case "$(bk_root_qdisc "$i")" in
			fq | mq:fq)
				log_ok "qdisc $i ${KZ_QD_BEFORE[$i]} -> $(bk_root_qdisc "$i")"
				keep+=("$i")
				;;
			*)
				# BBR paces internally (>= 4.13): fq is an improvement, not a requirement
				log_warn "qdisc on $i stays $(bk_root_qdisc "$i") ${out:+($out)}: BBR still paces internally"
				rerender=1
				;;
			esac
		done
		KZ_QDISC_IFACES=("${keep[@]}")
	fi
	if [[ "$KZ_RPS" == on ]]; then
		local q
		for q in /sys/class/net/"$KZ_RPS_DEV"/queues/rx-*; do
			printf '%s\n' "$KZ_RPS_MASK" >"$q/rps_cpus" 2>/dev/null || errors=$((errors + 1))
			printf '%s\n' "$KZ_RPS_FLOW" >"$q/rps_flow_cnt" 2>/dev/null || errors=$((errors + 1))
		done
		if ((errors)); then
			log_error "could not set RPS/RFS on $KZ_RPS_DEV"
		else
			log_ok "RPS/RFS on $KZ_RPS_DEV: rps_cpus=$KZ_RPS_MASK rps_flow_cnt=$KZ_RPS_FLOW"
		fi
	fi
	if ((rerender)); then
		_kz_set_file "$KZ_F_SYSCTL" "$(_kz_render_sysctl)"
		printf '%s\n' "${KZ_FILE[$KZ_F_SYSCTL]}" | qz_write_file "$(kz_path "$KZ_F_SYSCTL")" 0644
		if ((${#KZ_TXQ[@]})); then
			_kz_render_txq | qz_write_file "$(kz_path "$KZ_F_TXQ")" 0644
		fi
	fi
	return "$errors"
}

_kz_apply_services() {
	if kz_udev_running; then
		if run_to 30 udevadm control --reload 2>/dev/null; then
			log_ok "udev rules reloaded (no re-trigger)"
		else
			log_warn "udevadm control --reload failed"
		fi
	fi
	if has_systemd; then
		# Re-reads unit drop-ins and system.conf.d; does NOT restart any unit.
		if run_to 60 systemctl daemon-reload; then
			log_ok "systemd daemon-reload (no unit restarted)"
		else
			log_warn "systemctl daemon-reload failed"
		fi
	fi
	local p
	for p in "${KZ_PIDS[@]}"; do
		[[ -d /proc/$p ]] || continue
		if have prlimit && run_to 5 prlimit --pid "$p" --nofile="$KZ_NOFILE:$KZ_NOFILE" 2>/dev/null; then
			log_ok "prlimit ${KZ_PID_NAME[$p]} (pid $p): nofile ${KZ_PID_BEFORE[$p]} -> $KZ_NOFILE:$KZ_NOFILE (live, no restart)"
		else
			log_warn "could not raise the live limit of ${KZ_PID_NAME[$p]} (pid $p): applies at its next restart"
		fi
	done
	return 0
}

kernel_apply() {
	((KZ_PLANNED)) || die "kernel_apply without a plan"
	_kz_apply_cc
	_kz_apply_conflicts || return 1
	_kz_apply_files || return 1
	_kz_apply_sysctl || return 1
	_kz_apply_netdev || return 1
	_kz_apply_services
	return 0
}

# ===========================================================================
# Verify: persisted qzop state vs live kernel (closed loop)
# ===========================================================================
KZ_V_FAIL=0 KZ_V_WARN=0
_kz_vrow() { # SETTING BEFORE LIVE BOOT STATUS [detail]
	local st=$5 col=$C_GREEN
	case "$st" in
	FAIL)
		col=$C_RED
		KZ_V_FAIL=$((KZ_V_FAIL + 1))
		;;
	WARN)
		col=$C_YELLOW
		KZ_V_WARN=$((KZ_V_WARN + 1))
		;;
	SKIP | INFO) col=$C_DIM ;;
	esac
	printf '  %-32s %-22s %-22s %-5s %s%-4s%s%s\n' "${1:0:32}" "${2:0:22}" "${3:0:22}" "$4" "$col" "$st" "$C_RESET" \
		"${6:+  $C_DIM$6$C_RESET}"
}

_kz_v_sysctl() {
	local f k t live b src _f _n
	f=$(kz_path "$KZ_F_SYSCTL")
	kz_boot_simulate ""
	while IFS=$'\t' read -r _f _n k t; do
		local before=${KZ_BEFORE[$k]:--}
		if ! live=$(kz_live "$k"); then
			_kz_vrow "$(_kz_dk "$k")" "$before" "n/a" "-" SKIP "not present now (module unloaded?)"
			continue
		fi
		b="ok" src=""
		if [[ "${KZ_BOOT_VAL[$k]:-}" != "$t" ]]; then
			b="NO" src=${KZ_BOOT_SRC[$k]:-?}
		fi
		if [[ "$live" != "$t" ]]; then
			_kz_vrow "$(_kz_dk "$k")" "$before" "$live" "$b" FAIL "target $t"
		elif [[ "$b" == NO ]]; then
			if [[ "$src" == "$QZOP_KZ_ROOT"/etc/* ]]; then
				_kz_vrow "$(_kz_dk "$k")" "$before" "$live" "$b" FAIL "boot: overridden by $src"
			else
				_kz_vrow "$(_kz_dk "$k")" "$before" "$live" "$b" WARN "boot: overridden by package file $src"
			fi
		else
			_kz_vrow "$(_kz_dk "$k")" "$before" "$live" "$b" OK
		fi
	done < <(_kz_parse_sysctl "$f")
	local locked
	locked=$(sed -n 's/^# qzop-locked: *//p' "$f" 2>/dev/null | head -n1)
	for k in $locked; do
		_kz_vrow "$(_kz_dk "$k")" "${KZ_BEFORE[$k]:--}" "$(kz_live "$k" || echo n/a)" "-" SKIP "host-locked"
	done
	return 0
}

_kz_v_qdisc() {
	local f i q
	f=$(kz_path "$KZ_F_SYSCTL")
	for i in $(sed -n 's/^# qzop-qdisc: *//p' "$f" 2>/dev/null | head -n1); do
		iface_exists "$i" || {
			_kz_vrow "qdisc $i" "${KZ_QD_BEFORE[$i]:--}" "absent" "-" SKIP "interface is down/gone"
			continue
		}
		q=$(bk_root_qdisc "$i")
		case "$q" in
		fq | mq:fq) _kz_vrow "qdisc $i" "${KZ_QD_BEFORE[$i]:--}" "$q" "dflt" OK ;;
		*) _kz_vrow "qdisc $i" "${KZ_QD_BEFORE[$i]:--}" "$q" "dflt" FAIL "expected fq (tc qdisc show dev $i)" ;;
		esac
	done
	return 0
}

_kz_v_txq() {
	local f e n v live
	f=$(kz_path "$KZ_F_TXQ")
	[[ -f "$f" ]] || return 0
	local udev_b="ok"
	kz_udev_running || udev_b="n/a"
	for e in $(sed -n 's/^# qzop-txq: *//p' "$f" | head -n1); do
		n=${e%%=*} v=${e#*=}
		if [[ "$n" == "*" ]]; then
			local d
			for d in /sys/class/net/tun* /sys/class/net/gre* /sys/class/net/backhaul*; do
				[[ -e "$d" ]] || continue
				n=${d##*/}
				grep -q "^# qzop-txq:.* $n=" "$f" && continue
				live=$(read_first_line "$d/tx_queue_len" 2>/dev/null || echo 0)
				((live == 0)) && continue
				if ((live >= v)); then
					_kz_vrow "txqueuelen $n (glob)" "-" "$live" "$udev_b" OK
				else
					_kz_vrow "txqueuelen $n (glob)" "-" "$live" "$udev_b" WARN "created before the rule? next (re)creation gets $v"
				fi
			done
			continue
		fi
		if ! iface_exists "$n"; then
			_kz_vrow "txqueuelen $n" "${KZ_TXQ_BEFORE[$n]:--}" "absent" "$udev_b" SKIP "rule kept for when it returns"
			continue
		fi
		live=$(read_first_line "/sys/class/net/$n/tx_queue_len" 2>/dev/null || echo 0)
		if ((live >= v)); then
			_kz_vrow "txqueuelen $n" "${KZ_TXQ_BEFORE[$n]:--}" "$live" "$udev_b" OK
		else
			_kz_vrow "txqueuelen $n" "${KZ_TXQ_BEFORE[$n]:--}" "$live" "$udev_b" FAIL "target $v"
		fi
	done
	return 0
}

_kz_v_rps() {
	local f meta dev mask flow q m fc
	f=$(kz_path "$KZ_F_RPS")
	[[ -f "$f" ]] || return 0
	meta=$(sed -n 's/^# qzop-rps: *//p' "$f" | head -n1)
	dev=$(sed -n 's/.*dev=\([^ ]*\).*/\1/p' <<<"$meta")
	mask=$(sed -n 's/.*mask=\([^ ]*\).*/\1/p' <<<"$meta")
	flow=$(sed -n 's/.*flow=\([^ ]*\).*/\1/p' <<<"$meta")
	iface_exists "$dev" || return 0
	for q in /sys/class/net/"$dev"/queues/rx-*; do
		m=$(read_first_line "$q/rps_cpus" 2>/dev/null || echo 0)
		fc=$(read_first_line "$q/rps_flow_cnt" 2>/dev/null || echo 0)
		if [[ "$(kz_mask_norm "$m")" == "$(kz_mask_norm "$mask")" && "$fc" == "$flow" ]]; then
			_kz_vrow "rps $dev/${q##*/}" "${KZ_RPS_BEFORE[${q##*/}]:--}" "$(kz_mask_norm "$m")/$fc" "udev" OK
		else
			_kz_vrow "rps $dev/${q##*/}" "${KZ_RPS_BEFORE[${q##*/}]:--}" "$(kz_mask_norm "$m")/$fc" "udev" FAIL "target $mask/$flow"
		fi
	done
	return 0
}

_kz_v_udev_syntax() {
	local f bad=0 l
	for f in "$(kz_path "$KZ_F_TXQ")" "$(kz_path "$KZ_F_RPS")" "$(kz_path "$KZ_F_CTUDEV")"; do
		[[ -f "$f" ]] || continue
		bad=0
		while IFS= read -r l; do
			[[ -z "$l" || "$l" == \#* ]] && continue
			[[ "$l" =~ ^ACTION==\"add\",\ SUBSYSTEM==\"[a-z]+\",\ .*(ATTR\{[a-z_]+\}=\"[^\"]+\"|RUN\+=\"[^\"]+\")$ ]] || bad=1
		done <"$f"
		if ((bad == 0)) && have udevadm && udevadm verify --help >/dev/null 2>&1; then
			local vout
			if ! vout=$(run_to 10 udevadm verify --no-style "$f" 2>&1); then
				# older udevadm (< 254) has no --no-style
				[[ "$vout" =~ (unrecognized|invalid|unknown)\ option ]] && vout=$(run_to 10 udevadm verify "$f" 2>&1) || bad=1
			fi
		fi
		if ((bad)); then
			_kz_vrow "udev ${f##*/}" "-" "syntax error" "-" FAIL
		elif kz_udev_running; then
			_kz_vrow "udev ${f##*/}" "-" "loaded" "yes" OK
		else
			_kz_vrow "udev ${f##*/}" "-" "valid" "n/a" WARN "udev not running (container): no re-apply on device add"
		fi
	done
	return 0
}

_kz_v_limits() {
	local f u v p nf
	f=$(kz_path "$KZ_F_LIMITS")
	if [[ -f "$f" ]] && grep -q "nofile $KZ_NOFILE" "$f"; then
		_kz_vrow "limits.d nofile (PAM)" "-" "$KZ_NOFILE" "file" OK
	else
		_kz_vrow "limits.d nofile (PAM)" "-" "missing" "-" FAIL
	fi
	if has_systemd && [[ -z "$QZOP_KZ_ROOT" ]]; then
		v=$(run_to 5 systemctl show -p DefaultLimitNOFILE --value 2>/dev/null || true)
		if kz_nofile_ok "$v"; then
			_kz_vrow "systemd DefaultLimitNOFILE" "-" "$v" "file" OK
		else
			_kz_vrow "systemd DefaultLimitNOFILE" "-" "${v:-?}" "file" WARN "manager picks it up at daemon-reexec/reboot"
		fi
	else
		_kz_vrow "systemd DefaultLimitNOFILE" "-" "n/a" "file" SKIP "systemd not running"
	fi
	for f in "$QZOP_KZ_ROOT$KZ_UNIT_DIR"/*.service.d/"$KZ_DROPIN"; do
		[[ -f "$f" ]] || continue
		u=${f%/*}
		u=${u##*/}
		u=${u%.d}
		if has_systemd && [[ -z "$QZOP_KZ_ROOT" ]]; then
			v=$(run_to 5 systemctl show "$u" -p LimitNOFILE --value 2>/dev/null || true)
			if kz_nofile_ok "$v"; then
				_kz_vrow "LimitNOFILE ${u%.service}" "${KZ_UNIT_BEFORE[$u]:--}" "$v" "file" OK
			else
				_kz_vrow "LimitNOFILE ${u%.service}" "${KZ_UNIT_BEFORE[$u]:--}" "${v:-?}" "file" FAIL "systemd did not load the drop-in"
			fi
		else
			_kz_vrow "LimitNOFILE ${u%.service}" "${KZ_UNIT_BEFORE[$u]:--}" "drop-in" "file" SKIP "systemd not running"
		fi
	done
	# live processes (raised with prlimit; a restart would also pick it up)
	local -a pids=()
	mapfile -t pids < <({
		mx_find_pids '^(x-ui|xray|xray-linux.*)$'
		mx_find_pids '^[Bb]ackhaul'
	} 2>/dev/null | sort -un)
	for p in "${pids[@]}"; do
		nf=$(kz_pid_nofile "$p")
		[[ -n "$nf" ]] || continue
		local soft hard
		read -r soft hard <<<"$nf"
		if kz_nofile_ok "$soft" && kz_nofile_ok "$hard"; then
			_kz_vrow "nofile $(mx_pid_comm "$p") ($p)" "${KZ_PID_BEFORE[$p]:--}" "$soft/$hard" "-" OK
		else
			_kz_vrow "nofile $(mx_pid_comm "$p") ($p)" "${KZ_PID_BEFORE[$p]:--}" "$soft/$hard" "-" WARN "raised at the next service restart"
		fi
	done
	return 0
}

_kz_v_health() {
	# BBR adoption: existing sockets keep the CC they were created with.
	if have ss && [[ "$(kz_live net.ipv4.tcp_congestion_control || true)" == bbr ]]; then
		local cnt
		cnt=$(run_to 15 ss -tniH state established 2>/dev/null |
			awk '/^[^ \t]/ { n++ } /[ \t]bbr[ \t]/ { b++ } END { printf "%d/%d\n", b, n }' || echo "0/0")
		_kz_vrow "sockets on bbr" "-" "$cnt" "-" INFO "new connections use bbr; existing ones keep their CC"
	fi
	# never break SSH: the default route and its NIC must still be up
	if [[ -n "$DEFAULT_NIC" ]]; then
		local st
		st=$(read_first_line "/sys/class/net/$DEFAULT_NIC/operstate" 2>/dev/null || echo unknown)
		if [[ "$st" == up || "$st" == unknown ]] && ip -o route show default 2>/dev/null | grep -q .; then
			_kz_vrow "default route via $DEFAULT_NIC" "-" "$st" "-" OK
		else
			_kz_vrow "default route via $DEFAULT_NIC" "-" "$st" "-" FAIL "connectivity at risk"
		fi
	fi
	# tunnels that were healthy before must still run (we restarted nothing)
	local id pid v
	for id in "${BH_IDS[@]}"; do
		pid=${BH[$id/pid]:-}
		v=$(m_get "backhaul/$id/verdict")
		[[ -n "$pid" && "$v" =~ ^(LIVE|IDLE)$ ]] || continue
		if [[ -d /proc/$pid ]]; then
			_kz_vrow "tunnel ${id%.service}" "$v" "running" "-" OK
		else
			_kz_vrow "tunnel ${id%.service}" "$v" "pid $pid gone" "-" FAIL "tunnel process died during apply"
		fi
	done
	return 0
}

kernel_verify() {
	local f
	f=$(kz_path "$KZ_F_SYSCTL")
	if [[ ! -f "$f" ]]; then
		log_warn "kernel tuning is not applied (no $KZ_F_SYSCTL). Plan it with: qzop --tune-kernel --dry-run"
		return 2
	fi
	if ((!KZ_PLANNED)); then
		# standalone verify: discover the default NIC / tunnels for health rows
		# shellcheck disable=SC2034  # profiler globals
		AUDIT_SILENT=1
		mx_proc_scan
		# shellcheck disable=SC2034
		mapfile -t BH_PIDS < <(mx_find_pids '^[Bb]ackhaul')
		discover_backhaul
		DEFAULT_NIC=$(ip -o route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}' || true)
	fi
	KZ_V_FAIL=0 KZ_V_WARN=0
	printf '\n%s%s Phase 2 verify: persisted qzop state vs live kernel%s\n' "$C_BOLD" "$QZ_HR" "$C_RESET"
	printf '  %s%-32s %-22s %-22s %-5s %s%s\n' "$C_DIM" SETTING BEFORE "LIVE (read back)" BOOT STATUS "$C_RESET"
	_kz_v_sysctl
	_kz_v_qdisc
	_kz_v_txq
	_kz_v_rps
	_kz_v_udev_syntax
	_kz_v_limits
	_kz_v_health
	printf '  %sBOOT: ok = boot-order simulation of every sysctl.d file yields the live value%s\n' "$C_DIM" "$C_RESET"
	if ((KZ_V_FAIL)); then
		log_error "verify: $KZ_V_FAIL check(s) failed, $KZ_V_WARN warning(s)"
		return 1
	fi
	if ((KZ_V_WARN)); then
		log_ok "verify: all checks passed ($KZ_V_WARN warning(s))"
	else
		log_ok "verify: all checks passed"
	fi
	return 0
}

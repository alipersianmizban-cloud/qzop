#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2153,SC2034  # SC2034: KZ_* options read by 21-kernel-net.sh; BH_IDS, BH, TUN_IFACES, DEFAULT_NIC ... come from lib/profiler.sh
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
#   /etc/systemd/system/<unit>.service.d/99-qzop.conf  LimitNOFILE (x-ui, backhaul*),
#                                                and for tunnels the start hook
#   /etc/systemd/system/qzop-reassert@.service   that hook (lib/reassert.sh)
#   /etc/qzop/99-qzop-rpstun.tsv                 opt-in RPS on single tunnels
# fq flow_limit, UDP buffers, orphans and RPS on a TUN: 21-kernel-net.sh
# ---------------------------------------------------------------------------
qz_module_register kernel 2 --tune-kernel ready "Adaptive kernel / socket / conntrack / limits / NIC+TUN tuner"

KZ_NOFILE=1048576     # hard limit everywhere; soft limit for x-ui/backhaul units
KZ_SOFT_FLOOR=1024    # global soft limit floor (select()-based tools stay safe)
KZ_PORTS_LO=10240     # widest ephemeral range we open on a busy exit node
KZ_PORTS_MIN_CONC=1000
KZ_RESERVED_MAX=3800  # bytes: ip_local_reserved_ports must fit one procfs page (4096)
KZ_NOTSENT_LOWAT=131072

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
	r_kz_mask "${1:-}"
	echo "$REPLY"
}
r_kz_mask() { # the same -> REPLY
	REPLY=${1,,}
	REPLY=${REPLY//,/}
	REPLY=${REPLY#"${REPLY%%[!0]*}"}
	REPLY=${REPLY:-0}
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
	r_kz_norm "$1"
	printf '%s\n' "$REPLY"
}
r_kz_norm() { # the same -> REPLY: no process, a verify needs it for every key
	REPLY=${1//$'\t'/ }
	while [[ "$REPLY" == *'  '* ]]; do REPLY=${REPLY//  / }; done
	REPLY=${REPLY# }
	REPLY=${REPLY% }
}

# kz_ports_canon TOKENS... -> the kernel's canonical form of a port set
# ("a-b,c": sorted, de-duplicated, adjacent ports merged), exactly as
# /proc/sys/net/ipv4/ip_local_reserved_ports prints it. Tokens are N or N-M,
# separated by commas or spaces; anything else is ignored.
kz_ports_canon() {
	printf '%s\n' "$*" | tr -c '0-9-' '\n' | awk -F- '
		/^[0-9]+(-[0-9]+)?$/ {
			lo = $1 + 0; hi = (NF > 1 ? $2 + 0 : lo)
			if (hi < lo) { t = lo; lo = hi; hi = t }
			if (hi > 65535) hi = 65535
			for (p = lo; p <= hi; p++) seen[p] = 1
		}
		END {
			out = ""; start = -1; prev = -2
			for (p = 0; p <= 65536; p++) {
				if (p <= 65535 && (p in seen)) {
					if (start < 0) start = p
					prev = p
					continue
				}
				if (start >= 0) {
					out = out (out == "" ? "" : ",") (start == prev ? start : start "-" prev)
					start = -1
				}
			}
			print out
		}'
}

# kz_rtt_values < ss -ti output -> one RTT (ms) per line ("minrtt:" excluded)
kz_rtt_values() { grep -oE '(^|[[:space:]])rtt:[0-9.]+' | sed 's/.*rtt://' || true; }

# kz_pct_stats < numbers -> "count p50 p90" ("0 0 0" when empty)
kz_pct_stats() {
	sort -n | awk '{ a[NR] = $1 } END {
		if (NR == 0) { print "0 0 0"; exit }
		i50 = int(NR * 0.5); if (i50 < 1) i50 = 1
		i90 = int(NR * 0.9); if (i90 < 1) i90 = 1
		print NR, a[i50], a[i90] }'
}

# kz_ping_max < ping output -> max RTT in ms (iputils and busybox formats)
kz_ping_max() {
	awk -F'= ' '/min\/avg\/max/ { split($2, a, "/"); sub(/[^0-9.].*/, "", a[3]); print a[3]; exit }'
}

# Highest soft nofile an admin already gives "*"/root sessions in
# limits.conf / limits.d (qzop's own file excluded): we never lower it.
kz_limits_soft_existing() {
	local f
	local -a files=("$(kz_path /etc/security/limits.conf)")
	for f in "$(kz_path /etc/security/limits.d)"/*.conf; do
		[[ -f "$f" && "$f" != "$(kz_path "$KZ_F_LIMITS")" ]] && files+=("$f")
	done
	awk '$1 !~ /^#/ && ($1 == "*" || $1 == "root") && ($2 == "soft" || $2 == "-") && $3 == "nofile" && $4 ~ /^[0-9]+$/ {
		if ($4 + 0 > m) m = $4 + 0 } END { if (m > 0) print m }' "${files[@]}" 2>/dev/null || true
}

# Soft part of the DefaultLimitNOFILE systemd would use without qzop
# (system.conf, then system.conf.d/*.conf in order; the last one wins).
kz_systemd_soft_existing() {
	local f
	local -a files=("$(kz_path /etc/systemd/system.conf)")
	for f in "$(kz_path /etc/systemd/system.conf.d)"/*.conf; do
		[[ -f "$f" && "$f" != "$(kz_path "$KZ_F_SYSTEMD")" ]] && files+=("$f")
	done
	awk -F= '/^[[:space:]]*DefaultLimitNOFILE[[:space:]]*=/ { x = $2; gsub(/[[:space:]]/, "", x); sub(/:.*/, "", x); v = x }
		END { if (v ~ /^[0-9]+$/) print v }' "${files[@]}" 2>/dev/null || true
}

# kz_soft_target EXISTING -> max(KZ_SOFT_FLOOR, existing) capped at KZ_NOFILE
kz_soft_target() {
	local v=$KZ_SOFT_FLOOR
	is_uint "${1:-}" && (($1 > v)) && v=$1
	((v > KZ_NOFILE)) && v=$KZ_NOFILE
	echo "$v"
}

# ===========================================================================
# sysctl boot-order simulation and conflict detection
# ===========================================================================
# _kz_parse_sysctl FILE... -> "file<TAB>lineno<TAB>key<TAB>value" per assignment
_kz_parse_sysctl() {
	awk '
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
		printf "%s\t%d\t%s\t%s\n", FILENAME, FNR, k, v
	}' "$@" 2>/dev/null || true
}

# kz_sysctl_files [VIRTUAL_OURS] -> files in application order. When given,
# VIRTUAL_OURS stands in for our own (not yet written) 99-qzop-net.conf.
kz_sysctl_files() {
	local virt=${1:-} d f b ours
	ours=${KZ_F_SYSCTL##*/}
	local -A seen=()
	local -a list=()
	local -a dirs
	local i j LC_ALL=C # sorted by bytes, as systemd-sysctl does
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
	for ((i = 1; i < ${#list[@]}; i++)); do
		f=${list[i]}
		for ((j = i; j > 0; j--)); do
			[[ "${list[j - 1]%%$'\t'*}" > "${f%%$'\t'*}" ]] || break
			list[j]=${list[j - 1]}
		done
		list[j]=$f
	done
	if ((${#list[@]})); then printf '%s\n' "${list[@]#*$'\t'}"; fi
	# /etc/sysctl.conf is no part of sysctl.d. Ubuntu 24.04 links it there
	# (99-sysctl.conf, after 99-qzop-net.conf) and `sysctl -p` reads it as well:
	# it wins. Ubuntu 26.04 has no such link: nothing reads it at boot.
	[[ -f "$QZOP_KZ_ROOT/etc/sysctl.conf" ]] || return 0
	for f in "${list[@]#*$'\t'}"; do
		if [[ -L "$f" && "$f" -ef "$QZOP_KZ_ROOT/etc/sysctl.conf" ]]; then
			printf '%s\n' "$QZOP_KZ_ROOT/etc/sysctl.conf"
			break
		fi
	done
	return 0
}

# kz_sysctl_lost OURS (after kz_boot_simulate with the same file)
#   -> "key<TAB>value<TAB>value at boot<TAB>its file"
# for every line of an /etc/sysctl.conf that nothing reads at boot and that no
# loaded file replaces: in effect now perhaps (sysctl -p), gone with the next
# reboot. No file = none sets the key. What qzop manages is not lost. A linked
# sysctl.conf wins the simulation, so none of its lines ever shows here.
kz_sysctl_lost() {
	local conf=$QZOP_KZ_ROOT/etc/sysctl.conf k v g src
	local -A want=()
	[[ -f "$conf" ]] || return 0
	while IFS=$'\t' read -r _ _ k v; do want[$k]=$v; done < <(_kz_parse_sysctl "$conf")
	for k in "${!want[@]}"; do
		v=${want[$k]} src=${KZ_BOOT_SRC[$k]:-}
		[[ "${KZ_BOOT_VAL[$k]:-}" != "$v" && "${src%:*}" != "$1" ]] || continue
		# a key this kernel does not have is no loss (conntrack may load later)
		[[ "$k" == *'*'* || "$k" == net.netfilter.* || -e "$(kz_sys_path "$k")" ]] || continue
		if [[ -z "$src" ]]; then
			for g in "${!KZ_BOOT_VAL[@]}"; do
				# shellcheck disable=SC2053  # a pattern, as systemd-sysctl has them
				[[ "$g" == *'*'* && "$k" == $g && "${KZ_BOOT_VAL[$g]}" == "$v" ]] && continue 2
			done
		fi
		printf '%s\t%s\t%s\t%s\n' "$k" "$v" "${KZ_BOOT_VAL[$k]:--}" "${src%:*}"
	done | LC_ALL=C sort
	return 0
}

# kz_lost_text < kz_sysctl_lost -> one sentence, nothing for no line
_kz_conf_sets() { # does /etc/sysctl.conf set anything at all? (as shipped, it does not)
	local l
	while IFS= read -r l || [[ -n "$l" ]]; do
		[[ "$l" != *=* || "$l" =~ ^[[:space:]]*[#\;] ]] || return 0
	done 2>/dev/null <"$QZOP_KZ_ROOT/etc/sysctl.conf" || true
	return 1
}
kz_lost_text() {
	awk -F'\t' '
		{ s = s (NR > 1 ? ", " : "") $1 " = " $2 ($4 == "" ? "" : " (at boot " $3 " from " $4 ")") }
		END {
			if (NR) printf "%d setting(s) only in /etc/sysctl.conf, which this system does not read at boot: they do not survive a reboot. Put what you need into /etc/sysctl.d/60-admin.conf: %s\n", NR, s
		}'
}

# kz_boot_assignments [VIRTUAL_OURS] -> every assignment, in boot order
kz_boot_assignments() {
	local f
	local -a files=()
	# /dev/null (a masked file) and what cannot be read say nothing
	while IFS= read -r f; do [[ ! -f "$f" || ! -r "$f" ]] || files+=("$f"); done < <(kz_sysctl_files "${1:-}")
	((${#files[@]} == 0)) || _kz_parse_sysctl "${files[@]}"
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
	r_kz_live "$1" || return 1
	printf '%s\n' "$REPLY"
}
r_kz_live() { # the same -> REPLY
	REPLY=""
	{ IFS= read -r REPLY <"$QZOP_PROC_SYS/${1//.//}"; } 2>/dev/null || [[ -n "$REPLY" ]] || return 1
	r_kz_norm "$REPLY"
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
declare -ga KZ_QDISC_IFACES=() KZ_QDISC_SKIP=() KZ_QDISC_REFUSED=()
declare -gA KZ_FILE=()       # path -> rendered content ("" = not managed)
declare -ga KZ_FILE_ORDER=()
declare -ga KZ_CONFLICTS=()  # "file<TAB>line<TAB>key<TAB>value<TAB>ours"
declare -ga KZ_NOTES=()
KZ_BUDGET_WHY="" # why netdev_budget is not raised although it runs out
KZ_LOST="" # kz_lost_text: settings the next reboot takes away
declare -ga KZ_UNITS=() KZ_PIDS=()
declare -gA KZ_UNIT_BEFORE=() KZ_PID_BEFORE=() KZ_PID_NAME=() KZ_RPS_BEFORE=()
KZ_PLANNED=0 KZ_WINDOW=3 KZ_RATE_OPT="" KZ_RPS_FORCE=0
KZ_TIER=1 KZ_MEM_KB=0 KZ_RTT=100 KZ_RTT_SRC="" KZ_RATE=0 KZ_RATE_SRC="" KZ_CPUS=1
KZ_CONTAINER=0 KZ_VIRT="" KZ_BBR="" KZ_BBR_MOD="" KZ_FQ=""
KZ_RPS="off" KZ_RPS_WHY="" KZ_RPS_DEV="" KZ_RPS_MASK="" KZ_RPS_FLOW=0
KZ_CT=0 KZ_CT_HASH="" KZ_CT_MODULE=0 KZ_ACTIONS=0 KZ_TXQ_BASE=2000 KZ_UNSUPPORTED="" KZ_LAST_ERR=""
KZ_RTT_MEASURED=0 KZ_TRTT=0 KZ_TRTT_SRC="" KZ_BDP_RTT=100 KZ_BDP_RTT_SRC="" KZ_PORTS_FORCE=0
KZ_PAM_SOFT=1024 KZ_SD_SOFT=1024

_kz_reset() {
	KZ_KEYS=() KZ_T=() KZ_WHY=() KZ_BEFORE=() KZ_STATE=() KZ_PREFIX=()
	KZ_TXQ=() KZ_TXQ_BEFORE=() KZ_TXQ_WHY=() KZ_QD_BEFORE=() KZ_QDISC_IFACES=() KZ_QDISC_SKIP=() KZ_QDISC_REFUSED=()
	KZ_FILE=() KZ_FILE_ORDER=() KZ_CONFLICTS=() KZ_NOTES=() KZ_LOST="" KZ_BUDGET_WHY=""
	KZ_RES_BEFORE="" KZ_RES_FOREIGN=""
	KZ_UNITS=() KZ_PIDS=() KZ_UNIT_BEFORE=() KZ_PID_BEFORE=() KZ_PID_NAME=() KZ_RPS_BEFORE=()
	KZ_PAM_SOFT=$KZ_SOFT_FLOOR KZ_SD_SOFT=$KZ_SOFT_FLOOR
	KZ_RPS="off" KZ_RPS_WHY="" KZ_RPS_DEV="" KZ_RPS_MASK="" KZ_RPS_FLOW=0
	KZ_SAVED=() KZ_SAVED_ORDER=() KZ_KEEP=0
	if ((QZ_CONVERGE)); then _kz_load_saved; fi
	KZ_CT=0 KZ_CT_HASH="" KZ_CT_MODULE=0 KZ_ACTIONS=0 KZ_BBR="" KZ_BBR_MOD="" KZ_FQ="" KZ_UNSUPPORTED="" KZ_LAST_ERR=""
	_kz_net_reset
	return 0
}

# --- converge mode (QZ_CONVERGE=1) -------------------------------------------
# KZ_KEEP=1: this host has a 99-qzop-net.conf, and what it says stays.
KZ_KEEP=0
declare -gA KZ_SAVED=()
declare -ga KZ_SAVED_ORDER=()
_kz_load_saved() {
	local f k v
	f=$(kz_path "$KZ_F_SYSCTL")
	[[ -r "$f" ]] || return 0
	KZ_KEEP=1
	# "KEY<TAB>PREFIX VALUE" (PREFIX "-" = the key may be missing at boot)
	while IFS=$'\t' read -r k v; do
		[[ -n "${KZ_SAVED[$k]+x}" ]] || KZ_SAVED_ORDER+=("$k")
		KZ_SAVED[$k]=$v
	done < <(awk '
		/^[[:space:]]*#/ { next }
		{ i = index($0, "="); if (!i) next
		  n = substr($0, 1, i - 1); v = substr($0, i + 1)
		  gsub(/[[:space:]]/, "", n); p = sub(/^-/, "", n) ? "-" : "+"
		  gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
		  if (n != "" && v != "") printf "%s\t%s%s\n", n, p, v }' "$f")
	return 0
}

# The target of KEY in keep mode: what is saved, or TARGET when nothing is.
_kz_keep_value() { # KEY TARGET LIVE
	local s=${KZ_SAVED[$1]:-}
	s=${s:1}
	if [[ -z "$s" ]]; then
		printf '%s\n' "$2"
	elif [[ "$1" == net.ipv4.ip_local_reserved_ports ]] && ! grep -qs '^# qzop-reserved-before:' "$(kz_path "$KZ_F_SYSCTL")"; then
		# v1.0.0's list could hold hundreds of ephemeral ports: not kept
		printf '%s\n' "$2"
	elif [[ "$1" != net.ipv4.ip_local_reserved_ports ]] || kz_ports_within "$s" "$3"; then
		kz_norm "$s"
	else
		# drifted: ours back, next to what others reserved since
		kz_ports_canon "$KZ_RES_FOREIGN" "$s"
	fi
}

# Saved keys no planning step asked for this time (conntrack not loaded yet
# after a boot, a quiet hour): they stay in the file.
_kz_carry() {
	((KZ_KEEP)) || return 0
	local k v p
	if [[ -n "${KZ_SAVED[net.ipv4.ip_local_reserved_ports]:-}" && -z "${KZ_T[net.ipv4.ip_local_reserved_ports]+x}" ]]; then
		_kz_reserved_foreign
	fi
	for k in "${KZ_SAVED_ORDER[@]}"; do
		[[ -z "${KZ_T[$k]+x}" ]] || continue
		v=${KZ_SAVED[$k]}
		p=""
		[[ "$v" != -* ]] || p="-"
		_kz_want "$k" "${v:1}" "kept from an earlier run" "$p"
	done
	return 0
}

# _kz_want KEY TARGET "why" [prefix]
# Registers a sysctl target and classifies it: ok | change | locked | absent
# | kept (keep mode: saved earlier, not present right now)
_kz_want() {
	local k=$1 t v why=$3
	t=$(kz_norm "$2")
	v=$(kz_live "$k") || v=""
	if ((KZ_KEEP)) && [[ -n "${KZ_SAVED[$k]:-}" ]]; then
		local s
		s=$(_kz_keep_value "$k" "$t" "$v")
		[[ "$s" == "$t" ]] || why="kept from an earlier run (qzop --tune-kernel measures again)"
		t=$s
	fi
	[[ -n "${KZ_T[$k]+x}" ]] || KZ_KEYS+=("$k")
	KZ_T[$k]=$t
	KZ_WHY[$k]=$why
	KZ_PREFIX[$k]=${4:-}
	if ! v=$(kz_live "$k"); then
		KZ_BEFORE[$k]="-"
		KZ_STATE[$k]=absent
		if ((KZ_KEEP)) && [[ -n "${KZ_SAVED[$k]:-}" ]]; then KZ_STATE[$k]=kept; fi
	else
		KZ_BEFORE[$k]=$v
		if kz_val_same "$k" "$v" "$t" || { ((KZ_KEEP)) && kz_val_meets "$k" "$v" "$t"; }; then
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

# _kz_saved KEY -> the value an earlier run persisted for it (nothing if none).
# Some targets are chosen from evidence that disappears once they are in
# effect, or in a quiet hour (softirq squeezes, conntrack pressure, socket
# counts). Left out of a re-rendered 99-qzop-net.conf, such a key would stay
# right until the next reboot and then silently fall back to the default:
# what is saved stays saved.
_kz_saved() {
	local f
	f=$(kz_path "$KZ_F_SYSCTL")
	[[ -r "$f" ]] || return 0
	awk -v k="$1" '
		/^[[:space:]]*#/ { next }
		{ i = index($0, "="); if (!i) next
		  n = substr($0, 1, i - 1); v = substr($0, i + 1)
		  gsub(/[[:space:]]/, "", n); sub(/^-/, "", n)
		  gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
		  if (n == k) r = v }
		END { if (r != "") print r }' "$f"
}

# _kz_cur KEY DEFAULT -> where a target starts from: the value an earlier run
# saved, else the live one. A live value that differs from a saved one is
# drift (a Backhaul_Premium that started a second ago and wrote its own
# profile), and "never lower what is there" must not make that the target.
_kz_cur() {
	local v
	v=$(_kz_saved "$1")
	[[ -n "$v" ]] || v=$(kz_live "$1" || echo "$2")
	printf '%s\n' "$v"
}

# kz_usecs_floor [CONFIG_FILE] -> the smallest netdev_budget_usecs this kernel
# takes: two timer ticks, 2 * 1000000 / HZ (2000 at HZ=1000, 8000 at 250).
# 0 = HZ unknown; a refused write is then no error (see _kz_apply_sysctl).
# shellcheck disable=SC2120  # the argument is for the tests
kz_usecs_floor() {
	local f=${1:-/boot/config-$(uname -r)} hz=""
	if [[ -r "$f" ]]; then
		hz=$(sed -n 's/^CONFIG_HZ=\([0-9]*\)$/\1/p' "$f" | head -n1)
	elif [[ -r /proc/config.gz ]] && have gzip; then
		hz=$(gzip -dc /proc/config.gz 2>/dev/null | sed -n 's/^CONFIG_HZ=\([0-9]*\)$/\1/p' | head -n1 || true)
	fi
	if is_uint "$hz" && ((hz > 0)); then echo $((2000000 / hz)); else echo 0; fi
}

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
  --port-range     widen the ephemeral port range even off a busy kharej exit
  --no-port-range  never touch ip_local_port_range / ip_local_reserved_ports
  --no-fq-limit    leave fq's per-flow limit at the kernel's 100 packets

Opt-in, needs a benchmark on your own traffic (remembered until the --no- form):
  --udp-rcvbuf, --no-udp-rcvbuf    larger default UDP receive buffers (RAM > 2 GiB
                   and only when datagrams were lost to full buffers)
  --rps-tun UNIT, --no-rps-tun UNIT  spread one tunnel's receive work over idle
                   CPUs (only when one CPU is saturated and steal is low)
  --max-orphans, --no-max-orphans  higher tcp_max_orphans (RAM > 2 GiB, only when
                   the kernel log says "too many orphaned sockets")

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
		--port-range) KZ_PORTS_FORCE=1 ;;
		--no-port-range) KZ_PORTS_FORCE=-1 ;;
		--no-fq-limit) KZ_FQ_OPT=-1 ;;
		--udp-rcvbuf) KZ_UDP_OPT=1 ;;
		--no-udp-rcvbuf) KZ_UDP_OPT=-1 ;;
		--max-orphans) KZ_ORPH_OPT=1 ;;
		--no-max-orphans) KZ_ORPH_OPT=-1 ;;
		--rps-tun | --no-rps-tun)
			local u=${2:-}
			[[ "$u" =~ ^[A-Za-z0-9:_.@-]+$ && "$u" != -* ]] || die "$1 needs the exact name of one tunnel service" 2
			[[ "$u" == *.service ]] || u+=.service
			if [[ "$1" == --rps-tun ]]; then KZ_RPST_ADD+=("$u"); else KZ_RPST_DEL+=("$u"); fi
			shift
			;;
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
	KZ_RTT_MEASURED=0
	if is_num "$p90" && is_uint "$n" && ((n >= 20)); then
		KZ_RTT_MEASURED=1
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
	_kz_tunnel_rtt
	_kz_bdp_rtt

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

# Tunnel-peer RTT, measured apart from the user side: the backhaul sockets
# carry the aggregate, so their RTT is what the buffer ceiling must cover.
# Passive first (ss -ti on the tunnel's own sockets), then 5 light pings to
# a client's remote_addr when the transport is not TCP or nothing is up.
_kz_tunnel_rtt() {
	KZ_TRTT=0 KZ_TRTT_SRC="no backhaul tunnel"
	((${#BH_IDS[@]})) || return 0
	local id addr host port vals="" out
	local -a peers=()
	have ss || {
		KZ_TRTT_SRC="ss not installed"
		return 0
	}
	for id in "${BH_IDS[@]}"; do
		case "${BH[$id/mode]:-}" in
		client)
			addr=${BH[$id/cfg/remote_addr]:-}
			port=${addr##*:}
			host=${addr%:*}
			host=${host#[}
			host=${host%]}
			[[ -n "$host" && "$port" =~ ^[0-9]+$ ]] || continue
			if [[ ! "$host" =~ ^[0-9.]+$ && "$host" != *:* ]]; then
				host=$(getent ahostsv4 "$host" 2>/dev/null | awk 'NR == 1 { print $1 }' || true)
				[[ -n "$host" ]] || continue
			fi
			peers+=("$host")
			[[ "$host" == *:* ]] && host="[$host]"
			out=$(run_to 10 ss -tniH state established dst "$host:$port" 2>/dev/null || true)
			;;
		server)
			addr=${BH[$id/cfg/bind_addr]:-}
			port=${addr##*:}
			[[ "$port" =~ ^[0-9]+$ ]] || continue
			out=$(run_to 10 ss -tniH state established sport = ":$port" 2>/dev/null || true)
			;;
		*) continue ;;
		esac
		vals+=$(kz_rtt_values <<<"$out")$'\n'
	done
	local n p50 p90
	read -r n p50 p90 < <(grep -v '^$' <<<"$vals" | kz_pct_stats)
	if ((n > 0)); then
		KZ_TRTT=$(fround "$p90")
		((KZ_TRTT < 1)) && KZ_TRTT=1
		KZ_TRTT_SRC="p90 of $n tunnel socket(s), p50 ${p50} ms"
		return 0
	fi
	KZ_TRTT_SRC="no established tunnel socket"
	((${#peers[@]})) && have ping || return 0
	local h mx best=0
	for h in "${peers[@]}"; do
		mx=$(run_to 8 ping -n -q -c 5 -i 0.2 -W 1 "$h" 2>/dev/null | kz_ping_max || true)
		is_num "$mx" && fcmp "$mx" ">" "$best" && best=$mx
	done
	if fcmp "$best" ">" 0; then
		KZ_TRTT=$(fround "$best")
		((KZ_TRTT < 1)) && KZ_TRTT=1
		KZ_TRTT_SRC="max of 5 pings to ${peers[*]}"
	fi
	return 0
}

# RTT for the BDP: the larger of the measured user-side and tunnel RTTs
# (a measurement always beats the 100 ms assumption), clamped to 20..400.
_kz_bdp_rtt() {
	if ((KZ_TRTT > 0)) && { ((!KZ_RTT_MEASURED)) || ((KZ_TRTT > KZ_RTT)); }; then
		KZ_BDP_RTT=$KZ_TRTT KZ_BDP_RTT_SRC="tunnel peer"
	else
		KZ_BDP_RTT=$KZ_RTT KZ_BDP_RTT_SRC=$( ((KZ_RTT_MEASURED)) && echo "user side" || echo "assumed")
	fi
	((KZ_BDP_RTT < 20)) && KZ_BDP_RTT=20 KZ_BDP_RTT_SRC+=", floored to 20 ms"
	((KZ_BDP_RTT > 400)) && KZ_BDP_RTT=400 KZ_BDP_RTT_SRC+=", capped at 400 ms"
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
	v=$(_kz_cur net.ipv4.tcp_mtu_probing 0)
	is_uint "$v" && ((v >= 1)) || v=1
	_kz_want net.ipv4.tcp_mtu_probing "$v" "recover from PMTU black holes on encapsulated paths"
	v=$(_kz_cur net.ipv4.tcp_fastopen 0)
	is_uint "$v" || v=0
	_kz_want net.ipv4.tcp_fastopen "$((v | 3))" "TFO client+server (bitmask, existing bits kept)"
	_kz_want net.ipv4.tcp_tw_reuse 1 "reuse TIME_WAIT for outbound (relay/exit) connections; tw=$(m_get sockets/tcp_timewait)"
	v=$(_kz_cur net.ipv4.tcp_fin_timeout 60)
	is_uint "$v" && ((v <= 15)) || v=15
	_kz_want net.ipv4.tcp_fin_timeout "$v" "free FIN_WAIT2 sockets faster"
	v=$(_kz_cur net.core.somaxconn 0)
	_kz_want net.core.somaxconn "$(kz_max "$v" 65535)" "accept-queue headroom; listen overflows (window/boot): $(m_get sockets/listen_overflows_window)/$(m_get sockets/listen_overflows_boot)"
	v=$(_kz_cur net.ipv4.tcp_max_syn_backlog 0)
	_kz_want net.ipv4.tcp_max_syn_backlog "$(kz_max "$v" "$( ((KZ_TIER == 1)) && echo 8192 || echo 65535)")" "SYN queue for connection bursts (RAM tier ${KZ_TIER_LABEL[KZ_TIER]})"
	if [[ "$KZ_BBR" != none || "$(kz_live net.ipv4.tcp_congestion_control || true)" == bbr ]]; then
		v=$(_kz_cur net.ipv4.tcp_notsent_lowat 4294967295)
		# only replace the kernel's "unlimited" default; an admin value is kept
		if ! is_uint "$v" || ((v >= 4294967295)); then v=$KZ_NOTSENT_LOWAT; fi
		_kz_want net.ipv4.tcp_notsent_lowat "$v" "BBR pairing: cap unsent data per socket at $(human_bytes "$v") (less bufferbloat, lower RAM per idle-reader socket)"
	fi
	return 0
}

# kz_ports_within NEED HAVE -> rc 0 when every port of NEED is in HAVE (both
# in any N / N-M / comma-or-space form). Reservations someone else adds
# later make HAVE a superset: that still satisfies NEED.
kz_ports_within() {
	awk -v need="$1" -v have="$2" '
		function load(str, arr,   n, i, t, lo, hi, p, r) {
			gsub(/[^0-9-]+/, " ", str); n = split(str, t, " ")
			for (i = 1; i <= n; i++) {
				if (t[i] !~ /^[0-9]+(-[0-9]+)?$/) continue
				split(t[i], r, "-"); lo = r[1] + 0; hi = (t[i] ~ /-/ ? r[2] + 0 : lo)
				if (hi < lo) { p = lo; lo = hi; hi = p }
				if (hi > 65535) hi = 65535
				for (p = lo; p <= hi; p++) arr[p] = 1
			}
		}
		BEGIN { load(need, N); load(have, H); for (p in N) if (!(p in H)) exit 1; exit 0 }'
}

# kz_ports_minus A B -> canonical A without the ports of B
kz_ports_minus() {
	local a b
	a=$(kz_ports_canon "$1")
	b=$(kz_ports_canon "$2")
	[[ -n "$b" ]] || {
		printf '%s\n' "$a"
		return 0
	}
	kz_ports_canon "$(awk -v a="$a" -v b="$b" '
		function load(str, arr,   n, i, t, r, p, hi) {
			n = split(str, t, ",")
			for (i = 1; i <= n; i++) {
				split(t[i], r, "-"); hi = (t[i] ~ /-/ ? r[2] + 0 : r[1] + 0)
				for (p = r[1] + 0; p <= hi; p++) arr[p] = 1
			}
		}
		BEGIN { load(a, A); load(b, B); for (p in A) if (!(p in B)) printf "%d ", p }')"
}

# kz_val_same KEY A B -> the same value as the kernel means it (plan time:
# a reservation list with extra, stale ports is NOT the target; a conntrack
# hash the kernel rounded up to whole pages IS the target)
kz_val_same() {
	case "$1" in
	net.ipv4.ip_local_reserved_ports) [[ "$(kz_ports_canon "$2")" == "$(kz_ports_canon "$3")" ]] ;;
	*) qz_sysctl_meets "$1" "$2" "$3" ;;
	esac
}

# kz_val_meets KEY LIVE TARGET -> rc 0 when the live value satisfies the
# target as the kernel means it: whitespace-normalised for every key; for
# ip_local_reserved_ports a port-set comparison (the kernel prints ranges
# compacted, and pre-existing reservations may surround ours); for
# nf_conntrack_buckets the kernel's page round-up (130304 reads back as
# 130560 on 4 KiB pages: not drift, not a failed verify).
kz_val_meets() {
	case "$1" in
	# the common case (nobody else reserved a port) needs no awk
	net.ipv4.ip_local_reserved_ports) [[ "$2" == "$3" ]] || kz_ports_within "$3" "$2" ;;
	*) qz_sysctl_meets "$1" "$2" "$3" ;; # splits both into words itself
	esac
}

# Reservations that are not qzop's: what the admin had before qzop first
# touched the key (recorded as "# qzop-reserved-before:" in our sysctl file),
# plus anything added since by others. A v1.0.0 file has no such record: the
# list it wrote (which could hold hundreds of xray ephemeral UDP ports) is
# recomputed from scratch instead of being carried forever.
KZ_RES_BEFORE="" KZ_RES_FOREIGN=""
_kz_reserved_foreign() { # sets KZ_RES_BEFORE (to record) and KZ_RES_FOREIGN (to keep)
	local f live own meta
	f=$(kz_path "$KZ_F_SYSCTL")
	live=$(kz_live net.ipv4.ip_local_reserved_ports || true)
	own=$(sed -n 's/^net\.ipv4\.ip_local_reserved_ports *= *//p' "$f" 2>/dev/null | tail -n1)
	if grep -q '^# qzop-reserved-before:' "$f" 2>/dev/null; then
		meta=$(sed -n 's/^# qzop-reserved-before: *//p' "$f" | head -n1)
		KZ_RES_BEFORE=$(kz_ports_canon "$meta")
		# the admin's original list, plus what others reserved after us
		KZ_RES_FOREIGN=$(kz_ports_canon "$KZ_RES_BEFORE" "$(kz_ports_minus "$live" "$own")")
	elif [[ -n "$own" ]]; then
		KZ_RES_BEFORE=$(kz_ports_minus "$live" "$own")
		KZ_RES_FOREIGN=$KZ_RES_BEFORE
	else
		KZ_RES_BEFORE=$(kz_ports_canon "$live")
		KZ_RES_FOREIGN=$KZ_RES_BEFORE
	fi
	return 0
}

# test hooks: the socket table and x-ui's database
: "${QZOP_KZ_SS:=ss}"

# _kz_listen_ports LO HI -> the STATIC service ports to protect from the
# ephemeral allocator (one per line):
#   - every TCP LISTEN socket;
#   - UDP sockets bound OUTSIDE the current ephemeral range LO-HI: the kernel
#     never autobinds there, so they were bound on purpose. Unconnected UDP
#     sockets inside the range are what xray/NAT outbounds hold by the
#     thousand on a busy exit (`ss -lu` lists them as listeners): reserving
#     them starves the very pool we are widening;
#   - inbound ports configured in xray's config.json and x-ui.db, backhaul
#     `bind_addr`, WireGuard listen ports: kept even while stopped.
_kz_listen_ports() {
	local lo=${1:-32768} hi=${2:-60999} id b
	{
		run_to 10 "$QZOP_KZ_SS" -H -ltn 2>/dev/null | awk '{ n = split($4, a, ":"); if (a[n] ~ /^[0-9]+$/) print a[n] }' || true
		run_to 10 "$QZOP_KZ_SS" -H -lun 2>/dev/null | awk -v lo="$lo" -v hi="$hi" '
			{ n = split($4, a, ":"); p = a[n] }
			p ~ /^[0-9]+$/ && (p + 0 < lo + 0 || p + 0 > hi + 0) { print p }' || true
		_kz_config_ports
		for id in "${BH_IDS[@]}"; do
			b=${BH[$id/cfg/bind_addr]:-}
			b=${b##*:}
			is_uint "$b" && echo "$b"
		done
		if have wg; then run_to 5 wg show all listen-port 2>/dev/null | awk '$2 ~ /^[0-9]+$/ && $2 > 0 { print $2 }' || true; fi
	} | awk '/^[0-9]+(-[0-9]+)?$/' | sort -u
}

# Inbound ports an admin configured (xray config.json, x-ui.db), whatever
# their protocol and whether or not they listen right now.
_kz_config_ports() {
	have python3 || return 0
	python3 -I - "${XRAY_CONFIG:-}" "${XUI_DB:-}" <<'PY' 2>/dev/null || true
import json, sqlite3, sys
def emit(p):
    if isinstance(p, int) and 0 < p < 65536:
        print(p)
    elif isinstance(p, str) and p.replace("-", "").isdigit():
        print(p)
cfg, db = sys.argv[1], sys.argv[2]
if cfg:
    try:
        for ib in json.load(open(cfg)).get("inbounds") or []:
            emit(ib.get("port"))
    except Exception:
        pass
if db:
    try:
        con = sqlite3.connect("file:%s?mode=ro" % db, uri=True, timeout=2)
        for (p,) in con.execute("SELECT port FROM inbounds"):
            emit(p)
        con.close()
    except Exception:
        pass
PY
}

# Ephemeral ports on a busy kharej exit: thousands of outbound connections
# to the same CDN ip:443 tuples exhaust the default 28k range. Widen (never
# narrow) and reserve every listener inside the new range first.
_kz_plan_ports() {
	local role est tw conc cur lo hi nlo nhi
	((KZ_PORTS_FORCE >= 0)) || {
		_kz_note "--no-port-range: ephemeral port range left alone"
		return 0
	}
	role=$(m_get role/detected)
	est=$(_kz_num sockets/tcp_estab)
	tw=$(_kz_num sockets/tcp_timewait)
	conc=$((est + tw))
	local kept=""
	kept=$(_kz_saved net.ipv4.ip_local_port_range)
	if ((KZ_PORTS_FORCE == 0)) && [[ -z "$kept" ]]; then
		[[ "$role" == kharej-exit ]] || return 0
		if ((conc < KZ_PORTS_MIN_CONC)); then
			_kz_note "ephemeral port range left alone: $conc estab+timewait sockets (< $KZ_PORTS_MIN_CONC); --port-range forces it"
			return 0
		fi
	fi
	cur=$(kz_live net.ipv4.ip_local_port_range) || return 0
	read -r lo hi <<<"$cur"
	is_uint "${lo:-}" && is_uint "${hi:-}" || return 0
	# a range saved by an earlier run is the target, however quiet it is now
	# (live has it already, unless the key drifted)
	nlo=$lo nhi=65535
	if [[ "$kept" =~ ^[0-9]+[[:space:]]+[0-9]+$ ]] && ((${kept%%[[:space:]]*} < nlo)); then nlo=${kept%%[[:space:]]*}; fi
	((nlo > KZ_PORTS_LO)) && nlo=$KZ_PORTS_LO
	((hi > nhi)) && nhi=$hi

	local p n=0 res
	local -a inr=()
	while IFS= read -r p; do
		local pa=${p%-*} pb=${p#*-}
		if ! is_uint "$pa" || ! is_uint "$pb"; then continue; fi
		if ((pb >= nlo && pa <= nhi)); then
			inr+=("$p")
			n=$((n + 1))
		fi
	done < <(_kz_listen_ports "$lo" "$hi")
	_kz_reserved_foreign
	res=$(kz_ports_canon "$KZ_RES_FOREIGN" "${inr[@]}")
	# /proc/sys writes are capped at one page: a longer list is rejected or
	# cut. Without the reservations a wider range could hand a stopped
	# inbound's port to an outbound connection, so the range stays as is.
	if ((${#res} > KZ_RESERVED_MAX)); then
		_kz_note "ephemeral port range left alone: $n static ports to reserve need ${#res} bytes in ip_local_reserved_ports (limit $KZ_RESERVED_MAX)"
		return 0
	fi
	if [[ -n "$res" ]]; then
		_kz_want net.ipv4.ip_local_reserved_ports "$res" "never hand a static service port out as an ephemeral source port ($n listener(s)/inbound(s) in ${nlo}-${nhi}; existing reservations kept)"
	fi
	_kz_want net.ipv4.ip_local_port_range "$nlo $nhi" "${role:-?}: $conc estab+timewait sockets: $((nhi - nlo + 1)) ephemeral ports instead of $((hi - lo + 1))"
	return 0
}

_kz_plan_buffers() {
	local cap buf bdp why v cur
	cap=${KZ_CAP[KZ_TIER]}
	buf=$(kz_buf_target "$KZ_TIER" "$KZ_BDP_RTT" "$KZ_RATE")
	bdp=$(kz_bdp_bytes "$KZ_RATE" "$KZ_BDP_RTT")
	why="2 x BDP(${KZ_RATE} Mbit/s x ${KZ_BDP_RTT} ms $KZ_BDP_RTT_SRC = $(human_bytes "$bdp")) -> $(human_bytes "$buf"), cap $(human_bytes "$cap") for RAM ${KZ_TIER_LABEL[KZ_TIER]}"

	local k
	for k in net.core.rmem_max net.core.wmem_max; do
		cur=$(_kz_cur "$k" 0)
		_kz_want "$k" "$(kz_cap_or_keep "$cur" "$buf" "$cap")" "$why"
	done
	local -a r
	for k in net.ipv4.tcp_rmem net.ipv4.tcp_wmem; do
		cur=$(_kz_cur "$k" "4096 131072 6291456")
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
		cur=$(_kz_cur "$k" 0)
		_kz_want "$k" "$(kz_max "$cur" "${KZ_DEF[KZ_TIER]}")" "UDP/raw socket default for tier ${KZ_TIER_LABEL[KZ_TIER]}"
	done

	# Global TCP memory: the real OOM guard for 3000+ sockets.
	local page want curmem maxp
	page=$(getconf PAGESIZE 2>/dev/null || echo 4096)
	want=$(kz_tcp_mem "$KZ_MEM_KB" "$KZ_TIER" "$page")
	curmem=$(_kz_cur net.ipv4.tcp_mem "0 0 0")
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
	cur=$(_kz_cur net.core.netdev_max_backlog 1000)
	t=$(kz_max "$cur" "${KZ_BACKLOG[KZ_TIER]}")
	if ((drops > 0)); then
		local d=$((t * 2))
		((d > 32768)) && d=32768
		t=$(kz_max "$t" "$d")
	fi
	_kz_want net.core.netdev_max_backlog "$t" "per-CPU ingress backlog; window drops=$drops (RAM tier ${KZ_TIER_LABEL[KZ_TIER]}, $KZ_CPUS vCPU)"
	# netdev_budget: how often softirq stopped with packets still waiting
	# (time_squeeze), as a rate over the best evidence there is: this window,
	# the busiest stretch between two guardian ticks, the average since boot.
	local rate why saved saved_us busy lost
	IFS=$'\t' read -r rate why <<<"$(kz_squeeze_judge "$sq" "$KZ_WINDOW" "$(_kz_softnet_now)" "$(kz_softnet_file)")"
	saved=$(_kz_saved net.core.netdev_budget)
	saved_us=$(_kz_saved net.core.netdev_budget_usecs)
	busy=$(kz_cpu_busy "$(m_get cpu/idle_pct)" "$(m_get cpu/steal_pct)" "$(m_get cpu/load_ratio5)" "$(kz_psi_cpu)")
	lost=$(kz_softnet_lost "$drops" "$(_kz_softnet_now)" "$(kz_softnet_file)")
	if [[ "$rate" == raise && -n "$busy" && -z "$saved" ]] && ((lost == 0)); then
		# a longer softirq turn takes its time from the tunnel/xray processes,
		# and nothing was lost: what waits is picked up in the next turn
		KZ_BUDGET_WHY="$busy, and no packet was dropped"
		_kz_note "netdev_budget left alone: $why, but the CPU has no headroom for longer softirq turns: $KZ_BUDGET_WHY"
	elif [[ "$rate" == raise || -n "$saved" ]]; then
		[[ "$rate" == raise ]] || why="kept from an earlier run ($why now)"
		((lost == 0)) || why+=", $lost packet(s) dropped lately"
		cur=$(kz_live net.core.netdev_budget || echo 300)
		if [[ -n "$saved" ]]; then t=$saved; else t=$(kz_max "$cur" 600); fi
		_kz_want net.core.netdev_budget "$t" "softirq ran out of budget: $why"
		cur=$(kz_live net.core.netdev_budget_usecs || echo 2000)
		if [[ -n "$saved_us" ]]; then t=$saved_us; else t=$(kz_max "$cur" 8000); fi
		t=$(kz_max "$t" "$(kz_usecs_floor "")") # a smaller one is refused (HZ)
		_kz_want net.core.netdev_budget_usecs "$t" "same evidence (time_squeeze)"
	fi
	return 0
}

# --- time_squeeze evidence ---------------------------------------------------
KZ_SQ_DELTA=0.2  # squeezes/s in a window or between two samples (1 in 5 s)
KZ_SQ_MIN=5      # and at least so many in the window: one in 3 s is a blip, not a rate
KZ_SQ_BOOT=0.05  # squeezes/s on average since boot (about 4300 a day)
KZ_SQ_KEEP=40    # samples kept (2 h of 3-minute guardian ticks)
: "${QZOP_KZ_SOFTNET:=/var/lib/qzop/qzop-softnet.tsv}"
kz_softnet_file() { kz_path "$QZOP_KZ_SOFTNET"; }

# "boot-id epoch uptime squeezes drops" right now
_kz_softnet_now() {
	local d q up
	r_softnet
	read -r d q <<<"$REPLY"
	read -r up _ </proc/uptime
	r_line /proc/sys/kernel/random/boot_id -
	printf '%s %s %s %s %s\n' "$REPLY" "$EPOCHSECONDS" "${up%%.*}" "$q" "$d"
}

# One sample per guardian tick, so that a tuning run in a quiet minute still
# knows about the busy hour
kz_tail() { # N FILE: its last N lines (a few hundred short ones: no process)
	local -a l=()
	{ mapfile l <"$2"; } 2>/dev/null || true
	((${#l[@]} <= $1)) || l=("${l[@]: -$1}")
	printf '%s' "${l[@]}"
}
kz_softnet_record() {
	local f=$QZOP_KZ_ROOT$QZOP_KZ_SOFTNET
	[[ -d "${f%/*}" ]] || mkdir -p -- "${f%/*}" 2>/dev/null || return 0
	{
		kz_tail "$((KZ_SQ_KEEP - 1))" "$f"
		_kz_softnet_now
	} | qz_write_file "$f" 0644 || true
	return 0
}

# kz_squeeze_judge WINDOW_SQUEEZES WINDOW_S "BOOT EPOCH UPTIME SQ DROPS" FILE
#   -> "raise|ok<TAB>evidence"
# What it raises is saved for good, so a short window needs more than a blip;
# a lasting shortage also shows between the guardian's ticks and since boot.
kz_squeeze_judge() {
	local f=$4
	[[ -r "$f" ]] || f=/dev/null
	awk -v wsq="$1" -v win="$2" -v now="$3" -v lim="$KZ_SQ_DELTA" -v blim="$KZ_SQ_BOOT" -v min="$KZ_SQ_MIN" '
		BEGIN { split(now, n, " "); have = 0; peak = 0 }
		function step(e, q,   r) {
			if (have && e - pe >= 60 && q >= pq) { r = (q - pq) / (e - pe); if (r > peak) peak = r }
			if (!have || e - pe >= 60) { pe = e; pq = q; have = 1 }
		}
		NF >= 4 && $1 == n[1] && $2 + 0 <= n[2] + 0 { step($2 + 0, $4 + 0) }
		END {
			step(n[2] + 0, n[4] + 0)
			w = (win > 0 ? wsq / win : 0)
			b = (n[3] > 0 ? n[4] / n[3] : 0)
			s = ((w >= lim && wsq >= min) || peak >= lim || (b >= blim && n[3] >= 600)) ? "raise" : "ok"
			printf "%s\t%d squeeze(s) in %d s, busiest recent stretch %.2f/s, %d since boot (%.3f/s)\n", s, wsq, win, peak, n[4], b
		}' "$f"
}

# kz_softnet_lost WINDOW_DROPS "BOOT EPOCH UPTIME SQ DROPS" FILE -> packets the
# per-CPU backlog dropped in the window or since the oldest sample of this boot
kz_softnet_lost() {
	local f=$3
	[[ -r "$f" ]] || f=/dev/null
	awk -v w="$1" -v now="$2" '
		BEGIN { split(now, n, " ") }
		first == "" && NF >= 5 && $1 == n[1] { first = $5 + 0 }
		END { d = (first == "") ? 0 : n[5] - first; print (d > w + 0 ? d : w + 0) }' "$f"
}

KZ_BUSY_LOAD=2 # load5 per CPU, and
KZ_BUSY_PSI=50 # % of the last 5 min in which a task waited for a CPU
: "${QZOP_KZ_PSI:=/proc/pressure/cpu}"
kz_psi_cpu() { sed -n 's/^some .*avg300=\([0-9.]*\).*/\1/p' "$QZOP_KZ_PSI" 2>/dev/null || true; }

# kz_cpu_busy IDLE_PCT STEAL_PCT [LOAD_PER_CPU] [PSI_PCT] -> why softirq should
# not take longer turns, nothing when it may. Idle time alone misleads: a CPU
# whose tasks queue all the time still shows some between two of them. What was
# not measured is no reason to refuse.
kz_cpu_busy() {
	local why=""
	if is_num "${1:-}" && fcmp "$1" "<" 10; then why+=", idle $1%"; fi
	if is_num "${2:-}" && fcmp "$2" ">=" 15; then why+=", steal $2%"; fi
	if is_num "${3:-}" && fcmp "$3" ">=" "$KZ_BUSY_LOAD"; then why+=", load per CPU $3"; fi
	if is_num "${4:-}" && fcmp "$4" ">=" "$KZ_BUSY_PSI"; then why+=", tasks wait for a CPU $4% of the time"; fi
	printf '%s' "${why#, }"
}
kz_cpu_headroom() { [[ -z "$(kz_cpu_busy "$@")" ]]; } # same arguments -> rc 0 = has headroom

_kz_plan_conntrack() {
	local cur cnt pct t hb drops
	cur=$(kz_live net.netfilter.nf_conntrack_max) || {
		_kz_note "conntrack not loaded: nf_conntrack_* untouched (nothing tracks connections)"
		return 0
	}
	KZ_CT=1
	cnt=$(m_get kernel/conntrack_count)
	pct=$(m_get kernel/conntrack_pct)
	t=$(kz_conntrack_target "$KZ_MEM_KB" "$cnt" "$(_kz_cur net.netfilter.nf_conntrack_max "$cur")")
	_kz_want net.netfilter.nf_conntrack_max "$t" "~5% of RAM at 384 B/entry, >=2x live count ($cnt, ${pct:-0}% full)" -
	t=${KZ_T[net.netfilter.nf_conntrack_max]} # keep mode: the saved one
	if [[ "${KZ_STATE[net.netfilter.nf_conntrack_max]}" == locked ]]; then
		_kz_note "conntrack is host-managed here: hash size and load-time options left alone"
		return 0
	fi
	[[ -e /sys/module/nf_conntrack/initstate ]] && KZ_CT_MODULE=1
	local buckets
	buckets=$(kz_live net.netfilter.nf_conntrack_buckets || read_first_line /sys/module/nf_conntrack/parameters/hashsize 2>/dev/null || echo 0)
	# max/4, rounded up to the kernel's hash step (whole pages of bucket
	# heads): the value written is the value read back
	hb=$(_kz_saved net.netfilter.nf_conntrack_buckets)
	hb=$(kz_max "${hb:-$buckets}" "$(qz_ct_hash_round "$((t / 4))")")
	if kz_writable net.netfilter.nf_conntrack_buckets; then
		_kz_want net.netfilter.nf_conntrack_buckets "$hb" "hash buckets = max/4 rounded to the kernel's $(qz_ct_hash_quantum)-bucket step (short chains under load)" -
	elif ((hb > buckets)) && [[ -w /sys/module/nf_conntrack/parameters/hashsize ]]; then
		KZ_CT_HASH=$hb
	fi
	((KZ_CT_MODULE)) && KZ_CT_HASH=${KZ_CT_HASH:-$hb}
	drops=$(($(_kz_num kernel/conntrack_drop) + $(_kz_num kernel/conntrack_early_drop)))
	cur=$(kz_live net.netfilter.nf_conntrack_tcp_timeout_established || echo 0)
	t=$(_kz_saved net.netfilter.nf_conntrack_tcp_timeout_established)
	if [[ -n "$t" ]]; then
		_kz_want net.netfilter.nf_conntrack_tcp_timeout_established "$t" "kept from an earlier run (table ${pct:-0}% full / $drops drops now): expire dead flows after $((t / 3600))h, not 5 days" -
	elif is_uint "$cur" && ((cur > 7200)) && { fcmp "${pct:-0}" ">=" 50 || ((drops > 0)); }; then
		_kz_want net.netfilter.nf_conntrack_tcp_timeout_established 7200 "table ${pct}% full / $drops drops: expire dead flows after 2h, not 5 days" -
	fi
	return 0
}

_kz_plan_fs() {
	local cur
	cur=$(_kz_cur fs.file-max 0)
	_kz_want fs.file-max "$(kz_max "$cur" 2097152)" "system-wide fd ceiling above $KZ_NOFILE per process"
	cur=$(_kz_cur fs.nr_open 0)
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
	if ((KZ_KEEP)) && [[ "$KZ_RPS" == on && ! -f "$(kz_path "$KZ_F_RPS")" ]]; then
		KZ_RPS=off KZ_RPS_WHY="not enabled by an earlier run (qzop --tune-kernel measures again)"
	fi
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
	cur=$(_kz_cur net.core.rps_sock_flow_entries 0)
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
		if ((KZ_KEEP)) && _kz_txq_keep "$i" "$cur" "$verdict"; then
			: # decided there
		elif [[ -z "$t" ]]; then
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
		# Not where default_qdisc is locked or not visible (LXC): the apply step
		# leaves queues alone there, so verify must not expect fq either.
		if have tc && [[ "$KZ_FQ" == yes && ! "${KZ_STATE[net.core.default_qdisc]:-}" =~ ^(locked|absent)$ ]]; then
			# converge does not try again what the kernel refused before
			if ((KZ_KEEP)) && [[ "$qd" != fq && "$qd" != mq:fq && " $(_kz_saved_meta qdisc-refused) " == *" $i "* ]]; then
				KZ_QDISC_REFUSED+=("$i")
				KZ_QDISC_SKIP+=("$i: qdisc stays $qd, this kernel refused fq there earlier (qzop --tune-kernel tries again)")
				continue
			fi
			case "$qd" in
			fq | mq:fq) KZ_QDISC_IFACES+=("$i") ;;
			pfifo_fast | fq_codel | pfifo | mq:pfifo_fast | mq:fq_codel | mq:pfifo | mq:-) KZ_QDISC_IFACES+=("$i") ;;
			*) KZ_QDISC_SKIP+=("$i: qdisc '$qd' looks admin-managed - left alone") ;;
			esac
		fi
	done
	return 0
}

# Keep mode, one interface: rc 0 when the rules file already covers it.
_kz_txq_keep() { # IFACE CUR VERDICT
	local s="" e
	while IFS= read -r e; do [[ "${e%%=*}" == "$1" ]] && s=${e#*=}; done < <(_kz_txq_existing)
	if is_uint "$s"; then
		KZ_TXQ[$1]=$s KZ_TXQ_BEFORE[$1]=$s KZ_TXQ_WHY[$1]="kept from an earlier run"
		# a longer queue is fine as it is; a STALLED tunnel's is left alone
		if [[ "$3" != STALLED ]] && ((${2:-0} < s)); then KZ_TXQ_BEFORE[$1]=$2; fi
		return 0
	fi
	# the rule for all tunnel names covers it
	[[ "$1" =~ ^(tun|gre|backhaul) && -f "$(kz_path "$KZ_F_TXQ")" ]] && ((${2:-0} >= KZ_TXQ_BASE))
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
	# converge: the tunnels' drop-ins, hook and processes are its tunnel step's,
	# so that undoing one step never touches a file of the other
	if ((QZ_CONVERGE)); then
		((${#out[@]})) && printf '%s\n' "${out[@]}"
		return 0
	fi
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
	KZ_PAM_SOFT=$(kz_soft_target "$(kz_limits_soft_existing)")
	KZ_SD_SOFT=$(kz_soft_target "$(kz_systemd_soft_existing)")
	while IFS= read -r u; do
		v=$(_kz_unit_nofile "$u")
		KZ_UNIT_BEFORE[$u]=$v
		if [[ -f "$(kz_path "$KZ_UNIT_DIR/$u.d/$KZ_DROPIN")" ]] || ! kz_nofile_ok "$v" ||
			{ [[ "$u" != x-ui.service && "${BH[$u/enabled]:-}" != masked* ]] && ra_hook_wanted; }; then
			KZ_UNITS+=("$u")
		fi
	done < <(_kz_units)
	local -a pids=("${XUI_PIDS[@]}" "${XRAY_PIDS[@]}")
	local id
	for id in "${BH_IDS[@]}"; do
		((QZ_CONVERGE)) && break # its tunnel step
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
			"RTT user ${KZ_RTT} ms ($KZ_RTT_SRC), tunnel ${KZ_TRTT} ms ($KZ_TRTT_SRC)," \
			"BDP RTT ${KZ_BDP_RTT} ms ($KZ_BDP_RTT_SRC), rate $KZ_RATE Mbit/s ($KZ_RATE_SRC)."
		for k in "${KZ_KEYS[@]}"; do
			[[ "${KZ_STATE[$k]}" == locked ]] && locked+=" $k"
		done
		((${#KZ_QDISC_IFACES[@]})) && qd=" ${KZ_QDISC_IFACES[*]}"
		if ((KZ_KEEP)); then
			# a tunnel that is down right now keeps its place
			for k in $(_kz_saved_meta qdisc); do
				[[ "$qd " == *" $k "* ]] || iface_exists "$k" || qd+=" $k"
			done
		fi
		printf '# qzop-qdisc:%s\n' "$qd"
		((${#KZ_QDISC_REFUSED[@]} == 0)) || printf '# qzop-qdisc-refused: %s\n' "${KZ_QDISC_REFUSED[*]}"
		printf '# qzop-locked:%s\n' "$locked"
		printf '# qzop-unsupported: %s%s\n' "$(uname -r)" "$KZ_UNSUPPORTED"
		_kz_net_meta
		[[ -n "${KZ_T[net.ipv4.ip_local_reserved_ports]:-}" ]] && printf '# qzop-reserved-before: %s\n' "$KZ_RES_BEFORE"
		for k in "${KZ_KEYS[@]}"; do
			[[ -z "${KZ_NOPERSIST[$k]:-}" ]] || continue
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
		body+="ACTION==\"add|move|change\", SUBSYSTEM==\"net\", $(_kz_udev_match "$i"), ATTR{tx_queue_len}=\"${KZ_TXQ[$i]}\""
		body+=$'\n'
		seen[$i]=1
	done
	local e n v
	while IFS= read -r e; do
		n=${e%%=*} v=${e#*=}
		[[ -n "${seen[$n]:-}" ]] && continue
		((!KZ_KEEP)) && iface_exists "$n" && continue
		is_uint "$v" || continue
		meta+=" $n=$v"
		body+="ACTION==\"add|move|change\", SUBSYSTEM==\"net\", KERNEL==\"$n\", ATTR{tx_queue_len}=\"$v\""
		body+=$'\n'
	done < <(_kz_txq_existing)
	_kz_hdr "Persistent txqueuelen: applied whenever the NIC or a tunnel interface (re)appears," \
		"e.g. when backhaul recreates its TUN. Exact-interface rules come after the glob and win." \
		"add = created with its final name, move = created as tun0 and renamed, change = re-triggered."
	printf '# qzop-txq: %s\n' "$meta"
	printf 'ACTION=="add|move|change", SUBSYSTEM=="net", KERNEL=="tun*|gre*|backhaul*", ATTR{tx_queue_len}="%s"\n' "$KZ_TXQ_BASE"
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
	local u tun=0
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
			_kz_set_file "$KZ_F_CTUDEV" "$(_kz_hdr "nf_conntrack is loaded after systemd-sysctl at boot: its own keys (no others) are set when it appears.")
ACTION==\"add\", SUBSYSTEM==\"module\", KERNEL==\"nf_conntrack\", RUN+=\"$(kz_sysctl_bin) -q -e -r nf_conntrack -p $KZ_F_SYSCTL\""
		fi
	fi
	if ((${#KZ_TXQ[@]})); then
		_kz_set_file "$KZ_F_TXQ" "$(_kz_render_txq)"
	fi
	[[ "$KZ_RPS" == on ]] && _kz_set_file "$KZ_F_RPS" "$(_kz_render_rps)"
	((KZ_RPST_FILE)) && _kz_set_file "$RA_F_RPSTUN" "$(_kz_render_rpstun)"
	_kz_set_file "$KZ_F_LIMITS" "$(_kz_hdr "Open-file limits for PAM sessions (shells, cron, su): soft stays low for select()-based tools," \
		"hard allows raising it on demand. x-ui/backhaul get LimitNOFILE=$KZ_NOFILE in their own unit drop-ins.")
*    soft nofile $KZ_PAM_SOFT
*    hard nofile $KZ_NOFILE
root soft nofile $KZ_PAM_SOFT
root hard nofile $KZ_NOFILE"
	_kz_set_file "$KZ_F_SYSTEMD" "$(_kz_hdr "Default open-file limit (soft:hard) for systemd services started later." \
		"Only the tunnel units get soft=$KZ_NOFILE, via their 99-qzop.conf drop-ins.")
[Manager]
DefaultLimitNOFILE=$KZ_SD_SOFT:$KZ_NOFILE"
	for u in "${KZ_UNITS[@]}"; do
		_kz_set_file "$KZ_UNIT_DIR/$u.d/$KZ_DROPIN" "$(_kz_hdr "Open-file limit for $u (was: ${KZ_UNIT_BEFORE[$u]:-unset})." \
			"Takes effect at the unit's next (re)start; qzop raised the running processes live with prlimit.")
$(if [[ "$u" == x-ui.service ]]; then printf '[Service]\nLimitNOFILE=%s\n' "$KZ_NOFILE"; else ra_tunnel_dropin "$KZ_NOFILE"; fi)"
		[[ "$u" == x-ui.service ]] || tun=1
	done
	# the hook those drop-ins start, once per host
	if ((tun)) && ra_hook_wanted; then
		_kz_set_file "$RA_UNIT_DIR/$RA_TEMPLATE" "$(ra_template_text "$(qz_bin)")"
	fi
	return 0
}

# Significant content = non-comment lines + qzop metadata comments.
_kz_significant() { grep -v '^[[:space:]]*$' | grep -v '^#' || true; }
_kz_sig_meta() { grep -E '^[^#]|^# qzop-(qdisc|locked|txq|rps|unsupported|reserved-before|fq|optin):' | grep -v '^[[:space:]]*$' || true; }

_kz_saved_meta() { # NAME
	r_meta "$QZOP_KZ_ROOT$KZ_F_SYSCTL" "$1"
	printf '%s\n' "$REPLY"
}

# Keep mode: rc 0 when FILE lacks something of the rendered text. Notes about
# the moment it was written (interfaces that were up, keys this kernel
# release refused) are no reason to write it again.
_kz_keep_differs() { # PATH CONTENT FILE
	local w m
	case "$1" in
	"$KZ_F_SYSCTL")
		[[ "$(_kz_significant <"$3" | sed 's/[[:space:]]\+/ /g' | LC_ALL=C sort)" == "$(_kz_significant <<<"$2" | sed 's/[[:space:]]\+/ /g' | LC_ALL=C sort)" ]] || return 0
		for m in optin reserved-before; do
			[[ "$(_kz_saved_meta "$m")" == "$(sed -n "s/^# qzop-$m: *//p" <<<"$2" | head -n1)" ]] || return 0
		done
		if grep -q '^# qzop-reserved-before:' <<<"$2" && ! grep -q '^# qzop-reserved-before:' "$3"; then return 0; fi
		m=" $(_kz_saved_meta fq) "
		for w in $(sed -n 's/^# qzop-fq: *//p' <<<"$2" | head -n1); do
			[[ "$m" == *" $w "* ]] || return 0
		done
		# verify checks the queues listed here: one that qzop is about to
		# exchange belongs on the list, one that is fq already need not be
		m=" $(_kz_saved_meta qdisc) "
		for w in "${KZ_QDISC_IFACES[@]}"; do
			case "${KZ_QD_BEFORE[$w]:-}" in fq | mq:fq) continue ;; esac
			[[ "$m" == *" $w "* ]] || return 0
		done
		return 1
		;;
	"$KZ_F_TXQ")
		while IFS= read -r w; do
			grep -qxF -- "$w" "$3" || return 0
		done < <(_kz_significant <<<"$2")
		grep -q '^# qzop-txq:' "$3" || return 0
		return 1
		;;
	esac
	[[ "$(_kz_sig_meta <"$3")" != "$(_kz_sig_meta <<<"$2")" ]]
}

_kz_file_differs() { # PATH CONTENT
	local f
	f=$(kz_path "$1")
	[[ -f "$f" ]] || return 0
	if ((KZ_KEEP)); then
		_kz_keep_differs "$1" "$2" "$f"
		return
	fi
	[[ "$(_kz_sig_meta <"$f")" != "$(_kz_sig_meta <<<"$2")" ]]
}

# ===========================================================================
# Plan
# ===========================================================================
kernel_backup_roots() {
	local p u
	for p in "$KZ_F_SYSCTL" "$KZ_F_BBR" "$KZ_F_CTMOD" "$KZ_F_CTUDEV" "$KZ_F_TXQ" "$KZ_F_RPS" \
		"$KZ_F_LIMITS" "$KZ_F_SYSTEMD" "$RA_UNIT_DIR/$RA_TEMPLATE" "$RA_F_RPSTUN"; do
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

# Runtime state this run changes (exactly the plan's "~" lines): a rollback
# restores these keys / NIC settings and no others.
kernel_rollback_scope() {
	local k i
	for k in "${KZ_KEYS[@]}"; do
		[[ "${KZ_STATE[$k]:-}" == change ]] && printf 'sysctl\t%s\n' "$k"
	done
	for i in "${!KZ_TXQ[@]}"; do
		[[ "${KZ_TXQ[$i]}" != "${KZ_TXQ_BEFORE[$i]:-}" ]] && printf 'netdev\ttxqlen\t%s\n' "$i"
	done
	for i in "${KZ_QDISC_IFACES[@]}"; do
		case "${KZ_QD_BEFORE[$i]:-}" in fq | mq:fq) ;; *) printf 'netdev\tqdisc\t%s\n' "$i" ;; esac
	done
	[[ "$KZ_RPS" == on ]] && printf 'netdev\trps\t%s\nnetdev\trpsflow\t%s\n' "$KZ_RPS_DEV" "$KZ_RPS_DEV"
	_kz_net_scope
	return 0
}

kernel_plan() {
	_kz_args "$@"
	_kz_net_t0
	audit_collect "$KZ_WINDOW"
	_kz_reset
	_kz_evidence
	_kz_plan_cc
	_kz_plan_tcp
	_kz_plan_ports
	_kz_plan_buffers
	_kz_plan_udp
	_kz_plan_orphans
	_kz_plan_queues
	_kz_plan_conntrack
	_kz_plan_fs
	_kz_plan_rps
	_kz_plan_netdev
	_kz_plan_fq
	# opt-in RPS on a tunnel: the start hook and the guardian keep it as it is
	((QZ_CONVERGE)) || _kz_plan_rpstun
	_kz_plan_limits
	_kz_carry
	_kz_render

	# Conflicts: simulate boot with the rendered file in place.
	local tmp c
	tmp=$(mktemp)
	printf '%s\n' "${KZ_FILE[$KZ_F_SYSCTL]}" >"$tmp"
	KZ_CONFLICTS=()
	while IFS= read -r c; do
		[[ -n "$c" ]] && KZ_CONFLICTS+=("$c")
	done < <(kz_find_conflicts "$tmp")
	kz_boot_simulate "$tmp"
	KZ_LOST=$(kz_sysctl_lost "$tmp" | kz_lost_text)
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
	printf '           RTT user side %s ms (%s)\n' "$KZ_RTT" "$KZ_RTT_SRC"
	printf '           RTT tunnel peer %s (%s)\n' "$( ((KZ_TRTT)) && echo "$KZ_TRTT ms" || echo "n/a")" "$KZ_TRTT_SRC"
	printf '           BDP uses %s ms (%s), rate %s Mbit/s (%s)\n' "$KZ_BDP_RTT" "$KZ_BDP_RTT_SRC" "$KZ_RATE" "$KZ_RATE_SRC"
	printf '           softnet drops/squeezes in window: %s/%s, conntrack %s, BBR %s, role %s\n' \
		"$(m_get kernel/softnet_drop_window)" "$(m_get kernel/softnet_squeeze_window)" \
		"$( ((KZ_CT)) && echo "$(m_get kernel/conntrack_pct)% full" || echo off)" "$KZ_BBR" "$(m_get role/detected)"
	for s in "${KZ_EVID[@]}"; do printf '           %s\n' "$s"; done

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
		kept) printf '  %s= %-34s %s (saved; not present right now)%s\n' "$C_DIM" "$(_kz_dk "$k")" "${KZ_T[$k]}" "$C_RESET" ;;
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
	_kz_print_fq
	_kz_print_rpstun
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
	[[ -z "$KZ_LOST" ]] || printf '  %sWARN%s %s\n' "$C_YELLOW" "$C_RESET" "$KZ_LOST"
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
			net.core.netdev_budget_usecs)
				# below this kernel's two-tick minimum and HZ was not readable
				KZ_STATE[$k]=absent
				locked=$((locked + 1))
				log_warn "kernel rejected $k = ${KZ_T[$k]} ($KZ_LAST_ERR): keeping '$(kz_live "$k" || echo '?')', not saved"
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
			out=$(ra_fq_attach "$i" "${KZ_QD_BEFORE[$i]}" 2>&1) || true
			case "$(bk_root_qdisc "$i")" in
			fq | mq:fq)
				log_ok "qdisc $i ${KZ_QD_BEFORE[$i]} -> $(bk_root_qdisc "$i")"
				keep+=("$i")
				;;
			*)
				# BBR paces internally (>= 4.13): fq is an improvement, not a requirement
				log_warn "qdisc on $i stays $(bk_root_qdisc "$i") ${out:+($out)}: BBR still paces internally"
				KZ_QDISC_REFUSED+=("$i")
				rerender=1
				;;
			esac
		done
		KZ_QDISC_IFACES=("${keep[@]}")
	fi
	if have tc; then _kz_apply_fq; fi
	_kz_apply_rpstun || errors=$((errors + 1))
	if [[ "$KZ_RPS" == on ]]; then
		local q
		for q in /sys/class/net/"$KZ_RPS_DEV"/queues/rx-*; do
			printf '%s\n' "$KZ_RPS_MASK" >"$q/rps_cpus" 2>/dev/null || errors=$((errors + 1))
			printf '%s\n' "$KZ_RPS_FLOW" >"$q/rps_flow_cnt" 2>/dev/null || errors=$((errors + 1))
		done
		if ((errors)); then
			log_error "could not set RPS/RFS (on $KZ_RPS_DEV)"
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
	# file and live values change together: a tunnel restarting right now must
	# not have its hook write the previous file's values back in between
	qz_kstate_lock 10 || log_warn "the kernel-state lock is still held: continuing"
	local rc=0
	{ _kz_apply_files && _kz_apply_sysctl && _kz_apply_netdev; } || rc=1
	qz_kstate_unlock
	((rc == 0)) || return 1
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
	local f=$QZOP_KZ_ROOT$KZ_F_SYSCTL k t n live b src before _f _n
	kz_boot_simulate ""
	while IFS=$'\t' read -r _f _n k t; do
		before=${KZ_BEFORE[$k]:--} n=${k#net.}
		if ! r_kz_live "$k"; then
			_kz_vrow "$n" "$before" "n/a" "-" SKIP "not present now (module unloaded?)"
			continue
		fi
		live=$REPLY
		b="ok" src=""
		if ! kz_val_meets "$k" "${KZ_BOOT_VAL[$k]:-}" "$t"; then
			b="NO" src=${KZ_BOOT_SRC[$k]:-?}
		fi
		if ! kz_val_meets "$k" "$live" "$t"; then
			_kz_vrow "$n" "$before" "$live" "$b" FAIL "target $t"
		elif [[ "$b" == NO ]]; then
			if [[ "$src" == "$QZOP_KZ_ROOT"/etc/* ]]; then
				_kz_vrow "$n" "$before" "$live" "$b" FAIL "boot: overridden by $src"
			else
				_kz_vrow "$n" "$before" "$live" "$b" WARN "boot: overridden by package file $src"
			fi
		else
			r_kz_norm "$t" # live is normal already
			if [[ "$k" != net.ipv4.ip_local_reserved_ports && "$live" != "$REPLY" ]]; then
				_kz_vrow "$n" "$before" "$live" "$b" OK "kernel rounded target $t up"
			else
				_kz_vrow "$n" "$before" "$live" "$b" OK
			fi
		fi
	done < <(_kz_parse_sysctl "$f")
	# the admin's own settings; a warning, qzop does not edit that file
	k=""
	! _kz_conf_sets || k=$(kz_sysctl_lost "$f" | kz_lost_text)
	[[ -z "$k" ]] || _kz_vrow "/etc/sysctl.conf" "-" "not read at boot" "NO" WARN "$k"
	r_meta "$f" locked
	for k in $REPLY; do
		r_kz_live "$k" || REPLY=n/a
		_kz_vrow "${k#net.}" "${KZ_BEFORE[$k]:--}" "$REPLY" "-" SKIP "host-locked"
	done
	return 0
}

_kz_v_qdisc() {
	local i q
	r_meta "$QZOP_KZ_ROOT$KZ_F_SYSCTL" qdisc
	for i in $REPLY; do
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
	local f=$QZOP_KZ_ROOT$KZ_F_TXQ e n v live saved
	[[ -f "$f" ]] || return 0
	local udev_b="ok"
	kz_udev_running || udev_b="n/a"
	r_meta "$f" txq
	saved=$REPLY
	for e in $saved; do
		n=${e%%=*} v=${e#*=}
		if [[ "$n" == "*" ]]; then
			local d
			for d in /sys/class/net/tun* /sys/class/net/gre* /sys/class/net/backhaul*; do
				[[ -e "$d" ]] || continue
				n=${d##*/}
				[[ " $saved" != *" $n="* ]] || continue
				r_line "$d/tx_queue_len" 0
				live=$REPLY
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
		r_line "/sys/class/net/$n/tx_queue_len" 0
		live=$REPLY
		if ((live >= v)); then
			_kz_vrow "txqueuelen $n" "${KZ_TXQ_BEFORE[$n]:--}" "$live" "$udev_b" OK
		else
			_kz_vrow "txqueuelen $n" "${KZ_TXQ_BEFORE[$n]:--}" "$live" "$udev_b" FAIL "target $v"
		fi
	done
	return 0
}

_kz_v_rps() {
	local f=$QZOP_KZ_ROOT$KZ_F_RPS e dev="" mask="" want="" flow="" q m fc
	[[ -f "$f" ]] || return 0
	r_meta "$f" rps
	for e in $REPLY; do
		case "$e" in dev=*) dev=${e#*=} ;; mask=*) mask=${e#*=} ;; flow=*) flow=${e#*=} ;; esac
	done
	iface_exists "$dev" || return 0
	r_kz_mask "$mask"
	want=$REPLY
	for q in /sys/class/net/"$dev"/queues/rx-*; do
		r_line "$q/rps_flow_cnt" 0
		fc=$REPLY
		r_line "$q/rps_cpus" 0
		r_kz_mask "$REPLY"
		m=$REPLY
		if [[ "$m" == "$want" && "$fc" == "$flow" ]]; then
			_kz_vrow "rps $dev/${q##*/}" "${KZ_RPS_BEFORE[${q##*/}]:--}" "$m/$fc" "udev" OK
		else
			_kz_vrow "rps $dev/${q##*/}" "${KZ_RPS_BEFORE[${q##*/}]:--}" "$m/$fc" "udev" FAIL "target $mask/$flow"
		fi
	done
	return 0
}

_kz_v_udev_syntax() {
	local f bad=0 l all=0
	local -a files=()
	for f in "$KZ_F_TXQ" "$KZ_F_RPS" "$KZ_F_CTUDEV"; do
		[[ ! -f "$QZOP_KZ_ROOT$f" ]] || files+=("$QZOP_KZ_ROOT$f")
	done
	((${#files[@]})) || return 0
	# udevadm takes all of them at once; only when it objects (or is too old
	# to know the option) each is asked about on its own
	if have udevadm && run_to 10 udevadm verify --no-style "${files[@]}" >/dev/null 2>&1; then all=1; fi
	for f in "${files[@]}"; do
		bad=0
		while IFS= read -r l; do
			[[ -z "$l" || "$l" == \#* ]] && continue
			[[ "$l" =~ ^ACTION==\"add(\|move\|change)?\",\ SUBSYSTEM==\"[a-z]+\",\ .*(ATTR\{[a-z_]+\}=\"[^\"]+\"|RUN\+=\"[^\"]+\")$ ]] || bad=1
		done <"$f"
		if ((bad == 0 && !all)) && have udevadm && udevadm verify --help >/dev/null 2>&1; then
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
	local f=$QZOP_KZ_ROOT$KZ_F_LIMITS u v p soft="" hard="" a b c d
	{
		while read -r a b c d _; do
			[[ "$a $c" == "* nofile" ]] || continue
			case "$b" in soft) soft=$d ;; hard) hard=$d ;; esac
		done <"$f"
	} 2>/dev/null || true
	if [[ "$hard" == "$KZ_NOFILE" ]]; then
		_kz_vrow "limits.d nofile (PAM)" "-" "$soft:$KZ_NOFILE" "file" OK
	else
		_kz_vrow "limits.d nofile (PAM)" "-" "missing" "-" FAIL
	fi
	if has_systemd && [[ -z "$QZOP_KZ_ROOT" ]]; then
		# DefaultLimitNOFILE is the hard part; the soft part is ...Soft
		v="" soft="?"
		while IFS='=' read -r a b; do
			case "$a" in DefaultLimitNOFILE) v=$b ;; DefaultLimitNOFILESoft) soft=$b ;; esac
		done < <(run_to 5 systemctl show -p DefaultLimitNOFILE -p DefaultLimitNOFILESoft 2>/dev/null || true)
		if kz_nofile_ok "$v"; then
			_kz_vrow "systemd DefaultLimitNOFILE" "-" "$soft:$v" "file" OK
		else
			_kz_vrow "systemd DefaultLimitNOFILE" "-" "${v:-?}" "file" WARN "manager picks it up at daemon-reexec/reboot"
		fi
	else
		_kz_vrow "systemd DefaultLimitNOFILE" "-" "n/a" "file" SKIP "systemd not running"
	fi
	local -a units=()
	local -A lim=()
	for f in "$QZOP_KZ_ROOT$KZ_UNIT_DIR"/*.service.d/"$KZ_DROPIN"; do
		[[ -f "$f" ]] || continue
		u=${f%/*}
		u=${u##*/}
		u=${u%.d}
		# other qzop modules use the same drop-in name (dnsmasq: Restart=):
		# only the ones carrying an open-file limit are this module's
		while IFS= read -r a || [[ -n "$a" ]]; do
			[[ "$a" =~ ^[[:space:]]*LimitNOFILE[[:space:]]*= ]] && units+=("$u") && break
		done 2>/dev/null <"$f" || true
	done
	if ((${#units[@]})) && has_systemd && [[ -z "$QZOP_KZ_ROOT" ]]; then
		# one question for all: the answers come in this order, a blank line
		# between them
		c=0
		while IFS='=' read -r a b; do
			case "$a" in LimitNOFILE) lim[${units[c]}]=$b ;; "") c=$((c + 1)) ;; esac
		done < <(run_to 10 systemctl show -p LimitNOFILE -- "${units[@]}" 2>/dev/null || true)
	fi
	for u in "${units[@]}"; do
		if has_systemd && [[ -z "$QZOP_KZ_ROOT" ]]; then
			v=${lim[$u]:-}
			if kz_nofile_ok "$v"; then
				_kz_vrow "LimitNOFILE ${u%.service}" "${KZ_UNIT_BEFORE[$u]:--}" "$v" "file" OK
			else
				_kz_vrow "LimitNOFILE ${u%.service}" "${KZ_UNIT_BEFORE[$u]:--}" "${v:-?}" "file" FAIL "systemd did not load the drop-in"
			fi
		else
			_kz_vrow "LimitNOFILE ${u%.service}" "${KZ_UNIT_BEFORE[$u]:--}" "drop-in" "file" SKIP "systemd not running"
		fi
	done
	_kz_v_hook
	# live processes (raised with prlimit; a restart would also pick it up)
	((${#PROC_NAME[@]})) || mx_proc_scan
	for p in "${!PROC_NAME[@]}"; do
		[[ "${PROC_NAME[p]}" =~ ^(x-ui$|xray$|xray-linux|[Bb]ackhaul) ]] || continue
		soft="" hard=""
		{
			while read -r a b c d v _; do
				[[ "$a $b $c" != "Max open files" ]] || { soft=$d hard=$v && break; }
			done <"/proc/$p/limits"
		} 2>/dev/null || true
		[[ -n "$soft" ]] || continue
		r_line "/proc/$p/comm"
		if kz_nofile_ok "$soft" && kz_nofile_ok "$hard"; then
			_kz_vrow "nofile $REPLY ($p)" "${KZ_PID_BEFORE[$p]:--}" "$soft/$hard" "-" OK
		else
			_kz_vrow "nofile $REPLY ($p)" "${KZ_PID_BEFORE[$p]:--}" "$soft/$hard" "-" WARN "raised at the next service restart"
		fi
	done
	return 0
}

# The start hook, per tunnel: on disk and known to systemd. Never a FAIL: a
# host updated from v1.0.x simply does not have it before the next --apply
# (or --tune-kernel), and the guardian covers it in the meantime.
_kz_v_hook() {
	local id u n i=0 k v
	local -a units=()
	local -A post=()
	ra_hook_wanted || return 0
	for id in "${BH_IDS[@]}"; do
		u=${BH[$id/unit]:-}
		[[ "$u" != *.service || "${BH[$id/enabled]:-}" == masked* ]] || units+=("$u")
	done
	((${#units[@]})) || return 0
	if has_systemd && [[ -z "$QZOP_KZ_ROOT" ]]; then
		while IFS='=' read -r k v; do
			case "$k" in ExecStartPost) post[${units[i]}]+=$v ;; "") i=$((i + 1)) ;; esac
		done < <(run_to 10 systemctl show -p Id -p ExecStartPost -- "${units[@]}" 2>/dev/null || true)
	fi
	for u in "${units[@]}"; do
		n="start hook ${u%.service}"
		if ! ra_unit_has_hook "$u" || [[ ! -f "$QZOP_RA_ROOT$RA_UNIT_DIR/$RA_TEMPLATE" ]]; then
			_kz_vrow "$n" "-" "none" "-" WARN "qzop --tune-kernel adds it (daemon-reload only)"
		elif ! has_systemd || [[ -n "$QZOP_KZ_ROOT" ]]; then
			_kz_vrow "$n" "-" "drop-in" "file" SKIP "systemd not running"
		elif [[ "${post[$u]:-}" == *qzop-reassert@* ]]; then
			_kz_vrow "$n" "-" "loaded" "file" OK
		else
			_kz_vrow "$n" "-" "not loaded" "file" WARN "another drop-in clears ExecStartPost= (systemctl cat $u)"
		fi
	done
	return 0
}

_kz_v_health() {
	# BBR adoption: existing sockets keep the CC they were created with. For
	# information only: the guardian, which reads the FAIL rows, does without
	# another walk over every connection.
	if ((!QZ_VERIFY_QUIET)) && have ss && r_kz_live net.ipv4.tcp_congestion_control && [[ "$REPLY" == bbr ]]; then
		local cnt
		cnt=$(run_to 15 ss -tniH state established 2>/dev/null |
			awk '/^[^ \t]/ { n++ } /[ \t]bbr[ \t]/ { b++ } END { printf "%d/%d\n", b, n }' || echo "0/0")
		_kz_vrow "sockets on bbr" "-" "$cnt" "-" INFO "new connections use bbr; existing ones keep their CC"
	fi
	# never break SSH: the default route and its NIC must still be up
	if [[ -n "$DEFAULT_NIC" ]]; then
		local st
		r_line "/sys/class/net/$DEFAULT_NIC/operstate" unknown
		st=$REPLY
		if [[ "$st" == up || "$st" == unknown ]] && [[ -n "$(ip -o route show default 2>/dev/null)" ]]; then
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
		# not the process the audit saw? One that restarted since then is no
		# reason to touch the kernel settings: ask systemd before saying so
		if [[ ! -d /proc/$pid && "$id" == *.service ]] && has_systemd; then
			v=$(run_to 5 systemctl show -p MainPID --value -- "$id" 2>/dev/null || true)
			[[ ! "$v" =~ ^[1-9][0-9]*$ ]] || pid=$v
			v=$(m_get "backhaul/$id/verdict")
		fi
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
	if ((!KZ_PLANNED && !QZ_VERIFY_QUIET)); then
		# standalone verify: discover the default NIC / tunnels for health rows
		# (the guardian's tick did that a moment ago)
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
	_kz_v_fq
	_kz_v_txq
	_kz_v_rps
	_kz_v_rpstun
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

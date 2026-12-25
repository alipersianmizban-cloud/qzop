#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2034,SC2153,SC2154  # KZ_*, RA_*, BH*, W_* are shared with 20-kernel.sh and lib/
#
# qzop :: modules/21-kernel-net.sh  -  the packet-path part of --tune-kernel
# ---------------------------------------------------------------------------
# Loaded after 20-kernel.sh, which calls the _kz_plan_* steps below in its own
# plan / apply / verify; not a module of its own.
#
#   on by default (evidence decides)
#     fq flow_limit         only on a NIC whose fq counts "flows_plimit" drops
#   opt-in (a flag, and the evidence must still agree)
#     --udp-rcvbuf          net.core.rmem_default for overflowing UDP sockets
#     --max-orphans         net.ipv4.tcp_max_orphans
#     --rps-tun UNIT        spread one tunnel's receive work over idle CPUs
#
# What was opted in is remembered in 99-qzop-net.conf ("# qzop-optin:", with
# the value from before) or in 99-qzop-rpstun.tsv, so a later plain
# --tune-kernel or a guardian repair keeps it.
# ---------------------------------------------------------------------------

KZ_FQ_CAP=(0 512 1024 2048 2048)              # flow_limit ceiling per RAM tier
KZ_FQ_MIN=256                                 # smallest raise worth making
KZ_UDP_RCV=(0 0 0 2097152 4194304)            # --udp-rcvbuf per RAM tier, 0 = refused
KZ_ORPHANS=(0 0 0 32768 65536)                # --max-orphans per RAM tier, 0 = refused
KZ_NET_KEEP=400                               # sample lines kept (hours of ticks)
: "${QZOP_KZ_NETSAMPLES:=/var/lib/qzop/qzop-net.tsv}"
: "${QZOP_FQ_NICS:=}"                         # further NICs to look at, by name

declare -gA KZ_FQ_T=() KZ_FQ_BEFORE=() KZ_FQ_WHY=() KZ_FQ_REBUILD=() KZ_FQ_RESET=()
declare -gA KZ_OPTIN=() KZ_NOPERSIST=() KZ_CNT0=()
declare -gA KZ_RPST=() KZ_RPST_BEFORE=() KZ_RPST_WHY=()
declare -ga KZ_RPST_ADD=() KZ_RPST_DEL=() KZ_EVID=()
KZ_FQ_OPT=0 KZ_UDP_OPT=0 KZ_ORPH_OPT=0 KZ_RPST_FILE=0

_kz_net_reset() {
	KZ_FQ_T=() KZ_FQ_BEFORE=() KZ_FQ_WHY=() KZ_FQ_REBUILD=() KZ_FQ_RESET=()
	KZ_OPTIN=() KZ_NOPERSIST=() KZ_RPST=() KZ_RPST_BEFORE=() KZ_RPST_WHY=() KZ_EVID=()
	KZ_RPST_FILE=0
}

# ===========================================================================
# Pure functions (tests/unit_net.sh)
# ===========================================================================
# kz_fq_target PPS TIER -> flow_limit: 100 ms of that packet rate, rounded up
# to a power of two so that a re-run at another hour finds the same number
kz_fq_target() {
	local pps=${1:-0} n=$KZ_FQ_MIN cap=${KZ_FQ_CAP[$2]}
	pps=$(fround "$pps")
	while ((n < pps / 10 && n < cap)); do n=$((n * 2)); done
	((n > cap)) && n=$cap
	echo "$n"
}

# kz_flows_plimit < tc -s qdisc show dev X -> drops because one flow was full
kz_flows_plimit() {
	awk '{ for (i = 1; i < NF; i++) if ($i == "flows_plimit") s += $(i + 1) } END { printf "%d\n", s }'
}

# kz_nic_counters < ethtool -S X -> "OOB ALLOC_FAIL RING_FULL" (vmxnet3 names)
#   pkts rx OOB        packets that arrived while no RX descriptor was free
#   rx buf alloc fail  no memory for a new receive buffer
#   ring full          the TX ring had no room (summed over the queues)
kz_nic_counters() {
	awk -F': *' '
		{ k = $1; sub(/^[ \t]+/, "", k); v = $2 + 0 }
		k == "pkts rx OOB" { oob += v }
		k == "rx buf alloc fail" { af += v }
		k == "ring full" { full += v }
		END { printf "%d %d %d\n", oob, af, full }'
}

# kz_rate_judge COLUMN IFACE DELTA WINDOW_S "BOOT EPOCH UPTIME VALUE" FILE
#   -> "raise|ok<TAB>evidence": is this counter rising? Judged like
#   time_squeeze: this window, the busiest stretch between two guardian ticks,
#   the average since boot.
kz_rate_judge() {
	local f=$6
	[[ -r "$f" ]] || f=/dev/null
	awk -v col="$1" -v ifc="$2" -v d="$3" -v win="$4" -v now="$5" -v lim="$KZ_SQ_DELTA" -v blim="$KZ_SQ_BOOT" '
		BEGIN { split(now, n, " "); have = 0; peak = 0 }
		function step(e, q,   r) {
			if (have && e - pe >= 60 && q >= pq) { r = (q - pq) / (e - pe); if (r > peak) peak = r }
			if (!have || e - pe >= 60) { pe = e; pq = q; have = 1 }
		}
		NF >= 9 && $1 == n[1] && $4 == ifc && $2 + 0 <= n[2] + 0 { step($2 + 0, $col + 0) }
		END {
			step(n[2] + 0, n[4] + 0)
			w = (win > 0 && d > 0 ? d / win : 0)
			b = (n[3] > 0 ? n[4] / n[3] : 0)
			s = (w >= lim || peak >= lim || (b >= blim && n[3] >= 600)) ? "raise" : "ok"
			printf "%s\t%d in %d s, busiest recent stretch %.2f/s, %d since boot (%.3f/s)\n", s, (d > 0 ? d : 0), win, peak, n[4], b
		}' "$f"
}

# kz_peak_pps IFACE BOOT FILE -> highest average TX packet rate between two ticks
kz_peak_pps() {
	local f=$3
	[[ -r "$f" ]] || f=/dev/null
	awk -v ifc="$1" -v boot="$2" '
		NF >= 9 && $1 == boot && $4 == ifc {
			if (have && $2 - pe >= 60 && $6 >= pt) { r = ($6 - pt) / ($2 - pe); if (r > m) m = r }
			pe = $2; pt = $6; have = 1
		}
		END { printf "%d\n", m }' "$f"
}

# kz_cpu_use STAT0 STAT1 (two /proc/stat texts) -> "cpu softirq% idle% steal%"
kz_cpu_use() {
	awk '
		/^cpu[0-9]/ {
			t = 0; for (i = 2; i <= 9; i++) t += $i
			if (NR == FNR) { T[$1] = t; S[$1] = $8 + $7; I[$1] = $5 + $6; L[$1] = $9; next }
			d = t - T[$1]; if (d <= 0) next
			printf "%s %.1f %.1f %.1f\n", substr($1, 4), ($8 + $7 - S[$1]) * 100 / d, ($5 + $6 - I[$1]) * 100 / d, ($9 - L[$1]) * 100 / d
		}' <(printf '%s\n' "$1") <(printf '%s\n' "$2")
}

# kz_rpstun_judge < kz_cpu_use -> "on|HOTCPU|why" or "off|-|why"
# One CPU spends most of its time in softirq and has nothing left, the others
# have room, and the host is not taking CPU away from us (with steal, more CPUs
# to wake only means more waiting).
kz_rpstun_judge() {
	awk '
		{ n++; si[$1] = $2; id[$1] = $3; st += $4; if (hot == "" || $2 + 0 > si[hot] + 0) hot = $1 }
		END {
			if (n < 2) { print "off|-|1 vCPU: nothing to spread to"; exit }
			for (c in id) if (c != hot) rest += id[c]
			rest /= (n - 1); st /= n
			ev = sprintf("CPU%s: %.0f%% softirq, %.0f%% idle; the other %d: %.0f%% idle; steal %.1f%%", hot, si[hot], id[hot], n - 1, rest, st)
			if (si[hot] < 50 || id[hot] > 20) print "off|-|no CPU is saturated with network softirq (" ev ")"
			else if (rest < 30) print "off|-|the other CPUs have no room (" ev ")"
			else if (st >= 10) print "off|-|steal is too high (" ev ")"
			else print "on|" hot "|" ev
		}'
}

# kz_cpu_mask_without N CPU -> RPS bitmap of CPUs 0..N-1 except CPU
kz_cpu_mask_without() {
	local n=$1 skip=$2 w words out="" i v
	words=$(((n + 31) / 32))
	for ((w = words - 1; w >= 0; w--)); do
		v=0
		for ((i = 0; i < 32; i++)); do
			((w * 32 + i < n && w * 32 + i != skip)) && v=$((v | (1 << i)))
		done
		if [[ -z "$out" ]]; then out=$(printf '%x' "$v"); else out+=$(printf ',%08x' "$v"); fi
	done
	echo "$out"
}

# kz_tcp_abort_log < kernel log lines -> "ORPHANS TCP_MEM": the two reasons
# behind TCPAbortOnMemory (tcp_check_oom), which the counter cannot tell apart
kz_tcp_abort_log() {
	awk '/too many orphaned sockets/ { o++ } /out of memory -- consider tuning tcp_mem/ { m++ } END { printf "%d %d\n", o, m }'
}

# ===========================================================================
# Evidence
# ===========================================================================
kz_net_file() { kz_path "$QZOP_KZ_NETSAMPLES"; }

# NICs that carry the tunnels' outer packets: the default one, every real
# device, and what QZOP_FQ_NICS names. Never a TUN.
_kz_nics() {
	local d i
	{
		[[ -n "${DEFAULT_NIC:-}" ]] && echo "$DEFAULT_NIC"
		for d in /sys/class/net/*/device; do
			[[ -e "$d" ]] || continue
			i=${d%/device}
			echo "${i##*/}"
		done
		for i in $QZOP_FQ_NICS; do echo "$i"; done
	} | awk 'NF && !s[$0]++' | while IFS= read -r i; do
		iface_exists "$i" && [[ ! -e "/sys/class/net/$i/tun_flags" ]] && echo "$i"
	done || true
}

_kz_now3() { # "BOOT EPOCH UPTIME"
	local up boot
	read -r up _ </proc/uptime
	boot=$(read_first_line /proc/sys/kernel/random/boot_id 2>/dev/null || echo -)
	printf '%s %s %s\n' "$boot" "$(date +%s)" "${up%%.*}"
}

_kz_plimit_now() { run_to 5 tc -s qdisc show dev "$1" 2>/dev/null | kz_flows_plimit || echo 0; }
_kz_nic_now() {
	if have ethtool; then run_to 5 ethtool -S "$1" 2>/dev/null | kz_nic_counters || true; else echo "0 0 0"; fi
}
_kz_udp_errs() { mx_snmp_get /proc/net/snmp Udp RcvbufErrors; }

# One set of samples per guardian tick:
#   BOOT EPOCH UPTIME IFACE FLOWS_PLIMIT TX_PACKETS RX_OOB ALLOC_FAIL RING_FULL
#   BOOT EPOCH UPTIME udp   RCVBUF_ERRORS 0 0 0 0
kz_net_record() {
	local f t i c tx
	f=$(kz_net_file)
	mkdir -p -- "${f%/*}" 2>/dev/null || return 0
	t=$(_kz_now3)
	{
		tail -n "$KZ_NET_KEEP" -- "$f" 2>/dev/null || true
		while IFS= read -r i; do
			c=$(_kz_nic_now "$i")
			tx=$(read_first_line "/sys/class/net/$i/statistics/tx_packets" 2>/dev/null || echo 0)
			printf '%s %s %s %s %s\n' "$t" "$i" "$(_kz_plimit_now "$i")" "$tx" "${c:-0 0 0}"
		done < <(_kz_nics)
		printf '%s udp %s 0 0 0 0\n' "$t" "$(_kz_udp_errs)"
	} | qz_write_file "$f" 0644 || true
	return 0
}

# Counters before the measurement window (the delta is the freshest evidence)
_kz_net_t0() {
	local i
	KZ_CNT0=()
	[[ -n "${DEFAULT_NIC:-}" ]] || DEFAULT_NIC=$(ip -o route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}' || true)
	while IFS= read -r i; do KZ_CNT0[$i]=$(_kz_plimit_now "$i"); done < <(_kz_nics)
	KZ_CNT0[udp]=$(_kz_udp_errs)
	return 0
}

# The kernel's own words since boot (rate-limited by it: "at least")
KZ_ABORT_SKIP=0 # 1 = lib/telemetry.sh asks itself, next to everything else
_kz_abort_log() {
	((KZ_ABORT_SKIP)) && return 0
	local rc=0
	local re='too many orphaned sockets|out of memory -- consider tuning tcp_mem'
	{
		if have journalctl && has_systemd; then
			run_to 20 journalctl -k -b -q --no-pager -o cat -g "$re" 2>/dev/null
		else
			run_to 10 dmesg 2>/dev/null
		fi
	} | {
		kz_tcp_abort_log || echo "0 0"
	} || rc=${PIPESTATUS[0]}
	# stopped half-way: what it counted is not the answer
	((rc != 124 && rc != 137)) || return 124
}

# UDP sockets that dropped datagrams for want of buffer room, most first:
# "DROPS PROCESS RCVBUF PORT"
_kz_udp_holders() {
	run_to 10 "$QZOP_KZ_SS" -HOuanmp 2>/dev/null | awk '
		{
			d = 0; rb = "?"; p = "?"
			if (match($0, /skmem:\([^)]*\)/)) {
				s = substr($0, RSTART + 7, RLENGTH - 8); n = split(s, a, ",")
				for (i = 1; i <= n; i++) {
					if (a[i] ~ /^d[0-9]+$/) d = substr(a[i], 2) + 0
					if (a[i] ~ /^rb[0-9]+$/) rb = substr(a[i], 3)
				}
			}
			if (match($0, /users:\(\("[^"]*"/)) p = substr($0, RSTART + 9, RLENGTH - 10)
			if (d > 0) { m = split($4, q, ":"); printf "%d %s %s %s\n", d, p, rb, q[m] }
		}' | sort -rn | head -n 5 || true
}

# ===========================================================================
# Opt-in bookkeeping: "# qzop-optin: udp-rcvbuf=1048576 max-orphans=16384"
# (NAME=the value from before it was first opted in)
# ===========================================================================
_kz_optin_saved() { # NAME -> the value from before, rc 1 = not opted in
	local w
	for w in $(sed -n 's/^# qzop-optin: *//p' "$(kz_path "$KZ_F_SYSCTL")" 2>/dev/null | head -n1); do
		if [[ "${w%%=*}" == "$1" && "${w#*=}" =~ ^[0-9]+$ ]]; then
			printf '%s\n' "${w#*=}"
			return 0
		fi
	done
	return 1
}

_kz_net_meta() { # the metadata lines of 99-qzop-net.conf (none when unused)
	local k out=""
	while IFS= read -r k; do [[ -n "$k" ]] && out+=" $k=${KZ_FQ_T[$k]}"; done < <(printf '%s\n' "${!KZ_FQ_T[@]}" | LC_ALL=C sort)
	if ((KZ_KEEP)); then # a NIC that is not there right now keeps its value
		for k in $(_kz_saved_meta fq); do
			[[ -n "${KZ_FQ_T[${k%%=*}]:-}" || -n "${KZ_FQ_RESET[${k%%=*}]:-}" ]] || iface_exists "${k%%=*}" || out+=" $k"
		done
	fi
	[[ -z "$out" ]] || printf '# qzop-fq:%s\n' "$out"
	out=""
	while IFS= read -r k; do [[ -n "$k" ]] && out+=" $k=${KZ_OPTIN[$k]}"; done < <(printf '%s\n' "${!KZ_OPTIN[@]}" | LC_ALL=C sort)
	[[ -z "$out" ]] || printf '# qzop-optin:%s\n' "$out"
	return 0
}

# ===========================================================================
# fq flow_limit (default on)
# ---------------------------------------------------------------------------
# A Backhaul IPX / raw-socket tunnel sends all of one peer's traffic from an
# unconnected raw socket: fq sees ONE flow, and drops above flow_limit (100
# packets, about 2 ms at 50 kpps) while its other 9900 places are free. The
# total limit and the tunnel's socket buffers stay as they are.
# ===========================================================================
_kz_saved_fq() { # IFACE
	sed -n 's/^# qzop-fq: *//p' "$(kz_path "$KZ_F_SYSCTL")" 2>/dev/null | head -n1 | tr ' ' '\n' |
		awk -F= -v i="$1" '$1 == i && $2 ~ /^[0-9]+$/ { print $2; exit }'
}

_kz_plan_fq() {
	local i nodes live saved cnt d verdict why pps p2 t boot up3 mq
	have tc && kz_has_cap 12 || return 0
	up3=$(_kz_now3)
	boot=${up3%% *}
	while IFS= read -r i; do
		saved=$(_kz_saved_fq "$i")
		nodes=$(ra_fq_nodes "$i")
		live=$(ra_fq_min <<<"$nodes")
		if ((KZ_FQ_OPT < 0)); then
			[[ -n "$saved" ]] || continue
			KZ_FQ_BEFORE[$i]=${live:--}
			[[ -n "$live" && "$live" == "$saved" ]] && KZ_FQ_RESET[$i]=100
			_kz_note "--no-fq-limit: fq flow_limit on $i goes back to the kernel's 100"
			continue
		fi
		cnt=$(_kz_plimit_now "$i")
		d=$((cnt - ${KZ_CNT0[$i]:-$cnt}))
		IFS=$'\t' read -r verdict why <<<"$(kz_rate_judge 5 "$i" "$d" "$KZ_WINDOW" "$up3 $cnt" "$(kz_net_file)")"
		[[ -n "$live" ]] && KZ_EVID+=("fq $i: flow_limit $live, dropped because one flow was full: $why")
		[[ -n "$saved" || ("$verdict" == raise && -n "$live") ]] || continue
		pps=$(fround "${W_TX_PPS[$i]:-0}")
		p2=$(kz_peak_pps "$i" "$boot" "$(kz_net_file)")
		((p2 > pps)) && pps=$p2
		t=$(kz_fq_target "$pps" "$KZ_TIER")
		if [[ -n "$saved" ]]; then
			# what is saved stays; more only while drops go on right now
			if ((KZ_KEEP || d <= 0 || t <= saved)); then
				t=$saved
				why="kept from an earlier run ($why)"
			fi
		elif ((t <= live)); then
			_kz_note "fq flow_limit on $i is $live already (100 ms of $pps packets/s would be $t): left alone"
			continue
		fi
		KZ_FQ_T[$i]=$t
		KZ_FQ_BEFORE[$i]=${live:--}
		KZ_FQ_WHY[$i]="$why; 100 ms at $pps packets/s, at most ${KZ_FQ_CAP[KZ_TIER]} for RAM ${KZ_TIER_LABEL[KZ_TIER]}"
		if [[ -z "$live" ]] || ((live < t)); then
			mq=$(run_to 5 tc qdisc show dev "$i" 2>/dev/null | awk '$1 == "qdisc" && $2 == "fq" && $3 == "0:" { n++ } $1 == "qdisc" && $2 == "mq" { m = 1 } END { if (n) print (m ? n : 1), m + 0 }' || true)
			[[ -n "$mq" ]] && KZ_FQ_REBUILD[$i]=$mq
		fi
	done < <(_kz_nics)
	return 0
}

_kz_fq_changes() { # IFACE -> rc 0 when the live value is to be raised
	[[ "${KZ_FQ_BEFORE[$1]:--}" == - ]] || ((KZ_FQ_BEFORE[$1] < KZ_FQ_T[$1]))
}

_kz_print_fq() { # adds to KZ_ACTIONS / any of _kz_print_plan
	local i n m
	for i in "${!KZ_FQ_T[@]}"; do
		_kz_fq_changes "$i" || {
			printf '  %s= fq flow_limit %s %s (%s)%s\n' "$C_DIM" "$i" "${KZ_FQ_BEFORE[$i]}" "${KZ_FQ_WHY[$i]}" "$C_RESET"
			continue
		}
		printf '  ~ fq flow_limit %s %s %s %s  %s[Safe Default] (%s; limit and socket buffers unchanged)%s\n' "$i" \
			"${KZ_FQ_BEFORE[$i]}" "$QZ_ARROW" "${KZ_FQ_T[$i]}" "$C_DIM" "${KZ_FQ_WHY[$i]}" "$C_RESET"
		if [[ -n "${KZ_FQ_REBUILD[$i]:-}" ]]; then
			read -r n m <<<"${KZ_FQ_REBUILD[$i]}"
			if ((m)); then
				printf '      %s! once per boot: %s is multi-queue and its %d fq queues are the kernel'\''s own: they are\n        rebuilt under mq. What waits in them at that moment (a few ms of traffic) is\n        dropped; tunnels and SSH stay up, TCP resends.%s\n' "$C_YELLOW" "$i" "$n" "$C_RESET"
			else
				printf '      %s! once per boot: the fq of %s is the kernel'\''s own and is exchanged; what waits in it\n        at that moment (a few ms of traffic) is dropped, TCP resends.%s\n' "$C_YELLOW" "$i" "$C_RESET"
			fi
		else
			printf '      %schanged in place: nothing queued is lost%s\n' "$C_DIM" "$C_RESET"
		fi
		any=1 KZ_ACTIONS=$((KZ_ACTIONS + 1))
	done
	for i in "${!KZ_FQ_RESET[@]}"; do
		printf '  ~ fq flow_limit %s %s %s %s\n' "$i" "${KZ_FQ_BEFORE[$i]}" "$QZ_ARROW" "${KZ_FQ_RESET[$i]}"
		any=1 KZ_ACTIONS=$((KZ_ACTIONS + 1))
	done
	return 0
}

# rc 0 always: a queue that refuses is an improvement not made, not an error
_kz_apply_fq() {
	local i now q
	for i in "${!KZ_FQ_T[@]}"; do
		now=$(ra_fq_nodes "$i" | ra_fq_min)
		is_uint "$now" && ((now >= KZ_FQ_T[$i])) && continue
		ra_fq_set "$i" "${KZ_FQ_T[$i]}" || true
		now=$(ra_fq_nodes "$i" | ra_fq_min)
		if is_uint "$now" && ((now >= KZ_FQ_T[$i])); then
			log_ok "fq flow_limit $i ${KZ_FQ_BEFORE[$i]} -> $now"
		else
			log_warn "fq flow_limit on $i stays ${now:-not available (no fq)}: not saved"
			unset 'KZ_FQ_T[$i]'
			rerender=1
		fi
	done
	for i in "${!KZ_FQ_RESET[@]}"; do
		while IFS=$'\t' read -r q _; do
			_rb_restore_fq "$i" "$q" "flow_limit=${KZ_FQ_RESET[$i]}" || log_warn "could not reset fq flow_limit on $i ($q)"
		done < <(ra_fq_nodes "$i")
		log_ok "fq flow_limit $i -> $(ra_fq_nodes "$i" | ra_fq_min)"
	done
	return 0
}

_kz_v_fq() {
	local e i want live
	for e in $(sed -n 's/^# qzop-fq: *//p' "$(kz_path "$KZ_F_SYSCTL")" 2>/dev/null | head -n1); do
		i=${e%%=*} want=${e#*=}
		if ! iface_exists "$i"; then
			_kz_vrow "fq flow_limit $i" "${KZ_FQ_BEFORE[$i]:--}" absent "-" SKIP "interface is down/gone"
			continue
		fi
		live=$(ra_fq_nodes "$i" | ra_fq_min)
		if is_uint "$live" && ((live >= want)); then
			_kz_vrow "fq flow_limit $i" "${KZ_FQ_BEFORE[$i]:--}" "$live" "hook" OK "$(ra_fq_nodes "$i" | wc -l) queue(s); set again by the start hook / guardian after a boot"
		else
			_kz_vrow "fq flow_limit $i" "${KZ_FQ_BEFORE[$i]:--}" "${live:-no fq}" "hook" FAIL "target $want"
		fi
	done
	return 0
}

# ===========================================================================
# UDP receive buffer (opt-in: --udp-rcvbuf)
# ===========================================================================
_kz_plan_udp() {
	local errs d cur t before holders="" h verdict why
	errs=$(_kz_udp_errs)
	d=$((errs - ${KZ_CNT0[udp]:-$errs}))
	IFS=$'\t' read -r verdict why <<<"$(kz_rate_judge 5 udp "$d" "$KZ_WINDOW" "$(_kz_now3) $errs" "$(kz_net_file)")"
	cur=$(_kz_cur net.core.rmem_default 0)
	if ((errs > 0)); then
		while IFS= read -r h; do
			[[ -n "$h" ]] && holders+="${holders:+, }$(awk '{ printf "%s:%s %s drops (rb %s)", $2, $4, $1, $3 }' <<<"$h")"
		done < <(_kz_udp_holders)
		KZ_EVID+=("UDP receive buffers full: $why; rmem_default $cur${holders:+; now: $holders}")
	fi
	: "$verdict"
	before=$(_kz_optin_saved udp-rcvbuf || true)
	if ((KZ_UDP_OPT < 0)); then
		if [[ -z "$before" ]]; then
			_kz_note "--no-udp-rcvbuf: it was not opted in"
		else
			_kz_want net.core.rmem_default "$(kz_max "$before" "${KZ_DEF[KZ_TIER]}")" "--no-udp-rcvbuf: back to the value from before the opt-in"
		fi
		return 0
	fi
	t=${KZ_UDP_RCV[KZ_TIER]}
	if [[ -n "$before" ]]; then
		KZ_OPTIN[udp-rcvbuf]=$before
		_kz_want net.core.rmem_default "$cur" "[Opt-In] --udp-rcvbuf, kept from an earlier run (was $before); --no-udp-rcvbuf puts it back"
		return 0
	fi
	if ((!KZ_UDP_OPT)); then
		if ((errs > 0 && t > cur)); then
			_kz_note "[Opt-In] [Needs Benchmark] UDP sockets lost $errs datagram(s) for want of buffer room: --udp-rcvbuf raises rmem_default $cur -> $t (left alone by default)"
		fi
		return 0
	fi
	if ((t == 0)); then
		_kz_note "--udp-rcvbuf refused: RAM ${KZ_TIER_LABEL[KZ_TIER]} is too small for larger default buffers (needs > 2 GiB)"
	elif ((errs == 0)); then
		_kz_note "--udp-rcvbuf refused: no UDP datagram was ever lost to a full receive buffer here (Udp RcvbufErrors = 0)"
	elif ((cur >= t)); then
		_kz_note "--udp-rcvbuf: rmem_default is $cur already (this RAM tier's opt-in value is $t)"
	else
		KZ_OPTIN[udp-rcvbuf]=$cur
		_kz_want net.core.rmem_default "$t" "[Opt-In] --udp-rcvbuf: $errs datagram(s) lost to full receive buffers since boot. New sockets get it at once, existing ones keep theirs; memory is used only while data waits, all UDP together stays under udp_mem ($(kz_live net.ipv4.udp_mem || echo '?') pages)"
	fi
	return 0
}

# ===========================================================================
# TCP orphans / tcp_mem: reported; --max-orphans is opt-in
# ===========================================================================
_kz_plan_orphans() {
	local ab orph mem max now cur t before
	ab=$(mx_snmp_get /proc/net/netstat TcpExt TCPAbortOnMemory)
	read -r orph mem <<<"$(_kz_abort_log)"
	max=$(kz_live net.ipv4.tcp_max_orphans || echo "?")
	now=$(awk '$1 == "TCP:" { for (i = 2; i < NF; i++) if ($i == "orphan") print $(i + 1) }' /proc/net/sockstat 2>/dev/null || true)
	KZ_EVID+=("TCP closed for lack of memory (TCPAbortOnMemory): $ab since boot; kernel log: ${orph:-0}x \"too many orphaned sockets\", ${mem:-0}x \"out of memory -- consider tuning tcp_mem\"; orphans now ${now:-?} of tcp_max_orphans $max")
	before=$(_kz_optin_saved max-orphans || true)
	cur=$(_kz_cur net.ipv4.tcp_max_orphans 0)
	if ((KZ_ORPH_OPT < 0)); then
		if [[ -z "$before" ]]; then
			_kz_note "--no-max-orphans: it was not opted in"
		else
			_kz_want net.ipv4.tcp_max_orphans "$before" "--no-max-orphans: back to the value from before the opt-in"
			KZ_NOPERSIST[net.ipv4.tcp_max_orphans]=1
		fi
		return 0
	fi
	if [[ -n "$before" ]]; then
		KZ_OPTIN[max-orphans]=$before
		_kz_want net.ipv4.tcp_max_orphans "$cur" "[Opt-In] --max-orphans, kept from an earlier run (was $before); --no-max-orphans puts it back"
		return 0
	fi
	t=${KZ_ORPHANS[KZ_TIER]}
	if ((!KZ_ORPH_OPT)); then
		if ((${orph:-0} > 0 && ${mem:-0} == 0)); then
			_kz_note "tcp_mem is NOT the reason connections are cut off here: the limit hit is tcp_max_orphans ($max), closed connections still sending their last data, in short bursts. Report only$( ((t > cur)) && echo "; [Opt-In] --max-orphans raises it to $t, tcp_mem still bounds their memory")"
		elif ((${mem:-0} > 0)); then
			_kz_note "the kernel log says TCP ran out of tcp_mem ${mem}x: report only (tcp_mem now: $(kz_live net.ipv4.tcp_mem || echo '?') pages)"
		fi
		return 0
	fi
	if ((t == 0)); then
		_kz_note "--max-orphans refused: RAM ${KZ_TIER_LABEL[KZ_TIER]} is too small (needs > 2 GiB)"
	elif ((${orph:-0} == 0)); then
		_kz_note "--max-orphans refused: the kernel log has no \"too many orphaned sockets\" since boot"
	elif ((${mem:-0} > 0)); then
		_kz_note "--max-orphans refused: TCP also ran out of tcp_mem here (${mem}x): more orphans would make that worse"
	elif ((cur >= t)); then
		_kz_note "--max-orphans: tcp_max_orphans is $cur already"
	else
		KZ_OPTIN[max-orphans]=$cur
		_kz_want net.ipv4.tcp_max_orphans "$t" "[Opt-In] --max-orphans: ${orph}x \"too many orphaned sockets\" and no tcp_mem shortage since boot; their buffers still count against tcp_mem (max ${KZ_MEMPCT[KZ_TIER]}% of RAM)"
	fi
	return 0
}

# ===========================================================================
# RPS on one tunnel's TUN (opt-in: --rps-tun UNIT)
# ---------------------------------------------------------------------------
# The outer packets of one tunnel (raw IP, no ports) always land on one CPU.
# Its TUN is where the inner flows become visible again, so that is where they
# can be spread. One unit, one interface: found through the device that unit's
# own processes hold open, never by name.
# ===========================================================================
_kz_rpstun_cpu() { # a window of its own, without the audit's CPU use in it
	local a b
	a=$(</proc/stat)
	sleep "$KZ_WINDOW"
	b=$(</proc/stat)
	kz_cpu_use "$a" "$b"
}

_kz_plan_rpstun() {
	local f u i m u2 id known dec why live x
	local -a ifs=()
	f=$(kz_path "$RA_F_RPSTUN")
	if [[ -r "$f" ]]; then
		KZ_RPST_FILE=1
		while IFS=$'\t' read -r u i m; do
			[[ "$u" == *.service && -n "$i" && "$m" =~ ^[0-9a-f,]+$ ]] || continue
			KZ_RPST["$u|$i"]=$m
			KZ_RPST_WHY["$u|$i"]="kept from an earlier run"
		done <"$f"
	fi
	for u in "${KZ_RPST_DEL[@]}"; do
		m=0
		for x in "${!KZ_RPST[@]}"; do
			[[ "${x%%|*}" == "$u" ]] || continue
			KZ_RPST[$x]=0
			KZ_RPST_WHY[$x]="--no-rps-tun"
			m=1
		done
		((m)) || _kz_note "--no-rps-tun $u: it was not opted in"
	done
	for u in "${KZ_RPST_ADD[@]}"; do
		known=0
		for id in "${BH_IDS[@]}"; do [[ "${BH[$id/unit]:-}" == "$u" ]] && known=1; done
		if ((!known)); then
			_kz_note "--rps-tun $u refused: no Backhaul service of exactly this name here"
			continue
		fi
		if ! kz_has_cap 12; then
			_kz_note "--rps-tun $u refused: no CAP_NET_ADMIN here (container)"
			continue
		fi
		mapfile -t ifs < <(ra_own_ifaces "$u")
		if ((${#ifs[@]} != 1)) || [[ -z "${ifs[0]}" || ! -e "/sys/class/net/${ifs[0]}/tun_flags" ]]; then
			_kz_note "--rps-tun $u refused: it must be running with exactly one TUN of its own (found: ${ifs[*]:-none})"
			continue
		fi
		i=${ifs[0]}
		if [[ -n "${KZ_RPST["$u|$i"]:-}" && "${KZ_RPST["$u|$i"]}" != 0 ]]; then
			_kz_note "--rps-tun $u: already on for $i"
			continue
		fi
		live=$(ra_rps_live "$i")
		if [[ "$live" != 0 && -z "${KZ_RPST["$u|$i"]:-}" ]]; then
			_kz_note "--rps-tun $u refused: $i has an RPS mask that is not qzop's (${live:-unreadable})"
			continue
		fi
		dec=$(_kz_rpstun_cpu | kz_rpstun_judge)
		IFS='|' read -r x u2 why <<<"$dec"
		if [[ "$x" != on ]]; then
			_kz_note "--rps-tun $u refused: $why"
			continue
		fi
		KZ_RPST["$u|$i"]=$(kz_cpu_mask_without "$KZ_CPUS" "$u2")
		KZ_RPST_WHY["$u|$i"]="[Opt-In] [Needs Benchmark] $why"
	done
	for x in "${!KZ_RPST[@]}"; do
		KZ_RPST_BEFORE[$x]=$(ra_rps_live "${x#*|}")
	done
	((${#KZ_RPST[@]} == 0)) || KZ_RPST_FILE=1
	return 0
}

_kz_render_rpstun() {
	local x
	_kz_hdr "RPS on single tunnels, opted in with --rps-tun UNIT (undo: --no-rps-tun UNIT)." \
		"Set again by that unit's own start hook and by the guardian, only while that" \
		"unit holds the interface." "unit<TAB>interface<TAB>mask"
	for x in "${!KZ_RPST[@]}"; do
		[[ "${KZ_RPST[$x]}" == 0 ]] || printf '%s\t%s\t%s\n' "${x%%|*}" "${x#*|}" "${KZ_RPST[$x]}"
	done | LC_ALL=C sort
}

_kz_rpstun_changes() { # "UNIT|IFACE" -> rc 0 when the live mask differs
	[[ -n "${KZ_RPST_BEFORE[$1]:-}" ]] || return 1 # not there now: the hook sets it
	_ra_mask_norm "${KZ_RPST[$1]}"
	[[ "${KZ_RPST_BEFORE[$1]}" != "$RA_V" ]]
}

_kz_print_rpstun() {
	local x
	for x in "${!KZ_RPST[@]}"; do
		if _kz_rpstun_changes "$x"; then
			printf '  ~ RPS %s (%s) %s %s %s  %s(%s)%s\n' "${x#*|}" "${x%%|*}" "${KZ_RPST_BEFORE[$x]}" "$QZ_ARROW" "${KZ_RPST[$x]}" "$C_DIM" "${KZ_RPST_WHY[$x]}" "$C_RESET"
			any=1 KZ_ACTIONS=$((KZ_ACTIONS + 1))
		else
			printf '  %s= RPS %s (%s) %s (%s)%s\n' "$C_DIM" "${x#*|}" "${x%%|*}" "${KZ_RPST[$x]}" "${KZ_RPST_WHY[$x]}" "$C_RESET"
		fi
	done
	return 0
}

_kz_apply_rpstun() { # rc 1 = a mask did not take
	local x i own bad=0
	for x in "${!KZ_RPST[@]}"; do
		_kz_rpstun_changes "$x" || continue
		i=${x#*|}
		# asked again right before writing: the unit may have been restarted
		own=" $(ra_own_ifaces "${x%%|*}" | tr '\n' ' ') "
		if [[ "$own" != *" $i "* ]]; then
			log_warn "RPS $i: ${x%%|*} does not hold it any more: left alone (its start hook sets it)"
			continue
		fi
		RA_FIXED=() RA_LEFT=() RA_DRY=0
		unset 'RA_BAD[rps/$i]'
		ra_pass_rpstun "$i" "${KZ_RPST[$x]}"
		if ((${#RA_LEFT[@]})); then
			log_error "RPS $i: ${RA_LEFT[*]} refused"
			bad=1
		else
			log_ok "RPS $i (${x%%|*}): rps_cpus=${KZ_RPST[$x]}"
		fi
	done
	return "$bad"
}

_kz_v_rpstun() {
	local f u i m live
	f=$(kz_path "$RA_F_RPSTUN")
	[[ -r "$f" ]] || return 0
	while IFS=$'\t' read -r u i m; do
		[[ "$u" == *.service && -n "$m" ]] || continue
		if ! iface_exists "$i"; then
			_kz_vrow "rps-tun $i" "${KZ_RPST_BEFORE["$u|$i"]:--}" absent hook SKIP "${u%.service} is down; set at its next start"
			continue
		fi
		live=$(ra_rps_live "$i")
		_ra_mask_norm "$m"
		if [[ "$live" == "$RA_V" ]]; then
			_kz_vrow "rps-tun $i" "${KZ_RPST_BEFORE["$u|$i"]:--}" "$live" hook OK "${u%.service}"
		elif [[ " $(ra_own_ifaces "$u" | tr '\n' ' ') " != *" $i "* ]]; then
			_kz_vrow "rps-tun $i" "${KZ_RPST_BEFORE["$u|$i"]:--}" "$live" hook SKIP "not held by ${u%.service} now: not ours to set"
		else
			_kz_vrow "rps-tun $i" "${KZ_RPST_BEFORE["$u|$i"]:--}" "$live" hook "$( ((QZ_CONVERGE)) && echo WARN || echo FAIL)" "target $m (${u%.service})"
		fi
	done <"$f"
	return 0
}

# --- rollback scope of all of the above --------------------------------------
_kz_net_scope() {
	local i x
	for i in "${!KZ_FQ_T[@]}"; do _kz_fq_changes "$i" && printf 'netdev\tfq\t%s\n' "$i"; done
	for i in "${!KZ_FQ_RESET[@]}"; do printf 'netdev\tfq\t%s\n' "$i"; done
	for x in "${!KZ_RPST[@]}"; do _kz_rpstun_changes "$x" && printf 'netdev\trps\t%s\n' "${x#*|}"; done
	return 0
}

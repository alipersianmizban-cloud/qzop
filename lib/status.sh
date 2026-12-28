#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop :: lib/status.sh  —  `qzop --status`
# ---------------------------------------------------------------------------
# Read-only. Two views:
#   (default)  one-screen dashboard: role, hardware/load/steal, health score,
#              every module's live state, qzop-guardian (last tick per check,
#              frozen resources, recent actions) and recent snapshots.
#              It runs no module verify itself: the "GUARDIAN" column is what
#              the last closed-loop tick proved, the rest is measured now.
#   --live     the Phase 1 per-interface / per-process rate view.
# Every refresh is one measurement window, so all rates/percentages describe
# the last N seconds.
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_STATUS_LOADED:-}" ]] && return 0
_QZOP_STATUS_LOADED=1

_st_cursor_restore() {
	[[ -t 1 ]] && printf '\e[?25h'
	return 0
}

_st_render() {
	local hn la1 la5 la15 _ ratio cpus
	hn=$(hostname 2>/dev/null || echo "?")
	read -r la1 la5 la15 _ </proc/loadavg
	cpus=$(mx_cpu_count)
	ratio=$(fcalc 2 "$la1" / "$cpus")
	printf '%sqzop status%s  %s  %(%H:%M:%S)T  window %ss  %s(Ctrl-C to exit)%s\n' \
		"$C_BOLD" "$C_RESET" "$hn" -1 "$W_ELAPSED" "$C_DIM" "$C_RESET"

	local col=$C_GREEN
	fcmp "$ratio" ">" 1 && col=$C_YELLOW
	fcmp "$ratio" ">" 2 && col=$C_RED
	printf '\n %-10s %s%s %s %s%s  (per-core %s on %s vCPU)\n' "Load" "$col" "$la1" "$la5" "$la15" "$C_RESET" "$ratio" "$cpus"
	col=$C_RESET
	fcmp "$W_CPU_ST" ">" 5 && col=$C_YELLOW
	fcmp "$W_CPU_ST" ">" 15 && col=$C_RED
	printf ' %-10s us %5s%%  sy %5s%%  wa %5s%%  si %5s%%  %sst %5s%%%s  id %5s%%\n' "CPU" \
		"$W_CPU_US" "$W_CPU_SY" "$W_CPU_WA" "$W_CPU_SI" "$col" "$W_CPU_ST" "$C_RESET" "$W_CPU_ID"

	local k v total=0 avail=0 stot=0 sfree=0
	while read -r k v _; do
		case "$k" in
		MemTotal:) total=$v ;; MemAvailable:) avail=$v ;;
		SwapTotal:) stot=$v ;; SwapFree:) sfree=$v ;;
		esac
	done </proc/meminfo
	printf ' %-10s avail %s / %s (%s%%)   swap used %s\n' "Memory" "$(human_bytes $((avail * 1024)))" \
		"$(human_bytes $((total * 1024)))" "$(fpct "$avail" "$total")" "$(human_bytes $(((stot - sfree) * 1024)))"

	local line inuse=0 orphan=0 tw=0 estab="?"
	line=$(grep -E '^TCP:' /proc/net/sockstat 2>/dev/null || true)
	[[ "$line" =~ inuse[[:space:]]+([0-9]+) ]] && inuse=${BASH_REMATCH[1]}
	[[ "$line" =~ orphan[[:space:]]+([0-9]+) ]] && orphan=${BASH_REMATCH[1]}
	[[ "$line" =~ tw[[:space:]]+([0-9]+) ]] && tw=${BASH_REMATCH[1]}
	estab=$(mx_snmp_get /proc/net/snmp Tcp CurrEstab)
	printf ' %-10s estab %s  inuse %s  time_wait %s  orphan %s  retrans %s%%  listen-ovf %s\n' "TCP" \
		"$estab" "$inuse" "$tw" "$orphan" "$W_TCP_RETRANS_PCT" "$W_LISTEN_OVF"
	local cnt mx
	cnt=$(read_first_line /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || true)
	mx=$(read_first_line /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || true)
	[[ -n "$cnt" && -n "$mx" ]] && printf ' %-10s %s / %s (%s%%)\n' "Conntrack" "$cnt" "$mx" "$(fpct "$cnt" "$mx")"

	# Interfaces
	local def i kind
	def=$(awk '$2 == "00000000" {print $1; exit}' /proc/net/route 2>/dev/null || true)
	printf '\n %s%-14s %-6s %12s %12s %9s %9s %7s%s\n' "$C_DIM" IFACE KIND RX/s TX/s "RX pps" "TX pps" DROPS "$C_RESET"
	for i in /sys/class/net/*; do
		i=${i##*/}
		[[ "$i" == lo ]] && continue
		kind=$(iface_kind "$i")
		if [[ "$i" != "$def" ]]; then
			case "$kind" in tun | gre | ipip | sit | ip6gre | ip6tnl | none) : ;; *) continue ;; esac
		fi
		local d=$((${W_RX_DROP[$i]:-0} + ${W_TX_DROP[$i]:-0}))
		col=$C_RESET
		((d > 0)) && col=$C_RED
		printf ' %-14s %-6s %12s %12s %9s %9s %s%7s%s\n' "$i" "$kind" "$(human_rate "${W_RX_BPS[$i]:-0}")" \
			"$(human_rate "${W_TX_BPS[$i]:-0}")" "${W_RX_PPS[$i]:-0}" "${W_TX_PPS[$i]:-0}" "$col" "$d" "$C_RESET"
	done

	# Processes
	local pid name fdl
	if ((${#_ST_PIDS[@]})); then
		printf '\n %s%-8s %-20s %7s %10s %12s %14s%s\n' "$C_DIM" PID NAME CPU% RSS "I/O/s" "FDs/limit" "$C_RESET"
		for pid in "${_ST_PIDS[@]}"; do
			[[ -d "/proc/$pid" ]] || continue
			name=${PROC_NAME[$pid]:-?}
			fdl=$(mx_pid_fd_usage "$pid")
			printf ' %-8s %-20s %7s %10s %12s %14s\n' "$pid" "${name:0:20}" "${W_PID_CPU[$pid]:-0}" \
				"$(human_bytes $(($(mx_pid_rss_kb "$pid") * 1024)))" "$(human_rate "${W_PID_IO_BPS[$pid]:-0}")" "${fdl/ //}"
		done
	fi
	return 0
}

declare -ga _ST_PIDS=()

# ===========================================================================
# Dashboard
# ===========================================================================
# _st_word STATE -> coloured fixed-width state word
_st_word() {
	local c=$C_DIM
	case "$1" in
	OK) c=$C_GREEN ;;
	WARN) c=$C_YELLOW ;;
	FAIL) c=$C_RED ;;
	esac
	printf '%s%-5s%s' "$c" "$1" "$C_RESET"
}

# _st_row NAME STATE DETAIL [GUARDIAN]
_st_row() {
	printf ' %-10s %s %s' "$1" "$(_st_word "$2")" "$3"
	[[ -n "${4:-}" ]] && printf '  %s[guardian: %s]%s' "$C_DIM" "$4" "$C_RESET"
	printf '\n'
}

# _st_ago EPOCH -> "42s ago" / "3m ago" / "2h ago"
_st_ago() {
	local d=$(($(date +%s) - ${1:-0}))
	((d < 0)) && d=0
	if ((d < 120)); then printf '%ss ago' "$d"
	elif ((d < 7200)); then printf '%sm ago' $((d / 60))
	else printf '%sh ago' $((d / 3600)); fi
}

# Guardian's last word per check, from last.tsv: "status: detail"
declare -gA _ST_GD=()
_st_gd_last_load() {
	_ST_GD=()
	local f=${QZOP_GD_STATE_DIR:-/var/lib/qzop/guardian}/last.tsv ck st ep det
	[[ -r "$f" ]] || return 0
	while IFS=$'\t' read -r ck st ep det; do
		[[ -n "$ck" ]] || continue
		_ST_GD[$ck]="$st${det:+: $det}"
		_ST_GD[$ck/epoch]=$ep
		_ST_GD[$ck/status]=$st
	done <"$f"
	return 0
}

# Pull one string field out of a guardian.jsonl line (flat, string-only
# objects written by gd_json, so a regex is exact enough).
_st_jfield() { # LINE KEY
	local re="\"$2\":\"(([^\"\\\\]|\\\\.)*)\""
	[[ "$1" =~ $re ]] && printf '%s' "${BASH_REMATCH[1]//\\\"/\"}"
	return 0
}

_st_kernel() {
	local cc qd ssai ctp managed=0 st=OK det
	[[ -f "${QZOP_KZ_ROOT:-}${KZ_F_SYSCTL:-/etc/sysctl.d/99-qzop-net.conf}" ]] && managed=1
	cc=$(m_get kernel/tcp_congestion_control)
	qd=$(m_get kernel/default_qdisc)
	ssai=$(read_first_line /proc/sys/net/ipv4/tcp_slow_start_after_idle 2>/dev/null || echo '?')
	ctp=$(m_get kernel/conntrack_pct)
	det="${cc:-?} + ${qd:-?}, slow_start_after_idle=$ssai${ctp:+, conntrack ${ctp}%}"
	if ((managed)); then
		# what qzop decided from evidence (it may have chosen no fq, e.g. in LXC)
		local f="${QZOP_KZ_ROOT:-}${KZ_F_SYSCTL:-/etc/sysctl.d/99-qzop-net.conf}" k want live
		for k in net.ipv4.tcp_congestion_control net.core.default_qdisc net.ipv4.tcp_slow_start_after_idle; do
			want=$(sed -n "s/^${k//./\\.}[[:space:]]*=[[:space:]]*//p" "$f" 2>/dev/null | tail -n1)
			[[ -n "$want" ]] || continue
			live=$(read_first_line "/proc/sys/${k//.//}" 2>/dev/null || true)
			if [[ "$live" != "$want" ]]; then
				st=WARN
				det+=", ${k##*.} drifted ($live, want $want)"
			fi
		done
	elif [[ "$cc" != bbr* || "$qd" != fq* || "$ssai" != 0 ]]; then
		st=INFO
	fi
	((managed)) || det+=" (not tuned by qzop: qzop --tune-kernel)"
	_st_row Kernel "$st" "$det" "${_ST_GD[kernel]:-}"
}

# Only when there is something to say: a ring change that waits, one that failed
# at boot, or an RX queue of a vmxnet3 uplink that loses packets
_st_nic() {
	local f row q rp ro
	f=${QZOP_NR_ROOT:-}${NR_F_STATE:-/run/qzop-nicring.state}
	if [[ -f "$f" ]]; then
		_st_row "NIC ring" WARN "not confirmed: the old rings come back at $(nr_meta until <"$f" 2>/dev/null || true) (qzop --nic-ring --confirm | --revert)"
		return 0
	fi
	if [[ -f "${QZOP_NR_ROOT:-}${NR_F_FAILED:-/etc/qzop/qzop-nicring-failed.rules}" ]]; then
		_st_row "NIC ring" WARN "the NIC did not come up with it at a boot, the old ring is back (qzop --nic-ring --verify)"
		return 0
	fi
	case "${NQ_VERDICT:-}" in "" | - | none) return 0 ;; esac
	for row in "${W_NQ[@]}"; do
		read -r q _ _ _ _ _ _ _ _ _ rp ro <<<"$row"
		[[ "$q" == "$NQ_HOT" ]] || continue
		_st_row "NIC ring" INFO "RX queue $q of $NQ_DEV loses packets$([[ "$ro" == - ]] || echo " ($(nq_ppm "$ro" "$rp") per million in $(nq_hours "$NQ_SECS"))"): $(nq_text "$NQ_VERDICT")"
	done
	return 0
}

# Only where --anti-flood is set up, or somebody holds very many connections
_st_flood() {
	local st=OK det net n more=""
	if ((${#FL_SRC[@]})); then
		read -r net n _ <<<"${FL_SRC[0]}"
		((${#FL_SRC[@]} == 1)) || more=" (and $((${#FL_SRC[@]} - 1)) more)"
		det="$net holds $n connections$more"
	fi
	if [[ "${FL_MODE:-off}" == off ]]; then
		[[ -z "${det:-}" ]] || _st_row Flood WARN "$det (qzop --anti-flood --dry-run)"
		return 0
	fi
	[[ "$FL_MODE" == observe && -n "${det:-}" ]] && st=WARN
	if [[ "$FL_LIVE" == 0 ]]; then
		_st_row Flood WARN "--anti-flood is set up but not in the kernel (qzop --anti-flood --yes)"
		return 0
	fi
	n=$((${FL_N_CONN:-0} + ${FL_N_RATE:-0} + ${FL_N_PEN:-0}))
	_st_row Flood "$st" "$FL_MODE: $FL_MAX connections per address; $n new ones $([[ "$FL_MODE" == enforce ]] && echo dropped || echo "over it, none dropped")${det:+; $det}"
}

_st_dns() {
	local conf="${QZOP_DZ_ROOT:-}${DZ_F_CONF:-/etc/dnsmasq.d/99-qzop-dns.conf}" st=OK det ns r rc ms hit up
	ns=$(awk '$1 == "nameserver" { print $2; exit }' /etc/resolv.conf 2>/dev/null || true)
	if [[ ! -f "$conf" ]]; then
		_st_row DNS INFO "resolver ${ns:-none} (no local cache by qzop: qzop --tune-dns)" "${_ST_GD[dns]:-}"
		return 0
	fi
	up=""
	if declare -F _dz_our_upstreams >/dev/null; then up=$(_dz_our_upstreams); fi
	if ! qz_svc_active dnsmasq; then
		_st_row DNS FAIL "dnsmasq NOT running; resolv.conf -> ${ns:-none}" "${_ST_GD[dns]:-}"
		return 0
	fi
	# two numbers that mean different things: what a client waits for a name
	# the cache has (asked twice, the second answer counts), and what a miss
	# costs at the first upstream
	local dom=${QZOP_DNS_TEST_DOMAIN:-cloudflare.com} urc="" ums="" u1
	r=timeout
	if declare -F dz_query >/dev/null; then
		r=$(dz_query 127.0.0.1 "$dom" 2 || echo timeout)
		[[ "$r" == "0 "* ]] && r=$(dz_query 127.0.0.1 "$dom" 2 || echo timeout)
		u1=${up%% *}
		[[ -n "$u1" ]] && read -r urc ums _ <<<"$(dz_query "$u1" "$dom" 2 || echo timeout)"
	fi
	read -r rc ms _ <<<"$r"
	hit=$(_cmp_dns_nowait 2>/dev/null || true)
	det="dnsmasq up, cache "
	if [[ "$rc" == 0 ]] && is_num "$ms"; then det+="${ms} ms"; else det+="no answer"; st=FAIL; fi
	if [[ -n "${u1:-}" ]]; then
		if [[ "$urc" == 0 ]] && is_num "$ums"; then
			det+=", upstream ${ums} ms ($u1)"
		else
			det+=", upstream $u1 no answer"
			[[ "$st" == OK ]] && st=WARN
		fi
	fi
	local nw="" cached="" stale=""
	read -r nw cached stale <<<"$hit" || true
	det+=", answered without waiting ${nw:-?}%"
	if [[ -n "$stale" ]] && fcmp "$stale" ">" 0; then det+=" (cached ${cached}% + stale ${stale}%)"; fi
	det+=", upstreams ${up:-?}"
	if [[ "$ns" != 127.0.0.1 ]]; then
		[[ "$st" == OK ]] && st=WARN
		det+=", resolv.conf -> ${ns:-none} (drift)"
	fi
	_st_row DNS "$st" "$det" "${_ST_GD[dns]:-}"
}

_st_xui() {
	local cfg=${XRAY_CONFIG:-} srv strat fr st=OK
	if [[ "$(m_get xui/installed)" != yes && -z "$cfg" ]]; then
		_st_row 3x-ui - "not installed"
		return 0
	fi
	if [[ -z "$cfg" || ! -r "$cfg" ]] || ! declare -F _dz_cfg_state >/dev/null || ! have python3; then
		_st_row 3x-ui INFO "installed (xray config.json not readable here)"
		return 0
	fi
	read -r srv strat fr <<<"$(_dz_cfg_state "$cfg")"
	# freedom AsIs without a dns block dials through the OS resolver: with
	# resolv.conf -> 127.0.0.1 -> dnsmasq that is the healthy setup (OK)
	local ns cin=0 jd
	ns=$(awk '$1 == "nameserver" { print $2; exit }' /etc/resolv.conf 2>/dev/null || true)
	[[ "$ns" == 127.0.0.1 ]] && qz_svc_active dnsmasq && cin=1
	IFS=$'\t' read -r st jd <<<"$(qz_xray_dns_judge "${srv:-none}" "${fr:--}" "$cin")"
	_st_row 3x-ui "$st" "xray dns ${srv:-?} (${strat:--}), freedom ${fr:--}: $jd, x-ui $(m_get xui/service_active)"
}

_st_tunnels() {
	local id u v ifc mtu again=0 st=OK
	local -a lines=()
	if ((${#BH_IDS[@]} == 0)); then
		_st_row Tunnels - "no Backhaul units found" "${_ST_GD[tunnels]:-}"
		return 0
	fi
	for id in "${BH_IDS[@]}"; do
		u=${BH[$id/unit]:-$id}
		v=$(m_get "backhaul/$id/verdict")
		ifc=${BH[$id/ifaces]:-}
		ifc=${ifc%% *}
		mtu=""
		[[ -n "$ifc" && -r "/sys/class/net/$ifc/mtu" ]] && mtu=$(read_first_line "/sys/class/net/$ifc/mtu")
		lines+=("$(printf '   %-34s %-12s %-10s mtu %-5s RX %-11s TX %s' "${u:0:34}" "${v:-?}" "${ifc:--}" "${mtu:--}" \
			"$(human_rate "${W_RX_BPS[${ifc:-_}]:-0}")" "$(human_rate "${W_TX_BPS[${ifc:-_}]:-0}")")")
		[[ "${TI_HOUR[$id]:-0}" == 0 ]] || lines+=("     interface recreated $(ti_text "$id")")
		((${TI_HOUR[$id]:-0} < TI_WARN)) || again=1
	done
	# the same count the guardian reports
	bh_tally
	((BH_N_LEFT || BH_N_BURN || again)) && st=WARN
	((BH_N_DOWN)) && st=FAIL
	_st_row Tunnels "$st" "$(bh_tally_text)" "${_ST_GD[tunnels]:-}"
	printf '%s\n' "${lines[@]}"
}

_st_disk() {
	local pct jb sw stk st=OK
	stk=$(m_get mem/swap_total_kb)
	is_uint "$stk" || stk=0
	pct=$(m_get disk/root_used_pct)
	jb=$(m_get disk/journald_bytes)
	sw=$(m_get mem/swap_used_pct)
	if is_uint "${pct%%.*}"; then
		((${pct%%.*} >= ${QZOP_GUARD_DISK_PCT:-85})) && st=WARN
		((${pct%%.*} >= 95)) && st=FAIL
	fi
	_st_row Disk/Swap "$st" "root ${pct:-?}% used, journald $(human_bytes "${jb:-0}"), swap ${sw:-0}% used of $(human_bytes $((stk * 1024)))" "${_ST_GD[disk]:-}"
}

_st_guardian() {
	local timer=${GD_TIMER:-qzop-guardian.timer} st=OK det next tick="" iv
	iv=${QZOP_GUARD_INTERVAL:-3}
	if ! has_systemd; then
		_st_row Guardian - "needs systemd"
		return 0
	fi
	if [[ ! -f "/etc/systemd/system/$timer" ]]; then
		_st_row Guardian - "not installed (qzop --guardian, or qzop --apply)"
		return 0
	fi
	if qz_svc_active "$timer"; then
		next=$(run_to 5 systemctl show "$timer" -p NextElapseUSecRealtime --value 2>/dev/null || true)
		det="timer active, next ${next:-?}"
	else
		st=FAIL det="timer NOT active (systemctl enable --now $timer)"
	fi
	if [[ -n "${_ST_GD[tick/epoch]:-}" ]]; then
		tick=${_ST_GD[tick/epoch]}
		det+=", last tick $(_st_ago "$tick") (${_ST_GD[tick/status]:-?})"
		(($(date +%s) - tick > iv * 120 + 120)) && [[ "$st" == OK ]] && st=WARN det+=" - overdue"
	else
		det+=", no tick yet"
	fi
	[[ "${_ST_GD[tick/status]:-}" == deadman ]] && st=FAIL
	_st_row Guardian "$st" "$det"
}

_st_frozen() {
	declare -F gd_state_load >/dev/null || return 0
	[[ -r "${QZOP_GD_STATE_DIR:-/var/lib/qzop/guardian}/state.tsv" ]] || return 0
	local rows k w why
	gd_state_load
	rows=$(gd_frozen_list 2>/dev/null || true)
	[[ -n "$rows" ]] || return 0
	printf ' %sCircuit breaker / backoff%s  (clear: qzop --guardian-unfreeze <key|all>)\n' "$C_BOLD" "$C_RESET"
	while IFS=$'\t' read -r k w why; do
		printf '   %s%-14s%s %-26s %s\n' "$C_YELLOW" "$k" "$C_RESET" "$w" "${why:0:70}"
	done <<<"$rows"
}

_st_events() {
	local f=${QZOP_LOG_DIR:-/var/log/qzop}/guardian.jsonl line ev res c ts
	local -a ls=()
	[[ -r "$f" ]] || return 0
	mapfile -t ls < <(tail -n 400 -- "$f" 2>/dev/null | grep -v '"dry":"1"' | grep -vE '"event":"(probe|skip)"' | tail -n "${1:-6}" || true)
	((${#ls[@]})) || return 0
	printf ' %sRecent guardian actions%s  (%s)\n' "$C_BOLD" "$C_RESET" "$f"
	for line in "${ls[@]}"; do
		ts=$(_st_jfield "$line" ts)
		res=$(_st_jfield "$line" res)
		ev=$(_st_jfield "$line" event)
		c=$(_st_jfield "$line" result)
		case "$c" in
		ok | start | healed | cleared | unfrozen) c="$C_GREEN$c$C_RESET" ;;
		fail | frozen | rolledback | deadman | down | drift) c="$C_YELLOW$c$C_RESET" ;;
		esac
		printf '   %s %-12s %-10s %s  %s\n' "${ts:5:11}" "${res:0:12}" "${ev:0:10}" "$c" "$(_st_jfield "$line" detail | cut -c1-70)"
	done
}

_st_snapshots() {
	local id
	local -a ids=()
	mapfile -t ids < <(bk_list_ids 2>/dev/null | tail -n "${1:-3}")
	((${#ids[@]})) || return 0
	printf ' %sRecent snapshots%s  (qzop --rollback ID | qzop --audit --compare ID)\n' "$C_BOLD" "$C_RESET"
	for id in "${ids[@]}"; do
		printf '   %-22s %-28s %s\n' "$id" "$(bk_meta "$id" REASON 2>/dev/null | cut -c1-28)" \
			"$([[ -r "$QZOP_BACKUP_ROOT/$id/state/metrics.tsv" ]] && echo "(has metrics)")"
	done
}

_st_dashboard() {
	local col=$C_GREEN sc=${SCORE_TOTAL:-?} st
	is_uint "$sc" && { ((sc < 75)) && col=$C_YELLOW; ((sc < 60)) && col=$C_RED; }
	printf '%sqzop %s status%s  %s  %(%Y-%m-%d %H:%M:%S)T  role %s%s%s (%s)\n' "$C_BOLD" "$QZOP_VERSION" "$C_RESET" \
		"$(m_get system/hostname)" -1 "$C_BOLD" "$(m_get role/detected)" "$C_RESET" "$(m_get role/confidence)"
	st=OK
	fcmp "$(m_get cpu/steal_pct || echo 0)" ">" 5 && st=WARN
	fcmp "$(m_get cpu/load_ratio1 || echo 0)" ">" 1.5 && st=WARN
	fcmp "$(m_get cpu/steal_pct || echo 0)" ">" 15 && st=FAIL
	_st_row System "$st" "$(m_get system/virtualization) $(m_get cpu/vcpus) vCPU, load/core $(m_get cpu/load_ratio1), steal $(m_get cpu/steal_pct)%, softirq $(m_get cpu/softirq_pct)%, mem avail $(m_get mem/available_pct)%"
	printf ' %-10s %s%s / 100 (grade %s)%s   %s(qzop --audit for the findings)%s\n\n' "Health" "$col$C_BOLD" "$sc" \
		"${SCORE_GRADE:-?}" "$C_RESET" "$C_DIM" "$C_RESET"
	_st_gd_last_load
	_st_kernel
	_st_nic
	_st_flood
	_st_dns
	_st_xui
	_st_tunnels
	_st_disk
	_st_guardian
	printf '\n'
	_st_frozen
	_st_events 6
	_st_snapshots 3
	return 0
}

status_usage() {
	cat <<EOF
Usage: qzop --status [--watch|-w] [--interval SECONDS] [--live]
       qzop --status --json

  (default)     print the dashboard once and exit 0 (safe in scripts and
                after &&: sudo qzop --apply --yes && sudo qzop --status)
  --watch, -w   keep refreshing on a terminal until Ctrl-C
  --interval N  refresh period, implies --watch (dashboard: 5..300,
                --live: 1..60 seconds)
  --live        per-interface / per-process rates over a 2 s sample
  --json        one JSON document (docs/schema/qzop-status-1.json) in under
                5 s. Exit code: 0 complete, 3 partial ("complete": false, the
                missing parts are in "errors"). The guardian writes the same
                document to $QZOP_STATUS_FILE at every tick
  --once        accepted for compatibility (it is the default)
EOF
}

status_main() {
	# one frame by default: a status that never returns would block
	# `qzop --apply --yes && qzop --status` and every script that calls it
	local once=1 watch=0 force_once=0 interval="" live=0 json=0 rc=0
	while (($#)); do
		case "$1" in
		--once) force_once=1 ;;
		--watch | -w) watch=1 ;;
		--live) live=1 ;;
		--json) json=1 ;;
		--interval)
			shift
			if ! { is_uint "${1:-}" && (($1 >= 1 && $1 <= 300)); }; then die "--interval needs 1..300 seconds"; fi
			interval=$1
			watch=1
			;;
		-h | --help)
			status_usage
			return 0
			;;
		*) die "unknown status option: $1" 2 ;;
		esac
		shift
	done
	if ((json)); then
		((watch || live)) && die "--json prints one document: it does not go with --watch, --interval or --live" 2
		tm_main status 2 || rc=$?
		return "$rc"
	fi
	((watch && !force_once)) && once=0
	[[ -t 1 ]] || once=1
	_qz_init_glyphs
	if ((!once)); then
		qz_on_exit _st_cursor_restore
		printf '\e[?25l'
	fi
	local out
	if ((live)); then
		interval=${interval:-2}
		((interval <= 60)) || die "--live --interval needs 1..60 seconds"
		while :; do
			mx_proc_scan
			mapfile -t _ST_PIDS < <(mx_find_pids '^(xray|x-ui$|[Bb]ackhaul|gost$|realm$|haproxy$)')
			mx_window_sample "$interval" "${_ST_PIDS[@]}"
			out=$(_st_render)
			((once)) || printf '\e[H\e[2J'
			printf '%s\n' "$out"
			((once)) && break
		done
		return 0
	fi
	interval=${interval:-10}
	((interval >= 5)) || interval=5
	while :; do
		audit_collect 2 >/dev/null 2>&1 || true
		out=$(_st_dashboard)
		((once)) || printf '\e[H\e[2J'
		printf '%s\n' "$out"
		((once)) && break
		sleep "$((interval > 2 ? interval - 2 : 1))"
	done
	return 0
}

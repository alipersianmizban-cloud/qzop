#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2034  # QZOP_QUIET / QZ_AUDIT_DONE are read by other files
#
# qzop :: lib/compare.sh  -  PHASE 5
# Live-metric baselines and `qzop --audit --compare <snapshot>`
# ---------------------------------------------------------------------------
# Every snapshot taken after a measurement (module runs, --apply, the
# guardian, `--audit --baseline`) stores state/metrics.tsv: the live numbers
# the change was decided on. --compare measures the same set again and gives
# each metric a verdict:
#
#   IMPROVED   moved in the good direction by more than its noise tolerance
#   UNCHANGED  within tolerance (max(abs, rel * |baseline|))
#   REGRESSED  moved in the bad direction by more than its tolerance
#   CHANGED    a setting/state that has no better/worse direction (mtu, qdisc)
#
# Window metrics (drops/s, retransmits, RTT) depend on the traffic of the
# moment: compare at a similar hour, and with the same --window.
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_COMPARE_LOADED:-}" ]] && return 0
_QZOP_COMPARE_LOADED=1

QZ_AUDIT_DONE=0 # set once M[] holds a fresh measurement in this process

# cmp_spec KEY -> "DIRECTION ABS_TOL REL_TOL LABEL"
#   DIRECTION: hi (bigger is better) | lo (smaller is better) |
#              state (tunnel verdict) | info (no direction)
cmp_spec() {
	case "$1" in
	score/total) echo "hi 2 0 health-score" ;;
	cpu/steal_pct) echo "lo 1 0 cpu-steal-%" ;;
	cpu/load_ratio1) echo "lo 0.1 0.15 load-per-core" ;;
	cpu/softirq_pct) echo "lo 1 0.2 softirq-%" ;;
	cpu/iowait_pct) echo "lo 1 0.2 iowait-%" ;;
	mem/available_pct) echo "hi 3 0 ram-available-%" ;;
	mem/swap_used_pct) echo "lo 5 0 swap-used-%" ;;
	mem/swap_total_kb) echo "info 0 0 swap-size-KiB" ;;
	kernel/rtt_p50_ms) echo "lo 2 0.15 tcp-rtt-p50-ms" ;;
	kernel/rtt_p90_ms) echo "lo 3 0.15 tcp-rtt-p90-ms" ;;
	sockets/retrans_pct_window) echo "lo 0.2 0.2 tcp-retrans-%" ;;
	sockets/listen_overflows_ps) echo "lo 0.5 0 listen-overflows/s" ;;
	sockets/tcp_estab) echo "info 0 0 tcp-established" ;;
	kernel/softnet_drop_ps) echo "lo 0.5 0 softnet-drops/s" ;;
	kernel/conntrack_pct) echo "lo 5 0 conntrack-fill-%" ;;
	nic/drops_ps) echo "lo 0.5 0.2 nic+tun-drops/s" ;;
	kernel/tcp_congestion_control) echo "info 0 0 congestion-control" ;;
	kernel/default_qdisc) echo "info 0 0 default-qdisc" ;;
	dns/latency_ms) echo "lo 2 0.2 dns-latency-ms" ;;
	dns/cache_hit_pct) echo "hi 5 0 dns-cache-hit-%" ;;
	dns/no_wait_pct) echo "hi 5 0 dns-answered-without-wait-%" ;;
	dns/resolver) echo "info 0 0 dns-resolver" ;;
	disk/root_used_pct) echo "lo 1 0 disk-used-%" ;;
	disk/journald_bytes) echo "lo 8388608 0.1 journald-bytes" ;;
	tunnels/healthy) echo "hi 0 0 tunnels-healthy" ;;
	tunnels/unhealthy) echo "lo 0 0 tunnels-unhealthy" ;;
	tunnel/*/verdict) echo "state 0 0 ${1#tunnel/}" ;;
	tunnel/*/mtu) echo "info 0 0 ${1#tunnel/}" ;;
	*) echo "info 0 0 $1" ;;
	esac
}

# Tunnel verdicts that mean "users are served"
cmp_tunnel_good() { [[ "$1" =~ ^(LIVE|IDLE)$ ]]; }

# cmp_verdict KEY BASELINE NOW -> IMPROVED | UNCHANGED | REGRESSED | CHANGED | N/A
cmp_verdict() {
	local key=$1 b=${2:-} n=${3:-} dir abs rel _
	read -r dir abs rel _ <<<"$(cmp_spec "$key")"
	if [[ -z "$b" || -z "$n" || "$b" == - || "$n" == - ]]; then
		echo "N/A"
		return 0
	fi
	case "$dir" in
	info)
		if [[ "$b" == "$n" ]]; then echo UNCHANGED; else echo CHANGED; fi
		return 0
		;;
	state)
		if [[ "$b" == "$n" ]]; then
			echo UNCHANGED
		elif cmp_tunnel_good "$n" && ! cmp_tunnel_good "$b"; then
			echo IMPROVED
		elif cmp_tunnel_good "$b" && ! cmp_tunnel_good "$n"; then
			echo REGRESSED
		else
			echo CHANGED
		fi
		return 0
		;;
	esac
	if ! is_num "$b" || ! is_num "$n"; then
		echo "N/A"
		return 0
	fi
	awk -v b="$b" -v n="$n" -v d="$dir" -v a="$abs" -v r="$rel" 'BEGIN {
		b += 0; n += 0; tol = a + 0; t2 = (b < 0 ? -b : b) * r; if (t2 > tol) tol = t2
		diff = n - b
		if ((diff < 0 ? -diff : diff) <= tol) { print "UNCHANGED"; exit }
		good = (d == "hi") ? (diff > 0) : (diff < 0)
		print (good ? "IMPROVED" : "REGRESSED")
	}'
}

# ---------------------------------------------------------------------------
# Collection (needs M[] from audit_collect / audit_main in this process)
# ---------------------------------------------------------------------------
_cmp_per_s() { # COUNT -> COUNT / window seconds, 2 decimals
	awk -v c="${1:-0}" -v w="${W_ELAPSED:-0}" 'BEGIN { printf "%.2f\n", (w + 0 > 0) ? c / w : c }'
}

# System resolver latency: median of three lookups through the first
# nameserver in resolv.conf (the path every process on the box uses).
# -> "MEDIAN_MS NAMESERVER" (nothing when it does not answer)
_cmp_dns_latency() {
	local ns i r ms
	local -a v=()
	declare -F dz_query >/dev/null || return 0
	ns=$(awk '$1 == "nameserver" { print $2; exit }' /etc/resolv.conf 2>/dev/null || true)
	[[ -n "$ns" ]] || return 0
	for i in 1 2 3; do
		r=$(dz_query "$ns" "${QZOP_DNS_TEST_DOMAIN:-cloudflare.com}" 2 2>/dev/null || true)
		read -r _ ms _ <<<"$r"
		[[ "$r" == "0 "* ]] && is_num "$ms" && v+=("$ms")
		: "$i"
	done
	((${#v[@]})) || return 0
	printf '%s\n' "${v[@]}" | sort -n | awk -v ns="$ns" '{ a[NR] = $1 } END { print a[int((NR + 1) / 2)], ns }'
}

# dnsmasq since its start: "ANSWERED_WITHOUT_WAITING% CACHED% STALE%"
_cmp_dns_nowait() {
	declare -F _dz_stats_full >/dev/null || return 0
	qz_svc_active dnsmasq || return 0
	local st
	st=$(_dz_stats_full 2>/dev/null || true)
	dz_nowait "$(dz_stat local "$st")" "$(dz_stat forwarded "$st")" "$(dz_stat stale "$st")" || true
}

# qz_metrics_collect -> "key<TAB>value" lines for the compare set
qz_metrics_collect() {
	local k i drops=0 good=0 badn=0 id u v ifc
	for k in score/total cpu/steal_pct cpu/load_ratio1 cpu/softirq_pct cpu/iowait_pct \
		mem/available_pct mem/swap_used_pct mem/swap_total_kb kernel/rtt_p50_ms kernel/rtt_p90_ms \
		sockets/retrans_pct_window kernel/conntrack_pct \
		kernel/tcp_congestion_control kernel/default_qdisc disk/root_used_pct disk/journald_bytes; do
		if [[ "$k" == score/total ]]; then v=${SCORE_TOTAL:-}; else v=$(m_get "$k"); fi
		[[ -n "$v" ]] && printf '%s\t%s\n' "$k" "$v"
	done
	printf '%s\t%s\n' sockets/listen_overflows_ps "$(_cmp_per_s "$(m_get sockets/listen_overflows_window)")"
	printf '%s\t%s\n' kernel/softnet_drop_ps "$(_cmp_per_s "$(m_get kernel/softnet_drop_window)")"
	for i in /sys/class/net/*; do
		i=${i##*/}
		[[ "$i" == lo ]] && continue
		drops=$((drops + ${W_RX_DROP[$i]:-0} + ${W_TX_DROP[$i]:-0}))
	done
	printf '%s\t%s\n' nic/drops_ps "$(_cmp_per_s "$drops")"
	local lat="" ns=""
	read -r lat ns <<<"$(_cmp_dns_latency 2>/dev/null || true)"
	[[ -n "$lat" ]] && printf '%s\t%s\n%s\t%s\n' dns/latency_ms "$lat" dns/resolver "$ns"
	local nw hit stale
	read -r nw hit stale <<<"$(_cmp_dns_nowait)" || true
	if [[ -n "${nw:-}" ]]; then
		printf '%s\t%s\n' dns/no_wait_pct "$nw"
		# with a stale cache an expired name is no "hit" though nobody waited:
		# the plain hit ratio would show a drop that is none
		fcmp "$stale" ">" 0 || printf '%s\t%s\n' dns/cache_hit_pct "$hit"
	fi
	for id in "${BH_IDS[@]}"; do
		u=${BH[$id/unit]:-$id}
		[[ "$u" == *.service ]] || continue
		v=$(m_get "backhaul/$id/verdict")
		[[ -n "$v" ]] || continue
		printf 'tunnel/%s/verdict\t%s\n' "$u" "$v"
		case "$v" in
		LIVE | IDLE) good=$((good + 1)) ;;
		STALLED | FAILED | CRASH-LOOP | IDLE-BURNING) badn=$((badn + 1)) ;;
		esac
		ifc=${BH[$id/ifaces]:-}
		ifc=${ifc%% *}
		[[ -n "$ifc" && -r "/sys/class/net/$ifc/mtu" ]] && printf 'tunnel/%s/mtu\t%s\n' "$u" "$(read_first_line "/sys/class/net/$ifc/mtu")"
	done
	if ((${#BH_IDS[@]})); then
		printf '%s\t%s\n' tunnels/healthy "$good" tunnels/unhealthy "$badn"
	fi
	return 0
}

# Write metrics into a snapshot being built (lib/backup.sh calls this).
qz_metrics_into() { # DIR
	((QZ_AUDIT_DONE)) || return 0
	{
		printf '# qzop %s live metrics %(%Y-%m-%dT%H:%M:%S%z)T window=%ss\n' "$QZOP_VERSION" -1 "${W_ELAPSED:-?}"
		qz_metrics_collect
	} >"$1/metrics.tsv" 2>/dev/null || true
	return 0
}

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
# cmp_table BASELINE_TSV NOW_TSV -> "key<TAB>base<TAB>now<TAB>verdict" (base order,
# then keys that only exist now)
cmp_table() {
	local key b n
	local -A base=() now=()
	local -a order=()
	while IFS=$'\t' read -r key b; do
		[[ -n "$key" && "$key" != \#* ]] || continue
		[[ -n "${base[$key]+x}" ]] || order+=("$key")
		base[$key]=$b
	done <"$1"
	# a baseline of qzop <= 1.1.0: without a stale cache the two are the same
	if [[ -n "${base[dns/cache_hit_pct]:-}" && -z "${base[dns/no_wait_pct]:-}" ]]; then
		base[dns/no_wait_pct]=${base[dns/cache_hit_pct]}
		order+=(dns/no_wait_pct)
	fi
	while IFS=$'\t' read -r key n; do
		[[ -n "$key" && "$key" != \#* ]] || continue
		[[ -n "${base[$key]+x}" || -n "${now[$key]+x}" ]] || order+=("$key")
		now[$key]=$n
	done <"$2"
	for key in "${order[@]}"; do
		printf '%s\t%s\t%s\t%s\n' "$key" "${base[$key]:--}" "${now[$key]:--}" \
			"$(cmp_verdict "$key" "${base[$key]:--}" "${now[$key]:--}")"
	done
}

compare_main() { # SNAPSHOT_SPEC WINDOW JSON
	local spec=$1 window=${2:-2} json=${3:-0} id f now
	id=$(bk_resolve "$spec")
	f="$QZOP_BACKUP_ROOT/$id/state/metrics.tsv"
	[[ -r "$f" ]] || die "snapshot $id has no live metrics (taken before qzop 1.0 or without a measurement). Record one now with: qzop --audit --baseline" 2
	((json)) && QZOP_QUIET=1
	audit_collect "$window" >/dev/null
	now=$(mktemp)
	qz_metrics_collect >"$now" 2>/dev/null || true
	local rows imp=0 reg=0 unc=0 chg=0 key b n v label c
	rows=$(cmp_table "$f" "$now")
	rm -f -- "$now"
	if ((json)); then
		printf '{"baseline":%s,"baseline_created":%s,"now":%s,"metrics":[' "$(json_escape "$id")" \
			"$(json_escape "$(bk_meta "$id" CREATED_AT || echo '?')")" "$(json_escape "$(date -Is)")"
		local first=1
		while IFS=$'\t' read -r key b n v; do
			[[ -n "$key" ]] || continue
			((first)) || printf ','
			first=0
			printf '{"key":%s,"baseline":%s,"now":%s,"verdict":%s}' "$(json_escape "$key")" "$(json_escape "$b")" \
				"$(json_escape "$n")" "$(json_escape "$v")"
		done <<<"$rows"
		printf ']}\n'
		return 0
	fi
	printf '\n%s%s qzop %s - compare: live now vs snapshot %s%s\n' "$C_BOLD" "${QZ_HR:-==}" "$QZOP_VERSION" "$id" "$C_RESET"
	printf '  %sbaseline: %s (%s)   now: %(%Y-%m-%d %H:%M:%S)T, %ss window%s\n' "$C_DIM" \
		"$(bk_meta "$id" CREATED_AT || echo '?')" "$(bk_meta "$id" REASON || echo '?')" -1 "$window" "$C_RESET"
	printf '  %s%-30s %-18s %-18s %s%s\n' "$C_BOLD" METRIC BASELINE NOW VERDICT "$C_RESET"
	while IFS=$'\t' read -r key b n v; do
		[[ -n "$key" ]] || continue
		read -r _ _ _ label <<<"$(cmp_spec "$key")"
		case "$v" in
		IMPROVED) c=$C_GREEN imp=$((imp + 1)) ;;
		REGRESSED) c=$C_RED reg=$((reg + 1)) ;;
		CHANGED) c=$C_CYAN chg=$((chg + 1)) ;;
		UNCHANGED) c=$C_DIM unc=$((unc + 1)) ;;
		*) c=$C_DIM ;;
		esac
		printf '  %-30s %-18s %-18s %s%s%s\n' "${label:0:30}" "${b:0:18}" "${n:0:18}" "$c" "$v" "$C_RESET"
	done <<<"$rows"
	printf '\n  %sSUMMARY%s  %s%d improved%s, %d unchanged, %s%d regressed%s, %d changed\n' "$C_BOLD" "$C_RESET" \
		"$C_GREEN" "$imp" "$C_RESET" "$unc" "$C_RED" "$reg" "$C_RESET" "$chg"
	printf '  %sWindow metrics follow the traffic of the moment: compare at a similar hour.%s\n' "$C_DIM" "$C_RESET"
	return 0
}

# `qzop --audit --baseline`: a snapshot whose main purpose is its metrics
baseline_main() { # WINDOW
	require_root "--audit --baseline"
	qz_enable_file_log
	qz_lock_acquire
	audit_collect "${1:-2}" >/dev/null
	local roots
	roots=$(mktemp)
	bk_collect_roots >"$roots"
	backup_create "baseline:audit" "$roots" >/dev/null
	rm -f -- "$roots"
	log_ok "baseline $QZOP_LAST_SNAPSHOT recorded (health score ${SCORE_TOTAL:-?}). Later: qzop --audit --compare $QZOP_LAST_SNAPSHOT"
}

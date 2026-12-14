#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop :: lib/status.sh  —  `qzop --status`
# ---------------------------------------------------------------------------
# Minimal live view (Phase 1). Read-only. Every refresh is one measurement
# window, so all rates/percentages describe the last N seconds.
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

status_main() {
	local once=0 interval=2
	while (($#)); do
		case "$1" in
		--once) once=1 ;;
		--interval)
			shift
			if ! { is_uint "${1:-}" && (($1 >= 1 && $1 <= 60)); }; then die "--interval needs 1..60 seconds"; fi
			interval=$1
			;;
		-h | --help)
			printf 'Usage: qzop --status [--once] [--interval SECONDS]\n'
			return 0
			;;
		*) die "unknown status option: $1" 2 ;;
		esac
		shift
	done
	[[ -t 1 ]] || once=1
	_qz_init_glyphs
	if ((!once)); then
		qz_on_exit _st_cursor_restore
		printf '\e[?25l'
	fi
	local out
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
}

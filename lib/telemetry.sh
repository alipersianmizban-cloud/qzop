#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2034  # globals of the profiler are set for it here
#
# qzop :: lib/telemetry.sh  -  `--status --json`, `--audit --json` and
#                              /run/qzop/status.json (v2.0)
# ---------------------------------------------------------------------------
# Collects the records lib/json.sh renders. Two callers:
#
#   tm_main KIND WINDOW   a live measurement with a deadline (window + 2.5 s).
#       A collector runs in its own process group and sends one line per value
#       through a pipe, section by section. When the deadline passes, the
#       group is killed and what has arrived is printed: the document is valid
#       either way, "complete" is false and "errors" names what is missing.
#   tm_guardian_*         the guardian's tick has measured already; the same
#       sections read that measurement, nothing is measured twice.
#
# Lines: "path<TAB>value", and for the reader "!need SECTION", "!done SECTION",
# "!err SECTION CODE TEXT", "!at EPOCH", "!end" (TAB separated).
#
# Read-only: no temp files, no lock, no change to the system. The one exception
# is the guardian's own file.
#
# Never in a document: tunnel tokens (lib/profiler.sh masks them when it reads
# a config), and the user names of failed logins: people type passwords there.
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_TELEMETRY_LOADED:-}" ]] && return 0
_QZOP_TELEMETRY_LOADED=1

: "${QZOP_STATUS_FILE:=/run/qzop/status.json}"
: "${QZOP_STALE_FILE:=/run/qzop/dns-stale.tsv}" # the guardian's last reading of dnsmasq's stale counter
: "${QZOP_BTMP:=/var/log/btmp}"
: "${QZOP_JSON_GRACE_MS:=2500}" # deadline = window + this
TM_STALE_EVERY=1800             # s between two readings (each writes to the journal)
TM_BTMP_MAX=5000                # newest btmp records looked at

TM_FD=1 TM_KIND=status TM_NET=1
TM_SAVE=0 # 1 = the guardian: it may keep a measurement for its next tick
declare -ga TM_RECS=()

# ===========================================================================
# Small helpers (builtins only: they run hundreds of times)
# ===========================================================================
tm_put() { # PATH VALUE; an empty value stays null
	local v=${2-}
	[[ -n "$v" ]] || return 0
	v=${v//[$'\t\n\r']/ }
	printf '%s\t%s\n' "$1" "${v:0:400}" >&"$TM_FD"
}
tm_m() { tm_put "$1" "${M[$2]-}"; } # PATH METRIC
tm_need() { printf '!need\t%s\n' "$1" >&"$TM_FD"; }
tm_err() { printf '!err\t%s\t%s\t%s\n' "$1" "$2" "${3:-}" >&"$TM_FD"; }
tm_sec() { # NAME: run one section and say so
	"tm_sec_$1" || true
	printf '!done\t%s\n' "$1" >&"$TM_FD"
}
_tm_rd() { # VAR FILE: first line, "" when unreadable
	printf -v "$1" '%s' ''
	{ IFS= read -r "${1?}" <"$2"; } 2>/dev/null || true
}
_tm_kb() { is_uint "${2:-}" && tm_put "$1" "$(($2 * 1024))"; return 0; } # PATH KIB
_tm_list() { # PATH WORD...
	local p=$1 i=0 w
	shift
	for w in "$@"; do
		tm_put "$p.$i" "$w"
		i=$((i + 1))
	done
}
_tm_sys() { # PATH SYSCTL-KEY [FIELD]
	local v
	local -a w=()
	_tm_rd v "$QZOP_PROC_SYS/${2//.//}"
	read -r -a w <<<"$v"
	tm_put "$1" "${w[${3:-0}]:-}"
}
_tm_btime() { # -> TM_BTIME: Unix time of the boot
	local k v
	TM_BTIME=0
	while read -r k v _; do
		[[ "$k" == btime ]] && TM_BTIME=$v && break
	done </proc/stat
}

# ===========================================================================
# The counters of the measurement window (lib/metrics.sh: mx_raw)
# ===========================================================================
# tm_counters "IFACE ..." < both samples -> records. IFACE number i in the list
# is interfaces[i].
tm_counters() {
	awk -v ifs="$1" -v win="${2:-2}" '
	function hex(s,   i, v) {
		v = 0; s = tolower(s)
		for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1
		return v
	}
	function out(p, v) { printf "%s\t%.0f\n", p, v }
	function pct(p, a, b) { if (b > 0) printf "%s\t%.1f\n", p, a * 100 / b }
	# both ends known: the difference, never negative (a counter that restarted)
	function delta(p, a, b) { if (a != "" && b != "") out(p, b - a > 0 ? b - a : 0) }
	function rate(p, a, b) { if (a != "" && b != "") out(p, b - a > 0 ? (b - a) / win : 0) }
	function both(name, t, f) {
		if (!((1, t, f) in SN)) return
		out("boot_cumulative." name, SN[1, t, f])
		delta("live_delta." name, SN[0, t, f], SN[1, t, f])
	}
	BEGIN { n = split(ifs, a, " "); for (i = 1; i <= n; i++) I[a[i]] = i - 1; ncpu = -1 }
	/^@/ { sec = $1; s = $2 + 0; row = 0; last = ""; next }
	sec == "@softnet_stat" && NF >= 3 {
		c = (NF >= 13) ? hex($13) : row; row++
		P[s, c] = hex($1); D[s, c] = hex($2); Q[s, c] = hex($3)
		Pt[s] += P[s, c]; Dt[s] += D[s, c]; Qt[s] += Q[s, c]
		C[c] = 1; if (c > ncpu) ncpu = c
		next
	}
	sec == "@snmp" || sec == "@netstat" {
		if ($1 != last) { last = $1; for (i = 2; i <= NF; i++) H[i] = $i; next }
		for (i = 2; i <= NF; i++) SN[s, $1, H[i]] = $i
		last = ""
		next
	}
	sec == "@stat" && /^cpu[0-9]/ {
		c = substr($1, 4) + 0; t = 0
		for (i = 2; i <= 9; i++) t += $i
		T[s, c] = t; SI[s, c] = $8; ID[s, c] = $5
		C[c] = 1; if (c > ncpu) ncpu = c
		next
	}
	sec == "@dev" && index($0, ":") {
		x = $0; sub(/^[ \t]+/, "", x); p = index(x, ":"); name = substr(x, 1, p - 1)
		if (!(name in I)) next
		split(substr(x, p + 1), f, " "); seen[s, name] = 1
		NV[s, name, "rx_bytes"] = f[1]; NV[s, name, "rx_packets"] = f[2]; NV[s, name, "rx_errors"] = f[3]; NV[s, name, "rx_dropped"] = f[4]
		NV[s, name, "tx_bytes"] = f[9]; NV[s, name, "tx_packets"] = f[10]; NV[s, name, "tx_errors"] = f[11]; NV[s, name, "tx_dropped"] = f[12]
		next
	}
	sec == "@tc" && $1 == "qdisc" {
		cur = ""; dev = ""; par = "root"; fl = ""; lim = ""
		for (i = 4; i <= NF; i++) {
			if ($i == "dev") dev = $(i + 1)
			else if ($i == "parent") par = $(i + 1)
			else if ($i == "flow_limit") fl = $(i + 1) + 0
			else if ($i == "limit") lim = $(i + 1) + 0
		}
		if (!(dev in I) || $2 ~ /^(ingress|clsact|noqueue)$/) next
		cur = dev SUBSEP par SUBSEP $3
		KEY[s, cur] = 1; FP[s, cur] = 0
		if (s == 1) { k = nq[dev]++; QK[dev, k] = cur; KD[cur] = $2; HD[cur] = $3; PA[cur] = par; FL[cur] = fl; LM[cur] = lim }
		next
	}
	sec == "@tc" && cur != "" {
		if ($1 == "Sent") { PK[s, cur] = $4; x = $0; if (sub(/^.*dropped /, "", x)) DP[s, cur] = x + 0 }
		else if ($1 == "backlog") BL[s, cur] = $3 + 0
		for (i = 1; i < NF; i++) if ($i == "flows_plimit") FP[s, cur] = $(i + 1)
	}
	END {
		n = 0
		for (c = 0; c <= ncpu; c++) {
			if (!(c in C)) continue
			o = "cpus." n++
			out(o ".cpu", c)
			if ((1, c) in P) {
				out(o ".boot_cumulative.softnet_packets", P[1, c]); out(o ".boot_cumulative.softnet_dropped", D[1, c]); out(o ".boot_cumulative.softnet_squeezed", Q[1, c])
				delta(o ".live_delta.softnet_packets", P[0, c], P[1, c]); delta(o ".live_delta.softnet_dropped", D[0, c], D[1, c]); delta(o ".live_delta.softnet_squeezed", Q[0, c], Q[1, c])
			}
			pct(o ".live_delta.softirq_pct", SI[1, c] - SI[0, c], T[1, c] - T[0, c])
			t = T[1, c] - T[0, c]; if (t > 0 && (x = (SI[1, c] - SI[0, c]) * 100 / t) >= sib) { sib = x; anyc = 1 }
			pct(o ".live_delta.idle_pct", ID[1, c] - ID[0, c], T[1, c] - T[0, c])
		}
		if (anyc) printf "live_delta.cpu.busiest_softirq_pct\t%.1f\n", sib
		if (1 in Pt) {
			out("boot_cumulative.softnet.packets", Pt[1]); out("boot_cumulative.softnet.dropped", Dt[1]); out("boot_cumulative.softnet.squeezed", Qt[1])
			delta("live_delta.softnet.packets", Pt[0], Pt[1]); delta("live_delta.softnet.dropped", Dt[0], Dt[1]); delta("live_delta.softnet.squeezed", Qt[0], Qt[1])
		}
		both("tcp.segments_out", "Tcp:", "OutSegs"); both("tcp.retransmits", "Tcp:", "RetransSegs")
		both("tcp.listen_overflows", "TcpExt:", "ListenOverflows"); both("tcp.abort_on_memory", "TcpExt:", "TCPAbortOnMemory")
		both("udp.datagrams_in", "Udp:", "InDatagrams"); both("udp.rcvbuf_errors", "Udp:", "RcvbufErrors")
		both("ip.out_discards", "Ip:", "OutDiscards")
		a1 = SN[1, "Tcp:", "OutSegs"]; b1 = SN[1, "Tcp:", "RetransSegs"]
		pct("boot_cumulative.tcp.retransmit_pct", b1, a1)
		d = a1 - SN[0, "Tcp:", "OutSegs"]
		if (d > 0) pct("live_delta.tcp.retransmit_pct", b1 - SN[0, "Tcp:", "RetransSegs"], d); else print "live_delta.tcp.retransmit_pct\t0"
		m = split("rx_bytes tx_bytes rx_packets tx_packets rx_dropped tx_dropped rx_errors tx_errors", F, " ")
		for (dev in I) {
			o = "interfaces." I[dev]
			if (seen[1, dev]) for (i = 1; i <= m; i++) {
				out(o ".boot_cumulative." F[i], NV[1, dev, F[i]])
				if (F[i] ~ /packets/) delta(o ".live_delta." F[i], NV[0, dev, F[i]], NV[1, dev, F[i]])
				if (F[i] ~ /bytes|packets/) rate(o ".live_delta." F[i] "_per_s", NV[0, dev, F[i]], NV[1, dev, F[i]])
				else delta(o ".live_delta." F[i], NV[0, dev, F[i]], NV[1, dev, F[i]])
			}
			fq = 0; f1 = 0; fd = 0
			for (k = 0; k < nq[dev]; k++) {
				q = QK[dev, k]; r = o ".queues." k
				if (PA[q] != "root") { x = PA[q]; sub(/^.*:/, "", x); out(r ".queue", hex(x) - 1) }
				print r ".kind\t" KD[q]; print r ".handle\t" HD[q]
				if (FL[q] != "") out(r ".flow_limit", FL[q])
				if (LM[q] != "") out(r ".limit", LM[q])
				out(r ".backlog_packets", BL[1, q])
				print r ".boot_cumulative.counted_from\tqdisc_creation"
				out(r ".boot_cumulative.packets", PK[1, q]); out(r ".boot_cumulative.dropped", DP[1, q])
				z = ((0, q) in KEY)
				if (z) { delta(r ".live_delta.packets", PK[0, q], PK[1, q]); delta(r ".live_delta.dropped", DP[0, q], DP[1, q]) }
				if (KD[q] != "fq") continue
				fq = 1; f1 += FP[1, q]
				out(r ".boot_cumulative.flows_plimit", FP[1, q])
				if (z) {
					x = FP[1, q] - FP[0, q]; if (x < 0) x = 0
					fd += x; out(r ".live_delta.flows_plimit", x)
					printf "%s.live_delta.flows_plimit_per_s\t%.2f\n", r, x / win
				}
			}
			if (fq) { out(o ".boot_cumulative.fq_flows_plimit", f1); out(o ".live_delta.fq_flows_plimit", fd) }
		}
	}'
}

# ===========================================================================
# Sections. Each prints records; what it does not know it leaves out (null).
# Those marked [M] read what audit_collect measured.
# ===========================================================================
tm_sec_config() {
	local f v e u i p c
	_tm_sys config.kernel.congestion_control net.ipv4.tcp_congestion_control
	_tm_sys config.kernel.default_qdisc net.core.default_qdisc
	_tm_sys config.kernel.tcp_slow_start_after_idle net.ipv4.tcp_slow_start_after_idle
	_tm_sys config.kernel.tcp_mtu_probing net.ipv4.tcp_mtu_probing
	_tm_sys config.kernel.rmem_default_bytes net.core.rmem_default
	_tm_sys config.kernel.rmem_max_bytes net.core.rmem_max
	_tm_sys config.kernel.wmem_max_bytes net.core.wmem_max
	_tm_sys config.kernel.tcp_max_orphans net.ipv4.tcp_max_orphans
	_tm_sys config.kernel.tcp_mem_pressure_pages net.ipv4.tcp_mem 1
	_tm_sys config.kernel.tcp_mem_max_pages net.ipv4.tcp_mem 2
	_tm_sys config.kernel.netdev_max_backlog net.core.netdev_max_backlog
	_tm_sys config.kernel.netdev_budget net.core.netdev_budget
	_tm_sys config.kernel.netdev_budget_usecs net.core.netdev_budget_usecs
	_tm_sys config.kernel.conntrack_max net.netfilter.nf_conntrack_max
	_tm_sys config.kernel.swappiness vm.swappiness

	# what qzop saved, and what differs from it now (the guardian's fast path
	# asks the same question; RA_DRY: nothing is written)
	f=$(qz_sysctl_file)
	if [[ -f "$f" ]]; then tm_put config.kernel.managed_by_qzop 1; else tm_put config.kernel.managed_by_qzop 0; fi
	RA_FIXED=() RA_LEFT=() RA_BAD=() RA_DRY=1
	if ra_load; then ra_pass_sysctl; fi
	_tm_list state.kernel.drifted_keys "${RA_FIXED[@]}"

	v=""
	[[ -r "$f" ]] && while IFS= read -r e; do
		[[ "$e" == "# qzop-optin:"* ]] && v=" ${e#*:} " && break
	done <"$f"
	if [[ "$v" == *" udp-rcvbuf="* ]]; then tm_put config.opt_ins.udp_rcvbuf 1; else tm_put config.opt_ins.udp_rcvbuf 0; fi
	if [[ "$v" == *" max-orphans="* ]]; then tm_put config.opt_ins.max_orphans 1; else tm_put config.opt_ins.max_orphans 0; fi
	if [[ -f "${QZOP_NR_ROOT:-}${NR_F_RULE:-/etc/udev/rules.d/99-qzop-nicring.rules}" ]]; then tm_put config.opt_ins.nic_ring 1; else tm_put config.opt_ins.nic_ring 0; fi
	if [[ -f "${QZOP_NR_ROOT:-}${NR_F_STATE:-/run/qzop-nicring.state}" ]]; then tm_put state.kernel.ring_change_unconfirmed 1; else tm_put state.kernel.ring_change_unconfirmed 0; fi
	if [[ -r "$QZOP_RA_ROOT$RA_F_RPSTUN" ]]; then
		local -a t=()
		while IFS=$'\t' read -r u i _; do [[ "$u" == *.service && -n "$i" ]] && t+=("$i"); done <"$QZOP_RA_ROOT$RA_F_RPSTUN"
		_tm_list config.opt_ins.rps_tun_interfaces "${t[@]}"
	fi
	fl_shield_conf
	if [[ "$FL_MODE" == off ]]; then tm_put config.opt_ins.anti_flood 0; else tm_put config.opt_ins.anti_flood 1; fi
	tm_put config.anti_flood.mode "$FL_MODE"
	tm_put config.anti_flood.max_connections "$FL_MAX"
	tm_put config.anti_flood.new_per_second "$FL_RATE"
	tm_put config.anti_flood.burst "$FL_BURST"
	tm_put config.anti_flood.penalty_s "$FL_PENALTY"

	# system log caps, and why there are none
	if declare -F dk_syslog_why >/dev/null; then
		IFS=$'\t' read -r v e <<<"$(dk_syslog_why)"
		if [[ "$v" == active ]]; then tm_put config.log_caps.managed 1; else tm_put config.log_caps.managed 0; fi
		tm_put config.log_caps.reason_code "$v"
		tm_put config.log_caps.reason "$e"
		f=$(dk_path "$DK_F_SYSLOG")
		if [[ "$v" == active && -r "$f" ]]; then
			awk '{ gsub(/[{}]/, " ") } $1 ~ /^\/var\/log\// { p[np++] = $1 }
				$1 == "size" { for (i = 0; i < np; i++) print p[i], $2; np = 0 }' "$f" | {
				i=0
				while read -r p c; do
					tm_put "config.log_caps.files.$i.path" "$p"
					tm_put "config.log_caps.files.$i.cap_bytes" "$(dk_bytes "$c")"
					i=$((i + 1))
				done
			}
		fi
	fi
	return 0
}

tm_sec_host() { # [M]
	local v
	_tm_rd v /proc/sys/kernel/random/boot_id
	tm_put host.boot_id "$v"
	tm_m host.hostname system/hostname
	tm_m host.uptime_s system/uptime_s
	tm_m host.os system/distro
	tm_put host.os_version "${QZOP_OS_VERSION_ID:-}"
	tm_m host.kernel system/kernel
	tm_m host.arch system/arch
	tm_m host.virtualization system/virtualization
	tm_put host.container "$([[ "${M[system/container]-none}" == none && ! "${M[system/virtualization]-}" =~ ^(lxc|openvz|docker|podman)$ ]] && echo 0 || echo 1)"
	tm_m host.vcpus cpu/vcpus
	tm_m host.effective_cpus cpu/effective
	[[ "$TM_KIND" != audit ]] || tm_m host.cpu_model cpu/model

	tm_m state.cpu.load1 cpu/load1
	tm_m state.cpu.load5 cpu/load5
	tm_m state.cpu.load15 cpu/load15
	tm_m state.cpu.load1_per_core cpu/load_ratio1
	for v in user system iowait softirq steal idle qzop_self; do tm_m "live_delta.cpu.${v}_pct" "cpu/${v}_pct"; done
	tm_m live_delta.cpu.busiest_ksoftirqd_pct cpu/ksoftirqd_max_pct
	_tm_kb state.memory.total_bytes "${M[mem/total_kb]-}"
	_tm_kb state.memory.available_bytes "${M[mem/available_kb]-}"
	tm_m state.memory.available_pct mem/available_pct
	_tm_kb state.memory.swap_total_bytes "${M[mem/swap_total_kb]-}"
	_tm_kb state.memory.swap_used_bytes "${M[mem/swap_used_kb]-}"
	tm_m boot_cumulative.memory.oom_kills mem/oom_kills
	tm_m state.disk.root_total_bytes disk/root_size_bytes
	tm_m state.disk.root_available_bytes disk/root_avail_bytes
	tm_m state.disk.root_used_pct disk/root_used_pct
	tm_m state.disk.root_inodes_used_pct disk/root_inode_pct
	tm_m state.disk.journald_bytes disk/journald_bytes
	tm_m state.disk.var_log_bytes disk/var_log_bytes
	[[ ! -e "$QZOP_BTMP" ]] || tm_put state.disk.btmp_bytes "$(stat -c %s -- "$QZOP_BTMP" 2>/dev/null || true)"
	if [[ "$TM_KIND" == audit ]]; then
		local i
		for i in 1 2 3 4 5; do
			tm_m "audit.largest_logs.$((i - 1)).path" "disk/var_log_top/$i/path"
			tm_m "audit.largest_logs.$((i - 1)).bytes" "disk/var_log_top/$i/bytes"
		done
	fi
	return 0
}

tm_sec_role() { # [M]
	local r=${M[role/detected]-} k
	[[ "$r" == mixed* ]] && r=mixed
	tm_put host.role "$r"
	tm_m host.role_confidence role/confidence
	case "$r" in iran-relay) r=relay ;; kharej-exit) r=foreign ;; esac
	tm_put host.role_class "$r"
	[[ "$TM_KIND" == audit ]] || return 0
	for ((k = 1; k <= 24; k++)); do
		[[ -n "${M[role/signals/$k]+x}" ]] || break
		tm_m "audit.role_signals.$((k - 1))" "role/signals/$k"
	done
	return 0
}

TM_AUDIT_SYSCTL="net.core.rmem_default net.core.wmem_default net.core.somaxconn net.core.netdev_max_backlog
	net.core.netdev_budget net.core.netdev_budget_usecs net.core.rps_sock_flow_entries net.core.optmem_max
	net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.ipv4.tcp_mem net.ipv4.udp_mem net.ipv4.tcp_max_syn_backlog
	net.ipv4.tcp_max_tw_buckets net.ipv4.tcp_tw_reuse net.ipv4.tcp_fin_timeout net.ipv4.tcp_notsent_lowat
	net.ipv4.tcp_keepalive_time net.ipv4.tcp_available_congestion_control net.ipv4.ip_local_port_range
	net.ipv4.ip_local_reserved_ports net.ipv4.ip_forward net.netfilter.nf_conntrack_buckets
	net.netfilter.nf_conntrack_tcp_timeout_established net.netfilter.nf_conntrack_udp_timeout
	net.netfilter.nf_conntrack_udp_timeout_stream fs.file-max fs.file-nr fs.nr_open vm.min_free_kbytes
	vm.vfs_cache_pressure vm.dirty_ratio"

tm_sec_kernel() { # [M] sockets, conntrack
	local k v i=0
	tm_m state.tcp.established sockets/tcp_estab
	tm_m state.tcp.time_wait sockets/tcp_timewait
	tm_m state.tcp.orphans sockets/tcp_orphaned
	tm_m state.tcp.memory_pages sockets/tcp_mem_pages
	tm_m state.tcp.rtt_p50_ms kernel/rtt_p50_ms
	tm_m state.tcp.rtt_p90_ms kernel/rtt_p90_ms
	if [[ "$SS_STATE" == ok ]]; then
		tm_put state.tcp.syn_recv "$SS_HALF"
		tm_put state.flood.addresses "${SS_PEERS% *}"
		read -r _ v _ <<<"${FL_SRC[0]:-- $FL_BUSIEST}"
		tm_put state.flood.busiest_connections "$v"
		for v in "${FL_SRC[@]:0:5}"; do
			read -r -a k <<<"$v"
			tm_put "state.flood.sources.$i.address" "${k[0]}"
			tm_put "state.flood.sources.$i.connections" "${k[1]}"
			tm_put "state.flood.sources.$i.syn_recv" "${k[2]}"
			tm_put "state.flood.sources.$i.port" "${k[3]}"
			i=$((i + 1))
		done
		i=0
	fi
	if [[ "$FL_MODE" != off ]]; then
		tm_put state.anti_flood.in_kernel "$FL_LIVE"
		tm_put state.anti_flood.passed "$FL_N_PASS"
		tm_put state.anti_flood.over_max_connections "$FL_N_CONN"
		tm_put state.anti_flood.over_rate "$FL_N_RATE"
		tm_put state.anti_flood.in_penalty "$FL_N_PEN"
		[[ "$FL_LIVE" != 1 ]] || tm_put state.anti_flood.limited_addresses "${#FL_HITS[@]}"
	fi
	if [[ -n "${M[kernel/conntrack_max]-}" ]]; then tm_put state.conntrack.loaded 1; else tm_put state.conntrack.loaded 0; fi
	tm_m state.conntrack.entries kernel/conntrack_count
	tm_m state.conntrack.used_pct kernel/conntrack_pct
	tm_m boot_cumulative.conntrack.dropped kernel/conntrack_drop
	tm_m boot_cumulative.conntrack.early_dropped kernel/conntrack_early_drop
	tm_m boot_cumulative.conntrack.insert_failed kernel/conntrack_insert_failed
	[[ "$TM_KIND" == audit ]] || return 0
	for k in $TM_AUDIT_SYSCTL; do
		_tm_rd v "$QZOP_PROC_SYS/${k//.//}"
		[[ -n "$v" ]] || continue
		tm_put "audit.sysctl.$i.key" "$k"
		tm_put "audit.sysctl.$i.value" "$v"
		i=$((i + 1))
	done
	return 0
}

# Interfaces of the document: the uplink, every physical device, the tunnels.
# Sets TM_IFS; its order is the order of interfaces[].
declare -ga TM_IFS=()
_tm_ifaces() {
	local i
	local -A seen=()
	TM_IFS=()
	for i in "${DEFAULT_NIC:-}" /sys/class/net/*/device "${TUN_IFACES[@]}"; do
		i=${i%/device}
		i=${i##*/}
		[[ -n "$i" && "$i" != '*' && -z "${seen[$i]:-}" && -e "/sys/class/net/$i" ]] || continue
		seen[$i]=1
		TM_IFS+=("$i")
	done
}

# The RX queues of a vmxnet3 uplink, from the same window (lib/nicq.sh)
_tm_rx_queues() {
	local n p row i q pps lost af cpu si id st pk pt rp rl
	for n in "${!TM_IFS[@]}"; do
		[[ "${TM_IFS[n]}" == "$NQ_DEV" ]] || continue
		p=interfaces.$n
		if ((${#W_NQ[@]})); then
			tm_put "$p.state.rx_queues_active" "${#W_NQ[@]}"
			tm_put "$p.live_delta.rx_no_descriptor" "$NQ_LOST"
		fi
		tm_put "$p.state.rx_loss_cause" "${NQ_VERDICT#-}"
		i=0
		for row in "${W_NQ[@]}"; do
			read -r q pps lost af cpu si id st pk pt rp rl <<<"$row"
			row=$p.rx_queues.$i
			i=$((i + 1))
			# "-" = not known: stays null
			tm_put "$row.queue" "$q"
			tm_put "$row.cpu" "${cpu#-}"
			tm_put "$row.live_delta.packets_per_s" "$pps"
			tm_put "$row.live_delta.no_descriptor" "$lost"
			tm_put "$row.live_delta.alloc_failed" "$af"
			tm_put "$row.live_delta.cpu_softirq_pct" "${si#-}"
			tm_put "$row.live_delta.cpu_idle_pct" "${id#-}"
			tm_put "$row.live_delta.cpu_steal_pct" "${st#-}"
			if [[ "$rl" != - ]]; then
				tm_put "$row.recent.seconds" "$NQ_SECS"
				tm_put "$row.recent.packets" "$rp"
				tm_put "$row.recent.no_descriptor" "$rl"
			fi
			tm_put "$row.boot_cumulative.packets" "${pk#-}"
			tm_put "$row.boot_cumulative.no_descriptor" "${pt#-}"
		done
	done
	return 0
}

tm_sec_network() { # [M] interfaces and every counter of the window
	local n i p v s drv q
	local -a a=()
	_tm_ifaces
	for n in "${!TM_IFS[@]}"; do
		i=${TM_IFS[n]} p=interfaces.$n s=/sys/class/net/${TM_IFS[n]}
		tm_put "$p.name" "$i"
		if [[ "$i" == "$DEFAULT_NIC" ]]; then v=uplink; elif [[ -e "$s/device" ]]; then v=physical; else v=tunnel; fi
		tm_put "$p.role" "$v"
		r_kind "$i"
		tm_put "$p.kind" "$REPLY"
		drv=""
		if [[ -e "$s/device/driver" ]]; then drv=$(readlink -f "$s/device/driver" 2>/dev/null || true); fi
		drv=${drv##*/}
		tm_put "$p.driver" "$drv"
		_tm_rd v "$s/mtu" && tm_put "$p.config.mtu" "$v"
		_tm_rd v "$s/tx_queue_len" && tm_put "$p.config.txqueuelen" "$v"
		_tm_rd v "$s/ifindex" && tm_put "$p.state.ifindex" "$v"
		# a TUN device says "unknown" while it works: IFF_UP decides there
		_tm_rd v "$s/flags"
		[[ "$v" =~ ^0x[0-9a-f]+$ ]] && tm_put "$p.state.up" $((v & 1))
		for q in rx tx; do
			a=("$s/queues/$q"-*)
			[[ -e "${a[0]}" ]] && tm_put "$p.config.${q}_queues" "${#a[@]}"
		done
		tm_put "$p.boot_cumulative.counted_from" interface_creation
		if [[ -e "$s/device" ]] && have ethtool; then
			_eth -g "$i"
			awk -v p="$p.config." '
				/^Pre-set maximums/ { m = "_max" } /^Current hardware/ { m = "" }
				$1 == "RX:" || $1 == "TX:" { if ($2 ~ /^[0-9]+$/) print p tolower(substr($1, 1, 2)) "_ring" m "\t" $2 }' <<<"$REPLY" >&"$TM_FD" || true
			if [[ "$drv" == vmxnet3 ]] && declare -F _kz_nic_now >/dev/null; then
				a=("${M[nic/rx_oob]-}" "${M[nic/rx_alloc_fail]-}" "${M[nic/tx_ring_full]-}")
				[[ "$i" == "$DEFAULT_NIC" && -n "${a[0]}" ]] || read -r -a a <<<"$(_kz_nic_now "$i")"
				tm_put "$p.boot_cumulative.rx_no_descriptor" "${a[0]:-}"
				tm_put "$p.boot_cumulative.rx_alloc_failed" "${a[1]:-}"
				tm_put "$p.boot_cumulative.tx_ring_full" "${a[2]:-}"
			fi
		fi
	done
	if [[ -n "${NQ_DEV:-}" ]]; then _tm_rx_queues; fi
	v=$(tm_counters "${TM_IFS[*]}" "$W_ELAPSED" <<<"${MX_RAW[0]}@tc 0"$'\n'"${MX_TC[0]}"$'\n'"${MX_RAW[1]}@tc 1"$'\n'"${MX_TC[1]}")
	# the root qdisc per interface is the first one listed for it
	v+=$'\n'$(awk -F'\t' '$1 ~ /^interfaces\.[0-9]+\.queues\.0\.kind$/ { split($1, a, "."); print "interfaces." a[2] ".config.qdisc\t" $2 }' <<<"$v")
	while IFS= read -r s; do [[ -z "$s" ]] || printf '%s\n' "$s" >&"$TM_FD"; done <<<"$v"
	return 0
}

# What the kernel log says about aborted connections: TCPAbortOnMemory counts
# two unrelated reasons, only the log tells them apart
tm_sec_kernel_log() {
	local o="" m="" n c
	declare -F _kz_abort_log >/dev/null || return 0
	if ! n=$(KZ_ABORT_SKIP=0 _kz_abort_log); then
		tm_err kernel_log deadline "journalctl did not finish: the cause of TCP aborts is not known"
		return 0
	fi
	read -r o m <<<"$n" || true
	is_uint "$o" && is_uint "$m" || return 0
	tm_put boot_cumulative.tcp.log_too_many_orphans "$o"
	tm_put boot_cumulative.tcp.log_out_of_tcp_mem "$m"
	r_snmp /proc/net/netstat TcpExt TCPAbortOnMemory
	n=$REPLY
	if ((o > 0 && m > 0)); then c=both; elif ((o > 0)); then c=orphans; elif ((m > 0)); then c=tcp_mem
	elif is_uint "$n" && ((n > 0)); then c=unknown; else c=none; fi
	tm_put state.tcp.abort_cause "$c"
}

tm_sec_sockets() { # [M] the UDP sockets that lose most
	local d p rb port i=0 l
	if ! ss_scan_load; then
		l=failed
		[[ "$SS_STATE" != "timed out" ]] || l=deadline
		! have ss || tm_err sockets "$l" "ss gave no answer ($SS_STATE): no connections per process, no RTT, no UDP sockets"
		return 0
	fi
	for l in "${SS_UDP_TOP[@]}"; do
		read -r d p rb port <<<"$l"
		tm_put "boot_cumulative.udp.top_sockets.$i.process" "$p"
		tm_put "boot_cumulative.udp.top_sockets.$i.port" "$port"
		tm_put "boot_cumulative.udp.top_sockets.$i.drops" "$d"
		tm_put "boot_cumulative.udp.top_sockets.$i.rcvbuf_bytes" "$rb"
		i=$((i + 1))
	done
	return 0
}

# tm_btmp FILE NOW AUDIT -> records. struct utmp has 384 bytes: tv_sec at 340,
# the address at 348 (network byte order): both in the third of three lines of
# 128 bytes. (Not one line of 384: the od of Ubuntu 26.04, uutils 0.7, breaks
# lines whose length does not divide its 8 KiB buffer.) No name is looked at.
tm_btmp() {
	local size n skip mt
	size=$(stat -c %s -- "$1" 2>/dev/null) && mt=$(stat -c %Y -- "$1" 2>/dev/null) || return 0
	n=$((size / 384)) skip=0
	((n > TM_BTMP_MAX)) && skip=$((n - TM_BTMP_MAX))
	tail -c "+$((skip * 384 + 1))" -- "$1" 2>/dev/null | head -c $(((n - skip) * 384)) | od -An -v -w128 -tu4 |
		awk -v now="$2" -v audit="$3" -v mt="$mt" '
		function oct(x) { return x % 256 "." int(x / 256) % 256 "." int(x / 65536) % 256 "." int(x / 16777216) }
		function grp(x,   s) { # two 16 bit groups of an IPv6 address
			s = (x % 256) * 256 + int(x / 256) % 256
			return sprintf("%x:%x", s, (int(x / 65536) % 256) * 256 + int(x / 16777216))
		}
		NR % 3 == 0 && $22 > 0 {
			any = 1
			if ($22 < now - 86400 || $22 > now + 60) next
			n++; if (!first || $22 < first) first = $22
			if (!$25 && !$26 && !$27) a = $24 ? oct($24) : "local"
			else if (!$24 && !$25 && $26 == 4294901760) a = oct($27)
			else a = grp($24) ":" grp($25) ":" grp($26) ":" grp($27)
			if (!c[a]++) src++
		}
		END {
			# no record of the last day: the file proves that much time without one
			h = n ? (now - first) / 3600 : (any ? 24 : (now - mt) / 3600)
			if (h > 24) h = 24
			if (h < 0.1) h = 0.1
			printf "state.ssh.failed_logins_sampled\t%d\nstate.ssh.source_count\t%d\nstate.ssh.sample_hours\t%.1f\nstate.ssh.failed_logins_per_hour\t%.1f\n", n, src, h, n / h
			for (k = 0; audit && k < 5; k++) {
				best = ""
				for (a in c) if (best == "" || c[a] > c[best]) best = a
				if (best == "") break
				printf "audit.login_sources.%d.address\t%s\naudit.login_sources.%d.failures\t%d\n", k, best, k, c[best]
				delete c[best]
			}
		}'
}
tm_sec_logins() {
	[[ -r "$QZOP_BTMP" ]] || return 0
	tm_btmp "$QZOP_BTMP" "$EPOCHSECONDS" "$([[ "$TM_KIND" == audit ]] && echo 1 || echo 0)" >&"$TM_FD" || true
}

# --- DNS ---------------------------------------------------------------------
_tm_dns_conf() { declare -F dz_path >/dev/null && [[ -f "$QZOP_DZ_ROOT$DZ_F_CONF" ]]; }
TM_DNS_KEEP=""       # use-stale-cache of qzop's dnsmasq file, "" = off
declare -ga TM_DNS_UPS=() # its servers, in order
_tm_dns_read() {
	local l
	TM_DNS_KEEP="" TM_DNS_UPS=()
	while IFS= read -r l || [[ -n "$l" ]]; do
		if [[ "$l" == server=* ]]; then # "server=ADDRESS#PORT": no comment
			TM_DNS_UPS+=("${l#*=}")
			continue
		fi
		l=${l%%#*}
		[[ "${l//[[:space:]]/}" != use-stale-cache=* ]] || { r_trim "${l#*=}" && TM_DNS_KEEP=$REPLY; }
	done 2>/dev/null <"$QZOP_DZ_ROOT$DZ_F_CONF" || true
}
TM_DNS_ACT="" # whether dnsmasq runs, once per document ("" = not asked yet)
_tm_dns_active() {
	[[ -n "$TM_DNS_ACT" ]] || { qz_svc_active dnsmasq && TM_DNS_ACT=1; } || TM_DNS_ACT=0
	((TM_DNS_ACT))
}
_tm_dnsmasq_start() { # -> TM_DNS_ID "PID STARTTICKS", TM_DNS_START (Unix time)
	local pid l
	local -a f=()
	TM_DNS_ID="" TM_DNS_START=""
	pid=$(_dz_dnsmasq_pid)
	[[ -n "$pid" ]] || return 1
	_tm_rd l "/proc/$pid/stat"
	read -r -a f <<<"${l##*) }"
	is_uint "${f[19]:-}" || return 1
	_tm_btime
	TM_DNS_ID="$pid ${f[19]}" TM_DNS_START=$((TM_BTIME + f[19] / QZ_CLK_TCK))
}
# tm_stale_saved -> "EPOCH LOCAL FORWARDED STALE" of the guardian's last
# reading; rc 1 when it is too old or of another dnsmasq process
tm_stale_saved() {
	local pid st ep l f s
	{ read -r pid st ep l f s <"$QZOP_STALE_FILE"; } 2>/dev/null || return 1
	[[ "$pid $st" == "$TM_DNS_ID" ]] && is_uint "$ep" && is_uint "$s" || return 1
	((EPOCHSECONDS - ep < TM_STALE_EVERY + 600)) || return 1
	printf '%s %s %s %s\n' "$ep" "$l" "$f" "$s"
}
tm_stale_read() { # the same, asked for now: dnsmasq writes it to the journal
	local st s
	st=$(_dz_stats_signal 2>/dev/null || true)
	s=$(dz_stat stale "$st")
	is_uint "$s" || return 1
	printf '%s %s %s %s\n' "$EPOCHSECONDS" "$(dz_stat local "$st")" "$(dz_stat forwarded "$st")" "$s"
}
_tm_dns_pct() { # LOCAL FORWARDED STALE
	local nw s
	read -r nw _ s <<<"$(dz_nowait "$1" "$2" "$3")" || return 0
	tm_put state.dns.answered_without_waiting_pct "$nw"
	tm_put state.dns.stale_pct "$s"
}

tm_sec_dns() {
	local k v first="" l="" f="" u cache=timeout upstream=timeout fd ifd
	local -a ns=()
	while read -r k v _; do [[ "$k" == nameserver && -n "$v" ]] && ns+=("$v"); done 2>/dev/null </etc/resolv.conf || true
	first=${ns[0]:-}
	_tm_list config.dns.resolvers "${ns[@]}"
	if ! _tm_dns_conf; then
		tm_put config.dns.managed_by_qzop 0
		return 0
	fi
	tm_put config.dns.managed_by_qzop 1
	_tm_dns_read
	_tm_list config.dns.upstreams "${TM_DNS_UPS[@]}"
	u=${TM_DNS_UPS[0]:-}
	tm_put config.dns.stale_cache_s "${TM_DNS_KEEP:-0}"
	if [[ "$first" == 127.0.0.1 ]]; then tm_put state.dns.resolv_conf_ok 1; else tm_put state.dns.resolv_conf_ok 0; fi
	if ! _tm_dns_active; then
		tm_put state.dns.service_active 0
		return 0
	fi
	tm_put state.dns.service_active 1

	if _tm_dnsmasq_start; then
		tm_put boot_cumulative.dns.counted_from service_start
		tm_put boot_cumulative.dns.service_start_unix "$TM_DNS_START"
	fi
	# beside the other questions: it takes 1 s where nobody answers
	((TM_NET)) && exec {ifd}< <(if ((TM_SAVE)); then dz_intercepted "$QZ_DNS_PROBE_AGE" save; else dz_intercepted "$QZ_DNS_PROBE_AGE"; fi)
	if ((TM_NET)); then
		exec {fd}< <(dz_look "$QZOP_DNS_TEST_DOMAIN" "${u:--}")
	else
		exec {fd}< <(dz_chaos_stats || true)
	fi
	# each number goes out as it comes in: a document that reaches its deadline
	# while one server is silent has the rest
	while IFS='=' read -r k v; do
		case "$k" in
		cache_size) tm_put config.dns.cache_size "$v" ;;
		local) l=$v ;;
		forwarded) f=$v ;;
		cache) cache=$v ;;
		upstream) upstream=$v ;;
		esac
		[[ "$k" != local && "$k" != forwarded ]] || [[ -z "$l" || -z "$f" ]] || _tm_dns_counts "$l" "$f"
	done <&"$fd"
	exec {fd}<&-
	[[ -n "$l" && -n "$f" ]] || _tm_dns_counts "$l" "$f"
	((TM_NET)) || return 0
	_tm_dns_answer cache "${cache%% *}" "${cache#* }"
	if [[ -n "$u" ]]; then
		tm_put state.dns.upstream "$u"
		_tm_dns_answer upstream "${upstream%% *}" "${upstream#* }"
	fi
	v=""
	read -r v _ <&"$ifd" || true
	exec {ifd}<&-
	tm_put state.dns.intercepted "$v"
	return 0
}
_tm_dns_counts() { # LOCAL FORWARDED, "" = not known
	local saved
	tm_put boot_cumulative.dns.answered_from_cache "$1"
	tm_put boot_cumulative.dns.forwarded "$2"
	if is_uint "$1" && is_uint "$2"; then tm_put state.dns.queries_total $(($1 + $2)); fi
	if [[ -z "$TM_DNS_KEEP" ]]; then
		tm_put boot_cumulative.dns.stale_answers 0
		_tm_dns_pct "$1" "$2" 0
	elif saved=$(tm_stale_saved); then
		_tm_dns_stale_put "$saved" "$1" "$2"
	fi
}
_tm_dns_answer() { # cache|upstream RCODE|timeout MS
	have python3 || return 0 # not asked
	if [[ "$2" == 0 ]]; then
		tm_put "state.dns.$1_answers" 1
		tm_put "state.dns.$1_latency_ms" "$3"
	else
		tm_put "state.dns.$1_answers" 0
	fi
}
_tm_dns_stale_put() { # "EPOCH LOCAL FORWARDED STALE" LOCAL-NOW FORWARDED-NOW
	local ep l f s
	read -r ep l f s <<<"$1"
	tm_put boot_cumulative.dns.stale_answers "$s"
	tm_put boot_cumulative.dns.stale_answers_at_unix "$ep"
	_tm_dns_pct "${2:-$l}" "${3:-$f}" "$s"
}
# Only when the guardian has no fresh reading: takes up to 5 s
tm_sec_dns_stale() {
	local r
	r=$(tm_stale_read) || return 0
	_tm_dns_stale_put "$r"
}
_tm_stale_needed() {
	_tm_dns_conf && _tm_dns_read && [[ -n "$TM_DNS_KEEP" ]] && _tm_dns_active && _tm_dnsmasq_start && ! tm_stale_saved >/dev/null
}

tm_sec_xray() { # [M]
	local pid cpu=0 io=0 rss=0 est=0 n=${#XRAY_PIDS[@]} a v
	if [[ "${M[xui/installed]-}" == yes ]]; then tm_put state.xray.installed 1; else tm_put state.xray.installed 0; fi
	case "${M[xui/service_active]-}" in
	active | running) tm_put state.xray.service_active 1 ;;
	"" | unknown*) : ;;
	*) tm_put state.xray.service_active 0 ;;
	esac
	tm_put state.xray.processes "$n"
	if ((n)); then
		for pid in "${XRAY_PIDS[@]}"; do
			r_calc 1 "$cpu" + "${M[xray/proc/$pid/cpu_pct]-0}"
			cpu=$REPLY
			r_calc 0 "$io" + "${M[xray/proc/$pid/io_bps]-0}"
			io=$REPLY
			v=${M[xray/proc/$pid/rss_kb]-0}
			is_uint "$v" && rss=$((rss + v))
			v=${M[xray/proc/$pid/estab]-}
			if is_uint "$v"; then est=$((est + v)); else est=""; fi
		done
		tm_put live_delta.xray.cpu_pct "$cpu"
		tm_put live_delta.xray.io_bytes_per_s "$io"
		_tm_kb state.xray.rss_bytes "$rss"
		tm_put state.xray.established "$est"
	fi
	[[ "$TM_KIND" == audit ]] || return 0
	tm_m audit.xray.freedom_strategy xray/freedom_strategy
	tm_m audit.xray.log_level xray/loglevel
	tm_m audit.xray.inbounds xray/inbounds
	IFS=, read -r -a a <<<"${M[xray/dns_servers]-}"
	_tm_list audit.xray.dns_servers "${a[@]}"
	IFS=, read -r -a a <<<"${M[xray/inbound_protocols]-}"
	_tm_list audit.xray.inbound_protocols "${a[@]}"
	IFS=, read -r -a a <<<"${M[xray/outbound_protocols]-}"
	_tm_list audit.xray.outbound_protocols "${a[@]}"
	local k i=0
	for k in "${M_KEYS[@]}"; do
		[[ "$k" == fds/proc/*/name ]] || continue
		pid=${k#fds/proc/}
		pid=${pid%/name}
		tm_m "audit.processes.$i.name" "$k"
		tm_put "audit.processes.$i.pid" "$pid"
		tm_m "audit.processes.$i.open_files" "fds/proc/$pid/open"
		tm_m "audit.processes.$i.open_files_limit" "fds/proc/$pid/limit"
		i=$((i + 1))
	done
	return 0
}

# When each Backhaul unit was last started again, and how its run before that
# ended -> TM_RUN[UNIT] = "START/EXIT<TAB>RESTART<TAB>AT<TAB>REASON<TAB>CODE<TAB>SIGNAL"
# ("-" = not known). systemd forgets an exit when it starts the unit again; from
# then on only the journal has it. It is asked once per start, for all units
# that started since the last look together, and the guardian keeps the answer:
# a tick in which no tunnel started asks nothing. Read-only for the units.
declare -gA TM_RUN=()
_tm_runs_file() { printf '%s/tunnel-runs.tsv\n' "${QZOP_GD_STATE_DIR:-/var/lib/qzop/guardian}"; }
_tm_runs() {
	local boot id l key st ex at why code sig f old="" new="" re
	local -a ask=()
	local -A had=()
	TM_RUN=()
	_tm_rd boot /proc/sys/kernel/random/boot_id
	f=$(_tm_runs_file)
	{
		IFS= read -r l && old=$l$'\n'
		# of another boot: systemd's clock began again, too
		[[ "$l" == "# $boot" ]] && while IFS= read -r l; do
			old+=$l$'\n'
			had[${l%%$'\t'*}]=${l#*$'\t'}
		done
	} 2>/dev/null <"$f" || true
	for id in "${BH_IDS[@]}"; do
		st=${BH[$id/start_us]:-0} ex=${BH[$id/exit_us]:-0}
		if [[ "$id" != *.service ]] || ! is_uint "$st" || ! is_uint "$ex" || ((st == 0)); then continue; fi
		key=$st/$ex l=${had[$id]:-}
		if [[ "${l%%$'\t'*}" == "$key" ]]; then
			TM_RUN[$id]=$l
			continue
		fi
		re=- at=- why=- code=- sig=-
		if [[ -n "$l" ]]; then
			IFS=$'\t' read -r _ re at why code sig <<<"$l"
			# the same run, and it has ended: it was started again when it was
			[[ "${l%%/*}" == "$st" ]] || re=$((TM_BTIME + st / 1000000))
		elif [[ "${BH[$id/restarts]:-0}" != 0 ]]; then
			re=$((TM_BTIME + st / 1000000))
		fi
		if ((ex >= st)); then # not running: systemd still knows
			at=$((TM_BTIME + ex / 1000000)) code=${BH[$id/exit_status]:--} sig=-
			why=$(_tm_reason "${BH[$id/result]:-}")
			# 1 = it exited, 2 and 3 = a signal ended it
			[[ "${BH[$id/exit_code]:-}" == 1 ]] || { sig=$(_tm_signal "$code") code=-; }
		else
			ask+=("$id")
		fi
		TM_RUN[$id]="$key"$'\t'"$re"$'\t'"$at"$'\t'"$why"$'\t'"$code"$'\t'"$sig"
	done
	if ((${#ask[@]})); then
		while IFS=$'\t' read -r id at why code sig; do
			[[ -n "${TM_RUN[$id]:-}" ]] || continue
			[[ "$sig" == - ]] || sig=$(_tm_signal "$sig")
			key=${TM_RUN[$id]%%$'\t'*}
			# it ran before in this boot: this start was a restart
			TM_RUN[$id]="$key"$'\t'"$((TM_BTIME + ${key%/*} / 1000000))"$'\t'"$at"$'\t'"$(_tm_reason "$why")"$'\t'"$code"$'\t'"$sig"
		done < <(_tm_journal_exits "${ask[@]}" | tm_exits)
	fi
	((TM_SAVE)) || return 0
	new="# $boot"$'\n'
	for id in "${BH_IDS[@]}"; do [[ -z "${TM_RUN[$id]:-}" ]] || new+=$id$'\t'${TM_RUN[$id]}$'\n'; done
	[[ "$new" == "$old" ]] || printf '%s' "$new" | qz_write_file "$f" 0600 || true
	return 0
}
_tm_journal_exits() { # UNIT...: systemd's own messages of this boot about them, oldest first
	local u
	local -a m=()
	have journalctl || return 0
	for u; do m+=("UNIT=$u"); done
	# started, a process of it exited, failed, ended without an error, stopped
	# (sd-messages.h). A live document has no time for a journal that is slow.
	run_to "$((TM_SAVE ? 5 : 1))" journalctl -q --no-pager -b -n 600 -o export \
		--output-fields=UNIT,MESSAGE_ID,COMMAND,EXIT_CODE,EXIT_STATUS,UNIT_RESULT _PID=1 "${m[@]}" \
		MESSAGE_ID=39f53479d3a045ac8e11786248231fbf MESSAGE_ID=98e322203f7a4ed290d09fe03c09fe15 \
		MESSAGE_ID=d9b373ed55a64feb8242e02dbe79a49c MESSAGE_ID=7ad2d189f7e94e70a38c781354912448 \
		MESSAGE_ID=9d1aaa27d60140bd96365438aad20286 2>/dev/null || true
}
# tm_exits < journal export format -> "UNIT<TAB>AT<TAB>RESULT<TAB>CODE|-<TAB>SIGNAL NUMBER|-"
# for every unit with a run that has ended: its last one. A stop on request is
# "success": systemd reports the exit of a process only when it was none.
tm_exits() {
	awk '
		{ p = index($0, "="); if (p) { F[substr($0, 1, p - 1)] = substr($0, p + 1); next } }
		NF == 0 { rec() }
		END { rec() }
		function rec(   u, m) {
			u = F["UNIT"]; m = F["MESSAGE_ID"]
			if (u != "") {
				if (m ~ /^39f5/) ended[u] = 0
				else if (m ~ /^98e3/) {
					# ExecStartPre and the like have a process of their own
					if (F["COMMAND"] == "" || F["COMMAND"] == "ExecStart") {
						x = (F["EXIT_CODE"] == "exited")
						set(u, x ? "exit-code" : (F["EXIT_CODE"] == "dumped") ? "core-dump" : "signal", x ? F["EXIT_STATUS"] : "-", x ? "-" : F["EXIT_STATUS"])
					}
				}
				else if (m ~ /^d9b3/) { if (ended[u]) R[u] = F["UNIT_RESULT"]; else set(u, F["UNIT_RESULT"], "-", "-") }
				else if (m ~ /^(7ad2|9d1a)/ && !ended[u]) set(u, "success", "-", "-")
			}
			split("", F)
		}
		function set(u, r, c, s) {
			if (!(u in A)) O[++n] = u
			A[u] = substr(F["__REALTIME_TIMESTAMP"], 1, length(F["__REALTIME_TIMESTAMP"]) - 6)
			R[u] = r; C[u] = c; S[u] = s; ended[u] = 1
		}
		function out(   i, u) { for (i = 1; i <= n; i++) { u = O[i]; print u "\t" A[u] "\t" R[u] "\t" C[u] "\t" S[u] } }
		END { out() }'
}
_tm_reason() { # systemd's Result
	case "$1" in
	success) echo clean ;;
	exit-code | signal | core-dump | oom-kill | watchdog | timeout | start-limit-hit | protocol | resources) echo "$1" ;;
	"") echo - ;;
	*) echo other ;;
	esac
}
_tm_signal() { # NUMBER -> its name
	local s
	is_uint "$1" && s=$(kill -l "$1" 2>/dev/null) && [[ -n "$s" ]] && echo "SIG${s#SIG}" || echo -
}

# One entry per unit. Everything is looked up by the exact unit name and the
# exact interfaces this unit owns, never by a pattern.
tm_sec_tunnels() { # [M]
	local id p n=0 k v i mss="" en pid at why code sig
	local -a ifs=()
	bh_tally
	tm_put state.tunnels.live "$BH_N_LIVE"
	tm_put state.tunnels.idle "$BH_N_IDLE"
	tm_put state.tunnels.down "$BH_N_DOWN"
	tm_put state.tunnels.leftover "$BH_N_LEFT"
	tm_put state.tunnels.disabled "$BH_N_OFF"
	((${#BH_IDS[@]})) || return 0
	_tm_btime
	if have nft; then
		mss=$(run_to 5 nft list table inet qzop_mss 2>/dev/null) || {
			i=$?
			((i != 124 && i != 137)) || mss='!cut'
		}
	fi
	[[ "$mss" != '!cut' ]] || tm_err tunnels deadline "nft did not answer in time: the MSS clamps are not known"
	_tm_runs
	for id in "${BH_IDS[@]}"; do
		p=tunnels.$n
		n=$((n + 1))
		k=backhaul/$id pid=${BH[$id/pid]:-}
		v=${BH[$id/unit]:-$id}
		[[ "$v" == "(no unit)" ]] && v=$id
		tm_put "$p.unit" "$v"
		tm_put "$p.class" "${BH[$id/class]:-}"
		en=${BH[$id/enabled]:-}
		case "$en" in enabled*) tm_put "$p.config.enabled" 1 ;; disabled* | masked*) tm_put "$p.config.enabled" 0 ;; esac
		tm_put "$p.config.mode" "${BH[$id/mode]:-unknown}"
		tm_put "$p.config.transport" "${BH[$id/cfg/transport]:-}"
		tm_put "$p.config.mtu" "${BH[$id/cfg/mtu]:-}"
		tm_put "$p.config.peer" "${BH[$id/cfg/peer]:-}"
		tm_put "$p.config.config_file" "${BH[$id/config]:-}"
		case "${BH[$id/config_state]:-}" in ok) tm_put "$p.config.config_found" 1 ;; missing) tm_put "$p.config.config_found" 0 ;; esac
		if [[ "$id" == *.service ]]; then
			if ra_unit_has_hook "$id"; then tm_put "$p.config.start_hook" 1; else tm_put "$p.config.start_hook" 0; fi
		fi
		tm_m "$p.state.verdict" "$k/verdict"
		tm_put "$p.state.active_state" "${BH[$id/active]:-}"
		tm_put "$p.state.sub_state" "${BH[$id/sub]:-}"
		tm_put "$p.state.main_pid" "$pid"
		v=${BH[$id/active_us]:-}
		if is_uint "$v" && ((v > 0)) && [[ -n "$pid" ]]; then tm_put "$p.state.active_since_unix" $((TM_BTIME + v / 1000000)); fi
		if [[ -n "$pid" ]]; then
			tm_m "$p.state.established" "$k/estab"
			_tm_kb "$p.state.rss_bytes" "${M[$k/rss_kb]-}"
			tm_m "$p.live_delta.cpu_pct" "$k/cpu_pct"
			tm_m "$p.live_delta.io_bytes_per_s" "$k/proc_io_bps"
		fi
		v=${BH[$id/collides]:-}
		tm_put "$p.state.leftover_of" "${v#* }"
		if [[ -n "${TM_RUN[$id]:-}" ]]; then
			IFS=$'\t' read -r _ v at why code sig <<<"${TM_RUN[$id]}"
			tm_put "$p.state.last_restart_unix" "${v#-}"
			tm_put "$p.state.last_exit.at_unix" "${at#-}"
			tm_put "$p.state.last_exit.reason" "${why#-}"
			tm_put "$p.state.last_exit.code" "${code#-}"
			tm_put "$p.state.last_exit.signal" "${sig#-}"
		fi
		tm_put "$p.state.interface_recreated.last_hour" "${TI_HOUR[$id]:-}"
		tm_put "$p.state.interface_recreated.last_24h" "${TI_DAY[$id]:-}"
		tm_put "$p.state.interface_recreated.last_unix" "${TI_LAST[$id]:-}"
		tm_put "$p.boot_cumulative.restarts" "${BH[$id/restarts]:-}"

		read -r -a ifs <<<"${BH[$id/ifaces]:-}"
		_tm_list "$p.state.interfaces" "${ifs[@]}"
		((${#ifs[@]})) || continue
		_tm_rd v "/sys/class/net/${ifs[0]}/mtu"
		tm_put "$p.state.mtu" "$v"
		local rb=0 tb=0 rp=0 tp=0 rd=0 td=0 crb=0 ctb=0 crp=0 ctp=0 crd=0 ctd=0 s
		for i in "${ifs[@]}"; do
			s=/sys/class/net/$i/statistics
			rb=$((rb + ${W_RX_BPS[$i]:-0})) tb=$((tb + ${W_TX_BPS[$i]:-0}))
			rp=$((rp + ${W_RX_PPS[$i]:-0})) tp=$((tp + ${W_TX_PPS[$i]:-0}))
			rd=$((rd + ${W_RX_DROP[$i]:-0})) td=$((td + ${W_TX_DROP[$i]:-0}))
			_tm_rd v "$s/rx_bytes" && crb=$((crb + ${v:-0}))
			_tm_rd v "$s/tx_bytes" && ctb=$((ctb + ${v:-0}))
			_tm_rd v "$s/rx_packets" && crp=$((crp + ${v:-0}))
			_tm_rd v "$s/tx_packets" && ctp=$((ctp + ${v:-0}))
			_tm_rd v "$s/rx_dropped" && crd=$((crd + ${v:-0}))
			_tm_rd v "$s/tx_dropped" && ctd=$((ctd + ${v:-0}))
		done
		tm_put "$p.live_delta.rx_bytes_per_s" "$rb"
		tm_put "$p.live_delta.tx_bytes_per_s" "$tb"
		tm_put "$p.live_delta.rx_packets_per_s" "$rp"
		tm_put "$p.live_delta.tx_packets_per_s" "$tp"
		tm_put "$p.live_delta.rx_dropped" "$rd"
		tm_put "$p.live_delta.tx_dropped" "$td"
		tm_put "$p.boot_cumulative.counted_from" interface_creation
		tm_put "$p.boot_cumulative.rx_bytes" "$crb"
		tm_put "$p.boot_cumulative.tx_bytes" "$ctb"
		tm_put "$p.boot_cumulative.rx_packets" "$crp"
		tm_put "$p.boot_cumulative.tx_packets" "$ctp"
		tm_put "$p.boot_cumulative.rx_dropped" "$crd"
		tm_put "$p.boot_cumulative.tx_dropped" "$ctd"
		if ! have nft || [[ "$mss" == '!cut' ]]; then continue; fi
		IFS=' ' read -r s v en <<<"$(tm_mss_of "${ifs[0]}" <<<"$mss")"
		tm_put "$p.state.mss_clamp.active" "$s"
		tm_put "$p.state.mss_clamp.ipv4" "${v#-}"
		tm_put "$p.state.mss_clamp.ipv6" "${en#-}"
	done
	return 0
}
# tm_mss_of IFACE < `nft list table inet qzop_mss` -> "ACTIVE(0|1) IPV4|- IPV6|-"
tm_mss_of() {
	awk -v i="\"$1\"" '
		$1 == "oifname" && $2 == i {
			on = 1; v = ""
			for (k = 3; k < NF; k++) if ($k == "set" && $(k + 1) ~ /^[0-9]+$/) v = $(k + 1)
			if (/nfproto ipv4/) a = v; else if (/nfproto ipv6/) b = v
		}
		END { print on + 0, (a == "" ? "-" : a), (b == "" ? "-" : b) }'
}

# tm_since ID...: when the guardian first saw each of them -> TM_SINCE[ID]. One
# that is away for a few ticks (a load that comes and goes) keeps its time.
# File: "ID<TAB>FIRST SEEN<TAB>GONE SINCE|0"; written when something changed. At
# most TM_FIND_KEEP lines: those that are away go first. A live document reads it and writes nothing.
TM_FIND_GAP=900 TM_FIND_KEEP=96
declare -gA TM_SINCE=()
_tm_find_file() { printf '%s/findings.tsv\n' "${QZOP_GD_STATE_DIR:-/var/lib/qzop/guardian}"; }
tm_since() {
	local id first gone old="" new="" n=0 f now=$EPOCHSECONDS
	local -A is=()
	TM_SINCE=()
	for id; do is[$id]=1; done
	f=$(_tm_find_file)
	# the lines keep their order: that of the findings changes with their numbers
	while IFS=$'\t' read -r id first gone; do
		if [[ -z "$id" || -n "${TM_SINCE[$id]:-}" ]] || ! is_uint "$first" || ! is_uint "$gone"; then continue; fi
		old+=$id$'\t'$first$'\t'$gone$'\n'
		((first <= now)) || first=$now # the clock was set back
		((gone == 0 || now - gone <= TM_FIND_GAP)) || continue
		if [[ -n "${is[$id]:-}" ]]; then
			TM_SINCE[$id]=$first
			new+=$id$'\t'$first$'\t'0$'\n'
		elif ((n < TM_FIND_KEEP - $#)); then
			((gone)) || gone=$now
			new+=$id$'\t'$first$'\t'$gone$'\n'
			n=$((n + 1))
		fi
	done 2>/dev/null <"$f" || true
	((TM_SAVE)) || return 0
	for id; do
		[[ -z "${TM_SINCE[$id]:-}" ]] || continue
		TM_SINCE[$id]=$now
		new+=$id$'\t'$now$'\t'0$'\n'
	done
	[[ "$new" == "$old" ]] || printf '%s' "$new" | qz_write_file "$f" 0600 || true
	return 0
}

tm_sec_health() { # [M] the score needs every section before it
	local nc=0 nw=0 ni=0 i=0 cat pts sev title rec code id
	local -a ids=()
	tm_put health.score "$SCORE_TOTAL"
	tm_put health.grade "$SCORE_GRADE"
	while IFS='|' read -r cat pts sev title rec _ code id; do
		[[ -n "$cat" ]] || continue
		case "$sev" in CRIT) nc=$((nc + 1)) ;; WARN) nw=$((nw + 1)) ;; *) ni=$((ni + 1)) ;; esac
		id=$code${id:+:$id}
		ids+=("$id")
		tm_put "findings.$i.id" "$id"
		tm_put "findings.$i.code" "$code"
		tm_put "findings.$i.severity" "$sev"
		tm_put "findings.$i.category" "$cat"
		tm_put "findings.$i.points" "$pts"
		tm_put "findings.$i.title" "$title"
		[[ "$TM_KIND" != audit ]] || tm_put "findings.$i.recommendation" "$rec"
		i=$((i + 1))
	done < <(sorted_findings)
	tm_since "${ids[@]}"
	for i in "${!ids[@]}"; do tm_put "findings.$i.since_unix" "${TM_SINCE[${ids[i]}]:-}"; done
	tm_put health.critical "$nc"
	tm_put health.warning "$nw"
	tm_put health.info "$ni"
	[[ "$TM_KIND" == audit ]] || return 0
	i=0
	for cat in "${CAT_ORDER[@]}"; do
		tm_put "health.categories.$i.name" "$cat"
		tm_put "health.categories.$i.score" $((${CAT_MAX[$cat]} - ${CAT_DEDUCT[$cat]}))
		tm_put "health.categories.$i.max" "${CAT_MAX[$cat]}"
		i=$((i + 1))
	done
	return 0
}

tm_sec_probes() { # [M] audit only: resolver benchmark and path MTU
	local k s i=0 v first=${M[dns/nameservers]-}
	first=${first%% *}
	for k in "${M_KEYS[@]}"; do
		[[ "$k" == dns/latency/*/median_ms ]] || continue
		s=${k#dns/latency/}
		s=${s%/median_ms}
		tm_put "audit.dns_benchmark.$i.resolver" "$s"
		if [[ "$s" == "$first" ]]; then tm_put "audit.dns_benchmark.$i.system" 1; else tm_put "audit.dns_benchmark.$i.system" 0; fi
		tm_m "audit.dns_benchmark.$i.median_ms" "$k"
		tm_m "audit.dns_benchmark.$i.failures" "dns/latency/$s/failures"
		i=$((i + 1))
	done
	i=0
	for k in "${M_KEYS[@]}"; do
		[[ "$k" == nic/pmtu/* ]] || continue
		v=${M[$k]-}
		tm_put "audit.path_mtu.$i.target" "${k#nic/pmtu/}"
		if is_uint "$v"; then
			tm_put "audit.path_mtu.$i.result" measured
			tm_put "audit.path_mtu.$i.mtu" "$v"
		else
			tm_put "audit.path_mtu.$i.result" "$v"
		fi
		i=$((i + 1))
	done
	return 0
}

_tm_interval() { # -> the timer's period in seconds
	local v
	v=$(sed -n 's/^OnUnitInactiveSec=\([0-9]*\)min$/\1/p' "/etc/systemd/system/${GD_TIMER:-qzop-guardian.timer}" 2>/dev/null || true)
	is_uint "$v" && echo $((v * 60))
	return 0
}
# An integer of the guardian's last document -> REPLY, "" when there is none.
# No process: every tick and every live document asks.
_tm_last_doc() { # FIELD
	local text=""
	{ IFS= read -r -d '' text <"$QZOP_STATUS_FILE"; } 2>/dev/null || true
	if [[ "$text" =~ \"$1\":\ ?([0-9]+) ]]; then REPLY=${BASH_REMATCH[1]}; else REPLY=""; fi
}
_tm_tick_times() { # LAST-TICK STATUS TIMER-ACTIVE: for a live document
	local v
	_tm_last_doc last_tick_unix
	if [[ "$REPLY" == "$1" ]]; then
		_tm_last_doc last_tick_duration_ms
		tm_put state.guardian.last_tick_duration_ms "$REPLY"
		_tm_last_doc next_tick_unix
	elif [[ "$2" == busy ]]; then # that tick ended at once and wrote no document
		v=$(_tm_interval)
		REPLY=${v:+$(($1 + v))}
	else
		return 0
	fi
	(($3)) && tm_put state.guardian.next_tick_unix "$REPLY"
	return 0
}
# When the timer is due again -> REPLY. It counts from the end of the service it
# starts, and that end is now.
_tm_next_tick() { # INTERVAL
	if [[ "${SYSTEMD_EXEC_PID:-}" == "$$" ]]; then
		REPLY=${1:+$((EPOCHSECONDS + $1))}
		return 0
	fi
	# a tick by hand does not move the timer
	_tm_last_doc next_tick_unix
	((${REPLY:-0} > EPOCHSECONDS)) || REPLY=""
}
tm_sec_guardian() {
	local f=/etc/systemd/system/${GD_TIMER:-qzop-guardian.timer} v ck st ep det i=0 k now on=0
	tm_put config.guardian.fast_path "${QZOP_GUARD_FAST:-1}"
	if [[ -f "$f" ]]; then
		tm_put config.guardian.installed 1
		tm_put config.guardian.interval_s "$(_tm_interval)"
		if qz_svc_active "${f##*/}"; then on=1; fi
		tm_put state.guardian.timer_active "$on"
	else
		tm_put config.guardian.installed 0
		tm_put state.guardian.timer_active 0
	fi
	declare -F gd_state_load >/dev/null || return 0
	f=$QZOP_GD_STATE_DIR/last.tsv
	[[ -r "$f" ]] && while IFS=$'\t' read -r ck st ep det; do
		[[ -n "$ck" ]] || continue
		if [[ "$ck" == tick ]]; then
			tm_put state.guardian.last_tick_unix "$ep"
			tm_put state.guardian.last_tick_status "$st"
			# the guardian itself: tm_assemble, when it is about to end
			((TM_SAVE)) || _tm_tick_times "$ep" "$st" "$on"
			continue
		fi
		[[ "$st" == - ]] && st=unmanaged
		tm_put "state.guardian.checks.$i.name" "$ck"
		tm_put "state.guardian.checks.$i.status" "$st"
		tm_put "state.guardian.checks.$i.detail" "$det"
		i=$((i + 1))
	done <"$f"
	[[ -r "$(gd_state_file)" ]] || return 0
	gd_state_load
	r_gd_x global deadman
	if [[ -n "$REPLY" ]]; then tm_put state.guardian.ssh_deadman 1; else tm_put state.guardian.ssh_deadman 0; fi
	now=$EPOCHSECONDS i=0
	for k in "${GD_KEYS[@]}"; do
		st="" ep=""
		if ((${GD_FROZEN[$k]:-0} > now)); then st=frozen ep=${GD_FROZEN[$k]}
		elif ((${GD_FROZEN[$k]:-0} > 0)); then st=half-open
		elif ((${GD_NEXT[$k]:-0} > now)); then st=backoff ep=${GD_NEXT[$k]}
		else continue; fi
		tm_put "state.guardian.breakers.$i.resource" "$k"
		tm_put "state.guardian.breakers.$i.state" "$st"
		tm_put "state.guardian.breakers.$i.until_unix" "$ep"
		tm_put "state.guardian.breakers.$i.failures" "${GD_FAILS[$k]:-0}"
		tm_put "state.guardian.breakers.$i.reason" "${GD_REASON[$k]:-}"
		i=$((i + 1))
	done
	local -a ac=()
	IFS=, read -r -a ac <<<"${GD_ACTS[kernel.fast]:-}"
	i=0 ep=""
	for v in "${ac[@]}"; do
		if ! is_uint "$v" || ((now - v > 86400)); then continue; fi
		i=$((i + 1))
		((v > ${ep:-0})) && ep=$v
	done
	tm_put state.guardian.fast_path.repairs_24h "$i"
	tm_put state.guardian.fast_path.last_unix "$ep"
	return 0
}

# ===========================================================================
# Live collection
# ===========================================================================
# dns_bench with the three queries at the same time: 2 s at most, whatever the
# resolver does
_tm_bench() {
	local n fails=0 r f
	local -a fds=() ok=()
	for n in 0 1 2; do
		exec {f}< <(dns_query "$1" "$QZOP_DNS_TEST_DOMAIN")
		fds+=("$f")
	done
	for f in "${fds[@]}"; do
		read -r r <&"$f" || r=fail
		if is_uint "$r"; then ok+=("$r"); else fails=$((fails + 1)); fi
	done
	if ((${#ok[@]} == 0)); then
		echo "fail fail $fails"
		return 0
	fi
	printf '%s\n' "${ok[@]}" | sort -n | awk -v f="$fails" '{ a[NR] = $1 } END { print a[int((NR + 1) / 2)], a[1], f }'
}
# The network probes of an audit wait for answers, not for the CPU: they run
# while the window is open. section_dns / section_pmtu pick the results up.
_tm_prefetch() {
	local s t id fd sys="" k v dev
	PRE_DNS=() PRE_PMTU=()
	((AUDIT_QUICK)) || {
		while read -r k v _; do [[ "$k" == nameserver ]] && sys=$v && break; done 2>/dev/null </etc/resolv.conf || true
		for s in $sys 1.1.1.1 1.0.0.1 8.8.8.8 9.9.9.9; do
			[[ -n "${PRE_DNS[$s]:-}" ]] && continue
			exec {fd}< <(_tm_bench "$s")
			PRE_DNS["$s"]=$fd
		done
	}
	((AUDIT_PMTU)) || return 0
	PRE_PMTU_END=$(($(_tm_ms) + 2600))
	dev=$(awk '$2 == "00000000" { print $1; exit }' /proc/net/route 2>/dev/null || true)
	_tm_rd v "/sys/class/net/${dev:-lo}/mtu"
	for id in "${BH_IDS[@]}" 1.1.1.1; do
		t=${BH[$id/cfg/peer]:-$id}
		[[ "$t" =~ ^[0-9.]+$ && -z "${PRE_PMTU[$t]:-}" ]] || continue
		exec {fd}< <(
			PRE_PMTU=()
			[[ -n "$dev" ]] && DEFAULT_MTU=$v
			pmtu_probe "$t"
		)
		PRE_PMTU["$t"]=$fd
	done
	return 0
}

declare -ga TM_JOBS=()
_tm_bg() { # NAME: a section next to the others
	tm_sec "$1" &
	TM_JOBS+=("$!")
}
_tm_window() { # 0 = opens, found = the tunnels are known, 1 = closed
	if [[ "$1" == 0 ]]; then
		# none of these needs what the window measures, and the CPU time they
		# use is taken out of its numbers (_mx_own_ticks)
		_tm_bg dns
		! ((TM_STALE)) || _tm_bg dns_stale
		_tm_bg kernel_log
		_tm_bg logins
	elif [[ "$1" == found ]]; then
		[[ "$TM_KIND" != audit ]] || _tm_prefetch
	else
		printf '!at\t%s\n' "$EPOCHSECONDS" >&"$TM_FD"
		tm_put live_delta.window_s "$W_ELAPSED"
	fi
	return 0
}
_tm_cuts() { # commands that were stopped: their fields are empty, say why
	local c
	for c in $AUDIT_CUT; do
		case "$c" in
		systemctl) tm_err tunnels deadline "systemctl did not answer in time: the state of the units is not known" ;;
		logs) tm_err host deadline "the size of the logs was not known in time" ;;
		totals) tm_err kernel deadline "ss -s did not answer in time" ;;
		nft) tm_err role deadline "nft did not answer in time: port-forward rules were not counted" ;;
		tc) tm_err network deadline "tc did not answer in time: no queue counters" ;;
		esac
	done
}
_tm_on_section() {
	case "$1" in
	# what takes long gets its own shell: the next section need not wait
	disk) _tm_bg host ;;
	role) tm_sec role ;;
	kernel) tm_sec kernel && tm_sec sockets ;;
	nic) _tm_bg network ;;
	dns) [[ "$TM_KIND" != audit ]] || tm_sec probes ;;
	xui) tm_sec xray ;;
	backhaul) _tm_bg tunnels ;;
	score)
		_tm_cuts
		tm_sec health
		;;
	esac
}

tm_collector() { # KIND WINDOW, in its own process group, records to TM_FD
	local s
	_QZ_EXIT_HOOKS=()
	trap - EXIT INT TERM HUP ERR
	set +eE
	exec </dev/null >/dev/null 2>/dev/null
	# no single command may use up the time of all the others
	QZ_RUN_MAX=3
	QZ_RUN_FG=1 KZ_ABORT_SKIP=1 QZOP_QUIET=1 QZOP_LOG_FILE=""
	TM_KIND=$1 TM_STALE=0 TM_JOBS=() TM_DNS_ACT=""
	for s in config guardian dns host role kernel network kernel_log sockets logins xray tunnels health; do tm_need "$s"; done
	[[ "$TM_KIND" != audit ]] || tm_need probes
	is_root || tm_err permissions not_root "process owners, sockets and the guardian's state need root"
	tm_sec config
	tm_sec guardian
	if _tm_stale_needed; then TM_STALE=1 && tm_need dns_stale; fi
	MX_WINDOW_HOOK=_tm_window MX_WINDOW_TC=1 AUDIT_ON_SECTION=_tm_on_section
	AUDIT_FULL=0 TM_NET=1
	if [[ "$TM_KIND" == audit ]]; then
		AUDIT_FULL=1
		((AUDIT_QUICK)) && TM_NET=0 # "zero network traffic"
	fi
	audit_collect "$2"
	# only for the sections: a probe they gave up on (a path MTU search where
	# large packets vanish takes 10 s and more) ends with the process group
	wait "${TM_JOBS[@]}"
	printf '!end\n' >&"$TM_FD"
}

TM_PGID=""
_tm_kill() {
	[[ -n "$TM_PGID" ]] || return 0
	kill -TERM -- "-$TM_PGID" 2>/dev/null || true
	kill -KILL -- "-$TM_PGID" 2>/dev/null || true
	TM_PGID=""
}

# tm_config_hash < records -> 16 hex digits: the same settings give the same
# hash, on every tick, in both documents and after a reboot. Of the document's
# own fields, by name, sorted: the config.* groups, tunnels[].config of every
# unit, and name, MTU and queue length of the uplink. Left out is what is no
# setting (tcp_mem and conntrack_max are the kernel's, from the free memory at
# boot; cache_size and rings need an answer that can be late; the reason texts).
# Nothing secret: no token is ever in a record.
tm_config_hash() {
	local h
	read -r h _ < <(LC_ALL=C awk -F'\t' '
		$1 ~ /^config\./ {
			if ($1 !~ /^config\.(kernel\.(tcp_mem_|conntrack_max)|dns\.cache_size|log_caps\.reason)/) L[++n] = $1 "=" $2
			next
		}
		match($1, /^(tunnels|interfaces)\.[0-9]+\./) {
			o = substr($1, 1, RLENGTH); f = substr($1, RLENGTH + 1)
			if (f == "unit" || f == "name") { N[o] = $2; next }
			if (f == "role") { UP[o] = ($2 == "uplink"); next }
			if (o ~ /^t/ ? f ~ /^config\./ : f ~ /^config\.(mtu|txqueuelen)$/) { K[++m] = o; V[m] = f "=" $2 }
		}
		END {
			for (o in UP) if (UP[o]) L[++n] = "uplink=" N[o]
			for (i = 1; i <= m; i++) {
				o = K[i]
				if (o ~ /^t/) { if (N[o] ~ /\.service$/) L[++n] = "tunnel " N[o] " " V[i] }
				else if (UP[o]) L[++n] = "uplink " V[i]
			}
			for (i = 2; i <= n; i++) { x = L[i]; for (j = i - 1; j && L[j] > x; j--) L[j + 1] = L[j]; L[j + 1] = x }
			for (i = 1; i <= n; i++) print L[i]
		}' | sha256sum 2>/dev/null) || true
	printf '%s\n' "${h:0:16}"
}

# tm_assemble KIND SOURCE START_MS < collector lines -> the document; rc 3 = partial
tm_assemble() {
	local kind=$1 src=$2 t0=$3 l s c d k at="" ended=0 now ne=0 iso bad=" " timer=0
	local -a out=() w=()
	local -A need=()
	while IFS= read -r l; do
		case "$l" in
		'!need'*) need[${l#*$'\t'}]=1 ;;
		'!done'*) unset "need[${l#*$'\t'}]" ;;
		'!at'*) at=${l#*$'\t'} ;;
		'!end') ended=1 ;;
		'!err'*)
			IFS=$'\t' read -r _ s c d <<<"$l"
			out+=("errors.$ne.section"$'\t'"$s" "errors.$ne.code"$'\t'"$c" "errors.$ne.detail"$'\t'"$d")
			ne=$((ne + 1)) bad+="$s "
			;;
		'live_delta.window_s'*) TM_WINDOW=${l#*$'\t'} && out+=("$l") ;;
		'state.guardian.timer_active'*1) timer=1 && out+=("$l") ;;
		*$'\t'*) out+=("$l") ;;
		esac
	done
	# a section that did not report: the deadline came first, or it broke
	r_line /proc/loadavg
	c=deadline d="not finished in time (load average $REPLY)"
	((TM_CUT)) || c=failed d="the collector stopped before this section was finished"
	for s in config guardian dns dns_stale host role kernel network kernel_log sockets logins probes xray tunnels health; do
		[[ -n "${need[$s]:-}" ]] || continue
		out+=("errors.$ne.section"$'\t'"$s" "errors.$ne.code"$'\t'"$c" "errors.$ne.detail"$'\t'"$d")
		ne=$((ne + 1)) bad+="$s "
	done
	if ((!ended && ne == 0)); then
		out+=("errors.0.section"$'\t'collector "errors.0.code"$'\t'"$c" "errors.0.detail"$'\t'"$d")
		ne=1
	fi
	is_uint "$at" || at=$EPOCHSECONDS
	TZ=UTC0 printf -v iso '%(%Y-%m-%dT%H:%M:%SZ)T' "$at"
	now=$(_tm_ms)
	out+=("schema"$'\t'"qzop.$kind" "schema_version"$'\t'"$JS_SCHEMA_VERSION" "qzop_version"$'\t'"$QZOP_VERSION"
		"generated_at"$'\t'"$iso" "generated_at_unix"$'\t'"$at" "source"$'\t'"$src"
		"window_s"$'\t'"$TM_WINDOW" "duration_ms"$'\t'"$((now - t0))" "complete"$'\t'"$((ne == 0))")
	qz_load_install_info
	out+=("qzop_commit"$'\t'"$QZOP_COMMIT" "qzop_ref"$'\t'"$QZOP_REF")
	if converge_last; then
		out+=("converge.result"$'\t'"${CV_LAST[result]:-}" "converge.version"$'\t'"${CV_LAST[version]:-}"
			"converge.commit"$'\t'"${CV_LAST[commit]:-}" "converge.at_unix"$'\t'"${CV_LAST[at]:-}"
			"converge.snapshot"$'\t'"${CV_LAST[snapshot]:-}")
		if [[ "${CV_LAST[result]:-}" == ok && "${CV_LAST[version]:-}" == "$QZOP_VERSION" && "${CV_LAST[commit]:-}" == "$QZOP_COMMIT" ]]; then
			out+=("converge.current"$'\t'1)
		fi
		for k in failed skipped; do
			IFS=, read -r -a w <<<"${CV_LAST[$k]:-}"
			for s in "${!w[@]}"; do out+=("converge.${k}_steps.$s"$'\t'"${w[s]}"); done
		done
	fi
	# half of the settings would give another hash: better none
	if [[ ! "$bad" =~ \ (permissions|config|guardian|dns|network|tunnels)\  ]] && ((ended)); then
		out+=("config_hash"$'\t'"$(printf '%s\n' "${out[@]}" | tm_config_hash)")
	fi
	if [[ "$src" == guardian ]]; then
		k=$(_tm_interval)
		out+=("refresh_interval_s"$'\t'"$k")
		if ((timer)); then
			_tm_next_tick "$k"
			out+=("state.guardian.next_tick_unix"$'\t'"$REPLY")
		fi
		((${GD_T0:-0} == 0)) || out+=("state.guardian.last_tick_duration_ms"$'\t'"$(((${EPOCHREALTIME/[.,]/} - GD_T0) / 1000))")
	fi
	printf '%s\n' "${out[@]}" | js_render "$kind"
	((ne == 0)) || return 3
}
_tm_ms() { local t=${EPOCHREALTIME/[.,]/}; echo "${t%???}"; }
_tm_left() { local t=${EPOCHREALTIME/[.,]/}; left=$((end - ${t%???})); } # for the loop in tm_main

TM_CUT=0 TM_WINDOW=2 TM_STALE=0
tm_main() { # KIND WINDOW
	local kind=$1 win=$2 t0 end left l="" part="" rc=0 doc fd mon=0 st
	local -a got=()
	export LC_ALL=C
	t0=$(_tm_ms)
	end=$((t0 + win * 1000 + QZOP_JSON_GRACE_MS))
	TM_WINDOW=$win TM_CUT=0
	# a pipe without a name: opened read-write, so neither side ever blocks on
	# the other being there; "!end" is the end, not EOF
	exec {fd}<> <(:)
	[[ $- == *m* ]] && mon=1
	set -m # its own process group
	(TM_FD=$fd tm_collector "$kind" "$win") &
	TM_PGID=$!
	disown "$TM_PGID" 2>/dev/null || true # no "Killed" message from bash
	((mon)) || set +m
	qz_on_exit _tm_kill
	while :; do
		_tm_left
		if ((left <= 0)); then
			TM_CUT=1
			break
		fi
		# wake up now and then to see whether the collector is still alive
		((left > 300)) && left=300
		printf -v left '0.%03d' "$left"
		# then whatever is there already: no clock, no fork per line. A timeout
		# can strike in the middle of a line: "part" keeps the first half
		while st=0 && { IFS= read -r -t "$left" -u "$fd" l || st=$?; } && ((st == 0)); do
			l=$part$l part=""
			got+=("$l")
			[[ "$l" == '!end' ]] && break 2
			left=0.02
		done
		part+=$l
		[[ "$left" == 0.02 ]] || kill -0 "$TM_PGID" 2>/dev/null || break
	done
	_tm_kill
	exec {fd}>&-
	doc=$(printf '%s\n' "${got[@]}" | tm_assemble "$kind" live "$t0") || rc=$?
	if [[ -z "$doc" ]]; then
		log_error "could not write the JSON document"
		return 1
	fi
	printf '%s\n' "$doc"
	return "$rc"
}

# ===========================================================================
# /run/qzop/status.json
# ===========================================================================
# Before the tick's audit_collect: take the counters of its window, too
tm_guardian_begin() {
	TM_RECS=() TM_T0=$(_tm_ms) TM_AT=""
	MX_WINDOW_HOOK=_tm_guardian_window MX_WINDOW_TC=1 KZ_ABORT_SKIP=1
}
TM_T0=0 TM_AT=""
_tm_guardian_window() {
	[[ "$1" != 1 ]] || TM_AT=$EPOCHSECONDS
}
# Right after it: M, BH and W_* describe the system as the tick found it
tm_guardian_measured() {
	MX_WINDOW_HOOK="" MX_WINDOW_TC=0
	mapfile -t TM_RECS < <(
		_QZ_EXIT_HOOKS=()
		trap - EXIT INT TERM HUP ERR
		set +eE
		exec 2>/dev/null
		TM_FD=1 TM_KIND=status TM_NET=1 TM_SAVE=1
		for s in host role kernel network kernel_log sockets logins xray tunnels health; do
			tm_need "$s"
			tm_sec "$s"
		done
		_tm_cuts
		printf '!at\t%s\n' "$TM_AT"
		tm_put live_delta.window_s "$W_ELAPSED"
	)
	KZ_ABORT_SKIP=0
	return 0
}
# At the end of the tick, with what it did: write the file. Never fails a tick.
tm_guardian_write() {
	local dir=${QZOP_STATUS_FILE%/*} doc r
	TM_WINDOW=$W_ELAPSED TM_CUT=0 TM_DNS_ACT=""
	# the readers (group adm) must get through the directory, whatever the umask
	[[ -d "$dir" ]] || { mkdir -p -- "$dir" && chmod 0755 -- "$dir"; } 2>/dev/null || return 0
	if _tm_stale_needed && r=$(tm_stale_read); then
		printf '%s %s\n' "$TM_DNS_ID" "$r" | qz_write_file "$QZOP_STALE_FILE" 0640 || true
	fi
	doc=$(
		_QZ_EXIT_HOOKS=()
		trap - EXIT INT TERM HUP ERR
		set +eE
		exec 2>/dev/null
		export LC_ALL=C
		{
			printf '%s\n' "${TM_RECS[@]}"
			TM_FD=1 TM_KIND=status TM_NET=1 TM_SAVE=1
			for s in config guardian dns; do
				tm_need "$s"
				tm_sec "$s"
			done
			printf '!end\n'
		} | tm_assemble status guardian "$TM_T0"
	) || true
	[[ "$doc" == "{"*"}" ]] || return 0
	_tm_publish "$doc"
}
# _tm_publish DOCUMENT: a reader sees the old document or the new one, never a
# part and never one it may not read. In this order: a new file in the same
# directory; owner and mode (for root and group adm, the readers of /var/log,
# not for everyone: it names the tunnel peers); the text, on disk (fsync); only
# then the name. Whatever fails, the old document stays.
# (dd: "sync FILE" is no fsync of that file in every coreutils of the fleet.)
_tm_publish() {
	local dir=${QZOP_STATUS_FILE%/*} tmp
	# left by a tick that was killed right here; the lock keeps others out
	rm -f -- "$dir"/.qzop-status.?????? 2>/dev/null || true
	tmp=$(mktemp "$dir/.qzop-status.XXXXXX" 2>/dev/null) || return 0
	if { chown root:adm -- "$tmp" || chown root -- "$tmp"; } 2>/dev/null && chmod 0640 -- "$tmp" 2>/dev/null &&
		printf '%s\n' "$1" | dd of="$tmp" bs=64k conv=fsync status=none 2>/dev/null &&
		mv -fT -- "$tmp" "$QZOP_STATUS_FILE" 2>/dev/null; then
		return 0
	fi
	rm -f -- "$tmp"
	return 0
}
# Without a guardian nobody refreshes it: an old file is worse than none
tm_guardian_forget() { rm -f -- "$QZOP_STATUS_FILE" "$QZOP_STALE_FILE" "${QZOP_DNS_PROBE_FILE:-/run/qzop/dns-intercept}" 2>/dev/null || true; }

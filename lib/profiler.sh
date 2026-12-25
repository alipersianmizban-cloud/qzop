#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2034  # globals defined here are consumed by other modules
#
# qzop :: lib/profiler.sh  —  `qzop --audit`
# ---------------------------------------------------------------------------
# 100% READ-ONLY deep discovery engine.
#
#   * writes no files (no temp files, no log file), changes no sysctl,
#     starts/stops no service, installs nothing
#   * the only side effects are a handful of DNS queries and (unless
#     --no-pmtu / --quick) a few ICMP echo probes used to measure PMTU
#
# Flow:
#   1. silent discovery  (process table, 3x-ui/xray, backhaul units+configs)
#   2. one measurement window (default 2 s) sampled for CPU, NICs, processes
#   3. sections 1..7 printed in order, each recording metrics (M[]) and
#      scored findings (FINDINGS[])
#   4. transparent health score + prioritised recommendations, or --json
#
# Metric keys use "/" as path separator (never valid in interface or unit
# names), e.g. "nic/eth0/mtu", "backhaul/backhaul-ir.service/mode".
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_PROFILER_LOADED:-}" ]] && return 0
_QZOP_PROFILER_LOADED=1

# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------
declare -gA M=()
declare -ga M_KEYS=()
declare -ga FINDINGS=()
declare -gA CAT_MAX=([compute]=30 [kernel]=20 [dns]=15 [tunnels]=20 [disk]=15)
declare -gA CAT_LABEL=([compute]="CPU / RAM" [kernel]="Kernel / TCP" [dns]="DNS" [tunnels]="Tunnels / NIC" [disk]="Disk / Logs")
declare -ga CAT_ORDER=(compute kernel dns tunnels disk)

AUDIT_JSON=0
AUDIT_QUICK=0
AUDIT_PMTU=1
AUDIT_WINDOW=2
: "${QZOP_DNS_TEST_DOMAIN:=cloudflare.com}"
: "${QZOP_LIVE_BPS:=2048}"        # bytes/s above which a tunnel counts as LIVE
: "${QZOP_IDLE_BURN_CPU:=5}"      # % of one core that an idle tunnel may burn

# Discovered entities
declare -ga XRAY_PIDS=() XUI_PIDS=() BH_PIDS=() KSOFT_PIDS=() RELAY_PIDS=()
declare -ga BH_IDS=() TUN_IFACES=()
declare -gA BH=()                 # BH[id/field]
EFFECTIVE_CPUS=1
SS_ESTAB_P=""                     # cached `ss -tnpH state established`

# ---------------------------------------------------------------------------
# Metric / finding recorders
# ---------------------------------------------------------------------------
m_set() {
	local k=$1 v=${2-}
	[[ -n "${M[$k]+x}" ]] || M_KEYS+=("$k")
	M[$k]=$v
}
m_get() { printf '%s' "${M[$1]-}"; }

# finding CATEGORY POINTS SEVERITY "title" "recommendation" "phase"
finding() {
	local cat=$1 pts=$2 sev=$3 title=${4//|//} rec=${5//|//} phase=${6:-}
	# the phase is its own field: drop a trailing " - Phase N" from the text
	[[ "$rec" =~ ^(.*[^[:space:]])[[:space:]]+-[[:space:]]+Phase[[:space:]][0-9/]+$ ]] && rec=${BASH_REMATCH[1]}
	FINDINGS+=("$cat|$pts|$sev|$title|$rec|$phase")
}

# ---------------------------------------------------------------------------
# Text report helpers (no-ops in --json mode)
# ---------------------------------------------------------------------------
QZ_HR="-" QZ_ARROW="->" QZ_BULLET="*"
_qz_init_glyphs() {
	local loc=${LC_ALL:-${LC_CTYPE:-${LANG:-}}}
	if [[ "${loc^^}" == *UTF-8* || "${loc^^}" == *UTF8* ]]; then
		QZ_HR="━" QZ_ARROW="→" QZ_BULLET="▸"
	fi
	return 0
}

# AUDIT_SILENT=1: modules collect evidence without printing the report.
AUDIT_SILENT=0
_text() { [[ "$AUDIT_JSON" == "0" && "$AUDIT_SILENT" == "0" ]]; }

_tag() {
	case "$1" in
	OK) printf '%s[ OK ]%s' "$C_GREEN" "$C_RESET" ;;
	WARN) printf '%s[WARN]%s' "$C_YELLOW" "$C_RESET" ;;
	CRIT) printf '%s[CRIT]%s' "$C_RED" "$C_RESET" ;;
	INFO) printf '%s[INFO]%s' "$C_CYAN" "$C_RESET" ;;
	SKIP) printf '%s[SKIP]%s' "$C_DIM" "$C_RESET" ;;
	*) printf '' ;;
	esac
}

rpt_section() {
	_text || return 0
	local line=""
	printf -v line '%*s' 60 ''
	line=${line// /$QZ_HR}
	printf '\n%s%s %s. %s%s\n%s%s%s\n' "$C_BOLD" "$C_BLUE" "$1" "$2" "$C_RESET" "$C_DIM" "$line" "$C_RESET"
}

# rpt_kv "Label" "value" [STATUS]
rpt_kv() {
	_text || return 0
	local label=$1 value=$2 st=${3:-} pad fill=""
	pad="$label "
	if ((${#pad} < 27)); then
		printf -v fill '%*s' $((27 - ${#pad})) ''
		fill=${fill// /.}
	fi
	pad="$pad$fill "
	if [[ -n "$st" ]]; then
		printf '  %s %s  %s\n' "$pad" "$value" "$(_tag "$st")"
	else
		printf '  %s %s\n' "$pad" "$value"
	fi
	return 0
}

rpt_sub() {
	_text || return 0
	printf '  %s%s %s%s\n' "$C_BOLD" "$QZ_BULLET" "$1" "$C_RESET"
}

rpt_line() {
	_text || return 0
	printf '    %s\n' "$1"
}

rpt_note() {
	_text || return 0
	printf '    %s%s%s\n' "$C_DIM" "$1" "$C_RESET"
}

# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------
# Convert "1.2G" / "512.0M" / "34K" / "100B" (journalctl style) to bytes.
size_to_bytes() {
	awk -v s="$1" 'BEGIN {
		n = s + 0; u = s; gsub(/[0-9. ]/, "", u); u = toupper(substr(u, 1, 1))
		m = 1
		if (u == "K") m = 1024; else if (u == "M") m = 1048576
		else if (u == "G") m = 1073741824; else if (u == "T") m = 1099511627776
		printf "%d\n", n * m
	}'
}

# Count ESTABLISHED TCP sockets owned by a pid (uses cached ss output).
pid_estab() {
	local pid=$1 n
	[[ -n "$SS_ESTAB_P" ]] || {
		echo "?"
		return 0
	}
	n=$(grep -c "pid=${pid}," <<<"$SS_ESTAB_P" || true)
	echo "${n:-0}"
}

# QZOP_SYS_NET: test hook (a fake /sys/class/net tree in unit tests)
: "${QZOP_SYS_NET:=/sys/class/net}"
iface_exists() { [[ -n "${1:-}" && -e "$QZOP_SYS_NET/$1" ]]; }

# Kernel link type -> label
iface_kind() {
	local i=$1 t
	t=$(read_first_line "$QZOP_SYS_NET/$i/type" 2>/dev/null || echo "")
	if [[ -e "$QZOP_SYS_NET/$i/tun_flags" ]]; then
		echo "tun"
		return
	fi
	case "$t" in
	1) [[ -d "$QZOP_SYS_NET/$i/bridge" ]] && echo "bridge" || echo "ether" ;;
	768) echo "ipip" ;;
	769) echo "ip6tnl" ;;
	776) echo "sit" ;;
	778) echo "gre" ;;
	823) echo "ip6gre" ;;
	65534) echo "none" ;;
	772) echo "loopback" ;;
	*) echo "type$t" ;;
	esac
}

# Encapsulation overhead (bytes) for raw-IP tunnel kinds; empty when the
# tunnel rides a stream transport (TCP/WS) where IP fragmentation can't occur.
encap_overhead() {
	case "$1" in
	gre) echo 24 ;;
	ipip | sit) echo 20 ;;
	ip6gre) echo 48 ;;
	ip6tnl) echo 40 ;;
	*) echo "" ;;
	esac
}

# ---------------------------------------------------------------------------
# PHASE A: silent discovery
# ---------------------------------------------------------------------------
discover_processes() {
	mx_proc_scan
	mapfile -t XRAY_PIDS < <(mx_find_pids '^xray')
	mapfile -t XUI_PIDS < <(mx_find_pids '^x-ui$')
	mapfile -t BH_PIDS < <(mx_find_pids '^[Bb]ackhaul')
	mapfile -t KSOFT_PIDS < <(mx_find_pids '^ksoftirqd/')
	mapfile -t RELAY_PIDS < <(mx_find_pids '^(gost|realm|haproxy|socat|rtun.*|frps|frpc|iptables-relay)$')

	if have ss && ((${#XRAY_PIDS[@]} + ${#BH_PIDS[@]} > 0)); then
		SS_ESTAB_P=$(run_to 20 ss -tnpH state established 2>/dev/null || true)
	fi
	return 0
}

# --- Backhaul ----------------------------------------------------------------
# Parse an argv string and return the config path (-c/--config/-config or a
# *.EXT argument), resolved against WorkingDirectory/cwd.
# argv_config_path "ARGV" WORKDIR [EXT=toml]
argv_config_path() {
	local argv=$1 wd=${2:-/} ext=${3:-toml} tok prev="" cfg=""
	local -a toks
	read -r -a toks <<<"$argv"
	for tok in "${toks[@]}"; do
		case "$prev" in -c | --config | -config | --c) cfg=$tok ;; esac
		[[ "$tok" =~ ^(-c|--config|-config)=(.+)$ ]] && cfg=${BASH_REMATCH[2]}
		[[ -z "$cfg" && "$tok" == *."$ext" ]] && cfg=$tok
		prev=$tok
	done
	[[ -n "$cfg" ]] || return 0
	cfg=${cfg//\"/}
	[[ "$cfg" == /* ]] || cfg="${wd%/}/$cfg"
	printf '%s\n' "$cfg"
}

# Minimal TOML reader: prints "section.key=value" lines (quotes stripped),
# arrays become "section.key_count=N" (handles multi-line arrays).
toml_flatten() {
	awk '
	function strip(s) { gsub(/^[ \t]+|[ \t\r]+$/, "", s); return s }
	/^[ \t]*#/ || /^[ \t]*$/ { next }
	inarr {
		cnt += gsub(/"[^"]*"/, "&")
		if ($0 ~ /\]/) { inarr = 0; print arrkey "_count=" cnt }
		next
	}
	/^[ \t]*\[[^\]]+\][ \t\r]*(#.*)?$/ {
		sec = $0; sub(/^[ \t]*\[/, "", sec); sub(/\].*$/, "", sec); gsub(/[ \t]/, "", sec); next
	}
	/=/ {
		i = index($0, "=")
		k = strip(substr($0, 1, i - 1)); v = strip(substr($0, i + 1))
		key = (sec == "" ? k : sec "." k)
		if (v ~ /^\[/) {
			cnt = gsub(/"[^"]*"/, "&", v)
			if (v ~ /\]/) print key "_count=" cnt
			else { inarr = 1; arrkey = key }
			next
		}
		if (v ~ /^"/) { sub(/^"/, "", v); sub(/".*$/, "", v) }
		else { sub(/[ \t]+#.*$/, "", v) }
		print key "=" v
	}' "$1" 2>/dev/null || true
}

# bh_register ID -> adds a tunnel id once
bh_register() {
	local id=$1 x
	for x in "${BH_IDS[@]}"; do [[ "$x" == "$id" ]] && return 0; done
	BH_IDS+=("$id")
}

discover_backhaul() {
	local -a units=()
	local u f line pid unit

	# (a) unit files and loaded units named backhaul*
	if has_systemd; then
		while read -r u _; do
			[[ "$u" == *.service ]] && units+=("$u")
		done < <(run_to 10 systemctl list-unit-files 'backhaul*' --no-legend --no-pager 2>/dev/null || true)
		while read -r u _; do
			[[ "$u" == *.service ]] && units+=("$u")
		done < <(run_to 10 systemctl list-units 'backhaul*' --all --no-legend --no-pager --plain 2>/dev/null || true)
	fi
	# (b) any unit file on disk whose ExecStart runs a backhaul binary
	for f in /etc/systemd/system/*.service /lib/systemd/system/*.service /usr/lib/systemd/system/*.service; do
		[[ -f "$f" ]] || continue
		if grep -qiE '^[[:space:]]*ExecStart=.*backhaul' "$f" 2>/dev/null; then
			units+=("${f##*/}")
		fi
	done
	# (c) running processes -> owning unit (cgroup)
	local -A pid_unit=()
	for pid in "${BH_PIDS[@]}"; do
		unit=$(mx_pid_unit "$pid")
		pid_unit[$pid]=$unit
		[[ -n "$unit" ]] && units+=("$unit")
	done

	# Deduplicate units
	local -A seen=()
	for u in "${units[@]}"; do
		[[ -n "${seen[$u]:-}" ]] && continue
		seen[$u]=1
		bh_register "$u"
		bh_inspect_unit "$u"
	done

	# (d) attach every running process to exactly one tunnel entry:
	#     1. its cgroup unit (if that unit reports no MainPID, e.g. wrapper)
	#     2. a unit with no live pid whose resolved config is identical
	#        (no systemd: containers/chroots, or units started by hand)
	#     3. otherwise it becomes a process-only entry "pid:<pid>"
	local id cfg matched
	for pid in "${BH_PIDS[@]}"; do
		matched=""
		for id in "${BH_IDS[@]}"; do
			[[ "${BH[$id/pid]:-}" == "$pid" ]] && matched=$id && break
		done
		if [[ -z "$matched" && -n "${pid_unit[$pid]}" && -z "${BH[${pid_unit[$pid]}/pid]:-}" ]]; then
			matched=${pid_unit[$pid]}
		fi
		if [[ -z "$matched" ]]; then
			BH["pid:$pid/pid"]=$pid
			bh_inspect_process_only "pid:$pid"
			cfg=${BH[pid:$pid/config]:-}
			for id in "${BH_IDS[@]}"; do
				[[ "$id" == pid:* || -n "${BH[$id/pid]:-}" ]] && continue
				if [[ -n "$cfg" && "${BH[$id/config]:-}" == "$cfg" ]]; then
					matched=$id
					break
				fi
			done
		fi
		if [[ -n "$matched" ]]; then
			BH["$matched/pid"]=$pid
			case "${BH[$matched/active]:-unknown}" in
			unknown | inactive) BH["$matched/active"]="running" ;;
			esac
		else
			bh_register "pid:$pid"
		fi
	done

	# every config first: interface resolution must know what the OTHER
	# tunnels claim (no cross-matching between backhaul, backhaulye, ...)
	for id in "${BH_IDS[@]}"; do bh_parse_config "$id"; done
	for id in "${BH_IDS[@]}"; do bh_resolve_ifaces "$id"; done
	bh_settle_owners
	return 0
}

# One interface belongs to one tunnel. A leftover unit (failed, disabled or
# crash-looping) whose config names a TUN device that another, running unit
# holds must not report, restart or fail on that unit's interface: the claim
# is dropped and BH[id/collides] = "iface unit" remembers whose it is.
#   strongest claim: an open TUN fd (BH[id/if_src] = fd), then a live process
# A shared config file is a collision too. Ports (health_port, bind_addr) are
# deliberately no criterion: several healthy tunnels may share a health_port.
bh_settle_owners() {
	local id o i rank best bestid keep
	local -A own=() ownrank=()
	for id in "${BH_IDS[@]}"; do
		rank=1
		[[ -n "${BH[$id/pid]:-}" ]] && rank=2
		[[ "${BH[$id/if_src]:-}" == fd ]] && rank=3
		BH["$id/rank"]=$rank
		for i in ${BH[$id/ifaces]:-}; do
			if ((rank > ${ownrank[$i]:-0})); then own[$i]=$id ownrank[$i]=$rank; fi
		done
	done
	for id in "${BH_IDS[@]}"; do
		rank=${BH[$id/rank]} keep="" best="" bestid=""
		for i in ${BH[$id/ifaces]:-}; do
			o=${own[$i]}
			if [[ "$o" != "$id" ]] && ((${ownrank[$i]} >= 2 && ${ownrank[$i]} > rank)); then
				best=$i bestid=$o
			else
				keep+="$i "
			fi
		done
		BH["$id/ifaces"]=$(trim "$keep")
		if [[ -z "$bestid" && -z "${BH[$id/pid]:-}" && -n "${BH[$id/config]:-}" ]]; then
			for o in "${BH_IDS[@]}"; do
				[[ "$o" != "$id" && -n "${BH[$o/pid]:-}" && "${BH[$o/config]:-}" == "${BH[$id/config]}" ]] || continue
				best="config" bestid=$o
				break
			done
		fi
		[[ -n "$bestid" ]] && BH["$id/collides"]="$best ${BH[$bestid/unit]:-$bestid}"
	done
	return 0
}

bh_inspect_unit() {
	local u=$1 k v line argv="" wd="" frag=""
	BH["$u/unit"]=$u
	if has_systemd; then
		while IFS='=' read -r k v; do
			case "$k" in
			LoadState) BH["$u/load"]=$v ;;
			ActiveState) BH["$u/active"]=$v ;;
			SubState) BH["$u/sub"]=$v ;;
			UnitFileState) BH["$u/enabled"]=$v ;;
			MainPID) BH["$u/pid"]=$v ;;
			NRestarts) BH["$u/restarts"]=$v ;;
			WorkingDirectory) wd=$v ;;
			FragmentPath) frag=$v ;;
			LimitNOFILE) BH["$u/limit_nofile"]=$v ;;
			ExecStart)
				[[ "$v" =~ argv\[\]=([^\;]*) ]] && argv=$(trim "${BASH_REMATCH[1]}")
				;;
			esac
		done < <(run_to 10 systemctl show "$u" --no-pager \
			-p LoadState -p ActiveState -p SubState -p UnitFileState -p MainPID \
			-p NRestarts -p WorkingDirectory -p FragmentPath -p LimitNOFILE -p ExecStart 2>/dev/null || true)
	fi
	# Fallback: parse the unit file text (no systemd, e.g. containers/chroots).
	if [[ -z "$argv" ]]; then
		for frag in "${frag:-}" "/etc/systemd/system/$u" "/lib/systemd/system/$u" "/usr/lib/systemd/system/$u"; do
			[[ -n "$frag" && -f "$frag" ]] || continue
			while IFS= read -r line; do
				line=$(trim "$line")
				case "$line" in
				ExecStart=*) argv=${line#ExecStart=} && argv=${argv#[-@+!:]} ;;
				WorkingDirectory=*) wd=${line#WorkingDirectory=} && wd=${wd#-} ;;
				esac
			done <"$frag"
			break
		done
	fi
	[[ "${BH[$u/pid]:-0}" == "0" ]] && BH["$u/pid"]=""
	BH["$u/fragment"]=${frag:-}
	BH["$u/argv"]=$argv
	BH["$u/workdir"]=${wd:-/}
	BH["$u/config"]=$(argv_config_path "$argv" "${wd:-/}")
	: "${BH[$u/active]:=unknown}"
	: "${BH[$u/enabled]:=unknown}"
	: "${BH[$u/restarts]:=0}"
}

bh_inspect_process_only() {
	local id=$1 pid=${BH[$1/pid]} argv cwd
	argv=$(mx_pid_cmdline "$pid" || true)
	cwd=$(readlink "/proc/$pid/cwd" 2>/dev/null || echo /)
	BH["$id/unit"]="(no unit)"
	BH["$id/active"]="running"
	BH["$id/enabled"]="n/a"
	BH["$id/restarts"]=0
	BH["$id/argv"]=$argv
	BH["$id/workdir"]=$cwd
	BH["$id/config"]=$(argv_config_path "$argv" "$cwd")
}

# bh_parse_config ID: reads the tunnel's TOML into BH[ID/cfg/<short key>]
# (display, masked secrets) and then normalizes the three layouts in use to
# canonical keys every module relies on:
#
#   Backhaul v0.7.x            [server]/[client] transport, remote_addr, ...
#   Backhaul_Premium (older)   [server]/[client] transport = "ipx", tun_name,
#                              dst_ip, mtu (+ optional [tun] mtu)
#   Backhaul_Premium (spoof)   [transport] type = "tun"
#                              [tun] encapsulation, name, local_addr,
#                                    remote_addr (INNER address), mtu
#                              [ipx] mode, profile, listen_ip, dst_ip,
#                                    interface (the UNDERLAY nic)
#
# Canonical: mode (server|client), cfg/transport (ipx|gre|wss|...),
# cfg/profile, cfg/tun_name, cfg/dst_ip, cfg/remote_addr (outer peer only),
# cfg/peer (what PMTU/latency probes target), cfg/mtu, cfg/underlay_if,
# cfg/tun_local, cfg/tun_remote. Inner tunnel addresses and the underlay NIC
# never leak into peer/interface keys.
bh_parse_config() {
	local id=$1 cfg=${BH[$1/config]:-} line k v short
	local -A _bhcfg=()
	BH["$id/mode"]="unknown"
	BH["$id/config_state"]="none"
	[[ -n "$cfg" ]] || return 0
	if [[ ! -r "$cfg" ]]; then
		BH["$id/config_state"]="missing"
		return 0
	fi
	BH["$id/config_state"]="ok"
	while IFS= read -r line; do
		[[ "$line" == *=* ]] || continue
		k=${line%%=*}
		v=${line#*=}
		[[ -n "${_bhcfg[$k]+x}" ]] || _bhcfg[$k]=$v
		short=${k##*.}
		case "$short" in
		token | *password* | *secret* | *key) v="(set, masked)" ;;
		esac
		[[ -n "${BH[$id/cfg/$short]+x}" ]] || BH["$id/cfg/$short"]=$v
	done < <(toml_flatten "$cfg")
	bh_normalize "$id" _bhcfg
	return 0
}

# bh_normalize ID ASSOC_NAME (section.key -> value of one config)
bh_normalize() {
	local id=$1 s v mode="" tr="" prof="" tn="" dst="" rem="" mtu="" und=""
	local -n _t=$2
	# mode: legacy [server]/[client] sections, else <section>.mode
	for s in server client; do
		for v in "${!_t[@]}"; do
			if [[ "$v" == "$s".* ]]; then
				mode=$s
				break 2
			fi
		done
	done
	if [[ -z "$mode" ]]; then
		for s in ipx gre icmp ip tun transport; do
			v=${_t[$s.mode]:-}
			[[ "${v,,}" =~ ^(server|client)$ ]] && mode=${v,,} && break
		done
	fi
	# transport: legacy <mode>.transport; spoof layout [transport] type = "tun"
	# + [tun] encapsulation (the packet format on the wire)
	tr=${_t[$mode.transport]:-${_t[server.transport]:-${_t[client.transport]:-}}}
	if [[ -z "$tr" ]]; then
		v=${_t[transport.type]:-}
		if [[ -n "${_t[tun.encapsulation]:-}" && (-z "$v" || "${v,,}" == tun) ]]; then
			tr=${_t[tun.encapsulation]}
		else
			tr=$v
		fi
	fi
	tr=${tr,,}
	prof=${_t[$tr.profile]:-}
	# TUN device name
	tn=${_t[tun.name]:-${_t[tun.tun_name]:-${_t[$mode.tun_name]:-${_t[server.tun_name]:-${_t[client.tun_name]:-}}}}}
	# outer peer: <transport>.dst_ip ([ipx] dst_ip), legacy <mode>.dst_ip,
	# legacy client remote_addr ("host:port"); never [tun] remote_addr
	dst=${_t[$tr.dst_ip]:-${_t[ipx.dst_ip]:-${_t[$mode.dst_ip]:-${_t[server.dst_ip]:-${_t[client.dst_ip]:-}}}}}
	rem=${_t[$mode.remote_addr]:-${_t[client.remote_addr]:-${_t[server.remote_addr]:-}}}
	mtu=${_t[tun.mtu]:-${_t[$mode.mtu]:-${_t[server.mtu]:-${_t[client.mtu]:-}}}}
	und=${_t[$tr.interface]:-${_t[ipx.interface]:-}}
	[[ -n "$mode" ]] && BH["$id/mode"]=$mode
	BH["$id/cfg/transport"]=$tr
	BH["$id/cfg/profile"]=${prof,,}
	BH["$id/cfg/tun_name"]=$tn
	BH["$id/cfg/dst_ip"]=$dst
	BH["$id/cfg/remote_addr"]=$rem
	BH["$id/cfg/mtu"]=$mtu
	BH["$id/cfg/underlay_if"]=$und
	BH["$id/cfg/listen_ip"]=${_t[$tr.listen_ip]:-${_t[$mode.listen_ip]:-}}
	BH["$id/cfg/tun_local"]=${_t[tun.local_addr]:-${_t[tun.tun_local]:-${_t[$mode.tun_local]:-}}}
	BH["$id/cfg/tun_remote"]=${_t[tun.remote_addr]:-${_t[tun.tun_remote]:-}}
	# the probe target: dst_ip, else the host part of a legacy remote_addr
	v=$dst
	if [[ -z "$v" && -n "$rem" ]]; then
		v=${rem%:*}
		v=${v#[}
		v=${v%]}
	fi
	BH["$id/cfg/peer"]=$v
	# keys whose generic short names would mislead (inner address, underlay)
	[[ -n "${_t[tun.remote_addr]:-}" && -z "$rem" ]] && unset "BH[$id/cfg/remote_addr]"
	[[ -n "$und" ]] && unset "BH[$id/cfg/interface]"
	return 0
}

# Interfaces that can carry a tunnel (never the underlay ethernet/bridge/lo)
# ss_proc_names < `ss -p` lines -> the owning process names, unquoted, each
# once, in order of appearance ("systemd-resolve dnsmasq"). One socket can
# list several owners: users:(("nginx",pid=1,fd=6),("nginx",pid=2,fd=6)).
ss_proc_names() {
	{ grep -oE '\("[^"]+",pid=' || true; } | sed -E 's/^\("//; s/",pid=$//' |
		awk '!seen[$0]++' | tr '\n' ' ' | sed 's/ $//'
}

bh_tunnel_kind() {
	case "$(iface_kind "$1")" in
	tun | none | gre | ipip | sit | ip6gre | ip6tnl) return 0 ;;
	*) return 1 ;;
	esac
}

# Associate interfaces: exact (TUN fdinfo of MainPID) > the config's TUN
# name > legacy name keys > unit-name hint. A name another tunnel's config
# claims is never taken by hint; underlay NICs are never taken at all.
bh_resolve_ifaces() {
	local id=$1 pid=${BH[$1/pid]:-} ifs="" i k v base o
	if [[ -n "$pid" && -d "/proc/$pid" ]]; then
		ifs=$(mx_pid_tun_ifaces "$pid" | tr '\n' ' ')
		[[ -n "$ifs" ]] && BH["$id/if_src"]=fd
	fi
	if [[ -z "$ifs" ]]; then
		for k in tun_name tunnel_name tun device dev iface interface interface_name tun_dev gre_name; do
			v=${BH[$id/cfg/$k]:-}
			[[ -n "$v" && "$v" != "${BH[$id/cfg/underlay_if]:-}" ]] || continue
			[[ " $ifs " == *" $v "* ]] && continue
			iface_exists "$v" && bh_tunnel_kind "$v" && ifs+="$v "
		done
	fi
	if [[ -z "$ifs" && -z "${BH[$id/cfg/tun_name]:-}" ]]; then
		base=${id%.service}
		base=${base#pid:}
		if iface_exists "$base" && bh_tunnel_kind "$base"; then
			for o in "${BH_IDS[@]}"; do
				[[ "$o" != "$id" && "${BH[$o/cfg/tun_name]:-}" == "$base" ]] && base=""
			done
			[[ -n "$base" ]] && ifs="$base "
		fi
	fi
	BH["$id/ifaces"]=$(trim "$ifs")
}

# --- 3x-ui / xray --------------------------------------------------------------
XUI_DB=/etc/x-ui/x-ui.db
XUI_HOME=/usr/local/x-ui
XRAY_CONFIG=""

# Emits key=value summary of an xray JSON config, via jq or python3.
xray_config_summary() {
	local cfg=$1
	if have jq; then
		jq -r '
			def proxyp: . as $p | ["vless","vmess","trojan","shadowsocks","socks","http","wireguard","hysteria","hysteria2"] | index($p) != null;
			def userin: [.inbounds[]? | select((.tag // "") != "api")];
			{
			  dns: (if .dns then "yes" else "no" end),
			  dns_servers: ([.dns.servers[]? | if type == "string" then . else (.address // "?") end] | join(",")),
			  freedom_strategy: (([.outbounds[]? | select(.protocol == "freedom")][0]) as $f
			      | if $f == null then "none" else ($f.settings.domainStrategy // "AsIs") end),
			  routing_strategy: (.routing.domainStrategy // "AsIs"),
			  loglevel: (.log.loglevel // "warning"),
			  access_log: (.log.access // ""),
			  inbounds: (userin | length),
			  inbound_protocols: (userin | map(.protocol) | unique | join(",")),
			  proxy_inbounds: (userin | map(select(.protocol | proxyp)) | length),
			  dokodemo_inbounds: (userin | map(select(.protocol == "dokodemo-door" or .protocol == "tunnel")) | length),
			  outbound_protocols: ([.outbounds[]?.protocol] | unique | join(",")),
			  proxy_outbounds: ([.outbounds[]? | select(.protocol | proxyp)] | length),
			  conn_idle: (.policy.levels["0"].connIdle // 300),
			  handshake: (.policy.levels["0"].handshake // 4),
			  stats: (if .stats then "yes" else "no" end)
			} | to_entries[] | "\(.key)=\(.value)"' "$cfg" 2>/dev/null
		return
	fi
	if have python3; then
		python3 -I - "$cfg" 2>/dev/null <<'PY'
import json, sys
PROXY = {"vless","vmess","trojan","shadowsocks","socks","http","wireguard","hysteria","hysteria2"}
try:
    c = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(1)
ins = [i for i in c.get("inbounds") or [] if i.get("tag") != "api"]
outs = c.get("outbounds") or []
fr = [o for o in outs if o.get("protocol") == "freedom"]
dns = c.get("dns")
lv = ((c.get("policy") or {}).get("levels") or {}).get("0") or {}
servers = []
for s in (dns or {}).get("servers") or []:
    servers.append(s if isinstance(s, str) else s.get("address", "?"))
out = {
    "dns": "yes" if dns else "no",
    "dns_servers": ",".join(servers),
    "freedom_strategy": "none" if not fr else ((fr[0].get("settings") or {}).get("domainStrategy") or "AsIs"),
    "routing_strategy": (c.get("routing") or {}).get("domainStrategy") or "AsIs",
    "loglevel": (c.get("log") or {}).get("loglevel") or "warning",
    "access_log": (c.get("log") or {}).get("access") or "",
    "inbounds": len(ins),
    "inbound_protocols": ",".join(sorted({i.get("protocol", "?") for i in ins})),
    "proxy_inbounds": sum(1 for i in ins if i.get("protocol") in PROXY),
    "dokodemo_inbounds": sum(1 for i in ins if i.get("protocol") in ("dokodemo-door", "tunnel")),
    "outbound_protocols": ",".join(sorted({o.get("protocol", "?") for o in outs})),
    "proxy_outbounds": sum(1 for o in outs if o.get("protocol") in PROXY),
    "conn_idle": lv.get("connIdle", 300),
    "handshake": lv.get("handshake", 4),
    "stats": "yes" if c.get("stats") is not None else "no",
}
for k, v in out.items():
    print(f"{k}={v}")
PY
		return
	fi
	return 1
}

# Read-only DB inspection: inbound counts + whether a custom xray template exists.
xui_db_summary() {
	local db=$1
	if have python3; then
		python3 -I - "$db" 2>/dev/null <<'PY'
import sqlite3, sys, urllib.parse
uri = "file:" + urllib.parse.quote(sys.argv[1]) + "?mode=ro"
try:
    con = sqlite3.connect(uri, uri=True, timeout=3)
    cur = con.cursor()
    tot, en = cur.execute("SELECT COUNT(*), COALESCE(SUM(enable),0) FROM inbounds").fetchone()
    print(f"db_inbounds={tot}")
    print(f"db_inbounds_enabled={en}")
    try:
        r = cur.execute("SELECT COUNT(*) FROM settings WHERE key='xrayTemplateConfig'").fetchone()
        print(f"db_custom_template={'yes' if r and r[0] else 'no'}")
    except Exception:
        pass
    try:
        r = cur.execute("SELECT COUNT(*) FROM client_traffics").fetchone()
        print(f"db_clients={r[0]}")
    except Exception:
        pass
    con.close()
except Exception as e:
    print(f"db_error={type(e).__name__}")
PY
	elif have sqlite3; then
		local r
		r=$(run_to 5 sqlite3 -readonly "$db" "SELECT COUNT(*)||'|'||COALESCE(SUM(enable),0) FROM inbounds;" 2>/dev/null || true)
		[[ -n "$r" ]] && printf 'db_inbounds=%s\ndb_inbounds_enabled=%s\n' "${r%%|*}" "${r##*|}"
	fi
	return 0
}

discover_xui() {
	local k v installed=no
	[[ -d "$XUI_HOME" || -f "$XUI_DB" ]] && installed=yes
	if has_systemd && run_to 5 systemctl cat x-ui.service >/dev/null 2>&1; then installed=yes; fi
	((${#XUI_PIDS[@]} + ${#XRAY_PIDS[@]} > 0)) && installed=yes
	m_set xui/installed "$installed"
	[[ "$installed" == yes ]] || return 0

	if has_systemd; then
		m_set xui/service_active "$(run_to 5 systemctl is-active x-ui 2>/dev/null || true)"
		m_set xui/service_enabled "$(run_to 5 systemctl is-enabled x-ui 2>/dev/null || true)"
		m_set xui/limit_nofile "$(run_to 5 systemctl show x-ui -p LimitNOFILE --value 2>/dev/null || true)"
	else
		# No systemd (container/chroot): judge by the panel process only.
		m_set xui/service_active "$( ((${#XUI_PIDS[@]})) && echo running || echo "unknown (no systemd)")"
		m_set xui/service_enabled "n/a"
		m_set xui/limit_nofile "n/a"
	fi

	# Prefer the runtime config generated by x-ui; otherwise the xray process -c arg.
	local c pid argv
	[[ -r "$XUI_HOME/bin/config.json" ]] && XRAY_CONFIG="$XUI_HOME/bin/config.json"
	if [[ -z "$XRAY_CONFIG" && ${#XRAY_PIDS[@]} -gt 0 ]]; then
		pid=${XRAY_PIDS[0]}
		argv=$(mx_pid_cmdline "$pid" || true)
		c=$(argv_config_path "$argv" "$(readlink "/proc/$pid/cwd" 2>/dev/null || echo /)" json)
		[[ -n "$c" && -r "$c" ]] && XRAY_CONFIG=$c
	fi
	m_set xui/config_path "${XRAY_CONFIG:-none}"
	if [[ -n "$XRAY_CONFIG" ]]; then
		while IFS='=' read -r k v; do
			[[ -n "$k" ]] && m_set "xray/$k" "$v"
		done < <(xray_config_summary "$XRAY_CONFIG" || true)
	fi
	if [[ -f "$XUI_DB" ]]; then
		m_set xui/db_path "$XUI_DB"
		m_set xui/db_bytes "$(stat -c %s "$XUI_DB" 2>/dev/null || echo 0)"
		while IFS='=' read -r k v; do
			[[ -n "$k" ]] && m_set "xui/$k" "$v"
		done < <(xui_db_summary "$XUI_DB")
	fi
	return 0
}

# ---------------------------------------------------------------------------
# SECTION 1: Hardware, virtualisation, CPU, memory, disk
# ---------------------------------------------------------------------------
section_hardware() {
	rpt_section 1 "Hardware & Virtualization"
	local kernel arch virt="unknown" container="" cpus quota la1 la5 la15 _
	kernel=$(uname -r)
	arch=$(uname -m)
	if have systemd-detect-virt; then
		virt=$(systemd-detect-virt 2>/dev/null || true)
		container=$(systemd-detect-virt -c 2>/dev/null || true)
		[[ "$container" == "none" ]] && container=""
	fi
	if [[ -z "$virt" || "$virt" == "unknown" ]]; then
		if [[ -e /proc/user_beancounters ]]; then virt="openvz"
		elif grep -qa 'container=lxc' /proc/1/environ 2>/dev/null; then virt="lxc"
		elif grep -q '^flags.* hypervisor' /proc/cpuinfo 2>/dev/null; then virt="vm (unknown hypervisor)"
		else virt="none"
		fi
	fi
	cpus=$(mx_cpu_count)
	quota=$(mx_cpu_quota)
	EFFECTIVE_CPUS=$cpus
	if [[ -n "$quota" ]] && fcmp "$quota" "<" "$cpus"; then EFFECTIVE_CPUS=$quota; fi
	local model
	model=$(awk -F': ' '/^model name/ {print $2; exit}' /proc/cpuinfo 2>/dev/null || true)

	m_set system/hostname "$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname)"
	m_set system/distro "$QZOP_OS_PRETTY"
	m_set system/kernel "$kernel"
	m_set system/arch "$arch"
	m_set system/virtualization "$virt"
	m_set system/container "${container:-none}"
	m_set cpu/model "${model:-unknown}"
	m_set cpu/vcpus "$cpus"
	m_set cpu/cgroup_quota "${quota:-none}"
	m_set cpu/effective "$EFFECTIVE_CPUS"
	m_set system/uptime_s "$(fround "$(mx_uptime)")"

	rpt_kv "Distro" "$QZOP_OS_PRETTY" "$(os_is_supported && echo OK || echo WARN)"
	rpt_kv "Kernel" "$kernel ($arch)"
	rpt_kv "Virtualization" "$virt${container:+ (container: $container)}" \
		"$([[ "$virt" =~ ^(lxc|openvz|lxc-libvirt)$ || -n "$container" ]] && echo WARN || echo INFO)"
	[[ "$virt" =~ ^(lxc|openvz)$ || -n "$container" ]] &&
		rpt_note "Container: most kernel/sysctl knobs belong to the host; later phases will skip them."
	rpt_kv "CPU model" "${model:-unknown}"
	rpt_kv "vCPU" "$cpus${quota:+ (cgroup quota: $quota)}"

	# --- Load ------------------------------------------------------------
	read -r la1 la5 la15 _ </proc/loadavg
	local r1 r5 r15 st="OK"
	r1=$(fcalc 2 "$la1" / "$EFFECTIVE_CPUS")
	r5=$(fcalc 2 "$la5" / "$EFFECTIVE_CPUS")
	r15=$(fcalc 2 "$la15" / "$EFFECTIVE_CPUS")
	m_set cpu/load1 "$la1"
	m_set cpu/load5 "$la5"
	m_set cpu/load15 "$la15"
	m_set cpu/load_ratio1 "$r1"
	m_set cpu/load_ratio5 "$r5"
	m_set cpu/load_ratio15 "$r15"
	if fcmp "$r5" ">" 2.0; then
		st=CRIT
		finding compute 12 CRIT "CPU oversubscribed: load5/core = $r5 (load $la5 on $EFFECTIVE_CPUS vCPU)" \
			"Reduce tunnel/process count or upgrade vCPU; check idle-burning tunnels in section 6" "audit"
	elif fcmp "$r5" ">" 1.0; then
		st=WARN
		finding compute 6 WARN "CPU saturated: load5/core = $r5 (load $la5 on $EFFECTIVE_CPUS vCPU)" \
			"Run queue exceeds cores: latency for every tunnel rises; consolidate tunnels or add vCPU" "audit"
	fi
	rpt_kv "Load avg (1/5/15)" "$la1 $la5 $la15  $QZ_ARROW per-core $r1 $r5 $r15" "$st"

	# --- CPU window breakdown ----------------------------------------------
	m_set cpu/user_pct "$W_CPU_US"
	m_set cpu/system_pct "$W_CPU_SY"
	m_set cpu/iowait_pct "$W_CPU_WA"
	m_set cpu/irq_pct "$W_CPU_HI"
	m_set cpu/softirq_pct "$W_CPU_SI"
	m_set cpu/steal_pct "$W_CPU_ST"
	m_set cpu/idle_pct "$W_CPU_ID"
	st=OK
	if fcmp "$W_CPU_ST" ">" 15; then
		st=CRIT
		finding compute 10 CRIT "CPU steal ${W_CPU_ST}%: hypervisor is starving this VM" \
			"Noisy-neighbour/oversold host: no sysctl fixes this; move to a better plan/provider" "provider"
	elif fcmp "$W_CPU_ST" ">" 5; then
		st=WARN
		finding compute 5 WARN "CPU steal ${W_CPU_ST}% (>5%)" \
			"Host contention adds jitter to every tunnel; monitor with qzop --status, consider migration" "provider"
	elif fcmp "$W_CPU_ST" ">" 2; then
		st=INFO
		finding compute 2 INFO "CPU steal ${W_CPU_ST}% (>2%)" "Keep watching steal during peak hours" "audit"
	fi
	rpt_kv "CPU (${W_ELAPSED}s window)" "us ${W_CPU_US}%  sy ${W_CPU_SY}%  wa ${W_CPU_WA}%  si ${W_CPU_SI}%  st ${W_CPU_ST}%  id ${W_CPU_ID}%" "$st"
	if fcmp "$W_CPU_WA" ">" 20; then
		finding compute 4 WARN "High iowait ${W_CPU_WA}%" "Check disk-heavy logging (xray access log, journald) - qzop --tune-disk" "4"
	elif fcmp "$W_CPU_WA" ">" 10; then
		finding compute 2 INFO "Elevated iowait ${W_CPU_WA}%" "Check log volume - qzop --tune-disk" "4"
	fi
	if fcmp "$W_CPU_SY" ">" 40; then
		rpt_note "High sy% usually means packet copying / syscalls (TUN tunnels, many small writes)."
	fi

	# --- ksoftirqd saturation ------------------------------------------------
	local pid maxk=0 maxk_name="" c
	for pid in "${KSOFT_PIDS[@]}"; do
		c=${W_PID_CPU[$pid]:-0}
		if fcmp "$c" ">" "$maxk"; then
			maxk=$c
			maxk_name=${PROC_NAME[$pid]:-}
		fi
	done
	m_set cpu/ksoftirqd_max_pct "$maxk"
	st=OK
	if fcmp "$maxk" ">" 80; then
		st=CRIT
		finding compute 6 CRIT "ksoftirqd saturated: $maxk_name at ${maxk}% of a core" \
			"Packet processing is CPU-bound on one core: enable RPS/RFS and check NIC queues - Phase 2" "2"
	elif fcmp "$maxk" ">" 40; then
		st=WARN
		finding compute 3 WARN "ksoftirqd busy: $maxk_name at ${maxk}% of a core" \
			"Softirq backlog spilling to ksoftirqd: consider RPS/RFS - Phase 2" "2"
	fi
	rpt_kv "ksoftirqd (max thread)" "${maxk}%${maxk_name:+ ($maxk_name)}" "$st"
	st=OK
	if ((cpus > 1)) && fcmp "$W_NETRX_MAXSHARE" ">" 80 && ((W_NETRX_TOTAL > 2000)); then
		st=WARN
		finding compute 3 WARN "NET_RX softirq imbalance: ${W_NETRX_MAXSHARE}% on $W_NETRX_MAXCPU" \
			"Single-queue NIC funnels all packets to one core: RPS/RFS spreading - Phase 2" "2"
	fi
	m_set cpu/netrx_softirqs_window "$W_NETRX_TOTAL"
	m_set cpu/netrx_max_share_pct "$W_NETRX_MAXSHARE"
	rpt_kv "NET_RX distribution" "$W_NETRX_TOTAL softirqs, busiest $W_NETRX_MAXCPU = ${W_NETRX_MAXSHARE}%" "$st"

	section_memory
	section_disk
}

section_memory() {
	local k v total=0 avail=0 stotal=0 sfree=0 oom=0 swappiness
	while read -r k v _; do
		case "$k" in
		MemTotal:) total=$v ;;
		MemAvailable:) avail=$v ;;
		SwapTotal:) stotal=$v ;;
		SwapFree:) sfree=$v ;;
		esac
	done </proc/meminfo
	local used=$((total - avail)) sused=$((stotal - sfree)) apct spct st=OK
	apct=$(fpct "$avail" "$total")
	spct=$(fpct "$sused" "$stotal")
	oom=$(awk '$1 == "oom_kill" {print $2}' /proc/vmstat 2>/dev/null || true)
	swappiness=$(sysctl_get vm.swappiness || echo "?")

	m_set mem/total_kb "$total"
	m_set mem/used_kb "$used"
	m_set mem/available_kb "$avail"
	m_set mem/available_pct "$apct"
	m_set mem/swap_total_kb "$stotal"
	m_set mem/swap_used_kb "$sused"
	m_set mem/swap_used_pct "$spct"
	m_set mem/swappiness "$swappiness"
	m_set mem/oom_kills "${oom:-unknown}"

	if fcmp "$apct" "<" 10; then
		st=CRIT
		finding compute 10 CRIT "Memory nearly exhausted: only ${apct}% available" \
			"Find RSS hogs in section 6 (xray/backhaul); add RAM or swap - Phase 5" "5"
	elif fcmp "$apct" "<" 20; then
		st=WARN
		finding compute 5 WARN "Low available memory: ${apct}%" "Review per-process RSS; plan swap/zram - Phase 5" "5"
	fi
	rpt_kv "RAM" "total $(human_bytes $((total * 1024))), used $(human_bytes $((used * 1024))), available $(human_bytes $((avail * 1024))) (${apct}%)" "$st"

	st=OK
	if ((stotal == 0)); then
		if ((total < 2 * 1024 * 1024)); then
			st=WARN
			finding compute 2 WARN "No swap on a <2 GiB host" "A small swapfile/zram prevents OOM-kills of tunnels during spikes - qzop --tune-disk" "4"
		else
			st=INFO
		fi
		rpt_kv "Swap" "none (swappiness $swappiness)" "$st"
	else
		if fcmp "$spct" ">" 50; then
			st=WARN
			finding compute 3 WARN "Swap ${spct}% used" "Active swapping adds latency; check memory pressure - Phase 5" "5"
		fi
		rpt_kv "Swap" "total $(human_bytes $((stotal * 1024))), used $(human_bytes $((sused * 1024))) (${spct}%), swappiness $swappiness" "$st"
	fi
	st=OK
	if is_uint "${oom:-}" && ((oom > 0)); then
		st=WARN
		finding compute 4 WARN "$oom OOM-kill(s) since boot" "Check 'journalctl -k | grep -i oom' for which tunnel died" "audit"
	fi
	rpt_kv "OOM kills since boot" "${oom:-unknown}" "$st"
}

section_disk() {
	rpt_sub "Disk"
	local line pct=0 size=0 avail=0 ipct=0 st=OK
	line=$(df -P -B1 / 2>/dev/null | awk 'NR==2 {print $2, $4, $5}' || true)
	read -r size avail pct <<<"$line"
	pct=${pct%\%}
	is_uint "$pct" || pct=0
	line=$(df -P -i / 2>/dev/null | awk 'NR==2 {print $5}' || true)
	ipct=${line%\%}
	is_uint "$ipct" || ipct=0
	m_set disk/root_size_bytes "${size:-0}"
	m_set disk/root_avail_bytes "${avail:-0}"
	m_set disk/root_used_pct "$pct"
	m_set disk/root_inode_pct "$ipct"
	if ((pct >= 90)); then
		st=CRIT
		finding disk 10 CRIT "Root filesystem ${pct}% full" "Free space now: journald vacuum / log cleanup - qzop --tune-disk" "4"
	elif ((pct >= 80)); then
		st=WARN
		finding disk 5 WARN "Root filesystem ${pct}% full" "Cap journald and rotate logs - qzop --tune-disk" "4"
	fi
	rpt_kv "/ usage" "${pct}% of $(human_bytes "${size:-0}") ($(human_bytes "${avail:-0}") free)" "$st"
	st=OK
	if ((ipct >= 90)); then
		st=CRIT
		finding disk 6 CRIT "Inodes ${ipct}% used on /" "Many tiny files (logs/sessions): clean up - Phase 5" "5"
	elif ((ipct >= 80)); then
		st=WARN
		finding disk 3 WARN "Inodes ${ipct}% used on /" "Investigate small-file growth - Phase 5" "5"
	fi
	rpt_kv "/ inodes" "${ipct}%" "$st"

	# journald
	local jbytes=0 jraw=""
	if have journalctl; then
		jraw=$(run_to 10 journalctl --disk-usage 2>/dev/null | grep -oE '[0-9.]+[BKMGT]' | head -n1 || true)
		[[ -n "$jraw" ]] && jbytes=$(size_to_bytes "$jraw")
	fi
	if [[ -z "$jraw" && -d /var/log/journal ]]; then
		jbytes=$(du -sb /var/log/journal 2>/dev/null | awk '{print $1}' || echo 0)
	fi
	jbytes=${jbytes:-0}
	m_set disk/journald_bytes "$jbytes"
	local jmax=""
	jmax=$(grep -hE '^[[:space:]]*SystemMaxUse=' /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf 2>/dev/null | tail -n1 | cut -d= -f2 || true)
	m_set disk/journald_system_max_use "${jmax:-default}"
	st=OK
	if ((jbytes > 1073741824)) || { ((size > 0)) && ((jbytes * 10 > size)); }; then
		st=WARN
		finding disk 3 WARN "journald uses $(human_bytes "$jbytes")" "Set SystemMaxUse (e.g. 200M) - qzop --tune-disk" "4"
	fi
	rpt_kv "journald" "$(human_bytes "$jbytes") (SystemMaxUse=${jmax:-default})" "$st"

	# /var/log top consumers
	local total_log=0 entry b p shown=""
	total_log=$(run_to 15 du -sxb /var/log 2>/dev/null | awk '{print $1}' || true)
	total_log=${total_log:-0}
	m_set disk/var_log_bytes "$total_log"
	st=OK
	if ((total_log > 2147483648)); then
		st=WARN
		finding disk 2 WARN "/var/log holds $(human_bytes "$total_log")" "Tighten logrotate for xray/backhaul logs - qzop --tune-disk" "4"
	fi
	rpt_kv "/var/log total" "$(human_bytes "$total_log")" "$st"
	local i=0
	while read -r b p; do
		[[ -n "$p" ]] || continue
		i=$((i + 1))
		m_set "disk/var_log_top/$i/path" "$p"
		m_set "disk/var_log_top/$i/bytes" "$b"
		printf -v entry '%10s  %s' "$(human_bytes "$b")" "$p"
		shown+="$entry"$'\n'
	done < <(run_to 15 du -xsb /var/log/* 2>/dev/null | sort -rn | head -n 5 || true)
	if [[ -n "$shown" ]] && _text; then
		while IFS= read -r entry; do [[ -n "$entry" ]] && rpt_line "$entry"; done <<<"$shown"
	fi
	return 0
}

# ---------------------------------------------------------------------------
# SECTION 2: Role heuristic (Iran relay vs Kharej exit)
# ---------------------------------------------------------------------------
section_role() {
	rpt_section 2 "Role Heuristic (Iran relay vs. Kharej exit)"
	local iran=0 kharej=0 id
	local -a signals=()
	sig() { # side points text
		if [[ "$1" == iran ]]; then iran=$((iran + $2)); else kharej=$((kharej + $2)); fi
		signals+=("$(printf '%-7s +%d  %s' "$1" "$2" "$3")")
	}

	local srv=0 cli=0
	for id in "${BH_IDS[@]}"; do
		case "${BH[$id/mode]:-}" in
		server) srv=$((srv + 1)) ;;
		client) cli=$((cli + 1)) ;;
		esac
	done
	((srv > 0)) && sig iran 4 "backhaul in SERVER mode x$srv (accepts the reverse tunnel, exposes user ports)"
	((cli > 0)) && sig kharej 4 "backhaul in CLIENT mode x$cli (dials out to the relay)"

	if [[ "$(m_get xui/installed)" == yes ]]; then
		sig kharej 2 "3x-ui / xray panel installed"
		local pin pout dk
		pin=$(m_get xray/proxy_inbounds)
		pout=$(m_get xray/proxy_outbounds)
		dk=$(m_get xray/dokodemo_inbounds)
		is_uint "$pin" && ((pin > 0)) && [[ "${pout:-0}" == "0" ]] && sig kharej 2 "xray terminates proxy inbounds and exits via freedom"
		is_uint "$pout" && ((pout > 0)) && sig iran 3 "xray chains to $pout remote proxy outbound(s) (relay pattern)"
		is_uint "$dk" && ((dk > 0)) && sig iran 2 "xray has $dk dokodemo-door/tunnel forwarding inbound(s)"
	fi

	# Kernel-level forwarding (read-only rule listing)
	local dnat=0 rules=""
	if have nft; then
		rules=$(run_to 10 nft list ruleset 2>/dev/null || true)
		dnat=$(grep -cE '\bdnat\b' <<<"$rules" || true)
	elif [[ -s /proc/net/ip_tables_names ]] && have iptables-save; then
		rules=$(run_to 10 iptables-save -t nat 2>/dev/null || true)
		dnat=$(grep -c -- '-j DNAT' <<<"$rules" || true)
	fi
	dnat=${dnat:-0}
	m_set role/dnat_rules "$dnat"
	((dnat > 0)) && sig iran 3 "$dnat DNAT/port-forward rule(s) in netfilter"
	local fwd
	fwd=$(sysctl_get net.ipv4.ip_forward || echo 0)
	m_set role/ip_forward "$fwd"
	[[ "$fwd" == 1 ]] && sig iran 1 "net.ipv4.ip_forward=1"

	local pid name
	for pid in "${RELAY_PIDS[@]}"; do
		name=${PROC_NAME[$pid]:-}
		if [[ "$name" == rtun* ]]; then
			if [[ "$(mx_pid_cmdline "$pid" || true)" == *server* ]]; then
				sig iran 2 "rtun server process (pid $pid)"
			else
				sig kharej 1 "rtun client process (pid $pid)"
			fi
		else
			sig iran 2 "port-relay tool '$name' running (pid $pid)"
		fi
	done

	local tz=""
	tz=$(read_first_line /etc/timezone 2>/dev/null || readlink /etc/localtime 2>/dev/null || true)
	[[ "$tz" == *Tehran* ]] && sig iran 1 "system timezone is Asia/Tehran"

	local total=$((iran + kharej)) role="unknown" conf="none" share=0 max
	max=$((iran > kharej ? iran : kharej))
	if ((total > 0)); then
		share=$((max * 100 / total))
		if ((share < 60)); then
			role="mixed / chained"
		elif ((iran > kharej)); then
			role="iran-relay"
		else
			role="kharej-exit"
		fi
		if ((share >= 80 && max >= 4)); then conf="high"
		elif ((share >= 65 && max >= 3)); then conf="medium"
		else conf="low"
		fi
	fi
	m_set role/heuristic "$role"
	# Explicit operator override (--role / QZOP_ROLE): edge cases such as an
	# Iran relay that also runs x-ui must not be mis-tuned by the heuristic.
	case "${QZOP_ROLE:-}" in
	iran) role="iran-relay" conf="override" ;;
	kharej) role="kharej-exit" conf="override" ;;
	"") : ;;
	*) log_warn "ignoring invalid QZOP_ROLE='${QZOP_ROLE}' (expected iran|kharej)" ;;
	esac
	m_set role/detected "$role"
	m_set role/confidence "$conf"
	m_set role/score_iran "$iran"
	m_set role/score_kharej "$kharej"
	m_set role/share_pct "$share"
	rpt_kv "Detected role" "${C_BOLD}${role}${C_RESET}  (confidence: $conf, iran=$iran / kharej=$kharej)"
	local s i=0
	for s in "${signals[@]}"; do
		i=$((i + 1))
		m_set "role/signals/$i" "$s"
		rpt_line "$s"
	done
	((${#signals[@]})) || rpt_note "No role signals found (no backhaul/xray/forwarding detected)."
	unset -f sig
}

# ---------------------------------------------------------------------------
# SECTION 3: Kernel & socket baseline
# ---------------------------------------------------------------------------
section_kernel() {
	rpt_section 3 "Kernel & Socket Baseline"
	local cc avail_cc qdisc ssai twr fin mtup rmax wmax rmem wmem st
	cc=$(sysctl_get net.ipv4.tcp_congestion_control || echo "?")
	avail_cc=$(sysctl_get net.ipv4.tcp_available_congestion_control || echo "?")
	qdisc=$(sysctl_get net.core.default_qdisc || echo "?")
	ssai=$(sysctl_get net.ipv4.tcp_slow_start_after_idle || echo "?")
	twr=$(sysctl_get net.ipv4.tcp_tw_reuse || echo "?")
	fin=$(sysctl_get net.ipv4.tcp_fin_timeout || echo "?")
	mtup=$(sysctl_get net.ipv4.tcp_mtu_probing || echo "?")
	rmax=$(sysctl_get net.core.rmem_max || echo 0)
	wmax=$(sysctl_get net.core.wmem_max || echo 0)
	rmem=$(sysctl_get net.ipv4.tcp_rmem || echo "?")
	wmem=$(sysctl_get net.ipv4.tcp_wmem || echo "?")
	local bbr_avail=no
	if [[ " $avail_cc " == *" bbr "* ]] || compgen -G "/lib/modules/$(uname -r)/kernel/net/ipv4/tcp_bbr.ko*" >/dev/null; then
		bbr_avail=yes
	fi

	m_set kernel/tcp_congestion_control "$cc"
	m_set kernel/tcp_available_congestion_control "$avail_cc"
	m_set kernel/bbr_available "$bbr_avail"
	m_set kernel/default_qdisc "$qdisc"
	m_set kernel/tcp_slow_start_after_idle "$ssai"
	m_set kernel/tcp_tw_reuse "$twr"
	m_set kernel/tcp_fin_timeout "$fin"
	m_set kernel/tcp_mtu_probing "$mtup"
	m_set kernel/rmem_max "$rmax"
	m_set kernel/wmem_max "$wmax"
	m_set kernel/tcp_rmem "$rmem"
	m_set kernel/tcp_wmem "$wmem"
	m_set kernel/somaxconn "$(sysctl_get net.core.somaxconn || echo '?')"
	m_set kernel/tcp_max_syn_backlog "$(sysctl_get net.ipv4.tcp_max_syn_backlog || echo '?')"
	m_set kernel/netdev_max_backlog "$(sysctl_get net.core.netdev_max_backlog || echo '?')"
	m_set kernel/ip_local_port_range "$(sysctl_get net.ipv4.ip_local_port_range || echo '?')"

	st=OK
	if [[ "$cc" != bbr* ]]; then
		if [[ "$bbr_avail" == yes ]]; then
			st=WARN
			finding kernel 4 WARN "Congestion control is '$cc' (BBR available)" \
				"BBR handles lossy Iran<->Kharej paths far better than cubic - Phase 2" "2"
		else
			st=INFO
		fi
	fi
	rpt_kv "tcp_congestion_control" "$cc (available: $avail_cc)" "$st"
	st=OK
	if [[ "$qdisc" == pfifo_fast ]]; then
		st=WARN
		finding kernel 2 WARN "default_qdisc is pfifo_fast" "Use fq (pacing for BBR) or fq_codel - Phase 2" "2"
	fi
	rpt_kv "default_qdisc" "$qdisc" "$st"
	st=OK
	if [[ "$ssai" == 1 ]]; then
		st=WARN
		finding kernel 2 WARN "tcp_slow_start_after_idle=1" \
			"Long-lived tunnel sockets collapse cwnd after every idle gap; set 0 - Phase 2" "2"
	fi
	rpt_kv "tcp_slow_start_after_idle" "$ssai" "$st"
	rpt_kv "tcp_tw_reuse" "$twr"
	rpt_kv "tcp_fin_timeout" "$fin"
	st=OK
	if [[ "$mtup" == 0 ]] && ((${#BH_IDS[@]} > 0 || ${#TUN_IFACES[@]} > 0)); then
		st=WARN
		finding kernel 2 WARN "tcp_mtu_probing=0 on a tunnel host" \
			"Enable PLPMTUD (1) to survive ICMP-filtered paths (PMTU black holes) - Phase 2" "2"
	fi
	rpt_kv "tcp_mtu_probing" "$mtup" "$st"
	rpt_kv "rmem_max / wmem_max" "$(human_bytes "$rmax") / $(human_bytes "$wmax")"
	rpt_kv "tcp_rmem" "$rmem"
	rpt_kv "tcp_wmem" "$wmem"
	rpt_kv "somaxconn / syn_backlog" "$(m_get kernel/somaxconn) / $(m_get kernel/tcp_max_syn_backlog)"
	m_set kernel/softnet_drop_window "$W_SOFTNET_DROP"
	m_set kernel/softnet_squeeze_window "$W_SOFTNET_SQUEEZE"
	st=OK
	if ((W_SOFTNET_DROP > 0)); then
		st=WARN
		finding kernel 3 WARN "Per-CPU backlog dropped $W_SOFTNET_DROP packet(s) in ${W_ELAPSED}s" \
			"netdev_max_backlog too small for the packet rate - Phase 2" "2"
	fi
	rpt_kv "netdev_max_backlog" "$(m_get kernel/netdev_max_backlog)  (window: backlog drops $W_SOFTNET_DROP, budget squeezes $W_SOFTNET_SQUEEZE)" "$st"

	section_rtt_bdp "$rmem"
	section_conntrack
	section_sockets
	section_fds
}

# RTT distribution of live sockets -> evidence for buffer sizing (BDP).
section_rtt_bdp() {
	local rmem=$1 stats p50 p90 n rmem_max_v
	have ss || return 0
	# a sample of 5000 sockets, taken by awk reading to the end: `head` would
	# close the pipe early and SIGPIPE ss/grep on a busy relay (pipefail)
	stats=$(run_to 15 ss -tniH state established 2>/dev/null | grep -oE '\brtt:[0-9.]+' | cut -d: -f2 | awk 'NR <= 5000' | sort -n |
		awk '{ a[NR] = $1 } END { if (NR == 0) { print "0 0 0"; exit }
			i50 = int(NR * 0.5); if (i50 < 1) i50 = 1
			i90 = int(NR * 0.9); if (i90 < 1) i90 = 1
			print NR, a[i50], a[i90] }' || echo "0 0 0")
	read -r n p50 p90 <<<"$stats"
	m_set kernel/rtt_samples "${n:-0}"
	[[ "${n:-0}" != 0 ]] || return 0
	m_set kernel/rtt_p50_ms "$p50"
	m_set kernel/rtt_p90_ms "$p90"
	# BDP at 100 Mbit/s for the p90 RTT: bytes = 12.5e6 B/s * rtt(s)
	local bdp100
	bdp100=$(fcalc 0 12500 "*" "$p90")
	m_set kernel/bdp_100mbit_p90_bytes "$bdp100"
	rmem_max_v=$(awk '{print $3}' <<<"$rmem")
	local st=OK
	if is_uint "$rmem_max_v" && fcmp "$rmem_max_v" "<" "$bdp100"; then
		st=WARN
		finding kernel 2 WARN "tcp_rmem max $(human_bytes "$rmem_max_v") < BDP $(human_bytes "$bdp100") (100 Mbit/s @ p90 RTT ${p90}ms)" \
			"Single flows are window-limited on long paths; size buffers from measured RTT - Phase 2" "2"
	fi
	rpt_kv "Socket RTT (n=$n)" "p50 ${p50} ms, p90 ${p90} ms  $QZ_ARROW BDP@100Mbit $(human_bytes "$bdp100")" "$st"
}

section_conntrack() {
	local cnt mx pct st=OK
	cnt=$(read_first_line /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || true)
	mx=$(read_first_line /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || true)
	if [[ -z "$cnt" || -z "$mx" ]]; then
		m_set kernel/conntrack "not-loaded"
		rpt_kv "nf_conntrack" "module not loaded (no stateful NAT/firewall)" INFO
		return 0
	fi
	pct=$(fpct "$cnt" "$mx")
	m_set kernel/conntrack_count "$cnt"
	m_set kernel/conntrack_max "$mx"
	m_set kernel/conntrack_pct "$pct"
	if fcmp "$pct" ">" 90; then
		st=CRIT
		finding kernel 6 CRIT "conntrack table ${pct}% full ($cnt/$mx)" "New flows will be dropped: raise nf_conntrack_max/hashsize - Phase 2" "2"
	elif fcmp "$pct" ">" 70; then
		st=WARN
		finding kernel 3 WARN "conntrack table ${pct}% full ($cnt/$mx)" "Raise nf_conntrack_max before peak hours - Phase 2" "2"
	fi
	rpt_kv "nf_conntrack" "$cnt / $mx (${pct}%)" "$st"

	# Since-boot drops (hex columns per CPU in /proc/net/stat/nf_conntrack)
	local f=/proc/net/stat/nf_conntrack hdr line drop=0 ifail=0 edrop=0 i
	if [[ -r "$f" ]]; then
		local -a h vals
		{
			IFS= read -r hdr
			read -r -a h <<<"$hdr"
			while IFS= read -r line; do
				read -r -a vals <<<"$line"
				for i in "${!h[@]}"; do
					case "${h[$i]}" in
					drop) drop=$((drop + 16#${vals[$i]:-0})) ;;
					insert_failed) ifail=$((ifail + 16#${vals[$i]:-0})) ;;
					early_drop) edrop=$((edrop + 16#${vals[$i]:-0})) ;;
					esac
				done
			done
		} 2>/dev/null <"$f" || true
		m_set kernel/conntrack_drop "$drop"
		m_set kernel/conntrack_insert_failed "$ifail"
		m_set kernel/conntrack_early_drop "$edrop"
		st=OK
		if ((drop + edrop > 0)); then
			st=WARN
			finding kernel 2 WARN "conntrack dropped $((drop + edrop)) flow(s) since boot" "Table overflowed at some point - Phase 2" "2"
		fi
		rpt_kv "conntrack drops (boot)" "drop $drop, early_drop $edrop, insert_failed $ifail" "$st"
	fi
	return 0
}

section_sockets() {
	local estab="?" closed="?" orphan="?" tw="?" line st=OK
	if have ss; then
		line=$(ss -s 2>/dev/null | grep -E '^TCP:' | head -n1 || true)
		[[ "$line" =~ estab[[:space:]]+([0-9]+) ]] && estab=${BASH_REMATCH[1]}
		[[ "$line" =~ closed[[:space:]]+([0-9]+) ]] && closed=${BASH_REMATCH[1]}
		[[ "$line" =~ orphaned[[:space:]]+([0-9]+) ]] && orphan=${BASH_REMATCH[1]}
		[[ "$line" =~ timewait[[:space:]]+([0-9]+) ]] && tw=${BASH_REMATCH[1]}
	fi
	# sockstat: authoritative orphan/tw counts + TCP memory in pages
	local sk_inuse=0 sk_orphan=0 sk_tw=0 sk_mem=0
	line=$(grep -E '^TCP:' /proc/net/sockstat 2>/dev/null || true)
	[[ "$line" =~ inuse[[:space:]]+([0-9]+) ]] && sk_inuse=${BASH_REMATCH[1]}
	[[ "$line" =~ orphan[[:space:]]+([0-9]+) ]] && sk_orphan=${BASH_REMATCH[1]}
	[[ "$line" =~ tw[[:space:]]+([0-9]+) ]] && sk_tw=${BASH_REMATCH[1]}
	[[ "$line" =~ mem[[:space:]]+([0-9]+) ]] && sk_mem=${BASH_REMATCH[1]}
	[[ "$orphan" == "?" ]] && orphan=$sk_orphan
	[[ "$tw" == "?" ]] && tw=$sk_tw
	m_set sockets/tcp_estab "$estab"
	m_set sockets/tcp_closed "$closed"
	m_set sockets/tcp_orphaned "$orphan"
	m_set sockets/tcp_timewait "$tw"
	m_set sockets/tcp_inuse "$sk_inuse"
	m_set sockets/tcp_mem_pages "$sk_mem"
	rpt_kv "ss -s (TCP)" "ESTAB $estab, TIME_WAIT $tw, ORPHANED $orphan, closed $closed"

	local twmax omax tcpmem pressure
	twmax=$(sysctl_get net.ipv4.tcp_max_tw_buckets || echo 0)
	omax=$(sysctl_get net.ipv4.tcp_max_orphans || echo 0)
	tcpmem=$(sysctl_get net.ipv4.tcp_mem || echo "0 0 0")
	pressure=$(awk '{print $2}' <<<"$tcpmem")
	if is_uint "$tw" && is_uint "$twmax" && ((twmax > 0)) && ((tw * 100 / twmax > 80)); then
		st=WARN
		finding kernel 2 WARN "TIME_WAIT $tw is >80% of tcp_max_tw_buckets ($twmax)" "Short-lived connection churn: tune tw buckets/port range - Phase 2" "2"
	fi
	if is_uint "$orphan" && is_uint "$omax" && ((omax > 0)) && ((orphan * 100 / omax > 50)); then
		st=WARN
		finding kernel 2 WARN "Orphaned sockets $orphan >50% of tcp_max_orphans ($omax)" "Kernel will start resetting connections - Phase 2" "2"
	fi
	rpt_kv "tw / orphan limits" "tcp_max_tw_buckets $twmax, tcp_max_orphans $omax" "$st"
	# TCPAbortOnMemory counts two unrelated things; only the kernel log says
	# which one it was
	if declare -F _kz_abort_log >/dev/null; then
		local ab_orphan ab_mem
		read -r ab_orphan ab_mem <<<"$(_kz_abort_log)" || true
		m_set sockets/abort_orphans_log "${ab_orphan:-0}"
		m_set sockets/abort_tcp_mem_log "${ab_mem:-0}"
		st=OK
		((${ab_orphan:-0} + ${ab_mem:-0} > 0)) && st=INFO
		rpt_kv "TCP aborts in kernel log" "too many orphaned sockets x${ab_orphan:-0} (limit $omax), tcp_mem exhausted x${ab_mem:-0} (this boot; rate-limited lines)" "$st"
	fi
	st=OK
	if is_uint "$pressure" && ((pressure > 0 && sk_mem > pressure)); then
		st=CRIT
		finding kernel 4 CRIT "TCP memory pressure: $sk_mem pages > tcp_mem pressure $pressure" "Kernel is shrinking socket buffers: raise tcp_mem - Phase 2" "2"
	fi
	m_set sockets/tcp_mem_limits "$tcpmem"
	rpt_kv "TCP memory" "$sk_mem pages (tcp_mem: $tcpmem)" "$st"

	# Accept-queue overflows & retransmissions (window = now, boot = history)
	local ovf_boot rt_boot out_boot rt_boot_pct
	ovf_boot=$(mx_snmp_get /proc/net/netstat TcpExt ListenOverflows)
	rt_boot=$(mx_snmp_get /proc/net/snmp Tcp RetransSegs)
	out_boot=$(mx_snmp_get /proc/net/snmp Tcp OutSegs)
	rt_boot_pct=$(fpct "$rt_boot" "$out_boot")
	m_set sockets/listen_overflows_boot "$ovf_boot"
	m_set sockets/listen_overflows_window "$W_LISTEN_OVF"
	m_set sockets/retrans_pct_boot "$rt_boot_pct"
	m_set sockets/retrans_pct_window "$W_TCP_RETRANS_PCT"
	m_set sockets/outsegs_window "$W_TCP_OUTSEGS"
	st=OK
	if ((W_LISTEN_OVF > 0)); then
		st=CRIT
		finding kernel 5 CRIT "Accept queue overflowing NOW ($W_LISTEN_OVF in ${W_ELAPSED}s)" \
			"Listener can't accept fast enough: raise somaxconn/backlog, check CPU - Phase 2" "2"
	elif ((ovf_boot > 0)); then
		st=INFO
	fi
	rpt_kv "Listen overflows" "window $W_LISTEN_OVF, since boot $ovf_boot" "$st"
	st=OK
	if ((W_TCP_OUTSEGS > 1000)); then
		if fcmp "$W_TCP_RETRANS_PCT" ">" 5; then
			st=CRIT
			finding kernel 4 CRIT "TCP retransmissions ${W_TCP_RETRANS_PCT}% in window" "Lossy path/congestion: BBR + fq strongly advised - Phase 2" "2"
		elif fcmp "$W_TCP_RETRANS_PCT" ">" 2; then
			st=WARN
			finding kernel 2 WARN "TCP retransmissions ${W_TCP_RETRANS_PCT}% in window" "Path loss detected: BBR + fq advised - Phase 2" "2"
		fi
	fi
	rpt_kv "TCP retransmits" "window ${W_TCP_RETRANS_PCT}% of $W_TCP_OUTSEGS segs, boot ${rt_boot_pct}%" "$st"
}

section_fds() {
	local fnr alloc fmax nropen sh_ulimit st=OK
	fnr=$(sysctl_get fs.file-nr || echo "0 0 0")
	alloc=$(awk '{print $1}' <<<"$fnr")
	fmax=$(awk '{print $3}' <<<"$fnr")
	nropen=$(sysctl_get fs.nr_open || echo "?")
	sh_ulimit=$(ulimit -n)
	m_set fds/allocated "$alloc"
	m_set fds/file_max "$fmax"
	m_set fds/nr_open "$nropen"
	m_set fds/shell_ulimit_n "$sh_ulimit"
	if is_uint "$alloc" && is_uint "$fmax" && ((fmax > 0)) && ((alloc * 100 / fmax > 70)); then
		st=WARN
		finding kernel 3 WARN "System file handles $alloc/$fmax (>70%)" "Raise fs.file-max - Phase 2" "2"
	fi
	rpt_kv "File handles" "$alloc allocated / file-max $fmax, nr_open $nropen" "$st"
	rpt_kv "ulimit -n (this shell)" "$sh_ulimit"
	rpt_note "Shell ulimit is irrelevant to services; per-process limits below are what count."

	local pid name open limit pct
	for pid in "${XRAY_PIDS[@]}" "${BH_PIDS[@]}"; do
		[[ -d "/proc/$pid" ]] || continue
		name=${PROC_NAME[$pid]:-?}
		read -r open limit <<<"$(mx_pid_fd_usage "$pid")"
		m_set "fds/proc/$pid/name" "$name"
		m_set "fds/proc/$pid/open" "$open"
		m_set "fds/proc/$pid/limit" "$limit"
		st=OK
		if is_uint "$limit" && ((limit > 0)); then
			pct=$((open * 100 / limit))
			if ((pct > 70)); then
				st=CRIT
				finding kernel 4 CRIT "$name (pid $pid) uses $open/$limit FDs (${pct}%)" \
					"Raise LimitNOFILE for its unit before it hits EMFILE - Phase 2" "2"
			elif ((limit < 65536)) && ((open > 1000)); then
				st=WARN
				finding kernel 2 WARN "$name (pid $pid) LimitNOFILE=$limit with $open open" \
					"Set LimitNOFILE=1048576 via a unit drop-in - Phase 2" "2"
			fi
		fi
		rpt_kv "FDs ${name}[$pid]" "$open open / limit $limit" "$st"
	done
	return 0
}

# ---------------------------------------------------------------------------
# SECTION 4: NIC & interface health
# ---------------------------------------------------------------------------
DEFAULT_NIC=""
DEFAULT_MTU=1500

section_nic() {
	rpt_section 4 "NIC & Interface Health"
	local -A qd=()
	local line name q
	if have ip; then
		DEFAULT_NIC=$(ip -o route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}' || true)
		[[ -n "$DEFAULT_NIC" ]] || DEFAULT_NIC=$(ip -o -6 route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}' || true)
		while IFS= read -r line; do
			[[ "$line" =~ ^[0-9]+:\ ([^:@ ]+)[@:] ]] || continue
			name=${BASH_REMATCH[1]}
			q="-"
			[[ "$line" =~ qdisc\ ([^ ]+) ]] && q=${BASH_REMATCH[1]}
			qd[$name]=$q
		done < <(ip -o link show 2>/dev/null || true)
	else
		DEFAULT_NIC=$(awk '$2 == "00000000" {print $1; exit}' /proc/net/route 2>/dev/null || true)
	fi
	m_set nic/default "${DEFAULT_NIC:-none}"
	if iface_exists "$DEFAULT_NIC"; then
		DEFAULT_MTU=$(read_first_line "/sys/class/net/$DEFAULT_NIC/mtu" || echo 1500)
	fi

	# Select interfaces: default NIC + every tunnel-ish interface.
	local -a sel=()
	local i kind
	[[ -n "$DEFAULT_NIC" ]] && sel+=("$DEFAULT_NIC")
	for i in /sys/class/net/*; do
		i=${i##*/}
		[[ "$i" == "lo" || "$i" == "$DEFAULT_NIC" ]] && continue
		kind=$(iface_kind "$i")
		case "$kind" in
		tun | gre | ipip | sit | ip6gre | ip6tnl | none) sel+=("$i") ;;
		*) [[ "$i" =~ (backhaul|bh|tun|gre|rtun|wg|ipx) ]] && sel+=("$i") ;;
		esac
	done
	TUN_IFACES=()

	if _text; then
		printf '  %s%-14s %-7s %6s %6s %-10s %-5s %11s %11s %8s %8s%s\n' "$C_DIM" \
			IFACE KIND MTU QLEN QDISC STATE "RX/s" "TX/s" "DROP(w)" "ERR(w)" "$C_RESET"
	fi
	local mtu qlen state rxd txd rxe txe rxdt txdt rxp txp st
	for i in "${sel[@]}"; do
		iface_exists "$i" || continue
		kind=$(iface_kind "$i")
		[[ "$i" != "$DEFAULT_NIC" ]] && TUN_IFACES+=("$i")
		mtu=$(read_first_line "/sys/class/net/$i/mtu" || echo "?")
		qlen=$(read_first_line "/sys/class/net/$i/tx_queue_len" || echo "?")
		state=$(read_first_line "/sys/class/net/$i/operstate" || echo "?")
		rxdt=$(read_first_line "/sys/class/net/$i/statistics/rx_dropped" || echo 0)
		txdt=$(read_first_line "/sys/class/net/$i/statistics/tx_dropped" || echo 0)
		rxp=$(read_first_line "/sys/class/net/$i/statistics/rx_packets" || echo 0)
		txp=$(read_first_line "/sys/class/net/$i/statistics/tx_packets" || echo 0)
		rxd=${W_RX_DROP[$i]:-0} txd=${W_TX_DROP[$i]:-0}
		rxe=${W_RX_ERR[$i]:-0} txe=${W_TX_ERR[$i]:-0}
		local k="nic/if/$i"
		m_set "$k/kind" "$kind"
		m_set "$k/mtu" "$mtu"
		m_set "$k/txqueuelen" "$qlen"
		m_set "$k/qdisc" "${qd[$i]:-unknown}"
		m_set "$k/state" "$state"
		m_set "$k/rx_bps" "${W_RX_BPS[$i]:-0}"
		m_set "$k/tx_bps" "${W_TX_BPS[$i]:-0}"
		m_set "$k/rx_pps" "${W_RX_PPS[$i]:-0}"
		m_set "$k/tx_pps" "${W_TX_PPS[$i]:-0}"
		m_set "$k/rx_drop_window" "$rxd"
		m_set "$k/tx_drop_window" "$txd"
		m_set "$k/rx_drop_total" "$rxdt"
		m_set "$k/tx_drop_total" "$txdt"
		m_set "$k/rx_err_window" "$rxe"
		m_set "$k/tx_err_window" "$txe"
		m_set "$k/rx_err_total" "$(read_first_line "/sys/class/net/$i/statistics/rx_errors" || echo 0)"
		m_set "$k/tx_err_total" "$(read_first_line "/sys/class/net/$i/statistics/tx_errors" || echo 0)"
		if _text; then
			printf '  %-14s %-7s %6s %6s %-10s %-5s %11s %11s %8s %8s\n' "$i" "$kind" "$mtu" "$qlen" \
				"${qd[$i]:-?}" "$state" "$(human_rate "${W_RX_BPS[$i]:-0}")" "$(human_rate "${W_TX_BPS[$i]:-0}")" \
				"$((rxd + txd))" "$((rxe + txe))"
		fi

		# Drops in the window relative to packets in the window.
		local wp wd=$((rxd + txd)) dpct
		# packets attempted in the window = delivered + dropped
		wp=$(fcalc 0 "$((${W_RX_PPS[$i]:-0} + ${W_TX_PPS[$i]:-0}))" "*" "$W_ELAPSED")
		if ((wd > 0)); then
			dpct=$(fpct "$wd" "$((wp + wd))")
			if [[ "$kind" == tun ]] && ((txd > 0)); then
				# TUN TX = kernel -> tunnel process: its queue overflowed.
				finding tunnels 3 WARN "$i TUN queue overflow: $txd packet(s) dropped in ${W_ELAPSED}s (${dpct}%)" \
					"The tunnel process is not draining its TUN fd (see section 6 verdict); raise txqueuelen only if it is busy, not stalled" "audit"
			elif fcmp "$dpct" ">" 1; then
				finding tunnels 4 CRIT "$i dropping packets NOW: $wd in ${W_ELAPSED}s (${dpct}%)" \
					"Check txqueuelen / ring buffers / CPU (softirq) - Phase 2" "2"
			else
				finding tunnels 2 WARN "$i dropped $wd packet(s) in ${W_ELAPSED}s (${dpct}%)" \
					"Watch with qzop --status; raise txqueuelen/rings if persistent - Phase 2" "2"
			fi
		fi
		if ((rxe + txe > 0)); then
			finding tunnels 2 WARN "$i interface errors in window ($((rxe + txe)))" "Check driver/link; for TUN: userspace reader too slow" "audit"
		fi
		local tp=$((rxp + txp)) td=$((rxdt + txdt))
		if ((tp > 10000)) && ((td * 100 > tp)); then
			finding tunnels 1 INFO "$i since-boot drop ratio $(fpct "$td" "$tp")%" "Historical drops; correlate with peak hours" "audit"
		fi

		# MTU sanity for raw-IP encapsulation
		local oh
		oh=$(encap_overhead "$kind")
		if [[ -n "$oh" ]] && is_uint "$mtu" && ((mtu + oh > DEFAULT_MTU)); then
			finding tunnels 3 WARN "$i ($kind) MTU $mtu + ${oh}B overhead > underlay MTU $DEFAULT_MTU" \
				"Inner packets will fragment or black-hole: set MTU <= $((DEFAULT_MTU - oh)) - qzop --tune-tunnels" "4"
			m_set "$k/mtu_risk" "yes"
		fi
	done
	rpt_note "(w) = during the ${W_ELAPSED}s measurement window. Rates are live, not since boot."

	section_nic_driver
}

section_nic_driver() {
	local nic=$DEFAULT_NIC drv="" rxq=0 txq=0 rps="" speed st
	iface_exists "$nic" || return 0
	rpt_sub "Default NIC: $nic"
	drv=$(readlink "/sys/class/net/$nic/device/driver" 2>/dev/null || true)
	drv=${drv##*/}
	rxq=$(find "/sys/class/net/$nic/queues" -maxdepth 1 -name 'rx-*' 2>/dev/null | wc -l)
	txq=$(find "/sys/class/net/$nic/queues" -maxdepth 1 -name 'tx-*' 2>/dev/null | wc -l)
	rps=$(read_first_line "/sys/class/net/$nic/queues/rx-0/rps_cpus" 2>/dev/null || echo "?")
	speed=$(read_first_line "/sys/class/net/$nic/speed" 2>/dev/null || echo "?")
	if [[ "$speed" =~ ^[0-9]+$ ]]; then speed="$speed Mbit/s"; else speed="not reported (virtual NIC)"; fi
	m_set nic/driver "${drv:-unknown}"
	m_set nic/rx_queues "$rxq"
	m_set nic/tx_queues "$txq"
	m_set nic/rps_cpus_rx0 "$rps"
	m_set nic/speed_mbit "$speed"
	st=OK
	if [[ "$drv" == e1000* && "$(m_get system/virtualization)" == vmware ]]; then
		st=WARN
		finding tunnels 2 WARN "Emulated $drv NIC on VMware" "Ask provider for vmxnet3 (paravirtual, multiqueue)" "provider"
	fi
	rpt_kv "Driver / speed" "${drv:-unknown} / $speed" "$st"
	st=OK
	if ((rxq <= 1)) && ((${EFFECTIVE_CPUS%.*} > 1)) && [[ "$rps" =~ ^[0,]+$ ]]; then
		st=INFO
		rpt_note "Single RX queue and RPS off: all receive processing lands on one core."
	fi
	rpt_kv "Queues / RPS(rx-0)" "rx $rxq, tx $txq / rps_cpus=$rps" "$st"

	if have ethtool; then
		local ring cur_rx="" max_rx="" offl
		ring=$(run_to 5 ethtool -g "$nic" 2>/dev/null || true)
		if [[ -n "$ring" ]]; then
			max_rx=$(awk '/^Pre-set maximums/ {s = 1} /^Current hardware/ {s = 2} /^RX:/ { if (s == 1) m = $2; if (s == 2) c = $2 } END { print m }' <<<"$ring")
			cur_rx=$(awk '/^Pre-set maximums/ {s = 1} /^Current hardware/ {s = 2} /^RX:/ { if (s == 1) m = $2; if (s == 2) c = $2 } END { print c }' <<<"$ring")
			m_set nic/ring_rx_current "${cur_rx:-?}"
			m_set nic/ring_rx_max "${max_rx:-?}"
			st=OK
			if is_uint "$cur_rx" && is_uint "$max_rx" && ((cur_rx < max_rx)); then
				st=INFO
			fi
			rpt_kv "RX ring (cur/max)" "${cur_rx:-?} / ${max_rx:-?}" "$st"
		fi
		if [[ "$drv" == vmxnet3 ]] && declare -F _kz_nic_now >/dev/null; then
			local r_oob r_af r_full
			read -r r_oob r_af r_full <<<"$(_kz_nic_now "$nic")" || true
			m_set nic/rx_oob "${r_oob:-0}"
			m_set nic/rx_alloc_fail "${r_af:-0}"
			m_set nic/tx_ring_full "${r_full:-0}"
			st=OK
			((${r_oob:-0} + ${r_af:-0} + ${r_full:-0} > 0)) && st=INFO
			rpt_kv "vmxnet3 since boot" "no RX buffer ${r_oob:-0}, RX allocation failed ${r_af:-0}, TX ring full ${r_full:-0} (opt-in: qzop --nic-ring --dry-run)" "$st"
		fi
		offl=$(run_to 5 ethtool -k "$nic" 2>/dev/null |
			awk -F': ' '/^(generic-receive-offload|generic-segmentation-offload|tcp-segmentation-offload|rx-checksumming|tx-checksumming):/ {
				split($2, a, " "); n = $1
				sub("generic-receive-offload", "gro", n); sub("generic-segmentation-offload", "gso", n)
				sub("tcp-segmentation-offload", "tso", n); sub("rx-checksumming", "rxcsum", n); sub("tx-checksumming", "txcsum", n)
				printf "%s=%s ", n, a[1] }' || true)
		if [[ -n "$offl" ]]; then
			m_set nic/offloads "$(trim "$offl")"
			rpt_kv "Offloads" "$(trim "$offl")"
		fi
	else
		rpt_kv "ethtool" "not installed (ring/offload checks skipped)" SKIP
	fi
	return 0
}

# PMTU discovery against a target using DF pings. Prints the path MTU or
# "blocked" (ICMP filtered) / "unknown".
pmtu_probe() {
	local host=$1 hi=$((DEFAULT_MTU - 28)) lo=1172 mid best=""
	have ping || {
		echo unknown
		return
	}
	run_to 3 ping -n -c 1 -W 1 "$host" >/dev/null 2>&1 || {
		echo blocked
		return
	}
	if run_to 3 ping -n -M "do" -c 1 -W 1 -s "$hi" "$host" >/dev/null 2>&1; then
		echo $((hi + 28))
		return
	fi
	while ((lo <= hi)); do
		mid=$(((lo + hi) / 2))
		if run_to 3 ping -n -M "do" -c 1 -W 1 -s "$mid" "$host" >/dev/null 2>&1; then
			best=$mid
			lo=$((mid + 1))
		else
			hi=$((mid - 1))
		fi
	done
	[[ -n "$best" ]] && echo $((best + 28)) || echo unknown
}

section_pmtu() {
	((AUDIT_PMTU)) || return 0
	rpt_sub "Path MTU (DF ping probes)"
	local -a targets=()
	local id addr host t res
	for id in "${BH_IDS[@]}"; do
		host=${BH[$id/cfg/peer]:-}
		[[ "$host" =~ ^[0-9.]+$ ]] && targets+=("$host")
	done
	targets+=("1.1.1.1")
	local -A done_t=()
	for t in "${targets[@]}"; do
		[[ -n "${done_t[$t]:-}" ]] && continue
		done_t[$t]=1
		res=$(pmtu_probe "$t")
		m_set "nic/pmtu/$t" "$res"
		if [[ "$res" == unknown ]]; then
			rpt_kv "PMTU $QZ_ARROW $t" "unknown$(have ping || echo ' (ping not installed)')" SKIP
		elif [[ "$res" == blocked ]]; then
			rpt_kv "PMTU $QZ_ARROW $t" "ICMP filtered (cannot measure; PLPMTUD advised)" INFO
		elif is_uint "$res" && ((res < DEFAULT_MTU)); then
			rpt_kv "PMTU $QZ_ARROW $t" "$res (< NIC MTU $DEFAULT_MTU)" WARN
			finding tunnels 3 WARN "Path MTU to $t is $res (< NIC MTU $DEFAULT_MTU)" \
				"Size tunnel MTU/MSS to the path, enable tcp_mtu_probing - qzop --tune-kernel / --tune-tunnels" "4"
		else
			rpt_kv "PMTU $QZ_ARROW $t" "$res" OK
		fi
	done
	return 0
}

# ---------------------------------------------------------------------------
# SECTION 5: DNS baseline
# ---------------------------------------------------------------------------
# dns_query SERVER DOMAIN -> prints latency in ms, or "fail"
dns_query() {
	local server=$1 domain=$2 out ms
	if have dig; then
		out=$(run_to 4 dig +tries=1 +time=2 +noall +comments +stats "@$server" "$domain" A 2>/dev/null || true)
		# SERVFAIL/REFUSED come back fast but are useless: count them as failures
		if [[ "$out" =~ status:\ ([A-Z]+) ]] && [[ "${BASH_REMATCH[1]}" != NOERROR && "${BASH_REMATCH[1]}" != NXDOMAIN ]]; then
			echo fail
			return
		fi
		ms=$(grep -oE 'Query time: [0-9]+' <<<"$out" | grep -oE '[0-9]+$' || true)
		[[ -n "$ms" ]] && echo "$ms" || echo fail
		return
	fi
	if have python3; then
		python3 -I - "$server" "$domain" 2>/dev/null <<'PY' || echo fail
import os, socket, struct, sys, time
server, domain = sys.argv[1], sys.argv[2]
qid = int.from_bytes(os.urandom(2), "big")
q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
q += b"".join(bytes([len(p)]) + p.encode() for p in domain.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
fam = socket.AF_INET6 if ":" in server else socket.AF_INET
s = socket.socket(fam, socket.SOCK_DGRAM)
s.settimeout(2)
t = time.monotonic()
try:
    s.sendto(q, (server, 53))
    while True:
        d, _ = s.recvfrom(4096)
        if d[:2] == q[:2]:
            break
    print(int((time.monotonic() - t) * 1000))
except Exception:
    print("fail")
PY
		return
	fi
	echo fail
}

# dns_bench SERVER -> "median min fails"
dns_bench() {
	local server=$1 n r fails=0
	local -a ok=()
	for n in 1 2 3; do
		r=$(dns_query "$server" "$QZOP_DNS_TEST_DOMAIN")
		if [[ "$r" == fail ]]; then
			fails=$((fails + 1))
			# first probe timed out: don't burn 4 more seconds on a dead path
			((n == 1)) && {
				fails=3
				break
			}
		else
			ok+=("$r")
		fi
	done
	if ((${#ok[@]} == 0)); then
		echo "fail fail $fails"
		return
	fi
	printf '%s\n' "${ok[@]}" | sort -n | awk -v f="$fails" '{ a[NR] = $1 } END { print a[int((NR + 1) / 2)], a[1], f }'
}

section_dns() {
	rpt_section 5 "DNS Baseline"
	local rc=/etc/resolv.conf target="" ns="" opts="" line st
	[[ -L "$rc" ]] && target=$(readlink "$rc" 2>/dev/null || true)
	local -a servers=()
	while IFS= read -r line; do
		case "$line" in
		nameserver*) servers+=("$(awk '{print $2}' <<<"$line")") ;;
		options*) opts+="${line#options} " ;;
		esac
	done 2>/dev/null <"$rc" || true
	ns="${servers[*]:-none}"
	m_set dns/resolv_conf_symlink "${target:-no}"
	m_set dns/nameservers "$ns"
	m_set dns/options "$(trim "$opts")"
	if [[ -n "$target" ]]; then
		rpt_kv "/etc/resolv.conf" "symlink $QZ_ARROW $target"
	else
		rpt_kv "/etc/resolv.conf" "regular file"
	fi
	rpt_kv "nameservers" "$ns" "$( ((${#servers[@]})) && echo OK || echo CRIT)"
	[[ -n "$(trim "$opts")" ]] && rpt_kv "options" "$(trim "$opts")"

	# Port 53 listener
	local listener="none" users=""
	if have ss; then
		users=$(ss -H -lntup 'sport = :53' 2>/dev/null | ss_proc_names || true)
		[[ -n "$users" ]] && listener=$users
		if [[ -z "$users" ]] && ss -H -lnu 'sport = :53' 2>/dev/null | grep -q .; then listener="unknown process"; fi
	fi
	m_set dns/port53_listener "$listener"
	rpt_kv "Port 53 listener" "$listener"
	if has_systemd; then
		m_set dns/systemd_resolved "$(run_to 5 systemctl is-active systemd-resolved 2>/dev/null || true)"
		m_set dns/dnsmasq "$(run_to 5 systemctl is-active dnsmasq 2>/dev/null || true)"
		rpt_kv "systemd-resolved / dnsmasq" "$(m_get dns/systemd_resolved) / $(m_get dns/dnsmasq)"
	fi

	if ((AUDIT_QUICK)); then
		rpt_kv "Latency probes" "skipped (--quick)" SKIP
		return 0
	fi
	if ! have dig && ! have python3; then
		rpt_kv "Latency probes" "need dig or python3" SKIP
		return 0
	fi
	rpt_sub "Resolver latency ($QZOP_DNS_TEST_DOMAIN, 3 queries, median/min ms)"
	local sys=${servers[0]:-} s med mn fails best_pub="" best_ms=99999
	local -a probe=()
	[[ -n "$sys" ]] && probe+=("$sys")
	for s in 1.1.1.1 1.0.0.1 8.8.8.8 9.9.9.9; do [[ "$s" != "$sys" ]] && probe+=("$s"); done
	local sys_med="fail"
	for s in "${probe[@]}"; do
		read -r med mn fails <<<"$(dns_bench "$s")"
		local key="dns/latency/$s"
		m_set "$key/median_ms" "$med"
		m_set "$key/min_ms" "$mn"
		m_set "$key/failures" "$fails"
		st=OK
		if [[ "$med" == fail ]]; then
			st=CRIT
		elif ((med > 300)); then
			st=CRIT
		elif ((med > 100)); then
			st=WARN
		fi
		local label=$s
		[[ "$s" == "$sys" ]] && {
			label="$s (system)"
			sys_med=$med
		}
		rpt_kv "$label" "median ${med} ms, min ${mn} ms, failures $fails/3" "$st"
		if [[ "$s" != "$sys" && "$med" != fail ]] && ((med < best_ms)); then
			best_ms=$med
			best_pub=$s
		fi
	done
	m_set dns/system_median_ms "$sys_med"
	m_set dns/best_public "${best_pub:-none}"

	if [[ "$sys_med" == fail ]]; then
		finding dns 12 CRIT "System resolver ${sys:-none} is not answering" \
			"Every new outbound connection that needs DNS stalls: local cache with reachable upstreams - Phase 3" "3"
	elif ((sys_med > 300)); then
		finding dns 8 CRIT "System resolver slow: median ${sys_med} ms" "Deploy local dnsmasq cache with fastest upstreams - Phase 3" "3"
	elif ((sys_med > 100)); then
		finding dns 4 WARN "System resolver median ${sys_med} ms (>100 ms)" "Local caching resolver recommended - Phase 3" "3"
	fi
	if [[ "$sys_med" != fail && -n "$best_pub" ]] && ((sys_med - best_ms > 50 && sys_med > 2 * best_ms)); then
		finding dns 2 INFO "$best_pub answers in ${best_ms} ms vs system ${sys_med} ms" "Use measured-fastest upstreams - Phase 3" "3"
	fi
	if [[ "$listener" == none && "$(m_get xui/installed)" == yes ]]; then
		case "$sys" in
		127.* | ::1) : ;;
		*) finding dns 2 WARN "No local DNS cache on an xray host" "xray resolves per connection: local dnsmasq cache - Phase 3" "3" ;;
		esac
	fi
	return 0
}

# ---------------------------------------------------------------------------
# SECTION 6: 3x-ui & Backhaul deep scanner
# ---------------------------------------------------------------------------
section_xui() {
	rpt_section 6 "3x-ui / xray & Backhaul Deep Scan"
	rpt_sub "3x-ui (Sanaei) / xray"
	if [[ "$(m_get xui/installed)" != yes ]]; then
		rpt_kv "3x-ui" "not installed" INFO
		return 0
	fi
	local act st=OK
	act=$(m_get xui/service_active)
	if [[ "$act" == unknown* ]]; then
		st=INFO
	elif [[ "$act" != active && "$act" != running ]]; then
		st=CRIT
		finding tunnels 6 CRIT "x-ui service is '$act'" "Check 'journalctl -u x-ui -n 100'" "audit"
	fi
	rpt_kv "x-ui service" "$act (enabled: $(m_get xui/service_enabled))" "$st"
	rpt_kv "x-ui LimitNOFILE" "$(m_get xui/limit_nofile)" "$([[ "$(m_get xui/limit_nofile)" =~ ^[0-9]+$ ]] && (($(m_get xui/limit_nofile) < 65536)) && echo WARN)"
	if [[ -n "$(m_get xui/db_path)" ]]; then
		rpt_kv "x-ui.db" "$(m_get xui/db_path) ($(human_bytes "$(m_get xui/db_bytes)"))"
		local dbi
		dbi=$(m_get xui/db_inbounds)
		[[ -n "$dbi" ]] && rpt_kv "DB inbounds / clients" "$dbi total, $(m_get xui/db_inbounds_enabled) enabled / $(m_get xui/db_clients) client rows"
	fi

	local pid c rss io estab
	if ((${#XRAY_PIDS[@]} == 0)); then
		[[ "$act" == active ]] && finding tunnels 6 CRIT "x-ui is active but no xray process runs" "xray crashed or failed to start: check panel logs" "audit"
		rpt_kv "xray process" "not running" "$([[ "$act" == active ]] && echo CRIT || echo WARN)"
	fi
	for pid in "${XRAY_PIDS[@]}"; do
		c=${W_PID_CPU[$pid]:-0}
		rss=$(mx_pid_rss_kb "$pid")
		io=${W_PID_IO_BPS[$pid]:-0}
		estab=$(pid_estab "$pid")
		m_set "xray/proc/$pid/cpu_pct" "$c"
		m_set "xray/proc/$pid/rss_kb" "$rss"
		m_set "xray/proc/$pid/io_bps" "$io"
		m_set "xray/proc/$pid/estab" "$estab"
		rpt_kv "xray pid $pid" "CPU ${c}%  RSS $(human_bytes $((rss * 1024)))  I/O $(human_rate "$io")  ESTAB $estab"
	done

	rpt_kv "Config" "$(m_get xui/config_path)"
	[[ -n "$XRAY_CONFIG" ]] || return 0
	local dns fs ll acc
	dns=$(m_get xray/dns)
	fs=$(m_get xray/freedom_strategy)
	ll=$(m_get xray/loglevel)
	acc=$(m_get xray/access_log)
	# how xray resolves: freedom AsIs + no dns block = the OS resolver, which
	# is the right setup once that is the local dnsmasq cache
	local first cin=0 jj js jd srv
	first=$(m_get dns/nameservers)
	first=${first%% *}
	[[ "$first" == 127.0.0.1 && ("$(m_get dns/port53_listener)" == *dnsmasq* || "$(m_get dns/dnsmasq)" == active) ]] && cin=1
	srv=none
	[[ "$dns" == yes ]] && srv=$(m_get xray/dns_servers)
	jj=$(qz_xray_dns_judge "${srv:-none}" "${fs:-AsIs}" "$cin")
	IFS=$'\t' read -r js jd <<<"$jj"
	m_set xray/resolver "$js"
	rpt_kv "xray dns block" "${dns:-?}${dns:+ $(m_get xray/dns_servers)}" "$([[ "$srv" == none ]] && echo OK || echo "$js")"
	rpt_kv "freedom domainStrategy" "${fs:-?} ($jd)" "$js"
	if [[ "$js" == WARN ]]; then
		finding dns 3 WARN "xray resolves with its own DNS client (dns block ${srv:-none}, freedom ${fs:-AsIs})" \
			"Remove the dns block / set freedom AsIs so xray dials through /etc/resolv.conf -> local dnsmasq cache - Phase 3" "3"
	fi
	rpt_kv "routing domainStrategy" "$(m_get xray/routing_strategy)"
	rpt_kv "Inbounds" "$(m_get xray/inbounds) ($(m_get xray/inbound_protocols))"
	rpt_kv "Outbounds" "$(m_get xray/outbound_protocols)"
	rpt_kv "policy connIdle/handshake" "$(m_get xray/conn_idle)s / $(m_get xray/handshake)s"
	st=OK
	if [[ "$ll" == debug || "$ll" == info ]]; then
		st=WARN
		finding disk 2 WARN "xray loglevel '$ll'" "Use 'warning' on busy nodes (CPU + disk) - Phase 3" "3"
	fi
	rpt_kv "log level / access log" "$ll / ${acc:-none}" "$st"
	if [[ -n "$acc" && "$acc" != none && -f "$acc" ]]; then
		local asz
		asz=$(stat -c %s "$acc" 2>/dev/null || echo 0)
		m_set xray/access_log_bytes "$asz"
		if ((asz > 524288000)); then
			finding disk 2 WARN "xray access log is $(human_bytes "$asz")" "Rotate/disable access log - qzop --tune-disk" "4"
		fi
		rpt_kv "access log size" "$(human_bytes "$asz")"
	fi
	return 0
}

section_backhaul() {
	rpt_sub "Backhaul / Backhaul_Premium tunnels"
	if ((${#BH_IDS[@]} == 0)); then
		rpt_kv "backhaul" "no units or processes found" INFO
		m_set backhaul/count 0
		return 0
	fi
	m_set backhaul/count "${#BH_IDS[@]}"
	local id pid act en rst cfg mode tr mtu dst cpu io estab rss ifs i rate verdict st
	local -A cfg_users=() cfg_reported=()
	for id in "${BH_IDS[@]}"; do
		cfg=${BH[$id/config]:-}
		[[ -n "$cfg" ]] && cfg_users[$cfg]="${cfg_users[$cfg]:-} $id"
	done

	for id in "${BH_IDS[@]}"; do
		pid=${BH[$id/pid]:-}
		act=${BH[$id/active]:-unknown}
		en=${BH[$id/enabled]:-unknown}
		rst=${BH[$id/restarts]:-0}
		cfg=${BH[$id/config]:-}
		mode=${BH[$id/mode]:-unknown}
		tr=${BH[$id/cfg/transport]:-?}
		mtu=${BH[$id/cfg/mtu]:-}
		dst=${BH[$id/cfg/dst_ip]:-}
		ifs=${BH[$id/ifaces]:-}
		cpu=0 io=0 estab=0 rss=0
		if [[ -n "$pid" && -d "/proc/$pid" ]]; then
			cpu=${W_PID_CPU[$pid]:-0}
			io=${W_PID_IO_BPS[$pid]:-0}
			estab=$(pid_estab "$pid")
			rss=$(mx_pid_rss_kb "$pid")
		fi
		rate=0
		local txdrop=0 txbytes=0
		for i in $ifs; do
			rate=$((rate + ${W_RX_BPS[$i]:-0} + ${W_TX_BPS[$i]:-0}))
			# On a TUN, "TX" = kernel -> tunnel process. Drops with no bytes
			# delivered mean the process stopped reading its queue.
			[[ "$(iface_kind "$i")" == tun ]] && txdrop=$((txdrop + ${W_TX_DROP[$i]:-0})) && txbytes=$((txbytes + ${W_TX_BPS[$i]:-0}))
		done

		# --- Verdict -------------------------------------------------------
		verdict="UNKNOWN" st=INFO
		if [[ "$act" == failed ]]; then
			verdict="FAILED" st=CRIT
			finding tunnels 6 CRIT "Backhaul $id is FAILED" "Check 'journalctl -u $id -n 50'; fix config or disable the unit" "audit"
		elif [[ "$act" == activating || "${BH[$id/sub]:-}" == auto-restart ]] || { is_uint "$rst" && ((rst >= 5)); }; then
			verdict="CRASH-LOOP" st=CRIT
			finding tunnels 4 CRIT "Backhaul $id is restart-looping (NRestarts=$rst)" "Peer unreachable or bad config: each restart drops every user on it" "audit"
		elif [[ "$act" == active || "$act" == running ]]; then
			local io_i
			io_i=$(fround "$io")
			if ((txdrop > 0 && txbytes == 0)); then
				verdict="STALLED" st=CRIT
				finding tunnels 6 CRIT "Backhaul $id is STALLED: kernel queued traffic for ${ifs// /,} but the process read nothing ($txdrop drops in ${W_ELAPSED}s)" \
					"Users on this tunnel are blackholed: restart it and check its peer/log" "audit"
			elif ((rate >= QZOP_LIVE_BPS || io_i >= QZOP_LIVE_BPS * 2)); then
				verdict="LIVE" st=OK
			elif fcmp "$cpu" ">=" "$QZOP_IDLE_BURN_CPU"; then
				verdict="IDLE-BURNING" st=CRIT
				finding tunnels 5 CRIT "Backhaul $id idle but burning ${cpu}% CPU" \
					"No traffic in window yet CPU busy (spin/reconnect loop): stop or fix it - frees CPU for live tunnels" "audit"
			else
				verdict="IDLE" st=WARN
				finding tunnels 1 INFO "Backhaul $id carried no traffic in ${W_ELAPSED}s window" "If permanently unused, disable it (re-check at peak hours)" "audit"
			fi
		elif [[ "$act" == inactive ]]; then
			if [[ "$en" == enabled ]]; then
				verdict="STOPPED" st=WARN
				finding tunnels 2 WARN "Backhaul $id is enabled but not running" "Start it or disable it so boot state matches intent" "audit"
			else
				verdict="DISABLED" st=INFO
			fi
		fi
		[[ "${BH[$id/config_state]}" == missing ]] && {
			st=CRIT
			finding tunnels 3 CRIT "Backhaul $id config missing: $cfg" "Unit will fail on next restart" "audit"
		}
		if [[ -n "$cfg" && -z "${cfg_reported[$cfg]:-}" && "$(wc -w <<<"${cfg_users[$cfg]}")" -gt 1 ]]; then
			cfg_reported[$cfg]=1
			finding tunnels 2 WARN "Config $cfg shared by:${cfg_users[$cfg]}" "Two tunnels on one config fight for the same ports/token" "audit"
		fi
		local ll=${BH[$id/cfg/log_level]:-}
		[[ "$ll" == debug || "$ll" == trace ]] && finding disk 1 INFO "Backhaul $id log_level=$ll" "Use 'info' or 'warn' in production - Phase 4" "4"

		# MTU of TUN-based transports vs underlay
		if is_uint "$mtu" && [[ "$tr" =~ ^(gre|ipx|ip|udp|tun|faketcptun)$ ]] && ((mtu + 28 > DEFAULT_MTU)); then
			finding tunnels 3 WARN "Backhaul $id mtu=$mtu + encapsulation > underlay MTU $DEFAULT_MTU" \
				"Lower tunnel mtu (measured PMTU minus overhead) - qzop --tune-tunnels" "4"
		fi

		local k="backhaul/$id"
		m_set "$k/unit" "${BH[$id/unit]:-}"
		m_set "$k/active" "$act"
		m_set "$k/enabled" "$en"
		m_set "$k/restarts" "$rst"
		m_set "$k/pid" "${pid:-}"
		m_set "$k/config" "${cfg:-}"
		m_set "$k/config_state" "${BH[$id/config_state]}"
		m_set "$k/mode" "$mode"
		m_set "$k/transport" "$tr"
		m_set "$k/mtu" "${mtu:-}"
		m_set "$k/dst_ip" "${dst:-}"
		m_set "$k/bind_addr" "${BH[$id/cfg/bind_addr]:-}"
		m_set "$k/remote_addr" "${BH[$id/cfg/remote_addr]:-}"
		m_set "$k/ports_count" "${BH[$id/cfg/ports_count]:-}"
		m_set "$k/ifaces" "$ifs"
		m_set "$k/iface_bps" "$rate"
		m_set "$k/proc_io_bps" "$io"
		m_set "$k/cpu_pct" "$cpu"
		m_set "$k/rss_kb" "$rss"
		m_set "$k/estab" "$estab"
		m_set "$k/verdict" "$verdict"

		if _text; then
			printf '\n    %s%s%s  %s\n' "$C_BOLD" "$id" "$C_RESET" "$(_tag "$st") $verdict"
			rpt_kv "  state" "$act / $en, restarts $rst, pid ${pid:--}"
			rpt_kv "  config" "${cfg:-unknown} (${BH[$id/config_state]})"
			rpt_kv "  mode / transport" "$mode / $tr${mtu:+, mtu $mtu}${dst:+, dst_ip $dst}"
			[[ -n "${BH[$id/cfg/remote_addr]:-}" ]] && rpt_kv "  remote_addr" "${BH[$id/cfg/remote_addr]}"
			[[ -n "${BH[$id/cfg/bind_addr]:-}" ]] && rpt_kv "  bind_addr" "${BH[$id/cfg/bind_addr]}${BH[$id/cfg/ports_count]:+, ${BH[$id/cfg/ports_count]} forwarded port rule(s)}"
			rpt_kv "  live (${W_ELAPSED}s)" "CPU ${cpu}%, RSS $(human_bytes $((rss * 1024))), ESTAB $estab, proc I/O $(human_rate "$io")"
			rpt_kv "  interfaces" "${ifs:-none}${ifs:+ $QZ_ARROW $(human_rate "$rate")}"
		fi
	done
	return 0
}

# ---------------------------------------------------------------------------
# SECTION 7: Health score
# ---------------------------------------------------------------------------
SCORE_TOTAL=100
SCORE_GRADE="A"
declare -gA CAT_DEDUCT=()

compute_score() {
	local f cat pts c
	for c in "${CAT_ORDER[@]}"; do CAT_DEDUCT[$c]=0; done
	for f in "${FINDINGS[@]}"; do
		IFS='|' read -r cat pts _ <<<"$f"
		CAT_DEDUCT[$cat]=$((${CAT_DEDUCT[$cat]:-0} + pts))
	done
	SCORE_TOTAL=100
	for c in "${CAT_ORDER[@]}"; do
		((CAT_DEDUCT[$c] > CAT_MAX[$c])) && CAT_DEDUCT[$c]=${CAT_MAX[$c]}
		SCORE_TOTAL=$((SCORE_TOTAL - CAT_DEDUCT[$c]))
	done
	if ((SCORE_TOTAL >= 90)); then SCORE_GRADE=A
	elif ((SCORE_TOTAL >= 75)); then SCORE_GRADE=B
	elif ((SCORE_TOTAL >= 60)); then SCORE_GRADE=C
	elif ((SCORE_TOTAL >= 40)); then SCORE_GRADE=D
	else SCORE_GRADE=F
	fi
	return 0
}

# Findings sorted: CRIT > WARN > INFO, then by points desc.
sorted_findings() {
	local f sev rank
	for f in "${FINDINGS[@]}"; do
		IFS='|' read -r _ pts sev _ <<<"$f"
		case "$sev" in CRIT) rank=1 ;; WARN) rank=2 ;; *) rank=3 ;; esac
		printf '%s|%03d|%s\n' "$rank" "$((999 - pts))" "$f"
	done | sort -t'|' -k1,1n -k2,2n | cut -d'|' -f3-
}

section_score() {
	compute_score
	_text || return 0
	rpt_section 7 "Health Score & Bottleneck Summary"
	local c sc col
	for c in "${CAT_ORDER[@]}"; do
		sc=$((CAT_MAX[$c] - CAT_DEDUCT[$c]))
		col=$C_GREEN
		((CAT_DEDUCT[$c] * 3 > CAT_MAX[$c])) && col=$C_YELLOW
		((CAT_DEDUCT[$c] * 3 > CAT_MAX[$c] * 2)) && col=$C_RED
		printf '  %-16s %s%3d%s / %-3d  (-%d)\n' "${CAT_LABEL[$c]}" "$col" "$sc" "$C_RESET" "${CAT_MAX[$c]}" "${CAT_DEDUCT[$c]}"
	done
	col=$C_GREEN
	((SCORE_TOTAL < 75)) && col=$C_YELLOW
	((SCORE_TOTAL < 60)) && col=$C_RED
	printf '\n  %sHEALTH SCORE: %s%d / 100  (grade %s)%s\n' "$C_BOLD" "$col" "$SCORE_TOTAL" "$SCORE_GRADE" "$C_RESET"
	rpt_note "Each category is capped at its weight; deductions per finding are listed below."

	if ((${#FINDINGS[@]} == 0)); then
		printf '\n  %sNo findings. Nothing to fix based on current evidence.%s\n' "$C_GREEN" "$C_RESET"
		return 0
	fi
	printf '\n  %sPrioritised findings%s\n' "$C_BOLD" "$C_RESET"
	local n=0 cat pts sev title rec phase where
	while IFS='|' read -r cat pts sev title rec phase; do
		n=$((n + 1))
		case "$phase" in
		2 | 3 | 4 | 5) where="Phase $phase" ;;
		provider) where="provider" ;;
		*) where="manual" ;;
		esac
		printf '  %2d. %s %s-%-2d%s %-13s %s\n' "$n" "$(_tag "$sev")" "$C_BOLD" "$pts" "$C_RESET" "[${CAT_LABEL[$cat]}]" "$title"
		printf '      %s%s %s  (%s)%s\n' "$C_DIM" "$QZ_ARROW" "$rec" "$where" "$C_RESET"
	done < <(sorted_findings)
	return 0
}

# ---------------------------------------------------------------------------
# JSON output
# ---------------------------------------------------------------------------
json_value() {
	local v=$1
	if [[ "$v" =~ ^-?(0|[1-9][0-9]*)([.][0-9]+)?$ ]]; then
		printf '%s' "$v"
	elif [[ "$v" == true || "$v" == false ]]; then
		printf '%s' "$v"
	else
		json_escape "$v"
	fi
}

json_path() {
	local p=$1 seg out="" first=1
	local -a segs
	IFS='/' read -r -a segs <<<"$p"
	for seg in "${segs[@]}"; do
		((first)) || out+=","
		first=0
		if [[ "$seg" =~ ^#([0-9]+)$ ]]; then
			out+=${BASH_REMATCH[1]}
		else
			out+=$(json_escape "$seg")
		fi
	done
	printf '[%s]' "$out"
}

# Records: one JSON array [path, value] per line.
json_records() {
	local k f i=0 c ts
	printf -v ts '%(%Y-%m-%dT%H:%M:%S%z)T' -1
	printf '[%s,%s]\n' "$(json_path qzop/version)" "$(json_escape "$QZOP_VERSION")"
	printf '[%s,%s]\n' "$(json_path qzop/phase)" "$QZOP_PHASE"
	printf '[%s,%s]\n' "$(json_path qzop/generated_at)" "$(json_escape "$ts")"
	printf '[%s,%s]\n' "$(json_path qzop/window_s)" "$(json_value "$W_ELAPSED")"
	for k in "${M_KEYS[@]}"; do
		printf '[%s,%s]\n' "$(json_path "metrics/$k")" "$(json_value "${M[$k]}")"
	done
	local cat pts sev title rec phase
	while IFS='|' read -r cat pts sev title rec phase; do
		[[ -n "$cat" ]] || continue
		printf '[["findings",%d],{"category":%s,"points":%d,"severity":%s,"title":%s,"recommendation":%s,"phase":%s}]\n' \
			"$i" "$(json_escape "$cat")" "$pts" "$(json_escape "$sev")" "$(json_escape "$title")" \
			"$(json_escape "$rec")" "$(json_escape "$phase")"
		i=$((i + 1))
	done < <(sorted_findings)
	((i)) || printf '[["findings"],[]]\n'
	printf '[%s,%d]\n' "$(json_path score/total)" "$SCORE_TOTAL"
	printf '[%s,%s]\n' "$(json_path score/grade)" "$(json_escape "$SCORE_GRADE")"
	for c in "${CAT_ORDER[@]}"; do
		printf '[%s,{"max":%d,"deducted":%d,"score":%d}]\n' "$(json_path "score/categories/$c")" \
			"${CAT_MAX[$c]}" "${CAT_DEDUCT[$c]}" "$((CAT_MAX[$c] - CAT_DEDUCT[$c]))"
	done
	return 0
}

emit_json() {
	if have jq; then
		json_records | jq -n 'reduce inputs as $r ({}; setpath($r[0]; $r[1]))'
	elif have python3; then
		json_records | python3 -I -c '
import json, sys
root = {}
for line in sys.stdin:
    path, val = json.loads(line)
    node = root
    for i, seg in enumerate(path[:-1]):
        empty = [] if isinstance(path[i + 1], int) else {}
        if isinstance(node, list):
            while len(node) <= seg:
                node.append(None)
            if node[seg] is None:
                node[seg] = empty
        elif seg not in node:
            node[seg] = empty
        node = node[seg]
    last = path[-1]
    if isinstance(node, list):
        while len(node) <= last:
            node.append(None)
    node[last] = val
print(json.dumps(root, indent=2))'
	else
		# Dependency-free fallback: flat object keyed by the "/" path.
		local line first=1
		printf '{\n'
		while IFS= read -r line; do
			[[ "$line" =~ ^\[\[(.*)\],(.*)\]$ ]] || continue
			((first)) || printf ',\n'
			first=0
			local p=${BASH_REMATCH[1]} v=${BASH_REMATCH[2]}
			p=${p//\",\"//}
			p=${p//\"/}
			printf '  %s: %s' "$(json_escape "$p")" "$v"
		done < <(json_records)
		printf '\n}\n'
	fi
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
audit_usage() {
	cat <<EOF
Usage: qzop --audit [--json] [--quick] [--window SECONDS] [--no-pmtu] [--role iran|kharej]
       qzop --audit --baseline [--window SECONDS]
       qzop --audit --compare <snapshot-id|latest> [--window SECONDS] [--json]

  --json          machine-readable JSON on stdout (nothing else on stdout)
  --quick         skip DNS latency and PMTU probes (no network traffic)
  --window N      measurement window in seconds (default 2, 1..30)
  --no-pmtu       skip DF-ping path MTU probes
  --role R        override the role heuristic (also: QZOP_ROLE=R in /etc/qzop/qzop.conf)
  --baseline      record the live metrics in a snapshot (root; kept apart from
                  pruning, the newest $QZOP_BASELINE_KEEP survive)
  --compare ID    measure again and diff against the metrics stored in snapshot
                  ID: IMPROVED / UNCHANGED / REGRESSED / CHANGED per metric
EOF
}

# Silent evidence collection for modules: same measurements as --audit (no
# DNS/PMTU probes), results in M[] / FINDINGS[] / BH[] / TUN_IFACES.
audit_collect() {
	local window=${1:-$AUDIT_WINDOW}
	local saved_silent=$AUDIT_SILENT
	AUDIT_SILENT=1 AUDIT_QUICK=1 AUDIT_PMTU=0
	# every run is a fresh measurement: --status --watch calls this once per
	# refresh, and findings (points), metrics or tunnels left over from the
	# previous one would lower the score each time (88 -> 76 -> 64)
	FINDINGS=() M=() M_KEYS=() BH=() BH_IDS=()
	_qz_init_glyphs
	detect_os
	discover_processes
	discover_xui
	discover_backhaul
	local -a sample_pids=("${XRAY_PIDS[@]}" "${KSOFT_PIDS[@]}")
	local id
	for id in "${BH_IDS[@]}"; do
		[[ -n "${BH[$id/pid]:-}" ]] && sample_pids+=("${BH[$id/pid]}")
	done
	log_info "collecting live evidence (${window}s measurement window) ..."
	mx_window_sample "$window" "${sample_pids[@]}"
	section_hardware
	section_role
	section_kernel
	section_nic
	section_dns
	section_xui
	section_backhaul
	compute_score
	AUDIT_SILENT=$saved_silent
	QZ_AUDIT_DONE=1
	return 0
}

audit_main() {
	local cmp="" base=0
	while (($#)); do
		case "$1" in
		--json) AUDIT_JSON=1 ;;
		--compare)
			shift
			[[ -n "${1:-}" ]] || die "--compare needs a snapshot id (see qzop --list-backups)" 2
			cmp=$1
			;;
		--baseline) base=1 ;;
		--role)
			shift
			[[ "${1:-}" =~ ^(iran|kharej)$ ]] || die "--role needs iran or kharej"
			QZOP_ROLE=$1
			;;
		--quick) AUDIT_QUICK=1 AUDIT_PMTU=0 ;;
		--no-pmtu) AUDIT_PMTU=0 ;;
		--window)
			shift
			if ! { is_uint "${1:-}" && (($1 >= 1 && $1 <= 30)); }; then die "--window needs an integer 1..30"; fi
			AUDIT_WINDOW=$1
			;;
		-h | --help)
			audit_usage
			return 0
			;;
		*) die "unknown audit option: $1 (see qzop --audit --help)" 2 ;;
		esac
		shift
	done
	if [[ -n "$cmp" ]]; then
		_qz_init_glyphs
		compare_main "$cmp" "$AUDIT_WINDOW" "$AUDIT_JSON"
		return
	fi
	if ((base)); then
		_qz_init_glyphs
		baseline_main "$AUDIT_WINDOW"
		return
	fi
	((AUDIT_JSON)) && QZOP_QUIET=1
	_qz_init_glyphs
	is_root || log_warn "not running as root: per-process I/O, FD and socket ownership data will be incomplete"

	detect_os
	discover_processes
	discover_xui
	discover_backhaul

	local -a sample_pids=("${XRAY_PIDS[@]}" "${KSOFT_PIDS[@]}")
	local id
	for id in "${BH_IDS[@]}"; do
		[[ -n "${BH[$id/pid]:-}" ]] && sample_pids+=("${BH[$id/pid]}")
	done
	log_info "sampling live counters for ${AUDIT_WINDOW}s ..."
	mx_window_sample "$AUDIT_WINDOW" "${sample_pids[@]}"

	if _text; then
		local hn
		hn=$(hostname 2>/dev/null || echo "?")
		printf '%s%sqzop %s%s  %s-%s  read-only audit of %s%s%s  (%(%Y-%m-%d %H:%M:%S %Z)T)\n' \
			"$C_BOLD" "$C_MAGENTA" "$QZOP_VERSION" "$C_RESET" "$C_DIM" "$C_RESET" "$C_BOLD" "$hn" "$C_RESET" -1
	fi

	section_hardware
	section_role
	section_kernel
	section_nic
	section_pmtu
	section_dns
	section_xui
	section_backhaul
	section_score
	QZ_AUDIT_DONE=1

	if ((AUDIT_JSON)); then
		emit_json
	else
		printf '\n%sAudit complete. Nothing was modified. Machine-readable: qzop --audit --json%s\n' "$C_DIM" "$C_RESET"
	fi
	return 0
}

# bh_tally: the one place that counts tunnels (guardian, --status), after
# audit_collect. Sets BH_N_LIVE BH_N_IDLE BH_N_BURN BH_N_DOWN BH_N_LEFT BH_N_OFF.
#   burn = idle, but burning CPU (also counted in idle)
#   left = a leftover unit whose interface/config a running tunnel owns
#   off  = disabled or masked by the admin and not running
# A CRASH-LOOP verdict also means ">= 5 restarts since boot": a unit that runs
# now is counted by what its interface does.
bh_tally() {
	local id v
	BH_N_LIVE=0 BH_N_IDLE=0 BH_N_BURN=0 BH_N_DOWN=0 BH_N_LEFT=0 BH_N_OFF=0
	for id in "${BH_IDS[@]}"; do
		v=$(m_get "backhaul/$id/verdict")
		if [[ "${BH[$id/enabled]:-}" =~ ^(disabled|masked) && -z "${BH[$id/pid]:-}" ]]; then
			BH_N_OFF=$((BH_N_OFF + 1))
			continue
		fi
		if [[ "$v" == CRASH-LOOP && "${BH[$id/active]:-}" == active && "${BH[$id/sub]:-}" == running ]]; then
			v=$(m_get "backhaul/$id/iface_bps")
			if is_uint "${v%%.*}" && ((${v%%.*} > 0)); then v=LIVE; else v=IDLE; fi
		fi
		case "$v" in
		LIVE) BH_N_LIVE=$((BH_N_LIVE + 1)) ;;
		IDLE | UNKNOWN) BH_N_IDLE=$((BH_N_IDLE + 1)) ;;
		IDLE-BURNING) BH_N_IDLE=$((BH_N_IDLE + 1)) BH_N_BURN=$((BH_N_BURN + 1)) ;;
		*)
			if [[ -n "${BH[$id/collides]:-}" ]]; then BH_N_LEFT=$((BH_N_LEFT + 1)); else BH_N_DOWN=$((BH_N_DOWN + 1)); fi
			;;
		esac
	done
	return 0
}
# "2 LIVE, 1 idle, 0 down, 1 disabled (of 4)"
bh_tally_text() {
	printf '%d LIVE, %d idle%s, %d down%s%s (of %d)\n' "$BH_N_LIVE" "$BH_N_IDLE" \
		"$( ((BH_N_BURN)) && echo " ($BH_N_BURN burning CPU)")" "$BH_N_DOWN" \
		"$( ((BH_N_LEFT)) && echo ", $BH_N_LEFT leftover")" "$( ((BH_N_OFF)) && echo ", $BH_N_OFF disabled")" "${#BH_IDS[@]}"
}

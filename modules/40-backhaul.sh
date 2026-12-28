#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2153  # BH, BH_IDS, M ... come from lib/profiler.sh
# shellcheck disable=SC2034  # QZ_MOD_PARTIAL is read by lib/modules.sh
#
# qzop :: modules/40-backhaul.sh  -  PHASE 4
# Backhaul / Backhaul_Premium tunnel optimizer
# ---------------------------------------------------------------------------
# Evidence (Phase 1 discovery + live probes)        -> decision
#   transport class (ipx/gre/ip = raw packets,         -> only raw-packet tunnels
#   tcp/ws/wss/mux = stream)                              get an mtu change; a
#                                                         stream is sized by TCP
#   DF-ping path MTU to dst_ip / remote_addr          -> mtu = PMTU - encapsulation
#   (ICMP filtered = "blocked")                           (ipx 40, gre 24, ip 20);
#                                                         blocked -> no change
#   config mtu == interface MTU before the change      -> proof that this build
#                                                         applies `mtu`; else skip
#   unit LimitNOFILE                                   -> 99-qzop.conf drop-in
#                                                         (raised live: prlimit)
#   2 s audit verdict + 5 s confirmation sample        -> IDLE-BURNING: offered for
#   (0 traffic, CPU >= QZOP_IDLE_BURN_CPU or big RSS)     `disable --now`, only with
#                                                         consent / --clean-idle-tunnels
#
# Rules this module keeps:
#   * a TOML is edited only when the measured mtu is a real fix (lower) or a
#     real gain (raise >= 20 B); exactly one line changes, comments, tokens and
#     formatting are preserved, the write is atomic (same-dir rename)
#   * only units whose config changed are restarted, one at a time, idle ones
#     first and the busiest LIVE tunnel last; each restart is gated on: unit
#     active and its new pid stable, interface UP with the new MTU and its old
#     txqueuelen, zero fatal journal lines since the restart. Traffic coming
#     back is logged as evidence; a quiet window is accepted (never a rollback
#     reason on its own). A failed gate puts that TOML back and restarts the
#     unit before the runner's full rollback runs
#   * the `mtu` key is found in [tun] (Backhaul_Premium spoof configs) or in
#     [server]/[client]; the one whose value matches the live device wins
#   * drop-in changes never restart a tunnel (daemon-reload + prlimit)
#   * TCP MSS clamping is automatic (v1.0.3) when a tunnel interface has
#     mtu < 1500 (or a packet tunnel a PMTU < 1500) AND this host forwards
#     (net.ipv4.ip_forward=1 or NAT/FORWARD rules); --no-mss-clamp opts out,
#     --mss-clamp forces it without the forwarding check. It is
#     applied in qzop's OWN nftables table `inet qzop_mss` (never in rtun's,
#     x-ui's or the admin's tables/chains), loaded by qzop-mss.service from
#     /etc/qzop/qzop-mss.nft. Rollback stops that unit (ExecStop deletes the
#     table) before its files are removed
#
# Files written:
#   <tunnel>.toml                                   mtu line only (snapshotted)
#   /etc/systemd/system/<unit>.service.d/99-qzop.conf  LimitNOFILE (same as Phase 2)
#   /etc/qzop/99-qzop-tunnels.tsv                    what was measured/changed
#                                                    (verify compares against it)
# ---------------------------------------------------------------------------
qz_module_register backhaul 4 --tune-tunnels ready "Backhaul tunnels: mtu from measured PMTU, LimitNOFILE, one-at-a-time restarts"

# Test hooks: fake root for unit/state files, ping replacement for PMTU tests.
: "${QZOP_BT_ROOT:=}"
: "${QZOP_BT_PING:=ping}"

BT_NOFILE=1048576
BT_DROPIN=99-qzop.conf
BT_UNIT_DIR=/etc/systemd/system
BT_F_STATE=/etc/qzop/99-qzop-tunnels.tsv
BT_F_MSS=/etc/qzop/qzop-mss.nft
BT_MSS_UNIT=qzop-mss.service
BT_MSS_TABLE="inet qzop_mss"
BT_RAISE_MIN=20   # bytes: smaller gains are not worth a tunnel restart
BT_MTU_FLOOR=1280 # IPv6 minimum link MTU: never size a tunnel below it
BT_MTU_CEIL=9000
BT_HEALTH_WAIT=30  # s: unit active + interface back with the new MTU
BT_TRAFFIC_WAIT=20 # s: a LIVE tunnel must carry packets again
BT_IDLE_SAMPLE=5   # s: confirmation window before offering a disable
BT_SETTLE=3        # s: the restarted process must stay up (same pid) this long
BT_IDLE_RSS_KB=204800

bt_path() { printf '%s%s\n' "$QZOP_BT_ROOT" "$1"; }

# ===========================================================================
# Pure functions (tests/unit_tunnels.sh)
# ===========================================================================

# bt_transport_class TRANSPORT [PROFILE] -> "packet OVERHEAD" | "stream -" | "datagram -" | "unknown -"
# PROFILE is Backhaul_Premium's [ipx] profile: the header the packets are
# disguised as (tcp 20 B, udp/icmp 8 B, gre 4 B + key 4 B) after the outer IPv4
# packet   : raw IP packets inside IP; their size is bounded by the path MTU
# stream   : the tunnel rides TCP/WebSocket; TCP segments it, no fragmentation
# datagram : UDP/QUIC/KCP transports that size their own datagrams
bt_transport_class() {
	local tr=${1:-} prof=${2:-}
	case "${tr,,}" in
	gre) echo "packet 24" ;;  # outer IPv4 20 + GRE 4
	ipx)
		case "${prof,,}" in
		icmp | udp) echo "packet 28" ;; # outer IPv4 20 + ICMP/UDP 8
		gre) echo "packet 28" ;;        # outer IPv4 20 + GRE 4 + key 4
		*) echo "packet 40" ;;          # tcp (default): outer IPv4 20 + TCP 20
		esac
		;;
	ip | ipip) echo "packet 20" ;;
	icmp) echo "packet 28" ;; # outer IPv4 20 + ICMP 8
	faketcp | faketcptun) echo "packet 40" ;;
	tcp | tcpmux | ws | wss | wsmux | wssmux | utcpmux | uwsmux | xtcp | tcptun) echo "stream -" ;;
	udp | kcp | quic | udptun) echo "datagram -" ;;
	*) echo "unknown -" ;;
	esac
}

# bt_mtu_plan PMTU OVERHEAD CURRENT [MARGIN] -> "action mtu reason"
#   action: lower (current + overhead exceeds the path: silent drops/fragments)
#           raise (the path has >= BT_RAISE_MIN bytes of unused room)
#           keep  | skip
bt_mtu_plan() {
	local pmtu=$1 ovh=$2 cur=$3 margin=${4:-0} t
	if ! is_uint "$pmtu"; then
		echo "skip ${cur:--} pmtu-$pmtu"
		return 0
	fi
	if ! is_uint "$cur"; then
		echo "skip - no-mtu-key"
		return 0
	fi
	t=$((pmtu - ovh - margin))
	((t > BT_MTU_CEIL)) && t=$BT_MTU_CEIL
	if ((t < BT_MTU_FLOOR)); then
		echo "skip $cur below-floor"
	elif ((cur > t)); then
		echo "lower $t over-path"
	elif ((t - cur >= BT_RAISE_MIN)); then
		echo "raise $t headroom"
	else
		echo "keep $cur fits"
	fi
	return 0
}

# bt_toml_set_mtu FILE SECTION NEW -> new file content on stdout.
# Replaces the number of the first uncommented `mtu = N` inside [SECTION];
# everything else (comments, tokens, spacing, CRLF, an inline comment after
# the number) is copied byte for byte. rc 1 when there is no such line.
bt_toml_set_mtu() {
	awk -v sec="$2" -v new="$3" '
	BEGIN { cur = ""; done = 0 }
	{
		line = $0
		if (line ~ /^[ \t]*\[[^]]+\][ \t\r]*(#.*)?$/) {
			s = line; sub(/^[ \t]*\[/, "", s); sub(/\].*$/, "", s); gsub(/[ \t]/, "", s); cur = s
		} else if (!done && cur == sec && line ~ /^[ \t]*mtu[ \t]*=[ \t]*[0-9]+/) {
			match(line, /^[ \t]*mtu[ \t]*=[ \t]*/)
			pre = substr(line, 1, RLENGTH); rest = substr(line, RLENGTH + 1)
			match(rest, /^[0-9]+/)
			line = pre new substr(rest, RLENGTH + 1)
			done = 1
		}
		print line
	}
	END { exit (done ? 0 : 1) }' "$1"
}

# bt_mtu_section FILE MODE [IFACE_MTU] -> "SECTION VALUE" of the `mtu` key that
# sizes the tunnel device. Backhaul_Premium keeps it in [tun]
# (spoof-backhaul-*.toml); other builds in [server]/[client]. When both carry
# one, the value that matches the live interface wins (that is the key the
# binary applied), else [tun]. Nothing printed (rc 1) when neither has it.
bt_mtu_section() {
	local f=$1 mode=$2 ifm=${3:-} sec v first=""
	for sec in tun "$mode"; do
		[[ -n "$sec" ]] || continue
		v=$(bt_toml_get "$f" "$sec" mtu)
		is_uint "$v" || continue
		if [[ -n "$ifm" && "$v" == "$ifm" ]]; then
			printf '%s %s\n' "$sec" "$v"
			return 0
		fi
		[[ -n "$first" ]] || first="$sec $v"
	done
	[[ -n "$first" ]] || return 1
	printf '%s\n' "$first"
}

# bt_toml_get FILE SECTION KEY -> value of an uncommented key in [SECTION]
bt_toml_get() {
	toml_flatten "$1" | awk -v k="$2.$3" 'index($0, k "=") == 1 { print substr($0, length(k) + 2); exit }'
}

# bt_diff_lines A B -> number of differing lines; -1 when line counts differ
bt_diff_lines() {
	awk 'NR == FNR { a[FNR] = $0; n = FNR; next }
		{ m = FNR; if (!(FNR in a) || a[FNR] != $0) d++ }
		END { if (n != m) print -1; else print d + 0 }' "$1" "$2"
}

# bt_peer_host "ADDR[:PORT]" -> host (IPv6 brackets and the port removed)
bt_peer_host() {
	local a=${1//\"/}
	a=$(trim "$a")
	if [[ "$a" == \[*\]* ]]; then
		a=${a#[}
		a=${a%%]*}
	elif [[ "$a" == *:*:* ]]; then
		: # bare IPv6 without port
	else
		a=${a%:*}
	fi
	printf '%s\n' "$a"
}

# bt_idle_burning RATE_BPS IO_BPS CPU_PCT RSS_KB -> rc 0 when the tunnel carries
# nothing (below the LIVE threshold) yet holds CPU or a large RSS
bt_idle_burning() {
	local rate=${1:-0} io=${2:-0} cpu=${3:-0} rss=${4:-0}
	((rate < QZOP_LIVE_BPS && io < QZOP_LIVE_BPS * 2)) || return 1
	fcmp "$cpu" ">=" "$QZOP_IDLE_BURN_CPU" && return 0
	((rss >= BT_IDLE_RSS_KB))
}

# bt_order <<< "id<TAB>verdict<TAB>bps" -> ids: idle/unknown first, LIVE last,
# each group by traffic ascending (the busiest tunnel is touched last)
bt_order() {
	awk -F'\t' '{ g = ($2 == "LIVE") ? 1 : 0; printf "%d\t%020d\t%s\n", g, $3 + 0, $1 }' |
		sort -t "$(printf '\t')" -k1,1n -k2,2n | cut -f3
}

# bt_has_mss IFACE <<< "iptables-save -t mangle + nft list ruleset" -> rc 0
# when a TCPMSS/maxseg rule applies to IFACE (or to every interface)
bt_has_mss() {
	IF=$1 awk '
		/TCPMSS|maxseg/ {
			if (index($0, ENVIRON["IF"])) { f = 1; exit }
			if ($0 !~ /(-o|-i|oifname|iifname|oif|iif)[ \t]/) { f = 1; exit }
		}
		END { exit !f }'
}

# bt_pmtu HOST NIC_MTU -> path MTU | blocked | unknown
# DF pings, two per size (one lost reply is not a "too big"), binary search,
# then the result is confirmed (N fits, N+1 does not) before it is believed.
_bt_ping_ok() { # SIZE HOST
	run_to 6 "$QZOP_BT_PING" -n -M "do" -c 2 -i 0.2 -W 1 -s "$1" "$2" >/dev/null 2>&1
}
bt_pmtu() {
	local host=$1 nic=${2:-1500} hi lo=1172 mid best=""
	if ! have "$QZOP_BT_PING"; then
		echo unknown
		return 0
	fi
	if ! run_to 6 "$QZOP_BT_PING" -n -c 2 -i 0.2 -W 1 "$host" >/dev/null 2>&1; then
		echo blocked
		return 0
	fi
	hi=$((nic - 28))
	if _bt_ping_ok "$hi" "$host"; then
		echo "$nic"
		return 0
	fi
	hi=$((hi - 1))
	while ((lo <= hi)); do
		mid=$(((lo + hi) / 2))
		if _bt_ping_ok "$mid" "$host"; then
			best=$mid
			lo=$((mid + 1))
		else
			hi=$((mid - 1))
		fi
	done
	if [[ -z "$best" ]]; then
		echo unknown
	elif _bt_ping_ok "$best" "$host" && ! _bt_ping_ok "$((best + 1))" "$host"; then
		echo $((best + 28))
	else
		echo unknown # unstable path: the answer did not reproduce
	fi
	return 0
}

# ===========================================================================
# Live helpers
# ===========================================================================
# sysfs network root (unit tests point it at a fake tree)
: "${QZOP_BT_SYSNET:=/sys/class/net}"
bt_sys_net() { printf '%s\n' "$QZOP_BT_SYSNET"; }
_bt_if_mtu() { read_first_line "$QZOP_BT_SYSNET/$1/mtu" 2>/dev/null || echo ""; }
_bt_if_txq() { read_first_line "/sys/class/net/$1/tx_queue_len" 2>/dev/null || echo ""; }
_bt_if_up() {
	local f
	f=$(read_first_line "/sys/class/net/$1/flags" 2>/dev/null || echo 0)
	(((f & 1) == 1))
}
_bt_if_bytes() { # IFACE -> "rx tx"
	printf '%s %s\n' "$(read_first_line "/sys/class/net/$1/statistics/rx_bytes" 2>/dev/null || echo 0)" \
		"$(read_first_line "/sys/class/net/$1/statistics/tx_bytes" 2>/dev/null || echo 0)"
}
_bt_unit_pid() {
	local p
	p=$(run_to 5 systemctl show -p MainPID --value "$1" 2>/dev/null || echo 0)
	is_uint "$p" && ((p > 0)) && echo "$p"
	return 0
}
# Effective LimitNOFILE: systemd's view, or (no systemd) the unit file and
# its drop-ins in systemd's order, last assignment wins, soft part.
_bt_unit_nofile() {
	local u=$1 f v="" x
	if has_systemd && [[ -z "$QZOP_BT_ROOT" ]]; then
		run_to 5 systemctl show -p LimitNOFILE --value "$u" 2>/dev/null || echo "?"
		return 0
	fi
	for f in "$QZOP_BT_ROOT"{/usr/lib,/lib,/etc}/systemd/system/"$u" "$QZOP_BT_ROOT"{/usr/lib,/lib,/run,/etc}/systemd/system/"$u.d"/*.conf; do
		[[ -f "$f" ]] || continue
		x=$(awk -F= '/^[[:space:]]*LimitNOFILE[[:space:]]*=/ { v = $2; gsub(/[[:space:]]/, "", v); sub(/:.*/, "", v) } END { print v }' "$f")
		[[ -n "$x" ]] && v=$x
	done
	[[ "$v" == infinity ]] && v=$BT_NOFILE
	echo "${v:-unset}"
}
_bt_pid_nofile() { # PID -> "soft hard"
	awk '/^Max open files/ { print $4, $5 }' "/proc/$1/limits" 2>/dev/null || true
}
_bt_route_dev() { # HOST -> egress device
	run_to 5 ip -o route get "$1" 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }' || true
}
_bt_resolve() { # name or IP -> first IPv4
	if [[ "$1" =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then
		echo "$1"
	else
		run_to 5 getent ahostsv4 "$1" 2>/dev/null | awk 'NR == 1 { print $1 }' || true
	fi
}
# NAT / FORWARD rules (iptables nat + filter, nft ruleset), for the auto clamp
_bt_fwd_rules() {
	{
		have iptables-save && run_to 10 iptables-save -t nat 2>/dev/null
		have iptables-save && run_to 10 iptables-save -t filter 2>/dev/null
		have nft && run_to 10 nft list ruleset 2>/dev/null
	} || true
}
# _bt_forwarding_active -> rc 0 + the evidence when this host forwards traffic
# (the only case where a forward-hook MSS clamp does anything)
_bt_forwarding_active() {
	local v rules
	v=$(read_first_line "$QZOP_PROC_SYS/net/ipv4/ip_forward" 2>/dev/null) || v=""
	if [[ "$v" == 1 ]]; then
		echo "net.ipv4.ip_forward=1"
		return 0
	fi
	v=$(read_first_line "$QZOP_PROC_SYS/net/ipv6/conf/all/forwarding" 2>/dev/null) || v=""
	if [[ "$v" == 1 ]]; then
		echo "net.ipv6.conf.all.forwarding=1"
		return 0
	fi
	rules=$(_bt_fwd_rules)
	if grep -Eq -- '-j (DNAT|SNAT|MASQUERADE)\b' <<<"$rules"; then
		echo "iptables NAT rules"
		return 0
	fi
	if grep -Eq -- '^-A FORWARD ' <<<"$rules"; then
		echo "iptables FORWARD rules"
		return 0
	fi
	if grep -Eq '(^|[[:space:]])(dnat|snat|masquerade)([[:space:]]|$)' <<<"$rules"; then
		echo "nftables NAT rules"
		return 0
	fi
	return 1
}
_bt_mss_rules() {
	{
		have iptables-save && run_to 10 iptables-save -t mangle 2>/dev/null
		have nft && run_to 10 nft list ruleset 2>/dev/null
	} || true
}
# CPU % of one core used by PID over N seconds
_bt_cpu_pct() {
	local pid=$1 n=$2 t0 t1 hz
	hz=$(getconf CLK_TCK 2>/dev/null || echo 100)
	t0=$(mx_pid_ticks "$pid")
	sleep "$n"
	t1=$(mx_pid_ticks "$pid")
	if ! is_uint "$t0" || ! is_uint "$t1" || ! is_uint "$hz" || ! is_uint "$n" || ((hz == 0 || n == 0 || t1 < t0)); then
		echo 0
		return 0
	fi
	# CPU% of one core over the sample: ticks * 100 / (hz * seconds).
	awk -v d="$((t1 - t0))" -v hz="$hz" -v n="$n" 'BEGIN { printf "%.1f\n", d * 100 / (hz * n) }'
}

# ===========================================================================
# Plan state
# ===========================================================================
declare -gA BT_CLASS=() BT_OVH=() BT_PEER=() BT_PMTU=() BT_CUR=() BT_IFMTU=() BT_NEW=() BT_ACT=()
declare -gA BT_WHY=() BT_IF=() BT_TXQ=() BT_VERD=() BT_BPS=() BT_SEC=() BT_CFGR=() BT_DROP=()
declare -gA BT_IDLE_WHY=() BT_PMTU_CACHE=() BT_NOFILE_BEFORE=() BT_MSEC=()
declare -ga BT_LIST=() BT_RESTART=() BT_IDLE=() BT_DROPINS=() BT_NOTES=() BT_ACTIONS_L=() BT_LIVE_PIDS=() BT_MSS_IFS=()
BT_MSS=auto BT_MSS_WRITE=0 BT_MSS_ON=0 BT_NO_IDLE=0 BT_TPL_WRITE=0
BT_LOCK="" BT_LOCK_ID="" # --lock-sysctl | --unlock-sysctl (opt-in, one unit)
# Default headroom below PMTU - encapsulation: end users behind PPPoE (8 B) or
# mobile carriers (GTP/IPsec) see smaller paths than the relay measures.
BT_MARGIN_DEFAULT=40
BT_PLANNED=0 BT_CLEAN=0 BT_ASK=0 BT_MARGIN=$BT_MARGIN_DEFAULT BT_NO_MTU=0 BT_ONLY="" BT_WINDOW=2

backhaul_usage() {
	cat <<EOF
qzop --tune-tunnels [--dry-run | --verify] [--yes] [options]

  --dry-run              measure PMTU per tunnel and print the plan; change nothing
  --verify               closed loop: unit active, interface UP with the expected
                         MTU/txqueuelen, traffic, LimitNOFILE; Before/After table
  --yes                  do not ask for confirmation (never implies a disable)
  --clean-idle-tunnels   disable --now tunnels confirmed IDLE-BURNING
                         (otherwise: asked one by one on a terminal, or only listed)
  --mtu-margin N         keep N extra bytes below PMTU-overhead (0..200, default
                         $BT_MARGIN_DEFAULT: room for PPPoE/mobile end users; 0 = exact)
  --no-mtu               leave every mtu as it is (drop-ins / idle check only)
  (default)              TCP MSS clamp is automatic: tunnel interfaces with
                         mtu < 1500 (mtu-40 IPv4 / mtu-60 IPv6, also when the
                         underlay PMTU is 1500) and packet tunnels with PMTU
                         < 1500 are clamped when this host forwards traffic
                         (net.ipv4.ip_forward=1 or iptables/nft NAT/FORWARD
                         rules), in qzop's own nftables table
                         "inet qzop_mss" (rtun / x-ui / admin rules untouched)
  --mss-clamp            clamp even without the forwarding evidence
  --no-mss-clamp         never add or change the clamp (an existing qzop
                         table is left as it is; --rollback removes it)
  --no-idle-check        skip the IDLE-BURNING confirmation sample (guardian probes)
  --only UNIT            act on one tunnel unit only
  --lock-sysctl          opt-in canary, needs --only UNIT: this tunnel can no
                         longer overwrite tcp_congestion_control, rmem_max and
                         wmem_max (ReadOnlyPaths= in its own drop-in). One
                         restart of that tunnel, undone if it is not healthy.
                         The safe alternative: auto_tuning = false in its config
  --unlock-sysctl        remove that lock again (needs --only UNIT, no restart)
  --window N             audit window in seconds (1..10, default $BT_WINDOW)

Apply = lock -> evidence -> plan -> confirm -> snapshot -> drop-ins ->
mtu + one-at-a-time restarts (each health-gated) -> verify, with automatic
rollback when anything fails.
EOF
}

_bt_args() {
	while (($#)); do
		case "$1" in
		--clean-idle-tunnels) BT_CLEAN=1 ;;
		--mtu-margin)
			shift
			{ is_uint "${1:-}" && (($1 <= 200)); } || die "--mtu-margin needs 0..200"
			BT_MARGIN=$1
			;;
		--no-mtu) BT_NO_MTU=1 ;;
		--mss-clamp) BT_MSS=1 ;;
		--no-mss-clamp) BT_MSS=0 ;;
		--no-idle-check) BT_NO_IDLE=1 ;;
		--lock-sysctl) BT_LOCK=lock ;;
		--unlock-sysctl) BT_LOCK=unlock ;;
		--only)
			shift
			[[ -n "${1:-}" ]] || die "--only needs a unit name"
			BT_ONLY=$1
			[[ "$BT_ONLY" == *.service ]] || BT_ONLY+=.service
			;;
		--window)
			shift
			{ is_uint "${1:-}" && (($1 >= 1 && $1 <= 10)); } || die "--window needs 1..10"
			BT_WINDOW=$1
			;;
		-h | --help)
			backhaul_usage
			exit 0
			;;
		*) die "--tune-tunnels: unknown option $1 (see qzop --tune-tunnels --help)" 2 ;;
		esac
		shift
	done
	if [[ -n "$BT_LOCK" ]]; then
		[[ -n "$BT_ONLY" ]] || die "--${BT_LOCK}-sysctl works on one tunnel at a time: add --only UNIT" 2
		# that one change and nothing else in this run
		BT_NO_MTU=1 BT_NO_IDLE=1 BT_MSS=0
	fi
	return 0
}

_bt_reset() {
	BT_CLASS=() BT_OVH=() BT_PEER=() BT_PMTU=() BT_CUR=() BT_IFMTU=() BT_NEW=() BT_ACT=()
	BT_WHY=() BT_IF=() BT_TXQ=() BT_VERD=() BT_BPS=() BT_SEC=() BT_CFGR=() BT_DROP=()
	BT_IDLE_WHY=() BT_PMTU_CACHE=() BT_NOFILE_BEFORE=() BT_MSEC=()
	BT_LIST=() BT_RESTART=() BT_IDLE=() BT_DROPINS=() BT_NOTES=() BT_ACTIONS_L=() BT_LIVE_PIDS=() BT_MSS_IFS=()
	BT_MSS_WRITE=0 BT_MSS_ON=0 BT_TPL_WRITE=0 BT_LOCK_ID=""
	BT_ASK=0
	BT_REVERTED=()
	return 0
}
# Units this run changed back on their own (one gate failed): "unit: reason"
declare -ga BT_REVERTED=()
_bt_note() { BT_NOTES+=("$*"); }
_bt_action() { BT_ACTIONS_L+=("$*"); }

# Does another unit name this config file, too? One that is switched off counts here
# (it is no finding of the audit): a file two units name is not edited unasked.
_bt_cfg_shared() {
	local id n=0
	for id in "${BH_IDS[@]}"; do
		[[ "${BH[$id/config]:-}" == "$1" ]] && n=$((n + 1))
	done
	((n > 1))
}

# ===========================================================================
# Plan
# ===========================================================================
_bt_plan_tunnel() {
	local id=$1 unit cfg mode tr cls ovh iface peer host dev nic act new why
	unit=${BH[$id/unit]:-}
	cfg=${BH[$id/config]:-}
	mode=${BH[$id/mode]:-unknown}
	tr=${BH[$id/cfg/transport]:-}
	BT_LIST+=("$id")
	BT_VERD[$id]=$(m_get "backhaul/$id/verdict")
	BT_BPS[$id]=$(m_get "backhaul/$id/iface_bps")
	read -r cls ovh <<<"$(bt_transport_class "$tr" "${BH[$id/cfg/profile]:-}")"
	BT_CLASS[$id]=$cls
	BT_OVH[$id]=$ovh
	BT_SEC[$id]=$mode
	iface=${BH[$id/ifaces]:-}
	iface=${iface%% *}
	BT_IF[$id]=$iface
	if [[ -n "$iface" ]]; then
		BT_IFMTU[$id]=$(_bt_if_mtu "$iface")
		BT_TXQ[$id]=$(_bt_if_txq "$iface")
	fi
	BT_CFGR[$id]=""
	[[ -n "$cfg" ]] && BT_CFGR[$id]=$(readlink -f -- "$cfg" 2>/dev/null || echo "$cfg")
	BT_CUR[$id]="" BT_MSEC[$id]=""
	if [[ "${BH[$id/config_state]:-}" == ok && "$mode" =~ ^(server|client)$ ]]; then
		local ms="" msec="" mval=""
		ms=$(bt_mtu_section "$cfg" "$mode" "${BT_IFMTU[$id]:-}" || true)
		[[ -n "$ms" ]] && read -r msec mval <<<"$ms"
		BT_MSEC[$id]=$msec BT_CUR[$id]=$mval
	fi
	BT_ACT[$id]=skip BT_NEW[$id]=${BT_CUR[$id]:--} BT_PMTU[$id]="-"

	# Gate 1: is an mtu change meaningful and provable for this tunnel?
	if ((BT_NO_MTU)); then
		BT_WHY[$id]="--no-mtu"
		return 0
	fi
	if [[ -n "$BT_ONLY" && "$unit" != "$BT_ONLY" ]]; then
		BT_WHY[$id]="not selected (--only $BT_ONLY)"
		return 0
	fi
	case "$cls" in
	stream)
		BT_WHY[$id]="stream transport ($tr): TCP sizes the segments, PMTU does not apply to tunnel packets"
		return 0
		;;
	datagram)
		BT_WHY[$id]="$tr transport sizes its own datagrams: mtu left to it"
		return 0
		;;
	unknown)
		BT_WHY[$id]="transport '${tr:-?}' unknown: encapsulation overhead not known, no change"
		return 0
		;;
	esac
	if [[ "$unit" != *.service ]]; then
		BT_WHY[$id]="no systemd unit (process only): cannot restart it safely"
		return 0
	fi
	if ! has_systemd; then
		BT_WHY[$id]="systemd not running: a restart could not be health-gated"
		return 0
	fi
	if [[ "${BH[$id/config_state]:-}" != ok ]]; then
		BT_WHY[$id]="config ${cfg:-?} not readable"
		return 0
	fi
	if _bt_cfg_shared "$cfg"; then
		BT_WHY[$id]="config shared with another unit: fix that first"
		return 0
	fi
	if [[ "${BH[$id/active]:-}" != active ]]; then
		BT_WHY[$id]="unit not running (${BH[$id/active]:-?}): no live interface to measure against"
		return 0
	fi
	if [[ -z "${BT_CUR[$id]}" ]]; then
		BT_WHY[$id]="no 'mtu' key in [tun] or [$mode]: the binary's default is in use; qzop only edits an existing key"
		return 0
	fi
	if [[ -z "$iface" ]]; then
		BT_WHY[$id]="no TUN/GRE interface found: an mtu change could not be verified"
		return 0
	fi
	if [[ "${BT_IFMTU[$id]}" != "${BT_CUR[$id]}" ]]; then
		BT_WHY[$id]="config mtu ${BT_CUR[$id]} but $iface has ${BT_IFMTU[$id]}: this build does not map 'mtu' to the interface"
		return 0
	fi

	# Gate 2: measure the path to the peer.
	# the OUTER peer ([ipx] dst_ip / legacy dst_ip or remote_addr host),
	# never the inner [tun] remote_addr (that one is routed through the tunnel)
	peer=${BH[$id/cfg/peer]:-${BH[$id/cfg/dst_ip]:-}}
	host=$(bt_peer_host "$peer")
	[[ -n "$host" ]] && host=$(_bt_resolve "$host")
	if [[ -z "$host" || "$host" == 0.0.0.0 ]]; then
		BT_WHY[$id]="peer address unknown (no [ipx] dst_ip / dst_ip / remote_addr): nothing to measure"
		return 0
	fi
	BT_PEER[$id]=$host
	dev=$(_bt_route_dev "$host")
	nic=$(_bt_if_mtu "${dev:-none}")
	is_uint "$nic" || nic=${DEFAULT_MTU:-1500}
	if [[ "$dev" == "$iface" ]]; then
		BT_WHY[$id]="the peer $host is routed through the tunnel itself: cannot measure the underlay"
		return 0
	fi
	# one measurement per peer (several tunnels often share a relay)
	[[ -n "${BT_PMTU_CACHE[$host/$nic]:-}" ]] || BT_PMTU_CACHE[$host/$nic]=$(bt_pmtu "$host" "$nic")
	BT_PMTU[$id]=${BT_PMTU_CACHE[$host/$nic]}
	read -r act new why <<<"$(bt_mtu_plan "${BT_PMTU[$id]}" "$ovh" "${BT_CUR[$id]}" "$BT_MARGIN")"
	BT_NEW[$id]=$new
	case "$why" in
	pmtu-blocked) BT_WHY[$id]="ICMP to $host filtered: PMTU = blocked, mtu NOT changed (no blind guess)" ;;
	pmtu-unknown) BT_WHY[$id]="PMTU to $host could not be measured reliably: mtu not changed" ;;
	below-floor) BT_WHY[$id]="PMTU ${BT_PMTU[$id]} - $ovh B would put mtu below $BT_MTU_FLOOR: path anomaly, check the underlay" ;;
	over-path) BT_WHY[$id]="mtu ${BT_CUR[$id]} + $tr $ovh B = $((BT_CUR[$id] + ovh)) > PMTU ${BT_PMTU[$id]}: oversized packets are fragmented or dropped" ;;
	headroom)
		local mt=""
		((BT_MARGIN == 0)) || mt=" - margin $BT_MARGIN"
		BT_WHY[$id]="PMTU ${BT_PMTU[$id]} - $tr $ovh B$mt = $new: $((new - BT_CUR[$id])) B/packet unused"
		;;
	fits) BT_WHY[$id]="mtu ${BT_CUR[$id]} fits PMTU ${BT_PMTU[$id]} - $ovh B (gain < $BT_RAISE_MIN B)" ;;
	*) BT_WHY[$id]=$why ;;
	esac
	if [[ "$act" == lower || "$act" == raise ]]; then
		# the edit must be exactly one line, or it is not done at all
		local tmp d
		tmp=$(mktemp)
		if bt_toml_set_mtu "${BT_CFGR[$id]}" "${BT_MSEC[$id]}" "$new" >"$tmp" && d=$(bt_diff_lines "${BT_CFGR[$id]}" "$tmp") && [[ "$d" == 1 ]]; then
			BT_ACT[$id]=$act
			BT_RESTART+=("$id")
			_bt_action "$unit: mtu ${BT_CUR[$id]} -> $new in ${BT_CFGR[$id]} [${BT_MSEC[$id]}] (1 line), restart, gate on $iface"
		else
			BT_WHY[$id]="could not edit exactly one 'mtu' line in ${BT_CFGR[$id]}: left alone"
		fi
		rm -f -- "$tmp"
	else
		BT_ACT[$id]=$act
	fi
	return 0
}

# Every backhaul unit: LimitNOFILE drop-in (same content as Phase 2's).
_bt_units() {
	local id f
	local -A seen=()
	for id in "${BH_IDS[@]}"; do
		[[ "${BH[$id/unit]:-}" == *.service ]] && seen[${BH[$id/unit]}]=1
	done
	for f in "$QZOP_BT_ROOT$BT_UNIT_DIR"/backhaul*.service; do
		[[ -f "$f" ]] && seen[${f##*/}]=1
	done
	((${#seen[@]})) && printf '%s\n' "${!seen[@]}" | sort
	return 0
}

_bt_dropin_text() {
	printf '# Generated by qzop %s (Phases 2/4). Do not edit: re-run qzop instead.\n' "$QZOP_VERSION"
	printf '# Open-file limit for %s; takes effect at the next (re)start, running\n' "$1"
	printf '# processes are raised live with prlimit. The hook puts the saved kernel\n'
	printf '# settings back that this tunnel overwrites when it starts.\n'
	ra_tunnel_dropin "$BT_NOFILE"
}
_bt_sig() { grep -v '^[[:space:]]*\(#\|$\)' "$1" 2>/dev/null || true; }

_bt_plan_dropins() {
	local u f v tpl=0
	while IFS= read -r u; do
		[[ -n "$u" ]] || continue
		[[ -n "$BT_ONLY" && "$u" != "$BT_ONLY" ]] && continue
		if [[ "${BH[$u/enabled]:-}" == masked* ]]; then
			BT_DROP[$u]="masked: left alone"
			continue
		fi
		f=$(bt_path "$BT_UNIT_DIR/$u.d/$BT_DROPIN")
		v=$(_bt_unit_nofile "$u")
		BT_NOFILE_BEFORE[$u]=$v
		if ra_hook_wanted; then tpl=1; fi
		if [[ -f "$f" && "$(_bt_sig "$f")" == "$(ra_tunnel_dropin "$BT_NOFILE")" ]]; then
			BT_DROP[$u]=present
		elif [[ ! -f "$f" ]] && ! ra_hook_wanted && is_uint "$v" && ((v >= BT_NOFILE)); then
			BT_DROP[$u]="already $v"
		elif [[ -f "$f" ]] && grep -qx "LimitNOFILE=$BT_NOFILE" "$f"; then
			BT_DROP[$u]="write"
			BT_DROPINS+=("$u")
			_bt_action "$u: start hook in $BT_UNIT_DIR/$u.d/$BT_DROPIN (keeps the saved kernel settings after a restart), no restart now"
		else
			BT_DROP[$u]="write"
			BT_DROPINS+=("$u")
			_bt_action "$u: drop-in $BT_UNIT_DIR/$u.d/$BT_DROPIN (LimitNOFILE $v -> $BT_NOFILE$(ra_hook_wanted && echo ', start hook')), no restart"
		fi
	done < <(_bt_units)
	f=$(bt_path "$BT_UNIT_DIR/$RA_TEMPLATE")
	if ((tpl)) && [[ "$(_bt_sig "$f")" != "$(ra_template_text "$(qz_bin)" | _bt_sig -)" ]]; then
		BT_TPL_WRITE=1
		_bt_action "write $BT_UNIT_DIR/$RA_TEMPLATE (the unit that hook starts, one instance per tunnel)"
	fi
	# running tunnel processes below the limit: raised live (no restart)
	local id pid nf soft
	for id in "${BH_IDS[@]}"; do
		pid=${BH[$id/pid]:-}
		[[ -n "$pid" && -d "/proc/$pid" ]] || continue
		nf=$(_bt_pid_nofile "$pid")
		soft=${nf%% *}
		if is_uint "$soft" && ((soft < BT_NOFILE)); then
			if have prlimit && is_root; then
				BT_LIVE_PIDS+=("$pid")
				_bt_action "pid $pid (${BH[$id/unit]:-$id}): open files $soft -> $BT_NOFILE live (prlimit)"
			else
				_bt_note "pid $pid keeps nofile $soft until its next restart (no prlimit/root here)"
			fi
		fi
	done
	return 0
}

# IDLE-BURNING: the 2 s audit verdict is only a candidate; a second, longer
# sample must confirm "no traffic, still burning" before anything is offered.
_bt_plan_idle() {
	local id v pid ifs i b0 b1 rx0 tx0 rx1 tx1 io0 io1 cpu rss rate io
	for id in "${BH_IDS[@]}"; do
		v=$(m_get "backhaul/$id/verdict")
		[[ "$v" == IDLE-BURNING || "$v" == IDLE ]] || continue
		[[ "${BH[$id/unit]:-}" == *.service ]] || continue
		[[ -n "$BT_ONLY" && "${BH[$id/unit]}" != "$BT_ONLY" ]] && continue
		pid=${BH[$id/pid]:-}
		[[ -n "$pid" && -d "/proc/$pid" ]] || continue
		ifs=${BH[$id/ifaces]:-}
		rx0=0 tx0=0 rx1=0 tx1=0
		for i in $ifs; do
			read -r b0 b1 <<<"$(_bt_if_bytes "$i")"
			rx0=$((rx0 + b0)) tx0=$((tx0 + b1))
		done
		io0=$(mx_pid_io "$pid")
		cpu=$(_bt_cpu_pct "$pid" "$BT_IDLE_SAMPLE")
		io1=$(mx_pid_io "$pid")
		for i in $ifs; do
			read -r b0 b1 <<<"$(_bt_if_bytes "$i")"
			rx1=$((rx1 + b0)) tx1=$((tx1 + b1))
		done
		rate=$(((rx1 - rx0 + tx1 - tx0) / BT_IDLE_SAMPLE))
		io=$(((io1 - io0) / BT_IDLE_SAMPLE))
		rss=$(mx_pid_rss_kb "$pid")
		if bt_idle_burning "$rate" "$io" "$cpu" "$rss"; then
			BT_IDLE+=("$id")
			BT_IDLE_WHY[$id]="${BT_IDLE_SAMPLE}s: ${rate} B/s on ${ifs:-no iface}, proc I/O ${io} B/s, CPU ${cpu}%, RSS $(human_bytes $((rss * 1024)))"
		fi
	done
	((${#BT_IDLE[@]})) || return 0
	if ((BT_CLEAN)); then
		# a tunnel about to be disabled is not retuned (no pointless restart)
		local -a keep=() acts=()
		local r a
		for r in "${BT_RESTART[@]}"; do
			if [[ " ${BT_IDLE[*]} " == *" $r "* ]]; then
				BT_ACT[$r]=skip BT_NEW[$r]=${BT_CUR[$r]}
				BT_WHY[$r]="IDLE-BURNING: disabled instead of retuned"
			else
				keep+=("$r")
			fi
		done
		BT_RESTART=("${keep[@]}")
		for a in "${BT_ACTIONS_L[@]}"; do
			for r in "${BT_IDLE[@]}"; do [[ "$a" == "${BH[$r/unit]}: mtu "* ]] && continue 2; done
			acts+=("$a")
		done
		BT_ACTIONS_L=("${acts[@]}")
		for id in "${BT_IDLE[@]}"; do _bt_action "${BH[$id/unit]}: IDLE-BURNING -> systemctl disable --now (--clean-idle-tunnels)"; done
	elif [[ -t 0 && "${QZOP_ASSUME_YES:-0}" != 1 ]]; then
		BT_ASK=1
		for id in "${BT_IDLE[@]}"; do _bt_action "${BH[$id/unit]}: IDLE-BURNING -> you will be asked whether to disable it"; done
	else
		for id in "${BT_IDLE[@]}"; do
			_bt_note "${BH[$id/unit]} is IDLE-BURNING (${BT_IDLE_WHY[$id]}): disable it with --clean-idle-tunnels"
		done
		BT_IDLE=()
	fi
	return 0
}

backhaul_backup_roots() {
	local id u
	printf 'auto\t%s\t-\n' "$BT_F_STATE" "$BT_UNIT_DIR/$RA_TEMPLATE"
	[[ -n "$BT_LOCK_ID" ]] && printf 'auto\t%s\t-\n' "$BT_UNIT_DIR/$BT_ONLY.d"
	for id in "${BT_RESTART[@]}"; do
		# a symlinked config: the link is captured by Phase 1's roots, the
		# file we actually rewrite is captured here
		printf 'auto\t%s\t%s\n' "${BT_CFGR[$id]}" "${BH[$id/unit]}"
	done
	for u in "${BT_DROPINS[@]}"; do
		printf 'auto\t%s\t-\n' "$BT_UNIT_DIR/$u.d"
	done
	for id in "${BT_IDLE[@]}"; do
		printf 'unit\t%s\t-\n' "${BH[$id/unit]}"
	done
	if ((BT_MSS_WRITE)); then
		printf 'auto\t%s\t%s\n' "$BT_F_MSS" "$BT_MSS_UNIT"
		printf 'auto\t%s\t-\n' "$BT_UNIT_DIR/$BT_MSS_UNIT"
		printf 'unit\t%s\t-\n' "$BT_MSS_UNIT"
	fi
	return 0
}

# ---------------------------------------------------------------------------
# TCP MSS clamp (automatic when forwarding; --mss-clamp / --no-mss-clamp):
# qzop's own nftables table
# ---------------------------------------------------------------------------
# bt_mss_render IFACE... -> nft script (atomic replace of table inet qzop_mss)
# bt_mss_spec IFACE MTU -> "IFACE=MTU" (explicit clamp: TUN mtu < 1500) or
# "IFACE" (route MTU, for a tunnel whose PMTU < 1500 but mtu not known)
bt_mss_spec() {
	if is_uint "${2:-}" && (($2 >= 576 && $2 < 1500)); then
		printf '%s=%s\n' "$1" "$2"
	else
		printf '%s\n' "$1"
	fi
}

# bt_mss_render SPEC... (see bt_mss_spec). A TUN device with mtu N carries
# TCP segments of at most N-40 (IPv4) / N-60 (IPv6) payload: SYNs crossing
# it in either direction (DNAT'd client ports included) are clamped to that,
# never raised (the "> N" match), even when the underlay PMTU is 1500.
bt_mss_render() {
	local sp i m d
	printf '#!/usr/sbin/nft -f\n# Generated by qzop %s (Phase 5, --tune-tunnels MSS clamp). Do not edit.\n' "$QZOP_VERSION"
	printf '# TCP MSS clamped on tunnel interfaces with mtu < 1500 (mtu-40 IPv4, mtu-60 IPv6)\n'
	printf '# and to the route MTU on tunnels whose measured PMTU < 1500.\n'
	printf '# Own table: rtun / x-ui / admin rules are never touched. Undo: qzop --rollback.\n'
	printf 'table %s\ndelete table %s\ntable %s {\n' "$BT_MSS_TABLE" "$BT_MSS_TABLE" "$BT_MSS_TABLE"
	printf '\tchain forward {\n\t\ttype filter hook forward priority mangle; policy accept;\n'
	for sp in "$@"; do
		i=${sp%%=*} m=""
		[[ "$sp" == *=* ]] && m=${sp#*=}
		for d in oifname iifname; do
			if is_uint "$m"; then
				printf '\t\t%s "%s" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d\n' "$d" "$i" "$((m - 40))" "$((m - 40))"
				printf '\t\t%s "%s" meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d\n' "$d" "$i" "$((m - 60))" "$((m - 60))"
			else
				printf '\t\t%s "%s" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu\n' "$d" "$i"
			fi
		done
	done
	printf '\t}\n}\n'
}
# bt_mss_describe SPEC... -> "backhaulye (mtu 1420: MSS 1380/1360) gre1 (route MTU)"
bt_mss_describe() {
	local sp out=""
	for sp in "$@"; do
		if [[ "$sp" == *=* ]]; then
			out+="${out:+ }${sp%%=*} (mtu ${sp#*=}: MSS $((${sp#*=} - 40))/$((${sp#*=} - 60)))"
		else
			out+="${out:+ }$sp (route MTU)"
		fi
	done
	printf '%s\n' "$out"
}

# Interfaces listed in an existing qzop-mss.nft
bt_mss_ifaces() { sed -n 's/^[[:space:]]*oifname "\([^"]*\)".*/\1/p' "$1" 2>/dev/null | sort -u; }

_bt_mss_unit_text() {
	cat <<EOF
# Generated by qzop $QZOP_VERSION (Phase 5). Loads qzop's own MSS-clamp table.
[Unit]
Description=qzop TCP MSS clamp for tunnels (nftables table $BT_MSS_TABLE)
After=network-pre.target
ConditionPathExists=$BT_F_MSS

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$(command -v nft || echo /usr/sbin/nft) -f $BT_F_MSS
ExecStop=-$(command -v nft || echo /usr/sbin/nft) delete table $BT_MSS_TABLE

[Install]
WantedBy=multi-user.target
EOF
}

# The specs an existing qzop-mss.nft was rendered from (see bt_mss_spec)
bt_mss_specs() {
	sed -nE 's/^[[:space:]]*oifname "([^"]*)" meta nfproto ipv4 .* size set ([0-9]+)$/\1 \2/p; s/^[[:space:]]*oifname "([^"]*)" .* set rt mtu$/\1/p' "$1" 2>/dev/null |
		awk '!s[$1]++ { if (NF > 1) print $1 "=" $2 + 40; else print $1 }'
}

# rc 0 when an enabled or running tunnel unit is configured for interface NAME
_bt_if_expected() {
	local id
	for id in "${BH_IDS[@]}"; do
		[[ "${BH[$id/enabled]:-}" =~ ^(disabled|masked) && -z "${BH[$id/pid]:-}" ]] && continue
		[[ "${BH[$id/cfg/tun_name]:-${id%.service}}" == "$1" ]] && return 0
	done
	return 1
}

# rc 0 when the live table holds a rule for every one of these interfaces
_bt_mss_live_ok() { # IFACE...
	local live i
	live=$(run_to 10 nft list table "$BT_MSS_TABLE" 2>/dev/null) || return 1
	for i in "$@"; do
		[[ "$live" == *"oifname \"$i\""* ]] || return 1
	done
	return 0
}

_bt_plan_mss() {
	[[ "$BT_MSS" == 0 ]] && return 0
	local lbl=--mss-clamp
	[[ "$BT_MSS" == auto ]] && lbl="MSS clamp (auto)"
	local id i m fwd
	local -A wantif=()
	for id in "${BT_LIST[@]}"; do
		i=${BT_IF[$id]:-}
		[[ -n "$i" && -e "$(bt_sys_net)/$i" ]] || continue
		# the mtu the interface will have after this run
		m=${BT_IFMTU[$id]:-}
		[[ "${BT_ACT[$id]:-}" == lower || "${BT_ACT[$id]:-}" == raise ]] && m=${BT_NEW[$id]}
		# any active TUN interface below 1500 (net01: backhaulye mtu 1420
		# behind a 1500 NIC, client ports DNAT'd into it), whatever the PMTU
		if is_uint "$m" && ((m < 1500)); then
			wantif[$i]=$m
		elif [[ "${BT_CLASS[$id]}" == packet ]] && is_uint "${BT_PMTU[$id]}" && ((BT_PMTU[$id] < 1500)); then
			wantif[$i]=""
		fi
	done
	# keep interfaces clamped earlier while the tunnel still exists - also
	# when its interface is gone right now because that tunnel (another
	# Backhaul on this host) is just restarting: a rule for an absent
	# interface is harmless, a dropped one would leave it unclamped for good
	while IFS= read -r i; do
		m=""
		[[ "$i" == *=* ]] && m=${i#*=}
		i=${i%%=*}
		[[ -n "$i" && -z "${wantif[$i]+x}" ]] || continue
		if [[ -e "$(bt_sys_net)/$i" ]]; then
			m=$(_bt_if_mtu "$i")
		elif ! _bt_if_expected "$i"; then
			continue
		fi
		wantif[$i]=""
		is_uint "$m" && ((m < 1500)) && wantif[$i]=$m
	done < <(bt_mss_specs "$(bt_path "$BT_F_MSS")")
	if ((${#wantif[@]} == 0)); then
		# auto: nothing to say when there is nothing to clamp
		[[ "$BT_MSS" == 1 ]] && _bt_note "--mss-clamp: no tunnel interface with mtu < 1500 and no packet tunnel with a measured PMTU < 1500: nothing to clamp"
		return 0
	fi
	if [[ "$BT_MSS" == auto ]]; then
		if ! fwd=$(_bt_forwarding_active); then
			_bt_note "$lbl: $(printf '%s ' "${!wantif[@]}")has mtu/PMTU < 1500 but this host forwards nothing (net.ipv4.ip_forward=0, no NAT/FORWARD rules): not clamped (--mss-clamp forces it)"
			return 0
		fi
	else
		fwd="--mss-clamp"
	fi
	if ! have nft; then
		_bt_note "$lbl: nft is not installed (apt-get install nftables): nothing clamped"
		return 0
	fi
	if ! has_systemd; then
		_bt_note "$lbl: needs systemd to keep the table across reboots: skipped"
		return 0
	fi
	BT_MSS_ON=1
	mapfile -t BT_MSS_IFS < <(for i in "${!wantif[@]}"; do bt_mss_spec "$i" "${wantif[$i]}"; done | sort)
	local cur=""
	[[ -r "$(bt_path "$BT_F_MSS")" ]] && cur=$(grep -v '^#' "$(bt_path "$BT_F_MSS")")
	if [[ "$cur" != "$(bt_mss_render "${BT_MSS_IFS[@]}" | grep -v '^#')" ]] ||
		! _bt_mss_live_ok "${!wantif[@]}" || ! qz_svc_enabled "$BT_MSS_UNIT"; then
		BT_MSS_WRITE=1
		_bt_action "TCP MSS clamp (nftables table $BT_MSS_TABLE via $BT_MSS_UNIT; $fwd) on: $(bt_mss_describe "${BT_MSS_IFS[@]}")"
	fi
	return 0
}

_bt_apply_mss() {
	((BT_MSS_WRITE)) || return 0
	bt_mss_render "${BT_MSS_IFS[@]}" | qz_write_file "$(bt_path "$BT_F_MSS")" 0644 || return 1
	_bt_mss_unit_text | qz_write_file "$(bt_path "$BT_UNIT_DIR/$BT_MSS_UNIT")" 0644 || return 1
	if ! run_to 10 nft -c -f "$(bt_path "$BT_F_MSS")" 2>/dev/null; then
		log_error "nft rejected $BT_F_MSS (syntax check)"
		return 1
	fi
	run_to 60 systemctl daemon-reload || return 1
	qz_svc enable "$BT_MSS_UNIT" || return 1
	# The file replaces the table in one nft transaction: the clamps of the
	# other tunnels on this host never disappear, not even for a moment. The
	# unit (a oneshot) is only started, never restarted: its ExecStop would
	# delete the table first.
	if ! run_to 30 nft -f "$(bt_path "$BT_F_MSS")" || ! run_to 30 systemctl start "$BT_MSS_UNIT"; then
		log_error "$BT_F_MSS could not be loaded"
		return 1
	fi
	log_ok "TCP MSS clamp active on $(bt_mss_describe "${BT_MSS_IFS[@]}") (table $BT_MSS_TABLE)"
}

backhaul_plan() {
	_bt_args "$@"
	audit_collect "$BT_WINDOW"
	_bt_reset
	local id
	for id in "${BH_IDS[@]}"; do _bt_plan_tunnel "$id"; done
	_bt_plan_dropins
	((BT_NO_IDLE)) || _bt_plan_idle
	_bt_plan_lock
	_bt_plan_mss
	BT_PLANNED=1
	_bt_print_plan
	((${#BT_ACTIONS_L[@]})) && return 0
	return 10
}

_bt_print_plan() {
	local id c s
	printf '\n%s%s qzop %s - Phase 4 tunnel plan (%s)%s\n' "$C_BOLD" "$QZ_HR" "$QZOP_VERSION" "$QZ_MOD_MODE" "$C_RESET"
	if ((${#BT_LIST[@]} == 0)); then
		printf '  no Backhaul / Backhaul_Premium units or processes found\n'
		return 0
	fi
	printf '  %s%-26s %-14s %-12s %-15s %-15s %-8s %-10s %s%s\n' "$C_BOLD" TUNNEL "MODE/TRANSP" VERDICT IFACE PEER PMTU "MTU cfg/if" "-> MTU" "$C_RESET"
	for id in "${BT_LIST[@]}"; do
		case "${BT_ACT[$id]}" in lower | raise) c=$C_YELLOW ;; keep) c=$C_GREEN ;; *) c=$C_DIM ;; esac
		printf '  %-26s %-14s %-12s %-15s %-15s %-8s %-10s %s%s%s\n' "${id:0:26}" \
			"${BT_SEC[$id]:0:6}/${BH[$id/cfg/transport]:-?}" "${BT_VERD[$id]:-?}" "${BT_IF[$id]:--}" \
			"${BT_PEER[$id]:--}" "${BT_PMTU[$id]:--}" "${BT_CUR[$id]:--}/${BT_IFMTU[$id]:--}" \
			"$c" "${BT_ACT[$id]} ${BT_NEW[$id]}" "$C_RESET"
		printf '  %s  %s%s\n' "$C_DIM" "${BT_WHY[$id]:-}" "$C_RESET"
	done
	if ((${#BT_RESTART[@]})); then
		printf '\n  %sRestart order%s (one at a time, idle first, busiest LIVE last):' "$C_BOLD" "$C_RESET"
		for id in $(_bt_restart_order); do printf ' %s' "${BH[$id/unit]}"; done
		printf '\n'
	fi
	# MSS clamping: suggest only
	local rules="" sug=0
	local im
	for id in "${BT_LIST[@]}"; do
		[[ -n "${BT_IF[$id]}" ]] || continue
		im=${BT_IFMTU[$id]:-}
		if ! is_uint "$im" || ((im >= 1500)); then
			[[ "${BT_CLASS[$id]}" == packet ]] || continue
			is_uint "${BT_PMTU[$id]}" && ((BT_PMTU[$id] >= 1500)) && continue
		fi
		((BT_MSS_ON)) && continue # qzop's own clamp handles it (see Actions)
		[[ -n "$rules" ]] || rules=$(_bt_mss_rules)
		if ! bt_has_mss "${BT_IF[$id]}" <<<"$rules"; then
			((sug++)) || printf '\n  %sTCP MSS clamping%s (suggestion only: qzop never edits your firewall rules; --mss-clamp adds its own table)\n' "$C_BOLD" "$C_RESET"
			printf '  %s? %s: PMTU %s, mtu %s. If forwarded TCP over it stalls, add (or use --mss-clamp):%s\n' "$C_DIM" "${BT_IF[$id]}" "${BT_PMTU[$id]:-?}" "${im:-?}" "$C_RESET"
			printf '      iptables -t mangle -A FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n' "${BT_IF[$id]}"
		fi
	done
	if ((${#BT_DROP[@]})); then
		printf '\n  %sLimitNOFILE%s' "$C_BOLD" "$C_RESET"
		for s in $(printf '%s\n' "${!BT_DROP[@]}" | sort); do printf '  %s: %s' "$s" "${BT_DROP[$s]}"; done
		printf '\n'
	fi
	printf '\n  %sActions%s\n' "$C_BOLD" "$C_RESET"
	if ((${#BT_ACTIONS_L[@]})); then
		for s in "${BT_ACTIONS_L[@]}"; do printf '  %s~%s %s\n' "$C_YELLOW" "$C_RESET" "$s"; done
	else
		printf '  %s= nothing: mtu, drop-ins and limits already match the evidence%s\n' "$C_DIM" "$C_RESET"
	fi
	for id in "${BT_IDLE[@]}"; do printf '  %s! %s: %s%s\n' "$C_DIM" "${BH[$id/unit]}" "${BT_IDLE_WHY[$id]}" "$C_RESET"; done
	for s in "${BT_NOTES[@]}"; do printf '  %s! %s%s\n' "$C_DIM" "$s" "$C_RESET"; done
	return 0
}

_bt_restart_order() {
	local id
	for id in "${BT_RESTART[@]}"; do
		printf '%s\t%s\t%s\n' "$id" "${BT_VERD[$id]:-UNKNOWN}" "${BT_BPS[$id]:-0}"
	done | bt_order
}

# ===========================================================================
# Apply
# ===========================================================================
# Replace FILE's content atomically, keeping its mode/owner (same-dir rename).
_bt_atomic_replace() { # FILE NEWCONTENT_FILE
	local f=$1 src=$2 tmp
	tmp="${f%/*}/.${f##*/}.qzop-tmp.$$"
	cp -p -- "$f" "$tmp" || return 1
	if ! cat -- "$src" >"$tmp"; then
		rm -f -- "$tmp"
		return 1
	fi
	sync -f "$tmp" 2>/dev/null || true
	mv -fT -- "$tmp" "$f"
}

_bt_patch_mtu() { # ID
	local id=$1 f=${BT_CFGR[$1]} tmp d
	tmp=$(mktemp)
	if ! bt_toml_set_mtu "$f" "${BT_MSEC[$id]:-${BT_SEC[$id]}}" "${BT_NEW[$id]}" >"$tmp"; then
		rm -f -- "$tmp"
		log_error "$f: 'mtu' line vanished since the plan"
		return 1
	fi
	# keep a missing final newline missing
	if [[ -s "$f" && -n "$(tail -c1 -- "$f")" ]]; then truncate -s -1 -- "$tmp"; fi
	d=$(bt_diff_lines "$f" "$tmp")
	if [[ "$d" != 1 ]]; then
		rm -f -- "$tmp"
		log_error "$f: refusing an edit that changes $d line(s)"
		return 1
	fi
	_bt_atomic_replace "$f" "$tmp" || {
		rm -f -- "$tmp"
		return 1
	}
	rm -f -- "$tmp"
	log_ok "$f: mtu ${BT_CUR[$id]} -> ${BT_NEW[$id]} (1 line, comments/tokens untouched)"
}

# Wait until the unit is back: active, a new main pid, its interface UP
# with MTU = WANT. Prints the interface name.
_bt_wait_up() { # UNIT OLDPID IFACE WANT
	local u=$1 old=$2 ifc=$3 want=$4 i pid cand
	for ((i = 0; i < BT_HEALTH_WAIT; i++)); do
		if qz_svc_active "$u"; then
			pid=$(_bt_unit_pid "$u")
			if [[ -n "$pid" && "$pid" != "$old" ]]; then
				cand=$(mx_pid_tun_ifaces "$pid" | head -n1)
				[[ -n "$cand" ]] || cand=$ifc
				if [[ -e "/sys/class/net/$cand" ]] && _bt_if_up "$cand" && [[ "$(_bt_if_mtu "$cand")" == "$want" ]]; then
					printf '%s\n' "$cand"
					return 0
				fi
			fi
		fi
		sleep 1
	done
	return 1
}

# Traffic resumed: both counters move within BT_TRAFFIC_WAIT seconds.
_bt_wait_traffic() { # IFACE
	local i r0 t0 r t
	read -r r0 t0 <<<"$(_bt_if_bytes "$1")"
	for ((i = 0; i < BT_TRAFFIC_WAIT; i++)); do
		sleep 1
		read -r r t <<<"$(_bt_if_bytes "$1")"
		if ((r > r0 && t > t0)); then
			echo "rx +$((r - r0)) B, tx +$((t - t0)) B in $((i + 1)) s"
			return 0
		fi
	done
	return 1
}

# bt_fatal_count <<< "journal lines" -> number of lines that mean the tunnel
# process is broken (not the routine "dial failed, retrying" of a client
# whose peer restarts at the same moment)
bt_fatal_count() {
	grep -ciE '(^|[^[:alnum:]_])(panic|fatal|segfault|segmentation fault|core dumped|sigsegv)([^[:alnum:]_]|$)|address already in use|bind: permission denied|too many open files|cannot allocate memory|invalid (config|toml)|toml: ' || true
}

# Fatal journal lines of UNIT since EPOCH (0 without systemd/journal)
_bt_journal_fatal() { # UNIT EPOCH
	if ! has_systemd || ! have journalctl; then
		echo 0
		return 0
	fi
	run_to 10 journalctl -q -u "$1" --since "@$2" -o cat --no-pager 2>/dev/null | bt_fatal_count
}

# Put one tunnel back right away (its TOML from the snapshot + restart), so a
# failed gate never leaves it down, and no other tunnel is involved.
_bt_revert_one() { # ID REASON
	local id=$1 u=${BH[$1/unit]} f=${BT_CFGR[$1]} src
	src="$QZOP_BACKUP_ROOT/$QZOP_LAST_SNAPSHOT/files$f"
	if [[ -f "$src" ]] && _bt_atomic_replace "$f" "$src"; then
		log_warn "$f: original restored from snapshot $QZOP_LAST_SNAPSHOT"
	else
		log_error "$f: could not restore from the snapshot (qzop --rollback $QZOP_LAST_SNAPSHOT)"
	fi
	local how="back on its original mtu ${BT_CUR[$id]}"
	if qz_svc restart "$u" && _bt_wait_up "$u" "" "${BT_IF[$id]}" "${BT_CUR[$id]}" >/dev/null; then
		log_warn "$u restarted on its original mtu ${BT_CUR[$id]}"
	else
		how="DOWN on its original config too (journalctl -u $u -n 50)"
		log_error "$u did not come back on its original config: check 'journalctl -u $u -n 50'"
	fi
	qz_sysctl_reassert "$u"
	BT_REVERTED+=("$u: $2, $how")
	BT_ACT[$id]=reverted BT_NEW[$id]=${BT_CUR[$id]}
	return 0
}

# Every other tunnel on the host stays as it is: the run ends "partial", not
# with a rollback that would restart healthy tunnels or drop their MSS clamp.
_bt_partial() {
	((${#BT_REVERTED[@]})) || return 0
	local r out=""
	for r in "${BT_REVERTED[@]}"; do out+="${out:+; }$r"; done
	QZ_MOD_PARTIAL=$out
	return 0
}

_bt_restart_one() { # ID
	local id=$1 u=${BH[$1/unit]} ifc=${BT_IF[$1]} oldpid newif txq tr t0 pid nf
	oldpid=$(_bt_unit_pid "$u")
	txq=$(_bt_if_txq "$ifc")
	t0=$(date +%s)
	log_info "restarting $u (${BT_VERD[$id]:-?}, mtu ${BT_CUR[$id]}$([[ "${BT_CUR[$id]}" == "${BT_NEW[$id]}" ]] || echo " -> ${BT_NEW[$id]}")) ..."
	if ! qz_svc restart "$u"; then
		log_error "$u: restart failed"
		return 1
	fi
	if ! newif=$(_bt_wait_up "$u" "$oldpid" "$ifc" "${BT_NEW[$id]}"); then
		log_error "$u: not back within ${BT_HEALTH_WAIT}s (active: $(qz_svc_active "$u" && echo yes || echo no), $ifc mtu $(_bt_if_mtu "$ifc"), want ${BT_NEW[$id]})"
		return 1
	fi
	BT_IF[$id]=$newif
	# Backhaul_Premium (auto_tuning = true) has just applied its own kernel
	# profile over 99-qzop-net.conf: put the measured values back at once
	qz_sysctl_reassert "$u"
	# the recreated interface starts at the kernel default queue length;
	# give it back what it had (Phase 2's udev rule normally does this)
	if is_uint "$txq" && [[ "$(_bt_if_txq "$newif")" != "$txq" ]]; then
		if run_to 5 ip link set dev "$newif" txqueuelen "$txq"; then
			log_ok "$newif: txqueuelen $txq restored"
		fi
	fi
	if is_uint "$txq" && is_uint "$(_bt_if_txq "$newif")" && (($(_bt_if_txq "$newif") < txq)); then
		log_error "$u: $newif txqueuelen $(_bt_if_txq "$newif") < $txq and could not be restored"
		return 1
	fi
	pid=$(_bt_unit_pid "$u")
	# Health gate = the process stays up on the new config, the device keeps
	# the new MTU, and the journal shows no fatal error. User traffic is
	# evidence when it comes back, but a quiet window (off-peak, clients
	# reconnecting slowly) is not a reason to roll a good change back.
	tr=""
	if [[ "${BT_VERD[$id]}" == LIVE ]]; then
		tr=$(_bt_wait_traffic "$newif") || tr=""
	else
		sleep "$BT_SETTLE"
	fi
	if ! qz_svc_active "$u" || [[ "$(_bt_unit_pid "$u")" != "$pid" ]]; then
		log_error "$u: did not stay up after the restart (pid $pid -> $(_bt_unit_pid "$u"))"
		return 1
	fi
	# once more after the settle window: a profile applied late in start-up
	qz_sysctl_reassert "$u"
	if [[ "$(_bt_if_mtu "$newif")" != "${BT_NEW[$id]}" ]] || ! _bt_if_up "$newif"; then
		log_error "$u: $newif lost its state (mtu $(_bt_if_mtu "$newif"), want ${BT_NEW[$id]})"
		return 1
	fi
	nf=$(_bt_journal_fatal "$u" "$t0")
	if is_uint "$nf" && ((nf > 0)); then
		log_error "$u: $nf fatal line(s) in its journal since the restart (journalctl -u $u --since @$t0)"
		return 1
	fi
	if [[ -n "$tr" ]]; then
		log_ok "$u: $newif UP, mtu ${BT_NEW[$id]}, journal clean, traffic flowing ($tr)"
	elif [[ "${BT_VERD[$id]}" == LIVE ]]; then
		log_warn "$u: $newif UP, mtu ${BT_NEW[$id]}, journal clean; no user traffic within ${BT_TRAFFIC_WAIT}s (quiet window): accepted, not rolled back"
	else
		log_ok "$u: $newif UP, mtu ${BT_NEW[$id]}, journal clean (was ${BT_VERD[$id]:-idle})"
	fi
	return 0
}

_bt_ask_idle() { # ID -> rc 0 = disable
	local ans=""
	printf '\n%s is IDLE-BURNING: %s\n' "${BH[$1/unit]}" "${BT_IDLE_WHY[$1]}" >/dev/tty
	qz_drop_typed </dev/tty
	read -r -p "Disable it now (systemctl disable --now)? [y/N] " ans </dev/tty || return 1
	[[ "$ans" =~ ^([yY]|[yY][eE][sS])$ ]]
}

_bt_write_state() {
	local id f
	f=$(bt_path "$BT_F_STATE")
	mkdir -p -- "${f%/*}"
	{
		printf '# Generated by qzop %s (Phase 4) %(%Y-%m-%dT%H:%M:%S%z)T. Read by "qzop --tune-tunnels --verify".\n' "$QZOP_VERSION" -1
		printf '# unit\tconfig\tsection\tiface\ttransport\tpeer\tpmtu\toverhead\tmtu_before\tmtu_after\ttxq\tverdict\taction\n'
		for id in "${BT_LIST[@]}"; do
			[[ "${BH[$id/unit]:-}" == *.service ]] || continue
			printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "${BH[$id/unit]}" "${BT_CFGR[$id]:--}" \
				"${BT_MSEC[$id]:-${BT_SEC[$id]:--}}" "${BT_IF[$id]:--}" "${BH[$id/cfg/transport]:--}" "${BT_PEER[$id]:--}" \
				"${BT_PMTU[$id]:--}" "${BT_OVH[$id]:--}" "${BT_CUR[$id]:--}" "${BT_NEW[$id]:--}" \
				"${BT_TXQ[$id]:--}" "${BT_VERD[$id]:--}" "${BT_ACT[$id]:--}"
		done
	} | qz_write_file "$f" 0644
}

# ---------------------------------------------------------------------------
# Opt-in: --lock-sysctl. The keys Backhaul_Premium's auto_tuning overwrites are
# made read-only for that one unit's processes (a private read-only bind mount
# of three /proc/sys files): the write fails at its source. The host, every
# other tunnel and qzop's hook ("+") still write them. OFF by default: a
# binary that treats the refused write as fatal would not start, so it is one
# unit per run, one health-gated restart, and it undoes itself.
# ---------------------------------------------------------------------------
BT_LOCK_DROPIN=99-qzop-lock.conf
BT_LOCK_KEYS="net.ipv4.tcp_congestion_control net.core.rmem_max net.core.wmem_max"
_bt_lock_file() { bt_path "$BT_UNIT_DIR/$1.d/$BT_LOCK_DROPIN"; } # UNIT
_bt_lock_text() {
	local k p=""
	for k in $BT_LOCK_KEYS; do p+=" -/proc/sys/${k//.//}"; done
	printf '# Generated by qzop %s: opt-in, qzop --tune-tunnels --only %s --lock-sysctl\n' "$QZOP_VERSION" "$1"
	printf '# This unit can read but not change these keys. Undo: --unlock-sysctl.\n'
	printf '[Service]\nReadOnlyPaths=%s\n' "${p# }"
}
# _bt_lock_live PID -> how many of the keys are read-only for that process
_bt_lock_live() {
	local k n=0
	for k in $BT_LOCK_KEYS; do
		awk -v p="/proc/sys/${k//.//}" '$5 == p && $6 ~ /(^|,)ro(,|$)/ { f = 1 } END { exit !f }' "/proc/$1/mountinfo" 2>/dev/null && n=$((n + 1))
	done
	echo "$n"
}

_bt_plan_lock() {
	[[ -n "$BT_LOCK" ]] || return 0
	local i id="" f cfg
	for i in "${BH_IDS[@]}"; do [[ "${BH[$i/unit]:-}" == "$BT_ONLY" ]] && id=$i; done
	[[ -n "$id" ]] || die "--${BT_LOCK}-sysctl: no Backhaul unit named $BT_ONLY here" 2
	has_systemd || die "--${BT_LOCK}-sysctl needs systemd" 2
	f=$(_bt_lock_file "$BT_ONLY")
	if [[ "$BT_LOCK" == unlock ]]; then
		if [[ -f "$f" ]]; then
			BT_LOCK_ID=$id
			_bt_action "$BT_ONLY: remove $BT_LOCK_DROPIN (no restart: the lock is gone at the tunnel's next restart)"
		fi
		return 0
	fi
	if [[ -f "$f" && "$(_bt_sig "$f")" == "$(_bt_lock_text "$BT_ONLY" | _bt_sig -)" ]] &&
		[[ "$(_bt_lock_live "${BH[$id/pid]:-0}")" == 3 ]]; then
		return 0
	fi
	if [[ "${BH[$id/active]:-}" != active || -z "${BT_IF[$id]:-}" ]]; then
		_bt_note "$BT_ONLY: not running with an interface: a lock could not be health-checked, nothing changed"
		return 0
	fi
	cfg=${BT_CFGR[$id]:-}
	if [[ -r "$cfg" ]] && ! grep -Eq '^[[:space:]]*auto_tuning[[:space:]]*=[[:space:]]*true' "$cfg"; then
		_bt_note "$BT_ONLY: its config does not say auto_tuning = true: it may not write these keys at all"
	fi
	BT_LOCK_ID=$id
	_bt_action "$BT_ONLY: $BT_LOCK_DROPIN (read-only for this unit: ${BT_LOCK_KEYS// /, }), ONE restart of this tunnel, gate on ${BT_IF[$id]}, undone if it is not healthy"
}

_bt_apply_lock() { # ID
	local id=$1 u=${BH[$1/unit]} f mtu pid n why=""
	f=$(_bt_lock_file "$u")
	if [[ "$BT_LOCK" == unlock ]]; then
		rm -f -- "$f"
		run_to 60 systemctl daemon-reload || true
		log_ok "$u: $BT_LOCK_DROPIN removed; the running process drops the lock at its next restart"
		return 0
	fi
	_bt_lock_text "$u" | qz_write_file "$f" 0644 || {
		BT_REVERTED+=("$u: the lock drop-in could not be written, tunnel not restarted")
		return 0
	}
	run_to 60 systemctl daemon-reload || true
	mtu=$(_bt_if_mtu "${BT_IF[$id]}")
	BT_CUR[$id]=$mtu BT_NEW[$id]=$mtu
	if ! _bt_restart_one "$id"; then
		why="did not pass its health gate with the lock"
	else
		pid=$(_bt_unit_pid "$u")
		n=$(_bt_lock_live "${pid:-0}")
		[[ "$n" == 3 ]] || why="is up, but only $n of 3 keys are read-only for it"
	fi
	if [[ -z "$why" ]]; then
		log_ok "$u: ${BT_LOCK_KEYS// /, } are read-only for this tunnel now (pid $pid), every other unit is as before"
		return 0
	fi
	log_warn "$u $why: taking the lock off again"
	rm -f -- "$f"
	run_to 60 systemctl daemon-reload || true
	if qz_svc restart "$u" && _bt_wait_up "$u" "" "${BT_IF[$id]}" "$mtu" >/dev/null; then
		log_warn "$u: running again without the lock"
		BT_REVERTED+=("$u $why: lock removed, running again as before (fallback: auto_tuning = false in its config)")
	else
		log_error "$u did not come back without the lock either: journalctl -u $u -n 50"
		BT_REVERTED+=("$u $why: lock removed, tunnel DOWN (journalctl -u $u -n 50)")
	fi
	return 0
}

backhaul_apply() {
	((BT_PLANNED)) || backhaul_plan "$@" || true
	local id u decided=()
	# consent first, so nothing is restarted while a question is open
	for id in "${BT_IDLE[@]}"; do
		if ((BT_CLEAN)) || { ((BT_ASK)) && _bt_ask_idle "$id"; }; then
			decided+=("$id")
		else
			log_info "${BH[$id/unit]}: kept (not confirmed)"
		fi
	done

	# 1) drop-ins: daemon-reload only, never a restart
	for u in "${BT_DROPINS[@]}"; do
		_bt_dropin_text "$u" | qz_write_file "$(bt_path "$BT_UNIT_DIR/$u.d/$BT_DROPIN")" 0644 || {
			log_error "$u: could not write the drop-in"
			return 1
		}
		log_ok "$u: drop-in written (LimitNOFILE=$BT_NOFILE$(ra_hook_wanted && echo ', start hook'))"
	done
	if ((BT_TPL_WRITE)); then
		ra_template_text "$(qz_bin)" | qz_write_file "$(bt_path "$BT_UNIT_DIR/$RA_TEMPLATE")" 0644 || {
			log_error "could not write $RA_TEMPLATE"
			return 1
		}
		log_ok "$RA_TEMPLATE written"
	fi
	if ((${#BT_DROPINS[@]} || BT_TPL_WRITE)) && has_systemd; then
		run_to 60 systemctl daemon-reload || {
			log_error "systemctl daemon-reload failed"
			return 1
		}
	fi
	local pid
	for pid in "${BT_LIVE_PIDS[@]}"; do
		if run_to 5 prlimit --pid "$pid" --nofile="$BT_NOFILE:$BT_NOFILE"; then
			log_ok "pid $pid: open files -> $BT_NOFILE (live)"
		else
			log_warn "pid $pid: prlimit refused (kept until its next restart)"
		fi
	done

	# opt-in lock: this one unit, nothing else in the same run
	if [[ -n "$BT_LOCK_ID" ]]; then
		_bt_apply_lock "$BT_LOCK_ID"
		_bt_partial
		return 0
	fi

	# 1b) MSS clamp (own nftables table; no tunnel restart)
	_bt_apply_mss || return 1

	# 2) mtu: one tunnel at a time, each gated before the next is touched
	#    A failed gate undoes that tunnel alone and stops there: the ones
	#    already done passed their own gate and stay, the rest is not touched.
	local stop=0
	for id in $(_bt_restart_order); do
		[[ " ${decided[*]} " == *" $id "* ]] && continue # disabled below instead
		if ((stop)); then
			log_warn "${BH[$id/unit]}: not touched after the failure above (mtu stays ${BT_CUR[$id]})"
			BT_ACT[$id]=deferred BT_NEW[$id]=${BT_CUR[$id]}
			continue
		fi
		if ! _bt_patch_mtu "$id"; then
			BT_REVERTED+=("${BH[$id/unit]}: its config could not be edited, not restarted")
			BT_ACT[$id]=deferred BT_NEW[$id]=${BT_CUR[$id]} stop=1
		elif ! _bt_restart_one "$id"; then
			_bt_revert_one "$id" "the new mtu ${BT_NEW[$id]} failed its health gate"
			stop=1
		fi
	done

	# 3) idle tunnels the user agreed to stop
	for id in "${decided[@]}"; do
		u=${BH[$id/unit]}
		if run_to 60 systemctl disable --now "$u"; then
			log_ok "$u disabled and stopped (IDLE-BURNING; undo: qzop --rollback <snapshot>)"
			BT_ACT[$id]=disabled
		else
			log_error "$u: disable --now failed"
			BT_REVERTED+=("$u: could not be disabled")
		fi
	done
	# converge changes no mtu: what is on record about an earlier change stays
	if ((!QZ_CONVERGE)) || [[ ! -f "$(bt_path "$BT_F_STATE")" ]]; then _bt_write_state; fi
	_bt_partial
	return 0
}

# ===========================================================================
# Verify (closed loop) + Before/After table
# ===========================================================================
_BT_FAIL=0 _BT_WARN=0
# A FAIL inside a unit's block belongs to that unit alone (_BT_VID = its id);
# everything else (the shared MSS table) counts in _BT_FAIL_HOST.
_BT_VID="" _BT_FAIL_HOST=0
declare -gA _BT_FAIL_IDS=()
_bt_vrow() { # CHECK BEFORE AFTER STATUS [detail]
	local c=$C_GREEN
	case "$4" in
	FAIL)
		c=$C_RED
		_BT_FAIL=$((_BT_FAIL + 1))
		if [[ -n "$_BT_VID" ]]; then _BT_FAIL_IDS[$_BT_VID]=1; else _BT_FAIL_HOST=$((_BT_FAIL_HOST + 1)); fi
		;;
	WARN)
		c=$C_YELLOW
		_BT_WARN=$((_BT_WARN + 1))
		;;
	SKIP | INFO) c=$C_DIM ;;
	esac
	printf '  %-30s %-16s %-24s %s%-4s%s %s\n' "${1:0:30}" "${2:0:16}" "${3:0:24}" "$c" "$4" "$C_RESET" "${5:-}"
}

# MSS clamp rows (only when qzop manages the table)
_bt_verify_mss() {
	local f i live sev=FAIL
	f=$(bt_path "$BT_F_MSS")
	[[ -f "$f" ]] || return 0
	# a clamp this run did not write is not its failure
	[[ "$QZ_MOD_MODE" == apply ]] && ((!BT_MSS_WRITE)) && sev=WARN
	if ! have nft || ! has_systemd; then
		_bt_vrow "TCP MSS clamp ($BT_MSS_TABLE)" "-" "unverifiable" SKIP "nft/systemd missing"
		return 0
	fi
	live=$(run_to 10 nft list table "$BT_MSS_TABLE" 2>/dev/null || true)
	if [[ -z "$live" ]]; then
		_bt_vrow "TCP MSS clamp ($BT_MSS_TABLE)" "-" "table missing" "$sev" "systemctl restart $BT_MSS_UNIT"
		return 0
	fi
	while IFS= read -r i; do
		[[ -n "$i" ]] || continue
		local set
		set=$(sed -n "s/.*oifname \"$i\".*maxseg size set \([0-9a-z ]*\)$/\1/p" <<<"$live" | head -n1)
		if [[ -n "$set" ]]; then
			_bt_vrow "  MSS clamp $i" "-" "MSS ${set} (nft)" OK "$(is_uint "$set" && echo "mtu $(_bt_if_mtu "$i") now")"
		else
			_bt_vrow "  MSS clamp $i" "-" "rule missing" "$sev" "table $BT_MSS_TABLE drifted"
		fi
	done < <(bt_mss_ifaces "$f")
	if qz_svc_enabled "$BT_MSS_UNIT"; then
		_bt_vrow "  $BT_MSS_UNIT" "-" "enabled (boot)" OK
	else
		_bt_vrow "  $BT_MSS_UNIT" "-" "not enabled" "$sev" "the clamp would be gone after a reboot"
	fi
}

# What a problem on a unit means here:
#   apply   FAIL only for a unit this run restarted; any other tunnel cannot
#           have been broken by it, so its state is reported (WARN) and never
#           rolls back the tunnels that are fine
#   verify  FAIL for a unit whose mtu qzop manages
_bt_sev() { # ID STATE_ACTION
	if [[ "$QZ_MOD_MODE" == apply ]]; then
		if [[ " ${BT_RESTART[*]} " == *" $1 "* && "${BT_ACT[$1]:-}" =~ ^(lower|raise)$ ]]; then echo FAIL; else echo WARN; fi
	elif [[ "$2" =~ ^(lower|raise)$ ]]; then
		echo FAIL
	else
		echo WARN
	fi
}

# _bt_unit_sev ID UNIT VERDICT VERDICT_BEFORE -> "SEV<TAB>detail" for a unit
# that is STALLED / FAILED / CRASH-LOOP now
_bt_unit_sev() {
	local id=$1 u=$2 v=$3 b=${4:-} act=${BH[$1/active]:-}
	if [[ "${BH[$id/enabled]:-}" =~ ^(disabled|masked) ]]; then
		printf 'INFO\tdisabled unit, not running: ignored\n'
	elif [[ -n "${BH[$id/collides]:-}" ]]; then
		printf 'WARN\tleftover unit: %s belongs to the running %s (consider: systemctl disable %s)\n' "${BH[$id/collides]%% *}" "${BH[$id/collides]##* }" "$u"
	elif [[ "$v" == CRASH-LOOP && "$act" == active && "${BH[$id/sub]:-}" == running ]]; then
		printf 'WARN\t%s restarts since boot, running now\n' "${BH[$id/restarts]:-?}"
	elif [[ "$QZ_MOD_MODE" == apply ]]; then
		if [[ "$(_bt_sev "$id" "")" == FAIL ]]; then
			printf 'FAIL\tjournalctl -u %s -n 50\n' "$u"
		else
			printf 'WARN\tnot changed by this run%s: journalctl -u %s -n 50\n' "$([[ "$b" == "$v" ]] && echo " ($v before it, too)")" "$u"
		fi
	elif [[ -z "$b" || "$b" == - || "$b" == "$v" || "$b" =~ ^(STALLED|FAILED|CRASH-LOOP)$ ]]; then
		printf 'WARN\talready in trouble when qzop looked at it: journalctl -u %s -n 50\n' "$u"
	else
		printf 'FAIL\tjournalctl -u %s -n 50\n' "$u"
	fi
}

backhaul_verify() {
	[[ "$QZ_MOD_MODE" == verify ]] && _bt_args "$@"
	_BT_FAIL=0 _BT_WARN=0 _BT_VID="" _BT_FAIL_HOST=0 _BT_FAIL_IDS=()
	# fresh discovery: restarted tunnels have new pids (and maybe interfaces)
	BH_IDS=() BH=()
	audit_collect "$BT_WINDOW" >/dev/null
	local -A st_if=() st_mb=() st_ma=() st_txq=() st_verd=() st_act=() st_sec=()
	local f u cfg sec ifc tr peer pmtu ovh mb ma txq verd act
	f=$(bt_path "$BT_F_STATE")
	if [[ -r "$f" ]]; then
		while IFS=$'\t' read -r u cfg sec ifc tr peer pmtu ovh mb ma txq verd act; do
			[[ -n "$u" && "$u" != \#* ]] || continue
			st_if[$u]=$ifc st_mb[$u]=$mb st_ma[$u]=$ma st_sec[$u]=$sec
			st_txq[$u]=$txq st_verd[$u]=$verd st_act[$u]=$act
		done <"$f"
	fi
	printf '\n%s%s qzop %s - Phase 4 tunnel verify%s\n' "$C_BOLD" "$QZ_HR" "$QZOP_VERSION" "$C_RESET"
	printf '  %s%-30s %-16s %-24s %-4s %s%s\n' "$C_BOLD" CHECK BEFORE "AFTER (live)" STAT DETAIL "$C_RESET"
	if ((${#BH_IDS[@]} == 0)); then
		_bt_vrow "backhaul tunnels" "-" "none found" SKIP
		printf '\n'
		log_ok "tunnel verify: nothing to check"
		return 0
	fi
	local id v ia nm cm want pid nf rules="" sev us ud
	for id in "${BH_IDS[@]}"; do
		_BT_VID=$id
		u=${BH[$id/unit]:-$id}
		[[ -n "$BT_ONLY" && "$u" != "$BT_ONLY" ]] && continue
		v=$(m_get "backhaul/$id/verdict")
		ia=${BH[$id/active]:-unknown}
		act=${st_act[$u]:-}
		# --- unit state ------------------------------------------------------
		if [[ "$act" == disabled ]]; then
			if qz_svc_active "$u" || qz_svc_enabled "$u"; then
				_bt_vrow "$u" "IDLE-BURNING" "$ia / $(qz_svc_enabled "$u" && echo enabled || echo disabled)" FAIL "disabled by qzop but running/enabled again"
			else
				_bt_vrow "$u" "IDLE-BURNING" "inactive / disabled" OK "disabled with consent"
			fi
			continue
		fi
		case "$v" in
		LIVE | IDLE | IDLE-BURNING | UNKNOWN)
			_bt_vrow "$u" "${st_verd[$u]:-$v}" "$ia, $v" "$([[ $v == IDLE-BURNING ]] && echo WARN || echo OK)" \
				"$([[ ${st_verd[$u]:-} == LIVE && $v != LIVE ]] && echo "was LIVE: quiet now")"
			[[ "${st_verd[$u]:-}" == LIVE && "$v" != LIVE ]] && _BT_WARN=$((_BT_WARN + 1))
			;;
		STALLED | FAILED | CRASH-LOOP)
			IFS=$'\t' read -r us ud <<<"$(_bt_unit_sev "$id" "$u" "$v" "${st_verd[$u]:-}")"
			_bt_vrow "$u" "${st_verd[$u]:--}" "$ia, $v" "$us" "$ud"
			;;
		*)
			if [[ "${st_verd[$u]:-}" =~ ^(LIVE|IDLE|IDLE-BURNING|UNKNOWN)$ ]]; then
				# (apply mode: only a unit this run restarted can be its fault)
				us=FAIL
				[[ "$QZ_MOD_MODE" == apply ]] && us=$(_bt_sev "$id" "")
				[[ "${BH[$id/enabled]:-}" =~ ^(disabled|masked) ]] && us=INFO
				_bt_vrow "$u" "${st_verd[$u]}" "$ia, $v" "$us" "was running when qzop looked at it"
			else
				_bt_vrow "$u" "${st_verd[$u]:--}" "$ia, $v" INFO "not running before either"
			fi
			;;
		esac
		# a unit that does not run has no interface of its own to judge
		sev=$(_bt_sev "$id" "$act")
		[[ "$ia" =~ ^(active|running)$ ]] || sev=WARN
		# --- mtu: config vs what qzop set vs the live interface --------------
		cfg=${BH[$id/config]:-}
		sec=${BH[$id/mode]:-}
		ifc=${BH[$id/ifaces]:-}
		ifc=${ifc%% *}
		cm=""
		if [[ "${BH[$id/config_state]:-}" == ok && "$sec" =~ ^(server|client)$ ]]; then
			# the section qzop edited ([tun] on Backhaul_Premium), else detect it
			if [[ "${st_sec[$u]:-}" =~ ^(tun|server|client)$ ]]; then
				cm=$(bt_toml_get "$cfg" "${st_sec[$u]}" mtu)
			else
				read -r _ cm <<<"$(bt_mtu_section "$cfg" "$sec" "$(_bt_if_mtu "${ifc:-none}")" || true)"
			fi
		fi
		want=${st_ma[$u]:-}
		[[ "$want" == - ]] && want=""
		if [[ -n "$want" && "${st_act[$u]:-}" =~ ^(lower|raise)$ ]]; then
			if [[ "$cm" == "$want" ]]; then
				_bt_vrow "  mtu (config)" "${st_mb[$u]}" "$cm" OK "set by qzop (PMTU-sized)"
			else
				_bt_vrow "  mtu (config)" "${st_mb[$u]}" "${cm:-none}" "$sev" "drift: qzop set $want"
			fi
		elif [[ -n "$cm" ]]; then
			_bt_vrow "  mtu (config)" "${st_mb[$u]:-$cm}" "$cm" INFO "${st_act[$u]:-not managed}"
		fi
		if [[ -n "$ifc" && -e "/sys/class/net/$ifc" ]]; then
			nm=$(_bt_if_mtu "$ifc")
			if ! _bt_if_up "$ifc"; then
				_bt_vrow "  $ifc" "-" "DOWN" "$sev" "interface is down"
			elif [[ -n "$cm" && "$nm" != "$cm" && ( -n "$want" || "${st_mb[$u]:-}" == "$nm" ) ]]; then
				_bt_vrow "  $ifc mtu" "${st_mb[$u]:--}" "$nm" "$sev" "config says $cm"
			else
				_bt_vrow "  $ifc UP, mtu" "${st_mb[$u]:--}" "$nm" OK
			fi
			txq=$(_bt_if_txq "$ifc")
			if is_uint "${st_txq[$u]:-}" && is_uint "$txq" && ((txq < st_txq[$u])); then
				_bt_vrow "  $ifc txqueuelen" "${st_txq[$u]}" "$txq" "$sev" "lower than when qzop looked at it"
			else
				_bt_vrow "  $ifc txqueuelen" "${st_txq[$u]:--}" "${txq:-?}" OK
			fi
			if [[ "$v" == LIVE ]]; then
				_bt_vrow "  $ifc traffic" "-" "$(human_rate "$(m_get "backhaul/$id/iface_bps")")" OK "${BT_WINDOW}s window"
			fi
			# MSS clamp: information only
			if [[ "$(bt_transport_class "${BH[$id/cfg/transport]:-}")" == packet* ]] && is_uint "$nm" && ((nm < 1500)); then
				[[ -n "$rules" ]] || rules=$(_bt_mss_rules)
				if bt_has_mss "$ifc" <<<"$rules"; then
					_bt_vrow "  $ifc TCP MSS clamp" "-" "present" OK
				else
					_bt_vrow "  $ifc TCP MSS clamp" "-" "none" INFO "suggested (see --dry-run), not applied"
				fi
			fi
		elif [[ -n "$want" && "$ia" == active ]]; then
			_bt_vrow "  interface" "${st_if[$u]:--}" "missing" "$sev" "the tunnel interface is gone"
		elif [[ -n "$want" ]]; then
			# a stopped/disabled unit has no TUN/GRE device; whether it SHOULD be
			# running is judged by the unit row above
			_bt_vrow "  interface" "${st_if[$u]:--}" "none" INFO "unit not running"
		fi
		# --- open files ------------------------------------------------------
		if [[ "$u" == *.service ]]; then
			nf=$(_bt_unit_nofile "$u")
			if [[ -f "$(bt_path "$BT_UNIT_DIR/$u.d/$BT_DROPIN")" ]]; then
				if ! has_systemd; then
					_bt_vrow "  LimitNOFILE" "${BT_NOFILE_BEFORE[$u]:--}" "$nf (files)" SKIP "systemd not running: read at boot"
				elif [[ "$nf" == "$BT_NOFILE" ]]; then
					_bt_vrow "  LimitNOFILE" "${BT_NOFILE_BEFORE[$u]:--}" "$nf" OK "drop-in loaded"
				else
					_bt_vrow "  LimitNOFILE" "${BT_NOFILE_BEFORE[$u]:--}" "${nf:-?}" WARN "another drop-in overrides $BT_DROPIN (systemctl cat $u)"
				fi
			fi
			pid=${BH[$id/pid]:-}
			if [[ -f "$(_bt_lock_file "$u")" ]]; then
				nf=$(_bt_lock_live "${pid:-0}")
				if [[ "$nf" == 3 ]]; then
					_bt_vrow "  kernel-settings lock" "-" "3 keys read-only" OK "opt-in, this unit only"
				else
					_bt_vrow "  kernel-settings lock" "-" "$nf of 3 keys" WARN "in effect from its next restart"
				fi
			fi
			if [[ -n "$pid" && -d "/proc/$pid" ]]; then
				nf=$(_bt_pid_nofile "$pid")
				if is_uint "${nf%% *}" && ((${nf%% *} >= BT_NOFILE)); then
					_bt_vrow "  pid $pid open files" "-" "${nf// //}" OK
				else
					_bt_vrow "  pid $pid open files" "-" "${nf// //}" WARN "raised at the next restart"
				fi
			fi
		fi
	done
	_BT_VID=""
	_bt_verify_mss
	printf '\n'
	# Per tunnel, never the whole host: a unit this run restarted and that is
	# not well now goes back alone; the others keep running untouched. Only
	# when no tunnel was changed is a host-level failure (MSS table) left to
	# the runner's rollback - it then has no tunnel to restart.
	if ((_BT_FAIL)) && [[ "$QZ_MOD_MODE" == apply ]]; then
		local changed=0
		for id in "${BT_RESTART[@]}"; do
			[[ "${BT_ACT[$id]:-}" =~ ^(lower|raise)$ ]] || continue
			if [[ -n "${_BT_FAIL_IDS[$id]:-}" ]]; then
				_bt_revert_one "$id" "not healthy after the restart"
			else
				changed=1
			fi
		done
		if ((changed || (_BT_FAIL_HOST == 0 && ${#BT_REVERTED[@]} > 0))); then
			((_BT_FAIL_HOST)) && BT_REVERTED+=("$BT_MSS_TABLE: the MSS clamp is not fully in effect, re-run qzop --tune-tunnels")
			((${#BT_REVERTED[@]})) || BT_REVERTED+=("$_BT_FAIL check(s) failed, see the table above")
			_bt_write_state
			_bt_partial
			return 0
		fi
	fi
	if ((_BT_FAIL)); then
		log_error "tunnel verify: $_BT_FAIL check(s) failed"
		return 1
	fi
	log_ok "tunnel verify: units, interfaces, mtu and limits in effect ($_BT_WARN warning(s))"
	return 0
}

#!/usr/bin/env bash
#
# Unit tests for modules/40-backhaul.sh: transport classes, PMTU -> mtu math,
# TOML mtu patching (comments, tokens, CRLF, commented keys, sections), the
# DF-ping PMTU search against a scripted fake `ping` (incl. a flaky path),
# IDLE-BURNING detection, restart ordering, MSS-clamp detection, and the
# per-tunnel planning gates with live probes stubbed. Touches only a temp dir.
#
# shellcheck disable=SC2034  # globals below are read by the sourced module
# shellcheck disable=SC2317,SC2329  # stub functions are called by the sourced module
set -euo pipefail

REPO=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
T=$(mktemp -d /tmp/qzop-unit.XXXXXX)
trap 'rm -rf -- "$T"' EXIT
pass=0 fail=0

ok() { pass=$((pass + 1)); }
eq() { # NAME GOT WANT
	if [[ "$2" == "$3" ]]; then
		ok
	else
		fail=$((fail + 1))
		printf 'FAIL %s: got [%s] want [%s]\n' "$1" "$2" "$3" >&2
	fi
}
yes_() { # NAME cmd...
	local n=$1
	shift
	if "$@"; then ok; else
		fail=$((fail + 1))
		printf 'FAIL %s\n' "$n" >&2
	fi
}
no_() { # NAME cmd...
	local n=$1
	shift
	if "$@"; then
		fail=$((fail + 1))
		printf 'FAIL %s (expected false)\n' "$n" >&2
	else ok; fi
}

export QZOP_HOME=$REPO NO_COLOR=1
# shellcheck source=lib/common.sh
source "$REPO/lib/common.sh"
# shellcheck source=lib/metrics.sh
source "$REPO/lib/metrics.sh"
# shellcheck source=lib/reassert.sh
source "$REPO/lib/reassert.sh"
# shellcheck source=lib/profiler.sh
source "$REPO/lib/profiler.sh"
# shellcheck source=lib/backup.sh
source "$REPO/lib/backup.sh"
# shellcheck source=lib/modules.sh
source "$REPO/lib/modules.sh"
# shellcheck source=modules/40-backhaul.sh
source "$REPO/modules/40-backhaul.sh"
qz_init_colors

# --- transport classes --------------------------------------------------------
eq "ipx: packet, 40 B" "$(bt_transport_class ipx)" "packet 40"
eq "gre: packet, 24 B" "$(bt_transport_class GRE)" "packet 24"
eq "ip: packet, 20 B" "$(bt_transport_class ip)" "packet 20"
eq "wss: stream" "$(bt_transport_class wss)" "stream -"
eq "tcpmux: stream" "$(bt_transport_class tcpmux)" "stream -"
eq "udp: datagram" "$(bt_transport_class udp)" "datagram -"
eq "unknown transport" "$(bt_transport_class foo)" "unknown -"

# --- PMTU -> mtu --------------------------------------------------------------
eq "ipx PMTU 1500, mtu 1320 -> raise 1460" "$(bt_mtu_plan 1500 40 1320)" "raise 1460 headroom"
eq "ipx PMTU 1500, mtu 1460 -> keep" "$(bt_mtu_plan 1500 40 1460)" "keep 1460 fits"
eq "gain < 20 B -> keep (no restart for 10 B)" "$(bt_mtu_plan 1500 40 1450)" "keep 1450 fits"
eq "ipx PMTU 1400, mtu 1460 -> lower 1360" "$(bt_mtu_plan 1400 40 1460)" "lower 1360 over-path"
eq "gre PMTU 1500, mtu 1500 -> lower 1476" "$(bt_mtu_plan 1500 24 1500)" "lower 1476 over-path"
eq "ICMP blocked -> never changed" "$(bt_mtu_plan blocked 40 1320)" "skip 1320 pmtu-blocked"
eq "unmeasurable -> never changed" "$(bt_mtu_plan unknown 40 1320)" "skip 1320 pmtu-unknown"
eq "no mtu key -> skip" "$(bt_mtu_plan 1500 24 "")" "skip - no-mtu-key"
eq "tiny path -> below IPv6 floor, skip" "$(bt_mtu_plan 1300 40 1320)" "skip 1320 below-floor"
eq "margin honoured" "$(bt_mtu_plan 1500 40 1320 20)" "raise 1440 headroom"
eq "loopback-sized PMTU capped" "$(bt_mtu_plan 65536 40 1500)" "raise 9000 headroom"

# --- TOML patching -------------------------------------------------------------
cat >"$T/a.toml" <<'EOF'
# Backhaul_Premium relay  (mtu = 9999 in a comment must not count)
[server]
bind_addr = "0.0.0.0:3080"
mtu = 1500

[client]   # the exit side
remote_addr = "203.0.113.7:3080"
transport = "ipx"
token = "s3cr#t-t0ken"   # secret
#mtu = 1200
#spoof_dst_ip = "198.51.100.9"
dst_ip = "203.0.113.7"
  mtu   =  1320   # sized by hand
log_level = "info"
EOF
bt_toml_set_mtu "$T/a.toml" client 1460 >"$T/a.new"
eq "patch: exactly one line differs" "$(bt_diff_lines "$T/a.toml" "$T/a.new")" 1
eq "patch: spacing + inline comment kept" "$(grep -n 'mtu   =' "$T/a.new")" "13:  mtu   =  1460   # sized by hand"
eq "patch: commented #mtu untouched" "$(grep -c '^#mtu = 1200$' "$T/a.new")" 1
eq "patch: other section untouched" "$(sed -n 4p "$T/a.new")" "mtu = 1500"
eq "patch: token untouched" "$(grep '^token' "$T/a.new")" 'token = "s3cr#t-t0ken"   # secret'
eq "get: [client] mtu (comments ignored)" "$(bt_toml_get "$T/a.toml" client mtu)" 1320
eq "get: header with trailing comment" "$(bt_toml_get "$T/a.toml" client transport)" ipx
eq "get: commented spoof_dst_ip invisible" "$(bt_toml_get "$T/a.toml" client spoof_dst_ip)" ""
eq "get: [server] mtu" "$(bt_toml_get "$T/a.toml" server mtu)" 1500
printf '[client]\r\nmtu = 1320\r\ntoken = "x"\r\n' >"$T/crlf.toml"
bt_toml_set_mtu "$T/crlf.toml" client 1400 >"$T/crlf.new"
eq "patch: CRLF preserved" "$(od -An -c "$T/crlf.new" | tr -d ' \n')" "$(printf '[client]\r\nmtu = 1400\r\ntoken = "x"\r\n' | od -An -c | tr -d ' \n')"
printf '[client]\nremote_addr = "1.2.3.4:1"\n' >"$T/nomtu.toml"
no_ "patch: no mtu key -> rc 1" bt_toml_set_mtu "$T/nomtu.toml" client 1400 >/dev/null
no_ "patch: key only in another section -> rc 1" bt_toml_set_mtu "$T/a.toml" tunnel 1400 >/dev/null
printf 'a\nb\n' >"$T/x1"
printf 'a\nb\nc\n' >"$T/x2"
eq "diff: line count change detected" "$(bt_diff_lines "$T/x1" "$T/x2")" -1

# --- peer address ----------------------------------------------------------------
eq "peer ipv4:port" "$(bt_peer_host '203.0.113.7:3080')" 203.0.113.7
eq "peer [ipv6]:port" "$(bt_peer_host '[2001:db8::7]:443')" 2001:db8::7
eq "peer name:port" "$(bt_peer_host 'relay.example.net:8443')" relay.example.net
eq "peer bare ip" "$(bt_peer_host '198.51.100.1')" 198.51.100.1
eq "server bind ':3080' has no peer" "$(bt_peer_host ':3080')" ""

# --- IDLE-BURNING -----------------------------------------------------------------
QZOP_LIVE_BPS=2048 QZOP_IDLE_BURN_CPU=5
yes_ "0 traffic + 40% CPU = burning" bt_idle_burning 0 0 40.0 9000
yes_ "0 traffic + 300 MiB RSS = burning" bt_idle_burning 0 100 0.5 307200
no_ "0 traffic, 1% CPU, small RSS = plain idle" bt_idle_burning 0 0 1.0 9000
no_ "live traffic is never idle" bt_idle_burning 50000 0 80 9000
no_ "busy process I/O (stream transport) is never idle" bt_idle_burning 0 9000 80 9000

# --- restart order ------------------------------------------------------------------
order=$(printf 'live-big\tLIVE\t900000\nidle-a\tIDLE\t0\nlive-small\tLIVE\t3000\nburn\tIDLE-BURNING\t0\n' | bt_order | tr '\n' ' ')
eq "idle first, busiest LIVE last" "$order" "burn idle-a live-small live-big "

# --- MSS clamp detection ------------------------------------------------------------
rules='*mangle
-A FORWARD -o qzbh0 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
COMMIT'
yes_ "iptables clamp on the interface" bt_has_mss qzbh0 <<<"$rules"
no_ "clamp for another interface only" bt_has_mss gre1 <<<"$rules"
yes_ "global clamp (no -o) covers every interface" bt_has_mss gre1 <<<"-A FORWARD -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
yes_ "nft maxseg on oifname" bt_has_mss gre1 <<<'oifname "gre1" tcp flags syn tcp option maxseg size set rt mtu'
no_ "no rules at all" bt_has_mss gre1 <<<""

# --- PMTU search against a scripted ping --------------------------------------------
cat >"$T/ping" <<'EOF'
#!/usr/bin/env bash
# fake ping: FAKE_PMTU path, FAKE_BLOCKED=1 drops all ICMP, FAKE_FLAKY=SIZE
# loses both probes of that size once (a burst of loss)
s=""
while (($#)); do [[ "$1" == -s ]] && s=$2; shift; done
[[ "${FAKE_BLOCKED:-0}" == 1 ]] && exit 1
[[ -z "$s" ]] && exit 0
if [[ "$s" == "${FAKE_FLAKY:-x}" && ! -e "$FAKE_STATE" ]]; then : >"$FAKE_STATE"; exit 1; fi
((s + 28 <= FAKE_PMTU))
EOF
chmod +x "$T/ping"
export QZOP_BT_PING=$T/ping FAKE_STATE=$T/flaky.state
eq "pmtu: clean 1500 path" "$(FAKE_PMTU=1500 bt_pmtu 192.0.2.1 1500)" 1500
eq "pmtu: 1400 path (binary search + confirmation)" "$(FAKE_PMTU=1400 bt_pmtu 192.0.2.1 1500)" 1400
eq "pmtu: PPPoE 1492 path" "$(FAKE_PMTU=1492 bt_pmtu 192.0.2.1 1500)" 1492
eq "pmtu: ICMP filtered -> blocked" "$(FAKE_PMTU=1500 FAKE_BLOCKED=1 bt_pmtu 192.0.2.1 1500)" blocked
rm -f "$FAKE_STATE"
eq "pmtu: a lossy burst never yields a wrong (too small) value" "$(FAKE_PMTU=1400 FAKE_FLAKY=1358 bt_pmtu 192.0.2.1 1500)" unknown
QZOP_BT_PING=/nonexistent/ping
eq "pmtu: no ping binary -> unknown" "$(bt_pmtu 192.0.2.1 1500)" unknown
export QZOP_BT_PING=$T/ping

# --- planning gates (live probes stubbed) -------------------------------------------
has_systemd() { return 0; }
_bt_if_mtu() { if [[ "$1" == eth0 ]]; then echo 1500; else echo "${FAKE_IFMTU:-1320}"; fi; }
_bt_if_txq() { echo 1000; }
_bt_route_dev() { echo eth0; }
_bt_resolve() { echo "$1"; }
cp "$T/a.toml" "$T/live.toml"
reset_bh() {
	BH_IDS=(bh.service) BH=() M=()
	BH[bh.service/unit]=bh.service
	BH[bh.service/config]=$T/live.toml
	BH[bh.service/config_state]=ok
	BH[bh.service/mode]=client
	BH[bh.service/active]=active
	BH[bh.service/cfg/transport]=ipx
	BH[bh.service/cfg/dst_ip]=203.0.113.7
	BH[bh.service/ifaces]=qzbh0
	M[backhaul/bh.service/verdict]=LIVE
	_bt_reset
}
export FAKE_PMTU=1500
reset_bh
_bt_plan_tunnel bh.service
eq "default --mtu-margin is 40" "$BT_MARGIN" 40
eq "gate: ipx, PMTU 1500, mtu 1320 -> raise (margin 40)" "${BT_ACT[bh.service]} ${BT_NEW[bh.service]}" "raise 1420"
eq "gate: [client] layout edits [client]" "${BT_MSEC[bh.service]}" client
reset_bh
BT_MARGIN=0
_bt_plan_tunnel bh.service
eq "gate: --mtu-margin 0 -> exact PMTU - overhead" "${BT_ACT[bh.service]} ${BT_NEW[bh.service]}" "raise 1460"
BT_MARGIN=$BT_MARGIN_DEFAULT
eq "gate: queued for a restart" "${BT_RESTART[*]}" bh.service
reset_bh
FAKE_BLOCKED=1 _bt_plan_tunnel bh.service
eq "gate: ICMP blocked -> skip" "${BT_ACT[bh.service]}" skip
yes_ "gate: blocked reason says so" grep -q "blocked, mtu NOT changed" <<<"${BT_WHY[bh.service]}"
eq "gate: blocked -> nothing queued" "${#BT_RESTART[@]}" 0
reset_bh
FAKE_IFMTU=1500 _bt_plan_tunnel bh.service
eq "gate: config mtu not mapped to the interface -> skip" "${BT_ACT[bh.service]}" skip
reset_bh
BH[bh.service/cfg/transport]=wss
_bt_plan_tunnel bh.service
yes_ "gate: stream transport -> skip with reason" grep -q "stream transport" <<<"${BT_WHY[bh.service]}"
reset_bh
BH[bh.service/active]=inactive
_bt_plan_tunnel bh.service
eq "gate: stopped unit -> skip" "${BT_ACT[bh.service]}" skip
reset_bh
BH_IDS=(bh.service other.service)
BH[other.service/config]=$T/live.toml
_bt_plan_tunnel bh.service
yes_ "gate: shared config -> skip" grep -q "shared" <<<"${BT_WHY[bh.service]}"
reset_bh
BH_IDS=(bh.service other.service)
BH[other.service/config]=$T/live.toml BH[other.service/active]=inactive BH[other.service/enabled]=disabled
_bt_plan_tunnel bh.service
eq "gate: shared with a unit that is switched off -> still not edited" "${BT_ACT[bh.service]} ${#BT_RESTART[@]}" "skip 0"
reset_bh
BH[bh.service/unit]="(no unit)"
_bt_plan_tunnel bh.service
yes_ "gate: process-only tunnel -> skip" grep -q "process only" <<<"${BT_WHY[bh.service]}"
reset_bh
BH[bh.service/config]=$T/nomtu.toml
_bt_plan_tunnel bh.service
yes_ "gate: no mtu key -> skip" grep -q "no 'mtu' key" <<<"${BT_WHY[bh.service]}"
reset_bh
FAKE_PMTU=1400 FAKE_IFMTU=1460
sed -i 's/=  1320/=  1460/' "$T/live.toml"
_bt_plan_tunnel bh.service
eq "gate: lower on a 1400 path (margin 40)" "${BT_ACT[bh.service]} ${BT_NEW[bh.service]}" "lower 1320"
unset FAKE_IFMTU

# --- Backhaul_Premium [tun] section ---------------------------------------------------
cat >"$T/prem.toml" <<'EOF'
[server]
bind_addr = "0.0.0.0:3080"
transport = "ipx"
token = "p#q"
# mtu = 1500   (not here on premium)

[tun]   # device settings
tun_name = "backhaul"
mtu = 1320
tun_subnet = "10.10.10.0/24"
EOF
eq "[tun]: section found" "$(bt_mtu_section "$T/prem.toml" server)" "tun 1320"
eq "[tun]: set only touches [tun]" "$(bt_toml_set_mtu "$T/prem.toml" tun 1420 | grep -c '^mtu = 1420$')" 1
eq "[tun]: commented server mtu untouched" "$(bt_toml_set_mtu "$T/prem.toml" tun 1420 | grep -c '^# mtu = 1500')" 1
eq "[tun]: one line differs" "$(bt_toml_set_mtu "$T/prem.toml" tun 1420 >"$T/prem.new"; bt_diff_lines "$T/prem.toml" "$T/prem.new")" 1
printf '[client]\nmtu = 1400\n[tun]\nmtu = 1320\n' >"$T/both.toml"
eq "both: the value matching the device wins ([client])" "$(bt_mtu_section "$T/both.toml" client 1400)" "client 1400"
eq "both: the value matching the device wins ([tun])" "$(bt_mtu_section "$T/both.toml" client 1320)" "tun 1320"
eq "both: no device evidence -> [tun]" "$(bt_mtu_section "$T/both.toml" client)" "tun 1320"
no_ "neither section has mtu -> rc 1" bt_mtu_section "$T/nomtu.toml" client
reset_bh
FAKE_PMTU=1500
BH[bh.service/config]=$T/prem.toml
BH[bh.service/mode]=server
_bt_plan_tunnel bh.service
eq "gate: premium [tun] mtu planned" "${BT_MSEC[bh.service]} ${BT_ACT[bh.service]} ${BT_NEW[bh.service]}" "tun raise 1420"
yes_ "gate: action names the [tun] section" grep -q 'prem.toml \[tun\]' <<<"${BT_ACTIONS_L[*]}"
cp "$T/prem.toml" "$T/prem.orig"
BT_CFGR[bh.service]=$T/prem.toml
_bt_patch_mtu bh.service 2>/dev/null
eq "apply: [tun] mtu written" "$(bt_toml_get "$T/prem.toml" tun mtu)" 1420
eq "apply: [tun] edit is one line" "$(bt_diff_lines "$T/prem.orig" "$T/prem.toml")" 1

# --- production Backhaul_Premium spoof layout ([transport] + [tun] + [ipx]) -----------
prod_toml() { # FILE MODE TUN_NAME LOCAL REMOTE LISTEN DST PROFILE
	cat >"$1" <<EOF
[transport]
type = "tun"
heartbeat_interval = 10
heartbeat_timeout = 25

[tun]
encapsulation = "ipx"
name = "$3"        # dynamic tunnel interface name
local_addr = "$4"
remote_addr = "$5"
health_port = 1234
mtu = 1320

[ipx]
mode = "$2"            # "server" on Iran, "client" on Kharej
profile = "$8"
listen_ip = "$6"
dst_ip = "$7"
interface = "ens161"
EOF
}
prod_toml "$T/spoof-backhaul-iran.toml" server backhaulye 10.10.1.1/24 10.10.1.2/24 31.14.116.58 204.168.244.134 tcp
prod_toml "$T/spoof-backhaul-iran2.toml" server backhauldah 10.10.2.1/24 10.10.2.2/24 31.14.116.58 198.51.100.20 icmp
prod_toml "$T/spoof-backhaul-kharej.toml" client backhaulye 10.10.1.2/24 10.10.1.1/24 204.168.244.134 31.14.116.58 tcp
# a standard Backhaul v0.7.2 wss tunnel on the same relay
printf '[server]\nbind_addr = "0.0.0.0:443"\ntransport = "wss"\ntoken = "s3cret"\nports = [\n "8443=8443",\n]\n' >"$T/backhaul-wss.toml"
printf '[client]\nremote_addr = "203.0.113.50:443"\ntransport = "wss"\n' >"$T/backhaul-wss-client.toml"

# fake /sys/class/net: three TUNs, the underlay NIC, a stray TUN named like a unit
SN=$T/sysnet
for i in backhaul backhaulye backhauldah; do mkdir -p "$SN/$i" && : >"$SN/$i/tun_flags" && echo 65534 >"$SN/$i/type"; done
mkdir -p "$SN/ens161" && echo 1 >"$SN/ens161/type"
QZOP_SYS_NET=$SN
BH=() BH_IDS=(backhaul.service backhaulyota.service backhaul-wss.service kharej.service legacy.service)
BH[backhaul.service/config]=$T/spoof-backhaul-iran2.toml     # tun.name = backhauldah
BH[backhaulyota.service/config]=$T/spoof-backhaul-iran.toml  # tun.name = backhaulye
BH[backhaul-wss.service/config]=$T/backhaul-wss.toml
BH[kharej.service/config]=$T/spoof-backhaul-kharej.toml
BH[legacy.service/config]=$T/backhaul-wss-client.toml
for id in "${BH_IDS[@]}"; do bh_parse_config "$id"; done
for id in "${BH_IDS[@]}"; do bh_resolve_ifaces "$id"; done
eq "prod iran: mode from [ipx] mode" "${BH[backhaulyota.service/mode]}" server
eq "prod kharej: mode client" "${BH[kharej.service/mode]}" client
eq "prod: transport = [tun] encapsulation" "${BH[backhaulyota.service/cfg/transport]}" ipx
eq "prod: profile from [ipx]" "${BH[backhaulyota.service/cfg/profile]}/${BH[backhaul.service/cfg/profile]}" tcp/icmp
eq "prod: tun name from [tun] name" "${BH[backhaulyota.service/cfg/tun_name]}" backhaulye
eq "prod: outer peer = [ipx] dst_ip" "${BH[backhaulyota.service/cfg/peer]}" 204.168.244.134
eq "prod: dst_ip canonical" "${BH[backhaulyota.service/cfg/dst_ip]}" 204.168.244.134
eq "prod: inner [tun] remote_addr is NOT the peer" "${BH[backhaulyota.service/cfg/remote_addr]:-}" ""
eq "prod: inner addresses kept apart" "${BH[backhaulyota.service/cfg/tun_local]} ${BH[backhaulyota.service/cfg/tun_remote]}" "10.10.1.1/24 10.10.1.2/24"
eq "prod: underlay nic recorded, never an interface key" "${BH[backhaulyota.service/cfg/underlay_if]}|${BH[backhaulyota.service/cfg/interface]:-}" "ens161|"
eq "prod: mtu from [tun]" "${BH[backhaulyota.service/cfg/mtu]}" 1320
eq "multi-tunnel: backhaulyota.service -> backhaulye" "${BH[backhaulyota.service/ifaces]}" backhaulye
eq "multi-tunnel: backhaul.service -> backhauldah (config wins over its name)" "${BH[backhaul.service/ifaces]}" backhauldah
eq "multi-tunnel: kharej -> backhaulye" "${BH[kharej.service/ifaces]}" backhaulye
eq "multi-tunnel: wss tunnel gets no TUN" "${BH[backhaul-wss.service/ifaces]}" ""
eq "wss v0.7.2: mode/transport" "${BH[backhaul-wss.service/mode]}/${BH[backhaul-wss.service/cfg/transport]}" server/wss
eq "wss v0.7.2 client: peer from remote_addr host" "${BH[legacy.service/cfg/peer]}" 203.0.113.50
eq "wss: token masked" "${BH[backhaul-wss.service/cfg/token]}" "(set, masked)"
# the unit-name hint never takes a TUN another config names
BH=() BH_IDS=(backhaul.service other.service)
BH[backhaul.service/config]=$T/backhaul-wss.toml
printf '[transport]\ntype = "tun"\n[tun]\nencapsulation = "ipx"\nname = "backhaul"\nmtu = 1320\n[ipx]\nmode = "server"\ndst_ip = "192.0.2.9"\n' >"$T/claims-backhaul.toml"
BH[other.service/config]=$T/claims-backhaul.toml
for id in "${BH_IDS[@]}"; do bh_parse_config "$id"; done
for id in "${BH_IDS[@]}"; do bh_resolve_ifaces "$id"; done
eq "hint refused: 'backhaul' belongs to other.service's config" "${BH[backhaul.service/ifaces]}" ""
eq "claimed by its config" "${BH[other.service/ifaces]}" backhaul
BH=() BH_IDS=(backhaul.service)
BH[backhaul.service/config]=$T/backhaul-wss.toml
bh_parse_config backhaul.service
bh_resolve_ifaces backhaul.service
eq "unclaimed TUN named like the unit: hint used" "${BH[backhaul.service/ifaces]}" backhaul
BH=() BH_IDS=(x.service)
printf '[client]\ntransport = "ipx"\ninterface = "ens161"\n' >"$T/bad-iface.toml"
BH[x.service/config]=$T/bad-iface.toml
bh_parse_config x.service
bh_resolve_ifaces x.service
eq "an ethernet NIC is never a tunnel interface" "${BH[x.service/ifaces]}" ""
QZOP_SYS_NET=/sys/class/net
eq "ipx profile tcp: 40 B" "$(bt_transport_class ipx tcp)" "packet 40"
eq "ipx profile icmp: 28 B" "$(bt_transport_class ipx icmp)" "packet 28"
eq "ipx profile gre: 28 B" "$(bt_transport_class ipx GRE)" "packet 28"
eq "prod: [tun] mtu section for mode server" "$(bt_mtu_section "$T/spoof-backhaul-iran.toml" server 1320)" "tun 1320"
# full plan on the production layout (probes stubbed): parse -> plan -> one-line edit
reset_bh
BH[bh.service/config]=$T/spoof-backhaul-iran.toml
bh_parse_config bh.service
BH[bh.service/ifaces]=backhaulye
FAKE_PMTU=1500
_bt_plan_tunnel bh.service
eq "prod plan: PMTU 1500, ipx/tcp 40 + margin 40 -> 1420 in [tun]" "${BT_MSEC[bh.service]} ${BT_ACT[bh.service]} ${BT_NEW[bh.service]}" "tun raise 1420"
eq "prod plan: measured the outer peer" "${BT_PEER[bh.service]}" 204.168.244.134
cp "$T/spoof-backhaul-iran.toml" "$T/prod.orig"
BT_CFGR[bh.service]=$T/spoof-backhaul-iran.toml
_bt_patch_mtu bh.service 2>/dev/null
eq "prod apply: exactly one line changed" "$(bt_diff_lines "$T/prod.orig" "$T/spoof-backhaul-iran.toml")" 1
eq "prod apply: [tun] mtu = 1420" "$(bt_toml_get "$T/spoof-backhaul-iran.toml" tun mtu)" 1420
eq "prod apply: comments kept" "$(grep -c '# dynamic tunnel interface name' "$T/spoof-backhaul-iran.toml")" 1
reset_bh
BH[bh.service/config]=$T/spoof-backhaul-iran2.toml
bh_parse_config bh.service
BH[bh.service/ifaces]=backhauldah
_bt_plan_tunnel bh.service
eq "prod plan: icmp profile -> 1500 - 28 - 40 = 1432" "${BT_ACT[bh.service]} ${BT_NEW[bh.service]}" "raise 1432"

# --- fatal journal lines vs routine reconnect noise ------------------------------------
eq "journal: clean restart" "$(printf 'starting\nclient: dial tcp 1.2.3.4:3080: connect: connection refused, retrying\ntunnel established\n' | bt_fatal_count)" 0
eq "journal: panic counted" "$(printf 'panic: runtime error: index out of range\ngoroutine 1 [running]\n' | bt_fatal_count)" 1
eq "journal: bind conflict counted" "$(printf 'listen tcp :3080: bind: address already in use\n' | bt_fatal_count)" 1
eq "journal: fd exhaustion counted" "$(printf 'accept: too many open files\n' | bt_fatal_count)" 1
eq "journal: 'fatalism' is not fatal" "$(printf 'peer fatalism=0\n' | bt_fatal_count)" 0

# --- restart gate: a quiet LIVE tunnel is not rolled back; a fatal journal is ---------
BT_SETTLE=0 BT_TRAFFIC_WAIT=1
qz_svc() { return 0; }
qz_svc_active() { return 0; }
_bt_unit_pid() { echo "${FAKE_PID:-200}"; }
_bt_wait_up() { echo qzbh0; }
_bt_if_mtu() { echo "${FAKE_IFMTU:-1420}"; }
_bt_if_txq() { echo 1000; }
_bt_if_up() { return 0; }
_bt_wait_traffic() { return 1; }
_bt_journal_fatal() { echo "${FAKE_FATAL:-0}"; }
reset_bh
BT_IF[bh.service]=qzbh0 BT_VERD[bh.service]=LIVE BT_CUR[bh.service]=1320 BT_NEW[bh.service]=1420
yes_ "restart gate: quiet LIVE tunnel accepted (no rollback)" _bt_restart_one bh.service 2>"$T/gate.err"
yes_ "restart gate: quiet window logged as a warning" grep -q 'quiet window): accepted' "$T/gate.err"
FAKE_FATAL=2
no_ "restart gate: fatal journal lines -> fail" _bt_restart_one bh.service 2>/dev/null
FAKE_FATAL=0 FAKE_IFMTU=1320
no_ "restart gate: device not on the new mtu -> fail" _bt_restart_one bh.service 2>/dev/null
unset FAKE_IFMTU

# --- apply-side TOML write: atomic, mode kept, missing final newline kept -----------
printf '[client]\nmtu = 1320\ntoken = "t"' >"$T/nonl.toml"
chmod 0640 "$T/nonl.toml"
BT_CFGR[n]=$T/nonl.toml BT_SEC[n]=client BT_NEW[n]=1400 BT_CUR[n]=1320
_bt_patch_mtu n 2>/dev/null
eq "apply: patched" "$(sed -n 2p "$T/nonl.toml")" "mtu = 1400"
eq "apply: no newline added at EOF" "$(tail -c1 "$T/nonl.toml" | od -An -c | tr -d ' ')" '"'
eq "apply: mode kept" "$(stat -c %a "$T/nonl.toml")" 640
eq "apply: no temp file left" "$(find "$T" -name '*.qzop-tmp.*' | wc -l)" 0

# --- CPU sampler used by the IDLE-BURNING confirmation (live pid) --------------------
(while :; do :; done) &
spin=$!
c=$(_bt_cpu_pct "$spin" 1)
kill "$spin" 2>/dev/null; wait "$spin" 2>/dev/null || true
yes_ "cpu sample: busy loop reads >= 50%" awk -v c="$c" 'BEGIN { exit !(c + 0 >= 50) }'
eq "cpu sample: vanished pid reads 0" "$(_bt_cpu_pct 999999999 0)" "0"

# --- v1.0.2: --mss-clamp on TUN mtu < 1500 behind a 1500 underlay (net01) ------
# backhaulye mtu 1420, ens160 1500, PMTU 1500, client port 8080 DNAT'd into it:
# v1.0.1 printed "no packet tunnel with a measured PMTU < 1500: nothing to clamp"
SN=$T/sysnet
mkdir -p "$SN/backhaulye" "$SN/gre9" "$SN/wide0"
echo 1420 >"$SN/backhaulye/mtu"
echo 1476 >"$SN/gre9/mtu"
echo 1500 >"$SN/wide0/mtu"
QZOP_BT_SYSNET=$SN QZOP_BT_ROOT=$T/btroot
mkdir -p "$T/btroot/etc/qzop"
_bt_if_mtu() { read_first_line "$QZOP_BT_SYSNET/$1/mtu" 2>/dev/null || echo ""; } # the real one (stubbed above)
nft() { return 1; }                # syntax/list: no table yet
has_systemd() { return 0; }
qz_svc_enabled() { return 1; }
mss_plan() { # ID IFACE IFMTU PMTU CLASS [ACT NEW]
	BT_LIST=("$1") BT_MSS=1 BT_MSS_WRITE=0 BT_MSS_IFS=() BT_NOTES=() BT_ACTIONS_L=()
	BT_IF[$1]=$2 BT_IFMTU[$1]=$3 BT_PMTU[$1]=$4 BT_CLASS[$1]=$5 BT_ACT[$1]=${6:-keep} BT_NEW[$1]=${7:-}
	_bt_plan_mss
}
declare -A BT_IF=() BT_IFMTU=() BT_PMTU=() BT_CLASS=() BT_ACT=() BT_NEW=()
mss_plan bh-ye backhaulye 1420 1500 stream
eq "TUN mtu 1420, PMTU 1500: clamped (stream transport too)" "${BT_MSS_IFS[*]}" "backhaulye=1420"
eq "TUN mtu 1420: a write is planned" "$BT_MSS_WRITE" 1
yes_ "TUN mtu 1420: the action names the MSS" grep -q 'backhaulye (mtu 1420: MSS 1380/1360)' <<<"${BT_ACTIONS_L[*]}"
eq "no 'nothing to clamp' note" "${#BT_NOTES[@]}" 0
mss_plan bh-ye backhaulye 1420 1500 packet
eq "TUN mtu 1420, packet transport, PMTU 1500: clamped" "${BT_MSS_IFS[*]}" "backhaulye=1420"
mss_plan bh-ye backhaulye 1420 1500 packet lower 1380
eq "mtu lowered in the same run: MSS from the new mtu" "${BT_MSS_IFS[*]}" "backhaulye=1380"
mss_plan bh-gre gre9 1476 1500 packet
eq "gre mtu 1476: clamped" "${BT_MSS_IFS[*]}" "gre9=1476"
mss_plan bh-wide wide0 1500 1500 packet
eq "mtu 1500 + PMTU 1500: nothing to clamp" "${#BT_MSS_IFS[@]}" 0
yes_ "mtu 1500 + PMTU 1500: says why" grep -q 'nothing to clamp' <<<"${BT_NOTES[*]}"
mss_plan bh-wide wide0 1500 1400 packet
eq "PMTU 1400, mtu 1500 (not lowered): route-MTU clamp" "${BT_MSS_IFS[*]}" "wide0"
mss_plan bh-gone gone0 1420 1500 packet
eq "interface gone: not clamped" "${#BT_MSS_IFS[@]}" 0
# an earlier file keeps its interfaces while they exist; mtu re-read
bt_mss_render "gre9" >"$T/btroot$BT_F_MSS"
mss_plan bh-ye backhaulye 1420 1500 stream
eq "earlier clamp kept, now with its explicit mtu" "${BT_MSS_IFS[*]}" "backhaulye=1420 gre9=1476"
rm -f "$T/btroot$BT_F_MSS"

# --- v1.0.3: automatic clamp when the host forwards; --no-mss-clamp opts out -
PS=$T/procsys
mkdir -p "$PS/net/ipv4" "$PS/net/ipv6/conf/all"
echo 0 >"$PS/net/ipv6/conf/all/forwarding"
QZOP_PROC_SYS=$PS
FWD_RULES=""
_bt_fwd_rules() { printf '%s\n' "$FWD_RULES"; }
mss_auto() { # MODE IP_FORWARD ID IFACE IFMTU PMTU CLASS
	echo "$2" >"$PS/net/ipv4/ip_forward"
	BT_LIST=("$3") BT_MSS=$1 BT_MSS_WRITE=0 BT_MSS_ON=0 BT_MSS_IFS=() BT_NOTES=() BT_ACTIONS_L=()
	BT_IF[$3]=$4 BT_IFMTU[$3]=$5 BT_PMTU[$3]=$6 BT_CLASS[$3]=$7 BT_ACT[$3]=keep BT_NEW[$3]=""
	_bt_plan_mss
}
BT_MSS=auto
_bt_args
eq "no flag: the mode stays auto" "$BT_MSS" "auto"
_bt_args --no-mss-clamp
eq "--no-mss-clamp parses to 0" "$BT_MSS" "0"
_bt_args --mss-clamp
eq "--mss-clamp parses to 1" "$BT_MSS" "1"
mss_auto auto 1 bh-ye backhaulye 1420 1500 stream
eq "auto + ip_forward=1 + TUN mtu 1420: clamped" "${BT_MSS_IFS[*]}" "backhaulye=1420"
eq "auto + ip_forward=1: write planned" "$BT_MSS_WRITE" 1
yes_ "auto: the action names the evidence" grep -q 'net.ipv4.ip_forward=1' <<<"${BT_ACTIONS_L[*]}"
yes_ "auto: the action names MSS 1380/1360" grep -q 'MSS 1380/1360' <<<"${BT_ACTIONS_L[*]}"
mss_auto auto 0 bh-ye backhaulye 1420 1500 stream
eq "auto + ip_forward=0, no NAT: not clamped" "${#BT_MSS_IFS[@]}" 0
eq "auto + ip_forward=0: no write" "$BT_MSS_WRITE" 0
yes_ "auto + ip_forward=0: a note says why" grep -q 'forwards nothing' <<<"${BT_NOTES[*]}"
echo 1 >"$PS/net/ipv6/conf/all/forwarding"
mss_auto auto 0 bh-ye backhaulye 1420 1500 stream
eq "auto + IPv6 forwarding only: clamped" "${BT_MSS_IFS[*]}" "backhaulye=1420"
echo 0 >"$PS/net/ipv6/conf/all/forwarding"
FWD_RULES="-A PREROUTING -p tcp -m tcp --dport 8080 -j DNAT --to-destination 10.10.10.2:8080"
mss_auto auto 0 bh-ye backhaulye 1420 1500 stream
eq "auto + iptables DNAT (ip_forward=0): clamped" "${BT_MSS_IFS[*]}" "backhaulye=1420"
yes_ "auto + DNAT: evidence is the NAT rules" grep -q 'iptables NAT rules' <<<"${BT_ACTIONS_L[*]}"
FWD_RULES="-A FORWARD -i backhaulye -j ACCEPT"
mss_auto auto 0 bh-ye backhaulye 1420 1500 stream
yes_ "auto + iptables FORWARD rule: clamped" grep -q 'iptables FORWARD rules' <<<"${BT_ACTIONS_L[*]}"
FWD_RULES=$'table ip nat {\n\tchain postrouting {\n\t\toifname "ens3" masquerade\n\t}\n}'
mss_auto auto 0 bh-ye backhaulye 1420 1500 stream
yes_ "auto + nft masquerade: clamped" grep -q 'nftables NAT rules' <<<"${BT_ACTIONS_L[*]}"
FWD_RULES=$':FORWARD ACCEPT [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT'
mss_auto auto 0 bh-ye backhaulye 1420 1500 stream
eq "auto: a FORWARD policy line alone is no evidence" "${#BT_MSS_IFS[@]}" 0
FWD_RULES=""
mss_auto auto 1 bh-wide wide0 1500 1500 packet
eq "auto + mtu 1500 + PMTU 1500: nothing" "${#BT_MSS_IFS[@]}" 0
eq "auto + nothing to clamp: silent" "${#BT_NOTES[@]}" 0
mss_auto 0 1 bh-ye backhaulye 1420 1500 stream
eq "--no-mss-clamp: not clamped even when forwarding" "${#BT_MSS_IFS[@]}" 0
eq "--no-mss-clamp: no write, no note" "$BT_MSS_WRITE/${#BT_NOTES[@]}" "0/0"
mss_auto 1 0 bh-ye backhaulye 1420 1500 stream
eq "--mss-clamp: clamps without forwarding evidence" "${BT_MSS_IFS[*]}" "backhaulye=1420"
has_systemd() { return 1; }
mss_auto auto 1 bh-ye backhaulye 1420 1500 stream
eq "auto without systemd: not clamped" "$BT_MSS_WRITE" 0
yes_ "auto without systemd: note only" grep -q 'MSS clamp (auto): needs systemd' <<<"${BT_NOTES[*]}"
has_systemd() { return 0; }
unset -f _bt_fwd_rules
QZOP_PROC_SYS=/proc/sys
unset -f nft has_systemd qz_svc_enabled
QZOP_BT_SYSNET=/sys/class/net QZOP_BT_ROOT=""

r=$(bt_mss_render backhaulye=1420 wide0)
yes_ "render: IPv4 MSS 1380, only lowered" grep -q 'oifname "backhaulye" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > 1380 tcp option maxseg size set 1380' <<<"$r"
yes_ "render: IPv6 MSS 1360" grep -q 'oifname "backhaulye" meta nfproto ipv6 .*maxseg size > 1360 tcp option maxseg size set 1360' <<<"$r"
yes_ "render: return direction (SYN-ACK / DNAT'd clients) clamped too" grep -q 'iifname "backhaulye" meta nfproto ipv4 .*set 1380' <<<"$r"
yes_ "render: route-MTU spec kept" grep -q 'oifname "wide0" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu' <<<"$r"
printf '%s\n' "$r" >"$T/mss.nft"
eq "render: interfaces read back" "$(bt_mss_ifaces "$T/mss.nft" | tr '\n' ' ')" "backhaulye wide0 "
yes_ "render: detected as an existing clamp" bt_has_mss backhaulye <<<"$r"
eq "spec: mtu 1420" "$(bt_mss_spec backhaulye 1420)" "backhaulye=1420"
eq "spec: mtu 1500 -> route MTU" "$(bt_mss_spec x 1500)" "x"
eq "spec: absurd mtu -> route MTU" "$(bt_mss_spec x 68)" "x"
if command -v nft >/dev/null && nft -c -f "$T/mss.nft" >/dev/null 2>&1; then
	ok
elif command -v nft >/dev/null && ! nft list tables >/dev/null 2>&1; then
	ok # no netlink here (container): syntax checked on the smoke runners
elif command -v nft >/dev/null; then
	fail=$((fail + 1))
	printf 'FAIL nft -c rejects the rendered table:\n%s\n' "$(nft -c -f "$T/mss.nft" 2>&1)" >&2
else
	ok
fi

# --- v1.0.2: Backhaul_Premium auto_tuning vs 99-qzop-net.conf --------------------
# "Applying kernel tuning profile: BALANCED" sets rmem/wmem_max 268435456 and
# cubic at every start: qzop's measured values must be back right after it.
KR=$T/kroot PS=$T/procsys
mkdir -p "$KR/etc/sysctl.d" "$PS/net/core" "$PS/net/ipv4"
printf '# qzop\nnet.core.rmem_max = 67108864\nnet.core.wmem_max = 67108864\nnet.ipv4.tcp_congestion_control = bbr\nnet.ipv4.tcp_rmem = 4096 131072 67108864\n-net.ipv4.no_such_key = 1\n' >"$KR/etc/sysctl.d/99-qzop-net.conf"
setproc() { echo "$2" >"$PS/$1"; }
setproc net/core/rmem_max 268435456
setproc net/core/wmem_max 268435456
setproc net/ipv4/tcp_congestion_control cubic
printf '4096\t131072\t67108864\n' >"$PS/net/ipv4/tcp_rmem"
setproc net/ipv4/ip_local_reserved_ports 1,2005,7000-7010
printf 'net.ipv4.ip_local_reserved_ports = 1,2005\n' >>"$KR/etc/sysctl.d/99-qzop-net.conf"
drift() { # what the engine would write back
	local QZOP_RA_ROOT=$KR
	ra_load
	RA_FIXED=() RA_LEFT=() RA_BAD=() RA_DRY=1
	ra_pass_sysctl
	echo "${RA_FIXED[*]}"
}
QZOP_KZ_ROOT=$KR QZOP_PROC_SYS=$PS
eq "drift: the three keys Backhaul_Premium overwrote" "$(drift)" \
	"net.core.rmem_max(268435456->67108864) net.core.wmem_max(268435456->67108864) net.ipv4.tcp_congestion_control(cubic->bbr)"
out=$(qz_sysctl_reassert backhaul-premium.service 2>&1)
eq "reassert: a reservation somebody else made since survives" "$(cat "$PS/net/ipv4/ip_local_reserved_ports")" 1,2005,7000-7010
eq "reassert: rmem_max back" "$(cat "$PS/net/core/rmem_max")" 67108864
eq "reassert: congestion control back" "$(cat "$PS/net/ipv4/tcp_congestion_control")" bbr
yes_ "reassert: the overwritten keys are logged" grep -q 'backhaul-premium.service changed kernel settings qzop measured: net.core.rmem_max(268435456->67108864)' <<<"$out"
eq "drift: none after" "$(drift)" ""
out=$(qz_sysctl_reassert backhaul.service 2>&1)
eq "reassert with nothing overwritten: silent" "$out" ""
# shellcheck source=/dev/null
source "$REPO/modules/20-kernel.sh"
setproc net/ipv4/ip_local_reserved_ports 7000-7010
qz_sysctl_reassert backhaul.service >/dev/null 2>&1
eq "reassert: ours missing: added to what is there" "$(cat "$PS/net/ipv4/ip_local_reserved_ports")" 1,2005,7000-7010
rm -f "$KR/etc/sysctl.d/99-qzop-net.conf"
setproc net/core/rmem_max 1
qz_sysctl_reassert backhaul.service
eq "no qzop kernel file (not tuned / rolled back): nothing written" "$(cat "$PS/net/core/rmem_max")" 1

# shellcheck disable=SC2016 # a literal "$u": the call as written in the modules
RPAT='qz_sysctl_reassert "$u"'
# the restart paths call it: module restart (after the unit is up and again
# after the settle window), the revert, the guardian and a rollback restart
eq "40-backhaul restart path re-applies twice" "$(sed -n '/^_bt_restart_one() {/,/^}/p' "$REPO/modules/40-backhaul.sh" | grep -cF "$RPAT")" 2
eq "40-backhaul revert path re-applies" "$(sed -n '/^_bt_revert_one() {/,/^}/p' "$REPO/modules/40-backhaul.sh" | grep -cF "$RPAT")" 1
eq "guardian tunnel restart re-applies" "$(sed -n '/^_gd_tunnel_restart() {/,/^}/p' "$REPO/modules/50-guardian.sh" | grep -cF "$RPAT")" 2
yes_ "rollback restart of backhaul units re-applies" grep -q 'backhaul\*.*qz_sysctl_reassert' "$REPO/lib/backup.sh"
QZOP_KZ_ROOT="" QZOP_PROC_SYS=/proc/sys

# end to end through _bt_restart_one with a fake unit (systemd-free stubs)
KR=$T/kroot2
mkdir -p "$KR/etc/sysctl.d"
printf 'net.core.rmem_max = 67108864\n' >"$KR/etc/sysctl.d/99-qzop-net.conf"
setproc net/core/rmem_max 67108864
QZOP_KZ_ROOT=$KR QZOP_PROC_SYS=$PS
qz_svc() { [[ "$1" == restart ]] && echo 268435456 >"$PS/net/core/rmem_max"; return 0; } # BALANCED profile
qz_svc_active() { return 0; }
_bt_unit_pid() { echo 4242; }
_bt_wait_up() { echo bhtun0; }
_bt_if_txq() { echo 1000; }
_bt_journal_fatal() { echo 0; }
_bt_if_up() { return 0; }
_bt_if_mtu() { echo 1380; }
BT_SETTLE=0
declare -A BH=([bhp/unit]=backhaul-premium.service)
BT_IF[bhp]=bhtun0 BT_VERD[bhp]=IDLE BT_CUR[bhp]=1420 BT_NEW[bhp]=1380
yes_ "restart_one succeeds" _bt_restart_one bhp >/dev/null 2>&1
eq "restart_one: Backhaul_Premium's 256 MiB rmem_max replaced by qzop's" "$(cat "$PS/net/core/rmem_max")" 67108864
QZOP_KZ_ROOT="" QZOP_PROC_SYS=/proc/sys

# --- v1.0.5: several tunnels on one exit -------------------------------------
own() { # "ID PID SRC IFACES CONFIG" ... -> "ID=ifaces|collides;..."
	local l id pid src ifs cfg
	BH=() BH_IDS=()
	for l in "$@"; do
		read -r id pid src ifs cfg <<<"$l"
		BH_IDS+=("$id")
		BH["$id/unit"]=$id.service BH["$id/config"]=$cfg BH["$id/ifaces"]=${ifs//,/ }
		[[ "$pid" == - ]] || BH["$id/pid"]=$pid
		[[ "$src" == - ]] || BH["$id/if_src"]=$src
	done
	bh_settle_owners
	for id in "${BH_IDS[@]}"; do printf '%s=%s|%s;' "$id" "${BH[$id/ifaces]}" "${BH[$id/collides]:-}"; done
}
eq "owner: two healthy tunnels keep their own interfaces" \
	"$(own "a 10 fd tuna /a.toml" "b 11 fd tunb /b.toml")" "a=tuna|;b=tunb|;"
eq "owner: a FAILED leftover loses the interface of the running unit (any order)" \
	"$(own "old - - tuna /old.toml" "a 10 fd tuna /a.toml" "b 11 fd tunb /b.toml")" "old=|tuna a.service;a=tuna|;b=tunb|;"
eq "owner: a crash-looping leftover with a live pid loses to the TUN's holder" \
	"$(own "old 99 - tuna /old.toml" "a 10 fd tuna /a.toml")" "old=|tuna a.service;a=tuna|;"
eq "owner: a leftover on a running unit's config file" \
	"$(own "old - - - /a.toml" "a 10 fd tuna /a.toml" | sed 's/^old=-/old=/')" "old=|config a.service;a=tuna|;"
eq "owner: nobody running: the claim stays (it may simply be down)" "$(own "a - - tuna /a.toml")" "a=tuna|;"

usev() { _bt_unit_sev "$@" | cut -f1; }
declare -A BH=([x/unit]=x.service [x/enabled]=enabled [x/active]=failed)
QZ_MOD_MODE=apply BT_RESTART=() BT_ACT=([x]=keep)
eq "apply: FAILED before and after, not ours: WARN" "$(usev x x.service FAILED FAILED)" WARN
eq "apply: another tunnel went down during the run: WARN, no rollback" "$(usev x x.service FAILED LIVE)" WARN
BT_RESTART=(x) BT_ACT=([x]=raise)
eq "apply: a tunnel this run restarted: FAIL" "$(usev x x.service FAILED LIVE)" FAIL
QZ_MOD_MODE=verify
eq "verify: healthy when tuned, FAILED now: FAIL" "$(usev x x.service FAILED LIVE)" FAIL
eq "verify: FAILED when tuned: WARN" "$(usev x x.service FAILED FAILED)" WARN
BH[x/collides]="tuna a.service"
eq "verify: leftover on a running tunnel's interface: WARN" "$(usev x x.service FAILED LIVE)" WARN
BH[x/enabled]=disabled
eq "disabled leftover: INFO" "$(usev x x.service FAILED LIVE)" INFO
BH=([x/unit]=x.service [x/enabled]=enabled [x/active]=active [x/sub]=running [x/restarts]=123)
eq "123 restarts since boot but running: WARN" "$(usev x x.service CRASH-LOOP LIVE)" WARN
QZ_MOD_MODE=apply

r=$(bt_mss_render tuna=1320 tunb=1420 wide0)
printf '%s\n' "$r" >"$T/mss2.nft"
eq "mss: specs of both tunnels read back from the file" "$(bt_mss_specs "$T/mss2.nft" | sort | tr '\n' ' ')" "tuna=1320 tunb=1420 wide0 "
mss_live() { (
	run_to() { printf '%s\n' "$r"; }
	_bt_mss_live_ok "$@" && echo complete || echo missing
); }
eq "mss: live table with both rules" "$(mss_live tuna tunb)" complete
eq "mss: one tunnel's rule missing is seen" "$(mss_live tuna tunc)" missing
BH_IDS=(a b) BH=([a/enabled]=enabled [a/cfg/tun_name]=tuna [b/enabled]=disabled [b/cfg/tun_name]=tunb)
yes_ "mss: an enabled tunnel's interface is expected back" _bt_if_expected tuna
if _bt_if_expected tunb; then bad_=1; else bad_=0; fi
eq "mss: a disabled unit's interface is not" "$bad_" 0

# --- interfaces that are created again (lib/tunif.sh, v2.4.1) ------------------
# A clock and a /sys/class/net of our own; the guardian's file in a directory of ours
TIF=$T/ti/tunnel-ifaces.tsv
BOOT=$(cat /proc/sys/kernel/random/boot_id)
mkdir -p "$T/ti" "$T/tinet"
ti_set() { # INTERFACE INDEX|-
	rm -rf -- "${T:?}/tinet/$1"
	[[ "$2" == - ]] || { mkdir "$T/tinet/$1" && echo "$2" >"$T/tinet/$1/ifindex"; }
}
ti_run() ( # GUARDIAN(1|0) TIME UNIT:START_US:PID:INTERFACE,... -> "UNIT HOUR DAY LAST GONE" per unit, findings
	save=$1 QZOP_GD_STATE_DIR=$T/ti QZOP_SYS_NET=$T/tinet
	unset EPOCHSECONDS # its own clock, and it stands still
	EPOCHSECONDS=$2
	shift 2
	BH=() BH_IDS=() FINDINGS=()
	for s; do
		IFS=: read -r u st pid ifs <<<"$s"
		BH_IDS+=("$u")
		BH["$u/start_us"]=$st BH["$u/pid"]=$pid BH["$u/ifaces"]=${ifs//,/ }
	done
	ti_look
	((save == 0)) || ti_save
	for u in "${BH_IDS[@]}"; do
		echo "$u ${TI_HOUR[$u]:--} ${TI_DAY[$u]:--} ${TI_LAST[$u]:--}${TI_GONE[$u]:+ gone}"
		ti_finding "$u" "${BH[$u/ifaces]}"
	done
	for f in "${FINDINGS[@]}"; do
		IFS='|' read -r cat pts sev _ _ _ code subj <<<"$f"
		echo "$code:$subj $cat/$sev/$pts"
	done
)
A=a.service:1000:77:tuna B=b.service:2000:88:tunb
R=backhaul_interface_recreated
ti_set tuna 21
ti_set tunb 22
eq "recreated: the first look has nothing to compare with" "$(ti_run 0 100000 $A $B)" $'a.service - - -\nb.service - - -'
no_ "recreated: ... and only the guardian keeps something" test -e "$TIF"
eq "recreated: the guardian's first tick" "$(ti_run 1 100000 $A $B)" $'a.service - - -\nb.service - - -'
eq "recreated: 0600" "$(stat -c %a "$TIF")" 600
i=$(stat -c %i "$TIF")
eq "recreated: nothing happened" "$(ti_run 1 100200 $A $B)" $'a.service 0 0 -\nb.service 0 0 -'
eq "recreated: ... nothing written" "$(stat -c %i "$TIF")" "$i"
ti_set tuna 23
eq "recreated: a live document sees it at once" "$(ti_run 0 100300 $A $B)" $'a.service 1 1 100300\nb.service 0 0 -\n'"$R:a.service tunnels/INFO/1"
eq "recreated: ... and keeps nothing" "$(stat -c %i "$TIF")" "$i"
eq "recreated: the tick: A only, INFO" "$(ti_run 1 100400 $A $B)" $'a.service 1 1 100400\nb.service 0 0 -\n'"$R:a.service tunnels/INFO/1"
yes_ "recreated: B's line is what it was" grep -qxF $'b.service\ttunb\t2000\t22\t' "$TIF"
eq "recreated: the same look again is no second one" "$(ti_run 1 100400 $A $B | head -1)" "a.service 1 1 100400"
# away during a tick, back with another number at the next: once
ti_set tuna -
eq "recreated: gone right now" "$(ti_run 1 100600 a.service:1000:77: $B | head -1)" "a.service 2 2 100600 gone"
eq "recreated: ... still gone: not again" "$(ti_run 1 100800 a.service:1000:77: $B | head -1)" "a.service 2 2 100600 gone"
ti_set tuna 24
eq "recreated: ... back: not again" "$(ti_run 1 101000 $A $B | head -1)" "a.service 2 2 100600"
ti_set tuna 25
eq "recreated: the third: WARN" "$(ti_run 1 101200 $A $B)" $'a.service 3 3 101200\nb.service 0 0 -\n'"$R:a.service tunnels/WARN/4"
eq "recreated: an hour after the first: two left, INFO" "$(ti_run 1 104100 $A $B)" $'a.service 2 3 101200\nb.service 0 0 -\n'"$R:a.service tunnels/INFO/1"
eq "recreated: two hours on: no finding, the day's count stays" "$(ti_run 1 109000 $A $B)" $'a.service 0 3 101200\nb.service 0 0 -'
eq "recreated: a day later: forgotten" "$(ti_run 1 187700 $A $B)$(grep -c , "$TIF" || true)" $'a.service 0 0 -\nb.service 0 0 -0'
# a restart of the unit is no secret: a new run, a new history
ti_set tuna 26
ti_run 1 187800 $A $B >/dev/null
ti_set tuna 27
eq "recreated: the unit was restarted: begins again" "$(ti_run 1 187900 a.service:5000:78:tuna $B)" $'a.service - - -\nb.service 0 0 -'
eq "recreated: ... from there on" "$(ti_run 1 188000 a.service:5000:78:tuna $B | head -1)" "a.service 0 0 -"
eq "recreated: a unit that is down: nothing claimed, nothing kept" "$(ti_run 1 188100 a.service:5000::tuna $B)$(grep -c '^a' "$TIF" || true)" $'a.service - - -\nb.service 0 0 -0'
# another unit has the interface now, with another number: not A's doing
ti_run 1 188200 a.service:5000:78:tuna $B >/dev/null
ti_set tuna 31
eq "recreated: an interface that another unit took over is not counted" "$(ti_run 1 188300 a.service:5000:78: b.service:2000:88:tunb,tuna)" $'a.service - - -\nb.service 0 0 -'
# two interfaces of one unit in one tick: once
ti_set tuna 32
ti_set tunb 33
eq "recreated: both of one unit: one event" "$(ti_run 1 188400 b.service:2000:88:tunb,tuna)" $'b.service 1 1 188400\n'"$R:b.service tunnels/INFO/1"
eq "recreated: only units that systemd started" "$(ti_run 0 188500 pid9:2000:9:tuna x.service:0:9:tunb y.service::9:tunb | grep -vc ' - - -$' || true)" 0
cp "$TIF" "$T/ti/before"
eq "recreated: systemctl gave no answer: nothing claimed" "$(AUDIT_CUT=" systemctl" ti_run 1 188600 $B)" "b.service - - -"
yes_ "recreated: ... nothing forgotten" cmp -s "$TIF" "$T/ti/before"
printf 'x\ny\tz\n\tq\t1\t1\t\nb.service\ttunb\tzz\t9\t\n' >>"$TIF"
eq "recreated: damaged lines are dropped" "$(ti_run 1 188700 b.service:2000:88:tunb,tuna | head -1) $(grep -c '^[xy]\|zz' "$TIF" || true)" "b.service 1 1 188400 0"
eq "recreated: the clock was set back: not in the future" "$(ti_run 0 100 b.service:2000:88:tunb,tuna | head -1)" "b.service 1 1 100"
sed -i '1s/.*/# another-boot/' "$TIF"
eq "recreated: after a reboot nothing old is believed" "$(ti_run 1 188800 b.service:2000:88:tunb,tuna) $(head -1 "$TIF")" "b.service - - - # $BOOT"
printf '# %s\nb.service\ttunb\t2000\t33\t%s\n' "$BOOT" "$(seq -s, 200000 200519)" >"$TIF"
ti_set tunb 40
eq "recreated: the latest $TI_KEEP are kept" "$(ti_run 1 201000 $B | head -1) $(tail -1 "$TIF" | tr ',' '\n' | wc -l)" "b.service $TI_KEEP $TI_KEEP 201000 $TI_KEEP"
# An exit server at peak hour, 2026-12-28: five times in eight minutes, the same PID,
# 0 restarts, at the ticks it had. It was published with 100 points
rm -f -- "$TIF"
C=c.service:7:36447:tunc
at() { date -u -d "2026-12-28 $1" +%s; }
ti_set tunc 221
ti_run 1 "$(at 18:40:00)" $C >/dev/null
got=""
for i in 18:43:40/222 18:46:50/223 18:50:10/225 18:53:30/226 18:56:50/226 19:00:10/228 19:03:30/229; do
	ti_set tunc "${i#*/}"
	got+="${i%/*} $(ti_run 1 "$(at "${i%/*}")" $C | tail -1 | cut -d' ' -f2) "
done
eq "recreated: the real case is a WARN after seven minutes, CRIT when it goes on" "$got" \
	"18:43:40 tunnels/INFO/1 18:46:50 tunnels/INFO/1 18:50:10 tunnels/WARN/4 18:53:30 tunnels/WARN/4 18:56:50 tunnels/WARN/4 19:00:10 tunnels/WARN/4 19:03:30 tunnels/CRIT/6 "
ti_set tunc -
eq "recreated: the text" "$(
	QZOP_GD_STATE_DIR=$T/ti QZOP_SYS_NET=$T/tinet
	unset EPOCHSECONDS
	EPOCHSECONDS=$(at 19:06:00)
	BH=([c.service/start_us]=7 [c.service/pid]=1 [c.service/ifaces]="") BH_IDS=(c.service) FINDINGS=()
	ti_look
	ti_finding c.service tunc
	cut -d'|' -f4 <<<"${FINDINGS[0]}"
)" "Backhaul c.service recreated its interface tunc 7 times in the last hour, missing right now, without a restart of the service"

# --- section_backhaul: findings and score, unit by unit ------------------------
sect() ( # UNIT:ACTIVE:ENABLED:PID:CONFIG_STATE[:CONFIG FILE]... -> "CODE:UNIT/SEVERITY/POINTS ..." sorted, then the score
	QZOP_GD_STATE_DIR=$T/none AUDIT_SILENT=1 W_ELAPSED=2 DEFAULT_MTU=1500
	r_estab() { REPLY=0; }
	BH=() BH_IDS=() FINDINGS=() M=() M_KEYS=()
	for s; do
		IFS=: read -r u act en pid cs cf <<<"$s"
		BH_IDS+=("$u")
		BH["$u/active"]=$act BH["$u/enabled"]=$en BH["$u/pid"]=$pid BH["$u/config_state"]=$cs BH["$u/config"]=${cf:-/etc/$u.toml}
	done
	section_backhaul
	compute_score
	out=$(for f in "${FINDINGS[@]}"; do
		IFS='|' read -r _ pts sev _ _ _ code subj <<<"$f"
		echo "$code:$subj/$sev/$pts"
	done | sort | tr '\n' ' ')
	echo "${out:-none }$SCORE_TOTAL ${M[backhaul/${BH_IDS[0]}/verdict]} ${M[backhaul/${BH_IDS[0]}/config_state]}"
)
no_cfg() { sect "$1" | grep -c "backhaul_config_missing:${1%%:*}/CRIT/3" || true; }
eq "config missing, switched off, not running: no finding, 100 points" "$(sect off.service:inactive:disabled::missing)" "none 100 DISABLED missing"
eq "config missing, masked: no finding" "$(no_cfg off.service:inactive:masked::missing)" 0
eq "config missing, static and not running: no finding" "$(no_cfg off.service:inactive:static::missing)" 0
eq "config missing, systemd did not say anything: no finding" "$(no_cfg off.service:unknown:unknown::missing)" 0
eq "config missing, enabled and stopped: CRIT" "$(no_cfg on.service:inactive:enabled::missing)" 1
eq "config missing, enabled until the next boot: CRIT" "$(no_cfg on.service:inactive:enabled-runtime::missing)" 1
eq "config missing, disabled but running: CRIT" "$(no_cfg on.service:active:disabled:$$:missing)" 1
eq "config missing, no systemd, but a process: CRIT" "$(no_cfg pid9:running:n/a:$$:missing)" 1
eq "config missing, systemd keeps trying: CRIT" "$(no_cfg on.service:activating:disabled::missing)" 1
eq "config missing, disabled and failed: FAILED says it" "$(sect off.service:failed:disabled::missing)" "backhaul_failed:off.service/CRIT/6 94 FAILED missing"
eq "config there: no finding" "$(no_cfg on.service:active:enabled:$$:ok)" 0
eq "one off, one on, both without a file: only the one that is on" "$(sect off.service:inactive:disabled::missing on.service:inactive:enabled::missing)" \
	"backhaul_config_missing:on.service/CRIT/3 backhaul_not_running:on.service/WARN/2 95 DISABLED missing"
# one config file, several units (a relay at peak hour: three switched off, one running)
shared() { sect "$@" | grep -o 'backhaul_config_shared:[^ ]*' | paste -sd' ' || true; }
F=/etc/one.toml
OLD1=old1.service:inactive:disabled::ok:$F OLD2=old2.service:inactive:disabled::ok:$F
LIVE=new.service:active:enabled:$$:ok:$F
W=backhaul_config_shared:$F/WARN/2
eq "config shared, one runs, the others are switched off: no finding" "$(shared $OLD1 $OLD2 $LIVE)" ""
eq "config shared, whatever the order" "$(shared $LIVE $OLD1 $OLD2)" ""
eq "config shared, all switched off: no finding, 100 points" "$(sect $OLD1 $OLD2)" "none 100 DISABLED ok"
eq "config shared, masked and static, not running: no finding" "$(shared a.service:inactive:masked::ok:$F b.service:inactive:static::ok:$F $LIVE)" ""
eq "config shared, systemd did not say anything about one: no finding" "$(shared a.service:unknown:unknown::ok:$F $LIVE)" ""
eq "config shared, two run: WARN, once" "$(shared $LIVE two.service:active:enabled:$$:ok:$F)" "$W"
eq "config shared, one runs, one starts at the next boot: WARN" "$(shared $LIVE two.service:inactive:enabled::ok:$F)" "$W"
eq "config shared, two would start at the next boot: WARN" "$(shared a.service:inactive:enabled::ok:$F b.service:inactive:enabled::ok:$F)" "$W"
eq "config shared, one is disabled but runs: WARN" "$(shared $LIVE two.service:active:disabled:$$:ok:$F)" "$W"
eq "config shared, one is started again and again: WARN" "$(shared $LIVE two.service:activating:disabled::ok:$F)" "$W"
eq "config shared, a process without a unit: WARN" "$(shared $LIVE pid9:running:n/a:$$:ok:$F)" "$W"
eq "config shared, two of them, and one that is switched off comes first: WARN, once" "$(shared $OLD1 $LIVE two.service:active:enabled:$$:ok:$F)" "$W"
eq "config shared, two files: each by its own units" "$(shared $LIVE $OLD1 a.service:active:enabled:$$:ok:/etc/x.toml b.service:active:enabled:$$:ok:/etc/x.toml)" "backhaul_config_shared:/etc/x.toml/WARN/2"
eq "config shared: only those in use are named" "$(
	QZOP_GD_STATE_DIR=$T/none AUDIT_SILENT=1 W_ELAPSED=2 DEFAULT_MTU=1500
	r_estab() { REPLY=0; }
	BH=() BH_IDS=(old.service new.service two.service) FINDINGS=() M=() M_KEYS=()
	for u in "${BH_IDS[@]}"; do BH[$u/config]=$F BH[$u/config_state]=ok BH[$u/active]=active BH[$u/enabled]=enabled BH[$u/pid]=$$; done
	BH[old.service/active]=inactive BH[old.service/enabled]=disabled BH[old.service/pid]=""
	section_backhaul
	printf '%s\n' "${FINDINGS[@]}" | grep config_shared | cut -d'|' -f4
)" "Config $F shared by: new.service two.service"

printf '\ntunnel unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

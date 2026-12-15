#!/usr/bin/env bash
#
# Unit tests for modules/40-backhaul.sh: transport classes, PMTU -> mtu math,
# TOML mtu patching (comments, tokens, CRLF, commented keys, sections), the
# DF-ping PMTU search against a scripted fake `ping` (incl. a flaky path),
# IDLE-BURNING detection, restart ordering, MSS-clamp detection, and the
# per-tunnel planning gates with live probes stubbed. Touches only a temp dir.
#
# shellcheck disable=SC2034  # globals below are read by the sourced module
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
eq "gate: ipx, PMTU 1500, mtu 1320 -> raise" "${BT_ACT[bh.service]} ${BT_NEW[bh.service]}" "raise 1460"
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
eq "gate: lower on a 1400 path" "${BT_ACT[bh.service]} ${BT_NEW[bh.service]}" "lower 1360"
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

printf '\ntunnel unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

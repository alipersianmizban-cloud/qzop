#!/usr/bin/env bash
#
# Unit tests for v2.0's JSON documents (lib/json.sh, lib/telemetry.sh): the
# published schema, hostile and missing values, the 64 KiB and 5 s limits, a
# hung tool or DNS server, missing jq/python3, exact per-unit lookups, failed
# logins without their user names, the reason for missing log caps, the
# guardian's file. Live runs are read-only. With two real Backhaul units and
# the real guardian: tests/test_systemd.sh json.
#
# shellcheck disable=SC2034,SC2154,SC2317,SC2329,SC2030,SC2031,SC2016  # globals and stubs used by sourced code
set -euo pipefail

REPO=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
T=$(mktemp -d /tmp/qzop-unit.XXXXXX)
trap 'rm -rf -- "${T:?}"' EXIT
pass=0 fail=0
eq() { # NAME GOT WANT
	if [[ "$2" == "$3" ]]; then pass=$((pass + 1)); else
		fail=$((fail + 1))
		printf 'FAIL %s: got [%s] want [%s]\n' "$1" "$2" "$3" >&2
	fi
}
yes_() { # NAME cmd...
	local n=$1
	shift
	if "$@"; then pass=$((pass + 1)); else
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
	else pass=$((pass + 1)); fi
}
valid() { python3 -I "$REPO/tests/fixtures/check_schema.py" "$REPO/docs/schema/qzop-$1-1.json" "$2"; } # KIND FILE
# j FILE EXPRESSION: a Python expression over the document d, printed
j() { python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$1" "$2"; }
ms() { echo $((${EPOCHREALTIME/[.,]/} / 1000)); }

R=$T/root
mkdir -p "$R/etc/sysctl.d" "$R/etc/qzop" "$T/bin" "$T/state" "$T/log" "$T/run"
export QZOP_HOME=$REPO NO_COLOR=1
export QZOP_KZ_ROOT=$R QZOP_RA_ROOT=$R QZOP_DZ_ROOT=$R QZOP_DK_ROOT=$R
export QZOP_BACKUP_ROOT=$T/backups QZOP_LOG_DIR=$T/log QZOP_LOCK_FILE=$T/lock QZOP_KSTATE_LOCK=$T/klock
export QZOP_GD_STATE_DIR=$T/state QZOP_STATUS_FILE=$T/run/status.json QZOP_STALE_FILE=$T/run/stale.tsv QZOP_BTMP=$T/btmp
for f in common metrics nicq reassert profiler backup compare modules apply converge json telemetry status; do
	# shellcheck source=/dev/null
	source "$REPO/lib/$f.sh"
done
qz_modules_load
qz_init_colors
QZOP_QUIET=1

# ---------------------------------------------------------------------------
# The schema
# ---------------------------------------------------------------------------
for k in status audit; do
	js_schema "$k" >"$T/schema"
	yes_ "docs/schema/qzop-$k-1.json is what lib/json.sh writes" cmp -s "$T/schema" "$REPO/docs/schema/qzop-$k-1.json"
	: | js_render "$k" >"$T/doc"
	yes_ "$k: a document without one record is still valid" valid "$k" "$T/doc"
done
eq "every path is listed once" "$(js_fields | cut -d'|' -f1 | sort | uniq -d)" ""
eq "only known types" "$(js_fields | cut -d'|' -f2 | grep -vE '^((str|int|num|bool)!?|enum!?:[A-Za-z0-9_,-]+|(str|int|list):[0-9]+)$' || true)" ""
eq "scope is S or A, four columns" "$(js_fields | awk -F'|' 'NF != 4 || $3 !~ /^[SA]$/' || true)" ""
eq "the version in the title" "$(j "$REPO/docs/schema/qzop-status-1.json" 'd["title"]')" "qzop.status $JS_SCHEMA_VERSION"
no_ "the status document names findings, but gives no advice" grep -q '"recommendation"' "$REPO/docs/schema/qzop-status-1.json"
# additive only: every field of the schema 1.2 that hosts already publish
eq "nothing that schema 1.2 published is gone or has another type" "$(
	js_fields | cut -d'|' -f1,2 | sort >"$T/now"
	sort "$REPO/tests/fixtures/schema-1.2-fields.txt" | comm -23 - "$T/now"
)" ""
eq "the checker notices an unpublished field" "$(
	echo '{"x": 1}' >"$T/x"
	valid status "$T/x" 2>&1 | grep -c 'x: not in the schema' || true
)" 1

# ---------------------------------------------------------------------------
# Values
# ---------------------------------------------------------------------------
r() { printf '%b' "$1" | js_render status >"$T/doc"; }
r 'host.hostname\ta"b\\c\001\302\200\377\342\202\n'
yes_ "quotes, control characters, broken UTF-8: valid" valid status "$T/doc"
eq "quotes and backslashes survive" "$(j "$T/doc" 'd["host"]["hostname"].startswith("a\"b\\c")')" True
r 'host.hostname\tسلام \360\237\232\200\n'
eq "UTF-8 text survives" "$(j "$T/doc" 'd["host"]["hostname"]')" "سلام 🚀"
r "host.hostname\t$(printf 'é%.0s' {1..300})\n"
yes_ "a long string is cut, and not inside a character" valid status "$T/doc"
eq "cut to 240 bytes" "$(j "$T/doc" 'len(d["host"]["hostname"])')" 123
r 'state.cpu.load1\t0.50\nstate.cpu.load5\t-0.00\nhost.vcpus\t007\nstate.cpu.load15\t1e5\nstate.tcp.established\t?\nstate.tcp.time_wait\t12.9\nstate.tcp.orphans\t18446744073709551615\n'
eq "numbers" "$(j "$T/doc" '[d["state"]["cpu"], d["host"]["vcpus"], d["state"]["tcp"]["established"], d["state"]["tcp"]["time_wait"], d["state"]["tcp"]["orphans"]]')" \
	"[{'load1': 0.5, 'load5': 0.0, 'load15': None, 'load1_per_core': None}, 7, None, 12, 18446744073709551615]"
r 'complete\tyes\nstate.dns.service_active\t0\nhost.role\tpotato\nstate.guardian.timer_active\tmaybe\nhost.role_confidence\thigh\n'
eq "booleans and enums" "$(j "$T/doc" '[d["complete"], d["state"]["dns"]["service_active"], d["host"]["role"], d["state"]["guardian"]["timer_active"], d["host"]["role_confidence"]]')" \
	"[True, False, None, None, 'high']"
r 'converge.result\tfailed\nconverge.failed_steps.0\tdns\nconverge.at_unix\t5\n'
eq "converge record" "$(j "$T/doc" '[d["converge"][k] for k in ("result", "current", "failed_steps", "skipped_steps", "at_unix", "snapshot")]')" \
	"['failed', False, ['dns'], [], 5, None]"
r ''
eq "no converge yet" "$(j "$T/doc" 'd["converge"]["result"]')" never
r 'no.such.field\t1\ngarbage\n\t\n'
yes_ "unknown records are ignored" valid status "$T/doc"

# size: far more of everything than a server can have
awk 'BEGIN {
	x = sprintf("%200s", ""); gsub(/ /, "x", x)
	for (c = 0; c < 256; c++) for (f = 1; f <= 1; f++) printf "cpus.%d.cpu\t%d\ncpus.%d.boot_cumulative.softnet_packets\t99999999999\n", c, c, c
	for (i = 0; i < 40; i++) {
		printf "interfaces.%d.name\ttun%d\n", i, i
		for (q = 0; q < 64; q++) printf "interfaces.%d.queues.%d.queue\t%d\ninterfaces.%d.queues.%d.boot_cumulative.packets\t99999999999\n", i, q, q, i, q
	}
	for (i = 0; i < 40; i++) printf "tunnels.%d.unit\tbackhaul%d%s.service\ntunnels.%d.config.peer\t%s\n", i, i, x, i, x
	for (i = 0; i < 60; i++) printf "findings.%d.title\t%s\nfindings.%d.recommendation\t%s\n", i, x, i, x
}' >"$T/big"
for k in status audit; do
	js_render "$k" <"$T/big" >"$T/doc"
	yes_ "$k: huge input stays under 64 KiB ($(stat -c %s "$T/doc"))" test "$(stat -c %s "$T/doc")" -lt 65536
	yes_ "$k: and valid" valid "$k" "$T/doc"
	eq "$k: the cut lists are named" "$(j "$T/doc" '{"cpus", "tunnels", "interfaces"} <= set(d["truncated"])')" True
done
# a large real server: nothing is cut (8 vCPU, two 8-queue NICs, 4 tunnels)
awk 'BEGIN {
	for (c = 0; c < 8; c++) printf "cpus.%d.boot_cumulative.softnet_packets\t99999999999\n", c
	for (i = 0; i < 6; i++) for (q = 0; q < (i < 2 ? 9 : 1); q++) printf "interfaces.%d.queues.%d.boot_cumulative.packets\t99999999999\n", i, q
	for (i = 0; i < 4; i++) printf "tunnels.%d.unit\tbackhaul%d.service\n", i, i
	for (i = 0; i < 25; i++) printf "findings.%d.title\t%0100d\nfindings.%d.recommendation\t%0150d\n", i, 0, i, 0
}' | js_render audit >"$T/doc"
eq "a large real server fits uncut" "$(j "$T/doc" 'd["truncated"]')" "[]"
yes_ "with room to spare ($(stat -c %s "$T/doc"))" test "$(stat -c %s "$T/doc")" -lt 45000

# ---------------------------------------------------------------------------
# Counters of the window
# ---------------------------------------------------------------------------
sample() { # N ADD PLIMIT-LINE
	cat <<S
@softnet $1
$(printf '%08x 00000002 0000000%x 0 0 0 0 0 0 0 0 0 00000000' $((4096 + $2)) $((1 + $2)))
$(printf '0000000f 00000000 00000000 0 0 0 0 0 0 0 0 0 00000002')
@snmp $1
Tcp: RtoAlgorithm OutSegs RetransSegs
Tcp: 1 $((1000 + $2 * 100)) $((10 + $2))
Udp: InDatagrams NoPorts RcvbufErrors
Udp: $((500 + $2)) 7 $((40 + $2))
UdpLite: InDatagrams RcvbufErrors
UdpLite: 0 999
Ip: OutDiscards
Ip: 3
@netstat $1
TcpExt: ListenOverflows TCPAbortOnMemory
TcpExt: 0 $((9 + $2))
@stat $1
cpu  0 0 0 0 0 0 0 0 0 0
cpu0 $((100 + $2 * 10)) 0 0 $((800 + $2 * 40)) 0 0 0 0 0 0
cpu2 0 0 0 $((800 + $2 * 25)) 0 0 $(($2 * 25)) 0 0 0
@dev $1
Inter-|   Receive
 face |bytes
  eth0:$((1000 + $2 * 200)) 5 0 0 0 0 0 0 2000 6 0 $((1 + $2)) 0 0 0 0
tun1: 70 1 0 0 0 0 0 0 80 1 0 0 0 0 0 0
 tun10: 7 1 0 0 0 0 0 0 8 1 0 0 0 0 0 0
@tc $1
qdisc noqueue 0: dev lo root refcnt 2
 Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)
qdisc mq 8001: dev eth0 root
 Sent 5 bytes 99 pkt (dropped 4, overlimits 0 requeues 0)
 backlog 0b 0p requeues 0
qdisc fq 8002: dev eth0 parent 8001:b limit 10000p flow_limit 1000p buckets 1024
 Sent 5 bytes $((50 + $2)) pkt (dropped $((4 + $2)), overlimits 0 requeues 0)
 backlog 0b 12p requeues 0
  flows 1 (inactive 0 throttled 0)
$3
qdisc fq 8003: dev eth0 parent 8001:1 limit 10000p flow_limit 100p buckets 1024
 Sent 5 bytes 40 pkt (dropped 0, overlimits 0 requeues 0)
 backlog 0b 0p requeues 0
qdisc fq $([[ "$1" == 0 ]] && echo 8009: || echo 800a:) dev tun1 root refcnt 2 limit 10000p flow_limit 100p buckets 1024
 Sent 5 bytes 3 pkt (dropped 0, overlimits 0 requeues 0)
 backlog 0b 0p requeues 0
S
}
{
	sample 0 0 "  gc 0 highprio 0 throttled 0 flows_plimit 7"
	sample 1 4 "  gc 0 highprio 0 throttled 0 flows_plimit 15"
} | tm_counters "eth0 tun1" 2 >"$T/rec"
js_render status <"$T/rec" >"$T/doc"
yes_ "window: valid" valid status "$T/doc"
eq "softnet: CPU numbers come from the file (cpu1 offline)" "$(j "$T/doc" '[(c["cpu"], c["boot_cumulative"]["softnet_packets"], c["live_delta"]["softnet_squeezed"]) for c in d["cpus"]]')" "[(0, 4100, 4), (2, 15, 0)]"
eq "softnet: totals" "$(j "$T/doc" '[d["boot_cumulative"]["softnet"], d["live_delta"]["softnet"]["packets"]]')" "[{'packets': 4115, 'dropped': 2, 'squeezed': 5}, 4]"
eq "per CPU: softirq and idle" "$(j "$T/doc" '[(c["live_delta"]["softirq_pct"], c["live_delta"]["idle_pct"]) for c in d["cpus"]]')" "[(0.0, 80.0), (50.0, 50.0)]"
eq "TCP and UDP: total and window" "$(j "$T/doc" '[d[g][a][b] for g in ("boot_cumulative", "live_delta") for a, b in (("tcp", "retransmits"), ("tcp", "retransmit_pct"), ("tcp", "abort_on_memory"), ("udp", "rcvbuf_errors"))]')" "[14, 1.0, 13, 44, 4, 1.0, 4, 4]"
eq "interface: rate and drops" "$(j "$T/doc" '[d["interfaces"][0]["live_delta"]["rx_bytes_per_s"], d["interfaces"][0]["live_delta"]["tx_dropped"], d["interfaces"][0]["boot_cumulative"]["rx_bytes"], d["interfaces"][1]["boot_cumulative"]["rx_bytes"]]')" "[400, 4, 1800, 70]"
eq "fq per queue: hexadecimal queue, limit, plimit total/window/rate" \
	"$(j "$T/doc" '[(q["queue"], q["handle"], q["flow_limit"], q["backlog_packets"], q["boot_cumulative"]["flows_plimit"], q["live_delta"]["flows_plimit"], q["live_delta"]["flows_plimit_per_s"]) for q in d["interfaces"][0]["queues"]]')" \
	"[(None, '8001:', None, 0, None, None, None), (10, '8002:', 1000, 12, 15, 8, 4.0), (0, '8003:', 100, 0, 0, 0, 0.0)]"
eq "fq sum per interface" "$(j "$T/doc" '[(i["boot_cumulative"]["fq_flows_plimit"], i["live_delta"]["fq_flows_plimit"]) for i in d["interfaces"]]')" "[(15, 8), (0, 0)]"
eq "a queue created during the window has no difference" "$(j "$T/doc" '[d["interfaces"][1]["queues"][0]["live_delta"]["packets"], d["interfaces"][1]["queues"][0]["boot_cumulative"]["packets"]]')" "[None, 3]"
{
	sample 0 4 "  flows_plimit 90"
	sample 1 0 "  flows_plimit 2"
} | tm_counters "eth0" 2 | js_render status >"$T/doc"
eq "a counter that restarted never goes negative" "$(j "$T/doc" '[d["interfaces"][0]["live_delta"]["fq_flows_plimit"], d["live_delta"]["udp"]["rcvbuf_errors"], d["interfaces"][0]["live_delta"]["rx_bytes_per_s"]]')" "[0, 0, 0]"
: | tm_counters "eth0" 2 | js_render status >"$T/doc"
yes_ "no counters at all: valid" valid status "$T/doc"

# ---------------------------------------------------------------------------
# MSS clamp: the exact interface, never one whose name starts the same
# ---------------------------------------------------------------------------
NFT='table inet qzop_mss {
	chain forward {
		oifname "tun1" meta nfproto ipv4 tcp flags & (fin | syn | rst) == syn tcp option maxseg size > 1280 tcp option maxseg size set 1280
		oifname "tun1" meta nfproto ipv6 tcp flags & (fin | syn | rst) == syn tcp option maxseg size > 1260 tcp option maxseg size set 1260
		oifname "tun10" meta nfproto ipv4 tcp flags & (fin | syn | rst) == syn tcp option maxseg size set rt mtu
	}
}'
eq "MSS: tun1" "$(tm_mss_of tun1 <<<"$NFT")" "1 1280 1260"
eq "MSS: tun10 follows the route" "$(tm_mss_of tun10 <<<"$NFT")" "1 - -"
eq "MSS: tun has no rule" "$(tm_mss_of tun <<<"$NFT")" "0 - -"

# ---------------------------------------------------------------------------
# Failed logins
# ---------------------------------------------------------------------------
NOW=$(date +%s)
btmp() { # AGE_S ADDRESS NAME ...
	python3 -I - "$NOW" "$@" <<'PY'
import ipaddress, struct, sys
now, a = int(sys.argv[1]), sys.argv[2:]
for i in range(0, len(a), 3):
    ip = ipaddress.ip_address(a[i + 1]).packed.ljust(16, b"\0")
    r = struct.pack("<hhi32s4s32s256shhiii16s20s", 6, 0, 99, b"ssh:notty", b"", a[i + 2].encode(), a[i + 1].encode(), 0, 0, 0, now - int(a[i]), 0, ip, b"")
    assert len(r) == 384
    sys.stdout.buffer.write(r)
PY
}
btmp 200000 192.0.2.9 old 7200 203.0.113.7 hunter2 3600 203.0.113.7 'MyPassw0rd!' 60 2001:db8::1 toor99 30 ::ffff:198.51.100.4 toor99 20 203.0.113.7 toor99 >"$QZOP_BTMP"
tm_btmp "$QZOP_BTMP" "$NOW" 1 >"$T/rec"
js_render audit <"$T/rec" >"$T/doc"
eq "logins: only the last day, per hour, addresses" "$(j "$T/doc" 'd["state"]["ssh"]')" "{'failed_logins_per_hour': 2.5, 'failed_logins_sampled': 5, 'sample_hours': 2.0, 'source_count': 3}"
eq "logins: most first, IPv4 in IPv6 as IPv4" "$(j "$T/doc" '[(s["address"], s["failures"]) for s in d["audit"]["login_sources"]][0], sorted(s["address"] for s in d["audit"]["login_sources"])')" \
	"(('203.0.113.7', 3), ['198.51.100.4', '2001:db8:0:0:0:0:0:1', '203.0.113.7'])"
no_ "logins: no user name leaves the file" grep -qE 'hunter2|MyPassw0rd|toor99|notty' "$T/rec" "$T/doc"
eq "logins: the status document has no addresses" "$(tm_btmp "$QZOP_BTMP" "$NOW" 0 | grep -c address || true)" 0
: >"$QZOP_BTMP"
touch -d '-6 hours' "$QZOP_BTMP"
eq "logins: an empty file rotated 6 h ago" "$(tm_btmp "$QZOP_BTMP" "$NOW" 0 | js_render status >"$T/doc" && j "$T/doc" '[d["state"]["ssh"]["failed_logins_per_hour"], round(d["state"]["ssh"]["sample_hours"])]')" "[0.0, 6]"
rm -f "$QZOP_BTMP"
eq "logins: no file, no statement" "$(TM_FD=1 tm_sec_logins)" ""
btmp 1 203.0.113.7 x >"$T/one"
for _ in {1..13}; do cat "$T/one" "$T/one" >"$T/two" && mv "$T/two" "$T/one"; done
printf 'torn' >>"$T/one"
eq "logins: a big file is sampled from its end" "$(tm_btmp "$T/one" "$NOW" 0 | sed -n 's/^state.ssh.failed_logins_sampled\t//p')" 5000

# ---------------------------------------------------------------------------
# Why there are no size caps for the system logs
# ---------------------------------------------------------------------------
V=$T/varlog
mkdir -p "$V"
why() { (
	QZOP_DK_VARLOG=$V
	eval "${1:-:}"
	dk_syslog_why | cut -f1
); }
HAVE_LR='have() { [[ $1 == logrotate ]] || command -v "$1" >/dev/null; }'
eq "log caps: no logrotate" "$(why 'have() { return 1; }')" no_logrotate
eq "log caps: nothing to cap (CLY927522)" "$(why "$HAVE_LR; DK_RSYSLOG_ROTATE=/nonexistent")" no_log_files
yes_ "log caps: says that rsyslog is missing" grep -q 'rsyslog is not installed' <<<"$(
	QZOP_DK_VARLOG=$V DK_RSYSLOG_ROTATE=/nonexistent
	eval "$HAVE_LR"
	dk_syslog_why
)"
touch "$V/syslog"
eq "log caps: syslog without rsyslog's helper is not ours to rotate" "$(why "$HAVE_LR; DK_RSYSLOG_ROTATE=/nonexistent")" no_log_files
eq "log caps: not set up yet" "$(why "$HAVE_LR; DK_RSYSLOG_ROTATE=/bin/true")" not_configured
eq "log caps: capped elsewhere" "$(why "$HAVE_LR; DK_RSYSLOG_ROTATE=/bin/true; dk_lr_sized() { cat >/dev/null; }")" already_capped
eq "log caps: disabled" "$(why 'QZOP_SYSLOG_CAP=0')" disabled
dk_syslog_conf 1 1 /usr/lib/rsyslog/rsyslog-rotate "/var/log/syslog /var/log/kern.log" >"$R$DK_F_SYSLOG"
eq "log caps: active" "$(why)" active
TM_FD=1 tm_sec_config | js_render status >"$T/doc"
eq "log caps: files and sizes in the document" "$(j "$T/doc" '[d["config"]["log_caps"]["managed"], sorted((f["path"], f["cap_bytes"]) for f in d["config"]["log_caps"]["files"])]')" \
	"[True, [('/var/log/btmp', 10485760), ('/var/log/kern.log', 20971520), ('/var/log/syslog', 20971520)]]"
rm -f "$R$DK_F_SYSLOG"

# ---------------------------------------------------------------------------
# Drift against the saved values; reading must not write
# ---------------------------------------------------------------------------
live=$(cat /proc/sys/net/core/somaxconn)
printf '# qzop-optin: udp-rcvbuf=1048576\nnet.core.somaxconn = %s\n' "$((live + 1000))" >"$R/etc/sysctl.d/99-qzop-net.conf"
TM_FD=1 tm_sec_config | js_render status >"$T/doc"
eq "drift: named, and opt-ins" "$(j "$T/doc" '[d["config"]["kernel"]["managed_by_qzop"], len(d["state"]["kernel"]["drifted_keys"]), "somaxconn" in d["state"]["kernel"]["drifted_keys"][0], d["config"]["opt_ins"]["udp_rcvbuf"], d["config"]["opt_ins"]["max_orphans"]]')" "[True, 1, True, True, False]"
eq "drift: reading did not repair it" "$(cat /proc/sys/net/core/somaxconn)" "$live"
rm -f "$R/etc/sysctl.d/99-qzop-net.conf"

# ---------------------------------------------------------------------------
# DNS numbers
# ---------------------------------------------------------------------------
dns_stubs() {
	_tm_dns_conf() { return 0; }
	_tm_dns_stale_on() { return 0; }
	_dz_conf_val() { echo 86400; }
	_dz_our_upstreams() { echo "192.0.2.1 192.0.2.2"; }
	qz_svc_active() { return 0; }
	_dz_dnsmasq_pid() { echo $$; }
	dz_chaos_stats() { printf 'cache_size=10000\nlocal=900\nforwarded=100\n'; }
	dz_query() { [[ "$1" == 127.0.0.1 ]] && echo "0 0.4 192.0.2.80" || echo "0 41.5 192.0.2.80"; }
	_dz_stats_signal() {
		echo x >>"$T/signals"
		printf 'local=900\nforwarded=100\nstale=50\n'
	}
}
: >"$T/signals"
(
	dns_stubs
	TM_FD=1
	_tm_stale_needed || echo "BROKEN: needed" >&2
	tm_sec_dns
	tm_sec_dns_stale
) | js_render status >"$T/doc"
yes_ "dns: valid" valid status "$T/doc"
eq "dns: not an Iran network: interception not asked" "$(j "$T/doc" 'd["state"]["dns"]["intercepted"]')" None
intercepted() { # ANSWER OF 192.0.2.1 [TM_SAVE] -> state.dns.intercepted
	(
		dns_stubs
		QZOP_DNS_PROBE_FILE=$T/run/icp ans=$1 TM_FD=1 TM_SAVE=${2:-0}
		m_set role/detected iran-relay
		dz_nowhere() { [[ "$ans" == - ]] || echo "$ans"; }
		tm_sec_dns
	) | js_render status >"$T/doc2"
	valid status "$T/doc2" || echo "BROKEN: schema" >&2
	j "$T/doc2" 'd["state"]["dns"]["intercepted"]'
}
eq "dns: intercepted true / false / could not ask" "$(intercepted "api.telegram.org 10.10.34.35") $(intercepted timeout) $(intercepted -)" "True False None"
no_ "dns: a live document writes nothing" test -e "$T/run/icp"
eq "dns: the guardian's own does" "$(intercepted "api.telegram.org 10.10.34.35" 1) $(cut -d' ' -f2- "$T/run/icp")" "True 1 api.telegram.org 10.10.34.35"
rm -f "$T/run/icp"
eq "dns: share, stale, latencies" "$(j "$T/doc" '[d["state"]["dns"][k] for k in ("answered_without_waiting_pct", "stale_pct", "cache_latency_ms", "upstream_latency_ms", "upstream")] + [d["boot_cumulative"]["dns"]["stale_answers"], d["boot_cumulative"]["dns"]["counted_from"]]')" \
	"[95.0, 5.0, 0.4, 41.5, '192.0.2.1', 50, 'service_start']"
eq "dns: both answered" "$(j "$T/doc" '[d["state"]["dns"]["cache_answers"], d["state"]["dns"]["upstream_answers"]]')" "[True, True]"
eq "dns: a dead upstream behind a live cache" "$(
	dns_stubs
	dz_query() { [[ "$1" == 127.0.0.1 ]] && echo "0 0.4 192.0.2.80" || echo timeout; }
	TM_FD=1 tm_sec_dns | js_render status >"$T/doc"
	j "$T/doc" '[d["state"]["dns"][k] for k in ("cache_answers", "upstream_answers", "upstream_latency_ms")]'
)" "[True, False, None]"
eq "dns: dnsmasq was asked for its journal dump once" "$(wc -l <"$T/signals")" 1
(
	dns_stubs
	_tm_dnsmasq_start
	echo "$TM_DNS_ID $(date +%s) 800 100 40" >"$QZOP_STALE_FILE"
	_tm_stale_needed && echo "BROKEN: still needed" >&2
	TM_FD=1 tm_sec_dns
) | js_render status >"$T/doc"
eq "dns: the guardian's reading is used" "$(j "$T/doc" 'd["boot_cumulative"]["dns"]["stale_answers"]')" 40
eq "dns: no second dump" "$(wc -l <"$T/signals")" 1
(
	dns_stubs
	echo "1 1 $(date +%s) 800 100 40" >"$QZOP_STALE_FILE"
	_tm_stale_needed && echo yes
) >"$T/out" || true
eq "dns: a reading of an earlier dnsmasq is not" "$(cat "$T/out")" yes

# ---------------------------------------------------------------------------
# Findings: a count without a name helps nobody
# ---------------------------------------------------------------------------
health_doc() { # KIND -> $T/doc
	(
		FINDINGS=()
		finding cpu_steal compute 5 WARN "CPU steal 7% (>5%)" "x" provider
		finding backhaul_stalled tunnels 6 CRIT "Backhaul b.service is STALLED | now" "restart it" audit
		finding rx_queue_loss tunnels 1 INFO "RX queue 5 of ens160 loses packets" "x" 2
		finding cpu_load compute 12 CRIT "CPU oversubscribed: load5/core = 2.9" "x" audit
		compute_score
		TM_FD=1 TM_KIND=$1
		tm_sec_health
	) | js_render "$1" >"$T/doc"
	yes_ "findings: $1 document is valid" valid "$1" "$T/doc"
}
for k in status audit; do
	health_doc "$k"
	eq "findings: $k: every critical one is named, the heaviest first" "$(j "$T/doc" '[d["health"]["critical"], [(f["code"], f["points"], f["category"]) for f in d["findings"] if f["severity"] == "CRIT"]]')" \
		"[2, [('cpu_load', 12, 'compute'), ('backhaul_stalled', 6, 'tunnels')]]"
	eq "findings: $k: counts and list agree" "$(j "$T/doc" '[d["health"][k] for k in ("critical", "warning", "info")] == [[f["severity"] for f in d["findings"]].count(s) for s in ("CRIT", "WARN", "INFO")]')" True
	eq "findings: $k: titles" "$(j "$T/doc" '[f["title"] for f in d["findings"]][1:3]')" "['Backhaul b.service is STALLED / now', 'CPU steal 7% (>5%)']"
done
eq "findings: only the audit has the advice" "$(j "$T/doc" 'd["findings"][1]["recommendation"]')" "restart it"
eq "findings: every call has a code, category, points and severity" "$(grep -nE '(^|[^_[:alnum:]$])finding [^A-Z]' "$REPO"/lib/profiler.sh | grep -vE '^[0-9]+:(#|.*rpt_note)' | grep -vE 'finding [a-z][a-z0-9_]+ (compute|disk|kernel|tunnels|dns) [0-9]+ (CRIT|WARN|INFO) "' || true)" ""

# ---------------------------------------------------------------------------
# Idle time: one total with, one without qzop's own use
# ---------------------------------------------------------------------------
# two CPUs, 2 s, 100 ticks/s: 400 ticks; qzop used 30 user + 10 system of them
s0="cpu 1000 0 500 8000 10 0 90 0 0 0"
s1="cpu 1100 0 560 8200 20 0 110 10 0 0"
printf '@stat %s\n' "0
cpu0 500 0 250 4000 5 0 45 0 0 0
cpu1 500 0 250 4000 5 0 45 0 0 0" "1
cpu0 560 0 290 4080 10 0 55 5 0 0
cpu1 540 0 270 4120 10 0 55 5 0 0" >"$T/percpu"
read -r us sy _ _ _ _ id self <<<"$(mx_cpu_pct "$s0" "$s1" "7 3" "37 13")"
eq "cpu: idle has qzop's own use, user and system do not" "$us $sy $id $self" "17.5 12.5 60.0 10.0"
{
	tm_counters "" 2 <"$T/percpu"
	printf 'live_delta.cpu.idle_pct\t%s\nlive_delta.cpu.qzop_self_pct\t%s\n' "$id" "$self"
} | js_render status >"$T/doc"
yes_ "cpu: valid" valid status "$T/doc"
eq "cpu: the document's per-CPU average + qzop_self_pct = idle_pct" "$(j "$T/doc" '[[c["live_delta"]["idle_pct"] for c in d["cpus"]], abs(sum(c["live_delta"]["idle_pct"] for c in d["cpus"]) / len(d["cpus"]) + d["live_delta"]["cpu"]["qzop_self_pct"] - d["live_delta"]["cpu"]["idle_pct"]) < 0.15]')" "[[40.0, 60.0], True]"
eq "cpu: qzop's children are never more than was used" "$(mx_cpu_pct "$s0" "$s1" "0 0" "900 900")" "0.0 0.0 2.5 0.0 5.0 2.5 90.0 40.0"
eq "cpu: no window" "$(mx_cpu_pct "$s0" "$s0" "0 0" "0 0")" "0.0 0.0 0.0 0.0 0.0 0.0 0.0 0.0"

# ---------------------------------------------------------------------------
# Deadline, with a stubbed audit
# ---------------------------------------------------------------------------
run_doc() { # NAME KIND SETUP -> $T/doc, RC, MS
	local t0
	t0=$(ms) RC=0
	(
		eval "$3"
		tm_main "$2" 1
	) >"$T/doc" 2>"$T/err" || RC=$?
	MS=$(($(ms) - t0))
	yes_ "$1: valid" valid "$2" "$T/doc"
	eq "$1: nothing on stderr" "$(cat "$T/err")" ""
}
FAST='audit_collect() { _tm_window 0; sleep "$1"; _tm_window 1; for s in hardware role kernel nic dns xui backhaul disk score; do _tm_on_section $s; done; }'
is_root() { return 0; }
run_doc "complete" status "$FAST"
eq "complete: rc 0" "$RC $(j "$T/doc" '[d["complete"], d["errors"], d["source"], d["window_s"]]')" "0 [True, [], 'live', 1]"
run_doc "hung DNS" status "$FAST; dns_stubs; dz_query() { sleep 60; }"
eq "hung DNS: rc 3, only dns is missing" "$RC $(j "$T/doc" '[d["complete"], [(e["section"], e["code"]) for e in d["errors"]]]')" "3 [False, [('dns', 'deadline')]]"
eq "hung DNS: the rest is there, and what dns had already" "$(j "$T/doc" '[len(d["cpus"]) > 0, d["boot_cumulative"]["dns"]["forwarded"], d["health"]["score"] is not None]')" "[True, 100, True]"
yes_ "hung DNS: at the deadline ($MS ms)" test "$MS" -lt 4200
no_ "hung DNS: nothing left running" pgrep -f 'sleep 60$'
run_doc "hung audit" audit 'audit_collect() { trap "" TERM; sleep 61; }'
eq "hung audit: rc 3, every section named" "$RC $(j "$T/doc" '[e["section"] for e in d["errors"]]')" \
	"3 ['dns', 'host', 'role', 'kernel', 'network', 'kernel_log', 'sockets', 'logins', 'probes', 'xray', 'tunnels', 'health']"
eq "hung audit: config was finished before" "$(j "$T/doc" 'd["config"]["kernel"]["swappiness"]')" "$(cat /proc/sys/vm/swappiness)"
no_ "hung audit: nothing left running" pgrep -f 'sleep 61$'
run_doc "crash" status 'audit_collect() { kill -KILL "$BASHPID"; }'
eq "crash: rc 3, code failed" "$RC $(j "$T/doc" 'sorted({e["code"] for e in d["errors"]})')" "3 ['failed']"
yes_ "crash: does not wait for the deadline ($MS ms)" test "$MS" -lt 2500
run_doc "not root" status "$FAST; is_root() { return 1; }"
eq "not root: said so" "$RC $(j "$T/doc" '[(e["section"], e["code"]) for e in d["errors"]]')" "3 [('permissions', 'not_root')]"
unset -f is_root
is_root() { [[ $EUID -eq 0 ]]; }

# ---------------------------------------------------------------------------
# The real command, with this machine's tools
# ---------------------------------------------------------------------------
live_cmd() { # NAME WANT_RC PATH ARGS...
	local n=$1 want=$2 p=$3 t0 rc=0
	shift 3
	t0=$(ms)
	PATH=$p "$REPO/qzop" "$@" >"$T/doc" 2>"$T/err" || rc=$?
	MS=$(($(ms) - t0))
	eq "$n: rc" "$rc" "$want"
	eq "$n: nothing on stderr" "$(cat "$T/err")" ""
	yes_ "$n: valid" valid "${1#--}" "$T/doc"
	yes_ "$n: under 5 s ($MS ms)" test "$MS" -lt 5000
	yes_ "$n: under 64 KiB ($(stat -c %s "$T/doc"))" test "$(stat -c %s "$T/doc")" -lt 65536
}
want=0
[[ $EUID -eq 0 ]] || want=3
before=$(cat /proc/sys/net/core/somaxconn /proc/sys/net/ipv4/tcp_max_orphans)
live_cmd "status" "$want" "$PATH" --status --json
live_cmd "audit" "$want" "$PATH" --audit --json
eq "audit: benchmark and score" "$(j "$T/doc" '[len(d["audit"]["dns_benchmark"]) >= 4, len(d["audit"]["sysctl"]) > 10, len(d["health"]["categories"])]')" "[True, True, 5]"
live_cmd "audit --quick" "$want" "$PATH" --audit --json --quick
eq "audit --quick: no probe" "$(j "$T/doc" '[d["audit"]["dns_benchmark"], d["audit"]["path_mtu"]]')" "[[], []]"
eq "nothing was changed" "$(cat /proc/sys/net/core/somaxconn /proc/sys/net/ipv4/tcp_max_orphans)" "$before"
no_ "a live run writes no status file" test -e "$QZOP_STATUS_FILE"

# without the optional tools: same shape
mkdir "$T/few"
for d in /usr/sbin /usr/bin /sbin /bin; do
	for f in "$d"/*; do
		case "${f##*/}" in jq | python3* | ethtool | nft | dig | ping | tc) continue ;; esac
		ln -s "$f" "$T/few/" 2>/dev/null || true
	done
done
live_cmd "no jq, python3, ethtool, nft, dig, ping, tc" "$want" "$T/few" --status --json
eq "no tc: queues are unknown, the rest is there" "$(j "$T/doc" '[len(d["interfaces"]) > 0, d["interfaces"][0]["queues"], d["boot_cumulative"]["softnet"]["packets"] is not None]')" "[True, [], True]"
# a tool that never returns
printf '#!/bin/sh\nexec sleep 62\n' >"$T/bin/ss"
chmod +x "$T/bin/ss"
live_cmd "hung ss" 3 "$T/bin:$PATH" --status --json
eq "hung ss: named" "$(j "$T/doc" '[d["complete"], "sockets" in [e["section"] for e in d["errors"]]]')" "[False, True]"
no_ "hung ss: nothing left running" pgrep -f 'sleep 62$'
# systemd or nft that never answers costs its own section, not the others
mkdir "$T/bin2"
printf '#!/bin/sh\nexec sleep 63\n' | tee "$T/bin2/systemctl" >"$T/bin2/nft"
chmod +x "$T/bin2/systemctl" "$T/bin2/nft"
run_doc "hung systemctl and nft" status "PATH=$T/bin2:\$PATH; has_systemd() { return 0; }; AUDIT_JSON=1"
eq "hung systemctl and nft: named, everything else is there" "$RC $(j "$T/doc" '[sorted({e["section"] for e in d["errors"]} - {"permissions", "dns", "dns_stale"}), d["host"]["vcpus"] is not None, d["state"]["tcp"]["established"] is not None, d["health"]["score"] is not None]')" "3 [['role', 'tunnels'], True, True, True]"
no_ "hung systemctl: nothing left running" pgrep -f 'sleep 63$'
# large packets vanish on the way: each step of the path MTU search takes 1 s,
# the document does not wait for its end, and several peers do not add up
mkdir "$T/bin3"
printf '#!/bin/sh\ncase "$*" in *" do "*) sleep 1.2 && exit 1 ;; esac\n' >"$T/bin3/ping"
chmod +x "$T/bin3/ping"
got=$(
	DEFAULT_MTU=9000 PATH=$T/bin3:$PATH TM_KIND=audit AUDIT_SILENT=1 AUDIT_QUICK=1 AUDIT_PMTU=1
	BH=() BH_IDS=(10 11 12 13)
	for u in "${BH_IDS[@]}"; do BH["$u/cfg/peer"]=203.0.113.$u; done
	_tm_prefetch
	t0=$(ms)
	section_pmtu
	(($(ms) - t0 < 3400)) && echo "in time: ${M[nic/pmtu/203.0.113.10]} ${M[nic/pmtu/203.0.113.13]} ${M[nic/pmtu/1.1.1.1]}"
	true
)
eq "five silent path MTUs: one wait" "$got" "in time: unknown unknown unknown"
live_cmd "audit, silent path MTU" "$want" "$T/bin3:$PATH" --audit --json
eq "silent path MTU: unknown, nothing missing" "$(j "$T/doc" '[[p["result"] for p in d["audit"]["path_mtu"] if p["target"] == "1.1.1.1"], [e for e in d["errors"] if e["section"] != "permissions"]]')" "[['unknown'], []]"
# interrupted: the collector goes with it
PATH=$T/bin:$PATH "$REPO/qzop" --status --json >/dev/null 2>&1 &
p=$!
sleep 1
kill -TERM "$p"
wait "$p" 2>/dev/null || true
sleep 0.5
no_ "interrupted: no collector left" pgrep -f "^[^ ]*bash $REPO/qzop --status --json"
rc=0
"$REPO/qzop" --status --json --watch >"$T/out" 2>&1 || rc=$?
eq "--json --watch is refused" "$rc" 2

# ---------------------------------------------------------------------------
# The guardian's file
# ---------------------------------------------------------------------------
GD_TIMER=qzop-test-none.timer
tm_guardian_begin
audit_collect 1 >/dev/null 2>&1
tm_guardian_measured
eq "guardian: the hook is gone after the window" "$MX_WINDOW_HOOK$KZ_ABORT_SKIP" 0
tm_guardian_write
yes_ "guardian: valid" valid status "$QZOP_STATUS_FILE"
eq "guardian: source, complete" "$(j "$QZOP_STATUS_FILE" '[d["source"], d["complete"], d["errors"], d["refresh_interval_s"]]')" "['guardian', True, [], None]"
eq "guardian: per-queue and per-CPU numbers, too" "$(j "$QZOP_STATUS_FILE" '[len(d["cpus"]) > 0, len(d["interfaces"]) > 0, d["live_delta"]["softnet"]["packets"] is not None, d["health"]["score"] is not None]')" "[True, True, True, True]"
yes_ "guardian: fresh" test "$(($(date +%s) - $(j "$QZOP_STATUS_FILE" 'd["generated_at_unix"]')))" -lt 15
eq "guardian: 0640" "$(stat -c %a "$QZOP_STATUS_FILE")" 640
[[ $EUID -ne 0 ]] || eq "guardian: root:adm" "$(stat -c %U:%G "$QZOP_STATUS_FILE")" root:adm
eq "guardian: no temp file left" "$(find "$T/run" -name '.qzop-status*')" ""
ino=$(stat -c %i "$QZOP_STATUS_FILE")
exec 7<"$QZOP_STATUS_FILE"
tm_guardian_write
yes_ "guardian: replaced, not rewritten in place" test "$(stat -c %i "$QZOP_STATUS_FILE")" != "$ino"
cat <&7 >"$T/doc"
exec 7<&-
yes_ "guardian: who had the old one open reads it whole" valid status "$T/doc"
(QZOP_STATUS_FILE=/proc/nope/status.json tm_guardian_write) && ok=1 || ok=0
eq "guardian: a file it cannot write does not fail the tick" "$ok" 1
tm_guardian_forget
no_ "guardian: forgotten" test -e "$QZOP_STATUS_FILE"

printf '%s: %d passed, %d failed\n' "$(basename "$0")" "$pass" "$fail"
((fail == 0))

#!/usr/bin/env bash
#
# Regression tests on a real systemd (v1.0.5), for throw-away VMs only: it
# installs/purges dnsmasq, creates fake Backhaul units and a fake x-ui.
#
#   tests/test_systemd.sh [dnsboot] [xui] [tunnels] [outage]   (default: all)
#
#   dnsboot  dnsmasq's start job waits for network-online.target (CLY927522:
#            systemd-networkd-wait-online timed out after 120.17 s): a first
#            install survives a 125 s delay; when qzop gives up, no queued job
#            is left to start dnsmasq after the rollback
#   xui      a failed disk module leaves x-ui's process and database alone
#   tunnels  two healthy Backhaul tunnels (same health_port, mtu 1320 / 1420)
#            next to a FAILED and a DISABLED leftover unit
#   outage   dead upstreams do not make the guardian restart dnsmasq or open
#            the breaker; a wrong drop-in is caught before the restart
set -euo pipefail

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
export QZ=${QZ:-$HERE/../qzop}
SLOW=${QZOP_TEST_SLOW:-125}
U=/etc/systemd/system
D=/etc/qzop-test
L=/usr/local/lib/qzop-test
GL=/var/log/qzop/guardian.jsonl
CONF=/etc/dnsmasq.d/99-qzop-dns.conf
T=$(mktemp -d /tmp/qzop-systemd.XXXXXX)
pass=0
holes=""
export NO_COLOR=1

ok() {
	pass=$((pass + 1))
	printf 'PASS %s\n' "$*"
}
bad() {
	printf 'FAIL %s\n' "$*" >&2
	if [[ -s "$T/out" ]]; then
		printf -- '--- last qzop output ---\n' >&2
		tail -n 60 "$T/out" >&2
	fi
	journalctl -u dnsmasq -u 'backhaul*' -n 20 --no-pager >&2 2>/dev/null || true
	exit 1
}
must() { # NAME cmd...
	local n=$1
	shift
	if "$@"; then ok "$n"; else bad "$n"; fi
}
hasnt() { ! grep -q -- "$1" "$2"; } # PATTERN FILE
inactive() { ! systemctl is-active --quiet "$1"; }
prop() { systemctl show -p "$2" --value "$1"; }
no_job() { [[ "$(prop "$1" Job)" =~ ^0?$ ]]; }
drop_unit() { # NAME: stop, disable and remove one test unit
	systemctl disable --quiet --now "${1:?}.service" >/dev/null 2>&1 || true
	rm -f -- "/etc/systemd/system/${1:?}.service" "/etc/systemd/system/${1:?}.service.d/99-qzop.conf"
}

[[ $EUID -eq 0 && -d /run/systemd/system ]] || bad "needs root and systemd"
if [[ -e /etc/x-ui || -e /usr/local/x-ui ]] || compgen -G "$U/backhaul*" >/dev/null; then
	bad "x-ui or backhaul units exist here: this test is for throw-away VMs only"
fi

cleanup() {
	local u
	for u in backhaulqa backhaulqb backhaulqold backhaulqoff x-ui qzop-test-slow; do drop_unit "$u"; done
	rm -rf -- /etc/qzop-test /usr/local/lib/qzop-test /etc/x-ui /usr/local/x-ui
	rm -f -- /etc/systemd/system/dnsmasq.service.d/qzop-test.conf
	ip link del qzt0 2>/dev/null || true
	ip netns del qztpeer 2>/dev/null || true
	for u in $holes; do ip route del blackhole "$u" 2>/dev/null || true; done
	systemctl daemon-reload || true
	rm -rf -- "${T:?}"
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
slow_target() { # SECONDS: network-online.target is reached only after that
	systemctl stop network-online.target 2>/dev/null || true
	systemctl stop qzop-test-slow.service 2>/dev/null || true
	printf '[Unit]\nDefaultDependencies=no\nBefore=network-online.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\nTimeoutStartSec=infinity\nExecStart=/bin/sleep %s\n[Install]\nWantedBy=network-online.target\n' \
		"$1" >"$U/qzop-test-slow.service"
	# 26.04's dnsmasq.service has this dependency itself; 24.04's does not
	mkdir -p "$U/dnsmasq.service.d"
	printf '[Unit]\nWants=network-online.target\nAfter=network-online.target\n' >"$U/dnsmasq.service.d/qzop-test.conf"
	systemctl daemon-reload
	systemctl enable --quiet qzop-test-slow.service
}
purge_dnsmasq() { DEBIAN_FRONTEND=noninteractive apt-get -y -qq purge dnsmasq >/dev/null 2>&1 || true; }
wild53() { ss -Hlun | grep -cE '(0\.0\.0\.0|\*|\[::\]):53 ' || true; }
dns_on() { systemctl is-active --quiet dnsmasq && grep -q '^nameserver 127.0.0.1' /etc/resolv.conf; }

t_dnsboot() {
	local rc=0 t0 r0
	purge_dnsmasq
	r0=$(cat /etc/resolv.conf)
	# (a) qzop gives up while the job is still queued
	slow_target 45
	t0=$SECONDS
	QZOP_SVC_WAIT=8 "$QZ" --tune-dns --yes >"$T/out" 2>&1 || rc=$?
	must "gave up after $((SECONDS - t0)) s: rc 1" [ "$rc" -eq 1 ]
	must "gave up: network-online.target really was still pending" inactive network-online.target
	must "gave up: no dnsmasq job left in systemd's queue" no_job dnsmasq.service
	must "gave up: rollback complete and verified" grep -q 'complete and verified' "$T/out"
	must "gave up: resolv.conf as before" [ "$(cat /etc/resolv.conf)" == "$r0" ]
	systemctl start network-online.target
	must "the target is reached now" systemctl is-active --quiet network-online.target
	sleep 3
	must "target reached: dnsmasq did NOT start behind the rollback" inactive dnsmasq
	must "target reached: nothing listens on 0.0.0.0:53" [ "$(wild53)" == 0 ]
	# (b) first install through the full delay
	purge_dnsmasq
	slow_target "$SLOW"
	t0=$SECONDS rc=0
	"$QZ" --tune-dns --yes >"$T/out" 2>&1 || rc=$?
	t0=$((SECONDS - t0))
	must "first install with a ${SLOW} s network-online.target: applied (rc 0)" [ "$rc" -eq 0 ]
	must "it did wait for the job (${t0} s)" [ "$t0" -ge "$((SLOW - 5))" ]
	must "the wait is explained" grep -q 'network-online.target is still being reached' "$T/out"
	must "dnsmasq active, resolv.conf on 127.0.0.1" dns_on
	must "never on 0.0.0.0:53" [ "$(wild53)" == 0 ]
	rm -f -- /etc/systemd/system/dnsmasq.service.d/qzop-test.conf
	drop_unit qzop-test-slow
	systemctl daemon-reload
	systemctl start network-online.target
}

# ---------------------------------------------------------------------------
fake_xui() {
	mkdir -p /etc/x-ui /usr/local/x-ui/bin "$L"
	printf '{"log":{},"n":0}\n' >/usr/local/x-ui/bin/config.json
	# writes traffic rows all the time, like the panel does
	cat >"$L/xui.py" <<'PY'
import os, sqlite3, time
c = sqlite3.connect("/etc/x-ui/x-ui.db", timeout=20, isolation_level=None)
c.execute("CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT)")
c.execute("CREATE TABLE IF NOT EXISTS t (n INTEGER PRIMARY KEY, pid INTEGER)")
n = 0
while True:
    c.execute("INSERT INTO t (pid) VALUES (?)", (os.getpid(),))
    n += 1
    if n % 10 == 0:
        open("/usr/local/x-ui/bin/config.json", "w").write('{"log":{},"n":%d}\n' % n)
    time.sleep(0.1)
PY
	printf '[Unit]\nDescription=qzop test x-ui\n[Service]\nExecStart=/usr/bin/python3 %s/xui.py\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' "$L" >"$U/x-ui.service"
	systemctl daemon-reload
	systemctl enable --quiet --now x-ui.service
	sleep 1.5
}
# rows, highest id, distinct writer pids
rows() { python3 -c 'import sqlite3; print(*sqlite3.connect("file:/etc/x-ui/x-ui.db?mode=ro", uri=True, timeout=20).execute("select count(*), max(n), count(distinct pid) from t").fetchone())'; }

t_xui() {
	local pid ino rc r1 r2 top pids mod
	fake_xui
	pid=$(prop x-ui.service MainPID) ino=$(stat -c %i /etc/x-ui/x-ui.db)
	for mod in disk kernel; do
		read -r r1 _ <<<"$(rows)"
		rc=0
		QZOP_TEST_FAIL_VERIFY=1 "$QZ" "--tune-$mod" --yes >"$T/out" 2>&1 || rc=$?
		must "$mod verify fails: rc 1" [ "$rc" -eq 1 ]
		must "$mod verify fails: rolled back and verified" grep -q 'complete and verified' "$T/out"
		must "$mod rollback: x-ui keeps its process ($pid)" [ "$(prop x-ui.service MainPID)" == "$pid" ]
		must "$mod rollback: x-ui.db is the same file" [ "$(stat -c %i /etc/x-ui/x-ui.db)" == "$ino" ]
		read -r r2 top pids <<<"$(rows)"
		must "$mod rollback: no traffic row lost ($r1 -> $r2), one writer" [ "$r2 $top $pids" == "$top $r2 1" ]
		must "$mod rollback: x-ui kept writing" [ "$r2" -gt "$r1" ]
	done
	# a manual rollback of such a snapshot is scoped the same way
	"$QZ" --tune-disk --yes >"$T/out" 2>&1 || bad "disk apply"
	"$QZ" --rollback --yes >"$T/out" 2>&1 || bad "manual rollback of the disk snapshot"
	must "manual rollback of a module snapshot: scope shown" grep -q 'scope: only what this module changes' "$T/out"
	must "manual rollback of a module snapshot: x-ui untouched" [ "$(prop x-ui.service MainPID)" == "$pid" ]
	# minimal images ship without logrotate: --tune-disk installs it
	DEBIAN_FRONTEND=noninteractive apt-get -y -qq purge logrotate >/dev/null 2>&1 || true
	hash -r
	must "logrotate purged for the test" bash -c '! command -v logrotate >/dev/null'
	"$QZ" --tune-disk --yes >"$T/out" 2>&1 || bad "disk apply without logrotate"
	must "logrotate missing: installed by --tune-disk" bash -c 'command -v logrotate >/dev/null'
	must "logrotate: qzop's file written" [ -s /etc/logrotate.d/qzop ]
	must "logrotate: the whole configuration parses" logrotate -d /etc/logrotate.conf 2>/dev/null
	"$QZ" --rollback --yes >"$T/out" 2>&1 || bad "disk rollback"
	drop_unit x-ui
	rm -rf -- /etc/x-ui /usr/local/x-ui
	systemctl daemon-reload
}

# ---------------------------------------------------------------------------
toml() { # NAME IFACE LOCAL PEER MTU RESTART
	printf '[transport]\ntype = "tun"\n\n[tun]\nencapsulation = "ipx"\nname = "%s"\nlocal_addr = "%s"\nremote_addr = "%s"\nhealth_port = 1234\nmtu = %s\n\n[ipx]\nmode = "client"\nprofile = "tcp"\nlisten_ip = "10.98.0.1"\ndst_ip = "10.98.0.2"\ninterface = "qzt0"\n' \
		"$2" "$3" "$4" "$5" >"$D/$1.toml"
	printf '[Unit]\nDescription=qzop test tunnel %s\nStartLimitIntervalSec=0\n[Service]\nExecStart=/usr/bin/python3 %s/backhaul_premium.py -c %s/%s.toml\nRestart=%s\n[Install]\nWantedBy=multi-user.target\n' \
		"$1" "$L" "$D" "$1" "$6" >"$U/$1.service"
}
up() { # IFACE MTU
	local _
	for _ in $(seq 40); do
		[[ "$(cat "/sys/class/net/$1/mtu" 2>/dev/null)" == "$2" ]] && return 0
		sleep 0.25
	done
	return 1
}
one() { echo "$(prop "$1" MainPID)/$(prop "$1" NRestarts)/$(prop "$1" ActiveEnterTimestampMonotonic)"; }
both() { echo "$(one backhaulqa) $(one backhaulqb)"; }
clamped() {
	local t
	t=$(nft list table inet qzop_mss 2>/dev/null) || return 1
	[[ "$t" == *'oifname "backhaulqa"'* && "$t" == *'oifname "backhaulqb"'* ]]
}
untouched() { [[ "$(both)" == "$1" ]] && clamped; } # FINGERPRINT

t_tunnels() {
	local was rc i w s
	command -v nft >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables >/dev/null
	ip netns add qztpeer
	ip link add qzt0 type veth peer name qzt1
	ip link set qzt1 netns qztpeer
	ip addr add 10.98.0.1/24 dev qzt0
	ip link set qzt0 up
	ip netns exec qztpeer ip addr add 10.98.0.2/24 dev qzt1
	ip netns exec qztpeer ip link set qzt1 up
	echo 1 >/proc/sys/net/ipv4/ip_forward
	mkdir -p "$D" "$L"
	cp "$HERE/fixtures/fake_backhaul.py" "$L/backhaul_premium.py"
	toml backhaulqa backhaulqa 10.78.0.1/30 10.78.0.2/30 1320 on-failure
	toml backhaulqb backhaulqb 10.78.1.1/30 10.78.1.2/30 1420 on-failure
	# leftovers: one enabled and FAILED on tunnel A's interface name, one disabled
	toml backhaulqold backhaulqa 10.78.0.1/30 10.78.0.2/30 1400 no
	toml backhaulqoff backhaulqoff 10.78.3.1/30 10.78.3.2/30 1380 no
	systemctl daemon-reload
	systemctl enable --quiet --now backhaulqa.service backhaulqb.service
	must "tunnel A up, mtu 1320" up backhaulqa 1320
	must "tunnel B up, mtu 1420 (same health_port 1234)" up backhaulqb 1420
	systemctl enable --quiet --now backhaulqold.service >/dev/null 2>&1 || true
	sleep 1
	must "the leftover unit is FAILED (its interface is taken)" systemctl is-failed --quiet backhaulqold.service
	was=$(both)

	"$QZ" --tune-tunnels --yes --no-mtu >"$T/out" 2>&1 || bad "tunnels with leftovers present: rc $?"
	must "leftovers do not fail the run" hasnt 'rolling back' "$T/out"
	must "leftover reported with the unit that owns the interface" grep -q 'backhaulqa belongs to the running backhaulqa.service' "$T/out"
	must "both tunnels clamped, neither restarted" untouched "$was"

	# one tunnel's new mtu fails its gate: only that tunnel goes back
	sed -i 's/^mtu = 1420/mtu = 1400\nfail_mtu = 1420/' "$D/backhaulqb.toml"
	systemctl restart backhaulqb.service
	up backhaulqb 1400 || bad "backhaulqb on 1400"
	: >"$T/miss"
	(while sleep 0.05; do clamped || echo miss >>"$T/miss"; done) &
	w=$!
	rc=0
	"$QZ" --tune-tunnels --yes >"$T/out" 2>&1 || rc=$?
	kill "$w" 2>/dev/null || true
	wait "$w" 2>/dev/null || true
	must "one of two tunnels fails its new mtu: rc 1" [ "$rc" -eq 1 ]
	must "reported as applied in part, naming the tunnel" grep -q 'applied in part: .*backhaulqb' "$T/out"
	must "the failed one is back on its own mtu 1400" up backhaulqb 1400
	must "the failed one is running" systemctl is-active --quiet backhaulqb.service
	must "the other one keeps its verified new mtu 1420" up backhaulqa 1420
	must "no module rollback" hasnt 'rolling back to' "$T/out"
	must "both MSS rules present at every moment (sampled every 50 ms)" [ ! -s "$T/miss" ]
	was=$(both)
	"$QZ" --tune-tunnels --verify --no-mtu >"$T/out" 2>&1 || bad "verify with leftovers: rc $?"
	ok "--verify with a FAILED and a DISABLED leftover: rc 0"

	# the guardian leaves the leftover alone and the healthy tunnels in peace
	: >"$GL"
	i=$(prop backhaulqold.service ExecMainStartTimestampMonotonic)
	for _ in 1 2 3; do "$QZ" --guardian-tick --only tunnels >"$T/out" 2>&1 || true; done
	must "guardian x3: leftover never started" [ "$(prop backhaulqold.service ExecMainStartTimestampMonotonic)" == "$i" ]
	must "guardian x3: reported exactly once" [ "$(grep -c '"res":"tunnel:backhaulqold.service","event":"skip","result":"orphan"' "$GL")" == 1 ]
	must "guardian x3: both tunnels untouched and clamped" untouched "$was"
	# a real failure of one tunnel is still healed, and only there
	s=$(one backhaulqa)
	systemctl stop backhaulqb.service
	sed -i 's/^Restart=.*/Restart=no/' "$U/backhaulqb.service"
	systemctl daemon-reload
	systemctl start backhaulqb.service
	up backhaulqb 1400 || bad "backhaulqb restart"
	systemctl kill -s KILL backhaulqb.service
	sleep 1
	must "tunnel B killed: FAILED" systemctl is-failed --quiet backhaulqb.service
	"$QZ" --guardian-tick --only tunnels >"$T/out" 2>&1 || true
	must "guardian: tunnel B restarted" up backhaulqb 1400
	must "guardian: tunnel A not touched by it" [ "$(one backhaulqa)" == "$s" ]
	must "guardian: both still clamped" clamped
	was=$(both)

	# an unrelated module rolling back
	QZOP_TEST_FAIL_VERIFY=1 "$QZ" --tune-disk --yes >"$T/out" 2>&1 || true
	must "disk rollback: tunnels and MSS rules untouched" untouched "$was"
	# a run on this module that has to write something again
	rm -f -- /etc/systemd/system/backhaulqa.service.d/99-qzop.conf
	systemctl daemon-reload
	"$QZ" --tune-tunnels --yes --no-mtu >"$T/out" 2>&1 || bad "re-run after losing a drop-in: rc $?"
	must "re-run: tunnels and MSS rules untouched" untouched "$was"
	# tunnel B just restarting (interface gone) must not lose its clamp
	systemctl stop backhaulqb.service
	rm -f -- /etc/systemd/system/backhaulqa.service.d/99-qzop.conf
	systemctl daemon-reload
	"$QZ" --tune-tunnels --yes --no-mtu >"$T/out" 2>&1 || true
	must "tunnel B down for a moment: its MSS rule is kept" clamped
	systemctl start backhaulqb.service

	# --status --watch: the same score on every refresh
	# (needs a terminal: script(1) provides one)
	timeout -k 5 40 script -qec "$QZ --status --watch --interval 5" /dev/null </dev/null >"$T/out" 2>&1 || true
	s=$(grep -aoE 'Health +[^0-9/]*[0-9]+ */' "$T/out" | grep -oE '[0-9]+ */' || true)
	must "--status --watch: refreshed several times" [ "$(wc -l <<<"$s")" -ge 3 ]
	must "--status --watch: one stable score ($(sort -u <<<"$s" | tr '\n' ' '))" [ "$(sort -u <<<"$s" | wc -l)" == 1 ]

	for i in backhaulqa backhaulqb backhaulqold backhaulqoff qzop-mss; do drop_unit "$i"; done
	rm -f -- /etc/qzop/qzop-mss.nft /etc/qzop/99-qzop-tunnels.tsv
	nft delete table inet qzop_mss 2>/dev/null || true
	systemctl daemon-reload
	ip link del qzt0
	ip netns del qztpeer
}

# ---------------------------------------------------------------------------
t_outage() {
	local pid ip
	systemctl is-active --quiet dnsmasq && [[ -e "$CONF" ]] || "$QZ" --tune-dns --yes >"$T/out" 2>&1 || bad "tune-dns"
	pid=$(prop dnsmasq.service MainPID)
	# a broken file in the service's conf-dir: found, named, nothing restarted
	sed -i 's/^cache-size=.*/cache-size=1234/' "$CONF" # something to change
	cp -- "$CONF" "$T/dns.conf"
	printf 'cache-size=banana\n' >/etc/dnsmasq.d/zz-admin.conf
	if "$QZ" --tune-dns --yes --keep-upstreams >"$T/out" 2>&1; then bad "a broken conf-dir must fail the run"; fi
	must "dnsmasq --test covers the conf-dir and names the file" grep -q 'dnsmasq --test rejects.*zz-admin.conf' "$T/out"
	must "found before the restart: dnsmasq never went down" [ "$(prop dnsmasq.service MainPID)" == "$pid" ]
	must "qzop's file as before" cmp -s "$T/dns.conf" "$CONF"
	rm -f -- /etc/dnsmasq.d/zz-admin.conf
	# qzop's own file broken by hand: seen by the test, healed by a re-run
	printf 'cache-size=banana\n' >>"$CONF"
	"$QZ" --tune-dns --yes --keep-upstreams >"$T/out" 2>&1 || bad "healing a broken drop-in: rc $?"
	must "qzop's own drop-in broken by hand: healed by a re-run" hasnt banana "$CONF"
	pid=$(prop dnsmasq.service MainPID)

	: >"$GL"
	rm -rf -- /var/lib/qzop/guardian
	holes=$( (sed -n 's/^server=\([0-9.]*\).*/\1/p' "$CONF" && printf '1.1.1.1\n8.8.8.8\n9.9.9.9\n') | sort -u)
	for ip in $holes; do ip route del "$ip" 2>/dev/null || true; ip route add blackhole "$ip"; done
	for _ in 1 2 3 4; do QZOP_GUARD_DNS_VERIFY=0 QZOP_GUARD_BACKOFF=0 "$QZ" --guardian-tick --only dns >"$T/out" 2>&1 || true; done
	must "4 ticks, every upstream dead: dnsmasq not restarted" [ "$(prop dnsmasq.service MainPID)" == "$pid" ]
	must "4 ticks, every upstream dead: breaker closed" hasnt '"result":"frozen"' "$GL"
	must "4 ticks, every upstream dead: no change attempted" hasnt '"event":"act"' "$GL"
	must "the outage is in the audit trail, once" [ "$(grep -c 'no DNS resolver reachable' "$GL")" == 1 ]
	for ip in $holes; do
		ip route del blackhole "$ip"
		[[ -z "${QZOP_TEST_DNS_VIA:-}" ]] || ip route add "$ip" via "$QZOP_TEST_DNS_VIA"
	done
	holes=""
	QZOP_GUARD_DNS_VERIFY=0 "$QZ" --guardian-tick --only dns >"$T/out" 2>&1 || true
	must "upstreams back: healthy" [ "$(awk -F'\t' '$1 == "dns" { print $2 }' /var/lib/qzop/guardian/last.tsv)" == ok ]
	# active but silent: one confirming tick, then a restart
	pid=$(prop dnsmasq.service MainPID)
	systemctl kill -s STOP dnsmasq.service
	"$QZ" --guardian-tick --only dns >"$T/out" 2>&1 || true
	must "silent dnsmasq, 1st tick: only confirming" grep -q 'confirming (1/2)' /var/lib/qzop/guardian/last.tsv
	must "silent dnsmasq, 1st tick: not restarted" [ "$(prop dnsmasq.service MainPID)" == "$pid" ]
	"$QZ" --guardian-tick --only dns >"$T/out" 2>&1 || true
	must "silent dnsmasq, 2nd tick: restarted" [ "$(prop dnsmasq.service MainPID)" != "$pid" ]
	must "silent dnsmasq, 2nd tick: names resolve" getent ahostsv4 cloudflare.com >/dev/null
}

(($#)) || set -- dnsboot xui tunnels outage
for t in "$@"; do
	printf '== %s\n' "$t"
	"t_$t"
done
printf '\nsystemd regression: %d checks passed\n' "$pass"

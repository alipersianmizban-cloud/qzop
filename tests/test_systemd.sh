#!/usr/bin/env bash
#
# Regression tests on a real systemd (v1.0.5, v1.1.0), for throw-away VMs only: it
# installs/purges dnsmasq, creates fake Backhaul units and a fake x-ui.
#
#   tests/test_systemd.sh [dnsboot] [xui] [tunnels] [outage]
#                          [drift] [lock] [bootfix]          (default: all)
#
#   dnsboot  dnsmasq's start job waits for network-online.target (CLY927522:
#            systemd-networkd-wait-online timed out after 120.17 s): a first
#            install survives a 125 s delay; when qzop gives up, no queued job
#            is left to start dnsmasq after the rollback
#   xui      a failed disk module leaves x-ui's process and database alone
#   tunnels  two healthy Backhaul tunnels (same health_port, mtu 1320 / 1420)
#            next to a FAILED and a DISABLED leftover unit
#   drift    two auto_tuning tunnels restarting together, one crash-looping:
#            qzop-reassert@ clears the drift, the sibling is untouched; the
#            guardian's fast path; a renamed TUN; rollback and uninstall
#   lock     opt-in ReadOnlyPaths= on one tunnel, and its auto-revert
#   bootfix  opt-in dnsmasq boot unit; /etc/hosts append / cloud-init skip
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
OLDHOST=""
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
	for u in backhaulqa backhaulqb backhaulqold backhaulqoff backhaulqc x-ui qzop-test-slow; do drop_unit "$u"; done
	rm -rf -- /etc/qzop-test /usr/local/lib/qzop-test /etc/x-ui /usr/local/x-ui
	rm -f -- /etc/systemd/system/dnsmasq.service.d/qzop-test.conf
	rm -f -- /etc/cloud/cloud.cfg.d/99-qzop-test.cfg
	[[ ! -s "$T/hosts" ]] || cat "$T/hosts" >/etc/hosts
	[[ -z "$OLDHOST" ]] || hostname "$OLDHOST"
	ip link del qzt0 2>/dev/null || true
	ip link del qztmq 2>/dev/null || true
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
	local was rc i w s p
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
	# B carries traffic: "idle first, busiest last" restarts A before B
	ping -q -i 0.2 -s 1000 10.78.1.2 >/dev/null 2>&1 &
	p=$!
	sleep 1
	: >"$T/miss"
	(while sleep 0.05; do clamped || echo miss >>"$T/miss"; done) &
	w=$!
	rc=0
	"$QZ" --tune-tunnels --yes >"$T/out" 2>&1 || rc=$?
	kill "$w" 2>/dev/null || true
	wait "$w" 2>/dev/null || true
	kill "$p" 2>/dev/null || true
	wait "$p" 2>/dev/null || true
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

# ---------------------------------------------------------------------------
# v1.1.0: zero-drift self-healing
# ---------------------------------------------------------------------------
SAVED=/etc/sysctl.d/99-qzop-net.conf
KEYS="net.core.rmem_max net.core.wmem_max net.ipv4.tcp_congestion_control"
saved() { sed -n "s/^-\{0,1\}$1 *= *//p" "$SAVED" | tail -n1; }
live() { tr -s '\t ' ' ' <"/proc/sys/${1//.//}"; }
clean() { # rc 0 = every key the fake overwrites is at its saved value
	local k v
	for k in $KEYS; do
		v=$(saved "$k")
		[[ -z "$v" || "$(live "$k")" == "$v" ]] || return 1
	done
}
overwrite() {
	echo 268435456 >/proc/sys/net/core/rmem_max
	echo reno >/proc/sys/net/ipv4/tcp_congestion_control
}
ms() { local t=${EPOCHREALTIME/[.,]/}; echo $((t / 1000)); }
heal_ms() { # START_MS: until the values have been right for 300 ms on end
	local t0=$1 since=0 now
	while :; do
		now=$(ms)
		if clean; then
			((since)) || since=$now
			if ((now - since >= 300)); then
				echo $((since - t0))
				return 0
			fi
		else
			since=0
		fi
		((now - t0 < 15000)) || {
			echo 99999
			return 0
		}
		sleep 0.03
	done
}
txq() { cat "/sys/class/net/$1/tx_queue_len" 2>/dev/null || echo -; }
wait_txq() { # IFACE N: within 5 s
	local _
	for _ in $(seq 50); do
		[[ "$(txq "$1")" == "$2" ]] && return 0
		sleep 0.1
	done
	return 1
}
snaps() { find /var/backups/qzop -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l; }
# auto_tuning tunnels like Backhaul_Premium's, no peer network needed
tuned_pair() {
	mkdir -p "$D" "$L"
	cp "$HERE/fixtures/fake_backhaul.py" "$L/backhaul_premium.py"
	toml backhaulqa backhaulqa 10.78.0.1/30 10.78.0.2/30 1320 always
	toml backhaulqb backhaulqb 10.78.1.1/30 10.78.1.2/30 1420 always
	sed -i 's/^\[tun\]$/[tun]\nauto_tuning = true/' "$D/backhaulqa.toml" "$D/backhaulqb.toml"
	sed -i 's/^\[Service\]$/[Service]\nRestartSec=0.5/' "$U/backhaulqa.service" "$U/backhaulqb.service"
	systemctl daemon-reload
	systemctl enable --quiet --now backhaulqa.service backhaulqb.service
	up backhaulqa 1320 || bad "tunnel A up"
	up backhaulqb 1420 || bad "tunnel B up"
	modprobe tcp_bbr 2>/dev/null || true
}
hook_idle() { ! systemctl list-units --no-legend --state=active,activating 'qzop-reassert@*' | grep -q .; }
no_trace() { # nothing of the hook left, on disk or in memory
	[[ ! -e $U/qzop-reassert@.service ]] && hook_idle &&
		! grep -rqs 'qzop-reassert@' "$U" &&
		[[ "$(prop backhaulqa.service ExecStartPost)$(prop backhaulqb.service ExecStartPost)" != *qzop-reassert* ]]
}

t_drift() {
	local was i t h n s0 worst=0 q
	tuned_pair
	was=$(both)
	"$QZ" --tune-kernel --yes >"$T/out" 2>&1 || bad "tune-kernel: rc $?"
	must "roll-out: hook in place for both tunnels" grep -q 'reassert@backhaulqb' <<<"$(systemctl show backhaulqb.service -p ExecStartPost | sed 's/%N/backhaulqb/')"
	must "roll-out: neither tunnel restarted (daemon-reload only)" [ "$(both)" == "$was" ]
	must "roll-out: saved values are live" clean
	must "roll-out: txqueuelen 2000 on both" [ "$(txq backhaulqa) $(txq backhaulqb)" == "2000 2000" ]
	"$QZ" --tune-kernel --verify >"$T/out" 2>&1 || bad "verify after roll-out"
	must "verify: both hooks loaded" [ "$(grep -cE 'start hook backhaulq[ab] .*loaded' "$T/out")" == 2 ]

	# (1) both restart at the same moment, five times over
	: >"$T/heal"
	for i in 1 2 3 4 5; do
		t=$(ms)
		systemctl restart backhaulqa.service backhaulqb.service
		n=$(($(ms) - t))
		h=$(heal_ms "$t")
		echo "$h" >>"$T/heal"
		((h > worst)) && worst=$h
		((n < 4000)) || bad "restart of both took ${n} ms: a tunnel waited for its hook"
	done
	q=$(sort -n "$T/heal" | sed -n 3p)
	must "two tunnels restarting together: drift cleared in ${q} ms typical (<= 2 s)" [ "$q" -le 2000 ]
	must "... and in ${worst} ms worst of 5 (<= 5 s)" [ "$worst" -le 5000 ]
	must "txqueuelen back on both new TUNs" wait_txq backhaulqa 2000
	must "txqueuelen back on both new TUNs (B)" wait_txq backhaulqb 2000
	must "recorded in guardian.jsonl" grep -q '"res":"tunnel:backhaulq[ab].service","event":"reassert","result":"healed"' "$GL"

	# (2) a second overwrite, 4 s after the start
	sed -i 's/^auto_tuning = true/auto_tuning = true\nlate = 4/' "$D/backhaulqa.toml"
	systemctl restart backhaulqa.service
	sleep 3
	must "late writer: clean before its second write" clean
	t=0
	for i in $(seq 80); do
		clean || {
			t=1
			break
		}
		sleep 0.03
	done
	h=$(heal_ms "$(ms)")
	must "late writer (seen drifting: $t): cleared again within ${h} ms" [ "$h" -le 2000 ]
	sed -i '/^late = /d' "$D/backhaulqa.toml"
	systemctl restart backhaulqa.service

	# (3) A crash-loops; B must not notice
	up backhaulqa 1320 || bad "tunnel A back"
	sleep 1
	was=$(one backhaulqb)
	ip link set backhaulqb txqueuelen 1234 # B's own queue: A's hook must leave it
	sleep 32 # B's last hook has ended
	ip link set backhaulqb txqueuelen 1234
	sed -i 's/^mtu = 1320/mtu = 1320\nfail_mtu = 1320/' "$D/backhaulqa.toml"
	n=$(prop backhaulqa.service NRestarts)
	systemctl kill -s KILL backhaulqa.service
	sleep 8
	n=$(($(prop backhaulqa.service NRestarts) - n))
	must "crash loop: A restarted $n times" [ "$n" -ge 5 ]
	must "crash loop: hook not rate-limited or failed" bash -c '! systemctl is-failed --quiet qzop-reassert@backhaulqa.service'
	must "crash loop: tunnel B keeps its process" [ "$(one backhaulqb)" == "$was" ]
	must "crash loop: B's interface not touched by A's hook" [ "$(txq backhaulqb)" == 1234 ]
	sed -i '/^fail_mtu/d' "$D/backhaulqa.toml"
	t=$(ms)
	up backhaulqa 1320 || bad "tunnel A up after the crash loop"
	must "crash loop over: drift cleared in $(heal_ms "$t") ms" clean
	must "B still the same process" [ "$(one backhaulqb)" == "$was" ]
	# killing a hook does not reach its tunnel
	was=$(both)
	systemctl kill -s KILL 'qzop-reassert@backhaulqa.service' 2>/dev/null || true
	systemctl stop 'qzop-reassert@*.service'
	must "hooks killed and stopped: both tunnels unaffected" [ "$(both)" == "$was" ]

	# (4) guardian fast path
	: >"$GL"
	s0=$(snaps)
	overwrite
	"$QZ" --guardian-tick --only kernel >"$T/out" 2>&1 || true
	must "fast path: values back" clean
	must "fast path: B's queue raised, too" [ "$(txq backhaulqb)" == 2000 ]
	must "fast path: no snapshot taken" [ "$(snaps)" == "$s0" ]
	h=$(grep '"event":"fastpath","result":"healed"' "$GL" | grep -oE 'in [0-9]+ ms' | grep -oE '[0-9]+')
	must "fast path: $h ms (< 1000), read back" [ "$h" -lt 1000 ]
	must "fast path: no transaction started" hasnt '"event":"act"' "$GL"
	for i in 1 2 3; do
		overwrite
		"$QZ" --guardian-tick --only kernel >"$T/out" 2>&1 || true
	done
	must "4 overwrites: flagged once, tunnels named" [ "$(grep -c 'REPEATED OVERWRITE.*backhaulqa.service' "$GL")" == 1 ]
	must "4 overwrites: still no snapshot" [ "$(snaps)" == "$s0" ]

	# (5) a TUN created under another name and renamed: the udev rule alone
	if systemctl is-active --quiet systemd-udevd.service; then
		ip tuntap add dev qzren0 mode tun
		must "new TUN starts with the kernel default" [ "$(txq qzren0)" != 2000 ]
		ip link set qzren0 name tunqzren
		must "renamed TUN (udev ACTION==move): txqueuelen 2000" wait_txq tunqzren 2000
		ip link del tunqzren
	else
		echo "SKIP renamed TUN: udev is not running here"
	fi

	# (6) a quiet re-run keeps what evidence once justified
	printf 'net.core.netdev_budget = 777\nnet.core.netdev_budget_usecs = 9999\nnet.netfilter.nf_conntrack_tcp_timeout_established = 7201\n' >>"$SAVED"
	sysctl -q -p "$SAVED" >/dev/null 2>&1 || true
	"$QZ" --tune-kernel --yes >"$T/out" 2>&1 || bad "quiet re-run: rc $?"
	must "quiet re-run: netdev_budget kept" [ "$(saved net.core.netdev_budget)/$(saved net.core.netdev_budget_usecs)" == 777/9999 ]
	if [[ -e /proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established ]]; then
		must "quiet re-run: conntrack timeout kept" [ "$(saved net.netfilter.nf_conntrack_tcp_timeout_established)" == 7201 ]
	fi

	# (7) rollback: hook gone with a daemon-reload, tunnels untouched
	was=$(both)
	n=$("$QZ" --list-backups 2>/dev/null | grep -oE '[0-9]{8}-[0-9]{6}[^ ]*' | sort | head -n1)
	"$QZ" --rollback "$n" --yes >"$T/out" 2>&1 || bad "rollback to $n: rc $?"
	must "rollback: hook template, drop-ins and instances gone" no_trace
	must "rollback: neither tunnel restarted" [ "$(both)" == "$was" ]
	must "rollback: no failed qzop unit" bash -c '! systemctl --failed --no-legend | grep -q qzop'

	# a multi-queue NIC whose queues are not of the default kind (it came up
	# before default_qdisc was set at boot): put back queue by queue
	ip link add qztmq numtxqueues 12 numrxqueues 12 type veth peer name qztmp
	ip link set qztmq up
	tc qdisc replace dev qztmq root handle 1: mq
	n=$(QZOP_HOME=$(cd "$HERE/.." && pwd) bash -c '
		for f in common metrics reassert backup; do source "$QZOP_HOME/lib/$f.sh"; done
		RB_NET=("qdisc|qztmq|mq:pfifo")
		_rb_restore_netdev >/dev/null 2>&1; echo $?')
	must "rollback: 12 queues back to their own kind, not the default" [ "$n/$(tc qdisc show dev qztmq | grep -c '^qdisc pfifo ')" == 0/12 ]
	ip link del qztmq

	# (8) uninstall
	"$HERE/../install.sh" --no-deps >"$T/out" 2>&1 || bad "install"
	qzop --tune-kernel --yes >"$T/out" 2>&1 || bad "tune-kernel (installed)"
	was=$(both)
	systemctl start qzop-reassert@backhaulqa.service
	"$HERE/../install.sh" --uninstall >"$T/out" 2>&1 || bad "uninstall"
	must "uninstall: hook template, drop-ins and instances gone" no_trace
	must "uninstall: neither tunnel restarted" [ "$(both)" == "$was" ]
	systemctl restart backhaulqa.service
	must "uninstalled: a tunnel restarts normally" up backhaulqa 1320
	must "uninstalled: no failed qzop unit" bash -c '! systemctl --failed --no-legend | grep -q qzop'
}

t_lock() {
	local was k
	tuned_pair
	"$QZ" --tune-kernel --yes >"$T/out" 2>&1 || bad "tune-kernel: rc $?"
	"$QZ" --tune-tunnels --yes --no-mtu --no-mss-clamp >"$T/out" 2>&1 || bad "tune-tunnels: rc $?"
	must "lock: OFF by default" bash -c "! compgen -G '$U/*.d/99-qzop-lock.conf' >/dev/null"
	was=$(one backhaulqb)
	"$QZ" --tune-tunnels --only backhaulqa.service --lock-sysctl --yes >"$T/out" 2>&1 || bad "lock: rc $?"
	must "lock: drop-in for A only" [ "$(compgen -G "$U/*.d/99-qzop-lock.conf")" == "$U/backhaulqa.service.d/99-qzop-lock.conf" ]
	must "lock: A runs" up backhaulqa 1320
	for k in $KEYS; do
		must "lock: A was refused $k" grep -q "auto_tuning: ${k//.//}: .*Read-only" <<<"$(journalctl -u backhaulqa.service --no-pager)"
	done
	must "lock: tunnel B not restarted" [ "$(one backhaulqb)" == "$was" ]
	systemctl stop 'qzop-reassert@*.service'
	overwrite
	systemctl restart backhaulqa.service
	must "lock: the hook of a locked tunnel still repairs" [ "$(heal_ms "$(ms)")" -le 5000 ]
	was=$(both)
	"$QZ" --tune-tunnels --only backhaulqa.service --lock-sysctl --yes >"$T/out" 2>&1 || bad "lock re-run: rc $?"
	must "lock: idempotent" [ "$(both)" == "$was" ]
	"$QZ" --tune-tunnels --only backhaulqa.service --unlock-sysctl --yes >"$T/out" 2>&1 || bad "unlock: rc $?"
	must "unlock: drop-in gone, nothing restarted" [ "$(compgen -G "$U/*.d/99-qzop-lock.conf")/$(both)" == "/$was" ]

	# a full rollback to a snapshot from before the lock takes it off, too
	"$QZ" --backup >"$T/out" 2>&1 || bad "backup: rc $?"
	"$QZ" --tune-tunnels --only backhaulqa.service --lock-sysctl --yes >"$T/out" 2>&1 || bad "lock again: rc $?"
	k=$("$QZ" --list-backups 2>/dev/null | grep -v 'phase\|pre-rollback\|baseline' | grep -oE '[0-9]{8}-[0-9]{6}[^ ]*' | sort | tail -n1)
	was=$(both)
	"$QZ" --rollback "$k" --yes >"$T/out" 2>&1 || bad "full rollback to $k: rc $?"
	must "rollback: lock drop-in gone, hook kept, nothing restarted" bash -c "[ -z \"\$(compgen -G '$U/*.d/99-qzop-lock.conf')\" ] && grep -q qzop-reassert $U/backhaulqa.service.d/99-qzop.conf && [ '$(both)' == '$was' ]"

	# a binary that treats the refusal as fatal: put back by itself
	sed -i 's/^auto_tuning = true/auto_tuning = true\nstrict = true/' "$D/backhaulqa.toml"
	was=$(one backhaulqb)
	if "$QZ" --tune-tunnels --only backhaulqa.service --lock-sysctl --yes >"$T/out" 2>&1; then bad "a failed lock must not be rc 0"; fi
	must "strict binary: lock taken off again" [ -z "$(compgen -G "$U/*.d/99-qzop-lock.conf")" ]
	must "strict binary: tunnel A running as before" up backhaulqa 1320
	must "strict binary: tunnel B not touched" [ "$(one backhaulqb)" == "$was" ]
}

boot_like() { # stop dnsmasq and start it the way a boot does, target pending
	systemctl stop dnsmasq.service network-online.target 2>/dev/null || true
	systemctl stop qzop-test-slow.service qzop-dnsmasq-boot.service 2>/dev/null || true
	systemctl reset-failed dnsmasq.service 2>/dev/null || true
	systemctl --no-block start dnsmasq.service
	if [[ -e "$U/qzop-dnsmasq-boot.service" ]]; then systemctl --no-block start qzop-dnsmasq-boot.service; fi
	sleep 3
}

t_bootfix() {
	local pid sum
	purge_dnsmasq
	slow_target 15
	systemctl start network-online.target
	"$QZ" --tune-dns --yes >"$T/out" 2>&1 || bad "tune-dns: rc $?"
	must "fast boot: OFF by default" [ ! -e "$U/qzop-dnsmasq-boot.service" ]
	boot_like
	must "without it: 3 s after a boot-like start dnsmasq still waits" inactive dnsmasq
	systemctl start dnsmasq.service
	pid=$(prop dnsmasq.service MainPID)
	"$QZ" --tune-dns --yes --keep-upstreams --fast-boot >"$T/out" 2>&1 || bad "fast-boot: rc $?"
	must "opted in: unit enabled" systemctl is-enabled --quiet qzop-dnsmasq-boot.service
	must "opted in: dnsmasq not restarted" [ "$(prop dnsmasq.service MainPID)" == "$pid" ]
	"$QZ" --tune-dns --yes --keep-upstreams >"$T/out" 2>&1 || bad "re-run: rc $?"
	must "a re-run without the flag keeps it" systemctl is-enabled --quiet qzop-dnsmasq-boot.service
	boot_like
	must "opted in: dnsmasq up while network-online.target is still pending" bash -c 'systemctl is-active --quiet dnsmasq && ! systemctl is-active --quiet network-online.target'
	pid=$(prop dnsmasq.service MainPID)
	systemctl start network-online.target
	systemctl start dnsmasq.service
	must "target reached: same process, no second start" [ "$(prop dnsmasq.service MainPID)" == "$pid" ]
	"$QZ" --tune-dns --yes --keep-upstreams --no-fast-boot >"$T/out" 2>&1 || bad "no-fast-boot: rc $?"
	must "opted out: unit and its enablement gone" bash -c "[ ! -e $U/qzop-dnsmasq-boot.service ] && [ ! -L $U/multi-user.target.wants/qzop-dnsmasq-boot.service ]"
	must "opted out: dnsmasq still running" [ "$(prop dnsmasq.service MainPID)" == "$pid" ]
	# a rollback of the opt-in run
	"$QZ" --tune-dns --yes --keep-upstreams --fast-boot >"$T/out" 2>&1 || bad "fast-boot again: rc $?"
	"$QZ" --rollback --yes >"$T/out" 2>&1 || bad "rollback of fast-boot: rc $?"
	must "rollback: boot unit and its enablement gone" bash -c "[ ! -e $U/qzop-dnsmasq-boot.service ] && [ ! -L $U/multi-user.target.wants/qzop-dnsmasq-boot.service ]"

	# /etc/hosts
	cp -- /etc/hosts "$T/hosts"
	OLDHOST=$(uname -n)
	hostname qzoptest-unresolvable
	getent ahosts qzoptest-unresolvable >/dev/null && {
		# nss-myhostname answers for any own hostname: nothing for qzop to do
		sum=$(sha256sum /etc/hosts)
		"$QZ" --tune-dns --yes --keep-upstreams >"$T/out" 2>&1 || bad "tune-dns: rc $?"
		must "/etc/hosts: hostname resolves (nss-myhostname): untouched" [ "$(sha256sum /etc/hosts)" == "$sum" ]
		sed -i.qzt 's/^\(hosts:.*\)\bmyhostname\b/\1/' /etc/nsswitch.conf
	}
	must "the hostname resolves nowhere now" bash -c '! getent ahosts qzoptest-unresolvable >/dev/null'
	mkdir -p /etc/cloud/cloud.cfg.d
	echo 'manage_etc_hosts: true' >/etc/cloud/cloud.cfg.d/99-qzop-test.cfg
	"$QZ" --tune-dns --yes --keep-upstreams >"$T/out" 2>&1 || bad "tune-dns: rc $?"
	must "/etc/hosts: cloud-init manages it: not edited" cmp -s "$T/hosts" /etc/hosts
	must "/etc/hosts: cloud-init manages it: reported" grep -q 'cloud-init manages /etc/hosts' "$T/out"
	echo 'manage_etc_hosts: false' >/etc/cloud/cloud.cfg.d/99-qzop-test.cfg
	"$QZ" --tune-dns --yes --keep-upstreams >"$T/out" 2>&1 || bad "tune-dns: rc $?"
	must "/etc/hosts: exactly one line appended" [ "$(grep -vxFf "$T/hosts" /etc/hosts)" == "127.0.1.1 qzoptest-unresolvable # added by qzop" ]
	must "/etc/hosts: every old line still there" [ "$(grep -v 'added by qzop' /etc/hosts)" == "$(cat "$T/hosts")" ]
	must "/etc/hosts: the hostname resolves" bash -c 'getent ahosts qzoptest-unresolvable >/dev/null'
	"$QZ" --rollback --yes >"$T/out" 2>&1 || bad "rollback: rc $?"
	must "/etc/hosts: rollback puts it back" cmp -s "$T/hosts" /etc/hosts
	[[ ! -e /etc/nsswitch.conf.qzt ]] || mv -f /etc/nsswitch.conf.qzt /etc/nsswitch.conf
	rm -f -- /etc/systemd/system/dnsmasq.service.d/qzop-test.conf
	drop_unit qzop-test-slow
}

(($#)) || set -- dnsboot xui tunnels outage drift lock bootfix
for t in "$@"; do
	printf '== %s\n' "$t"
	"t_$t"
done
printf '\nsystemd regression: %d checks passed\n' "$pass"

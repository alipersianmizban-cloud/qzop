#!/usr/bin/env bash
#
# Regression tests on a real systemd (v1.0.5 to v2.4.2), for throw-away VMs only: it
# installs/purges dnsmasq, creates fake Backhaul units and a fake x-ui.
#
#   tests/test_systemd.sh [dnsboot] [xui] [tunnels] [outage]
#                          [drift] [lock] [bootfix] [fq] [logs] [stale] [nicring] [nicauto] [nicdeny]
#                          [nicfail] [shield] [shielddeny]
#                          [json] [converge] [upgrade]
#                          (default: all)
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
#   fq       flow_limit on a real sch_fq (multi-queue NIC): evidence, all queues,
#            guardian fast path, start hook, verify, rollback, a snapshot of
#            v1.1.0; opt-ins stay off; saved targets and reserved ports survive
#            an overwrite; two tunnels with RPS on one of them
#   logs     size caps for btmp/syslog/kern.log by the hourly unit; the
#            distribution's files and sshd unchanged
#   stale    use-stale-cache on an Iran relay, counted as answered at once
#   nicring  the ring change comes back by its timer after the session is
#            killed; only a new SSH connection with working tunnels can keep it;
#            udev and the boot check (NIC up, NIC dead)
#   nicauto  --nic-ring --yes keeps the change when everything works and somebody
#            outside gets through; undoes it at once when it is ended by a signal,
#            and by its timer after kill -9
#   nicdeny  ... and undoes it at once for a silent tunnel, a deaf RX queue, a mute
#            sshd, a dead SSH connection of the operator, nobody coming in
#   nicfail  every way the driver fails without saying so; lost addresses,
#            routes, rules, sshd: undone at once. --rollback, --uninstall
#   shield   --anti-flood on an Iran relay with a Backhaul server, rtun and other
#            people's rules: who is found, who is refused, counting, limiting;
#            10.10.x.x, tunnel ends, tunnel ports and SSH take any number; nothing is
#            left after --revert
#   shielddeny  ... undone at once by a signal, a mute sshd, a silent tunnel, too many
#            strangers over a limit, a failed verify; by its timer after kill -9;
#            full rollback and uninstall take it along
#   json     --status/--audit --json and /run/qzop/status.json against the
#            published schema with two live tunnels: exact values per unit, 5 s
#            also on half a CPU and with a hung dnsmasq, complete with 10,000
#            connections on two CPUs that other processes keep busy, no token and no name
#            of a failed login, never a torn file, nothing restarted
#   monitor  schema 1.6 on a Kharej exit with two tunnels and an rtun unit: exit
#            reason, restart time and packets per tunnel, a journal that is only
#            asked when one started, the next tick as systemd has it, since when
#            a finding is there, config_hash, readers of group adm during ticks; a TUN
#            that its process creates again without a restart; a unit that is
#            switched off and has no config any more, or names the config of
#            another one
#   converge install.sh on a new server, then the strict no-op (inodes, times,
#            PIDs, nft handles, qdiscs), every step failing alone and together,
#            opt-outs; two tunnels, rtun, x-ui and sshd on 2005 stay as they are
#   upgrade  hosts set up by the real v1.0.4 and v2.0.0, taken here by their own
#            updater: saved values stay, same files as on a new server
# shellcheck disable=SC2016  # small bash -c scripts expand their own variables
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
	for u in rtunqa backhaulqa backhaulqb backhaulqold backhaulqoff backhaulqc x-ui qzop-test-slow; do drop_unit "$u"; done
	rm -rf -- /etc/qzop-test /usr/local/lib/qzop-test /etc/x-ui /usr/local/x-ui
	rm -f -- /etc/systemd/system/dnsmasq.service.d/qzop-test.conf
	rm -f -- /etc/cloud/cloud.cfg.d/99-qzop-test.cfg "$U"/qzop-guardian.{service,timer}.d/zz-test.conf
	[[ ! -s "$T/hosts" ]] || cat "$T/hosts" >/etc/hosts
	[[ -z "$OLDHOST" ]] || hostname "$OLDHOST"
	[[ ! -e /etc/nsswitch.conf.qzt ]] || mv -f /etc/nsswitch.conf.qzt /etc/nsswitch.conf
	ip link del qzt0 2>/dev/null || true
	ip link del qztmq 2>/dev/null || true
	ip link del qztring 2>/dev/null || true
	systemctl stop qzop-nicring-revert.timer qzop-shield-revert.timer 2>/dev/null || true
	systemctl disable --now qzop-shield.service 2>/dev/null || true
	nft delete table inet qzop_shield 2>/dev/null || true
	rm -f -- /etc/qzop/qzop-shield.nft "$U/qzop-shield.service" /run/qzop-shield*
	ip rule del pref 7977 2>/dev/null || true
	rm -f -- /etc/udev/rules.d/99-qzop-nicring.rules /etc/qzop/qzop-nicring-* "$U/qzop-nicring-boot.service" /run/qzop-nicring*
	kill "$(cat /run/qzop-test-sshd.pid 2>/dev/null)" 2>/dev/null || true
	ip netns del qztpeer 2>/dev/null || true
	for u in $holes; do ip route del blackhole "$u" 2>/dev/null || true; done
	systemctl daemon-reload || true
	rm -rf -- "${T:?}"
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
slow_target() { # SECONDS: network-online.target is reached only after that
	printf '[Unit]\nDefaultDependencies=no\nBefore=network-online.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\nTimeoutStartSec=infinity\nExecStart=/bin/sleep %s\n[Install]\nWantedBy=network-online.target\n' \
		"$1" >"$U/qzop-test-slow.service"
	# 26.04's dnsmasq.service has this dependency itself; 24.04's does not
	mkdir -p "$U/dnsmasq.service.d"
	printf '[Unit]\nWants=network-online.target\nAfter=network-online.target\n' >"$U/dnsmasq.service.d/qzop-test.conf"
	systemctl daemon-reload
	systemctl enable --quiet qzop-test-slow.service
	# stopped last: whatever on this machine asks for the target again from
	# now on gets the delay too (it used to be reached in between)
	systemctl stop network-online.target 2>/dev/null || true
	systemctl stop qzop-test-slow.service 2>/dev/null || true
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

# ---------------------------------------------------------------------------
fqs() { # IFACE KEY -> the values of KEY on all its fq queues, one line
	tc qdisc show dev "$1" | grep '^qdisc fq ' | sort | sed -n "s/.* $2 \([^ ]*\).*/\1/p" | sed 's/p$//' | sort -u | tr '\n' ' ' | sed 's/ $//'
}
nfq() { tc qdisc show dev "$1" | grep -c '^qdisc fq ' || true; }
wait_fq() { # IFACE LIMIT SECONDS
	local _
	for _ in $(seq $(($3 * 4))); do
		[[ "$(fqs "$1" flow_limit)" == "$2" ]] && return 0
		sleep 0.25
	done
	return 1
}
plimit() { tc -s qdisc show dev "$1" | grep -oE 'flows_plimit [0-9]+' | awk '{ n += $2 } END { print n + 0 }'; }
optins() { # the values only an opt-in may change
	echo "$(live net.core.rmem_default)/$(live net.ipv4.tcp_max_orphans)/$(cat /sys/class/net/backhaulq[ab]/queues/rx-*/rps_cpus | tr '\n' ' ')"
}

t_fq() {
	local was opt lim n id p dev
	export QZOP_FQ_NICS=qztmq
	mkdir -p /etc/qzop
	echo 'QZOP_FQ_NICS=qztmq' >>/etc/qzop/qzop.conf # the hook has no environment of ours
	tuned_pair
	was=$(both)
	modprobe sch_fq
	# a multi-queue NIC with a peer that swallows everything
	ip netns add qztpeer
	ip link add qztmq numtxqueues 4 numrxqueues 4 type veth peer name qztmp numtxqueues 4 numrxqueues 4
	ip link set qztmp netns qztpeer
	ip addr add 10.99.0.1/24 dev qztmq
	ip link set qztmq up
	ip -n qztpeer addr add 10.99.0.2/24 dev qztmp
	ip -n qztpeer link set qztmp up
	ip netns exec qztpeer sysctl -q net.ipv4.icmp_ratelimit=0 || true
	tc qdisc replace dev qztmq root handle 1: mq
	for n in 1 2 3 4; do tc qdisc replace dev qztmq parent "1:$n" fq; done
	must "fq: a NIC with 4 fq queues, flow_limit 100" [ "$(nfq qztmq)/$(fqs qztmq flow_limit)" == 4/100 ]
	tc qdisc replace dev qztmq parent 1:2 fq quantum 5000

	# (1) no drops: nothing about fq; the opt-ins stay what they were
	sysctl -q -w net.core.rmem_default=1048576 # what the RAM tier gives by default
	opt=$(optins)
	"$QZ" --tune-kernel --yes >"$T/out" 2>&1 || bad "tune-kernel: rc $?"
	must "no evidence: flow_limit stays 100" [ "$(fqs qztmq flow_limit)" == 100 ]
	must "no evidence: nothing saved" hasnt '^# qzop-fq:' "$SAVED"
	must "opt-ins are off by default (UDP buffer, orphans, RPS on TUN)" [ "$(optins)" == "$opt" ]
	"$QZ" --tune-kernel --rps-tun backhaulqa --udp-rcvbuf --max-orphans --dry-run >"$T/out" 2>&1 || bad "opt-ins without evidence: rc $?"
	must "opt-ins without evidence are refused" [ "$(grep -cE 'rps-tun .*refused|udp-rcvbuf refused|max-orphans refused' "$T/out")" -ge 2 ]
	must "opt-ins refused: nothing changed" [ "$(optins)" == "$opt" ]

	# (2) one flow is full
	python3 "$HERE/fixtures/flood.py" 10.99.0.2 60 &
	p=$!
	sleep 2
	n=$(plimit qztmq)
	must "flood: flows_plimit rises ($n)" [ "$n" -gt 0 ]
	"$QZ" --tune-kernel --yes >"$T/out" 2>&1 || bad "tune-kernel under load: rc $?"
	kill "$p" 2>/dev/null || true
	wait "$p" 2>/dev/null || true
	lim=$(sed -n 's/^# qzop-fq:.*qztmq=\([0-9]*\).*/\1/p' "$SAVED")
	must "flow_limit raised to ${lim:-?} (256 to 2048) and saved" [ "$((${lim:-0} >= 256 && ${lim:-0} <= 2048))" == 1 ]
	must "all 4 queues have it" [ "$(nfq qztmq)/$(fqs qztmq flow_limit)" == "4/$lim" ]
	must "the total limit stays 10000 packets" [ "$(fqs qztmq limit)" == 10000 ]
	must "another parameter of a queue survives (quantum 5000)" grep -q 'quantum 5000' <<<"$(tc qdisc show dev qztmq parent 1:2)"
	must "TUN interfaces: flow_limit untouched" [ "$(fqs backhaulqa flow_limit)/$(fqs backhaulqb flow_limit)" == 100/100 ]
	must "neither tunnel restarted" [ "$(both)" == "$was" ]
	id=$("$QZ" --list-backups 2>/dev/null | grep -oE '[0-9]{8}-[0-9]{6}[^ ]*' | sort | tail -n1)
	"$QZ" --tune-kernel --verify >"$T/out" 2>&1 || bad "verify: rc $?"
	must "verify: names the flow_limit" grep -qE "fq flow_limit qztmq .*$lim" "$T/out"
	n=$(tc qdisc show dev qztmq | sort | md5sum)
	"$QZ" --tune-kernel --yes >"$T/out" 2>&1 || bad "quiet re-run: rc $?"
	must "quiet re-run: kept, queues not rebuilt" [ "$(tc qdisc show dev qztmq | sort | md5sum)" == "$n" ]

	# (3) somebody puts plain fq back
	tc qdisc replace dev qztmq parent 1:1 fq flow_limit 100
	must "verify sees plain fq" bash -c '! "$QZ" --tune-kernel --verify >/dev/null 2>&1'
	n=$(snaps)
	"$QZ" --guardian-tick --only kernel >"$T/out" 2>&1 || true
	must "guardian fast path: flow_limit $lim again" [ "$(fqs qztmq flow_limit)" == "$lim" ]
	must "guardian fast path: no snapshot, no full transaction" [ "$(snaps)" == "$n" ]
	"$QZ" --guardian-tick --only kernel >"$T/out" 2>&1 || true
	must "guardian: a second pass leaves $lim alone" [ "$(fqs qztmq flow_limit)" == "$lim" ]
	tc qdisc replace dev qztmq parent 1:3 fq flow_limit 100
	systemctl restart backhaulqa.service
	must "start hook: flow_limit back after a tunnel start" wait_fq qztmq "$lim" 25
	up backhaulqa 1320 || bad "tunnel A back"

	# (3b) what a rollback leaves on a multi-queue NIC: "mq 1:" with pfifo_fast
	# under it, where a second "replace ... root handle 1: mq" changes nothing
	tc qdisc del dev qztmq root 2>/dev/null || true
	tc qdisc replace dev qztmq root handle 1: mq
	for n in 1 2 3 4; do tc qdisc replace dev qztmq parent "1:$n" pfifo_fast; done
	tc qdisc replace dev qztmq parent 1:4 sfq
	attach() { QZOP_HOME=$HERE/.. bash -c 'source "$QZOP_HOME/lib/common.sh"; source "$QZOP_HOME/lib/reassert.sh"; ra_fq_attach qztmq "$(bk_root_qdisc qztmq)"'; }
	attach >"$T/out" 2>&1 || bad "ra_fq_attach: rc $?"
	must "explicit mq root: fq on the kernel's queues, an admin's sfq stays" \
		[ "$(nfq qztmq)/$(tc qdisc show dev qztmq | grep -c '^qdisc sfq ')" == 3/1 ]
	tc qdisc del dev qztmq root
	# a veth has no mq root of the kernel's (noqueue): a fresh one, as before
	tc qdisc replace dev qztmq root handle 1: mq
	must "a fresh mq root: fq on all 4 queues" [ "$(nfq qztmq)" == 4 ]
	"$QZ" --guardian-tick --only kernel >"$T/out" 2>&1 || true
	must "guardian: and flow_limit $lim on them" [ "$(fqs qztmq flow_limit)" == "$lim" ]

	# (4) saved targets and other people's reserved ports survive an overwrite
	n=$(saved net.core.rmem_max)
	echo 1111-1112 >/proc/sys/net/ipv4/ip_local_reserved_ports
	overwrite
	"$QZ" --guardian-tick --only kernel >"$T/out" 2>&1 || true
	must "drift repaired" clean
	must "a third party's reserved ports are still there" grep -q '1111-1112' /proc/sys/net/ipv4/ip_local_reserved_ports
	overwrite
	"$QZ" --tune-kernel --yes >"$T/out" 2>&1 || bad "tune-kernel over a drift: rc $?"
	must "a re-run during a drift keeps the saved rmem_max ($n), not 268435456" [ "$(saved net.core.rmem_max)/$(live net.core.rmem_max)" == "$n/$n" ]

	# (5) RPS on one tunnel's TUN: only there (the evidence gate is unit-tested)
	printf 'backhaulqa.service\tbackhaulqa\t2\n' >/etc/qzop/99-qzop-rpstun.tsv
	was=$(one backhaulqb)
	systemctl restart backhaulqa.service
	up backhaulqa 1320 || bad "tunnel A back"
	for n in $(seq 40); do
		[[ "$(cat /sys/class/net/backhaulqa/queues/rx-0/rps_cpus)" =~ ^0*2$ ]] && break
		sleep 0.25
	done
	must "rps-tun: set on A by its hook" grep -qE '^0*2$' /sys/class/net/backhaulqa/queues/rx-0/rps_cpus
	must "rps-tun: B's interface untouched" bash -c '! cat /sys/class/net/backhaulqb/queues/rx-*/rps_cpus | grep -q "[1-9a-f]"'
	must "rps-tun: B not restarted" [ "$(one backhaulqb)" == "$was" ]
	"$QZ" --tune-kernel --no-rps-tun backhaulqa --yes >"$T/out" 2>&1 || bad "--no-rps-tun: rc $?"
	must "--no-rps-tun: off again" bash -c '! cat /sys/class/net/backhaulqa/queues/rx-*/rps_cpus | grep -q "[1-9a-f]"'

	# (6) rollback, then the same with a snapshot in v1.1.0's format
	was=$(both)
	"$QZ" --rollback "$id" --yes >"$T/out" 2>&1 || bad "rollback to $id: rc $?"
	must "rollback: flow_limit 100 on all queues" [ "$(nfq qztmq)/$(fqs qztmq flow_limit)" == 4/100 ]
	must "rollback: neither tunnel restarted" [ "$(both)" == "$was" ]
	python3 "$HERE/fixtures/flood.py" 10.99.0.2 60 &
	p=$!
	sleep 2
	"$QZ" --tune-kernel --yes >"$T/out" 2>&1 || bad "tune-kernel again: rc $?"
	kill "$p" 2>/dev/null || true
	wait "$p" 2>/dev/null || true
	must "raised again" [ "$(fqs qztmq flow_limit)" -ge 256 ]
	id=$("$QZ" --list-backups 2>/dev/null | grep -oE '[0-9]{8}-[0-9]{6}[^ ]*' | sort | tail -n1)
	rm -f "/var/backups/qzop/$id/state/netparam.tsv"
	sed -i '/netparam\.tsv/d' "/var/backups/qzop/$id/SHA256SUMS"
	"$QZ" --rollback "$id" --yes >"$T/out" 2>&1 || bad "rollback to a v1.1.0 snapshot: rc $?"
	must "a v1.1.0 snapshot: rolled back, flow_limit 100" [ "$(fqs qztmq flow_limit)" == 100 ]

	# (7) the machine's own NIC, whose queues the kernel made ("mq 0:")
	dev=$(ip -4 route show default | awk '{ for (n = 1; n < NF; n++) if ($n == "dev") { print $(n + 1); exit } }')
	if [[ "$(find "/sys/class/net/$dev/queues" -name 'tx-*' | wc -l)" -gt 1 ]]; then
		n=$(live net.core.default_qdisc)
		sysctl -q -w net.core.default_qdisc=fq
		tc qdisc del dev "$dev" root 2>/dev/null || true
		must "$dev: the kernel's own mq, handle 0:" grep -q '^qdisc mq 0: root' <<<"$(tc qdisc show dev "$dev")"
		QZOP_HOME=$(cd "$HERE/.." && pwd) bash -c 'for f in common metrics reassert; do source "$QZOP_HOME/lib/$f.sh"; done; ra_fq_set "$1" 512' _ "$dev" || bad "ra_fq_set $dev"
		must "$dev: flow_limit 512 on all $(nfq "$dev") queues after the rebuild" [ "$(fqs "$dev" flow_limit)/$(nfq "$dev")" == "512/$(find "/sys/class/net/$dev/queues" -name 'tx-*' | wc -l)" ]
		must "$dev: the network still works" bash -c 'for i in 1 2 3 4 5; do getent ahostsv4 github.com >/dev/null && exit 0; sleep 2; done; exit 1'
		sysctl -q -w net.core.default_qdisc="$n"
	else
		echo "SKIP mq rebuild: $dev has one queue"
	fi
	sed -i '/^QZOP_FQ_NICS=/d' /etc/qzop/qzop.conf
	unset QZOP_FQ_NICS
}

fill_btmp() { # RECORDS (384 bytes each)
	python3 -I - "$1" <<'PY'
import struct, sys, time
r = struct.Struct("=hxxi32s4s32s256shhiii16s20x").pack(6, 1, b"ssh:notty", b"", b"root", b"203.0.113.7", 0, 0, 0, int(time.time()), 0, b"")
with open("/var/log/btmp", "ab") as f:
    f.write(r * int(sys.argv[1]))
PY
}
size() { stat -c %s "$1"; }

t_logs() {
	local sums ssh u=$U/qzop-logrotate.service
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq logrotate rsyslog >/dev/null 2>&1 || true
	systemctl start rsyslog
	[[ -e /var/log/btmp ]] || install -m 0660 -o root -g utmp /dev/null /var/log/btmp
	sums=$(cat /etc/logrotate.conf /etc/logrotate.d/* | sha256sum)
	ssh=$(sha256sum /etc/ssh/sshd_config 2>/dev/null; systemctl show -p MainPID,ActiveEnterTimestampMonotonic ssh.service)
	"$QZ" --guardian --yes >"$T/out" 2>&1 || bad "guardian: rc $?"
	# the unit an older qzop left behind
	sed -i 's#^ExecStart=.*#ExecStart=/usr/sbin/logrotate -s /var/lib/qzop/logrotate.status /etc/logrotate.d/qzop#; /syslog\.logrotate/d; s/=|/=/' "$u"
	systemctl daemon-reload
	fill_btmp 60000 # 22 MiB
	"$QZ" --tune-disk --yes --no-swap --no-apt-clean >"$T/out" 2>&1 || bad "tune-disk: rc $?"
	must "btmp: the plan names the source" grep -q '203.0.113.7 [0-9]*%' "$T/out"
	must "caps written outside /etc/logrotate.d" [ -f /etc/qzop/99-qzop-syslog.logrotate ]
	must "btmp over its cap: rotated at once" [ "$(size /var/log/btmp)" -lt 1048576 ]
	must "btmp: mode and group as the distribution wants" [ "$(stat -c '%a %U:%G' /var/log/btmp)" == "660 root:utmp" ]
	must "the older hourly unit reads the caps now" grep -q '99-qzop-syslog.logrotate' "$u"
	# between two runs of the distribution's own rotation
	fill_btmp 60000
	head -c 56000000 /dev/zero | tr '\0' 'x' | fold -w 200 >>/var/log/syslog
	systemctl start qzop-logrotate.service || bad "qzop-logrotate.service failed"
	must "hourly unit: btmp rotated" [ "$(size /var/log/btmp)" -lt 1048576 ]
	must "hourly unit: syslog rotated ($(size /var/log/syslog) bytes)" [ "$(size /var/log/syslog)" -lt 10000000 ]
	logger qzop-test-after-rotation
	sleep 2
	must "rsyslog writes to the new syslog" grep -q qzop-test-after-rotation /var/log/syslog
	must "the distribution's logrotate files are unchanged" [ "$(find /etc/logrotate.d -type f ! -name qzop -print0 | sort -z | xargs -0 cat /etc/logrotate.conf | sha256sum)" == "$sums" ]
	must "sshd: neither its config nor its process touched" [ "$(sha256sum /etc/ssh/sshd_config 2>/dev/null; systemctl show -p MainPID,ActiveEnterTimestampMonotonic ssh.service)" == "$ssh" ]
	must "the distribution's own run accepts all files" logrotate -d /etc/logrotate.conf
	"$QZ" --tune-disk --verify >"$T/out" 2>&1 || bad "disk verify: rc $?"
	must "verify: caps checked every hour" grep -qE 'checked every hour .*qzop-logrotate.timer' "$T/out"
	rm -f /var/log/btmp # 26.04 may do without it
	systemctl start qzop-logrotate.service
	must "no btmp: the hourly unit is fine with it" bash -c '! systemctl is-failed --quiet qzop-logrotate.service'
	install -m 0660 -o root -g utmp /dev/null /var/log/btmp
	"$QZ" --rollback --yes >"$T/out" 2>&1 || bad "rollback: rc $?"
	must "rollback: caps file gone" [ ! -e /etc/qzop/99-qzop-syslog.logrotate ]
	must "rollback: the hourly unit as it was" hasnt syslog.logrotate "$u"
	must "no failed qzop unit" bash -c '! systemctl --failed --no-legend | grep -q qzop'
}

t_stale() {
	local d ver
	"$QZ" --role iran --tune-dns --yes >"$T/out" 2>&1 || bad "tune-dns: rc $?"
	ver=$(dnsmasq --version | sed -n '1s/.*version \([0-9.]*\).*/\1/p')
	must "Iran relay: use-stale-cache=3600 (dnsmasq $ver)" grep -qx 'use-stale-cache=3600' "$CONF"
	for d in github.com api.github.com; do dig +short "$d" @127.0.0.1 >/dev/null || true; done
	sleep 66 # past their TTL (60 s, also min-cache-ttl)
	for d in github.com api.github.com; do
		must "$d: an expired name is answered at once" bash -c '[ "$(dig +noall +stats "$1" @127.0.0.1 | sed -n "s/.*Query time: \([0-9]*\).*/\1/p")" -le 5 ]' _ "$d"
	done
	"$QZ" --role iran --tune-dns --verify >"$T/out" 2>&1 || bad "verify: rc $?"
	must "verify: stale answers counted" grep -qE 'stale cache .*3600 s .*[1-9][0-9]* answered from it' "$T/out"
	must "verify: answered without waiting" grep -qE 'answered without waiting .*%.*cached [0-9.]+%, stale [0-9.]+%' "$T/out"
	"$QZ" --status >"$T/out" 2>&1 || true
	must "--status: answered without waiting" grep -qE 'answered without waiting [0-9.]+%' "$T/out"
	"$QZ" --role kharej --tune-dns --yes >"$T/out" 2>&1 || bad "tune-dns kharej: rc $?"
	must "a kharej exit gets no stale cache" hasnt '^use-stale-cache' "$CONF"
}

rings() { cut -d' ' -f1,2 "$L/et/qztring.ring"; }
wait_rings() { # "RX TX" SECONDS
	local _
	for _ in $(seq "$2"); do
		[[ "$(rings)" == "$1" ]] && return 0
		sleep 1
	done
	return 1
}
nr_veth() { # MAC UP: the NIC (its other end is the gateway, in a namespace)
	ip link add qztring ${1:+address "$1"} type veth peer name qztrp
	ip link set qztrp netns qztpeer
	ip -n qztpeer addr add 10.97.0.2/24 dev qztrp
	(($2)) || return 0
	ip -n qztpeer link set qztrp up
	nr_net
}
nr_net() { # what a reset may lose: addresses, routes in two tables, a rule
	ip addr replace 10.97.0.1/24 dev qztring
	ip addr replace 10.97.5.1/32 dev qztring
	[[ ! -e /proc/net/if_inet6 ]] || ip addr replace 2001:db8:97::1/64 dev qztring nodad
	ip link set qztring up
	ip route replace 10.96.0.0/16 via 10.97.0.2 dev qztring
	ip route replace default via 10.97.0.2 dev qztring metric 4000
	ip route replace default via 10.97.0.2 dev qztring table 977
	# not through grep -q: ip is still writing when it quits, and with pipefail
	# that reads as "not there" (4 times in 100)
	[[ $'\n'"$(ip rule show)" == *$'\n7977:'* ]] || ip rule add pref 7977 from 10.97.5.1 lookup 977
}
nr_fp() { # all of it, as one text
	ip -o addr show dev qztring scope global | awk '{ print $4 }' | sort
	ip route show table all dev qztring | grep -v ' proto kernel\| table local' | sed 's/ *$//' | sort
	ip rule show | grep '^7977:'
}
nr_same() { [[ "$(nr_fp)" == "$NRFP" ]]; }
nr_idle() { # nothing waits, nothing is kept
	inactive qzop-nicring-revert.timer && [[ ! -e /run/qzop-nicring.state && ! -e /run/qzop-nicring-revert.sh && ! -e /etc/udev/rules.d/99-qzop-nicring.rules ]]
}
nr_auto() { # rc, output in $T/out: decides by itself
	local rc=0
	"$QZ" --role iran --nic-ring --dev qztring --yes "$@" >"$T/out" 2>&1 || rc=$?
	return "$rc"
}
nr_go() { nr_auto --two-step "$@"; }
nr_ssh() { ssh -F none -q -p 2005 -i "$T/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$@"; }
nr_undone() { # NAME PATTERN: the change goes wrong as ./et/on-g says
	nr_auto && bad "$1: must not be reported as done"
	must "$1: noticed" grep -q -- "$2" "$T/out"
	must "$1: the old rings at once, addresses, routes and rules too" eval '[ "$(rings)" == "1024 512" ] && nr_same && nr_idle'
}

NR_R=/etc/udev/rules.d/99-qzop-nicring.rules NR_B=/etc/qzop/qzop-nicring-boot.sh NR_UB=$U/qzop-nicring-boot.service
nr_files() { ls "$NR_R" "$NR_B" "$NR_UB" /etc/qzop/qzop-nicring-failed.rules 2>/dev/null || true; }
nr_stats() { # N: what queue 1 has lost
	printf '     Tx Queue#: 0\n       ring full: 0\n     Rx Queue#: 0\n       ucast pkts rx: 9\n       pkts rx OOB: 0\n     rx buf alloc fail: 0\n     Rx Queue#: 1\n       ucast pkts rx: %s\n       pkts rx OOB: %s\n     rx buf alloc fail: 0\n' \
		"$([[ -e "$L/et/dead" ]] && echo 5000 || echo $(($1 * 1000)))" "$1" >"$L/et/qztring.stats.new" && mv "$L/et/qztring.stats.new" "$L/et/qztring.stats"
} 2>/dev/null
nr_loses() { # from now on, 250 packets per second
	(
		n=5
		while sleep 0.2; do nr_stats $((n += 50)); done
	) &
	NR_W=$!
}
nr_setup() { # the NIC, two tunnels that carry packets, sshd on 2005
	mkdir -p "$L/et" "$D"
	cp "$HERE/fixtures/fake_ethtool.sh" "$L/ethtool"
	export PATH=$L:$PATH QZOP_TEST_NICQ=qztring
	ip netns add qztpeer
	nr_veth "" 1
	NRFP=$(nr_fp)
	must "the test NIC has addresses, routes in two tables and a rule" [ "$(wc -l <<<"$NRFP")" -eq "$([[ -e /proc/net/if_inet6 ]] && echo 7 || echo 6)" ]
	cp "$HERE/fixtures/fake_backhaul.py" "$L/backhaul_premium.py"
	toml backhaulqa backhaulqa 10.78.0.1/30 10.78.0.2/30 1320 on-failure
	toml backhaulqb backhaulqb 10.78.1.1/30 10.78.1.2/30 1420 on-failure
	systemctl daemon-reload
	systemctl start backhaulqa.service backhaulqb.service
	up backhaulqa 1320 || bad "test tunnel A"
	up backhaulqb 1420 || bad "test tunnel B"
	ping -q -i 0.2 10.78.0.2 >/dev/null 2>&1 &
	NR_PA=$!
	ping -q -i 0.2 10.78.1.2 >/dev/null 2>&1 &
	NR_PB=$!
	NR_WAS=$(both)
	mkdir -p /run/sshd
	ssh-keygen -A >/dev/null
	ssh-keygen -q -t ed25519 -N '' -f "$T/key"
	/usr/sbin/sshd -o Port=2005 -o PidFile=/run/qzop-test-sshd.pid -o AuthorizedKeysFile="$T/key.pub" -o StrictModes=no -o PermitRootLogin=yes -o PubkeyAuthentication=yes
	sleep 0.5
	must "sshd listens on 2005 and lets us in" nr_ssh root@127.0.0.1 true

	echo "1024 512 4096 4096" >"$L/et/qztring.ring"
	nr_stats 5
}
nr_says() { # TEXT SECONDS: wait until $T/out has it
	local n
	for ((n = 0; n < $2 * 2; n++)); do
		grep -q -- "$1" "$T/out" 2>/dev/null && return 0
		sleep 0.5
	done
	return 1
}
nr_visitors() { # from now on somebody outside opens a connection four times a second
	python3 -I -c '
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 4430)); s.listen(64)
keep = []
while True:
    keep.append(s.accept()[0]); keep = keep[-40:]' &
	NR_V1=$!
	ip netns exec qztpeer python3 -I -c '
import socket, time
keep = []
while True:
    try: keep.append(socket.create_connection(("10.97.0.1", 4430), 0.5))
    except OSError: pass
    keep = keep[-20:]; time.sleep(0.25)' &
	NR_V2=$!
}
nr_nobody() {
	kill "$NR_V1" "$NR_V2" 2>/dev/null || true
	wait "$NR_V1" "$NR_V2" 2>/dev/null || true
}
nr_end() {
	kill "$NR_W" "$NR_PA" "$NR_PB" 2>/dev/null || true
	wait 2>/dev/null || true
	must "both tunnels: the same processes from the first change to the last" [ "$(both)" == "$NR_WAS" ]
	must "no failed qzop unit" bash -c '! systemctl --failed --no-legend | grep -q qzop'
}

t_nicring() {
	local r=$NR_R b=$NR_B ub=$NR_UB E=$L/et mac o
	nr_setup
	mac=$(cat /sys/class/net/qztring/address)
	nr_go || bad "nic-ring, no evidence: rc $?"
	must "no evidence: rings untouched" [ "$(rings)" == "1024 512" ]
	nr_loses
	"$QZ" --nic-ring --dev qztring --yes >"$T/out" 2>&1 || bad "nic-ring on an exit: rc $?"
	must "an exit (tunnels in client mode): refused, rings untouched" eval 'grep -q "only for Iran relays" "$T/out" && [ "$(rings)" == "1024 512" ]'

	# (1) the session dies right after the change: its whole cgroup is killed.
	# From here on the NIC loses its routes with every reset
	: >"$E/reset"
	systemd-run --quiet --wait --collect --unit=qzop-test-ssh -p KillMode=control-group -E PATH="$PATH" -E NO_COLOR=1 -E QZOP_TEST_NICQ=qztring \
		-p StandardOutput="truncate:$T/out" -p StandardError="append:$T/out" \
		"$(readlink -f "$QZ")" --role iran --nic-ring --dev qztring --two-step --revert-after 60 --yes || bad "nic-ring: failed"
	must "RX doubled, TX untouched" [ "$(rings)" == "2048 512" ]
	must "the routes the reset lost are back" nr_same
	must "the timer is armed" systemctl is-active --quiet qzop-nicring-revert.timer
	must "nothing in /etc yet" [ ! -e "$r" ]
	must "session gone: the old rings come back by themselves" wait_rings "1024 512" 75
	sleep 4
	must "... addresses, routes and rules too, nothing is left waiting" eval 'nr_same && [ ! -e /run/qzop-nicring.state ]'
	must "... --confirm is too late now" bash -c '! "$QZ" --nic-ring --confirm >/dev/null 2>&1'

	# (2) who may keep it
	nr_ssh -M -S "$T/ctl" -fN root@127.0.0.1
	sleep 0.1
	nr_go --revert-after 120 || bad "nic-ring: rc $?"
	o="env PATH=$PATH NO_COLOR=1 QZOP_TEST_NICQ=qztring $(readlink -f "$QZ") --nic-ring --confirm"
	nr_ssh -S "$T/ctl" root@127.0.0.1 "$o" >"$T/out" 2>&1 && bad "confirmed over the old SSH connection"
	must "--confirm over a connection from before the change: refused" grep -q 'was there before the change' "$T/out"
	kill "$NR_PA"
	wait "$NR_PA" 2>/dev/null || true
	nr_ssh root@127.0.0.1 "$o" >"$T/out" 2>&1 && bad "confirmed with a dead tunnel"
	must "--confirm while one tunnel is silent: refused, by its name" eval 'grep -q "nothing comes in over backhaulqa.service" "$T/out" && ! grep -q "over backhaulqb" "$T/out"'
	must "... the timer still runs" systemctl is-active --quiet qzop-nicring-revert.timer
	ping -q -i 0.2 10.78.0.2 >/dev/null 2>&1 &
	NR_PA=$!
	nr_ssh root@127.0.0.1 "$o" >"$T/out" 2>&1 || bad "confirm: rc $?"
	must "--confirm from a new SSH session: kept, timer stopped" eval 'inactive qzop-nicring-revert.timer && [ ! -e /run/qzop-nicring.state ]'
	nr_ssh -S "$T/ctl" -O exit root@127.0.0.1 2>/dev/null || true
	must "kept: set again when the NIC appears, with a check at boot" eval 'grep -q "ACTION==\"add\".*-G \$name rx 2048 tx 512.*qzop-nicring-boot.service" "$r" && [ -x "$b" ] && systemctl cat qzop-nicring-boot.service >/dev/null'
	if udevadm verify --help >/dev/null 2>&1; then must "kept: udev accepts the rule" udevadm verify --no-style "$r"; fi
	must "kept: systemd accepts the unit" systemd-analyze verify "$ub"
	"$QZ" --nic-ring --verify >"$T/out" 2>&1 || bad "verify: rc $?"
	must "--verify: in effect, and the loss per queue or what it still needs" eval 'grep -q "nic-ring: in effect and set at boot" "$T/out" && grep -qE "packets lost because no RX buffer was free|loss before and after: not known" "$T/out" && ! grep -qi "awk:" "$T/out"'

	# (3) a second step on top of it, undone: the first one stays
	nr_go --rx 4096 || bad "second step: rc $?"
	must "second step: 4096" [ "$(rings)" == "4096 512" ]
	"$QZ" --tune-kernel --no-nic-ring >"$T/out" 2>&1 || bad "undo of the second step: rc $?"
	must "undo of an unconfirmed second step: back to the kept 2048" eval '[ "$(rings)" == "2048 512" ] && [ -e "$r" ] && inactive qzop-nicring-revert.timer && nr_same'

	# (4) reboot: the NIC appears again. No vmxnet3 here: without the driver's name
	sed -i 's/ DRIVERS=="[^"]*",//' "$r"
	udevadm control --reload
	ip link del qztring
	echo "1024 512 4096 4096" >"$E/qztring.ring"
	rm "$E/reset"
	nr_veth "$mac" 1
	must "boot: the kept size is set by udev" wait_rings "2048 512" 10
	sleep 3
	must "boot: the check started with the NIC and is content" eval 'journalctl -u qzop-nicring-boot.service --no-pager | grep -q "qztring is up with rings 2048 512" && [ -e "$r" ] && inactive qzop-nicring-boot.service'
	sed -i 's/ wait=60 / wait=2 /' "$b"
	ip link del qztring
	echo "1024 512 4096 4096" >"$E/qztring.ring"
	nr_veth "$mac" 0
	must "boot, the NIC does not come up: first the kept size" wait_rings "2048 512" 10
	must "... then the old one" wait_rings "1024 512" 30
	sleep 3
	must "... and never again at boot" [ ! -e "$r" ]
	"$QZ" --nic-ring --verify >"$T/out" 2>&1 && bad "verify must report the failed boot"
	must "... --verify says so" grep -q 'did not come up' "$T/out"
	ip -n qztpeer link set qztrp up
	nr_net
	sleep 1
	must "the test NIC is whole again" nr_same
	nr_go || bad "after a failed boot: rc $?"
	must "... a new try is refused" eval 'grep -q "did not come up" "$T/out" && [ "$(rings)" == "1024 512" ]'
	"$QZ" --nic-ring --revert >"$T/out" 2>&1 || bad "revert after a failed boot: rc $?"
	must "... until --revert has cleaned up" [ -z "$(nr_files)" ]
	nr_end
}

# --- the limits per outside address (--anti-flood) ----------------------------
# The NIC is qztring, everybody outside lives in qztpeer: 198.51.100.x and
# 203.0.113.x are strangers and tunnel ends, 10.10.1.2 is inside a tunnel.
SH_C=/etc/qzop/qzop-shield.nft SH_U=$U/qzop-shield.service
sh_table() { nft list table inet qzop_shield >/dev/null 2>&1; }
sh_none() { # nothing of it anywhere; says what is left
	! sh_table && [[ ! -e "$SH_C" && ! -e "$SH_U" && ! -e /etc/systemd/system/multi-user.target.wants/qzop-shield.service ]] && sh_idle && return 0
	echo "left: $(sh_table && echo the table) $(compgen -G '/run/qzop-shield*' | paste -sd' ') $(compgen -G '/etc/*/qzop-shield*' | paste -sd' ') $(find /etc/systemd/system -name 'qzop-shield*' | paste -sd' ') timer $(prop qzop-shield-revert.timer ActiveState)" >&2
	return 1
}
sh_idle() { inactive qzop-shield-revert.timer && ! compgen -G '/run/qzop-shield*' >/dev/null; }
# Every rule that is not of the shield, with its handles. What a rule has counted
# is left out: GitHub's machines have rules of Azure that count all the time.
sh_others() {
	nft -a list ruleset 2>/dev/null | awk '/^table inet qzop_shield / { skip = 1 } /^table / && !/^table inet qzop_shield / { skip = 0 } !skip' |
		sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/g'
}
sh_same() { diff <(echo "$SH_RULES") <(sh_others) >&2; }
sh_open() { ip netns exec qztpeer python3 -I "$HERE/fixtures/conns.py" open "$1" 10.97.0.1 "${@:2}"; } # SRC PORT N RATE WAIT HOLD
sh_hold() { # NAME SRC PORT N RATE WAIT: in the background until sh_end; the number goes to $T/n.NAME
	sh_open "${@:2}" 600 >"$T/n.$1" &
	SH_PIDS+=" $!"
}
sh_got() { # NAME SECONDS -> how many
	local _
	for _ in $(seq $(($2 * 5))); do
		[[ ! -s "$T/n.$1" ]] || break
		sleep 0.2
	done
	cat "$T/n.$1"
}
sh_held() { ss -Htn state established | awk -v a="$1" -v p="$2" '$3 ~ ":" p "$" && index($4, a ":") { n++ } END { print n + 0 }'; } # ADDRESS PORT
sh_conns() { nft list set inet qzop_shield conns4 | tr ',' '\n' | grep -o "$1 ct count.*" | wc -l; }
sh_yes() { # rc, output in $T/out
	local rc=0
	"$QZ" --anti-flood --dev qztring --yes "$@" >"$T/out" 2>&1 || rc=$?
	return "$rc"
}
sh_listen() { # PORT...: wait until somebody listens on each of them
	local p _
	for p; do
		for _ in $(seq 150); do
			[[ -z "$(ss -Hltn "sport = :$p")" ]] || continue 2
			sleep 0.2
		done
		bad "nobody listens on port $p after 30 s"
	done
}
sh_snaps() { find /var/backups/qzop -mindepth 1 -maxdepth 1 -name '2*' -printf '%f\n' | sort; }
sh_between() { (($2 >= $1 && $2 <= $3)); } # MIN N MAX
sh_json() { "$QZ" --status --json >"$T/s.json" 2>/dev/null && python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$T/s.json" "$1"; }

sh_setup() {
	local a
	SH_PIDS=""
	command -v nft >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables >/dev/null
	ulimit -n "$(ulimit -Hn)"
	export QZOP_TEST_AF_WAIT="4 6 5"
	nr_setup
	for a in 198.51.100.{7,10,50,97,77,60,61,62,200,201,211,212,213,249} 203.0.113.7 10.10.1.2; do ip -n qztpeer addr add "$a/32" dev lo; done
	ip -n qztpeer link set lo up
	for a in 198.51.100.0/24 203.0.113.0/24 10.10.1.0/24; do ip route replace "$a" via 10.97.0.2 dev qztring; done
	sysctl -qw net.core.somaxconn=8192 net.ipv4.tcp_max_syn_backlog=8192
	# a Backhaul server: its port, and the other end by address
	printf '[server]\nbind_addr = "0.0.0.0:3080"\ntransport = "wsmux"\nremote_addr = "203.0.113.7:3080"\nports = ["443=443"]\n' >"$D/backhaulqc.toml"
	cp "$HERE/fixtures/conns.py" "$L/backhaul.py"
	printf '[Unit]\nDescription=qzop test server\n[Service]\nLimitNOFILE=100000\nExecStart=/bin/bash -c '\''exec -a %s/backhaul python3 -I %s/backhaul.py listen 3080 -c %s/backhaulqc.toml'\''\n' "$L" "$L" "$D" >"$U/backhaulqc.service"
	sed -i 's/^    listen(sys.argv\[2:\])/    listen([a for a in sys.argv[2:] if a.isdigit()])/' "$L/backhaul.py"
	# rtun: two ports, its other end in a config file, and a table of its own
	cp "$(readlink -f "$(command -v python3)")" "$L/rtun"
	printf 'token: qzop-secret\ngateway_url: wss://198.51.100.77:443/ws\n# old: 198.51.100.78\n' >"$D/rtun.yml"
	printf '[Unit]\nDescription=qzop test rtun\n[Service]\nLimitNOFILE=100000\nEnvironment=PYTHONHOME=/usr\nExecStart=%s/rtun %s/backhaul.py listen 2087 1313 -f %s/rtun.yml\n' "$L" "$L" "$D" >"$U/rtunqa.service"
	systemctl daemon-reload
	systemctl start backhaulqc.service rtunqa.service
	# 443 on the test NIC only: GitHub's machines have a proxy of their own on 127.0.0.2:443
	python3 -I "$HERE/fixtures/conns.py" listen 10.97.0.1:443 8010 &
	SH_PIDS+=" $!"
	nft -f - <<'NFT'
table inet rtun {
	chain in {
		type filter hook input priority 0; policy accept;
		tcp dport { 2087, 1313 } accept
	}
}
table inet f2b-table {
	set a { type ipv4_addr
		elements = { 192.0.2.99 } }
	chain f {
		type filter hook input priority -1; policy accept;
		ip saddr @a tcp dport 2005 reject
	}
}
table ip nat {
	chain PREROUTING {
		type nat hook prerouting priority dstnat; policy accept;
		tcp dport 9443 redirect to :443
	}
}
table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy accept;
		ip saddr 192.0.2.98 drop
	}
}
NFT
	SH_RULES=$(sh_others)
	SH_WAS="$(both) $(one backhaulqc) $(one rtunqa)"
	sh_listen 443 8010 3080 1313 2087 2005
	a="$(sh_open 198.51.100.10 443 2 0 9 0) $(sh_open 198.51.100.10 3080 2 0 9 0) $(sh_open 198.51.100.10 2087 2 0 9 0) $(sh_open 198.51.100.10 2005 2 0 9 0)"
	must "the test host: SSH, a Backhaul server, rtun and user ports answer ($a)" [ "$a" == "2 2 2 2" ]
}
sh_end() {
	must "rules of rtun, fail2ban, nat and filter: byte for byte as before" sh_same
	must "rtun and all tunnels: the same processes" [ "$(both) $(one backhaulqc) $(one rtunqa)" == "$SH_WAS" ]
	must "no failed qzop unit" bash -c '! systemctl --failed --no-legend | grep -q qzop'
	# shellcheck disable=SC2086  # a list
	kill $SH_PIDS "$NR_PA" "$NR_PB" 2>/dev/null || true
	wait 2>/dev/null || true
	for u in inet\ rtun inet\ f2b-table ip\ nat ip\ filter; do nft delete table "$u" 2>/dev/null || true; done
}

# shellcheck disable=SC2034  # h, snaps: used in eval
t_shield() {
	local n h snaps
	sh_setup
	# as on the relays: a flooder, a tunnel's other end with thousands, clients
	sh_hold tun 10.10.1.2 8010 2562 3000 15
	sh_hold flood 198.51.100.249 443 650 1000 10
	sh_hold c97 198.51.100.97 443 97 0 5
	sh_hold peer 203.0.113.7 443 400 1000 10
	must "10.10.1.2 holds 2,562, a flooder 650, a client 97, a tunnel end 400" eval '[ "$(sh_got tun 20) $(sh_got flood 20) $(sh_got c97 10) $(sh_got peer 20)" == "2562 650 97 400" ]'

	# (1) seen without the limits: only the flooder
	must "conn_flood: a WARN with the one address, by a fixed id" [ "$(sh_json '[(f["id"], f["severity"]) for f in d["findings"] if "flood" in f["id"]], [(s["address"], s["connections"], s["port"]) for s in d["state"]["flood"]["sources"]], d["config"]["anti_flood"]["mode"], d["state"]["anti_flood"]["in_kernel"]')" == "([('conn_flood', 'WARN')], [('198.51.100.249', 650, 443)], 'off', None)" ]
	must "... no client's address is in the document" hasnt '198\.51\.100\.97' "$T/s.json"

	# (2) looking, and refusing to guess
	"$QZ" --anti-flood --dev qztring --dry-run >"$T/out" 2>&1 || bad "dry-run: rc $?"
	must "--dry-run: exempt ports (SSH 2005 and the host's own, Backhaul 3080, rtun 2087 and 1313)" grep -qE 'ports: (22, )?1313, 2005, 2087, 3080 \(SSH: (22 )?2005; tunnels: 3080 (2087 1313|1313 2087)\)' "$T/out"
	must "--dry-run: exempt tunnel ends, from the configs of Backhaul and rtun" grep -q 'other ends of the tunnels: 198.51.100.77,203.0.113.7$' "$T/out"
	must "--dry-run: 10.0.0.0/8 is exempt, no token is shown" eval 'grep -q "10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8" "$T/out" && ! grep -q qzop-secret "$T/out"'
	must "--dry-run: says how to close what is open" grep -qF "sudo ss -K dst 198.51.100.249; sudo ss -K dst '[::ffff:198.51.100.249]'" "$T/out"
	must "--dry-run changed nothing" eval 'sh_none && sh_same'
	sh_yes || bad "refusal: rc $?"
	must "--yes with an address over the limit that nobody named: refused" eval 'grep -q "nobody has said what it is: 198.51.100.249" "$T/out" && grep -q -- "--cap 198.51.100.249" "$T/out" && sh_none'
	QZOP_RUN_RESULT_FILE=$T/res sh_yes --cap 198.51.100.249 || bad "automatic: rc $?"
	must "from an automatic run: refused" eval 'grep -q "never part of an automatic run" "$T/out" && sh_none'

	# (3) only counting
	sh_yes --observe || bad "observe: rc $?"
	must "--observe: kept, the timer is gone" eval 'sh_table && [ -e "$SH_C" ] && systemctl is-enabled --quiet qzop-shield.service && systemctl is-active --quiet qzop-shield.service && sh_idle'
	must "--observe: 50 more of the flooder get in" [ "$(sh_open 198.51.100.249 443 50 0 4 0)" == 50 ]
	must "--observe: 250 at once of somebody else get in" [ "$(sh_open 198.51.100.200 443 250 0 4 0)" == 250 ]
	"$QZ" --anti-flood --verify >"$T/out" 2>&1 || bad "verify: rc $?"
	must "--verify: counted, not dropped, with the address" eval 'grep -qE "198.51.100.200 +1[0-9][0-9] new connections counted, not dropped" "$T/out"'
	sh_hold c50 198.51.100.50 443 50 0 5
	must "a client opens 50 at once" [ "$(sh_got c50 10)" == 50 ]
	h=$(nft -a list table inet qzop_shield | grep -oE 'set conns4 .*handle [0-9]+')

	# (4) limiting
	sh_yes --cap 198.51.100.249 || bad "enforce: rc $?"
	must "--yes: in one step, who holds how many is still known" eval '[ "$(nft -a list table inet qzop_shield | grep -oE "set conns4 .*handle [0-9]+")" == "$h" ] && [ "$(sh_conns 198.51.100.50)" == 1 ]'
	must "the flooder: its open ones stay" [ "$(sh_held 198.51.100.249 443)" == 650 ]
	sh_hold f2 198.51.100.200 443 500 60 14
	sh_hold f3 198.51.100.201 443 250 0 0.8
	sh_hold c10 198.51.100.10 443 10 0 5
	must "clients with 10 and, after a cut, with 97 at once: all in" eval '[ "$(sh_got c10 6) $(sh_open 198.51.100.61 443 97 0 0.9 0)" == "10 97" ]'
	n=$(sh_got f3 5)
	must "250 at once: about the burst of 100 gets in ($n)" sh_between 95 "$n" 145
	n=$(sh_got f2 20)
	must "500 wanted, slowly: 300 get in ($n)" sh_between 295 "$n" 300
	must "10.10.1.2: 300 more at once, 2,862 in all" eval 'sh_hold tun2 10.10.1.2 8010 300 0 8; [ "$(sh_got tun2 10)" == 300 ] && [ "$(sh_held 10.10.1.2 8010)" == 2862 ]'
	must "the public ends of the tunnels: 400 more at once" [ "$(sh_open 203.0.113.7 443 400 0 6 0) $(sh_open 198.51.100.77 443 400 0 6 0)" == "400 400" ]
	must "SSH 2005, Backhaul 3080, rtun 2087 and 1313: 400 at once from anybody" [ "$(sh_open 198.51.100.62 2005 400 0 8 0) $(sh_open 198.51.100.60 3080 400 0 8 0) $(sh_open 198.51.100.60 2087 400 0 8 0) $(sh_open 198.51.100.60 1313 400 0 8 0)" == "400 400 400 400" ]
	must "a port that is forwarded by DNAT counts, too" [ "$(sh_open 198.51.100.200 9443 20 0 2 0)" == 0 ]
	must "SSH still lets us in" nr_ssh root@127.0.0.1 true
	"$QZ" --anti-flood --verify >"$T/out" 2>&1 || bad "verify: rc $?"
	must "--verify: what was dropped, and for which of the two reasons" eval 'grep -qE "passed; [1-9][0-9]* dropped for too many at the same time, [1-9][0-9]* for too many per second" "$T/out" && grep -qE "198.51.100.200 +[0-9]+ new connections dropped" "$T/out"'
	must "status.json: the numbers; the flooder is still open, so still a WARN" [ "$(sh_json 'd["config"]["anti_flood"]["mode"], d["config"]["opt_ins"]["anti_flood"], d["state"]["anti_flood"]["in_kernel"], d["state"]["anti_flood"]["over_max_connections"] > 0, d["state"]["anti_flood"]["over_rate"] > 0, d["state"]["anti_flood"]["limited_addresses"], [f["severity"] for f in d["findings"] if f["code"] == "conn_flood"]')" == "('enforce', True, True, True, True, 2, ['WARN'])" ]

	# what --dry-run and --verify print for the operator
	grep -qF "sudo ss -K dst 198.51.100.249; sudo ss -K dst '[::ffff:198.51.100.249]'" "$T/out" || bad "--verify: how to close them"
	ss -K dst 198.51.100.249 >/dev/null || true
	ss -K dst '[::ffff:198.51.100.249]' >/dev/null || true
	must "... those lines close the flooder's connections, nobody else's" [ "$(sh_held 198.51.100.249 443) $(sh_held 198.51.100.97 443) $(sh_held 10.10.1.2 8010)" == "0 97 2862" ]

	# (5) again: nothing to do, nothing loaded
	h=$(nft list chain inet qzop_shield guard | grep -cE 'counter packets [1-9]') snaps=$(sh_snaps | wc -l)
	sh_yes || bad "again: rc $?"
	must "again: already in place, no snapshot, no reload, counts kept" eval 'grep -q "already in place (enforce)" "$T/out" && [ "$(sh_snaps | wc -l)" == "$snaps" ] && [ "$(nft list chain inet qzop_shield guard | grep -cE "counter packets [1-9]")" -ge "$h" ]'

	# (6) somebody flushes it: said, not repaired; a new port of rtun as well
	nft delete table inet qzop_shield
	"$QZ" --guardian-tick >"$T/out" 2>&1 || bad "guardian: rc $?"
	must "table gone: the guardian says so and loads nothing" eval '! sh_table && grep -q "\"id\":\"anti_flood_missing\"" /run/qzop/status.json'
	"$QZ" --anti-flood --verify >"$T/out" 2>&1 && bad "verify must report the missing table"
	systemctl restart qzop-shield.service
	must "... its unit loads it (as a boot does)" sh_table
	sed -i 's/listen 2087 1313/listen 2087 1313 2099/' "$U/rtunqa.service"
	systemctl daemon-reload
	systemctl restart rtunqa.service
	sh_listen 1313 2087 2099
	must "a new port of rtun is not exempt: a finding" [ "$(sh_json '[f["title"][-4:] for f in d["findings"] if f["code"] == "anti_flood_ports"]')" == "['2099']" ]
	sh_yes || bad "new port: rc $?"
	must "... and --yes adds it" grep -qE 'ports=(22,)?1313,2005,2087,2099,3080 ' "$SH_C"
	sed -i 's/ 2099//' "$U/rtunqa.service"
	systemctl daemon-reload
	systemctl restart rtunqa.service
	SH_WAS="$(both) $(one backhaulqc) $(one rtunqa)"

	# (7) and away with it
	"$QZ" --anti-flood --revert >"$T/out" 2>&1 || bad "revert: rc $?"
	must "--revert: nothing is left" sh_none
	must "--revert: no connection was closed" [ "$(sh_held 10.10.1.2 8010) $(sh_held 198.51.100.97 443)" == "2862 97" ]
	must "--revert: everybody gets in again" [ "$(sh_open 198.51.100.249 443 400 0 5 0)" == 400 ]
	"$QZ" --anti-flood --revert >"$T/out" 2>&1 || bad "second revert: rc $?"
	must "--revert twice: nothing to undo" grep -q 'nothing to undo' "$T/out"
	sh_end
}

# shellcheck disable=SC2034  # first: used in eval
t_shielddeny() {
	local p sig first
	sh_setup
	sh_yes_bg() { # start it, wait until the table is loaded -> p
		: >"$T/out" # (nothing of the last one, however late it starts)
		"$QZ" --anti-flood --dev qztring --yes "$@" >"$T/out" 2>&1 &
		p=$!
		nr_says 'loaded: table' 40 || bad "not loaded"
	}
	# (1) ended before it has decided
	export QZOP_TEST_AF_WAIT="30 6 5"
	for sig in TERM HUP; do
		sh_yes_bg
		must "SIG$sig: the timer was armed first" eval 'systemctl is-active --quiet qzop-shield-revert.timer && [ ! -e "$SH_C" ] && sh_table'
		kill -"$sig" "$p"
		wait "$p" && bad "SIG$sig: must not be reported as done"
		must "SIG$sig: undone at once" sh_none
	done
	sh_yes_bg --revert-after 120
	kill -9 "$p"
	wait "$p" 2>/dev/null || true
	must "kill -9: the timer is still there, in less than 120 s" eval 'sh_table && systemctl is-active --quiet qzop-shield-revert.timer && [ "$(systemctl show -p Unit --value qzop-shield-revert.timer)" == qzop-shield-revert.service ]'
	systemctl start qzop-shield-revert.service # (does not wait for the script)
	for _ in $(seq 50); do
		! inactive qzop-shield-revert.service || break
		sleep 0.2
	done
	systemctl stop qzop-shield-revert.timer
	rm -f /run/qzop-shield-revert.sh
	must "... and what it runs undoes it, without qzop" sh_none

	# (2) one of the checks says no
	sh_yes_bg
	kill "$NR_PA"
	kill "$(cat /run/qzop-test-sshd.pid)"
	wait "$p" && bad "no sshd: must not be reported as done"
	must "sshd gone, a tunnel silent: undone, with the reason" eval 'grep -qE "sshd (listened|answered)|nothing comes in over" "$T/out" && sh_none'
	/usr/sbin/sshd -o Port=2005 -o PidFile=/run/qzop-test-sshd.pid -o AuthorizedKeysFile="$T/key.pub" -o StrictModes=no -o PermitRootLogin=yes -o PubkeyAuthentication=yes
	export QZOP_TEST_AF_WAIT="3 4 5"
	sh_yes || bad "a tunnel that was silent before: rc $?"
	must "a tunnel that was silent before: no reason to undo it" sh_table
	"$QZ" --anti-flood --revert >"$T/out" 2>&1 || bad "revert: rc $?"
	ping -q -i 0.2 10.78.0.2 >/dev/null 2>&1 &
	NR_PA=$!
	export QZOP_TEST_AF_WAIT="12 6 5"
	sh_yes_bg
	for p in 211 212 213; do sh_hold "x$p" "198.51.100.$p" 443 160 0 1; done
	for _ in $(seq 60); do
		! grep -q 'undoing it now\|kept, also' "$T/out" || break
		sleep 0.5
	done
	sleep 2
	must "three strangers over a limit at once: undone, they are named" eval 'grep -q "3 addresses of .* --cap 198.51.100" "$T/out" && sh_none'
	export QZOP_TEST_AF_WAIT="3 6 5"

	# (3) the closed loop says no: back to nothing, or to the rules before
	QZOP_TEST_FAIL_VERIFY=1 sh_yes && bad "failed verify: must not be reported as done"
	must "a failed verify: rolled back to nothing" eval 'grep -q "rolled back and verified" "$T/out" && sh_none'
	sh_yes --max-conn 400 --allow 198.51.100.60 --penalty 30 || bad "400: rc $?"
	first=$(grep -v '^#' "$SH_C")
	QZOP_TEST_FAIL_VERIFY=1 sh_yes --max-conn 200 && bad "failed verify 2: must not be reported as done"
	must "a failed verify of a change: the rules of before, in the kernel and at boot" eval '[ "$(grep -v "^#" "$SH_C")" == "$first" ] && nft list chain inet qzop_shield guard | grep -q "ct count over 400" && systemctl is-enabled --quiet qzop-shield.service && sh_idle'
	must "a penalty: over the burst once, then nothing for a while" eval '[ "$(sh_open 198.51.100.201 443 150 0 0.8 0)" -ge 95 ] && sleep 3 && [ "$(sh_open 198.51.100.201 443 1 0 0.8 0)" == 0 ] && nft list set inet qzop_shield penalty4 | grep -q "198.51.100.201 .*expires"'
	must "--allow: that address is never over a limit" [ "$(sh_open 198.51.100.60 443 450 0 6 0)" == 450 ]
	sh_yes || bad "sticky: rc $?"
	must "options stay as they were" eval 'grep -q "already in place" "$T/out" && grep -q "max=400 .*penalty=30 .*allow=198.51.100.60 " "$SH_C"'

	# (4) every other way out takes it along
	"$QZ" --rollback baseline --yes >"$T/out" 2>&1 || "$QZ" --rollback "$(sh_snaps | head -1)" --full --yes >"$T/out" 2>&1 || bad "full rollback: rc $?"
	must "a full rollback to before it: nothing is left" eval 'sh_none && sh_same'
	sh_yes --max-conn 300 --allow none --penalty off || bad "arm again: rc $?"
	"$HERE/../install.sh" --local "$HERE/.." --code-only --no-deps >"$T/out" 2>&1 || bad "install: rc $?"
	must "install.sh --code-only: it stays" sh_table
	"$HERE/../install.sh" --uninstall >"$T/out" 2>&1 || bad "uninstall: rc $?"
	must "install.sh --uninstall: nothing is left" sh_none
	sh_end
}

# One command that keeps the change or undoes it, and never leaves it open
nr_far() { ip netns exec qztpeer ssh -F none -q -p 2005 -b 10.97.0.3 -i "$T/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$@"; }
nr_operator() { # from outside, over the NIC, with an address of their own; NR_O = what they type
	export QZOP_TEST_NR_WAIT="6 2 5"
	nr_setup
	nr_loses
	: >"$L/et/reset"
	ip -n qztpeer addr add 10.97.0.3/24 dev qztrp
	NR_O="env PATH=$PATH NO_COLOR=1 QZOP_TEST_NICQ=qztring QZOP_TEST_NR_WAIT='$QZOP_TEST_NR_WAIT' $(readlink -f "$QZ") --role iran --nic-ring --dev qztring --yes"
	must "a way in from outside" nr_far root@10.97.0.1 true
}
t_nicauto() {
	local E=$L/et p t0 ms sig
	nr_operator
	# (1) kept
	nr_far root@10.97.0.1 "$NR_O" >"$T/out" 2>&1 || bad "auto, from an SSH session: rc $?"
	must "auto over SSH: kept, the timer is gone, set again at boot" eval '[ "$(rings)" == "2048 512" ] && inactive qzop-nicring-revert.timer && [ ! -e /run/qzop-nicring.state ] && [ -x "$NR_B" ] && [ -e "$NR_UB" ] && nr_same'
	must "... for what it has seen" grep -q 'no RX queue is dead, sshd answers, your SSH connection answers' "$T/out"
	must "... names the way back, and what it cannot know" eval 'grep -q "sudo qzop --nic-ring --revert" "$T/out" && grep -q "brand-new login" "$T/out"'
	"$QZ" --nic-ring --confirm >"$T/out" 2>&1 || bad "--confirm of a kept change: rc $?"
	must "--confirm afterwards: kept already" grep -q 'kept already' "$T/out"
	"$QZ" --nic-ring --revert >"$T/out" 2>&1 || bad "--revert: rc $?"
	must "--revert: the old rings, nothing left" eval '[ "$(rings)" == "1024 512" ] && nr_same && nr_idle && [ -z "$(nr_files)" ]'

	# (2) without SSH: somebody else has to come in from outside
	nr_undone "nobody from outside" "nothing proves that somebody outside still gets through"
	nr_visitors
	sleep 1
	nr_auto --auto-confirm || bad "auto, no SSH, visitors: rc $?"
	must "auto without SSH, others connect: kept" eval 'grep -qE "[0-9]+ new connection\(s\) from outside since the change" "$T/out" && [ "$(rings)" == "2048 512" ] && [ -e "$NR_R" ]'
	"$QZ" --nic-ring --revert >"$T/out" 2>&1 || bad "--revert: rc $?"

	# (3) it ends before it has decided
	for sig in TERM HUP; do
		: >"$T/out"
		"$QZ" --role iran --nic-ring --dev qztring --yes >"$T/out" 2>&1 &
		p=$!
		must "$sig: changed first" eval 'nr_says "are the tunnels back" 30 && [ "$(rings)" == "2048 512" ]'
		t0=$(date +%s%3N)
		kill -"$sig" "$p"
		must "$sig: the old rings come back by themselves" wait_rings "1024 512" 20
		ms=$(($(date +%s%3N) - t0))
		wait "$p" && bad "$sig: reported as done"
		must "$sig: ... within 12 s ($ms ms), nothing is left" eval '[ "$ms" -lt 12000 ] && nr_same && nr_idle'
	done
	: >"$T/out"
	"$QZ" --role iran --nic-ring --dev qztring --yes --revert-after 60 >"$T/out" 2>&1 &
	p=$!
	must "kill -9: changed first" eval 'nr_says "are the tunnels back" 30 && [ "$(rings)" == "2048 512" ]'
	kill -9 "$p"
	wait "$p" 2>/dev/null || true
	must "kill -9: nothing kept, the timer runs" eval '[ ! -e "$NR_R" ] && systemctl is-active --quiet qzop-nicring-revert.timer'
	must "kill -9: the timer brings the old rings back" wait_rings "1024 512" 75
	sleep 3
	must "... and the network" eval 'nr_same && [ ! -e /run/qzop-nicring.state ]'

	# (4) nobody runs it but a person
	QZOP_RUN_RESULT_FILE=$T/rr nr_auto && true
	must "part of an automatic run: refused" eval 'grep -q "never part of an automatic run" "$T/out" && [ "$(rings)" == "1024 512" ]'
	nr_nobody
	nr_end
}

# What only shows after the first look at link, rings and routes
t_nicdeny() {
	local E=$L/et p
	nr_operator
	nr_visitors
	sleep 1
	echo "kill $NR_PA" >"$E/on-g"
	nr_undone "a tunnel stays silent" "nothing comes in over backhaulqa.service"
	must "... that one, not the other" eval '! grep -q "nothing comes in over backhaulqb" "$T/out"'
	ping -q -i 0.2 10.78.0.2 >/dev/null 2>&1 &
	NR_PA=$!
	echo ': >"$d/dead"' >"$E/on-g"
	nr_undone "an RX queue that is there and takes nothing" "queue 1 receives nothing and loses"
	rm "$E/dead"
	echo 'kill -STOP "$(cat /run/qzop-test-sshd.pid)"' >"$E/on-g"
	nr_undone "sshd listens and says nothing" "sshd answered a new connection to port 2005 before"
	kill -CONT "$(cat /run/qzop-test-sshd.pid)"
	# others still connect, the operator's own packets are lost
	echo 'ip -n qztpeer addr del 10.97.0.3/24 dev qztrp' >"$E/on-g"
	nr_far root@10.97.0.1 "$NR_O 2>&1 | tee $T/out" >/dev/null &
	p=$!
	must "the operator's connection is dead: noticed" nr_says "SSH connection this was started from does not answer" 70
	must "... undone, though others still connect" eval 'nr_says "rolled back and verified" 20 && [ "$(rings)" == "1024 512" ] && nr_same && nr_idle'
	kill "$p" 2>/dev/null || true
	wait "$p" 2>/dev/null || true
	ip -n qztpeer addr add 10.97.0.3/24 dev qztrp
	# nothing goes over that connection: nobody can tell, so it is a no
	nr_far root@10.97.0.1 "$NR_O >$T/out 2>&1" && bad "an untested SSH connection: must not be reported as done"
	must "an SSH connection that cannot be tested: undone, and why" eval 'grep -q "nothing was sent over it" "$T/out" && [ "$(rings)" == "1024 512" ] && nr_same && nr_idle'
	echo "kill $NR_V2" >"$E/on-g"
	nr_undone "visitors came before the change, none after it" "nobody has opened a connection from outside since the change"
	nr_nobody
	nr_end
}

t_nicfail() {
	local E=$L/et snap
	nr_setup
	nr_visitors
	nr_loses
	# (1) what "ethtool -G" does not tell: it says 0 in all of these but the first
	: >"$E/reset"
	echo 1 >"$E/fail-g"
	nr_undone "the driver finds no memory" "has rings 32 32"
	echo 'echo "1024 512 4096 4096" >"$d/$i.ring"' >"$E/on-g"
	nr_undone "silent fallback to the default sizes" "has rings 1024 512, wanted 2048 512"
	echo 'echo 1 >"$d/qmax"; ' >"$E/on-g"
	nr_undone "one RX queue less" "runs 1 RX queue(s) now, 2 before"
	must "... which only a reboot brings back: said" grep -q 'come back with a reboot' "$T/out"
	rm "$E/qmax"
	echo 'echo "vmxnet3 0000:0b:00.0 $i: rx data ring will be disabled" >/dev/kmsg' >"$E/on-g"
	nr_undone "data ring given up (kernel log only)" "rx data ring will be disabled"
	echo 'ip link set dev "$i" down' >"$E/on-g"
	nr_undone "the driver closes the NIC" "has no link"
	echo 'ip netns exec qztpeer sh -c "echo 1 >/proc/sys/net/ipv4/icmp_echo_ignore_all"' >"$E/on-g"
	nr_undone "the gateway does not answer any more" "the gateway 10.97.0.2 answered before"
	ip netns exec qztpeer sh -c 'echo 0 >/proc/sys/net/ipv4/icmp_echo_ignore_all'
	echo 'kill "$(cat /run/qzop-test-sshd.pid)"; sleep 0.5' >"$E/on-g"
	nr_undone "sshd is gone from 2005" "sshd listened on"
	echo 'ip addr flush dev "$i"; ip rule del pref 7977' >"$E/on-g"
	sleep 1
	nr_auto || bad "addresses lost: rc $?"
	must "the reset lost every address, route and rule: put back, change stands" eval '[ "$(rings)" == "2048 512" ] && nr_same'

	# (2) the other ways back
	"$QZ" --nic-ring --revert >"$T/out" 2>&1 || bad "revert: rc $?"
	nr_go || bad "two steps: rc $?"
	"$QZ" --nic-ring --confirm >"$T/out" 2>&1 || bad "confirm without SSH: rc $?"
	must "--confirm without SSH: kept, and said what that does not prove" eval 'grep -q "does not prove" "$T/out" && [ -e "$NR_R" ]'
	snap=$(find /var/backups/qzop -mindepth 1 -maxdepth 1 -type d -name '2*' -printf '%f\n' | sort | tail -n1)
	"$QZ" --rollback "$snap" --yes >"$T/out" 2>&1 || bad "rollback: rc $?"
	must "--rollback: old rings, one reset, network whole, nothing left" eval '[ "$(rings)" == "1024 512" ] && nr_same && nr_idle && [ -z "$(nr_files)" ]'
	nr_go || bad "before the uninstall: rc $?"
	"$HERE/../install.sh" --uninstall >"$T/out" 2>&1 || bad "uninstall: rc $?"
	must "--uninstall undoes an unconfirmed change" eval '[ "$(rings)" == "1024 512" ] && nr_same && nr_idle'
	nr_go || bad "before the second uninstall: rc $?"
	"$QZ" --nic-ring --confirm >"$T/out" 2>&1 || bad "confirm: rc $?"
	"$HERE/../install.sh" --uninstall >"$T/out" 2>&1 || bad "uninstall: rc $?"
	must "--uninstall of a kept change: no rule, no unit, no NIC reset now" eval '[ "$(rings)" == "2048 512" ] && nr_idle && [ -z "$(nr_files)" ]'
	nr_nobody
	nr_end
}

# --- v2.0.0 -----------------------------------------------------------------
SJ=/run/qzop/status.json
jd() { python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); t = {x["unit"]: x for x in d["tunnels"]}; a = t.get("backhaulqa.service"); b = t.get("backhaulqb.service"); print(eval(sys.argv[2]))' "$1" "$2"; } # FILE EXPRESSION
valid() { python3 -I "$HERE/fixtures/check_schema.py" "$HERE/../docs/schema/qzop-$1-1.json" "$2"; }                                                                                                               # KIND FILE
jrun() { # NAME KIND cmd...: valid, under 5 s, under 64 KiB, nothing on stderr -> $T/j, JRC
	local n=$1 k=$2 t0 t1
	shift 2
	t0=$(ms) JRC=0
	"$@" >"$T/j" 2>"$T/jerr" || JRC=$?
	t1=$(($(ms) - t0))
	cp "$T/j" "$T/out"
	must "$n: rc $JRC, and it says the same" [ "$JRC/$(jd "$T/j" 'd["complete"]')" == "$( ((JRC)) && echo 3/False || echo 0/True)" ]
	must "$n: matches the published schema" valid "$k" "$T/j"
	must "$n: $t1 ms" [ "$t1" -lt 5000 ]
	must "$n: $(size "$T/j") bytes" [ "$(size "$T/j")" -lt 65536 ]
	must "$n: nothing on stderr" [ ! -s "$T/jerr" ]
}
since() { date -d "$(prop "$1" ActiveEnterTimestamp)" +%s; }

t_json() {
	local was i p
	tuned_pair
	printf '\n[security]\ntoken = "S3cretTunnelToken"\n' | tee -a "$D/backhaulqa.toml" >>"$D/backhaulqb.toml"
	"$QZ" --role iran --tune-dns --yes >"$T/out" 2>&1 || bad "tune-dns: rc $?"
	"$QZ" --tune-kernel --yes >"$T/out" 2>&1 || bad "tune-kernel: rc $?"
	"$QZ" --tune-tunnels --yes --no-mtu >"$T/out" 2>&1 || bad "tune-tunnels: rc $?"
	[[ -e /var/log/btmp ]] || install -m 0660 -o root -g utmp /dev/null /var/log/btmp
	python3 -I - <<'PY'
import struct, time
with open("/var/log/btmp", "ab") as f:
    for name in (b"MyPassw0rd", b"root"):
        f.write(struct.Struct("=hxxi32s4s32s256shhiii16s20x").pack(6, 1, b"ssh:notty", b"", name, b"x", 0, 0, 0, int(time.time()), 0, bytes([203, 0, 113, 77])))
PY
	was=$(both)

	# (1) live documents
	jrun "--status --json" status "$QZ" --role iran --status --json
	must "complete" [ "$JRC" == 0 ]
	must "two entries, by exact unit" [ "$(jd "$T/j" 'sorted(t)')" == "['backhaulqa.service', 'backhaulqb.service']" ]
	must "each with its own interface and mtu" [ "$(jd "$T/j" '[a["state"]["interfaces"], a["state"]["mtu"], a["config"]["mtu"], b["state"]["interfaces"], b["state"]["mtu"], b["config"]["mtu"]]')" == "[['backhaulqa'], 1320, 1320, ['backhaulqb'], 1420, 1420]" ]
	must "each with its own process" [ "$(jd "$T/j" '[a["state"]["main_pid"], b["state"]["main_pid"]]')" == "[$(prop backhaulqa MainPID), $(prop backhaulqb MainPID)]" ]
	i=$(jd "$T/j" 'a["state"]["active_since_unix"]')
	must "start time as systemd has it" [ "$((i - $(since backhaulqa)))" -ge -1 -a "$((i - $(since backhaulqa)))" -le 1 ]
	must "each with its own MSS clamp" [ "$(jd "$T/j" '[x["state"]["mss_clamp"]["active"] for x in (a, b)] + [a["state"]["mss_clamp"]["ipv4"] < b["state"]["mss_clamp"]["ipv4"]]')" == "[True, True, True]" ]
	must "start hook on both" [ "$(jd "$T/j" '[x["config"]["start_hook"] for x in (a, b)]')" == "[True, True]" ]
	must "their queues are in interfaces[]" [ "$(jd "$T/j" '{"backhaulqa", "backhaulqb"} <= {i["name"] for i in d["interfaces"] if i["role"] == "tunnel" and i["queues"]}')" == True ]
	must "DNS: managed, both latencies, stale cache on" [ "$(jd "$T/j" '[d["config"]["dns"]["managed_by_qzop"], d["state"]["dns"]["cache_answers"] and d["state"]["dns"]["cache_latency_ms"] is not None, d["state"]["dns"]["upstream_latency_ms"] is not None, d["config"]["dns"]["stale_cache_s"], d["boot_cumulative"]["dns"]["stale_answers"] is not None]')" == "[True, True, True, 3600, True]" ]
	must "kernel: no drift" [ "$(jd "$T/j" '[d["config"]["kernel"]["managed_by_qzop"], d["state"]["kernel"]["drifted_keys"]]')" == "[True, []]" ]
	jrun "--audit --json" audit "$QZ" --role iran --audit --json
	must "audit: the same tunnels" [ "$(jd "$T/j" 'sorted(t)')" == "['backhaulqa.service', 'backhaulqb.service']" ]
	must "audit: source of the failed logins" [ "$(jd "$T/j" '"203.0.113.77" in [s["address"] for s in d["audit"]["login_sources"]]')" == True ]
	must "audit: no token, no name of a failed login" hasnt 'S3cret\|MyPassw0rd' "$T/j"

	# (2) one tunnel restarts by itself: only its entry changes
	i=$(prop backhaulqb NRestarts)
	systemctl kill -s KILL backhaulqb.service
	sleep 1.5
	up backhaulqb 1420 || bad "tunnel B back"
	jrun "after B's crash" status "$QZ" --status --json
	must "restarts counted for B, not for A" [ "$(jd "$T/j" '[a["boot_cumulative"]["restarts"], b["boot_cumulative"]["restarts"]]')" == "[0, $((i + 1))]" ]
	must "a new PID for B" [ "$(jd "$T/j" 'b["state"]["main_pid"]')" == "$(prop backhaulqb MainPID)" ]

	# (3) a busy server: 10,000 connections, and three processes on each of the
	# two CPUs qzop may use that want all of it. v2.0.0's first build needed more
	# than the 4.5 s here, as on net01, NET01 and CLY927522.
	bash -c 'exec -a xray-linux-amd64 python3 -I "$0" 10000' "$HERE/fixtures/hold_sockets.py" >"$T/held" &
	local -a busy=("$!")
	was=$(both)
	for _ in $(seq 100); do [[ -s "$T/held" ]] || sleep 0.1; done
	must "busy: $(cat "$T/held")" grep -q '^ready 10000$' "$T/held"
	for i in 0 1 0 1 0 1; do
		taskset -c "$i" bash -c 'while :; do :; done' &
		busy+=("$!")
	done
	for i in status audit; do
		jrun "busy --$i" "$i" taskset -c 0,1 "$QZ" --role iran "--$i" --json
		must "busy --$i: complete ($(jd "$T/j" '[d["duration_ms"], d["errors"]]'))" [ "$JRC" == 0 ]
		must "busy --$i: both tunnels, and the connections of xray" [ "$(jd "$T/j" '[len(t), d["state"]["xray"]["established"]]')" == "[2, 10000]" ]
	done
	kill "${busy[@]}" 2>/dev/null || true
	wait "${busy[@]}" 2>/dev/null || true
	must "busy: neither tunnel restarted" untouched "$was"

	# (4) half a CPU; a dnsmasq that does not answer
	# (--collect: a partial document is exit code 3, and systemd would keep the
	# transient unit as "failed", with qzop in its description)
	jrun "on half a CPU" status systemd-run --quiet --collect --wait --pipe -p CPUQuota=50% "$QZ" --status --json
	printf '     missing on half a CPU: %s\n' "$(jd "$T/j" '[e["section"] for e in d["errors"]]')"
	p=$(prop dnsmasq MainPID)
	kill -STOP "$p"
	jrun "dnsmasq hangs" status "$QZ" --status --json
	kill -CONT "$p"
	must "dnsmasq hangs: said so, and the tunnels are there all the same" [ "$(jd "$T/j" '[d["state"]["dns"]["cache_answers"], d["state"]["dns"]["upstream_answers"], len(t)]')" == "[False, True, 2]" ]

	# (5) the guardian's file
	was=$(both)
	"$QZ" --role iran --guardian --yes >"$T/out" 2>&1 || bad "guardian: rc $?"
	systemctl start qzop-guardian.service || bad "tick"
	must "guardian: file written" [ -s "$SJ" ]
	must "guardian: matches the published schema" valid status "$SJ"
	must "guardian: complete, source and period" [ "$(jd "$SJ" '[d["complete"], d["source"], d["refresh_interval_s"]]')" == "[True, 'guardian', 180]" ]
	must "guardian: 0640 root:adm" [ "$(stat -c '%a %U:%G' "$SJ")" == "640 root:adm" ]
	must "guardian: this boot" [ "$(jd "$SJ" 'd["host"]["boot_id"]')" == "$(cat /proc/sys/kernel/random/boot_id)" ]
	must "guardian: this tick's results" [ "$(jd "$SJ" 'sorted(c["name"] for c in d["state"]["guardian"]["checks"])')" == "['disk', 'dns', 'kernel', 'tunnels']" ]
	must "guardian: tunnels, queues, stale counter" [ "$(jd "$SJ" '[len(t), a["class"] == b["class"], len(d["interfaces"][0]["queues"]) > 0, d["boot_cumulative"]["dns"]["stale_answers"] is not None]')" == "[2, True, True, True]" ]
	must "guardian: no token, no name of a failed login" hasnt 'S3cret\|MyPassw0rd' "$SJ"
	i=$(jd "$SJ" 'd["boot_cumulative"]["dns"]["stale_answers_at_unix"]')
	: >"$T/torn"
	(while :; do python3 -I -c 'import json; json.load(open("/run/qzop/status.json"))' 2>>"$T/torn" || true; done) &
	p=$!
	for _ in 1 2; do systemctl start qzop-guardian.service || bad "tick"; done
	kill "$p" 2>/dev/null || true
	wait "$p" 2>/dev/null || true
	must "guardian: a reader never sees half a file" [ ! -s "$T/torn" ]
	must "guardian: the stale counter is not asked for every tick" [ "$(jd "$SJ" 'd["boot_cumulative"]["dns"]["stale_answers_at_unix"]')" == "$i" ]
	i=$(jd "$SJ" 'd["generated_at_unix"]')
	"$QZ" --guardian-tick --dry-run >"$T/out" 2>&1 || true
	must "guardian: a dry run leaves the file alone" [ "$(jd "$SJ" 'd["generated_at_unix"]')" == "$i" ]
	must "neither tunnel restarted by any of it" untouched "$was"
	must "no collector left behind" bash -c '! pgrep -f "^[^ ]*bash [^ ]*qzop .*--json" >/dev/null'

	# (6) a minimal image: no rsyslog, no btmp (CLY927522)
	DEBIAN_FRONTEND=noninteractive apt-get -y -qq purge rsyslog >/dev/null 2>&1 || true
	rm -f /var/log/btmp /var/log/syslog /var/log/kern.log
	"$QZ" --tune-disk --yes --no-swap --no-apt-clean >"$T/out" 2>&1 || bad "tune-disk: rc $?"
	"$QZ" --tune-disk --verify >"$T/out" 2>&1 || bad "disk verify: rc $?"
	must "log caps: SKIP with its reason" grep -qE 'system log caps .*SKIP.*rsyslog is not installed' "$T/out"
	jrun "minimal image" status "$QZ" --status --json
	must "log caps: the same reason in the JSON" [ "$(jd "$T/j" '[d["config"]["log_caps"]["managed"], d["config"]["log_caps"]["reason_code"], "rsyslog is not installed" in d["config"]["log_caps"]["reason"], d["state"]["disk"]["btmp_bytes"], d["state"]["ssh"]["failed_logins_per_hour"]]')" == "[False, 'no_log_files', True, None, None]" ]

	"$QZ" --guardian --remove --yes >"$T/out" 2>&1 || bad "guardian --remove: rc $?"
	must "without a guardian no file is left to grow old" [ ! -e "$SJ" ]
	i=$(systemctl --failed --no-legend --plain | grep qzop || true)
	must "no failed qzop unit${i:+: $i}" [ -z "$i" ]
}

# ---------------------------------------------------------------------------
near() { [[ "$1" =~ ^[0-9]+$ ]] && (($1 - $2 >= $3 && $1 - $2 <= $4)); } # GOT WANT MIN MAX: want+min..want+max
tick() { systemctl start qzop-guardian.service || bad "tick"; }
tun_again() { # UNIT: its process deletes its TUN (same name) and creates it again
	local was now _
	was=$(cat "/sys/class/net/$1/ifindex")
	systemctl kill -s USR1 "$1.service"
	for _ in $(seq 40); do
		now=$(cat "/sys/class/net/$1/ifindex" 2>/dev/null || true)
		[[ -z "$now" || "$now" == "$was" ]] || break
		sleep 0.1
	done
	[[ -n "$now" && "$now" != "$was" ]] && up "$1" 1420
}
asked() { grep -c 'UNIT=' "$T/asked" 2>/dev/null || true; } # how often qzop asked the journal about units
t_monitor() {
	local was i n p a0 h t0 k
	local exits='[t[u]["state"]["last_exit"][k] for k in ("reason", "code", "signal")]'
	tuned_pair
	printf '[Unit]\nDescription=qzop test rtun\n[Service]\nExecStart=/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n' >"$U/rtunqa.service"
	systemctl daemon-reload
	systemctl enable --quiet --now rtunqa.service
	was="$(both) $(one rtunqa) $(sha256sum "$U/rtunqa.service")"
	# counts qzop's questions to the journal
	printf '#!/bin/sh\nprintf "%%s\\n" "$*" >>%s/asked\nexec %s "$@"\n' "$T" "$(command -v journalctl)" >"$L/journalctl"
	chmod +x "$L/journalctl"
	: >"$T/asked"
	"$QZ" --role kharej --guardian --yes >"$T/out" 2>&1 || bad "guardian: rc $?"
	mkdir -p "$U/qzop-guardian.service.d"
	printf '[Service]\nEnvironment=PATH=%s:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n' "$L" >"$U/qzop-guardian.service.d/zz-test.conf"
	# this machine may have booted less than OnBootSec= ago
	mkdir -p "$U/qzop-guardian.timer.d"
	printf '[Timer]\nOnBootSec=\nOnUnitInactiveSec=3min\n' >"$U/qzop-guardian.timer.d/zz-test.conf"
	systemctl daemon-reload
	tick
	t0=$EPOCHSECONDS

	# (1) what the monitoring needs, all of it
	must "contract" [ "$(python3 -I "$HERE/fixtures/monitor_contract.py" "$SJ")" == ok ]
	must "matches the published schema" valid status "$SJ"
	must "0640 root:adm, $(size "$SJ") bytes" [ "$(stat -c '%a %U:%G' "$SJ")" == "640 root:adm" -a "$(size "$SJ")" -lt 65536 ]
	must "/run/qzop: readers get through" [ "$(stat -c '%a %U' /run/qzop)" == "755 root" ]
	must "group adm can read it" bash -c "setpriv --reuid=65534 --regid=adm --clear-groups cat $SJ >/dev/null"
	must "others cannot" bash -c "! setpriv --reuid=65534 --regid=65534 --clear-groups cat $SJ >/dev/null 2>&1"
	must "tunnels: the two units, not rtun" [ "$(jd "$SJ" 'sorted(t)')" == "['backhaulqa.service', 'backhaulqb.service']" ]
	must "never an exit: nothing claimed" [ "$(jd "$SJ" '[t[u]["state"]["last_restart_unix"] for u in sorted(t)] + [any(v is not None for v in t[u]["state"]["last_exit"].values()) for u in sorted(t)]')" == "[None, None, False, False]" ]
	n=$(jd "$SJ" 'd["state"]["guardian"]["next_tick_unix"]')
	i=$(systemctl list-timers qzop-guardian.timer --no-pager --output=json | python3 -I -c 'import json, sys; print(json.load(sys.stdin)[0]["next"] // 1000000)')
	must "next tick $n, systemd says $i" near "$i" "$n" -2 37
	must "next tick: one interval from now" near "$n" "$((t0 + 180))" -3 1
	n=$(jd "$SJ" 'd["state"]["guardian"]["last_tick_duration_ms"]')
	i=$((($(prop qzop-guardian.service ExecMainExitTimestampMonotonic) - $(prop qzop-guardian.service ExecMainStartTimestampMonotonic)) / 1000))
	must "the tick took $n ms, systemd says $i ms" near "$i" "$n" 0 1500
	for i in iran/relay kharej/foreign; do
		"$QZ" --role "${i%/*}" --status --json >"$T/j" 2>/dev/null || bad "live --role ${i%/*}"
		must "role ${i%/*}: ${i#*/}" [ "$(jd "$T/j" 'd["host"]["role_class"]')" == "${i#*/}" ]
	done
	h=$(jd "$SJ" 'd["config_hash"]')
	must "config_hash: a live document has the same ($h)" [ "$(jd "$T/j" 'd["config_hash"]')" == "$h" ]
	must "live: the guardian's tick and the next one" [ "$(jd "$T/j" '[d["state"]["guardian"][k] for k in ("last_tick_duration_ms", "next_tick_unix")]')" == "$(jd "$SJ" '[d["state"]["guardian"][k] for k in ("last_tick_duration_ms", "next_tick_unix")]')" ]
	must "packets: counted per tunnel" bash -c "ping -c 30 -i 0.01 -q -I backhaulqa 10.78.0.2 >/dev/null"
	p=$(jd "$SJ" '[t[u]["boot_cumulative"]["rx_packets"] for u in sorted(t)]')
	: >"$T/asked"
	tick
	must "a tick in which nothing started does not ask the journal" [ "$(asked)" == 0 ]
	must "packets: 30 more in A, not in B ($p -> $(jd "$SJ" '[t[u]["boot_cumulative"]["rx_packets"] for u in sorted(t)]'))" [ "$(jd "$SJ" "[t[u]['boot_cumulative']['rx_packets'] - ${p}[i] for i, u in enumerate(sorted(t))]")" == "[30, 0]" ]

	# (2) B is killed: its entry says so, A's does not change
	a0=$(jd "$SJ" '[a["state"]["last_exit"], a["state"]["last_restart_unix"], a["state"]["active_since_unix"], a["boot_cumulative"]["restarts"]]')
	systemctl kill -s KILL backhaulqb.service
	k=$EPOCHSECONDS
	sleep 1.5
	up backhaulqb 1420 || bad "tunnel B back"
	: >"$T/asked"
	"$QZ" --status --json >"$T/j" 2>/dev/null || bad "live"
	must "live: B was killed" [ "$(jd "$T/j" "${exits//u\]/\"backhaulqb.service\"]}")" == "['signal', None, 'SIGKILL']" ]
	tick
	must "B was killed" [ "$(jd "$SJ" "${exits//u\]/\"backhaulqb.service\"]}")" == "['signal', None, 'SIGKILL']" ]
	must "... when" near "$(jd "$SJ" 'b["state"]["last_exit"]["at_unix"]')" "$k" -2 2
	must "... and started again" near "$(jd "$SJ" 'b["state"]["last_restart_unix"]')" "$(since backhaulqb)" -1 1
	must "A: not a word of it" [ "$(jd "$SJ" '[a["state"]["last_exit"], a["state"]["last_restart_unix"], a["state"]["active_since_unix"], a["boot_cumulative"]["restarts"]]')" == "$a0" ]
	must "one question to the journal, about B only" [ "$(asked)/$(grep -c 'UNIT=backhaulqa' "$T/asked" || true)" == 1/0 ]
	# exit code 3, then restarted by hand
	systemctl kill -s USR2 backhaulqb.service
	sleep 1.5
	up backhaulqb 1420 || bad "tunnel B back"
	tick
	must "B gave up with code 3" [ "$(jd "$SJ" "${exits//u\]/\"backhaulqb.service\"]}")" == "['exit-code', 3, None]" ]
	systemctl restart backhaulqb.service
	k=$EPOCHSECONDS
	up backhaulqb 1420 || bad "tunnel B back"
	tick
	must "B restarted by hand: clean" [ "$(jd "$SJ" "${exits//u\]/\"backhaulqb.service\"]}")" == "['clean', None, None]" ]
	must "... when" near "$(jd "$SJ" 'b["state"]["last_restart_unix"]')" "$k" -2 1
	: >"$T/asked"
	tick
	must "nothing started since: the journal is not asked" [ "$(asked)" == 0 ]
	must "... and the answer is still there" [ "$(jd "$SJ" 'b["state"]["last_exit"]["reason"]')" == clean ]

	# (3) a finding: which one, and since when
	systemctl stop backhaulqb.service
	tick
	i='[f["since_unix"] for f in d["findings"] if f["id"] == "backhaul_not_running:backhaulqb.service"]'
	n=$(jd "$SJ" "$i")
	must "finding: B is not running, since $n" near "${n//[\[\]]/}" "$EPOCHSECONDS" -20 0
	must "finding: not about A" [ "$(jd "$SJ" '[f["id"] for f in d["findings"] if f["code"] == "backhaul_not_running"]')" == "['backhaul_not_running:backhaulqb.service']" ]
	must "B is down: clean, exit code 0" [ "$(jd "$SJ" "${exits//u\]/\"backhaulqb.service\"]}")" == "['clean', 0, None]" ]
	sleep 1.1
	tick
	must "finding: since is the first tick that saw it" [ "$(jd "$SJ" "$i")" == "$n" ]
	"$QZ" --status --json >"$T/j" 2>/dev/null || bad "live"
	must "finding: the same in a live document" [ "$(jd "$T/j" "$i")" == "$n" ]
	systemctl start backhaulqb.service
	up backhaulqb 1420 || bad "tunnel B back"
	tick
	must "finding: gone with its reason" [ "$(jd "$SJ" "$i")" == "[]" ]

	# (4) B's process creates its TUN again, three times, and keeps running
	local seen='[[x["state"]["interface_recreated"][k] for k in ("last_hour", "last_24h")] for x in (a, b)]'
	local found='[(f["id"], f["severity"], f["points"]) for f in d["findings"] if f["code"] == "backhaul_interface_recreated"]'
	local rec=/var/lib/qzop/guardian/tunnel-ifaces.tsv
	tick
	must "recreated: neither, so far" [ "$(jd "$SJ" "$seen, $found")" == "([[0, 0], [0, 0]], [])" ]
	a0=$(both)
	for i in 1 2 3; do
		tun_again backhaulqb || bad "tunnel B's interface did not change"
		[[ "$i" == 3 ]] || tick
	done
	k=$(sha256sum "$rec")
	"$QZ" --status --json >"$T/j" 2>/dev/null || bad "live"
	must "recreated: a live document sees the third before the guardian" [ "$(jd "$T/j" "$seen, $found")" == "([[0, 0], [3, 3]], [('backhaul_interface_recreated:backhaulqb.service', 'WARN', 4)])" ]
	must "... and is valid" valid status "$T/j"
	"$QZ" --guardian-tick --dry-run >"$T/out" 2>&1 || true
	must "recreated: neither it nor a dry run writes the guardian's record" [ "$(sha256sum "$rec")" == "$k" ]
	tick
	must "recreated: B three times, WARN, 4 points; not A" [ "$(jd "$SJ" "$seen, $found")" == "([[0, 0], [3, 3]], [('backhaul_interface_recreated:backhaulqb.service', 'WARN', 4)])" ]
	must "... when" near "$(jd "$SJ" 'b["state"]["interface_recreated"]["last_unix"]')" "$EPOCHSECONDS" -20 0
	must "... contract and schema" [ "$(python3 -I "$HERE/fixtures/monitor_contract.py" "$SJ")$(valid status "$SJ" && echo ok)" == okok ]
	must "... not a full score: $(jd "$SJ" 'd["health"]["score"]')" [ "$(jd "$SJ" 'd["health"]["score"] <= 96')" == True ]
	must "... and systemd knows nothing of it: same PIDs, no restart" [ "$(both)" == "$a0" ]
	"$QZ" --audit --quick --window 1 --no-color >"$T/out" 2>&1 || bad "audit"
	must "recreated: in the report" grep -qE 'Backhaul backhaulqb.service recreated its interface backhaulqb 3 times in the last hour, without a restart' "$T/out"
	must "... not for A" hasnt 'backhaulqa.service recreated' "$T/out"
	"$QZ" --status --no-color >"$T/out" 2>&1 || bad "status"
	must "recreated: on the dashboard" grep -q 'interface recreated 3 times in the last hour' "$T/out"
	systemctl restart backhaulqb.service
	up backhaulqb 1420 || bad "tunnel B back"
	tick
	tick
	must "recreated: a restart of the service is none, its history begins again" [ "$(jd "$SJ" "$seen, $found")" == "([[0, 0], [0, 0]], [])" ]

	# (5) a unit that is switched off, its config removed
	i='[(f["id"], f["severity"]) for f in d["findings"] if f["code"] == "backhaul_config_missing"]'
	n=$(jd "$SJ" 'd["health"]["critical"]')
	toml backhaulqoff backhaulqoff 10.80.0.1/30 10.80.0.2 1420 no
	rm -f -- "$D/backhaulqoff.toml"
	systemctl daemon-reload
	tick
	must "config missing, switched off: no finding" [ "$(jd "$SJ" "$i")" == "[]" ]
	must "... it is listed: disabled, no config" [ "$(jd "$SJ" '[t["backhaulqoff.service"]["class"], t["backhaulqoff.service"]["config"]["config_found"], d["health"]["critical"]]')" == "['disabled', False, $n]" ]
	systemctl enable --quiet backhaulqoff.service
	tick
	must "config missing, enabled: CRIT" [ "$(jd "$SJ" "$i")" == "[('backhaul_config_missing:backhaulqoff.service', 'CRIT')]" ]
	drop_unit backhaulqoff
	systemctl daemon-reload
	tick
	must "... gone with the unit" [ "$(jd "$SJ" "$i")" == "[]" ]
	# ... and one that names B's file (a relay with three old units next to the live one)
	i='[(f["id"], f["severity"], "backhaulqb.service" in f["title"], "backhaulqoff.service" in f["title"], "backhaulqa.service" in f["title"]) for f in d["findings"] if f["code"] == "backhaul_config_shared"]'
	a0=$(both)
	toml backhaulqoff backhaulqoff 10.80.0.1/30 10.80.0.2 1420 no
	sed -i "s|$D/backhaulqoff.toml|$D/backhaulqb.toml|" "$U/backhaulqoff.service"
	systemctl daemon-reload
	tick
	must "config shared with a unit that is switched off: no finding" [ "$(jd "$SJ" "$i")" == "[]" ]
	must "... it is listed: disabled, B's config" [ "$(jd "$SJ" '[t["backhaulqoff.service"]["class"], t["backhaulqoff.service"]["config"]["config_file"] == b["config"]["config_file"]]')" == "['disabled', True]" ]
	systemctl enable --quiet backhaulqoff.service
	tick
	must "config shared, both would start at the next boot: WARN, B and it, not A" [ "$(jd "$SJ" "$i")" == "[('backhaul_config_shared:$D/backhaulqb.toml', 'WARN', True, True, False)]" ]
	drop_unit backhaulqoff
	rm -f -- "$D/backhaulqoff.toml"
	systemctl daemon-reload
	tick
	must "... gone with the unit" [ "$(jd "$SJ" "$i")" == "[]" ]
	must "neither tunnel restarted by any of it" [ "$(both)" == "$a0" ]

	# (6) config_hash: settings only
	must "config_hash: restarts and ticks do not change it" [ "$(jd "$SJ" 'd["config_hash"]')" == "$h" ]
	sed -i 's/^mtu = 1420$/mtu = 1410/' "$D/backhaulqb.toml"
	tick
	must "config_hash: another mtu in B's file does" [ "$(jd "$SJ" 'd["config_hash"]')" != "$h" ]
	sed -i 's/^mtu = 1410$/mtu = 1420/' "$D/backhaulqb.toml"

	# (7) a reader of group adm while ticks come and go, and a tick that is killed
	: >"$T/torn"
	(while :; do setpriv --reuid=65534 --regid=adm --clear-groups cat "$SJ" 2>>"$T/torn" | python3 -I -c 'import json, sys; json.load(sys.stdin)' 2>>"$T/torn" || true; done) &
	p=$!
	for _ in 1 2; do tick; done
	touch /run/qzop/.qzop-status.kIlled
	tick
	kill "$p" 2>/dev/null || true
	wait "$p" 2>/dev/null || true
	must "readers: always a whole document they may read" [ ! -s "$T/torn" ]
	must "readers: what a killed tick left behind is removed" [ -z "$(find /run/qzop -name '.qzop-status*')" ]
	must "config_hash: back with the setting" [ "$(jd "$SJ" 'd["config_hash"]')" == "$h" ]
	must "no token of a tunnel, no journal text in the state files" [ "$(find /var/lib/qzop/guardian -name '*.tsv' -size +16k)" == "" ]
	must "A and rtun: never touched" [ "$(one backhaulqa) $(one rtunqa) $(sha256sum "$U/rtunqa.service")" == "${was%% *} ${was#* * }" ]
	rm -rf -- "$U/qzop-guardian.service.d" "$U/qzop-guardian.timer.d"
	systemctl daemon-reload
	"$QZ" --guardian --remove --yes >"$T/out" 2>&1 || bad "guardian --remove: rc $?"
}

# ---------------------------------------------------------------------------
# v2.1.0: --converge, through the installer and the updater
REPO=$(cd -- "$HERE/.." && pwd)
BIN=/usr/local/bin/qzop
rgit() { git -c safe.directory='*' -C "$REPO" "$@"; }
qz_files() { # everything qzop wrote for the host, one path per line
	find /etc /var/lib/qzop/converge.env -name '*qzop*' -type f ! -path '/etc/qzop-test/*' ! -path '*/qzop-test.conf' ! -path '*/.git/*' 2>/dev/null
	echo /etc/resolv.conf
	echo /etc/hosts
}
host_fp() { # fingerprint of all a converge could touch: any write, reload or restart shows
	qz_files | sort -u | xargs stat -c '%n %i %Y %s'
	echo "snapshots $(snaps)"
	echo "tunnels $(both) rtun $(one rtunqa) dnsmasq $(one dnsmasq) x-ui $(one x-ui)"
	echo "timer $(prop qzop-guardian.timer ActiveEnterTimestampMonotonic)"
	nft -a list ruleset 2>/dev/null | sed 's/packets [0-9]* bytes [0-9]*/packets/'
	tc qdisc show
}
content_fp() { qz_files | grep -v converge.env | sort -u | xargs sha256sum; }
xui_set() { python3 -c 'import sqlite3; print(sqlite3.connect("file:/etc/x-ui/x-ui.db?mode=ro", uri=True, timeout=20).execute("select key, value from settings order by key").fetchall())'; }
ssh_2005() { ss -Hltnp 'sport = :2005' | grep -q sshd; }
# a name nothing but /etc/hosts knows: the runner's own resolves through its
# cloud's DNS on some days, and the hosts step came and went with that
own_hostname() {
	cp -- /etc/hosts "$T/hosts"
	OLDHOST=$(uname -n)
	hostname qzoptest-converge
	# not nss-myhostname either; systemd-resolved still answers for it, until
	# the dns step takes its place: the case of most new servers
	! getent ahosts qzoptest-converge >/dev/null || sed -i.qzt 's/^\(hosts:.*\)\bmyhostname\b/\1/' /etc/nsswitch.conf
}
converge_host() { # two auto_tuning tunnels, an rtun backup tunnel, x-ui, sshd on 2005
	own_hostname
	tuned_pair
	printf '[Unit]\nDescription=qzop test rtun\n[Service]\nExecStart=/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n' >"$U/rtunqa.service"
	systemctl daemon-reload
	systemctl enable --quiet --now rtunqa.service
	echo 1 >/proc/sys/net/ipv4/ip_forward
	fake_xui
	python3 - <<'PY'
import json, sqlite3
c = sqlite3.connect("/etc/x-ui/x-ui.db", timeout=20)
t = {"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "AsIs"}}]}
c.execute("INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?)", (json.dumps(t),))
c.commit()
PY
	mkdir -p /run/sshd
	ssh-keygen -A >/dev/null
	/usr/sbin/sshd -o Port=2005 -o PidFile=/run/qzop-test-sshd.pid
	sleep 0.5
	must "sshd listens on 2005" ssh_2005
}
verified() { # every module's own live verify
	local f
	for f in --tune-kernel --tune-dns --tune-tunnels --tune-disk --guardian; do
		"$BIN" "$f" --verify >"$T/out" 2>&1 || {
			echo "$f --verify failed" >&2
			return 1
		}
	done
}
strict_noop() { # NAME cmd...: rc 0 and nothing at all was touched
	local n=$1 fp rc=0
	shift
	fp=$(host_fp)
	"$@" >"$T/out" 2>&1 || rc=$?
	host_fp >"$T/fp1"
	if [[ "$rc" != 0 || "$(cat "$T/fp1")" != "$fp" ]]; then
		diff <(printf '%s\n' "$fp") "$T/fp1" >&2 || true
		bad "$n: rc $rc"
	fi
	must "$n: no file, snapshot, reload, restart, nft or qdisc change" grep -q 'nothing to do, nothing was written' "$T/out"
}

t_converge() {
	local was opt xui rc n f
	purge_dnsmasq
	converge_host
	was="$(both) $(one rtunqa) $(one x-ui)" opt=$(optins | cut -d/ -f2-) xui=$(xui_set)
	# shellcheck disable=SC2317,SC2329  # called through must
	same() { [[ "$(both) $(one rtunqa) $(one x-ui)" == "$was" && "$(xui_set)" == "$xui" && "$(optins | cut -d/ -f2-)" == "$opt" ]] && ssh_2005; }

	# (1) a new server: one command
	"$REPO/install.sh" --local "$REPO" >"$T/out" 2>&1 || bad "fresh install: rc $?"
	must "install: the host is set up" grep -q 'this host is set up' "$T/out"
	must "install: the hostname resolves" grep -q '^127.0.1.1 qzoptest-converge ' /etc/hosts
	must "install: one snapshot" [ "$(snaps)" -eq 1 ]
	must "install: DNS cache answers, resolv.conf uses it" dns_on
	must "install: guardian timer runs" systemctl is-active --quiet qzop-guardian.timer
	must "install: both tunnels clamped" clamped
	for f in backhaulqa backhaulqb; do
		must "install: $f has the start hook" bash -c '[[ "$(systemctl show -p ExecStartPost --value '"$f"')" == *qzop-reassert* ]]'
		must "install: $f may open 1048576 files, now and after a restart" \
			bash -c '[[ "$(systemctl show -p LimitNOFILE --value '"$f"')" == 1048576 ]] && grep -q "^Max open files *1048576" "/proc/$(systemctl show -p MainPID --value '"$f"')/limits"'
	done
	must "install: tunnels, rtun and x-ui not restarted, x-ui.db settings, opt-ins and sshd as before" same
	must "install: every module's live verify passes" verified
	must "no opt-in file" bash -c '[ ! -e /etc/systemd/system/qzop-dnsmasq-boot.service ] && [ ! -e /etc/qzop/qzop-shield.nft ] && ! compgen -G "/etc/qzop/99-qzop-rpstun*" >/dev/null && ! grep -rqs ReadOnlyPaths /etc/systemd/system/backhaul*.d'

	# (2) again: nothing, in every way it can be started
	strict_noop "second run" "$BIN" --converge --yes
	strict_noop "installer again" "$REPO/install.sh" --local "$REPO" --no-deps
	rgit archive --format=tar.gz --prefix=qzop-x/ -o "$T/new.tar.gz" HEAD
	"$BIN" --update --from "$T/new.tar.gz" --force --code-only >"$T/out" 2>&1 || bad "update --code-only: rc $?"
	must "--code-only: does not converge" hasnt 'comparing this host' "$T/out"
	must "--version names the full commit" bash -c '[[ "$('"$BIN"' --version)" == *"(commit '"$(rgit rev-parse HEAD)"', ref "* ]]'
	"$BIN" --converge --yes >"$T/out" 2>&1 || bad "record for the new commit: rc $?"
	strict_noop "update to the commit that is installed" "$BIN" --update --from "$T/new.tar.gz"
	"$BIN" --status --json >"$T/j" 2>"$T/err" || bad "status --json: rc $?"
	must "JSON: commit and converge result" [ "$(jd "$T/j" '[d["schema_version"], d["qzop_commit"], d["converge"]["result"], d["converge"]["current"], d["converge"]["failed_steps"]]')" == "['1.6', '$(rgit rev-parse HEAD)', 'ok', True, []]" ]

	# (3) other evidence than at the first run: what is saved stays
	n=$(saved net.core.rmem_max)
	ping -q -c 20 -i 0.05 -s 60000 127.0.0.1 >/dev/null 2>&1 || true
	strict_noop "after other traffic" "$BIN" --converge --yes
	must "saved values kept" [ "$(saved net.core.rmem_max)" == "$n" ]

	# (4) one file of each step missing, and every step fails: all as it was.
	# The timer goes on, but checks nothing: it would repair the drift first
	mkdir -p /etc/qzop
	printf 'QZOP_GUARD_CHECKS=,\n' >>/etc/qzop/qzop.conf
	for n in $(seq 60); do
		[[ "$(prop qzop-guardian.service ActiveState)" != inactive ]] || break
		sleep 1
	done
	drift_all() {
		rm -f -- /etc/security/limits.d/99-qzop-nofile.conf "$U/backhaulqa.service.d/99-qzop.conf" /etc/logrotate.d/qzop
		sed -i '/^cache-size=/d' "$CONF"
		systemctl disable --quiet --now qzop-logrotate.timer
		rm -f -- "$U/qzop-logrotate.timer"
		systemctl daemon-reload
	}
	drift_all
	f=$(content_fp)
	rc=0
	QZOP_TEST_FAIL_STEP="kernel dns tunnels disk guardian" "$BIN" --converge --yes >"$T/out" 2>&1 || rc=$?
	must "every step fails: rc 4" [ "$rc" -eq 4 ]
	content_fp >"$T/fp1"
	diff <(printf '%s\n' "$f") "$T/fp1" >&2 || bad "every step fails: files differ"
	ok "every step fails: every file as before"
	must "every step fails: DNS works, both tunnels clamped" bash -c 'getent hosts localhost >/dev/null && systemctl is-active --quiet dnsmasq'
	must "every step fails: clamp in place" clamped
	must "every step fails: nothing restarted, x-ui.db, opt-ins, sshd as before" same
	# one step at a time: the others stay
	for n in kernel dns tunnels disk guardian; do
		rc=0
		QZOP_TEST_FAIL_STEP=$n "$BIN" --converge --yes >"$T/out" 2>&1 || rc=$?
		must "only $n fails: rc 4" [ "$rc" -eq 4 ]
		"$BIN" --converge --dry-run >"$T/out" 2>&1 || bad "dry run after $n: rc $?"
		must "only $n fails: only $n is left to do" [ "$(sed -n 's/^  \[\([a-z]*\)\]$/\1/p' "$T/out" | xargs)" == "$n" ]
		"$BIN" --converge --yes >"$T/out" 2>&1 || bad "repair after $n: rc $?"
		must "after $n: repaired and verified" verified
		must "after $n: nothing restarted, x-ui.db, opt-ins, sshd as before" same
		[[ "$n" == guardian ]] || drift_all
	done
	strict_noop "after the repairs" "$BIN" --converge --yes

	# (5) opt-out, preview
	printf 'QZOP_CONVERGE_SKIP=dns,disk\n' >>/etc/qzop/qzop.conf
	drift_all
	f=$(host_fp)
	"$BIN" --converge --dry-run >"$T/out" 2>&1 || bad "dry run: rc $?"
	host_fp >"$T/fp1"
	must "dry run: changes nothing" diff <(printf '%s\n' "$f") "$T/fp1"
	"$BIN" --converge --yes >"$T/out" 2>&1 || bad "with opt-outs: rc $?"
	must "opted-out steps left alone" bash -c '! grep -q ^cache-size= '"$CONF"' && [[ ! -e /etc/logrotate.d/qzop ]]'
	must "the others converged" [ -e /etc/security/limits.d/99-qzop-nofile.conf ]
	must "still nothing restarted" same

	"$REPO/install.sh" --uninstall --purge >"$T/out" 2>&1 || bad "purge: rc $?"
	must "purge: nothing of it left" bash -c '! ls /etc/sysctl.d/*qzop* /etc/dnsmasq.d/*qzop* /etc/systemd/system/*qzop*.timer '"$U"'/backhaulq?.service.d/99-qzop.conf >/dev/null 2>&1'
	kill "$(cat /run/qzop-test-sshd.pid)" 2>/dev/null || true
}

# A host set up by an older release, brought here the way users do it
t_upgrade() {
	local tag was xui keep up_ rc
	converge_host
	rgit archive --format=tar.gz --prefix=qzop-x/ -o "$T/new.tar.gz" HEAD
	for tag in v1.0.4 v2.0.0; do
		mkdir -p "$T/$tag"
		rgit archive "$tag" | tar -x -C "$T/$tag"
		"$T/$tag/install.sh" --local "$T/$tag" --no-deps >"$T/out" 2>&1 || bad "$tag: install rc $?"
		"$BIN" --apply --yes --skip backhaul,guardian >"$T/out" 2>&1 || bad "$tag: apply rc $?"
		if [[ "$tag" == v1.0.4 ]]; then
			# net02: the tunnels' step was never run, no guardian either
			nft delete table inet qzop_mss 2>/dev/null || true
		else
			"$BIN" --tune-tunnels --yes --no-mtu >"$T/out" 2>&1 || bad "$tag: tunnels rc $?"
			"$BIN" --guardian --yes --interval 7 >"$T/out" 2>&1 || bad "$tag: guardian rc $?"
		fi
		# as if measured under other conditions, and saved then
		sed -i 's/^net.core.rmem_max = .*/net.core.rmem_max = 12582912/' "$SAVED"
		sysctl -qw net.core.rmem_max=12582912
		keep="$(saved net.netfilter.nf_conntrack_max)/$(saved net.ipv4.tcp_mem)"
		up_=$(grep '^server=' "$CONF")
		was="$(both) $(one rtunqa) $(one x-ui)" xui=$(xui_set)

		"$BIN" --update --from "$T/new.tar.gz" >"$T/out" 2>&1 || bad "$tag: update rc $?"
		must "$tag: its own updater installs this version" bash -c '[[ "$('"$BIN"' --version)" == *"(commit '"$(rgit rev-parse HEAD)"', ref "* ]]'
		rc=0
		"$BIN" --converge --yes >"$T/out" 2>&1 || rc=$?
		must "$tag: converges (rc $rc)" [ "$rc" -eq 0 ]
		cp "$T/out" "$T/out.$tag"
		must "$tag: saved kernel values kept" [ "$(saved net.core.rmem_max)/$(live net.core.rmem_max) $(saved net.netfilter.nf_conntrack_max)/$(saved net.ipv4.tcp_mem)" == "12582912/12582912 $keep" ]
		must "$tag: upstreams kept" [ "$(grep '^server=' "$CONF")" == "$up_" ]
		must "$tag: the hostname resolves" grep -q '^127.0.1.1 qzoptest-converge ' /etc/hosts
		must "$tag: start hooks, clamp, guardian" bash -c 'for u in backhaulqa backhaulqb; do [[ "$(systemctl show -p ExecStartPost --value $u)" == *qzop-reassert* ]] || exit 1; done; systemctl is-active --quiet qzop-guardian.timer'
		must "$tag: both tunnels clamped" clamped
		must "$tag: tunnels, rtun and x-ui not restarted, x-ui.db settings and sshd as before" \
			[ "$(both) $(one rtunqa) $(one x-ui) $(xui_set)" == "$was $xui" ]
		must "$tag: sshd on 2005" ssh_2005
		must "$tag: every module's live verify passes" verified
		strict_noop "$tag: second run" "$BIN" --converge --yes
		[[ "$tag" == v1.0.4 ]] || must "$tag: the interval somebody chose stays" grep -q '^OnUnitInactiveSec=7min' "$U/qzop-guardian.timer"
		qz_files | grep -v snapshot | sort -u >"$T/files.$tag"
		"$REPO/install.sh" --uninstall --purge >"$T/out" 2>&1 || bad "$tag: purge rc $?"
	done
	# the same set of files as on a new server
	"$REPO/install.sh" --local "$REPO" --no-deps >"$T/out" 2>&1 || bad "fresh install: rc $?"
	qz_files | sort -u >"$T/files.new"
	for tag in v1.0.4 v2.0.0; do
		must "$tag ends up with the files of a new install" diff "$T/files.$tag" "$T/files.new"
	done
	kill "$(cat /run/qzop-test-sshd.pid)" 2>/dev/null || true
}

(($#)) || set -- dnsboot xui tunnels outage drift lock bootfix fq logs stale nicring nicauto nicdeny nicfail shield shielddeny json monitor converge upgrade
for t in "$@"; do
	printf '== %s\n' "$t"
	"t_$t"
done
printf '\nsystemd regression: %d checks passed\n' "$pass"

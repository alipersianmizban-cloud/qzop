#!/usr/bin/env bash
#
# Unit tests for modules/50-guardian.sh: backoff, rate limit, circuit breaker
# (closed -> open -> half-open -> closed/re-open), skip-event de-duplication,
# 2-of-3 anti-flapping (DNS bench, PMTU), stall hysteresis and NRestarts
# deltas for tunnels, disk-pressure hysteresis, the SSH dead-man switch (with
# a scripted `ss`), transaction outcomes (applied / rolled back / noop /
# dead-man), state persistence, JSON audit-trail validity and unfreeze.
# Everything runs against a temp state/log dir with stubbed side effects.
#
# shellcheck disable=SC2034  # globals below are read by the sourced modules
# shellcheck disable=SC2317,SC2329  # stubs are called by the module under test
# shellcheck disable=SC2030,SC2031  # scenarios run in subshells on purpose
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
export QZOP_GD_STATE_DIR="$T/state" QZOP_LOG_DIR="$T/log" QZOP_LOCK_FILE="$T/qzop.lock"
export QZOP_GD_SS="$T/ss"
mkdir -p "$QZOP_GD_STATE_DIR" "$QZOP_LOG_DIR"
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
# shellcheck source=lib/compare.sh
source "$REPO/lib/compare.sh"
# shellcheck source=lib/modules.sh
source "$REPO/lib/modules.sh"
qz_modules_load
qz_init_colors
QZOP_QUIET=1
JL="$QZOP_LOG_DIR/guardian.jsonl"
NOW0=$(date +%s)

# fresh in-memory state at time NOW
reset_state() {
	GD_FAILS=() GD_NEXT=() GD_FROZEN=() GD_REASON=() GD_ACTS=() GD_STREAK=() GD_HIST=() GD_EXTRA=() GD_KEYS=()
	GD_NOW=${1:-1000000} GD_DRY=0 GD_TICK=test GD_SSH0="" GD_DEADMAN=0 GD_LAST=()
	: >"$JL"
	rm -f -- "$QZOP_GD_STATE_DIR"/*
}
events() { grep -c "\"res\":\"$1\",\"event\":\"$2\"" "$JL" || true; }

# --- backoff -----------------------------------------------------------------
eq "backoff 0 failures" "$(gd_backoff 0)" 0
eq "backoff 1" "$(gd_backoff 1)" 120
eq "backoff 2 doubles" "$(gd_backoff 2)" 240
eq "backoff 3" "$(gd_backoff 3)" 480
eq "backoff capped" "$(gd_backoff 12)" 3600

# --- recent / count ----------------------------------------------------------
eq "recent keeps the last hour" "$(gd_recent "100,4000,6900" 7000)" "4000,6900"
eq "recent custom window" "$(gd_recent "100,4000,6900" 7000 101)" "6900"
eq "recent ignores junk" "$(gd_recent "x,6999" 7000)" "6999"
eq "count empty" "$(gd_count "")" 0
eq "count 3" "$(gd_count "1,2,3")" 3

# --- gate --------------------------------------------------------------------
N=100000
eq "gate ok" "$(gd_gate 0 0 0 "" $N)" ok
eq "gate frozen" "$(gd_gate 3 0 $((N + 10)) "" $N)" frozen
eq "gate half-open after the freeze" "$(gd_gate 3 0 $((N - 10)) "" $N)" halfopen
eq "gate backoff" "$(gd_gate 1 $((N + 60)) 0 "" $N)" backoff
eq "gate backoff over" "$(gd_gate 1 $((N - 1)) 0 "" $N)" ok
eq "gate rate limit (3/h)" "$(gd_gate 0 0 0 "$((N - 100)),$((N - 50)),$((N - 10))" $N)" rate
eq "gate rate window slides" "$(gd_gate 0 0 0 "$((N - 4000)),$((N - 50)),$((N - 10))" $N)" ok
yes_ "breaker at 3 failures" gd_breaker 3 ok
no_ "no breaker at 2" gd_breaker 2 ok
yes_ "half-open failure re-opens at once" gd_breaker 1 halfopen

# --- 2-of-3 anti-flapping -----------------------------------------------------
hs=$(gd_hist_push "" a)
hs=$(gd_hist_push "$hs" b)
hs=$(gd_hist_push "$hs" c)
hs=$(gd_hist_push "$hs" d)
eq "history keeps the last 3" "$hs" "b,c,d"
yes_ "2of3 a,b,a" gd_2of3 "a,b,a" a
no_ "2of3 a,b,c" gd_2of3 "a,b,c" a
no_ "2of3 one probe is not enough" gd_2of3 "keep,keep,raise:1420" "raise:1420"
yes_ "2of3 raise,keep,raise" gd_2of3 "raise:1420,keep,raise:1420" "raise:1420"
no_ "2of3 flapping raise/lower" gd_2of3 "raise:1420,lower:1360,keep" "raise:1420"

# --- disk hysteresis ----------------------------------------------------------
eq "disk 84% idle" "$(gd_disk_state 84 0)" idle
eq "disk 85% act" "$(gd_disk_state 85 0)" act
eq "disk 83% while active holds" "$(gd_disk_state 83 1)" hold
eq "disk 80% while active holds" "$(gd_disk_state 80 1)" hold
eq "disk 79% clears" "$(gd_disk_state 79 1)" clear
eq "disk junk" "$(gd_disk_state x 1)" idle
seq_states=""
active=0
for p in 84 86 84 83 86 82 79 84; do
	st=$(gd_disk_state "$p" "$active")
	seq_states+="$st "
	case "$st" in act) active=1 ;; clear) active=0 ;; esac
done
eq "no flapping around 85%" "$seq_states" "idle act hold hold act hold clear idle "

# --- tunnel verdicts ----------------------------------------------------------
eq "tunnel failed" "$(gd_tunnel_bad FAILED failed failed 0)" failed
eq "tunnel auto-restart" "$(gd_tunnel_bad UNKNOWN activating auto-restart 0)" restart-loop
eq "tunnel NRestarts +3 between ticks" "$(gd_tunnel_bad LIVE active running 3)" restart-loop
eq "old CRASH-LOOP verdict, running fine now" "$(gd_tunnel_bad CRASH-LOOP active running 0)" ""
eq "tunnel stalled" "$(gd_tunnel_bad STALLED active running 0)" stalled
eq "tunnel live" "$(gd_tunnel_bad LIVE active running 0)" ""
eq "tunnel stopped by admin" "$(gd_tunnel_bad STOPPED inactive dead 0)" ""

# --- SSH port detection -------------------------------------------------------
SS_OUT='LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=812,fd=3))
LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=812,fd=4))
LISTEN 0 4096 0.0.0.0:2222 0.0.0.0:* users:(("systemd",pid=1,fd=50))
LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=99,fd=6))
LISTEN 0 4096 0.0.0.0:2053 0.0.0.0:* users:(("x-ui",pid=77,fd=9))'
eq "ssh ports: sshd + socket-activated configured port" "$(gd_ssh_parse "22 2222" <<<"$SS_OUT")" "22 2222"
eq "ssh ports: systemd socket on an unconfigured port ignored" "$(gd_ssh_parse "22" <<<"$SS_OUT")" "22"
eq "ssh ports: no owner info (container) -> configured ports" \
	"$(gd_ssh_parse "22" <<<'LISTEN 0 128 0.0.0.0:22 0.0.0.0:*')" "22"
eq "ssh ports: dropbear" "$(gd_ssh_parse "22" <<<'LISTEN 0 10 0.0.0.0:2200 0.0.0.0:* users:(("dropbear",pid=5,fd=3))')" "2200"
yes_ "ssh ok: same ports" gd_ssh_ok "22 2222" "22 2222"
yes_ "ssh ok: extra port appeared" gd_ssh_ok "22" "22 2222"
no_ "ssh lost a port" gd_ssh_ok "22 2222" "22"
no_ "ssh gone" gd_ssh_ok "22" ""
yes_ "nothing listened before: nothing to protect" gd_ssh_ok "" ""

# --- custom SSH ports (sshd_config.d drop-in, ListenAddress, sshd -T) -------
eq "cfg: no Port line -> 22" "$(printf '#Port 22\nPermitRootLogin no\n' | gd_sshd_cfg_parse)" 22
eq "cfg: drop-in Port 2005 (main Port commented)" "$(printf '#Port 22\nInclude /etc/ssh/sshd_config.d/*.conf\nPort 2005\n' | gd_sshd_cfg_parse)" 2005
eq "cfg: two Port lines" "$(printf 'Port 2005\nport 22 # also\n' | gd_sshd_cfg_parse)" "22 2005"
eq "cfg: ListenAddress with ports" "$(printf 'ListenAddress 0.0.0.0:2005\nListenAddress [::]:2006\nListenAddress 10.0.0.1\n' | gd_sshd_cfg_parse)" "2005 2006"
eq "sshd -T output" "$(printf 'port 2005\naddressfamily any\nlistenaddress [::]:2005\nlistenaddress 0.0.0.0:2005\n' | gd_sshd_cfg_parse)" 2005
mkdir -p "$T/ssh/sshd_config.d"
printf '#Port 22\nInclude /etc/ssh/sshd_config.d/*.conf\n' >"$T/ssh/sshd_config"
printf 'Port 2005\n' >"$T/ssh/sshd_config.d/10-port.conf"
eq "files: drop-in port when sshd -T is unavailable" \
	"$(QZOP_GD_SSHD=/nonexistent/sshd QZOP_GD_SSH_DIR=$T/ssh _gd_sshd_cfg_ports)" 2005
cat >"$T/sshd" <<'SSHD'
#!/usr/bin/env bash
[ "$1" = -T ] && printf 'port 2005\nlistenaddress 0.0.0.0:2005\n'
SSHD
chmod +x "$T/sshd"
eq "sshd -T preferred over the files" "$(QZOP_GD_SSHD=$T/sshd QZOP_GD_SSH_DIR=/nonexistent _gd_sshd_cfg_ports)" 2005
# ssh.service on 2005 with ssh.socket masked: sshd owns the listener
SS2005='LISTEN 0 128 0.0.0.0:2005 0.0.0.0:* users:(("sshd",pid=900,fd=3))
LISTEN 0 128 [::]:2005 [::]:* users:(("sshd",pid=900,fd=4))
LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=500,fd=14))'
eq "ss: custom port 2005 owned by sshd" "$(gd_ssh_parse 2005 <<<"$SS2005")" 2005
eq "ss: owner wins even if config parsing said 22" "$(gd_ssh_parse 22 <<<"$SS2005")" 2005
eq "ss: no owner info (container): configured 2005" "$(gd_ssh_parse 2005 <<<'LISTEN 0 128 0.0.0.0:2005 0.0.0.0:*')" 2005
eq "ss: socket-activated custom port (ssh.socket on 2005)" "$(gd_ssh_parse 2005 <<<'LISTEN 0 4096 *:2005 *:* users:(("systemd",pid=1,fd=60))')" 2005
no_ "dead-man: 2005 gone is a trip" gd_ssh_ok 2005 ""
no_ "dead-man: sshd back on 22 only is still a trip (2005 lost)" gd_ssh_ok 2005 22

# --- /run/qzop.lock: bounded wait, crashed holders, PID reuse, daemons ----------
lk_wait_file() { local i; for ((i = 0; i < 50; i++)); do [[ -e "$1" ]] && return 0; sleep 0.1; done; return 1; }
rm -f -- "$T/h1"
(
	qz_lock_try
	: >"$T/h1"
	sleep 3
) &
LKH=$!
lk_wait_file "$T/h1"
rc=0
(QZOP_LOCK_WAIT=0 qz_lock_acquire) 2>/dev/null || rc=$?
eq "lock busy, no wait: rc 75" "$rc" 75
lk_msg=$( (QZOP_LOCK_WAIT=0 qz_lock_acquire) 2>&1 || true)
yes_ "lock busy: the reason reaches stderr (exec 2>/dev/null regression)" grep -q 'another qzop instance is running' <<<"$lk_msg"
(qz_lock_try) && r=got || r=busy
eq "lock busy: guardian try skips" "$r" busy
lk_t0=$SECONDS
rc=0
(QZOP_LOCK_WAIT=20 qz_lock_acquire) 2>/dev/null || rc=$?
eq "manual run waits for the holder, then gets the lock" "$rc" 0
yes_ "... within the holder's lifetime, not the full wait" test $((SECONDS - lk_t0)) -lt 15
wait "$LKH" 2>/dev/null || true
# a holder killed with SIGKILL: the kernel drops its flock at once
rm -f -- "$T/h1"
(
	qz_lock_try
	: >"$T/h1"
	sleep 30
) &
LKH=$!
lk_wait_file "$T/h1"
kill -9 "$LKH" 2>/dev/null
wait "$LKH" 2>/dev/null || true
(qz_lock_try) && r=got || r=busy
eq "crashed holder (SIGKILL): lock free at once" "$r" got
# an init-script daemon forked under the lock must not inherit it
rm -f -- "$T/h1" "$T/d.pid"
(
	qz_lock_try
	# shellcheck disable=SC2016  # expanded by the inner bash
	qz_nolock bash -c 'sleep 30 >/dev/null 2>&1 & echo $! >"$1"' _ "$T/d.pid"
	: >"$T/h1"
) &
wait "$!" 2>/dev/null || true
(qz_lock_try) && r=got || r=busy
eq "daemon started via qz_nolock: lock released when qzop exits" "$r" got
if [[ -s "$T/d.pid" ]]; then kill "$(cat "$T/d.pid")" 2>/dev/null || true; fi
rm -f -- "$T/d.pid"
(
	qz_lock_try
	# shellcheck disable=SC2016  # expanded by the inner bash
	bash -c 'sleep 30 >/dev/null 2>&1 & echo $! >"$1"' _ "$T/d.pid"
) &
wait "$!" 2>/dev/null || true
(qz_lock_try) && r=got || r=busy
eq "control: a daemon that inherits the fd keeps the lock (why qz_nolock exists)" "$r" busy
if [[ -s "$T/d.pid" ]]; then kill "$(cat "$T/d.pid")" 2>/dev/null || true; fi
# mkdir fallback (no flock binary): stale PID, reused PID, live holder
lk_mkdir() { # PIDFILE-CONTENT|- [AGE] -> got|busy
	(
		have() { [[ "$1" != flock ]] && command -v "$1" >/dev/null 2>&1; }
		rm -rf -- "$QZOP_LOCK_FILE.d"
		mkdir "$QZOP_LOCK_FILE.d"
		[[ "$1" != - ]] && printf '%s\n' "$1" >"$QZOP_LOCK_FILE.d/pid"
		[[ -n "${2:-}" ]] && touch -d "$2" "$QZOP_LOCK_FILE.d"
		if qz_lock_try 2>/dev/null; then echo got; else echo "busy ${QZOP_LOCK_HOLDER:-}"; fi
	)
}
sleep 30 &
LKS=$!
eq "mkdir lock: dead pid reclaimed" "$(lk_mkdir "999999999 5")" got
eq "mkdir lock: reused pid (other start time) reclaimed" "$(lk_mkdir "$LKS 1")" got
eq "mkdir lock: live holder respected" "$(lk_mkdir "$LKS $(_qz_pid_start "$LKS")")" "busy $LKS"
eq "mkdir lock: legacy pid-only file, live" "$(lk_mkdir "$LKS")" "busy $LKS"
eq "mkdir lock: just-created empty dir is busy" "$(lk_mkdir -)" "busy "
eq "mkdir lock: empty dir older than a minute reclaimed" "$(lk_mkdir - '-5 min')" got
kill "$LKS" 2>/dev/null || true
wait "$LKS" 2>/dev/null || true
rm -rf -- "$QZOP_LOCK_FILE.d"
lk_d=$(QZOP_LOCK_HOLDER=$$ qz_lock_holder_desc)
eq "holder description names pid + command" "${lk_d%% (*}" "pid $$"
yes_ "holder description shows the command line" grep -q 'bash' <<<"$lk_d"
eq "holder description, unknown" "$(QZOP_LOCK_HOLDER="" qz_lock_holder_desc)" "pid ?"

# --- DNS: journal-silent light check, full verify only every N s --------------
dz_calls=0
(
	QZOP_DZ_ROOT="$T/dz"
	mkdir -p "$T/dz/etc/dnsmasq.d"
	: >"$T/dz$DZ_F_CONF"
	printf 'nameserver 127.0.0.1\n' >"$T/dz$DZ_RESOLV"
	qz_svc_active() { return 0; }
	_gd_dns_answers() { return 0; }
	_gd_verify() { echo x >>"$T/dz/calls"; return 0; }
	QZOP_GUARD_DNS_BENCH=999999999
	QZOP_GUARD_DNS_VERIFY=1800
	reset_state 5000000
	gd_x_set dns.bench at 5000000
	_gd_check_dns
	echo "1:$(wc -l <"$T/dz/calls")" >"$T/dz/out"
	GD_NOW=5000180 _gd_check_dns
	echo "2:$(wc -l <"$T/dz/calls")" >>"$T/dz/out"
	printf 'nameserver 1.1.1.1\n' >"$T/dz$DZ_RESOLV"
	GD_NOW=5000360 _gd_check_dns
	echo "3:$(wc -l <"$T/dz/calls")" >>"$T/dz/out"
	printf 'nameserver 127.0.0.1\n' >"$T/dz$DZ_RESOLV"
	GD_NOW=5002200 _gd_check_dns
	echo "4:$(wc -l <"$T/dz/calls")" >>"$T/dz/out"
	GD_STREAK[dns]=1
	GD_NOW=5002300 _gd_check_dns
	echo "5:$(wc -l <"$T/dz/calls")" >>"$T/dz/out"
)
# v1.0.5: decisions of the DNS check, with every side effect stubbed
gdns() { # ACTIVE ANSWERS PENDING VERIFY_RC REACHABLE TICKS -> "restarts txns frozen"
	(
		QZOP_DZ_ROOT="$T/dz"
		: >"$T/dz/restarts"
		: >"$T/dz/txns"
		: >"$T/dz/verified"
		qz_svc_active() { [[ "$dns_active" == 1 ]]; }
		dns_active=$1 dns_answers=$2 dns_pending=$3 dns_vrc=$4 dns_reach=$5
		dz_alive() { [[ "$dns_answers" == 1 ]]; }
		qz_svc_pending() { [[ "$dns_pending" == 1 ]]; }
		qz_svc() { echo "$*" >>"$T/dz/restarts"; dns_active=1 dns_answers=1; }
		_gd_verify() { return "$dns_vrc"; }
		_gd_dns_reachable() { [[ "$dns_reach" == 1 ]]; }
		_gd_txn() { echo "$*" >>"$T/dz/txns"; return 0; }
		_gd_deadman_check() { return 0; }
		QZOP_GUARD_DNS_BENCH=999999999 QZOP_GUARD_DNS_VERIFY=0
		reset_state 6000000
		gd_x_set dns.bench at 6000000
		for ((i = 0; i < $6; i++)); do
			_gd_check_dns >/dev/null 2>&1
			GD_NOW=$((GD_NOW + 180))
		done
		echo "$(wc -l <"$T/dz/restarts") $(wc -l <"$T/dz/txns") ${GD_FROZEN[dns]:-0}"
	)
}
eq "dns: healthy: nothing done" "$(gdns 1 1 0 0 1 3)" "0 0 0"
eq "dns: active but silent, 1 tick: confirming, no restart" "$(gdns 1 0 0 0 1 1)" "0 0 0"
eq "dns: active but silent, 2 ticks: restarted" "$(gdns 1 0 0 0 1 2)" "1 0 0"
eq "dns: not running at all: restarted in the same tick" "$(gdns 0 0 0 0 1 1)" "1 0 0"
eq "dns: start job queued (boot, network-online.target): left to systemd" "$(gdns 0 0 1 0 1 5)" "0 0 0"
eq "dns: verify fails with every upstream dead, 6 ticks: no txn, no freeze" "$(gdns 1 1 0 1 0 6)" "0 0 0"
eq "dns: a real drift is still healed after its confirming tick" "$(gdns 1 1 0 1 1 2)" "0 1 0"
# v2.4.3: the benchmark every 6 h, by the rule of --tune-dns; only the numbers are
# made up
gdbench() { # "SERVERS IN USE" "SERVER=MEDIAN..." per benchmark... -> "transactions last three"
	(
		QZOP_DZ_ROOT="$T/dz"
		: >"$T/dz/txns"
		in_use=$1
		shift
		_dz_our_upstreams() { echo "$in_use"; }
		dns_plan() {
			local s
			mapfile -t DZ_PICKS < <(for s in $now; do printf '%s\tpublic\t5\t5\t0\t0\t0\t0\t%s\t%s\t1.0\t-\t-\t-\n' "${s%=*}" "${s#*=}" "${s#*=}"; done |
				dz_select 0 "$in_use" "" | awk -F'\t' '$1 == "pick" { print $2 }')
		}
		qz_svc_active() { return 0; }
		_gd_dns_answers() { return 0; }
		_gd_verify() { return 0; }
		_gd_txn() { echo "$*" >>"$T/dz/txns"; return 1; }
		QZOP_GUARD_DNS_BENCH=21600
		reset_state 8000000
		printf 'nameserver 127.0.0.1\n' >"$T/dz$DZ_RESOLV"
		for now; do
			_gd_check_dns >/dev/null 2>&1
			GD_NOW=$((GD_NOW + 21600))
		done
		echo "$(wc -l <"$T/dz/txns") ${GD_HIST[dns.bench]:-}"
	)
}
ci="1.1.1.1=24.0 168.63.129.16=2.1 8.8.4.4=29.2 8.8.8.8=22.7"
eq "dns: a reserve 30.5 ms behind the best, three times: no switch" "$(gdbench "168.63.129.16 8.8.8.8 1.0.0.1" "1.0.0.1=32.6 $ci" "1.0.0.1=32.6 $ci" "1.0.0.1=32.6 $ci")" "0 keep,keep,keep"
eq "dns: a much faster server, once: no switch yet" "$(gdbench "8.8.8.8" "8.8.8.8=90.0 10.0.0.2=5.0" "8.8.8.8=30.0 10.0.0.2=5.0")" "0 10.0.0.2,keep"
eq "dns: a much faster server, in 2 of 3: switched" "$(gdbench "8.8.8.8" "8.8.8.8=90.0 10.0.0.2=5.0" "8.8.8.8=30.0 10.0.0.2=5.0" "8.8.8.8=90.0 10.0.0.2=5.0")" "1 10.0.0.2,keep,10.0.0.2"
# v2.2.0: the real verify on every tick, on a busy relay with intercepted DNS:
# only what it measures is made up
gdver() { # TICKS MS1 MS2 INTERCEPTED -> "transactions restarts drift events frozen streak queries to 192.0.2.1 warnings"
	(
		QZOP_DZ_ROOT="$T/dv" QZOP_DNS_PROBE_FILE=$T/dv/intercept
		rm -rf "$T/dv" && mkdir -p "$T/dv/etc/dnsmasq.d"
		printf '# Evidence: x; cache-size 10000 (y); Iran network rules applied\n# qzop-before: dns_ms=1 cache=none upstreams=8.8.8.8 xui=none\n# qzop-upstreams: 8.8.8.8\n# qzop-cache: 10000\n# qzop-xui: none\ncache-size=10000\n' >"$T/dv$DZ_F_CONF"
		printf 'nameserver 127.0.0.1\n' >"$T/dv$DZ_RESOLV"
		: >"$T/dv/did" && : >"$T/dv/asked"
		gdv_ms1=$2 gdv_ms2=$3 gdv_icp=$4
		qz_svc_active() { return 0; }
		_gd_dns_answers() { return 0; }
		_dz_dnsmasq_pid() { echo 4242; }
		_dz_port53() { printf '127.0.0.1\tdnsmasq\t4242\n'; }
		dz_query() { echo "0 0.4 192.0.2.80"; }
		dz_nowhere() {
			echo x >>"$T/dv/asked"
			((gdv_icp)) && echo "api.telegram.org 10.10.34.35" || echo timeout
		}
		dz_hit_probe() { echo "3 $gdv_ms1 3 $gdv_ms2 90000 90214 40990 41000 41187"; }
		_dz_stats_full() { printf 'source=chaos\ncache_size=10000\nlocal=900\nforwarded=100\nserver=8.8.8.8#53 sent=100 retried=0 failed=0\n'; }
		_dz_hostname() { return 1; }
		_dz_saturation() { echo 0; }
		run_to() { [[ "$2" == getent ]] || { shift; "$@"; }; }
		_gd_dns_reachable() { return 0; }
		_gd_txn() { echo txn >>"$T/dv/did"; return 1; }
		qz_svc() { echo restart >>"$T/dv/did"; }
		QZOP_GUARD_DNS_BENCH=999999999 QZOP_GUARD_DNS_VERIFY=0
		m_set role/detected unknown
		reset_state 7000000
		gd_x_set dns.bench at 7000000
		gd_event() { [[ "$2" != detect ]] || echo drift >>"$T/dv/did"; }
		for ((i = 0; i < $1; i++)); do
			_gd_check_dns >/dev/null 2>&1
			GD_NOW=$((GD_NOW + 180))
		done
		dns_verify >"$T/dv/out" 2>&1 || true
		echo "$(for w in txn restart drift; do grep -cx "$w" "$T/dv/did" || true; done | tr '\n' ' ')${GD_FROZEN[dns]:-0} ${GD_STREAK[dns]:-0} $(wc -l <"$T/dv/asked") $(grep -cE ' WARN( |$)' "$T/dv/out" || true)"
	)
}
eq "dns: cache hit 5.1 -> 3.9 ms on a busy relay, 6 ticks: a warning, no drift, no repair, no freeze" "$(gdver 6 5.1 3.9 0)" "0 0 0 0 0 1 1"
eq "dns: intercepted path, 6 ticks: a warning, nothing else; asked once" "$(gdver 6 5.1 0.4 1)" "0 0 0 0 0 1 1"
yes_ "... it names the evidence and that no other upstream helps" grep -qE 'intercepted.*192\.0\.2\.1.* answers for api\.telegram\.org \(10\.10\.34\.35\).*another upstream would not help' "$T/dv/out"
eq "dns: a repeat that really was forwarded is still a drift" "$(gdver 2 38.0 21.5 0 | cut -d' ' -f1,3)" "1 1"
eq "dns: first tick runs the full verify" "$(sed -n 1p "$T/dz/out")" 1:1
eq "dns: next tick (3 min later) light check only, no SIGUSR1" "$(sed -n 2p "$T/dz/out")" 2:1
eq "dns: resolv.conf drift seen by the light check -> full verify at once" "$(sed -n 3p "$T/dz/out")" 3:2
eq "dns: full verify again after QZOP_GUARD_DNS_VERIFY" "$(sed -n 4p "$T/dz/out")" 4:3
eq "dns: a drift being confirmed always re-runs the full verify" "$(sed -n 5p "$T/dz/out")" 5:4
unset dz_calls

# --- /etc/qzop/qzop.conf reaches module defaults; env wins; ints checked ------
# shellcheck disable=SC2016  # a literal $(id): it must never run
printf 'QZOP_GUARD_RATE=7\nQZOP_GUARD_BREAKER=2.5\nQZOP_GUARD_DNS_VERIFY=600   # comment\nEVIL=$(id)\n' >"$T/qzop.conf"
cf_out=$(env -u QZOP_GUARD_RATE -u QZOP_GUARD_DNS_VERIFY QZOP_CONFIG="$T/qzop.conf" bash "$REPO/qzop" --guardian --help 2>&1 || true)
yes_ "config: QZOP_GUARD_RATE from qzop.conf beats the module default" grep -q 'QZOP_GUARD_RATE=7 ' <<<"$cf_out"
yes_ "config: trailing comment stripped (DNS_VERIFY=600)" grep -q 'QZOP_GUARD_DNS_VERIFY=600 ' <<<"$cf_out"
yes_ "config: non-integer refused, default kept" grep -Eq 'QZOP_GUARD_BREAKER=3( |$)' <<<"$cf_out"
yes_ "config: unknown key reported, never evaluated" grep -q 'ignoring unknown key EVIL' <<<"$cf_out"
cf_out=$(QZOP_GUARD_RATE=2 QZOP_CONFIG="$T/qzop.conf" bash "$REPO/qzop" --guardian --help 2>&1 || true)
yes_ "config: the environment wins over the file" grep -q 'QZOP_GUARD_RATE=2 ' <<<"$cf_out"

# --- JSON audit trail ---------------------------------------------------------
j=$(gd_json a 'x"y' b 'back\slash' c $'tab\there')
if have python3; then
	eq "gd_json is valid JSON" "$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["a"]+"|"+d["b"]+"|"+d["c"])' "$j")" $'x"y|back\\slash|tab\there'
fi

# --- circuit breaker end to end ----------------------------------------------
reset_state $((NOW0 + 100000000))
_gd_gate k1
eq "gate: fresh key ok" "$GD_G" ok
_gd_failure k1 ok "boom 1"
_gd_gate k1
eq "after 1 failure: backoff" "$GD_G" backoff
eq "backoff is 120s" "${GD_NEXT[k1]}" $((GD_NOW + 120))
GD_NOW=$((GD_NOW + 121))
_gd_gate k1
eq "backoff expired: ok" "$GD_G" ok
_gd_failure k1 ok "boom 2"
eq "second backoff 240s" "${GD_NEXT[k1]}" $((GD_NOW + 240))
GD_NOW=$((GD_NOW + 241))
_gd_failure k1 ok "boom 3"
_gd_gate k1
eq "3rd failure opens the breaker" "$GD_G" frozen
eq "frozen reason recorded" "${GD_REASON[k1]}" "boom 3"
eq "freeze event logged" "$(events k1 breaker)" 1
# the skip is announced once, not every tick
_gd_gate k1
_gd_gate k1
eq "frozen skip logged once" "$(grep -c '"res":"k1","event":"skip","result":"frozen"' "$JL" || true)" 1
yes_ "frozen list shows k1" grep -q '^k1	frozen until' <(gd_frozen_list)
# half-open after the freeze: one trial; failure re-opens immediately
GD_NOW=$((GD_FROZEN[k1] + 1))
GD_NEXT[k1]=0
_gd_gate k1
eq "half-open after the freeze" "$GD_G" halfopen
_gd_failure k1 halfopen "still broken"
_gd_gate k1
eq "half-open failure re-opens" "$GD_G" frozen
GD_NOW=$((GD_FROZEN[k1] + 1))
GD_NEXT[k1]=0
_gd_gate k1
eq "half-open again" "$GD_G" halfopen
_gd_success k1 "fixed"
eq "success closes the breaker" "${GD_FAILS[k1]}/${GD_FROZEN[k1]}" "0/0"
_gd_gate k1
eq "closed: ok" "$GD_G" ok

# --- rate limit ---------------------------------------------------------------
reset_state $((NOW0 + 200000000))
for i in 1 2 3; do
	_gd_success r1 "heal $i"
	GD_NOW=$((GD_NOW + 60))
done
_gd_gate r1
eq "3 heals in an hour: rate limited" "$GD_G" rate
GD_NOW=$((GD_NOW + 3600))
_gd_gate r1
eq "an hour later: ok" "$GD_G" ok

# --- state persistence --------------------------------------------------------
reset_state $((NOW0 + 300000000))
_gd_failure p1 ok "why not"
gd_x_set p1 nrst 7
gd_x_set p1 emergency "1.1.1.1"
GD_HIST["p1"]="keep,raise:1420"
GD_STREAK["p1"]=2
GD_ACTS["p1"]="$((GD_NOW - 90000)),$((GD_NOW - 10))"
gd_state_save
GD_FAILS=() GD_EXTRA=() GD_HIST=() GD_STREAK=() GD_KEYS=() GD_ACTS=()
gd_state_load
eq "state: fails" "${GD_FAILS[p1]}" 1
eq "state: extra nrst" "$(gd_x_get p1 nrst)" 7
eq "state: extra emergency" "$(gd_x_get p1 emergency)" "1.1.1.1"
eq "state: history" "${GD_HIST[p1]}" "keep,raise:1420"
eq "state: streak" "${GD_STREAK[p1]}" 2
eq "state: actions older than 24h pruned" "${GD_ACTS[p1]}" "$((GD_NOW - 10))"
eq "state file mode 0600" "$(stat -c %a "$QZOP_GD_STATE_DIR/state.tsv")" 600
gd_x_set p1 nrst ""
eq "extra field removed" "$(gd_x_get p1 nrst)" ""
eq "other extra field kept" "$(gd_x_get p1 emergency)" "1.1.1.1"

# --- SSH dead-man switch ------------------------------------------------------
cat >"$T/ss" <<EOF
#!/usr/bin/env bash
cat "$T/ss.out"
EOF
chmod +x "$T/ss"
printf '%s\n' "$SS_OUT" >"$T/ss.out"
printf 'Port 22\n' >"$T/sshd_config"
_gd_sshd_cfg_ports() { printf '22 2222\n'; }
reset_state $((NOW0 + 400000000))
GD_SSH0=$(gd_ssh_ports)
eq "dead-man baseline ports" "$GD_SSH0" "22 2222"
yes_ "dead-man: ssh still listening" _gd_deadman_check k2
eq "no deadman flag" "$GD_DEADMAN" 0
# post-verify hook: sshd vanished during a module transaction
grep -v sshd "$T/ss.out" >"$T/ss.tmp" && mv "$T/ss.tmp" "$T/ss.out"
no_ "dead-man hook fails the transaction" _gd_deadman_hook kernel
yes_ "dead-man marker written" test -e "$QZOP_GD_STATE_DIR/deadman"
has_systemd() { return 1; } # never start real units from a test
no_ "dead-man check trips" _gd_deadman_check kernel
eq "global freeze recorded" "$(gd_x_get global deadman)" "$GD_NOW"
eq "deadman flag" "$GD_DEADMAN" 1
_gd_gate anything
eq "every resource is frozen globally" "$GD_G" global
eq "deadman event logged" "$(events kernel deadman)" 1
yes_ "frozen list shows the global freeze" grep -q '^global	frozen' <(gd_frozen_list)
# marker alone (ports back) still trips: the transaction was rolled back
printf '%s\n' "$SS_OUT" >"$T/ss.out"
reset_state $((NOW0 + 410000000))
GD_SSH0="22 2222"
: >"$QZOP_GD_STATE_DIR/deadman"
no_ "marker trips even when ports are back" _gd_deadman_check dns

# --- transactions -------------------------------------------------------------
TXN_RESULT="applied 20261215-000001"
qz_module_run() { # stub: writes what the real runner would
	printf '%s\n' "$TXN_RESULT" >"$QZOP_RUN_RESULT_FILE"
	[[ "$TXN_RESULT" == applied* || "$TXN_RESULT" == noop ]]
}
reset_state $((NOW0 + 500000000))
GD_SSH0="22 2222"
yes_ "txn applied -> healed" _gd_txn kernel ok kernel
eq "txn success event" "$(grep -c '"res":"kernel","event":"verify","result":"ok"' "$JL")" 1
yes_ "txn records the snapshot" grep -q '"snapshot":"20261215-000001"' "$JL"
TXN_RESULT="rolledback 20261215-000002"
no_ "txn rolled back -> failure" _gd_txn kernel ok kernel
eq "rolled-back txn counts a failure" "${GD_FAILS[kernel]}" 1
TXN_RESULT="noop"
no_ "txn noop -> not healed" _gd_txn dns ok dns
_gd_gate dns
eq "noop: looked at again later, the breaker is not opened (v1.0.5)" "$GD_G:${GD_FAILS[dns]:-0}:${GD_FROZEN[dns]:-0}" "backoff:0:0"
eq "noop: backoff 120 s" "$((GD_NEXT[dns] - GD_NOW))" 120
for _ in 1 2 3; do _gd_txn dns ok dns || true; done
eq "noop x4: still no freeze, only a longer pause" "${GD_FROZEN[dns]:-0}:$((GD_NEXT[dns] - GD_NOW))" "0:960"
_gd_healthy dns
_gd_gate dns
eq "a healthy verify clears the hold" "$GD_G:$(gd_x_get dns hold)" "ok:"
TXN_RESULT="partial 20261215-000004"
no_ "txn partial -> a counted failure" _gd_txn kernel ok kernel
eq "partial counts a failure" "${GD_FAILS[kernel]}" 2
TXN_RESULT="rollback-failed 20261215-000005"
no_ "txn whose rollback failed" _gd_txn backhaul ok backhaul
_gd_gate backhaul
eq "a failed rollback stops automatic changes at once" "$GD_G" frozen
yes_ "a failed rollback is never logged as rolled back" bash -c "grep '\"res\":\"backhaul\"' '$JL' | grep -q 'did NOT complete' && ! grep '\"res\":\"backhaul\"' '$JL' | grep -q 'rolled back to'"
TXN_RESULT="applied 20261215-000003"
: >"$QZOP_GD_STATE_DIR/deadman"
no_ "txn followed by a dead-man trip fails" _gd_txn disk ok disk
_gd_gate disk
eq "dead-man after txn freezes globally" "$GD_G" global
unset -f qz_module_run

# --- tunnels: stall hysteresis and NRestarts deltas --------------------------
has_systemd() { return 0; }
# keep the real PMTU check for its own section below
eval "$(declare -f _gd_check_pmtu | sed '1s/^_gd_check_pmtu /_gd_check_pmtu_real /')"
RESTARTS=0
_gd_tunnel_restart() { RESTARTS=$((RESTARTS + 1)); return 0; }
_gd_check_pmtu() { :; }
_gd_deadman_check() { return 0; }
reset_state $((NOW0 + 600000000))
BH_IDS=(t1)
declare -gA BH=([t1/unit]=bh1.service [t1/active]=active [t1/sub]=running [t1/restarts]=0 [t1/enabled]=enabled [t1/ifaces]=tun9)
M=()
m_set backhaul/t1/verdict STALLED
_gd_check_tunnels
eq "first STALLED tick: no restart (hysteresis)" "$RESTARTS" 0
_gd_check_tunnels
eq "second STALLED tick: restart" "$RESTARTS" 1
eq "streak reset after a heal" "${GD_STREAK[tunnel:bh1.service]}" 0
m_set backhaul/t1/verdict LIVE
_gd_check_tunnels
eq "live: nothing to do" "$RESTARTS" 1
# NRestarts since boot alone is history; a jump between ticks is a crash loop
reset_state $((NOW0 + 610000000))
RESTARTS=0
BH[t1/restarts]=7
m_set backhaul/t1/verdict CRASH-LOOP
_gd_check_tunnels
eq "NRestarts=7 since boot, first sight: no action" "$RESTARTS" 0
BH[t1/restarts]=8
_gd_check_tunnels
eq "+1 restart: no action" "$RESTARTS" 0
BH[t1/restarts]=12
_gd_check_tunnels
eq "+4 restarts between ticks: restart" "$RESTARTS" 1
# disabled by the admin: never touched
reset_state $((NOW0 + 620000000))
RESTARTS=0
BH[t1/enabled]=disabled BH[t1/active]=failed
m_set backhaul/t1/verdict FAILED
_gd_check_tunnels
_gd_check_tunnels
eq "disabled unit is the admin's: no restart" "$RESTARTS" 0
# H7: an enabled FAILED leftover whose interface a running tunnel owns
reset_state $((NOW0 + 625000000))
RESTARTS=0
BH[t1/enabled]=enabled BH[t1/collides]="tun9 bh2.service"
for i in 1 2 3 4 5; do
	_gd_check_tunnels
	GD_NOW=$((GD_NOW + 180))
done
eq "colliding leftover, 5 ticks: never restarted" "$RESTARTS" 0
eq "colliding leftover: reported once" "$(events tunnel:bh1.service skip)" 1
unset 'BH[t1/collides]'
# failing restarts: backoff then breaker, never a restart storm
reset_state $((NOW0 + 630000000))
RESTARTS=0
BH[t1/enabled]=enabled
_gd_tunnel_restart() { RESTARTS=$((RESTARTS + 1)); return 1; }
for i in $(seq 1 30); do
	_gd_check_tunnels
	GD_NOW=$((GD_NOW + 180))
done
eq "30 ticks (90 min) of a dead tunnel: 3 restart attempts" "$RESTARTS" 3
_gd_gate tunnel:bh1.service
eq "then frozen" "$GD_G" frozen

# --- PMTU 2-of-3 -------------------------------------------------------------
PROBES=() TXNS=0
backhaul_plan() { # stub: the next scripted probe result
	local r=${PROBES[0]}
	BT_LIST=(t1)
	declare -gA BT_ACT=([t1]=${r%%:*}) BT_NEW=([t1]=${r##*:})
}
_gd_txn() { TXNS=$((TXNS + 1)); return 0; }
pmtu_tick() { _gd_check_pmtu_real; }
reset_state $((NOW0 + 700000000))
BH[t1/unit]=bh1.service
for r in raise:1420 keep:1380 raise:1420; do
	PROBES=("$r")
	pmtu_tick
	GD_NOW=$((GD_NOW + QZOP_GUARD_PMTU))
done
eq "PMTU raise seen in 2 of 3 probes: one update" "$TXNS" 1
TXNS=0
reset_state $((NOW0 + 710000000))
for r in raise:1420 lower:1360 raise:1440 lower:1340; do
	PROBES=("$r")
	pmtu_tick
	GD_NOW=$((GD_NOW + QZOP_GUARD_PMTU))
done
eq "flapping PMTU targets: no update" "$TXNS" 0
reset_state $((NOW0 + 720000000))
PROBES=("raise:1420")
pmtu_tick
pmtu_tick
eq "re-probe waits QZOP_GUARD_PMTU seconds" "${GD_HIST[pmtu:bh1.service]}" "raise:1420"

# --- audit trail is JSON lines -----------------------------------------------
if have python3; then
	bad=$(python3 -c '
import json, sys
n = 0
for line in open(sys.argv[1]):
    d = json.loads(line)
    assert {"ts", "tick", "res", "event", "result", "detail"} <= set(d)
    n += 1
print("ok" if n else "empty")' "$JL" 2>&1 || true)
	eq "guardian.jsonl: every line is a full JSON event" "$bad" ok
fi

# --- unfreeze ----------------------------------------------------------------
if ((EUID == 0)); then
	reset_state "$(date +%s)"
	_gd_failure u1 ok x
	_gd_failure u1 ok x
	_gd_failure u1 ok x
	gd_x_set global deadman "$GD_NOW"
	gd_state_save
	(guardian_unfreeze_main all >/dev/null 2>&1)
	gd_state_load
	eq "unfreeze all: breaker closed" "${GD_FAILS[u1]}/${GD_FROZEN[u1]}" "0/0"
	eq "unfreeze all: dead-man cleared" "$(gd_x_get global deadman)" ""
fi

# where a tick spends its time: one line for the run log
says=$(
	GD_T0=${EPOCHREALTIME/[.,]/} GD_LAPS=""
	GD_LAP_AT=$GD_T0
	sleep 0.2
	gd_lap measure
	gd_lap kernel
	r_gd_timing
	echo "$REPLY"
)
yes_ "timing: total, CPU, and each part" grep -qE '^tick timing: 2[0-9]{2} ms, [0-9]+ ms of them on the CPU; measure=2[0-9]{2} kernel=[0-9]$' <<<"$says"

printf '\nguardian unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

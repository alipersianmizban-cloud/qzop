#!/usr/bin/env bash
#
# Runtime regressions found on live servers (v1.0.1):
#   - SIGHUP (SSH drop) during a state-changing run: it finishes, output
#     moves to the log; a read-only command still just ends (rc 129)
#   - package installs: own session (no SIGHUP), interrupted dpkg finished
#     first, needrestart suspended, stdin /dev/null; qzop's temporary
#     policy-rc.d is removed, an admin's never
#   - /proc/<pid>/* of a process exiting mid-sample: no stderr noise
#   - `ss -p` owner names without stray quotes; a multi-queue TUN is one
#     interface, not one per queue fd
#   - `qzop --status` on a terminal prints once and exits (chained commands)
# Touches nothing outside a temp dir (the TUN test creates and removes one
# interface when run as root).
#
# shellcheck disable=SC2034  # globals below are read by the sourced libraries
# shellcheck disable=SC2016  # single-quoted scripts are expanded by the inner shell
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

export QZOP_HOME=$REPO NO_COLOR=1 QZOP_LOG_DIR="$T/log" QZOP_LOCK_FILE="$T/qzop.lock"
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
# shellcheck source=lib/apply.sh
source "$REPO/lib/apply.sh"
qz_modules_load
qz_init_colors

# --- SIGHUP ---------------------------------------------------------------------
# a state-changing run (lock held) gets a hangup mid-transaction
hup_run() { # LOCK(0|1) -> rc; output of the run in $T/hup.out
	bash -c '
		set -euo pipefail
		source "$1/lib/common.sh"
		qz_install_traps
		qz_enable_file_log
		[[ "$2" == 1 ]] && qz_lock_acquire
		echo "before the hangup"
		kill -HUP $$
		echo "after the hangup: still running"
		log_info "verify ok, transaction complete"
		exit 0' _ "$REPO" "$1" >"$T/hup.out" 2>&1
}
rm -rf -- "$QZOP_LOG_DIR"
rc=0
hup_run 1 || rc=$?
eq "SIGHUP with the lock held: the run carries on to the end (rc 0)" "$rc" 0
yes_ "SIGHUP: the hangup is recorded in the log" grep -q 'terminal hung up' "$QZOP_LOG_DIR/qzop.log"
yes_ "SIGHUP: later output lands in the log" grep -q 'after the hangup: still running' "$QZOP_LOG_DIR/qzop.log"
yes_ "SIGHUP: later log lines land once in the log" test "$(grep -c 'transaction complete' "$QZOP_LOG_DIR/qzop.log")" -eq 1
yes_ "SIGHUP: nothing more on the dead terminal" bash -c "! grep -q 'after the hangup' '$T/hup.out'"
rc=0
hup_run 0 || rc=$?
eq "SIGHUP without the lock (read-only command): ends with 129" "$rc" 129

# --- package installs -----------------------------------------------------------------
mkdir -p "$T/bin" "$T/dpkg/updates"
cat >"$T/bin/apt-get" <<'EOF'
#!/bin/bash
{
	printf 'apt-get %s\n' "$*"
	printf 'env NEEDRESTART_SUSPEND=%s DEBIAN_FRONTEND=%s\n' "${NEEDRESTART_SUSPEND:-}" "${DEBIAN_FRONTEND:-}"
	printf 'sid %s parent-sid %s\n' "$(ps -o sid= -p $$ | tr -d ' ')" "$QZ_TEST_SID"
	[[ -t 0 ]] && echo "stdin tty" || echo "stdin not a tty"
} >>"$QZ_TEST_LOG"
exit "${QZ_TEST_APT_RC:-0}"
EOF
cat >"$T/bin/dpkg" <<'EOF'
#!/bin/bash
printf 'dpkg %s\n' "$*" >>"$QZ_TEST_LOG"
rm -f "$QZOP_DPKG_DIR"/updates/*
EOF
chmod +x "$T/bin/apt-get" "$T/bin/dpkg"
export QZ_TEST_LOG="$T/pkg.log" QZOP_DPKG_DIR="$T/dpkg" QZ_TEST_SID
QZ_TEST_SID=$(ps -o sid= -p $$ | tr -d ' ')
: >"$T/dpkg/updates/0003"
: >"$QZ_TEST_LOG"
(PATH="$T/bin:$PATH" qz_apt_install dnsmasq) || true
yes_ "dpkg interrupted: dpkg --configure -a runs first" grep -q '^dpkg .*--configure -a' "$QZ_TEST_LOG"
eq "dpkg recovery comes before apt-get" "$(grep -m1 -oE '^(dpkg|apt-get)' "$QZ_TEST_LOG")" dpkg
yes_ "apt-get install, conffiles kept, lock wait" grep -qE '^apt-get .*Lock::Timeout=[0-9]+.*--force-confold install dnsmasq' "$QZ_TEST_LOG"
yes_ "needrestart suspended (no x-ui/backhaul restarts), noninteractive" grep -q 'NEEDRESTART_SUSPEND=1 DEBIAN_FRONTEND=noninteractive' "$QZ_TEST_LOG"
yes_ "stdin is never the terminal" grep -q 'stdin not a tty' "$QZ_TEST_LOG"
if setsid --help 2>&1 | grep -q -- --wait; then
	sids=$(awk '/^sid / { print ($2 != $4) ? "own" : "shared" }' "$QZ_TEST_LOG" | sort -u)
	eq "apt-get runs in its own session (no SIGHUP from the terminal)" "$sids" own
fi
: >"$QZ_TEST_LOG"
(PATH="$T/bin:$PATH" qz_apt_install dnsmasq) || true
yes_ "dpkg healthy: no recovery step" bash -c "! grep -q '^dpkg ' '$QZ_TEST_LOG'"
: >"$QZ_TEST_LOG"
rc=0
(PATH="$T/bin:$PATH" QZ_TEST_APT_RC=100 qz_apt_install dnsmasq) || rc=$?
eq "apt failure is reported (rc != 0)" "$((rc != 0))" 1
yes_ "a failed install retries after apt-get update" grep -q '^apt-get .* update' "$QZ_TEST_LOG"

# policy-rc.d: only qzop's own temporary guard is ever removed
DZ_POLICY_RC=$T/policy-rc.d
printf '#!/bin/sh\n%s\nexit 101\n' "$DZ_POLICY_MARK" >"$DZ_POLICY_RC"
dz_policy_guard_cleanup
yes_ "stale qzop policy-rc.d removed" test ! -e "$DZ_POLICY_RC"
printf '#!/bin/sh\n# admin: no service starts during image build\nexit 101\n' >"$DZ_POLICY_RC"
dz_policy_guard_cleanup
yes_ "an admin's policy-rc.d is never touched" test -e "$DZ_POLICY_RC"

# --- /proc races: a process that exits between listing and reading ------------------
sleep 0.2 &
gone=$!
wait "$gone" 2>/dev/null || true
err=$(
	{
		mx_pid_rss_kb "$gone"
		mx_pid_io "$gone"
		mx_pid_fd_usage "$gone"
		mx_pid_comm "$gone"
		mx_pid_cmdline "$gone"
		mx_pid_ticks "$gone"
		mx_pid_tun_ifaces "$gone"
		read_first_line "/proc/$gone/status" || true
	} 2>&1 >/dev/null
)
eq "vanished pid: no '/proc/<pid>/status: No such file' noise" "$err" ""
eq "vanished pid: RSS 0" "$(mx_pid_rss_kb "$gone")" 0
# many short-lived processes while sampling (the 2 s audit window)
err=$(
	for i in $(seq 1 40); do (sleep 0.0$((i % 9 + 1))) & done
	for p in $(jobs -p); do mx_pid_rss_kb "$p" >/dev/null; mx_pid_fd_usage "$p" >/dev/null; done
	wait
) 2>&1
eq "churning processes: stderr stays clean" "$err" ""

# --- one ss for everything -----------------------------------------------------------
mkdir -p "$T/ssbin"
cat >"$T/ssbin/ss" <<EOF
#!/bin/sh
cat "$T/ss.txt"
exit \$(cat "$T/ss.rc")
EOF
chmod +x "$T/ssbin/ss"
scan() { # RC, socket lines on stdin -> SS_*
	cat >"$T/ss.txt"
	echo "$1" >"$T/ss.rc"
	SS_STATE=""
	local PATH=$T/ssbin:$PATH
	ss_scan_load || true
}
scan 0 <<'EOF'
udp   UNCONN 0      0      127.0.0.53%lo:53    0.0.0.0:* users:(("systemd-resolve",pid=571,fd=13)) skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d0)
tcp   LISTEN 0      4096   127.0.0.53%lo:53    0.0.0.0:* users:(("systemd-resolve",pid=571,fd=14))
EOF
eq "port 53 owner: no stray quote" "$SS_P53" "systemd-resolve"
scan 0 <<'EOF'
udp   UNCONN 0      0      127.0.0.53%lo:53    0.0.0.0:* users:(("systemd-resolve",pid=571,fd=13)) skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d0)
udp   UNCONN 0      0          127.0.0.1:53    0.0.0.0:* users:(("dnsmasq",pid=9,fd=4),("dnsmasq",pid=10,fd=4)) skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d7)
udp   UNCONN 0      0               [::]:443      [::]:* users:(("xray-linux-amd6",pid=20,fd=9)) skmem:(r0,rb1048576,t0,tb212992,f0,w0,o0,bl0,d597)
udp   ESTAB  0      0         10.0.0.1:5353 10.0.0.2:53 users:(("other",pid=30,fd=9)) skmem:(r0,rb1,t0,tb1,f0,w0,o0,bl0,d1)
tcp   LISTEN 0      4096         0.0.0.0:443   0.0.0.0:* users:(("xray-linux-amd6",pid=20,fd=3)) skmem:(r0) bbr cwnd:10
tcp   ESTAB  0      0          10.0.0.1:443   1.1.1.1:9 users:(("xray-linux-amd6",pid=20,fd=4)) skmem:(r0) bbr rto:204 rtt:80.5/10 rcv_rtt:900 minrtt:1
tcp   ESTAB  0      0          10.0.0.1:443   1.1.1.1:8 users:(("xray-linux-amd6",pid=20,fd=5),("xray-linux-amd6",pid=20,fd=6)) skmem:(r0) bbr rto:204 rtt:9/1 minrtt:1
tcp   ESTAB  0      0          10.0.0.1:443   1.1.1.1:7 users:(("nginx",pid=40,fd=5),("nginx",pid=41,fd=5)) skmem:(r0) bbr rto:204 rtt:100/1 minrtt:1
tcp   ESTAB  0      0          10.0.0.1:443   1.1.1.1:6 skmem:(r0) bbr rto:204 rtt:20.25/1 minrtt:1
EOF
eq "several owners, each once, in order" "$SS_P53" "systemd-resolve dnsmasq"
eq "connections per process, forked workers counted each" "$SS_STATE $(pid_estab 20) $(pid_estab 40) $(pid_estab 41) $(pid_estab 99)" "ok 2 1 1 0"
eq "RTT: number, median, p90; not rcv_rtt or minrtt" "$SS_RTT" "4 20.25 80.5"
eq "UDP sockets by drops" "$(printf '%s;' "${SS_UDP_TOP[@]}")" "597 xray-linux-amd6 1048576 443;7 dnsmasq 212992 53;1 other 1 5353;"
scan 0 <<<'udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:*'
eq "no owner info (container)" "$SS_P53/$SS_P53_ANON" "/1"
scan 1 <<<'tcp ESTAB 0 0 10.0.0.1:443 1.1.1.1:9 users:(("xray",pid=20,fd=4)) rtt:80/1'
eq "ss failed: no numbers instead of wrong ones" "$SS_STATE $(pid_estab 20)" "failed ?"
scan 124 </dev/null
eq "ss was stopped: said so" "$SS_STATE" "timed out"
SS_STATE=""

# --- one systemctl for all units: an answer goes to the unit it names -----------------
cat >"$T/ssbin/systemctl" <<'EOF'
#!/bin/sh
# show UNIT...: stops at a template, like systemctl; "bhalias" is bh1's other name
shift
first=1
for u; do
	case "$u" in
	-*) break ;;
	*@.service) echo "Unit name $u is neither a valid invocation ID nor unit name." >&2; exit 1 ;;
	esac
	[ "$first" = 1 ] || echo
	first=0
	id=$u
	[ "$u" != bhalias.service ] || id=bh1.service
	n=$(echo "$id" | tr -dc 0-9)
	printf 'Id=%s\nNames=%s bhx%s.service\nMainPID=10%s\nActiveState=active\nExecStart={ path=/b ; argv[]=/b -c /etc/bh%s.toml ; pid=1 }\n' "$id" "$id$([ "$id" = "$u" ] || echo " $u")" "$n" "$n" "$n"
done
EOF
chmod +x "$T/ssbin/systemctl"
props=$(
	has_systemd() { return 0; }
	PATH=$T/ssbin:$PATH AUDIT_CUT="" BH=()
	bh_unit_props bh1.service bh2.service bhtpl@.service bh3.service bhalias.service
	for u in bh1 bh2 bhtpl@ bh3 bhalias; do echo "$u:${BH[$u.service/pid]:-none}:${BH[$u.service/argv]:-none}"; done
)
eq "units: each its own PID, with a template in the list" "$props" "bh1:101:/b -c /etc/bh1.toml
bh2:102:/b -c /etc/bh2.toml
bhtpl@:none:none
bh3:103:/b -c /etc/bh3.toml
bhalias:101:/b -c /etc/bh1.toml"

# --- numbers without a process each: the same as the awk they replaced ---------------
RANDOM=7 bad=0 n=0
rnd() { case $((RANDOM % 6)) in 0) REPLY=0 ;; 1) REPLY=$((RANDOM % 100)).$((RANDOM % 10)) ;; 2) REPLY=$((RANDOM * RANDOM)) ;; 3) REPLY=-$((RANDOM % 50)).$((RANDOM % 100)) ;; 4) REPLY=0.$((RANDOM % 100000)) ;; 5) REPLY=$((RANDOM * RANDOM * RANDOM)) ;; esac; }
for _ in $(seq 400); do
	rnd
	a=$REPLY
	rnd
	b=$REPLY
	for op in / "*" + -; do r_calc 3 "$a" "$op" "$b" && echo "$a $op $b $REPLY"; done
	for op in ">" ">=" "<" "<=" "=="; do if fcmp "$a" "$op" "$b"; then echo "$a $op $b 1"; else echo "$a $op $b 0"; fi; done
done >"$T/num"
eq "r_calc and fcmp agree with awk" "$(awk '
	$2 == "/" { w = ($3 + 0 == 0) ? 0 : $1 / $3 } $2 == "*" { w = $1 * $3 } $2 == "+" { w = $1 + $3 } $2 == "-" { w = $1 - $3 }
	$2 == ">" { w = $1 + 0 > $3 + 0 } $2 == ">=" { w = $1 + 0 >= $3 + 0 } $2 == "<" { w = $1 + 0 < $3 + 0 } $2 == "<=" { w = $1 + 0 <= $3 + 0 } $2 == "==" { w = $1 + 0 == $3 + 0 }
	{ n++; d = $4 - w; if (d < 0) d = -d; e = w < 0 ? -w : w; if (d > 0.00051 + e * 1e-14) bad++ } END { print n, bad + 0 }' "$T/num")" "3600 0"
eq "percent, rounding, not a number" "$(fpct 1 3) $(fpct 1 0) $(fround 2.5) $(fround -0.4) $(fcalc 1 1e3 / 4)" "33.3 0.0 3 0 250.0"
eq "human_bytes" "$(human_bytes 1023) $(human_bytes 5376) $(human_bytes 1073741824) $(human_bytes 0)" "1023 B 5.2 KiB 1.0 GiB 0 B"

# --- multi-queue TUN: one name per interface, not per queue fd ----------------------
if [[ $EUID -eq 0 && -c /dev/net/tun ]] && have python3; then
	python3 -I - "$T/tun.ready" <<'PY' &
import fcntl, os, struct, sys, time
TUNSETIFF, IFF_TUN, IFF_NO_PI, IFF_MULTI_QUEUE = 0x400454ca, 0x0001, 0x1000, 0x0100
fds = []
try:
    for _ in range(3):
        fd = os.open("/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", b"qzmq0", IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE))
        fds.append(fd)
except OSError:
    pass
open(sys.argv[1], "w").write(str(len(fds)))
time.sleep(20)
PY
	tp=$!
	for _ in $(seq 1 50); do [[ -s "$T/tun.ready" ]] && break; sleep 0.1; done
	if [[ "$(cat "$T/tun.ready" 2>/dev/null)" == 3 ]]; then
		eq "multi-queue TUN (3 queue fds): listed once" "$(mx_pid_tun_ifaces "$tp" | tr '\n' ' ')" "qzmq0 "
	else
		printf 'SKIP multi-queue TUN test (kernel refused IFF_MULTI_QUEUE here)\n'
	fi
	kill "$tp" 2>/dev/null || true
	wait "$tp" 2>/dev/null || true
else
	printf 'SKIP multi-queue TUN test (needs root, /dev/net/tun, python3)\n'
fi

# --- --apply --detach forwards every option (with its value) to the unit -----------
ap_fwd=$(
	_ap_detached() { printf '%s|' "$@"; }
	apply_main --detach --skip kernel,dns --no-baseline --mss-clamp --yes
)
eq "--apply --detach: options and values forwarded, --detach dropped" "$ap_fwd" "--skip|kernel,dns|--no-baseline|--mss-clamp|--yes|"

# --- v1.0.4: --apply ends with rc 1 after a module rollback, no ERR-trap report ---
# (Ubuntu 26.04: "ERROR unexpected failure (rc=1) near line 173: ((failed == 0))")
# no `|| ...` around the substitution: a conditional context mutes ERR inside
ap_err=$(
	set +e -E
	errs=""
	trap 'case "$BASH_COMMAND" in return*) ;; *) errs+="$LINENO:$BASH_COMMAND;" ;; esac' ERR
	require_root() { :; }
	qz_enable_file_log() { :; }
	qz_lock_acquire() { :; }
	qz_confirm() { return 0; }
	_ap_summary() { :; }
	# shellcheck disable=SC2031  # apply_main sets it in the step's own subshell
	qz_module_run() { printf 'rolledback 20261215-000000\n' >"$QZOP_RUN_RESULT_FILE"; return 1; }
	QZ_APPLY_STEPS=(kernel)
	QZ_MOD_STATUS[kernel]=ready
	# a plain call, as qzop's dispatcher makes it (a || context would mute ERR)
	apply_main --yes --no-baseline >/dev/null 2>&1
	rc=$?
	printf '%s|%s' "$rc" "$errs"
)
eq "--apply after a module rollback: rc 1, the ERR trap never fires" "$ap_err" "1|"
ap_err=$(
	set +e -E
	errs=""
	trap 'case "$BASH_COMMAND" in return*) ;; *) errs+="$LINENO:$BASH_COMMAND;" ;; esac' ERR
	require_root() { :; }
	qz_enable_file_log() { :; }
	qz_lock_acquire() { :; }
	qz_confirm() { return 0; }
	_ap_summary() { :; }
	# shellcheck disable=SC2031  # apply_main sets it in the step's own subshell
	qz_module_run() { printf 'applied 20261215-000000\n' >"$QZOP_RUN_RESULT_FILE"; }
	QZ_APPLY_STEPS=(kernel)
	QZ_MOD_STATUS[kernel]=ready
	# a plain call, as qzop's dispatcher makes it (a || context would mute ERR)
	apply_main --yes --no-baseline >/dev/null 2>&1
	rc=$?
	printf '%s|%s' "$rc" "$errs"
)
eq "--apply, every module applied: rc 0" "$ap_err" "0|"

# --- v1.0.3: the MSS clamp mode reaches the backhaul step --------------------------
eq "--apply: auto MSS clamp by default (no flag forwarded)" "$(AP_MSS=auto; _ap_args_for backhaul | tr '\n' ' ')" ""
eq "--apply --mss-clamp: forwarded" "$(AP_MSS=1; _ap_args_for backhaul | tr '\n' ' ')" "--mss-clamp "
eq "--apply --no-mss-clamp: forwarded" "$(AP_MSS=0; _ap_args_for backhaul | tr '\n' ' ')" "--no-mss-clamp "
eq "--apply: other steps get no MSS flag" "$(AP_MSS=0; _ap_args_for dns | tr '\n' ' ')" ""

# --- qzop --status on a terminal returns ---------------------------------------------
if have script && [[ $EUID -eq 0 ]]; then
	rc=0
	timeout 120 script -qec "$REPO/qzop --status --no-color" /dev/null >"$T/status.out" 2>&1 || rc=$?
	eq "--status on a tty prints once and exits 0 (chainable with &&)" "$rc" 0
	yes_ "--status printed the dashboard" grep -q 'qzop' "$T/status.out"
	rc=0
	timeout 15 script -qec "$REPO/qzop --status --watch --interval 5 --no-color" /dev/null >/dev/null 2>&1 || rc=$?
	eq "--status --watch keeps refreshing (until stopped)" "$rc" 124
else
	printf 'SKIP --status tty tests (needs root and script(1))\n'
fi

# --- v2.1.0: keys typed while waiting for the lock are not the answer ----------
# A real terminal: another run holds the lock, EARLY is typed during the wait,
# LATE once the question is on the screen.
cat >"$T/ask.sh" <<'EOF'
set -euo pipefail
source "$REPO/lib/common.sh"
QZOP_LOCK_FILE=$1
exec 9<>"$1"
flock 9
echo "$$" >"$1"
(exec sleep 2) &
exec 9>&-
qz_lock_acquire
qz_confirm "Go?" && echo "=> yes" || echo "=> no"
EOF
cat >"$T/ask.py" <<'EOF'
import os, pty, select, sys, time
script, lock, early, late = sys.argv[1:5]
pid, fd = pty.fork()
if pid == 0:
    os.execvp("bash", ["bash", script, lock])
out, sent, end = b"", 0, time.time() + 30
while time.time() < end:
    if select.select([fd], [], [], 0.1)[0]:
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        if not data:
            break
        out += data
    if sent == 0 and b"waiting up to" in out:
        os.write(fd, early.encode())
        sent = 1
    elif sent == 1 and b"[y/N]" in out:
        time.sleep(0.3)
        os.write(fd, late.encode())
        sent = 2
os.waitpid(pid, 0)
print("%d%s" % (sent, "yes" if b"=> yes" in out else "no" if b"=> no" in out else "?"))
EOF
if have python3 && have flock; then
	ask() { REPO=$REPO QZOP_ASSUME_YES=0 timeout 40 python3 -I "$T/ask.py" "$T/ask.sh" "$T/ask.lock" "$1" "$2" 2>&1; }
	eq "prompt after a lock wait: y" "$(ask '' $'y\n')" 2yes
	eq "prompt after a lock wait: an early y is not added to the answer" "$(ask y $'y\n')" 2yes
	eq "prompt after a lock wait: an early Enter is not a no" "$(ask $'\n\n' $'y\n')" 2yes
	eq "prompt after a lock wait: an early y + Enter is not a yes" "$(ask $'y\n' $'n\n')" 2no
	eq "prompt after a lock wait: just Enter is still no" "$(ask '' $'\n')" 2no
else
	printf 'SKIP prompt tests (need python3 and flock)\n'
fi

# --- v1.0.5: the audit starts from zero every time ---------------------------
if [[ $EUID -eq 0 ]]; then
	ac=$(
		audit_collect 1 >/dev/null 2>&1
		n1=${#FINDINGS[@]}
		audit_collect 1 >/dev/null 2>&1
		audit_collect 1 >/dev/null 2>&1
		dup=$(printf '%s\n' "${FINDINGS[@]}" | sort | uniq -d | wc -l)
		echo "$((${#FINDINGS[@]} < n1 + 3)) $dup"
	)
	eq "audit_collect x3: findings do not pile up, no duplicates" "$ac" "1 0"
fi

# --- v1.0.5: scoped rollback, truthful result ---------------------------------
# shellcheck disable=SC2317,SC2329,SC2030  # stubs called by the runner under test
(
	set +e
	require_root() { :; }
	qz_lock_acquire() { :; }
	qz_confirm() { return 0; }
	bk_collect_roots() { printf 'auto\t/etc/hosts\t-\n'; }
	backup_create() { cp -- "$2" "$T/m.roots"; cp -- "$3" "$T/m.scope"; QZOP_LAST_SNAPSHOT=20261224-000000; }
	rollback_main() { printf '%s\n' "$*" >>"$T/m.rb"; return "$rbrc"; }
	mt_backup_roots() { printf 'auto\t/etc/mt.conf\t-\nunit\tmt.service\t-\n'; }
	mt_rollback_scope() { printf 'sysctl\tvm.swappiness\n'; }
	mt_plan() { return 0; }
	mt_apply() { QZ_MOD_XUI_WRITTEN=$xui QZ_MOD_PARTIAL=$part; return "$arc"; }
	mt_verify() { return 0; }
	QZ_MOD_STATUS[mt]=ready QZ_MOD_PHASE[mt]=9 QZ_MOD_FLAG[mt]=--mt
	run() { # APPLY_RC ROLLBACK_RC XUI PARTIAL -> "rc|result|rollback args"
		arc=$1 rbrc=$2 xui=$3 part=$4
		: >"$T/m.rb"
		QZOP_RUN_RESULT_FILE="$T/m.res" qz_module_run mt --yes >/dev/null 2>&1
		echo "$?|$(cut -d' ' -f1 "$T/m.res")|$(cat "$T/m.rb")"
	}
	run 0 0 0 ""
	run 1 0 0 ""
	run 1 0 1 ""
	run 1 1 0 ""
	run 0 0 0 "b.service: put back"
) >"$T/m.out" 2>&1 || true
eq "runner: applied" "$(sed -n 1p "$T/m.out")" "0|applied|"
eq "runner: failure rolls back without --include-db" "$(sed -n 2p "$T/m.out")" "1|rolledback|20261224-000000"
eq "runner: --include-db only after the module wrote x-ui.db" "$(sed -n 3p "$T/m.out")" "1|rolledback|20261224-000000 --include-db"
eq "runner: a failed rollback is not called 'rolledback'" "$(sed -n 4p "$T/m.out")" "1|rollback-failed|20261224-000000"
eq "runner: partial: rc 1, no rollback" "$(sed -n 5p "$T/m.out")" "1|partial|"
eq "scope.tsv: the module's roots and keys only" "$(cat "$T/m.scope" 2>/dev/null)" $'root\tauto\t/etc/mt.conf\t-\nroot\tunit\tmt.service\t-\nsysctl\tvm.swappiness'

# rollback plan: scope, and persisted values over drifted ones
(
	mkdir -p "$T/sn/files/etc/sysctl.d"
	printf '# x\nnet.core.rmem_max = 33554432\n' >"$T/sn/files/etc/sysctl.d/99-qzop-net.conf"
	printf 'net.core.rmem_max = 268435456\nvm.swappiness = 60\nnet.ipv4.tcp_fin_timeout = 60\n' >"$T/sn/sysctl.conf"
	_bk_sysctl_dump() { printf 'net.core.rmem_max = 67108864\nvm.swappiness = 10\nnet.ipv4.tcp_fin_timeout = 15\n'; }
	RB_SCOPED=1 RB_SC_ROOTS=(/etc/a) RB_SC_KEY=([vm.swappiness]=1)
	_rb_plan_sysctl "$T/sn/sysctl.conf" "$T/sn/files/etc/sysctl.d"
	echo "${RB_SYSCTL_KEYS[*]}=${RB_SYSCTL_VALS[*]}"
	RB_SC_KEY=()
	_rb_plan_sysctl "$T/sn/sysctl.conf" "$T/sn/files/etc/sysctl.d"
	echo "${#RB_SYSCTL_KEYS[@]}"
	RB_SC_KEY=([net.core.rmem_max]=1)
	_rb_plan_sysctl "$T/sn/sysctl.conf" "$T/sn/files/etc/sysctl.d"
	echo "${RB_SYSCTL_KEYS[*]}=${RB_SYSCTL_VALS[*]}"
	# a directory that did not exist: only the module's file goes, a file of
	# another module in it stays
	QZOP_BACKUP_ROOT=$T/bk
	mkdir -p "$T/bk/s1" "$T/live/new.d"
	: >"$T/live/new.d/99-qzop-mine.conf"
	: >"$T/live/new.d/99-qzop-other.conf"
	printf 'absent\t%s\t-\t-\t-\t-\t0\t-\t-\n' "$T/live/new.d" >"$T/bk/s1/manifest.tsv"
	RB_SC_ROOTS=("$T/live/new.d/99-qzop-mine.conf") RB_SC_KEY=() RB_SC_UNITS=""
	_rb_plan s1
	for i in "${!RB_ACT[@]}"; do echo "${RB_ACT[i]}:${RB_PATH[i]##*/}"; done
	RB_SC_ROOTS=(/etc/a)
	_rb_in_scope /etc/a/b && echo in
	_rb_in_scope /etc/ab || echo out
) >"$T/rb.out" 2>&1 || true
eq "rollback plan: only the module's sysctl keys" "$(sed -n 1p "$T/rb.out")" "vm.swappiness=60"
eq "rollback plan: a module without sysctls touches none" "$(sed -n 2p "$T/rb.out")" 0
eq "rollback plan: 268 MiB drift in the snapshot -> the persisted value" "$(sed -n 3p "$T/rb.out")" "net.core.rmem_max=33554432"
eq "rollback plan: path scope" "$(sed -n 6,7p "$T/rb.out" | tr '\n' ' ')" "in out "
eq "rollback plan: new directory, the module's own file only" "$(sed -n 4,5p "$T/rb.out" | tr '\n' ' ')" "remove:99-qzop-mine.conf rmdir-if-empty:new.d "
eq "snapshot roots: x-ui's generated config.json is not among them" "$(bk_collect_roots 2>/dev/null | grep -c 'x-ui/bin/config\.json' || true)" 0

printf '\nruntime unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

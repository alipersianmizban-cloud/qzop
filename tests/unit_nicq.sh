#!/usr/bin/env bash
#
# Unit tests for v2.2.0: RX queues of a vmxnet3 NIC (lib/nicq.sh) and the opt-in
# ring change (modules/25-nicring.sh): evidence, sizes, gates, the texts of the
# scripts and rules it writes, who may confirm. With a fake ethtool and a fake
# /proc. The same on a real interface with real timers, lost addresses and a
# dead sshd: tests/test_systemd.sh nicring. Touches nothing outside a temp dir.
#
# shellcheck disable=SC2034,SC2153,SC2154,SC2317,SC2329,SC2030,SC2031,SC2016  # globals and stubs used by sourced code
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

export QZOP_HOME=$REPO NO_COLOR=1
export QZOP_KZ_ROOT=$T/root QZOP_RA_ROOT=$T/root QZOP_NR_ROOT=$T/nr QZOP_TEST_PROC=$T/proc
export QZOP_BACKUP_ROOT=$T/backups QZOP_LOG_DIR=$T/log QZOP_LOCK_FILE=$T/lock QZOP_KSTATE_LOCK=$T/klock
export QZOP_GD_STATE_DIR=$T/state QZOP_NQ_SAMPLES=$T/nicq.tsv QZOP_TEST_NICQ=lo
export PATH="$T/bin:$PATH"
mkdir -p "$T/root/etc/sysctl.d" "$T/root/var/lib/qzop" "$T/nr/run" "$T/nr/etc/udev/rules.d" "$T/nr/etc/qzop" "$T/proc/irq/58" "$T/proc/irq/57" "$T/bin" "$T/log" "$T/state"
for f in common metrics nicq reassert profiler backup compare modules apply converge json telemetry status; do
	# shellcheck source=/dev/null
	source "$REPO/lib/$f.sh"
done
qz_modules_load
qz_init_colors
QZOP_QUIET=1

# ---------------------------------------------------------------------------
# Per-queue numbers and their verdict
# ---------------------------------------------------------------------------
echo 0 >"$T/proc/irq/57/effective_affinity_list"
echo 2 >"$T/proc/irq/58/effective_affinity_list"
eth() { # PKT0 OOB0 PKT1 OOB1 [ALLOC_FAIL1]
	printf '     Tx Queue#: 0\n       ucast pkts tx: 9\n       ring full: 3\n     Tx Queue#: 1\n       ring full: 4\n'
	printf '     Rx Queue#: 0\n       LRO pkts rx: 1000\n       ucast pkts rx: %s\n       mcast pkts rx: 0\n       pkts rx OOB: %s\n     rx buf alloc fail: 0\n' "$(($1 - 1000))" "$2"
	printf '     Rx Queue#: 1\n       ucast pkts rx: %s\n       pkts rx OOB: %s\n     rx buf alloc fail: %s\n     tx timeout count: 0\n' "$3" "$4" "${5:-0}"
}
calc() { # OOB_BEFORE OOB_AFTER "cpu2 line" [samples] [ALLOC_FAIL]
	{
		printf '@eth 0\n'
		eth 5000 5 100000 "$1"
		printf '@eth 1\n'
		eth 5600 5 389800 "$2" "${5:-0}"
		printf '@stat 0\ncpu 1\ncpu0 0 0 0 0 0 0 0 0\ncpu2 100 0 0 0 0 0 0 0\n@stat 1\ncpu0 10 0 0 90 0 0 0 0\n%s\n' "$3"
		printf '@irq\n   CPU0\n 57: 1 ens160-rxtx-0\n 58: 5 ens160-rxtx-1\n 59: 5 ens160-event-2\n@old\n%s\n' "${4:-}"
	} | nq_calc ens160 60 "b 100000" "$T/proc"
}
net11=$(calc 700 911 "cpu2 120 0 14 43 0 0 23 0")
eq "queue 1: 4830 pkt/s, 211 lost, its own CPU" "$(sed -n 2p <<<"$net11")" "1 4830 211 0 2 23 43 0 389800 911 - -"
eq "queue 0: LRO + unicast, CPU 0" "$(sed -n 1p <<<"$net11")" "0 10 0 0 0 0 90 0 5600 5 - -"
eq "idle CPU + loss = bursts, a ring" "$(tail -n1 <<<"$net11")" "sum ring 1 0 211 0 0"
eq "no time left on that CPU = RPS" "$(calc 700 911 "cpu2 104 0 0 4 0 0 92 0" | tail -n1)" "sum rps 1 0 211 0 0"
eq "the hypervisor does not run it = steal" "$(calc 700 911 "cpu2 110 0 0 40 0 0 20 30" | tail -n1)" "sum steal 1 0 211 0 0"
eq "buffers could not be allocated = memory" "$(calc 700 911 "cpu2 110 0 0 90 0 0 0 0" "" 9 | tail -n1)" "sum memory 1 0 211 9 0"
eq "one packet is a blip" "$(calc 910 911 "cpu2 110 0 0 90 0 0 0 0" | tail -n1)" "sum none 1 0 1 0 0"
eq "1.2 million long ago and none now: nothing" "$(calc 1200000 1200000 "cpu2 110 0 0 90 0 0 0 0" | tail -n1)" "sum none - 0 0 0 0"
s_old="b 90000 1 ens160 1024 0:500:5,1:50000:300
b 95000 1 ens160 1024 0:900:5,1:90000:30300"
eq "quiet now, 30 000 lost two hours ago: counts" "$(calc 30300 30300 "cpu2 110 0 0 90 0 0 0 0" "$s_old" | tail -n1)" "sum ring 1 10000 0 0 0"
eq "... and per queue" "$(calc 30300 30300 "cpu2 110 0 0 90 0 0 0 0" "$s_old" | sed -n 2p | cut -d' ' -f11-)" "339800 30000"
eq "another boot's samples do not count" "$(calc 30300 30300 "cpu2 110 0 0 90 0 0 0 0" "${s_old//b /x }" | tail -n1)" "sum none - 0 0 0 0"
eq "what was lost with another ring size does not count" "$(calc 30300 30300 "cpu2 110 0 0 90 0 0 0 0" "$s_old
b 99000 1 ens160 2048 0:900:5,1:90000:30300" | tail -n1)" "sum none - 1000 0 0 0"
eq "more than 10 h ago: not recent" "$(calc 30300 30300 "cpu2 110 0 0 90 0 0 0 0" "b 1000 1 ens160 1024 0:500:5,1:500:3
b 50000 1 ens160 1024 0:900:5,1:90000:30300" | tail -n1)" "sum none - 0 0 0 0"
eq "a counter that began again is no loss" "$(calc 911 3 "cpu2 110 0 0 90 0 0 0 0" | tail -n1)" "sum none - 0 0 0 0"
eq "per million" "$(nq_ppm 211 289800)" 728
NQ_WIN=60 NQ_SECS=10000
eq "a queue in words" "$(nq_line "1 4830 211 0 2 23 43 0 389800 911 339800 611")" \
	"q1      4830 pkt/s  lost 211 (728 per million), 611 in 3 h (1795 per million)  cpu2: softirq 23% idle 43% steal 0%"

# before / after: a day of samples every half hour, the ring doubled at 200000
day() { # LOSS_BEFORE LOSS_AFTER (per half hour, of 1 000 000 packets)
	awk -v a="$1" -v b="$2" 'BEGIN {
		for (t = 100000; t <= 199000; t += 1800) { p += 1000000; o += a; printf "b %d 1 ens160 1024 0:10:0,1:%d:%d\n", t, p, o }
		for (t = 200000; t <= 286400; t += 1800) { p += 1000000; o += b; printf "b %d 1 ens160 2048 0:10:0,1:%d:%d\n", t, p, o }
	}'
}
eq "compare: 800 -> 40 per million, the same hours" "$(day 800 40 | nq_compare ens160 200000 286400 | cut -d' ' -f1-3,6)" "1 799 40 same"
no_ "compare: nothing from after the change yet" nq_compare ens160 300000 300100 <<<"$(day 800 40)" >/dev/null
no_ "compare: no samples" nq_compare ens160 1 2 </dev/null >/dev/null

# ---------------------------------------------------------------------------
# Ring change: pure functions
# ---------------------------------------------------------------------------
g1024=$(printf 'Ring parameters for ens160:\nPre-set maximums:\nRX:\t\t4096\nRX Mini:\t2048\nRX Jumbo:\t4096\nTX:\t\t4096\nCurrent hardware settings:\nRX:\t\t1024\nRX Mini:\t128\nRX Jumbo:\t512\nTX:\t\t512\n')
eq "rings: vmxnet3's ethtool -g" "$(nr_rings <<<"$g1024")" "1024 512 4096 4096"
no_ "rings: n/a values" nr_rings <<<$'Pre-set maximums:\nRX: n/a\nTX: n/a\nCurrent hardware settings:\nRX: n/a\nTX: n/a'
eq "target: doubling" "$(nr_target 1024 4096)" 2048
eq "target: asked" "$(nr_target 1024 4096 4096)" 4096
eq "target: never over the maximum" "$(nr_target 1024 4096 9000)" 4096
eq "target: odd sizes round down" "$(nr_target 1024 4096 3000)" 2048
eq "target: at the maximum = nothing" "$(nr_target 4096 4096)" ""
eq "target: never smaller" "$(nr_target 1024 4096 512)" ""
D=86400
yes_ "2 GiB: 2048 by itself" nr_small_ok 2048 1024 "" 0 0 "$D"
no_ "2 GiB: 4096 not by itself" nr_small_ok 4096 2048 "" 2048 1 "$((9 * D))" >/dev/null
no_ "2 GiB: 4096 not from 1024" nr_small_ok 4096 1024 4096 0 0 "$((9 * D))" >/dev/null
no_ "2 GiB: 4096 not from an unconfirmed 2048" nr_small_ok 4096 2048 4096 0 0 "$((9 * D))" >/dev/null
no_ "2 GiB: 4096 not after 23 h" nr_small_ok 4096 2048 4096 2048 1000 "$((1000 + D - 3600))" >/dev/null
yes_ "2 GiB: 4096 when asked, a day after a confirmed 2048" nr_small_ok 4096 2048 4096 2048 1000 "$((1000 + D))"
yes_ "RAM: 1024 more x 8 queues of 1 GiB available" nr_ram_ok 1024 8 1000000 0 >/dev/null
no_ "RAM: 3072 more x 8 queues on a 956 MiB host" nr_ram_ok 3072 8 400000 0 >/dev/null
no_ "RAM: 256 MiB must stay" nr_ram_ok 1024 4 270000 0 >/dev/null
no_ "RAM: the same while allocations fail" nr_ram_ok 1024 8 300000 1 >/dev/null
buddy() { printf 'Node 0, zone      DMA      1      1      1      1      1      1      1      1      1      1      9\nNode 0, zone    DMA32   900    800    700    600    500    400   %s\n' "$*"; }
yes_ "memory in one piece: net11 (104 32 2 52 9), 8 queues" nr_contig_ok 2048 8 <<<"$(buddy 104 32 2 52 9)" >/dev/null
eq "... in blocks of 256 KiB" "$(buddy 104 32 2 52 9 | nr_contig_ok 2048 8)" "736 free blocks of 256 KiB, 32 wanted"
no_ "memory in one piece: nothing above 128 KiB" nr_contig_ok 2048 8 <<<"$(buddy 0 0 0 0 0)" >/dev/null
no_ "memory in one piece: 3 blocks for 8 queues" nr_contig_ok 2048 8 <<<"$(buddy 3 0 0 0 0)" >/dev/null
no_ "memory in one piece: 4096 needs 512 KiB, 256 is no use" nr_contig_ok 4096 8 <<<"$(buddy 500 0 0 0 0)" >/dev/null
no_ "memory in one piece: unknown = no" nr_contig_ok 2048 8 </dev/null >/dev/null

judge() { nr_loss_judge "$@" | cut -f1; }
SAMP=$T/net.tsv
: >"$SAMP"
eq "judge: 1 packet in 5 s is a blip (v2.1.0 said raise)" "$(judge 7 ens160 1 5 "b 100000 90000 900" "$SAMP")" ok
eq "judge: 1.2 million since boot, none now (v2.1.0 said raise)" "$(judge 7 ens160 0 5 "b 100000 90000 1200000" "$SAMP")" ok
eq "judge: 20 in 5 s" "$(judge 7 ens160 20 5 "b 100000 90000 900" "$SAMP")" raise
printf 'b 96400 1 ens160 0 1 1000 0 0\nb 97000 1 ens160 0 1 4000 0 0\nb 97060 1 udp 1 0 0 0 0\n' >"$SAMP"
eq "judge: quiet now, 5/s an hour ago (net01)" "$(judge 7 ens160 0 5 "b 100000 90000 4000" "$SAMP")" raise
eq "judge: ... before the last ring change: does not count" "$(judge 7 ens160 0 5 "b 100000 90000 4000" "$SAMP" 98000)" ok
eq "judge: ... in another boot: does not count" "$(judge 7 ens160 0 5 "c 100000 90000 4000" "$SAMP")" ok
eq "judge: ... another counter" "$(judge 9 ens160 0 5 "b 100000 90000 0" "$SAMP")" ok
eq "judge: evidence in words" "$(nr_loss_judge 7 ens160 0 5 "b 100000 90000 4000" "$SAMP" | cut -f2)" "0 in 5 s now, 3000 in the last 1.0 h (at most 5.0/s), 4000 since the driver counts"

indir() { printf 'RX flow hash indirection table for ens160 with 4 RX ring(s):\n    0:      0     1     2     3     0     1     2     3\n    8:      %s\nRSS hash key:\n11:22\nRSS hash function:\n    toeplitz: on\n' "$1"; }
no_ "RSS table: the driver's own" nr_indir_custom 4 <<<"$(indir "0     1     2     3     0     1     2     3")"
yes_ "RSS table: set by hand" nr_indir_custom 4 <<<"$(indir "2     2     2     3     0     1     2     3")"

eq "routes: what 'ip route replace' takes back" "$(printf '%s\n' 'default via 10.0.0.1 proto dhcp src 10.0.0.5 metric 100 linkdown' '10.0.0.0/24 proto kernel scope link src 10.0.0.5' 'default via 10.0.0.9 table 200 onlink' 'local 10.0.0.5 table local proto kernel scope host src 10.0.0.5' 'default via fe80::1 proto ra metric 1024 expires 1700sec' 'fe80::/64 proto kernel metric 256' | nr_routes_clean)" "default via 10.0.0.1 proto dhcp src 10.0.0.5 metric 100
default via 10.0.0.9 table 200 onlink"
eq "addresses: what 'ip addr replace' takes back" "$(nr_addrs <<'EOF'
2: ens160    inet 192.0.2.5/24 brd 192.0.2.255 scope global ens160\       valid_lft forever preferred_lft forever
2: ens160    inet 192.0.2.6/24 metric 100 brd 192.0.2.255 scope global secondary dynamic ens160\       valid_lft 3000sec preferred_lft 3000sec
2: ens160    inet 10.9.9.1 peer 10.9.9.2/32 scope global ens160:1\       valid_lft forever preferred_lft forever
2: ens160    inet6 2001:db8::5/64 scope global \       valid_lft forever preferred_lft forever
2: ens160    inet6 2001:db8::aaaa/64 scope global dynamic mngtmpaddr noprefixroute \       valid_lft 86000sec preferred_lft 14000sec
2: ens160    inet6 fe80::250:56ff:feaa:bbcc/64 scope link \       valid_lft forever preferred_lft forever
EOF
)" "192.0.2.5/24 brd 192.0.2.255 scope global
192.0.2.6/24 metric 100 brd 192.0.2.255 scope global valid_lft 3000 preferred_lft 3000
10.9.9.1 peer 10.9.9.2/32 scope global label ens160:1
2001:db8::5/64 scope global nodad"

rule=$(nr_rule ens160 vmxnet3 00:50:56:aa:bb:cc 2048 512 20261225-1 512 1024 /usr/sbin/ethtool 1700000000 8)
eq "udev rule: only on add, driver + MAC, udev's own \$name, the boot check" "$(tail -n1 <<<"$rule")" 'ACTION=="add", SUBSYSTEM=="net", DRIVERS=="vmxnet3", ATTR{address}=="00:50:56:aa:bb:cc", RUN+="/usr/sbin/ethtool -G $name rx 2048 tx 512", TAG+="systemd", ENV{SYSTEMD_WANTS}+="qzop-nicring-boot.service"'
eq "udev rule: what v1.2.0 to v2.1.0 read in it" "$(sed -n 's/^# qzop-ring: dev=\([^ ]*\) .*before=\([0-9]*\)$/\1 \2/p' <<<"$rule")" "ens160 1024"
eq "udev rule: what came before" "$(for k in before_tx snapshot at rxq; do nr_meta "$k" <<<"$rule"; done | paste -sd/)" 512/20261225-1/1700000000/8

eq "tunnel services: in whatever order systemctl prints" "$(nr_unit_pids <<<$'MainPID=12\nId=backhaul-a.service\n\nId=rtun.service\nMainPID=0')" $'backhaul-a.service 12\nrtun.service 0'

# ---------------------------------------------------------------------------
# Who may confirm
# ---------------------------------------------------------------------------
proc() { # PID COMM PPID START
	mkdir -p "$T/proc/$1"
	printf '%s (%s) S %s 1 1 0 -1 4194560 1 1 1 1 1 1 1 1 20 0 1 0 %s 1 1\n' "$1" "$2" "$3" "$4" >"$T/proc/$1/stat"
}
proc 10 sshd 1 100
proc 20 sshd-session 10 5000
proc 21 bash 20 5010
proc 22 sudo 21 5020
proc 23 'my) shell' 22 5030
proc 30 'tmux: server' 1 200
proc 31 bash 30 5040
proc 40 systemd 1 1
proc 41 bash 40 6000
eq "session: the connection it runs in, not the listener" "$(nr_session 23)" "ssh 5000"
eq "session: tmux outlives a connection" "$(nr_session 31)" mux
eq "session: no SSH at all" "$(nr_session 41)" other
sess() { # nr_session's answer, UP of the change -> rc
	(
		eval "nr_session() { echo '$1'; }"
		printf '# qzop-ring: dev=lo up=%s\n' "$2" >"$T/st"
		_nr_session_ok "$T/st" >/dev/null
	)
}
hz=$(getconf CLK_TCK)
yes_ "confirm: a connection made after the change" sess "ssh $((60 * hz))" 5900
no_ "confirm: the connection from before the change" sess "ssh $((50 * hz))" 5900
no_ "confirm: from inside tmux" sess mux 5900
yes_ "confirm: console or automation" sess other 5900

# ---------------------------------------------------------------------------
# The plan and its gates
# ---------------------------------------------------------------------------
cp "$REPO/tests/fixtures/fake_ethtool.sh" "$T/bin/ethtool"
ET=$T/bin/et
mkdir -p "$ET"
echo "1024 512 4096 4096" >"$ET/lo.ring"
stats() { # OOB ALLOC_FAIL RING_FULL
	printf '     Tx Queue#: 0\n       ring full: %s\n     Rx Queue#: 0\n       ucast pkts rx: 100\n       pkts rx OOB: %s\n     rx buf alloc fail: %s\n     Rx Queue#: 1\n       ucast pkts rx: 100\n       pkts rx OOB: 7\n     rx buf alloc fail: 0\n' "$3" "$1" "$2" >"$ET/lo.stats"
}
mem() { printf 'MemTotal: %s kB\nMemAvailable: %s kB\n' "$1" "$2" >"$T/proc/meminfo"; }
mem 1980000 900000
buddy 104 32 2 52 9 >"$T/proc/buddyinfo"
NR_WINDOW=0 QZ_MOD_MODE=dry-run DEFAULT_NIC=lo
NETF=$(kz_net_file)
# lost packets: from the guardian's samples (5/s an hour ago), so that no test
# has to wait for them
hist() { printf 'b 96400 1 lo 0 1 %s\nb 97000 1 lo 0 1 %s\n' "$1" "$2" >"$NETF"; }
nrp() { # args -> "rc rx tx"; the plan text in $T/plan
	(
		audit_collect() { M[role/detected]=${ROLE:-iran-relay} M[role/confidence]=${CONF:-high}; }
		has_systemd() { [[ -z "${NOSYSD:-}" ]]; }
		systemd-run() { :; }
		_kz_now3() { echo "b 100000 90000"; }
		nq_window() { (($1)) && W_NQ=("0 1 0 0 1 5 90 0 1 1 - -" "1 1 0 0 1 5 90 0 1 1 - -") NQ_VERDICT=${VERDICT:-ring} NQ_HOT=1; }
		rc=0
		nicring_plan "$@" >"$T/plan" 2>&1 || rc=$?
		echo "$rc ${NR_NEW_RX:--} ${NR_NEW_TX:--}"
	)
}
says() { grep -qF -- "$1" "$T/plan"; }
stats 0 0 0
hist "0 0 0" "0 0 0"
eq "plan: no evidence, no change" "$(nrp)" "10 - -"
yes_ "... reason" says "not running out of buffers"
eq "plan: --rx does not replace the evidence" "$(nrp --rx 4096)" "10 - -"
stats 11500180 0 44174
hist "11497180 0 41174" "11500187 0 44174"
eq "plan: loss an hour ago (net01): RX doubles, TX stays" "$(nrp)" "0 2048 -"
yes_ "... it says that TX has evidence too" says '--tx would double'
yes_ "... and that every tunnel feels it" says 'every tunnel here feels it'
eq "plan: --tx with 'ring full' rising" "$(nrp --tx)" "0 2048 1024"
eq "plan: --tx N" "$(nrp --tx 2048)" "0 2048 2048"
hist "11497180 0 44174" "11500187 0 44174"
eq "plan: --tx without evidence" "$(nrp --tx)" "0 2048 -"
yes_ "... reason" says "the TX ring stays"
refused() { # NAME REASON [args...]
	local n=$1 r=$2 got
	shift 2
	got=$(nrp "$@")
	eq "gate: $n" "${got%% *}" 10
	yes_ "gate: $n (reason)" says "$r"
}
refused "2 GiB of RAM: no 4096 in one step" "first a confirmed 2048" --rx 4096
mem 4000000 3000000
eq "plan: 4 GiB of RAM: --rx 4096" "$(nrp --rx 4096)" "0 4096 -"
mem 1980000 900000
ROLE=kharej-exit refused "a Kharej exit" "only for Iran relays"
CONF=low refused "a role that is only a guess" "only for Iran relays"
ROLE="mixed / chained" refused "a mixed role" "only for Iran relays"
VERDICT=rps refused "the CPU of the queue is full" "has no time left"
VERDICT=steal eq "plan: steal is said, not refused" "$(VERDICT=steal nrp)" "0 2048 -"
yes_ "... and what it is" says "a matter for the provider"
hist "11500187 0 0" "11500187 900 0"
refused "only allocations fail" "needs more memory, not less"
hist "11497180 0 0" "11500187 0 0"
buddy 3 0 0 0 0 >"$T/proc/buddyinfo"
refused "fragmented memory" "too fragmented"
buddy 104 32 2 52 9 >"$T/proc/buddyinfo"
mem 956000 260000
refused "too little RAM" "not enough RAM"
mem 1980000 900000
echo e1000e >"$ET/driver"
refused "another driver" "uses the driver e1000e"
rm "$ET/driver"
NOSYSD=1 refused "no systemd timer" "no systemd here"
echo "2 2 2 2" >"$ET/lo.indir"
refused "RSS table set by hand" "ethtool -X"
rm "$ET/lo.indir"
echo "# qzop-ring: dev=lo rx=2048 tx=512 before_tx=512 before=1024 until=1" >"$T/nr/run/qzop-nicring.state"
refused "one unconfirmed change at a time" "waiting for you"
rm "$T/nr/run/qzop-nicring.state"
nr_rule lo vmxnet3 aa 2048 512 - 512 1024 /e 90000 2 >"$T/nr/etc/qzop/qzop-nicring-failed.rules"
refused "a size the NIC did not come up with" "did not come up with 2048"
rm "$T/nr/etc/qzop/qzop-nicring-failed.rules"
# automatic runs: each of these is how one of them calls a module
QZ_CONVERGE=1 refused "--converge" "never part of an automatic run"
QZOP_RUN_RESULT_FILE=$T/r refused "--apply / guardian" "never part of an automatic run"
QZ_POST_VERIFY_HOOK=x refused "guardian" "never part of an automatic run"
eq "gate: nothing else in qzop calls it" "$(cd "$REPO" && grep -nE 'ethtool -G|nicring_(main|plan|apply|confirm)|--nic-ring' lib/apply.sh lib/converge.sh lib/update.sh lib/reassert.sh modules/20-kernel.sh modules/21-kernel-net.sh modules/50-guardian.sh | grep -v '^[^:]*:[0-9]*:[[:space:]]*#')" ""
eq "gate: --converge has no such step" "$([[ " ${CV_STEPS[*]} " == *nicring* ]] && echo yes || echo no)" no

# the second step on a small host
echo "2048 512 4096 4096" >"$ET/lo.ring"
nr_rule lo vmxnet3 aa 2048 512 - 512 1024 /e "$((EPOCHSECONDS - 90000))" 2 >"$T/nr/etc/udev/rules.d/99-qzop-nicring.rules"
hist2() { # samples of now, not of the fixed clock above
	nrp2=$((EPOCHSECONDS - 3600))
	printf 'b %s 1 lo 0 1 11497180 0 0\nb %s 1 lo 0 1 11500187 0 0\n' "$nrp2" "$((nrp2 + 600))" >"$NETF"
}
hist2
nrs() { (
	_kz_now3() { :; }
	eval "$(declare -f nrp | sed "s/b 100000 90000/b $EPOCHSECONDS 90000/")"
	nrp "$@"
); }
eq "plan: 2 GiB of RAM: 2048 is the last automatic step" "$(nrs)" "10 4096 -"
yes_ "... reason" says "2048 is the most it takes by itself"
eq "plan: 4096 a day after a confirmed 2048 that still loses" "$(nrs --rx 4096)" "0 4096 -"
nr_rule lo vmxnet3 aa 2048 512 - 512 1024 /e "$((EPOCHSECONDS - 7200))" 2 >"$T/nr/etc/udev/rules.d/99-qzop-nicring.rules"
eq "plan: 4096 after two hours: no" "$(nrs --rx 4096)" "10 4096 -"
yes_ "... reason" says "a full day at 2048 first (2 h so far)"
nr_rule lo vmxnet3 aa 2048 512 - 512 1024 /e "$((EPOCHSECONDS - 60))" 2 >"$T/nr/etc/udev/rules.d/99-qzop-nicring.rules"
eq "plan: what was lost before the last change does not count" "$(nrs)" "10 - -"
rm "$T/nr/etc/udev/rules.d/99-qzop-nicring.rules"
echo "1024 512 4096 4096" >"$ET/lo.ring"

# ---------------------------------------------------------------------------
# qzop --tune-kernel --nic-ring
# ---------------------------------------------------------------------------
eq "a refusal is not reported as 'all is well'" "$("$REPO/qzop" --nic-ring --dev lo --dry-run 2>&1 | grep -c 'current settings are fine' || true)" 0
fk() ( if nicring_from_kernel "$@" 2>/dev/null; then echo "nicring ${NR_ARGV[*]}"; else echo kernel; fi )
eq "--tune-kernel alone: the kernel module" "$(fk --dry-run)" kernel
eq "--tune-kernel --nic-ring --dry-run: this module" "$(fk --nic-ring --dry-run)" "nicring --dry-run"
eq "--tune-kernel --no-nic-ring: the way back" "$(fk --no-nic-ring --yes)" "nicring --revert"
no_ "both at once" fk --nic-ring --no-nic-ring >/dev/null
no_ "--nic-ring does not mix with the kernel's options" "$REPO/qzop" --tune-kernel --nic-ring --udp-rcvbuf --dry-run >/dev/null 2>&1

# ---------------------------------------------------------------------------
# The scripts, alone, with an empty environment
# ---------------------------------------------------------------------------
E=(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin bash)
nr_revert_script lo "$T/bin/ethtool" 1024 512 "" "" "" "" "" >"$T/revert.sh"
nr_boot_script 00:00:00:00:00:00 "$T/bin/ethtool" 2048 512 1024 512 1 >"$T/boot.sh"
for f in revert boot; do
	yes_ "$f script: shell syntax" bash -n "$T/$f.sh"
	if command -v shellcheck >/dev/null; then yes_ "$f script: ShellCheck" shellcheck -s bash "$T/$f.sh"; fi
done
if [[ $EUID -eq 0 ]]; then
	echo "2048 512 4096 4096" >"$ET/lo.ring"
	: >"$T/nr/run/qzop-nicring.state"
	yes_ "revert script: runs" "${E[@]}" "$T/revert.sh" >/dev/null
	eq "revert script: the old rings" "$(cat "$ET/lo.ring")" "1024 512 4096 4096"
	eq "revert script: nothing is left waiting" "$(ls "$T/nr/run")" ""
	"${E[@]}" "$T/revert.sh" >/dev/null
	eq "revert script: equal rings are not set again (no second NIC reset)" "$(wc -l <"$ET/calls")" 1
	echo "2048 512 4096 4096" >"$ET/lo.ring"
	echo 1 >"$ET/fail-g"
	yes_ "revert script: tries again when the driver fails once" "${E[@]}" "$T/revert.sh" >/dev/null 2>&1
	eq "revert script: and succeeds" "$(cat "$ET/lo.ring")" "1024 512 4096 4096"
	yes_ "revert script: check finds nothing missing" "${E[@]}" "$T/revert.sh" check >/dev/null
	nr_revert_script lo "$T/bin/ethtool" 1024 512 "192.0.2.77/32 scope global" "192.0.2.88 via 192.0.2.77" "" $'0: from all lookup local\n7777: from 192.0.2.77 lookup 200' "" >"$T/revert2.sh"
	eq "revert script: check names what is missing and changes nothing" "$("${E[@]}" "$T/revert2.sh" check || echo "rc $?")" \
		"qzop-nicring: missing on lo: address 192.0.2.77/32
qzop-nicring: missing on lo: rule 7777: from 192.0.2.77 lookup 200
qzop-nicring: missing on lo: route 192.0.2.88 via 192.0.2.77
rc 1"
	# a driver without memory: the device is closed, tells the old sizes, and
	# opens again only with a ring of 256
	mkdir -p "$T/ip" "$T/sys/e0" "$T/proc/sys/vm"
	cat >"$T/ip/ip" <<EOF
#!/bin/bash
[[ "\$*" == "link set dev e0 up" ]] || exit 0
read -r rx _ <"$ET/e0.ring"
((rx <= \$(cat "$T/fits"))) || exit 2
echo 1 >"$T/sys/e0/carrier"
echo 0x1003 >"$T/sys/e0/flags"
EOF
	chmod +x "$T/ip/ip"
	QZOP_TEST_SYSNET=$T/sys nr_revert_script e0 "$T/bin/ethtool" 1024 512 "" "" "" "" "" >"$T/revert3.sh"
	closed() { # RING FITS -> rc of the script
		local rc=0
		rm -f "$T/sys/e0/carrier" "$T/proc/sys/vm"/*
		echo 0x1002 >"$T/sys/e0/flags"
		echo "$1 512 4096 4096" >"$ET/e0.ring"
		echo "$2" >"$T/fits"
		: >"$T/nr/run/qzop-nicring.state"
		env -i PATH="$T/ip:/usr/sbin:/usr/bin:/sbin:/bin" bash "$T/revert3.sh" >"$T/out" 2>&1 || rc=$?
		echo "$rc $(cut -d' ' -f1 "$ET/e0.ring") $(cat "$T/sys/e0/carrier" 2>/dev/null || echo closed) $(ls "$T/nr/run")"
	}
	eq "closed device, right sizes, memory there: opened, done" "$(closed 1024 1024)" "0 1024 1 "
	eq "closed device: no memory for 1024: smaller rings until it opens, rc 2" "$(closed 1024 256)" "2 256 1 "
	yes_ "... memory was freed and compacted first" test -s "$T/proc/sys/vm/compact_memory" -a -s "$T/proc/sys/vm/drop_caches"
	yes_ "... and it says so" grep -q 'only with rings 256 512' "$T/out"
	eq "closed device that never opens: not done, the state stays for the timer" "$(sed -i 's/n <= 40/n <= 4/' "$T/revert3.sh" && closed 1024 0 | cut -d' ' -f1,3-)" "1 closed qzop-nicring.state
qzop-nicring.state.lock"
	rm -f "$T/nr/run"/*
	eq "boot script: the NIC is up: nothing to do" "$("${E[@]}" "$T/boot.sh")" "qzop-nicring: lo is up with rings 1024 512 (wanted 2048 512)"
	nr_boot_script 02:de:ad:be:ef:01 "$T/bin/ethtool" 2048 512 1024 512 0 >"$T/boot.sh"
	eq "boot script: no such NIC (another machine's image)" "$("${E[@]}" "$T/boot.sh")" "qzop-nicring: no network interface with the address 02:de:ad:be:ef:01"
fi

# ---------------------------------------------------------------------------
# --revert of a kept change: the udev rule goes unless the rings are not back
# ---------------------------------------------------------------------------
rv() ( # RC of the way back -> rc of --revert, what is left in /etc
	require_root() { :; }
	qz_enable_file_log() { :; }
	qz_lock_acquire() { :; }
	bk_collect_roots() { :; }
	backup_create() { :; }
	_nr_reload() { :; }
	nr_ring_restore() { return "$back"; }
	back=$1 rc=0
	export QZOP_NR_ROOT=$T/rv
	mkdir -p "$T/rv/etc/udev/rules.d" "$T/rv/run"
	nr_meta() { cat >/dev/null; case "$1" in dev) echo lo ;; before) echo 1024 ;; *) echo 512 ;; esac; }
	: >"$(nr_path "$NR_F_RULE")"
	(nicring_revert) >"$T/out" 2>&1 || rc=$?
	echo "$rc $(ls "$T/rv/etc/udev/rules.d")"
)
eq "--revert: the old rings, no rule" "$(rv 0)" "0 "
eq "--revert with no memory for the old rings: no rule either, a reboot sets them" "$(rv 2)" "1 "
yes_ "... and it says so" grep -q 'The next reboot sets them' "$T/out"
eq "--revert that did not work: the rule stays, so it can be tried again" "$(rv 1)" "1 99-qzop-nicring.rules"

# ---------------------------------------------------------------------------
# Rollback: one change per interface, not one reset for RX and one for TX
# ---------------------------------------------------------------------------
declare -A now=(["ring|e0|rx"]=2048 ["ring|e0|tx"]=1024)
RB_NET=()
_rb_plan_ring e0 1024 512
_rb_plan_ring e0 2048 1024
_rb_plan_ring e1 1024 512
eq "rollback: RX and TX together, equal or unknown rings not at all" "${RB_NET[*]}" "ring|e0|rx=1024 tx=512"
RB_NET=()
_rb_plan_ring e0 1024 ""
eq "rollback of an old snapshot: TX stays as it is" "${RB_NET[*]}" "ring|e0|rx=1024 tx=1024"

# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------
TM_IFS=(ens160 wg0) NQ_DEV=ens160 NQ_VERDICT=ring NQ_HOT=1 NQ_SECS=10000
mapfile -t W_NQ < <(sed '$d' <<<"$net11")
W_NQ[1]="1 4830 211 0 2 23 43 0 389800 911 339800 611"
{
	printf 'interfaces.0.name\tens160\n'
	_tm_rx_queues
} | js_render status >"$T/doc"
j() { python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$T/doc" "$1"; }
yes_ "JSON: the document is valid" python3 -I "$REPO/tests/fixtures/check_schema.py" "$REPO/docs/schema/qzop-status-1.json" "$T/doc"
eq "JSON: the hot queue" "$(j '(lambda q: [q["queue"], q["cpu"], q["live_delta"]["no_descriptor"], q["recent"]["no_descriptor"], q["boot_cumulative"]["packets"]])(d["interfaces"][0]["rx_queues"][1])')" "[1, 2, 211, 611, 389800]"
eq "JSON: not known is null" "$(j 'd["interfaces"][0]["rx_queues"][0]["recent"]["packets"]')" None
eq "JSON: why, and how many queues run" "$(j '[d["interfaces"][0]["state"][k] for k in ("rx_loss_cause", "rx_queues_active")]')" "['ring', 2]"

# one sample per half hour, at once when asked, at most NQ_KEEP
rm -f "$QZOP_NQ_SAMPLES"
stats 5 0 0
nq_record
nq_record
eq "samples: one per half hour" "$(wc -l <"$QZOP_NQ_SAMPLES")" 1
eq "samples: ring and queues" "$(cut -d' ' -f4- "$QZOP_NQ_SAMPLES")" "lo 1024 0:100:5,1:100:7"
nq_record now
eq "samples: right before and after a change" "$(wc -l <"$QZOP_NQ_SAMPLES")" 2
echo "2048 512 4096 4096" >"$ET/lo.ring"
nq_record
eq "samples: at once when the ring is another" "$(wc -l <"$QZOP_NQ_SAMPLES")" 3
QZOP_TEST_NICQ="" nq_record now
eq "samples: only of a vmxnet3" "$(wc -l <"$QZOP_NQ_SAMPLES")" 3

printf '\nnicq unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

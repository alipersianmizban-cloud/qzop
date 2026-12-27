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
nqc() { nq_compare ens160 "$@"; }
eq "compare: 800 -> 40 per million, the same hours" "$(day 800 40 | nqc 200000 286400)" "sum same 23.5 24.0 27.5 halved 1 799 37600 1 40 1920
q 1 799 37600 40 1920 -95"
eq "compare: 800 -> 700 is not halved" "$(day 800 700 | nqc 200000 286400 | cut -d' ' -f6 | head -n1)" not
eq "compare: 0 -> 0 is no success" "$(day 0 0 | nqc 200000 286400)" "sum same 23.5 24.0 27.5 clean - 0 0 - 0 0"
eq "compare: half a day after" "$(day 800 40 | nqc 200000 243200 | cut -d' ' -f1-6 | head -n1)" "sum same 12.0 12.0 27.5 early"
no_ "compare: nothing from after the change yet" nq_compare ens160 300000 300100 <<<"$(day 800 40)" >/dev/null
no_ "compare: only the sample from right after it" nq_compare ens160 200000 200100 <<<"$(day 800 40)" >/dev/null
no_ "compare: nothing from before it" nq_compare ens160 200000 286400 <<<"$(day 800 40 | grep ' 2048 ')" >/dev/null
no_ "compare: no samples" nq_compare ens160 1 2 </dev/null >/dev/null

# net11, line for line: the guardian began to take samples 13 minutes before the
# change; the first attempt was undone after 5 minutes, and each reset started
# the counters again. "queue 0 lost 0 per million before (0.1 h), 0 since (6.7 h)"
# was all that verify said, while queue 2 lost 10 858 packets.
net11_tsv='b 1798291940 678393 ens160 1024 0:398691749:141,1:399860372:746,2:1318096544:445151,3:2230117770:775271
b 1798292106 678559 ens160 1024 0:398758553:141,1:399929290:746,2:1318672663:445151,3:2230199225:775271
b 1798292113 678566 ens160 2048 0:1806:0,1:2069:0,2:16953:0,3:1763:0
b 1798292410 678863 ens160 1024 0:1102:0,1:2507:0,2:11582:0,3:1654:0
b 1798292691 679144 ens160 1024 0:127881:0,1:198590:0,2:1350566:0,3:215807:0
b 1798292696 679149 ens160 2048 0:1475:0,1:2862:0,2:19902:0,3:5960:0'
net11_later() { # HOURS: samples every half hour, then 6.7 h: 4509, 6.95 h: 10858, as measured
	printf '%s\n' "$net11_tsv"
	awk -v h="$1" 'BEGIN {
		c = 1798292696; end = c + h * 3600
		for (t = c + 1800; t < end + 1800; t += 1800) {
			if (t > end) t = end
			x = (t - c) / 24123
			printf "b %d %d ens160 2048 0:%d:0,1:%d:0,2:%d:%d,3:%d:0\n", t, 679149 + t - c, 1475 + 17627323 * x, 2862 + 16679709 * x, \
				19902 + 131394149 * x, (x < 1.0001) ? int(4509 * x + 0.5) : 10858, 5960 + 17561781 * x
			if (t == end) exit
		}
	}'
}
for at in 1798292691 1798292692 1798292696; do # the second in which ethtool returned
	eq "net11: before = the 7.8 days its counters cover, not 0.1 h; queue 2 first (at $at)" "$(net11_later 6.70083 | nqc "$at" 1798316819)" \
		"sum all 188.6 6.7 0.1 early 3 347 775271 2 34 4509
q 2 337 445151 34 4509 -90
q 3 347 775271 0 0 -100
q 1 2 746 0 0 -100
q 0 <1 141 0 0 -100"
done
eq "net11: with the burst at 20:41" "$(net11_later 6.95 | nqc 1798292694 1798317716 | sed -n '1p;2p')" "sum all 188.6 7.0 0.1 early 3 347 775271 2 80 10858
q 2 337 445151 80 10858 -76"
eq "net11: only the lines in the report, 6.7 h apart" "$({ echo "$net11_tsv"; net11_later 6.70083 | tail -n1; } | nqc 1798292694 1798316819 | sed -n 2p)" "q 2 337 445151 34 4509 -90"
eq "net11: after a day, the worst queue then with the worst queue now" "$(net11_later 24 | nqc 1798292694 1798379096 | head -n1)" "sum all 188.6 24.0 0.1 halved 3 347 775271 2 23 10858"
eq "net11: no loss in the 188 h: queue 2 is still named" "$(net11_later 24 | sed -E '1,2s/:(141|746|445151|775271)/:0/g' | nqc 1798292694 1798379096)" "sum all 188.6 24.0 0.1 clean - 0 0 2 23 10858
q 2 0 0 23 10858 -"
eq "net11: nothing known from before the first attempt: not judged" "$(net11_later 24 | sed 1,2d | nqc 1798292694 1798379096 | head -n1)" "sum all 0.2 24.0 0.1 short - 0 0 2 23 10858"
eq "a second step: 1024 does not count as before 4096" "$({
	net11_later 24
	printf 'b 1798379100 9 ens160 4096 0:1:0,1:1:0,2:1000:0,3:1:0\nb 1798465500 9 ens160 4096 0:1:0,1:1:0,2:400000000:400,3:1:0\n'
} | nqc 1798379098 1798465500)" "sum same 24.0 24.0 24.0 halved 2 23 10858 2 1 400
q 2 23 10858 1 400 -96"
eq "... nor where the totals have to do" "$({
	net11_later 3
	printf 'b 1798303500 9 ens160 4096 0:1:0,1:1:0,2:1000:0,3:1:0\nb 1798389900 9 ens160 4096 0:1:0,1:1:0,2:400000000:400,3:1:0\n'
} | nqc 1798303498 1798389900 | cut -d' ' -f1-9 | head -n1)" "sum all 3.0 24.0 3.0 short 2 34 2019"
eq "a flow that moved to another queue is no success" "$(day 800 700 | sed -E '/ 2048 /s/0:10:0,1:([0-9]+):([0-9]+)/0:\1:\2,1:10:0/' | nqc 200000 286400)" "sum same 23.5 24.0 27.5 not 1 799 37600 0 700 33600
q 0 0 0 700 33600 -
q 1 799 37600 0 0 -100"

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

# what --nic-ring --verify says: up to this second, not to the last sample
net11_later 6.70083 >"$QZOP_NQ_SAMPLES"
cp -p "$QZOP_NQ_SAMPLES" "$T/nicq.before"
says=$(
	nq_sample() { echo "b 1798317716 704169 $1 $2 0:18289000:0,1:17306000:0,2:136328000:10858,3:18221000:0"; }
	bk_ring_now() { echo "2048 512"; }
	unset EPOCHSECONDS # while it is special, bash ignores what is assigned to it
	EPOCHSECONDS=1798317716
	QZOP_QUIET=0 _nr_compare ens160 1798292694 2>&1
)
yes_ "verify: names the window it compares with" grep -qF 'before: up to 188.6 h, all since the counters began (only 0.1 h were sampled' <<<"$says"
yes_ "verify: queue 2 and what it loses now" grep -qE 'queue 2 +337 before \(445151 lost\), 80 since \(10858 lost\), -76%' <<<"$says"
yes_ "verify: the worst queue is another one" grep -qF 'the worst queue was 3 (347) and is 2 now (80)' <<<"$says"
yes_ "verify: no verdict before a full day" grep -qF 'judge that after a full day' <<<"$says"
yes_ "verify: writes no sample" cmp -s "$QZOP_NQ_SAMPLES" "$T/nicq.before"
echo "$net11_tsv" | head -n 1 >"$QZOP_NQ_SAMPLES"
yes_ "verify: nothing to compare: says what it needs" grep -qF 'not known (it takes samples' <<<"$(_nr_compare lo 1798292694 2>&1)"

# ---------------------------------------------------------------------------
# --nic-ring --yes decides by itself (v2.3.1)
# ---------------------------------------------------------------------------
# whose SSH connection is it? 900 = this shell, sudo, bash, sshd, sshd (the
# connection), sshd (the one that listens)
mkdir -p "$T/proc"/{900,901,902,903,904,905,910}
i=900
for c in "bash" "sudo" "bash" "sshd-session" "sshd-session" "sshd"; do
	echo "$i ($c) S $((i + 1)) 0 0" >"$T/proc/$i/stat"
	i=$((i + 1))
done
echo "905 (sshd) S 1 0 0" >"$T/proc/905/stat"
eq "ssh: the processes that may hold the connection" "$(nr_ssh_pids 900)" "903 904 905"
echo "910 (tmux: server) S 903 0 0" >"$T/proc/910/stat"
sed -i 's/ S 902 / S 910 /' "$T/proc/901/stat"
eq "ssh: none above a tmux" "$(nr_ssh_pids 900)" ""
conns='0 0 203.0.113.9:2005 198.51.100.7:50000 users:(("sshd-session",pid=777,fd=4)) cubic bytes_sent:900 bytes_acked:900
0 36 [::ffff:203.0.113.9]:2005 [::ffff:198.51.100.8]:50001 users:(("sshd-session",pid=904,fd=4),("sshd-session",pid=903,fd=4)) cubic bytes_sent:5000 bytes_acked:4964 unacked:1 lastsnd:4'
eq "ssh: the one this command runs in" "$(nr_ssh_conn "903 904 905" <<<"$conns")" "[::ffff:203.0.113.9]:2005 [::ffff:198.51.100.8]:50001 4964 1"
eq "ssh: with a column for the state" "$(nr_ssh_conn "904" <<<"ESTAB ${conns//$'\n'/$'\n'ESTAB }")" "[::ffff:203.0.113.9]:2005 [::ffff:198.51.100.8]:50001 4964 1"
eq "ssh: somebody else's is not ours" "$(nr_ssh_conn "90 77 9" <<<"$conns")" ""
hosts=""
for h in "[::ffff:198.51.100.8]:50001" "198.51.100.8:22" "[2001:db8::1]:22" "[fe80::1%eth0]:22"; do nr_host "$h" && hosts+="$REPLY "; done
eq "addresses" "$hosts" "198.51.100.8 198.51.100.8 2001:db8::1 fe80::1 "

# who came in from outside
inb() {
	nr_inbound ens160 <<'S'
@addr
1: lo    inet 127.0.0.1/8 scope host lo
2: ens160    inet 203.0.113.9/24 brd 203.0.113.255 scope global ens160
2: ens160    inet6 2001:db8::9/64 scope global
5: tun1    inet 10.10.1.1/30 scope global tun1
@listen
LISTEN 0 4096 *:443 *:*
LISTEN 0 128 0.0.0.0:2005 0.0.0.0:*
LISTEN 0 128 127.0.0.1:62789 0.0.0.0:*
@conn
0 0 [::ffff:203.0.113.9]:443 [::ffff:198.51.100.20]:40000
0 0 [2001:db8::9]:443 [2001:db8:5::2]:40001
0 0 203.0.113.9:2005 198.51.100.8:50001
0 0 203.0.113.9:51000 198.51.100.99:443
0 0 127.0.0.1:62789 127.0.0.1:40002
0 0 203.0.113.9:443 203.0.113.9:40003
0 0 10.10.1.1:443 10.10.1.2:40004
S
}
eq "inbound: only to this NIC, from other machines, to a port that listens" "$(inb | paste -sd';')" \
	"[::ffff:198.51.100.20]:40000 443;[2001:db8:5::2]:40001 443;198.51.100.8:50001 2005"
eq "inbound: new ones" "$(printf 'a 1\nb 2\nc 3\n' | nr_news "$(printf 'b 2\nx 9')") $(printf 'a 1\n' | nr_news "") $(printf '' | nr_news "a 1")" "2 1 0"
eq "queues: idle is fine, full and deaf is not, no memory is not" "$(printf '%s\n' "0 4000 0 0 1 2 3 4 5 6 - -" "1 0 0 0 1 2 3 4 5 6 - -" "2 0 900 0 1 2 3 4 5 6 - -" "3 50 1 7 1 2 3 4 5 6 - -" | nr_dead_queues)" \
	"queue 2 receives nothing and loses 900 packets, queue 3 finds no memory for its buffers"

# every single "no" is a no
decide() { # SETUP -> rc and the last word
	(
		sleep() { :; }
		run_to() { :; }
		NR_AUTO=1 NR_MINE=1 NR_IN_NEW=3 NR_HELLO=2005 NR_PPS=1000 NR_RXQ=2 NR_SSH=2005 NR_IN1="" up=100
		NR_DEADLINE=400
		_nr_uptime() { REPLY=$up; }
		_nr_tunnels_ok() { REPLY=""; }
		nq_window() { W_NQ=("0 500 0 0 1 2 3 4 5 6 - -" "1 0 0 0 1 2 3 4 5 6 - -"); }
		rxp=0
		_nr_rx_packets() { REPLY=$((rxp += 5000000)); }
		_nr_ssh_hello() { return 0; }
		_nr_ssh_alive() { return 0; }
		_nr_inbound() { echo "198.51.100.20:1 443"; }
		_nr_still() { return 0; }
		eval "$1"
		rc=0
		QZOP_QUIET=0 _nr_decide lo 2048 512 >"$T/decide" 2>&1 || rc=$?
		echo "$rc $(tail -n1 "$T/decide" | sed -E 's/^[A-Z]+ +//')"
	)
}
eq "decide: all is well" "$(decide :)" "0 the tunnels carry packets, no RX queue is dead, sshd answers, your SSH connection answers, 1 new connection(s) from outside since the change"
eq "decide: a silent tunnel" "$(decide '_nr_tunnels_ok() { REPLY="nothing comes in over backhaul2.service (tun2)"; return 1; }')" "1 nothing comes in over backhaul2.service (tun2)"
eq "decide: a dead queue" "$(decide 'nq_window() { W_NQ=("0 500 0 0 - - - - 5 6 - -" "1 0 80 0 - - - - 5 6 - -"); }')" "1 queue 1 receives nothing and loses 80 packets"
eq "decide: a queue that is slow to start is given time" "$(decide 'k=0; nq_window() { k=$((k + 1)); if ((k < 4)); then W_NQ=("0 0 80 0 - - - - 5 6 - -"); else W_NQ=("0 9 0 0 - - - - 5 6 - -"); fi; }' | cut -c1)" 0
yes_ "decide: hardly anything comes in" grep -qE '^1 only [0-9]+ packets per second come in over lo, 1000000000000000 before the change' <<<"$(decide 'NR_PPS=1000000000000000')"
eq "decide: sshd is mute" "$(decide '_nr_ssh_hello() { return 1; }')" "1 sshd answered a new connection to port 2005 before the change and does not now"
eq "decide: sshd did not answer before either" "$(decide 'NR_HELLO=""; _nr_ssh_hello() { return 1; }' | cut -c1)" 0
eq "decide: the operator's connection is dead, others get in" "$(decide '_nr_ssh_alive() { return 1; }')" "1 the SSH connection this was started from does not answer any more, or is closed"
eq "decide: nobody new, though there were before" "$(decide '_nr_inbound() { :; }')" "1 nobody has opened a connection from outside since the change; 3 did in the seconds before it"
eq "decide: nobody new, nobody before: the SSH session is enough" "$(decide 'NR_IN_NEW=0; _nr_inbound() { :; }')" "0 the tunnels carry packets, no RX queue is dead, sshd answers, your SSH connection answers"
yes_ "decide: nobody new and no SSH session" grep -q '^1 nothing proves that somebody outside' <<<"$(decide 'NR_MINE=0 NR_IN_NEW=0; _nr_ssh_alive() { return 2; }; _nr_inbound() { :; }')"
eq "decide: no SSH session, others get in" "$(decide 'NR_MINE=0; _nr_ssh_alive() { return 2; }' | cut -c1)" 0
yes_ "decide: an SSH session that cannot be tested, others get in" grep -q '^1 whether your SSH connection still answers cannot be told' <<<"$(decide '_nr_ssh_alive() { return 2; }')"
eq "decide: something broke in the meantime" "$(decide '_nr_still() { log_error "the link went"; return 1; }')" "1 the link went"
eq "decide: the timer is close" "$(decide 'up=381')" "1 no time left: the timer goes off in less than 20 s"
eq "decide: whatever takes long, it stops before the timer" "$(decide '_nr_ssh_hello() { up=390; }')" "1 no time left: the timer goes off in less than 20 s"
eq "decide: the session was lost" "$(decide '_QZ_DETACHED=1')" "1 the session this was started from is gone"

# options
auto() { # ARGS -> NR_AUTO and whether it still asks
	(
		QZOP_ASSUME_YES=0 NR_AUTO=1
		_nr_args "$@"
		echo "$NR_AUTO $QZOP_ASSUME_YES"
	)
}
eq "options: decides by itself, unless told otherwise" "$(auto) / $(auto --auto-confirm) / $(auto --two-step)" "1 0 / 1 1 / 0 0"
no_ "options: not both" bash -c '"$1/qzop" --nic-ring --dry-run --two-step --auto-confirm >/dev/null 2>&1' _ "$REPO"
# --confirm after it was kept
nr_rule lo e1000 00:00:00:00:00:00 2048 512 snap 512 1024 /sbin/ethtool 1000 2 >"$T/nr$NR_F_RULE"
says=$(
	bk_ring_now() { echo "2048 512"; }
	qz_lock_acquire() { :; }
	require_root() { :; }
	QZOP_QUIET=0
	nicring_confirm 2>&1
) || says="rc $? $says"
yes_ "--confirm: kept already, no error" grep -q '^OK *kept already: lo has RX ring 2048, TX ring 512' <<<"$says"
rm "$T/nr$NR_F_RULE"
says=$(
	qz_lock_acquire() { :; }
	require_root() { :; }
	nicring_confirm 2>&1
) || says="rc $? $says"
yes_ "--confirm: nothing to confirm, and which command does it all" grep -q '^rc 1 .*nothing to confirm.*sudo qzop --nic-ring --yes' <<<"$says"

# ---------------------------------------------------------------------------
# One length for all counters of the window (v2.3.1)
# ---------------------------------------------------------------------------
# Counters that grow with the clock: 1000 a second are lost on each queue and
# on the interface. On a busy relay a command waits for a CPU before it reads
# anything, and what runs right after the window opened takes its time, too:
# until v2.3.0 the reported length left out part of what the counters covered
# (1.77 s reported, 2.0 s measured).
W=$T/window
mkdir -p "$W/bin" "$W/proc/net"
cat >"$W/run.py" <<'PY'
import os, sys, time
d, end = sys.argv[1], time.monotonic() + 30
def put(name, text):
    with open(d + "/.new", "w") as f:
        f.write(text)
    os.replace(d + "/.new", d + "/" + name)
while time.monotonic() < end and os.path.isdir(d):
    t = time.clock_gettime(time.CLOCK_BOOTTIME)
    n = int(t * 1000)
    put("net/dev", "Inter-|\n face |\n    lo: %d %d 0 %d 0 0 0 0 %d %d 0 %d 0 0 0 0\n" % (n * 100, n * 4, n, n * 100, n * 4, n))
    put("net/softnet_stat", "%08x %08x %08x\n" % (n * 4 % 2**32, n % 2**32, n % 2**32))
    put("net/snmp", "Tcp: OutSegs RetransSegs\nTcp: %d %d\n" % (n * 10, n))
    put("stat", "cpu %d 0 0 %d 0 0 0 0 0 0\ncpu0 %d 0 0 %d 0 0 0 0 0 0\n" % ((n // 10, n // 10) * 2))
    time.sleep(0.003)
PY
cat >"$W/bin/ethtool" <<'SH'
#!/bin/bash
# waits for a CPU first: 0.1 s when the window opens, 0.5 s when it closes
[[ "$1" == -S ]] || exit 0
if [[ -e "$0.opened" ]]; then sleep 0.5; else sleep 0.1 && : >"$0.opened"; fi
read -r u _ </proc/uptime
n=$((10#${u/./} * 10))
for q in 0 1; do
	printf '     Rx Queue#: %s\n       ucast pkts rx: %s\n       pkts rx OOB: %s\n     rx buf alloc fail: %s\n' "$q" "$((n * 4))" "$n" "$n"
done
SH
chmod +x "$W/bin/ethtool"
: >"$W/proc/softirqs"
: >"$W/proc/net/netstat"
python3 -I "$W/run.py" "$W/proc" &
runner=$!
until [[ -e "$W/proc/stat" ]]; do sleep 0.05; done
near() { # GOT WANT: within 3% (the clock and the files are read one by one)
	awk -v g="$1" -v w="$2" 'BEGIN { d = g - w; if (d < 0) d = -d; exit !(w > 0 && d <= w * 0.03) }'
}
(
	export PATH="$W/bin:$PATH"
	late() { (($1)) || sleep 0.3; } # what the document's collector starts here
	QZOP_MX_PROC=$W/proc DEFAULT_NIC=lo TUN_IFACES=() QZOP_NQ_SAMPLES=$W/none MX_WINDOW_HOOK=late
	mx_window_sample 1
	want=$(awk -v s="$W_ELAPSED" 'BEGIN { printf "%.0f", s * 1000 }')
	printf 'want\t%s\nqueues\t%s\nwindow\t%s\n' "$want" "$NQ_WIN" "$W_ELAPSED"
	printf 'rx_dropped\t%s\ntx_dropped\t%s\n' "${W_RX_DROP[lo]}" "${W_TX_DROP[lo]}"
	printf 'rate\t%s\n' "${W_RX_PPS[lo]}"
	printf 'softnet\t%s\nretransmits\t%s\n' "$W_SOFTNET_DROP" "$W_TCP_RETRANS"
	{
		_tm_ifaces
		TM_FD=1
		printf 'interfaces.0.name\tlo\n'
		_tm_rx_queues
		tm_put live_delta.window_s "$W_ELAPSED"
	} | js_render status >"$W/doc"
) >"$W/out"
kill "$runner" 2>/dev/null || true
wait "$runner" 2>/dev/null || true
val() { sed -n "s/^$1\t//p" "$W/out"; }
want=$(val want)
eq "window: per queue it is the same length" "$(val queues)" "$(val window)"
yes_ "window: slow commands are inside it ($want ms)" test "$want" -ge 1300
for k in rx_dropped tx_dropped softnet retransmits; do
	yes_ "window: $k is what was lost in it ($(val $k) of $want)" near "$(val $k)" "$want"
done
yes_ "window: a rate is a rate ($(val rate) of 4000)" near "$(val rate)" 4000
nums=$(python3 -I - "$W/doc" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
i = d["interfaces"][0]
q = [r["live_delta"] for r in i["rx_queues"]]
print(d["live_delta"]["window_s"], i["live_delta"]["rx_no_descriptor"] / 2, *[r[k] for r in q for k in ("no_descriptor", "alloc_failed")])
PY
)
read -r -a nums <<<"$nums"
eq "window: the document says how long" "${nums[0]}" "$(awk -v s="$(val window)" 'BEGIN { print s + 0 }')"
eq "window: two queues" "${#nums[@]}" 6
for k in "${nums[@]:1}"; do yes_ "window: no_descriptor and alloc_failed of the document ($k of $want)" near "$k" "$want"; done

printf '\nnicq unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

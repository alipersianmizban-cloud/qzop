#!/usr/bin/env bash
#
# Unit tests for tools/qzop-capture.sh, without waiting: a made-up relay (its
# /proc, /sys, /run, and fake ss, ethtool, tc, nft, dig, systemctl) in two
# states whose differences are known. What is checked: every line is JSON and
# has exactly those differences; a counter that wraps, begins again or is
# missing; which addresses count as clients; that no address, link, UUID, e-mail
# address or secret leaves; the numbers of the summary; that only reading
# commands are called. All of it with gawk and with mawk, whichever is there
# (both in CI). A real capture: tests/test_capture.sh.
#
# shellcheck disable=SC2034,SC2030,SC2031,SC2016  # globals of the sourced script
set -euo pipefail

REPO=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
TOOL=$REPO/tools/qzop-capture.sh
command -v jq >/dev/null || { echo "needs jq" >&2 && exit 2; }
T=$(mktemp -d /tmp/qzop-unit.XXXXXX)
trap 'rm -rf -- "${T:?}"' EXIT
pass=0 fail=0 AWK=""
eq() { # NAME GOT WANT
	if [[ "$2" == "$3" ]]; then pass=$((pass + 1)); else
		fail=$((fail + 1))
		printf 'FAIL [%s] %s: got [%s] want [%s]\n' "$AWK" "$1" "$2" "$3" >&2
	fi
}
yes_() { # NAME cmd...
	local n=$1
	shift
	if "$@"; then pass=$((pass + 1)); else
		fail=$((fail + 1))
		printf 'FAIL [%s] %s\n' "$AWK" "$n" >&2
	fi
}
no_() { # NAME cmd...
	local n=$1
	shift
	if "$@"; then
		fail=$((fail + 1))
		printf 'FAIL [%s] %s (expected false)\n' "$AWK" "$n" >&2
	else pass=$((pass + 1)); fi
}

# --- the made-up relay ---------------------------------------------------------
R=$T/root B=$T/bin X=$T/fx
SECRET=CANARYsecret99 UUID=6f1d3c52-0b7e-4f0a-9a55-3c1f2e4d5b6a
mkdir -p "$R/proc" "$B" "$X" "$T/out" "$T/run" "$T/work"

put() { # FILE LINE...
	local f=$R/$1
	shift
	mkdir -p -- "${f%/*}"
	printf '%s\n' "$@" >"$f"
}
# process: PID COMM START TICKS RSS-PAGES UNIT
proc() {
	mkdir -p "$R/proc/$1/fd" "$R/proc/$1/fdinfo"
	put "proc/$1/stat" "$1 ($2) S 1 1 1 0 -1 4194304 10 0 $((3 + ${7:-0})) 0 $4 5 0 0 20 0 9 0 $3 1000000 $5 184 1 1 0 0"
	put "proc/$1/comm" "$2"
	put "proc/$1/cgroup" "0::/system.slice/$6"
	put "proc/$1/limits" "Limit                     Soft Limit           Hard Limit           Units" "Max processes             5                    5                    processes" "Max open files            1048576              1048576              files"
	put "proc/$1/oom_score_adj" -900
	put "proc/$1/smaps_rollup" "Rss: 1 kB" "Pss_Anon:     $(($5 * 4 - 100)) kB"
	printf '%s\0--token\0%s\0' "$2" "$SECRET" >"$R/proc/$1/cmdline"
	printf 'TOKEN=%s\0' "$SECRET" >"$R/proc/$1/environ"
}
static() {
	put etc/os-release 'PRETTY_NAME="Ubuntu 24.04.3 LTS"' 'NAME="Ubuntu"' 'VERSION_ID="24.04"' 'ID=ubuntu'
	put etc/sysctl.conf '# comment' 'net.ipv4.ip_forward = 1' 'vm.swappiness=10'
	mkdir -p "$R/etc/sysctl.d" "$R/run/systemd/system" "$R/sys/module/nf_tables" "$R/var/log/qzop"
	put proc/sys/kernel/hostname relay-test
	put sys/class/dmi/id/sys_vendor "VMware, Inc."
	put sys/class/dmi/id/product_name "VMware Virtual Platform"
	put proc/sys/kernel/osrelease 6.8.0-90-generic
	put proc/sys/kernel/random/boot_id 11111111-2222-3333-4444-555555555555
	put proc/sys/net/ipv4/tcp_congestion_control bbr
	put proc/sys/net/ipv4/tcp_mem $'100\t200\t300'
	put proc/sys/net/netfilter/nf_conntrack_max 1000
	put proc/net/route $'Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT' $'bh0\t000A63\t0\t1\t0\t0\t0\tFF\t0\t0\t0' $'ens160\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0'
	mkdir -p "$R/sys/class/net/ens160/device" "$R/sys/class/net/ens160/queues/rx-0" "$R/sys/class/net/ens160/queues/rx-1" "$R/sys/class/net/ens160/queues/tx-0" "$R/sys/class/net/bh0" "$R/sys/class/net/rt0" "$R/sys/drivers/vmxnet3"
	ln -sfn "$R/sys/drivers/vmxnet3" "$R/sys/class/net/ens160/device/driver"
	put sys/class/net/ens160/mtu 1500
	put sys/class/net/ens160/tx_queue_len 1000
	put sys/class/net/ens160/ifindex 2
	put sys/class/net/bh0/ifindex 7
	put sys/class/net/bh0/mtu 1320
	put sys/class/net/bh0/tun_flags 0x1001
	put sys/class/net/rt0/ifindex 8
	put sys/class/net/rt0/tun_flags 0x1001
	put proc/interrupts '            CPU0       CPU1' '  57:   1   2   PCI-MSI 1-edge   ens160-rxtx-0' '  58:   1   2   PCI-MSI 1-edge   ens160-rxtx-1' ' NMI:  0 0 Non-maskable'
	put proc/irq/57/effective_affinity_list 0
	put proc/irq/58/effective_affinity_list 1
	put etc/qzop/qzop-shield.nft '# qzop-shield: mode=enforce max=300 rate=200/second burst=400 penalty=0 dev=ens160 setdev= ports=443,8443 peers=203.0.113.77 allow= cap=65535 at=1798000000'
	put run/qzop/status.json '{' '"schema":"qzop.status",' '"schema_version":"1.5",' '"qzop_version":"2.4.0","qzop_commit":"f2eacded5492b01c74932a4b434c815e083f3794",' '"generated_at_unix":1798000100,' '"complete":true,"errors":[],"config_hash":"0123456789abcdef",' \
		'"host":{"hostname":"relay-test","role_class":"relay"},"health":{"score":91,"grade":"A","critical":0,"warning":1,"info":1},' \
		"\"findings\":[{\"id\":\"conn_flood\",\"code\":\"conn_flood\",\"since_unix\":1,\"severity\":\"WARN\",\"category\":\"kernel\",\"points\":3,\"title\":\"Outside address with very many connections: 198.51.100.7\"},{\"id\":\"x\",\"code\":\"dns_slow\",\"since_unix\":null,\"severity\":\"INFO\",\"category\":\"dns\",\"points\":0,\"title\":\"A \\\"quoted\\\" title, with [brackets] {and} $SECRET\"}]," \
		'"state":{"dns":{"intercepted":true,"stale_pct":4.5},"guardian":{"last_tick_unix":1798000000,"last_tick_duration_ms":5100},"flood":{"sources":[{"address":"198.51.100.7","sockets":900}]}},' \
		'"boot_cumulative":{"dns":{"stale_answers":77,"stale_answers_at_unix":1798000000}},' \
		'"tunnels":[{"unit":"backhaul-a.service","class":"live","config":{"mode":"server","transport":"tcptun","mtu":1320,"peer":"203.0.113.77","config_file":"/root/a.toml"},"state":{"verdict":"LIVE","main_pid":200,"interfaces":["bh0"],"mss_clamp":{"active":true,"ipv4":1280,"ipv6":1260}}}]}'
	# what must never be read
	put etc/x-ui/x-ui.db "$SECRET"
	put usr/local/x-ui/bin/config.json "{\"id\":\"$UUID\",\"email\":\"someone@example.org\",\"k\":\"$SECRET\"}"
	put root/a.toml "token = \"$SECRET\""
	put etc/rtun/config.json "$SECRET"
	put etc/ssh/ssh_host_ed25519_key "$SECRET"
}
# state N: 1, then 2 (10.00 s later)
cpu() { echo "$1 $2 0 $3 $4 $5 0 $6 $7 0 0"; } # NAME user sys idle iowait softirq steal
state() {
	local n=$1 o=$(($1 - 1))
	put proc/uptime "$((1000 + o * 10)).00 5000.00"
	#                     user sys idle iowait softirq steal: the sums grow by 1000 per CPU
	put proc/stat "$(cpu cpu $((1000 + o * 300)) $((1000 + o * 200)) $((9000 + o * 1100)) $((10 + o * 20)) $((100 + o * 360)) $((5 + o * 20)))" \
		"$(cpu cpu0 $((500 + o * 100)) $((500 + o * 100)) $((4500 + o * 790)) $((5 + o * 10)) 50 5)" \
		"$(cpu cpu1 $((500 + o * 200)) $((500 + o * 100)) $((4500 + o * 310)) $((5 + o * 10)) $((50 + o * 360)) $((0 + o * 20)))" \
		"ctxt $((5000 + o * 12340))" "btime 1700000000" "procs_running 3" "procs_blocked 1"
	put proc/loadavg "1.50 1.00 0.50 3/200 999"
	put proc/pressure/cpu "some avg10=12.50 avg60=1.00 avg300=1.00 total=$((1000000 + o * 2500000))" "full avg10=0.00 avg60=0.00 avg300=0.00 total=0"
	put proc/pressure/memory "some avg10=0.00 avg60=0.00 avg300=0.00 total=$((100 + o * 50000))" "full avg10=0.00 avg60=0.00 avg300=0.00 total=0"
	put proc/meminfo "MemTotal:       1000000 kB" "MemFree:  $((90000 - o * 10000)) kB" "MemAvailable:    $((204800 - o * 102400)) kB" "Buffers: 10 kB" "Cached: 20 kB" "SwapTotal: 500000 kB" "SwapFree: $((400000 - o * 10240)) kB" "Slab: 30 kB" "SReclaimable: 10 kB" "SUnreclaim: 20 kB"
	put proc/buddyinfo "Node 0, zone      DMA      1 1 1 1 1 1 1 1 1 1 3" "Node 0, zone    DMA32     50 40 30 20 10 9 $((8 - o)) 5 3 2 1"
	put proc/vmstat "pswpin $((10 + o * 7))" "pswpout 5" "oom_kill 0" "pgmajfault $((100 + o * 3))" "nr_free_pages 5"
	put proc/net/dev "Inter-|   Receive                                                |  Transmit" " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed" \
		"    lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0" \
		"ens160:$((5000000 + o * 12500000)) $((9000 + o * 40000)) 0 $((3 + o * 2)) 0 0 0 0 $((7000000 + o * 25000000)) $((9000 + o * 50000)) 0 0 0 0 0 0" \
		"   bh0: $((100 + o * 1250000)) $((10 + o * 1000)) 0 0 0 0 0 0 $((200 + o * 2500000)) $((20 + o * 2000)) 0 $((1 + o * 5)) 0 0 0 0" \
		"   rt0: 5 5 0 0 0 0 0 0 5 5 0 0 0 0 0 0"
	# softnet: CPU 0 wraps at 2^32 (processed fffffff0 -> 10 = 32), CPU 1 drops 3
	if ((n == 1)); then
		put proc/net/softnet_stat "fffffff0 00000000 00000002 0 0 0 0 0 0 0 0 0 0 00000000 0" "00000100 00000001 00000000 0 0 0 0 0 0 0 0 0 0 00000001 0"
	else
		put proc/net/softnet_stat "00000010 00000000 00000009 0 0 0 0 0 0 0 0 0 0 00000000 0" "00000200 00000004 00000000 0 0 0 0 0 0 0 0 0 0 00000001 0"
	fi
	put proc/net/snmp "Ip: Forwarding InDiscards" "Ip: 1 $((5 + o))" "Tcp: RtoAlgorithm ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors" \
		"Tcp: 1 1 1 1 $((1 + o * 4)) 55 $((1000 + o * 9000)) $((2000 + o * 20000)) $((10 + o * 500)) 0 0 0" "Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors" "Udp: 1 1 1 1 $((1 + o * 6)) 1 1"
	put proc/net/netstat "TcpExt: SyncookiesSent ListenOverflows ListenDrops TCPTimeouts" "TcpExt: 0 $((3 + o * 2)) $((3 + o * 2)) 7"
	put proc/net/sockstat "sockets: used 100" "TCP: inuse 50 orphan 4 tw 33 alloc 60 mem 7" "UDP: inuse 1 mem 1"
	put proc/net/stat/nf_conntrack "entries  clashres found new invalid ignore delete chainlength insert insert_failed drop early_drop icmp_error  expect_new expect_create expect_delete search_restart" \
		"0a 0 0 0 0 0 0 0 0 00000001 $(printf '%08x' $((10 + o * 6))) 0 0 0 0 0 0" "0a 0 0 0 0 0 0 0 0 00000001 $(printf '%08x' $((16 + o * 10))) 0 0 0 0 0 0"
	put proc/sys/net/netfilter/nf_conntrack_count 750
	proc 100 systemd 1 $((100 + o)) 1000 init.scope
	proc 200 "backhaul_premiu" 5000 $((1000 + o * 250)) 5000 backhaul-a.service
	proc 300 "rtun (x) y" 5000 7 2000 rtun-client.service
	proc 400 dnsmasq 6000 9 500 dnsmasq.service
	proc 2 kthreadd 0 0 0 ""
	proc 11 ksoftirqd/1 0 $((100 + o * 60)) 0 ""
	put proc/11/stat "11 (ksoftirqd/1) S 2 0 0 0 -1 0 0 0 0 0 0 $((100 + o * 60)) 0 0 20 0 1 0 5 0 0"
	put proc/200/fdinfo/9 "pos: 0" $'iff:\tbh0'
	put proc/300/fdinfo/9 $'iff:\trt0'
	# xray was started again in between
	rm -rf -- "${R:?}/proc/500" "${R:?}/proc/501"
	if ((n == 1)); then proc 500 xray-linux-amd6 7000 5000 $((100 * 256)) x-ui.service; else proc 501 xray-linux-amd6 100500 40 $((60 * 256)) x-ui.service; fi

	{
		printf 'NIC statistics:\n     Tx Queue#: 0\n       TSO pkts tx: 0\n       ucast pkts tx: %d\n       drv dropped tx total: 0\n       ring full: %d\n' $((100 + o * 50000)) $((5 + o * 11))
		printf '     Rx Queue#: 0\n       LRO pkts rx: %d\n       ucast pkts rx: %d\n       mcast pkts rx: 0\n       pkts rx OOB: 50\n       pkts rx err: 0\n       drv dropped rx total: 0\n     rx buf alloc fail: 0\n' $((10 + o * 1000)) $((10 + o * 9000))
		printf '     Rx Queue#: 1\n       ucast pkts rx: %d\n       pkts rx OOB: %d\n       pkts rx err: 0\n       drv dropped rx total: 1\n     rx buf alloc fail: %d\n     tx timeout count: 0\n' $((10 + o * 29700)) $((1000 + o * 300)) $((o * 2))
	} >"$X/ethtool-S"
	{
		printf 'qdisc mq 0: dev ens160 root \n Sent 1 bytes 1 pkt (dropped 999, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0\n'
		printf 'qdisc fq 8001: dev ens160 parent :1 limit 10000p flow_limit 1000p \n Sent %d bytes %d pkt (dropped %d, overlimits 0 requeues %d) \n backlog 12Kb 8p requeues 3\n  flows 40 (inactive 30 throttled 6)\n  gc 0 highprio 5 throttled 100 flows_plimit %d horizon_drops 0\n' $((o * 5)) $((100 + o * 50000)) $((10 + o * 40)) $((3 + o)) $((10 + o * 30))
		printf 'qdisc fq_codel 0: dev bh0 root refcnt 2 limit 10240p \n Sent 5 bytes %d pkt (dropped %d, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0\n  maxpacket 1 drop_overlimit 0\n' $((5 + o * 2000)) $((1 + o * 5))
		printf 'qdisc noqueue 0: dev lo root refcnt 2 \n Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0\n'
	} >"$X/tc"
	{
		printf 'table inet qzop_shield {\n\tchain guard {\n\t\ttype filter hook prerouting priority raw + 5; policy accept;\n'
		printf '\t\tip saddr 203.0.113.77 return\n\t\tadd @rate4 { ip saddr limit rate over 200/second } counter packets %d bytes 1 drop comment "rate"\n' $((5 + o * 20))
		printf '\t\tadd @conn4 { ip saddr ct count over 300 } counter packets %d bytes 1 drop comment "connections"\n' $((o * 100))
		printf '\t\tcounter packets %d bytes 9 comment "passed"\n\t}\n}\n' $((1000 + o * 60))
	} >"$X/nft-guard"
	# sockets: 10.0.0.5 is this server
	{
		echo 'LISTEN 0 4096 0.0.0.0:443 0.0.0.0:*'
		echo 'LISTEN 0 4096 *:2005 *:*'
		echo 'LISTEN 0 4096 0.0.0.0:3080 0.0.0.0:*'
		echo 'LISTEN 0 4096 0.0.0.0:2087 0.0.0.0:*'
		awk -v o="$o" 'BEGIN {
			for (i = 0; i < 260; i++) print "ESTAB 0 " (i < 2 ? 100 : 0) " 10.0.0.5:443 198.51.100.7:" 1000 + i " cubic rtt:80/1 x"
			for (i = 0; i < 120 * o; i++) print "SYN-RECV 0 0 10.0.0.5:443 198.51.100.8:" 1000 + i
			for (i = 0; i < 9; i++) print "ESTAB 0 0 [::ffff:10.0.0.5]:443 [::ffff:198.51.100.9]:" 1000 + i " bbr rtt:20.5/1"
			for (i = 0; i < 4; i++) print "ESTAB 0 0 [2001:db8:1::5]:443 [2001:db8:9:8:" i "::1]:" 1000 + i
			for (i = 0; i < 500; i++) print "ESTAB 0 0 10.0.0.5:443 203.0.113.77:" 1000 + i      # the peer
			for (i = 0; i < 400; i++) print "ESTAB 0 0 10.0.0.5:2005 198.51.100.10:" 1000 + i     # SSH
			for (i = 0; i < 300; i++) print "ESTAB 0 0 10.0.0.5:3080 198.51.100.11:" 1000 + i     # a port of Backhaul with one address
			for (i = 0; i < 350; i++) print "ESTAB 0 0 10.0.0.5:2087 198.51.100.12:" 1000 + i     # rtun
			for (i = 0; i < 310; i++) print "ESTAB 0 0 10.0.0.5:443 10.99.0.2:" 1000 + i           # private: through the tunnel
			for (i = 0; i < 6; i++) print "ESTAB 0 0 10.0.0.5:" 40000 + i " 198.51.100.200:443 rtt:5/1"  # opened by this server
			print "CLOSE-WAIT 1 0 10.0.0.5:443 198.51.100.9:7"
			print "ESTAB 0 0 127.0.0.1:62789 127.0.0.1:5000"
		}' | sed 's/ *#.*//'
	} >"$X/ss"
}
fake() { # NAME <<SCRIPT
	{
		printf '#!/bin/bash\nX=%q\nprintf "%%s\\n" "%s $*" >>"$X/calls"\n' "$X" "$1"
		cat
	} >"$B/$1"
	chmod +x "$B/$1"
}
fake ss <<'E'
if [[ "$*" == *-Hltnp* ]]; then
	echo 'LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("backhaul_premiu",pid=200,fd=3))'
	echo 'LISTEN 0 4096 0.0.0.0:3080 0.0.0.0:* users:(("backhaul_premiu",pid=200,fd=4))'
	echo 'LISTEN 0 4096 0.0.0.0:2087 0.0.0.0:* users:(("rtun",pid=300,fd=4))'
	echo 'LISTEN 0 4096 *:2005 *:* users:(("sshd",pid=9,fd=4),("systemd",pid=1,fd=4))'
else
	[[ ! -e "$X/ss-fails" ]] || { printf 'ESTAB 0 0 10.0.0.5:443 198.51' && exit 1; }
	cat "$X/ss"
fi
E
fake ethtool <<'E'
case "$1" in
-S) cat "$X/ethtool-S" ;;
-g) printf 'Ring parameters for ens160:\nPre-set maximums:\nRX:\t\t4096\nTX:\t\t4096\nCurrent hardware settings:\nRX:\t\t1024\nTX:\t\t512\n' ;;
-k) printf 'Features:\nlarge-receive-offload: on\ngeneric-receive-offload: off [fixed]\n' ;;
-c) printf 'rx-usecs: 3\ntx-usecs: n/a\n' ;;
*) exit 1 ;;
esac
E
fake tc <<<'cat "$X/tc"'
fake nft <<'E'
case "$*" in
"list tables") printf 'table inet qzop_shield\ntable inet qzop_mss\ntable ip other\n' ;;
"list chain inet qzop_shield guard") cat "$X/nft-guard" ;;
"list table inet qzop_mss") printf '\t\toifname "bh0" meta nfproto ipv4 tcp flags syn tcp option maxseg size set 1280 comment "x"\n\t\toifname "bh0" meta nfproto ipv6 tcp flags syn tcp option maxseg size set 1240\n' ;;
*) exit 1 ;;
esac
E
fake dig <<'E'
if [[ "$*" == *hits.bind* ]]; then
	read -r h m u f <"$X/dns"
	printf 'hits.bind.\t0\tCH\tTXT\t"%s"\nmisses.bind.\t0\tCH\tTXT\t"%s"\ninsertions.bind. 0 CH TXT "5"\nevictions.bind. 0 CH TXT "0"\nservers.bind. 0 CH TXT "192.0.2.53#53 %s %s" "192.0.2.54#53 7 1"\n' "$h" "$m" "$u" "$f"
elif [[ "$*" == *192.0.2.1* ]]; then
	echo ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1'
else
	printf ';; Query time: 41000 usec\n;; Query time: 700 usec\n'
fi
E
fake systemctl <<'E'
case "$1" in
list-units) printf 'backhaul-a.service loaded active running A\nqzop-guardian.timer loaded active waiting T\n' ;;
show) printf 'Id=backhaul-a.service\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=200\nNRestarts=2\nActiveEnterTimestamp=@1700000050\n\nId=qzop-guardian.timer\nActiveState=active\nSubState=waiting\nUnitFileState=enabled\nActiveEnterTimestamp=@1700000040\nLastTriggerUSec=@1700000900\n' ;;
*) exit 1 ;;
esac
E
static
export QZOP_CAPTURE_ROOT=$R
# shellcheck source=/dev/null
source "$TOOL"

# --- one run of the two states --------------------------------------------------
reset_run() { # what main sets
	STOP="" FINAL="" KEEP="" SHIELD="" SHMODE="" SHLINE="" NFTABLES="" NIC="" TUNS="" PORTS="" MAYBE="" PEERS="" DNSPID="" DNSJOB=""
	SEQ=0 SAMPLES=0 MISSED=0 FAILED=0 CLOCK=0 BYTES=0 FLIP=0 LASTMS="" DUE="" ASKED=0 DNSNEXT=0 PROBENEXT=0 GOFF=0 RTT=1 REFRESH=0 FINDNEXT=0
	declare -gA TUN_OF=()
	declare -ga WPIDS=() WUNITS=()
	rm -rf -- "${T:?}/run" "${T:?}/work" "${T:?}/out"
	mkdir -p "$T/run" "$T/work" "$T/out"
	RT=$T/run WORK=$T/work OUT=$T/out HZ=100 PAGE=4096 TOP_IPS=0 INTERVAL=10 DURATION=20 T_START=1798000000
	HOST=relay-test NAME=qzop-capture-relay-test-X ARCHIVE=$T/out/b.tar.gz
	GLOG=$R/var/log/qzop/guardian.log
	printf '%s\n' "$AWK_SAMPLE" >"$RT/sample.awk"
	: >"$RT/state.0"
	: >"$X/calls"
	echo "100 50 1000 10" >"$X/dns"
	put sys/class/net/bh0/ifindex 7
	echo "=== tick 1 (2026-12-28T10:00:00Z) ===" >"$GLOG"
	GOFF=$(stat -c %s "$GLOG")
	echo >"$RT/glog.mark"
}
two() { # samples 1 (base) and 2 -> LINE
	SLOW_EVERY=1
	state 1
	discover
	sample base || { cat "$RT/err" >&2 && return 1; }
	wait 2>/dev/null || true
	state 2
	SEQ=1 DUE=""
	sample || { cat "$RT/err" >&2 && return 1; }
}
j() { jq -c "$1" <<<"$LINE"; }

run_all() {
	local before s2
	reset_run
	yes_ "two samples" two
	eq "a line is one JSON object" "$(jq -s 'length, (.[0] | type)' <<<"$LINE" | paste -sd ' ')" '1 "object"'
	eq "awk said nothing" "$(cat "$RT/err")" ""
	eq "interval from the uptime, not from the clock" "$(j .dt)" 10.00

	# CPU: 2000 ticks in all, 1000 per CPU
	eq "CPU: all" "$(j .cpu.pct)" "[15.0,10.0,55.0,1.0,18.0,1.0]"
	eq "CPU: each" "$(j .cpu.per)" "[[10.0,10.0,79.0,1.0,0.0,0.0],[20.0,10.0,31.0,1.0,36.0,2.0]]"
	eq "load, context switches" "$(j '[.cpu.load, .cpu.running, .cpu.blocked, .cpu.ctxt_per_s]')" "[[1.5,1,0.5],3,1,1234]"
	eq "PSI: avg10 and the exact share of this interval" "$(j '[.psi.cpu.some10, .psi.cpu.some, .psi.memory.some, .psi.io]')" "[12.5,25.00,0.50,null]"
	eq "memory" "$(j '[.mem_kib.MemAvailable, .mem_kib.SwapUsed, .mem_kib.SUnreclaim, .mem_kib.AnonPages]')" "[102400,110240,20,null]"
	eq "free blocks, orders 6 to 10" "$(j .buddy_6_10)" '{"DMA":[1,1,1,1,3],"DMA32":[7,5,3,2,1]}'
	eq "vmstat: only what moved" "$(j .vm)" '{"pswpin":7,"pgmajfault":3}'

	# NIC
	eq "uplink" "$(j '[.nic.dev, .nic.rx_pkts, .nic.rx_bytes, .nic.rx_drop, .nic.tx_pkts, .nic.tx_bytes]')" '["ens160",40000,12500000,2,50000,25000000]'
	eq "RX queue 0: LRO and unicast, no loss" "$(j '.nic.rxq[0]')" '{"q":0,"pkts":10000,"oob":0,"alloc_fail":0,"drv_drop":0,"err":0}'
	eq "RX queue 1: loss" "$(j '.nic.rxq[1]')" '{"q":1,"pkts":29700,"oob":300,"alloc_fail":2,"drv_drop":0,"err":0}'
	eq "TX queue" "$(j .nic.txq)" '[{"q":0,"pkts":50000,"ring_full":11,"drv_drop":0,"err":null}]'
	eq "softnet: a wrap at 2^32 is counted" "$(j .softnet)" "[[32,0,7],[256,3,0]]"
	eq "fq of the uplink, without the mq above it" "$(j '.qdisc.ens160')" '{"pkts":50000,"drops":40,"overlimits":0,"requeues":1,"flows_plimit":30,"horizon_drops":0,"backlog_bytes":12288,"backlog_pkts":8,"throttled_flows":6}'
	eq "qdisc of the tunnel" "$(j '[.qdisc.bh0.pkts, .qdisc.bh0.drops, .qdisc.lo]')" "[2000,5,null]"
	eq "TCP" "$(j '[.tcp.CurrEstab, .tcp.InSegs, .tcp.OutSegs, .tcp.RetransSegs, .tcp.EstabResets]')" "[55,9000,20000,500,4]"
	eq "more TCP, UDP, IP: only what moved" "$(j '[.tcp_ext, .udp, .ip]')" '[{"ListenOverflows":2,"ListenDrops":2},{"RcvbufErrors":6},{"InDiscards":1}]'
	eq "conntrack: hexadecimal, summed over the CPUs" "$(j .conntrack)" '{"count":750,"max":1000,"drop":16,"early_drop":0,"insert_failed":0}'
	eq "tunnel interface" "$(j '[.tun.bh0.rx_pkts, .tun.bh0.rx_bytes, .tun.bh0.tx_pkts, .tun.bh0.tx_bytes, .tun.bh0.tx_drop, .tun.rt0.rx_pkts]')" "[1000,1250000,2000,2500000,5,0]"
	eq "--anti-flood" "$(j .shield)" '{"in_kernel":true,"mode":"enforce","passed":60,"conc_drop":100,"rate_drop":20,"penalty_drop":0,"observe_hits":0}'

	# processes
	eq "Backhaul: CPU, memory" "$(j '.proc[] | select(.pid == 200) | [.name, .unit, .start_unix, .rss_kib, .cpu_ticks, .cpu_pct, .pss_anon_kib]')" '["backhaul_premiu","backhaul-a.service",1700000050,20000,250,25.0,19900]'
	eq "a name with brackets and a blank" "$(j '.proc[] | select(.pid == 300) | [.name, .unit]')" '["rtun_(x)_y","rtun-client.service"]'
	eq "nothing about other processes" "$(j '[.proc[].pid] | sort')" "[200,300,400,501]"
	eq "xray started again" "$(j '[.events[] | [.event, .pid, .unit]] | sort')" '[["gone",500,"x-ui.service"],["started",501,"x-ui.service"]]'
	eq "a new process has no CPU time yet" "$(j '.proc[] | select(.pid == 501) | .cpu_ticks')" null
	eq "who takes the CPU, kernel threads too" "$(j .top_cpu)" '[["backhaul_premiu",25.0],["ksoftirqd/1",6.0]]'

	# connections: 198.51.100.7 has 260, .8 120 half-open, .9 9, one IPv6 network of /64 has 4
	eq "sockets" "$(j '[.sock.timewait, .sock.orphaned, .sock.syn_recv, .sock.close_wait, .sock.sendq_bytes, .sock.sendq_sockets]')" "[33,4,120,1,200,2]"
	eq "clients: who counts" "$(j '.inbound | [.addresses, .sockets, .max_single, .max_single_port, .over_100, .over_250, .syn_recv, .max_single_syn_recv]')" "[4,393,260,443,2,1,120,120]"
	eq "without SSH, rtun, the peer, a tunnel port, private addresses, own connections" "$(j '.inbound | [.ports, .private.sockets, .private.max_single, has("top")]')" '[{"443":393},310,310,false]'
	eq "RTT: clients" "$(j '.rtt_ms.clients[1] | . > 75 and . < 85')" true
	eq "RTT: outbound" "$(j '.rtt_ms.outbound[0] | . > 4.7 and . < 5.3')" true

	# DNS, guardian: from status.json; the first reading of dnsmasq arrived with this sample
	eq "guardian: from status.json" "$(j '[.guardian.last_tick_unix, .guardian.last_tick_duration_ms, .guardian.dns_stale.answers, .guardian.dns_stale.pct_since_start, .guardian.dns_intercepted]')" "[1798000000,5100,77,4.5,true]"
	eq "DNS probe" "$(j .dns_probe)" '{"forward_us":41000,"cache_us":700,"intercepted":true}'
	eq "DNS: one reading is no difference" "$(j '[.dns.local, .dns.forwarded]')" "[null,null]"

	# addresses: none, in the line and in every file but ss's own fixture
	no_ "no public address in the line" grep -Eq '198\.51\.100|203\.0\.113|2001:db8' <<<"$LINE$METRICS"
	no_ "nor in the working files" grep -rEq --exclude=sample.awk '198\.51\.100|2001:db8' "$RT" "$WORK"
	no_ "status.json's list of flooders is not copied" grep -q '"sources"' <<<"$LINE"

	# --- the third sample: counters that go back, or are gone -----------------------
	SEQ=2 DNSNEXT=0
	echo "=== tick 2 ===
tick timing: 6123 ms, 1450 ms of them on the CPU; dns=900 tunnels=1200
an unfinished line" >>"$GLOG"
	touch -d '+2 seconds' "$GLOG"
	state 3
	sed -i 's/^\(Tcp: 1 1 1 1 [0-9]* 55\) [0-9]*/\1 5/' "$R/proc/net/snmp" # InSegs began again
	sed -i 's/pkts rx OOB: 1600/pkts rx OOB: 3/' "$X/ethtool-S"
	put sys/class/net/bh0/ifindex 9 # the tunnel made its interface again
	rm -f "$R/proc/net/softnet_stat"
	yes_ "third sample" sample
	eq "a counter that went back: null, and named" "$(j '[.tcp.InSegs, .nic.rxq[1].oob, .resets]')" '[null,null,["rq.1.o","Tcp.InSegs"]]'
	eq "the others go on" "$(j '[.tcp.OutSegs, .nic.rxq[1].pkts, .nic.rxq[0].oob]')" "[20000,29700,0]"
	eq "a new interface with an old name: null, not a difference to the old one" "$(j '[.tun.bh0.rx_pkts, .tun.rt0.rx_pkts]')" "[null,0]"
	eq "a file that is gone" "$(j .softnet)" "[]"
	eq "no negative number anywhere" "$(jq -c '[.. | numbers | select(. < 0)]' <<<"$LINE")" "[]"
	eq "ticks from guardian.log: the times only" "$(j .guardian.ticks)" '[{"ms":6123,"cpu_ms":1450,"parts_ms":{"dns":900,"tunnels":1200}}]'

	# --- DNS counters: our own questions are taken off -------------------------------
	wait 2>/dev/null || true
	rm -f "$RT/dns" && DNSJOB="" DNSPID=400
	ASKED=5 && dns_ask 0
	echo "165 80 1040 12" >"$X/dns" # +65 hits, 5 of them ours; +30 forwarded; +40 sent, +2 failed
	mv "$RT/dns" "$T/d1"
	put proc/uptime "1050.00 1"
	dns_ask 5
	mv "$RT/dns" "$T/d2"
	SEQ=3 DNSPID=""
	put proc/uptime "1021.00 1"
	mv "$T/d1" "$RT/dns" && DNSJOB=999999999
	yes_ "sample with DNS counters" sample
	SEQ=4
	put proc/uptime "1051.00 1"
	mv "$T/d2" "$RT/dns" && DNSJOB=999999999
	yes_ "and the next ones" sample
	eq "DNS: differences" "$(j .dns)" '{"dt":30.00,"local":60,"forwarded":30,"insertions":0,"evictions":0,"upstream_queries":40,"upstream_retried_or_failed":2}'

	# ss that is stopped in the middle of a line gives no numbers, instead of wrong ones
	SEQ=5
	: >"$X/ss-fails"
	put proc/uptime "1061.00 1"
	yes_ "ss fails" sample
	rm -f "$X/ss-fails"
	eq "ss failed: null" "$(j '[.sock.estab, .sock.error, .inbound]')" '[null,"ss rc 1",null]'

	# --- with --include-top-ips -------------------------------------------------------
	reset_run
	TOP_IPS=1
	yes_ "two samples with --include-top-ips" two
	eq "only the heavy ones are named, ordinary clients get a label" "$(j '[.inbound.top[] | [.src, .sockets, .syn_recv, .port]]')" \
		'[["198.51.100.7",260,0,443],["198.51.100.8",120,120,443],["src1",9,0,443],["src2",4,0,443]]'
	no_ "no ordinary client" grep -Eq '198\.51\.100\.(9|1[0-9])|203\.0\.113|2001:db8' <<<"$LINE"
	eq "and only those pass the last gate" "$(tr ' ' '\n' <<<"$KEEP" | grep -c '^198\.51\.100\.[78]$')" 2
	before=$(j '.inbound.top[2].src')
	SEQ=2
	yes_ "one more" sample
	eq "a label stays with its address" "$(j '.inbound.top[2].src')" "$before"

	# --- header, summary, bundle -------------------------------------------------------
	reset_run
	state 1
	snapshot "$WORK/start.json"
	yes_ "the snapshot is JSON" jq -e . "$WORK/start.json" >/dev/null
	h() { jq -c "$1" "$WORK/start.json"; }
	eq "host" "$(h '[.host.hostname, .host.os, .host.kernel, .host.virt, .host.vcpus, .boot_id]')" '["relay-test","Ubuntu 24.04.3 LTS","6.8.0-90-generic","vmware",2,"11111111-2222-3333-4444-555555555555"]'
	eq "NIC" "$(h '.nic | [.dev, .driver, .mtu, .rx_ring, .rx_ring_max, .tx_ring, .rx_queues, .tx_queues, .txqueuelen]')" '["ens160","vmxnet3",1500,1024,4096,512,2,1,1000]'
	eq "NIC: which CPU serves which queue" "$(h .nic.irq_cpus)" '{"ens160-rxtx-0":"0","ens160-rxtx-1":"1"}'
	eq "services" "$(h '[.services[] | [.unit, .state, .main_pid, .active_since_unix, .restarts]]')" '[["backhaul-a.service","active",200,1700000050,2],["qzop-guardian.timer","active",null,1700000040,null]]'
	eq "tunnels: whose interface" "$(h '[.tunnels.interfaces[] | [.dev, .mtu, .process, .unit]]')" '[["bh0",1320,"backhaul_premiu","backhaul-a.service"],["rt0",null,"rtun (x) y","rtun-client.service"]]'
	eq "clamps" "$(h '[.tunnels.mss_clamps[] | [.dev, .direction, .family, .mss]]')" '[["bh0","out","ipv4",1280],["bh0","out","ipv6",1240]]'
	eq "sysctl" "$(h '[.sysctl["net.ipv4.tcp_congestion_control"], .sysctl["net.ipv4.tcp_mem"]]')" '["bbr","100 200 300"]'
	eq "/etc/sysctl.conf that nothing reads (26.04)" "$(h .etc_sysctl_conf)" '{"exists":true,"read_at_boot":false,"settings":2,"keys":["net.ipv4.ip_forward","vm.swappiness"]}'
	virt() { put sys/class/dmi/id/sys_vendor "$1" && put sys/class/dmi/id/product_name "Model 1" && put sys/devices/system/clocksource/clocksource0/available_clocksource "$2" && put proc/cpuinfo "$3" && find_virt && echo "$REPLY"; }
	eq "virtualization: by the clock where the provider wrote its own name into DMI" "$(virt Hetzner 'kvm-clock tsc acpi_pm ' '')" kvm
	eq "virtualization: only the CPU says so" "$(virt Acme 'tsc acpi_pm ' 'flags		: fpu hypervisor lahf_lm')" vm-other
	eq "virtualization: hardware" "$(virt 'Dell Inc.' 'tsc hpet ' 'flags		: fpu lahf_lm')" none
	put run/systemd/container lxc
	eq "virtualization: container" "$(virt 'Dell Inc.' tsc '')" lxc
	rm -rf -- "${R:?}/run/systemd/container" "${R:?}/proc/cpuinfo" "${R:?}/sys/devices"
	static
	ln -sf ../sysctl.conf "$R/etc/sysctl.d/99-sysctl.conf"
	snap_sysctl_conf
	eq "and one that is linked (24.04)" "$(jq .read_at_boot <<<"$REPLY")" true
	rm -f "$R/etc/sysctl.d/99-sysctl.conf"
	eq "--anti-flood: peers only as a number" "$(h '.shield | [.in_kernel, .mode, .max, .rate, .ports, .peers_count, .allow_count, .live.passed]')" '[true,"enforce",300,"200/second","443,8443",1,0,1000]'
	eq "nft: names" "$(h .nft_tables)" '["inet qzop_shield","inet qzop_mss","ip other"]'
	eq "qzop" "$(h '.qzop | [.schema_version, .qzop_version, .config_hash, .complete, .health.score, .host.role_class]')" '["1.5","2.4.0","0123456789abcdef",true,91,"relay"]'
	eq "findings: the code, not the title" "$(h '[.qzop.findings[] | [.code, .severity, .title]]')" '[["conn_flood","WARN",null],["dns_slow","INFO",null]]'
	eq "processes: xray has no unit of its own" "$(h '[.processes[] | [.name, .pid, .start_unix, .unit, .max_open_files, .oom_score_adj]] | .[0, -1]')" '["backhaul_premiu",200,1700000050,"backhaul-a.service",1048576,-900]
["xray-linux-amd6",500,1700000070,"x-ui.service",1048576,-900]'
	no_ "status.json: no peer, no path, no flooder" grep -Eq '203\.0\.113|198\.51\.100|a\.toml' "$WORK/start.json"
	eq "status.json that is broken" "$(awk -v file=/dev/null "$AWK_STATUS" </dev/null)" null

	SLOW_EVERY=1
	discover
	sample base
	for s2 in 2 3 4; do
		state "$s2"
		SEQ=$((s2 - 1))
		echo "tick timing: 6123 ms, 1450 ms of them on the CPU; dns=900" >>"$GLOG"
		touch -d "+$s2 seconds" "$GLOG"
		sample
		printf '%s\n' "$LINE" >>"$WORK/samples.jsonl"
		printf '%s\n' "$METRICS" >>"$WORK/metrics"
	done
	SAMPLES=3 STOP=duration
	# something that should not be there gets into a file
	printf '{"t":1,"x":"vless://%s@203.0.113.9:443?x=1#n %s someone@example.org 203.0.113.9 2001:db8::7 10.99.0.1 fd00::1 rtun@a.service 10:20:30 1.2.3"}\n' "$UUID" "$UUID" >>"$WORK/samples.jsonl"
	sed -i 's/"mtu":1500/"mtu":9000/' "$WORK/start.json"
	proc 200 "backhaul_premiu" 5000 1000 5000 backhaul-a.service
	finalize >"$T/said"
	rm -rf -- "${T:?}/x" && mkdir "$T/x" && tar -C "$T/x" -xzf "$ARCHIVE"
	D=$T/x/$NAME
	eq "three files" "$(cd "$D" && echo *)" "header.json samples.jsonl summary.md"
	eq "only root reads the bundle" "$(stat -c %a "$ARCHIVE")" 600
	eq "every line of samples.jsonl is JSON" "$(jq -s length "$D/samples.jsonl")" 4
	yes_ "header.json is JSON" jq -e '.start.boot_id and .end.boot_id and .stopped_by == "duration" and .samples == 3' "$D/header.json" >/dev/null
	eq "the last gate" "$(tail -n 1 "$D/samples.jsonl" | jq -r .x)" "[link] [uuid] [email] [ip4] [ip6] 10.99.0.1 fd00::1 rtun@a.service 10:20:30 1.2.3"
	yes_ "and it says so" grep -q '^5 strings that looked like' "$D/summary.md"
	no_ "no secret" grep -rq "$UUID\|someone@\|vless\|token" "$D"
	no_ "nor the canary, which even a title in status.json has" grep -rq "$SECRET" "$D"
	yes_ "summary: MTU changed" grep -q 'Changed during the capture: nic.mtu 9000 -> 1500' "$D/summary.md"
	yes_ "summary: restarted" grep -q '^- [*][*]WARN[*][*] Restarted: xray-linux-amd6 (x-ui.service), between ' "$D/summary.md"
	yes_ "summary: each of the two" grep -q ' started: xray-linux-amd6, PID 501 (x-ui.service)$' "$D/summary.md"
	yes_ "summary: loss of queue 1" grep -Eq 'RX queue 1 lost 900 packets \(10000\.0 per million\) in 3 of 3 samples, at most 300' "$D/summary.md"
	yes_ "summary: tick" grep -q '^| guardian tick ms' "$D/summary.md"
	yes_ "the result names file, size, samples" grep -q "Samples: 3" "$T/said"
	no_ "summary: awk went through" grep -qi 'awk:' "$T/said" "$D/summary.md"

	# --- only reading commands were called ------------------------------------------------
	eq "ethtool: only -S -g -k -c" "$(awk '$1 == "ethtool" { print $2 }' "$X/calls" | sort -u | paste -sd ' ')" "-S -c -g -k"
	eq "nft: only list" "$(awk '$1 == "nft" { print $2 }' "$X/calls" | sort -u)" list
	eq "tc: only show" "$(awk '$1 == "tc"' "$X/calls" | sort -u | paste -sd '|')" "tc -s qdisc show|tc qdisc show"
	eq "systemctl: only list-units, show" "$(awk '$1 == "systemctl" { print $2 }' "$X/calls" | sort -u | paste -sd ' ')" "list-units show"

	# units and interfaces by name: one more in the list moves the others
	printf '{"processes":[{"pid":1}],"services":[{"unit":"b.service","main_pid":5,"last_trigger_unix":1}],"tunnels":{"interfaces":[{"dev":"bh0","ifindex":7}]}}' >"$T/a.json"
	printf '{"processes":[{"pid":2}],"services":[{"unit":"a.service","main_pid":9},{"unit":"b.service","main_pid":6,"last_trigger_unix":2}],"tunnels":{"interfaces":[{"dev":"aa","ifindex":1},{"dev":"bh0","ifindex":7}]}}' >"$T/b.json"
	eq "changed: by name" "$(awk -v a="$T/a.json" -v b="$T/b.json" "$AWK_DIFF" </dev/null | grep -v '[.]\(unit\|dev\)' | sort | tr '\t\n' ' |')" "a.service.main_pid null 9|aa.ifindex null 1|b.service.main_pid 5 6|"

	summary_math
}

# The numbers of the summary, from numbers that are known
summary_math() {
	local s
	reset_run
	cp "$R/proc/meminfo" "$T/meminfo"
	put proc/meminfo "MemTotal: 1000000 kB"
	awk 'BEGIN {
		for (i = 1; i <= 200; i++) {
			t = 1798000000 + i * 10
			printf "m cpu.idle %.6f .\n", i / 2                      # 0.5 .. 100: p5 5, p50 50, p95 95
			printf "m mem.available_mib %d .\n", 300 - i           # at least 100
			printf "m nic.rx_pps %d .\n", (i == 50 ? 9000 : 1000)
			oob = i == 50 ? 5000 : (i % 20 == 0 ? 10 : 0)           # 1 burst, 10 small ones
			printf "q 3 100000 %d 0 0 10.00 .\n", oob
			printf "x xray x-ui.service 7:99 %d %d 5.0 .\n", t, 200 * 1024 + i * 10 * 1024 / 36   # 100 MiB per hour
			printf "x dnsmasq - 8:99 %d %d 1.0 .\n", t, 5000 + (i % 2) * 8
			printf "d 90 10 0 .\n"
			if (i % 50 == 0) for (k = 0; k < 2; k++) printf "e %d %s backhaul backhaul-b.service %d .\n", t, (k ? "started" : "gone"), 1000 + i - k
			printf "s 4.5 %d %d .\n", (i < 90 ? 1000 : 1700), 1798000000 + (i < 90 ? 0 : 900)
			if (i == 77) print "m guardian.tick_ms 21500 ."; else if (i % 18 == 0) print "m guardian.tick_ms 5000 ."
			printf "T %d 10.00 .\n", t
			if (i == 100) printf "m cpu.idle 9"     # a line cut short by a crash is no number
			if (i == 100) printf "\n"
		}
	}' >"$WORK/metrics"
	printf '{}' >"$WORK/start.json"
	printf '{}' >"$WORK/end.json"
	STOP=duration
	make_summary
	s=$(<"$WORK/summary.md")
	eq "percentiles, and when it was worst" "$(grep '^| idle %, all' <<<"$s")" "| idle %, all CPUs | 0.5 | 1.0 | 5.0 | 50.0 | 95.0 | 99.0 | 100.0 | $(printf '%(%H:%M:%S)T' 1798000010) |"
	eq "MemAvailable: worst = least" "$(grep '^| MemAvailable' <<<"$s")" "| MemAvailable MiB | 100 | 101 | 109 | 199 | 289 | 297 | 299 | $(printf '%(%H:%M:%S)T' 1798002000) |"
	yes_ "slope" grep -q '^| xray | x-ui.service | 7 | 200 | 200.3 | 255.6 | 255.6 | +100.0 | 1.00 | 5.0 | 5.0 |$' <<<"$s"
	yes_ "growth is flagged" grep -q '^- \*\*CRIT\*\* xray (PID 7) grows: RSS 200 to 256 MiB, +100 MiB per hour' <<<"$s"
	no_ "noise is not" grep -q 'dnsmasq (PID 8) grows' <<<"$s"
	yes_ "loss in bursts" grep -q 'RX queue 3 lost 5 100 packets (254.9 per million) in 11 of 200 samples, at most 5 000 in one ('"$(printf '%(%H:%M:%S)T' 1798000500)"'); 100 % of it in the worst 5 % of the samples: bursts' <<<"$s"
	yes_ "tick over 20 s" grep -q 'A guardian tick took 21.5 s (p50 5.0 s)' <<<"$s"
	yes_ "DNS share" grep -q 'DNS: 20 000 questions, 90.0 % answered locally' <<<"$s"
	eq "worst first" "$(grep -o '^- \*\*[A-Z]*' <<<"$s" | uniq | tr -d '*\n')" "- CRIT- WARN- INFO"
	yes_ "a crash loop is one line" grep -q 'Not steady: backhaul (backhaul-b.service) started 4 and ended 4 times' <<<"$s"
	yes_ "stale answers of this time" grep -q "^Stale answers from $(printf '%(%H:%M:%S)T to %(%H:%M:%S)T' 1798000000 1798000900), the two readings of the guardian: 700\.$" <<<"$s"
	cp "$T/meminfo" "$R/proc/meminfo"
	# steady loss
	awk 'BEGIN { for (i = 1; i <= 100; i++) printf "q 0 100000 20 0 0 10.00 .\nT %d 10.00 .\n", 1798000000 + i * 10 }' >"$WORK/metrics"
	make_summary
	yes_ "steady loss" grep -q 'spread over the samples: steady loss' "$WORK/summary.md"
	: >"$WORK/metrics"
	make_summary
	yes_ "nothing recorded" grep -q 'No complete sample' "$WORK/summary.md"
}

# --- options and refusals (no awk) ------------------------------------------------
opt() { (parse_args "$@" && echo "$DURATION $INTERVAL $TOP_IPS $BACKGROUND $OUT") 2>&1; }
eq "default" "$(opt)" "900 10 0 0 /tmp"
eq "minutes" "$(opt --duration 30m --interval 15)" "1800 15 0 0 /tmp"
eq "hours, --x=y" "$(opt --duration=2h --out=/var/tmp --include-top-ips --background)" "7200 10 1 1 /var/tmp"
eq "seconds" "$(opt --duration 90 --interval 5s)" "90 5 0 0 /tmp"
for a in "--duration 0m" "--duration 25h" "--duration x" "--duration 4s" "--duration" "--interval 4" "--interval 301" "--interval x" "--interval" "--what"; do
	# shellcheck disable=SC2086
	no_ "refused: $a" opt $a >/dev/null
done
host() { # ID VERSION
	put etc/os-release "ID=$1" "VERSION_ID=\"$2\""
	(EUID_=0 OUT=$T/out && check_host) 2>&1
}
if ((EUID == 0)); then
	yes_ "24.04" host ubuntu 24.04
	yes_ "26.04" host ubuntu 26.04
	no_ "22.04" host ubuntu 22.04 >/dev/null
	no_ "Debian" host debian 12 >/dev/null
fi
static

# --- everything, with each awk -----------------------------------------------------
n=0
for AWK in gawk mawk; do
	p=$(command -v "$AWK") || continue
	n=$((n + 1))
	mkdir -p "$T/awk-$AWK"
	ln -sf "$p" "$T/awk-$AWK/awk"
	OLD=$PATH
	PATH=$T/awk-$AWK:$B:$PATH
	hash -r
	run_all
	PATH=$OLD
done
((n)) || { echo "needs gawk or mawk" >&2 && exit 2; }
((n == 2)) || echo "note: only one of gawk and mawk is installed"

printf '\ncapture unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

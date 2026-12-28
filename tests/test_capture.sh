#!/usr/bin/env bash
#
# tools/qzop-capture.sh for real: this machine's /proc, NIC, sockets and
# systemd, clients in a network namespace, a tunnel interface, a dnsmasq, a
# Backhaul-like unit that restarts meanwhile. 15 s captures every 5 s, side by
# side: with gawk and with mawk, stopped with Ctrl-C and SIGTERM, over its size
# limit, in the background, after a SIGKILL. And under strace: which files it
# opens, and that it writes nowhere but into its own directories.
#
#   sudo tests/test_capture.sh [show]     show = print one of the bundles, too
#
set -euo pipefail

REPO=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
TOOL=$REPO/tools/qzop-capture.sh CONNS=$REPO/tests/fixtures/conns.py
((EUID == 0)) || { echo "needs root" >&2 && exit 2; }
for c in jq python3 ip ss; do command -v "$c" >/dev/null || { echo "needs $c" >&2 && exit 2; }; done
T=$(mktemp -d /tmp/qzop-capt.XXXXXX)
NS=qzopcap U=backhaul-qzopcap.service SECRET=CANARYsecret77 UUID=0c1d2e3f-1111-4222-8333-444455556666
SYSTEMD="" PIDS=()
[[ ! -d /run/systemd/system ]] || SYSTEMD=1
pass=0 fail=0
ok() { # NAME cmd...
	local n=$1
	shift
	if "$@"; then pass=$((pass + 1)) && echo "ok   $n" >&3; else fail=$((fail + 1)) && echo "FAIL $n" >&3; fi
}
exec 3>&1 # (their own output often goes to /dev/null)
not() { ! "$@"; }
eq() { if [[ "$2" == "$3" ]]; then pass=$((pass + 1)) && echo "ok   $1"; else fail=$((fail + 1)) && echo "FAIL $1: got [$2] want [$3]"; fi; }
cleanup() {
	local p rc=$?
	set +e
	for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
	if [[ -n "$SYSTEMD" ]]; then
		systemctl stop "$U" 2>/dev/null
		rm -f "/run/systemd/system/$U"
		systemctl daemon-reload
	fi
	ip netns del "$NS" 2>/dev/null
	ip link del qzcap0 2>/dev/null
	if ((rc == 0)); then rm -rf -- "${T:?}"; else echo "left for a look: $T"; fi
}
trap cleanup EXIT

# --- a server with something on it ---------------------------------------------------
ip netns add "$NS"
ip link add qzcap0 type veth peer name qzcap1 netns "$NS"
ip addr add 10.78.0.1/24 dev qzcap0
ip link set qzcap0 up
ip -n "$NS" addr add 10.78.0.2/24 dev qzcap1
ip -n "$NS" link set qzcap1 up
ip -n "$NS" link set lo up
for i in 207 208; do
	ip -n "$NS" addr add "198.51.100.$i/32" dev qzcap1
	ip route add "198.51.100.$i/32" via 10.78.0.2
done
sysctl -qw net.ipv4.conf.qzcap0.rp_filter=0 || true

# secrets where they are on a real server: on the command line, in the
# environment and in the configuration of a process it looks at
py=$(readlink -f "$(command -v python3)")
ln -s -- "$py" "$T/backhaul_qz"
echo "token = \"$SECRET\"" >"$T/a.toml"
cat >"$T/tunnel.py" <<'E'
import fcntl, os, struct, sys, time
try:
    f = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(f, 0x400454CA, struct.pack("16sH", b"bhqzcap0", 0x1001))
    os.system("ip link set bhqzcap0 mtu 1320 up")
except OSError as e:
    print("no TUN here:", e, flush=True)
cfg = open(sys.argv[2]).read()
while True:
    time.sleep(1)
E
if [[ -n "$SYSTEMD" ]]; then
	cat >"/run/systemd/system/$U" <<E
[Service]
Environment=TOKEN=$SECRET
ExecStart=$T/backhaul_qz -I $T/tunnel.py --config $T/a.toml --token $SECRET
E
	systemctl daemon-reload
	systemctl start "$U"
else
	TOKEN=$SECRET "$T/backhaul_qz" -I "$T/tunnel.py" --config "$T/a.toml" --token "$SECRET" >"$T/bh.log" 2>&1 &
	BH=$!
	PIDS+=("$BH")
fi
python3 -I "$CONNS" listen 18443 &
PIDS+=($!)
DNS=""
if command -v dnsmasq >/dev/null && ! ss -Hlun 'sport = :53' | grep -qE '(127\.0\.0\.1|0\.0\.0\.0|\*):53'; then
	dnsmasq -k -C /dev/null --no-resolv --listen-address=127.0.0.1 --bind-interfaces --address=/example.com/192.0.2.9 --user=root --pid-file="$T/dns.pid" >/dev/null 2>&1 &
	PIDS+=($!)
	DNS=1
fi
sleep 1
ip netns exec "$NS" python3 -I "$CONNS" open 198.51.100.207 10.78.0.1 18443 300 0 3 300 >"$T/c7" &
PIDS+=($!)
ip netns exec "$NS" python3 -I "$CONNS" open 198.51.100.208 10.78.0.1 18443 12 0 3 300 >"$T/c8" &
PIDS+=($!)
for ((i = 0; i < 20; i++)); do [[ ! -s "$T/c7" || ! -s "$T/c8" ]] || break && sleep 0.5; done
eq "clients: 300 and 12 connections" "$(cat "$T/c7" "$T/c8" | paste -sd ' ')" "300 12"

state_of() { # what nobody may change
	{
		sysctl -a 2>/dev/null | grep -E '^(net|vm|kernel\.(panic|sched))' | grep -Ev 'conntrack_count|qzcap|bhqzcap|stat_refresh|ns_last_pid|expect_count' || true
		ip -o link | grep -v 'qzcap'
		! command -v tc >/dev/null || tc qdisc show | grep -v qzcap || true
		! command -v nft >/dev/null || nft list tables || true
		! command -v ethtool >/dev/null || ethtool -g "$(awk '$2 == "00000000" { print $1; exit }' /proc/net/route)" 2>/dev/null || true
		[[ -z "$SYSTEMD" ]] || systemctl show -p Id -p ActiveState -p MainPID ssh.service ssh.socket systemd-resolved.service systemd-networkd.service nftables.service dnsmasq.service rsyslog.service || true
	} | sort
}
state_of >"$T/before"

# --- the captures ----------------------------------------------------------------------
awk_dir() { # gawk|mawk -> PATH with it as awk
	mkdir -p "$T/$1"
	ln -sf "$(command -v "$1")" "$T/$1/awk"
	echo "$T/$1:$PATH"
}
GAWK=$PATH MAWK=$PATH
! command -v gawk >/dev/null || GAWK=$(awk_dir gawk)
! command -v mawk >/dev/null || MAWK=$(awk_dir mawk)
cap() { # NAME PATH args... : a capture with directories of its own
	local n=$1 p=$2
	shift 2
	mkdir -p "$T/o-$n"
	env PATH="$p" QZOP_CAPTURE_RUN="$T/r-$n" bash "$TOOL" --out "$T/o-$n" "$@"
}
cap full "$MAWK" --duration 15s --interval 5 >"$T/full.log" 2>&1 &
W=($!)
cap ips "$GAWK" --duration 15s --interval 5 --include-top-ips >"$T/ips.log" 2>&1 &
W+=($!)
QZOP_CAPTURE_MAX_BYTES=6000 cap size "$GAWK" --duration 1h --interval 5 >"$T/size.log" 2>&1 &
W+=($!)
# Ctrl-C: SIGINT to the whole process group (set -m: a group of its own, SIGINT not ignored)
set -m
cap int "$MAWK" --duration 1h --interval 5 >"$T/int.log" 2>&1 &
INT=$!
# "| tee log": Ctrl-C ends tee first, the capture then writes into a closed pipe
(cap tee "$GAWK" --duration 1h --interval 5 2>&1 | head -n 1 >"$T/tee.log") &
TEE=$!
set +m
cap bg "$MAWK" --duration 1h --interval 5 --background >"$T/bg.log" 2>&1
BG=$(awk '$1 == "PID:" { print $2 }' "$T/bg.log")
if command -v strace >/dev/null; then
	mkdir -p "$T/o-trace"
	QZOP_CAPTURE_RUN=$T/r-trace strace -f -qq -s 200 -o "$T/trace" \
		-e trace=open,openat,openat2,creat,unlink,unlinkat,rename,renameat,renameat2,mkdir,mkdirat,rmdir,link,linkat,symlink,symlinkat,truncate,chmod,fchmodat,chown,fchownat,lchown,kill,init_module,finit_module,mount,sethostname,settimeofday,clock_settime \
		bash "$TOOL" --duration 5s --interval 5 --out "$T/o-trace" >"$T/trace.log" 2>&1 &
	W+=($!)
fi

sleep 9 # in the middle: the tunnel's process starts again
if [[ -n "$SYSTEMD" ]]; then systemctl restart "$U"; else
	kill "$BH"
	sleep 0.3
	TOKEN=$SECRET "$T/backhaul_qz" -I "$T/tunnel.py" --config "$T/a.toml" --token "$SECRET" >"$T/bh.log" 2>&1 &
	PIDS+=($!)
fi
rc=0
cap bg "$GAWK" --duration 15s --interval 5 >"$T/second.log" 2>&1 || rc=$?
eq "a second capture is refused" "$rc $(grep -c "already running: PID $BG " "$T/second.log")" "1 1"
sleep 7
t0=$EPOCHSECONDS
kill -INT -- "-$INT"
kill -TERM "$BG"
kill -INT "$(cat "$T/r-tee/pid")"
rcs=""
for p in "$INT" "$TEE" "${W[@]}"; do
	rc=0
	wait "$p" || rc=$?
	rcs+="$rc "
	[[ "$p" != "$INT" ]] || eq "Ctrl-C: done within 10 s" "$((EPOCHSECONDS - t0 <= 10))" 1
done
eq "every one of them ended well" "${rcs//0 /}" ""
for ((i = 0; i < 40; i++)); do [[ -e "/proc/$BG" ]] || break && sleep 0.5; done
state_of >"$T/after"

# --- what they made --------------------------------------------------------------------
unpack() { # NAME -> D
	local f
	f=$(compgen -G "$T/o-$1/*.tar.gz") || { echo "no bundle: $(cat "$T/$1.log")" && return 1; }
	mkdir -p "$T/x-$1"
	tar -C "$T/x-$1" -xzf "$f"
	D=$(echo "$T/x-$1"/*)
}
check() { # NAME SAMPLES-AT-LEAST STOPPED-BY
	local n=$1 s
	ok "$n: a bundle" unpack "$n"
	eq "$n: its three files" "$(cd "$D" && echo *)" "header.json samples.jsonl summary.md"
	eq "$n: only root (or who called sudo) can read it" "$(stat -c %a "$T/o-$n"/*.tar.gz)" 600
	s=$(jq -s length "$D/samples.jsonl")
	ok "$n: samples.jsonl: every line is JSON, $s samples" test "$s" -ge "$2"
	eq "$n: one line, one sample; and the header knows how many" "$(wc -l <"$D/samples.jsonl") $(jq .samples "$D/header.json")" "$s $s"
	eq "$n: stopped by" "$(jq -r .stopped_by "$D/header.json")" "$3"
	ok "$n: header.json has both snapshots" jq -e '.start.boot_id == .end.boot_id and (.start.host.vcpus > 0) and (.end.sysctl | length > 20)' "$D/header.json" >/dev/null
	ok "$n: summary.md has its tables" grep -q '^| idle %, all CPUs | [0-9]' "$D/summary.md"
	ok "$n: nothing is left behind" not compgen -G "$T/o-$n/.qzop-capture*" >/dev/null
	ok "$n: nothing in the run directory" not test -e "$T/r-$n"
	ok "$n: no secret" not grep -rqE "$SECRET|$UUID|a\.toml" "$D"
	ok "$n: no message of an error" not grep -qiE 'awk:|line [0-9]+:|error' "$T/$n.log"
}
check full 3 duration
eq "the boot id passes the last gate, it is no secret" "$(jq -r .start.boot_id "$D/header.json")" "$(cat /proc/sys/kernel/random/boot_id)"
eq "samples at whole multiples of the interval, 5 s apart" "$(jq -s '[.[] | [(.t | floor) % 5, (.dt | round)]] | unique' -c "$D/samples.jsonl")" "[[0,5]]"
eq "every sample has CPU, memory, NIC, TCP and sockets" "$(jq -s 'all(.[]; .cpu.pct and .mem_kib.MemAvailable and .nic.rx_pkts != null and .tcp.OutSegs != null and .sock.estab > 300)' "$D/samples.jsonl")" true
eq "the CPU shares add up" "$(jq -s 'all(.[]; (.cpu.pct | add) > 99 and (.cpu.pct | add) < 101)' "$D/samples.jsonl")" true
eq "clients: two addresses, 312 connections, 300 of one" "$(jq -s '[.[] | .inbound | [.addresses, .sockets, .max_single, .max_single_port]] | unique' -c "$D/samples.jsonl")" "[[2,312,300,18443]]"
ok "no address of a client anywhere" not grep -rq '198\.51\.100' "$D"
eq "the process of the tunnel, with its files and memory" "$(jq -s '[.[] | .proc[] | select(.name == "backhaul_qz") | [.rss_kib > 1000, .fds != null]] | (length >= 2 and all(.[]; .[0]) and any(.[]; .[1]))' "$D/samples.jsonl")" true
ok "its restart was seen" grep -q 'Restarted: backhaul_qz' "$D/summary.md"
[[ -z "$SYSTEMD" ]] || {
	# shellcheck disable=SC2016  # $u is a variable of jq
	ok "its unit in the header, with another PID at the end" jq -e --arg u "$U" '[.start, .end | .services[] | select(.unit == $u) | .main_pid] | length == 2 and .[0] != .[1] and all(. > 0)' "$D/header.json" >/dev/null
	ok "and in the summary" grep -q "^| ${U}[.]main_pid | [0-9]* | [0-9]* |$" "$D/summary.md"
}
if [[ -e /sys/class/net/bhqzcap0 ]]; then
	eq "the TUN interface, and whose it is" "$(jq -c '[.start.tunnels.interfaces[] | select(.dev == "bhqzcap0") | [.mtu, .process]]' "$D/header.json")" '[[1320,"backhaul_qz"]]'
	ok "its counters" jq -se 'any(.[]; .tun.bhqzcap0 != null)' "$D/samples.jsonl" >/dev/null
fi
[[ -z "$DNS" ]] || ok "a DNS probe" jq -se 'any(.[]; .dns_probe.cache_us > 0)' "$D/samples.jsonl" >/dev/null
CPU_MS=$(awk -F '|' '/CPU ms per sample/ { print $6 + 0 }' "$D/summary.md")
ok "it takes under 300 ms of CPU per sample ($CPU_MS)" test "$CPU_MS" -lt 300
ok "and under 40 MiB (its shell: $(jq -s 'map(.self.rss_kib) | max' "$D/samples.jsonl") KiB)" jq -se 'all(.[]; .self.rss_kib < 40960)' "$D/samples.jsonl" >/dev/null
ok "path, size and number of samples at the end" grep -Eq '^Bundle:  .*tar\.gz$' "$T/full.log"
ok "(samples)" grep -q '^Samples: 3$' "$T/full.log"

check ips 3 duration
ok "--include-top-ips names the heavy one" jq -se 'all(.[]; .inbound.top[0].src == "198.51.100.207" and .inbound.top[1].src == "src1")' "$D/samples.jsonl" >/dev/null
ok "and not the other" not grep -rq '198\.51\.100\.208' "$D"

check int 2 signal
ok "Ctrl-C: far from its hour" jq -e '.duration_s == 3600 and .samples < 10' "$D/header.json" >/dev/null
check tee 2 signal
check size 1 size
ok "size: stopped early" jq -e '.samples < 5' "$D/header.json" >/dev/null
rm -f "$T/o-bg"/*.log
cp "$T/bg.log" "$T/o-bg/said"
check bg 2 signal
ok "background: said how to stop it" grep -q "sudo kill -TERM $BG" "$T/bg.log"

# --- killed: the next one clears up, and says where the rest is ---------------------------
rc=0
cap kill "$MAWK" --duration 1h --interval 5 >"$T/kill.log" 2>&1 &
K=$!
sleep 2
kill -9 "$(cat "$T/r-kill/pid")"
wait "$K" 2>/dev/null || true
timeout -s TERM 3 env QZOP_CAPTURE_RUN="$T/r-kill" bash "$TOOL" --duration 1h --interval 5 --out "$T/o-kill" >"$T/kill2.log" 2>&1 || true
ok "after a SIGKILL: starts again, and names what was left" grep -q 'an earlier capture was killed; what it had is in .*/\.qzop-capture\.' "$T/kill2.log"
ok "a capture without a sample still ends with a bundle" compgen -G "$T/o-kill/*.tar.gz" >/dev/null

# --- from a pipe ------------------------------------------------------------------------------
rc=0
bash -s -- --background --out "$T" <"$TOOL" >"$T/pipe.log" 2>&1 || rc=$?
eq "--background from a pipe is refused" "$rc $(grep -c 'save it first' "$T/pipe.log")" "1 1"
eq "--version from a pipe" "$(bash -s -- --version <"$TOOL")" "$(bash "$TOOL" --version)"

# --- read-only --------------------------------------------------------------------------------
eq "sysctls, links, queues, rings, tables, units: as before" "$(diff "$T/before" "$T/after" | head -n 10)" ""
if [[ -s "$T/trace" ]]; then
	ok "strace: its bundle" compgen -G "$T/o-trace/*.tar.gz" >/dev/null
	# opened to write, made, renamed or removed: only in its own directories
	written=$(grep -E 'O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|(creat|unlink|unlinkat|rename|renameat|renameat2|mkdir|mkdirat|rmdir|link|linkat|symlink|symlinkat|truncate|chmod|fchmodat|chown|fchownat|lchown)\(' "$T/trace" |
		grep -vE '"(/dev/(null|tty)|/proc/[0-9]+/(oom_score_adj|fd/[0-9]+)|/proc/self/task/[0-9]+/comm|/dev/fd/[0-9]+)"' | grep -vF "\"$T/r-trace" | grep -vF "\"$T/o-trace" |
		grep -vE 'unlinkat\([0-9]+, "[^/]|(openat|unlinkat|mkdirat|fchmodat|fchownat)\([0-9]+, "|= -1 E' || true)
	eq "strace: it writes nowhere else" "$(head -n 5 <<<"$written")" ""
	eq "strace: no module, mount, clock or name was set" "$(grep -E '(init_module|finit_module|mount|sethostname|settimeofday|clock_settime)\(' "$T/trace" | head -n 5)" ""
	# (dig ends itself with one)
	eq "strace: no signal to any process but its own" "$(awk '{ own[$1] = 1 } /[ ]kill\([0-9-]+, SIG/ { p = $0; sub(/.* kill\(/, "", p); to[p + 0] = $0 } END { for (p in to) if (!(p in own)) print to[p] }' "$T/trace" | head -n 5)" ""
	eq "strace: no configuration, database, key, command line or environment is opened" \
		"$(grep -oE '"[^"]+"' "$T/trace" | grep -E 'x-ui|xray.*json|\.toml|/etc/rtun|/etc/ssh|/root/|\.db"|/environ"|/cmdline"|/proc/[0-9]+/mem"|authorized_keys|shadow' | grep -v '/etc/shadow' | sort -u | head -n 5)" ""
else
	echo "skip strace is not installed"
fi

echo
grep -h '^| CPU ms per sample\|^| duration of a sample\|of one CPU on average' "$T"/x-*/*/summary.md | sort | uniq -c | head -n 12 || true
if [[ "${1:-}" == show ]]; then
	jq -c . "$T"/x-full/*/header.json
	tail -n 1 "$T"/x-full/*/samples.jsonl
	cat "$T"/x-full/*/summary.md
fi
printf 'capture test: %d passed, %d failed%s\n' "$pass" "$fail" "$([[ -n "$SYSTEMD" ]] || echo ' (no systemd here)')"
((fail == 0))

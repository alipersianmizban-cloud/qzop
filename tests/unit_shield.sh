#!/usr/bin/env bash
#
# Unit tests for v2.4.0: who holds how many connections (lib/flood.sh) and the
# opt-in limits (modules/26-antiflood.sh): addresses, exemptions, the rules it
# writes, what it refuses, when it reloads. With a fake `ss` and `nft`; the real
# nft checks the syntax where it may. Packets, timers and other people's rules:
# tests/test_systemd.sh shield, shielddeny. Touches nothing outside a temp dir.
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
export QZOP_KZ_ROOT=$T/root QZOP_RA_ROOT=$T/root QZOP_NR_ROOT=$T/root QZOP_FL_ROOT=$T/root QZOP_FL_PROC=$T/proc
export QZOP_BACKUP_ROOT=$T/backups QZOP_LOG_DIR=$T/log QZOP_LOCK_FILE=$T/lock QZOP_KSTATE_LOCK=$T/klock QZOP_GD_STATE_DIR=$T/state
mkdir -p "$T/root/etc/qzop" "$T/root/run" "$T/proc" "$T/log" "$T/state"
for f in common metrics nicq reassert profiler backup compare modules apply converge json telemetry status; do
	# shellcheck source=/dev/null
	source "$REPO/lib/$f.sh"
done
qz_modules_load
qz_init_colors
QZOP_QUIET=1
NFT=$(command -v nft || true)
C=$T/root$FL_RULES

# ---------------------------------------------------------------------------
# Addresses
# ---------------------------------------------------------------------------
for a in 10.10.1.2 10.255.0.1 172.16.0.1 172.31.255.254 192.168.1.1 127.0.0.1 169.254.1.1 100.64.0.1 100.127.9.9 ::1 fd00::5 fc12:3::1 fe80::1 febf::9; do
	yes_ "never limited: $a" fl_is_private "$a"
	eq "... the ss pass agrees" "$(awk "$FL_AWK"'{ print fl_priv(fl_net($1)) }' <<<"$([[ "$a" == *:* ]] && echo "[$a]:443" || echo "$a:443")")" 1
done
for a in 9.255.255.255 11.0.0.1 172.15.255.255 172.32.0.1 192.167.1.1 192.169.0.1 100.63.255.255 100.128.0.1 198.51.100.9 2001:db8::1 fb00::1; do
	no_ "a public one: $a" fl_is_private "$a"
	eq "... the ss pass agrees" "$(awk "$FL_AWK"'{ print fl_priv(fl_net($1)) }' <<<"$([[ "$a" == *:* ]] && echo "[$a]:443" || echo "$a:443")")" 0
done
for a in 1.2.3.4 1.2.3.0/24 255.255.255.255/32; do yes_ "IPv4: $a" fl_is_ip4 "$a"; done
for a in 256.1.1.1 1.2.3 1.2.3.4/33 1.2.3.4.5 "" 1.2.3.4x '1.2.3.4;' ::1; do no_ "no IPv4: '$a'" fl_is_ip4 "$a"; done
for a in :: ::1 2001:db8::/32 2001:db8:1:2:3:4:5:6 FE80::1 1:2:3:4:5:6:7::; do yes_ "IPv6: $a" fl_is_ip6 "$a"; done
for a in 1.2.3.4 ::1::2 2001:db8::/129 1:2:3 12345::1 1:2:3:4:5:6:7:8:9 ::g :: :::1 2001:db8::1/ '::1;'; do [[ "$a" == :: ]] || no_ "no IPv6: '$a'" fl_is_ip6 "$a"; done
while read -r a n want; do
	if fl_in "$a" "$n"; then eq "$a in $n" 1 "$want"; else eq "$a in $n" 0 "$want"; fi
done <<'IN'
198.51.100.9 198.51.100.0/24 1
198.51.101.9 198.51.100.0/24 0
198.51.100.9 198.51.100.9 1
198.51.100.9 198.51.100.8/31 1
198.51.100.10 198.51.100.8/31 0
198.51.100.9 0.0.0.0/0 1
2001:db8:5:6::/64 2001:db8:5:6::1 1
2001:db8:5:6::/64 2001:db8:5:6::9/64 1
2001:db8:5:6::/64 2001:db8::/32 1
2001:db8:5:7::/64 2001:db8:5:6::/64 0
2001:db8:5:7::1 2001:db8:5:6::/63 1
198.51.100.9 2001:db8::/32 0
2001:db8::1 198.51.100.0/24 0
IN
net() { awk "$FL_AWK"'{ print fl_net($1) }' <<<"$1"; }
eq "a client of a dual-stack socket is an IPv4 address" "$(net '[::ffff:198.51.100.9]:51000')" 198.51.100.9
eq "IPv4" "$(net '198.51.100.9:51000')" 198.51.100.9
eq "IPv6 counts per /64" "$(net '[2001:db8:5:6:7:8:9:a]:1')" 2001:db8:5:6::/64
eq "... short forms, too" "$(net '[2001:db8::7:8:9:a]:1') $(net '[2001:db8:5::a]:1') $(net '[2001:db8:5:0:1::]:1')" "2001:db8::/64 2001:db8:5::/64 2001:db8:5::/64"
eq "... with an interface" "$(net '[fe80::1%ens160]:1')" fe80::/64

# ---------------------------------------------------------------------------
# From the one ss: a relay under a flood
# ---------------------------------------------------------------------------
cat >"$T/ss.py" <<'PY'
def e(l, p, st="ESTAB"): print(f"tcp {st} 0 0 {l} {p} skmem:(r0,rb131072,t0,tb87040,f0,w0,o0,bl0,d0) ts rtt:3.5/1.2")
def l(a, u): print(f"tcp LISTEN 0 4096 {a} 0.0.0.0:* {u}")
def many(n, l, p, st="ESTAB"):
    for i in range(n): e(l, f"{p}:{i + 1024}", st)
S = "198.51.100.1"
many(2562, "10.10.1.1:8010", "10.10.1.2")                      # the tunnel's other end
many(311, f"[::ffff:{S}]:8443", "[::ffff:203.0.113.9]")        # a flooder, dual-stack socket
many(97, f"{S}:443", "203.0.113.10")                           # a busy client
many(5, f"{S}:443", "203.0.113.11")
for i in range(400): e(f"{S}:{i + 30000}", "203.0.113.50:443") # what this server opened itself
many(400, f"{S}:2005", "203.0.113.51")                         # SSH
many(400, f"{S}:2087", "203.0.113.52")                         # rtun
many(700, f"{S}:3080", "203.0.113.53")                         # Backhaul's own port
many(500, f"{S}:443", "203.0.113.54")                          # the public end of a tunnel
many(150, f"{S}:443", "203.0.113.60", "SYN-RECV")              # half-open
for h in range(3): many(100, "[2001:db8::1]:443", f"[2001:db8:5:6::{h + 1}]")
many(290, f"{S}:443", S)                                       # itself
# (listening sockets last: the order must not matter)
l("0.0.0.0:443", 'users:(("xray",pid=9,fd=5))'); l("*:8443", 'users:(("xray",pid=9,fd=6))'); l("10.10.1.1:8010", 'users:(("xray",pid=9,fd=7))')
l("0.0.0.0:2005", 'users:(("systemd",pid=1,fd=7),("sshd",pid=8,fd=5))')
l("0.0.0.0:2087", 'users:(("rtun",pid=7,fd=5))'); l("0.0.0.0:1313", 'users:(("rtun",pid=5,fd=5))')
l("0.0.0.0:3080", 'users:(("backhaul",pid=6,fd=5))'); l("0.0.0.0:8080", 'users:(("backhaul",pid=6,fd=9))')
PY
python3 -I "$T/ss.py" >"$T/ss.out"
have() { [[ "$1" == ss || "$1" == nft ]] || command -v -- "$1" >/dev/null 2>&1; }
run_to() { shift; "$@"; }
SS_ARGS=""
ss() { [[ "$*" == *"$SS_ARGS"* ]] && cat "$T/ss.out"; }
gd_ssh_ports() { echo 2005; }
scan() { SS_STATE="" && ss_scan_load; }
yes_ "the scan" scan
eq "SYN_RECV" "$SS_HALF" 150
eq "outside addresses and their connections" "$SS_PEERS" "9 2863"
eq "ports of the tunnels, by process" "$(printf '%s\n' "${SS_TPORTS[@]}" | sort)" "$(printf 'backhaul 6 3080 8080\nrtun 5 1313\nrtun 7 2087')"
eq "never counted: private, itself, opened by itself" "$(printf '%s\n' "${SS_TOP[@]}" | grep -cE '^(10\.|198\.51|203\.0\.113\.50 )' || true)" 0
eq "the established ones are counted as before" "$SS_RTT" "5000 3.5 3.5"

BH_IDS=(a b) BH=([a/cfg/bind_addr]=0.0.0.0:3080 [a/pid]=6 [a/mode]=server [b/cfg/dst_ip]=203.0.113.54 [b/pid]=66 [b/mode]=client [b/cfg/peer]=203.0.113.54)
RELAY_PIDS=(7) PROC_NAME=([7]=rtun)
mkdir -p "$T/proc/7" "$T/rt"
ln -s "$T/rt" "$T/proc/7/cwd"
printf '%s\0' /opt/rtun/rtun -f rtun.yml --token s3cret-token >"$T/proc/7/cmdline"
printf 'token: s3cret-token\ngateway_url: wss://203.0.113.77:443/ws # x\n  # old: 203.0.113.78\nlocal: 10.0.0.9\nversion: 1.2.3.4.5\nbad: 300.1.1.1\n' >"$T/rt/rtun.yml"
fl_tunnel_ports
eq "exempt ports: Backhaul by its config, all of rtun" "$(tr ' ' '\n' <<<"$REPLY" | sort -n | paste -sd' ')" "1313 2087 3080"
eq "... nothing guessed" "$FL_GUESSED" ""
eq "the other ends: Backhaul's config" "$(fl_config_peers && echo "${REPLY% }")" 203.0.113.54
eq "the other ends: rtun's config, addresses only" "$(fl_rtun_peers && echo "${REPLY% }")" 203.0.113.77
fl_shield_conf
fl_judge < <(printf '%s\n' "${SS_TOP[@]}")
eq "over the threshold: the flooder, the /64, the half-open one; nobody else" "$(printf '%s\n' "${FL_SRC[@]}")" "$(printf '203.0.113.9 311 0 8443\n2001:db8:5:6::/64 300 0 443\n203.0.113.60 150 150 443')"
eq "the busiest other one" "$FL_BUSIEST" 97
QZOP_FLOOD_ALLOW=203.0.113.0/29,203.0.113.8/29,2001:db8:5::/48
fl_judge < <(printf '%s\n' "${SS_TOP[@]}")
eq "QZOP_FLOOD_ALLOW: those are fine" "$(printf '%s\n' "${FL_SRC[@]}")" "203.0.113.60 150 150 443"
QZOP_FLOOD_ALLOW=""
judge() { fl_judge < <(printf '%s\n' "$@") && echo "${#FL_SRC[@]}"; }
eq "249 is none, 250 is one" "$(judge '203.0.113.1 443 249 0 xray') $(judge '203.0.113.1 443 250 0 xray')" "0 1"
eq "99 half-open are none, 100 are" "$(judge '203.0.113.1 443 0 99 xray') $(judge '203.0.113.1 443 0 100 xray')" "0 1"
eq "two ports of one address add up" "$(judge '203.0.113.1 443 125 0 xray' '203.0.113.1 80 125 0 xray')" 1
eq "sshd behind a systemd socket" "$(judge '203.0.113.1 2005 900 0 systemd')" 0
eq "nobody at all" "$(judge '')/$FL_BUSIEST" "0/0"
unset 'BH[a/cfg/bind_addr]'
fl_tunnel_ports
eq "a server whose config does not name its port: all of its ports" "$(tr ' ' '\n' <<<"$REPLY" | sort -n | paste -sd' ')|$FL_GUESSED" "1313 2087 3080 8080|backhaul (pid 6): 3080 8080"
BH[a/cfg/bind_addr]=:3080

# findings ---------------------------------------------------------------------
sect() { FINDINGS=() && SS_STATE=ok && fl_section >/dev/null && printf '%s\n' "${FINDINGS[@]}" | awk -F'|' 'NF { printf "%s/%s/%s ", $7, $3, $2 }'; }
eq "conn_flood is a WARN with a fixed id" "$(sect)" "conn_flood/WARN/3 "
FINDINGS=() SS_STATE=ok
fl_section >/dev/null
yes_ "... names them" grep -q '203.0.113.9: 311 to port 8443, 2001:db8:5:6::/64: 300 to port 443, 203.0.113.60: 150 to port 443 (150 half-open)' <<<"${FINDINGS[0]}"
no_ "... and no ordinary client" grep -q '203.0.113.10\b' <<<"${FINDINGS[0]}"

# ---------------------------------------------------------------------------
# Options
# ---------------------------------------------------------------------------
args() { (_af_args "$@" >/dev/null 2>&1 && echo "$AF_MODE $AF_MAX $AF_RATE $AF_BURST $AF_PENALTY [$AF_ALLOW] [$AF_CAP] $AF_SECS"); }
eq "defaults" "$(args)" "enforce 300 40 100 0 [] [] 300"
eq "all of them" "$(args --observe --max-conn 500 --rate 20 --burst 50 --penalty 60 --allow 203.0.113.0/24,2001:DB8::/32,203.0.113.0/24 --cap 203.0.113.9 --revert-after 600)" \
	"observe 500 20 50 60 [203.0.113.0/24,2001:db8::/32] [203.0.113.9] 600"
for a in "--max-conn 99" "--max-conn 60001" "--max-conn x" "--max-conn" "--rate 4" "--burst 19" "--penalty 9" "--penalty 601" "--allow 1.2.3" "--allow" "--allow 0.0.0.0/0" "--allow ::/0" \
	"--allow 1.2.3.4;drop" "--cap x" "--dev a/b" "--revert-after 60" "--rps-tun x" "--force"; do
	# shellcheck disable=SC2086  # words
	no_ "refused: $a" args $a
done

# ---------------------------------------------------------------------------
# The rules
# ---------------------------------------------------------------------------
AF_DEV=ens160 AF_PORTS=1313,2005,2087,3080 AF_PEERS=203.0.113.54,2001:db8:77::1 AF_ALLOW=203.0.113.128/25 AF_CAP="" AF_SETDEV=0 QZOP_FLOOD_ALLOW=192.0.2.7
AF_MODE=enforce AF_MAX=300 AF_RATE=40 AF_BURST=100 AF_PENALTY=0
af_render >"$T/r1"
body() { sed -n "/chain $1 {/,/^\t}/p" "$2" | sed 's/^[[:space:]]*//'; }
eq "the order: interface, only new connections, ports, addresses, then the limits" "$(body guard "$T/r1" | sed -n '3,8p')" "$(
	printf '%s\n' 'iifname != { "ens160" } accept' 'tcp flags & (fin | syn | rst | ack) != syn accept' 'ct state != new accept' \
		'tcp dport @allow_ports accept' 'ip saddr @allow4 accept' 'ip6 saddr @allow6 accept'
)"
eq "it hooks in after conntrack and before DNAT" "$(body guard "$T/r1" | sed -n 2p)" "type filter hook prerouting priority mangle; policy accept;"
eq "exempt networks, peers, --allow, QZOP_FLOOD_ALLOW" "$(grep -oE 'set allow4 .*elements = \{[^}]*' "$T/r1" | sed 's/.*{ //; s/ $//')" \
	"10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 203.0.113.54, 203.0.113.128/25, 192.0.2.7"
eq "... IPv6" "$(grep -oE 'set allow6 .*elements = \{[^}]*' "$T/r1" | sed 's/.*{ //; s/ $//')" "::1, fc00::/7, fe80::/10, 2001:db8:77::1"
eq "exempt ports" "$(grep -oE 'set allow_ports .*elements = \{[^}]*' "$T/r1" | sed 's/.*{ //; s/ $//')" "1313, 2005, 2087, 3080"
eq "one drop, in the chain for those over a limit" "$(grep -c 'drop' <(grep -v '#' "$T/r1"))/$(body limited "$T/r1" | tail -2 | head -1)" "1/drop"
eq "only its own table" "$(grep -oE '(table|flush|delete) [a-z]+ .*' <(grep -v '^#' "$T/r1") | sort -u)" "$(printf 'delete table inet qzop_shield\ntable inet qzop_shield\ntable inet qzop_shield {')"
no_ "nothing of it ever flushes a ruleset" grep -qE 'flush[[:space:]]+ruleset' <(grep -hvE '^[[:space:]]*#|finding anti_flood_missing' "$REPO/modules/26-antiflood.sh" "$REPO/lib/flood.sh" "$REPO/lib/backup.sh" "$REPO/install.sh")
AF_MODE=observe
af_render >"$T/r2"
no_ "--observe: no drop anywhere" grep -q 'drop' <(grep -v '#' "$T/r2")
eq "--observe: the same rules otherwise" "$(diff <(grep -v '#' "$T/r1") <(grep -v '#' "$T/r2") | grep '^[<>]')" "$(printf '< \t\tdrop\n> \t\taccept')"
AF_MODE=enforce AF_PENALTY=60 AF_DEV=ens160,ens192
af_render >"$T/r3"
yes_ "--penalty: a set with an end, looked at first" eval '[ "$(body guard "$T/r3" | sed -n 9p)" == "ip saddr @penalty4 counter goto limited comment \"penalty\"" ] && grep -q "add @penalty4 { ip saddr timeout 60s }" "$T/r3"'
no_ "... that a further try does not make longer" grep -q 'update @penalty' "$T/r3"
yes_ "two uplinks" grep -q 'iifname != { "ens160", "ens192" } accept' "$T/r3"
no_ "without --penalty nobody is ever put on a list that blocks" grep -q '@penalty' "$T/r1"
af_inplace <"$T/r3" >"$T/r3i"
no_ "a change in place does not delete the table" grep -q '^delete' "$T/r3i"
eq "... and forgets everything but who holds how many" "$(grep '^flush' "$T/r3i" | sed 's/.*qzop_shield //' | paste -sd' ')" "guard limited allow4 allow6 allow_ports rate4 rate6 penalty4 penalty6 hits4 hits6"
if [[ -n "$NFT" ]] && unshare -n true 2>/dev/null && unshare -n "$NFT" list ruleset >/dev/null 2>&1; then
	for f in r1 r2 r3; do yes_ "nft takes $f" unshare -n "$NFT" -c -f "$T/$f"; done
	yes_ "nft takes a change in place, and one the other way" unshare -n bash -c '"$1" -f "$2" && "$1" -f "$3" && "$1" -f "$4"' _ "$NFT" "$T/r1" "$T/r3i" <(af_inplace <"$T/r2")
	unshare -n bash -c '"$1" -f "$2" && "$1" list chain inet qzop_shield guard' _ "$NFT" "$T/r3" >"$T/live"
	eq "... and gives the counters back" "$(fl_live_parse <"$T/live" | sort | paste -sd' ')" "connections 0 passed 0 penalty 0 rate 0 v4 0 v6 0"
else
	echo "SKIP nft needs root and a network namespace here"
fi

# what nft shows, 24.04 (1.0.9): counters and addresses
cat >"$T/live" <<'NFT'
table inet qzop_shield {
	chain guard {
		type filter hook prerouting priority mangle; policy accept;
		update @rate4 { ip saddr limit rate over 40/second burst 100 packets } counter packets 1394 bytes 83640 goto limited comment "rate"
		update @rate6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 40/second burst 100 packets } counter packets 6 bytes 480 goto limited comment "rate"
		add @conns4 { ip saddr ct count over 300 } counter packets 530 bytes 31800 goto limited comment "connections"
		counter packets 657 bytes 39420 comment "passed"
	}
}
table inet qzop_shield {
	set hits4 {
		type ipv4_addr
		size 4096
		flags dynamic,timeout
		timeout 1d
		elements = { 198.51.100.200 counter packets 1567 bytes 94020 expires 23h59m52s, 198.51.100.201 counter packets 357 bytes 21420 expires 23h58m,
			     198.51.100.7 counter packets 2 bytes 120 expires 3h }
	}
	set hits6 { type ipv6_addr
		elements = { 2001:db8:5:6:: counter packets 400 bytes 9 expires 1h }
	}
}
NFT
eq "counters" "$(fl_live_parse <"$T/live" | grep -v ^hit | sort | paste -sd' ')" "connections 530 passed 657 rate 1400 v4 1924 v6 6"
eq "addresses, most first" "$(fl_live_parse <"$T/live" | grep ^hit | paste -sd';')" "hit 198.51.100.200 1567;hit 2001:db8:5:6::/64 400;hit 198.51.100.201 357;hit 198.51.100.7 2"

# ---------------------------------------------------------------------------
# When it is loaded again, and what it remembers
# ---------------------------------------------------------------------------
ch() { af_change "$T/n" "$T/o" "$1" "$2"; }
AF_PENALTY=0 AF_DEV=ens160
af_render >"$T/o"
EPOCH=1
af_render | sed 's/ at=[0-9]*/ at=5/; s/^# Generated.*/# another version/' >"$T/n"
eq "the same rules, of another day and version: nothing" "$(ch 1 1)" none
eq "... the unit is not enabled: only the files" "$(ch 1 0)" meta
eq "... the table is gone: load it" "$(ch 0 1)" new
AF_CAP=203.0.113.9 && af_render >"$T/n"
eq "--cap alone changes no rule" "$(ch 1 1)" meta
AF_PORTS+=,2099 && af_render >"$T/n"
eq "another port: in place" "$(ch 1 1)" inplace
AF_MODE=observe && af_render >"$T/n"
eq "observe <-> enforce: in place" "$(ch 1 1)" inplace
AF_MAX=200 && af_render >"$T/n"
eq "another --max-conn: the counters know the old one, replace" "$(ch 1 1)" replace
rm "$T/o"
eq "nothing there: new" "$(ch 0 0)" new
cp "$T/n" "$C"
fl_shield_conf
eq "read back" "$FL_MODE $FL_MAX $FL_RATE $FL_BURST $FL_PENALTY $FL_DEV $FL_SETDEV $FL_PORTS $FL_PEERS $FL_ALLOW $FL_CAP" \
	"observe 200 40 100 0 ens160 0 1313,2005,2087,3080,2099 203.0.113.54,2001:db8:77::1 203.0.113.128/25 203.0.113.9"
eq "options stay, the mode does not: --yes limits" "$(args)" "enforce 200 40 100 0 [203.0.113.128/25] [203.0.113.9] 300"
eq "... until they are given again" "$(args --max-conn 300 --allow none --cap none)" "enforce 300 40 100 0 [] [] 300"
r_fl_open_ports
eq "ports it does not know of: none" "$REPLY" ""
sed -i 's/,2087,/,/' "$C"
fl_shield_conf
r_fl_open_ports
eq "a tunnel port it does not know of" "$REPLY" 2087

# with the limits: held at the limit is no alarm any more
nft_live=1
nft() {
	((nft_live)) || { echo "Error: No such file or directory" >&2 && return 1; }
	[[ "$*" == *guard* ]] && sed '/set hits4/,$d' "$T/live"
	return 0
}
sed -i 's/mode=observe/mode=enforce/; s/max=200/max=300/; s/,2005,/,2005,2087,/' "$C"
SS_TOP=("203.0.113.9 443 300 0 xray")
eq "300 of 300, dropped beyond it: INFO, no points" "$(sect)" "conn_flood/INFO/0 "
SS_TOP=("203.0.113.9 443 311 0 xray" "203.0.113.12 443 600 0 xray")
eq "600 of 300 (from before the limits): still a WARN" "$(sect)" "conn_flood/WARN/3 "
sed -i 's/mode=enforce/mode=observe/' "$C"
SS_TOP=("203.0.113.9 443 300 0 xray")
eq "only counting: a WARN" "$(sect)" "conn_flood/WARN/3 "
SS_TOP=() nft_live=0
eq "the table is gone: said" "$(sect)" "anti_flood_missing/WARN/2 "
nft_live=1
sed -i 's/,2087,/,/' "$C"
eq "a port is not exempt: said" "$(sect)" "anti_flood_ports/WARN/2 "

# the documents and --status
sed -i 's/,2005,/,2005,2087,/; s/mode=observe/mode=enforce/' "$C"
SS_TOP=("203.0.113.9 443 311 2 xray" "203.0.113.12 443 600 0 xray" "203.0.113.10 443 97 0 xray") SS_PEERS="7 1010" SS_HALF=2
sect >/dev/null
SS_STATE=ok && fl_section >/dev/null
(TM_FD=1 tm_sec_kernel) >"$T/tm"
eq "document: the flood" "$(grep '^state.flood' "$T/tm" | tr '\t\n' '= ')" "state.flood.addresses=7 state.flood.busiest_connections=600 state.flood.sources.0.address=203.0.113.12 state.flood.sources.0.connections=600 state.flood.sources.0.syn_recv=0 state.flood.sources.0.port=443 state.flood.sources.1.address=203.0.113.9 state.flood.sources.1.connections=313 state.flood.sources.1.syn_recv=2 state.flood.sources.1.port=443 "
eq "document: the limits" "$(grep '^state.anti_flood' "$T/tm" | tr '\t\n' '= ')" "state.anti_flood.in_kernel=1 state.anti_flood.passed=657 state.anti_flood.over_max_connections=530 state.anti_flood.over_rate=1400 state.anti_flood.in_penalty=0 state.anti_flood.limited_addresses=0 "
eq "document: half-open" "$(grep '^state.tcp.syn' "$T/tm" | tr '\t' '=')" "state.tcp.syn_recv=2"
yes_ "--status: a row" grep -q 'enforce: 300 connections per address; 1930 new ones dropped; 203.0.113.12 holds 600 connections (and 1 more)' <(_st_flood)
SS_TOP=("203.0.113.10 443 97 0 xray")
sect >/dev/null
SS_STATE=ok && fl_section >/dev/null
(TM_FD=1 tm_sec_kernel) >"$T/tm"
eq "document: nobody over it, nobody's address" "$(grep '^state.flood' "$T/tm" | tr '\t\n' '= ')" "state.flood.addresses=7 state.flood.busiest_connections=97 "
rm "$C"
fl_shield_conf
eq "--status: no row where there is nothing to say" "$(_st_flood)" ""
eq "not set up: nothing is said, nft is not asked" "$(nft() { echo asked >&2; }; sect 2>&1)" ""

# ---------------------------------------------------------------------------
# Undoing by itself
# ---------------------------------------------------------------------------
AF_CAP="198.51.100.9"
eq "two strangers are nothing special" "$(printf '198.51.100.%s 5\n' 1 2 9 | af_surprise 10 || echo ok)" ok
yes_ "three of ten are: named, without the one that was meant" eval '[[ "$(printf "198.51.100.%s 5\n" 1 2 3 9 | af_surprise 10)" == "3 addresses of 10 "*"--cap 198.51.100.1,198.51.100.2,198.51.100.3;"* ]]'
eq "three of 200 are a flood" "$(printf '198.51.100.%s 5\n' 1 2 3 | af_surprise 200 || echo ok)" ok
eq "nobody" "$(printf '\n' | af_surprise 10 || echo ok)" ok
FL_HITS=("198.51.100.7 2") SS_PEERS="9 2863"
nft() { # like 24.04's: a set is only found when it is asked for by itself
	case "$*" in
	"list set inet qzop_shield conns4") for i in $(seq 40); do echo "198.51.100.$i ct count over 300,"; done ;;
	"list set inet qzop_shield conns6") echo "2001:db8:5:6:: ct count over 300" ;;
	*) echo "Error: No such file or directory" >&2 && return 1 ;;
	esac
}
eq "how many it has seen: both sets, and those that were hit" "$(_af_sources)" 42
nft() { return 1; }
eq "... nft does not answer: those connected" "$(_af_sources)" 10
FL_HITS=()
af_revert_script >"$T/rev.sh"
yes_ "the way back is a script of its own" bash -n "$T/rev.sh"
no_ "... that needs nothing of qzop" grep -qE '/opt/qzop|QZOP_HOME|source ' "$T/rev.sh"
yes_ "... and deletes one table" eval '[ "$(grep -cE "delete|flush" "$T/rev.sh")" == 1 ] && grep -q "delete table inet qzop_shield" "$T/rev.sh"'
cat >"$T/nft" <<'SH'
#!/bin/bash
echo "$*" >>"$NFTLOG"
SH
chmod +x "$T/nft"
export NFTLOG=$T/nft.log
sed -i "s#[^ ]*nft \(list\|delete\|-f\)#$T/nft \1#g; s#^export PATH.*#logger() { :; }#" "$T/rev.sh"
bash "$T/rev.sh"
eq "nothing before: the table goes" "$(tail -1 "$T/nft.log")" "delete table inet qzop_shield"
echo x >"$T/root$AF_R_OLD"
: >"$T/nft.log"
bash "$T/rev.sh"
eq "rules before: those again" "$(cat "$T/nft.log")" "-f $T/root$AF_R_OLD"
no_ "... and nothing of the try is left" compgen -G "$T/root/run/qzop-shield*"
yes_ "the unit loads only what is not there" grep -qE "^ExecStart=/bin/sh -c '.*nft list table inet qzop_shield >/dev/null 2>&1 \|\| exec .*nft -f /etc/qzop/qzop-shield.nft'$" <(af_unit)

# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------
refused() { # NAME TEXT [args...]
	local rc=0 n=$1 t=$2
	shift 2
	QZOP_QUIET=0
	antiflood_plan "$@" >"$T/out" 2>&1 || rc=$?
	QZOP_QUIET=1
	eq "refused, $n: rc" "$rc" 10
	yes_ "refused, $n: says why" grep -q -- "$t" "$T/out"
}
QZ_CONVERGE=1 refused "--converge" "never part of an automatic run"
QZOP_RUN_RESULT_FILE=$T/r refused "--apply / guardian" "never part of an automatic run"
QZ_POST_VERIFY_HOOK=x refused "guardian" "never part of an automatic run"
eq "nobody but the command itself calls it" "$(grep -lE 'antiflood_(main|plan|apply)' "$REPO"/lib/*.sh "$REPO"/modules/*.sh "$REPO"/install.sh "$REPO"/qzop | xargs -n1 basename | sort | paste -sd' ')" "26-antiflood.sh qzop"
no_ "not a step of --converge" grep -qw antiflood <<<"${CV_STEPS[*]} ${CV_MODULE[*]}"

audit_collect() { SS_STATE=ok DEFAULT_NIC=ens160 SS_TOP=("${TOP[@]}") SS_TPORTS=("rtun 7 2087") SS_PEERS="200 3000"; }
has_systemd() { return 0; }
have() { return 0; }
iface_exists() { [[ "$1" =~ ^(ens160|backhaulne|wg0|br0)$ ]]; }
r_kind() { case "$1" in ens160) REPLY=ether ;; br0) REPLY=bridge ;; *) REPLY=tun ;; esac; }
ip() { [[ "$*" != *route* ]] || printf 'default via 192.0.2.1 dev ens160\ndefault dev backhaulne metric 9\n'; }
sleep() { :; }
qz_svc_enabled() { return 0; }
_nr_my_ssh() { return 1; }
nft() { [[ "$1" != list ]]; }
ss() { :; }
TOP=("203.0.113.9 443 311 0 xray" "203.0.113.10 443 97 0 xray")
refused "a flooder nobody named" "nobody has said what it is: 203.0.113.9" --max-conn 300
yes_ "... advises to look first" grep -q 'not tried with --observe here yet' "$T/out"
yes_ "... gives both ways out, and how to close what is open" eval 'grep -q -- "--allow 203.0.113.9" "$T/out" && grep -q -- "--cap 203.0.113.9" "$T/out" && grep -qF "sudo ss -K dst '\''[::ffff:203.0.113.9]'\''" "$T/out"'
plan() { local rc=0 && antiflood_plan "$@" >"$T/out" 2>&1 || rc=$?; echo "$rc $AF_CHANGE"; }
eq "--cap: go" "$(plan --cap 203.0.113.9)" "0 new"
yes_ "... what is open now is not counted, and it says so" grep -q 'what is open now stays, uncounted' "$T/out"
eq "--allow: go, it is no flooder" "$(plan --allow 203.0.113.9)" "0 new"
eq "--observe: go, it only counts" "$(plan --observe)" "0 new"
eq "a higher limit: go" "$(plan --max-conn 400)" "0 new"
antiflood_plan --observe >"$T/out" 2>&1
eq "the uplink is never a tunnel, even with a default route" "$AF_DEV" ens160
eq "exempt: SSH, rtun, Backhaul" "$AF_PORTS" 2005,2087,3080
eq "exempt: the tunnels' other ends" "$AF_PEERS" 203.0.113.54,203.0.113.77
no_ "no token in the plan" grep -q s3cret "$T/out"
for a in backhaulne wg0 lo nope; do no_ "--dev $a" eval '(antiflood_plan --observe --dev "$a") >/dev/null 2>&1'; done
eq "--dev br0" "$(plan --observe --dev br0)" "0 new"
# limits that are in effect: whoever is over them is no reason to wait
AF_MODE=enforce AF_MAX=300 AF_DEV=ens160 AF_PORTS=2005,3080 AF_PEERS="" AF_ALLOW="" AF_CAP="" AF_PENALTY=0
af_render >"$C"
nft() { :; }
eq "in effect, a tunnel port is new: go" "$(plan)" "0 inplace"
no_ "... what is open is counted already, and it does not say otherwise" grep -q uncounted "$T/out"
eq "... but a lower limit asks" "$(plan --max-conn 250)" "10 replace"
sed -i 's/mode=enforce/mode=observe/' "$C"
eq "... and so does the step from counting to limiting" "$(plan)" "10 inplace"
nft() { [[ "$1" != list ]]; }
sed -i 's/mode=observe/mode=enforce/' "$C"
eq "... and a table that somebody flushed" "$(plan)" "10 new"
rm "$C"
TOP=("203.0.113.10 443 160 0 xray")
antiflood_plan >"$T/out" 2>&1
yes_ "a client at more than half of the limit: a warning, with a number" grep -q -- 'consider --max-conn 480' "$T/out"
touch "$T/root/run/qzop-nicring.state"
refused "a ring change is waiting" "a NIC ring change is waiting"
rm "$T/root/run/qzop-nicring.state"
gd_ssh_ports() { :; }
refused "SSH's ports are not known" "which ports sshd listens on is not known"
gd_ssh_ports() { echo 2005; }
nft() { echo "Error: Could not process rule: Operation not permitted" >&2 && return 1; }
refused "a container without the rights" "does not take these rules.*not permitted"
nft() { [[ "$1" != list ]]; }
has_systemd() { return 1; }
refused "no systemd" "no systemd here"
eq "--verify without anything set up: rc 0" "$(QZ_MOD_MODE=verify antiflood_verify >/dev/null 2>&1 && echo 0)" 0

printf '\nshield unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

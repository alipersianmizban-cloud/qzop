#!/usr/bin/env bash
#
# Unit tests for modules/30-dns.sh. No real resolver, no system file:
#   * the Python benchmark against fake DNS servers on 127.0.0.1 (healthy,
#     Iran-style poisoning 10.10.34.x, SERVFAIL, REFUSED, dead, slow)
#   * upstream selection: kharej / Iran rules, hysteresis, nothing healthy
#   * dnsmasq SIGUSR1 statistics (old and new formats)
#   * dnsmasq.conf conflicts, admin-managed detection, conf-dir detection
#   * resolv.conf rendering
#   * the transactional x-ui.db patch on a mocked database
#     (hosts/rules/split DNS preserved, idempotent, rebuilt template,
#     corrupt template refused, Iran relay skip / --force-xui-dns)
# Needs python3. Touches nothing outside a temp dir.
#
# shellcheck disable=SC2034  # globals below are read by the sourced module
set -euo pipefail

REPO=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
T=$(mktemp -d /tmp/qzop-unit-dns.XXXXXX)
FAKE_PID=""
cleanup() {
	[[ -n "$FAKE_PID" ]] && kill "$FAKE_PID" 2>/dev/null
	[[ -s "$T/dm.pid" ]] && kill "$(cat "$T/dm.pid")" 2>/dev/null
	rm -rf -- "$T"
}
trap cleanup EXIT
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
		printf 'FAIL (expected false) %s\n' "$n" >&2
	else ok; fi
}

command -v python3 >/dev/null || {
	echo "SKIP: python3 not installed"
	exit 0
}

export QZOP_HOME=$REPO NO_COLOR=1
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
# shellcheck source=modules/30-dns.sh
source "$REPO/modules/30-dns.sh"
qz_init_colors

# ---------------------------------------------------------------------------
# Fake resolvers: one UDP+TCP server per behaviour on 127.0.0.1
# ---------------------------------------------------------------------------
cat >"$T/fakedns.py" <<'PY'
import socket, struct, sys, threading, time
BLOCKED = {"twitter.com", "youtube.com", "facebook.com"}
def qname(b):
    off, parts = 12, []
    while b[off]:
        n = b[off]; parts.append(b[off + 1:off + 1 + n].decode()); off += 1 + n
    return ".".join(parts), off + 5
def answer(q, rcode, ip):
    tid = q[:2]
    name, end = qname(q)
    an = 1 if (rcode == 0 and ip) else 0
    h = tid + struct.pack(">HHHHH", 0x8180 | rcode, 1, an, 0, 0)
    body = q[12:end]
    if an:
        body += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
    return h + body
# a filter that is there for some names only and lets the rest pass (net01)
SELECTIVE = {"www.google.com": "216.239.38.120", "api.telegram.org": "10.10.34.35"}
def behave(kind, q):
    name, _ = qname(q)
    if kind == "selective":
        print("asked", name, flush=True)
        return (0, SELECTIVE[name], 0) if name in SELECTIVE else (None, None, 0)
    if kind == "silent":
        print("silent", name, flush=True)
        return None, None, 0
    if kind == "good": return 0, "93.184.216.34", 0
    if kind == "slow": return 0, "93.184.216.34", 0.03
    if kind == "poison": return 0, ("10.10.34.35" if name in BLOCKED else "93.184.216.34"), 0
    if kind == "bogon": return 0, ("127.0.0.2" if name in BLOCKED else "93.184.216.34"), 0
    if kind == "servfail": return 2, None, 0
    if kind == "refused": return 5, None, 0
def udp(port, kind):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    while True:
        q, a = s.recvfrom(512)
        rc, ip, d = behave(kind, q)
        if d: time.sleep(d)
        if rc is None: continue
        s.sendto(answer(q, rc, ip), a)
ports = {"good": 25301, "slow": 25302, "poison": 25303, "bogon": 25304, "servfail": 25305, "refused": 25306, "selective": 25307, "silent": 25308}
for k, p in ports.items():
    threading.Thread(target=udp, args=(p, k), daemon=True).start()
print("ready", flush=True)
time.sleep(600)
PY
python3 -I "$T/fakedns.py" >"$T/fake.out" 2>&1 &
FAKE_PID=$!
for _ in $(seq 1 50); do
	grep -q ready "$T/fake.out" 2>/dev/null && break
	sleep 0.1
done
L=127.0.0.1

# single query helper
r=$(dz_query "$L:25301" example.com 2)
eq "query good rcode" "${r%% *}" 0
eq "query good ip" "${r##* }" "93.184.216.34"
eq "query servfail" "$(dz_query "$L:25305" example.com 2 | awk '{print $1}')" 2
eq "query dead -> timeout" "$(dz_query "$L:25399" example.com 1)" timeout

# v2.2.0: a server that does not exist, played by a filter that answers for some
# names only. One packet per name, one second for all.
nowhere() { # PORT [NAMES] -> answer
	(
		# shellcheck disable=SC2030  # for this subshell only
		QZOP_DNS_PROBE_ADDR=$L:$1 QZOP_DNS_PROBE_DOMAINS=${2:-$QZOP_DNS_PROBE_DOMAINS}
		dz_nowhere
	)
}
eq "selective filter: example.com passes" "$(dz_query "$L:25307" example.com 1)" timeout
eq "selective filter: www.google.com is answered" "$(nowhere 25307 www.google.com)" "www.google.com 216.239.38.120"
eq "selective filter: api.telegram.org is answered" "$(nowhere 25307 api.telegram.org)" "api.telegram.org 10.10.34.35"
eq "selective filter: one answered name among silent ones is enough" "$(nowhere 25307 "example.com cloudflare.com api.telegram.org")" "api.telegram.org 10.10.34.35"
yes_ "selective filter: seen with the names qzop asks for" grep -qE '^(www.google.com 216.239.38.120|api.telegram.org 10.10.34.35)$' <<<"$(nowhere 25307)"
eq "selective filter: names it does not have: nothing seen" "$(nowhere 25307 "example.com cloudflare.com")" timeout
yes_ "any reply counts, REFUSED too" grep -qE '^[a-z.]+ -$' <<<"$(nowhere 25306)"
t0=${EPOCHREALTIME/[.,]/}
eq "nobody there: timeout" "$(nowhere 25308)" timeout
t0=$(((${EPOCHREALTIME/[.,]/} - t0) / 1000))
yes_ "... after one second for all names together ($t0 ms)" test "$t0" -ge 950 -a "$t0" -lt 1900
# shellcheck disable=SC2031
eq "... one packet per name, no retry" "$(grep -c '^silent' "$T/fake.out")" "$(wc -w <<<"$QZOP_DNS_PROBE_DOMAINS")"
eq "cannot send: not asked, which is not 'not intercepted'" "$(QZOP_DNS_PROBE_ADDR="[::1]:53" dz_nowhere)" ""

# benchmark: 5 queries each, poisoning probe, dead server = blocked
QZOP_DNS_BENCH_DOMAINS="a.example b.example" QZOP_DNS_POISON_DOMAINS="twitter.com youtube.com"
bench=$(dz_bench 5 "public=$L:25301" "public=$L:25302" "current=$L:25303" "public=$L:25304" \
	"public=$L:25305" "public=$L:25306" "public=$L:25399")
col() { awk -F'\t' -v s="$1" -v c="$2" '$1 == s { print $c }' <<<"$bench"; }
eq "bench rows" "$(wc -l <<<"$bench")" 7
eq "good: 5/5 ok" "$(col "$L:25301" 4)" 5
eq "good: clean" "$(col "$L:25301" 12)" "-"
yes_ "slow: median >= 25 ms" fcmp "$(col "$L:25302" 9)" ">=" 25
eq "poison: iran filter seen" "$(col "$L:25303" 12)" iran-filter
eq "poison: answer ip" "$(col "$L:25303" 13)" 10.10.34.35
eq "bogon detected" "$(col "$L:25304" 12)" bogon
eq "servfail counted" "$(col "$L:25305" 6)" 5
eq "refused counted" "$(col "$L:25306" 7)" 5
eq "dead: all timeouts" "$(col "$L:25399" 5)" 5
eq "dead: tcp probe also fails" "$(col "$L:25399" 14)" fail

# selection on the measured data
so=$(dz_select 0 "" <<<"$bench")
eq "kharej picks: only clean+healthy, fastest first" "$(awk -F'\t' '$1 == "pick" { printf "%s ", $2 }' <<<"$so")" "$L:25301 $L:25302 "
eq "kharej mode" "$(awk -F'\t' '$1 == "mode" { print $2 }' <<<"$so")" public
eq "verdict poisoned" "$(awk -F'\t' -v s="$L:25303" '$1 == "verdict" && $2 == s { print $3 }' <<<"$so")" poisoned
eq "verdict blocked" "$(awk -F'\t' -v s="$L:25399" '$1 == "verdict" && $2 == s { print $3 }' <<<"$so")" blocked
eq "verdict errors" "$(awk -F'\t' -v s="$L:25305" '$1 == "verdict" && $2 == s { print $3 }' <<<"$so")" errors

# --- Iran poisoning simulation: public resolvers blocked or poisoned, the
# datacenter resolver poisons blocked domains but answers reliably --------
iran=$(dz_bench 5 "current=$L:25303" "public=$L:25304" "public=$L:25399" "public=$L:25305")
so=$(dz_select 1 "" <<<"$iran")
eq "iran: datacenter resolver kept" "$(awk -F'\t' '$1 == "pick" { printf "%s ", $2 }' <<<"$so")" "$L:25303 "
eq "iran: mode existing" "$(awk -F'\t' '$1 == "mode" { print $2 }' <<<"$so")" existing
yes_ "iran: explains public resolvers are blocked" grep -q 'blocked or poisoned' <<<"$so"
so=$(dz_select 0 "" <<<"$iran")
eq "same data, not Iran: nothing usable -> no change" "$(awk -F'\t' '$1 == "mode" { print $2 }' <<<"$so")" none
iran2=$(dz_bench 3 "current=$L:25305" "public=$L:25303" "public=$L:25399")
so=$(dz_select 1 "" <<<"$iran2")
eq "iran: never a poisoned PUBLIC resolver; DNS left alone" "$(awk -F'\t' '$1 == "mode" { print $2 }' <<<"$so")" none
yes_ "iran: none explained" grep -q 'DNS left as is' <<<"$so"
kill "$FAKE_PID" 2>/dev/null || true
FAKE_PID=""

# --- selection rules on synthetic rows -----------------------------------
# (the generic rules, without the filtering-resolver preference: see below)
QZOP_DNS_FILTERING_SAVE=$QZOP_DNS_FILTERING
QZOP_DNS_FILTERING=""
row() { printf '%s\t%s\t5\t%s\t%s\t0\t0\t0\t%s\t%s\t%s\t%s\t-\t-\n' "$@"; } # spec kind ok to med avg jit pz
syn=$(
	row 1.1.1.1 public 5 0 12.0 12.0 1.0 -
	row 8.8.8.8 public 5 0 20.0 20.0 1.0 -
	row 9.9.9.9 public 5 0 25.0 25.0 2.0 -
	row 9.9.9.10 public 5 0 300.0 300.0 2.0 -
	row 10.0.0.2 current 4 1 8.0 8.0 1.0 -
)
so=$(dz_select 0 "" <<<"$syn")
eq "top 3 zero-error, flaky current excluded" "$(awk -F'\t' '$1 == "pick" { printf "%s ", $2 }' <<<"$so")" "1.1.1.1 8.8.8.8 9.9.9.9 "
so=$(dz_select 0 "8.8.8.8 9.9.9.9" <<<"$syn")
eq "hysteresis: keep current set when close" "$(awk -F'\t' '$1 == "mode" { print $2 }' <<<"$so")" keep
eq "hysteresis: order kept" "$(awk -F'\t' '$1 == "pick" { printf "%s ", $2 }' <<<"$so")" "8.8.8.8 9.9.9.9 "
so=$(dz_select 0 "10.0.0.2" <<<"$syn")
eq "hysteresis tolerates one lost packet" "$(awk -F'\t' '$1 == "mode" { print $2 }' <<<"$so")" keep
so=$(dz_select 0 "9.9.9.10 1.1.1.1" <<<"$syn")
eq "hysteresis: much slower current set is replaced" "$(awk -F'\t' '$1 == "mode" { print $2 }' <<<"$so")" public
# CI regression: best 7.3 ms, current worst 23.0 ms (3-sample noise) -> keep
syn3=$(
	row 168.63.129.16 current 5 0 7.3 7.3 4.1 -
	row 8.8.8.8 public 5 0 23.0 23.0 9.0 -
	row 1.0.0.1 public 5 0 13.3 13.3 1.6 -
	row 8.8.4.4 public 5 0 10.3 10.3 1.6 -
)
so=$(dz_select 0 "168.63.129.16 8.8.8.8 1.0.0.1" <<<"$syn3")
eq "hysteresis: 16 ms of benchmark noise does not flap upstreams" "$(awk -F'\t' '$1 == "mode" { print $2 }' <<<"$so")" keep
so=$(dz_select 0 "1.1.1.1 7.7.7.7" <<<"$syn")
eq "hysteresis: unmeasured member -> re-pick" "$(awk -F'\t' '$1 == "mode" { print $2 }' <<<"$so")" public
syn2=$(
	row 1.1.1.1 public 5 0 10.0 10.0 1.0 -
	row 8.8.8.8 public 5 0 200.0 200.0 1.0 -
)
so=$(dz_select 0 "" <<<"$syn2")
eq "too slow (>3x best and >best+50ms) not picked" "$(awk -F'\t' '$1 == "pick" { printf "%s ", $2 }' <<<"$so")" "1.1.1.1 "
# --- v2.4.3: a server qzop chose itself survives the next run ----------------------
# A reserve is chosen up to 50 ms behind the best server, and was kept up to 30
# ms behind it only: with 30.5 ms, --tune-dns replaced it and flushed the cache.
again() { # "SERVERS IN USE" SERVER=MEDIAN... -> mode/picks
	local s in_use=$1
	shift
	for s; do row "${s%=*}" public 5 0 "${s#*=}" "${s#*=}" 1.0 -; done | dz_select 0 "$in_use" |
		awk -F'\t' '$1 == "pick" { p = p (p == "" ? "" : " ") $2 } $1 == "mode" { m = $2 } END { print m "/" p }'
}
ci=(1.1.1.1=24.0 168.63.129.16=2.1 8.8.4.4=29.2 8.8.8.8=22.7)
eq "re-run, CI: the reserve is 30.5 ms behind the best: kept" "$(again "168.63.129.16 8.8.8.8 1.0.0.1" 1.0.0.1=32.6 "${ci[@]}")" "keep/168.63.129.16 8.8.8.8 1.0.0.1"
eq "re-run: chosen at 49.9 ms behind ..." "$(again "" 10.0.0.2=2.0 8.8.8.8=51.9)" "public/10.0.0.2 8.8.8.8"
eq "... it stays when it is 50.1 ms behind the next time" "$(again "10.0.0.2 8.8.8.8" 10.0.0.2=2.0 8.8.8.8=52.1 1.1.1.1=40.0)" "keep/10.0.0.2 8.8.8.8"
eq "... and with the noise of a short benchmark, 80 ms behind" "$(again "10.0.0.2 8.8.8.8" 10.0.0.2=2.0 8.8.8.8=82.0 1.1.1.1=40.0)" "keep/10.0.0.2 8.8.8.8"
eq "... not when it is more than that" "$(again "10.0.0.2 8.8.8.8" 10.0.0.2=2.0 8.8.8.8=82.1 1.1.1.1=40.0)" "public/10.0.0.2 1.1.1.1"
eq "re-run, far servers: three times the best, and the noise" "$(again "8.8.8.8 1.1.1.1" 8.8.8.8=60.0 1.1.1.1=209.0 1.0.0.1=70.0)" "keep/8.8.8.8 1.1.1.1"
eq "... not when it is more than that" "$(again "8.8.8.8 1.1.1.1" 8.8.8.8=60.0 1.1.1.1=211.0 1.0.0.1=70.0)" "public/8.8.8.8 1.0.0.1"
eq "re-run: the order in use stays, whoever is first now" "$(again "8.8.8.8 1.1.1.1" 8.8.8.8=24.0 1.1.1.1=20.0)" "keep/8.8.8.8 1.1.1.1"
# dnsmasq uses the server that answers first: that one has to be a fast one
eq "a much faster server: none in use comes near it, so it is taken" "$(again "8.8.8.8 1.1.1.1" 8.8.8.8=40.0 1.1.1.1=45.0 10.0.0.2=5.0)" "public/10.0.0.2 8.8.8.8 1.1.1.1"
eq "a faster server, but one in use is about as fast: no change" "$(again "8.8.8.8 1.1.1.1" 8.8.8.8=34.0 1.1.1.1=45.0 10.0.0.2=5.0)" "keep/8.8.8.8 1.1.1.1"
eq "a server in use that does not answer any more is replaced" "$(row 10.0.0.2 public 5 0 2 2 1 - | cat - <(row 8.8.8.8 public 0 5 0 0 0 -) <(row 1.1.1.1 public 5 0 20 20 1 -) | dz_select 0 "10.0.0.2 8.8.8.8" | awk -F'\t' '$1 == "pick" { printf "%s ", $2 }')" "10.0.0.2 1.1.1.1 "
yes_ "the reason names what was measured" grep -q 'still healthy (median 2.1 to 32.6 ms, best server 2.1 ms)' <<<"$(for s in 1.0.0.1=32.6 "${ci[@]}"; do row "${s%=*}" public 5 0 "${s#*=}" "${s#*=}" 1.0 -; done | dz_select 0 "168.63.129.16 8.8.8.8 1.0.0.1")"
# the same through the plan of --tune-dns and --apply: nothing to write, no restart
eq "re-run, CI: the plan writes no config and restarts nothing" "$(
	up="168.63.129.16 8.8.8.8 1.0.0.1"
	# shellcheck disable=SC2030  # for this subshell only
	QZOP_DZ_ROOT=$T/again
	mkdir -p "$(dirname "$(dz_path "$DZ_F_CONF")")"
	qz_svc_active() { return 0; }
	has_systemd() { return 1; }
	_dz_resolved_active() { return 1; }
	_dz_nm_active() { return 1; }
	m_set role/detected kharej-exit
	m_set role/confidence high
	declare -A DZ_VERDICT=() DZ_VDETAIL=() DZ_FILE=()
	DZ_KEEP_UP=0 DZ_NOTES=() DZ_ACTIONS_L=() DZ_IRAN=0 DZ_UP_CHANGED=0 DZ_PICKS=()
	b() { for s in "$@" "${ci[@]}"; do row "${s%=*}" public 5 0 "${s#*=}" "${s#*=}" 1.0 -; done; }
	read -r -a DZ_PICKS <<<"$up"
	_dz_render_conf >"$(dz_path "$DZ_F_CONF")"
	DZ_PICKS=() DZ_BENCH=$(b 1.0.0.1=32.6)
	_dz_plan_upstreams
	_dz_plan_files >/dev/null
	echo "$DZ_MODE/$DZ_UP_CHANGED/$(_dz_file_differs "$DZ_F_CONF" "${DZ_FILE[$DZ_F_CONF]}" && echo differs || echo same)"
)" keep/0/same
QZOP_DNS_FILTERING=$QZOP_DNS_FILTERING_SAVE

# --- v2.2.0: "public" is the address, not the label -------------------------------
# On a relay whose DNS is intercepted, 8.8.8.8 is qzop's own upstream (label
# "current") and answers falsely for blocked names, like every other server.
sel() { awk -F'\t' -v t="$1" '$1 == t { printf "%s%s", (n++ ? " " : ""), $2 }' <<<"$so"; }
all=$(
	row 8.8.8.8 current 5 0 5.0 5.0 1.0 iran-filter
	row 1.1.1.1 public 5 0 5.1 5.1 1.0 iran-filter
	row 9.9.9.9 public 5 0 4.0 4.0 1.0 iran-filter
)
so=$(dz_select 1 "8.8.8.8" <<<"$all")
eq "iran, all poisoned: the current set stays (no change, no restart)" "$(sel mode)/$(sel pick)" keep/8.8.8.8
yes_ "... and is not called healthy" grep -q '^why.NOT healthy: .*intercepted' <<<"$so"
eq "... its verdict neither" "$(awk -F'\t' '$1 == "verdict" && $2 == "8.8.8.8" { print $3 }' <<<"$so")" poisoned
so=$(dz_select 1 "" <<<"$all")
eq "iran, all poisoned, no cache by qzop yet: DNS left alone" "$(sel mode)/$(sel pick)" none/
so=$(dz_select 1 "8.8.8.8" <<<"$all"$'\n'"$(row 1.0.0.1 public 5 0 30.0 30.0 1.0 -)")
eq "iran: a clean resolver replaces the poisoned public one" "$(sel mode)/$(sel pick)" public/1.0.0.1
dcp=$(
	row 10.202.10.202 current 5 0 2.0 2.0 1.0 iran-filter
	row 8.8.8.8 current 5 0 5.0 5.0 1.0 iran-filter
)
so=$(dz_select 1 "10.202.10.202" <<<"$dcp")
eq "iran: a poisoned datacenter resolver in use is still kept" "$(sel mode)/$(sel pick)" keep/10.202.10.202
yes_ "... and the reason says so" grep -q 'still answer, 1 of 1 with falsified answers' <<<"$so"
so=$(dz_select 1 "" <<<"$dcp")
eq "iran: ... and still chosen when nothing is clean, 8.8.8.8 from resolv.conf is not" "$(sel mode)/$(sel pick)" existing/10.202.10.202
so=$(dz_select 1 "8.8.8.8" <<<"$(row 8.8.8.8 current 0 5 0 0 0 -)"$'\n'"$(row 1.1.1.1 public 5 0 5 5 1 iran-filter)")
eq "iran: current upstream dead, the rest poisoned: left alone as before" "$(sel mode)" none
# the same through the plan, as the guardian's repairs run it
plan_up() { # KEEP_UP -> mode, picks, "nothing to do" reason, notes
	(
		_dz_our_upstreams() { echo 8.8.8.8; }
		m_set role/detected iran-relay
		m_set role/confidence high
		declare -A DZ_VERDICT=() DZ_VDETAIL=()
		DZ_BENCH=$all DZ_KEEP_UP=$1 DZ_PICKS=() DZ_NOTES=() DZ_SKIP_ALL="" DZ_IRAN=0
		_dz_plan_upstreams
		echo "$DZ_MODE/${DZ_PICKS[*]}/$DZ_SKIP_ALL/${DZ_NOTES[*]}"
	)
}
eq "intercepted relay: --tune-dns keeps its upstreams" "$(plan_up 0)" keep/8.8.8.8//
eq "intercepted relay: a repair (--keep-upstreams) is not refused" "$(plan_up 1)" keep/8.8.8.8//

# --- v2.2.0: does a server that does not exist answer? -------------------------------
icp() { # ROLE ANSWER [MAX_AGE] [save] -> result/times asked
	(
		# shellcheck disable=SC2030  # for this subshell only
		QZOP_DNS_PROBE_FILE=$T/icp/state
		m_set role/detected "$1"
		m_set role/confidence high
		: >"$T/icp.q"
		dz_nowhere() { echo x >>"$T/icp.q"; echo "$ans"; }
		ans=$2
		echo "$(dz_intercepted "${3:-0}" "${4:-}")/$(wc -l <"$T/icp.q")"
	)
}
tg="api.telegram.org 10.10.34.35"
eq "probe: 192.0.2.1 answers for a filtered name: intercepted" "$(icp iran-relay "$tg")" "1 $tg/1"
eq "probe: times out: not intercepted, asked once" "$(icp iran-relay timeout)" "0 -/1"
eq "probe: could not ask: unknown, not 'not intercepted'" "$(icp iran-relay "" 0 save)" /1
no_ "probe: neither that nor a reader leaves anything behind" test -e "$T/icp/state"
eq "probe: an exit does not ask" "$(icp kharej-exit "$tg")" /0
eq "probe: the guardian's result is saved" "$(icp iran-relay "$tg" 60 save)" "1 $tg/1"
eq "probe: ... and used again without a query" "$(icp iran-relay timeout 60 save)" "1 $tg/0"
eq "probe: too old: asked again; one more time before a known interception is over" "$(icp iran-relay timeout 0 save)" "0 -/2"
echo "$((EPOCHSECONDS + 9999)) 1 $tg" >"$T/icp/state"
eq "probe: a result from the future (clock set back) is not used" "$(icp iran-relay timeout 60)" "0 -/2"
echo "$EPOCHSECONDS 0" >"$T/icp/state"
eq "probe: a result of the first version (asked for cloudflare.com only) is not used" "$(icp iran-relay "$tg" 60)" "1 $tg/1"
eq "probe: role unknown, no record: not asked" "$(icp unknown "$tg")" /0

# --- v1.0.3: unfiltered resolvers first on kharej exits ----------------------
# CLY862105 / instance-istanbul-01: v1.0.2 picked 94.140.14.14 (AdGuard) and
# 9.9.9.9 (Quad9, 41 ms vs 7 ms on 1.1.1.1); they NXDOMAIN domains users ask for
picks() { awk -F'\t' '$1 == "pick" { printf "%s ", $2 }' <<<"$1"; }
cly=$(
	row 94.140.14.14 public 5 0 3.0 3.0 0.5 -
	row 9.9.9.9 public 5 0 41.0 41.0 2.0 -
	row 1.1.1.1 public 5 0 7.0 7.0 1.0 -
	row 8.8.8.8 public 5 0 9.0 9.0 1.0 -
	row 185.12.64.1 current 5 0 4.0 4.0 1.0 -
)
so=$(dz_select 0 "" <<<"$cly")
eq "kharej: unfiltered first even when AdGuard is fastest" "$(picks "$so")" "185.12.64.1 1.1.1.1 8.8.8.8 "
yes_ "kharej: filtering resolvers marked as last resort" grep -q $'verdict\t94.140.14.14\thealthy\t.*filtering resolver: last resort' <<<"$so"
yes_ "kharej: why says unfiltered" grep -q 'fastest zero-error unfiltered resolvers' <<<"$so"
so=$(dz_select 0 "94.140.14.14 9.9.9.9 1.1.1.1" <<<"$cly")
eq "kharej: v1.0.2's filtering set is not kept (hysteresis)" "$(awk -F'\t' '$1 == "mode" { print $2 }' <<<"$so")" public
eq "kharej: v1.0.2's filtering set replaced by unfiltered" "$(picks "$so")" "185.12.64.1 1.1.1.1 8.8.8.8 "
so=$(dz_select 0 "1.1.1.1 8.8.8.8" <<<"$cly")
eq "kharej: an unfiltered current set is kept" "$(awk -F'\t' '$1 == "mode" { print $2 }' <<<"$so")" keep
onlyf=$(
	row 94.140.14.14 public 5 0 3.0 3.0 0.5 -
	row 9.9.9.9 public 5 0 41.0 41.0 2.0 -
	row 1.1.1.1 public 0 5 0 0 0 -
	row 8.8.8.8 public 3 2 9.0 9.0 1.0 -
)
so=$(dz_select 0 "" <<<"$onlyf")
eq "kharej: filtering resolvers only as a last resort" "$(picks "$so")" "94.140.14.14 9.9.9.9 "
yes_ "kharej: last resort explained" grep -q 'no unfiltered resolver is healthy' <<<"$so"
so=$(dz_select 1 "" <<<"$cly")
eq "iran relay: no filtering preference (fastest clean)" "$(picks "$so")" "94.140.14.14 185.12.64.1 1.1.1.1 "
# --keep-upstreams (guardian repair) does not keep a filtering upstream either
DZ_BENCH=$cly DZ_IRAN=0 DZ_KEEP_UP=1 DZ_PICKS=() DZ_NOTES=()
declare -A DZ_VERDICT=() DZ_VDETAIL=()
_dz_our_upstreams() { echo "94.140.14.14 1.1.1.1"; }
m_set role/detected kharej-exit
_dz_plan_upstreams
eq "--keep-upstreams: filtering current set re-selected" "${DZ_PICKS[*]}" "185.12.64.1 1.1.1.1 8.8.8.8"
_dz_our_upstreams() { echo "1.1.1.1 8.8.8.8"; }
DZ_PICKS=()
_dz_plan_upstreams
eq "--keep-upstreams: unfiltered current set kept" "${DZ_PICKS[*]}" "1.1.1.1 8.8.8.8"
unset -f _dz_our_upstreams
# shellcheck source=modules/30-dns.sh
source "$REPO/modules/30-dns.sh" # the real _dz_our_upstreams back
DZ_KEEP_UP=0 DZ_PICKS=() DZ_BENCH="" DZ_VERDICT=() DZ_VDETAIL=() DZ_NOTES=()
eq "default candidates still include the last resorts" "$(grep -c 9.9.9.9 <<<"$QZOP_DNS_CANDIDATES")" 1

# --- cache size -----------------------------------------------------------
eq "cache 1 GiB" "$(dz_cache_size 1000000 2.90)" 10000
eq "cache 2 GiB plan" "$(dz_cache_size 2097152 2.90)" 10000
eq "cache 4 GiB" "$(dz_cache_size 4000000 2.90)" 25000
eq "cache old dnsmasq clamps 10000" "$(dz_cache_size 8000000 2.79)" 10000
eq "cache unknown version" "$(dz_cache_size 8000000 "")" 25000

# --- SIGUSR1 statistics -----------------------------------------------------
new='Dec 15 05:31:24 dnsmasq[1]: time 1797312684
Dec 15 05:31:24 dnsmasq[1]: cache size 150, 0/5 cache insertions re-used unexpired cache entries.
Dec 15 05:31:24 dnsmasq[1]: queries forwarded 1, queries answered locally 1
Dec 15 05:31:25 dnsmasq[1]: time 1797312685
Dec 15 05:31:25 dnsmasq[1]: cache size 25000, 3/52 cache insertions re-used unexpired cache entries.
Dec 15 05:31:25 dnsmasq[1]: queries forwarded 30, queries answered locally 20
Dec 15 05:31:25 dnsmasq[1]: pool memory in use 192, max 288, allocated 2400
Dec 15 05:31:25 dnsmasq[1]: server 9.9.9.9#53: queries sent 20, retried 1, failed 2, nxdomain replies 0, avg. latency 15ms
Dec 15 05:31:25 dnsmasq[1]: server 1.1.1.1#53: queries sent 10, retried 0, failed 0, nxdomain replies 3, avg. latency 9ms'
st=$(dz_parse_stats <<<"$new")
eq "stats: last dump wins (cache size)" "$(dz_stat cache_size "$st")" 25000
eq "stats: insertions" "$(dz_stat insertions "$st")" 52
eq "stats: forwarded" "$(dz_stat forwarded "$st")" 30
eq "stats: local" "$(dz_stat local "$st")" 20
eq "stats: servers (new format)" "$(grep -c '^server=' <<<"$st")" 2
eq "stats: server line" "$(grep '^server=9.9.9.9' <<<"$st")" "server=9.9.9.9#53 sent=20 retried=1 failed=2"
old='dnsmasq[7]: cache size 10000, 0/12 cache insertions re-used unexpired cache entries.
dnsmasq[7]: queries forwarded 12, queries answered locally 4
dnsmasq[7]: server 8.8.8.8#53: queries sent 12, retried or failed 1'
st=$(dz_parse_stats <<<"$old")
eq "stats: old format server" "$(grep '^server=' <<<"$st")" "server=8.8.8.8#53 sent=12 retried=1 failed=1"
eq "stats: journal -o cat lines" "$(dz_parse_stats <<<'cache size 10000, 0/1 cache insertions re-used unexpired cache entries.' | head -n1)" "cache_size=10000"
no_ "stats: nothing parsable -> rc 1" dz_parse_stats <<<"random text"
# two SIGUSR1 dumps in one journal window: only the one stamped after the signal
two=$'dnsmasq[9]: time 1000\ndnsmasq[9]: cache size 150, 0/1 cache insertions re-used unexpired cache entries.\ndnsmasq[9]: queries forwarded 4, queries answered locally 5\ndnsmasq[9]: time 1003\ndnsmasq[9]: cache size 150, 0/2 cache insertions re-used unexpired cache entries.\ndnsmasq[9]: queries forwarded 4, queries answered locally 6'
eq "stats: dump at/after the signal is ours" "$(dz_stats_since 1003 <<<"$two" | dz_parse_stats | sed -n 's/^local=//p')" 6
eq "stats: old dump only -> nothing yet" "$(dz_stats_since 1004 <<<"$two")" ""
yes_ "stats: stamped dump detected" dz_stats_stamped <<<"$two"
no_ "stats: pre-2.86 dump has no stamp" dz_stats_stamped <<<"cache size 150, 0/1 cache insertions re-used unexpired cache entries."

# --- dnsmasq config inspection on a fixture root -----------------------------
R=$T/root
QZOP_DZ_ROOT=$R
mkdir -p "$R/etc/dnsmasq.d" "$R/etc/default" "$R/etc/init.d" "$R/usr/share/dnsmasq"
printf '# Ubuntu default\n#cache-size=150\ncache-size=150\nserver=8.8.8.8\nserver=/corp.example/10.0.0.1\nno-resolv # inline comment\n' >"$R/etc/dnsmasq.conf"
printf 'cache-size=500\n' >"$R/etc/dnsmasq.d/other.conf"
printf 'server=9.9.9.9\n' >"$R/etc/dnsmasq.d/99-qzop-dns.conf"
c=$(dz_conflicts)
eq "conflicts in dnsmasq.conf" "$(awk -F'\t' '$1 == "/etc/dnsmasq.conf" { printf "%s:%s ", $2, $3 }' <<<"$c")" "3:cache-size 4:server 6:no-resolv "
no_ "split-DNS server=/domain/ is not a conflict" grep -q corp <<<"$c"
eq "foreign dnsmasq.d conflict reported" "$(awk -F'\t' '$1 == "/etc/dnsmasq.d/other.conf" { print $3 }' <<<"$c")" cache-size
no_ "qzop's own file is never a conflict" grep -q qzop <<<"$c"
eq "plain cache: not admin-managed" "$(dz_admin_managed)" ""
printf 'interface=eth1\ndhcp-range=10.0.0.10,10.0.0.99,12h\n' >"$R/etc/dnsmasq.d/lan.conf"
eq "LAN/DHCP dnsmasq is admin-managed" "$(dz_admin_managed | wc -l)" 2
printf 'interface=lo\nlisten-address=127.0.0.1\n' >"$R/etc/dnsmasq.d/lan.conf"
eq "loopback-only interface lines are fine" "$(dz_admin_managed)" ""
rm -f "$R/etc/dnsmasq.d/lan.conf"

# conf-dir detection
no_ "no conf-dir anywhere" dz_confdir_loaded
printf 'conf-dir=/etc/dnsmasq.d/,*.conf\n' >>"$R/etc/dnsmasq.conf"
yes_ "conf-dir line in dnsmasq.conf" dz_confdir_loaded
sed -i '$d' "$R/etc/dnsmasq.conf"
# shellcheck disable=SC2016  # literal shell text for the fixture
printf 'DNSMASQ_OPTS="${CONFIG_DIR:+ -7 ${CONFIG_DIR}}"\n' >"$R/usr/share/dnsmasq/init-system-common"
printf 'CONFIG_DIR=/etc/dnsmasq.d,.dpkg-dist,.dpkg-old,.dpkg-new\n' >"$R/etc/default/dnsmasq"
yes_ "Debian: -7 \$CONFIG_DIR from /etc/default" dz_confdir_loaded
printf 'CONFIG_DIR=/etc/dnsmasq.d\nCONFIG_DIR=""\n' >"$R/etc/default/dnsmasq"
no_ "Debian: CONFIG_DIR emptied (last wins)" dz_confdir_loaded
printf '#CONFIG_DIR=/x\n' >"$R/etc/default/dnsmasq"
printf 'CONFIG_DIR=/etc/dnsmasq.d,.dpkg-dist\n' >"$R/etc/init.d/dnsmasq"
yes_ "Debian: helper default when /etc/default is silent" dz_confdir_loaded

# --- resolv.conf ----------------------------------------------------------
out=$(dz_render_resolv 9.9.9.9 <<<$'nameserver 127.0.0.53\noptions edns0 trust-ad rotate\nsearch corp.example')
eq "resolv: cache first" "$(grep -m1 nameserver <<<"$out")" "nameserver 127.0.0.1"
eq "resolv: measured fallback second" "$(grep nameserver <<<"$out" | sed -n 2p)" "nameserver 9.9.9.9"
eq "resolv: search kept" "$(grep '^search' <<<"$out")" "search corp.example"
eq "resolv: rotate dropped" "$(grep '^options' <<<"$out")" "options edns0 trust-ad"
eq "resolv: default options" "$(dz_render_resolv 1.1.1.1 <<<'nameserver 8.8.8.8' | grep '^options')" "options timeout:2 attempts:2"
printf 'nameserver 127.0.0.53\n' >"$R/etc/resolv.conf"
mkdir -p "$R/run/systemd/resolve"
printf 'nameserver 168.63.129.16\nnameserver 127.0.0.1\n' >"$R/run/systemd/resolve/resolv.conf"
eq "current ns behind the resolved stub" "$(_dz_current_ns | tr '\n' ' ')" "168.63.129.16 "
printf 'nameserver 127.0.0.1\nnameserver 1.1.1.1\n' >"$R/etc/resolv.conf"
eq "current ns behind our own cache" "$(_dz_current_ns | tr '\n' ' ')" "9.9.9.9 1.1.1.1 "
QZOP_DZ_ROOT=""

# --- x-ui.db: transactional template patch ------------------------------------
DB=$T/x-ui.db
CFG=$T/config.json
python3 -I - "$DB" "$CFG" <<'PY'
import json, sqlite3, sys
db, cfg = sys.argv[1:3]
tpl = {
  "log": {"loglevel": "warning"},
  "inbounds": [{"tag": "api", "port": 62789, "protocol": "dokodemo-door"}],
  "outbounds": [
    {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "AsIs", "noises": []}},
    {"tag": "warp-v6", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv6"}},
    {"tag": "blocked", "protocol": "blackhole", "settings": {}}],
  "routing": {"domainStrategy": "AsIs", "rules": [
    {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
    {"type": "field", "outboundTag": "blocked", "ip": ["geoip:private"]}]},
  "dns": {"hosts": {"panel.example.com": "203.0.113.10", "geosite:category-ads-all": "127.0.0.1"},
          "servers": ["localhost", {"address": "8.8.8.8", "domains": ["geosite:google"]}, "fakedns"],
          "queryStrategy": "UseIP", "tag": "dns-in"}}
c = sqlite3.connect(db)
c.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, value TEXT)")
c.execute("CREATE TABLE inbounds (id INTEGER PRIMARY KEY, port INTEGER, tag TEXT)")
c.execute("INSERT INTO inbounds (port, tag) VALUES (443, 'inbound-443')")
c.execute("INSERT INTO settings (key, value) VALUES ('webPort', '2053')")
c.execute("INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?)", (json.dumps(tpl, indent=2),))
c.commit()
live = dict(tpl)
live["inbounds"] = tpl["inbounds"] + [{"tag": "inbound-443", "port": 443, "protocol": "vless"}]
json.dump(live, open(cfg, "w"))
PY
xui() { python3 -I -c "$(_dz_py_xui)" "$@"; }
tplget() { # JSON-PATH expression on the stored template
	python3 -I - "$DB" "$1" <<'PY'
import json, sqlite3, sys
v = sqlite3.connect(sys.argv[1]).execute("SELECT value FROM settings WHERE key = 'xrayTemplateConfig'").fetchone()[0]
t = json.loads(v)
print(json.dumps(eval(sys.argv[2], {"t": t}), sort_keys=True))
PY
}
rules0=$(tplget 't["routing"]')
out=$(xui "$DB" check UseIPv4 "$CFG")
eq "xui check: change needed" "$(awk -F= '$1 == "changed" { print $2 }' <<<"$out")" 1
eq "xui check: no domain rules" "$(awk -F= '$1 == "domain_rules" { print $2 }' <<<"$out")" 0
eq "xui check: hosts counted" "$(awk -F= '$1 == "hosts" { print $2 }' <<<"$out")" 2
out=$(xui "$DB" apply UseIPv4 "$CFG" "" UseIPv4)
yes_ "xui apply writes" grep -q 'written=1' <<<"$out"
eq "dns: cache server first" "$(tplget 't["dns"]["servers"][0]')" '{"address": "127.0.0.1", "port": 53}'
eq "dns: split-DNS rule + fakedns kept, 'localhost' replaced" "$(tplget 'len(t["dns"]["servers"])')" 3
eq "dns: split-DNS rule preserved" "$(tplget 't["dns"]["servers"][1]["domains"]')" '["geosite:google"]'
eq "dns: queryStrategy" "$(tplget 't["dns"]["queryStrategy"]')" '"UseIPv4"'
eq "dns: disableCache false" "$(tplget 't["dns"]["disableCache"]')" false
eq "dns: hosts preserved" "$(tplget 't["dns"]["hosts"]["panel.example.com"]')" '"203.0.113.10"'
eq "dns: other keys preserved (tag)" "$(tplget 't["dns"]["tag"]')" '"dns-in"'
eq "routing untouched" "$(tplget 't["routing"]')" "$rules0"
eq "freedom AsIs -> UseIPv4" "$(tplget 't["outbounds"][0]["settings"]["domainStrategy"]')" '"UseIPv4"'
eq "freedom other settings kept" "$(tplget 't["outbounds"][0]["settings"]["noises"]')" '[]'
eq "explicit UseIPv6 freedom left alone" "$(tplget 't["outbounds"][1]["settings"]["domainStrategy"]')" '"UseIPv6"'
eq "blackhole untouched" "$(tplget 't["outbounds"][2]["settings"]')" '{}'
eq "other settings rows untouched" "$(python3 -I -c 'import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute("SELECT value FROM settings WHERE key=?", ("webPort",)).fetchone()[0])' "$DB")" 2053
sum1=$(sha256sum "$DB" | awk '{print $1}')
out=$(xui "$DB" apply UseIPv4 "$CFG")
eq "idempotent: second run changes nothing" "$(awk -F= '$1 == "changed" { print $2 }' <<<"$out")" 0
eq "idempotent: database file untouched" "$(sha256sum "$DB" | awk '{print $1}')" "$sum1"

# secondary fallback (Phase 3 polish): the cache first, a measured upstream second
out=$(xui "$DB" apply UseIPv4 "$CFG" "1.1.1.1,8.8.8.8")
eq "fallback: added second" "$(tplget '[s if isinstance(s, str) else s.get("address") for s in t["dns"]["servers"]][:2]')" '["127.0.0.1", "1.1.1.1"]'
eq "fallback: split-DNS + fakedns still kept" "$(tplget 'len(t["dns"]["servers"])')" 4
eq "fallback: reported" "$(awk -F= '$1 == "fallback" { print $2 }' <<<"$out")" 1.1.1.1
out=$(xui "$DB" apply UseIPv4 "$CFG" "8.8.8.8,1.1.1.1")
eq "fallback: current one kept while still measured clean (no x-ui restart)" "$(awk -F= '$1 == "changed" { print $2 }' <<<"$out")" 0
out=$(xui "$DB" apply UseIPv4 "$CFG" "9.9.9.9")
eq "fallback: replaced when no longer picked" "$(tplget 't["dns"]["servers"][1]')" '"9.9.9.9"'
eq "fallback: exactly one fallback" "$(tplget 'sum(1 for s in t["dns"]["servers"] if isinstance(s, str) and s[0].isdigit())')" 1
out=$(xui "$DB" apply UseIPv4 "$CFG" "")
eq "fallback: --no-xui-fallback removes it" "$(tplget 't["dns"]["servers"][1].get("domains")')" '["geosite:google"]'
DZ_PICKS=(1.1.1.1 10.0.0.2) DZ_VERDICT=([1.1.1.1]=healthy [10.0.0.2]=poisoned) DZ_NO_XFB=0
eq "fallback list: poisoned picks never become xray's fallback" "$(_dz_xfb_list)" 1.1.1.1
DZ_NO_XFB=1
eq "fallback list: --no-xui-fallback" "$(_dz_xfb_list)" ""
DZ_NO_XFB=0 DZ_PICKS=() DZ_VERDICT=()
eq "x-ui meta carries the fallback" "$(DZ_XUI=ok DZ_STRATEGY=UseIP DZ_XUI_FB=1.1.1.1 _dz_xui_meta)" "forced UseIP 1.1.1.1 AsIs -"

# missing template -> rebuilt from config.json minus the DB's own inbounds
python3 -I -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute("DELETE FROM settings WHERE key=?", ("xrayTemplateConfig",)); c.commit()' "$DB"
out=$(xui "$DB" apply UseIP "$CFG")
eq "rebuilt template: source" "$(awk -F= '$1 == "source" { print $2 }' <<<"$out")" rebuilt-from-config.json
eq "rebuilt template: x-ui inbounds stripped" "$(tplget '[i["tag"] for i in t["inbounds"]]')" '["api"]'
eq "rebuilt template: UseIP" "$(tplget 't["dns"]["queryStrategy"]')" '"UseIP"'
# corrupt template -> refused, nothing written
python3 -I -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute("UPDATE settings SET value=? WHERE key=?", ("{not json", "xrayTemplateConfig")); c.commit()' "$DB"
rc=0
out=$(xui "$DB" apply UseIPv4 "$CFG") || rc=$?
eq "corrupt template: rc 2" "$rc" 2
eq "corrupt template: left as is" "$(python3 -I -c 'import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute("SELECT value FROM settings WHERE key=?", ("xrayTemplateConfig",)).fetchone()[0])' "$DB")" "{not json"

# --- x-ui decision: untouched by default, --force-xui-dns opts in -----------
python3 -I -c 'import sqlite3,sys,json; c=sqlite3.connect(sys.argv[1]); c.execute("UPDATE settings SET value=? WHERE key=?", (json.dumps({"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[]}}), "xrayTemplateConfig")); c.commit()' "$DB"
XUI_DB=$DB XRAY_CONFIG=$CFG DZ_STRATEGY_OPT=UseIPv4 DZ_NO_XUI=0 QZOP_DZ_ROOT=$T/noconf
sum0=$(sha256sum "$DB" | awk '{print $1}')
for DZ_IRAN in 0 1; do
	DZ_FORCE_XUI=0 DZ_ACTIONS_L=()
	_dz_plan_xui
	eq "default (iran=$DZ_IRAN): x-ui.db untouched" "$DZ_XUI" untouched
	eq "default (iran=$DZ_IRAN): no x-ui action planned" "${#DZ_ACTIONS_L[@]}" 0
	eq "default (iran=$DZ_IRAN): meta" "$(_dz_xui_meta)" untouched
	DZ_FORCE_XUI=1
	_dz_plan_xui
	eq "--force-xui-dns (iran=$DZ_IRAN): patched" "$DZ_XUI" patch
done
eq "plans never write x-ui.db" "$(sha256sum "$DB" | awk '{print $1}')" "$sum0"
eq "default: the template summary is recorded for qzop-before" "$(DZ_FORCE_XUI=0 _dz_plan_xui; echo "$DZ_XUI_BEFORE")" "none - freedom:AsIs"
DZ_IRAN=0 DZ_FORCE_XUI=0 DZ_NO_XUI=1
_dz_plan_xui
eq "--no-xui" "$DZ_XUI" skipped
eq "x-ui meta for verify" "$(DZ_XUI=patch DZ_STRATEGY=UseIPv4 DZ_FREEDOM=AsIs DZ_FREEDOM_ORIG="" _dz_xui_meta)" "forced UseIPv4 - AsIs -"
DZ_NO_XUI=0 QZOP_DZ_ROOT=""

# --- v1.0.2: freedom outbounds are never forced to UseIP --------------------
# (NET01: v1.0.1's AsIs -> UseIP made xray resolve A+AAAA before every dial
# and V2Box / v2rayNG "Real Delay" timed out on a 4,700-socket exit)
FDB=$T/freedom.db
mkfdb() { # FREEDOM_DOMAINSTRATEGY ("" = key absent)
	python3 -I - "$FDB" "$1" <<'PY'
import json, sqlite3, sys
db, fs = sys.argv[1:3]
st = {"noises": []}
if fs:
    st["domainStrategy"] = fs
tpl = {"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": st},
                     {"tag": "blocked", "protocol": "blackhole", "settings": {}}],
       "routing": {"rules": []}}
c = sqlite3.connect(db)
c.execute("DROP TABLE IF EXISTS settings")
c.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, value TEXT)")
c.execute("INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?)", (json.dumps(tpl),))
c.commit()
PY
}
fget() { DB=$FDB tplget "$1"; }
mkfdb AsIs
xui "$FDB" apply UseIP "$CFG" "" AsIs "" >/dev/null
eq "IPv6 egress: freedom AsIs kept (never UseIP)" "$(fget 't["outbounds"][0]["settings"]["domainStrategy"]')" '"AsIs"'
eq "IPv6 egress: dns.queryStrategy still UseIP" "$(fget 't["dns"]["queryStrategy"]')" '"UseIP"'
mkfdb ""
xui "$FDB" apply UseIP "$CFG" "" AsIs "" >/dev/null
eq "IPv6 egress: unset freedom stays unset" "$(fget '"domainStrategy" in t["outbounds"][0]["settings"]')" false
mkfdb AsIs
xui "$FDB" apply UseIPv4 "$CFG" "" UseIPv4 "" >/dev/null
eq "IPv4-only: freedom AsIs -> UseIPv4" "$(fget 't["outbounds"][0]["settings"]["domainStrategy"]')" '"UseIPv4"'
mkfdb ""
xui "$FDB" apply UseIPv4 "$CFG" "" UseIPv4 "" >/dev/null
eq "IPv4-only: unset freedom -> UseIPv4" "$(fget 't["outbounds"][0]["settings"]["domainStrategy"]')" '"UseIPv4"'
mkfdb UseIP
xui "$FDB" apply UseIP "$CFG" "" AsIs AsIs >/dev/null
eq "v1.0.1 UseIP over a recorded AsIs: reverted to AsIs" "$(fget 't["outbounds"][0]["settings"]["domainStrategy"]')" '"AsIs"'
mkfdb UseIP
xui "$FDB" apply UseIPv4 "$CFG" "" UseIPv4 AsIs >/dev/null
eq "v1.0.1 UseIP over a recorded AsIs, IPv4-only: -> UseIPv4" "$(fget 't["outbounds"][0]["settings"]["domainStrategy"]')" '"UseIPv4"'
mkfdb UseIP
out=$(xui "$FDB" apply UseIP "$CFG" "" AsIs "")
eq "admin's own UseIP (no qzop record) kept" "$(fget 't["outbounds"][0]["settings"]["domainStrategy"]')" '"UseIP"'
mkfdb UseIP
xui "$FDB" apply UseIP "$CFG" "" AsIs "UseIP" >/dev/null
eq "admin's UseIP recorded before qzop: kept" "$(fget 't["outbounds"][0]["settings"]["domainStrategy"]')" '"UseIP"'
mkfdb UseIPv6
xui "$FDB" apply UseIPv4 "$CFG" "" UseIPv4 AsIs >/dev/null
eq "explicit UseIPv6 never touched" "$(fget 't["outbounds"][0]["settings"]["domainStrategy"]')" '"UseIPv6"'
mkfdb AsIs
xui "$FDB" apply UseIP "$CFG" "" AsIs "" >/dev/null
out=$(xui "$FDB" check UseIP "$CFG" "" AsIs "")
eq "freedom AsIs: idempotent (no x-ui restart on re-run)" "$(awk -F= '$1 == "changed" { print $2 }' <<<"$out")" 0
eq "freedom AsIs: other freedom settings kept" "$(fget 't["outbounds"][0]["settings"]["noises"]')" '[]'
out=$(xui "$FDB" check UseIP "$CFG")
eq "old 4-arg call (v1.0.1 meta in verify): freedom defaults to AsIs" "$(awk -F= '$1 == "changed" { print $2 }' <<<"$out")" 0

# the conf's qzop-before records the pre-qzop freedom (ORIG)
DZR=$T/dzroot
mkdir -p "$DZR/etc/dnsmasq.d"
QZOP_DZ_ROOT=$DZR
eq "freedom orig: no conf yet" "$(_dz_freedom_orig)" ""
printf '# qzop-before: dns_ms=12 cache=none upstreams=1.1.1.1 xui=none_-_freedom:AsIs\n' >"$DZR$DZ_F_CONF"
eq "freedom orig: from qzop-before" "$(_dz_freedom_orig)" AsIs
printf '# qzop-before: dns_ms=12 cache=none upstreams=1.1.1.1 xui=none_-_freedom:AsIs,UseIPv6\n' >"$DZR$DZ_F_CONF"
eq "freedom orig: several freedom outbounds" "$(_dz_freedom_orig)" AsIs,UseIPv6
printf '# qzop-before: dns_ms=12 cache=none upstreams=1.1.1.1 xui=?\n' >"$DZR$DZ_F_CONF"
eq "freedom orig: unknown" "$(_dz_freedom_orig)" ""
eq "conf before: unknown" "$(_dz_conf_xui_before)" "? ? ?"
printf '# qzop-before: dns_ms=12 cache=none upstreams=1.1.1.1 xui=localhost,8.8.8.8_UseIP_freedom:AsIs,UseIPv6\n' >"$DZR$DZ_F_CONF"
eq "conf before: servers strategy freedom" "$(_dz_conf_xui_before)" "localhost,8.8.8.8 UseIP AsIs,UseIPv6"

# --force-xui-dns: freedom is never rewritten; qzop's own old UseIP reverted
printf '# qzop-before: dns_ms=12 cache=none upstreams=1.1.1.1 xui=none_-_freedom:AsIs\n# qzop-xui: forced UseIP - AsIs AsIs\n' >"$DZR$DZ_F_CONF"
mkfdb UseIP
XUI_DB=$FDB XRAY_CONFIG=$CFG DZ_STRATEGY_OPT="" DZ_NO_XUI=0 DZ_IRAN=0 DZ_FORCE_XUI=0 DZ_NO_XFB=1
_dz_ipv6_egress() { return 0; }
_dz_plan_xui
eq "forced is sticky: a re-run without the flag keeps it" "$DZ_FORCE_XUI/$DZ_XUI" "1/patch"
eq "forced, IPv6 egress: queryStrategy UseIP" "$DZ_STRATEGY" UseIP
eq "forced: freedom target AsIs" "$DZ_FREEDOM" AsIs
eq "forced: orig read from the conf" "$DZ_FREEDOM_ORIG" AsIs
eq "forced: qzop's old UseIP reverted" "$(awk -F= '$1 == "after" { print $2 }' <<<"$(xui "$FDB" check UseIP "$CFG" "" AsIs AsIs)")" "127.0.0.1 UseIP freedom:AsIs"
_dz_ipv6_egress() { return 1; }
DZ_FORCE_XUI=0
mkfdb AsIs
_dz_plan_xui
eq "forced, IPv4-only: queryStrategy UseIPv4" "$DZ_STRATEGY" UseIPv4
eq "forced, IPv4-only: freedom AsIs is no longer rewritten to UseIPv4" "$DZ_FREEDOM" AsIs
eq "forced, IPv4-only: template freedom stays AsIs" "$(awk -F= '$1 == "after" { print $2 }' <<<"$(xui "$FDB" check UseIPv4 "$CFG" "" AsIs AsIs)")" "127.0.0.1 UseIPv4 freedom:AsIs"
DZ_FORCE_XUI=0 DZ_NO_XUI=1
_dz_plan_xui
eq "--no-xui ends the sticky force" "$DZ_FORCE_XUI/$DZ_XUI" "0/skipped"
DZ_NO_XUI=0
eq "x-ui meta: strategy fallback freedom orig" "$(DZ_XUI=patch DZ_STRATEGY=UseIP DZ_XUI_FB=1.1.1.1 DZ_FREEDOM=AsIs DZ_FREEDOM_ORIG=AsIs _dz_xui_meta)" "forced UseIP 1.1.1.1 AsIs AsIs"
eq "x-ui meta: empty fields are '-'" "$(DZ_XUI=ok DZ_STRATEGY=UseIPv4 DZ_XUI_FB="" DZ_FREEDOM=AsIs DZ_FREEDOM_ORIG="" _dz_xui_meta)" "forced UseIPv4 - AsIs -"
# forced idempotence: a first run (no conf) records the same ORIG a re-run reads
rm -f "$DZR$DZ_F_CONF"
mkfdb AsIs
_dz_ipv6_egress() { return 0; }
DZ_FORCE_XUI=1
_dz_plan_xui
eq "forced first run: ORIG from the template as it is now" "$DZ_FREEDOM_ORIG" AsIs
meta1=$(_dz_xui_meta)
printf '# qzop-before: dns_ms=1 cache=none upstreams=1.1.1.1 xui=%s\n# qzop-xui: %s\n' "${DZ_XUI_BEFORE// /_}" "$meta1" >"$DZR$DZ_F_CONF"
DZ_FORCE_XUI=0
_dz_plan_xui
eq "forced re-run: same meta as the first run (nothing to change)" "$(_dz_xui_meta)" "$meta1"
mkfdb UseIP
rm -f "$DZR$DZ_F_CONF"
DZ_FORCE_XUI=1
_dz_plan_xui
eq "forced first run over an admin's UseIP: ORIG UseIP" "$DZ_FREEDOM_ORIG" "UseIP"
eq "forced first run over an admin's UseIP: freedom stays UseIP" "$(awk -F= '$1 == "after" { print $2 }' <<<"$(xui "$FDB" check UseIP "$CFG" "" AsIs UseIP)")" "127.0.0.1 UseIP freedom:UseIP"
unset -f _dz_ipv6_egress
DZ_FORCE_XUI=0

# --- v1.0.3: releasing what qzop v1.0.1/v1.0.2 wrote into x-ui.db -------------
# CLY862105 / instance-istanbul-01: with qzop's dns block (127.0.0.1, 9.9.9.9)
# or freedom UseIP/UseIPv4, xray used its own DNS client ("features/dns: empty
# response", rcode 3) and V2Box Real Delay failed; without the block (freedom
# AsIs) ping recovered 100% while dnsmasq still answered 98.6% of xray's lookups.
RDB=$T/release.db
mkrdb() { # TEMPLATE_JSON
	python3 -I - "$RDB" "$1" <<'PY'
import sqlite3, sys
db, tpl = sys.argv[1:3]
c = sqlite3.connect(db)
c.execute("DROP TABLE IF EXISTS settings")
c.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, value TEXT)")
c.execute("INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?)", (tpl,))
c.commit()
PY
}
rget() { DB=$RDB tplget "$1"; }
rel() { python3 -I -c "$(_dz_py_xui_release)" "$RDB" "$@"; }
q_ob='"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4", "noises": []}}, {"tag": "blocked", "protocol": "blackhole", "settings": {}}]'
# what v1.0.2 wrote on CLY862105 (IPv4-only): no dns block before, freedom AsIs
mkrdb '{"log": {"loglevel": "warning"}, "dns": {"servers": [{"address": "127.0.0.1", "port": 53}, "9.9.9.9"], "queryStrategy": "UseIPv4", "disableCache": false}, '"$q_ob"', "routing": {"rules": []}}'
out=$(rel check none - AsIs)
eq "release check: change needed" "$(awk -F= '$1 == "changed" { print $2 }' <<<"$out")" 1
eq "release check: names what qzop wrote" "$(awk -F= '$1 == "released" { print $2 }' <<<"$out")" "dns,freedom"
sum0=$(sha256sum "$RDB" | awk '{print $1}')
eq "release check writes nothing" "$(sha256sum "$RDB" | awk '{print $1}')" "$sum0"
out=$(rel apply none - AsIs)
yes_ "release apply writes" grep -q 'written=1' <<<"$out"
eq "release: no dns block left (none before qzop)" "$(rget '"dns" in t')" false
eq "release: freedom UseIPv4 -> AsIs" "$(rget 't["outbounds"][0]["settings"]["domainStrategy"]')" '"AsIs"'
eq "release: other freedom settings kept" "$(rget 't["outbounds"][0]["settings"]["noises"]')" '[]'
eq "release: other keys kept" "$(rget 't["log"]')" '{"loglevel": "warning"}'
out=$(rel check none - AsIs)
eq "release: idempotent" "$(awk -F= '$1 == "changed" { print $2 }' <<<"$out")" 0
# an admin who already removed the dns block keeps it removed (and nothing
# is re-injected); qzop's freedom rewrite is still undone
mkrdb '{'"$q_ob"', "routing": {"rules": []}}'
rel apply none - AsIs >/dev/null
eq "admin removed the block: still no dns block" "$(rget '"dns" in t')" false
eq "admin removed the block: freedom back to AsIs" "$(rget 't["outbounds"][0]["settings"]["domainStrategy"]')" '"AsIs"'
# the admin replaced qzop's block with their own: left exactly as it is
mkrdb '{"dns": {"servers": ["8.8.8.8"], "queryStrategy": "UseIP"}, "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]}'
out=$(rel check none - AsIs)
eq "admin's own dns block: untouched" "$(awk -F= '$1 == "changed" { print $2 }' <<<"$out")" 0
# pre-qzop servers/strategy put back; split-DNS + fakedns that qzop kept stay
mkrdb '{"dns": {"hosts": {"panel.example.com": "203.0.113.10"}, "servers": [{"address": "127.0.0.1", "port": 53}, "1.1.1.1", {"address": "8.8.8.8", "domains": ["geosite:google"]}, "fakedns"], "queryStrategy": "UseIP", "disableCache": false, "tag": "dns-in"}, "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "AsIs"}}]}'
rel apply localhost,8.8.8.8,fakedns UseIP AsIs >/dev/null
eq "release: pre-qzop servers back, split rule + fakedns kept" "$(rget '[s if isinstance(s, str) else s["address"] for s in t["dns"]["servers"]]')" '["localhost", "8.8.8.8", "fakedns"]'
eq "release: split-DNS rule kept as a rule" "$(rget 't["dns"]["servers"][1]["domains"]')" '["geosite:google"]'
eq "release: pre-qzop queryStrategy back" "$(rget 't["dns"]["queryStrategy"]')" '"UseIP"'
eq "release: hosts + tag kept" "$(rget '[t["dns"]["hosts"]["panel.example.com"], t["dns"]["tag"]]')" '["203.0.113.10", "dns-in"]'
eq "release: disableCache qzop wrote removed" "$(rget '"disableCache" in t["dns"]')" false
# an admin's own UseIPv4 recorded before qzop is not "undone"
mkrdb '{"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}]}'
eq "pre-qzop UseIPv4 is the admin's: kept" "$(awk -F= '$1 == "changed" { print $2 }' <<<"$(rel check none - UseIPv4)")" 0
eq "unknown pre-qzop freedom: not touched" "$(awk -F= '$1 == "changed" { print $2 }' <<<"$(rel check "?" "?" "?")")" 0
mkrdb '{"dns": {"servers": [{"address": "127.0.0.1", "port": 53}]}, "outbounds": []}'
eq "pre-qzop 127.0.0.1 was the admin's: kept" "$(awk -F= '$1 == "changed" { print $2 }' <<<"$(rel check 127.0.0.1 - AsIs)")" 0
mkrdb '{not json'
rc=0
rel apply none - AsIs >/dev/null || rc=$?
eq "release: corrupt template refused" "$rc" 2

# the plan: a v1.0.1/v1.0.2 conf (meta "managed") is released once, then never again
mkrdb '{"dns": {"servers": [{"address": "127.0.0.1", "port": 53}, "9.9.9.9"], "queryStrategy": "UseIPv4", "disableCache": false}, '"$q_ob"'}'
printf '# qzop-before: dns_ms=1 cache=none upstreams=8.8.8.8 xui=none_-_freedom:AsIs\n# qzop-xui: managed UseIPv4 9.9.9.9 UseIPv4 AsIs\n' >"$DZR$DZ_F_CONF"
XUI_DB=$RDB DZ_FORCE_XUI=0 DZ_NO_XUI=0 DZ_ACTIONS_L=()
_dz_plan_xui
eq "v1.0.2 conf: release planned" "$DZ_XUI" release
yes_ "v1.0.2 conf: the action says what is released" grep -q 'release qzop.s dns + freedom' <<<"${DZ_ACTIONS_L[*]}"
eq "v1.0.2 conf: meta after release" "$(_dz_xui_meta)" released
DZ_XUI_BEFORE=""
_dz_apply_xui >/dev/null 2>&1
eq "apply: dns block gone" "$(rget '"dns" in t')" false
eq "apply: freedom AsIs" "$(rget 't["outbounds"][0]["settings"]["domainStrategy"]')" '"AsIs"'
printf '# qzop-before: dns_ms=1 cache=none upstreams=8.8.8.8 xui=none_-_freedom:AsIs\n# qzop-xui: released\n' >"$DZR$DZ_F_CONF"
# the admin re-adds a dns block of their own later: qzop leaves it
mkrdb '{"dns": {"servers": [{"address": "127.0.0.1", "port": 53}]}, "outbounds": []}'
DZ_ACTIONS_L=()
_dz_plan_xui
eq "released conf: x-ui.db left alone afterwards" "$DZ_XUI/${#DZ_ACTIONS_L[@]}" "released/0"
printf '# qzop-before: dns_ms=1 cache=none upstreams=8.8.8.8 xui=none_-_freedom:AsIs\n# qzop-xui: managed UseIPv4 - UseIPv4 AsIs\n' >"$DZR$DZ_F_CONF"
mkrdb '{"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]}'
_dz_plan_xui
eq "v1.0.2 conf, admin already cleaned up: nothing to do" "$DZ_XUI" released
QZOP_DZ_ROOT="" DZ_NO_XFB=0 XUI_DB=$DB

# --- v1.0.3: how xray resolves (status / audit / verify) ----------------------
# --- v1.2.0: stale cache, cache growth on evidence, answered without waiting ---
eq "stats: no stale line without a stale cache" "$(dz_stat stale "$(dz_parse_stats <<<"$new")")" ""
stl='time 1797312685
cache size 10000, 640/5200 cache insertions re-used unexpired cache entries.
queries forwarded 600, queries answered locally 400
queries answered from stale cache 520
server 9.9.9.9#53: queries sent 600, retried 0, failed 0, nxdomain replies 0, avg. latency 90ms'
st=$(dz_parse_stats <<<"$stl")
eq "stats: stale answers" "$(dz_stat stale "$st")/$(dz_stat reused "$st")" 520/640
eq "without waiting: cached + stale" "$(dz_nowait 400 600 520)" "92.0 40.0 52.0"
eq "without waiting: no stale cache = the hit ratio" "$(dz_nowait 400 600)" "40.0 40.0 0.0"
no_ "without waiting: nothing asked yet" dz_nowait 0 0
eq "live: stale answers do not count as waiting" "$(dz_live_judge 400 600 480 720 520 630 | cut -f2,3)" $'+200 q / 5 s, 95% without waiting\tcached +80, stale +110, waited for an upstream +10'
eq "cache: small Iran relay, evictions, RAM: grows" "$(dz_cache_grow 10000 "" 640 5200 400000 1 2.91)" 25000
eq "cache: no evictions: stays" "$(dz_cache_grow 10000 10000 0 5200 400000 1 2.91)" 10000
eq "cache: a handful of evictions: stays" "$(dz_cache_grow 10000 10000 150 90000 400000 1 2.91)" 10000
eq "cache: not enough RAM: stays" "$(dz_cache_grow 10000 10000 640 5200 90000 1 2.91)" 10000
eq "cache: a kharej exit is not concerned" "$(dz_cache_grow 10000 10000 640 5200 400000 0 2.91)" 10000
eq "cache: a grown one is kept when the evictions are gone" "$(dz_cache_grow 10000 25000 0 5200 90000 1 2.91)" 25000
eq "cache: never above what a tier gives" "$(dz_cache_grow 10000 99999 0 0 90000 1 2.91)" 10000
yes_ "stale cache: 2.91" dz_ver_ge 2.91 2 90
no_ "stale cache: 2.89 had bugs" dz_ver_ge 2.89 2 90
no_ "stale cache: unknown version" dz_ver_ge "" 2 90
stale_plan() { # IRAN VERSION TTL
	(
		QZOP_DZ_ROOT=$T/none DZ_IRAN=$1 DZ_VER=$2 QZOP_DNS_STALE=$3
		qz_svc_active() { return 1; }
		_dz_plan_cache 4000000
		echo "$DZ_STALE"
	)
}
eq "stale cache: on for an Iran relay" "$(stale_plan 1 2.91 3600)" 3600
eq "stale cache: off on an exit" "$(stale_plan 0 2.91 3600)" 0
eq "stale cache: QZOP_DNS_STALE=0 (dnsmasq reads 0 as: for ever)" "$(stale_plan 1 2.91 0)" 0
yes_ "stale cache: a second definition elsewhere is a conflict" grep -q use-stale-cache <<<"$DZ_OVERRIDE_KEYS"

judge_x() { qz_xray_dns_judge "$@" | cut -f1; }
eq "xray: no dns block + AsIs + local cache = OK" "$(judge_x none AsIs 1)" OK
yes_ "xray: OK names the OS dnsmasq cache" grep -q 'using OS dnsmasq cache (AsIs)' <<<"$(qz_xray_dns_judge none AsIs 1)"
eq "xray: '-' servers = no block" "$(judge_x - AsIs 1)" OK
eq "xray: no dns block, no local cache = INFO" "$(judge_x none AsIs 0)" INFO
eq "xray: freedom UseIPv4 = WARN (own DNS client)" "$(judge_x none UseIPv4 1)" WARN
eq "xray: freedom UseIP among several = WARN" "$(judge_x none AsIs,UseIP 1)" WARN
eq "xray: an explicit UseIPv6 outbound (WARP) is the admin's: OK" "$(judge_x none AsIs,UseIPv6 1)" OK
eq "xray: an admin dns block bypassing the cache = WARN" "$(judge_x 8.8.8.8 AsIs 1)" WARN
eq "xray: --force-xui-dns block = OK" "$(judge_x 127.0.0.1,1.1.1.1 AsIs 1)" OK

# --- v1.0.2: dnsmasq sized for busy exits ------------------------------------
DZ_PICKS=(1.1.1.1 8.8.8.8) DZ_CACHE=25000 DZ_WHY=test DZ_IRAN=0 DZ_ROLE=kharej DZ_XUI=absent
QZOP_DZ_ROOT=$T/none
conf=$(_dz_render_conf)
QZOP_DZ_ROOT=""
eq "conf: dns-forward-max=4096" "$(grep -c '^dns-forward-max=4096$' <<<"$conf")" 1
eq "conf: min-cache-ttl=60" "$(grep -c '^min-cache-ttl=60$' <<<"$conf")" 1
eq "conf: neg-ttl=30" "$(grep -c '^neg-ttl=30$' <<<"$conf")" 1
eq "conf: cache-size kept" "$(grep -c '^cache-size=25000$' <<<"$conf")" 1
printf '%s\n' "$conf" >"$T/q.conf"
eq "conf value reader" "$(_dz_conf_val dns-forward-max "$T/q.conf")" 4096
no_ "conf: no stale cache by default" grep -q stale <<<"$conf"
DZ_STALE=3600 QZOP_DZ_ROOT=$T/none
conf=$(_dz_render_conf)
DZ_STALE=0 QZOP_DZ_ROOT=""
eq "conf: use-stale-cache=3600 on an Iran relay" "$(grep -c '^use-stale-cache=3600$' <<<"$conf")" 1
if have dnsmasq; then
	printf '%s\n' "$conf" >"$T/stale.conf"
	yes_ "conf: dnsmasq accepts it" dnsmasq --test -C "$T/stale.conf"
fi
DZ_PICKS=()

# --- v1.0.2: cache-hit judgement on busy nodes ------------------------------
judge() { dz_hit_judge "$@" | cut -f1; }
eq "hit: idle node, forwarded +0" "$(judge 3 3 41.2 0.4 100 101 50 50)" OK
eq "hit: busy node, live traffic moved 'forwarded' (NET01)" "$(judge 3 3 38.0 0.6 90000 90214 41000 41187)" OK
yes_ "hit: busy detail names the live traffic" grep -q 'forwarded +187 by live traffic' <<<"$(dz_hit_judge 3 3 38.0 0.6 90000 90214 41000 41187)"
eq "hit: busy + slow repeat = forwarded" "$(judge 3 3 38.0 21.5 90000 90214 41000 41188)" FAIL
eq "hit: nothing answered locally" "$(judge 0 0 30 0.5 100 100 50 51)" FAIL
eq "hit: rcode changed" "$(judge 3 2 30 0.5 100 101 50 50)" FAIL
eq "hit: timeout on the repeat" "$(judge 3 timeout 30 "" 100 101 50 50)" FAIL
eq "hit: no stats, fast" "$(judge 0 0 30 0.8 "" "" "" "")" OK
eq "hit: no stats, slow" "$(judge 0 0 30 9.0 "" "" "" "")" FAIL
live() { dz_live_judge "$@"; }
eq "live: cached share" "$(live 1000 500 1180 520 | cut -f2)" "+200 q / 5 s, 90% cached"
eq "live: OK when xray queries arrive" "$(live 1000 500 1180 520 | cut -f1)" OK
eq "live: no queries -> WARN" "$(live 1000 500 1000 500 | cut -f1)" WARN
eq "live: since-start share" "$(live 1000 500 1180 520 | cut -f3)" "local +180, forwarded +20; since start 69% cached"
eq "live: dnsmasq restarted in between" "$(live 1000 500 10 5 | cut -f1)" OK
eq "live: no stats" "$(live "" 500 10 5 | cut -f1)" WARN

# --- v1.0.3: a :53 owner ss cannot show (containers) is not "another resolver" ---
eq "p53 owner: a known pid gives its comm" "$(_dz_p53_owner "$$")" "$(read_first_line "/proc/$$/comm")"
if ! pgrep -x dnsmasq >/dev/null 2>&1; then
	eq "p53 owner: unknown pid, no dnsmasq -> ?" "$(_dz_p53_owner "?")" "?"
fi
r=$(
	pgrep() { [[ "$*" == "-x dnsmasq" ]] && echo "$$"; }
	read_first_line() {
		case "$1" in
		/proc/*/comm) echo dnsmasq ;;
		*) return 1 ;;
		esac
	}
	_dz_p53_owner "?"
)
eq "p53 owner: unknown pid + a live dnsmasq -> dnsmasq" "$r" "dnsmasq"
p53_plan() { # OWNER -> DZ_SKIP_ALL of _dz_plan_dnsmasq with an unattributed 127.0.0.1:53
	(
		_dz_have_service() { return 0; }
		_dz_dnsmasq_version() { echo 2.90; }
		_dz_port53() { printf '127.0.0.1\t?\t?\n'; }
		dz_admin_managed() { :; }
		eval "_dz_p53_owner() { echo '$1'; }"
		DZ_SKIP_ALL="" DZ_ADMIN=()
		_dz_plan_dnsmasq >/dev/null 2>&1 || true
		printf '%s' "$DZ_SKIP_ALL"
	)
}
eq "plan: qzop's own dnsmasq behind an unattributed :53 is not foreign" "$(p53_plan dnsmasq)" ""
yes_ "plan: a truly unknown 127.0.0.1:53 owner is still left alone" grep -q 'another local resolver' <<<"$(p53_plan '?')"

# --- v1.0.5: jittery vCPUs, cut-off statistics, local liveness --------------
eq "hit: forwarded +0 proves the cache, however slow (steal)" "$(judge 3 3 41.2 8.1 100 105 50 50)" OK
eq "hit: busy, 8 ms repeat far below the 60 ms miss: warning, no drift" "$(judge 3 3 60.0 8.1 100 105 50 58)" WARN
eq "hit: busy, 8 ms repeat like the 9 ms miss: warning (v2.2.0; was a drift)" "$(judge 3 3 9.0 8.1 100 105 50 58)" WARN
# behind an intercepted path a miss takes 1-8 ms as well: no yardstick
eq "hit: busy, 5.1 -> 3.9 ms" "$(judge 3 3 5.1 3.9 90000 90214 41000 41187)" WARN
eq "hit: busy, 2.0 -> 6.6 ms" "$(judge 3 3 2.0 6.6 90000 90214 41000 41187)" WARN
eq "hit: 20 ms is the limit" "$(judge 3 3 2.0 20.0 100 105 50 58)$(judge 3 3 2.0 20.1 100 105 50 58)" WARNFAIL
eq "hit: fast enough, but the local counter did not move" "$(judge 3 3 5.1 3.9 100 100 50 58)" FAIL
for a in "3 3 38.0 21.5 90000 90214 41000 41188" "3 3 38.0 21.5 90000 90214 41000 41000" "3 3 38.0 21.5 9 9 5 6" "3 3 38.0 21.5 9 12 5 6" "3 3 38.0 1.5 9 12 5 6"; do
	# shellcheck disable=SC2086
	yes_ "hit: the detail has both latencies ($a)" grep -qE 'first query 38.0 ms, repeat (21.5|1.5) ms' <<<"$(dz_hit_judge $a)"
done
full=$'time 1766500000\ncache size 25000, 0/120 cache insertions re-used unexpired cache entries.\nqueries forwarded 40, queries answered locally 90\nserver 8.8.4.4#53: queries sent 40, retried 1, failed 0'
python3 -I "$T/fakedns.py" >"$T/fake2.out" 2>&1 &
FAKE_PID=$!
for _ in $(seq 1 50); do
	grep -q ready "$T/fake2.out" 2>/dev/null && break
	sleep 0.1
done
yes_ "stats dump with its server lines: complete" dz_stats_complete <<<"$full"
if dz_stats_complete <<<"$(head -n 3 <<<"$full")"; then bad_=1; else bad_=0; fi
eq "stats dump cut off before the server lines: incomplete" "$bad_" 0
eq "alive: a server that only fails lookups (SERVFAIL) is alive" "$(python3 -I -c "$(_dz_py_dns)" alive "127.0.0.1:25305" cloudflare.com 1)" alive
eq "alive: nothing listens: silent" "$(python3 -I -c "$(_dz_py_dns)" alive "127.0.0.1:25399" cloudflare.com 0.3)" silent
if python3 -I -c "$(_dz_py_dns)" stats "127.0.0.1:25301" 0.5 >/dev/null 2>&1; then bad_=1; else bad_=0; fi
eq "counters: a server without *.bind is 'no statistics', not zeros" "$bad_" 0
read -r h1 _ h2 _ hl _ <<<"$(python3 -I -c "$(_dz_py_dns)" hit "127.0.0.1:25301" qzop-x.cloudflare.com 1 3)"
eq "hit probe without counters: rcodes kept, counters '-'" "$h1 $h2 $hl" "0 0 -"

# dnsmasq --test must open the files the service loads (conf-dir on its
# command line), not only /etc/dnsmasq.conf
CT=$T/conftest
mkdir -p "$CT/etc/dnsmasq.d" "$CT/etc/default" "$CT/usr/share/dnsmasq"
printf 'CONFIG_DIR=/etc/dnsmasq.d,.dpkg-dist,.dpkg-old,.dpkg-new\n' >"$CT/usr/share/dnsmasq/init-system-common"
printf '# empty\n' >"$CT/etc/dnsmasq.conf"
: >"$CT/etc/default/dnsmasq"
eq "conf-dir: the packaged default" "$(QZOP_DZ_ROOT=$CT _dz_service_confdir)" "/etc/dnsmasq.d,.dpkg-dist,.dpkg-old,.dpkg-new"
printf '#CONFIG_DIR=/x\nCONFIG_DIR="/etc/dns.alt,.bak"\n' >"$CT/etc/default/dnsmasq"
eq "conf-dir: /etc/default/dnsmasq wins" "$(QZOP_DZ_ROOT=$CT _dz_service_confdir)" "/etc/dns.alt,.bak"
: >"$CT/etc/default/dnsmasq"
if have dnsmasq; then
	ctest() { (QZOP_DZ_ROOT=$CT _dz_conf_test "$@" 2>&1) && echo OK; }
	printf 'cache-size=1000\n' >"$CT$DZ_F_CONF"
	eq "--test: a valid drop-in passes" "$(ctest)" OK
	printf 'cache-size=banana\n' >"$CT$DZ_F_CONF"
	yes_ "--test: qzop's own broken drop-in is rejected and named" grep -q "rejects $DZ_F_CONF" <<<"$(ctest)"
	eq "--test foreign: our own file is not the admin's problem" "$(ctest foreign)" OK
	printf 'cache-size=1000\n' >"$CT$DZ_F_CONF"
	printf 'no-such-option\n' >"$CT/etc/dnsmasq.d/zz.conf"
	yes_ "--test: a broken neighbour in the conf-dir is found" grep -q 'complete configuration' <<<"$(ctest)"
	yes_ "--test foreign: found before anything is written" grep -q 'complete configuration' <<<"$(ctest foreign)"
	# the real daemon's counters: our own queries are not counted as hits
	dnsmasq --port=25353 --listen-address=127.0.0.1 --bind-interfaces --no-resolv --no-hosts --server=127.0.0.1#25301 \
		--conf-file=/dev/null --pid-file="$T/dm.pid" --user="$(id -un)" 2>/dev/null
	st=$(python3 -I -c "$(_dz_py_dns)" stats "127.0.0.1:25353" 1)
	eq "counters of a real dnsmasq: source, upstream" "$(dz_stat source "$st") $(grep -c '^server=127.0.0.1#25301 ' <<<"$st")" "chaos 1"
	read -r h1 _ h2 _ l1 l2 _ f1 f2 <<<"$(python3 -I -c "$(_dz_py_dns)" hit "127.0.0.1:25353" qzop-y.cloudflare.com 1 5)"
	eq "hit probe on a real dnsmasq: 5 local answers, forwarded +0" "$h1$h2 +$((l2 - l1)) +$((f2 - f1))" "00 +5 +0"
else
	printf 'SKIP dnsmasq --test / counter tests: dnsmasq not installed\n'
fi

printf '\ndns unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

#!/usr/bin/env bash
#
# Unit tests for v1.2.0's packet path (modules/21-kernel-net.sh, the fq part of
# lib/reassert.sh, state/netparam.tsv in lib/backup.sh): parsers, targets,
# evidence judges, the opt-in gates and the saved-value rules, with a fake tc
# that follows the kernel's handle rules (tests/fixtures/fake_tc.py). The same
# things on a real sch_fq: tests/test_systemd.sh fq. Touches nothing outside a
# temp dir.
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
has() { grep -qF -- "$1" <<<"$2"; }

R=$T/root P=$T/proc N=$T/net
export QZOP_HOME=$REPO NO_COLOR=1
export QZOP_KZ_ROOT=$R QZOP_RA_ROOT=$R QZOP_PROC_SYS=$P QZOP_RA_SYSNET=$N
export QZOP_BACKUP_ROOT=$T/backups QZOP_LOG_DIR=$T/log QZOP_LOCK_FILE=$T/lock QZOP_KSTATE_LOCK=$T/klock
export QZOP_GD_STATE_DIR=$T/state
export FAKE_TC_DIR=$T/tc PATH="$T/bin:$PATH"
mkdir -p "$R/etc/sysctl.d" "$R/etc/udev/rules.d" "$R/etc/qzop" "$R/var/lib/qzop" "$P/net/core" "$P/net/ipv4" \
	"$N/nic0" "$N/nic1" "$N/tun7/queues/rx-0" "$N/tun7/queues/rx-1" "$N/tun8/queues/rx-0" \
	"$QZOP_BACKUP_ROOT" "$QZOP_LOG_DIR" "$QZOP_GD_STATE_DIR" "$T/tc" "$T/bin"
ln -s "$REPO/tests/fixtures/fake_tc.py" "$T/bin/tc"
for f in common metrics reassert profiler backup compare modules apply status; do
	# shellcheck source=/dev/null
	source "$REPO/lib/$f.sh"
done
qz_modules_load
qz_init_colors
QZOP_QUIET=1
S=$R/etc/sysctl.d/99-qzop-net.conf
SAMP=$R/var/lib/qzop/qzop-net.tsv
put() { printf '%s\n' "$2" >"$P/$1"; }

# --- the fake NICs -------------------------------------------------------------
# mq_nic NAME CHILDREN HANDLE [PLIMIT]: a multi-queue NIC with fq children
mq_nic() {
	python3 -I - "$T/tc/$1.json" "$2" "$3" "${4:-0}" <<'PY'
import json, sys
FQ = {"limit": 10000, "flow_limit": 100, "buckets": 1024, "orphan_mask": 1023, "quantum": 3028, "initial_quantum": 15140}
f, n, h, pl = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
q = {"%x" % i: dict(FQ, kind="fq", handle="0:", plimit=pl if i == 1 else 0) for i in range(1, n + 1)}
json.dump({"root": "mq", "handle": h, "q": q}, open(f, "w"))
PY
}
one_nic() { # NAME KIND HANDLE
	python3 -I - "$T/tc/$1.json" "$2" "$3" <<'PY'
import json, sys
FQ = {"limit": 10000, "flow_limit": 100, "buckets": 1024, "orphan_mask": 1023, "quantum": 3028, "initial_quantum": 15140}
json.dump({"root": "single", "handle": "0:", "q": {"root": dict(FQ, kind=sys.argv[2], handle=sys.argv[3], plimit=0)}}, open(sys.argv[1], "w"))
PY
}
echo fq >"$T/tc/default"
tclog() { cat "$T/tc/log" 2>/dev/null || true; }
limits() { ra_fq_nodes "$1" | sed 's/^\([^\t]*\)\t.*flow_limit=\([0-9]*\) .*/\1=\2/' | tr '\n' ' '; }

# --- parsers ---------------------------------------------------------------------
REAL='qdisc mq 1: root
qdisc fq 8003: parent 1:a limit 10000p flow_limit 1024p buckets 1024 orphan_mask 1023 quantum 3028b initial_quantum 15140b low_rate_threshold 550Kbit refill_delay 40ms timer_slack 10us horizon 10s horizon_drop
qdisc fq 0: parent 1:1 limit 10000p flow_limit 100p buckets 1024 orphan_mask 1023 bands 3 priomap 1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1 weights 589824 196608 65536 quantum 3028b initial_quantum 15140b low_rate_threshold 550Kbit refill_delay 40ms timer_slack 10us horizon 10s horizon_drop'
eq "fq parse: queue, parent, parameters without tc's suffixes (6.8 and 7.x output)" "$(ra_fq_parse <<<"$REAL" | tr '\t\n' '|;')" \
	"a|1:a|flow_limit=1024 limit=10000 buckets=1024 orphan_mask=1023 quantum=3028 initial_quantum=15140;1|1:1|flow_limit=100 limit=10000 buckets=1024 orphan_mask=1023 quantum=3028 initial_quantum=15140;"
eq "fq parse: the smallest flow_limit counts" "$(ra_fq_parse <<<"$REAL" | ra_fq_min)" 100
eq "fq parse: below the kernel's own mq: not addressable" "$(ra_fq_parse <<<$'qdisc mq 0: root \nqdisc fq 0: parent :1 limit 10000p flow_limit 100p' | cut -f1,2)" $'1\t-'
eq "fq parse: single queue, maxrate" "$(ra_fq_parse <<<'qdisc fq 8001: dev eth0 root refcnt 2 limit 10000p flow_limit 100p maxrate 1Gbit' | cut -f1-3)" $'root\troot\tflow_limit=100 limit=10000 maxrate=1Gbit'
eq "fq parse: an ingress or clsact qdisc is not a queue" "$(ra_fq_parse <<<'qdisc clsact ffff: parent ffff:fff1')" ""
eq "fq min: no fq" "$(ra_fq_min </dev/null)" ""
eq "flows_plimit: summed over the queues" "$(printf '  gc 0 highprio 0 throttled 1 latency 3us flows_plimit 40\n  gc 0 flows_plimit 2 too long 1\n' | kz_flows_plimit)" 42
eq "flows_plimit: absent = 0" "$(kz_flows_plimit </dev/null)" 0
VMX='NIC statistics:
     Tx Queue#: 0
       ring full: 44174
     Tx Queue#: 1
       ring full: 340
     Rx Queue#: 0
       pkts rx OOB: 382
       rx buf alloc fail: 3
     Rx Queue#: 1
       pkts rx OOB: 11500187
       rx buf alloc fail: 0
     tx timeout count: 0'
eq "vmxnet3 counters" "$(kz_nic_counters <<<"$VMX")" "11500569 3 44514"
eq "kernel log: orphans and tcp_mem told apart" "$(printf '%s\n' 'TCP: too many orphaned sockets' 'TCP: too many orphaned sockets' 'TCP: out of memory -- consider tuning tcp_mem' 'eth0: up' | kz_tcp_abort_log)" "2 1"

# --- targets ----------------------------------------------------------------------
eq "flow_limit: 100 ms of 50 kpps on 2-4 GiB: capped" "$(kz_fq_target 50000 3)" 2048
eq "flow_limit: capped on 1-2 GiB" "$(kz_fq_target 50000 2)" 1024
eq "flow_limit: capped on 1 GiB" "$(kz_fq_target 50000 1)" 512
eq "flow_limit: 9 kpps -> 900 -> 1024" "$(kz_fq_target 9000.4 3)" 1024
eq "flow_limit: quiet NIC gets the floor" "$(kz_fq_target 12 4)" 256
eq "mask: 4 CPUs without CPU 2" "$(kz_cpu_mask_without 4 2)" b
eq "mask: 34 CPUs without CPU 0" "$(kz_cpu_mask_without 34 0)" "3,fffffffe"
printf 'CONFIG_HZ_1000=y\nCONFIG_HZ=1000\n' >"$T/cfg"
eq "budget_usecs floor: HZ 1000" "$(kz_usecs_floor "$T/cfg")" 2000
echo CONFIG_HZ=100 >"$T/cfg"
eq "budget_usecs floor: HZ 100" "$(kz_usecs_floor "$T/cfg")" 20000

# --- judges ------------------------------------------------------------------------
{
	printf 'b 90000 80000 nic0 100 1000000 5 0 0\nb 90000 80000 udp 7 0 0 0 0\n'
	printf 'b 90180 80180 nic0 400 4600000 5 0 0\nb 90180 80180 udp 7 0 0 0 0\n'
	printf 'b 90360 80360 nic0 401 4700000 5 0 0\nb 90360 80360 udp 7 0 0 0 0\n'
} >"$T/samp"
v() { kz_rate_judge "$@" | cut -f1; }
eq "judge: quiet window, busy stretch earlier" "$(v 5 nic0 0 3 "b 100000 90000 402" "$T/samp")" raise
eq "judge: another column of the same samples" "$(v 7 nic0 0 3 "b 100000 90000 5" "$T/samp")" ok
eq "judge: another interface's samples do not count" "$(v 5 nic1 0 3 "b 100000 90000 2" "$T/samp")" ok
eq "judge: another boot's samples do not count" "$(v 5 nic0 0 3 "c 100000 90000 402" "$T/samp")" ok
eq "judge: rising right now" "$(v 5 nic1 4 3 "b 100000 90000 4" /none)" raise
eq "judge: a counter reset does not hide the busy stretch before it" "$(v 5 nic0 -9 3 "b 90400 80400 0" "$T/samp")" raise
eq "peak packet rate between two ticks" "$(kz_peak_pps nic0 b "$T/samp")" 20000
eq "peak packet rate: unknown" "$(kz_peak_pps nic0 c "$T/samp")" 0

S0='cpu  0 0 0 0 0 0 0 0
cpu0 100 0 100 1000 0 0 100 0
cpu1 100 0 100 1000 0 0 0 0'
S1='cpu  0 0 0 0 0 0 0 0
cpu0 110 0 120 1005 0 0 365 0
cpu1 130 0 140 1230 0 0 0 0'
eq "cpu use: softirq idle steal per CPU" "$(kz_cpu_use "$S0" "$S1" | tr '\n' ';')" "0 88.3 1.7 0.0;1 0.0 76.7 0.0;"
eq "rps on a TUN: one CPU full of softirq, the other idle" "$(kz_cpu_use "$S0" "$S1" | kz_rpstun_judge | cut -d'|' -f1,2)" "on|0"
eq "rps on a TUN: no CPU is saturated" "$(printf '0 30 60 0\n1 2 80 0\n' | kz_rpstun_judge | cut -d'|' -f1)" off
eq "rps on a TUN: nobody has room" "$(printf '0 70 5 0\n1 10 15 0\n' | kz_rpstun_judge | cut -d'|' -f1)" off
eq "rps on a TUN: steal" "$(printf '0 70 5 20\n1 5 60 15\n' | kz_rpstun_judge | cut -d'|' -f1)" off
eq "rps on a TUN: 1 vCPU" "$(printf '0 90 1 0\n' | kz_rpstun_judge | cut -d'|' -f1)" off

# --- setting it, by the kernel's rules --------------------------------------------------
mq_nic nic0 12 0:
ra_fq_set nic0 1024
eq "kernel's own mq: rebuilt once, every queue (hex) raised" "$(limits nic0)" "1=1024 2=1024 3=1024 4=1024 5=1024 6=1024 7=1024 8=1024 9=1024 a=1024 b=1024 c=1024 "
eq "one root rebuild, one graft per queue" "$(tclog | cut -d' ' -f1 | sort | uniq -c | tr -s ' ' | tr '\n' ';')" " 12 graft; 1 root;"
: >"$T/tc/log"
ra_fq_set nic0 2048
eq "second time: changed in place, nothing rebuilt" "$(tclog | cut -d' ' -f1 | sort | uniq -c | tr -s ' ')" " 12 change"
: >"$T/tc/log"
ra_fq_set nic0 1024
eq "never lowered" "$(tclog)$(ra_fq_nodes nic0 | ra_fq_min)" 2048
one_nic nic1 fq 0:
ra_fq_set nic1 512
eq "single queue" "$(limits nic1)" "root=512 "

# --- the engine: hook and guardian fast path ----------------------------------------------
cat >"$S" <<'X'
# qzop-qdisc: nic0 nic1
# qzop-fq: nic0=1024 nic1=512
# qzop-optin: udp-rcvbuf=1048576
net.core.default_qdisc = fq
net.core.rmem_default = 2097152
X
put net/core/default_qdisc fq
put net/core/rmem_default 2097152
yes_ "saved file: loaded" ra_load
eq "saved fq targets" "${RA_FQ[nic0]}/${RA_FQ[nic1]}/${#RA_KEYS[@]}" 1024/512/2
run() { # one pass over both NICs
	RA_FIXED=() RA_LEFT=() RA_BAD=()
	ra_pass_qdisc "$1"
	ra_pass_fq "$1"
}
mq_nic nic0 2 1:
: >"$T/tc/log"
RA_DRY=1
run nic0
RA_DRY=0
eq "dry: reported, not done" "${RA_FIXED[*]}|$(tclog)" "nic0:fq_flow_limit(100->1024)|"
run nic0
eq "NIC came back with plain fq: flow_limit back" "${RA_FIXED[*]}|$(limits nic0)" "nic0:fq_flow_limit(100->1024)|1=1024 2=1024 "
: >"$T/tc/log"
run nic0
eq "second pass: nothing written (never back to plain fq)" "${RA_FIXED[*]}$(tclog)" ""
ra_fq_set nic0 4096
run nic0
eq "a larger flow_limit is kept" "$(ra_fq_nodes nic0 | ra_fq_min)" 4096
one_nic nic1 pfifo_fast 0:
run nic1
eq "kernel default qdisc: kind first, then flow_limit" "${RA_FIXED[*]}|$(limits nic1)" "nic1:qdisc(pfifo_fast->fq) nic1:fq_flow_limit(100->512)|root=512 "
one_nic nic1 fq 0:
touch "$T/tc/refuse"
run nic1
eq "refused: told" "${RA_LEFT[*]}" "nic1:fq_flow_limit(100->512)"
RA_LEFT=()
ra_pass_fq nic1
eq "refused: not hammered" "${RA_LEFT[*]}" ""
rm "$T/tc/refuse"

# --- RPS on one tunnel: exact unit and exact interface ------------------------------------------
for i in tun7/queues/rx-0 tun7/queues/rx-1 tun8/queues/rx-0; do echo 0 >"$N/$i/rps_cpus"; done
printf '# x\nbackhaula.service\ttun7\te\nbackhaulb.service\ttun8\td\n' >"$R$RA_F_RPSTUN"
eq "mask of exactly this pair" "$(ra_rpstun_mask backhaula.service tun7)|$(ra_rpstun_mask backhaula.service tun8)|$(ra_rpstun_mask backhaul.service tun7)" "e||"
ra_own_ifaces() { [[ "$1" == backhaula.service ]] && echo tun7; return 0; } # b is down, somebody else's tun8 is up
RA_FIXED=() RA_LEFT=() RA_BAD=()
ra_pass_rpstun_all
eq "guardian: only the interface its unit holds" "$(ra_rps_live tun7)/$(ra_rps_live tun8)/${RA_FIXED[*]}" "e/0/tun7:rps_cpus(0->e)"
RA_FIXED=()
echo 0000000e >"$N/tun7/queues/rx-1/rps_cpus"
ra_pass_rpstun_all
eq "the kernel's spelling of a mask is no drift" "${RA_FIXED[*]}" ""
rm "$R$RA_F_RPSTUN"

# --- planning -----------------------------------------------------------------------------------
KZ_WINDOW=3 KZ_CPUS=4
have() { [[ "$1" != ethtool ]] && command -v "$1" >/dev/null 2>&1; }
kz_has_cap() { return 0; }
iface_exists() { [[ -e "$N/$1" ]]; }
_kz_nics() { echo nic0; }
_kz_now3() { echo "b 100000 90000"; }
_kz_abort_log() { echo "$ORPH"; }
_kz_udp_errs() { echo "$UERR"; }
_kz_udp_holders() { echo "597 xray-linux-amd6 1048576 443"; }
ORPH="0 0" UERR=0
setpl() { python3 -I -c 'import json,sys; f=sys.argv[1]; d=json.load(open(f)); d["q"]["1"]["plimit"]=int(sys.argv[2]); json.dump(d,open(f,"w"))' "$T/tc/nic0.json" "$1"; }
plan_fq() { # TIER PPS BEFORE NOW [OPT] -> "target|before|reset|rebuild|note"
	(
		_kz_reset
		KZ_TIER=$1 KZ_FQ_OPT=${5:-0}
		W_TX_PPS=([nic0]=$2)
		KZ_CNT0=([nic0]=$3)
		setpl "$4"
		_kz_plan_fq
		echo "${KZ_FQ_T[nic0]:-}|${KZ_FQ_BEFORE[nic0]:-}|${KZ_FQ_RESET[nic0]:-}|${KZ_FQ_REBUILD[nic0]:-}|${KZ_NOTES[*]:-}"
	)
}
rm -f "$S" "$SAMP"
mq_nic nic0 8 0:
eq "no drops: flow_limit is not touched" "$(plan_fq 3 50000 0 0)" "||||"
eq "drops: raised; the rebuild of 8 queues is announced" "$(plan_fq 3 50000 100 140)" "2048|100||8 1|"
cp "$T/samp" "$SAMP"
eq "quiet minute, busy hour: raised by its packet rate" "$(plan_fq 3 10 402 402)" "2048|100||8 1|"
eq "1 GiB relay: at most 512" "$(plan_fq 1 50000 100 140 | cut -d'|' -f1)" 512
ra_fq_set nic0 256
setpl 0
eq "handles of its own: changed in place, no rebuild announced" "$(plan_fq 3 50000 100 140)" "2048|256|||"
ra_fq_set nic0 4096
yes_ "an admin's larger flow_limit is left alone" has "4096 already" "$(plan_fq 3 50000 100 140)"
printf '# qzop-fq: nic0=512\n' >"$S"
mq_nic nic0 2 1:
eq "saved target after a boot: kept, however quiet" "$(plan_fq 3 10 0 0 | cut -d'|' -f1,2)" "512|100"
ra_fq_set nic0 512
eq "saved, drops go on, more packets: raised" "$(plan_fq 3 50000 100 140 | cut -d'|' -f1,2)" "2048|512"
eq "saved, drops only in the past: not raised again" "$(plan_fq 3 50000 402 402 | cut -d'|' -f1)" 512
eq "--no-fq-limit: back to 100" "$(plan_fq 3 50000 0 0 -1 | cut -d'|' -f1-3)" "|512|100"
rm -f "$SAMP"

plan_opt() { # TIER UDP_OPT ORPH_OPT -> rmem_default/max_orphans|optin meta|notes
	(
		_kz_reset
		KZ_TIER=$1 KZ_UDP_OPT=$2 KZ_ORPH_OPT=$3
		KZ_CNT0=([udp]=$UERR)
		_kz_plan_udp
		_kz_plan_orphans
		echo "${KZ_T[net.core.rmem_default]:-}/${KZ_T[net.ipv4.tcp_max_orphans]:-}|$(_kz_net_meta | grep optin || true)|${KZ_NOTES[*]:-}"
	)
}
rm -f "$S"
put net/core/rmem_default 1048576
put net/ipv4/tcp_max_orphans 16384
eq "nothing lost, nothing asked: silent" "$(plan_opt 3 0 0)" "/||"
UERR=747 ORPH="144 0"
out=$(plan_opt 3 0 0)
eq "default mode: reported, nothing planned" "${out%%|*}" /
yes_ "UDP: the opt-in is named" has "--udp-rcvbuf raises rmem_default 1048576 -> 2097152" "$out"
yes_ "orphans: tcp_mem is cleared by name" has "tcp_mem is NOT the reason" "$out"
yes_ "orphans: the limit that was hit" has "tcp_max_orphans (16384)" "$out"
eq "opted in on 2-4 GiB" "$(plan_opt 3 1 1 | cut -d'|' -f1,2)" "2097152/32768|# qzop-optin: max-orphans=16384 udp-rcvbuf=1048576"
eq "opted in on > 4 GiB" "$(plan_opt 4 1 1 | cut -d'|' -f1)" 4194304/65536
out=$(plan_opt 2 1 1)
eq "refused on <= 2 GiB" "${out%%|*}" /
yes_ "refused: says why" has "--udp-rcvbuf refused: RAM 1-2GiB" "$out"
ORPH="5 2"
yes_ "--max-orphans refused when tcp_mem ran out too" has "refused: TCP also ran out of tcp_mem" "$(plan_opt 3 0 1)"
UERR=0 ORPH="0 0"
yes_ "--udp-rcvbuf without a single lost datagram: refused" has "refused: no UDP datagram was ever lost" "$(plan_opt 3 1 0)"
yes_ "--max-orphans without the kernel's message: refused" has "refused: the kernel log has no" "$(plan_opt 3 0 1)"
printf '# qzop-optin: max-orphans=16384 udp-rcvbuf=1048576\nnet.core.rmem_default = 2097152\nnet.ipv4.tcp_max_orphans = 32768\n' >"$S"
eq "a plain re-run (guardian) keeps both, drifted or not" "$(plan_opt 3 0 0 | cut -d'|' -f1,2)" "2097152/32768|# qzop-optin: max-orphans=16384 udp-rcvbuf=1048576"
eq "--no-...: back to the values from before" "$(plan_opt 3 -1 -1 | cut -d'|' -f1,2)" "1048576/16384|"

# opt-in RPS: gates
mkdir -p "$T/x"
plan_rps() { # UNIT -> lines "unit|iface=mask" + notes
	(
		_kz_reset
		KZ_RPST_ADD=("$1") KZ_RPST_DEL=()
		BH_IDS=(a b) BH=([a/unit]=backhaula.service [b/unit]=backhaulb.service)
		_kz_rpstun_cpu() { printf '%s\n' "$CPUUSE"; }
		_kz_plan_rpstun
		for x in "${!KZ_RPST[@]}"; do echo "$x=${KZ_RPST[$x]}"; done
		echo "${KZ_NOTES[*]:-}"
	)
}
CPUUSE=$'0 88 1 0\n1 1 80 0\n2 1 80 0\n3 1 80 0'
no_ "RPS on a TUN: never by a name that only looks right" has "|" "$(plan_rps backhaul.service)"
yes_ "RPS on a TUN: unknown unit refused" has "no Backhaul service of exactly this name" "$(plan_rps backhaul.service)"

# --- (a) targets start from the saved value, not from drift ------------------------------------------
printf 'net.core.rmem_max = 16777216\nnet.core.netdev_max_backlog = 8192\nnet.ipv4.tcp_fin_timeout = 15\nnet.ipv4.tcp_rmem = 4096 131072 16777216\n' >"$S"
put net/core/rmem_max 268435456
put net/core/wmem_max 212992
put net/core/netdev_max_backlog 250000
put net/ipv4/tcp_fin_timeout 5
printf '4096\t131072\t268435456\n' >"$P/net/ipv4/tcp_rmem"
printf '4096\t16384\t4194304\n' >"$P/net/ipv4/tcp_wmem"
printf '1 2 3\n' >"$P/net/ipv4/tcp_mem"
put net/core/wmem_default 212992
got=$(
	_kz_reset
	KZ_TIER=3 KZ_MEM_KB=3909120 KZ_BDP_RTT=20 KZ_RATE=1000 KZ_WINDOW=3 KZ_BBR=none
	_kz_softnet_now() { echo "b 100000 90000 0 0"; }
	m_set kernel/softnet_drop_window 0
	m_set kernel/softnet_squeeze_window 0
	_kz_plan_buffers
	_kz_plan_queues
	_kz_plan_tcp
	echo "${KZ_T[net.core.rmem_max]} ${KZ_T[net.ipv4.tcp_rmem]} ${KZ_T[net.core.netdev_max_backlog]} ${KZ_T[net.ipv4.tcp_fin_timeout]}"
)
eq "Backhaul_Premium's values are never the target" "$got" "16777216 4096 131072 16777216 16384 15"

# --- (c) a refused netdev_budget_usecs is no failure --------------------------------------------------
got=$(
	_kz_reset
	put net/core/netdev_budget_usecs 8000
	_kz_want net.core.netdev_budget_usecs 9000 test
	kz_sysctl_write() { KZ_LAST_ERR="Invalid argument"; return 1; }
	_kz_apply_sysctl >/dev/null 2>&1 && echo "rc0 ${KZ_STATE[net.core.netdev_budget_usecs]}"
)
eq "netdev_budget_usecs refused: kept, not saved, not fatal" "$got" "rc0 absent"
no_ "... and not in the rendered file" grep -q '^net.core.netdev_budget_usecs' "$S"

# --- (b) at boot, conntrack's udev rule sets conntrack's keys only -----------------------------------------
yes_ "conntrack udev rule: -r nf_conntrack" grep -q 'q -e -r nf_conntrack -p ' "$REPO/modules/20-kernel.sh"
if [[ "$(sysctl --version 2>/dev/null)" == *procps* ]]; then
	# -N changes what sysctl prints, not what it does: this really writes, so
	# the file holds nothing but the values that are live already
	for f in net/core/somaxconn net/netfilter/nf_conntrack_max; do
		[[ -r "/proc/sys/$f" ]] && printf -- '-%s = %s\n' "${f//\//.}" "$(cat "/proc/sys/$f")"
	done >"$T/s.conf"
	eq "what that sysctl call selects" "$(sysctl -N -e -r nf_conntrack -p "$T/s.conf" 2>/dev/null | grep -c somaxconn)" 0
fi

# --- snapshots: state/netparam.tsv ----------------------------------------------------------------------------
RIF=""
for f in /sys/class/net/*; do if [[ -d "$f" && "${f##*/}" != lo ]]; then RIF=${f##*/}; fi; done
if [[ -n "$RIF" ]]; then
	for f in /sys/class/net/*; do one_nic "${f##*/}" fq 8001:; done
	iface_exists() { [[ -e "/sys/class/net/$1" ]]; }
	QZOP_QUIET=1
	ra_own_ifaces() { :; }
	mkdir -p "$T/snap/state"
	mq_nic "$RIF" 3 1:
	tc qdisc replace dev "$RIF" parent 1:2 fq flow_limit 300 limit 9000
	bk_netdev_state >"$T/snap/state/netdev.tsv"
	bk_netparam_state >"$T/snap/state/netparam.tsv"
	yes_ "snapshot: per queue" grep -q "^fq	$RIF	2	flow_limit=300 limit=9000 " "$T/snap/state/netparam.tsv"
	eq "netdev.tsv keeps its four columns (older qzop reads it)" "$(awk -F'\t' 'NF != 4' "$T/snap/state/netdev.tsv" | wc -l)" 0
	RB_SCOPED=0
	_rb_plan_netdev "$T/snap/state/netdev.tsv"
	eq "nothing changed: nothing to restore" "${RB_NET[*]:-}" ""
	ra_fq_set "$RIF" 1024
	_rb_plan_netdev "$T/snap/state/netdev.tsv"
	eq "restore: each queue to its own values" "$(printf '%s;' "${RB_NET[@]}")" "fq|$RIF|1 flow_limit=100 limit=10000 buckets=1024 orphan_mask=1023;fq|$RIF|2 flow_limit=300 limit=9000 buckets=1024 orphan_mask=1023;fq|$RIF|3 flow_limit=100 limit=10000 buckets=1024 orphan_mask=1023;"
	: >"$T/tc/log"
	yes_ "restore: works" _rb_restore_netdev
	eq "restore: in place only for queues qzop's fq sits on, no root rebuild" "$(limits "$RIF")$(grep -c '^root\|^del' "$T/tc/log" || true)" "1=100 2=300 3=100 0"
	_rb_plan_netdev "$T/snap/state/netdev.tsv"
	eq "restore: verified by reading back" "${RB_NET[*]:-}" ""
	# scope: a snapshot of another module leaves the NIC alone
	ra_fq_set "$RIF" 1024
	RB_SCOPED=1 RB_SC_ROOTS=(/etc/dnsmasq.d) RB_SC_NET=()
	_rb_plan_netdev "$T/snap/state/netdev.tsv"
	eq "scoped to another module: untouched" "${RB_NET[*]:-}" ""
	RB_SC_NET=(["fq|$RIF"]=1)
	_rb_plan_netdev "$T/snap/state/netdev.tsv"
	eq "scoped to this NIC's fq" "${#RB_NET[@]}" 3
	# a snapshot of v1.1.0 has no netparam.tsv
	mv "$T/snap/state/netparam.tsv" "$T/np"
	RB_SC_NET=()
	printf '# qzop-fq: %s=1024\nnet.core.rmem_max = 1\n' "$RIF" >"$S"
	_rb_plan_netdev "$T/snap/state/netdev.tsv"
	eq "old snapshot of another module: untouched" "${RB_NET[*]:-}" ""
	RB_SC_ROOTS=(/etc/sysctl.d/99-qzop-net.conf)
	_rb_plan_netdev "$T/snap/state/netdev.tsv"
	eq "old kernel snapshot: what v1.2.0 set goes back to 100" "${#RB_NET[@]}/${RB_NET[0]:-}" "3/fq|$RIF|1 flow_limit=100"
	RB_SCOPED=0
	_rb_plan_netdev "$T/snap/state/netdev.tsv"
	eq "old baseline: the same" "${#RB_NET[@]}" 3
	ra_fq_set "$RIF" 3000
	_rb_plan_netdev "$T/snap/state/netdev.tsv"
	eq "old snapshot, a flow_limit that is not qzop's: untouched" "${RB_NET[*]:-}" ""
fi

# --- NIC rings (modules/25-nicring.sh) ---------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }
g1024=$(printf 'Ring parameters for ens160:\nPre-set maximums:\nRX:\t\t4096\nRX Mini:\t2048\nRX Jumbo:\t4096\nTX:\t\t4096\nCurrent hardware settings:\nRX:\t\t1024\nRX Mini:\t128\nRX Jumbo:\t512\nTX:\t\t512\n')
eq "rings: vmxnet3's ethtool -g" "$(nr_rings <<<"$g1024")" "1024 512 4096 4096"
no_ "rings: n/a values" nr_rings <<<$'Pre-set maximums:\nRX: n/a\nTX: n/a\nCurrent hardware settings:\nRX: n/a\nTX: n/a'
eq "ring target: doubling" "$(nr_target 1024 4096)" 2048
eq "ring target: asked" "$(nr_target 1024 4096 4096)" 4096
eq "ring target: never over the maximum" "$(nr_target 1024 4096 9000)" 4096
eq "ring target: odd sizes round down" "$(nr_target 1024 4096 3000)" 2048
eq "ring target: at the maximum = nothing" "$(nr_target 4096 4096)" ""
eq "ring target: never smaller" "$(nr_target 1024 4096 512)" ""
yes_ "ring RAM: 1024 more x 8 queues of 6 GiB" nr_ram_ok 1024 8 6000000 0 >/dev/null
no_ "ring RAM: 3072 more x 8 queues on a 956 MiB host" nr_ram_ok 3072 8 400000 0 >/dev/null
no_ "ring RAM: 128 MiB must stay" nr_ram_ok 1024 2 131000 0 >/dev/null
yes_ "ring RAM: allocations fine, 60 of 500 MiB" nr_ram_ok 3072 8 512000 0 >/dev/null
no_ "ring RAM: the same while allocations fail" nr_ram_ok 3072 8 512000 1 >/dev/null
eq "routes: what 'ip route replace' takes back" "$(printf '%s\n' 'default via 10.0.0.1 proto dhcp src 10.0.0.5 metric 100 linkdown' '10.0.0.0/24 proto kernel scope link src 10.0.0.5' 'default via fe80::1 proto ra metric 1024 expires 1700sec' 'fe80::/64 proto kernel metric 256' | nr_routes_clean)" "default via 10.0.0.1 proto dhcp src 10.0.0.5 metric 100"
rule=$(nr_rule ens160 vmxnet3 00:50:56:aa:bb:cc 2048 512 20261225-1 512 1024 /usr/sbin/ethtool)
eq "udev rule: only on add, driver + MAC, udev's own \$name" "$(tail -n1 <<<"$rule")" 'ACTION=="add", SUBSYSTEM=="net", DRIVERS=="vmxnet3", ATTR{address}=="00:50:56:aa:bb:cc", RUN+="/usr/sbin/ethtool -G $name rx 2048 tx 512"'
eq "udev rule: what the rollback of an old snapshot reads" "$(sed -n 's/^# qzop-ring: dev=\([^ ]*\) .*before=\([0-9]*\)$/\1 \2/p' <<<"$rule")" "ens160 1024"
eq "udev rule: TX before" "$(nr_meta before_tx <<<"$rule")/$(nr_meta snapshot <<<"$rule")" 512/20261225-1

cp "$REPO/tests/fixtures/fake_ethtool.sh" "$T/bin/ethtool"
ET=$T/bin/et
mkdir -p "$ET"
echo "1024 512 4096 4096" >"$ET/lo.ring"
stats() { printf '     ring full: %s\n     pkts rx OOB: %s\n     rx buf alloc fail: %s\n     pkts rx OOB: 7\n' "$3" "$1" "$2" >"$ET/lo.stats"; }
QZOP_NR_ROOT=$T/nr KZ_NR_WINDOW=0 QZ_MOD_MODE=dry-run DEFAULT_NIC=lo
nrp() { # args -> "rc rx tx"; the plan text in $T/plan
	(
		audit_collect() { :; }
		has_systemd() { [[ -z "${NOSYSD:-}" ]]; }
		systemd-run() { :; }
		_kz_now3() { echo "b 100000 ${UP:-90000}"; }
		rc=0
		nicring_plan "$@" >"$T/plan" 2>&1 || rc=$?
		echo "$rc ${NR_NEW_RX:--} ${NR_NEW_TX:--}"
	)
}
stats 0 0 0
eq "ring plan: no evidence, no change" "$(nrp)" "10 - -"
yes_ "ring plan: no evidence, no change (reason)" grep -q "not running out of buffers" "$T/plan"
eq "ring plan: --rx does not replace the evidence" "$(nrp --rx 4096)" "10 - -"
yes_ "ring plan: --rx does not replace the evidence (reason)" grep -q "not running out of buffers" "$T/plan"
stats 11500187 0 44174
eq "ring plan: OOB rising (net01): RX doubles, TX stays" "$(nrp)" "0 2048 -"
yes_ "ring plan: says that TX has evidence too" grep -q -- '--tx would double' "$T/plan"
eq "ring plan: --rx 4096" "$(nrp --rx 4096)" "0 4096 -"
eq "ring plan: --tx with 'ring full' rising" "$(nrp --tx)" "0 2048 1024"
eq "ring plan: --tx N" "$(nrp --tx 2048)" "0 2048 2048"
stats 11500187 0 3
eq "ring plan: --tx without evidence" "$(nrp --tx)" "0 2048 -"
yes_ "ring plan: --tx without evidence (reason)" grep -q "the TX ring stays" "$T/plan"
echo e1000e >"$ET/driver"
eq "ring plan: another driver is refused" "$(nrp)" "10 - -"
yes_ "ring plan: another driver is refused (reason)" grep -q "uses the driver e1000e" "$T/plan"
rm "$ET/driver"
eq "ring plan: no systemd timer, no change" "$(NOSYSD=1 nrp)" "10 - -"
yes_ "ring plan: no systemd timer, no change (reason)" grep -q "no systemd here" "$T/plan"
mkdir -p "$T/nr/run"
echo "# qzop-ring: dev=lo rx=2048 tx=512 snapshot=- before_tx=512 before=1024 until=1" >"$T/nr/run/qzop-nicring.state"
eq "ring plan: one unconfirmed change at a time" "$(nrp)" "10 - -"
yes_ "ring plan: one unconfirmed change at a time (reason)" grep -q "waiting for you" "$T/plan"
eq "gate: --tune-kernel never touches a ring" "$(grep -cE 'ethtool -G|nicring' "$REPO/modules/20-kernel.sh" "$REPO/modules/21-kernel-net.sh" "$REPO/modules/50-guardian.sh" "$REPO/lib/reassert.sh" "$REPO/lib/apply.sh" | awk -F: '{ n += $2 } END { print n }')" 0

# the script the timer runs: alone, with an empty environment
if [[ $EUID -eq 0 ]]; then
	nr_revert_script lo "$T/bin/ethtool" 1024 512 "" "" "" >"$T/revert.sh"
	yes_ "revert script: shell syntax" bash -n "$T/revert.sh"
	if command -v shellcheck >/dev/null; then yes_ "revert script: ShellCheck" shellcheck -s bash "$T/revert.sh"; fi
	echo "2048 512 4096 4096" >"$ET/lo.ring"
	rm -f "$ET/calls"
	yes_ "revert script: runs" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin bash "$T/revert.sh" >/dev/null
	eq "revert script: the old rings" "$(cat "$ET/lo.ring")" "1024 512 4096 4096"
	no_ "revert script: the waiting state is gone" test -e "$T/nr/run/qzop-nicring.state"
	env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin bash "$T/revert.sh" >/dev/null
	eq "revert script: equal rings are not set again (no second NIC reset)" "$(wc -l <"$ET/calls")" 1
	echo "2048 512 4096 4096" >"$ET/lo.ring"
	echo 1 >"$ET/fail-g"
	yes_ "revert script: tries again when the driver fails once" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin bash "$T/revert.sh" >/dev/null 2>&1
	eq "revert script: and succeeds" "$(cat "$ET/lo.ring")" "1024 512 4096 4096"
fi

printf '\nnet unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

#!/usr/bin/env bash
#
# Unit tests for v1.1.0 (zero-drift self-healing): the re-assert engine on a
# mocked /proc/sys, the start hook's unit text, the guardian's fast path, the
# three snapshot pools, "what is saved stays saved" (netdev_budget, conntrack
# timeout, port range), /etc/hosts, and the opt-in units. Touches nothing
# outside a temp dir.
#
# shellcheck disable=SC2034,SC2153,SC2154,SC2317,SC2329,SC2030,SC2031  # globals and stubs used by sourced code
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

R=$T/root P=$T/proc N=$T/net
export QZOP_HOME=$REPO NO_COLOR=1
export QZOP_KZ_ROOT=$R QZOP_RA_ROOT=$R QZOP_PROC_SYS=$P QZOP_RA_SYSNET=$N
export QZOP_BACKUP_ROOT=$T/backups QZOP_LOG_DIR=$T/log QZOP_LOCK_FILE=$T/lock QZOP_KSTATE_LOCK=$T/klock
export QZOP_GD_STATE_DIR=$T/state
mkdir -p "$R/etc/sysctl.d" "$R/etc/udev/rules.d" "$R/etc/qzop" "$P/net/core" "$P/net/ipv4" "$P/net/netfilter" \
	"$N/tun7" "$N/tun8" "$N/eth0" "$QZOP_BACKUP_ROOT" "$QZOP_LOG_DIR" "$QZOP_GD_STATE_DIR"
for f in common metrics nicq reassert profiler backup compare modules apply status; do
	# shellcheck source=/dev/null
	source "$REPO/lib/$f.sh"
done
qz_modules_load
qz_init_colors
QZOP_QUIET=1

# --- saved state ---------------------------------------------------------------
S=$R/etc/sysctl.d/99-qzop-net.conf
no_ "no saved file: not managed" ra_load
cat >"$S" <<'X'
# header
# qzop-qdisc: eth0
net.core.rmem_max = 16777216
-net.ipv4.tcp_rmem = 4096	131072 16777216
net.ipv4.tcp_congestion_control=bbr
net.ipv4.ip_local_reserved_ports = 2005,8443
net.netfilter.nf_conntrack_max = 262144
X
printf '# qzop-txq: *=2000 tun7=4000\n' >"$R$RA_F_TXQ"
yes_ "saved file: loaded" ra_load
eq "keys" "${#RA_KEYS[@]}" 5
eq "tabs normalised" "${RA_WANT[net.ipv4.tcp_rmem]}" "4096 131072 16777216"
eq "txq: exact and glob" "${RA_TXQ[tun7]} $RA_TXQ_ANY" "4000 2000"
eq "qdisc list" "${RA_QDISC[*]}" eth0

put() { printf '%s\n' "$2" >"$P/$1"; }
live() { cat "$P/$1"; }
drifted() {
	put net/core/rmem_max 268435456
	put net/ipv4/tcp_rmem $'4096\t131072\t16777216'
	put net/ipv4/tcp_congestion_control cubic
	put net/ipv4/ip_local_reserved_ports 1
	RA_FIXED=() RA_LEFT=() RA_BAD=() RA_DRY=0
}
drifted
RA_DRY=1
ra_pass_sysctl
eq "dry: reported" "${#RA_FIXED[@]}" 2
eq "dry: nothing written" "$(live net/core/rmem_max)" 268435456
drifted
ra_pass_sysctl
eq "drift: only the two drifted keys" "${RA_FIXED[*]}" \
	"net.core.rmem_max(268435456->16777216) net.ipv4.tcp_congestion_control(cubic->bbr)"
eq "drift: written" "$(live net/core/rmem_max) $(live net/ipv4/tcp_congestion_control)" "16777216 bbr"
eq "reserved ports are not the fast path's business" "$(live net/ipv4/ip_local_reserved_ports)" 1
no_ "a key this kernel lacks is not created" test -e "$P/net/netfilter/nf_conntrack_max"
RA_FIXED=()
ra_pass_sysctl
eq "second pass: nothing to do" "${#RA_FIXED[@]}" 0
# refused writes: told once, then left alone
drifted
ln -sf /dev/null "$P/net/core/rmem_max.x"
mv -f "$P/net/core/rmem_max.x" "$P/net/core/rmem_max"
printf 'cubic\n' >"$P/net/ipv4/tcp_congestion_control"
_ra_read_real=$(declare -f _ra_read)
_ra_read() { if [[ "$1" == */rmem_max ]]; then RA_V=5; else eval "${_ra_read_real/_ra_read/_ra_rr}" && _ra_rr "$1"; fi; }
ra_pass_sysctl
eq "refused: in RA_LEFT" "${RA_LEFT[*]}" "net.core.rmem_max(5->16777216)"
RA_LEFT=()
ra_pass_sysctl
eq "refused: not tried again in this run" "${#RA_LEFT[@]}" 0
eval "$_ra_read_real"
rm -f -- "$P/net/core/rmem_max"
put net/core/rmem_max 16777216

# --- txqueuelen: raised, never lowered, 0 respected ---------------------------
RA_FIXED=() RA_LEFT=() RA_BAD=()
echo 500 >"$N/tun7/tx_queue_len"
echo 10000 >"$N/tun8/tx_queue_len"
ra_pass_txq tun7
ra_pass_txq tun8 2000
eq "txq raised to the exact value" "$(cat "$N/tun7/tx_queue_len")" 4000
eq "txq never lowered" "$(cat "$N/tun8/tx_queue_len")" 10000
echo 0 >"$N/tun8/tx_queue_len"
ra_pass_txq tun8 2000
eq "txq 0 respected" "$(cat "$N/tun8/tx_queue_len")" 0
ra_pass_txq gone0 2000
eq "an absent device is no error" "${#RA_LEFT[@]}" 0

# --- which interface is a unit's own --------------------------------------------
printf '# h\na.service\tc\tclient\ttun7\nb.service\tc\tclient\ttun8\nc.service\tc\tclient\ttun8\nd.service\tc\tclient\tgre1\n' >"$R$RA_F_TUNNELS"
eq "state: unique" "$(ra_state_iface a.service)" tun7
eq "state: two units on one interface: neither" "$(ra_state_iface b.service)$(ra_state_iface c.service)" ""
eq "state: unknown unit" "$(ra_state_iface x.service)" ""
mkdir -p "$N/gre1"
: >"$N/tun7/tun_flags"
(
	run_to() { return 0; }
	eq "a recorded TUN nobody in this unit holds is not touched" "$(ra_own_ifaces a.service)" ""
	eq "a kernel tunnel device: the recorded one" "$(ra_own_ifaces d.service)" gre1
	((fail == 0))
) || fail=$((fail + 1))

# --- hook text ------------------------------------------------------------------
eq "hook line" "$(ra_hook_line)" 'ExecStartPost=-+/usr/bin/systemctl --no-block restart qzop-reassert@%N.service'
KZ_NOFILE=1048576 BT_NOFILE=1048576
eq "both modules write the same drop-in" \
	"$(_bt_dropin_text t.service | grep -v '^#')" "$(ra_tunnel_dropin "$KZ_NOFILE")"
eq "hook off: LimitNOFILE only" "$(QZOP_REASSERT_HOOK=0 ra_tunnel_dropin 9)" $'[Service]\nLimitNOFILE=9'
tpl=$(ra_template_text /usr/local/bin/qzop)
yes_ "template: never rate-limited" grep -qx 'StartLimitIntervalSec=0' <<<"$tpl"
yes_ "template: a failing qzop leaves no failed unit" grep -qx 'ExecStart=-/usr/local/bin/qzop --reassert %i' <<<"$tpl"
no_ "template: bound to nothing (no PartOf/BindsTo/Requires)" grep -qE '^(PartOf|BindsTo|Requires|Conflicts)=' <<<"$tpl"
if command -v systemd-analyze >/dev/null; then
	mkdir -p "$T/ua"
	ra_template_text /bin/true >"$T/ua/$RA_TEMPLATE"
	yes_ "template: systemd-analyze verify" bash -c "! systemd-analyze verify '$T/ua/qzop-reassert@x.service' 2>&1 | grep -F 'qzop-reassert@'"
fi

# --- guardian fast path -----------------------------------------------------------
reset_gd() {
	GD_FAILS=() GD_NEXT=() GD_FROZEN=() GD_REASON=() GD_ACTS=() GD_STREAK=() GD_HIST=() GD_EXTRA=() GD_KEYS=()
	GD_NOW=1000000 GD_DRY=0 GD_TICK=t GD_LAST=()
	BH_IDS=() BH=()
	JL=$QZOP_LOG_DIR/guardian.jsonl
	: >"$JL"
}
bk_root_qdisc() { echo fq; }
reset_gd
drifted
echo 500 >"$N/tun7/tx_queue_len"
t0=${EPOCHREALTIME/[.,]/}
_gd_kernel_fast
t1=${EPOCHREALTIME/[.,]/}
eq "fast path: healed" "$(live net/core/rmem_max) $(live net/ipv4/tcp_congestion_control) $(cat "$N/tun7/tx_queue_len")" "16777216 bbr 4000"
yes_ "fast path: under 1 s ($(((t1 - t0) / 1000)) ms)" test "$((t1 - t0))" -lt 1000000
eq "fast path: one audit line" "$(grep -c '"event":"fastpath","result":"healed"' "$JL")" 1
eq "fast path: no snapshot" "$(find "$QZOP_BACKUP_ROOT" -mindepth 1 | wc -l)" 0
eq "fast path: counted" "$(gd_count "${GD_ACTS[kernel.fast]}")" 1
_gd_kernel_fast
eq "fast path: nothing drifted, nothing said" "$(wc -l <"$JL") [$GD_FAST]" "1 []"
# three times an hour is a fight: said once, with the suspect
printf 'auto_tuning = true\n' >"$T/a.toml"
printf 'auto_tuning = false\n' >"$T/b.toml"
_gd_verify() { return 0; }
for _ in 1 2; do
	drifted
	_gd_kernel_fast
done
BH_IDS=(a b) BH=([a/unit]=a.service [a/config]=$T/a.toml [b/unit]=b.service [b/config]=$T/b.toml)
_gd_check_kernel
_gd_check_kernel
eq "overwrites: announced once" "$(grep -c '"event":"overwrite"' "$JL")" 1
yes_ "overwrites: named" grep -q 'REPEATED OVERWRITE: 3x in the last hour.*auto_tuning = true in: a.service;' "$JL"
yes_ "overwrites: in the summary" grep -q 'REPEATED OVERWRITE' <<<"${GD_LAST[*]}"
# hands off
reset_gd
drifted
GD_FROZEN[kernel]=2000000
_gd_kernel_fast
eq "kernel breaker open: not touched" "$(live net/core/rmem_max)" 268435456
reset_gd
GD_DRY=1
_gd_kernel_fast
eq "guardian --dry-run: not touched" "$(live net/core/rmem_max)" 268435456
eq "guardian --dry-run: no counter" "${GD_ACTS[kernel.fast]:-}" ""

reset_gd
QZOP_GUARD_FAST=0 _gd_kernel_fast
eq "QZOP_GUARD_FAST=0: left to the full transaction" "$(live net/core/rmem_max)" 268435456

# --- guardian: a half-open DNS breaker is retested on the next tick ----------------
half() { # FROZEN_UNTIL -> how often the full verify ran
	(
		reset_gd
		QZOP_DZ_ROOT=$T/dz
		mkdir -p "$T/dz${DZ_F_CONF%/*}"
		: >"$T/dz$DZ_F_CONF"
		qz_svc_active() { return 0; }
		dz_alive() { return 0; }
		_gd_dns_light() { return 0; }
		_gd_verify() { echo x >>"$T/hv"; }
		_gd_deadman_check() { return 0; }
		: >"$T/hv"
		GD_FROZEN[dns]=$1 GD_FAILS[dns]=3
		gd_x_set dns.verify at "$GD_NOW"
		gd_x_set dns.bench at "$GD_NOW"
		QZOP_GUARD_DNS_BENCH=999999999 QZOP_GUARD_DNS_VERIFY=1800
		_gd_check_dns >/dev/null 2>&1
		echo "$(wc -l <"$T/hv") ${GD_FROZEN[dns]:-0}"
	)
}
eq "breaker closed, verified a moment ago: light check" "$(half 0)" "0 0"
eq "half-open: verified now, and closed" "$(half 999999)" "1 0"

# --- one tunnel count for guardian and --status -------------------------------------
tally() { # verdict/enabled/pid/collides...
	local e i=0
	BH_IDS=() BH=()
	for e in "$@"; do
		i=$((i + 1))
		BH_IDS+=("t$i")
		IFS=/ read -r v en pid col <<<"$e"
		m_set "backhaul/t$i/verdict" "$v"
		BH[t$i/enabled]=$en BH[t$i/pid]=$pid BH[t$i/collides]=$col
	done
	bh_tally
	bh_tally_text
}
eq "tally: plain" "$(tally LIVE/enabled/1/ IDLE/enabled/2/)" "1 LIVE, 1 idle, 0 down (of 2)"
eq "tally: leftovers and disabled are no outage" "$(tally LIVE/enabled/1/ FAILED/enabled//t1 INACTIVE/disabled//)" \
	"1 LIVE, 0 idle, 0 down, 1 leftover, 1 disabled (of 3)"
eq "tally: down" "$(tally STALLED/enabled/1/ IDLE-BURNING/enabled/2/)" "0 LIVE, 1 idle (1 burning CPU), 1 down (of 2)"

# --- snapshot pools ------------------------------------------------------------------
snap() { # N REASON [ORIGIN]
	local d
	d=$QZOP_BACKUP_ROOT/$(printf '20260101-%06d' "$1")
	mkdir -p "$d"
	printf 'COMPLETE=1\nREASON="%s"\nORIGIN="%s"\nCREATED_AT="x"\n' "$2" "${3:-admin}" >"$d/meta.env"
}
for i in $(seq 1 3); do snap "$i" "baseline:apply"; done
for i in $(seq 11 25); do snap "$i" "phase2:kernel"; done
for i in $(seq 100 130); do snap "$i" "phase4:backhaul" guardian; done
for i in $(seq 200 210); do snap "$i" "pre-rollback:x"; done
for i in $(seq 300 305); do snap "$i" "phase5:guardian-dns-emergency"; done
_bk_prune >/dev/null 2>&1
cnt() { bk_list_ids | while read -r i; do bk_pool "$i"; done | grep -cx "$1" || true; }
eq "48 automatic snapshots: 10 kept" "$(cnt auto)" 10
eq "none of the 15 user snapshots evicted" "$(cnt user)" 15
eq "none of the 3 baselines evicted" "$(cnt baseline)" 3
eq "latest: the admin's own, not the guardian's" "$(bk_resolve latest)" 20260101-000025
snap 400 "phase2:kernel"
_bk_prune >/dev/null 2>&1
eq "16th user snapshot: the oldest user one goes" "$(cnt user) $([[ -d $QZOP_BACKUP_ROOT/20260101-000011 ]] && echo kept || echo gone) $(cnt auto) $(cnt baseline)" "15 gone 10 3"

# --- saved evidence-based keys stay saved ---------------------------------------------
printf 'net.core.netdev_budget = 600\nnet.core.netdev_budget_usecs=8000\n# net.core.x = 1\n' >"$S"
eq "saved value" "$(_kz_saved net.core.netdev_budget)" 600
eq "commented out is not saved" "$(_kz_saved net.core.x)" ""
eq "judge: nothing" "$(kz_squeeze_judge 0 3 "b 100000 90000 10 0" /none | cut -f1)" ok
eq "judge: window" "$(kz_squeeze_judge 5 3 "b 100000 90000 10 0" /none | cut -f1)" raise
eq "judge: one or a few squeezes in a short window are a blip" "$(for n in 1 2 4; do kz_squeeze_judge "$n" 3 "b 100000 90000 10 0" /none | cut -f1; done | tr '\n' ' ')" "ok ok ok "
eq "judge: the same count over a long window is still no rate" "$(kz_squeeze_judge 5 60 "b 100000 90000 10 0" /none | cut -f1)" ok
eq "judge: since boot" "$(kz_squeeze_judge 0 3 "b 100000 90000 9000 0" /none | cut -f1)" raise
eq "judge: since boot, but it only just booted" "$(kz_squeeze_judge 0 3 "b 100000 300 100 0" /none | cut -f1)" ok
printf 'b 90000 80000 100 0\nb 90180 80180 400 0\nb 90360 80360 401 0\n' >"$T/sq"
eq "judge: a busy stretch between two ticks" "$(kz_squeeze_judge 0 3 "b 100000 90000 402 0" "$T/sq" | cut -f1)" raise
eq "judge: samples of another boot do not count" "$(kz_squeeze_judge 0 3 "c 100000 90000 402 0" "$T/sq" | cut -f1)" ok
yes_ "headroom" kz_cpu_headroom 40 2
no_ "no headroom: busy" kz_cpu_headroom 5 2
no_ "no headroom: steal" kz_cpu_headroom 40 30

quiet() { # IDLE SQUEEZES -> planned budget/usecs + notes
	(
		_kz_reset
		KZ_TIER=2 KZ_WINDOW=3 KZ_CPUS=2
		put net/core/netdev_max_backlog 1000
		put net/core/netdev_budget 300
		put net/core/netdev_budget_usecs 2000
		m_set kernel/softnet_drop_window 0
		m_set kernel/softnet_squeeze_window "$2"
		m_set cpu/idle_pct "$1"
		m_set cpu/steal_pct 0
		_kz_softnet_now() { echo "b 100000 90000 10 0"; }
		QZOP_KZ_PSI=/dev/null # not this machine's
		_kz_plan_queues
		echo "${KZ_T[net.core.netdev_budget]:-}/${KZ_T[net.core.netdev_budget_usecs]:-} ${KZ_NOTES[*]:-}"
	)
}
eq "quiet re-run keeps the saved netdev_budget" "$(quiet 90 0)" "600/8000 "
eq "even without CPU headroom" "$(quiet 3 0)" "600/8000 "
: >"$S"
eq "nothing saved, quiet: nothing planned" "$(quiet 90 0)" "/ "
eq "nothing saved, squeezes, headroom: raised" "$(quiet 90 9)" "600/8000 "
yes_ "nothing saved, squeezes, no headroom: explained" grep -q '^/ netdev_budget left alone' <<<"$(quiet 3 9)"

printf 'net.ipv4.ip_local_port_range = 10240 65535\n' >"$S"
put net/ipv4/ip_local_port_range $'32768\t60999'
ports() {
	(
		_kz_reset
		KZ_PORTS_FORCE=0
		m_set role/detected kharej-exit
		m_set sockets/tcp_estab 5
		m_set sockets/tcp_timewait 5
		_kz_listen_ports() { printf '20000-20000\n'; }
		_kz_plan_ports
		echo "${KZ_T[net.ipv4.ip_local_port_range]:-} ${KZ_T[net.ipv4.ip_local_reserved_ports]:-}"
	)
}
yes_ "quiet re-run keeps the saved port range and its reservations" grep -qE '^10240 65535 .*20000' <<<"$(ports)"
: >"$S"
eq "nothing saved, quiet: port range left alone" "$(ports)" " "

# --- /etc/hosts -----------------------------------------------------------------------
QZOP_DZ_ROOT=$T/h
mkdir -p "$T/h/etc"
H=$T/h/etc/hosts
hosts() { # HOSTNAME: plan + apply; resolves when the file has it
	DZ_HOSTS="" DZ_HOSTS_NOTE="" DZ_SKIP_ALL="" DZ_NOTES=()
	hname=$1
	_dz_hostname() { echo "$hname"; }
	_dz_host_resolves() { grep -v '^#' "$H" | grep -qwF -- "$1"; }
	_dz_plan_hosts
	_dz_apply_hosts >/dev/null 2>&1
}
printf '127.0.0.1 localhost\n10.0.0.9 db # admin' >"$H" # no newline at the end
hosts vps1.example.com
eq "hosts: one line appended, nothing else changed" "$(cat "$H")" \
	$'127.0.0.1 localhost\n10.0.0.9 db # admin\n127.0.1.1 vps1.example.com vps1 # added by qzop'
sum=$(sha256sum "$H")
hosts vps1.example.com
eq "hosts: idempotent" "$(sha256sum "$H")" "$sum"
printf '127.0.1.1 vps1\n' >"$H"
hosts vps1
eq "hosts: resolvable: untouched" "$(cat "$H")" "127.0.1.1 vps1"
printf '127.0.0.1 localhost\n' >"$H"
hosts 'bad;name'
eq "hosts: an odd hostname is never written" "$(cat "$H")" "127.0.0.1 localhost"
mkdir -p "$T/h/etc/cloud/cloud.cfg.d"
printf 'manage_etc_hosts: true\n' >"$T/h/etc/cloud/cloud.cfg"
hosts vps1
eq "hosts: cloud-init manages it: not edited" "$(cat "$H")" "127.0.0.1 localhost"
yes_ "hosts: cloud-init manages it: reported" grep -q 'cloud-init manages /etc/hosts (/etc/cloud/cloud.cfg)' <<<"$DZ_HOSTS_NOTE"
printf 'manage_etc_hosts: false\n' >"$T/h/etc/cloud/cloud.cfg.d/99.cfg"
hosts vps1
yes_ "hosts: a later cloud.cfg.d file turned it off: appended" grep -qx '127.0.1.1 vps1 # added by qzop' "$H"
rm -f -- "$T/h/etc/cloud/cloud.cfg.d/99.cfg" "$T/h/etc/cloud/cloud.cfg"
printf "# Your system has configured 'manage_etc_hosts' as True.\n127.0.0.1 localhost\n" >"$H"
hosts vps1
no_ "hosts: cloud-init's header alone is enough" grep -q qzop "$H"
printf '127.0.0.1 localhost\n' >"$H"
_dz_plan_hosts
_dz_host_resolves() { return 1; }
DZ_HOSTS=vps1
_dz_apply_hosts >/dev/null 2>&1
eq "hosts: it did not help: taken back" "$(cat "$H")" "127.0.0.1 localhost"

# --- opt-in units ------------------------------------------------------------------------
eq "fast boot: off by default" "$DZ_FAST" ""
eq "sysctl lock: off by default" "$BT_LOCK" ""
BT_ONLY=a.service
yes_ "lock: exactly the three keys" grep -qx 'ReadOnlyPaths=-/proc/sys/net/ipv4/tcp_congestion_control -/proc/sys/net/core/rmem_max -/proc/sys/net/core/wmem_max' <<<"$(_bt_lock_text a.service)"
no_ "lock needs --only" bash -c "'$REPO/qzop' --tune-tunnels --lock-sysctl --dry-run >/dev/null 2>&1"
yes_ "boot unit: ignores the dependency job only" grep -qx 'ExecStart=-/usr/bin/systemctl start --job-mode=ignore-dependencies dnsmasq.service' <<<"$(_dz_boot_text)"

# --- --apply --detach keeps the global flags --------------------------------------------
detached() {
	(
		mkdir -p "$T/bin"
		# shellcheck disable=SC2016
		printf '#!/bin/sh\necho "$@" >"%s/sr"\n' "$T" >"$T/bin/systemd-run"
		chmod +x "$T/bin/systemd-run"
		PATH=$T/bin:$PATH
		require_root() { :; }
		has_systemd() { return 0; }
		have() { [[ "$1" != journalctl ]] && command -v "$1" >/dev/null; }
		_ap_detached --no-mtu >/dev/null 2>&1
		sed 's/.*qzop --apply/--apply/' "$T/sr"
	)
}
eq "detach: role and debug forwarded" "$(QZOP_ROLE=kharej QZOP_DEBUG=1 detached)" "--apply --yes --role kharej --debug --no-mtu"
eq "detach: nothing invented" "$(QZOP_ROLE="" QZOP_DEBUG=0 detached)" "--apply --yes --no-mtu"

printf '\ndrift unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

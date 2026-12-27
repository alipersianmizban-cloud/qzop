#!/usr/bin/env bash
#
# Unit tests for modules/20-kernel.sh: pure calculations, sysctl boot-order
# simulation + conflict neutralisation on a fixture tree, a mocked /proc/sys
# (including a read-only "host-locked" key via a private mount namespace),
# and the generated udev rule text. Touches nothing outside a temp dir.
#
# shellcheck disable=SC2034  # globals below are read by the sourced module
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
no_() { # NAME cmd...
	local n=$1
	shift
	if "$@"; then
		fail=$((fail + 1))
		printf 'FAIL %s (expected false)\n' "$n" >&2
	else ok; fi
}
yes_() { # NAME cmd...
	local n=$1
	shift
	if "$@"; then ok; else
		fail=$((fail + 1))
		printf 'FAIL %s\n' "$n" >&2
	fi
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
# shellcheck source=modules/20-kernel.sh
source "$REPO/modules/20-kernel.sh"
# shellcheck source=modules/21-kernel-net.sh
source "$REPO/modules/21-kernel-net.sh"
qz_init_colors

# --- RAM tiers / BDP buffers ------------------------------------------------
eq "tier 512M" "$(kz_ram_tier 524288)" 1
eq "tier 1G plan (0.95GiB)" "$(kz_ram_tier 1000000)" 1
eq "tier 2G plan (1.9GiB)" "$(kz_ram_tier 1990000)" 2
eq "tier 4G plan" "$(kz_ram_tier 4000000)" 3
eq "tier 16G" "$(kz_ram_tier 16000000)" 4
eq "bdp 200Mbit x 150ms" "$(kz_bdp_bytes 200 150)" 3750000
eq "buf T1 150ms 200Mbit -> 8MiB (cap)" "$(kz_buf_target 1 150 200)" 8388608
eq "buf T2 20ms 500Mbit -> 4MiB floor" "$(kz_buf_target 2 20 500)" 4194304
eq "buf T3 120ms 500Mbit -> 16MiB" "$(kz_buf_target 3 120 500)" 16777216
eq "buf T4 300ms 1000Mbit -> 64MiB cap" "$(kz_buf_target 4 300 1000)" 67108864
eq "cap: blind 128MiB template on 1-2G -> 16MiB" "$(kz_cap_or_keep 134217728 8388608 16777216)" 16777216
eq "keep larger-but-safe value" "$(kz_cap_or_keep 12582912 8388608 16777216)" 12582912
eq "raise small value" "$(kz_cap_or_keep 212992 8388608 16777216)" 8388608
eq "tcp_mem 1GiB T1 (8%)" "$(kz_tcp_mem 1048576 1 4096)" "10485 13980 20971"
eq "tcp_mem 8GiB T4 (15%)" "$(kz_tcp_mem 8388608 4 4096)" "157286 209714 314572"
eq "vec max" "$(kz_vec_max "10 50 30" "20 40 30")" "20 50 30"
eq "max non-numeric" "$(kz_max abc 5)" 5

# --- conntrack ---------------------------------------------------------------
eq "ct 1GiB idle" "$(kz_conntrack_target 1048576 0 0)" 140288
eq "ct 1GiB 100k live" "$(kz_conntrack_target 1048576 100000 0)" 200704
eq "ct 1GiB 500k live (RAM bound)" "$(kz_conntrack_target 1048576 500000 0)" 280576
eq "ct 256MiB floor" "$(kz_conntrack_target 262144 0 0)" 65536
eq "ct 64GiB ceiling" "$(kz_conntrack_target 67108864 0 0)" 2097152
eq "ct never lowers" "$(kz_conntrack_target 1048576 0 3000000)" 3000000

# --- RPS ---------------------------------------------------------------------
eq "mask 1" "$(kz_cpu_mask 1)" 1
eq "mask 4" "$(kz_cpu_mask 4)" f
eq "mask 6" "$(kz_cpu_mask 6)" 3f
eq "mask 32" "$(kz_cpu_mask 32)" ffffffff
eq "mask 33" "$(kz_cpu_mask 33)" "1,ffffffff"
eq "mask 64" "$(kz_cpu_mask 64)" "ffffffff,ffffffff"
eq "norm padded" "$(kz_mask_norm 00000000,0000000F)" f
eq "norm zero" "$(kz_mask_norm 00000000)" 0
eq "rps 1 vCPU" "$(kz_rps_decision 1 1 99 50000 90 1 | cut -d'|' -f1)" off
eq "rps multiqueue NIC" "$(kz_rps_decision 4 4 99 50000 90 0 | cut -d'|' -f1)" off
eq "rps softirq hotspot" "$(kz_rps_decision 4 1 92.5 8000 3 0 | cut -d'|' -f1)" on
eq "rps few softirqs" "$(kz_rps_decision 4 1 92.5 100 3 0 | cut -d'|' -f1)" off
eq "rps ksoftirqd" "$(kz_rps_decision 2 1 40 100 55 0 | cut -d'|' -f1)" on
eq "rps --no-rps" "$(kz_rps_decision 8 1 99 90000 90 -1 | cut -d'|' -f1)" off
eq "rps --force-rps" "$(kz_rps_decision 2 1 0 0 0 1 | cut -d'|' -f1)" on

# --- txqueuelen ----------------------------------------------------------------
eq "txq tun 500 -> 2000" "$(kz_txq_target 500 2000 0 LIVE)" 2000
eq "txq never lowers" "$(kz_txq_target 5000 2000 0 LIVE)" 5000
eq "txq drops -> 2x" "$(kz_txq_target 500 2000 7 LIVE)" 4000
eq "txq STALLED untouched" "$(kz_txq_target 500 2000 7 STALLED)" ""
eq "txq noqueue untouched" "$(kz_txq_target 0 2000 0 "")" ""

# --- qdisc parsing (tc output formats seen on real hosts) ----------------------
eq "qdisc single queue" "$(printf 'qdisc pfifo_fast 0: root refcnt 2 bands 3\n' | bk_parse_root_qdisc)" pfifo_fast
eq "qdisc default mq (children 'parent :1')" "$(printf 'qdisc mq 0: root\nqdisc fq_codel 0: parent :2 limit 10240p\nqdisc fq_codel 0: parent :1 limit 10240p\n' | bk_parse_root_qdisc)" mq:fq_codel
eq "qdisc qzop mq 1: (children 'parent 1:1')" "$(printf 'qdisc mq 1: dev eth0 root\nqdisc fq 8001: dev eth0 parent 1:1 limit 10000p\n' | bk_parse_root_qdisc)" mq:fq
eq "qdisc admin htb" "$(printf 'qdisc htb 1: root refcnt 2 r2q 10\nqdisc fq_codel 8001: parent 1:10\n' | bk_parse_root_qdisc)" htb
eq "qdisc ingress ignored" "$(printf 'qdisc fq 8002: root refcnt 2\nqdisc ingress ffff: parent ffff:fff1\n' | bk_parse_root_qdisc)" fq
eq "qdisc none" "$(printf '' | bk_parse_root_qdisc)" -

# --- sysctl parser -------------------------------------------------------------
cat >"$T/p.conf" <<'EOF'
# comment
; also comment
net.core.somaxconn=1024
  -net.netfilter.nf_conntrack_max = 262144
net/ipv4/tcp_rmem = 4096	87380   6291456
kernel.pid_max
EOF
eq "parse" "$(_kz_parse_sysctl "$T/p.conf" | cut -f2-)" "$(printf '3\tnet.core.somaxconn\t1024\n4\tnet.netfilter.nf_conntrack_max\t262144\n5\tnet.ipv4.tcp_rmem\t4096 87380 6291456')"

# --- boot-order simulation + conflicts ---------------------------------------
R=$T/root
mkdir -p "$R/etc/sysctl.d" "$R/usr/lib/sysctl.d" "$R/run/sysctl.d"
printf 'net.core.somaxconn = 1024\n' >"$R/etc/sysctl.d/10-a.conf"
printf 'net.core.somaxconn = 7\n' >"$R/usr/lib/sysctl.d/10-a.conf" # shadowed by /etc/sysctl.d/10-a.conf
printf 'net.core.rmem_max = 1\n' >"$R/usr/lib/sysctl.d/99-zz-vendor.conf"
printf '# admin\nnet.core.somaxconn = 4096\nnet/ipv4/tcp_fin_timeout=30\nvm.swappiness = 10\n' >"$R/etc/sysctl.conf"
chmod 0640 "$R/etc/sysctl.conf"
ln -s ../sysctl.conf "$R/etc/sysctl.d/99-sysctl.conf" # Debian/Ubuntu layout
printf 'net.core.somaxconn = 65535\nnet.ipv4.tcp_fin_timeout = 15\nnet.core.rmem_max = 16777216\n-net.netfilter.nf_conntrack_max = 262144\nvm.swappiness = 10\n' >"$T/ours.conf"
export QZOP_KZ_ROOT=$R
order=$(kz_sysctl_files "$T/ours.conf" | sed "s|$R||; s|$T|T|")
eq "boot order" "$order" "$(printf '/etc/sysctl.d/10-a.conf\nT/ours.conf\n/etc/sysctl.d/99-sysctl.conf\n/usr/lib/sysctl.d/99-zz-vendor.conf\n/etc/sysctl.conf')"
mapfile -t C < <(kz_find_conflicts "$T/ours.conf")
eq "conflict count (deduped through the symlink)" "${#C[@]}" 3
eq "conflict 1" "$(cut -f1-4 <<<"${C[0]}" | sed "s|$R||")" "$(printf '/etc/sysctl.conf\t2\tnet.core.somaxconn\t4096')"
eq "conflict 2 (slash notation)" "$(cut -f1-4 <<<"${C[1]}" | sed "s|$R||")" "$(printf '/etc/sysctl.conf\t3\tnet.ipv4.tcp_fin_timeout\t30')"
eq "conflict 3 (vendor)" "$(cut -f3,4 <<<"${C[2]}")" "$(printf 'net.core.rmem_max\t1')"
yes_ "admin file is editable" kz_conflict_editable "$R/etc/sysctl.conf"
yes_ "vendor file is not editable" bash -c "! [[ '$R/usr/lib/sysctl.d/99-zz-vendor.conf' == '$R'/etc/* ]]"
kz_disable_lines "$R/etc/sysctl.conf" "2 3"
eq "neutralised lines" "$(grep -c '^# qzop-disabled' "$R/etc/sysctl.conf")" 2
eq "unrelated line kept" "$(grep -c '^vm.swappiness = 10$' "$R/etc/sysctl.conf")" 1
eq "file mode preserved" "$(stat -c %a "$R/etc/sysctl.conf")" 640
cp "$T/ours.conf" "$R/etc/sysctl.d/99-qzop-net.conf"
mapfile -t C < <(kz_find_conflicts "$R/etc/sysctl.d/99-qzop-net.conf")
eq "only the vendor conflict remains" "${#C[@]}" 1
kz_boot_simulate ""
eq "boot winner somaxconn" "${KZ_BOOT_VAL[net.core.somaxconn]}" 65535
eq "boot winner rmem_max (vendor file wins)" "${KZ_BOOT_VAL[net.core.rmem_max]}" 1
eq "boot winner source" "${KZ_BOOT_SRC[net.core.rmem_max]#"$R"}" /usr/lib/sysctl.d/99-zz-vendor.conf:1

# --- /etc/sysctl.conf: read at boot only through a link in sysctl.d ---------------
# 24.04 links it as 99-sysctl.conf. 26.04 does not, and systemd-sysctl never
# reads the file itself: a setting that is only there is gone after a reboot.
B=$T/boot
export QZOP_KZ_ROOT=$B QZOP_PROC_SYS=$T/bproc
mkdir -p "$B/etc/sysctl.d" "$B/usr/lib/sysctl.d" "$B/run/sysctl.d"
for k in net/ipv4/ip_forward net/ipv4/tcp_keepalive_time net/core/somaxconn vm/overcommit_memory net/ipv4/conf/eth0/rp_filter kernel/sysrq; do
	mkdir -p "$T/bproc/${k%/*}"
	echo 0 >"$T/bproc/$k"
done
boot_files() { kz_sysctl_files "" | sed "s|$B||" | tr '\n' ' '; }
lost() { # what the WARN says, after the simulation the plan and the verify make
	kz_boot_simulate ""
	kz_sysctl_lost "$B/etc/sysctl.d/99-qzop-net.conf" | kz_lost_text
}
printf 'net.core.somaxconn = 65535\n' >"$B/etc/sysctl.d/99-qzop-net.conf"
printf 'net.ipv4.ip_forward = 1\nnet.core.somaxconn = 128\n' >"$B/etc/sysctl.conf"
conf_sum=$(sha256sum <"$B/etc/sysctl.conf")
ln -s ../sysctl.conf "$B/etc/sysctl.d/99-sysctl.conf"
eq "24.04 (linked): /etc/sysctl.conf is read, last" "$(boot_files)" "/etc/sysctl.d/99-qzop-net.conf /etc/sysctl.d/99-sysctl.conf /etc/sysctl.conf "
kz_boot_simulate ""
eq "24.04: and wins" "${KZ_BOOT_VAL[net.core.somaxconn]}/${KZ_BOOT_VAL[net.ipv4.ip_forward]:-}" 128/1
eq "24.04: no warning" "$(lost)" ""
eq "24.04: its line that undoes ours is a conflict" "$(kz_find_conflicts "$B/etc/sysctl.d/99-qzop-net.conf" | cut -f2,3)" $'2\tnet.core.somaxconn'
ln -sfn /dev/null "$B/etc/sysctl.d/99-sysctl.conf"
eq "24.04, link masked by the admin: not read" "$(boot_files | grep -c '/etc/sysctl.conf' || true)" 0
rm "$B/etc/sysctl.d/99-sysctl.conf"
eq "26.04 (no link): not in the boot order" "$(boot_files)" "/etc/sysctl.d/99-qzop-net.conf "
kz_boot_simulate ""
eq "26.04: the simulation ignores its values" "${KZ_BOOT_VAL[net.core.somaxconn]}/${KZ_BOOT_VAL[net.ipv4.ip_forward]:-unset}" 65535/unset
eq "26.04: a line there is no boot conflict, so it is not edited" "$(kz_find_conflicts "$B/etc/sysctl.d/99-qzop-net.conf")" ""
yes_ "26.04: ip_forward only there: a warning names it" grep -q '^1 setting(s) only in /etc/sysctl.conf.*: net.ipv4.ip_forward = 1$' <<<"$(lost)"
echo 65535 >"$T/bproc/net/core/somaxconn"
KZ_V_FAIL=0 KZ_V_WARN=0
_kz_v_sysctl >"$T/out"
eq "... and the verify counts it as a warning, not as a failure" "$KZ_V_FAIL/$KZ_V_WARN" 0/1
yes_ "... and names it" grep -q 'WARN.*net.ipv4.ip_forward = 1' "$T/out"
printf 'net.ipv4.ip_forward=1\n' >"$B/etc/sysctl.d/60-admin.conf"
eq "26.04: the same setting in sysctl.d as well: no warning" "$(lost)" ""
printf 'net.ipv4.ip_forward=0\n' >"$B/etc/sysctl.d/60-admin.conf"
yes_ "26.04: another value there: the warning says which one wins" grep -q 'ip_forward = 1 (at boot 0 from .*/60-admin.conf)' <<<"$(lost)"
rm "$B/etc/sysctl.d/60-admin.conf"
eq "the file itself is never changed" "$(sha256sum <"$B/etc/sysctl.conf")" "$conf_sum"
printf 'net.ipv4.conf.*.rp_filter = 2\n-net.ipv4.conf.all.rp_filter\n' >"$B/usr/lib/sysctl.d/50-default.conf"
printf 'net.ipv4.conf.eth0.rp_filter = 2\nnet.ipv4.tcp_tw_recycle = 1\nvm/overcommit_memory = 1\n# kernel.sysrq = 1\n' >"$B/etc/sysctl.conf"
eq "26.04: a pattern covers it, a key this kernel lacks and a comment do not count" "$(lost | sed 's/.*: //')" "vm.overcommit_memory = 1"
rm "$B/etc/sysctl.conf"
eq "26.04 without the file: nothing" "$(boot_files)$(lost)" "/usr/lib/sysctl.d/50-default.conf /etc/sysctl.d/99-qzop-net.conf "
export QZOP_KZ_ROOT=$R

# --- netdev_budget: a CPU without time to spare gets no longer softirq turns ------
printf 'some avg10=70.00 avg60=69.00 avg300=67.50 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n' >"$T/psi"
eq "PSI: the 5-minute average of 'some'" "$(QZOP_KZ_PSI=$T/psi kz_psi_cpu)" 67.50
eq "PSI: not in this kernel" "$(QZOP_KZ_PSI=$T/none kz_psi_cpu)" ""
yes_ "headroom: idle, short queue" kz_cpu_headroom 60 0 0.5 10
no_ "no headroom: load 2.0 per CPU, although 15% idle" kz_cpu_headroom 15 0 2.0
no_ "no headroom: tasks wait half of the time" kz_cpu_headroom 40 0 0.9 50
yes_ "headroom: the relay (load 1.0, PSI 24%)" kz_cpu_headroom 57 0 1.0 24
yes_ "not measured: no reason to refuse" kz_cpu_headroom "" "" "" ""
printf 'b 90000 80000 100 3\nb 90180 80180 400 3\nc 1 1 1 0\n' >"$T/sn"
eq "drops: since the oldest sample of this boot" "$(kz_softnet_lost 0 "b 91000 81000 402 10" "$T/sn")" 7
eq "drops: none since then" "$(kz_softnet_lost 0 "b 91000 81000 402 3" "$T/sn")" 0
eq "drops: in the window, no samples yet" "$(kz_softnet_lost 4 "b 91000 81000 402 9" "$T/none")" 4
budget() { # IDLE LOAD/CPU DROPS SQUEEZES [SAVED] -> planned budget/usecs + notes
	(
		# shellcheck disable=SC2030  # for this subshell only
		export QZOP_KZ_ROOT=$T/bud QZOP_PROC_SYS=$T/budproc QZOP_KZ_PSI=/dev/null
		mkdir -p "$T/bud/etc/sysctl.d" "$T/budproc/net/core"
		echo 1000 >"$T/budproc/net/core/netdev_max_backlog"
		echo 300 >"$T/budproc/net/core/netdev_budget"
		echo 2000 >"$T/budproc/net/core/netdev_budget_usecs"
		: >"$T/bud/etc/sysctl.d/99-qzop-net.conf"
		[[ -z "${5:-}" ]] || printf 'net.core.netdev_budget = %s\nnet.core.netdev_budget_usecs = 8000\n' "$5" >"$T/bud/etc/sysctl.d/99-qzop-net.conf"
		_kz_reset
		KZ_TIER=3 KZ_WINDOW=3 KZ_CPUS=2
		m_set kernel/softnet_drop_window "$3"
		m_set kernel/softnet_squeeze_window "$4"
		m_set cpu/idle_pct "$1"
		m_set cpu/steal_pct 0
		m_set cpu/load_ratio5 "$2"
		_kz_softnet_now() { echo "b 100000 90000 10 0"; }
		_kz_plan_queues
		echo "${KZ_T[net.core.netdev_budget]:-}/${KZ_T[net.core.netdev_budget_usecs]:-} ${KZ_NOTES[*]:-}"
	)
}
yes_ "2 vCPU, load 2.9, nothing dropped: left alone, with the reason" grep -q '^/ netdev_budget left alone: .*load per CPU 2.9, and no packet was dropped$' <<<"$(budget 15 2.9 0 9)"
eq "headroom, same squeezes: raised" "$(budget 60 0.5 0 9)" "600/8000 "
eq "load 2.9, but packets really dropped: raised" "$(budget 15 2.9 6 9)" "600/8000 "
eq "load 2.9, saved by an earlier run: kept" "$(budget 15 2.9 0 9 600)" "600/8000 "
eq "... also when it is another value" "$(budget 15 2.9 0 0 900)" "900/8000 "

# --- mocked /proc/sys -----------------------------------------------------------
P=$T/proc
mkdir -p "$P/net/core" "$P/net/ipv4" "$P/fs"
printf '4096\n' >"$P/net/core/somaxconn"
printf '4096\t131072\t6291456\n' >"$P/net/ipv4/tcp_rmem"
printf '65535\n' >"$P/net/core/netdev_max_backlog"
printf '9223372036854775807\n' >"$P/fs/file-max"
# shellcheck disable=SC2031  # the earlier one was in a subshell on purpose
export QZOP_PROC_SYS=$P
_kz_reset
eq "live value, tabs normalised" "$(kz_live net.ipv4.tcp_rmem)" "4096 131072 6291456"
_kz_want net.core.somaxconn 65535 test
_kz_want net.ipv4.tcp_rmem "4096 131072  16777216" test
_kz_want net.core.netdev_max_backlog 65535 test
_kz_want net.ipv4.tcp_mtu_probing 1 test
eq "state change" "${KZ_STATE[net.core.somaxconn]}" change
eq "state change (vector)" "${KZ_STATE[net.ipv4.tcp_rmem]}" change
eq "state ok" "${KZ_STATE[net.core.netdev_max_backlog]}" ok
eq "state absent" "${KZ_STATE[net.ipv4.tcp_mtu_probing]}" absent
eq "fs.file-max huge never lowered" "$(kz_max "$(kz_live fs.file-max)" 2097152)" 9223372036854775807
kz_sysctl_write net.core.somaxconn 65535
eq "mock write" "$(kz_live net.core.somaxconn)" 65535
if [[ $EUID -eq 0 ]] && unshare -m true 2>/dev/null; then
	# a read-only bind mount gives a real EROFS, exactly like LXC's /proc/sys
	# shellcheck disable=SC2016  # expanded by the inner shell
	got=$(unshare -m bash -c '
		mount --bind -o ro "$1/fs" "$1/fs" 2>/dev/null || mount -o remount,bind,ro "$1/fs" || exit 9
		source "$2/lib/common.sh"; source "$2/lib/metrics.sh"; source "$2/lib/profiler.sh"
		source "$2/lib/backup.sh"; source "$2/lib/modules.sh"; source "$2/modules/20-kernel.sh"
		_kz_want fs.file-max 99999999999999999 t; printf "%s " "${KZ_STATE[fs.file-max]}"
		rc=0; kz_sysctl_write fs.file-max 1 || rc=$?; printf "%s" "$rc"' _ "$P" "$REPO")
	eq "host-locked key (EROFS): classified + write rc" "$got" "locked 3"
else
	printf 'SKIP host-locked EROFS test (needs root + unshare)\n'
fi

# --- ip_local_reserved_ports on a busy kharej exit (NET01 regression) --------
# 1,342 xray UDP outbound sockets inside the ephemeral range must not be
# reserved; only static listeners / configured inbounds are.
eq "ports within: compacted live satisfies a list" "$(kz_ports_within "1180,1181,1182" "1180-1182" && echo y || echo n)" y
eq "ports within: pre-existing extra reservations are fine" "$(kz_ports_within "443,8443" "80,443,1000-2000,8443" && echo y || echo n)" y
eq "ports within: a missing port is not" "$(kz_ports_within "443,8444" "443,8443" && echo y || echo n)" n
eq "ports within: empty target" "$(kz_ports_within "" "1-2" && echo y || echo n)" y
yes_ "val meets: reserved ports by set" kz_val_meets net.ipv4.ip_local_reserved_ports "1180-1182,5000" "5000,1180,1181,1182"
yes_ "val meets: other keys by normalised string" kz_val_meets net.ipv4.tcp_rmem "4096	131072 6291456" "4096 131072  6291456"
printf '8080-8082\n' >"$P/net/ipv4/ip_local_reserved_ports"
_kz_reset
_kz_want net.ipv4.ip_local_reserved_ports "8080,8081,8082" test
eq "reserved ports: kernel-compacted live counts as ok (no false change)" "${KZ_STATE[net.ipv4.ip_local_reserved_ports]}" ok

printf '32768\t60999\n' >"$P/net/ipv4/ip_local_port_range"
printf '50000\n' >"$P/net/ipv4/ip_local_reserved_ports"
{
	printf '#!/bin/bash\n'
	printf 'case "$*" in\n'
	printf '*-ltn*) cat <<EOF\n'
	printf 'LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 4096 *:443 *:*\nLISTEN 0 4096 [::]:54321 [::]:*\nLISTEN 0 4096 127.0.0.1:62789 0.0.0.0:*\nLISTEN 0 4096 0.0.0.0:3080 0.0.0.0:*\n'
	printf 'EOF\n;;\n*-lun*) cat <<EOF\n'
	printf 'UNCONN 0 0 127.0.0.53%%lo:53 0.0.0.0:*\nUNCONN 0 0 0.0.0.0:20000 0.0.0.0:*\n'
	awk 'BEGIN { srand(7); for (i = 0; i < 1342; i++) printf "UNCONN 0 0 *:%d *:*\n", 32768 + int(rand() * 28231) }'
	printf 'EOF\n;;\nesac\n'
} >"$T/fake_ss"
chmod +x "$T/fake_ss"
if have python3; then
	python3 - "$T/x-ui.db" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("CREATE TABLE inbounds (id INTEGER PRIMARY KEY, port INTEGER, protocol TEXT)")
c.executemany("INSERT INTO inbounds (port, protocol) VALUES (?, ?)", [(443, "vless"), (45000, "vless"), (46113, "hysteria2")])
c.commit()
PY
fi
kz_ports_case() { # -> "reserved | range | notes"
	(
		QZOP_KZ_SS=$T/fake_ss XUI_DB=$T/x-ui.db XRAY_CONFIG="" QZOP_KZ_ROOT=$T/kzroot
		BH_IDS=(bh1) BH=([bh1/cfg/bind_addr]=0.0.0.0:3080)
		M=()
		m_set role/detected kharej-exit
		m_set sockets/tcp_estab 6000
		m_set sockets/tcp_timewait 900
		_kz_reset
		_kz_plan_ports
		printf '%s | %s | %s\n' "${KZ_T[net.ipv4.ip_local_reserved_ports]:-}" "${KZ_T[net.ipv4.ip_local_port_range]:-}" "${KZ_NOTES[*]:-}"
	)
}
kp=$(kz_ports_case)
res=${kp%% | *}
if have python3; then
	eq "NET01: only static ports reserved (TCP listeners, UDP outside range, x-ui.db inbounds, bind_addr)" "$res" "20000,45000,46113,50000,54321,62789"
else
	eq "NET01: only static ports reserved (no python3: no x-ui.db)" "$res" "20000,50000,54321,62789"
fi
yes_ "NET01: none of the 1,342 xray UDP sockets reserved" test "$(tr ',' '\n' <<<"$res" | wc -l)" -le 6
yes_ "NET01: reservation fits one procfs page" test "${#res}" -lt 3800
yes_ "NET01: pre-existing reservation 50000 kept" grep -q '50000' <<<"$res"
yes_ "NET01: wide range still planned" grep -q '| 10240 65535 |' <<<"$kp"
yes_ "NET01: 3080 (below the range) not reserved needlessly" bash -c "! grep -qw 3080 <<<'$res'"
# kz_ports_minus / migration from a v1.0.0 list full of xray ephemeral ports
eq "ports minus" "$(kz_ports_minus "1000-1005,2000" "1002,2000")" "1000-1001,1003-1005"
eq "ports minus nothing" "$(kz_ports_minus "1000-1002" "")" "1000-1002"
no_ "plan: a list with extra stale ports is not 'ok'" kz_val_same net.ipv4.ip_local_reserved_ports "443,46113,52258" "443"
mkdir -p "$T/kzroot/etc/sysctl.d"
# v1.0.0 wrote 50000 (admin's) + xray ephemeral ports; the kernel has them live
printf 'net.ipv4.ip_local_reserved_ports = 46113,50000,52258,58401\n' >"$T/kzroot$KZ_F_SYSCTL"
printf '46113,50000,52258,58401,59999\n' >"$P/net/ipv4/ip_local_reserved_ports"
kp=$(kz_ports_case)
res=${kp%% | *}
yes_ "v1.0.0 list: stale ephemeral 52258/58401 dropped" bash -c "! grep -qwE '52258|58401' <<<'$res'"
yes_ "v1.0.0 list: a port reserved by someone else since (59999) kept" grep -qw 59999 <<<"$res"
have python3 && yes_ "v1.0.0 list: configured inbound 46113 (x-ui.db) still reserved" grep -qw 46113 <<<"$res"
# v1.0.1 records the admin's original list and honours it on every re-run
printf '# qzop-reserved-before: 50000\nnet.ipv4.ip_local_reserved_ports = 20000,50000\n' >"$T/kzroot$KZ_F_SYSCTL"
printf '20000,50000\n' >"$P/net/ipv4/ip_local_reserved_ports"
kp=$(kz_ports_case)
yes_ "recorded original (50000) kept across re-runs" grep -qw 50000 <<<"${kp%% | *}"
rendered=$(
	KZ_RES_BEFORE=50000
	# shellcheck disable=SC2030  # local to this rendering subshell on purpose
	KZ_KEYS=(net.ipv4.ip_local_reserved_ports) KZ_T=([net.ipv4.ip_local_reserved_ports]="20000,50000")
	KZ_STATE=([net.ipv4.ip_local_reserved_ports]=change) KZ_WHY=([net.ipv4.ip_local_reserved_ports]=t) KZ_PREFIX=([net.ipv4.ip_local_reserved_ports]="")
	_kz_render_sysctl
)
yes_ "sysctl file records the pre-qzop reservations" grep -qx '# qzop-reserved-before: 50000' <<<"$rendered"
rm -rf -- "$T/kzroot"
printf '50000\n' >"$P/net/ipv4/ip_local_reserved_ports"
# a reservation list too long for /proc: range left alone, nothing reserved
{
	printf '#!/bin/bash\ncase "$*" in *-ltn*)\n'
	awk 'BEGIN { for (p = 11000; p < 13000; p += 2) printf "echo \"LISTEN 0 4096 0.0.0.0:%d 0.0.0.0:*\"\n", p }'
	printf ';; esac\n'
} >"$T/fake_ss"
kp=$(kz_ports_case)
eq "too many static ports: no reservation written" "${kp%% | *}" ""
yes_ "too many static ports: range left alone, with the reason" grep -q '|  | ephemeral port range left alone: .*limit 3800' <<<"$kp"

# --- rendered files -------------------------------------------------------------
_kz_reset
KZ_TXQ_BASE=2000
KZ_TXQ=([qzoptest0]=2000) KZ_TXQ_BEFORE=([qzoptest0]=500)
QZOP_KZ_ROOT=$R
txq=$(_kz_render_txq)
yes_ "txq meta line" grep -q '^# qzop-txq: \*=2000 qzoptest0=2000$' <<<"$txq"
yes_ "txq glob rule" grep -qx 'ACTION=="add|move|change", SUBSYSTEM=="net", KERNEL=="tun\*|gre\*|backhaul\*", ATTR{tx_queue_len}="2000"' <<<"$txq"
yes_ "txq exact rule (no MAC -> KERNEL==)" grep -qx 'ACTION=="add|move|change", SUBSYSTEM=="net", KERNEL=="qzoptest0", ATTR{tx_queue_len}="2000"' <<<"$txq"
mkdir -p "$R/etc/udev/rules.d"
printf '%s\n' "$txq" >"$R/etc/udev/rules.d/99-qzop-txq.rules"
# an interface that is gone right now keeps its rule on the next render
printf '# qzop-txq: *=2000 bhgone0=4000\n' >"$R/etc/udev/rules.d/99-qzop-txq.rules"
yes_ "txq keeps rules of absent tunnels" grep -qx 'ACTION=="add|move|change", SUBSYSTEM=="net", KERNEL=="bhgone0", ATTR{tx_queue_len}="4000"' <<<"$(_kz_render_txq)"
KZ_RPS_DEV=lo KZ_RPS_MASK=f KZ_RPS_FLOW=32768 KZ_RPS_WHY=test KZ_CPUS=4
rps=$(_kz_render_rps)
yes_ "rps rule" grep -qx 'ACTION=="add", SUBSYSTEM=="queues", KERNEL=="rx-\*", DEVPATH=="\*/net/lo/queues/rx-\*", ATTR{rps_cpus}="f", ATTR{rps_flow_cnt}="32768"' <<<"$rps"
syntax_re='^ACTION=="add(\|move\|change)?", SUBSYSTEM=="[a-z]+", .*(ATTR\{[a-z_]+\}="[^"]+"|RUN\+="[^"]+")$'
while IFS= read -r l; do
	[[ -z "$l" || "$l" == \#* ]] && continue
	if [[ "$l" =~ $syntax_re ]]; then ok; else
		fail=$((fail + 1))
		printf 'FAIL udev line shape: %s\n' "$l" >&2
	fi
done <<<"$txq"$'\n'"$rps"
if command -v udevadm >/dev/null && udevadm verify --help >/dev/null 2>&1; then
	printf '%s\n' "$txq" >"$T/a.rules"
	printf '%s\n' "$rps" >"$T/b.rules"
	yes_ "udevadm verify" udevadm verify --no-style "$T/a.rules" "$T/b.rules"
else
	printf 'SKIP udevadm verify (udevadm >= 253 not available)\n'
fi

# significant-content comparison: evidence comments do not cause rewrites
mkdir -p "$R/etc/sysctl.d"
printf '# RTT 120 ms\n# qzop-qdisc: eth0\nnet.core.somaxconn = 65535\n' >"$R/etc/sysctl.d/99-qzop-net.conf"
if _kz_file_differs /etc/sysctl.d/99-qzop-net.conf "$(printf '# RTT 180 ms\n# qzop-qdisc: eth0\nnet.core.somaxconn = 65535\n')"; then
	fail=$((fail + 1))
	printf 'FAIL evidence-only change counted as a diff\n' >&2
else
	ok
fi
yes_ "meta change is a diff" _kz_file_differs /etc/sysctl.d/99-qzop-net.conf "$(printf '# qzop-qdisc: eth0 tun0\nnet.core.somaxconn = 65535\n')"
yes_ "value change is a diff" _kz_file_differs /etc/sysctl.d/99-qzop-net.conf "$(printf '# qzop-qdisc: eth0\nnet.core.somaxconn = 4096\n')"

# --- Phase 2 refinements: limits soft/hard, ports, tunnel RTT parsing ---------
eq "ports canon merge" "$(kz_ports_canon "8080,10000-10005" 443 10006 8443 8080)" "443,8080,8443,10000-10006"
eq "ports canon empty" "$(kz_ports_canon "")" ""
eq "ports canon junk ignored" "$(kz_ports_canon "abc 70000-70001 22")" "22"
eq "ports canon reversed range" "$(kz_ports_canon "20-18")" "18-20"
eq "rtt values (minrtt excluded)" "$(printf ' cubic rto:204 rtt:12.5/3 minrtt:0.2\n bbr rtt:40.1/1\n' | kz_rtt_values | tr '\n' ' ')" "12.5 40.1 "
eq "pct stats" "$(printf '%s\n' 5 1 9 3 7 2 8 4 6 10 | kz_pct_stats)" "10 5 9"
eq "pct stats empty" "$(kz_pct_stats </dev/null)" "0 0 0"
eq "ping max iputils" "$(printf '5 packets\nrtt min/avg/max/mdev = 61.2/63.0/70.9/3.1 ms\n' | kz_ping_max)" "70.9"
eq "ping max busybox" "$(printf 'round-trip min/avg/max = 1.1/2.2/3.3 ms\n' | kz_ping_max)" "3.3"
mkdir -p "$R/etc/security/limits.d" "$R/etc/systemd/system.conf.d"
printf '# c\n*   soft  nofile  65535\n@grp soft nofile 999999\nroot - nofile 4096\n' >"$R/etc/security/limits.conf"
printf '* soft nofile 1048576\n' >"$R/etc/security/limits.d/99-qzop-nofile.conf"
eq "pam soft existing (qzop file ignored)" "$(kz_limits_soft_existing)" 65535
eq "soft target keeps admin value" "$(kz_soft_target 65535)" 65535
eq "soft target floor" "$(kz_soft_target "")" 1024
eq "soft target capped" "$(kz_soft_target 99999999)" 1048576
printf '[Manager]\nDefaultLimitNOFILE=4096:524288\n' >"$R/etc/systemd/system.conf"
printf '[Manager]\nDefaultLimitNOFILE=8192\n' >"$R/etc/systemd/system.conf.d/50-admin.conf"
printf '[Manager]\nDefaultLimitNOFILE=1048576:1048576\n' >"$R/etc/systemd/system.conf.d/99-qzop-nofile.conf"
eq "systemd soft existing (last wins, qzop ignored)" "$(kz_systemd_soft_existing)" 8192
KZ_TRTT=60 KZ_RTT=100 KZ_RTT_MEASURED=0
_kz_bdp_rtt
eq "bdp rtt: tunnel beats assumption" "$KZ_BDP_RTT/$KZ_BDP_RTT_SRC" "60/tunnel peer"
KZ_TRTT=60 KZ_RTT=150 KZ_RTT_MEASURED=1
_kz_bdp_rtt
eq "bdp rtt: larger measured user side" "$KZ_BDP_RTT/$KZ_BDP_RTT_SRC" "150/user side"
KZ_TRTT=3 KZ_RTT=100 KZ_RTT_MEASURED=0
_kz_bdp_rtt
eq "bdp rtt: floor" "$KZ_BDP_RTT" 20
KZ_TRTT=0 KZ_RTT=100 KZ_RTT_MEASURED=0
_kz_bdp_rtt
eq "bdp rtt: assumed" "$KZ_BDP_RTT/$KZ_BDP_RTT_SRC" "100/assumed"

# --- v1.0.4: conntrack hash rounded by the kernel (Ubuntu 26.04, 3.7 GiB KVM) ----
# nf_conntrack_max 521216 -> target buckets 130304; the kernel stores 130560
# (whole 4 KiB pages of 8-byte heads): v1.0.3 failed verify and rolled back
eq "hash step, 4 KiB pages" "$(QZOP_PAGESIZE=4096 qz_ct_hash_quantum)" 512
eq "hash step, 64 KiB pages" "$(QZOP_PAGESIZE=65536 qz_ct_hash_quantum)" 8192
eq "hash step, junk page size -> 4 KiB" "$(QZOP_PAGESIZE=x qz_ct_hash_quantum)" 512
eq "round 130304 -> 130560 (what the kernel stores)" "$(QZOP_PAGESIZE=4096 qz_ct_hash_round 130304)" 130560
eq "round: already aligned" "$(QZOP_PAGESIZE=4096 qz_ct_hash_round 130560)" 130560
eq "round: 0" "$(QZOP_PAGESIZE=4096 qz_ct_hash_round 0)" 0
export QZOP_PAGESIZE=4096
yes_ "meets: kernel rounded 130304 up to 130560" qz_sysctl_meets net.netfilter.nf_conntrack_buckets 130560 130304
yes_ "meets: exact" qz_sysctl_meets net.netfilter.nf_conntrack_buckets 130560 130560
yes_ "meets: +4096 still rounding" qz_sysctl_meets net.netfilter.nf_conntrack_buckets 134400 130304
no_ "meets: below target is drift" qz_sysctl_meets net.netfilter.nf_conntrack_buckets 130048 130304
no_ "meets: far above target is someone else's value" qz_sysctl_meets net.netfilter.nf_conntrack_buckets 262144 130304
no_ "meets: other keys stay exact" qz_sysctl_meets net.netfilter.nf_conntrack_max 521472 521216
yes_ "meets: whitespace-normalised" qz_sysctl_meets net.ipv4.tcp_rmem "4096	87380  6291456" "4096 87380 6291456"
yes_ "kz_val_meets: kernel-rounded buckets" kz_val_meets net.netfilter.nf_conntrack_buckets 130560 130304
yes_ "kz_val_same: kernel-rounded buckets is not a change" kz_val_same net.netfilter.nf_conntrack_buckets 130560 130304
eq "ct target 3.7 GiB: 521216" "$(kz_conntrack_target 3909120 0 0)" 521216
mkdir -p "$P/net/netfilter"
printf '65536\n' >"$P/net/netfilter/nf_conntrack_max"
printf '16384\n' >"$P/net/netfilter/nf_conntrack_buckets"
printf '432000\n' >"$P/net/netfilter/nf_conntrack_tcp_timeout_established"
ctp=$(
	M=()
	m_set kernel/conntrack_count 900
	m_set kernel/conntrack_pct 1
	_kz_reset
	KZ_MEM_KB=3909120
	_kz_plan_conntrack
	# shellcheck disable=SC2031  # set by _kz_plan_conntrack in this same subshell
	printf '%s %s' "${KZ_T[net.netfilter.nf_conntrack_max]}" "${KZ_T[net.netfilter.nf_conntrack_buckets]}"
)
eq "plan 3.7 GiB: max 521216, buckets planned already aligned (130560)" "$ctp" "521216 130560"
# verify + guardian drift check (kernel verify) on the live 26.04 numbers
mkdir -p "$T/ctroot/etc/sysctl.d"
printf 'net.netfilter.nf_conntrack_max = 521216\nnet.netfilter.nf_conntrack_buckets = 130304\n' >"$T/ctroot$KZ_F_SYSCTL"
printf '521216\n' >"$P/net/netfilter/nf_conntrack_max"
printf '130560\n' >"$P/net/netfilter/nf_conntrack_buckets"
ctv=$(
	QZOP_KZ_ROOT=$T/ctroot
	KZ_V_FAIL=0
	_kz_v_sysctl
	printf '|%s' "$KZ_V_FAIL"
)
eq "verify: 130560 live vs target 130304 is not a FAIL" "${ctv##*|}" 0
yes_ "verify: the row says the kernel rounded it" grep -q 'kernel rounded target 130304 up' <<<"$ctv"
printf '120000\n' >"$P/net/netfilter/nf_conntrack_buckets"
ctv=$(
	QZOP_KZ_ROOT=$T/ctroot
	KZ_V_FAIL=0
	_kz_v_sysctl
	printf '|%s' "$KZ_V_FAIL"
)
eq "verify: buckets below target still FAIL (real drift)" "${ctv##*|}" 1
eq "verify: the guardian's short form fails the same way" "$(
	QZOP_KZ_ROOT=$T/ctroot KZ_V_FAIL=0 QZ_VERIFY_QUIET=1
	_kz_v_sysctl | grep -c FAIL
)" 1
printf '130560\n' >"$P/net/netfilter/nf_conntrack_buckets"
drift() { # what the re-assert engine would write back
	local QZOP_RA_ROOT=$1
	ra_load
	RA_FIXED=() RA_LEFT=() RA_BAD=() RA_DRY=1
	ra_pass_sysctl
	echo "${RA_FIXED[*]}"
}
eq "re-assert after a tunnel restart: rounding is no drift" "$(QZOP_PROC_SYS=$P drift "$T/ctroot")" ""
printf '65536\n' >"$P/net/netfilter/nf_conntrack_buckets"
eq "re-assert: a reset hash is drift" "$(QZOP_PROC_SYS=$P drift "$T/ctroot")" "net.netfilter.nf_conntrack_buckets(65536->130304)"
rm -rf -- "$T/ctroot" "$P/net/netfilter"
unset QZOP_PAGESIZE

# the order in which sysctl.d applies: by file name, whatever the directory and
# the language; a name in an earlier directory hides the same one in a later
mkdir -p "$T/ord"/{etc,run,usr/lib}/sysctl.d
touch "$T/ord/usr/lib/sysctl.d"/{10-a,50-default,99-Z}.conf "$T/ord/run/sysctl.d"/{50-default,60-b}.conf "$T/ord/etc/sysctl.d"/{99-a,5-x,_u}.conf
eq "sysctl.d: names in byte order, the first directory wins" \
	"$(QZOP_KZ_ROOT=$T/ord QZOP_SYSCTL_DIRS="/etc/sysctl.d /run/sysctl.d /usr/lib/sysctl.d" kz_sysctl_files | cut -c$((${#T} + 5))- | paste -sd' ')" \
	"/usr/lib/sysctl.d/10-a.conf /etc/sysctl.d/5-x.conf /run/sysctl.d/50-default.conf /run/sysctl.d/60-b.conf $(printf '%s\n' 99-Z:/usr/lib 99-a:/etc | LC_ALL=C sort | sed -E 's#(.*):(.*)#\2/sysctl.d/\1.conf#' | paste -sd' ') /etc/sysctl.d/_u.conf"
printf '# a\n# qzop-saved:   net.core.somaxconn=4096 b\n# qzop-saved: second\nx = 1' >"$T/meta"
r_meta "$T/meta" saved
eq "r_meta: the first line of that name, without the blanks before it" "$REPLY" "net.core.somaxconn=4096 b"
r_meta "$T/meta" other
eq "r_meta: none" "$REPLY" ""
r_meta "$T/no-such-file" saved
eq "r_meta: no file" "$REPLY" ""
# kz_tail keeps what `tail -n` keeps
seq 1 9 >"$T/tail"
eq "tail: the last lines, all of a short file, nothing of none" "$(kz_tail 3 "$T/tail" | paste -sd' ')/$(kz_tail 20 "$T/tail" | wc -l)/$(kz_tail 5 "$T/no-such-file")" "7 8 9/9/"

printf '\nkernel unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

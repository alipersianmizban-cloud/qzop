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
# shellcheck source=lib/profiler.sh
source "$REPO/lib/profiler.sh"
# shellcheck source=lib/backup.sh
source "$REPO/lib/backup.sh"
# shellcheck source=lib/modules.sh
source "$REPO/lib/modules.sh"
# shellcheck source=modules/20-kernel.sh
source "$REPO/modules/20-kernel.sh"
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

# --- mocked /proc/sys -----------------------------------------------------------
P=$T/proc
mkdir -p "$P/net/core" "$P/net/ipv4" "$P/fs"
printf '4096\n' >"$P/net/core/somaxconn"
printf '4096\t131072\t6291456\n' >"$P/net/ipv4/tcp_rmem"
printf '65535\n' >"$P/net/core/netdev_max_backlog"
printf '9223372036854775807\n' >"$P/fs/file-max"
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

# --- rendered files -------------------------------------------------------------
_kz_reset
KZ_TXQ_BASE=2000
KZ_TXQ=([qzoptest0]=2000) KZ_TXQ_BEFORE=([qzoptest0]=500)
QZOP_KZ_ROOT=$R
txq=$(_kz_render_txq)
yes_ "txq meta line" grep -q '^# qzop-txq: \*=2000 qzoptest0=2000$' <<<"$txq"
yes_ "txq glob rule" grep -qx 'ACTION=="add", SUBSYSTEM=="net", KERNEL=="tun\*|gre\*|backhaul\*", ATTR{tx_queue_len}="2000"' <<<"$txq"
yes_ "txq exact rule (no MAC -> KERNEL==)" grep -qx 'ACTION=="add", SUBSYSTEM=="net", KERNEL=="qzoptest0", ATTR{tx_queue_len}="2000"' <<<"$txq"
mkdir -p "$R/etc/udev/rules.d"
printf '%s\n' "$txq" >"$R/etc/udev/rules.d/99-qzop-txq.rules"
# an interface that is gone right now keeps its rule on the next render
printf '# qzop-txq: *=2000 bhgone0=4000\n' >"$R/etc/udev/rules.d/99-qzop-txq.rules"
yes_ "txq keeps rules of absent tunnels" grep -qx 'ACTION=="add", SUBSYSTEM=="net", KERNEL=="bhgone0", ATTR{tx_queue_len}="4000"' <<<"$(_kz_render_txq)"
KZ_RPS_DEV=lo KZ_RPS_MASK=f KZ_RPS_FLOW=32768 KZ_RPS_WHY=test KZ_CPUS=4
rps=$(_kz_render_rps)
yes_ "rps rule" grep -qx 'ACTION=="add", SUBSYSTEM=="queues", KERNEL=="rx-\*", DEVPATH=="\*/net/lo/queues/rx-\*", ATTR{rps_cpus}="f", ATTR{rps_flow_cnt}="32768"' <<<"$rps"
syntax_re='^ACTION=="add", SUBSYSTEM=="[a-z]+", .*(ATTR\{[a-z_]+\}="[^"]+"|RUN\+="[^"]+")$'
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

printf '\nkernel unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

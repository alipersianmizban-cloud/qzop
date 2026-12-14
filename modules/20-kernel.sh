#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop :: modules/20-kernel.sh  —  PHASE 2 (upcoming)
# ---------------------------------------------------------------------------
# Evidence-driven kernel / TCP / NIC tuning. Inputs it will consume from the
# Phase 1 audit (no static templates):
#   cpu/effective, cpu/ksoftirqd_max_pct, cpu/netrx_max_share_pct
#       -> RPS/RFS masks, netdev_budget, only when softirq is the bottleneck
#   kernel/rtt_p50_ms, kernel/rtt_p90_ms, mem/total_kb
#       -> tcp_rmem/tcp_wmem max = BDP(target rate, p90 RTT), bounded by RAM
#   kernel/tcp_congestion_control, kernel/bbr_available, default_qdisc
#       -> bbr + fq (modules-load.d entry if bbr is a module)
#   kernel/conntrack_* , sockets/tcp_timewait, fds/*
#       -> nf_conntrack_max/hashsize, tw buckets, LimitNOFILE drop-ins
#   system/virtualization (lxc/openvz) -> skip host-owned knobs gracefully
# Writes ONLY: /etc/sysctl.d/99-qzop-*.conf, /etc/modules-load.d/qzop-*.conf,
#              /etc/systemd/system/<unit>.d/qzop-*.conf
# ---------------------------------------------------------------------------
qz_module_register kernel 2 --tune-kernel upcoming "Kernel / TCP / qdisc / RPS / FD limits"

kernel_backup_roots() {
	printf 'auto\t%s\t-\n' /etc/sysctl.d/99-qzop-kernel.conf /etc/modules-load.d/qzop-bbr.conf
}
kernel_plan() { return 3; }
kernel_apply() { return 3; }
kernel_verify() { return 3; }

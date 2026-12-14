#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop :: modules/50-disk.sh  —  PHASE 5 (upcoming)
# ---------------------------------------------------------------------------
# Disk / swap / log hygiene. Inputs from the audit:
#   disk/root_used_pct, disk/journald_bytes, disk/var_log_top/*
#       -> journald SystemMaxUse sized from disk, logrotate for xray/backhaul
#   mem/total_kb, mem/swap_total_kb, mem/oom_kills, system/virtualization
#       -> swapfile or zram (never on LXC/OpenVZ), swappiness from pressure
# Writes ONLY: /etc/systemd/journald.conf.d/qzop.conf,
#              /etc/logrotate.d/qzop-*, /etc/fstab (swap line, snapshotted)
# ---------------------------------------------------------------------------
qz_module_register disk 5 --tune-disk upcoming "journald cap, logrotate, swap/zram"

disk_backup_roots() {
	printf 'auto\t%s\t-\n' /etc/systemd/journald.conf.d/qzop.conf
}
disk_plan() { return 3; }
disk_apply() { return 3; }
disk_verify() { return 3; }

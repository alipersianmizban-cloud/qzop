#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop :: modules/40-backhaul.sh  —  PHASE 4 (upcoming)
# ---------------------------------------------------------------------------
# Backhaul / Backhaul_Premium MTU & hygiene. Inputs from the audit:
#   nic/pmtu/<peer>, nic/default MTU, backhaul/<id>/transport, /mtu
#       -> mtu = measured PMTU - encapsulation overhead (per transport)
#   backhaul/<id>/verdict (LIVE / IDLE / IDLE-BURNING / CRASH-LOOP)
#       -> restart only tunnels whose config changed, LIVE ones last and
#          one at a time; offer to disable IDLE-BURNING units
# Writes ONLY: the resolved backhaul config files (snapshotted per unit).
# ---------------------------------------------------------------------------
qz_module_register backhaul 4 --tune-backhaul upcoming "Backhaul MTU from measured PMTU + tunnel hygiene"

backhaul_backup_roots() { return 0; }
backhaul_plan() { return 3; }
backhaul_apply() { return 3; }
backhaul_verify() { return 3; }

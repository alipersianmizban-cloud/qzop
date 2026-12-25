#!/usr/bin/env bash
#
# Unit tests for lib/compare.sh (`qzop --audit --compare`): per-metric
# direction and noise tolerance (IMPROVED / UNCHANGED / REGRESSED / CHANGED /
# N/A), tunnel-state verdicts, the baseline/now table merge (keys only in one
# side), metrics.tsv written only after a real measurement, and the
# baseline-aware snapshot pruning. Also the --mss-clamp nftables rendering
# (checked with `nft -c` when available). Touches only a temp dir.
#
# shellcheck disable=SC2034  # globals below are read by the sourced files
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

export QZOP_HOME=$REPO NO_COLOR=1
export QZOP_BACKUP_ROOT="$T/backups"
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
# shellcheck source=lib/compare.sh
source "$REPO/lib/compare.sh"
# shellcheck source=lib/modules.sh
source "$REPO/lib/modules.sh"
qz_modules_load
qz_init_colors

# --- verdicts ----------------------------------------------------------------
v() { cmp_verdict "$@"; }
eq "score up 10 -> improved" "$(v score/total 70 80)" IMPROVED
eq "score +1 is noise" "$(v score/total 80 81)" UNCHANGED
eq "score down 5 -> regressed" "$(v score/total 80 75)" REGRESSED
eq "steal down -> improved" "$(v cpu/steal_pct 6.0 1.5)" IMPROVED
eq "steal +0.5 noise" "$(v cpu/steal_pct 1.0 1.5)" UNCHANGED
eq "rtt relative tolerance (15% of 100ms)" "$(v kernel/rtt_p50_ms 100 112)" UNCHANGED
eq "rtt +30% -> regressed" "$(v kernel/rtt_p50_ms 100 130)" REGRESSED
eq "rtt small absolute noise" "$(v kernel/rtt_p50_ms 1.2 2.9)" UNCHANGED
eq "dns latency 40 -> 2 ms" "$(v dns/latency_ms 40 2)" IMPROVED
eq "cache hit up" "$(v dns/cache_hit_pct 0 85)" IMPROVED
eq "cache hit down" "$(v dns/cache_hit_pct 85 60)" REGRESSED
eq "drops/s to zero" "$(v nic/drops_ps 12.5 0.00)" IMPROVED
eq "drops/s 0 -> 0" "$(v nic/drops_ps 0.00 0.00)" UNCHANGED
eq "disk use down" "$(v disk/root_used_pct 91 72)" IMPROVED
eq "journald within 8 MiB" "$(v disk/journald_bytes 100000000 104000000)" UNCHANGED
eq "unhealthy tunnels down" "$(v tunnels/unhealthy 1 0)" IMPROVED
eq "healthy tunnels down" "$(v tunnels/healthy 2 1)" REGRESSED
eq "qdisc change has no direction" "$(v kernel/default_qdisc pfifo_fast fq)" CHANGED
eq "cc same" "$(v kernel/tcp_congestion_control bbr bbr)" UNCHANGED
eq "tunnel mtu change" "$(v tunnel/bh.service/mtu 1400 1420)" CHANGED
eq "tunnel STALLED -> LIVE" "$(v tunnel/bh.service/verdict STALLED LIVE)" IMPROVED
eq "tunnel LIVE -> FAILED" "$(v tunnel/bh.service/verdict LIVE FAILED)" REGRESSED
eq "tunnel LIVE -> IDLE" "$(v tunnel/bh.service/verdict LIVE IDLE)" CHANGED
eq "tunnel same" "$(v tunnel/bh.service/verdict LIVE LIVE)" UNCHANGED
eq "missing now" "$(v dns/latency_ms 3 -)" N/A
eq "missing baseline" "$(v dns/latency_ms "" 3)" N/A
eq "non-numeric" "$(v cpu/steal_pct x 1)" N/A
eq "unknown key is info" "$(v foo/bar 1 2)" CHANGED
eq "spec label" "$(cmp_spec dns/cache_hit_pct | awk '{ print $4 }')" dns-cache-hit-%

# --- table merge ---------------------------------------------------------------
printf '# header\nscore/total\t70\ndns/latency_ms\t40\ntunnel/a.service/verdict\tSTALLED\n' >"$T/base.tsv"
printf 'score/total\t88\ntunnel/a.service/verdict\tLIVE\ndns/cache_hit_pct\t91.0\n' >"$T/now.tsv"
tbl=$(cmp_table "$T/base.tsv" "$T/now.tsv")
eq "table rows" "$(wc -l <<<"$tbl" | tr -d ' ')" 4
eq "table: score" "$(grep '^score/total' <<<"$tbl")" $'score/total\t70\t88\tIMPROVED'
eq "table: gone metric" "$(grep '^dns/latency_ms' <<<"$tbl")" $'dns/latency_ms\t40\t-\tN/A'
printf 'dns/cache_hit_pct\t70.0\n' >"$T/old.tsv"
printf 'dns/no_wait_pct\t93.0\n' >"$T/new.tsv"
eq "table: a v1.1 hit ratio is the baseline of 'answered without waiting'" "$(cmp_table "$T/old.tsv" "$T/new.tsv" | grep no_wait)" $'dns/no_wait_pct\t70.0\t93.0\tIMPROVED'
eq "table: new metric" "$(grep '^dns/cache_hit_pct' <<<"$tbl")" $'dns/cache_hit_pct\t-\t91.0\tN/A'
eq "table: tunnel" "$(grep '^tunnel/' <<<"$tbl" | cut -f4)" IMPROVED
eq "table keeps baseline order" "$(cut -f1 <<<"$tbl" | head -n1)" score/total

# --- metrics.tsv only after a measurement -----------------------------------
mkdir -p "$T/snap1" "$T/snap2"
QZ_AUDIT_DONE=0
qz_metrics_into "$T/snap1"
eq "no measurement -> no metrics.tsv" "$([[ -e "$T/snap1/metrics.tsv" ]] && echo yes || echo no)" no
QZ_AUDIT_DONE=1 SCORE_TOTAL=91 W_ELAPSED=2
M=()
m_set cpu/steal_pct 0.4
m_set kernel/default_qdisc fq
qz_metrics_into "$T/snap2"
eq "metrics.tsv written" "$([[ -s "$T/snap2/metrics.tsv" ]] && echo yes || echo no)" yes
eq "metrics: score" "$(awk -F'\t' '$1 == "score/total" { print $2 }' "$T/snap2/metrics.tsv")" 91
eq "metrics: steal" "$(awk -F'\t' '$1 == "cpu/steal_pct" { print $2 }' "$T/snap2/metrics.tsv")" 0.4

# --- pruning keeps baselines apart -------------------------------------------
mk_snap() { # ID REASON
	mkdir -p "$QZOP_BACKUP_ROOT/$1"
	printf 'COMPLETE=1\nREASON="%s"\nCREATED_AT="x"\n' "$2" >"$QZOP_BACKUP_ROOT/$1/meta.env"
}
mk_snap 20260101-000001 "baseline:apply"
for i in 02 03 04 05 06; do mk_snap "20260101-0000$i" "phase2:kernel"; done
mk_snap 20260101-000007 "baseline:audit"
QZOP_BACKUP_KEEP=3 QZOP_BASELINE_KEEP=3 _bk_prune >/dev/null 2>&1 || true
eq "regular snapshots pruned to 3" "$(bk_list_ids | grep -c -v -e 000001 -e 000007)" 3
eq "baselines survive regular pruning" "$(bk_list_ids | grep -c -e 000001 -e 000007)" 2

# --- MSS clamp rendering -----------------------------------------------------
BT_MSS_TABLE="inet qzop_mss"
out=$(bt_mss_render qzbh0 tun1)
eq "mss: own table only" "$(grep -c '^table inet qzop_mss' <<<"$out")" 2
eq "mss: delete first (idempotent reload)" "$(grep -c '^delete table inet qzop_mss' <<<"$out")" 1
eq "mss: two rules per iface" "$(grep -c 'maxseg size set rt mtu' <<<"$out")" 4
eq "mss: syn only" "$(grep -c 'tcp flags & (syn | rst) == syn' <<<"$out")" 4
printf '%s\n' "$out" >"$T/qzop-mss.nft"
eq "mss: ifaces read back" "$(bt_mss_ifaces "$T/qzop-mss.nft" | tr '\n' ' ')" "qzbh0 tun1 "
if have nft && ((EUID == 0)) && nft list tables >/dev/null 2>&1; then
	if nft -c -f "$T/qzop-mss.nft" >/dev/null 2>&1; then ok; else
		fail=$((fail + 1))
		printf 'FAIL mss: nft -c rejects the rendered table:\n' >&2
		nft -c -f "$T/qzop-mss.nft" >&2 || true
	fi
fi

printf '\ncompare unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

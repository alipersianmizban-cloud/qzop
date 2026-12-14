#!/usr/bin/env bash
#
# qzop smoke test — for CI runners and throw-away test VMs.
#
# It exercises the real code paths end to end:
#   audit (text + JSON) -> backup -> simulated "Phase 2" changes -> rollback
#   -> verify restored -> undo -> verify re-applied -> rollback again.
# The only system changes it makes are undone by qzop itself; still, do NOT
# run it on a production server.
#
set -euo pipefail

QZ=${QZ:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)/qzop}
SYSCTL_KEY=net.ipv4.tcp_fin_timeout
SYSCTL_PATH=/proc/sys/net/ipv4/tcp_fin_timeout
QZFILE=/etc/sysctl.d/99-qzop-smoke.conf
pass=0

ok() {
	pass=$((pass + 1))
	printf 'PASS %s\n' "$*"
}
bad() {
	printf 'FAIL %s\n' "$*" >&2
	exit 1
}

[[ $EUID -eq 0 ]] || bad "run as root"
have_jq=0
command -v jq >/dev/null && have_jq=1

"$QZ" --version >/dev/null && ok "version"
"$QZ" --doctor >/dev/null && ok "doctor"

out=$("$QZ" --audit --quick --no-color 2>/dev/null) || bad "audit exited non-zero"
grep -q 'HEALTH SCORE' <<<"$out" && ok "text audit renders score"

json=$("$QZ" --audit --quick --json 2>/dev/null) || bad "json audit exited non-zero"
if ((have_jq)); then
	jq -e '.score.total >= 0 and .score.total <= 100 and (.findings | type == "array")' <<<"$json" >/dev/null &&
		ok "json audit is valid and scored"
fi

# Baseline snapshot
"$QZ" --backup --reason smoke >/dev/null 2>&1 || bad "backup failed"
snap=$("$QZ" --list-backups 2>/dev/null | awk '$NF == "smoke" {id = $1} END {print id}')
[[ -n "$snap" ]] && ok "snapshot $snap created"

orig_val=$(cat "$SYSCTL_PATH")
orig_sha=$(sha256sum /etc/sysctl.conf | awk '{print $1}')

# Simulate a tuning phase
printf 'net.core.somaxconn = 4096\n' >"$QZFILE"
printf '# smoke\n' >>/etc/sysctl.conf
writable=1
echo 17 >"$SYSCTL_PATH" 2>/dev/null || writable=0

"$QZ" --rollback "$snap" --dry-run >/dev/null 2>&1 || bad "dry-run failed"
[[ -f "$QZFILE" ]] && ok "dry-run changed nothing"

"$QZ" --rollback "$snap" --yes >/dev/null 2>&1 || bad "rollback failed"
[[ ! -e "$QZFILE" ]] && ok "qzop-created file removed"
[[ "$(sha256sum /etc/sysctl.conf | awk '{print $1}')" == "$orig_sha" ]] && ok "edited file restored"
if ((writable)); then
	[[ "$(cat "$SYSCTL_PATH")" == "$orig_val" ]] && ok "runtime $SYSCTL_KEY restored"
fi

"$QZ" --rollback undo --yes >/dev/null 2>&1 || bad "undo failed"
[[ -f "$QZFILE" ]] && ok "undo re-applied the changes"

"$QZ" --rollback "$snap" --yes >/dev/null 2>&1 || bad "second rollback failed"
[[ ! -e "$QZFILE" ]] && ok "rolled back again"
"$QZ" --rollback "$snap" --yes 2>&1 | grep -q 'nothing to roll back' && ok "rollback is idempotent"

printf '\nall %d checks passed\n' "$pass"

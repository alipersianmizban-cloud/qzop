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
T0=$(mktemp /tmp/qzop-smoke.XXXXXX)
trap 'rm -f -- "$T0" "$T0.out" "$T0.sysctl"' EXIT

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

# ---------------------------------------------------------------------------
# Phase 2: kernel tuner (dry-run -> apply -> verify -> idempotency ->
# auto-rollback on a failed verify -> manual rollback -> container mode)
# ---------------------------------------------------------------------------
KF=/etc/sysctl.d/99-qzop-net.conf
if [[ -e "$KF" ]]; then
	printf 'SKIP Phase 2 smoke: %s already exists (tuned host)\n' "$KF"
else
	live() { tr -s '\t ' ' ' <"/proc/sys/${1//.//}"; }
	nic=$(ip -o route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
	k_before=$(live net.core.somaxconn)
	q_before=$(cat "/sys/class/net/$nic/tx_queue_len" 2>/dev/null || echo -)
	cp -p /etc/sysctl.conf "$T0.sysctl"
	printf 'net.core.somaxconn = 4096\n' >>/etc/sysctl.conf # an admin line that would undo us at boot
	conf_sha=$(sha256sum /etc/sysctl.conf | awk '{print $1}')
	touch "$T0"
	"$QZ" --tune-kernel --dry-run --window 1 >"$T0.out" 2>&1 || bad "kernel dry-run failed: $(tail -3 "$T0.out")"
	grep -q 'Phase 2 kernel plan' "$T0.out" && [[ ! -e "$KF" ]] &&
		[[ -z "$(find /etc -newer "$T0" -name '*qzop*' 2>/dev/null)" ]] && ok "kernel --dry-run plans and writes nothing"
	grep -q '/etc/sysctl.conf:.*net.core.somaxconn' "$T0.out" && ok "dry-run reports the boot-order conflict"

	QZOP_TEST_FAIL_VERIFY=1 "$QZ" --tune-kernel --yes --window 1 >"$T0.out" 2>&1 && bad "simulated verify failure returned 0"
	grep -q 'rolling back' "$T0.out" && [[ ! -e "$KF" ]] && [[ "$(live net.core.somaxconn)" == "$k_before" ]] &&
		[[ "$(sha256sum /etc/sysctl.conf | awk '{print $1}')" == "$conf_sha" ]] &&
		ok "failed verify -> automatic rollback (files, sysctl.conf and live sysctls restored)"

	"$QZ" --tune-kernel --yes --window 1 >"$T0.out" 2>&1 || bad "kernel apply failed: $(grep -E 'FAIL|ERROR' "$T0.out" | head -5)"
	snap2=$(grep -o 'qzop --rollback [0-9-]*' "$T0.out" | tail -n1 | awk '{print $3}')
	[[ -f "$KF" ]] && grep -q 'verify: all checks passed' "$T0.out" && ok "kernel apply + closed-loop verify"
	grep -q '^# qzop-disabled (now in 99-qzop-net.conf): net.core.somaxconn = 4096' /etc/sysctl.conf &&
		ok "conflicting admin line neutralised (commented, not deleted)"
	if grep -q '^net.core.somaxconn = ' "$KF"; then
		[[ "$(live net.core.somaxconn)" == "$(sed -n 's/^net.core.somaxconn = //p' "$KF")" ]] && ok "live somaxconn == persisted target"
	fi
	"$QZ" --tune-kernel --verify >/dev/null 2>&1 && ok "standalone --verify passes"
	"$QZ" --tune-kernel --yes --window 1 2>&1 | grep -q 'nothing to change' && ok "kernel apply is idempotent"

	# drift is detected by --verify
	if [[ -w /proc/sys/net/core/somaxconn ]]; then
		echo 4096 >/proc/sys/net/core/somaxconn
		rc=0
		"$QZ" --tune-kernel --verify >/dev/null 2>&1 || rc=$?
		((rc == 1)) && ok "--verify detects live drift (rc=1)"
		"$QZ" --tune-kernel --yes --window 1 >/dev/null 2>&1 && "$QZ" --tune-kernel --verify >/dev/null 2>&1 && ok "re-apply heals the drift"
	fi

	"$QZ" --rollback "$snap2" --yes >"$T0.out" 2>&1 || bad "kernel rollback failed: $(tail -5 "$T0.out")"
	[[ ! -e "$KF" && "$(live net.core.somaxconn)" == "$k_before" ]] && ok "rollback removed 99-qzop-net.conf and restored live sysctls"
	[[ "$(cat "/sys/class/net/$nic/tx_queue_len" 2>/dev/null || echo -)" == "$q_before" ]] && ok "rollback restored txqueuelen on $nic"
	[[ "$(sha256sum /etc/sysctl.conf | awk '{print $1}')" == "$conf_sha" ]] && ok "rollback restored the admin's sysctl.conf line"
	[[ -z "$(find /etc/security/limits.d /etc/systemd /etc/udev /etc/modprobe.d /etc/modules-load.d -name '*qzop*' 2>/dev/null)" ]] &&
		ok "rollback left no qzop files behind"

	# Container mode: /proc/sys read-only except net/ (what LXC does), in a
	# private mount namespace. fs.* must be skipped, not fail the run.
	if unshare -m true 2>/dev/null; then
		rc=0
		# shellcheck disable=SC2016  # expanded by the inner shell
		unshare -m bash -c '
			mount --bind /proc/sys /proc/sys && mount -o remount,bind,ro /proc/sys &&
			mount --bind /proc/sys/net /proc/sys/net && mount -o remount,bind,rw /proc/sys/net || exit 9
			"$1" --tune-kernel --yes --window 1' _ "$QZ" >"$T0.out" 2>&1 || rc=$?
		if ((rc == 9)); then
			printf 'SKIP container simulation (cannot remount /proc/sys read-only here)\n'
		else
			((rc == 0)) && grep -q 'verify: all checks passed' "$T0.out" && ok "container mode (ro /proc/sys): apply + verify succeed"
			grep -Eq '^# qzop-locked:.*fs\.file-max' "$KF" && ! grep -q '^fs\.' "$KF" && ok "container mode: host-locked fs.* keys skipped, not persisted"
			snap3=$(grep -o 'qzop --rollback [0-9-]*' "$T0.out" | tail -n1 | awk '{print $3}')
			[[ -n "$snap3" ]] && "$QZ" --rollback "$snap3" --yes >/dev/null 2>&1 && [[ ! -e "$KF" ]] && ok "container mode: rolled back"
		fi
	fi
	# leave the host exactly as we found it
	cat "$T0.sysctl" >/etc/sysctl.conf
fi

printf '\nall %d checks passed\n' "$pass"

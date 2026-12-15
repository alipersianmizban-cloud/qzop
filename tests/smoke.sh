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
trap 'rm -f -- "$T0" "$T0.out" "$T0.sysctl" "$T0.rc" "$T0.bad"' EXIT

ok() {
	pass=$((pass + 1))
	printf 'PASS %s\n' "$*"
}
bad() {
	printf 'FAIL %s\n' "$*" >&2
	if [[ -s "$T0.out" ]]; then
		printf -- '--- last qzop output ---\n' >&2
		tail -n 40 "$T0.out" >&2
	fi
	if command -v pgrep >/dev/null; then
		printf -- '--- dnsmasq processes ---\n' >&2
		pgrep -a dnsmasq >&2 || true
	fi
	if [[ -d /run/systemd/system ]]; then
		journalctl -u dnsmasq -n 20 --no-pager >&2 2>/dev/null || true
	fi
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

# ---------------------------------------------------------------------------
# Phase 3: DNS cache + x-ui sync (dry-run -> auto-rollback incl. x-ui.db ->
# apply -> verify -> idempotency -> drift heal -> rollback to the exact
# original resolv.conf / resolved stub / dnsmasq state)
# ---------------------------------------------------------------------------
must() { # NAME cmd... : a failed check fails the run
	local n=$1
	shift
	if "$@"; then ok "$n"; else bad "$n"; fi
}
DF=/etc/dnsmasq.d/99-qzop-dns.conf
XDB=/etc/x-ui/x-ui.db
rfp() { # resolv.conf fingerprint: symlink target or content hash
	if [[ -L /etc/resolv.conf ]]; then echo "link:$(readlink /etc/resolv.conf)"; else sha256sum /etc/resolv.conf | awk '{print $1}'; fi
}
dnsmasq_up() { # zombies (containers without a reaping init) do not count
	local p
	for p in $(pgrep -x dnsmasq 2>/dev/null || true); do
		[[ "$(sed 's/^.*) //' "/proc/$p/stat" 2>/dev/null | cut -d' ' -f1)" == [ZX] ]] || {
			echo up
			return 0
		}
	done
	echo down
}
tplsum() { python3 -c 'import sqlite3,sys,hashlib; v=sqlite3.connect(sys.argv[1]).execute("SELECT value FROM settings WHERE key=?", ("xrayTemplateConfig",)).fetchone()[0]; print(hashlib.sha256(v.encode()).hexdigest())' "$XDB"; }
tplhas() { python3 -c 'import sqlite3,sys,json; t=json.loads(sqlite3.connect(sys.argv[1]).execute("SELECT value FROM settings WHERE key=?", ("xrayTemplateConfig",)).fetchone()[0]); d=t["dns"]; sys.exit(0 if d["servers"][0]["address"]=="127.0.0.1" and d["hosts"]["panel.example.com"]=="203.0.113.10" else 1)' "$XDB"; }
resolves() { getent ahostsv4 cloudflare.com >/dev/null 2>&1; }
dry_clean() {
	grep -q "Phase 3 DNS plan" "$T0.out" && grep -q "Upstream benchmark" "$T0.out" && [[ ! -e "$DF" ]] &&
		[[ -z "$(find /etc -newer "$T0" -name '*qzop*' 2>/dev/null)" ]]
}
lo_only() {
	# every :53 listener that is not resolved's stub must be 127.0.0.1
	# (owners may be hidden from ss inside containers)
	local all
	all=$(ss -H -lntup 'sport = :53' 2>/dev/null | grep -v 'systemd-resolve' || true)
	[[ -n "$all" ]] && ! awk '{ print $5 }' <<<"$all" | grep -v '^127\.0\.0\.1:53$' | grep -q .
}
no_dns_files() {
	[[ -z "$(find /etc/dnsmasq.d /etc/systemd/resolved.conf.d /etc/systemd/system/dnsmasq.service.d -name '*qzop*' 2>/dev/null)" ]]
}

if [[ -e "$DF" ]]; then
	printf 'SKIP Phase 3 smoke: %s already exists (tuned host)\n' "$DF"
elif ! command -v python3 >/dev/null; then
	printf 'SKIP Phase 3 smoke: python3 not installed\n'
elif ! resolves; then
	printf 'SKIP Phase 3 smoke: this runner cannot resolve names to begin with\n'
else
	fake_xui=0
	if [[ ! -e "$XDB" ]]; then
		# a minimal 3x-ui database: the auto-rollback must restore it
		fake_xui=1
		mkdir -p /etc/x-ui
		python3 - "$XDB" <<'PY'
import json, sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, value TEXT)")
c.execute("CREATE TABLE inbounds (id INTEGER PRIMARY KEY, port INTEGER, tag TEXT)")
tpl = {"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
       "routing": {"rules": [{"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "blocked"}]},
       "dns": {"hosts": {"panel.example.com": "203.0.113.10"}, "servers": ["localhost"]}}
c.execute("INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?)", (json.dumps(tpl),))
c.commit()
PY
	fi
	r0=$(rfp)
	d0=$(dnsmasq_up)
	t0=$(tplsum)
	stub0=$(ss -H -lnu 'sport = :53' 2>/dev/null | grep -c '127.0.0.53' || true)

	touch "$T0"
	"$QZ" --tune-dns --dry-run --queries 3 >"$T0.out" 2>&1 || bad "dns dry-run failed: $(tail -5 "$T0.out")"
	must "dns --dry-run benchmarks, plans and writes nothing" dry_clean
	must "dry-run left resolv.conf alone" [ "$(rfp)" == "$r0" ]

	rc=0
	QZOP_TEST_FAIL_VERIFY=1 "$QZ" --tune-dns --yes --queries 3 >"$T0.out" 2>&1 || rc=$?
	must "simulated verify failure returns non-zero" [ "$rc" -ne 0 ]
	must "auto-rollback ran" grep -q 'rolling back' "$T0.out"
	must "auto-rollback: no qzop DNS file left" [ ! -e "$DF" ]
	must "auto-rollback: resolv.conf restored exactly" [ "$(rfp)" == "$r0" ]
	must "auto-rollback: x-ui.db template restored" [ "$(tplsum)" == "$t0" ]
	must "auto-rollback: dnsmasq back to '$d0'" [ "$(dnsmasq_up)" == "$d0" ]
	must "auto-rollback: names still resolve" resolves

	"$QZ" --tune-dns --yes --queries 3 >"$T0.out" 2>&1 || bad "dns apply failed: $(grep -E 'FAIL|ERROR' "$T0.out" | head -8)"
	snap4=$(grep -o 'qzop --rollback [0-9-]*' "$T0.out" | tail -n1 | awk '{print $3}')
	must "dns apply + closed-loop verify" grep -q 'DNS verify: cache, upstreams' "$T0.out"
	must "cache hit proven by dnsmasq counters" grep -Eq '2nd query \(cache hit\).*OK' "$T0.out"
	must "effective cache size matches the plan" grep -Eq 'cache size .* (10000|25000) .*OK' "$T0.out"
	must "resolv.conf: 127.0.0.1 first" [ "$(awk '$1 == "nameserver" { print $2; exit }' /etc/resolv.conf)" == 127.0.0.1 ]
	must "dnsmasq bound to loopback only (no open resolver)" lo_only
	must "x-ui.db: 127.0.0.1 first, hosts preserved" tplhas
	must "names resolve through the cache" resolves
	if ((stub0 > 0)); then
		must "systemd-resolved stub handed over" bash -c '! ss -H -lnu "sport = :53" | grep -q 127.0.0.53'
	fi
	"$QZ" --tune-dns --verify >"$T0.out" 2>&1 || bad "standalone dns verify failed: $(grep FAIL "$T0.out" | head -5)"
	ok "standalone --tune-dns --verify"
	"$QZ" --tune-dns --yes --queries 3 >"$T0.out" 2>&1 || bad "dns re-run failed"
	must "dns re-run is idempotent" grep -q 'nothing to change' "$T0.out"

	cp /etc/resolv.conf "$T0.rc"
	printf 'nameserver 192.0.2.1\n' >"$T0.bad"
	cat "$T0.bad" >/etc/resolv.conf
	rc=0
	"$QZ" --tune-dns --verify >"$T0.out" 2>&1 || rc=$?
	must "drift detected (resolv.conf rewritten behind qzop's back)" [ "$rc" -eq 1 ]
	cat "$T0.rc" >/etc/resolv.conf
	"$QZ" --tune-dns --verify >/dev/null 2>&1 && ok "verify clean again after heal"

	"$QZ" --rollback "$snap4" --include-db --yes >"$T0.out" 2>&1 || bad "dns rollback failed: $(tail -8 "$T0.out")"
	must "rollback: resolv.conf is the original" [ "$(rfp)" == "$r0" ]
	must "rollback: x-ui.db is the original" [ "$(tplsum)" == "$t0" ]
	must "rollback: dnsmasq back to '$d0'" [ "$(dnsmasq_up)" == "$d0" ]
	must "rollback: no qzop DNS files left" no_dns_files
	if ((stub0 > 0)); then
		for _ in 1 2 3 4 5; do ss -H -lnu 'sport = :53' | grep -q 127.0.0.53 && break; sleep 1; done
		must "rollback: resolved stub listens again" bash -c 'ss -H -lnu "sport = :53" | grep -q 127.0.0.53'
	fi
	must "rollback: names resolve" resolves
	if ((fake_xui)); then rm -rf /etc/x-ui; fi
	rm -f "$T0.rc" "$T0.bad"
fi

printf '\nall %d checks passed\n' "$pass"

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

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
QZ=${QZ:-$HERE/../qzop}
SYSCTL_KEY=net.ipv4.tcp_fin_timeout
SYSCTL_PATH=/proc/sys/net/ipv4/tcp_fin_timeout
QZFILE=/etc/sysctl.d/99-qzop-smoke.conf
pass=0
T0=$(mktemp /tmp/qzop-smoke.XXXXXX)
# Ubuntu 26.04 ships no /etc/sysctl.conf (procps defaults live in
# /usr/lib/sysctl.d): the phases below that need an admin file get a
# stand-in, removed again at exit
SYSCTL_CONF_MADE=0 SYSCTL_LINK_MADE=0
cleanup() {
	rm -f -- "$T0" "$T0.out" "$T0.sysctl" "$T0.rc" "$T0.bad" "$T0.ping" "$T0.audit" "$T0.status"
	((SYSCTL_LINK_MADE)) && rm -f -- /etc/sysctl.d/99-sysctl.conf
	((SYSCTL_CONF_MADE)) && rm -f -- /etc/sysctl.conf
	[[ "$(type -t bh_teardown)" == function ]] && bh_teardown
	return 0
}
trap cleanup EXIT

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
		journalctl -u 'backhaul-qz*' -n 20 --no-pager >&2 2>/dev/null || true
	fi
	exit 1
}

[[ $EUID -eq 0 ]] || bad "run as root"
have_jq=0
command -v jq >/dev/null && have_jq=1

"$QZ" --version >/dev/null && ok "version"
"$QZ" --doctor >/dev/null && ok "doctor"
# opt-in, and nobody but its own command may switch it on: every other test
# below runs --apply, --converge, the guardian, ... (looked at again at the end)
flood_none() { [[ ! -e /etc/qzop/qzop-shield.nft && ! -e /etc/systemd/system/qzop-shield.service ]] && ! nft list table inet qzop_shield >/dev/null 2>&1; }
"$QZ" --anti-flood --dry-run >"$T0.out" 2>&1 || bad "--anti-flood --dry-run: rc $?"
"$QZ" --anti-flood --verify >>"$T0.out" 2>&1 || bad "--anti-flood --verify without anything set up: rc $?"
"$QZ" --anti-flood --revert >>"$T0.out" 2>&1 || bad "--anti-flood --revert without anything set up: rc $?"
flood_none && ok "--anti-flood: --dry-run, --verify and --revert change nothing"
if [[ ! -d /run/systemd/system ]]; then
	"$QZ" --anti-flood --yes >"$T0.out" 2>&1 || bad "--anti-flood --yes without systemd: rc $?"
	grep -qE 'no systemd here|nft is not installed' "$T0.out" && flood_none && ok "--anti-flood without systemd: refused, nothing changed"
fi

out=$("$QZ" --audit --quick --no-color 2>/dev/null) || bad "audit exited non-zero"
grep -q 'HEALTH SCORE' <<<"$out" && ok "text audit renders score"

"$QZ" --audit --quick --json >"$T0.audit" 2>/dev/null || bad "json audit: rc $?"
"$QZ" --status --json >"$T0.status" 2>/dev/null || bad "json status: rc $?"
for d in audit status; do
	(($(stat -c %s "$T0.$d") < 65536)) && ok "--$d --json is under 64 KiB"
	if ((have_jq)); then
		jq -e --arg d "$d" '.schema == "qzop." + $d and .complete and .health.score >= 0 and .health.score <= 100
			and (.tunnels | type == "array") and (.config.log_caps.reason | length > 0)' "$T0.$d" >/dev/null &&
			ok "--$d --json is valid, complete and scored"
	fi
	if command -v python3 >/dev/null; then
		python3 -I "$HERE/fixtures/check_schema.py" "$HERE/../docs/schema/qzop-$d-1.json" "$T0.$d" &&
			ok "--$d --json matches the published schema"
	fi
done

# Baseline snapshot
"$QZ" --backup --reason smoke >/dev/null 2>&1 || bad "backup failed"
snap=$("$QZ" --list-backups 2>/dev/null | awk '$NF == "smoke" {id = $1} END {print id}')
[[ -n "$snap" ]] && ok "snapshot $snap created"

orig_val=$(cat "$SYSCTL_PATH")
orig_sha=absent
[[ -e /etc/sysctl.conf ]] && orig_sha=$(sha256sum /etc/sysctl.conf | awk '{print $1}')
fsha() { if [[ -e "$1" ]]; then sha256sum "$1" | awk '{print $1}'; else echo absent; fi; }

# Simulate a tuning phase
printf 'net.core.somaxconn = 4096\n' >"$QZFILE"
printf '# smoke\n' >>/etc/sysctl.conf
writable=1
echo 17 >"$SYSCTL_PATH" 2>/dev/null || writable=0

"$QZ" --rollback "$snap" --dry-run >/dev/null 2>&1 || bad "dry-run failed"
[[ -f "$QZFILE" ]] && ok "dry-run changed nothing"

"$QZ" --rollback "$snap" --yes >/dev/null 2>&1 || bad "rollback failed"
[[ ! -e "$QZFILE" ]] && ok "qzop-created file removed"
if [[ "$orig_sha" == absent ]]; then
	# 26.04: the file did not exist at snapshot time, so a rollback removes it
	[[ "$(fsha /etc/sysctl.conf)" == absent ]] && ok "file created after the snapshot removed (no /etc/sysctl.conf, Ubuntu 26.04)"
else
	[[ "$(fsha /etc/sysctl.conf)" == "$orig_sha" ]] && ok "edited file restored"
fi
if ((writable)); then
	[[ "$(cat "$SYSCTL_PATH")" == "$orig_val" ]] && ok "runtime $SYSCTL_KEY restored"
fi

"$QZ" --rollback undo --yes >/dev/null 2>&1 || bad "undo failed"
[[ -f "$QZFILE" ]] && ok "undo re-applied the changes"

"$QZ" --rollback "$snap" --yes >"$T0.out" 2>&1 || bad "second rollback failed"
[[ ! -e "$QZFILE" ]] && ok "rolled back again"
"$QZ" --rollback "$snap" --yes 2>&1 | grep -q 'nothing to roll back' && ok "rollback is idempotent"

if [[ ! -e /etc/sysctl.conf ]]; then
	printf '# qzop smoke stand-in (this image ships no /etc/sysctl.conf)\n' >/etc/sysctl.conf
	SYSCTL_CONF_MADE=1
fi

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
	if [[ ! /etc/sysctl.d/99-sysctl.conf -ef /etc/sysctl.conf ]]; then
		# 26.04: nothing reads the file at boot. A setting that is only there is
		# reported and the file is not edited ...
		printf 'kernel.panic = 12\n' >>/etc/sysctl.conf
		conf_sha=$(sha256sum /etc/sysctl.conf | awk '{print $1}')
		"$QZ" --tune-kernel --dry-run --window 1 >"$T0.out" 2>&1 || bad "kernel dry-run failed: $(tail -3 "$T0.out")"
		grep -q 'WARN.*only in /etc/sysctl.conf.*kernel.panic = 12' "$T0.out" && ! grep -q '/etc/sysctl.conf:' "$T0.out" &&
			ok "unlinked /etc/sysctl.conf: a warning names the lost key, no boot conflict"
		# ... with 24.04's link it is read, and wins
		ln -s ../sysctl.conf /etc/sysctl.d/99-sysctl.conf
		SYSCTL_LINK_MADE=1
	fi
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
	((!SYSCTL_LINK_MADE)) || rm -f -- /etc/sysctl.d/99-sysctl.conf
	SYSCTL_LINK_MADE=0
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
# the template as canonical JSON (key order / indentation ignored)
tplcanon() { python3 -c 'import sqlite3,sys,json; print(json.dumps(json.loads(sqlite3.connect(sys.argv[1]).execute("SELECT value FROM settings WHERE key=?", ("xrayTemplateConfig",)).fetchone()[0]), sort_keys=True))' "$XDB"; }
# write what qzop v1.0.2 put into x-ui.db by default (dns block + freedom UseIPv4)
tpl_v102() { python3 -c 'import sqlite3,sys,json; c=sqlite3.connect(sys.argv[1]); t=json.loads(c.execute("SELECT value FROM settings WHERE key=?", ("xrayTemplateConfig",)).fetchone()[0]); t["dns"]["servers"]=[{"address":"127.0.0.1","port":53},"9.9.9.9"]; t["dns"]["queryStrategy"]="UseIPv4"; t["dns"]["disableCache"]=False; t["outbounds"][0]["settings"]["domainStrategy"]="UseIPv4"; c.execute("UPDATE settings SET value=? WHERE key=?", (json.dumps(t, indent=2), "xrayTemplateConfig")); c.commit()' "$XDB"; }
# tplsame CANON_JSON: the template equals it, freedom "AsIs" == no domainStrategy
tplsame() {
	python3 - "$XDB" "$1" <<'PY'
import json, sqlite3, sys
def norm(t):
    for ob in t.get("outbounds") or []:
        st = ob.get("settings") if isinstance(ob, dict) else None
        if isinstance(st, dict) and st.get("domainStrategy") == "AsIs":
            del st["domainStrategy"]
    return json.dumps(t, sort_keys=True)
cur = json.loads(sqlite3.connect(sys.argv[1]).execute("SELECT value FROM settings WHERE key=?", ("xrayTemplateConfig",)).fetchone()[0])
sys.exit(0 if norm(cur) == norm(json.loads(sys.argv[2])) else 1)
PY
}
tplhas() { python3 -c 'import sqlite3,sys,json; t=json.loads(sqlite3.connect(sys.argv[1]).execute("SELECT value FROM settings WHERE key=?", ("xrayTemplateConfig",)).fetchone()[0]); d=t["dns"]; sys.exit(0 if d["servers"][0]["address"]=="127.0.0.1" and d["hosts"]["panel.example.com"]=="203.0.113.10" else 1)' "$XDB"; }
resolves() { getent ahostsv4 cloudflare.com >/dev/null 2>&1; }
dry_clean() {
	grep -q "Phase 3 DNS plan" "$T0.out" && grep -q "Upstream benchmark" "$T0.out" && [[ ! -e "$DF" ]] &&
		[[ -z "$(find /etc -newer "$T0" -name '*qzop*' 2>/dev/null)" ]]
}
lo_only() {
	# 127.0.0.1:53 must be served, and every other :53 listener must be
	# someone else's on loopback: resolved's stub, or a resolver the host ships
	# (GitHub runners have one on 127.0.0.100). An unnamed listener counts as
	# ours, because ss may hide the owner inside containers.
	ss -H -lntup 'sport = :53' 2>/dev/null | awk '
		$5 == "127.0.0.1:53" { cache = 1; next }
		/"systemd-resolve"/ { next }
		$5 ~ /^127\./ && /users:\(\("/ && !/"dnsmasq"/ { next }
		{ bad = 1 }
		END { exit !(cache && !bad) }'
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
	c0=$(tplcanon)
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
	must "x-ui.db untouched by default (xray resolves through resolv.conf -> dnsmasq)" [ "$(tplsum)" == "$t0" ]
	must "verify: xray resolver judged from config.json, not x-ui.db" grep -Eq 'xray resolver|3x-ui DNS' "$T0.out"
	must "names resolve through the cache" resolves
	if ((stub0 > 0)); then
		must "systemd-resolved stub handed over" bash -c '! ss -H -lnu "sport = :53" | grep -q 127.0.0.53'
	fi
	"$QZ" --tune-dns --verify >"$T0.out" 2>&1 || bad "standalone dns verify failed: $(grep FAIL "$T0.out" | head -5)"
	ok "standalone --tune-dns --verify"
	"$QZ" --tune-dns --yes --queries 3 >"$T0.out" 2>&1 || bad "dns re-run failed"
	must "dns re-run is idempotent" grep -q 'nothing to change' "$T0.out"

	# v1.0.3 migration: a host qzop v1.0.2 tuned (dns block + freedom
	# UseIPv4 in x-ui.db, conf meta "managed") is released, exactly once
	tpl_v102
	sed -i 's/^# qzop-xui: .*/# qzop-xui: managed UseIPv4 9.9.9.9 UseIPv4 AsIs/' "$DF"
	rc=0
	"$QZ" --tune-dns --verify >"$T0.out" 2>&1 || rc=$?
	must "v1.0.2 x-ui.db changes are drift (the guardian heals them)" bash -c "[ $rc -eq 1 ] && grep -q 'still in x-ui.db' '$T0.out'"
	"$QZ" --tune-dns --yes --queries 3 >"$T0.out" 2>&1 || bad "dns release run failed: $(grep -E 'FAIL|ERROR' "$T0.out" | head -8)"
	if ! tplsame "$c0"; then
		printf 'want: %s\nhave: %s\n' "$c0" "$(tplcanon)"
		grep -E '^# qzop-(before|xui):' "$DF" || true
		grep -E 'x-ui|xui|Actions|nothing to change|skip' "$T0.out" | head -20 || true
	fi
	must "release: x-ui.db back to the pre-qzop template" tplsame "$c0"
	must "release: conf records it" grep -qx '# qzop-xui: released' "$DF"
	"$QZ" --tune-dns --yes --queries 3 >"$T0.out" 2>&1 || bad "dns re-run after release failed"
	must "release: re-run is idempotent" grep -q 'nothing to change' "$T0.out"
	# --force-xui-dns opts in (and stays on for re-runs)
	"$QZ" --tune-dns --yes --queries 3 --force-xui-dns >"$T0.out" 2>&1 || bad "dns --force-xui-dns failed: $(grep -E 'FAIL|ERROR' "$T0.out" | head -8)"
	must "--force-xui-dns: x-ui.db 127.0.0.1 first, hosts preserved" tplhas
	"$QZ" --tune-dns --yes --queries 3 >"$T0.out" 2>&1 || bad "dns re-run (forced) failed"
	must "--force-xui-dns is sticky: re-run without it changes nothing" grep -q 'nothing to change' "$T0.out"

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

# ---------------------------------------------------------------------------
# Phase 4a: disk guardian (journald cap, logrotate, apt cache, swapfile)
# ---------------------------------------------------------------------------
LRF=/etc/logrotate.d/qzop
JRF=/etc/systemd/journald.conf.d/99-qzop-journal.conf
SWF=/swapfile.qzop
fsum() { sha256sum /etc/fstab 2>/dev/null | awk '{print $1}'; }
swap_on() { awk -v f="$SWF" '$1 == f { x = 1 } END { exit !x }' /proc/swaps; }
# a swapfile is only exercised where one is possible and harmless
can_swap() {
	local fs free p=/qzop-swapprobe.tmp
	fs=$(findmnt -n -o FSTYPE / 2>/dev/null || true)
	free=$(df -P -B1 / | awk 'NR == 2 { print $4 }')
	[[ "$fs" == ext4 || "$fs" == xfs ]] && ((free > 6 * 1073741824)) && [[ ! -e "$SWF" ]] || return 1
	dd if=/dev/zero of="$p" bs=1M count=16 status=none 2>/dev/null && chmod 600 "$p" && mkswap "$p" >/dev/null 2>&1 &&
		swapon "$p" 2>/dev/null && swapoff "$p" && rm -f "$p" && return 0
	rm -f "$p"
	return 1
}
if [[ -e "$LRF" || -e "$JRF" ]]; then
	printf 'SKIP Phase 4 disk smoke: qzop disk files already present (tuned host)\n'
else
	denv=(QZOP_DK_SWAP_KB=0)
	if can_swap; then
		# pretend to be a 1 GiB VM so the swap path runs for real
		denv+=(QZOP_DK_VIRT=kvm QZOP_DK_MEM_KB=1000000)
		with_swap=1
	else
		with_swap=0
		printf 'INFO swapfile path not exercised here (container or no swapon)\n'
	fi
	f0=$(fsum)
	sw0=$(cat /proc/sys/vm/swappiness)
	touch "$T0"
	env "${denv[@]}" "$QZ" --tune-disk --dry-run >"$T0.out" 2>&1 || bad "disk dry-run failed"
	must "disk --dry-run plans and writes nothing" bash -c "grep -q 'Phase 4 disk plan' '$T0.out' && [ -z \"\$(find /etc -newer '$T0' -name '*qzop*' 2>/dev/null)\" ] && [ ! -e $SWF ]"
	rc=0
	env "${denv[@]}" QZOP_TEST_FAIL_VERIFY=1 "$QZ" --tune-disk --yes >"$T0.out" 2>&1 || rc=$?
	must "disk: simulated verify failure -> non-zero" [ "$rc" -ne 0 ]
	must "disk auto-rollback: no logrotate/journald file left" bash -c "[ ! -e $LRF ] && [ ! -e $JRF ]"
	must "disk auto-rollback: swapfile off and gone" bash -c "! awk '\$1 == \"$SWF\"' /proc/swaps | grep -q . && [ ! -e $SWF ]"
	must "disk auto-rollback: fstab byte-identical" [ "$(fsum)" == "$f0" ]
	must "disk auto-rollback: swappiness back to $sw0" [ "$(cat /proc/sys/vm/swappiness)" == "$sw0" ]
	env "${denv[@]}" "$QZ" --tune-disk --yes >"$T0.out" 2>&1 || bad "disk apply failed: $(grep -E 'FAIL|ERROR' "$T0.out" | head -8)"
	snapd=$(grep -o 'qzop --rollback [0-9-]*' "$T0.out" | tail -n1 | awk '{print $3}')
	must "disk apply + closed-loop verify" grep -q 'disk verify: journald, logrotate and swap in effect' "$T0.out"
	if command -v logrotate >/dev/null; then
		must "logrotate accepts /etc/logrotate.d/qzop" bash -c "logrotate -d $LRF >/dev/null 2>&1"
		must "logrotate: copytruncate for xray-safe rotation" grep -q copytruncate "$LRF"
	fi
	if [[ -d /run/systemd/system ]]; then
		must "journald cap written" grep -Eq '^SystemMaxUse=(50|100)M$' "$JRF"
		must "journald cap loaded (verify row)" grep -Eq 'journald cap .*OK' "$T0.out"
	fi
	if ((with_swap)); then
		must "swapfile active" swap_on
		must "swapfile mode 0600" [ "$(stat -c %a "$SWF")" == 600 ]
		must "fstab line tagged qzop-managed" grep -qx "$SWF none swap sw 0 0 # qzop-managed" /etc/fstab
		must "vm.swappiness = 10" [ "$(cat /proc/sys/vm/swappiness)" == 10 ]
	fi
	env "${denv[@]}" "$QZ" --tune-disk --verify >"$T0.out" 2>&1 || bad "standalone disk verify failed: $(grep FAIL "$T0.out" | head -5)"
	ok "standalone --tune-disk --verify"
	env "${denv[@]}" "$QZ" --tune-disk --yes >"$T0.out" 2>&1 || bad "disk re-run failed"
	must "disk re-run is idempotent" grep -q 'nothing to change' "$T0.out"
	"$QZ" --rollback "$snapd" --yes >"$T0.out" 2>&1 || bad "disk rollback failed: $(tail -8 "$T0.out")"
	must "disk rollback: files removed" bash -c "[ ! -e $LRF ] && [ ! -e $JRF ] && [ ! -e /etc/sysctl.d/99-qzop-disk.conf ]"
	must "disk rollback: swap off, file gone" bash -c "! awk '\$1 == \"$SWF\"' /proc/swaps | grep -q . && [ ! -e $SWF ]"
	must "disk rollback: fstab byte-identical" [ "$(fsum)" == "$f0" ]
	must "disk rollback: swappiness $sw0" [ "$(cat /proc/sys/vm/swappiness)" == "$sw0" ]
fi

# ---------------------------------------------------------------------------
# Phase 4b: tunnel optimizer against fake Backhaul_Premium TUN tunnels
# (a real TUN per unit, a peer in a network namespace behind a veth, live
# ICMP traffic through the tunnel; needs systemd, /dev/net/tun and netns)
# ---------------------------------------------------------------------------
BHD=/etc/qzop-smoke-bh
BHL=/usr/local/lib/qzop-smoke
BHU=/etc/systemd/system
bh_teardown() {
	[[ -d "$BHD" ]] || return 0
	rm -f "$T0.ping"
	systemctl disable --now backhaul-qzlive.service backhaul-qzidle.service >/dev/null 2>&1 || true
	rm -rf "$BHU"/backhaul-qzlive.service* "$BHU"/backhaul-qzidle.service* "$BHD" "$BHL" /etc/qzop/99-qzop-tunnels.tsv
	systemctl daemon-reload || true
	ip link del qzv0 2>/dev/null || true
	ip netns del qzpeer 2>/dev/null || true
	if [[ -n "${fwd0:-}" ]]; then echo "$fwd0" >/proc/sys/net/ipv4/ip_forward || true; fi
	return 0
}
tun_mtu() { cat "/sys/class/net/$1/mtu" 2>/dev/null || echo none; }
wait_mtu() { # IFACE WANT
	local _
	for _ in $(seq 1 20); do
		[[ "$(tun_mtu "$1")" == "$2" ]] && return 0
		sleep 0.5
	done
	return 1
}
tsum() { sha256sum "$BHD/live.toml" | awk '{print $1}'; }
can_tunnel() {
	[[ -d /run/systemd/system && -c /dev/net/tun ]] && command -v python3 >/dev/null || return 1
	ip netns add qzprobe 2>/dev/null && ip netns del qzprobe
}
if ! can_tunnel; then
	printf 'SKIP Phase 4 tunnel smoke: needs systemd, /dev/net/tun and network namespaces\n'
	"$QZ" --tune-tunnels --dry-run >"$T0.out" 2>&1 || bad "tunnels dry-run failed: $(tail -5 "$T0.out")"
	ok "tunnels --dry-run (no fake tunnels here)"
elif systemctl list-unit-files 'backhaul*' --no-legend 2>/dev/null | grep -qv 'backhaul-qz'; then
	printf 'SKIP Phase 4 tunnel smoke: real backhaul units on this host\n'
else
	ip netns add qzpeer
	ip link add qzv0 type veth peer name qzv1
	ip link set qzv1 netns qzpeer
	ip addr add 10.99.0.1/24 dev qzv0
	ip link set qzv0 up
	ip netns exec qzpeer ip addr add 10.99.0.2/24 dev qzv1
	ip netns exec qzpeer ip link set qzv1 up
	mkdir -p "$BHD" "$BHL"
	cp "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/fixtures/fake_backhaul.py" "$BHL/backhaul_premium.py"
	# live: the exact production Backhaul_Premium spoof layout
	# ([transport] + [tun] + [ipx]; the [ipx] interface is the UNDERLAY veth,
	# [tun] remote_addr the INNER peer); idle: the older [client] layout
	cat >"$BHD/live.toml" <<'EOF'
# fake Backhaul_Premium exit (qzop smoke test)
[transport]
type = "tun"
heartbeat_interval = 10
heartbeat_timeout = 25
token = "smoke-s3cr#t"   # must survive the edit

[tun]
encapsulation = "ipx"
auto_tuning = true         # BALANCED profile: rewrites rmem/wmem_max at every start
name = "backhaulye"        # dynamic tunnel interface name
local_addr = "10.77.0.1/30"
remote_addr = "10.77.0.2/30"
health_port = 1234
mtu = 1320  # hand-sized

[ipx]
mode = "client"
profile = "tcp"
listen_ip = "10.99.0.1"
#spoof_dst_ip = "198.51.100.9"
dst_ip = "10.99.0.2"
interface = "qzv0"
EOF
	cat >"$BHD/idle.toml" <<'EOF'
[client]
remote_addr = "10.99.0.2:3081"
transport = "ipx"
token = "idle"
dst_ip = "10.99.0.2"
mtu = 1400
tun_name = "backhauldah"
tun_local = "10.77.1.1/30"
burn = "true"
EOF
	for n in live idle; do
		printf '[Unit]\nDescription=qzop smoke fake tunnel %s\n[Service]\nExecStart=/usr/bin/python3 %s/backhaul_premium.py -c %s/%s.toml\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\n' \
			"$n" "$BHL" "$BHD" "$n" >"$BHU/backhaul-qz$n.service"
	done
	systemctl daemon-reload
	systemctl enable --now backhaul-qzlive.service backhaul-qzidle.service >/dev/null 2>&1
	wait_mtu backhaulye 1320 || bad "fake tunnel did not come up"
	# live traffic through the tunnel, for the whole test
	: >"$T0.ping"
	(while [[ -e "$T0.ping" ]]; do ping -q -c 20 -i 0.05 -s 1000 -W 1 10.77.0.2 >/dev/null 2>&1 || sleep 0.2; done) &
	ping_loop=$!
	sleep 2
	t0=$(tsum)
	# the automatic MSS clamp (v1.0.3) depends on forwarding evidence: pin
	# ip_forward=1 so every runner (docker NAT rules or not) sees the same
	fwd0=$(cat /proc/sys/net/ipv4/ip_forward)
	echo 1 >/proc/sys/net/ipv4/ip_forward
	have_nft=0
	command -v nft >/dev/null && nft list tables >/dev/null 2>&1 && have_nft=1

	touch "$T0"
	"$QZ" --tune-tunnels --dry-run >"$T0.out" 2>&1 || bad "tunnels dry-run failed"
	must "dry-run: PMTU 1500, [tun] mtu 1320 -> 1420 (ipx 40 + default margin 40)" grep -Eq 'backhaul-qzlive.*LIVE.*1500.*raise 1420' "$T0.out"
	must "dry-run: the edit targets the [tun] section" grep -q 'live.toml \[tun\]' "$T0.out"
	must "production layout: [ipx] client/ipx, TUN backhaulye, outer peer 10.99.0.2" grep -Eq 'backhaul-qzlive.*client/ipx.*backhaulye +10\.99\.0\.2' "$T0.out"
	must "production layout: underlay qzv0 and inner 10.77.0.2 never taken" bash -c "! grep -E 'backhaul-qzlive' '$T0.out' | grep -Eq ' qzv0 |10\.77\.0\.2'"
	must "dry-run: idle spinner reported IDLE-BURNING, not disabled" grep -q 'backhaul-qzidle.service is IDLE-BURNING' "$T0.out"
	must "dry-run: TOML untouched" [ "$(tsum)" == "$t0" ]

	rc=0
	QZOP_TEST_FAIL_VERIFY=1 "$QZ" --tune-tunnels --yes >"$T0.out" 2>&1 || rc=$?
	must "tunnels: simulated verify failure -> non-zero" [ "$rc" -ne 0 ]
	must "tunnels auto-rollback: TOML byte-identical" [ "$(tsum)" == "$t0" ]
	must "tunnels auto-rollback: backhaulye back on mtu 1320" wait_mtu backhaulye 1320
	must "tunnels auto-rollback: drop-ins removed" bash -c "[ -z \"\$(find $BHU -path '*backhaul-qz*.service.d/99-qzop.conf')\" ]"
	must "tunnels auto-rollback: unit active" systemctl is-active --quiet backhaul-qzlive.service
	if ((have_nft)); then
		must "tunnels auto-rollback: the automatic MSS clamp is gone too" bash -c "! nft list table inet qzop_mss >/dev/null 2>&1 && [ ! -e /etc/qzop/qzop-mss.nft ]"
	fi

	# Backhaul_Premium auto_tuning vs qzop's kernel file (v1.0.2): a tuned
	# host's rmem/wmem_max must be back right after qzop restarts the tunnel
	qzk_made=0
	if [[ ! -e /etc/sysctl.d/99-qzop-net.conf && -w /proc/sys/net/core/rmem_max ]]; then
		rmem0=$(cat /proc/sys/net/core/rmem_max) wmem0=$(cat /proc/sys/net/core/wmem_max)
		printf '# qzop smoke stand-in for --tune-kernel\nnet.core.rmem_max = 33554432\nnet.core.wmem_max = 33554432\n' >/etc/sysctl.d/99-qzop-net.conf
		qzk_made=1
	fi
	"$QZ" --tune-tunnels --yes --clean-idle-tunnels --no-mss-clamp >"$T0.out" 2>&1 || bad "tunnels apply failed: $(grep -E 'FAIL|ERROR' "$T0.out" | head -8)"
	snapt=$(grep -o 'qzop --rollback [0-9-]*' "$T0.out" | tail -n1 | awk '{print $3}')
	if ((qzk_made)); then
		must "auto_tuning: the fake Backhaul_Premium applied BALANCED on restart" bash -c "journalctl -u backhaul-qzlive.service --no-pager -o cat | grep -q 'Applying kernel tuning profile: BALANCED'"
		# either qzop's own check after the restart saw them, or the unit's
		# start hook (v1.1.0) had already put them back: one of the two says so
		must "auto_tuning: overwritten keys logged, saved values re-applied" bash -c "grep -q 'backhaul-qzlive.service changed kernel settings qzop measured: net.core.rmem_max(268435456->33554432)' '$T0.out' || grep '\"res\":\"tunnel:backhaul-qzlive.service\",\"event\":\"reassert\",\"result\":\"healed\"' /var/log/qzop/guardian.jsonl | grep -q 'net.core.rmem_max(268435456->33554432)'"
		must "auto_tuning: rmem/wmem_max back on qzop's values after the restart" bash -c "[ \"\$(cat /proc/sys/net/core/rmem_max)\" == 33554432 ] && [ \"\$(cat /proc/sys/net/core/wmem_max)\" == 33554432 ]"
	fi
	must "tunnels apply + closed-loop verify" grep -q 'tunnel verify: units, interfaces, mtu and limits in effect' "$T0.out"
	must "restart gate: journal clean, traffic seen" grep -q 'journal clean, traffic flowing' "$T0.out"
	must "TOML: [tun] mtu = 1420, comment kept" grep -qx 'mtu = 1420  # hand-sized' "$BHD/live.toml"
	must "TOML: token and commented keys untouched" bash -c "grep -qx 'token = \"smoke-s3cr#t\"   # must survive the edit' $BHD/live.toml && grep -qx '#spoof_dst_ip = \"198.51.100.9\"' $BHD/live.toml"
	must "TOML: exactly one line changed" [ "$(diff <(sed 's/^mtu = 1420/mtu = 1320/' "$BHD/live.toml") <(cat "$BHD/live.toml") | grep -c '^[<>]')" == 2 ]
	must "backhaulye UP with mtu 1420" wait_mtu backhaulye 1420
	must "LimitNOFILE drop-in loaded" [ "$(systemctl show -p LimitNOFILE --value backhaul-qzlive.service)" == 1048576 ]
	must "IDLE-BURNING tunnel disabled with consent flag" bash -c "! systemctl is-active --quiet backhaul-qzidle.service && ! systemctl is-enabled --quiet backhaul-qzidle.service"
	must "--no-mss-clamp: no MSS table although the host forwards" bash -c "! nft list table inet qzop_mss >/dev/null 2>&1 && [ ! -e /etc/qzop/qzop-mss.nft ]"
	"$QZ" --tune-tunnels --verify >"$T0.out" 2>&1 || bad "standalone tunnels verify failed: $(grep FAIL "$T0.out" | head -5)"
	ok "standalone --tune-tunnels --verify"
	"$QZ" --tune-tunnels --yes --no-mss-clamp >"$T0.out" 2>&1 || bad "tunnels re-run failed"
	must "tunnels re-run is idempotent" grep -q 'nothing to change' "$T0.out"

	# the peer's path shrinks to 1400: with --mtu-margin 0 the mtu must come
	# down to exactly 1400 - 40 (ipx)
	# both ends: a veth accepts a few bytes over its MTU on receive (VLAN
	# slack), so clamping only the peer would measure 1404
	ip netns exec qzpeer ip link set qzv1 mtu 1400
	ip link set qzv0 mtu 1400
	"$QZ" --tune-tunnels --yes --mtu-margin 0 --no-mss-clamp >"$T0.out" 2>&1 || bad "tunnels lower failed: $(grep -E 'FAIL|ERROR' "$T0.out" | head -8)"
	must "PMTU 1400 measured -> mtu lowered to 1360" bash -c "grep -qx 'mtu = 1360  # hand-sized' $BHD/live.toml && [ \"\$(cat /sys/class/net/backhaulye/mtu)\" == 1360 ]"
	must "--no-mss-clamp, PMTU < 1500: TCP MSS clamp suggested, never applied" bash -c "grep -q 'clamp-mss-to-pmtu' '$T0.out' && ! iptables-save -t mangle 2>/dev/null | grep -q TCPMSS && ! nft list table inet qzop_mss >/dev/null 2>&1"
	# automatic MSS clamp (v1.0.3): TUN mtu < 1500 on a forwarding host, no
	# flag needed; own nftables table, verified, removed by rollback
	if ((have_nft)); then
		"$QZ" --tune-tunnels --yes --mtu-margin 0 >"$T0.out" 2>&1 || bad "auto mss clamp apply failed: $(grep -E 'FAIL|ERROR' "$T0.out" | head -8)"
		snapm=$(grep -o 'qzop --rollback [0-9-]*' "$T0.out" | tail -n1 | awk '{print $3}')
		must "auto mss clamp: planned from the forwarding evidence (no flag)" grep -q 'TCP MSS clamp (nftables table inet qzop_mss via qzop-mss.service; net.ipv4.ip_forward=1)' "$T0.out"
		must "auto mss clamp: table inet qzop_mss clamps backhaulye to mtu 1360 - 40" bash -c "nft list table inet qzop_mss | grep -q 'oifname \"backhaulye\" meta nfproto ipv4 .*maxseg size set 1320'"
		must "mss clamp: qzop-mss.service enabled (survives reboot)" systemctl is-enabled --quiet qzop-mss.service
		must "mss clamp: tunnels verify checks the live table" bash -c "'$QZ' --tune-tunnels --verify 2>&1 | grep -q 'MSS clamp backhaulye'"
		"$QZ" --rollback "$snapm" --yes >"$T0.out" 2>&1 || bad "mss rollback failed: $(tail -8 "$T0.out")"
		must "mss rollback: table, unit and file gone" bash -c "! nft list table inet qzop_mss >/dev/null 2>&1 && [ ! -e /etc/qzop/qzop-mss.nft ] && [ ! -e /etc/systemd/system/qzop-mss.service ]"
		must "mss rollback: tunnel untouched (mtu 1360)" wait_mtu backhaulye 1360
		# net01 (v1.0.2): TUN mtu below 1500 behind a 1500 underlay (PMTU
		# 1500, client ports DNAT'd into the tunnel) must be clamped too:
		# MSS = tun mtu - 40, not "nothing to clamp"
		ip netns exec qzpeer ip link set qzv1 mtu 1500
		ip link set qzv0 mtu 1500
		"$QZ" --tune-tunnels --yes --no-mtu --mss-clamp >"$T0.out" 2>&1 || bad "mss clamp (PMTU 1500) failed: $(grep -E 'FAIL|ERROR' "$T0.out" | head -8)"
		snapm=$(grep -o 'qzop --rollback [0-9-]*' "$T0.out" | tail -n1 | awk '{print $3}')
		must "mss clamp, PMTU 1500 + TUN mtu 1360: not skipped" bash -c "! grep -q 'nothing to clamp' '$T0.out'"
		must "mss clamp, PMTU 1500 + TUN mtu 1360: IPv4 MSS 1320, IPv6 1300" bash -c "nft list table inet qzop_mss | grep -q 'oifname \"backhaulye\" meta nfproto ipv4 .*maxseg size set 1320' && nft list table inet qzop_mss | grep -q 'iifname \"backhaulye\" meta nfproto ipv6 .*maxseg size set 1300'"
		must "mss clamp, PMTU 1500: verify reports the explicit MSS" bash -c "'$QZ' --tune-tunnels --verify 2>&1 | grep -q 'MSS clamp backhaulye.*MSS 1320'"
		"$QZ" --rollback "$snapm" --yes >"$T0.out" 2>&1 || bad "mss rollback (PMTU 1500) failed: $(tail -8 "$T0.out")"
		must "mss rollback (PMTU 1500): table gone, mtu 1360 kept" bash -c "! nft list table inet qzop_mss >/dev/null 2>&1 && [ \"\$(cat /sys/class/net/backhaulye/mtu)\" == 1360 ]"
		ip netns exec qzpeer ip link set qzv1 mtu 1400
		ip link set qzv0 mtu 1400
	else
		printf 'SKIP MSS clamp smoke: nft not available\n'
	fi
	sed -i 's/^mtu = 1360/mtu = 1300/' "$BHD/live.toml"
	rc=0
	"$QZ" --tune-tunnels --verify >"$T0.out" 2>&1 || rc=$?
	must "drift detected (mtu edited behind qzop's back)" [ "$rc" -eq 1 ]
	sed -i 's/^mtu = 1300/mtu = 1360/' "$BHD/live.toml"

	"$QZ" --rollback "$snapt" --yes >"$T0.out" 2>&1 || bad "tunnels rollback failed: $(tail -8 "$T0.out")"
	must "rollback: TOML byte-identical to the original" [ "$(tsum)" == "$t0" ]
	must "rollback: backhaulye back on mtu 1320" wait_mtu backhaulye 1320
	must "rollback: idle tunnel enabled and running again" bash -c "systemctl is-active --quiet backhaul-qzidle.service && systemctl is-enabled --quiet backhaul-qzidle.service"
	must "rollback: no drop-ins / state left" bash -c "[ -z \"\$(find $BHU -path '*backhaul-qz*.service.d/99-qzop.conf')\" ] && [ ! -e /etc/qzop/99-qzop-tunnels.tsv ]"
	# the stand-in kernel file is in every snapshot taken since (each one
	# captures /etc/sysctl.d): drop it only after the last tunnel rollback
	if ((qzk_made)); then
		rm -f /etc/sysctl.d/99-qzop-net.conf
		sysctl -q -w "net.core.rmem_max=$rmem0" "net.core.wmem_max=$wmem0" >/dev/null 2>&1 || true
	fi
	rm -f "$T0.ping"
	wait "$ping_loop" 2>/dev/null || true
	bh_teardown
fi

# ---------------------------------------------------------------------------
# Phase 5: unified --apply (baseline -> kernel -> dns -> backhaul -> disk ->
# guardian), --status, --audit --compare, qzop-guardian closed loop
# (kernel drift heal, dnsmasq crash + emergency fail-safe, circuit breaker,
# SSH dead-man switch), then one rollback to the baseline undoes it all
# ---------------------------------------------------------------------------
GL=/var/log/qzop/guardian.jsonl
GS=/var/lib/qzop/guardian
SSK=/proc/sys/net/ipv4/tcp_slow_start_after_idle
gd_last() { awk -F'\t' -v c="$1" '$1 == c { print $2 }' "$GS/last.tsv" 2>/dev/null; }
gd_tick() { "$QZ" --guardian-tick "$@" >>"$T0.out" 2>&1; }
gd_idle() { # the timer's own tick must not hold the lock while we test
	local _
	systemctl stop qzop-guardian.timer >/dev/null 2>&1 || true
	for _ in $(seq 1 120); do
		systemctl is-active --quiet qzop-guardian.service || return 0
		sleep 1
	done
}
can_drift() { [[ -w "$SSK" ]] && grep -q '^net.ipv4.tcp_slow_start_after_idle = 0' /etc/sysctl.d/99-qzop-net.conf 2>/dev/null; }
sd=0
[[ -d /run/systemd/system ]] && sd=1
r0=$(rfp)
rm -rf -- "$GS" "$GL"

touch "$T0"
"$QZ" --apply --dry-run >"$T0.out" 2>&1 || bad "apply --dry-run failed: $(tail -5 "$T0.out")"
must "apply --dry-run: all five modules planned" [ "$(grep -cE '^(kernel|dns|backhaul|disk|guardian) +planned' "$T0.out")" == 5 ]
must "apply --dry-run wrote nothing" bash -c "[ -z \"\$(find /etc -newer $T0 -name '*qzop*' 2>/dev/null)\" ]"

# v1.0.4: a module that rolls itself back ends --apply with rc 1 and a clean
# report, not "unexpected failure ... ((failed == 0))" (Ubuntu 26.04)
rc=0
QZOP_TEST_FAIL_VERIFY=1 "$QZ" --apply --yes --no-baseline --skip dns,backhaul,disk,guardian >"$T0.out" 2>&1 || rc=$?
must "apply, kernel rolled back: exit code 1" [ "$rc" -eq 1 ]
must "apply, kernel rolled back: reported in the summary" grep -Eq '^kernel +rolled' "$T0.out"
must "apply, kernel rolled back: no 'unexpected failure' (ERR trap)" bash -c "! grep -q 'unexpected failure' '$T0.out'"
must "apply, kernel rolled back: no qzop sysctl file left" [ ! -e /etc/sysctl.d/99-qzop-net.conf ]

"$QZ" --apply --yes >"$T0.out" 2>&1 || bad "apply failed: $(grep -E 'FAIL|ERROR|failed|rolledback' "$T0.out" | head -10)"
base=$(sed -n 's/^baseline: //p' "$T0.out")
must "apply: baseline snapshot with live metrics" [ -s "/var/backups/qzop/$base/state/metrics.tsv" ]
must "apply: kernel applied and verified" grep -Eq '^kernel +applied' "$T0.out"
must "apply: no module failed or rolled back" bash -c "! grep -Eq '^(kernel|dns|backhaul|disk|guardian) +(failed|rolledback)' '$T0.out'"
if ((sd)); then
	must "apply: dns applied" grep -Eq '^dns +applied' "$T0.out"
	must "apply: guardian applied" grep -Eq '^guardian +applied' "$T0.out"
	for t in qzop-guardian.timer qzop-logrotate.timer; do
		must "$t enabled and active" bash -c "systemctl is-enabled --quiet $t && systemctl is-active --quiet $t"
	done
	"$QZ" --guardian --verify >"$T0.out" 2>&1 || bad "guardian verify failed: $(grep FAIL "$T0.out" | head -5)"
	ok "guardian --verify: timers + a detection pass end to end"
	gd_idle
	# --detach: the pipeline as a transient systemd unit (disk is already
	# applied above, so this run is a quick no-op transaction)
	"$QZ" --apply --detach --no-baseline --skip kernel,dns,backhaul,guardian >"$T0.out" 2>&1 ||
		bad "apply --detach failed: $(tail -8 "$T0.out")"
	must "apply --detach: ran as unit qzop-apply-* and reported its result" bash -c "grep -q 'qzop-apply-.* finished' '$T0.out' && grep -Eq '^disk +(no change needed|applied)' '$T0.out'"
	gd_idle
fi

"$QZ" --status --once >"$T0.out" 2>&1 || bad "status failed: $(tail -5 "$T0.out")"
must "status: one-screen dashboard" bash -c "grep -Eq 'qzop [0-9]+\.[0-9]+\.[0-9]+ status' '$T0.out' && grep -q '^ Health' '$T0.out' && grep -q '^ Kernel ' '$T0.out' && grep -q '^ Guardian' '$T0.out'"
"$QZ" --audit --compare "$base" >"$T0.out" 2>&1 || bad "compare failed: $(tail -5 "$T0.out")"
must "compare: verdict table vs the apply baseline" bash -c "grep -q SUMMARY '$T0.out' && grep -Eq 'health-score .*(IMPROVED|UNCHANGED|REGRESSED)' '$T0.out'"
must "compare: qdisc/cc changes reported" grep -Eq 'default-qdisc|congestion-control' "$T0.out"
if ((have_jq)); then
	"$QZ" --audit --compare "$base" --json 2>/dev/null | jq -e '.metrics | length > 5' >/dev/null && ok "compare --json"
fi
"$QZ" --audit --baseline >"$T0.out" 2>&1 || bad "audit --baseline failed"
must "audit --baseline records a metrics snapshot" grep -q 'baseline .* recorded' "$T0.out"

: >"$T0.out"
if can_drift; then
	# v1.1.0 fast path: put back without a snapshot or a module run
	n=$(find /var/backups/qzop -mindepth 1 -maxdepth 1 -type d | wc -l)
	echo 1 >"$SSK"
	gd_tick --only kernel
	must "fast path: drift put back, last.tsv says healed" [ "$(cat "$SSK")/$(gd_last kernel)" == 0/healed ]
	must "fast path: no snapshot, no transaction" bash -c "[ \"\$(find /var/backups/qzop -mindepth 1 -maxdepth 1 -type d | wc -l)\" == $n ] && ! grep -q '\"res\":\"kernel\",\"event\":\"act\"' $GL"
	# the full transaction, for what the fast path does not cover
	export QZOP_GUARD_FAST=0
	echo 1 >"$SSK"
	gd_tick --only kernel
	must "guardian: kernel drift healed live (slow_start_after_idle back to 0)" bash -c "[ \"\$(cat $SSK)\" == 0 ] && [ \"\$(awk -F'\t' '\$1 == \"kernel\" {print \$2}' $GS/last.tsv)\" == healed ]"
	must "guardian: drift -> act -> verify ok in the audit trail" bash -c "grep -q '\"res\":\"kernel\",\"event\":\"detect\"' $GL && grep -q '\"res\":\"kernel\",\"event\":\"verify\",\"result\":\"ok\"' $GL"

	# circuit breaker: every remediation fails its verify -> 3 tries -> frozen
	for _ in 1 2 3 4; do
		echo 1 >"$SSK"
		QZOP_TEST_FAIL_VERIFY=1 QZOP_GUARD_BACKOFF=0 QZOP_GUARD_RATE=10 gd_tick --only kernel
	done
	must "breaker: frozen after 3 failed remediations" bash -c "grep -q '\"res\":\"kernel\",\"event\":\"breaker\",\"result\":\"frozen\"' $GL && [ \"\$(grep -c '\"res\":\"kernel\",\"event\":\"act\"' $GL)\" == 4 ]"
	must "breaker: frozen, the 4th drift is left as found" [ "$(cat "$SSK")" == 1 ]
	must "breaker: --status shows the frozen resource" bash -c "'$QZ' --status --once 2>&1 | grep -Eq '^ +kernel +frozen until'"
	"$QZ" --guardian-unfreeze kernel >/dev/null 2>&1 || bad "unfreeze failed"
	gd_tick --only kernel
	must "unfreeze: next tick heals" [ "$(cat "$SSK")" == 0 ]

	# SSH dead-man: sshd "vanishes" right after the change (scripted ss)
	cat >"$T0.ss" <<SS
#!/usr/bin/env bash
n=\$(cat "$T0.ssn" 2>/dev/null || echo 0)
echo \$((n + 1)) >"$T0.ssn"
((n == 0)) && echo 'LISTEN 0 128 0.0.0.0:2005 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
exit 0
SS
	chmod +x "$T0.ss"
	rm -f "$T0.ssn"
	echo 1 >"$SSK"
	QZOP_GD_SS=$T0.ss QZOP_GUARD_RATE=10 gd_tick --only kernel
	# (v1.0.5: "back" is the value 99-qzop-net.conf persists, not the drift the
	# snapshot happened to be taken in)
	must "dead-man: change rolled back, all actions frozen" bash -c "grep '\"event\":\"deadman\"' $GL | grep -q 'change rolled back' && [ \"\$(cat $SSK)\" == 0 ] && [ \"\$(awk -F'\t' '\$1 == \"tick\" {print \$2}' $GS/last.tsv)\" == deadman ]"
	must "dead-man: watched the custom SSH port 2005" grep -q 'SSH ports: 2005' "$GS/last.tsv"
	echo 1 >"$SSK"
	QZOP_GUARD_RATE=10 gd_tick --only kernel
	must "dead-man: frozen tick does not act" [ "$(cat "$SSK")" == 1 ]
	"$QZ" --guardian-unfreeze all >/dev/null 2>&1
	QZOP_GUARD_RATE=10 gd_tick --only kernel
	must "dead-man: unfreeze all -> heals again" [ "$(cat "$SSK")" == 0 ]
	rm -f "$T0.ss" "$T0.ssn"
	unset QZOP_GUARD_FAST
else
	printf 'SKIP guardian kernel-drift checks: %s not writable or not managed here\n' "$SSK"
fi

if ((sd)) && systemctl is-active --quiet dnsmasq; then
	systemctl stop dnsmasq
	gd_tick --only dns
	must "guardian: crashed dnsmasq restarted and answering" bash -c "systemctl is-active --quiet dnsmasq && getent ahostsv4 cloudflare.com >/dev/null"
	# dnsmasq cannot start at all: emergency fail-safe, then recovery
	systemctl stop dnsmasq
	systemctl mask --runtime dnsmasq >/dev/null 2>&1
	QZOP_GUARD_BACKOFF=0 QZOP_GUARD_RATE=10 gd_tick --only dns
	ns=$(awk '$1 == "nameserver" { print $2; exit }' /etc/resolv.conf)
	must "emergency: resolv.conf moved to a healthy upstream ($ns), names resolve" bash -c "[ '$ns' != 127.0.0.1 ] && getent ahostsv4 cloudflare.com >/dev/null"
	must "emergency: recorded in the audit trail" grep -q '"res":"dns.svc","event":"emergency"' "$GL"
	systemctl unmask --runtime dnsmasq >/dev/null 2>&1
	QZOP_GUARD_BACKOFF=0 QZOP_GUARD_RATE=10 gd_tick --only dns
	must "recovery: dnsmasq back, resolv.conf -> 127.0.0.1" bash -c "systemctl is-active --quiet dnsmasq && [ \"\$(awk '\$1 == \"nameserver\" { print \$2; exit }' /etc/resolv.conf)\" == 127.0.0.1 ] && getent ahostsv4 cloudflare.com >/dev/null"
else
	printf 'SKIP guardian DNS checks: needs systemd and an active dnsmasq\n'
fi
if command -v python3 >/dev/null && [[ -s "$GL" ]]; then
	must "guardian.jsonl: every line is JSON" python3 -c 'import json,sys; [json.loads(l) for l in open(sys.argv[1])]' "$GL"
fi

"$QZ" --rollback baseline --dry-run >"$T0.out" 2>&1 || bad "rollback baseline --dry-run failed: $(tail -8 "$T0.out")"
must "rollback 'baseline' alias names the --apply baseline $base" grep -q -- "$base" "$T0.out"
"$QZ" --rollback "$base" --yes >"$T0.out" 2>&1 || bad "rollback to the apply baseline failed: $(tail -8 "$T0.out")"
must "rollback to baseline: kernel/dns/disk files removed" bash -c "[ ! -e /etc/sysctl.d/99-qzop-net.conf ] && [ ! -e /etc/dnsmasq.d/99-qzop-dns.conf ] && [ ! -e /etc/logrotate.d/qzop ]"
must "rollback to baseline: guardian units removed" bash -c "[ -z \"\$(ls /etc/systemd/system/qzop-guardian.* /etc/systemd/system/qzop-logrotate.* 2>/dev/null)\" ]"
((sd)) && must "rollback to baseline: no qzop timer left" bash -c "! systemctl is-active --quiet qzop-guardian.timer"
must "rollback to baseline: resolv.conf as found" [ "$(rfp)" == "$r0" ]
must "names resolve after the full rollback" resolves
must "--anti-flood: nothing above has switched it on" flood_none

printf '\nall %d checks passed\n' "$pass"

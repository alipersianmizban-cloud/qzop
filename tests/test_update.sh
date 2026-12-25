#!/usr/bin/env bash
#
# qzop self-updater tests (run as root; everything happens under a temp dir).
#
#   tests/test_update.sh                    offline tests (git-archive tarballs)
#   QZOP_TEST_NETWORK=1 tests/test_update.sh   + a real download from GitHub
#
# Covers: staged validation, atomic swap, .prev + --revert, already-up-to-date,
# --force, truncated / corrupt / syntax-broken / incomplete / path-traversal
# archives and network failures all leaving the install byte-for-byte intact,
# preservation of <prefix>/local and of the snapshot directory.
#
set -euo pipefail

REPO=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
T=$(mktemp -d /tmp/qzop-update-test.XXXXXX)
trap 'rm -rf -- "$T"' EXIT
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
command -v git >/dev/null || bad "git is required for building test archives"

export QZOP_LOCK_FILE=$T/qzop.lock QZOP_LOG_DIR=$T/log QZOP_BACKUP_ROOT=$T/backups
export QZOP_BIN_LINK=$T/bin/qzop QZOP_CONFIG=/dev/null NO_COLOR=1
# --update and the installer converge the host they run on: here with every
# step left out, so the machine that runs this test keeps its settings
export QZOP_CONVERGE_SKIP=hosts,kernel,dns,tunnels,disk,guardian QZOP_CONVERGE_STATE=$T/converge.env
unset QZOP_PREFIX QZOP_UPDATE_REF
PREFIX=$T/opt/qzop
QZ=$PREFIX/qzop

# fingerprint of the installed tree (content + inode of the prefix)
fp() { (cd "$PREFIX" && find . -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -c1-16; stat -c %i "$PREFIX"); }

# mk_archive NAME [mutator-function] -> $T/NAME.tar.gz (git archive), prints sha
mk_archive() {
	local name=$1 mut=${2:-} w=$T/git-$1
	mkdir -p "$w"
	cp -a "$REPO/qzop" "$REPO/install.sh" "$REPO/lib" "$REPO/modules" "$w/"
	cp -a "$REPO/README.md" "$REPO/LICENSE" "$w/" 2>/dev/null || true
	[[ -n "$mut" ]] && (cd "$w" && "$mut")
	(
		cd "$w"
		git init -q
		git -c user.email=t@t -c user.name=t add -A
		git -c user.email=t@t -c user.name=t commit -qm "$name"
		git archive --format=tar.gz --prefix="qzop-$name/" -o "$T/$name.tar.gz" HEAD
		git rev-parse HEAD
	)
}
set_version() { sed -i "s/^QZOP_VERSION=.*/QZOP_VERSION=\"$1\"/" lib/common.sh; }
mut_v2() { set_version 0.2.0-test2; }
mut_v3() { set_version 0.2.0-test3; }
mut_syntax() {
	set_version 0.2.0-broken
	printf '\nif then fi\n' >>lib/backup.sh
}
mut_missing() {
	set_version 0.2.0-missing
	rm -f lib/update.sh
}
mut_badrun() {
	set_version 0.2.0-badrun
	# valid syntax, but the entrypoint dies at start-up
	sed -i '2i exit 7' qzop
}

# ---------------------------------------------------------------------------
# base install (the real installer, into a temp prefix)
QZOP_PREFIX=$PREFIX QZOP_BIN=$T/bin/qzop bash "$REPO/install.sh" --local "$REPO" --no-deps >"$T/out" 2>&1 ||
	bad "base install failed"
grep -q -- '--converge$' "$T/out" && ok "installer: runs --converge by default"
QZOP_PREFIX=$PREFIX QZOP_BIN=$T/bin/qzop bash "$REPO/install.sh" --local "$REPO" --no-deps --code-only >"$T/out" 2>&1 ||
	bad "install --code-only failed"
! grep -q -- '--converge$' "$T/out" && ok "installer: --code-only does not"
[[ -x "$QZ" && "$(readlink -f "$T/bin/qzop")" == "$PREFIX/qzop" ]] && ok "installer: temp prefix + link"
grep -q '^commit=' "$PREFIX/INSTALL_INFO" && grep -q '^version=' "$PREFIX/INSTALL_INFO" && ok "installer: INSTALL_INFO records commit/version"
base_ver=$("$QZ" --version)
mkdir -p "$PREFIX/local" "$QZOP_BACKUP_ROOT"
echo keep >"$PREFIX/local/marker"
echo snap >"$QZOP_BACKUP_ROOT/marker"

sha2=$(mk_archive v2 mut_v2)
sha3=$(mk_archive v3 mut_v3)
mk_archive syntax mut_syntax >/dev/null
mk_archive missing mut_missing >/dev/null
mk_archive badrun mut_badrun >/dev/null

# 1. good update
out=$("$QZ" --update --from "$T/v2.tar.gz" 2>&1) || bad "update v2 failed: $out"
[[ "$("$QZ" --version)" == "qzop 0.2.0-test2 (commit $sha2, ref "* ]] && ok "update: new version installed, --version has the full commit"
grep -q "^commit=$sha2$" "$PREFIX/INSTALL_INFO" && ok "update: commit read from the git-archive pax header"
[[ "$(cat "$PREFIX/local/marker")" == keep ]] && ok "update: <prefix>/local preserved"
[[ "$(cat "$QZOP_BACKUP_ROOT/marker")" == snap ]] && ok "update: snapshot dir untouched"
[[ "$("$PREFIX.prev/qzop" --version)" == "$base_ver" ]] && ok "update: previous install kept as .prev"
[[ "$(readlink -f "$T/bin/qzop")" == "$PREFIX/qzop" ]] && ok "update: command re-linked"
grep -Eq '^  old +qzop ' <<<"$out" && grep -Eq '^  new +qzop 0.2.0-test2 .*commit '"$sha2" <<<"$out" && ok "update: prints old vs new version/commit"
compgen -G "$T/opt/.qzop-update.*" >/dev/null && bad "staging dir left behind"
ok "update: staging dir cleaned"

# 2. idempotent
before=$(fp)
out=$("$QZ" --update --from "$T/v2.tar.gz" 2>&1) || bad "re-run failed: $out"
grep -q 'already up to date' <<<"$out" && [[ "$(fp)" == "$before" ]] && ok "update: same commit -> already up to date, nothing swapped"

# 3. --force reinstalls
"$QZ" --update --from "$T/v2.tar.gz" --force >/dev/null 2>&1 || bad "--force failed"
[[ "$(fp | tail -n1)" != "$(tail -n1 <<<"$before")" ]] && ok "update: --force swaps in a fresh tree"

# 4..9: every failure must leave the install intact
intact() {
	local what=$1
	shift
	local fp0 rc=0
	fp0=$(fp)
	"$@" >"$T/out" 2>&1 || rc=$?
	((rc != 0)) || bad "$what: expected failure, got rc=0 ($(tail -n2 "$T/out"))"
	[[ "$(fp)" == "$fp0" ]] || bad "$what: install changed!"
	[[ "$("$QZ" --version)" == "qzop 0.2.0-test2 (commit $sha2, "* ]] || bad "$what: version changed"
	compgen -G "$T/opt/.qzop-update.*" >/dev/null && bad "$what: staging left behind"
	ok "$what -> refused, install intact ($(grep -m1 -E 'ERROR' "$T/out" | cut -c7-80))"
}
sz=$(stat -c %s "$T/v3.tar.gz")
head -c $((sz / 2)) "$T/v3.tar.gz" >"$T/trunc.tar.gz"
intact "truncated download" "$QZ" --update --from "$T/trunc.tar.gz"
head -c 3000 /dev/urandom >"$T/garbage.tar.gz"
intact "not a gzip archive" "$QZ" --update --from "$T/garbage.tar.gz"
intact "syntax error in lib/backup.sh" "$QZ" --update --from "$T/syntax.tar.gz"
intact "missing entrypoint lib/update.sh" "$QZ" --update --from "$T/missing.tar.gz"
intact "entrypoint fails to start" "$QZ" --update --from "$T/badrun.tar.gz"
python3 - "$T/evil.tar.gz" <<'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w:gz") as t:
    for name in ("qzop-x/qzop", "qzop-x/../../evil"):
        data = b"#!/bin/bash\n"
        ti = tarfile.TarInfo(name); ti.size = len(data)
        t.addfile(ti, io.BytesIO(data))
PY
intact "path traversal in archive" "$QZ" --update --from "$T/evil.tar.gz"
[[ ! -e "$T/evil" && ! -e "$T/opt/evil" ]] && ok "path traversal: nothing written outside staging"
intact "network failure (connection refused)" env QZOP_UPDATE_BASE_URL=http://127.0.0.1:9 "$QZ" --update --ref main
intact "invalid ref" "$QZ" --update --ref '../../etc'

# 10. revert (twice = back and forth)
"$QZ" --update --from "$T/v3.tar.gz" >/dev/null 2>&1 || bad "update v3 failed"
grep -q "^commit=$sha3$" "$PREFIX/INSTALL_INFO" || bad "v3 commit"
"$QZ" --update --revert >/dev/null 2>&1 || bad "revert failed"
[[ "$("$QZ" --version)" == "qzop 0.2.0-test2 (commit $sha2, "* ]] && ok "revert: previous version is live"
"$QZ" --update --revert >/dev/null 2>&1 || bad "second revert failed"
[[ "$("$QZ" --version)" == "qzop 0.2.0-test3 (commit $sha3, "* ]] && ok "revert: revert of the revert"
[[ "$(cat "$PREFIX/local/marker")" == keep ]] && ok "revert: <prefix>/local preserved"

# 11. a running qzop survives the swap (bash keeps its open script inode)
(
	exec 3<"$QZ"
	"$QZ" --update --from "$T/v2.tar.gz" >/dev/null 2>&1
	head -c 20 <&3 | grep -q '^#!/usr/bin/env bash'
) && ok "swap: an open handle on the old entrypoint stays readable"

# 12. never update a git checkout in place
rc=0
"$REPO/qzop" --update --from "$T/v2.tar.gz" >"$T/out" 2>&1 || rc=$?
((rc == 2)) && grep -q 'git checkout' "$T/out" && ok "refuses to overwrite a git checkout"

# 13. the host's settings after the code: --converge of the new version, under
# the updater's lock (all steps are switched off here, see above)
out=$("$QZ" --update --from "$T/v3.tar.gz" 2>&1) || bad "update with converge failed: $out"
grep -q '0.2.0-test3 --converge' <<<"$out" && ok "converge: run by the new version, no lock conflict"
grep -q 'off on this host: QZOP_CONVERGE_SKIP' <<<"$out" && ok "converge: QZOP_CONVERGE_SKIP honoured"
out=$("$QZ" --update --from "$T/v3.tar.gz" 2>&1) || bad "same commit: $out"
grep -q 'already up to date' <<<"$out" && grep -q '0.2.0-test3 --converge' <<<"$out" && ok "converge: also when the code is current"
for o in --code-only --no-converge; do
	out=$("$QZ" --update --from "$T/v3.tar.gz" --force "$o" 2>&1) || bad "$o: $out"
	! grep -q -- '--converge$' <<<"$out" && ok "$o: code only"
done
before=$(fp)
out=$("$QZ" --update --from "$T/v2.tar.gz" --dry-run 2>&1) || bad "--dry-run: $out"
grep -q '0.2.0-test2 --converge (dry run' <<<"$out" && [[ "$(fp)" == "$before" && ! -e "$PREFIX.prev/x" ]] && ok "--dry-run: the new version's plan, nothing installed"
# a step that failed: the code is in, rc 4 comes through
mut_rc4() {
	set_version 0.2.0-rc4
	sed -i 's/^converge_main() {$/converge_main() { return 4; /' lib/converge.sh
}
sha4=$(mk_archive rc4 mut_rc4)
rc=0
out=$("$QZ" --update --from "$T/rc4.tar.gz" 2>&1) || rc=$?
((rc == 4)) && [[ "$("$QZ" --version)" == "qzop 0.2.0-rc4 (commit $sha4, "* ]] && grep -q 'a converge step failed and was undone' <<<"$out" && ok "a failed step: rc 4, the new code stays"
rc=0
out=$("$QZ" --update --from "$T/rc4.tar.gz" 2>&1) || rc=$?
((rc == 4)) && ! grep -q 'unexpected failure' <<<"$out" && ok "rc 4 also when the code is current"
# pinned to a commit: say that a plain --update stays there
sed -i "s/^ref=.*/ref=$sha4/" "$PREFIX/INSTALL_INFO"
out=$("$QZ" --update --from "$T/rc4.tar.gz" 2>&1) || true
grep -q 'pinned to commit' <<<"$out" && ok "pinned to a commit: warned"

# 14. optional: real GitHub download
if [[ "${QZOP_TEST_NETWORK:-0}" == 1 ]]; then
	ref=${QZOP_TEST_REF:-main}
	out=$("$QZ" --update --ref "$ref" --force 2>&1) || bad "network update failed: $out"
	grep -Eq '^commit=[0-9a-f]{40}$' "$PREFIX/INSTALL_INFO" && ok "network: $ref downloaded from GitHub, commit $(sed -n 's/^commit=//p' "$PREFIX/INSTALL_INFO" | cut -c1-12)"
	rc=0
	"$QZ" --update --check --ref "$ref" >/dev/null 2>&1 || rc=$?
	((rc == 0 || rc == 10)) && ok "network: --check (rc=$rc)"
fi

printf '\nupdate tests: %d passed\n' "$pass"

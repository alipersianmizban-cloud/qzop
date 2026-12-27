#!/usr/bin/env bash
#
# Unit tests for modules/45-disk.sh: journald cap from disk size, the admin's
# own cap (kept when smaller), size parsing, the swap decision table
# (containers, RAM, free space, filesystems), logrotate coverage detection on
# fixture configs, rendered logrotate stanzas (checked with `logrotate -d`
# when installed), the fstab line, and the journald drop-in rendering on a
# fake root. Touches only a temp dir.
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
no_() { # NAME cmd...
	local n=$1
	shift
	if "$@"; then
		fail=$((fail + 1))
		printf 'FAIL %s (expected false)\n' "$n" >&2
	else ok; fi
}

export QZOP_HOME=$REPO NO_COLOR=1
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
# shellcheck source=lib/modules.sh
source "$REPO/lib/modules.sh"
# shellcheck source=modules/45-disk.sh
source "$REPO/modules/45-disk.sh"
qz_init_colors
G=1073741824

# --- journald cap ------------------------------------------------------------
eq "10 GB VPS -> 50M" "$(dk_journal_target $((10 * G)))" 50M
eq "exactly 12 GiB -> 50M" "$(dk_journal_target $((12 * G)))" 50M
eq "25 GB -> 100M" "$(dk_journal_target $((25 * G)))" 100M
eq "bytes 50M" "$(dk_bytes 50M)" 52428800
eq "bytes 100MiB" "$(dk_bytes 100MiB)" 104857600
eq "bytes 1.5G" "$(dk_bytes 1.5G)" 1610612736
eq "bytes plain" "$(dk_bytes 4096)" 4096
mkdir -p "$T/r/etc/systemd/journald.conf.d"
printf '[Journal]\nSystemMaxUse=200M\n' >"$T/r/etc/systemd/journald.conf"
eq "admin cap from journald.conf" "$(dk_journal_existing "$T/r")" 200M
printf '[Journal]\n#SystemMaxUse=10M\nSystemMaxUse = 30M\n' >"$T/r/etc/systemd/journald.conf.d/10-admin.conf"
printf '[Journal]\nSystemMaxUse=100M\n' >"$T/r/etc/systemd/journald.conf.d/99-qzop-journal.conf"
eq "drop-in wins, comments and qzop's own file ignored" "$(dk_journal_existing "$T/r")" 30M

# journald plan on a fake root: a smaller admin cap is kept, no file written
_dk_journald_active() { return 0; }
QZOP_DK_ROOT=$T/r DK_SIZE=$((10 * G)) DK_JUSE=0
_dk_reset
_dk_plan_journal
eq "smaller admin cap (30M < 50M) kept" "$DK_JTARGET" 30M
eq "no qzop journald file then" "${DK_FILE[$DK_F_JOURNAL]+set}" ""
rm "$T/r/etc/systemd/journald.conf.d/10-admin.conf"
DK_JUSE=$((300 * 1048576))
_dk_reset
_dk_plan_journal
eq "admin 200M > 50M: qzop's cap" "$DK_JTARGET" 50M
yes_ "drop-in: SystemMaxUse=50M" grep -qx 'SystemMaxUse=50M' <<<"${DK_FILE[$DK_F_JOURNAL]}"
yes_ "drop-in: MaxRetentionSec=7day" grep -qx 'MaxRetentionSec=7day' <<<"${DK_FILE[$DK_F_JOURNAL]}"
yes_ "drop-in: [Journal] section" grep -qx '\[Journal\]' <<<"${DK_FILE[$DK_F_JOURNAL]}"
eq "300 MiB journal -> vacuum planned" "$DK_VACUUM" 1
printf '%s\n' "${DK_FILE[$DK_F_JOURNAL]}" >"$T/r/etc/systemd/journald.conf.d/99-qzop-journal.conf"
DK_JUSE=0
_dk_reset
_dk_plan_journal
eq "idempotent: same file -> no journald action" "$DK_JOURNAL" 0
QZOP_DK_ROOT=""

# --- swap decision --------------------------------------------------------------
F=$((20 * G))
eq "LXC never gets a swapfile" "$(dk_swap_decision lxc 1000000 0 "$F" ext4)" "skip container-lxc"
eq "OpenVZ never" "$(dk_swap_decision openvz 1000000 0 "$F" ext4)" "skip container-openvz"
eq "existing swap" "$(dk_swap_decision none 1000000 524288 "$F" ext4)" "skip swap-present"
eq "4 GiB RAM: not needed" "$(dk_swap_decision none 4000000 0 "$F" ext4)" "skip ram-sufficient"
eq "2 GiB plan (1.9 GiB visible): created" "$(dk_swap_decision none 1990000 0 "$F" ext4)" "create ok"
eq "3 GiB free: too little" "$(dk_swap_decision none 1000000 0 $((3 * G)) ext4)" "skip low-free-space"
eq "xfs ok" "$(dk_swap_decision none 1000000 0 "$F" xfs)" "create ok"
eq "btrfs skipped" "$(dk_swap_decision none 1000000 0 "$F" btrfs)" "skip fs-btrfs"
eq "zfs skipped" "$(dk_swap_decision none 1000000 0 "$F" zfs)" "skip fs-zfs"
eq "overlay skipped" "$(dk_swap_decision none 1000000 0 "$F" overlay)" "skip fs-overlay"
QZOP_DK_VIRT=lxc
eq "virt hook: lxc is a container" "$(_dk_container)" lxc
QZOP_DK_VIRT=kvm
eq "virt hook: kvm is not" "$(_dk_container)" none
QZOP_DK_VIRT=""
eq "fstab line" "$(dk_fstab_line)" "/swapfile.qzop none swap sw 0 0 # qzop-managed"

# --- logrotate coverage --------------------------------------------------------------
cat >"$T/lr1" <<'EOF'
# a comment /var/log/not-a-path.log {
/var/log/xray/*.log {
    daily
    postrotate
        /usr/bin/killall -HUP rsyslogd
    endscript
}
/var/log/a.log /var/log/b.log
"/opt/app/log with space.log" {
    weekly
}
EOF
pats=$(dk_lr_patterns "$T/lr1")
eq "patterns: globs, multi-path, quoted; not scripts/comments" "$(tr '\n' '|' <<<"$pats")" "/var/log/xray/*.log|/var/log/a.log|/var/log/b.log|/opt/app/log with space.log|"
yes_ "covered by a glob" dk_lr_covered /var/log/xray/access.log <<<"$pats"
yes_ "covered literally" dk_lr_covered /var/log/b.log <<<"$pats"
no_ "x-ui's own access log is not covered" dk_lr_covered /usr/local/x-ui/access.log <<<"$pats"
no_ "postrotate command is not a pattern" dk_lr_covered /usr/bin/killall <<<"$pats"

blk=$(dk_lr_block /usr/local/x-ui/access.log 20M 2 daily "")
yes_ "stanza: copytruncate" grep -qP '^\tcopytruncate$' <<<"$blk"
yes_ "stanza: maxsize 20M" grep -qP '^\tmaxsize 20M$' <<<"$blk"
yes_ "stanza: compress" grep -qP '^\tcompress$' <<<"$blk"
no_ "stanza: no su when the dir is safe" grep -q 'su ' <<<"$blk"
yes_ "stanza: su when asked" grep -qP '^\tsu root syslog$' <<<"$(dk_lr_block /var/log/x.log 5M 4 weekly "root syslog")"
mkdir -p "$T/gw"
chmod 0775 "$T/gw"
yes_ "group-writable log dir -> su directive" test -n "$(_dk_su_for "$T/gw/x.log")"
mkdir -p "$T/safe"
chmod 0755 "$T/safe"
if [[ $EUID -eq 0 ]]; then
	eq "root-owned 0755 dir -> no su" "$(_dk_su_for "$T/safe/x.log")" ""
fi
if have logrotate; then
	mkdir -p "$T/logs"
	printf 'x\n' >"$T/logs/access.log"
	{
		dk_lr_block "$T/logs/access.log" 20M 2 daily "$(_dk_su_for "$T/logs/access.log")"
		dk_lr_block "$T/logs/missing/*.log" 5M 4 weekly ""
	} >"$T/lr.conf"
	out=$(logrotate -d -s "$T/lr.state" "$T/lr.conf" 2>&1) && rc=0 || rc=$?
	eq "logrotate -d accepts the rendered stanzas" "$rc/$(grep -c '^error:' <<<"$out" || true)" "0/0"
fi

# --- v1.2.0: size caps for btmp, syslog and kern.log -------------------------
cat >"$T/lr2" <<'EOF'
/var/log/btmp {
    missingok
    monthly
    create 0660 root utmp
    rotate 1
}
/var/log/syslog
/var/log/mail.log
{
	rotate 4
	weekly
	minsize 1M
}
/var/log/kern.log {
	maxsize 30M
	weekly
}
EOF
no_ "sized: the distribution's btmp stanza has no limit" dk_lr_sized /var/log/btmp <"$T/lr2"
no_ "sized: minsize is no limit" dk_lr_sized /var/log/syslog <"$T/lr2"
eq "sized: the admin's own maxsize is seen" "$(dk_lr_sized /var/log/kern.log <"$T/lr2")" 30M
eq "sized: brace on its own line, second path" "$(printf '/a\n/b\n{\n size=5M\n}\n' | dk_lr_sized /b)" 5M

no_ "dated: numbered logs" dk_lr_dated /var/log/btmp <"$T/lr2"
yes_ "dated: for all logs" dk_lr_dated /var/log/btmp <<<$'weekly\ndateext\n/var/log/btmp {\n monthly\n}'
yes_ "dated: in its own stanza" dk_lr_dated /var/log/btmp <<<$'/var/log/btmp {\n dateext\n}'
no_ "dated: another log's stanza, a comment" dk_lr_dated /var/log/btmp <<<$'#dateext\n/var/log/other.log {\n dateext\n}\n/var/log/btmp {\n monthly\n}'
conf=$(dk_syslog_conf 1 1 /usr/lib/rsyslog/rsyslog-rotate "/var/log/syslog /var/log/kern.log")
eq "caps: btmp on a small disk" "$(dk_syslog_cap /var/log/btmp <<<"$conf")" 10M
eq "caps: syslog on a small disk" "$(dk_syslog_cap /var/log/syslog <<<"$conf")" 20M
eq "caps: kern.log shares it" "$(dk_syslog_cap /var/log/kern.log <<<"$conf")" 20M
big=$(dk_syslog_conf 0 1 /x "/var/log/syslog")
eq "caps: larger disk" "$(dk_syslog_cap /var/log/btmp <<<"$big")/$(dk_syslog_cap /var/log/syslog <<<"$big")" 20M/50M
no_ "caps: never copytruncate a syslog file" grep -q copytruncate <<<"$conf"
no_ "caps: no btmp stanza when it is not ours" grep -q btmp <<<"$(dk_syslog_conf 1 0 /x /var/log/syslog)"
no_ "caps: no rsyslog stanza without rsyslog" grep -q postrotate <<<"$(dk_syslog_conf 1 1 /x "")"
if have logrotate && [[ $EUID -eq 0 ]]; then
	mkdir -p "$T/vl"
	chmod 0775 "$T/vl"
	chgrp adm "$T/vl"
	printf '#!/bin/sh\necho hup >>%s/hup\n' "$T" >"$T/rot"
	chmod 755 "$T/rot"
	dk_syslog_conf 1 1 "$T/rot" "/var/log/syslog /var/log/kern.log" | sed "s#/var/log/#$T/vl/#" >"$T/sl.conf"
	head -c 11M /dev/zero >"$T/vl/btmp"
	echo older >"$T/vl/btmp.1"
	head -c 21M /dev/zero >"$T/vl/syslog"
	echo small >"$T/vl/kern.log"
	chmod 0660 "$T/vl/btmp"
	chmod 0640 "$T/vl/syslog"
	yes_ "rotation: runs in a group-writable log directory" logrotate -s "$T/sl.state" "$T/sl.conf"
	eq "rotation: btmp and syslog start empty again" "$(stat -c %s "$T/vl/btmp" "$T/vl/syslog" | tr '\n' ' ')" "0 0 "
	eq "rotation: modes kept" "$(stat -c '%a:%U:%G' "$T/vl/btmp") $(stat -c %a "$T/vl/syslog")" "660:root:utmp 640"
	yes_ "rotation: the old btmp is compressed" test -f "$T/vl/btmp.1.gz"
	yes_ "rotation: syslog.1 stays readable (delaycompress)" test -f "$T/vl/syslog.1"
	eq "rotation: a small kern.log is left alone" "$(cat "$T/vl/kern.log")" small
	eq "rotation: rsyslog told once" "$(wc -l <"$T/hup")" 1
	logrotate -s "$T/sl.state" "$T/sl.conf"
	no_ "rotation: nothing more on the next run" test -e "$T/vl/syslog.2.gz"
	# named by date: more than one rotation a day, still bounded
	dk_syslog_conf 1 1 "$T/rot" "/var/log/syslog" 1 | sed "s#/var/log/#$T/vl/#" >"$T/sd.conf"
	for n in 1 2 3; do
		head -c 11M /dev/zero >"$T/vl/btmp"
		yes_ "rotation by date: run $n" logrotate -s "$T/sd.state" "$T/sd.conf"
		eq "rotation by date: run $n rotates" "$(stat -c %s "$T/vl/btmp")" 0
		sleep 1.1
	done
	eq "rotation by date: one old btmp kept" "$(find "$T/vl" -name 'btmp-2*' | wc -l)" 1
fi
python3 -I - "$T/btmp" <<'EOF'
import struct, sys
R = struct.Struct("=hxxi32s4s32s256shhiii16s20x")
assert R.size == 384
with open(sys.argv[1], "wb") as f:
    for i in range(1000):
        host = b"203.0.113.7" if i % 10 < 7 else b"198.51.100.%d" % (i % 50)
        f.write(R.pack(6, 1, b"ssh:notty", b"", b"root" if i % 2 else b"ad\x1b[31mmin", host, 0, 0, 0, 1700000000 + i * 36, 0, b""))
EOF
top=$(dk_btmp_top "$T/btmp")
eq "btmp: records and rate" "$(cut -f1,2 <<<"$top")" $'1000\t100'
yes_ "btmp: the top source" grep -q $'\t203.0.113.7 70%' <<<"$top"
no_ "btmp: attacker-chosen names cannot send escape codes" grep -q $'\x1b' <<<"$top"
yes_ "btmp: one line for the plan" grep -q '^1000 failed logins on record, about 100/hour, from [0-9]* source(s): 203.0.113.7 70%' <<<"$(_dk_btmp_text "$top")"
: >"$T/empty"
no_ "btmp: empty file" dk_btmp_top "$T/empty"

# --- v1.0.5: logrotate missing (minimal 26.04 images) ------------------------
lr_missing() { # INSTALL_RC -> "install=N lr=N rc=N"
	(
		hidden=1
		have() { [[ "$1" == logrotate ]] && { ((!hidden)); return; }; [[ "$1" == apt-get ]] || command -v "$1" >/dev/null 2>&1; }
		is_root() { return 0; }
		qz_apt_install() { [[ "$*" == logrotate ]] || return 9; ((lr_rc == 0)) && hidden=0; return "$lr_rc"; }
		lr_rc=$1 rc=0
		_dk_reset
		_dk_plan_logrotate >/dev/null 2>&1
		printf 'planned=%s ' "$DK_LR_INSTALL"
		_dk_install_logrotate >/dev/null 2>&1 || rc=$?
		printf 'rc=%s' "$rc"
		((lr_rc)) && printf ' lr=%s' "$DK_LR"
		exit 0
	)
}
eq "logrotate missing: planned and installed" "$(lr_missing 0)" "planned=1 rc=0"
eq "logrotate not installable: skipped, the disk module goes on" "$(lr_missing 100)" "planned=1 rc=0 lr=0"
DK_SWAP=0
eq "rollback scope: no sysctl without a swapfile" "$(disk_rollback_scope)" ""
DK_SWAP=1
eq "rollback scope: vm.swappiness with one" "$(disk_rollback_scope)" $'sysctl\tvm.swappiness'
DK_SWAP=0

# sizes as journalctl, journald.conf and logrotate write them
sizes=""
for s in 512 4K 1.5G 200M 2T 16.0M 1.25K "" 3GiB 10MB; do r_dk_bytes "$s" && sizes+="$REPLY "; done
eq "sizes in bytes" "$sizes" "512 4096 1610612736 209715200 2199023255552 16777216 1280 0 3221225472 10485760 "

printf '\ndisk unit tests: %d passed, %d failed\n' "$pass" "$fail"
((fail == 0))

#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop :: modules/45-disk.sh  -  PHASE 4
# Disk, logrotate & smart swap guardian
# ---------------------------------------------------------------------------
# Evidence                                           -> decision
#   root filesystem size                             -> journald SystemMaxUse
#                                                       (<=12 GiB: 50M, else 100M),
#                                                       logrotate maxsize/rotate
#   admin's own SystemMaxUse (journald.conf[.d])      -> a smaller one is kept
#   journal storage (persistent / volatile)          -> SystemMaxUse / +RuntimeMaxUse
#   xray log paths from the live config.json,        -> /etc/logrotate.d/qzop with
#   dnsmasq.qzop.log, /var/log/qzop, paths another       copytruncate (xray keeps
#   logrotate file already covers, dir ownership         its fd), compress, maxsize;
#                                                       covered paths are skipped
#   /var/cache/apt size                              -> apt-get clean (>= 20 MiB)
#   virtualization, RAM, swap, free space, fs type   -> /swapfile.qzop (1 GiB) on a
#                                                       VM/bare metal with <= 2 GiB
#                                                       RAM, no swap, >= 4 GiB free;
#                                                       never in LXC/Docker/OpenVZ
#
# Files (all qzop-named, rollback removes/restores them):
#   /etc/systemd/journald.conf.d/99-qzop-journal.conf
#   /etc/logrotate.d/qzop
#   /etc/sysctl.d/99-qzop-disk.conf          vm.swappiness (with qzop's swap)
#   /swapfile.qzop + one "# qzop-managed" line in /etc/fstab
#   /etc/qzop/99-qzop-disk.state             before-values for the verify table
# Not reversible by design: rotated/vacuumed logs and the apt package cache.
# ---------------------------------------------------------------------------
qz_module_register disk 4 --tune-disk ready "Disk guardian: journald cap, logrotate, apt cache, smart swap (VMs only)"

# Test hooks: fake root for files, and evidence overrides.
: "${QZOP_DK_ROOT:=}"
: "${QZOP_DK_VIRT:=}"   # e.g. "kvm" or "lxc"
: "${QZOP_DK_MEM_KB:=}"
: "${QZOP_DK_SWAP_KB:=}"

DK_F_JOURNAL=/etc/systemd/journald.conf.d/99-qzop-journal.conf
DK_F_LOGROTATE=/etc/logrotate.d/qzop
DK_F_SYSCTL=/etc/sysctl.d/99-qzop-disk.conf
DK_F_STATE=/etc/qzop/99-qzop-disk.state
DK_F_FSTAB=/etc/fstab
DK_SWAPFILE=/swapfile.qzop
DK_SWAP_MB=1024
DK_SWAPPINESS=10
DK_SMALL_DISK=$((12 * 1073741824))
DK_RAM_MAX_KB=2097152
DK_SWAP_MIN_FREE=$((4 * 1073741824))
DK_APT_MIN=$((20 * 1048576))
DK_FSTAB_TAG="# qzop-managed"
DK_DNSMASQ_LOG=/var/log/dnsmasq.qzop.log

dk_path() { printf '%s%s\n' "$QZOP_DK_ROOT" "$1"; }

# ===========================================================================
# Pure functions (tests/unit_disk.sh)
# ===========================================================================
dk_journal_target() { # ROOT_BYTES -> SystemMaxUse
	if ((${1:-0} <= DK_SMALL_DISK)); then echo 50M; else echo 100M; fi
}

# journald size "50M" / "1.5G" / "100MiB" / "4096" -> bytes (K/M/G/T = 1024^n)
dk_bytes() {
	local s=${1:-}
	s=${s^^}
	s=${s%IB}
	s=${s%B}
	awk -v s="$s" 'BEGIN {
		n = s + 0; u = substr(s, length(s), 1); m = 1
		if (u == "K") m = 1024; else if (u == "M") m = 1048576
		else if (u == "G") m = 1073741824; else if (u == "T") m = 1099511627776
		printf "%d\n", n * m
	}'
}

# Admin's effective SystemMaxUse (journald.conf, then journald.conf.d/*.conf
# in name order, last wins), ignoring qzop's own file. "" = journald default.
dk_journal_existing() { # ROOT
	local r=$1 f v="" x
	for f in "$r/etc/systemd/journald.conf" "$r"/etc/systemd/journald.conf.d/*.conf; do
		[[ -f "$f" && "${f##*/}" != *qzop* ]] || continue
		x=$(awk -F= '/^[[:space:]]*SystemMaxUse[[:space:]]*=/ { v = $2; gsub(/[[:space:]]/, "", v) } END { print v }' "$f")
		[[ -n "$x" ]] && v=$x
	done
	printf '%s\n' "$v"
}

# dk_swap_decision CONTAINER MEM_KB SWAP_KB FREE_BYTES FSTYPE -> "create|skip reason"
dk_swap_decision() {
	local ctr=$1 mem=$2 swap=$3 free=$4 fs=$5
	if [[ -n "$ctr" && "$ctr" != none ]]; then
		echo "skip container-$ctr"
	elif ((swap > 0)); then
		echo "skip swap-present"
	elif ((mem > DK_RAM_MAX_KB)); then
		echo "skip ram-sufficient"
	elif ((free < DK_SWAP_MIN_FREE)); then
		echo "skip low-free-space"
	else
		case "$fs" in
		ext2 | ext3 | ext4 | xfs) echo "create ok" ;;
		btrfs) echo "skip fs-btrfs" ;;
		*) echo "skip fs-$fs" ;;
		esac
	fi
}

# Path patterns that other logrotate configs already manage (one per line).
dk_lr_patterns() { # FILE...
	awk '
		/^[ \t]*#/ { next }
		{
			line = $0
			if (depth == 0) {
				pre = line; b = index(pre, "{"); if (b) pre = substr(pre, 1, b - 1)
				while (match(pre, /"[^"]*"|[^ \t"]+/)) {
					p = substr(pre, RSTART, RLENGTH); pre = substr(pre, RSTART + RLENGTH)
					gsub(/"/, "", p)
					if (p ~ /^\//) print p
				}
			}
			o = gsub(/\{/, "{", line); c = gsub(/\}/, "}", line); depth += o - c
		}' "$@" 2>/dev/null || true
}

# dk_lr_covered PATH <<< patterns -> rc 0 if a pattern (glob) matches PATH
dk_lr_covered() {
	local p
	while IFS= read -r p; do
		[[ -n "$p" ]] || continue
		# shellcheck disable=SC2053  # the pattern is a logrotate glob on purpose
		[[ "$1" == $p ]] && return 0
	done
	return 1
}

# dk_lr_block "PATHS" MAXSIZE ROTATE FREQ [SU] -> one logrotate stanza
dk_lr_block() {
	printf '%s {\n\t%s\n\trotate %s\n\tmaxsize %s\n\tmissingok\n\tnotifempty\n\tcompress\n\tcopytruncate\n' "$1" "$4" "$3" "$2"
	[[ -n "${5:-}" ]] && printf '\tsu %s\n' "$5"
	printf '}\n'
}

# dk_fstab_line -> the exact line qzop owns in /etc/fstab
dk_fstab_line() { printf '%s none swap sw 0 0 %s\n' "$DK_SWAPFILE" "$DK_FSTAB_TAG"; }

# ===========================================================================
# Live evidence
# ===========================================================================
_dk_meminfo() { awk -v k="$1:" '$1 == k { print $2; exit }' /proc/meminfo 2>/dev/null || echo 0; }
_dk_container() {
	local c=""
	if [[ -n "$QZOP_DK_VIRT" ]]; then
		case "$QZOP_DK_VIRT" in lxc* | docker | podman | openvz | systemd-nspawn | wsl | rkt | container-other) echo "$QZOP_DK_VIRT" ;; *) echo none ;; esac
		return 0
	fi
	if have systemd-detect-virt; then
		c=$(systemd-detect-virt -c 2>/dev/null || true)
	fi
	if [[ -z "$c" || "$c" == none ]]; then
		if [[ -e /proc/user_beancounters || -d /proc/vz && ! -d /proc/bc ]]; then
			c=openvz
		elif [[ -e /.dockerenv ]]; then
			c=docker
		elif [[ -e /run/.containerenv ]]; then
			c=podman
		fi
	fi
	echo "${c:-none}"
}
_dk_virt() {
	if [[ -n "$QZOP_DK_VIRT" ]]; then
		echo "$QZOP_DK_VIRT"
	elif have systemd-detect-virt; then
		systemd-detect-virt 2>/dev/null || echo none
	else
		echo unknown
	fi
}
_dk_root_fs() {
	local t=""
	have findmnt && t=$(findmnt -n -o FSTYPE / 2>/dev/null | head -n1)
	[[ -n "$t" ]] || t=$(awk '$2 == "/" { t = $3 } END { print t }' /proc/mounts 2>/dev/null)
	echo "${t:-unknown}"
}
_dk_df() { df -P -B1 "${1:-/}" 2>/dev/null | awk 'NR == 2 { print $2, $4 }'; } # -> "size avail"
_dk_journald_active() { has_systemd && qz_svc_active systemd-journald; }
_dk_journal_usage() {
	local raw
	have journalctl || {
		echo 0
		return 0
	}
	raw=$(run_to 15 journalctl --disk-usage 2>/dev/null | grep -oE '[0-9.]+[BKMGT]' | head -n1 || true)
	if [[ -n "$raw" ]]; then dk_bytes "$raw"; else echo 0; fi
}
# journald's own report after a (re)start: "... is 8.0M, max 50.0M, ..."
_dk_journal_max_live() {
	run_to 10 journalctl -t systemd-journald -n 40 -o cat --no-pager 2>/dev/null |
		grep -oE '(System|Runtime) [Jj]ournal .* max [0-9.]+[BKMGT]' | tail -n1 | grep -oE '[0-9.]+[BKMGT]$' || true
}
_dk_apt_cache() {
	local b=0
	[[ -d /var/cache/apt ]] && b=$(du -sb /var/cache/apt 2>/dev/null | awk '{print $1}')
	echo "${b:-0}"
}
_dk_lr_scheduled() {
	if has_systemd && run_to 5 systemctl is-enabled logrotate.timer >/dev/null 2>&1; then
		echo "logrotate.timer"
	elif [[ -x /etc/cron.daily/logrotate ]]; then
		echo "cron.daily"
	else
		echo ""
	fi
}
# xray access/error log paths from the live config.json
_dk_xray_logs() {
	local cfg=${XRAY_CONFIG:-${XUI_HOME:-/usr/local/x-ui}/bin/config.json}
	[[ -r "$cfg" ]] || return 0
	have python3 || return 0
	run_to 10 python3 -I -c '
import json, sys
try:
    log = json.load(open(sys.argv[1])).get("log") or {}
except Exception:
    sys.exit(0)
for k in ("access", "error"):
    v = (log.get(k) or "").strip()
    if v.startswith("/") and not v.startswith("/dev/"):
        print(v)
' "$cfg" 2>/dev/null || true
}
# "su owner group" when logrotate would refuse the directory as insecure
_dk_su_for() {
	local d=${1%/*} m o g
	[[ -d "$d" ]] || {
		echo ""
		return 0
	}
	read -r m o g <<<"$(stat -c '%a %U %G' -- "$d" 2>/dev/null || echo "755 root root")"
	if [[ "$o" != root ]] || (((8#$m & 8#022) != 0)); then
		echo "$o $g"
	else
		echo ""
	fi
}

# ===========================================================================
# Plan
# ===========================================================================
declare -gA DK_FILE=() DK_BEFORE=()
declare -ga DK_FILE_ORDER=() DK_ACTIONS_L=() DK_NOTES=() DK_LR_PATHS=() DK_LR_SKIPPED=() DK_BIG_LOGS=()
DK_PLANNED=0 DK_NO_SWAP=0 DK_NO_APT=0
DK_JTARGET="" DK_JWHY="" DK_JOURNAL=0 DK_VACUUM=0 DK_LR=0 DK_LR_INSTALL=0 DK_APT=0 DK_SWAP=0 DK_SWAP_WHY="" DK_SMALL=0
DK_CTR="none" DK_VIRT="" DK_MEM=0 DK_SWAPKB=0 DK_FS="" DK_SIZE=0 DK_FREE=0 DK_JUSE=0 DK_APTB=0 DK_ROTATE_NOW=0

disk_usage() {
	cat <<EOF
qzop --tune-disk [--dry-run | --verify] [--yes] [--no-swap] [--no-apt-clean]

  --dry-run         evidence + plan; change nothing
  --verify          journald usage/cap, logrotate -d, swap + swappiness,
                    free space before/after
  --no-swap         never create the swapfile
  --no-apt-clean    leave the package cache alone
EOF
}

_dk_args() {
	while (($#)); do
		case "$1" in
		--no-swap) DK_NO_SWAP=1 ;;
		--no-apt-clean) DK_NO_APT=1 ;;
		-h | --help)
			disk_usage
			exit 0
			;;
		*) die "--tune-disk: unknown option $1 (see qzop --tune-disk --help)" 2 ;;
		esac
		shift
	done
	return 0
}

_dk_reset() {
	DK_FILE=() DK_FILE_ORDER=() DK_ACTIONS_L=() DK_NOTES=() DK_LR_PATHS=() DK_LR_SKIPPED=() DK_BIG_LOGS=()
	DK_JOURNAL=0 DK_VACUUM=0 DK_LR=0 DK_LR_INSTALL=0 DK_APT=0 DK_SWAP=0 DK_ROTATE_NOW=0
	return 0
}
_dk_action() { DK_ACTIONS_L+=("$*"); }
_dk_note() { DK_NOTES+=("$*"); }
_dk_set_file() {
	[[ -n "${DK_FILE[$1]+x}" ]] || DK_FILE_ORDER+=("$1")
	DK_FILE[$1]=$2
}
_dk_sig() { grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$' || true; }
_dk_differs() { # PATH CONTENT
	local f
	f=$(dk_path "$1")
	[[ -f "$f" ]] || return 0
	[[ "$(_dk_sig <"$f")" != "$(_dk_sig <<<"$2")" ]]
}
_dk_hdr() {
	printf '# Generated by qzop %s (Phase 4: disk guardian). Do not edit: re-run\n' "$QZOP_VERSION"
	printf '# "qzop --tune-disk" instead. Undo: "qzop --rollback <snapshot>".\n'
	local l
	for l in "$@"; do printf '# %s\n' "$l"; done
}

_dk_evidence() {
	local sz
	read -r DK_SIZE DK_FREE <<<"$(_dk_df /)"
	DK_SIZE=${DK_SIZE:-0} DK_FREE=${DK_FREE:-0}
	if ((DK_SIZE <= DK_SMALL_DISK)); then DK_SMALL=1; else DK_SMALL=0; fi
	DK_FS=$(_dk_root_fs)
	DK_CTR=$(_dk_container)
	DK_VIRT=$(_dk_virt)
	DK_MEM=${QZOP_DK_MEM_KB:-$(_dk_meminfo MemTotal)}
	DK_SWAPKB=${QZOP_DK_SWAP_KB:-$(_dk_meminfo SwapTotal)}
	DK_JUSE=$(_dk_journal_usage)
	DK_APTB=$(_dk_apt_cache)
	sz=$(human_bytes "$DK_SIZE")
	DK_BEFORE=([free]=$DK_FREE [journal]=$DK_JUSE [apt]=$DK_APTB [swap]=$DK_SWAPKB [swappiness]=$(read_first_line /proc/sys/vm/swappiness 2>/dev/null || echo "?") [size]=$sz)
	return 0
}

_dk_plan_journal() {
	local adm
	if ! _dk_journald_active; then
		DK_JWHY="systemd-journald not running here: nothing to cap"
		return 0
	fi
	DK_JTARGET=$(dk_journal_target "$DK_SIZE")
	adm=$(dk_journal_existing "$QZOP_DK_ROOT")
	if [[ -n "$adm" ]] && (($(dk_bytes "$adm") <= $(dk_bytes "$DK_JTARGET"))); then
		DK_JWHY="admin cap SystemMaxUse=$adm is already <= $DK_JTARGET: kept"
		DK_JTARGET=$adm
	else
		DK_JWHY="root fs $(human_bytes "$DK_SIZE") $( ((DK_SMALL)) && echo "<=" || echo ">") 12 GiB -> SystemMaxUse=$DK_JTARGET${adm:+ (admin had $adm)}"
		local extra=""
		if [[ ! -d /var/log/journal ]]; then
			extra="RuntimeMaxUse=$DK_JTARGET"
			DK_JWHY+=", journal is volatile (/run): RuntimeMaxUse too"
		fi
		_dk_set_file "$DK_F_JOURNAL" "$(_dk_hdr "Evidence: $DK_JWHY.")
[Journal]
SystemMaxUse=$DK_JTARGET
${extra:+$extra
}MaxRetentionSec=7day"
		if _dk_differs "$DK_F_JOURNAL" "${DK_FILE[$DK_F_JOURNAL]}"; then
			DK_JOURNAL=1
			_dk_action "write $DK_F_JOURNAL (SystemMaxUse=$DK_JTARGET, MaxRetentionSec=7day), restart systemd-journald"
		fi
	fi
	# same slack as verify: the active journal file cannot be vacuumed
	if ((DK_JUSE > $(dk_bytes "$DK_JTARGET") * 125 / 100 + 8388608)); then
		DK_VACUUM=1
		_dk_action "journalctl --vacuum-size=$DK_JTARGET --vacuum-time=7d (journal is $(human_bytes "$DK_JUSE"))"
	fi
	return 0
}

_dk_plan_logrotate() {
	if ! have logrotate; then
		# minimal Ubuntu 26.04 images ship without it: every log would grow
		# until the disk is full
		if ! have apt-get || ! is_root; then
			_dk_note "logrotate is not installed: log rotation skipped (apt-get install logrotate)"
			return 0
		fi
		DK_LR_INSTALL=1
		_dk_action "install logrotate (apt-get, needrestart suspended: no service is restarted)"
	fi
	local -a others=() cands=()
	local f p pats su xmax xrot sz
	for f in /etc/logrotate.conf /etc/logrotate.d/*; do
		[[ -f "$f" && "${f##*/}" != qzop ]] && others+=("$f")
	done
	pats=$(dk_lr_patterns "${others[@]}")
	if ((DK_SMALL)); then xmax=20M xrot=2; else xmax=50M xrot=3; fi
	# qzop logs + the guardian audit trail (guardian.jsonl, appended with >>)
	cands=("$QZOP_LOG_DIR/*.log" "$QZOP_LOG_DIR/*.jsonl")
	if [[ -f "$DK_DNSMASQ_LOG" ]] || grep -qs "^log-facility=$DK_DNSMASQ_LOG" /etc/dnsmasq.d/99-qzop-dns.conf; then
		cands+=("$DK_DNSMASQ_LOG")
	fi
	while IFS= read -r p; do [[ -n "$p" ]] && cands+=("$p"); done < <(_dk_xray_logs)
	local body="" seen=" "
	for p in "${cands[@]}"; do
		[[ "$seen" == *" $p "* ]] && continue
		seen+="$p "
		if dk_lr_covered "$p" <<<"$pats"; then
			DK_LR_SKIPPED+=("$p")
			continue
		fi
		DK_LR_PATHS+=("$p")
		su=$(_dk_su_for "$p")
		case "$p" in
		"$QZOP_LOG_DIR"/* | "$DK_DNSMASQ_LOG") body+=$(dk_lr_block "$p" 5M 4 weekly "$su")$'\n' ;;
		*)
			body+=$(dk_lr_block "$p" "$xmax" "$xrot" daily "$su")$'\n'
			sz=$(stat -c %s -- "$p" 2>/dev/null || echo 0)
			if ((sz > $(dk_bytes "$xmax"))); then
				DK_BIG_LOGS+=("$p")
			fi
			;;
		esac
	done
	_dk_set_file "$DK_F_LOGROTATE" "$(_dk_hdr "copytruncate: xray keeps writing to the same open file descriptor (no reload needed)." \
		"maxsize rotates early on a busy node; root fs $(human_bytes "$DK_SIZE") -> xray logs keep $xrot x $xmax.")
$body"
	if _dk_differs "$DK_F_LOGROTATE" "${DK_FILE[$DK_F_LOGROTATE]}"; then
		DK_LR=1
		_dk_action "write $DK_F_LOGROTATE (${#DK_LR_PATHS[@]} path(s): ${DK_LR_PATHS[*]}), check with logrotate -d"
	fi
	if ((${#DK_BIG_LOGS[@]})); then
		DK_ROTATE_NOW=1
		_dk_action "rotate now (over maxsize): ${DK_BIG_LOGS[*]}"
	fi
	for p in "${DK_LR_SKIPPED[@]}"; do _dk_note "$p is already rotated by another logrotate file: left to it"; done
	[[ -n "$(_dk_lr_scheduled)" ]] || _dk_note "no logrotate.timer / cron.daily entry found: rotation only runs when logrotate is started"
	return 0
}

_dk_plan_apt() {
	((DK_NO_APT)) && return 0
	have apt-get || return 0
	if ((DK_APTB >= DK_APT_MIN)); then
		DK_APT=1
		_dk_action "apt-get clean ($(human_bytes "$DK_APTB") of downloaded packages; re-fetched on demand)"
	fi
	return 0
}

_dk_plan_swap() {
	local d why
	if ((DK_NO_SWAP)); then
		DK_SWAP_WHY="--no-swap"
		return 0
	fi
	# qzop's swapfile already in use: keep it (verify checks it)
	if awk -v f="$DK_SWAPFILE" '$1 == f { x = 1 } END { exit !x }' /proc/swaps 2>/dev/null; then
		DK_SWAP_WHY="$DK_SWAPFILE active"
		return 0
	fi
	read -r d why <<<"$(dk_swap_decision "$DK_CTR" "$DK_MEM" "$DK_SWAPKB" "$DK_FREE" "$DK_FS")"
	case "$why" in
	container-*) DK_SWAP_WHY="container (${why#container-}): swap belongs to the host, skipped" ;;
	swap-present) DK_SWAP_WHY="swap already configured ($(human_bytes $((DK_SWAPKB * 1024))))" ;;
	ram-sufficient) DK_SWAP_WHY="RAM $(human_bytes $((DK_MEM * 1024))) > 2 GiB: no swapfile needed" ;;
	low-free-space) DK_SWAP_WHY="only $(human_bytes "$DK_FREE") free (< 4 GiB): no swapfile" ;;
	fs-btrfs) DK_SWAP_WHY="root is btrfs (swapfile needs NOCOW and no snapshots): skipped" ;;
	fs-*) DK_SWAP_WHY="root filesystem '${why#fs-}' cannot hold a swapfile safely: skipped" ;;
	ok)
		DK_SWAP=1
		DK_SWAP_WHY="$DK_VIRT, RAM $(human_bytes $((DK_MEM * 1024))), no swap, $(human_bytes "$DK_FREE") free on $DK_FS"
		_dk_action "create $DK_SWAPFILE (${DK_SWAP_MB}M, 0600, mkswap, swapon), fstab line '$DK_FSTAB_TAG', vm.swappiness=$DK_SWAPPINESS"
		_dk_set_file "$DK_F_SYSCTL" "$(_dk_hdr "Evidence: $DK_SWAP_WHY." "Swap is an OOM safety net for tunnels, not working memory.")
vm.swappiness = $DK_SWAPPINESS"
		;;
	esac
	return 0
}

disk_backup_roots() {
	printf 'auto\t%s\t-\n' "$DK_F_STATE" "$DK_F_JOURNAL" "$DK_F_LOGROTATE" "$DK_F_SYSCTL" "$DK_F_FSTAB"
	# existence only: rollback swaps it off and removes it; never copied
	printf 'noclone\t%s\t-\n' "$DK_SWAPFILE"
}

disk_rollback_scope() {
	((DK_SWAP)) && printf 'sysctl\tvm.swappiness\n'
	return 0
}

disk_plan() {
	_dk_args "$@"
	audit_collect 1 >/dev/null # 3x-ui discovery: XRAY_CONFIG for the log paths
	_dk_reset
	_dk_evidence
	_dk_plan_journal
	_dk_plan_logrotate
	_dk_plan_apt
	_dk_plan_swap
	DK_PLANNED=1
	_dk_print_plan
	((${#DK_ACTIONS_L[@]})) && return 0
	return 10
}

_dk_print_plan() {
	local s
	printf '\n%s%s qzop %s - Phase 4 disk plan (%s)%s\n' "$C_BOLD" "$QZ_HR" "$QZOP_VERSION" "$QZ_MOD_MODE" "$C_RESET"
	printf '  %sEvidence%s / %s %s%s, %s free; RAM %s, swap %s; virt %s%s\n' "$C_BOLD" "$C_RESET" \
		"$(human_bytes "$DK_SIZE")" "$DK_FS" "$( ((DK_SMALL)) && echo " (small disk)")" "$(human_bytes "$DK_FREE")" \
		"$(human_bytes $((DK_MEM * 1024)))" "$(human_bytes $((DK_SWAPKB * 1024)))" "$DK_VIRT" \
		"$([[ $DK_CTR != none ]] && echo " (container: $DK_CTR)")"
	printf '           journal %s, apt cache %s\n' "$(human_bytes "$DK_JUSE")" "$(human_bytes "$DK_APTB")"
	printf '  %sjournald%s %s\n' "$C_BOLD" "$C_RESET" "${DK_JWHY:--}"
	printf '  %sswap%s     %s\n' "$C_BOLD" "$C_RESET" "${DK_SWAP_WHY:--}"
	printf '\n  %sActions%s\n' "$C_BOLD" "$C_RESET"
	if ((${#DK_ACTIONS_L[@]})); then
		for s in "${DK_ACTIONS_L[@]}"; do printf '  %s~%s %s\n' "$C_YELLOW" "$C_RESET" "$s"; done
	else
		printf '  %s= nothing: journald, logrotate, cache and swap already match the evidence%s\n' "$C_DIM" "$C_RESET"
	fi
	for s in "${DK_NOTES[@]}"; do printf '  %s! %s%s\n' "$C_DIM" "$s" "$C_RESET"; done
	return 0
}

# ===========================================================================
# Apply
# ===========================================================================
_dk_write() { # PATH [MODE]
	printf '%s\n' "${DK_FILE[$1]}" | qz_write_file "$(dk_path "$1")" "${2:-0644}"
}

_dk_apply_journal() {
	if ((DK_JOURNAL)); then
		_dk_write "$DK_F_JOURNAL"
		if ! qz_svc restart systemd-journald; then
			log_error "systemd-journald restart failed"
			return 1
		fi
		log_ok "journald: SystemMaxUse=$DK_JTARGET, MaxRetentionSec=7day (restarted)"
	fi
	if ((DK_VACUUM || DK_JOURNAL)); then
		# archive the active files first, so the vacuum can reach the cap
		run_to 30 journalctl --rotate >/dev/null 2>&1 || true
		if run_to 120 journalctl --vacuum-size="$DK_JTARGET" --vacuum-time=7d >/dev/null 2>&1; then
			log_ok "journal vacuumed: $(human_bytes "$DK_JUSE") -> $(human_bytes "$(_dk_journal_usage)")"
		else
			log_warn "journalctl --vacuum-size failed (the next journald rotation enforces the cap)"
		fi
	fi
	return 0
}

# The package is the one thing a rollback leaves behind (qzop never removes
# packages): a host with logrotate is no worse off. No network is no reason to
# fail the journald cap and the swapfile: the config waits for the package.
_dk_install_logrotate() {
	((DK_LR_INSTALL)) || return 0
	log_info "installing logrotate with apt-get ..."
	if ! qz_apt_install logrotate || ! { hash -r && have logrotate; }; then
		log_warn "logrotate could not be installed (no network / apt lock?): $DK_F_LOGROTATE is not written now; the next qzop --tune-disk tries again"
		DK_LR=0 DK_ROTATE_NOW=0
		return 0
	fi
	log_ok "logrotate installed"
	# the package brings its own stanzas: plan again against them
	DK_LR=0 DK_ROTATE_NOW=0 DK_LR_PATHS=() DK_LR_SKIPPED=() DK_BIG_LOGS=()
	_dk_plan_logrotate
	return 0
}

_dk_apply_logrotate() {
	_dk_install_logrotate
	((DK_LR || DK_ROTATE_NOW)) || return 0
	local out
	if ((DK_LR)); then
		_dk_write "$DK_F_LOGROTATE"
	fi
	if ! out=$(run_to 60 logrotate -d "$(dk_path "$DK_F_LOGROTATE")" 2>&1) || grep -q '^error:' <<<"$out"; then
		log_error "logrotate -d rejects $DK_F_LOGROTATE: $(grep -m1 '^error:' <<<"$out" || echo "rc != 0")"
		return 1
	fi
	log_ok "logrotate: $DK_F_LOGROTATE accepted (logrotate -d)"
	if ((DK_ROTATE_NOW)); then
		local before=0 after=0 p
		for p in "${DK_BIG_LOGS[@]}"; do before=$((before + $(stat -c %s -- "$p" 2>/dev/null || echo 0))); done
		run_to 300 logrotate "$(dk_path "$DK_F_LOGROTATE")" 2>/dev/null || log_warn "logrotate run reported an error"
		for p in "${DK_BIG_LOGS[@]}"; do after=$((after + $(stat -c %s -- "$p" 2>/dev/null || echo 0))); done
		log_ok "rotated now: ${DK_BIG_LOGS[*]} ($(human_bytes "$before") -> $(human_bytes "$after") live, older copies compressed)"
	fi
	return 0
}

_dk_apply_apt() {
	((DK_APT)) || return 0
	if run_to 120 apt-get clean >/dev/null 2>&1; then
		log_ok "apt-get clean: package cache $(human_bytes "$DK_APTB") -> $(human_bytes "$(_dk_apt_cache)")"
	else
		log_warn "apt-get clean did not run (dpkg/apt lock held?): skipped, nothing else depends on it"
	fi
	return 0
}

_dk_swap_cleanup() {
	run_to 120 swapoff -- "$DK_SWAPFILE" 2>/dev/null || true
	rm -f -- "$DK_SWAPFILE"
}

_dk_apply_swap() {
	((DK_SWAP)) || return 0
	local free fstab tmp
	read -r _ free <<<"$(_dk_df /)"
	if ((${free:-0} < DK_SWAP_MIN_FREE)); then
		log_warn "free space dropped below 4 GiB since the plan: swapfile skipped"
		return 0
	fi
	if [[ -e "$DK_SWAPFILE" ]]; then
		log_error "$DK_SWAPFILE exists but is not active swap: refusing to overwrite it"
		return 1
	fi
	log_info "writing $DK_SWAPFILE (${DK_SWAP_MB} MiB, low I/O priority) ..."
	# dd, not fallocate: preallocated extents count as holes on some fs/kernels
	if ! (umask 077 && run_to 600 nice -n 19 ionice -c 3 dd if=/dev/zero of="$DK_SWAPFILE" bs=1M count="$DK_SWAP_MB" conv=fsync status=none 2>/dev/null ||
		run_to 600 dd if=/dev/zero of="$DK_SWAPFILE" bs=1M count="$DK_SWAP_MB" conv=fsync status=none); then
		log_error "could not write $DK_SWAPFILE"
		rm -f -- "$DK_SWAPFILE"
		return 1
	fi
	chmod 600 -- "$DK_SWAPFILE"
	if ! run_to 60 mkswap -- "$DK_SWAPFILE" >/dev/null 2>&1 || ! run_to 60 swapon -- "$DK_SWAPFILE" 2>/dev/null; then
		log_error "mkswap/swapon refused $DK_SWAPFILE (filesystem or kernel restriction): removed again"
		_dk_swap_cleanup
		return 1
	fi
	log_ok "swap on: $DK_SWAPFILE ($(human_bytes $((DK_SWAP_MB * 1048576))))"
	fstab=$(dk_path "$DK_F_FSTAB")
	if ! grep -qF "$DK_SWAPFILE " "$fstab" 2>/dev/null; then
		tmp="${fstab%/*}/.fstab.qzop-tmp.$$"
		if [[ -f "$fstab" ]]; then cp -p -- "$fstab" "$tmp"; else : >"$tmp"; fi
		# a missing final newline would glue our line to the last entry
		[[ -s "$tmp" && -n "$(tail -c1 -- "$tmp")" ]] && printf '\n' >>"$tmp"
		dk_fstab_line >>"$tmp"
		mv -fT -- "$tmp" "$fstab"
		log_ok "$DK_F_FSTAB: swap line added ($DK_FSTAB_TAG)"
	fi
	_dk_write "$DK_F_SYSCTL"
	if printf '%s\n' "$DK_SWAPPINESS" >/proc/sys/vm/swappiness 2>/dev/null; then
		log_ok "vm.swappiness = $DK_SWAPPINESS (live + $DK_F_SYSCTL)"
	else
		log_warn "vm.swappiness is read-only here: applied at boot from $DK_F_SYSCTL"
	fi
	local c
	c=$(grep -lE '^[[:space:]]*vm\.swappiness[[:space:]]*=' /etc/sysctl.conf /etc/sysctl.d/*.conf 2>/dev/null | grep -v qzop || true)
	[[ -n "$c" ]] && log_warn "other sysctl files also set vm.swappiness (boot order decides): ${c//$'\n'/ }"
	return 0
}

_dk_write_state() {
	local f
	f=$(dk_path "$DK_F_STATE")
	mkdir -p -- "${f%/*}"
	{
		printf '# Generated by qzop %s (Phase 4) %(%Y-%m-%dT%H:%M:%S%z)T: before-values for --tune-disk --verify\n' "$QZOP_VERSION" -1
		printf 'free=%s\njournal=%s\napt=%s\nswap=%s\nswappiness=%s\njtarget=%s\nswapfile=%s\n' \
			"${DK_BEFORE[free]}" "${DK_BEFORE[journal]}" "${DK_BEFORE[apt]}" "${DK_BEFORE[swap]}" \
			"${DK_BEFORE[swappiness]}" "${DK_JTARGET:--}" "$( ((DK_SWAP)) && echo created || echo -)"
	} | qz_write_file "$f" 0644
}

disk_apply() {
	((DK_PLANNED)) || disk_plan "$@" || true
	_dk_apply_journal || return 1
	_dk_apply_logrotate || return 1
	_dk_apply_apt
	_dk_apply_swap || return 1
	# keep the first run's "before" values on re-runs
	if [[ ! -f "$(dk_path "$DK_F_STATE")" ]] || ((DK_SWAP)); then _dk_write_state; fi
	return 0
}

# ===========================================================================
# Verify (closed loop) + Before/After table
# ===========================================================================
_DK_FAIL=0 _DK_WARN=0
_dk_vrow() { # CHECK BEFORE AFTER STATUS [detail]
	local c=$C_GREEN
	case "$4" in
	FAIL)
		c=$C_RED
		_DK_FAIL=$((_DK_FAIL + 1))
		;;
	WARN)
		c=$C_YELLOW
		_DK_WARN=$((_DK_WARN + 1))
		;;
	SKIP | INFO) c=$C_DIM ;;
	esac
	printf '  %-26s %-14s %-24s %s%-4s%s %s\n' "${1:0:26}" "${2:0:14}" "${3:0:24}" "$c" "$4" "$C_RESET" "${5:-}"
}

_dk_hb() { if is_uint "${1:-}"; then human_bytes "$1"; else echo "${1:--}"; fi; }

disk_verify() {
	[[ "$QZ_MOD_MODE" == verify ]] && _dk_args "$@"
	_DK_FAIL=0 _DK_WARN=0
	local -A st=()
	local k v f
	f=$(dk_path "$DK_F_STATE")
	if [[ -r "$f" ]]; then
		while IFS='=' read -r k v; do [[ -n "$k" && "$k" != \#* ]] && st[$k]=$v; done <"$f"
	fi
	# in the same run, the plan's evidence is the "before"
	for k in free journal apt swap swappiness; do
		[[ -n "${DK_BEFORE[$k]:-}" ]] && st[$k]=${DK_BEFORE[$k]}
	done
	printf '\n%s%s qzop %s - Phase 4 disk verify%s\n' "$C_BOLD" "$QZ_HR" "$QZOP_VERSION" "$C_RESET"
	printf '  %s%-26s %-14s %-24s %-4s %s%s\n' "$C_BOLD" CHECK BEFORE "AFTER (live)" STAT DETAIL "$C_RESET"

	local free
	read -r _ free <<<"$(_dk_df /)"
	_dk_vrow "free space on /" "$(_dk_hb "${st[free]:-}")" "$(_dk_hb "$free")" OK \
		"$(is_uint "${st[free]:-}" && echo "$(((free - st[free]) / 1048576)) MiB")"

	# journald
	local jf use tgt live
	jf=$(dk_path "$DK_F_JOURNAL")
	if [[ -f "$jf" ]]; then
		tgt=$(sed -n 's/^SystemMaxUse=//p' "$jf" | tail -n1)
		if ! _dk_journald_active; then
			_dk_vrow "journald cap" "-" "$tgt (file)" SKIP "journald not running"
		else
			use=$(_dk_journal_usage)
			live=$(_dk_journal_max_live)
			if [[ -n "$live" ]] && (($(dk_bytes "$live") > $(dk_bytes "$tgt") * 105 / 100)); then
				_dk_vrow "journald cap" "default" "max $live" FAIL "journald did not load SystemMaxUse=$tgt"
			else
				_dk_vrow "journald cap" "default" "SystemMaxUse=$tgt" OK "${live:+journald reports max $live}"
			fi
			# vacuum cannot delete the active file: allow 25% + 8 MiB of slack
			if ((use <= $(dk_bytes "$tgt") * 125 / 100 + 8388608)); then
				_dk_vrow "journal usage" "$(_dk_hb "${st[journal]:-}")" "$(human_bytes "$use")" OK
			else
				_dk_vrow "journal usage" "$(_dk_hb "${st[journal]:-}")" "$(human_bytes "$use")" FAIL "over SystemMaxUse=$tgt"
			fi
		fi
	else
		_dk_vrow "journald cap" "-" "not managed" SKIP "${DK_JWHY:-}"
	fi

	# logrotate
	local lf out sched
	lf=$(dk_path "$DK_F_LOGROTATE")
	if [[ -f "$lf" ]] && have logrotate; then
		if out=$(run_to 60 logrotate -d "$lf" 2>&1) && ! grep -q '^error:' <<<"$out"; then
			_dk_vrow "logrotate -d qzop" "-" "valid" OK "$(grep -c '{' "$lf") stanza(s)"
		else
			_dk_vrow "logrotate -d qzop" "-" "rejected" FAIL "$(grep -m1 '^error:' <<<"$out" || true)"
		fi
		if [[ -f /etc/logrotate.conf ]]; then
			out=$(run_to 120 logrotate -d /etc/logrotate.conf 2>&1 || true)
			if grep -qiE '^error:.*(duplicate|qzop)' <<<"$out"; then
				_dk_vrow "logrotate (all files)" "-" "conflict" FAIL "$(grep -m1 -iE '^error:.*(duplicate|qzop)' <<<"$out")"
			else
				_dk_vrow "logrotate (all files)" "-" "no duplicate entries" OK
			fi
		fi
		sched=$(_dk_lr_scheduled)
		_dk_vrow "logrotate schedule" "-" "${sched:-none}" "$([[ -n $sched ]] && echo OK || echo WARN)"
		local p sz mx
		while read -r p mx; do
			[[ "$p" == /* && "$p" != *\** && -f "$p" ]] || continue
			sz=$(stat -c %s -- "$p" 2>/dev/null || echo 0)
			if ((sz > $(dk_bytes "$mx") * 2)); then
				_dk_vrow "  ${p##*/}" "-" "$(human_bytes "$sz")" WARN "over 2 x maxsize $mx: rotated at the next run"
			else
				_dk_vrow "  ${p##*/}" "-" "$(human_bytes "$sz")" OK "maxsize $mx"
			fi
		done < <(awk '/^\// { p = $1 } /maxsize/ { print p, $2 }' "$lf")
	elif [[ -f "$lf" ]]; then
		_dk_vrow "logrotate" "-" "not installed" WARN "$DK_F_LOGROTATE is inert"
	else
		_dk_vrow "logrotate" "-" "not managed" SKIP
	fi

	_dk_vrow "apt cache" "$(_dk_hb "${st[apt]:-}")" "$(human_bytes "$(_dk_apt_cache)")" INFO

	# swap
	if grep -qF "$DK_SWAPFILE " "$(dk_path "$DK_F_FSTAB")" 2>/dev/null || [[ -e "$DK_SWAPFILE" ]]; then
		if awk -v f="$DK_SWAPFILE" '$1 == f { x = 1 } END { exit !x }' /proc/swaps 2>/dev/null; then
			_dk_vrow "swap $DK_SWAPFILE" "$(_dk_hb "$((${st[swap]:-0} * 1024))")" "active" OK
		else
			_dk_vrow "swap $DK_SWAPFILE" "-" "not active" FAIL "swapon $DK_SWAPFILE"
		fi
		if grep -qF "$(dk_fstab_line)" "$(dk_path "$DK_F_FSTAB")" 2>/dev/null; then
			_dk_vrow "fstab ($DK_FSTAB_TAG)" "-" "present" OK
		else
			_dk_vrow "fstab ($DK_FSTAB_TAG)" "-" "missing" FAIL "swap would be gone after a reboot"
		fi
		v=$(read_first_line /proc/sys/vm/swappiness 2>/dev/null || echo "?")
		if [[ "$v" == "$DK_SWAPPINESS" ]]; then
			_dk_vrow "vm.swappiness" "${st[swappiness]:--}" "$v" OK
		else
			_dk_vrow "vm.swappiness" "${st[swappiness]:--}" "$v" FAIL "want $DK_SWAPPINESS"
		fi
	else
		_dk_vrow "swap" "-" "$(human_bytes $(($(_dk_meminfo SwapTotal) * 1024)))" SKIP "${DK_SWAP_WHY:-no qzop swapfile}"
	fi
	printf '\n'
	if ((_DK_FAIL)); then
		log_error "disk verify: $_DK_FAIL check(s) failed"
		return 1
	fi
	log_ok "disk verify: journald, logrotate and swap in effect ($_DK_WARN warning(s))"
	return 0
}

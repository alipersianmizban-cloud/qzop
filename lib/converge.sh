#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2034,SC2153,SC2154  # KZ_*, DZ_*, BT_*, DK_*, GD_*, QZ_*, RB_* are shared with lib/ and modules/
#
# qzop :: lib/converge.sh  -  one definition of "set up" for every host (v2.1)
# ---------------------------------------------------------------------------
#   qzop --converge [--dry-run] [--yes] [--skip LIST] [--verbose]
#
# install.sh, `qzop --update` and an admin all run this same function, so a
# new server and one that was updated for a year end up with the same setup.
#
#   1. every step plans, read-only, in converge mode (QZ_CONVERGE=1): only what
#      is missing or was written by an older qzop is planned; what an earlier
#      run measured and saved stays
#   2. nothing planned: nothing is written, no snapshot, no reload
#   3. otherwise ONE snapshot of everything the steps may touch, then step by
#      step: apply, verify live, SSH dead-man check. A step that fails is
#      undone alone (its own scope of that snapshot), the others go on
#   4. a table: ok | converged | skipped (why) | failed (why)
#
# Never, whatever the host looks like: restart or stop a Backhaul or rtun
# unit, change an MTU, write x-ui.db, touch sshd or its ports, or switch on an
# opt-in (--fast-boot, --lock-sysctl, --udp-rcvbuf, --rps-tun, --max-orphans,
# --nic-ring, --anti-flood, --force-xui-dns). An opt-in somebody chose stays as it is.
#
# Per host opt-out: QZOP_CONVERGE_SKIP=dns,disk in /etc/qzop/qzop.conf.
# Exit codes: 0 converged, 4 a step failed and was undone, 1 one could not be
# undone completely.
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_CONVERGE_LOADED:-}" ]] && return 0
_QZOP_CONVERGE_LOADED=1

# STEP (as shown and as in QZOP_CONVERGE_SKIP), in this order: the kernel file
# exists before the hook that reads it, DNS before what logs through it, and
# the guardian that watches all of it comes last. "hosts" follows DNS because
# systemd-resolved answers for the machine's own name: with the dnsmasq cache
# in its place, only /etc/hosts does.
CV_STEPS=(kernel dns hosts tunnels disk guardian)
# planned once more right before their turn, after what the others changed
CV_REPLAN=" hosts disk guardian "
declare -gA CV_MODULE=([kernel]=kernel [dns]=dns [tunnels]=backhaul [disk]=disk [guardian]=guardian)
: "${QZOP_CONVERGE_SKIP:=}"
: "${QZOP_CONVERGE_STATE:=/var/lib/qzop/converge.env}"

CV_TMP="" CV_PLANNING="" CV_VERBOSE=0 CV_HOST=""
declare -gA CV_NEED=() CV_SKIP=() CV_WHY=()
declare -ga CV_ROWS=() # STEP<TAB>NAME<TAB>ok|todo|skipped|failed|converged<TAB>DETAIL

converge_usage() {
	cat <<EOF_USAGE
qzop --converge [--dry-run] [--yes] [--skip LIST] [--verbose]

Brings this host to what qzop $QZOP_VERSION sets up by default. Only what is missing
or was written by an older qzop changes; measured values that are saved stay
(the --tune-* commands measure again). A host that has it all is not touched:
no snapshot, no write, no reload. install.sh and qzop --update run the same.

  --dry-run     show what would change and why; change nothing
  --yes         do not ask
  --skip LIST   leave out steps: $(IFS=,; echo "${CV_STEPS[*]}")
                for good: QZOP_CONVERGE_SKIP=dns,disk in $QZOP_CONFIG
  --verbose     also print each step's full plan and verify tables

Never restarts a tunnel, changes an MTU, writes x-ui.db, touches sshd or enables
an opt-in. Tunnel MTUs: qzop --tune-tunnels --dry-run.
Exit code: 0 converged, 4 a step failed and was undone (the rest is in place),
1 a step could not be undone completely.
EOF_USAGE
}

# ===========================================================================
# Bookkeeping
# ===========================================================================
_cv_cleanup() {
	# a planner that ended the process: its last words are in the capture file
	if [[ -n "$CV_PLANNING" && -s "$CV_TMP/$CV_PLANNING.plan" ]] && ((QZ_EXIT_RC != 0)); then
		tail -n 5 -- "$CV_TMP/$CV_PLANNING.plan" >&2
	fi
	[[ -z "$CV_TMP" || ! -d "$CV_TMP" ]] || rm -rf -- "$CV_TMP"
	return 0
}

_cv_row() { CV_ROWS+=("$1"$'\t'"$2"$'\t'"$3"$'\t'"${4//$'\t'/ }"); } # STEP NAME STATE DETAIL

# The rows of STEP get another state (only those that were to change), or go
_cv_rows_set() { # STEP STATE [DETAIL]
	local i st n s d
	for i in "${!CV_ROWS[@]}"; do
		IFS=$'\t' read -r st n s d <<<"${CV_ROWS[i]}"
		[[ "$st" == "$1" && "$s" == todo ]] || continue
		CV_ROWS[i]="$st"$'\t'"$n"$'\t'"$2"$'\t'"${3:-$d}"
	done
	return 0
}
_cv_rows_drop() { # STEP
	local i
	for i in "${!CV_ROWS[@]}"; do
		[[ "${CV_ROWS[i]%%$'\t'*}" == "$1" ]] && unset 'CV_ROWS[i]'
	done
	CV_ROWS=("${CV_ROWS[@]}")
	return 0
}
# How many rows are in STATE, or with "steps" how many steps have one
_cv_count() { # STATE [steps]
	((${#CV_ROWS[@]})) || {
		echo 0
		return 0
	}
	printf '%s\n' "${CV_ROWS[@]}" | awk -F'\t' -v s="$1" -v by="${2:-}" '
		$3 == s && !(by != "" && seen[$1]++) { n++ } END { print n + 0 }'
}

_cv_plain() { sed 's/\x1b\[[0-9;]*m//g'; }
# The changes a module's plan lists ("~" changed, "+" new)
_cv_changes() { _cv_plain <"$CV_TMP/$1.plan" | sed -n 's/^[[:space:]]*\([~+] .*\)$/\1/p'; } # STEP
_cv_last_error() { _cv_plain <"$1" | sed -n 's/^.*ERROR[[:space:]]*//p' | tail -n1; } # FILE

# "a, b, c and 2 more" of the arguments
_cv_short() {
	local n=$# out="" i=0 a
	for a in "$@"; do
		((++i > 3)) && break
		out+="${out:+, }$a"
	done
	((n <= 3)) || out+=" and $((n - 3)) more"
	printf '%s\n' "$out"
}

# ===========================================================================
# Planning: one function per step, in this process (what a module planned
# lives in its variables, and its apply runs from them in a subshell)
#   CV_NEED[STEP]=1  something is to be done
# ===========================================================================
_cv_margs() { # STEP -> the module's options, one per line
	case "$1" in
	dns) echo --keep-upstreams ;;
	tunnels) printf '%s\n' --no-mtu --no-idle-check ;;
	disk) echo --no-apt-clean ;;
	esac
}

# rc of the module's plan function (0 = there is work, 10 = none)
_cv_module_plan() { # STEP
	local rc=0
	local -a margs=()
	mapfile -t margs < <(_cv_margs "$1")
	CV_PLANNING=$1
	# not a subshell: the plan has to stay in this process
	"${CV_MODULE[$1]}_plan" "${margs[@]}" >"$CV_TMP/$1.plan" 2>&1 || rc=$?
	CV_PLANNING=""
	((!CV_VERBOSE)) || cat -- "$CV_TMP/$1.plan"
	return "$rc"
}

_cv_plan() { # STEP
	local rc=0
	CV_NEED[$1]=0
	_cv_rows_drop "$1"
	if [[ -n "${CV_SKIP[$1]:-}" ]]; then
		_cv_row "$1" "$1" skipped "${CV_SKIP[$1]}"
		return 0
	fi
	if [[ "$1" == hosts ]]; then
		_cv_plan_hosts
		return 0
	fi
	_cv_module_plan "$1" || rc=$?
	case "$rc" in
	0) CV_NEED[$1]=1 ;;
	10) ;;
	*)
		_cv_row "$1" "$1" failed "could not be planned: $(_cv_last_error "$CV_TMP/$1.plan")"
		return 0
		;;
	esac
	"_cv_rows_$1"
	# never "nothing to do" in the table while the module sees work
	if ((CV_NEED[$1])) && ! printf '%s\n' "${CV_ROWS[@]}" | awk -F'\t' -v s="$1" '$1 == s && $3 == "todo" { f = 1 } END { exit !f }'; then
		_cv_row "$1" "$1" todo "$(_cv_changes "$1" | head -n1 | sed 's/^[~+] //')"
	fi
	return 0
}

_cv_plan_hosts() {
	CV_HOST=""
	: >"$CV_TMP/hosts.plan"
	DZ_HOSTS="" DZ_HOSTS_NOTE="" DZ_SKIP_ALL="" DZ_ACTIONS_L=() DZ_NOTES=()
	_dz_plan_hosts
	if [[ -n "$DZ_HOSTS" ]]; then
		CV_HOST=$DZ_HOSTS CV_NEED[hosts]=1
		printf '  ~ %s\n' "${DZ_ACTIONS_L[@]}" >"$CV_TMP/hosts.plan"
		_cv_row hosts "/etc/hosts" todo "127.0.1.1 $(_dz_hosts_names "$CV_HOST")"
	elif [[ -n "$DZ_HOSTS_NOTE" ]]; then
		_cv_row hosts "/etc/hosts" skipped "$DZ_HOSTS_NOTE"
	elif ((CV_NEED[dns])); then
		_cv_row hosts "/etc/hosts" ok "$(_dz_hostname) resolves (checked again after the dns step)"
	else
		_cv_row hosts "/etc/hosts" ok "$(_dz_hostname) resolves"
	fi
	return 0
}

_cv_rows_kernel() {
	local k i n other fq=0 locked=0 d=ok why
	local -a keys=() files=()
	for k in "${KZ_KEYS[@]}"; do
		case "${KZ_STATE[$k]}" in
		change) keys+=("${k#net.}") ;;
		locked | ok-locked) locked=$((locked + 1)) ;;
		esac
	done
	for k in "${KZ_FILE_ORDER[@]}"; do
		if _kz_file_differs "$k" "${KZ_FILE[$k]}"; then files+=("${k##*/}"); fi
	done
	for i in "${!KZ_FQ_T[@]}"; do if _kz_fq_changes "$i"; then fq=$((fq + 1)); fi; done
	other=$((KZ_ACTIONS - fq - ${#keys[@]} - ${#files[@]}))
	if ((KZ_ACTIONS > fq)); then
		d=""
		((${#keys[@]})) && d+="settings: $(_cv_short "${keys[@]}")"
		((${#files[@]})) && d+="${d:+; }files: $(_cv_short "${files[@]}")"
		((other > 0)) && d+="${d:+; }$other live change(s) (queues, open files)"
		_cv_row kernel "kernel, limits" todo "$d"
	else
		_cv_row kernel "kernel, limits" ok "${#KZ_KEYS[@]} settings as saved$( ((locked)) && echo ", $locked of them the host's (container)")"
	fi
	[[ -z "$KZ_BUDGET_WHY" ]] || _cv_row kernel "softirq budget" ok "stays as it is: $KZ_BUDGET_WHY"
	[[ -z "$KZ_LOST" ]] || _cv_row kernel "/etc/sysctl.conf" warning "$KZ_LOST"
	while IFS= read -r i; do
		[[ -n "$i" ]] || continue
		n=$(ra_fq_nodes "$i" | ra_fq_min)
		if [[ -n "${KZ_FQ_T[$i]:-}" ]]; then
			why=${KZ_FQ_WHY[$i]%%;*}
			if _kz_fq_changes "$i"; then
				_cv_row kernel "fq limit $i" todo "${KZ_FQ_BEFORE[$i]} -> ${KZ_FQ_T[$i]}: $why"
			else
				_cv_row kernel "fq limit $i" ok "${KZ_FQ_T[$i]}, saved earlier"
			fi
		elif [[ -n "$n" ]]; then
			_cv_row kernel "fq limit $i" ok "no drops seen, limit stays $n"
		fi
	done < <(have tc && _kz_nics)
	return 0
}

_cv_rows_dns() {
	local a stale="off (Iran relays only)"
	if [[ -n "$DZ_SKIP_ALL" ]]; then
		_cv_row dns "DNS cache" skipped "$DZ_SKIP_ALL"
		return 0
	fi
	if ((DZ_STALE)); then stale="$DZ_STALE s"; elif ((DZ_IRAN)); then stale="off"; fi
	if ((CV_NEED[dns])); then
		a=${DZ_ACTIONS_L[0]:-}
		((${#DZ_ACTIONS_L[@]} < 2)) || a+=" and $((${#DZ_ACTIONS_L[@]} - 1)) more"
		_cv_row dns "DNS cache" todo "$a"
	else
		_cv_row dns "DNS cache" ok "upstreams ${DZ_PICKS[*]}, cache $DZ_CACHE, stale cache $stale"
	fi
	return 0
}

_cv_rows_tunnels() {
	local u n=0 d pid
	while IFS= read -r u; do
		[[ -n "$u" ]] || continue
		n=$((n + 1))
		pid=${BH[$u/pid]:-}
		d=""
		case "${BT_DROP[$u]:-}" in
		write)
			# "UNIT: start hook in ..." / "UNIT: drop-in ... (LimitNOFILE A -> B, start hook)"
			d=$(printf '%s\n' "${BT_ACTIONS_L[@]}" | grep -m1 -F "$u: " || true)
			if [[ "$d" == *": start hook in"* ]]; then
				d="start hook"
			elif [[ "${BT_NOFILE_BEFORE[$u]:-}" == "$BT_NOFILE" ]]; then
				d="drop-in (start hook, open files $BT_NOFILE)"
			else
				d="open files ${BT_NOFILE_BEFORE[$u]:-?} -> $BT_NOFILE"
				if ra_hook_wanted; then d+=", start hook"; fi
			fi
			;;
		masked*) _cv_row tunnels "${u%.service}" skipped "masked" && continue ;;
		esac
		if [[ -n "$pid" && " ${BT_LIVE_PIDS[*]} " == *" $pid "* ]]; then d+="${d:+, }running process: open files raised live"; fi
		if [[ -n "$d" ]]; then
			_cv_row tunnels "${u%.service}" todo "$d; no restart"
		else
			_cv_row tunnels "${u%.service}" ok "$(ra_hook_wanted && echo 'start hook, ')open files $BT_NOFILE"
		fi
	done < <(_bt_units)
	if ((n == 0)); then
		_cv_row tunnels "tunnels" skipped "no Backhaul service on this host"
		return 0
	fi
	((!BT_TPL_WRITE)) || _cv_row tunnels "$RA_TEMPLATE" todo "the unit the start hook runs"
	if ((BT_MSS_WRITE)); then
		_cv_row tunnels "MSS clamp" todo "$(bt_mss_describe "${BT_MSS_IFS[@]}")"
	elif ((BT_MSS_ON)); then
		_cv_row tunnels "MSS clamp" ok "$(bt_mss_describe "${BT_MSS_IFS[@]}")"
	else
		d=$(printf '%s\n' "${BT_NOTES[@]}" | sed -n 's/^MSS clamp (auto): //p' | head -n1)
		_cv_row tunnels "MSS clamp" skipped "${d:-no tunnel interface below mtu 1500}"
	fi
	return 0
}

_cv_rows_disk() {
	local code why
	if ((DK_JOURNAL)); then
		_cv_row disk "journal cap" todo "SystemMaxUse=$DK_JTARGET"
	elif [[ -n "${DK_FILE[$DK_F_JOURNAL]:-}" ]]; then
		_cv_row disk "journal cap" ok "SystemMaxUse=$DK_JTARGET"
	else
		_cv_row disk "journal cap" skipped "$DK_JWHY"
	fi
	if ((DK_LR || DK_LR_INSTALL)); then
		_cv_row disk "log rotation" todo "$( ((DK_LR_INSTALL)) && echo 'install logrotate, ')$DK_F_LOGROTATE: $(_cv_short "${DK_LR_PATHS[@]}")"
	elif have logrotate; then
		_cv_row disk "log rotation" ok "${#DK_LR_PATHS[@]} path(s) in $DK_F_LOGROTATE"
	else
		_cv_row disk "log rotation" skipped "logrotate is not installed (apt-get install logrotate)"
	fi
	IFS=$'\t' read -r code why <<<"$(dk_syslog_why)"
	if ((DK_SL)); then
		_cv_row disk "system log caps" todo "$(_cv_short "${DK_SL_FILES[@]}")"
	elif ((DK_SL_RM)); then
		_cv_row disk "system log caps" todo "removed: QZOP_SYSLOG_CAP=0"
	elif [[ "$code" == active ]]; then
		_cv_row disk "system log caps" ok "$why"
	else
		_cv_row disk "system log caps" skipped "$why"
	fi
	if ((DK_SWAP)); then
		_cv_row disk "swap" todo "$DK_SWAPFILE $DK_SWAP_MB MiB: $DK_SWAP_WHY"
	else
		case "$DK_SWAP_WHY" in
		container* | only* | root*) _cv_row disk "swap" skipped "$DK_SWAP_WHY" ;;
		*) _cv_row disk "swap" ok "$DK_SWAP_WHY" ;;
		esac
	fi
	return 0
}

_cv_rows_guardian() {
	if ! has_systemd; then
		_cv_row guardian "guardian" skipped "systemd is not running here (qzop --guardian-tick from cron works)"
	elif ((CV_NEED[guardian])); then
		_cv_row guardian "guardian" todo "$(_cv_short "${GD_ACTIONS_L[@]}")"
	else
		_cv_row guardian "guardian" ok "every $GD_INTERVAL min, logrotate every hour"
	fi
	return 0
}

# ===========================================================================
# What a step may touch: roots for the snapshot, scope for undoing it alone
# ===========================================================================
_cv_step_roots() { # STEP
	if [[ "$1" == hosts ]]; then
		printf 'auto\t%s\t-\n' "$DZ_F_HOSTS"
	else
		"${CV_MODULE[$1]}_backup_roots"
	fi
}
_cv_step_scope() { # STEP
	local r
	r=$(_cv_step_roots "$1") || return 1
	awk 'NF { print "root\t" $0 }' <<<"$r"
	case "$1" in
	kernel) kernel_rollback_scope ;;
	disk) printf 'sysctl\tvm.swappiness\n' ;;
	esac
	return 0
}

# ===========================================================================
# Apply and verify one step (in a subshell of converge_main)
# ===========================================================================
_cv_apply() { # STEP
	local step=$1 id=${CV_MODULE[$1]:-}
	local -a margs=()
	QZ_MOD_MODE=apply QZ_MOD_PARTIAL="" QZ_MOD_XUI_WRITTEN=0 QZOP_ASSUME_YES=1
	if [[ "$step" == hosts ]]; then
		DZ_HOSTS=$CV_HOST
		_dz_apply_hosts
		_dz_host_resolves "$CV_HOST" || {
			log_error "$CV_HOST still does not resolve"
			return 1
		}
	else
		mapfile -t margs < <(_cv_margs "$step")
		"${id}_apply" "${margs[@]}" || {
			log_error "apply failed"
			return 1
		}
		"${id}_verify" "${margs[@]}" || return 1
		if [[ -n "$QZ_MOD_PARTIAL" ]]; then
			log_error "$QZ_MOD_PARTIAL"
			return 1
		fi
	fi
	# test hook: prove that a step that fails its verify is undone alone
	if [[ " ${QZOP_TEST_FAIL_STEP:-} " == *" $step "* ]]; then
		log_error "QZOP_TEST_FAIL_STEP: simulating a verify failure"
		return 1
	fi
	return 0
}

# Why a step failed, in a few words, from its output
_cv_why() { # FILE
	local w
	w=$(_cv_plain <"$1" | awk '/ FAIL( |$)/ { sub(/^[[:space:]]+/, ""); gsub(/[[:space:]][[:space:]]+/, " "); r = $0 } END { print r }')
	[[ -n "$w" ]] || w=$(_cv_last_error "$1")
	printf '%s\n' "${w:-unknown, see $QZOP_LOG_DIR/qzop.log}" | cut -c1-160
}

# rc 0 done, 1 failed and undone, 2 failed and NOT undone
_cv_run_step() { # STEP SNAPSHOT
	local step=$1 snap=$2 rc=0 out="$CV_TMP/$1.out" why after
	if ((CV_VERBOSE)); then
		(
			qz_subshell_init
			_cv_apply "$step"
		) > >(tee -- "$out") 2>&1 || rc=$?
	else
		(
			qz_subshell_init
			_cv_apply "$step"
		) >"$out" 2>&1 || rc=$?
	fi
	((rc == 0)) || why=$(_cv_why "$out")
	# every step: sshd must still listen where it did
	if [[ -n "$GD_SSH0" ]]; then
		after=$(gd_ssh_ports)
		if ! gd_ssh_ok "$GD_SSH0" "$after"; then
			rc=1 why="SSH dead-man: port(s) $GD_SSH0 listened before, ${after:-none} now"
		fi
	fi
	((rc != 0)) || return 0
	CV_WHY[$step]=$why
	log_error "$step: $why"
	log_warn "$step: undoing this step only (snapshot $snap)"
	rc=0
	(
		qz_subshell_init
		QZOP_ASSUME_YES=1 RB_SCOPE_FILE="$CV_TMP/$step.scope" RB_INCLUDE_DB=0
		rollback_main "$snap"
	) >"$CV_TMP/$step.undo" 2>&1 || rc=$?
	((!CV_VERBOSE)) || cat -- "$CV_TMP/$step.undo"
	while IFS= read -r after; do
		[[ -z "$after" ]] || log_warn "$after was down after the rollback: started"
	done < <(gd_ssh_rescue)
	if ((rc != 0)); then
		log_error "$step: could not be undone completely: $(_cv_last_error "$CV_TMP/$step.undo")"
		return 2
	fi
	log_ok "$step: undone and verified, everything else stays"
	return 1
}

# ===========================================================================
# Output
# ===========================================================================
_cv_table() { # dry|run
	local r step name st d c label prev=""
	printf '\n  %s%-10s %-26s %-12s %s%s\n' "$C_BOLD" STEP WHAT RESULT DETAIL "$C_RESET"
	for step in "${CV_STEPS[@]}"; do
		for r in "${CV_ROWS[@]}"; do
			IFS=$'\t' read -r st name label d <<<"$r"
			[[ "$st" == "$step" ]] || continue
			c=$C_DIM
			case "$label" in
			todo) c=$C_YELLOW label="would change" ;;
			converged) c=$C_GREEN ;;
			failed) c=$C_RED ;;
			warning) c=$C_YELLOW ;;
			esac
			printf '  %-10s %-26s %s%-12s%s %s\n' "$([[ "$st" == "$prev" ]] || echo "$st")" "$name" "$c" "$label" "$C_RESET" "$d"
			prev=$st
		done
	done
	printf '\n'
	return 0
}

_cv_print_changes() {
	local step
	for step in "${CV_STEPS[@]}"; do
		((CV_NEED[$step])) || continue
		printf '\n  %s[%s]%s\n' "$C_BOLD" "$step" "$C_RESET"
		_cv_changes "$step" | sed 's/^/    /'
	done
	return 0
}

# Main PIDs of the tunnel services (read-only), to show that none restarted
_cv_tunnel_pids() {
	has_systemd || return 0
	run_to 10 systemctl show 'backhaul*.service' 'rtun*.service' -p Id -p MainPID --value 2>/dev/null |
		awk 'NF { a[n++] = $1 } END { for (i = 0; i + 1 < n; i += 2) print a[i], a[i + 1] }' | sort || true
}

# The record behind "converge" in the JSON documents and --status. Written only
# when it says something new: a run without a change leaves no trace.
_cv_record() { # RESULT SNAPSHOT
	local f=$QZOP_CONVERGE_STATE new old="" failed="" skipped="" s r
	for s in "${CV_STEPS[@]}"; do
		if [[ -n "${CV_SKIP[$s]:-}" ]]; then skipped+="${skipped:+,}$s"; fi
		for r in "${CV_ROWS[@]}"; do
			[[ "$r" == "$s"$'\t'*$'\t'failed$'\t'* ]] || continue
			failed+="${failed:+,}$s"
			break
		done
	done
	qz_load_install_info
	new=$(printf 'result=%s\nversion=%s\ncommit=%s\nfailed=%s\nskipped=%s\n' "$1" "$QZOP_VERSION" "$QZOP_COMMIT" "$failed" "$skipped")
	[[ -r "$f" ]] && old=$(grep -E '^(result|version|commit|failed|skipped)=' "$f" || true)
	[[ "$old" != "$new" || -n "$2" ]] || return 0
	[[ -n "$2" || ! -r "$f" ]] || set -- "$1" "$(sed -n 's/^snapshot=//p' "$f" | head -n1)"
	printf '%s\nat=%s\nsnapshot=%s\n' "$new" "$(date +%s)" "$2" | qz_write_file "$f" 0644 ||
		log_warn "could not record the result in $f"
	return 0
}

# CV_LAST[result|version|commit|failed|skipped|at|snapshot] of the last run
declare -gA CV_LAST=()
converge_last() {
	local k v
	CV_LAST=()
	[[ -r "$QZOP_CONVERGE_STATE" ]] || return 1
	while IFS='=' read -r k v; do
		[[ "$k" =~ ^[a-z]+$ ]] && CV_LAST[$k]=$v
	done <"$QZOP_CONVERGE_STATE"
	return 0
}

# ===========================================================================
_cv_skip_list() { # LIST WHY
	local s
	for s in ${1//,/ }; do
		[[ "$s" != backhaul ]] || s=tunnels
		if [[ " ${CV_STEPS[*]} " == *" $s "* ]]; then
			CV_SKIP[$s]=$2
		else
			log_warn "$2: no step named '$s' (there are: ${CV_STEPS[*]})"
		fi
	done
	return 0
}

converge_main() {
	local dry=0 step rc need=0 failed=0 stuck=0 snap="" pids0 pids1 roots any=0
	CV_ROWS=() CV_NEED=() CV_SKIP=() CV_WHY=() CV_VERBOSE=0
	_cv_skip_list "$QZOP_CONVERGE_SKIP" "off on this host: QZOP_CONVERGE_SKIP in $QZOP_CONFIG"
	while (($#)); do
		case "$1" in
		--dry-run | --plan) dry=1 ;;
		--yes | -y) QZOP_ASSUME_YES=1 ;;
		--verbose | -v) CV_VERBOSE=1 ;;
		--skip)
			shift
			[[ "${1:-}" =~ ^[a-z,]+$ ]] || die "--skip needs a list like dns,disk" 2
			_cv_skip_list "$1" "left out with --skip"
			;;
		-h | --help)
			converge_usage
			return 0
			;;
		*) die "--converge: unknown option $1 (see qzop --converge --help)" 2 ;;
		esac
		shift
	done
	require_root --converge
	detect_os
	if [[ "$QZOP_OS_ID" != ubuntu || ! "$QZOP_OS_VERSION_ID" =~ ^(24|26)\.04$ ]]; then
		log_error "--converge supports Ubuntu 24.04 and 26.04 only (this is $QZOP_OS_PRETTY): nothing was changed"
		return 2
	fi
	((dry)) || qz_enable_file_log
	qz_lock_acquire
	CV_TMP=$(mktemp -d)
	qz_on_exit _cv_cleanup
	QZ_CONVERGE=1 QZ_MOD_MODE="dry-run"

	printf '%sqzop %s --converge%s%s\n' "$C_BOLD" "$QZOP_VERSION" "$C_RESET" "$( ((dry)) && echo ' (dry run: nothing is changed)')"
	log_info "comparing this host with what qzop $QZOP_VERSION sets up (read-only; about 10 s, up to a minute on a busy server) ..."
	for step in "${CV_STEPS[@]}"; do
		_cv_plan "$step"
		need=$((need + CV_NEED[$step]))
	done
	failed=$(_cv_count failed steps)

	if ((need == 0)); then
		_cv_table
		((dry)) || _cv_record "$( ((failed)) && echo failed || echo ok)" ""
		if ((failed)); then
			log_error "$failed step(s) could not be planned (see the table); nothing was changed"
			return 4
		fi
		log_ok "already converged: nothing to do, nothing was written"
		return 0
	fi
	_cv_print_changes
	if ((dry)); then
		_cv_table
		log_info "dry run: nothing was changed. Do it with: qzop --converge"
		log_info "no tunnel is restarted; MTU, x-ui.db and opt-ins are never part of this"
		return 0
	fi
	printf '\n'
	qz_confirm "Make these changes (one snapshot first, no tunnel restart)?" || die "aborted by user" 1

	# --- one snapshot, with a scope per step ---------------------------------
	GD_SSH0=$(gd_ssh_ports)
	pids0=$(_cv_tunnel_pids)
	local -a run=()
	for step in "${CV_STEPS[@]}"; do
		[[ -z "${CV_SKIP[$step]:-}" ]] || continue
		((CV_NEED[$step])) || [[ "$CV_REPLAN" == *" $step "* ]] || continue
		_cv_step_scope "$step" >"$CV_TMP/$step.scope" || die "$step: could not list what it changes: nothing was changed"
		run+=("$step")
	done
	for step in "${run[@]}"; do cat -- "$CV_TMP/$step.scope"; done | awk '!s[$0]++' >"$CV_TMP/scope"
	roots="$CV_TMP/roots"
	{
		bk_collect_roots
		awk -F'\t' '$1 == "root" { printf "%s\t%s\t%s\n", $2, $3, $4 }' "$CV_TMP/scope"
	} >"$roots"
	if [[ -z "$(bk_list_ids)" ]]; then
		# The host before qzop ever changed it: a baseline, for --rollback
		# baseline and --uninstall --purge. No scope, and all modules' files.
		for step in "${CV_STEPS[@]}"; do _cv_step_roots "$step"; done >>"$roots"
		backup_create baseline:converge "$roots" >/dev/null
	else
		backup_create "converge:$QZOP_VERSION" "$roots" "$CV_TMP/scope" >/dev/null
	fi
	snap=$QZOP_LAST_SNAPSHOT

	# --- step by step ----------------------------------------------------------
	for step in "${run[@]}"; do
		if ((any)) && [[ "$CV_REPLAN" == *" $step "* ]]; then
			CV_NEED[dns]=0 # done or undone by now
			QZ_MOD_MODE="dry-run"
			_cv_plan "$step"
		fi
		((CV_NEED[$step])) || continue
		if ((stuck)); then
			_cv_rows_set "$step" skipped "not run: an earlier step could not be undone"
			continue
		fi
		log_info "$step ..."
		rc=0
		_cv_run_step "$step" "$snap" || rc=$?
		any=1
		case "$rc" in
		0)
			_cv_rows_set "$step" converged
			log_ok "$step: in place and verified live"
			;;
		1) _cv_rows_set "$step" failed "undone: ${CV_WHY[$step]}" ;;
		*)
			_cv_rows_set "$step" failed "NOT completely undone: ${CV_WHY[$step]}"
			stuck=1
			;;
		esac
	done
	failed=$(_cv_count failed steps)
	pids1=$(_cv_tunnel_pids)

	_cv_table
	if [[ -n "$pids0" && "$pids0" == "$pids1" ]]; then
		log_ok "tunnels: $(wc -l <<<"$pids0") service(s), same processes as before, none restarted"
	elif [[ -n "$pids0" ]]; then
		log_warn "a tunnel service started or stopped during this run (qzop did not do that): $(comm -13 <(printf '%s\n' "$pids0") <(printf '%s\n' "$pids1") | tr '\n' ' ')"
	fi
	log_info "undo all of it: qzop --rollback $snap"
	if ((stuck)); then
		_cv_record failed "$snap"
		log_error "a step could not be undone completely: check it, then qzop --rollback $snap"
		return 1
	fi
	if ((failed)); then
		_cv_record failed "$snap"
		log_error "converged in part: $failed step(s) failed and left nothing behind, the rest is in place and verified"
		return 4
	fi
	_cv_record ok "$snap"
	log_ok "converged: $(_cv_count converged) change(s) in place and verified"
	return 0
}

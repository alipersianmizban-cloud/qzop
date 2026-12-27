#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop :: lib/modules.sh
# ---------------------------------------------------------------------------
# Extension hooks for Phases 2-5.
#
# A module is a file in $QZOP_HOME/modules/NN-<id>.sh that calls
#   qz_module_register <id> <phase> <cli-flag> <status> "<title>"
# and defines these functions:
#   <id>_backup_roots   print extra capture roots ("auto|sqlite\t/path\tunit")
#   <id>_plan           read-only: derive changes from a fresh audit (M[]),
#                       print them, return 0 if there is something to do,
#                       10 if nothing to do
#   <id>_apply          perform the planned changes (snapshot already taken)
#   <id>_verify         prove the change took effect and services are healthy;
#                       non-zero triggers an automatic rollback
#
# Status "upcoming" modules are listed in --help and the menu but refuse to run.
# The generic runner below enforces: root -> lock -> plan -> confirm ->
# snapshot -> apply -> verify -> (auto-rollback on failure).
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_MODULES_LOADED:-}" ]] && return 0
_QZOP_MODULES_LOADED=1

declare -gA QZ_MOD_PHASE=() QZ_MOD_FLAG=() QZ_MOD_STATUS=() QZ_MOD_TITLE=()
declare -ga QZ_MOD_ORDER=()

qz_module_register() {
	local id=$1 phase=$2 flag=$3 status=$4 title=$5
	[[ "$id" =~ ^[a-z][a-z0-9_]*$ ]] || die "invalid module id: $id"
	QZ_MOD_PHASE[$id]=$phase
	QZ_MOD_FLAG[$id]=$flag
	QZ_MOD_STATUS[$id]=$status
	QZ_MOD_TITLE[$id]=$title
	QZ_MOD_ORDER+=("$id")
}

qz_modules_load() {
	local f
	for f in "$QZOP_HOME"/modules/[0-9][0-9]-*.sh; do
		[[ -f "$f" ]] || continue
		# shellcheck source=/dev/null
		source "$f"
	done
	return 0
}

# Module id for a CLI flag (e.g. --tune-kernel -> kernel).
qz_module_by_flag() {
	local id
	for id in "${QZ_MOD_ORDER[@]}"; do
		[[ "${QZ_MOD_FLAG[$id]}" == "$1" ]] && {
			printf '%s\n' "$id"
			return 0
		}
	done
	return 1
}

# Runner mode, visible to modules: apply | dry-run | verify
QZ_MOD_MODE=apply
# shellcheck disable=SC2034  # read by the modules
QZ_VERIFY_QUIET=0 # 1 = the guardian: it reads the FAIL rows, nobody the others

# 1 while lib/converge.sh plans and applies. The modules then only add what is
# missing or of an older qzop, and keep every value an earlier run saved:
# another RTT, another resolver benchmark or a busy minute is no reason to
# rewrite a file or restart a service on a host that has converged already.
# Measuring again is what the --tune-* commands are for.
# shellcheck disable=SC2034  # read by the modules
QZ_CONVERGE=0

# Set by a module during apply/verify, read by the runner:
#   QZ_MOD_PARTIAL       why a part of the change was reverted on its own while
#                        the rest stays (one tunnel of several)
#   QZ_MOD_XUI_WRITTEN   1 once the module has written x-ui.db: only then may
#                        the automatic rollback stop x-ui and restore the DB
QZ_MOD_PARTIAL="" QZ_MOD_XUI_WRITTEN=0

# Callers that drive the runner unattended (qzop-guardian, qzop --apply) set:
#   QZOP_RUN_RESULT_FILE  the runner writes one line there:
#                         noop | aborted | applied <snap> | failed
#                         rolledback <snap>       undone, verified
#                         rollback-failed <snap>  NOT (completely) undone
#                         partial <snap>          verified, but one part was
#                                                 put back by the module itself
#                                                 (QZ_MOD_PARTIAL says which)
#   QZ_POST_VERIFY_HOOK   a function run after a successful verify; non-zero
#                         rolls the change back like a failed verify (the SSH
#                         dead-man switch)
: "${QZOP_RUN_RESULT_FILE:=}"
QZ_POST_VERIFY_HOOK=""
_qz_run_result() {
	[[ -n "$QZOP_RUN_RESULT_FILE" ]] || return 0
	printf '%s\n' "$*" >"$QZOP_RUN_RESULT_FILE" 2>/dev/null || true
}

# A plan that ends with rc 10 may say why in QZ_MOD_NOOP: "refused" is not the
# same as "all is well"
QZ_MOD_NOOP=""
_qz_noop() {
	if [[ -n "$QZ_MOD_NOOP" ]]; then
		log_info "$1: $QZ_MOD_NOOP"
	else
		log_ok "$1: nothing to change (evidence says current settings are fine)"
	fi
}

# qz_module_run <id> [--dry-run|--plan] [--verify] [--yes] [module options...]
#   apply   (default) root -> lock -> plan -> confirm -> snapshot -> apply ->
#           verify -> auto-rollback of the module's own scope when apply or
#           verify fails (x-ui.db only if this run wrote it)
#   dry-run read-only: evidence + plan, nothing is written, no snapshot
#   verify  read-only: closed-loop check of what qzop persisted against the
#           live kernel/service state; rc 0 = in effect, 1 = drift
# shellcheck disable=SC2034  # QZOP_ASSUME_YES is consumed in lib/common.sh
qz_module_run() {
	local id=$1
	shift
	[[ -n "${QZ_MOD_PHASE[$id]:-}" ]] || die "unknown module: $id"
	if [[ "${QZ_MOD_STATUS[$id]}" != ready ]]; then
		log_warn "Phase ${QZ_MOD_PHASE[$id]} module '$id' (${QZ_MOD_TITLE[$id]}) is ${QZ_MOD_STATUS[$id]}: not available in qzop $QZOP_VERSION"
		log_info "Run 'qzop --audit' to see the evidence this module will act on."
		return 3
	fi
	local -a margs=()
	QZ_MOD_MODE=apply QZ_MOD_NOOP=""
	while (($#)); do
		case "$1" in
		--dry-run | --plan) QZ_MOD_MODE=dry-run ;;
		--verify | --check) QZ_MOD_MODE=verify ;;
		--yes | -y) QZOP_ASSUME_YES=1 ;; # read by qz_confirm (lib/common.sh)
		*) margs+=("$1") ;;
		esac
		shift
	done

	local rc=0
	case "$QZ_MOD_MODE" in
	verify)
		is_root || log_warn "not root: some live values may be unreadable"
		"${id}_verify" "${margs[@]}" || rc=$?
		return "$rc"
		;;
	dry-run)
		is_root || log_warn "not root: evidence will be partial (process maps, fd limits)"
		"${id}_plan" "${margs[@]}" || rc=$?
		case "$rc" in
		0) log_info "dry run: nothing was changed. Apply with: qzop ${QZ_MOD_FLAG[$id]} --yes" ;;
		10) _qz_noop "$id" ;;
		*) return "$rc" ;;
		esac
		return 0
		;;
	esac

	require_root "${QZ_MOD_FLAG[$id]}"
	qz_enable_file_log
	qz_lock_acquire

	_qz_run_result failed
	"${id}_plan" "${margs[@]}" || rc=$?
	if ((rc == 10)); then
		_qz_run_result noop
		_qz_noop "$id"
		return 0
	fi
	((rc == 0)) || die "$id: planning failed (rc=$rc)"
	if ! qz_confirm "Apply Phase ${QZ_MOD_PHASE[$id]} changes ($id)?"; then
		_qz_run_result aborted
		die "aborted by user" 1
	fi

	# Snapshot = discovered roots + module-specific roots, replayable on
	# rollback. The module's own roots (plus the sysctl keys / NIC settings of
	# its optional <id>_rollback_scope) are the rollback scope: see scope.tsv in
	# lib/backup.sh.
	local roots scope mroots
	roots=$(mktemp)
	scope=$(mktemp)
	_QZ_ROOTS_TMP=("$roots" "$scope")
	qz_on_exit "_qz_rm_roots_tmp"
	mroots=$("${id}_backup_roots") || die "$id: could not list what it changes: nothing was changed"
	{
		bk_collect_roots
		printf '%s\n' "$mroots"
	} >"$roots"
	{
		awk 'NF { print "root\t" $0 }' <<<"$mroots"
		if declare -F "${id}_rollback_scope" >/dev/null; then "${id}_rollback_scope"; fi
	} >"$scope" || die "$id: could not list what it changes: nothing was changed"
	backup_create "phase${QZ_MOD_PHASE[$id]}:$id" "$roots" "$scope" >/dev/null
	local snap=$QZOP_LAST_SNAPSHOT
	log_info "pre-change snapshot: $snap"

	rc=0
	QZ_MOD_PARTIAL="" QZ_MOD_XUI_WRITTEN=0
	"${id}_apply" "${margs[@]}" || rc=$?
	if ((rc == 0)); then
		"${id}_verify" "${margs[@]}" || rc=$?
		# Test hook (tests/smoke.sh): prove that a failed verify rolls back.
		if ((rc == 0)) && [[ "${QZOP_TEST_FAIL_VERIFY:-0}" == 1 ]]; then
			log_warn "QZOP_TEST_FAIL_VERIFY=1: simulating a verify failure"
			rc=1
		fi
		if ((rc == 0)) && [[ -n "$QZ_POST_VERIFY_HOOK" ]] && ! "$QZ_POST_VERIFY_HOOK" "$id"; then
			log_error "$id: post-verify check ($QZ_POST_VERIFY_HOOK) failed"
			rc=1
		fi
	else
		log_error "$id: apply step failed (rc=$rc)"
	fi
	if ((rc != 0)); then
		log_error "$id: apply/verify failed; rolling back to $snap automatically (only what $id changes)"
		local -a rbargs=("$snap")
		((QZ_MOD_XUI_WRITTEN)) && rbargs+=(--include-db)
		# recorded before the attempt: a rollback that dies half-way must not
		# be reported as done. The subshell keeps such a `die` from ending us.
		_qz_run_result rollback-failed "$snap"
		local rrc=0
		(
			qz_subshell_init
			QZOP_ASSUME_YES=1 rollback_main "${rbargs[@]}"
		) || rrc=$?
		if ((rrc == 0)); then
			_qz_run_result rolledback "$snap"
			log_warn "$id: not applied; the host is back to $snap (rolled back and verified)"
		else
			log_error "$id: the automatic rollback did NOT complete (rc=$rrc): check the errors above, then run qzop --rollback $snap"
		fi
		return 1
	fi
	if [[ -n "$QZ_MOD_PARTIAL" ]]; then
		_qz_run_result partial "$snap"
		log_warn "$id: applied in part: $QZ_MOD_PARTIAL. Everything else is verified and stays. Undo: qzop --rollback $snap"
		return 1
	fi
	_qz_run_result applied "$snap"
	log_ok "$id applied and verified. Undo any time with: qzop --rollback $snap"
	return 0
}

declare -ga _QZ_ROOTS_TMP=()
_qz_rm_roots_tmp() {
	((${#_QZ_ROOTS_TMP[@]})) && rm -f -- "${_QZ_ROOTS_TMP[@]}"
	return 0
}

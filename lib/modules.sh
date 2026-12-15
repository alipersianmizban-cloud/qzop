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

# Callers that drive the runner unattended (qzop-guardian, qzop --apply) set:
#   QZOP_RUN_RESULT_FILE  the runner writes one line there:
#                         noop | aborted | applied <snap> | rolledback <snap> | failed
#   QZ_POST_VERIFY_HOOK   a function run after a successful verify; non-zero
#                         rolls the change back like a failed verify (the SSH
#                         dead-man switch)
: "${QZOP_RUN_RESULT_FILE:=}"
QZ_POST_VERIFY_HOOK=""
_qz_run_result() {
	[[ -n "$QZOP_RUN_RESULT_FILE" ]] || return 0
	printf '%s\n' "$*" >"$QZOP_RUN_RESULT_FILE" 2>/dev/null || true
}

# qz_module_run <id> [--dry-run|--plan] [--verify] [--yes] [module options...]
#   apply   (default) root -> lock -> plan -> confirm -> snapshot -> apply ->
#           verify -> auto-rollback (incl. x-ui.db) when apply or verify fails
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
	QZ_MOD_MODE=apply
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
		10) log_ok "$id: nothing to change (evidence says current settings are fine)" ;;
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
		log_ok "$id: nothing to change (evidence says current settings are fine)"
		return 0
	fi
	((rc == 0)) || die "$id: planning failed (rc=$rc)"
	if ! qz_confirm "Apply Phase ${QZ_MOD_PHASE[$id]} changes ($id)?"; then
		_qz_run_result aborted
		die "aborted by user" 1
	fi

	# Snapshot = discovered roots + module-specific roots, replayable on rollback.
	local roots
	roots=$(mktemp)
	qz_on_exit "_qz_rm_roots_tmp"
	_QZ_ROOTS_TMP=$roots
	{
		bk_collect_roots
		"${id}_backup_roots" 2>/dev/null || true
	} >"$roots"
	backup_create "phase${QZ_MOD_PHASE[$id]}:$id" "$roots" >/dev/null
	local snap=$QZOP_LAST_SNAPSHOT
	log_info "pre-change snapshot: $snap"

	rc=0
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
		log_error "$id: apply/verify failed; rolling back to $snap automatically"
		# --include-db: a failed module may have patched x-ui.db (Phase 3)
		QZOP_ASSUME_YES=1 rollback_main "$snap" --include-db || true
		_qz_run_result rolledback "$snap"
		return 1
	fi
	_qz_run_result applied "$snap"
	log_ok "$id applied and verified. Undo any time with: qzop --rollback $snap"
	return 0
}

_QZ_ROOTS_TMP=""
_qz_rm_roots_tmp() {
	[[ -n "$_QZ_ROOTS_TMP" ]] && rm -f -- "$_QZ_ROOTS_TMP"
	return 0
}

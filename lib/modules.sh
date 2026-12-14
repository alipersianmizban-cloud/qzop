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

qz_module_run() {
	local id=$1
	shift
	[[ -n "${QZ_MOD_PHASE[$id]:-}" ]] || die "unknown module: $id"
	if [[ "${QZ_MOD_STATUS[$id]}" != ready ]]; then
		log_warn "Phase ${QZ_MOD_PHASE[$id]} module '$id' (${QZ_MOD_TITLE[$id]}) is ${QZ_MOD_STATUS[$id]}: not available in qzop $QZOP_VERSION"
		log_info "Run 'qzop --audit' to see the evidence this module will act on."
		return 3
	fi
	require_root "${QZ_MOD_FLAG[$id]}"
	qz_enable_file_log
	qz_lock_acquire

	local rc=0
	"${id}_plan" "$@" || rc=$?
	if ((rc == 10)); then
		log_ok "$id: nothing to change (evidence says current settings are fine)"
		return 0
	fi
	((rc == 0)) || die "$id: planning failed (rc=$rc)"
	qz_confirm "Apply Phase ${QZ_MOD_PHASE[$id]} changes ($id)?" || die "aborted by user" 1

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

	if ! "${id}_apply" "$@" || ! "${id}_verify" "$@"; then
		log_error "$id: apply/verify failed; rolling back to $snap automatically"
		# --include-db: a failed module may have patched x-ui.db (Phase 3)
		QZOP_ASSUME_YES=1 rollback_main "$snap" --include-db || true
		return 1
	fi
	log_ok "$id applied. Undo any time with: qzop --rollback $snap"
}

_QZ_ROOTS_TMP=""
_qz_rm_roots_tmp() {
	[[ -n "$_QZ_ROOTS_TMP" ]] && rm -f -- "$_QZ_ROOTS_TMP"
	return 0
}

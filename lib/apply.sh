#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2034  # runner globals set in subshells are read by lib/modules.sh
#
# qzop :: lib/apply.sh  —  `qzop --apply`: the whole pipeline in one run
# ---------------------------------------------------------------------------
#   baseline snapshot (live metrics, for `qzop --audit --compare`)
#   -> kernel -> dns -> backhaul -> disk -> guardian
#
# Every module keeps its own contract: fresh evidence -> plan -> confirm ->
# snapshot -> apply -> closed-loop verify -> automatic rollback on failure.
# A module that fails (or is declined) does not stop the next one: they are
# independent and each is rolled back on its own. One lock covers the run,
# so qzop-guardian never interleaves with it.
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_APPLY_LOADED:-}" ]] && return 0
_QZOP_APPLY_LOADED=1

QZ_APPLY_STEPS=(kernel dns backhaul disk guardian)

apply_usage() {
	cat <<EOF
Usage: qzop --apply [--yes] [--dry-run] [--detach] [--skip LIST] [--no-mss-clamp] [--no-baseline]

Runs the whole pipeline: baseline snapshot, then ${QZ_APPLY_STEPS[*]}.
  --yes          no prompts (idle tunnels are still never disabled unattended)
  --dry-run      every module's plan only; nothing is written
  --skip LIST    e.g. --skip backhaul,guardian
  TCP MSS is clamped automatically on tunnel interfaces with mtu < 1500
  (mtu-40 IPv4 / mtu-60 IPv6) when this host forwards traffic
  (nftables table inet qzop_mss; removed by --rollback)
  --mss-clamp    clamp even without forwarding evidence (explicit)
  --no-mss-clamp opt out: never add or change qzop's MSS clamp
  --no-baseline  do not record the metrics baseline snapshot
  --detach       run as a transient systemd unit (implies --yes) and follow
                 its output: an SSH drop cannot touch the run at all
                 (re-attach: journalctl -fu qzop-apply-<time>)
A plain run survives an SSH drop too: it finishes (verify or rollback) with
its output in /var/log/qzop/qzop.log.
Each module snapshots first and rolls its own changes back when its verify
fails (never another module's, never x-ui unless that run changed it).
Undo everything: qzop --rollback <baseline id printed at the end>
EOF
}

# _ap_args_for ID -> module arguments for this step (one per line)
_ap_args_for() {
	case "$1" in
	backhaul)
		case "$AP_MSS" in
		1) printf '%s\n' --mss-clamp ;;
		0) printf '%s\n' --no-mss-clamp ;;
		esac
		;;
	esac
	return 0
}

AP_MSS=auto

apply_main() {
	local dry=0 skip="" baseline=1 id rc res snap rf base="" detach=0
	local -a steps=() margs=() rows=() fwd=()
	while (($#)); do
		# everything but --detach is forwarded to a detached run, option
		# values included (--skip LIST)
		[[ "$1" == --detach ]] || fwd+=("$1")
		case "$1" in
		--detach) detach=1 ;;
		--yes | -y) QZOP_ASSUME_YES=1 ;;
		--dry-run | --plan) dry=1 ;;
		--skip)
			shift
			[[ "${1:-}" =~ ^[a-z,]+$ ]] || die "--skip needs a list like backhaul,guardian" 2
			skip=$1
			fwd+=("$1")
			;;
		--mss-clamp) AP_MSS=1 ;;
		--no-mss-clamp) AP_MSS=0 ;;
		--no-baseline) baseline=0 ;;
		-h | --help)
			apply_usage
			return 0
			;;
		*) die "--apply: unknown option $1 (see qzop --apply --help)" 2 ;;
		esac
		shift
	done
	if ((detach && !dry)); then
		_ap_detached "${fwd[@]}"
		return
	fi
	for id in "${QZ_APPLY_STEPS[@]}"; do
		[[ ",$skip," == *",$id,"* ]] && continue
		[[ "${QZ_MOD_STATUS[$id]:-}" == ready ]] || continue
		steps+=("$id")
	done
	((${#steps[@]})) || die "--apply: nothing left to run" 2

	if ((dry)); then
		for id in "${steps[@]}"; do
			printf '\n%s%s== [%s] %s (dry run) ==%s\n' "$C_BOLD" "$C_MAGENTA" "$id" "${QZ_MOD_TITLE[$id]}" "$C_RESET"
			mapfile -t margs < <(_ap_args_for "$id")
			rc=0
			(
				qz_subshell_init
				qz_module_run "$id" --dry-run "${margs[@]}"
			) || rc=$?
			rows+=("$id"$'\t'"$( ((rc == 0)) && echo planned || echo "plan failed (rc=$rc)")"$'\t'"-")
		done
		_ap_summary "" "${rows[@]}"
		log_info "dry run: nothing was changed. Apply with: qzop --apply --yes"
		return 0
	fi

	require_root --apply
	qz_enable_file_log
	qz_lock_acquire
	printf '%sqzop %s --apply%s: baseline -> %s\n' "$C_BOLD" "$QZOP_VERSION" "$C_RESET" "${steps[*]// / -> }"
	printf '  each module shows its plan, snapshots, verifies live and rolls itself back on failure\n'
	if [[ -n "${SSH_CONNECTION:-}" && -t 1 && -z "${TMUX:-}${STY:-}" && -z "${INVOCATION_ID:-}" ]]; then
		log_info "over SSH: a dropped connection does not stop this run (it finishes in /var/log/qzop/qzop.log); qzop --apply --detach is fully independent of the session"
	fi
	qz_confirm "Run the pipeline now?" || die "aborted by user" 1

	if ((baseline)); then
		log_info "recording the metrics baseline (live measurement before any change) ..."
		audit_collect 2 >/dev/null 2>&1 || true
		local roots
		roots=$(mktemp)
		# every module's own roots too, so that rolling back to the baseline
		# undoes the whole pipeline (files qzop creates later are removed)
		{
			bk_collect_roots
			for id in "${steps[@]}"; do "${id}_backup_roots" || true; done
		} >"$roots" 2>/dev/null || true
		if backup_create "baseline:apply" "$roots" >/dev/null; then
			base=$QZOP_LAST_SNAPSHOT
			log_ok "baseline $base (health score ${SCORE_TOTAL:-?})"
		else
			log_warn "baseline snapshot failed: continuing without it"
		fi
		rm -f -- "$roots"
	fi

	local failed=0
	for id in "${steps[@]}"; do
		printf '\n%s%s== [%s] %s ==%s\n' "$C_BOLD" "$C_MAGENTA" "$id" "${QZ_MOD_TITLE[$id]}" "$C_RESET"
		mapfile -t margs < <(_ap_args_for "$id")
		rf=$(mktemp)
		rc=0
		(
			qz_subshell_init
			# the module measures for itself: its snapshot must not carry the
			# baseline's (now stale) metrics
			QZ_AUDIT_DONE=0
			QZOP_RUN_RESULT_FILE=$rf
			qz_module_run "$id" "${margs[@]}"
		) || rc=$?
		res="" snap=""
		read -r res snap <"$rf" 2>/dev/null || true
		rm -f -- "$rf"
		if [[ -z "$res" ]]; then
			if ((rc == 0)); then res="done"; else res="failed (rc=$rc)"; fi
		fi
		case "$res" in
		applied | noop | done | aborted) : ;;
		*) failed=$((failed + 1)) ;;
		esac
		rows+=("$id"$'\t'"$res"$'\t'"${snap:--}")
		if [[ "$res" == rollback-failed ]]; then
			# an unknown state is no base for more changes
			log_error "$id could not be rolled back completely: the remaining steps are not run (see: qzop --rollback $snap)"
			break
		fi
	done
	_ap_summary "$base" "${rows[@]}"
	# a module that rolled itself back is a reported result, not a crash:
	# plain return codes (a bare ((failed == 0)) tripped the ERR trap)
	if ((failed > 0)); then
		return 1
	fi
	return 0
}

# `--apply --detach`: the pipeline runs as a transient systemd service (PID 1
# owns it, no terminal, no SIGHUP); this process only shows its journal and
# returns its exit status. Ctrl-C / an SSH drop end the viewer, not the run.
_ap_detached() { # forwarded args (without --detach)
	require_root --apply
	{ has_systemd && have systemd-run; } || die "--detach needs systemd (systemd-run): run qzop --apply --yes inside tmux/screen instead" 2
	local unit rc=0 jpid="" line
	# global flags are consumed before --apply sees its arguments, and the
	# detached run starts from a clean environment: pass on what was given
	local -a glob=()
	[[ "${QZOP_ROLE:-}" =~ ^(iran|kharej)$ ]] && glob+=(--role "$QZOP_ROLE")
	[[ "${QZOP_DEBUG:-0}" == 1 ]] && glob+=(--debug)
	unit="qzop-apply-$(date +%Y%m%d-%H%M%S)"
	log_info "starting $unit (re-attach any time: journalctl -fu $unit)"
	if have journalctl; then
		# show the unit's journal until systemd logs the unit's end
		# ("Deactivated successfully" / "Failed with result"): every line of
		# the run is shown even when journald lags behind the exit
		(
			while IFS= read -r line; do
				printf '%s\n' "$line"
				[[ "$line" == *"$unit.service: Deactivated successfully"* || "$line" == *"$unit.service: Failed with result"* ]] && break
			done < <(journalctl -q -f -o cat -u "$unit" --since now 2>/dev/null)
			kill "$!" 2>/dev/null || true
		) &
		jpid=$!
	fi
	# shellcheck disable=SC2153  # QZOP_HOME is set by the qzop entry point
	systemd-run --quiet --wait --collect --unit "$unit" --description "qzop --apply (detached)" \
		--setenv=NO_COLOR=1 --setenv=QZOP_ASSUME_YES=1 \
		"$QZOP_HOME/qzop" --apply --yes "${glob[@]}" "$@" || rc=$?
	if [[ -n "$jpid" ]]; then
		local i
		for ((i = 0; i < 100; i++)); do
			kill -0 "$jpid" 2>/dev/null || break
			sleep 0.1
		done
		kill "$jpid" 2>/dev/null || true
		wait "$jpid" 2>/dev/null || true
		# the follower of a viewer that timed out must not linger
		pkill -f -- "journalctl -q -f -o cat -u $unit" 2>/dev/null || true
	fi
	if ((rc == 0)); then log_ok "$unit finished"; else log_error "$unit ended with rc=$rc (journalctl -u $unit)"; fi
	return "$rc"
}

# _ap_summary BASELINE ROW... (row: id<TAB>result<TAB>snapshot)
_ap_summary() {
	local base=$1 r id res snap c
	shift
	printf '\n%s%-10s %-22s %s%s\n' "$C_BOLD" MODULE RESULT SNAPSHOT "$C_RESET"
	for r in "$@"; do
		IFS=$'\t' read -r id res snap <<<"$r"
		case "$res" in
		applied | planned) c=$C_GREEN ;;
		noop) c=$C_DIM res="no change needed" ;;
		aborted) c=$C_YELLOW res="declined" ;;
		partial) c=$C_YELLOW res="partial (see above)" ;;
		*) c=$C_RED ;;
		esac
		printf '%-10s %s%-22s%s %s\n' "$id" "$c" "$res" "$C_RESET" "$snap"
	done
	if [[ -n "$base" ]]; then
		printf '\nbaseline: %s\n' "$base"
		printf '  live dashboard     qzop --status\n'
		printf '  before vs after    qzop --audit --compare %s\n' "$base"
		printf '  undo everything    qzop --rollback %s\n' "$base"
	fi
	return 0
}

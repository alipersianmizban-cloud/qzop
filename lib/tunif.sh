#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop :: lib/tunif.sh  -  tunnel interfaces that are created again (v2.4.1)
# ---------------------------------------------------------------------------
# Read-only for the tunnels. A Backhaul process can lose its peer, delete its
# TUN and create it again without ending: its PID, systemd's restart counter and
# ActiveState stay as they are, while its users stall for seconds each time. The
# kernel gives every new interface a new index, so a tunnel whose interface has
# another index than at the last tick, in the same run of its unit, was rebuilt.
#
#   ti_look      compares with the last tick -> TI_HOUR TI_DAY TI_LAST TI_GONE
#   ti_save      keeps what ti_look found (the guardian, never a dry run)
#   ti_finding   finding backhaul_interface_recreated for one unit
#
# Per unit and per interface, looked up by their exact names. Not counted:
#   * a new run of the unit (a restart by hand, by systemd or by a reboot): its
#     history begins again, last_restart_unix and NRestarts tell about those;
#   * how far the index moved: other interfaces of the server (another tunnel,
#     xray's wg0) take numbers from the same sequence;
#   * an interface that another unit holds now.
# Two of them between two ticks look like one, so every number is "at least".
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_TUNIF_LOADED:-}" ]] && return 0
_QZOP_TUNIF_LOADED=1

TI_WARN=3    # times in an hour: it does not settle
TI_CRIT=6    # ... every ten minutes: what a restart loop does to its users
TI_KEEP=500  # times kept per interface: a day of ticks

# shellcheck disable=SC2034  # read by lib/telemetry.sh
declare -gA TI_HOUR=() TI_DAY=() # UNIT -> how often in the last hour, 24 h; unset = not known
declare -gA TI_LAST=()           # UNIT -> Unix time of the tick that saw the last one
declare -gA TI_GONE=()           # UNIT -> 1 = it runs, and its interface is not there now
TI_OLD="" TI_NEW=""

ti_file() { printf '%s/tunnel-ifaces.tsv\n' "${QZOP_GD_STATE_DIR:-/var/lib/qzop/guardian}"; }

# ti_look: needs BH[UNIT/start_us|pid|ifaces]. File: "# BOOT ID", then
# "UNIT<TAB>INTERFACE<TAB>START<TAB>INDEX|0 = gone<TAB>TIME,TIME,..."
ti_look() {
	local boot="" l="" id i st idx old ev e n up now=$EPOCHSECONDS f
	local -a t=()
	local -A had=() names=() own=() seen=() at=()
	TI_HOUR=() TI_DAY=() TI_LAST=() TI_GONE=() TI_OLD="" TI_NEW=""
	IFS= read -r boot 2>/dev/null </proc/sys/kernel/random/boot_id || true
	f=$(ti_file)
	{
		IFS= read -r l && TI_OLD=$l$'\n'
		# of another boot: indices and systemd's clock began again
		[[ "$l" == "# $boot" ]] && while IFS= read -r l; do
			TI_OLD+=$l$'\n'
			IFS=$'\t' read -r id i st idx ev <<<"$l"
			if [[ -z "$id" || -z "$i" ]] || ! is_uint "$st" || ! is_uint "$idx"; then continue; fi
			had[$id/$i]="$st $idx ${ev//,/ }"
			names[$id]+=" $i"
		done
	} 2>/dev/null <"$f" || true
	# systemctl did not answer: nothing is known about any run, forget nothing
	if [[ "${AUDIT_CUT:-}" == *systemctl* ]]; then
		TI_NEW=$TI_OLD
		return 0
	fi
	for id in "${BH_IDS[@]}"; do
		for i in ${BH[$id/ifaces]:-}; do [[ -n "${own[$i]:-}" ]] || own[$i]=$id; done
	done
	TI_NEW="# $boot"$'\n'
	for id in "${BH_IDS[@]}"; do
		st=${BH[$id/start_us]:-}
		# not running, or nothing to tell one run from the next
		if [[ "$id" != *.service || -z "${BH[$id/pid]:-}" ]] || ! is_uint "$st" || ((st == 0)); then continue; fi
		seen=() at=() up=0 n=0
		for i in ${BH[$id/ifaces]:-} ${names[$id]:-}; do
			[[ -z "${seen[$i]:-}" && "${own[$i]:-$id}" == "$id" ]] || continue
			seen[$i]=1 idx="" ev=""
			IFS= read -r idx 2>/dev/null <"$QZOP_SYS_NET/$i/ifindex" || true
			is_uint "$idx" || idx=0
			((idx == 0)) || up=1
			read -r -a t <<<"${had[$id/$i]:-}"
			if ((${#t[@]} >= 2)) && [[ "${t[0]}" == "$st" ]]; then
				n=1 old=${t[1]}
				# counted when it is found gone or changed; not again when it is back
				((old == 0 || old == idx)) || t+=("$now")
				((${#t[@]} - 2 <= TI_KEEP)) || t=("${t[@]:0:2}" "${t[@]: -TI_KEEP}")
				for e in "${t[@]:2}"; do
					is_uint "$e" || continue
					((e <= now)) || e=$now # the clock was set back
					((now - e < 86400)) || continue
					ev+=${ev:+,}$e
					at[$e]=1
				done
			elif ((idx == 0)); then
				continue # it never had this one in this run
			fi
			TI_NEW+=$id$'\t'$i$'\t'$st$'\t'$idx$'\t'$ev$'\n'
		done
		((n)) || continue # first seen now: nothing to compare with
		# shellcheck disable=SC2034  # as above
		TI_HOUR[$id]=0 TI_DAY[$id]=${#at[@]}
		((up)) || TI_GONE[$id]=1
		for e in "${!at[@]}"; do
			((now - e >= 3600)) || TI_HOUR[$id]=$((TI_HOUR[$id] + 1))
			((e <= ${TI_LAST[$id]:-0})) || TI_LAST[$id]=$e
		done
	done
	return 0
}

# The guardian's tick, after audit_collect. Written only when something changed.
ti_save() {
	[[ -n "$TI_NEW" && "$TI_NEW" != "$TI_OLD" ]] || return 0
	# no tunnel with an interface, and there was none before
	[[ -n "$TI_OLD" || "$TI_NEW" == *$'\t'* ]] || return 0
	printf '%s' "$TI_NEW" | qz_write_file "$(ti_file)" 0600 || true
	return 0
}

ti_text() { # UNIT -> "4 times in the last hour, missing right now"; nothing = nothing to say
	local n=${TI_HOUR[$1]:-0} often=once
	((n)) || return 0
	((n == 1)) || often="$n times"
	printf '%s in the last hour%s\n' "$often" "${TI_GONE[$1]:+, missing right now}"
}

ti_finding() { # UNIT "INTERFACE..."
	local id=$1 ifs=${2:-} n=${TI_HOUR[$1]:-0} sev=INFO pts=1 rec
	((n)) || return 0
	rec="Users of this tunnel stall each time. Look for packet loss on the way to its peer, then at 'journalctl -u $id'"
	if ((n >= TI_CRIT)); then
		sev=CRIT pts=6
	elif ((n >= TI_WARN)); then
		sev=WARN pts=4
	else
		rec="Nothing to do if it stays at that. $rec"
	fi
	finding backhaul_interface_recreated tunnels "$pts" "$sev" \
		"Backhaul $id recreated its interface${ifs:+ ${ifs// /,}} $(ti_text "$id"), without a restart of the service" "$rec" "audit" "$id"
}

#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop :: modules/25-nicring.sh  -  PHASE 2 (packet path), opt-in only
# vmxnet3 RX (and TX) ring sizes
# ---------------------------------------------------------------------------
# Evidence (nothing here is a template)              -> decision
#   driver vmxnet3, a real machine, an Iran relay     -> else refuse
#   packets lost for want of an RX descriptor in the
#   last hours ("pkts rx OOB", "rx buf alloc fail")   -> RX ring x 2 (--rx N)
#   the CPU of the losing queue is full               -> refuse: a larger ring
#                                                        only delays the loss
#   "ring full" rising AND --tx given                 -> TX ring x 2; without
#                                                        --tx the TX ring stays
#   RAM the new descriptors pin (queues x entries)    -> at most 10% of what is
#                                                        available, 256 MiB left;
#                                                        5% while allocations fail
#   free blocks of that size (/proc/buddyinfo)        -> four per queue, or refuse
#   RAM <= 2 GiB                                      -> not over 2048 by itself;
#                                                        --rx 4096 after a day at
#                                                        2048 that still loses
#
# Why this is not part of a --tune-kernel run: the driver resets the NIC to
# change a ring, and closes it when it cannot get the memory. On a remote server
# that is the SSH session too, and every tunnel. So:
#   1. a systemd timer that puts the old rings back is started BEFORE the change
#      and does not need this shell, this SSH session or qzop itself
#   2. right after it: link, rings, number of RX queues, what the driver logged,
#      addresses, routes, rules, gateway, sshd; any doubt = the old rings at once
#   3. then it decides by itself, within two minutes: the tunnels carry packets
#      again, no RX queue is dead, sshd answers, and somebody outside gets
#      through the NIC (the SSH connection this runs in, new connections of
#      others). All of it: kept, the timer stopped. Anything else, also a lost
#      session or a signal: the old rings at once. If qzop itself hangs or is
#      killed, the timer does it.
#      With --two-step nothing is written to /etc, and a reboot or the timer
#      undoes it, until `qzop --nic-ring --confirm` from a new SSH session
#   4. a kept size is set before the NIC comes up at boot; a unit of its own
#      goes back to the old size when the NIC then does not come up
# What 3 cannot know: whether the operator's own network lets a brand-new login
# through at that moment. Only somebody who logs in again proves that; a ring
# size has no part in it (no firewall rule, no address, no key changes).
# Never run by --converge, install.sh, --apply or the guardian: they are refused
# here too. `qzop --tune-kernel --nic-ring` is another name for `--nic-ring`.
#
# What the driver does (vmxnet3_ethtool.c / vmxnet3_drv.c, Linux 6.8 and 7.0),
# and why "ethtool -G" returning 0 proves nothing:
#   - no memory for the new size: falls back to 1024/512 and returns 0
#   - no memory for queue N > 0: goes on with N queues, returns 0; the others
#     come back only with a reboot
#   - no memory for the small-packet buffers of any queue: goes on without them
#   - a size set while the NIC is down is only stored, but if there is no memory
#     for it when the NIC comes up, it stays down
#
# Files:
#   /run/qzop-nicring-revert.sh, /run/qzop-nicring.state      while unconfirmed
#   /etc/udev/rules.d/99-qzop-nicring.rules                   once confirmed,
#   /etc/systemd/system/qzop-nicring-boot.service,            with its check
#   /etc/qzop/qzop-nicring-boot.sh                            at boot
#   /etc/qzop/qzop-nicring-failed.rules                       the rule, after a boot
#                                                             at which that failed
# ---------------------------------------------------------------------------
qz_module_register nicring 2 --nic-ring ready "Opt-in: vmxnet3 ring sizes, with a timer that undoes them unless confirmed"

: "${QZOP_NR_ROOT:=}"        # tests only: fake root for the files below
: "${QZOP_TEST_PROC:=/proc}" # tests only
: "${QZOP_TEST_SYSNET:=/sys/class/net}"
# tests only: how long --yes waits for the tunnels (s), looks at the queues
# (times 5 s), waits for somebody from outside (s)
: "${QZOP_TEST_NR_WAIT:=45 4 30}"
NR_F_RULE=/etc/udev/rules.d/99-qzop-nicring.rules
NR_F_BOOT=/etc/qzop/qzop-nicring-boot.sh
NR_F_BUNIT=/etc/systemd/system/qzop-nicring-boot.service
NR_F_SCRIPT=/run/qzop-nicring-revert.sh
NR_F_STATE=/run/qzop-nicring.state
NR_F_LOG=/run/qzop-nicring.log
NR_F_FAILED=/etc/qzop/qzop-nicring-failed.rules
NR_UNIT=qzop-nicring-revert
NR_BUF=2560       # bytes one RX descriptor pins: 2 KiB buffer, skb, descriptors, its data ring slot
NR_SMALL=2097152  # KiB of RAM up to which the ring does not go over NR_SMALL_MAX by itself
NR_SMALL_MAX=2048
NR_LEFT=20        # seconds before the timer at which it stops looking for a reason to keep the change
NR_PROVE=86400    # seconds at a confirmed size before the next one on such a host

nr_path() { printf '%s%s\n' "$QZOP_NR_ROOT" "$1"; }

# ===========================================================================
# Pure functions (tests/unit_nicq.sh)
# ===========================================================================
# nr_rings < ethtool -g -> "RX_NOW TX_NOW RX_MAX TX_MAX"
nr_rings() {
	awk '
		/^Pre-set maximums/ { s = 1 }
		/^Current hardware settings/ { s = 2 }
		$1 == "RX:" { rx[s] = $2 }
		$1 == "TX:" { tx[s] = $2 }
		END {
			if (rx[1] rx[2] tx[1] tx[2] !~ /^[0-9]+$/ || rx[2] == "" || tx[2] == "" || rx[1] == "" || tx[1] == "") exit 1
			print rx[2], tx[2], rx[1], tx[1]
		}'
}

# nr_target NOW MAX ASKED -> new size ("" = nothing to do). Doubling by
# default; an asked size is rounded down to a power of two the driver has.
nr_target() {
	local now=$1 max=$2 ask=${3:-} t=32
	((now > 0 && max > 0)) || return 0
	[[ -n "$ask" ]] || ask=$((now * 2))
	((ask > max)) && ask=$max
	while ((t * 2 <= ask)); do t=$((t * 2)); done
	((t > now)) && echo "$t"
	return 0
}

# nr_small_ok NEW NOW ASKED CONFIRMED_RX CHANGED_EPOCH EPOCH -> rc, the reason.
# For hosts with <= 2 GiB of RAM: one step at a time beyond NR_SMALL_MAX, and
# only from a size that has proved itself for a day.
nr_small_ok() {
	(($1 <= NR_SMALL_MAX)) && return 0
	if [[ -z "$3" ]]; then
		echo "$NR_SMALL_MAX is the most it takes by itself with 2 GiB of RAM or less (--rx $1 after a day at $NR_SMALL_MAX that still loses packets)"
		return 1
	fi
	if (($2 < NR_SMALL_MAX || ${4:-0} != $2 || ${5:-0} == 0)); then
		echo "with 2 GiB of RAM or less, $1 is a second step: first a confirmed $NR_SMALL_MAX"
		return 1
	fi
	if (($6 - $5 < NR_PROVE)); then
		echo "with 2 GiB of RAM or less, $1 needs a full day at $2 first ($((($6 - $5) / 3600)) h so far)"
		return 1
	fi
	return 0
}

# nr_ram_ok ADDED_ENTRIES QUEUES AVAIL_KB ALLOC_FAILING -> rc, prints the reason
nr_ram_ok() {
	local need=$(($1 * $2 * NR_BUF / 1024)) avail=$3 share=10
	(($4)) && share=5
	printf '%d MiB more for %d queue(s), %d MiB available' "$((need / 1024))" "$2" "$((avail / 1024))"
	((need * 100 <= avail * share && avail - need >= 262144))
}

# nr_contig_ok NEW_RX QUEUES < /proc/buddyinfo -> rc, prints the reason. The
# driver takes unbroken pieces; the largest is 128 bytes x entries per queue
# (256 KiB at 2048), the others together less than that. Four per queue = twice
# what it needs. "Movable" memory cannot be used for them.
nr_contig_ok() {
	awk -v kb="$(($1 / 8))" -v q="$2" '
		BEGIN { o = 0; while (4 * 2 ^ o < kb) o++ }
		$3 == "zone" && $4 ~ /^(DMA32|Normal)$/ { seen = 1; for (i = 5 + o; i <= NF; i++) n += $i * 2 ^ (i - 5 - o) }
		END {
			printf "%d free blocks of %d KiB, %d wanted", n, kb, 4 * q
			exit !(seen && n >= 4 * q)
		}'
}

# nr_loss_judge COLUMN IFACE DELTA WINDOW_S "BOOT EPOCH UPTIME VALUE" FILE [SINCE]
#   -> "raise|ok<TAB>evidence". Only what was lost lately counts: this window
# (one packet is a blip), or a stretch between two guardian ticks of the last
# 10 h. What was lost weeks ago is no reason to reset a NIC today.
nr_loss_judge() {
	local f=$6
	[[ -r "$f" ]] || f=/dev/null
	awk -v col="$1" -v ifc="$2" -v d="$3" -v win="$4" -v now="$5" -v since="${7:-0}" -v lim="$NQ_RATE" -v min="$NQ_MIN" -v recent="$NQ_RECENT" '
		BEGIN { split(now, n, " "); from = n[2] - recent; if (since > from) from = since; have = peak = lost = 0 }
		function step(e, q,   r) {
			if (have && q >= pq && e - pe < 60) return
			if (have && q >= pq) { r = (q - pq) / (e - pe); if (r > peak) peak = r; lost += q - pq; secs += e - pe }
			pe = e; pq = q; have = 1
		}
		NF >= 9 && $1 == n[1] && $4 == ifc && $2 + 0 >= from && $2 + 0 <= n[2] + 0 { step($2 + 0, $col + 0) }
		END {
			step(n[2] + 0, n[4] + 0)
			if (d < 0) d = 0
			w = (win > 0) ? d / win : 0
			s = ((d >= min && w >= lim) || peak >= lim) ? "raise" : "ok"
			l = secs ? sprintf("%.0f in the last %.1f h (at most %.1f/s)", lost, secs / 3600, peak) : "nothing older known yet"
			printf "%s\t%d in %d s now, %s, %.0f since the driver counts\n", s, d, win, l, n[4]
		}' "$f"
}

# nr_indir_custom QUEUES < ethtool -x -> rc 0 when somebody spread the RX hash
# by hand: the driver forgets that at every reset
nr_indir_custom() {
	awk -v q="$1" '
		/indirection table/ { t = 1; next }
		t && $1 ~ /^[0-9]+:$/ { b = $1 + 0; for (i = 2; i <= NF; i++) if ($i != (b + i - 2) % q) c = 1; next }
		t { t = 0 }
		END { exit !c }'
}

# What `ip` has to say about an interface, in a form it takes back. The same
# two filters are part of the script below.
NR_ROUTE_SED='s/ (linkdown|dead)//g; s/ expires [0-9]+sec//; s/ +$//'
NR_ROUTE_NOT='^(multicast|anycast|local|broadcast) |^fe80::| proto (ra|kernel)| table local'
nr_routes_clean() { sed -E "$NR_ROUTE_SED" | grep -vE "$NR_ROUTE_NOT" || true; }
nr_rules_clean() { sed -E 's/ \[detached\]//g; s/[[:space:]]+/ /g; s/ +$//'; }

# nr_addrs < ip -o addr show dev X -> "ADDRESS/LEN [peer P] [brd B] [scope S] ..."
# Not what the kernel makes itself (link-local, from router advertisements).
nr_addrs() {
	awk '
		$3 != "inet" && $3 != "inet6" { next }
		$3 == "inet6" && / (dynamic|temporary|mngtmpaddr)( |\\)/ { next }
		/ scope link/ { next }
		{
			l = $4
			for (i = 5; i <= NF; i++) {
				sub(/\\$/, "", $i)
				if ($i ~ /^(peer|brd|scope|metric)$/) l = l " " $i " " $(i + 1)
				else if ($i ~ /^(valid_lft|preferred_lft)$/ && $(i + 1) != "forever") { x = $(i + 1); sub(/sec$/, "", x); l = l " " $i " " x }
				else if (index($i, $2 ":") == 1) l = l " label " $i
				else if ($i == "noprefixroute") l = l " " $i
			}
			if ($3 == "inet6") l = l " nodad"
			gsub(/\\/, "", l)
			print l
		}'
}

# nr_revert_script DEV ETHTOOL RX TX ADDRS ROUTES4 ROUTES6 RULES4 RULES6
# Stands alone on purpose: it has to work when SSH, qzop and the process that
# wrote it are gone. The timer, --revert and --rollback all run this one.
#   (no argument)  rings, then link, addresses, routes and rules
#   net            the network part only
#   check          says what is missing, changes nothing
# Rings that are right already are left alone (no second reset). It is not done
# before the link is up: a driver that found no memory has closed the device and
# still tells the old ring sizes. rc 0 = all back, 2 = the link is up, but only
# with smaller rings than before, 1 = not back.
nr_revert_script() {
	printf '#!/bin/bash\n# Generated by qzop %s: puts the rings of %s back. Started by %s.timer\n# unless "qzop --nic-ring --confirm" stops it.\n' "$QZOP_VERSION" "$1" "$NR_UNIT"
	printf 'dev=%q ethtool=%q rx=%q tx=%q state=%q\nsys=%q vm=%q\n' "$1" "$2" "$3" "$4" "$(nr_path "$NR_F_STATE")" \
		"$QZOP_TEST_SYSNET/$1" "$QZOP_TEST_PROC/sys/vm"
	printf 'addrs=%q\nroutes4=%q\nroutes6=%q\nrules4=%q\nrules6=%q\n' "${5:-}" "${6:-}" "${7:-}" "${8:-}" "${9:-}"
	printf "clean() { sed -E '%s' | grep -vE '%s'; }\n" "$NR_ROUTE_SED" "$NR_ROUTE_NOT"
	cat <<'EOF'
mode=${1:-rings}
missing=0
say() {
	echo "qzop-nicring: $*"
	[ "$mode" = check ] || logger -t qzop-nicring -- "$*" 2>/dev/null || true
}
rings() { "$ethtool" -g "$dev" 2>/dev/null | awk '/^Current/ { c = 1 } c && $1 == "RX:" { r = $2 } c && $1 == "TX:" { t = $2 } END { print r, t }'; }
has_link() { [ "$(cat "$sys/carrier" 2>/dev/null)" = 1 ]; }
is_open() { [ $(($(cat "$sys/flags" 2>/dev/null || echo 0) & 1)) = 1 ]; }
# Opening the device needs the rings' memory in one piece. When there is none:
# make some, and at last ask for less. A small ring loses packets, no link
# loses the server.
bring_up() {
	local n i want=$rx waits=0
	for ((n = 1; n <= 40; n++)); do
		ip link set dev "$dev" up 2>/dev/null
		for ((i = 0; i < 10; i++)); do
			has_link && return 0
			# not open = no memory: do not wait for that
			is_open || break
			sleep 1
		done
		if is_open; then
			# open without a link for a minute: not for want of memory. The
			# kernel goes on by itself when the link comes
			waits=$((waits + 1))
			[ "$waits" -ge 6 ] && return 1
			continue
		fi
		say "$dev does not open with rx $want (attempt $n): freeing memory"
		sync
		echo 3 >"$vm/drop_caches"
		echo 1 >"$vm/compact_memory"
		if [ "$n" -ge 3 ] && [ "$want" -gt 128 ]; then
			want=$((want / 2))
			# the driver only stores this while the device is closed
			"$ethtool" -G "$dev" rx "$want" tx "$tx"
		fi
		sleep "$((n < 12 ? 1 : 10))"
	done 2>/dev/null
	return 1
}
# lost WHAT COMMAND...: put it back, or just say that it is missing
lost() {
	local what=$1
	shift
	missing=$((missing + 1))
	if [ "$mode" = check ]; then
		say "missing on $dev: $what"
	elif "$@" 2>/dev/null; then
		say "put back on $dev: $what"
	fi
}
put_addrs() {
	local have line
	have=$(ip -o addr show dev "$dev" 2>/dev/null)
	while IFS= read -r line; do
		[ -n "$line" ] || continue
		grep -qF -- " ${line%% *} " <<<"$have" && continue
		# shellcheck disable=SC2086  # words of `ip addr` output
		lost "address ${line%% *}" ip addr replace $line dev "$dev"
	done <<<"$addrs"
}
put_routes() { # 4|6 TEXT
	local have line
	have=$(ip "-$1" route show table all dev "$dev" 2>/dev/null | clean)
	while IFS= read -r line; do
		[ -n "$line" ] || continue
		grep -qxF -- "$line" <<<"$have" && continue
		# shellcheck disable=SC2086
		lost "route $line" ip "-$1" route replace $line dev "$dev"
	done <<<"$2"
}
put_rules() { # 4|6 TEXT
	local have line
	have=$(ip "-$1" rule show 2>/dev/null | sed -E 's/ \[detached\]//g; s/[[:space:]]+/ /g; s/ +$//')
	while IFS= read -r line; do
		[ -n "$line" ] || continue
		grep -qxF -- "$line" <<<"$have" && continue
		# shellcheck disable=SC2086
		lost "rule $line" ip "-$1" rule add pref "${line%%:*}" ${line#*:}
	done <<<"$2"
}
put_net() {
	put_addrs
	put_rules 4 "$rules4"
	put_rules 6 "$rules6"
	# a route may need another one first: what the first pass could not set
	put_routes 4 "$routes4"
	put_routes 6 "$routes6"
	[ "$mode" = check ] && return
	put_routes 4 "$routes4"
	put_routes 6 "$routes6"
}
if [ "$mode" = check ]; then
	put_net
	[ "$missing" -eq 0 ]
	exit
fi
# the timer and --revert at the same moment: one after the other
exec 9>"$state.lock"
flock -w 120 9 || say "another run is still at it"
if [ "$mode" = rings ] && [ "$(rings)" != "$rx $tx" ]; then
	say "putting the rings of $dev back to rx $rx, tx $tx"
	for _ in 1 2 3; do
		"$ethtool" -G "$dev" rx "$rx" tx "$tx"
		[ "$(rings)" = "$rx $tx" ] && break
		sleep 1
	done
	bring_up
	# the network manager of the host first: it may be putting them back itself
	sleep 1
fi
bring_up || say "$dev has no link"
put_net
if grep -q '^default' <<<"$routes4" && [ -z "$(ip -4 route show default)" ] && command -v networkctl >/dev/null; then
	networkctl reconfigure "$dev" 2>/dev/null
fi
[ "$mode" = net ] && exit 0
got=$(rings)
if has_link && [ "$got" = "$rx $tx" ]; then
	rm -f -- "$state" "$state.lock"
	say "$dev has rx $rx, tx $tx"
	exit 0
fi
if has_link && [ "${got%% *}" -lt "$rx" ]; then
	# no second try on a link that works
	rm -f -- "$state" "$state.lock"
	say "$dev is up, but only with rings $got: there was no memory for $rx $tx. They come back with a reboot"
	exit 2
fi
say "$dev has rings $got, wanted $rx $tx"
exit 1
EOF
}

# udev rule. Only on "add": the device is not running then, so the driver just
# stores the sizes. MAC + driver, not the name: a rename happens in the same
# event. The boot check starts with the device, so it needs no [Install].
# "before=" stays the last word: older versions read it there.
nr_rule() { # DEV DRIVER MAC RX TX SNAPSHOT BEFORE_TX BEFORE_RX ETHTOOL [CHANGED_EPOCH RX_QUEUES]
	printf '# Generated by qzop %s (qzop --nic-ring --confirm). Undo: qzop --nic-ring --revert\n' "$QZOP_VERSION"
	printf '# qzop-ring: dev=%s rx=%s tx=%s snapshot=%s at=%s rxq=%s before_tx=%s before=%s\n' "$1" "$4" "$5" "${6:--}" "${10:-0}" "${11:-0}" "$7" "$8"
	# shellcheck disable=SC2016  # $name is udev's
	printf 'ACTION=="add", SUBSYSTEM=="net", DRIVERS=="%s", ATTR{address}=="%s", RUN+="%s -G $name rx %s tx %s", TAG+="systemd", ENV{SYSTEMD_WANTS}+="%s"\n' \
		"$2" "$3" "$9" "$4" "$5" "${NR_F_BUNIT##*/}"
}

nr_boot_unit() {
	printf '# Generated by qzop %s (qzop --nic-ring --confirm), started by %s\n' "$QZOP_VERSION" "$NR_F_RULE"
	printf '[Unit]\nDescription=qzop: go back to the old NIC ring size if the NIC does not come up with the new one\n'
	printf 'ConditionPathExists=%s\n[Service]\nType=exec\nExecStart=/bin/bash %s\n' "$NR_F_RULE" "$NR_F_BOOT"
}

# nr_boot_script MAC ETHTOOL RX TX BEFORE_RX BEFORE_TX [WAIT_S]
nr_boot_script() {
	printf '#!/bin/bash\n# Generated by qzop %s, run by %s at boot.\n' "$QZOP_VERSION" "${NR_F_BUNIT##*/}"
	printf 'mac=%q ethtool=%q rx=%q tx=%q before_rx=%q before_tx=%q wait=%q rule=%q failed=%q\n' "$1" "$2" "$3" "$4" "$5" "$6" "${7:-60}" "$(nr_path "$NR_F_RULE")" "$(nr_path "$NR_F_FAILED")"
	cat <<'EOF'
say() {
	echo "qzop-nicring: $*"
	logger -t qzop-nicring -- "$*" 2>/dev/null || true
}
find_dev() {
	local d
	for d in /sys/class/net/*; do
		[ "$(cat "$d/address" 2>/dev/null)" = "$mac" ] || continue
		"$ethtool" -g "${d##*/}" >/dev/null 2>&1 && echo "${d##*/}" && return
	done
}
rings() { "$ethtool" -g "$1" 2>/dev/null | awk '/^Current/ { c = 1 } c && $1 == "RX:" { r = $2 } c && $1 == "TX:" { t = $2 } END { print r, t }'; }
# "carrier" can only be read while the interface is up
is_up() { [ -n "$dev" ] && [ "$(cat "/sys/class/net/$dev/carrier" 2>/dev/null)" = 1 ]; }
wait_up() { # SECONDS
	local i
	for ((i = 0; i <= $1; i++)); do
		dev=$(find_dev)
		if is_up; then
			say "$dev is up with rings $(rings "$dev") (wanted $rx $tx)"
			exit 0
		fi
		sleep 1
	done
}
dev=""
wait_up "$wait"
[ -n "$dev" ] || {
	say "no network interface with the address $mac"
	exit 0
}
# slow boot, or no memory for the rings? Only the second one fails here
ip link set dev "$dev" up && wait_up 10
say "$dev did not come up within $wait s with rx $rx, tx $tx: back to rx $before_rx, tx $before_tx, and no more at boot"
mv -f -- "$rule" "$failed"
udevadm control --reload 2>/dev/null
ip link set dev "$dev" down
"$ethtool" -G "$dev" rx "$before_rx" tx "$before_tx"
echo 1 >/proc/sys/vm/compact_memory
ip link set dev "$dev" up
sleep 2
command -v networkctl >/dev/null && networkctl reconfigure "$dev" 2>/dev/null
say "$dev has rings $(rings "$dev"), link $(cat "/sys/class/net/$dev/carrier" 2>/dev/null || echo down)"
EOF
}

# nr_unit_pids < systemctl show -p Id -p MainPID -> "UNIT PID" lines
nr_unit_pids() {
	awk -F= '
		function out() { if (u != "") print u, p; u = p = "" }
		/^Id=/ { u = $2 } /^MainPID=/ { p = $2 } /^$/ { out() } END { out() }'
}

# nr_meta KEY < rule or state file ("# qzop-ring: k=v k=v ...")
nr_meta() { sed -n 's/^# qzop-ring: //p' | tr ' ' '\n' | awk -F= -v k="$1" '$1 == k { print $2; exit }'; }

# nr_session PID -> what this command runs in: "ssh CLOCK_TICKS" (when that
# connection was made, since boot), "mux" (tmux/screen: no telling) or "other"
nr_session() {
	local p=$1 l c
	local -a f
	while is_uint "$p" && ((p > 1)); do
		{ IFS= read -r l <"$QZOP_TEST_PROC/$p/stat"; } 2>/dev/null || break
		c=${l#*(}
		c=${c%)*}
		read -r -a f <<<"${l##*) }"
		case "$c" in
		sshd | sshd-session | mosh-server)
			echo "ssh ${f[19]}"
			return 0
			;;
		tmux* | screen | SCREEN | zellij)
			echo mux
			return 0
			;;
		esac
		p=${f[1]}
	done
	echo other
}

# nr_ssh_pids PID -> the sshd processes above it, up to the first multiplexer
nr_ssh_pids() {
	local p=$1 l c
	local -a f found=()
	while is_uint "$p" && ((p > 1)); do
		{ IFS= read -r l <"$QZOP_TEST_PROC/$p/stat"; } 2>/dev/null || break
		c=${l#*(}
		c=${c%)*}
		read -r -a f <<<"${l##*) }"
		case "$c" in
		sshd | sshd-session) found+=("$p") ;;
		tmux* | screen | SCREEN | zellij) break ;;
		esac
		p=${f[1]}
	done
	echo "${found[*]}"
}

# nr_ssh_conn "PID ..." < ss -HOtnpi state established -> the connection one of
# them holds: "LOCAL PEER BYTES_ACKED UNACKED_SEGMENTS"
nr_ssh_conn() {
	awk -v pids=" $1 " '
		{
			s = $0; hit = 0
			while (match(s, /pid=[0-9]+/)) {
				if (index(pids, " " substr(s, RSTART + 4, RLENGTH - 4) " ")) hit = 1
				s = substr(s, RSTART + RLENGTH)
			}
			if (!hit) next
			a = u = 0
			for (i = 5; i <= NF; i++) {
				if ($i ~ /^bytes_acked:[0-9]+$/) a = substr($i, 13)
				if ($i ~ /^unacked:[0-9]+$/) u = substr($i, 9)
			}
			o = ($1 ~ /^[A-Z]/) # a column for the state, or none
			print $(3 + o), $(4 + o), a, u
			exit
		}'
}

# nr_host "[::ffff:192.0.2.1]:22" -> REPLY 192.0.2.1
nr_host() {
	REPLY=${1%:*}
	REPLY=${REPLY#[}
	REPLY=${REPLY%]}
	REPLY=${REPLY#::ffff:}
	REPLY=${REPLY%%%*}
}

# nr_inbound DEV < "@addr" (ip -o addr), "@listen" (ss -Htln), "@conn" (ss -Htn
# state established) -> "PEER PORT" of every connection that another machine
# opened to an address of DEV
nr_inbound() {
	awk -v dev="$1" '
		function port(a) { sub(/.*:/, "", a); return a }
		function host(a) { sub(/:[^:]*$/, "", a); gsub(/[][]/, "", a); sub(/^::ffff:/, "", a); sub(/%.*/, "", a); return a }
		/^@/ { sec = $1; next }
		{ o = ($1 ~ /^[A-Z]/) }
		sec == "@addr" { a = $4; sub(/\/.*/, "", a); own[a] = 1; if ($2 == dev) nic[a] = 1; next }
		sec == "@listen" { open[port($(3 + o))] = 1; next }
		sec == "@conn" && (host($(3 + o)) in nic) && !(host($(4 + o)) in own) && (port($(3 + o)) in open) { print $(4 + o), port($(3 + o)) }'
}
# nr_news BEFORE < NOW -> how many lines are new
nr_news() { grep -cvxFf <(printf '%s\n' "$1") || true; }

# nr_dead_queues < rows of W_NQ -> what is wrong with them, "" = nothing. A
# queue that is only idle is fine: a tunnel that connects again can land on
# another one. A dead one is full, so the NIC counts what it throws away.
nr_dead_queues() {
	awk '
		$4 > 0 { print "queue " $1 " finds no memory for its buffers"; next }
		$2 == 0 && $3 >= 5 { print "queue " $1 " receives nothing and loses " $3 " packets" }' | paste -sd, | sed 's/,/, /g'
}

# ===========================================================================
# Plan
# ===========================================================================
NR_AUTO=1 # 0 = --two-step
NR_IN0="" NR_IN_AT=0 # who was connected when the plan began, and when that was
NR_DEV="" NR_RX_ASK="" NR_TX=0 NR_TX_ASK="" NR_SECS=300
NR_DRV="" NR_RX=0 NR_TXN=0 NR_NEW_RX="" NR_NEW_TX="" NR_RXQ=0 NR_GW="" NR_GW_OK=0 NR_SSH="" NR_MARK="" NR_PLANNED=0
NR_WINDOW=5 # seconds the plan measures
NR_UNDO="sudo qzop --nic-ring --revert"
NR_KLOG_BAD='rx data ring will be disabled|Number of rx queues changed|failed to apply new sizes|failed to (re-)?(allocate|create|activate)|[Cc]losing it'

nicring_usage() {
	cat <<EOF
qzop --nic-ring [--dry-run] [--yes] [--rx N] [--tx [N]] [--dev IFACE] [--two-step] [--revert-after SECONDS]
qzop --nic-ring --confirm | --revert | --verify
(also: qzop --tune-kernel --nic-ring ..., qzop --tune-kernel --no-nic-ring = --revert)

  Doubles the RX ring of a vmxnet3 NIC on an Iran relay, only while the NIC
  loses packets for want of a free buffer ("pkts rx OOB"). Nothing else in qzop
  ever runs this by itself.

  One command: sudo qzop --nic-ring --yes
  It starts a timer that undoes the change, resets the NIC (1-2 s), and then
  looks for up to two minutes whether everything works again: link, rings, RX
  queues, the driver's log, addresses, routes, gateway, sshd, the tunnels'
  traffic, and somebody outside who gets through. If all of it does, the change
  is kept, also after a reboot. If anything does not, or this session is lost,
  the old rings come back at once. When it ends, one of the two has happened.

  --rx N               this size instead of twice the current one (at most the
                       driver's maximum). With 2 GiB of RAM or less, 4096 needs
                       a full day at a confirmed 2048 that still loses packets
  --tx [N]             the TX ring too, only while "ring full" rises
  --revert-after S     seconds until the old rings come back (default $NR_SECS,
                       60 to 3600)
  --auto-confirm       the same as --yes
  --two-step           do not decide: the old rings come back unless you run
                       --confirm in time
  --confirm            after --two-step: keep the new rings, also after a reboot.
                       Run it from a NEW SSH session: that proves the network
                       still lets you in, which no check from inside can
  --revert             the old rings now (also after --confirm)
  --verify             what is in effect, and the loss before and after

  The NIC is reset for a moment, and with it every tunnel on this server: choose
  a quiet hour. No service is restarted. The timer that undoes the change is
  started before the change and survives losing SSH.
EOF
}

_nr_args() {
	local two=0 auto=0
	while (($#)); do
		case "$1" in
		--rx)
			shift
			[[ "${1:-}" =~ ^[0-9]{1,5}$ ]] || die "--rx needs a number" 2
			NR_RX_ASK=$((10#$1))
			;;
		--tx)
			NR_TX=1
			if [[ "${2:-}" =~ ^[0-9]{1,5}$ ]]; then
				NR_TX_ASK=$((10#$2))
				shift
			fi
			;;
		--dev)
			shift
			NR_DEV=${1:-}
			[[ "$NR_DEV" =~ ^[A-Za-z0-9._-]{1,15}$ ]] || die "--dev needs an interface name" 2
			;;
		--revert-after)
			shift
			if ! [[ "${1:-}" =~ ^[0-9]{2,4}$ ]] || ((10#$1 < 60 || 10#$1 > 3600)); then
				die "--revert-after needs 60 to 3600 seconds" 2
			fi
			NR_SECS=$((10#$1))
			;;
		--two-step) NR_AUTO=0 two=1 ;;
		--auto-confirm)
			auto=1
			# shellcheck disable=SC2034  # read by qz_confirm
			QZOP_ASSUME_YES=1
			;;
		-h | --help)
			nicring_usage
			exit 0
			;;
		*) die "--nic-ring: unknown option $1 (it does not mix with other modules' options; see qzop --nic-ring --help)" 2 ;;
		esac
		shift
	done
	((!(two && auto))) || die "--two-step and --auto-confirm: one of them" 2
	return 0
}

_nr_driver() {
	local d
	d=$(run_to 5 ethtool -i "$1" 2>/dev/null | sed -n 's/^driver: *//p')
	printf '%s\n' "${d:-unknown}"
}
_nr_pending() { [[ -f "$(nr_path "$NR_F_STATE")" ]]; }
_nr_refuse() {
	log_warn "nic-ring: $*"
	# shellcheck disable=SC2034  # read by qz_module_run
	QZ_MOD_NOOP="nothing was changed, for the reason above"
	return 10
}
# A person decides about this, nobody else: --converge, --update, install.sh,
# --apply and the guardian all set one of these.
_nr_automatic() { ((QZ_CONVERGE)) || [[ -n "${QZOP_RUN_RESULT_FILE:-}${QZ_POST_VERIFY_HOOK:-}" ]]; }
# RX queues the driver runs now. Not /sys: that keeps the old number.
_nr_rxq() { run_to 5 ethtool -S "$1" 2>/dev/null | grep -c 'Rx Queue#' || true; }
_nr_contig() { # RX TX QUEUES -> rc, reason
	nr_contig_ok "$(($1 > $2 ? $1 : $2))" "$3" 2>/dev/null <"$QZOP_TEST_PROC/buddyinfo"
}

_nr_words() { # RX TX: what becomes of the rings
	local a="RX ring $NR_RX -> $1" b="TX ring $NR_TXN -> $2"
	[[ "$1" != "$NR_RX" ]] || a="RX ring stays $1"
	[[ "$2" != "$NR_TXN" ]] || b="TX ring stays $2"
	printf '%s, %s\n' "$a" "$b"
}

nicring_plan() {
	NR_DEV="" NR_RX_ASK="" NR_TX=0 NR_TX_ASK="" NR_PLANNED=0 NR_NEW_RX="" NR_NEW_TX="" NR_AUTO=1
	_nr_args "$@"
	if _nr_automatic; then
		_nr_refuse "never part of an automatic run"
		return
	fi
	audit_collect 2 >/dev/null
	[[ -n "$NR_DEV" ]] || NR_DEV=${DEFAULT_NIC:-}
	printf '\n%s%s qzop %s - NIC ring plan (%s)%s\n' "$C_BOLD" "$QZ_HR" "$QZOP_VERSION" "$QZ_MOD_MODE" "$C_RESET"
	if [[ -z "$NR_DEV" ]] || ! iface_exists "$NR_DEV"; then
		_nr_refuse "no network interface ${NR_DEV:-found}"
		return
	fi
	have ethtool || {
		_nr_refuse "ethtool is not installed (apt-get install ethtool)"
		return
	}
	NR_DRV=$(_nr_driver "$NR_DEV")
	if [[ " $QZOP_RING_DRIVERS " != *" $NR_DRV "* ]]; then
		_nr_refuse "$NR_DEV uses the driver $NR_DRV; this is only for vmxnet3"
		return
	fi
	if ! has_systemd || ! have systemd-run; then
		_nr_refuse "no systemd here: without its timer nothing would bring the old rings back"
		return
	fi
	if _nr_pending; then
		_nr_refuse "a change is waiting for you: sudo qzop --nic-ring --confirm (keep, from a new SSH session) or sudo qzop --nic-ring --revert (undo)"
		return
	fi
	if [[ -f "$(nr_path "$NR_F_FAILED")" ]]; then
		_nr_refuse "at a boot, $NR_DEV did not come up with $(nr_meta rx <"$(nr_path "$NR_F_FAILED")") RX descriptors. To try again all the same, first: rm $NR_F_FAILED"
		return
	fi
	if [[ "$(m_get role/detected)" != iran-relay || "$(m_get role/confidence)" == low ]]; then
		_nr_refuse "only for Iran relays; this server looks like: ${M[role/detected]:-unknown}, confidence ${M[role/confidence]:-none} (qzop --role iran --nic-ring if that is wrong)"
		return
	fi

	local r rxmax txmax q avail mem c0 c1 up3 v why oob af full af_up=0 rx_up=0 tx_up=0 reason rule at=0 krx=0 row
	r=$(run_to 5 ethtool -g "$NR_DEV" 2>/dev/null | nr_rings) || {
		_nr_refuse "the driver does not tell its ring sizes"
		return
	}
	read -r NR_RX NR_TXN rxmax txmax <<<"$r"
	rule=$(nr_path "$NR_F_RULE")
	if [[ -f "$rule" && "$(nr_meta dev <"$rule")" == "$NR_DEV" ]]; then
		at=$(nr_meta at <"$rule") krx=$(nr_meta rx <"$rule")
	fi

	# --- evidence ------------------------------------------------------------
	NR_IN0=$(_nr_inbound "$NR_DEV") NR_IN_AT=$EPOCHSECONDS
	c0=$(_kz_nic_now "$NR_DEV")
	nq_window 0 "$NR_DEV"
	sleep "$NR_WINDOW"
	nq_window 1
	c1=$(_kz_nic_now "$NR_DEV")
	read -r oob af full <<<"$c1"
	local -a a0=() a1=("$oob" "$af" "$full") names=("lost, no RX buffer (OOB)" "RX buffer allocation failed" "TX ring full (waits)")
	read -r -a a0 <<<"$c0"
	up3=$(_kz_now3)
	NR_RXQ=${#W_NQ[@]}
	((NR_RXQ)) || NR_RXQ=$(find "/sys/class/net/$NR_DEV/queues" -maxdepth 1 -name 'rx-*' 2>/dev/null | wc -l)
	((NR_RXQ)) || NR_RXQ=1
	printf '  %sEvidence%s %s (%s): RX ring %s of %s, TX ring %s of %s, %s RX queue(s)\n' "$C_BOLD" "$C_RESET" "$NR_DEV" "$NR_DRV" "$NR_RX" "$rxmax" "$NR_TXN" "$txmax" "$NR_RXQ"
	for q in 0 1 2; do
		IFS=$'\t' read -r v why <<<"$(nr_loss_judge "$((q + 7))" "$NR_DEV" "$((a1[q] - a0[q]))" "$NR_WINDOW" "$up3 ${a1[q]}" "$(kz_net_file)" "${at:-0}")"
		printf '           %-28s %s%s\n' "${names[q]}:" "$why" "$([[ "$v" == raise ]] && echo "  <- counts")"
		if [[ "$v" == raise ]]; then
			case "$q" in 0) rx_up=1 ;; 1) af_up=1 ;; 2) tx_up=1 ;; esac
		fi
	done
	for row in "${W_NQ[@]}"; do printf '           %s\n' "$(nq_line "$row")"; done
	if ((rx_up)); then
		if [[ "$NQ_VERDICT" == none || "$NQ_VERDICT" == - || -z "$NQ_VERDICT" ]]; then
			printf '  %s! which queue loses them is not known: none does right now%s\n' "$C_DIM" "$C_RESET"
		else
			printf '  %s! queue %s loses most of them: %s%s\n' "$C_DIM" "$NQ_HOT" "$(nq_text "$NQ_VERDICT")" "$C_RESET"
		fi
	fi

	# --- decision ------------------------------------------------------------
	((rx_up)) && NR_NEW_RX=$(nr_target "$NR_RX" "$rxmax" "$NR_RX_ASK") || NR_NEW_RX=""
	if ((NR_TX && tx_up)); then
		NR_NEW_TX=$(nr_target "$NR_TXN" "$txmax" "$NR_TX_ASK")
	elif ((NR_TX)); then
		printf '  %s! --tx: "ring full" is not rising, the TX ring stays%s\n' "$C_DIM" "$C_RESET"
	elif ((tx_up)); then
		printf '  %s! "ring full" rises too: --tx would double the TX ring (measure RX alone first)%s\n' "$C_DIM" "$C_RESET"
	fi
	if [[ -z "$NR_NEW_RX$NR_NEW_TX" ]]; then
		if ((rx_up)); then why="the ring is at that size or at the driver's maximum"
		elif ((af_up)); then why="receive buffers could not be allocated: a larger ring needs more memory, not less"
		else why="the NIC is not running out of buffers"; fi
		printf '  %s= nothing: %s%s\n' "$C_DIM" "$why" "$C_RESET"
		return 10
	fi
	if [[ -n "$NR_NEW_RX" && "$NQ_VERDICT" == rps ]]; then
		_nr_refuse "the CPU of queue $NQ_HOT has no time left: a larger ring would only lose the packets a moment later"
		return
	fi
	mem=$(awk '/^MemTotal:/ { print $2 }' "$QZOP_TEST_PROC/meminfo")
	avail=$(awk '/^MemAvailable:/ { print $2 }' "$QZOP_TEST_PROC/meminfo")
	if ((${mem:-0} <= NR_SMALL)) && [[ -n "$NR_NEW_RX" ]] &&
		! reason=$(nr_small_ok "$NR_NEW_RX" "$NR_RX" "$NR_RX_ASK" "${krx:-0}" "${at:-0}" "$EPOCHSECONDS"); then
		_nr_refuse "$reason"
		return
	fi
	# a TX descriptor pins less than an RX one, its data ring slot is as large
	r=$((${NR_NEW_RX:-$NR_RX} - NR_RX + (${NR_NEW_TX:-$NR_TXN} - NR_TXN) / 8))
	if ! reason=$(nr_ram_ok "$r" "$NR_RXQ" "${avail:-0}" "$af_up"); then
		_nr_refuse "not enough RAM: $reason"
		return
	fi
	printf '           RAM: %s\n' "$reason"
	if ! reason=$(_nr_contig "${NR_NEW_RX:-0}" "${NR_NEW_TX:-0}" "$NR_RXQ"); then
		_nr_refuse "the memory is too fragmented for these rings now: $reason. The driver would run with fewer queues. Later, or after a reboot"
		return
	fi
	printf '           unbroken memory: %s\n' "$reason"
	if run_to 5 ethtool -x "$NR_DEV" 2>/dev/null | nr_indir_custom "$NR_RXQ"; then
		_nr_refuse "somebody spread the RX queues of $NR_DEV by hand (ethtool -X), and the driver forgets that at every reset"
		return
	fi

	printf '\n  %sActions%s\n' "$C_BOLD" "$C_RESET"
	printf '  %s~%s start a timer that puts rx %s, tx %s back in %s s, whatever happens to this session\n' "$C_YELLOW" "$C_RESET" "$NR_RX" "$NR_TXN" "$NR_SECS"
	printf '  %s~%s %s: %s (the driver resets the NIC for a moment: every tunnel here feels it)\n' "$C_YELLOW" "$C_RESET" "$NR_DEV" \
		"$(_nr_words "${NR_NEW_RX:-$NR_RX}" "${NR_NEW_TX:-$NR_TXN}")"
	printf '  %s~%s check link, rings, RX queues, the driver'\''s log, addresses, routes, gateway and sshd; undo at once if one is wrong\n' "$C_YELLOW" "$C_RESET"
	if ((NR_AUTO)); then
		printf '  %s~%s then, for up to two minutes: the tunnels carry packets again, no RX queue is dead, sshd answers, somebody outside gets through\n' "$C_YELLOW" "$C_RESET"
		printf '      all of it: kept, also after a reboot, and the timer is stopped. Anything else: the old rings at once\n'
	else
		printf '  %s! kept only after: sudo qzop --nic-ring --confirm (from a new SSH session)%s\n' "$C_DIM" "$C_RESET"
	fi
	printf '  %s! undo, any time: %s%s\n' "$C_DIM" "$NR_UNDO" "$C_RESET"
	NR_PLANNED=1
	return 0
}

nicring_backup_roots() { printf 'auto\t%s\t-\n' "$NR_F_RULE" "$NR_F_BOOT" "$NR_F_BUNIT" "$NR_F_FAILED"; }
nicring_rollback_scope() { printf 'netdev\tring\t%s\n' "$NR_DEV"; }

# ===========================================================================
# Apply
# ===========================================================================
_nr_write_script() { # DEV RX TX: with the network of this moment
	local s et
	s=$(nr_path "$NR_F_SCRIPT")
	et=$(command -v ethtool)
	mkdir -p -- "${s%/*}"
	nr_revert_script "$1" "$et" "$2" "$3" \
		"$(run_to 5 ip -o addr show dev "$1" 2>/dev/null | nr_addrs)" \
		"$(run_to 5 ip -4 route show table all dev "$1" 2>/dev/null | nr_routes_clean)" \
		"$(run_to 5 ip -6 route show table all dev "$1" 2>/dev/null | nr_routes_clean)" \
		"$(run_to 5 ip -4 rule show 2>/dev/null | nr_rules_clean)" \
		"$(run_to 5 ip -6 rule show 2>/dev/null | nr_rules_clean)" |
		qz_write_file "$s" 0700 || return 1
	bash -n "$s"
}

# The rings back, as a unit of its own: it ends whatever becomes of this shell.
# rc: the script's (0 all back, 2 link up with smaller rings, else not back)
_nr_run_script() {
	local s log rc=0
	s=$(nr_path "$NR_F_SCRIPT")
	log=$(nr_path "$NR_F_LOG")
	if has_systemd && have systemd-run; then
		run_to 300 systemd-run --quiet --wait --collect --unit="qzop-nicring-now-$$-$RANDOM" \
			-p StandardOutput="truncate:$log" -p StandardError="append:$log" /bin/bash "$s" || rc=$?
	else
		run_to 300 /bin/bash "$s" >"$log" 2>&1 || rc=$?
	fi
	if [[ -s "$log" ]]; then while IFS= read -r s; do log_info "${s#qzop-nicring: }"; done <"$log"; fi
	rm -f -- "$log"
	return "$rc"
}
_nr_net() { run_to 60 /bin/bash "$(nr_path "$NR_F_SCRIPT")" "$1" 2>&1; } # check|net

_nr_disarm() {
	run_to 20 systemctl stop "$NR_UNIT.timer" >/dev/null 2>&1 || true
	run_to 20 systemctl reset-failed "$NR_UNIT.timer" "$NR_UNIT.service" >/dev/null 2>&1 || true
	! qz_svc_active "$NR_UNIT.timer"
}
_nr_gw_up() { [[ -n "$1" ]] && run_to 6 ping -n -c 2 -i 0.3 -W 1 -I "$2" "$1" >/dev/null 2>&1; }

# What the driver logged since the change: everything after our own line in the
# kernel log (its clock and the system's drift apart over months)
_nr_mark() {
	NR_MARK="qzop-nicring: rings of $1 (run $$-$EPOCHSECONDS)"
	{ printf '%s\n' "$NR_MARK" >/dev/kmsg; } 2>/dev/null || NR_MARK=""
}
_nr_klog() { # DEV -> the bad news; rc 1 = the log cannot be read
	local l
	[[ -n "$NR_MARK" ]] || return 1
	l=$(run_to 5 dmesg 2>/dev/null | awk -v m="$NR_MARK" -v d=" $1: " 'index($0, m) { s = 1; print "-"; next } s && index($0, d)' || true)
	[[ -n "$l" ]] || return 1
	grep -E "$NR_KLOG_BAD" <<<"$l" || true
}

_nr_rx_packets() { # IFACE... -> sum
	local i n=0
	for i in "$@"; do
		r_line "/sys/class/net/$i/statistics/rx_packets" 0
		n=$((n + REPLY))
	done
	REPLY=$n
}
# One line per tunnel service: "tunnel UNIT PID IFACES LIVE". LIVE: packets came
# out of its own TUN(s) in the last measurement (a service without one: it runs).
_nr_tunnels() {
	local unit pid ifs live i
	# by name: systemctl prints properties in an order of its own
	while read -r unit pid; do
		[[ "$pid" =~ ^[1-9][0-9]*$ ]] || continue
		ifs=$(ra_own_ifaces "$unit" | paste -sd, -)
		live=0
		[[ -n "$ifs" ]] || live=1
		for i in ${ifs//,/ }; do
			if ((${W_RX_PPS[$i]:-0} > 0)); then live=1; fi
		done
		printf 'tunnel\t%s\t%s\t%s\t%s\n' "$unit" "$pid" "${ifs:--}" "$live"
	done < <(run_to 10 systemctl show 'backhaul*.service' 'rtun*.service' -p Id -p MainPID 2>/dev/null | nr_unit_pids)
	return 0
}
# Do the tunnels that worked before the change work now? By exact unit and that
# unit's own TUN; up to WAIT seconds. REPLY = what does not. In this shell and in
# short steps: bash looks at a signal only between two commands.
_nr_tunnels_ok() { # STATE_FILE WAIT
	local tag unit pid ifs live i bad="" now sum
	local -A first=() ok=()
	local -a units=() own
	while IFS=$'\t' read -r tag unit pid ifs live; do
		[[ "$tag" == tunnel && "$live" == 1 ]] || continue
		units+=("$unit")
		now=$(run_to 5 systemctl show -p MainPID --value "$unit" 2>/dev/null || true)
		[[ "$now" == "$pid" ]] || log_warn "$unit has restarted since the change (pid $pid -> ${now:-none})"
	done <"$1"
	REPLY=""
	((${#units[@]})) || return 0
	for ((i = 0; i <= $2; i++)); do
		bad=""
		for unit in "${units[@]}"; do
			[[ -z "${ok[$unit]:-}" ]] || continue
			if ! qz_svc_active "$unit"; then
				bad+="${bad:+, }$unit is not running"
				continue
			fi
			mapfile -t own < <(ra_own_ifaces "$unit")
			if ! grep -q "^tunnel"$'\t'"$unit"$'\t'"[0-9]*"$'\t'"-" "$1"; then
				_nr_rx_packets "${own[@]}"
				sum=$REPLY
				[[ -n "${first[$unit]:-}" ]] || first[$unit]=$sum
				if ((sum <= first[$unit])); then
					bad+="${bad:+, }nothing comes in over $unit (${own[*]:-no TUN})"
					continue
				fi
			fi
			ok[$unit]=1
		done
		REPLY=$bad
		[[ -n "$bad" ]] || return 0
		((!_QZ_DETACHED)) || break
		sleep 1
	done
	REPLY=$bad
	return 1
}

_nr_write_state() { # DEV RX TX
	local up
	read -r up _ </proc/uptime
	{
		printf '# qzop-ring: dev=%s rx=%s tx=%s snapshot=%s at=%s up=%s rxq=%s ssh=%s before_tx=%s before=%s until=%(%H:%M:%S)T\n' \
			"$1" "$2" "$3" "${QZOP_LAST_SNAPSHOT:--}" "$EPOCHSECONDS" "${up//./}" "$NR_RXQ" "${NR_SSH// /,}" "$NR_TXN" "$NR_RX" "$NR_UNTIL"
		printf '%s\n' "$NR_TUN"
	} | qz_write_file "$(nr_path "$NR_F_STATE")" 0600
}
NR_UNTIL=0 NR_TUN=""

# _nr_check DEV RX TX -> rc, says what is wrong
_nr_check() {
	local i got="" st=0 n out=""
	for ((i = 1; i <= 20; i++)); do
		st=$(read_first_line "/sys/class/net/$1/carrier" 2>/dev/null || echo 0)
		got=$(bk_ring_now "$1")
		[[ "$st" == 1 && "$got" == "$2 $3" ]] && break
		sleep 0.5
	done
	[[ "$st" == 1 ]] || {
		log_error "$1 has no link 10 s after the change"
		return 1
	}
	[[ "$got" == "$2 $3" ]] || {
		log_error "$1 has rings ${got:-?}, wanted $2 $3"
		return 1
	}
	n=$(_nr_rxq "$1")
	if ((${#W_NQ[@]} && n < NR_RXQ)); then
		log_error "$1 runs ${n:-0} RX queue(s) now, $NR_RXQ before: no memory for the others"
		return 1
	fi
	out=$(_nr_klog "$1") || log_warn "the kernel log cannot be read: whether the driver gave its data rings up is not known (dmesg | grep 'data ring')"
	if [[ -n "$out" ]]; then
		log_error "the driver could not set it up as before: ${out%%$'\n'*}"
		return 1
	fi
	# the host's network manager goes first: it may still be at it, taking
	# things away as well: right twice in a row, 2 s apart
	n=0
	for ((i = 1; i <= 9 && n < 2; i++)); do
		if out=$(_nr_net check); then
			n=$((n + 1))
			((n == 2)) || sleep 2
		else
			n=0
			sleep 1
		fi
	done
	if ((n < 2)); then
		log_warn "after the reset: ${out//$'\n'/; }"
		_nr_net net >/dev/null || true
		out=$(_nr_net check) || {
			log_error "${out//$'\n'/; }"
			return 1
		}
		log_ok "put back"
	fi
	if ((NR_GW_OK)); then
		for ((i = 1; i <= 5; i++)); do
			_nr_gw_up "$NR_GW" "$1" && break
			sleep 1
		done
		if ((i > 5)); then
			log_error "the gateway $NR_GW answered before the change and does not now"
			return 1
		fi
	fi
	out=$(gd_ssh_ports)
	if ! gd_ssh_ok "$NR_SSH" "$out"; then
		log_error "sshd listened on '$NR_SSH' before the change, '${out:-nothing}' now"
		return 1
	fi
	return 0
}

# --- deciding ----------------------------------------------------------------
# Every command here has a time limit of its own, and all of them together stop
# NR_LEFT seconds before the timer: whatever hangs, the old rings come back.
_nr_uptime() { # -> REPLY, whole seconds: the timer does not follow the clock either
	r_uptime
	REPLY=${REPLY%.*}
}
NR_DEADLINE=0 # uptime at which the timer goes off
_nr_time() { # WANTED -> REPLY: so many seconds, or what is left; rc 1 = nothing
	_nr_uptime
	REPLY=$((NR_DEADLINE - NR_LEFT - REPLY))
	((REPLY <= $1)) || REPLY=$1
	((REPLY > 0)) || {
		log_error "no time left: the timer goes off in less than $NR_LEFT s"
		return 1
	}
	# (lib/common.sh: with the lock held, a hangup does not end qzop)
	((!_QZ_DETACHED)) || {
		log_error "the session this was started from is gone"
		return 1
	}
}
_nr_inbound() { # DEV -> who is connected to it from outside
	{
		echo @addr
		run_to 5 ip -o addr show || true
		echo @listen
		run_to 5 ss -Htln || true
		echo @conn
		run_to 10 ss -Htn state established || true
	} 2>/dev/null | nr_inbound "$1"
}
# The SSH connection this command runs in, if it comes in over DEV (or over a
# tunnel, whose packets do) -> REPLY "LOCAL PEER ACKED UNACKED"; rc 1 = none
_nr_my_ssh() { # DEV
	local pids c l p a u d
	pids=$(nr_ssh_pids "$$")
	REPLY=""
	[[ -n "$pids" ]] || return 1
	c=$(run_to 10 ss -HOtnpi state established 2>/dev/null | nr_ssh_conn "$pids") || true
	[[ -n "$c" ]] || return 1
	read -r l p a u <<<"$c"
	nr_host "$p"
	d=$(run_to 5 ip -o route get "$REPLY" 2>/dev/null | sed -nE '1s/.* dev ([^ ]+).*/\1/p') || true
	REPLY="$l $p $a $u"
	[[ -n "$d" ]] && { [[ "$d" == "$1" ]] || [[ "$d" != lo && -e "/sys/class/net/$d/tun_flags" ]]; }
}
# Does what we send reach the person at the other end? That needs a packet out
# and its answer back in, over the NIC, after the reset.
# rc 0 = yes, 1 = no, 2 = there never was such a connection, or nothing was sent
NR_MINE=0  # 1 = there was one before the change
NR_ACK0="" # what it had acknowledged right after the reset
_nr_ssh_alive() { # DEV SECONDS
	local a i u=0 a1 u1
	_nr_my_ssh "$1" || return "$((NR_MINE ? 1 : 2))"
	read -r _ _ a _ <<<"$REPLY"
	log_info "does your SSH connection answer?"
	for ((i = 0; i < $2 * 2; i++)); do
		# something to answer, wherever the output of this command goes
		((i % 4)) || { printf '\r' >/dev/tty; } 2>/dev/null || true
		sleep 0.5
		_nr_my_ssh "$1" || return 1
		read -r _ _ a1 u1 <<<"$REPLY"
		((a1 <= a)) || return 0
		u=$u1
	done
	((u == 0)) || return 1
	# nothing of this was sent there (the output goes to a file, there is no
	# terminal): what was, since the reset?
	[[ -z "$NR_ACK0" ]] || ((a <= NR_ACK0)) || return 0
	return 2
}
# Does sshd say hello on PORT? A new connection, on the NIC's own address where
# it listens there. (It cannot leave this machine: that part is _nr_ssh_alive.)
_nr_ssh_hello() { # DEV PORT -> rc
	local a
	for a in $(run_to 5 ip -o -4 addr show dev "$1" scope global 2>/dev/null | awk '{ sub(/\/.*/, "", $4); print $4; exit }') 127.0.0.1 ::1; do
		# shellcheck disable=SC2016  # expanded by the inner shell
		! run_to 5 bash -c 'exec 3<>"/dev/tcp/$1/$2" && IFS= read -r -t 4 l <&3 && [[ "$l" == SSH-* ]]' _ "$a" "$2" 2>/dev/null || return 0
	done
	return 1
}
_nr_ssh_ports_up() { # DEV PORT... -> REPLY: those that answer
	local d=$1 p out=""
	shift
	for p in "$@"; do ! _nr_ssh_hello "$d" "$p" || out+="${out:+ }$p"; done
	REPLY=$out
}
NR_HELLO="" # SSH ports that answered before the change
NR_IN1=""   # who was connected right after it
NR_IN_NEW=0 # how many had come in the time before it
NR_PPS=0 NR_FLAPS=0

# _nr_decide DEV RX TX: may it stay? rc 1 = no, and says why
_nr_decide() {
	local dev=$1 i p r0 r1 t0 pps why="" alive=0 n=0 need=0 w_tun w_queue w_in
	read -r w_tun w_queue w_in <<<"$QZOP_TEST_NR_WAIT"
	# 1. the tunnels that carried packets do it again
	_nr_time "$w_tun" || return 1
	log_info "are the tunnels back that worked before? (up to $REPLY s)"
	_nr_tunnels_ok "$(nr_path "$NR_F_STATE")" "$REPLY" || {
		log_error "$REPLY"
		return 1
	}

	# 2. no RX queue is dead, and about as much comes in as before
	for ((i = 1; i <= w_queue; i++)); do
		_nr_time 5 || return 1
		nq_window 0 "$dev"
		_nr_rx_packets "$dev"
		r0=$REPLY t0=${EPOCHREALTIME/[.,]/}
		for _ in 1 2 3 4 5; do sleep 1; done
		_nr_rx_packets "$dev"
		r1=$REPLY t0=$((${EPOCHREALTIME/[.,]/} - t0))
		nq_window 1
		pps=$(((r1 - r0) * 1000000 / (t0 > 0 ? t0 : 1)))
		why=$(printf '%s\n' "${W_NQ[@]}" | nr_dead_queues)
		if [[ -z "$why" ]] && ((NR_PPS >= 200 && pps * 4 < NR_PPS)); then
			why="only $pps packets per second come in over $dev, $NR_PPS before the change"
		fi
		[[ -n "$why" ]] || break
	done
	[[ -z "$why" ]] || {
		log_error "$why"
		return 1
	}

	# 3. sshd takes new connections (three tries: it may drop some on purpose
	# while somebody guesses passwords)
	for p in $NR_HELLO; do
		for ((i = 1; i <= 3; i++)); do
			_nr_ssh_hello "$dev" "$p" && break
			sleep 1
		done
		((i <= 3)) || {
			log_error "sshd answered a new connection to port $p before the change and does not now"
			return 1
		}
	done

	# 4. somebody outside gets through
	_nr_time 15 || return 1
	_nr_ssh_alive "$dev" "$REPLY" || alive=$?
	((alive != 1)) || {
		log_error "the SSH connection this was started from does not answer any more, or is closed"
		return 1
	}
	# others who get through say nothing about the operator
	((alive == 0 || !NR_MINE)) || {
		log_error "whether your SSH connection still answers cannot be told: nothing was sent over it. Run it on a terminal, without sending the output to a file"
		return 1
	}
	((alive == 0 && NR_IN_NEW == 0)) || need=1
	_nr_time "$w_in" || return 1
	for ((i = REPLY; i > 0 && !_QZ_DETACHED; i--)); do
		n=$(_nr_inbound "$dev" | nr_news "$NR_IN1")
		((n == 0 && need)) || break
		sleep 1
	done
	if ((n == 0 && need)); then
		if ((NR_IN_NEW)); then
			log_error "nobody has opened a connection from outside since the change; $NR_IN_NEW did in the seconds before it"
		else
			log_error "nothing proves that somebody outside still gets through: no answer over an SSH session that comes in on $dev, and nobody opened a new connection. Run it from such a session, or with --two-step"
		fi
		return 1
	fi

	# 5. and all the rest is still as it was a minute ago
	_nr_time 10 || return 1
	_nr_still "$@" || return 1
	why="the tunnels carry packets, no RX queue is dead"
	[[ -z "$NR_HELLO" ]] || why+=", sshd answers"
	((alive)) || why+=", your SSH connection answers"
	((n == 0)) || why+=", $n new connection(s) from outside since the change"
	log_ok "$why"
	return 0
}
# What _nr_check has seen, once more in one go: a driver can fail late
_nr_still() { # DEV RX TX
	local out n
	r_line "/sys/class/net/$1/carrier" 0
	[[ "$REPLY" == 1 && "$(bk_ring_now "$1")" == "$2 $3" ]] || {
		log_error "$1 has lost its link or its rings: carrier $REPLY, rings $(bk_ring_now "$1")"
		return 1
	}
	r_line "/sys/class/net/$1/carrier_changes" 0
	((REPLY == NR_FLAPS)) || {
		log_error "the link of $1 went down and up again after the change"
		return 1
	}
	n=$(_nr_rxq "$1")
	if ((${#W_NQ[@]} && n < NR_RXQ)); then
		log_error "$1 runs ${n:-0} RX queue(s) now, $NR_RXQ before"
		return 1
	fi
	out=$(_nr_klog "$1") || true
	[[ -z "$out" ]] || {
		log_error "the driver complains: ${out%%$'\n'*}"
		return 1
	}
	out=$(_nr_net check) || {
		log_error "${out//$'\n'/; }"
		return 1
	}
	out=$(gd_ssh_ports)
	gd_ssh_ok "$NR_SSH" "$out" || {
		log_error "sshd listened on '$NR_SSH' before the change, '${out:-nothing}' now"
		return 1
	}
}

# While the rings are new and nothing is decided. If this command ends now, by a
# signal, a lost SSH session or an error, that is a no.
NR_OPEN=0
_nr_on_exit() {
	((NR_OPEN)) || return 0
	NR_OPEN=0
	trap '' INT TERM HUP
	local s i
	s=$(nr_path "$NR_F_STATE")
	# the timer's own unit, first of all: it needs neither this shell nor a
	# terminal to write to
	run_to 10 systemctl start --no-block "$NR_UNIT.service" >/dev/null 2>&1 || true
	log_warn "ended before a decision: putting the old rings back now" 2>/dev/null || true
	for ((i = 0; i < 120; i++)); do
		[[ -f "$s" ]] || break
		sleep 0.5
	done
	if [[ -f "$s" ]]; then
		log_error "still not right: the timer tries again" 2>/dev/null || true
		return 0
	fi
	_nr_disarm || true
	rm -f -- "$(nr_path "$NR_F_SCRIPT")"
	log_ok "$NR_DEV is back to rings $(bk_ring_now "$NR_DEV")" 2>/dev/null || true
}
_nr_undo() { # the old rings, now
	local rc=0
	log_warn "putting the old rings back now"
	_nr_run_script || rc=$?
	if ((rc == 0 || rc == 2)); then
		_nr_disarm || true
		rm -f -- "$(nr_path "$NR_F_SCRIPT")"
	else
		log_error "still not right: the timer tries again. By hand: $NR_UNDO"
	fi
	NR_OPEN=0
	_nr_queues_left "$NR_DEV" "$NR_RXQ"
}

# _nr_queues_left DEV WANTED: said once after the way back
_nr_queues_left() {
	local n
	n=$(_nr_rxq "$1")
	((n > 0 && $2 > 0 && n < $2)) || return 0
	log_warn "$1 runs $n RX queue(s) of $2: the driver gave the others up for want of memory. They come back with a reboot, nothing else brings them back"
}

nicring_apply() {
	((NR_PLANNED)) || {
		log_error "nic-ring: no plan"
		return 1
	}
	local rx=${NR_NEW_RX:-$NR_RX} tx=${NR_NEW_TX:-$NR_TXN} out
	NR_GW=$(run_to 5 ip -4 route show default dev "$NR_DEV" 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "via") { print $(i + 1); exit } }')
	NR_GW_OK=0
	_nr_gw_up "$NR_GW" "$NR_DEV" && NR_GW_OK=1
	NR_SSH=$(gd_ssh_ports)
	NR_TUN=$(_nr_tunnels)
	if ((NR_AUTO)); then
		NR_PPS=${W_RX_PPS[$NR_DEV]:-0} NR_MINE=0
		! _nr_my_ssh "$NR_DEV" || NR_MINE=1
		# shellcheck disable=SC2086  # a list of ports
		_nr_ssh_ports_up "$NR_DEV" $NR_SSH
		NR_HELLO=$REPLY
		NR_IN_NEW=$(_nr_inbound "$NR_DEV" | nr_news "$NR_IN0")
		log_info "before the change: $NR_PPS packets/s in, sshd answers on '${NR_HELLO:-no port}', $( ((NR_MINE)) && echo "this is an SSH session over $NR_DEV" || echo "this is no SSH session over $NR_DEV"), $NR_IN_NEW new connection(s) from outside in $((EPOCHSECONDS - NR_IN_AT)) s"
	fi
	nq_record now "$NR_DEV"
	_nr_disarm || true
	_nr_write_script "$NR_DEV" "$NR_RX" "$NR_TXN" || {
		log_error "could not write $NR_F_SCRIPT: nothing was changed"
		return 1
	}
	# the memory was looked at before the question and the snapshot
	if ! out=$(_nr_contig "${NR_NEW_RX:-0}" "${NR_NEW_TX:-0}" "$NR_RXQ"); then
		rm -f -- "$(nr_path "$NR_F_SCRIPT")"
		log_error "the memory is too fragmented by now ($out): nothing was changed"
		return 1
	fi
	NR_UNTIL=$((EPOCHSECONDS + NR_SECS))
	_nr_write_state "$NR_DEV" "$rx" "$tx" || {
		rm -f -- "$(nr_path "$NR_F_SCRIPT")"
		log_error "could not write $NR_F_STATE: nothing was changed"
		return 1
	}
	# first the way back, then the change
	if ! out=$(run_to 20 systemd-run --quiet --collect --unit="$NR_UNIT" --description="qzop: put the rings of $NR_DEV back" \
		--on-active="$NR_SECS" --timer-property=AccuracySec=1s /bin/bash "$(nr_path "$NR_F_SCRIPT")" 2>&1) ||
		! qz_svc_active "$NR_UNIT.timer"; then
		rm -f -- "$(nr_path "$NR_F_STATE")" "$(nr_path "$NR_F_SCRIPT")"
		log_error "the timer that undoes the change did not start: nothing was changed (${out:-no message})"
		return 1
	fi
	_nr_uptime
	NR_DEADLINE=$((REPLY + NR_SECS))
	log_ok "$NR_UNIT.timer armed: rx $NR_RX, tx $NR_TXN come back in $NR_SECS s unless $( ((NR_AUTO)) && echo "every check passes" || echo "you confirm")"
	log_info "undo, any time: $NR_UNDO"
	_nr_mark "$NR_DEV"
	if ((NR_AUTO)); then
		qz_on_exit _nr_on_exit
		NR_OPEN=1
	fi
	out=$(run_to 60 ethtool -G "$NR_DEV" rx "$rx" tx "$tx" 2>&1) || log_warn "ethtool -G: ${out:-failed}"
	# a new SSH session is one from after this moment
	_nr_write_state "$NR_DEV" "$rx" "$tx" || true
	# (new to it: who was not there right after the reset)
	if ((NR_AUTO)); then
		NR_IN1=$(_nr_inbound "$NR_DEV") NR_ACK0=""
		if _nr_my_ssh "$NR_DEV"; then read -r _ _ NR_ACK0 _ <<<"$REPLY"; fi
	fi
	if ! _nr_check "$NR_DEV" "$rx" "$tx"; then
		_nr_undo
		return 1
	fi
	r_line "/sys/class/net/$NR_DEV/carrier_changes" 0
	NR_FLAPS=$REPLY
	nq_record now "$NR_DEV"
	log_ok "$NR_DEV: $(_nr_words "$rx" "$tx"); link, $NR_RXQ RX queue(s), addresses, routes$( ((NR_GW_OK)) && echo ", gateway") and sshd are fine"
	((NR_AUTO)) || return 0
	if ! _nr_decide "$NR_DEV" "$rx" "$tx" || ! _nr_time 5 || ! _nr_keep; then
		_nr_undo
		return 1
	fi
	NR_OPEN=0
	log_info "the one thing no check from inside can show is a brand-new login from where you are: open one before you close this session. If it does not get in, run here: $NR_UNDO"
	return 0
}

# nr_ring_restore DEV RX TX: for --revert and --rollback (lib/backup.sh). The
# same script and the same independence from this shell as the timer has.
nr_ring_restore() {
	local s q=0 f rc=0
	s=$(nr_path "$NR_F_SCRIPT")
	f=$(nr_path "$NR_F_STATE")
	[[ -f "$f" ]] || f=$(nr_path "$NR_F_RULE")
	[[ ! -f "$f" ]] || q=$(nr_meta rxq <"$f")
	# while unconfirmed, the script there knows the network from before the change
	if [[ ! -f "$s" || ! -f "$(nr_path "$NR_F_STATE")" ]] || ! grep -qE "^dev=$1 .* rx=$2 tx=$3 " "$s"; then
		_nr_write_script "$1" "$2" "$3" || return 1
	fi
	_nr_run_script || rc=$?
	((rc)) || [[ "$(bk_ring_now "$1")" == "$2 $3" ]] || rc=1
	if ((rc == 0 || rc == 2)); then
		_nr_disarm || true
		rm -f -- "$s" "$(nr_path "$NR_F_STATE")"
	fi
	_nr_queues_left "$1" "${q:-0}"
	return "$rc"
}

# ===========================================================================
# Verify / confirm / revert
# ===========================================================================
_nr_compare() { # DEV AT
	local live out base hb ha hs v qb b qa a q pb lb pa la ch
	# with the counters as they are now: the last sample can be half an hour old
	live=$(bk_ring_now "$1")
	live=$(nq_sample "$1" "${live%% *}")
	if ! out=$({
		cat -- "$QZOP_NQ_SAMPLES" 2>/dev/null || true
		printf '%s\n' "$live"
	} | nq_compare "$1" "$2" "$EPOCHSECONDS"); then
		printf '  loss before and after: not known (it takes samples from before and after the change: one every half hour, kept for 5 days)\n'
		return 0
	fi
	read -r _ base hb ha hs v qb b _ qa a _ <<<"$out"
	printf '  packets lost because no RX buffer was free, per million:\n'
	case "$base" in
	same) printf '    before: %s h, the same hours of the day before\n' "$hb" ;;
	any) printf '    before: %s h of samples\n' "$hb" ;;
	*) printf '    before: up to %s h, all since the counters began (only %s h were sampled, too little to go by)\n' "$hb" "$hs" ;;
	esac
	if awk -v h="$ha" 'BEGIN { exit !(h < 23.7) }'; then
		printf '    since:  %s h, all since the change\n' "$ha"
	else
		printf '    since:  the last %s h\n' "$ha"
	fi
	while read -r _ q pb lb pa la ch; do
		printf '    queue %-2s  %s before (%s lost), %s since (%s lost)%s\n' "$q" "$pb" "$lb" "$pa" "$la" "$([[ "$ch" == - ]] || echo ", $ch%")"
	done < <(sed 1d <<<"$out")
	[[ "$qb$qa" != -- ]] || printf '    no queue lost a packet, before or since\n'
	if [[ "$qa" != - && "$qb" != - && "$qa" != "$qb" ]]; then
		printf '    the worst queue was %s (%s) and is %s now (%s): a tunnel that connects again can land on another queue\n' "$qb" "$b" "$qa" "$a"
	fi
	case "$v" in
	early) log_info "nic-ring: judge that after a full day" ;;
	short) log_info "nic-ring: only $hb h are known from before the change: too little to judge it" ;;
	clean) log_info "nic-ring: no loss is known from before the change: nothing to judge it by" ;;
	halved) log_ok "nic-ring: the loss at least halved (worst queue: $b per million before, $a since)" ;;
	*) log_warn "nic-ring: the loss did not halve (worst queue: $b per million before, $a since): the ring was not the bottleneck. Undo: $NR_UNDO" ;;
	esac
}

nicring_verify() {
	[[ "$QZ_MOD_MODE" == verify ]] && _nr_args "$@"
	local f=$NR_F_STATE dev rx tx got c n q at
	printf '\n%s%s qzop %s - NIC ring verify%s\n' "$C_BOLD" "$QZ_HR" "$QZOP_VERSION" "$C_RESET"
	if [[ -f "$(nr_path "$NR_F_FAILED")" ]]; then
		log_error "nic-ring: at a boot the NIC did not come up with the ring size you confirmed; the old one is back (journalctl -t qzop-nicring; $NR_F_FAILED)"
		return 1
	fi
	[[ -f "$(nr_path "$f")" ]] || f=$NR_F_RULE
	if [[ ! -f "$(nr_path "$f")" ]]; then
		log_info "qzop has not changed a NIC ring here"
		return 0
	fi
	dev=$(nr_meta dev <"$(nr_path "$f")")
	rx=$(nr_meta rx <"$(nr_path "$f")")
	tx=$(nr_meta tx <"$(nr_path "$f")")
	q=$(nr_meta rxq <"$(nr_path "$f")")
	at=$(nr_meta at <"$(nr_path "$f")")
	got=$(bk_ring_now "$dev")
	c=$(_kz_nic_now "$dev")
	n=$(_nr_rxq "$dev")
	printf '  %s: rx/tx %s (wanted %s %s; before %s %s)\n' "$dev" "${got:-?}" "$rx" "$tx" \
		"$(nr_meta before <"$(nr_path "$f")")" "$(nr_meta before_tx <"$(nr_path "$f")")"
	read -r -a c <<<"$c"
	printf '  no RX buffer %s, RX allocation failed %s, TX ring full %s (since the driver counts)\n' "${c[0]:-?}" "${c[1]:-?}" "${c[2]:-?}"
	if [[ "$got" != "$rx $tx" ]]; then
		log_error "nic-ring: the live rings differ"
		return 1
	fi
	if ((n > 0 && n < ${q:-0})); then
		log_error "nic-ring: $n RX queue(s), $q before the change"
		return 1
	fi
	if [[ "$f" == "$NR_F_STATE" ]]; then
		log_warn "NOT KEPT YET: the old rings come back at $(nr_meta until <"$(nr_path "$f")"). Open a NEW SSH session and run: sudo qzop --nic-ring --confirm (undo now: $NR_UNDO)"
	else
		((${at:-0} == 0)) || _nr_compare "$dev" "$at"
		log_ok "nic-ring: in effect and set at boot ($NR_F_RULE)"
	fi
	return 0
}

_nr_reload() {
	[[ -z "$QZOP_NR_ROOT" ]] || return 0
	if have udevadm; then run_to 10 udevadm control --reload >/dev/null 2>&1 || true; fi
	if has_systemd; then run_to 60 systemctl daemon-reload >/dev/null 2>&1 || true; fi
}
_nr_rm_rule() {
	rm -f -- "$(nr_path "$NR_F_RULE")" "$(nr_path "$NR_F_BOOT")" "$(nr_path "$NR_F_BUNIT")" "$(nr_path "$NR_F_FAILED")"
	_nr_reload
}

# Does this session prove that SSH still lets people in? -> rc, reason
_nr_session_ok() { # STATE_FILE
	local how ticks up hz
	read -r how ticks < <(nr_session "$$")
	up=$(nr_meta up <"$1") # 1/100 s since boot
	hz=$(getconf CLK_TCK 2>/dev/null || echo 100)
	case "$how" in
	mux)
		echo "this runs inside tmux or screen, which outlives a lost connection. Log in again and run it there directly"
		return 1
		;;
	ssh)
		if ! is_uint "${ticks:-}" || ! is_uint "${up:-}" || ((ticks * 100 / hz <= up)); then
			echo "this SSH connection was there before the change (a second session over a shared connection counts as the old one). Open a new one and run it there"
			return 1
		fi
		;;
	*) echo "not an SSH session: this does not prove that SSH still lets you in" ;;
	esac
	return 0
}

# _nr_keep: the change of the state file stays, also after a reboot.
# rc 1 = it does not, and says why
_nr_keep() {
	local s rule dev rx tx q mac drv et before before_tx
	s=$(nr_path "$NR_F_STATE")
	rule=$(nr_path "$NR_F_RULE")
	dev=$(nr_meta dev <"$s") rx=$(nr_meta rx <"$s") tx=$(nr_meta tx <"$s") q=$(nr_meta rxq <"$s")
	# the timer first: a rule for rings about to go back is wrong
	_nr_disarm || {
		log_error "$NR_UNIT.timer could not be stopped"
		return 1
	}
	if qz_svc_active "$NR_UNIT.service"; then
		log_error "the timer fired a moment ago and is undoing the change"
		return 1
	fi
	if [[ "$(bk_ring_now "$dev")" != "$rx $tx" ]]; then
		rm -f -- "$s"
		log_error "$dev no longer has rx $rx, tx $tx"
		return 1
	fi
	mac=$(read_first_line "/sys/class/net/$dev/address")
	drv=$(_nr_driver "$dev")
	et=$(command -v ethtool)
	before=$(nr_meta before <"$s") before_tx=$(nr_meta before_tx <"$s")
	# a second step (1024 -> 2048 -> 4096): "before" stays what it was before qzop
	if [[ -f "$rule" && "$(nr_meta dev <"$rule")" == "$dev" ]]; then
		before=$(nr_meta before <"$rule") before_tx=$(nr_meta before_tx <"$rule")
	fi
	if ! nr_boot_script "$mac" "$et" "$rx" "$tx" "$before" "$before_tx" | qz_write_file "$(nr_path "$NR_F_BOOT")" 0700 ||
		! nr_boot_unit | qz_write_file "$(nr_path "$NR_F_BUNIT")" 0644 ||
		! nr_rule "$dev" "$drv" "$mac" "$rx" "$tx" "$(nr_meta snapshot <"$s")" "$before_tx" "$before" "$et" "$(nr_meta at <"$s")" "${q:-0}" |
		qz_write_file "$rule" 0644; then
		log_error "could not write the files that keep it after a reboot"
		return 2
	fi
	rm -f -- "$s" "$(nr_path "$NR_F_SCRIPT")"
	_nr_reload
	log_ok "$dev keeps RX ring $rx, TX ring $tx, also after a reboot ($NR_F_RULE)"
	log_info "undo, any time: $NR_UNDO"
	return 0
}

nicring_confirm() {
	require_root "--nic-ring --confirm"
	qz_enable_file_log
	qz_lock_acquire
	local s dev why rule q out until rc=0
	s=$(nr_path "$NR_F_STATE")
	rule=$(nr_path "$NR_F_RULE")
	if [[ ! -f "$s" ]]; then
		if [[ -f "$rule" && "$(bk_ring_now "$(nr_meta dev <"$rule")")" == "$(nr_meta rx <"$rule") $(nr_meta tx <"$rule")" ]]; then
			log_ok "kept already: $(nr_meta dev <"$rule") has RX ring $(nr_meta rx <"$rule"), TX ring $(nr_meta tx <"$rule"), also after a reboot. Undo: $NR_UNDO"
			return 0
		fi
		die "nothing to confirm: no ring change is waiting (or it is undone already). To change it and keep it in one go: sudo qzop --nic-ring --yes" 1
	fi
	dev=$(nr_meta dev <"$s") q=$(nr_meta rxq <"$s") until=$(nr_meta until <"$s")

	# --- while the timer still runs: is all as it was? -------------------------
	why=$(_nr_session_ok "$s") || die "not kept: $why. The old rings come back at $until" 1
	[[ -z "$why" ]] || log_warn "$why"
	NR_SSH=$(nr_meta ssh <"$s")
	NR_SSH=${NR_SSH//,/ }
	out=$(gd_ssh_ports)
	gd_ssh_ok "$NR_SSH" "$out" || die "not kept: sshd listened on '$NR_SSH' before the change, '${out:-nothing}' now. The old rings come back at $until" 1
	out=$(_nr_net check) || die "not kept: ${out//$'\n'/; }. The old rings come back at $until" 1
	out=$(_nr_rxq "$dev")
	((out == 0 || out >= ${q:-0})) || die "not kept: $out RX queue(s), $q before the change. The old rings come back at $until" 1
	log_info "checking the tunnels that worked before the change (up to 20 s)"
	_nr_tunnels_ok "$s" 20 || die "not kept: $REPLY. The old rings come back at $until" 1

	_nr_keep || rc=$?
	if ((rc == 2)); then
		log_warn "putting the old rings back now"
		_nr_run_script || true
	fi
	((rc == 0)) || die "nothing was kept" 1
	log_info "in a day: qzop --nic-ring --verify compares the loss with the days before"
}

nicring_revert() {
	require_root "--nic-ring --revert"
	qz_enable_file_log
	qz_lock_acquire
	local f roots scope dev rx tx pending=1 rc=0
	f=$(nr_path "$NR_F_STATE")
	if [[ ! -f "$f" ]]; then
		pending=0
		f=$(nr_path "$NR_F_RULE")
		if [[ ! -f "$f" ]]; then
			[[ ! -f "$(nr_path "$NR_F_FAILED")" ]] || _nr_rm_rule
			log_ok "nothing to undo: qzop has not changed a NIC ring here (or it is undone already)"
			return 0
		fi
		NR_DEV=$(nr_meta dev <"$f")
		roots=$(mktemp)
		scope=$(mktemp)
		{
			bk_collect_roots
			nicring_backup_roots
		} >"$roots"
		{
			nicring_backup_roots | awk '{ print "root\t" $0 }'
			nicring_rollback_scope
		} >"$scope"
		backup_create "nic-ring:revert" "$roots" "$scope" >/dev/null
		rm -f -- "$roots" "$scope"
	fi
	dev=$(nr_meta dev <"$f") rx=$(nr_meta before <"$f") tx=$(nr_meta before_tx <"$f")
	nr_ring_restore "$dev" "$rx" "$tx" || rc=$?
	((rc == 0 || rc == 2)) || die "the old rings are not back (see above); $NR_UNIT.timer, if armed, tries again" 1
	# an unconfirmed second step: what was kept before it stays kept
	((pending)) || _nr_rm_rule
	if ((rc == 2)); then
		log_warn "$dev is up with rings $(bk_ring_now "$dev"): no memory for rx $rx, tx $tx now. The next reboot sets them; nothing of this change is left"
		return 1
	fi
	log_ok "$dev is back to RX ring $rx, TX ring $tx"
}

nicring_main() {
	local a
	for a in "$@"; do
		case "$a" in
		--confirm)
			nicring_confirm
			return
			;;
		--revert | --off)
			nicring_revert
			return
			;;
		esac
	done
	qz_module_run nicring "$@"
}

# qzop --tune-kernel --nic-ring | --no-nic-ring ...: this module alone, with a
# snapshot and a timer of its own; the kernel module does not run. What to pass
# to nicring_main is in NR_ARGV; rc 1 = not asked for.
nicring_from_kernel() {
	local a off=0 on=0
	local -a rest=()
	for a in "$@"; do
		case "$a" in
		--nic-ring) on=1 ;;
		--no-nic-ring) off=1 ;;
		*) rest+=("$a") ;;
		esac
	done
	NR_ARGV=()
	((on || off)) || return 1
	((!(on && off))) || die "--nic-ring and --no-nic-ring: one of them" 2
	if ((off)); then
		for a in "${rest[@]}"; do [[ "$a" == --yes || "$a" == -y ]] || die "--no-nic-ring takes no other option ($a)" 2; done
		NR_ARGV=(--revert)
	else
		NR_ARGV=("${rest[@]}")
	fi
	return 0
}
# shellcheck disable=SC2034  # read by the dispatcher (qzop)
declare -ga NR_ARGV=()

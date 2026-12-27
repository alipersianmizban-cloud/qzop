#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop :: modules/26-antiflood.sh  -  PHASE 2 (packet path), opt-in only
# A limit on what one outside address may open: connections held, and new ones
# per second
# ---------------------------------------------------------------------------
# One nftables table of its own, "inet qzop_shield". Only this is ever looked at:
#   the first packet (SYN) of a new TCP connection, that comes in over the
#   uplink, from a public address, to a port of the clients
# Everything else passes at the first lines: tunnel interfaces, every packet of
# a connection that exists, UDP, GRE, what this server opens itself. So arming,
# changing or removing it never ends a connection, and nobody is banned: whoever
# is over the limit gets in again as soon as they are under it. The kernel counts
# from the moment the table is loaded: what an address held before comes on top.
#
# Evidence (nothing here is a template)              -> decision
#   default route(s)                                  -> the uplink(s); never a tunnel
#   Backhaul / rtun configs and processes             -> their ports and peers: exempt
#   what sshd listens on                              -> exempt
#   private, CGNAT (100.64/10) and link-local nets    -> exempt, all of 10/8 with them
#   connections per address, now                      -> an address over the limit that
#                                                        nobody named: refuse. --allow
#                                                        exempts it, --cap says the limit
#                                                        is meant for it
#   conntrack fill                                    -> over 70%: refuse
#   nft --check, also in the kernel                   -> rejected (a container): refuse
#
# Why nftables, and a table of its own: 24.04 and 26.04 load it in one
# transaction and count per address in the kernel (sets with "ct count" and
# "limit rate"); iptables needs two rules per port and address family in chains
# others manage. "accept" in this table decides nothing for any other table,
# only "drop" is final: rules of rtun, ufw, fail2ban, x-ui or an admin go on
# working and are never read, written or flushed.
# It sits in prerouting, after conntrack and before DNAT, so ports that are
# forwarded into the tunnel count like those a process listens on.
#
# Order of work:
#   1. a systemd timer that undoes it is started BEFORE the rules are loaded; it
#      needs neither this shell nor this SSH session nor qzop
#   2. the rules are loaded, nothing is written to /etc yet
#   3. for a while: SSH answers, the tunnels carry packets, packets and new
#      connections come in as before, and the limit does not hit addresses
#      nobody expected. Any doubt, a signal or a lost session: undone at once
#   4. only then it is kept, also after a reboot, and the timer is stopped
# --observe does all this with rules that count and drop nothing.
# Rules that are in place already are left alone; a change replaces them inside
# one transaction and keeps the counts (a new --max-conn starts them again).
# Never run by --converge, install.sh, --apply or the guardian: they are refused
# here too. The guardian only says so when the table is gone.
#
# Files:
#   /etc/qzop/qzop-shield.nft, /etc/systemd/system/qzop-shield.service
#   /run/qzop-shield.nft, /run/qzop-shield-before.nft,
#   /run/qzop-shield-revert.sh                                while it is tried
# ---------------------------------------------------------------------------
qz_module_register antiflood 2 --anti-flood ready "Opt-in: limit connections per outside address"

AF_R_NEW=/run/qzop-shield.nft
AF_R_OLD=/run/qzop-shield-before.nft
AF_R_SCRIPT=/run/qzop-shield-revert.sh
AF_R_STATE=/run/qzop-shield.state
AF_TIMER=qzop-shield-revert
AF_UNDO="sudo qzop --anti-flood --revert"
# tests only: how long the checks watch (s), and wait for tunnels and visitors
: "${QZOP_TEST_AF_WAIT:=20 45 30}"

AF_MODE=enforce AF_MAX=300 AF_RATE=40 AF_BURST=100 AF_PENALTY=0 AF_ALLOW="" AF_CAP="" AF_DEV="" AF_SECS=300
AF_SETDEV=0 AF_PORTS="" AF_TPORTS="" AF_PEERS="" AF_CHANGE="" AF_OPEN=0 AF_PLANNED=0
declare -ga AF_OVER=()

antiflood_usage() {
	cat <<EOF_USAGE
qzop --anti-flood [--dry-run | --yes | --observe | --verify | --revert] [options]

Limits what one outside address may open over the uplink: connections held at the
same time, and new ones per second. Never limited: tunnels, their ports and their
other ends, SSH, private networks, connections that exist. Nobody is banned.

  --dry-run          what would be limited and what never is; changes nothing
  --observe          the same rules, but they only count: look with --verify
  --yes              do not ask
  --verify           what is in effect, what it dropped, who is on top
  --revert           remove it (its own table and files, nothing else)

  --max-conn N       connections held per address, at least 100 (300)
  --rate N           new connections per second and address (40)
  --burst N          ... after so many at once (100)
  --penalty SECONDS  whoever goes over a limit gets no new connection for that
                     long, 10 to 600 (off: a shared address suffers as a whole)
  --allow LIST       addresses or networks that are never limited ("none": forget)
  --cap LIST         addresses over the limit now that it is meant for
  --dev IFACE        the uplink, if it is not the one of the default route
                     ("auto": that one again)
  --revert-after S   what the timer waits before it undoes it (300)

Options that are not given stay as they were set before. IPv6 counts per /64.
Not covered: a flood from many addresses, or from forged ones, and UDP.
EOF_USAGE
}

# --- pure parts --------------------------------------------------------------
_af_join() { local IFS=,; REPLY="$*"; }

# af_render: the rules of AF_* on stdout. The line "# qzop-shield:" is what
# lib/flood.sh reads back.
af_render() {
	local allow4 allow6 a dev="" ports end="drop" pen="" pen_add="" what="dropped"
	local -a v4=() v6=()
	for a in ${AF_PEERS//,/ } ${AF_ALLOW//,/ } ${QZOP_FLOOD_ALLOW//,/ }; do
		if fl_is_ip4 "$a"; then v4+=("$a"); elif fl_is_ip6 "$a"; then v6+=("$a"); fi
	done
	# shellcheck disable=SC2086  # two lists
	allow4=$(printf '%s\n' $FL_NETS4 "${v4[@]}" | awk 'NF && !s[$0]++ { printf "%s%s", (n++ ? ", " : ""), $0 }')
	# shellcheck disable=SC2086
	allow6=$(printf '%s\n' $FL_NETS6 "${v6[@]}" | awk 'NF && !s[$0]++ { printf "%s%s", (n++ ? ", " : ""), $0 }')
	for a in ${AF_DEV//,/ }; do dev+="${dev:+, }\"$a\""; done
	ports=${AF_PORTS//,/, }
	if [[ "$AF_MODE" == observe ]]; then end="accept" what="only counted"; fi
	if ((AF_PENALTY)); then
		pen='
		ip saddr @penalty4 counter goto limited comment "penalty"
		ip6 saddr & ffff:ffff:ffff:ffff:: @penalty6 counter goto limited comment "penalty"'
		pen_add="
		add @penalty4 { ip saddr timeout ${AF_PENALTY}s }
		add @penalty6 { ip6 saddr & ffff:ffff:ffff:ffff:: timeout ${AF_PENALTY}s }"
	fi
	cat <<EOF_NFT
# Generated by qzop $QZOP_VERSION (qzop --anti-flood). Undo: $AF_UNDO
# qzop-shield: mode=$AF_MODE max=$AF_MAX rate=$AF_RATE burst=$AF_BURST penalty=$AF_PENALTY dev=$AF_DEV setdev=$AF_SETDEV ports=$AF_PORTS peers=$AF_PEERS allow=$AF_ALLOW cap=$AF_CAP at=$EPOCHSECONDS
table $FL_TABLE
delete table $FL_TABLE
table $FL_TABLE {
	set allow4 { type ipv4_addr; flags interval; auto-merge; elements = { $allow4 }; }
	set allow6 { type ipv6_addr; flags interval; auto-merge; elements = { $allow6 }; }
	set allow_ports { type inet_service;${ports:+ elements = { $ports \};} }
	set rate4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1m; }
	set rate6 { type ipv6_addr; size 65535; flags dynamic,timeout; timeout 1m; }
	set penalty4 { type ipv4_addr; size 4096; flags dynamic,timeout; timeout 10m; }
	set penalty6 { type ipv6_addr; size 4096; flags dynamic,timeout; timeout 10m; }
	set hits4 { type ipv4_addr; size 4096; flags dynamic,timeout; timeout 1d; }
	set hits6 { type ipv6_addr; size 4096; flags dynamic,timeout; timeout 1d; }
	set conns4 { type ipv4_addr; size 65535; flags dynamic; }
	set conns6 { type ipv6_addr; size 65535; flags dynamic; }
	chain guard {
		type filter hook prerouting priority mangle; policy accept;
		iifname != { $dev } accept
		tcp flags & (fin | syn | rst | ack) != syn accept
		ct state != new accept
		tcp dport @allow_ports accept
		ip saddr @allow4 accept
		ip6 saddr @allow6 accept$pen
		update @rate4 { ip saddr limit rate over $AF_RATE/second burst $AF_BURST packets } counter goto limited comment "rate"
		update @rate6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over $AF_RATE/second burst $AF_BURST packets } counter goto limited comment "rate"
		add @conns4 { ip saddr ct count over $AF_MAX } counter goto limited comment "connections"
		add @conns6 { ip6 saddr & ffff:ffff:ffff:ffff:: ct count over $AF_MAX } counter goto limited comment "connections"
		counter comment "passed"
	}
	# over a limit: $what
	chain limited {
		update @hits4 { ip saddr counter }
		update @hits6 { ip6 saddr & ffff:ffff:ffff:ffff:: counter }$pen_add
		$end
	}
}
EOF_NFT
}

# af_inplace < the file: the same rules for a table that is there, keeping who
# holds how many connections. All or nothing, like the whole file.
af_inplace() {
	awk -v t="$FL_TABLE" '
		/^#/ { next }
		/^delete table / {
			print "flush chain " t " guard"; print "flush chain " t " limited"
			n = split("allow4 allow6 allow_ports rate4 rate6 penalty4 penalty6 hits4 hits6", s, " ")
			for (i = 1; i <= n; i++) print "flush set " t " " s[i]
			next
		}
		{ print }'
}

af_same_rules() { # FILE FILE: apart from comments
	diff -q <(grep -v '^[[:space:]]*#' "$1") <(grep -v '^[[:space:]]*#' "$2") >/dev/null 2>&1
}
af_same_meta() { # FILE FILE: apart from when
	[[ "$(sed -n 's/^# qzop-shield: \(.*\) at=.*/\1/p' "$1")" == "$(sed -n 's/^# qzop-shield: \(.*\) at=.*/\1/p' "$2")" ]]
}

# af_change NEW OLD LIVE(0|1) ENABLED(0|1) -> none | meta | inplace | replace | new
af_change() {
	if [[ ! -f "$2" || "$3" != 1 ]]; then
		echo new
	elif af_same_rules "$1" "$2"; then
		if [[ "$4" == 1 ]] && af_same_meta "$1" "$2"; then echo none; else echo meta; fi
	elif [[ "$(fl_meta max <"$1")" != "$(fl_meta max <"$2")" ]]; then
		echo replace
	else
		echo inplace
	fi
}

af_unit() {
	local nft
	nft=$(command -v nft || echo /usr/sbin/nft)
	cat <<EOF_UNIT
# Generated by qzop $QZOP_VERSION (qzop --anti-flood). Undo: $AF_UNDO
[Unit]
Description=qzop limit on connections per outside address (nftables table $FL_TABLE)
After=network-pre.target nftables.service
ConditionPathExists=$FL_RULES

[Service]
Type=oneshot
RemainAfterExit=yes
# what is loaded already stays as it is, with its counts
ExecStart=/bin/sh -c '$nft list table $FL_TABLE >/dev/null 2>&1 || exec $nft -f $FL_RULES'
ExecStop=-$nft delete table $FL_TABLE

[Install]
WantedBy=multi-user.target
EOF_UNIT
}

# What the timer runs, and every other way back while it is being tried: the
# rules from before, or none
af_revert_script() {
	local nft
	nft=$(command -v nft || echo /usr/sbin/nft)
	cat <<EOF_SH
#!/bin/bash
# qzop --anti-flood: back to what was there before. Needs nothing of qzop.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
if [[ -s $(fl_path "$AF_R_OLD") ]]; then
	$nft -f $(fl_path "$AF_R_OLD") || exit 1
elif $nft list table $FL_TABLE >/dev/null 2>&1; then
	$nft delete table $FL_TABLE || exit 1
fi
rm -f -- $(fl_path "$AF_R_STATE") $(fl_path "$AF_R_NEW") $(fl_path "$AF_R_OLD")
logger -t qzop-shield "the limits of --anti-flood were not kept: back to what was there before" 2>/dev/null
exit 0
EOF_SH
}

# af_surprise SOURCES < "ADDRESS N" that a limit hit, one per line -> rc 0 and
# the text: too many of them for a flood somebody expected
af_surprise() {
	local net n k="" list="" a cap=${AF_CAP//,/ }
	while read -r net _; do
		[[ -n "$net" ]] || continue
		n=0
		for a in $cap; do ! fl_in "$net" "$a" || n=1; done
		((!n)) || continue
		k=$((k + 1))
		((k > 5)) || list+="${list:+,}$net"
	done
	((k >= 3 && k * 50 > $1)) || return 1
	printf '%s addresses of %s were over a limit within seconds. If they are to be limited: --cap %s; if not: a higher --max-conn, --rate or --burst\n' "$k" "$1" "$list"
}

# --- looking -----------------------------------------------------------------
_af_list() { # LIST OPTION -> REPLY: checked, without repeats
	local a out=""
	[[ "$1" != none ]] || {
		REPLY=""
		return 0
	}
	for a in ${1//,/ }; do
		a=${a,,}
		if ! fl_is_ip4 "$a" && ! fl_is_ip6 "$a"; then die "$2: not an address or network: $a" 2; fi
		[[ "$a" != */0 && "$a" != 0.* ]] || die "$2: that would be everybody: $a" 2
		[[ ",$out," == *",$a,"* ]] || out+="${out:+,}$a"
	done
	[[ -n "$out" ]] || die "$2 needs addresses" 2
	REPLY=$out
}
_af_num() { # OPTION VALUE MIN MAX -> REPLY
	[[ "$2" =~ ^[0-9]{1,6}$ && "$((10#$2 >= $3 && 10#$2 <= $4))" == 1 ]] || die "$1 needs a number from $3 to $4" 2
	REPLY=$((10#$2))
}
_af_args() {
	fl_shield_conf
	AF_MODE=enforce AF_SECS=300
	AF_MAX=${FL_MAX:-300} AF_RATE=${FL_RATE:-40} AF_BURST=${FL_BURST:-100} AF_PENALTY=${FL_PENALTY:-0}
	AF_ALLOW=$FL_ALLOW AF_CAP=$FL_CAP AF_SETDEV=${FL_SETDEV:-0} AF_DEV=""
	((!AF_SETDEV)) || AF_DEV=$FL_DEV
	while (($#)); do
		case "$1" in
		--observe) AF_MODE=observe ;;
		--max-conn) _af_num "$1" "${2:-}" 100 60000 && AF_MAX=$REPLY && shift ;;
		--rate) _af_num "$1" "${2:-}" 5 10000 && AF_RATE=$REPLY && shift ;;
		--burst) _af_num "$1" "${2:-}" 20 60000 && AF_BURST=$REPLY && shift ;;
		--penalty)
			if [[ "${2:-}" =~ ^(0|off)$ ]]; then AF_PENALTY=0; else _af_num "$1" "${2:-}" 10 600 && AF_PENALTY=$REPLY; fi
			shift
			;;
		--allow) _af_list "${2:-}" "$1" && AF_ALLOW=$REPLY && shift ;;
		--cap) _af_list "${2:-}" "$1" && AF_CAP=$REPLY && shift ;;
		--dev)
			[[ "${2:-}" =~ ^[A-Za-z0-9._-]{1,15}$ ]] || die "--dev needs an interface name" 2
			if [[ "$2" == auto ]]; then
				AF_DEV="" AF_SETDEV=0
				shift 2
				continue
			fi
			AF_DEV=$2 AF_SETDEV=1
			shift
			;;
		--revert-after) _af_num "$1" "${2:-}" 120 3600 && AF_SECS=$REPLY && shift ;;
		-h | --help)
			antiflood_usage
			exit 0
			;;
		*) die "--anti-flood: unknown option $1 (see qzop --anti-flood --help)" 2 ;;
		esac
		shift
	done
	return 0
}
_af_refuse() {
	log_warn "anti-flood: $*"
	# shellcheck disable=SC2034  # read by qz_module_run
	QZ_MOD_NOOP="nothing was changed, for the reason above"
	return 10
}
_af_is_uplink() { # IFACE: a NIC, a bridge or a bond, never a tunnel
	iface_exists "$1" || return 1
	[[ ! "$1" =~ ^(lo|tun|tap|wg|rtun|backhaul|gre|ipip|sit) ]] || return 1
	r_kind "$1"
	[[ "$REPLY" == ether || "$REPLY" == bridge ]]
}
_af_uplinks() { # -> REPLY: the interfaces of the default routes, comma separated
	local d out=""
	for d in "${DEFAULT_NIC:-}" $({
		run_to 5 ip -o -4 route show default || true
		run_to 5 ip -o -6 route show default || true
	} 2>/dev/null | grep -oE ' dev [^ ]+' | sed 's/ dev //'); do
		[[ -n "$d" && ",$out," != *",$d,"* ]] || continue
		! _af_is_uplink "$d" || out+="${out:+,}$d"
	done
	REPLY=$out
}
# Outside addresses connected to a tunnel port: the other ends of a Backhaul
# server and of rtun, whose own configs do not name them
_af_live_peers() { # PORT...
	local p f=""
	(($#)) || return 0
	for p in "$@"; do f+="${f:+ or }sport = :$p"; done
	run_to 10 ss -Htn state established "( $f )" 2>/dev/null | awk "$FL_AWK"'
		{ a = fl_net($4); if (!fl_priv(a) && a !~ /:/ && !s[a]++) print a }' | sort -u
}
_af_peers() { # -> REPLY: public addresses of the tunnels' other ends
	local h a all="" live
	local -a before=()
	fl_config_peers
	for h in $REPLY; do
		if fl_is_ip4 "$h" || fl_is_ip6 "$h"; then a=$h; else a=$(run_to 5 getent ahosts "$h" 2>/dev/null | awk '{ print $1 }' | sort -u); fi
		all+=" $a"
	done
	fl_rtun_peers
	all+=" $REPLY"
	# seen twice, some seconds apart: not whoever just knocks there
	# shellcheck disable=SC2086  # a list
	live=$(_af_live_peers $AF_TPORTS)
	if [[ -n "$live" ]]; then
		sleep 2
		# shellcheck disable=SC2086
		live=$(comm -12 <(printf '%s\n' "$live") <(_af_live_peers $AF_TPORTS))
	fi
	for a in $live; do
		# one that floods the clients' ports is no tunnel
		if printf '%s\n' "${AF_OVER[@]}" | grep -q "^$a "; then continue; fi
		all+=" $a"
	done
	# a tunnel that is down right now keeps its exemption
	[[ -n "$live" ]] || IFS=, read -r -a before <<<"$FL_PEERS"
	h=""
	for a in $all "${before[@]}"; do
		if ! fl_is_ip4 "$a" && ! fl_is_ip6 "$a"; then continue; fi
		fl_is_private "$a" || h+="$a"$'\n'
	done
	REPLY=$(printf '%s' "$h" | sort -u | paste -sd, -)
}

_af_crowd() { # the addresses over the limit, less everything exempt
	# shellcheck disable=SC2034  # read by fl_judge
	local QZOP_FLOOD_SOCKETS=$((AF_MAX + 1)) QZOP_FLOOD_SYNRECV=99999999 FL_ALLOW=$AF_ALLOW
	fl_judge < <(printf '%s\n' "${SS_TOP[@]}")
	AF_OVER=("${FL_SRC[@]}")
}

antiflood_plan() {
	AF_PLANNED=0 AF_OVER=() AF_CHANGE=""
	_af_args "$@"
	if _nr_automatic; then
		_af_refuse "never part of an automatic run"
		return
	fi
	local s net n syn port st max cnt est new old live=0 on=0 unknown="" list=""
	# shellcheck disable=SC2034  # read by _ss_scan
	SS_CROWD=$((AF_MAX / 2 < 250 ? AF_MAX / 2 : 250))
	audit_collect 2 >/dev/null
	printf '\n%s%s qzop %s - anti-flood plan (%s)%s\n' "$C_BOLD" "$QZ_HR" "$QZOP_VERSION" "$QZ_MOD_MODE" "$C_RESET"
	have nft || {
		_af_refuse "nft is not installed (apt-get install nftables)"
		return
	}
	if ! has_systemd || ! have systemd-run; then
		_af_refuse "no systemd here: without its timer nothing would undo a rule set that locks somebody out"
		return
	fi
	if _nr_pending; then
		_af_refuse "a NIC ring change is waiting to be confirmed or undone first: qzop --nic-ring --confirm | --revert"
		return
	fi
	if [[ -n "$AF_DEV" ]]; then
		_af_is_uplink "$AF_DEV" || die "--dev: $AF_DEV is not there, or is a tunnel: those are never limited" 2
	else
		_af_uplinks
		AF_DEV=$REPLY
	fi
	[[ -n "$AF_DEV" ]] || {
		_af_refuse "no uplink found: which interface has the default route? (--dev IFACE)"
		return
	}
	[[ "$SS_STATE" == ok ]] || {
		_af_refuse "ss did not say who is connected: nothing to decide by"
		return
	}

	# --- who holds how many, and who must never be limited ---------------------
	fl_tunnel_ports
	AF_TPORTS=$REPLY
	NR_SSH=$(gd_ssh_ports)
	# shellcheck disable=SC2086  # lists
	AF_PORTS=$(printf '%s\n' $AF_TPORTS $NR_SSH | awk 'NF' | sort -nu | paste -sd, -)
	if [[ -z "$NR_SSH" ]]; then
		_af_refuse "which ports sshd listens on is not known: they could not be exempted"
		return
	fi
	_af_crowd
	_af_peers
	AF_PEERS=$REPLY
	FL_PEERS=$AF_PEERS
	_af_crowd

	# shellcheck disable=SC2153
	printf '  %sEvidence%s uplink %s; %s outside addresses hold %s connections to ports here\n' "$C_BOLD" "$C_RESET" "${AF_DEV//,/, }" "${SS_PEERS% *}" "${SS_PEERS#* }"
	for s in "${AF_OVER[@]}"; do
		read -r net n syn port <<<"$s"
		st="over the limit of $AF_MAX"
		printf '           %-22s %s connections, most to port %s%s: %s\n' "$net" "$n" "$port" "$( ((syn == 0)) || echo ", $syn half-open")" "$st"
		# shellcheck disable=SC2086  # a list
		fl_in_any "$net" ${AF_CAP//,/ } || unknown+="${unknown:+,}$net"
	done
	printf '           busiest address under it: %s connections\n' "${FL_BUSIEST:-0}"
	if ((${FL_BUSIEST:-0} * 2 > AF_MAX)); then
		printf '  %s! that is more than half of the limit. Operators in Iran put many customers behind one address: consider --max-conn %s%s\n' "$C_YELLOW" $((FL_BUSIEST * 3)) "$C_RESET"
	fi
	printf '  %sNever limited%s\n' "$C_BOLD" "$C_RESET"
	printf '           %s, %s\n' "${FL_NETS4// /, }" "${FL_NETS6// /, }"
	printf '           ports: %s (SSH: %s; tunnels: %s)\n' "${AF_PORTS//,/, }" "$NR_SSH" "${AF_TPORTS:-none}"
	[[ -z "$FL_GUESSED" ]] || printf '  %s! its config does not say which port is the tunnel'\''s, so none is limited: %s%s\n' "$C_YELLOW" "$FL_GUESSED" "$C_RESET"
	printf '           other ends of the tunnels: %s\n' "${AF_PEERS:-none with a public address found}"
	list=${AF_ALLOW}${QZOP_FLOOD_ALLOW:+,$QZOP_FLOOD_ALLOW}
	[[ -z "$list" ]] || printf '           allowed by you: %s\n' "${list#,}"
	printf '           every connection that exists, everything on tunnel interfaces, UDP\n'

	# --- conntrack ---------------------------------------------------------------
	r_line /proc/sys/net/netfilter/nf_conntrack_max 0
	max=$REPLY
	r_line /proc/sys/net/netfilter/nf_conntrack_count 0
	cnt=$REPLY est=${M[sockets/tcp_estab]:-0}
	is_uint "$est" || est=0
	# no other rule uses it yet: then it starts to follow every connection
	((cnt >= est)) || cnt=$((est * 2))
	if ((max > 0 && cnt * 100 / max > 70)); then
		_af_refuse "the connection table is $((cnt * 100 / max))% full ($cnt of $max): raise net.netfilter.nf_conntrack_max first (qzop --tune-kernel)"
		return
	fi

	# --- the rules -----------------------------------------------------------------
	old=$(fl_path "$FL_RULES")
	new=$(mktemp)
	af_render >"$new"
	if ! s=$(run_to 10 nft -c -f "$new" 2>&1); then
		rm -f -- "$new"
		_af_refuse "the kernel here does not take these rules (a container without the rights?): ${s%%$'\n'*}"
		return
	fi
	! run_to 5 nft list table "$FL_TABLE" >/dev/null 2>&1 || live=1
	! qz_svc_enabled "$FL_UNIT" || on=1
	[[ "$FL_MODE" == enforce ]] || FL_MAX=""
	AF_CHANGE=$(af_change "$new" "$old" "$live" "$on")
	rm -f -- "$new"
	if [[ "$AF_CHANGE" == none ]]; then
		_af_hint
		# shellcheck disable=SC2034  # read by qz_module_run
		QZ_MOD_NOOP="already in place ($AF_MODE), with its counts: not loaded again"
		return 10
	fi

	printf '\n  %sActions%s\n' "$C_BOLD" "$C_RESET"
	if [[ "$AF_CHANGE" != meta ]]; then
		printf '  %s~%s start a timer that undoes this in %s s, whatever happens to this session\n' "$C_YELLOW" "$C_RESET" "$AF_SECS"
		case "$AF_CHANGE" in
		new) s="load nftables table $FL_TABLE" ;;
		inplace) s="change nftables table $FL_TABLE in one step, its counts stay" ;;
		*) s="replace nftables table $FL_TABLE in one step (another --max-conn: it counts from 0 again)" ;;
		esac
		printf '  %s~%s %s\n' "$C_YELLOW" "$C_RESET" "$s"
		printf '      new connections of one address over %s: %s at the same time, or %s per second after %s at once%s\n' "${AF_DEV//,/, }" "$AF_MAX" "$AF_RATE" "$AF_BURST" \
			"$( ((!AF_PENALTY)) || echo "; then none for $AF_PENALTY s")"
		if [[ "$AF_MODE" == observe ]]; then
			printf '      what is over is counted, NOTHING is dropped (--observe)\n'
		else
			printf '      what is over is dropped until the address is under it again; what is open now stays%s\n' "$([[ "$AF_CHANGE" == inplace ]] || echo ", uncounted")"
		fi
		printf '  %s~%s check for a while: SSH, tunnels, traffic, new connections, who is hit; undo at once if one is wrong\n' "$C_YELLOW" "$C_RESET"
	fi
	printf '  %s~%s keep it, also after a reboot (%s, %s)\n' "$C_YELLOW" "$C_RESET" "$FL_RULES" "$FL_UNIT"
	printf '  %s! undo, any time: %s%s\n' "$C_DIM" "$AF_UNDO" "$C_RESET"
	[[ "$AF_MODE$FL_MODE" != enforceoff ]] || printf '  %s! not tried with --observe here yet: that counts for a while whom this would hit, and drops nothing%s\n' "$C_YELLOW" "$C_RESET"
	_af_hint
	# (a limit that is in effect already hits nobody new: a tunnel port to exempt
	# must not wait for the answer)
	if [[ -n "$unknown" && "$AF_MODE" == enforce ]] && ! ((live && AF_MAX >= ${FL_MAX:-999999})); then
		_af_refuse "over the limit already, and nobody has said what it is: $unknown
        a customer, a CDN, another server of yours:  qzop --anti-flood --yes --allow $unknown
        a flood, limit it:                           qzop --anti-flood --yes --cap $unknown
        only count for now:                          qzop --anti-flood --observe --yes"
		return
	fi
	AF_PLANNED=1
	return 0
}

# How to close what a flooder has open: the limits only stop new connections
_af_hint() {
	local s net n said=0 me=""
	((${#AF_OVER[@]})) || return 0
	if _nr_my_ssh "${AF_DEV%%,*}"; then
		read -r _ me _ <<<"$REPLY"
		nr_host "$me"
		me=$REPLY
	fi
	for s in "${AF_OVER[@]}"; do
		read -r net n _ <<<"$s"
		[[ "$net" != "$me" && "$net" != */* ]] || continue
		((said)) || printf '  %s! what is open already stays open, on top of what may be opened now. To close all of one address, without a restart of xray:%s\n' "$C_DIM" "$C_RESET"
		said=1
		printf '      sudo ss -K dst %s; sudo ss -K dst '\''[::ffff:%s]'\''   (%s connections)\n' "$net" "$net" "$n"
	done
	return 0
}

antiflood_backup_roots() {
	printf 'auto\t%s\t%s\n' "$FL_RULES" "$FL_UNIT"
	printf 'auto\t%s\t-\n' "$FL_F_UNIT"
	printf 'unit\t%s\t-\n' "$FL_UNIT"
}

# ===========================================================================
# Apply
# ===========================================================================
_af_disarm() {
	run_to 20 systemctl stop "$AF_TIMER.timer" >/dev/null 2>&1 || true
	run_to 20 systemctl reset-failed "$AF_TIMER.timer" "$AF_TIMER.service" >/dev/null 2>&1 || true
	! qz_svc_active "$AF_TIMER.timer" && ! qz_svc_active "$AF_TIMER.service"
}
_af_undo() {
	local rc=0
	AF_OPEN=0
	log_warn "undoing it now"
	run_to 30 /bin/bash "$(fl_path "$AF_R_SCRIPT")" || rc=$?
	if ((rc == 0)); then
		_af_disarm || true
		rm -f -- "$(fl_path "$AF_R_SCRIPT")"
	else
		log_error "it could not be undone: the timer tries again. By hand: sudo nft delete table $FL_TABLE"
	fi
	return "$rc"
}
_af_on_exit() {
	((AF_OPEN)) || return 0
	trap '' INT TERM HUP
	log_warn "ended before a decision" 2>/dev/null || true
	_af_undo 2>/dev/null || true
}

# shellcheck disable=SC2034  # NR_*: read by the checks of modules/25-nicring.sh
antiflood_apply() {
	((AF_PLANNED)) || {
		log_error "anti-flood: no plan"
		return 1
	}
	local new old script out dev=${AF_DEV%%,*}
	new=$(fl_path "$AF_R_NEW") old=$(fl_path "$AF_R_OLD") script=$(fl_path "$AF_R_SCRIPT")
	if [[ "$AF_CHANGE" == meta ]]; then
		_af_keep
		return
	fi
	NR_TUN=$(_nr_tunnels)
	NR_PPS=${W_RX_PPS[$dev]:-0} NR_MINE=0 NR_ACK0=""
	! _nr_my_ssh "$dev" || NR_MINE=1
	# shellcheck disable=SC2086  # a list of ports
	_nr_ssh_ports_up "$dev" $NR_SSH
	NR_HELLO=$REPLY
	NR_IN0=$(_nr_inbound "$dev")
	sleep 3
	NR_IN1=$(_nr_inbound "$dev")
	NR_IN_NEW=$(nr_news "$NR_IN0" <<<"$NR_IN1")

	_af_disarm || true
	rm -f -- "$old"
	if ! af_render | qz_write_file "$new" 0600 || ! af_revert_script | qz_write_file "$script" 0700 || ! bash -n "$script" ||
		! printf '%s\n' "$NR_TUN" | qz_write_file "$(fl_path "$AF_R_STATE")" 0600; then
		log_error "could not write to /run: nothing was changed"
		return 1
	fi
	if [[ "$AF_CHANGE" != new ]] && ! cp -- "$(fl_path "$FL_RULES")" "$old"; then return 1; fi
	# first the way back, then the change
	if ! out=$(run_to 20 systemd-run --quiet --collect --unit="$AF_TIMER" --description="qzop: undo --anti-flood" \
		--on-active="$AF_SECS" --timer-property=AccuracySec=1s /bin/bash "$script" 2>&1) || ! qz_svc_active "$AF_TIMER.timer"; then
		rm -f -- "$new" "$old" "$script" "$(fl_path "$AF_R_STATE")"
		log_error "the timer that undoes it did not start: nothing was changed (${out:-no message})"
		return 1
	fi
	_nr_uptime
	NR_DEADLINE=$((REPLY + AF_SECS))
	log_ok "$AF_TIMER.timer armed: undone in $AF_SECS s unless every check passes"
	qz_on_exit _af_on_exit
	AF_OPEN=1
	if [[ "$AF_CHANGE" == inplace ]]; then
		out=$(af_inplace <"$new" | run_to 30 nft -f - 2>&1) || {
			# (another qzop's table: replace it as a whole)
			log_info "not in place (${out%%$'\n'*}): replacing the table"
			AF_CHANGE=replace
		}
	fi
	if [[ "$AF_CHANGE" != inplace ]] && ! out=$(run_to 30 nft -f "$new" 2>&1); then
		log_error "nft did not load it: ${out%%$'\n'*}"
		_af_undo || true
		return 1
	fi
	log_ok "loaded: table $FL_TABLE ($AF_MODE) on ${AF_DEV//,/, }"
	if ! _af_decide "$dev" || ! _nr_time 5; then
		_af_undo || true
		return 1
	fi
	_af_disarm || {
		log_error "$AF_TIMER.timer could not be stopped"
		_af_undo || true
		return 1
	}
	_af_keep || {
		_af_undo || true
		return 1
	}
	AF_OPEN=0
	rm -f -- "$new" "$old" "$script" "$(fl_path "$AF_R_STATE")"
	log_info "undo, any time: $AF_UNDO"
	if [[ "$AF_MODE" == observe ]]; then
		log_info "nothing is dropped. In some hours, at the busiest time too: qzop --anti-flood --verify; then, to limit: qzop --anti-flood --yes"
	fi
	return 0
}
# May it stay? rc 1 = no, and says why
_af_decide() { # DEV
	local dev=$1 i n rc p out r0 r1 t0 w_look w_tun w_in sources
	read -r w_look w_tun w_in <<<"$QZOP_TEST_AF_WAIT"
	fl_shield_live
	[[ "$FL_LIVE" == 1 ]] || {
		log_error "the table is not in the kernel"
		return 1
	}
	# 1. SSH: a new connection to sshd, and the one this runs in
	out=$(gd_ssh_ports)
	gd_ssh_ok "$NR_SSH" "$out" || {
		log_error "sshd listened on '$NR_SSH' before, '${out:-nothing}' now"
		return 1
	}
	for p in $NR_HELLO; do
		for ((i = 1; i <= 3; i++)); do
			_nr_ssh_hello "$dev" "$p" && break
			sleep 1
		done
		((i <= 3)) || {
			log_error "sshd answered a new connection to port $p before and does not now"
			return 1
		}
	done
	_nr_time 15 || return 1
	rc=0
	_nr_ssh_alive "$dev" "$REPLY" || rc=$?
	((rc != 1)) || {
		log_error "the SSH connection this was started from does not answer any more, or is closed"
		return 1
	}

	# 2. for a while: traffic goes on, and only those are hit that are expected
	log_info "watching for $w_look s: traffic, and who is over a limit"
	_nr_rx_packets "$dev"
	r0=$REPLY t0=${EPOCHREALTIME/[.,]/}
	for ((i = 0; i < w_look; i++)); do
		_nr_time 5 || return 1
		sleep 1
		((i % 5 == 4 || i == w_look - 1)) || continue
		fl_shield_live
		[[ "$AF_MODE" == enforce ]] || continue
		sources=$(_af_sources)
		if out=$(printf '%s\n' "${FL_HITS[@]}" | af_surprise "$sources"); then
			log_error "$out"
			return 1
		fi
	done
	_nr_rx_packets "$dev"
	r1=$REPLY t0=$((${EPOCHREALTIME/[.,]/} - t0))
	n=$(((r1 - r0) * 1000000 / (t0 > 0 ? t0 : 1)))
	if ((NR_PPS >= 200 && n * 4 < NR_PPS)); then
		log_error "only $n packets per second come in over $dev, $NR_PPS before"
		return 1
	fi

	# 3. the tunnels that carried packets still do
	_nr_time "$w_tun" || return 1
	_nr_tunnels_ok "$(fl_path "$AF_R_STATE")" "$REPLY" || {
		log_error "$REPLY"
		return 1
	}

	# 4. new connections come in, if they did before
	n=$(_nr_inbound "$dev" | nr_news "$NR_IN1")
	if ((n == 0 && NR_IN_NEW)); then
		_nr_time "$w_in" || return 1
		for ((i = REPLY; i > 0 && !_QZ_DETACHED && n == 0; i--)); do
			sleep 1
			n=$(_nr_inbound "$dev" | nr_news "$NR_IN1")
		done
		((n)) || {
			log_error "nobody has opened a connection from outside since; $NR_IN_NEW did in the 3 s before"
			return 1
		}
	fi
	out="the tunnels carry packets"
	[[ -z "$NR_HELLO" ]] || out+=", sshd answers"
	((rc)) || out+=", your SSH connection answers"
	((n == 0)) || out+=", $n new connection(s) from outside"
	log_ok "$out"
	return 0
}
# How many addresses the limits have seen, or are connected: the larger number
_af_sources() {
	local n s
	# (one nft per set: 24.04's does not find a set in a list of commands)
	# shellcheck disable=SC2086  # family and name are two words
	n=$(for s in conns4 conns6; do run_to 5 nft list set $FL_TABLE "$s" 2>/dev/null || true; done | grep -oE 'ct count over' | wc -l)
	((n >= ${SS_PEERS% *})) || n=${SS_PEERS% *}
	echo $((n + ${#FL_HITS[@]}))
}
# Kept, also after a reboot
_af_keep() {
	if ! af_render | qz_write_file "$(fl_path "$FL_RULES")" 0600 || ! af_unit | qz_write_file "$(fl_path "$FL_F_UNIT")" 0644 ||
		! run_to 60 systemctl daemon-reload || ! qz_svc enable "$FL_UNIT" || ! run_to 30 systemctl start "$FL_UNIT"; then
		log_error "could not write or start what keeps it after a reboot"
		return 1
	fi
	log_ok "kept, also after a reboot ($FL_RULES)"
}

# ===========================================================================
# Verify / revert
# ===========================================================================
antiflood_verify() {
	[[ "$QZ_MOD_MODE" == verify ]] && _af_args "$@"
	local s net n syn port what=dropped rc=0
	printf '\n%s%s qzop %s - anti-flood verify%s\n' "$C_BOLD" "$QZ_HR" "$QZOP_VERSION" "$C_RESET"
	fl_shield_conf
	fl_shield_live
	if [[ "$FL_MODE" == off ]]; then
		if [[ "$FL_LIVE" == 1 ]]; then
			log_warn "a table $FL_TABLE is loaded that nothing keeps: qzop --anti-flood --revert removes it"
			return 1
		fi
		log_info "not set up here. What it would do: qzop --anti-flood --dry-run"
		return 0
	fi
	if [[ "$QZ_MOD_MODE" == verify ]]; then
		# shellcheck disable=SC2034  # read by _ss_scan
		SS_CROWD=$((FL_MAX / 2 < 250 ? FL_MAX / 2 : 250))
		discover_processes
		ss_scan_start
		discover_backhaul
		! ss_scan_load || fl_judge < <(printf '%s\n' "${SS_TOP[@]}")
	fi
	[[ "$FL_MODE" == enforce ]] || what="counted, not dropped"
	printf '  mode %s on %s since %(%F %T)T: %s connections per address, %s new per second after %s at once%s\n' "$FL_MODE" "${FL_DEV//,/, }" "${FL_AT:-0}" "$FL_MAX" "$FL_RATE" "$FL_BURST" \
		"$( ((${FL_PENALTY:-0} == 0)) || echo ", penalty $FL_PENALTY s")"
	# shellcheck disable=SC2153
	printf '  never limited: ports %s; tunnel ends %s; allowed by you %s\n' "${FL_PORTS//,/, }" "${FL_PEERS:-none}" "${FL_ALLOW:-none}${QZOP_FLOOD_ALLOW:+, $QZOP_FLOOD_ALLOW}"
	if [[ "$FL_LIVE" != 1 ]]; then
		log_error "the table is not in the kernel$([[ -n "$FL_LIVE" ]] || echo " (nft does not answer)"): something flushed the nftables rules. Again: qzop --anti-flood --yes"
		return 1
	fi
	printf '  new connections: %s passed; %s %s for too many at the same time, %s for too many per second%s\n' "${FL_N_PASS:-?}" "${FL_N_CONN:-?}" "$what" "${FL_N_RATE:-?}" \
		"$( ((${FL_PENALTY:-0} == 0)) || echo ", ${FL_N_PEN:-0} during a penalty")"
	n=0
	for s in "${FL_HITS[@]}"; do
		((n++)) || printf '  over a limit in the last 24 h (%s address(es)):\n' "${#FL_HITS[@]}"
		((n <= 10)) || break
		printf '    %-24s %s new connections %s\n' "${s% *}" "${s##* }" "$what"
	done
	((n)) || printf '  no address was over a limit in the last 24 h\n'
	AF_OVER=()
	if ((${#FL_SRC[@]})); then
		printf '  busiest addresses now:\n'
		for s in "${FL_SRC[@]}"; do
			read -r net n syn port <<<"$s"
			printf '    %-24s %s connections, most to port %s%s\n' "$net" "$n" "$port" "$( ((syn == 0)) || echo ", $syn half-open")"
			((n <= FL_MAX)) || AF_OVER+=("$s")
		done
	fi
	[[ -z "$FL_BUSIEST" ]] || printf '  busiest of all the others: %s connections\n' "$FL_BUSIEST"
	AF_DEV=$FL_DEV
	_af_hint
	if ! qz_svc_enabled "$FL_UNIT" || ! qz_svc_active "$FL_UNIT"; then
		log_error "$FL_UNIT is not enabled and started: it would be gone after a reboot. Again: qzop --anti-flood --yes"
		rc=1
	fi
	r_fl_open_ports
	if [[ -n "$REPLY" ]]; then
		log_error "tunnel or SSH port(s) not exempt, new since it was set up: $REPLY. Again: qzop --anti-flood --yes"
		rc=1
	fi
	((rc)) || log_ok "anti-flood: in effect and set at boot ($FL_MODE)"
	return "$rc"
}

antiflood_revert() {
	require_root "--anti-flood --revert"
	qz_enable_file_log
	qz_lock_acquire
	local roots scope live=0 f
	fl_shield_live
	[[ "$FL_LIVE" != 1 ]] || live=1
	if ((!live)) && [[ ! -e "$(fl_path "$FL_RULES")" && ! -e "$(fl_path "$FL_F_UNIT")" ]]; then
		log_ok "nothing to undo: no table $FL_TABLE here"
		return 0
	fi
	if [[ -e "$(fl_path "$FL_RULES")" ]]; then
		roots=$(mktemp)
		scope=$(mktemp)
		{
			bk_collect_roots
			antiflood_backup_roots
		} >"$roots"
		antiflood_backup_roots | awk '{ print "root\t" $0 }' >"$scope"
		backup_create "anti-flood:revert" "$roots" "$scope" >/dev/null
		rm -f -- "$roots" "$scope"
	fi
	if has_systemd; then
		_af_disarm || true
		run_to 30 systemctl disable --quiet "$FL_UNIT" >/dev/null 2>&1 || true
		run_to 30 systemctl stop "$FL_UNIT" >/dev/null 2>&1 || true
	fi
	for f in "$FL_RULES" "$FL_F_UNIT" "$AF_R_NEW" "$AF_R_OLD" "$AF_R_SCRIPT" "$AF_R_STATE"; do rm -f -- "$(fl_path "$f")"; done
	if has_systemd; then run_to 60 systemctl daemon-reload >/dev/null 2>&1 || true; fi
	! run_to 5 nft list table "$FL_TABLE" >/dev/null 2>&1 || run_to 10 nft delete table "$FL_TABLE" || true
	fl_shield_live
	[[ "$FL_LIVE" == 0 ]] || die "table $FL_TABLE is still there: sudo nft delete table $FL_TABLE" 1
	log_ok "removed: table $FL_TABLE and its files. No other rule was touched, no connection was closed"
}

antiflood_main() {
	local a
	for a in "$@"; do
		case "$a" in
		--revert | --off)
			antiflood_revert
			return
			;;
		esac
	done
	qz_module_run antiflood "$@"
}

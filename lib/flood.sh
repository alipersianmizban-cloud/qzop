#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop :: lib/flood.sh  -  one outside address with too many connections
# ---------------------------------------------------------------------------
# Read-only. Who holds how many TCP connections to this server, from the one
# `ss` every audit runs anyway (lib/profiler.sh: _ss_scan), and whether the
# limits of `qzop --anti-flood` (modules/26-antiflood.sh) are in the kernel.
#
# Counted: connections somebody outside opened, that is to a port something
# here listens on. What this server opened itself is not: an exit holds
# hundreds of connections to one address of Google or Telegram.
#
# Never counted, never limited:
#   - loopback, RFC 1918, 100.64/10, link-local, fc00::/7. The inner addresses
#     of the tunnels are in there: 10.10.1.2 may hold thousands
#   - the ports of Backhaul and rtun, whoever connects, and SSH's ports
#   - the public addresses of the tunnels' other ends
#   - what somebody allowed: QZOP_FLOOD_ALLOW in /etc/qzop/qzop.conf, --allow
# IPv6 counts per /64: one customer has at least that much.
#
# Addresses of ordinary clients are never written anywhere, only their number:
# an address appears in status.json, in a finding or in a log once it is over a
# threshold.
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_FLOOD_LOADED:-}" ]] && return 0
_QZOP_FLOOD_LOADED=1

: "${QZOP_FL_ROOT:=}"           # tests only: fake root for the files below
: "${QZOP_FLOOD_SOCKETS:=250}"  # connections of one address that make a finding
: "${QZOP_FLOOD_SYNRECV:=100}"  # ... or half-open ones
: "${QZOP_FLOOD_ALLOW:=}"       # addresses and networks that are fine, comma separated
# shellcheck disable=SC2034  # read by modules/26-antiflood.sh and lib/backup.sh
{
FL_TABLE="inet qzop_shield"
FL_RULES=/etc/qzop/qzop-shield.nft
FL_UNIT=qzop-shield.service
FL_F_UNIT=/etc/systemd/system/$FL_UNIT
}
FL_NETS4="10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16"
FL_NETS6="::1 fc00::/7 fe80::/10"

fl_path() { printf '%s%s\n' "$QZOP_FL_ROOT" "$1"; }

# awk: fl_net("[::ffff:192.0.2.1]:443") = 192.0.2.1, fl_net("[2001:db8:0:1::5]:443")
# = 2001:db8:0:1::/64; fl_priv(that) = 1 for the networks above
# shellcheck disable=SC2034  # used by lib/profiler.sh and the module, too
FL_AWK='
	function fl_port(a) { sub(/.*:/, "", a); return a }
	function fl_net(a,   h, t, i, n, m, g, k, v, o) {
		sub(/:[^:]*$/, "", a); gsub(/[][]/, "", a); sub(/%.*/, "", a); sub(/^::ffff:/, "", a)
		if (a !~ /:/) return a
		h = a; t = ""; i = index(a, "::")
		if (i) { h = substr(a, 1, i - 1); t = substr(a, i + 2) }
		n = h == "" ? 0 : split(h, g, ":"); m = t == "" ? 0 : split(t, k, ":")
		o = ""
		for (i = 1; i <= 4; i++) {
			v = i <= n ? g[i] : (i > 8 - m ? k[i - 8 + m] : "0")
			o = o (i > 1 ? ":" : "") v
		}
		if (a == "::1") return a
		sub(/(:0)+$/, "", o)
		return o "::/64"
	}
	function fl_priv(a) {
		if (a ~ /:/) return a == "::1" || a ~ /^f[cd]/ || a ~ /^fe[89ab]/
		return a ~ /^(0|10|127)\./ || a ~ /^192\.168\./ || a ~ /^169\.254\./ || a ~ /^172\.(1[6-9]|2[0-9]|3[01])\./ ||
			a ~ /^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\./
	}'

# --- addresses ---------------------------------------------------------------
fl_is_ip4() { # A.B.C.D or A.B.C.D/N
	[[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(/([0-9]{1,2}))?$ ]] || return 1
	((10#${BASH_REMATCH[1]} < 256 && 10#${BASH_REMATCH[2]} < 256 && 10#${BASH_REMATCH[3]} < 256 && 10#${BASH_REMATCH[4]} < 256)) || return 1
	[[ -z "${BASH_REMATCH[6]}" ]] || ((10#${BASH_REMATCH[6]} <= 32))
}
_fl_groups6() { # ADDRESS -> REPLY "g1 .. g8" as numbers; rc 1 = not one
	local a=${1,,} h t v out="" i
	local -a g=() k=()
	[[ "$a" =~ ^[0-9a-f:]+$ && "$a" == *:* && "$a" != *:::* && "$a" != *::*::* ]] || return 1
	if [[ "$a" == *::* ]]; then
		h=${a%%::*} t=${a#*::}
		[[ -z "$h" ]] || IFS=: read -r -a g <<<"$h"
		[[ -z "$t" ]] || IFS=: read -r -a k <<<"$t"
		((${#g[@]} + ${#k[@]} < 8)) || return 1
		while ((${#g[@]} + ${#k[@]} < 8)); do g+=(0); done
		g+=("${k[@]}")
	else
		IFS=: read -r -a g <<<"$a"
	fi
	((${#g[@]} == 8)) || return 1
	for ((i = 0; i < 8; i++)); do
		v=${g[i]}
		[[ "$v" =~ ^[0-9a-f]{1,4}$ ]] || return 1
		out+="$((16#$v)) "
	done
	REPLY=${out% }
}
fl_is_ip6() { # ADDRESS or ADDRESS/N
	local n=${1#*/}
	[[ "$1" != */* ]] || { [[ "$n" =~ ^[0-9]{1,3}$ ]] && ((10#$n <= 128)); } || return 1
	_fl_groups6 "${1%%/*}"
}
fl_in() { # ADDRESS NETWORK: is it in there? ("2001:db8:0:1::/64" as an address: its first one)
	local a=${1%%/*} net=${2%%/*} n i d x y
	local -a p=() q=()
	if fl_is_ip4 "$a" && fl_is_ip4 "$2"; then
		n=32
		[[ "$2" != */* ]] || n=$((10#${2#*/}))
		IFS=. read -r -a p <<<"$a"
		IFS=. read -r -a q <<<"$net"
		x=$(((10#${p[0]} << 24) | (10#${p[1]} << 16) | (10#${p[2]} << 8) | 10#${p[3]}))
		y=$(((10#${q[0]} << 24) | (10#${q[1]} << 16) | (10#${q[2]} << 8) | 10#${q[3]}))
		((n == 0 || (x >> (32 - n)) == (y >> (32 - n))))
		return
	fi
	fl_is_ip6 "$a" && fl_is_ip6 "$2" || return 1
	n=128
	[[ "$2" != */* ]] || n=$((10#${2#*/}))
	# connections are counted per /64: one address of it stands for all
	[[ "$1" != */64 ]] || ((n <= 64)) || n=64
	_fl_groups6 "$a" && read -r -a p <<<"$REPLY"
	_fl_groups6 "$net" && read -r -a q <<<"$REPLY"
	for ((i = 0; i < 8 && n > 0; i++, n -= 16)); do
		d=$((n >= 16 ? 0 : 16 - n))
		(((p[i] >> d) == (q[i] >> d))) || return 1
	done
	return 0
}
fl_in_any() { # ADDRESS NETWORK...
	local a=$1 n
	shift
	for n in "$@"; do ! fl_in "$a" "$n" || return 0; done
	return 1
}
# shellcheck disable=SC2086  # two lists
fl_is_private() { fl_in_any "$1" $FL_NETS4 $FL_NETS6; }
fl_host() { # "HOST:PORT", "[V6]:PORT", "HOST" -> REPLY HOST
	REPLY=$1
	case "$REPLY" in
	\[*\]*) REPLY=${REPLY#\[} REPLY=${REPLY%%\]*} ;;
	*:*:*) ;;
	*) REPLY=${REPLY%%:*} ;;
	esac
}

# --- what belongs to the tunnels ----------------------------------------------
# fl_tunnel_ports -> REPLY: the TCP ports other tunnel ends connect to. Of a
# Backhaul server the one in its config (bind_addr), not the user ports it
# forwards: those face the clients. Every port of rtun, and of a Backhaul
# process whose config does not say (FL_GUESSED: which).
FL_GUESSED=""
fl_tunnel_ports() {
	local id p t name pid ports out=" " sure=" "
	FL_GUESSED=""
	for id in "${BH_IDS[@]}"; do
		p=${BH[$id/cfg/bind_addr]:-}
		p=${p##*:}
		if [[ "$p" =~ ^[0-9]{1,5}$ ]] && ((10#$p > 0 && 10#$p < 65536)); then
			out+="$((10#$p)) " sure+="${BH[$id/pid]:-0} "
		elif [[ -n "${BH[$id/cfg/dst_ip]:-}" || "${BH[$id/mode]:-}" == client ]]; then
			# GRE, IPIP, ... or it connects by itself: no port to come in on
			sure+="${BH[$id/pid]:-0} "
		fi
	done
	for t in "${SS_TPORTS[@]}"; do
		read -r name pid ports <<<"$t"
		if [[ "$name" != rtun* ]]; then
			[[ "$sure" != *" $pid "* ]] || continue
			FL_GUESSED+="${FL_GUESSED:+, }$name (pid $pid): $ports"
		fi
		out+="$ports "
	done
	REPLY=""
	for p in $out; do [[ " $REPLY " == *" $p "* ]] || REPLY+="${REPLY:+ }$p"; done
}
# fl_config_peers -> REPLY: the hosts the tunnels' configs name as the other
# end (addresses and names). Without a process: every guardian tick asks.
fl_config_peers() {
	local id k out=" "
	for id in "${BH_IDS[@]}"; do
		for k in peer dst_ip remote_addr; do
			fl_host "${BH[$id/cfg/$k]:-}"
			[[ -z "$REPLY" || "$out" == *" $REPLY "* ]] || out+="$REPLY "
		done
	done
	REPLY=${out# }
}
# fl_rtun_peers -> REPLY: public IPv4 addresses in the command lines and config
# files of the running rtun processes. Nothing else of those files leaves here.
: "${QZOP_FL_PROC:=/proc}" # tests only
fl_rtun_peers() {
	local pid w l n
	local -a args
	_FL_IPS=" "
	for pid in "${RELAY_PIDS[@]}"; do
		[[ "${PROC_NAME[$pid]:-}" == rtun* ]] || continue
		mapfile -d '' -t args 2>/dev/null <"$QZOP_FL_PROC/$pid/cmdline" || continue
		for w in "${args[@]:1}"; do
			_fl_ips "$w"
			w=${w#--*=}
			[[ "$w" == /* ]] || w=$QZOP_FL_PROC/$pid/cwd/$w
			[[ -f "$w" && -r "$w" ]] || continue
			n=0
			while ((n++ < 1000)) && { IFS= read -r -n 4096 l || [[ -n "$l" ]]; }; do
				[[ "$l" =~ ^[[:space:]]*# ]] || _fl_ips "$l"
			done 2>/dev/null <"$w"
		done
	done
	REPLY=${_FL_IPS# }
}
_FL_IPS=""
_fl_ips() { # TEXT: its public IPv4 addresses, to _FL_IPS
	local t=$1 a
	while [[ "$t" =~ [0-9]+(\.[0-9]+)+ ]]; do
		a=${BASH_REMATCH[0]}
		t=${t#*"$a"}
		fl_is_ip4 "$a" || continue
		((10#${a%%.*} > 0 && 10#${a%%.*} < 224)) || continue
		[[ "$_FL_IPS" == *" $a "* ]] || fl_is_private "$a" || _FL_IPS+="$a "
	done
}

# --- who holds how many ---------------------------------------------------------
# fl_judge < "NET PORT ESTABLISHED SYN_RECV OWNER": the busiest addresses of
# _ss_scan -> FL_SRC ("NET CONNECTIONS SYN_RECV PORT", those over a threshold,
# the largest first), FL_BUSIEST (connections of the busiest one that is under
# it; empty = not known)
declare -ga FL_SRC=()
FL_BUSIEST=""
fl_judge() {
	local net port est syn own ports peers="" ssh="" asked=0 k i t skip
	local -A sum=() half=() top=() most=()
	local -a nets=() allow=()
	FL_SRC=() FL_BUSIEST=0
	fl_tunnel_ports
	ports=" $REPLY "
	read -r -a allow <<<"${QZOP_FLOOD_ALLOW//,/ } ${FL_ALLOW//,/ } ${FL_PEERS//,/ }"
	while read -r net port est syn own; do
		[[ "$port" =~ ^[0-9]+$ ]] || continue
		[[ "$own" != rtun* && "$own" != sshd* && "$own" != dropbear && "$ports" != *" $port "* ]] || continue
		if [[ "$own" == systemd || "$own" == - ]]; then # ssh.socket
			if ((!asked)); then
				asked=1
				if declare -F gd_ssh_ports >/dev/null; then ssh=${GD_SSH0:-$(gd_ssh_ports)}; fi
			fi
			[[ " $ssh " != *" $port "* ]] || continue
		fi
		[[ -n "${sum[$net]+x}" ]] || nets+=("$net")
		sum[$net]=$((${sum[$net]:-0} + est + syn))
		half[$net]=$((${half[$net]:-0} + syn))
		if ((est + syn > ${most[$net]:-0})); then most[$net]=$((est + syn)) top[$net]=$port; fi
	done
	for net in "${nets[@]}"; do
		# only now: files and networks are looked at for a few addresses
		skip=0
		if ((sum[$net] > FL_BUSIEST || sum[$net] >= QZOP_FLOOD_SOCKETS || half[$net] >= QZOP_FLOOD_SYNRECV)); then
			if [[ -z "$peers" ]]; then
				fl_config_peers
				peers=" $REPLY"
				fl_rtun_peers
				peers+=" $REPLY"
			fi
			# (an IPv6 peer stands for its /64, as everywhere here)
			for k in $peers "${allow[@]}"; do
				[[ "$k" =~ ^[0-9a-fA-F:.]+(/[0-9]+)?$ ]] || continue
				! fl_in "$net" "$k" || { skip=1 && break; }
			done
		fi
		((!skip)) || continue
		if ((sum[$net] < QZOP_FLOOD_SOCKETS && half[$net] < QZOP_FLOOD_SYNRECV)); then
			FL_BUSIEST=${sum[$net]}
			continue
		fi
		t="$net ${sum[$net]} ${half[$net]} ${top[$net]}"
		for ((i = ${#FL_SRC[@]}; i > 0; i--)); do
			read -r _ k _ <<<"${FL_SRC[i - 1]}"
			((k < sum[$net])) || break
			FL_SRC[i]=${FL_SRC[i - 1]}
		done
		FL_SRC[i]=$t
	done
	return 0
}

# --- the limits of --anti-flood -------------------------------------------------
# fl_meta KEY < the file -> its value in "# qzop-shield: k=v k=v ..."
fl_meta() { sed -n 's/^# qzop-shield: //p' | tr ' ' '\n' | awk -F= -v k="$1" '$1 == k { print $2; exit }'; }
# What is set up, from the file -> FL_MODE (off|observe|enforce) and the rest
# shellcheck disable=SC2034  # read by modules/26-antiflood.sh and lib/telemetry.sh
FL_MODE="" FL_MAX="" FL_RATE="" FL_BURST="" FL_PENALTY="" FL_ALLOW="" FL_CAP="" FL_DEV="" FL_AT="" FL_PORTS="" FL_PEERS="" FL_SETDEV=0
# shellcheck disable=SC2034
fl_shield_conf() {
	local w
	r_meta "$QZOP_FL_ROOT$FL_RULES" shield
	FL_MODE=off FL_MAX="" FL_RATE="" FL_BURST="" FL_PENALTY="" FL_ALLOW="" FL_CAP="" FL_DEV="" FL_AT="" FL_PORTS="" FL_PEERS="" FL_SETDEV=0
	for w in $REPLY; do
		case "$w" in
		mode=*) FL_MODE=${w#*=} ;;
		max=*) FL_MAX=${w#*=} ;;
		rate=*) FL_RATE=${w#*=} ;;
		burst=*) FL_BURST=${w#*=} ;;
		penalty=*) FL_PENALTY=${w#*=} ;;
		allow=*) FL_ALLOW=${w#*=} ;;
		cap=*) FL_CAP=${w#*=} ;;
		dev=*) FL_DEV=${w#*=} ;;
		setdev=*) FL_SETDEV=${w#*=} ;;
		at=*) FL_AT=${w#*=} ;;
		ports=*) FL_PORTS=${w#*=} ;;
		peers=*) FL_PEERS=${w#*=} ;;
		esac
	done
	[[ "$FL_MODE" =~ ^(observe|enforce)$ ]] || FL_MODE=off
}
# fl_shield_live: what the kernel has -> FL_LIVE (1, 0, "" = not known),
# FL_N_CONN, FL_N_RATE, FL_N_PEN, FL_N_PASS (new connections) and FL_HITS
# ("NET N", most first). One nft, one more for the addresses if there are any
# (each by itself: nft 1.0.9 does not find the sets when it reads the list from
# a file), and only where the limits are set up.
FL_LIVE="" FL_N_CONN="" FL_N_RATE="" FL_N_PEN="" FL_N_PASS=""
declare -ga FL_HITS=()
# shellcheck disable=SC2034
fl_shield_live() {
	local out rc=0 k a b v4=0 v6=0
	FL_LIVE="" FL_N_CONN="" FL_N_RATE="" FL_N_PEN="" FL_N_PASS="" FL_HITS=()
	have nft || return 0
	out=$(run_to 5 nft list chain "$FL_TABLE" guard 2>&1) || rc=$?
	if ((rc)); then
		[[ "$out" != *"No such file or directory"* ]] || FL_LIVE=0
		return 0
	fi
	FL_LIVE=1 FL_N_CONN=0 FL_N_RATE=0 FL_N_PEN=0 FL_N_PASS=0
	while read -r k a b; do
		case "$k" in
		connections) FL_N_CONN=$a ;;
		rate) FL_N_RATE=$a ;;
		penalty) FL_N_PEN=$a ;;
		passed) FL_N_PASS=$a ;;
		v4) v4=$a ;;
		v6) v6=$a ;;
		esac
	done < <(fl_live_parse <<<"$out")
	((v4 + v6)) || return 0
	while read -r _ a b; do FL_HITS+=("$a $b"); done < <({
		((!v4)) || run_to 5 nft list set "$FL_TABLE" hits4 || true
		((!v6)) || run_to 5 nft list set "$FL_TABLE" hits6 || true
	} 2>/dev/null | fl_live_parse)
	return 0
}
# fl_live_parse < nft list chain or set -> "connections N", "rate N", ..., "v4 N"
# (over any limit), and "hit NET N", most first
fl_live_parse() {
	awk '
		/hook prerouting/ { on = 1 }
		/comment "(connections|rate|penalty|passed)"/ && match($0, /counter packets [0-9]+/) {
			n = substr($0, RSTART + 16, RLENGTH - 16)
			k = $0; sub(/.*comment "/, "", k); sub(/".*/, "", k); c[k] += n
			if (k != "passed") c[/ip6 saddr/ ? "v6" : "v4"] += n
			next
		}
		/^[ \t]*set hits/ { v6 = /hits6/; e = 0 }
		/elements = \{/ { sub(/.*elements = \{/, ""); e = 1 }
		e {
			n = split($0, p, ",")
			for (i = 1; i <= n; i++) if (match(p[i], /packets [0-9]+/)) {
				k = substr(p[i], RSTART + 8, RLENGTH - 8)
				split(p[i], w, " ")
				h[w[1] (v6 ? "/64" : "")] = k
			}
			if (/\}/) e = 0
		}
		END {
			for (k in c) print k, c[k]
			for (k in h) print "hit", k, h[k] | "sort -k3,3nr"
		}'
}

# --- in the audit ------------------------------------------------------------------
# What the counted connections and the limits say: findings, the report's lines
fl_section() {
	local s net n syn port st=OK txt="" k=0 more="" m
	FL_SRC=() FL_BUSIEST="" FL_LIVE=""
	fl_shield_conf
	if ss_scan_load; then fl_judge < <(printf '%s\n' "${SS_TOP[@]}"); fi
	[[ "$FL_MODE" == off ]] || fl_shield_live
	for s in "${FL_SRC[@]}"; do
		read -r net n syn port <<<"$s"
		k=$((k + 1))
		((k > 3)) || txt+="${txt:+, }$net: $n to port $port$( ((syn == 0)) || echo " ($syn half-open)")"
	done
	((k <= 3)) || txt+=" and $((k - 3)) more"
	if ((k)); then
		# held at the limit is what the limits are for: nobody has to do anything
		more="" m=1
		for s in "${FL_SRC[@]}"; do
			read -r _ n _ <<<"$s"
			[[ "$FL_MODE" == enforce && "$FL_LIVE" == 1 ]] && ((n <= FL_MAX + FL_MAX / 20)) || m=0
		done
		if ((m)); then
			finding conn_flood kernel 0 INFO "Held at the limit of $FL_MAX connections: $txt" "Nothing to do: qzop --anti-flood --verify shows what it drops" "2"
		else
			st=WARN
			more="Limit new connections per address: qzop --anti-flood --dry-run"
			[[ "$FL_MODE" != enforce ]] || more="New connections are limited; those from before stay until they are closed: qzop --anti-flood --verify shows how"
			finding conn_flood kernel 3 WARN "Outside address with very many connections: $txt" "$more" "2"
		fi
	fi
	# shellcheck disable=SC2153
	if [[ -n "$FL_BUSIEST" ]]; then rpt_kv "busiest client address" "${txt:+$txt; next: }$FL_BUSIEST connections (${SS_PEERS% *} addresses in all)" "$st"; fi
	[[ "$FL_MODE" != off ]] || return 0
	st=OK
	if [[ "$FL_LIVE" == 0 ]]; then
		st=WARN
		finding anti_flood_missing kernel 2 WARN "The limits of --anti-flood are set up but not in the kernel" "Something flushed the nftables rules (nft flush ruleset, a restart of nftables.service). Again: qzop --anti-flood --yes" "2"
	fi
	r_fl_open_ports
	if [[ -n "$REPLY" ]]; then
		st=WARN
		finding anti_flood_ports kernel 2 WARN "The limits of --anti-flood apply to a tunnel or SSH port: $REPLY" "It was not there when they were set up. Again, with the ports of now: qzop --anti-flood --yes" "2"
	fi
	rpt_kv "anti-flood" "$FL_MODE, $FL_MAX connections and $FL_RATE new per second and address$([[ "$FL_LIVE" != 0 ]] || echo ", NOT in the kernel")" "$st"
	return 0
}
# Tunnel and SSH ports the limits do not know of -> REPLY "" = none
r_fl_open_ports() {
	local p out="" ssh=""
	fl_tunnel_ports
	if declare -F gd_ssh_ports >/dev/null; then ssh=${GD_SSH0:-$(gd_ssh_ports)}; fi
	for p in $REPLY $ssh; do
		[[ ",$FL_PORTS," == *",$p,"* || " $out " == *" $p "* ]] || out+="${out:+ }$p"
	done
	REPLY=$out
}

#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop-capture  -  a read-only recording of one server at peak hour
# ---------------------------------------------------------------------------
# One file that needs nothing of qzop. It writes a compressed bundle:
#   header.json     the server at the start and at the end, and what changed
#   samples.jsonl   one line per interval, with real differences of counters
#   summary.md      the same as tables, and what stands out
#
#   sudo bash qzop-capture.sh --duration 15m --background
#
# Read-only: it changes no setting, rule, service or file of the server, sends
# no signal to anything (so dnsmasq's stale counter is the one the guardian
# read last), and loads no kernel module for nftables. It writes to a directory
# of its own under --out and to /run/qzop-capture (memory), both gone at the end.
#
# Private: x-ui.db, configs of xray, Backhaul and rtun, SSH keys, command lines
# and environments are never opened. Addresses of clients are counted in memory
# and written nowhere: ss goes through a pipe, never through a file. Before the
# bundle is packed, whatever looks like a public address, a link, a UUID or an
# e-mail address is replaced (it finds nothing unless a name contains one).
#
# Cheap: per sample one awk reads all of /proc by itself; next to it run one
# ethtool, tc, stat and ss, one nft where --anti-flood is set up, and a dig
# every 30 s. Everything has a time limit and runs with nice 10, idle I/O. What
# it uses itself is in every sample ("self") and in the summary.
#
# Samples are taken at whole multiples of the interval (10:00:00, 10:00:10,
# ...), so captures of a relay and of an exit fit together line by line.
#
# Differences: a counter that went back (a restart, a new interface, a driver
# reset) gives null for that interval and its name in "resets", never a
# negative or an invented number. softnet_stat has 32 bits: its wrap is counted.
# ---------------------------------------------------------------------------
set -euo pipefail
export LC_ALL=C TZ=UTC
PATH=$PATH:/usr/sbin:/usr/bin:/sbin:/bin
umask 077

CAP_VERSION=1
CAP_FORMAT=1 # of the three files; another number = fields were renamed

# Tests only: another root for /proc, /sys, /run, /etc and /var; another cap;
# QZOP_CAPTURE_RUN = another working directory than /run/qzop-capture
ROOT=${QZOP_CAPTURE_ROOT:-}
MAX_BYTES=${QZOP_CAPTURE_MAX_BYTES:-$((50 << 20))}

DURATION=900 INTERVAL=10 OUT=/tmp TOP_IPS=0 BACKGROUND=0
SLOW_EVERY=6 # samples between two readings of Pss_Anon and RTTs

usage() {
	cat <<'EOF_USAGE'
qzop-capture.sh [options]     (as root; Ubuntu 24.04 and 26.04)

Records what this server does for a while, read-only, and packs it into one
file: qzop-capture-<host>-<UTC>.tar.gz. Ctrl-C ends it early, with a complete
bundle.

  --duration D        how long: 90s, 15m, 1h (15m; at most 24h)
  --interval S        seconds between two samples, 5 to 300 (10)
  --out DIR           where the bundle goes (/tmp)
  --background        run detached; prints the PID, the log and how to stop it
  --include-top-ips   name addresses with 250 connections or 100 half-open ones,
                      and give the busiest others a label (src1, src2, ...).
                      Without it only numbers are written. Addresses of ordinary
                      clients are never written
  --version, --help

Never written: configs, tokens, UUIDs, links, e-mail addresses, keys.
EOF_USAGE
}

# --- small things ------------------------------------------------------------
say() { printf '%s\n' "$*"; }
die() {
	printf 'qzop-capture: %s\n' "$1" >&2
	exit "${2:-1}"
}
have() { command -v -- "$1" >/dev/null 2>&1; }
lim() { timeout -k 1 "$@" 2>/dev/null; } # SECONDS COMMAND...
rd() {                                   # FILE -> REPLY: its first line, "" when there is none
	REPLY=""
	{ IFS= read -r REPLY <"$ROOT$1"; } 2>/dev/null || true
}
js() { # TEXT -> REPLY: a JSON string (plain ASCII)
	REPLY=${1//\\/\\\\}
	REPLY=${REPLY//\"/\\\"}
	REPLY="\"${REPLY//[^ -~]/?}\""
}
jn() { # NUMBER -> REPLY: the number, or null
	if [[ "${1:-}" =~ ^-?(0|[1-9][0-9]*)(\.[0-9]+)?$ ]]; then REPLY=$1; else REPLY=null; fi
}
now_ms() { # -> REPLY
	REPLY=${EPOCHREALTIME/[.,]/}
	REPLY=${REPLY%???}
}

# --- options -----------------------------------------------------------------
parse_args() {
	local v
	while (($#)); do
		if [[ "$1" == --*=* ]]; then
			v=$1
			shift
			set -- "${v%%=*}" "${v#*=}" "$@"
		fi
		v=""
		case "$1" in
		--duration)
			[[ "${2:-}" =~ ^([1-9][0-9]{0,5})([smh]?)$ ]] || die "--duration needs a time like 90s, 15m or 1h" 2
			DURATION=${BASH_REMATCH[1]}
			case "${BASH_REMATCH[2]}" in m) DURATION=$((DURATION * 60)) ;; h) DURATION=$((DURATION * 3600)) ;; esac
			shift
			;;
		--interval)
			[[ ! "${2:-}" =~ ^([1-9][0-9]{0,2})s?$ ]] || INTERVAL=${BASH_REMATCH[1]} v=ok
			[[ "$v" == ok && INTERVAL -ge 5 && INTERVAL -le 300 ]] || die "--interval needs 5 to 300 seconds" 2
			shift
			;;
		--out)
			[[ -n "${2:-}" ]] || die "--out needs a directory" 2
			OUT=$2
			shift
			;;
		--include-top-ips) TOP_IPS=1 ;;
		--background) BACKGROUND=1 ;;
		--version)
			say "qzop-capture $CAP_VERSION"
			exit 0
			;;
		-h | --help)
			usage
			exit 0
			;;
		*) die "unknown option $1 (see --help)" 2 ;;
		esac
		shift
	done
	((DURATION <= 86400)) || die "--duration: at most 24h" 2
	((DURATION >= INTERVAL)) || die "--duration is shorter than one --interval" 2
}
check_host() {
	local id="" ver="" k v
	[[ $EUID -eq 0 ]] || die "needs root (sudo): xray's memory and open files are not readable otherwise"
	while IFS='=' read -r k v; do
		v=${v//\"/}
		case "$k" in ID) id=$v ;; VERSION_ID) ver=$v ;; esac
	done 2>/dev/null <"$ROOT/etc/os-release" || true
	[[ "$id/$ver" == ubuntu/24.04 || "$id/$ver" == ubuntu/26.04 ]] || die "for Ubuntu 24.04 and 26.04 only, this is ${id:-unknown} ${ver:-}"
	[[ -d "$OUT" && -w "$OUT" ]] || die "--out: $OUT is not a directory that can be written"
	OUT=$(cd -- "$OUT" && pwd)
	for k in awk ss timeout tar gzip; do have "$k" || die "$k is needed"; done
	free_kib "$OUT"
	((REPLY >= 100 * 1024)) || die "--out: less than 100 MiB free in $OUT"
}
free_kib() { # DIR -> REPLY
	local a s
	read -r a s < <(stat -f -c '%a %S' -- "$1" 2>/dev/null || echo "0 0")
	REPLY=$((a * s / 1024))
}

# ===========================================================================
# awk: one sample. Reads /proc itself; stdin is ss. Runs with gawk and mawk.
# Variables: root state prev line met ctl watch (files), nic nicup tcup eth tc
# nft fds extra status, t due n base slow hz page self tuns ports maybe peers
# top; the process ids are in $PIDS.
# ===========================================================================
# shellcheck disable=SC2016  # awk
AWK_NET='
	function port(a) { sub(/.*:/, "", a); return a }
	# "[::ffff:192.0.2.1]:443" = 192.0.2.1, "[2001:db8:0:1::5]:443" = 2001:db8:0:1::/64
	function net(a,   h, t, i, n, m, g, k, v, o) {
		sub(/:[^:]*$/, "", a); gsub(/[][]/, "", a); sub(/%.*/, "", a); sub(/^::ffff:/, "", a)
		if (a !~ /:/) return a
		if (a == "::1") return a
		h = a; t = ""; i = index(a, "::")
		if (i) { h = substr(a, 1, i - 1); t = substr(a, i + 2) }
		n = h == "" ? 0 : split(h, g, ":"); m = t == "" ? 0 : split(t, k, ":")
		o = ""
		for (i = 1; i <= 4; i++) {
			v = i <= n ? g[i] : (i > 8 - m ? k[i - 8 + m] : "0")
			o = o (i > 1 ? ":" : "") v
		}
		sub(/(:0)+$/, "", o)
		return o "::/64"
	}
	function priv(a) {
		if (a ~ /:/) return a == "::1" || a ~ /^f[cd]/ || a ~ /^fe[89ab]/ || a ~ /^::\//
		return a ~ /^(0|10|127)\./ || a ~ /^192\.168\./ || a ~ /^169\.254\./ || a ~ /^172\.(1[6-9]|2[0-9]|3[01])\./ ||
			a ~ /^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\./
	}'
# shellcheck disable=SC2016
AWK_SAMPLE=$AWK_NET'
	function num(v) { return v == "" ? "null" : sprintf("%.0f", v) }
	function dec(v, p) { return v == "" ? "null" : sprintf("%." p "f", v) }
	function str(s) { gsub(/[^ !#-\[\]-~]/, "_", s); return "\"" s "\"" }
	function sec(k, v) { LINE = LINE ",\"" k "\":" v }
	function put(k, v) { C[k] = v; printf "c\t%s\t%.0f\n", k, v >state }
	function met_(k, v) { if (v != "") printf "m %s %.6f .\n", k, v >met }
	# the difference since the last sample; "" = not known, or it began again
	function delta(k,   d) {
		if (!(k in P) || !(k in C)) return ""
		d = C[k] - P[k]
		if (d < 0) {
			if (nreset++ < 20) RESETS = RESETS (RESETS == "" ? "" : ",") str(k)
			return ""
		}
		return d
	}
	function delta32(k) { # a counter of 32 bits
		if ((k in P) && (k in C) && C[k] < P[k] && P[k] >= 3221225472 && C[k] < 1073741824) return C[k] - P[k] + 4294967296
		return delta(k)
	}
	function since(k) { return (k in P) && (k in C) && C[k] > P[k] ? (C[k] - P[k]) / 100 : "" } # hundredths -> s
	function hex(s,   i, v) {
		v = 0
		for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1
		return v
	}
	function rate(d, s) { return d == "" || s == "" || s <= 0 ? "" : d / s }
	function first(f,   l) { l = ""; if ((getline l < f) <= 0) l = ""; close(f); return l }
	function size(s,   v) { v = s + 0; if (s ~ /K/) v *= 1024; if (s ~ /M/) v *= 1048576; return v }

	function read_cpu(   f, l, a, n, id, i, t, k, v, busy, best) {
		f = root "/proc/stat"; NC = 0
		while ((getline l < f) > 0) {
			n = split(l, a, " ")
			if (a[1] == "btime") BTIME = a[2] + 0
			else if (a[1] == "procs_blocked") BLOCKED = a[2] + 0
			else if (a[1] == "ctxt") put("ctxt", a[2])
			if (a[1] !~ /^cpu/) continue
			id = a[1]
			put(id ".u", a[2] + a[3]); put(id ".s", a[4] + a[7]); put(id ".i", a[5]); put(id ".w", a[6]); put(id ".q", a[8]); put(id ".st", a[9])
			if (id != "cpu") CPUS[++NC] = id
		}
		close(f)
	}
	function cpu_pct(id,   k, i, d, t, o) { # "u,s,i,w,q,st", X[] has them, too
		split("u s i w q st", k, " "); t = 0
		for (i = 1; i <= 6; i++) {
			if (!((id "." k[i]) in P)) return ""
			d = C[id "." k[i]] - P[id "." k[i]]
			X[i] = d > 0 ? d : 0 # (idle and iowait may go back by a tick)
			t += X[i]
		}
		if (t <= 0) return ""
		o = ""
		for (i = 1; i <= 6; i++) { X[i] = X[i] * 100 / t; o = o (i > 1 ? "," : "") sprintf("%.1f", X[i]) }
		return o
	}
	function out_cpu(   o, p, i, lo, hi, cs, l, a, load) {
		p = cpu_pct("cpu")
		o = "{\"pct\":" (p == "" ? "null" : "[" p "]")
		if (p != "") {
			met_("cpu.user", X[1]); met_("cpu.system", X[2]); met_("cpu.idle", X[3]); met_("cpu.iowait", X[4]); met_("cpu.softirq", X[5]); met_("cpu.steal", X[6])
		}
		o = o ",\"per\":["
		lo = 101; hi = -1
		for (i = 1; i <= NC; i++) {
			p = cpu_pct(CPUS[i])
			o = o (i > 1 ? "," : "") (p == "" ? "null" : "[" p "]")
			if (p == "") continue
			if (X[3] < lo) lo = X[3]
			if (X[5] > hi) hi = X[5]
			printf "p %s %.1f %.1f %.1f .\n", substr(CPUS[i], 4), X[3], X[5], X[6] >met
		}
		if (hi >= 0) { met_("cpu.busiest_idle", lo); met_("cpu.busiest_softirq", hi) }
		l = first(root "/proc/loadavg"); split(l, a, /[ \/]/)
		load = a[1]
		o = o "],\"load\":" (l == "" ? "null" : "[" a[1] + 0 "," a[2] + 0 "," a[3] + 0 "]") ",\"running\":" num(a[4]) ",\"blocked\":" num(BLOCKED)
		if (l != "" && NC) met_("load.per_core", load / NC)
		o = o ",\"ctxt_per_s\":" num(rate(delta("ctxt"), DT)) "}"
		sec("cpu", o)
	}
	function out_psi(   r, i, f, l, a, x, o, v, k, d, has) {
		split("cpu memory io", r, " "); o = ""
		for (i = 1; i <= 3; i++) {
			f = root "/proc/pressure/" r[i]; has = ""
			while ((getline l < f) > 0) {
				split(l, a, /[ =]/) # some avg10 N avg60 N avg300 N total N
				k = "psi." r[i] "." a[1]
				put(k, a[9])
				d = delta(k); v = (d == "" || DT <= 0) ? "" : d / DT / 10000
				if (v != "" && v > 100) v = 100
				has = has (has == "" ? "" : ",") "\"" a[1] "10\":" a[3] + 0 ",\"" a[1] "\":" dec(v, 2)
				met_(k, v)
			}
			close(f)
			o = o (i > 1 ? "," : "") "\"" r[i] "\":" (has == "" ? "null" : "{" has "}")
		}
		sec("psi", "{" o "}")
	}
	function out_mem(   f, l, a, o, k, n, i, w, z, s, j, big) {
		f = root "/proc/meminfo"
		while ((getline l < f) > 0) { split(l, a, /[ :]+/); MEM[a[1]] = a[2] }
		close(f)
		n = split("MemAvailable MemFree Buffers Cached Slab SReclaimable SUnreclaim AnonPages Dirty", w, " ")
		o = "\"SwapUsed\":" ("SwapTotal" in MEM ? num(MEM["SwapTotal"] - MEM["SwapFree"]) : "null")
		for (i = 1; i <= n; i++) o = o ",\"" w[i] "\":" (w[i] in MEM ? num(MEM[w[i]]) : "null")
		sec("mem_kib", "{" o "}")
		if ("MemAvailable" in MEM) { met_("mem.available_mib", MEM["MemAvailable"] / 1024); met_("mem.swap_used_mib", (MEM["SwapTotal"] - MEM["SwapFree"]) / 1024) }
		if ("SUnreclaim" in MEM) met_("mem.slab_unreclaimable_mib", MEM["SUnreclaim"] / 1024)
		# free blocks of 256 KiB to 4 MiB: what a ring change needs
		f = root "/proc/buddyinfo"; o = ""; n = 0
		while ((getline l < f) > 0) {
			split(l, a, " "); z = a[4]
			if (!(z in ZN)) { ZN[z] = 1; Z[++n] = z }
			for (i = 6; i <= 10; i++) B[z, i] += a[5 + i]
		}
		close(f)
		for (j = 1; j <= n; j++) {
			s = ""; big = 0
			for (i = 6; i <= 10; i++) { s = s (i > 6 ? "," : "") B[Z[j], i] + 0; big += B[Z[j], i] }
			o = o (j > 1 ? "," : "") str(Z[j]) ":[" s "]"
			if (Z[j] == "DMA32") met_("mem.dma32_blocks_6_10", big)
		}
		sec("buddy_6_10", "{" o "}")
		f = root "/proc/vmstat"; o = ""
		while ((getline l < f) > 0) {
			split(l, a, " ")
			if (a[1] !~ /^(pswpin|pswpout|pgmajfault|allocstall_normal|allocstall_dma32|allocstall_movable|compact_stall|compact_fail|oom_kill|pgscan_direct|pgscan_kswapd)$/) continue
			put("vm." a[1], a[2]); s = delta("vm." a[1])
			if (s > 0) o = o (o == "" ? "" : ",") "\"" a[1] "\":" num(s)
			if (a[1] ~ /^(pswpin|pswpout|oom_kill)$/) met_("vm." a[1], s)
		}
		close(f)
		sec("vm", "{" o "}")
	}

	# --- processes ---------------------------------------------------------------
	function unit_of(pid,   l, f, u, n, a) {
		f = root "/proc/" pid "/cgroup"; u = ""
		while ((getline l < f) > 0) if (l ~ /^0::/) { n = split(l, a, "/"); for (; n > 1; n--) if (a[n] ~ /\.service$/) { u = a[n]; break } }
		close(f)
		return u
	}
	function out_proc(   n, p, i, l, a, id, c, x, o, k, d, cpu, f, best, bi, tn, ev, w, unit, pss) {
		n = split(ENVIRON["PIDS"], p, " "); o = ""
		for (i = 1; i <= n; i++) {
			l = first(root "/proc/" p[i] "/stat")
			if (l == "" || p[i] == self) continue
			c = l; sub(/^[^(]*\(/, "", c); x = c; sub(/\)[^)]*$/, "", c); sub(/^.*\) /, "", x)
			split(x, a, " ")
			# a[]: state ppid . . . . . minflt . majflt . utime stime . . . . threads . start . rss
			if (a[2] == self) continue
			id = p[i] ":" a[20]
			put("t." id, a[12] + a[13]); d = delta("t." id)
			cpu = rate(d, DT); if (cpu != "") cpu = cpu * 100 / hz
			if (cpu > 0.5) { TC[++tn] = cpu; TCN[tn] = c }
			if (a[2] == 2 || p[i] == 2) continue # kernel threads
			unit = (id in U) ? U[id] : unit_of(p[i])
			if (tolower(c) !~ /^(xray|x-ui|backhaul|rtun|dnsmasq)/ && tolower(unit) !~ /^(xray|x-ui|backhaul|rtun|dnsmasq|tunnel-premium)/) {
				printf "u\t%s\t%s\n", id, unit >state
				continue
			}
			c = substr(c, 1, 15); gsub(/[ \t]/, "_", c)
			printf "u\t%s\t%s\n", id, unit >state
			printf "w\t%s\t%s\t%s\n", id, c, unit >state
			W[id] = c "\t" unit
			print root "/proc/" p[i] "/fd" >watch
			put("j." id, a[10])
			pss = ""
			if (slow) {
				f = root "/proc/" p[i] "/smaps_rollup"
				while ((getline l < f) > 0) if (l ~ /^Pss_Anon:/) { split(l, w, " "); pss = w[2] }
				close(f)
			}
			o = o (o == "" ? "" : ",") "{\"name\":" str(c) ",\"unit\":" (unit == "" ? "null" : str(unit)) ",\"pid\":" p[i] ",\"start_unix\":" num(BTIME + a[20] / hz) \
				",\"rss_kib\":" num(a[22] * page / 1024) ",\"cpu_ticks\":" num(d) ",\"cpu_pct\":" dec(cpu, 1) ",\"threads\":" num(a[18]) ",\"majflt\":" num(delta("j." id)) \
				",\"fds\":" ((p[i] in FD) ? num(FD[p[i]]) : "null") (slow ? ",\"pss_anon_kib\":" num(pss) : "") "}"
			printf "x %s %s %s %.2f %.0f %s .\n", c, (unit == "" ? "-" : unit), id, t, a[22] * page / 1024, (cpu == "" ? "-" : sprintf("%.1f", cpu)) >met
			if (tolower(c) ~ /^xray/) { XR += a[22] * page / 1048576; XN++; if (cpu != "") XC += cpu }
		}
		sec("proc", "[" o "]")
		if (XN) { met_("xray.rss_mib", XR); if (!base) met_("xray.cpu_pct", XC) }
		# who takes the CPU, whatever it is called
		o = ""
		for (i = 1; i <= 5; i++) {
			best = 0
			for (k = 1; k <= tn; k++) if (TC[k] > best) { best = TC[k]; bi = k }
			if (!best) break
			TC[bi] = 0
			o = o (o == "" ? "" : ",") "[" str(TCN[bi]) "," sprintf("%.1f", best) "]"
		}
		sec("top_cpu", "[" o "]")
		# a process that is new or gone since the last sample
		ev = ""
		if (!base) {
			for (id in W) if (!(id in PW)) ev = ev event("started", id, W[id])
			for (id in PW) if (!(id in W)) ev = ev event("gone", id, PW[id])
		}
		if (ev != "") print "refresh" >ctl
		sec("events", "[" substr(ev, 2) "]")
	}
	function event(what, id, v,   a, b) {
		split(v, a, "\t"); split(id, b, ":")
		printf "e %.0f %s %s %s %s .\n", t, what, a[1], (a[2] == "" ? "-" : a[2]), b[1] >met
		return ",{\"event\":\"" what "\",\"name\":" str(a[1]) ",\"unit\":" (a[2] == "" ? "null" : str(a[2])) ",\"pid\":" b[1] ",\"start_unix\":" num(BTIME + b[2] / hz) "}"
	}

	# --- network -------------------------------------------------------------------
	function read_dev(   f, l, a, n, i, d, w, k, x) {
		f = root "/proc/net/dev"
		w = " " nic " " tuns " "
		while ((getline l < f) > 0) {
			if (!sub(/:/, " ", l)) continue
			split(l, a, " ")
			if (!index(w, " " a[1] " ")) continue
			d = a[1]; DEVS[d] = 1
			# an interface that was made again counts from 0: another index, another key
			x = first(root "/sys/class/net/" d "/ifindex"); IX[d] = "if." d "#" x "."
			k = IX[d]
			put(k "rx_bytes", a[2]); put(k "rx_pkts", a[3]); put(k "rx_err", a[4]); put(k "rx_drop", a[5]); put(k "rx_fifo", a[6])
			put(k "tx_bytes", a[10]); put(k "tx_pkts", a[11]); put(k "tx_err", a[12]); put(k "tx_drop", a[13])
		}
		close(f)
	}
	function dev_json(d,   n, w, i, o, k) {
		n = split("rx_pkts rx_bytes rx_drop rx_err rx_fifo tx_pkts tx_bytes tx_drop tx_err", w, " "); o = ""
		for (i = 1; i <= n; i++) { k = IX[d] w[i]; D[d, w[i]] = delta(k); o = o (i > 1 ? "," : "") "\"" w[i] "\":" num(D[d, w[i]]) }
		return o
	}
	function read_eth(   l, s, i, k, v, q, dir) {
		if (eth == "") return
		dir = ""; MAXR = MAXT = -1
		while ((getline l < eth) > 0) {
			sub(/^[ \t]+/, "", l); i = index(l, ":")
			if (!i) continue
			k = substr(l, 1, i - 1); v = substr(l, i + 1) + 0
			if (k == "Rx Queue#") { dir = "r"; q = v; VMX = 1; if (q > MAXR) MAXR = q; continue }
			if (k == "Tx Queue#") { dir = "t"; q = v; VMX = 1; if (q > MAXT) MAXT = q; continue }
			if (VMX && dir == "r") {
				if (k ~ /^(LRO|ucast|mcast|bcast) pkts rx$/) { RX[q, "p"] += v; continue }
				if (k == "pkts rx OOB") { RX[q, "o"] = v; continue }
				if (k == "rx buf alloc fail") { RX[q, "a"] = v; continue }
				if (k == "drv dropped rx total") { RX[q, "d"] = v; continue }
				if (k == "pkts rx err") { RX[q, "e"] = v; continue }
			}
			if (VMX && dir == "t") {
				if (k ~ /^(TSO|ucast|mcast|bcast) pkts tx$/) { TX[q, "p"] += v; continue }
				if (k == "ring full") { TX[q, "f"] = v; continue }
				if (k == "drv dropped tx total") { TX[q, "d"] = v; continue }
				if (k == "pkts tx err" || k == "pkts tx discard") { TX[q, "e"] += v; continue }
			}
			# other drivers: rx_queue_0_packets, rx0_packets, rx-0.packets
			if (!VMX && k ~ /^rx[-_]?(queue_)?[0-9]+[-_.](packets|drops)$/) {
				s = k; sub(/^[^0-9]+/, "", s); q = s + 0
				if (q > MAXR) MAXR = q
				RX[q, (k ~ /packets$/) ? "p" : "o"] = v
				continue
			}
			if (!VMX && k ~ /^tx[-_]?(queue_)?[0-9]+[-_.](packets|stop|drops)$/) {
				s = k; sub(/^[^0-9]+/, "", s); q = s + 0
				if (q > MAXT) MAXT = q
				TX[q, (k ~ /packets$/) ? "p" : (k ~ /stop$/ ? "f" : "d")] = v
				continue
			}
			if (tolower(k) ~ /drop|err|miss|fail|no_buf|full|discard|timeout|overrun|starv/) {
				k = (VMX && dir != "" ? dir q "." : "") k
				put("nx." k, v); OTHER[++NO] = k
			}
		}
		close(eth)
	}
	function q_get(A, pre, q, k) { if (!((q, k) in A)) return "-"; put(pre q "." k, A[q, k]); return delta(pre q "." k) }
	function q_num(v) { return v == "-" ? "null" : num(v) }
	function out_nic(   o, q, p, x, a, d, e, dt, s, i, tot, r) {
		if (nic == "" || !(nic in DEVS)) { sec("nic", "null"); return }
		put("up.nic", nicup * 100); dt = since("up.nic")
		o = "{\"dev\":" str(nic) ",\"dt\":" dec(DT, 2) "," dev_json(nic)
		if (D[nic, "rx_pkts"] != "") {
			met_("nic.rx_pps", rate(D[nic, "rx_pkts"], DT)); met_("nic.tx_pps", rate(D[nic, "tx_pkts"], DT))
			met_("nic.rx_mbit", rate(D[nic, "rx_bytes"] * 8 / 1000000, DT)); met_("nic.tx_mbit", rate(D[nic, "tx_bytes"] * 8 / 1000000, DT))
			met_("nic.rx_drop", D[nic, "rx_drop"]); met_("nic.tx_drop", D[nic, "tx_drop"])
		}
		s = ""; tot = 0
		for (q = 0; q <= MAXR; q++) {
			if (!((q, "p") in RX)) continue
			p = q_get(RX, "rq.", q, "p"); x = q_get(RX, "rq.", q, "o"); a = q_get(RX, "rq.", q, "a"); d = q_get(RX, "rq.", q, "d"); e = q_get(RX, "rq.", q, "e")
			s = s (s == "" ? "" : ",") "{\"q\":" q ",\"pkts\":" q_num(p) ",\"oob\":" q_num(x) ",\"alloc_fail\":" q_num(a) ",\"drv_drop\":" q_num(d) ",\"err\":" q_num(e) "}"
			if (p != "" && p != "-" && dt != "") {
				printf "q %d %.0f %.0f %.0f %.0f %.2f .\n", q, p, x, a, d, dt >met
				met_("rxq." q ".pps", p / dt); met_("rxq." q ".oob_per_s", (x > 0 ? x : 0) / dt)
				if (x > 0) tot += x
			}
		}
		o = o ",\"q_dt\":" dec(dt, 2) ",\"rxq\":[" s "]"
		if (s != "" && dt != "") met_("nic.oob_per_s", tot / dt)
		s = ""
		for (q = 0; q <= MAXT; q++) {
			if (!((q, "p") in TX) && !((q, "f") in TX)) continue
			p = q_get(TX, "tq.", q, "p"); x = q_get(TX, "tq.", q, "f"); d = q_get(TX, "tq.", q, "d"); e = q_get(TX, "tq.", q, "e")
			s = s (s == "" ? "" : ",") "{\"q\":" q ",\"pkts\":" q_num(p) ",\"ring_full\":" q_num(x) ",\"drv_drop\":" q_num(d) ",\"err\":" q_num(e) "}"
			if (x != "" && x != "-" && dt != "") printf "y %d %.0f %.0f %.0f %.2f .\n", q, p, x, d, dt >met
		}
		o = o ",\"txq\":[" s "]"
		s = ""
		for (i = 1; i <= NO; i++) { r = delta("nx." OTHER[i]); if (r > 0) s = s (s == "" ? "" : ",") str(OTHER[i]) ":" num(r) }
		sec("nic", o ",\"other\":{" s "}}")
	}
	function out_softnet(   f, l, a, i, o, p, x, z, td, ts, known) {
		f = root "/proc/net/softnet_stat"; i = 0; o = ""
		while ((getline l < f) > 0) {
			split(l, a, " ")
			put("sn" i ".p", hex(a[1])); put("sn" i ".d", hex(a[2])); put("sn" i ".s", hex(a[3]))
			p = delta32("sn" i ".p"); x = delta32("sn" i ".d"); z = delta32("sn" i ".s")
			o = o (i ? "," : "") "[" num(p) "," num(x) "," num(z) "]"
			if (x != "") { td += x; ts += z; known = 1 }
			i++
		}
		close(f)
		sec("softnet", "[" o "]")
		if (known) { met_("softnet.dropped", td); met_("softnet.squeezed", ts) }
	}
	function qd_add(d, k, v) { v = delta(v); if (v != "") Q[d, k] += v; else QN[d] = 1 }
	function out_qdisc(   l, a, i, id, d, kind, o, n, w, s, dt, list) {
		if (tc == "") { sec("qdisc", "null"); return }
		put("up.tc", tcup * 100); dt = since("up.tc")
		w = " " nic " " tuns " "; id = ""
		while ((getline l < tc) > 0) {
			if (l ~ /^qdisc /) {
				split(l, a, " "); kind = a[2]; d = a[5]; id = ""
				# mq counts its children again; the others are added up
				if (index(w, " " d " ") && kind !~ /^(mq|mqprio|noqueue|ingress|clsact)$/) {
					id = "qd." d "." kind "." a[3] (a[6] == "parent" ? a[7] : a[6]) "."
					if (!(d in QD)) { QD[d] = 1; list = list " " d }
				}
				continue
			}
			if (id == "") continue
			gsub(/[(),]/, " ", l); n = split(l, a, " ")
			if (a[1] == "Sent") {
				for (i = 1; i < n; i++) if (a[i] ~ /^(dropped|overlimits|requeues)$/) { put(id a[i], a[i + 1]); qd_add(d, a[i], id a[i]) }
				put(id "pkts", a[4]); qd_add(d, "pkts", id "pkts")
			} else if (a[1] == "backlog") { Q[d, "bb"] += size(a[2]); Q[d, "bp"] += a[3] + 0 }
			else {
				if (a[1] == "flows") for (i = 1; i < n; i++) if (a[i] == "throttled") Q[d, "th"] += a[i + 1]
				for (i = 1; i < n; i++) if (a[i] ~ /^(flows_plimit|horizon_drops|horizon_caps|pkts_too_long|alloc_errors)$/) { put(id a[i], a[i + 1]); qd_add(d, a[i], id a[i]) }
			}
		}
		close(tc)
		n = split(list, a, " "); o = ""
		for (i = 1; i <= n; i++) {
			d = a[i]
			s = "\"pkts\":" (QN[d] ? "null" : num(Q[d, "pkts"])) ",\"drops\":" (QN[d] ? "null" : num(Q[d, "dropped"] + 0)) ",\"overlimits\":" (QN[d] ? "null" : num(Q[d, "overlimits"] + 0)) \
				",\"requeues\":" (QN[d] ? "null" : num(Q[d, "requeues"] + 0)) ",\"flows_plimit\":" num(Q[d, "flows_plimit"] + 0) ",\"horizon_drops\":" num(Q[d, "horizon_drops"] + 0) \
				",\"backlog_bytes\":" num(Q[d, "bb"] + 0) ",\"backlog_pkts\":" num(Q[d, "bp"] + 0) ",\"throttled_flows\":" num(Q[d, "th"] + 0)
			o = o (i > 1 ? "," : "") str(d) ":{" s "}"
			if (!QN[d]) {
				if (d == nic) { met_("qdisc.drops", Q[d, "dropped"] + 0); met_("qdisc.flows_plimit", Q[d, "flows_plimit"] + 0); met_("qdisc.requeues", Q[d, "requeues"] + 0); met_("qdisc.backlog_pkts", Q[d, "bp"] + 0) }
				else { TQD += Q[d, "dropped"]; TQK = 1 }
			}
		}
		if (TQK) met_("qdisc.tunnel_drops", TQD)
		sec("qdisc", "{\"dt\":" dec(dt, 2) (o == "" ? "" : "," o) "}")
	}
	function mib(f, want,   l, h, v, n, i, m, p) { # "Tcp: names", "Tcp: values" -> put()
		while ((getline l < f) > 0) {
			n = split(l, h, " "); p = h[1]; sub(/:$/, "", p)
			if ((getline l < f) <= 0) break
			m = split(l, v, " ")
			if (m != n) continue
			for (i = 2; i <= n; i++) if (index(want, " " p "." h[i] " ")) { put(p "." h[i], v[i]); G[p "." h[i]] = v[i] }
		}
		close(f)
	}
	function some(p, want,   a, n, i, d, o) { # only what moved: the rest is 0
		n = split(want, a, " "); o = ""
		for (i = 1; i <= n; i++) { d = delta(p "." a[i]); if (d > 0) o = o (o == "" ? "" : ",") "\"" a[i] "\":" num(d) }
		return "{" o "}"
	}
	function out_tcp(   T, E, I, V, a, n, i, o, d, r, all, l, f, h, v, c, lim) {
		T = "InSegs OutSegs RetransSegs ActiveOpens PassiveOpens AttemptFails EstabResets InErrs InCsumErrors OutRsts"
		E = "ListenOverflows ListenDrops TCPTimeouts TCPLossProbes TCPSynRetrans TCPFastRetrans TCPSlowStartRetrans TCPLostRetransmit TCPSpuriousRTOs TCPDSACKRecv TCPBacklogDrop TCPRcvQDrop TCPZeroWindowDrop TCPAbortOnMemory TCPAbortOnTimeout TCPAbortOnData TCPMemoryPressures PruneCalled RcvPruned TCPOFOQueue TCPReqQFullDrop TCPReqQFullDoCookies SyncookiesSent TCPRetransFail TCPWqueueTooBig"
		V = "InDatagrams OutDatagrams NoPorts InErrors RcvbufErrors SndbufErrors InCsumErrors"
		I = "InDiscards OutDiscards OutNoRoutes InHdrErrors ReasmReqds ReasmFails FragOKs FragFails FragCreates"
		all = " Tcp.CurrEstab "
		n = split(T, a, " "); for (i = 1; i <= n; i++) all = all "Tcp." a[i] " "
		n = split(E, a, " "); for (i = 1; i <= n; i++) all = all "TcpExt." a[i] " "
		n = split(V, a, " "); for (i = 1; i <= n; i++) all = all "Udp." a[i] " "
		n = split(I, a, " "); for (i = 1; i <= n; i++) all = all "Ip." a[i] " "
		mib(root "/proc/net/snmp", all); mib(root "/proc/net/netstat", all)
		o = "\"CurrEstab\":" num(G["Tcp.CurrEstab"]); n = split(T, a, " ")
		for (i = 1; i <= n; i++) o = o ",\"" a[i] "\":" num(delta("Tcp." a[i]))
		d = delta("Tcp.OutSegs"); r = delta("Tcp.RetransSegs")
		if (d > 0 && r != "") met_("tcp.retrans_pct", r * 100 / d)
		met_("tcp.estab", G["Tcp.CurrEstab"]); met_("tcp.listen_overflows", delta("TcpExt.ListenOverflows")); met_("tcp.abort_on_memory", delta("TcpExt.TCPAbortOnMemory"))
		met_("udp.rcvbuf_errors", delta("Udp.RcvbufErrors"))
		sec("tcp", "{" o "}"); sec("tcp_ext", some("TcpExt", E)); sec("udp", some("Udp", V)); sec("ip", some("Ip", I))
		# conntrack: one line per CPU, in hex
		f = root "/proc/net/stat/nf_conntrack"
		if ((getline l < f) > 0) {
			n = split(l, h, " ")
			while ((getline l < f) > 0) { split(l, v, " "); for (i = 1; i <= n; i++) CT[h[i]] += hex(v[i]) }
			put("ct.d", CT["drop"]); put("ct.e", CT["early_drop"]); put("ct.f", CT["insert_failed"])
		}
		close(f)
		c = first(root "/proc/sys/net/netfilter/nf_conntrack_count"); lim = first(root "/proc/sys/net/netfilter/nf_conntrack_max")
		sec("conntrack", c == "" ? "null" : "{\"count\":" num(c) ",\"max\":" num(lim) ",\"drop\":" num(delta32("ct.d")) ",\"early_drop\":" num(delta32("ct.e")) ",\"insert_failed\":" num(delta32("ct.f")) "}")
		if (c != "" && lim > 0) met_("conntrack.used_pct", c * 100 / lim)
	}
	function out_tun(   n, a, i, o, d, k) {
		n = split(tuns, a, " "); o = ""
		for (i = 1; i <= n; i++) {
			d = a[i]
			if (!(d in DEVS)) continue
			o = o (o == "" ? "" : ",") str(d) ":{" dev_json(d) "}"
			if (D[d, "rx_pkts"] != "" && DT > 0) {
				met_("tun." d ".rx_mbit", D[d, "rx_bytes"] * 8 / 1000000 / DT); met_("tun." d ".tx_mbit", D[d, "tx_bytes"] * 8 / 1000000 / DT)
				printf "u %s %.0f %.0f %.0f %.0f %.0f %.0f %.2f .\n", d, D[d, "rx_pkts"], D[d, "tx_pkts"], D[d, "rx_bytes"], D[d, "tx_bytes"], D[d, "rx_drop"], D[d, "tx_drop"], DT >met
			}
		}
		sec("tun", "{" o "}")
	}
	function out_shield(   l, a, i, n, k, v, p, c, r, e, any) {
		if (nft == "") { sec("shield", "null"); return }
		while ((getline l < nft) > 0) {
			if (l !~ /counter packets/ || !match(l, /comment "[a-z]+"/)) continue
			k = substr(l, RSTART + 9, RLENGTH - 10); n = split(l, a, " ")
			for (i = 1; i < n; i++) if (a[i] == "packets" && a[i - 1] == "counter") { S[k] += a[i + 1]; any = 1 }
		}
		close(nft)
		if (!any) { sec("shield", "{\"in_kernel\":false}"); return }
		for (k in S) put("sh." k, S[k])
		p = delta("sh.passed"); c = delta("sh.connections"); r = delta("sh.rate"); e = ("penalty" in S) ? delta("sh.penalty") : 0
		v = (c == "" || r == "" || e == "") ? "" : c + r + e
		if (shmode == "observe") { sec("shield", "{\"in_kernel\":true,\"mode\":\"observe\",\"passed\":" num(p) ",\"conc_drop\":0,\"rate_drop\":0,\"observe_hits\":" num(v) ",\"over_conc\":" num(c) ",\"over_rate\":" num(r) "}"); met_("shield.observe_hits", v) }
		else { sec("shield", "{\"in_kernel\":true,\"mode\":" str(shmode) ",\"passed\":" num(p) ",\"conc_drop\":" num(c) ",\"rate_drop\":" num(r) ",\"penalty_drop\":" num(e) ",\"observe_hits\":0}"); met_("shield.drops", v) }
		met_("shield.passed", p)
	}

	# --- DNS, guardian: what the shell read, and qzop'"'"'s own document ------------------
	function jget(k,   i, s) {
		i = index(DOC, "\"" k "\":")
		if (!i) return ""
		s = substr(DOC, i + length(k) + 3, 40)
		return match(s, /^(-?[0-9.]+|true|false)/) ? substr(s, 1, RLENGTH) : ""
	}
	function out_dns(   l, a, kv, h, m, o, asked, id, st, pr, dt, tk, i, k) {
		while (extra != "" && (getline l < extra) > 0) {
			split(l, a, " ")
			if (a[1] == "dns") { DN[a[2]] = a[3]; k = 1 }
			else if (a[1] == "probe") pr = pr (pr == "" ? "" : ",") "\"" a[2] "\":" a[3]
			else if (a[1] == "tick") {
				h = ""
				for (i = 4; i in a; i++) if (split(a[i], kv, "=") == 2 && kv[2] ~ /^[0-9]+$/) h = h (h == "" ? "" : ",") str(kv[1]) ":" kv[2] + 0
				tk = tk (tk == "" ? "" : ",") "{\"ms\":" a[2] + 0 ",\"cpu_ms\":" a[3] + 0 ",\"parts_ms\":{" h "}}"
				TICKS++; TMS[TICKS] = a[2]; TCP_[TICKS] = a[3]
			}
			delete a
		}
		if (extra != "") close(extra)
		o = "null"
		id = "dn." DN["pid"] "."
		if (k && ("hits" in DN)) {
			put(id "up", DN["up"] * 100); put(id "h", DN["hits"]); put(id "m", DN["misses"]); put(id "i", DN["insertions"]); put(id "e", DN["evictions"]); put(id "f", DN["failed"]); put(id "u", DN["sent"]); put(id "a", DN["asked"])
			dt = since(id "up"); asked = delta(id "a"); h = delta(id "h"); m = delta(id "m")
			if (h != "" && asked != "") { h -= asked; if (h < 0) h = 0 } # (our own questions are local answers, too)
			o = "{\"dt\":" dec(dt, 2) ",\"local\":" num(h) ",\"forwarded\":" num(m) ",\"insertions\":" num(delta(id "i")) ",\"evictions\":" num(delta(id "e")) ",\"upstream_queries\":" num(delta(id "u")) ",\"upstream_retried_or_failed\":" num(delta(id "f")) "}"
			if (h != "" && m != "") { printf "d %.0f %.0f %.0f .\n", h, m, delta(id "f") >met; if (h + m >= 20) met_("dns.local_pct", h * 100 / (h + m)) }
		} else if (!k) for (l in P) if (l ~ /^dn\./) put(l, P[l]) # not read this time: keep for the next
		sec("dns", o)
		if (pr != "") { sec("dns_probe", "{" pr "}"); if (match(pr, /"cache_us":[0-9]+/)) met_("dns.cache_ms", substr(pr, RSTART + 11, RLENGTH - 11) / 1000); if (match(pr, /"forward_us":[0-9]+/)) met_("dns.forward_ms", substr(pr, RSTART + 13, RLENGTH - 13) / 1000); if (pr ~ /"intercepted":true/) print "i ." >met; if (pr ~ /"answered":false/) print "n ." >met }
		DOC = ""
		if (status != "") { while ((getline l < status) > 0) DOC = DOC l; close(status) }
		if (DOC == "") { sec("guardian", tk == "" ? "null" : "{\"ticks\":[" tk "]}") }
		else {
			put("gd.at", jget("last_tick_unix"))
			o = "{\"doc_unix\":" num(jget("generated_at_unix")) ",\"last_tick_unix\":" num(jget("last_tick_unix")) ",\"last_tick_duration_ms\":" num(jget("last_tick_duration_ms")) ",\"ticks\":[" tk "]"
			st = jget("stale_answers")
			if (st != "") {
				o = o ",\"dns_stale\":{\"answers\":" num(st) ",\"at_unix\":" num(jget("stale_answers_at_unix")) ",\"pct_since_start\":" ((l = jget("stale_pct")) == "" ? "null" : l + 0) "}"
				if (l != "") printf "s %s %.0f %.0f .\n", l + 0, st, jget("stale_answers_at_unix") >met
			}
			sec("guardian", o ",\"dns_intercepted\":" ((l = jget("intercepted")) == "" ? "null" : l) "}")
			if (!TICKS && C["gd.at"] > P["gd.at"] && ("gd.at" in P) && jget("last_tick_duration_ms") != "") { TICKS = 1; TMS[1] = jget("last_tick_duration_ms"); TCP_[1] = 0 }
		}
		for (i = 1; i <= TICKS; i++) { met_("guardian.tick_ms", TMS[i]); if (TCP_[i] > 0) met_("guardian.tick_cpu_ms", TCP_[i]) }
	}

	# --- sockets -------------------------------------------------------------------
	function hist(c, v,   b) { b = int(log(v * 10 + 1) / 0.05); H[c, b]++; HN[c]++; if (b > HM[c]) HM[c] = b }
	function hist_p(c, p,   i, n) {
		if (!HN[c]) return ""
		n = 0
		for (i = 0; i <= HM[c]; i++) { n += H[c, i]; if (n >= HN[c] * p) return (exp((i + 0.5) * 0.05) - 1) / 10 }
		return ""
	}
	BEGIN {
		OFS = "\t"; MAXR = MAXT = -1
		split(first(root "/proc/uptime"), UP, " ")
		while ((getline L_ < prev) > 0) {
			split(L_, F_, "\t")
			if (F_[1] == "c") P[F_[2]] = F_[3] + 0
			else if (F_[1] == "u") U[F_[2]] = F_[3]
			else if (F_[1] == "w") PW[F_[2]] = F_[3] "\t" F_[4]
			else if (F_[1] == "l") { LABEL[F_[2]] = F_[3]; NL++ }
		}
		close(prev)
		put("up", UP[1] * 100); DT = since("up")
		while (fds != "" && (getline L_ < fds) > 0) { split(L_, F_, " "); if (match(F_[2], /[0-9]+\/fd$/)) FD[substr(F_[2], RSTART, RLENGTH - 3)] = (F_[1] + 0 > 0 ? F_[1] + 0 : "") }
		if (fds != "") close(fds)
		LINE = "{\"t\":" dec(t, 2) ",\"n\":" n ",\"dt\":" dec(DT, 2) ",\"late_ms\":" num((t - due) * 1000)
		n_ = split(ports, F_, " "); for (i_ = 1; i_ <= n_; i_++) EXEMPT[F_[i_]] = 1
		n_ = split(maybe, F_, " "); for (i_ = 1; i_ <= n_; i_++) MAYBE[F_[i_]] = 1
		n_ = split(peers, F_, " "); for (i_ = 1; i_ <= n_; i_++) PEER[F_[i_] ~ /:/ ? net("[" F_[i_] "]:0") : F_[i_]] = 1
		RC = ""
	}
	# ss: STATE RECV-Q SEND-Q LOCAL PEER ...
	$1 == "!rc" { RC = $2; next }
	!NF { next }
	{
		st_ = $1; NS[st_]++
		if (st_ == "LISTEN") { LP[port($4)] = 1; next }
		if (st_ != "ESTAB" && st_ != "SYN-RECV") next
		a_ = $4; p_ = port(a_); sub(/:[^:]*$/, "", a_)
		if (!(a_ in OWNR)) { OWNR[a_] = 1; OWN[net($4)] = 1 }
		b_ = $5; sub(/:[^:]*$/, "", b_)
		CN[p_, b_]++
		if (st_ == "SYN-RECV") { CS[p_, b_]++; next }
		RQ += $2; SQ += $3; if ($3 > 0) SQN++
		if (slow && match($0, / rtt:[0-9.]+/)) { R[++NR_] = substr($0, RSTART + 5, RLENGTH - 5) + 0; RK[NR_] = p_ SUBSEP b_ }
	}
	function kind(lp, a) { # who is at the other end: i = outside, came in; o = outside, we opened it; t = private; x = exempt
		if (a in OWN && !priv(a)) return "x"
		if (priv(a)) return a ~ /^(127\.|0\.)/ || a == "::1" ? "x" : "t"
		if (!(lp in LP)) return "o"
		if ((lp in EXEMPT) || (a in PEER) || ((lp in MAYBE) && FEW[lp])) return "x"
		return "i"
	}
	function out_sock(   k, z, a, c, l, f, o, i, best, b, n, tot, mx, mp, o100, o250, ms, syn, txmax, tt, e, lab, pn, pk, x) {
		f = root "/proc/net/sockstat"
		while ((getline l < f) > 0) if (l ~ /^TCP:/) { split(l, z, " "); for (i = 2; i in z; i += 2) SK[z[i]] = z[i + 1] }
		close(f)
		o = "{\"timewait\":" num(SK["tw"]) ",\"orphaned\":" num(SK["orphan"]) ",\"alloc\":" num(SK["alloc"]) ",\"mem_pages\":" num(SK["mem"])
		if (RC != "0") { # ss was stopped or failed: half a list would be wrong numbers
			sec("sock", o ",\"estab\":null,\"syn_recv\":null,\"error\":\"ss " (RC == "" ? "gave nothing" : "rc " RC + 0) "\"}")
			sec("inbound", "null"); return
		}
		sec("sock", o ",\"estab\":" num(NS["ESTAB"] + 0) ",\"syn_recv\":" num(NS["SYN-RECV"] + 0) ",\"close_wait\":" num(NS["CLOSE-WAIT"] + 0) ",\"fin_wait\":" num(NS["FIN-WAIT-1"] + NS["FIN-WAIT-2"]) ",\"last_ack\":" num(NS["LAST-ACK"] + 0) ",\"syn_sent\":" num(NS["SYN-SENT"] + 0) ",\"recvq_bytes\":" num(RQ + 0) ",\"sendq_bytes\":" num(SQ + 0) ",\"sendq_sockets\":" num(SQN + 0) "}")
		met_("tcp.syn_recv", NS["SYN-RECV"] + 0); met_("tcp.timewait", SK["tw"]); met_("tcp.orphaned", SK["orphan"])
		for (k in CN) { split(k, z, SUBSEP); if (!(z[2] in NET)) NET[z[2]] = net(z[2] ":0"); if (z[1] in MAYBE) { a = NET[z[2]]; if (!priv(a) && !((z[1], a) in MS)) { MS[z[1], a] = 1; MC[z[1]]++ } } }
		# a port of a Backhaul server: the tunnel itself (few addresses), or one it forwards for clients
		for (k in MC) FEW[k] = (MC[k] <= 3)
		tot = n = tt = txmax = 0
		for (k in CN) {
			split(k, z, SUBSEP); a = NET[z[2]]; c = kind(z[1], a); KD[k] = c
			if (c == "t") { tt += CN[k]; TA[a] += CN[k]; if (TA[a] > txmax) txmax = TA[a] }
			if (c != "i") continue
			if (!(a in A)) n++
			A[a] += CN[k]; tot += CN[k]; PT[z[1]] += CN[k]
			if ((k in CS)) { AS[a] += CS[k]; syn += CS[k] }
			if (CN[k] > AM[a]) { AM[a] = CN[k]; AP[a] = z[1] }
		}
		mx = o100 = o250 = ms = 0; mp = ""
		for (a in A) {
			if (A[a] > mx) { mx = A[a]; mp = AP[a] }
			if (A[a] >= 100) o100++
			if (A[a] >= 250) o250++
			if (AS[a] > ms) ms = AS[a]
		}
		pn = ""
		for (i = 1; i <= 3; i++) { best = 0; for (k in PT) if (PT[k] > best) { best = PT[k]; b = k }; if (!best) break; PT[b] = 0; pn = pn (i > 1 ? "," : "") "\"" b + 0 "\":" best }
		o = "{\"addresses\":" n ",\"sockets\":" tot ",\"max_single\":" mx ",\"max_single_port\":" num(mp) ",\"over_100\":" o100 ",\"over_250\":" o250 ",\"syn_recv\":" syn + 0 ",\"max_single_syn_recv\":" ms ",\"ports\":{" pn "},\"private\":{\"sockets\":" tt ",\"max_single\":" txmax "}"
		met_("inbound.max_single", mx); met_("inbound.sockets", tot); met_("inbound.addresses", n); met_("inbound.max_single_syn_recv", ms)
		if (top) {
			e = ""
			for (i = 1; i <= 5; i++) {
				best = 0
				for (a in A) if (!(a in DONE) && A[a] > best) { best = A[a]; b = a }
				if (!best) break
				DONE[b] = 1
				if (best >= 250 || AS[b] >= 100) { lab = b; print b >ips }
				else { if (!(b in LABEL)) LABEL[b] = "src" (++NL); lab = LABEL[b] }
				e = e (i > 1 ? "," : "") "{\"src\":\"" lab "\",\"sockets\":" best ",\"syn_recv\":" AS[b] + 0 ",\"port\":" AP[b] + 0 "}"
			}
			o = o ",\"top\":[" e "]"
		}
		for (a in LABEL) printf "l\t%s\t%s\n", a, LABEL[a] >state
		sec("inbound", o "}")
		if (slow && NR_) {
			for (i = 1; i <= NR_; i++) { c = KD[RK[i]]; if (c != "" && c != "x") hist(c, R[i]) }
			sec("rtt_ms", "{\"clients\":[" dec(hist_p("i", 0.5), 1) "," dec(hist_p("i", 0.9), 1) "],\"private\":[" dec(hist_p("t", 0.5), 1) "," dec(hist_p("t", 0.9), 1) "],\"outbound\":[" dec(hist_p("o", 0.5), 1) "," dec(hist_p("o", 0.9), 1) "]}")
			met_("rtt.clients_p50", hist_p("i", 0.5)); met_("rtt.private_p50", hist_p("t", 0.5)); met_("rtt.outbound_p50", hist_p("o", 0.5))
		}
	}
	function out_self(   l, x, a) {
		l = first(root "/proc/" self "/stat")
		if (l == "") return
		x = l; sub(/^.*\) /, "", x); split(x, a, " ")
		put("self", (a[12] + a[13] + a[14] + a[15]) * 1000 / hz); x = delta("self")
		sec("self", "{\"cpu_ms\":" num(x) ",\"last_ms\":" num(lastms) ",\"rss_kib\":" num(a[22] * page / 1024) "}")
		met_("self.cpu_ms", x); met_("self.wall_ms", lastms)
	}
	END {
		read_cpu(); out_cpu(); out_psi(); out_mem(); out_proc()
		read_dev(); read_eth(); out_nic(); out_softnet(); out_qdisc(); out_tcp(); out_sock(); out_tun(); out_shield(); out_dns(); out_self()
		if (RESETS != "") sec("resets", "[" RESETS "]")
		if (!base) { printf "%s}\n", LINE >line; printf "T %.2f %.2f .\n", t, DT >met }
		print "ok" >ctl
	}'

# ===========================================================================
# awk: JSON in, V["a.b[0].c"] = its raw token
# ===========================================================================
# shellcheck disable=SC2016
AWK_JSON='
	function vpath(d,   p) {
		if (!d) return ""
		if (KT[d] == "a") return PT[d] "[" IX[d]++ "]"
		p = PT[d] (PT[d] == "" ? "" : ".") KEY[d]
		KEY[d] = ""
		return p
	}
	function jparse(s, V,   i, n, c, d, t, p) {
		i = 1; n = length(s); d = 0
		while (i <= n) {
			c = substr(s, i, 1)
			if (c ~ /[ ,:\t\r\n]/) { i++; continue }
			if (c == "}" || c == "]") { d--; i++; continue }
			if (c == "{" || c == "[") {
				p = vpath(d); V[p] = c == "{" ? "{}" : "[]"
				d++; PT[d] = p; KT[d] = c == "{" ? "o" : "a"; IX[d] = 0; KEY[d] = ""; i++
				continue
			}
			if (c == "\"") {
				t = substr(s, i + 1, 4000)
				if (!match(t, /^([^"\\]|\\.)*"/)) return 0
				t = "\"" substr(t, 1, RLENGTH); i += RLENGTH + 1
				if (KT[d] == "o" && KEY[d] == "") { KEY[d] = substr(t, 2, length(t) - 2); continue }
			} else {
				t = substr(s, i, 40)
				if (!match(t, /^[^],} \t\r\n]+/)) return 0
				t = substr(t, 1, RLENGTH); i += RLENGTH
			}
			V[vpath(d)] = t
		}
		return d == 0
	}
	function whole(f,   l, s) { s = ""; while ((getline l < f) > 0) s = s l "\n"; close(f); return s }'

# What of status.json goes into the header: these fields and no others. Of the
# findings the code, not the title: a title is free text, with names and
# addresses in it.
# shellcheck disable=SC2016
AWK_STATUS=$AWK_JSON'
	function raw(p) { return (p in V) ? V[p] : "null" }
	function obj(pre, keys,   k, n, i, o) {
		n = split(keys, k, " "); o = ""
		for (i = 1; i <= n; i++) o = o (i > 1 ? "," : "") "\"" k[i] "\":" raw(pre k[i])
		return "{" o "}"
	}
	function list(p,   n, o) { o = ""; for (n = 0; (p "[" n "]") in V; n++) o = o (n ? "," : "") V[p "[" n "]"]; return "[" o "]" }
	BEGIN {
		if (!jparse(whole(file), V) || !("schema_version" in V)) { print "null"; exit }
		o = obj("", "schema_version qzop_version qzop_commit qzop_ref generated_at_unix source complete config_hash")
		o = substr(o, 1, length(o) - 1) ",\"errors\":["
		for (n = 0; ("errors[" n "]") in V; n++) o = o (n ? "," : "") obj("errors[" n "].", "section code")
		o = o "],\"host\":" obj("host.", "role role_class role_confidence virtualization effective_cpus") ",\"health\":" obj("health.", "score grade critical warning info") ",\"findings\":["
		for (n = 0; ("findings[" n "]") in V; n++)
			o = o (n ? "," : "") obj("findings[" n "].", "code severity category points since_unix")
		o = o "],\"dns\":" obj("state.dns.", "service_active cache_answers cache_latency_ms upstream_latency_ms answered_without_waiting_pct stale_pct queries_total intercepted")
		o = o ",\"guardian\":" obj("state.guardian.", "timer_active last_tick_unix last_tick_status last_tick_duration_ms next_tick_unix ssh_deadman") ",\"tunnels\":["
		for (n = 0; ("tunnels[" n "]") in V; n++) {
			p = "tunnels[" n "]."
			o = o (n ? "," : "") "{\"unit\":" raw(p "unit") ",\"class\":" raw(p "class") ",\"config\":" obj(p "config.", "enabled mode transport mtu start_hook") \
				",\"state\":" obj(p "state.", "verdict active_state main_pid active_since_unix last_restart_unix mtu established") ",\"interfaces\":" list(p "state.interfaces") ",\"mss_clamp\":" obj(p "state.mss_clamp.", "active ipv4 ipv6") "}"
		}
		print o "]}"
	}'

# Two snapshots: "path <tab> start <tab> end" of what is not the same. Left out:
# what always moves, processes (the samples have every start and end), and qzop
# status, of which only the settings count. Units and interfaces are compared
# by their names, not by their place in the list.
# shellcheck disable=SC2016
AWK_DIFF=$AWK_JSON'
	function named(V, W,   p, i, k) {
		for (p in V) {
			if (p ~ /^processes/) continue
			i = p; k = ""
			if (match(p, /^services\[[0-9]+\]/)) k = V[substr(p, 1, RLENGTH) ".unit"]
			else if (match(p, /^tunnels[.]interfaces\[[0-9]+\]/)) k = V[substr(p, 1, RLENGTH) ".dev"]
			if (k != "") { gsub(/"/, "", k); i = k substr(p, RLENGTH + 1) }
			if (V[p] != "{}" && V[p] != "[]") W[i] = V[p]
		}
	}
	BEGIN {
		if (!jparse(whole(a), VA) || !jparse(whole(b), VB)) exit
		named(VA, A); named(VB, B)
		skip = "^(taken_unix|taken_utc|uptime_s|host[.]mem_available_kib|sysctl[.]fs[.]file-nr|sysctl[.]net[.]netfilter[.]nf_conntrack_count|.*[.](last_trigger_unix|next_unix)|shield[.]live[.].*)$"
		for (p in A) if (A[p] != B[p]) K[p] = 1
		for (p in B) if (!(p in A)) K[p] = 1
		for (p in K) {
			if (p ~ skip) continue
			if (p ~ /^qzop[.]/ && p !~ /^qzop[.](qzop_version|qzop_commit|schema_version|config_hash|complete|health[.]score)$/) continue
			printf "%s\t%s\t%s\n", p, (p in A ? A[p] : "null"), (p in B ? B[p] : "null")
		}
	}'

# The last gate: nothing that looks like an address of the internet, a link, a
# UUID or an e-mail address leaves in a bundle. keep = the boot ids and, with
# --include-top-ips, the named addresses. Prints the number replaced to "count".
# shellcheck disable=SC2016
AWK_REDACT=$AWK_NET'
	BEGIN {
		n = split(keep, k, " "); for (i = 1; i <= n; i++) KEEP[k[i]] = 1
		x = "[0-9a-fA-F]"; x4 = x x x x
		UUID = x4 x4 "-" x4 "-" x4 "-" x4 "-" x4 x4 x4
		MAIL = "[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+[.][A-Za-z0-9.-]*[A-Za-z]"
		LINK = "[A-Za-z][A-Za-z0-9+.-]*://[^ \"\\\\|<>]+"
		IP4 = "[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+"
		IP6 = "[0-9a-fA-F]*:[0-9a-fA-F:]*:[0-9a-fA-F:.]*(/[0-9]+)?"
	}
	function swap(s, re, what,   o, t, was, nxt) {
		o = ""
		while (match(s, re)) {
			t = substr(s, RSTART, RLENGTH); was = RSTART > 1 ? substr(s, RSTART - 1, 1) : ""; nxt = substr(s, RSTART + RLENGTH, 1)
			o = o substr(s, 1, RSTART - 1); s = substr(s, RSTART + RLENGTH)
			if (bad(t, what, was, nxt)) { o = o "[" what "]"; hits++ } else o = o t
		}
		return o s
	}
	function bad(t, what, was, nxt,   a, i, g, n) {
		if (t in KEEP) return 0
		if (what == "email") return t !~ /[.](service|timer|socket|mount|slice|scope|target|path)$/
		if (what == "ip4") {
			if (was ~ /[0-9A-Za-z.]/ || nxt ~ /[0-9A-Za-z]/) return 0
			n = split(t, g, "."); for (i = 1; i <= n; i++) if (length(g[i]) > 3 || g[i] + 0 > 255) return 0
			return !priv(t)
		}
		if (what == "ip6") {
			if (was ~ /[A-Za-z0-9.]/) return 0
			a = t; sub(/\/.*/, "", a); n = gsub(/:/, ":", a)
			if (n > 7 || (a !~ /::/ && n != 7) || a !~ /[0-9a-fA-F]/) return 0
			return !priv(tolower(a))
		}
		return 1
	}
	{
		if (index($0, "://")) $0 = swap($0, LINK, "link")
		if ($0 ~ UUID) $0 = swap($0, UUID, "uuid")
		if (index($0, "@")) $0 = swap($0, MAIL, "email")
		if ($0 ~ IP4) $0 = swap($0, IP4, "ip4")
		if ($0 ~ IP6) $0 = swap($0, IP6, "ip6")
		print
	}
	END { print hits + 0 >count }'

# ===========================================================================
# What this server is: snapshots for header.json, taken at the start and the end
# ===========================================================================
find_nic() { # -> NIC: the interface of the default route, one with a device first
	local dev dst metric best=999999999 m _
	NIC=""
	while read -r dev dst _ _ _ _ metric _; do
		[[ "$dst" == 00000000 && "$metric" =~ ^[0-9]+$ ]] || continue
		m=$metric
		[[ -e "$ROOT/sys/class/net/$dev/device" ]] || m=$((m + 100000000))
		if ((m < best)); then NIC=$dev best=$m; fi
	done 2>/dev/null <"$ROOT/proc/net/route" || true
	NIC_DRIVER=""
	[[ -z "$NIC" ]] || NIC_DRIVER=$(readlink -- "$ROOT/sys/class/net/$NIC/device/driver" 2>/dev/null) || true
	NIC_DRIVER=${NIC_DRIVER##*/}
}
find_procs() { # -> WPIDS, WUNITS, DNSPID: the processes and units this is about
	local d c u
	WPIDS=() WUNITS=() DNSPID=""
	for d in "$ROOT"/proc/[0-9]*; do
		rd "${d#"$ROOT"}/comm"
		c=${REPLY,,}
		case "$c" in
		xray* | x-ui | backhaul* | rtun* | dnsmasq) ;;
		*) continue ;;
		esac
		[[ "$c" != dnsmasq || -n "$DNSPID" ]] || DNSPID=${d##*/}
		WPIDS+=("${d##*/} $c")
		u=""
		while IFS= read -r REPLY; do
			[[ "$REPLY" == 0::*/*.service* ]] || continue
			u=${REPLY%.service*}.service u=${u##*/}
		done 2>/dev/null <"$d/cgroup" || true
		[[ -z "$u" || " ${WUNITS[*]-} " == *" $u "* ]] || WUNITS+=("$u")
	done
}
find_ports() { # -> PORTS (never clients: SSH, rtun), MAYBE (of a Backhaul process), PEERS, SHMODE
	local l k v
	PORTS="" MAYBE="" PEERS="" SHMODE="" SHLINE=""
	while read -r k v; do
		case "$k" in x) PORTS+=" $v" ;; m) MAYBE+=" $v" ;; esac
	done < <(lim 5 ss -Hltnp | awk '
		{
			p = $4; sub(/.*:/, "", p); l = tolower($0)
			if (l ~ /users:\(\("(sshd|sshd-session|dropbear|systemd|rtun[^"]*)"/) print "x " p
			else if (l ~ /"backhaul/) print "m " p
		}' | sort -u || true)
	l=$(sed -n 's/^# qzop-shield: //p' "$ROOT/etc/qzop/qzop-shield.nft" 2>/dev/null | head -n 1) || true
	SHLINE=$l
	for k in $l; do
		v=${k#*=}
		case "$k" in mode=*) SHMODE=$v ;; peers=* | allow=*) PEERS+=" ${v//,/ }" ;; esac
	done
	# the other end of the tunnels, for the count of clients only
	PEERS+=" $(grep -o '"peer":"[^"]*"' "$ROOT/run/qzop/status.json" 2>/dev/null | cut -d '"' -f 4 | awk '{ if ($0 !~ /:.*:/) sub(/:[0-9]+$/, ""); printf "%s ", $0 }')" || true
}
find_tuns() { # -> TUNS: every TUN interface; TUN_OF[dev]="PID name": its process
	local d p i
	TUNS=""
	TUN_OF=()
	for d in "$ROOT"/sys/class/net/*/tun_flags; do
		[[ -e "$d" ]] || continue
		d=${d%/*}
		TUNS+=" ${d##*/}"
	done
	TUNS=${TUNS# }
	[[ -n "$TUNS" ]] || return 0
	for p in "${WPIDS[@]}"; do
		case "$p" in *" backhaul"* | *" rtun"*) ;; *) continue ;; esac
		while read -r _ i; do
			[[ -z "$i" ]] || TUN_OF[$i]=$p
		done < <(lim 5 grep -rsh '^iff:' "$ROOT/proc/${p%% *}/fdinfo" || true)
	done
}
find_shield() { # -> SHIELD=1: --anti-flood is in the kernel
	SHIELD="" NFTABLES=""
	[[ -d "$ROOT/sys/module/nf_tables" ]] && have nft || return 0
	NFTABLES=$(lim 5 nft list tables | awk '$1 == "table" { print $2 " " $3 }') || true
	[[ $'\n'"$NFTABLES"$'\n' != *$'\ninet qzop_shield\n'* ]] || SHIELD=1
}
discover() {
	find_nic
	find_procs
	find_ports
	find_tuns
	find_shield
}

# Not with systemd-detect-virt: that reads the environment of PID 1. The names
# are the same ones.
find_virt() { # -> REPLY
	local v clocks k
	rd /run/systemd/container # systemd writes it at boot, in a container only
	[[ -z "$REPLY" ]] || return 0
	rd /sys/class/dmi/id/sys_vendor
	v=$REPLY
	rd /sys/class/dmi/id/product_name
	v="$v $REPLY"
	rd /sys/devices/system/clocksource/clocksource0/available_clocksource
	clocks=" $REPLY "
	case "$v" in
	*VMware*) REPLY=vmware ;;
	*VirtualBox* | *innotek*) REPLY=oracle ;;
	*Microsoft*Virtual*) REPLY=microsoft ;;
	*Xen*) REPLY=xen ;;
	*KVM* | *OpenStack* | *"Amazon EC2"* | *Google*) REPLY=kvm ;;
	*)
		case "$clocks" in
		*" kvm-clock "*) REPLY=kvm ;;
		*" hyperv_clocksource"*) REPLY=microsoft ;;
		*" xen "*) REPLY=xen ;;
		*)
			REPLY=none
			while IFS= read -r k; do
				[[ "$k" == flags*:* ]] || continue
				[[ "$k " != *" hypervisor "* ]] || REPLY=vm-other
				break
			done 2>/dev/null <"$ROOT/proc/cpuinfo" || true
			[[ "$v" != *QEMU* ]] || REPLY=qemu
			;;
		esac
		;;
	esac
}
snap_host() { # -> REPLY
	local o k v n=0 mt=0 ma=0 st=0 virt="" pretty="" cl=""
	while IFS='=' read -r k v; do [[ "$k" != PRETTY_NAME ]] || pretty=${v//\"/}; done 2>/dev/null <"$ROOT/etc/os-release" || true
	while read -r k v _; do case "$k" in MemTotal:) mt=$v ;; MemAvailable:) ma=$v ;; SwapTotal:) st=$v ;; esac done 2>/dev/null <"$ROOT/proc/meminfo" || true
	while read -r k _; do [[ "$k" != cpu[0-9]* ]] || n=$((n + 1)); done 2>/dev/null <"$ROOT/proc/stat" || true
	find_virt
	virt=$REPLY
	js "$HOST"
	o="\"hostname\":$REPLY"
	js "$pretty"
	o+=",\"os\":$REPLY"
	rd /proc/sys/kernel/osrelease
	js "$REPLY"
	o+=",\"kernel\":$REPLY,\"arch\":\"${HOSTTYPE//[^a-z0-9_]/}\""
	js "$virt"
	o+=",\"virt\":$REPLY"
	rd /sys/devices/system/clocksource/clocksource0/current_clocksource
	js "$REPLY"
	o+=",\"clocksource\":$REPLY,\"vcpus\":$n,\"mem_total_kib\":$mt,\"mem_available_kib\":$ma,\"swap_total_kib\":$st"
	rd /sys/kernel/mm/transparent_hugepage/enabled
	cl=${REPLY#*[}
	js "${cl%%]*}"
	o+=",\"thp\":$REPLY"
	# to put two servers side by side; only systemd-timesyncd leaves a file
	k=null
	[[ ! -d "$ROOT/run/systemd/timesync" ]] || k=false
	[[ ! -e "$ROOT/run/systemd/timesync/synchronized" ]] || k=true
	REPLY="{$o,\"clock_synchronized\":$k}"
}
snap_nic() { # -> REPLY
	local o d="" k v rings="" feats="" irq="" q i dirs
	if [[ -z "$NIC" ]]; then
		REPLY=null
		return 0
	fi
	d=/sys/class/net/$NIC
	js "$NIC"
	o="\"dev\":$REPLY"
	js "$NIC_DRIVER"
	o+=",\"driver\":$REPLY"
	for k in mtu speed ifindex; do
		rd "$d/$k"
		jn "$REPLY"
		o+=",\"$k\":$REPLY"
	done
	rd "$d/tx_queue_len"
	jn "$REPLY"
	o+=",\"txqueuelen\":$REPLY"
	if have ethtool; then
		rings=$(lim 5 ethtool -g "$NIC" | awk '
			/^Pre-set/ { w = "max" } /^Current/ { w = "now" }
			/^(RX|TX):/ { v[w, substr($1, 1, 2)] = $2 }
			function n(x) { return x ~ /^[0-9]+$/ ? x : "null" }
			END { printf "\"rx_ring\":%s,\"rx_ring_max\":%s,\"tx_ring\":%s,\"tx_ring_max\":%s", n(v["now", "RX"]), n(v["max", "RX"]), n(v["now", "TX"]), n(v["max", "TX"]) }') || true
		feats=$(lim 5 ethtool -k "$NIC" | awk '
			$1 ~ /^(generic-receive-offload|large-receive-offload|tcp-segmentation-offload|generic-segmentation-offload|rx-checksumming|rx-gro-list|receive-hashing):$/ { sub(/:$/, "", $1); printf "%s\"%s\":%s", (n++ ? "," : ""), $1, ($2 == "on" ? "true" : "false") }') || true
		v=$(lim 5 ethtool -c "$NIC" | awk '$1 ~ /^(rx-usecs|rx-frames|tx-usecs|tx-frames):$/ && $2 ~ /^[0-9]+$/ { sub(/:$/, "", $1); printf "%s\"%s\":%s", (n++ ? "," : ""), $1, $2 }') || true
	fi
	o+=",${rings:-\"rx_ring\":null,\"rx_ring_max\":null,\"tx_ring\":null,\"tx_ring_max\":null},\"offload\":{$feats},\"coalesce\":{${v:-}}"
	k="" v=0 q=0
	for i in "$ROOT$d"/queues/rx-*; do
		[[ -d "$i" ]] || continue
		q=$((q + 1))
		rd "${i#"$ROOT"}/rps_cpus"
		js "$REPLY"
		k+=",$REPLY"
	done
	for i in "$ROOT$d"/queues/tx-*; do [[ ! -d "$i" ]] || v=$((v + 1)); done
	o+=",\"rx_queues\":$q,\"tx_queues\":$v,\"rps_cpus\":[${k#,}]"
	# the CPU of every interrupt of the card, by name
	dirs=" "
	for i in "$ROOT$d"/device/msi_irqs/* "$ROOT$d"/device/../msi_irqs/*; do [[ ! -e "$i" ]] || dirs+="${i##*/} "; done
	irq=$(IRQS=$dirs awk -v dev="$NIC" -v root="$ROOT" '
		{
			i = $1; if (!sub(/:$/, "", i) || i !~ /^[0-9]+$/) next
			if (!index(ENVIRON["IRQS"], " " i " ") && $NF !~ ("^" dev "(-|$)")) next
			c = ""; f = root "/proc/irq/" i "/effective_affinity_list"; if ((getline c < f) <= 0) c = ""; close(f)
			gsub(/[^A-Za-z0-9_.:-]/, "_", $NF); gsub(/[^0-9,-]/, "", c)
			if (n++ < 80) printf "%s\"%s\":\"%s\"", (n > 1 ? "," : ""), $NF, c
		}' "$ROOT/proc/interrupts" 2>/dev/null) || true
	REPLY="{$o,\"irq_cpus\":{$irq}}"
}
snap_qdisc() { # -> REPLY: [ "eth0 fq limit 10000p ...", ... ] without the counters
	local o
	o=$(have tc && lim 5 tc qdisc show | awk -v w=" $NIC $TUNS " '
		index(w, " " $5 " ") && $2 != "noqueue" && n < 80 {
			d = $5; k = $2; l = $0; sub(/^qdisc [^ ]+ [^ ]+ dev [^ ]+ ?/, "", l); gsub(/[^ -~]/, "", l); gsub(/["\\]/, "", l); sub(/ +$/, "", l)
			printf "%s\"%s %s %s\"", (n++ ? "," : ""), d, k, l
		}') || true
	REPLY="[$o]"
}
snap_services() { # -> REPLY
	local o
	if [[ ! -d "$ROOT/run/systemd/system" ]] || ! have systemctl; then
		REPLY=null
		return 0
	fi
	# names from the unit files and of the running processes
	o=$({
		lim 10 systemctl list-units --all --plain --no-legend --type=service,timer 'backhaul*' 'rtun*' 'x-ui*' 'xray*' 'dnsmasq*' 'qzop-guardian*' 'nftables*' | awk '{ print $1 }'
		((!${#WUNITS[@]})) || printf '%s\n' "${WUNITS[@]}"
	} | sort -u | head -n 60) || true
	if [[ -n "$o" ]]; then
		local -a units
		mapfile -t units <<<"$o"
		o=$(lim 10 systemctl show --timestamp=unix -p Id -p ActiveState -p SubState -p UnitFileState -p MainPID -p NRestarts -p ActiveEnterTimestamp -p LastTriggerUSec -p NextElapseUSecRealtime -- "${units[@]}" | awk -F '=' '
			function n(x) { sub(/^@/, "", x); return x ~ /^[0-9]+$/ ? x : "null" }
			function flush() {
				if (v["Id"] == "") return
				printf "%s{\"unit\":\"%s\",\"state\":\"%s\",\"sub\":\"%s\",\"enabled\":\"%s\",\"main_pid\":%s,\"active_since_unix\":%s,\"restarts\":%s,\"last_trigger_unix\":%s,\"next_unix\":%s}", (c++ ? "," : ""), v["Id"], v["ActiveState"], v["SubState"], v["UnitFileState"], n(v["MainPID"]), n(v["ActiveEnterTimestamp"]), n(v["NRestarts"]), n(v["LastTriggerUSec"]), n(v["NextElapseUSecRealtime"])
				split("", v)
			}
			$0 == "" { flush(); next }
			{ x = substr($0, length($1) + 2); gsub(/[^A-Za-z0-9@._:-]/, "_", x); v[$1] = x }
			END { flush() }') || true
	fi
	REPLY="[$o]"
}
snap_procs() { # -> REPLY: xray is no unit of its own, x-ui starts it
	local p pid name o="" bt=0 k v l u f lim_
	while read -r k v _; do [[ "$k" != btime ]] || bt=$v; done 2>/dev/null <"$ROOT/proc/stat" || true
	for p in "${WPIDS[@]}"; do
		pid=${p%% *} name=${p#* }
		rd "/proc/$pid/stat"
		l=${REPLY##*) }
		read -r -a f <<<"$l"
		((${#f[@]} > 21)) || continue
		js "$name"
		o+="${o:+,}{\"name\":$REPLY,\"pid\":$pid,\"start_unix\":$((bt + f[19] / HZ))"
		u=null
		while IFS= read -r REPLY; do
			[[ "$REPLY" == 0::*/*.service* ]] || continue
			u=${REPLY%.service*}.service u=${u##*/}
			js "$u"
			u=$REPLY
		done 2>/dev/null <"$ROOT/proc/$pid/cgroup" || true
		lim_=""
		while read -r k v l lim_ _; do [[ "$k $v $l" != "Max open files" ]] || break && lim_=""; done 2>/dev/null <"$ROOT/proc/$pid/limits" || true
		jn "$lim_"
		o+=",\"unit\":$u,\"max_open_files\":$REPLY"
		rd "/proc/$pid/oom_score_adj"
		jn "$REPLY"
		o+=",\"oom_score_adj\":$REPLY}"
	done
	REPLY="[$o]"
}
snap_tunnels() { # -> REPLY: every TUN interface and the clamps
	local o="" i k p unit mss=""
	for i in $TUNS; do
		p=${TUN_OF[$i]:-}
		js "$i"
		o+="${o:+,}{\"dev\":$REPLY"
		for k in mtu ifindex tx_queue_len; do
			rd "/sys/class/net/$i/$k"
			jn "$REPLY"
			o+=",\"$k\":$REPLY"
		done
		js "${p#* }"
		[[ -n "$p" ]] || REPLY=null
		unit=null
		o+=",\"process\":$REPLY"
		if [[ -n "$p" ]]; then
			while IFS= read -r REPLY; do
				[[ "$REPLY" == 0::*/*.service* ]] || continue
				unit=${REPLY%.service*}.service unit=${unit##*/}
			done 2>/dev/null <"$ROOT/proc/${p%% *}/cgroup" || true
			[[ "$unit" == null ]] || { js "$unit" && unit=$REPLY; }
		fi
		o+=",\"unit\":$unit}"
	done
	# clamps: qzop's table, and the one iptables writes to
	for k in 'inet qzop_mss' 'ip mangle' 'ip6 mangle'; do
		[[ $'\n'"$NFTABLES"$'\n' == *$'\n'"$k"$'\n'* ]] || continue
		# shellcheck disable=SC2086  # family and name are two words
		mss+=$(lim 5 nft list table $k | awk -v table="$k" '
			/maxseg size set|TCPMSS/ {
				dev = "null"; dir = "null"; fam = "null"; v = "\"route\""
				for (i = 1; i < NF; i++) {
					if ($i == "oifname" || $i == "iifname") { dir = "\"" ($i == "oifname" ? "out" : "in") "\""; dev = $(i + 1); gsub(/[^A-Za-z0-9_.*-]/, "", dev); dev = "\"" dev "\"" }
					if ($i == "nfproto") { fam = $(i + 1); gsub(/[^a-z0-9]/, "", fam); fam = "\"" fam "\"" }
					if ($i == "set" && $(i + 1) ~ /^[0-9]+$/) v = $(i + 1)
				}
				printf ",{\"table\":\"%s\",\"dev\":%s,\"direction\":%s,\"family\":%s,\"mss\":%s}", table, dev, dir, fam, v
			}') || true
	done
	REPLY="{\"interfaces\":[$o],\"mss_clamps\":[${mss#,}]}"
}
snap_sysctl() { # -> REPLY
	local k o="" f
	for k in net.ipv4.tcp_congestion_control net.core.default_qdisc net.ipv4.tcp_mem net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.core.rmem_max net.core.wmem_max net.core.rmem_default \
		net.core.netdev_budget net.core.netdev_budget_usecs net.core.netdev_max_backlog net.core.dev_weight net.core.somaxconn net.core.optmem_max net.core.rps_sock_flow_entries \
		net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv6.conf.all.disable_ipv6 net.ipv4.conf.all.rp_filter net.ipv4.ip_local_port_range net.ipv4.udp_mem \
		net.ipv4.tcp_max_syn_backlog net.ipv4.tcp_syncookies net.ipv4.tcp_synack_retries net.ipv4.tcp_max_orphans net.ipv4.tcp_max_tw_buckets net.ipv4.tcp_tw_reuse net.ipv4.tcp_fin_timeout \
		net.ipv4.tcp_keepalive_time net.ipv4.tcp_keepalive_intvl net.ipv4.tcp_keepalive_probes net.ipv4.tcp_retries2 net.ipv4.tcp_mtu_probing net.ipv4.tcp_slow_start_after_idle net.ipv4.tcp_notsent_lowat \
		net.ipv4.tcp_fastopen net.ipv4.tcp_ecn net.ipv4.tcp_sack net.ipv4.tcp_timestamps net.ipv4.tcp_window_scaling net.ipv4.tcp_adv_win_scale net.ipv4.tcp_no_metrics_save net.ipv4.tcp_limit_output_bytes \
		net.netfilter.nf_conntrack_max net.netfilter.nf_conntrack_count net.netfilter.nf_conntrack_buckets net.netfilter.nf_conntrack_tcp_timeout_established \
		vm.swappiness vm.min_free_kbytes vm.vfs_cache_pressure vm.overcommit_memory vm.dirty_ratio vm.watermark_scale_factor fs.file-max fs.file-nr fs.nr_open kernel.panic; do
		f=/proc/sys/${k//.//}
		[[ -e "$ROOT$f" ]] || continue
		rd "$f"
		js "${REPLY//$'\t'/ }"
		o+="${o:+,}\"$k\":$REPLY"
	done
	REPLY="{$o}"
}
snap_sysctl_conf() { # -> REPLY: is /etc/sysctl.conf read at boot? (Ubuntu 26.04 no longer links it)
	local f=$ROOT/etc/sysctl.conf l linked=false keys="" n=0 k
	if [[ ! -f "$f" ]]; then
		REPLY='{"exists":false}'
		return 0
	fi
	for l in "$ROOT"/etc/sysctl.d/*.conf "$ROOT"/run/sysctl.d/*.conf "$ROOT"/usr/lib/sysctl.d/*.conf; do
		[[ ! -L "$l" || ! "$l" -ef "$f" ]] || linked=true
	done
	while IFS= read -r l || [[ -n "$l" ]]; do
		[[ "$l" =~ ^[[:space:]]*-?([A-Za-z0-9_./*-]+)[[:space:]]*= ]] || continue
		k=${BASH_REMATCH[1]}
		((n++ >= 40)) || keys+="${keys:+,}\"$k\""
	done <"$f"
	REPLY="{\"exists\":true,\"read_at_boot\":$linked,\"settings\":$n,\"keys\":[$keys]}"
}
snap_shield() { # -> REPLY
	local k v o="" n=0 live=""
	if [[ -z "$SHLINE" && -z "$SHIELD" ]]; then
		REPLY=null
		return 0
	fi
	for k in $SHLINE; do
		v=${k#*=} k=${k%%=*}
		case "$k" in
		mode | rate | dev | ports) js "$v" && o+=",\"$k\":$REPLY" ;;
		max | burst | penalty | cap | at) jn "$v" && o+=",\"$k\":$REPLY" ;;
		peers | allow)
			n=0
			[[ -z "$v" || "$v" == - ]] || { v=${v//[^,]/} && n=$((${#v} + 1)); }
			o+=",\"${k}_count\":$n"
			;;
		esac
	done
	if [[ -n "$SHIELD" ]]; then
		live=$(lim 5 nft list chain inet qzop_shield guard | awk '
			/counter packets/ && match($0, /comment "[a-z]+"/) {
				k = substr($0, RSTART + 9, RLENGTH - 10)
				for (i = 1; i < NF; i++) if ($i == "packets") printf "%s\"%s\":%s", (n++ ? "," : ""), k, $(i + 1) + 0
			}') || true
	fi
	REPLY="{\"in_kernel\":$([[ -n "$SHIELD" ]] && echo true || echo false)$o,\"live\":{$live}}"
}
snap_nft() { # -> REPLY: names of the tables
	local l o=""
	while IFS= read -r l; do
		[[ -n "$l" ]] || continue
		js "$l"
		o+="${o:+,}$REPLY"
	done <<<"$NFTABLES"
	REPLY="[$o]"
}
snapshot() { # FILE: one JSON object
	local up boot o
	discover
	rd /proc/uptime
	up=${REPLY%% *}
	rd /proc/sys/kernel/random/boot_id
	boot=${REPLY//[^0-9a-f-]/}
	[[ -z "$boot" || " $KEEP " == *" $boot "* ]] || KEEP+=" $boot"
	printf -v o '{"taken_unix":%s,"taken_utc":"%(%Y-%m-%dT%H:%M:%SZ)T","uptime_s":%s,"boot_id":"%s"' "$EPOCHSECONDS" -1 "${up:-0}" "$boot"
	snap_host
	o+=$',\n'"\"host\":$REPLY"
	REPLY=$(lim 10 awk -v file="$ROOT/run/qzop/status.json" "$AWK_STATUS" </dev/null) || REPLY=""
	o+=$',\n'"\"qzop\":${REPLY:-null}"
	snap_nic
	o+=$',\n'"\"nic\":$REPLY"
	snap_qdisc
	o+=$',\n'"\"qdisc\":$REPLY"
	snap_services
	o+=$',\n'"\"services\":$REPLY"
	snap_procs
	o+=$',\n'"\"processes\":$REPLY"
	snap_tunnels
	o+=$',\n'"\"tunnels\":$REPLY"
	snap_sysctl
	o+=$',\n'"\"sysctl\":$REPLY"
	snap_sysctl_conf
	o+=$',\n'"\"etc_sysctl_conf\":$REPLY"
	snap_shield
	o+=$',\n'"\"shield\":$REPLY"
	snap_nft
	printf '%s,\n"nft_tables":%s}\n' "$o" "$REPLY" >"$1"
}

# ===========================================================================
# One sample
# ===========================================================================
# dns_ask [probe] in the background: dnsmasq's own counters and, with "probe",
# how long a new name and its repeat take and whether an address that no server
# has (192.0.2.1) answers, as it does where the network forges DNS replies.
# $1 = the questions asked before this one (they count as local answers)
dns_ask() {
	local up out k v s=0 f=0 a b line="" w
	rd /proc/uptime
	up=${REPLY%% *}
	out=$(lim 3 dig -r @127.0.0.1 +noall +answer +tries=1 +time=1 hits.bind ch txt misses.bind ch txt insertions.bind ch txt evictions.bind ch txt servers.bind ch txt) || true
	while read -r k _ _ _ v; do
		v=${v//\"/}
		case "$k" in
		hits.bind. | misses.bind. | insertions.bind. | evictions.bind.) [[ ! "$v" =~ ^[0-9]+$ ]] || line+="dns ${k%.bind.} $v"$'\n' ;;
		servers.bind.) # "address#port sent failed" of every upstream: only the sums
			read -r -a w <<<"$v"
			for ((a = 1; a + 1 < ${#w[@]}; a += 3)); do
				b=$((a + 1))
				[[ ! "${w[a]}" =~ ^[0-9]+$ || ! "${w[b]}" =~ ^[0-9]+$ ]] || { s=$((s + 10#${w[a]})) && f=$((f + 10#${w[b]})); }
			done
			line+="dns sent $s"$'\n'"dns failed $f"$'\n'
			;;
		esac
	done <<<"$out"
	[[ "$line" != *"dns hits"* ]] || line+="dns pid $DNSPID"$'\n'"dns up $up"$'\n'"dns asked $1"$'\n'
	if [[ "${2:-}" == probe ]]; then
		k="qzc$EPOCHSECONDS.example.com"
		out=$(lim 5 dig -r @127.0.0.1 -u +noall +stats +tries=1 +time=2 "$k" a "$k" a | awk '/Query time:/ { t[++n] = ($5 ~ /^usec/) ? $4 : $4 * 1000 } END { if (n == 2) printf "probe forward_us %d\nprobe cache_us %d\n", t[1], t[2]; else print "probe answered false" }') || true
		line+=${out:+$out$'\n'}
		out=$(lim 5 dig -r @192.0.2.1 +noall +comments +tries=1 +time=1 api.telegram.org a www.youtube.com a) || true
		if [[ "$out" == *"status: "* ]]; then line+="probe intercepted true"$'\n'; else line+="probe intercepted false"$'\n'; fi
	fi
	printf '%s' "$line" >"$RT/dns"
}
# What the guardian wrote about its ticks since the last look. Only the times
# of the line "tick timing" are taken.
guardian_log() { # -> REPLY
	local size new
	REPLY=""
	[[ "$GLOG" -nt "$RT/glog.mark" ]] || return 0
	echo >"$RT/glog.mark"
	size=$(stat -L -c %s -- "$GLOG" 2>/dev/null) || return 0
	((size >= GOFF)) || GOFF=0 # logrotate cut it
	((size > GOFF)) || return 0
	new=$size
	REPLY=$(tail -c "+$((GOFF + 1))" -- "$GLOG" 2>/dev/null | head -c "$((size - GOFF))" | awk '
		match($0, /tick timing: [0-9]+ ms, [0-9]+ ms of them on the CPU;/) {
			split(substr($0, RSTART, RLENGTH), a, " "); s = substr($0, RSTART + RLENGTH); gsub(/[^A-Za-z0-9_= .-]/, "", s)
			print "tick " a[3] " " a[5] " " substr(s, 1, 600)
		}' | tail -n 20) || true
	GOFF=$new
}

# sample [base] -> 0 and LINE, METRICS; the first one only sets the counters
sample() {
	local base=${1:-} slow=0 t up nicup=0 tcup=0 eth="" tcf="" nft="" fds="" extra="" status="" p x="" rc st=0
	local -a ssopt=(-Htan) pids=() watch=()
	LINE="" METRICS=""
	[[ -n "$base" ]] || ((SEQ % SLOW_EVERY)) || slow=1
	((!slow || !RTT)) || ssopt+=(-i -O)
	now_ms
	st=$REPLY
	printf -v t '%s.%s' "${st%???}" "${st: -3}"
	: >"$RT/ctl"
	: >"$RT/met"
	: >"$RT/line"
	# files the kernel makes for a tool; everything else awk reads itself
	if [[ -n "$NIC" ]] && have ethtool; then
		rd /proc/uptime
		nicup=${REPLY%% *}
		! lim 3 ethtool -S "$NIC" >"$RT/eth" || eth=$RT/eth
	fi
	if have tc; then
		rd /proc/uptime
		tcup=${REPLY%% *}
		! lim 3 tc -s qdisc show >"$RT/tc" || tcf=$RT/tc
	fi
	[[ -z "$SHIELD" ]] || ! lim 3 nft list chain inet qzop_shield guard >"$RT/nft" || nft=$RT/nft
	if [[ -s "$RT/watch" ]]; then # open files: the size of /proc/PID/fd (0 before Linux 6.2)
		mapfile -t watch <"$RT/watch"
		lim 3 stat -c '%s %n' -- "${watch[@]}" >"$RT/fds" || true
		fds=$RT/fds
		: >"$RT/watch"
	fi
	# dnsmasq every 30 s, its answer arrives with the next sample
	if [[ -n "$DNSJOB" ]] && ! kill -0 "$DNSJOB" 2>/dev/null; then
		DNSJOB=""
		x=$(<"$RT/dns") 2>/dev/null || x=""
	fi
	if [[ -z "$DNSJOB" && -n "$DNSPID" ]] && ((st >= DNSNEXT)) && have dig; then
		p=""
		if ((st >= PROBENEXT)); then
			p=probe
			PROBENEXT=$((st + 300000 - INTERVAL * 500))
		fi
		DNSNEXT=$((st + 30000 - INTERVAL * 500))
		dns_ask "$ASKED" "$p" </dev/null >/dev/null 2>&1 &
		DNSJOB=$!
		ASKED=$((ASKED + 5))
		[[ -z "$p" ]] || ASKED=$((ASKED + 1))
	fi
	guardian_log
	[[ -z "$REPLY" ]] || x+=${x:+$'\n'}$REPLY
	if [[ -n "$x" ]]; then
		printf '%s\n' "$x" >"$RT/extra"
		extra=$RT/extra
	fi
	[[ ! -r "$ROOT/run/qzop/status.json" ]] || status=$ROOT/run/qzop/status.json
	pids=("$ROOT"/proc/[0-9]*)
	export PIDS="${pids[*]##*/}"
	{
		lim 8 ss "${ssopt[@]}" exclude time-wait && rc=0 || rc=$?
		printf '\n!rc %s\n' "$rc" # when stopped, ss leaves half a line
	} | timeout -k 1 15 awk -v root="$ROOT" -v prev="$RT/state.$FLIP" -v state="$RT/state.$((1 - FLIP))" -v line="$RT/line" -v met="$RT/met" -v ctl="$RT/ctl" -v ips="$RT/ips" -v watch="$RT/watch" \
		-v nic="$NIC" -v nicup="$nicup" -v tcup="$tcup" -v eth="$eth" -v tc="$tcf" -v nft="$nft" -v fds="$fds" -v extra="$extra" -v status="$status" \
		-v t="$t" -v due="${DUE:-$t}" -v n="$SEQ" -v base="${base:+1}" -v slow="$slow" -v hz="$HZ" -v page="$PAGE" -v self="$$" -v lastms="$LASTMS" \
		-v tuns="$TUNS" -v ports="$PORTS" -v maybe="$MAYBE" -v peers="$PEERS" -v shmode="$SHMODE" -v top="$TOP_IPS" -f "$RT/sample.awk" 2>"$RT/err" || true
	now_ms
	LASTMS=$((REPLY - st))
	# the CPU is full: no more round-trip times, the list with them is the
	# most expensive thing here
	if ((slow && RTT && LASTMS > INTERVAL * 400)); then
		RTT=0
		printf '%(%H:%M:%S)T  this sample took %d ms: from now on without round-trip times\n' -1 "$LASTMS" || true
	fi
	x=$(<"$RT/ctl")
	[[ "$x" == *ok ]] || return 1
	FLIP=$((1 - FLIP))
	LINE=$(<"$RT/line") METRICS=$(<"$RT/met")
	if ((TOP_IPS)) && [[ -s "$RT/ips" ]]; then
		while IFS= read -r p; do [[ " $KEEP " == *" $p "* ]] || KEEP+=" $p"; done <"$RT/ips"
		: >"$RT/ips"
	fi
	# a process came or went: look again at units, ports and interfaces, but
	# not at every sample while one of them is in a crash loop
	[[ "$x" != *refresh* ]] || REFRESH=1
	if ((REFRESH && st >= FINDNEXT)); then
		discover
		REFRESH=0 FINDNEXT=$((st + 60000))
	fi
	[[ -n "$base" || -n "$LINE" ]]
}

# ===========================================================================
# The loop
# ===========================================================================
wake() { # trap: "read -t" goes on after a trap, unless there is something to read
	STOP=$1
	printf '\n' >&"$WAIT_FD" || true
}
wait_until() { # EPOCH-SECOND; returns early when told to stop
	local ms _
	now_ms
	ms=$(($1 * 1000 - REPLY))
	((ms > 0)) && [[ -z "$STOP" ]] || return 0
	printf -v ms '%d.%03d' "$((ms / 1000))" "$((ms % 1000))"
	read -r -t "$ms" -u "$WAIT_FD" _ || true
}
uptime_s() { # -> REPLY, whole seconds: not moved by a change of the clock
	rd /proc/uptime
	REPLY=${REPLY%%.*}
}
align() { # -> DUE: the next multiple of the interval
	now_ms
	DUE=$(((REPLY / 1000 / INTERVAL + 1) * INTERVAL))
}
record() {
	local up0 left bad=0 last_say=0
	align
	wait_until "$DUE"
	uptime_s
	up0=$REPLY
	sample base || die_soft "the first sample failed: $(head -c 300 "$RT/err" 2>/dev/null || true)"
	while [[ -z "$STOP" ]]; do
		uptime_s
		((REPLY - up0 + INTERVAL / 2 < DURATION)) || { STOP=duration && break; }
		DUE=$((DUE + INTERVAL))
		now_ms
		left=$((DUE * 1000 - REPLY))
		if ((left > 2 * INTERVAL * 1000)); then # the clock was set back
			CLOCK=$((CLOCK + 1))
			align
		elif ((left < 0)); then # the last sample took too long, or the clock was set forward
			left=$((-left / 1000 / INTERVAL + 1))
			MISSED=$((MISSED + left)) DUE=$((DUE + left * INTERVAL))
		fi
		wait_until "$DUE"
		[[ -z "$STOP" ]] || break
		SEQ=$((SEQ + 1))
		if sample; then
			bad=0
			if ! printf '%s\n' "$LINE" >>"$WORK/samples.jsonl" || ! printf '%s\n' "$METRICS" >>"$WORK/metrics"; then
				STOP=disk
				break
			fi
			SAMPLES=$((SAMPLES + 1)) BYTES=$((BYTES + ${#LINE} + ${#METRICS} + 2))
		else
			bad=$((bad + 1)) FAILED=$((FAILED + 1))
			((bad < 10)) || { STOP=errors && break; }
		fi
		if ((BYTES >= MAX_BYTES)); then
			STOP=size
			break
		fi
		if ((SEQ % SLOW_EVERY == 0)); then
			free_kib "$WORK"
			((REPLY >= 50 * 1024)) || { STOP=disk && break; }
		fi
		if ((SEQ == 1 || EPOCHSECONDS - last_say >= 60)); then
			last_say=$EPOCHSECONDS
			printf '%(%H:%M:%S)T  %d of %d samples, %d KiB, the last one took %d ms\n' -1 "$SAMPLES" "$((DURATION / INTERVAL))" "$((BYTES / 1024))" "$LASTMS" || true
		fi
	done
}
die_soft() { # a bundle is still made of what there is
	printf 'qzop-capture: %s\n' "$1" >&2 || true
	STOP=errors
}

# ===========================================================================
# summary.md
# ===========================================================================
# part=1: "m name value ." sorted; part=2: every line in the order of time;
# part=3: what changed between the snapshots
# shellcheck disable=SC2016
AWK_SUMMARY='
	function f(v, d) { return v == "" ? "-" : sprintf("%." d "f", v) }
	function big(v,   s, o) { # 1234567 -> 1 234 567
		if (v == "") return "-"
		s = sprintf("%.0f", v); o = ""
		while (length(s) > 3 && substr(s, length(s) - 3, 1) ~ /[0-9]/) { o = " " substr(s, length(s) - 2) o; s = substr(s, 1, length(s) - 3) }
		return s o
	}
	function hms(t,   s) { if (t == "") return "-"; s = int(t % 86400); return sprintf("%02d:%02d:%02d", int(s / 3600), int(s % 3600 / 60), s % 60) }
	function name(id) { gsub(/\|/, "/", id); return id }
	function done_(   i, p, q, r, s) {
		if (cur == "" || !n) return
		N[cur] = n; split("0.01 0.05 0.5 0.95 0.99", q, " "); split("p1 p5 p50 p95 p99", p, " ")
		for (i = 1; i <= 5; i++) { r = int(q[i] * n); if (r < q[i] * n) r++; if (r < 1) r = 1; S[cur, p[i]] = v[r] }
		S[cur, "min"] = v[1]; S[cur, "max"] = v[n]; s = 0
		for (i = 1; i <= n; i++) s += v[i]
		S[cur, "sum"] = s; S[cur, "mean"] = s / n
	}
	part == 1 && NF == 4 && $4 == "." { if ($2 != cur) { done_(); cur = $2; n = 0; split("", v) } v[++n] = $3 + 0; next }
	part == 2 && !closed { done_(); closed = 1 }
	part == 2 && $NF != "." { next }
	part == 2 && $1 == "m" {
		k = $2; x = $3 + 0; NOW[k] = x
		if (!(k in HI) || x > HI[k]) { HI[k] = x; NEWHI[k] = 1 }
		if (!(k in LO) || x < LO[k]) { LO[k] = x; NEWLO[k] = 1 }
		if (!(k in FIRST)) FIRST[k] = x
		LAST[k] = x
		next
	}
	part == 2 && $1 == "q" {
		q = $2; if (!(q in QP)) { QL[nq++] = q; QP[q] = 0 }
		QP[q] += $3; QO[q] += $4; QA[q] += $5; QD[q] += $6; QT[q] += $7
		if ($4 > 0) { QN[q]++; QV[q, QN[q]] = $4; lost += $4; if ($4 > QW[q]) { QW[q] = $4; QNEW[q] = 1 } }
		next
	}
	part == 2 && $1 == "y" { TF[$2] += $4; TD[$2] += $5; TFS += $4; TDS += $5; next }
	part == 2 && $1 == "x" {
		k = $2 " " $4; if (!(k in XN)) { XL[nx++] = k; XU[k] = $3; X0[k] = $5; XS[k] = $6 / 1024 }
		x = $5 - X0[k]; y = $6 / 1024; XN[k]++; XE[k] = y; XT[k] = x; if (y > XM[k]) XM[k] = y
		sx[k] += x; sy[k] += y; sxx[k] += x * x; sxy[k] += x * y; syy[k] += y * y
		if ($7 != "-") { CN[k]++; CS[k] += $7; if ($7 > CM[k]) CM[k] = $7 }
		next
	}
	part == 2 && $1 == "e" {
		EV[ne++] = hms($2) " " $3 " " $4 " " $5 " " $6
		k = $4 " " $5; if (!(k in EN)) { EL[nk++] = k; EF[k] = $2 } EN[k]++; EK[k, $3]++; ET[k] = $2
		next
	}
	part == 2 && $1 == "u" { d = $2; if (!(d in UT)) UL[nu++] = d; UR[d] += $3; US[d] += $4; UB[d] += $5; UC[d] += $6; UD[d] += $7; UE[d] += $8; UT[d] += $9; next }
	part == 2 && $1 == "d" { DL += $2; DF += $3; DX += $4; next }
	part == 2 && $1 == "p" { c = $2 + 0; if (!(c in PN)) { PI[c] = 101; if (c > maxc) maxc = c } PN[c]++; PA[c] += $3; if ($3 < PI[c]) PI[c] = $3; PQ[c] += $4; if ($4 > PX[c]) PX[c] = $4; PS[c] += $5; next }
	part == 2 && $1 == "s" { STALE = $2; if (!(4 in SA) || $4 > SA[4]) { SA[3] = $3; SA[4] = $4; if (!SB[4]) { SB[3] = $3; SB[4] = $4 } } next }
	part == 2 && $1 == "i" { FORGED++; next }
	part == 2 && $1 == "n" { MUTE++; next }
	part == 2 && $1 == "T" {
		ns++; t = $2; if (T0 == "") T0 = t; T1 = t
		for (k in NEWHI) HIT[k] = t; split("", NEWHI)
		for (k in NEWLO) LOT[k] = t; split("", NEWLO)
		for (q in QNEW) QWT[q] = t; split("", QNEW)
		g = lost > 0 ? 1 : 0; GN[g]++; GP[g] += NOW["nic.rx_pps"]; GQ[g] += NOW["cpu.busiest_softirq"]; GI[g] += NOW["cpu.busiest_idle"]; GC[g] += NOW["cpu.some"]; GS[g] += NOW["cpu.steal"]
		lost = 0; split("", NOW)
		next
	}
	part == 3 { nc++; CH[nc] = $0; next }

	function row(label, k, d, bad) { # bad: "low" = the smallest value is the worst one
		if (!(k in N)) return
		printf "| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", label, f(S[k, "min"], d), f(S[k, "p1"], d), f(S[k, "p5"], d), f(S[k, "p50"], d), f(S[k, "p95"], d), f(S[k, "p99"], d), f(S[k, "max"], d), (S[k, "min"] == S[k, "max"] ? "-" : hms(bad == "low" ? LOT[k] : HIT[k]))
	}
	function head(t) { printf "\n## %s\n\n| | min | p1 | p5 | p50 | p95 | p99 | max | worst at (UTC) |\n|---|---:|---:|---:|---:|---:|---:|---:|---|\n", t }
	function flag(level, text) { FL[++nf] = "- **" level "** " text }
	function slope(k,   n, d) { n = XN[k]; d = n * sxx[k] - sx[k] * sx[k]; return (n < 3 || d <= 0) ? "" : (n * sxy[k] - sx[k] * sy[k]) / d * 3600 }
	function r2(k,   n, a, b, c) { n = XN[k]; a = n * sxx[k] - sx[k] * sx[k]; b = n * syy[k] - sy[k] * sy[k]; c = n * sxy[k] - sx[k] * sy[k]; return (a <= 0 || b <= 0) ? 0 : c * c / a / b }
	function share(q,   i, j, x, n, m, s, a, h) { # % of the loss in the worst 5 % of all samples
		n = QN[q]; for (i = 1; i <= n; i++) a[i] = QV[q, i]
		for (h = int(n / 2); h > 0; h = int(h / 2)) for (i = h + 1; i <= n; i++) { x = a[i]; for (j = i; j > h && a[j - h] < x; j -= h) a[j] = a[j - h]; a[j] = x }
		m = int(ns * 0.05); if (m < 1) m = 1
		for (i = 1; i <= m && i <= n; i++) s += a[i]
		return QO[q] ? s * 100 / QO[q] : 0
	}
	function g2(k, w) { return (k in N) ? S[k, w] : "" }

	END {
		if (!closed) done_()
		long = T1 - T0 + 0
		# --- what stands out ----------------------------------------------------------
		for (i = 0; i < nq; i++) {
			q = QL[i]; per = QP[q] + QO[q] > 0 ? QO[q] * 1000000 / (QP[q] + QO[q]) : 0; QM[q] = per
			if (QO[q] >= 10 && (per >= 1 || QW[q] >= 100)) {
				s = share(q)
				flag(per >= 100 ? "CRIT" : "WARN", sprintf("Packet loss at the NIC: RX queue %d lost %s packets (%.1f per million) in %d of %d samples, at most %s in one (%s); %s", q, big(QO[q]), per, QN[q], ns, big(QW[q]), hms(QWT[q]), \
					(s >= 50 ? sprintf("%.0f %% of it in the worst 5 %% of the samples: bursts", s) : "spread over the samples: steady loss")))
			}
			if (QA[q] > 0) flag("WARN", sprintf("RX queue %d: %s times no memory for a receive buffer", q, big(QA[q])))
			if (QD[q] > 0) flag("WARN", sprintf("RX queue %d: the driver dropped %s packets", q, big(QD[q])))
		}
		if (GN[0] && GN[1] >= 3) flag("INFO", sprintf("Samples with loss at the NIC against those without: %s against %s packets/s, busiest CPU %.0f against %.0f %% softirq and %.0f against %.0f %% idle, steal %.1f against %.1f %%", big(GP[1] / GN[1]), big(GP[0] / GN[0]), GQ[1] / GN[1], GQ[0] / GN[0], GI[1] / GN[1], GI[0] / GN[0], GS[1] / GN[1], GS[0] / GN[0]))
		if (TFS > 0) flag(TFS >= 1000 ? "WARN" : "INFO", "TX ring full " big(TFS) " times (packets wait in the qdisc, they are not lost)")
		if (TDS > 0) flag("WARN", "The driver dropped " big(TDS) " packets to send")
		if (S["cpu.idle", "p5"] != "" && S["cpu.idle", "p5"] < 10) flag(S["cpu.idle", "p50"] < 10 ? "CRIT" : "WARN", sprintf("CPU saturated: in 5 %% of the samples under %.0f %% idle over all CPUs (median %.0f %%)", S["cpu.idle", "p5"], S["cpu.idle", "p50"]))
		else if (S["cpu.busiest_idle", "p5"] != "" && S["cpu.busiest_idle", "p5"] < 5) flag("WARN", sprintf("One CPU is full while others are not: the busiest one is under %.0f %% idle in 5 %% of the samples (median %.0f %%)", S["cpu.busiest_idle", "p5"], S["cpu.busiest_idle", "p50"]))
		if (S["cpu.busiest_softirq", "p95"] >= 50) flag("WARN", sprintf("Network work fills one CPU: softirq on the busiest one p95 %.0f %%, max %.0f %%", S["cpu.busiest_softirq", "p95"], S["cpu.busiest_softirq", "max"]))
		if (S["cpu.steal", "p95"] >= 5) flag("WARN", sprintf("The host takes CPU time away: steal p95 %.1f %%, max %.1f %%", S["cpu.steal", "p95"], S["cpu.steal", "max"]))
		if (S["psi.cpu.some", "p95"] >= 40) flag("WARN", sprintf("Processes wait for the CPU: PSI cpu p95 %.0f %%", S["psi.cpu.some", "p95"]))
		if (S["psi.memory.some", "p95"] >= 5) flag("WARN", sprintf("Processes wait for memory: PSI memory p95 %.1f %%", S["psi.memory.some", "p95"]))
		if (S["psi.io.some", "p95"] >= 20) flag("WARN", sprintf("Processes wait for the disk: PSI io p95 %.0f %%", S["psi.io.some", "p95"]))
		x = S["mem.available_mib", "min"]
		if (x != "" && (x < 100 || (mem > 0 && x * 1024 * 100 / mem < 10))) flag(x < 60 ? "CRIT" : "WARN", sprintf("Low memory: at least %.0f MiB available (%.0f %% of the RAM), at %s", x, (mem > 0 ? x * 1024 * 100 / mem : 0), hms(LOT["mem.available_mib"])))
		if ("mem.dma32_blocks_6_10" in N && S["mem.dma32_blocks_6_10", "min"] < 16) flag("WARN", sprintf("DMA32 is fragmented: at least %.0f free blocks of 256 KiB or more; a new vmxnet3 ring may not get its memory", S["mem.dma32_blocks_6_10", "min"]))
		x = LAST["mem.swap_used_mib"] - FIRST["mem.swap_used_mib"]
		if (x >= 20) flag("WARN", sprintf("Swap in use grew by %.0f MiB", x))
		if (S["vm.oom_kill", "sum"] > 0) flag("CRIT", "The kernel killed " big(S["vm.oom_kill", "sum"]) " process(es) for memory")
		for (i = 0; i < nx; i++) {
			k = XL[i]; b = slope(k); if (b == "") continue
			split(k, a, " ")
			if (b >= 20 && r2(k) >= 0.6 && XE[k] - XS[k] >= 15 && XT[k] >= 600) flag(b >= 100 ? "CRIT" : "WARN", sprintf("%s (PID %d) grows: RSS %.0f to %.0f MiB, %+.0f MiB per hour (R2 %.2f)", name(a[1]), a[2], XS[k], XE[k], b, r2(k)))
		}
		for (i = 0; i < nk && i < 20; i++) {
			k = EL[i]; split(k, a, " "); x = name(a[1]) (a[2] == "-" ? "" : " (" a[2] ")")
			if (EN[k] == 1) flag("WARN", hms(EF[k]) " " (EK[k, "gone"] ? "ended: " : "started: ") x)
			else if (EN[k] == 2 && EK[k, "gone"] == 1) flag("WARN", "Restarted: " x ", between " hms(EF[k] - interval) " and " hms(ET[k]))
			else flag("WARN", sprintf("Not steady: %s started %d and ended %d times between %s and %s", x, EK[k, "started"], EK[k, "gone"], hms(EF[k] - interval), hms(ET[k])))
		}
		for (i = 1; i <= nc; i++) if (CH[i] ~ /^(boot_id|nic[.](rx_ring|tx_ring|mtu|driver)|qzop[.]config_hash|sysctl[.]|shield)/) { split(CH[i], a, "\t"); flag("WARN", "Changed during the capture: " a[1] " " substr(a[2], 1, 80) " -> " substr(a[3], 1, 80)) }
		x = S["inbound.max_single", "max"]
		if (x >= 250) flag("WARN", sprintf("Flood-like: one outside address held up to %s connections (%s; median of the busiest address: %s)", big(x), hms(HIT["inbound.max_single"]), big(S["inbound.max_single", "p50"])))
		x = S["inbound.max_single_syn_recv", "max"]
		if (x >= 100) flag("WARN", sprintf("Flood-like: one outside address had %s half-open connections (%s)", big(x), hms(HIT["inbound.max_single_syn_recv"])))
		else if (S["tcp.syn_recv", "max"] >= 1000) flag("WARN", sprintf("Up to %s half-open connections (%s)", big(S["tcp.syn_recv", "max"]), hms(HIT["tcp.syn_recv"])))
		if (S["shield.drops", "sum"] > 0) flag("INFO", "--anti-flood turned away " big(S["shield.drops", "sum"]) " new connections")
		if (S["shield.observe_hits", "sum"] > 0) flag("INFO", "--anti-flood (observe) would have turned away " big(S["shield.observe_hits", "sum"]) " new connections")
		if (S["qdisc.drops", "sum"] > 0) flag(S["qdisc.drops", "sum"] >= 1000 ? "WARN" : "INFO", "The queue of the uplink dropped " big(S["qdisc.drops", "sum"]) " packets, " big(S["qdisc.flows_plimit", "sum"]) " of them at fq flow_limit")
		if (S["qdisc.tunnel_drops", "sum"] > 0) flag("WARN", "The queues of the tunnels dropped " big(S["qdisc.tunnel_drops", "sum"]) " packets")
		for (i = 0; i < nu; i++) { d = UL[i]; if (UD[d] + UE[d] >= 10) flag("WARN", sprintf("Tunnel interface %s: %s packets dropped on receive, %s on send", name(d), big(UD[d]), big(UE[d]))) }
		if (S["softnet.dropped", "sum"] > 0) flag("WARN", "The kernel dropped " big(S["softnet.dropped", "sum"]) " packets before the network stack (netdev_max_backlog)")
		if (S["softnet.squeezed", "p95"] >= 50) flag("INFO", sprintf("The network budget ran out: p95 %.0f times per interval", S["softnet.squeezed", "p95"]))
		if (S["tcp.retrans_pct", "p95"] >= 5) flag("WARN", sprintf("TCP sends again: p50 %.1f %%, p95 %.1f %% of the segments", S["tcp.retrans_pct", "p50"], S["tcp.retrans_pct", "p95"]))
		if (S["tcp.listen_overflows", "sum"] > 0) flag("WARN", big(S["tcp.listen_overflows", "sum"]) " connections refused because a listen queue was full")
		if (S["tcp.abort_on_memory", "sum"] > 0) flag("CRIT", big(S["tcp.abort_on_memory", "sum"]) " connections cut for TCP memory (tcp_mem, tcp_max_orphans)")
		if (S["udp.rcvbuf_errors", "sum"] > 0) flag("WARN", big(S["udp.rcvbuf_errors", "sum"]) " UDP packets lost in full socket buffers")
		if (S["conntrack.used_pct", "max"] >= 70) flag("WARN", sprintf("conntrack up to %.0f %% full", S["conntrack.used_pct", "max"]))
		if (S["guardian.tick_ms", "max"] > 20000) flag("WARN", sprintf("A guardian tick took %.1f s (p50 %.1f s)", S["guardian.tick_ms", "max"] / 1000, S["guardian.tick_ms", "p50"] / 1000))
		if (FORGED) flag("INFO", "DNS replies are forged on this network: an address that no server has answered " FORGED " probe(s)")
		if (MUTE) flag("WARN", "The local DNS cache did not answer " MUTE " probe(s) within 2 s")
		if (S["dns.cache_ms", "p50"] >= 5) flag("WARN", sprintf("The local DNS cache is slow: %.1f ms", S["dns.cache_ms", "p50"]))
		if (missed + failed > 0) flag("INFO", missed + 0 " samples skipped, " failed + 0 " failed")
		if (S["self.cpu_ms", "p50"] / interval / 10 >= 3) flag("INFO", sprintf("This capture itself took %.1f %% of one CPU", S["self.cpu_ms", "p50"] / interval / 10))

		printf "%d samples, one every %d s, %s to %s UTC. Stopped by: %s.\n", ns, interval, hms(T0 - interval), hms(T1), stop
		if (!ns) { print "\nNo complete sample."; exit }
		print "\n## What stands out\n"
		if (!nf) print "- Nothing."
		for (l = 1; l <= 3; l++) for (i = 1; i <= nf; i++) if (index(FL[i], "- **" substr("CRITWARNINFO", l * 4 - 3, 4))) { print FL[i]; if (l < 3) print FL[i] >flags }

		head("CPU")
		row("idle %, all CPUs", "cpu.idle", 1, "low"); row("user %", "cpu.user", 1); row("system %", "cpu.system", 1); row("softirq %", "cpu.softirq", 1); row("steal %", "cpu.steal", 1); row("iowait %", "cpu.iowait", 1)
		row("busiest CPU: idle %", "cpu.busiest_idle", 1, "low"); row("busiest CPU: softirq %", "cpu.busiest_softirq", 1); row("load per CPU", "load.per_core", 2)
		row("PSI cpu some %", "psi.cpu.some", 1); row("PSI memory some %", "psi.memory.some", 2); row("PSI memory full %", "psi.memory.full", 2); row("PSI io some %", "psi.io.some", 1)
		if (maxc > 0) {
			print "\n| CPU | idle % mean | min | softirq % mean | max | steal % mean |\n|---:|---:|---:|---:|---:|---:|"
			for (c = 0; c <= maxc; c++) if (c in PN) printf "| %d | %.1f | %.1f | %.1f | %.1f | %.1f |\n", c, PA[c] / PN[c], PI[c], PQ[c] / PN[c], PX[c], PS[c] / PN[c]
		}
		head("Memory")
		row("MemAvailable MiB", "mem.available_mib", 0, "low"); row("swap used MiB", "mem.swap_used_mib", 0); row("slab, not reclaimable MiB", "mem.slab_unreclaimable_mib", 0); row("free DMA32 blocks of 256 KiB to 4 MiB", "mem.dma32_blocks_6_10", 0, "low")
		row("pages swapped in per interval", "vm.pswpin", 0); row("pages swapped out per interval", "vm.pswpout", 0); row("xray RSS MiB, all processes", "xray.rss_mib", 0)
		printf "\nSwap in use: %+.0f MiB from the first to the last sample. MemAvailable: %+.0f MiB.\n", LAST["mem.swap_used_mib"] - FIRST["mem.swap_used_mib"], LAST["mem.available_mib"] - FIRST["mem.available_mib"]
		if (nx) {
			print "\n## Processes\n\n| process | unit | PID | samples | RSS start MiB | end | max | MiB per hour | R2 | CPU % mean | max |\n|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
			for (i = 0; i < nx && i < 60; i++) {
				k = XL[i]; split(k, a, " "); sub(/:.*/, "", a[2]); b = slope(k)
				printf "| %s | %s | %s | %d | %.1f | %.1f | %.1f | %s | %.2f | %s | %s |\n", name(a[1]), (XU[k] == "-" ? "" : name(XU[k])), a[2], XN[k], XS[k], XE[k], XM[k], (b == "" ? "-" : sprintf("%+.1f", b)), r2(k), (CN[k] ? f(CS[k] / CN[k], 1) : "-"), (CN[k] ? f(CM[k], 1) : "-")
			}
			print "\nA slope means little under half an hour, or with R2 under 0.6."
		}
		if (ne) { print "\n## Started and ended\n"; for (i = 0; i < ne && i < 60; i++) { split(EV[i], a, " "); printf "- %s %s: %s, PID %d%s\n", a[1], (a[2] == "gone" ? "ended" : "started"), name(a[3]), a[5], (a[4] == "-" ? "" : " (" a[4] ")") } }
		else print "\nNo process of xray, x-ui, Backhaul, rtun or dnsmasq started or ended."
		if (nc) { print "\n## Changed between start and end\n\n| | start | end |\n|---|---|---|"; for (i = 1; i <= nc && i <= 60; i++) { gsub(/\|/, "/", CH[i]); split(CH[i], a, "\t"); printf "| %s | %s | %s |\n", a[1], substr(a[2], 1, 100), substr(a[3], 1, 100) } }

		head("Uplink")
		row("received Mbit/s", "nic.rx_mbit", 1); row("sent Mbit/s", "nic.tx_mbit", 1); row("received packets/s", "nic.rx_pps", 0); row("sent packets/s", "nic.tx_pps", 0); row("dropped on receive per interval", "nic.rx_drop", 0); row("lost per s, all RX queues (OOB)", "nic.oob_per_s", 2)
		hot = ""; for (i = 0; i < nq; i++) { q = QL[i]; if (hot == "" || QP[q] > QP[hot]) hot = q }
		if (hot != "") { row("hottest RX queue (" hot "): packets/s", "rxq." hot ".pps", 0); row("hottest RX queue (" hot "): lost per s", "rxq." hot ".oob_per_s", 2) }
		if (nq) {
			print "\n| RX queue | packets | mean/s | max/s | lost (OOB) | per million | samples with loss | worst sample | at (UTC) | no buffer | driver drops |\n|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|"
			for (i = 0; i < nq; i++) { q = QL[i]; printf "| %d | %s | %s | %s | %s | %.1f | %d | %s | %s | %s | %s |\n", q, big(QP[q]), big(QT[q] ? QP[q] / QT[q] : 0), big(S["rxq." q ".pps", "max"]), big(QO[q]), QM[q], QN[q], big(QW[q] + 0), hms(QWT[q]), big(QA[q]), big(QD[q]) }
			print "\nTX ring full: " big(TFS + 0) " times. Dropped by the driver on send: " big(TDS + 0) "."
		}
		head("Queues and TCP")
		row("uplink qdisc: dropped per interval", "qdisc.drops", 0); row("uplink qdisc: over flow_limit", "qdisc.flows_plimit", 0); row("uplink qdisc: requeues", "qdisc.requeues", 0); row("uplink qdisc: packets waiting", "qdisc.backlog_pkts", 0); row("tunnel qdiscs: dropped", "qdisc.tunnel_drops", 0)
		row("softnet: dropped", "softnet.dropped", 0); row("softnet: budget ran out", "softnet.squeezed", 0)
		row("TCP segments sent again %", "tcp.retrans_pct", 2); row("TCP established", "tcp.estab", 0); row("SYN-RECV", "tcp.syn_recv", 0); row("TIME-WAIT", "tcp.timewait", 0); row("orphaned", "tcp.orphaned", 0); row("listen queue full", "tcp.listen_overflows", 0); row("conntrack % used", "conntrack.used_pct", 1)
		row("RTT ms, clients (median)", "rtt.clients_p50", 1); row("RTT ms, private addresses (median)", "rtt.private_p50", 1); row("RTT ms, outbound (median)", "rtt.outbound_p50", 1)
		head("Connections from outside")
		row("addresses", "inbound.addresses", 0); row("connections", "inbound.sockets", 0); row("most of one address", "inbound.max_single", 0); row("half-open, most of one address", "inbound.max_single_syn_recv", 0)
		row("--anti-flood: let in", "shield.passed", 0); row("--anti-flood: turned away", "shield.drops", 0); row("--anti-flood: would be turned away (observe)", "shield.observe_hits", 0)
		print "\nWithout SSH, tunnels, private addresses and this server itself."
		if (nu) {
			print "\n## Tunnels\n\n| interface | received Mbit/s mean | max | sent Mbit/s mean | max | packets received | sent | dropped rx | tx |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|"
			for (i = 0; i < nu; i++) { d = UL[i]; w = UT[d] > 0 ? UT[d] : 1; printf "| %s | %.1f | %s | %.1f | %s | %s | %s | %s | %s |\n", name(d), UB[d] * 8 / 1000000 / w, f(S["tun." d ".rx_mbit", "max"], 1), UC[d] * 8 / 1000000 / w, f(S["tun." d ".tx_mbit", "max"], 1), big(UR[d]), big(US[d]), big(UD[d]), big(UE[d]) }
			print "\nPackets sent here minus packets received by the other end, over the same minutes = lost in the tunnel."
		}
		head("DNS and guardian")
		row("answered locally %", "dns.local_pct", 1, "low"); row("answer from the cache ms", "dns.cache_ms", 2); row("answer from upstream ms", "dns.forward_ms", 1); row("guardian tick ms", "guardian.tick_ms", 0); row("guardian tick ms on the CPU", "guardian.tick_cpu_ms", 0)
		if (DL + DF > 0) printf "\nDNS: %s questions, %.1f %% answered locally, %s sent again or failed upstream.", big(DL + DF), DL * 100 / (DL + DF), big(DX)
		else printf "\nDNS: the counters of dnsmasq did not move or could not be read."
		print (STALE == "" ? "" : " Of all answers since dnsmasq started, " STALE " % were stale ones (guardian).")
		if (SA[4] > SB[4] && SA[3] >= SB[3]) print "Stale answers from " hms(SB[4]) " to " hms(SA[4]) ", the two readings of the guardian: " big(SA[3] - SB[3]) "."
		head("What this capture used")
		row("CPU ms per sample", "self.cpu_ms", 0); row("duration of a sample ms", "self.wall_ms", 0)
		printf "\n%.2f %% of one CPU on average.\n", S["self.cpu_ms", "mean"] / interval / 10
		print "\nPercentiles: nearest rank over the samples. Times are UTC. The columns of cpu.per in samples.jsonl: user, system, idle, iowait, softirq, steal."
	}'

make_summary() { # -> $WORK/summary.md, $RT/flags
	local mem=0 k v role
	while read -r k v _; do [[ "$k" != MemTotal: ]] || mem=$v; done 2>/dev/null <"$ROOT/proc/meminfo" || true
	role=$(grep -o '"role_class":"[a-z]*"' "$WORK/end.json" 2>/dev/null | head -n 1 | cut -d '"' -f 4) || true
	: >"$RT/flags"
	[[ -e "$WORK/metrics" ]] || : >"$WORK/metrics"
	{
		printf '# %s, %s\n\n' "$NAME" "${role:-role not known}"
		grep '^m ' "$WORK/metrics" | sort -S 16M -T "$WORK" -k2,2 -k3,3n >"$WORK/sorted" || true
		awk -v a="$WORK/start.json" -v b="$WORK/end.json" "$AWK_DIFF" </dev/null | sort >"$WORK/changes" || true
		awk -v interval="$INTERVAL" -v stop="$STOP" -v missed="$MISSED" -v failed="$FAILED" -v mem="$mem" -v flags="$RT/flags" "$AWK_SUMMARY" part=1 "$WORK/sorted" part=2 "$WORK/metrics" part=3 FS='\t' "$WORK/changes" || true
	} >"$WORK/summary.md"
}

# ===========================================================================
# The bundle
# ===========================================================================
make_header() {
	local stop ip=false
	((!TOP_IPS)) || ip=true
	js "$STOP"
	stop=$REPLY
	{
		printf '{"format":%d,"tool":"qzop-capture","tool_version":%d,\n' "$CAP_FORMAT" "$CAP_VERSION"
		printf '"started_unix":%s,"started_utc":"%(%Y-%m-%dT%H:%M:%SZ)T",' "$T_START" "$T_START"
		printf '"ended_unix":%s,"ended_utc":"%(%Y-%m-%dT%H:%M:%SZ)T",\n' "$EPOCHSECONDS" -1
		printf '"duration_s":%d,"interval_s":%d,"samples":%d,"missed":%d,"failed":%d,"clock_set":%d,"stopped_by":%s,"include_top_ips":%s,\n' \
			"$DURATION" "$INTERVAL" "$SAMPLES" "$MISSED" "$FAILED" "$CLOCK" "$stop" "$ip"
		printf '"start":\n'
		cat "$WORK/start.json"
		printf ',\n"end":\n'
		cat "$WORK/end.json"
		printf '}\n'
	} >"$WORK/header.json"
}
pack() { # -> ARCHIVE
	local f n=0 c
	mkdir -- "$WORK/$NAME"
	for f in header.json samples.jsonl summary.md; do
		[[ -e "$WORK/$f" ]] || : >"$WORK/$f"
		awk -v keep="${KEEP# }" -v count="$WORK/count" "$AWK_REDACT" "$WORK/$f" >"$WORK/$NAME/$f"
		c=$(<"$WORK/count")
		n=$((n + c))
	done
	((!n)) || printf '\n%d strings that looked like an address, a link, a UUID or an e-mail address were replaced.\n' "$n" >>"$WORK/$NAME/summary.md"
	tar --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX -C "$WORK" -czf "$WORK/bundle" -- "$NAME"
	[[ ! "${SUDO_UID:-}" =~ ^[0-9]+$ ]] || chown -- "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$WORK/bundle" 2>/dev/null || true
	mv -T -f -- "$WORK/bundle" "$ARCHIVE"
}

finalize() {
	local size
	FINAL=1
	trap '' INT TERM HUP PIPE
	[[ -z "$DNSJOB" ]] || wait "$DNSJOB" 2>/dev/null || true
	printf '%(%H:%M:%S)T  stopped (%s), writing the bundle\n' -1 "$STOP" 2>/dev/null || true
	snapshot "$WORK/end.json"
	make_header
	make_summary
	pack
	size=$(stat -c %s -- "$ARCHIVE")
	{
		[[ ! -s "$RT/flags" ]] || { echo && echo "What stands out:" && awk -v keep="${KEEP# }" -v count=/dev/null "$AWK_REDACT" "$RT/flags" | sed 's/[*][*]//g' | head -n 25; }
		printf '\nBundle:  %s\nSize:    %d KiB\nSamples: %d\n' "$ARCHIVE" "$(((size + 1023) / 1024))" "$SAMPLES"
	} 2>/dev/null || true
}
on_exit() {
	local rc=$?
	trap '' INT TERM HUP PIPE
	set +e
	if [[ -n "${WORK:-}" && -z "$FINAL" ]]; then # an error nobody expected: what there is, is still packed
		STOP=${STOP:-errors}
		(set -e && finalize)
		[[ -s "$ARCHIVE" ]] || rc=1
	fi
	if [[ -n "${WORK:-}" ]]; then
		if [[ -s "$ARCHIVE" ]]; then
			rm -rf -- "${WORK:?}"
		else
			printf 'qzop-capture: no bundle could be written; the raw samples are in %s\n' "$WORK" >&2
		fi
	fi
	[[ -z "${RT:-}" ]] || rm -rf -- "${RT:?}"
	exit "$rc"
}

# ===========================================================================
background() {
	local self=${BASH_SOURCE[0]:-} log pid i
	[[ -n "$self" && -f "$self" && -r "$self" ]] || die "--background needs this script as a file: save it first, then run it"
	self=$(readlink -f -- "$self")
	running && die "a capture is already running: PID $REPLY (sudo kill -TERM $REPLY ends it, with its bundle)"
	log=$OUT/$NAME.log
	(set -C && : >"$log") 2>/dev/null || die "cannot create $log"
	[[ ! "${SUDO_UID:-}" =~ ^[0-9]+$ ]] || chown -- "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$log" 2>/dev/null || true
	local -a args=(--duration "${DURATION}s" --interval "$INTERVAL" --out "$OUT")
	((!TOP_IPS)) || args+=(--include-top-ips)
	QZOP_CAPTURE_STAMP=$STAMP setsid bash "$self" "${args[@]}" </dev/null >>"$log" 2>&1 &
	pid=$!
	for i in 1 2 3 4 5 6 7 8 9 10; do
		read -r -t 0.5 _ <> <(:) || true
		kill -0 "$pid" 2>/dev/null || break
		! grep -q '^Capturing' "$log" || break
	done
	if ! grep -q '^Capturing' "$log"; then
		cat -- "$log" >&2
		die "the capture did not start"
	fi
	printf 'Capturing in the background until about %(%H:%M:%S)T UTC.\n' "$((EPOCHSECONDS + DURATION + INTERVAL))"
	printf 'PID:     %d\nLog:     %s\nBundle:  %s\nStop it early (the bundle is still written):\n  sudo kill -TERM %d\n' "$pid" "$log" "$ARCHIVE" "$pid"
}
running() { # -> 0 and REPLY = the PID of a capture that runs now
	local pid="" c=""
	{ read -r pid <"$RTDIR/pid"; } 2>/dev/null || true
	[[ "$pid" =~ ^[0-9]+$ && "$pid" != "$$" && -e "/proc/$pid/comm" ]] || return 1
	c=$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null) || true
	REPLY=$pid
	[[ "$c" == *qzop-capture* ]]
}
workdirs() { # -> RT, WORK
	local old=""
	if ! mkdir -- "$RTDIR" 2>/dev/null; then
		! running || die "a capture is already running: PID $REPLY (sudo kill -TERM $REPLY ends it, with its bundle)"
		# left by one that was killed
		{ IFS= read -r old <"$RTDIR/work"; } 2>/dev/null || true
		[[ -z "$old" || ! -d "$old" ]] || say "Note: an earlier capture was killed; what it had is in $old"
		rm -rf -- "${RTDIR:?}"
		mkdir -- "$RTDIR" || die "cannot create $RTDIR"
	fi
	RT=$RTDIR
	echo "$$" >"$RT/pid"
	WORK=$(mktemp -d -- "$OUT/.qzop-capture.XXXXXX") || die "cannot write to $OUT"
	printf '%s\n' "$WORK" >"$RT/work"
}

main() {
	parse_args "$@"
	check_host
	RTDIR=${QZOP_CAPTURE_RUN:-$ROOT/run/qzop-capture}
	rd /proc/sys/kernel/hostname
	HOST=${REPLY//[^A-Za-z0-9._-]/_}
	HOST=${HOST:-unknown}
	STAMP=${QZOP_CAPTURE_STAMP:-}
	[[ "$STAMP" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || printf -v STAMP '%(%Y%m%dT%H%M%SZ)T' -1
	NAME=qzop-capture-$HOST-$STAMP ARCHIVE=$OUT/qzop-capture-$HOST-$STAMP.tar.gz
	if ((BACKGROUND)); then
		background
		return 0
	fi

	# nothing here may matter to the services: lowest priority, first to go when memory is out
	renice -n 10 -p $$ >/dev/null 2>&1 || true
	! have ionice || ionice -c 3 -p $$ >/dev/null 2>&1 || true
	{ echo 500 >"/proc/$$/oom_score_adj"; } 2>/dev/null || true

	STOP="" FINAL="" KEEP="" SHIELD="" SHMODE="" SHLINE="" NFTABLES="" NIC="" TUNS="" PORTS="" MAYBE="" PEERS="" DNSPID="" DNSJOB=""
	SEQ=0 SAMPLES=0 MISSED=0 FAILED=0 CLOCK=0 BYTES=0 FLIP=0 LASTMS="" DUE="" ASKED=0 DNSNEXT=0 PROBENEXT=0 GOFF=0 RTT=1 REFRESH=0 FINDNEXT=0
	declare -gA TUN_OF=()
	declare -ga WPIDS=() WUNITS=()
	WORK="" RT=""
	trap on_exit EXIT
	workdirs
	exec {WAIT_FD}<> <(:)
	trap 'wake signal' INT TERM HUP
	# "| tee log" and Ctrl-C: tee is gone first, and the bundle is still written
	trap '' PIPE
	HZ=$(getconf CLK_TCK 2>/dev/null) || HZ=100
	PAGE=$(getconf PAGESIZE 2>/dev/null) || PAGE=4096
	GLOG=$ROOT/var/log/qzop/guardian.log
	GOFF=$(stat -L -c %s -- "$GLOG" 2>/dev/null) || GOFF=0
	echo >"$RT/glog.mark"
	printf '%s\n' "$AWK_SAMPLE" >"$RT/sample.awk"
	: >"$RT/state.0"
	: >"$WORK/samples.jsonl"
	T_START=$EPOCHSECONDS
	snapshot "$WORK/start.json"
	printf 'Capturing %s: %d samples, one every %d s, PID %d. Read-only; Ctrl-C or kill -TERM ends it early.\n' "$HOST" "$((DURATION / INTERVAL))" "$INTERVAL" "$$"
	record
	finalize
	[[ "$STOP" != errors ]]
}

# sourced by the tests: only the functions
if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then main "$@"; fi

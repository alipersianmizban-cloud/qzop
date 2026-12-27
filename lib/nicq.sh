#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2034  # NQ_* and W_NQ are read by lib/ and modules/
#
# qzop :: lib/nicq.sh  -  what each RX queue of a vmxnet3 NIC loses (v2.2)
# ---------------------------------------------------------------------------
# Read-only. One flow (a tunnel's outer packets) always lands on one RX queue,
# so the sum over the queues says little: one queue may lose packets while the
# others are idle. For every queue: packets, packets that arrived while no
# descriptor was free ("pkts rx OOB"), and how busy the CPU of its interrupt is.
#
#   nq_window 0 [DEV] ... nq_window 1    two readings -> W_NQ, NQ_VERDICT, ...
#   nq_record                            one sample per half hour (guardian tick)
#   nq_compare                           loss before and after a ring change
#
# Verdict, where packets were lost now or in the last hours:
#   ring     the queue's CPU has time left: bursts. A larger ring holds them
#   rps      that CPU is full: a larger ring only loses them a moment later;
#            RPS takes work off it
#   steal    the hypervisor does not run that CPU often enough
#   memory   no memory for receive buffers
# Used by --audit, --status, the JSON documents and modules/25-nicring.sh.
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_NICQ_LOADED:-}" ]] && return 0
_QZOP_NICQ_LOADED=1

: "${QZOP_RING_DRIVERS:=vmxnet3}" # tests only: the drivers this was written for
: "${QZOP_TEST_NICQ:=}"           # tests only: look at this interface, whatever drives it
: "${QZOP_NQ_SAMPLES:=/var/lib/qzop/qzop-nicq.tsv}"
NQ_RECENT=36000 # "the last hours": 10 h
NQ_EVERY=1800   # seconds between two samples
NQ_KEEP=240     # samples kept: 5 days
NQ_RATE=0.2     # lost packets per second that count as a loss ...
NQ_MIN=5        # ... and at least so many in a short window: one is a blip
NQ_ENOUGH=21600 # seconds sampled before a ring change that are enough to compare with: 6 h

# One line per RX queue:
#   QUEUE PPS LOST ALLOC_FAILED CPU SOFTIRQ% IDLE% STEAL% PACKETS LOST_TOTAL RECENT_PACKETS RECENT_LOST
# ("-" = not known). LOST: in the window; *_TOTAL: since the driver counts;
# RECENT_*: over NQ_SECS seconds, at most the last 10 h.
declare -ga W_NQ=()
NQ_DEV="" NQ_VERDICT="" NQ_HOT="" NQ_SECS=0 NQ_LOST=0 NQ_AF=0 NQ_FULL=0
NQ_ETH=("" "") NQ_STAT=("" "") NQ_T0=0 NQ_WIN=0

# ===========================================================================
# Pure functions (tests/unit_nicq.sh)
# ===========================================================================
# nq_calc DEV WINDOW_S "BOOT EPOCH" [PROC] < "@eth 0|1", "@stat 0|1", "@irq",
# "@old" sections -> the lines above, then "sum VERDICT HOT SECS LOST AF FULL"
nq_calc() {
	awk -v dev="$1" -v win="$2" -v now="$3" -v proc="${4:-/proc}" -v recent="$NQ_RECENT" -v rate="$NQ_RATE" -v min="$NQ_MIN" '
	function num(v) { return (v == "") ? "-" : sprintf("%.0f", v) }
	function diff(a, b) { return (a == "" || b == "" || b < a) ? 0 : b - a }
	function step(e, l,   i, n, a, f, dt, ok, x) {
		n = split(l, a, ",")
		dt = e - pe; ok = (pe > 0 && dt > 0); x = 0
		for (i = 1; i <= n; i++) {
			split(a[i], f, ":")
			# a counter that went back: the driver or the machine restarted
			if (ok && ((f[1]) in pp) && f[2] >= pp[f[1]] && f[3] >= po[f[1]]) {
				RP[f[1]] += f[2] - pp[f[1]]; RO[f[1]] += f[3] - po[f[1]]; x = 1
				if (dt >= 60 && (f[3] - po[f[1]]) / dt > peak) peak = (f[3] - po[f[1]]) / dt
			}
			pp[f[1]] = f[2]; po[f[1]] = f[3]
		}
		if (x) secs += dt
		pe = e
	}
	BEGIN { split(now, N, " "); maxq = -1; if (win <= 0) win = 1 }
	/^@/ { sec = $1; s = $2 + 0; rx = 0; next }
	sec == "@eth" {
		l = $0; sub(/^[ \t]+/, "", l); p = index(l, ":")
		if (!p) next
		k = substr(l, 1, p - 1); v = substr(l, p + 1) + 0
		if (k == "Rx Queue#") { q = v; rx = 1; Q[s, q] = 1; if (q > maxq) maxq = q }
		else if (k == "Tx Queue#") rx = 0
		else if (k == "ring full") F[s] += v
		else if (!rx) next
		else if (k ~ /^(LRO|ucast|mcast|bcast) pkts rx$/) P[s, q] += v
		else if (k == "pkts rx OOB") O[s, q] = v
		else if (k == "rx buf alloc fail") A[s, q] = v
		next
	}
	sec == "@stat" && /^cpu[0-9]/ {
		c = substr($1, 4) + 0; t = 0
		for (i = 2; i <= 9; i++) t += $i
		T[s, c] = t; I[s, c] = $5 + $6; S[s, c] = $8; E[s, c] = $9
		next
	}
	sec == "@irq" && index($NF, dev "-rx") == 1 {
		q = $NF; sub(/^.*-/, "", q); i = $1; sub(/:/, "", i)
		f = proc "/irq/" i "/effective_affinity_list"
		if ((getline x < f) > 0 && x ~ /^[0-9]+$/) CPU[q] = x
		close(f)
		next
	}
	# samples of this boot, taken with the ring size of the newest one
	sec == "@old" && $1 == N[1] && $4 == dev && $2 + 0 <= N[2] + 0 && $2 >= N[2] - recent {
		if ($5 != ring) { m = 0; ring = $5 }
		OE[m] = $2 + 0; OL[m++] = $6
	}
	END {
		for (i = 0; i < m; i++) step(OE[i], OL[i])
		l = ""
		for (q = 0; q <= maxq; q++) if ((1, q) in Q) l = l (l == "" ? "" : ",") q ":" num(P[1, q]) ":" num(O[1, q])
		step(N[2] + 0, l)
		hot = "-"
		for (q = 0; q <= maxq; q++) {
			if (!((1, q) in Q)) continue
			n = diff(O[0, q], O[1, q]); a = diff(A[0, q], A[1, q])
			lost += n; af += a
			c = (q in CPU) ? CPU[q] : "-"; t = (c == "-") ? 0 : T[1, c] - T[0, c]
			si = id = st = "-"
			if (t > 0) {
				si = sprintf("%.0f", (S[1, c] - S[0, c]) * 100 / t)
				id = sprintf("%.0f", (I[1, c] - I[0, c]) * 100 / t)
				st = sprintf("%.0f", (E[1, c] - E[0, c]) * 100 / t)
			}
			w = n + ((q in RO) ? RO[q] : 0)
			if (w > best) { best = w; hot = q; hsi = si; hid = id; hst = st }
			printf "%d %.0f %.0f %.0f %s %s %s %s %s %s %s %s\n", q, diff(P[0, q], P[1, q]) / win, n, a, c, si, id, st, \
				num(P[1, q]), num(O[1, q]), (secs ? num(RP[q] + 0) : "-"), (secs ? num(RO[q] + 0) : "-")
		}
		v = "none"
		if (maxq < 0) v = "-"
		else if ((lost >= min && lost / win >= rate) || peak >= rate) {
			if (af > 0) v = "memory"
			else if (hid == "-" || hid == "") v = "unknown"
			else if (hsi >= 80 || hid < 10) v = "rps"
			else if (hst >= 20) v = "steal"
			else v = "ring"
		}
		printf "sum %s %s %d %.0f %.0f %.0f\n", v, hot, secs, lost, af, diff(F[0], F[1])
	}'
}

# nq_text VERDICT -> what it means, in one sentence
nq_text() {
	case "$1" in
	ring) echo "bursts: its CPU has time left, a larger RX ring holds them" ;;
	rps) echo "its CPU is full: a larger ring only delays the loss, RPS takes work off it" ;;
	steal) echo "the hypervisor does not run its CPU often enough: a matter for the provider" ;;
	memory) echo "no memory for receive buffers" ;;
	unknown) echo "the CPU of its interrupt is not known" ;;
	*) echo "no queue is running out of buffers" ;;
	esac
}

nq_ppm() { # LOST PACKETS -> lost per million (a lost packet is not in PACKETS)
	awk -v l="$1" -v p="$2" 'BEGIN { if (l !~ /^[0-9]+$/ || p !~ /^[0-9]+$/ || l + p == 0) print "-"; else printf "%.0f\n", l * 1000000 / (l + p) }'
}

# nq_line "ROW": one queue for people
nq_line() {
	local q pps lost af cpu si id st _p _o rp ro
	read -r q pps lost af cpu si id st _p _o rp ro <<<"$1"
	printf 'q%-2s %8s pkt/s  lost %s (%s per million)' "$q" "$pps" "$lost" "$(nq_ppm "$lost" "$(awk -v a="$pps" -v b="$NQ_WIN" 'BEGIN { printf "%.0f", a * b }')")"
	[[ "$ro" == - ]] || printf ', %s in %s (%s per million)' "$ro" "$(nq_hours "$NQ_SECS")" "$(nq_ppm "$ro" "$rp")"
	[[ "$si" == - ]] || printf '  cpu%s: softirq %s%% idle %s%% steal %s%%' "$cpu" "$si" "$id" "$st"
	((af == 0)) || printf '  %s buffer allocation(s) failed' "$af"
	printf '\n'
}
nq_hours() { if (($1 < 5400)); then echo "$((($1 + 30) / 60)) min"; else echo "$((($1 + 1800) / 3600)) h"; fi; }

# nq_compare DEV CHANGED_EPOCH NOW < samples; rc 1 = nothing to compare yet
#   "sum BASE HOURS_BEFORE HOURS_AFTER HOURS_SAMPLED VERDICT QUEUE PPM LOST QUEUE PPM LOST"
#     the queue that lost most packets, before and after ("-" = none lost any)
#   "q QUEUE PPM LOST PPM LOST CHANGE_%" for every queue that lost packets before
#     or after, the one that loses most now first
# After: since the change, at most the last 24 h.
# Before: only what the ring in use right before the change lost, and of that
#   same   the same hours of the day before, where they were sampled
#   any    everything between two samples, if that is enough to go by
#   all    otherwise the totals, from when the counters began to the change
# A ring change starts the counters again, so do an attempt that was undone and
# its undoing. What was sampled between two such resets can be minutes without
# a loss, while the totals from before them cover days.
# Each window has its own worst queue: a tunnel that connects again can land on
# another one, and the queue that lost most before says nothing about that.
# VERDICT: early (less than 20 h since) | short (too little from before) |
#   clean (no loss before) | halved | not
nq_compare() {
	awk -v dev="$1" -v c="$2" -v now="$3" -v enough="$NQ_ENOUGH" '
	# did the counters begin again between sample i - 1 and i?
	function began(i,   q) {
		if (i < 2 || B[i] != B[i - 1] || R[i] != R[i - 1]) return 1
		for (q in Q) if (((i, q) in P) && ((i - 1, q) in P) && (P[i, q] < P[i - 1, q] || O[i, q] < O[i - 1, q])) return 1
		return 0
	}
	# what sample i has more than sample j (0 = all of it), over s seconds
	function add(w, i, j, s,   q) {
		H[w] += s
		for (q in Q) {
			if (!((i, q) in P) || (j && !((j, q) in P))) continue
			WP[w, q] += P[i, q] - (j ? P[j, q] : 0)
			WO[w, q] += O[i, q] - (j ? O[j, q] : 0)
		}
	}
	function ppm(w, q) { return (WO[w, q] > 0) ? WO[w, q] * 1000000 / (WP[w, q] + WO[w, q]) : 0 }
	function short(x) { return (x > 0 && x < 1) ? "<1" : sprintf("%.0f", x) }
	function first(x, y) { # is queue x listed before queue y?
		if (WO["after", x] + 0 != WO["after", y] + 0) return WO["after", x] + 0 > WO["after", y] + 0
		if (WO[w, x] + 0 != WO[w, y] + 0) return WO[w, x] + 0 > WO[w, y] + 0
		return x + 0 < y + 0
	}
	function worst(w,   q, h) {
		h = "-"
		for (q in Q) if (WO[w, q] > 0 && (h == "-" || WO[w, q] > WO[w, h] || (WO[w, q] == WO[w, h] && q + 0 < h + 0))) h = q
		return h
	}
	$4 == dev && $2 + 0 <= now + 0 {
		n++; B[n] = $1; E[n] = $2 + 0; U[n] = $3 + 0; R[n] = $5
		k = split($6, a, ",")
		for (i = 1; i <= k; i++) { split(a[i], f, ":"); Q[f[1]] = 1; P[n, f[1]] = f[2] + 0; O[n, f[1]] = f[3] + 0 }
	}
	END {
		for (i = 1; i <= n; i++) N[i] = began(i)
		# m = the first sample after the change. The one from right before it can
		# be as close; the counters began again after that one
		for (m = 1; m <= n && E[m] < c - 5; m++);
		while (m < n && E[m] <= c + 5 && N[m + 1] && E[m + 1] <= c + 120) m++
		if (m < 2 || m > n) exit 1

		from = (now - c > 86400) ? now - 86400 : c
		for (i = m + 1; i <= n; i++) if (!N[i] && E[i - 1] >= from - 900) add("after", i, i - 1, E[i] - E[i - 1])

		k = (now - c) / 86400 - 0.5; k = (k <= 1) ? 1 : (k > int(k)) ? int(k) + 1 : int(k)
		for (i = 1; i < m; i++) {
			if (R[i] != R[m - 1]) continue
			if (N[i]) { # at most so long ago: since the boot, or since the sample before
				age = U[i]
				if (i > 1 && B[i] == B[i - 1] && E[i] - E[i - 1] < age) age = E[i] - E[i - 1]
			} else {
				d = E[i] - E[i - 1]; age += d
				add("any", i, i - 1, d)
				if (d <= 7200 && E[i - 1] >= from - k * 86400 - 900 && E[i] <= now - k * 86400 + 900) add("same", i, i - 1, d)
			}
			if (i == m - 1 || N[i + 1]) add("all", i, 0, age)
		}
		if (H["same"] > 0 && H["same"] >= H["after"] * 0.5) w = "same"
		else if (H["any"] >= enough && H["any"] >= H["after"] * 0.5) w = "any"
		else w = "all"
		if (!H["after"] || !H[w]) exit 1

		x = worst(w); y = worst("after")
		if (H["after"] < 72000) v = "early"
		else if (H[w] < enough) v = "short"
		else if (x == "-") v = "clean"
		else v = (ppm("after", y) * 2 <= ppm(w, x)) ? "halved" : "not"
		printf "sum %s %.1f %.1f %.1f %s %s %s %.0f %s %s %.0f\n", w, H[w] / 3600, H["after"] / 3600, H["any"] / 3600, v, \
			x, short(ppm(w, x)), WO[w, x], y, short(ppm("after", y)), WO["after", y]
		for (;;) {
			b = ""
			for (q in Q) if (!(q in done) && WO[w, q] + WO["after", q] > 0 && (b == "" || first(q, b))) b = q
			if (b == "") break
			done[b] = 1
			printf "q %s %s %.0f %s %.0f %s\n", b, short(ppm(w, b)), WO[w, b], short(ppm("after", b)), WO["after", b], \
				(WO[w, b] > 0) ? sprintf("%+.0f", (ppm("after", b) / ppm(w, b) - 1) * 100) : "-"
		}
	}'
}

# ===========================================================================
# Reading
# ===========================================================================
# nq_device [DEV] -> REPLY: the interface to look at; rc 1 = not a vmxnet3
nq_device() {
	local d=${1:-${QZOP_TEST_NICQ:-${DEFAULT_NIC:-}}} drv r _
	if [[ -z "$d" ]]; then
		while read -r d r _; do [[ "$r" == 00000000 ]] && break; d=""; done 2>/dev/null </proc/net/route || d=""
	fi
	REPLY=$d
	[[ -n "$d" ]] && have ethtool || return 1
	[[ "$d" != "$QZOP_TEST_NICQ" ]] || return 0
	[[ -e "/sys/class/net/$d/device/driver" ]] || return 1
	drv=$(readlink "/sys/class/net/$d/device/driver" 2>/dev/null) || return 1
	[[ " $QZOP_RING_DRIVERS " == *" ${drv##*/} "* ]]
}

# nq_open [DEV], nq_read 0, nq_read 1, nq_result SECONDS: in this order. The
# measurement window (lib/metrics.sh) reads its other counters right beside
# nq_read, so that one length is true for all of them.
nq_open() {
	W_NQ=() NQ_DEV="" NQ_VERDICT="" NQ_HOT="" NQ_SECS=0 NQ_LOST=0 NQ_AF=0 NQ_FULL=0
	NQ_ETH=("" "") NQ_STAT=("" "")
	nq_device "${1:-}" || return 0
	NQ_DEV=$REPLY
}
nq_read() { # 0|1; the caller sets NQ_STAT, too
	[[ -n "$NQ_DEV" ]] || return 0
	NQ_ETH[$1]=$(run_to 5 ethtool -S "$NQ_DEV" 2>/dev/null || true)
}
nq_result() { # SECONDS
	[[ -n "$NQ_DEV" ]] || return 0
	NQ_WIN=$1
	local boot l
	local -a irq=() old=()
	r_line /proc/sys/kernel/random/boot_id -
	boot=$REPLY
	{ mapfile irq </proc/interrupts; } 2>/dev/null || true
	{ mapfile old <"$QZOP_NQ_SAMPLES"; } 2>/dev/null || true
	while IFS= read -r l; do
		if [[ "$l" == sum\ * ]]; then
			read -r _ NQ_VERDICT NQ_HOT NQ_SECS NQ_LOST NQ_AF NQ_FULL <<<"$l"
		else
			W_NQ+=("$l")
		fi
	done < <({
		for l in 0 1; do printf '@eth %s\n%s\n@stat %s\n%s\n' "$l" "${NQ_ETH[l]}" "$l" "${NQ_STAT[l]}"; done
		printf '@irq\n'
		printf '%s' "${irq[@]}"
		printf '@old\n'
		printf '%s' "${old[@]}"
	} | nq_calc "$NQ_DEV" "$NQ_WIN" "$boot $EPOCHSECONDS")
	return 0
}
# The same on its own, with a clock of its own
nq_window() { # 0 [DEV] | 1
	(($1)) || nq_open "${2:-}"
	[[ -n "$NQ_DEV" ]] || return 0
	nq_read "$1"
	local t=${EPOCHREALTIME/[.,]/}
	NQ_STAT[$1]=$(</proc/stat)
	if (($1 == 0)); then
		NQ_T0=$t
		return 0
	fi
	t=$((t - NQ_T0))
	((t > 0)) || t=1
	printf -v t '%d.%06d' $((t / 1000000)) $((t % 1000000))
	nq_result "$t"
}

# nq_sample DEV RX_RING -> BOOT EPOCH UPTIME IFACE RX_RING QUEUE:PACKETS:LOST,...
# as it is now; nothing when the driver has no such counters. Writes nothing.
nq_sample() {
	local l="" row up boot
	while read -r -a row; do
		[[ "${row[0]:-sum}" != sum ]] || continue
		l+="${l:+,}${row[0]}:${row[8]}:${row[9]}"
	done < <({
		printf '@eth 1\n'
		run_to 5 ethtool -S "$1" 2>/dev/null
	} | nq_calc "$1" 1 "- 0")
	[[ -n "$l" ]] || return 0
	read -r up _ </proc/uptime
	boot=$(read_first_line /proc/sys/kernel/random/boot_id 2>/dev/null || echo -)
	printf '%s %s %s %s %s %s\n' "$boot" "$EPOCHSECONDS" "${up%%.*}" "$1" "${2:--}" "$l"
}

# nq_record [now]: keeps such a line.
# Every half hour is enough to compare days; "now": in any case (right before
# and after a ring change)
nq_record() {
	local dev l last ring e d r
	local -a old=()
	nq_device "${2:-}" || return 0
	dev=$REPLY
	{ mapfile old <"$QZOP_NQ_SAMPLES"; } 2>/dev/null || true
	last=""
	((${#old[@]} == 0)) || last=${old[-1]}
	ring=$(bk_ring_now "$dev")
	ring=${ring%% *}
	read -r _ e _ d r _ <<<"$last" || true
	if [[ "${1:-}" != now ]] && is_uint "${e:-}" && ((EPOCHSECONDS - e < NQ_EVERY - 60 && EPOCHSECONDS >= e)) && [[ "$d $r" == "$dev $ring" ]]; then return 0; fi
	l=$(nq_sample "$dev" "$ring")
	[[ -n "$l" ]] || return 0
	mkdir -p -- "${QZOP_NQ_SAMPLES%/*}" 2>/dev/null || return 0
	{
		((${#old[@]} < NQ_KEEP)) || old=("${old[@]: -$((NQ_KEEP - 1))}")
		printf '%s' "${old[@]}"
		printf '%s\n' "$l"
	} | qz_write_file "$QZOP_NQ_SAMPLES" 0644 || true
	return 0
}

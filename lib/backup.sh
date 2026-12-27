#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2034  # globals defined here are consumed by other modules
#
# qzop :: lib/backup.sh
# ---------------------------------------------------------------------------
# Atomic snapshot & rollback engine.
#
# Snapshot layout  (/var/backups/qzop/<YYYYmmdd-HHMMSS>/, mode 0700):
#   meta.env        key=value metadata; COMPLETE=1 is written last
#   manifest.tsv    one entry per captured path (machine format, no deps)
#   manifest.json   same content as JSON (for humans / tooling)
#   roots.tsv       the capture roots (re-used for pre-rollback snapshots)
#   SHA256SUMS      checksums of every stored file (integrity check)
#   files/<abs>     copies of files/symlinks (owner, mode, mtime preserved)
#   sysctl/runtime.conf   live sysctl values (net.*, vm.*, fs.* whitelist)
#   state/services.txt    active/enabled state of related units; rollback
#                         returns qzop-managed units (dnsmasq) to it
#   state/units.txt       extra units whose run state a module changes (e.g.
#                         an idle tunnel Phase 4 disables); same treatment
#   state/netdev.tsv      runtime NIC state: txqueuelen, root qdisc, RPS masks
#   state/netparam.tsv    (v1.2.0) fq parameters per queue, RPS flow counts,
#                         ring sizes; a separate file, so that an older qzop
#                         still reads netdev.tsv and ignores this one
#   state/metrics.tsv     live metrics measured before the change (baseline
#                         for `qzop --audit --compare <id>`; not restored)
#
# Atomicity: the snapshot is assembled in a hidden ".staging-*" directory on
# the same filesystem and published with a single rename(2). A crash leaves
# only a staging dir that is ignored and cleaned up on the next run.
#
# manifest.tsv columns (TAB separated):
#   kind  path  stored  sha256  mode  owner  size  svc  extra
#   kind := file | symlink | dir | absent | present | sqlite | sysctl
#           (present: a "noclone" root such as a swapfile - existence only)
#   svc  := systemd unit to try-restart when this path is restored ("-")
#   extra:= symlink target, sqlite integrity result, ... ("-")
#
# MODULE CONTRACT (Phases 2-5):
#   * call `backup_create "<phase>:<reason>" [extra roots...]` before any change
#   * only edit files that are inside a capture root
#   * any NEW file a module creates must contain "qzop" in its basename;
#     rollback removes such files, and never removes files it didn't create
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_BACKUP_LOADED:-}" ]] && return 0
_QZOP_BACKUP_LOADED=1

: "${QZOP_BACKUP_KEEP:=15}"
: "${QZOP_GUARD_KEEP:=10}" # automatic ones: guardian, emergency, pre-rollback
# who takes the snapshot: "" (an admin's command) or "guardian"
QZOP_BK_ORIGIN=""
QZOP_LAST_SNAPSHOT=""
QZOP_BK_PROTECT=""   # snapshot id that pruning must never delete (rollback source)

# Capture roots common to every snapshot. Missing paths are recorded as
# "absent" so that a later qzop-created file at that path can be rolled back.
QZOP_BACKUP_DEFAULT_PATHS=(
	/etc/sysctl.conf
	/etc/sysctl.d
	/etc/resolv.conf
	/etc/systemd/resolved.conf
	/etc/systemd/resolved.conf.d
	/etc/dnsmasq.conf
	/etc/dnsmasq.d
	/etc/default/dnsmasq
	/etc/systemd/journald.conf
	/etc/systemd/journald.conf.d
	/etc/security/limits.conf
	/etc/security/limits.d
	/etc/systemd/system.conf
	/etc/systemd/system.conf.d
	/etc/modules-load.d
	/etc/logrotate.d
	/etc/fstab
	/etc/udev/rules.d
	/etc/modprobe.d
	/etc/qzop/qzop-nicring-boot.sh
	/etc/systemd/system/qzop-nicring-boot.service
	/etc/systemd/system/qzop-shield.service
)

# sysctl runtime capture: prefixes kept / keys never restored.
_QZ_SYSCTL_KEEP_RE='^(net\.core\.|net\.ipv4\.|net\.ipv6\.|net\.netfilter\.|vm\.|fs\.file-max|fs\.nr_open|fs\.inotify\.)'
_QZ_SYSCTL_SKIP_RE='(drop_caches|compact_memory|stat_refresh|\.route\.flush|stable_secret|_key$|nf_conntrack_count|\.conf\.[^.]+\.mtu$|base_reachable_time$|^vm\.nr_hugepages)'

_bk_staging=""

_bk_cleanup_staging() {
	if [[ -n "$_bk_staging" && -d "$_bk_staging" && "$_bk_staging" == "$QZOP_BACKUP_ROOT"/.staging-* ]]; then
		rm -rf -- "$_bk_staging"
	fi
	_bk_staging=""
	return 0
}

_bk_valid_id() { [[ "$1" =~ ^[0-9]{8}-[0-9]{6}(-[0-9]+)?$ ]]; }

_bk_init_root() {
	if [[ ! -d "$QZOP_BACKUP_ROOT" ]]; then
		mkdir -p -- "$QZOP_BACKUP_ROOT" || die "cannot create $QZOP_BACKUP_ROOT"
	fi
	# Snapshots contain x-ui.db (panel credentials) and backhaul tokens.
	chmod 0700 -- "$QZOP_BACKUP_ROOT"
	# Leftovers from interrupted runs (only when nobody else holds the lock).
	local d
	for d in "$QZOP_BACKUP_ROOT"/.staging-*; do
		[[ -d "$d" ]] || continue
		log_warn "removing interrupted staging directory $d"
		rm -rf -- "$d"
	done
	return 0
}

_bk_stat() { stat -c '%a %u:%g %s' -- "$1" 2>/dev/null || echo "- - 0"; }
_bk_sha() { sha256sum -- "$1" 2>/dev/null | awk '{print $1}'; }

# _bk_entry kind path stored sha mode owner size svc extra
_bk_entry() {
	local IFS=$'\t'
	printf '%s\n' "$*" >>"$_bk_staging/manifest.tsv"
}

_bk_path_ok() {
	if [[ "$1" == *$'\t'* || "$1" == *$'\n'* ]]; then
		log_warn "skipping path with TAB/newline: $(printf '%q' "$1")"
		return 1
	fi
	return 0
}

# ---------------------------------------------------------------------------
# Root discovery: default set + x-ui + every backhaul unit/config/drop-in.
# Output lines: "<kind>\t<path>\t<svc>" with kind = auto | sqlite | unit
# ("unit\t<name>.service\t-": a unit whose active/enabled state the module
# may change; rollback returns it to the snapshot's state.
#  "noclone\t<path>\t-": record existence only, never copy the content, e.g.
# a 1 GiB swapfile: absent at the snapshot -> rollback removes it)
# ---------------------------------------------------------------------------
bk_collect_roots() {
	local p
	for p in "${QZOP_BACKUP_DEFAULT_PATHS[@]}"; do
		printf 'auto\t%s\t-\n' "$p"
	done
	printf 'auto\t%s\t%s\n' "$FL_RULES" "$FL_UNIT"
	# 3x-ui. bin/config.json is left out on purpose: x-ui regenerates it from
	# x-ui.db at every start, so restoring a copy would only restart x-ui (and
	# drop every user) for a file it overwrites anyway.
	printf 'sqlite\t%s\tx-ui.service\n' "/etc/x-ui/x-ui.db"
	local frag=""
	if has_systemd; then
		frag=$(run_to 5 systemctl show x-ui.service -p FragmentPath --value 2>/dev/null || true)
	fi
	[[ -n "$frag" ]] || frag=/etc/systemd/system/x-ui.service
	printf 'auto\t%s\tx-ui.service\n' "$frag"
	printf 'auto\t%s\tx-ui.service\n' "/etc/systemd/system/x-ui.service.d"

	# Backhaul: reuse the profiler's discovery (read-only).
	mx_proc_scan
	mapfile -t BH_PIDS < <(mx_find_pids '^[Bb]ackhaul')
	BH_IDS=()
	BH=()
	discover_backhaul
	local id unit
	for id in "${BH_IDS[@]}"; do
		unit=${BH[$id/unit]:-}
		if [[ "$unit" == *.service ]]; then
			[[ -n "${BH[$id/fragment]:-}" ]] && printf 'auto\t%s\t%s\n' "${BH[$id/fragment]}" "$unit"
			printf 'auto\t%s\t%s\n' "/etc/systemd/system/$unit.d" "$unit"
		else
			unit="-"
		fi
		[[ -n "${BH[$id/config]:-}" ]] && printf 'auto\t%s\t%s\n' "${BH[$id/config]}" "$unit"
	done
	return 0
}

# ---------------------------------------------------------------------------
# Capture
# ---------------------------------------------------------------------------
_bk_capture_file() {
	local src=$1 svc=$2 rel dest mode owner size sha sha_src target
	rel="files$src"
	dest="$_bk_staging/$rel"
	mkdir -p -- "${dest%/*}"
	read -r mode owner size <<<"$(_bk_stat "$src")"
	if [[ -L "$src" ]]; then
		target=$(readlink -- "$src")
		cp -a -- "$src" "$dest"
		_bk_entry symlink "$src" "$rel" - "$mode" "$owner" 0 "$svc" "$target"
		return 0
	fi
	local try
	for try in 1 2; do
		cp -a -- "$src" "$dest" || die "copy failed: $src"
		sha=$(_bk_sha "$dest")
		sha_src=$(_bk_sha "$src")
		[[ "$sha" == "$sha_src" ]] && break
		log_warn "$src changed while copying (attempt $try), retrying"
	done
	_bk_entry file "$src" "$rel" "$sha" "$mode" "$owner" "$size" "$svc" -
}

_bk_capture_dir() {
	local root=$1 svc=$2 p mode owner size
	while IFS= read -r -d '' p; do
		_bk_path_ok "$p" || continue
		if [[ -d "$p" && ! -L "$p" ]]; then
			read -r mode owner size <<<"$(_bk_stat "$p")"
			_bk_entry dir "$p" - - "$mode" "$owner" 0 "$svc" -
		elif [[ -f "$p" || -L "$p" ]]; then
			_bk_capture_file "$p" "$svc"
		fi
	done < <(find "$root" -xdev \( -type d -o -type f -o -type l \) -print0 2>/dev/null | sort -z)
	return 0
}

# Consistent copy of a live SQLite DB (x-ui keeps it open).
_bk_capture_sqlite() {
	local src=$1 svc=$2 rel dest mode owner size sha check="unchecked" method=""
	rel="files$src"
	dest="$_bk_staging/$rel"
	mkdir -p -- "${dest%/*}"
	read -r mode owner size <<<"$(_bk_stat "$src")"
	if have python3 && python3 -I - "$src" "$dest" 2>/dev/null <<'PY'; then
import sqlite3, sys, urllib.parse
src = sqlite3.connect("file:" + urllib.parse.quote(sys.argv[1]) + "?mode=ro", uri=True, timeout=15)
dst = sqlite3.connect(sys.argv[2])
src.backup(dst)
dst.close()
src.close()
PY
		method="python-backup-api"
	elif have sqlite3 && run_to 30 sqlite3 "$src" ".backup '${dest//\'/\'\'}'" 2>/dev/null; then
		method="sqlite3-backup"
	else
		# Last resort: raw copy including WAL/SHM so the copy is recoverable.
		cp -a -- "$src" "$dest"
		[[ -f "$src-wal" ]] && cp -a -- "$src-wal" "$dest-wal"
		[[ -f "$src-shm" ]] && cp -a -- "$src-shm" "$dest-shm"
		method="raw-copy"
		log_warn "no python3/sqlite3: x-ui.db copied raw (consistent only if x-ui was idle)"
	fi
	chmod "$mode" -- "$dest" 2>/dev/null || true
	chown "$owner" -- "$dest" 2>/dev/null || true
	if [[ "$method" != raw-copy ]] && have python3; then
		check=$(python3 -I - "$dest" 2>/dev/null <<'PY' || echo "error"
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
print(c.execute("PRAGMA quick_check").fetchone()[0])
PY
)
	fi
	[[ "$check" == "ok" || "$check" == "unchecked" ]] || log_warn "x-ui.db backup quick_check: $check"
	sha=$(_bk_sha "$dest")
	_bk_entry sqlite "$src" "$rel" "$sha" "$mode" "$owner" "$size" "$svc" "$method:${check// /_}"
}

# Print "key = value" for whitelisted, restorable sysctl keys.
_bk_sysctl_dump() {
	# regexes via ENVIRON: awk -v would eat the backslashes in "\."
	sysctl -a 2>/dev/null | QZ_KEEP=$_QZ_SYSCTL_KEEP_RE QZ_SKIP=$_QZ_SYSCTL_SKIP_RE awk '
		{ k = $1; if (k ~ ENVIRON["QZ_KEEP"] && k !~ ENVIRON["QZ_SKIP"]) print }' || true
}

_bk_capture_sysctl() {
	have sysctl || {
		log_warn "sysctl not found: runtime kernel state not captured"
		return 0
	}
	mkdir -p -- "$_bk_staging/sysctl"
	_bk_sysctl_dump >"$_bk_staging/sysctl/runtime.conf"
	local n
	n=$(wc -l <"$_bk_staging/sysctl/runtime.conf")
	_bk_entry sysctl "(runtime)" sysctl/runtime.conf "$(_bk_sha "$_bk_staging/sysctl/runtime.conf")" - - 0 - "keys=$n"
}

# Runtime per-interface state that lives only in the kernel (not in files):
# "iface<TAB>txqueuelen<TAB>root-qdisc (kind | mq:child)<TAB>rps masks (rx-0=..;rx-1=..)"
bk_netdev_state() {
	local d i txq qd rps q
	for d in /sys/class/net/*; do
		i=${d##*/}
		[[ "$i" == lo ]] && continue
		txq=$(read_first_line "$d/tx_queue_len" 2>/dev/null || echo -)
		qd="-"
		have tc && qd=$(bk_root_qdisc "$i")
		rps=""
		for q in "$d"/queues/rx-*; do
			[[ -r "$q/rps_cpus" ]] || continue
			rps+="${q##*/}=$(read_first_line "$q/rps_cpus" 2>/dev/null || echo 0);"
		done
		printf '%s\t%s\t%s\t%s\n' "$i" "$txq" "$qd" "${rps:--}"
	done
	return 0
}

# What netdev.tsv has no room for (v1.2.0), one fact per line:
#   fq<TAB>iface<TAB>queue(root|hex number)<TAB>"flow_limit=N limit=N ..."
#   rpsflow<TAB>iface<TAB>rx-N<TAB>rps_flow_cnt
#   ring<TAB>iface<TAB>rx|tx<TAB>entries            (real NICs only)
bk_netparam_state() {
	local d i q params n r
	for d in /sys/class/net/*; do
		i=${d##*/}
		[[ "$i" == lo ]] && continue
		if have tc; then
			while IFS=$'\t' read -r q _ params; do
				printf 'fq\t%s\t%s\t%s\n' "$i" "$q" "$params"
			done < <(ra_fq_nodes "$i")
		fi
		for q in "$d"/queues/rx-*; do
			n=$(read_first_line "$q/rps_flow_cnt" 2>/dev/null || true)
			is_uint "$n" && printf 'rpsflow\t%s\t%s\t%s\n' "$i" "${q##*/}" "$n"
		done
		if [[ -e "$d/device" || "$i" == "${QZOP_TEST_NICQ:-}" ]]; then
			r=$(bk_ring_now "$i")
			# rings nobody has confirmed yet (qzop --nic-ring) are not a
			# state to come back to
			n=$(sed -nE "s/^# qzop-ring: dev=$i .*before_tx=([0-9]+) before=([0-9]+).*/\2 \1/p" /run/qzop-nicring.state 2>/dev/null || true)
			[[ -n "$n" ]] && r=$n
			[[ -n "$r" ]] && printf 'ring\t%s\trx\t%s\nring\t%s\ttx\t%s\n' "$i" "${r%% *}" "$i" "${r##* }"
		fi
	done
	return 0
}

# bk_ring_now IFACE -> "RX TX" entries in use now (nothing when unknown)
bk_ring_now() {
	have ethtool || return 0
	run_to 5 ethtool -g "$1" 2>/dev/null | awk '
		/^Current hardware settings/ { c = 1 }
		c && $1 == "RX:" { rx = $2 }
		c && $1 == "TX:" { tx = $2 }
		END { if (rx ~ /^[0-9]+$/ && tx ~ /^[0-9]+$/) print rx, tx }' || true
}

_bk_capture_netstate() {
	mkdir -p -- "$_bk_staging/state"
	bk_netparam_state >"$_bk_staging/state/netparam.tsv"
	bk_netdev_state >"$_bk_staging/state/netdev.tsv"
	_bk_entry netdev "(runtime)" state/netdev.tsv "$(_bk_sha "$_bk_staging/state/netdev.tsv")" - - 0 - \
		"ifaces=$(wc -l <"$_bk_staging/state/netdev.tsv")"
}

_bk_capture_services() {
	mkdir -p -- "$_bk_staging/state"
	local u
	local -a units=(x-ui.service dnsmasq.service systemd-resolved.service systemd-journald.service)
	[[ -s "$_bk_staging/state/units.txt" ]] && mapfile -t -O "${#units[@]}" units <"$_bk_staging/state/units.txt"
	if ! has_systemd; then
		# no systemd: the process is the state; boot enablement is not ours
		{
			echo "# init=none"
			for u in "${units[@]}"; do
				printf '%s\t%s\t-\n' "$u" "$(qz_svc_active "$u" && echo active || echo inactive)"
			done
		} >"$_bk_staging/state/services.txt"
		return 0
	fi
	mapfile -t -O "${#units[@]}" units < <(awk -F'\t' '$8 ~ /\.service$/ {print $8}' "$_bk_staging/manifest.tsv" | sort -u)
	{
		for u in "${units[@]}"; do
			printf '%s\t%s\t%s\n' "$u" "$(run_to 5 systemctl is-active "$u" 2>/dev/null || true)" \
				"$(run_to 5 systemctl is-enabled "$u" 2>/dev/null || true)"
		done
	} | sort -u >"$_bk_staging/state/services.txt"
}

_bk_write_json() {
	local kind path stored sha mode owner size svc extra first=1
	{
		printf '{\n  "snapshot": %s,\n  "entries": [\n' "$(json_escape "$1")"
		while IFS=$'\t' read -r kind path stored sha mode owner size svc extra; do
			((first)) || printf ',\n'
			first=0
			printf '    {"kind":%s,"path":%s,"stored":%s,"sha256":%s,"mode":%s,"owner":%s,"size":%s,"service":%s,"extra":%s}' \
				"$(json_escape "$kind")" "$(json_escape "$path")" "$(json_escape "$stored")" "$(json_escape "$sha")" \
				"$(json_escape "$mode")" "$(json_escape "$owner")" "${size:-0}" "$(json_escape "$svc")" "$(json_escape "$extra")"
		done <"$_bk_staging/manifest.tsv"
		printf '\n  ]\n}\n'
	} >"$_bk_staging/manifest.json"
}

# KEY="value" with shell-active characters neutralised (file stays sourceable).
_bk_meta_line() {
	local v=$2
	v=${v//[$'\n\r\t"$`\\']/ }
	printf '%s="%s"\n' "$1" "$v"
}

_bk_new_id() {
	local base id n=0
	printf -v base '%(%Y%m%d-%H%M%S)T' -1
	id=$base
	while [[ -e "$QZOP_BACKUP_ROOT/$id" ]]; do
		n=$((n + 1))
		id="$base-$n"
	done
	printf '%s\n' "$id"
}

# Free-space guard: need (sum of root sizes)*1.2 + 16 MiB.
_bk_check_space() {
	local -a paths=("$@")
	local need avail existing=()
	local p
	for p in "${paths[@]}"; do [[ -e "$p" ]] && existing+=("$p"); done
	need=0
	if ((${#existing[@]})); then
		need=$(du -scb -- "${existing[@]}" 2>/dev/null | awk 'END {print $1}' || echo 0)
	fi
	need=$((need * 12 / 10 + 16 * 1024 * 1024))
	avail=$(df -P -B1 -- "$QZOP_BACKUP_ROOT" 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)
	if is_uint "$avail" && ((avail < need)); then
		die "not enough free space in $QZOP_BACKUP_ROOT: need $(human_bytes "$need"), have $(human_bytes "$avail")"
	fi
	return 0
}

# backup_create "reason" [ROOTS_FILE [SCOPE_FILE]]
#   ROOTS_FILE (optional): a roots.tsv to replay instead of discovery.
#   SCOPE_FILE (optional): what the module behind this snapshot may change;
#   stored as scope.tsv, and a rollback to the snapshot stays inside it.
# Sets QZOP_LAST_SNAPSHOT and prints the snapshot id on stdout.
backup_create() {
	local reason=${1:-manual} roots_file=${2:-} scope_file=${3:-} id final kind path svc mode owner size
	require_root backup
	_bk_init_root
	id=$(_bk_new_id)
	final="$QZOP_BACKUP_ROOT/$id"
	_bk_staging="$QZOP_BACKUP_ROOT/.staging-$id-$$"
	qz_on_exit _bk_cleanup_staging
	mkdir -m 0700 -- "$_bk_staging"
	: >"$_bk_staging/manifest.tsv"

	local roots
	if [[ -n "$roots_file" ]]; then
		roots=$(cat -- "$roots_file")
	else
		roots=$(bk_collect_roots)
	fi
	# De-duplicate roots (first occurrence wins) and drop service-less roots
	# that live inside another root directory: they are captured with it.
	roots=$(awk -F'\t' '!seen[$2]++ { k[++n] = $1; p[n] = $2; s[n] = $3 }
		END {
			for (i = 1; i <= n; i++) {
				cov = 0
				if (s[i] == "-" || s[i] == "")
					for (j = 1; j <= n; j++)
						if (j != i && index(p[i], p[j] "/") == 1) { cov = 1; break }
				if (!cov) printf "%s\t%s\t%s\n", k[i], p[i], s[i]
			}
		}' <<<"$roots")
	printf '%s\n' "$roots" >"$_bk_staging/roots.tsv"
	if [[ -n "$scope_file" ]]; then
		cat -- "$scope_file" >"$_bk_staging/scope.tsv" || die "cannot record the rollback scope"
	fi

	local -a rootpaths=() units=()
	while IFS=$'\t' read -r kind path svc; do
		[[ -n "$path" ]] || continue
		if [[ "$kind" == unit ]]; then
			units+=("$path")
		elif [[ "$kind" != noclone ]]; then
			rootpaths+=("$path")
		fi
	done <<<"$roots"
	mkdir -p -- "$_bk_staging/state"
	if ((${#units[@]})); then printf '%s\n' "${units[@]}" >"$_bk_staging/state/units.txt"; fi
	_bk_check_space "${rootpaths[@]}"

	log_info "creating snapshot $id ($reason)"
	while IFS=$'\t' read -r kind path svc; do
		[[ -n "$path" ]] || continue
		[[ "$kind" == unit ]] && continue # run state only (state/units.txt)
		_bk_path_ok "$path" || continue
		[[ "$path" == /* ]] || {
			log_warn "skipping non-absolute root: $path"
			continue
		}
		if [[ ! -e "$path" && ! -L "$path" ]]; then
			_bk_entry absent "$path" - - - - 0 "${svc:--}" -
		elif [[ "$kind" == noclone ]]; then
			read -r mode owner size <<<"$(_bk_stat "$path")"
			_bk_entry present "$path" - - "$mode" "$owner" "$size" "${svc:--}" -
		elif [[ "$kind" == sqlite && -f "$path" ]]; then
			_bk_capture_sqlite "$path" "${svc:--}"
		elif [[ -d "$path" && ! -L "$path" ]]; then
			_bk_capture_dir "$path" "${svc:--}"
		else
			_bk_capture_file "$path" "${svc:--}"
		fi
	done <<<"$roots"
	_bk_capture_sysctl
	_bk_capture_netstate
	_bk_capture_services
	# live metrics the change was decided on (qzop --audit --compare)
	if [[ "$reason" != pre-rollback:* ]] && declare -F qz_metrics_into >/dev/null; then
		qz_metrics_into "$_bk_staging/state"
	fi
	_bk_write_json "$id"

	# Integrity list over all stored payloads.
	(cd -- "$_bk_staging" && { find files sysctl state/netdev.tsv state/netparam.tsv -type f -print0 2>/dev/null || true; } | sort -z | xargs -0 -r sha256sum --) >"$_bk_staging/SHA256SUMS" ||
		die "failed to checksum snapshot payload"

	local entries
	entries=$(wc -l <"$_bk_staging/manifest.tsv")
	{
		_bk_meta_line SNAPSHOT_ID "$id"
		_bk_meta_line CREATED_AT "$(date -Is)"
		_bk_meta_line HOSTNAME "$(hostname 2>/dev/null || echo unknown)"
		_bk_meta_line KERNEL "$(uname -r)"
		_bk_meta_line QZOP_VERSION "$QZOP_VERSION"
		_bk_meta_line REASON "$reason"
		_bk_meta_line ORIGIN "${QZOP_BK_ORIGIN:-admin}"
		_bk_meta_line ENTRIES "$entries"
		printf 'COMPLETE=1\n'
	} >"$_bk_staging/meta.env"
	sync -f "$_bk_staging/meta.env" 2>/dev/null || sync

	# Atomic publish.
	mv -T -- "$_bk_staging" "$final" || die "failed to publish snapshot $final"
	_bk_staging=""
	QZOP_LAST_SNAPSHOT=$id
	printf '%s\t%s\tcreated\t%s\n' "$(date -Is)" "$id" "$reason" >>"$QZOP_BACKUP_ROOT/history.log"
	log_ok "snapshot $id published ($entries entries, $(du -sh -- "$final" 2>/dev/null | awk '{print $1}'))"
	_bk_prune
	printf '%s\n' "$id"
}

# Three pools, each pruned on its own, so that automatic snapshots can never
# push an admin's restore points out:
#   baseline   "baseline:*"                               QZOP_BASELINE_KEEP (3)
#   auto       taken by the guardian (ORIGIN=guardian, "phase5:guardian-*"),
#              and every "pre-rollback:*" safety copy     QZOP_GUARD_KEEP (10)
#   user       everything else                            QZOP_BACKUP_KEEP (15)
: "${QZOP_BASELINE_KEEP:=3}"
# bk_pool ID -> baseline | auto | user
bk_pool() {
	local reason
	reason=$(bk_meta "$1" REASON 2>/dev/null || true)
	case "$reason" in
	baseline:*) echo baseline ;;
	pre-rollback:* | phase5:guardian-*) echo auto ;;
	*) if [[ "$(bk_meta "$1" ORIGIN 2>/dev/null || true)" == guardian ]]; then echo auto; else echo user; fi ;;
	esac
}
_bk_prune() {
	local -a user=() bases=() auto=()
	local id
	for id in $(bk_list_ids); do
		case "$(bk_pool "$id")" in
		baseline) bases+=("$id") ;;
		auto) auto+=("$id") ;;
		*) user+=("$id") ;;
		esac
	done
	if is_uint "$QZOP_BASELINE_KEEP" && ((${#bases[@]} > QZOP_BASELINE_KEEP)); then
		_bk_prune_ids "$((${#bases[@]} - QZOP_BASELINE_KEEP))" "${bases[@]}"
	fi
	if is_uint "$QZOP_GUARD_KEEP" && ((${#auto[@]} > QZOP_GUARD_KEEP)); then
		_bk_prune_ids "$((${#auto[@]} - QZOP_GUARD_KEEP))" "${auto[@]}"
	fi
	if is_uint "$QZOP_BACKUP_KEEP" && ((${#user[@]} > QZOP_BACKUP_KEEP)); then
		_bk_prune_ids "$((${#user[@]} - QZOP_BACKUP_KEEP))" "${user[@]}"
	fi
	return 0
}

# rc 0 when the guardian froze a resource on this snapshot: its rollback did
# not complete and an admin was told to run it again
_bk_awaited() { grep -qF -- "qzop --rollback $1" "${QZOP_GD_STATE_DIR:-/var/lib/qzop/guardian}/state.tsv" 2>/dev/null; }

# _bk_prune_ids COUNT ID... : delete the first COUNT ids (given oldest first)
_bk_prune_ids() {
	local cnt=$1 id i=0
	shift
	for id in "$@"; do
		((i < cnt)) || break
		i=$((i + 1))
		[[ "$id" == "$QZOP_LAST_SNAPSHOT" || "$id" == "$QZOP_BK_PROTECT" ]] && continue
		_bk_valid_id "$id" || continue
		_bk_awaited "$id" && continue
		log_info "pruning old snapshot $id (keep: user $QZOP_BACKUP_KEEP, automatic $QZOP_GUARD_KEEP, baselines $QZOP_BASELINE_KEEP)"
		rm -rf -- "${QZOP_BACKUP_ROOT:?}/$id"
		printf '%s\t%s\tpruned\t-\n' "$(date -Is)" "$id" >>"$QZOP_BACKUP_ROOT/history.log"
	done
	return 0
}

# ---------------------------------------------------------------------------
# Listing / resolution
# ---------------------------------------------------------------------------
# Complete snapshot ids, oldest first.
bk_list_ids() {
	local d id
	[[ -d "$QZOP_BACKUP_ROOT" ]] || return 0
	for d in "$QZOP_BACKUP_ROOT"/*/; do
		d=${d%/}
		id=${d##*/}
		_bk_valid_id "$id" || continue
		grep -qx 'COMPLETE=1' "$d/meta.env" 2>/dev/null || continue
		printf '%s\n' "$id"
	done | sort
}

# Read one key from a snapshot's meta.env without sourcing it.
bk_meta() {
	local id=$1 key=$2 line val
	while IFS= read -r line; do
		[[ "$line" == "$key="* ]] || continue
		val=${line#*=}
		val=${val#\"}
		val=${val%\"}
		printf '%s\n' "$val"
		return 0
	done <"$QZOP_BACKUP_ROOT/$id/meta.env"
	return 1
}

backup_list() {
	local -a ids=()
	mapfile -t ids < <(bk_list_ids)
	if ((${#ids[@]} == 0)); then
		log_info "no snapshots in $QZOP_BACKUP_ROOT"
		return 0
	fi
	printf '%s%-20s %-26s %7s %8s  %s%s\n' "$C_BOLD" "SNAPSHOT" "CREATED" "ENTRIES" "SIZE" "REASON" "$C_RESET"
	local id
	for id in "${ids[@]}"; do
		printf '%-20s %-26s %7s %8s  %s\n' "$id" "$(bk_meta "$id" CREATED_AT || echo '?')" \
			"$(bk_meta "$id" ENTRIES || echo '?')" "$(du -sh -- "$QZOP_BACKUP_ROOT/$id" 2>/dev/null | awk '{print $1}')" \
			"$(bk_meta "$id" REASON || echo '?')$([[ "$(bk_pool "$id")" == auto ]] && echo ' [auto]')"
	done
	printf '\n%slatest = newest snapshot of your own runs (not the [auto] ones); undo = newest pre-rollback snapshot%s\n' "$C_DIM" "$C_RESET"
}

# bk_resolve latest|undo|baseline|<id>|<unique prefix>  -> id
bk_resolve() {
	local spec=${1:-latest} id reason
	local -a ids=() matches=()
	mapfile -t ids < <(bk_list_ids)
	((${#ids[@]})) || die "no complete snapshots found in $QZOP_BACKUP_ROOT"
	case "$spec" in
	latest | undo)
		local i
		for ((i = ${#ids[@]} - 1; i >= 0; i--)); do
			reason=$(bk_meta "${ids[i]}" REASON || true)
			# "latest" undoes the admin's last change. A guardian snapshot
			# holds the drift it repaired: going back there needs its id.
			if [[ "$spec" == latest && "$(bk_pool "${ids[i]}")" != auto ]] ||
				[[ "$spec" == undo && "$reason" == pre-rollback* ]]; then
				printf '%s\n' "${ids[i]}"
				return 0
			fi
		done
		die "no snapshot matches '$spec'"
		;;
	baseline)
		# the oldest surviving --apply baseline, or that of the first --converge:
		# the host before qzop changed it, with every module's files (an
		# --audit --baseline may lack some)
		for id in "${ids[@]}"; do
			if [[ "$(bk_meta "$id" REASON 2>/dev/null || true)" == baseline:@(apply|converge) ]]; then
				printf '%s\n' "$id"
				return 0
			fi
		done
		die "no baseline snapshot: qzop --apply records one, --converge on a host without snapshots (see qzop --list-backups for the others)"
		;;
	esac
	for id in "${ids[@]}"; do
		[[ "$id" == "$spec" ]] && {
			printf '%s\n' "$id"
			return 0
		}
		[[ "$id" == "$spec"* ]] && matches+=("$id")
	done
	((${#matches[@]} == 1)) && {
		printf '%s\n' "${matches[0]}"
		return 0
	}
	((${#matches[@]} > 1)) && die "snapshot prefix '$spec' is ambiguous: ${matches[*]}"
	die "snapshot '$spec' not found (see: qzop --list-backups)"
}

# ---------------------------------------------------------------------------
# Rollback
# ---------------------------------------------------------------------------
declare -ga RB_ACT=() RB_PATH=() RB_SRC=() RB_MODE=() RB_OWNER=() RB_SVC=() RB_EXTRA=()
declare -ga RB_SYSCTL_KEYS=() RB_SYSCTL_VALS=()
declare -ga RB_NET=()   # "txqlen|iface|value" "qdisc|iface|kind" "rps|iface|rx-0=..;
declare -gA RB_RESTART=()
RB_DAEMON_RELOAD=0
RB_UDEV_RELOAD=0
RB_XUI_DB=0
# x-ui writes live traffic counters into x-ui.db all the time, so it differs
# from every snapshot. Restoring it is opt-in (--include-db), otherwise a
# routine rollback would drop every user and erase traffic accounting.
RB_INCLUDE_DB=0
# Units whose run state a qzop module changes (Phase 3 installs/starts
# dnsmasq): rollback returns them to the snapshot's active/enabled state.
RB_STATE_UNITS="dnsmasq.service"
RB_MANAGED=$RB_STATE_UNITS # + the snapshot's state/units.txt (set by _rb_plan)
declare -ga RB_UNIT=() # "unit|stop" "unit|start" "unit|disable" "unit|enable"

# Rollback scope (scope.tsv of a module snapshot): the files, sysctl keys, NIC
# settings and units that module may change. Rolling back a failed disk run
# must not touch DNS, x-ui, a tunnel or a sysctl the disk module never set -
# whatever else changed (or had drifted) while the snapshot was taken.
#   root<TAB>kind<TAB>path<TAB>svc   the module's own backup roots
#   sysctl<TAB>key                   runtime keys it writes
#   netdev<TAB>txqlen|qdisc|rps|fq|rpsflow|ring<TAB>iface
# Snapshots without scope.tsv (--backup, baselines, qzop <= 1.0.4) restore
# everything they hold, as does --rollback --full.
RB_SCOPED=0
declare -ga RB_SC_ROOTS=()
declare -gA RB_SC_KEY=() RB_SC_NET=()
RB_SC_UNITS=""

# A converge snapshot covers several steps; one of them alone is undone with
# RB_SCOPE_FILE set to that step's own scope.
RB_SCOPE_FILE=""
_rb_scope_path() { printf '%s\n' "${RB_SCOPE_FILE:-$QZOP_BACKUP_ROOT/$1/scope.tsv}"; } # SNAP

_rb_scope_load() { # SNAP
	local kind a b c f
	f=$(_rb_scope_path "$1")
	RB_SCOPED=0 RB_SC_ROOTS=() RB_SC_KEY=() RB_SC_NET=() RB_SC_UNITS=""
	[[ -f "$f" ]] || return 0
	RB_SCOPED=1
	while IFS=$'\t' read -r kind a b c; do
		case "$kind" in
		root) if [[ "$a" == unit ]]; then RB_SC_UNITS+=" $b"; else RB_SC_ROOTS+=("$b"); fi ;;
		sysctl) RB_SC_KEY[$a]=1 ;;
		netdev) RB_SC_NET["$a|$b"]=1 ;;
		esac
	done <"$f"
	return 0
}

# rc 0 when PATH is one of the scope's roots or lies below one
_rb_in_scope() {
	((RB_SCOPED)) || return 0
	local r
	for r in "${RB_SC_ROOTS[@]}"; do
		[[ "$1" == "$r" || "$1" == "$r"/* ]] && return 0
	done
	return 1
}

# rc 0 when PATH is in the scope or a directory above one of its roots
_rb_scope_below() {
	_rb_in_scope "$1" && return 0
	local r
	for r in "${RB_SC_ROOTS[@]}"; do [[ "$r" == "$1"/* ]] && return 0; done
	return 1
}

_rb_add() { # act path src mode owner svc extra
	RB_ACT+=("$1")
	RB_PATH+=("$2")
	RB_SRC+=("$3")
	RB_MODE+=("$4")
	RB_OWNER+=("$5")
	RB_SVC+=("$6")
	RB_EXTRA+=("$7")
}

_rb_is_qzop_file() { [[ "${1##*/}" == *[Qq][Zz][Oo][Pp]* ]]; }

# Service implied by a path (besides the manifest's svc column).
_rb_implied_service() {
	case "$1" in
	/etc/systemd/resolved.conf*) echo systemd-resolved.service ;;
	/etc/dnsmasq* | /etc/default/dnsmasq) echo dnsmasq.service ;;
	/etc/systemd/journald.conf*) echo systemd-journald.service ;;
	*) echo "" ;;
	esac
}

_rb_note_change() { # path svc
	local p=$1 svc=$2 imp
	# Unit drop-ins (e.g. LimitNOFILE raised by Phase 2): a daemon-reload is
	# enough; restarting the unit would drop every user on a live tunnel.
	if [[ "$p" == */systemd/system/*.service.d* ]]; then
		RB_DAEMON_RELOAD=1
		return 0
	fi
	case "$p" in
	/etc/systemd/system/* | /lib/systemd/system/* | /usr/lib/systemd/system/* | *.service) RB_DAEMON_RELOAD=1 ;;
	/etc/systemd/system.conf | /etc/systemd/system.conf.d*) RB_DAEMON_RELOAD=1 ;;
	/etc/udev/rules.d/*)
		RB_UDEV_RELOAD=1
		return 0
		;;
	esac
	[[ -n "$svc" && "$svc" != "-" ]] && RB_RESTART[$svc]=1
	imp=$(_rb_implied_service "$p")
	[[ -n "$imp" ]] && RB_RESTART[$imp]=1
	return 0
}

_rb_sysctl_path() {
	# sysctl keys use "." as separator and "/" for dots inside names
	local k=${1//\//$'\x01'}
	k=${k//.//}
	printf '/proc/sys/%s\n' "${k//$'\x01'/.}"
}

_rb_plan() {
	local snap=$1 dir="$QZOP_BACKUP_ROOT/$1"
	local kind path stored sha mode owner size svc extra cur_sha cur_mode cur_owner _sz
	local -A in_manifest=()
	RB_ACT=() RB_PATH=() RB_SRC=() RB_MODE=() RB_OWNER=() RB_SVC=() RB_EXTRA=()
	RB_RESTART=() RB_DAEMON_RELOAD=0 RB_UDEV_RELOAD=0 RB_XUI_DB=0

	while IFS=$'\t' read -r kind path stored sha mode owner size svc extra; do
		in_manifest[$path]=1
	done <"$dir/manifest.tsv"

	while IFS=$'\t' read -r kind path stored sha mode owner size svc extra; do
		# out of scope: not even compared. Directories are walked all the same,
		# also those that did not exist: the module's own new files may sit in
		# them, and each child is checked on its own.
		case "$kind" in
		sysctl | netdev | dir | absent) ;;
		*) _rb_in_scope "$path" || continue ;;
		esac
		# snapshots of qzop <= 1.0.4 hold a copy: see bk_collect_roots
		[[ "$path" == */x-ui/bin/config.json ]] && continue
		case "$kind" in
		file | sqlite)
			local need_restore=0
			if [[ -L "$path" || ! -f "$path" ]]; then
				need_restore=1
			else
				cur_sha=$(_bk_sha "$path")
				read -r cur_mode cur_owner _sz <<<"$(_bk_stat "$path")"
				if [[ "$cur_sha" != "$sha" ]]; then
					need_restore=1
				elif [[ "$cur_mode" != "$mode" || "$cur_owner" != "$owner" ]]; then
					_rb_add perms "$path" - "$mode" "$owner" "$svc" "$kind"
				fi
			fi
			if ((need_restore)) && [[ "$kind" == sqlite ]] && ((!RB_INCLUDE_DB)); then
				_rb_add keep "$path" - - - - "changed since snapshot (live traffic stats); restore only with --include-db"
			elif ((need_restore)); then
				_rb_add restore "$path" "$dir/$stored" "$mode" "$owner" "$svc" "$kind"
				_rb_note_change "$path" "$svc"
				[[ "$kind" == sqlite ]] && RB_XUI_DB=1
			fi
			;;
		symlink)
			if [[ ! -L "$path" || "$(readlink -- "$path")" != "$extra" ]]; then
				_rb_add relink "$path" "$extra" "$mode" "$owner" "$svc" symlink
				_rb_note_change "$path" "$svc"
			fi
			;;
		dir)
			if [[ ! -d "$path" || -L "$path" ]] && _rb_in_scope "$path"; then
				_rb_add mkdir "$path" - "$mode" "$owner" "$svc" dir
			fi
			# Children created after the snapshot: remove only qzop-created ones.
			if [[ -d "$path" && ! -L "$path" ]]; then
				local child
				while IFS= read -r -d '' child; do
					[[ -n "${in_manifest[$child]:-}" ]] && continue
					_rb_in_scope "$child" || continue
					if _rb_is_qzop_file "$child"; then
						_rb_add remove "$child" - - - "$svc" "created-after-snapshot"
						_rb_note_change "$child" "$svc"
					else
						_rb_add keep "$child" - - - - "untracked, not created by qzop"
					fi
				done < <(find "$path" -mindepth 1 -maxdepth 1 -print0 2>/dev/null)
			fi
			;;
		absent)
			if [[ -e "$path" || -L "$path" ]]; then
				if [[ -d "$path" && ! -L "$path" ]]; then
					local child
					while IFS= read -r -d '' child; do
						_rb_in_scope "$child" || continue
						if _rb_is_qzop_file "$child"; then
							_rb_add remove "$child" - - - "$svc" "created-after-snapshot"
							_rb_note_change "$child" "$svc"
						fi
					done < <(find "$path" -mindepth 1 -print0 2>/dev/null)
					_rb_scope_below "$path" && _rb_add rmdir-if-empty "$path" - - - "$svc" "did-not-exist"
				elif ! _rb_in_scope "$path"; then
					continue
				elif _rb_is_qzop_file "$path"; then
					_rb_add remove "$path" - - - "$svc" "did-not-exist"
					_rb_note_change "$path" "$svc"
				else
					_rb_add keep "$path" - - - - "did not exist at snapshot; not created by qzop"
				fi
			fi
			;;
		present)
			[[ -e "$path" ]] || _rb_add keep "$path" - - - - "existed at snapshot; content was not captured (re-create it with its module)"
			;;
		sysctl)
			_rb_plan_sysctl "$dir/$stored" "$dir/files/etc/sysctl.d"
			;;
		netdev)
			_rb_plan_netdev "$dir/$stored"
			;;
		esac
	done <"$dir/manifest.tsv"
	RB_MANAGED=$RB_STATE_UNITS
	if ((RB_SCOPED)); then
		RB_MANAGED=$RB_SC_UNITS
	elif [[ -r "$dir/state/units.txt" ]]; then
		RB_MANAGED+=" $(tr '\n' ' ' <"$dir/state/units.txt")"
	fi
	_rb_plan_units "$dir/state/services.txt"
	return 0
}

# Run state of qzop-managed units vs the snapshot (state/services.txt).
_rb_plan_units() {
	local file=$1 u act en
	RB_UNIT=()
	[[ -r "$file" ]] || return 0
	while IFS=$'\t' read -r u act en; do
		[[ -n "$u" && "$u" != \#* && -n "${act:-}" ]] || continue
		[[ " $RB_MANAGED " == *" $u "* ]] || continue
		if [[ "$act" =~ ^(active|activating|reloading)$ ]]; then
			qz_svc_active "$u" || qz_svc_pending "$u" || RB_UNIT+=("$u|start")
		elif qz_svc_active "$u" || qz_svc_pending "$u"; then
			# a queued start job counts as running: left alone it would start
			# the unit after this rollback, on the package's defaults
			RB_UNIT+=("$u|stop")
		fi
		if has_systemd && [[ -n "${en:-}" && "$en" != "-" ]]; then
			if [[ "$en" == enabled ]]; then
				qz_svc_enabled "$u" || RB_UNIT+=("$u|enable")
			elif qz_svc_enabled "$u"; then
				RB_UNIT+=("$u|disable")
			fi
		fi
	done <"$file"
	return 0
}

# _rb_restore_units [pre|post|all]
#   pre : stop/disable qzop's OWN units (qzop-*.timer/.service) while their
#         unit files still exist - run before files are removed, so
#         `systemctl disable` can drop the timers.target.wants link
#   post: everything else, after the files (dnsmasq never starts on package
#         defaults, resolv.conf is restored before the cache stops)
_rb_restore_units() {
	local which=${1:-all} e u act errors=0
	for e in "${RB_UNIT[@]}"; do
		IFS='|' read -r u act <<<"$e"
		[[ -n "$u" ]] || continue
		local own=0
		[[ "$u" == qzop-* && "$act" =~ ^(stop|disable)$ ]] && own=1
		[[ "$which" == pre ]] && ((!own)) && continue
		[[ "$which" == post ]] && ((own)) && continue
		if [[ "$act" == stop ]]; then
			if qz_svc_halt "$u"; then
				log_ok "$u: stopped, no start job left (back to its snapshot state)"
			else
				log_error "$u: still running or queued to start after a stop"
				errors=$((errors + 1))
			fi
		elif qz_svc "$act" "$u"; then
			log_ok "$u: $act (back to its snapshot state)"
		else
			log_error "$u: $act failed"
			errors=$((errors + 1))
		fi
		# a unit we stopped or (re)started must not be try-restarted again
		unset 'RB_RESTART[$u]'
	done
	return "$errors"
}

_rb_net_in_scope() { ((!RB_SCOPED)) || [[ -n "${RB_SC_NET["$1|$2"]:-}" ]]; } # KIND IFACE

# Compare runtime NIC state with the snapshot (interfaces that still exist).
_rb_plan_netdev() {
	local file=$1 i txq qd rps nq
	RB_NET=()
	[[ -r "$file" ]] || return 0
	local -A now_txq=() now_qd=() now_rps=()
	while IFS=$'\t' read -r i txq qd rps; do
		now_txq[$i]=$txq now_qd[$i]=$qd now_rps[$i]=$rps
	done < <(bk_netdev_state)
	while IFS=$'\t' read -r i txq qd rps; do
		[[ -n "${now_txq[$i]+x}" ]] || continue
		_rb_net_in_scope txqlen "$i" && [[ "$txq" != "-" && "${now_txq[$i]}" != "$txq" ]] && RB_NET+=("txqlen|$i|$txq")
		nq=${now_qd[$i]}
		# root kind only: pre-0.2 snapshots, or an unknown mq child ("mq:-")
		[[ "$qd" == *:- ]] && qd=${qd%%:*}
		[[ "$qd" == *:* ]] || nq=${nq%%:*}
		_rb_net_in_scope qdisc "$i" && [[ "$qd" != "-" && "$nq" != "-" && "$nq" != "$qd" ]] && RB_NET+=("qdisc|$i|$qd")
		_rb_net_in_scope rps "$i" && [[ "$rps" != "-" && "${now_rps[$i]}" != "$rps" ]] && RB_NET+=("rps|$i|$rps")
	done <"$file"
	_rb_plan_netparam "${file%/*}/netparam.tsv"
	return 0
}

# fq parameters worth restoring: quantum and initial_quantum are recorded as
# evidence only (the kernel derives them from the MTU when it creates the fq,
# so a tunnel whose MTU changed since would never compare equal)
_rb_fq_core() { # "k=v k=v ..." -> the same without those two
	local w out=""
	for w in $1; do
		case "$w" in flow_limit=[0-9]* | limit=[0-9]* | buckets=[0-9]* | orphan_mask=[0-9]* | maxrate=[0-9]*) out+="${out:+ }$w" ;; esac
	done
	printf '%s\n' "$out"
}

_rb_plan_netparam() { # NETPARAM_TSV
	local file=$1 kind i q val e cur
	local -A now=() qback=() ring=()
	while IFS=$'\t' read -r kind i q val; do
		now["$kind|$i|$q"]=$val
	done < <(bk_netparam_state)
	if [[ ! -r "$file" ]]; then
		# A snapshot of qzop <= 1.1.0 says nothing about these: at that time
		# qzop had never set them. What this version set since goes back to what
		# was there before (its own files, which the rollback is about to
		# replace, still say what that is).
		_rb_plan_netparam_old
		return 0
	fi
	for e in "${RB_NET[@]}"; do [[ "$e" == qdisc\|* ]] && qback["${e#qdisc|}"]=1; done
	while IFS=$'\t' read -r kind i q val; do
		_rb_net_in_scope "$kind" "$i" || continue
		cur=${now["$kind|$i|$q"]:-}
		case "$kind" in
		fq)
			val=$(_rb_fq_core "$val")
			[[ -n "$val" ]] || continue
			if [[ -n "$cur" ]]; then
				[[ "$(_rb_fq_core "$cur")" == "$val" ]] && continue
			else
				# no fq there now: only when the root qdisc is put back too, and
				# only what a fresh fq would not have anyway
				[[ "$val" == "flow_limit=100 limit=10000 buckets=1024 orphan_mask=1023" ]] && continue
				local k hit=0
				for k in "${!qback[@]}"; do [[ "$k" == "$i|fq" || "$k" == "$i|mq:fq" ]] && hit=1; done
				((hit)) || continue
			fi
			RB_NET+=("fq|$i|$q $val")
			;;
		rpsflow)
			[[ -n "$cur" && "$cur" != "$val" && "$val" =~ ^[0-9]+$ ]] && RB_NET+=("$kind|$i|$q=$val")
			;;
		ring)
			[[ -n "$cur" && "$val" =~ ^[0-9]+$ ]] && ring["$i|$q"]=$val
			;;
		esac
	done <"$file"
	# RX and TX together: each change resets the NIC once
	for e in "${!ring[@]}"; do
		[[ "$e" == *"|rx" ]] || continue
		i=${e%|*}
		_rb_plan_ring "$i" "${ring[$e]}" "${ring["$i|tx"]:-}"
	done
	return 0
}

_rb_plan_ring() { # IFACE RX TX (TX empty = as it is); $now of the caller
	local rx=${now["ring|$1|rx"]:-} tx=${now["ring|$1|tx"]:-}
	[[ -n "$rx" && -n "$tx" ]] || return 0
	[[ "$rx $tx" == "$2 ${3:-$tx}" ]] || RB_NET+=("ring|$1|rx=$2 tx=${3:-$tx}")
}

_rb_plan_netparam_old() {
	local i q params fl f dev before
	# a kernel snapshot or a whole-host one; not, say, a DNS module's
	if _rb_in_scope /etc/sysctl.d/99-qzop-net.conf && ra_load; then
		for i in "${!RA_FQ[@]}"; do
			while IFS=$'\t' read -r q _ params; do
				fl=${params%% *}
				[[ "${fl#flow_limit=}" == "${RA_FQ[$i]}" ]] && RB_NET+=("fq|$i|$q flow_limit=100")
			done < <(ra_fq_nodes "$i")
		done
	fi
	f=$QZOP_RA_ROOT/etc/udev/rules.d/99-qzop-nicring.rules
	if ((!RB_SCOPED)) && [[ -r "$f" ]]; then
		read -r dev before < <(sed -n 's/^# qzop-ring: dev=\([^ ]*\) .*before=\([0-9]*\)$/\1 \2/p' "$f") || true
		[[ -z "${before:-}" ]] || _rb_plan_ring "$dev" "$before" ""
	fi
	return 0
}

# _rb_restore_fq IFACE QUEUE "k=v ...": on the fq that is there now
_rb_restore_fq() {
	local i=$1 q=$2 w par
	local -a args=()
	for w in $3; do args+=("${w%%=*}" "${w#*=}"); done
	((${#args[@]})) || return 0
	if [[ "$q" == root ]]; then
		run_to 10 tc qdisc replace dev "$i" root fq "${args[@]}" 2>/dev/null
		return
	fi
	[[ "$q" =~ ^[0-9a-f]+$ ]] || return 1
	par=$(ra_fq_nodes "$i" | awk -F'\t' -v q="$q" '$1 == q { print $2; exit }')
	[[ -n "$par" ]] || return 1
	if [[ "$par" == - ]]; then
		# below the kernel's own mq: give it a handle first (once per NIC)
		run_to 10 tc qdisc replace dev "$i" root handle 1: mq 2>/dev/null || return 1
		par=1:$q
	fi
	run_to 10 tc qdisc replace dev "$i" parent "$par" fq "${args[@]}" 2>/dev/null
}

# _rb_mq_children IFACE KIND: KIND under every queue of the mq root "1:"
_rb_mq_children() {
	local d n=0
	for d in "/sys/class/net/$1/queues"/tx-*; do
		[[ -e "$d" ]] || continue
		n=$((n + 1))
		# class ids are hexadecimal; queues beyond the active ones have none
		run_to 10 tc qdisc replace dev "$1" parent "1:$(printf '%x' "$n")" "$2" 2>/dev/null || true
	done
	return 0
}

_rb_restore_netdev() {
	local e kind i val q m errors=0 cur
	for e in "${RB_NET[@]}"; do
		IFS='|' read -r kind i val <<<"$e"
		case "$kind" in
		txqlen)
			if printf '%s\n' "$val" >"/sys/class/net/$i/tx_queue_len" 2>/dev/null; then
				log_ok "txqueuelen $i -> $val"
			else
				log_warn "could not restore txqueuelen on $i"
				errors=$((errors + 1))
			fi
			;;
		qdisc)
			# Dropping the root qdisc re-attaches the kernel default, which follows
			# the (already restored) net.core.default_qdisc; force simple kinds.
			run_to 10 tc qdisc del dev "$i" root 2>/dev/null || true
			cur=$(bk_root_qdisc "$i")
			if [[ "$cur" != "$val" ]]; then
				if [[ "$val" == mq:* ]]; then
					# a fresh mq root takes its children from default_qdisc
					run_to 10 tc qdisc replace dev "$i" root handle 1: mq 2>/dev/null || true
					# A NIC that came up before default_qdisc was set at boot has
					# other children than that default (seen: pfifo_fast under a
					# default of fq_codel): put them back queue by queue.
					if [[ "$(bk_root_qdisc "$i")" != "$val" && "${val#mq:}" =~ ^(pfifo_fast|fq_codel|fq|pfifo|sfq|cake)$ ]]; then
						_rb_mq_children "$i" "${val#mq:}"
					fi
				elif [[ "$val" =~ ^(pfifo_fast|fq_codel|fq|pfifo|sfq|cake)$ ]]; then
					run_to 10 tc qdisc replace dev "$i" root "$val" 2>/dev/null || true
				fi
				cur=$(bk_root_qdisc "$i")
			fi
			if [[ "$cur" == "$val" ]]; then
				log_ok "qdisc $i -> $val"
			else
				log_warn "qdisc on $i is '$cur' (snapshot: '$val')"
				errors=$((errors + 1))
			fi
			;;
		rps)
			local -a parts
			IFS=';' read -r -a parts <<<"$val"
			for m in "${parts[@]}"; do
				[[ -n "$m" ]] || continue
				q=${m%%=*}
				printf '%s\n' "${m#*=}" >"/sys/class/net/$i/queues/$q/rps_cpus" 2>/dev/null || errors=$((errors + 1))
			done
			log_ok "RPS masks restored on $i"
			;;
		rpsflow)
			if printf '%s\n' "${val#*=}" >"/sys/class/net/$i/queues/${val%%=*}/rps_flow_cnt" 2>/dev/null; then
				log_ok "rps_flow_cnt $i/${val%%=*} -> ${val#*=}"
			else
				log_warn "could not restore rps_flow_cnt on $i/${val%%=*}"
				errors=$((errors + 1))
			fi
			;;
		fq)
			if _rb_restore_fq "$i" "${val%% *}" "${val#* }"; then
				log_ok "fq $i ${val%% *} -> ${val#* }"
			else
				log_warn "could not restore the fq parameters on $i (${val%% *}: ${val#* })"
				errors=$((errors + 1))
			fi
			;;
		ring)
			# resets the NIC: through the script that also puts addresses and
			# routes back and does not need this SSH session (25-nicring.sh)
			q=${val#rx=} q=${q%% *} cur=${val##*tx=}
			if nr_ring_restore "$i" "$q" "$cur"; then
				log_ok "rings of $i -> $val (the driver reset the NIC for a moment)"
			else
				log_error "the rings of $i are $(bk_ring_now "$i") (snapshot: $val)"
				errors=$((errors + 1))
			fi
			;;
		esac
	done
	return "$errors"
}

# _rb_plan_sysctl RUNTIME_CONF SNAPSHOT_SYSCTL_D
# A key that the snapshot's own 99-qzop-*.conf sets goes back to THAT value,
# not to the runtime one, when the two differ: the snapshot was then taken
# while the key had drifted (Backhaul_Premium's auto_tuning had just put
# cubic / 268 MiB buffers in place), and a rollback must not bring that back.
_rb_plan_sysctl() {
	local file=$1 qdir=$2 line key val cur p
	RB_SYSCTL_KEYS=() RB_SYSCTL_VALS=()
	[[ -r "$file" ]] || return 0
	((RB_SCOPED && ${#RB_SC_KEY[@]} == 0)) && return 0
	local -A now=() pers=()
	while IFS= read -r line; do
		line=${line%%#*}
		[[ "$line" == *=* ]] || continue
		key=$(trim "${line%%=*}")
		pers[${key#-}]=$(trim "${line#*=}")
	done < <(cat -- "$qdir"/99-qzop-*.conf 2>/dev/null || true)
	while IFS= read -r line; do
		key=${line%% = *}
		now[$key]=${line#* = }
	done < <(_bk_sysctl_dump)
	while IFS= read -r line; do
		[[ "$line" == *" = "* ]] || continue
		key=${line%% = *}
		val=${line#* = }
		((RB_SCOPED)) && [[ -z "${RB_SC_KEY[$key]:-}" ]] && continue
		if [[ -n "${pers[$key]:-}" ]] && ! qz_sysctl_meets "$key" "$val" "${pers[$key]}"; then
			val=${pers[$key]}
		fi
		[[ -n "${now[$key]+x}" ]] || continue # key no longer exists (iface gone)
		cur=${now[$key]}
		# normalise whitespace (tabs vs spaces)
		[[ "$(tr -s '[:space:]' ' ' <<<"$cur")" == "$(tr -s '[:space:]' ' ' <<<"$val")" ]] && continue
		p=$(_rb_sysctl_path "$key")
		[[ -w "$p" ]] || continue
		RB_SYSCTL_KEYS+=("$key")
		RB_SYSCTL_VALS+=("$val")
	done <"$file"
	return 0
}

_rb_print_plan() {
	local snap=$1 i n=${#RB_ACT[@]} changes=0
	printf '\n%sRollback plan: %s%s  (%s, reason: %s)\n' "$C_BOLD" "$snap" "$C_RESET" \
		"$(bk_meta "$snap" CREATED_AT || echo '?')" "$(bk_meta "$snap" REASON || echo '?')"
	((RB_SCOPED)) && printf '  %sscope: only what this module changes (%d path(s), %d sysctl key(s)); the rest of the host is left alone (--full: everything)%s\n' \
		"$C_DIM" "${#RB_SC_ROOTS[@]}" "${#RB_SC_KEY[@]}" "$C_RESET"
	for ((i = 0; i < n; i++)); do
		case "${RB_ACT[i]}" in
		keep) printf '  %s%-15s %s  (%s)%s\n' "$C_DIM" "keep" "${RB_PATH[i]}" "${RB_EXTRA[i]}" "$C_RESET" ;;
		*)
			changes=$((changes + 1))
			printf '  %s%-15s%s %s' "$C_YELLOW" "${RB_ACT[i]}" "$C_RESET" "${RB_PATH[i]}"
			[[ "${RB_ACT[i]}" == relink ]] && printf ' %s %s' "->" "${RB_SRC[i]}"
			[[ "${RB_EXTRA[i]}" == sqlite ]] && printf '  %s(x-ui will be stopped/started)%s' "$C_RED" "$C_RESET"
			printf '\n'
			;;
		esac
	done
	if ((${#RB_SYSCTL_KEYS[@]})); then
		changes=$((changes + 1))
		printf '  %s%-15s%s %d runtime key(s) differ:\n' "$C_YELLOW" "sysctl" "$C_RESET" "${#RB_SYSCTL_KEYS[@]}"
		for ((i = 0; i < ${#RB_SYSCTL_KEYS[@]} && i < 15; i++)); do
			printf '      %s: %s -> %s\n' "${RB_SYSCTL_KEYS[i]}" \
				"$(sysctl_get "${RB_SYSCTL_KEYS[i]}" 2>/dev/null || echo '?')" "${RB_SYSCTL_VALS[i]//$'\t'/ }"
		done
		((${#RB_SYSCTL_KEYS[@]} > 15)) && printf '      ... and %d more\n' "$((${#RB_SYSCTL_KEYS[@]} - 15))"
	fi
	local e nk ni nv
	for e in "${RB_NET[@]}"; do
		changes=$((changes + 1))
		IFS='|' read -r nk ni nv <<<"$e"
		printf '  %s%-15s%s %s -> %s\n' "$C_YELLOW" "$nk" "$C_RESET" "$ni" "$nv"
	done
	for e in "${RB_UNIT[@]}"; do
		changes=$((changes + 1))
		printf '  %s%-15s%s %s\n' "$C_YELLOW" "${e#*|}" "$C_RESET" "${e%%|*}"
	done
	((RB_DAEMON_RELOAD)) && printf '  %s%-15s%s systemctl daemon-reload\n' "$C_YELLOW" "systemd" "$C_RESET"
	local s
	for s in "${!RB_RESTART[@]}"; do
		[[ " ${RB_UNIT[*]} " == *" $s|"* ]] && continue # stopped/started above instead
		printf '  %s%-15s%s %s (only if currently running)\n' "$C_YELLOW" "try-restart" "$C_RESET" "$s"
	done
	if ((changes == 0)); then
		printf '  %sNothing to do: current state already matches the snapshot.%s\n' "$C_GREEN" "$C_RESET"
	fi
	printf '  %sNever touched: sshd, firewall rules of others, network interfaces, packages.%s\n' "$C_DIM" "$C_RESET"
	return 0
}

_rb_print_diffs() {
	local i
	have diff || return 0
	for ((i = 0; i < ${#RB_ACT[@]}; i++)); do
		[[ "${RB_ACT[i]}" == restore && "${RB_EXTRA[i]}" == file && -f "${RB_PATH[i]}" ]] || continue
		printf '\n%s--- diff (current -> snapshot): %s%s\n' "$C_BOLD" "${RB_PATH[i]}" "$C_RESET"
		diff -u -- "${RB_PATH[i]}" "${RB_SRC[i]}" 2>/dev/null | head -n 60 || true
	done
	return 0
}

_rb_verify_snapshot() {
	local snap=$1 dir="$QZOP_BACKUP_ROOT/$1"
	grep -qx 'COMPLETE=1' "$dir/meta.env" 2>/dev/null || die "snapshot $snap is incomplete"
	if [[ -s "$dir/SHA256SUMS" ]]; then
		(cd -- "$dir" && sha256sum --quiet -c SHA256SUMS) >/dev/null 2>&1 ||
			die "snapshot $snap failed integrity check (SHA256SUMS mismatch): refusing to restore"
	fi
	log_ok "snapshot $snap integrity verified"
}

# Atomic file restore: copy next to the target, then rename over it.
_rb_restore_file() {
	local path=$1 src=$2 mode=$3 owner=$4 parent tmp
	parent=${path%/*}
	[[ -n "$parent" ]] || parent=/
	mkdir -p -- "$parent"
	if [[ -f "$path" ]] && qz_is_mountpoint "$path"; then
		# bind-mounted file (container resolv.conf): rewrite in place
		cat -- "$src" >"$path"
		return
	fi
	tmp="$parent/.qzop-restore.$$.${path##*/}"
	cp -a -- "$src" "$tmp"
	if [[ "$mode" != "-" ]]; then chmod "$mode" -- "$tmp" 2>/dev/null || true; fi
	if [[ "$owner" != "-" ]]; then chown "$owner" -- "$tmp" 2>/dev/null || true; fi
	if [[ -d "$path" && ! -L "$path" ]]; then
		rm -rf -- "$path"
	fi
	mv -fT -- "$tmp" "$path"
}

_rb_relink() {
	local path=$1 target=$2 tmp
	tmp="${path%/*}/.qzop-restore.$$.${path##*/}"
	mkdir -p -- "${path%/*}"
	ln -sfn -- "$target" "$tmp"
	if [[ -d "$path" && ! -L "$path" ]]; then rm -rf -- "$path"; fi
	mv -fT -- "$tmp" "$path"
}

_rb_svc_active() { has_systemd && run_to 10 systemctl is-active --quiet "$1" 2>/dev/null; }

# The table of --anti-flood, before its files go. Nothing else of nftables.
_rb_shield_off() {
	if has_systemd; then
		run_to 30 systemctl stop qzop-shield-revert.timer >/dev/null 2>&1 || true
		run_to 30 systemctl disable --quiet "$FL_UNIT" >/dev/null 2>&1 || true
		run_to 30 systemctl stop "$FL_UNIT" >/dev/null 2>&1 || true
	fi
	if have nft && run_to 5 nft list table "$FL_TABLE" >/dev/null 2>&1; then
		run_to 10 nft delete table "$FL_TABLE" || return 1
	fi
	log_ok "nftables table $FL_TABLE removed, other rules untouched"
}

# Restart a running unit so that it reads its restored file. qzop's nftables
# tables are replaced in one transaction instead: a restart would delete the
# clamp of every tunnel on the host, or the limits, for a moment.
_rb_restart_live() { # UNIT
	if [[ "$1" == qzop-mss.service && -f /etc/qzop/qzop-mss.nft ]]; then
		run_to 30 nft -f /etc/qzop/qzop-mss.nft
		return
	fi
	if [[ "$1" == "$FL_UNIT" && -f "$FL_RULES" ]]; then
		run_to 30 nft -f "$FL_RULES"
		return
	fi
	run_to "$QZOP_SVC_WAIT" systemctl try-restart "$1"
}

# A full rollback to a snapshot that does not hold /etc/hosts (every one
# before v1.1.0): only the line qzop appended goes, the admin's stay.
_rb_strip_hosts() { # SNAP
	local f=/etc/hosts tmp
	grep -qF -- "$QZ_HOSTS_MARK" "$f" 2>/dev/null || return 0
	awk -F'\t' '$2 == "/etc/hosts" { f = 1 } END { exit !f }' "$QZOP_BACKUP_ROOT/$1/manifest.tsv" && return 0
	tmp=$(mktemp)
	grep -vF -- "$QZ_HOSTS_MARK" "$f" >"$tmp" || true
	if qz_replace_content "$f" "$tmp"; then log_ok "removed qzop's line from $f"; else log_warn "could not remove qzop's line from $f"; fi
	rm -f -- "$tmp"
	return 0
}

# A full rollback to a snapshot of an older qzop: units that version did not
# know (so they are not among the snapshot's paths) are qzop's and go as well.
_rb_drop_newer() { # SNAP
	local u d=/etc/systemd/system
	for u in "$RA_TEMPLATE" qzop-dnsmasq-boot.service qzop-nicring-boot.service "$FL_UNIT"; do
		[[ -f "$d/$u" ]] || continue
		awk -F'\t' -v p="$d/$u" '$2 == p { f = 1 } END { exit !f }' "$QZOP_BACKUP_ROOT/$1/roots.tsv" 2>/dev/null && continue
		[[ "$u" != "$FL_UNIT" ]] || _rb_shield_off || true
		if [[ "$u" != *@* ]] && has_systemd; then run_to 30 systemctl disable --quiet "$u" 2>/dev/null || true; fi
		rm -f -- "$d/$u"
		RB_DAEMON_RELOAD=1
		log_ok "removed $d/$u (newer than this snapshot)"
	done
	# /etc/qzop is not a default backup path: what a later qzop put there
	local f i m q
	for f in "$RA_F_RPSTUN" /etc/qzop/99-qzop-syslog.logrotate /etc/qzop/qzop-nicring-boot.sh /etc/qzop/qzop-nicring-failed.rules "$FL_RULES"; do
		[[ -f "$f" ]] || continue
		awk -F'\t' -v p="$f" '$2 == p { f = 1 } END { exit !f }' "$QZOP_BACKUP_ROOT/$1/roots.tsv" 2>/dev/null && continue
		if [[ "$f" == "$RA_F_RPSTUN" ]]; then
			while IFS=$'\t' read -r u i m; do
				[[ "$u" == *.service && -n "$i" && -n "$m" ]] || continue
				for q in "/sys/class/net/$i/queues"/rx-*/rps_cpus; do
					[[ -w "$q" ]] && printf '0\n' >"$q" 2>/dev/null
				done || true
			done <"$f"
		fi
		rm -f -- "$f"
		log_ok "removed $f (newer than this snapshot)"
	done
	return 0
}

rollback_usage() {
	cat <<EOF
Usage: qzop --rollback [latest|undo|baseline|SNAPSHOT_ID|PREFIX] [--dry-run] [--diff] [--yes]
                        [--no-restart] [--include-db] [--full]

  latest        newest snapshot that is not a pre-rollback safety snapshot (default)
  undo          newest pre-rollback snapshot (reverts the last rollback)
  baseline      oldest --apply / first --converge baseline: everything qzop tuned, undone
  --dry-run     show the plan only, change nothing
  --diff        with --dry-run: show unified diffs of text files
  --yes         do not ask for confirmation
  --no-restart  do not try-restart services (x-ui is still stopped/started
                around an x-ui.db restore, which is required for DB safety)
  --include-db  also restore /etc/x-ui/x-ui.db. Off by default: x-ui updates
                traffic counters continuously, so restoring it restarts x-ui
                (users reconnect) and loses traffic stats since the snapshot
  --full        a module's snapshot (taken by --tune-*/--apply/the guardian)
                rolls back only what that module changes; --full restores
                everything it recorded, other modules' files included
EOF
}

rollback_main() {
	local spec="latest" dry=0 showdiff=0 norestart=0 full=0
	while (($#)); do
		case "$1" in
		--dry-run) dry=1 ;;
		--diff) showdiff=1 ;;
		--yes | -y) QZOP_ASSUME_YES=1 ;;
		--no-restart) norestart=1 ;;
		--include-db) RB_INCLUDE_DB=1 ;;
		--full) full=1 ;;
		-h | --help)
			rollback_usage
			return 0
			;;
		-*) die "unknown rollback option: $1" 2 ;;
		*) spec=$1 ;;
		esac
		shift
	done
	require_root rollback
	qz_enable_file_log
	qz_lock_acquire
	_bk_init_root

	local snap
	snap=$(bk_resolve "$spec")
	_rb_verify_snapshot "$snap"
	_rb_scope_load "$snap"
	((full)) && RB_SCOPED=0
	_rb_plan "$snap"
	_rb_print_plan "$snap"
	((showdiff)) && _rb_print_diffs

	local i real=0
	for ((i = 0; i < ${#RB_ACT[@]}; i++)); do [[ "${RB_ACT[i]}" != keep ]] && real=$((real + 1)); done
	real=$((real + ${#RB_SYSCTL_KEYS[@]} + ${#RB_NET[@]} + ${#RB_UNIT[@]}))
	if ((real == 0)); then
		log_ok "nothing to roll back"
		return 0
	fi
	if ((dry)); then
		log_info "dry run: no changes made"
		return 0
	fi
	qz_confirm "Apply this rollback to $snap?" || die "rollback aborted by user" 1

	# Safety net: snapshot the CURRENT state of the same roots first.
	local pre
	QZOP_BK_PROTECT=$snap
	if ((RB_SCOPED)); then
		# the same scope, so that `undo` stays inside it as well
		local proots sfile
		proots=$(mktemp)
		sfile=$(_rb_scope_path "$snap")
		awk -F'\t' '$1 == "root" { printf "%s\t%s\t%s\n", $2, $3, $4 }' "$sfile" >"$proots"
		backup_create "pre-rollback:$snap" "$proots" "$sfile" >/dev/null
		rm -f -- "$proots"
	else
		backup_create "pre-rollback:$snap" "$QZOP_BACKUP_ROOT/$snap/roots.tsv" >/dev/null
	fi
	pre=$QZOP_LAST_SNAPSHOT
	log_ok "safety snapshot $pre created (revert with: qzop --rollback undo)"
	log_info "rolling back to $snap"

	local xui_was_active=0 errors=0
	if ((RB_XUI_DB)) && _rb_svc_active x-ui; then
		xui_was_active=1
		log_info "stopping x-ui for consistent x-ui.db restore"
		run_to 60 systemctl stop x-ui || die "could not stop x-ui; aborting before any change"
	fi
	# qzop's own timers/services: stopped and disabled while their unit files
	# still exist (the file actions below may remove them)
	if ((${#RB_UNIT[@]})); then
		local perr=0
		_rb_restore_units pre || perr=$?
		errors=$((errors + perr))
	fi

	for ((i = 0; i < ${#RB_ACT[@]}; i++)); do
		[[ "${RB_PATH[i]}" == "$FL_RULES" && "${RB_ACT[i]}" == remove ]] || continue
		_rb_shield_off || errors=$((errors + 1))
	done

	# the sysctl file and the live keys change together from here on: a tunnel
	# that restarts now must not have its hook write the old file's values back
	qz_kstate_lock 10 || log_warn "the kernel-state lock is still held: continuing"
	for ((i = 0; i < ${#RB_ACT[@]}; i++)); do
		local p=${RB_PATH[i]}
		case "${RB_ACT[i]}" in
		restore)
			if [[ "${RB_EXTRA[i]}" == sqlite ]]; then
				# stale WAL/SHM from the running DB would be replayed onto the old copy
				rm -f -- "$p-wal" "$p-shm"
			fi
			if _rb_restore_file "$p" "${RB_SRC[i]}" "${RB_MODE[i]}" "${RB_OWNER[i]}"; then
				log_ok "restored $p"
			else
				log_error "failed to restore $p"
				errors=$((errors + 1))
			fi
			;;
		perms)
			if chmod "${RB_MODE[i]}" -- "$p" && chown "${RB_OWNER[i]}" -- "$p"; then
				log_ok "permissions restored on $p"
			else
				errors=$((errors + 1))
			fi
			;;
		relink)
			if _rb_relink "$p" "${RB_SRC[i]}"; then
				log_ok "symlink restored $p -> ${RB_SRC[i]}"
			else
				errors=$((errors + 1))
			fi
			;;
		mkdir)
			if mkdir -p -- "$p" && chmod "${RB_MODE[i]}" -- "$p" && chown "${RB_OWNER[i]}" -- "$p"; then
				log_ok "directory recreated $p"
			else
				errors=$((errors + 1))
			fi
			;;
		remove)
			# an active swapfile (Phase 4) must be swapped off first, or the
			# space stays allocated and the kernel keeps using it
			if [[ -f "$p" ]] && awk -v f="$p" '$1 == f { x = 1 } END { exit !x }' /proc/swaps 2>/dev/null; then
				if run_to 300 swapoff -- "$p"; then
					log_ok "swapoff $p"
				else
					log_error "swapoff $p failed (not enough free RAM?): file kept"
					errors=$((errors + 1))
					continue
				fi
			fi
			if rm -rf -- "$p"; then
				log_ok "removed qzop-created $p"
			else
				errors=$((errors + 1))
			fi
			;;
		rmdir-if-empty)
			if rmdir -- "$p" 2>/dev/null; then log_ok "removed empty $p"; fi
			;;
		esac
	done

	# udev rules (e.g. persistent txqueuelen/RPS): reload the rule cache so the
	# removed/restored rules apply to the next device event. No re-trigger.
	if ((RB_UDEV_RELOAD)) && have udevadm && [[ -d /run/udev ]]; then
		if run_to 30 udevadm control --reload 2>/dev/null; then
			log_ok "udev rules reloaded"
		else
			log_warn "udevadm control --reload failed"
		fi
	fi

	# Runtime sysctl
	local k v okc=0 failc=0
	for ((i = 0; i < ${#RB_SYSCTL_KEYS[@]}; i++)); do
		k=${RB_SYSCTL_KEYS[i]}
		v=${RB_SYSCTL_VALS[i]}
		if printf '%s\n' "$v" >"$(_rb_sysctl_path "$k")" 2>/dev/null; then
			okc=$((okc + 1))
			log_debug "sysctl $k = $v"
		else
			failc=$((failc + 1))
			log_warn "sysctl $k could not be restored (read-only in this container/kernel?)"
		fi
	done
	((${#RB_SYSCTL_KEYS[@]})) && log_ok "sysctl: $okc key(s) restored, $failc failed"
	((failc)) && errors=$((errors + failc))

	# Runtime NIC state (after sysctl, so default_qdisc is already the old one)
	if ((${#RB_NET[@]})); then
		local nerr=0
		_rb_restore_netdev || nerr=$?
		errors=$((errors + nerr))
	fi
	qz_kstate_unlock
	if ((!RB_SCOPED)); then _rb_strip_hosts "$snap"; fi

	if ((!RB_SCOPED)); then _rb_drop_newer "$snap"; fi

	# Services
	if has_systemd && ((RB_DAEMON_RELOAD)); then
		if run_to 60 systemctl daemon-reload; then
			log_ok "systemd daemon-reload"
		else
			errors=$((errors + 1))
		fi
		# the tunnel start hook went with its template: end what still runs of
		# it (a cgroup of its own, no tunnel is in there)
		if [[ ! -e "$RA_UNIT_DIR/$RA_TEMPLATE" ]]; then
			run_to 15 systemctl stop 'qzop-reassert@*.service' >/dev/null 2>&1 || true
		fi
	fi
	# qzop-managed units back to their snapshot run state (after the files,
	# so e.g. dnsmasq never restarts on its package defaults)
	if ((${#RB_UNIT[@]})); then
		local uerr=0
		_rb_restore_units post || uerr=$?
		errors=$((errors + uerr))
	fi
	if has_systemd; then
		if ((xui_was_active)); then
			if run_to 60 systemctl start x-ui; then
				log_ok "x-ui started"
			else
				log_error "x-ui failed to start after DB restore"
				errors=$((errors + 1))
			fi
		fi
		local s
		for s in "${!RB_RESTART[@]}"; do
			[[ "$s" == x-ui.service && "$RB_XUI_DB" == 1 ]] && continue
			if ((norestart)); then
				log_info "skipping restart of $s (--no-restart)"
				continue
			fi
			if _rb_svc_active "$s"; then
				if _rb_restart_live "$s"; then
					log_ok "restarted $s"
					# Backhaul_Premium auto_tuning rewrites sysctls at start
					[[ "$s" == backhaul* ]] && qz_sysctl_reassert "$s"
				else
					log_error "restart of $s failed"
					errors=$((errors + 1))
				fi
			fi
		done
	elif ((${#RB_RESTART[@]})); then
		local s left_svc=""
		for s in "${!RB_RESTART[@]}"; do
			qz_svc_active "$s" || continue # nothing running to pick the change up
			# qzop-managed units have init scripts we can drive without systemd
			if [[ " $RB_MANAGED " == *" $s "* ]] && ((!norestart)); then
				if qz_svc restart "$s"; then
					log_ok "restarted $s"
				else
					log_error "restart of $s failed"
					errors=$((errors + 1))
				fi
			else
				left_svc+=" $s"
			fi
		done
		if [[ -n "$left_svc" ]]; then
			log_warn "systemd not running: restart affected services manually:$left_svc"
		fi
	elif ((RB_DAEMON_RELOAD)); then
		log_info "systemd not running: unit drop-in changes need no action now"
	fi

	# Verify
	_rb_plan "$snap"
	local left=0
	for ((i = 0; i < ${#RB_ACT[@]}; i++)); do
		[[ "${RB_ACT[i]}" == keep || "${RB_ACT[i]}" == rmdir-if-empty ]] || left=$((left + 1))
	done
	left=$((left + ${#RB_NET[@]} + ${#RB_UNIT[@]}))
	# scoped: every key is one the module wrote, so it must be back too
	((RB_SCOPED)) && left=$((left + ${#RB_SYSCTL_KEYS[@]}))
	printf '%s\t%s\trollback\terrors=%d remaining=%d safety=%s\n' "$(date -Is)" "$snap" "$errors" "$left" "$pre" \
		>>"$QZOP_BACKUP_ROOT/history.log"
	if ((errors == 0 && left == 0)); then
		log_ok "rollback to $snap complete and verified$( ((${#RB_SYSCTL_KEYS[@]})) && echo " (${#RB_SYSCTL_KEYS[@]} live sysctl key(s) still differ)")"
	else
		log_error "rollback to $snap is NOT complete: $errors error(s), $left item(s) still differ. Safety snapshot: $pre"
		return 1
	fi
}

backup_main() {
	local reason="manual"
	while (($#)); do
		case "$1" in
		--reason)
			shift
			reason=${1:-manual}
			;;
		*) die "unknown backup option: $1" 2 ;;
		esac
		shift
	done
	require_root backup
	qz_enable_file_log
	qz_lock_acquire
	backup_create "$reason" >/dev/null
	printf '%s\n' "$QZOP_LAST_SNAPSHOT"
}

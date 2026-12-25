#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop :: lib/update.sh
# ---------------------------------------------------------------------------
# Atomic, zero-downtime self-update:
#
#   qzop --update [--ref REF] [--from FILE.tar.gz] [--force] [--check] [--revert]
#
#   1. download REF (default: QZOP_UPDATE_REF, else the installed ref, else
#      main) as a tarball into a staging dir NEXT TO the install (same fs)
#   2. integrity: gzip -t (truncation), member names (no absolute/.. paths),
#      single top-level dir; commit id from the git-archive pax header
#   3. validation BEFORE touching the install: entrypoints present, bash -n on
#      every script, the staged `qzop --version` runs
#   4. swap: build the full new tree, then rename it into place
#      (renameat2 RENAME_EXCHANGE via `mv --exchange` when coreutils has it,
#      otherwise two renames microseconds apart); the old tree is kept as
#      <prefix>.prev for `qzop --update --revert`
#   5. re-link the qzop command, run the installed `qzop --version`, and roll
#      the swap back automatically if that fails
#
# Never touched: /var/backups/qzop (snapshots), /etc/qzop (config),
# /var/log/qzop, and <prefix>/local/ (operator add-ons, carried over).
# A running qzop keeps executing its old files: renames do not change the
# inodes it already has open.
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_UPDATE_LOADED:-}" ]] && return 0
_QZOP_UPDATE_LOADED=1

: "${QZOP_REPO:=alipersianmizban-cloud/qzop}"
: "${QZOP_UPDATE_BASE_URL:=https://codeload.github.com}"
: "${QZOP_BIN_LINK:=/usr/local/bin/qzop}"

QZ_UPDATE_REQUIRED=(qzop lib/common.sh lib/metrics.sh lib/profiler.sh lib/backup.sh lib/status.sh lib/modules.sh lib/update.sh lib/compare.sh lib/apply.sh)
_QZ_UP_STAGE=""

_qz_up_cleanup() {
	[[ -n "$_QZ_UP_STAGE" && -d "$_QZ_UP_STAGE" ]] && rm -rf -- "$_QZ_UP_STAGE"
	return 0
}

# Value of KEY in an INSTALL_INFO file (key=value lines).
qz_install_info() {
	local file=$1 key=$2
	[[ -r "$file" ]] || return 0
	sed -n "s/^${key}=//p" "$file" | head -n1
}

update_usage() {
	cat <<EOF
qzop --update [options]      atomic self-update from GitHub (${QZOP_REPO})

  --ref REF        branch, tag or commit (default: QZOP_UPDATE_REF, the installed ref, or main)
  --from FILE      install from a local .tar.gz (offline / air-gapped servers)
  --check          only report whether an update is available (rc 10 = available)
  --force          reinstall even if the commit is unchanged
  --revert         swap back to the previous install (<prefix>.prev)

Environment: QZOP_REPO, QZOP_UPDATE_BASE_URL (mirror), GITHUB_TOKEN (private
repos / rate limits), QZOP_PREFIX (install dir), QZOP_BIN_LINK.
Snapshots in $QZOP_BACKUP_ROOT and /etc/qzop are never touched.
EOF
}

# _qz_up_fetch URL DEST -> 0 ok; transport errors are reported, never fatal here
_qz_up_fetch() {
	local url=$1 dest=$2
	local -a hdr=()
	if [[ -n "${GITHUB_TOKEN:-}" && "$url" == https://api.github.com/* ]]; then
		hdr=(-H "Authorization: Bearer $GITHUB_TOKEN")
	fi
	if have curl; then
		curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 300 \
			"${hdr[@]}" -o "$dest" "$url"
	elif have wget; then
		local -a wh=()
		((${#hdr[@]})) && wh=(--header="${hdr[1]}")
		wget -q --tries=3 --timeout=30 "${wh[@]}" -O "$dest" "$url"
	else
		log_error "need curl or wget to download updates (or use --from FILE)"
		return 1
	fi
}

# Commit id recorded by `git archive` (GitHub tarballs carry it too).
_qz_up_tar_commit() {
	gzip -dc -- "$1" 2>/dev/null | head -c 4096 | tr -d '\000' |
		grep -ao 'comment=[0-9a-f]\{40\}' | head -n1 | cut -d= -f2 || true
}

# Remote commit for a ref, without downloading the tarball (for --check).
_qz_up_remote_commit() {
	local ref=$1 out
	have curl || return 0
	local -a hdr=(-H "Accept: application/vnd.github.sha")
	[[ -n "${GITHUB_TOKEN:-}" ]] && hdr+=(-H "Authorization: Bearer $GITHUB_TOKEN")
	out=$(curl -fsS --connect-timeout 10 --max-time 30 "${hdr[@]}" \
		"https://api.github.com/repos/${QZOP_REPO}/commits/${ref}" 2>/dev/null || true)
	[[ "$out" =~ ^[0-9a-f]{40}$ ]] && printf '%s\n' "$out"
	return 0
}

# Validate archive members: relative, no "..", one top-level directory.
_qz_up_check_members() {
	local tarball=$1 list top
	list=$(tar -tzf "$tarball" 2>/dev/null) || {
		log_error "archive is unreadable"
		return 1
	}
	if grep -qE '^/|(^|/)\.\.(/|$)' <<<"$list"; then
		log_error "archive contains absolute or '..' paths: refusing"
		return 1
	fi
	top=$(grep -v '^pax_global_header$' <<<"$list" | cut -d/ -f1 | sort -u)
	if [[ $(wc -l <<<"$top") -ne 1 || -z "$top" ]]; then
		log_error "archive must contain exactly one top-level directory"
		return 1
	fi
	return 0
}

# Full validation of an extracted tree; prints the version it reports.
_qz_up_validate_tree() {
	local tree=$1 f n=0 out
	for f in "${QZ_UPDATE_REQUIRED[@]}"; do
		[[ -f "$tree/$f" ]] || {
			log_error "update is missing $f: refusing"
			return 1
		}
	done
	# files newer versions added: required only when that version loads them,
	# so that `--update --ref <older release>` keeps working
	# shellcheck disable=SC2016  # the literal text of qzop's source lines
	while IFS= read -r f; do
		[[ -f "$tree/$f" ]] || {
			log_error "update is missing $f: refusing"
			return 1
		}
	done < <(sed -n 's#^source "$QZOP_HOME/\(lib/[a-z]*\.sh\)"$#\1#p' "$tree/qzop")
	while IFS= read -r -d '' f; do
		if ! out=$(bash -n -- "$f" 2>&1); then
			log_error "syntax error in ${f#"$tree"/}: $out"
			return 1
		fi
		n=$((n + 1))
	done < <(find "$tree" -type f \( -name '*.sh' -o -path "$tree/qzop" \) -print0)
	log_ok "bash -n passed on $n script(s)"
	if ! out=$(NO_COLOR=1 QZOP_CONFIG=/dev/null run_to 20 bash "$tree/qzop" --version 2>&1) ||
		[[ "$out" != qzop\ * ]]; then
		log_error "staged 'qzop --version' failed: ${out:-no output}"
		return 1
	fi
	printf '%s\n' "$out"
}

# Copy the runtime layout (same as install.sh) from SRC into a new tree DEST.
_qz_up_build_tree() {
	local src=$1 dest=$2 prefix=$3
	mkdir -p -- "$dest/lib" "$dest/modules"
	install -m 0755 "$src/qzop" "$dest/qzop"
	install -m 0644 "$src"/lib/*.sh "$dest/lib/"
	if compgen -G "$src/modules/*.sh" >/dev/null; then
		install -m 0644 "$src"/modules/*.sh "$dest/modules/"
	fi
	local f
	for f in README.md LICENSE install.sh; do
		[[ -f "$src/$f" ]] && install -m 0644 "$src/$f" "$dest/$f"
	done
	chmod 0755 "$dest/install.sh" 2>/dev/null || true
	# operator add-ons survive updates
	if [[ -d "$prefix/local" ]]; then
		cp -a -- "$prefix/local" "$dest/local"
	fi
	return 0
}

# Swap NEW into PREFIX; the old tree ends up at PREFIX.prev.
_qz_up_swap() {
	local new=$1 prefix=$2 prev="$1.prev-tmp"
	if [[ -e "$prefix" ]] && mv --help 2>&1 | grep -q -- '--exchange'; then
		# one renameat2(RENAME_EXCHANGE): there is no instant without $prefix
		if mv --exchange -T -- "$new" "$prefix" 2>/dev/null; then
			rm -rf -- "$prefix.prev"
			mv -T -- "$new" "$prefix.prev"
			return 0
		fi
	fi
	if [[ -e "$prefix" ]]; then
		rm -rf -- "$prefix.prev"
		mv -T -- "$prefix" "$prev" || return 1
	fi
	if ! mv -T -- "$new" "$prefix"; then
		[[ -e "$prev" ]] && mv -T -- "$prev" "$prefix"
		return 1
	fi
	[[ -e "$prev" ]] && mv -T -- "$prev" "$prefix.prev"
	return 0
}

_qz_up_link() {
	local prefix=$1 link=$QZOP_BIN_LINK tmp
	mkdir -p -- "$(dirname -- "$link")"
	tmp="$link.qzop-tmp.$$"
	ln -sfn -- "$prefix/qzop" "$tmp" && mv -fT -- "$tmp" "$link"
}

_qz_up_revert() {
	local prefix=$1 v
	[[ -d "$prefix.prev" ]] || die "no previous install at $prefix.prev to revert to"
	_qz_up_validate_tree "$prefix.prev" >/dev/null || die "$prefix.prev failed validation: not reverting"
	local hold="$prefix.revert-$$"
	mv -T -- "$prefix.prev" "$hold" || die "cannot stage $prefix.prev"
	if ! _qz_up_swap "$hold" "$prefix"; then
		[[ -e "$hold" ]] && mv -T -- "$hold" "$prefix.prev"
		die "revert failed; install unchanged"
	fi
	_qz_up_link "$prefix" || log_warn "could not re-link $QZOP_BIN_LINK"
	v=$("$prefix/qzop" --version 2>&1 || true)
	log_ok "reverted to the previous install: $v (commit $(qz_install_info "$prefix/INSTALL_INFO" commit | cut -c1-12))"
	log_info "the version you reverted from is kept at $prefix.prev"
	# a version before 2.0 would leave it to grow old; a newer one writes it
	# again at the guardian's next tick
	tm_guardian_forget
}

update_main() {
	local ref="" from="" force=0 check=0 revert=0
	while (($#)); do
		case "$1" in
		--ref)
			shift
			ref=${1:-}
			[[ "$ref" =~ ^[A-Za-z0-9._/-]+$ && "$ref" != *..* ]] || die "--ref: invalid ref '${ref}'" 2
			;;
		--from)
			shift
			from=${1:-}
			[[ -f "$from" ]] || die "--from: no such file '$from'" 2
			;;
		--force) force=1 ;;
		--check) check=1 ;;
		--revert) revert=1 ;;
		-h | --help)
			update_usage
			return 0
			;;
		*) die "--update: unknown option $1 (see qzop --update --help)" 2 ;;
		esac
		shift
	done

	local prefix=${QZOP_PREFIX:-$QZOP_HOME}
	prefix=$(readlink -f -- "$prefix")
	if [[ -e "$prefix/.git" ]]; then
		die "$prefix is a git checkout: update it with git, not qzop --update" 2
	fi
	local info="$prefix/INSTALL_INFO" cur_ref cur_commit cur_ver
	cur_ref=$(qz_install_info "$info" ref)
	cur_commit=$(qz_install_info "$info" commit)
	cur_ver=$QZOP_VERSION
	ref=${ref:-${QZOP_UPDATE_REF:-${cur_ref:-main}}}

	((check)) || require_root "--update"
	((check)) || qz_enable_file_log
	((check)) || qz_lock_acquire

	if ((revert)); then
		_qz_up_revert "$prefix"
		return 0
	fi

	if ((check)) && [[ -z "$from" ]]; then
		local remote
		remote=$(_qz_up_remote_commit "$ref")
		printf 'installed : qzop %s  ref %s  commit %s\n' "$cur_ver" "${cur_ref:-?}" "${cur_commit:-unknown}"
		if [[ -z "$remote" ]]; then
			printf 'available : %s (commit unknown: GitHub API unreachable)\n' "$ref"
			return 0
		fi
		printf 'available : %s  commit %s\n' "$ref" "$remote"
		if [[ "$remote" == "$cur_commit" ]]; then
			log_ok "up to date"
			return 0
		fi
		log_info "update available: qzop --update --ref $ref"
		return 10
	fi

	# ---- stage next to the install (same filesystem -> atomic renames) -------
	local parent
	parent=$(dirname -- "$prefix")
	mkdir -p -- "$parent"
	_QZ_UP_STAGE=$(mktemp -d "$parent/.qzop-update.XXXXXX") || die "cannot create a staging dir in $parent"
	qz_on_exit _qz_up_cleanup
	local tarball="$_QZ_UP_STAGE/src.tar.gz" url src
	if [[ -n "$from" ]]; then
		cp -- "$from" "$tarball" || die "cannot read $from"
		src="file $from"
	else
		if [[ -n "${GITHUB_TOKEN:-}" && "$QZOP_UPDATE_BASE_URL" == https://codeload.github.com ]]; then
			url="https://api.github.com/repos/${QZOP_REPO}/tarball/${ref}"
		else
			url="${QZOP_UPDATE_BASE_URL%/}/${QZOP_REPO}/tar.gz/${ref}"
		fi
		src="$QZOP_REPO@$ref"
		log_info "downloading $src"
		_qz_up_fetch "$url" "$tarball" ||
			die "download failed ($url): network or ref problem. Installed qzop $cur_ver is untouched."
	fi

	# ---- integrity ------------------------------------------------------------
	gzip -t -- "$tarball" 2>/dev/null ||
		die "archive is truncated or not gzip: refusing (installed qzop $cur_ver untouched)"
	_qz_up_check_members "$tarball" || die "archive rejected (installed qzop $cur_ver untouched)"
	local new_commit
	new_commit=$(_qz_up_tar_commit "$tarball")
	if [[ -n "$cur_commit" && "$new_commit" == "$cur_commit" ]] && ((!force)); then
		log_ok "already up to date: qzop $cur_ver, ${ref} @ ${cur_commit:0:12} (use --force to reinstall)"
		return 0
	fi
	mkdir -p -- "$_QZ_UP_STAGE/src"
	tar -xzf "$tarball" -C "$_QZ_UP_STAGE/src" --strip-components=1 --no-same-owner 2>/dev/null ||
		die "extraction failed (installed qzop $cur_ver untouched)"

	# ---- validation (nothing installed yet) ----------------------------------
	local new_ver
	new_ver=$(_qz_up_validate_tree "$_QZ_UP_STAGE/src") ||
		die "validation failed: installed qzop $cur_ver untouched"
	new_ver=${new_ver#qzop }
	new_ver=${new_ver%% *}

	# ---- build the complete new tree, then swap ----------------------------
	local new="$_QZ_UP_STAGE/tree"
	_qz_up_build_tree "$_QZ_UP_STAGE/src" "$new" "$prefix" || die "could not build the new tree"
	{
		printf 'repo=%s\nref=%s\ncommit=%s\nversion=%s\ninstalled_at=%s\n' \
			"$QZOP_REPO" "$ref" "${new_commit:-unknown}" "$new_ver" "$(date -Is)"
		printf 'source=%s\nupdated_from=%s@%s\n' "$src" "$cur_ver" "${cur_commit:-unknown}"
	} >"$new/INSTALL_INFO"
	_qz_up_validate_tree "$new" >/dev/null || die "built tree failed validation: installed qzop $cur_ver untouched"

	_qz_up_swap "$new" "$prefix" || die "swap failed: installed qzop $cur_ver left in place"
	if ! _qz_up_link "$prefix"; then
		log_warn "could not re-link $QZOP_BIN_LINK -> $prefix/qzop"
	fi

	# ---- post-install check, automatic revert on failure ---------------------
	local out
	if ! out=$(NO_COLOR=1 run_to 20 "$prefix/qzop" --version 2>&1) || [[ "$out" != qzop\ * ]]; then
		log_error "installed qzop does not start ($out): reverting"
		_qz_up_revert "$prefix"
		return 1
	fi

	printf '\n  %-8s qzop %-8s ref %-24s commit %s\n' "old" "$cur_ver" "${cur_ref:-?}" "${cur_commit:-unknown}"
	printf '  %-8s qzop %-8s ref %-24s commit %s\n\n' "new" "$new_ver" "$ref" "${new_commit:-unknown}"
	log_ok "updated $prefix (previous install kept at $prefix.prev; undo: qzop --update --revert)"
	log_info "snapshots in $QZOP_BACKUP_ROOT and config in /etc/qzop were not touched"
	return 0
}

#!/usr/bin/env bash
#
# Static checks for two command lines ShellCheck has nothing against, and that
# do the wrong thing on the fleet's systems:
#
#   sort -t=                Ubuntu 26.04's sort (uutils coreutils) takes the "="
#                           as part of the option and sorts by an empty
#                           separator. Write: sort -t '=' (a word of its own)
#   sysctl --system with --dry-run
#                           procps 4.0.4 acts on --system while it reads its
#                           options, before it has seen --dry-run: every
#                           sysctl.d file is applied to the live kernel
#
#   tests/lint_static.sh [FILE...]   default: every script of the repository
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

# Findings as "file:line: text". Continued lines count as one command; comment
# lines may name what must not be used.
scan() {
	awk '
	function check() {
		if (cmd !~ /^[ \t]*#/) {
			if (cmd ~ /(^|[^[:alnum:]_.-])sort[ \t][^|;&]*-[a-zA-Z]*t[\047"\\]?=/)
				report("sort with -t and = in one word: use -t \047=\047")
			if (cmd ~ /(^|[^[:alnum:]_.-])sysctl[ \t]/ && cmd ~ /--sys[t]em/ && cmd ~ /--dry-run/)
				report("told to load the system files, sysctl changes the kernel, --dry-run or not")
		}
		cmd = ""
	}
	function report(why) { printf "%s:%d: %s\n", file, start, why; bad = 1 }
	FNR == 1 { if (cmd != "") check(); file = FILENAME }
	cmd == "" { start = FNR }
	{ more = sub(/\\$/, ""); cmd = cmd $0; if (!more) check() }
	END { if (cmd != "") check(); exit bad }' "$@"
}

# The check itself first: it must find these, and only these
t=$(mktemp)
trap 'rm -f -- "$t"' EXIT
self() { # WANTED-FINDINGS LINE...
	local want=$1 got
	shift
	printf '%s\n' "$@" >"$t"
	got=$(scan "$t" | wc -l || true)
	if [[ "$got" != "$want" ]]; then
		printf 'lint_static: self-test: %s finding(s) instead of %s in: %s\n' "$got" "$want" "$*" >&2
		exit 2
	fi
}
eqs="=" dry="--dry-run" # so that this file has no such line itself
self 1 "sort -t$eqs -k2,2n"
self 1 "x | LC_ALL=C sort -u -t'$eqs' -k1,1"
self 1 "sort -k1,1 -nt\"$eqs\" f"
self 1 "sysctl --system $dry"
self 1 "run_to 5 /sbin/sysctl $dry --system >/dev/null"
self 1 "sysctl --system \\" "  $dry"
self 0 "sort -t '=' -k1,1" "sort -t'|' -k1,1n" "sort -t \$'\\t' -k1" "x=1 sort -u | awk -F= '{ print }'"
self 0 "sysctl --system" "qzop --tune-kernel $dry" "# never: sysctl --system $dry"

if (($# == 0)); then
	mapfile -t files < <({
		printf '%s\n' qzop
		find . -name .git -prune -o -type f \( -name '*.sh' -o -name '*.yml' -o -name '*.yaml' -o -name '*.service' -o -name '*.py' \) -print
	} | LC_ALL=C sort)
	set -- "${files[@]}"
fi
scan "$@" || {
	echo "lint_static: see the reasons at the top of tests/lint_static.sh" >&2
	exit 1
}
echo "lint_static: $# files, nothing found"

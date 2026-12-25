#!/bin/bash
# Stateful fake ethtool for the ring tests. State lives next to the script, in
# ./et/<iface>.{ring,stats}: a systemd unit that runs it has no environment.
#   ring:  "RX TX RXMAX TXMAX"     stats: the lines of `ethtool -S`
#   ./et/fail-g = the next N calls of -G fail and leave the rings at 32/32
d=$(dirname -- "$0")/et
case "$1" in
-i) echo "driver: $(cat "$d/driver" 2>/dev/null || echo vmxnet3)" ;;
-g)
	[ -f "$d/$2.ring" ] || exit 1
	read -r rx tx rxm txm <"$d/$2.ring"
	printf 'Ring parameters for %s:\nPre-set maximums:\nRX:\t\t%s\nRX Mini:\t2048\nRX Jumbo:\t4096\nTX:\t\t%s\n' "$2" "$rxm" "$txm"
	printf 'Current hardware settings:\nRX:\t\t%s\nRX Mini:\t128\nRX Jumbo:\t512\nTX:\t\t%s\n' "$rx" "$tx"
	;;
-G)
	i=$2
	shift 2
	read -r rx tx rxm txm <"$d/$i.ring"
	while [ $# -gt 1 ]; do
		[ "$1" = rx ] && rx=$2
		[ "$1" = tx ] && tx=$2
		shift 2
	done
	n=$(cat "$d/fail-g" 2>/dev/null || echo 0)
	echo "$i rx $rx tx $tx" >>"$d/calls"
	if [ "$n" -gt 0 ]; then
		echo $((n - 1)) >"$d/fail-g"
		echo "32 32 $rxm $txm" >"$d/$i.ring"
		echo "netlink error: Cannot allocate memory" >&2
		exit 1
	fi
	echo "$rx $tx $rxm $txm" >"$d/$i.ring"
	;;
-S) cat "$d/$2.stats" 2>/dev/null ;;
*) exit 1 ;;
esac

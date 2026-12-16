#!/usr/bin/env bash
#
# fixtures.sh — offline "adapter" harness for PEN-210 Module 15.
#
# There is no real hardware here. Each adapter under adapters/<name>.txt holds
# the CANNED output that real commands (lsusb, lspci, ethtool -i, dmesg, iw phy
# info, modinfo, usb-devices, sysfs reads) WOULD have produced for that adapter.
# This script just prints the requested section, so a learner with no
# monitor-capable adapter can still practise identification and driver mapping.
#
# Usage:
#   ./fixtures.sh list                      # list available fixture adapters
#   ./fixtures.sh <adapter>                 # print the whole fixture file
#   ./fixtures.sh <adapter> <section>       # print one section
#   ./fixtures.sh <adapter> sections        # list this adapter's sections
#
# Sections map to the command that produces them:
#   lsusb       -> lsusb
#   lspci       -> lspci -nnk | grep -iA3 network
#   lsusb-t     -> lsusb -t
#   usb-devices -> usb-devices
#   dmesg       -> dmesg (bind + firmware-load lines)
#   ethtool     -> ethtool -i <iface>
#   sysfs       -> assorted /sys reads (shown as the command + its output)
#   iw-phy      -> iw phy phyN info
#   modinfo     -> modinfo <driver>
#
# Examples:
#   ./fixtures.sh alpha lsusb
#   ./fixtures.sh bravo iw-phy
#   ./fixtures.sh charlie modinfo
#
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
adir="$here/adapters"

die() { echo "fixtures.sh: $*" >&2; exit 1; }

usage() {
	sed -n '3,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
	exit "${1:-0}"
}

[ -d "$adir" ] || die "adapters/ directory not found next to this script"

cmd="${1:-}"
case "$cmd" in
	""|-h|--help|help) usage 0 ;;
	list)
		echo "Available fixture adapters:"
		for f in "$adir"/*.txt; do
			[ -e "$f" ] || die "no fixture files in adapters/"
			printf '  %s\n' "$(basename "${f%.txt}")"
		done
		exit 0
		;;
esac

adapter="$cmd"
file="$adir/$adapter.txt"
[ -f "$file" ] || die "unknown adapter '$adapter' (try: ./fixtures.sh list)"

section="${2:-}"

# Whole file.
if [ -z "$section" ]; then
	cat "$file"
	exit 0
fi

# List sections.
if [ "$section" = "sections" ]; then
	echo "Sections in '$adapter':"
	grep -E '^=== .* ===$' "$file" | sed -E 's/^=== (.*) ===$/  \1/'
	exit 0
fi

# Print one section: lines strictly between its marker and the next marker.
out="$(awk -v want="=== $section ===" '
	$0 == want { grab = 1; next }
	/^=== .* ===$/ { grab = 0 }
	grab { print }
' "$file")"

if [ -z "$out" ]; then
	# Distinguish "no such section" from "section present but empty/comment-only".
	if grep -qxF "=== $section ===" "$file"; then
		echo "(section '$section' is present but has no output for this adapter)"
		exit 0
	fi
	die "adapter '$adapter' has no section '$section' (try: ./fixtures.sh $adapter sections)"
fi

printf '%s\n' "$out"

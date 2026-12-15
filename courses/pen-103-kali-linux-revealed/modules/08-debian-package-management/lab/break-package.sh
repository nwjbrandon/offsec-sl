#!/usr/bin/env bash
# PEN-103 Module 08 - create a reproducible BROKEN package state for Exercise 6.
#
# What it does (and why it is safe): it downloads a small leaf package
# (default: sl, the "steam locomotive") and UNPACKS it with dpkg WITHOUT
# configuring it. That leaves the package in dpkg status 'iU' (installed-
# desired, Unpacked, not configured) - a genuinely broken state that both
# `dpkg --configure -a` and `apt --fix-broken install` know how to repair.
#
# It never removes anything essential and never touches the network except to
# fetch the one .deb, so it cannot brick the container. Run it, then repair.
#
# Usage:  /opt/break-package.sh          # breaks 'sl'
#         /opt/break-package.sh figlet   # break a different leaf package
set -euo pipefail

PKG="${1:-sl}"
WORK="/tmp/m08-break"

echo "[*] Making sure the package index is fresh..."
apt-get update -qq

echo "[*] Downloading '$PKG' (leaf package) without installing it..."
mkdir -p "$WORK"
cd "$WORK"
rm -f ./*.deb
apt-get download "$PKG"

echo "[*] Unpacking '$PKG' WITHOUT configuring it (this creates the broken state)..."
# --unpack places the files but does not run the postinst, so the package is
# left 'unpacked' rather than 'installed/configured'.
dpkg --unpack ./"${PKG}"_*.deb

echo
echo "[+] Broken state created. Look at the status code (expect 'iU'):"
dpkg -l "$PKG" | tail -n 1
echo
echo "    Your job (Exercise 6): return '$PKG' to a healthy 'ii' state."
echo "    Hint: see content.md Walkthrough 7. Do NOT read answers/ yet."

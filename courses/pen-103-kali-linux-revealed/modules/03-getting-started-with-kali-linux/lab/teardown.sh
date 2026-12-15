#!/usr/bin/env bash
# PEN-103 Module 03 - Getting Started lab teardown.
# Stops and removes the lab container (and with it the /root/pen103 practice
# tree). The downloaded image is left in place so re-running setup.sh is fast;
# remove it too with the optional --purge flag.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Stopping and removing the lab container..."
docker compose down

if [[ "${1:-}" == "--purge" ]]; then
  echo "[*] Removing the Kali image as well..."
  docker rmi kalilinux/kali-rolling:latest || true
fi

echo "[+] Teardown complete."

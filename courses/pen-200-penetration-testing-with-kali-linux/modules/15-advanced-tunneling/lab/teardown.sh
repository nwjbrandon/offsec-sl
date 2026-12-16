#!/usr/bin/env bash
# PEN-200 Module 15 - tear down the Advanced Tunneling lab.
# Stops and removes the four containers and the three private networks.
set -euo pipefail
cd "$(dirname "$0")"
echo "[*] Stopping and removing the range (containers and the three networks)..."
docker compose down
echo "[+] Done."

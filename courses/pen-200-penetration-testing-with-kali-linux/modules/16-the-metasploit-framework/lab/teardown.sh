#!/usr/bin/env bash
# PEN-200 Module 16 - tear down the Metasploit lab range.
#   ./teardown.sh           stop and remove the containers + networks
#   ./teardown.sh --purge    also delete the built app-server image
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] Stopping and removing containers and networks..."
docker compose down --remove-orphans

if [[ "${1:-}" == "--purge" ]]; then
  echo "[*] Removing the built app-server image..."
  docker image rm pen200-m16-appserver:local 2>/dev/null || true
fi

echo "[+] Done. Re-run ./setup.sh for a clean range."

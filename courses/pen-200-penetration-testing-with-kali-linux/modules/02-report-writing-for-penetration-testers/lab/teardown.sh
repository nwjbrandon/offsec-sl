#!/usr/bin/env bash
# PEN-200 Module 02 - Report Writing lab teardown.
# Stops the optional target container if it is running. Your deliverables in
# ./work are LEFT IN PLACE by default; pass --purge to also delete them.
set -euo pipefail
cd "$(dirname "$0")"

if command -v docker >/dev/null 2>&1; then
  if docker compose ps >/dev/null 2>&1; then
    echo "[*] Stopping and removing the optional target container..."
    docker compose down || true
  fi
fi

if [ "${1:-}" = "--purge" ]; then
  echo "[*] Purging your work directory (deliverables)..."
  rm -rf work
  echo "    -> removed ./work"
else
  echo "[*] Left ./work in place. Re-run with --purge to delete your deliverables."
fi

echo "[+] Teardown complete."

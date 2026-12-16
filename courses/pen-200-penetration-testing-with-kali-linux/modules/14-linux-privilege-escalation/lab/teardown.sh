#!/usr/bin/env bash
# Stop and remove the Module 14 lab. Pass --purge to also delete the built image.
set -euo pipefail
cd "$(dirname "$0")"

docker compose down --remove-orphans
echo "[+] Lab stopped and containers removed."

if [[ "${1:-}" == "--purge" ]]; then
    docker image rm pen200-m14-target:1.0 2>/dev/null || true
    echo "[+] Built image removed."
fi

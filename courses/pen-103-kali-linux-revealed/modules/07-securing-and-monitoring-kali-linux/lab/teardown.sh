#!/usr/bin/env bash
# PEN-103 Module 07 - Securing and Monitoring Kali Linux lab teardown.
# Stops and removes the lab container and its private network (and with them
# every hardening change you made inside). The locally built image is left in
# place so re-running setup.sh is fast; remove it too with --purge.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Stopping and removing the lab container and network..."
docker compose down

if [[ "${1:-}" == "--purge" ]]; then
  echo "[*] Removing the locally built lab image as well..."
  docker rmi pen103-m07-kali:local || true
fi

echo "[+] Teardown complete."

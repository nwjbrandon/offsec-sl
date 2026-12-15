#!/usr/bin/env bash
# PEN-103 Module 10 - Kali in the Enterprise lab teardown.
# Stops and removes the three containers and the private network (and with them
# every change you made inside the fleet). The locally built images are left in
# place so re-running setup.sh is fast; remove them too with --purge.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Stopping and removing the fleet and its network..."
docker compose down

if [[ "${1:-}" == "--purge" ]]; then
  echo "[*] Removing the locally built lab images as well..."
  docker rmi pen103-m10-control:local pen103-m10-node:local || true
fi

echo "[+] Teardown complete."

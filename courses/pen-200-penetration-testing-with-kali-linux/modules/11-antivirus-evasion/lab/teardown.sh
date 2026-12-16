#!/usr/bin/env bash
# PEN-200 Module 11 - tear the lab down. Stops and removes the containers,
# the private network, and the ClamAV signature volume.
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] Stopping and removing containers, network, and the signature volume..."
docker compose down -v

echo "[*] Done. Your ./rules (the detection rules you wrote) are kept."
echo "    To also clear generated samples: rm -f samples/eicar* samples/marker* samples/clean_decoy.txt"

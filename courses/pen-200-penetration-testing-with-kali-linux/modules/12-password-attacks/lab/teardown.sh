#!/usr/bin/env bash
# PEN-200 Module 12 - Password Attacks lab teardown.
# Stops and removes the attacker, both targets and the private network.
# Add --purge to also delete the pulled/built images. The ./hashes, ./wordlists
# and ./targets files live in the repo and are never deleted.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Stopping and removing the lab containers and the network..."
docker compose down

if [[ "${1:-}" == "--purge" ]]; then
  echo "[*] Removing the lab images as well..."
  docker rmi pen200-m12-sshtarget:local || true
  docker rmi nginx:1.27.3-alpine || true
  docker rmi debian:12.8-slim || true
  docker rmi kalilinux/kali-rolling:latest || true
fi

echo "[+] Teardown complete."

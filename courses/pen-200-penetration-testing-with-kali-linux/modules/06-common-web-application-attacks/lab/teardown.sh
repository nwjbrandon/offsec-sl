#!/usr/bin/env bash
# PEN-200 Module 06 - Common Web Application Attacks lab teardown.
# Stops and removes the attacker, the two web targets and the private network.
# Any web shell you uploaded lived only inside the webapp container, so it is
# destroyed here; a fresh setup.sh gives a clean target. Locally built / pulled
# images are left in place so re-running setup.sh is fast; remove them too with
# the optional --purge flag.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Stopping and removing the lab containers and network..."
docker compose down

if [[ "${1:-}" == "--purge" ]]; then
  echo "[*] Removing the lab images as well..."
  docker rmi pen200-m06-webapp:1.0 || true
  docker rmi ghcr.io/digininja/dvwa:latest || true
  docker rmi kalilinux/kali-rolling:latest || true
fi

echo "[+] Teardown complete."

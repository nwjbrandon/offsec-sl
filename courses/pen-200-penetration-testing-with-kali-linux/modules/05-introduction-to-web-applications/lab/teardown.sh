#!/usr/bin/env bash
# PEN-200 Module 05 - Introduction to Web Applications lab teardown.
# Stops and removes the attacker, the two web targets and the private network.
# Locally built / pulled images are left in place so re-running setup.sh is
# fast; remove them too with the optional --purge flag.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Stopping and removing the lab containers and network..."
docker compose down

if [[ "${1:-}" == "--purge" ]]; then
  echo "[*] Removing the lab images as well..."
  docker rmi pen200-m05-webapp:1.0 || true
  docker rmi bkimminich/juice-shop:v16.0.0 || true
  docker rmi kalilinux/kali-rolling:latest || true
fi

echo "[+] Teardown complete."

#!/usr/bin/env bash
# PEN-200 Module 01 - Introduction to Cybersecurity lab teardown.
# Stops and removes the attacker, target and the private network. Downloaded
# images are left in place so re-running setup.sh is fast; remove them too with
# the optional --purge flag.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Stopping and removing the lab containers and network..."
docker compose down

if [[ "${1:-}" == "--purge" ]]; then
  echo "[*] Removing the lab images as well..."
  docker rmi kalilinux/kali-rolling:latest || true
  docker rmi bkimminich/juice-shop:v17.1.1 || true
fi

echo "[+] Teardown complete."

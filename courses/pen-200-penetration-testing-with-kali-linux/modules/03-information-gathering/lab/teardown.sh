#!/usr/bin/env bash
# PEN-200 Module 03 - Information Gathering lab teardown.
# Stops and removes the attacker, target, dns and the private network. Locally
# built images are left in place so re-running setup.sh is fast; remove them too
# with the optional --purge flag.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Stopping and removing the lab containers and network..."
docker compose down

if [[ "${1:-}" == "--purge" ]]; then
  echo "[*] Removing the lab images as well..."
  docker rmi pen200-m03-target:1.0 || true
  docker rmi pen200-m03-dns:1.0 || true
  docker rmi kalilinux/kali-rolling:latest || true
fi

echo "[+] Teardown complete."

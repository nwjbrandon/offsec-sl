#!/usr/bin/env bash
# PEN-103 Module 02 - About Kali Linux lab teardown helper.
# Stops and removes the lab container. With --purge, also deletes the
# downloaded Kali image to reclaim disk. Safe to re-run.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Stopping and removing the Kali container..."
docker compose down

if [[ "${1:-}" == "--purge" ]]; then
  echo "[*] Removing the Kali rolling image to reclaim disk..."
  docker rmi kalilinux/kali-rolling:latest || true
  echo "[+] Purged."
else
  echo "[+] Done. (Run './teardown.sh --purge' to also delete the Kali image.)"
fi

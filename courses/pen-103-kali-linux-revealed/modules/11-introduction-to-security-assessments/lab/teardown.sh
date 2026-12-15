#!/usr/bin/env bash
# PEN-103 Module 11 - Introduction to Security Assessments lab teardown.
# Stops and removes both lab containers and their private network (and with them
# every deliverable you created inside the Kali box - part of good engagement
# hygiene: destroy the engagement data when you are done). The locally built
# Kali image and the pulled target image are left in place so re-running
# setup.sh is fast; remove the built Kali image too with --purge.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Stopping and removing the lab containers and network..."
docker compose down

if [[ "${1:-}" == "--purge" ]]; then
  echo "[*] Removing the locally built Kali attacker image as well..."
  docker rmi pen103-m11-kali:local || true
  echo "[*] (The pinned target image bkimminich/juice-shop is left cached; remove it by hand if you wish.)"
fi

echo "[+] Teardown complete. If you saved deliverables you want to keep, copy them out BEFORE teardown next time."

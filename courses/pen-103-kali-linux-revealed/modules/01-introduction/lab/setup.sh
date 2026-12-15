#!/usr/bin/env bash
# PEN-103 Module 01 - Introduction lab setup helper.
# Pulls and starts a local Kali Linux container, then drops you into a shell.
# Safe to re-run. Requires Docker with the Compose v2 plugin.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Starting the Kali container (first run downloads the image)..."
docker compose up -d

echo "[*] Container status:"
docker compose ps

cat <<'EOF'

[+] Ready. To enter the Kali container, run:

      docker exec -it pen103-m01-kali bash

    Then try:  uname -a   |   cat /etc/os-release   |   whoami

    When you are done, tear the lab down with:

      ./teardown.sh        (or: docker compose down)

EOF

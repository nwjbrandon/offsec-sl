#!/usr/bin/env bash
# PEN-103 Module 03 - Getting Started lab setup helper.
# Pulls and starts a local Kali container, seeds the practice filesystem, and
# tells you how to get in. Safe to re-run. Requires Docker with Compose v2.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Starting the Kali container (first run downloads the image)..."
docker compose up -d

echo "[*] Seeding the practice filesystem inside the container..."
docker exec -i pen103-m03-kali bash < seed.sh

echo "[*] Container status:"
docker compose ps

cat <<'EOF'

[+] Ready. To enter the Kali container, run:

      docker exec -it pen103-m03-kali bash

    Your practice files are under /root/pen103. Try:

      cd /root/pen103 && ls -R

    Optional (for the `man` exercise) install the manual pages once, inside
    the container (needs internet for this one apt command):

      apt update && apt install -y man-db less

    When you are done, tear the lab down with:

      ./teardown.sh        (or: docker compose down)

EOF

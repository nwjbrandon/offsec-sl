#!/usr/bin/env bash
# PEN-103 Module 08 - Debian Package Management lab setup helper.
# Builds and starts a local Kali container for the apt/dpkg exercises, then
# tells you how to get in. Safe to re-run. Requires Docker with the Compose v2
# plugin and outbound internet access (apt fetches from the Kali mirrors).
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Building the lab image and starting the container (first run is slow)..."
docker compose up -d --build

echo "[*] Container status:"
docker compose ps

echo "[*] Verifying the container has working repositories (apt update)..."
if docker exec pen103-m08-kali apt-get update -qq >/dev/null 2>&1; then
  echo "[+] apt update succeeded - repositories are reachable and signed."
else
  echo "[!] apt update failed. Check the container has internet access, then retry:" >&2
  echo "    docker exec -it pen103-m08-kali apt update" >&2
fi

cat <<'EOF'

[+] Ready. To enter the Kali lab, run:

      docker exec -it pen103-m08-kali bash

    You are root. Start by looking around (Exercise 1):

      cat /etc/apt/sources.list
      apt update
      dpkg -l | head

    A helper that creates the broken state for Exercise 6 is inside the
    container at /opt/break-package.sh (do not run it until Exercise 6).

    When you are done, tear the lab down with:

      ./teardown.sh        (or: docker compose down)

EOF

#!/usr/bin/env bash
# PEN-103 Module 02 - About Kali Linux lab setup helper.
# Pulls and starts a local Kali Linux container, then tells you how to enter it.
# Safe to re-run. Requires Docker with the Compose v2 plugin and outbound
# internet access (the exercises run `apt update`).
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

      docker exec -it pen103-m02-kali bash

    Then start exploring what makes Kali "Kali":

      cat /etc/os-release                    # which distro / version
      cat /etc/apt/sources.list              # where software comes from
      apt update                             # refresh the signed indexes (needs internet)
      apt-cache search '^kali-linux-'        # the scope metapackages
      dpkg -l | grep -E 'kali-(linux|tools)-'# what is already installed

    When you are done, tear the lab down with:

      ./teardown.sh        (or: docker compose down)

EOF

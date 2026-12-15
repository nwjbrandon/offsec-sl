#!/usr/bin/env bash
# PEN-103 Module 09 - Advanced Usage lab setup helper.
# Builds and starts a local Kali container for the scripting / text-processing
# exercises, then tells you how to get in. Safe to re-run. Requires Docker with
# the Compose v2 plugin and (only at build time) outbound internet access.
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

echo "[*] Verifying the sample data is present inside the container..."
if docker exec pen103-m09-kali test -f /root/lab/data/access.log; then
  echo "[+] Sample data found at /root/lab/data inside the container."
else
  echo "[!] Sample data missing - the build may have failed. Check 'docker compose logs'." >&2
fi

cat <<'EOF'

[+] Ready. To enter the Kali lab, run:

      docker exec -it pen103-m09-kali bash

    Your workspace is /root/lab ; the provided data is in /root/lab/data:

      cd /root/lab
      ls data/
      head data/access.log

    Write your scripts in /root/lab (e.g. /root/lab/count.sh) and make them
    executable with  chmod +x .

    When you are done, tear the lab down with:

      ./teardown.sh        (or: docker compose down)

EOF

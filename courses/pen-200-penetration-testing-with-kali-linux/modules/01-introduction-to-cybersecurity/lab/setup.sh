#!/usr/bin/env bash
# PEN-200 Module 01 - Introduction to Cybersecurity lab setup helper.
# Pulls and starts a LOCAL attacker (Kali) + target (OWASP Juice Shop) on a
# private Docker network. Safe to re-run. Requires Docker with Compose v2.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Starting the attacker + target (first run downloads the images)..."
docker compose up -d

echo "[*] Container status:"
docker compose ps

cat <<'EOF'

[+] Lab is up. REMEMBER: everything below is LOCAL. The target is reachable only
    from the attacker on the private Docker network, never from your host/LAN.

    1. Write your scoped engagement note first (see README Exercise 1).

    2. Enter the attacker container:
         docker exec -it pen200-m01-kali bash

    3. Confirm connectivity to the in-scope target (Juice Shop can take a few
       seconds to start, so retry if you get 000):
         getent hosts pen200-m01-target
         curl -s -o /dev/null -w '%{http_code}\n' http://pen200-m01-target:3000/

    When you are done, tear the lab down:
         ./teardown.sh        (or: docker compose down)

EOF

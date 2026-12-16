#!/usr/bin/env bash
# PEN-200 Module 06 - Common Web Application Attacks lab setup helper.
# Builds and starts a LOCAL web range: a pinned Kali attacker, a custom PHP app
# (carries the flags, exposes traversal/LFI/RFI/upload/command injection), and a
# pinned DVWA. The web targets are published to LOOPBACK ONLY (127.0.0.1),
# reachable from this host but not from your LAN. Safe to re-run.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Building the webapp image and starting all three containers..."
echo "    (first run downloads Kali + Debian + DVWA images and builds, ~3-5 min)"
docker compose up -d --build

echo "[*] Container status:"
docker compose ps

cat <<'EOF'

[+] Web range is up. The deliberately vulnerable targets are bound to
    127.0.0.1 ONLY - reachable from THIS machine, never from your LAN.

    In scope:
      pen200-m06-webapp  (custom portal)  host: http://127.0.0.1:8086
                                          from Kali: http://pen200-m06-webapp/
      pen200-m06-dvwa    (DVWA)           host: http://127.0.0.1:8088
                                          from Kali: http://pen200-m06-dvwa/

    DVWA first-run: browse http://127.0.0.1:8088, click "Create / Reset
    Database", then log in as admin / password. Set DVWA Security to Low to
    start, then raise it to Medium/High to practise bypasses.

    Work from the Kali container for CLI tools and to HOST the RFI payload:
      docker exec -it pen200-m06-kali bash
      apt-get update && apt-get install -y \
          curl netcat-traditional python3 ffuf gobuster seclists
      # then target ONLY http://pen200-m06-webapp/ and http://pen200-m06-dvwa/

    Or use a browser + intercepting proxy (Burp/ZAP on 127.0.0.1:8080) against
    the loopback URLs above for the upload interception exercise.

    Begin at README Exercise 1. Target ONLY the two hosts above.

    Tear down when done:
         ./teardown.sh        (or: docker compose down)

EOF

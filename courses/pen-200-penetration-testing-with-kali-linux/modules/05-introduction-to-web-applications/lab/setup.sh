#!/usr/bin/env bash
# PEN-200 Module 05 - Introduction to Web Applications lab setup helper.
# Builds and starts a LOCAL web range: a pinned Kali attacker, a custom PHP
# portal (carries the flags), and a pinned OWASP Juice Shop. The web targets
# are published to LOOPBACK ONLY (127.0.0.1), reachable from this host but not
# from your LAN. Safe to re-run.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Building the webapp image and starting all three containers..."
echo "    (first run downloads Kali + Debian + Juice Shop images and builds, ~3-5 min)"
docker compose up -d --build

echo "[*] Container status:"
docker compose ps

cat <<'EOF'

[+] Web range is up. The deliberately vulnerable targets are bound to
    127.0.0.1 ONLY - reachable from THIS machine, never from your LAN.

    In scope:
      pen200-m05-webapp  (custom portal)  host: http://127.0.0.1:8081
                                          from Kali: http://pen200-m05-webapp/
      pen200-m05-juice   (OWASP Juice Shop) host: http://127.0.0.1:3000
                                          from Kali: http://pen200-m05-juice:3000/

    Two ways to work (use both):
      A) Browser + intercepting proxy on your HOST (for dev tools & Burp/ZAP):
         - Install Burp Suite Community or OWASP ZAP (both free) on your host.
         - Point the browser's proxy at 127.0.0.1:8080, then browse the
           loopback URLs above through it.
      B) CLI tools from the Kali container (for curl/whatweb/gobuster/ffuf):
         docker exec -it pen200-m05-kali bash
         apt-get update && apt-get install -y \
             curl whatweb gobuster feroxbuster ffuf wordlists
         # then target http://pen200-m05-webapp/ and http://pen200-m05-juice:3000/

    Give Juice Shop ~20-30 seconds to finish booting (it is a Node app).
    Then begin at README Exercise 1. Target ONLY the two hosts above.

    Tear down when done:
         ./teardown.sh        (or: docker compose down)

EOF

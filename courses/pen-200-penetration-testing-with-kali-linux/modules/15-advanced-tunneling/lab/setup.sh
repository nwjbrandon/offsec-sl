#!/usr/bin/env bash
# PEN-200 Module 15 - Advanced Tunneling lab setup.
# Builds and starts a LOCAL, OFFLINE, three-network range: a Kali attacker on the
# dmz, a dual-homed pivot, an internal web host, and a backend host reachable only
# through the internal host. No ports are published to your machine - all work
# happens from inside the Kali container. Safe to re-run.
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Building images (first run pulls base images and the pinned chisel release)..."
docker compose build

echo "[*] Starting the range..."
docker compose up -d

echo "[*] Container status:"
docker compose ps

cat <<'EOF'

[+] Range is up. Nothing is published to your host; drop into Kali to work:

      docker exec -it pen200-m15-kali bash
      cd /opt/work

    Topology (reachable-from in parentheses):
      kali     dmz 172.30.0.10                       (you)
      pivot    dmz 172.30.0.20 / internal 10.10.10.10 (reachable from Kali)   ssh: operator / operator123
      webint   internal 10.10.10.20 / backend 10.20.20.10 (via pivot only)    ssh: svc / servicepass  web :80
      backend  backend 10.20.20.20                    (via webint only)        web :80

    Sanity check from Kali - the segmentation is real:
      curl -s --max-time 5 http://172.30.0.20/  ; echo "(pivot: expect connection refused - no web there, but it is REACHABLE)"
      curl -s --max-time 5 http://10.10.10.20/  ; echo "(internal: expect a TIMEOUT - no route without a tunnel)"

    Start at README Exercise 1. Tear down when done:
      ./teardown.sh          (or: docker compose down)

EOF

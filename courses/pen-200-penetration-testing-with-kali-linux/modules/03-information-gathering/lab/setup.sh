#!/usr/bin/env bash
# PEN-200 Module 03 - Information Gathering lab setup helper.
# Builds and starts a LOCAL recon range: a pinned Kali attacker plus a
# purpose-built multi-service target and a small authoritative DNS server, all
# on a private Docker network. Nothing is published to the host. Safe to re-run.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Building the target and dns images and starting all three containers..."
echo "    (first run downloads the Kali + Debian base images and builds, ~2-3 min)"
docker compose up -d --build

echo "[*] Container status:"
docker compose ps

cat <<'EOF'

[+] Recon range is up. Everything below is LOCAL: the services are reachable
    ONLY from the attacker on the private network, never from your host/LAN.

    In scope (by container name, on network pen200-m03-recon):
      pen200-m03-target   appsrv01   (smtp 25, http 80, smb 139/445, snmp udp/161)
      pen200-m03-dns       ns1        (dns 53 tcp+udp, zone corp.lab)

    1. Enter the attacker container:
         docker exec -it pen200-m03-kali bash

    2. Install the enumeration tooling you need inside Kali, e.g.:
         apt-get update && apt-get install -y nmap dnsutils smbclient \
             snmp enum4linux netcat-traditional curl

    3. Give services ~15 seconds to finish starting, then begin at README
       Exercise 1. Point tools at pen200-m03-target and pen200-m03-dns ONLY.

    Tear down when done:
         ./teardown.sh        (or: docker compose down)

EOF

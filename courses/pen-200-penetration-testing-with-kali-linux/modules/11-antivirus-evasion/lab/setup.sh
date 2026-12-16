#!/usr/bin/env bash
# PEN-200 Module 11 - Antivirus Evasion lab setup helper.
# Generates the inert samples, builds the YARA tooling image, starts ClamAV +
# YARA on a private bridge network, and updates ClamAV's signature database.
# Safe to re-run.
set -euo pipefail
cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Generating inert test artifacts..."
bash ./make-samples.sh

echo "[*] Building the YARA image and starting containers (first build needs network once)..."
docker compose up -d --build

echo "[*] Updating ClamAV signatures (needs outbound HTTPS once; offline afterwards)..."
# The bundled image ships a snapshot; this refreshes it. Non-fatal if offline.
docker exec pen200-m11-clamav freshclam || \
  echo "[!] freshclam could not update (offline?). The bundled snapshot is still usable."

echo "[*] Container status:"
docker compose ps

cat <<'EOF'

[+] Detection stack is up. No ports are exposed to your host or LAN.

    Scan with ClamAV (should FIND the EICAR test signature):
      docker exec pen200-m11-clamav clamscan /scan/eicar.com.txt

    Open a shell in the YARA tooling container:
      docker exec -it pen200-m11-yara bash
      # write rules under /rules (your ./rules dir) and run:
      yara /rules/your_rule.yar /scan

    Samples live in ./samples (read-only to the scanners). Your rules and
    custom ClamAV signatures live in ./rules (read-write). Begin at README
    Exercise 1.

    Tear down when done:
      ./teardown.sh        (or: docker compose down -v)

EOF

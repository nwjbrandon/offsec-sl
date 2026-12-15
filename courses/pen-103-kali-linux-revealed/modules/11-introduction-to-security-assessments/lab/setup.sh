#!/usr/bin/env bash
# PEN-103 Module 11 - Introduction to Security Assessments lab setup helper.
# Builds the Kali attacker box, pulls the pinned vulnerable target (OWASP Juice
# Shop), starts both on a private network you own, and tells you how to get in.
# Safe to re-run. Requires Docker with the Compose v2 plugin and (only at build
# time) outbound internet access.
set -euo pipefail

cd "$(dirname "$0")"

echo "[*] Checking Docker..."
if ! command -v docker >/dev/null 2>&1; then
  echo "[!] Docker is not installed. Install Docker Desktop or Docker Engine first." >&2
  exit 1
fi

echo "[*] Building the Kali attacker image and starting both containers (first run is slow)..."
docker compose up -d --build

echo "[*] Container status:"
docker compose ps

echo "[*] Waiting for the target web app to come up (Juice Shop takes a few seconds)..."
for i in $(seq 1 30); do
  if docker exec pen103-m11-kali curl -sSf -o /dev/null http://target:3000 2>/dev/null; then
    echo "[+] Target is serving HTTP on target:3000."
    break
  fi
  sleep 2
  if [[ "$i" == "30" ]]; then
    echo "[!] Target did not respond in time. Check 'docker compose logs target'." >&2
  fi
done

cat <<'EOF'

[+] Ready. The ONLY in-scope host is 'target' (OWASP Juice Shop, 172.30.0.20).
    The Kali attacker box and your host laptop are OUT of scope.

    Enter the Kali attacker box with:

      docker exec -it pen103-m11-kali bash

    Your workspace is /root/engagement ; write your deliverables there
    (scope.md, findings table, report.md). Confirm the in-scope target first:

      getent hosts target
      nmap -Pn -sV target

    Do the exercises IN ORDER and keep everything NON-INTRUSIVE (enumerate and
    fingerprint only - no logins, no exploitation).

    When you are done, tear the lab down with:

      ./teardown.sh        (or: docker compose down)

EOF
